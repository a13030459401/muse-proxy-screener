package store

import (
	"fmt"
	"strings"
)

func (s *Store) cleanupPeerLinksForDeletedLocked(ids []int64) {
	if len(ids) == 0 {
		return
	}
	ph := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			ph = append(ph, "?")
			args = append(args, id)
		}
	}
	if len(ph) == 0 {
		return
	}
	inSQL := strings.Join(ph, ",")
	// Record controllers affected by deleting controlled accounts so their peer_count stays accurate.
	affected := map[int64]bool{}
	if rows, err := s.DB.Query("SELECT DISTINCT controller_account_id FROM muse_peer_links WHERE controller_account_id > 0 AND controlled_account_id IN ("+inSQL+")", args...); err == nil {
		for rows.Next() {
			var cid int64
			if rows.Scan(&cid) == nil && cid > 0 {
				affected[cid] = true
			}
		}
		rows.Close()
	}
	delArgs := make([]any, 0, len(args)*2)
	delArgs = append(delArgs, args...)
	delArgs = append(delArgs, args...)
	_, _ = s.DB.Exec("DELETE FROM muse_peer_links WHERE controller_account_id IN ("+inSQL+") OR controlled_account_id IN ("+inSQL+")", delArgs...)
	// Reset controlled rows whose controller was deleted so orphaned counts aren't left dangling.
	_, _ = s.DB.Exec("UPDATE muse_accounts SET peer_target_account_id = 0 WHERE peer_target_account_id IN ("+inSQL+")", args...)
	now := s.nowStr()
	for cid := range affected {
		var cnt int
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_peer_links WHERE controller_account_id = ? AND status = 'verified'", cid).Scan(&cnt)
		_, _ = s.DB.Exec("UPDATE muse_accounts SET peer_count = ?, updated_at = ? WHERE id = ?", cnt, now, cid)
	}
}

func (s *Store) syncDeadAccountPeerLinksLocked(accID int64) {
	if accID <= 0 {
		return
	}
	affected := map[int64]bool{}
	if rows, err := s.DB.Query("SELECT DISTINCT controller_account_id FROM muse_peer_links WHERE controller_account_id > 0 AND controlled_account_id = ? AND status <> 'dead'", accID); err == nil {
		for rows.Next() {
			var cid int64
			if rows.Scan(&cid) == nil && cid > 0 {
				affected[cid] = true
			}
		}
		rows.Close()
	}
	res, err := s.DB.Exec("UPDATE muse_peer_links SET status = 'dead' WHERE controlled_account_id = ? AND status <> 'dead'", accID)
	if err != nil {
		return
	}
	now := s.nowStr()
	if n, _ := res.RowsAffected(); n == 0 && len(affected) == 0 {
		return
	}
	for cid := range affected {
		var cnt int
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_peer_links WHERE controller_account_id = ? AND status = 'verified'", cid).Scan(&cnt)
		_, _ = s.DB.Exec("UPDATE muse_accounts SET peer_count = ?, updated_at = ? WHERE id = ?", cnt, now, cid)
	}
}

// ReconcileDeadPeerLinks marks peer links pointing to dead controlled accounts as status='dead'
// and recalculates affected controllers' peer_count. Safe to run idempotently on startup.
func (s *Store) ReconcileDeadPeerLinks() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	affected := map[int64]bool{}
	if rows, err := s.DB.Query(`SELECT DISTINCT controller_account_id
		FROM muse_peer_links
		WHERE controller_account_id > 0
		  AND status <> 'dead'
		  AND controlled_account_id IN (SELECT id FROM muse_accounts WHERE status IN ('dead_checkpoint','dead_age_verification'))`); err == nil {
		for rows.Next() {
			var cid int64
			if rows.Scan(&cid) == nil && cid > 0 {
				affected[cid] = true
			}
		}
		rows.Close()
	}
	res, err := s.DB.Exec(`UPDATE muse_peer_links
		SET status = 'dead'
		WHERE status <> 'dead'
		  AND controlled_account_id IN (SELECT id FROM muse_accounts WHERE status IN ('dead_checkpoint','dead_age_verification'))`)
	if err != nil {
		return 0, err
	}
	now := s.nowStr()
	updated, _ := res.RowsAffected()
	for cid := range affected {
		var cnt int
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_peer_links WHERE controller_account_id = ? AND status = 'verified'", cid).Scan(&cnt)
		_, _ = s.DB.Exec("UPDATE muse_accounts SET peer_count = ?, updated_at = ? WHERE id = ?", cnt, now, cid)
	}
	if updated > 0 || len(affected) > 0 {
		s.InvalidateSummaryCache()
	}
	return updated, nil
}

// SetAccountPeerRole assigns "", "controlled", or "controller" role to an account.
// Setting "controller" automatically disables auto-keepalive (manual operations still allowed).
func (s *Store) SetAccountPeerRole(id int64, role string, maxLimit int) (*AccountRecord, error) {
	if id <= 0 {
		return nil, fmt.Errorf("invalid account id")
	}
	r := strings.ToLower(strings.TrimSpace(role))
	switch r {
	case "", "none", "default":
		r = ""
	case "controlled", "target":
		r = "controlled"
	case "controller", "master", "host":
		r = "controller"
	default:
		return nil, fmt.Errorf("无效的互联角色: %s", role)
	}
	if maxLimit <= 0 {
		maxLimit = DefaultPeerMaxLimit
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowStr()
	if r == "controller" {
		if _, err := s.DB.Exec(`UPDATE muse_accounts SET
			peer_role = 'controller',
			peer_max_limit = ?,
			keepalive_enabled = 0,
			keepalive_status = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN 'stopped_dead' ELSE 'paused' END,
			keepalive_note = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN keepalive_note ELSE '设为主控端，已自动停止保活' END,
			updated_at = ?
			WHERE id = ?`, maxLimit, now, id); err != nil {
			return nil, err
		}
		var cnt int
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_peer_links WHERE controller_account_id = ? AND status = 'verified'", id).Scan(&cnt)
		_, _ = s.DB.Exec("UPDATE muse_accounts SET peer_count = ? WHERE id = ?", cnt, id)
	} else {
		if _, err := s.DB.Exec("UPDATE muse_accounts SET peer_role = ?, peer_max_limit = ?, updated_at = ? WHERE id = ?", r, maxLimit, now, id); err != nil {
			return nil, err
		}
	}
	s.InvalidateSummaryCache()
	return s.GetAccountByID(id)
}

// RecordAccountPeerConnection persists a verified controlled->controller peer connection,
// stops auto-keepalive on the connected account (and controller if local), and refreshes controller peer_count.
func (s *Store) RecordAccountPeerConnection(controlledID, controllerID int64, targetEmail, targetName, targetMuseID, inviteFrag, mode, note string) (*AccountRecord, error) {
	if controlledID <= 0 {
		return nil, fmt.Errorf("invalid controlled account id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var ctrlEmail, ctrlName, subEmail, subFirst, subLast, curTargetEmail, curTargetName string
	_ = s.DB.QueryRow("SELECT email, first_name, last_name, COALESCE(peer_target_email,''), COALESCE(peer_target_name,'') FROM muse_accounts WHERE id = ?", controlledID).Scan(&subEmail, &subFirst, &subLast, &curTargetEmail, &curTargetName)
	subName := strings.TrimSpace(strings.TrimSpace(subFirst) + " " + strings.TrimSpace(subLast))
	if controllerID > 0 {
		var cf, cl string
		_ = s.DB.QueryRow("SELECT email, first_name, last_name FROM muse_accounts WHERE id = ?", controllerID).Scan(&ctrlEmail, &cf, &cl)
		ctrlName = strings.TrimSpace(strings.TrimSpace(cf) + " " + strings.TrimSpace(cl))
	}
	tEmail := strings.TrimSpace(targetEmail)
	if tEmail == "" {
		if strings.TrimSpace(curTargetEmail) != "" {
			tEmail = strings.TrimSpace(curTargetEmail)
		} else {
			tEmail = ctrlEmail
		}
	}
	tName := strings.TrimSpace(targetName)
	if tName == "" {
		if strings.TrimSpace(curTargetName) != "" {
			tName = strings.TrimSpace(curTargetName)
		} else {
			tName = ctrlName
		}
	}
	tMuseID := strings.TrimSpace(targetMuseID)
	frag := strings.TrimSpace(inviteFrag)
	if len(frag) > 250 {
		frag = frag[:250]
	}
	mStr := strings.TrimSpace(mode)
	if mStr == "" {
		mStr = "controlled"
	}
	now := s.nowStr()

	// Preserve existing non-empty manual remark/target_name if caller left them blank.
	if _, err := s.DB.Exec(`UPDATE muse_accounts SET
		peer_connected = 1,
		peer_role = CASE WHEN COALESCE(peer_role,'') = 'controller' THEN 'controller' ELSE 'controlled' END,
		peer_target_account_id = CASE WHEN ? > 0 THEN ? ELSE peer_target_account_id END,
		peer_target_email = CASE WHEN ? <> '' THEN ? ELSE peer_target_email END,
		peer_target_name = CASE WHEN ? <> '' THEN ? ELSE peer_target_name END,
		peer_target_muse_id = CASE WHEN ? <> '' THEN ? ELSE peer_target_muse_id END,
		peer_connected_at = ?,
		peer_note = CASE WHEN ? <> '' THEN ? ELSE peer_note END,
		keepalive_enabled = 0,
		keepalive_status = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN 'stopped_dead' ELSE 'paused' END,
		keepalive_note = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN keepalive_note ELSE 'MUSE互联已建立，已自动停止保活' END,
		updated_at = ?
		WHERE id = ?`,
		controllerID, controllerID,
		tEmail, tEmail,
		truncateRunes(tName, 180), truncateRunes(tName, 180),
		tMuseID, tMuseID,
		now,
		truncateRunes(strings.TrimSpace(note), 240), truncateRunes(strings.TrimSpace(note), 240),
		now, controlledID,
	); err != nil {
		return nil, err
	}

	var existLinkID int64
	if controllerID > 0 {
		_ = s.DB.QueryRow("SELECT id FROM muse_peer_links WHERE controller_account_id = ? AND controlled_account_id = ? LIMIT 1", controllerID, controlledID).Scan(&existLinkID)
	} else if tMuseID != "" {
		_ = s.DB.QueryRow("SELECT id FROM muse_peer_links WHERE controlled_account_id = ? AND peer_muse_id = ? LIMIT 1", controlledID, tMuseID).Scan(&existLinkID)
	}
	if existLinkID > 0 {
		_, _ = s.DB.Exec(`UPDATE muse_peer_links SET
			controller_email = CASE WHEN ? <> '' THEN ? ELSE controller_email END,
			controller_name = CASE WHEN ? <> '' THEN ? ELSE controller_name END,
			controlled_email = CASE WHEN ? <> '' THEN ? ELSE controlled_email END,
			controlled_name = CASE WHEN ? <> '' THEN ? ELSE controlled_name END,
			peer_muse_id = CASE WHEN ? <> '' THEN ? ELSE peer_muse_id END,
			invite_fragment = CASE WHEN ? <> '' THEN ? ELSE invite_fragment END,
			mode = ?, status = 'verified'
			WHERE id = ?`,
			tEmail, tEmail, truncateRunes(tName, 180), truncateRunes(tName, 180),
			subEmail, subEmail, truncateRunes(subName, 180), truncateRunes(subName, 180),
			tMuseID, tMuseID, frag, frag, mStr, existLinkID,
		)
	} else {
		_, _ = s.DB.Exec(`INSERT INTO muse_peer_links
			(controller_account_id, controlled_account_id, controller_email, controller_name, controlled_email, controlled_name, peer_muse_id, invite_fragment, mode, status, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'verified', ?)`,
			controllerID, controlledID,
			truncateRunes(tEmail, 190), truncateRunes(tName, 180),
			truncateRunes(subEmail, 190), truncateRunes(subName, 180),
			truncateRunes(tMuseID, 64), frag, mStr, now,
		)
	}

	if controllerID > 0 {
		var cnt int
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_peer_links WHERE controller_account_id = ? AND status = 'verified'", controllerID).Scan(&cnt)
		_, _ = s.DB.Exec(`UPDATE muse_accounts SET
			peer_role = 'controller',
			peer_count = ?,
			peer_max_limit = CASE WHEN COALESCE(peer_max_limit,0) <= 0 THEN ? ELSE peer_max_limit END,
			keepalive_enabled = 0,
			keepalive_status = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN 'stopped_dead' ELSE 'paused' END,
			keepalive_note = CASE WHEN COALESCE(keepalive_status,'') = 'stopped_dead' THEN keepalive_note ELSE '设为主控端，已自动停止保活' END,
			updated_at = ?
			WHERE id = ?`, cnt, DefaultPeerMaxLimit, now, controllerID)
	}

	s.InvalidateSummaryCache()
	return s.GetAccountByID(controlledID)
}

// UpdateAccountPeerRemark updates manual peer target name, email, or note without altering keepalive or session fields.
func (s *Store) UpdateAccountPeerRemark(id int64, targetName, targetEmail, note *string) (*AccountRecord, error) {
	if id <= 0 {
		return nil, fmt.Errorf("invalid account id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var curName, curEmail, curNote string
	if err := s.DB.QueryRow("SELECT COALESCE(peer_target_name,''), COALESCE(peer_target_email,''), COALESCE(peer_note,'') FROM muse_accounts WHERE id = ?", id).
		Scan(&curName, &curEmail, &curNote); err != nil {
		return nil, err
	}
	if targetName != nil {
		curName = truncateRunes(strings.TrimSpace(*targetName), 180)
	}
	if targetEmail != nil {
		curEmail = truncateRunes(strings.TrimSpace(*targetEmail), 190)
	}
	if note != nil {
		curNote = truncateRunes(strings.TrimSpace(*note), 240)
	}
	if _, err := s.DB.Exec("UPDATE muse_accounts SET peer_target_name = ?, peer_target_email = ?, peer_note = ?, updated_at = ? WHERE id = ?",
		curName, curEmail, curNote, s.nowStr(), id); err != nil {
		return nil, err
	}
	if targetName != nil && curName != "" {
		_, _ = s.DB.Exec("UPDATE muse_peer_links SET controller_name = ? WHERE controlled_account_id = ?", curName, id)
	}
	return s.GetAccountByID(id)
}

// BackfillAccountPeerMuseID populates missing peer_target_muse_id / muse_peer_links.peer_muse_id
// without modifying mode, timestamps, remarks, or keepalive state.
func (s *Store) BackfillAccountPeerMuseID(id int64, museID string) {
	mid := truncateRunes(strings.TrimSpace(museID), 64)
	if id <= 0 || mid == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.DB.Exec("UPDATE muse_accounts SET peer_target_muse_id = ?, updated_at = ? WHERE id = ? AND TRIM(COALESCE(peer_target_muse_id,'')) = ''", mid, s.nowStr(), id)
	_, _ = s.DB.Exec("UPDATE muse_peer_links SET peer_muse_id = ? WHERE controlled_account_id = ? AND TRIM(COALESCE(peer_muse_id,'')) = ''", mid, id)
}

// UnlinkAccountPeer resets a controlled account's peer binding (e.g. a legacy ghost record),
// removes its muse_peer_links rows, and recalculates affected controllers' peer_count.
func (s *Store) UnlinkAccountPeer(id int64) (*AccountRecord, error) {
	if id <= 0 {
		return nil, fmt.Errorf("invalid account id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	affected := map[int64]bool{}
	if rows, err := s.DB.Query("SELECT DISTINCT controller_account_id FROM muse_peer_links WHERE controller_account_id > 0 AND controlled_account_id = ?", id); err == nil {
		for rows.Next() {
			var cid int64
			if rows.Scan(&cid) == nil && cid > 0 {
				affected[cid] = true
			}
		}
		rows.Close()
	}
	var curTarget int64
	_ = s.DB.QueryRow("SELECT COALESCE(peer_target_account_id,0) FROM muse_accounts WHERE id = ?", id).Scan(&curTarget)
	if curTarget > 0 {
		affected[curTarget] = true
	}
	_, _ = s.DB.Exec("DELETE FROM muse_peer_links WHERE controlled_account_id = ?", id)
	now := s.nowStr()
	if _, err := s.DB.Exec(`UPDATE muse_accounts SET
		peer_connected = 0,
		peer_role = CASE WHEN COALESCE(peer_role,'') = 'controller' THEN 'controller' ELSE '' END,
		peer_target_account_id = 0,
		peer_target_email = '',
		peer_target_name = '',
		peer_target_muse_id = '',
		peer_connected_at = '',
		peer_note = '',
		updated_at = ?
		WHERE id = ?`, now, id); err != nil {
		return nil, err
	}
	for cid := range affected {
		var cnt int
		_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_peer_links WHERE controller_account_id = ? AND status = 'verified'", cid).Scan(&cnt)
		_, _ = s.DB.Exec("UPDATE muse_accounts SET peer_count = ?, updated_at = ? WHERE id = ?", cnt, now, cid)
	}
	s.InvalidateSummaryCache()
	return s.GetAccountByID(id)
}

// ListPeerCandidates returns eligible unconnected, unsold, non-controller live accounts with mobile_session.
func (s *Store) ListPeerCandidates(excludeID int64, limit int) ([]AccountRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.DB.Query("SELECT "+accountSelectCols+`
		FROM muse_accounts
		WHERE status = 'live'
		  AND `+autoEligibleAccountSQL+`
		  AND TRIM(COALESCE(mobile_session,'')) <> ''
		  AND id <> ?
		ORDER BY CASE COALESCE(keepalive_status, '')
			WHEN 'ok' THEN 0
			WHEN 'active' THEN 0
			WHEN 'idle' THEN 1
			WHEN '' THEN 1
			WHEN 'proxy_retry' THEN 2
			WHEN 'error' THEN 3
			WHEN 'paused' THEN 4
			WHEN 'stopped_proxy' THEN 5
			ELSE 6
		END ASC,
		COALESCE(keepalive_fail_streak, 0) ASC,
		id DESC
		LIMIT ?`, excludeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAccountRows(rows), nil
}

// CountUnconnectedPeerCandidates returns how many live accounts are currently eligible to be paired as controlled accounts.
func (s *Store) CountUnconnectedPeerCandidates() int {
	var cnt int
	_ = s.DB.QueryRow("SELECT COUNT(1) FROM muse_accounts WHERE status = 'live' AND " + autoEligibleAccountSQL + " AND TRIM(COALESCE(mobile_session,'')) <> ''").Scan(&cnt)
	return cnt
}

// ListPeerControllers returns live accounts suitable as controller options (existing controllers first).
func (s *Store) ListPeerControllers() ([]AccountListItem, error) {
	rows, err := s.DB.Query(`SELECT id, email, first_name, last_name, status, COALESCE(peer_role,''),
		COALESCE(peer_count,0), COALESCE(peer_max_limit,100), COALESCE(peer_connected,0),
		COALESCE(is_sold,0), COALESCE(register_country,''), COALESCE(activation_country,''),
		COALESCE(device_info_json,''), LENGTH(TRIM(COALESCE(mobile_session,'')))
		FROM muse_accounts
		WHERE status = 'live' AND TRIM(COALESCE(mobile_session,'')) <> ''
		ORDER BY CASE WHEN COALESCE(peer_role,'') = 'controller' THEN 0 ELSE 1 END ASC, id DESC
		LIMIT 300`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccountListItem
	for rows.Next() {
		var a AccountListItem
		var peerConnInt, isSoldInt, msLen int
		if rows.Scan(&a.ID, &a.Email, &a.FirstName, &a.LastName, &a.Status, &a.PeerRole,
			&a.PeerCount, &a.PeerMaxLimit, &peerConnInt, &isSoldInt,
			&a.RegisterCountry, &a.ActivationCountry, &a.DeviceInfoJSON, &msLen) == nil {
			a.PeerConnected = peerConnInt == 1
			a.IsSold = isSoldInt == 1
			a.IOSKeyLen = msLen
			a.HasIOSKey = msLen > 0
			a.Platform = ParseDevicePlatformJSON(a.DeviceInfoJSON)
			if a.PeerMaxLimit <= 0 {
				a.PeerMaxLimit = DefaultPeerMaxLimit
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// ListConnectedControlledAccounts returns live connected controlled accounts (filtered by ids when non-empty).
func (s *Store) ListConnectedControlledAccounts(ids []int64) ([]AccountRecord, error) {
	where := "status = 'live' AND COALESCE(peer_connected,0) = 1 AND COALESCE(peer_role,'') <> 'controller' AND TRIM(COALESCE(mobile_session,'')) <> ''"
	var args []any
	if len(ids) > 0 {
		ph := make([]string, 0, len(ids))
		for _, id := range ids {
			if id > 0 {
				ph = append(ph, "?")
				args = append(args, id)
			}
		}
		if len(ph) > 0 {
			where += " AND id IN (" + strings.Join(ph, ",") + ")"
		}
	}
	rows, err := s.DB.Query("SELECT "+accountSelectCols+" FROM muse_accounts WHERE "+where+" ORDER BY id DESC", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAccountRows(rows), nil
}

// ListPeerLinksByAccount returns peer link rows involving accID (or latest 100 links when accID <= 0).
func (s *Store) ListPeerLinksByAccount(accID int64) ([]PeerLinkRecord, error) {
	var (
		q    string
		args []any
	)
	cols := `id, controller_account_id, controlled_account_id, controller_email, controller_name, controlled_email, controlled_name, peer_muse_id, invite_fragment, mode, status, COALESCE(created_at,'')`
	if accID > 0 {
		q = "SELECT " + cols + " FROM muse_peer_links WHERE controller_account_id = ? OR controlled_account_id = ? ORDER BY id DESC LIMIT 200"
		args = []any{accID, accID}
	} else {
		q = "SELECT " + cols + " FROM muse_peer_links ORDER BY id DESC LIMIT 100"
	}
	rows, err := s.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PeerLinkRecord{}
	for rows.Next() {
		var r PeerLinkRecord
		if rows.Scan(&r.ID, &r.ControllerAccountID, &r.ControlledAccountID, &r.ControllerEmail, &r.ControllerName,
			&r.ControlledEmail, &r.ControlledName, &r.PeerMuseID, &r.InviteFragment, &r.Mode, &r.Status, &r.CreatedAt) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}
