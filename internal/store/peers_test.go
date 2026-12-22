package store

import (
	"path/filepath"
	"testing"
)

func TestPeerLinksAndAutoProtection(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "peers.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	mkLive := func(email, fn, ln, kaStatus string) int64 {
		a := &AccountRecord{
			Email:            email,
			FirstName:        fn,
			LastName:         ln,
			Status:           "live",
			MobileSession:    `{"abra_access_token":"tok"}`,
			KeepaliveEnabled: true,
			KeepaliveStatus:  kaStatus,
		}
		id, err := st.UpsertAccount(a)
		if err != nil {
			t.Fatalf("upsert %s: %v", email, err)
		}
		return id
	}

	ctrlID := mkLive("ctrl@example.com", "Alice", "Stone", "ok")
	sub1ID := mkLive("sub1@example.com", "Bob", "Reed", "ok")
	sub2ID := mkLive("sub2@example.com", "Cara", "Lane", "stopped_proxy")
	soldID := mkLive("sold@example.com", "Dan", "Frost", "stopped_proxy")

	// Mark sold account
	isSold := true
	if _, err := st.UpdateAccountSaleInfo(soldID, &isSold, nil, nil); err != nil {
		t.Fatalf("mark sold: %v", err)
	}

	// Set controller role (default limit 100, auto-stops keepalive)
	ctrl, err := st.SetAccountPeerRole(ctrlID, "controller", 0)
	if err != nil {
		t.Fatalf("SetAccountPeerRole: %v", err)
	}
	if ctrl.PeerRole != "controller" || ctrl.PeerMaxLimit != 100 || ctrl.KeepaliveEnabled {
		t.Fatalf("unexpected controller state: %+v", ctrl)
	}

	// Connect sub1 -> ctrl
	sub1, err := st.RecordAccountPeerConnection(sub1ID, ctrlID, "", "CustomMaster", "muse-123", "pc1.abcdef12", "auto_controller", "")
	if err != nil {
		t.Fatalf("RecordAccountPeerConnection: %v", err)
	}
	if !sub1.PeerConnected || sub1.PeerTargetEmail != "ctrl@example.com" || sub1.PeerTargetName != "CustomMaster" || sub1.KeepaliveEnabled {
		t.Fatalf("unexpected sub1 state: %+v", sub1)
	}

	// Re-sync with blank name must preserve manual remark
	if _, err := st.RecordAccountPeerConnection(sub1ID, ctrlID, "ctrl@example.com", "", "muse-123", "", "sync", ""); err != nil {
		t.Fatalf("resync peer: %v", err)
	}
	sub1After, _ := st.GetAccountByID(sub1ID)
	if sub1After.PeerTargetName != "CustomMaster" {
		t.Fatalf("expected manual remark preserved, got %q", sub1After.PeerTargetName)
	}

	// Controller peer_count must be deduplicated at 1
	ctrlAfter, _ := st.GetAccountByID(ctrlID)
	if ctrlAfter.PeerCount != 1 {
		t.Fatalf("expected peer_count=1, got %d", ctrlAfter.PeerCount)
	}

	// UpsertAccount must never re-enable keepalive on connected or controller accounts
	sub1After.KeepaliveEnabled = true
	if _, err := st.UpsertAccount(sub1After); err != nil {
		t.Fatalf("re-upsert sub1: %v", err)
	}
	sub1Check, _ := st.GetAccountByID(sub1ID)
	if sub1Check.KeepaliveEnabled {
		t.Fatalf("UpsertAccount must not re-enable keepalive on connected peer")
	}

	// Auto-eligible queries must ONLY include sub2
	unred, _ := st.ListUnredeemedLiveAccounts(0, "", "")
	if len(unred) != 1 || unred[0].ID != sub2ID {
		t.Fatalf("ListUnredeemedLiveAccounts want only sub2(%d), got %+v", sub2ID, unred)
	}
	due, _ := st.ListAccountsDueForKeepalive(0, 50)
	if len(due) != 1 || due[0].ID != sub2ID {
		t.Fatalf("ListAccountsDueForKeepalive want only sub2(%d), got %+v", sub2ID, due)
	}
	cands, _ := st.ListPeerCandidates(ctrlID, 20)
	if len(cands) != 1 || cands[0].ID != sub2ID {
		t.Fatalf("ListPeerCandidates want only sub2(%d), got %+v", sub2ID, cands)
	}

	// KeepaliveSummary stopped_proxy must exclude soldID (count only sub2 = 1)
	ks := st.KeepaliveSummary()
	if ks["stopped_proxy"] != 1 {
		t.Fatalf("KeepaliveSummary stopped_proxy = %d, want 1", ks["stopped_proxy"])
	}
	// RedeemLiveMetrics unredeemedLive must exclude sold/connected/controller (count only sub2 = 1)
	_, unredCnt, _ := st.RedeemLiveMetrics()
	if unredCnt != 1 {
		t.Fatalf("RedeemLiveMetrics unredeemedLive = %d, want 1", unredCnt)
	}

	// Filters & search by first_name / peer_target_name
	items, total, _, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{PeerState: "connected", Query: "CustomMaster", Page: 1, PageSize: 10})
	if err != nil || total != 1 || len(items) != 1 || items[0].ID != sub1ID {
		t.Fatalf("peer_state=connected search failed: total=%d len=%d err=%v", total, len(items), err)
	}
	items2, total2, _, _ := st.ListAccountsPagedFilteredEx(AccountFilterOptions{Query: "Cara Lane", Page: 1, PageSize: 10})
	if total2 != 1 || len(items2) != 1 || items2[0].ID != sub2ID {
		t.Fatalf("full-name search failed: total=%d", total2)
	}
	counts := st.CountAccountsSummary()
	if counts.PeerConnected != 1 || counts.PeerController != 1 || counts.PeerUnconnected != 2 {
		t.Fatalf("unexpected peer counts: %+v", counts)
	}

	// Deleting connected controlled account cleans up link and updates controller peer_count
	if err := st.DeleteAccount(sub1ID); err != nil {
		t.Fatalf("delete sub1: %v", err)
	}
	ctrlFinal, _ := st.GetAccountByID(ctrlID)
	if ctrlFinal.PeerCount != 0 {
		t.Fatalf("expected controller peer_count=0 after deleting sub1, got %d", ctrlFinal.PeerCount)
	}
}
