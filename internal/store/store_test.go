package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV160Activation2StrikeBlacklist(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "s1.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	_, err = st.UpsertProxies([]ProxyRecord{
		{URI: "socks5://10.0.0.1:1080", Protocol: "socks5", ExitIP: "198.51.100.20", Tier: TierActivationOnly, LockedActivation: true},
	}, true)
	if err != nil {
		t.Fatalf("upsert proxy: %v", err)
	}
	list, _ := st.ListProxies(TierActivationOnly)
	if len(list) != 1 {
		t.Fatalf("expected 1 activation_only proxy, got %d", len(list))
	}
	pid := list[0].ID

	// 1st dead -> warning streak=1, stays activation_only
	bl, streak := st.RecordActivationOutcome(pid, "198.51.100.20", "dead_checkpoint")
	if bl || streak != 1 {
		t.Fatalf("expected (false, 1) on 1st dead, got (%v, %d)", bl, streak)
	}
	p, _ := st.GetProxyByID(pid)
	if p.Tier != TierActivationOnly || !p.LockedActivation {
		t.Fatalf("proxy should remain activation_only after 1st dead, got tier=%s locked=%v", p.Tier, p.LockedActivation)
	}

	// Live resets streak -> 0
	bl, streak = st.RecordActivationOutcome(pid, "198.51.100.20", "live")
	if bl || streak != 0 {
		t.Fatalf("expected (false, 0) on live reset, got (%v, %d)", bl, streak)
	}

	// 2 consecutive dead outcomes -> auto-unlock & move to blacklisted
	bl, streak = st.RecordActivationOutcome(pid, "198.51.100.20", "dead_age_verification")
	if bl || streak != 1 {
		t.Fatalf("expected (false, 1), got (%v, %d)", bl, streak)
	}
	bl, streak = st.RecordActivationOutcome(pid, "198.51.100.20", "dead_checkpoint")
	if !bl || streak != 2 {
		t.Fatalf("expected (true, 2) on 2nd consecutive dead, got (%v, %d)", bl, streak)
	}
	p, _ = st.GetProxyByID(pid)
	if p.Tier != TierBlacklisted || p.LockedActivation {
		t.Fatalf("expected blacklisted & unlocked proxy, got tier=%s locked=%v", p.Tier, p.LockedActivation)
	}
}

func TestV160ProxyDailyQuota(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "s2.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	_, _ = st.UpsertProxies([]ProxyRecord{
		{URI: "http://10.0.0.2:8080", Protocol: "http", ExitIP: "198.51.100.21", Tier: TierWaitlistOnly},
	}, true)
	list, _ := st.ListProxies(TierWaitlistOnly)
	p := list[0]

	if rem := ProxyRemainingDailyQuota(p, 5, "2026-12-17"); rem != 5 {
		t.Fatalf("expected initial remaining quota=5, got %d", rem)
	}
	for i := 1; i <= 5; i++ {
		cnt, err := st.IncrementProxyDailyReg(p.ID, p.ExitIP, "2026-12-17")
		if err != nil || cnt != i {
			t.Fatalf("expected cnt=%d, got %d err=%v", i, cnt, err)
		}
	}
	pUpdated, _ := st.GetProxyByID(p.ID)
	if rem := ProxyRemainingDailyQuota(*pUpdated, 5, "2026-12-17"); rem != 0 {
		t.Fatalf("expected 0 remaining same day, got %d", rem)
	}
	if rem := ProxyRemainingDailyQuota(*pUpdated, 5, "2026-12-18"); rem != 5 {
		t.Fatalf("expected full reset (5) next day, got %d", rem)
	}
	cntNext, _ := st.IncrementProxyDailyReg(p.ID, p.ExitIP, "2026-12-18")
	if cntNext != 1 {
		t.Fatalf("expected next day counter to restart at 1, got %d", cntNext)
	}
}

func TestV160KeepaliveAndSettingsMigration(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "s3.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	// Check v1.6.0 default settings
	checks := map[string]string{
		"default_impersonate":            "safari260_ios",
		"auto_add_scratched_invite":      "false",
		"enable_2fa":                     "false",
		"set_password_after_activation":  "false",
		"default_max_consecutive_fail":   "0",
		"default_reg_workers":            "10",
		"webhook_auto_register":          "true",
		"webhook_auto_register_workers":  "2",
		"webhook_daily_ip_limit":         "5",
		"keepalive_interval_min":         "60",
		"keepalive_proxy_fail_threshold": "3",
		"github_filter_max_nodes":        "1000",
		"github_auto_interval_min":       "60",
		"github_filter_max_fraud":        "50",
	}
	for k, want := range checks {
		if got := st.GetSettingDefault(k, ""); got != want {
			t.Fatalf("setting %s = %q, want %q", k, got, want)
		}
	}

	// Inserting waitlist does not enable keepalive; promoting to live auto-enables keepalive
	wlID, err := st.UpsertAccount(&AccountRecord{
		Email:  "wl@example.com",
		Status: "waitlist",
	})
	if err != nil {
		t.Fatalf("upsert waitlist: %v", err)
	}
	acc, _ := st.GetAccountByID(wlID)
	if acc.KeepaliveEnabled {
		t.Fatalf("waitlist account should not auto-enable keepalive")
	}
	acc.Status = "live"
	_, _ = st.UpsertAccount(acc)
	acc, _ = st.GetAccountByID(wlID)
	if !acc.KeepaliveEnabled {
		t.Fatalf("promoting to live should auto-enable keepalive")
	}
	if err := st.UpdateAccountKeepalive(wlID, true, true, "ok", "ok run 1", 0, true); err != nil {
		t.Fatalf("UpdateAccountKeepalive: %v", err)
	}
	acc, _ = st.GetAccountByID(wlID)
	if acc.KeepaliveCount != 1 || acc.LastKeepaliveAt == "" || acc.KeepaliveStatus != "ok" {
		t.Fatalf("unexpected keepalive state after touch: %+v", acc)
	}

	// Cooldown=30 excludes just-touched account; cooldown=0 includes it
	if due, _ := st.ListAccountsDueForKeepalive(30, 10); len(due) != 0 {
		t.Fatalf("expected 0 due with 30m cooldown, got %d", len(due))
	}
	if due, _ := st.ListAccountsDueForKeepalive(0, 10); len(due) != 1 || due[0].ID != wlID {
		t.Fatalf("expected 1 due with 0 cooldown, got %+v", due)
	}

	// ListSessionInvalidDeadAccounts locates mis-killed accounts only
	deadID, _ := st.UpsertAccount(&AccountRecord{
		Email:         "miskill@example.com",
		Status:        "dead_checkpoint",
		StatusDetail:  "[IOS-测号] 风控检查点/会话失效: session_invalid",
		StatusTag:     "DEAD:session_invalid:2026-12-16",
		MobileSession: `{"platform":"ios","frl_access_token":"frl_test"}`,
	})
	_, _ = st.UpsertAccount(&AccountRecord{
		Email:         "realcp@example.com",
		Status:        "dead_checkpoint",
		StatusDetail:  "[IOS] checkpointRequired",
		StatusTag:     "DEAD:checkpointRequired:2026-12-16",
		MobileSession: `{"platform":"ios","frl_access_token":"frl_realcp"}`,
	})
	cands, err := st.ListSessionInvalidDeadAccounts(50)
	if err != nil || len(cands) != 1 || cands[0].ID != deadID {
		t.Fatalf("expected only #%d session_invalid candidate, got %+v err=%v", deadID, cands, err)
	}
}

func TestV161KeepaliveDefaultsSummaryAndRevokedFilter(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "s_v161.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	if got := st.GetSettingDefault("keepalive_enabled", ""); got != "true" {
		t.Fatalf("expected keepalive_enabled=\"true\", got %q", got)
	}

	// Seed live accounts + dead accounts (revoked vs mis-killed session_invalid)
	liveOK, _ := st.UpsertAccount(&AccountRecord{
		Email: "live_ok@example.com", Status: "live", KeepaliveEnabled: true, KeepaliveStatus: "ok",
	})
	_ = st.UpdateAccountKeepalive(liveOK, true, true, "ok", "ok", 0, true)
	_ = st.UpdateAccountKeepalive(liveOK, true, true, "ok", "ok", 0, true)

	liveStopPx, _ := st.UpsertAccount(&AccountRecord{
		Email: "live_stop_px@example.com", Status: "live", KeepaliveEnabled: false, KeepaliveStatus: "stopped_proxy",
	})
	_ = st.UpdateAccountKeepalive(liveStopPx, false, false, "stopped_proxy", "px fail", 3, false)

	// A dead account falsely tagged with stopped_proxy must NOT inflate live stopped_proxy count
	deadNotLive, _ := st.UpsertAccount(&AccountRecord{
		Email: "dead_not_live@example.com", Status: "dead_checkpoint", KeepaliveEnabled: false, KeepaliveStatus: "stopped_dead",
	})
	_ = st.UpdateAccountKeepalive(deadNotLive, false, false, "stopped_proxy", "stale note", 3, false)

	// Confirmed revoked dead account must be excluded from ListSessionInvalidDeadAccounts and rescue_pending
	_, _ = st.UpsertAccount(&AccountRecord{
		Email:         "revoked@example.com",
		Status:        "dead_checkpoint",
		StatusDetail:  "[IOS-测号] 死号（已确认凭据吊销 revoked）",
		StatusTag:     "DEAD:session_revoked:2026-12-17",
		MobileSession: `{"platform":"ios","frl_access_token":"frl_revoked"}`,
	})
	miskillID, _ := st.UpsertAccount(&AccountRecord{
		Email:         "miskill2@example.com",
		Status:        "dead_checkpoint",
		StatusDetail:  "[IOS-测号] session_invalid",
		StatusTag:     "DEAD:session_invalid:2026-12-17",
		MobileSession: `{"platform":"ios","frl_access_token":"frl_miskill"}`,
	})

	cands, err := st.ListSessionInvalidDeadAccounts(50)
	if err != nil || len(cands) != 1 || cands[0].ID != miskillID {
		t.Fatalf("expected only #%d in ListSessionInvalidDeadAccounts, got %+v err=%v", miskillID, cands, err)
	}

	// Dead account with stopped_dead keepalive_status should count under stopped_dead
	deadStopped, _ := st.UpsertAccount(&AccountRecord{
		Email: "dead_ka@example.com", Status: "dead_checkpoint", KeepaliveEnabled: false, KeepaliveStatus: "stopped_dead",
	})
	_ = st.UpdateAccountKeepalive(deadStopped, false, false, "stopped_dead", "dead", 0, false)

	sum := st.KeepaliveSummary()
	// revoked + miskill2 + deadStopped auto-receive stopped_dead (3); deadNotLive's stopped_proxy is excluded from live stopped_proxy (1)
	if sum["enabled_total"] != 1 || sum["enabled"] != 1 || sum["total_runs"] != 2 ||
		sum["stopped_proxy"] != 1 || sum["stopped_dead"] != 3 || sum["rescue_pending"] != 1 {
		t.Fatalf("unexpected KeepaliveSummary: %+v", sum)
	}
}

func TestV162DeadAccountStoppedDeadAndCountryPersistence(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "s_v162.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	id, err := st.UpsertAccount(&AccountRecord{
		Email:             "deadcheck@example.com",
		Status:            "live",
		KeepaliveEnabled:  true,
		KeepaliveStatus:   "ok",
		RegisterIP:        "198.51.100.1",
		ActivationIP:      "198.51.100.2",
		RegisterCountry:   "jp",
		ActivationCountry: "sg",
	})
	if err != nil {
		t.Fatalf("UpsertAccount initial: %v", err)
	}
	got, err := st.GetAccountByID(id)
	if err != nil || got.RegisterCountry != "JP" || got.ActivationCountry != "SG" {
		t.Fatalf("expected JP/SG persisted countries, got %+v err=%v", got, err)
	}

	// Marking account dead on re-upsert must disable keepalive and set stopped_dead
	_, err = st.UpsertAccount(&AccountRecord{
		Email:        "deadcheck@example.com",
		Status:       "dead_checkpoint",
		StatusDetail: "dead_checkpoint",
		StatusTag:    "DEAD:checkpoint",
	})
	if err != nil {
		t.Fatalf("UpsertAccount dead: %v", err)
	}
	gotDead, err := st.GetAccountByID(id)
	if err != nil {
		t.Fatalf("GetAccountByID dead: %v", err)
	}
	if gotDead.KeepaliveEnabled || gotDead.KeepaliveStatus != "stopped_dead" {
		t.Fatalf("expected keepalive_enabled=false & stopped_dead, got enabled=%v status=%q", gotDead.KeepaliveEnabled, gotDead.KeepaliveStatus)
	}

	// Keepalive-blacklisted rescreen helper skips ip:// placeholders & age_verification, and cleans placeholder after restore
	_, _ = st.UpsertProxies([]ProxyRecord{
		{URI: "socks5://ka-restore:1080", Protocol: "socks5", ExitIP: "203.0.113.10", Tier: TierBlacklisted, LastError: "[保活死号自动拉黑] session_invalid"},
		{URI: "socks5://age-ver:1080", Protocol: "socks5", ExitIP: "203.0.113.11", Tier: TierBlacklisted, Source: "auto_age_verification", LastError: "age_verification"},
	}, true)
	if _, dbErr := st.DB.Exec(
		`INSERT INTO muse_proxies (dedup_key, uri, protocol, exit_ip, tier, source, last_error) VALUES (?, ?, 'ip', '203.0.113.10', ?, 'auto_blacklist', ?)`,
		"synthetic:ip:203.0.113.10", "ip://203.0.113.10", TierBlacklisted, "[保活死号自动拉黑] session_invalid",
	); dbErr != nil {
		t.Fatalf("insert synthetic ip:// row: %v", dbErr)
	}
	cands, err := st.ListKeepaliveBlacklistedProxies()
	if err != nil || len(cands) != 1 || cands[0].URI != "socks5://ka-restore:1080" {
		t.Fatalf("expected only dialable keepalive-blacklisted proxy, got %+v err=%v", cands, err)
	}
	if err := st.RestoreProbedProxyFromKeepaliveBlacklist(cands[0].ID, "203.0.113.10", "DE", "Frankfurt", "TestISP", "", 10, "low", 120, TierWaitlistOnly, false); err != nil {
		t.Fatalf("RestoreProbedProxyFromKeepaliveBlacklist: %v", err)
	}
	if st.GetBlacklistedIPSet()["203.0.113.10"] {
		t.Fatalf("expected synthetic ip://203.0.113.10 keepalive blacklist placeholder to be cleaned on restore")
	}
	restoredPx, err := st.GetProxyByID(cands[0].ID)
	if err != nil || restoredPx.Tier != TierWaitlistOnly || restoredPx.CountryCode != "DE" {
		t.Fatalf("unexpected restored proxy state: %+v err=%v", restoredPx, err)
	}

	noCountryID, _ := st.UpsertAccount(&AccountRecord{
		Email:        "nocountry@example.com",
		Status:       "live",
		RegisterIP:   "203.0.113.10",
		ActivationIP: "203.0.113.10",
	})
	// Simulate pre-v1.6.2 legacy account row with empty country columns
	if _, dbErr := st.DB.Exec("UPDATE muse_accounts SET register_country = '', activation_country = '' WHERE id = ?", noCountryID); dbErr != nil {
		t.Fatalf("clear legacy countries: %v", dbErr)
	}
	if updated := st.BackfillAccountCountriesFromProxies(false); updated < 1 {
		t.Fatalf("expected BackfillAccountCountriesFromProxies to update >= 1 account, got %d", updated)
	}
	filledAcc, _ := st.GetAccountByID(noCountryID)
	if filledAcc.RegisterCountry != "DE" || filledAcc.ActivationCountry != "DE" {
		t.Fatalf("expected DE/DE backfilled on account, got %q/%q", filledAcc.RegisterCountry, filledAcc.ActivationCountry)
	}
	// Overwrite wrong country when overwrite=true
	_, _ = st.DB.Exec("UPDATE muse_accounts SET register_country = 'FR' WHERE id = ?", noCountryID)
	if updated := st.BackfillAccountCountriesFromProxies(true); updated < 1 {
		t.Fatalf("expected BackfillAccountCountriesFromProxies(overwrite=true) to overwrite wrong FR -> DE, got %d", updated)
	}
	fixedAcc, _ := st.GetAccountByID(noCountryID)
	if fixedAcc.RegisterCountry != "DE" {
		t.Fatalf("expected FR overwritten to DE, got %q", fixedAcc.RegisterCountry)
	}
}

func TestV163StoreDailyActQuotaLiveCountSwapCountryAndOneTap(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "s_v163.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	// v1.6.3 default settings
	if st.GetSettingDefault("activation_same_country_only", "") != "true" ||
		st.GetSettingDefault("activation_daily_ip_limit", "") != "3" ||
		st.GetSettingDefault("migrated_defaults_v163", "") != "1" {
		t.Fatalf("unexpected v1.6.3 defaults: same=%q limit=%q mig=%q",
			st.GetSettingDefault("activation_same_country_only", ""),
			st.GetSettingDefault("activation_daily_ip_limit", ""),
			st.GetSettingDefault("migrated_defaults_v163", ""))
	}

	_, err = st.UpsertProxies([]ProxyRecord{
		{URI: "socks5://act1:1080", Protocol: "socks5", ExitIP: "198.51.100.10", CountryCode: "JP", Tier: TierActivationOnly, LockedActivation: true},
	}, true)
	if err != nil {
		t.Fatalf("upsert proxy: %v", err)
	}
	list, _ := st.ListProxies(TierActivationOnly)
	p := list[0]
	today := time.Now().Format("2006-01-02")

	if rem := ProxyRemainingDailyActQuota(p, 3, today); rem != 3 {
		t.Fatalf("expected initial daily act rem=3, got %d", rem)
	}
	if remUnlim := ProxyRemainingDailyActQuota(p, 0, today); remUnlim != 999999 {
		t.Fatalf("expected unlimited daily act quota when maxPerDay=0, got %d", remUnlim)
	}

	// RecordActivationOutcome live increments daily_act_count for today
	st.RecordActivationOutcome(p.ID, p.ExitIP, "live")
	st.RecordActivationOutcome(p.ID, p.ExitIP, "live")
	cnt3, err := st.IncrementProxyDailyAct(p.ID, p.ExitIP, today)
	if err != nil || cnt3 != 3 {
		t.Fatalf("expected daily_act_count=3, got %d err=%v", cnt3, err)
	}
	pNow, _ := st.GetProxyByID(p.ID)
	if rem := ProxyRemainingDailyActQuota(*pNow, 3, today); rem != 0 {
		t.Fatalf("expected daily act rem=0 after 3 uses, got %d", rem)
	}
	if remNext := ProxyRemainingDailyActQuota(*pNow, 3, "2099-01-01"); remNext != 3 {
		t.Fatalf("expected next day daily act rem=3, got %d", remNext)
	}

	// Live account count per effective exit IP + UpdateAccountOriginalProxyWithCountry + HasOneTap listing
	id1, _ := st.UpsertAccount(&AccountRecord{
		Email:        "one@example.com",
		Status:       "live",
		RegisterIP:   "198.51.100.1",
		ActivationIP: "198.51.100.10",
		Cookies:      "datr=abc; __Host-hatch_one_tap=ot123; ps_n=1",
	})
	_, _ = st.UpsertAccount(&AccountRecord{
		Email:        "two@example.com",
		Status:       "live",
		RegisterIP:   "198.51.100.10",
		ActivationIP: "198.51.100.10",
		Cookies:      "datr=bareonly",
	})
	_, _ = st.UpsertAccount(&AccountRecord{
		Email:        "dead@example.com",
		Status:       "dead_checkpoint",
		RegisterIP:   "198.51.100.10",
		ActivationIP: "198.51.100.10",
	})

	counts := st.CountLiveAccountsByIP()
	if counts["198.51.100.10"] != 2 {
		t.Fatalf("expected 2 live accounts bound to 198.51.100.10 (dead excluded), got %d", counts["198.51.100.10"])
	}

	if err := st.UpdateAccountOriginalProxyWithCountry(id1, "socks5://new-kr:1080", "203.0.113.77", "KR"); err != nil {
		t.Fatalf("UpdateAccountOriginalProxyWithCountry: %v", err)
	}
	accUpdated, _ := st.GetAccountByID(id1)
	if accUpdated.ActivationIP != "203.0.113.77" || accUpdated.ActivationCountry != "KR" {
		t.Fatalf("expected new activation IP/country 203.0.113.77/KR, got %s/%s", accUpdated.ActivationIP, accUpdated.ActivationCountry)
	}

	items, total, _, err := st.ListAccountsPagedFiltered("live", "", "all", "all", 1, 20)
	if err != nil || total != 2 {
		t.Fatalf("ListAccountsPagedFiltered: total=%d err=%v", total, err)
	}
	oneTapByEmail := map[string]bool{}
	for _, it := range items {
		oneTapByEmail[it.Email] = it.HasOneTap
	}
	if !oneTapByEmail["one@example.com"] || oneTapByEmail["two@example.com"] {
		t.Fatalf("unexpected HasOneTap flags: %+v", oneTapByEmail)
	}
}

func TestV165DefaultsAndCatalogMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v165_mig.db")
	st, err := Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	legacyProducts := `[
	  {"id":"muse-key-30","category":"Muse 生态","name":"Key","specs":["支持经销商 OpenAPI 批量核销"]},
	  {"id":"muse-pro-acc","category":"Meta / AI 账号","name":"Acc","specs":["支持"]},
	  {"id":"ai-plus-bundle","category":"AI 算力与工具","name":"Claude"},
	  {"id":"custom-domain-mail","category":"工具服务","name":"API工具"}
	]`
	_ = st.SetSetting("keepalive_enabled", "false")
	_ = st.SetSetting("shop_products_json", legacyProducts)
	_ = st.SetSetting("migrated_defaults_v165", "0")
	st.Close()

	st2, err := Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer st2.Close()

	if got := st2.GetSettingDefault("keepalive_enabled", ""); got != "true" {
		t.Fatalf("expected keepalive_enabled migrated to true, got %q", got)
	}
	migrated := st2.GetSettingDefault("shop_products_json", "")
	if strings.Contains(migrated, "ai-plus-bundle") || strings.Contains(migrated, "custom-domain-mail") || strings.Contains(migrated, "OpenAPI") {
		t.Fatalf("expected last 2 products & OpenAPI spec stripped, got %s", migrated)
	}
	if !strings.Contains(migrated, "muse-key-30") || !strings.Contains(migrated, "muse-pro-acc") {
		t.Fatalf("expected first 2 products preserved, got %s", migrated)
	}
}

func TestIPCycleCooldownAndRegBlockedStrike(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "cycle.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	if st.GetSettingDefault("ip_cycle_cooldown_min", "") != "31" ||
		st.GetSettingDefault("ip_cycle_share_activation", "") != "true" ||
		st.GetSettingDefault("reg_blocked_max_streak", "") != "3" {
		t.Fatalf("unexpected v1.6.17 cycle defaults")
	}

	_, _ = st.UpsertProxies([]ProxyRecord{{
		URI:    "socks5://cycle-1:1080",
		ExitIP: "198.51.100.50",
		Tier:   TierWaitlistOnly,
	}}, false)
	list, _ := st.ListProxies(TierWaitlistOnly)
	p := list[0]

	if ready, _ := ProxyCycleReady(p, 31, time.Now()); !ready {
		t.Fatalf("expected fresh proxy ready for cycle")
	}

	// Strike 1 & 2 cool without blacklisting
	bl1, s1, err := st.RecordRegBlockedStrike(p.ID, p.ExitIP, p.URI, 3)
	if err != nil || bl1 || s1 != 1 {
		t.Fatalf("strike 1 expected bl=false streak=1, got bl=%v streak=%d err=%v", bl1, s1, err)
	}
	p1, _ := st.GetProxyByID(p.ID)
	if ready, wait := ProxyCycleReady(*p1, 31, time.Now()); ready || wait <= 0 {
		t.Fatalf("expected cooling after strike 1, got ready=%v wait=%s", ready, wait)
	}
	if ready, _ := ProxyCycleReady(*p1, 31, time.Now().Add(32*time.Minute)); !ready {
		t.Fatalf("expected ready after 32m elapsed")
	}

	bl2, s2, _ := st.RecordRegBlockedStrike(p.ID, p.ExitIP, p.URI, 3)
	if bl2 || s2 != 2 {
		t.Fatalf("strike 2 expected bl=false streak=2, got bl=%v streak=%d", bl2, s2)
	}
	st.ResetProxyRegBlockedStreak(p.ID, p.ExitIP)
	pReset, _ := st.GetProxyByID(p.ID)
	if pReset.RegBlockedStreak != 0 {
		t.Fatalf("expected streak reset to 0, got %d", pReset.RegBlockedStreak)
	}

	// Three consecutive strikes permanently blacklist
	_, _, _ = st.RecordRegBlockedStrike(p.ID, p.ExitIP, p.URI, 3)
	_, _, _ = st.RecordRegBlockedStrike(p.ID, p.ExitIP, p.URI, 3)
	bl3, s3, _ := st.RecordRegBlockedStrike(p.ID, p.ExitIP, p.URI, 3)
	if !bl3 || s3 != 3 {
		t.Fatalf("strike 3 expected bl=true streak=3, got bl=%v streak=%d", bl3, s3)
	}
	pFinal, _ := st.GetProxyByID(p.ID)
	if pFinal.Tier != TierBlacklisted {
		t.Fatalf("expected blacklisted tier after 3 strikes, got %s", pFinal.Tier)
	}

	// IncrementProxyDailyAct persists last_act_at
	_, _ = st.UpsertProxies([]ProxyRecord{{URI: "socks5://act-1:1080", ExitIP: "198.51.100.51", Tier: TierActivationOnly}}, false)
	actList, _ := st.ListProxies(TierActivationOnly)
	_, _ = st.IncrementProxyDailyAct(actList[0].ID, actList[0].ExitIP, todayCST())
	ap, _ := st.GetProxyByID(actList[0].ID)
	if ap.LastActAt == "" {
		t.Fatalf("expected last_act_at persisted by IncrementProxyDailyAct")
	}
	if ready, _ := ProxyCycleReady(*ap, 31, time.Now()); ready {
		t.Fatalf("expected activation proxy cooling after IncrementProxyDailyAct")
	}
}

func TestInvitePendingCountsSlot(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "pending.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	if err := st.AddInviteCode("PEND3", "manual", 0, "", 3, ""); err != nil {
		t.Fatalf("AddInviteCode: %v", err)
	}
	inv, _ := st.GetInviteCodeByCode("PEND3")
	_ = st.RecordInviteRedemption(inv.ID, "PEND3", 101, "a1@example.com", "ok", "ok1")
	_ = st.RecordInviteRedemption(inv.ID, "PEND3", 102, "a2@example.com", "ok", "ok2")
	_ = st.RecordInviteRedemption(inv.ID, "PEND3", 103, "a3@example.com", "pending", "pend3")
	// Duplicate pending/ok for same account must not double-count; Meta consumes the slot on pending/limited.
	_ = st.RecordInviteRedemption(inv.ID, "PEND3", 103, "a3@example.com", "ok", "dup")
	got, _ := st.GetInviteCodeByCode("PEND3")
	if got.UsedCount != 3 || got.Status != "exhausted" {
		t.Fatalf("expected PEND3 3/3 exhausted after 2 ok + 1 pending, got %d/%d (%s)", got.UsedCount, got.MaxUses, got.Status)
	}
}

func TestRecordActivationOutcomeSyncsExitIP(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "act_sync.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	_, _ = st.UpsertProxies([]ProxyRecord{
		{URI: "sstp://a1:995", ExitIP: "9.9.9.9", Tier: TierActivationOnly, LockedActivation: true, Source: "github_webhook"},
		{URI: "ovpn://a2:995", ExitIP: "9.9.9.9", Tier: TierWaitlistOnly, LockedActivation: false, Source: "vpngate_ovpn"},
	}, false)
	if list, _ := st.FindProxiesByExitIP("9.9.9.9"); len(list) < 2 {
		_, _ = st.DB.Exec(`INSERT INTO muse_proxies (uri, dedup_key, exit_ip, tier, locked_activation, source, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?)`,
			"ovpn://a2:995", "ovpn:9.9.9.9:995", "9.9.9.9", TierWaitlistOnly, "vpngate_ovpn", st.nowStr(), st.nowStr())
	}
	bl1, s1 := st.RecordActivationOutcome(0, "9.9.9.9", "dead_age_verification")
	if bl1 || s1 != 1 {
		t.Fatalf("expected streak=1 not unblocked, got bl=%v streak=%d", bl1, s1)
	}
	bl2, s2 := st.RecordActivationOutcome(0, "9.9.9.9", "dead_age_verification")
	if !bl2 || s2 != 2 {
		t.Fatalf("expected streak=2 unblocked, got bl=%v streak=%d", bl2, s2)
	}
	list, _ := st.FindProxiesByExitIP("9.9.9.9")
	if len(list) != 2 {
		t.Fatalf("expected 2 proxies for 9.9.9.9, got %d", len(list))
	}
	for _, p := range list {
		if p.Tier != TierAgeVerification || p.LockedActivation {
			t.Fatalf("expected both rows synced to age_verification & unlocked, got %+v", p)
		}
	}
}

func TestReconcileSplitTierExitIPs(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "reconcile.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	now := st.nowStr()
	// 1.1.1.1: split between age_verification and waitlist_only -> both must become age_verification
	_, _ = st.DB.Exec(`INSERT INTO muse_proxies (dedup_key, uri, exit_ip, tier, locked_activation, last_error, created_at, updated_at) VALUES
		('k1','sstp://a1:995','1.1.1.1','age_verification',0,'age verify',?,?),
		('k2','ovpn://a2:995','1.1.1.1','waitlist_only',0,'',?,?)`, now, now, now, now)
	// 2.2.2.2: split between activation_only, waitlist_only, and unusable -> waitlist_only promoted, unusable stays unusable
	_, _ = st.DB.Exec(`INSERT INTO muse_proxies (dedup_key, uri, exit_ip, tier, locked_activation, last_error, created_at, updated_at) VALUES
		('k3','sstp://b1:995','2.2.2.2','activation_only',1,'',?,?),
		('k4','ovpn://b2:995','2.2.2.2','waitlist_only',0,'',?,?),
		('k5','ovpn://b3:995','2.2.2.2','unusable',0,'timeout',?,?)`, now, now, now, now, now, now)

	updated, err := st.ReconcileSplitTierExitIPs()
	if err != nil {
		t.Fatalf("ReconcileSplitTierExitIPs: %v", err)
	}
	if updated != 2 {
		t.Fatalf("expected 2 rows updated, got %d", updated)
	}
	for _, p := range func() []ProxyRecord { l, _ := st.FindProxiesByExitIP("1.1.1.1"); return l }() {
		if p.Tier != TierAgeVerification || p.LockedActivation {
			t.Fatalf("expected 1.1.1.1 unified to age_verification, got %+v", p)
		}
	}
	tiers2 := map[string]string{}
	for _, p := range func() []ProxyRecord { l, _ := st.FindProxiesByExitIP("2.2.2.2"); return l }() {
		tiers2[p.URI] = p.Tier
	}
	if tiers2["ovpn://b2:995"] != TierActivationOnly || tiers2["ovpn://b3:995"] != TierUnusable {
		t.Fatalf("unexpected 2.2.2.2 tiers after reconcile: %+v", tiers2)
	}
}

func TestV1640UpsertReconcileAndPausedFilterAndCandidateUnlock(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "v1640.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	now := st.nowStr()

	// 1. UpsertProxies auto-reconciles split exit_ip tiers immediately
	_, _ = st.DB.Exec(`INSERT INTO muse_proxies (dedup_key, uri, exit_ip, tier, locked_activation, last_error, created_at, updated_at) VALUES
		('b1','sstp://blk:995','9.9.9.9','blacklisted',0,'dead',?,?)`, now, now)
	if _, err := st.UpsertProxies([]ProxyRecord{{URI: "ovpn://blk2:995", ExitIP: "9.9.9.9", Tier: TierWaitlistOnly}}, true); err != nil {
		t.Fatalf("UpsertProxies: %v", err)
	}
	for _, p := range func() []ProxyRecord { l, _ := st.FindProxiesByExitIP("9.9.9.9"); return l }() {
		if p.Tier != TierBlacklisted || p.LockedActivation {
			t.Fatalf("expected 9.9.9.9 auto-reconciled to blacklisted, got %+v", p)
		}
	}

	// 2. RecordActivationOutcome 2-strike also unlocks & moves split candidate siblings
	_, _ = st.DB.Exec(`INSERT INTO muse_proxies (dedup_key, uri, exit_ip, tier, locked_activation, created_at, updated_at) VALUES
		('a1','sstp://act:995','8.8.8.8','activation_only',1,?,?),
		('a2','ovpn://cand:995','8.8.8.8','candidate',0,?,?)`, now, now, now, now)
	if blk, streak := st.RecordActivationOutcome(0, "8.8.8.8", "dead_checkpoint"); blk || streak != 1 {
		t.Fatalf("strike 1 expected blk=false streak=1, got %v %d", blk, streak)
	}
	if blk, streak := st.RecordActivationOutcome(0, "8.8.8.8", "dead_checkpoint"); !blk || streak != 2 {
		t.Fatalf("strike 2 expected blk=true streak=2, got %v %d", blk, streak)
	}
	for _, p := range func() []ProxyRecord { l, _ := st.FindProxiesByExitIP("8.8.8.8"); return l }() {
		if p.Tier != TierBlacklisted || p.LockedActivation {
			t.Fatalf("expected 8.8.8.8 activation+candidate moved to blacklisted, got %+v", p)
		}
	}

	// 3. ListAccountsPaged ka_status=paused excludes unactivated waitlist accounts with empty keepalive_status
	_, _ = st.UpsertAccount(&AccountRecord{Email: "wl@example.com", Status: "waitlist", KeepaliveEnabled: false, KeepaliveStatus: ""})
	_, _ = st.UpsertAccount(&AccountRecord{Email: "lp@example.com", Status: "live", KeepaliveEnabled: false, KeepaliveStatus: "paused"})
	items, total, _, err := st.ListAccountsPagedFilteredEx(AccountFilterOptions{KAStatus: "paused", Page: 1, PageSize: 50})
	if err != nil {
		t.Fatalf("ListAccountsPagedFilteredEx: %v", err)
	}
	if total != 1 || len(items) != 1 || items[0].Email != "lp@example.com" {
		t.Fatalf("expected only lp@example.com in paused filter, got total=%d items=%+v", total, items)
	}
}

func TestIPSetCacheCloneAndInvalidation(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "ipcache.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	// Seed one blacklisted and one activation_only proxy
	_, _ = st.RecordDeadIP("198.51.100.1", "socks5://bl:1080", "test_dead")
	_, _ = st.PromoteActivationProxy("198.51.100.2", "socks5://act:1080", "test_act")

	bl := st.GetBlacklistedIPSet()
	act := st.GetActivationOnlyIPSet()
	if !bl["198.51.100.1"] || !act["198.51.100.2"] {
		t.Fatalf("expected seeded IPs in cached sets: bl=%v act=%v", bl, act)
	}

	// Mutating returned maps must NOT mutate internal cache
	bl["198.51.100.99"] = true
	delete(bl, "198.51.100.1")
	act["198.51.100.88"] = true
	delete(act, "198.51.100.2")

	bl2 := st.GetBlacklistedIPSet()
	act2 := st.GetActivationOnlyIPSet()
	if !bl2["198.51.100.1"] || bl2["198.51.100.99"] {
		t.Fatalf("blacklist cache leaked mutation: %v", bl2)
	}
	if !act2["198.51.100.2"] || act2["198.51.100.88"] {
		t.Fatalf("activation cache leaked mutation: %v", act2)
	}

	// RecordDeadIP invalidates immediately (< 5s TTL)
	_, _ = st.RecordDeadIP("198.51.100.3", "socks5://bl3:1080", "test_dead3")
	if !st.GetBlacklistedIPSet()["198.51.100.3"] {
		t.Fatal("expected RecordDeadIP to invalidate blacklist cache immediately")
	}

	// PromoteActivationProxy invalidates immediately (< 5s TTL)
	_, _ = st.PromoteActivationProxy("198.51.100.4", "socks5://act4:1080", "test_act4")
	if !st.GetActivationOnlyIPSet()["198.51.100.4"] {
		t.Fatal("expected PromoteActivationProxy to invalidate activation cache immediately")
	}

	// DeleteProxy invalidates immediately (< 5s TTL)
	blProxies, _ := st.FindProxiesByExitIP("198.51.100.3")
	if len(blProxies) == 0 {
		t.Fatal("expected proxy row for 198.51.100.3")
	}
	if err := st.DeleteProxy(blProxies[0].ID); err != nil {
		t.Fatalf("DeleteProxy: %v", err)
	}
	if st.GetBlacklistedIPSet()["198.51.100.3"] {
		t.Fatal("expected DeleteProxy to invalidate blacklist cache immediately")
	}
}

func TestZombieCooldownAndDDNSDriftRecord(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "drift.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// 1. MoveProxyToUnusable on locked activation_only proxy keeps lock/tier AND stamps last_reg_at cooldown
	_, _ = st.UpsertProxies([]ProxyRecord{
		{URI: "sstp://vpn:vpn@act-zombie.opengw.net:995", Protocol: "sstp", ExitIP: "198.51.100.10", Tier: TierActivationOnly, LockedActivation: true},
	}, true)
	actRows, _ := st.FindProxiesByExitIP("198.51.100.10")
	if len(actRows) != 1 {
		t.Fatalf("expected 1 activation row, got %d", len(actRows))
	}
	if moved := st.MoveProxyToUnusable(actRows[0].ID, "dial timeout"); moved {
		t.Fatal("locked activation_only proxy must NOT move to unusable")
	}
	actAfter, _ := st.GetProxyByID(actRows[0].ID)
	if actAfter.Tier != TierActivationOnly || !actAfter.LockedActivation || actAfter.FailCount != 1 {
		t.Fatalf("unexpected locked proxy after MoveProxyToUnusable: %+v", actAfter)
	}
	if ready, _ := ProxyCycleReady(*actAfter, 31, time.Now()); ready {
		t.Fatalf("expected dial-failing locked proxy to enter 31m cooldown, last_reg_at=%q", actAfter.LastRegAt)
	}

	// 2. RecordProxyDriftOrGuardBlock isolates non-locked DDNS row drifted onto blacklisted IP
	_, _ = st.RecordDeadIP("203.0.113.55", "socks5://bad:1080", "seed_black")
	_, _ = st.UpsertProxies([]ProxyRecord{
		{URI: "sstp://vpn:vpn@ddns-drift.opengw.net:1522", Protocol: "sstp", ExitIP: "198.51.100.20", Tier: TierWaitlistOnly},
	}, true)
	wlRows, _ := st.FindProxiesByExitIP("198.51.100.20")
	if len(wlRows) != 1 {
		t.Fatalf("expected 1 waitlist row, got %d", len(wlRows))
	}
	st.RecordProxyDriftOrGuardBlock(wlRows[0].ID, "203.0.113.55", "黑名单/触发年龄验证 IP 运行时拦截：当前出口 IP 203.0.113.55 曾触发死号或年龄验证，已中止注册")
	wlAfter, _ := st.GetProxyByID(wlRows[0].ID)
	if wlAfter.ExitIP != "203.0.113.55" || wlAfter.Tier != TierBlacklisted || wlAfter.LastRegAt == "" {
		t.Fatalf("expected drifted DDNS row isolated with new exit_ip, got %+v", wlAfter)
	}

	// 3. Locked activation_only row drifted onto blacklisted IP keeps its lock and only gets cooldown + fail_count
	st.RecordProxyDriftOrGuardBlock(actRows[0].ID, "203.0.113.55", "黑名单/触发年龄验证 IP 运行时拦截：当前出口 IP 203.0.113.55 曾触发死号或年龄验证，已中止注册")
	actDrift, _ := st.GetProxyByID(actRows[0].ID)
	if actDrift.Tier != TierActivationOnly || !actDrift.LockedActivation || actDrift.FailCount != 2 {
		t.Fatalf("expected locked activation proxy to retain lock on drift, got %+v", actDrift)
	}
}

func TestV1658SiblingDailyCountersAndDirtyProxyMoveToUnusable(t *testing.T) {
	st, err := Open("sqlite", filepath.Join(t.TempDir(), "v1658_px.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	today := todayCST()
	_, _ = st.UpsertProxies([]ProxyRecord{
		{URI: "sstp://sib-a:443", Protocol: "sstp", ExitIP: "198.51.100.77", Tier: TierWaitlistOnly},
		{URI: "socks5://dirty-wl:1080", Protocol: "socks5", ExitIP: "198.51.100.88", Tier: TierWaitlistOnly},
		{URI: "socks5://dirty-act:1080", Protocol: "socks5", ExitIP: "198.51.100.89", Tier: TierActivationOnly, LockedActivation: true},
	}, false)
	// Insert a second sibling row sharing exit_ip (bypassing UpsertProxies exit_ip dedupe to mirror historical duplicate rows).
	if _, err := st.DB.Exec(`INSERT INTO muse_proxies (dedup_key, uri, protocol, exit_ip, tier, locked_activation, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
		"ovpn://sib-b:1194", "ovpn://sib-b:1194", "ovpn", "198.51.100.77", TierWaitlistOnly, st.nowStr(), st.nowStr()); err != nil {
		t.Fatalf("insert sibling proxy: %v", err)
	}
	sibs, _ := st.FindProxiesByExitIP("198.51.100.77")
	if len(sibs) != 2 {
		t.Fatalf("expected 2 sibling rows, got %d", len(sibs))
	}
	if _, err := st.IncrementProxyDailyAct(sibs[0].ID, "", today); err != nil {
		t.Fatalf("IncrementProxyDailyAct: %v", err)
	}
	if _, err := st.IncrementProxyDailyReg(sibs[0].ID, "", today); err != nil {
		t.Fatalf("IncrementProxyDailyReg: %v", err)
	}
	sibB, _ := st.GetProxyByID(sibs[1].ID)
	if sibB.DailyActCount != 1 || sibB.DailyRegCount != 1 {
		t.Fatalf("expected sibling row daily counters synced (1/1), got act=%d reg=%d", sibB.DailyActCount, sibB.DailyRegCount)
	}

	dirtyWL, _ := st.FindProxiesByExitIP("198.51.100.88")
	st.RecordProxyDriftOrGuardBlock(dirtyWL[0].ID, "198.51.100.88", "脏代理预检拦截：当前出口 IP 198.51.100.88 (US, TestISP) 被标记为 proxy=true，已中止注册")
	dwlAfter, _ := st.GetProxyByID(dirtyWL[0].ID)
	if dwlAfter.Tier != TierUnusable {
		t.Fatalf("expected non-locked dirty waitlist proxy moved to unusable, got %+v", dwlAfter)
	}

	dirtyAct, _ := st.FindProxiesByExitIP("198.51.100.89")
	st.RecordProxyDriftOrGuardBlock(dirtyAct[0].ID, "198.51.100.89", "脏代理预检拦截：当前出口 IP 198.51.100.89 (US, TestISP) 被标记为 proxy=true，已中止注册")
	daAfter, _ := st.GetProxyByID(dirtyAct[0].ID)
	if daAfter.Tier != TierActivationOnly || !daAfter.LockedActivation {
		t.Fatalf("expected locked activation dirty proxy to keep tier/lock, got %+v", daAfter)
	}
}
