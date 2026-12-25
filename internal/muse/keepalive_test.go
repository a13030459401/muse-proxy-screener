package muse

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"muse-go/internal/store"
)

func TestV160RedeemMultiLangExhaustion(t *testing.T) {
	cases := []struct {
		name   string
		code   int
		body   string
		wantOK bool
		wantR  string
	}{
		{"korean_exhausted", 400, `{"detail":"이 추천 코드는 남은 사용 횟수가 없습니다."}`, false, "used_up"},
		{"japanese_exhausted", 400, `{"message":"この招待コードは残りの使用回数がありません。"}`, false, "used_up"},
		{"english_exhausted", 409, `{"error":"no remaining uses for invite"}`, false, "used_up"},
		{"pending_200", 200, `{"redemption_status":"pending","success":true}`, false, "pending"},
		{"redeemed_200", 200, `{"redemption_status":"redeemed","waitlist_status":"admitted"}`, true, "redeemed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := parseRedeemResponse(tc.code, []byte(tc.body))
			if ok != tc.wantOK || reason != tc.wantR {
				t.Fatalf("parseRedeemResponse(%d, %s) = (%v, %q), want (%v, %q)", tc.code, tc.body, ok, reason, tc.wantOK, tc.wantR)
			}
		})
	}
}

func TestV160DeviceLockAndCookieHelpers(t *testing.T) {
	dp1 := DeterministicDeviceProfile("user1@example.com", ClientModeIOS, "safari260_ios", "en-US")
	dp2 := DeterministicDeviceProfile("user1@example.com", ClientModeIOS, "safari260_ios", "en-US")
	if dp1.DeviceID == "" || dp1.DeviceID != dp2.DeviceID || dp1.Model != dp2.Model || dp1.TLSProfile != "safari260_ios" {
		t.Fatalf("deterministic device mismatch: %+v vs %+v", dp1, dp2)
	}

	sess := MobileSession{
		Platform:        ClientModeIOS,
		BaseURL:         StefiHatchBase,
		AbraAccessToken: "ABRA_LOCK_TEST",
		Device:          &dp1,
	}
	mc, err := NewStefiMobileClientFromSession(context.Background(), sess, "", "", "auto", 20)
	if err != nil {
		t.Fatalf("NewStefiMobileClientFromSession: %v", err)
	}
	defer mc.Close()
	if !mc.DeviceLocked || mc.Lang != "en-US" {
		t.Fatalf("expected locked en-US device, got locked=%v lang=%q", mc.DeviceLocked, mc.Lang)
	}
	origUA := mc.UserAgent
	mc.SetLang("ja-JP", "JP")
	if mc.Lang != "en-US" || mc.UserAgent != origUA {
		t.Fatalf("locked device must ignore SetLang mutation, got lang=%q ua=%q", mc.Lang, mc.UserAgent)
	}

	if HasWebSessionCookies("datr=abc123; locale=en_US") {
		t.Fatalf("bare datr= without hatch_sess= must return false")
	}
	if !HasWebSessionCookies("datr=abc123; hatch_sess=real_sess_tok") {
		t.Fatalf("cookie with hatch_sess= must return true")
	}
}

func TestV160ResolveStrictOriginalProxy(t *testing.T) {
	st, err := store.Open("sqlite", t.TempDir()+"/ka.db")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	_, _ = st.UpsertProxies([]store.ProxyRecord{
		{URI: "socks5://act-pool:1080", Protocol: "socks5", ExitIP: "203.0.113.9", Tier: store.TierActivationOnly, LockedActivation: true},
	}, true)
	eng := NewEngine(st)

	acc := &store.AccountRecord{
		Email:         "strict@example.com",
		RegisterProxy: "ovpn://vpn:vpn@198.51.100.33:1194?proto=tcp",
		RegisterIP:    "198.51.100.33",
	}
	cands, err := eng.ResolveStrictOriginalProxy(acc)
	if err != nil {
		t.Fatalf("ResolveStrictOriginalProxy: %v", err)
	}
	if len(cands) != 1 || cands[0] != acc.RegisterProxy {
		t.Fatalf("expected strict [%s], got %+v", acc.RegisterProxy, cands)
	}

	if _, err := eng.ResolveStrictOriginalProxy(&store.AccountRecord{Email: "none@example.com"}); err == nil {
		t.Fatalf("expected error when account lacks bound original proxy")
	}
}

func TestV161RegBlockedClassificationOrderAndStrictOriginal(t *testing.T) {
	// 1. registrationBlocked must NOT be classified as transient 403 even with localized "something went wrong" detail
	regBlkErr := &MuseError{
		StatusCode: 403,
		ErrorType:  "registrationBlocked",
		Message:    "エラーが発生しました。しばらくしてからもう一度お試しください。",
	}
	if isTransientSomethingWentWrong403(regBlkErr) {
		t.Fatalf("registrationBlocked must not be retried as transient 403")
	}
	generic403 := &MuseError{
		StatusCode: 403,
		ErrorType:  "temporarilyUnavailable",
		Message:    "Something went wrong. Please try again later.",
	}
	if !isTransientSomethingWentWrong403(generic403) {
		t.Fatalf("generic localized 403 should still be treated as transient")
	}

	// 2. session_revoked classification must NOT contain session_invalid
	revCls := ClassifyRegisteredAccount(false, false, "", "session_revoked", "invalid_grant", false, "", "")
	if revCls.Status != StatusDeadCheckpoint || !strings.HasPrefix(revCls.Tag, "DEAD:session_revoked:") ||
		strings.Contains(revCls.Tag, "session_invalid") || strings.Contains(revCls.Label, "session_invalid") {
		t.Fatalf("unexpected revoked classification: %+v", revCls)
	}

	// 3. OrderActivationProxies: round-robin spreading & cooling-down push to tail
	eng := NewEngine(nil)
	proxies := []store.ProxyRecord{
		{ID: 10, URI: "socks5://p1:1080", ExitIP: "198.51.100.10", LatencyMS: 50},
		{ID: 11, URI: "socks5://p2:1080", ExitIP: "198.51.100.11", LatencyMS: 60},
		{ID: 12, URI: "socks5://p3:1080", ExitIP: "198.51.100.12", LatencyMS: 70},
	}
	o1 := eng.OrderActivationProxies(proxies)
	o2 := eng.OrderActivationProxies(proxies)
	if len(o1) != 3 || len(o2) != 3 || o1[0].ID == o2[0].ID {
		t.Fatalf("expected consecutive calls to pick different head IDs, got o1=%d o2=%d", o1[0].ID, o2[0].ID)
	}
	// Mark first returned node as dial-failed -> pushed to tail
	failedID := o2[0].ID
	eng.recordActivationDialFailure(failedID, o2[0].ExitIP, "timeout", nil)
	o3 := eng.OrderActivationProxies(proxies)
	if o3[len(o3)-1].ID != failedID {
		t.Fatalf("expected dial-failed proxy #%d at tail during cooldown, got order [%d, %d, %d]",
			failedID, o3[0].ID, o3[1].ID, o3[2].ID)
	}

	// 4. ResolveStrictOriginalProxy prefers fresh non-blocked DB URI for the same original IP without leaking pool IPs
	st, err := store.Open("sqlite", t.TempDir()+"/ka_strict.db")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	_, _ = st.UpsertProxies([]store.ProxyRecord{
		{URI: "socks5://fresh-same-ip:2080", Protocol: "socks5", ExitIP: "198.51.100.33", Tier: store.TierWaitlistOnly},
		{URI: "socks5://other-act-ip:1080", Protocol: "socks5", ExitIP: "203.0.113.99", Tier: store.TierActivationOnly, LockedActivation: true},
	}, true)
	engDB := NewEngine(st)
	acc := &store.AccountRecord{
		Email:         "fresh@example.com",
		RegisterIP:    "198.51.100.33",
		RegisterProxy: "ovpn://vpn:vpn@198.51.100.33:1194?proto=tcp",
	}
	cands, err := engDB.ResolveStrictOriginalProxy(acc)
	if err != nil {
		t.Fatalf("ResolveStrictOriginalProxy: %v", err)
	}
	if len(cands) != 2 || cands[0] != "socks5://fresh-same-ip:2080" || cands[1] != acc.RegisterProxy {
		t.Fatalf("expected fresh same-IP URI first then stored URI, got %+v", cands)
	}
}

func TestV162OriginalIPDriftGuardAndSetLangRegion(t *testing.T) {
	accPinned := &store.AccountRecord{RegisterIP: "198.51.100.1", ActivationIP: "203.0.113.2"}
	if !matchesAccountOriginalIP(accPinned, "203.0.113.2") || !matchesAccountOriginalIP(accPinned, "198.51.100.1") {
		t.Fatalf("expected original IPs to match")
	}
	if matchesAccountOriginalIP(accPinned, "192.0.2.99") || matchesAccountOriginalIP(accPinned, "") {
		t.Fatalf("expected drifted/empty IP to fail original IP check")
	}
	if !matchesAccountOriginalIP(&store.AccountRecord{}, "192.0.2.99") {
		t.Fatalf("expected account with no recorded IPs to allow initial resolved IP")
	}

	c := &Client{}
	c.SetLangWithRegion("ja-JP", "JP")
	if c.Lang != "ja-JP" || c.Region != "JP" || !strings.Contains(c.AcceptLanguage, "ja-JP") {
		t.Fatalf("unexpected SetLangWithRegion ja-JP/JP: Lang=%q Region=%q AcceptLanguage=%q", c.Lang, c.Region, c.AcceptLanguage)
	}
	c.SetLangWithRegion("en-US", "de")
	if c.Region != "DE" {
		t.Fatalf("expected explicit region DE override for en-US, got %q", c.Region)
	}

	st, err := store.Open("sqlite", t.TempDir()+"/orig_cands.db")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	_, _ = st.UpsertProxies([]store.ProxyRecord{
		{URI: "socks5://healthy-act:1080", Protocol: "socks5", ExitIP: "203.0.113.55", Tier: store.TierActivationOnly, LockedActivation: true},
		{URI: "socks5://blocked-reg:1080", Protocol: "socks5", ExitIP: "198.51.100.77", Tier: store.TierBlacklisted},
		{URI: "socks5://other-act:1080", Protocol: "socks5", ExitIP: "203.0.113.88", Tier: store.TierActivationOnly, LockedActivation: true},
	}, true)
	eng := NewEngine(st)
	acc := &store.AccountRecord{
		Email:           "cands@example.com",
		ActivationIP:    "203.0.113.55",
		ActivationProxy: "ovpn://vpn:vpn@203.0.113.55:1194?proto=tcp",
		RegisterIP:      "198.51.100.77",
		RegisterProxy:   "ovpn://vpn:vpn@198.51.100.77:1194?proto=tcp",
	}
	cands, err := eng.resolveAccountProxyCandidates(acc, 0, true, false)
	if err != nil {
		t.Fatalf("resolveAccountProxyCandidates: %v", err)
	}
	if len(cands) != 4 || cands[0] != "socks5://healthy-act:1080" || cands[1] != acc.ActivationProxy || cands[2] != acc.RegisterProxy || cands[3] != "socks5://blocked-reg:1080" {
		t.Fatalf("unexpected strict original proxy candidate order: %+v", cands)
	}
}

func TestV163SameCountryActivationDailyCapSwapCandidatesAndSplitCK(t *testing.T) {
	st, err := store.Open("sqlite", t.TempDir()+"/v163_ka.db")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	eng := NewEngine(st)

	today := time.Now().Format("2006-01-02")
	_, _ = st.UpsertProxies([]store.ProxyRecord{
		{URI: "socks5://jp-act-full:1080", Protocol: "socks5", ExitIP: "198.51.100.1", CountryCode: "JP", Tier: store.TierActivationOnly, LockedActivation: true, LatencyMS: 20},
		{URI: "socks5://jp-act-ok:1080", Protocol: "socks5", ExitIP: "198.51.100.2", CountryCode: "JP", Tier: store.TierActivationOnly, LockedActivation: true, FraudScore: 0, LatencyMS: 50},
		{URI: "socks5://kr-act-ok:1080", Protocol: "socks5", ExitIP: "198.51.100.3", CountryCode: "KR", Tier: store.TierActivationOnly, LockedActivation: true, FraudScore: 0, LatencyMS: 10},
		{URI: "socks5://kr-wl-low:1080", Protocol: "socks5", ExitIP: "198.51.100.4", CountryCode: "KR", Tier: store.TierWaitlistOnly, FraudScore: 10, LatencyMS: 30},
		{URI: "socks5://kr-blocked:1080", Protocol: "socks5", ExitIP: "198.51.100.5", CountryCode: "KR", Tier: store.TierBlacklisted, FraudScore: 0, LatencyMS: 5},
	}, true)
	for i := 0; i < 3; i++ {
		_, _ = st.IncrementProxyDailyAct(0, "198.51.100.1", today)
	}
	_, _ = st.IncrementProxyDailyAct(0, "198.51.100.2", today)

	// 1. FilterActivationProxies enforces sameCountryOnly + daily cap when cycle cooldown is disabled (0)
	_ = st.SetSetting("ip_cycle_cooldown_min", "0")
	actList, _ := st.ListProxies(store.TierActivationOnly)
	filteredKR, skipCC, skipQ := eng.FilterActivationProxies(actList, "KR", true, 3, today)
	if len(filteredKR) != 1 || filteredKR[0].ExitIP != "198.51.100.3" || skipCC != 1 || skipQ != 1 {
		t.Fatalf("unexpected KR FilterActivationProxies result: len=%d skipCC=%d skipQ=%d list=%+v",
			len(filteredKR), skipCC, skipQ, filteredKR)
	}
	filteredJP, skipCCJP, skipQJP := eng.FilterActivationProxies(actList, "JP", true, 3, today)
	if len(filteredJP) != 1 || filteredJP[0].ExitIP != "198.51.100.2" || skipCCJP != 1 || skipQJP != 1 {
		t.Fatalf("unexpected JP FilterActivationProxies result: len=%d skipCC=%d skipQ=%d list=%+v",
			len(filteredJP), skipCCJP, skipQJP, filteredJP)
	}
	// 1b. With default 31m cycle mode, both recently-activated JP nodes are skipped by cooldown (skipQ=2) while KR remains ready
	_ = st.SetSetting("ip_cycle_cooldown_min", "31")
	filteredKRCyc, skipCCCyc, skipQCyc := eng.FilterActivationProxies(actList, "KR", true, 3, today)
	if len(filteredKRCyc) != 1 || filteredKRCyc[0].ExitIP != "198.51.100.3" || skipCCCyc != 0 || skipQCyc != 2 {
		t.Fatalf("unexpected KR 31m cycle FilterActivationProxies result: len=%d skipCC=%d skipQ=%d",
			len(filteredKRCyc), skipCCCyc, skipQCyc)
	}

	// 2. AccountTargetCountry ignores legacy placeholder US/en-US when real RegisterCountry=KR
	accKR := &store.AccountRecord{
		Email:             "kr_user@example.com",
		Status:            StatusWaitlist,
		RegisterCountry:   "KR",
		RegisterIP:        "198.51.100.99",
		RegisterProxy:     "socks5://kr-orig:1080",
		DeviceInfoJSON:    `{"region":"US","lang":"en-US"}`,
		KeepaliveStatus:   "stopped_proxy",
		ActivationIP:      "198.51.100.99",
		ActivationProxy:   "socks5://kr-orig:1080",
		ActivationCountry: "KR",
	}
	if tc := AccountTargetCountry(accKR, st); tc != "KR" {
		t.Fatalf("expected AccountTargetCountry=KR ignoring US/en-US placeholder, got %q", tc)
	}
	recheckKR, err := eng.ResolveRecheckProxies(accKR, RecheckOptions{UseOriginalIP: false})
	if err != nil || len(recheckKR) != 1 || recheckKR[0].CountryCode != "KR" {
		t.Fatalf("expected ResolveRecheckProxies to pick only KR activation proxy, got %+v err=%v", recheckKR, err)
	}

	// 3. ListSwapProxyCandidates ranks same-country (activation_only then waitlist_only), fewest bound live accounts, excludes blacklisted
	_, _ = st.UpsertAccount(&store.AccountRecord{
		Email:        "bound@example.com",
		Status:       StatusLive,
		ActivationIP: "198.51.100.3",
	})
	idSwapAcc, _ := st.UpsertAccount(&store.AccountRecord{
		Email:             "swap_kr@example.com",
		Status:            StatusLive,
		RegisterCountry:   "KR",
		ActivationCountry: "KR",
		RegisterIP:        "198.51.100.88",
		ActivationIP:      "198.51.100.88",
		ActivationProxy:   "socks5://old-dead:1080",
		KeepaliveEnabled:  false,
		KeepaliveStatus:   "stopped_proxy",
	})
	swapAcc, _ := st.GetAccountByID(idSwapAcc)
	tc, swapSame, sameCnt, otherCnt, err := eng.ListSwapProxyCandidates(swapAcc, false)
	if err != nil || tc != "KR" || sameCnt != 2 || otherCnt != 2 || len(swapSame) != 2 {
		t.Fatalf("unexpected ListSwapProxyCandidates: tc=%q same=%d other=%d len=%d err=%v", tc, sameCnt, otherCnt, len(swapSame), err)
	}
	for _, c := range swapSame {
		if c.ExitIP == "198.51.100.5" {
			t.Fatalf("blacklisted IP leaked into swap candidates: %+v", c)
		}
	}

	// Default global keepalive_enabled=true sets swapped live account keepalive_enabled=true,
	// whereas manual-only mode (keepalive_enabled=false) keeps idle/enabled=false.
	if _, err := eng.SwapAccountOriginalProxy(context.Background(), idSwapAcc, SwapProxyOptions{
		Mode:      "manual",
		ProxyURI:  "socks5://198.51.100.2:1080",
		ExitIP:    "198.51.100.2",
		SkipProbe: true,
	}); err == nil || !strings.Contains(err.Error(), "跨国") {
		t.Fatalf("expected cross-country manual swap rejection, got err=%v", err)
	}
	if _, err := eng.SwapAccountOriginalProxy(context.Background(), idSwapAcc, SwapProxyOptions{
		Mode:      "manual",
		ProxyURI:  "socks5://kr-blocked:1080",
		ExitIP:    "198.51.100.5",
		SkipProbe: true,
	}); err == nil || !strings.Contains(err.Error(), "黑名单") {
		t.Fatalf("expected blacklisted IP swap rejection, got err=%v", err)
	}
	_ = st.SetSetting("keepalive_enabled", "false")
	swRes, err := eng.SwapAccountOriginalProxy(context.Background(), idSwapAcc, SwapProxyOptions{
		Mode:      "manual",
		ProxyURI:  "socks5://kr-wl-low:1080",
		ExitIP:    "198.51.100.4",
		SkipProbe: true,
	})
	if err != nil {
		t.Fatalf("expected same-country manual swap to succeed, got %v", err)
	}
	if swRes.ExitIP != "198.51.100.4" || swRes.NewCountry != "KR" || swRes.KeepaliveEnabled || swRes.KeepaliveStatus != "idle" {
		t.Fatalf("unexpected SwapProxyResult (should keep manual mode idle, enabled=false): %+v", swRes)
	}
	_ = st.SetSetting("keepalive_enabled", "true")
	swResAuto, err := eng.SwapAccountOriginalProxy(context.Background(), idSwapAcc, SwapProxyOptions{
		Mode:      "manual",
		ProxyURI:  "socks5://kr-wl-low:1080",
		ExitIP:    "198.51.100.4",
		SkipProbe: true,
	})
	if err != nil || !swResAuto.KeepaliveEnabled || swResAuto.KeepaliveStatus != "idle" {
		t.Fatalf("expected auto mode swap to enable keepalive, got %+v err=%v", swResAuto, err)
	}

	// 4. SyncWebCookiesWithOptions(SilentOnly: true) refuses pure iOS / bare-datr account without dialing any proxy
	idPureIOS, _ := st.UpsertAccount(&store.AccountRecord{
		Email:         "pure_ios@example.com",
		Status:        StatusLive,
		RegisterIP:    "198.51.100.2",
		RegisterProxy: "socks5://198.51.100.2:1080",
		Cookies:       "datr=onlydatr; ps_n=1",
		MobileSession: `{"platform":"ios","frl_access_token":"frl1"}`,
	})
	if _, err := eng.SyncWebCookiesWithOptions(context.Background(), idPureIOS, SyncWebOptions{
		UseOriginalIP: true,
		SilentOnly:    true,
	}); err == nil || !strings.Contains(err.Error(), "免登续签") {
		t.Fatalf("expected SilentOnly rejection for bare-datr account, got %v", err)
	}

	// 5. SyncMobileSession defaults UseOriginalIP=true and refuses missing original proxy instead of leaking activation_only pool
	if _, err := eng.SyncMobileSession(context.Background(), boundNoProxyAccount(t, st), 0, nil); err == nil || !strings.Contains(err.Error(), "未记录原代理") {
		t.Fatalf("expected SyncMobileSession strict original IP failure when no original proxy bound, got %v", err)
	}
}

func boundNoProxyAccount(t *testing.T, st *store.Store) int64 {
	t.Helper()
	id, err := st.UpsertAccount(&store.AccountRecord{
		Email:  "noorig_ios@example.com",
		Status: StatusLive,
	})
	if err != nil {
		t.Fatalf("UpsertAccount: %v", err)
	}
	return id
}

func TestV1658NodeErrSummaryAndLeaseVMFallback(t *testing.T) {
	rawErr := "dial_gateway: websocket dial wss://hatch.metaaivm.com/v1/noise?app_id=1831149514895559&vm_id=abc&auth_token=supersecret&notary_token=xyz: HTTP 502 Bad Gateway"
	got := summarizeKeepaliveNodeErr(rawErr)
	if strings.Contains(got, "supersecret") || !strings.Contains(got, "HTTP 502 Bad Gateway") {
		t.Fatalf("unexpected summarized node err: %q", got)
	}

	leasedCalls := 0
	fetchCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/hatch/fetch_vms", "/fetch_vms":
			fetchCalls++
			if fetchCalls == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"vms": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vms": []any{map[string]any{
					"vm_id":         "vm-leased-1234",
					"vm_state":      "RUNNING",
					"vm_ws_url":     "wss://hatch.metaaivm.com/v1/noise",
					"vm_auth_token": "tok-1",
				}},
			})
		case "/hatch/lease_vm", "/lease_vm":
			leasedCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"vm_id": "vm-leased-1234", "vm_state": "RUNNING"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mc, err := NewStefiMobileClientFromSession(context.Background(), MobileSession{
		Platform:        ClientModeWindows,
		BaseURL:         srv.URL,
		AbraAccessToken: "ABRA_TEST",
	}, "", "", "auto", 10)
	if err != nil {
		t.Fatalf("NewStefiMobileClientFromSession: %v", err)
	}
	defer mc.Close()

	info, err := ResolveAndWakeVMWithCached(context.Background(), mc, nil)
	if err != nil || info == nil || info.VMID != "vm-leased-1234" || leasedCalls != 1 || fetchCalls < 2 {
		t.Fatalf("expected LeaseVM fallback success, info=%+v leasedCalls=%d fetchCalls=%d err=%v", info, leasedCalls, fetchCalls, err)
	}
}

func TestV1658WindowsEmbedAuthCheckProbeSemantics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/check":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "access_token": "web_ok"})
		case "/api/session":
			t.Errorf("unexpected GET /api/session when vmID is already known")
		case "/api/falco":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	defer srv.Close()

	wc, err := NewClient(context.Background(), "", "chrome_154", "auto", 10)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer wc.Close()
	wc.WindowsWebView = true
	wc.apiBaseURL = srv.URL

	bootRes := wc.RunWindowsEmbedBootstrap("sid-1", "vm-known-1", time.Now().UnixMilli(), nil)
	if bootRes.SessionStatus != 0 || bootRes.AuthCheckStatus != 200 {
		t.Fatalf("unexpected bootRes: %+v", bootRes)
	}
	sc := bootRes.SessionStatus
	if sc == 0 && bootRes.AuthCheckStatus > 0 {
		sc = bootRes.AuthCheckStatus
	}
	sessOK := bootRes.SessionStatus == 200 || bootRes.AuthCheckStatus == 200
	if sc != 200 || !sessOK {
		t.Fatalf("expected sc=200 sessOK=true for known-VM Windows probe, got sc=%d sessOK=%v", sc, sessOK)
	}
}
