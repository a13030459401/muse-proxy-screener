package muse

import (
	"context"
	"strings"
	"testing"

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
