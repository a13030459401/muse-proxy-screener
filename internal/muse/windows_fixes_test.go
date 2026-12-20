package muse

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"muse-go/internal/store"
)

func TestTOSVersionHelpersAndActivationCooling(t *testing.T) {
	if !isTOSVersionMismatchErr(&MuseError{StatusCode: 409, ErrorType: "tosContentVersionMismatch", Message: "mismatch"}) {
		t.Fatalf("expected 409 tosContentVersionMismatch to match")
	}
	if isTOSVersionMismatchErr(&MuseError{StatusCode: 403, ErrorType: "registrationBlocked", Message: "blocked"}) {
		t.Fatalf("did not expect registrationBlocked to match")
	}
	if got := extractTOSContentVersion(map[string]any{"tos": map[string]any{"content_version": "ntm_create_account:v9"}}); got != "ntm_create_account:v9" {
		t.Fatalf("unexpected nested tos version: %q", got)
	}
	if got := extractTOSContentVersion(map[string]any{"error": map[string]any{"expected_tos_content_version": "ntm_create_account:v10"}}); got != "ntm_create_account:v10" {
		t.Fatalf("unexpected error expected tos version: %q", got)
	}
	if got := extractTOSContentVersion(map[string]any{"tos": map[string]any{"content_version": "ntp_welcome:ignored"}}); got != "" {
		t.Fatalf("expected ntp_welcome:* ignored, got %q", got)
	}

	eng := &Engine{}
	if eng.isActivationCooling(999) {
		t.Fatalf("expected proxy 999 not cooling initially")
	}
	eng.recordActivationDialFailure(999, "1.2.3.4", "timeout", nil)
	if !eng.isActivationCooling(999) {
		t.Fatalf("expected proxy 999 cooling after dial failure")
	}
	eng.clearActivationDialFailure(999)
	if eng.isActivationCooling(999) {
		t.Fatalf("expected proxy 999 cleared after success")
	}
}

func TestWindowsAuthPayloadsMatchOfficialDLL(t *testing.T) {
	c, err := NewStefiMobileClient(context.Background(), ClientModeWindows, "", "", "ko-KR", 15, StefiHatchBase)
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer c.Close()
	c.Region = "KR"
	c.AuthState = "auth_st_win"
	c.CompletionHandle = "cmp_win"
	c.TOSVersion = "ntm_create_account:default_v1_meta_account_v3+docs_v2"

	captured := map[string]map[string]any{}
	c.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		m := map[string]any{}
		if len(body) > 0 {
			if err := json.Unmarshal(body, &m); err != nil {
				t.Fatalf("unmarshal %s: %v", step, err)
			}
		}
		captured[step] = m
		switch {
		case strings.HasSuffix(targetURL, "/auth/send_otp"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"auth_state":"auth_st_win"}`)}, nil
		case strings.HasSuffix(targetURL, "/auth/confirm_otp"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"completion_handle":"cmp_win"}`)}, nil
		case strings.HasSuffix(targetURL, "/auth/register_completion"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"abra_access_token":"t","frl_access_token":"f","frl_account_id":"1"}`)}, nil
		default:
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		}
	}

	if _, err := c.SendOTPWithSource("win@example.com", "", ""); err != nil {
		t.Fatalf("SendOTPWithSource: %v", err)
	}
	if _, err := c.ConfirmOTP("123456"); err != nil {
		t.Fatalf("ConfirmOTP: %v", err)
	}
	if _, err := c.RegisterCompletion("1995-05-05", "지민", "김", "", "", ""); err != nil {
		t.Fatalf("RegisterCompletion: %v", err)
	}

	sendBody := captured["auth/send_otp"]
	if sendBody["region"] != "KR" {
		t.Fatalf("expected send_otp region=KR, got %v", sendBody["region"])
	}
	if _, has := sendBody["supported_landing_presentations"]; !has {
		t.Fatalf("expected send_otp supported_landing_presentations")
	}
	for _, forbidden := range []string{"device_id", "waterfall_id", "supports_meta_two_factor", "supports_xapp_two_factor_ntp_upsell", "supports_ntp_upsell_account_choice"} {
		if _, has := sendBody[forbidden]; has {
			t.Fatalf("unexpected send_otp field %s for windows: %v", forbidden, sendBody)
		}
	}

	confirmBody := captured["auth/confirm_otp"]
	for _, reqKey := range []string{"supported_disclosure_presentations", "supported_ntp_upsell_disclosure_presentations"} {
		vals, ok := confirmBody[reqKey].([]any)
		if !ok || len(vals) != 2 || vals[0] != "dedicated_prose_screen" || vals[1] != "itemized_consent_screen" {
			t.Fatalf("unexpected confirm_otp %s: %#v", reqKey, confirmBody[reqKey])
		}
	}
	for _, forbidden := range []string{"device_id", "waterfall_id"} {
		if _, has := confirmBody[forbidden]; has {
			t.Fatalf("unexpected confirm_otp field %s for windows", forbidden)
		}
	}

	regBody := captured["auth/register_completion"]
	if regBody["region"] != "KR" {
		t.Fatalf("expected register_completion region=KR, got %v", regBody["region"])
	}
	for _, forbidden := range []string{"device_id", "waterfall_id"} {
		if _, has := regBody[forbidden]; has {
			t.Fatalf("unexpected register_completion field %s for windows", forbidden)
		}
	}
}

func TestIsEmailAlreadyInUseErr(t *testing.T) {
	if !isEmailAlreadyInUseErr(&MuseError{StatusCode: 409, ErrorType: "emailAlreadyInUse", Message: "in use"}) {
		t.Fatalf("expected 409 emailAlreadyInUse to match")
	}
	if !isEmailAlreadyInUseErr(&MuseError{StatusCode: 409, Message: "The email address is already in use by an account."}) {
		t.Fatalf("expected message fallback to match")
	}
	if isEmailAlreadyInUseErr(&MuseError{StatusCode: 409, ErrorType: "tosContentVersionMismatch", Message: "mismatch"}) {
		t.Fatalf("did not expect tosContentVersionMismatch to match")
	}
	if isEmailAlreadyInUseErr(nil) {
		t.Fatalf("did not expect nil to match")
	}
}

func TestOrderActivationProxiesPrefersCleanAndCoolingMsg(t *testing.T) {
	eng := &Engine{}
	ordered := eng.OrderActivationProxies([]store.ProxyRecord{
		{ID: 1, ExitIP: "1.1.1.1", LastError: "dial tcp i/o timeout", LatencyMS: 100},
		{ID: 2, ExitIP: "2.2.2.2", LastError: "", LatencyMS: 800, RegSuccessCount: 5},
		{ID: 3, ExitIP: "3.3.3.3", LastError: "", LatencyMS: 300},
	})
	if len(ordered) != 3 || ordered[0].ID != 3 || ordered[1].ID != 2 || ordered[2].ID != 1 {
		t.Fatalf("expected clean proxies before errored proxy [3,2,1], got [%d,%d,%d]", ordered[0].ID, ordered[1].ID, ordered[2].ID)
	}

	st, err := store.Open("sqlite", filepath.Join(t.TempDir(), "recheck.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.UpsertProxies([]store.ProxyRecord{{
		URI:         "ovpn://9.9.9.9:1194",
		Protocol:    "ovpn",
		ExitIP:      "9.9.9.9",
		CountryCode: "KR",
		Tier:        store.TierActivationOnly,
	}}, true); err != nil {
		t.Fatalf("upsert proxy: %v", err)
	}
	pList, _ := st.ListProxies(store.TierActivationOnly)
	_, _ = st.IncrementProxyDailyAct(pList[0].ID, pList[0].ExitIP, time.Now().Format("2006-01-02"))
	eng2 := &Engine{Store: st}
	acc := &store.AccountRecord{Email: "wl@example.com", RegisterCountry: "KR"}
	if _, err := eng2.ResolveRecheckProxies(acc, RecheckOptions{}); err == nil || !strings.Contains(err.Error(), "跳过冷却中(<31m)=1") {
		t.Fatalf("expected cooling message, got %v", err)
	}
	_ = st.SetSetting("ip_cycle_cooldown_min", "0")
	_ = st.SetSetting("activation_daily_ip_limit", "1")
	if _, err := eng2.ResolveRecheckProxies(acc, RecheckOptions{}); err == nil || !strings.Contains(err.Error(), "跳过今日满额=1") {
		t.Fatalf("expected daily quota message, got %v", err)
	}
}
