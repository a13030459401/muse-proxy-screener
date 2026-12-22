package muse

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	http "github.com/bogdanfinn/fhttp"
	"golang.org/x/crypto/nacl/box"
	"muse-go/internal/store"
)

func TestNormalizeClientModeAndUserAgents(t *testing.T) {
	if got := NormalizeClientMode(""); got != ClientModeIOS {
		t.Fatalf("empty mode should default to ios, got %s", got)
	}
	if got := NormalizeClientMode("android"); got != ClientModeAndroid {
		t.Fatalf("expected android, got %s", got)
	}
	if got := NormalizeClientMode("web"); got != ClientModeWeb {
		t.Fatalf("expected web, got %s", got)
	}
	if got := NormalizeClientMode("ios"); got != ClientModeIOS {
		t.Fatalf("expected ios, got %s", got)
	}
	if got := NormalizeClientMode("ios_safari"); got != ClientModeIOSSafari {
		t.Fatalf("expected ios_safari, got %s", got)
	}

	uaAndroid := BuildAndroidUserAgent("ja", nil)
	if !strings.Contains(uaAndroid, "FBAN/AuraForAndroid") || !strings.Contains(uaAndroid, "FBLC/ja_JP") || strings.Contains(uaAndroid, ":null") || strings.Contains(uaAndroid, "FB_FW/1") {
		t.Fatalf("unexpected android UA: %s", uaAndroid)
	}
	uaIOS := BuildIOSUserAgent("en-US", nil)
	if !strings.Contains(uaIOS, "FBAN/HatchForiOS") || !strings.Contains(uaIOS, "FBSN/iOS") || !strings.Contains(uaIOS, "FBAV/"+IOSAppVersion) || !strings.Contains(uaIOS, "FBBV/"+IOSBuildNumber) {
		t.Fatalf("unexpected ios UA: %s", uaIOS)
	}
}

func TestStefiMobileClientFullFlow(t *testing.T) {
	pub, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	pubHex := hex.EncodeToString(pub[:])

	c, err := NewStefiMobileClient(context.Background(), ClientModeAndroid, "", "", "ja", 15, StefiHatchBase)
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer c.Close()

	var seenURLs []string
	var lastRegBody map[string]any
	c.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		seenURLs = append(seenURLs, targetURL)
		switch {
		case strings.HasSuffix(targetURL, "/auth/start"):
			if auth {
				t.Fatalf("auth/start must not send Authorization header")
			}
			return &rawResp{StatusCode: 201, Body: []byte(`{"access_token":"TEMP_TOK","id_for_aymh":"aymh_1","password_encryption":{"key_id":37,"public_key":"` + pubHex + `"},"tos":{"content_version":"ntp_welcome:hatch_v5_f2_muse+docs_v2"}}`)}, nil
		case strings.HasSuffix(targetURL, "/auth/send_otp"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"auth_state":"st_1","flow":"register"}`)}, nil
		case strings.HasSuffix(targetURL, "/auth/confirm_otp"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"completion_handle":"cmp_1","requires_name":true}`)}, nil
		case strings.HasSuffix(targetURL, "/auth/register_completion"):
			_ = json.Unmarshal(body, &lastRegBody)
			return &rawResp{StatusCode: 200, Body: []byte(`{"abra_access_token":"ABRA_TOK","abra_user_id":"1001","frl_access_token":"FRL_TOK","frl_account_id":"2002"}`)}, nil
		case strings.HasSuffix(targetURL, "/tos_status"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"has_accepted_tos":false,"disclosure_text":"Agree","disclosure_version":"HATCH_ANDROID_v1"}`)}, nil
		case strings.HasSuffix(targetURL, "/accept_tos"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"success":true}`)}, nil
		case strings.HasSuffix(targetURL, "/waitlist/join"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"success":true,"status":"waitlisted"}`)}, nil
		case strings.HasSuffix(targetURL, "/invite_code/redeem"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"success":true,"redemptionStatus":"already_redeemed"}`)}, nil
		case strings.HasSuffix(targetURL, "/invite_code/generate"):
			return &rawResp{StatusCode: 200, Body: []byte(`{"code":"AND999"}`)}, nil
		default:
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		}
	}

	if _, err := c.Start(""); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if _, err := c.SendOTP("u@example.com", ""); err != nil {
		t.Fatalf("SendOTP: %v", err)
	}
	if _, err := c.ConfirmOTP("123456"); err != nil {
		t.Fatalf("ConfirmOTP: %v", err)
	}
	if _, err := c.RegisterCompletion("1995-05-05", "蓮", "佐藤", "", "TestPassword!1", ""); err != nil {
		t.Fatalf("RegisterCompletion: %v", err)
	}
	if c.AccessToken != "ABRA_TOK" || c.FRLAccountID != "2002" {
		t.Fatalf("unexpected tokens: access=%s frl_id=%s", c.AccessToken, c.FRLAccountID)
	}
	if pwd, _ := lastRegBody["password"].(string); !strings.HasPrefix(pwd, "#PWD_ENC:5:") {
		t.Fatalf("expected #PWD_ENC:5 password envelope, got %q", pwd)
	}
	if _, err := c.TOSStatus(); err != nil {
		t.Fatalf("TOSStatus: %v", err)
	}
	if _, err := c.AcceptTOS("", ""); err != nil {
		t.Fatalf("AcceptTOS: %v", err)
	}
	okWL, stWL, _, err := c.JoinWaitlist("")
	if err != nil || !okWL || stWL != "waitlisted" {
		t.Fatalf("JoinWaitlist unexpected: ok=%v st=%s err=%v", okWL, stWL, err)
	}
	okRD, reasonRD, err := c.Redeem("INV123")
	if err != nil || okRD || reasonRD != "already_redeemed" {
		t.Fatalf("expected already_redeemed blocked, got ok=%v reason=%s err=%v", okRD, reasonRD, err)
	}
	own, err := c.ScratchCode()
	if err != nil || own != "AND999" {
		t.Fatalf("ScratchCode: got %q err=%v", own, err)
	}
	if seenURLs[0] != "https://hatch-api.meta.ai/hatch/auth/start" {
		t.Fatalf("unexpected start URL: %s", seenURLs[0])
	}

	// Verify api.muse.ai URL mapping strips duplicate /hatch prefix
	c.BaseURL = StefiAPIBase
	if got := c.buildURL("/hatch/auth/start"); got != "https://api.muse.ai/auth/start" {
		t.Fatalf("unexpected api.muse.ai URL: %s", got)
	}
}

func TestMobileSessionSerializationAndDeadSignals(t *testing.T) {
	sess := MobileSession{
		Platform:        ClientModeAndroid,
		BaseURL:         StefiHatchBase,
		DeviceID:        "dev-1",
		FamilyDeviceID:  "fam-1",
		IDForAYMH:       "aymh-1",
		AbraAccessToken: "ABRA_TOK_1",
		AbraUserID:      "u-1",
		FRLAccessToken:  "FRL_TOK_1",
		FRLAccountID:    "frl-1",
	}
	raw := MarshalMobileSession(sess)
	if raw == "" {
		t.Fatal("expected non-empty MarshalMobileSession")
	}
	parsed, err := ParseMobileSession(raw)
	if err != nil {
		t.Fatalf("ParseMobileSession: %v", err)
	}
	if parsed.AbraAccessToken != "ABRA_TOK_1" || parsed.DeviceID != "dev-1" || parsed.FRLAccountID != "frl-1" {
		t.Fatalf("unexpected parsed session: %+v", parsed)
	}

	if _, err := ParseMobileSession(`{"platform":"android"}`); err == nil {
		t.Fatal("expected error when abra_access_token is missing")
	}

	chkType, chkReason, ageReq := detectMobileDeadSignals(
		map[string]any{"type": "checkpointRequired", "reason": "risk"},
		&rawResp{StatusCode: 403, Body: []byte(`{"error":"age_verification_required"}`)},
		nil,
	)
	if chkType != "checkpointRequired" || chkReason != "risk" || !ageReq {
		t.Fatalf("unexpected dead signals: chkType=%q chkReason=%q ageReq=%v", chkType, chkReason, ageReq)
	}
}

func TestIOSSafariHeadersAndDynamicPoolEvictID(t *testing.T) {
	c := &Client{Profile: "safari18_0_ios", AcceptLanguage: "ja-JP,ja;q=0.9"}
	req, err := http.NewRequest("POST", "https://muse.ai/api/auth/native/start", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	c.applyChromeHeaders(req, map[string]string{"accept": "*/*"})
	if ua := req.Header.Get("user-agent"); !strings.Contains(ua, "iPhone") || !strings.Contains(ua, "Safari/") {
		t.Fatalf("expected iPhone Safari UA for safari18_0_ios, got %q", ua)
	}
	if secCH := req.Header.Get("sec-ch-ua"); secCH != "" {
		t.Fatalf("expected empty sec-ch-ua for iOS Safari, got %q", secCH)
	}

	pool := NewDynamicProxyPool([]store.ProxyRecord{
		{ID: 10, URI: "ovpn://1.1.1.1:995", ExitIP: "1.1.1.1"},
		{ID: 11, URI: "sstp://2.2.2.2:443", ExitIP: "2.2.2.2"},
	}, nil)
	if !pool.EvictID(10) {
		t.Fatal("expected EvictID(10) to return true")
	}
	if pool.Len() != 1 {
		t.Fatalf("expected pool Len=1 after EvictID, got %d", pool.Len())
	}
	picked, ok, _ := pool.Pick(nil)
	if !ok || picked.ID != 11 {
		t.Fatalf("expected remaining proxy #11, got ok=%v id=%d", ok, picked.ID)
	}
}

func TestMobileSessionTokenAndLoginUpgrade(t *testing.T) {
	c1, err := NewStefiMobileClient(context.Background(), ClientModeAndroid, "", "", "ja", 15, "")
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer c1.Close()
	c1.AbraAccessToken = "ABRA_LIVE_123"
	c1.AccessToken = "ABRA_LIVE_123"
	c1.FRLAccessToken = "FRL_123"
	c1.FRLAccountID = "88888"
	c1.RefreshToken = "REF_123"

	tok := c1.ExportSessionToken()
	if !strings.HasPrefix(tok, "MOBILE_SESSION=") {
		t.Fatalf("unexpected token: %s", tok)
	}
	merged := MergeMobileSessionIntoCookies("datr=abc; hatch_sess=xyz", tok)
	if !strings.Contains(merged, "hatch_sess=xyz") || !strings.Contains(merged, "MOBILE_SESSION=") {
		t.Fatalf("unexpected merged cookies: %s", merged)
	}
	parsed, err := ParseMobileSession(merged)
	if err != nil {
		t.Fatalf("ParseMobileSession(merged): %v", err)
	}
	if parsed.AbraAccessToken != "ABRA_LIVE_123" || parsed.FRLAccountID != "88888" || parsed.RefreshToken != "REF_123" {
		t.Fatalf("unexpected restored session: %+v", parsed)
	}

	// LoginForMobileSession (OTP + account_selection_required)
	c2, err := NewStefiMobileClient(context.Background(), ClientModeAndroid, "", "", "ja", 15, "")
	if err != nil {
		t.Fatalf("NewStefiMobileClient c2: %v", err)
	}
	defer c2.Close()

	var steps []string
	c2.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		steps = append(steps, step)
		var out map[string]any
		status := 200
		switch step {
		case "auth/start":
			status = 201
			out = map[string]any{"access_token": "TEMP_T", "id_for_aymh": "ay1"}
		case "auth/send_otp":
			out = map[string]any{"auth_state": "st_login", "password_login_available": false}
		case "auth/confirm_otp":
			out = map[string]any{
				"account_selection_required": true,
				"selection_state":            "sel_1",
				"accounts":                   []map[string]any{{"account_ref": "ref_001"}},
			}
		case "auth/select_account":
			out = map[string]any{
				"abra_access_token": "ABRA_UPGRADED",
				"frl_access_token":  "FRL_UPGRADED",
				"frl_account_id":    "77777",
				"refresh_token":     "REF_UPGRADED",
			}
		default:
			out = map[string]any{}
		}
		b, _ := json.Marshal(out)
		return &rawResp{StatusCode: status, Body: b}, nil
	}
	upSess, err := c2.LoginForMobileSession("chloe248810@5251314.xyz", "", func() (string, error) {
		return "123456", nil
	}, "")
	if err != nil {
		t.Fatalf("LoginForMobileSession: %v", err)
	}
	if upSess.AbraAccessToken != "ABRA_UPGRADED" || upSess.RefreshToken != "REF_UPGRADED" || upSess.FRLAccountID != "77777" {
		t.Fatalf("unexpected upgraded session: %+v", upSess)
	}
	if len(steps) != 4 {
		t.Fatalf("expected 4 login steps, got %v", steps)
	}

	// Verify parseRedeemResponse surfaces Stefi detail & ScratchCode surfaces non-200 error
	okRD, reasonRD := parseRedeemResponse(400, []byte(`{"detail":"Invite code already used or invalid"}`))
	if okRD || !strings.Contains(reasonRD, "Invite code already used") {
		t.Fatalf("expected detail surfaced in parseRedeemResponse, got ok=%v reason=%q", okRD, reasonRD)
	}
	c2.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		return &rawResp{StatusCode: 400, Body: []byte(`{"detail":"not eligible yet"}`)}, nil
	}
	if _, scErr := c2.ScratchCode(); scErr == nil || !strings.Contains(scErr.Error(), "not eligible yet") {
		t.Fatalf("expected ScratchCode error detail on non-200, got %v", scErr)
	}
	ac := NewAccountCenterClient(&Client{AccountID: "123"})
	if ac.DeviceID != "device_id_fetch_datr" {
		t.Fatalf("expected AccountCenter DeviceID=device_id_fetch_datr, got %q", ac.DeviceID)
	}
}

func TestMobileWaitlistAndCCVNotFalselyMarkedLive(t *testing.T) {
	c, err := NewStefiMobileClient(context.Background(), ClientModeAndroid, "", "", "ja", 15, "")
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer c.Close()

	// Real-world Stefi response: GET /invite returns 200 {"invite_state":"eligible","code":null}
	// even when activation_statuses says waitlisted + ccv_required + has_completed_hatch_activation=false.
	var redeemCalled, scratchCalled bool
	c.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		switch step {
		case "activation_statuses":
			return &rawResp{StatusCode: 200, Body: []byte(`{
				"has_hatch_access": true,
				"has_completed_hatch_activation": false,
				"has_provisioned_vm": false,
				"ccv_status": "ccv_required",
				"waitlist_status": "waitlisted",
				"age_verification_methods": ["CREDIT_CARD", "FACEBOOK"]
			}`)}, nil
		case "tos_status":
			return &rawResp{StatusCode: 200, Body: []byte(`{"has_accepted_tos":true}`)}, nil
		case "accept_tos":
			return &rawResp{StatusCode: 200, Body: []byte(`{"success":true}`)}, nil
		case "invite":
			return &rawResp{StatusCode: 200, Body: []byte(`{"invite_state":"eligible","code":null}`)}, nil
		case "invite_code/redeem":
			redeemCalled = true
			return &rawResp{StatusCode: 400, Body: []byte(`{"type":"inviteCodeInvalid"}`)}, nil
		case "invite_code/generate":
			scratchCalled = true
			return &rawResp{StatusCode: 403, Body: []byte(`{"title":"You don't have access yet"}`)}, nil
		default:
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		}
	}

	if c.IsLive() {
		t.Fatal("expected IsLive()=false when activation_statuses reports ccv_required/waitlisted/has_completed_hatch_activation=false")
	}
	actRes := c.ActivateAndRedeem("2OMYBJ")
	if actRes.Live {
		t.Fatalf("expected ActivateAndRedeem.Live=false, got true: %+v", actRes)
	}
	if redeemCalled || scratchCalled {
		t.Fatalf("must not redeem or scratch when not live: redeem=%v scratch=%v", redeemCalled, scratchCalled)
	}

	actMap, _ := c.ActivationStatuses()
	chkType, chkReason, ageReq := detectMobileDeadSignals(actMap, nil, nil)
	if !ageReq || chkReason != "ccv_required" || chkType != "" {
		t.Fatalf("expected ageReq=true chkReason=ccv_required, got type=%q reason=%q ageReq=%v", chkType, chkReason, ageReq)
	}

	// Ensure static schema key age_verification_methods alone does NOT trigger ageRequired when ccv_status=not_required.
	_, _, ageFalse := detectMobileDeadSignals(map[string]any{
		"has_completed_hatch_activation": true,
		"ccv_status":                     "not_required",
		"age_verification_methods":       []string{"CREDIT_CARD"},
	}, nil, nil)
	if ageFalse {
		t.Fatal("expected ageRequired=false when ccv_status=not_required and only schema key age_verification_methods is present")
	}
}

func TestIOSProtocolHeadersPreWakeAndPasswordless(t *testing.T) {
	pub, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	pubHex := hex.EncodeToString(pub[:])

	mc, err := NewStefiMobileClient(context.Background(), "", "", "", "ja", 15, StefiHatchBase)
	if err != nil {
		t.Fatalf("NewStefiMobileClient default: %v", err)
	}
	defer mc.Close()
	if mc.Platform != ClientModeIOS || mc.Profile != "safari260_ios" {
		t.Fatalf("expected default ios / safari260_ios, got plat=%s fp=%s", mc.Platform, mc.Profile)
	}
	if mc.AcceptLanguage != "ja-JP" || mc.Region != "JP" {
		t.Fatalf("expected BCP-47 ja-JP / region JP, got %q / %q", mc.AcceptLanguage, mc.Region)
	}

	authHdrs := mc.buildHeadersWithOpts(false, true, false, nil)
	if _, hasAL := authHdrs["Accept-Language"]; hasAL {
		t.Fatalf("expected no Accept-Language header on /auth/* request")
	}
	if authHdrs["X-FB-Device-ID"] != strings.ToLower(mc.DeviceID) {
		t.Fatalf("expected lowercase X-FB-Device-ID, got %q", authHdrs["X-FB-Device-ID"])
	}
	if authHdrs["X-FB-Family-Device-Id"] != strings.ToUpper(mc.FamilyDeviceID) {
		t.Fatalf("expected uppercase X-FB-Family-Device-Id, got %q", authHdrs["X-FB-Family-Device-Id"])
	}
	if authHdrs["X-FB-HTTP-Engine"] != "Tigon/NSURL" || authHdrs["X-FB-Friendly-Name"] != "hatch_api" || authHdrs["X-Hatch-Region-Hint"] != "JP" {
		t.Fatalf("unexpected iOS headers: %+v", authHdrs)
	}

	// Verify ParseMobileSession defaults platform to ios when omitted
	rawNoPlat, _ := json.Marshal(map[string]any{"abra_access_token": "TOK_X"})
	parsedNoPlat, err := ParseMobileSession(string(rawNoPlat))
	if err != nil || parsedNoPlat.Platform != ClientModeIOS {
		t.Fatalf("expected ParseMobileSession default platform ios, got %+v err=%v", parsedNoPlat, err)
	}

	// Verify ActivateAndRedeem runs pre-wake WakeVM when has_hatch_access=false -> becomes live
	actCalls := 0
	var redeemBody map[string]any
	mc.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		switch step {
		case "auth/start":
			return &rawResp{StatusCode: 201, Body: []byte(`{"access_token":"TEMP","password_encryption":{"key_id":7,"public_key":"` + pubHex + `"},"tos":{"content_version":"ntp_welcome:should_ignore"}}`)}, nil
		case "activation_statuses":
			actCalls++
			if actCalls == 1 {
				return &rawResp{StatusCode: 200, Body: []byte(`{"has_hatch_access":false,"waitlist_available":true,"ccv_status":"not_required"}`)}, nil
			}
			return &rawResp{StatusCode: 200, Body: []byte(`{"has_hatch_access":true,"has_completed_hatch_activation":true,"ccv_status":"not_required"}`)}, nil
		case "fetch_vms":
			return &rawResp{StatusCode: 200, Body: []byte(`{"vms":[{"vm_id":"vm_12345678"}]}`)}, nil
		case "vm/wake":
			return &rawResp{StatusCode: 200, Body: []byte(`{"ok":true}`)}, nil
		case "tos_status":
			return &rawResp{StatusCode: 200, Body: []byte(`{"has_accepted_tos":true}`)}, nil
		case "accept_tos":
			return &rawResp{StatusCode: 200, Body: []byte(`{"success":true}`)}, nil
		case "invite":
			return &rawResp{StatusCode: 200, Body: []byte(`{"invite_state":"eligible"}`)}, nil
		case "invite_code/redeem":
			_ = json.Unmarshal(body, &redeemBody)
			return &rawResp{StatusCode: 200, Body: []byte(`{"success":true,"redemptionStatus":"redeemed"}`)}, nil
		case "invite_code/generate":
			return &rawResp{StatusCode: 200, Body: []byte(`{"code":"IOS888"}`)}, nil
		case "get_accounts_center_cookie":
			return &rawResp{StatusCode: 200, Body: []byte(`{"session_cookie":"FS_COOKIE_123"}`)}, nil
		default:
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		}
	}
	if _, err := mc.Start(""); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if mc.TOSVersion != DefaultMobileTOSVersion {
		t.Fatalf("expected ntp_welcome:* ignored keeping %q, got %q", DefaultMobileTOSVersion, mc.TOSVersion)
	}
	actRes := mc.ActivateAndRedeem("INV_IOS")
	if !actRes.Live || !actRes.PreWakeAttempted || actRes.VMID != "vm_12345678" || !actRes.RedeemOK || actRes.OwnInviteCode != "IOS888" {
		t.Fatalf("unexpected pre-wake ActivateAndRedeem result: %+v", actRes)
	}
	if supp, _ := redeemBody["supports_pending_redemption"].(bool); !supp {
		t.Fatalf("expected iOS redeem body to include supports_pending_redemption=true, got %+v", redeemBody)
	}

	// Verify FetchMobileAccountsCenterCookie
	mc.FRLAccessToken = "FRL_TEST_TOK"
	cookie, err := FetchMobileAccountsCenterCookie(mc, "")
	if err != nil || cookie != "FS_COOKIE_123" {
		t.Fatalf("FetchMobileAccountsCenterCookie: cookie=%q err=%v", cookie, err)
	}

	// Verify transient 403 & invalidName classifiers
	err403 := &MuseError{StatusCode: 403, Message: "auth/register_completion 403: エラーが発生しました。しばらくしてからもう一度お試しください。"}
	if !isTransientSomethingWentWrong403(err403) {
		t.Fatal("expected localized 403 Something went wrong to match")
	}
	errName := &MuseError{StatusCode: 400, ErrorType: "invalidName", Message: "This name isn't allowed"}
	if !isInvalidNameError(errName) {
		t.Fatal("expected invalidName error to match")
	}

	// Verify parseRedeemResponse handles iOS snake_case {"redemption_status":"redeemed","waitlist_status":"admitted"} without success:true
	okIOS, reasonIOS := parseRedeemResponse(200, []byte(`{"redemption_status":"redeemed","waitlist_status":"admitted"}`))
	if !okIOS || reasonIOS != "redeemed" {
		t.Fatalf("expected iOS snake_case redemption_status=redeemed to parse ok=true, got ok=%v reason=%q", okIOS, reasonIOS)
	}
	okWeb, reasonWeb := parseRedeemResponse(200, []byte(`{"success":true,"redemptionStatus":"redeemed"}`))
	if !okWeb || reasonWeb != "redeemed" {
		t.Fatalf("expected camelCase redemptionStatus=redeemed to parse ok=true, got ok=%v reason=%q", okWeb, reasonWeb)
	}
	okAR, reasonAR := parseRedeemResponse(200, []byte(`{"success":true,"already_redeemed":true}`))
	if okAR || reasonAR != "already_redeemed" {
		t.Fatalf("expected already_redeemed=true to parse ok=false, got ok=%v reason=%q", okAR, reasonAR)
	}
}

func TestV150RecoveryOTPRetryAndBlankInviteSkip(t *testing.T) {
	// 1. Verify OTP timeout retries exactly once and succeeds on second try
	attempts := 0
	var logLines []string
	pwd, rc, err := runRecoveryPasswordWithOneRetry(context.Background(), func() (string, *Client, error) {
		attempts++
		if attempts == 1 {
			return "", nil, fmt.Errorf("timeout waiting for Meta OTP (liamanderson2893@5251314.xyz)")
		}
		return "StrongPwd123!", nil, nil
	}, func(ln string) { logLines = append(logLines, ln) }, "IOS", nil)
	if err != nil || attempts != 2 || pwd != "StrongPwd123!" || rc != nil {
		t.Fatalf("expected retry once success, got attempts=%d pwd=%q err=%v", attempts, pwd, err)
	}

	// 2. Verify completeLiveMobileAccount leaves invite unredeemed when opt.InviteCode == ""
	st, err := store.Open("sqlite", filepath.Join(t.TempDir(), "engine.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	if err := st.AddInviteCode("POOL99", "manual", 99, "other@5251314.xyz", 30, "pool"); err != nil {
		t.Fatalf("AddInviteCode: %v", err)
	}
	eng := NewEngine(st)
	redeemCalled := false
	mockMob := &StefiMobileClient{
		Platform: ClientModeIOS,
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "vm/wake":
				return &rawResp{StatusCode: 200, Body: []byte(`{"vm_id":"vm-1"}`)}, nil
			case "invite_code/redeem":
				redeemCalled = true
				return &rawResp{StatusCode: 200, Body: []byte(`{"redemption_status":"redeemed"}`)}, nil
			case "invite":
				return &rawResp{StatusCode: 200, Body: []byte(`{"code":"OWN111"}`)}, nil
			}
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		},
	}
	acc := &store.AccountRecord{Email: "fresh@5251314.xyz", Status: StatusLive}
	accID, _ := st.UpsertAccount(acc)
	acc.ID = accID
	eng.completeLiveMobileAccount(context.Background(), mockMob, acc, RegisterOptions{
		ClientMode:       ClientModeIOS,
		InviteCode:       "", // Blank must skip pool redemption
		AutoAddOwnInvite: true,
		Enable2FA:        false,
		SetPassword:      false,
	}, "IOS")
	if redeemCalled || acc.RedeemedInviteCode != "" {
		t.Fatalf("expected blank InviteCode to skip redeem, called=%v redeemed=%q", redeemCalled, acc.RedeemedInviteCode)
	}
	invPool, _ := st.GetInviteCodeByCode("POOL99")
	if invPool.UsedCount != 0 {
		t.Fatalf("expected POOL99 not consumed during blank register, got used=%d", invPool.UsedCount)
	}
	// Verify PickActiveInviteCodeExcluding skips own code
	_ = st.AddInviteCode("OWN111", "auto", acc.ID, acc.Email, 30, "self")
	picked, pErr := st.PickActiveInviteCodeExcluding(acc.ID, acc.Email, "OWN111")
	if pErr != nil || picked.Code != "POOL99" {
		t.Fatalf("expected PickActiveInviteCodeExcluding to skip OWN111 and pick POOL99, got %+v err=%v", picked, pErr)
	}
}

func TestOrderActivationProxiesLeastUsedAndNeverRepeatsFirst(t *testing.T) {
	eng := NewEngine(nil)
	proxies := []store.ProxyRecord{
		{ID: 1, ExitIP: "1.1.1.1", RegSuccessCount: 10, WaitlistSuccessCount: 5},
		{ID: 2, ExitIP: "2.2.2.2", RegSuccessCount: 1, WaitlistSuccessCount: 0},
		{ID: 3, ExitIP: "3.3.3.3", RegSuccessCount: 1, WaitlistSuccessCount: 0},
		{ID: 4, ExitIP: "4.4.4.4", RegSuccessCount: 2, WaitlistSuccessCount: 0},
	}

	firstIDs := make([]int64, 0, 4)
	for i := 0; i < 4; i++ {
		ordered := eng.OrderActivationProxies(proxies)
		if len(ordered) != 4 {
			t.Fatalf("expected 4 proxies, got %d", len(ordered))
		}
		firstIDs = append(firstIDs, ordered[0].ID)
		if i > 0 && ordered[0].ID == firstIDs[i-1] {
			t.Fatalf("expected rotation away from previous first proxy #%d, sequence=%v", firstIDs[i-1], firstIDs)
		}
		// Heavily used proxy #1 (15 uses) must not jump ahead of unused proxies #2/#3
		if i < 2 && ordered[0].ID == 1 {
			t.Fatalf("expected least-used proxies picked before heavy-use proxy #1, got #%d first", ordered[0].ID)
		}
	}
	if firstIDs[0] != 2 || firstIDs[1] != 3 {
		t.Fatalf("expected least-used #2 then #3 first, got sequence=%v", firstIDs)
	}
}

func TestDeadAccountClassificationAndSessionProbe(t *testing.T) {
	clsSess := ClassifyRegisteredAccount(false, false, "", "session_invalid", "401 expired", false, "", "")
	if clsSess.Status != StatusDeadCheckpoint {
		t.Fatalf("expected session_invalid to classify as dead_checkpoint, got %+v", clsSess)
	}
	if st, _ := ClassifyRedeemFailureDead("http-401:Invalid token"); st != StatusDeadCheckpoint {
		t.Fatalf("expected http-401 redeem failure -> dead_checkpoint, got %q", st)
	}
	if st, _ := ClassifyRedeemFailureDead("http-403:{\"type\":\"checkpointRequired\"}"); st != StatusDeadCheckpoint {
		t.Fatalf("expected checkpointRequired redeem failure -> dead_checkpoint, got %q", st)
	}
	if st, _ := ClassifyRedeemFailureDead("ccv_required"); st != StatusDeadAgeVerification {
		t.Fatalf("expected ccv_required redeem failure -> dead_age_verification, got %q", st)
	}
	if st, _ := ClassifyRedeemFailureDead("already_redeemed"); st != "" {
		t.Fatalf("expected already_redeemed not to mark dead, got %q", st)
	}

	eng := NewEngine(nil)
	// 1. Live mobile account
	mcLive := &StefiMobileClient{
		Platform: ClientModeIOS,
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "activation_statuses":
				return &rawResp{StatusCode: 200, Body: []byte(`{"has_hatch_access":true,"has_completed_hatch_activation":true}`)}, nil
			case "invite":
				return &rawResp{StatusCode: 200, Body: []byte(`{"code":"LIVE01"}`)}, nil
			case "checkpoint/status":
				return &rawResp{StatusCode: 200, Body: []byte(`{"checkpoint_required":false}`)}, nil
			}
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		},
	}
	cls, retry, refreshed := eng.checkMobileSessionStatus(mcLive, nil, "IOS", true)
	if retry || refreshed || cls.Status != StatusLive {
		t.Fatalf("expected live status, got cls=%+v retry=%v refreshed=%v", cls, retry, refreshed)
	}

	// 2. Dead 401 session_invalid with FRL token revoked -> dead_checkpoint + refreshed=true
	mc401 := &StefiMobileClient{
		Platform:       ClientModeIOS,
		FRLAccessToken: "frl_bad",
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			return &rawResp{StatusCode: 401, Body: []byte(`{"type":"session_invalid","detail":"invalid session"}`)}, nil
		},
	}
	cls, retry, refreshed = eng.checkMobileSessionStatus(mc401, nil, "IOS", true)
	if retry || !refreshed || cls.Status != StatusDeadCheckpoint {
		t.Fatalf("expected 401 -> dead_checkpoint + refreshed=true, got cls=%+v retry=%v refreshed=%v", cls, retry, refreshed)
	}

	// 2b. Self-healing 401 -> RefreshAccessToken succeeds -> second probe passes as live
	healHits := 0
	mc401Heal := &StefiMobileClient{
		Platform:     ClientModeIOS,
		RefreshToken: "rt_ok",
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "activation_statuses":
				healHits++
				if healHits == 1 {
					return &rawResp{StatusCode: 401, Body: []byte(`{"type":"session_invalid","detail":"token expired"}`)}, nil
				}
				return &rawResp{StatusCode: 200, Body: []byte(`{"has_hatch_access":true,"has_completed_hatch_activation":true}`)}, nil
			case "refresh_access_token":
				return &rawResp{StatusCode: 200, Body: []byte(`{"access_token":"ABRA_NEW","refresh_token":"rt_new"}`)}, nil
			case "invite":
				return &rawResp{StatusCode: 200, Body: []byte(`{"code":"HEAL01"}`)}, nil
			case "checkpoint/status":
				return &rawResp{StatusCode: 200, Body: []byte(`{"checkpoint_required":false}`)}, nil
			}
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		},
	}
	cls, retry, refreshed = eng.checkMobileSessionStatus(mc401Heal, nil, "IOS", true)
	if retry || !refreshed || cls.Status != StatusLive || mc401Heal.AbraAccessToken != "ABRA_NEW" {
		t.Fatalf("expected 401 self-heal -> live with ABRA_NEW, got cls=%+v retry=%v refreshed=%v abra=%q", cls, retry, refreshed, mc401Heal.AbraAccessToken)
	}

	// 3. Silent checkpoint in checkpoint/status -> dead_checkpoint
	mcCP := &StefiMobileClient{
		Platform: ClientModeIOS,
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "activation_statuses":
				return &rawResp{StatusCode: 200, Body: []byte(`{"has_hatch_access":true,"has_completed_hatch_activation":true}`)}, nil
			case "invite":
				return &rawResp{StatusCode: 200, Body: []byte(`{"code":"CP01"}`)}, nil
			case "checkpoint/status":
				return &rawResp{StatusCode: 200, Body: []byte(`{"checkpoint_required":true}`)}, nil
			}
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		},
	}
	cls, retry, _ = eng.checkMobileSessionStatus(mcCP, nil, "IOS", true)
	if retry || cls.Status != StatusDeadCheckpoint {
		t.Fatalf("expected checkpoint_required=true -> dead_checkpoint, got cls=%+v retry=%v", cls, retry)
	}

	// 4. CCV required -> dead_age_verification
	mcCCV := &StefiMobileClient{
		Platform: ClientModeIOS,
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "activation_statuses":
				return &rawResp{StatusCode: 200, Body: []byte(`{"ccv_status":"ccv_required","has_hatch_access":false}`)}, nil
			case "invite":
				return &rawResp{StatusCode: 403, Body: []byte(`{"error":"no_access"}`)}, nil
			}
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		},
	}
	cls, retry, _ = eng.checkMobileSessionStatus(mcCCV, nil, "IOS", true)
	if retry || cls.Status != StatusDeadAgeVerification {
		t.Fatalf("expected ccv_required -> dead_age_verification, got cls=%+v retry=%v", cls, retry)
	}

	// 5. Waitlisted -> waitlist
	mcWL := &StefiMobileClient{
		Platform: ClientModeIOS,
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "activation_statuses":
				return &rawResp{StatusCode: 200, Body: []byte(`{"has_hatch_access":false,"waitlist_status":"waitlisted"}`)}, nil
			case "invite":
				return &rawResp{StatusCode: 404, Body: []byte(`{"error":"not_admitted"}`)}, nil
			case "checkpoint/status":
				return &rawResp{StatusCode: 200, Body: []byte(`{"checkpoint_required":false}`)}, nil
			}
			return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
		},
	}
	cls, retry, _ = eng.checkMobileSessionStatus(mcWL, nil, "IOS", true)
	if retry || cls.Status != StatusWaitlist {
		t.Fatalf("expected waitlisted -> waitlist, got cls=%+v retry=%v", cls, retry)
	}
}

func TestV163MobileHeaderOrderMultiLocaleNamesAndDomains(t *testing.T) {
	// 1. Mobile H2 header order sets PHeaderOrderKey & HeaderOrderKey without manual Accept-Encoding
	for _, tc := range []struct {
		platform   string
		wantPHead0 string
		wantPHead1 string
		wantKey    string
	}{
		{ClientModeIOS, ":method", ":scheme", "x-hatch-region-hint"},
		{ClientModeAndroid, ":method", ":authority", "x-android-id"},
	} {
		mc := &StefiMobileClient{
			Platform:       tc.platform,
			UserAgent:      "TestUA",
			DeviceID:       "dev-1",
			FamilyDeviceID: "FAM-1",
			QPLJoinID:      "qpl-1",
			Region:         "KR",
			AndroidID:      "and-1",
			AcceptLanguage: "ko-KR",
		}
		req, err := http.NewRequest("POST", "https://api.muse.ai/v1/test", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		for k, v := range mc.buildHeadersWithOpts(true, true, true, nil) {
			req.Header.Set(k, v)
		}
		mc.applyMobileHeaderOrder(req)
		if got := req.Header.Get("Accept-Encoding"); got != "" {
			t.Fatalf("%s must not manually set Accept-Encoding (let fhttp auto-decompress), got %q", tc.platform, got)
		}
		pOrder := req.Header[http.PHeaderOrderKey]
		if len(pOrder) != 4 || pOrder[0] != tc.wantPHead0 || pOrder[1] != tc.wantPHead1 {
			t.Fatalf("%s unexpected PHeaderOrderKey: %v", tc.platform, pOrder)
		}
		hOrder := strings.Join(req.Header[http.HeaderOrderKey], ",")
		if !strings.Contains(hOrder, "accept-encoding") || !strings.Contains(hOrder, tc.wantKey) {
			t.Fatalf("%s missing expected HeaderOrderKey entries: %s", tc.platform, hOrder)
		}
	}

	// 2. All locales return pure ASCII names (English/pinyin/words) with high diversity
	nameASCIIRe := regexp.MustCompile(`^[A-Za-z]+$`)
	seenLocales := map[string]int{}
	for _, lang := range []string{"ko-KR", "vi-VN", "th-TH", "es-MX", "ja-JP", "de-DE", "zh-TW", "en-US"} {
		uniq := map[string]bool{}
		for i := 0; i < 30; i++ {
			fn, ln, fp, lp := RandomNameWithPinyin(lang)
			if fn == "" || ln == "" || fp == "" || lp == "" {
				t.Fatalf("empty name component for lang=%s: %q %q %q %q", lang, fn, ln, fp, lp)
			}
			if !nameASCIIRe.MatchString(fn) || !nameASCIIRe.MatchString(ln) {
				t.Fatalf("non-ASCII display name for lang=%s: %q %q", lang, fn, ln)
			}
			if fp != strings.ToLower(fn) || lp != strings.ToLower(ln) {
				t.Fatalf("pinyin mismatch for lang=%s: %q/%q vs %q/%q", lang, fn, ln, fp, lp)
			}
			if normFP := NormalizePinyinASCII(fp); normFP != fp || normFP == "" {
				t.Fatalf("non-ASCII pinyin for lang=%s: %q (norm=%q)", lang, fp, normFP)
			}
			if normLP := NormalizePinyinASCII(lp); normLP != lp || normLP == "" {
				t.Fatalf("non-ASCII pinyin for lang=%s: %q (norm=%q)", lang, lp, normLP)
			}
			uniq[fp+"_"+lp] = true
		}
		seenLocales[lang] = len(uniq)
		if len(uniq) < 8 {
			t.Fatalf("expected diverse name combinations for lang=%s, got only %d", lang, len(uniq))
		}
	}

	// 3. Multi-domain rotation spreads generated emails across configured domains
	eng := NewEngine(nil)
	domainsSeen := map[string]bool{}
	for i := 0; i < 40; i++ {
		addr := eng.GenerateEmailFromName("d1.example.com, d2.example.org ; d3.example.net", "ko-KR", "minjun", "kim")
		parts := strings.Split(addr, "@")
		if len(parts) != 2 || parts[0] == "" {
			t.Fatalf("invalid generated email: %q", addr)
		}
		domainsSeen[parts[1]] = true
	}
	if len(domainsSeen) < 2 {
		t.Fatalf("expected multi-domain email rotation across d1/d2/d3, got %+v", domainsSeen)
	}
}
