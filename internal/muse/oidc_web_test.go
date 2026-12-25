package muse

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestExchangeHatchSessViaOIDCWithMockServer(t *testing.T) {
	var seenAuth, seenAppID, seenState, seenCode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/oidc/start":
			http.SetCookie(w, &http.Cookie{Name: "oauth_csrf_token", Value: "csrf_1", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "oauth_pkce_verifier", Value: "ver_1", Path: "/"})
			q := url.Values{
				"app_id":                {"1302642031697155"},
				"scope":                 {"openid+linking"},
				"response_type":         {"code"},
				"redirect_uri":          {"https://auth.muse.ai/oidc/muse/"},
				"state":                 {"state_xyz"},
				"code_challenge":        {"chal_abc"},
				"code_challenge_method": {"S256"},
			}
			http.Redirect(w, r, "https://auth.meta.com/oidc?"+q.Encode(), http.StatusTemporaryRedirect)
		case "/oidc_callback_uri/":
			_ = r.ParseForm()
			seenAuth = r.Header.Get("Authorization")
			seenAppID = r.FormValue("app_id")
			seenState = r.FormValue("state")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"uri": "https://auth.muse.ai/oidc/muse/?code=minted_code_123&state=different_inner_state",
			})
		case "/oidc/callback":
			seenCode = r.URL.Query().Get("code")
			if r.URL.Query().Get("state") != "state_xyz" {
				http.Error(w, "state mismatch", http.StatusBadRequest)
				return
			}
			c1, err1 := r.Cookie("oauth_csrf_token")
			c2, err2 := r.Cookie("oauth_pkce_verifier")
			if err1 != nil || err2 != nil || c1.Value != "csrf_1" || c2.Value != "ver_1" {
				http.Error(w, "missing oauth cookies", http.StatusBadRequest)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "hatch_sess", Value: "sess_tok_live", Path: "/"})
			http.Redirect(w, r, "/access", http.StatusTemporaryRedirect)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(context.Background(), "", "chrome131", "en-US", 10)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer c.Close()

	hdr, _, authErr, err := c.exchangeHatchSessViaOIDCWithURLs(
		context.Background(),
		"FRL_TEST_TOK",
		srv.URL+"/api/oidc/start",
		srv.URL+"/oidc_callback_uri/",
		srv.URL+"/oidc/callback",
	)
	if err != nil || authErr {
		t.Fatalf("exchangeHatchSessViaOIDCWithURLs failed: authErr=%v err=%v", authErr, err)
	}
	if seenAuth != "Bearer FRL_TEST_TOK" {
		t.Fatalf("unexpected Authorization header: %q", seenAuth)
	}
	if seenAppID != "1302642031697155" || seenState != "state_xyz" || seenCode != "minted_code_123" {
		t.Fatalf("unexpected flow values: app=%q state=%q code=%q", seenAppID, seenState, seenCode)
	}
	if !strings.Contains(hdr, "hatch_sess=sess_tok_live") {
		t.Fatalf("expected hatch_sess in exported cookies, got %q", hdr)
	}
}

func TestExchangeHatchSessViaOIDCAuthError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/oidc/start":
			http.Redirect(w, r, "https://auth.meta.com/oidc?app_id=1302642031697155&state=s1&code_challenge=c1", http.StatusTemporaryRedirect)
		case "/oidc_callback_uri/":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":190,"message":"bad token"}}`))
		}
	}))
	defer srv.Close()

	c, err := NewClient(context.Background(), "", "chrome131", "en-US", 10)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer c.Close()

	_, _, authErr, err := c.exchangeHatchSessViaOIDCWithURLs(
		context.Background(),
		"BAD_FRL",
		srv.URL+"/api/oidc/start",
		srv.URL+"/oidc_callback_uri/",
		srv.URL+"/oidc/callback",
	)
	if err == nil || !authErr {
		t.Fatalf("expected authErr=true and non-nil err, got authErr=%v err=%v", authErr, err)
	}
}

func TestExchangeHatchSessViaOIDCMatchesIOSProfileAndAcceptLanguage(t *testing.T) {
	type hdrSnap struct {
		UA, Lang, TZ string
	}
	seen := map[string]hdrSnap{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = hdrSnap{
			UA:   r.Header.Get("User-Agent"),
			Lang: r.Header.Get("Accept-Language"),
			TZ:   r.Header.Get("X-Hatch-Client-Timezone"),
		}
		switch r.URL.Path {
		case "/api/oidc/start":
			http.SetCookie(w, &http.Cookie{Name: "oauth_csrf_token", Value: "c", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "oauth_pkce_verifier", Value: "v", Path: "/"})
			http.Redirect(w, r, "https://auth.meta.com/oidc?app_id=1302642031697155&state=s1&code_challenge=ch1", http.StatusTemporaryRedirect)
		case "/oidc_callback_uri/":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "https://auth.muse.ai/oidc/muse/?code=ok1"})
		case "/oidc/callback":
			http.SetCookie(w, &http.Cookie{Name: "hatch_sess", Value: "ios_sess_1", Path: "/"})
			http.Redirect(w, r, "/access", http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()

	c, err := NewClient(context.Background(), "", "safari260_ios", "ko-KR", 10)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer c.Close()
	c.AcceptLanguage = "ko-KR,ko;q=0.9,en-US;q=0.8"
	c.ClientTimezone = "Asia/Seoul"

	hdr, _, authErr, err := c.exchangeHatchSessViaOIDCWithURLs(
		context.Background(),
		"FRL_IOS_TOK",
		srv.URL+"/api/oidc/start",
		srv.URL+"/oidc_callback_uri/",
		srv.URL+"/oidc/callback",
	)
	if err != nil || authErr || !strings.Contains(hdr, "hatch_sess=ios_sess_1") {
		t.Fatalf("unexpected result: hdr=%q authErr=%v err=%v", hdr, authErr, err)
	}
	for _, p := range []string{"/api/oidc/start", "/oidc_callback_uri/", "/oidc/callback"} {
		got := seen[p]
		if !strings.Contains(got.UA, "iPhone; CPU iPhone OS 26_0") || strings.Contains(got.UA, "Windows") {
			t.Fatalf("%s UA mismatch for safari260_ios: %q", p, got.UA)
		}
		if got.Lang != "ko-KR,ko;q=0.9,en-US;q=0.8" {
			t.Fatalf("%s Accept-Language = %q", p, got.Lang)
		}
		if got.TZ != "Asia/Seoul" {
			t.Fatalf("%s X-Hatch-Client-Timezone = %q", p, got.TZ)
		}
	}
}

func TestExchangeHatchSessViaOIDCWindowsWebViewHeadersAndOrder(t *testing.T) {
	type hdrSnap struct {
		UA, SecCH, TZ, FetchMode, FetchDest, UpgradeIR string
	}
	seen := map[string]hdrSnap{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = hdrSnap{
			UA:        r.Header.Get("User-Agent"),
			SecCH:     r.Header.Get("Sec-Ch-Ua"),
			TZ:        r.Header.Get("X-Hatch-Client-Timezone"),
			FetchMode: r.Header.Get("Sec-Fetch-Mode"),
			FetchDest: r.Header.Get("Sec-Fetch-Dest"),
			UpgradeIR: r.Header.Get("Upgrade-Insecure-Requests"),
		}
		switch r.URL.Path {
		case "/api/oidc/start":
			http.SetCookie(w, &http.Cookie{Name: "oauth_csrf_token", Value: "c", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "oauth_pkce_verifier", Value: "v", Path: "/"})
			http.Redirect(w, r, "https://auth.meta.com/oidc?app_id=1302642031697155&state=s1&code_challenge=ch1", http.StatusTemporaryRedirect)
		case "/oidc_callback_uri/":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"uri": "https://auth.muse.ai/oidc/muse/?code=ok1"})
		case "/oidc/callback":
			http.SetCookie(w, &http.Cookie{Name: "hatch_sess", Value: "win_sess_1", Path: "/"})
			http.Redirect(w, r, "/access", http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()

	c, err := NewClient(context.Background(), "", "chrome_154", "zh-CN", 10)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer c.Close()
	c.WindowsWebView = true
	c.AcceptLanguage = "zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7"
	c.ClientTimezone = "Asia/Shanghai"

	hdr, _, authErr, err := c.exchangeHatchSessViaOIDCWithURLs(
		context.Background(),
		"FRL_WIN_TOK",
		srv.URL+"/api/oidc/start",
		srv.URL+"/oidc_callback_uri/",
		srv.URL+"/oidc/callback",
	)
	if err != nil || authErr || !strings.Contains(hdr, "hatch_sess=win_sess_1") {
		t.Fatalf("unexpected result: hdr=%q authErr=%v err=%v", hdr, authErr, err)
	}
	for _, p := range []string{"/api/oidc/start", "/oidc_callback_uri/", "/oidc/callback"} {
		got := seen[p]
		if got.TZ != "" {
			t.Fatalf("%s Windows WebView OIDC must omit X-Hatch-Client-Timezone, got %q", p, got.TZ)
		}
		if got.UA != WindowsWebViewUA {
			t.Fatalf("%s UA mismatch: %q", p, got.UA)
		}
	}
	for _, p := range []string{"/api/oidc/start", "/oidc/callback"} {
		got := seen[p]
		if got.SecCH != WindowsWebViewSecCHUA || got.FetchMode != "navigate" || got.FetchDest != "document" || got.UpgradeIR != "1" {
			t.Fatalf("%s unexpected Windows navigation headers: %+v", p, got)
		}
	}
}

func TestExchangeHatchSessViaOIDCHarvestsSetCookieExpiryAndHasVML(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/oidc/start":
			w.Header().Add("Set-Cookie", "oauth_csrf_token=csrf_exp; Path=/; Max-Age=600")
			w.Header().Add("Set-Cookie", "oauth_pkce_verifier=ver_exp; Path=/; Max-Age=600")
			q := url.Values{
				"app_id":                {"1302642031697155"},
				"scope":                 {"openid+linking"},
				"response_type":         {"code"},
				"redirect_uri":          {"https://auth.muse.ai/oidc/muse/"},
				"state":                 {"state_exp"},
				"code_challenge":        {"chal_exp"},
				"code_challenge_method": {"S256"},
			}
			http.Redirect(w, r, "https://auth.meta.com/oidc?"+q.Encode(), http.StatusTemporaryRedirect)
		case "/oidc_callback_uri/":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"uri": "https://auth.muse.ai/oidc/muse/?code=code_exp&state=inner",
			})
		case "/oidc/callback":
			w.Header().Add("Set-Cookie", "hatch_sess=sess_exp_1; Path=/; Max-Age=2592000; HttpOnly")
			w.Header().Add("Set-Cookie", "datr=datr_exp_1; Path=/; Max-Age=86400")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewClient(context.Background(), "", "chrome_154", "auto", 10)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer c.Close()

	hdr, exps, authErr, err := c.exchangeHatchSessViaOIDCWithURLs(
		context.Background(),
		"FRL_EXP_TOK",
		srv.URL+"/api/oidc/start",
		srv.URL+"/oidc_callback_uri/",
		srv.URL+"/oidc/callback",
	)
	if err != nil || authErr || !strings.Contains(hdr, "hatch_sess=sess_exp_1") {
		t.Fatalf("unexpected oidc result: hdr=%q authErr=%v err=%v", hdr, authErr, err)
	}
	nowUnix := time.Now().Unix()
	if exps["hatch_sess"] < nowUnix+2500000 {
		t.Fatalf("expected hatch_sess expiry harvested from Max-Age, got %+v (now=%d)", exps, nowUnix)
	}
	if exps["oauth_csrf_token"] <= nowUnix {
		t.Fatalf("expected resp1 oauth_csrf_token expiry harvested, got %+v", exps)
	}
	if HasVMLCookie(hdr) {
		t.Fatalf("expected HasVMLCookie=false without hatch_vml, hdr=%q", hdr)
	}
	if !HasVMLCookie("hatch_sess=1; hatch_vml=vml_ok; datr=2") {
		t.Fatalf("expected HasVMLCookie=true with hatch_vml")
	}
	if HasVMLCookie("hatch_sess=1; hatch_vml=; datr=2") {
		t.Fatalf("expected HasVMLCookie=false for empty hatch_vml")
	}
}
