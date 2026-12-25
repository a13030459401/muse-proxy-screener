package muse

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"

	fhttp "github.com/bogdanfinn/fhttp"
)

const (
	defaultHatchOIDCAppID   = "1302642031697155"
	hatchOIDCStartURL       = "https://muse.ai/api/oidc/start"
	hatchOIDCCallbackURL    = "https://muse.ai/oidc/callback"
	hatchOIDCGraphMintURL   = "https://meta.graph.meta.com/oidc_callback_uri/"
	hatchOIDCRedirectURI    = "https://auth.muse.ai/oidc/muse/"
	hatchOIDCDesktopNextURL = `{"next_url":"https:\/\/muse.ai\/"}`
	hatchOIDCDesktopUA      = WindowsWebViewUA
	hatchOIDCIOSSafari260UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
	hatchOIDCIOSSafari180UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)

func oidcUserAgentForClient(c *Client) string {
	if c == nil {
		return hatchOIDCDesktopUA
	}
	prof := strings.ToLower(strings.TrimSpace(c.Profile))
	if strings.Contains(prof, "ios") {
		if strings.Contains(prof, "18") {
			return hatchOIDCIOSSafari180UA
		}
		return hatchOIDCIOSSafari260UA
	}
	return hatchOIDCDesktopUA
}

func isOIDCWindowsWebView(c *Client) bool {
	if c == nil {
		return true
	}
	if c.WindowsWebView {
		return true
	}
	return !strings.Contains(strings.ToLower(strings.TrimSpace(c.Profile)), "ios")
}

func oidcAcceptLanguage(c *Client) string {
	if c == nil {
		return ""
	}
	if al := strings.TrimSpace(c.AcceptLanguage); al != "" {
		return al
	}
	if lang := strings.TrimSpace(c.Lang); lang != "" && !strings.EqualFold(lang, "auto") {
		return lang
	}
	return ""
}

// ExchangeHatchSessViaOIDC exchanges a native iOS/Android/Windows frl_access_token
// for a muse.ai hatch_sess Web session cookie using the Windows desktop OIDC PKCE bridge
// discovered in Muse.Auth.dll (WebSessionProvisionerConfiguration).
// All traffic strictly traverses the Client's existing bound-proxy Bundle and CookieJar.
func (c *Client) ExchangeHatchSessViaOIDC(ctx context.Context, frlAccessToken string) (hdr string, exps map[string]int64, authErr bool, err error) {
	return c.exchangeHatchSessViaOIDCWithURLs(ctx, frlAccessToken, hatchOIDCStartURL, hatchOIDCGraphMintURL, hatchOIDCCallbackURL)
}

func (c *Client) exchangeHatchSessViaOIDCWithURLs(
	ctx context.Context,
	frlAccessToken string,
	startURL, graphMintURL, callbackURL string,
) (string, map[string]int64, bool, error) {
	tok := strings.TrimSpace(frlAccessToken)
	if tok == "" {
		return "", nil, false, fmt.Errorf("missing frl_access_token")
	}
	if c == nil || c.Bundle == nil || c.Bundle.Client == nil {
		return "", nil, false, fmt.Errorf("client bundle not initialized")
	}
	if err := ctx.Err(); err != nil {
		return "", nil, false, err
	}

	c.Bundle.Client.SetFollowRedirect(false)
	defer c.Bundle.Client.SetFollowRedirect(true)

	ua := oidcUserAgentForClient(c)
	acceptLang := oidcAcceptLanguage(c)
	tz := strings.TrimSpace(c.ClientTimezone)
	isWin := isOIDCWindowsWebView(c)

	winNavOrder := []string{
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"upgrade-insecure-requests",
		"user-agent",
		"accept",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"referer",
		"accept-encoding",
		"accept-language",
		"cookie",
	}
	safariNavOrder := []string{
		"accept",
		"sec-fetch-site",
		"accept-encoding",
		"sec-fetch-mode",
		"user-agent",
		"accept-language",
		"referer",
		"sec-fetch-dest",
		"x-hatch-client-timezone",
		"cookie",
	}

	if c.CookieExps == nil {
		c.CookieExps = map[string]int64{}
	}
	// Step 1: GET /api/oidc/start to seed oauth_csrf_token & oauth_pkce_verifier in the jar
	// and obtain the exact app_id, scope, redirect_uri, state, code_challenge.
	req1, err := fhttp.NewRequestWithContext(ctx, "GET", startURL, nil)
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc start request: %w", err)
	}
	req1.Header = fhttp.Header{
		"accept":     {"text/html,application/xhtml+xml,application/json"},
		"referer":    {"https://muse.ai/"},
		"user-agent": {ua},
	}
	if isWin {
		req1.Header.Set("sec-ch-ua-platform", `"Windows"`)
		req1.Header.Set("sec-ch-ua", WindowsWebViewSecCHUA)
		req1.Header.Set("sec-ch-ua-mobile", "?0")
		req1.Header.Set("upgrade-insecure-requests", "1")
		req1.Header.Set("sec-fetch-site", "same-origin")
		req1.Header.Set("sec-fetch-mode", "navigate")
		req1.Header.Set("sec-fetch-user", "?1")
		req1.Header.Set("sec-fetch-dest", "document")
		req1.Header[fhttp.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
		req1.Header[fhttp.HeaderOrderKey] = winNavOrder
	} else {
		if tz != "" {
			req1.Header.Set("x-hatch-client-timezone", tz)
		}
		req1.Header[fhttp.PHeaderOrderKey] = []string{":method", ":scheme", ":path", ":authority"}
		req1.Header[fhttp.HeaderOrderKey] = safariNavOrder
	}
	if acceptLang != "" {
		req1.Header.Set("accept-language", acceptLang)
	}
	resp1, err := c.Bundle.Client.Do(req1)
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc start failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp1.Body, 4096))
	resp1.Body.Close()
	HarvestSetCookieExpiries(resp1.Header, c.CookieExps)

	loc := resp1.Header.Get("Location")
	if resp1.StatusCode < 300 || resp1.StatusCode >= 400 || loc == "" {
		return "", nil, false, fmt.Errorf("oidc start HTTP %d (missing Location)", resp1.StatusCode)
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc start invalid Location: %w", err)
	}
	q := locURL.Query()
	appID := q.Get("app_id")
	if appID == "" {
		appID = defaultHatchOIDCAppID
	}
	scope := q.Get("scope")
	if scope == "" {
		scope = "openid+linking"
	}
	redirURI := q.Get("redirect_uri")
	if redirURI == "" {
		redirURI = hatchOIDCRedirectURI
	}
	state := q.Get("state")
	challenge := q.Get("code_challenge")
	method := q.Get("code_challenge_method")
	if method == "" {
		method = "S256"
	}
	if state == "" || challenge == "" {
		return "", nil, false, fmt.Errorf("oidc start missing state or code_challenge")
	}

	// Step 2: POST meta.graph.meta.com/oidc_callback_uri/ with pure mobile frl_access_token
	// to mint a real OIDC authorization code without password or 2FA.
	form := url.Values{
		"app_id":                {appID},
		"scope":                 {scope},
		"response_type":         {"code"},
		"redirect_uri":          {redirURI},
		"state":                 {state},
		"code_challenge_method": {method},
		"code_challenge":        {challenge},
		"oidc_callback_uri":     {redirURI},
		"json_blob":             {hatchOIDCDesktopNextURL},
		"access_token":          {tok},
	}
	req2, err := fhttp.NewRequestWithContext(ctx, "POST", graphMintURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc graph request: %w", err)
	}
	req2.Header = fhttp.Header{
		"content-type":  {"application/x-www-form-urlencoded"},
		"accept":        {"application/json"},
		"authorization": {"Bearer " + tok},
		"user-agent":    {ua},
	}
	if acceptLang != "" {
		req2.Header.Set("accept-language", acceptLang)
	}
	if !isWin && tz != "" {
		req2.Header.Set("x-hatch-client-timezone", tz)
	}
	if isWin {
		req2.Header[fhttp.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
	} else {
		req2.Header[fhttp.PHeaderOrderKey] = []string{":method", ":scheme", ":path", ":authority"}
	}
	req2.Header[fhttp.HeaderOrderKey] = []string{
		"authorization",
		"accept",
		"user-agent",
		"accept-language",
		"x-hatch-client-timezone",
		"accept-encoding",
		"content-length",
		"content-type",
	}
	resp2, err := c.Bundle.Client.Do(req2)
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc graph mint failed: %w", err)
	}
	b2, _ := io.ReadAll(io.LimitReader(resp2.Body, 8192))
	resp2.Body.Close()

	var m2 map[string]any
	_ = json.Unmarshal(b2, &m2)
	if resp2.StatusCode == 401 || resp2.StatusCode == 403 {
		return "", nil, true, fmt.Errorf("oidc graph mint auth HTTP %d", resp2.StatusCode)
	}
	if resp2.StatusCode != 200 {
		if errObj, ok := m2["error"].(map[string]any); ok {
			if codeVal, _ := errObj["code"].(float64); int(codeVal) == 190 {
				return "", nil, true, fmt.Errorf("oidc graph mint invalid token (code 190)")
			}
			msg, _ := errObj["message"].(string)
			if msg != "" {
				return "", nil, false, fmt.Errorf("oidc graph mint HTTP %d: %s", resp2.StatusCode, msg)
			}
		}
		return "", nil, false, fmt.Errorf("oidc graph mint HTTP %d", resp2.StatusCode)
	}
	mintURI, _ := m2["uri"].(string)
	if mintURI == "" {
		return "", nil, false, fmt.Errorf("oidc graph mint missing uri")
	}
	parsedMint, err := url.Parse(mintURI)
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc graph mint invalid uri: %w", err)
	}
	code := parsedMint.Query().Get("code")
	if code == "" {
		return "", nil, false, fmt.Errorf("oidc graph mint missing authorization code")
	}

	// Step 3: Hit https://muse.ai/oidc/callback directly with Step 1's state and minted code
	// (reusing the CookieJar containing oauth_csrf_token & oauth_pkce_verifier).
	cbURL := callbackURL + "?code=" + url.QueryEscape(code) + "&state=" + url.QueryEscape(state)
	req3, err := fhttp.NewRequestWithContext(ctx, "GET", cbURL, nil)
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc callback request: %w", err)
	}
	req3.Header = fhttp.Header{
		"accept":     {"text/html,application/xhtml+xml,application/json"},
		"referer":    {"https://muse.ai/"},
		"user-agent": {ua},
	}
	if isWin {
		req3.Header.Set("sec-ch-ua-platform", `"Windows"`)
		req3.Header.Set("sec-ch-ua", WindowsWebViewSecCHUA)
		req3.Header.Set("sec-ch-ua-mobile", "?0")
		req3.Header.Set("upgrade-insecure-requests", "1")
		req3.Header.Set("sec-fetch-site", "cross-site")
		req3.Header.Set("sec-fetch-mode", "navigate")
		req3.Header.Set("sec-fetch-user", "?1")
		req3.Header.Set("sec-fetch-dest", "document")
		req3.Header[fhttp.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
		req3.Header[fhttp.HeaderOrderKey] = winNavOrder
	} else {
		if tz != "" {
			req3.Header.Set("x-hatch-client-timezone", tz)
		}
		req3.Header[fhttp.PHeaderOrderKey] = []string{":method", ":scheme", ":path", ":authority"}
		req3.Header[fhttp.HeaderOrderKey] = safariNavOrder
	}
	if acceptLang != "" {
		req3.Header.Set("accept-language", acceptLang)
	}
	resp3, err := c.Bundle.Client.Do(req3)
	if err != nil {
		return "", nil, false, fmt.Errorf("oidc callback failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp3.Body, 4096))
	resp3.Body.Close()
	HarvestSetCookieExpiries(resp3.Header, c.CookieExps)

	// Ensure returned Set-Cookie entries (including hatch_sess / hatch_gw / hatch_vml) are exported cleanly.
	hdr, exps := c.ExportCookiesWithExpiry()
	if !HasWebSessionCookies(hdr) {
		var parts []string
		for _, ck := range resp3.Cookies() {
			if ck != nil && ck.Name != "" && ck.Value != "" {
				parts = append(parts, ck.Name+"="+ck.Value)
			}
		}
		if len(parts) > 0 {
			fbHdr := strings.Join(parts, "; ")
			if HasWebSessionCookies(fbHdr) {
				if hdr != "" {
					hdr = hdr + "; " + fbHdr
				} else {
					hdr = fbHdr
				}
			}
		}
	}
	if !HasWebSessionCookies(hdr) {
		return "", nil, false, fmt.Errorf("oidc callback HTTP %d did not issue hatch_sess", resp3.StatusCode)
	}
	return hdr, exps, false, nil
}
