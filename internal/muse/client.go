package muse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	stdhttp "net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"

	mcrypto "muse-go/internal/crypto"
	mproxy "muse-go/internal/proxy"
)

const (
	BaseURL           = "https://muse.ai"
	DefaultTOSVersion = "ntm_create_account:default_v1_meta_account_v3+docs_v2"
	Chrome131UA           = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	Chrome131SecCHUA      = `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`
	WindowsWebViewUA      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0 HatchWindows/7.16.0.0"
	WindowsWebViewSecCHUA = `"Microsoft Edge WebView2";v="159", "Chromium";v="159", "Not/A)Brand";v="8", "Microsoft Edge";v="159"`
)

const (
	DisclosureTextJA   = "次に進むことで、Muse利用規約およびMetaのAI利用規約に同意するものとします。これには利用者の権利と責任に関する重要な情報が含まれています。プライバシーに関するMuseのアプローチについて詳しくはMuseプライバシーポリシーをご覧ください。"
	DisclosureTextEN   = "By continuing, you agree to the Muse Terms of Service and Meta AI Terms of Service, which contain important information about your rights and responsibilities. Learn more about Muse's approach to privacy in the Muse Privacy Policy."
	DisclosureTextZHTW = "繼續即表示你同意《Muse 服務條款》和《Meta AI 服務條款》，其中包含有關你的權利與責任的重要資訊。如需進一步瞭解 Muse 的隱私權做法，請參閱《Muse 隱私政策》。"
	DisclosureTextDE   = "Indem du fortfährst, stimmst du den Muse-Nutzungsbedingungen und den Meta AI-Nutzungsbedingungen zu, die wichtige Informationen zu deinen Rechten und Pflichten enthalten. Weitere Informationen zum Datenschutz bei Muse findest du in der Muse-Datenschutzrichtlinie."
)

var CountryToLang = map[string]string{
	"TW": "zh-TW", "HK": "zh-HK", "MO": "zh-TW", "CN": "zh-CN",
	"JP": "ja", "KR": "ko-KR", "US": "en-US", "GB": "en-GB",
	"CA": "en-CA", "AU": "en-AU", "SG": "en-SG", "DE": "de-DE",
	"AT": "de-AT", "CH": "de-CH", "FR": "fr-FR", "ES": "es-ES",
	"IT": "it-IT", "NL": "nl-NL", "BR": "pt-BR", "TH": "th-TH",
	"VN": "vi-VN", "ID": "id-ID", "DK": "da-DK", "RO": "ro-RO",
	"IN": "en-IN", "RU": "ru-RU", "PL": "pl-PL", "SE": "sv-SE",
	"NO": "nb-NO", "FI": "fi-FI", "MX": "es-MX", "AR": "es-AR",
	"MY": "ms-MY", "PH": "en-PH", "NZ": "en-NZ", "IE": "en-IE",
	"UA": "uk-UA", "TR": "tr-TR",
}

var viewports = [][2]string{
	{"1440x789", "2"}, {"1470x832", "2"}, {"1512x858", "2"}, {"1680x917", "2"},
	{"1728x959", "2"}, {"1280x698", "2"}, {"1267x807", "2"}, {"1920x955", "2"},
}

type MuseError struct {
	Step       string
	StatusCode int
	ErrorType  string
	Message    string
	Payload    map[string]any
}

func (e *MuseError) Error() string {
	return e.Message
}

type PasswordEncryption struct {
	KeyID     int    `json:"key_id"`
	PublicKey string `json:"public_key"`
}

type ExitIPInfo struct {
	IP          string `json:"ip"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	City        string `json:"city"`
	Timezone    string `json:"timezone,omitempty"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
	Mobile      bool   `json:"mobile"`
	Proxy       bool   `json:"proxy"`
	Hosting     bool   `json:"hosting"`
	Source      string `json:"source"`
	PTR         string `json:"ptr"`
}

type ScamalyticsInfo struct {
	Score      int    `json:"score"`
	HasScore   bool   `json:"has_score"`
	Risk       string `json:"risk"`
	AnonVPN    bool   `json:"anon_vpn"`
	PublicProx bool   `json:"public_proxy"`
}

type WaitlistInfo struct {
	NeedsWaitlist bool   `json:"needs_waitlist"`
	AlreadyJoined bool   `json:"already_joined"`
	State         string `json:"state"`
	IsGeoGated    bool   `json:"is_geo_gated"`
	Source        string `json:"source"`
	Reason        string `json:"reason"`
}

type Client struct {
	ctx                context.Context
	Bundle             *mproxy.ClientBundle
	Profile            string
	Lang               string
	AcceptLanguage     string
	Region             string
	ClientTimezone     string
	WaterfallID        string
	ViewportWD         string
	ViewportDPR        string
	CSRF               string
	AccountID          string
	FRLAccessToken     string
	PasswordEncryption *PasswordEncryption
	TOSVersion         string
	HomeURL            string
	TimeoutSec         int
	CookieExps         map[string]int64
	WindowsWebView     bool
	apiBaseURL         string
}

func (c *Client) baseURL() string {
	if c != nil && strings.TrimSpace(c.apiBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.apiBaseURL), "/")
	}
	return BaseURL
}

// FalcoConfig captures the session configuration returned by GET https://muse.ai/api/falco.
type FalcoConfig struct {
	AppID     string         `json:"appId"`
	User      map[string]any `json:"user"`
	MachineID string         `json:"machineId"`
}

// EmbedRPCMetric records one Noise gateway RPC timing sample reported via POST /api/falco.
type EmbedRPCMetric struct {
	Method     string
	DurationNs int64
	OriginMs   int64
}

// WindowsEmbedBootstrapResult summarizes the best-effort Windows 7.16.0.0 Embed WebView2 bootstrap calls.
type WindowsEmbedBootstrapResult struct {
	AuthCheckStatus      int    `json:"auth_check_status,omitempty"`
	SessionStatus        int    `json:"session_status,omitempty"`
	FalcoConfigOK        bool   `json:"falco_config_ok,omitempty"`
	StatefulSharingOK    bool   `json:"stateful_sharing_ok,omitempty"`
	PeerInvitesPendingOK bool   `json:"peer_invites_pending_ok,omitempty"`
	ClientIPOK           bool   `json:"client_ip_ok,omitempty"`
	FalcoPostedOK        bool   `json:"falco_posted_ok,omitempty"`
	VMID                 string `json:"vm_id,omitempty"`
}

func FormatAcceptLanguage(lang string) string {
	raw := strings.TrimSpace(lang)
	if raw == "" || strings.EqualFold(raw, "auto") {
		raw = "en-US"
	}
	if strings.Contains(raw, ",") || strings.Contains(raw, ";") {
		return raw
	}
	norm := strings.ReplaceAll(raw, "_", "-")
	parts := strings.Split(norm, "-")
	base := strings.ToLower(parts[0])
	if len(parts) >= 2 && parts[1] != "" {
		tag := base + "-" + strings.ToUpper(parts[1])
		if base == "en" {
			return fmt.Sprintf("%s,en;q=0.9", tag)
		}
		return fmt.Sprintf("%s,%s;q=0.9,en-US;q=0.8,en;q=0.7", tag, base)
	}
	if base == "en" {
		return "en-US,en;q=0.9"
	}
	return fmt.Sprintf("%s,en-US;q=0.9,en;q=0.8", base)
}

func LangFromCountry(cc, def string) string {
	if def == "" {
		def = "en-US"
	}
	if v, ok := CountryToLang[strings.ToUpper(strings.TrimSpace(cc))]; ok {
		return v
	}
	return def
}

func regionFromLang(lang string) string {
	primary := strings.TrimSpace(strings.Split(strings.Split(lang, ",")[0], ";")[0])
	parts := regexp.MustCompile(`[-_]`).Split(primary, -1)
	for _, p := range parts[1:] {
		if len(p) == 2 && isASCIIAlpha(p) {
			return strings.ToUpper(p)
		}
	}
	return ""
}

func isASCIIAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func NewClient(ctx context.Context, proxyURI, profileName, lang string, timeoutSec int) (*Client, error) {
	if profileName == "" {
		profileName = "chrome131"
	}
	if timeoutSec <= 0 {
		timeoutSec = 45
	}
	bundle, err := mproxy.NewHTTPClient(ctx, proxyURI, profileName, timeoutSec, true)
	if err != nil {
		return nil, err
	}
	initLang := strings.TrimSpace(lang)
	if initLang == "" || strings.EqualFold(initLang, "auto") {
		initLang = "en-US"
	}
	vp := viewports[rand.Intn(len(viewports))]
	lowProf := strings.ToLower(strings.TrimSpace(profileName))
	if strings.Contains(lowProf, "safari") && strings.Contains(lowProf, "ios") {
		vp = iosSafariViewports[rand.Intn(len(iosSafariViewports))]
	}
	return &Client{
		ctx:            ctx,
		Bundle:         bundle,
		Profile:        profileName,
		Lang:           initLang,
		AcceptLanguage: FormatAcceptLanguage(initLang),
		Region:         regionFromLang(initLang),
		WaterfallID:    uuid.NewString(),
		ViewportWD:     vp[0],
		ViewportDPR:    vp[1],
		TOSVersion:     DefaultTOSVersion,
		HomeURL:        BaseURL + "/",
		TimeoutSec:     timeoutSec,
		CookieExps:     map[string]int64{},
	}, nil
}

func (c *Client) Close() {
	if c != nil && c.Bundle != nil {
		c.Bundle.Close()
	}
}

func (c *Client) SetContext(ctx context.Context) {
	if c != nil && ctx != nil {
		c.ctx = ctx
	}
}

func (c *Client) SetLang(lang string) string {
	return c.SetLangWithRegion(lang, "")
}

func (c *Client) SetLangWithRegion(lang, region string) string {
	norm := strings.TrimSpace(lang)
	if norm == "" || strings.EqualFold(norm, "auto") {
		norm = "en-US"
	}
	c.Lang = norm
	c.AcceptLanguage = FormatAcceptLanguage(norm)
	if reg := strings.ToUpper(strings.TrimSpace(region)); reg != "" {
		c.Region = reg
	} else {
		c.Region = regionFromLang(norm)
	}
	return norm
}

const (
	IOSSafari182UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1"
	IOSSafari260UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1"
)

// HasWebSessionCookies returns true only when an actual Web session cookie (hatch_sess=) is present,
// avoiding false Web fallbacks on mobile-only accounts carrying just datr=.
func HasWebSessionCookies(raw string) bool {
	return strings.Contains(raw, "hatch_sess=")
}

// HasOneTapCookie returns true when the 90-day __Host-hatch_one_tap renewal cookie is present.
func HasOneTapCookie(raw string) bool {
	return strings.Contains(raw, "__Host-hatch_one_tap=")
}

func (c *Client) isIOSSafariProfile() bool {
	low := strings.ToLower(strings.TrimSpace(c.Profile))
	return strings.Contains(low, "safari") && strings.Contains(low, "ios")
}

func (c *Client) applyChromeHeaders(req *http.Request, extra map[string]string) {
	if c.isIOSSafariProfile() {
		ua := IOSSafari182UA
		if strings.Contains(strings.ToLower(c.Profile), "safari26") {
			ua = IOSSafari260UA
		}
		req.Header.Set("user-agent", ua)
		req.Header.Set("accept-language", c.AcceptLanguage)
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		req.Header[http.PHeaderOrderKey] = []string{":method", ":scheme", ":path", ":authority"}
		req.Header[http.HeaderOrderKey] = []string{
			"accept",
			"sec-fetch-site",
			"accept-encoding",
			"sec-fetch-mode",
			"origin",
			"user-agent",
			"accept-language",
			"referer",
			"content-length",
			"content-type",
			"sec-fetch-dest",
			"priority",
			"x-hatch-csrf-token",
			"x-hatch-waterfall-id",
			"x-hatch-caa-reg-entry-point",
			"cookie",
		}
		return
	}
	if c.WindowsWebView {
		req.Header.Set("user-agent", WindowsWebViewUA)
		req.Header.Set("sec-ch-ua", WindowsWebViewSecCHUA)
		req.Header.Set("sec-ch-ua-mobile", "?0")
		req.Header.Set("sec-ch-ua-platform", `"Windows"`)
		req.Header.Set("accept-language", c.AcceptLanguage)
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		// Verified on official Windows 7.16.0.0 capture: WebView2 Embed requests do not send X-Hatch-Client-Timezone.
		req.Header.Del("x-hatch-client-timezone")
		req.Header[http.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
		req.Header[http.HeaderOrderKey] = []string{
			"content-length",
			"pragma",
			"cache-control",
			"sec-ch-ua-platform",
			"x-hatch-csrf-token",
			"x-hatch-waterfall-id",
			"x-hatch-caa-reg-entry-point",
			"user-agent",
			"sec-ch-ua",
			"content-type",
			"sec-ch-ua-mobile",
			"upgrade-insecure-requests",
			"accept",
			"origin",
			"sec-fetch-site",
			"sec-fetch-mode",
			"sec-fetch-user",
			"sec-fetch-dest",
			"referer",
			"accept-encoding",
			"accept-language",
			"x-hatch-client-timezone",
			"priority",
			"cookie",
		}
		return
	}
	req.Header.Set("user-agent", Chrome131UA)
	req.Header.Set("sec-ch-ua", Chrome131SecCHUA)
	req.Header.Set("sec-ch-ua-mobile", "?0")
	req.Header.Set("sec-ch-ua-platform", `"macOS"`)
	req.Header.Set("accept-language", c.AcceptLanguage)
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	req.Header[http.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
	req.Header[http.HeaderOrderKey] = []string{
		"content-length",
		"cache-control",
		"sec-ch-ua-platform",
		"x-hatch-csrf-token",
		"x-hatch-waterfall-id",
		"x-hatch-caa-reg-entry-point",
		"user-agent",
		"sec-ch-ua",
		"content-type",
		"sec-ch-ua-mobile",
		"upgrade-insecure-requests",
		"accept",
		"origin",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"referer",
		"accept-encoding",
		"accept-language",
		"x-hatch-client-timezone",
		"priority",
		"cookie",
	}
}

func (c *Client) headersJSON(extra ...map[string]string) map[string]string {
	h := map[string]string{
		"accept":         "*/*",
		"content-type":   "application/json",
		"origin":         BaseURL,
		"referer":        BaseURL + "/",
		"sec-fetch-site": "same-origin",
		"sec-fetch-mode": "cors",
		"sec-fetch-dest": "empty",
	}
	if tz := strings.TrimSpace(c.ClientTimezone); tz != "" {
		h["x-hatch-client-timezone"] = tz
	}
	for _, m := range extra {
		for k, v := range m {
			h[k] = v
		}
	}
	return h
}

func (c *Client) headersGET(extra ...map[string]string) map[string]string {
	h := map[string]string{
		"accept":         "*/*",
		"referer":        BaseURL + "/",
		"sec-fetch-site": "same-origin",
		"sec-fetch-mode": "cors",
		"sec-fetch-dest": "empty",
	}
	if tz := strings.TrimSpace(c.ClientTimezone); tz != "" {
		h["x-hatch-client-timezone"] = tz
	}
	for _, m := range extra {
		for k, v := range m {
			h[k] = v
		}
	}
	return h
}

func (c *Client) headersHTML(direct bool, extra ...map[string]string) map[string]string {
	h := map[string]string{
		"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
		"sec-fetch-mode":            "navigate",
		"sec-fetch-dest":            "document",
		"upgrade-insecure-requests": "1",
		"priority":                  "u=0, i",
	}
	if tz := strings.TrimSpace(c.ClientTimezone); tz != "" {
		h["x-hatch-client-timezone"] = tz
	}
	if direct {
		h["sec-fetch-site"] = "none"
		h["sec-fetch-user"] = "?1"
	} else {
		h["sec-fetch-site"] = "same-origin"
	}
	for _, m := range extra {
		for k, v := range m {
			h[k] = v
		}
	}
	return h
}

func (c *Client) authHeaders() map[string]string {
	h := c.headersJSON()
	h["x-hatch-waterfall-id"] = c.WaterfallID
	h["x-hatch-caa-reg-entry-point"] = "login_home"
	if c.CSRF != "" {
		h["x-hatch-csrf-token"] = c.CSRF
	}
	return h
}

type rawResp struct {
	StatusCode int
	Body       []byte
	Headers    http.Header
	FinalURL   string
}

// IsTransientTLSError identifies transient TLS/socket/EOF transport errors safe to retry idempotently.
func IsTransientTLSError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, kw := range []string{
		"ssl_error_syscall",
		"ssl_connect",
		"connection closed abruptly",
		"connection reset by peer",
		"empty reply from server",
		"recv failure",
		"unexpected eof",
		"eof",
		"tls handshake timeout",
		"remote error: tls",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func (c *Client) doReq(method, targetURL, step string, headers map[string]string, body []byte, followRedirects bool) (*rawResp, error) {
	if !followRedirects {
		c.Bundle.Client.SetFollowRedirect(false)
		defer c.Bundle.Client.SetFollowRedirect(true)
	}

	reqCtx := c.ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if reqCtx.Err() != nil {
			return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s 已取消: %v", step, reqCtx.Err())}
		}
		var bodyReader io.Reader
		if body != nil {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, targetURL, bodyReader)
		if err != nil {
			return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s build request: %v", step, err)}
		}
		c.applyChromeHeaders(req, headers)

		resp, err := c.Bundle.Client.Do(req)
		if err != nil {
			lastErr = err
			if IsTransientTLSError(err) && attempt < 2 {
				select {
				case <-time.After(time.Duration(1000+rand.Intn(1500)) * time.Millisecond):
				case <-reqCtx.Done():
					return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s 已取消: %v", step, reqCtx.Err())}
				}
				continue
			}
			return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s 网络异常: %v", step, err)}
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if IsTransientTLSError(readErr) && attempt < 2 {
				select {
				case <-time.After(time.Duration(1000+rand.Intn(1500)) * time.Millisecond):
				case <-reqCtx.Done():
					return nil, &MuseError{Step: step, StatusCode: resp.StatusCode, Message: fmt.Sprintf("%s 已取消: %v", step, reqCtx.Err())}
				}
				continue
			}
			return nil, &MuseError{Step: step, StatusCode: resp.StatusCode, Message: fmt.Sprintf("%s 读取响应失败: %v", step, readErr)}
		}
		finalURL := targetURL
		if resp.Request != nil && resp.Request.URL != nil {
			finalURL = resp.Request.URL.String()
		}
		if c.CookieExps == nil {
			c.CookieExps = map[string]int64{}
		}
		HarvestSetCookieExpiries(resp.Header, c.CookieExps)
		return &rawResp{
			StatusCode: resp.StatusCode,
			Body:       data,
			Headers:    resp.Header,
			FinalURL:   finalURL,
		}, nil
	}
	return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s 网络异常: %v", step, lastErr)}
}

func parseJSONMap(b []byte) map[string]any {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return map[string]any{}
	}
	return m
}

func (c *Client) makeErr(step string, r *rawResp) error {
	m := parseJSONMap(r.Body)
	errType, _ := m["type"].(string)
	detail, _ := m["display_detail"].(string)
	if detail == "" {
		detail, _ = m["detail"].(string)
	}
	if detail == "" {
		s := string(r.Body)
		if len(s) > 200 {
			s = s[:200]
		}
		detail = s
	}
	prefix := fmt.Sprintf("%s %d", step, r.StatusCode)
	if errType != "" {
		prefix += fmt.Sprintf(" (%s)", errType)
	}
	return &MuseError{
		Step:       step,
		StatusCode: r.StatusCode,
		ErrorType:  errType,
		Message:    fmt.Sprintf("%s: %s", prefix, detail),
		Payload:    m,
	}
}

func (c *Client) SetCookie(rawURL, name, value, domain string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return
	}
	ck := &http.Cookie{
		Name:   name,
		Value:  value,
		Path:   "/",
		Domain: domain,
	}
	c.Bundle.Client.SetCookies(u, []*http.Cookie{ck})
}

func (c *Client) ExportCookiesHeader() string {
	targets := []struct {
		rawURL string
		prio   int
	}{
		{"https://muse.ai/", 3},
		{"https://auth.meta.com/", 2},
		{"https://accountscenter.meta.com/", 2},
		{"https://meta.com/", 1},
	}
	vals := map[string]string{}
	prios := map[string]int{}
	order := []string{}
	for _, t := range targets {
		u, _ := url.Parse(t.rawURL)
		for _, ck := range c.Bundle.Client.GetCookies(u) {
			if ck.Name == "" {
				continue
			}
			if _, ok := vals[ck.Name]; !ok {
				order = append(order, ck.Name)
			}
			if oldP, ok := prios[ck.Name]; !ok || t.prio >= oldP {
				vals[ck.Name] = ck.Value
				prios[ck.Name] = t.prio
			}
		}
	}
	parts := make([]string, 0, len(order))
	for _, k := range order {
		parts = append(parts, k+"="+vals[k])
	}
	return strings.Join(parts, "; ")
}

var cookieTimeLayouts = []string{
	time.RFC1123,
	time.RFC1123Z,
	time.RFC850,
	"Mon, 02-Jan-2006 15:04:05 MST",
	"Mon, 2-Jan-2006 15:04:05 MST",
	"Mon, 02 Jan 2006 15:04:05 -0700",
}

func parseCookieTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range cookieTimeLayouts {
		if tm, err := time.Parse(layout, s); err == nil {
			return tm, true
		}
	}
	return time.Time{}, false
}

// HarvestSetCookieExpiries extracts Expires / Max-Age Unix timestamps from Set-Cookie headers into expMap.
func HarvestSetCookieExpiries(headers http.Header, expMap map[string]int64) {
	if headers == nil || expMap == nil {
		return
	}
	now := time.Now()
	for _, rawSC := range headers.Values("Set-Cookie") {
		segs := strings.Split(rawSC, ";")
		if len(segs) == 0 {
			continue
		}
		nv := strings.SplitN(strings.TrimSpace(segs[0]), "=", 2)
		if len(nv) != 2 {
			continue
		}
		name := strings.TrimSpace(nv[0])
		val := strings.TrimSpace(nv[1])
		if name == "" {
			continue
		}
		var maxAgeSet bool
		var maxAge int64
		var expTS int64
		for _, attr := range segs[1:] {
			a := strings.TrimSpace(attr)
			if a == "" {
				continue
			}
			kv := strings.SplitN(a, "=", 2)
			key := strings.ToLower(strings.TrimSpace(kv[0]))
			v := ""
			if len(kv) == 2 {
				v = strings.TrimSpace(kv[1])
			}
			if key == "max-age" {
				if sec, err := strconv.ParseInt(v, 10, 64); err == nil {
					maxAgeSet = true
					maxAge = sec
				}
			} else if key == "expires" {
				if tm, ok := parseCookieTime(v); ok {
					expTS = tm.Unix()
				}
			}
		}
		if maxAgeSet {
			if maxAge <= 0 || val == "" {
				continue
			}
			expMap[name] = now.Unix() + maxAge
		} else if expTS > now.Unix() {
			expMap[name] = expTS
		}
	}
}

// HasVMLCookie reports whether cookieHeader contains a non-empty hatch_vml cookie.
func HasVMLCookie(cookieHeader string) bool {
	for _, part := range strings.Split(cookieHeader, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.TrimSpace(kv[0]) == "hatch_vml" && strings.TrimSpace(kv[1]) != "" {
			return true
		}
	}
	return false
}

// ExportCookiesExpJSON serializes a cookie-expiry timestamp map for DB storage.
func ExportCookiesExpJSON(expMap map[string]int64) string {
	if len(expMap) == 0 {
		return ""
	}
	b, err := json.Marshal(expMap)
	if err != nil {
		return ""
	}
	return string(b)
}

// ParseCookiesExpJSON parses stored cookie expiry timestamps.
func ParseCookiesExpJSON(raw string) map[string]int64 {
	out := map[string]int64{}
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "{") {
		return out
	}
	_ = json.Unmarshal([]byte(s), &out)
	return out
}

// ExportCookiesWithExpiry returns both the cookie header string and gathered expiry Unix timestamps.
func (c *Client) ExportCookiesWithExpiry() (string, map[string]int64) {
	hdr := c.ExportCookiesHeader()
	exp := map[string]int64{}
	for k, v := range c.CookieExps {
		if v > 0 {
			exp[k] = v
		}
	}
	for _, rawURL := range []string{"https://muse.ai/", "https://auth.meta.com/", "https://accountscenter.meta.com/", "https://meta.com/"} {
		u, _ := url.Parse(rawURL)
		for _, ck := range c.Bundle.Client.GetCookies(u) {
			if ck.Name != "" && !ck.Expires.IsZero() && ck.Expires.Year() > 1970 {
				if ts := ck.Expires.Unix(); ts > exp[ck.Name] {
					exp[ck.Name] = ts
				}
			}
		}
	}
	return hdr, exp
}

func (c *Client) LoadCookiesHeader(header string) int {
	raw := strings.TrimSpace(header)
	if raw == "" {
		return 0
	}
	museURL, _ := url.Parse("https://muse.ai/")
	metaURL, _ := url.Parse("https://meta.com/")
	authURL, _ := url.Parse("https://auth.meta.com/")
	count := 0
	for _, part := range strings.Split(raw, ";") {
		item := strings.TrimSpace(part)
		idx := strings.Index(item, "=")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(item[:idx])
		val := strings.TrimSpace(item[idx+1:])
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, "__Host-") {
			c.Bundle.Client.SetCookies(museURL, []*http.Cookie{{Name: name, Value: val, Path: "/"}})
		} else {
			c.Bundle.Client.SetCookies(museURL, []*http.Cookie{{Name: name, Value: val, Domain: ".muse.ai", Path: "/"}})
			if name == "locale" || name == "fs" {
				c.Bundle.Client.SetCookies(metaURL, []*http.Cookie{{Name: name, Value: val, Domain: ".meta.com", Path: "/"}})
				c.Bundle.Client.SetCookies(authURL, []*http.Cookie{{Name: name, Value: val, Domain: ".auth.meta.com", Path: "/"}})
			}
		}
		if name == "wd" && val != "" {
			c.ViewportWD = val
		}
		if name == "dpr" && val != "" {
			c.ViewportDPR = val
		}
		count++
	}
	return count
}

func (c *Client) InheritCookiesFrom(other *Client, onlyNames map[string]bool) {
	if other == nil {
		return
	}
	urls := []string{"https://muse.ai/", "https://auth.meta.com/", "https://accountscenter.meta.com/"}
	for _, raw := range urls {
		u, _ := url.Parse(raw)
		for _, ck := range other.Bundle.Client.GetCookies(u) {
			if onlyNames != nil && !onlyNames[ck.Name] {
				continue
			}
			c.Bundle.Client.SetCookies(u, []*http.Cookie{ck})
		}
	}
}

func (c *Client) SetUILocale(locale string) string {
	raw := strings.TrimSpace(locale)
	if raw == "" {
		return ""
	}
	norm := strings.ReplaceAll(raw, "-", "_")
	if !strings.Contains(norm, "_") {
		switch strings.ToLower(norm) {
		case "zh":
			norm = "zh_CN"
		case "ja":
			norm = "ja_JP"
		case "en":
			norm = "en_US"
		case "ko":
			norm = "ko_KR"
		case "de":
			norm = "de_DE"
		}
	} else {
		p := strings.SplitN(norm, "_", 2)
		norm = strings.ToLower(p[0]) + "_" + strings.ToUpper(p[1])
	}
	themeJSON, _ := json.Marshal(map[string]string{"locale": norm})
	c.SetCookie("https://muse.ai/", "theme", url.QueryEscape(string(themeJSON)), ".muse.ai")
	c.SetCookie("https://auth.meta.com/", "locale", norm, ".auth.meta.com")
	c.SetCookie("https://meta.com/", "locale", norm, ".meta.com")
	return norm
}

// ---------- IP & Scamalytics Inspection ----------

func (c *Client) SetTimezone(tz string) {
	if c == nil {
		return
	}
	if s := strings.TrimSpace(tz); s != "" {
		c.ClientTimezone = s
	}
}

func (c *Client) InspectExitIP() (*ExitIPInfo, error) {
	info, err := inspectExitIPWithGet(func(targetURL, step, accept string) (*rawResp, error) {
		return c.doReq("GET", targetURL, step, map[string]string{"accept": accept}, nil, true)
	})
	if err == nil && info != nil {
		tz := ResolveIPTimezone(info.Timezone, info.CountryCode, c.Lang)
		info.Timezone = tz
		if tz != "" && (tz != "UTC" || c.ClientTimezone == "") {
			c.SetTimezone(tz)
		}
	}
	return info, err
}

func inspectExitIPWithGet(getFn func(targetURL, step, accept string) (*rawResp, error)) (*ExitIPInfo, error) {
	info := &ExitIPInfo{}
	r, err := getFn("http://ip-api.com/json/?fields=status,query,country,countryCode,regionName,city,timezone,isp,org,mobile,proxy,hosting", "inspect_exit_ip", "application/json")
	if err == nil && r != nil && r.StatusCode == 200 {
		m := parseJSONMap(r.Body)
		if st, _ := m["status"].(string); st == "success" {
			info.IP, _ = m["query"].(string)
			info.Country, _ = m["country"].(string)
			cc, _ := m["countryCode"].(string)
			info.CountryCode = strings.ToUpper(strings.TrimSpace(cc))
			info.Region, _ = m["regionName"].(string)
			info.City, _ = m["city"].(string)
			info.Timezone, _ = m["timezone"].(string)
			info.ISP, _ = m["isp"].(string)
			info.Org, _ = m["org"].(string)
			info.Mobile, _ = m["mobile"].(bool)
			info.Proxy, _ = m["proxy"].(bool)
			info.Hosting, _ = m["hosting"].(bool)
			info.Source = "ip-api"
		}
	}
	if info.IP == "" || !IsValidIANATimezone(info.Timezone) {
		if wr, wErr := getFn("https://ipwho.is/", "inspect_exit_ip_ipwho", "application/json"); wErr == nil && wr != nil && wr.StatusCode == 200 {
			m := parseJSONMap(wr.Body)
			if okVal, _ := m["success"].(bool); okVal {
				if tzObj, ok := m["timezone"].(map[string]any); ok {
					if tzID, _ := tzObj["id"].(string); strings.TrimSpace(tzID) != "" {
						info.Timezone = strings.TrimSpace(tzID)
					}
				}
				if info.IP == "" {
					info.IP, _ = m["ip"].(string)
					info.Country, _ = m["country"].(string)
					cc, _ := m["country_code"].(string)
					info.CountryCode = strings.ToUpper(strings.TrimSpace(cc))
					info.Region, _ = m["region"].(string)
					info.City, _ = m["city"].(string)
					if conn, ok := m["connection"].(map[string]any); ok {
						info.ISP, _ = conn["isp"].(string)
						info.Org, _ = conn["org"].(string)
					}
					info.Source = "ipwho"
				}
			}
		}
	}
	if info.IP == "" {
		endpoints := []string{"https://api.myip.com", "https://api.ipify.org?format=json", "https://ifconfig.me/ip"}
		for _, ep := range endpoints {
			rr, e := getFn(ep, "exit_ip", "*/*")
			if e != nil || rr == nil || rr.StatusCode != 200 {
				continue
			}
			if strings.Contains(ep, "ifconfig") {
				ip := strings.TrimSpace(strings.Split(string(rr.Body), "\n")[0])
				if ip != "" && len(ip) <= 64 && !strings.Contains(ip, " ") {
					info.IP = ip
					info.Source = "fallback"
					break
				}
			} else {
				m := parseJSONMap(rr.Body)
				if ip, _ := m["ip"].(string); ip != "" {
					info.IP = strings.TrimSpace(ip)
					if cc, _ := m["cc"].(string); cc != "" && info.CountryCode == "" {
						info.CountryCode = strings.ToUpper(strings.TrimSpace(cc))
					}
					if ctry, _ := m["country"].(string); ctry != "" && info.Country == "" {
						info.Country = strings.TrimSpace(ctry)
					}
					info.Source = "fallback"
					break
				}
			}
		}
	}
	if info.IP == "" {
		return nil, fmt.Errorf("failed to resolve exit IP")
	}
	if names, err := net.LookupAddr(info.IP); err == nil && len(names) > 0 {
		info.PTR = strings.TrimSuffix(names[0], ".")
	}
	return info, nil
}

// LookupIPGeoBatch resolves country/city/ISP metadata for up to 100 IPs per request via ip-api.com batch API.
func LookupIPGeoBatch(ctx context.Context, ips []string) map[string]ExitIPInfo {
	out := map[string]ExitIPInfo{}
	seen := map[string]bool{}
	clean := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || seen[ip] || net.ParseIP(ip) == nil {
			continue
		}
		seen[ip] = true
		clean = append(clean, ip)
	}
	if len(clean) == 0 {
		return out
	}
	hc := &stdhttp.Client{Timeout: 20 * time.Second}
	for i := 0; i < len(clean); i += 100 {
		if ctx.Err() != nil {
			break
		}
		end := i + 100
		if end > len(clean) {
			end = len(clean)
		}
		chunk := clean[i:end]
		payload, err := json.Marshal(chunk)
		if err != nil {
			continue
		}
		req, err := stdhttp.NewRequestWithContext(ctx, stdhttp.MethodPost,
			"http://ip-api.com/batch?fields=status,query,country,countryCode,city,isp",
			bytes.NewReader(payload))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err == nil && resp != nil {
			if resp.StatusCode == 200 {
				var rows []struct {
					Status      string `json:"status"`
					Query       string `json:"query"`
					Country     string `json:"country"`
					CountryCode string `json:"countryCode"`
					City        string `json:"city"`
					ISP         string `json:"isp"`
				}
				if decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rows); decErr == nil {
					for _, r := range rows {
						ip := strings.TrimSpace(r.Query)
						cc := strings.ToUpper(strings.TrimSpace(r.CountryCode))
						if r.Status == "success" && ip != "" && cc != "" {
							out[ip] = ExitIPInfo{
								IP:          ip,
								Country:     strings.TrimSpace(r.Country),
								CountryCode: cc,
								City:        strings.TrimSpace(r.City),
								ISP:         strings.TrimSpace(r.ISP),
								Source:      "ip-api-batch",
							}
						}
					}
				}
			}
			resp.Body.Close()
		}
		if end < len(clean) {
			select {
			case <-ctx.Done():
				return out
			case <-time.After(1200 * time.Millisecond):
			}
		}
	}
	return out
}

var (
	scamScoreRe = regexp.MustCompile(`"score"\s*:\s*"(\d+)"`)
	scamRiskRe  = regexp.MustCompile(`"risk"\s*:\s*"([^"]+)"`)
	scamVPNRe   = regexp.MustCompile(`(?i)Anonymizing VPN</th>\s*<td[^>]*>\s*Yes`)
	scamProxyRe = regexp.MustCompile(`(?i)(?:Public|Web) Proxy</th>\s*<td[^>]*>\s*Yes`)
)

func (c *Client) CheckScamalytics(ip string) (*ScamalyticsInfo, error) {
	r, err := c.doReq("GET", "https://scamalytics.com/ip/"+ip, "scamalytics", c.headersHTML(true), nil, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("scamalytics HTTP %d", r.StatusCode)
	}
	txt := string(r.Body)
	out := &ScamalyticsInfo{
		AnonVPN:    scamVPNRe.MatchString(txt),
		PublicProx: scamProxyRe.MatchString(txt),
	}
	if m := scamScoreRe.FindStringSubmatch(txt); len(m) > 1 {
		fmt.Sscanf(m[1], "%d", &out.Score)
		out.HasScore = true
	}
	if m := scamRiskRe.FindStringSubmatch(txt); len(m) > 1 {
		out.Risk = m[1]
	}
	return out, nil
}

// ---------- Core Muse.ai Protocol ----------

func (c *Client) OpenHome() (*rawResp, error) {
	r, err := c.doReq("GET", BaseURL+"/", "open_home", c.headersHTML(true), nil, true)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(r.FinalURL, BaseURL) {
		c.HomeURL = r.FinalURL
	}
	c.SetCookie("https://muse.ai/", "wd", c.ViewportWD, ".muse.ai")
	c.SetCookie("https://muse.ai/", "dpr", c.ViewportDPR, ".muse.ai")
	return r, nil
}

func (c *Client) ConsentStatus() (map[string]any, error) {
	r, err := c.doReq("GET", BaseURL+"/api/consent/status", "consent/status", c.headersGET(map[string]string{"referer": c.HomeURL}), nil, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("consent/status", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *Client) updateTOSVersion(m map[string]any) {
	if tos, ok := m["tos"].(map[string]any); ok {
		if ver, _ := tos["content_version"].(string); ver != "" {
			c.TOSVersion = ver
		}
	}
}

func (c *Client) updateAuthMeta(m map[string]any) {
	if meta, ok := m["auth_meta_session"].(map[string]any); ok {
		if id, _ := meta["frl_account_id"].(string); id != "" {
			c.AccountID = id
		}
		if tok, _ := meta["frl_access_token"].(string); tok != "" {
			c.FRLAccessToken = tok
		}
	}
}

func (c *Client) Restart() (string, error) {
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/restart", "restart", c.headersJSON(map[string]string{
		"referer":              c.HomeURL,
		"x-hatch-waterfall-id": c.WaterfallID,
	}), []byte("{}"), true)
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return "", c.makeErr("restart", r)
	}
	m := parseJSONMap(r.Body)
	c.CSRF, _ = m["csrf_token"].(string)
	if pe, ok := m["password_encryption"].(map[string]any); ok {
		kid := 0
		if f, ok := pe["key_id"].(float64); ok {
			kid = int(f)
		}
		pk, _ := pe["public_key"].(string)
		if pk != "" {
			c.PasswordEncryption = &PasswordEncryption{KeyID: kid, PublicKey: pk}
		}
	}
	c.updateTOSVersion(m)
	if fs, _ := m["flow_state"].(string); fs == "new" {
		if _, err := c.Start(); err != nil {
			return "", err
		}
	}
	return c.CSRF, nil
}

func (c *Client) Start() (map[string]any, error) {
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/start", "start", c.authHeaders(), []byte("{}"), true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("start", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *Client) SendOTP(email string) (map[string]any, error) {
	body := map[string]any{"contact_point": strings.TrimSpace(email)}
	if c.Region != "" {
		body["region"] = c.Region
	}
	raw, _ := json.Marshal(body)
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/send-otp", "send-otp", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("send-otp", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *Client) ConfirmOTP(code string) (map[string]any, error) {
	body := map[string]any{
		"otp_code":                        strings.TrimSpace(code),
		"remember_device":                 true,
		"supports_muse_link_transparency": true,
		"security_key_related_origins":    true,
	}
	raw, _ := json.Marshal(body)
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/confirm-otp", "confirm-otp", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("confirm-otp", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTOSVersion(m)
	c.updateAuthMeta(m)
	return m, nil
}

// ConfirmPassword attempts native Web password login (/api/auth/native/confirm-password).
func (c *Client) ConfirmPassword(password string) (map[string]any, error) {
	if c.PasswordEncryption == nil {
		return nil, &MuseError{Step: "confirm-password", Message: "missing password_encryption key"}
	}
	enc, err := mcrypto.EncryptBrowserPassword(password, c.PasswordEncryption.KeyID, c.PasswordEncryption.PublicKey, 0)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(map[string]any{
		"password":                     enc,
		"remember_device":              true,
		"security_key_related_origins": true,
	})
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/confirm-password", "confirm-password", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("confirm-password", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTOSVersion(m)
	c.updateAuthMeta(m)
	return m, nil
}

func (c *Client) SelectAccount(accountID string) (map[string]any, error) {
	raw, _ := json.Marshal(map[string]any{
		"account_id":                   accountID,
		"remember_device":              true,
		"security_key_related_origins": true,
	})
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/select-account", "select-account", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("select-account", r)
	}
	m := parseJSONMap(r.Body)
	c.updateAuthMeta(m)
	return m, nil
}

func (c *Client) RegisterCompletion(dob, firstName, lastName, password string) (map[string]any, error) {
	body := map[string]any{
		"date_of_birth":       dob,
		"tos_content_version": c.TOSVersion,
		"remember_device":     true,
	}
	if strings.TrimSpace(firstName) != "" {
		body["first_name"] = strings.TrimSpace(firstName)
	}
	if strings.TrimSpace(lastName) != "" {
		body["last_name"] = strings.TrimSpace(lastName)
	}
	if password != "" {
		if c.PasswordEncryption == nil {
			return nil, &MuseError{Step: "register-completion", Message: "missing password_encryption key"}
		}
		enc, err := mcrypto.EncryptBrowserPassword(password, c.PasswordEncryption.KeyID, c.PasswordEncryption.PublicKey, 0)
		if err != nil {
			return nil, err
		}
		body["password"] = enc
	}
	raw, _ := json.Marshal(body)
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/register-completion", "register-completion", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("register-completion", r)
	}
	m := parseJSONMap(r.Body)
	c.updateAuthMeta(m)
	return m, nil
}

func (c *Client) RecoveryStart(contactPoint string) (map[string]any, error) {
	body := map[string]any{}
	if strings.TrimSpace(contactPoint) != "" {
		body["contact_point"] = strings.TrimSpace(contactPoint)
	}
	raw, _ := json.Marshal(body)
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/recovery-start", "recovery-start", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("recovery-start", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *Client) RecoverySendCode(optionID string) (map[string]any, error) {
	raw, _ := json.Marshal(map[string]any{"option_id": optionID})
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/recovery-send-code", "recovery-send-code", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("recovery-send-code", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *Client) RecoveryConfirmCode(code string) (map[string]any, error) {
	raw, _ := json.Marshal(map[string]any{"code": strings.TrimSpace(code)})
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/recovery-confirm-code", "recovery-confirm-code", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("recovery-confirm-code", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *Client) RecoverySelectAccount(accountID string) (map[string]any, error) {
	raw, _ := json.Marshal(map[string]any{"account_id": accountID})
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/recovery-select-account", "recovery-select-account", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("recovery-select-account", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *Client) RecoveryComplete(newPassword string) (map[string]any, error) {
	if c.PasswordEncryption == nil {
		return nil, &MuseError{Step: "recovery-complete", Message: "missing password_encryption key"}
	}
	enc, err := mcrypto.EncryptBrowserPassword(newPassword, c.PasswordEncryption.KeyID, c.PasswordEncryption.PublicKey, 0)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(map[string]any{
		"password":                     enc,
		"logout_other_sessions":        false,
		"security_key_related_origins": true,
	})
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/recovery-complete", "recovery-complete", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("recovery-complete", r)
	}
	m := parseJSONMap(r.Body)
	c.updateAuthMeta(m)
	return m, nil
}

func (c *Client) TwoFactorVerify(methodID, code string) (map[string]any, error) {
	raw, _ := json.Marshal(map[string]any{
		"method_id":                    strings.TrimSpace(methodID),
		"code":                         strings.TrimSpace(code),
		"remember_device":              true,
		"security_key_related_origins": true,
	})
	r, err := c.doReq("POST", BaseURL+"/api/auth/native/two-factor", "two-factor", c.authHeaders(), raw, true)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("two-factor", r)
	}
	m := parseJSONMap(r.Body)
	c.updateAuthMeta(m)
	return m, nil
}

func (c *Client) SaveAccount(referer string) (*rawResp, error) {
	if referer == "" {
		referer = BaseURL + "/"
	}
	return c.doReq("POST", BaseURL+"/api/auth/save-account", "save-account", c.headersGET(map[string]string{
		"origin":  BaseURL,
		"referer": referer,
	}), nil, true)
}

func (c *Client) AuthCheck() (int, map[string]any, error) {
	base := c.baseURL()
	extra := map[string]string{"origin": base}
	if c.WindowsWebView {
		extra["pragma"] = "no-cache"
		extra["cache-control"] = "no-cache"
		extra["referer"] = base + "/"
	}
	r, err := c.doReq("POST", base+"/api/auth/check", "auth/check", c.headersGET(extra), nil, true)
	if err != nil {
		return 0, nil, err
	}
	return r.StatusCode, parseJSONMap(r.Body), nil
}

func (c *Client) AgeVerificationStatus() (int, map[string]any, error) {
	r, err := c.doReq("GET", BaseURL+"/api/hatch/age-verification/status", "age-verification/status", c.headersGET(), nil, true)
	if err != nil {
		return 0, nil, err
	}
	return r.StatusCode, parseJSONMap(r.Body), nil
}

func (c *Client) defaultDisclosureText() string {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(strings.Split(strings.Split(c.Lang, ",")[0], ";")[0]), "_", "-"))
	switch {
	case strings.HasPrefix(p, "ja"):
		return DisclosureTextJA
	case strings.HasPrefix(p, "de"):
		return DisclosureTextDE
	case p == "zh-tw" || p == "zh-hk" || strings.HasPrefix(p, "zh-hant"):
		return DisclosureTextZHTW
	default:
		return DisclosureTextEN
	}
}

func (c *Client) AcceptTOS(referer string) (*rawResp, error) {
	if referer == "" {
		referer = BaseURL + "/access/disclosure"
	}
	raw, _ := json.Marshal(map[string]any{
		"saw_meta_ai_tos":          false,
		"client_request_timestamp": fmt.Sprintf("%d", time.Now().Unix()),
		"entry_point":              "web_onboarding_flow",
		"nux_type":                 "ROW",
		"disclosure_version":       "HATCH_ROW_v0",
		"disclosure_text":          c.defaultDisclosureText(),
	})
	return c.doReq("POST", BaseURL+"/api/hatch/accept-tos", "accept-tos", c.headersJSON(map[string]string{"referer": referer}), raw, true)
}

func (c *Client) InviteStatus() (*rawResp, error) {
	return c.doReq("GET", BaseURL+"/api/hatch/invite", "invite", c.headersGET(), nil, true)
}

func (c *Client) IsLive() bool {
	r, err := c.InviteStatus()
	return err == nil && r.StatusCode == 200
}

var (
	geoGatedRe      = regexp.MustCompile(`\\?"isGeoGated\\?"\s*:\s*true`)
	waitlistStateRe = regexp.MustCompile(`\\?"(?:waitlist_state|state)\\?"\s*:\s*\\?"(joined|pending_invite|not_joined|waitlist_choice|waitlisted)\\?"`)
	vmIDRe          = regexp.MustCompile(`(?:vmId|vm_id)[\\"\s:]+([0-9a-fA-F-]{36})`)
)

func (c *Client) CheckWaitlistStatus() (*WaitlistInfo, error) {
	rAcc, err := c.doReq("GET", BaseURL+"/access", "access", c.headersHTML(false), nil, false)
	if err != nil {
		return nil, err
	}
	loc := strings.TrimSpace(rAcc.Headers.Get("Location"))
	accText := string(rAcc.Body)
	if strings.Contains(accText, "HatchOnboardingCheckpointPending") ||
		strings.Contains(accText, "auth_checkpoint_redirect") ||
		strings.Contains(loc, "/access/verification") {
		return &WaitlistInfo{Reason: "checkpoint_or_verification", Source: "hatch_web"}, nil
	}

	rWL, err := c.doReq("GET", BaseURL+"/access/waitlist", "access/waitlist", c.headersHTML(false, map[string]string{"referer": BaseURL + "/access"}), nil, false)
	if err != nil {
		return nil, err
	}
	wlLoc := strings.TrimSpace(rWL.Headers.Get("Location"))
	wlText := string(rWL.Body)
	if rWL.StatusCode == 200 {
		if strings.Contains(wlText, "HatchOnboardingCheckpointPending") || strings.Contains(wlText, "auth_checkpoint_redirect") {
			return &WaitlistInfo{Reason: "checkpoint_or_verification", Source: "hatch_web"}, nil
		}
		isGeo := geoGatedRe.MatchString(wlText)
		src := "hatch_web"
		if isGeo {
			src = "geogated_web"
		}
		state := "waitlist_choice"
		if m := waitlistStateRe.FindStringSubmatch(wlText); len(m) > 1 {
			state = m[1]
		}
		already := state == "joined" || state == "waitlisted" || state == "pending_invite"
		return &WaitlistInfo{
			NeedsWaitlist: true,
			AlreadyJoined: already,
			State:         state,
			IsGeoGated:    isGeo,
			Source:        src,
			Reason:        "waitlist_page",
		}, nil
	}
	if rWL.StatusCode >= 300 && rWL.StatusCode < 400 && !strings.Contains(loc, "/access/waitlist") {
		return &WaitlistInfo{Reason: "redirect:" + wlLoc, Source: "hatch_web"}, nil
	}
	return &WaitlistInfo{Reason: fmt.Sprintf("http-%d", rWL.StatusCode), Source: "hatch_web"}, nil
}

func (c *Client) JoinWaitlist(source string) (bool, string, map[string]any, error) {
	if source == "" {
		source = "hatch_web"
	}
	raw, _ := json.Marshal(map[string]string{"source": source})
	r, err := c.doReq("POST", BaseURL+"/api/hatch/waitlist", "waitlist", c.headersJSON(map[string]string{
		"origin":  BaseURL,
		"referer": BaseURL + "/access/waitlist",
	}), raw, true)
	if err != nil {
		return false, "", nil, err
	}
	m := parseJSONMap(r.Body)
	st, _ := m["status"].(string)
	suc, _ := m["success"].(bool)
	ok := (r.StatusCode == 200 || r.StatusCode == 201) && suc && (st == "waitlisted" || st == "admitted" || st == "activated")
	return ok, st, m, nil
}

func (c *Client) WakeVM() (string, error) {
	r, err := c.doReq("GET", BaseURL+"/?aymh_complete=1", "wake_vm(page)", c.headersHTML(false, map[string]string{"referer": c.HomeURL}), nil, true)
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 {
		return "", c.makeErr("wake_vm(page)", r)
	}
	m := vmIDRe.FindStringSubmatch(string(r.Body))
	if len(m) < 2 {
		return "", nil
	}
	vmID := m[1]
	raw, _ := json.Marshal(map[string]any{
		"vm_id":              vmID,
		"retry_count":        0,
		"connect_attempt_id": uuid.NewString(),
		"wake_trigger":       "resume",
	})
	wakeExtra := map[string]string{}
	if tz := strings.TrimSpace(c.ClientTimezone); tz != "" {
		wakeExtra["x-hatch-client-timezone"] = tz
	}
	wr, err := c.doReq("POST", BaseURL+"/api/hatch/vm/wake", "vm/wake", c.headersJSON(wakeExtra), raw, true)
	if err != nil {
		return "", err
	}
	if wr.StatusCode != 200 && wr.StatusCode != 201 && wr.StatusCode != 202 && wr.StatusCode != 204 {
		return "", c.makeErr("vm/wake", wr)
	}
	return vmID, nil
}

func (c *Client) StatefulSharing() error {
	_, err := c.doReq("POST", BaseURL+"/api/hatch/stateful-sharing", "stateful-sharing", c.headersJSON(), []byte("{}"), true)
	return err
}

func parseRedeemResponse(statusCode int, body []byte) (bool, string) {
	m := parseJSONMap(body)
	suc, _ := m["success"].(bool)
	rs, _ := m["redemptionStatus"].(string)
	if strings.TrimSpace(rs) == "" {
		rs, _ = m["redemption_status"].(string)
	}
	rsTrim := strings.TrimSpace(rs)
	rsNorm := strings.ToLower(rsTrim)

	if statusCode == 200 {
		if ar, _ := m["alreadyRedeemed"].(bool); ar {
			return false, "already_redeemed"
		}
		if ar, _ := m["already_redeemed"].(bool); ar {
			return false, "already_redeemed"
		}
		if rsNorm == "already_redeemed" {
			return false, "already_redeemed"
		}
		if rsNorm == "redeemed" || rsNorm == "ok" || rsNorm == "success" {
			return true, rsTrim
		}
		if rsNorm == "pending" {
			return false, "pending"
		}
		if suc {
			if rsNorm != "" {
				return false, rsTrim
			}
			return true, "redeemed"
		}
	}
	if rsNorm == "pending" {
		return false, "pending"
	}

	// Normalize localized & English exhausted / invalid / already-redeemed messages cleanly.
	var textParts []string
	for _, k := range []string{"reason", "error_code", "type", "display_detail", "detail", "message", "error_description", "error", "title"} {
		if s, _ := m[k].(string); strings.TrimSpace(s) != "" {
			textParts = append(textParts, strings.TrimSpace(s))
		}
	}
	rawStr := strings.TrimSpace(string(body))
	if rawStr != "" {
		textParts = append(textParts, rawStr)
	}
	joinedLow := strings.ToLower(strings.Join(textParts, " | "))

	isAuthOrRateLimitHTTP := statusCode == 401 || statusCode == 403 || statusCode == 429 || statusCode >= 500
	isRateLimitMsg := strings.Contains(joinedLow, "rate limit") ||
		strings.Contains(joinedLow, "rate_limit") ||
		strings.Contains(joinedLow, "too many request") ||
		strings.Contains(joinedLow, "request limit") ||
		strings.Contains(joinedLow, "daily limit") ||
		strings.Contains(joinedLow, "hourly limit") ||
		strings.Contains(joinedLow, "ip limit") ||
		strings.Contains(joinedLow, "concurrent limit") ||
		strings.Contains(joinedLow, "频率过快") ||
		strings.Contains(joinedLow, "请求过于频繁") ||
		strings.Contains(joinedLow, "请求限制")
	isAuthContextMsg := strings.Contains(joinedLow, "session") ||
		strings.Contains(joinedLow, "token") ||
		strings.Contains(joinedLow, "account") ||
		strings.Contains(joinedLow, "user") ||
		strings.Contains(joinedLow, "login") ||
		strings.Contains(joinedLow, "auth") ||
		strings.Contains(joinedLow, "checkpoint") ||
		strings.Contains(joinedLow, "세션") ||
		strings.Contains(joinedLow, "토큰") ||
		strings.Contains(joinedLow, "계정") ||
		strings.Contains(joinedLow, "セッション") ||
		strings.Contains(joinedLow, "トークン") ||
		strings.Contains(joinedLow, "アカウント") ||
		strings.Contains(joinedLow, "会话") ||
		strings.Contains(joinedLow, "令牌") ||
		strings.Contains(joinedLow, "账号") ||
		strings.Contains(joinedLow, "登录")

	if !isAuthOrRateLimitHTTP && !isRateLimitMsg {
		if strings.Contains(joinedLow, "남은 사용 횟수가 없습니다") ||
			(strings.Contains(joinedLow, "사용 횟수") && (strings.Contains(joinedLow, "없습니다") || strings.Contains(joinedLow, "소진") || strings.Contains(joinedLow, "초과"))) ||
			strings.Contains(joinedLow, "残りの使用回数") ||
			(strings.Contains(joinedLow, "使用回数") && (strings.Contains(joinedLow, "ありません") || strings.Contains(joinedLow, "上限"))) ||
			strings.Contains(joinedLow, "no remaining uses") ||
			strings.Contains(joinedLow, "no uses remaining") ||
			strings.Contains(joinedLow, "out of uses") ||
			strings.Contains(joinedLow, "usage limit") ||
			strings.Contains(joinedLow, "redeem limit") ||
			strings.Contains(joinedLow, "redemption limit") ||
			strings.Contains(joinedLow, "max uses") ||
			strings.Contains(joinedLow, "maximum uses") ||
			strings.Contains(joinedLow, "fully redeemed") ||
			strings.Contains(joinedLow, "used_up") ||
			strings.Contains(joinedLow, "used up") ||
			strings.Contains(joinedLow, "invite_exhausted") ||
			(strings.Contains(joinedLow, "limit reached") && !isAuthContextMsg) ||
			strings.Contains(joinedLow, "已达上限") ||
			strings.Contains(joinedLow, "次数已满") ||
			strings.Contains(joinedLow, "已用完") ||
			strings.Contains(joinedLow, "没有剩余") ||
			strings.Contains(joinedLow, "次数不足") {
			return false, "used_up"
		}

		if strings.Contains(joinedLow, "already_redeemed") ||
			strings.Contains(joinedLow, "already redeemed") ||
			strings.Contains(joinedLow, "이미 사용") ||
			strings.Contains(joinedLow, "已兑换") {
			return false, "already_redeemed"
		}

		if strings.Contains(joinedLow, "invalid referral") ||
			strings.Contains(joinedLow, "invalid invite") ||
			strings.Contains(joinedLow, "invalid code") ||
			strings.Contains(joinedLow, "code not found") ||
			strings.Contains(joinedLow, "invite not found") ||
			(!isAuthContextMsg && (strings.Contains(joinedLow, "유효하지 않은") ||
				strings.Contains(joinedLow, "존재하지 않는") ||
				strings.Contains(joinedLow, "無効") ||
				strings.Contains(joinedLow, "邀请码无效") ||
				strings.Contains(joinedLow, "不存在"))) {
			return false, "invalid"
		}
	}

	reason, _ := m["reason"].(string)
	if isAuthOrRateLimitHTTP || isRateLimitMsg {
		reason = ""
	}
	if reason == "" && rsTrim != "" && !isAuthOrRateLimitHTTP && !isRateLimitMsg {
		reason = rsTrim
	}
	if reason == "" {
		for _, k := range []string{"display_detail", "detail", "message", "error_description", "error", "title"} {
			if msg, _ := m[k].(string); strings.TrimSpace(msg) != "" {
				msg = strings.TrimSpace(msg)
				if len(msg) > 120 {
					msg = msg[:120]
				}
				reason = fmt.Sprintf("http-%d:%s", statusCode, msg)
				break
			}
		}
		if reason == "" {
			if len(rawStr) > 120 {
				rawStr = rawStr[:120]
			}
			if rawStr != "" {
				reason = fmt.Sprintf("http-%d:%s", statusCode, rawStr)
			} else {
				reason = fmt.Sprintf("http-%d", statusCode)
			}
		}
	}
	return false, reason
}

// SessionStatus queries https://muse.ai/api/session (renewing 48h hatch_vml cookie & returning workspace vm_id/vm_state).
func (c *Client) SessionStatus() (int, map[string]any, error) {
	base := c.baseURL()
	r, err := c.doReq("GET", base+"/api/session", "session", c.headersGET(map[string]string{
		"referer": base + "/thread/new",
	}), nil, false)
	if err != nil {
		return 0, nil, err
	}
	return r.StatusCode, parseJSONMap(r.Body), nil
}

// WakeVMByID sends POST /api/hatch/vm/wake directly with an already-known vm_id.
func (c *Client) WakeVMByID(vmID string) error {
	vid := strings.TrimSpace(vmID)
	if vid == "" {
		return fmt.Errorf("missing vm_id")
	}
	raw, _ := json.Marshal(map[string]any{
		"vm_id":              vid,
		"retry_count":        0,
		"connect_attempt_id": uuid.NewString(),
	})
	wakeExtra := map[string]string{}
	if tz := strings.TrimSpace(c.ClientTimezone); tz != "" {
		wakeExtra["x-hatch-client-timezone"] = tz
	}
	wr, err := c.doReq("POST", BaseURL+"/api/hatch/vm/wake", "vm/wake", c.headersJSON(wakeExtra), raw, false)
	if err != nil {
		return err
	}
	if wr.StatusCode != 200 && wr.StatusCode != 201 && wr.StatusCode != 202 && wr.StatusCode != 204 {
		return c.makeErr("vm/wake", wr)
	}
	return nil
}

// RenewOneTap performs Web One-Tap silent renewal (/api/auth/native/restart -> saved-accounts -> one-tap-login)
// using __Host-hatch_one_tap to obtain fresh 30d hatch_sess + 90d __Host-hatch_one_tap cookies.
func (c *Client) RenewOneTap(existingCookies string, existingExp map[string]int64) (string, map[string]int64, error) {
	if !HasOneTapCookie(existingCookies) {
		return "", nil, fmt.Errorf("缺少 __Host-hatch_one_tap 免密凭据")
	}
	mergedExp := map[string]int64{}
	for k, v := range existingExp {
		if v > 0 {
			mergedExp[k] = v
		}
	}
	// Load non-sess cookies first so restart/one-tap handshakes use __Host-hatch_one_tap + hatch_native_auth_device cleanly
	museURL, _ := url.Parse(BaseURL + "/")
	var stripped []string
	for _, part := range strings.Split(existingCookies, ";") {
		it := strings.TrimSpace(part)
		idx := strings.Index(it, "=")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(it[:idx])
		if name == "hatch_sess" || name == "hatch_vml" {
			continue
		}
		stripped = append(stripped, it)
	}
	_ = museURL
	c.LoadCookiesHeader(strings.Join(stripped, "; "))

	rRes, err := c.doReq("POST", BaseURL+"/api/auth/native/restart", "one-tap/restart", c.headersJSON(map[string]string{
		"referer": BaseURL + "/login",
	}), []byte("{}"), false)
	if err != nil {
		return "", nil, err
	}
	if rRes.StatusCode != 200 && rRes.StatusCode != 201 {
		return "", nil, c.makeErr("one-tap/restart", rRes)
	}
	jRes := parseJSONMap(rRes.Body)
	csrf, _ := jRes["csrf_token"].(string)
	if csrf == "" {
		return "", nil, fmt.Errorf("one-tap/restart 未返回 csrf_token")
	}
	c.CSRF = csrf
	saved, _ := jRes["saved_accounts"].([]any)
	if len(saved) == 0 {
		rSav, err := c.doReq("POST", BaseURL+"/api/auth/native/saved-accounts", "one-tap/saved-accounts", c.headersJSON(map[string]string{
			"referer":            BaseURL + "/login",
			"x-hatch-csrf-token": csrf,
		}), []byte("{}"), false)
		if err != nil {
			return "", nil, err
		}
		if rSav.StatusCode != 200 {
			return "", nil, c.makeErr("one-tap/saved-accounts", rSav)
		}
		jSav := parseJSONMap(rSav.Body)
		saved, _ = jSav["saved_accounts"].([]any)
	}
	savedID := ""
	for _, raw := range saved {
		if m, ok := raw.(map[string]any); ok {
			id, _ := m["saved_account_id"].(string)
			avail, hasAvail := m["one_tap_available"].(bool)
			if id != "" && (!hasAvail || avail) {
				savedID = id
				break
			}
		}
	}
	if savedID == "" {
		return "", nil, fmt.Errorf("One-Tap 免密卡片不可用或已失效")
	}
	body, _ := json.Marshal(map[string]any{
		"saved_account_id":             savedID,
		"security_key_related_origins": false,
	})
	rLogin, err := c.doReq("POST", BaseURL+"/api/auth/native/one-tap-login", "one-tap/login", c.headersJSON(map[string]string{
		"referer":            BaseURL + "/login",
		"x-hatch-csrf-token": csrf,
	}), body, false)
	if err != nil {
		return "", nil, err
	}
	if rLogin.StatusCode != 200 && rLogin.StatusCode != 201 && rLogin.StatusCode != 302 && rLogin.StatusCode != 303 {
		return "", nil, c.makeErr("one-tap/login", rLogin)
	}
	if rLogin.StatusCode == 200 || rLogin.StatusCode == 201 {
		jl := parseJSONMap(rLogin.Body)
		if ot, _ := jl["one_tap"].(string); ot == "unavailable" {
			return "", nil, fmt.Errorf("One-Tap 免密续签不可用")
		}
		if st, _ := jl["registration_state"].(string); st == "two_factor_required" {
			return "", nil, fmt.Errorf("One-Tap 免密续签需要 2FA")
		}
	}
	hdr, exp := c.ExportCookiesWithExpiry()
	for k, v := range exp {
		if v > 0 {
			mergedExp[k] = v
		}
	}
	if !HasWebSessionCookies(hdr) {
		return "", nil, fmt.Errorf("One-Tap 免密续签未下发新 hatch_sess")
	}
	return hdr, mergedExp, nil
}

func summarizeRedeemBody(statusCode int, body []byte) string {
	s := strings.TrimSpace(string(body))
	if s == "" {
		return fmt.Sprintf("http=%d (empty)", statusCode)
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 220 {
		s = s[:220] + "…"
	}
	return fmt.Sprintf("http=%d %s", statusCode, s)
}

func (c *Client) Redeem(code string) (bool, string, error) {
	ok, reason, _, err := c.RedeemWithDetail(code)
	return ok, reason, err
}

func (c *Client) RedeemWithDetail(code string) (bool, string, string, error) {
	raw, _ := json.Marshal(map[string]any{
		"code":                     strings.TrimSpace(code),
		"supportsRedemptionStatus": true,
	})
	r, err := c.doReq("POST", BaseURL+"/api/hatch/invite-code/redeem", "redeem", c.headersJSON(), raw, true)
	if err != nil {
		return false, "", "", err
	}
	ok, reason := parseRedeemResponse(r.StatusCode, r.Body)
	return ok, reason, summarizeRedeemBody(r.StatusCode, r.Body), nil
}

func (c *Client) ScratchCode() (string, error) {
	r, err := c.doReq("POST", BaseURL+"/api/hatch/invite", "scratch_code", c.headersJSON(), []byte("{}"), true)
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 {
		return "", nil
	}
	m := parseJSONMap(r.Body)
	code, _ := m["code"].(string)
	return strings.TrimSpace(code), nil
}

func (c *Client) SendCAA(events []map[string]any) {
	if len(events) == 0 {
		return
	}
	raw, _ := json.Marshal(map[string]any{"events": events})
	_, _ = c.doReq("POST", BaseURL+"/api/auth/caa-events", "caa-events", c.headersJSON(map[string]string{"priority": "u=4, i"}), raw, true)
}

func (c *Client) SendFalco(sessionID string, events []map[string]any, userKind string) {
	if len(events) == 0 {
		return
	}
	if userKind == "" {
		userKind = "loggedOut"
	}
	raw, _ := json.Marshal(map[string]any{
		"sessionId": sessionID,
		"user":      map[string]string{"kind": userKind},
		"machineId": "not_set",
		"events":    events,
	})
	_, _ = c.doReq("POST", c.baseURL()+"/api/falco", "falco", c.headersJSON(), raw, true)
}

func (c *Client) windowsEmbedCORSHeaders(withOrigin, withNoCache bool) map[string]string {
	base := c.baseURL()
	h := map[string]string{
		"accept":         "*/*",
		"referer":        base + "/",
		"sec-fetch-site": "same-origin",
		"sec-fetch-mode": "cors",
		"sec-fetch-dest": "empty",
	}
	if withNoCache {
		h["pragma"] = "no-cache"
		h["cache-control"] = "no-cache"
	}
	if withOrigin {
		h["origin"] = base
	}
	return h
}

// FetchFalcoConfig sends GET /api/falco matching Windows Muse 7.16.0.0 WebView2 Embed SESSION #57.
func (c *Client) FetchFalcoConfig() (*FalcoConfig, error) {
	r, err := c.doReq("GET", c.baseURL()+"/api/falco", "falco/config", c.headersGET(c.windowsEmbedCORSHeaders(false, true)), nil, false)
	if err != nil {
		return nil, err
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return nil, c.makeErr("falco/config", r)
	}
	var cfg FalcoConfig
	if err := json.Unmarshal(r.Body, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// StatefulSharingEmpty sends empty-body POST /api/hatch/stateful-sharing matching Windows 7.16.0.0 SESSION #58.
func (c *Client) StatefulSharingEmpty() error {
	r, err := c.doReq("POST", c.baseURL()+"/api/hatch/stateful-sharing", "stateful-sharing", c.headersGET(c.windowsEmbedCORSHeaders(true, true)), nil, false)
	if err != nil {
		return err
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return c.makeErr("stateful-sharing", r)
	}
	return nil
}

// PeerInvitesPending sends empty-body POST /api/hatch/peer-invites/pending matching Windows 7.16.0.0 SESSION #69.
func (c *Client) PeerInvitesPending() error {
	r, err := c.doReq("POST", c.baseURL()+"/api/hatch/peer-invites/pending", "peer-invites/pending", c.headersGET(c.windowsEmbedCORSHeaders(true, true)), nil, false)
	if err != nil {
		return err
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return c.makeErr("peer-invites/pending", r)
	}
	return nil
}

// FetchClientIP sends GET /api/client-ip matching Windows 7.16.0.0 SESSION #80.
func (c *Client) FetchClientIP() (string, error) {
	r, err := c.doReq("GET", c.baseURL()+"/api/client-ip", "client-ip", c.headersGET(c.windowsEmbedCORSHeaders(false, false)), nil, false)
	if err != nil {
		return "", err
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return "", c.makeErr("client-ip", r)
	}
	m := parseJSONMap(r.Body)
	if ip, _ := m["ip"].(string); strings.TrimSpace(ip) != "" {
		return strings.TrimSpace(ip), nil
	}
	return "", nil
}

// SendWindowsEmbedFalco posts HatchQuickLogModule perf telemetry to POST /api/falco matching Windows 7.16.0.0 SESSION #72.
func (c *Client) SendWindowsEmbedFalco(cfg *FalcoConfig, embedSessionID, vmID string, pageLoadMs int64, metrics []EmbedRPCMetric) error {
	appID := "1830643830932821"
	machineID := "not_set"
	var user map[string]any
	if cfg != nil {
		if strings.TrimSpace(cfg.AppID) != "" {
			appID = strings.TrimSpace(cfg.AppID)
		}
		if strings.TrimSpace(cfg.MachineID) != "" {
			machineID = strings.TrimSpace(cfg.MachineID)
		}
		user = cfg.User
	}
	if len(user) == 0 {
		return fmt.Errorf("missing falco user config")
	}
	if strings.TrimSpace(embedSessionID) == "" {
		embedSessionID = uuid.NewString()
	}
	nowMs := time.Now().UnixMilli()
	if pageLoadMs <= 0 {
		pageLoadMs = nowMs - 1500
	}
	if len(metrics) == 0 {
		metrics = []EmbedRPCMetric{
			{Method: "client.register_capabilities", DurationNs: 190000000, OriginMs: nowMs - 650},
			{Method: "vm.health", DurationNs: 210000000, OriginMs: nowMs - 520},
			{Method: "sessions.list", DurationNs: 235000000, OriginMs: nowMs - 480},
			{Method: "peers.status", DurationNs: 225000000, OriginMs: nowMs - 440},
			{Method: "chat.themes", DurationNs: 258000000, OriginMs: nowMs - 258},
			{Method: "identity", DurationNs: 245000000, OriginMs: nowMs - 245},
		}
	}
	vmHost := ""
	if strings.TrimSpace(vmID) != "" {
		vmHost = strings.TrimSpace(vmID) + ".metaaivm.com"
	}
	type falcoAnnotations struct {
		JoinID              string `json:"join_id"`
		QPLJoinSourceClock  string `json:"qpl_join__source_clock"`
		TracePolicy         string `json:"trace_policy"`
		Method              string `json:"method"`
		Transport           string `json:"transport"`
		TraceType           string `json:"traceType"`
		SessionID           string `json:"session_id"`
		VMID                string `json:"vm_id"`
		VMHostname          string `json:"vm_hostname"`
		ClientSurface       string `json:"client_surface"`
		SourceAppID         string `json:"source_app_id"`
		SourceAppVersion    string `json:"source_app_version"`
		SourceAppBuild      string `json:"source_app_build"`
	}
	type falcoAnnotationsInt struct {
		QPLJoinAbsoluteTimeOriginMs int64 `json:"qpl_join__absolute_time_origin_ms"`
		PageLoadTs                  int64 `json:"page_load_ts"`
	}
	type falcoAnnotationsBool struct {
		QPLJoinSourceIsPrimary bool `json:"qpl_join__source_is_primary"`
		IsCVM                  bool `json:"is_cvm"`
	}
	type falcoPayload struct {
		MarkerID        int                  `json:"marker_id"`
		ActionID        int                  `json:"action_id"`
		SampleRate      int                  `json:"sample_rate"`
		DurationNs      int64                `json:"duration_ns"`
		Annotations     falcoAnnotations     `json:"annotations"`
		AnnotationsInt  falcoAnnotationsInt  `json:"annotations_int"`
		AnnotationsBool falcoAnnotationsBool `json:"annotations_bool"`
		QuicklogModule  string               `json:"quicklog_module"`
		QuicklogEvent   string               `json:"quicklog_event"`
		QuicklogAction  string               `json:"quicklog_action"`
		InstanceID      int                  `json:"instance_id"`
	}
	type falcoEventItem struct {
		Event    string `json:"event"`
		TimeInMs int64  `json:"timeInMs"`
		Payload  string `json:"payload"`
		Rate     int    `json:"rate"`
	}
	events := make([]falcoEventItem, 0, len(metrics))
	for i, mt := range metrics {
		durNs := mt.DurationNs
		if durNs <= 0 {
			durNs = 220000000
		}
		origMs := mt.OriginMs
		if origMs <= 0 {
			origMs = nowMs - (durNs / 1e6)
		}
		payloadObj := falcoPayload{
			MarkerID:   607390076,
			ActionID:   2,
			SampleRate: 1,
			DurationNs: durNs,
			Annotations: falcoAnnotations{
				JoinID:             uuid.NewString(),
				QPLJoinSourceClock: "unreliable",
				TracePolicy:        "hatch.gateway.request",
				Method:             mt.Method,
				Transport:          "noise",
				TraceType:          "INTERACTION",
				SessionID:          embedSessionID,
				VMID:               strings.TrimSpace(vmID),
				VMHostname:         vmHost,
				ClientSurface:      "windows_embed",
				SourceAppID:        WindowsNativeAppID,
				SourceAppVersion:   WindowsBuildVersion,
				SourceAppBuild:     WindowsBuildVersion,
			},
			AnnotationsInt: falcoAnnotationsInt{
				QPLJoinAbsoluteTimeOriginMs: origMs,
				PageLoadTs:                  pageLoadMs,
			},
			AnnotationsBool: falcoAnnotationsBool{
				QPLJoinSourceIsPrimary: true,
				IsCVM:                  false,
			},
			QuicklogModule: "HatchQuickLogModule",
			QuicklogEvent:  "INTERACTION",
			QuicklogAction: "SUCCESS",
			InstanceID:     i + 1,
		}
		pb, _ := json.Marshal(payloadObj)
		eventTimeMs := origMs + (durNs / 1e6)
		if eventTimeMs <= 0 {
			eventTimeMs = nowMs
		}
		events = append(events, falcoEventItem{
			Event:    "perf",
			TimeInMs: eventTimeMs,
			Payload:  string(pb),
			Rate:     1,
		})
	}
	var orderedUser any = user
	if len(user) == 3 {
		k, okK := user["kind"]
		id, okID := user["identifier"]
		cl, okCL := user["claims"]
		if okK && okID && okCL {
			orderedUser = struct {
				Kind       any `json:"kind"`
				Identifier any `json:"identifier"`
				Claims     any `json:"claims"`
			}{
				Kind:       k,
				Identifier: id,
				Claims:     cl,
			}
		}
	}
	raw, err := json.Marshal(struct {
		AppID     string           `json:"appId"`
		SessionID string           `json:"sessionId"`
		User      any              `json:"user"`
		MachineID string           `json:"machineId"`
		Events    []falcoEventItem `json:"events"`
	}{
		AppID:     appID,
		SessionID: uuid.NewString(),
		User:      orderedUser,
		MachineID: machineID,
		Events:    events,
	})
	if err != nil {
		return err
	}
	r, err := c.doReq("POST", c.baseURL()+"/api/falco", "falco", c.headersJSON(c.windowsEmbedCORSHeaders(true, false)), raw, false)
	if err != nil {
		return err
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return c.makeErr("falco", r)
	}
	return nil
}

// RunWindowsEmbedBootstrap executes the best-effort Windows 7.16.0.0 WebView2 Embed startup sequence:
// POST /api/auth/check -> [GET /api/session when vmID is empty] -> GET /api/falco -> POST /api/hatch/stateful-sharing
// -> POST /api/hatch/peer-invites/pending -> GET /api/client-ip -> POST /api/falco.
func (c *Client) RunWindowsEmbedBootstrap(embedSessionID, vmID string, pageLoadMs int64, metrics []EmbedRPCMetric) *WindowsEmbedBootstrapResult {
	return c.RunWindowsEmbedBootstrapWithOptions(embedSessionID, vmID, pageLoadMs, metrics, false)
}

// RunWindowsEmbedBootstrapWithOptions matches RunWindowsEmbedBootstrap and allows skipping POST /api/auth/check
// when SESSION #41 was already executed earlier in the Windows cold-start sequence. GET /api/session is only
// sent as a fallback when vmID is not already known.
func (c *Client) RunWindowsEmbedBootstrapWithOptions(embedSessionID, vmID string, pageLoadMs int64, metrics []EmbedRPCMetric, skipAuthCheck bool) *WindowsEmbedBootstrapResult {
	res := &WindowsEmbedBootstrapResult{VMID: strings.TrimSpace(vmID)}
	if c == nil {
		return res
	}
	if !skipAuthCheck {
		if ac, _, err := c.AuthCheck(); err == nil {
			res.AuthCheckStatus = ac
		}
	}
	if res.VMID == "" {
		if sc, sm, err := c.SessionStatus(); err == nil {
			res.SessionStatus = sc
			if sm != nil {
				res.VMID = extractVMID(sm)
			}
		}
	}
	cfg, fErr := c.FetchFalcoConfig()
	if fErr == nil && cfg != nil {
		res.FalcoConfigOK = true
	}
	if c.StatefulSharingEmpty() == nil {
		res.StatefulSharingOK = true
	}
	if c.PeerInvitesPending() == nil {
		res.PeerInvitesPendingOK = true
	}
	if ip, err := c.FetchClientIP(); err == nil && ip != "" {
		res.ClientIPOK = true
	}
	if cfg != nil && len(cfg.User) > 0 {
		if c.SendWindowsEmbedFalco(cfg, embedSessionID, res.VMID, pageLoadMs, metrics) == nil {
			res.FalcoPostedOK = true
		}
	}
	return res
}

// RandomDOB returns a random adult birth date YYYY-MM-DD (1978..2004).
func RandomDOB() string {
	year := 1978 + rand.Intn(27)
	month := 1 + rand.Intn(12)
	day := 1 + rand.Intn(28)
	return fmt.Sprintf("%04d-%02d-%02d", year, month, day)
}

type nameEntry struct {
	display string
	pinyin  string
}

var (
	jaLast = []nameEntry{
		{"佐藤", "sato"}, {"鈴木", "suzuki"}, {"高橋", "takahashi"}, {"田中", "tanaka"},
		{"渡辺", "watanabe"}, {"伊藤", "ito"}, {"山本", "yamamoto"}, {"中村", "nakamura"},
		{"小林", "kobayashi"}, {"加藤", "kato"}, {"吉田", "yoshida"}, {"山田", "yamada"},
		{"佐々木", "sasaki"}, {"山口", "yamaguchi"}, {"松本", "matsumoto"}, {"井上", "inoue"},
		{"木村", "kimura"}, {"林", "hayashi"}, {"斎藤", "saito"}, {"清水", "shimizu"},
		{"山崎", "yamazaki"}, {"森", "mori"}, {"池田", "ikeda"}, {"橋本", "hashimoto"},
		{"阿部", "abe"}, {"石川", "ishikawa"}, {"山下", "yamashita"}, {"中島", "nakajima"},
	}
	jaFirst = []nameEntry{
		{"翔太", "shota"}, {"蓮", "ren"}, {"陽翔", "haruto"}, {"大翔", "hiroto"},
		{"悠真", "yuma"}, {"健太", "kenta"}, {"美咲", "misaki"}, {"結衣", "yui"},
		{"葵", "aoi"}, {"陽菜", "hina"}, {"さくら", "sakura"}, {"凛", "rin"},
		{"湊", "minato"}, {"樹", "itsuki"}, {"蒼", "ao"}, {"朝陽", "asahi"},
		{"拓海", "takumi"}, {"海斗", "kaito"}, {"颯太", "sota"}, {"悠斗", "yuto"},
		{"芽依", "mei"}, {"莉子", "riko"}, {"杏", "an"}, {"結菜", "yuna"},
		{"心春", "koharu"}, {"朱莉", "akari"}, {"楓", "kaede"}, {"花", "hana"},
	}
	koLast = []nameEntry{
		{"김", "kim"}, {"이", "lee"}, {"박", "park"}, {"최", "choi"},
		{"정", "jung"}, {"강", "kang"}, {"조", "cho"}, {"윤", "yoon"},
		{"장", "jang"}, {"임", "lim"}, {"한", "han"}, {"오", "oh"},
		{"서", "seo"}, {"신", "shin"}, {"권", "kwon"}, {"황", "hwang"},
		{"안", "ahn"}, {"송", "song"}, {"류", "ryu"}, {"홍", "hong"},
	}
	koFirst = []nameEntry{
		{"민준", "minjun"}, {"서준", "seojun"}, {"도윤", "doyun"}, {"예준", "yejun"},
		{"시우", "siwoo"}, {"하준", "hajun"}, {"지호", "jiho"}, {"주원", "juwon"},
		{"지후", "jihu"}, {"준우", "junwoo"}, {"현우", "hyunwoo"}, {"건우", "geonwoo"},
		{"우진", "woojin"}, {"선우", "seonwoo"}, {"유준", "yujun"}, {"서연", "seoyeon"},
		{"서윤", "seoyun"}, {"지우", "jiwoo"}, {"서현", "seohyun"}, {"민서", "minseo"},
		{"하은", "haeun"}, {"하윤", "hayun"}, {"윤서", "yunseo"}, {"지유", "jiyu"},
		{"채원", "chaewon"}, {"수아", "sua"}, {"지아", "jia"}, {"다은", "daeun"},
		{"은서", "eunseo"}, {"수빈", "subin"},
	}
	viLast = []nameEntry{
		{"Nguyễn", "nguyen"}, {"Trần", "tran"}, {"Lê", "le"}, {"Phạm", "pham"},
		{"Hoàng", "hoang"}, {"Huỳnh", "huynh"}, {"Phan", "phan"}, {"Vũ", "vu"},
		{"Võ", "vo"}, {"Đặng", "dang"}, {"Bùi", "bui"}, {"Đỗ", "do"},
		{"Hồ", "ho"}, {"Ngô", "ngo"}, {"Dương", "duong"},
	}
	viFirst = []nameEntry{
		{"Minh", "minh"}, {"Anh", "anh"}, {"Huy", "huy"}, {"Khánh", "khanh"},
		{"Duy", "duy"}, {"Nam", "nam"}, {"Tuấn", "tuan"}, {"Hùng", "hung"},
		{"Đức", "duc"}, {"Quân", "quan"}, {"Hoàng", "hoang"}, {"Long", "long"},
		{"Linh", "linh"}, {"Trang", "trang"}, {"Hương", "huong"}, {"Thảo", "thao"},
		{"Ngọc", "ngoc"}, {"Hà", "ha"}, {"Chi", "chi"}, {"Mai", "mai"},
		{"Lan", "lan"}, {"Vy", "vy"}, {"Nhi", "nhi"}, {"Phương", "phuong"},
		{"Tú", "tu"},
	}
	thLast = []nameEntry{
		{"สมบูรณ์", "somboon"}, {"สวัสดิ์", "sawat"}, {"วัฒนา", "wattana"}, {"ประเสริฐ", "prasert"},
		{"เจริญ", "charoen"}, {"สุขสันต์", "suksan"}, {"ศรีสุข", "srisuk"}, {"วงศ์สุวรรณ", "wongsuwan"},
		{"ชัยชนะ", "chaichana"}, {"บุญมี", "boonmee"}, {"พิมพ์ใจ", "pimjai"}, {"แก้วมณี", "kaewmanee"},
		{"ทองดี", "thongdee"}, {"รุ่งเรือง", "rungruang"}, {"มั่งคั่ง", "mungkang"},
	}
	thFirst = []nameEntry{
		{"ธนา", "thana"}, {"กิตติ", "kitti"}, {"ณัฐพล", "nattapol"}, {"อนันต์", "anan"},
		{"ชัยวัฒน์", "chaiwat"}, {"วรพจน์", "worapot"}, {"ธีรภัทร", "theerapat"}, {"ภาคิน", "phakin"},
		{"พิชญ์", "pitch"}, {"นนท์", "non"}, {"ปวีณา", "paweena"}, {"สุภาวดี", "suphawadee"},
		{"พิมพ์ชนก", "pimchanok"}, {"ณัฐชา", "natcha"}, {"กมลชนก", "kamonchanok"}, {"วราภรณ์", "waraporn"},
		{"อริสา", "arisa"}, {"ชลธิชา", "chonticha"}, {"แพรวา", "praewa"}, {"ธิดา", "thida"},
		{"พลอย", "ploy"}, {"น้ำฝน", "namfon"}, {"มะลิ", "mali"}, {"จันทร์", "chan"},
		{"ฟ้า", "fah"},
	}
	esLast = []nameEntry{
		{"García", "garcia"}, {"Rodríguez", "rodriguez"}, {"Martínez", "martinez"}, {"Hernández", "hernandez"},
		{"López", "lopez"}, {"González", "gonzalez"}, {"Pérez", "perez"}, {"Sánchez", "sanchez"},
		{"Ramírez", "ramirez"}, {"Torres", "torres"}, {"Flores", "flores"}, {"Rivera", "rivera"},
		{"Gómez", "gomez"}, {"Díaz", "diaz"}, {"Cruz", "cruz"}, {"Morales", "morales"},
		{"Reyes", "reyes"}, {"Gutiérrez", "gutierrez"}, {"Ortiz", "ortiz"}, {"Chávez", "chavez"},
	}
	esFirst = []nameEntry{
		{"Mateo", "mateo"}, {"Santiago", "santiago"}, {"Sebastián", "sebastian"}, {"Alejandro", "alejandro"},
		{"Diego", "diego"}, {"Nicolás", "nicolas"}, {"Samuel", "samuel"}, {"Daniel", "daniel"},
		{"Emiliano", "emiliano"}, {"Carlos", "carlos"}, {"Gabriel", "gabriel"}, {"Luis", "luis"},
		{"Sofía", "sofia"}, {"Valentina", "valentina"}, {"Isabella", "isabella"}, {"Camila", "camila"},
		{"Valeria", "valeria"}, {"Lucía", "lucia"}, {"Mariana", "mariana"}, {"Elena", "elena"},
		{"Paula", "paula"}, {"Natalia", "natalia"}, {"Andrea", "andrea"}, {"Carmen", "carmen"},
		{"Regina", "regina"},
	}
	twLast = []nameEntry{
		{"陳", "chen"}, {"林", "lin"}, {"黃", "huang"}, {"張", "zhang"},
		{"李", "li"}, {"王", "wang"}, {"吳", "wu"}, {"劉", "liu"},
		{"蔡", "cai"}, {"楊", "yang"}, {"許", "xu"}, {"鄭", "zheng"},
		{"謝", "xie"}, {"郭", "guo"}, {"洪", "hong"}, {"邱", "qiu"},
		{"曾", "zeng"}, {"廖", "liao"}, {"賴", "lai"}, {"徐", "xu"},
		{"周", "zhou"}, {"葉", "ye"}, {"蘇", "su"}, {"莊", "zhuang"},
	}
	twFirst = []nameEntry{
		{"志明", "zhiming"}, {"冠宇", "guanyu"}, {"承翰", "chenghan"}, {"宗翰", "zonghan"},
		{"家豪", "jiahao"}, {"宇軒", "yuxuan"}, {"怡君", "yijun"}, {"雅婷", "yating"},
		{"佳穎", "jiaying"}, {"思妤", "siyu"}, {"宜臻", "yizhen"}, {"品妍", "pinyan"},
		{"柏翰", "bohan"}, {"宥廷", "youting"}, {"子軒", "zixuan"}, {"冠廷", "guanting"},
		{"建宏", "jianhong"}, {"俊傑", "junjie"}, {"佩珊", "peishan"}, {"惠雯", "huiwen"},
		{"心怡", "xinyi"}, {"詩涵", "shihan"}, {"詠晴", "yongqing"}, {"子晴", "ziqing"},
	}
	deLast = []nameEntry{
		{"Müller", "muller"}, {"Schmidt", "schmidt"}, {"Schneider", "schneider"}, {"Fischer", "fischer"},
		{"Weber", "weber"}, {"Meyer", "meyer"}, {"Wagner", "wagner"}, {"Becker", "becker"},
		{"Schulz", "schulz"}, {"Hoffmann", "hoffmann"}, {"Schäfer", "schafer"}, {"Koch", "koch"},
		{"Bauer", "bauer"}, {"Richter", "richter"}, {"Klein", "klein"}, {"Wolf", "wolf"},
		{"Schröder", "schroder"}, {"Neumann", "neumann"}, {"Schwarz", "schwarz"}, {"Zimmermann", "zimmermann"},
		{"Braun", "braun"}, {"Krüger", "kruger"},
	}
	deFirst = []nameEntry{
		{"Lukas", "lukas"}, {"Leon", "leon"}, {"Finn", "finn"}, {"Jonas", "jonas"},
		{"Felix", "felix"}, {"Paul", "paul"}, {"Hannah", "hannah"}, {"Mia", "mia"},
		{"Emma", "emma"}, {"Sofia", "sofia"}, {"Anna", "anna"}, {"Lena", "lena"},
		{"Maximilian", "maximilian"}, {"Elias", "elias"}, {"Noah", "noah"}, {"Ben", "ben"},
		{"Luis", "luis"}, {"Moritz", "moritz"}, {"Emilia", "emilia"}, {"Clara", "clara"},
		{"Marie", "marie"}, {"Laura", "laura"},
	}
	enLast = []nameEntry{
		{"Miller", "miller"}, {"Taylor", "taylor"}, {"Anderson", "anderson"}, {"Thomas", "thomas"},
		{"Jackson", "jackson"}, {"White", "white"}, {"Harris", "harris"}, {"Martin", "martin"},
		{"Clark", "clark"}, {"Lewis", "lewis"}, {"Walker", "walker"}, {"Hall", "hall"},
		{"Allen", "allen"}, {"Young", "young"}, {"King", "king"}, {"Wright", "wright"},
		{"Scott", "scott"}, {"Green", "green"}, {"Baker", "baker"}, {"Adams", "adams"},
		{"Nelson", "nelson"}, {"Hill", "hill"}, {"Campbell", "campbell"}, {"Mitchell", "mitchell"},
		{"Roberts", "roberts"}, {"Carter", "carter"}, {"Phillips", "phillips"}, {"Evans", "evans"},
		{"Turner", "turner"}, {"Parker", "parker"}, {"Collins", "collins"}, {"Edwards", "edwards"},
		{"Stewart", "stewart"}, {"Morris", "morris"}, {"Rogers", "rogers"},
	}
	enFirst = []nameEntry{
		{"Liam", "liam"}, {"Noah", "noah"}, {"Ethan", "ethan"}, {"Lucas", "lucas"},
		{"Mason", "mason"}, {"Olivia", "olivia"}, {"Emma", "emma"}, {"Sophia", "sophia"},
		{"Hannah", "hannah"}, {"Grace", "grace"}, {"James", "james"}, {"Oliver", "oliver"},
		{"Benjamin", "benjamin"}, {"Henry", "henry"}, {"Alexander", "alexander"}, {"Daniel", "daniel"},
		{"Matthew", "matthew"}, {"Samuel", "samuel"}, {"David", "david"}, {"Joseph", "joseph"},
		{"Owen", "owen"}, {"Jack", "jack"}, {"Ryan", "ryan"}, {"Nathan", "nathan"},
		{"Charlotte", "charlotte"}, {"Amelia", "amelia"}, {"Harper", "harper"}, {"Evelyn", "evelyn"},
		{"Abigail", "abigail"}, {"Emily", "emily"}, {"Chloe", "chloe"}, {"Ella", "ella"},
		{"Lily", "lily"}, {"Aria", "aria"}, {"Mia", "mia"},
	}
	wordFirst = []string{
		"River", "Sky", "Luna", "Nova", "Sage", "Reed", "Stone", "Brook",
		"Ash", "Wren", "Vale", "Rowan", "Briar", "Lake", "Storm", "Atlas",
		"Echo", "Orion", "Hazel", "Amber", "Ivy", "Dawn", "Jade", "Cole",
		"Ray", "Finn", "Leo", "Kai", "Zoe", "Milo", "Nora", "Iris",
		"Cora", "Eden", "Jude", "Theo", "Arlo", "Nico", "Kira", "Maya",
		"Skye", "Blair", "Quinn", "Vance", "Chase", "Rain", "Star", "Cloud",
	}
	wordLast = []string{
		"Reed", "Stone", "Brook", "Vale", "Frost", "Lake", "Storm", "Grant",
		"Hayes", "Cross", "Lane", "Ford", "West", "North", "Wood", "Moon",
		"Star", "Cloud", "Snow", "Pine", "Oak", "Leaf", "Wave", "Field",
		"Dale", "Glen", "Cliff", "Shaw", "Ward", "Bell", "Bird", "Fox",
		"Wolf", "Hawk", "Dove", "Rose", "Fern", "Moss", "Clay", "Flint",
		"Swift", "Bright", "Wild", "Calm", "Noble", "Clear", "Silver", "Gold",
	}
	asciiFirstPool []nameEntry
	asciiLastPool  []nameEntry
)

func titleASCII(s string) string {
	low := NormalizePinyinASCII(s)
	if low == "" {
		return ""
	}
	return strings.ToUpper(low[:1]) + low[1:]
}

func buildASCIIPool(groups [][]nameEntry, words []string) []nameEntry {
	seen := map[string]bool{}
	out := make([]nameEntry, 0, 256)
	add := func(raw string) {
		low := NormalizePinyinASCII(raw)
		if len(low) < 2 || seen[low] {
			return
		}
		seen[low] = true
		disp := strings.ToUpper(low[:1]) + low[1:]
		out = append(out, nameEntry{display: disp, pinyin: low})
	}
	for _, grp := range groups {
		for _, it := range grp {
			add(it.pinyin)
		}
	}
	for _, w := range words {
		add(w)
	}
	return out
}

func init() {
	asciiFirstPool = buildASCIIPool([][]nameEntry{
		enFirst, jaFirst, koFirst, viFirst, thFirst, esFirst, twFirst, deFirst,
	}, wordFirst)
	asciiLastPool = buildASCIIPool([][]nameEntry{
		enLast, jaLast, koLast, viLast, thLast, esLast, twLast, deLast,
	}, wordLast)
}

// NormalizePinyinASCII converts European accents/umlauts/eszett and filters down to lowercase ASCII letters [a-z].
func NormalizePinyinASCII(s string) string {
	r := strings.NewReplacer(
		"ä", "a", "ö", "o", "ü", "u", "ß", "ss",
		"Ä", "a", "Ö", "o", "Ü", "u",
		"á", "a", "à", "a", "â", "a", "ã", "a", "Á", "a", "À", "a", "Â", "a", "Ã", "a",
		"é", "e", "è", "e", "ê", "e", "ë", "e", "É", "e", "È", "e", "Ê", "e", "Ë", "e",
		"í", "i", "ì", "i", "î", "i", "ï", "i", "Í", "i", "Ì", "i", "Î", "i", "Ï", "i",
		"ó", "o", "ò", "o", "ô", "o", "õ", "o", "Ó", "o", "Ò", "o", "Ô", "o", "Õ", "o",
		"ú", "u", "ù", "u", "û", "u", "Ú", "u", "Ù", "u", "Û", "u",
		"ñ", "n", "Ñ", "n", "ç", "c", "Ç", "c",
	)
	s = strings.ToLower(r.Replace(strings.TrimSpace(s)))
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// RandomNameWithPinyin always returns pure ASCII letters (English names, romanized pinyin, or natural words)
// regardless of proxy country/language so registered names stay uniform ASCII while Accept-Language/device remain geo-aligned.
func RandomNameWithPinyin(_ string) (first, last, firstPinyin, lastPinyin string) {
	fe := asciiFirstPool[rand.Intn(len(asciiFirstPool))]
	le := asciiLastPool[rand.Intn(len(asciiLastPool))]
	return fe.display, le.display, fe.pinyin, le.pinyin
}

func RandomName(lang string) (first, last string) {
	first, last, _, _ = RandomNameWithPinyin(lang)
	return first, last
}
