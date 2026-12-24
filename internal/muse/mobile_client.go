package muse

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/url"
	"regexp"
	"strings"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"

	mcrypto "muse-go/internal/crypto"
	mproxy "muse-go/internal/proxy"
)

const (
	ClientModeAndroid   = "android"
	ClientModeWeb       = "web"
	ClientModeIOS       = "ios"
	ClientModeIOSSafari = "ios_safari"
	ClientModeWindows   = "windows"

	StefiAPIBase   = "https://api.muse.ai"
	StefiHatchBase = "https://hatch-api.meta.ai"

	// Extracted from com.facebook.aura (Muse Android v13.0.0.4.159)
	AndroidAppName     = "AuraForAndroid"
	AndroidPkgName     = "com.facebook.aura"
	AndroidAppVersion  = "13.0.0.4.159"
	AndroidBuildNumber = "1061801514"

	// Aligned with App Store Muse from Meta (muse.ipa: com.facebook.hatch, FBAppVersion=19.2.0.33.145, build 1136963031)
	IOSAppName     = "HatchForiOS"
	IOSBundleID    = "com.facebook.hatch"
	IOSAppVersion  = "19.2.0.33.145"
	IOSBuildNumber = "1136963031"

	// Aligned with Windows desktop Muse (Muse.Auth.dll v7.16.0.0, EndoForWindows / HatchWindows)
	WindowsAppName      = "EndoForWindows"
	WindowsProductName  = "HatchWindows"
	WindowsAppVersion   = "7.16.0.0"
	WindowsBuildVersion = "7.16.0.0"
	WindowsBuildNumber  = "0"
	WindowsNativeAppID  = "1741031240327962"

	DefaultMobileTOSVersion = "ntm_create_account:default_v1_meta_account_v3+docs_v2"
)

type androidDeviceSpec struct {
	MF, BD, DV, Build, SV, Density, W, H string
}

type iosDeviceSpec struct {
	HW, IOSVer, IOSBuild, Scale string
}

type windowsOSSpec struct {
	NTVer, OSBuild, Arch, Scale string
}

var windowsOSProfiles = []windowsOSSpec{
	{"10.0", "10.0.26300", "Win64; x64", "2"},
	{"10.0", "10.0.26100", "Win64; x64", "1"},
	{"10.0", "10.0.22631", "Win64; x64", "1.25"},
	{"10.0", "10.0.22621", "Win64; x64", "1.5"},
	{"10.0", "10.0.19045", "Win64; x64", "1"},
}

var androidDevices = []androidDeviceSpec{
	{"Google", "google", "Pixel 8", "AP2A.240805.005", "14", "2.625", "1080", "2400"},
	{"Google", "google", "Pixel 9 Pro", "AD1A.240905.004", "15", "3.0", "1280", "2856"},
	{"samsung", "samsung", "SM-S928B", "UP1A.231005.007", "14", "3.0", "1440", "3120"},
	{"samsung", "samsung", "SM-S921U", "UP1A.231005.007", "14", "2.625", "1080", "2340"},
	{"OnePlus", "OnePlus", "CPH2581", "UKQ1.230924.001", "14", "3.0", "1264", "2780"},
}

var iosDevices = []iosDeviceSpec{
	{"iPhone17,1", "26.2", "23C55", "3"},
	{"iPhone17,2", "26.2", "23C55", "3"},
	{"iPhone17,3", "26.3", "23D50", "3"},
	{"iPhone17,4", "26.2", "23C55", "3"},
	{"iPhone16,1", "26.1", "23B85", "3"},
	{"iPhone16,2", "26.1", "23B85", "3"},
	{"iPhone15,4", "26.0", "23A341", "3"},
	{"iPhone15,5", "26.1", "23B85", "3"},
	{"iPhone15,2", "26.0", "23A341", "3"},
	{"iPhone15,3", "26.1", "23B85", "3"},
}

var iosSafariViewports = [][2]string{
	{"390x844", "3"},
	{"393x852", "3"},
	{"402x874", "3"},
	{"430x932", "3"},
	{"440x956", "3"},
}

// NormalizeClientMode normalizes protocol mode input, defaulting to ios (then android, windows, web, ios_safari).
func NormalizeClientMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "ios", "ios_stefi", "hatch":
		return ClientModeIOS
	case "android", "android_stefi", "aura":
		return ClientModeAndroid
	case "windows", "win", "desktop", "windows_desktop":
		return ClientModeWindows
	case "web", "chrome", "desktop_web":
		return ClientModeWeb
	case "ios_safari", "safari_ios", "ios_web":
		return ClientModeIOSSafari
	default:
		return ClientModeIOS
	}
}

// ClientModeLabel returns a short display label for logs/UI.
func ClientModeLabel(mode string) string {
	switch NormalizeClientMode(mode) {
	case ClientModeIOS:
		return "iOS 原生 (Stefi)"
	case ClientModeAndroid:
		return "Android 原生 (Stefi)"
	case ClientModeWindows:
		return "Windows 原生 (Stefi)"
	case ClientModeWeb:
		return "Web 网页端 (Chrome)"
	case ClientModeIOSSafari:
		return "iOS Safari 网页"
	default:
		return "iOS 原生 (Stefi)"
	}
}

func localeUnderscore(lang string) string {
	primary := strings.TrimSpace(strings.Split(strings.Split(lang, ",")[0], ";")[0])
	primary = strings.ReplaceAll(primary, "-", "_")
	if primary == "" {
		return "en_US"
	}
	if !strings.Contains(primary, "_") {
		switch strings.ToLower(primary) {
		case "ja":
			return "ja_JP"
		case "zh":
			return "zh_CN"
		case "en":
			return "en_US"
		case "de":
			return "de_DE"
		case "ko":
			return "ko_KR"
		case "fr":
			return "fr_FR"
		case "es":
			return "es_ES"
		default:
			return "en_US"
		}
	}
	parts := strings.SplitN(primary, "_", 2)
	return strings.ToLower(parts[0]) + "_" + strings.ToUpper(parts[1])
}

func iosBCP47Lang(lang string) string {
	primary := strings.TrimSpace(strings.Split(strings.Split(lang, ",")[0], ";")[0])
	primary = strings.ReplaceAll(primary, "_", "-")
	low := strings.ToLower(primary)
	switch low {
	case "zh", "zh-cn", "zh-hans", "zh-hans-cn":
		return "zh-Hans-CN"
	case "zh-tw", "zh-hk", "zh-hant", "zh-hant-tw", "zh-hant-hk":
		return "zh-Hant-TW"
	}
	if !strings.Contains(primary, "-") {
		switch low {
		case "ja":
			return "ja-JP"
		case "en":
			return "en-US"
		case "de":
			return "de-DE"
		case "ko":
			return "ko-KR"
		case "fr":
			return "fr-FR"
		case "es":
			return "es-ES"
		default:
			return "en-US"
		}
	}
	parts := strings.SplitN(primary, "-", 2)
	return strings.ToLower(parts[0]) + "-" + strings.ToUpper(parts[1])
}

func randomAndroidIDHex() string {
	var b [8]byte
	if _, err := crand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%016x", rand.Uint64())
}

func BuildAndroidUserAgent(lang string, dev *androidDeviceSpec) string {
	d := androidDevices[rand.Intn(len(androidDevices))]
	if dev != nil {
		d = *dev
	}
	return fmt.Sprintf(
		"Dalvik/2.1.0 (Linux; U; Android %s; %s Build/%s) [FBAN/%s;FBAV/%s;FBPN/%s;FBLC/%s;FBBV/%s;FBCR/;FBMF/%s;FBBD/%s;FBDV/%s;FBSV/%s;FBCA/arm64-v8a:;FBDM/{density=%s,width=%s,height=%s};]",
		d.SV, d.DV, d.Build,
		AndroidAppName, AndroidAppVersion, AndroidPkgName, localeUnderscore(lang), AndroidBuildNumber,
		d.MF, d.BD, d.DV, d.SV, d.Density, d.W, d.H,
	)
}

func BuildIOSUserAgent(lang string, dev *iosDeviceSpec) string {
	d := iosDevices[rand.Intn(len(iosDevices))]
	if dev != nil {
		d = *dev
	}
	iosVerUS := strings.ReplaceAll(d.IOSVer, ".", "_")
	return fmt.Sprintf(
		"Mozilla/5.0 (iPhone; CPU iPhone OS %s like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/%s [FBAN/%s;FBAV/%s;FBBV/%s;FBDV/%s;FBMD/iPhone;FBSN/iOS;FBSV/%s;FBSS/%s;FBID/phone;FBLC/%s;FBOP/5]",
		iosVerUS, d.IOSBuild,
		IOSAppName, IOSAppVersion, IOSBuildNumber, d.HW, d.IOSVer, d.Scale, localeUnderscore(lang),
	)
}

func BuildWindowsUserAgent(lang string, spec *windowsOSSpec) string {
	w := windowsOSProfiles[rand.Intn(len(windowsOSProfiles))]
	if spec != nil {
		w = *spec
	}
	if w.OSBuild == "" {
		w.OSBuild = "10.0.26300"
	}
	if w.Scale == "" {
		w.Scale = "2"
	}
	// Verified verbatim against live Windows Muse 6.36.100.0 capture (mobileconfigsessionless & metaconfig).
	return fmt.Sprintf(
		"[FBAN/%s;FBAV/%s;FBBV/%s;FBDV/PC;FBMD/PC;FBSN/Windows;FBSV/%s;FBSS/%s;FBCR/;FBID/desktop;FBLC/%s;FBOP/0]",
		WindowsAppName, WindowsBuildVersion, WindowsBuildNumber,
		w.OSBuild, w.Scale, localeUnderscore(lang),
	)
}

// BuildWindowsShortUserAgent matches the secondary HatchWindows UA observed on
// lightweight metaconfig, onboarding_statuses, and chandra requests.
func BuildWindowsShortUserAgent() string {
	return fmt.Sprintf("%s/%s (Windows NT 10.0; Win64; x64)", WindowsProductName, WindowsBuildVersion)
}

// NormalizeWindowsNativeUserAgent upgrades any empty or legacy/mismatched Windows UA
// to the live-verified Windows 6.36.100.0 EndoForWindows format.
func NormalizeWindowsNativeUserAgent(ua, lang string, spec *windowsOSSpec) string {
	trimmed := strings.TrimSpace(ua)
	wantPrefix := fmt.Sprintf("[FBAN/%s;FBAV/%s;FBBV/%s;", WindowsAppName, WindowsBuildVersion, WindowsBuildNumber)
	if trimmed == "" || !strings.HasPrefix(trimmed, wantPrefix) {
		return BuildWindowsUserAgent(lang, spec)
	}
	return trimmed
}

// DeviceProfile locks an account's complete virtual hardware, OS, User-Agent, locale, and TLS fingerprint
// so every lifecycle step (register, waitlist, recheck, check, redeem, keepalive) reuses the exact same device.
type DeviceProfile struct {
	Platform       string `json:"platform"`
	Model          string `json:"model"`
	OSVersion      string `json:"os_version"`
	OSBuild        string `json:"os_build"`
	Scale          string `json:"scale,omitempty"`
	ViewportWD     string `json:"viewport_wd,omitempty"`
	ViewportDPR    string `json:"viewport_dpr,omitempty"`
	AppVersion     string `json:"app_version,omitempty"`
	BuildNumber    string `json:"build_number,omitempty"`
	TLSProfile     string `json:"tls_profile"`
	DeviceID       string `json:"device_id"`
	FamilyDeviceID string `json:"family_device_id"`
	NodeID         string `json:"node_id,omitempty"`
	AndroidID      string `json:"android_id,omitempty"`
	ADID           string `json:"adid,omitempty"`
	IDForAYMH      string `json:"id_for_aymh,omitempty"`
	Lang           string `json:"lang,omitempty"`
	AcceptLanguage string `json:"accept_language,omitempty"`
	Region         string `json:"region,omitempty"`
	Timezone       string `json:"timezone,omitempty"`
	UserAgent      string `json:"user_agent"`
	AndroidMF      string `json:"android_mf,omitempty"`
	AndroidBD      string `json:"android_bd,omitempty"`
	AndroidBuild   string `json:"android_build,omitempty"`
	AndroidDensity string `json:"android_density,omitempty"`
	AndroidW       string `json:"android_w,omitempty"`
	AndroidH       string `json:"android_h,omitempty"`
}

// MobileSession represents exportable native Stefi credentials.
type MobileSession struct {
	Platform         string         `json:"platform"`
	BaseURL          string         `json:"base_url"`
	DeviceID         string         `json:"device_id"`
	FamilyDeviceID   string         `json:"family_device_id"`
	AndroidID        string         `json:"android_id,omitempty"`
	ADID             string         `json:"adid,omitempty"`
	IDForAYMH        string         `json:"id_for_aymh"`
	AbraAccessToken  string         `json:"abra_access_token"`
	AbraUserID       string         `json:"abra_user_id"`
	FRLAccessToken   string         `json:"frl_access_token"`
	FRLAccountID     string         `json:"frl_account_id"`
	RefreshToken     string         `json:"refresh_token,omitempty"`
	DBLAccountCUID   string         `json:"dbl_account_cuid,omitempty"`
	DBLNonce         string         `json:"dbl_nonce,omitempty"`
	TokenRefreshedAt int64          `json:"token_refreshed_at,omitempty"`
	NodeID           string         `json:"node_id,omitempty"`
	Device           *DeviceProfile `json:"device,omitempty"`
}

// MobileActivateResult summarizes the native activate_and_redeem loop.
type MobileActivateResult struct {
	Live               bool           `json:"live"`
	ActivationStatuses map[string]any `json:"activation_statuses,omitempty"`
	AcceptTOSStatus    int            `json:"accept_tos_status"`
	InviteStatus       int            `json:"invite_status"`
	ErrorType          string         `json:"error_type,omitempty"`
	Error              string         `json:"error,omitempty"`
	VMID               string         `json:"vm_id,omitempty"`
	PreWakeAttempted   bool           `json:"pre_wake_attempted,omitempty"`
	RedeemOK           bool           `json:"redeem_ok"`
	RedeemReason       string         `json:"redeem_reason,omitempty"`
	OwnInviteCode      string         `json:"own_invite_code,omitempty"`
}

// StefiMobileClient implements the native Muse iOS (com.facebook.hatch) and Android (com.facebook.aura) Stefi REST protocol.
type StefiMobileClient struct {
	ctx               context.Context
	Platform          string
	BaseURL           string
	ProxyURI          string
	Profile           string
	Bundle            *mproxy.ClientBundle
	Lang              string
	AcceptLanguage    string
	Region            string
	UserAgent         string
	DeviceID          string
	FamilyDeviceID    string
	AndroidID         string
	ADID              string
	QPLJoinID         string
	WaterfallID       string
	ViewportWD        string
	ViewportDPR       string
	TimeoutSec        int
	StartAccessToken  string
	AccessToken       string
	AbraAccessToken   string
	AbraUserID        string
	FRLAccessToken    string
	FRLAccountID      string
	RefreshToken      string
	AccountID         string
	IDForAYMH         string
	NodeID            string
	DBLAccountCUID    string
	DBLNonce          string
	TokenRefreshedAt  int64
	DeviceLocked          bool
	OmitIOSTimezoneHeader bool
	AuthState         string
	CompletionHandle  string
	SelectionState    string
	TwoFactorState    string
	ContactPoint      string
	PasswordEnc       *PasswordEncryption
	TOSVersion        string
	DisclosureText    string
	DisclosureVersion string

	androidDev     *androidDeviceSpec
	iosDev         *iosDeviceSpec
	windowsOS      *windowsOSSpec
	Datr           string
	ClientTimezone string
	doHTTPFn       func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) // optional unit-test hook
}

// NewStefiMobileClient creates an iOS, Android, or Windows native Stefi protocol client.
func NewStefiMobileClient(ctx context.Context, platform, proxyURI, profileName, lang string, timeoutSec int, baseURL string) (*StefiMobileClient, error) {
	plat := strings.ToLower(strings.TrimSpace(platform))
	if plat == "" {
		plat = ClientModeIOS
	}
	if plat != ClientModeAndroid && plat != ClientModeIOS && plat != ClientModeWindows {
		return nil, fmt.Errorf("不支持的原生平台: %q (仅支持 ios、android 或 windows)", platform)
	}
	if timeoutSec <= 0 {
		timeoutSec = 60
	}
	if strings.TrimSpace(baseURL) == "" {
		baseURL = StefiHatchBase
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")

	fp := strings.TrimSpace(profileName)
	if fp == "" {
		switch plat {
		case ClientModeIOS:
			fp = "safari260_ios"
		case ClientModeWindows:
			fp = "win_schannel"
		default:
			fp = "chrome131_android"
		}
	}

	initLang := strings.TrimSpace(lang)
	if initLang == "" || strings.EqualFold(initLang, "auto") {
		initLang = "en-US"
	}

	bundle, err := mproxy.NewHTTPClient(ctx, proxyURI, fp, timeoutSec, true)
	if err != nil {
		return nil, err
	}

	acceptLang := FormatAcceptLanguage(initLang)
	reg := regionFromLang(initLang)
	adid := strings.ToLower(uuid.NewString())
	if plat == ClientModeIOS {
		acceptLang = iosBCP47Lang(initLang)
		reg = regionFromLang(acceptLang)
		adid = strings.ToUpper(uuid.NewString())
	}

	c := &StefiMobileClient{
		ctx:            ctx,
		Platform:       plat,
		BaseURL:        baseURL,
		ProxyURI:       proxyURI,
		Profile:        fp,
		Bundle:         bundle,
		Lang:           initLang,
		AcceptLanguage: acceptLang,
		Region:         reg,
		DeviceID:       strings.ToUpper(uuid.NewString()),
		FamilyDeviceID: strings.ToUpper(uuid.NewString()),
		AndroidID:      randomAndroidIDHex(),
		ADID:           adid,
		QPLJoinID:      uuid.NewString(),
		WaterfallID:    uuid.NewString(),
		TimeoutSec:     timeoutSec,
		TOSVersion:     DefaultMobileTOSVersion,
		ClientTimezone: ResolveIPTimezone("", reg, initLang),
	}
	switch plat {
	case ClientModeIOS:
		d := iosDevices[rand.Intn(len(iosDevices))]
		c.iosDev = &d
		c.UserAgent = BuildIOSUserAgent(initLang, c.iosDev)
		vp := iosSafariViewports[rand.Intn(len(iosSafariViewports))]
		c.ViewportWD = vp[0]
		c.ViewportDPR = vp[1]
	case ClientModeWindows:
		w := windowsOSProfiles[rand.Intn(len(windowsOSProfiles))]
		c.windowsOS = &w
		c.UserAgent = BuildWindowsUserAgent(initLang, c.windowsOS)
		c.ViewportWD = "1440x900"
		c.ViewportDPR = w.Scale
	default:
		d := androidDevices[rand.Intn(len(androidDevices))]
		c.androidDev = &d
		c.UserAgent = BuildAndroidUserAgent(initLang, c.androidDev)
		c.ViewportWD = "412x915"
		c.ViewportDPR = "3"
	}
	return c, nil
}

func (c *StefiMobileClient) SetContext(ctx context.Context) {
	if c != nil && ctx != nil {
		c.ctx = ctx
	}
}

func (c *StefiMobileClient) Close() {
	if c != nil && c.Bundle != nil {
		c.Bundle.Close()
	}
}

func (c *StefiMobileClient) SetLang(lang, region string) {
	if c.DeviceLocked {
		return
	}
	norm := strings.TrimSpace(lang)
	if norm == "" || strings.EqualFold(norm, "auto") {
		norm = "en-US"
	}
	c.Lang = norm
	if c.Platform == ClientModeIOS {
		c.AcceptLanguage = iosBCP47Lang(norm)
	} else {
		c.AcceptLanguage = FormatAcceptLanguage(norm)
	}
	if strings.TrimSpace(region) != "" {
		c.Region = strings.ToUpper(strings.TrimSpace(region))
	} else if c.Platform == ClientModeIOS {
		c.Region = regionFromLang(c.AcceptLanguage)
	} else {
		c.Region = regionFromLang(norm)
	}
	if !IsValidIANATimezone(c.ClientTimezone) {
		c.ClientTimezone = ResolveIPTimezone("", c.Region, norm)
	}
	switch c.Platform {
	case ClientModeIOS:
		c.UserAgent = BuildIOSUserAgent(norm, c.iosDev)
	case ClientModeWindows:
		c.UserAgent = BuildWindowsUserAgent(norm, c.windowsOS)
	default:
		c.UserAgent = BuildAndroidUserAgent(norm, c.androidDev)
	}
}

func (c *StefiMobileClient) buildURL(subpath string) string {
	clean := "/" + strings.TrimLeft(subpath, "/")
	if strings.Contains(c.BaseURL, "api.muse.ai") {
		clean = strings.TrimPrefix(clean, "/hatch")
		if !strings.HasPrefix(clean, "/") {
			clean = "/" + clean
		}
		return c.BaseURL + clean
	}
	if !strings.HasPrefix(clean, "/hatch/") {
		clean = "/hatch" + clean
	}
	return c.BaseURL + clean
}

func (c *StefiMobileClient) buildHeaders(auth, jsonBody bool) map[string]string {
	return c.buildHeadersWithOpts(auth, jsonBody, true, nil)
}

func (c *StefiMobileClient) SetTimezone(tz string) {
	if c == nil {
		return
	}
	if s := strings.TrimSpace(tz); s != "" {
		c.ClientTimezone = s
	}
}

func (c *StefiMobileClient) effectiveTimezone() string {
	if IsValidIANATimezone(c.ClientTimezone) {
		return strings.TrimSpace(c.ClientTimezone)
	}
	return ResolveIPTimezone(c.ClientTimezone, c.Region, c.Lang)
}

func (c *StefiMobileClient) buildHeadersWithOpts(auth, jsonBody, includeAcceptLanguage bool, extra map[string]string) map[string]string {
	if c.Platform == ClientModeWindows {
		h := map[string]string{
			"Accept":        "application/json",
			"X-API-Version": "1.0.0",
			"User-Agent":    c.UserAgent,
		}
		if includeAcceptLanguage && c.AcceptLanguage != "" {
			h["Accept-Language"] = c.AcceptLanguage
		}
		if tz := c.effectiveTimezone(); tz != "" {
			h["X-Hatch-Client-Timezone"] = tz
		}
		if jsonBody {
			h["Content-Type"] = "application/json"
		}
		if auth && c.AccessToken != "" {
			h["Authorization"] = "Bearer " + c.AccessToken
		}
		if c.Datr != "" {
			h["Cookie"] = "datr=" + c.Datr
		}
		for k, v := range extra {
			if v == "" {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
		return h
	}
	httpEngine := "Tigon/MNS"
	if c.Platform == ClientModeIOS {
		httpEngine = "Tigon/NSURL"
	}
	h := map[string]string{
		"Accept":                "application/json",
		"X-API-Version":         "1.0.0",
		"User-Agent":            c.UserAgent,
		"X-FB-Device-ID":        strings.ToLower(c.DeviceID),
		"X-FB-Family-Device-Id": strings.ToUpper(c.FamilyDeviceID),
		"X-FB-Friendly-Name":    "hatch_api",
		"X-FB-HTTP-Engine":      httpEngine,
		"X-FB-Client-IP":        "True",
		"X-FB-Server-Cluster":   "True",
		"X-FB-Connection-Type":  "WIFI",
		"X-Tigon-Is-Retry":      "False",
		"X-FB-QPL-Join-Id":      c.QPLJoinID,
	}
	if includeAcceptLanguage && c.AcceptLanguage != "" {
		h["Accept-Language"] = c.AcceptLanguage
	}
	if c.Platform == ClientModeIOS && c.Region != "" {
		h["X-Hatch-Region-Hint"] = c.Region
	}
	if tz := c.effectiveTimezone(); tz != "" && !(c.Platform == ClientModeIOS && c.OmitIOSTimezoneHeader) {
		h["X-Hatch-Client-Timezone"] = tz
	}
	if c.Platform == ClientModeAndroid && c.AndroidID != "" {
		h["X-ANDROID-ID"] = c.AndroidID
	}
	if c.IDForAYMH != "" {
		h["X-FB-Integrity-Machine-Id"] = c.IDForAYMH
	}
	if jsonBody {
		h["Content-Type"] = "application/json; charset=utf-8"
	}
	if auth && c.AccessToken != "" {
		h["Authorization"] = "Bearer " + c.AccessToken
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

func (c *StefiMobileClient) applyMobileHeaderOrder(req *http.Request) {
	if req == nil {
		return
	}
	if c.Platform == ClientModeWindows {
		req.Header[http.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
		req.Header[http.HeaderOrderKey] = []string{
			"authorization",
			"x-api-version",
			"accept",
			"user-agent",
			"x-hatch-client-timezone",
			"accept-language",
			"accept-encoding",
			"content-length",
			"content-type",
			"cookie",
		}
		return
	}
	if c.Platform == ClientModeIOS {
		req.Header[http.PHeaderOrderKey] = []string{":method", ":scheme", ":path", ":authority"}
		req.Header[http.HeaderOrderKey] = []string{
			"accept",
			"accept-encoding",
			"accept-language",
			"authorization",
			"content-length",
			"content-type",
			"user-agent",
			"x-api-version",
			"x-fb-client-ip",
			"x-fb-connection-type",
			"x-fb-device-id",
			"x-fb-family-device-id",
			"x-fb-friendly-name",
			"x-fb-http-engine",
			"x-fb-integrity-machine-id",
			"x-fb-qpl-join-id",
			"x-fb-server-cluster",
			"x-hatch-client-timezone",
			"x-hatch-region-hint",
			"x-tigon-is-retry",
		}
		return
	}
	req.Header[http.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
	req.Header[http.HeaderOrderKey] = []string{
		"accept",
		"accept-encoding",
		"accept-language",
		"authorization",
		"content-length",
		"content-type",
		"user-agent",
		"x-android-id",
		"x-api-version",
		"x-fb-client-ip",
		"x-fb-connection-type",
		"x-fb-device-id",
		"x-fb-family-device-id",
		"x-fb-friendly-name",
		"x-fb-http-engine",
		"x-fb-integrity-machine-id",
		"x-fb-qpl-join-id",
		"x-fb-server-cluster",
		"x-hatch-client-timezone",
		"x-tigon-is-retry",
	}
}

func (c *StefiMobileClient) doReq(method, subpath, step string, auth, jsonBody bool, payload any) (*rawResp, error) {
	return c.doReqWithOpts(method, subpath, step, auth, jsonBody, payload, nil, nil)
}

func (c *StefiMobileClient) doReqWithOpts(method, subpath, step string, auth, jsonBody bool, payload any, extraHeaders map[string]string, includeAcceptLangOverride *bool) (*rawResp, error) {
	targetURL := c.buildURL(subpath)
	var body []byte
	if payload != nil {
		switch v := payload.(type) {
		case []byte:
			body = v
		case string:
			body = []byte(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				return nil, &MuseError{Step: step, Message: err.Error()}
			}
			body = raw
		}
	}
	if c.doHTTPFn != nil {
		return c.doHTTPFn(method, targetURL, step, auth, jsonBody, body)
	}
	cleanSub := strings.TrimLeft(subpath, "/")
	includeAcceptLang := !strings.HasPrefix(cleanSub, "auth/") && !strings.HasPrefix(cleanSub, "hatch/auth/")
	if includeAcceptLangOverride != nil {
		includeAcceptLang = *includeAcceptLangOverride
	}
	hdrs := c.buildHeadersWithOpts(auth, jsonBody, includeAcceptLang, extraHeaders)

	reqCtx := c.ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}

	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if reqCtx.Err() != nil {
			return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s 已取消: %v", step, reqCtx.Err())}
		}
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(reqCtx, method, targetURL, reader)
		if err != nil {
			return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s build request: %v", step, err)}
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		// Prevent fhttp from injecting "User-Agent: Go-http-client/1.1" when Windows native endpoints omit UA.
		if c.Platform == ClientModeWindows {
			if req.Header.Get("User-Agent") == "" {
				req.Header["User-Agent"] = []string{""}
			}
			req.Header.Set("Accept-Encoding", "gzip, deflate")
		}
		c.applyMobileHeaderOrder(req)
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
		rb, readErr := readDecodedResponseBody(resp, 4<<20)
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
		return &rawResp{
			StatusCode: resp.StatusCode,
			Body:       rb,
			Headers:    resp.Header,
			FinalURL:   finalURL,
		}, nil
	}
	return nil, &MuseError{Step: step, Message: fmt.Sprintf("%s 网络异常: %v", step, lastErr)}
}

func (c *StefiMobileClient) makeErr(step string, r *rawResp) error {
	m := parseJSONMap(r.Body)
	errType, _ := m["type"].(string)
	if errType == "" {
		errType, _ = m["error_code"].(string)
	}
	detail := ""
	for _, k := range []string{"display_detail", "detail", "message", "title"} {
		if v, ok := m[k].(string); ok && v != "" {
			detail = v
			break
		}
	}
	if detail == "" {
		s := string(r.Body)
		if len(s) > 200 {
			s = s[:200]
		}
		detail = s
	}
	return &MuseError{
		Step:       step,
		StatusCode: r.StatusCode,
		ErrorType:  errType,
		Message:    fmt.Sprintf("%s %d (%s): %s", step, r.StatusCode, errType, detail),
		Payload:    m,
	}
}

func isTOSVersionMismatchErr(err error) bool {
	if err == nil {
		return false
	}
	if me, ok := err.(*MuseError); ok {
		if me.StatusCode == 409 && strings.Contains(strings.ToLower(me.ErrorType+" "+me.Message), "toscontentversionmismatch") {
			return true
		}
		if strings.EqualFold(me.ErrorType, "tosContentVersionMismatch") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(err.Error()), "toscontentversionmismatch")
}

func isEmailAlreadyInUseErr(err error) bool {
	if err == nil {
		return false
	}
	if me, ok := err.(*MuseError); ok {
		if strings.EqualFold(me.ErrorType, "emailAlreadyInUse") {
			return true
		}
		low := strings.ToLower(me.ErrorType + " " + me.Message)
		if strings.Contains(low, "emailalreadyinuse") || strings.Contains(low, "already in use") {
			return true
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "emailalreadyinuse") || strings.Contains(low, "already in use")
}

func extractTOSContentVersion(m map[string]any) string {
	if m == nil {
		return ""
	}
	valid := func(v string) string {
		v = strings.TrimSpace(v)
		if v == "" || strings.HasPrefix(v, "ntp_welcome:") {
			return ""
		}
		return v
	}
	if tos, ok := m["tos"].(map[string]any); ok {
		if cv := valid(strVal(tos["content_version"])); cv != "" {
			return cv
		}
	}
	for _, k := range []string{"tos_content_version", "expected_tos_content_version", "current_tos_content_version", "expected_version", "current_version"} {
		if cv := valid(strVal(m[k])); cv != "" {
			return cv
		}
	}
	if errObj, ok := m["error"].(map[string]any); ok {
		if cv := extractTOSContentVersion(errObj); cv != "" {
			return cv
		}
	}
	return ""
}

func (c *StefiMobileClient) RefreshTOSVersionFromStart() (string, error) {
	body := map[string]any{}
	if c.Platform != ClientModeIOS {
		body["device_id"] = c.DeviceID
		body["waterfall_id"] = c.WaterfallID
	}
	r, err := c.doReq("POST", "/auth/start", "auth/start(tos_refresh)", false, true, body)
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 {
		return "", c.makeErr("auth/start(tos_refresh)", r)
	}
	m := parseJSONMap(r.Body)
	if cv := extractTOSContentVersion(m); cv != "" {
		c.TOSVersion = cv
		return cv, nil
	}
	if tos, ok := m["tos"].(map[string]any); ok {
		if raw := strings.TrimSpace(strVal(tos["content_version"])); raw != "" {
			return raw, nil
		}
	}
	return c.TOSVersion, nil
}

func (c *StefiMobileClient) updateTokens(m map[string]any) {
	if pe, ok := m["password_encryption"].(map[string]any); ok {
		pub, _ := pe["public_key"].(string)
		if pub != "" && pe["key_id"] != nil {
			keyID := 0
			switch v := pe["key_id"].(type) {
			case float64:
				keyID = int(v)
			case int:
				keyID = v
			}
			c.PasswordEnc = &PasswordEncryption{KeyID: keyID, PublicKey: pub}
		}
	}
	if cv := extractTOSContentVersion(m); cv != "" {
		c.TOSVersion = cv
	}
	if v, _ := m["auth_state"].(string); v != "" {
		c.AuthState = v
	}
	if v, _ := m["completion_handle"].(string); v != "" {
		c.CompletionHandle = v
	}
	if v, _ := m["selection_state"].(string); v != "" {
		c.SelectionState = v
	}
	if v, _ := m["two_factor_state"].(string); v != "" {
		c.TwoFactorState = v
	}
	if v, _ := m["abra_access_token"].(string); v != "" {
		c.AbraAccessToken = v
		c.AccessToken = v
		c.TokenRefreshedAt = time.Now().Unix()
	}
	if v, _ := m["abra_user_id"].(string); v != "" {
		c.AbraUserID = v
	}
	if v, _ := m["account_id"].(string); v != "" && c.AccountID == "" {
		c.AccountID = v
	}
	if v, _ := m["frl_access_token"].(string); v != "" {
		c.FRLAccessToken = v
	}
	if v, _ := m["frl_account_id"].(string); v != "" {
		c.FRLAccountID = v
		c.AccountID = v
	}
	if v, _ := m["refresh_token"].(string); v != "" {
		c.RefreshToken = v
	}
}

func (c *StefiMobileClient) Start(idForAYMH string) (map[string]any, error) {
	body := map[string]any{}
	if c.Platform != ClientModeIOS {
		body["device_id"] = c.DeviceID
		body["waterfall_id"] = c.WaterfallID
	}
	if strings.TrimSpace(idForAYMH) != "" {
		body["id_for_aymh"] = strings.TrimSpace(idForAYMH)
	}
	r, err := c.doReq("POST", "/auth/start", "auth/start", false, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("auth/start", r)
	}
	m := parseJSONMap(r.Body)
	tok, _ := m["access_token"].(string)
	if tok == "" {
		return nil, &MuseError{Step: "auth/start", StatusCode: r.StatusCode, Message: "auth/start 未返回 access_token", Payload: m}
	}
	c.StartAccessToken = tok
	c.AccessToken = tok
	if aymh, _ := m["id_for_aymh"].(string); aymh != "" {
		c.IDForAYMH = aymh
	}
	c.updateTokens(m)
	return m, nil
}

func (c *StefiMobileClient) OnboardingAssets() (map[string]any, error) {
	f := false
	r, err := c.doReqWithOpts("GET", "/onboarding/assets/cdn-urls?asset_names=video_1", "onboarding/assets/cdn-urls", false, false, nil, nil, &f)
	if err != nil {
		return nil, err
	}
	return parseJSONMap(r.Body), nil
}

// NativeAuthAppStartData performs the cold-start GET /hatch/native-auth/app-start-data
// observed in the official iOS HatchApp binary before onboarding/auth interactions.
func (c *StefiMobileClient) NativeAuthAppStartData() (map[string]any, error) {
	f := false
	r, err := c.doReqWithOpts("GET", "/native-auth/app-start-data", "native-auth/app-start-data", false, false, nil, nil, &f)
	if err != nil {
		return nil, err
	}
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return nil, c.makeErr("native-auth/app-start-data", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) SavedAccounts() (map[string]any, error) {
	body := map[string]any{}
	if strings.TrimSpace(c.IDForAYMH) != "" {
		body["id_for_aymh"] = c.IDForAYMH
	}
	r, err := c.doReq("POST", "/auth/saved_accounts", "auth/saved_accounts", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("auth/saved_accounts", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) SendOTP(email, region string) (map[string]any, error) {
	return c.SendOTPWithSource(email, region, "")
}

func (c *StefiMobileClient) SendOTPWithSource(email, region, registrationSource string) (map[string]any, error) {
	contact := strings.TrimSpace(email)
	c.ContactPoint = contact
	body := map[string]any{
		"contact_point": contact,
	}
	if c.Platform == ClientModeWindows {
		body["supported_landing_presentations"] = []string{"standard", "neutral"}
	} else {
		body["supports_xapp_two_factor_ntp_upsell"] = true
		body["supports_ntp_upsell_account_choice"] = true
		if c.Platform == ClientModeIOS {
			body["supports_meta_two_factor"] = true
			body["supported_landing_presentations"] = []string{"standard", "neutral"}
		} else {
			body["device_id"] = c.DeviceID
			body["waterfall_id"] = c.WaterfallID
		}
	}
	var effRegion string
	if strings.TrimSpace(region) != "" {
		effRegion = strings.ToUpper(strings.TrimSpace(region))
	} else if c.Platform == ClientModeIOS || c.Platform == ClientModeWindows {
		effRegion = c.Region
	}
	if effRegion != "" {
		body["region"] = effRegion
	}
	if c.AuthState != "" {
		body["auth_state"] = c.AuthState
	}
	if strings.TrimSpace(registrationSource) != "" {
		body["registration_source"] = strings.TrimSpace(registrationSource)
	}
	r, err := c.doReq("POST", "/auth/send_otp", "auth/send_otp", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("auth/send_otp", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTokens(m)
	return m, nil
}

func (c *StefiMobileClient) ConfirmOTP(code string) (map[string]any, error) {
	if c.AuthState == "" {
		return nil, &MuseError{Step: "auth/confirm_otp", Message: "缺少 auth_state，请先调用 SendOTP"}
	}
	body := map[string]any{
		"auth_state":                       c.AuthState,
		"otp_code":                         strings.TrimSpace(code),
		"supports_account_selection":       true,
		"supports_muse_link_transparency":  true,
		"supports_reactivation":            true,
		"supports_inactive_account_labels": true,
	}
	if c.Platform == ClientModeIOS || c.Platform == ClientModeWindows {
		body["supported_disclosure_presentations"] = []string{"dedicated_prose_screen", "itemized_consent_screen"}
		body["supported_ntp_upsell_disclosure_presentations"] = []string{"dedicated_prose_screen", "itemized_consent_screen"}
	} else {
		body["device_id"] = c.DeviceID
		body["waterfall_id"] = c.WaterfallID
	}
	r, err := c.doReq("POST", "/auth/confirm_otp", "auth/confirm_otp", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("auth/confirm_otp", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTokens(m)
	return m, nil
}

func (c *StefiMobileClient) ConfirmPassword(password string) (map[string]any, error) {
	if c.AuthState == "" {
		return nil, &MuseError{Step: "auth/confirm_password", Message: "缺少 auth_state，请先调用 SendOTP"}
	}
	enc, err := c.encryptPassword(password)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"auth_state":                      c.AuthState,
		"password":                        enc,
		"supports_account_selection":      true,
		"supports_muse_link_transparency": true,
		"supports_reactivation":           true,
	}
	r, err := c.doReq("POST", "/auth/confirm_password", "auth/confirm_password", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("auth/confirm_password", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTokens(m)
	return m, nil
}

func (c *StefiMobileClient) TwoFactorSendCode(methodID string) (map[string]any, error) {
	if c.TwoFactorState == "" {
		return nil, &MuseError{Step: "auth/two_factor/send_code", Message: "缺少 two_factor_state"}
	}
	body := map[string]any{
		"two_factor_state": c.TwoFactorState,
		"method_id":        strings.TrimSpace(methodID),
	}
	r, err := c.doReq("POST", "/auth/two_factor/send_code", "auth/two_factor/send_code", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("auth/two_factor/send_code", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) TwoFactorVerify(methodID, code string) (map[string]any, error) {
	if c.TwoFactorState == "" {
		return nil, &MuseError{Step: "auth/two_factor", Message: "缺少 two_factor_state"}
	}
	body := map[string]any{
		"two_factor_state":      c.TwoFactorState,
		"method_id":             strings.TrimSpace(methodID),
		"code":                  strings.TrimSpace(code),
		"supports_reactivation": true,
	}
	r, err := c.doReq("POST", "/auth/two_factor", "auth/two_factor", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("auth/two_factor", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTokens(m)
	return m, nil
}

func (c *StefiMobileClient) SelectAccount(accountRef string) (map[string]any, error) {
	if c.SelectionState == "" {
		return nil, &MuseError{Step: "auth/select_account", Message: "缺少 selection_state"}
	}
	body := map[string]any{
		"selection_state":       c.SelectionState,
		"account_ref":           strings.TrimSpace(accountRef),
		"supports_reactivation": true,
	}
	r, err := c.doReq("POST", "/auth/select_account", "auth/select_account", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("auth/select_account", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTokens(m)
	return m, nil
}

func (c *StefiMobileClient) encryptPassword(password string) (string, error) {
	if c.PasswordEnc == nil {
		return "", &MuseError{Step: "encrypt_password", Message: "缺少 auth/start 下发的 password_encryption 公钥"}
	}
	return mcrypto.EncryptNativePassword(password, c.PasswordEnc.KeyID, c.PasswordEnc.PublicKey, "#PWD_ENC", 5, 0)
}

func (c *StefiMobileClient) RegisterCompletion(dob, firstName, lastName, tosContentVersion, password, region string) (map[string]any, error) {
	if c.CompletionHandle == "" {
		return nil, &MuseError{Step: "auth/register_completion", Message: "缺少 completion_handle，请先完成 ConfirmOTP"}
	}
	ver := strings.TrimSpace(tosContentVersion)
	if ver == "" {
		ver = c.TOSVersion
	}
	body := map[string]any{
		"completion_handle":   c.CompletionHandle,
		"contact_point":       c.ContactPoint,
		"date_of_birth":       dob,
		"tos_content_version": ver,
	}
	if c.Platform != ClientModeIOS && c.Platform != ClientModeWindows {
		body["device_id"] = c.DeviceID
		body["waterfall_id"] = c.WaterfallID
	}
	var effRegion string
	if strings.TrimSpace(region) != "" {
		effRegion = strings.ToUpper(strings.TrimSpace(region))
	} else if c.Platform == ClientModeIOS || c.Platform == ClientModeWindows {
		effRegion = c.Region
	}
	if effRegion != "" {
		body["region"] = effRegion
	}
	if fn := strings.TrimSpace(firstName); fn != "" {
		body["first_name"] = fn
	}
	if ln := strings.TrimSpace(lastName); ln != "" {
		body["last_name"] = ln
	}
	if password != "" {
		enc, err := c.encryptPassword(password)
		if err != nil {
			return nil, err
		}
		body["password"] = enc
	}
	r, err := c.doReq("POST", "/auth/register_completion", "auth/register_completion", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("auth/register_completion", r)
	}
	m := parseJSONMap(r.Body)
	c.updateTokens(m)
	return m, nil
}

func (c *StefiMobileClient) SaveAccount() (map[string]any, error) {
	if c.FRLAccessToken == "" || c.IDForAYMH == "" {
		return map[string]any{}, nil
	}
	var extra map[string]string
	if c.StartAccessToken != "" {
		extra = map[string]string{"Authorization": "Bearer " + c.StartAccessToken}
	}
	r, err := c.doReqWithOpts("POST", "/auth/save_account", "auth/save_account", true, true, map[string]any{
		"frl_access_token": c.FRLAccessToken,
		"aymh_device_id":   c.IDForAYMH,
	}, extra, nil)
	if err != nil {
		return nil, err
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) DBLProvision() (map[string]any, error) {
	if c.FRLAccessToken == "" || c.IDForAYMH == "" {
		return map[string]any{}, nil
	}
	var extra map[string]string
	if c.StartAccessToken != "" {
		extra = map[string]string{"Authorization": "Bearer " + c.StartAccessToken}
	}
	r, err := c.doReqWithOpts("POST", "/auth/dbl_provision", "auth/dbl_provision", true, true, map[string]any{
		"frl_access_token": c.FRLAccessToken,
		"aymh_device_id":   c.IDForAYMH,
	}, extra, nil)
	if err != nil {
		return nil, err
	}
	m := parseJSONMap(r.Body)
	if cuid, _ := m["account_cuid"].(string); strings.TrimSpace(cuid) != "" {
		c.DBLAccountCUID = strings.TrimSpace(cuid)
	} else if cuid, _ := m["cuid"].(string); strings.TrimSpace(cuid) != "" {
		c.DBLAccountCUID = strings.TrimSpace(cuid)
	}
	if nonce, _ := m["nonce"].(string); strings.TrimSpace(nonce) != "" {
		c.DBLNonce = strings.TrimSpace(nonce)
	}
	return m, nil
}

func (c *StefiMobileClient) SSOAccountInfo() (map[string]any, error) {
	if c.FRLAccessToken == "" {
		return map[string]any{}, nil
	}
	body := map[string]any{
		"accounts":                           []map[string]any{{"source_app": "frl", "access_token": c.FRLAccessToken}},
		"device_id":                          c.DeviceID,
		"supported_disclosure_presentations": []string{"dedicated_prose_screen", "itemized_consent_screen"},
	}
	if c.Platform == ClientModeIOS {
		body["supported_landing_presentations"] = []string{"standard", "neutral"}
		body["supports_muse_profiles"] = true
		if c.IDForAYMH != "" {
			body["id_for_aymh"] = c.IDForAYMH
		}
	}
	r, err := c.doReq("POST", "/auth/sso_account_info", "auth/sso_account_info", false, true, body)
	if err != nil {
		return nil, err
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) SharingRecipients() (map[string]any, error) {
	r, err := c.doReq("GET", "/sharing/recipients", "sharing/recipients", true, false, nil)
	if err != nil {
		return nil, err
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) ViewerProfile() (map[string]any, error) {
	r, err := c.doReq("GET", "/viewer/profile", "viewer/profile", true, false, nil)
	if err != nil {
		return nil, err
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) CheckpointStatus() (map[string]any, error) {
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		// Verified on Windows 6.36.100.0: minimal headers without UA/Accept-Language/Timezone/Cookie.
		extra = map[string]string{"User-Agent": "", "Accept-Language": "", "X-Hatch-Client-Timezone": "", "Cookie": ""}
	}
	r, err := c.doReqWithOpts("GET", "/checkpoint/status", "checkpoint/status", true, false, nil, extra, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return parseJSONMap(r.Body), c.makeErr("checkpoint/status", r)
	}
	return parseJSONMap(r.Body), nil
}

// VerifyOAuthToken calls GET /hatch/verify_oauth_token (Windows 6.36.100.0 post-auth check).
// If oauthToken is empty, falls back to c.AccessToken.
func (c *StefiMobileClient) VerifyOAuthToken(oauthToken string) (map[string]any, error) {
	tok := strings.TrimSpace(oauthToken)
	if tok == "" {
		tok = strings.TrimSpace(c.AccessToken)
	}
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		extra = map[string]string{"User-Agent": "", "Accept-Language": "", "X-Hatch-Client-Timezone": "", "Cookie": ""}
	} else {
		extra = map[string]string{}
	}
	if tok != "" {
		extra["Authorization"] = "Bearer " + tok
	}
	r, err := c.doReqWithOpts("GET", "/verify_oauth_token", "verify_oauth_token", true, false, nil, extra, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("verify_oauth_token", r)
	}
	return parseJSONMap(r.Body), nil
}

// SendChandraEvent posts a Windows desktop interaction telemetry event to POST /hatch/chandra.
func (c *StefiMobileClient) SendChandraEvent(eventName, actionTarget, actionType, surface, webUA, sessionID string, userID int64) (map[string]any, error) {
	if strings.TrimSpace(eventName) == "" {
		eventName = "hatch_page_load"
	}
	if strings.TrimSpace(actionTarget) == "" {
		actionTarget = "app_root"
	}
	if strings.TrimSpace(actionType) == "" {
		actionType = "page_load"
	}
	if strings.TrimSpace(surface) == "" {
		surface = "app_load"
	}
	if strings.TrimSpace(sessionID) == "" {
		sessionID = uuid.NewString()
	}
	if strings.TrimSpace(webUA) == "" {
		webUA = fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0 %s/%s", WindowsProductName, WindowsBuildVersion)
	}
	nowMs := time.Now().UnixMilli()
	type chandraMeta struct {
		Surface      string `json:"surface"`
		EmbedSurface string `json:"embed_surface"`
	}
	type chandraInteraction struct {
		EventName     string      `json:"eventName"`
		ActionTarget  string      `json:"actionTarget"`
		ActionType    string      `json:"actionType"`
		Metadata      chandraMeta `json:"metadata"`
		Timestamp     int64       `json:"timestamp"`
		ClientSurface string      `json:"client_surface"`
		UserAgent     string      `json:"userAgent"`
		URI           string      `json:"uri"`
		SessionID     string      `json:"session_id"`
		UserID        int64       `json:"userID"`
		IPAddress     string      `json:"ipAddress"`
	}
	type chandraTypedEvents struct {
		InteractionLogger []chandraInteraction `json:"interaction_logger"`
		Impressions       []any                `json:"impressions"`
		TimeSpent         []any                `json:"time_spent"`
		QPL               []any                `json:"qpl"`
		Other             []any                `json:"other"`
		UPL               []any                `json:"upl"`
	}
	body := struct {
		AppID       string             `json:"appID"`
		Timestamp   int64              `json:"timestamp"`
		Entries     []any              `json:"entries"`
		TypedEvents chandraTypedEvents `json:"typed_events"`
	}{
		AppID:     WindowsNativeAppID,
		Timestamp: nowMs + 19,
		Entries:   []any{},
		TypedEvents: chandraTypedEvents{
			InteractionLogger: []chandraInteraction{
				{
					EventName:     eventName,
					ActionTarget:  actionTarget,
					ActionType:    actionType,
					Metadata:      chandraMeta{Surface: surface, EmbedSurface: "full_app"},
					Timestamp:     nowMs,
					ClientSurface: "windows_embed",
					UserAgent:     webUA,
					URI:           "https://muse.ai/",
					SessionID:     sessionID,
					UserID:        userID,
					IPAddress:     "null",
				},
			},
			Impressions: []any{},
			TimeSpent:   []any{},
			QPL:         []any{},
			Other:       []any{},
			UPL:         []any{},
		},
	}
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		extra = map[string]string{"User-Agent": BuildWindowsShortUserAgent(), "Accept-Language": "", "X-Hatch-Client-Timezone": "", "Cookie": ""}
	}
	r, err := c.doReqWithOpts("POST", "/chandra", "chandra", true, true, body, extra, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("chandra", r)
	}
	return parseJSONMap(r.Body), nil
}

// IsCheckpointed inspects /checkpoint/status response payload for active checkpoints or verification blocks.
func IsCheckpointed(m map[string]any) (bool, string) {
	if len(m) == 0 {
		return false, ""
	}
	if b, _ := m["checkpoint_required"].(bool); b {
		if u, _ := m["checkpoint_url"].(string); u != "" {
			return true, u
		}
		return true, "checkpoint_required"
	}
	if b, _ := m["is_checkpointed"].(bool); b {
		return true, "is_checkpointed"
	}
	return false, ""
}

// RefreshAccessToken calls POST /hatch/refresh_access_token using refresh_token (no Bearer header required).
func (c *StefiMobileClient) RefreshAccessToken() error {
	rt := strings.TrimSpace(c.RefreshToken)
	if rt == "" {
		return &MuseError{Step: "refresh_access_token", Message: "缺少 refresh_token"}
	}
	r, err := c.doReq("POST", "/refresh_access_token", "refresh_access_token", false, true, map[string]any{
		"refresh_token": rt,
	})
	if err != nil {
		return err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return c.makeErr("refresh_access_token", r)
	}
	m := parseJSONMap(r.Body)
	if v, _ := m["access_token"].(string); strings.TrimSpace(v) != "" {
		c.AbraAccessToken = strings.TrimSpace(v)
		c.AccessToken = c.AbraAccessToken
	}
	if v, _ := m["abra_access_token"].(string); strings.TrimSpace(v) != "" {
		c.AbraAccessToken = strings.TrimSpace(v)
		c.AccessToken = c.AbraAccessToken
	}
	if v, _ := m["refresh_token"].(string); strings.TrimSpace(v) != "" {
		c.RefreshToken = strings.TrimSpace(v)
	}
	if strings.TrimSpace(c.AbraAccessToken) == "" {
		return &MuseError{Step: "refresh_access_token", StatusCode: r.StatusCode, Message: "refresh_access_token 未返回 access_token", Payload: m}
	}
	c.TokenRefreshedAt = time.Now().Unix()
	return nil
}

// LoginWithFRLToken calls POST /hatch/login using frl_access_token to mint fresh ABRA + refresh tokens.
func (c *StefiMobileClient) LoginWithFRLToken() error {
	frl := strings.TrimSpace(c.FRLAccessToken)
	if frl == "" {
		return &MuseError{Step: "hatch/login", Message: "缺少 frl_access_token"}
	}
	r, err := c.doReq("POST", "/login", "hatch/login", false, true, map[string]any{
		"frl_access_token": frl,
	})
	if err != nil {
		return err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return c.makeErr("hatch/login", r)
	}
	m := parseJSONMap(r.Body)
	if v, _ := m["access_token"].(string); strings.TrimSpace(v) != "" {
		c.AbraAccessToken = strings.TrimSpace(v)
		c.AccessToken = c.AbraAccessToken
	}
	if v, _ := m["abra_access_token"].(string); strings.TrimSpace(v) != "" {
		c.AbraAccessToken = strings.TrimSpace(v)
		c.AccessToken = c.AbraAccessToken
	}
	if v, _ := m["refresh_token"].(string); strings.TrimSpace(v) != "" {
		c.RefreshToken = strings.TrimSpace(v)
	}
	if v, _ := m["user_id"].(string); strings.TrimSpace(v) != "" && c.AbraUserID == "" {
		c.AbraUserID = strings.TrimSpace(v)
	}
	c.updateTokens(m)
	if strings.TrimSpace(c.AbraAccessToken) == "" {
		return &MuseError{Step: "hatch/login", StatusCode: r.StatusCode, Message: "hatch/login 未返回 access_token", Payload: m}
	}
	c.TokenRefreshedAt = time.Now().Unix()
	return nil
}

// DBLLogin calls POST /hatch/auth/dbl_login using saved account_cuid + nonce + aymh_device_id.
func (c *StefiMobileClient) DBLLogin() error {
	cuid := strings.TrimSpace(c.DBLAccountCUID)
	nonce := strings.TrimSpace(c.DBLNonce)
	devID := strings.TrimSpace(c.IDForAYMH)
	if devID == "" {
		devID = strings.TrimSpace(c.DeviceID)
	}
	if cuid == "" || nonce == "" || devID == "" {
		return &MuseError{Step: "auth/dbl_login", Message: "缺少 dbl_account_cuid 或 dbl_nonce"}
	}
	r, err := c.doReq("POST", "/auth/dbl_login", "auth/dbl_login", false, true, map[string]any{
		"account_cuid":   cuid,
		"nonce":          nonce,
		"aymh_device_id": devID,
	})
	if err != nil {
		return err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return c.makeErr("auth/dbl_login", r)
	}
	m := parseJSONMap(r.Body)
	if v, _ := m["access_token"].(string); strings.TrimSpace(v) != "" && strings.HasPrefix(v, "ABRA") {
		c.AbraAccessToken = strings.TrimSpace(v)
		c.AccessToken = c.AbraAccessToken
	}
	c.updateTokens(m)
	if strings.TrimSpace(c.AbraAccessToken) == "" && strings.TrimSpace(c.FRLAccessToken) != "" {
		return c.LoginWithFRLToken()
	}
	if strings.TrimSpace(c.AbraAccessToken) != "" {
		c.TokenRefreshedAt = time.Now().Unix()
	}
	return nil
}

// IsMobileAuthRevokedError returns true when Meta explicitly rejected mobile tokens as revoked/invalid (401/403).
func IsMobileAuthRevokedError(err error) bool {
	me, ok := err.(*MuseError)
	if !ok || me == nil {
		return false
	}
	if me.StatusCode != 401 && me.StatusCode != 403 {
		return false
	}
	low := strings.ToLower(me.ErrorType + " " + me.Message)
	for _, pat := range []string{
		"invalid_refresh_token",
		"failed_to_parse_oauth_token",
		"session_invalid",
		"invalid_token",
		"token_revoked",
		"checkpointrequired",
		"unauthorized",
	} {
		if strings.Contains(low, pat) {
			return true
		}
	}
	return true
}

// EnsureFreshMobileSession sequentially attempts RefreshAccessToken -> LoginWithFRLToken -> DBLLogin.
// It returns revoked=true ONLY when available refresh/login credentials received explicit 401/403 revocation responses.
func (c *StefiMobileClient) EnsureFreshMobileSession(logFn func(string)) (refreshed bool, revoked bool, err error) {
	tried := 0
	explicitRevocations := 0
	var lastErr error

	if strings.TrimSpace(c.RefreshToken) != "" {
		tried++
		if e := c.RefreshAccessToken(); e == nil {
			if logFn != nil {
				logFn("[" + strings.ToUpper(c.Platform) + "] refresh_access_token 续签成功")
			}
			return true, false, nil
		} else {
			lastErr = e
			if IsMobileAuthRevokedError(e) {
				explicitRevocations++
			}
		}
	}
	if strings.TrimSpace(c.FRLAccessToken) != "" {
		tried++
		if e := c.LoginWithFRLToken(); e == nil {
			if logFn != nil {
				logFn("[" + strings.ToUpper(c.Platform) + "] /hatch/login (FRL) 重新换取 ABRA Token 成功")
			}
			return true, false, nil
		} else {
			lastErr = e
			if IsMobileAuthRevokedError(e) {
				explicitRevocations++
			}
		}
	}
	if strings.TrimSpace(c.DBLAccountCUID) != "" && strings.TrimSpace(c.DBLNonce) != "" {
		tried++
		if e := c.DBLLogin(); e == nil {
			if logFn != nil {
				logFn("[" + strings.ToUpper(c.Platform) + "] /hatch/auth/dbl_login 设备免密重登成功")
			}
			return true, false, nil
		} else {
			lastErr = e
			if IsMobileAuthRevokedError(e) {
				explicitRevocations++
			}
		}
	}
	if tried == 0 {
		return false, false, fmt.Errorf("账号缺少 refresh_token / frl_access_token / dbl_nonce，无法续签")
	}
	return false, explicitRevocations > 0 && explicitRevocations == tried, lastErr
}

func (c *StefiMobileClient) defaultDisclosureText() string {
	primary := strings.ToLower(strings.TrimSpace(strings.Split(strings.Split(c.Lang, ",")[0], ";")[0]))
	primary = strings.ReplaceAll(primary, "_", "-")
	switch {
	case strings.HasPrefix(primary, "ja"):
		return DisclosureTextJA
	case strings.HasPrefix(primary, "de"):
		return DisclosureTextDE
	case primary == "zh-tw" || primary == "zh-hk" || primary == "zh-hant" || primary == "zh-hant-tw" || primary == "zh-hant-hk":
		return DisclosureTextZHTW
	default:
		return DisclosureTextEN
	}
}

func (c *StefiMobileClient) TOSStatus() (map[string]any, error) {
	r, err := c.doReq("GET", "/tos_status", "tos_status", true, false, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("tos_status", r)
	}
	m := parseJSONMap(r.Body)
	if v, _ := m["disclosure_text"].(string); v != "" {
		c.DisclosureText = v
	}
	if v, _ := m["disclosure_version"].(string); v != "" {
		c.DisclosureVersion = v
	}
	return m, nil
}

func (c *StefiMobileClient) AcceptTOS(disclosureText, disclosureVersion string) (*rawResp, error) {
	txt := disclosureText
	if txt == "" {
		txt = c.DisclosureText
	}
	if txt == "" {
		txt = c.defaultDisclosureText()
	}
	ver := disclosureVersion
	if ver == "" {
		ver = c.DisclosureVersion
	}
	if ver == "" {
		ver = "HATCH_ROW_v0"
	}
	body := map[string]any{
		"disclosure_text":    txt,
		"disclosure_version": ver,
	}
	return c.doReq("POST", "/accept_tos", "accept_tos", true, true, body)
}

func (c *StefiMobileClient) ActivationStatuses() (map[string]any, error) {
	r, err := c.doReq("GET", "/activation_statuses", "activation_statuses", true, false, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("activation_statuses", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) AttributionComplianceAction() (map[string]any, error) {
	r, err := c.doReq("GET", "/attribution/compliance_action", "attribution/compliance_action", true, false, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("attribution/compliance_action", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) ReportAttributionEvents(events ...string) (map[string]any, error) {
	if len(events) == 0 {
		events = []string{"REGISTRATION", "FIRST_APP_LAUNCH"}
	}
	items := make([]map[string]any, 0, len(events))
	for _, ev := range events {
		name := strings.ToUpper(strings.TrimSpace(ev))
		if name == "" {
			continue
		}
		items = append(items, map[string]any{
			"event_name":          name,
			"adid":                c.ADID,
			"no_advertisement_id": false,
		})
	}
	body := map[string]any{
		"events":     items,
		"request_id": uuid.NewString(),
	}
	r, err := c.doReq("POST", "/attribution/report_events", "attribution/report_events", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("attribution/report_events", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) Invite() (*rawResp, error) {
	return c.doReq("GET", "/invite", "invite", true, false, nil)
}

// isMobileActivationLive combines GET /activation_statuses and GET /invite so waitlisted or CCV-gated mobile accounts are never misclassified as live.
func isMobileActivationLive(actMap map[string]any, inviteResp *rawResp) bool {
	if inviteResp == nil || inviteResp.StatusCode != 200 {
		return false
	}
	if len(actMap) > 0 {
		if v, exists := actMap["has_completed_hatch_activation"]; exists {
			if done, ok := v.(bool); ok && !done {
				return false
			}
		}
		if ccv, _ := actMap["ccv_status"].(string); strings.EqualFold(strings.TrimSpace(ccv), "ccv_required") {
			return false
		}
		if wl, _ := actMap["waitlist_status"].(string); wl != "" {
			switch strings.ToLower(strings.TrimSpace(wl)) {
			case "waitlisted", "pending", "pending_waitlist":
				return false
			}
		}
	}
	return true
}

func (c *StefiMobileClient) IsLive() bool {
	r, err := c.Invite()
	if err != nil || r == nil || r.StatusCode != 200 {
		return false
	}
	actMap, actErr := c.ActivationStatuses()
	if actErr != nil {
		return true
	}
	return isMobileActivationLive(actMap, r)
}

func (c *StefiMobileClient) JoinWaitlist(source string) (bool, string, map[string]any, error) {
	src := strings.TrimSpace(source)
	if src == "" {
		src = "hatch_mobile"
	}
	r, err := c.doReq("POST", "/waitlist/join", "waitlist/join", true, true, map[string]any{"source": src})
	if err != nil {
		return false, "", nil, err
	}
	m := parseJSONMap(r.Body)
	st, _ := m["status"].(string)
	st = strings.TrimSpace(st)
	suc, _ := m["success"].(bool)
	ok := (r.StatusCode == 200 || r.StatusCode == 201) && (suc || st == "waitlisted" || st == "admitted" || st == "activated")
	return ok, st, m, nil
}

func (c *StefiMobileClient) CVMWaitlistStatus() (map[string]any, error) {
	r, err := c.doReq("GET", "/cvm/waitlist", "cvm/waitlist", true, false, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("cvm/waitlist", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) JoinCVMWaitlist() (map[string]any, error) {
	r, err := c.doReq("POST", "/cvm/waitlist/join", "cvm/waitlist/join", true, true, map[string]any{})
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("cvm/waitlist/join", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) FetchSubscription() (map[string]any, error) {
	r, err := c.doReq("GET", "/subscription", "subscription", true, false, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("subscription", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) FetchVMs() (map[string]any, error) {
	path := "/fetch_vms"
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		// Verified verbatim on Windows 6.36.100.0: ?notary_token=true returns vm_notary_tokens["/v1/noise"]
		// required by wss://hatch.metaaivm.com/v1/noise; minimal headers keep only X-Hatch-Client-Timezone.
		path = "/fetch_vms?notary_token=true"
		extra = map[string]string{"User-Agent": "", "Accept-Language": "", "Cookie": ""}
	}
	r, err := c.doReqWithOpts("GET", path, "fetch_vms", true, false, nil, extra, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("fetch_vms", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) LeaseVM() (map[string]any, error) {
	body := map[string]any{
		"hatchling_vm_type": 0,
	}
	if c.Platform == ClientModeWindows {
		body["idempotency_key"] = uuid.NewString()
	}
	r, err := c.doReq("POST", "/lease_vm", "lease_vm", true, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("lease_vm", r)
	}
	return parseJSONMap(r.Body), nil
}

func (c *StefiMobileClient) EnableVM(envID string) (map[string]any, error) {
	r, err := c.doReq("POST", "/enable_vm", "enable_vm", true, true, map[string]any{
		"env_id": strings.TrimSpace(envID),
	})
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("enable_vm", r)
	}
	return parseJSONMap(r.Body), nil
}

func extractVMID(payload any) string {
	switch v := payload.(type) {
	case map[string]any:
		for _, k := range []string{"vm_id", "vmId", "id", "env_id"} {
			if s, ok := v[k].(string); ok && len(s) >= 8 {
				return s
			}
		}
		for _, k := range []string{"vms", "vm_list", "items", "data"} {
			if sub, ok := v[k]; ok {
				if found := extractVMID(sub); found != "" {
					return found
				}
			}
		}
	case []any:
		for _, item := range v {
			if found := extractVMID(item); found != "" {
				return found
			}
		}
	}
	return ""
}

func (c *StefiMobileClient) EnsureVMID() string {
	if vms, err := c.FetchVMs(); err == nil {
		if vid := extractVMID(vms); vid != "" {
			return vid
		}
	}
	if leased, err := c.LeaseVM(); err == nil {
		return extractVMID(leased)
	}
	return ""
}

func (c *StefiMobileClient) WakeVM(vmID string) (string, error) {
	target := strings.TrimSpace(vmID)
	if target == "" {
		target = c.EnsureVMID()
	}
	if target == "" {
		return "", nil
	}
	var body any
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		sessID := strings.ToUpper(strings.TrimSpace(c.QPLJoinID))
		if sessID == "" {
			sessID = strings.ToUpper(uuid.NewString())
		}
		body = struct {
			VMID               string `json:"vm_id"`
			RetryCount         int    `json:"retry_count"`
			WakeTrigger        string `json:"wake_trigger"`
			StartSource        string `json:"start_source"`
			ClientAppSessionID string `json:"client_app_session_id"`
			AppState           string `json:"app_state"`
		}{
			VMID:               target,
			RetryCount:         0,
			WakeTrigger:        "native_list_load",
			StartSource:        "request_dispatch",
			ClientAppSessionID: sessID,
			AppState:           "active",
		}
		extra = map[string]string{"User-Agent": "", "Accept-Language": "", "X-Hatch-Client-Timezone": "", "Cookie": ""}
	} else {
		body = map[string]any{
			"vm_id":       target,
			"retry_count": 0,
		}
	}
	r, err := c.doReqWithOpts("POST", "/vm/wake", "vm/wake", true, true, body, extra, nil)
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 && r.StatusCode != 202 && r.StatusCode != 204 {
		return "", c.makeErr("vm/wake", r)
	}
	return target, nil
}

func (c *StefiMobileClient) Redeem(code string) (bool, string, error) {
	ok, reason, _, err := c.RedeemWithDetail(code)
	return ok, reason, err
}

func (c *StefiMobileClient) RedeemWithDetail(code string) (bool, string, string, error) {
	body := map[string]any{
		"code": strings.TrimSpace(code),
	}
	if c.Platform == ClientModeIOS {
		body["supports_pending_redemption"] = true
	}
	r, err := c.doReq("POST", "/invite_code/redeem", "invite_code/redeem", true, true, body)
	if err != nil {
		return false, "", "", err
	}
	ok, reason := parseRedeemResponse(r.StatusCode, r.Body)
	return ok, reason, summarizeRedeemBody(r.StatusCode, r.Body), nil
}

func (c *StefiMobileClient) ScratchCode() (string, error) {
	r, err := c.doReq("POST", "/invite_code/generate", "invite_code/generate", true, true, map[string]any{})
	if err != nil {
		return "", err
	}
	if r.StatusCode != 200 {
		return "", c.makeErr("invite_code/generate", r)
	}
	m := parseJSONMap(r.Body)
	code, _ := m["code"].(string)
	return strings.TrimSpace(code), nil
}

func (c *StefiMobileClient) ActivateAndRedeem(inviteCode string) MobileActivateResult {
	res := MobileActivateResult{}
	var actErr *MuseError
	if act, err := c.ActivationStatuses(); err != nil {
		if me, ok := err.(*MuseError); ok {
			actErr = me
			if me.StatusCode == 401 || me.ErrorType == "session_invalid" || me.ErrorType == "checkpointRequired" {
				res.InviteStatus = me.StatusCode
				res.ErrorType = me.ErrorType
				if res.ErrorType == "" {
					res.ErrorType = "session_invalid"
				}
				res.Error = me.Error()
				return res
			}
		}
	} else {
		res.ActivationStatuses = act
	}
	_, _ = c.TOSStatus()

	getBool := func(m map[string]any, key string) (val, present bool) {
		if m == nil {
			return false, false
		}
		raw, ok := m[key]
		if !ok {
			return false, false
		}
		b, ok := raw.(bool)
		return b, ok
	}

	ccvStatus := ""
	if s, _ := res.ActivationStatuses["ccv_status"].(string); s != "" {
		ccvStatus = strings.ToLower(strings.TrimSpace(s))
	}
	if ccvStatus == "ccv_required" {
		res.ErrorType = "ageConfirmationRequired"
		return res
	}

	hasAccess, hasAccessPresent := getBool(res.ActivationStatuses, "has_hatch_access")
	waitlistAvail, _ := getBool(res.ActivationStatuses, "waitlist_available")
	if hasAccessPresent && !hasAccess {
		res.PreWakeAttempted = true
		if vmID, err := c.WakeVM(""); err == nil {
			res.VMID = vmID
		}
		if actAfterWake, err := c.ActivationStatuses(); err == nil && len(actAfterWake) > 0 {
			res.ActivationStatuses = actAfterWake
			hasAccess, hasAccessPresent = getBool(actAfterWake, "has_hatch_access")
			waitlistAvail, _ = getBool(actAfterWake, "waitlist_available")
			if s, _ := actAfterWake["ccv_status"].(string); s != "" {
				ccvStatus = strings.ToLower(strings.TrimSpace(s))
			} else {
				ccvStatus = ""
			}
			if ccvStatus == "ccv_required" {
				res.ErrorType = "ageConfirmationRequired"
				return res
			}
		}
	}
	if hasAccessPresent && !hasAccess {
		if waitlistAvail {
			res.ErrorType = "waitlist_required"
		} else {
			res.ErrorType = "no_hatch_access"
		}
		return res
	}

	if tr, err := c.AcceptTOS("", ""); err == nil && tr != nil {
		res.AcceptTOSStatus = tr.StatusCode
	}
	ir, err := c.Invite()
	if err == nil && ir != nil {
		res.InviteStatus = ir.StatusCode
		res.Live = isMobileActivationLive(res.ActivationStatuses, ir)
		if !res.Live {
			invMap := parseJSONMap(ir.Body)
			if t, _ := invMap["type"].(string); t != "" {
				res.ErrorType = t
			} else if ec, _ := invMap["error_code"].(string); ec != "" {
				res.ErrorType = ec
			} else if actErr != nil {
				res.ErrorType = actErr.ErrorType
			}
		}
	} else if actErr != nil {
		res.ErrorType = actErr.ErrorType
	}

	hasClearedAcq, _ := getBool(res.ActivationStatuses, "has_cleared_acquisition")
	if !res.Live && ir != nil && ir.StatusCode == 200 && hasAccess && hasClearedAcq && ccvStatus != "ccv_required" {
		if vmID, wErr := c.WakeVM(""); wErr == nil && vmID != "" {
			res.VMID = vmID
			if actAfter, aErr := c.ActivationStatuses(); aErr == nil && len(actAfter) > 0 && isMobileActivationLive(actAfter, ir) {
				res.ActivationStatuses = actAfter
				res.Live = true
				res.ErrorType = ""
			}
		}
	}

	if res.Live {
		if res.VMID == "" {
			if vmID, err := c.WakeVM(""); err == nil {
				res.VMID = vmID
			}
		}
		if strings.TrimSpace(inviteCode) != "" {
			ok, reason, _ := c.Redeem(inviteCode)
			res.RedeemOK = ok
			res.RedeemReason = reason
		}
		if own, err := c.ScratchCode(); err == nil {
			res.OwnInviteCode = strings.ToUpper(strings.TrimSpace(own))
		}
		if act2, err := c.ActivationStatuses(); err != nil {
			if me, ok := err.(*MuseError); ok && (me.StatusCode == 401 || me.ErrorType == "session_invalid" || me.ErrorType == "checkpointRequired") {
				res.Live = false
				res.ErrorType = me.ErrorType
				if res.ErrorType == "" {
					res.ErrorType = "session_invalid"
				}
			}
		} else if len(act2) > 0 {
			res.ActivationStatuses = act2
			if ccv2, _ := act2["ccv_status"].(string); strings.EqualFold(strings.TrimSpace(ccv2), "ccv_required") {
				res.Live = false
				res.ErrorType = "ageConfirmationRequired"
			} else if ha2, ok2 := getBool(act2, "has_hatch_access"); ok2 && !ha2 {
				res.Live = false
				if wa2, _ := getBool(act2, "waitlist_available"); wa2 {
					res.ErrorType = "waitlist_required"
				} else {
					res.ErrorType = "no_hatch_access"
				}
			}
		}
	}
	return res
}

func deterministicUUID(seed string, upper bool) string {
	sum := sha256.Sum256([]byte(seed))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	s := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	if upper {
		return strings.ToUpper(s)
	}
	return strings.ToLower(s)
}

// DeterministicDeviceProfile builds an immutable device fingerprint seeded by account identity so legacy or synced
// accounts lock onto one permanent virtual device forever.
func DeterministicDeviceProfile(seed, platform, tlsProfile, lang string) DeviceProfile {
	plat := strings.ToLower(strings.TrimSpace(platform))
	if plat != ClientModeAndroid && plat != ClientModeWindows {
		plat = ClientModeIOS
	}
	if strings.TrimSpace(seed) == "" {
		seed = uuid.NewString()
	}
	sum := sha256.Sum256([]byte(plat + "|" + seed))
	idx1 := binary.BigEndian.Uint32(sum[0:4])
	idx2 := binary.BigEndian.Uint32(sum[4:8])

	initLang := strings.TrimSpace(lang)
	if initLang == "" || strings.EqualFold(initLang, "auto") {
		initLang = "en-US"
	}
	fp := strings.TrimSpace(tlsProfile)

	if plat == ClientModeWindows {
		if fp == "" || strings.Contains(strings.ToLower(fp), "safari") || strings.Contains(strings.ToLower(fp), "android") {
			fp = "win_schannel"
		}
		w := windowsOSProfiles[int(idx1)%len(windowsOSProfiles)]
		return DeviceProfile{
			Platform:       ClientModeWindows,
			Model:          "PC",
			OSVersion:      w.OSBuild,
			OSBuild:        w.OSBuild,
			Scale:          w.Scale,
			ViewportWD:     "1440x900",
			ViewportDPR:    w.Scale,
			AppVersion:     WindowsAppVersion,
			BuildNumber:    WindowsBuildNumber,
			TLSProfile:     fp,
			DeviceID:       deterministicUUID("dev|"+seed, true),
			FamilyDeviceID: deterministicUUID("fdev|"+seed, true),
			ADID:           deterministicUUID("adid|"+seed, false),
			Lang:           initLang,
			AcceptLanguage: FormatAcceptLanguage(initLang),
			Region:         regionFromLang(initLang),
			UserAgent:      BuildWindowsUserAgent(initLang, &w),
		}
	}

	if plat == ClientModeAndroid {
		if fp == "" || strings.Contains(strings.ToLower(fp), "safari") || strings.Contains(strings.ToLower(fp), "ios") {
			fp = "chrome131_android"
		}
		d := androidDevices[int(idx1)%len(androidDevices)]
		aidSum := sha256.Sum256([]byte("aid|" + seed))
		return DeviceProfile{
			Platform:       ClientModeAndroid,
			Model:          d.DV,
			OSVersion:      d.SV,
			OSBuild:        d.Build,
			Scale:          d.Density,
			ViewportWD:     "412x915",
			ViewportDPR:    "3",
			AppVersion:     AndroidAppVersion,
			BuildNumber:    AndroidBuildNumber,
			TLSProfile:     fp,
			DeviceID:       deterministicUUID("dev|"+seed, true),
			FamilyDeviceID: deterministicUUID("fdev|"+seed, true),
			AndroidID:      hex.EncodeToString(aidSum[:8]),
			ADID:           deterministicUUID("adid|"+seed, false),
			Lang:           initLang,
			AcceptLanguage: FormatAcceptLanguage(initLang),
			Region:         regionFromLang(initLang),
			UserAgent:      BuildAndroidUserAgent(initLang, &d),
			AndroidMF:      d.MF,
			AndroidBD:      d.BD,
			AndroidBuild:   d.Build,
			AndroidDensity: d.Density,
			AndroidW:       d.W,
			AndroidH:       d.H,
		}
	}

	if fp == "" || strings.HasPrefix(strings.ToLower(fp), "chrome") {
		fp = "safari260_ios"
	}
	d := iosDevices[int(idx1)%len(iosDevices)]
	vp := iosSafariViewports[int(idx2)%len(iosSafariViewports)]
	bcp := iosBCP47Lang(initLang)
	return DeviceProfile{
		Platform:       ClientModeIOS,
		Model:          d.HW,
		OSVersion:      d.IOSVer,
		OSBuild:        d.IOSBuild,
		Scale:          d.Scale,
		ViewportWD:     vp[0],
		ViewportDPR:    vp[1],
		AppVersion:     IOSAppVersion,
		BuildNumber:    IOSBuildNumber,
		TLSProfile:     fp,
		DeviceID:       deterministicUUID("dev|"+seed, true),
		FamilyDeviceID: deterministicUUID("fdev|"+seed, true),
		ADID:           deterministicUUID("adid|"+seed, true),
		Lang:           initLang,
		AcceptLanguage: bcp,
		Region:         regionFromLang(bcp),
		UserAgent:      BuildIOSUserAgent(initLang, &d),
	}
}

func ParseDeviceProfile(raw string) (*DeviceProfile, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty device profile")
	}
	var dp DeviceProfile
	if err := json.Unmarshal([]byte(s), &dp); err != nil {
		return nil, err
	}
	if dp.Platform == "" && dp.Model == "" && dp.DeviceID == "" {
		return nil, fmt.Errorf("invalid device profile")
	}
	return &dp, nil
}

func MarshalDeviceProfile(dp DeviceProfile) string {
	b, err := json.Marshal(dp)
	if err != nil {
		return ""
	}
	return string(b)
}

func DeviceSummary(dp *DeviceProfile) string {
	if dp == nil {
		return ""
	}
	var parts []string
	if dp.Model != "" {
		parts = append(parts, dp.Model)
	}
	if dp.OSVersion != "" {
		switch dp.Platform {
		case ClientModeAndroid:
			parts = append(parts, "Android "+dp.OSVersion)
		case ClientModeWindows:
			parts = append(parts, "Windows "+dp.OSVersion)
		default:
			parts = append(parts, "iOS "+dp.OSVersion)
		}
	}
	if dp.Timezone != "" {
		parts = append(parts, dp.Timezone)
	}
	if dp.TLSProfile != "" {
		parts = append(parts, dp.TLSProfile)
	}
	return strings.Join(parts, " · ")
}

func (c *StefiMobileClient) ExportDeviceProfile() DeviceProfile {
	dp := DeviceProfile{
		Platform:       c.Platform,
		ViewportWD:     c.ViewportWD,
		ViewportDPR:    c.ViewportDPR,
		TLSProfile:     c.Profile,
		DeviceID:       c.DeviceID,
		FamilyDeviceID: c.FamilyDeviceID,
		ADID:           c.ADID,
		IDForAYMH:      c.IDForAYMH,
		NodeID:         c.NodeID,
		Lang:           c.Lang,
		AcceptLanguage: c.AcceptLanguage,
		Region:         c.Region,
		Timezone:       c.effectiveTimezone(),
		UserAgent:      c.UserAgent,
	}
	switch c.Platform {
	case ClientModeAndroid:
		dp.AppVersion = AndroidAppVersion
		dp.BuildNumber = AndroidBuildNumber
		dp.AndroidID = c.AndroidID
		if c.androidDev != nil {
			dp.Model = c.androidDev.DV
			dp.OSVersion = c.androidDev.SV
			dp.OSBuild = c.androidDev.Build
			dp.Scale = c.androidDev.Density
			dp.AndroidMF = c.androidDev.MF
			dp.AndroidBD = c.androidDev.BD
			dp.AndroidBuild = c.androidDev.Build
			dp.AndroidDensity = c.androidDev.Density
			dp.AndroidW = c.androidDev.W
			dp.AndroidH = c.androidDev.H
		}
	case ClientModeWindows:
		dp.AppVersion = WindowsAppVersion
		dp.BuildNumber = WindowsBuildNumber
		dp.Model = "PC"
		dp.UserAgent = NormalizeWindowsNativeUserAgent(c.UserAgent, c.Lang, c.windowsOS)
		if c.windowsOS != nil {
			dp.OSVersion = c.windowsOS.OSBuild
			dp.OSBuild = c.windowsOS.OSBuild
			dp.Scale = c.windowsOS.Scale
		}
	default:
		dp.AppVersion = IOSAppVersion
		dp.BuildNumber = IOSBuildNumber
		if c.iosDev != nil {
			dp.Model = c.iosDev.HW
			dp.OSVersion = c.iosDev.IOSVer
			dp.OSBuild = c.iosDev.IOSBuild
			dp.Scale = c.iosDev.Scale
		}
	}
	return dp
}

func (c *StefiMobileClient) ExportSession() MobileSession {
	dp := c.ExportDeviceProfile()
	sess := MobileSession{
		Platform:         c.Platform,
		BaseURL:          c.BaseURL,
		DeviceID:         c.DeviceID,
		FamilyDeviceID:   c.FamilyDeviceID,
		ADID:             c.ADID,
		IDForAYMH:        c.IDForAYMH,
		AbraAccessToken:  c.AbraAccessToken,
		AbraUserID:       c.AbraUserID,
		FRLAccessToken:   c.FRLAccessToken,
		FRLAccountID:     c.FRLAccountID,
		RefreshToken:     c.RefreshToken,
		DBLAccountCUID:   c.DBLAccountCUID,
		DBLNonce:         c.DBLNonce,
		TokenRefreshedAt: c.TokenRefreshedAt,
		NodeID:           c.NodeID,
		Device:           &dp,
	}
	if c.Platform == ClientModeAndroid {
		sess.AndroidID = c.AndroidID
	}
	return sess
}

var mobileSessionCookieRe = regexp.MustCompile(`MOBILE_SESSION=([A-Za-z0-9_-]+)`)

// ExportSessionToken encodes MobileSession into a single-line MOBILE_SESSION=<b64> token safe for mixed cookie strings.
func (c *StefiMobileClient) ExportSessionToken() string {
	raw := MarshalMobileSession(c.ExportSession())
	if raw == "" {
		return ""
	}
	return "MOBILE_SESSION=" + base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// MergeMobileSessionIntoCookies merges/updates a MOBILE_SESSION=<b64> token into a cookie header while preserving Web cookies.
func MergeMobileSessionIntoCookies(existingCookies, mobileToken string) string {
	tok := strings.TrimSpace(mobileToken)
	raw := strings.TrimSpace(existingCookies)
	if tok == "" {
		return raw
	}
	var kept []string
	for _, part := range strings.Split(raw, ";") {
		p := strings.TrimSpace(part)
		if p == "" || strings.HasPrefix(p, "MOBILE_SESSION=") {
			continue
		}
		kept = append(kept, p)
	}
	kept = append(kept, tok)
	return strings.Join(kept, "; ")
}

// MarshalMobileSession serializes a MobileSession to compact JSON for DB persistence.
func MarshalMobileSession(sess MobileSession) string {
	if strings.TrimSpace(sess.AbraAccessToken) == "" {
		return ""
	}
	b, err := json.Marshal(sess)
	if err != nil {
		return ""
	}
	return string(b)
}

// ParseMobileSession parses either JSON MobileSession or MOBILE_SESSION=<b64> (including inside mixed cookie headers).
func ParseMobileSession(raw string) (*MobileSession, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty mobile_session")
	}
	jsonPayload := s
	if !strings.HasPrefix(s, "{") {
		m := mobileSessionCookieRe.FindStringSubmatch(s)
		if len(m) < 2 {
			return nil, fmt.Errorf("mobile_session missing json or MOBILE_SESSION token")
		}
		dec, err := base64.RawURLEncoding.DecodeString(m[1])
		if err != nil {
			dec, err = base64.URLEncoding.DecodeString(m[1])
			if err != nil {
				return nil, fmt.Errorf("decode MOBILE_SESSION: %w", err)
			}
		}
		jsonPayload = string(dec)
	}
	var sess MobileSession
	if err := json.Unmarshal([]byte(jsonPayload), &sess); err != nil {
		return nil, err
	}
	if strings.TrimSpace(sess.AbraAccessToken) == "" {
		return nil, fmt.Errorf("mobile_session missing abra_access_token")
	}
	if sess.Platform == "" {
		sess.Platform = ClientModeIOS
	}
	if sess.BaseURL == "" {
		sess.BaseURL = StefiHatchBase
	}
	return &sess, nil
}

// LoginForMobileSession upgrades a Web-only account into a native Stefi MobileSession via password or email OTP login.
func (c *StefiMobileClient) LoginForMobileSession(email, password string, otpProvider func() (string, error), totpSecret string) (MobileSession, error) {
	if _, err := c.Start(""); err != nil {
		return MobileSession{}, err
	}
	otpResp, err := c.SendOTP(email, "")
	if err != nil {
		return MobileSession{}, err
	}
	pwdAvail, _ := otpResp["password_login_available"].(bool)
	var conf map[string]any
	if strings.TrimSpace(password) != "" && pwdAvail {
		conf, err = c.ConfirmPassword(password)
		if err != nil {
			return MobileSession{}, err
		}
	} else {
		if otpProvider == nil {
			return MobileSession{}, &MuseError{Step: "login_for_mobile_session", Message: "升迁 MobileSession 失败：未提供 OTP 读取器"}
		}
		code, otpErr := otpProvider()
		if otpErr != nil {
			return MobileSession{}, fmt.Errorf("升迁 MobileSession 获取验证码失败: %w", otpErr)
		}
		if strings.TrimSpace(code) == "" {
			return MobileSession{}, &MuseError{Step: "login_for_mobile_session", Message: "升迁 MobileSession 失败：未获取到登录验证码"}
		}
		conf, err = c.ConfirmOTP(code)
		if err != nil {
			return MobileSession{}, err
		}
	}

	accSelReq, _ := conf["account_selection_required"].(bool)
	regState, _ := conf["registration_state"].(string)
	if (accSelReq || regState == "account_selection_required") && conf["accounts"] != nil {
		if accs, ok := conf["accounts"].([]any); ok && len(accs) > 0 {
			if first, ok := accs[0].(map[string]any); ok {
				ref, _ := first["account_ref"].(string)
				if ref == "" {
					ref, _ = first["account_id"].(string)
				}
				if ref != "" {
					sel, sErr := c.SelectAccount(ref)
					if sErr != nil {
						return MobileSession{}, sErr
					}
					conf = sel
				}
			}
		}
	}

	tfReq, _ := conf["two_factor_required"].(bool)
	if tfReq && strings.TrimSpace(totpSecret) != "" {
		if methods, ok := conf["two_factor_methods"].([]any); ok && len(methods) > 0 {
			if mm, ok := methods[0].(map[string]any); ok {
				if mid, _ := mm["method_id"].(string); mid != "" {
					if totpCode, tErr := mcrypto.ComputeTOTPSafe(totpSecret, 0); tErr == nil && totpCode != "" {
						vConf, vErr := c.TwoFactorVerify(mid, totpCode)
						if vErr != nil {
							return MobileSession{}, vErr
						}
						conf = vConf
					}
				}
			}
		}
	}

	if strings.TrimSpace(c.AbraAccessToken) == "" {
		st, _ := conf["registration_state"].(string)
		return MobileSession{}, &MuseError{
			Step:    "login_for_mobile_session",
			Message: fmt.Sprintf("原生登录未下发 abra_access_token (state=%s)", st),
			Payload: conf,
		}
	}
	return c.ExportSession(), nil
}

// ReauthWithPassword performs a native Stefi email+password login to refresh a high-privilege
// frl_access_token (retried automatically on HTTP 429) for Account Center 2FA reauth checks.
func (c *StefiMobileClient) ReauthWithPassword(email, password, region string) (bool, error) {
	email = strings.TrimSpace(email)
	password = strings.TrimSpace(password)
	if email == "" || password == "" {
		return false, nil
	}
	var effRegion string
	if strings.TrimSpace(region) != "" {
		effRegion = strings.ToUpper(strings.TrimSpace(region))
	} else if c.Platform == ClientModeIOS {
		effRegion = c.Region
	}
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := c.Start(""); err != nil {
			if isHTTP429(err) && attempt < 2 {
				time.Sleep(time.Duration(3000+rand.Intn(3000)) * time.Millisecond)
				continue
			}
			return false, err
		}
		otpResp, err := c.SendOTP(email, effRegion)
		if err != nil {
			if isHTTP429(err) && attempt < 2 {
				time.Sleep(time.Duration(3000+rand.Intn(3000)) * time.Millisecond)
				continue
			}
			return false, err
		}
		avail, _ := otpResp["password_login_available"].(bool)
		if !avail {
			return false, nil
		}
		conf, err := c.ConfirmPassword(password)
		if err != nil {
			if isHTTP429(err) && attempt < 2 {
				time.Sleep(time.Duration(3000+rand.Intn(3000)) * time.Millisecond)
				continue
			}
			return false, err
		}
		if accSelReq, _ := conf["account_selection_required"].(bool); accSelReq {
			if accs, ok := conf["accounts"].([]any); ok && len(accs) > 0 {
				if first, ok := accs[0].(map[string]any); ok {
					if ref, _ := first["account_ref"].(string); ref != "" {
						if _, sErr := c.SelectAccount(ref); sErr != nil {
							if isHTTP429(sErr) && attempt < 2 {
								time.Sleep(time.Duration(3000+rand.Intn(3000)) * time.Millisecond)
								continue
							}
							return false, sErr
						}
					}
				}
			}
		}
		return strings.TrimSpace(c.FRLAccessToken) != "", nil
	}
	return false, nil
}

func isHTTP429(err error) bool {
	if err == nil {
		return false
	}
	if me, ok := err.(*MuseError); ok && me.StatusCode == 429 {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "429") || strings.Contains(low, "maximum number of requests")
}

// NewStefiMobileClientFromSession restores an authenticated StefiMobileClient on the target proxy,
// strictly locking the account's original device identity (model, OS version, build, UA, UUIDs, TLS profile, lang/region)
// so repeat requests never change device fingerprint.
func NewStefiMobileClientFromSession(ctx context.Context, sess MobileSession, proxyURI, profileName, lang string, timeoutSec int) (*StefiMobileClient, error) {
	plat := ClientModeIOS
	switch strings.ToLower(strings.TrimSpace(sess.Platform)) {
	case ClientModeAndroid:
		plat = ClientModeAndroid
	case ClientModeWindows, "win", "desktop", "windows_desktop":
		plat = ClientModeWindows
	}

	var dp DeviceProfile
	if sess.Device != nil {
		dp = *sess.Device
		if dp.Platform == "" {
			dp.Platform = plat
		}
	} else {
		seed := strings.TrimSpace(sess.DeviceID)
		if seed == "" {
			seed = strings.TrimSpace(sess.FRLAccountID)
		}
		if seed == "" {
			seed = strings.TrimSpace(sess.AbraUserID)
		}
		dp = DeterministicDeviceProfile(seed, plat, profileName, lang)
	}
	if dp.TLSProfile == "" {
		if strings.TrimSpace(profileName) != "" {
			dp.TLSProfile = strings.TrimSpace(profileName)
		} else {
			switch plat {
			case ClientModeIOS:
				dp.TLSProfile = "safari260_ios"
			case ClientModeWindows:
				dp.TLSProfile = "win_schannel"
			default:
				dp.TLSProfile = "chrome131_android"
			}
		}
	} else if plat == ClientModeWindows {
		low := strings.ToLower(strings.TrimSpace(dp.TLSProfile))
		if low == "chrome_131" || low == "chrome131" {
			dp.TLSProfile = "win_schannel"
		}
	}

	effLang := strings.TrimSpace(dp.Lang)
	if effLang == "" {
		effLang = strings.TrimSpace(lang)
	}
	if effLang == "" || strings.EqualFold(effLang, "auto") {
		effLang = "en-US"
	}

	c, err := NewStefiMobileClient(ctx, plat, proxyURI, dp.TLSProfile, effLang, timeoutSec, sess.BaseURL)
	if err != nil {
		return nil, err
	}

	switch plat {
	case ClientModeIOS:
		if dp.Model != "" || dp.OSVersion != "" || dp.OSBuild != "" {
			spec := iosDeviceSpec{
				HW:       dp.Model,
				IOSVer:   dp.OSVersion,
				IOSBuild: dp.OSBuild,
				Scale:    dp.Scale,
			}
			if spec.Scale == "" {
				spec.Scale = "3"
			}
			c.iosDev = &spec
		}
		if strings.TrimSpace(dp.UserAgent) != "" {
			c.UserAgent = dp.UserAgent
		} else if c.iosDev != nil {
			c.UserAgent = BuildIOSUserAgent(effLang, c.iosDev)
		}
		if dp.AcceptLanguage != "" {
			c.AcceptLanguage = dp.AcceptLanguage
		} else {
			c.AcceptLanguage = iosBCP47Lang(effLang)
		}
	case ClientModeWindows:
		spec := windowsOSSpec{
			NTVer:   "10.0",
			OSBuild: dp.OSBuild,
			Arch:    "Win64; x64",
			Scale:   dp.Scale,
		}
		if spec.OSBuild == "" {
			spec.OSBuild = dp.OSVersion
		}
		c.windowsOS = &spec
		c.UserAgent = NormalizeWindowsNativeUserAgent(dp.UserAgent, effLang, c.windowsOS)
		if dp.AcceptLanguage != "" {
			c.AcceptLanguage = dp.AcceptLanguage
		} else {
			c.AcceptLanguage = FormatAcceptLanguage(effLang)
		}
	default:
		if dp.Model != "" || dp.OSVersion != "" {
			spec := androidDeviceSpec{
				MF:      dp.AndroidMF,
				BD:      dp.AndroidBD,
				DV:      dp.Model,
				Build:   dp.OSBuild,
				SV:      dp.OSVersion,
				Density: dp.Scale,
				W:       dp.AndroidW,
				H:       dp.AndroidH,
			}
			if spec.MF == "" {
				spec.MF = "Google"
				spec.BD = "google"
				spec.Density = "2.625"
				spec.W = "1080"
				spec.H = "2400"
			}
			c.androidDev = &spec
		}
		if strings.TrimSpace(dp.UserAgent) != "" {
			c.UserAgent = dp.UserAgent
		} else if c.androidDev != nil {
			c.UserAgent = BuildAndroidUserAgent(effLang, c.androidDev)
		}
		if dp.AcceptLanguage != "" {
			c.AcceptLanguage = dp.AcceptLanguage
		} else {
			c.AcceptLanguage = FormatAcceptLanguage(effLang)
		}
	}
	if dp.Region != "" {
		c.Region = dp.Region
	}
	c.ClientTimezone = ResolveIPTimezone(dp.Timezone, c.Region, effLang)
	if dp.ViewportWD != "" {
		c.ViewportWD = dp.ViewportWD
	}
	if dp.ViewportDPR != "" {
		c.ViewportDPR = dp.ViewportDPR
	}

	if strings.TrimSpace(sess.DeviceID) != "" {
		c.DeviceID = strings.ToUpper(strings.TrimSpace(sess.DeviceID))
	} else if dp.DeviceID != "" {
		c.DeviceID = strings.ToUpper(strings.TrimSpace(dp.DeviceID))
	}
	if strings.TrimSpace(sess.FamilyDeviceID) != "" {
		c.FamilyDeviceID = strings.ToUpper(strings.TrimSpace(sess.FamilyDeviceID))
	} else if dp.FamilyDeviceID != "" {
		c.FamilyDeviceID = strings.ToUpper(strings.TrimSpace(dp.FamilyDeviceID))
	}
	if strings.TrimSpace(sess.AndroidID) != "" {
		c.AndroidID = strings.ToLower(strings.TrimSpace(sess.AndroidID))
	} else if dp.AndroidID != "" {
		c.AndroidID = strings.ToLower(strings.TrimSpace(dp.AndroidID))
	}
	if strings.TrimSpace(sess.ADID) != "" {
		if plat == ClientModeIOS {
			c.ADID = strings.ToUpper(strings.TrimSpace(sess.ADID))
		} else {
			c.ADID = strings.ToLower(strings.TrimSpace(sess.ADID))
		}
	} else if dp.ADID != "" {
		if plat == ClientModeIOS {
			c.ADID = strings.ToUpper(strings.TrimSpace(dp.ADID))
		} else {
			c.ADID = strings.ToLower(strings.TrimSpace(dp.ADID))
		}
	}
	if strings.TrimSpace(sess.IDForAYMH) != "" {
		c.IDForAYMH = strings.TrimSpace(sess.IDForAYMH)
	} else if dp.IDForAYMH != "" {
		c.IDForAYMH = strings.TrimSpace(dp.IDForAYMH)
	}
	if strings.TrimSpace(sess.NodeID) != "" {
		c.NodeID = strings.TrimSpace(sess.NodeID)
	} else if strings.TrimSpace(dp.NodeID) != "" {
		c.NodeID = strings.TrimSpace(dp.NodeID)
	}

	c.AbraAccessToken = strings.TrimSpace(sess.AbraAccessToken)
	c.AccessToken = c.AbraAccessToken
	c.AbraUserID = strings.TrimSpace(sess.AbraUserID)
	c.FRLAccessToken = strings.TrimSpace(sess.FRLAccessToken)
	c.FRLAccountID = strings.TrimSpace(sess.FRLAccountID)
	c.RefreshToken = strings.TrimSpace(sess.RefreshToken)
	c.DBLAccountCUID = strings.TrimSpace(sess.DBLAccountCUID)
	c.DBLNonce = strings.TrimSpace(sess.DBLNonce)
	c.TokenRefreshedAt = sess.TokenRefreshedAt
	if c.FRLAccountID != "" {
		c.AccountID = c.FRLAccountID
	} else if c.AbraUserID != "" {
		c.AccountID = c.AbraUserID
	}
	c.DeviceLocked = true
	return c, nil
}

// InspectExitIP probes the exit IP directly through c.Bundle.Client without opening a duplicate VPN tunnel.
func (c *StefiMobileClient) InspectExitIP(ctx context.Context) (*ExitIPInfo, error) {
	info, err := inspectExitIPWithGet(func(targetURL, step, accept string) (*rawResp, error) {
		if c.doHTTPFn != nil {
			return c.doHTTPFn("GET", targetURL, step, false, false, nil)
		}
		if c.Bundle == nil || c.Bundle.Client == nil {
			return nil, fmt.Errorf("stefi bundle not initialized")
		}
		req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", Chrome131UA)
		resp, err := c.Bundle.Client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		rb, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if err != nil {
			return nil, err
		}
		return &rawResp{
			StatusCode: resp.StatusCode,
			Body:       rb,
			Headers:    resp.Header,
			FinalURL:   targetURL,
		}, nil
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

// CompanionWebClient creates a temporary Web Client sharing this mobile client's proxy & TLS profile
// (and any active OpenVPN/SSTP tunnel via NewSiblingBundle) for auth.meta.com bootstrap, AccountCenter, or recovery.
func (c *StefiMobileClient) CompanionWebClient(ctx context.Context) (*Client, error) {
	fp := "chrome131"
	if c.Platform == ClientModeIOS {
		fp = c.Profile
	} else if c.Platform == ClientModeWindows {
		fp = "chrome_154"
	}
	var bundle *mproxy.ClientBundle
	var err error
	if c.Bundle != nil {
		bundle, err = c.Bundle.NewSiblingBundle(ctx, c.ProxyURI, fp, c.TimeoutSec)
	} else {
		bundle, err = mproxy.NewHTTPClient(ctx, c.ProxyURI, fp, c.TimeoutSec, true)
	}
	if err != nil {
		return nil, err
	}
	initLang := strings.TrimSpace(c.Lang)
	if initLang == "" || strings.EqualFold(initLang, "auto") {
		initLang = "en-US"
	}
	wd := c.ViewportWD
	dpr := c.ViewportDPR
	if c.Platform == ClientModeWindows {
		if wd == "" || wd == "390x844" {
			wd = "1180x777"
		}
		if dpr == "" || dpr == "3" {
			dpr = "2"
		}
	} else {
		if wd == "" {
			wd = "390x844"
		}
		if dpr == "" {
			dpr = "3"
		}
	}
	return &Client{
		ctx:            ctx,
		Bundle:         bundle,
		Profile:        fp,
		Lang:           initLang,
		AcceptLanguage: c.AcceptLanguage,
		Region:         c.Region,
		ClientTimezone: c.effectiveTimezone(),
		WaterfallID:    uuid.NewString(),
		ViewportWD:     wd,
		ViewportDPR:    dpr,
		TOSVersion:     DefaultTOSVersion,
		HomeURL:        BaseURL + "/",
		TimeoutSec:     c.TimeoutSec,
		AccountID:      c.AccountID,
		FRLAccessToken: c.FRLAccessToken,
		WindowsWebView: c.Platform == ClientModeWindows,
		CookieExps:     map[string]int64{},
	}, nil
}

func (c *StefiMobileClient) newAccountCenterWebClient(ctx context.Context, sessionCookie string) (*Client, error) {
	fp := c.Profile
	if c.Platform == ClientModeWindows {
		fp = "chrome_154"
	}
	var bundle *mproxy.ClientBundle
	var err error
	if c.Bundle != nil {
		bundle, err = c.Bundle.NewSiblingBundle(ctx, c.ProxyURI, fp, c.TimeoutSec)
	} else {
		bundle, err = mproxy.NewHTTPClient(ctx, c.ProxyURI, fp, c.TimeoutSec, true)
	}
	if err != nil {
		return nil, err
	}
	initLang := strings.TrimSpace(c.Lang)
	if initLang == "" || strings.EqualFold(initLang, "auto") {
		initLang = "en-US"
	}
	aid := strings.TrimSpace(c.FRLAccountID)
	if aid == "" {
		aid = strings.TrimSpace(c.AccountID)
	}
	wc := &Client{
		ctx:            ctx,
		Bundle:         bundle,
		Profile:        fp,
		Lang:           initLang,
		AcceptLanguage: c.AcceptLanguage,
		Region:         c.Region,
		ClientTimezone: c.effectiveTimezone(),
		WaterfallID:    uuid.NewString(),
		ViewportWD:     c.ViewportWD,
		ViewportDPR:    c.ViewportDPR,
		TOSVersion:     DefaultTOSVersion,
		HomeURL:        BaseURL + "/",
		TimeoutSec:     c.TimeoutSec,
		AccountID:      aid,
		FRLAccessToken: c.FRLAccessToken,
		WindowsWebView: c.Platform == ClientModeWindows,
		CookieExps:     map[string]int64{},
	}
	ApplyAccountsCenterCookie(wc, sessionCookie)
	return wc, nil
}

// SetupTOTP2FA binds TOTP 2FA on mobile using get_accounts_center_cookie -> isolated mobile-fingerprint AccountCenterClient.
func (c *StefiMobileClient) SetupTOTP2FA(ctx context.Context, keyName, urlTemplate string, retries int) (*TOTPSetupResult, error) {
	if strings.TrimSpace(c.FRLAccessToken) == "" {
		return nil, &MuseError{Step: "setup_totp_2fa", Message: "缺少 frl_access_token，无法引导账户中心会话"}
	}
	if retries <= 0 {
		retries = 2
	}
	var lastErr error
	for attempt := 0; attempt < retries; attempt++ {
		fsCookie, err := FetchMobileAccountsCenterCookie(c, c.FRLAccessToken)
		if err != nil {
			lastErr = err
			continue
		}
		wc, err := c.newAccountCenterWebClient(ctx, fsCookie)
		if err != nil {
			lastErr = err
			continue
		}
		ac := NewAccountCenterClient(wc)
		res, err := ac.EnableTOTPSetup(keyName, urlTemplate)
		wc.Close()
		if err == nil {
			return res, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// SetPasswordViaAccountCenter sets a login password for a passwordless account
// via get_accounts_center_cookie -> AccountCenter passwordless GraphQL (bypasses web recovery-start 429).
func (c *StefiMobileClient) SetPasswordViaAccountCenter(ctx context.Context, newPassword string, nonceProvider func() (string, error)) (map[string]any, error) {
	if strings.TrimSpace(c.FRLAccessToken) == "" {
		return nil, &MuseError{Step: "set_password_via_account_center", Message: "缺少 frl_access_token，无法通过账户中心创建密码"}
	}
	fsCookie, err := FetchMobileAccountsCenterCookie(c, c.FRLAccessToken)
	if err != nil {
		return nil, err
	}
	wc, err := c.newAccountCenterWebClient(ctx, fsCookie)
	if err != nil {
		return nil, err
	}
	defer wc.Close()
	ac := NewAccountCenterClient(wc)
	aid := strings.TrimSpace(c.FRLAccountID)
	if aid == "" {
		aid = strings.TrimSpace(c.AccountID)
	}
	return ac.CreatePasswordlessPassword(newPassword, nonceProvider, aid, "FRL", "META_PW_CREATION")
}

// CookieConsentStatus calls POST /hatch/consent (Windows desktop protocol) to seed datr.
func (c *StefiMobileClient) CookieConsentStatus() (map[string]any, error) {
	r, err := c.doReq("POST", "/consent", "consent", false, true, map[string]any{})
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("consent", r)
	}
	data := parseJSONMap(r.Body)
	if d, _ := data["datr"].(string); strings.TrimSpace(d) != "" {
		c.Datr = strings.TrimSpace(d)
	}
	return data, nil
}

// RecordCookieConsent calls POST /hatch/consent_record (Windows desktop protocol).
func (c *StefiMobileClient) RecordCookieConsent(acceptOnlyEssential, consentToEverything bool) (map[string]any, error) {
	body := map[string]any{
		"accept_only_essential": acceptOnlyEssential,
		"consent_to_everything": consentToEverything,
	}
	r, err := c.doReq("POST", "/consent_record", "consent_record", false, true, body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 && r.StatusCode != 201 {
		return nil, c.makeErr("consent_record", r)
	}
	return parseJSONMap(r.Body), nil
}

// OnboardingStatuses calls GET /hatch/onboarding_statuses (Windows desktop protocol).
func (c *StefiMobileClient) OnboardingStatuses(locale string) (map[string]any, error) {
	loc := strings.TrimSpace(locale)
	if loc == "" {
		loc = localeUnderscore(c.Lang)
	}
	var rawQuery string
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		// Exact query param order verified on live Windows 6.36.100.0 capture (#26).
		rawQuery = "supported_retos_presentations%5B0%5D=dedicated_prose_screen&supported_retos_presentations%5B1%5D=itemized_consent_screen&locale=" + url.QueryEscape(loc)
		extra = map[string]string{"User-Agent": BuildWindowsShortUserAgent(), "Accept": "", "Accept-Language": "", "X-Hatch-Client-Timezone": "", "Cookie": ""}
	} else {
		rawQuery = "locale=" + url.QueryEscape(loc)
	}
	r, err := c.doReqWithOpts("GET", "/onboarding_statuses?"+rawQuery, "onboarding_statuses", true, false, nil, extra, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("onboarding_statuses", r)
	}
	return parseJSONMap(r.Body), nil
}

// OnboardingStatusesBare calls bare GET /hatch/onboarding_statuses (no query string)
// matching official Windows 7.16.0.0 SESSION #46.
func (c *StefiMobileClient) OnboardingStatusesBare() (map[string]any, error) {
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		extra = map[string]string{"User-Agent": "", "Accept-Language": "", "X-Hatch-Client-Timezone": "", "Cookie": ""}
	}
	r, err := c.doReqWithOpts("GET", "/onboarding_statuses", "onboarding_statuses", true, false, nil, extra, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("onboarding_statuses", r)
	}
	return parseJSONMap(r.Body), nil
}

// OnboardingStatusesLocaleOnly calls GET /hatch/onboarding_statuses?locale=<loc>
// matching official Windows 7.16.0.0 SESSION #54.
func (c *StefiMobileClient) OnboardingStatusesLocaleOnly(locale string) (map[string]any, error) {
	loc := strings.TrimSpace(locale)
	if loc == "" {
		loc = localeUnderscore(c.Lang)
	}
	var extra map[string]string
	if c.Platform == ClientModeWindows {
		extra = map[string]string{"User-Agent": "", "Accept-Language": "", "X-Hatch-Client-Timezone": "", "Cookie": ""}
	}
	r, err := c.doReqWithOpts("GET", "/onboarding_statuses?locale="+url.QueryEscape(loc), "onboarding_statuses", true, false, nil, extra, nil)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != 200 {
		return nil, c.makeErr("onboarding_statuses", r)
	}
	return parseJSONMap(r.Body), nil
}

// ExchangeProtonToken calls POST https://api.meta.ai/proton/login using frl_access_token
// matching Windows Muse.Auth.dll AbraTokenExchanger.
func (c *StefiMobileClient) ExchangeProtonToken() (map[string]any, error) {
	return c.exchangeProtonTokenWithURL("https://api.meta.ai/proton/login")
}

func (c *StefiMobileClient) exchangeProtonTokenWithURL(endpoint string) (map[string]any, error) {
	frl := strings.TrimSpace(c.FRLAccessToken)
	if frl == "" {
		return nil, &MuseError{Step: "proton/login", Message: "缺少 frl_access_token"}
	}
	payload, _ := json.Marshal(map[string]string{"frl_access_token": frl})
	reqCtx := c.ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	if tok := strings.TrimSpace(c.AccessToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.Platform == ClientModeWindows {
		req.Header.Set("Accept-Encoding", "gzip, deflate")
	}
	if ua := strings.TrimSpace(c.UserAgent); ua != "" {
		req.Header.Set("User-Agent", ua)
	} else if c.Platform == ClientModeWindows {
		// Suppress fhttp default "User-Agent: Go-http-client/1.1" on Windows native requests.
		req.Header["User-Agent"] = []string{""}
	}
	c.applyMobileHeaderOrder(req)
	resp, err := c.Bundle.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := readDecodedResponseBody(resp, 512*1024)
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return nil, &MuseError{Step: "proton/login", StatusCode: resp.StatusCode, Message: fmt.Sprintf("proton/login HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))}
	}
	m := parseJSONMap(raw)
	c.updateTokens(m)
	return m, nil
}
