package muse

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	mproxy "muse-go/internal/proxy"
	"muse-go/internal/store"
)

const (
	defaultKeepaliveFailThreshold   = 3
	KeepaliveProtocolAuto           = "auto"
	KeepaliveProtocolWinFallbackIOS = "win_fallback_ios"
	defaultKeepaliveProtocol        = KeepaliveProtocolAuto
	proactiveTokenRefreshAge        = 6 * time.Hour
	webSessRenewWindowSec           = 15 * 86400
	webOneTapRenewWindowSec         = 30 * 86400
)

// NormalizeKeepaliveProtocol normalizes keepalive protocol selection to "auto" (default, match account original platform), "win_fallback_ios", "windows", or "ios".
func NormalizeKeepaliveProtocol(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case KeepaliveProtocolWinFallbackIOS, "win_then_ios", "windows_fallback_ios", "win+ios":
		return KeepaliveProtocolWinFallbackIOS
	case ClientModeIOS, "iphone", "mobile_ios":
		return ClientModeIOS
	case ClientModeWindows, "win", "desktop", "windows_desktop":
		return ClientModeWindows
	default:
		return KeepaliveProtocolAuto
	}
}

// resolveAccountKeepaliveProtocol resolves the effective primary keepalive protocol for an account.
// In "auto" mode, it strictly matches the account's registered platform so device fingerprints are never stripped or swapped.
// In "win_fallback_ios" mode, Windows runs first and KeepaliveAccount automatically retries with iOS on non-dead failures.
var keepaliveNodeWSQueryRe = regexp.MustCompile(`(wss?://[^\s?]+)\?[^\s"']+`)

func summarizeKeepaliveNodeErr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "node_incomplete"
	}
	s = keepaliveNodeWSQueryRe.ReplaceAllString(s, "$1?...")
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > 140 {
		return string(runes[:140])
	}
	return s
}

func (e *Engine) shouldLogCrossKeepaliveWarn(force bool) bool {
	if force || e == nil {
		return true
	}
	now := time.Now()
	e.kaCrossWarnMu.Lock()
	defer e.kaCrossWarnMu.Unlock()
	if !e.kaCrossWarnLastAt.IsZero() && now.Sub(e.kaCrossWarnLastAt) < 30*time.Minute {
		return false
	}
	e.kaCrossWarnLastAt = now
	return true
}

func resolveAccountKeepaliveProtocol(configured string, sessPlatform string) string {
	norm := NormalizeKeepaliveProtocol(configured)
	if norm == KeepaliveProtocolWinFallbackIOS {
		return ClientModeWindows
	}
	if norm != KeepaliveProtocolAuto {
		return norm
	}
	switch strings.ToLower(strings.TrimSpace(sessPlatform)) {
	case ClientModeWindows, "win", "desktop", "windows_desktop":
		return ClientModeWindows
	case ClientModeAndroid:
		return ClientModeAndroid
	default:
		return ClientModeIOS
	}
}

// KeepaliveResult reports the structured outcome of a single account's strict-original-IP keepalive run.
type KeepaliveResult struct {
	AccountID      int64  `json:"account_id"`
	Email          string `json:"email"`
	Outcome        string `json:"outcome"` // "ok" | "dead" | "stopped_proxy" | "error" | "skipped"
	Detail         string `json:"detail"`
	Protocol       string `json:"protocol,omitempty"`
	FallbackFrom   string `json:"fallback_from,omitempty"`
	ExitIP         string `json:"exit_ip,omitempty"`
	ProxyURI       string `json:"proxy_uri,omitempty"`
	VMID           string `json:"vm_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	WSOK           bool   `json:"ws_ok,omitempty"`
	NodeRegistered bool   `json:"node_registered,omitempty"`
	Presence       string `json:"presence,omitempty"`
	MetaConfigOK   bool   `json:"metaconfig_ok,omitempty"`
	ChandraOK      bool   `json:"chandra_ok,omitempty"`
	EmbedWebOK     bool   `json:"embed_web_ok,omitempty"`
	TokenRefreshed bool   `json:"token_refreshed,omitempty"`
	WebRenewed     bool   `json:"web_renewed,omitempty"`
	FailStreak     int    `json:"fail_streak"`
	KeepaliveCount int    `json:"keepalive_count"`
	AccountStatus  string `json:"account_status"`
}

// KeepaliveOptions configures strict-original-IP keepalive retries, protocol, and logging.
type KeepaliveOptions struct {
	Force         bool
	AllowSold     bool
	Protocol      string // "" = use keepalive_protocol setting | "auto" | "windows" | "ios"
	FailThreshold int
	SkipProxyURIs *sync.Map
	LogFn         func(string)
}

// ResolveStrictOriginalProxy returns ONLY the account's bound original proxy URIs (never falling back
// to activation, waitlist, or candidate proxy pools). Fresh DB proxy rows matching ActivationIP /
// RegisterIP are tried before potentially stale stored URIs.
func (e *Engine) ResolveStrictOriginalProxy(acc *store.AccountRecord) ([]string, error) {
	if acc == nil {
		return nil, fmt.Errorf("账号为空")
	}
	var candidates []string
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			candidates = append(candidates, u)
		}
	}

	if e != nil && e.Store != nil && strings.TrimSpace(acc.ActivationIP) != "" {
		if list, err := e.Store.FindProxiesByExitIP(acc.ActivationIP); err == nil {
			for _, p := range list {
				if !store.IsBlockedTier(p.Tier) && p.Tier != store.TierUnusable {
					add(p.URI)
				}
			}
		}
	}
	add(acc.ActivationProxy)
	if e != nil && e.Store != nil && strings.TrimSpace(acc.RegisterIP) != "" {
		if list, err := e.Store.FindProxiesByExitIP(acc.RegisterIP); err == nil {
			for _, p := range list {
				if !store.IsBlockedTier(p.Tier) && p.Tier != store.TierUnusable {
					add(p.URI)
				}
			}
		}
	}
	add(acc.RegisterProxy)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("账号 %s 未绑定原IP/代理，严格禁止切换其他IP", acc.Email)
	}
	return candidates, nil
}

// MatchesAccountOriginalIP enforces strict original-IP pinning against DDNS host drift (e.g. opengw.net).
func MatchesAccountOriginalIP(acc *store.AccountRecord, actualIP string) bool {
	return matchesAccountOriginalIP(acc, actualIP)
}

// matchesAccountOriginalIP enforces strict original-IP pinning against DDNS host drift (e.g. opengw.net).
// If neither ActivationIP nor RegisterIP was recorded yet, any resolved IP is permitted.
func matchesAccountOriginalIP(acc *store.AccountRecord, actualIP string) bool {
	if acc == nil {
		return false
	}
	rip := strings.TrimSpace(acc.RegisterIP)
	aip := strings.TrimSpace(acc.ActivationIP)
	if rip == "" && aip == "" {
		return true
	}
	got := strings.TrimSpace(actualIP)
	if got == "" {
		return false
	}
	return (aip != "" && strings.EqualFold(got, aip)) || (rip != "" && strings.EqualFold(got, rip))
}

func expectedAccountOriginalIP(acc *store.AccountRecord) string {
	if acc == nil {
		return ""
	}
	if aip := strings.TrimSpace(acc.ActivationIP); aip != "" {
		return aip
	}
	return strings.TrimSpace(acc.RegisterIP)
}

func (e *Engine) resolveKeepaliveFailThreshold(opts KeepaliveOptions) int {
	thresh := opts.FailThreshold
	if thresh <= 0 && e != nil && e.Store != nil {
		if raw := strings.TrimSpace(e.Store.GetSettingDefault("keepalive_proxy_fail_threshold", "3")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				thresh = n
			}
		}
	}
	if thresh <= 0 {
		thresh = defaultKeepaliveFailThreshold
	}
	if thresh < 1 {
		thresh = 1
	} else if thresh > 5 {
		thresh = 5
	}
	return thresh
}

func (e *Engine) handleKeepaliveProxyFailure(acc *store.AccountRecord, thresh int, reason string, logFn func(string)) *KeepaliveResult {
	streak := acc.KeepaliveFailStreak + 1
	if streak >= thresh {
		note := fmt.Sprintf("原IP连续%d次不可用（%s），已停止保活（不切IP，可手动换原IP恢复）", streak, reason)
		_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "stopped_proxy", note, streak, false)
		e.log(logFn, "[保活停止] #%d %s %s", acc.ID, acc.Email, note)
		return &KeepaliveResult{
			AccountID:      acc.ID,
			Email:          acc.Email,
			Outcome:        "stopped_proxy",
			Detail:         note,
			FailStreak:     streak,
			KeepaliveCount: acc.KeepaliveCount,
			AccountStatus:  acc.Status,
		}
	}
	note := fmt.Sprintf("原IP不可用 (%d/%d): %s", streak, thresh, reason)
	_ = e.Store.UpdateAccountKeepalive(acc.ID, acc.KeepaliveEnabled, false, "proxy_retry", note, streak, false)
	e.log(logFn, "[保活预警] #%d %s %s", acc.ID, acc.Email, note)
	return &KeepaliveResult{
		AccountID:      acc.ID,
		Email:          acc.Email,
		Outcome:        "error",
		Detail:         note,
		FailStreak:     streak,
		KeepaliveCount: acc.KeepaliveCount,
		AccountStatus:  acc.Status,
	}
}

func mergeCookieExpiryMaps(existing, fresh map[string]int64) map[string]int64 {
	out := map[string]int64{}
	for k, v := range existing {
		if v > 0 {
			out[k] = v
		}
	}
	for k, v := range fresh {
		if v > 0 {
			out[k] = v
		}
	}
	return out
}

func extractEnvID(payload any) string {
	switch v := payload.(type) {
	case map[string]any:
		if s, ok := v["env_id"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		for _, k := range []string{"vms", "vm_list", "items", "data"} {
			if sub, ok := v[k]; ok {
				if found := extractEnvID(sub); found != "" {
					return found
				}
			}
		}
	case []any:
		for _, item := range v {
			if found := extractEnvID(item); found != "" {
				return found
			}
		}
	}
	return ""
}

// KeepaliveAccount executes strict original-IP keepalive for one account:
// 1. iOS Layer 1: proactive 6h token refresh + ActivationStatuses/Invite/CheckpointStatus probe (with 401 self-heal)
// 2. iOS Layer 2: FetchVMs/EnableVM/WakeVM + DBLProvision on the locked virtual device
// 3. Optional Layer 3: CompanionWebClient on the same OVPN/SSTP tunnel calling /api/session (48h hatch_vml) & One-Tap (30d/90d)
// Never switches away from the account's original IP; blacklists IP on confirmed dead account; stops cleanly after fail threshold on dead proxy.
func (e *Engine) KeepaliveAccount(ctx context.Context, accID int64, opts KeepaliveOptions) (*KeepaliveResult, error) {
	releaseSlot, slotErr := e.acquireAccountKeepaliveSlot(ctx, accID)
	if slotErr != nil {
		return nil, slotErr
	}
	defer releaseSlot()

	logFn := opts.LogFn
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
	}
	if acc.IsAutoProtected() && !opts.AllowSold {
		note := "账号已售出/已互联/为主控端，已自动停止保活（可手动单号操作）"
		if acc.KeepaliveEnabled {
			_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "paused", note, acc.KeepaliveFailStreak, false)
		}
		return &KeepaliveResult{
			AccountID:      acc.ID,
			Email:          acc.Email,
			Outcome:        "skipped",
			Detail:         note,
			FailStreak:     acc.KeepaliveFailStreak,
			KeepaliveCount: acc.KeepaliveCount,
			AccountStatus:  acc.Status,
		}, nil
	}
	if acc.Status == StatusDeadCheckpoint || acc.Status == StatusDeadAgeVerification {
		note := fmt.Sprintf("账号已定性死号 (%s)，自动停止保活", acc.Status)
		_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "stopped_dead", note, acc.KeepaliveFailStreak, false)
		return &KeepaliveResult{
			AccountID:      acc.ID,
			Email:          acc.Email,
			Outcome:        "skipped",
			Detail:         note,
			FailStreak:     acc.KeepaliveFailStreak,
			KeepaliveCount: acc.KeepaliveCount,
			AccountStatus:  acc.Status,
		}, nil
	}

	thresh := e.resolveKeepaliveFailThreshold(opts)
	kaProto := strings.TrimSpace(opts.Protocol)
	if kaProto == "" && e != nil && e.Store != nil {
		kaProto = e.Store.GetSettingDefault("keepalive_protocol", defaultKeepaliveProtocol)
	}
	kaProto = NormalizeKeepaliveProtocol(kaProto)
	candidates, pErr := e.ResolveStrictOriginalProxy(acc)
	if pErr != nil {
		return e.handleKeepaliveProxyFailure(acc, thresh, pErr.Error(), logFn), nil
	}

	mobSess, hasMobile := e.resolveMobileSessionAndDevice(acc)
	hasWeb := HasWebSessionCookies(acc.Cookies) || HasOneTapCookie(acc.Cookies)
	if !hasMobile && !hasWeb {
		note := "缺少原生 MobileSession 与 Web Cookie，无法执行保活"
		_ = e.Store.UpdateAccountKeepalive(acc.ID, acc.KeepaliveEnabled, false, "error", note, acc.KeepaliveFailStreak, false)
		return &KeepaliveResult{
			AccountID:      acc.ID,
			Email:          acc.Email,
			Outcome:        "error",
			Detail:         note,
			FailStreak:     acc.KeepaliveFailStreak,
			KeepaliveCount: acc.KeepaliveCount,
			AccountStatus:  acc.Status,
		}, nil
	}

	var lastDialErr error
	crossWarnLogged := false
	for _, uri := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if opts.SkipProxyURIs != nil {
			if _, bad := opts.SkipProxyURIs.Load(uri); bad {
				lastDialErr = fmt.Errorf("跳过本轮已失效原代理 %s", mproxy.MaskProxyDisplay(uri))
				e.log(logFn, "[保活] %s", lastDialErr.Error())
				continue
			}
		}
		if hasMobile && mobSess != nil {
			origSess := *mobSess
			origDeviceInfo := acc.DeviceInfoJSON
			origPlat := strings.ToLower(strings.TrimSpace(origSess.Platform))
			if origPlat == "" {
				origPlat = ClientModeIOS
			}
			primaryProto := resolveAccountKeepaliveProtocol(kaProto, origPlat)
			attemptProtos := []string{primaryProto}
			if kaProto == KeepaliveProtocolWinFallbackIOS && primaryProto == ClientModeWindows {
				attemptProtos = []string{ClientModeWindows, ClientModeIOS}
			}
			if kaProto != KeepaliveProtocolAuto && kaProto != KeepaliveProtocolWinFallbackIOS && primaryProto != origPlat && !crossWarnLogged {
				crossWarnLogged = true
				if e.shouldLogCrossKeepaliveWarn(opts.Force) {
					e.log(logFn, "[保活警告] #%d %s 原注册平台=%s，当前强制跨端保活=%s（建议切回同平台原指纹 auto 或 win_fallback_ios）", acc.ID, acc.Email, origPlat, primaryProto)
				}
			}

			var (
				fallbackFrom string
				proxyFailed  bool
				cachedIPInfo *ExitIPInfo
			)
			for attemptIdx, effProto := range attemptProtos {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				hasFallback := attemptIdx+1 < len(attemptProtos)
				// Build ephemeral session copy for effective keepalive protocol.
				// In auto mode (or iOS fallback), the account's locked DeviceProfile is preserved untouched.
				sess := origSess
				sess.Platform = effProto
				if effProto == ClientModeWindows && origPlat != ClientModeWindows {
					sess.Device = nil
				}
				syncKA := func(mc *StefiMobileClient) {
					if mc == nil {
						return
					}
					if kaProto == KeepaliveProtocolAuto || effProto == origPlat || effProto == ClientModeIOS {
						e.syncMobileClientToAccount(acc, mc)
						return
					}
					// Merge ONLY refreshed tokens/IDs back into the account's original locked session & device.
					fresh := mc.ExportSession()
					merged := origSess
					if strings.TrimSpace(fresh.AbraAccessToken) != "" {
						merged.AbraAccessToken = fresh.AbraAccessToken
					}
					if strings.TrimSpace(fresh.AbraUserID) != "" {
						merged.AbraUserID = fresh.AbraUserID
					}
					if strings.TrimSpace(fresh.FRLAccessToken) != "" {
						merged.FRLAccessToken = fresh.FRLAccessToken
					}
					if strings.TrimSpace(fresh.FRLAccountID) != "" {
						merged.FRLAccountID = fresh.FRLAccountID
					}
					if strings.TrimSpace(fresh.RefreshToken) != "" {
						merged.RefreshToken = fresh.RefreshToken
					}
					if strings.TrimSpace(fresh.DBLAccountCUID) != "" {
						merged.DBLAccountCUID = fresh.DBLAccountCUID
					}
					if strings.TrimSpace(fresh.DBLNonce) != "" {
						merged.DBLNonce = fresh.DBLNonce
					}
					if strings.TrimSpace(fresh.IDForAYMH) != "" {
						merged.IDForAYMH = fresh.IDForAYMH
					}
					if fresh.TokenRefreshedAt > 0 {
						merged.TokenRefreshedAt = fresh.TokenRefreshedAt
					}
					origSess = merged
					if ms := MarshalMobileSession(merged); ms != "" {
						acc.MobileSession = ms
					}
					acc.DeviceInfoJSON = origDeviceInfo
					if acc.AccountIDMeta == "" && mc.AccountID != "" {
						acc.AccountIDMeta = mc.AccountID
					}
				}
				modeTag := strings.ToUpper(effProto)
				mc, err := NewStefiMobileClientFromSession(ctx, sess, uri, "", "auto", 40)
				if err != nil {
					lastDialErr = err
					if opts.SkipProxyURIs != nil {
						opts.SkipProxyURIs.Store(uri, err.Error())
					}
					e.log(logFn, "[%s] [保活] 原代理连接失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), err)
					proxyFailed = true
					break
				}
				ipInfo := cachedIPInfo
				if ipInfo == nil {
					var ipErr error
					ipInfo, ipErr = mc.InspectExitIP(ctx)
					if ipErr != nil {
						lastDialErr = ipErr
						mc.Close()
						if opts.SkipProxyURIs != nil {
							opts.SkipProxyURIs.Store(uri, ipErr.Error())
						}
						e.log(logFn, "[%s] [保活] 原代理探活失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), ipErr)
						proxyFailed = true
						break
					}
					e.recordExitIPGeo(ipInfo)
					if !matchesAccountOriginalIP(acc, ipInfo.IP) {
						expectedIP := expectedAccountOriginalIP(acc)
						lastDialErr = fmt.Errorf("原代理 %s 出口IP已漂移 (%s -> %s)，严格拒绝切IP", mproxy.MaskProxyDisplay(uri), expectedIP, ipInfo.IP)
						mc.Close()
						e.log(logFn, "[%s] [原IP漂移拦截] %s 当前出口 IP=%s 与账号原IP (注=%s / 活=%s) 不一致，拒绝发请求",
							modeTag, mproxy.MaskProxyDisplay(uri), ipInfo.IP, acc.RegisterIP, acc.ActivationIP)
						proxyFailed = true
						break
					}
					cachedIPInfo = ipInfo
				}
				if ipInfo.CountryCode != "" {
					if acc.ActivationCountry == "" && acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) {
						acc.ActivationCountry = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
					}
					if acc.RegisterCountry == "" && acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) {
						acc.RegisterCountry = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
					}
				}

				// Official Windows/iOS clients do NOT blindly rotate refresh_token on a timer.
				// Only proactively refresh if explicitly opted in via keepalive_proactive_refresh=true;
				// otherwise rely strictly on 401 self-healing.
				tokenRefreshed := false
				proactiveRefresh := false
				if e != nil && e.Store != nil {
					proactiveRefresh = e.Store.GetSettingDefault("keepalive_proactive_refresh", "false") == "true"
				}
				if proactiveRefresh && (mc.TokenRefreshedAt == 0 || time.Since(time.Unix(mc.TokenRefreshedAt, 0)) >= proactiveTokenRefreshAge) {
					if strings.TrimSpace(mc.RefreshToken) != "" {
						if rErr := mc.RefreshAccessToken(); rErr == nil {
							tokenRefreshed = true
						}
					}
				}

				wsSessionMode := "windows"
				metaCfgEnabled := true
				wsDwellSec := defaultNodeDwellSec
				if e != nil && e.Store != nil {
					wsSessionMode = strings.ToLower(strings.TrimSpace(e.Store.GetSettingDefault("keepalive_ws_session", "windows")))
					metaCfgEnabled = e.Store.GetSettingDefault("keepalive_metaconfig_enabled", "true") == "true"
					if raw := strings.TrimSpace(e.Store.GetSettingDefault("keepalive_ws_dwell_sec", "12")); raw != "" {
						if n, nErr := strconv.Atoi(raw); nErr == nil && n >= 0 && n <= 60 {
							wsDwellSec = n
						}
					}
				}
				runWinNode := (effProto == ClientModeWindows && wsSessionMode != "off") ||
					(effProto == ClientModeIOS && (wsSessionMode == "both" || wsSessionMode == "all"))

				// Windows 7.16.0.0 cold-start sequence aligned with live Fiddler capture:
				// #22 mobileconfigsessionless -> #32 onboarding_statuses(locale) -> #33 MetaConfigLite -> #34 MetaConfig(138)
				// -> #39 checkpoint/status -> #41 /api/auth/check -> #42 verify_oauth_token -> #44/#45 fetch_vms/wake
				// -> #46 onboarding_statuses(bare) -> #52 chandra -> #61 /v1/noise -> #57/#58/#69/#72/#80 embed.
				// iOS and Android keepalive sequences are untouched.
				var (
					winMetaCfgPreFetched bool
					winMetaCfgRes        *MetaConfigResult
					winMetaCfgLiteRes    *MetaConfigResult
					embedSessionID       string
					embedPageLoadMs      int64
					chandraOK            bool
					embedWebOK           bool
					winEarlyWC           *Client
					preAuthCheckDone     bool
					preAuthCheckStatus   int
					preAuthCheckExpired  bool
					webAccessTok         string
				)
				closeEarlyWC := func() {
					if winEarlyWC != nil {
						winEarlyWC.Close()
						winEarlyWC = nil
					}
				}
				if effProto == ClientModeWindows {
					embedSessionID = uuid.NewString()
					embedPageLoadMs = time.Now().UnixMilli()
					if runWinNode && metaCfgEnabled {
						sessionlessTok := DefaultWindowsSessionlessClientToken
						if e != nil && e.Store != nil {
							if custom := strings.TrimSpace(e.Store.GetSettingDefault("windows_sessionless_client_token", "")); custom != "" {
								sessionlessTok = custom
							}
						}
						if slRes := FetchMetaConfigSessionless(ctx, mc, sessionlessTok, ""); slRes != nil && !slRes.OK && logFn != nil {
							e.log(logFn, "[MetaConfig-Sessionless] 跳过/失败 (%s, %dms)", slRes.ErrorDetail, slRes.DurationMs)
						}
					}
					if strings.TrimSpace(mc.AccessToken) != "" {
						if _, oErr := mc.OnboardingStatuses(localeUnderscore(mc.Lang)); oErr != nil && logFn != nil {
							e.log(logFn, "[%s] [onboarding_statuses] 跳过/失败: %v", modeTag, oErr)
						}
					}
					if runWinNode && metaCfgEnabled {
						winMetaCfgLiteRes = FetchMetaConfigLite(ctx, mc, "")
						if logFn != nil && !winMetaCfgLiteRes.OK {
							e.log(logFn, "[MetaConfig-Lite] 跳过/失败 (%s, %dms)", winMetaCfgLiteRes.ErrorDetail, winMetaCfgLiteRes.DurationMs)
						}
						winMetaCfgRes = FetchMetaConfig(ctx, mc, "")
						if logFn != nil {
							if winMetaCfgRes.OK {
								e.log(logFn, "[MetaConfig] Fetched %d value(s) across %d queries (%dms)", winMetaCfgRes.ValueCount, winMetaCfgRes.QueryCount, winMetaCfgRes.DurationMs)
							} else {
								e.log(logFn, "[MetaConfig] 跳过/失败 (%s, %dms)", winMetaCfgRes.ErrorDetail, winMetaCfgRes.DurationMs)
							}
						}
						winMetaCfgPreFetched = true
					}
				}

				// Align with official Windows client: already-live accounts default to lightweight
				// checkpoint/status-only probing (skipping activation_statuses & invite).
				cpOnly := acc.Status == StatusLive
				if e != nil && e.Store != nil {
					cpOnly = acc.Status == StatusLive && e.Store.GetSettingDefault("keepalive_checkpoint_only", "true") == "true"
				}
				var (
					cls        Classification
					netRetry   bool
					selfHealed bool
				)
				if cpOnly {
					cls, netRetry, selfHealed = e.checkMobileCheckpointOnly(mc, logFn, modeTag, true)
				} else {
					cls, netRetry, selfHealed = e.checkMobileSessionStatus(mc, logFn, modeTag, true)
				}
				if selfHealed {
					tokenRefreshed = true
				}
				syncKA(mc)
				if netRetry {
					mc.Close()
					if hasFallback {
						fallbackFrom = effProto
						e.log(logFn, "[保活回退] #%d %s %s 上游异常，同原IP回退 %s 重试...", acc.ID, acc.Email, modeTag, strings.ToUpper(attemptProtos[attemptIdx+1]))
						continue
					}
					note := fmt.Sprintf("上游接口临时异常（原IP=%s 正常），保留原状态待下轮", ipInfo.IP)
					_, _ = e.Store.UpsertAccount(acc)
					_ = e.Store.UpdateAccountKeepalive(acc.ID, acc.KeepaliveEnabled, false, "error", note, 0, false)
					return &KeepaliveResult{
						AccountID:      acc.ID,
						Email:          acc.Email,
						Outcome:        "error",
						Detail:         note,
						Protocol:       effProto,
						FallbackFrom:   fallbackFrom,
						ExitIP:         ipInfo.IP,
						ProxyURI:       mproxy.MaskProxyDisplay(uri),
						TokenRefreshed: tokenRefreshed,
						KeepaliveCount: acc.KeepaliveCount,
						AccountStatus:  acc.Status,
					}, nil
				}
				if cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification {
					// Never immediately retry a checkpoint/age-flagged account on another platform (avoids double-flagging).
					mc.Close()
					acc.Status = cls.Status
					acc.StatusDetail = fmt.Sprintf("[%s-保活死号] %s", modeTag, cls.Label)
					acc.StatusTag = cls.Tag
					acc.KeepaliveEnabled = false
					acc.KeepaliveStatus = "stopped_dead"
					bl, _ := e.Store.RecordDeadIP(ipInfo.IP, uri, fmt.Sprintf("%s保活死号自动拉黑 (%s)", modeTag, cls.Label))
					note := fmt.Sprintf("保活确认死号 (%s)，已停止保活（原IP %s 属激活专用池受保护跳过拉黑）", cls.Label, ipInfo.IP)
					if bl {
						note = fmt.Sprintf("保活确认死号 (%s)，已停止保活并拉黑原IP %s", cls.Label, ipInfo.IP)
					} else {
						unblk, streak := e.Store.RecordActivationOutcome(0, ipInfo.IP, cls.Status)
						if unblk {
							note = fmt.Sprintf("保活确认死号 (%s)，已停止保活（原IP %s 激活专用池连续%d次死号，已自动解锁退池）", cls.Label, ipInfo.IP, streak)
						} else if streak > 0 {
							note = fmt.Sprintf("保活确认死号 (%s)，已停止保活（原IP %s 激活专用池累计%d/2次死号预警）", cls.Label, ipInfo.IP, streak)
						}
					}
					acc.KeepaliveNote = note
					_, _ = e.Store.UpsertAccount(acc)
					_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "stopped_dead", note, 0, false)
					e.log(logFn, "[%s] [保活死号] #%d %s %s", modeTag, acc.ID, acc.Email, note)
					return &KeepaliveResult{
						AccountID:      acc.ID,
						Email:          acc.Email,
						Outcome:        "dead",
						Detail:         note,
						Protocol:       effProto,
						FallbackFrom:   fallbackFrom,
						ExitIP:         ipInfo.IP,
						ProxyURI:       mproxy.MaskProxyDisplay(uri),
						TokenRefreshed: tokenRefreshed,
						KeepaliveCount: acc.KeepaliveCount,
						AccountStatus:  acc.Status,
					}, nil
				}
				if cls.Status != StatusLive {
					mc.Close()
					if hasFallback {
						fallbackFrom = effProto
						e.log(logFn, "[保活回退] #%d %s %s 返回非活态 (%s: %s)，同原IP回退 %s 重试...", acc.ID, acc.Email, modeTag, cls.Status, cls.Label, strings.ToUpper(attemptProtos[attemptIdx+1]))
						continue
					}
					acc.Status = cls.Status
					acc.StatusDetail = fmt.Sprintf("[%s-保活探测] %s", modeTag, cls.Label)
					acc.StatusTag = cls.Tag
					note := fmt.Sprintf("当前非活号 (%s: %s)，已暂停保活", cls.Status, cls.Label)
					acc.KeepaliveEnabled = false
					acc.KeepaliveStatus = "paused"
					acc.KeepaliveNote = note
					_, _ = e.Store.UpsertAccount(acc)
					_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "paused", note, 0, false)
					return &KeepaliveResult{
						AccountID:      acc.ID,
						Email:          acc.Email,
						Outcome:        "error",
						Detail:         note,
						Protocol:       effProto,
						FallbackFrom:   fallbackFrom,
						ExitIP:         ipInfo.IP,
						ProxyURI:       mproxy.MaskProxyDisplay(uri),
						TokenRefreshed: tokenRefreshed,
						KeepaliveCount: acc.KeepaliveCount,
						AccountStatus:  acc.Status,
					}, nil
				}

				// Windows 7.16.0.0 SESSION #41 -> #42: run /api/auth/check before verify_oauth_token
				// and pass the returned web access_token into verify_oauth_token.
				if effProto == ClientModeWindows {
					if hasWeb && HasWebSessionCookies(acc.Cookies) {
						if earlyWC, wcErr := mc.CompanionWebClient(ctx); wcErr == nil {
							winEarlyWC = earlyWC
							winEarlyWC.LoadCookiesHeader(acc.Cookies)
							acStatus, acMap, acErr := winEarlyWC.AuthCheck()
							if acErr == nil && acStatus == 200 {
								preAuthCheckDone = true
								preAuthCheckStatus = acStatus
								if acMap != nil {
									if s, ok := acMap["access_token"].(string); ok {
										webAccessTok = strings.TrimSpace(s)
									}
								}
							} else if acErr == nil && (acStatus == 401 || acStatus == 403) {
								preAuthCheckExpired = true
								preAuthCheckStatus = acStatus
							}
						}
					}
					if webAccessTok != "" || strings.TrimSpace(mc.AccessToken) != "" {
						if _, vErr := mc.VerifyOAuthToken(webAccessTok); vErr != nil && logFn != nil {
							e.log(logFn, "[%s] [verify_oauth_token] 跳过/失败: %v", modeTag, vErr)
						}
					}
				}

				// Layer 2: VM Lease/Wake (48h TTL -> wake when VMID missing or >=12h since last VM wake) + DBLProvision
				// Single FetchVMs call reused by ConnectAndRunWindowsNodeSession to avoid duplicate roundtrips.
				cstLoc := time.FixedZone("CST", 8*3600)
				lastVMWakeStr := strings.TrimSpace(acc.LastVMWakeAt)
				if lastVMWakeStr == "" {
					lastVMWakeStr = strings.TrimSpace(acc.LastKeepaliveAt)
				}
				needVMWake := strings.TrimSpace(acc.VMID) == "" || runWinNode
				if !needVMWake {
					lastKA, parseErr := time.ParseInLocation("2006-01-02 15:04:05", lastVMWakeStr, cstLoc)
					if parseErr != nil || time.Since(lastKA) >= 12*time.Hour {
						needVMWake = true
					}
				}
				var (
					preVMs         map[string]any
					vmWokenThisRun bool
				)
				if needVMWake {
					if vms, vErr := mc.FetchVMs(); vErr == nil && vms != nil {
						preVMs = vms
						if eid := extractEnvID(vms); eid != "" {
							_, _ = mc.EnableVM(eid)
						}
						if vid := extractVMID(vms); vid != "" {
							acc.VMID = vid
						}
					}
					if !runWinNode {
						if wokenID, wErr := mc.WakeVM(acc.VMID); wErr == nil {
							if wokenID != "" {
								acc.VMID = wokenID
							}
							vmWokenThisRun = true
							acc.LastVMWakeAt = time.Now().In(cstLoc).Format("2006-01-02 15:04:05")
							_ = e.Store.UpdateAccountLastVMWake(acc.ID, acc.LastVMWakeAt)
						}
					}
				}
				if strings.TrimSpace(mc.DBLAccountCUID) == "" || strings.TrimSpace(mc.DBLNonce) == "" {
					_, _ = mc.DBLProvision()
				}
				// Windows 7.16.0.0 SESSION #46: bare GET /hatch/onboarding_statuses after fetch_vms/wake.
				if effProto == ClientModeWindows && strings.TrimSpace(mc.AccessToken) != "" {
					if _, oErr := mc.OnboardingStatusesBare(); oErr != nil && logFn != nil {
						e.log(logFn, "[%s] [onboarding_statuses(bare)] 跳过/失败: %v", modeTag, oErr)
					}
				}
				syncKA(mc)

				// Layer 2.5: Official Windows 7.16.0.0 returning-client lifecycle
				// (Chandra hatch_page_load + MetaConfig + Noise Gateway /chat/subscribe + /client/register-capabilities + /api/ping + embed warmup + dwell)
				var nodeRes *NodeSessionResult
				if runWinNode {
					if effProto == ClientModeWindows && strings.TrimSpace(mc.AccessToken) != "" {
						uidInt, _ := strconv.ParseInt(strings.TrimSpace(mc.AbraUserID), 10, 64)
						if uidInt == 0 {
							uidInt, _ = strconv.ParseInt(strings.TrimSpace(mc.FRLAccountID), 10, 64)
						}
						if _, cErr := mc.SendChandraEvent("hatch_page_load", "app_root", "page_load", "app_load", WindowsWebViewUA, embedSessionID, uidInt); cErr == nil {
							chandraOK = true
							if logFn != nil {
								e.log(logFn, "[%s] [chandra] hatch_page_load 上报成功", modeTag)
							}
						} else if logFn != nil {
							e.log(logFn, "[%s] [chandra] 跳过/失败: %v", modeTag, cErr)
						}
						// Windows 7.16.0.0 SESSION #54: locale-only onboarding_statuses before Noise connect.
						if _, oErr := mc.OnboardingStatusesLocaleOnly(localeUnderscore(mc.Lang)); oErr != nil && logFn != nil {
							e.log(logFn, "[%s] [onboarding_statuses(locale)] 跳过/失败: %v", modeTag, oErr)
						}
					}
					var nodeOpts NodeSessionOptions
					if effProto == ClientModeIOS {
						model := "iPhone"
						if dp := mc.ExportDeviceProfile(); strings.TrimSpace(dp.Model) != "" {
							model = dp.Model
						}
						nodeOpts = DefaultIOSNodeSessionOptions(time.Duration(wsDwellSec)*time.Second, model, !metaCfgEnabled, logFn)
					} else {
						nodeOpts = NodeSessionOptions{
							DwellDuration:    time.Duration(wsDwellSec) * time.Second,
							Platform:         "windows",
							AppVersion:       WindowsBuildVersion,
							DisplayName:      "Windows PC",
							SendRuntimeState: true,
							WarmEmbedSession: true,
							SkipMetaConfig:   !metaCfgEnabled || winMetaCfgPreFetched,
							LogFn:            logFn,
						}
					}
					nodeOpts.PreFetchedVMs = preVMs
					nodeRes = ConnectAndRunWindowsNodeSession(ctx, mc, acc, uri, nodeOpts)
					if nodeRes != nil && winMetaCfgPreFetched {
						if nodeRes.MetaConfig == nil {
							nodeRes.MetaConfig = winMetaCfgRes
						}
						if nodeRes.MetaConfigLite == nil {
							nodeRes.MetaConfigLite = winMetaCfgLiteRes
						}
					}
					if nodeRes != nil && nodeRes.VMID != "" && acc.VMID == "" {
						acc.VMID = nodeRes.VMID
					}
					if nodeRes != nil && nodeRes.WSOK {
						vmWokenThisRun = true
						acc.LastVMWakeAt = time.Now().In(cstLoc).Format("2006-01-02 15:04:05")
						_ = e.Store.UpdateAccountLastVMWake(acc.ID, acc.LastVMWakeAt)
					}
					// In win_fallback_ios mode, if the Windows Node session failed, fall back cleanly to iOS.
					if hasFallback && (nodeRes == nil || !nodeRes.OK) {
						nodeErr := "node_session_nil"
						if nodeRes != nil && nodeRes.Error != "" {
							nodeErr = nodeRes.Error
						}
						closeEarlyWC()
						mc.Close()
						fallbackFrom = effProto
						e.log(logFn, "[保活回退] #%d %s %s Node会话未完成 (%s)，同原IP回退 %s 重试...", acc.ID, acc.Email, modeTag, nodeErr, strings.ToUpper(attemptProtos[attemptIdx+1]))
						continue
					}
				}

				// Layer 3: Web session renewal (48h hatch_vml / One-Tap) AND passwordless OIDC backfill
				// Only touches the Web layer when hatch_sess is missing, near expiry (<15d), One-Tap near expiry (<30d),
				// or VM wasn't already resolved & woken this run.
				webRenewed := false
				expsCheck := ParseCookiesExpJSON(acc.CookiesExpJSON)
				nowUnixCheck := time.Now().Unix()
				sessExpCheck := expsCheck["hatch_sess"]
				otExpCheck := expsCheck["__Host-hatch_one_tap"]
				needOIDC := !HasWebSessionCookies(acc.Cookies) && strings.TrimSpace(mc.FRLAccessToken) != ""
				needOIDCReexchange := false
				hasHatchVML := HasVMLCookie(acc.Cookies)
				forceWinEmbedWeb := effProto == ClientModeWindows && runWinNode && (hasWeb || strings.TrimSpace(mc.FRLAccessToken) != "")
				needSessionOrOneTap := hasWeb && (preAuthCheckExpired ||
					!hasHatchVML ||
					sessExpCheck == 0 ||
					sessExpCheck-nowUnixCheck < webSessRenewWindowSec ||
					(HasOneTapCookie(acc.Cookies) && otExpCheck > 0 && otExpCheck-nowUnixCheck < webOneTapRenewWindowSec) ||
					strings.TrimSpace(acc.VMID) == "" ||
					(needVMWake && !vmWokenThisRun))
				needWebRenew := hasWeb && (!HasWebSessionCookies(acc.Cookies) || needSessionOrOneTap)
				if needWebRenew || needOIDC || forceWinEmbedWeb {
					var (
						wc    *Client
						wcErr error
					)
					if winEarlyWC != nil {
						wc = winEarlyWC
						winEarlyWC = nil
					} else {
						wc, wcErr = mc.CompanionWebClient(ctx)
					}
					if wcErr == nil && wc != nil {
						exps := expsCheck
						if hasWeb && (!forceWinEmbedWeb || needSessionOrOneTap) {
							if strings.TrimSpace(acc.Cookies) != "" {
								wc.LoadCookiesHeader(acc.Cookies)
							}
							sc, sm, sErr := wc.SessionStatus()
							sessOK := sErr == nil && sc == 200 && sm != nil
							if acc.VMID == "" && sm != nil {
								if vid := extractVMID(sm); vid != "" {
									acc.VMID = vid
								}
							}
							if acc.VMID != "" && !vmWokenThisRun && needVMWake {
								if wErr := wc.WakeVMByID(acc.VMID); wErr == nil {
									vmWokenThisRun = true
									acc.LastVMWakeAt = time.Now().In(cstLoc).Format("2006-01-02 15:04:05")
									_ = e.Store.UpdateAccountLastVMWake(acc.ID, acc.LastVMWakeAt)
								}
							}
							nowUnix := time.Now().Unix()
							sessExp := exps["hatch_sess"]
							otExp := exps["__Host-hatch_one_tap"]
							needOneTap := HasOneTapCookie(acc.Cookies) && (preAuthCheckExpired || sc == 401 || !sessOK || sessExp == 0 || sessExp-nowUnix < webSessRenewWindowSec || (otExp > 0 && otExp-nowUnix < webOneTapRenewWindowSec))
							oneTapRenewed := false
							if needOneTap {
								if otHdr, otExps, otErr := wc.RenewOneTap(acc.Cookies, exps); otErr == nil && HasWebSessionCookies(otHdr) {
									acc.Cookies = otHdr
									exps = mergeCookieExpiryMaps(exps, otExps)
									webRenewed = true
									oneTapRenewed = true
									preAuthCheckDone = false
									preAuthCheckExpired = false
								}
							} else if sessOK {
								webRenewed = true
							}
							if (preAuthCheckExpired || (!sessOK && sc == 401)) && !oneTapRenewed {
								needOIDCReexchange = true
							}
							hdr, freshExps := wc.ExportCookiesWithExpiry()
							if HasWebSessionCookies(hdr) && !needOIDCReexchange {
								acc.Cookies = hdr
								exps = mergeCookieExpiryMaps(exps, freshExps)
							}
							if ej := ExportCookiesExpJSON(exps); ej != "" {
								acc.CookiesExpJSON = ej
							}
						}
						// If hatch_sess is still missing (pure mobile account or expired Web CK/One-Tap),
						// auto-exchange frl_access_token -> hatch_sess via passwordless OIDC PKCE bridge.
						if (!HasWebSessionCookies(acc.Cookies) || needOIDCReexchange) && strings.TrimSpace(mc.FRLAccessToken) != "" {
							oidcWC := wc
							closeOIDCWC := false
							if needOIDCReexchange {
								if freshWC, fErr := mc.CompanionWebClient(ctx); fErr == nil && freshWC != nil {
									oidcWC = freshWC
									closeOIDCWC = true
								}
							}
							oidcHdr, oidcExps, authErr, oErr := oidcWC.ExchangeHatchSessViaOIDC(ctx, mc.FRLAccessToken)
							if oErr != nil && authErr {
								if ref, _, rErr := mc.EnsureFreshMobileSession(nil); ref && rErr == nil && strings.TrimSpace(mc.FRLAccessToken) != "" {
									tokenRefreshed = true
									syncKA(mc)
									oidcHdr, oidcExps, _, oErr = oidcWC.ExchangeHatchSessViaOIDC(ctx, mc.FRLAccessToken)
								}
							}
							if oErr == nil && HasWebSessionCookies(oidcHdr) {
								preAuthCheckDone = false
								preAuthCheckExpired = false
								exps = mergeCookieExpiryMaps(exps, oidcExps)
								if !HasVMLCookie(oidcHdr) || acc.VMID == "" {
									if sc, sm, _ := oidcWC.SessionStatus(); sc == 200 && sm != nil && acc.VMID == "" {
										if vid := extractVMID(sm); vid != "" {
											acc.VMID = vid
										}
									}
								}
								if freshHdr, freshExps := oidcWC.ExportCookiesWithExpiry(); HasWebSessionCookies(freshHdr) {
									oidcHdr = freshHdr
									exps = mergeCookieExpiryMaps(exps, freshExps)
								}
								acc.Cookies = oidcHdr
								if ej := ExportCookiesExpJSON(exps); ej != "" {
									acc.CookiesExpJSON = ej
								}
								if closeOIDCWC {
									wc.Close()
									wc = oidcWC
									closeOIDCWC = false
								}
								webRenewed = true
								e.log(logFn, "[%s] [保活][OIDC] 检测到缺少或失效 hatch_sess，已自动免密换取成功 (IP=%s, 长度=%dB)", modeTag, ipInfo.IP, len(oidcHdr))
							} else if oErr != nil {
								e.log(logFn, "[%s] [保活][OIDC] 自动免密换取 hatch_sess 跳过/失败: %v", modeTag, oErr)
							}
							if closeOIDCWC {
								oidcWC.Close()
							}
						}
						if forceWinEmbedWeb && HasWebSessionCookies(acc.Cookies) {
							wc.LoadCookiesHeader(acc.Cookies)
							var embedMetrics []EmbedRPCMetric
							if nodeRes != nil {
								embedMetrics = nodeRes.EmbedRPCMetrics
							}
							bootRes := wc.RunWindowsEmbedBootstrapWithOptions(embedSessionID, acc.VMID, embedPageLoadMs, embedMetrics, preAuthCheckDone)
							if bootRes != nil {
								if preAuthCheckDone && bootRes.AuthCheckStatus == 0 {
									bootRes.AuthCheckStatus = preAuthCheckStatus
								}
								if acc.VMID == "" && bootRes.VMID != "" {
									acc.VMID = bootRes.VMID
								}
								if bootRes.SessionStatus == 200 || bootRes.AuthCheckStatus == 200 || bootRes.StatefulSharingOK {
									webRenewed = true
								}
								embedWebOK = bootRes.AuthCheckStatus == 200 || bootRes.FalcoPostedOK || bootRes.StatefulSharingOK
								if freshHdr, freshExps := wc.ExportCookiesWithExpiry(); HasWebSessionCookies(freshHdr) {
									acc.Cookies = freshHdr
									exps = mergeCookieExpiryMaps(exps, freshExps)
								}
								if ej := ExportCookiesExpJSON(exps); ej != "" {
									acc.CookiesExpJSON = ej
								}
								e.log(logFn, "[%s] [Embed] auth_check=%d session=%d falco=%v sharing=%v pending=%v ip=%v",
									modeTag, bootRes.AuthCheckStatus, bootRes.SessionStatus, bootRes.FalcoPostedOK, bootRes.StatefulSharingOK, bootRes.PeerInvitesPendingOK, bootRes.ClientIPOK)
							}
						}
						wc.Close()
					}
				}
				closeEarlyWC()

				mc.Close()
				if acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) && uri != strings.TrimSpace(acc.ActivationProxy) {
					acc.ActivationProxy = uri
				} else if acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) && uri != strings.TrimSpace(acc.RegisterProxy) {
					acc.RegisterProxy = uri
				}
				prevStatus := acc.Status
				acc.Status = StatusLive
				if prevStatus != StatusLive || strings.TrimSpace(acc.StatusDetail) == "" || strings.Contains(acc.StatusDetail, "保活") || strings.Contains(acc.StatusDetail, "死号") {
					origTag := strings.ToUpper(strings.TrimSpace(origPlat))
					if origTag == "" {
						origTag = modeTag
					}
					acc.StatusDetail = fmt.Sprintf("[%s] 已激活活号", origTag)
				}
				newCount := acc.KeepaliveCount + 1
				fbSuffix := ""
				if fallbackFrom != "" {
					fbSuffix = fmt.Sprintf(", fallback=%s->%s", fallbackFrom, effProto)
				}
				note := fmt.Sprintf("%s+VM保活成功 #%d (IP=%s, refresh=%v, web=%v, node=skip(%s)%s, vm=%s)", modeTag, newCount, ipInfo.IP, tokenRefreshed, webRenewed, strings.ToLower(effProto), fbSuffix, acc.VMID)
				kaRes := &KeepaliveResult{
					AccountID:      acc.ID,
					Email:          acc.Email,
					Outcome:        "ok",
					Detail:         note,
					Protocol:       effProto,
					FallbackFrom:   fallbackFrom,
					ExitIP:         ipInfo.IP,
					ProxyURI:       mproxy.MaskProxyDisplay(uri),
					VMID:           acc.VMID,
					ChandraOK:      chandraOK,
					EmbedWebOK:     embedWebOK,
					TokenRefreshed: tokenRefreshed,
					WebRenewed:     webRenewed,
					FailStreak:     0,
					KeepaliveCount: newCount,
					AccountStatus:  acc.Status,
				}
				if nodeRes != nil {
					kaRes.NodeID = nodeRes.NodeID
					kaRes.WSOK = nodeRes.WSOK
					kaRes.NodeRegistered = nodeRes.Registered
					kaRes.Presence = nodeRes.Presence
					if nodeRes.MetaConfig != nil {
						kaRes.MetaConfigOK = nodeRes.MetaConfig.OK
					}
					if nodeRes.OK {
						note = fmt.Sprintf("%s+NODE保活成功 #%d (IP=%s, refresh=%v, web=%v, ws=%v, reg=%v, pres=%s, mc=%v, chandra=%v, embed=%v%s, vm=%s)",
							modeTag, newCount, ipInfo.IP, tokenRefreshed, webRenewed, nodeRes.WSOK, nodeRes.Registered, firstNonEmptyStr(nodeRes.Presence, "-"), kaRes.MetaConfigOK, chandraOK, embedWebOK, fbSuffix, acc.VMID)
					} else {
						nErr := summarizeKeepaliveNodeErr(nodeRes.Error)
						note = fmt.Sprintf("%s保活成功(NODE未连:%s) #%d (IP=%s, refresh=%v, web=%v, ws=%v, reg=%v, pres=%s, mc=%v, chandra=%v, embed=%v%s, vm=%s)",
							modeTag, nErr, newCount, ipInfo.IP, tokenRefreshed, webRenewed, nodeRes.WSOK, nodeRes.Registered, firstNonEmptyStr(nodeRes.Presence, "-"), kaRes.MetaConfigOK, chandraOK, embedWebOK, fbSuffix, acc.VMID)
					}
					kaRes.Detail = note
				}
				keepEnabled := acc.KeepaliveEnabled
				if !opts.Force && !acc.IsAutoProtected() {
					keepEnabled = true
				}
				if acc.IsAutoProtected() {
					keepEnabled = false
				}
				acc.KeepaliveEnabled = keepEnabled
				acc.KeepaliveStatus = "ok"
				acc.KeepaliveNote = note
				_, _ = e.Store.UpsertAccount(acc)
				_ = e.Store.UpdateAccountKeepalive(acc.ID, keepEnabled, true, "ok", note, 0, true)
				e.log(logFn, "[%s] [保活成功] #%d %s %s", modeTag, acc.ID, acc.Email, note)
				return kaRes, nil
			}
			if proxyFailed {
				continue
			}
		}

		// Web-only strict original-IP keepalive
		fp := e.defaultWebTLSProfile(ClientModeWeb)
		if dp, dpErr := ParseDeviceProfile(acc.DeviceInfoJSON); dpErr == nil && dp != nil && dp.TLSProfile != "" {
			fp = dp.TLSProfile
		}
		wc, err := NewClient(ctx, uri, fp, "auto", 40)
		if err != nil {
			lastDialErr = err
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, err.Error())
			}
			e.log(logFn, "[WEB] [保活] 原代理连接失败 (%s): %v", mproxy.MaskProxyDisplay(uri), err)
			continue
		}
		ipInfo, err := wc.InspectExitIP()
		if err != nil {
			lastDialErr = err
			wc.Close()
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, err.Error())
			}
			e.log(logFn, "[WEB] [保活] 原代理探活失败 (%s): %v", mproxy.MaskProxyDisplay(uri), err)
			continue
		}
		e.recordExitIPGeo(ipInfo)
		if !matchesAccountOriginalIP(acc, ipInfo.IP) {
			expectedIP := expectedAccountOriginalIP(acc)
			lastDialErr = fmt.Errorf("原代理 %s 出口IP已漂移 (%s -> %s)，严格拒绝切IP", mproxy.MaskProxyDisplay(uri), expectedIP, ipInfo.IP)
			wc.Close()
			e.log(logFn, "[WEB] [原IP漂移拦截] %s 当前出口 IP=%s 与账号原IP (注=%s / 活=%s) 不一致，拒绝发请求",
				mproxy.MaskProxyDisplay(uri), ipInfo.IP, acc.RegisterIP, acc.ActivationIP)
			continue
		}
		if ipInfo.CountryCode != "" {
			if acc.ActivationCountry == "" && acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) {
				acc.ActivationCountry = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
			}
			if acc.RegisterCountry == "" && acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) {
				acc.RegisterCountry = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
			}
		}
		wc.LoadCookiesHeader(acc.Cookies)
		exps := ParseCookiesExpJSON(acc.CookiesExpJSON)
		cls, netRetry := e.checkWebSessionStatus(wc, logFn)
		if !netRetry && (!HasWebSessionCookies(acc.Cookies) || cls.Status == StatusDeadCheckpoint) && HasOneTapCookie(acc.Cookies) {
			if otHdr, otExps, otErr := wc.RenewOneTap(acc.Cookies, exps); otErr == nil && HasWebSessionCookies(otHdr) {
				acc.Cookies = otHdr
				exps = mergeCookieExpiryMaps(exps, otExps)
				wc.LoadCookiesHeader(acc.Cookies)
				cls, netRetry = e.checkWebSessionStatus(wc, logFn)
			}
		}
		if netRetry {
			wc.Close()
			note := fmt.Sprintf("Web 上游临时异常（原IP=%s 正常），保留原状态待下轮", ipInfo.IP)
			_ = e.Store.UpdateAccountKeepalive(acc.ID, acc.KeepaliveEnabled, false, "error", note, 0, false)
			return &KeepaliveResult{
				AccountID:      acc.ID,
				Email:          acc.Email,
				Outcome:        "error",
				Detail:         note,
				ExitIP:         ipInfo.IP,
				ProxyURI:       mproxy.MaskProxyDisplay(uri),
				KeepaliveCount: acc.KeepaliveCount,
				AccountStatus:  acc.Status,
			}, nil
		}
		if cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification {
			wc.Close()
			acc.Status = cls.Status
			acc.StatusDetail = "[WEB-保活死号] " + cls.Label
			acc.StatusTag = cls.Tag
			bl, _ := e.Store.RecordDeadIP(ipInfo.IP, uri, fmt.Sprintf("Web保活死号自动拉黑 (%s)", cls.Label))
			note := fmt.Sprintf("Web 保活确认死号 (%s)，已停止保活（原IP %s 属激活专用池受保护跳过拉黑）", cls.Label, ipInfo.IP)
			if bl {
				note = fmt.Sprintf("Web 保活确认死号 (%s)，已停止保活并拉黑原IP %s", cls.Label, ipInfo.IP)
			} else {
				unblk, streak := e.Store.RecordActivationOutcome(0, ipInfo.IP, cls.Status)
				if unblk {
					note = fmt.Sprintf("Web 保活确认死号 (%s)，已停止保活（原IP %s 激活专用池连续%d次死号，已自动解锁退池）", cls.Label, ipInfo.IP, streak)
				} else if streak > 0 {
					note = fmt.Sprintf("Web 保活确认死号 (%s)，已停止保活（原IP %s 激活专用池累计%d/2次死号预警）", cls.Label, ipInfo.IP, streak)
				}
			}
			_, _ = e.Store.UpsertAccount(acc)
			_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "stopped_dead", note, 0, false)
			return &KeepaliveResult{
				AccountID:      acc.ID,
				Email:          acc.Email,
				Outcome:        "dead",
				Detail:         note,
				ExitIP:         ipInfo.IP,
				ProxyURI:       mproxy.MaskProxyDisplay(uri),
				KeepaliveCount: acc.KeepaliveCount,
				AccountStatus:  acc.Status,
			}, nil
		}
		if cls.Status != StatusLive {
			wc.Close()
			acc.Status = cls.Status
			acc.StatusDetail = "[WEB-保活探测] " + cls.Label
			acc.StatusTag = cls.Tag
			note := fmt.Sprintf("当前非活号 (%s: %s)，已暂停保活", cls.Status, cls.Label)
			acc.KeepaliveEnabled = false
			acc.KeepaliveStatus = "paused"
			acc.KeepaliveNote = note
			_, _ = e.Store.UpsertAccount(acc)
			_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "paused", note, 0, false)
			return &KeepaliveResult{
				AccountID:      acc.ID,
				Email:          acc.Email,
				Outcome:        "error",
				Detail:         note,
				ExitIP:         ipInfo.IP,
				ProxyURI:       mproxy.MaskProxyDisplay(uri),
				KeepaliveCount: acc.KeepaliveCount,
				AccountStatus:  acc.Status,
			}, nil
		}
		cstLoc := time.FixedZone("CST", 8*3600)
		webRenewed := false
		if sc, sm, sErr := wc.SessionStatus(); sErr == nil && sc == 200 && sm != nil {
			if acc.VMID == "" {
				if vid := extractVMID(sm); vid != "" {
					acc.VMID = vid
				}
			}
			webRenewed = true
		}
		if acc.VMID != "" {
			if wErr := wc.WakeVMByID(acc.VMID); wErr == nil {
				acc.LastVMWakeAt = time.Now().In(cstLoc).Format("2006-01-02 15:04:05")
				_ = e.Store.UpdateAccountLastVMWake(acc.ID, acc.LastVMWakeAt)
			}
		}
		nowUnix := time.Now().Unix()
		sessExp := exps["hatch_sess"]
		otExp := exps["__Host-hatch_one_tap"]
		if HasOneTapCookie(acc.Cookies) && (sessExp == 0 || sessExp-nowUnix < webSessRenewWindowSec || (otExp > 0 && otExp-nowUnix < webOneTapRenewWindowSec)) {
			if otHdr, otExps, otErr := wc.RenewOneTap(acc.Cookies, exps); otErr == nil && HasWebSessionCookies(otHdr) {
				acc.Cookies = otHdr
				exps = mergeCookieExpiryMaps(exps, otExps)
				webRenewed = true
			}
		}
		hdr, freshExps := wc.ExportCookiesWithExpiry()
		if HasWebSessionCookies(hdr) {
			acc.Cookies = hdr
			exps = mergeCookieExpiryMaps(exps, freshExps)
		}
		if ej := ExportCookiesExpJSON(exps); ej != "" {
			acc.CookiesExpJSON = ej
		}
		wc.Close()
		if acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) && uri != strings.TrimSpace(acc.ActivationProxy) {
			acc.ActivationProxy = uri
		} else if acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) && uri != strings.TrimSpace(acc.RegisterProxy) {
			acc.RegisterProxy = uri
		}

		acc.Status = cls.Status
		newCount := acc.KeepaliveCount + 1
		note := fmt.Sprintf("Web保活成功 #%d (IP=%s, renewed=%v, vm=%s)", newCount, ipInfo.IP, webRenewed, acc.VMID)
		keepEnabled := acc.KeepaliveEnabled
		if !opts.Force && !acc.IsAutoProtected() {
			keepEnabled = true
		}
		if acc.IsAutoProtected() {
			keepEnabled = false
		}
		acc.KeepaliveEnabled = keepEnabled
		acc.KeepaliveStatus = "ok"
		acc.KeepaliveNote = note
		_, _ = e.Store.UpsertAccount(acc)
		_ = e.Store.UpdateAccountKeepalive(acc.ID, keepEnabled, true, "ok", note, 0, true)
		return &KeepaliveResult{
			AccountID:      acc.ID,
			Email:          acc.Email,
			Outcome:        "ok",
			Detail:         note,
			ExitIP:         ipInfo.IP,
			ProxyURI:       mproxy.MaskProxyDisplay(uri),
			VMID:           acc.VMID,
			WebRenewed:     webRenewed,
			FailStreak:     0,
			KeepaliveCount: newCount,
			AccountStatus:  acc.Status,
		}, nil
	}

	reason := "所有绑定原代理连接/探活均失败"
	if lastDialErr != nil {
		reason = lastDialErr.Error()
	}
	return e.handleKeepaliveProxyFailure(acc, thresh, reason, logFn), nil
}

// RescueSessionInvalidAccount re-probes an account wrongly flagged with DEAD:session_invalid using the iOS
// self-healing probe (RefreshAccessToken -> LoginWithFRLToken -> DBLLogin).
func (e *Engine) RescueSessionInvalidAccount(ctx context.Context, accID int64, allowFallbackProxy bool, logFn func(string)) (*AccountStatusCheckResult, error) {
	return e.RescueSessionInvalidAccountWithSkip(ctx, accID, allowFallbackProxy, nil, logFn)
}

// RescueSessionInvalidAccountWithSkip re-probes an account with shared per-batch dead proxy short-circuiting.
func (e *Engine) RescueSessionInvalidAccountWithSkip(ctx context.Context, accID int64, allowFallbackProxy bool, skipProxies *sync.Map, logFn func(string)) (*AccountStatusCheckResult, error) {
	res, err := e.CheckAccountStatus(ctx, accID, CheckAccountOptions{
		ClientMode:    ClientModeIOS,
		UseOriginalIP: !allowFallbackProxy,
		SkipProxyURIs: skipProxies,
		LogFn:         logFn,
	})
	if err != nil {
		return res, err
	}
	if res != nil && res.Live {
		_ = e.Store.UpdateAccountKeepalive(accID, true, false, "ok", "误杀抢救恢复为活号", 0, false)
		e.log(logFn, "[误杀抢救] #%d %s 已恢复为活号", accID, res.Account.Email)
	}
	return res, nil
}

// SwapProxyCandidate describes a ranked healthy replacement proxy candidate for an account.
type SwapProxyCandidate struct {
	ProxyID     int64  `json:"proxy_id"`
	URI         string `json:"uri"`
	MaskedURI   string `json:"masked_uri"`
	ExitIP      string `json:"exit_ip"`
	CountryCode string `json:"country_code"`
	Tier        string `json:"tier"`
	FraudScore  int    `json:"fraud_score"`
	LatencyMS   int    `json:"latency_ms"`
	FailCount   int    `json:"fail_count"`
	BoundLive   int    `json:"bound_live"`
	SameCountry bool   `json:"same_country"`
}

// SwapProxyOptions controls auto vs manual replacement of an account's pinned original proxy.
type SwapProxyOptions struct {
	Mode              string // "auto" | "manual" (auto defaults to same-country pool pick)
	ProxyID           int64
	ProxyURI          string
	ExitIP            string
	AllowCrossCountry bool
	SkipProbe         bool
	VerifyNow         bool
	ResumeKeepalive   *bool
	MaxProbeAttempts  int
	ExcludeProxyURIs  map[string]bool
	ExcludeProxyIDs   map[int64]bool
	ExcludeExitIPs    map[string]bool
	NoReuseExcluded   bool
	SkipProxyURIs     *sync.Map
	TryReserve        func(proxyID int64, exitIP string) bool
	ReleaseReserve    func(proxyID int64, exitIP string)
	LogFn             func(string)
}

// SwapProxyResult reports the replacement outcome and optional immediate keepalive verification result.
type SwapProxyResult struct {
	AccountID        int64  `json:"account_id"`
	Email            string `json:"email"`
	Mode             string `json:"mode"`
	TargetCountry    string `json:"target_country"`
	OldExitIP        string `json:"old_exit_ip"`
	ProxyID          int64  `json:"proxy_id,omitempty"`
	ProxyURI         string `json:"proxy_uri"`
	ExitIP           string `json:"exit_ip"`
	NewCountry       string `json:"new_country"`
	KeepaliveEnabled bool   `json:"keepalive_enabled"`
	KeepaliveStatus  string `json:"keepalive_status"`
	Verified         bool   `json:"verified"`
	VerifyOutcome    string `json:"verify_outcome,omitempty"`
	VerifyDetail     string `json:"verify_detail,omitempty"`
}

func swapTierRank(tier string) int {
	switch tier {
	case store.TierActivationOnly:
		return 0
	case store.TierWaitlistOnly:
		return 1
	case store.TierCandidate:
		return 2
	default:
		return 9
	}
}

func effectiveAccountCurrentIP(acc *store.AccountRecord) string {
	if acc == nil {
		return ""
	}
	if ip := strings.TrimSpace(acc.ActivationIP); ip != "" {
		return ip
	}
	return strings.TrimSpace(acc.RegisterIP)
}

// ListSwapProxyCandidates ranks healthy replacement proxies (activation_only then waitlist_only),
// preferring same-country nodes with fewest bound live accounts, lowest fraud score, and lowest latency.
func (e *Engine) ListSwapProxyCandidates(acc *store.AccountRecord, includeOtherCountries bool) (targetCountry string, candidates []SwapProxyCandidate, sameCount int, otherCount int, err error) {
	if e == nil || e.Store == nil {
		return "", nil, 0, 0, fmt.Errorf("store unavailable")
	}
	targetCountry = AccountTargetCountry(acc, e.Store)
	curIP := effectiveAccountCurrentIP(acc)
	curURI := ""
	if acc != nil {
		curURI = strings.TrimSpace(acc.ActivationProxy)
		if curURI == "" {
			curURI = strings.TrimSpace(acc.RegisterProxy)
		}
	}
	liveCounts := e.Store.CountLiveAccountsByIP()

	var pool []store.ProxyRecord
	for _, tier := range []string{store.TierActivationOnly, store.TierWaitlistOnly} {
		if list, lErr := e.Store.ListProxies(tier); lErr == nil {
			pool = append(pool, list...)
		}
	}

	seenURI := map[string]bool{}
	var all []SwapProxyCandidate
	for _, p := range pool {
		u := strings.TrimSpace(p.URI)
		if u == "" || strings.HasPrefix(u, "ip://") || seenURI[u] {
			continue
		}
		if store.IsBlockedTier(p.Tier) || p.Tier == store.TierUnusable {
			continue
		}
		if curURI != "" && u == curURI {
			continue
		}
		eip := strings.TrimSpace(p.ExitIP)
		if curIP != "" && eip != "" && strings.EqualFold(eip, curIP) {
			continue
		}
		seenURI[u] = true
		cc := strings.ToUpper(strings.TrimSpace(p.CountryCode))
		if cc == "" && eip != "" {
			cc = e.Store.LookupCachedIPCountry(eip)
		}
		same := targetCountry != "" && cc != "" && strings.EqualFold(cc, targetCountry)
		if same {
			sameCount++
		} else {
			otherCount++
		}
		all = append(all, SwapProxyCandidate{
			ProxyID:     p.ID,
			URI:         u,
			MaskedURI:   mproxy.MaskProxyDisplay(u),
			ExitIP:      eip,
			CountryCode: cc,
			Tier:        p.Tier,
			FraudScore:  p.FraudScore,
			LatencyMS:   p.LatencyMS,
			FailCount:   p.FailCount,
			BoundLive:   liveCounts[eip],
			SameCountry: same,
		})
	}

	fraudOf := func(c SwapProxyCandidate) int {
		if c.FraudScore < 0 {
			return 50
		}
		return c.FraudScore
	}
	latOf := func(c SwapProxyCandidate) int {
		if c.LatencyMS <= 0 {
			return 999999
		}
		return c.LatencyMS
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].SameCountry != all[j].SameCountry {
			return all[i].SameCountry
		}
		ri, rj := swapTierRank(all[i].Tier), swapTierRank(all[j].Tier)
		if ri != rj {
			return ri < rj
		}
		if all[i].BoundLive != all[j].BoundLive {
			return all[i].BoundLive < all[j].BoundLive
		}
		fi, fj := fraudOf(all[i]), fraudOf(all[j])
		if fi != fj {
			return fi < fj
		}
		if all[i].FailCount != all[j].FailCount {
			return all[i].FailCount < all[j].FailCount
		}
		li, lj := latOf(all[i]), latOf(all[j])
		if li != lj {
			return li < lj
		}
		return all[i].ProxyID < all[j].ProxyID
	})

	if !includeOtherCountries && targetCountry != "" {
		filtered := make([]SwapProxyCandidate, 0, sameCount)
		for _, c := range all {
			if c.SameCountry {
				filtered = append(filtered, c)
			}
		}
		return targetCountry, filtered, sameCount, otherCount, nil
	}
	return targetCountry, all, sameCount, otherCount, nil
}

func (e *Engine) probeSwapProxyCandidate(
	ctx context.Context,
	uri, targetCountry, oldIP string,
	allowCrossCountry, allowSameIP bool,
	blGuard map[string]bool,
	timeoutSec int,
) (*ExitIPInfo, error) {
	if timeoutSec <= 0 {
		timeoutSec = 12
	}
	pCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec+2)*time.Second)
	defer cancel()

	wc, err := NewClient(pCtx, uri, "safari260_ios", "auto", timeoutSec)
	if err != nil {
		return nil, fmt.Errorf("连接失败: %w", err)
	}
	defer wc.Close()

	ipInfo, err := wc.InspectExitIP()
	if err != nil || ipInfo == nil || strings.TrimSpace(ipInfo.IP) == "" {
		if err == nil {
			err = fmt.Errorf("未获取到出口 IP")
		}
		return nil, fmt.Errorf("探活失败: %w", err)
	}
	e.recordExitIPGeo(ipInfo)

	actualIP := strings.TrimSpace(ipInfo.IP)
	actualCC := strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
	if blGuard[actualIP] {
		return nil, fmt.Errorf("出口 IP %s 处于黑名单或年龄验证隔离池", actualIP)
	}
	if ipInfo.Proxy {
		return nil, fmt.Errorf("出口 IP %s (%s) 被风控库识别为 proxy=true", actualIP, actualCC)
	}
	if !allowSameIP && oldIP != "" && strings.EqualFold(actualIP, oldIP) {
		return nil, fmt.Errorf("当前出口 IP %s 与原绑定 IP 一致，未能换成新 IP", actualIP)
	}
	if !allowCrossCountry && targetCountry != "" && actualCC != "" && !strings.EqualFold(actualCC, targetCountry) {
		return nil, fmt.Errorf("实际出口国家 %s 与账号原国家 %s 不一致（防跨国封号拦截）", actualCC, targetCountry)
	}
	return ipInfo, nil
}

// SwapAccountOriginalProxy replaces an account's pinned original proxy using either automatic same-country
// pool selection (default) or manual proxy ID/URI selection with live probe, blacklist, and country verification.
func (e *Engine) SwapAccountOriginalProxy(ctx context.Context, accID int64, opts SwapProxyOptions) (*SwapProxyResult, error) {
	if e == nil || e.Store == nil {
		return nil, fmt.Errorf("engine store unavailable")
	}
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, fmt.Errorf("未找到账号 #%d", accID)
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		if opts.ProxyID > 0 || strings.TrimSpace(opts.ProxyURI) != "" {
			mode = "manual"
		} else {
			mode = "auto"
		}
	}
	if mode != "auto" && mode != "manual" {
		return nil, fmt.Errorf("无效换IP模式 %q（仅支持 auto / manual）", mode)
	}

	targetCountry := AccountTargetCountry(acc, e.Store)
	oldIP := effectiveAccountCurrentIP(acc)
	blGuard := e.Store.GetBlacklistedIPSet()

	var (
		pickedID  int64
		pickedURI string
		finalIP   string
		finalCC   string
	)

	if mode == "auto" {
		if targetCountry == "" && !opts.AllowCrossCountry {
			return nil, fmt.Errorf("账号 #%d 未知归属国家，请先执行「校准IP国家」、勾选跨国兜底，或改用手动模式指定代理", acc.ID)
		}
		_, cands, sameCnt, _, lErr := e.ListSwapProxyCandidates(acc, opts.AllowCrossCountry)
		if lErr != nil {
			return nil, lErr
		}
		if len(cands) == 0 {
			if targetCountry != "" && !opts.AllowCrossCountry {
				return nil, fmt.Errorf("代理池内暂无可用的 %s 同区健康候选节点 (activation_only / waitlist_only)", targetCountry)
			}
			return nil, fmt.Errorf("代理池内暂无可用的健康候选节点")
		}

		// Prefer un-excluded candidates first so batch swaps spread across distinct IPs,
		// falling back to remaining candidates only if the pool has fewer nodes than accounts.
		ordered := make([]SwapProxyCandidate, 0, len(cands))
		var reused []SwapProxyCandidate
		for _, c := range cands {
			if blGuard[c.ExitIP] {
				continue
			}
			if opts.SkipProxyURIs != nil {
				if _, dead := opts.SkipProxyURIs.Load(c.URI); dead {
					continue
				}
			}
			if (opts.ExcludeProxyURIs != nil && opts.ExcludeProxyURIs[c.URI]) ||
				(opts.ExcludeProxyIDs != nil && opts.ExcludeProxyIDs[c.ProxyID]) ||
				(opts.ExcludeExitIPs != nil && c.ExitIP != "" && opts.ExcludeExitIPs[c.ExitIP]) {
				if !opts.NoReuseExcluded {
					reused = append(reused, c)
				}
				continue
			}
			ordered = append(ordered, c)
		}
		if !opts.NoReuseExcluded {
			ordered = append(ordered, reused...)
		}
		if len(ordered) == 0 {
			return nil, fmt.Errorf("同区候选节点均处于黑名单、本批已占用或无可拨号候选 (同区=%d)", sameCnt)
		}

		maxAttempts := opts.MaxProbeAttempts
		if maxAttempts <= 0 {
			maxAttempts = 6
		}
		if maxAttempts > len(ordered) {
			maxAttempts = len(ordered)
		}
		var failMsgs []string
		for i := 0; i < maxAttempts; i++ {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			cand := ordered[i]
			if opts.SkipProxyURIs != nil {
				if _, dead := opts.SkipProxyURIs.Load(cand.URI); dead {
					continue
				}
			}
			ipInfo, pErr := e.probeSwapProxyCandidate(ctx, cand.URI, targetCountry, oldIP, opts.AllowCrossCountry, false, blGuard, 12)
			if pErr != nil {
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(cand.URI, pErr.Error())
				}
				if cand.Tier == store.TierActivationOnly && cand.ProxyID > 0 && !strings.Contains(pErr.Error(), "黑名单") && !strings.Contains(pErr.Error(), "不一致") {
					e.recordActivationDialFailure(cand.ProxyID, cand.ExitIP, pErr.Error(), opts.LogFn)
				}
				e.log(opts.LogFn, "[换IP] [自动探测 %d/%d] 代理 #%d (%s) 跳过: %v", i+1, maxAttempts, cand.ProxyID, cand.MaskedURI, pErr)
				failMsgs = append(failMsgs, fmt.Sprintf("#%d(%s): %v", cand.ProxyID, cand.ExitIP, pErr))
				continue
			}
			candIP := strings.TrimSpace(ipInfo.IP)
			if opts.TryReserve != nil && !opts.TryReserve(cand.ProxyID, candIP) {
				e.log(opts.LogFn, "[换IP] [自动探测 %d/%d] 代理 #%d 出口 %s 已被本批其他账号并发占用，继续寻找下一个节点", i+1, maxAttempts, cand.ProxyID, candIP)
				continue
			}
			pickedID = cand.ProxyID
			pickedURI = cand.URI
			finalIP = candIP
			finalCC = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
			if cand.ProxyID > 0 {
				lat := cand.LatencyMS
				if lat <= 0 {
					lat = 1
				}
				_ = e.Store.UpdateProxyProbeResult(cand.ProxyID, finalIP, finalCC, ipInfo.City, ipInfo.ISP, ipInfo.PTR, -1, "", lat, "", "", true)
			}
			e.log(opts.LogFn, "[换IP] [自动同区命中] #%d %s 新代理 #%d 出口=%s (%s)", acc.ID, acc.Email, pickedID, finalIP, finalCC)
			break
		}
		if pickedURI == "" {
			lastReason := "候选探活全部失败"
			if len(failMsgs) > 0 {
				lastReason = strings.Join(failMsgs, "; ")
			}
			return nil, fmt.Errorf("自动挑选 %s 替换节点探测 %d 个均未通过: %s", targetCountry, maxAttempts, lastReason)
		}
	} else {
		pickedID = opts.ProxyID
		pickedURI = strings.TrimSpace(opts.ProxyURI)
		finalIP = strings.TrimSpace(opts.ExitIP)
		storedCC := ""
		if pickedID > 0 {
			p, pErr := e.Store.GetProxyByID(pickedID)
			if pErr != nil {
				return nil, fmt.Errorf("未找到代理 #%d", pickedID)
			}
			if store.IsBlockedTier(p.Tier) {
				return nil, fmt.Errorf("代理 #%d 处于隔离/黑名单 (%s)，禁止绑定", p.ID, p.Tier)
			}
			pickedURI = strings.TrimSpace(p.URI)
			if finalIP == "" {
				finalIP = strings.TrimSpace(p.ExitIP)
			}
			storedCC = strings.ToUpper(strings.TrimSpace(p.CountryCode))
		}
		if pickedURI == "" {
			return nil, fmt.Errorf("手动换IP需填写代理 URI 或选择代理池节点")
		}
		if finalIP != "" && blGuard[finalIP] {
			return nil, fmt.Errorf("目标 IP %s 处于黑名单或年龄验证隔离池，禁止绑定", finalIP)
		}
		if opts.SkipProbe {
			if finalIP == "" {
				return nil, fmt.Errorf("手动换IP跳过探活时必须提供已知出口 IP，或取消勾选跳过探活")
			}
			if storedCC == "" && finalIP != "" {
				storedCC = e.Store.LookupCachedIPCountry(finalIP)
			}
			if !opts.AllowCrossCountry && targetCountry != "" && storedCC != "" && !strings.EqualFold(storedCC, targetCountry) {
				return nil, fmt.Errorf("目标代理国家 %s 与账号原国家 %s 不一致，请勾选「允许跨国」确认或选择同区节点", storedCC, targetCountry)
			}
			finalCC = storedCC
		} else {
			ipInfo, pErr := e.probeSwapProxyCandidate(ctx, pickedURI, targetCountry, oldIP, opts.AllowCrossCountry, true, blGuard, 15)
			if pErr != nil {
				return nil, fmt.Errorf("手动节点探活校验未通过: %w", pErr)
			}
			finalIP = strings.TrimSpace(ipInfo.IP)
			finalCC = strings.ToUpper(strings.TrimSpace(ipInfo.CountryCode))
			if pickedID > 0 {
				_ = e.Store.UpdateProxyProbeResult(pickedID, finalIP, finalCC, ipInfo.City, ipInfo.ISP, ipInfo.PTR, -1, "", 0, "", "", true)
			}
		}
	}

	if finalCC == "" && finalIP != "" {
		finalCC = e.Store.LookupCachedIPCountry(finalIP)
	}
	if err := e.Store.UpdateAccountOriginalProxyWithCountry(acc.ID, pickedURI, finalIP, finalCC); err != nil {
		if opts.ReleaseReserve != nil {
			opts.ReleaseReserve(pickedID, finalIP)
		}
		return nil, err
	}

	var (
		nextEnabled bool
		nextStatus  string
		note        string
	)
	modeLabel := "自动同区"
	if mode == "manual" {
		modeLabel = "手动"
	}
	if acc.Status == StatusDeadCheckpoint || acc.Status == StatusDeadAgeVerification {
		nextEnabled = false
		nextStatus = "stopped_dead"
		note = fmt.Sprintf("死号禁止启用保活（已%s绑定代理 IP=%s %s）", modeLabel, finalIP, finalCC)
	} else {
		globalAuto := e.Store.GetSettingDefault("keepalive_enabled", "true") == "true"
		nextEnabled = globalAuto && acc.Status == StatusLive && !acc.IsAutoProtected()
		if opts.ResumeKeepalive != nil && acc.Status == StatusLive && !acc.IsAutoProtected() {
			nextEnabled = *opts.ResumeKeepalive
		}
		if acc.Status != StatusLive || acc.IsAutoProtected() {
			nextEnabled = false
			nextStatus = "paused"
		} else {
			nextStatus = "idle"
		}
		note = fmt.Sprintf("已%s更换原IP为 %s (%s)", modeLabel, finalIP, finalCC)
		if opts.AllowCrossCountry && targetCountry != "" && finalCC != "" && !strings.EqualFold(finalCC, targetCountry) {
			note += fmt.Sprintf(" [跨国 %s->%s]", targetCountry, finalCC)
		}
	}
	_ = e.Store.UpdateAccountKeepalive(acc.ID, nextEnabled, false, nextStatus, note, 0, false)

	res := &SwapProxyResult{
		AccountID:        acc.ID,
		Email:            acc.Email,
		Mode:             mode,
		TargetCountry:    targetCountry,
		OldExitIP:        oldIP,
		ProxyID:          pickedID,
		ProxyURI:         mproxy.MaskProxyDisplay(pickedURI),
		ExitIP:           finalIP,
		NewCountry:       finalCC,
		KeepaliveEnabled: nextEnabled,
		KeepaliveStatus:  nextStatus,
	}

	if opts.VerifyNow && acc.Status == StatusLive {
		kaRes, kaErr := e.KeepaliveAccount(ctx, acc.ID, KeepaliveOptions{
			Force:     true,
			AllowSold: true,
			LogFn:     opts.LogFn,
		})
		res.Verified = true
		if kaErr != nil {
			res.VerifyOutcome = "error"
			res.VerifyDetail = kaErr.Error()
		} else if kaRes != nil {
			res.VerifyOutcome = kaRes.Outcome
			res.VerifyDetail = kaRes.Detail
			if freshAcc, gErr := e.Store.GetAccountByID(acc.ID); gErr == nil && freshAcc != nil {
				res.KeepaliveEnabled = freshAcc.KeepaliveEnabled
				res.KeepaliveStatus = freshAcc.KeepaliveStatus
			}
		}
	}
	return res, nil
}
