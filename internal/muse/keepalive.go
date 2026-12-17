package muse

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	mproxy "muse-go/internal/proxy"
	"muse-go/internal/store"
)

const (
	defaultKeepaliveFailThreshold = 3
	proactiveTokenRefreshAge      = 6 * time.Hour
	webSessRenewWindowSec         = 15 * 86400
	webOneTapRenewWindowSec       = 30 * 86400
)

// KeepaliveResult reports the structured outcome of a single account's strict-original-IP keepalive run.
type KeepaliveResult struct {
	AccountID      int64  `json:"account_id"`
	Email          string `json:"email"`
	Outcome        string `json:"outcome"` // "ok" | "dead" | "stopped_proxy" | "error" | "skipped"
	Detail         string `json:"detail"`
	ExitIP         string `json:"exit_ip,omitempty"`
	ProxyURI       string `json:"proxy_uri,omitempty"`
	VMID           string `json:"vm_id,omitempty"`
	TokenRefreshed bool   `json:"token_refreshed,omitempty"`
	WebRenewed     bool   `json:"web_renewed,omitempty"`
	FailStreak     int    `json:"fail_streak"`
	KeepaliveCount int    `json:"keepalive_count"`
	AccountStatus  string `json:"account_status"`
}

// KeepaliveOptions configures strict-original-IP keepalive retries and logging.
type KeepaliveOptions struct {
	Force         bool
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
	_ = e.Store.UpdateAccountKeepalive(acc.ID, true, false, "proxy_retry", note, streak, false)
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
	logFn := opts.LogFn
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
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
	candidates, pErr := e.ResolveStrictOriginalProxy(acc)
	if pErr != nil {
		return e.handleKeepaliveProxyFailure(acc, thresh, pErr.Error(), logFn), nil
	}

	mobSess, hasMobile := e.resolveMobileSessionAndDevice(acc)
	hasWeb := HasWebSessionCookies(acc.Cookies) || HasOneTapCookie(acc.Cookies)
	if !hasMobile && !hasWeb {
		note := "缺少原生 MobileSession 与 Web Cookie，无法执行保活"
		_ = e.Store.UpdateAccountKeepalive(acc.ID, true, false, "error", note, acc.KeepaliveFailStreak, false)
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
			sess := *mobSess
			if sess.Platform == "" {
				sess.Platform = ClientModeIOS
			}
			modeTag := strings.ToUpper(sess.Platform)
			mc, err := NewStefiMobileClientFromSession(ctx, sess, uri, "", "auto", 40)
			if err != nil {
				lastDialErr = err
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, err.Error())
				}
				e.log(logFn, "[%s] [保活] 原代理连接失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), err)
				continue
			}
			ipInfo, err := mc.InspectExitIP(ctx)
			if err != nil {
				lastDialErr = err
				mc.Close()
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, err.Error())
				}
				e.log(logFn, "[%s] [保活] 原代理探活失败 (%s): %v", modeTag, mproxy.MaskProxyDisplay(uri), err)
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if !matchesAccountOriginalIP(acc, ipInfo.IP) {
				expectedIP := expectedAccountOriginalIP(acc)
				lastDialErr = fmt.Errorf("原代理 %s 出口IP已漂移 (%s -> %s)，严格拒绝切IP", mproxy.MaskProxyDisplay(uri), expectedIP, ipInfo.IP)
				mc.Close()
				e.log(logFn, "[%s] [原IP漂移拦截] %s 当前出口 IP=%s 与账号原IP (注=%s / 活=%s) 不一致，拒绝发请求",
					modeTag, mproxy.MaskProxyDisplay(uri), ipInfo.IP, acc.RegisterIP, acc.ActivationIP)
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

			tokenRefreshed := false
			if mc.TokenRefreshedAt == 0 || time.Since(time.Unix(mc.TokenRefreshedAt, 0)) >= proactiveTokenRefreshAge {
				if strings.TrimSpace(mc.RefreshToken) != "" {
					if rErr := mc.RefreshAccessToken(); rErr == nil {
						tokenRefreshed = true
					}
				}
			}

			cls, netRetry, selfHealed := e.checkMobileSessionStatus(mc, logFn, modeTag, true)
			if selfHealed {
				tokenRefreshed = true
			}
			e.syncMobileClientToAccount(acc, mc)
			if netRetry {
				mc.Close()
				note := fmt.Sprintf("上游接口临时异常（原IP=%s 正常），保留原状态待下轮", ipInfo.IP)
				_, _ = e.Store.UpsertAccount(acc)
				_ = e.Store.UpdateAccountKeepalive(acc.ID, true, false, "error", note, 0, false)
				return &KeepaliveResult{
					AccountID:      acc.ID,
					Email:          acc.Email,
					Outcome:        "error",
					Detail:         note,
					ExitIP:         ipInfo.IP,
					ProxyURI:       mproxy.MaskProxyDisplay(uri),
					TokenRefreshed: tokenRefreshed,
					KeepaliveCount: acc.KeepaliveCount,
					AccountStatus:  acc.Status,
				}, nil
			}
			if cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification {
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
					ExitIP:         ipInfo.IP,
					ProxyURI:       mproxy.MaskProxyDisplay(uri),
					TokenRefreshed: tokenRefreshed,
					KeepaliveCount: acc.KeepaliveCount,
					AccountStatus:  acc.Status,
				}, nil
			}
			if cls.Status != StatusLive {
				mc.Close()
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
					ExitIP:         ipInfo.IP,
					ProxyURI:       mproxy.MaskProxyDisplay(uri),
					TokenRefreshed: tokenRefreshed,
					KeepaliveCount: acc.KeepaliveCount,
					AccountStatus:  acc.Status,
				}, nil
			}

			// Layer 2: VM Lease/Wake + DBLProvision on the exact locked device
			if vms, vErr := mc.FetchVMs(); vErr == nil && vms != nil {
				if eid := extractEnvID(vms); eid != "" {
					_, _ = mc.EnableVM(eid)
				}
				if vid := extractVMID(vms); vid != "" {
					acc.VMID = vid
				}
			}
			if wokenID, wErr := mc.WakeVM(acc.VMID); wErr == nil && wokenID != "" {
				acc.VMID = wokenID
			}
			if strings.TrimSpace(mc.DBLAccountCUID) == "" || strings.TrimSpace(mc.DBLNonce) == "" {
				_, _ = mc.DBLProvision()
			}
			e.syncMobileClientToAccount(acc, mc)

			// Layer 3: Optional Web session (48h hatch_vml) & One-Tap (30d/90d) renewal on same tunnel
			webRenewed := false
			if hasWeb {
				if wc, wcErr := mc.CompanionWebClient(ctx); wcErr == nil {
					if strings.TrimSpace(acc.Cookies) != "" {
						wc.LoadCookiesHeader(acc.Cookies)
					}
					exps := ParseCookiesExpJSON(acc.CookiesExpJSON)
					sc, sm, _ := wc.SessionStatus()
					if acc.VMID == "" && sm != nil {
						if vid := extractVMID(sm); vid != "" {
							acc.VMID = vid
						}
					}
					if acc.VMID != "" {
						_ = wc.WakeVMByID(acc.VMID)
					}
					nowUnix := time.Now().Unix()
					sessExp := exps["hatch_sess"]
					otExp := exps["__Host-hatch_one_tap"]
					needOneTap := HasOneTapCookie(acc.Cookies) && (sc == 401 || sessExp == 0 || sessExp-nowUnix < webSessRenewWindowSec || (otExp > 0 && otExp-nowUnix < webOneTapRenewWindowSec))
					if needOneTap {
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
						webRenewed = true
					}
					if ej := ExportCookiesExpJSON(exps); ej != "" {
						acc.CookiesExpJSON = ej
					}
					wc.Close()
				}
			}

			mc.Close()
			if acc.ActivationIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.ActivationIP)) && uri != strings.TrimSpace(acc.ActivationProxy) {
				acc.ActivationProxy = uri
			} else if acc.RegisterIP != "" && strings.EqualFold(strings.TrimSpace(ipInfo.IP), strings.TrimSpace(acc.RegisterIP)) && uri != strings.TrimSpace(acc.RegisterProxy) {
				acc.RegisterProxy = uri
			}
			acc.Status = StatusLive
			acc.StatusDetail = fmt.Sprintf("[%s] 已激活活号", modeTag)
			newCount := acc.KeepaliveCount + 1
			note := fmt.Sprintf("iOS+VM保活成功 #%d (IP=%s, refresh=%v, web=%v, vm=%s)", newCount, ipInfo.IP, tokenRefreshed, webRenewed, acc.VMID)
			acc.KeepaliveEnabled = true
			acc.KeepaliveStatus = "ok"
			acc.KeepaliveNote = note
			_, _ = e.Store.UpsertAccount(acc)
			_ = e.Store.UpdateAccountKeepalive(acc.ID, true, true, "ok", note, 0, true)
			e.log(logFn, "[%s] [保活成功] #%d %s %s", modeTag, acc.ID, acc.Email, note)
			return &KeepaliveResult{
				AccountID:      acc.ID,
				Email:          acc.Email,
				Outcome:        "ok",
				Detail:         note,
				ExitIP:         ipInfo.IP,
				ProxyURI:       mproxy.MaskProxyDisplay(uri),
				VMID:           acc.VMID,
				TokenRefreshed: tokenRefreshed,
				WebRenewed:     webRenewed,
				FailStreak:     0,
				KeepaliveCount: newCount,
				AccountStatus:  acc.Status,
			}, nil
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
		if netRetry {
			wc.Close()
			note := fmt.Sprintf("Web 上游临时异常（原IP=%s 正常），保留原状态待下轮", ipInfo.IP)
			_ = e.Store.UpdateAccountKeepalive(acc.ID, true, false, "error", note, 0, false)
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
		webRenewed := false
		if sc, sm, _ := wc.SessionStatus(); sc == 200 || sm != nil {
			if acc.VMID == "" && sm != nil {
				if vid := extractVMID(sm); vid != "" {
					acc.VMID = vid
				}
			}
			webRenewed = true
		}
		if acc.VMID != "" {
			_ = wc.WakeVMByID(acc.VMID)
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
		_, _ = e.Store.UpsertAccount(acc)
		_ = e.Store.UpdateAccountKeepalive(acc.ID, true, true, "ok", note, 0, true)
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
