package muse

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	mproxy "muse-go/internal/proxy"
)

const (
	ChatProbeModeLight     = "light" // Mode B: GET /api/session + checkpoint + Noise GET /api/server/status (zero quota)
	ChatProbeModeChat      = "chat"  // Mode A: Mode B + isolated UUIDv4 /chat/stream message + optional delete-turn
	DefaultChatProbePrompt = "Hi, reply with just OK"
)

// NormalizeChatProbeMode normalizes probe mode to "light" (default, B) or "chat" (A).
func NormalizeChatProbeMode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "chat", "a", "send", "full":
		return ChatProbeModeChat
	default:
		return ChatProbeModeLight
	}
}

// ChatProbeOptions controls strictness, mode, prompt, and cleanup for ChatProbeAccount.
type ChatProbeOptions struct {
	Mode               string // "light" (B, default) | "chat" (A)
	Message            string
	DeleteAfter        bool
	AllowFallbackProxy bool
	TimeoutSec         int
	SkipProxyURIs      *sync.Map
	LogFn              func(string)
}

// ChatProbeResult holds the structured live/dead/warn probe outcome.
type ChatProbeResult struct {
	AccountID     int64  `json:"account_id"`
	Email         string `json:"email"`
	Mode          string `json:"mode"`    // "light" | "chat"
	Outcome       string `json:"outcome"` // "ok" | "dead" | "warn" | "error"
	Detail        string `json:"detail"`
	SessionOK     *bool  `json:"session_ok,omitempty"`
	SessionStatus int    `json:"session_status,omitempty"`
	VMStatus      string `json:"vm_status,omitempty"`
	VMID          string `json:"vm_id,omitempty"`
	Reply         string `json:"reply,omitempty"`
	SessionID     string `json:"session_id,omitempty"`
	Deleted       bool   `json:"deleted,omitempty"`
	LatencyMS     int64  `json:"latency_ms"`
	ExitIP        string `json:"exit_ip,omitempty"`
	Timezone      string `json:"timezone,omitempty"`
	ProxyURI      string `json:"proxy_uri,omitempty"`
	AccountStatus string `json:"account_status"`
}

func isQuotaOrRateLimitText(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return strings.Contains(low, "rate limit") ||
		strings.Contains(low, "too many requests") ||
		strings.Contains(low, "quota") ||
		strings.Contains(low, "usage limit") ||
		strings.Contains(low, "429")
}

// ChatProbeAccount verifies an account's real usability WITHOUT false-positive dead-marking.
// Mode B ("light"): Web GET /api/session + checkpoint + Noise VM GET /api/server/status (zero quota).
// Mode A ("chat"): Mode B + isolated UUIDv4 POST /chat/stream message + poll reply + optional delete-turn.
// Only explicit checkpointRequired / suspended / revoked responses mark an account dead.
func (e *Engine) ChatProbeAccount(ctx context.Context, accID int64, opts ChatProbeOptions) (*ChatProbeResult, error) {
	t0 := time.Now()
	mode := NormalizeChatProbeMode(opts.Mode)
	logFn := opts.LogFn
	acc, err := e.Store.GetAccountByID(accID)
	if err != nil {
		return nil, err
	}
	res := &ChatProbeResult{
		AccountID:     acc.ID,
		Email:         acc.Email,
		Mode:          mode,
		AccountStatus: acc.Status,
	}
	finish := func(outcome, detail string) (*ChatProbeResult, error) {
		res.Outcome = outcome
		res.Detail = detail
		res.LatencyMS = time.Since(t0).Milliseconds()
		res.AccountStatus = acc.Status
		return res, nil
	}

	timeoutSec := opts.TimeoutSec
	if timeoutSec <= 0 {
		if mode == ChatProbeModeChat {
			timeoutSec = 35
		} else {
			timeoutSec = 20
		}
	}

	mobSess, hasMob := e.resolveMobileSessionAndDevice(acc)
	hasWeb := HasWebSessionCookies(acc.Cookies)
	if !hasMob && !hasWeb {
		return finish("error", "账号缺少 mobile_session 与 hatch_sess，无法测活")
	}

	useOrig := !opts.AllowFallbackProxy
	var candidates []string
	if useOrig {
		candidates, err = e.ResolveStrictOriginalProxy(acc)
	} else {
		candidates, err = e.resolveAccountProxyCandidates(acc, 0, false, false)
	}
	if err != nil || len(candidates) == 0 {
		if err == nil {
			err = fmt.Errorf("未找到可用代理节点")
		}
		return finish("error", err.Error())
	}

	var lastErr error
	for _, uri := range candidates {
		if ctx.Err() != nil {
			return finish("error", ctx.Err().Error())
		}
		if opts.SkipProxyURIs != nil {
			if _, bad := opts.SkipProxyURIs.Load(uri); bad {
				lastErr = fmt.Errorf("跳过本轮已失效代理 %s", mproxy.MaskProxyDisplay(uri))
				continue
			}
		}

		// 1) Dial client strictly on candidate proxy (never mutating stored locked DeviceProfile)
		var mc *StefiMobileClient
		var wc *Client
		var ipInfo *ExitIPInfo
		if hasMob && mobSess != nil {
			var mErr error
			mc, mErr = NewStefiMobileClientFromSession(ctx, *mobSess, uri, "", "auto", 30)
			if mErr != nil {
				lastErr = mErr
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, mErr.Error())
				}
				continue
			}
			ipInfo, mErr = mc.InspectExitIP(ctx)
			if mErr != nil {
				lastErr = mErr
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, mErr.Error())
				}
				mc.Close()
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if useOrig && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				lastErr = fmt.Errorf("原代理出口IP漂移 (%s -> %s)", expectedAccountOriginalIP(acc), ipInfo.IP)
				mc.Close()
				continue
			}
			res.Timezone = mc.effectiveTimezone()
		} else {
			fp := e.defaultWebTLSProfile(ClientModeWeb)
			var wErr error
			wc, wErr = NewClient(ctx, uri, fp, "auto", 30)
			if wErr != nil {
				lastErr = wErr
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, wErr.Error())
				}
				continue
			}
			ipInfo, wErr = wc.InspectExitIP()
			if wErr != nil {
				lastErr = wErr
				if opts.SkipProxyURIs != nil {
					opts.SkipProxyURIs.Store(uri, wErr.Error())
				}
				wc.Close()
				continue
			}
			e.recordExitIPGeo(ipInfo)
			if useOrig && !matchesAccountOriginalIP(acc, ipInfo.IP) {
				lastErr = fmt.Errorf("原代理出口IP漂移 (%s -> %s)", expectedAccountOriginalIP(acc), ipInfo.IP)
				wc.Close()
				continue
			}
			res.Timezone = wc.ClientTimezone
		}
		res.ExitIP = ipInfo.IP
		res.ProxyURI = mproxy.MaskProxyDisplay(uri)

		// Helper cleanup on return
		cleanup := func() {
			if wc != nil {
				wc.Close()
			}
			if mc != nil {
				mc.Close()
			}
		}

		// 2) Verify mobile checkpoint status (confirmed dead vs live)
		if mc != nil {
			origSess := *mobSess
			cls, netRetry, selfHealed := e.checkMobileSessionStatus(mc, logFn, strings.ToUpper(mc.Platform), true)
			if selfHealed {
				e.mergeRefreshedTokensToAccount(acc, origSess, mc, acc.VMID)
			}
			if !netRetry && (cls.Status == StatusDeadCheckpoint || cls.Status == StatusDeadAgeVerification) {
				acc.Status = cls.Status
				acc.StatusDetail = fmt.Sprintf("[测活死号] %s", cls.Label)
				acc.StatusTag = cls.Tag
				acc.KeepaliveEnabled = false
				acc.KeepaliveStatus = "stopped_dead"
				_, _ = e.Store.UpsertAccount(acc)
				_ = e.Store.UpdateAccountKeepalive(acc.ID, false, false, "stopped_dead", acc.StatusDetail, acc.KeepaliveFailStreak, false)
				cleanup()
				return finish("dead", fmt.Sprintf("控制面确认死号：%s", cls.Label))
			}
		}

		// 3) Check Web hatch_sess (full Windows 7.16.0.0 Embed bootstrap when WindowsWebView, else GET /api/session)
		embedSessionID := uuid.NewString()
		embedPageLoadMs := time.Now().UnixMilli()
		if hasWeb {
			if wc == nil && mc != nil {
				wc, _ = mc.CompanionWebClient(ctx)
			}
			if wc != nil {
				wc.LoadCookiesHeader(acc.Cookies)
				var sc int
				if wc.WindowsWebView {
					bootRes := wc.RunWindowsEmbedBootstrap(embedSessionID, acc.VMID, embedPageLoadMs, nil)
					sc = bootRes.SessionStatus
					if sc == 0 && bootRes.AuthCheckStatus > 0 {
						sc = bootRes.AuthCheckStatus
					}
					res.SessionStatus = sc
					sessOK := bootRes.SessionStatus == 200 || bootRes.AuthCheckStatus == 200
					res.SessionOK = &sessOK
					if acc.VMID == "" && bootRes.VMID != "" {
						acc.VMID = bootRes.VMID
					}
					if freshHdr, freshExps := wc.ExportCookiesWithExpiry(); HasWebSessionCookies(freshHdr) {
						acc.Cookies = freshHdr
						merged := mergeCookieExpiryMaps(ParseCookiesExpJSON(acc.CookiesExpJSON), freshExps)
						if ej := ExportCookiesExpJSON(merged); ej != "" {
							acc.CookiesExpJSON = ej
						}
					}
				} else {
					var sm map[string]any
					var sErr error
					sc, sm, sErr = wc.SessionStatus()
					res.SessionStatus = sc
					sessOK := sErr == nil && sc == 200 && sm != nil
					res.SessionOK = &sessOK
					if acc.VMID == "" && sm != nil {
						if vid := extractVMID(sm); vid != "" {
							acc.VMID = vid
						}
					}
				}
				if sc == 401 && mc == nil {
					cleanup()
					return finish("warn", "Web hatch_sess 返回 401（建议重新换取 CK，未标死号）")
				}
			}
		}

		// 4) Connect to Noise VM Gateway for /api/server/status (Mode B) and optional /chat/stream (Mode A)
		if mc == nil {
			// Web-only account without mobile_session: stop after GET /api/session
			if res.SessionOK != nil && *res.SessionOK {
				res.VMID = acc.VMID
				cleanup()
				if mode == ChatProbeModeChat {
					return finish("warn", "纯 Web 账号无 mobile_session，已确认 /api/session 正常（未发 Noise 对话）")
				}
				return finish("ok", fmt.Sprintf("Web 会话正常 (HTTP %d, IP=%s)", res.SessionStatus, res.ExitIP))
			}
			cleanup()
			return finish("warn", fmt.Sprintf("Web /api/session 异常 (HTTP %d)", res.SessionStatus))
		}

		vmInfo, vmErr := ResolveAndWakeVM(ctx, mc)
		if vmErr != nil {
			cleanup()
			if isQuotaOrRateLimitText(vmErr.Error()) {
				return finish("warn", fmt.Sprintf("VM 唤醒限流/异常（未标死号）: %v", vmErr))
			}
			return finish("warn", fmt.Sprintf("VM 唤醒失败（未标死号）: %v", vmErr))
		}
		res.VMID = vmInfo.VMID
		if vmInfo.VMID != "" && acc.VMID == "" {
			acc.VMID = vmInfo.VMID
			_, _ = e.Store.UpsertAccount(acc)
		}

		if strings.EqualFold(mc.Platform, ClientModeWindows) && strings.TrimSpace(mc.AccessToken) != "" {
			_, _ = mc.SendChandraEvent("hatch_page_load", "app_root", "page_load", "app_load", WindowsWebViewUA, embedSessionID, parseUIDInt64(mc))
		}

		gw, gwErr := DialNoiseGatewayWithOptions(ctx, buildVMNoiseDialOpts(mc, vmInfo, uri))
		if gwErr != nil {
			cleanup()
			return finish("warn", fmt.Sprintf("Noise VM 网关建连失败（未标死号）: %v", gwErr))
		}
		if strings.EqualFold(mc.Platform, ClientModeWindows) {
			_, _ = sendNoisePresencePing(ctx, gw, mc, vmInfo)
		}

		// Mode B probe: GET /api/server/status (zero quota)
		pCode, _, pBody, pErr := gw.DoHTTP(ctx, "GET", "/api/server/status", []NoiseHeader{{Name: "Accept", Value: "text/plain, application/json"}}, nil)
		if pErr != nil {
			gw.Close()
			cleanup()
			return finish("warn", fmt.Sprintf("VM /api/server/status 探针失败（未标死号）: %v", pErr))
		}
		vmBody := strings.TrimSpace(string(pBody))
		if len(vmBody) > 80 {
			vmBody = vmBody[:80]
		}
		res.VMStatus = fmt.Sprintf("HTTP %d %s", pCode, vmBody)
		if pCode < 200 || pCode >= 300 {
			gw.Close()
			cleanup()
			return finish("warn", fmt.Sprintf("VM 状态异常：%s（未标死号）", res.VMStatus))
		}

		if mode == ChatProbeModeLight {
			gw.Close()
			cleanup()
			sessTxt := "未配CK"
			if res.SessionOK != nil {
				if *res.SessionOK {
					sessTxt = "CK正常"
				} else {
					sessTxt = fmt.Sprintf("CK异常(%d)", res.SessionStatus)
				}
			}
			e.log(logFn, "[测活-B轻量] #%d %s OK (%s | VM=%s | IP=%s | TZ=%s | %dms)",
				acc.ID, acc.Email, sessTxt, res.VMStatus, res.ExitIP, res.Timezone, time.Since(t0).Milliseconds())
			return finish("ok", fmt.Sprintf("轻量探活通过：%s · VM %s（0额度）", sessTxt, res.VMStatus))
		}

		// Mode A: send isolated casual chat message & wait for assistant reply
		prompt := strings.TrimSpace(opts.Message)
		if prompt == "" {
			prompt = DefaultChatProbePrompt
		}
		sessID := uuid.NewString()
		res.SessionID = sessID
		streamPayload, _ := json.Marshal(map[string]any{
			"message":    prompt,
			"session_id": sessID,
		})
		sCode, _, sBody, sErr := gw.DoHTTP(ctx, "POST", "/chat/stream", []NoiseHeader{
			{Name: "Accept", Value: "application/json"},
			{Name: "Content-Type", Value: "application/json"},
			{Name: "Accept-Encoding", Value: "identity"},
		}, streamPayload)
		if sErr != nil {
			gw.Close()
			cleanup()
			return finish("warn", fmt.Sprintf("发送探测对话失败（未标死号）: %v", sErr))
		}
		if sCode < 200 || sCode >= 300 {
			rawMsg := strings.TrimSpace(string(sBody))
			if len(rawMsg) > 200 {
				rawMsg = rawMsg[:200]
			}
			gw.Close()
			cleanup()
			if isQuotaOrRateLimitText(rawMsg) || sCode == 429 {
				return finish("warn", fmt.Sprintf("对话被限流/额度不足 HTTP %d（未标死号）: %s", sCode, rawMsg))
			}
			return finish("warn", fmt.Sprintf("对话接口异常 HTTP %d（未标死号）: %s", sCode, rawMsg))
		}
		var ack map[string]any
		_ = json.Unmarshal(sBody, &ack)
		userMsgID, _ := ack["message_id"].(string)
		if actualSID, _ := ack["session_id"].(string); strings.TrimSpace(actualSID) != "" {
			sessID = strings.TrimSpace(actualSID)
			res.SessionID = sessID
		}
		userMsgID = strings.TrimSpace(userMsgID)
		if userMsgID == "" {
			gw.Close()
			cleanup()
			return finish("warn", "对话回执缺少 message_id（未标死号）")
		}

		pollCtx, cancelPoll := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
		reply := ""
		pollErr := error(nil)
		histPath := fmt.Sprintf("/api/chat/history?session_id=%s&limit=10", url.QueryEscape(sessID))
		for {
			if pollCtx.Err() != nil {
				pollErr = pollCtx.Err()
				break
			}
			hCode, _, hBody, hErr := gw.DoHTTP(pollCtx, "GET", histPath, []NoiseHeader{{Name: "Accept", Value: "application/json"}}, nil)
			if hErr == nil && hCode >= 200 && hCode < 300 {
				var parsed map[string]any
				if json.Unmarshal(hBody, &parsed) == nil {
					if rObj, ok := parsed["result"].(map[string]any); ok {
						if rawEvs, ok := rObj["chat_events"].([]any); ok {
							userIdx := -1
							for i, it := range rawEvs {
								if ev, ok := it.(map[string]any); ok {
									if mid, _ := ev["message_id"].(string); mid == userMsgID {
										userIdx = i
									}
								}
							}
							if userIdx >= 0 {
								var parts []string
								var lastEv map[string]any
								for i := userIdx + 1; i < len(rawEvs); i++ {
									ev, ok := rawEvs[i].(map[string]any)
									if !ok {
										continue
									}
									if nm, _ := ev["event_name"].(string); nm == "message.assistant" {
										lastEv = ev
										if dt, ok := ev["display_text"].(string); ok && strings.TrimSpace(dt) != "" {
											parts = append(parts, strings.TrimSpace(dt))
										}
									}
								}
								if lastEv != nil {
									stStr := ""
									streaming := false
									if p, ok := lastEv["payload"].(map[string]any); ok {
										stStr, _ = p["status"].(string)
										if md, ok := p["metadata"].(map[string]any); ok {
											streaming, _ = md["streaming"].(bool)
										}
									}
									stLow := strings.ToLower(strings.TrimSpace(stStr))
									if !streaming && (stLow == "completed" || stLow == "done" || stLow == "error" || stLow == "failed") {
										reply = strings.Join(parts, "\n")
										if stLow == "error" || stLow == "failed" {
											pollErr = fmt.Errorf("assistant status=%s: %s", stLow, reply)
										}
										break
									}
								}
							}
						}
					}
				}
			}
			select {
			case <-pollCtx.Done():
				pollErr = pollCtx.Err()
			case <-time.After(1500 * time.Millisecond):
			}
			if pollErr != nil {
				break
			}
		}
		cancelPoll()

		if opts.DeleteAfter && userMsgID != "" {
			delBody, _ := json.Marshal(map[string]any{
				"session_id": sessID,
				"message_id": userMsgID,
			})
			dCode, _, _, dErr := gw.DoHTTP(ctx, "POST", "/api/chat/delete-turn", []NoiseHeader{
				{Name: "Accept", Value: "application/json"},
				{Name: "Content-Type", Value: "application/json"},
			}, delBody)
			if dErr == nil && dCode >= 200 && dCode < 300 {
				res.Deleted = true
			}
		}

		gw.Close()
		cleanup()

		if len(reply) > 200 {
			reply = reply[:200] + "…"
		}
		res.Reply = reply
		if pollErr != nil {
			if isQuotaOrRateLimitText(pollErr.Error()) {
				return finish("warn", fmt.Sprintf("对话回复受限（未标死号）: %v", pollErr))
			}
			return finish("warn", fmt.Sprintf("等待助手回复超时/异常（未标死号）: %v", pollErr))
		}
		if strings.TrimSpace(reply) == "" {
			return finish("warn", "助手已完成但未返回文本（未标死号）")
		}
		delNote := ""
		if opts.DeleteAfter {
			if res.Deleted {
				delNote = " · 已删痕"
			} else {
				delNote = " · 删痕跳过"
			}
		}
		e.log(logFn, "[测活-A对话] #%d %s OK reply=%q (IP=%s | TZ=%s | %dms%s)",
			acc.ID, acc.Email, reply, res.ExitIP, res.Timezone, time.Since(t0).Milliseconds(), delNote)
		return finish("ok", fmt.Sprintf("对话测活通过：回复「%s」%s", reply, delNote))
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("全部代理不可用")
	}
	return finish("error", fmt.Sprintf("原代理不可用（未标死号）: %v", lastErr))
}
