package muse

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/google/uuid"
	"muse-go/internal/store"
)

const (
	// Reversed verbatim from official Windows Muse 7.16.0.0 (Muse.Auth.dll / Muse.Core.dll) & live Fiddler capture.
	MetaConfigEndpointURL                = "https://api.meta.ai/metaconfig/metaconfig"
	MetaConfigSessionlessEndpointURL     = "https://meta.graph.meta.com/mobileconfigsessionless"
	DefaultWindowsSessionlessClientToken = "e827924734efc15cd3a921d19fe489f0"
	GatewayNodeAppID                     = "1831149514895559"
	IOSAppID                             = "1408214714122653"
	nodeServiceDaemon                    = uint32(0) // Meta.TigonNoise.TnService.Daemon = 0
	defaultNodeDwellSec                  = 12
)

// nativeMetaConfigParams matches the exact 138 params across 11 namespaces for Windows Muse 7.16.0.0
// (Embed\hatch\metaconfig.json + Muse.Auth.dll + cached metaconfig-switches.json).
var nativeMetaConfigParams = []string{
	"endo_rollout:alpha_takeover_download_url",
	"endo_rollout:alpha_takeover_enabled",
	"endo_rollout:alpha_takeover_snooze_hours",
	"endo_rollout:auth_token_refresh_enabled",
	"endo_rollout:browser_node_enabled",
	"endo_rollout:chrome_extension_upsell_auto_show_cooldown_hours",
	"endo_rollout:chrome_extension_upsell_auto_show_enabled",
	"endo_rollout:chrome_extension_upsell_auto_show_max_count",
	"endo_rollout:chrome_extension_upsell_enabled",
	"endo_rollout:is_internal_build_available",
	"endo_rollout:native_spaces_enabled",
	"hatch_config:hatch_big_boy_models",
	"hatch_credential_vault:confirm_candidate_device",
	"hatch_credential_vault:enable_credential_vault_add_card",
	"hatch_credential_vault:enable_multi_device",
	"hatch_desktop:attestation_enforce_mode",
	"hatch_desktop:delete_svm_during_cvm_upgrade",
	"hatch_desktop:enable_device_approval_binding",
	"hatch_desktop:enable_dictation_traditional_chinese",
	"hatch_desktop:endo_blocked_apps_enabled",
	"hatch_desktop:endo_chrome_extension_browser_enabled",
	"hatch_desktop:endo_chrome_extension_install_url",
	"hatch_desktop:presence_requires_muse_engagement",
	"hatch_desktop:show_subscription_usage_on_cvm",
	"hatch_desktop:show_whatsapp_on_cvm",
	"hatch_desktop:vm_recovery_screen_enabled",
	"hatch_desktop:vm_recovery_server_tier_enabled",
	"hatch_gtm:hatch_us_pjs",
	"hatch_gtm:invite_enabled",
	"hatch_gtm:redeem_invite_enabled",
	"hatch_ios:enable_passkey_chat_upsell",
	"hatch_ios:enable_passkey_connector_upsell",
	"hatch_ios:enable_passkey_login_upsell",
	"hatch_ios:enable_passkey_registration_upsell",
	"hatch_link:sandbox_subscription_real_device_orders",
	"hatch_web:chat_cache_warmup_enabled",
	"hatch_web:chrome_extension_setup_hint_enabled",
	"hatch_web:chrome_extension_upsell_auto_open_enabled",
	"hatch_web:chrome_extension_upsell_enabled",
	"hatch_web:chrome_extension_upsell_standalone_card_enabled",
	"hatch_web:cvm_hard_replacement_enabled",
	"hatch_web:cvm_upgrade_downgrade_migrate_option_enabled",
	"hatch_web:delete_svm_during_cvm_upgrade",
	"hatch_web:ecto1_is_employee",
	"hatch_web:ecto1_redteaming",
	"hatch_web:enable_dictation_asr_streaming",
	"hatch_web:enable_idea_color_icons",
	"hatch_web:enable_meta_pay_on_hatch",
	"hatch_web:enable_surveys",
	"hatch_web:hatch_3p_account_creation",
	"hatch_web:hatch_alternate_auth_method_credentials",
	"hatch_web:hatch_browser_cookie_clear",
	"hatch_web:hatch_channel_messenger_enabled",
	"hatch_web:hatch_channel_telegram_enabled",
	"hatch_web:hatch_channel_texting_enabled",
	"hatch_web:hatch_channel_whatsapp_enabled",
	"hatch_web:hatch_eu_pjs",
	"hatch_web:hatch_feed_infinite_scroll_enabled_gk",
	"hatch_web:hatch_india_pjs",
	"hatch_web:hatch_link_enabled",
	"hatch_web:hatch_login_provider_support",
	"hatch_web:hatch_macos_download_link_gating",
	"hatch_web:hatch_meeting_bot_enabled",
	"hatch_web:hatch_multi_login_support",
	"hatch_web:hatch_pdp_save_button",
	"hatch_web:hatch_place_save_button",
	"hatch_web:hatch_public_rollout_united_kingdom",
	"hatch_web:hatch_reset_vm",
	"hatch_web:hatch_scheduled_task_usage",
	"hatch_web:hatch_sealed_share_link",
	"hatch_web:hatch_share_link",
	"hatch_web:hatch_subscription_enabled",
	"hatch_web:hatch_voice_announcement_body_variant",
	"hatch_web:hatch_voice_announcement_enabled",
	"hatch_web:hatch_voice_announcement_variant",
	"hatch_web:hatch_voice_avatar_switching_enabled",
	"hatch_web:hatch_voice_design_enabled",
	"hatch_web:hatch_voice_embodiment_enabled",
	"hatch_web:hatch_voice_feat",
	"hatch_web:hatch_voice_id",
	"hatch_web:hatch_wallet_preapproved_purchases",
	"hatch_web:hatch_web_cvm",
	"hatch_web:hatch_whitehat_cohort",
	"hatch_web:hatch_windows_download_link_gating",
	"hatch_web:home_device_help_url",
	"hatch_web:home_link_claim_enabled",
	"hatch_web:ios_app_store_uri",
	"hatch_web:is_tool_mocking_enabled_for_hatch",
	"hatch_web:map_political_view",
	"hatch_web:map_vector_style_dark",
	"hatch_web:map_vector_style_grayscale",
	"hatch_web:map_vector_style_light",
	"hatch_web:muse_shopping_tryon_eligibility_in_pdp_enable",
	"hatch_web:network_privacy_url",
	"hatch_web:presence_requires_recent_input",
	"hatch_web:ptt_skip_certs_verification_by_payment_env",
	"hatch_web:share_music_metadata",
	"hatch_web:show_whatsapp_on_cvm",
	"hatch_web:spaces_copy_template",
	"hatch_web:spaces_enabled",
	"hatch_web:subs_employee_hatch_lower_price",
	"hatch_web:texting_apple_business_id",
	"hatch_web:vesta_protocol_v3_enabled",
	"hatch_web:vesta_protocol_v3_registration_enabled",
	"hatch_web:voice_entrypoint_variant",
	"hatch_web:whatsapp_settings_learn_more_url",
	"hatch_web_media:editing_lightbox_enabled",
	"hatch_web_media:hatch_share_link",
	"hatch_web_media:lightbox_comment_enabled",
	"hatch_web_media:lightbox_media_extend_enabled",
	"hatch_web_media:lightbox_media_resize_enabled",
	"hatch_web_media:lightbox_media_trim_enabled",
	"hatch_windows:aa_check",
	"hatch_windows:disable_agent_cursor",
	"hatch_windows:disable_dictation",
	"hatch_windows:disable_dictation_streaming",
	"hatch_windows:disable_external_dictation_zdr",
	"hatch_windows:disable_voice_calls",
	"hatch_windows:embed_chunks_on_request",
	"hatch_windows:enable_camera",
	"hatch_windows:enable_computer_control",
	"hatch_windows:enable_contained_files",
	"hatch_windows:enable_cvm",
	"hatch_windows:enable_files_read",
	"hatch_windows:enable_files_write",
	"hatch_windows:enable_location",
	"hatch_windows:enable_notify",
	"hatch_windows:enable_voice_embodiment",
	"hatch_windows:enable_window_list",
	"hatch_windows:endo_block_files_commands",
	"hatch_windows:endo_enable_screen_recording",
	"hatch_windows:is_internal_build_available",
	"hatch_windows:minimum_version",
	"hatch_windows:node_enabled",
	"hatch_windows:vm_suspend_contract",
	"hatch_windows:voyager_dictation_model",
	"hatch_windows:voyager_dictation_ogg_opus",
	"mwa_help_and_support:hatch_support_web_april_launch",
}

// sessionlessMetaConfigQueries matches live Windows 6.36.100.0 POST /mobileconfigsessionless verbatim.
var sessionlessMetaConfigQueries = []string{
	"automated_gating_killswitches_fb_16caf18eef21:better_gating_mc_verification_reload_busy_d137977039",
	"endo_auth_rollout_device:auth_v2_web_session_renewal_disabled:home_link_support_url:legal_ai_partners_url:legal_birthday_info_url:legal_cookies_policy_url:legal_gen_ai_privacy_url:legal_gen_ai_rights_url:legal_help_center_url:legal_meta_ai_terms_url:legal_meta_privacy_url:legal_meta_terms_url:legal_muse_privacy_url:legal_sms_notifications_url:legal_supplemental_terms_url:screen_awake_linger_seconds:security_key_2fa_killswitch:security_key_help_url:time_spent_idle_timeout_ms",
	"hatch_login:enable_passkey_login",
	"hatch_windows_device:cu_blocked_domains:enable_web_setup_handoff:enable_web_signup:hide_landing_sign_up_button:muse_picker_redesign_killswitch",
}

// DeriveWindowsNodeID mirrors Muse.Core.Node.NodeIdentity.Derive:
// lowercase_hex(SHA256("muse-windows-node-id:" + seed)) formatted as UUID 8-4-4-4-12.
func DeriveWindowsNodeID(seed string) string {
	s := strings.TrimSpace(seed)
	if s == "" {
		s = "default"
	}
	sum := sha256.Sum256([]byte("muse-windows-node-id:" + s))
	h := hex.EncodeToString(sum[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// DeriveIOSNodeID derives a stable iOS-namespaced node_id for new iOS accounts without altering existing persisted IDs.
func DeriveIOSNodeID(seed string) string {
	s := strings.TrimSpace(seed)
	if s == "" {
		s = "default"
	}
	sum := sha256.Sum256([]byte("muse-ios-node-id:" + s))
	h := hex.EncodeToString(sum[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// ResolveOrCreateNodeID returns a stable, unique per-account node_id persisted in acc.DeviceInfoJSON.
// Existing persisted node_ids are always preserved unchanged on their matching platform.
// When an iOS account runs an ephemeral Windows session, a Windows-namespaced node_id is derived
// without overwriting the account's persisted iOS node_id.
func ResolveOrCreateNodeID(acc *store.AccountRecord, mc *StefiMobileClient) string {
	var dp *DeviceProfile
	if acc != nil && strings.TrimSpace(acc.DeviceInfoJSON) != "" {
		if parsed, err := ParseDeviceProfile(acc.DeviceInfoJSON); err == nil && parsed != nil {
			dp = parsed
		}
	}
	mcPlat := ""
	if mc != nil {
		mcPlat = strings.ToLower(strings.TrimSpace(mc.Platform))
	}
	dpPlat := ""
	if dp != nil {
		dpPlat = strings.ToLower(strings.TrimSpace(dp.Platform))
	}
	ephemeralCrossWin := mcPlat == ClientModeWindows && dpPlat != "" && dpPlat != ClientModeWindows
	if !ephemeralCrossWin && dp != nil {
		if id := strings.TrimSpace(dp.NodeID); id != "" {
			if mc != nil {
				mc.NodeID = id
			}
			return id
		}
	}
	if !ephemeralCrossWin && mc != nil && strings.TrimSpace(mc.NodeID) != "" {
		id := strings.TrimSpace(mc.NodeID)
		if acc != nil && dp != nil {
			dp.NodeID = id
			if raw, err := json.Marshal(dp); err == nil {
				acc.DeviceInfoJSON = string(raw)
			}
		}
		return id
	}
	seed := ""
	if mc != nil {
		seed = firstNonEmptyStr(mc.DeviceID, mc.AbraUserID, mc.FRLAccountID, mc.AccountID)
	}
	if seed == "" && dp != nil {
		seed = strings.TrimSpace(dp.DeviceID)
	}
	if seed == "" && acc != nil {
		seed = firstNonEmptyStr(acc.AccountIDMeta, acc.Email, fmt.Sprintf("acct-%d", acc.ID))
	}
	plat := mcPlat
	if plat == "" {
		plat = dpPlat
	}
	nodeID := DeriveWindowsNodeID(seed)
	if plat == ClientModeIOS {
		nodeID = DeriveIOSNodeID(seed)
	}
	if mc != nil {
		mc.NodeID = nodeID
	}
	if !ephemeralCrossWin && acc != nil && dp != nil {
		dp.NodeID = nodeID
		if raw, err := json.Marshal(dp); err == nil {
			acc.DeviceInfoJSON = string(raw)
		}
	}
	return nodeID
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// BuildMetaConfigQueries matches Muse.Auth.MobileConfigPayload.BuildQueries verbatim:
// sorted array of "config_name:param1:param2:..." strings.
func BuildMetaConfigQueries() []string {
	groups := make(map[string]map[string]struct{}, 8)
	for _, full := range nativeMetaConfigParams {
		cfg, param, ok := strings.Cut(full, ":")
		if !ok || cfg == "" || param == "" {
			continue
		}
		if groups[cfg] == nil {
			groups[cfg] = map[string]struct{}{}
		}
		groups[cfg][param] = struct{}{}
	}
	cfgs := make([]string, 0, len(groups))
	for cfg := range groups {
		cfgs = append(cfgs, cfg)
	}
	sort.Strings(cfgs)
	out := make([]string, 0, len(cfgs))
	for _, cfg := range cfgs {
		params := make([]string, 0, len(groups[cfg]))
		for p := range groups[cfg] {
			params = append(params, p)
		}
		sort.Strings(params)
		parts := make([]string, 0, 1+len(params))
		parts = append(parts, cfg)
		parts = append(parts, params...)
		out = append(out, strings.Join(parts, ":"))
	}
	return out
}

// MetaConfigResult summarizes a MetaConfig fetch.
type MetaConfigResult struct {
	OK          bool   `json:"ok"`
	StatusCode  int    `json:"status_code"`
	QueryCount  int    `json:"query_count"`
	ValueCount  int    `json:"value_count"`
	ErrorDetail string `json:"error,omitempty"`
	DurationMs  int64  `json:"duration_ms"`
}

func applyWindowsMetaConfigHeaderOrder(req *http.Request) {
	if req == nil {
		return
	}
	req.Header[http.PHeaderOrderKey] = []string{":method", ":authority", ":scheme", ":path"}
	req.Header[http.HeaderOrderKey] = []string{
		"authorization",
		"x-api-version",
		"accept",
		"user-agent",
		"accept-encoding",
		"content-length",
		"content-type",
	}
}

// readDecodedResponseBody reads up to limit bytes and decompresses gzip (magic 0x1f 0x8b)
// or deflate (zlib RFC 1950 then raw deflate fallback) payloads when Accept-Encoding is set explicitly.
func readDecodedResponseBody(resp *http.Response, limit int64) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, err
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gr, gErr := gzip.NewReader(bytes.NewReader(raw))
		if gErr == nil {
			defer gr.Close()
			if dec, dErr := io.ReadAll(io.LimitReader(gr, limit)); dErr == nil {
				return dec, nil
			}
		}
		return raw, nil
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "deflate") && len(raw) > 0 {
		if zr, zErr := zlib.NewReader(bytes.NewReader(raw)); zErr == nil {
			defer zr.Close()
			if dec, dErr := io.ReadAll(io.LimitReader(zr, limit)); dErr == nil {
				return dec, nil
			}
		}
		fr := flate.NewReader(bytes.NewReader(raw))
		defer fr.Close()
		if dec, dErr := io.ReadAll(io.LimitReader(fr, limit)); dErr == nil {
			return dec, nil
		}
	}
	return raw, nil
}

// FetchMetaConfig sends POST https://api.meta.ai/metaconfig/metaconfig over the client's exact proxy & TLS profile.
func FetchMetaConfig(ctx context.Context, mc *StefiMobileClient, endpointOverride string) *MetaConfigResult {
	t0 := time.Now()
	res := &MetaConfigResult{}
	if mc == nil || mc.Bundle == nil || mc.Bundle.Client == nil {
		res.ErrorDetail = "client_unavailable"
		return res
	}
	token := strings.TrimSpace(mc.AccessToken)
	if token == "" {
		res.ErrorDetail = "abra_token_missing"
		return res
	}
	queries := BuildMetaConfigQueries()
	res.QueryCount = len(queries)
	bodyBytes, err := json.Marshal(struct {
		FetchType string   `json:"fetch_type"`
		Queries   []string `json:"queries"`
		UnitType  int      `json:"unit_type"`
	}{
		FetchType: "ASYNC_FULL",
		Queries:   queries,
		UnitType:  2,
	})
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	target := strings.TrimSpace(endpointOverride)
	if target == "" {
		target = MetaConfigEndpointURL
	}
	reqCtx := ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(bodyBytes))
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	var ua string
	if mc.Platform == ClientModeWindows || strings.TrimSpace(mc.Platform) == "" {
		ua = NormalizeWindowsNativeUserAgent(mc.UserAgent, mc.Lang, mc.windowsOS)
	} else {
		ua = strings.TrimSpace(mc.UserAgent)
		if ua == "" {
			ua = BuildWindowsUserAgent(mc.Lang, mc.windowsOS)
		}
	}
	req.Header.Set("User-Agent", ua)
	applyWindowsMetaConfigHeaderOrder(req)

	resp, err := mc.Bundle.Client.Do(req)
	res.DurationMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	raw, _ := readDecodedResponseBody(resp, 512*1024)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		res.ErrorDetail = fmt.Sprintf("HTTP %d %s", resp.StatusCode, msg)
		return res
	}
	var parsed struct {
		Configs map[string]struct {
			Fields []json.RawMessage `json:"fields"`
		} `json:"configs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		res.ErrorDetail = "invalid_json"
		return res
	}
	valCnt := 0
	for _, cfg := range parsed.Configs {
		valCnt += len(cfg.Fields)
	}
	res.ValueCount = valCnt
	res.OK = true
	return res
}

// FetchMetaConfigLite sends the secondary lightweight MetaConfig call observed on Windows 6.36.100.0
// using X-API-Version: 1.0.0 and the short HatchWindows/6.36.100.0 User-Agent.
func FetchMetaConfigLite(ctx context.Context, mc *StefiMobileClient, endpointOverride string) *MetaConfigResult {
	t0 := time.Now()
	res := &MetaConfigResult{QueryCount: 1}
	if mc == nil || mc.Bundle == nil || mc.Bundle.Client == nil {
		res.ErrorDetail = "client_unavailable"
		return res
	}
	token := strings.TrimSpace(mc.AccessToken)
	if token == "" {
		res.ErrorDetail = "abra_token_missing"
		return res
	}
	bodyBytes, err := json.Marshal(struct {
		Queries   []string `json:"queries"`
		FetchType string   `json:"fetch_type"`
		UnitType  int      `json:"unit_type"`
	}{
		Queries:   []string{"hatch_web:hatch_activation:hatch_agreement_url:hatch_use_ccv_redirect"},
		FetchType: "ASYNC_FULL",
		UnitType:  2,
	})
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	target := strings.TrimSpace(endpointOverride)
	if target == "" {
		target = MetaConfigEndpointURL
	}
	reqCtx := ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, bytes.NewReader(bodyBytes))
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-API-Version", "1.0.0")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("User-Agent", BuildWindowsShortUserAgent())
	applyWindowsMetaConfigHeaderOrder(req)
	resp, err := mc.Bundle.Client.Do(req)
	res.DurationMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	raw, _ := readDecodedResponseBody(resp, 256*1024)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		res.ErrorDetail = fmt.Sprintf("HTTP %d %s", resp.StatusCode, msg)
		return res
	}
	var parsed struct {
		Configs map[string]struct {
			Fields []json.RawMessage `json:"fields"`
		} `json:"configs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		res.ErrorDetail = "invalid_json"
		return res
	}
	for _, cfg := range parsed.Configs {
		res.ValueCount += len(cfg.Fields)
	}
	res.OK = true
	return res
}

// FetchMetaConfigSessionless sends POST https://meta.graph.meta.com/mobileconfigsessionless
// matching live Windows 6.36.100.0 cold-start form encoding. Caller supplies clientToken (no hardcoded secret).
func FetchMetaConfigSessionless(ctx context.Context, mc *StefiMobileClient, clientToken, endpointOverride string) *MetaConfigResult {
	t0 := time.Now()
	res := &MetaConfigResult{QueryCount: len(sessionlessMetaConfigQueries)}
	if mc == nil || mc.Bundle == nil || mc.Bundle.Client == nil {
		res.ErrorDetail = "client_unavailable"
		return res
	}
	ct := strings.TrimSpace(clientToken)
	if ct == "" {
		res.ErrorDetail = "client_token_missing"
		return res
	}
	qBytes, err := json.Marshal(sessionlessMetaConfigQueries)
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	devID := strings.ToUpper(strings.TrimSpace(mc.DeviceID))
	if devID == "" {
		devID = strings.ToUpper(uuid.NewString())
	}
	formBody := "queries=" + url.QueryEscape(string(qBytes)) +
		"&device_id=" + url.QueryEscape(devID) +
		"&unit_type=1&api_version=9&fetch_type=ASYNC_FULL"

	target := strings.TrimSpace(endpointOverride)
	if target == "" {
		target = MetaConfigSessionlessEndpointURL
	}
	reqCtx := ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target, strings.NewReader(formBody))
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	req.Header.Set("Authorization", fmt.Sprintf("OAuth FRL|%s|%s", WindowsNativeAppID, ct))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var ua string
	if mc.Platform == ClientModeWindows || strings.TrimSpace(mc.Platform) == "" {
		ua = NormalizeWindowsNativeUserAgent(mc.UserAgent, mc.Lang, mc.windowsOS)
	} else {
		ua = strings.TrimSpace(mc.UserAgent)
		if ua == "" {
			ua = BuildWindowsUserAgent(mc.Lang, mc.windowsOS)
		}
	}
	req.Header.Set("User-Agent", ua)
	applyWindowsMetaConfigHeaderOrder(req)
	resp, err := mc.Bundle.Client.Do(req)
	res.DurationMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.ErrorDetail = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	raw, _ := readDecodedResponseBody(resp, 512*1024)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		res.ErrorDetail = fmt.Sprintf("HTTP %d %s", resp.StatusCode, msg)
		return res
	}
	var parsed struct {
		Configs map[string]struct {
			Fields []json.RawMessage `json:"fields"`
		} `json:"configs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		res.ErrorDetail = "invalid_json"
		return res
	}
	for _, cfg := range parsed.Configs {
		res.ValueCount += len(cfg.Fields)
	}
	res.OK = true
	return res
}

// NodeSessionOptions configures a simulated Windows Muse desktop open-and-close Node session.
type NodeSessionOptions struct {
	DwellDuration      time.Duration
	Platform           string // default "windows"
	AppVersion         string // default WindowsBuildVersion ("7.16.0.0")
	DisplayName        string // default "Windows PC"
	AppID              string // optional x-app-id override (default GatewayNodeAppID)
	PingPath           string // optional ping path override (default "/api/ping"; iOS "/connection/ping")
	RuntimeStatePath   string // optional runtime-state path override (default "/client/runtime-state"; iOS "/api/client/runtime-state")
	IncludeNoiseConnID bool   // optional x-noise-connection-id header for iOS gray testing
	SendRuntimeState    bool                                                     // default true
	WarmEmbedSession    bool                                                     // query read-only Embed RPCs over dedicated #64 WS (fallback #61)
	EmbedGatewayFactory func(context.Context) (*NoiseGatewayClient, error)       // optional factory for #64 WebView2 Noise WS
	SkipMetaConfig      bool
	MetaConfigURL      string         // test override
	GatewayAuthToken   string         // optional bearer token for Node RPC headers
	PreFetchedVMs      map[string]any // optional cached /fetch_vms payload to avoid duplicate fetch
	LogFn              func(string)
}

// DefaultIOSNodeSessionOptions returns gray-test options aligned with muse.ipa (19.2.0) identifiers and routes.
func DefaultIOSNodeSessionOptions(dwell time.Duration, model string, skipMetaConfig bool, logFn func(string)) NodeSessionOptions {
	if strings.TrimSpace(model) == "" {
		model = "iPhone"
	}
	return NodeSessionOptions{
		DwellDuration:      dwell,
		Platform:           ClientModeIOS,
		AppVersion:         IOSAppVersion,
		DisplayName:        model,
		AppID:              IOSAppID,
		PingPath:           "/connection/ping",
		RuntimeStatePath:   "/api/client/runtime-state",
		IncludeNoiseConnID: true,
		SendRuntimeState:   true,
		SkipMetaConfig:     skipMetaConfig,
		LogFn:              logFn,
	}
}

// NodeSessionResult captures structured diagnostics for a Windows Node session lifecycle.
type NodeSessionResult struct {
	OK                 bool              `json:"ok"`
	NodeID             string            `json:"node_id"`
	VMID               string            `json:"vm_id,omitempty"`
	WSOK               bool              `json:"ws_ok"`
	StreamOpen         bool              `json:"stream_open"`
	StreamStatus       int               `json:"stream_status,omitempty"`
	Registered         bool              `json:"registered"`
	RegisterStatus     int               `json:"register_status,omitempty"`
	DaemonCapabilities []string          `json:"daemon_capabilities,omitempty"`
	RejectedIDs        []string          `json:"rejected_ids,omitempty"`
	PingStatus         int               `json:"ping_status,omitempty"`
	PingResponse       string            `json:"ping_response,omitempty"`
	Presence           string            `json:"presence,omitempty"`
	RuntimeStateStatus int               `json:"runtime_state_status,omitempty"`
	RuntimeStateOK     bool              `json:"runtime_state_ok,omitempty"`
	RuntimeStateResp   string            `json:"runtime_state_response,omitempty"`
	MetaConfig         *MetaConfigResult `json:"metaconfig,omitempty"`
	MetaConfigLite     *MetaConfigResult `json:"metaconfig_lite,omitempty"`
	EmbedNoiseOK       bool              `json:"embed_noise_ok,omitempty"`
	EmbedRPCMetrics    []EmbedRPCMetric  `json:"-"`
	DwellMs            int64             `json:"dwell_ms"`
	TotalMs            int64             `json:"total_ms"`
	Error              string            `json:"error,omitempty"`
}

func nodeRPCHeaders(authToken, appID, noiseConnID string) []NoiseHeader {
	effAppID := strings.TrimSpace(appID)
	if effAppID == "" {
		effAppID = GatewayNodeAppID
	}
	hdrs := []NoiseHeader{
		{Name: "content-type", Value: "application/json"},
		{Name: "x-app-id", Value: effAppID},
		{Name: "accept", Value: "application/json"},
	}
	if cid := strings.TrimSpace(noiseConnID); cid != "" {
		hdrs = append(hdrs, NoiseHeader{Name: "x-noise-connection-id", Value: cid})
	}
	if tok := strings.TrimSpace(authToken); tok != "" {
		hdrs = append(hdrs, NoiseHeader{Name: "authorization", Value: "Bearer " + tok})
	}
	return hdrs
}

func buildRegisterCapabilitiesPayload(nodeID, platform, displayName, version string) []byte {
	if strings.TrimSpace(platform) == "" {
		platform = "windows"
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = "Windows PC"
	}
	if strings.TrimSpace(version) == "" {
		version = WindowsBuildVersion
	}
	devFamily, modelID := "PC", "PC"
	if strings.EqualFold(platform, ClientModeIOS) {
		devFamily, modelID = "phone", displayName
	}
	body := map[string]any{
		"client_id":    nodeID,
		"platform":     platform,
		"display_name": displayName,
		"version":      version,
		"device_metadata": map[string]any{
			"device_family":       devFamily,
			"model_id":            modelID,
			"is_wakeup_supported": false,
			"delivery_app":        "hatch",
		},
		"enabled_permissions": []string{},
		"capabilities":        []string{},
		"data_sources":        []string{},
		"device_commands":     []any{},
		"hatch_app_commands":  []any{},
	}
	raw, _ := json.Marshal(body)
	return raw
}

func parseNoiseRPCEnvelope(raw []byte) (ok bool, result map[string]any, errMsg string) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false, nil, "empty_response"
	}
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		return false, nil, "unparseable"
	}
	if b, exists := env["ok"].(bool); exists {
		ok = b
	} else {
		ok = true
	}
	if res, exists := env["result"].(map[string]any); exists {
		result = res
	} else {
		result = env
	}
	if !ok {
		if em, exists := env["error"].(map[string]any); exists {
			code := strings.TrimSpace(fmt.Sprintf("%v", em["code"]))
			msg := strings.TrimSpace(fmt.Sprintf("%v", em["message"]))
			if code == "<nil>" {
				code = ""
			}
			if msg == "<nil>" {
				msg = ""
			}
			errMsg = strings.TrimSpace(code + ": " + msg)
		} else if ems, exists := env["error"].(string); exists {
			errMsg = ems
		}
	}
	return ok, result, errMsg
}

func extractStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

// RunWindowsNodeSession runs the exact official Windows Muse 6.36.100.0 Noise Node startup lifecycle
// over an already-connected NoiseGatewayClient (TnService.Daemon = 0, x-app-id = 1831149514895559):
//  1. POST /chat/subscribe (keeps stream open in background until dwell ends)
//  2. POST /client/register-capabilities (node_id + platform="windows" + device_metadata)
//  3. POST /api/ping (reads presence: active/away)
//  4. Optional POST /client/runtime-state (app_visibility="foreground")
//  5. Dwell for opts.DwellDuration, then gracefully close stream and gateway.
func RunWindowsNodeSession(ctx context.Context, gw *NoiseGatewayClient, nodeID string, opts NodeSessionOptions) *NodeSessionResult {
	t0 := time.Now()
	res := &NodeSessionResult{
		NodeID: nodeID,
		WSOK:   gw != nil,
	}
	if gw == nil {
		res.Error = "gateway_nil"
		res.TotalMs = time.Since(t0).Milliseconds()
		return res
	}
	defer func() {
		_ = gw.Close()
		res.TotalMs = time.Since(t0).Milliseconds()
	}()

	logf := func(format string, args ...any) {
		if opts.LogFn != nil {
			opts.LogFn(fmt.Sprintf(format, args...))
		}
	}
	noiseConnID := ""
	if opts.IncludeNoiseConnID {
		// x-noise-connection-id identifies this single Noise WS session, not the persistent device/node_id.
		noiseConnID = uuid.NewString()
	}
	rpcHdrs := nodeRPCHeaders(opts.GatewayAuthToken, opts.AppID, noiseConnID)
	pingPath := strings.TrimSpace(opts.PingPath)
	if pingPath == "" {
		pingPath = "/api/ping"
	}
	runtimeStatePath := strings.TrimSpace(opts.RuntimeStatePath)
	if runtimeStatePath == "" {
		runtimeStatePath = "/client/runtime-state"
	}

	// 1. Open /chat/subscribe stream in background and wait briefly for response head.
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	headCh := make(chan int, 1)
	go func() {
		sc, _, _ := gw.DoHTTPStreamWithHead(streamCtx, nodeServiceDaemon, "POST", "/chat/subscribe", rpcHdrs, []byte("{}"), func(status int, _ []NoiseHeader) {
			select {
			case headCh <- status:
			default:
			}
		}, func(_ []byte) error {
			return nil
		})
		select {
		case headCh <- sc:
		default:
		}
	}()

	select {
	case sc := <-headCh:
		res.StreamStatus = sc
		if sc >= 200 && sc < 300 {
			res.StreamOpen = true
			logf("[Node] stream open (HTTP %d)", sc)
		} else {
			logf("[Node] stream subscribe returned HTTP %d", sc)
		}
	case <-time.After(5 * time.Second):
		logf("[Node] stream subscribe head wait timed out (continuing)")
	case <-ctx.Done():
		res.Error = ctx.Err().Error()
		return res
	}

	// 2. Register node capabilities
	regStart := time.Now()
	regPayload := buildRegisterCapabilitiesPayload(nodeID, opts.Platform, opts.DisplayName, opts.AppVersion)
	regCtx, regCancel := context.WithTimeout(ctx, 12*time.Second)
	regCode, _, regBody, regErr := gw.DoHTTPWithService(regCtx, nodeServiceDaemon, "POST", "/client/register-capabilities", rpcHdrs, regPayload)
	regCancel()
	regDur := time.Since(regStart)
	res.RegisterStatus = regCode
	if regErr != nil {
		logf("[Node] register-capabilities error: %v", regErr)
		res.Error = fmt.Sprintf("register_capabilities: %v", regErr)
	} else if regCode >= 200 && regCode < 300 {
		ok, parsed, errMsg := parseNoiseRPCEnvelope(regBody)
		if ok {
			res.Registered = true
			res.DaemonCapabilities = extractStringSlice(parsed["capabilities"])
			res.RejectedIDs = extractStringSlice(parsed["rejected_ids"])
			if opts.WarmEmbedSession {
				res.EmbedRPCMetrics = append(res.EmbedRPCMetrics, EmbedRPCMetric{
					Method:     "client.register_capabilities",
					DurationNs: regDur.Nanoseconds(),
					OriginMs:   regStart.UnixMilli(),
				})
			}
			logf("[Node] registered %s (HTTP %d, daemon_caps=%d)", nodeID, regCode, len(res.DaemonCapabilities))
		} else {
			res.Error = "register_rejected: " + errMsg
			logf("[Node] register-capabilities rejected: %s", errMsg)
		}
	} else {
		res.Error = fmt.Sprintf("register_http_%d", regCode)
		logf("[Node] register-capabilities HTTP %d", regCode)
	}

	// 3. Heartbeat /api/ping -> official client sends {"presence":"active"|"away"} in REQUEST body.
	sentPresence := "active"
	pingBodyReq, _ := json.Marshal(map[string]any{"presence": sentPresence})
	pingCtx, pingCancel := context.WithTimeout(ctx, 10*time.Second)
	pingCode, _, pingBody, pingErr := gw.DoHTTPWithService(pingCtx, nodeServiceDaemon, "POST", pingPath, rpcHdrs, pingBodyReq)
	pingCancel()
	res.PingStatus = pingCode
	if pingErr != nil {
		logf("[Node] connection.ping error: %v", pingErr)
		if res.Error == "" {
			res.Error = fmt.Sprintf("ping: %v", pingErr)
		}
	} else {
		pStr := strings.TrimSpace(string(pingBody))
		if len(pStr) > 200 {
			pStr = pStr[:200]
		}
		res.PingResponse = pStr
		if pingCode >= 200 && pingCode < 300 {
			ok, parsed, _ := parseNoiseRPCEnvelope(pingBody)
			if ok {
				res.Presence = sentPresence
				if p, has := parsed["presence"].(string); has && strings.TrimSpace(p) != "" {
					res.Presence = strings.TrimSpace(p)
				}
			}
			logf("[Node] connection.ping HTTP %d presence=%s resp=%s", pingCode, firstNonEmptyStr(res.Presence, "-"), firstNonEmptyStr(pStr, "{}"))
		} else {
			logf("[Node] connection.ping HTTP %d resp=%s", pingCode, pStr)
		}
	}

	// 4. Optional app_visibility runtime state (BrowserNodeEndpoint.get_AppVisibility => "foreground" | "background").
	if opts.SendRuntimeState && ctx.Err() == nil {
		rsCtx, rsCancel := context.WithTimeout(ctx, 8*time.Second)
		rsCode, _, rsBody, rsErr := gw.DoHTTPWithService(rsCtx, nodeServiceDaemon, "POST", runtimeStatePath, rpcHdrs, []byte(`{"app_visibility":"foreground"}`))
		rsCancel()
		res.RuntimeStateStatus = rsCode
		rsStr := strings.TrimSpace(string(rsBody))
		if len(rsStr) > 200 {
			rsStr = rsStr[:200]
		}
		res.RuntimeStateResp = rsStr
		if rsErr != nil {
			logf("[Node] runtime-state error: %v", rsErr)
		} else if rsCode >= 200 && rsCode < 300 {
			ok, parsed, _ := parseNoiseRPCEnvelope(rsBody)
			accFlag := true
			if b, has := parsed["accepted"].(bool); has {
				accFlag = b
			}
			res.RuntimeStateOK = ok && accFlag
			logf("[Node] runtime-state app_visibility=foreground HTTP %d accepted=%v resp=%s", rsCode, res.RuntimeStateOK, firstNonEmptyStr(rsStr, "{}"))
		} else {
			logf("[Node] runtime-state app_visibility=foreground HTTP %d resp=%s", rsCode, rsStr)
		}
	}

	// 4.5. Optional Embed session warmup over dedicated #64 WebView2 Noise WS (fallback to #61).
	if opts.WarmEmbedSession && ctx.Err() == nil {
		var warmed []EmbedRPCMetric
		usedDedicated := false
		if opts.EmbedGatewayFactory != nil {
			dCtx, dCancel := context.WithTimeout(ctx, 8*time.Second)
			embedGW, dErr := opts.EmbedGatewayFactory(dCtx)
			dCancel()
			if dErr == nil && embedGW != nil {
				usedDedicated = true
				res.EmbedNoiseOK = true
				logf("[Node] #64 WebView2 embed noise connected")
				warmed = runWindowsEmbedNoiseWarmup(ctx, embedGW, logf)
				_ = embedGW.Close()
			} else if dErr != nil {
				logf("[Node] #64 WebView2 embed noise dial skipped/fallback: %v", dErr)
			}
		}
		if !usedDedicated {
			warmed = runWindowsEmbedNoiseWarmup(ctx, gw, logf)
		}
		res.EmbedRPCMetrics = append(res.EmbedRPCMetrics, warmed...)
	}

	// 5. Human-like brief dwell before closing stream + WS
	dwell := opts.DwellDuration
	if dwell < 0 {
		dwell = 0
	}
	if dwell > 0 && ctx.Err() == nil {
		dwStart := time.Now()
		timer := time.NewTimer(dwell)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
		res.DwellMs = time.Since(dwStart).Milliseconds()
	}

	cancelStream()
	res.OK = res.WSOK && (res.Registered || (res.PingStatus >= 200 && res.PingStatus < 300))
	return res
}

// ConnectAndRunWindowsNodeSession executes the full returning-desktop lifecycle:
// optional MetaConfig fetch -> ResolveAndWakeVM -> DialNoiseGateway -> RunWindowsNodeSession.
func ConnectAndRunWindowsNodeSession(ctx context.Context, mc *StefiMobileClient, acc *store.AccountRecord, proxyURI string, opts NodeSessionOptions) *NodeSessionResult {
	nodeID := ResolveOrCreateNodeID(acc, mc)
	res := &NodeSessionResult{NodeID: nodeID}
	t0 := time.Now()

	if !opts.SkipMetaConfig {
		mcRes := FetchMetaConfig(ctx, mc, opts.MetaConfigURL)
		res.MetaConfig = mcRes
		if opts.LogFn != nil {
			if mcRes.OK {
				opts.LogFn(fmt.Sprintf("[MetaConfig] Fetched %d value(s) across %d queries (%dms)", mcRes.ValueCount, mcRes.QueryCount, mcRes.DurationMs))
			} else {
				opts.LogFn(fmt.Sprintf("[MetaConfig] 跳过/失败 (%s, %dms)", mcRes.ErrorDetail, mcRes.DurationMs))
			}
		}
		if strings.EqualFold(opts.Platform, ClientModeWindows) || strings.TrimSpace(opts.Platform) == "" {
			liteRes := FetchMetaConfigLite(ctx, mc, opts.MetaConfigURL)
			res.MetaConfigLite = liteRes
			if opts.LogFn != nil && !liteRes.OK {
				opts.LogFn(fmt.Sprintf("[MetaConfig-Lite] 跳过/失败 (%s, %dms)", liteRes.ErrorDetail, liteRes.DurationMs))
			}
		}
	}

	vmInfo, vmErr := ResolveAndWakeVMWithCached(ctx, mc, opts.PreFetchedVMs)
	if vmErr != nil {
		res.Error = fmt.Sprintf("wake_vm: %v", vmErr)
		res.TotalMs = time.Since(t0).Milliseconds()
		return res
	}
	res.VMID = vmInfo.VMID
	if acc != nil && vmInfo.VMID != "" && acc.VMID == "" {
		acc.VMID = vmInfo.VMID
	}

	dialOpts := BuildNoiseDialOptions(mc, vmInfo, proxyURI)
	if aid := strings.TrimSpace(opts.AppID); aid != "" {
		dialOpts.AppID = aid
	}
	if ver := strings.TrimSpace(opts.AppVersion); ver != "" {
		dialOpts.AppVersion = ver
	}
	if strings.TrimSpace(dialOpts.RequestID) == "" {
		dialOpts.RequestID = uuid.NewString()
	}
	if strings.EqualFold(opts.Platform, ClientModeWindows) || strings.TrimSpace(opts.Platform) == "" {
		if dialOpts.AppID == "" {
			dialOpts.AppID = GatewayNodeAppID
		}
		if dialOpts.AppVersion == "" {
			dialOpts.AppVersion = WindowsBuildVersion
		}
		dialOpts.OmitSubprotocol = true
		dialOpts.OmitUserAgent = true
		if strings.TrimSpace(dialOpts.TLSProfile) == "" {
			dialOpts.TLSProfile = "win_schannel"
		}
	}
	gw, gwErr := DialNoiseGatewayWithOptions(ctx, dialOpts)
	if gwErr != nil && isTransientNoiseWSStatusError(gwErr) {
		select {
		case <-ctx.Done():
			res.Error = fmt.Sprintf("dial_gateway: %v", ctx.Err())
			res.TotalMs = time.Since(t0).Milliseconds()
			return res
		case <-time.After(3 * time.Second):
		}
		if vms2, fErr := mc.FetchVMs(); fErr == nil {
			if inf2 := extractVMInfoFromList(vms2); inf2 != nil && inf2.WSURL != "" && inf2.AuthToken != "" {
				if inf2.NotaryToken == "" {
					inf2.NotaryToken = vmInfo.NotaryToken
				}
				if inf2.NotaryTokenExpTS == 0 {
					inf2.NotaryTokenExpTS = vmInfo.NotaryTokenExpTS
				}
				vmInfo = inf2
			}
		}
		retryDialOpts := BuildNoiseDialOptions(mc, vmInfo, proxyURI)
		if aid := strings.TrimSpace(opts.AppID); aid != "" {
			retryDialOpts.AppID = aid
		}
		if ver := strings.TrimSpace(opts.AppVersion); ver != "" {
			retryDialOpts.AppVersion = ver
		}
		retryDialOpts.RequestID = uuid.NewString()
		if strings.EqualFold(opts.Platform, ClientModeWindows) || strings.TrimSpace(opts.Platform) == "" {
			if retryDialOpts.AppID == "" {
				retryDialOpts.AppID = GatewayNodeAppID
			}
			if retryDialOpts.AppVersion == "" {
				retryDialOpts.AppVersion = WindowsBuildVersion
			}
			retryDialOpts.OmitSubprotocol = true
			retryDialOpts.OmitUserAgent = true
			if strings.TrimSpace(retryDialOpts.TLSProfile) == "" {
				retryDialOpts.TLSProfile = "win_schannel"
			}
		}
		dialOpts = retryDialOpts
		gw, gwErr = DialNoiseGatewayWithOptions(ctx, dialOpts)
	}
	if gwErr != nil {
		res.Error = fmt.Sprintf("dial_gateway: %v", gwErr)
		res.TotalMs = time.Since(t0).Milliseconds()
		return res
	}

	if opts.GatewayAuthToken == "" {
		opts.GatewayAuthToken = vmInfo.AuthToken
	}
	if opts.WarmEmbedSession && opts.EmbedGatewayFactory == nil && (strings.EqualFold(opts.Platform, ClientModeWindows) || strings.TrimSpace(opts.Platform) == "") {
		opts.EmbedGatewayFactory = func(dCtx context.Context) (*NoiseGatewayClient, error) {
			return DialNoiseGatewayWithOptions(dCtx, BuildWindowsEmbedNoiseDialOptions(mc, vmInfo, proxyURI))
		}
	}
	nodeRes := RunWindowsNodeSession(ctx, gw, nodeID, opts)
	nodeRes.VMID = vmInfo.VMID
	nodeRes.MetaConfig = res.MetaConfig
	nodeRes.MetaConfigLite = res.MetaConfigLite
	nodeRes.TotalMs = time.Since(t0).Milliseconds()
	return nodeRes
}

func runWindowsEmbedNoiseWarmup(ctx context.Context, gw *NoiseGatewayClient, logf func(string, ...any)) []EmbedRPCMetric {
	if gw == nil || ctx.Err() != nil {
		return nil
	}
	endpoints := []struct {
		path   string
		method string
	}{
		{"/api/server/status", "vm.health"},
		{"/api/session/list", "sessions.list"},
		{"/api/session/has-unread-threads", "sessions.has_unread_threads"},
		{"/api/chat/unread-count", "chat.unread_count"},
		{"/peers/status", "peers.status"},
		{"/peers/connections", "peers.connections"},
		{"/peers/inbox", "peers.inbox"},
	}
	embedHdrs := []NoiseHeader{{Name: "accept", Value: "application/json"}}
	results := make([]*EmbedRPCMetric, len(endpoints))
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		wg.Add(1)
		go func(idx int, path, method string) {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			tStart := time.Now()
			wCtx, wCancel := context.WithTimeout(ctx, 6*time.Second)
			sc, _, _, wErr := gw.DoHTTPWithService(wCtx, nodeServiceDaemon, "GET", path, embedHdrs, nil)
			wCancel()
			dur := time.Since(tStart)
			if wErr == nil && sc >= 200 && sc < 300 {
				results[idx] = &EmbedRPCMetric{
					Method:     method,
					DurationNs: dur.Nanoseconds(),
					OriginMs:   tStart.UnixMilli(),
				}
				if logf != nil {
					logf("[Node] embed warmup %s HTTP %d (%dms)", method, sc, dur.Milliseconds())
				}
			} else if wErr != nil && logf != nil {
				logf("[Node] embed warmup %s error: %v", method, wErr)
			}
		}(i, ep.path, ep.method)
	}
	wg.Wait()
	out := make([]EmbedRPCMetric, 0, len(endpoints))
	for _, m := range results {
		if m != nil {
			out = append(out, *m)
		}
	}
	return out
}

func parseUIDInt64(mc *StefiMobileClient) int64 {
	if mc == nil {
		return 0
	}
	if uid, err := strconv.ParseInt(strings.TrimSpace(mc.AbraUserID), 10, 64); err == nil && uid != 0 {
		return uid
	}
	if uid, err := strconv.ParseInt(strings.TrimSpace(mc.FRLAccountID), 10, 64); err == nil && uid != 0 {
		return uid
	}
	return 0
}

func sendNoisePresencePing(ctx context.Context, gw *NoiseGatewayClient, mc *StefiMobileClient, vmInfo *VMInfo) (int, error) {
	if gw == nil {
		return 0, nil
	}
	pingPath := "/api/ping"
	appID := GatewayNodeAppID
	noiseConnID := ""
	if mc != nil && strings.EqualFold(mc.Platform, ClientModeIOS) {
		pingPath = "/connection/ping"
		appID = IOSAppID
		noiseConnID = uuid.NewString()
	}
	authTok := ""
	if vmInfo != nil {
		authTok = vmInfo.AuthToken
	}
	hdrs := nodeRPCHeaders(authTok, appID, noiseConnID)
	pCtx, pCancel := context.WithTimeout(ctx, 4*time.Second)
	defer pCancel()
	code, _, _, err := gw.DoHTTPWithService(pCtx, nodeServiceDaemon, "POST", pingPath, hdrs, []byte(`{"presence":"active"}`))
	return code, err
}
