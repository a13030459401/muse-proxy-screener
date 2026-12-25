package muse

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	mproxy "muse-go/internal/proxy"
	"muse-go/internal/store"
)

var (
	vmUUIDRe               = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	vmSafeFileRe           = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	vmTransitionalAckRe    = regexp.MustCompile(`(?i)(我先(?:看看|查|读取|看下|核对|确认|帮|处理)|开始(?:生成|编辑|修改|制作|渲染|处理|合成)|正在(?:为你|为您|帮你|帮您)?(?:生成|编辑|修改|制作|渲染|处理|查询|查看|搜索|读取)|(?:已?收到|好的|没问题|明白)[^。！？!\n]{0,20}(?:我来|这就|马上|现在|接下来|为你|帮你|为您|帮您)|稍等|请稍候|已提交|排队中|let me (?:check|look|search|read|verify|generate|create)|\bchecking\b|looking (?:into|up)|started generating|generating (?:your|the) (?:image|video|clip|picture)|working on it|one moment|hang on|please wait)`)
	vmTransitionalRejectRe = regexp.MustCompile(`(?i)(失败|无法|不能|额度|已耗尽|\bfailed\b|\bcannot\b|\bunable\b|\bquota\b|limit reached)`)
)

// VMIsTransitionalAssistantText detects short Muse ack/progress messages that are typically
// followed shortly by a second assistant message or media output.
func VMIsTransitionalAssistantText(text string) bool {
	s := strings.TrimSpace(text)
	if s == "" || utf8.RuneCountInString(s) > 260 {
		return false
	}
	if vmTransitionalRejectRe.MatchString(s) {
		return false
	}
	return vmTransitionalAckRe.MatchString(s)
}

// VMHasPendingNonAssistantWork returns true if events after the latest assistant message
// indicate ongoing tool/thinking/run work that may still emit a follow-up assistant turn.
func VMHasPendingNonAssistantWork(events []map[string]any, userMsgID string) bool {
	userIdx := -1
	for i, ev := range events {
		if mid, _ := ev["message_id"].(string); mid == userMsgID {
			userIdx = i
		}
	}
	if userIdx < 0 {
		return false
	}
	lastAsstIdx := -1
	for i := userIdx + 1; i < len(events); i++ {
		if name, _ := events[i]["event_name"].(string); name == "message.assistant" {
			lastAsstIdx = i
		}
	}
	if lastAsstIdx < 0 {
		return false
	}
	for i := lastAsstIdx + 1; i < len(events); i++ {
		ev := events[i]
		name := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", ev["event_name"])))
		if name != "" && name != "<nil>" && name != "message.assistant" {
			return true
		}
		if p, ok := ev["payload"].(map[string]any); ok {
			if st, ok := p["status"].(string); ok {
				switch strings.ToLower(strings.TrimSpace(st)) {
				case "running", "in_progress", "pending", "streaming", "queued":
					return true
				}
			}
		}
	}
	return false
}

func vmRandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func vmToInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	}
	return 0
}

// NormalizeMediaPath keeps only safe /media/raw/ or /api/computer/assets/ VM paths.
func NormalizeMediaPath(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, `\/`, `/`))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "sandbox://") {
		s = "/media/raw/" + strings.TrimPrefix(strings.TrimPrefix(s, "sandbox://"), "/")
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Path
			if u.RawQuery != "" {
				s += "?" + u.RawQuery
			}
		}
	}
	if strings.Contains(s, "..") {
		return ""
	}
	if strings.HasPrefix(s, "/media/raw/") || strings.HasPrefix(s, "/api/computer/assets/") {
		return s
	}
	return ""
}

// NormalizeHistoryMedia extracts downloadable image/video metadata from a raw VM chat event.
func NormalizeHistoryMedia(ev map[string]any) []map[string]any {
	var out []map[string]any
	seen := map[string]bool{}
	add := func(kind, rawPath, mime, label string, w, h, durMs, sizeBytes int) {
		np := NormalizeMediaPath(rawPath)
		if np == "" || seen[np] {
			return
		}
		seen[np] = true
		k := strings.ToLower(strings.TrimSpace(kind))
		if k != "video" && k != "image" {
			low := strings.ToLower(mime + " " + np)
			if strings.Contains(low, "video/") || strings.HasSuffix(low, ".mp4") || strings.HasSuffix(low, ".mov") || strings.HasSuffix(low, ".webm") {
				k = "video"
			} else {
				k = "image"
			}
		}
		fname := filepath.Base(strings.Split(np, "?")[0])
		if fname == "." || fname == "/" || fname == "" {
			if k == "video" {
				fname = "video.mp4"
			} else {
				fname = "image.png"
			}
		}
		out = append(out, map[string]any{
			"kind":        k,
			"path":        np,
			"filename":    fname,
			"mime":        mime,
			"label":       label,
			"width":       w,
			"height":      h,
			"duration_ms": durMs,
			"bytes":       sizeBytes,
		})
	}
	intField := func(m map[string]any, key string) int {
		if v, ok := m[key].(float64); ok {
			return int(v)
		}
		return 0
	}
	strField := func(m map[string]any, key string) string {
		if v, ok := m[key].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	if payload, ok := ev["payload"].(map[string]any); ok {
		if data, ok := payload["data"].(map[string]any); ok {
			for _, group := range []struct {
				key  string
				kind string
			}{{"videos", "video"}, {"images", "image"}} {
				if arr, ok := data[group.key].([]any); ok {
					for _, item := range arr {
						m, ok := item.(map[string]any)
						if !ok {
							continue
						}
						if miss, _ := m["missing"].(bool); miss {
							continue
						}
						p := strField(m, "path")
						if vars, ok := m["variants"].(map[string]any); ok {
							if orig := strField(vars, "original"); orig != "" {
								p = orig
							}
						}
						add(group.kind, p, strField(m, "mime"), strField(m, "label"),
							intField(m, "width"), intField(m, "height"),
							intField(m, "duration_ms"), intField(m, "byte_len"))
					}
				}
			}
		}
	}
	if resArr, ok := ev["resources"].([]any); ok {
		for _, item := range resArr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			p := strField(m, "uri")
			w, h, durMs, byteLen := 0, 0, 0, 0
			if rawMeta, ok := m["metadata"].(string); ok && strings.TrimSpace(rawMeta) != "" {
				if meta, ok := decodePeerJSONOrNil([]byte(rawMeta)).(map[string]any); ok {
					w = intField(meta, "width")
					h = intField(meta, "height")
					durMs = intField(meta, "duration_ms")
					byteLen = intField(meta, "byte_len")
					if vars, ok := meta["variants"].(map[string]any); ok {
						if orig := strField(vars, "original"); orig != "" {
							p = orig
						}
					}
				}
			}
			add(strField(m, "kind"), p, strField(m, "mime_type"), strField(m, "label"), w, h, durMs, byteLen)
		}
	}
	return out
}

func FormatHistoryEvents(rawEvents []any) []map[string]any {
	events := make([]map[string]any, 0, len(rawEvents))
	for _, it := range rawEvents {
		ev, ok := it.(map[string]any)
		if !ok {
			continue
		}
		evName, _ := ev["event_name"].(string)
		role, _ := ev["role"].(string)
		msgID, _ := ev["message_id"].(string)
		text, _ := ev["display_text"].(string)
		status := ""
		if p, ok := ev["payload"].(map[string]any); ok {
			if st, ok := p["status"].(string); ok {
				status = st
			}
			if text == "" {
				if dt, ok := p["display_text"].(string); ok {
					text = dt
				}
			}
		}
		var tsMs int64
		if v, ok := ev["occurred_at_ms"].(float64); ok {
			tsMs = int64(v)
		} else if v, ok := ev["display_text_updated_at_ms"].(float64); ok {
			tsMs = int64(v)
		}
		seq := 0
		if v, ok := ev["seq"].(float64); ok {
			seq = int(v)
		}
		media := NormalizeHistoryMedia(ev)
		if role == "" {
			if strings.Contains(evName, "user") {
				role = "user"
			} else if strings.Contains(evName, "assistant") || evName == "delta.presentation" {
				role = "assistant"
			}
		}
		events = append(events, map[string]any{
			"message_id": msgID,
			"event_name": evName,
			"role":       role,
			"text":       text,
			"status":     status,
			"ts_ms":      tsMs,
			"seq":        seq,
			"media":      media,
		})
	}
	return events
}

func VMListSessionsOnGW(ctx context.Context, gw *NoiseGatewayClient, vmID string) (map[string]any, bool, error) {
	hdrs := []NoiseHeader{{Name: "Accept", Value: "application/json"}}
	var (
		wg          sync.WaitGroup
		code        int
		body        []byte
		reqErr      error
		hasUnread   bool
		unreadCount int
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		code, _, body, reqErr = gw.DoHTTP(ctx, "GET", "/api/session/list", hdrs, nil)
	}()
	go func() {
		defer wg.Done()
		if uCode, _, uBody, uErr := gw.DoHTTP(ctx, "GET", "/api/session/has-unread-threads", hdrs, nil); uErr == nil && uCode == 200 {
			if up, ok := decodePeerJSONOrNil(uBody).(map[string]any); ok {
				if ur, ok := up["result"].(map[string]any); ok {
					hasUnread, _ = ur["has_unread_threads"].(bool)
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		if cCode, _, cBody, cErr := gw.DoHTTP(ctx, "GET", "/api/chat/unread-count", hdrs, nil); cErr == nil && cCode == 200 {
			if cp, ok := decodePeerJSONOrNil(cBody).(map[string]any); ok {
				if cr, ok := cp["result"].(map[string]any); ok {
					unreadCount = vmToInt(cr["unread_count"])
					if unreadCount == 0 {
						unreadCount = vmToInt(cr["count"])
					}
				}
			}
		}
	}()
	wg.Wait()

	if reqErr != nil {
		return nil, IsRetryableGWError(reqErr), reqErr
	}
	if code < 200 || code >= 300 {
		return map[string]any{
			"ok":          false,
			"vm_id":       vmID,
			"http_status": code,
			"error":       fmt.Sprintf("session/list HTTP %d: %s", code, truncStr(strings.TrimSpace(string(body)), 240)),
		}, false, fmt.Errorf("session/list HTTP %d", code)
	}
	parsed, _ := decodePeerJSONOrNil(body).(map[string]any)
	res, _ := parsed["result"].(map[string]any)
	rawSessions, _ := res["sessions"].([]any)

	var primary any
	side := []map[string]any{}
	all := []map[string]any{}
	for _, it := range rawSessions {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		all = append(all, m)
		if isPri, _ := m["is_primary"].(bool); isPri && primary == nil {
			primary = m
		} else {
			side = append(side, m)
		}
	}
	return map[string]any{
		"ok":                 true,
		"vm_id":              vmID,
		"has_unread_threads": hasUnread,
		"unread_count":       unreadCount,
		"primary":            primary,
		"side":               side,
		"sessions":           all,
	}, false, nil
}

func VMHistoryOnGW(ctx context.Context, gw *NoiseGatewayClient, vmID, sessID string, limit, sinceRev int) (map[string]any, bool, error) {
	if limit <= 0 {
		limit = 80
	}
	if limit > 200 {
		limit = 200
	}
	path := fmt.Sprintf("/api/chat/history?session_id=%s&limit=%d", url.QueryEscape(sessID), limit)
	code, _, body, reqErr := gw.DoHTTP(ctx, "GET", path, []NoiseHeader{{Name: "Accept", Value: "application/json"}}, nil)
	if reqErr != nil {
		return nil, IsRetryableGWError(reqErr), reqErr
	}
	if code < 200 || code >= 300 {
		return map[string]any{
			"ok":          false,
			"vm_id":       vmID,
			"http_status": code,
			"error":       fmt.Sprintf("history HTTP %d: %s", code, truncStr(strings.TrimSpace(string(body)), 240)),
		}, false, fmt.Errorf("history HTTP %d", code)
	}
	parsed, _ := decodePeerJSONOrNil(body).(map[string]any)
	res, _ := parsed["result"].(map[string]any)
	rev := vmToInt(res["transcript_revision"])
	hasMore, _ := res["has_more"].(bool)
	if sinceRev > 0 && rev == sinceRev {
		return map[string]any{
			"ok":                  true,
			"unchanged":           true,
			"vm_id":               vmID,
			"session_id":          sessID,
			"has_more":            hasMore,
			"transcript_revision": rev,
		}, false, nil
	}
	rawEvents, _ := res["chat_events"].([]any)
	return map[string]any{
		"ok":                  true,
		"unchanged":           false,
		"vm_id":               vmID,
		"session_id":          sessID,
		"has_more":            hasMore,
		"transcript_revision": rev,
		"events":              FormatHistoryEvents(rawEvents),
	}, false, nil
}

func VMHistoryWindowOnGW(ctx context.Context, gw *NoiseGatewayClient, vmID, sessID string, anchorSeq, beforeLim, afterLim int) (map[string]any, bool, error) {
	if beforeLim <= 0 {
		beforeLim = 30
	}
	if beforeLim > 100 {
		beforeLim = 100
	}
	if afterLim < 0 {
		afterLim = 0
	}
	q := url.Values{
		"session_id":   {sessID},
		"before_limit": {fmt.Sprintf("%d", beforeLim)},
		"after_limit":  {fmt.Sprintf("%d", afterLim)},
	}
	if anchorSeq > 0 {
		q.Set("anchor_seq", fmt.Sprintf("%d", anchorSeq))
	}
	code, _, body, reqErr := gw.DoHTTP(ctx, "GET", "/chat/history-window?"+q.Encode(), []NoiseHeader{{Name: "Accept", Value: "application/json"}}, nil)
	if reqErr != nil {
		return nil, IsRetryableGWError(reqErr), reqErr
	}
	if code < 200 || code >= 300 {
		return map[string]any{
			"ok":          false,
			"vm_id":       vmID,
			"http_status": code,
			"error":       fmt.Sprintf("history-window HTTP %d: %s", code, truncStr(strings.TrimSpace(string(body)), 240)),
		}, false, fmt.Errorf("history-window HTTP %d", code)
	}
	parsed, _ := decodePeerJSONOrNil(body).(map[string]any)
	res, _ := parsed["result"].(map[string]any)
	rawEvents, _ := res["chat_events"].([]any)
	if len(rawEvents) == 0 {
		rawEvents, _ = res["events"].([]any)
	}
	hasMore, _ := res["has_more"].(bool)
	return map[string]any{
		"ok":                  true,
		"vm_id":               vmID,
		"session_id":          sessID,
		"has_more":            hasMore,
		"transcript_revision": vmToInt(res["transcript_revision"]),
		"events":              FormatHistoryEvents(rawEvents),
	}, false, nil
}

func VMHistoryAllOnGW(ctx context.Context, gw *NoiseGatewayClient, vmID, sessID string, maxPages int) (map[string]any, bool, error) {
	if maxPages <= 0 {
		maxPages = 20
	}
	if maxPages > 50 {
		maxPages = 50
	}
	first, retryable, err := VMHistoryOnGW(ctx, gw, vmID, sessID, 200, 0)
	if err != nil {
		return first, retryable, err
	}
	if ok, _ := first["ok"].(bool); !ok {
		return first, false, nil
	}
	collected, _ := first["events"].([]map[string]any)
	hasMore, _ := first["has_more"].(bool)
	rev := vmToInt(first["transcript_revision"])
	seenID := map[string]bool{}
	seenKey := map[string]bool{}
	for _, e := range collected {
		if id, _ := e["message_id"].(string); id != "" {
			seenID[id] = true
		}
		seenKey[fmt.Sprintf("%v|%v|%v", e["seq"], e["ts_ms"], e["event_name"])] = true
	}
	pages := 1
	for hasMore && pages < maxPages {
		if ctx.Err() != nil {
			break
		}
		anchorSeq := 0
		for _, e := range collected {
			if s := vmToInt(e["seq"]); s > 0 && (anchorSeq == 0 || s < anchorSeq) {
				anchorSeq = s
			}
		}
		if anchorSeq <= 1 {
			break
		}
		win, _, wErr := VMHistoryWindowOnGW(ctx, gw, vmID, sessID, anchorSeq, 100, 0)
		if wErr != nil || win["ok"] != true {
			break
		}
		older, _ := win["events"].([]map[string]any)
		added := make([]map[string]any, 0, len(older))
		for _, e := range older {
			id, _ := e["message_id"].(string)
			k := fmt.Sprintf("%v|%v|%v", e["seq"], e["ts_ms"], e["event_name"])
			if (id != "" && seenID[id]) || seenKey[k] {
				continue
			}
			if id != "" {
				seenID[id] = true
			}
			seenKey[k] = true
			added = append(added, e)
		}
		if len(added) == 0 {
			hasMore = false
			break
		}
		collected = append(added, collected...)
		hasMore, _ = win["has_more"].(bool)
		pages++
	}
	return map[string]any{
		"ok":                  true,
		"vm_id":               vmID,
		"session_id":          sessID,
		"has_more":            hasMore,
		"pages":               pages,
		"transcript_revision": rev,
		"events":              collected,
	}, false, nil
}

func VMSessionOpOnGW(ctx context.Context, gw *NoiseGatewayClient, vmID, sessID, action, title string) (map[string]any, bool, error) {
	op := strings.ToLower(strings.TrimSpace(action))
	endpoint := "/api/session/" + op
	bodyMap := map[string]any{}
	switch op {
	case "start":
		endpoint = "/session/start"
		if vmUUIDRe.MatchString(sessID) {
			bodyMap["session_id"] = sessID
		} else {
			bodyMap["session_id"] = uuid.NewString()
		}
		if strings.TrimSpace(title) != "" {
			bodyMap["title"] = strings.TrimSpace(title)
		}
	case "rename":
		if !vmUUIDRe.MatchString(sessID) || strings.TrimSpace(title) == "" {
			return map[string]any{"ok": false, "error": "invalid session_id or title"}, false, fmt.Errorf("invalid args")
		}
		bodyMap["session_id"] = sessID
		bodyMap["title"] = strings.TrimSpace(title)
	case "pin", "unpin", "archive", "unarchive", "delete":
		if !vmUUIDRe.MatchString(sessID) {
			return map[string]any{"ok": false, "error": "invalid session_id"}, false, fmt.Errorf("invalid session_id")
		}
		bodyMap["session_id"] = sessID
	default:
		return map[string]any{"ok": false, "error": "unsupported session action: " + op}, false, fmt.Errorf("unsupported action")
	}
	reqBytes, _ := json.Marshal(bodyMap)
	hdrs := []NoiseHeader{
		{Name: "Accept", Value: "application/json"},
		{Name: "Content-Type", Value: "application/json"},
	}
	code, _, body, reqErr := gw.DoHTTP(ctx, "POST", endpoint, hdrs, reqBytes)
	if reqErr != nil {
		return nil, IsRetryableGWError(reqErr), reqErr
	}
	if code < 200 || code >= 300 {
		return map[string]any{
			"ok":          false,
			"vm_id":       vmID,
			"http_status": code,
			"error":       fmt.Sprintf("session/%s HTTP %d: %s", op, code, truncStr(strings.TrimSpace(string(body)), 240)),
		}, false, fmt.Errorf("session/%s HTTP %d", op, code)
	}
	return map[string]any{
		"ok":          true,
		"vm_id":       vmID,
		"session_id":  bodyMap["session_id"],
		"action":      op,
		"http_status": code,
		"result":      decodePeerJSONOrNil(body),
	}, false, nil
}

func VMChatOpOnGW(ctx context.Context, gw *NoiseGatewayClient, vmID, sessID, action, messageID string) (map[string]any, bool, error) {
	op := strings.ToLower(strings.TrimSpace(action))
	endpoint := ""
	bodyMap := map[string]any{}
	if vmUUIDRe.MatchString(sessID) {
		bodyMap["session_id"] = sessID
	}
	switch op {
	case "delete-turn":
		endpoint = "/api/chat/delete-turn"
		if strings.TrimSpace(messageID) == "" {
			return map[string]any{"ok": false, "error": "missing message_id"}, false, fmt.Errorf("missing message_id")
		}
		bodyMap["message_id"] = strings.TrimSpace(messageID)
	case "delete-message":
		endpoint = "/api/chat/delete-message"
		if strings.TrimSpace(messageID) == "" {
			return map[string]any{"ok": false, "error": "missing message_id"}, false, fmt.Errorf("missing message_id")
		}
		bodyMap["message_id"] = strings.TrimSpace(messageID)
	case "cancel":
		endpoint = "/chat/cancel"
	case "poke":
		endpoint = "/chat/poke"
	default:
		return map[string]any{"ok": false, "error": "unsupported chat action: " + op}, false, fmt.Errorf("unsupported chat action")
	}
	reqBytes, _ := json.Marshal(bodyMap)
	hdrs := []NoiseHeader{
		{Name: "Accept", Value: "application/json"},
		{Name: "Content-Type", Value: "application/json"},
	}
	code, _, body, reqErr := gw.DoHTTP(ctx, "POST", endpoint, hdrs, reqBytes)
	if reqErr != nil {
		return nil, IsRetryableGWError(reqErr), reqErr
	}
	if code < 200 || code >= 300 {
		return map[string]any{
			"ok":          false,
			"vm_id":       vmID,
			"http_status": code,
			"error":       fmt.Sprintf("chat/%s HTTP %d: %s", op, code, truncStr(strings.TrimSpace(string(body)), 240)),
		}, false, fmt.Errorf("chat/%s HTTP %d", op, code)
	}
	return map[string]any{
		"ok":          true,
		"vm_id":       vmID,
		"session_id":  sessID,
		"action":      op,
		"http_status": code,
		"result":      decodePeerJSONOrNil(body),
	}, false, nil
}

func VMChatSearchOnGW(ctx context.Context, gw *NoiseGatewayClient, vmID, query, sessID string, limit int) (map[string]any, bool, error) {
	qstr := strings.TrimSpace(query)
	if qstr == "" {
		return map[string]any{"ok": true, "vm_id": vmID, "results": []any{}}, false, nil
	}
	if limit <= 0 {
		limit = 30
	}
	q := url.Values{"query": {qstr}, "limit": {fmt.Sprintf("%d", limit)}}
	if vmUUIDRe.MatchString(sessID) {
		q.Set("session_id", sessID)
	} else {
		q.Set("all_sessions", "true")
	}
	code, _, body, reqErr := gw.DoHTTP(ctx, "GET", "/chat/search?"+q.Encode(), []NoiseHeader{{Name: "Accept", Value: "application/json"}}, nil)
	if reqErr != nil {
		return nil, IsRetryableGWError(reqErr), reqErr
	}
	if code < 200 || code >= 300 {
		return map[string]any{
			"ok":          false,
			"vm_id":       vmID,
			"http_status": code,
			"error":       fmt.Sprintf("chat/search HTTP %d: %s", code, truncStr(strings.TrimSpace(string(body)), 240)),
		}, false, fmt.Errorf("chat/search HTTP %d", code)
	}
	return map[string]any{
		"ok":     true,
		"vm_id":  vmID,
		"query":  qstr,
		"result": decodePeerJSONOrNil(body),
	}, false, nil
}

// VMUploadBytesOnGW uploads bytes to the VM workspace via POST /fs/upload.
// Note: 'path' field MUST appear before 'file' field (verified on live VM).
func VMUploadBytesOnGW(ctx context.Context, gw *NoiseGatewayClient, filename, mimeType string, data []byte) (string, error) {
	clean := vmSafeFileRe.ReplaceAllString(strings.TrimSpace(filepath.Base(filename)), "_")
	if clean == "" || clean == "." || clean == "_" {
		clean = "upload.bin"
	}
	mime := strings.TrimSpace(mimeType)
	if mime == "" {
		mime = "application/octet-stream"
	}
	targetPath := fmt.Sprintf("workspace/uploads/%s_%s", vmRandomHex(6), clean)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("path", targetPath); err != nil {
		return "", err
	}
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, clean))
	h.Set("Content-Type", mime)
	pw, err := mw.CreatePart(h)
	if err != nil {
		return "", err
	}
	if _, err := pw.Write(data); err != nil {
		return "", err
	}
	if err := mw.Close(); err != nil {
		return "", err
	}
	hdrs := []NoiseHeader{
		{Name: "Content-Type", Value: mw.FormDataContentType()},
		{Name: "Accept", Value: "application/json"},
	}
	code, _, respBody, reqErr := gw.DoHTTP(ctx, "POST", "/fs/upload", hdrs, body.Bytes())
	if reqErr != nil {
		return "", fmt.Errorf("upload %s: %w", clean, reqErr)
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("upload %s HTTP %d: %s", clean, code, truncStr(strings.TrimSpace(string(respBody)), 240))
	}
	remotePath := "/" + targetPath
	if parsed, ok := decodePeerJSONOrNil(respBody).(map[string]any); ok {
		if res, ok := parsed["result"].(map[string]any); ok {
			if p, ok := res["path"].(string); ok && strings.TrimSpace(p) != "" {
				remotePath = strings.TrimSpace(p)
			}
		}
	}
	return remotePath, nil
}

func PrependWorkspaceRefsPrompt(prompt string, workspaceRefs []string) string {
	var clean []string
	for _, wp := range workspaceRefs {
		if s := strings.TrimSpace(wp); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return prompt
	}
	var sb strings.Builder
	sb.WriteString("请先读取并使用以下工作区参考文件：\n")
	for _, wp := range clean {
		sb.WriteString("- " + wp + "\n")
	}
	sb.WriteString("\n")
	sb.WriteString(prompt)
	return sb.String()
}

func VMSendChatTurn(ctx context.Context, gw *NoiseGatewayClient, message, sessionID string) (userMsgID string, actualSessionID string, err error) {
	payload := map[string]any{"message": message}
	if vmUUIDRe.MatchString(sessionID) {
		payload["session_id"] = sessionID
	}
	reqBytes, _ := json.Marshal(payload)
	reqHdrs := []NoiseHeader{
		{Name: "Accept", Value: "application/json"},
		{Name: "Content-Type", Value: "application/json"},
		{Name: "Accept-Encoding", Value: "identity"},
	}
	code, _, body, reqErr := gw.DoHTTP(ctx, "POST", "/chat/stream", reqHdrs, reqBytes)
	if reqErr != nil {
		return "", "", fmt.Errorf("POST /chat/stream: %w", reqErr)
	}
	if code < 200 || code >= 300 {
		return "", "", fmt.Errorf("POST /chat/stream HTTP %d: %s", code, truncStr(strings.TrimSpace(string(body)), 240))
	}
	ack, ok := decodePeerJSONOrNil(body).(map[string]any)
	if !ok {
		return "", "", fmt.Errorf("invalid /chat/stream ack")
	}
	userMsgID, _ = ack["message_id"].(string)
	actualSessionID, _ = ack["session_id"].(string)
	userMsgID = strings.TrimSpace(userMsgID)
	actualSessionID = strings.TrimSpace(actualSessionID)
	if userMsgID == "" {
		return "", actualSessionID, fmt.Errorf("/chat/stream missing message_id")
	}
	return userMsgID, actualSessionID, nil
}

func VMFetchRawHistoryEvents(ctx context.Context, gw *NoiseGatewayClient, sessionID string, limit int) ([]map[string]any, error) {
	path := fmt.Sprintf("/api/chat/history?limit=%d", limit)
	if vmUUIDRe.MatchString(sessionID) {
		path = fmt.Sprintf("/api/chat/history?session_id=%s&limit=%d", url.QueryEscape(sessionID), limit)
	}
	code, _, body, err := gw.DoHTTP(ctx, "GET", path, []NoiseHeader{{Name: "Accept", Value: "application/json"}}, nil)
	if err != nil {
		return nil, err
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("history HTTP %d", code)
	}
	parsed, ok := decodePeerJSONOrNil(body).(map[string]any)
	if !ok {
		return nil, nil
	}
	res, ok := parsed["result"].(map[string]any)
	if !ok {
		return nil, nil
	}
	rawEvents, ok := res["chat_events"].([]any)
	if !ok {
		return nil, nil
	}
	out := make([]map[string]any, 0, len(rawEvents))
	for _, it := range rawEvents {
		if m, ok := it.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

// VMSubscribeThreadWakeup opens POST /chat/subscribe on the Noise Daemon service and invokes
// onWake whenever a non-empty push chunk arrives, letting callers wake up without tight polling.
func VMSubscribeThreadWakeup(ctx context.Context, gw *NoiseGatewayClient, sessionID string, onHead func(status int), onWake func()) error {
	if gw == nil {
		return errors.New("gateway is nil")
	}
	payload := map[string]any{}
	if strings.TrimSpace(sessionID) != "" {
		payload["kind"] = "thread"
		payload["session_id"] = strings.TrimSpace(sessionID)
	}
	subBody, _ := json.Marshal(payload)
	subHdrs := []NoiseHeader{
		{Name: "Accept", Value: "application/x-ndjson, text/event-stream, application/json"},
		{Name: "Content-Type", Value: "application/json"},
		{Name: "Accept-Encoding", Value: "identity"},
	}
	sc, _, err := gw.DoHTTPStreamWithHead(ctx, NoiseServiceDaemon, "POST", "/chat/subscribe", subHdrs, subBody, func(status int, _ []NoiseHeader) {
		if onHead != nil {
			onHead(status)
		}
	}, func(chunk []byte) error {
		if onWake != nil && len(bytes.TrimSpace(chunk)) > 0 {
			onWake()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if sc < 200 || sc >= 300 {
		return fmt.Errorf("chat/subscribe HTTP %d", sc)
	}
	return nil
}

func VMAssistantEventsAfterUser(events []map[string]any, userMsgID string) []map[string]any {
	userIdx := -1
	for i, ev := range events {
		if mid, _ := ev["message_id"].(string); mid == userMsgID {
			userIdx = i
		}
	}
	if userIdx < 0 {
		return nil
	}
	var out []map[string]any
	for i := userIdx + 1; i < len(events); i++ {
		if name, _ := events[i]["event_name"].(string); name == "message.assistant" {
			out = append(out, events[i])
		}
	}
	return out
}

func VMJoinAssistantText(events []map[string]any) string {
	var parts []string
	for _, ev := range events {
		if dt, ok := ev["display_text"].(string); ok && dt != "" {
			parts = append(parts, dt)
		}
	}
	return strings.Join(parts, "\n\n")
}

func VMAssistantTerminalState(last map[string]any) (status string, streaming bool) {
	if last == nil {
		return "", false
	}
	if p, ok := last["payload"].(map[string]any); ok {
		status, _ = p["status"].(string)
		if md, ok := p["metadata"].(map[string]any); ok {
			streaming, _ = md["streaming"].(bool)
		}
	}
	return strings.ToLower(strings.TrimSpace(status)), streaming
}

// ExtractSubscriptionSummary normalizes /hatch/subscription, preferring human-readable topup_row_value_label.
func ExtractSubscriptionSummary(sub map[string]any) map[string]any {
	out := map[string]any{
		"ok":                    true,
		"plan":                  "",
		"tier_code":             "",
		"percent_used":          nil,
		"resets_at":             nil,
		"quota_status":          "",
		"topup_balance":         nil,
		"topup_row_value_label": "",
		"usage_label":           "",
		"raw":                   sub,
	}
	if sub == nil {
		return out
	}
	if tier, ok := sub["tier"].(map[string]any); ok && tier != nil {
		if name, ok := tier["name"].(string); ok {
			out["plan"] = name
		}
		if code, ok := tier["tier_code"].(string); ok {
			out["tier_code"] = code
		}
	}
	if usage, ok := sub["usage"].(map[string]any); ok && usage != nil {
		if v, exists := usage["percent_used"]; exists {
			out["percent_used"] = v
		}
		if v, exists := usage["resets_at"]; exists {
			out["resets_at"] = v
		}
		if qs, ok := usage["quota_status"].(string); ok {
			out["quota_status"] = qs
		}
		for _, k := range []string{"usage_label", "label", "summary", "remaining_label", "row_value_label"} {
			if s, ok := usage[k].(string); ok && strings.TrimSpace(s) != "" {
				out["usage_label"] = strings.TrimSpace(s)
				break
			}
		}
	}
	if tb, exists := sub["topup_balance"]; exists {
		out["topup_balance"] = tb
	}
	if lbl, ok := sub["topup_row_value_label"].(string); ok && strings.TrimSpace(lbl) != "" {
		out["topup_row_value_label"] = strings.TrimSpace(lbl)
	}
	return out
}

// VMConnOptions configures how OpenAccountVMSession dials an account's Noise VM gateway.
// Protocol defaults to "windows" (ephemeral copy; NEVER mutates locked iOS DeviceInfoJSON/Platform/node_id).
type VMConnOptions struct {
	Protocol             string // "windows" (default) | "auto" (account original) | "ios"
	AllowFallbackProxy   bool
	TimeoutSec           int
	SkipStartupTelemetry bool
	SkipProxyURIs        *sync.Map
	LogFn                func(string)
}

func (e *Engine) mergeRefreshedTokensToAccount(acc *store.AccountRecord, origSess MobileSession, mc *StefiMobileClient, vmID string) {
	if acc == nil || mc == nil {
		return
	}
	origDev := acc.DeviceInfoJSON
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
	if ms := MarshalMobileSession(merged); ms != "" {
		acc.MobileSession = ms
	}
	acc.DeviceInfoJSON = origDev
	if vmID != "" && strings.TrimSpace(acc.VMID) == "" {
		acc.VMID = vmID
	}
	if e != nil && e.Store != nil {
		_, _ = e.Store.UpsertAccount(acc)
	}
}

func (e *Engine) resolveVMProxyCandidates(acc *store.AccountRecord, allowFallback bool) ([]string, bool, error) {
	cands, origErr := e.ResolveStrictOriginalProxy(acc)
	useOrig := true
	if allowFallback {
		if origErr != nil {
			cands = nil
		}
		if e != nil && e.Store != nil {
			cc := strings.TrimSpace(acc.ActivationCountry)
			if cc == "" {
				cc = strings.TrimSpace(acc.RegisterCountry)
			}
			allAct, _ := e.Store.ListProxies(store.TierActivationOnly)
			var same, other []string
			seen := map[string]bool{}
			for _, u := range cands {
				seen[u] = true
			}
			for _, p := range allAct {
				u := strings.TrimSpace(p.URI)
				if u == "" || seen[u] {
					continue
				}
				seen[u] = true
				if cc != "" && strings.EqualFold(strings.TrimSpace(p.CountryCode), cc) {
					same = append(same, u)
				} else {
					other = append(other, u)
				}
			}
			cands = append(cands, same...)
			cands = append(cands, other...)
		}
		if len(cands) > 0 {
			useOrig = false
		}
	}
	if len(cands) == 0 {
		if origErr != nil {
			return nil, useOrig, origErr
		}
		return nil, useOrig, fmt.Errorf("账号缺少可用代理")
	}
	return cands, useOrig, nil
}

// OpenAccountMobileClient opens an authenticated StefiMobileClient for acc without mutating its locked DeviceProfile.
// Default protocol is "windows" (ephemeral Windows copy).
func (e *Engine) OpenAccountMobileClient(ctx context.Context, acc *store.AccountRecord, opts VMConnOptions) (*StefiMobileClient, MobileSession, string, string, error) {
	if acc == nil {
		return nil, MobileSession{}, "", "", fmt.Errorf("account is nil")
	}
	mobSess, hasMob := e.resolveMobileSessionAndDevice(acc)
	if !hasMob || mobSess == nil {
		return nil, MobileSession{}, "", "", fmt.Errorf("账号缺少原生 mobile_session")
	}
	origSess := *mobSess
	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if proto == "" {
		proto = ClientModeWindows
	}
	effSess := origSess
	if proto == ClientModeWindows || proto == "win" {
		effSess.Platform = ClientModeWindows
		effSess.Device = nil
	} else if proto == ClientModeIOS {
		effSess.Platform = ClientModeIOS
	}
	tSec := opts.TimeoutSec
	if tSec <= 0 {
		tSec = 35
	}
	cands, checkOrigIP, pErr := e.resolveVMProxyCandidates(acc, opts.AllowFallbackProxy)
	if pErr != nil {
		return nil, origSess, "", "", pErr
	}
	var lastErr error
	for _, uri := range cands {
		if ctx.Err() != nil {
			return nil, origSess, "", "", ctx.Err()
		}
		if opts.SkipProxyURIs != nil {
			if _, bad := opts.SkipProxyURIs.Load(uri); bad {
				lastErr = fmt.Errorf("跳过已失效代理 %s", mproxy.MaskProxyDisplay(uri))
				continue
			}
		}
		mc, err := NewStefiMobileClientFromSession(ctx, effSess, uri, "", "auto", tSec)
		if err != nil {
			lastErr = err
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, err.Error())
			}
			continue
		}
		ipInfo, ipErr := mc.InspectExitIP(ctx)
		if ipErr != nil {
			lastErr = ipErr
			mc.Close()
			if opts.SkipProxyURIs != nil {
				opts.SkipProxyURIs.Store(uri, ipErr.Error())
			}
			continue
		}
		e.recordExitIPGeo(ipInfo)
		if checkOrigIP && !MatchesAccountOriginalIP(acc, ipInfo.IP) {
			lastErr = fmt.Errorf("原代理出口IP漂移 (%s -> %s)", expectedAccountOriginalIP(acc), ipInfo.IP)
			mc.Close()
			continue
		}
		_ = ResolveOrCreateNodeID(acc, mc)
		return mc, origSess, uri, ipInfo.IP, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("代理全部连接失败")
	}
	return nil, origSess, "", "", lastErr
}

func isTransientNoiseWSStatusError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "websocket dial") {
		return false
	}
	return strings.Contains(low, "http 502") || strings.Contains(low, "http 503") || strings.Contains(low, "http 504")
}

func buildVMNoiseDialOpts(mc *StefiMobileClient, vmInfo *VMInfo, uri string) NoiseDialOptions {
	dialOpts := BuildNoiseDialOptions(mc, vmInfo, uri)
	if strings.EqualFold(mc.Platform, ClientModeWindows) {
		if dialOpts.AppID == "" {
			dialOpts.AppID = GatewayNodeAppID
		}
		if dialOpts.AppVersion == "" {
			dialOpts.AppVersion = WindowsBuildVersion
		}
		dialOpts.OmitSubprotocol = true
		dialOpts.OmitUserAgent = true
	}
	return dialOpts
}

// OpenAccountVMSession opens an authenticated mobile client + Noise VM gateway using ephemeral Windows mode by default.
func (e *Engine) OpenAccountVMSession(ctx context.Context, acc *store.AccountRecord, opts VMConnOptions) (*StefiMobileClient, *VMInfo, *NoiseGatewayClient, string, string, error) {
	mc, origSess, uri, exitIP, err := e.OpenAccountMobileClient(ctx, acc, opts)
	if err != nil {
		return nil, nil, nil, "", "", err
	}
	vmInfo, vmErr := ResolveAndWakeVM(ctx, mc)
	refreshed := false
	if vmErr != nil {
		low := strings.ToLower(vmErr.Error())
		if strings.Contains(low, "401") || strings.Contains(low, "unauth") || strings.Contains(low, "invalid") || strings.Contains(low, "expired") || strings.Contains(low, "session") {
			if ref, _, rErr := mc.EnsureFreshMobileSession(opts.LogFn); ref && rErr == nil {
				refreshed = true
				vmInfo, vmErr = ResolveAndWakeVM(ctx, mc)
			}
		}
	}
	if vmErr != nil {
		mc.Close()
		return nil, nil, nil, uri, exitIP, vmErr
	}
	if refreshed || (vmInfo.VMID != "" && strings.TrimSpace(acc.VMID) == "") {
		e.mergeRefreshedTokensToAccount(acc, origSess, mc, vmInfo.VMID)
	}

	isWin := strings.EqualFold(mc.Platform, ClientModeWindows)
	embedSessionID := ""
	embedPageLoadMs := int64(0)
	var (
		chandraDone chan struct{}
		webCancel   context.CancelFunc
		webDone     chan struct{}
	)
	if isWin && !opts.SkipStartupTelemetry {
		embedSessionID = uuid.NewString()
		embedPageLoadMs = time.Now().UnixMilli()
		if strings.TrimSpace(mc.AccessToken) != "" {
			chandraDone = make(chan struct{})
			uidInt := parseUIDInt64(mc)
			go func() {
				defer close(chandraDone)
				_, _ = mc.SendChandraEvent("hatch_page_load", "app_root", "page_load", "app_load", WindowsWebViewUA, embedSessionID, uidInt)
			}()
		}
		if HasWebSessionCookies(acc.Cookies) {
			webCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
			if wc, wcErr := mc.CompanionWebClient(webCtx); wcErr == nil && wc != nil {
				webCancel = cancel
				webDone = make(chan struct{})
				ckCopy := acc.Cookies
				vmIDCopy := vmInfo.VMID
				go func() {
					defer close(webDone)
					defer cancel()
					defer wc.Close()
					wc.LoadCookiesHeader(ckCopy)
					_ = wc.RunWindowsEmbedBootstrap(embedSessionID, vmIDCopy, embedPageLoadMs, nil)
				}()
			} else {
				cancel()
			}
		}
	}
	waitChandra := func() {
		if chandraDone != nil {
			<-chandraDone
			chandraDone = nil
		}
	}
	cancelWeb := func() {
		if webCancel != nil {
			webCancel()
			webCancel = nil
		}
		if webDone != nil {
			<-webDone
			webDone = nil
		}
	}

	var gw *NoiseGatewayClient
	var gwErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			// Ensure Chandra goroutine is done before calling mc.FetchVMs() (race-free).
			waitChandra()
			// Cold SUSPENDED VMs can return HTTP 502 on Noise ingress right after wake; wait and refresh VM info.
			wait := time.Duration(attempt) * 4 * time.Second
			select {
			case <-ctx.Done():
				cancelWeb()
				mc.Close()
				return nil, nil, nil, uri, exitIP, ctx.Err()
			case <-time.After(wait):
			}
			if vms2, err2 := mc.FetchVMs(); err2 == nil {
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
		}
		dialOpts := buildVMNoiseDialOpts(mc, vmInfo, uri)
		gw, gwErr = DialNoiseGatewayWithOptions(ctx, dialOpts)
		if gwErr == nil || !isTransientNoiseWSStatusError(gwErr) {
			break
		}
		// On first HTTP 502/503/504, probe checkpoint/status (~1s) before sleeping/retrying dead VMs.
		if attempt == 0 {
			waitChandra()
			if cpDeadErr := probeCheckpointDeadFast(mc); cpDeadErr != nil {
				gwErr = fmt.Errorf("%w (%v)", cpDeadErr, gwErr)
				break
			}
		}
	}
	waitChandra()
	if gwErr != nil {
		cancelWeb()
		mc.Close()
		return nil, nil, nil, uri, exitIP, gwErr
	}
	if isWin && !opts.SkipStartupTelemetry {
		_, _ = sendNoisePresencePing(ctx, gw, mc, vmInfo)
	}
	if webDone != nil {
		select {
		case <-webDone:
			webDone = nil
			if webCancel != nil {
				webCancel()
				webCancel = nil
			}
		case <-time.After(1200 * time.Millisecond):
			cancelWeb()
		case <-ctx.Done():
			cancelWeb()
		}
	}
	return mc, vmInfo, gw, uri, exitIP, nil
}

// PooledVMConn represents a reusable authenticated Noise VM session for one account.
type PooledVMConn struct {
	Key          string
	Account      int64
	Protocol     string
	Fallback     bool
	ProxyURI     string
	ExitIP       string
	MC           *StefiMobileClient
	VM           *VMInfo
	GW           *NoiseGatewayClient
	LastUsed     time.Time
	lastUsedUnix atomic.Int64
	inUse        atomic.Int32
	MCMu         sync.Mutex
	ReqMu        sync.Mutex
}

func (c *PooledVMConn) Acquire() {
	if c == nil {
		return
	}
	c.inUse.Add(1)
	c.Touch()
}

func (c *PooledVMConn) Release() {
	if c == nil {
		return
	}
	c.Touch()
	if c.inUse.Add(-1) < 0 {
		c.inUse.Store(0)
	}
}

func (c *PooledVMConn) InUseCount() int32 {
	if c == nil {
		return 0
	}
	return c.inUse.Load()
}

func (c *PooledVMConn) Touch() {
	if c == nil {
		return
	}
	c.lastUsedUnix.Store(time.Now().UnixNano())
}

func (c *PooledVMConn) LastUsedTime() time.Time {
	if c == nil {
		return time.Time{}
	}
	if ns := c.lastUsedUnix.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return c.LastUsed
}

func (c *PooledVMConn) Close() {
	if c == nil {
		return
	}
	if c.GW != nil {
		_ = c.GW.Close()
	}
	if c.MC != nil {
		c.MC.Close()
	}
}

type vmDialCall struct {
	done chan struct{}
	conn *PooledVMConn
	err  error
}

// VMConnPool caches up to maxConns live Noise VM connections with idle TTL reaping and per-key singleflight.
type VMConnPool struct {
	mu       sync.Mutex
	conns    map[string]*PooledVMConn
	inflight map[string]*vmDialCall
	idleTTL  time.Duration
	maxConns int
	dialFn   func(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions) (*PooledVMConn, error)
}

func NewVMConnPool(idleTTL time.Duration, maxConns int) *VMConnPool {
	if idleTTL <= 0 {
		idleTTL = 3 * time.Minute
	}
	if maxConns <= 0 {
		maxConns = 6
	}
	return &VMConnPool{
		conns:    map[string]*PooledVMConn{},
		inflight: map[string]*vmDialCall{},
		idleTTL:  idleTTL,
		maxConns: maxConns,
	}
}

func vmPoolKey(accID int64, proto string, allowFallback bool) string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" {
		p = ClientModeWindows
	}
	fb := "0"
	if allowFallback {
		fb = "1"
	}
	return fmt.Sprintf("%d|%s|%s", accID, p, fb)
}

func (p *VMConnPool) ReapIdle() {
	if p == nil {
		return
	}
	now := time.Now()
	var stale []*PooledVMConn
	p.mu.Lock()
	for k, c := range p.conns {
		if c.InUseCount() > 0 {
			continue
		}
		if now.Sub(c.LastUsedTime()) > p.idleTTL {
			stale = append(stale, c)
			delete(p.conns, k)
		}
	}
	p.mu.Unlock()
	for _, c := range stale {
		c.Close()
	}
}

// GetExisting returns a live cached connection without dialing, dropping closed gateways if found.
func (p *VMConnPool) GetExisting(accID int64, proto string, allowFallback bool) *PooledVMConn {
	if p == nil {
		return nil
	}
	key := vmPoolKey(accID, proto, allowFallback)
	var stale *PooledVMConn
	p.mu.Lock()
	c, ok := p.conns[key]
	if ok && c != nil {
		if c.GW != nil && c.GW.IsClosed() {
			stale = c
			delete(p.conns, key)
			c = nil
		} else {
			c.Touch()
		}
	}
	p.mu.Unlock()
	if stale != nil {
		stale.Close()
	}
	return c
}

func (p *VMConnPool) EvictAccount(accID int64) {
	if p == nil {
		return
	}
	prefix := fmt.Sprintf("%d|", accID)
	var stale []*PooledVMConn
	p.mu.Lock()
	for k, c := range p.conns {
		if strings.HasPrefix(k, prefix) {
			stale = append(stale, c)
			delete(p.conns, k)
		}
	}
	p.mu.Unlock()
	for _, c := range stale {
		c.Close()
	}
}

func (p *VMConnPool) EvictKey(key string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	c, ok := p.conns[key]
	if ok {
		delete(p.conns, key)
	}
	p.mu.Unlock()
	if ok && c != nil {
		c.Close()
	}
}

func (p *VMConnPool) CloseAll() {
	if p == nil {
		return
	}
	p.mu.Lock()
	stale := make([]*PooledVMConn, 0, len(p.conns))
	for k, c := range p.conns {
		stale = append(stale, c)
		delete(p.conns, k)
	}
	p.mu.Unlock()
	for _, c := range stale {
		c.Close()
	}
}

func (p *VMConnPool) GetOrOpen(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions, forceNew bool) (*PooledVMConn, error) {
	p.ReapIdle()
	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if proto == "" {
		proto = ClientModeWindows
	}
	key := vmPoolKey(acc.ID, proto, opts.AllowFallbackProxy)

	for attempt := 0; attempt < 2; attempt++ {
		var (
			stale     *PooledVMConn
			waitCall  *vmDialCall
			leadCall  *vmDialCall
			dialFnRef func(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions) (*PooledVMConn, error)
		)
		p.mu.Lock()
		if p.inflight == nil {
			p.inflight = map[string]*vmDialCall{}
		}
		if !forceNew {
			if c, ok := p.conns[key]; ok && c != nil {
				if c.GW != nil && c.GW.IsClosed() {
					stale = c
					delete(p.conns, key)
				} else {
					c.Touch()
					p.mu.Unlock()
					return c, nil
				}
			}
			if call, ok := p.inflight[key]; ok {
				waitCall = call
				p.mu.Unlock()
			} else {
				leadCall = &vmDialCall{done: make(chan struct{})}
				p.inflight[key] = leadCall
				dialFnRef = p.dialFn
				p.mu.Unlock()
			}
		} else {
			if prev, ok := p.conns[key]; ok && prev != nil {
				stale = prev
				delete(p.conns, key)
			}
			leadCall = &vmDialCall{done: make(chan struct{})}
			p.inflight[key] = leadCall
			dialFnRef = p.dialFn
			p.mu.Unlock()
		}

		if stale != nil {
			stale.Close()
		}
		if waitCall != nil {
			select {
			case <-waitCall.done:
				if waitCall.err == nil && waitCall.conn != nil {
					waitCall.conn.Touch()
					return waitCall.conn, nil
				}
				if waitCall.err != nil && errors.Is(waitCall.err, context.Canceled) && ctx.Err() == nil && attempt == 0 {
					continue
				}
				return nil, waitCall.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		var (
			conn *PooledVMConn
			err  error
		)
		func() {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("vm dial panic: %v", r)
				}
				var evicted []*PooledVMConn
				p.mu.Lock()
				if cur, ok := p.inflight[key]; ok && cur == leadCall {
					delete(p.inflight, key)
				}
				if err == nil && conn != nil {
					if prev, ok := p.conns[key]; ok && prev != nil && prev != conn {
						evicted = append(evicted, prev)
					} else if !ok {
						for len(p.conns) >= p.maxConns {
							oldestKey := ""
							var oldestTime time.Time
							for k, c := range p.conns {
								if c.InUseCount() > 0 {
									continue
								}
								t := c.LastUsedTime()
								if oldestKey == "" || t.Before(oldestTime) {
									oldestKey = k
									oldestTime = t
								}
							}
							if oldestKey == "" {
								break
							}
							evicted = append(evicted, p.conns[oldestKey])
							delete(p.conns, oldestKey)
						}
					}
					p.conns[key] = conn
				}
				leadCall.conn = conn
				leadCall.err = err
				close(leadCall.done)
				p.mu.Unlock()
				for _, c := range evicted {
					c.Close()
				}
			}()

			if dialFnRef != nil {
				conn, err = dialFnRef(ctx, eng, acc, opts)
				if err == nil && conn != nil {
					if conn.Key == "" {
						conn.Key = key
					}
					if conn.Account == 0 {
						conn.Account = acc.ID
					}
					if conn.Protocol == "" {
						conn.Protocol = proto
					}
					if conn.LastUsed.IsZero() {
						conn.LastUsed = time.Now()
					}
					conn.Touch()
				}
				return
			}
			mc, vmInfo, gw, uri, exitIP, openErr := eng.OpenAccountVMSession(ctx, acc, opts)
			if openErr != nil {
				err = openErr
				return
			}
			// Detach the pooled mobile client from the opening request's context so subsequent
			// callers reusing c.MC (e.g. /api/vm/quota) don't fail with context.Canceled.
			if mc != nil {
				mc.SetContext(context.Background())
			}
			now := time.Now()
			conn = &PooledVMConn{
				Key:      key,
				Account:  acc.ID,
				Protocol: proto,
				Fallback: opts.AllowFallbackProxy,
				ProxyURI: uri,
				ExitIP:   exitIP,
				MC:       mc,
				VM:       vmInfo,
				GW:       gw,
				LastUsed: now,
			}
			conn.Touch()
		}()
		return conn, err
	}
	return nil, context.Canceled
}

// DoWithReconnect runs fn against a pooled VM connection, reconnecting once if the gateway drops.
func (p *VMConnPool) DoWithReconnect(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions, fn func(c *PooledVMConn) (map[string]any, bool, error)) (map[string]any, error) {
	c, err := p.GetOrOpen(ctx, eng, acc, opts, false)
	if err != nil {
		return nil, err
	}
	c.Acquire()
	c.ReqMu.Lock()
	vmID := ""
	if c.VM != nil {
		vmID = c.VM.VMID
	}
	out, retry, fnErr := fn(c)
	c.ReqMu.Unlock()
	c.Release()
	if !retry {
		if fnErr != nil && out == nil {
			return map[string]any{"ok": false, "vm_id": vmID, "error": fnErr.Error()}, fnErr
		}
		return out, nil
	}
	p.EvictKey(c.Key)
	c2, err2 := p.GetOrOpen(ctx, eng, acc, opts, true)
	if err2 != nil {
		return nil, err2
	}
	c2.Acquire()
	c2.ReqMu.Lock()
	out2, _, fnErr2 := fn(c2)
	c2.ReqMu.Unlock()
	c2.Release()
	if fnErr2 != nil && out2 == nil {
		return nil, fnErr2
	}
	return out2, nil
}

// DoConcurrentWithReconnect runs fn without holding c.ReqMu (safe for multiplexed Noise streams)
// and reconnects once if the gateway drops.
func (p *VMConnPool) DoConcurrentWithReconnect(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions, fn func(c *PooledVMConn) (map[string]any, bool, error)) (map[string]any, error) {
	c, err := p.GetOrOpen(ctx, eng, acc, opts, false)
	if err != nil {
		return nil, err
	}
	c.Acquire()
	vmID := ""
	if c.VM != nil {
		vmID = c.VM.VMID
	}
	out, retry, fnErr := fn(c)
	c.Release()
	if !retry {
		if fnErr != nil && out == nil {
			return map[string]any{"ok": false, "vm_id": vmID, "error": fnErr.Error()}, fnErr
		}
		return out, nil
	}
	p.EvictKey(c.Key)
	c2, err2 := p.GetOrOpen(ctx, eng, acc, opts, true)
	if err2 != nil {
		return nil, err2
	}
	c2.Acquire()
	out2, _, fnErr2 := fn(c2)
	c2.Release()
	if fnErr2 != nil && out2 == nil {
		return nil, fnErr2
	}
	return out2, nil
}
