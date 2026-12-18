package mail

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

type TranslateResult struct {
	SubjectZH      string `json:"subject_zh"`
	TextZH         string `json:"text_zh"`
	DetectedLang   string `json:"detected_lang"`
	Provider       string `json:"provider"`
	AlreadyChinese bool   `json:"already_chinese"`
	Cached         bool   `json:"cached"`
}

type translateConfig struct {
	googleGtxURL     string
	googleClients5   string
	myMemoryURL      string
	httpClient       *http.Client
	disableCacheRead bool
}

var defaultTranslateHTTPClient = &http.Client{Timeout: 10 * time.Second}

func defaultTranslateConfig() translateConfig {
	return translateConfig{
		googleGtxURL:   "https://translate.googleapis.com/translate_a/single",
		googleClients5: "https://clients5.google.com/translate_a/t",
		myMemoryURL:    "https://api.mymemory.translated.net/get",
		httpClient:     defaultTranslateHTTPClient,
	}
}

type translateCacheEntry struct {
	res       TranslateResult
	createdAt time.Time
	expiresAt time.Time
}

var (
	translateCacheMu  sync.Mutex
	translateCacheMap = map[string]translateCacheEntry{}
)

const (
	translateCacheMaxEntries = 64
	translateCacheTTL        = 30 * time.Minute
	translateMaxSubjectRunes = 400
	translateMaxTextRunes    = 6000
	translateBrowserUA       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
)

func isPredominantlyChinese(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return true
	}
	var hanCount, letterCount int
	for _, r := range trimmed {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana) {
			return false
		}
		if unicode.Is(unicode.Han, r) {
			hanCount++
		}
		if unicode.IsLetter(r) {
			letterCount++
		}
	}
	if letterCount == 0 {
		return true
	}
	if hanCount == letterCount {
		return true
	}
	return hanCount >= 4 && float64(hanCount)/float64(letterCount) >= 0.65
}

func truncateRunes(s string, maxRunes int) (string, bool) {
	if maxRunes <= 0 || s == "" {
		return s, false
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i], true
		}
		n++
	}
	return s, false
}

func splitTextForTranslate(text string, maxRunes int) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if len([]rune(text)) <= maxRunes {
		return []string{text}
	}
	lines := strings.Split(text, "\n")
	var chunks []string
	var cur strings.Builder
	curRunes := 0

	flush := func() {
		if cur.Len() > 0 {
			chunks = append(chunks, cur.String())
			cur.Reset()
			curRunes = 0
		}
	}

	for _, ln := range lines {
		lnRunes := len([]rune(ln))
		if lnRunes > maxRunes {
			flush()
			runes := []rune(ln)
			for i := 0; i < len(runes); i += maxRunes {
				end := i + maxRunes
				if end > len(runes) {
					end = len(runes)
				}
				chunks = append(chunks, string(runes[i:end]))
			}
			continue
		}
		addCost := lnRunes
		if cur.Len() > 0 {
			addCost++
		}
		if curRunes+addCost > maxRunes {
			flush()
		}
		if cur.Len() > 0 {
			cur.WriteByte('\n')
			curRunes++
		}
		cur.WriteString(ln)
		curRunes += lnRunes
	}
	flush()
	if len(chunks) == 0 {
		return []string{text}
	}
	return chunks
}

func makeTranslateCacheKey(subject, text string) string {
	sum := sha256.Sum256([]byte(subject + "\x00" + text))
	return hex.EncodeToString(sum[:])
}

func getCachedTranslation(key string) (TranslateResult, bool) {
	now := time.Now()
	translateCacheMu.Lock()
	defer translateCacheMu.Unlock()
	ent, ok := translateCacheMap[key]
	if !ok {
		return TranslateResult{}, false
	}
	if now.After(ent.expiresAt) {
		delete(translateCacheMap, key)
		return TranslateResult{}, false
	}
	out := ent.res
	out.Cached = true
	return out, true
}

func putCachedTranslation(key string, res TranslateResult) {
	now := time.Now()
	translateCacheMu.Lock()
	defer translateCacheMu.Unlock()
	for k, v := range translateCacheMap {
		if now.After(v.expiresAt) {
			delete(translateCacheMap, k)
		}
	}
	for len(translateCacheMap) >= translateCacheMaxEntries {
		var oldestK string
		var oldestT time.Time
		for k, v := range translateCacheMap {
			if oldestK == "" || v.createdAt.Before(oldestT) {
				oldestK = k
				oldestT = v.createdAt
			}
		}
		if oldestK == "" {
			break
		}
		delete(translateCacheMap, oldestK)
	}
	stored := res
	stored.Cached = false
	translateCacheMap[key] = translateCacheEntry{
		res:       stored,
		createdAt: now,
		expiresAt: now.Add(translateCacheTTL),
	}
}

func translateSingleGoogleGtx(ctx context.Context, client *http.Client, baseURL, q string) (string, string, error) {
	params := url.Values{}
	params.Set("client", "gtx")
	params.Set("sl", "auto")
	params.Set("tl", "zh-CN")
	params.Set("dt", "t")
	params.Set("q", q)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL, strings.NewReader(params.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", translateBrowserUA)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("google-gtx HTTP %d", resp.StatusCode)
	}
	var raw []any
	if err := json.Unmarshal(body, &raw); err != nil || len(raw) == 0 {
		return "", "", fmt.Errorf("google-gtx decode failed")
	}
	segs, ok := raw[0].([]any)
	if !ok {
		return "", "", fmt.Errorf("google-gtx empty segments")
	}
	var sb strings.Builder
	for _, item := range segs {
		pair, ok := item.([]any)
		if ok && len(pair) > 0 {
			if piece, ok2 := pair[0].(string); ok2 {
				sb.WriteString(piece)
			}
		}
	}
	lang := ""
	if len(raw) > 2 {
		lang, _ = raw[2].(string)
	}
	out := sb.String()
	if strings.TrimSpace(out) == "" && strings.TrimSpace(q) != "" {
		return "", "", fmt.Errorf("google-gtx empty output")
	}
	return out, lang, nil
}

func translateSingleGoogleClients5(ctx context.Context, client *http.Client, baseURL, q string) (string, string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", "", err
	}
	params := url.Values{}
	params.Set("client", "dict-chrome-ex")
	params.Set("sl", "auto")
	params.Set("tl", "zh-CN")
	params.Set("q", q)
	u.RawQuery = params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", translateBrowserUA)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("google-clients5 HTTP %d", resp.StatusCode)
	}
	var arrAny []any
	if err := json.Unmarshal(body, &arrAny); err != nil || len(arrAny) == 0 {
		return "", "", fmt.Errorf("google-clients5 decode failed")
	}
	var sb strings.Builder
	lang := ""
	for _, it := range arrAny {
		switch v := it.(type) {
		case []any:
			if len(v) > 0 {
				if txt, ok := v[0].(string); ok {
					sb.WriteString(txt)
				}
			}
			if lang == "" && len(v) > 1 {
				lang, _ = v[1].(string)
			}
		case string:
			sb.WriteString(v)
		}
	}
	out := sb.String()
	if strings.TrimSpace(out) == "" && strings.TrimSpace(q) != "" {
		return "", "", fmt.Errorf("google-clients5 empty output")
	}
	return out, lang, nil
}

func translateSingleMyMemory(ctx context.Context, client *http.Client, baseURL, q string) (string, string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", "", err
	}
	params := url.Values{}
	params.Set("q", q)
	params.Set("langpair", "Autodetect|zh-CN")
	u.RawQuery = params.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", translateBrowserUA)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("mymemory HTTP %d", resp.StatusCode)
	}
	var payload struct {
		ResponseStatus any `json:"responseStatus"`
		ResponseData   struct {
			TranslatedText          string `json:"translatedText"`
			DetectedSourceLanguage string `json:"detectedSourceLanguage"`
		} `json:"responseData"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", "", fmt.Errorf("mymemory decode failed")
	}
	if codeStr := fmt.Sprintf("%v", payload.ResponseStatus); codeStr != "200" && codeStr != "200.0" {
		return "", "", fmt.Errorf("mymemory status=%s", codeStr)
	}
	out := payload.ResponseData.TranslatedText
	if strings.TrimSpace(out) == "" || strings.Contains(strings.ToUpper(out), "MYMEMORY WARNING") {
		return "", "", fmt.Errorf("mymemory quota/empty warning")
	}
	return out, payload.ResponseData.DetectedSourceLanguage, nil
}

func splitTextForTranslateBytes(text string, maxRunes, maxUTF8Bytes int) []string {
	chunks := splitTextForTranslate(text, maxRunes)
	if maxUTF8Bytes <= 0 {
		return chunks
	}
	var out []string
	for _, ch := range chunks {
		if len(ch) <= maxUTF8Bytes {
			out = append(out, ch)
			continue
		}
		var cur strings.Builder
		for _, r := range ch {
			rl := len(string(r))
			if cur.Len() > 0 && cur.Len()+rl > maxUTF8Bytes {
				out = append(out, cur.String())
				cur.Reset()
			}
			cur.WriteRune(r)
		}
		if cur.Len() > 0 {
			out = append(out, cur.String())
		}
	}
	return out
}

func translateChunksWith(ctx context.Context, text string, maxRunes, maxUTF8Bytes int, fn func(context.Context, string) (string, string, error)) (string, string, error) {
	chunks := splitTextForTranslateBytes(text, maxRunes, maxUTF8Bytes)
	var outParts []string
	lang := ""
	for _, ch := range chunks {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		if strings.TrimSpace(ch) == "" {
			outParts = append(outParts, ch)
			continue
		}
		tr, l, err := fn(ctx, ch)
		if err != nil {
			return "", "", err
		}
		if lang == "" && l != "" {
			lang = l
		}
		outParts = append(outParts, tr)
	}
	return strings.Join(outParts, "\n"), lang, nil
}

// TranslateToChinese translates email subject & plain text body to Simplified Chinese
// using a bounded in-memory cache and a 3-provider fallback chain, skipping already-Chinese inputs.
func TranslateToChinese(ctx context.Context, subject, text string) (*TranslateResult, error) {
	return translateToChineseWithConfig(ctx, subject, text, defaultTranslateConfig())
}

func translateToChineseWithConfig(ctx context.Context, subject, text string, cfg translateConfig) (*TranslateResult, error) {
	subjTrim := strings.TrimSpace(subject)
	textTrim := strings.TrimSpace(text)
	if subjTrim == "" && textTrim == "" {
		return nil, fmt.Errorf("待翻译邮件内容为空")
	}
	subjCap, _ := truncateRunes(subjTrim, translateMaxSubjectRunes)
	textCap, textTrunc := truncateRunes(strings.ReplaceAll(text, "\r\n", "\n"), translateMaxTextRunes)

	subjIsZH := isPredominantlyChinese(subjCap)
	textIsZH := isPredominantlyChinese(textCap)
	if subjIsZH && textIsZH {
		return &TranslateResult{
			SubjectZH:      subjCap,
			TextZH:         textCap,
			DetectedLang:   "zh-CN",
			Provider:       "local-skip",
			AlreadyChinese: true,
		}, nil
	}

	cacheKey := makeTranslateCacheKey(subjCap, textCap)
	if !cfg.disableCacheRead {
		if hit, ok := getCachedTranslation(cacheKey); ok {
			return &hit, nil
		}
	}

	client := cfg.httpClient
	if client == nil {
		client = defaultTranslateHTTPClient
	}

	type providerSpec struct {
		name     string
		maxChunk int
		maxBytes int
		baseURL  string
		fn       func(context.Context, *http.Client, string, string) (string, string, error)
	}
	providers := []providerSpec{
		{name: "google-gtx", maxChunk: 1200, maxBytes: 0, baseURL: cfg.googleGtxURL, fn: translateSingleGoogleGtx},
		{name: "google-clients5", maxChunk: 450, maxBytes: 1200, baseURL: cfg.googleClients5, fn: translateSingleGoogleClients5},
		{name: "mymemory", maxChunk: 320, maxBytes: 450, baseURL: cfg.myMemoryURL, fn: translateSingleMyMemory},
	}

	var lastErr error
	for _, p := range providers {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		if strings.TrimSpace(p.baseURL) == "" {
			continue
		}
		subjOut := subjCap
		textOut := textCap
		langOut := ""

		var err error
		if subjCap != "" && !subjIsZH {
			subjOut, langOut, err = translateChunksWith(ctx, subjCap, p.maxChunk, p.maxBytes, func(c context.Context, chunk string) (string, string, error) {
				return p.fn(c, client, p.baseURL, chunk)
			})
			if err != nil {
				lastErr = err
				continue
			}
		}
		if textTrim != "" && !textIsZH {
			var textLang string
			textOut, textLang, err = translateChunksWith(ctx, textCap, p.maxChunk, p.maxBytes, func(c context.Context, chunk string) (string, string, error) {
				return p.fn(c, client, p.baseURL, chunk)
			})
			if err != nil {
				lastErr = err
				continue
			}
			if langOut == "" && textLang != "" {
				langOut = textLang
			}
		}
		if textTrunc {
			textOut += "\n\n...(原文过长，仅翻译前 6000 字符)"
		}
		res := TranslateResult{
			SubjectZH:    subjOut,
			TextZH:       textOut,
			DetectedLang: langOut,
			Provider:     p.name,
		}
		if !cfg.disableCacheRead {
			putCachedTranslation(cacheKey, res)
		}
		return &res, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("未配置可用的翻译上游")
	}
	return nil, fmt.Errorf("翻译服务暂不可用: %w", lastErr)
}
