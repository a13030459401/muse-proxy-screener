package mail

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestTranslateToChineseLocalSkipFallbackAndCache(t *testing.T) {
	// 1. Predominantly Chinese emails are skipped locally without upstream calls.
	zhRes, err := translateToChineseWithConfig(context.Background(), "验证码通知", "您的验证码是 910960，请勿泄露给他人。", translateConfig{
		disableCacheRead: true,
	})
	if err != nil {
		t.Fatalf("unexpected error on chinese skip: %v", err)
	}
	if !zhRes.AlreadyChinese || zhRes.Provider != "local-skip" || zhRes.TextZH != "您的验证码是 910960，请勿泄露给他人。" {
		t.Fatalf("unexpected chinese skip result: %+v", zhRes)
	}

	// Japanese kana + kanji must NOT be misclassified as Chinese.
	if isPredominantlyChinese("確認コードは 123456 です") {
		t.Fatalf("expected Japanese text with kana not to be treated as Chinese")
	}

	// 2. Fallback from google-gtx (429) -> google-clients5 -> OK + cache hit on second call.
	var gtxHits atomic.Int32
	gtxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gtxHits.Add(1)
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer gtxSrv.Close()

	var c5Hits atomic.Int32
	c5Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c5Hits.Add(1)
		q := r.URL.Query().Get("q")
		out := "已翻译: " + q
		_ = json.NewEncoder(w).Encode([][]any{{out, "en"}})
	}))
	defer c5Srv.Close()

	var mmHits atomic.Int32
	mmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mmHits.Add(1)
		q := r.URL.Query().Get("q")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"responseStatus": 200,
			"responseData": map[string]any{
				"translatedText":         "MM译文: " + q,
				"detectedSourceLanguage": "ja",
			},
		})
	}))
	defer mmSrv.Close()

	cfg := translateConfig{
		googleGtxURL:   gtxSrv.URL,
		googleClients5: c5Srv.URL,
		myMemoryURL:    mmSrv.URL,
		httpClient:     gtxSrv.Client(),
	}
	res1, err := translateToChineseWithConfig(context.Background(), "Meta Verification Code", "Your verification code is 910960. Do not share.", cfg)
	if err != nil {
		t.Fatalf("fallback translate failed: %v", err)
	}
	if res1.Provider != "google-clients5" || res1.DetectedLang != "en" || res1.Cached || !strings.Contains(res1.TextZH, "910960") {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if gtxHits.Load() == 0 || c5Hits.Load() == 0 || mmHits.Load() != 0 {
		t.Fatalf("unexpected provider hit counts: gtx=%d c5=%d mm=%d", gtxHits.Load(), c5Hits.Load(), mmHits.Load())
	}

	// Second identical request hits in-memory cache without touching upstreams.
	prevC5 := c5Hits.Load()
	res2, err := translateToChineseWithConfig(context.Background(), "Meta Verification Code", "Your verification code is 910960. Do not share.", cfg)
	if err != nil {
		t.Fatalf("cached translate failed: %v", err)
	}
	if !res2.Cached || res2.TextZH != res1.TextZH || c5Hits.Load() != prevC5 {
		t.Fatalf("expected cached hit without upstream request, got res2=%+v c5=%d->%d", res2, prevC5, c5Hits.Load())
	}

	// 3. Fallback all the way to MyMemory when both Google endpoints fail.
	cfgMM := translateConfig{
		googleGtxURL:   gtxSrv.URL,
		googleClients5: gtxSrv.URL,
		myMemoryURL:    mmSrv.URL,
		httpClient:     mmSrv.Client(),
	}
	res3, err := translateToChineseWithConfig(context.Background(), "確認コード", "コード 556677 を入力してください。", cfgMM)
	if err != nil {
		t.Fatalf("mymemory fallback failed: %v", err)
	}
	if res3.Provider != "mymemory" || res3.DetectedLang != "ja" || !strings.Contains(res3.TextZH, "556677") {
		t.Fatalf("unexpected mymemory result: %+v", res3)
	}
}
