package proxy

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	http "github.com/bogdanfinn/fhttp"
)

func TestParseVLESSURL(t *testing.T) {
	raw := "vless://85913531-9519-45d2-93fc-e267d97cbc07@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk=U-wTc29cETnnj037mDfhHJ81sTJ_rbJi_6TeMOfoXgo&sid=03343e5d0b17e297&type=tcp#remark"
	cfg, err := ParseVLESSURL(raw)
	if err != nil {
		t.Fatalf("ParseVLESSURL failed: %v", err)
	}
	if cfg.Host != "example.com" || cfg.Port != 443 || cfg.Security != "reality" || cfg.Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
	if len(cfg.PublicKey) != 32 || len(cfg.ShortID) != 8 {
		t.Fatalf("unexpected key lengths: pbk=%d sid=%d", len(cfg.PublicKey), len(cfg.ShortID))
	}
}

func TestLiveVLESSReality(t *testing.T) {
	uri := strings.TrimSpace(os.Getenv("MUSE_TEST_VLESS"))
	if uri == "" {
		t.Skip("MUSE_TEST_VLESS not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, err := NewHTTPClient(ctx, uri, "chrome131", 25, true)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	defer b.Close()

	req, _ := http.NewRequest("GET", "https://api.ipify.org?format=json", nil)
	req.Header.Set("user-agent", "Mozilla/5.0")
	resp, err := b.Client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS via VLESS+Reality failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	t.Logf("VLESS+Reality HTTPS exit IP response (%d): %s", resp.StatusCode, string(body))
	if resp.StatusCode != 200 || !strings.Contains(string(body), "ip") {
		t.Fatalf("unexpected ipify response: %d %s", resp.StatusCode, string(body))
	}
}
