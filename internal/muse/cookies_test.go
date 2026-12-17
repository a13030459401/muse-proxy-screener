package muse

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

func TestLoadCookiesHeader(t *testing.T) {
	c, err := NewClient(context.Background(), "", "chrome131", "ja", 10)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()
	hdr := "datr=abc123; wd=1440x789; dpr=2; __Host-hatch_one_tap=hostval; hatch_sess=sessval123; fs=fsval"
	n := c.LoadCookiesHeader(hdr)
	if n != 6 {
		t.Fatalf("expected 6 cookies loaded, got %d", n)
	}
	u, _ := url.Parse("https://muse.ai/api/auth/check")
	got := c.Bundle.Client.GetCookies(u)
	names := map[string]string{}
	for _, ck := range got {
		names[ck.Name] = ck.Value
	}
	t.Logf("Cookies sent to https://muse.ai/api/auth/check: %+v", names)
	for _, want := range []string{"datr", "wd", "dpr", "__Host-hatch_one_tap", "hatch_sess", "fs"} {
		if names[want] == "" {
			t.Fatalf("missing cookie %q in jar for muse.ai! got=%+v", want, names)
		}
	}
	exported := c.ExportCookiesHeader()
	if !strings.Contains(exported, "hatch_sess=sessval123") {
		t.Fatalf("ExportCookiesHeader missing hatch_sess: %s", exported)
	}
}
