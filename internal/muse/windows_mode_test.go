package muse

import (
	"strings"
	"testing"
)

func TestWindowsClientModeAndProfile(t *testing.T) {
	for _, raw := range []string{"windows", "WIN", "desktop", "windows_desktop"} {
		if got := NormalizeClientMode(raw); got != ClientModeWindows {
			t.Fatalf("NormalizeClientMode(%q) = %q, want %q", raw, got, ClientModeWindows)
		}
	}
	if lbl := ClientModeLabel("windows"); !strings.Contains(lbl, "Windows") {
		t.Fatalf("unexpected label: %q", lbl)
	}
	dp := DeterministicDeviceProfile("seed-win-1", "windows", "", "en-US")
	if dp.Platform != ClientModeWindows {
		t.Fatalf("platform = %q", dp.Platform)
	}
	if !strings.Contains(dp.UserAgent, "EndoForWindows") || !strings.Contains(dp.UserAgent, "HatchWindows") {
		t.Fatalf("unexpected windows UA: %q", dp.UserAgent)
	}
	if dp.TLSProfile != "chrome_131" {
		t.Fatalf("unexpected windows tls profile: %q", dp.TLSProfile)
	}
	if sum := DeviceSummary(&dp); !strings.Contains(sum, "Windows") {
		t.Fatalf("unexpected summary: %q", sum)
	}
}
