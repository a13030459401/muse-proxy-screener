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
	if !strings.HasPrefix(dp.UserAgent, "[FBAN/EndoForWindows;FBAV/6.36.100.0;FBBV/100;") {
		t.Fatalf("unexpected windows UA: %q", dp.UserAgent)
	}
	if dp.BuildNumber != WindowsBuildNumber {
		t.Fatalf("unexpected windows BuildNumber: %q, want %q", dp.BuildNumber, WindowsBuildNumber)
	}
	if shortUA := BuildWindowsShortUserAgent(); shortUA != "HatchWindows/6.36.100.0 (Windows NT 10.0; Win64; x64)" {
		t.Fatalf("unexpected windows short UA: %q", shortUA)
	}
	if dp.TLSProfile != "chrome_131" {
		t.Fatalf("unexpected windows tls profile: %q", dp.TLSProfile)
	}
	if sum := DeviceSummary(&dp); !strings.Contains(sum, "Windows") {
		t.Fatalf("unexpected summary: %q", sum)
	}

	// Verify exact WS #38 query parameter order
	wsURL, _, err := buildNoiseWSSURLWithOptions(NoiseDialOptions{
		VMWSURL:     "wss://vm1.metaaivm.com/",
		VMID:        "vm1",
		VMAuthToken: "at",
		NotaryToken: "nt",
		AppID:       GatewayNodeAppID,
		AppVersion:  WindowsBuildVersion,
		RequestID:   "req-1",
	})
	if err != nil {
		t.Fatalf("buildNoiseWSSURLWithOptions error: %v", err)
	}
	wantSuffix := "?vm_id=vm1&auth_token=at&notary_token=nt&app_id=1831149514895559&app_version=6.36.100.0&request_id=req-1"
	if !strings.HasSuffix(wsURL, wantSuffix) {
		t.Fatalf("unexpected WS query order: %s (want suffix %s)", wsURL, wantSuffix)
	}
}
