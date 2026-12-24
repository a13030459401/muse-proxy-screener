package muse

import "testing"

func TestChatProbeHelpersAndTimezoneGaps(t *testing.T) {
	if got := NormalizeChatProbeMode(""); got != ChatProbeModeLight {
		t.Fatalf("default mode = %q, want %q", got, ChatProbeModeLight)
	}
	for _, in := range []string{"chat", "A", "send", "full"} {
		if got := NormalizeChatProbeMode(in); got != ChatProbeModeChat {
			t.Fatalf("NormalizeChatProbeMode(%q) = %q, want chat", in, got)
		}
	}
	if !isQuotaOrRateLimitText("HTTP 429 Too Many Requests") {
		t.Fatalf("expected rate limit detection true")
	}
	if !isQuotaOrRateLimitText("weekly usage limit reached") {
		t.Fatalf("expected quota limit detection true")
	}
	if isQuotaOrRateLimitText("checkpointRequired") {
		t.Fatalf("did not expect checkpointRequired to be quota error")
	}

	// Expanded country timezone coverage
	if tz := TimezoneFromCountry("GR", ""); tz != "Europe/Athens" {
		t.Fatalf("GR timezone = %q", tz)
	}
	if tz := TimezoneFromCountry("KZ", ""); tz != "Asia/Almaty" {
		t.Fatalf("KZ timezone = %q", tz)
	}
	if tz := TimezoneFromCountry("PE", ""); tz != "America/Lima" {
		t.Fatalf("PE timezone = %q", tz)
	}

	// Web client headers include x-hatch-client-timezone when set
	c := &Client{ClientTimezone: "Asia/Seoul"}
	if got := c.headersJSON()["x-hatch-client-timezone"]; got != "Asia/Seoul" {
		t.Fatalf("headersJSON timezone = %q", got)
	}
	if got := c.headersGET()["x-hatch-client-timezone"]; got != "Asia/Seoul" {
		t.Fatalf("headersGET timezone = %q", got)
	}
	if got := c.headersHTML(true)["x-hatch-client-timezone"]; got != "Asia/Seoul" {
		t.Fatalf("headersHTML timezone = %q", got)
	}
}

func TestChatProbeWindowsNoiseDialOpts(t *testing.T) {
	winMC := &StefiMobileClient{Platform: ClientModeWindows, Lang: "zh-CN"}
	vm := &VMInfo{VMID: "vm-1", WSURL: "wss://hatch.metaaivm.com/v1/noise", AuthToken: "tok"}
	opts := buildVMNoiseDialOpts(winMC, vm, "")
	if opts.AppID != GatewayNodeAppID || opts.AppVersion != WindowsBuildVersion || !opts.OmitSubprotocol || !opts.OmitUserAgent {
		t.Fatalf("unexpected Windows Noise dial opts: %+v", opts)
	}

	iosMC := &StefiMobileClient{Platform: ClientModeIOS, Lang: "en-US"}
	iosOpts := buildVMNoiseDialOpts(iosMC, vm, "")
	if iosOpts.OmitSubprotocol || iosOpts.OmitUserAgent {
		t.Fatalf("iOS Noise dial opts must not omit subprotocol/UA: %+v", iosOpts)
	}
}

func TestParseUIDInt64(t *testing.T) {
	if got := parseUIDInt64(nil); got != 0 {
		t.Fatalf("nil mc = %d, want 0", got)
	}
	if got := parseUIDInt64(&StefiMobileClient{AbraUserID: "1507098442486527", FRLAccountID: "999"}); got != 1507098442486527 {
		t.Fatalf("AbraUserID = %d", got)
	}
	if got := parseUIDInt64(&StefiMobileClient{AbraUserID: "", FRLAccountID: "1616324451556665"}); got != 1616324451556665 {
		t.Fatalf("FRLAccountID fallback = %d", got)
	}
}
