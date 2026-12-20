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
