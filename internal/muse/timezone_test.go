package muse

import (
	"testing"
)

func TestResolveIPTimezone(t *testing.T) {
	if tz := ResolveIPTimezone("Asia/Seoul", "US", "en-US"); tz != "Asia/Seoul" {
		t.Fatalf("expected IP timezone Asia/Seoul, got %q", tz)
	}
	if tz := ResolveIPTimezone("", "JP", "en-US"); tz != "Asia/Tokyo" {
		t.Fatalf("expected JP -> Asia/Tokyo, got %q", tz)
	}
	if tz := ResolveIPTimezone("UTC", "KR", "ko-KR"); tz != "Asia/Seoul" {
		t.Fatalf("expected UTC with KR country -> Asia/Seoul, got %q", tz)
	}
	if IsValidIANATimezone("UTC") {
		t.Fatalf("expected UTC to be rejected as valid regional IANA tz")
	}
	if tz := ResolveIPTimezone("", "", "ko-KR"); tz != "Asia/Seoul" {
		t.Fatalf("expected ko-KR -> Asia/Seoul, got %q", tz)
	}
	if tz := TimezoneFromCountry("DE", "UTC"); tz != "Europe/Berlin" {
		t.Fatalf("expected DE -> Europe/Berlin, got %q", tz)
	}
	if tz := ResolveIPTimezone("Asia/Bangkok", "VN", "vi-VN"); tz != "Asia/Ho_Chi_Minh" {
		t.Fatalf("expected single-tz VN correction Asia/Bangkok -> Asia/Ho_Chi_Minh, got %q", tz)
	}
	if tz := ResolveIPTimezone("Asia/Shanghai", "JP", "ja"); tz != "Asia/Tokyo" {
		t.Fatalf("expected single-tz JP correction -> Asia/Tokyo, got %q", tz)
	}
}

func TestInspectExitIPParsesTimezone(t *testing.T) {
	info, err := inspectExitIPWithGet(func(targetURL, step, accept string) (*rawResp, error) {
		return &rawResp{
			StatusCode: 200,
			Body:       []byte(`{"status":"success","query":"221.161.52.51","country":"South Korea","countryCode":"KR","regionName":"Seoul","city":"Seoul","timezone":"Asia/Seoul","isp":"KT","proxy":false,"hosting":false}`),
		}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Timezone != "Asia/Seoul" {
		t.Fatalf("expected Asia/Seoul, got %q", info.Timezone)
	}

	// ipwho.is fallback
	info2, err := inspectExitIPWithGet(func(targetURL, step, accept string) (*rawResp, error) {
		if step == "inspect_exit_ip" {
			return &rawResp{StatusCode: 500, Body: nil}, nil
		}
		return &rawResp{
			StatusCode: 200,
			Body:       []byte(`{"success":true,"ip":"1.2.3.4","country":"Japan","country_code":"JP","region":"Tokyo","city":"Tokyo","timezone":{"id":"Asia/Tokyo"},"connection":{"isp":"NTT"}}`),
		}, nil
	})
	if err != nil {
		t.Fatalf("unexpected ipwho error: %v", err)
	}
	if info2.Timezone != "Asia/Tokyo" {
		t.Fatalf("expected Asia/Tokyo from ipwho, got %q", info2.Timezone)
	}
}

func TestStefiMobileClientTimezoneAndHeaders(t *testing.T) {
	c := &StefiMobileClient{
		Platform:       ClientModeIOS,
		Lang:           "ko-KR",
		AcceptLanguage: "ko-KR",
		Region:         "KR",
		DeviceID:       "D083B28B-44F7-4453-A25B-D74D58F6FA65",
		FamilyDeviceID: "09101695-E4F7-4E75-9D11-C72B3A1A39AD",
		ClientTimezone: "UTC",
	}
	h := c.buildHeadersWithOpts(false, true, true, nil)
	if h["X-Hatch-Client-Timezone"] != "Asia/Seoul" {
		t.Fatalf("expected header X-Hatch-Client-Timezone=Asia/Seoul, got %q", h["X-Hatch-Client-Timezone"])
	}
	dp := c.ExportDeviceProfile()
	if dp.Timezone != "Asia/Seoul" {
		t.Fatalf("expected exported DeviceProfile.Timezone=Asia/Seoul, got %q", dp.Timezone)
	}
	c.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		return &rawResp{
			StatusCode: 200,
			Body:       []byte(`{"status":"success","query":"133.1.2.3","country":"Japan","countryCode":"JP","timezone":"Asia/Tokyo","proxy":false}`),
		}, nil
	}
	if _, err := c.InspectExitIP(nil); err != nil {
		t.Fatalf("InspectExitIP failed: %v", err)
	}
	if c.ClientTimezone != "Asia/Tokyo" {
		t.Fatalf("expected InspectExitIP to update ClientTimezone to Asia/Tokyo, got %q", c.ClientTimezone)
	}
}
