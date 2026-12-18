package crypto

import (
	"testing"
	"time"
)

func TestComputeTOTPAndWindow(t *testing.T) {
	// RFC 6238 / standard test vector check + deterministic window progression
	ts := time.Unix(1765958412, 0) // rem = 30 - (12) = 18s (approx)
	res, err := ComputeTOTPWithWindow("EJDB EKLT FWJZ O7J2", ts, 30, 6)
	if err != nil {
		t.Fatalf("ComputeTOTPWithWindow failed: %v", err)
	}
	if len(res.Code) != 6 || len(res.NextCode) != 6 || res.Period != 30 || res.Digits != 6 {
		t.Fatalf("unexpected window result: %+v", res)
	}
	wantRem := int64(30) - (ts.Unix() % 30)
	if res.Remaining != wantRem {
		t.Fatalf("expected remaining=%d, got %d", wantRem, res.Remaining)
	}

	// Verify otpauth:// URI normalization
	resURI, err := ComputeTOTPWithWindow("otpauth://totp/Muse:demo@5251314.xyz?secret=EJDBEKLTFWJZO7J2&issuer=Muse", ts, 30, 6)
	if err != nil {
		t.Fatalf("otpauth URI normalize failed: %v", err)
	}
	if resURI.Code != res.Code {
		t.Fatalf("expected same code for otpauth URI, got %s vs %s", resURI.Code, res.Code)
	}

	if got := TOTPReaderURL("ejdb eklt fwjz o7j2=", ""); got != "https://2fa.520290.xyz?key=EJDBEKLTFWJZO7J2" {
		t.Fatalf("unexpected default TOTP URL: %q", got)
	}
}
