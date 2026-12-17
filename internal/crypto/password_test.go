package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func TestEncryptBrowserPasswordRoundtrip(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	ts := int64(1700000000)
	enc, err := EncryptBrowserPassword("MyStrongPwd!23", 42, hex.EncodeToString(pub[:]), ts)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	parts := strings.Split(enc, ":")
	if len(parts) != 4 || parts[0] != "#PWD_BROWSER" || parts[1] != "5" || parts[2] != "1700000000" {
		t.Fatalf("unexpected format: %s", enc)
	}
	raw, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(raw) < 4+48+32+16 {
		t.Fatalf("bad envelope: len=%d err=%v", len(raw), err)
	}
	if raw[0] != 1 || raw[1] != 42 {
		t.Fatalf("bad header: %v", raw[:4])
	}
	sealedLen := int(raw[2]) | (int(raw[3]) << 8)
	sealed := raw[4 : 4+sealedLen]
	aesKey, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok || len(aesKey) != 32 {
		t.Fatalf("failed to open sealed box: ok=%v len=%d", ok, len(aesKey))
	}
}

func TestTOTPAndWebhook(t *testing.T) {
	code, err := ComputeTOTP("JBSWY3DPEHPK3PXP", time.Unix(1700000000, 0), 30, 6)
	if err != nil || len(code) != 6 {
		t.Fatalf("totp failed: code=%s err=%v", code, err)
	}
	ct, ts, sig, err := EncryptWebhookPayload("s3cr3t", []byte("hello-muse"))
	if err != nil {
		t.Fatalf("webhook encrypt: %v", err)
	}
	plain, err := DecryptWebhookPayload("s3cr3t", ct, ts, sig, 5*time.Minute)
	if err != nil || string(plain) != "hello-muse" {
		t.Fatalf("webhook decrypt: %s err=%v", string(plain), err)
	}
}

func TestEncryptNativePasswordFormat(t *testing.T) {
	pub, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	enc, err := EncryptNativePassword("S3cur3#Pass99", 37, hex.EncodeToString(pub[:]), "", 5, 1700000000)
	if err != nil {
		t.Fatalf("encrypt native: %v", err)
	}
	if !strings.HasPrefix(enc, "#PWD_ENC:5:1700000000:") {
		t.Fatalf("unexpected native password format: %s", enc)
	}
}
