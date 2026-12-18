package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"
)

// DeriveWebhookKey derives a 32-byte AES-256 key from a shared secret string.
func DeriveWebhookKey(secret string) [32]byte {
	return sha256.Sum256([]byte("muse-webhook-v1:" + secret))
}

// EncryptWebhookPayload encrypts plaintext with AES-256-GCM and returns:
//   - ciphertextB64: base64(nonce(12B) || gcm_ciphertext_with_tag)
//   - timestamp: unix seconds string
//   - signature: hex(HMAC-SHA256(key, timestamp + "." + ciphertextB64))
func EncryptWebhookPayload(secret string, plaintext []byte) (ciphertextB64, timestamp, signature string, err error) {
	if secret == "" {
		return "", "", "", fmt.Errorf("webhook secret not configured")
	}
	key := DeriveWebhookKey(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", "", err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sealed := gcm.Seal(nonce, nonce, plaintext, []byte(ts))
	b64 := base64.StdEncoding.EncodeToString(sealed)

	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(ts + "." + b64))
	sig := hex.EncodeToString(mac.Sum(nil))
	return b64, ts, sig, nil
}

// DecryptWebhookPayload verifies HMAC signature and timestamp window (default 10 min) and decrypts AES-256-GCM.
func DecryptWebhookPayload(secret, ciphertextB64, timestamp, signature string, maxSkew time.Duration) ([]byte, error) {
	if secret == "" {
		return nil, fmt.Errorf("webhook secret not configured")
	}
	if maxSkew <= 0 {
		maxSkew = 10 * time.Minute
	}
	tsInt, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid timestamp")
	}
	skew := time.Since(time.Unix(tsInt, 0))
	if skew < -maxSkew || skew > maxSkew {
		return nil, fmt.Errorf("timestamp outside allowed window")
	}

	key := DeriveWebhookKey(secret)
	mac := hmac.New(sha256.New, key[:])
	mac.Write([]byte(timestamp + "." + ciphertextB64))
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(signature)) {
		return nil, fmt.Errorf("invalid webhook signature")
	}

	raw, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 payload: %w", err)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) <= ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	plain, err := gcm.Open(nil, raw[:ns], raw[ns:], []byte(timestamp))
	if err != nil {
		return nil, fmt.Errorf("decrypt failed: %w", err)
	}
	return plain, nil
}
