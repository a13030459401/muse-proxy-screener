package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func decodePublicKey(pub string) ([]byte, error) {
	s := strings.TrimSpace(pub)
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return base64.StdEncoding.DecodeString(s)
}

// EncryptPasswordEnvelope implements Meta's <prefix>:<version>:<ts>:<b64> envelope
// identically to musepy/crypto.py (AES-256-GCM + libsodium SealedBox).
func EncryptPasswordEnvelope(password string, keyID int, publicKey, prefix string, version int, timestamp int64) (string, error) {
	if keyID < 0 || keyID > 255 {
		return "", fmt.Errorf("invalid key_id: %d", keyID)
	}
	pubBytes, err := decodePublicKey(publicKey)
	if err != nil || len(pubBytes) != 32 {
		return "", fmt.Errorf("invalid 32-byte public key (len=%d, err=%v)", len(pubBytes), err)
	}
	if timestamp == 0 {
		timestamp = time.Now().Unix()
	}
	if strings.TrimSpace(prefix) == "" {
		prefix = "#PWD_BROWSER"
	}
	if version <= 0 {
		version = 5
	}

	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, 12) // all zeros
	aad := []byte(fmt.Sprintf("%d", timestamp))
	enc := gcm.Seal(nil, iv, []byte(password), aad)
	if len(enc) < 16 {
		return "", fmt.Errorf("unexpected gcm output length")
	}
	ciphertext := enc[:len(enc)-16]
	tag := enc[len(enc)-16:]

	var pubArr [32]byte
	copy(pubArr[:], pubBytes)
	sealed, err := box.SealAnonymous(nil, aesKey, &pubArr, rand.Reader)
	if err != nil {
		return "", err
	}

	header := []byte{
		1,
		byte(keyID & 0xFF),
		byte(len(sealed) & 0xFF),
		byte((len(sealed) >> 8) & 0xFF),
	}
	envelope := make([]byte, 0, len(header)+len(sealed)+len(tag)+len(ciphertext))
	envelope = append(envelope, header...)
	envelope = append(envelope, sealed...)
	envelope = append(envelope, tag...)
	envelope = append(envelope, ciphertext...)

	return fmt.Sprintf("%s:%d:%d:%s", prefix, version, timestamp, base64.StdEncoding.EncodeToString(envelope)), nil
}

// EncryptBrowserPassword implements Meta's #PWD_BROWSER:5:<ts>:<b64> envelope.
func EncryptBrowserPassword(password string, keyID int, publicKey string, timestamp int64) (string, error) {
	return EncryptPasswordEnvelope(password, keyID, publicKey, "#PWD_BROWSER", 5, timestamp)
}

// EncryptNativePassword implements Meta's native mobile Stefi password envelope (default #PWD_ENC:5).
func EncryptNativePassword(password string, keyID int, publicKey, prefix string, version int, timestamp int64) (string, error) {
	if strings.TrimSpace(prefix) == "" {
		prefix = "#PWD_ENC"
	}
	if version <= 0 {
		version = 5
	}
	return EncryptPasswordEnvelope(password, keyID, publicKey, prefix, version, timestamp)
}

// GenerateStrongPassword creates a strong random password without spaces or delimiters.
func GenerateStrongPassword(length int) string {
	if length < 10 {
		length = 14
	}
	const (
		upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		lower   = "abcdefghijklmnopqrstuvwxyz"
		digits  = "0123456789"
		symbols = "!@#$%^&*_"
		all     = upper + lower + digits + symbols
	)
	pick := func(set string) byte {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return set[0]
		}
		return set[n.Int64()]
	}
	chars := make([]byte, 0, length)
	chars = append(chars, pick(upper), pick(lower), pick(digits), pick(symbols))
	for len(chars) < length {
		chars = append(chars, pick(all))
	}
	// Fisher-Yates shuffle with crypto/rand
	for i := len(chars) - 1; i > 0; i-- {
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err == nil {
			j := int(jBig.Int64())
			chars[i], chars[j] = chars[j], chars[i]
		}
	}
	return string(chars)
}
