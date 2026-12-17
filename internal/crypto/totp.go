package crypto

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

const Default2FAURLTemplate = "https://xingxuan.si/2fa?key={key}"

var whitespaceRe = regexp.MustCompile(`\s+`)

func NormalizeSecret(secret string) (string, error) {
	cleaned := strings.ToUpper(whitespaceRe.ReplaceAllString(secret, ""))
	if cleaned == "" {
		return "", fmt.Errorf("empty 2FA secret")
	}
	return cleaned, nil
}

func ComputeTOTP(secret string, at time.Time, period int64, digits int) (string, error) {
	norm, err := NormalizeSecret(secret)
	if err != nil {
		return "", err
	}
	if period <= 0 {
		period = 30
	}
	if digits <= 0 {
		digits = 6
	}
	pad := (-len(norm)) % 8
	if pad < 0 {
		pad += 8
	}
	key, err := base32.StdEncoding.DecodeString(norm + strings.Repeat("=", pad))
	if err != nil {
		return "", err
	}
	if at.IsZero() {
		at = time.Now()
	}
	counter := uint64(at.Unix() / period)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0F
	codeInt := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7FFFFFFF
	mod := uint32(math.Pow10(digits))
	return fmt.Sprintf("%0*d", digits, codeInt%mod), nil
}

func ComputeTOTPSafe(secret string, minRemaining time.Duration) (string, error) {
	if minRemaining <= 0 {
		minRemaining = 1500 * time.Millisecond
	}
	now := time.Now()
	rem := 30*time.Second - time.Duration(now.UnixNano()%(int64(30*time.Second)))
	if rem < minRemaining {
		time.Sleep(rem + 150*time.Millisecond)
		now = time.Now()
	}
	return ComputeTOTP(secret, now, 30, 6)
}

func TOTPReaderURL(secret, template string) string {
	norm, err := NormalizeSecret(secret)
	if err != nil || norm == "" {
		return ""
	}
	if strings.TrimSpace(template) == "" {
		template = Default2FAURLTemplate
	}
	return strings.ReplaceAll(template, "{key}", norm)
}
