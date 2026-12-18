package crypto

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const Default2FAURLTemplate = "https://2fa.520290.xyz?key={key}"

var whitespaceRe = regexp.MustCompile(`\s+`)

func NormalizeSecret(secret string) (string, error) {
	trimmed := strings.TrimSpace(secret)
	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		if u, err := url.Parse(trimmed); err == nil {
			if q := strings.TrimSpace(u.Query().Get("secret")); q != "" {
				trimmed = q
			}
		}
	}
	cleaned := strings.ToUpper(whitespaceRe.ReplaceAllString(trimmed, ""))
	cleaned = strings.TrimRight(cleaned, "=")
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
	} else if digits < 6 {
		digits = 6
	} else if digits > 9 {
		digits = 9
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

type TOTPWindowResult struct {
	Code       string `json:"code"`
	NextCode   string `json:"next_code"`
	Remaining  int64  `json:"remaining"`
	Period     int64  `json:"period"`
	Digits     int    `json:"digits"`
	ServerTime int64  `json:"server_time"`
}

// ComputeTOTPWithWindow returns the current TOTP code, the next window's code, and remaining seconds.
func ComputeTOTPWithWindow(secret string, at time.Time, period int64, digits int) (*TOTPWindowResult, error) {
	if period <= 0 {
		period = 30
	}
	if digits <= 0 {
		digits = 6
	} else if digits < 6 {
		digits = 6
	} else if digits > 9 {
		digits = 9
	}
	if at.IsZero() {
		at = time.Now()
	}
	code, err := ComputeTOTP(secret, at, period, digits)
	if err != nil {
		return nil, err
	}
	nextCode, err := ComputeTOTP(secret, at.Add(time.Duration(period)*time.Second), period, digits)
	if err != nil {
		return nil, err
	}
	unix := at.Unix()
	rem := period - (unix % period)
	return &TOTPWindowResult{
		Code:       code,
		NextCode:   nextCode,
		Remaining:  rem,
		Period:     period,
		Digits:     digits,
		ServerTime: unix,
	}, nil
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
