package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func selfSignedTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ecdsa: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"mock.imap"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestExtractOTPWithOptions(t *testing.T) {
	if got := ExtractOTP("Your Meta code is 492817. Do not share.", 6); got != "492817" {
		t.Fatalf("expected 492817, got %q", got)
	}
	if got := ExtractOTPWithOptions("Verification code: As3hE3fs\nClick continue", true, 8, 6); got != "As3hE3fs" {
		t.Fatalf("expected alphanumeric 8-char nonce As3hE3fs, got %q", got)
	}
	if got := ExtractOTPWithOptions("Your Password reset\nWeDQfAXD\nend", true, 8, 6); got != "WeDQfAXD" {
		t.Fatalf("expected mixed-case nonce WeDQfAXD (not Password), got %q", got)
	}
	if got := ExtractOTPWithOptions("Ref code: 123456\nVerification code: As3hE3fs\nClick continue", true, 8, 6); got != "As3hE3fs" {
		t.Fatalf("expected 8-char nonce As3hE3fs to beat stray 6-digit 123456, got %q", got)
	}
	jpHTML := `From: Meta <security@meta.com>` + "\r\n" +
		`Content-Type: text/html; charset=utf-8` + "\r\n\r\n" +
		`<html><head><style>.em_grey a { color: #333333; } @media (max-width:480px){width:100%}</style></head><body>` +
		`<div>大翔様<br/>Metaアカウントのパスワードを作成していただく必要があります。続行するには、以下の認証コードを入力してください。<br/><div style="font-size:24px;">kfxgzAza</div></div>` +
		`</body></html>`
	_, _, _, _, jpBody := extractMessageText([]byte(jpHTML))
	if got := ExtractOTPWithOptions(jpBody, true, 8, 6); got != "kfxgzAza" {
		t.Fatalf("expected Japanese nonce kfxgzAza without CSS #333333 poisoning, got %q (body=%q)", got, jpBody)
	}
	krHTML := `From: Meta <security@meta.com>` + "\r\n" +
		`Content-Type: text/html; charset=utf-8` + "\r\n\r\n" +
		`<html><head><style>.em_grey { color: #333333; color: #666666; }</style></head><body>` +
		`Liam님, 안녕하세요. 계속하려면 다음 인증 코드를 입력하세요. <div>WhMDX8aW</div> 감사합니다.` +
		`</body></html>`
	_, _, _, _, krBody := extractMessageText([]byte(krHTML))
	if got := ExtractOTPWithOptions(krBody, true, 8, 6); got != "WhMDX8aW" {
		t.Fatalf("expected Korean nonce WhMDX8aW without CSS #333333 poisoning, got %q (body=%q)", got, krBody)
	}
	esHTML := `From: Meta <security@meta.com>` + "\r\n" +
		`Content-Type: text/html; charset=utf-8` + "\r\n\r\n" +
		`<html><head><style>color:#333333;</style></head><body>` +
		`Ingresa el siguiente código de confirmación para continuar: <div>HPaq3HB8</div> Saludos` +
		`</body></html>`
	_, _, _, _, esBody := extractMessageText([]byte(esHTML))
	if got := ExtractOTPWithOptions(esBody, true, 8, 6); got != "HPaq3HB8" {
		t.Fatalf("expected Spanish nonce HPaq3HB8, got %q (body=%q)", got, esBody)
	}
}

func TestImapAccountHubCoalescesConcurrentPolling(t *testing.T) {
	var connCount atomic.Int32
	cert := selfSignedTLSCert(t)

	emailBody := strings.Join([]string{
		"From: Meta <security@meta.com>",
		"To: shared@5251314.xyz",
		"Subject: Your Meta confirmation code",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Your code: As3hE3fs",
		"",
	}, "\r\n")

	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		connCount.Add(1)
		cConn, sConn := net.Pipe()
		tlsSrv := tls.Server(sConn, &tls.Config{Certificates: []tls.Certificate{cert}})
		go func() {
			defer tlsSrv.Close()
			if err := tlsSrv.Handshake(); err != nil {
				return
			}
			w := bufio.NewWriter(tlsSrv)
			r := bufio.NewReader(tlsSrv)
			_, _ = w.WriteString("* OK Mock IMAP ready\r\n")
			_ = w.Flush()
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 2)
				if len(parts) < 2 {
					continue
				}
				tag, cmd := parts[0], parts[1]
				upper := strings.ToUpper(cmd)
				switch {
				case strings.HasPrefix(upper, "LOGIN "), strings.HasPrefix(upper, "ID "), strings.HasPrefix(upper, "EXAMINE "):
					_, _ = fmt.Fprintf(w, "%s OK done\r\n", tag)
				case strings.HasPrefix(upper, "UID SEARCH "):
					_, _ = fmt.Fprintf(w, "* SEARCH 101 102\r\n%s OK SEARCH completed\r\n", tag)
				case strings.HasPrefix(upper, "UID FETCH 102 "):
					_, _ = fmt.Fprintf(w, "* 2 FETCH (UID 102 BODY[] {%d}\r\n%s)\r\n%s OK FETCH completed\r\n", len(emailBody), emailBody, tag)
				case upper == "LOGOUT":
					_, _ = fmt.Fprintf(w, "* BYE logging out\r\n%s OK LOGOUT completed\r\n", tag)
					_ = w.Flush()
					return
				default:
					_, _ = fmt.Fprintf(w, "%s OK\r\n", tag)
				}
				_ = w.Flush()
			}
		}()
		return cConn, nil
	}

	cfg := IMAPConfig{
		Host:      "mock.imap",
		Port:      993,
		Email:     "shared@163.com",
		AuthCode:  "secret",
		Folder:    "INBOX",
		Dialer:    dialer,
		tlsConfig: &tls.Config{InsecureSkipVerify: true},
	}
	hub := NewImapAccountHub(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Concurrent PollMetaOTP waiters on the same hub must reuse 1 persistent IMAP connection.
	var wg sync.WaitGroup
	results := make([]string, 4)
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code, err := hub.PollMetaOTP(ctx, "shared@5251314.xyz", 100, 3*time.Second, 500*time.Millisecond, true, 8, 6)
			results[idx] = code
			errs[idx] = err
		}(i)
	}
	wg.Wait()

	for i := 0; i < 4; i++ {
		if errs[i] != nil || results[i] != "As3hE3fs" {
			t.Fatalf("waiter %d got code=%q err=%v", i, results[i], errs[i])
		}
	}
	if gotConns := connCount.Load(); gotConns != 1 {
		t.Fatalf("expected hub to open exactly 1 shared IMAP connection, got %d", gotConns)
	}
}
