package mail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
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

func toGBK(t *testing.T, s string) []byte {
	t.Helper()
	b, _, err := transform.Bytes(simplifiedchinese.GB18030.NewEncoder(), []byte(s))
	if err != nil {
		t.Fatalf("encode GB18030: %v", err)
	}
	return b
}

func TestExtractBestVerificationCodeAndGBKNestedMIME(t *testing.T) {
	if got := ExtractBestVerificationCode("Meta Code", "Your verification code: 492817"); got != "492817" {
		t.Fatalf("expected 492817, got %q", got)
	}
	if got := ExtractBestVerificationCode("Meta Account", "Ref code: 123456\nVerification code: As3hE3fs\nContinue"); got != "As3hE3fs" {
		t.Fatalf("expected As3hE3fs, got %q", got)
	}
	if got := ExtractBestVerificationCode("Security", "您的验证码是 839201，请在10分钟内输入。Copyright 2026."); got != "839201" {
		t.Fatalf("expected 839201, got %q", got)
	}
	if got := ExtractBestVerificationCode("Weekly Digest", "Hello, check out our product update today!"); got != "" {
		t.Fatalf("expected empty OTP for plain newsletter, got %q", got)
	}

	gbkSubjB64 := base64.StdEncoding.EncodeToString(toGBK(t, "登录验证码通知"))
	gbkBodyB64 := base64.StdEncoding.EncodeToString(toGBK(t, "您好，您的动态验证码为：764920，请妥善保管。"))
	nestedRaw := strings.Join([]string{
		"From: Service <notice@example.com>",
		"To: catchall@163.com",
		"X-Original-To: buyer1@5251314.xyz",
		"Subject: =?GBK?B?" + gbkSubjB64 + "?=",
		"Date: Tue, 17 Dec 2026 08:00:00 +0000",
		`Content-Type: multipart/mixed; boundary="outer"`,
		"",
		"--outer",
		`Content-Type: multipart/alternative; boundary="inner"`,
		"",
		"--inner",
		"Content-Type: text/plain; charset=gbk",
		"Content-Transfer-Encoding: base64",
		"",
		gbkBodyB64,
		"--inner",
		"Content-Type: text/html; charset=utf-8",
		"",
		"<div>HTML Code: <b>764920</b></div>",
		"--inner--",
		"--outer--",
		"",
	}, "\r\n")

	_, to, origTo, subj, dateStr, bodyText, bodyHTML := extractMessageParts([]byte(nestedRaw))
	if to != "catchall@163.com" || origTo != "buyer1@5251314.xyz" {
		t.Fatalf("unexpected headers to=%q origTo=%q", to, origTo)
	}
	if subj != "登录验证码通知" {
		t.Fatalf("expected decoded GBK subject, got %q", subj)
	}
	if !strings.Contains(dateStr, "2026-12-17 16:00:00") {
		t.Fatalf("expected CST formatted date, got %q", dateStr)
	}
	if !strings.Contains(bodyText, "764920") || !strings.Contains(bodyText, "动态验证码") {
		t.Fatalf("expected decoded GBK body, got %q", bodyText)
	}
	if !strings.Contains(bodyHTML, "<b>764920</b>") {
		t.Fatalf("expected raw HTML preserved, got %q", bodyHTML)
	}
	if otp := ExtractBestVerificationCode(subj, bodyText); otp != "764920" {
		t.Fatalf("expected 764920, got %q", otp)
	}
	var _ bytes.Buffer
}

func TestMailViewerPaginationAndLatestRecipient(t *testing.T) {
	cert := selfSignedTLSCert(t)

	type mockMsg struct {
		uid int
		hdr string
		raw string
	}
	msgs := make([]mockMsg, 0, 12)
	var searchAllCalled atomic.Int32
	for i := 1; i <= 12; i++ {
		uid := 1000 + i
		rec := fmt.Sprintf("user%d@5251314.xyz", i)
		orig := ""
		toHdr := rec
		if i == 11 {
			toHdr = "catchall@163.com"
			orig = "buyer_special@5251314.xyz"
		}
		if i == 12 {
			// Verify prefix collision does NOT match buyer_special@5251314.xyz
			toHdr = "x_buyer_special@5251314.xyz"
		}
		code := fmt.Sprintf("%06d", 500000+i)
		var hdrLines []string
		hdrLines = append(hdrLines,
			fmt.Sprintf("From: Sender%d <no-reply@meta.com>", i),
			"To: "+toHdr,
		)
		if orig != "" {
			hdrLines = append(hdrLines, "X-Original-To: "+orig)
		}
		hdrLines = append(hdrLines,
			fmt.Sprintf("Subject: Your verification code #%d", i),
			"Date: Tue, 17 Dec 2026 08:00:00 +0000",
			"",
		)
		hdrStr := strings.Join(hdrLines, "\r\n") + "\r\n"
		fullStr := hdrStr + fmt.Sprintf("Your code is %s\r\n", code)
		msgs = append(msgs, mockMsg{uid: uid, hdr: hdrStr, raw: fullStr})
	}

	ln, lErr := net.Listen("tcp", "127.0.0.1:0")
	if lErr != nil {
		t.Fatalf("listen tcp: %v", lErr)
	}
	defer ln.Close()
	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			tlsSrv := tls.Server(rawConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			go func(conn *tls.Conn) {
				defer conn.Close()
				if err := conn.Handshake(); err != nil {
					return
				}
				w := bufio.NewWriter(conn)
				r := bufio.NewReader(conn)
				_, _ = w.WriteString("* OK Mock 163 IMAP\r\n")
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
					case strings.HasPrefix(upper, "LOGIN "), strings.HasPrefix(upper, "ID "):
						_, _ = fmt.Fprintf(w, "%s OK done\r\n", tag)
					case strings.HasPrefix(upper, "EXAMINE "):
						_, _ = fmt.Fprintf(w, "* %d EXISTS\r\n%s OK [READ-ONLY] EXAMINE completed\r\n", len(msgs), tag)
					case upper == "UID SEARCH ALL":
						searchAllCalled.Add(1)
						_, _ = fmt.Fprintf(w, "* SEARCH\r\n%s OK\r\n", tag)
					case strings.HasPrefix(upper, "UID SEARCH TO "):
						target := strings.Trim(strings.TrimPrefix(cmd, "UID SEARCH TO "), `"`)
						var hit []string
						for _, m := range msgs {
							if strings.Contains(strings.ToLower(m.hdr), "to: "+strings.ToLower(target)) {
								hit = append(hit, strconv.Itoa(m.uid))
							}
						}
						_, _ = fmt.Fprintf(w, "* SEARCH %s\r\n%s OK SEARCH completed\r\n", strings.Join(hit, " "), tag)
					case strings.HasPrefix(upper, "FETCH 12 (UID)"):
						_, _ = fmt.Fprintf(w, "* 12 FETCH (UID %d)\r\n%s OK FETCH completed\r\n", msgs[11].uid, tag)
					case strings.HasPrefix(upper, "FETCH "):
						fields := strings.Fields(cmd)
						rng := strings.SplitN(fields[1], ":", 2)
						startSeq, _ := strconv.Atoi(rng[0])
						endSeq := startSeq
						if len(rng) == 2 {
							endSeq, _ = strconv.Atoi(rng[1])
						}
						for seq := startSeq; seq <= endSeq && seq <= len(msgs); seq++ {
							if seq < 1 {
								continue
							}
							m := msgs[seq-1]
							if seq%2 == 0 {
								_, _ = fmt.Fprintf(w, "* %d FETCH (UID %d BODY[HEADER.FIELDS (FROM TO)] {%d}\r\n%s)\r\n",
									seq, m.uid, len(m.hdr), m.hdr)
							} else {
								_, _ = fmt.Fprintf(w, "* %d FETCH (BODY[HEADER.FIELDS (FROM TO)] {%d}\r\n%s UID %d)\r\n",
									seq, len(m.hdr), m.hdr, m.uid)
							}
						}
						_, _ = fmt.Fprintf(w, "%s OK FETCH completed\r\n", tag)
					case strings.HasPrefix(upper, "UID FETCH "):
						fields := strings.Fields(cmd)
						reqUID, _ := strconv.Atoi(fields[2])
						for idx, m := range msgs {
							if m.uid == reqUID {
								_, _ = fmt.Fprintf(w, "* %d FETCH (UID %d BODY[] {%d}\r\n%s)\r\n",
									idx+1, m.uid, len(m.raw), m.raw)
								break
							}
						}
						_, _ = fmt.Fprintf(w, "%s OK UID FETCH completed\r\n", tag)
					case upper == "LOGOUT":
						_, _ = fmt.Fprintf(w, "* BYE\r\n%s OK LOGOUT\r\n", tag)
						_ = w.Flush()
						return
					default:
						_, _ = fmt.Fprintf(w, "%s OK\r\n", tag)
					}
					_ = w.Flush()
				}
			}(tlsSrv)
		}
	}()

	var searchAllCalledCopy = &searchAllCalled
	_ = searchAllCalledCopy
	dialer := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}

	cfg := IMAPConfig{
		Host:      "mock.imap",
		Port:      993,
		Email:     "viewer@163.com",
		AuthCode:  "secret",
		Folder:    "INBOX",
		Dialer:    dialer,
		tlsConfig: &tls.Config{InsecureSkipVerify: true},
	}
	ctx := context.Background()

	// Fast GetLatestUID via EXISTS + FETCH <N> (UID) without calling UID SEARCH ALL
	uid, err := NewImapAccountHub(cfg).GetLatestUID(ctx)
	if err != nil || uid != 1012 {
		t.Fatalf("expected latest UID 1012, got %d err=%v", uid, err)
	}
	if searchAllCalled.Load() != 0 {
		t.Fatalf("expected GetLatestUID to skip UID SEARCH ALL when EXISTS>0")
	}

	// Page 1 (10 items: seq 12..3)
	p1, err := ListMessagesPage(ctx, cfg, 1, 10, true)
	if err != nil {
		t.Fatalf("ListMessagesPage p1: %v", err)
	}
	if p1.Total != 12 || p1.TotalPages != 2 || !p1.HasNext || p1.HasPrev || len(p1.Messages) != 10 {
		t.Fatalf("unexpected page 1 metadata: %+v", p1)
	}
	if p1.Messages[0].Seq != 12 || p1.Messages[0].UID != 1012 || p1.Messages[9].Seq != 3 || p1.Messages[9].UID != 1003 {
		t.Fatalf("unexpected page 1 bounds: first=%+v last=%+v", p1.Messages[0], p1.Messages[9])
	}

	// Page 2 (2 items: seq 2..1)
	p2, err := ListMessagesPage(ctx, cfg, 2, 10, true)
	if err != nil {
		t.Fatalf("ListMessagesPage p2: %v", err)
	}
	if len(p2.Messages) != 2 || !p2.HasPrev || p2.HasNext || p2.Messages[0].UID != 1002 || p2.Messages[1].UID != 1001 {
		t.Fatalf("unexpected page 2: %+v", p2)
	}

	// Fetch single message detail + OTP
	d, err := FetchMessageByUID(ctx, cfg, 1005, true)
	if err != nil || d.OTPCode != "500005" || !strings.Contains(d.BodyText, "500005") {
		t.Fatalf("unexpected message detail for UID 1005: %+v err=%v", d, err)
	}

	// FetchLatestMessageForRecipient via X-Original-To without colliding with x_buyer_special@
	latest, err := FetchLatestMessageForRecipient(ctx, cfg, "buyer_special@5251314.xyz", true)
	if err != nil || latest == nil || latest.UID != 1011 || latest.OTPCode != "500011" {
		t.Fatalf("expected UID 1011 (OTP 500011) via X-Original-To, got %+v err=%v", latest, err)
	}

	// Unknown recipient returns nil cleanly
	missing, err := FetchLatestMessageForRecipient(ctx, cfg, "nobody@5251314.xyz", true)
	if err != nil || missing != nil {
		t.Fatalf("expected nil for missing recipient, got %+v err=%v", missing, err)
	}
}

func TestImapHubBatchedUIDFetchConcurrentWake(t *testing.T) {
	cert := selfSignedTLSCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	msgA := "From: noreply@meta.com\r\nTo: alice@5251314.xyz\r\nSubject: Code\r\n\r\nYour code is 112233\r\n"
	msgB := "From: noreply@meta.com\r\nTo: bob@5251314.xyz\r\nSubject: Code\r\n\r\nYour code is 445566\r\n"
	var fetchCmds atomic.Int32
	var sawBatch atomic.Bool

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				_, _ = w.WriteString("* OK batch mock IMAP ready\r\n")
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
						_, _ = fmt.Fprintf(w, "* SEARCH 201 202\r\n%s OK SEARCH completed\r\n", tag)
					case strings.HasPrefix(upper, "UID FETCH 202,201 "):
						fetchCmds.Add(1)
						sawBatch.Store(true)
						_, _ = fmt.Fprintf(w, "* 2 FETCH (UID 202 BODY[] {%d}\r\n%s)\r\n", len(msgB), msgB)
						_, _ = fmt.Fprintf(w, "* 1 FETCH (UID 201 BODY[] {%d}\r\n%s)\r\n", len(msgA), msgA)
						_, _ = fmt.Fprintf(w, "%s OK FETCH completed\r\n", tag)
					case strings.HasPrefix(upper, "UID FETCH "):
						fetchCmds.Add(1)
						_, _ = fmt.Fprintf(w, "%s NO unexpected single fetch\r\n", tag)
					case upper == "LOGOUT":
						_, _ = fmt.Fprintf(w, "* BYE\r\n%s OK LOGOUT\r\n", tag)
						_ = w.Flush()
						return
					default:
						_, _ = fmt.Fprintf(w, "%s OK\r\n", tag)
					}
					_ = w.Flush()
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cfg := IMAPConfig{
		Host:      host,
		Port:      port,
		Email:     "batch-test@163.com",
		AuthCode:  "auth",
		Folder:    "INBOX",
		tlsConfig: &tls.Config{InsecureSkipVerify: true},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	results := make([]string, 2)
	errs := make([]error, 2)
	for idx, target := range []string{"alice@5251314.xyz", "bob@5251314.xyz"} {
		wg.Add(1)
		go func(i int, email string) {
			defer wg.Done()
			results[i], errs[i] = PollMetaOTP(ctx, cfg, email, 200, 4*time.Second, 200*time.Millisecond, 6)
		}(idx, target)
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("unexpected PollMetaOTP errors: %v, %v", errs[0], errs[1])
	}
	if results[0] != "112233" || results[1] != "445566" {
		t.Fatalf("unexpected OTPs: %v", results)
	}
	if !sawBatch.Load() || fetchCmds.Load() != 1 {
		t.Fatalf("expected exactly 1 batched UID FETCH command, sawBatch=%v count=%d", sawBatch.Load(), fetchCmds.Load())
	}
}
