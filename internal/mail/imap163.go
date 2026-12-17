package mail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultIMAPHost = "imap.163.com"
	DefaultIMAPPort = 993
)

type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type IMAPConfig struct {
	Host      string
	Port      int
	Email     string
	AuthCode  string
	Folder    string
	Dialer    DialContextFunc
	tlsConfig *tls.Config
}

type imapClient struct {
	conn net.Conn
	br   *bufio.Reader
	bw   *bufio.Writer
	tagN int
}

func connectIMAP(ctx context.Context, cfg IMAPConfig) (*imapClient, error) {
	host := cfg.Host
	if host == "" {
		host = DefaultIMAPHost
	}
	port := cfg.Port
	if port <= 0 {
		port = DefaultIMAPPort
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	var rawConn net.Conn
	var err error
	if cfg.Dialer != nil {
		rawConn, err = cfg.Dialer(ctx, "tcp", addr)
	} else {
		d := &net.Dialer{Timeout: 15 * time.Second}
		rawConn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("dial imap %s: %w", addr, err)
	}

	tlsCfg := cfg.tlsConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: host}
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("imap tls handshake: %w", err)
	}

	c := &imapClient{
		conn: tlsConn,
		br:   bufio.NewReaderSize(tlsConn, 32768),
		bw:   bufio.NewWriter(tlsConn),
	}

	// Read server greeting
	if _, err := c.readLine(); err != nil {
		c.Close()
		return nil, fmt.Errorf("imap greeting: %w", err)
	}

	// LOGIN
	if _, _, err := c.cmd(fmt.Sprintf("LOGIN %s %s", quoteIMAP(cfg.Email), quoteIMAP(cfg.AuthCode))); err != nil {
		c.Close()
		return nil, fmt.Errorf("imap login failed: %w", err)
	}

	// 163 requires IMAP ID to avoid Unsafe Login rejection
	if _, _, err := c.cmd(`ID ("name" "muse-go" "version" "1.0" "vendor" "muse-protocol")`); err != nil {
		c.Close()
		return nil, fmt.Errorf("imap ID failed: %w", err)
	}

	folder := cfg.Folder
	if folder == "" {
		folder = "INBOX"
	}
	if _, _, err := c.cmd("EXAMINE " + quoteIMAP(folder)); err != nil {
		c.Close()
		return nil, fmt.Errorf("imap select %s failed: %w", folder, err)
	}
	return c, nil
}

func quoteIMAP(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func (c *imapClient) Close() {
	if c == nil || c.conn == nil {
		return
	}
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _, _ = c.cmd("LOGOUT")
	_ = c.conn.Close()
}

func (c *imapClient) readLine() (string, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(25 * time.Second))
	line, err := c.br.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

var literalSizeRe = regexp.MustCompile(`\{(\d+)\}$`)

func (c *imapClient) cmd(command string) ([]string, [][]byte, error) {
	c.tagN++
	tag := fmt.Sprintf("A%04d", c.tagN)
	_ = c.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(c.bw, "%s %s\r\n", tag, command); err != nil {
		return nil, nil, err
	}
	if err := c.bw.Flush(); err != nil {
		return nil, nil, err
	}

	var lines []string
	var literals [][]byte
	for {
		line, err := c.readLine()
		if err != nil {
			return nil, nil, err
		}
		if m := literalSizeRe.FindStringSubmatch(line); m != nil {
			sz, _ := strconv.Atoi(m[1])
			buf := make([]byte, sz)
			_ = c.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			if _, err := io.ReadFull(c.br, buf); err != nil {
				return nil, nil, err
			}
			literals = append(literals, buf)
			// Read trailing line after literal
			tail, err := c.readLine()
			if err != nil {
				return nil, nil, err
			}
			lines = append(lines, line, tail)
			continue
		}
		if strings.HasPrefix(line, tag+" ") {
			rest := strings.TrimPrefix(line, tag+" ")
			if !strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return lines, literals, fmt.Errorf("imap %s -> %s", command, rest)
			}
			return lines, literals, nil
		}
		lines = append(lines, line)
	}
}

// GetLatestUID returns the maximum message UID currently in the folder
// (via the shared per-account ImapAccountHub to coalesce concurrent calls).
func GetLatestUID(ctx context.Context, cfg IMAPConfig) (int, error) {
	return GetIMAPHub(cfg).GetLatestUID(ctx)
}

// TestIMAPConnection verifies 163 IMAP credentials and returns latest UID.
func TestIMAPConnection(ctx context.Context, cfg IMAPConfig) (int, error) {
	return GetLatestUID(ctx, cfg)
}

var (
	styleBlockRe  = regexp.MustCompile(`(?is)<(?:style|script|head)\b[^>]*>.*?</(?:style|script|head)>`)
	blockBreakRe  = regexp.MustCompile(`(?is)</?(?:br|div|p|tr|td|li|h[1-6]|section|article)\b[^>]*>`)
	htmlTagRe     = regexp.MustCompile(`<[^>]+>`)
	multiSpaceRe  = regexp.MustCompile(`[ \t\x{00a0}]+`)
	multiNewlineRe = regexp.MustCompile(`\n{2,}`)
)

func cleanHTMLText(raw string) string {
	s := styleBlockRe.ReplaceAllString(raw, "\n")
	s = blockBreakRe.ReplaceAllString(s, "\n")
	s = htmlTagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = multiSpaceRe.ReplaceAllString(s, " ")
	s = multiNewlineRe.ReplaceAllString(s, "\n")
	return strings.TrimSpace(s)
}

func decodeHeaderValue(val string) string {
	dec := new(mime.WordDecoder)
	out, err := dec.DecodeHeader(val)
	if err != nil {
		return val
	}
	return out
}

func decodePartBody(headers mail.Header, body io.Reader) string {
	cte := strings.ToLower(strings.TrimSpace(headers.Get("Content-Transfer-Encoding")))
	var r io.Reader = body
	switch cte {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		r = quotedprintable.NewReader(body)
	}
	raw, err := io.ReadAll(io.LimitReader(r, 1<<20))
	if err != nil {
		return ""
	}
	return string(raw)
}

func extractMessageText(rawMsg []byte) (from, to, origTo, subject, body string) {
	msg, err := mail.ReadMessage(bytes.NewReader(rawMsg))
	if err != nil {
		return "", "", "", "", string(rawMsg)
	}
	from = decodeHeaderValue(msg.Header.Get("From"))
	to = decodeHeaderValue(msg.Header.Get("To"))
	origTo = decodeHeaderValue(msg.Header.Get("X-Original-To"))
	if origTo == "" {
		origTo = decodeHeaderValue(msg.Header.Get("Delivered-To"))
	}
	subject = decodeHeaderValue(msg.Header.Get("Subject"))

	ct := msg.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err == nil && strings.HasPrefix(strings.ToLower(mediaType), "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(msg.Body, params["boundary"])
		var plainParts, htmlParts []string
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			pct := strings.ToLower(p.Header.Get("Content-Type"))
			text := decodePartBody(mail.Header(p.Header), p)
			if strings.Contains(pct, "text/plain") {
				plainParts = append(plainParts, text)
			} else if strings.Contains(pct, "text/html") {
				htmlParts = append(htmlParts, cleanHTMLText(text))
			}
		}
		if len(plainParts) > 0 {
			body = strings.Join(plainParts, "\n")
		} else {
			body = strings.Join(htmlParts, "\n")
		}
	} else {
		text := decodePartBody(msg.Header, msg.Body)
		if strings.Contains(strings.ToLower(ct), "text/html") {
			text = cleanHTMLText(text)
		}
		body = text
	}
	return
}

func looksLikeAlnumNonce(cand string) bool {
	if cand == "" {
		return false
	}
	hasDigit := false
	upperCnt := 0
	lowerCnt := 0
	for i := 0; i < len(cand); i++ {
		ch := cand[i]
		if ch >= '0' && ch <= '9' {
			hasDigit = true
		} else if ch >= 'A' && ch <= 'Z' {
			upperCnt++
		} else if ch >= 'a' && ch <= 'z' {
			lowerCnt++
		}
	}
	if hasDigit {
		return true
	}
	if upperCnt >= 2 && lowerCnt >= 1 {
		return true
	}
	// Accept mixed-case tokens with interior uppercase letter (e.g. "kfxgzAza") while excluding normal TitleCase words (e.g. "Password").
	if upperCnt == 1 && lowerCnt >= 1 && !(cand[0] >= 'A' && cand[0] <= 'Z') {
		return true
	}
	return false
}

// ExtractOTPWithOptions extracts a numeric verification code or, when allowAlnum=true,
// an alphanumeric Account Center nonce (e.g. 8-char "As3hE3fs" or mixed-case "WeDQfAXD" / "kfxgzAza").
// Lengths are evaluated in caller-specified digitsList order (e.g. 8 before 6) so a stray
// 6-digit number does not shadow an 8-char Account Center nonce.
func ExtractOTPWithOptions(text string, allowAlnum bool, digitsList ...int) string {
	if len(digitsList) == 0 {
		digitsList = []int{6}
	}
	for _, d := range digitsList {
		kwRe := regexp.MustCompile(fmt.Sprintf(`(?i)(?:コード|코드|验证码|驗證碼|確認碼|代碼|รหัส|código|codigo|code|OTP)[^\d\n]{0,20}(\d{%d})(?:\D|$)`, d))
		if m := kwRe.FindStringSubmatch(text); len(m) > 1 {
			return m[1]
		}
		lineRe := regexp.MustCompile(fmt.Sprintf(`(?m)^\s*(\d{%d})\s*$`, d))
		if m := lineRe.FindStringSubmatch(text); len(m) > 1 {
			return m[1]
		}
		if allowAlnum {
			kwAlnumRe := regexp.MustCompile(fmt.Sprintf(`(?i)(?:コード|코드|인증|입력|验证码|驗證碼|確認碼|代碼|รหัส|código|codigo|confirmación|continuar|code|OTP|继续|continue|入力)[^A-Za-z0-9]{0,36}([A-Za-z0-9]{%d})(?:[^A-Za-z0-9]|$)`, d))
			for _, m := range kwAlnumRe.FindAllStringSubmatch(text, -1) {
				if len(m) > 1 && looksLikeAlnumNonce(m[1]) {
					return m[1]
				}
			}
			lineAlnumRe := regexp.MustCompile(fmt.Sprintf(`(?m)^\s*([A-Za-z0-9]{%d})\s*$`, d))
			for _, m := range lineAlnumRe.FindAllStringSubmatch(text, -1) {
				if len(m) > 1 && looksLikeAlnumNonce(m[1]) {
					return m[1]
				}
			}
		}
	}
	for _, d := range digitsList {
		anyRe := regexp.MustCompile(fmt.Sprintf(`(?:^|\D)(\d{%d})(?:\D|$)`, d))
		if m := anyRe.FindStringSubmatch(text); len(m) > 1 {
			return m[1]
		}
	}
	return ""
}

// ExtractOTP extracts a numeric verification code (e.g. 6 or 8 digits) matching fetch_163_mail.py rules.
func ExtractOTP(text string, digitsList ...int) string {
	return ExtractOTPWithOptions(text, false, digitsList...)
}

type imapRecord struct {
	uid           int
	senderLower   string
	combinedLower string
	text          string
}

type imapHubKey struct {
	host     string
	port     int
	email    string
	authCode string
	folder   string
}

// ImapAccountHub coalesces concurrent UID queries and OTP polling for the same 163 IMAP mailbox
// onto a single persistent connection throttled at most once per second.
type ImapAccountHub struct {
	cfg IMAPConfig

	mu            sync.Mutex
	notifyCh      chan struct{}
	waiters       map[int]int
	nextWaiterID  int
	pollBusy      bool
	lastPollTS    time.Time
	lastUIDTS     time.Time
	maxUID        int
	minScannedUID int
	hasMinScanned bool
	seenUIDs      map[int]bool
	records       map[int]imapRecord
	client        *imapClient
	needsSelect   bool
	lastErr       error
	lastErrGen    int
	pollGen       int
}

var (
	imapHubsMu sync.Mutex
	imapHubs   = make(map[imapHubKey]*ImapAccountHub)
)

func normalizeIMAPConfig(cfg IMAPConfig) IMAPConfig {
	out := cfg
	if strings.TrimSpace(out.Host) == "" {
		out.Host = DefaultIMAPHost
	} else {
		out.Host = strings.TrimSpace(out.Host)
	}
	if out.Port <= 0 {
		out.Port = DefaultIMAPPort
	}
	out.Email = strings.TrimSpace(out.Email)
	if strings.TrimSpace(out.Folder) == "" {
		out.Folder = "INBOX"
	} else {
		out.Folder = strings.TrimSpace(out.Folder)
	}
	return out
}

// NewImapAccountHub constructs a dedicated ImapAccountHub instance.
func NewImapAccountHub(cfg IMAPConfig) *ImapAccountHub {
	return &ImapAccountHub{
		cfg:      normalizeIMAPConfig(cfg),
		notifyCh: make(chan struct{}),
		waiters:  make(map[int]int),
		seenUIDs: make(map[int]bool),
		records:  make(map[int]imapRecord),
	}
}

// GetIMAPHub returns the shared hub for a mailbox when using the default dialer,
// or an isolated hub when a custom Dialer is injected (e.g. unit tests).
func GetIMAPHub(cfg IMAPConfig) *ImapAccountHub {
	ncfg := normalizeIMAPConfig(cfg)
	if ncfg.Dialer != nil {
		return NewImapAccountHub(ncfg)
	}
	key := imapHubKey{
		host:     strings.ToLower(ncfg.Host),
		port:     ncfg.Port,
		email:    strings.ToLower(ncfg.Email),
		authCode: ncfg.AuthCode,
		folder:   ncfg.Folder,
	}
	imapHubsMu.Lock()
	defer imapHubsMu.Unlock()
	if h, ok := imapHubs[key]; ok {
		return h
	}
	h := NewImapAccountHub(ncfg)
	imapHubs[key] = h
	return h
}

func (h *ImapAccountHub) notifyLocked() {
	close(h.notifyCh)
	h.notifyCh = make(chan struct{})
}

func (h *ImapAccountHub) maybeCloseIdleClientLocked() *imapClient {
	if len(h.waiters) == 0 && !h.pollBusy && h.client != nil {
		cli := h.client
		h.client = nil
		h.needsSelect = false
		h.hasMinScanned = false
		h.minScannedUID = 0
		h.lastPollTS = time.Time{}
		return cli
	}
	return nil
}

func (h *ImapAccountHub) findMatchLocked(minUID int, targetLower string, allowAlnum bool, digitsList []int) string {
	if len(h.records) == 0 {
		return ""
	}
	uids := make([]int, 0, len(h.records))
	for uid := range h.records {
		if uid > minUID {
			uids = append(uids, uid)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(uids)))
	for _, uid := range uids {
		rec := h.records[uid]
		if !strings.Contains(rec.senderLower, "meta") && !strings.Contains(rec.senderLower, "muse") && !strings.Contains(rec.senderLower, "facebook") {
			continue
		}
		if targetLower != "" && !strings.Contains(rec.combinedLower, targetLower) {
			continue
		}
		if code := ExtractOTPWithOptions(rec.text, allowAlnum, digitsList...); code != "" {
			return code
		}
	}
	return ""
}

// GetLatestUID returns the mailbox max UID with 1-second coalesced caching.
func (h *ImapAccountHub) GetLatestUID(ctx context.Context) (int, error) {
	h.mu.Lock()
	for {
		if h.maxUID > 0 && !h.lastUIDTS.IsZero() && time.Since(h.lastUIDTS) < time.Second {
			uid := h.maxUID
			h.mu.Unlock()
			return uid, nil
		}
		if !h.pollBusy {
			h.pollBusy = true
			break
		}
		waitCh := h.notifyCh
		h.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-waitCh:
		case <-time.After(500 * time.Millisecond):
		}
		h.mu.Lock()
	}
	cli := h.client
	needsSelect := h.needsSelect
	h.mu.Unlock()

	tempClient := false
	latest := 0
	var opErr error
	if cli == nil {
		cli, opErr = connectIMAP(ctx, h.cfg)
		if opErr == nil {
			tempClient = true
			needsSelect = false
		}
	} else if needsSelect {
		if _, _, err := cli.cmd("EXAMINE " + quoteIMAP(h.cfg.Folder)); err != nil {
			cli.Close()
			cli = nil
			opErr = err
		}
	}
	if opErr == nil && cli != nil {
		lines, _, err := cli.cmd("UID SEARCH ALL")
		if err != nil {
			opErr = err
			if tempClient {
				cli.Close()
				cli = nil
			} else {
				cli.Close()
				cli = nil
			}
			needsSelect = false
		} else {
			for _, ln := range lines {
				if strings.HasPrefix(strings.ToUpper(ln), "* SEARCH") {
					fields := strings.Fields(ln)
					for _, f := range fields[2:] {
						if v, err := strconv.Atoi(f); err == nil && v > latest {
							latest = v
						}
					}
				}
			}
			needsSelect = true
		}
	}

	h.mu.Lock()
	h.pollBusy = false
	if latest > h.maxUID {
		h.maxUID = latest
	}
	h.lastUIDTS = time.Now()
	if tempClient && cli != nil {
		if len(h.waiters) > 0 && h.client == nil {
			h.client = cli
			h.needsSelect = needsSelect
			cli = nil
		}
	} else {
		h.client = cli
		h.needsSelect = needsSelect
	}
	h.notifyLocked()
	h.mu.Unlock()

	if tempClient && cli != nil {
		cli.Close()
	}
	if opErr != nil {
		return 0, opErr
	}
	return latest, nil
}

// PollMetaOTP waits for a matching Meta/Muse verification code using the hub's shared connection.
func (h *ImapAccountHub) PollMetaOTP(ctx context.Context, targetEmail string, minUID int, timeout, interval time.Duration, allowAlnum bool, digitsList ...int) (string, error) {
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	if interval <= 0 {
		interval = time.Second
	}
	if len(digitsList) == 0 {
		digitsList = []int{6}
	}
	pollTick := interval
	if pollTick < 500*time.Millisecond {
		pollTick = 500 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	targetLower := strings.ToLower(strings.TrimSpace(targetEmail))

	h.mu.Lock()
	h.nextWaiterID++
	waiterID := h.nextWaiterID
	h.waiters[waiterID] = minUID
	if h.hasMinScanned && minUID < h.minScannedUID {
		h.minScannedUID = minUID
		h.lastPollTS = time.Time{}
	}
	h.notifyLocked()
	h.mu.Unlock()

	defer func() {
		var idleCli *imapClient
		h.mu.Lock()
		delete(h.waiters, waiterID)
		idleCli = h.maybeCloseIdleClientLocked()
		h.notifyLocked()
		h.mu.Unlock()
		if idleCli != nil {
			idleCli.Close()
		}
	}()

	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}

		var cliToPoll *imapClient
		var needsSelect bool
		var queryMinUID int
		var waitFor time.Duration
		var waitCh chan struct{}
		canPoll := false

		h.mu.Lock()
		if code := h.findMatchLocked(minUID, targetLower, allowAlnum, digitsList); code != "" {
			h.mu.Unlock()
			return code, nil
		}
		now := time.Now()
		if !now.Before(deadline) {
			err := h.lastErr
			sameGen := h.lastErrGen == h.pollGen && err != nil
			h.mu.Unlock()
			if sameGen {
				return "", err
			}
			return "", fmt.Errorf("timeout waiting for Meta OTP (%s)", targetEmail)
		}
		effTick := pollTick
		if len(h.waiters) > 1 && effTick > time.Second {
			effTick = time.Second
		}
		if !h.pollBusy && (h.lastPollTS.IsZero() || now.Sub(h.lastPollTS) >= effTick) {
			h.pollBusy = true
			canPoll = true
			cliToPoll = h.client
			needsSelect = h.needsSelect
			queryMinUID = minUID
			first := true
			for _, wMin := range h.waiters {
				if first || wMin < queryMinUID {
					queryMinUID = wMin
					first = false
				}
			}
		} else {
			if h.lastPollTS.IsZero() {
				waitFor = effTick
			} else {
				elapsed := now.Sub(h.lastPollTS)
				if elapsed < 0 {
					elapsed = 0
				}
				waitFor = effTick - elapsed
			}
			rem := deadline.Sub(now)
			if waitFor > rem {
				waitFor = rem
			}
			if waitFor < 50*time.Millisecond {
				waitFor = 50 * time.Millisecond
			}
			waitCh = h.notifyCh
		}
		h.mu.Unlock()

		if !canPoll {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-waitCh:
			case <-time.After(waitFor):
			}
			continue
		}

		// Single poller executes one IMAP fetch; sibling goroutines reuse cached records.
		var fetchedRecords []imapRecord
		var fetchedSeen []int
		var pollErr error

		if cliToPoll == nil {
			cliToPoll, pollErr = connectIMAP(ctx, h.cfg)
			needsSelect = false
		} else if needsSelect {
			if _, _, err := cliToPoll.cmd("EXAMINE " + quoteIMAP(h.cfg.Folder)); err != nil {
				cliToPoll.Close()
				cliToPoll = nil
				needsSelect = false
				pollErr = err
			}
		}

		if pollErr == nil && cliToPoll != nil {
			criteria := "ALL"
			if queryMinUID > 0 {
				criteria = fmt.Sprintf("UID %d:*", queryMinUID+1)
			}
			lines, _, err := cliToPoll.cmd("UID SEARCH " + criteria)
			if err != nil {
				cliToPoll.Close()
				cliToPoll = nil
				needsSelect = false
				pollErr = err
			} else {
				needsSelect = true
				h.mu.Lock()
				var uids []int
				for _, ln := range lines {
					if strings.HasPrefix(strings.ToUpper(ln), "* SEARCH") {
						for _, f := range strings.Fields(ln)[2:] {
							if v, err := strconv.Atoi(f); err == nil && v > queryMinUID && !h.seenUIDs[v] {
								uids = append(uids, v)
							}
						}
					}
				}
				h.mu.Unlock()

				sort.Sort(sort.Reverse(sort.IntSlice(uids)))
				for _, uid := range uids {
					_, lits, fErr := cliToPoll.cmd(fmt.Sprintf("UID FETCH %d (BODY.PEEK[])", uid))
					if fErr != nil || len(lits) == 0 {
						_, lits, fErr = cliToPoll.cmd(fmt.Sprintf("UID FETCH %d (RFC822)", uid))
					}
					if fErr != nil || len(lits) == 0 {
						continue
					}
					fetchedSeen = append(fetchedSeen, uid)
					from, to, origTo, subject, body := extractMessageText(lits[0])
					fromLow := strings.ToLower(from)
					if !strings.Contains(fromLow, "meta") && !strings.Contains(fromLow, "muse") && !strings.Contains(fromLow, "facebook") {
						continue
					}
					combinedLow := strings.ToLower(to + "\n" + origTo + "\n" + subject + "\n" + body)
					fetchedRecords = append(fetchedRecords, imapRecord{
						uid:           uid,
						senderLower:   fromLow,
						combinedLower: combinedLow,
						text:          subject + "\n" + body,
					})
				}
			}
		}

		h.mu.Lock()
		h.pollBusy = false
		h.client = cliToPoll
		h.needsSelect = needsSelect
		for _, uid := range fetchedSeen {
			h.seenUIDs[uid] = true
			if uid > h.maxUID {
				h.maxUID = uid
			}
		}
		for _, rec := range fetchedRecords {
			h.records[rec.uid] = rec
			if rec.uid > h.maxUID {
				h.maxUID = rec.uid
			}
		}
		if len(h.records) > 150 {
			keys := make([]int, 0, len(h.records))
			for k := range h.records {
				keys = append(keys, k)
			}
			sort.Ints(keys)
			for _, oldK := range keys[:len(keys)-100] {
				delete(h.records, oldK)
			}
		}
		if len(h.seenUIDs) > 2000 {
			keys := make([]int, 0, len(h.seenUIDs))
			for k := range h.seenUIDs {
				keys = append(keys, k)
			}
			sort.Ints(keys)
			for _, oldK := range keys[:len(keys)-1000] {
				delete(h.seenUIDs, oldK)
			}
		}
		if !h.hasMinScanned || queryMinUID < h.minScannedUID {
			h.minScannedUID = queryMinUID
			h.hasMinScanned = true
		}
		h.lastPollTS = time.Now()
		if len(fetchedSeen) > 0 {
			h.lastUIDTS = h.lastPollTS
		}
		h.pollGen++
		if pollErr != nil {
			h.lastErr = pollErr
			h.lastErrGen = h.pollGen
		} else {
			h.lastErr = nil
		}
		h.notifyLocked()

		if code := h.findMatchLocked(minUID, targetLower, allowAlnum, digitsList); code != "" {
			h.mu.Unlock()
			return code, nil
		}
		if !time.Now().Before(deadline) {
			h.mu.Unlock()
			if pollErr != nil {
				return "", pollErr
			}
			return "", fmt.Errorf("timeout waiting for Meta OTP (%s)", targetEmail)
		}
		waitTick := pollTick
		if len(h.waiters) > 1 && waitTick > time.Second {
			waitTick = time.Second
		}
		if rem := time.Until(deadline); rem < waitTick {
			waitTick = rem
		}
		if waitTick < 50*time.Millisecond {
			waitTick = 50 * time.Millisecond
		}
		nextWaitCh := h.notifyCh
		h.mu.Unlock()

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-nextWaitCh:
		case <-time.After(waitTick):
		}
	}
}

// PollMetaOTPWithOptions polls 163 IMAP inbox via the shared per-account hub, with optional alphanumeric nonce support.
func PollMetaOTPWithOptions(ctx context.Context, cfg IMAPConfig, targetEmail string, minUID int, timeout, interval time.Duration, allowAlnum bool, digitsList ...int) (string, error) {
	return GetIMAPHub(cfg).PollMetaOTP(ctx, targetEmail, minUID, timeout, interval, allowAlnum, digitsList...)
}

// PollMetaOTP polls 163 IMAP inbox for a Meta/Muse verification code newer than minUID.
func PollMetaOTP(ctx context.Context, cfg IMAPConfig, targetEmail string, minUID int, timeout, interval time.Duration, digitsList ...int) (string, error) {
	return PollMetaOTPWithOptions(ctx, cfg, targetEmail, minUID, timeout, interval, false, digitsList...)
}
