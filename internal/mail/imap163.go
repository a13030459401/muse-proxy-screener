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
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/transform"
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
	conn   net.Conn
	br     *bufio.Reader
	bw     *bufio.Writer
	tagN   int
	exists int
}

type imapFetchItem struct {
	Seq        int
	UID        int
	HeaderLine string
	TailLine   string
	Literal    []byte
}

var (
	existsRe     = regexp.MustCompile(`(?i)^\*\s+(\d+)\s+EXISTS\b`)
	fetchStartRe = regexp.MustCompile(`(?i)^\*\s+(\d+)\s+FETCH\b`)
	uidInFetchRe = regexp.MustCompile(`(?i)\bUID\s+(\d+)\b`)
)

func parseExistsCount(lines []string) int {
	exists := 0
	for _, ln := range lines {
		if m := existsRe.FindStringSubmatch(strings.TrimSpace(ln)); len(m) > 1 {
			if v, err := strconv.Atoi(m[1]); err == nil && v >= 0 {
				exists = v
			}
		}
	}
	return exists
}

func (c *imapClient) examine(folder string) error {
	if folder == "" {
		folder = "INBOX"
	}
	lines, _, err := c.cmd("EXAMINE " + quoteIMAP(folder))
	if err != nil {
		return err
	}
	c.exists = parseExistsCount(lines)
	return nil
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
		hostLow := strings.ToLower(host)
		if strings.Contains(hostLow, "163.com") || strings.Contains(hostLow, "126.com") || strings.Contains(hostLow, "yeah.net") {
			c.Close()
			return nil, fmt.Errorf("imap ID failed: %w", err)
		}
	}

	folder := cfg.Folder
	if folder == "" {
		folder = "INBOX"
	}
	if err := c.examine(folder); err != nil {
		c.Close()
		return nil, fmt.Errorf("imap select %s failed: %w", folder, err)
	}
	return c, nil
}

func quoteIMAP(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(s)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func redactIMAPCommand(command string) string {
	if len(command) >= 6 && strings.EqualFold(command[:6], "LOGIN ") {
		return "LOGIN <redacted>"
	}
	return command
}

func (c *imapClient) Close() {
	if c == nil || c.conn == nil {
		return
	}
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	c.tagN++
	_, _ = fmt.Fprintf(c.bw, "A%04d LOGOUT\r\n", c.tagN)
	_ = c.bw.Flush()
	_ = c.conn.Close()
}

const maxIMAPLineBytes = 2 * 1024 * 1024

func (c *imapClient) readLine() (string, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(25 * time.Second))
	var buf []byte
	for {
		frag, err := c.br.ReadSlice('\n')
		if len(buf)+len(frag) > maxIMAPLineBytes {
			return "", fmt.Errorf("imap response line too long (>%d bytes)", maxIMAPLineBytes)
		}
		buf = append(buf, frag...)
		if err == nil {
			break
		}
		if err != bufio.ErrBufferFull {
			return "", err
		}
	}
	return strings.TrimRight(string(buf), "\r\n"), nil
}

var literalSizeRe = regexp.MustCompile(`\{(\d+)\}$`)

const (
	maxBufferedIMAPLiteral = 1536 * 1024
	maxDrainIMAPLiteral    = 12 * 1024 * 1024
)

func (c *imapClient) readLiteral(sz int) ([]byte, error) {
	if sz < 0 {
		return nil, fmt.Errorf("invalid imap literal size: %d", sz)
	}
	if sz > maxDrainIMAPLiteral {
		return nil, fmt.Errorf("imap literal too large: %d bytes", sz)
	}
	keep := sz
	if keep > maxBufferedIMAPLiteral {
		keep = maxBufferedIMAPLiteral
	}
	buf := make([]byte, keep)
	_ = c.conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	if keep > 0 {
		if _, err := io.ReadFull(c.br, buf); err != nil {
			return nil, err
		}
	}
	if extra := sz - keep; extra > 0 {
		if _, err := io.CopyN(io.Discard, c.br, int64(extra)); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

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
		if strings.HasPrefix(line, tag+" ") {
			rest := strings.TrimPrefix(line, tag+" ")
			if !strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return lines, literals, fmt.Errorf("imap %s -> %s", redactIMAPCommand(command), rest)
			}
			return lines, literals, nil
		}
		lines = append(lines, line)
		if strings.HasPrefix(line, "* ") {
			curLine := line
			for {
				m := literalSizeRe.FindStringSubmatch(curLine)
				if m == nil {
					break
				}
				sz, _ := strconv.Atoi(m[1])
				buf, err := c.readLiteral(sz)
				if err != nil {
					return nil, nil, err
				}
				literals = append(literals, buf)
				tail, err := c.readLine()
				if err != nil {
					return nil, nil, err
				}
				lines = append(lines, tail)
				curLine = tail
			}
		}
	}
}

func parseUIDFromFetchLine(ln string) int {
	if m := uidInFetchRe.FindStringSubmatch(ln); len(m) > 1 {
		v, _ := strconv.Atoi(m[1])
		return v
	}
	return 0
}

func (c *imapClient) cmdFetchItems(command string) ([]imapFetchItem, error) {
	c.tagN++
	tag := fmt.Sprintf("A%04d", c.tagN)
	_ = c.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err := fmt.Fprintf(c.bw, "%s %s\r\n", tag, command); err != nil {
		return nil, err
	}
	if err := c.bw.Flush(); err != nil {
		return nil, err
	}

	var items []imapFetchItem
	var cur *imapFetchItem
	flushCur := func() {
		if cur != nil {
			items = append(items, *cur)
			cur = nil
		}
	}
	for {
		line, err := c.readLine()
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, tag+" ") {
			flushCur()
			rest := strings.TrimPrefix(line, tag+" ")
			if !strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return items, fmt.Errorf("imap %s -> %s", redactIMAPCommand(command), rest)
			}
			return items, nil
		}
		if m := fetchStartRe.FindStringSubmatch(line); len(m) > 1 {
			flushCur()
			seq, _ := strconv.Atoi(m[1])
			cur = &imapFetchItem{
				Seq:        seq,
				UID:        parseUIDFromFetchLine(line),
				HeaderLine: line,
			}
		} else if cur != nil && cur.UID == 0 {
			if uid := parseUIDFromFetchLine(line); uid > 0 {
				cur.UID = uid
			}
		}
		if strings.HasPrefix(line, "* ") {
			curLine := line
			hadLit := false
			for {
				m := literalSizeRe.FindStringSubmatch(curLine)
				if m == nil {
					break
				}
				hadLit = true
				sz, _ := strconv.Atoi(m[1])
				buf, err := c.readLiteral(sz)
				if err != nil {
					return nil, err
				}
				tail, err := c.readLine()
				if err != nil {
					return nil, err
				}
				if cur != nil {
					if len(cur.Literal) == 0 {
						cur.Literal = buf
					}
					if cur.TailLine == "" {
						cur.TailLine = tail
					} else {
						cur.TailLine += " " + tail
					}
					if cur.UID == 0 {
						cur.UID = parseUIDFromFetchLine(tail)
					}
				}
				curLine = tail
			}
			if hadLit {
				continue
			}
		}
		if cur != nil && !fetchStartRe.MatchString(line) {
			if cur.TailLine == "" {
				cur.TailLine = line
			} else {
				cur.TailLine += " " + line
			}
		}
	}
}

// GetLatestUID returns the maximum message UID currently in the folder
// (via the shared per-account ImapAccountHub to coalesce concurrent calls).
func GetLatestUID(ctx context.Context, cfg IMAPConfig) (int, error) {
	return GetIMAPHub(cfg).GetLatestUID(ctx)
}

// TestIMAPConnection verifies 163 IMAP credentials and returns latest UID (bypassing 1s UID cache).
func TestIMAPConnection(ctx context.Context, cfg IMAPConfig) (int, error) {
	return GetIMAPHub(cfg).GetLatestUIDUncached(ctx)
}

var (
	styleBlockRe   = regexp.MustCompile(`(?is)<(?:style|script|head)\b[^>]*>.*?</(?:style|script|head)>`)
	blockBreakRe   = regexp.MustCompile(`(?is)</?(?:br|div|p|tr|td|li|h[1-6]|section|article)\b[^>]*>`)
	htmlTagRe      = regexp.MustCompile(`<[^>]+>`)
	multiSpaceRe   = regexp.MustCompile(`[ \t\x{00a0}]+`)
	multiNewlineRe = regexp.MustCompile(`\n{2,}`)
	ctCharsetRe    = regexp.MustCompile(`(?i)charset\s*=\s*["']?([A-Za-z0-9._-]+)["']?`)
	beijingLoc     = time.FixedZone("CST", 8*3600)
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

func encodingForCharset(charset string) encoding.Encoding {
	cs := strings.ToLower(strings.TrimSpace(strings.Trim(charset, `"'`)))
	switch cs {
	case "gbk", "gb2312", "gb-2312", "gb_2312-80", "gb18030", "x-gbk", "cp936", "ms936", "chinese":
		return simplifiedchinese.GB18030
	case "hz-gb-2312":
		return simplifiedchinese.HZGB2312
	case "big5", "big5-hkscs", "csbig5", "cn-big5":
		return traditionalchinese.Big5
	case "iso-8859-1", "latin1", "latin-1", "iso_8859-1":
		return charmap.ISO8859_1
	case "windows-1252", "cp1252":
		return charmap.Windows1252
	case "windows-1251", "cp1251":
		return charmap.Windows1251
	case "koi8-r":
		return charmap.KOI8R
	default:
		return nil
	}
}

func charsetFromContentType(ct string) string {
	if ct == "" {
		return ""
	}
	if _, params, err := mime.ParseMediaType(ct); err == nil {
		if cs := strings.TrimSpace(params["charset"]); cs != "" {
			return cs
		}
	}
	if m := ctCharsetRe.FindStringSubmatch(ct); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func decodeCharsetBytes(raw []byte, charset string) string {
	if len(raw) == 0 {
		return ""
	}
	if enc := encodingForCharset(charset); enc != nil {
		if decoded, _, err := transform.Bytes(enc.NewDecoder(), raw); err == nil {
			return string(decoded)
		}
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	if decoded, _, err := transform.Bytes(simplifiedchinese.GB18030.NewDecoder(), raw); err == nil {
		return string(decoded)
	}
	return string(raw)
}

func decodeHeaderValue(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	dec := &mime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			if enc := encodingForCharset(charset); enc != nil {
				return transform.NewReader(input, enc.NewDecoder()), nil
			}
			return input, nil
		},
	}
	if out, err := dec.DecodeHeader(val); err == nil {
		if !utf8.ValidString(out) {
			return decodeCharsetBytes([]byte(out), "")
		}
		return out
	}
	if !utf8.ValidString(val) {
		return decodeCharsetBytes([]byte(val), "")
	}
	return val
}

func formatMailDate(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if t, err := mail.ParseDate(raw); err == nil {
		return t.In(beijingLoc).Format("2006-01-02 15:04:05")
	}
	return raw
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
	cs := charsetFromContentType(headers.Get("Content-Type"))
	return decodeCharsetBytes(raw, cs)
}

func collectMultipartBodies(ct string, body io.Reader, depth int, plainParts, htmlParts *[]string) {
	if depth > 5 {
		return
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") || params["boundary"] == "" {
		return
	}
	mr := multipart.NewReader(body, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err != nil {
			break
		}
		disp := strings.ToLower(p.Header.Get("Content-Disposition"))
		if strings.HasPrefix(disp, "attachment") {
			_, _ = io.CopyN(io.Discard, p, 2<<20)
			continue
		}
		pct := p.Header.Get("Content-Type")
		pctLower := strings.ToLower(pct)
		if strings.HasPrefix(pctLower, "multipart/") {
			collectMultipartBodies(pct, p, depth+1, plainParts, htmlParts)
			continue
		}
		isHTML := strings.Contains(pctLower, "text/html")
		isPlain := strings.Contains(pctLower, "text/plain") || strings.TrimSpace(pctLower) == ""
		if !isHTML && !isPlain {
			continue
		}
		text := decodePartBody(mail.Header(p.Header), p)
		if isHTML {
			*htmlParts = append(*htmlParts, text)
		} else {
			*plainParts = append(*plainParts, text)
		}
	}
}

func extractMessageParts(rawMsg []byte) (from, to, origTo, subject, dateStr, bodyText, bodyHTML string) {
	msg, err := mail.ReadMessage(bytes.NewReader(rawMsg))
	if err != nil {
		rawText := strings.TrimSpace(decodeCharsetBytes(rawMsg, ""))
		return "", "", "", "", "", rawText, ""
	}
	from = decodeHeaderValue(msg.Header.Get("From"))
	to = decodeHeaderValue(msg.Header.Get("To"))
	for _, h := range []string{"X-Original-To", "Delivered-To", "Envelope-To", "X-Envelope-To"} {
		if v := decodeHeaderValue(msg.Header.Get(h)); v != "" {
			if origTo == "" {
				origTo = v
			} else if !strings.Contains(strings.ToLower(origTo), strings.ToLower(v)) {
				origTo += ", " + v
			}
		}
	}
	subject = decodeHeaderValue(msg.Header.Get("Subject"))
	dateStr = formatMailDate(msg.Header.Get("Date"))

	ct := msg.Header.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ct)
	if err == nil && strings.HasPrefix(strings.ToLower(mediaType), "multipart/") && params["boundary"] != "" {
		var plainParts, htmlParts []string
		collectMultipartBodies(ct, msg.Body, 0, &plainParts, &htmlParts)
		if len(htmlParts) > 0 {
			bodyHTML = strings.TrimSpace(strings.Join(htmlParts, "\n"))
		}
		if len(plainParts) > 0 {
			bodyText = strings.TrimSpace(strings.Join(plainParts, "\n"))
		}
		if bodyText == "" && bodyHTML != "" {
			bodyText = cleanHTMLText(bodyHTML)
		}
	} else {
		text := decodePartBody(msg.Header, msg.Body)
		if strings.Contains(strings.ToLower(ct), "text/html") {
			bodyHTML = strings.TrimSpace(text)
			bodyText = cleanHTMLText(text)
		} else {
			bodyText = strings.TrimSpace(text)
		}
	}
	return
}

func extractMessageText(rawMsg []byte) (from, to, origTo, subject, body string) {
	from, to, origTo, subject, _, body, _ = extractMessageParts(rawMsg)
	return
}

var commonCamelBrands = map[string]bool{
	"whatsapp": true, "linkedin": true, "appstore": true, "onedrive": true,
	"facebook": true, "instagram": true, "telegram": true, "playstore": true,
	"snapchat": true, "icloudid": true, "fastmail": true, "protonme": true,
}

func looksLikeAlnumNonce(cand string) bool {
	if cand == "" {
		return false
	}
	if commonCamelBrands[strings.ToLower(cand)] {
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

type otpRegexSet struct {
	kwRe        *regexp.Regexp
	lineRe      *regexp.Regexp
	kwAlnumRe   *regexp.Regexp
	lineAlnumRe *regexp.Regexp
	anyRe       *regexp.Regexp
}

var (
	otpRegexMu    sync.RWMutex
	otpRegexCache = make(map[int]otpRegexSet)
)

func getOTPRegexSet(d int) otpRegexSet {
	otpRegexMu.RLock()
	rs, ok := otpRegexCache[d]
	otpRegexMu.RUnlock()
	if ok {
		return rs
	}
	rs = otpRegexSet{
		kwRe:        regexp.MustCompile(fmt.Sprintf(`(?i)(?:コード|코드|验证码|驗證碼|確認碼|代碼|รหัส|código|codigo|code|OTP)[^\d\n]{0,20}(\d{%d})(?:\D|$)`, d)),
		lineRe:      regexp.MustCompile(fmt.Sprintf(`(?m)^\s*(\d{%d})\s*$`, d)),
		kwAlnumRe:   regexp.MustCompile(fmt.Sprintf(`(?i)(?:コード|코드|인증|입력|验证码|驗證碼|確認碼|代碼|รหัส|código|codigo|confirmación|continuar|code|OTP|继续|continue|入力)[^A-Za-z0-9]{0,36}([A-Za-z0-9]{%d})(?:[^A-Za-z0-9]|$)`, d)),
		lineAlnumRe: regexp.MustCompile(fmt.Sprintf(`(?m)^\s*([A-Za-z0-9]{%d})\s*$`, d)),
		anyRe:       regexp.MustCompile(fmt.Sprintf(`(?:^|\D)(\d{%d})(?:\D|$)`, d)),
	}
	otpRegexMu.Lock()
	otpRegexCache[d] = rs
	otpRegexMu.Unlock()
	return rs
}

func extractOTPWithOptionsCore(text string, allowAlnum bool, allowAnyFallback bool, digitsList ...int) string {
	if len(digitsList) == 0 {
		digitsList = []int{6}
	}
	for _, d := range digitsList {
		if d <= 0 || d > 32 {
			continue
		}
		rs := getOTPRegexSet(d)
		if m := rs.kwRe.FindStringSubmatch(text); len(m) > 1 {
			return m[1]
		}
		if m := rs.lineRe.FindStringSubmatch(text); len(m) > 1 {
			return m[1]
		}
		if allowAlnum {
			for _, m := range rs.kwAlnumRe.FindAllStringSubmatch(text, -1) {
				if len(m) > 1 && looksLikeAlnumNonce(m[1]) {
					return m[1]
				}
			}
			for _, m := range rs.lineAlnumRe.FindAllStringSubmatch(text, -1) {
				if len(m) > 1 && looksLikeAlnumNonce(m[1]) {
					return m[1]
				}
			}
		}
	}
	if allowAnyFallback {
		for _, d := range digitsList {
			if d <= 0 || d > 32 {
				continue
			}
			rs := getOTPRegexSet(d)
			if m := rs.anyRe.FindStringSubmatch(text); len(m) > 1 {
				return m[1]
			}
		}
	}
	return ""
}

// ExtractOTPWithOptions extracts a numeric verification code or, when allowAlnum=true,
// an alphanumeric Account Center nonce (e.g. 8-char "As3hE3fs" or mixed-case "WeDQfAXD" / "kfxgzAza").
// Lengths are evaluated in caller-specified digitsList order (e.g. 8 before 6) so a stray
// 6-digit number does not shadow an 8-char Account Center nonce.
func ExtractOTPWithOptions(text string, allowAlnum bool, digitsList ...int) string {
	return extractOTPWithOptionsCore(text, allowAlnum, true, digitsList...)
}

// ExtractOTP extracts a numeric verification code (e.g. 6 or 8 digits) matching fetch_163_mail.py rules.
func ExtractOTP(text string, digitsList ...int) string {
	return ExtractOTPWithOptions(text, false, digitsList...)
}

var (
	strictNumericOTPRe = regexp.MustCompile(`(?i)(?:コード|코드|인증코드|인증번호|验证码|驗證碼|確認碼|动态码|安全码|confirmation code|verification code|security code|one[- ]time (?:code|passcode|password)|passcode|OTP|código|codigo|PIN)[^\d#\n]{0,24}(\d{6}|\d{8})(?:\D|$)`)
	looseNumericOTPRe  = regexp.MustCompile(`(?i)(?:コード|코드|验证码|驗證碼|確認碼|代碼|รหัส|código|codigo|code|OTP)[^\d#\n]{0,20}(\d{6}|\d{8})(?:\D|$)`)
	standaloneNumOTPRe = regexp.MustCompile(`(?m)^\s*(\d{6}|\d{8})\s*$`)
	short4DigitOTPRe   = regexp.MustCompile(`(?i)(?:验证码|驗證碼|確認碼|动态码|安全码|verification code|security code|OTP|passcode|PIN)[^\d#\n]{0,16}(\d{4})(?:\D|$)`)
	nonHex6Or8NumRe    = regexp.MustCompile(`(?:^|[^#\da-zA-Z])(\d{6}|\d{8})(?:[^a-zA-Z\d]|$)`)
)

// ExtractBestVerificationCode extracts the most likely OTP/nonce from email subject and body
// for general providers (Meta/OpenAI/Google/GitHub/Cloudflare/163 etc.), including 6/8-digit
// codes, 8-char alphanumeric Account Center nonces, and explicit 4-digit PINs.
func ExtractBestVerificationCode(subject, body string) string {
	combined := strings.TrimSpace(subject) + "\n" + strings.TrimSpace(body)
	if strings.TrimSpace(combined) == "" {
		return ""
	}
	if m := strictNumericOTPRe.FindStringSubmatch(combined); len(m) > 1 {
		return m[1]
	}
	if code := extractOTPWithOptionsCore(combined, true, false, 8); code != "" {
		return code
	}
	if m := looseNumericOTPRe.FindStringSubmatch(combined); len(m) > 1 {
		return m[1]
	}
	if m := standaloneNumOTPRe.FindStringSubmatch(combined); len(m) > 1 {
		return m[1]
	}
	if m := short4DigitOTPRe.FindStringSubmatch(combined); len(m) > 1 {
		v := m[1]
		if !strings.HasPrefix(v, "19") && !strings.HasPrefix(v, "20") {
			return v
		}
	}
	for _, m := range nonHex6Or8NumRe.FindAllStringSubmatch(combined, -1) {
		if len(m) > 1 {
			return m[1]
		}
	}
	return ""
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
	if len(imapHubs) >= 16 {
		for k, oldHub := range imapHubs {
			oldHub.mu.Lock()
			idle := len(oldHub.waiters) == 0 && !oldHub.pollBusy && oldHub.client == nil
			oldHub.mu.Unlock()
			if idle {
				delete(imapHubs, k)
				if len(imapHubs) < 16 {
					break
				}
			}
		}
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
		h.records = make(map[int]imapRecord)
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
	return h.getLatestUID(ctx, false)
}

// GetLatestUIDUncached bypasses the 1-second cache (used by TestIMAPConnection).
func (h *ImapAccountHub) GetLatestUIDUncached(ctx context.Context) (int, error) {
	return h.getLatestUID(ctx, true)
}

func (h *ImapAccountHub) getLatestUID(ctx context.Context, bypassCache bool) (int, error) {
	h.mu.Lock()
	for {
		if !bypassCache && h.maxUID > 0 && !h.lastUIDTS.IsZero() && time.Since(h.lastUIDTS) < time.Second {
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
		if err := cli.examine(h.cfg.Folder); err != nil {
			cli.Close()
			cli = nil
			opErr = err
		}
	}
	if opErr == nil && cli != nil {
		var err error
		if cli.exists > 0 {
			if items, fErr := cli.cmdFetchItems(fmt.Sprintf("FETCH %d (UID)", cli.exists)); fErr == nil {
				for _, it := range items {
					if it.UID > latest {
						latest = it.UID
					}
				}
				needsSelect = true
			}
		}
		if latest == 0 {
			var lines []string
			lines, _, err = cli.cmd("UID SEARCH ALL")
			if err != nil {
				opErr = err
				cli.Close()
				cli = nil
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
	}

	h.mu.Lock()
	h.pollBusy = false
	if opErr == nil {
		if latest > h.maxUID {
			h.maxUID = latest
		}
		h.lastUIDTS = time.Now()
	}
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
	idleCli := h.maybeCloseIdleClientLocked()
	h.notifyLocked()
	h.mu.Unlock()

	if idleCli != nil {
		idleCli.Close()
	}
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
			if err := cliToPoll.examine(h.cfg.Folder); err != nil {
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
				if queryMinUID <= 0 && len(uids) > 30 {
					uids = uids[:30]
				}
				publishParsedLiteral := func(uid int, raw []byte) {
					from, to, origTo, subject, body := extractMessageText(raw)
					fromLow := strings.ToLower(from)
					var rec *imapRecord
					if strings.Contains(fromLow, "meta") || strings.Contains(fromLow, "muse") || strings.Contains(fromLow, "facebook") {
						if len(body) > 32*1024 {
							body = truncateUTF8Bytes(body, 32*1024)
						}
						combinedLow := strings.ToLower(to + "\n" + origTo + "\n" + subject + "\n" + body)
						rec = &imapRecord{
							uid:           uid,
							senderLower:   fromLow,
							combinedLower: combinedLow,
							text:          subject + "\n" + body,
						}
					}
					h.mu.Lock()
					h.seenUIDs[uid] = true
					if uid > h.maxUID {
						h.maxUID = uid
					}
					if rec != nil {
						h.records[uid] = *rec
					}
					h.notifyLocked()
					h.mu.Unlock()
				}
				for start := 0; start < len(uids) && pollErr == nil; start += maxIMAPFetchBatch {
					if ctx.Err() != nil {
						pollErr = ctx.Err()
						break
					}
					end := start + maxIMAPFetchBatch
					if end > len(uids) {
						end = len(uids)
					}
					batch := uids[start:end]
					var missing []int
					if len(batch) > 1 {
						items, bErr := cliToPoll.cmdFetchItems(fmt.Sprintf("UID FETCH %s (UID BODY.PEEK[])", joinIntCSV(batch)))
						if bErr != nil {
							cliToPoll.Close()
							cliToPoll = nil
							needsSelect = false
							pollErr = bErr
							break
						}
						got := make(map[int]bool, len(items))
						for _, it := range items {
							if it.UID > 0 && len(it.Literal) > 0 {
								got[it.UID] = true
								fetchedSeen = append(fetchedSeen, it.UID)
								publishParsedLiteral(it.UID, it.Literal)
							}
						}
						for _, uid := range batch {
							if !got[uid] {
								missing = append(missing, uid)
							}
						}
					} else {
						missing = batch
					}
					for _, uid := range missing {
						if ctx.Err() != nil {
							pollErr = ctx.Err()
							break
						}
						_, lits, fErr := cliToPoll.cmd(fmt.Sprintf("UID FETCH %d (BODY.PEEK[])", uid))
						if fErr != nil {
							// Transport/framing failure (e.g. EOF, timeout, oversized literal): drop broken socket immediately.
							cliToPoll.Close()
							cliToPoll = nil
							needsSelect = false
							pollErr = fErr
							break
						}
						if len(lits) == 0 {
							_, lits, fErr = cliToPoll.cmd(fmt.Sprintf("UID FETCH %d (RFC822)", uid))
							if fErr != nil {
								cliToPoll.Close()
								cliToPoll = nil
								needsSelect = false
								pollErr = fErr
								break
							}
						}
						if len(lits) == 0 {
							continue
						}
						fetchedSeen = append(fetchedSeen, uid)
						publishParsedLiteral(uid, lits[0])
					}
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

const maxIMAPFetchBatch = 8

func joinIntCSV(nums []int) string {
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ",")
}

// PollMetaOTPWithOptions polls 163 IMAP inbox via the shared per-account hub, with optional alphanumeric nonce support.
func PollMetaOTPWithOptions(ctx context.Context, cfg IMAPConfig, targetEmail string, minUID int, timeout, interval time.Duration, allowAlnum bool, digitsList ...int) (string, error) {
	return GetIMAPHub(cfg).PollMetaOTP(ctx, targetEmail, minUID, timeout, interval, allowAlnum, digitsList...)
}

// PollMetaOTP polls 163 IMAP inbox for a Meta/Muse verification code newer than minUID.
func PollMetaOTP(ctx context.Context, cfg IMAPConfig, targetEmail string, minUID int, timeout, interval time.Duration, digitsList ...int) (string, error) {
	return PollMetaOTPWithOptions(ctx, cfg, targetEmail, minUID, timeout, interval, false, digitsList...)
}
