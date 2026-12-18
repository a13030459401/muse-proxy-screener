package mail

import (
	"bytes"
	"context"
	"fmt"
	"net/mail"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	viewerPageCacheTTL      = 8 * time.Second
	viewerDetailCacheTTL    = 10 * time.Minute
	viewerLatestCacheTTL    = 5 * time.Second
	viewerNegLatestCacheTTL = 2 * time.Second
	viewerIdleCloseTimeout  = 45 * time.Second

	maxViewerPageCacheEntries   = 10
	maxViewerDetailCacheEntries = 60
	maxViewerLatestCacheEntries = 100
	maxStoredBodyTextBytes      = 128 * 1024
	maxStoredBodyHTMLBytes      = 256 * 1024
)

type MailMessageSummary struct {
	Seq        int    `json:"seq"`
	UID        int    `json:"uid"`
	From       string `json:"from"`
	To         string `json:"to"`
	OriginalTo string `json:"original_to,omitempty"`
	Subject    string `json:"subject"`
	Date       string `json:"date"`
	OTPCode    string `json:"otp_code,omitempty"`
	Snippet    string `json:"snippet,omitempty"`
}

type MailMessageDetail struct {
	Seq        int    `json:"seq,omitempty"`
	UID        int    `json:"uid"`
	From       string `json:"from"`
	To         string `json:"to"`
	OriginalTo string `json:"original_to,omitempty"`
	Subject    string `json:"subject"`
	Date       string `json:"date"`
	OTPCode    string `json:"otp_code,omitempty"`
	Snippet    string `json:"snippet,omitempty"`
	BodyText   string `json:"body_text"`
	BodyHTML   string `json:"body_html,omitempty"`
}

type MailPageResult struct {
	Messages   []MailMessageSummary `json:"messages"`
	Total      int                  `json:"total"`
	Page       int                  `json:"page"`
	PageSize   int                  `json:"page_size"`
	TotalPages int                  `json:"total_pages"`
	HasPrev    bool                 `json:"has_prev"`
	HasNext    bool                 `json:"has_next"`
}

type cachedPageEntry struct {
	result    *MailPageResult
	fetchedAt time.Time
}

type cachedDetailEntry struct {
	detail    *MailMessageDetail
	fetchedAt time.Time
}

type cachedLatestEntry struct {
	detail    *MailMessageDetail
	fetchedAt time.Time
}

// MailViewerPool maintains an isolated read-only IMAP connection and tiny LRU/TTL caches
// for mailbox browsing and buyer latest-mail OTP queries so batch registration polling is unaffected.
type MailViewerPool struct {
	cfg       IMAPConfig
	ephemeral bool

	sem chan struct{}

	mu          sync.Mutex
	client      *imapClient
	lastUsed    time.Time
	idleTimer   *time.Timer
	pageCache   map[string]cachedPageEntry
	detailCache map[int]cachedDetailEntry
	latestCache map[string]cachedLatestEntry
}

var (
	viewerPoolsMu sync.Mutex
	viewerPools   = make(map[imapHubKey]*MailViewerPool)

	recipientAddrRe  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	validRecipientRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	headerCollapseRe = regexp.MustCompile(`[ \t\r\n]+`)
)

func newMailViewerPool(cfg IMAPConfig, ephemeral bool) *MailViewerPool {
	return &MailViewerPool{
		cfg:         normalizeIMAPConfig(cfg),
		ephemeral:   ephemeral,
		sem:         make(chan struct{}, 1),
		pageCache:   make(map[string]cachedPageEntry),
		detailCache: make(map[int]cachedDetailEntry),
		latestCache: make(map[string]cachedLatestEntry),
	}
}

var errMessageNotFound = fmt.Errorf("未找到对应的邮件内容")

func getViewerPool(cfg IMAPConfig) *MailViewerPool {
	ncfg := normalizeIMAPConfig(cfg)
	if ncfg.Dialer != nil {
		return newMailViewerPool(ncfg, true)
	}
	key := imapHubKey{
		host:     strings.ToLower(ncfg.Host),
		port:     ncfg.Port,
		email:    strings.ToLower(ncfg.Email),
		authCode: ncfg.AuthCode,
		folder:   ncfg.Folder,
	}
	viewerPoolsMu.Lock()
	defer viewerPoolsMu.Unlock()
	if p, ok := viewerPools[key]; ok {
		return p
	}
	if len(viewerPools) >= 16 {
		for k, oldP := range viewerPools {
			oldP.mu.Lock()
			hasCli := oldP.client != nil
			oldP.mu.Unlock()
			if !hasCli {
				delete(viewerPools, k)
				if len(viewerPools) < 16 {
					break
				}
			}
		}
	}
	p := newMailViewerPool(ncfg, false)
	viewerPools[key] = p
	return p
}

func (p *MailViewerPool) resetIdleTimerLocked() {
	if p.ephemeral {
		return
	}
	p.lastUsed = time.Now()
	if p.idleTimer == nil {
		p.idleTimer = time.AfterFunc(viewerIdleCloseTimeout, p.closeIfIdle)
		return
	}
	p.idleTimer.Reset(viewerIdleCloseTimeout)
}

func (p *MailViewerPool) closeIfIdle() {
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		return
	}
	p.mu.Lock()
	var cli *imapClient
	if p.client != nil && time.Since(p.lastUsed) >= viewerIdleCloseTimeout-2*time.Second {
		cli = p.client
		p.client = nil
	}
	p.mu.Unlock()
	if cli != nil {
		cli.Close()
	}
}

func (p *MailViewerPool) withClient(ctx context.Context, fn func(cli *imapClient) error) error {
	if strings.TrimSpace(p.cfg.Email) == "" || strings.TrimSpace(p.cfg.AuthCode) == "" {
		return fmt.Errorf("未配置 163 IMAP 邮箱或授权码")
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}

	p.mu.Lock()
	cli := p.client
	p.client = nil
	p.mu.Unlock()

	reused := false
	if cli != nil {
		if err := cli.examine(p.cfg.Folder); err != nil {
			cli.Close()
			cli = nil
		} else {
			reused = true
		}
	}
	if cli == nil {
		var err error
		cli, err = connectIMAP(ctx, p.cfg)
		if err != nil {
			return err
		}
	}

	err := fn(cli)
	if err != nil && reused && err != errMessageNotFound {
		// Transparent one-time reconnect if idle connection broke mid-command.
		cli.Close()
		cli, err = connectIMAP(ctx, p.cfg)
		if err != nil {
			return err
		}
		err = fn(cli)
	}

	if err != nil {
		if err == errMessageNotFound && !p.ephemeral {
			p.mu.Lock()
			p.client = cli
			p.resetIdleTimerLocked()
			p.mu.Unlock()
			return err
		}
		cli.Close()
		return err
	}
	if p.ephemeral {
		cli.Close()
		return nil
	}

	p.mu.Lock()
	p.client = cli
	p.resetIdleTimerLocked()
	p.mu.Unlock()
	return nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

func makeMailSnippet(bodyText string, maxRunes int) string {
	s := strings.TrimSpace(headerCollapseRe.ReplaceAllString(bodyText, " "))
	if s == "" || maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return strings.TrimSpace(string(runes[:maxRunes])) + "..."
}

func cloneMailDetail(d *MailMessageDetail) *MailMessageDetail {
	if d == nil {
		return nil
	}
	cp := *d
	return &cp
}

func cloneMailPage(p *MailPageResult) *MailPageResult {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Messages = make([]MailMessageSummary, len(p.Messages))
	copy(cp.Messages, p.Messages)
	return &cp
}

func (p *MailViewerPool) putDetailCache(d *MailMessageDetail) {
	if d == nil || d.UID <= 0 {
		return
	}
	stored := cloneMailDetail(d)
	stored.BodyText = truncateUTF8Bytes(stored.BodyText, maxStoredBodyTextBytes)
	stored.BodyHTML = truncateUTF8Bytes(stored.BodyHTML, maxStoredBodyHTMLBytes)

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.detailCache) >= maxViewerDetailCacheEntries {
		oldestUID := 0
		var oldestTS time.Time
		for k, v := range p.detailCache {
			if time.Since(v.fetchedAt) > viewerDetailCacheTTL {
				delete(p.detailCache, k)
				continue
			}
			if oldestUID == 0 || v.fetchedAt.Before(oldestTS) {
				oldestUID = k
				oldestTS = v.fetchedAt
			}
		}
		if len(p.detailCache) >= maxViewerDetailCacheEntries && oldestUID != 0 {
			delete(p.detailCache, oldestUID)
		}
	}
	p.detailCache[d.UID] = cachedDetailEntry{detail: stored, fetchedAt: time.Now()}
}

func (p *MailViewerPool) getCachedDetail(uid int) (*MailMessageDetail, bool) {
	if uid <= 0 {
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.detailCache[uid]
	if !ok {
		return nil, false
	}
	if time.Since(ent.fetchedAt) > viewerDetailCacheTTL {
		delete(p.detailCache, uid)
		return nil, false
	}
	return cloneMailDetail(ent.detail), true
}

func (p *MailViewerPool) putPageCache(key string, res *MailPageResult) {
	if res == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.pageCache) >= maxViewerPageCacheEntries {
		oldestKey := ""
		var oldestTS time.Time
		for k, v := range p.pageCache {
			if time.Since(v.fetchedAt) > viewerPageCacheTTL {
				delete(p.pageCache, k)
				continue
			}
			if oldestKey == "" || v.fetchedAt.Before(oldestTS) {
				oldestKey = k
				oldestTS = v.fetchedAt
			}
		}
		if len(p.pageCache) >= maxViewerPageCacheEntries && oldestKey != "" {
			delete(p.pageCache, oldestKey)
		}
	}
	p.pageCache[key] = cachedPageEntry{result: cloneMailPage(res), fetchedAt: time.Now()}
}

func (p *MailViewerPool) putLatestCache(targetLower string, detail *MailMessageDetail) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.latestCache) >= maxViewerLatestCacheEntries {
		oldestKey := ""
		var oldestTS time.Time
		for k, v := range p.latestCache {
			ttl := viewerLatestCacheTTL
			if v.detail == nil {
				ttl = viewerNegLatestCacheTTL
			}
			if time.Since(v.fetchedAt) > ttl {
				delete(p.latestCache, k)
				continue
			}
			if oldestKey == "" || v.fetchedAt.Before(oldestTS) {
				oldestKey = k
				oldestTS = v.fetchedAt
			}
		}
		if len(p.latestCache) >= maxViewerLatestCacheEntries && oldestKey != "" {
			delete(p.latestCache, oldestKey)
		}
	}
	stored := cloneMailDetail(detail)
	if stored != nil {
		stored.BodyText = truncateUTF8Bytes(stored.BodyText, maxStoredBodyTextBytes)
		stored.BodyHTML = truncateUTF8Bytes(stored.BodyHTML, maxStoredBodyHTMLBytes)
	}
	p.latestCache[targetLower] = cachedLatestEntry{detail: stored, fetchedAt: time.Now()}
}

type parsedHeaderSummary struct {
	From       string
	To         string
	OriginalTo string
	Subject    string
	Date       string
	AllTargets []string
}

func parseHeaderSummary(rawHeaders []byte) parsedHeaderSummary {
	var res parsedHeaderSummary
	if len(rawHeaders) == 0 {
		return res
	}
	buf := bytes.NewBuffer(make([]byte, 0, len(rawHeaders)+4))
	buf.Write(rawHeaders)
	buf.WriteString("\r\n\r\n")
	msg, err := mail.ReadMessage(buf)
	if err != nil {
		rawStr := decodeCharsetBytes(rawHeaders, "")
		for _, m := range recipientAddrRe.FindAllString(strings.ToLower(rawStr), -1) {
			res.AllTargets = append(res.AllTargets, m)
		}
		return res
	}
	res.From = decodeHeaderValue(msg.Header.Get("From"))
	res.To = decodeHeaderValue(msg.Header.Get("To"))
	res.Subject = decodeHeaderValue(msg.Header.Get("Subject"))
	res.Date = formatMailDate(msg.Header.Get("Date"))
	var origParts []string
	var targetSources []string
	targetSources = append(targetSources, res.To, msg.Header.Get("To"))
	for _, h := range []string{"X-Original-To", "Delivered-To", "Envelope-To", "X-Envelope-To"} {
		for _, rawVal := range msg.Header[h] {
			decVal := decodeHeaderValue(rawVal)
			if decVal != "" {
				origParts = append(origParts, decVal)
				targetSources = append(targetSources, decVal, rawVal)
			}
		}
	}
	res.OriginalTo = strings.Join(origParts, ", ")

	seen := map[string]bool{}
	for _, src := range targetSources {
		for _, m := range recipientAddrRe.FindAllString(strings.ToLower(src), -1) {
			if !seen[m] {
				seen[m] = true
				res.AllTargets = append(res.AllTargets, m)
			}
		}
	}
	return res
}

func fetchDetailWithClient(cli *imapClient, uid int) (*MailMessageDetail, error) {
	items, err := cli.cmdFetchItems(fmt.Sprintf("UID FETCH %d (UID BODY.PEEK[])", uid))
	if err != nil {
		return nil, err
	}
	if len(items) == 0 || len(items[0].Literal) == 0 {
		items, err = cli.cmdFetchItems(fmt.Sprintf("UID FETCH %d (UID RFC822)", uid))
		if err != nil {
			return nil, err
		}
	}
	if len(items) == 0 || len(items[0].Literal) == 0 {
		return nil, errMessageNotFound
	}
	it := items[0]
	msgUID := it.UID
	if msgUID <= 0 {
		msgUID = uid
	}
	from, to, origTo, subject, dateStr, bodyText, bodyHTML := extractMessageParts(it.Literal)
	otp := ExtractBestVerificationCode(subject, bodyText)
	if otp == "" && bodyHTML != "" {
		otp = ExtractBestVerificationCode(subject, cleanHTMLText(bodyHTML))
	}
	return &MailMessageDetail{
		Seq:        it.Seq,
		UID:        msgUID,
		From:       from,
		To:         to,
		OriginalTo: origTo,
		Subject:    subject,
		Date:       dateStr,
		OTPCode:    otp,
		Snippet:    makeMailSnippet(bodyText, 160),
		BodyText:   bodyText,
		BodyHTML:   bodyHTML,
	}, nil
}

// ListMessagesPage fetches one page of recent emails ordered newest-first using sequence range FETCH.
func ListMessagesPage(ctx context.Context, cfg IMAPConfig, page, pageSize int, forceRefresh bool) (*MailPageResult, error) {
	return getViewerPool(cfg).ListMessagesPage(ctx, page, pageSize, forceRefresh)
}

func (p *MailViewerPool) ListMessagesPage(ctx context.Context, page, pageSize int, forceRefresh bool) (*MailPageResult, error) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 10
	}
	if pageSize > 20 {
		pageSize = 20
	}
	cacheKey := fmt.Sprintf("%d:%d", page, pageSize)
	if !forceRefresh {
		p.mu.Lock()
		if ent, ok := p.pageCache[cacheKey]; ok && time.Since(ent.fetchedAt) <= viewerPageCacheTTL {
			cp := cloneMailPage(ent.result)
			p.mu.Unlock()
			p.enrichPageFromDetailCache(cp)
			return cp, nil
		}
		p.mu.Unlock()
	}

	var result *MailPageResult
	err := p.withClient(ctx, func(cli *imapClient) error {
		total := cli.exists
		totalPages := 1
		if total > 0 {
			totalPages = (total + pageSize - 1) / pageSize
		}
		if page > totalPages {
			page = totalPages
		}
		if total <= 0 {
			result = &MailPageResult{
				Messages:   []MailMessageSummary{},
				Total:      0,
				Page:       1,
				PageSize:   pageSize,
				TotalPages: 1,
				HasPrev:    false,
				HasNext:    false,
			}
			return nil
		}

		endSeq := total - (page-1)*pageSize
		startSeq := endSeq - pageSize + 1
		if startSeq < 1 {
			startSeq = 1
		}
		if endSeq < 1 {
			endSeq = 1
		}
		cmd := fmt.Sprintf("FETCH %d:%d (UID BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE X-ORIGINAL-TO DELIVERED-TO ENVELOPE-TO)])", startSeq, endSeq)
		items, fErr := cli.cmdFetchItems(cmd)
		if fErr != nil {
			return fErr
		}

		msgs := make([]MailMessageSummary, 0, len(items))
		for _, it := range items {
			hdr := parseHeaderSummary(it.Literal)
			subj := strings.TrimSpace(hdr.Subject)
			if subj == "" {
				subj = "(无主题)"
			}
			otp := ExtractBestVerificationCode(subj, "")
			msgs = append(msgs, MailMessageSummary{
				Seq:        it.Seq,
				UID:        it.UID,
				From:       hdr.From,
				To:         hdr.To,
				OriginalTo: hdr.OriginalTo,
				Subject:    subj,
				Date:       hdr.Date,
				OTPCode:    otp,
			})
		}
		sort.Slice(msgs, func(i, j int) bool {
			if msgs[i].Seq != msgs[j].Seq {
				return msgs[i].Seq > msgs[j].Seq
			}
			return msgs[i].UID > msgs[j].UID
		})
		result = &MailPageResult{
			Messages:   msgs,
			Total:      total,
			Page:       page,
			PageSize:   pageSize,
			TotalPages: totalPages,
			HasPrev:    page > 1,
			HasNext:    page < totalPages,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	p.enrichPageFromDetailCache(result)
	clampedKey := fmt.Sprintf("%d:%d", result.Page, pageSize)
	p.putPageCache(clampedKey, result)
	return result, nil
}

func (p *MailViewerPool) enrichPageFromDetailCache(res *MailPageResult) {
	if res == nil || len(res.Messages) == 0 {
		return
	}
	for i := range res.Messages {
		if d, ok := p.getCachedDetail(res.Messages[i].UID); ok {
			if d.OTPCode != "" {
				res.Messages[i].OTPCode = d.OTPCode
			}
			if d.Snippet != "" {
				res.Messages[i].Snippet = d.Snippet
			}
		}
	}
}

// FetchMessageByUID retrieves the full decoded email body, metadata, and extracted verification code by UID.
func FetchMessageByUID(ctx context.Context, cfg IMAPConfig, uid int, forceRefresh bool) (*MailMessageDetail, error) {
	return getViewerPool(cfg).FetchMessageByUID(ctx, uid, forceRefresh)
}

func (p *MailViewerPool) FetchMessageByUID(ctx context.Context, uid int, forceRefresh bool) (*MailMessageDetail, error) {
	if uid <= 0 {
		return nil, fmt.Errorf("无效的邮件 UID")
	}
	if !forceRefresh {
		if cached, ok := p.getCachedDetail(uid); ok {
			return cached, nil
		}
	}
	var detail *MailMessageDetail
	err := p.withClient(ctx, func(cli *imapClient) error {
		d, fErr := fetchDetailWithClient(cli, uid)
		if fErr != nil {
			return fErr
		}
		detail = d
		return nil
	})
	if err != nil {
		return nil, err
	}
	p.putDetailCache(detail)
	return detail, nil
}

// ValidateRecipientEmail checks whether recipient looks like a valid clean email address without control chars.
func ValidateRecipientEmail(addr string) (string, error) {
	clean := strings.TrimSpace(addr)
	if clean == "" || len(clean) > 128 || strings.ContainsAny(clean, "\r\n\"'\\ ") {
		return "", fmt.Errorf("无效的邮箱地址")
	}
	if !validRecipientRe.MatchString(clean) {
		return "", fmt.Errorf("邮箱格式不正确")
	}
	return strings.ToLower(clean), nil
}

// FetchLatestMessageForRecipient returns the newest email addressed to recipientEmail
// (matching both To and forwarding headers such as X-Original-To / Delivered-To), plus extracted OTP code.
func FetchLatestMessageForRecipient(ctx context.Context, cfg IMAPConfig, recipientEmail string, forceRefresh bool) (*MailMessageDetail, error) {
	return getViewerPool(cfg).FetchLatestMessageForRecipient(ctx, recipientEmail, forceRefresh)
}

func headerHasExactRecipient(rawHeaders []byte, targetLower string) bool {
	hdr := parseHeaderSummary(rawHeaders)
	for _, cand := range hdr.AllTargets {
		if cand == targetLower {
			return true
		}
	}
	return false
}

func detailMatchesExactRecipient(d *MailMessageDetail, targetLower string) bool {
	if d == nil {
		return false
	}
	for _, src := range []string{d.To, d.OriginalTo} {
		for _, m := range recipientAddrRe.FindAllString(strings.ToLower(src), -1) {
			if m == targetLower {
				return true
			}
		}
	}
	return false
}

func (p *MailViewerPool) FetchLatestMessageForRecipient(ctx context.Context, recipientEmail string, forceRefresh bool) (*MailMessageDetail, error) {
	targetLower, err := ValidateRecipientEmail(recipientEmail)
	if err != nil {
		return nil, err
	}
	if !forceRefresh {
		p.mu.Lock()
		if ent, ok := p.latestCache[targetLower]; ok {
			ttl := viewerLatestCacheTTL
			if ent.detail == nil {
				ttl = viewerNegLatestCacheTTL
			}
			if time.Since(ent.fetchedAt) <= ttl {
				cp := cloneMailDetail(ent.detail)
				p.mu.Unlock()
				return cp, nil
			}
		}
		p.mu.Unlock()
	}

	var result *MailMessageDetail
	err = p.withClient(ctx, func(cli *imapClient) error {
		bestUID := 0
		var searchCandidates []int

		// 1) Fast server-side UID SEARCH TO <email> (used strictly as a candidate pre-filter;
		// RFC 3501 TO search is substring-based so exact recipient match MUST be verified from headers).
		lines, _, sErr := cli.cmd("UID SEARCH TO " + quoteIMAP(targetLower))
		if sErr == nil {
			for _, ln := range lines {
				if strings.HasPrefix(strings.ToUpper(ln), "* SEARCH") {
					for _, f := range strings.Fields(ln)[2:] {
						if v, pErr := strconv.Atoi(f); pErr == nil && v > 0 {
							searchCandidates = append(searchCandidates, v)
						}
					}
				}
			}
		}

		// 2) Scan newest 40 message headers for To / X-Original-To / Delivered-To / Envelope-To catch-all forwarding
		checkedUIDs := map[int]bool{}
		var fErr error
		if cli.exists > 0 {
			startSeq := cli.exists - 39
			if startSeq < 1 {
				startSeq = 1
			}
			cmd := fmt.Sprintf("FETCH %d:%d (UID BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE X-ORIGINAL-TO DELIVERED-TO ENVELOPE-TO X-ENVELOPE-TO)])", startSeq, cli.exists)
			var items []imapFetchItem
			items, fErr = cli.cmdFetchItems(cmd)
			if fErr != nil {
				return fErr
			}
			for _, it := range items {
				if it.UID > 0 {
					checkedUIDs[it.UID] = true
				}
				if it.UID > bestUID && headerHasExactRecipient(it.Literal, targetLower) {
					bestUID = it.UID
				}
			}
		} else if sErr != nil {
			return sErr
		}

		// 3) Verify newest UID SEARCH candidates not already covered in the latest 40 messages.
		if len(searchCandidates) > 0 {
			sort.Sort(sort.Reverse(sort.IntSlice(searchCandidates)))
			var verifyUIDs []string
			for _, uid := range searchCandidates {
				if uid <= bestUID || checkedUIDs[uid] {
					continue
				}
				verifyUIDs = append(verifyUIDs, strconv.Itoa(uid))
				if len(verifyUIDs) >= 20 {
					break
				}
			}
			if len(verifyUIDs) > 0 {
				cmd := fmt.Sprintf("UID FETCH %s (UID BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE X-ORIGINAL-TO DELIVERED-TO ENVELOPE-TO X-ENVELOPE-TO)])", strings.Join(verifyUIDs, ","))
				items, cErr := cli.cmdFetchItems(cmd)
				if cErr != nil {
					return cErr
				}
				for _, it := range items {
					if it.UID > bestUID && headerHasExactRecipient(it.Literal, targetLower) {
						bestUID = it.UID
					}
				}
			}
		}

		if bestUID <= 0 {
			return nil
		}
		if !forceRefresh {
			if cached, ok := p.getCachedDetail(bestUID); ok && detailMatchesExactRecipient(cached, targetLower) {
				result = cached
				return nil
			}
		}
		d, dErr := fetchDetailWithClient(cli, bestUID)
		if dErr != nil {
			if dErr == errMessageNotFound {
				return nil
			}
			return dErr
		}
		if !detailMatchesExactRecipient(d, targetLower) {
			return nil
		}
		p.putDetailCache(d)
		result = d
		return nil
	})
	if err != nil {
		return nil, err
	}
	p.putLatestCache(targetLower, result)
	return result, nil
}
