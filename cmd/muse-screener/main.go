package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	mcrypto "muse-go/internal/crypto"
	"muse-go/internal/muse"
	mproxy "muse-go/internal/proxy"
	"muse-go/internal/store"
)

const defaultVPNGateCSV = "https://www.vpngate.net/api/iphone/"

type screenCandidate struct {
	URI         string
	Protocol    string
	CountryCode string
	IP          string
	Operator    string
}

var ovpnRemoteRe = regexp.MustCompile(`(?m)^remote\s+([^\s]+)\s+(\d+)`)

func fetchVPNGateSSTPCandidates(ctx context.Context, csvURL, allowedCountry string, maxNodes int) ([]screenCandidate, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", csvURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	cli := &http.Client{Timeout: 30 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}

	allowed := map[string]bool{}
	for _, c := range strings.Split(strings.ToUpper(allowedCountry), ",") {
		c = strings.TrimSpace(c)
		if c != "" && c != "ALL" {
			allowed[c] = true
		}
	}

	lines := strings.Split(string(raw), "\n")
	var out []screenCandidate
	seenHost := map[string]bool{}
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "*") || strings.HasPrefix(ln, "#") {
			continue
		}
		rec, err := csv.NewReader(strings.NewReader(ln)).Read()
		if err != nil || len(rec) < 15 {
			continue
		}
		hostPrefix := strings.TrimSpace(rec[0])
		ip := strings.TrimSpace(rec[1])
		cc := strings.ToUpper(strings.TrimSpace(rec[6]))
		op := strings.TrimSpace(rec[12])
		ovpnB64 := strings.TrimSpace(rec[14])

		if len(allowed) > 0 && !allowed[cc] {
			continue
		}
		if strings.Contains(strings.ToLower(op), "tsukuba") ||
			strings.Contains(strings.ToLower(hostPrefix), "public-vpn-") ||
			strings.HasPrefix(ip, "219.100.37.") {
			continue
		}
		host := hostPrefix + ".opengw.net"
		port := 443
		if decoded, err := base64.StdEncoding.DecodeString(ovpnB64); err == nil {
			if m := ovpnRemoteRe.FindSubmatch(decoded); len(m) > 2 {
				if p, err := strconv.Atoi(string(m[2])); err == nil && p > 0 {
					port = p
				}
			}
		}
		key := fmt.Sprintf("%s:%d", host, port)
		if seenHost[key] {
			continue
		}
		seenHost[key] = true
		out = append(out, screenCandidate{
			URI:         fmt.Sprintf("sstp://vpn:vpn@%s:%d", host, port),
			Protocol:    "sstp",
			CountryCode: cc,
			IP:          ip,
			Operator:    op,
		})
		if maxNodes > 0 && len(out) >= maxNodes {
			break
		}
	}
	return out, nil
}

func gatherCandidates(ctx context.Context, protoMode, xehnURL, csvURL, allowedCountry string, maxNodes int) ([]screenCandidate, error) {
	mode := strings.ToLower(strings.TrimSpace(protoMode))
	if mode == "" {
		mode = "all"
	}

	var ovpnCands []screenCandidate
	var sstpCands []screenCandidate
	var lastErr error

	if mode == "all" || mode == "ovpn" || mode == "openvpn" {
		limit := maxNodes
		if mode == "all" {
			limit = 0
		}
		cands, err := mproxy.FetchCombinedOpenVPNCandidates(ctx, xehnURL, csvURL, true, allowedCountry, limit)
		if err != nil {
			lastErr = err
		}
		for _, c := range cands {
			ovpnCands = append(ovpnCands, screenCandidate{
				URI:         c.URI,
				Protocol:    "ovpn",
				CountryCode: c.CountryCode,
				IP:          c.IP,
				Operator:    c.Source,
			})
		}
	}

	if mode == "all" || mode == "sstp" {
		limit := maxNodes
		if mode == "all" {
			limit = 0
		}
		cands, err := fetchVPNGateSSTPCandidates(ctx, csvURL, allowedCountry, limit)
		if err != nil {
			lastErr = err
		}
		sstpCands = cands
	}

	var out []screenCandidate
	seenURI := map[string]bool{}
	add := func(c screenCandidate) bool {
		if c.URI == "" || seenURI[c.URI] {
			return false
		}
		seenURI[c.URI] = true
		out = append(out, c)
		return maxNodes > 0 && len(out) >= maxNodes
	}

	maxLen := len(ovpnCands)
	if len(sstpCands) > maxLen {
		maxLen = len(sstpCands)
	}
	for i := 0; i < maxLen; i++ {
		if i < len(ovpnCands) && add(ovpnCands[i]) {
			break
		}
		if i < len(sstpCands) && add(sstpCands[i]) {
			break
		}
	}
	if len(out) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return out, nil
}

func probeCandidate(ctx context.Context, cand screenCandidate, maxFraud int, cleanOnly bool) (store.ProxyRecord, bool) {
	t0 := time.Now()
	pCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()

	c, err := muse.NewClient(pCtx, cand.URI, "safari260_ios", "auto", 15)
	if err != nil {
		return store.ProxyRecord{}, false
	}
	stopWatch := context.AfterFunc(pCtx, func() { c.Close() })
	defer stopWatch()
	defer c.Close()

	ipInfo, err := c.InspectExitIP()
	if err != nil || ipInfo.IP == "" || pCtx.Err() != nil {
		return store.ProxyRecord{}, false
	}
	if cleanOnly && (ipInfo.Proxy || ipInfo.Hosting) {
		return store.ProxyRecord{}, false
	}
	if strings.Contains(strings.ToLower(ipInfo.ISP+ipInfo.Org), "tsukuba") {
		return store.ProxyRecord{}, false
	}
	if ipInfo.CountryCode != "" {
		c.SetLangWithRegion(muse.LangFromCountry(ipInfo.CountryCode, "en-US"), ipInfo.CountryCode)
	}

	fraudScore := -1
	fraudRisk := ""
	if pCtx.Err() != nil {
		return store.ProxyRecord{}, false
	}
	if sc, err := c.CheckScamalytics(ipInfo.IP); err == nil {
		if sc.AnonVPN || sc.PublicProx {
			return store.ProxyRecord{}, false
		}
		if sc.HasScore {
			fraudScore = sc.Score
			fraudRisk = sc.Risk
			if maxFraud > 0 && sc.Score > maxFraud {
				return store.ProxyRecord{}, false
			}
		}
	}

	if pCtx.Err() != nil {
		return store.ProxyRecord{}, false
	}
	home, err := c.OpenHome()
	if err != nil || home.StatusCode != 200 || pCtx.Err() != nil {
		return store.ProxyRecord{}, false
	}
	if _, err := c.ConsentStatus(); err != nil || pCtx.Err() != nil {
		return store.ProxyRecord{}, false
	}
	csrf, err := c.Restart()
	if err != nil || csrf == "" || pCtx.Err() != nil {
		return store.ProxyRecord{}, false
	}

	proto := cand.Protocol
	if proto == "" {
		proto = "sstp"
	}
	return store.ProxyRecord{
		URI:         cand.URI,
		Protocol:    proto,
		ExitIP:      ipInfo.IP,
		CountryCode: ipInfo.CountryCode,
		City:        ipInfo.City,
		ISP:         ipInfo.ISP,
		PTR:         ipInfo.PTR,
		FraudScore:  fraudScore,
		FraudRisk:   fraudRisk,
		LatencyMS:   int(time.Since(t0).Milliseconds()),
		Tier:        store.TierWaitlistOnly,
		Source:      "github_webhook",
		Remark:      fmt.Sprintf("[%s/%s] score=%d | %s", ipInfo.CountryCode, strings.ToUpper(proto), fraudScore, ipInfo.ISP),
	}, true
}

func pushEncryptedWebhook(ctx context.Context, webhookURL, secret, batchID string, nodes []store.ProxyRecord) error {
	plain, err := json.Marshal(map[string]any{
		"batch_id": batchID,
		"nodes":    nodes,
	})
	if err != nil {
		return err
	}
	ct, ts, sig, err := mcrypto.EncryptWebhookPayload(secret, plain)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"ciphertext": ct})
	req, err := http.NewRequestWithContext(ctx, "POST", webhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Muse-Timestamp", ts)
	req.Header.Set("X-Muse-Signature", sig)

	cli := &http.Client{Timeout: 30 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed (%T)", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	msg := strings.TrimSpace(string(respBody))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("webhook HTTP %d: %s", resp.StatusCode, msg)
	}
	fmt.Printf("[screener] Webhook push OK: %s\n", msg)
	return nil
}

func main() {
	csvURL := flag.String("csv-url", defaultVPNGateCSV, "VPN Gate CSV endpoint")
	xehnURL := flag.String("xehn-url", mproxy.DefaultXEHNPoolURL, "XEHN OpenVPN nodes.json URL")
	protocol := flag.String("protocol", "all", "protocol filter: all | ovpn | sstp")
	country := flag.String("country", "JP", "comma-separated country codes or ALL")
	maxNodes := flag.Int("max-nodes", 80, "max candidate nodes to probe")
	maxFraud := flag.Int("max-fraud", 25, "max Scamalytics score")
	cleanOnly := flag.Bool("clean-only", true, "require non-proxy non-hosting residential IP")
	workers := flag.Int("workers", 20, "concurrent probe workers")
	batchID := flag.String("batch-id", "", "batch id")
	webhookURL := flag.String("webhook-url", os.Getenv("MUSE_WEBHOOK_URL"), "Serv00 encrypted webhook URL")
	webhookSecret := flag.String("webhook-secret", os.Getenv("MUSE_WEBHOOK_SECRET"), "shared encryption secret")
	flag.Parse()

	if *batchID == "" {
		*batchID = fmt.Sprintf("gha-%d", time.Now().Unix())
	}
	if strings.TrimSpace(*webhookURL) == "" || strings.TrimSpace(*webhookSecret) == "" {
		fmt.Fprintln(os.Stderr, "[screener] missing MUSE_WEBHOOK_URL or MUSE_WEBHOOK_SECRET")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	cands, err := gatherCandidates(ctx, *protocol, *xehnURL, *csvURL, *country, *maxNodes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[screener] fetch candidates failed: %v\n", err)
		os.Exit(1)
	}
	ovpnCnt, sstpCnt := 0, 0
	for _, c := range cands {
		if c.Protocol == "ovpn" {
			ovpnCnt++
		} else {
			sstpCnt++
		}
	}
	fmt.Printf("[screener] fetched %d candidate(s) (protocol=%s, ovpn=%d, sstp=%d, country=%s, workers=%d)\n",
		len(cands), *protocol, ovpnCnt, sstpCnt, *country, *workers)

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		passed []store.ProxyRecord
		seenIP = map[string]bool{}
	)
	workerCnt := *workers
	if workerCnt < 1 {
		workerCnt = 1
	} else if workerCnt > 50 {
		workerCnt = 50
	}
	sem := make(chan struct{}, workerCnt)
	for _, cand := range cands {
		wg.Add(1)
		go func(c screenCandidate) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			if rec, ok := probeCandidate(ctx, c, *maxFraud, *cleanOnly); ok {
				mu.Lock()
				if !seenIP[rec.ExitIP] {
					seenIP[rec.ExitIP] = true
					passed = append(passed, rec)
				}
				mu.Unlock()
			}
		}(cand)
	}
	wg.Wait()

	// Do NOT print plaintext node URIs or IPs in public repo logs!
	fmt.Printf("[screener] screening complete: %d/%d clean muse-ready node(s) passed (redacted from public logs)\n", len(passed), len(cands))
	if err := pushEncryptedWebhook(ctx, *webhookURL, *webhookSecret, *batchID, passed); err != nil {
		fmt.Fprintf(os.Stderr, "[screener] webhook push failed: %v\n", err)
		os.Exit(1)
	}
}
