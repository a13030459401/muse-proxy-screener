package proxy

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultXEHNPoolURL   = "https://raw.githubusercontent.com/hezhanleiok/xehn/pool/nodes.json"
	DefaultVPNGateCSVURL = "https://www.vpngate.net/api/iphone/"
)

type OVPNCandidate struct {
	URI         string `json:"uri"`
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	Proto       string `json:"proto"`
	CountryCode string `json:"country_code"`
	CountryLong string `json:"country_long"`
	HostName    string `json:"host_name"`
	Source      string `json:"source"`
}

func parseAllowedCountries(allowedCountry string) map[string]bool {
	allowed := map[string]bool{}
	for _, c := range strings.Split(strings.ToUpper(allowedCountry), ",") {
		c = strings.TrimSpace(c)
		if c != "" && c != "ALL" {
			allowed[c] = true
		}
	}
	return allowed
}

func isFilteredVPNGateHostOrIP(hostName, ip string) bool {
	lowHost := strings.ToLower(strings.TrimSpace(hostName))
	ip = strings.TrimSpace(ip)
	if strings.Contains(lowHost, "tsukuba") || strings.Contains(lowHost, "public-vpn") {
		return true
	}
	if strings.HasPrefix(ip, "219.100.37.") {
		return true
	}
	return false
}

// FetchXEHNOpenVPNCandidates downloads XEHN nodes.json and converts entries to canonical ovpn:// URIs.
func FetchXEHNOpenVPNCandidates(ctx context.Context, poolURL, allowedCountry string, maxNodes int) ([]OVPNCandidate, error) {
	if strings.TrimSpace(poolURL) == "" {
		poolURL = DefaultXEHNPoolURL
	}
	req, err := http.NewRequestWithContext(ctx, "GET", poolURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "curl/8.0")
	cli := &http.Client{Timeout: 25 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("xehn pool HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 24<<20))
	if err != nil {
		return nil, err
	}

	type rawNode struct {
		IP           string `json:"ip"`
		Port         any    `json:"port"`
		Proto        string `json:"proto"`
		CountryShort string `json:"country_short"`
		CountryLong  string `json:"country_long"`
		HostName     string `json:"host_name"`
		Profile      string `json:"profile"`
	}
	var nodes []rawNode
	var obj struct {
		Nodes []rawNode `json:"nodes"`
	}
	if json.Unmarshal(raw, &obj) == nil && len(obj.Nodes) > 0 {
		nodes = obj.Nodes
	} else {
		if err := json.Unmarshal(raw, &nodes); err != nil {
			return nil, err
		}
	}

	allowed := parseAllowedCountries(allowedCountry)
	seenIP := map[string]bool{}
	var out []OVPNCandidate
	for _, n := range nodes {
		ip := strings.TrimSpace(n.IP)
		cc := strings.ToUpper(strings.TrimSpace(n.CountryShort))
		if ip == "" || strings.TrimSpace(n.Profile) == "" {
			continue
		}
		if len(allowed) > 0 && !allowed[cc] {
			continue
		}
		if isFilteredVPNGateHostOrIP(n.HostName, ip) || seenIP[ip] {
			continue
		}
		port := 0
		switch v := n.Port.(type) {
		case float64:
			port = int(v)
		case string:
			port, _ = strconv.Atoi(strings.TrimSpace(v))
		}
		cfg, uri, err := ParseOVPNProfileText(n.Profile, ip, port, n.Proto, "vpn", "vpn")
		if err != nil || uri == "" {
			continue
		}
		seenIP[ip] = true
		out = append(out, OVPNCandidate{
			URI:         uri,
			IP:          ip,
			Port:        int(cfg.RemotePort),
			Proto:       cfg.Proto,
			CountryCode: cc,
			CountryLong: strings.TrimSpace(n.CountryLong),
			HostName:    strings.TrimSpace(n.HostName),
			Source:      "xehn_pool",
		})
		if maxNodes > 0 && len(out) >= maxNodes {
			break
		}
	}
	return out, nil
}

// FetchVPNGateOpenVPNCandidates parses OpenVPN profiles (column 14 base64) from the VPNGate CSV API.
func FetchVPNGateOpenVPNCandidates(ctx context.Context, csvURL, allowedCountry string, maxNodes int) ([]OVPNCandidate, error) {
	if strings.TrimSpace(csvURL) == "" {
		csvURL = DefaultVPNGateCSVURL
	}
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("vpngate csv HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}

	allowed := parseAllowedCountries(allowedCountry)
	seenIP := map[string]bool{}
	var out []OVPNCandidate
	for _, ln := range strings.Split(string(raw), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "*") || strings.HasPrefix(ln, "#") {
			continue
		}
		rec, err := csv.NewReader(strings.NewReader(ln)).Read()
		if err != nil || len(rec) < 15 {
			continue
		}
		hostName := strings.TrimSpace(rec[0])
		ip := strings.TrimSpace(rec[1])
		countryLong := strings.TrimSpace(rec[5])
		cc := strings.ToUpper(strings.TrimSpace(rec[6]))
		op := strings.TrimSpace(rec[12])
		ovpnB64 := strings.TrimSpace(rec[14])

		if ip == "" || ovpnB64 == "" {
			continue
		}
		if len(allowed) > 0 && !allowed[cc] {
			continue
		}
		if isFilteredVPNGateHostOrIP(hostName, ip) || strings.Contains(strings.ToLower(op), "tsukuba") || seenIP[ip] {
			continue
		}
		profBytes, err := base64.StdEncoding.DecodeString(ovpnB64)
		if err != nil {
			continue
		}
		cfg, uri, err := ParseOVPNProfileText(string(profBytes), ip, 0, "", "vpn", "vpn")
		if err != nil || uri == "" {
			continue
		}
		seenIP[ip] = true
		out = append(out, OVPNCandidate{
			URI:         uri,
			IP:          ip,
			Port:        int(cfg.RemotePort),
			Proto:       cfg.Proto,
			CountryCode: cc,
			CountryLong: countryLong,
			HostName:    hostName,
			Source:      "vpngate_ovpn",
		})
		if maxNodes > 0 && len(out) >= maxNodes {
			break
		}
	}
	return out, nil
}

// FetchCombinedOpenVPNCandidates fetches XEHN and optional VPNGate OpenVPN candidates, deduplicating by IP.
func FetchCombinedOpenVPNCandidates(ctx context.Context, xehnURL, vpngateURL string, includeVPNGate bool, allowedCountry string, maxNodes int) ([]OVPNCandidate, error) {
	seenIP := map[string]bool{}
	var out []OVPNCandidate

	xehnNodes, xehnErr := FetchXEHNOpenVPNCandidates(ctx, xehnURL, allowedCountry, maxNodes)
	for _, n := range xehnNodes {
		if n.IP == "" || seenIP[n.IP] {
			continue
		}
		seenIP[n.IP] = true
		out = append(out, n)
		if maxNodes > 0 && len(out) >= maxNodes {
			return out, nil
		}
	}

	if includeVPNGate {
		vgNodes, vgErr := FetchVPNGateOpenVPNCandidates(ctx, vpngateURL, allowedCountry, 0)
		for _, n := range vgNodes {
			if n.IP == "" || seenIP[n.IP] {
				continue
			}
			seenIP[n.IP] = true
			out = append(out, n)
			if maxNodes > 0 && len(out) >= maxNodes {
				return out, nil
			}
		}
		if len(out) == 0 && vgErr != nil {
			if xehnErr != nil {
				return nil, fmt.Errorf("xehn (%v); vpngate (%v)", xehnErr, vgErr)
			}
			return nil, vgErr
		}
	} else if len(out) == 0 && xehnErr != nil {
		return nil, xehnErr
	}
	return out, nil
}
