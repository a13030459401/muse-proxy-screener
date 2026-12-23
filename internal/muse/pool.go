package muse

import (
	"net/url"
	"strings"
	"sync"

	"muse-go/internal/store"
)

type EvictedProxy struct {
	Proxy  store.ProxyRecord
	ExitIP string
}

// DynamicProxyPool is a goroutine-safe runtime proxy pool supporting round-robin
// selection and dynamic mid-run eviction of newly blacklisted/dead exit IPs.
type DynamicProxyPool struct {
	mu          sync.Mutex
	proxies     []store.ProxyRecord
	blacklisted map[string]bool
	evicted     map[int64]bool
	inFlightIPs map[string]int
	rrIdx       int
}

func NewDynamicProxyPool(proxies []store.ProxyRecord, initialBlacklist map[string]bool) *DynamicProxyPool {
	bl := map[string]bool{}
	for ip := range initialBlacklist {
		if s := strings.TrimSpace(ip); s != "" {
			bl[s] = true
		}
	}
	p := &DynamicProxyPool{
		proxies:     append([]store.ProxyRecord(nil), proxies...),
		blacklisted: bl,
		evicted:     map[int64]bool{},
		inFlightIPs: map[string]int{},
	}
	p.RefreshBlacklist(bl)
	return p
}

// RefreshBlacklist merges latest blacklisted IPs and evicts matching proxies from the live pool.
// Returns only newly evicted proxies so callers can log each eviction once.
func (p *DynamicProxyPool) RefreshBlacklist(latest map[string]bool) []EvictedProxy {
	p.mu.Lock()
	defer p.mu.Unlock()
	for ip := range latest {
		if s := strings.TrimSpace(ip); s != "" {
			p.blacklisted[s] = true
		}
	}
	var removed []EvictedProxy
	kept := make([]store.ProxyRecord, 0, len(p.proxies))
	removedBeforeRR := 0
	for i, rec := range p.proxies {
		ip := strings.TrimSpace(rec.ExitIP)
		if ip != "" && p.blacklisted[ip] {
			if !p.evicted[rec.ID] {
				p.evicted[rec.ID] = true
				removed = append(removed, EvictedProxy{Proxy: rec, ExitIP: ip})
			}
			if i < p.rrIdx {
				removedBeforeRR++
			}
			continue
		}
		kept = append(kept, rec)
	}
	p.proxies = kept
	p.rrIdx -= removedBeforeRR
	if p.rrIdx < 0 {
		p.rrIdx = 0
	}
	if len(p.proxies) > 0 {
		p.rrIdx %= len(p.proxies)
	} else {
		p.rrIdx = 0
	}
	return removed
}

// Pick refreshes the blacklist, then returns the next available proxy in round-robin order.
func (p *DynamicProxyPool) Pick(latest map[string]bool) (store.ProxyRecord, bool, []EvictedProxy) {
	var removed []EvictedProxy
	if len(latest) > 0 {
		removed = p.RefreshBlacklist(latest)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.proxies) == 0 {
		return store.ProxyRecord{}, false, removed
	}
	rec := p.proxies[p.rrIdx%len(p.proxies)]
	p.rrIdx = (p.rrIdx + 1) % len(p.proxies)
	return rec, true, removed
}

// PickUniqueExitIP selects the next available proxy whose exit_ip is not currently held in-flight
// by another concurrent worker, marking that exit_ip as occupied until ReleaseExitIP is called.
// Returns busy=true when proxies remain in the pool but every remaining exit_ip is currently in flight.
func (p *DynamicProxyPool) PickUniqueExitIP(latest map[string]bool) (store.ProxyRecord, bool, bool, []EvictedProxy) {
	var removed []EvictedProxy
	if len(latest) > 0 {
		removed = p.RefreshBlacklist(latest)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.proxies) == 0 {
		return store.ProxyRecord{}, false, false, removed
	}
	if p.inFlightIPs == nil {
		p.inFlightIPs = map[string]int{}
	}
	n := len(p.proxies)
	for step := 0; step < n; step++ {
		idx := (p.rrIdx + step) % n
		rec := p.proxies[idx]
		ip := strings.ToLower(strings.TrimSpace(rec.ExitIP))
		if ip != "" && p.inFlightIPs[ip] > 0 {
			continue
		}
		p.rrIdx = (idx + 1) % n
		if ip != "" {
			p.inFlightIPs[ip]++
		}
		return rec, true, false, removed
	}
	return store.ProxyRecord{}, false, true, removed
}

// ReleaseExitIP releases an in-flight lease acquired by PickUniqueExitIP.
func (p *DynamicProxyPool) ReleaseExitIP(exitIP string) {
	ip := strings.ToLower(strings.TrimSpace(exitIP))
	if ip == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur := p.inFlightIPs[ip]; cur <= 1 {
		delete(p.inFlightIPs, ip)
	} else {
		p.inFlightIPs[ip] = cur - 1
	}
}

// Snapshot returns a copy of currently live (non-evicted) proxies for waitlist fallback retries.
func (p *DynamicProxyPool) Snapshot() []store.ProxyRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]store.ProxyRecord(nil), p.proxies...)
}

// EvictID removes a single proxy by ID from the active runtime pool (e.g. after tunnel drop or session close).
func (p *DynamicProxyPool) EvictID(proxyID int64) bool {
	if proxyID <= 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	kept := make([]store.ProxyRecord, 0, len(p.proxies))
	removedBeforeRR := 0
	found := false
	for i, rec := range p.proxies {
		if rec.ID == proxyID {
			p.evicted[rec.ID] = true
			found = true
			if i < p.rrIdx {
				removedBeforeRR++
			}
			continue
		}
		kept = append(kept, rec)
	}
	if !found {
		return false
	}
	p.proxies = kept
	p.rrIdx -= removedBeforeRR
	if p.rrIdx < 0 {
		p.rrIdx = 0
	}
	if len(p.proxies) > 0 {
		p.rrIdx %= len(p.proxies)
	} else {
		p.rrIdx = 0
	}
	return true
}

// EvictExitIP removes all proxies sharing exitIP from the active runtime registration pool
// when a node is promoted to activation_only — ONLY if other proxies still remain in the pool.
func (p *DynamicProxyPool) EvictExitIP(exitIP string) []EvictedProxy {
	target := strings.TrimSpace(exitIP)
	if target == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	kept := make([]store.ProxyRecord, 0, len(p.proxies))
	var candidates []EvictedProxy
	removedBeforeRR := 0
	for i, rec := range p.proxies {
		ip := strings.TrimSpace(rec.ExitIP)
		if ip != "" && strings.EqualFold(ip, target) {
			if !p.evicted[rec.ID] {
				candidates = append(candidates, EvictedProxy{Proxy: rec, ExitIP: ip})
			}
			if i < p.rrIdx {
				removedBeforeRR++
			}
			continue
		}
		kept = append(kept, rec)
	}
	if len(candidates) == 0 || len(kept) == 0 {
		return nil
	}
	for _, ev := range candidates {
		p.evicted[ev.Proxy.ID] = true
	}
	p.proxies = kept
	p.rrIdx -= removedBeforeRR
	if p.rrIdx < 0 {
		p.rrIdx = 0
	}
	if len(p.proxies) > 0 {
		p.rrIdx %= len(p.proxies)
	} else {
		p.rrIdx = 0
	}
	return candidates
}

// ProxyEndpointKey normalizes a proxy URI down to "<scheme>://<host>:<port>" (stripping credentials/path/query).
// Returns "" for empty, "direct", or placeholder "ip://" entries.
func ProxyEndpointKey(rawURI string) string {
	s := strings.TrimSpace(rawURI)
	if s == "" || strings.EqualFold(s, "direct") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	sch := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch sch {
	case "", "ip":
		return ""
	case "openvpn":
		sch = "ovpn"
	case "socks5h":
		sch = "socks5"
	}
	host := strings.ToLower(strings.TrimSpace(u.Host))
	if host == "" {
		return ""
	}
	return sch + "://" + host
}

// EvictEndpoint removes every proxy sharing the same normalized scheme://host:port endpoint
// (even if that empties the pool), preventing duplicate DDNS rows from re-dialing the same server.
func (p *DynamicProxyPool) EvictEndpoint(rawURI string) []EvictedProxy {
	target := ProxyEndpointKey(rawURI)
	if target == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	kept := make([]store.ProxyRecord, 0, len(p.proxies))
	var evicted []EvictedProxy
	removedBeforeRR := 0
	for i, rec := range p.proxies {
		if ProxyEndpointKey(rec.URI) == target {
			if !p.evicted[rec.ID] {
				p.evicted[rec.ID] = true
				evicted = append(evicted, EvictedProxy{Proxy: rec, ExitIP: strings.TrimSpace(rec.ExitIP)})
			}
			if i < p.rrIdx {
				removedBeforeRR++
			}
			continue
		}
		kept = append(kept, rec)
	}
	if len(evicted) == 0 {
		return nil
	}
	p.proxies = kept
	p.rrIdx -= removedBeforeRR
	if p.rrIdx < 0 {
		p.rrIdx = 0
	}
	if len(p.proxies) > 0 {
		p.rrIdx %= len(p.proxies)
	} else {
		p.rrIdx = 0
	}
	return evicted
}

func (p *DynamicProxyPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.proxies)
}
