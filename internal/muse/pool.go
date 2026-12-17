package muse

import (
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

func (p *DynamicProxyPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.proxies)
}
