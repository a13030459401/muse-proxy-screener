package muse

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"muse-go/internal/store"
)

func TestDynamicProxyPoolRuntimeEviction(t *testing.T) {
	proxies := []store.ProxyRecord{
		{ID: 1, URI: "sstp://a:443", ExitIP: "1.1.1.1"},
		{ID: 2, URI: "sstp://b:443", ExitIP: "2.2.2.2"},
		{ID: 3, URI: "sstp://c:443", ExitIP: "3.3.3.3"},
	}
	pool := NewDynamicProxyPool(proxies, map[string]bool{"3.3.3.3": true})
	if pool.Len() != 2 {
		t.Fatalf("expected initial 2 proxies after filtering blacklisted 3.3.3.3, got %d", pool.Len())
	}

	p1, ok, _ := pool.Pick(nil)
	if !ok || p1.ExitIP != "1.1.1.1" {
		t.Fatalf("expected 1.1.1.1, got %+v ok=%v", p1, ok)
	}
	p2, ok, _ := pool.Pick(nil)
	if !ok || p2.ExitIP != "2.2.2.2" {
		t.Fatalf("expected 2.2.2.2, got %+v ok=%v", p2, ok)
	}

	// Simulate runtime blacklist of 1.1.1.1 mid-batch
	p3, ok, evicted := pool.Pick(map[string]bool{"1.1.1.1": true})
	if !ok || p3.ExitIP != "2.2.2.2" || len(evicted) != 1 || evicted[0].ExitIP != "1.1.1.1" {
		t.Fatalf("expected 1.1.1.1 evicted and 2.2.2.2 picked, got p=%+v ok=%v evicted=%+v", p3, ok, evicted)
	}
	// Calling again should not re-report 1.1.1.1
	if rev := pool.RefreshBlacklist(map[string]bool{"1.1.1.1": true}); len(rev) != 0 {
		t.Fatalf("expected idempotent eviction, got %+v", rev)
	}

	// Evict remaining proxy -> pool exhausted
	_, ok, evicted2 := pool.Pick(map[string]bool{"2.2.2.2": true})
	if ok || len(evicted2) != 1 || pool.Len() != 0 {
		t.Fatalf("expected pool empty after evicting last proxy, ok=%v evicted=%+v len=%d", ok, evicted2, pool.Len())
	}
}

func TestDynamicProxyPoolEvictionPreservesOrder(t *testing.T) {
	proxies := []store.ProxyRecord{
		{ID: 1, URI: "sstp://a:443", ExitIP: "10.0.0.1"},
		{ID: 2, URI: "sstp://b:443", ExitIP: "10.0.0.2"},
		{ID: 3, URI: "sstp://c:443", ExitIP: "10.0.0.3"},
		{ID: 4, URI: "sstp://d:443", ExitIP: "10.0.0.4"},
		{ID: 5, URI: "sstp://e:443", ExitIP: "10.0.0.5"},
	}
	pool := NewDynamicProxyPool(proxies, nil)
	for _, want := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		got, ok, _ := pool.Pick(nil)
		if !ok || got.ExitIP != want {
			t.Fatalf("expected %s, got %+v ok=%v", want, got, ok)
		}
	}
	// Evict first proxy (index 0 < rrIdx=3); next Pick must return 10.0.0.4 without skipping it.
	next, ok, evicted := pool.Pick(map[string]bool{"10.0.0.1": true})
	if !ok || len(evicted) != 1 || evicted[0].ExitIP != "10.0.0.1" {
		t.Fatalf("expected 10.0.0.1 evicted, got ok=%v evicted=%+v", ok, evicted)
	}
	if next.ExitIP != "10.0.0.4" {
		t.Fatalf("expected 10.0.0.4 after evicting element before rrIdx, got %s", next.ExitIP)
	}
}

func TestDynamicProxyPoolEvictExitIP(t *testing.T) {
	proxies := []store.ProxyRecord{
		{ID: 1, URI: "sstp://a:443", ExitIP: "1.1.1.1"},
		{ID: 2, URI: "sstp://b:443", ExitIP: "2.2.2.2"},
	}
	pool := NewDynamicProxyPool(proxies, nil)
	ev := pool.EvictExitIP("1.1.1.1")
	if len(ev) != 1 || ev[0].ExitIP != "1.1.1.1" || pool.Len() != 1 {
		t.Fatalf("expected 1.1.1.1 evicted when other proxy remains, got ev=%+v len=%d", ev, pool.Len())
	}
	// Last remaining proxy must not be evicted by promotion
	evLast := pool.EvictExitIP("2.2.2.2")
	if len(evLast) != 0 || pool.Len() != 1 {
		t.Fatalf("expected last proxy preserved, got ev=%+v len=%d", evLast, pool.Len())
	}
}

func TestDynamicProxyPoolUniqueExitIP(t *testing.T) {
	proxies := []store.ProxyRecord{
		{ID: 1, URI: "sstp://a1:995", ExitIP: "5.5.5.5"},
		{ID: 2, URI: "ovpn://a2:995", ExitIP: "5.5.5.5"},
		{ID: 3, URI: "sstp://b:995", ExitIP: "6.6.6.6"},
	}
	pool := NewDynamicProxyPool(proxies, nil)
	p1, ok, busy, _ := pool.PickUniqueExitIP(nil)
	if !ok || busy || p1.ExitIP != "5.5.5.5" {
		t.Fatalf("expected 5.5.5.5, got %+v ok=%v busy=%v", p1, ok, busy)
	}
	// Second concurrent pick must skip proxy #2 because exit_ip 5.5.5.5 is already in flight
	p2, ok, busy, _ := pool.PickUniqueExitIP(nil)
	if !ok || busy || p2.ExitIP != "6.6.6.6" {
		t.Fatalf("expected 6.6.6.6 skipping duplicate exit_ip, got %+v ok=%v busy=%v", p2, ok, busy)
	}
	// Third concurrent pick must report busy=true (not exhausted)
	_, ok, busy, _ = pool.PickUniqueExitIP(nil)
	if ok || !busy {
		t.Fatalf("expected busy=true when all exit IPs are in flight, got ok=%v busy=%v", ok, busy)
	}
	pool.ReleaseExitIP("5.5.5.5")
	p3, ok, busy, _ := pool.PickUniqueExitIP(nil)
	if !ok || busy || p3.ExitIP != "5.5.5.5" {
		t.Fatalf("expected 5.5.5.5 reusable after release, got %+v ok=%v busy=%v", p3, ok, busy)
	}
}

func TestActivationProxyLeaseAndCooldownCoalesce(t *testing.T) {
	e := NewEngine(nil)
	rel := e.acquireActivationProxy(10)
	ordered := e.OrderActivationProxies([]store.ProxyRecord{
		{ID: 10, ExitIP: "10.0.0.1", Tier: store.TierActivationOnly},
		{ID: 20, ExitIP: "10.0.0.2", Tier: store.TierActivationOnly},
	})
	if len(ordered) != 2 || ordered[0].ID != 20 {
		t.Fatalf("expected idle proxy #20 ranked ahead of in-flight #10, got %+v", ordered)
	}
	rel()

	// Coalesce concurrent dial failures within 45s
	e.recordActivationDialFailure(10, "10.0.0.1", "timeout1", nil)
	e.recordActivationDialFailure(10, "10.0.0.1", "timeout2", nil)
	e.actRotMu.Lock()
	streak := e.actFailStreak[10]
	e.actRotMu.Unlock()
	if streak != 1 {
		t.Fatalf("expected coalesced fail streak=1 within 45s, got %d", streak)
	}

	raw := `open_home 网络异常: Get "https://www.facebook.com/aymh/redirect-cycle/?t=6&rcs=SUPER_LONG_SECRET_TOKEN_XYZ": EOF`
	cleaned := sanitizeProbeErr(raw)
	if len(cleaned) >= len(raw) || !isTransientProbeNetErr(errString(raw)) {
		t.Fatalf("expected sanitized shorter error and transient true, got %q", cleaned)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestProxyEndpointKeyAndEvictEndpoint(t *testing.T) {
	if got := ProxyEndpointKey("openvpn://user:pass@VPN1.OpenGW.net:1522?foo=1"); got != "ovpn://vpn1.opengw.net:1522" {
		t.Fatalf("unexpected openvpn endpoint key: %q", got)
	}
	if got := ProxyEndpointKey("socks5h://u:p@Host.Example:1080"); got != "socks5://host.example:1080" {
		t.Fatalf("unexpected socks5h endpoint key: %q", got)
	}
	if got := ProxyEndpointKey("ip://1.2.3.4"); got != "" {
		t.Fatalf("expected empty key for ip:// placeholder, got %q", got)
	}
	if got := ProxyEndpointKey("direct"); got != "" {
		t.Fatalf("expected empty key for direct, got %q", got)
	}

	pool := NewDynamicProxyPool([]store.ProxyRecord{
		{ID: 1, URI: "sstp://u1:p1@vpn291007099.opengw.net:1522", ExitIP: "1.1.1.1"},
		{ID: 2, URI: "sstp://u2:p2@VPN291007099.opengw.net:1522", ExitIP: "2.2.2.2"},
		{ID: 3, URI: "sstp://u3:p3@other.opengw.net:995", ExitIP: "3.3.3.3"},
	}, nil)
	ev := pool.EvictEndpoint("sstp://vpn:vpn@vpn291007099.opengw.net:1522")
	if len(ev) != 2 || pool.Len() != 1 {
		t.Fatalf("expected 2 siblings evicted and 1 remaining, got ev=%d len=%d", len(ev), pool.Len())
	}
	ev2 := pool.EvictEndpoint("sstp://other.opengw.net:995")
	if len(ev2) != 1 || pool.Len() != 0 {
		t.Fatalf("expected pool emptied when last endpoint evicted, got ev2=%d len=%d", len(ev2), pool.Len())
	}
}

func TestOrderActivationProxiesHealthBucketsSinkZombies(t *testing.T) {
	eng := NewEngine(nil)
	proxies := []store.ProxyRecord{
		{ID: 1, URI: "sstp://zombie:995", ExitIP: "10.0.0.1", Tier: store.TierActivationOnly, FailCount: 29, RegSuccessCount: 1},
		{ID: 2, URI: "sstp://working:995", ExitIP: "10.0.0.2", Tier: store.TierActivationOnly, FailCount: 3, RegSuccessCount: 15},
		{ID: 3, URI: "sstp://clean:995", ExitIP: "10.0.0.3", Tier: store.TierActivationOnly, FailCount: 0, RegSuccessCount: 2},
	}
	ordered := eng.OrderActivationProxies(proxies)
	if len(ordered) != 3 || ordered[0].ID != 3 || ordered[1].ID != 2 || ordered[2].ID != 1 {
		t.Fatalf("expected [clean #3, working #2, zombie #1], got [%d, %d, %d]", ordered[0].ID, ordered[1].ID, ordered[2].ID)
	}

	// Endpoint cooldown cools sibling DDNS row sharing the same host:port.
	eng.recordActivationDialFailureWithURI(10, "1.1.1.1", "sstp://u1:p1@vpn123.opengw.net:995", "timeout", nil)
	if !eng.isActivationEndpointCooling("sstp://u2:p2@VPN123.opengw.net:995") {
		t.Fatalf("expected sibling DDNS endpoint cooled")
	}
}

func TestFilterAndReserveActivationEnforcesCycleAndDailyCap(t *testing.T) {
	st, err := store.Open("sqlite", filepath.Join(t.TempDir(), "act_dual_cap.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	_ = st.SetSetting("ip_cycle_cooldown_min", "31")
	today := time.Now().Format("2006-01-02")
	oldTS := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
	capped := store.ProxyRecord{
		ID:            101,
		URI:           "socks5://capped:1080",
		ExitIP:        "198.51.100.111",
		CountryCode:   "KR",
		Tier:          store.TierActivationOnly,
		DailyActCount: 5,
		DailyActDate:  today,
		LastActAt:     oldTS,
	}
	ready := store.ProxyRecord{
		ID:            102,
		URI:           "socks5://ready:1080",
		ExitIP:        "198.51.100.112",
		CountryCode:   "KR",
		Tier:          store.TierActivationOnly,
		DailyActCount: 2,
		DailyActDate:  today,
		LastActAt:     oldTS,
	}
	eng := NewEngine(st)
	ordered, _, skipQ := eng.FilterActivationProxies([]store.ProxyRecord{capped, ready}, "KR", true, 5, today)
	if len(ordered) != 1 || ordered[0].ID != 102 || skipQ != 1 {
		t.Fatalf("expected only ready #102 (capped #101 skipped despite 2h cooldown), got len=%d skipQ=%d list=%+v", len(ordered), skipQ, ordered)
	}
	if eng.tryReserveActivationSlot(capped, 5) {
		t.Fatalf("expected tryReserveActivationSlot to reject capped proxy #101 when cycleMin=31 and maxDailyAct=5")
	}
	if !eng.tryReserveActivationSlot(ready, 5) {
		t.Fatalf("expected tryReserveActivationSlot to accept ready proxy #102")
	}
}

func TestV1658ActivationConcurrencyCapCooldownAndCoolingFallback(t *testing.T) {
	st, err := store.Open("sqlite", filepath.Join(t.TempDir(), "act_v1658.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	_ = st.SetSetting("ip_cycle_cooldown_min", "0")
	today := time.Now().Format("2006-01-02")
	eng := NewEngine(st)

	// 1. Concurrent reservations across sibling rows sharing exit_ip must not exceed maxDailyAct=5.
	p1 := store.ProxyRecord{ID: 201, URI: "sstp://sib1:443", ExitIP: "198.51.100.200", CountryCode: "KR", Tier: store.TierActivationOnly, DailyActDate: today}
	p2 := store.ProxyRecord{ID: 202, URI: "ovpn://sib2:1194", ExitIP: "198.51.100.200", CountryCode: "KR", Tier: store.TierActivationOnly, DailyActDate: today}
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cand := p1
			if idx%2 == 1 {
				cand = p2
			}
			if eng.tryReserveActivationSlotWithExit(cand, cand.ExitIP, 5) {
				allowed.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("expected exactly 5 concurrent sibling reservations allowed, got %d", allowed.Load())
	}

	// Non-live outcome also counts against in-memory daily limit and triggers 31m cycle cooldown.
	eng.markActivationProxyOutcome(203, "198.51.100.203", StatusWaitlist, nil)
	_ = st.SetSetting("ip_cycle_cooldown_min", "31")
	p3 := store.ProxyRecord{ID: 203, URI: "socks5://p3:1080", ExitIP: "198.51.100.203", CountryCode: "KR", Tier: store.TierActivationOnly}
	if eng.tryReserveActivationSlotWithExit(p3, p3.ExitIP, 5) {
		t.Fatalf("expected p3 blocked by in-memory 31m cycle cooldown after markActivationProxyOutcome(waitlist)")
	}
	if rem := eng.effectiveProxyDailyActRem(p3, 5, today); rem != 4 {
		t.Fatalf("expected waitlist outcome to consume 1 daily act slot (rem=4), got %d", rem)
	}

	// 2. When all same-country nodes are cooling, FilterActivationProxiesWithFallback falls back to non-cooling JP node.
	_ = st.SetSetting("ip_cycle_cooldown_min", "0")
	krCool := store.ProxyRecord{ID: 301, URI: "socks5://kr-cool:1080", ExitIP: "198.51.100.210", CountryCode: "KR", Tier: store.TierActivationOnly}
	jpOK := store.ProxyRecord{ID: 302, URI: "socks5://jp-ok:1080", ExitIP: "198.51.100.211", CountryCode: "JP", Tier: store.TierActivationOnly}
	eng.recordActivationDialFailureWithURI(krCool.ID, krCool.ExitIP, krCool.URI, "timeout", nil)
	ordered, tierLabel, _, _ := eng.FilterActivationProxiesWithFallback([]store.ProxyRecord{krCool, jpOK}, "KR", true, true, 5, today)
	if tierLabel != "fallback_jp" || len(ordered) != 1 || ordered[0].ID != jpOK.ID {
		t.Fatalf("expected fallback_jp with jpOK when all KR nodes are cooling, got tier=%q list=%+v", tierLabel, ordered)
	}
}
