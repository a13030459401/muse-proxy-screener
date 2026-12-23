package muse

import (
	"testing"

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
