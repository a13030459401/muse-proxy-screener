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
