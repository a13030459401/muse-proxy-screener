package muse

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/websocket"

	"muse-go/internal/store"
)

func TestVMConnPoolSingleflightCoalescesConcurrentDials(t *testing.T) {
	pool := NewVMConnPool(time.Minute, 4)
	var dials atomic.Int32
	pool.dialFn = func(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions) (*PooledVMConn, error) {
		dials.Add(1)
		time.Sleep(80 * time.Millisecond)
		return &PooledVMConn{VM: &VMInfo{VMID: "vm-sf-1"}}, nil
	}

	acc := &store.AccountRecord{ID: 42}
	opts := VMConnOptions{Protocol: ClientModeWindows}
	const n = 8
	results := make([]*PooledVMConn, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		i := i
		go func() {
			defer wg.Done()
			results[i], errs[i] = pool.GetOrOpen(context.Background(), nil, acc, opts, false)
		}()
	}
	wg.Wait()

	if got := dials.Load(); got != 1 {
		t.Fatalf("expected singleflight dial count=1, got %d", got)
	}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("goroutine %d unexpected err: %v", i, errs[i])
		}
		if results[i] == nil || results[i] != results[0] {
			t.Fatalf("goroutine %d got different conn instance", i)
		}
	}
}

func TestVMConnPoolSingleflightLeaderCancelRecovery(t *testing.T) {
	pool := NewVMConnPool(time.Minute, 4)
	var dials atomic.Int32
	leaderStarted := make(chan struct{})
	pool.dialFn = func(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions) (*PooledVMConn, error) {
		n := dials.Add(1)
		if n == 1 {
			close(leaderStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &PooledVMConn{VM: &VMInfo{VMID: "vm-recovered"}}, nil
	}

	acc := &store.AccountRecord{ID: 43}
	opts := VMConnOptions{Protocol: ClientModeWindows}
	leaderCtx, leaderCancel := context.WithCancel(context.Background())

	var (
		wg        sync.WaitGroup
		leaderErr error
		followRes *PooledVMConn
		followErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, leaderErr = pool.GetOrOpen(leaderCtx, nil, acc, opts, false)
	}()
	<-leaderStarted
	go func() {
		defer wg.Done()
		followRes, followErr = pool.GetOrOpen(context.Background(), nil, acc, opts, false)
	}()
	time.Sleep(30 * time.Millisecond)
	leaderCancel()
	wg.Wait()

	if leaderErr == nil {
		t.Fatalf("expected leader cancel error")
	}
	if followErr != nil || followRes == nil || followRes.VM == nil || followRes.VM.VMID != "vm-recovered" {
		t.Fatalf("expected follower recovery, got conn=%+v err=%v", followRes, followErr)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("expected 2 dials (cancelled leader + recovered follower), got %d", got)
	}
}

func TestVMConnPoolGetExistingAndLastUsed(t *testing.T) {
	pool := NewVMConnPool(time.Minute, 4)
	if got := pool.GetExisting(99, ClientModeWindows, false); got != nil {
		t.Fatalf("expected nil on empty pool, got %+v", got)
	}
	pool.dialFn = func(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions) (*PooledVMConn, error) {
		return &PooledVMConn{VM: &VMInfo{VMID: "vm-99"}}, nil
	}
	c, err := pool.GetOrOpen(context.Background(), nil, &store.AccountRecord{ID: 99}, VMConnOptions{Protocol: ClientModeWindows}, false)
	if err != nil {
		t.Fatalf("GetOrOpen: %v", err)
	}
	t1 := c.LastUsedTime()
	if t1.IsZero() {
		t.Fatalf("expected non-zero LastUsedTime")
	}
	time.Sleep(10 * time.Millisecond)
	c2 := pool.GetExisting(99, ClientModeWindows, false)
	if c2 != c {
		t.Fatalf("expected same pooled conn from GetExisting")
	}
	if !c2.LastUsedTime().After(t1) {
		t.Fatalf("expected LastUsedTime to advance: t1=%v t2=%v", t1, c2.LastUsedTime())
	}
}

func TestVMListSessionsOnGWParallel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	upgrader := websocket.Upgrader{
		Subprotocols: []string{noiseSubprotocol},
		CheckOrigin:  func(r *fhttp.Request) bool { return true },
	}
	srv := &fhttp.Server{
		Handler: fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
			ws, uErr := upgrader.Upgrade(w, r, nil)
			if uErr != nil {
				return
			}
			defer ws.Close()
			resp, err := newNoiseXXResponder()
			if err != nil {
				return
			}
			_, m1, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if _, err := resp.readMsg1(m1); err != nil {
				return
			}
			m2, err := resp.writeMsg2([]byte("ok"))
			if err != nil {
				return
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, m2); err != nil {
				return
			}
			_, m3, err := ws.ReadMessage()
			if err != nil {
				return
			}
			_, sSend, sRecv, err := resp.readMsg3(m3)
			if err != nil {
				return
			}
			var writeMu sync.Mutex
			var msgID uint64
			sendFrame := func(f *NoiseFrame) {
				fb, err := MarshalNoiseFrame(f)
				if err != nil {
					return
				}
				env := MarshalNoiseEnvelope(fb)
				writeMu.Lock()
				defer writeMu.Unlock()
				msgID++
				chunk := MarshalNoiseChunk(NoiseChunk{MessageID: msgID, TotalChunks: 1, ChunkIndex: 0, Payload: env})
				ct := sSend.encryptWithAd(nil, chunk)
				_ = ws.WriteMessage(websocket.BinaryMessage, ct)
			}
			for {
				_, raw, rErr := ws.ReadMessage()
				if rErr != nil {
					return
				}
				pt, dErr := sRecv.decryptWithAd(nil, raw)
				if dErr != nil {
					return
				}
				chunk, cErr := UnmarshalNoiseChunk(pt)
				if cErr != nil {
					return
				}
				fb, eErr := UnmarshalNoiseEnvelope(chunk.Payload)
				if eErr != nil {
					return
				}
				f, fErr := UnmarshalNoiseFrame(fb)
				if fErr != nil || f.Kind != NoiseFrameKindHTTPRequest || f.HTTPRequest == nil {
					continue
				}
				req := f.HTTPRequest
				sid := f.StreamID
				go func() {
					time.Sleep(80 * time.Millisecond)
					var body []byte
					switch req.Path {
					case "/api/session/list":
						body = []byte(`{"ok":true,"result":{"sessions":[{"session_id":"11111111-1111-4111-8111-111111111111","is_primary":true,"title":"Main"},{"session_id":"22222222-2222-4222-8222-222222222222","is_primary":false,"title":"Side"}]}}`)
					case "/api/session/has-unread-threads":
						body = []byte(`{"ok":true,"result":{"has_unread_threads":true}}`)
					case "/api/chat/unread-count":
						body = []byte(`{"ok":true,"result":{"unread_count":3}}`)
					default:
						body = []byte(`{"ok":true}`)
					}
					sendFrame(&NoiseFrame{
						StreamID: sid,
						Kind:     NoiseFrameKindHTTPResponse,
						HTTPResponse: &NoiseHTTPResponse{
							StatusCode: 200,
							Headers:    []NoiseHeader{{Name: "content-type", Value: "application/json"}},
							Body:       body,
							EndStream:  true,
						},
					})
				}()
			}
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	gw, err := DialNoiseGateway(ctx, "ws://"+ln.Addr().String()+"/v1/noise", "", "", "")
	if err != nil {
		t.Fatalf("DialNoiseGateway: %v", err)
	}
	defer gw.Close()

	t0 := time.Now()
	out, retry, err := VMListSessionsOnGW(ctx, gw, "vm-par")
	elapsed := time.Since(t0)
	if err != nil || retry {
		t.Fatalf("VMListSessionsOnGW failed: retry=%v err=%v", retry, err)
	}
	if out["has_unread_threads"] != true || out["unread_count"] != 3 {
		t.Fatalf("unexpected unread fields: %+v", out)
	}
	if out["primary"] == nil {
		t.Fatalf("expected primary session")
	}
	side, _ := out["side"].([]map[string]any)
	if len(side) != 1 || side[0]["title"] != "Side" {
		t.Fatalf("unexpected side sessions: %+v", side)
	}
	if elapsed >= 200*time.Millisecond {
		t.Fatalf("expected parallel execution (<200ms), got %v", elapsed)
	}
	_ = strings.TrimSpace("")
}

func TestDialNoiseGatewayReusesNetDialContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	upgrader := websocket.Upgrader{
		Subprotocols: []string{noiseSubprotocol},
		CheckOrigin:  func(r *fhttp.Request) bool { return true },
	}
	srv := &fhttp.Server{
		Handler: fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
			ws, uErr := upgrader.Upgrade(w, r, nil)
			if uErr != nil {
				return
			}
			defer ws.Close()
			resp, err := newNoiseXXResponder()
			if err != nil {
				return
			}
			_, m1, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if _, err := resp.readMsg1(m1); err != nil {
				return
			}
			m2, err := resp.writeMsg2([]byte("ok"))
			if err != nil {
				return
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, m2); err != nil {
				return
			}
			_, m3, err := ws.ReadMessage()
			if err != nil {
				return
			}
			_, _, _, _ = resp.readMsg3(m3)
			for {
				if _, _, rErr := ws.ReadMessage(); rErr != nil {
					return
				}
			}
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	var customCalls atomic.Int32
	customDial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		customCalls.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	gw, err := DialNoiseGatewayWithOptions(ctx, NoiseDialOptions{
		VMWSURL:        "ws://127.0.0.1:1/v1/noise",
		ProxyURI:       "socks5://127.0.0.1:1",
		NetDialContext: customDial,
	})
	if err != nil {
		t.Fatalf("DialNoiseGatewayWithOptions with NetDialContext failed: %v", err)
	}
	if customCalls.Load() != 1 {
		t.Fatalf("expected NetDialContext to be called once, got %d", customCalls.Load())
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gw.Close failed: %v", err)
	}
}

func TestVMConnPoolReapIdleHonorsTTL(t *testing.T) {
	pool := NewVMConnPool(40*time.Millisecond, 4)
	pool.dialFn = func(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions) (*PooledVMConn, error) {
		return &PooledVMConn{VM: &VMInfo{VMID: "vm-ttl"}}, nil
	}
	c, err := pool.GetOrOpen(context.Background(), nil, &store.AccountRecord{ID: 77}, VMConnOptions{Protocol: ClientModeWindows}, false)
	if err != nil || c == nil {
		t.Fatalf("GetOrOpen failed: %v", err)
	}
	if got := pool.GetExisting(77, ClientModeWindows, false); got != c {
		t.Fatalf("expected conn present before TTL")
	}
	time.Sleep(60 * time.Millisecond)
	pool.ReapIdle()
	if got := pool.GetExisting(77, ClientModeWindows, false); got != nil {
		t.Fatalf("expected conn reaped after TTL, got %+v", got)
	}
}

func TestVMTransitionalAssistantDetection(t *testing.T) {
	for _, yes := range []string{
		"你好呀，我先看看有没有需要记住的上下文",
		"好的，我来帮你生成图片，请稍候。",
		"Let me check that for you.",
		"Started generating your video!",
	} {
		if !VMIsTransitionalAssistantText(yes) {
			t.Fatalf("expected transitional=true for %q", yes)
		}
	}
	for _, no := range []string{
		"",
		"你好呀 👋 今天想聊点什么？",
		"生成失败：额度已耗尽，请明天再试。",
		"Let me check — sorry, failed because quota is exhausted.",
	} {
		if VMIsTransitionalAssistantText(no) {
			t.Fatalf("expected transitional=false for %q", no)
		}
	}
	evsPending := []map[string]any{
		{"message_id": "u1", "event_name": "message.user"},
		{"message_id": "a1", "event_name": "message.assistant", "payload": map[string]any{"status": "completed"}},
		{"message_id": "t1", "event_name": "tool.call", "payload": map[string]any{"status": "running"}},
	}
	if !VMHasPendingNonAssistantWork(evsPending, "u1") {
		t.Fatalf("expected pending work=true when tool.call follows assistant message")
	}
	evsDone := []map[string]any{
		{"message_id": "u1", "event_name": "message.user"},
		{"message_id": "a1", "event_name": "message.assistant", "payload": map[string]any{"status": "completed"}},
	}
	if VMHasPendingNonAssistantWork(evsDone, "u1") {
		t.Fatalf("expected pending work=false when assistant message is last")
	}
}

func TestSendNoisePresencePingNilSafe(t *testing.T) {
	code, err := sendNoisePresencePing(context.Background(), nil, &StefiMobileClient{Platform: ClientModeWindows}, nil)
	if err != nil || code != 0 {
		t.Fatalf("expected (0, nil) for nil gateway, got (%d, %v)", code, err)
	}
}

func TestVMConnPoolInUseProtectsReapAndLRU(t *testing.T) {
	pool := NewVMConnPool(20*time.Millisecond, 1)
	c1 := &PooledVMConn{Key: "1|windows|0", Account: 1, Protocol: ClientModeWindows}
	c1.Acquire()
	c1.lastUsedUnix.Store(time.Now().Add(-5 * time.Second).UnixNano())
	pool.conns[c1.Key] = c1

	pool.ReapIdle()
	if _, ok := pool.conns[c1.Key]; !ok {
		t.Fatalf("expected in-use connection spared by ReapIdle")
	}

	c2 := &PooledVMConn{Key: "2|windows|0", Account: 2, Protocol: ClientModeWindows}
	c2.Touch()
	pool.dialFn = func(ctx context.Context, eng *Engine, acc *store.AccountRecord, opts VMConnOptions) (*PooledVMConn, error) {
		return c2, nil
	}
	got, err := pool.GetOrOpen(context.Background(), nil, &store.AccountRecord{ID: 2}, VMConnOptions{Protocol: ClientModeWindows}, false)
	if err != nil || got != c2 {
		t.Fatalf("expected c2 opened, got %v err=%v", got, err)
	}
	if _, ok := pool.conns[c1.Key]; !ok {
		t.Fatalf("expected in-use c1 spared by LRU eviction")
	}

	c1.Release()
	c1.lastUsedUnix.Store(time.Now().Add(-5 * time.Second).UnixNano())
	pool.ReapIdle()
	if _, ok := pool.conns[c1.Key]; ok {
		t.Fatalf("expected released stale c1 reaped by ReapIdle")
	}
}
