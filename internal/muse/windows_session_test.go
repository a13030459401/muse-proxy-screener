package muse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/websocket"
	"muse-go/internal/store"
)

func TestDeriveWindowsNodeIDMatchesOfficialFormula(t *testing.T) {
	seed := "4ECDA0EB-5755-4583-BD93-60A690A5D77C"
	got := DeriveWindowsNodeID(seed)
	sum := sha256.Sum256([]byte("muse-windows-node-id:" + seed))
	h := hex.EncodeToString(sum[:])
	want := fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if len(got) != 36 {
		t.Fatalf("expected UUID length 36, got %d (%q)", len(got), got)
	}
	if DeriveWindowsNodeID("a") == DeriveWindowsNodeID("b") {
		t.Fatalf("expected distinct node IDs for distinct seeds")
	}
}

func TestResolveOrCreateNodeIDPersistsInDeviceInfoJSON(t *testing.T) {
	acc := &store.AccountRecord{
		ID:             42,
		Email:          "win@example.com",
		DeviceInfoJSON: `{"platform":"windows","device_id":"DEV-123","tls_profile":"chrome_131"}`,
	}
	id1 := ResolveOrCreateNodeID(acc, nil)
	if id1 == "" || !strings.Contains(acc.DeviceInfoJSON, id1) {
		t.Fatalf("expected node_id persisted in DeviceInfoJSON, got id=%q json=%s", id1, acc.DeviceInfoJSON)
	}
	id2 := ResolveOrCreateNodeID(acc, nil)
	if id1 != id2 {
		t.Fatalf("expected stable node_id across calls: %q vs %q", id1, id2)
	}
}

func TestBuildMetaConfigQueriesGroupsAllNativeParams(t *testing.T) {
	q := BuildMetaConfigQueries()
	if len(q) != 12 {
		t.Fatalf("expected 12 grouped config query strings, got %d (%v)", len(q), q)
	}
	total := 0
	hasEndo := false
	hasDesktop := false
	for _, item := range q {
		parts := strings.Split(item, ":")
		if len(parts) < 2 {
			t.Fatalf("expected config:param... format, got %q", item)
		}
		total += len(parts) - 1
		if parts[0] == "endo_rollout" {
			hasEndo = true
		}
		if parts[0] == "hatch_desktop" {
			hasDesktop = true
		}
	}
	if total != len(nativeMetaConfigParams) {
		t.Fatalf("expected %d total params, got %d", len(nativeMetaConfigParams), total)
	}
	if !hasEndo || !hasDesktop {
		t.Fatalf("expected endo_rollout and hatch_desktop groups, got %v", q)
	}
}

func TestFetchMetaConfigSendsExactWireRequest(t *testing.T) {
	var gotAuth, gotUA, gotCT string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotUA = r.Header.Get("User-Agent")
		gotCT = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"configs":{"endo_rollout":{"fields":[{"pname":"native_spaces_enabled","bln":true}]},"hatch_desktop":{"fields":[{"pname":"presence_requires_muse_engagement","bln":false}]}}}`))
	}))
	defer srv.Close()

	mc, err := NewStefiMobileClient(context.Background(), ClientModeWindows, "", "", "auto", 10, "")
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer mc.Close()
	mc.AccessToken = "abra-test-token"
	mc.UserAgent = "HatchWindows/6.36.100 (Windows NT 10.0; Win64; x64) [FBAN/EndoForWindows;FBAV/6.36.100]"

	res := FetchMetaConfig(context.Background(), mc, srv.URL)
	if !res.OK || res.StatusCode != 200 || res.ValueCount != 2 {
		t.Fatalf("unexpected MetaConfig result: %+v", res)
	}
	if gotAuth != "Bearer abra-test-token" || gotCT != "application/json" || !strings.Contains(gotUA, "EndoForWindows") {
		t.Fatalf("unexpected headers auth=%q ct=%q ua=%q", gotAuth, gotCT, gotUA)
	}
	if gotBody["fetch_type"] != "ASYNC_FULL" {
		t.Fatalf("unexpected fetch_type: %v", gotBody["fetch_type"])
	}
	if ut, ok := gotBody["unit_type"].(float64); !ok || int(ut) != 2 {
		t.Fatalf("expected unit_type=2, got %#v", gotBody["unit_type"])
	}
	qs, ok := gotBody["queries"].([]any)
	if !ok || len(qs) != 12 {
		t.Fatalf("expected queries string array of len 12, got %#v", gotBody["queries"])
	}
	if s0, ok := qs[0].(string); !ok || !strings.Contains(s0, ":") {
		t.Fatalf("expected colon-delimited query string, got %#v", qs[0])
	}
}

func TestRunWindowsNodeSessionFullSequence(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	upgrader := websocket.Upgrader{
		Subprotocols: []string{noiseSubprotocol},
		CheckOrigin:  func(r *fhttp.Request) bool { return true },
	}

	var (
		mu       sync.Mutex
		seenReqs []string
		gotAppID string
		gotReg   map[string]any
		gotPing  map[string]any
		gotRS    map[string]any
	)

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
				msgID++
				chunk := MarshalNoiseChunk(NoiseChunk{MessageID: msgID, TotalChunks: 1, ChunkIndex: 0, Payload: env})
				writeMu.Lock()
				defer writeMu.Unlock()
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
				mu.Lock()
				seenReqs = append(seenReqs, req.Method+" "+req.Path)
				for _, h := range req.Headers {
					if strings.EqualFold(h.Name, "x-app-id") {
						gotAppID = h.Value
					}
				}
				switch req.Path {
				case "/client/register-capabilities":
					_ = json.Unmarshal(req.Body, &gotReg)
				case "/api/ping":
					_ = json.Unmarshal(req.Body, &gotPing)
				case "/client/runtime-state":
					_ = json.Unmarshal(req.Body, &gotRS)
				}
				mu.Unlock()

				var respBody []byte
				endStream := true
				switch req.Path {
				case "/chat/subscribe":
					endStream = false
				case "/client/register-capabilities":
					respBody = []byte(`{"ok":true,"result":{"capabilities":["media_share_sealed_snapshot_v2","voice"]}}`)
				case "/api/ping":
					respBody = []byte(`{"ok":true,"result":{"presence":"active"}}`)
				case "/client/runtime-state":
					respBody = []byte(`{"ok":true,"result":{"accepted":true}}`)
				default:
					respBody = []byte(`{"ok":true}`)
				}
				sendFrame(&NoiseFrame{
					StreamID: f.StreamID,
					Kind:     NoiseFrameKindHTTPResponse,
					HTTPResponse: &NoiseHTTPResponse{
						StatusCode: 200,
						Headers:    []NoiseHeader{{Name: "content-type", Value: "application/json"}},
						Body:       respBody,
						EndStream:  endStream,
					},
				})
			}
		}),
	}
	go srv.Serve(ln)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	gw, err := DialNoiseGateway(ctx, "ws://"+ln.Addr().String()+"/v1/noise", "", "HatchWindows/6.36.100", "")
	if err != nil {
		t.Fatalf("DialNoiseGateway: %v", err)
	}
	nodeID := DeriveWindowsNodeID("TEST-SEED")
	res := RunWindowsNodeSession(ctx, gw, nodeID, NodeSessionOptions{
		DwellDuration:    150 * time.Millisecond,
		Platform:         "windows",
		AppVersion:       WindowsBuildVersion,
		DisplayName:      "Windows PC",
		SendRuntimeState: true,
	})
	if !res.OK || !res.WSOK || !res.StreamOpen || !res.Registered || !res.RuntimeStateOK {
		t.Fatalf("unexpected NodeSessionResult: %+v", res)
	}
	if res.Presence != "active" {
		t.Fatalf("expected presence=active, got %q", res.Presence)
	}
	if len(res.DaemonCapabilities) != 2 {
		t.Fatalf("expected 2 daemon capabilities, got %v", res.DaemonCapabilities)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAppID != GatewayNodeAppID {
		t.Fatalf("expected x-app-id=%s, got %q", GatewayNodeAppID, gotAppID)
	}
	if gotReg["client_id"] != nodeID || gotReg["platform"] != "windows" {
		t.Fatalf("unexpected register payload: %v", gotReg)
	}
	if gotPing["presence"] != "active" {
		t.Fatalf("expected ping request presence=active, got %v", gotPing)
	}
	if gotRS["app_visibility"] != "foreground" {
		t.Fatalf("expected runtime-state app_visibility=foreground, got %v", gotRS)
	}
	wantOrder := []string{
		"POST /chat/subscribe",
		"POST /client/register-capabilities",
		"POST /api/ping",
		"POST /client/runtime-state",
	}
	if strings.Join(seenReqs, "|") != strings.Join(wantOrder, "|") {
		t.Fatalf("unexpected RPC sequence: got %v, want %v", seenReqs, wantOrder)
	}
}

func TestCheckMobileCheckpointOnlySkipsInviteAndActivationStatuses(t *testing.T) {
	var paths []string
	mc, err := NewStefiMobileClient(context.Background(), ClientModeWindows, "", "", "auto", 10, "")
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer mc.Close()
	mc.AccessToken = "test-tok"
	mc.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		paths = append(paths, step)
		return &rawResp{
			StatusCode: 200,
			Body:       []byte(`{"checkpoint_required":false,"next_check_after_s":300}`),
		}, nil
	}
	eng := &Engine{}
	cls, netRetry, refreshed := eng.checkMobileCheckpointOnly(mc, nil, "WINDOWS", false)
	if netRetry || refreshed || cls.Status != StatusLive {
		t.Fatalf("unexpected result cls=%+v netRetry=%v refreshed=%v", cls, netRetry, refreshed)
	}
	if len(paths) != 1 || paths[0] != "checkpoint/status" {
		t.Fatalf("expected only checkpoint/status call, got %v", paths)
	}

	// Verify checkpoint_required=true maps to StatusDeadCheckpoint
	mc.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		return &rawResp{
			StatusCode: 200,
			Body:       []byte(`{"checkpoint_required":true,"checkpoint_url":"https://auth.meta.com/checkpoints/123"}`),
		}, nil
	}
	cls2, _, _ := eng.checkMobileCheckpointOnly(mc, nil, "WINDOWS", false)
	if cls2.Status != StatusDeadCheckpoint {
		t.Fatalf("expected StatusDeadCheckpoint, got %+v", cls2)
	}
}

func TestIOSNodeOptionsAndRegistrationSwitches(t *testing.T) {
	opts := DefaultIOSNodeSessionOptions(2*time.Second, "iPhone15,2", true, nil)
	if opts.Platform != ClientModeIOS || opts.AppID != IOSAppID || opts.PingPath != "/connection/ping" || opts.RuntimeStatePath != "/api/client/runtime-state" || !opts.IncludeNoiseConnID {
		t.Fatalf("unexpected iOS node opts: %+v", opts)
	}
	hdrs := nodeRPCHeaders("tok", opts.AppID, "node-123")
	hdrMap := map[string]string{}
	for _, h := range hdrs {
		hdrMap[h.Name] = h.Value
	}
	if hdrMap["x-app-id"] != IOSAppID || hdrMap["x-noise-connection-id"] != "node-123" {
		t.Fatalf("unexpected iOS RPC headers: %+v", hdrMap)
	}
	var reg map[string]any
	if err := json.Unmarshal(buildRegisterCapabilitiesPayload("node-123", opts.Platform, opts.DisplayName, opts.AppVersion), &reg); err != nil {
		t.Fatalf("unmarshal reg: %v", err)
	}
	meta, _ := reg["device_metadata"].(map[string]any)
	if reg["platform"] != "ios" || meta["device_family"] != "phone" {
		t.Fatalf("unexpected iOS register payload: %+v", reg)
	}

	mc := &StefiMobileClient{
		Platform:              ClientModeIOS,
		Region:                "KR",
		Lang:                  "ko-KR",
		ClientTimezone:        "Asia/Seoul",
		OmitIOSTimezoneHeader: true,
	}
	h := mc.buildHeadersWithOpts(false, false, true, nil)
	if _, exists := h["X-Hatch-Client-Timezone"]; exists {
		t.Fatalf("expected X-Hatch-Client-Timezone omitted when OmitIOSTimezoneHeader=true, got %q", h["X-Hatch-Client-Timezone"])
	}
	if mc.effectiveTimezone() != "Asia/Seoul" {
		t.Fatalf("expected internal effectiveTimezone preserved, got %q", mc.effectiveTimezone())
	}
	var gotPath string
	mc.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		gotPath = targetURL
		return &rawResp{StatusCode: 200, Body: []byte(`{"ok":true}`)}, nil
	}
	if _, err := mc.NativeAuthAppStartData(); err != nil || gotPath != "/hatch/native-auth/app-start-data" {
		t.Fatalf("unexpected NativeAuthAppStartData result: err=%v path=%q", err, gotPath)
	}

	// Verify iOS node_id uses distinct namespace and stays preserved across syncMobileClientToAccount
	winID := DeriveWindowsNodeID("seed-1")
	iosID := DeriveIOSNodeID("seed-1")
	if winID == iosID {
		t.Fatalf("expected iOS and Windows node_id prefixes to differ, both got %q", iosID)
	}
	acc := &store.AccountRecord{
		ID:             42,
		DeviceInfoJSON: `{"platform":"ios","device_id":"seed-1","node_id":"` + iosID + `"}`,
	}
	mc.AbraAccessToken = "tok-test"
	mc.NodeID = "" // simulate client created before NodeID was loaded
	eng := &Engine{}
	eng.syncMobileClientToAccount(acc, mc)
	dpAfter, err := ParseDeviceProfile(acc.DeviceInfoJSON)
	if err != nil || dpAfter == nil || dpAfter.NodeID != iosID || mc.NodeID != iosID {
		t.Fatalf("expected syncMobileClientToAccount to preserve node_id=%q, got dp=%+v mc.NodeID=%q err=%v", iosID, dpAfter, mc.NodeID, err)
	}
	msAfter, err := ParseMobileSession(acc.MobileSession)
	if err != nil || msAfter == nil || msAfter.NodeID != iosID || msAfter.Device == nil || msAfter.Device.NodeID != iosID {
		t.Fatalf("expected MobileSession top-level & device node_id=%q, got %+v err=%v", iosID, msAfter, err)
	}
}
