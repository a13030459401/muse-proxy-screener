package muse

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	mproxy "muse-go/internal/proxy"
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
	if len(q) != 11 {
		t.Fatalf("expected 11 grouped config query strings, got %d (%v)", len(q), q)
	}
	total := 0
	hasEndo := false
	hasDesktop := false
	hasVault := false
	hasEndoVoice := false
	for _, item := range q {
		parts := strings.Split(item, ":")
		if len(parts) < 2 {
			t.Fatalf("expected config:param... format, got %q", item)
		}
		total += len(parts) - 1
		switch parts[0] {
		case "endo_rollout":
			hasEndo = true
		case "hatch_desktop":
			hasDesktop = true
		case "hatch_credential_vault":
			hasVault = true
		case "endo_voice":
			hasEndoVoice = true
		}
	}
	if total != len(nativeMetaConfigParams) || total != 138 {
		t.Fatalf("expected 138 total params (len=%d), got %d", len(nativeMetaConfigParams), total)
	}
	if !hasEndo || !hasDesktop || !hasVault || hasEndoVoice {
		t.Fatalf("unexpected namespaces endo=%v desktop=%v vault=%v endo_voice=%v", hasEndo, hasDesktop, hasVault, hasEndoVoice)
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
	mc.UserAgent = BuildWindowsUserAgent("zh-CN", &windowsOSSpec{OSBuild: "10.0.26300", Scale: "2"})

	res := FetchMetaConfig(context.Background(), mc, srv.URL)
	if !res.OK || res.StatusCode != 200 || res.ValueCount != 2 {
		t.Fatalf("unexpected MetaConfig result: %+v", res)
	}
	if gotAuth != "Bearer abra-test-token" || gotCT != "application/json" || !strings.HasPrefix(gotUA, "[FBAN/EndoForWindows;FBAV/7.16.0.0;FBBV/0;") {
		t.Fatalf("unexpected headers auth=%q ct=%q ua=%q", gotAuth, gotCT, gotUA)
	}
	if gotBody["fetch_type"] != "ASYNC_FULL" {
		t.Fatalf("unexpected fetch_type: %v", gotBody["fetch_type"])
	}
	if ut, ok := gotBody["unit_type"].(float64); !ok || int(ut) != 2 {
		t.Fatalf("expected unit_type=2, got %#v", gotBody["unit_type"])
	}
	qs, ok := gotBody["queries"].([]any)
	if !ok || len(qs) != 11 {
		t.Fatalf("expected queries string array of len 11, got %#v", gotBody["queries"])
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

func TestV1637WindowsFetchVMsNotaryParamAndEphemeralNodeID(t *testing.T) {
	// 1. Windows FetchVMs uses ?notary_token=true per live Windows 6.36.100.0 Fiddler capture
	var gotURL string
	winMC := &StefiMobileClient{
		Platform:    ClientModeWindows,
		DeviceID:    "seed-cross",
		AccessToken: "tok",
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			gotURL = targetURL
			return &rawResp{StatusCode: 200, Body: []byte(`{"vms":[]}`)}, nil
		},
	}
	if _, err := winMC.FetchVMs(); err != nil {
		t.Fatalf("FetchVMs error: %v", err)
	}
	if gotURL != "/hatch/fetch_vms?notary_token=true" {
		t.Fatalf("expected Windows FetchVMs URL /hatch/fetch_vms?notary_token=true, got %q", gotURL)
	}

	// 2. Ephemeral Windows run on an iOS account must not overwrite persisted iOS node_id
	iosID := DeriveIOSNodeID("seed-cross")
	winID := DeriveWindowsNodeID("seed-cross")
	acc := &store.AccountRecord{
		ID:             99,
		DeviceInfoJSON: `{"platform":"ios","device_id":"seed-cross","node_id":"` + iosID + `"}`,
	}
	gotWinNode := ResolveOrCreateNodeID(acc, winMC)
	if gotWinNode != winID {
		t.Fatalf("expected ephemeral Windows node_id=%q, got %q", winID, gotWinNode)
	}
	dpAfter, err := ParseDeviceProfile(acc.DeviceInfoJSON)
	if err != nil || dpAfter == nil || dpAfter.NodeID != iosID {
		t.Fatalf("expected persisted iOS node_id=%q untouched, got %+v err=%v", iosID, dpAfter, err)
	}

	// 3. ResolveAndWakeVMWithCached extracts notary_token & skips FetchVMs HTTP call when preVMs has RUNNING VM info
	fetchCalls := 0
	winMC.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		fetchCalls++
		return &rawResp{StatusCode: 500, Body: []byte(`{}`)}, nil
	}
	preVMs := map[string]any{
		"vm_list": []any{
			map[string]any{
				"vm_id":                      "vm-cached-123",
				"vm_state":                   "RUNNING",
				"vm_ws_url":                  "wss://vm-cached-123.metaaivm.com/",
				"vm_auth_token":              "tok-abc",
				"vm_ingress_kind":            float64(0),
				"notary_token_expiration_ts": float64(1797908125),
				"vm_notary_tokens":           map[string]any{"/v1/noise": "endorsement.v1.dummy"},
			},
		},
	}
	info, err := ResolveAndWakeVMWithCached(context.Background(), winMC, preVMs)
	if err != nil || info == nil || info.VMID != "vm-cached-123" || info.NotaryToken != "endorsement.v1.dummy" || info.NotaryTokenExpTS != 1797908125 || fetchCalls != 0 {
		t.Fatalf("expected cached VM resolution with notary token and 0 fetch calls, got info=%+v err=%v calls=%d", info, err, fetchCalls)
	}
}

func TestWindowsLiveFiddlerCapturedEndpoints(t *testing.T) {
	// 1. Verify MetaConfigLite & MetaConfigSessionless exact wire format
	var liteUA, liteVer, liteBody string
	var slAuth, slCT, slUA, slForm string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(r.URL.Path, "sessionless") {
			slAuth = r.Header.Get("Authorization")
			slCT = r.Header.Get("Content-Type")
			slUA = r.Header.Get("User-Agent")
			slForm = string(raw)
		} else {
			liteUA = r.Header.Get("User-Agent")
			liteVer = r.Header.Get("X-API-Version")
			liteBody = string(raw)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"configs":{"hatch_web":{"fields":[{"pname":"hatch_activation","bln":1}]}}}`))
	}))
	defer srv.Close()

	mc, err := NewStefiMobileClient(context.Background(), ClientModeWindows, "", "", "zh-CN", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	defer mc.Close()
	mc.AccessToken = "abra-tok"

	lr := FetchMetaConfigLite(context.Background(), mc, srv.URL+"/metaconfig")
	if !lr.OK || liteVer != "1.0.0" || liteUA != BuildWindowsShortUserAgent() || !strings.Contains(liteBody, "hatch_use_ccv_redirect") {
		t.Fatalf("unexpected MetaConfigLite: res=%+v ver=%q ua=%q body=%s", lr, liteVer, liteUA, liteBody)
	}
	sr := FetchMetaConfigSessionless(context.Background(), mc, "dummy-client-tok", srv.URL+"/sessionless")
	if !sr.OK || !strings.HasPrefix(slAuth, "OAuth FRL|1741031240327962|") || slCT != "application/x-www-form-urlencoded" || !strings.HasPrefix(slUA, "[FBAN/EndoForWindows;") || !strings.Contains(slForm, "api_version=9") || !strings.Contains(slForm, "unit_type=1") {
		t.Fatalf("unexpected MetaConfigSessionless: res=%+v auth=%q ct=%q ua=%q form=%s", sr, slAuth, slCT, slUA, slForm)
	}

	// 2. Verify WakeVM 6-field payload, OnboardingStatuses query, VerifyOAuthToken, and SendChandraEvent
	calls := map[string]string{}
	bodies := map[string]map[string]any{}
	mc.doHTTPFn = func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
		calls[step] = method + " " + targetURL
		if len(body) > 0 {
			m := map[string]any{}
			_ = json.Unmarshal(body, &m)
			bodies[step] = m
		}
		return &rawResp{StatusCode: 200, Body: []byte(`{"success":true}`)}, nil
	}
	if _, err := mc.WakeVM("vm-123"); err != nil {
		t.Fatal(err)
	}
	wb := bodies["vm/wake"]
	if wb["wake_trigger"] != "native_list_load" || wb["start_source"] != "request_dispatch" || wb["app_state"] != "active" || wb["client_app_session_id"] == "" {
		t.Fatalf("unexpected Windows WakeVM body: %+v", wb)
	}
	if _, err := mc.OnboardingStatuses("zh_CN"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(calls["onboarding_statuses"], "supported_retos_presentations") || !strings.Contains(calls["onboarding_statuses"], "locale=zh_CN") {
		t.Fatalf("unexpected OnboardingStatuses URL: %s", calls["onboarding_statuses"])
	}
	if _, err := mc.VerifyOAuthToken("oauth-185"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(calls["verify_oauth_token"], "/hatch/verify_oauth_token") || !strings.HasPrefix(calls["verify_oauth_token"], "GET ") {
		t.Fatalf("unexpected VerifyOAuthToken URL: %s", calls["verify_oauth_token"])
	}
	if _, err := mc.SendChandraEvent("", "", "", "", "", "", 12345); err != nil {
		t.Fatal(err)
	}
	cb := bodies["chandra"]
	if cb["appID"] != WindowsNativeAppID || !strings.HasSuffix(calls["chandra"], "/hatch/chandra") || !strings.HasPrefix(calls["chandra"], "POST ") {
		t.Fatalf("unexpected Chandra call: %s body=%+v", calls["chandra"], cb)
	}
	typed, _ := cb["typed_events"].(map[string]any)
	logs, _ := typed["interaction_logger"].([]any)
	if len(logs) == 0 {
		t.Fatalf("missing chandra interaction_logger: %+v", cb)
	}
	ev0, _ := logs[0].(map[string]any)
	meta, _ := ev0["metadata"].(map[string]any)
	if meta["embed_surface"] != "full_app" {
		t.Fatalf("expected chandra metadata.embed_surface=full_app, got %+v", meta)
	}
	if _, err := mc.LeaseVM(); err != nil {
		t.Fatal(err)
	}
	lb := bodies["lease_vm"]
	if ik, _ := lb["idempotency_key"].(string); strings.TrimSpace(ik) == "" || lb["hatchling_vm_type"] != float64(0) {
		t.Fatalf("unexpected Windows LeaseVM body: %+v", lb)
	}
}

func TestWindowsOptimizationsUANormalizationHeaderOrderFastWakeAndOIDCUA(t *testing.T) {
	// 1. NormalizeWindowsNativeUserAgent upgrades legacy UAs and preserves valid EndoForWindows UA
	spec := &windowsOSSpec{OSBuild: "10.0.26300", Scale: "2"}
	for _, legacy := range []string{
		"",
		"HatchWindows/6.36.100 (Windows NT 10.0; Win64; x64) [FBAN/EndoForWindows;FBAV/6.36.100;FBBV/6.36.100.0;]",
		"[FBAN/EndoForWindows;FBAV/6.36.100;FBBV/100;FBDV/PC;FBMD/PC;FBSN/Windows;FBSV/10.0.26300;FBSS/2;FBCR/;FBID/desktop;FBLC/zh_CN;FBOP/0]",
		"[FBAN/EndoForWindows;FBAV/6.36.100.0;FBBV/6.36.100.0;FBDV/PC;FBMD/PC;FBSN/Windows;FBSV/10.0.26300;FBSS/2;FBCR/;FBID/desktop;FBLC/zh_CN;FBOP/0]",
		"[FBAN/EndoForWindows;FBAV/6.36.100.0;FBBV/100;FBDV/PC;FBMD/PC;FBSN/Windows;FBSV/10.0.26300;FBSS/2;FBCR/;FBID/desktop;FBLC/zh_CN;FBOP/0]",
		"[FBAN/EndoForWindows;FBAV/6.31.0.0;FBBV/100;FBDV/PC;FBMD/PC;FBSN/Windows;FBSV/10.0.26300;FBSS/2;FBCR/;FBID/desktop;FBLC/zh_CN;FBOP/0]",
	} {
		got := NormalizeWindowsNativeUserAgent(legacy, "zh-CN", spec)
		if !strings.HasPrefix(got, "[FBAN/EndoForWindows;FBAV/7.16.0.0;FBBV/0;") {
			t.Fatalf("expected legacy UA %q upgraded, got %q", legacy, got)
		}
	}
	validUA := "[FBAN/EndoForWindows;FBAV/7.16.0.0;FBBV/0;FBDV/PC;FBMD/PC;FBSN/Windows;FBSV/10.0.26300;FBSS/2;FBCR/;FBID/desktop;FBLC/zh_CN;FBOP/0]"
	if got := NormalizeWindowsNativeUserAgent(validUA, "zh-CN", spec); got != validUA {
		t.Fatalf("expected valid UA preserved verbatim, got %q", got)
	}
	// ExportDeviceProfile normalizes Windows UA only, leaving iOS/Android verbatim
	winExport := (&StefiMobileClient{Platform: ClientModeWindows, Lang: "zh-CN", windowsOS: spec, UserAgent: "[FBAN/EndoForWindows;FBAV/6.31.0.0;FBBV/100;FBDV/PC;]"}).ExportDeviceProfile()
	if !strings.HasPrefix(winExport.UserAgent, "[FBAN/EndoForWindows;FBAV/7.16.0.0;FBBV/0;") {
		t.Fatalf("expected Windows ExportDeviceProfile UA normalized, got %q", winExport.UserAgent)
	}
	iosUA := "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) HatchForiOS/19.2.0.33.145"
	if got := (&StefiMobileClient{Platform: ClientModeIOS, UserAgent: iosUA}).ExportDeviceProfile().UserAgent; got != iosUA {
		t.Fatalf("expected iOS UA untouched, got %q", got)
	}

	// 2. applyMobileHeaderOrder sets fixed Windows .NET HttpClient HeaderOrderKey
	mc := &StefiMobileClient{Platform: ClientModeWindows}
	req, err := fhttp.NewRequest("GET", "https://hatch-api.meta.ai/hatch/checkpoint/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	mc.applyMobileHeaderOrder(req)
	order := req.Header[fhttp.HeaderOrderKey]
	if len(order) == 0 || order[0] != "authorization" || order[1] != "x-api-version" || order[2] != "accept" {
		t.Fatalf("unexpected Windows HeaderOrderKey: %v", order)
	}
	pOrder := req.Header[fhttp.PHeaderOrderKey]
	if strings.Join(pOrder, ",") != ":method,:authority,:scheme,:path" {
		t.Fatalf("unexpected Windows PHeaderOrderKey: %v", pOrder)
	}

	// 3. ResolveAndWakeVMWithCached Windows SUSPENDED fast-path calls WakeVM once and FetchVMs at most once
	origWait := windowsWakeSettleWait
	windowsWakeSettleWait = 10 * time.Millisecond
	defer func() { windowsWakeSettleWait = origWait }()

	wakeCalls := 0
	fetchCalls := 0
	winMC := &StefiMobileClient{
		Platform:    ClientModeWindows,
		AccessToken: "tok",
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "vm/wake":
				wakeCalls++
				return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
			case "fetch_vms":
				fetchCalls++
				return &rawResp{
					StatusCode: 200,
					Body:       []byte(`{"vm_list":[{"vm_id":"vm-susp-1","vm_state":"SUSPENDED","vm_ws_url":"wss://vm-susp-1.metaaivm.com/","vm_auth_token":"tok-1"}]}`),
				}, nil
			default:
				return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
			}
		},
	}
	preVMs := map[string]any{
		"vm_list": []any{
			map[string]any{
				"vm_id":            "vm-susp-1",
				"vm_state":         "SUSPENDED",
				"vm_ws_url":        "wss://vm-susp-1.metaaivm.com/",
				"vm_auth_token":    "tok-1",
				"vm_notary_tokens": map[string]any{"/v1/noise": "endorsement.v1.nt"},
			},
		},
	}
	t0 := time.Now()
	info, err := ResolveAndWakeVMWithCached(context.Background(), winMC, preVMs)
	elapsed := time.Since(t0)
	if err != nil || info == nil || info.VMID != "vm-susp-1" || info.NotaryToken != "endorsement.v1.nt" {
		t.Fatalf("unexpected fast-wake result (expected NotaryToken preserved): info=%+v err=%v", info, err)
	}
	if wakeCalls != 1 || fetchCalls != 1 {
		t.Fatalf("expected wakeCalls=1 fetchCalls=1, got wake=%d fetch=%d", wakeCalls, fetchCalls)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected fast-wake path to return promptly, took %v", elapsed)
	}

	// 4. oidcUserAgentForClient & Client.applyChromeHeaders emit Windows WebView2 Edg/159 HatchWindows/6.36.100.0
	// strictly for WindowsWebView without altering default Chrome/131 macOS or iOS profiles.
	desktopClient := &Client{Profile: "chrome_131"}
	gotOIDCUA := oidcUserAgentForClient(desktopClient)
	if gotOIDCUA != WindowsWebViewUA {
		t.Fatalf("oidcUserAgentForClient(desktop) = %q, want %q", gotOIDCUA, WindowsWebViewUA)
	}
	winWeb := &Client{Profile: "chrome131", WindowsWebView: true, AcceptLanguage: "zh-CN,zh;q=0.9"}
	wReq, _ := fhttp.NewRequest("POST", "https://muse.ai/api/auth/check", nil)
	winWeb.applyChromeHeaders(wReq, nil)
	if wReq.Header.Get("user-agent") != WindowsWebViewUA {
		t.Fatalf("WindowsWebView user-agent = %q, want %q", wReq.Header.Get("user-agent"), WindowsWebViewUA)
	}
	if wReq.Header.Get("sec-ch-ua") != WindowsWebViewSecCHUA {
		t.Fatalf("WindowsWebView sec-ch-ua = %q, want %q", wReq.Header.Get("sec-ch-ua"), WindowsWebViewSecCHUA)
	}
	if wReq.Header.Get("sec-ch-ua-platform") != `"Windows"` {
		t.Fatalf("WindowsWebView sec-ch-ua-platform = %q, want Windows", wReq.Header.Get("sec-ch-ua-platform"))
	}
	defWeb := &Client{Profile: "chrome131", AcceptLanguage: "en-US"}
	dReq, _ := fhttp.NewRequest("POST", "https://muse.ai/api/auth/check", nil)
	defWeb.applyChromeHeaders(dReq, nil)
	if dReq.Header.Get("user-agent") != Chrome131UA || dReq.Header.Get("sec-ch-ua-platform") != `"macOS"` {
		t.Fatalf("default Chrome131 headers altered: ua=%q plat=%q", dReq.Header.Get("user-agent"), dReq.Header.Get("sec-ch-ua-platform"))
	}
}

func TestNoise502HelpersAndWake409Polling(t *testing.T) {
	htmlBody := []byte("<!DOCTYPE html><html><head><title>Facebook | Error</title></head><body>boom</body></html>")
	if got := summarizeNoiseHTTPErrorBody(htmlBody); got != "HTML: Facebook | Error" {
		t.Fatalf("summarizeNoiseHTTPErrorBody(html) = %q, want %q", got, "HTML: Facebook | Error")
	}
	if got := summarizeNoiseHTTPErrorBody([]byte("<html><body>no title</body></html>")); got != "HTML error page" {
		t.Fatalf("summarizeNoiseHTTPErrorBody(html no title) = %q", got)
	}
	plain := strings.Repeat("a", 200)
	if got := summarizeNoiseHTTPErrorBody([]byte(plain)); len(got) != 163 || !strings.HasSuffix(got, "...") {
		t.Fatalf("summarizeNoiseHTTPErrorBody(long) unexpected len=%d %q", len(got), got)
	}

	if !isTransientNoiseWSStatusError(errors.New("websocket dial wss://hatch.metaaivm.com/v1/noise failed (HTTP 502 \"HTML: Facebook | Error\")")) {
		t.Fatal("expected HTTP 502 websocket dial error to be transient")
	}
	if !isTransientNoiseWSStatusError(errors.New("websocket dial wss://hatch.metaaivm.com/v1/noise failed (HTTP 503)")) {
		t.Fatal("expected HTTP 503 websocket dial error to be transient")
	}
	if isTransientNoiseWSStatusError(errors.New("websocket dial wss://hatch.metaaivm.com/v1/noise failed (HTTP 403)")) {
		t.Fatal("HTTP 403 should not be treated as transient 5xx")
	}
	if isTransientNoiseWSStatusError(errors.New("dial ovpn 1.2.3.4:443: i/o timeout")) {
		t.Fatal("dial ovpn should not be treated as transient WS 5xx")
	}

	// Windows vm/wake 409 must NOT take the 2s fast-path; it must poll FetchVMs until RUNNING.
	wakeCalls := 0
	fetchCalls := 0
	winMC := &StefiMobileClient{
		Platform:    ClientModeWindows,
		AccessToken: "tok",
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "vm/wake":
				wakeCalls++
				return &rawResp{StatusCode: 409, Body: []byte(`{}`)}, nil
			case "fetch_vms":
				fetchCalls++
				state := "STARTING"
				if fetchCalls >= 2 {
					state = "RUNNING"
				}
				return &rawResp{
					StatusCode: 200,
					Body:       []byte(`{"vm_list":[{"vm_id":"vm-409","vm_state":"` + state + `","vm_ws_url":"wss://vm-409.metaaivm.com/","vm_auth_token":"tok-409"}]}`),
				}, nil
			default:
				return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
			}
		},
	}
	preVMs := map[string]any{
		"vm_list": []any{
			map[string]any{
				"vm_id":            "vm-409",
				"vm_state":         "SUSPENDED",
				"vm_ws_url":        "wss://vm-409.metaaivm.com/",
				"vm_auth_token":    "tok-409",
				"vm_notary_tokens": map[string]any{"/v1/noise": "nt-409"},
			},
		},
	}
	info, err := ResolveAndWakeVMWithCached(context.Background(), winMC, preVMs)
	if err != nil || info == nil || !strings.EqualFold(info.VMState, "RUNNING") {
		t.Fatalf("expected RUNNING VM after 409 polling, got info=%+v err=%v", info, err)
	}
	if wakeCalls != 1 || fetchCalls < 2 {
		t.Fatalf("expected wakeCalls=1 and fetchCalls>=2 on 409, got wake=%d fetch=%d", wakeCalls, fetchCalls)
	}

	// Windows vm/wake 409 + checkpointRequired must fast-fail in 0 FetchVMs retries.
	cpFetchCalls := 0
	cpCalls := 0
	deadMC := &StefiMobileClient{
		Platform:    ClientModeWindows,
		AccessToken: "tok",
		doHTTPFn: func(method, targetURL, step string, auth, jsonBody bool, body []byte) (*rawResp, error) {
			switch step {
			case "vm/wake":
				return &rawResp{StatusCode: 409, Body: []byte(`{}`)}, nil
			case "checkpoint/status":
				cpCalls++
				return &rawResp{StatusCode: 403, Body: []byte(`{"error":{"type":"checkpointRequired","message":"security checkpoint"}}`)}, nil
			case "fetch_vms":
				cpFetchCalls++
				return &rawResp{StatusCode: 200, Body: []byte(`{"vm_list":[{"vm_id":"vm-dead","vm_state":"SUSPENDED"}]}`)}, nil
			default:
				return &rawResp{StatusCode: 200, Body: []byte(`{}`)}, nil
			}
		},
	}
	deadPreVMs := map[string]any{
		"vm_list": []any{
			map[string]any{
				"vm_id":         "vm-dead",
				"vm_state":      "SUSPENDED",
				"vm_ws_url":     "wss://vm-dead.metaaivm.com/",
				"vm_auth_token": "tok-dead",
			},
		},
	}
	if _, dErr := ResolveAndWakeVMWithCached(context.Background(), deadMC, deadPreVMs); dErr == nil || !strings.Contains(dErr.Error(), "checkpointRequired") {
		t.Fatalf("expected fast checkpointRequired failure on 409, got %v", dErr)
	}
	if cpCalls != 1 || cpFetchCalls != 0 {
		t.Fatalf("expected cpCalls=1 and cpFetchCalls=0, got cp=%d fetch=%d", cpCalls, cpFetchCalls)
	}
}

func TestIOSRegJitterDelayBounds(t *testing.T) {
	st, err := store.Open("sqlite", t.TempDir()+"/jitter.db")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	eng := NewEngine(st)

	// Defaults
	d := eng.iosRegJitterDelay("ios_reg_step1_min_ms", "ios_reg_step1_max_ms", 3000, 6000, 500, 15000)
	if d < 3000*time.Millisecond || d > 6000*time.Millisecond {
		t.Fatalf("default jitter out of bounds: %v", d)
	}

	// Custom valid range
	_ = st.SetSetting("ios_reg_step1_min_ms", "2000")
	_ = st.SetSetting("ios_reg_step1_max_ms", "2500")
	for i := 0; i < 10; i++ {
		d = eng.iosRegJitterDelay("ios_reg_step1_min_ms", "ios_reg_step1_max_ms", 3000, 6000, 500, 15000)
		if d < 2000*time.Millisecond || d > 2500*time.Millisecond {
			t.Fatalf("custom jitter out of bounds: %v", d)
		}
	}

	// Inverted max < min collapses safely to min
	_ = st.SetSetting("ios_reg_step1_min_ms", "4000")
	_ = st.SetSetting("ios_reg_step1_max_ms", "1500")
	d = eng.iosRegJitterDelay("ios_reg_step1_min_ms", "ios_reg_step1_max_ms", 3000, 6000, 500, 15000)
	if d != 4000*time.Millisecond {
		t.Fatalf("inverted range expected 4s, got %v", d)
	}

	// Out-of-range clamping
	_ = st.SetSetting("ios_reg_step4_min_ms", "50")
	_ = st.SetSetting("ios_reg_step4_max_ms", "999999")
	for i := 0; i < 10; i++ {
		d = eng.iosRegJitterDelay("ios_reg_step4_min_ms", "ios_reg_step4_max_ms", 8000, 14000, 1000, 30000)
		if d < 1000*time.Millisecond || d > 30000*time.Millisecond {
			t.Fatalf("clamped jitter out of bounds: %v", d)
		}
	}
}

func TestWindowsEmbedBootstrapAndFalco(t *testing.T) {
	var seq []string
	var gotUA, gotSecCH string
	var falcoPost map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seq = append(seq, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/api/falco" && r.Method == http.MethodPost {
			gotUA = r.Header.Get("User-Agent")
			gotSecCH = r.Header.Get("Sec-Ch-Ua")
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &falcoPost)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"accepted":1}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/check":
			_, _ = w.Write([]byte(`{"authenticated":true}`))
		case "/api/session":
			_, _ = w.Write([]byte(`{"status":"assigned","vm_id":"vm-test-1"}`))
		case "/api/falco":
			_, _ = w.Write([]byte(`{"appId":"1830643830932821","user":{"kind":"user","identifier":"123456","claims":["at.test"]},"machineId":"not_set"}`))
		case "/api/hatch/stateful-sharing":
			_, _ = w.Write([]byte(`{"enabled":true}`))
		case "/api/hatch/peer-invites/pending":
			_, _ = w.Write([]byte(`{"items":[]}`))
		case "/api/client-ip":
			_, _ = w.Write([]byte(`{"ip":"203.0.113.1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	wc, err := NewClient(context.Background(), "", "chrome131", "zh-CN", 10)
	if err != nil {
		t.Fatal(err)
	}
	defer wc.Close()
	wc.WindowsWebView = true
	wc.apiBaseURL = srv.URL

	embedSessID := "embed-sess-123"
	pageLoadMs := int64(1798038601275)
	metrics := []EmbedRPCMetric{{Method: "session.list", DurationNs: 123000000, OriginMs: 1798038602000}}
	res := wc.RunWindowsEmbedBootstrap(embedSessID, "", pageLoadMs, metrics)

	wantSeq := []string{
		"POST /api/auth/check",
		"GET /api/session",
		"GET /api/falco",
		"POST /api/hatch/stateful-sharing",
		"POST /api/hatch/peer-invites/pending",
		"GET /api/client-ip",
		"POST /api/falco",
	}
	if len(seq) != len(wantSeq) {
		t.Fatalf("unexpected call sequence len: got %v, want %v", seq, wantSeq)
	}
	for i := range wantSeq {
		if seq[i] != wantSeq[i] {
			t.Fatalf("seq[%d] = %q, want %q (full: %v)", i, seq[i], wantSeq[i], seq)
		}
	}
	if res.AuthCheckStatus != 200 || res.SessionStatus != 200 || !res.FalcoConfigOK || !res.StatefulSharingOK || !res.PeerInvitesPendingOK || !res.ClientIPOK || !res.FalcoPostedOK || res.VMID != "vm-test-1" {
		t.Fatalf("unexpected bootstrap result: %+v", res)
	}
	if gotUA != WindowsWebViewUA || gotSecCH != WindowsWebViewSecCHUA {
		t.Fatalf("unexpected headers: ua=%q sec-ch-ua=%q", gotUA, gotSecCH)
	}
	if falcoPost["appId"] != "1830643830932821" {
		t.Fatalf("falco appId mismatch: %+v", falcoPost)
	}
	evList, _ := falcoPost["events"].([]any)
	if len(evList) != 1 {
		t.Fatalf("expected 1 falco event, got %d", len(evList))
	}
	ev0, _ := evList[0].(map[string]any)
	payloadStr, _ := ev0["payload"].(string)
	var payload map[string]any
	if err := json.Unmarshal([]byte(payloadStr), &payload); err != nil {
		t.Fatalf("invalid falco payload json: %v", err)
	}
	ann, _ := payload["annotations"].(map[string]any)
	if ann["client_surface"] != "windows_embed" || ann["source_app_version"] != WindowsBuildVersion || ann["session_id"] != embedSessID || ann["vm_id"] != "vm-test-1" {
		t.Fatalf("unexpected falco annotations: %+v", ann)
	}
}

func TestWindowsCompanionWebClientViewport(t *testing.T) {
	winMC, err := NewStefiMobileClient(context.Background(), ClientModeWindows, "", "", "zh-CN", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	defer winMC.Close()
	winWC, err := winMC.CompanionWebClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer winWC.Close()
	if !winWC.WindowsWebView || winWC.ViewportWD == "" || winWC.ViewportWD == "390x844" || winWC.ViewportDPR == "" || winWC.ViewportDPR == "3" {
		t.Fatalf("unexpected Windows CompanionWebClient desktop viewport: wv=%v wd=%q dpr=%q", winWC.WindowsWebView, winWC.ViewportWD, winWC.ViewportDPR)
	}
	// When Windows client has empty/mobile viewport, CompanionWebClient upgrades to 7.16.0.0 desktop default.
	winMC.ViewportWD = "390x844"
	winMC.ViewportDPR = "3"
	winWC2, err := winMC.CompanionWebClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer winWC2.Close()
	if !winWC2.WindowsWebView || winWC2.Profile != "chrome_154" || winWC2.ViewportWD != "1180x777" || winWC2.ViewportDPR != "2" {
		t.Fatalf("unexpected Windows CompanionWebClient fallback: wv=%v prof=%q wd=%q dpr=%q", winWC2.WindowsWebView, winWC2.Profile, winWC2.ViewportWD, winWC2.ViewportDPR)
	}
	nativeDial := BuildNoiseDialOptions(winMC, &VMInfo{VMID: "vm-1", WSURL: "wss://vm-1.metaaivm.com/v1/noise"}, "")
	if nativeDial.TLSProfile != "win_schannel" {
		t.Fatalf("expected Windows native Noise TLSProfile=win_schannel, got %q", nativeDial.TLSProfile)
	}
	embedDial := BuildWindowsEmbedNoiseDialOptions(winMC, &VMInfo{VMID: "vm-1", WSURL: "wss://vm-1.metaaivm.com/v1/noise"}, "")
	if embedDial.TLSProfile != "chrome_154" {
		t.Fatalf("expected Windows embed Noise TLSProfile=chrome_154, got %q", embedDial.TLSProfile)
	}

	iosMC, err := NewStefiMobileClient(context.Background(), ClientModeIOS, "", "", "en-US", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	defer iosMC.Close()
	iosWC, err := iosMC.CompanionWebClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer iosWC.Close()
	if iosWC.WindowsWebView {
		t.Fatalf("iOS CompanionWebClient must not set WindowsWebView=true")
	}
}

func TestWindows716ByteAlignmentGzipDeflateAndOrderedBodies(t *testing.T) {
	// 1. readDecodedResponseBody handles gzip, zlib-deflate, raw-deflate, and plain bytes.
	plain := []byte(`{"configs":{"c1":{"fields":[1,2]}}}`)

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(plain)
	_ = gw.Close()

	var zlBuf bytes.Buffer
	zw := zlib.NewWriter(&zlBuf)
	_, _ = zw.Write(plain)
	_ = zw.Close()

	var flBuf bytes.Buffer
	fw, _ := flate.NewWriter(&flBuf, flate.DefaultCompression)
	_, _ = fw.Write(plain)
	_ = fw.Close()

	for _, tc := range []struct {
		name string
		enc  string
		body []byte
	}{
		{"plain", "", plain},
		{"gzip", "gzip", gzBuf.Bytes()},
		{"zlib-deflate", "deflate", zlBuf.Bytes()},
		{"raw-deflate", "deflate", flBuf.Bytes()},
	} {
		resp := &fhttp.Response{
			Header: fhttp.Header{"Content-Encoding": []string{tc.enc}},
			Body:   io.NopCloser(bytes.NewReader(tc.body)),
		}
		dec, err := readDecodedResponseBody(resp, 64*1024)
		if err != nil {
			t.Fatalf("%s decode err: %v", tc.name, err)
		}
		if !bytes.Equal(dec, plain) {
			t.Fatalf("%s decode mismatch: got %q want %q", tc.name, dec, plain)
		}
	}

	// 2. Capture exact Accept-Encoding and ordered request bodies for #22, #33, #34.
	var (
		gotAE   []string
		gotBody []string
		mu      sync.Mutex
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAE = append(gotAE, r.Header.Get("Accept-Encoding"))
		gotBody = append(gotBody, string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer srv.Close()

	mc, err := NewStefiMobileClient(context.Background(), ClientModeWindows, "", "", "zh-CN", 10, "")
	if err != nil {
		t.Fatal(err)
	}
	defer mc.Close()
	mc.AccessToken = "ABRA_TEST"
	mc.DeviceID = "AD36C67A-E43B-446F-BD8B-1660949B7B29"

	if r := FetchMetaConfigSessionless(context.Background(), mc, DefaultWindowsSessionlessClientToken, srv.URL+"/mobileconfigsessionless"); !r.OK || r.ValueCount != 2 {
		t.Fatalf("FetchMetaConfigSessionless gzip failed: %+v", r)
	}
	if r := FetchMetaConfigLite(context.Background(), mc, srv.URL+"/metaconfig"); !r.OK || r.ValueCount != 2 {
		t.Fatalf("FetchMetaConfigLite gzip failed: %+v", r)
	}
	if r := FetchMetaConfig(context.Background(), mc, srv.URL+"/metaconfig"); !r.OK || r.ValueCount != 2 {
		t.Fatalf("FetchMetaConfig gzip failed: %+v", r)
	}

	mu.Lock()
	for i, ae := range gotAE {
		if ae != "gzip, deflate" {
			t.Fatalf("req[%d] Accept-Encoding = %q, want gzip, deflate", i, ae)
		}
	}
	if !strings.HasPrefix(gotBody[0], "queries=") ||
		!strings.Contains(gotBody[0], "&device_id=AD36C67A-E43B-446F-BD8B-1660949B7B29&unit_type=1&api_version=9&fetch_type=ASYNC_FULL") {
		t.Fatalf("#22 form order mismatch: %q", gotBody[0])
	}
	want33 := `{"queries":["hatch_web:hatch_activation:hatch_agreement_url:hatch_use_ccv_redirect"],"fetch_type":"ASYNC_FULL","unit_type":2}`
	if gotBody[1] != want33 {
		t.Fatalf("#33 body mismatch:\ngot:  %s\nwant: %s", gotBody[1], want33)
	}
	if !strings.HasPrefix(gotBody[2], `{"fetch_type":"ASYNC_FULL","queries":[`) || !strings.HasSuffix(gotBody[2], `],"unit_type":2}`) {
		t.Fatalf("#34 body order mismatch: %s", gotBody[2])
	}
	mu.Unlock()

	// 3. Test #32, #39, #42, #44, #45, #46, #52 through real doReqWithOpts HTTP stack.
	var winReqs []struct {
		path string
		ae   string
		ua   string
		al   string
		tz   string
		ck   string
		body string
	}
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		winReqs = append(winReqs, struct {
			path string
			ae   string
			ua   string
			al   string
			tz   string
			ck   string
			body string
		}{
			path: r.URL.RequestURI(),
			ae:   r.Header.Get("Accept-Encoding"),
			ua:   r.Header.Get("User-Agent"),
			al:   r.Header.Get("Accept-Language"),
			tz:   r.Header.Get("X-Hatch-Client-Timezone"),
			ck:   r.Header.Get("Cookie"),
			body: string(b),
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		var gz bytes.Buffer
		wgz := gzip.NewWriter(&gz)
		_, _ = wgz.Write([]byte(`{"ok":true,"vms":[]}`))
		_ = wgz.Close()
		_, _ = w.Write(gz.Bytes())
	}))
	defer apiSrv.Close()

	origBase := mc.BaseURL
	mc.BaseURL = apiSrv.URL
	defer func() { mc.BaseURL = origBase }()

	if _, err := mc.OnboardingStatuses("zh_CN"); err != nil {
		t.Fatalf("#32 OnboardingStatuses: %v", err)
	}
	if _, err := mc.CheckpointStatus(); err != nil {
		t.Fatalf("#39 CheckpointStatus: %v", err)
	}
	if _, err := mc.VerifyOAuthToken("ABRA_WEB"); err != nil {
		t.Fatalf("#42 VerifyOAuthToken: %v", err)
	}
	if _, err := mc.FetchVMs(); err != nil {
		t.Fatalf("#44 FetchVMs: %v", err)
	}
	if _, err := mc.WakeVM("vm-12345678"); err != nil {
		t.Fatalf("#45 WakeVM: %v", err)
	}
	if _, err := mc.OnboardingStatusesBare(); err != nil {
		t.Fatalf("#46 OnboardingStatusesBare: %v", err)
	}
	if _, err := mc.OnboardingStatusesLocaleOnly("zh_CN"); err != nil {
		t.Fatalf("#54 OnboardingStatusesLocaleOnly: %v", err)
	}
	if _, err := mc.SendChandraEvent("hatch_page_load", "app_root", "page_load", "app_load", WindowsWebViewUA, "sess-1", 12345); err != nil {
		t.Fatalf("#52 SendChandraEvent: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(winReqs) != 8 {
		t.Fatalf("expected 8 windows api requests, got %d", len(winReqs))
	}
	for i, rr := range winReqs {
		if rr.ae != "gzip, deflate" {
			t.Fatalf("api[%d] %s Accept-Encoding=%q, want gzip, deflate", i, rr.path, rr.ae)
		}
	}
	// #45 WakeVM key order
	if !strings.HasPrefix(winReqs[4].body, `{"vm_id":"vm-12345678","retry_count":0,"wake_trigger":"native_list_load","start_source":"request_dispatch","client_app_session_id":"`) ||
		!strings.HasSuffix(winReqs[4].body, `","app_state":"active"}`) {
		t.Fatalf("#45 WakeVM order mismatch: %s", winReqs[4].body)
	}
	// #46 OnboardingStatusesBare exact minimal headers & bare path
	bare := winReqs[5]
	if bare.path != "/hatch/onboarding_statuses" || bare.ua != "" || bare.al != "" || bare.tz != "" || bare.ck != "" {
		t.Fatalf("#46 bare onboarding_statuses mismatch: %+v", bare)
	}
	// #54 OnboardingStatusesLocaleOnly exact minimal headers & locale-only query
	locOnly := winReqs[6]
	if locOnly.path != "/hatch/onboarding_statuses?locale=zh_CN" || locOnly.ua != "" || locOnly.al != "" || locOnly.tz != "" || locOnly.ck != "" {
		t.Fatalf("#54 locale-only onboarding_statuses mismatch: %+v", locOnly)
	}
	// #52 Chandra key order + 19ms outer flush offset
	ch := winReqs[7].body
	if !strings.HasPrefix(ch, `{"appID":"`+WindowsNativeAppID+`","timestamp":`) ||
		!strings.Contains(ch, `,"entries":[],"typed_events":{"interaction_logger":[{"eventName":"hatch_page_load","actionTarget":"app_root","actionType":"page_load","metadata":{"surface":"app_load","embed_surface":"full_app"},"timestamp":`) ||
		!strings.HasSuffix(ch, `,"impressions":[],"time_spent":[],"qpl":[],"other":[],"upl":[]}}`) {
		t.Fatalf("#52 Chandra order mismatch: %s", ch)
	}
	var chParsed struct {
		Timestamp   int64 `json:"timestamp"`
		TypedEvents struct {
			InteractionLogger []struct {
				Timestamp int64 `json:"timestamp"`
			} `json:"interaction_logger"`
		} `json:"typed_events"`
	}
	if err := json.Unmarshal([]byte(ch), &chParsed); err != nil || len(chParsed.TypedEvents.InteractionLogger) != 1 {
		t.Fatalf("#52 Chandra unmarshal failed: err=%v body=%s", err, ch)
	}
	if diff := chParsed.Timestamp - chParsed.TypedEvents.InteractionLogger[0].Timestamp; diff != 19 {
		t.Fatalf("#52 Chandra outer-inner timestamp diff = %d, want 19", diff)
	}
}

func TestWindowsEmbedFalcoOrderAndSkipAuthCheck(t *testing.T) {
	var (
		seq       []string
		falcoBody string
		mu        sync.Mutex
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seq = append(seq, r.Method+" "+r.URL.Path)
		if r.Method == "POST" && r.URL.Path == "/api/falco" {
			falcoBody = string(b)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/session":
			_, _ = w.Write([]byte(`{"vm_id":"vm-skip-1"}`))
		case r.Method == "GET" && r.URL.Path == "/api/falco":
			_, _ = w.Write([]byte(`{"appId":"1830643830932821","machineId":"not_set","user":{"kind":"user","identifier":"12345","claims":["at.ABRA"]}}`))
		case r.URL.Path == "/api/client-ip":
			_, _ = w.Write([]byte(`{"ip":"1.2.3.4"}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	bundle, err := mproxy.NewHTTPClient(context.Background(), "", "chrome_131", 10, true)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	wc := &Client{
		Bundle:         bundle,
		Profile:        "chrome_131",
		Lang:           "zh-CN",
		AcceptLanguage: "zh-CN,zh;q=0.9",
		WindowsWebView: true,
		apiBaseURL:     srv.URL,
	}
	res := wc.RunWindowsEmbedBootstrapWithOptions("sess-skip", "", 1700000000000, []EmbedRPCMetric{
		{Method: "identity", DurationNs: 100000000, OriginMs: 1700000000100},
	}, true)
	if res == nil || res.AuthCheckStatus != 0 || res.SessionStatus != 200 || !res.FalcoPostedOK {
		t.Fatalf("unexpected bootstrap result: %+v", res)
	}
	wantSeq := []string{
		"GET /api/session",
		"GET /api/falco",
		"POST /api/hatch/stateful-sharing",
		"POST /api/hatch/peer-invites/pending",
		"GET /api/client-ip",
		"POST /api/falco",
	}
	if strings.Join(seq, "|") != strings.Join(wantSeq, "|") {
		t.Fatalf("unexpected seq: got %v want %v", seq, wantSeq)
	}
	if !strings.HasPrefix(falcoBody, `{"appId":"1830643830932821","sessionId":"`) ||
		!strings.Contains(falcoBody, `,"user":{"kind":"user","identifier":"12345","claims":["at.ABRA"]},"machineId":"not_set","events":[{"event":"perf","timeInMs":`) {
		t.Fatalf("#72 Falco outer/user order mismatch: %s", falcoBody)
	}

	// Second call with known vmID skips GET /api/session as well.
	mu.Lock()
	seq = nil
	mu.Unlock()
	resKnown := wc.RunWindowsEmbedBootstrapWithOptions("sess-skip-2", "vm-known-1", 1700000000000, []EmbedRPCMetric{
		{Method: "identity", DurationNs: 100000000, OriginMs: 1700000000100},
	}, true)
	if resKnown == nil || resKnown.AuthCheckStatus != 0 || resKnown.SessionStatus != 0 || resKnown.VMID != "vm-known-1" || !resKnown.FalcoPostedOK {
		t.Fatalf("unexpected known-vm bootstrap result: %+v", resKnown)
	}
	wantKnownSeq := []string{
		"GET /api/falco",
		"POST /api/hatch/stateful-sharing",
		"POST /api/hatch/peer-invites/pending",
		"GET /api/client-ip",
		"POST /api/falco",
	}
	mu.Lock()
	gotKnownSeq := append([]string(nil), seq...)
	mu.Unlock()
	if strings.Join(gotKnownSeq, "|") != strings.Join(wantKnownSeq, "|") {
		t.Fatalf("unexpected known-vm seq: got %v want %v", gotKnownSeq, wantKnownSeq)
	}
}

func TestWindowsEmbedNoiseWarmupDedicatedWSAndFalcoBatch(t *testing.T) {
	// 1. Verify BuildWindowsEmbedNoiseDialOptions matches SESSION #64
	mc := &StefiMobileClient{
		Platform:       ClientModeWindows,
		AcceptLanguage: "zh-CN,zh;q=0.9",
	}
	vm := &VMInfo{
		VMID:        "vm-embed-64",
		WSURL:       "wss://vm-embed-64.metaaivm.com/v1/noise",
		AuthToken:   "tok-64",
		NotaryToken: "nt-64",
	}
	opts := BuildWindowsEmbedNoiseDialOptions(mc, vm, "")
	if opts.AppID != GatewayNodeAppID ||
		opts.AppVersion != WindowsBuildVersion ||
		opts.UserAgent != WindowsWebViewUA ||
		opts.Origin != BaseURL ||
		!opts.NoCache ||
		opts.OmitUserAgent ||
		!opts.OmitSubprotocol ||
		opts.AcceptEncoding != "gzip, deflate, br, zstd" ||
		opts.AcceptLanguage != "zh-CN,zh;q=0.9" ||
		opts.WebSocketExtensions != "permessage-deflate; client_max_window_bits" ||
		len(opts.HeaderOrder) != 12 ||
		opts.RequestID == "" {
		t.Fatalf("unexpected BuildWindowsEmbedNoiseDialOptions: %+v", opts)
	}

	// 2. Spin up mock Noise WS gateways capturing raw TCP Upgrade headers and all RPC paths
	var (
		mu             sync.Mutex
		embedPaths     []string
		embedHeaders   fhttp.Header
		checkedUpgrade bool
		nativeRawHdrs  []string
		embedRawHdrs   []string
	)
	parseRawNonHostOrder := func(raw string) ([]string, map[string]string) {
		lines := strings.Split(raw, "\r\n")
		var names []string
		vals := map[string]string{}
		for _, ln := range lines[1:] {
			kv := strings.SplitN(ln, ":", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.TrimSpace(kv[0])
			v := strings.TrimSpace(kv[1])
			vals[k] = v
			if !strings.EqualFold(k, "Host") {
				names = append(names, k)
			}
		}
		return names, vals
	}
	newMockGW := func(recordEmbed bool) (string, func()) {
		baseLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		ln := &wsRawPeekListener{
			Listener: baseLn,
			onRaw: func(raw string) {
				names, vals := parseRawNonHostOrder(raw)
				mu.Lock()
				if recordEmbed {
					embedRawHdrs = names
					_ = vals
				} else {
					nativeRawHdrs = names
				}
				mu.Unlock()
			},
		}
		upgrader := websocket.Upgrader{CheckOrigin: func(*fhttp.Request) bool { return true }}
		srv := &fhttp.Server{
			Handler: fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
				if recordEmbed {
					mu.Lock()
					embedHeaders = r.Header.Clone()
					checkedUpgrade = true
					mu.Unlock()
				}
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
				var wMu sync.Mutex
				var msgID uint64
				sendFrame := func(f *NoiseFrame) {
					fb, err := MarshalNoiseFrame(f)
					if err != nil {
						return
					}
					env := MarshalNoiseEnvelope(fb)
					msgID++
					chunk := MarshalNoiseChunk(NoiseChunk{MessageID: msgID, TotalChunks: 1, ChunkIndex: 0, Payload: env})
					wMu.Lock()
					defer wMu.Unlock()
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
					fb, uErr := UnmarshalNoiseEnvelope(chunk.Payload)
					if uErr != nil {
						return
					}
					f, uErr := UnmarshalNoiseFrame(fb)
					if uErr != nil || f.Kind != NoiseFrameKindHTTPRequest || f.HTTPRequest == nil {
						continue
					}
					req := f.HTTPRequest
					if recordEmbed {
						mu.Lock()
						embedPaths = append(embedPaths, req.Method+" "+req.Path)
						mu.Unlock()
					}
					endStream := req.Path != "/chat/subscribe"
					body := []byte(`{"ok":true}`)
					if req.Path == "/client/register-capabilities" {
						body = []byte(`{"ok":true,"result":{"capabilities":[]}}`)
					} else if req.Path == "/api/ping" {
						body = []byte(`{"ok":true,"result":{"presence":"active"}}`)
					}
					sendFrame(&NoiseFrame{
						StreamID: f.StreamID,
						Kind:     NoiseFrameKindHTTPResponse,
						HTTPResponse: &NoiseHTTPResponse{
							StatusCode: 200,
							Headers:    []NoiseHeader{{Name: "content-type", Value: "application/json"}},
							Body:       body,
							EndStream:  endStream,
						},
					})
				}
			}),
		}
		go srv.Serve(ln)
		return "ws://" + ln.Addr().String() + "/v1/noise", func() { _ = srv.Close() }
	}

	nativeURL, closeNative := newMockGW(false)
	defer closeNative()
	embedURL, closeEmbed := newMockGW(true)
	defer closeEmbed()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	nativeOpts := BuildNoiseDialOptions(mc, &VMInfo{VMID: "vm-native-61", WSURL: nativeURL}, "")
	nativeOpts.VMWSURL = nativeURL
	gw, err := DialNoiseGatewayWithOptions(ctx, nativeOpts)
	if err != nil {
		t.Fatalf("dial native gw: %v", err)
	}
	res := RunWindowsNodeSession(ctx, gw, DeriveWindowsNodeID("EMBED-64-TEST"), NodeSessionOptions{
		DwellDuration:    50 * time.Millisecond,
		Platform:         ClientModeWindows,
		AppVersion:       WindowsBuildVersion,
		DisplayName:      "Windows PC",
		SendRuntimeState: true,
		WarmEmbedSession: true,
		EmbedGatewayFactory: func(dCtx context.Context) (*NoiseGatewayClient, error) {
			eOpts := BuildWindowsEmbedNoiseDialOptions(mc, &VMInfo{VMID: "vm-embed-64", WSURL: embedURL}, "")
			eOpts.VMWSURL = embedURL
			return DialNoiseGatewayWithOptions(dCtx, eOpts)
		},
	})
	if !res.OK || !res.EmbedNoiseOK {
		t.Fatalf("expected OK & EmbedNoiseOK=true, got %+v", res)
	}
	mu.Lock()
	if !checkedUpgrade {
		mu.Unlock()
		t.Fatalf("dedicated #64 embed websocket was never dialed")
	}
	if embedHeaders.Get("Origin") != BaseURL ||
		embedHeaders.Get("User-Agent") != WindowsWebViewUA ||
		embedHeaders.Get("Pragma") != "no-cache" ||
		embedHeaders.Get("Cache-Control") != "no-cache" ||
		embedHeaders.Get("Accept-Encoding") != "gzip, deflate, br, zstd" ||
		embedHeaders.Get("Accept-Language") != "zh-CN,zh;q=0.9" ||
		embedHeaders.Get("Sec-WebSocket-Extensions") != "permessage-deflate; client_max_window_bits" ||
		embedHeaders.Get("Sec-WebSocket-Protocol") != "" {
		mu.Unlock()
		t.Fatalf("unexpected #64 upgrade headers: %+v", embedHeaders)
	}
	wantNativeOrder := []string{"Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version"}
	if strings.Join(nativeRawHdrs, ",") != strings.Join(wantNativeOrder, ",") {
		got := append([]string(nil), nativeRawHdrs...)
		mu.Unlock()
		t.Fatalf("#61 raw Upgrade header order mismatch:\ngot:  %v\nwant: %v", got, wantNativeOrder)
	}
	wantEmbedOrder := []string{
		"Connection",
		"Pragma",
		"Cache-Control",
		"User-Agent",
		"Upgrade",
		"Origin",
		"Sec-WebSocket-Version",
		"Accept-Encoding",
		"Accept-Language",
		"Sec-WebSocket-Key",
		"Sec-WebSocket-Extensions",
	}
	if strings.Join(embedRawHdrs, ",") != strings.Join(wantEmbedOrder, ",") {
		got := append([]string(nil), embedRawHdrs...)
		mu.Unlock()
		t.Fatalf("#64 raw Upgrade header order mismatch:\ngot:  %v\nwant: %v", got, wantEmbedOrder)
	}
	if len(embedPaths) != 7 {
		got := append([]string(nil), embedPaths...)
		mu.Unlock()
		t.Fatalf("expected 7 embed RPCs on #64, got %d: %v", len(got), got)
	}
	mu.Unlock()

	if len(res.EmbedRPCMetrics) != 8 {
		t.Fatalf("expected 8 metrics (client.register_capabilities + 7 embed RPCs), got %d: %+v", len(res.EmbedRPCMetrics), res.EmbedRPCMetrics)
	}
	if res.EmbedRPCMetrics[0].Method != "client.register_capabilities" {
		t.Fatalf("expected first metric client.register_capabilities, got %q", res.EmbedRPCMetrics[0].Method)
	}

	// 3. Verify SendWindowsEmbedFalco emits all 8 events with timeInMs == origin_ms + dur_ns/1e6 and instance_id 1..8
	var falcoBody string
	falcoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		falcoBody = string(b)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer falcoSrv.Close()
	bundle, err := mproxy.NewHTTPClient(ctx, "", "chrome_131", 10, true)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	wc := &Client{
		Bundle:         bundle,
		Profile:        "chrome_131",
		Lang:           "zh-CN",
		AcceptLanguage: "zh-CN,zh;q=0.9",
		WindowsWebView: true,
		apiBaseURL:     falcoSrv.URL,
	}
	cfg := &FalcoConfig{
		AppID:     "1830643830932821",
		MachineID: "not_set",
		User:      map[string]any{"kind": "user", "identifier": "12345", "claims": []string{"at.ABRA"}},
	}
	if err := wc.SendWindowsEmbedFalco(cfg, "sess-64", "vm-embed-64", 1700000000000, res.EmbedRPCMetrics); err != nil {
		t.Fatalf("SendWindowsEmbedFalco: %v", err)
	}
	var env struct {
		Events []struct {
			TimeInMs int64  `json:"timeInMs"`
			Payload  string `json:"payload"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(falcoBody), &env); err != nil {
		t.Fatalf("unmarshal falco body: %v", err)
	}
	if len(env.Events) != 8 {
		t.Fatalf("expected 8 falco events, got %d", len(env.Events))
	}
	for i, ev := range env.Events {
		var pl struct {
			DurationNs     int64 `json:"duration_ns"`
			InstanceID     int   `json:"instance_id"`
			AnnotationsInt struct {
				OrigMs int64 `json:"qpl_join__absolute_time_origin_ms"`
			} `json:"annotations_int"`
		}
		if err := json.Unmarshal([]byte(ev.Payload), &pl); err != nil {
			t.Fatalf("event[%d] invalid payload: %v", i, err)
		}
		if pl.InstanceID != i+1 {
			t.Fatalf("event[%d] instance_id=%d, want %d", i, pl.InstanceID, i+1)
		}
		wantT := pl.AnnotationsInt.OrigMs + (pl.DurationNs / 1e6)
		if ev.TimeInMs != wantT {
			t.Fatalf("event[%d] timeInMs=%d, want %d (orig=%d dur=%d)", i, ev.TimeInMs, wantT, pl.AnnotationsInt.OrigMs, pl.DurationNs)
		}
	}
}

type wsRawPeekConn struct {
	net.Conn
	done  bool
	buf   bytes.Buffer
	onRaw func(string)
}

func (c *wsRawPeekConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.done {
		c.buf.Write(p[:n])
		if idx := bytes.Index(c.buf.Bytes(), []byte("\r\n\r\n")); idx >= 0 {
			c.done = true
			if c.onRaw != nil {
				c.onRaw(string(c.buf.Bytes()[:idx]))
			}
		}
	}
	return n, err
}

type wsRawPeekListener struct {
	net.Listener
	onRaw func(string)
}

func (l *wsRawPeekListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &wsRawPeekConn{Conn: c, onRaw: l.onRaw}, nil
}

func TestWindowsAccountCenterClientAndProtonTokenGzip(t *testing.T) {
	ctx := context.Background()
	mc, err := NewStefiMobileClient(ctx, ClientModeWindows, "", "", "zh-CN", 10, "")
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer mc.Close()
	mc.FRLAccessToken = "FRL_TEST_TOKEN"

	acWC, err := mc.newAccountCenterWebClient(ctx, "fs_dummy")
	if err != nil {
		t.Fatalf("newAccountCenterWebClient: %v", err)
	}
	defer acWC.Close()
	if acWC.Profile != "chrome_154" || !acWC.WindowsWebView || acWC.ctx == nil || acWC.CookieExps == nil {
		t.Fatalf("unexpected AccountCenter WebClient: profile=%q win=%v ctx=%v exps=%v", acWC.Profile, acWC.WindowsWebView, acWC.ctx != nil, acWC.CookieExps != nil)
	}

	var gotUA, gotAE string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		gotAE = r.Header.Get("Accept-Encoding")
		var buf bytes.Buffer
		gw := gzip.NewWriter(&buf)
		_, _ = gw.Write([]byte(`{"abra_access_token":"ABRA_FROM_PROTON"}`))
		_ = gw.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	defer srv.Close()

	mc.UserAgent = ""
	if _, err := mc.exchangeProtonTokenWithURL(srv.URL); err != nil {
		t.Fatalf("exchangeProtonTokenWithURL: %v", err)
	}
	if gotAE != "gzip, deflate" {
		t.Fatalf("proton Accept-Encoding = %q, want gzip, deflate", gotAE)
	}
	if strings.Contains(gotUA, "Go-http-client") {
		t.Fatalf("proton leaked Go-http-client UA: %q", gotUA)
	}
	if mc.AccessToken != "ABRA_FROM_PROTON" {
		t.Fatalf("expected updated AccessToken=ABRA_FROM_PROTON, got %q", mc.AccessToken)
	}
}

func TestWindowsPostRegisterHandshakeSequence(t *testing.T) {
	var (
		mu   sync.Mutex
		seqs []string
	)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		entry := r.Method + " " + r.URL.Path
		if r.URL.RawQuery != "" && r.URL.Path == "/hatch/onboarding_statuses" {
			entry += "?" + r.URL.RawQuery
		}
		seqs = append(seqs, entry)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/auth/check":
			_, _ = w.Write([]byte(`{"ok":true,"access_token":"ABRA_EMBED_1","viewer_id":"1507098442486527"}`))
		case r.URL.Path == "/hatch/verify_oauth_token":
			_, _ = w.Write([]byte(`{"abra_user_id":"1507098442486527"}`))
		case r.URL.Path == "/hatch/fetch_vms":
			_, _ = w.Write([]byte(`{"vm_list":[{"vm_id":"vm-reg-1","vm_ws_url":"wss://vm-reg-1.metaaivm.com/","vm_auth_token":"tok-1","vm_state":"RUNNING","vm_notary_tokens":{"/v1/noise":"nt-1"}}]}`))
		case r.Method == "GET" && r.URL.Path == "/api/falco":
			_, _ = w.Write([]byte(`{"appId":"1830643830932821","machineId":"not_set","user":{"kind":"user","identifier":"1507098442486527","claims":["at.ABRA_EMBED_1"]}}`))
		case r.URL.Path == "/api/client-ip":
			_, _ = w.Write([]byte(`{"ip":"203.0.113.10"}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer apiSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*fhttp.Request) bool { return true }}
	wsSrv := &fhttp.Server{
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
			var wMu sync.Mutex
			var msgID uint64
			sendFrame := func(f *NoiseFrame) {
				fb, _ := MarshalNoiseFrame(f)
				env := MarshalNoiseEnvelope(fb)
				msgID++
				chunk := MarshalNoiseChunk(NoiseChunk{MessageID: msgID, TotalChunks: 1, ChunkIndex: 0, Payload: env})
				wMu.Lock()
				defer wMu.Unlock()
				_ = ws.WriteMessage(websocket.BinaryMessage, sSend.encryptWithAd(nil, chunk))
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
					continue
				}
				fb, eErr := UnmarshalNoiseEnvelope(chunk.Payload)
				if eErr != nil {
					continue
				}
				f, fErr := UnmarshalNoiseFrame(fb)
				if fErr != nil || f.Kind != NoiseFrameKindHTTPRequest || f.HTTPRequest == nil {
					continue
				}
				sendFrame(&NoiseFrame{
					StreamID: f.StreamID,
					Kind:     NoiseFrameKindHTTPResponse,
					HTTPResponse: &NoiseHTTPResponse{
						StatusCode: 200,
						Headers:    []NoiseHeader{{Name: "content-type", Value: "application/json"}},
						Body:       []byte(`{"ok":true,"result":{"accepted":true,"presence":"active","capabilities":[]}}`),
						EndStream:  f.HTTPRequest.Path != "/chat/subscribe",
					},
				})
			}
		}),
	}
	go wsSrv.Serve(ln)
	defer wsSrv.Close()
	wsURL := "ws://" + ln.Addr().String() + "/v1/noise"

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	mc, err := NewStefiMobileClient(ctx, ClientModeWindows, "", "", "zh-CN", 10, apiSrv.URL)
	if err != nil {
		t.Fatalf("NewStefiMobileClient: %v", err)
	}
	defer mc.Close()
	mc.AccessToken = "ABRA_NATIVE_1"
	mc.AbraUserID = "1507098442486527"

	wc, err := mc.CompanionWebClient(ctx)
	if err != nil {
		t.Fatalf("CompanionWebClient: %v", err)
	}
	defer wc.Close()
	wc.apiBaseURL = apiSrv.URL

	acc := &store.AccountRecord{
		Email:          "win-reg@example.com",
		VMID:           "vm-reg-1",
		Cookies:        "hatch_sess=dummy_sess; hatch_vml=dummy_vml",
		DeviceInfoJSON: `{"platform":"windows","device_id":"DEV-REG-1","tls_profile":"win_schannel"}`,
	}
	nodeOpts := &NodeSessionOptions{
		DwellDuration:    20 * time.Millisecond,
		Platform:         ClientModeWindows,
		AppVersion:       WindowsBuildVersion,
		DisplayName:      "Windows PC",
		SendRuntimeState: true,
		WarmEmbedSession: true,
		SkipMetaConfig:   true,
		PreFetchedVMs: map[string]any{
			"vm_list": []any{
				map[string]any{
					"vm_id":         "vm-reg-1",
					"vm_ws_url":     wsURL,
					"vm_auth_token": "tok-1",
					"vm_state":      "RUNNING",
					"vm_notary_tokens": map[string]any{
						"/v1/noise": "nt-1",
					},
				},
			},
		},
		EmbedGatewayFactory: func(dCtx context.Context) (*NoiseGatewayClient, error) {
			eo := BuildWindowsEmbedNoiseDialOptions(mc, &VMInfo{VMID: "vm-reg-1", WSURL: wsURL, AuthToken: "tok-1", NotaryToken: "nt-1"}, "")
			eo.VMWSURL = wsURL
			return DialNoiseGatewayWithOptions(dCtx, eo)
		},
	}

	eng := &Engine{}
	eng.runWindowsPostRegisterHandshakeWithOpts(ctx, mc, wc, acc, nodeOpts, nil, "WINDOWS")

	if !strings.Contains(acc.DeviceInfoJSON, `"node_id"`) {
		t.Fatalf("expected persisted node_id in DeviceInfoJSON, got %s", acc.DeviceInfoJSON)
	}
	mu.Lock()
	gotSeq := append([]string(nil), seqs...)
	mu.Unlock()
	for _, s := range gotSeq {
		if strings.Contains(s, "/api/session") {
			t.Fatalf("unexpected GET /api/session in known-VM post-register handshake: %v", gotSeq)
		}
	}
	wantSeq := []string{
		"POST /api/auth/check",
		"GET /hatch/verify_oauth_token",
		"GET /hatch/onboarding_statuses",
		"POST /hatch/chandra",
		"GET /hatch/onboarding_statuses?locale=zh_CN",
		"GET /api/falco",
		"POST /api/hatch/stateful-sharing",
		"POST /api/hatch/peer-invites/pending",
		"GET /api/client-ip",
		"POST /api/falco",
	}
	if strings.Join(gotSeq, "|") != strings.Join(wantSeq, "|") {
		t.Fatalf("post-register handshake sequence mismatch:\ngot:  %v\nwant: %v", gotSeq, wantSeq)
	}
}
