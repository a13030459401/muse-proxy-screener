package muse

import (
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
