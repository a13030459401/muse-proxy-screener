package muse

import (
	"bytes"
	"context"
	"crypto/ecdh"
	crand "crypto/rand"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/websocket"
)

type noiseXXResponder struct {
	ss *noiseSymmetricState
	s  *ecdh.PrivateKey
	e  *ecdh.PrivateKey
	re *ecdh.PublicKey
	rs *ecdh.PublicKey
}

func newNoiseXXResponder() (*noiseXXResponder, error) {
	s, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		return nil, err
	}
	ss := newNoiseSymmetricState(noiseProtocolName)
	ss.mixHash(nil)
	return &noiseXXResponder{ss: ss, s: s}, nil
}

func (r *noiseXXResponder) readMsg1(msg []byte) ([]byte, error) {
	if len(msg) < 32 {
		return nil, fmt.Errorf("short msg1: %d", len(msg))
	}
	re, err := ecdh.X25519().NewPublicKey(msg[:32])
	if err != nil {
		return nil, err
	}
	r.re = re
	r.ss.mixHash(msg[:32])
	return r.ss.decryptAndHash(msg[32:])
}

func (r *noiseXXResponder) writeMsg2(payload []byte) ([]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		return nil, err
	}
	r.e = eph
	pub := eph.PublicKey().Bytes()
	r.ss.mixHash(pub)
	ee, err := eph.ECDH(r.re)
	if err != nil {
		return nil, err
	}
	if err := r.ss.mixKey(ee); err != nil {
		return nil, err
	}
	encS := r.ss.encryptAndHash(r.s.PublicKey().Bytes())
	es, err := r.s.ECDH(r.re)
	if err != nil {
		return nil, err
	}
	if err := r.ss.mixKey(es); err != nil {
		return nil, err
	}
	encPayload := r.ss.encryptAndHash(payload)
	out := make([]byte, 0, len(pub)+len(encS)+len(encPayload))
	out = append(out, pub...)
	out = append(out, encS...)
	out = append(out, encPayload...)
	return out, nil
}

func (r *noiseXXResponder) readMsg3(msg []byte) ([]byte, *noiseCipherState, *noiseCipherState, error) {
	if len(msg) < 48 {
		return nil, nil, nil, fmt.Errorf("short msg3: %d", len(msg))
	}
	rsBytes, err := r.ss.decryptAndHash(msg[:48])
	if err != nil {
		return nil, nil, nil, err
	}
	rs, err := ecdh.X25519().NewPublicKey(rsBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	r.rs = rs
	se, err := r.e.ECDH(rs)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := r.ss.mixKey(se); err != nil {
		return nil, nil, nil, err
	}
	payload, err := r.ss.decryptAndHash(msg[48:])
	if err != nil {
		return nil, nil, nil, err
	}
	c1, c2, err := r.ss.split()
	if err != nil {
		return nil, nil, nil, err
	}
	// Responder receives on c1, sends on c2
	return payload, c2, c1, nil
}

func TestNoiseXXHandshakeAndRoundtrip(t *testing.T) {
	init, err := NewNoiseXXInitiator(nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newNoiseXXResponder()
	if err != nil {
		t.Fatal(err)
	}

	m1, err := init.WriteMessage1(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(m1) != 32 {
		t.Fatalf("msg1 len = %d, want 32", len(m1))
	}
	p1, err := resp.readMsg1(m1)
	if err != nil || len(p1) != 0 {
		t.Fatalf("readMsg1 err=%v p1=%v", err, p1)
	}

	m2, err := resp.writeMsg2([]byte("server-meta"))
	if err != nil {
		t.Fatal(err)
	}
	p2, err := init.ReadMessage2(m2)
	if err != nil {
		t.Fatalf("ReadMessage2 failed: %v", err)
	}
	if string(p2) != "server-meta" {
		t.Fatalf("msg2 payload = %q, want %q", p2, "server-meta")
	}

	m3, iSend, iRecv, err := init.WriteMessage3(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(m3) != 64 {
		t.Fatalf("msg3 len = %d, want 64", len(m3))
	}
	p3, rSend, rRecv, err := resp.readMsg3(m3)
	if err != nil || len(p3) != 0 {
		t.Fatalf("readMsg3 err=%v p3=%v", err, p3)
	}

	ct1 := iSend.encryptWithAd(nil, []byte("hello server"))
	pt1, err := rRecv.decryptWithAd(nil, ct1)
	if err != nil || string(pt1) != "hello server" {
		t.Fatalf("i->r failed: pt=%q err=%v", pt1, err)
	}
	ct2 := rSend.encryptWithAd(nil, []byte("hello client"))
	pt2, err := iRecv.decryptWithAd(nil, ct2)
	if err != nil || string(pt2) != "hello client" {
		t.Fatalf("r->i failed: pt=%q err=%v", pt2, err)
	}
}

func TestNoiseProtoRoundtrip(t *testing.T) {
	reqFrame := &NoiseFrame{
		StreamID: 3,
		Kind:     NoiseFrameKindHTTPRequest,
		HTTPRequest: &NoiseHTTPRequest{
			Method: "POST",
			Path:   "/chat/stream",
			Headers: []NoiseHeader{
				{Name: "content-type", Value: "application/json"},
				{Name: "accept", Value: "application/x-ndjson"},
			},
			Body:      []byte(`{"message":"hi"}`),
			EndStream: true,
		},
	}
	rawFrame, err := MarshalNoiseFrame(reqFrame)
	if err != nil {
		t.Fatal(err)
	}
	env := MarshalNoiseEnvelope(rawFrame)
	chunk := MarshalNoiseChunk(NoiseChunk{
		MessageID:   7,
		ChunkIndex:  0,
		TotalChunks: 1,
		Payload:     env,
	})
	decChunk, err := UnmarshalNoiseChunk(chunk)
	if err != nil {
		t.Fatal(err)
	}
	if decChunk.MessageID != 7 || decChunk.ChunkIndex != 0 || decChunk.TotalChunks != 1 {
		t.Fatalf("bad chunk: %+v", decChunk)
	}
	decEnv, err := UnmarshalNoiseEnvelope(decChunk.Payload)
	if err != nil {
		t.Fatal(err)
	}
	decFrame, err := UnmarshalNoiseFrame(decEnv)
	if err != nil {
		t.Fatal(err)
	}
	if decFrame.StreamID != 3 || decFrame.Kind != NoiseFrameKindHTTPRequest || decFrame.HTTPRequest == nil {
		t.Fatalf("bad decoded frame: %+v", decFrame)
	}
	if decFrame.HTTPRequest.Method != "POST" || decFrame.HTTPRequest.Path != "/chat/stream" || !decFrame.HTTPRequest.EndStream {
		t.Fatalf("bad req: %+v", decFrame.HTTPRequest)
	}
	if !bytes.Equal(decFrame.HTTPRequest.Body, []byte(`{"message":"hi"}`)) {
		t.Fatalf("bad req body: %q", decFrame.HTTPRequest.Body)
	}

	// Test HttpResponse, DataFrame, ResetFrame roundtrip
	respFrame := &NoiseFrame{
		StreamID: 3,
		Kind:     NoiseFrameKindHTTPResponse,
		HTTPResponse: &NoiseHTTPResponse{
			StatusCode: 200,
			Headers:    []NoiseHeader{{Name: "content-type", Value: "application/json"}},
			Body:       []byte(`{"ok":true}`),
			EndStream:  false,
		},
	}
	bResp, _ := MarshalNoiseFrame(respFrame)
	dResp, err := UnmarshalNoiseFrame(bResp)
	if err != nil || dResp.Kind != NoiseFrameKindHTTPResponse || dResp.HTTPResponse.StatusCode != 200 || dResp.HTTPResponse.EndStream {
		t.Fatalf("resp roundtrip failed: %+v err=%v", dResp, err)
	}

	dataFrame := &NoiseFrame{
		StreamID: 3,
		Kind:     NoiseFrameKindData,
		Data:     &NoiseDataFrame{Data: []byte("chunk2"), EndStream: true},
	}
	bData, _ := MarshalNoiseFrame(dataFrame)
	dData, err := UnmarshalNoiseFrame(bData)
	if err != nil || dData.Kind != NoiseFrameKindData || !dData.Data.EndStream || string(dData.Data.Data) != "chunk2" {
		t.Fatalf("data roundtrip failed: %+v err=%v", dData, err)
	}

	rstFrame := &NoiseFrame{
		StreamID: 3,
		Kind:     NoiseFrameKindReset,
		Reset:    &NoiseResetFrame{ErrorCode: 8, Reason: "cancelled"},
	}
	bRst, _ := MarshalNoiseFrame(rstFrame)
	dRst, err := UnmarshalNoiseFrame(bRst)
	if err != nil || dRst.Kind != NoiseFrameKindReset || dRst.Reset.ErrorCode != 8 || dRst.Reset.Reason != "cancelled" {
		t.Fatalf("reset roundtrip failed: %+v err=%v", dRst, err)
	}
}

func TestBuildNoiseWSSURLRouting(t *testing.T) {
	got, host, err := buildNoiseWSSURLWithAuth("wss://dad8ef07-9250-49f8-a3ff-4aeea838d8c7.metaaivm.com/", "", "tok123")
	if err != nil {
		t.Fatal(err)
	}
	want := "wss://hatch.metaaivm.com/v1/noise?vm_id=dad8ef07-9250-49f8-a3ff-4aeea838d8c7&auth_token=tok123"
	if got != want || host != "hatch.metaaivm.com" {
		t.Fatalf("got (%q, %q), want (%q, hatch.metaaivm.com)", got, host, want)
	}
	if red := redactNoiseURL(got); red != "wss://hatch.metaaivm.com/v1/noise?auth_token=%3Credacted%3E&vm_id=dad8ef07-9250-49f8-a3ff-4aeea838d8c7" {
		t.Fatalf("redactNoiseURL = %q", red)
	}
	gotLocal, hostLocal, err := buildNoiseWSSURLWithAuth("http://127.0.0.1:8080/ws", "", "")
	if err != nil || hostLocal != "127.0.0.1" || gotLocal != "ws://127.0.0.1:8080/v1/noise" {
		t.Fatalf("local rewrite unexpected: %q %q %v", gotLocal, hostLocal, err)
	}
	gotFull, hostFull, err := buildNoiseWSSURLWithOptions(NoiseDialOptions{
		VMWSURL:     "wss://dad8ef07-9250-49f8-a3ff-4aeea838d8c7.metaaivm.com/",
		VMAuthToken: "tok123",
		NotaryToken: "nt456",
		AppID:       GatewayNodeAppID,
		AppVersion:  WindowsBuildVersion,
		RequestID:   "req-uuid-1",
	})
	if err != nil || hostFull != "hatch.metaaivm.com" {
		t.Fatalf("full noise URL error: %q %q %v", gotFull, hostFull, err)
	}
	for _, wantPart := range []string{"vm_id=dad8ef07-9250-49f8-a3ff-4aeea838d8c7", "auth_token=tok123", "notary_token=nt456", "app_id=1831149514895559", "app_version=6.36.100.0", "request_id=req-uuid-1"} {
		if !strings.Contains(gotFull, wantPart) {
			t.Fatalf("expected %q in %q", wantPart, gotFull)
		}
	}
	if redFull := redactNoiseURL(gotFull); strings.Contains(redFull, "tok123") || strings.Contains(redFull, "nt456") {
		t.Fatalf("redactNoiseURL leaked token: %q", redFull)
	}
}

func TestMarshalNoiseRequestEnvelope(t *testing.T) {
	frame := []byte{0x08, 0x01, 0x12, 0x02, 'O', 'K'}
	env0 := MarshalNoiseRequestEnvelope(0, frame)
	want0 := append([]byte{0x12, byte(len(frame))}, frame...)
	if !bytes.Equal(env0, want0) {
		t.Fatalf("service=0 env = %x, want %x", env0, want0)
	}
	env1 := MarshalNoiseRequestEnvelope(1, frame)
	want1 := append([]byte{0x08, 0x01, 0x12, byte(len(frame))}, frame...)
	if !bytes.Equal(env1, want1) {
		t.Fatalf("service=1 env = %x, want %x", env1, want1)
	}

	respEnv := MarshalNoiseEnvelope(frame)
	wantResp := append([]byte{0x0a, byte(len(frame))}, frame...)
	if !bytes.Equal(respEnv, wantResp) {
		t.Fatalf("respEnv = %x, want %x", respEnv, wantResp)
	}

	gotResp, err := UnmarshalNoiseEnvelope(respEnv)
	if err != nil || !bytes.Equal(gotResp, frame) {
		t.Fatalf("UnmarshalNoiseEnvelope(respEnv) = %x, err=%v", gotResp, err)
	}
	gotReq0, err := UnmarshalNoiseEnvelope(env0)
	if err != nil || !bytes.Equal(gotReq0, frame) {
		t.Fatalf("UnmarshalNoiseEnvelope(env0) = %x, err=%v", gotReq0, err)
	}
	gotReq1, err := UnmarshalNoiseEnvelope(env1)
	if err != nil || !bytes.Equal(gotReq1, frame) {
		t.Fatalf("UnmarshalNoiseEnvelope(env1) = %x, err=%v", gotReq1, err)
	}
}

func TestNoiseHTTPRequestBodyStreaming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	upgrader := websocket.Upgrader{
		Subprotocols: []string{noiseSubprotocol},
		CheckOrigin:  func(r *fhttp.Request) bool { return true },
	}

	type receivedReq struct {
		frames []*NoiseFrame
		err    error
	}
	gotCh := make(chan receivedReq, 2)

	srv := &fhttp.Server{
		Handler: fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
			ws, uErr := upgrader.Upgrade(w, r, nil)
			if uErr != nil {
				gotCh <- receivedReq{err: uErr}
				return
			}
			defer ws.Close()

			resp, err := newNoiseXXResponder()
			if err != nil {
				gotCh <- receivedReq{err: err}
				return
			}
			_, m1, err := ws.ReadMessage()
			if err != nil {
				gotCh <- receivedReq{err: err}
				return
			}
			if _, err := resp.readMsg1(m1); err != nil {
				gotCh <- receivedReq{err: err}
				return
			}
			m2, err := resp.writeMsg2([]byte("ok"))
			if err != nil {
				gotCh <- receivedReq{err: err}
				return
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, m2); err != nil {
				gotCh <- receivedReq{err: err}
				return
			}
			_, m3, err := ws.ReadMessage()
			if err != nil {
				gotCh <- receivedReq{err: err}
				return
			}
			_, sSend, sRecv, err := resp.readMsg3(m3)
			if err != nil {
				gotCh <- receivedReq{err: err}
				return
			}

			assemblies := map[uint64]*chunkAssembly{}
			for i := 0; i < 2; i++ {
				var frames []*NoiseFrame
				var streamID uint64
				for {
					_, raw, rErr := ws.ReadMessage()
					if rErr != nil {
						gotCh <- receivedReq{err: rErr}
						return
					}
					pt, dErr := sRecv.decryptWithAd(nil, raw)
					if dErr != nil {
						gotCh <- receivedReq{err: dErr}
						return
					}
					chunk, cErr := UnmarshalNoiseChunk(pt)
					if cErr != nil {
						gotCh <- receivedReq{err: cErr}
						return
					}
					var envBytes []byte
					if chunk.TotalChunks <= 1 {
						envBytes = chunk.Payload
					} else {
						asm, ok := assemblies[chunk.MessageID]
						if !ok {
							asm = &chunkAssembly{total: chunk.TotalChunks, parts: make([][]byte, chunk.TotalChunks)}
							assemblies[chunk.MessageID] = asm
						}
						asm.parts[chunk.ChunkIndex] = chunk.Payload
						asm.seen++
						if asm.seen < asm.total {
							continue
						}
						delete(assemblies, chunk.MessageID)
						var buf bytes.Buffer
						for _, p := range asm.parts {
							buf.Write(p)
						}
						envBytes = buf.Bytes()
					}
					fb, eErr := UnmarshalNoiseEnvelope(envBytes)
					if eErr != nil {
						gotCh <- receivedReq{err: eErr}
						return
					}
					fr, fErr := UnmarshalNoiseFrame(fb)
					if fErr != nil {
						gotCh <- receivedReq{err: fErr}
						return
					}
					streamID = fr.StreamID
					frames = append(frames, fr)
					if (fr.Kind == NoiseFrameKindHTTPRequest && fr.HTTPRequest.EndStream) ||
						(fr.Kind == NoiseFrameKindData && fr.Data.EndStream) {
						break
					}
				}
				gotCh <- receivedReq{frames: frames}
				respBytes, _ := MarshalNoiseFrame(&NoiseFrame{
					StreamID: streamID,
					Kind:     NoiseFrameKindHTTPResponse,
					HTTPResponse: &NoiseHTTPResponse{
						StatusCode: 200,
						Headers:    []NoiseHeader{{Name: "content-type", Value: "application/json"}},
						Body:       []byte(`{"ok":true}`),
						EndStream:  true,
					},
				})
				chunkBytes := MarshalNoiseChunk(NoiseChunk{
					MessageID:   uint64(i + 1),
					ChunkIndex:  0,
					TotalChunks: 1,
					Payload:     MarshalNoiseEnvelope(respBytes),
				})
				ct := sSend.encryptWithAd(nil, chunkBytes)
				if wErr := ws.WriteMessage(websocket.BinaryMessage, ct); wErr != nil {
					return
				}
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := DialNoiseGateway(ctx, "ws://"+ln.Addr().String()+"/v1/noise", "", "test-agent", "")
	if err != nil {
		t.Fatalf("DialNoiseGateway failed: %v", err)
	}
	defer client.Close()

	// 1. Large body (> 300 KB) must stream as HTTPRequest(EndStream=false) + DataFrames.
	largeBody := bytes.Repeat([]byte("0123456789abcdef"), 24*1024) // 384 KB
	code, _, respBody, err := client.DoHTTP(ctx, "POST", "/fs/upload", []NoiseHeader{{Name: "Content-Type", Value: "multipart/form-data"}}, largeBody)
	if err != nil || code != 200 || string(respBody) != `{"ok":true}` {
		t.Fatalf("large DoHTTP failed: code=%d body=%q err=%v", code, respBody, err)
	}
	req1 := <-gotCh
	if req1.err != nil {
		t.Fatalf("server req1 err: %v", req1.err)
	}
	if len(req1.frames) < 3 {
		t.Fatalf("expected >= 3 frames for 384KB body, got %d", len(req1.frames))
	}
	head := req1.frames[0]
	if head.Kind != NoiseFrameKindHTTPRequest || head.HTTPRequest.EndStream || len(head.HTTPRequest.Body) != 0 {
		t.Fatalf("unexpected head frame: kind=%d end=%v bodyLen=%d", head.Kind, head.HTTPRequest.EndStream, len(head.HTTPRequest.Body))
	}
	gotCL := ""
	for _, h := range head.HTTPRequest.Headers {
		if h.Name == "Content-Length" {
			gotCL = h.Value
		}
	}
	if gotCL != strconv.Itoa(len(largeBody)) {
		t.Fatalf("Content-Length = %q, want %d", gotCL, len(largeBody))
	}
	var assembled bytes.Buffer
	for idx, df := range req1.frames[1:] {
		if df.Kind != NoiseFrameKindData || df.Data == nil {
			t.Fatalf("frame %d kind=%d, want Data", idx+1, df.Kind)
		}
		assembled.Write(df.Data.Data)
		wantEnd := idx == len(req1.frames[1:])-1
		if df.Data.EndStream != wantEnd {
			t.Fatalf("frame %d EndStream=%v, want %v", idx+1, df.Data.EndStream, wantEnd)
		}
	}
	if !bytes.Equal(assembled.Bytes(), largeBody) {
		t.Fatalf("assembled body len=%d mismatch want=%d", assembled.Len(), len(largeBody))
	}

	// 2. Small body (<= 192 KB) must stay a single HTTPRequest(EndStream=true).
	smallBody := []byte(`{"message":"hi"}`)
	code2, _, respBody2, err2 := client.DoHTTP(ctx, "POST", "/chat/stream", []NoiseHeader{{Name: "Content-Type", Value: "application/json"}}, smallBody)
	if err2 != nil || code2 != 200 || string(respBody2) != `{"ok":true}` {
		t.Fatalf("small DoHTTP failed: code=%d body=%q err=%v", code2, respBody2, err2)
	}
	req2 := <-gotCh
	if req2.err != nil {
		t.Fatalf("server req2 err: %v", req2.err)
	}
	if len(req2.frames) != 1 || req2.frames[0].Kind != NoiseFrameKindHTTPRequest || !req2.frames[0].HTTPRequest.EndStream || !bytes.Equal(req2.frames[0].HTTPRequest.Body, smallBody) {
		t.Fatalf("unexpected small request frames: count=%d", len(req2.frames))
	}
}
