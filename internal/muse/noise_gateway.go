package muse

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	utls "github.com/bogdanfinn/utls"
	"github.com/bogdanfinn/websocket"
	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	mproxy "muse-go/internal/proxy"
)

const (
	noiseProtocolName         = "Noise_XX_25519_AESGCM_SHA256"
	noiseSubprotocol          = "hatch-noise-duplex"
	noiseMaxChunkBytes        = 60 * 1024
	noiseStreamBodyThreshold  = 192 * 1024
	noiseStreamDataChunkBytes = 128 * 1024
	noiseMaxProtoVarint       = 10
)

// --- Noise_XX_25519_AESGCM_SHA256 (Noise Protocol Framework rev 34) ---

type noiseCipherState struct {
	hasKey bool
	key    [32]byte
	nonce  uint64
	aead   cipher.AEAD
}

func (c *noiseCipherState) initializeKey(k [32]byte) error {
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	c.key = k
	c.nonce = 0
	c.aead = aead
	c.hasKey = true
	return nil
}

func noiseNonceBytes(n uint64) [12]byte {
	var nonce [12]byte
	// Noise §5.1 AESGCM: 4 zero bytes + 8-byte big-endian counter
	binary.BigEndian.PutUint64(nonce[4:], n)
	return nonce
}

func (c *noiseCipherState) encryptWithAd(ad, plaintext []byte) []byte {
	if !c.hasKey {
		out := make([]byte, len(plaintext))
		copy(out, plaintext)
		return out
	}
	nonce := noiseNonceBytes(c.nonce)
	c.nonce++
	return c.aead.Seal(nil, nonce[:], plaintext, ad)
}

func (c *noiseCipherState) decryptWithAd(ad, ciphertext []byte) ([]byte, error) {
	if !c.hasKey {
		out := make([]byte, len(ciphertext))
		copy(out, ciphertext)
		return out, nil
	}
	nonce := noiseNonceBytes(c.nonce)
	pt, err := c.aead.Open(nil, nonce[:], ciphertext, ad)
	if err != nil {
		return nil, err
	}
	c.nonce++
	return pt, nil
}

func noiseHMAC(key, data []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func noiseHKDF2(ck [32]byte, ikm []byte) ([32]byte, [32]byte) {
	temp := noiseHMAC(ck[:], ikm)
	out1 := noiseHMAC(temp[:], []byte{0x01})
	var in2 [33]byte
	copy(in2[:32], out1[:])
	in2[32] = 0x02
	out2 := noiseHMAC(temp[:], in2[:])
	return out1, out2
}

type noiseSymmetricState struct {
	cipher noiseCipherState
	ck     [32]byte
	h      [32]byte
}

func newNoiseSymmetricState(protoName string) *noiseSymmetricState {
	var ss noiseSymmetricState
	if len(protoName) <= 32 {
		copy(ss.h[:], protoName)
	} else {
		ss.h = sha256.Sum256([]byte(protoName))
	}
	ss.ck = ss.h
	return &ss
}

func (ss *noiseSymmetricState) mixHash(data []byte) {
	hasher := sha256.New()
	hasher.Write(ss.h[:])
	hasher.Write(data)
	copy(ss.h[:], hasher.Sum(nil))
}

func (ss *noiseSymmetricState) mixKey(ikm []byte) error {
	ck, tempK := noiseHKDF2(ss.ck, ikm)
	ss.ck = ck
	return ss.cipher.initializeKey(tempK)
}

func (ss *noiseSymmetricState) encryptAndHash(plaintext []byte) []byte {
	ct := ss.cipher.encryptWithAd(ss.h[:], plaintext)
	ss.mixHash(ct)
	return ct
}

func (ss *noiseSymmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := ss.cipher.decryptWithAd(ss.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	ss.mixHash(ciphertext)
	return pt, nil
}

func (ss *noiseSymmetricState) split() (*noiseCipherState, *noiseCipherState, error) {
	k1, k2 := noiseHKDF2(ss.ck, nil)
	c1 := &noiseCipherState{}
	c2 := &noiseCipherState{}
	if err := c1.initializeKey(k1); err != nil {
		return nil, nil, err
	}
	if err := c2.initializeKey(k2); err != nil {
		return nil, nil, err
	}
	return c1, c2, nil
}

// NoiseXXInitiator drives the Noise_XX_25519_AESGCM_SHA256 initiator handshake.
type NoiseXXInitiator struct {
	ss *noiseSymmetricState
	s  *ecdh.PrivateKey
	e  *ecdh.PrivateKey
	re *ecdh.PublicKey
	rs *ecdh.PublicKey
}

func NewNoiseXXInitiator(staticKey *ecdh.PrivateKey) (*NoiseXXInitiator, error) {
	if staticKey == nil {
		var err error
		staticKey, err = ecdh.X25519().GenerateKey(crand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate static x25519 key: %w", err)
		}
	}
	ss := newNoiseSymmetricState(noiseProtocolName)
	ss.mixHash(nil) // empty prologue
	return &NoiseXXInitiator{
		ss: ss,
		s:  staticKey,
	}, nil
}

func (n *NoiseXXInitiator) WriteMessage1(payload []byte) ([]byte, error) {
	eph, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral x25519 key: %w", err)
	}
	n.e = eph
	pub := eph.PublicKey().Bytes()
	n.ss.mixHash(pub)
	encPayload := n.ss.encryptAndHash(payload)
	out := make([]byte, 0, len(pub)+len(encPayload))
	out = append(out, pub...)
	out = append(out, encPayload...)
	return out, nil
}

func (n *NoiseXXInitiator) ReadMessage2(msg []byte) ([]byte, error) {
	if n.e == nil {
		return nil, errors.New("noise msg2 called before msg1")
	}
	if len(msg) < 32+48 {
		return nil, fmt.Errorf("noise msg2 too short: %d bytes", len(msg))
	}
	re, err := ecdh.X25519().NewPublicKey(msg[:32])
	if err != nil {
		return nil, fmt.Errorf("invalid remote ephemeral key: %w", err)
	}
	n.re = re
	n.ss.mixHash(msg[:32])
	ee, err := n.e.ECDH(re)
	if err != nil {
		return nil, fmt.Errorf("ecdh ee: %w", err)
	}
	if err := n.ss.mixKey(ee); err != nil {
		return nil, err
	}
	rsBytes, err := n.ss.decryptAndHash(msg[32 : 32+48])
	if err != nil {
		return nil, fmt.Errorf("decrypt server static key: %w", err)
	}
	rs, err := ecdh.X25519().NewPublicKey(rsBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid remote static key: %w", err)
	}
	n.rs = rs
	es, err := n.e.ECDH(rs)
	if err != nil {
		return nil, fmt.Errorf("ecdh es: %w", err)
	}
	if err := n.ss.mixKey(es); err != nil {
		return nil, err
	}
	payload, err := n.ss.decryptAndHash(msg[32+48:])
	if err != nil {
		return nil, fmt.Errorf("decrypt msg2 payload: %w", err)
	}
	return payload, nil
}

func (n *NoiseXXInitiator) WriteMessage3(payload []byte) ([]byte, *noiseCipherState, *noiseCipherState, error) {
	if n.re == nil || n.rs == nil {
		return nil, nil, nil, errors.New("noise msg3 called before msg2")
	}
	encS := n.ss.encryptAndHash(n.s.PublicKey().Bytes())
	se, err := n.s.ECDH(n.re)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ecdh se: %w", err)
	}
	if err := n.ss.mixKey(se); err != nil {
		return nil, nil, nil, err
	}
	encPayload := n.ss.encryptAndHash(payload)
	msg := make([]byte, 0, len(encS)+len(encPayload))
	msg = append(msg, encS...)
	msg = append(msg, encPayload...)

	sendCipher, recvCipher, err := n.ss.split()
	if err != nil {
		return nil, nil, nil, err
	}
	return msg, sendCipher, recvCipher, nil
}

// --- Minimal Protobuf Wire Codec for TigonNoise ---

type NoiseHeader struct {
	Name  string
	Value string
}

type NoiseHTTPRequest struct {
	Method    string
	Path      string
	Headers   []NoiseHeader
	Body      []byte
	EndStream bool
}

type NoiseHTTPResponse struct {
	StatusCode uint32
	Headers    []NoiseHeader
	Body       []byte
	EndStream  bool
}

type NoiseDataFrame struct {
	Data      []byte
	EndStream bool
}

type NoiseResetFrame struct {
	ErrorCode uint64
	Reason    string
}

type NoiseFrameKind uint8

const (
	NoiseFrameKindUnknown NoiseFrameKind = iota
	NoiseFrameKindHTTPRequest
	NoiseFrameKindHTTPResponse
	NoiseFrameKindData
	NoiseFrameKindReset
)

type NoiseFrame struct {
	StreamID     uint64
	Kind         NoiseFrameKind
	HTTPRequest  *NoiseHTTPRequest
	HTTPResponse *NoiseHTTPResponse
	Data         *NoiseDataFrame
	Reset        *NoiseResetFrame
}

type NoiseEnvelope struct {
	FrameBytes []byte
}

type NoiseChunk struct {
	MessageID   uint64
	ChunkIndex  uint32
	TotalChunks uint32
	Payload     []byte
}

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendTag(b []byte, field uint64, wireType uint8) []byte {
	return appendVarint(b, (field<<3)|uint64(wireType))
}

func appendBytesField(b []byte, field uint64, v []byte) []byte {
	b = appendTag(b, field, 2)
	b = appendVarint(b, uint64(len(v)))
	return append(b, v...)
}

func appendStringField(b []byte, field uint64, s string) []byte {
	b = appendTag(b, field, 2)
	b = appendVarint(b, uint64(len(s)))
	return append(b, s...)
}

func appendVarintField(b []byte, field uint64, v uint64) []byte {
	b = appendTag(b, field, 0)
	return appendVarint(b, v)
}

func consumeVarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b) && i < noiseMaxProtoVarint; i++ {
		c := b[i]
		v |= uint64(c&0x7F) << (7 * i)
		if c < 0x80 {
			return v, i + 1, nil
		}
	}
	if len(b) < noiseMaxProtoVarint {
		return 0, 0, io.ErrUnexpectedEOF
	}
	return 0, 0, errors.New("proto varint overflow")
}

func skipField(b []byte, wireType uint8) (int, error) {
	switch wireType {
	case 0:
		_, n, err := consumeVarint(b)
		return n, err
	case 1:
		if len(b) < 8 {
			return 0, io.ErrUnexpectedEOF
		}
		return 8, nil
	case 2:
		l, n, err := consumeVarint(b)
		if err != nil {
			return 0, err
		}
		if uint64(len(b)-n) < l {
			return 0, io.ErrUnexpectedEOF
		}
		return n + int(l), nil
	case 5:
		if len(b) < 4 {
			return 0, io.ErrUnexpectedEOF
		}
		return 4, nil
	default:
		return 0, fmt.Errorf("unsupported proto wire type %d", wireType)
	}
}

func consumeBytes(b []byte) ([]byte, int, error) {
	l, n, err := consumeVarint(b)
	if err != nil {
		return nil, 0, err
	}
	if uint64(len(b)-n) < l {
		return nil, 0, io.ErrUnexpectedEOF
	}
	out := make([]byte, int(l))
	copy(out, b[n:n+int(l)])
	return out, n + int(l), nil
}

func MarshalNoiseHeader(h NoiseHeader) []byte {
	var b []byte
	b = appendStringField(b, 1, h.Name)
	b = appendStringField(b, 2, h.Value)
	return b
}

func UnmarshalNoiseHeader(b []byte) (NoiseHeader, error) {
	var h NoiseHeader
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return h, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt != 2 {
				return h, fmt.Errorf("header.name bad wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return h, err
			}
			h.Name = string(v)
			b = b[m:]
		case 2:
			if wt != 2 {
				return h, fmt.Errorf("header.value bad wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return h, err
			}
			h.Value = string(v)
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return h, err
			}
			b = b[m:]
		}
	}
	return h, nil
}

func MarshalNoiseHTTPRequest(r *NoiseHTTPRequest) []byte {
	var b []byte
	b = appendStringField(b, 1, r.Method)
	b = appendStringField(b, 2, r.Path)
	for _, h := range r.Headers {
		b = appendBytesField(b, 3, MarshalNoiseHeader(h))
	}
	if len(r.Body) > 0 {
		b = appendBytesField(b, 4, r.Body)
	}
	var endVal uint64
	if r.EndStream {
		endVal = 1
	}
	b = appendVarintField(b, 5, endVal)
	return b
}

func UnmarshalNoiseHTTPRequest(b []byte) (*NoiseHTTPRequest, error) {
	r := &NoiseHTTPRequest{}
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt != 2 {
				return nil, fmt.Errorf("req.method wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			r.Method = string(v)
			b = b[m:]
		case 2:
			if wt != 2 {
				return nil, fmt.Errorf("req.path wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			r.Path = string(v)
			b = b[m:]
		case 3:
			if wt != 2 {
				return nil, fmt.Errorf("req.headers wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			hdr, err := UnmarshalNoiseHeader(v)
			if err != nil {
				return nil, err
			}
			r.Headers = append(r.Headers, hdr)
			b = b[m:]
		case 4:
			if wt != 2 {
				return nil, fmt.Errorf("req.body wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			r.Body = v
			b = b[m:]
		case 5:
			if wt != 0 {
				return nil, fmt.Errorf("req.end_stream wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			r.EndStream = v != 0
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return r, nil
}

func MarshalNoiseHTTPResponse(r *NoiseHTTPResponse) []byte {
	var b []byte
	b = appendVarintField(b, 1, uint64(r.StatusCode))
	for _, h := range r.Headers {
		b = appendBytesField(b, 2, MarshalNoiseHeader(h))
	}
	if len(r.Body) > 0 {
		b = appendBytesField(b, 3, r.Body)
	}
	var endVal uint64
	if r.EndStream {
		endVal = 1
	}
	b = appendVarintField(b, 4, endVal)
	return b
}

func UnmarshalNoiseHTTPResponse(b []byte) (*NoiseHTTPResponse, error) {
	r := &NoiseHTTPResponse{}
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt != 0 {
				return nil, fmt.Errorf("resp.status wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			r.StatusCode = uint32(v)
			b = b[m:]
		case 2:
			if wt != 2 {
				return nil, fmt.Errorf("resp.headers wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			hdr, err := UnmarshalNoiseHeader(v)
			if err != nil {
				return nil, err
			}
			r.Headers = append(r.Headers, hdr)
			b = b[m:]
		case 3:
			if wt != 2 {
				return nil, fmt.Errorf("resp.body wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			r.Body = v
			b = b[m:]
		case 4:
			if wt != 0 {
				return nil, fmt.Errorf("resp.end_stream wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			r.EndStream = v != 0
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return r, nil
}

func MarshalNoiseDataFrame(d *NoiseDataFrame) []byte {
	var b []byte
	b = appendBytesField(b, 1, d.Data)
	var endVal uint64
	if d.EndStream {
		endVal = 1
	}
	b = appendVarintField(b, 2, endVal)
	return b
}

func UnmarshalNoiseDataFrame(b []byte) (*NoiseDataFrame, error) {
	d := &NoiseDataFrame{}
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt != 2 {
				return nil, fmt.Errorf("data.data wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			d.Data = v
			b = b[m:]
		case 2:
			if wt != 0 {
				return nil, fmt.Errorf("data.end_stream wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			d.EndStream = v != 0
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return d, nil
}

func MarshalNoiseResetFrame(r *NoiseResetFrame) []byte {
	var b []byte
	b = appendVarintField(b, 1, r.ErrorCode)
	if r.Reason != "" {
		b = appendStringField(b, 2, r.Reason)
	}
	return b
}

func UnmarshalNoiseResetFrame(b []byte) (*NoiseResetFrame, error) {
	r := &NoiseResetFrame{}
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt != 0 {
				return nil, fmt.Errorf("reset.error_code wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			r.ErrorCode = v
			b = b[m:]
		case 2:
			if wt != 2 {
				return nil, fmt.Errorf("reset.reason wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			r.Reason = string(v)
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return r, nil
}

func MarshalNoiseFrame(f *NoiseFrame) ([]byte, error) {
	var b []byte
	b = appendVarintField(b, 1, f.StreamID)
	switch f.Kind {
	case NoiseFrameKindHTTPRequest:
		if f.HTTPRequest == nil {
			return nil, errors.New("nil HTTPRequest")
		}
		b = appendBytesField(b, 2, MarshalNoiseHTTPRequest(f.HTTPRequest))
	case NoiseFrameKindHTTPResponse:
		if f.HTTPResponse == nil {
			return nil, errors.New("nil HTTPResponse")
		}
		b = appendBytesField(b, 3, MarshalNoiseHTTPResponse(f.HTTPResponse))
	case NoiseFrameKindData:
		if f.Data == nil {
			return nil, errors.New("nil Data")
		}
		b = appendBytesField(b, 4, MarshalNoiseDataFrame(f.Data))
	case NoiseFrameKindReset:
		if f.Reset == nil {
			return nil, errors.New("nil Reset")
		}
		b = appendBytesField(b, 5, MarshalNoiseResetFrame(f.Reset))
	default:
		return nil, fmt.Errorf("unknown frame kind %d", f.Kind)
	}
	return b, nil
}

func UnmarshalNoiseFrame(b []byte) (*NoiseFrame, error) {
	f := &NoiseFrame{}
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt != 0 {
				return nil, fmt.Errorf("frame.stream_id wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return nil, err
			}
			f.StreamID = v
			b = b[m:]
		case 2:
			if wt != 2 {
				return nil, fmt.Errorf("frame.http_request wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			req, err := UnmarshalNoiseHTTPRequest(v)
			if err != nil {
				return nil, err
			}
			f.Kind = NoiseFrameKindHTTPRequest
			f.HTTPRequest = req
			b = b[m:]
		case 3:
			if wt != 2 {
				return nil, fmt.Errorf("frame.http_response wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			resp, err := UnmarshalNoiseHTTPResponse(v)
			if err != nil {
				return nil, err
			}
			f.Kind = NoiseFrameKindHTTPResponse
			f.HTTPResponse = resp
			b = b[m:]
		case 4:
			if wt != 2 {
				return nil, fmt.Errorf("frame.data wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			df, err := UnmarshalNoiseDataFrame(v)
			if err != nil {
				return nil, err
			}
			f.Kind = NoiseFrameKindData
			f.Data = df
			b = b[m:]
		case 5:
			if wt != 2 {
				return nil, fmt.Errorf("frame.reset wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			rf, err := UnmarshalNoiseResetFrame(v)
			if err != nil {
				return nil, err
			}
			f.Kind = NoiseFrameKindReset
			f.Reset = rf
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	return f, nil
}

func MarshalNoiseEnvelope(frameBytes []byte) []byte {
	return appendBytesField(nil, 1, frameBytes)
}

func MarshalNoiseRequestEnvelope(service uint32, frameBytes []byte) []byte {
	var b []byte
	if service != 0 {
		b = appendVarintField(b, 1, uint64(service))
	}
	b = appendBytesField(b, 2, frameBytes)
	return b
}

func UnmarshalNoiseEnvelope(b []byte) ([]byte, error) {
	var frameBytes []byte
	var payloadBytes []byte
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt == 2 {
				v, m, err := consumeBytes(b)
				if err != nil {
					return nil, err
				}
				frameBytes = v
				b = b[m:]
			} else if wt == 0 {
				// Client→Server NoiseRequestEnvelope uses field 1 (varint) for service.
				m, err := skipField(b, wt)
				if err != nil {
					return nil, err
				}
				b = b[m:]
			} else {
				return nil, fmt.Errorf("envelope.frame wt=%d", wt)
			}
		case 2:
			if wt != 2 {
				return nil, fmt.Errorf("envelope.payload wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return nil, err
			}
			payloadBytes = v
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return nil, err
			}
			b = b[m:]
		}
	}
	if len(frameBytes) > 0 {
		return frameBytes, nil
	}
	return payloadBytes, nil
}

func MarshalNoiseChunk(c NoiseChunk) []byte {
	var b []byte
	b = appendVarintField(b, 1, c.MessageID)
	b = appendVarintField(b, 2, uint64(c.ChunkIndex))
	b = appendVarintField(b, 3, uint64(c.TotalChunks))
	b = appendBytesField(b, 4, c.Payload)
	return b
}

func UnmarshalNoiseChunk(b []byte) (NoiseChunk, error) {
	var c NoiseChunk
	for len(b) > 0 {
		tag, n, err := consumeVarint(b)
		if err != nil {
			return c, err
		}
		b = b[n:]
		field, wt := tag>>3, uint8(tag&7)
		switch field {
		case 1:
			if wt != 0 {
				return c, fmt.Errorf("chunk.message_id wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return c, err
			}
			c.MessageID = v
			b = b[m:]
		case 2:
			if wt != 0 {
				return c, fmt.Errorf("chunk.chunk_index wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return c, err
			}
			c.ChunkIndex = uint32(v)
			b = b[m:]
		case 3:
			if wt != 0 {
				return c, fmt.Errorf("chunk.total_chunks wt=%d", wt)
			}
			v, m, err := consumeVarint(b)
			if err != nil {
				return c, err
			}
			c.TotalChunks = uint32(v)
			b = b[m:]
		case 4:
			if wt != 2 {
				return c, fmt.Errorf("chunk.payload wt=%d", wt)
			}
			v, m, err := consumeBytes(b)
			if err != nil {
				return c, err
			}
			c.Payload = v
			b = b[m:]
		default:
			m, err := skipField(b, wt)
			if err != nil {
				return c, err
			}
			b = b[m:]
		}
	}
	return c, nil
}

// --- VM Resolution & Wake ---

type VMInfo struct {
	VMID             string         `json:"vm_id"`
	WSURL            string         `json:"vm_ws_url"`
	AuthToken        string         `json:"-"`
	NotaryToken      string         `json:"-"`
	NotaryTokenExpTS int64          `json:"notary_token_expiration_ts,omitempty"`
	IngressKind      int            `json:"vm_ingress_kind,omitempty"`
	VMType           string         `json:"vm_type"`
	VMState          string         `json:"vm_state"`
	Raw              map[string]any `json:"-"`
}

func extractVMInfoFromList(vms map[string]any) *VMInfo {
	if vms == nil {
		return nil
	}
	var list []any
	for _, k := range []string{"vm_list", "vms", "items", "data"} {
		if arr, ok := vms[k].([]any); ok && len(arr) > 0 {
			list = arr
			break
		}
	}
	if len(list) == 0 {
		return nil
	}
	var chosen map[string]any
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if chosen == nil {
			chosen = m
		}
		if def, _ := m["default"].(bool); def {
			chosen = m
			break
		}
	}
	if chosen == nil {
		return nil
	}
	notaryTok := ""
	if ntMap, ok := chosen["vm_notary_tokens"].(map[string]any); ok {
		notaryTok = strings.TrimSpace(strVal(ntMap["/v1/noise"]))
	}
	var notaryExp int64
	if f, ok := chosen["notary_token_expiration_ts"].(float64); ok {
		notaryExp = int64(f)
	}
	var ingressKind int
	if f, ok := chosen["vm_ingress_kind"].(float64); ok {
		ingressKind = int(f)
	}
	return &VMInfo{
		VMID:             strings.TrimSpace(strVal(chosen["vm_id"])),
		WSURL:            strings.TrimSpace(strVal(chosen["vm_ws_url"])),
		AuthToken:        strings.TrimSpace(strVal(chosen["vm_auth_token"])),
		NotaryToken:      notaryTok,
		NotaryTokenExpTS: notaryExp,
		IngressKind:      ingressKind,
		VMType:           strings.TrimSpace(strVal(chosen["vm_type"])),
		VMState:          strings.TrimSpace(strVal(chosen["vm_state"])),
		Raw:              chosen,
	}
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

var windowsWakeSettleWait = 2 * time.Second

func ResolveAndWakeVM(ctx context.Context, mc *StefiMobileClient) (*VMInfo, error) {
	return ResolveAndWakeVMWithCached(ctx, mc, nil)
}

// probeCheckpointDeadFast queries /hatch/checkpoint/status once and returns an explicit
// checkpointRequired error when the account is already blocked/dead on Meta's control plane.
// Transient/network errors return nil so normal polling/retry can proceed.
func probeCheckpointDeadFast(mc *StefiMobileClient) error {
	if mc == nil {
		return nil
	}
	cpMap, cpErr := mc.CheckpointStatus()
	if cpErr != nil {
		if me, ok := cpErr.(*MuseError); ok {
			if IsDeadAgeError(me.ErrorType) || IsDeadAgeError(me.Message) {
				return fmt.Errorf("checkpointRequired: age_verification (%s)", strings.TrimSpace(me.Message))
			}
			if me.StatusCode == 403 || IsDeadCheckpointError(me.ErrorType) || IsDeadCheckpointError(me.Message) {
				msg := strings.TrimSpace(me.Message)
				if msg == "" {
					msg = strings.TrimSpace(me.ErrorType)
				}
				return fmt.Errorf("checkpointRequired: %s", msg)
			}
		}
		return nil
	}
	if len(cpMap) > 0 {
		if cpHit, cpNote := IsCheckpointed(cpMap); cpHit {
			return fmt.Errorf("checkpointRequired: %s", strings.TrimSpace(cpNote))
		}
		if chk, rsn, ageReq := detectMobileDeadSignals(cpMap, nil, nil); ageReq {
			return fmt.Errorf("checkpointRequired: age_verification (%s)", strings.TrimSpace(rsn))
		} else if chk == "checkpointRequired" {
			return fmt.Errorf("checkpointRequired: %s", strings.TrimSpace(rsn))
		}
	}
	return nil
}

// ResolveAndWakeVMWithCached reuses an already fetched /fetch_vms payload when supplied,
// avoiding duplicate FetchVMs roundtrips during returning-client Node keepalive.
func ResolveAndWakeVMWithCached(ctx context.Context, mc *StefiMobileClient, preVMs map[string]any) (*VMInfo, error) {
	if mc == nil {
		return nil, errors.New("nil StefiMobileClient")
	}
	vms := preVMs
	if len(vms) == 0 {
		var err error
		vms, err = mc.FetchVMs()
		if err != nil {
			return nil, fmt.Errorf("fetch_vms: %w", err)
		}
	}
	info := extractVMInfoFromList(vms)
	if info == nil || info.VMID == "" {
		leased, lErr := mc.LeaseVM()
		if lErr != nil {
			return nil, fmt.Errorf("fetch_vms returned no vm_id (lease_vm: %v)", lErr)
		}
		if extractVMID(leased) != "" {
			if vms2, fErr := mc.FetchVMs(); fErr == nil && len(vms2) > 0 {
				info = extractVMInfoFromList(vms2)
			}
			if info == nil || info.VMID == "" {
				info = extractVMInfoFromList(leased)
			}
		}
		if info == nil || info.VMID == "" {
			return nil, errors.New("fetch_vms returned no vm_id")
		}
	}
	if !strings.EqualFold(info.VMState, "RUNNING") {
		stUp := strings.ToUpper(strings.TrimSpace(info.VMState))
		alreadyStarting := stUp == "STARTING" || stUp == "WAKING" || stUp == "PROVISIONING" || stUp == "RESUMING"
		wakeGot409 := false
		if !alreadyStarting {
			if _, wErr := mc.WakeVM(info.VMID); wErr != nil {
				// HTTP 409 means the VM is already waking/transitioning — poll FetchVMs until RUNNING instead of aborting or fast-returning.
				if !strings.Contains(wErr.Error(), "409") {
					return nil, fmt.Errorf("vm/wake %s: %w", info.VMID, wErr)
				}
				wakeGot409 = true
				// Fast-fail immediately if the account is already in checkpointRequired instead of polling 40s.
				if cpDeadErr := probeCheckpointDeadFast(mc); cpDeadErr != nil {
					return nil, fmt.Errorf("vm/wake %s: %w", info.VMID, cpDeadErr)
				}
			}
		}
		if !alreadyStarting && !wakeGot409 && strings.EqualFold(mc.Platform, ClientModeWindows) && info.WSURL != "" && info.AuthToken != "" && info.NotaryToken != "" {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(windowsWakeSettleWait):
			}
			if vms2, err2 := mc.FetchVMs(); err2 == nil {
				if inf2 := extractVMInfoFromList(vms2); inf2 != nil && inf2.WSURL != "" && inf2.AuthToken != "" {
					if inf2.NotaryToken == "" {
						inf2.NotaryToken = info.NotaryToken
					}
					if inf2.NotaryTokenExpTS == 0 {
						inf2.NotaryTokenExpTS = info.NotaryTokenExpTS
					}
					info = inf2
				}
			}
		} else {
			deadline := time.Now().Add(40 * time.Second)
			for time.Now().Before(deadline) {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(2 * time.Second):
				}
				vms2, err2 := mc.FetchVMs()
				if err2 != nil {
					continue
				}
				if inf2 := extractVMInfoFromList(vms2); inf2 != nil {
					info = inf2
					if strings.EqualFold(info.VMState, "RUNNING") && info.WSURL != "" && info.AuthToken != "" {
						break
					}
				}
			}
		}
	}
	if info.WSURL == "" || info.AuthToken == "" {
		return nil, fmt.Errorf("vm %s missing ws_url or auth_token (state=%s)", info.VMID, info.VMState)
	}
	return info, nil
}

// --- NoiseGatewayClient ---

type chunkAssembly struct {
	total uint32
	parts [][]byte
	seen  uint32
}

type NoiseGatewayClient struct {
	ws             *websocket.Conn
	closeProxy     func()
	writeMu        sync.Mutex
	sendCipher     *noiseCipherState
	recvCipher     *noiseCipherState
	nextMsgID      atomic.Uint64
	nextStream     atomic.Uint64
	defaultService atomic.Uint32
	msg2Payload    []byte

	streamsMu sync.Mutex
	streams   map[uint64]chan *NoiseFrame
	stream0   []*NoiseFrame
	readErr   error
	closedCh  chan struct{}
	closeOnce sync.Once
}

func (c *NoiseGatewayClient) SetService(svc uint32) {
	c.defaultService.Store(svc)
}

func (c *NoiseGatewayClient) IsClosed() bool {
	if c == nil || c.closedCh == nil {
		return true
	}
	select {
	case <-c.closedCh:
		return true
	default:
		return false
	}
}

const noiseIngressHost = "hatch.metaaivm.com"

func BuildNoiseWSSURL(vmWSURL string) (string, string, error) {
	return buildNoiseWSSURLWithAuth(vmWSURL, "", "")
}

// NoiseDialOptions configures a WebSocket Noise gateway dial (matching live Windows 6.36.100.0 params).
type NoiseDialOptions struct {
	VMWSURL         string
	VMID            string
	VMAuthToken     string
	NotaryToken     string
	AppID           string
	AppVersion      string
	RequestID       string
	UserAgent       string
	Origin          string
	AcceptLanguage      string
	AcceptEncoding      string
	WebSocketExtensions string
	HeaderOrder         []string
	NoCache             bool
	TLSProfile          string
	ProxyURI        string
	OmitSubprotocol bool
	OmitUserAgent   bool
	// NetDialContext optionally reuses an already-open tunnel (e.g. ClientBundle.RawDialContext)
	// so cold VM startup dials a single SSTP/OVPN tunnel instead of two.
	NetDialContext func(context.Context, string, string) (net.Conn, error)
}

func buildNoiseWSSURLWithAuth(vmWSURL, vmID, vmAuthToken string) (string, string, error) {
	return buildNoiseWSSURLWithOptions(NoiseDialOptions{
		VMWSURL:     vmWSURL,
		VMID:        vmID,
		VMAuthToken: vmAuthToken,
	})
}

func buildNoiseWSSURLWithOptions(opts NoiseDialOptions) (string, string, error) {
	raw := strings.TrimSpace(opts.VMWSURL)
	if raw == "" {
		return "", "", errors.New("empty vm_ws_url")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("parse vm_ws_url: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
	default:
		return "", "", fmt.Errorf("unsupported gateway scheme: %s", u.Scheme)
	}
	q := u.Query()
	origHost := strings.ToLower(u.Hostname())
	port := u.Port()
	resolvedVMID := strings.TrimSpace(opts.VMID)
	// Per-VM subdomains (*.metaaivm.com) are not published in public DNS (NXDOMAIN);
	// HatchApp routes them through hatch.metaaivm.com/v1/noise?vm_id=<id>&auth_token=<tok>&notary_token=...&app_id=...&app_version=...&request_id=...
	if strings.HasSuffix(origHost, ".metaaivm.com") && origHost != noiseIngressHost && !strings.HasSuffix(origHost, ".test-only.metaaivm.com") {
		sub := strings.TrimSuffix(origHost, ".metaaivm.com")
		if resolvedVMID == "" && sub != "" && !strings.Contains(sub, ".") {
			resolvedVMID = sub
		}
		if port != "" {
			u.Host = noiseIngressHost + ":" + port
		} else {
			u.Host = noiseIngressHost
		}
	}
	u.Path = "/v1/noise"
	u.Fragment = ""
	if resolvedVMID != "" && q.Get("vm_id") == "" {
		q.Set("vm_id", resolvedVMID)
	}
	if tok := strings.TrimSpace(opts.VMAuthToken); tok != "" && q.Get("auth_token") == "" {
		q.Set("auth_token", tok)
	}
	if nt := strings.TrimSpace(opts.NotaryToken); nt != "" && q.Get("notary_token") == "" {
		q.Set("notary_token", nt)
	}
	if aid := strings.TrimSpace(opts.AppID); aid != "" && q.Get("app_id") == "" {
		q.Set("app_id", aid)
	}
	if ver := strings.TrimSpace(opts.AppVersion); ver != "" && q.Get("app_version") == "" {
		q.Set("app_version", ver)
	}
	if rid := strings.TrimSpace(opts.RequestID); rid != "" && q.Get("request_id") == "" {
		q.Set("request_id", rid)
	}
	// Preserve exact query param order observed on live Windows 6.36.100.0 capture (#38).
	orderedKeys := []string{"vm_id", "auth_token", "notary_token", "app_id", "app_version", "request_id"}
	used := map[string]bool{}
	parts := make([]string, 0, len(q))
	for _, k := range orderedKeys {
		if vals, ok := q[k]; ok {
			used[k] = true
			ek := url.QueryEscape(k)
			for _, v := range vals {
				parts = append(parts, ek+"="+url.QueryEscape(v))
			}
		}
	}
	var extras []string
	for k := range q {
		if !used[k] {
			extras = append(extras, k)
		}
	}
	sort.Strings(extras)
	for _, k := range extras {
		ek := url.QueryEscape(k)
		for _, v := range q[k] {
			parts = append(parts, ek+"="+url.QueryEscape(v))
		}
	}
	u.RawQuery = strings.Join(parts, "&")
	return u.String(), u.Hostname(), nil
}

// BuildNoiseDialOptions builds platform-aligned NoiseDialOptions (Windows 6.36.100.0 capture #38 / iOS).
func BuildNoiseDialOptions(mc *StefiMobileClient, vm *VMInfo, proxyURI string) NoiseDialOptions {
	opts := NoiseDialOptions{
		ProxyURI: proxyURI,
	}
	if vm != nil {
		opts.VMWSURL = vm.WSURL
		opts.VMID = vm.VMID
		opts.VMAuthToken = vm.AuthToken
		opts.NotaryToken = vm.NotaryToken
	}
	if mc != nil {
		if mc.Bundle != nil {
			opts.NetDialContext = mc.Bundle.RawDialContext()
		}
		opts.UserAgent = mc.UserAgent
		if strings.EqualFold(mc.Platform, ClientModeWindows) {
			opts.AppID = GatewayNodeAppID
			opts.AppVersion = WindowsBuildVersion
			opts.RequestID = uuid.NewString()
			opts.OmitSubprotocol = true
			opts.OmitUserAgent = true
			opts.TLSProfile = "win_schannel"
			opts.HeaderOrder = []string{
				"host",
				"connection",
				"upgrade",
				"sec-websocket-key",
				"sec-websocket-version",
			}
		} else if strings.EqualFold(mc.Platform, ClientModeIOS) {
			opts.AppID = IOSAppID
			opts.AppVersion = IOSAppVersion
			opts.RequestID = uuid.NewString()
			if prof := strings.TrimSpace(mc.Profile); prof != "" {
				opts.TLSProfile = prof
			} else {
				opts.TLSProfile = "safari260_ios"
			}
		}
	}
	return opts
}

// BuildWindowsEmbedNoiseDialOptions builds WebView2 Embed Noise WebSocket dial options
// matching official Windows 7.16.0.0 SESSION #64 / #67.
func BuildWindowsEmbedNoiseDialOptions(mc *StefiMobileClient, vm *VMInfo, proxyURI string) NoiseDialOptions {
	opts := BuildNoiseDialOptions(mc, vm, proxyURI)
	opts.AppID = GatewayNodeAppID
	opts.AppVersion = WindowsBuildVersion
	opts.RequestID = uuid.NewString()
	opts.OmitSubprotocol = true
	opts.OmitUserAgent = false
	opts.UserAgent = WindowsWebViewUA
	opts.Origin = BaseURL
	opts.NoCache = true
	opts.TLSProfile = "chrome_154"
	opts.AcceptEncoding = "gzip, deflate, br, zstd"
	opts.WebSocketExtensions = "permessage-deflate; client_max_window_bits"
	opts.HeaderOrder = []string{
		"host",
		"connection",
		"pragma",
		"cache-control",
		"user-agent",
		"upgrade",
		"origin",
		"sec-websocket-version",
		"accept-encoding",
		"accept-language",
		"sec-websocket-key",
		"sec-websocket-extensions",
	}
	if mc != nil && strings.TrimSpace(mc.AcceptLanguage) != "" {
		opts.AcceptLanguage = strings.TrimSpace(mc.AcceptLanguage)
	} else {
		opts.AcceptLanguage = "en-US,en;q=0.9"
	}
	return opts
}

func redactNoiseURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "<invalid-url>"
	}
	q := u.Query()
	if q.Has("auth_token") {
		q.Set("auth_token", "<redacted>")
	}
	if q.Has("notary_token") {
		q.Set("notary_token", "<redacted>")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func DialNoiseGateway(ctx context.Context, vmWSURL, vmAuthToken, userAgent, proxyURI string) (*NoiseGatewayClient, error) {
	return DialNoiseGatewayWithOptions(ctx, NoiseDialOptions{
		VMWSURL:     vmWSURL,
		VMAuthToken: vmAuthToken,
		UserAgent:   userAgent,
		ProxyURI:    proxyURI,
	})
}

func summarizeNoiseHTTPErrorBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if strings.Contains(low, "<!doctype html") || strings.Contains(low, "<html") {
		if ti := strings.Index(low, "<title"); ti >= 0 {
			rest := s[ti:]
			if gt := strings.IndexByte(rest, '>'); gt >= 0 {
				rest = rest[gt+1:]
				if et := strings.Index(strings.ToLower(rest), "</title>"); et >= 0 {
					title := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(rest[:et], "\n", " "), "\r", " "))
					if title != "" {
						if len(title) > 80 {
							title = title[:80]
						}
						return "HTML: " + title
					}
				}
			}
		}
		return "HTML error page"
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

func DialNoiseGatewayWithOptions(ctx context.Context, opts NoiseDialOptions) (*NoiseGatewayClient, error) {
	targetURL, host, err := buildNoiseWSSURLWithOptions(opts)
	if err != nil {
		return nil, err
	}
	safeTargetURL := redactNoiseURL(targetURL)
	var (
		dialFn     func(context.Context, string, string) (net.Conn, error)
		closeProxy func()
	)
	if opts.NetDialContext != nil {
		dialFn = opts.NetDialContext
		closeProxy = func() {}
	} else {
		dialFn, closeProxy, err = mproxy.NewRawDialer(ctx, opts.ProxyURI)
		if err != nil {
			return nil, fmt.Errorf("dial proxy: %w", err)
		}
	}

	dialer := websocket.Dialer{
		NetDialContext: dialFn,
		TLSClientConfig: &utls.Config{
			ServerName: host,
			NextProtos: []string{"http/1.1"},
		},
		HandshakeTimeout: 25 * time.Second,
	}
	if strings.HasPrefix(strings.ToLower(targetURL), "wss://") && strings.TrimSpace(opts.TLSProfile) != "" {
		tlsProf := strings.TrimSpace(opts.TLSProfile)
		dialer.NetDialTLSContext = func(dCtx context.Context, network, addr string) (net.Conn, error) {
			rawConn, dErr := dialFn(dCtx, network, addr)
			if dErr != nil {
				return nil, dErr
			}
			tlsConn, tErr := mproxy.DialUTLS(dCtx, rawConn, host, tlsProf, []string{"http/1.1"})
			if tErr != nil {
				_ = rawConn.Close()
				return nil, tErr
			}
			return tlsConn, nil
		}
	}
	if !opts.OmitSubprotocol {
		dialer.Subprotocols = []string{noiseSubprotocol}
	}
	hdrs := fhttp.Header{}
	// Only attach Authorization header if auth_token is not already passed via query string
	// (hatch.metaaivm.com routes via vm_id + auth_token query params).
	if strings.TrimSpace(opts.VMAuthToken) != "" && !strings.Contains(targetURL, "auth_token=") {
		hdrs.Set("Authorization", "Bearer "+strings.TrimSpace(opts.VMAuthToken))
	}
	if opts.OmitUserAgent {
		// Suppress fhttp.Request.Write's default "User-Agent: Go-http-client/1.1"
		// so Windows native #61 matches official 5-header Upgrade verbatim.
		hdrs["User-Agent"] = []string{""}
	} else if strings.TrimSpace(opts.UserAgent) != "" {
		hdrs.Set("User-Agent", strings.TrimSpace(opts.UserAgent))
	}
	if opts.NoCache {
		hdrs.Set("Pragma", "no-cache")
		hdrs.Set("Cache-Control", "no-cache")
	}
	if strings.TrimSpace(opts.Origin) != "" {
		hdrs.Set("Origin", strings.TrimSpace(opts.Origin))
	}
	if strings.TrimSpace(opts.AcceptEncoding) != "" {
		hdrs.Set("Accept-Encoding", strings.TrimSpace(opts.AcceptEncoding))
	}
	if strings.TrimSpace(opts.AcceptLanguage) != "" {
		hdrs.Set("Accept-Language", strings.TrimSpace(opts.AcceptLanguage))
	}
	if ext := strings.TrimSpace(opts.WebSocketExtensions); ext != "" {
		// Preserve exact RFC/Edge casing ("Sec-WebSocket-Extensions"); hatch.metaaivm.com
		// ignores permessage-deflate in 101 responses while Edge WebView2 always advertises it.
		hdrs["Sec-WebSocket-Extensions"] = []string{ext}
	}
	if len(opts.HeaderOrder) > 0 {
		hdrs[fhttp.HeaderOrderKey] = append([]string(nil), opts.HeaderOrder...)
	}

	ws, resp, err := dialer.DialContext(ctx, targetURL, hdrs)
	if err != nil {
		closeProxy()
		if resp != nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			if sum := summarizeNoiseHTTPErrorBody(b); sum != "" {
				return nil, fmt.Errorf("websocket dial %s failed (HTTP %d %q): %w", safeTargetURL, resp.StatusCode, sum, err)
			}
			return nil, fmt.Errorf("websocket dial %s failed (HTTP %d): %w", safeTargetURL, resp.StatusCode, err)
		}
		return nil, fmt.Errorf("websocket dial %s failed: %w", safeTargetURL, err)
	}

	init, err := NewNoiseXXInitiator(nil)
	if err != nil {
		_ = ws.Close()
		closeProxy()
		return nil, err
	}
	msg1, err := init.WriteMessage1(nil)
	if err != nil {
		_ = ws.Close()
		closeProxy()
		return nil, err
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, msg1); err != nil {
		_ = ws.Close()
		closeProxy()
		return nil, fmt.Errorf("send noise msg1: %w", err)
	}
	_ = ws.SetReadDeadline(time.Now().Add(20 * time.Second))
	mt, msg2, err := ws.ReadMessage()
	_ = ws.SetReadDeadline(time.Time{})
	if err != nil {
		_ = ws.Close()
		closeProxy()
		return nil, fmt.Errorf("read noise msg2: %w", err)
	}
	if mt != websocket.BinaryMessage {
		_ = ws.Close()
		closeProxy()
		return nil, fmt.Errorf("unexpected noise msg2 frame type %d", mt)
	}
	msg2Payload, err := init.ReadMessage2(msg2)
	if err != nil {
		_ = ws.Close()
		closeProxy()
		return nil, fmt.Errorf("noise msg2 failed: %w", err)
	}
	msg3, sendCipher, recvCipher, err := init.WriteMessage3(nil)
	if err != nil {
		_ = ws.Close()
		closeProxy()
		return nil, err
	}
	if err := ws.WriteMessage(websocket.BinaryMessage, msg3); err != nil {
		_ = ws.Close()
		closeProxy()
		return nil, fmt.Errorf("send noise msg3: %w", err)
	}

	c := &NoiseGatewayClient{
		ws:          ws,
		closeProxy:  closeProxy,
		sendCipher:  sendCipher,
		recvCipher:  recvCipher,
		msg2Payload: msg2Payload,
		streams:     make(map[uint64]chan *NoiseFrame),
		closedCh:    make(chan struct{}),
	}
	c.nextMsgID.Store(0)
	c.nextStream.Store(1) // first stream id = 1, then 3, 5, ...
	go c.readLoop()
	return c, nil
}

func (c *NoiseGatewayClient) Msg2Payload() []byte {
	return c.msg2Payload
}

func (c *NoiseGatewayClient) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closedCh)
		if c.ws != nil {
			err = c.ws.Close()
		}
		if c.closeProxy != nil {
			c.closeProxy()
		}
		c.streamsMu.Lock()
		for id, ch := range c.streams {
			close(ch)
			delete(c.streams, id)
		}
		c.streamsMu.Unlock()
	})
	return err
}

func (c *NoiseGatewayClient) readLoop() {
	assemblies := make(map[uint64]*chunkAssembly)
	for {
		mt, raw, err := c.ws.ReadMessage()
		if err != nil {
			c.streamsMu.Lock()
			c.readErr = err
			c.streamsMu.Unlock()
			_ = c.Close()
			return
		}
		if mt != websocket.BinaryMessage {
			continue
		}
		pt, err := c.recvCipher.decryptWithAd(nil, raw)
		if err != nil {
			c.streamsMu.Lock()
			c.readErr = fmt.Errorf("noise transport decrypt: %w", err)
			c.streamsMu.Unlock()
			_ = c.Close()
			return
		}
		chunk, err := UnmarshalNoiseChunk(pt)
		if err != nil {
			continue
		}
		var envBytes []byte
		if chunk.TotalChunks <= 1 {
			envBytes = chunk.Payload
		} else {
			if chunk.ChunkIndex >= chunk.TotalChunks || len(assemblies) > 128 {
				continue
			}
			asm, ok := assemblies[chunk.MessageID]
			if !ok {
				asm = &chunkAssembly{
					total: chunk.TotalChunks,
					parts: make([][]byte, chunk.TotalChunks),
				}
				assemblies[chunk.MessageID] = asm
			}
			if asm.total != chunk.TotalChunks || asm.parts[chunk.ChunkIndex] != nil {
				continue
			}
			asm.parts[chunk.ChunkIndex] = chunk.Payload
			asm.seen++
			if asm.seen < asm.total {
				continue
			}
			delete(assemblies, chunk.MessageID)
			var joined bytes.Buffer
			for _, p := range asm.parts {
				joined.Write(p)
			}
			envBytes = joined.Bytes()
		}
		frameBytes, err := UnmarshalNoiseEnvelope(envBytes)
		if err != nil || len(frameBytes) == 0 {
			continue
		}
		frame, err := UnmarshalNoiseFrame(frameBytes)
		if err != nil {
			continue
		}
		c.dispatchFrame(frame)
	}
}

func (c *NoiseGatewayClient) dispatchFrame(f *NoiseFrame) {
	c.streamsMu.Lock()
	if f.StreamID == 0 {
		c.stream0 = append(c.stream0, f)
		c.streamsMu.Unlock()
		return
	}
	ch, ok := c.streams[f.StreamID]
	c.streamsMu.Unlock()
	if !ok {
		return
	}
	select {
	case ch <- f:
	case <-c.closedCh:
	}
}

func (c *NoiseGatewayClient) sendFrame(f *NoiseFrame) error {
	return c.sendFrameWithService(c.defaultService.Load(), f)
}

func (c *NoiseGatewayClient) lastReadErr(waitIfNil bool) error {
	c.streamsMu.Lock()
	rErr := c.readErr
	c.streamsMu.Unlock()
	if rErr != nil || !waitIfNil {
		return rErr
	}
	select {
	case <-c.closedCh:
	case <-time.After(150 * time.Millisecond):
	}
	c.streamsMu.Lock()
	rErr = c.readErr
	c.streamsMu.Unlock()
	return rErr
}

func (c *NoiseGatewayClient) sendFrameWithService(service uint32, f *NoiseFrame) error {
	select {
	case <-c.closedCh:
		if rErr := c.lastReadErr(false); rErr != nil {
			return fmt.Errorf("noise gateway closed (peer read: %v)", rErr)
		}
		return io.EOF
	default:
	}
	frameBytes, err := MarshalNoiseFrame(f)
	if err != nil {
		return err
	}
	envBytes := MarshalNoiseRequestEnvelope(service, frameBytes)
	msgID := c.nextMsgID.Add(1)

	total := (len(envBytes) + noiseMaxChunkBytes - 1) / noiseMaxChunkBytes
	if total == 0 {
		total = 1
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	for idx := 0; idx < total; idx++ {
		lo := idx * noiseMaxChunkBytes
		hi := lo + noiseMaxChunkBytes
		if hi > len(envBytes) {
			hi = len(envBytes)
		}
		chunkBytes := MarshalNoiseChunk(NoiseChunk{
			MessageID:   msgID,
			ChunkIndex:  uint32(idx),
			TotalChunks: uint32(total),
			Payload:     envBytes[lo:hi],
		})
		ct := c.sendCipher.encryptWithAd(nil, chunkBytes)
		if err := c.ws.WriteMessage(websocket.BinaryMessage, ct); err != nil {
			if rErr := c.lastReadErr(true); rErr != nil {
				return fmt.Errorf("%w (peer read: %v)", err, rErr)
			}
			return err
		}
	}
	return nil
}

func (c *NoiseGatewayClient) openStream() (uint64, chan *NoiseFrame) {
	sid := c.nextStream.Add(2) - 2
	ch := make(chan *NoiseFrame, 64)
	c.streamsMu.Lock()
	c.streams[sid] = ch
	c.streamsMu.Unlock()
	return sid, ch
}

func (c *NoiseGatewayClient) closeStream(sid uint64) {
	c.streamsMu.Lock()
	delete(c.streams, sid)
	c.streamsMu.Unlock()
}

func maybeDecompressNoiseBody(headers []NoiseHeader, body []byte) ([]byte, error) {
	if len(body) == 0 {
		return body, nil
	}
	for _, h := range headers {
		if strings.EqualFold(h.Name, "content-encoding") && strings.Contains(strings.ToLower(h.Value), "zstd") {
			dec, err := zstd.NewReader(nil)
			if err != nil {
				return nil, err
			}
			defer dec.Close()
			return dec.DecodeAll(body, nil)
		}
	}
	return body, nil
}

func (c *NoiseGatewayClient) DoHTTP(ctx context.Context, method, path string, headers []NoiseHeader, body []byte) (int, []NoiseHeader, []byte, error) {
	return c.DoHTTPWithService(ctx, c.defaultService.Load(), method, path, headers, body)
}

func (c *NoiseGatewayClient) DoHTTPWithService(ctx context.Context, service uint32, method, path string, headers []NoiseHeader, body []byte) (int, []NoiseHeader, []byte, error) {
	var buf bytes.Buffer
	status, respHeaders, err := c.DoHTTPStreamWithService(ctx, service, method, path, headers, body, func(chunk []byte) error {
		buf.Write(chunk)
		return nil
	})
	if err != nil && status == 0 {
		return 0, respHeaders, nil, err
	}
	outBody, dErr := maybeDecompressNoiseBody(respHeaders, buf.Bytes())
	if dErr != nil {
		return status, respHeaders, buf.Bytes(), dErr
	}
	return status, respHeaders, outBody, err
}

func (c *NoiseGatewayClient) DoHTTPStream(ctx context.Context, method, path string, headers []NoiseHeader, body []byte, onData func([]byte) error) (int, []NoiseHeader, error) {
	return c.DoHTTPStreamWithService(ctx, c.defaultService.Load(), method, path, headers, body, onData)
}

func (c *NoiseGatewayClient) DoHTTPStreamWithService(ctx context.Context, service uint32, method, path string, headers []NoiseHeader, body []byte, onData func([]byte) error) (int, []NoiseHeader, error) {
	return c.DoHTTPStreamWithHead(ctx, service, method, path, headers, body, nil, onData)
}

func (c *NoiseGatewayClient) DoHTTPStreamWithHead(ctx context.Context, service uint32, method, path string, headers []NoiseHeader, body []byte, onHead func(int, []NoiseHeader), onData func([]byte) error) (int, []NoiseHeader, error) {
	sid, ch := c.openStream()
	defer c.closeStream(sid)

	if len(body) <= noiseStreamBodyThreshold {
		reqFrame := &NoiseFrame{
			StreamID: sid,
			Kind:     NoiseFrameKindHTTPRequest,
			HTTPRequest: &NoiseHTTPRequest{
				Method:    method,
				Path:      path,
				Headers:   headers,
				Body:      body,
				EndStream: true,
			},
		}
		if err := c.sendFrameWithService(service, reqFrame); err != nil {
			return 0, nil, fmt.Errorf("send http request: %w", err)
		}
	} else {
		reqHdrs := make([]NoiseHeader, len(headers), len(headers)+1)
		copy(reqHdrs, headers)
		hasContentLen := false
		for _, h := range reqHdrs {
			if strings.EqualFold(h.Name, "content-length") {
				hasContentLen = true
				break
			}
		}
		if !hasContentLen {
			reqHdrs = append(reqHdrs, NoiseHeader{Name: "Content-Length", Value: strconv.Itoa(len(body))})
		}
		reqFrame := &NoiseFrame{
			StreamID: sid,
			Kind:     NoiseFrameKindHTTPRequest,
			HTTPRequest: &NoiseHTTPRequest{
				Method:    method,
				Path:      path,
				Headers:   reqHdrs,
				Body:      nil,
				EndStream: false,
			},
		}
		if err := c.sendFrameWithService(service, reqFrame); err != nil {
			return 0, nil, fmt.Errorf("send http request headers: %w", err)
		}
		for off := 0; off < len(body); off += noiseStreamDataChunkBytes {
			if err := ctx.Err(); err != nil {
				return 0, nil, err
			}
			hi := off + noiseStreamDataChunkBytes
			if hi > len(body) {
				hi = len(body)
			}
			dataFrame := &NoiseFrame{
				StreamID: sid,
				Kind:     NoiseFrameKindData,
				Data: &NoiseDataFrame{
					Data:      body[off:hi],
					EndStream: hi == len(body),
				},
			}
			if err := c.sendFrameWithService(service, dataFrame); err != nil {
				return 0, nil, fmt.Errorf("send http request body (%d/%d bytes): %w", off, len(body), err)
			}
		}
	}

	var status int
	var respHeaders []NoiseHeader
	for {
		select {
		case <-ctx.Done():
			return status, respHeaders, ctx.Err()
		case f, ok := <-ch:
			if !ok {
				c.streamsMu.Lock()
				rErr := c.readErr
				c.streamsMu.Unlock()
				if rErr != nil {
					return status, respHeaders, rErr
				}
				return status, respHeaders, io.EOF
			}
			switch f.Kind {
			case NoiseFrameKindHTTPResponse:
				if f.HTTPResponse == nil {
					continue
				}
				status = int(f.HTTPResponse.StatusCode)
				respHeaders = f.HTTPResponse.Headers
				if onHead != nil {
					onHead(status, respHeaders)
				}
				if len(f.HTTPResponse.Body) > 0 && onData != nil {
					if err := onData(f.HTTPResponse.Body); err != nil {
						return status, respHeaders, err
					}
				}
				if f.HTTPResponse.EndStream {
					return status, respHeaders, nil
				}
			case NoiseFrameKindData:
				if f.Data == nil {
					continue
				}
				if len(f.Data.Data) > 0 && onData != nil {
					if err := onData(f.Data.Data); err != nil {
						return status, respHeaders, err
					}
				}
				if f.Data.EndStream {
					return status, respHeaders, nil
				}
			case NoiseFrameKindReset:
				if f.Reset != nil {
					return status, respHeaders, fmt.Errorf("stream reset code=%d reason=%q", f.Reset.ErrorCode, f.Reset.Reason)
				}
				return status, respHeaders, errors.New("stream reset")
			}
		}
	}
}
