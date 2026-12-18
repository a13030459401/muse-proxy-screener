package proxy

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/crypto/hkdf"
)

// VLESSConfig holds parsed parameters from a vless:// URI.
type VLESSConfig struct {
	UUID        string
	Host        string
	Port        int
	Security    string // "reality", "tls", "none"
	SNI         string
	Fingerprint string // "chrome", "firefox", "safari", "ios", "random"
	PublicKey   []byte // 32-byte X25519 Reality public key
	ShortID     []byte // 0..8 byte Reality short id
	Flow        string // e.g. "xtls-rprx-vision"
	Network     string // "tcp"
	Insecure    bool
}

// ParseVLESSURL parses a standard vless:// share URI (supports Reality + XTLS-Vision + TLS + TCP).
func ParseVLESSURL(raw string) (*VLESSConfig, error) {
	clean := NormalizeProxyURI(raw)
	u, err := url.Parse(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid vless uri: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return nil, fmt.Errorf("not a vless uri")
	}
	uuidStr := ""
	if u.User != nil {
		uuidStr = strings.TrimSpace(u.User.Username())
	}
	if uuidStr == "" {
		return nil, fmt.Errorf("vless uri missing UUID")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("vless uri missing host")
	}
	port := 443
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return nil, fmt.Errorf("invalid vless port: %s", p)
		}
		port = n
	}
	q := u.Query()
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "none"
	}
	switch sec {
	case "none", "tls", "reality":
	default:
		return nil, fmt.Errorf("unsupported vless security %q", sec)
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = host
	}
	fp := strings.ToLower(strings.TrimSpace(q.Get("fp")))
	if fp == "" {
		fp = "chrome"
	}
	flow := strings.TrimSpace(q.Get("flow"))
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	if netType != "tcp" && netType != "raw" {
		return nil, fmt.Errorf("unsupported vless transport type %q (only tcp/raw supported)", netType)
	}

	cfg := &VLESSConfig{
		UUID:        uuidStr,
		Host:        host,
		Port:        port,
		Security:    sec,
		SNI:         sni,
		Fingerprint: fp,
		Flow:        flow,
		Network:     netType,
		Insecure:    q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("insecure"), "true"),
	}

	if sec == "reality" {
		pbkStr := strings.TrimSpace(q.Get("pbk"))
		if pbkStr == "" {
			return nil, fmt.Errorf("vless reality missing pbk")
		}
		pbk, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(pbkStr, "="))
		if err != nil {
			pbk, err = base64.StdEncoding.DecodeString(pbkStr)
		}
		if err != nil || len(pbk) != 32 {
			return nil, fmt.Errorf("invalid reality pbk (len=%d)", len(pbk))
		}
		cfg.PublicKey = pbk

		sidStr := strings.TrimSpace(q.Get("sid"))
		if sidStr != "" {
			if len(sidStr)%2 == 1 {
				sidStr = sidStr + "0"
			}
			sid, err := hex.DecodeString(sidStr)
			if err != nil || len(sid) > 8 {
				return nil, fmt.Errorf("invalid reality sid %q", sidStr)
			}
			cfg.ShortID = sid
		}
	}
	return cfg, nil
}

// VLESSDialer provides an in-process DialContext routing TCP connections over a VLESS server.
type VLESSDialer struct {
	cfg    *VLESSConfig
	client *vless.Client
}

func NewVLESSDialer(rawURI string) (*VLESSDialer, error) {
	cfg, err := ParseVLESSURL(rawURI)
	if err != nil {
		return nil, err
	}
	cli, err := vless.NewClient(cfg.UUID, cfg.Flow, logger.NOP())
	if err != nil {
		return nil, fmt.Errorf("init vless client: %w", err)
	}
	return &VLESSDialer{cfg: cfg, client: cli}, nil
}

func selectUTLSFingerprint(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return utls.HelloFirefox_120
	case "safari":
		return utls.HelloSafari_16_0
	case "ios":
		return utls.HelloIOS_14
	case "edge":
		return utls.HelloEdge_Auto
	case "random", "randomized":
		return utls.HelloRandomizedALPN
	default:
		// Chrome 120 sends standard X25519 keyshare accepted by all Xray/sing-box REALITY servers.
		return utls.HelloChrome_120
	}
}

func dialRealityClient(ctx context.Context, rawConn net.Conn, cfg *VLESSConfig) (*utls.UConn, error) {
	var authKey []byte
	var verified bool

	uCfg := &utls.Config{
		ServerName:             cfg.SNI,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		DynamicRecordSizingDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || len(authKey) == 0 {
				return errors.New("reality: missing peer cert or authKey")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return errors.New("reality: server returned non-ed25519 cert (fallback/invalid pbk)")
			}
			mac := hmac.New(sha512.New, authKey)
			mac.Write(pub)
			if hmac.Equal(mac.Sum(nil), cert.Signature) {
				verified = true
				return nil
			}
			return errors.New("reality: server certificate signature verification failed")
		},
	}

	uConn := utls.UClient(rawConn, uCfg, selectUTLSFingerprint(cfg.Fingerprint))
	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality build handshake: %w", err)
	}

	hello := uConn.HandshakeState.Hello
	if len(hello.SessionId) != 32 {
		hello.SessionId = make([]byte, 32)
		if err := uConn.MarshalClientHello(); err != nil {
			return nil, fmt.Errorf("reality marshal clienthello: %w", err)
		}
	}
	if len(hello.Raw) < 71 || hello.Raw[38] != 32 {
		return nil, fmt.Errorf("reality: unexpected ClientHello layout (len=%d)", len(hello.Raw))
	}

	var ecdheKey *ecdh.PrivateKey
	if uConn.HandshakeState.State13.KeyShareKeys != nil {
		ecdheKey = uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
		if ecdheKey == nil {
			ecdheKey = uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
		}
	}
	if ecdheKey == nil {
		return nil, errors.New("reality: missing client X25519 ECDHE keyshare")
	}

	remotePub, err := ecdh.X25519().NewPublicKey(cfg.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("reality invalid server public key: %w", err)
	}
	sharedSecret, err := ecdheKey.ECDH(remotePub)
	if err != nil {
		return nil, fmt.Errorf("reality ecdh: %w", err)
	}

	authKey = make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, sharedSecret, hello.Random[:20], []byte("REALITY")), authKey); err != nil {
		return nil, fmt.Errorf("reality hkdf: %w", err)
	}

	// Build 16-byte REALITY SessionId plaintext: version(3) + pad(1) + unix_ts(4) + short_id(0..8)
	plain := make([]byte, 16)
	plain[0] = 1
	plain[1] = 8
	plain[2] = 4
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:], cfg.ShortID)

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Zero SessionId inside hello.Raw before computing AAD, then write 32-byte ciphertext back.
	clear(hello.SessionId)
	clear(hello.Raw[39:71])
	encrypted := aead.Seal(nil, hello.Random[20:32], plain, hello.Raw)
	if len(encrypted) != 32 {
		return nil, fmt.Errorf("reality: unexpected sealed sessionId len=%d", len(encrypted))
	}
	copy(hello.SessionId, encrypted)
	copy(hello.Raw[39:71], encrypted)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("reality handshake: %w", err)
	}
	if !verified {
		_ = uConn.Close()
		return nil, errors.New("reality: peer cert was not verified")
	}
	return uConn, nil
}

func (d *VLESSDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("vless dialer only supports tcp, got %s", network)
	}
	dest := M.ParseSocksaddr(addr)
	if !dest.IsValid() {
		return nil, fmt.Errorf("vless invalid destination addr: %s", addr)
	}

	serverAddr := net.JoinHostPort(d.cfg.Host, strconv.Itoa(d.cfg.Port))
	nd := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	rawConn, err := nd.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("vless dial %s: %w", serverAddr, err)
	}

	hsCtx := ctx
	var hsCancel context.CancelFunc
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 20*time.Second {
		hsCtx, hsCancel = context.WithTimeout(ctx, 20*time.Second)
	}
	if hsCancel != nil {
		defer hsCancel()
	}
	if dl, ok := hsCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}
	stopWatch := context.AfterFunc(hsCtx, func() { _ = rawConn.Close() })

	var transportConn net.Conn = rawConn
	switch d.cfg.Security {
	case "reality":
		uConn, err := dialRealityClient(hsCtx, rawConn, d.cfg)
		if err != nil {
			stopWatch()
			_ = rawConn.Close()
			return nil, err
		}
		transportConn = uConn
	case "tls":
		uConn := utls.UClient(rawConn, &utls.Config{
			ServerName:         d.cfg.SNI,
			InsecureSkipVerify: d.cfg.Insecure,
		}, selectUTLSFingerprint(d.cfg.Fingerprint))
		if err := uConn.HandshakeContext(hsCtx); err != nil {
			stopWatch()
			_ = rawConn.Close()
			return nil, fmt.Errorf("vless tls handshake: %w", err)
		}
		transportConn = uConn
	}

	vConn, err := d.client.DialConn(transportConn, dest)
	if !stopWatch() && hsCtx.Err() != nil {
		_ = transportConn.Close()
		return nil, hsCtx.Err()
	}
	if err != nil {
		_ = transportConn.Close()
		return nil, fmt.Errorf("vless protocol dial %s: %w", addr, err)
	}
	_ = transportConn.SetDeadline(time.Time{})
	return vConn, nil
}
