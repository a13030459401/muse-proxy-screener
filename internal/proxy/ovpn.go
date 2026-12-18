package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"muse-go/internal/openvpn"
)

var (
	ovpnRemoteDirectiveRe = regexp.MustCompile(`(?m)^[ \t]*remote[ \t]+([^\s]+)(?:[ \t]+(\d+))?(?:[ \t]+([^\s#;]+))?`)
)

func extractOVPNXMLBlock(text, tag string) string {
	re := regexp.MustCompile(`(?is)<\s*` + regexp.QuoteMeta(tag) + `\s*>\s*(.*?)\s*</\s*` + regexp.QuoteMeta(tag) + `\s*>`)
	m := re.FindStringSubmatch(text)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1]) + "\n"
}

func extractOVPNDirective(text, name string) string {
	re := regexp.MustCompile(`(?im)^[ \t]*` + regexp.QuoteMeta(name) + `[ \t]+(.+?)[ \t]*$`)
	m := re.FindStringSubmatch(text)
	if len(m) < 2 {
		return ""
	}
	val := strings.TrimSpace(m[1])
	for _, sep := range []string{" #", "\t#", " ;", "\t;"} {
		if idx := strings.Index(val, sep); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
	}
	return val
}

func normalizeOVPNProto(p string) string {
	s := strings.ToLower(strings.TrimSpace(p))
	switch {
	case strings.HasPrefix(s, "udp"):
		return openvpn.ProtoUDP
	case strings.HasPrefix(s, "tcp"), s == "":
		return openvpn.ProtoTCP
	default:
		return s
	}
}

func decodeBase64Flexible(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 payload")
}

func gzipBase64Encode(data []byte) (string, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

func gunzipBase64Decode(raw string) ([]byte, error) {
	b, err := decodeBase64Flexible(raw)
	if err != nil {
		return nil, err
	}
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		return io.ReadAll(io.LimitReader(zr, 2<<20))
	}
	return b, nil
}

func applyOVPNProfileFields(cfg *openvpn.ClientConfig, profileText string) {
	if strings.TrimSpace(profileText) == "" {
		return
	}
	if m := ovpnRemoteDirectiveRe.FindStringSubmatch(profileText); len(m) >= 2 {
		if cfg.RemoteHost == "" {
			cfg.RemoteHost = strings.TrimSpace(m[1])
		}
		if cfg.RemotePort == 0 && len(m) >= 3 && m[2] != "" {
			if p, err := strconv.Atoi(m[2]); err == nil && p > 0 && p <= 65535 {
				cfg.RemotePort = uint16(p)
			}
		}
		if cfg.Proto == "" && len(m) >= 4 && m[3] != "" {
			cfg.Proto = normalizeOVPNProto(m[3])
		}
	}
	if p := extractOVPNDirective(profileText, "proto"); p != "" && cfg.Proto == "" {
		cfg.Proto = normalizeOVPNProto(p)
	}
	if c := extractOVPNDirective(profileText, "cipher"); c != "" && cfg.Cipher == "" {
		cfg.Cipher = strings.ToUpper(c)
	}
	if dc := extractOVPNDirective(profileText, "data-ciphers"); dc != "" && len(cfg.DataCiphers) == 0 {
		for _, item := range strings.Split(dc, ":") {
			item = strings.ToUpper(strings.TrimSpace(item))
			if item != "" {
				cfg.DataCiphers = append(cfg.DataCiphers, item)
			}
		}
	}
	if a := extractOVPNDirective(profileText, "auth"); a != "" && cfg.Auth == "" {
		cfg.Auth = strings.ToUpper(a)
	}
	if lzo := extractOVPNDirective(profileText, "comp-lzo"); lzo != "" && cfg.CompLZO == "" {
		cfg.CompLZO = strings.ToLower(strings.TrimSpace(strings.Fields(lzo)[0]))
	}
	if kd := extractOVPNDirective(profileText, "key-direction"); kd != "" && cfg.KeyDirection == "" {
		cfg.KeyDirection = strings.TrimSpace(strings.Fields(kd)[0])
	}
	if ca := extractOVPNXMLBlock(profileText, "ca"); ca != "" && len(bytes.TrimSpace(cfg.CA)) == 0 {
		cfg.CA = []byte(ca)
	}
	if cert := extractOVPNXMLBlock(profileText, "cert"); cert != "" && len(bytes.TrimSpace(cfg.Cert)) == 0 {
		cfg.Cert = []byte(cert)
	}
	if key := extractOVPNXMLBlock(profileText, "key"); key != "" && len(bytes.TrimSpace(cfg.Key)) == 0 {
		cfg.Key = []byte(key)
	}
	if ta := extractOVPNXMLBlock(profileText, "tls-auth"); ta != "" && len(bytes.TrimSpace(cfg.TLSAuth)) == 0 {
		cfg.TLSAuth = []byte(ta)
	}
	if tc := extractOVPNXMLBlock(profileText, "tls-crypt"); tc != "" && len(bytes.TrimSpace(cfg.TLSCrypt)) == 0 {
		cfg.TLSCrypt = []byte(tc)
	}
	if tcv2 := extractOVPNXMLBlock(profileText, "tls-crypt-v2"); tcv2 != "" && len(bytes.TrimSpace(cfg.TLSCryptV2)) == 0 {
		cfg.TLSCryptV2 = []byte(tcv2)
	}
}

// ParseOVPNProfileText parses raw .ovpn profile text and builds both ClientConfig and a canonical ovpn:// URI.
func ParseOVPNProfileText(profileText, fallbackHost string, fallbackPort int, fallbackProto, user, pass string) (*openvpn.ClientConfig, string, error) {
	cfg := &openvpn.ClientConfig{
		RemoteHost: strings.TrimSpace(fallbackHost),
		Proto:      strings.TrimSpace(fallbackProto),
		Username:   strings.TrimSpace(user),
		Password:   pass,
	}
	if fallbackPort > 0 && fallbackPort <= 65535 {
		cfg.RemotePort = uint16(fallbackPort)
	}
	applyOVPNProfileFields(cfg, profileText)

	if cfg.RemoteHost == "" || cfg.RemotePort == 0 {
		return nil, "", errors.New("ovpn profile missing remote host or port")
	}
	cfg.Proto = normalizeOVPNProto(cfg.Proto)
	if cfg.Cipher == "" {
		cfg.Cipher = openvpn.CipherAES128CBC
	}
	if cfg.Auth == "" {
		cfg.Auth = openvpn.AuthSHA1
	}
	if cfg.FallbackCipher == "" && cfg.Cipher != "" {
		cfg.FallbackCipher = cfg.Cipher
	}
	if MatchesDefaultVPNGateCerts(string(cfg.CA), string(cfg.Cert), string(cfg.Key)) {
		if cfg.Username == "" {
			cfg.Username = "vpn"
			cfg.Password = "vpn"
		}
	}
	if err := cfg.Prepare(); err != nil {
		return nil, "", err
	}
	return cfg, FormatOVPNURL(cfg, profileText), nil
}

// FormatOVPNURL serializes an OpenVPN ClientConfig into a compact VPNGate ovpn:// URI or gzipped ovpn_b64 URI.
func FormatOVPNURL(cfg *openvpn.ClientConfig, rawProfileText string) string {
	if cfg == nil {
		return ""
	}
	proto := normalizeOVPNProto(cfg.Proto)
	cipher := cfg.Cipher
	if cipher == "" {
		cipher = openvpn.CipherAES128CBC
	}
	auth := cfg.Auth
	if auth == "" {
		auth = openvpn.AuthSHA1
	}

	u := &url.URL{
		Scheme: "ovpn",
		Host:   net.JoinHostPort(cfg.RemoteHost, strconv.Itoa(int(cfg.RemotePort))),
	}
	if cfg.Username != "" || cfg.Password != "" {
		u.User = url.UserPassword(cfg.Username, cfg.Password)
	}
	q := url.Values{}
	q.Set("proto", proto)
	q.Set("cipher", cipher)
	q.Set("auth", auth)
	if len(cfg.DataCiphers) > 0 {
		q.Set("data_ciphers", strings.Join(cfg.DataCiphers, ","))
	}
	if cfg.CompLZO != "" {
		q.Set("comp_lzo", cfg.CompLZO)
	}
	if cfg.KeyDirection != "" {
		q.Set("kd", cfg.KeyDirection)
	}

	if MatchesDefaultVPNGateCerts(string(cfg.CA), string(cfg.Cert), string(cfg.Key)) &&
		len(bytes.TrimSpace(cfg.TLSAuth)) == 0 &&
		len(bytes.TrimSpace(cfg.TLSCrypt)) == 0 &&
		len(bytes.TrimSpace(cfg.TLSCryptV2)) == 0 {
		if cfg.Username == "" && cfg.Password == "" {
			u.User = url.UserPassword("vpn", "vpn")
		}
		q.Set("profile", "vpngate")
	} else {
		prof := strings.TrimSpace(rawProfileText)
		if prof == "" {
			var sb strings.Builder
			fmt.Fprintf(&sb, "client\ndev tun\nproto %s\nremote %s %d\ncipher %s\nauth %s\n",
				proto, cfg.RemoteHost, cfg.RemotePort, cipher, auth)
			if len(cfg.DataCiphers) > 0 {
				fmt.Fprintf(&sb, "data-ciphers %s\n", strings.Join(cfg.DataCiphers, ":"))
			}
			if cfg.CompLZO != "" {
				fmt.Fprintf(&sb, "comp-lzo %s\n", cfg.CompLZO)
			}
			if cfg.KeyDirection != "" {
				fmt.Fprintf(&sb, "key-direction %s\n", cfg.KeyDirection)
			}
			if len(bytes.TrimSpace(cfg.CA)) > 0 {
				fmt.Fprintf(&sb, "<ca>\n%s\n</ca>\n", strings.TrimSpace(string(cfg.CA)))
			}
			if len(bytes.TrimSpace(cfg.Cert)) > 0 {
				fmt.Fprintf(&sb, "<cert>\n%s\n</cert>\n", strings.TrimSpace(string(cfg.Cert)))
			}
			if len(bytes.TrimSpace(cfg.Key)) > 0 {
				fmt.Fprintf(&sb, "<key>\n%s\n</key>\n", strings.TrimSpace(string(cfg.Key)))
			}
			if len(bytes.TrimSpace(cfg.TLSAuth)) > 0 {
				fmt.Fprintf(&sb, "<tls-auth>\n%s\n</tls-auth>\n", strings.TrimSpace(string(cfg.TLSAuth)))
			}
			if len(bytes.TrimSpace(cfg.TLSCrypt)) > 0 {
				fmt.Fprintf(&sb, "<tls-crypt>\n%s\n</tls-crypt>\n", strings.TrimSpace(string(cfg.TLSCrypt)))
			}
			if len(bytes.TrimSpace(cfg.TLSCryptV2)) > 0 {
				fmt.Fprintf(&sb, "<tls-crypt-v2>\n%s\n</tls-crypt-v2>\n", strings.TrimSpace(string(cfg.TLSCryptV2)))
			}
			prof = sb.String()
		}
		if enc, err := gzipBase64Encode([]byte(prof)); err == nil {
			q.Set("ovpn_b64", enc)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// ParseOVPNURL parses an ovpn:// or openvpn:// URI into a validated openvpn.ClientConfig.
func ParseOVPNURL(raw string) (*openvpn.ClientConfig, error) {
	s := NormalizeProxyURI(raw)
	if s == "" {
		return nil, errors.New("empty ovpn uri")
	}
	if !strings.Contains(s, "://") {
		s = "ovpn://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ovpn" && scheme != "openvpn" {
		return nil, fmt.Errorf("unexpected ovpn scheme: %s", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("empty ovpn host")
	}
	ps := strings.TrimSpace(u.Port())
	if ps == "" {
		return nil, errors.New("missing ovpn port")
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid ovpn port: %s", ps)
	}

	q := u.Query()
	cfg := &openvpn.ClientConfig{
		RemoteHost:   host,
		RemotePort:   uint16(port),
		Cipher:       strings.ToUpper(strings.TrimSpace(q.Get("cipher"))),
		Auth:         strings.ToUpper(strings.TrimSpace(q.Get("auth"))),
		CompLZO:      strings.ToLower(strings.TrimSpace(q.Get("comp_lzo"))),
		KeyDirection: strings.TrimSpace(q.Get("kd")),
		Dev:          "tun",
	}
	if p := strings.TrimSpace(q.Get("proto")); p != "" {
		cfg.Proto = normalizeOVPNProto(p)
	}
	if dc := strings.TrimSpace(q.Get("data_ciphers")); dc != "" {
		dc = strings.ReplaceAll(dc, ":", ",")
		for _, item := range strings.Split(dc, ",") {
			item = strings.ToUpper(strings.TrimSpace(item))
			if item != "" {
				cfg.DataCiphers = append(cfg.DataCiphers, item)
			}
		}
	}
	if u.User != nil {
		cfg.Username = u.User.Username()
		if p, ok := u.User.Password(); ok {
			cfg.Password = p
		}
	}

	if ob := strings.TrimSpace(q.Get("ovpn_b64")); ob != "" {
		profBytes, err := gunzipBase64Decode(ob)
		if err != nil {
			return nil, fmt.Errorf("decode ovpn_b64: %w", err)
		}
		applyOVPNProfileFields(cfg, string(profBytes))
	}
	if cfg.Proto == "" {
		cfg.Proto = openvpn.ProtoTCP
	}
	for param, target := range map[string]*[]byte{
		"ca_b64":   &cfg.CA,
		"cert_b64": &cfg.Cert,
		"key_b64":  &cfg.Key,
		"ta_b64":   &cfg.TLSAuth,
		"tc_b64":   &cfg.TLSCrypt,
		"tcv2_b64": &cfg.TLSCryptV2,
	} {
		if rawVal := strings.TrimSpace(q.Get(param)); rawVal != "" {
			b, err := gunzipBase64Decode(rawVal)
			if err != nil {
				return nil, fmt.Errorf("decode %s: %w", param, err)
			}
			*target = b
		}
	}

	profile := strings.ToLower(strings.TrimSpace(q.Get("profile")))
	if len(bytes.TrimSpace(cfg.CA)) == 0 && (profile == "" || profile == "vpngate") {
		cfg.CA = []byte(DefaultVPNGateCA)
		if len(bytes.TrimSpace(cfg.Cert)) == 0 && len(bytes.TrimSpace(cfg.Key)) == 0 {
			cfg.Cert = []byte(DefaultVPNGateCert)
			cfg.Key = []byte(DefaultVPNGateKey)
		}
	}
	if cfg.Username == "" && cfg.Password == "" && (profile == "" || profile == "vpngate") && MatchesDefaultVPNGateCerts(string(cfg.CA), string(cfg.Cert), string(cfg.Key)) {
		cfg.Username = "vpn"
		cfg.Password = "vpn"
	}
	if cfg.Cipher == "" {
		cfg.Cipher = openvpn.CipherAES128CBC
	}
	if cfg.Auth == "" {
		cfg.Auth = openvpn.AuthSHA1
	}
	if cfg.FallbackCipher == "" && cfg.Cipher != "" {
		cfg.FallbackCipher = cfg.Cipher
	}
	if err := cfg.Prepare(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// OVPNSession wraps a live userspace OpenVPN tunnel backed by gVisor netstack (zero root / zero TUN / zero ports).
type OVPNSession struct {
	client     *openvpn.Client
	tunDev     tun.Device
	tunWriteMu sync.RWMutex
	tnet       *netstack.Net
	LocalIP    netip.Addr
	cancel     context.CancelFunc
	closed     atomic.Bool
	once       sync.Once
}

func (s *OVPNSession) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.closed.Store(true)
		if s.cancel != nil {
			s.cancel()
		}
		if s.client != nil {
			_ = s.client.Close()
		}
		if s.tunDev != nil {
			go func() {
				defer func() { _ = recover() }()
				s.tunWriteMu.Lock()
				s.tunWriteMu.Unlock()
				_ = s.tunDev.Close()
			}()
		}
	})
}

func (s *OVPNSession) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if s == nil || s.closed.Load() {
		return nil, errors.New("ovpn session closed")
	}
	net4 := "tcp4"
	if strings.HasPrefix(strings.ToLower(network), "udp") {
		net4 = "udp4"
	}
	dCtx := ctx
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 15*time.Second {
		var cancel context.CancelFunc
		dCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	return s.tnet.DialContext(dCtx, net4, addr)
}

// DialOVPNSession connects to an OpenVPN server over TCP or UDP and creates a userspace netstack tunnel.
func DialOVPNSession(ctx context.Context, cfg *openvpn.ClientConfig) (*OVPNSession, error) {
	if cfg == nil {
		return nil, errors.New("nil openvpn config")
	}
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 20 * time.Second,
	}
	targetAddr := net.JoinHostPort(cfg.RemoteHost, strconv.Itoa(int(cfg.RemotePort)))
	var (
		rawConn net.Conn
		err     error
		pktIO   openvpn.PacketIO
	)
	switch cfg.Proto {
	case openvpn.ProtoUDP:
		rawConn, err = dialer.DialContext(ctx, "udp4", targetAddr)
		if err != nil {
			return nil, err
		}
		pktIO = openvpn.NewDatagramPacketIO(rawConn)
	case openvpn.ProtoTCP:
		rawConn, err = dialer.DialContext(ctx, "tcp4", targetAddr)
		if err != nil {
			return nil, err
		}
		pktIO = openvpn.NewTCPPacketIO(rawConn)
	default:
		return nil, fmt.Errorf("unsupported openvpn proto %q", cfg.Proto)
	}

	client, err := openvpn.NewClient(cfg, pktIO)
	if err != nil {
		_ = pktIO.Close()
		return nil, err
	}

	hsTimeout := 20 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < hsTimeout {
			hsTimeout = rem
		}
	}
	if hsTimeout <= 0 {
		_ = client.Close()
		return nil, context.DeadlineExceeded
	}
	hsCtx, hsCancel := context.WithTimeout(ctx, hsTimeout)
	stopHS := context.AfterFunc(hsCtx, func() { _ = client.Close() })
	push, err := client.Handshake(hsCtx)
	hsOK := stopHS()
	hsCancel()
	if err != nil || !hsOK {
		_ = client.Close()
		if err != nil {
			return nil, err
		}
		return nil, context.DeadlineExceeded
	}

	var localAddrs []netip.Addr
	var firstIP netip.Addr
	for _, p := range push.Prefixes {
		addr := p.Addr().Unmap()
		if addr.Is4() {
			localAddrs = append(localAddrs, addr)
			if !firstIP.IsValid() {
				firstIP = addr
			}
		}
	}
	if len(localAddrs) == 0 {
		for _, p := range push.Prefixes {
			addr := p.Addr().Unmap()
			if addr.IsValid() {
				localAddrs = append(localAddrs, addr)
				if !firstIP.IsValid() {
					firstIP = addr
				}
			}
		}
	}
	if len(localAddrs) == 0 {
		_ = client.Close()
		return nil, errors.New("openvpn push reply did not contain a usable local IP")
	}

	var dnsList []netip.Addr
	addDNS := func(a netip.Addr) {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() || !a.Is4() {
			return
		}
		for _, existing := range dnsList {
			if existing == a {
				return
			}
		}
		dnsList = append(dnsList, a)
	}
	for _, d := range push.DNS {
		addDNS(d)
	}
	addDNS(netip.MustParseAddr("8.8.8.8"))
	addDNS(netip.MustParseAddr("1.1.1.1"))

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dnsList, 1400)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("CreateNetTUN: %w", err)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	sess := &OVPNSession{
		client:  client,
		tunDev:  tunDev,
		tnet:    tnet,
		LocalIP: firstIP,
		cancel:  runCancel,
	}

	go func() {
		defer sess.Close()
		for runCtx.Err() == nil {
			pkt, err := client.ReadIPPacket(runCtx)
			if err != nil {
				return
			}
			if len(pkt) > 0 {
				sess.tunWriteMu.RLock()
				if !sess.closed.Load() {
					_, _ = tunDev.Write([][]byte{pkt}, 0)
				}
				sess.tunWriteMu.RUnlock()
			}
		}
	}()

	go func() {
		defer sess.Close()
		buf := make([]byte, 4096)
		sizes := make([]int, 1)
		bufs := [][]byte{buf}
		for {
			n, err := tunDev.Read(bufs, sizes, 0)
			if err != nil || n == 0 {
				return
			}
			if sizes[0] > 0 && !sess.closed.Load() {
				if err := client.WriteIPPacket(runCtx, buf[:sizes[0]]); err != nil {
					go sess.Close()
				}
			}
		}
	}()

	pingInterval := effectiveOVPNPingInterval(push)
	deadTimeout := effectiveOVPNPingRestart(push)
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				if sess.closed.Load() {
					return
				}
				if client.SinceReceive() >= deadTimeout {
					sess.Close()
					return
				}
				if client.SinceSend() >= pingInterval {
					if err := client.WritePing(runCtx); err != nil {
						sess.Close()
						return
					}
				}
			}
		}
	}()

	return sess, nil
}

func effectiveOVPNPingRestart(push *openvpn.PushReply) time.Duration {
	timeout := 45 * time.Second
	if push != nil && push.PingRestart > 0 {
		timeout = push.PingRestart
	}
	if timeout < 20*time.Second {
		return 20 * time.Second
	}
	if timeout > 90*time.Second {
		return 90 * time.Second
	}
	return timeout
}

func effectiveOVPNPingInterval(push *openvpn.PushReply) time.Duration {
	interval := 5 * time.Second
	if push != nil {
		if push.PingInterval > 0 {
			interval = push.PingInterval
		}
		if push.PingRestart > 0 {
			if third := push.PingRestart / 3; third > 0 && third < interval {
				interval = third
			}
		}
	}
	if interval < 2*time.Second {
		return 2 * time.Second
	}
	if interval > 8*time.Second {
		return 8 * time.Second
	}
	return interval
}
