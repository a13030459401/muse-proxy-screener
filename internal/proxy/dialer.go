package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	xproxy "golang.org/x/net/proxy"
)

// ClientBundle holds a tls-client HttpClient and any underlying in-process tunnel (e.g. SSTP / OpenVPN)
// that must be closed when the session ends.
type ClientBundle struct {
	Client  tls_client.HttpClient
	Jar     tls_client.CookieJar
	closeMu sync.Mutex
	sstp    *SSTPSession
	ovpn    *OVPNSession
	Proxy   string
	Profile string
}

func (b *ClientBundle) Close() {
	if b == nil {
		return
	}
	b.closeMu.Lock()
	defer b.closeMu.Unlock()
	if b.Client != nil {
		b.Client.CloseIdleConnections()
	}
	if b.sstp != nil {
		b.sstp.Close()
		b.sstp = nil
	}
	if b.ovpn != nil {
		b.ovpn.Close()
		b.ovpn = nil
	}
}

// RawDialContext returns the DialContext function for an active in-process OpenVPN/SSTP tunnel
// owned by b, or nil if no in-process tunnel is attached. Closing callers must NOT close b's tunnel.
func (b *ClientBundle) RawDialContext() func(context.Context, string, string) (net.Conn, error) {
	if b == nil {
		return nil
	}
	b.closeMu.Lock()
	defer b.closeMu.Unlock()
	if b.ovpn != nil {
		return b.ovpn.DialContext
	}
	if b.sstp != nil {
		return b.sstp.DialContext
	}
	return nil
}

// NewSiblingBundle creates an isolated tls_client session with its own CookieJar,
// reusing any active in-process SSTP/OpenVPN tunnel owned by b without dialing a duplicate VPN.
func (b *ClientBundle) NewSiblingBundle(ctx context.Context, proxyURI, profileName string, timeoutSec int) (*ClientBundle, error) {
	if timeoutSec <= 0 {
		timeoutSec = 45
	}
	var (
		profName  = strings.TrimSpace(profileName)
		bProxy    string
		ovpnDial  func(context.Context, string, string) (net.Conn, error)
		sstpDial  func(context.Context, string, string) (net.Conn, error)
		hasTunnel bool
	)
	if b != nil {
		b.closeMu.Lock()
		if profName == "" {
			profName = b.Profile
		}
		bProxy = b.Proxy
		if b.ovpn != nil {
			ovpnDial = b.ovpn.DialContext
			hasTunnel = true
		} else if b.sstp != nil {
			sstpDial = b.sstp.DialContext
			hasTunnel = true
		}
		b.closeMu.Unlock()
	}
	if hasTunnel {
		jar := tls_client.NewCookieJar()
		opts := []tls_client.HttpClientOption{
			tls_client.WithTimeoutSeconds(timeoutSec),
			tls_client.WithClientProfile(SelectProfile(profName)),
			tls_client.WithCookieJar(jar),
			tls_client.WithDisableHttp3(),
		}
		if ovpnDial != nil {
			opts = append(opts, tls_client.WithDialContext(ovpnDial))
		} else if sstpDial != nil {
			opts = append(opts, tls_client.WithDialContext(sstpDial))
		}
		cli, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
		if err != nil {
			return nil, err
		}
		return &ClientBundle{
			Client:  cli,
			Jar:     jar,
			Proxy:   bProxy,
			Profile: profName,
		}, nil
	}
	if proxyURI == "" {
		proxyURI = bProxy
	}
	return NewHTTPClient(ctx, proxyURI, profName, timeoutSec, true)
}

func SelectProfile(name string) profiles.ClientProfile {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "win_schannel", "windows_schannel", "schannel":
		return WindowsSChannelProfile
	case "chrome133", "chrome_133":
		return profiles.Chrome_133
	case "chrome144", "chrome_144":
		return profiles.Chrome_144
	case "chrome146", "chrome_146":
		return profiles.Chrome_146
	case "chrome150", "chrome_150":
		return profiles.Chrome_150
	case "chrome152", "chrome_152":
		return profiles.Chrome_152
	case "chrome154", "chrome_154", "edge159", "edge_159":
		return profiles.Chrome_154
	case "chrome124", "chrome_124":
		return profiles.Chrome_124
	case "chrome120", "chrome_120":
		return profiles.Chrome_120
	case "safari18_0_ios", "safari_ios_18_0", "safari_ios", "ios_safari":
		return profiles.Safari_IOS_18_0
	case "safari18_5_ios", "safari_ios_18_5":
		return profiles.Safari_IOS_18_5
	case "safari260_ios", "safari_ios_26_0", "safari26_0_ios":
		return profiles.Safari_IOS_26_0
	case "safari17_0_ios", "safari_ios_17_0":
		return profiles.Safari_IOS_17_0
	case "safari16_0_ios", "safari_ios_16_0":
		return profiles.Safari_IOS_16_0
	case "okhttp4_android_13", "android13", "chrome131_android":
		return profiles.Okhttp4Android13
	case "confirmed_android":
		return profiles.ConfirmedAndroid
	case "confirmed_ios":
		return profiles.ConfirmedIos
	case "chrome131", "chrome_131", "":
		return profiles.Chrome_131
	default:
		return profiles.Chrome_131
	}
}

// NormalizeProxyKey returns a deduplication key for a proxy URI (stripping fragment/remark).
func NormalizeProxyURI(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	return s
}

// MaskProxyDisplay masks credentials from a proxy URI for safe UI/log display.
func MaskProxyDisplay(raw string) string {
	s := NormalizeProxyURI(raw)
	if s == "" {
		return "直连"
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s
	}
	return fmt.Sprintf("%s://%s", u.Scheme, u.Host)
}

// NewHTTPClient creates a Chrome-fingerprinted tls-client bound to the given proxy URI.
// Supported schemes: "" / "direct", "http", "https", "socks5", "socks5h", "sstp", "vless", "ovpn", "openvpn".
func NewHTTPClient(ctx context.Context, proxyURI, profileName string, timeoutSec int, followRedirects bool) (*ClientBundle, error) {
	if timeoutSec <= 0 {
		timeoutSec = 45
	}
	jar := tls_client.NewCookieJar()
	prof := SelectProfile(profileName)
	opts := []tls_client.HttpClientOption{
		tls_client.WithTimeoutSeconds(timeoutSec),
		tls_client.WithClientProfile(prof),
		tls_client.WithCookieJar(jar),
		tls_client.WithDisableHttp3(),
	}
	if !followRedirects {
		opts = append(opts, tls_client.WithNotFollowRedirects())
	}

	cleanURI := NormalizeProxyURI(proxyURI)
	var sstpSess *SSTPSession
	var ovpnSess *OVPNSession

	if cleanURI != "" && !strings.EqualFold(cleanURI, "direct") {
		low := strings.ToLower(cleanURI)
		switch {
		case strings.HasPrefix(low, "sstp://"):
			target, err := ParseSSTPURL(cleanURI)
			if err != nil {
				return nil, fmt.Errorf("parse sstp uri: %w", err)
			}
			dialCtx, cancel := context.WithTimeout(ctx, 16*time.Second)
			sess, err := DialSSTPSession(dialCtx, target)
			cancel()
			if err != nil {
				return nil, fmt.Errorf("dial sstp %s:%d: %w", target.Host, target.Port, err)
			}
			sstpSess = sess
			opts = append(opts, tls_client.WithDialContext(sess.DialContext))
		case strings.HasPrefix(low, "ovpn://"), strings.HasPrefix(low, "openvpn://"):
			cfg, err := ParseOVPNURL(cleanURI)
			if err != nil {
				return nil, fmt.Errorf("parse ovpn uri: %w", err)
			}
			dialCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
			sess, err := DialOVPNSession(dialCtx, cfg)
			cancel()
			if err != nil {
				return nil, fmt.Errorf("dial ovpn %s:%d (%s): %w", cfg.RemoteHost, cfg.RemotePort, cfg.Proto, err)
			}
			ovpnSess = sess
			opts = append(opts, tls_client.WithDialContext(sess.DialContext))
		case strings.HasPrefix(low, "vless://"):
			vd, err := NewVLESSDialer(cleanURI)
			if err != nil {
				return nil, fmt.Errorf("init vless %s: %w", MaskProxyDisplay(cleanURI), err)
			}
			opts = append(opts, tls_client.WithDialContext(vd.DialContext))
		case strings.HasPrefix(low, "http://"), strings.HasPrefix(low, "https://"),
			strings.HasPrefix(low, "socks5://"), strings.HasPrefix(low, "socks5h://"):
			proxyForClient := cleanURI
			if strings.HasPrefix(low, "socks5h://") {
				proxyForClient = "socks5://" + cleanURI[len("socks5h://"):]
			}
			opts = append(opts, tls_client.WithProxyUrl(proxyForClient))
		default:
			return nil, fmt.Errorf("unsupported proxy scheme: %s", MaskProxyDisplay(cleanURI))
		}
	}

	client, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(), opts...)
	if err != nil {
		if sstpSess != nil {
			sstpSess.Close()
		}
		if ovpnSess != nil {
			ovpnSess.Close()
		}
		return nil, err
	}

	return &ClientBundle{
		Client:  client,
		Jar:     jar,
		sstp:    sstpSess,
		ovpn:    ovpnSess,
		Proxy:   cleanURI,
		Profile: profileName,
	}, nil
}

type dialBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *dialBufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// NewRawDialer establishes an upstream proxy transport (OVPN / SSTP / VLESS / SOCKS5 / HTTP) and returns
// a TCP dial function for local CONNECT bridging or streaming, alongside a cleanup close function.
func NewRawDialer(ctx context.Context, proxyURI string) (dialFn func(context.Context, string, string) (net.Conn, error), closeFn func(), err error) {
	cleanURI := NormalizeProxyURI(proxyURI)
	if cleanURI == "" || strings.EqualFold(cleanURI, "direct") {
		d := &net.Dialer{Timeout: 20 * time.Second}
		return d.DialContext, func() {}, nil
	}
	low := strings.ToLower(cleanURI)
	switch {
	case strings.HasPrefix(low, "sstp://"):
		target, pErr := ParseSSTPURL(cleanURI)
		if pErr != nil {
			return nil, nil, fmt.Errorf("parse sstp uri: %w", pErr)
		}
		dCtx, cancel := context.WithTimeout(ctx, 16*time.Second)
		sess, dErr := DialSSTPSession(dCtx, target)
		cancel()
		if dErr != nil {
			return nil, nil, fmt.Errorf("dial sstp %s:%d: %w", target.Host, target.Port, dErr)
		}
		return sess.DialContext, sess.Close, nil

	case strings.HasPrefix(low, "ovpn://"), strings.HasPrefix(low, "openvpn://"):
		cfg, pErr := ParseOVPNURL(cleanURI)
		if pErr != nil {
			return nil, nil, fmt.Errorf("parse ovpn uri: %w", pErr)
		}
		dCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
		sess, dErr := DialOVPNSession(dCtx, cfg)
		cancel()
		if dErr != nil {
			return nil, nil, fmt.Errorf("dial ovpn %s:%d (%s): %w", cfg.RemoteHost, cfg.RemotePort, cfg.Proto, dErr)
		}
		return sess.DialContext, sess.Close, nil

	case strings.HasPrefix(low, "vless://"):
		vd, vErr := NewVLESSDialer(cleanURI)
		if vErr != nil {
			return nil, nil, fmt.Errorf("init vless %s: %w", MaskProxyDisplay(cleanURI), vErr)
		}
		return vd.DialContext, func() {}, nil

	case strings.HasPrefix(low, "socks5://"), strings.HasPrefix(low, "socks5h://"):
		u, uErr := url.Parse(cleanURI)
		if uErr != nil {
			return nil, nil, uErr
		}
		var auth *xproxy.Auth
		if u.User != nil {
			pwd, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pwd}
		}
		sd, sErr := xproxy.SOCKS5("tcp", u.Host, auth, &net.Dialer{Timeout: 20 * time.Second})
		if sErr != nil {
			return nil, nil, sErr
		}
		if cd, ok := sd.(xproxy.ContextDialer); ok {
			return cd.DialContext, func() {}, nil
		}
		return func(_ context.Context, network, addr string) (net.Conn, error) {
			return sd.Dial(network, addr)
		}, func() {}, nil

	case strings.HasPrefix(low, "http://"), strings.HasPrefix(low, "https://"):
		u, uErr := url.Parse(cleanURI)
		if uErr != nil {
			return nil, nil, uErr
		}
		host := u.Host
		if u.Port() == "" {
			if strings.HasPrefix(low, "https://") {
				host = net.JoinHostPort(u.Hostname(), "443")
			} else {
				host = net.JoinHostPort(u.Hostname(), "80")
			}
		}
		var authHdr string
		if u.User != nil {
			pwd, _ := u.User.Password()
			authHdr = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pwd))
		}
		isHTTPS := strings.HasPrefix(low, "https://")
		return func(dCtx context.Context, network, addr string) (net.Conn, error) {
			nd := &net.Dialer{Timeout: 20 * time.Second}
			conn, dErr := nd.DialContext(dCtx, "tcp", host)
			if dErr != nil {
				return nil, dErr
			}
			if isHTTPS {
				tc := tls.Client(conn, &tls.Config{ServerName: u.Hostname()})
				if hErr := tc.HandshakeContext(dCtx); hErr != nil {
					_ = conn.Close()
					return nil, hErr
				}
				conn = tc
			}
			dl := time.Now().Add(20 * time.Second)
			if ctxDL, ok := dCtx.Deadline(); ok && ctxDL.Before(dl) {
				dl = ctxDL
			}
			_ = conn.SetDeadline(dl)
			stopWatch := context.AfterFunc(dCtx, func() { _ = conn.Close() })
			reqLine := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
			if authHdr != "" {
				reqLine += "Proxy-Authorization: " + authHdr + "\r\n"
			}
			reqLine += "\r\n"
			if _, wErr := io.WriteString(conn, reqLine); wErr != nil {
				stopWatch()
				_ = conn.Close()
				return nil, wErr
			}
			br := bufio.NewReader(conn)
			resp, rErr := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
			if !stopWatch() && dCtx.Err() != nil {
				if resp != nil {
					_ = resp.Body.Close()
				}
				_ = conn.Close()
				return nil, dCtx.Err()
			}
			if rErr != nil {
				_ = conn.Close()
				return nil, rErr
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				_ = conn.Close()
				return nil, fmt.Errorf("upstream CONNECT status %d", resp.StatusCode)
			}
			_ = conn.SetDeadline(time.Time{})
			if br.Buffered() > 0 {
				return &dialBufferedConn{Conn: conn, r: br}, nil
			}
			return conn, nil
		}, func() {}, nil

	default:
		return nil, nil, fmt.Errorf("unsupported proxy scheme: %s", MaskProxyDisplay(cleanURI))
	}
}
