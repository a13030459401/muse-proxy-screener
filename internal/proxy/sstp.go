package proxy

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type SSTPTarget struct {
	Host     string
	Port     int
	Username string
	Password string
	Verify   bool
}

func ParseSSTPURL(raw string) (*SSTPTarget, error) {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "#"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if !strings.Contains(s, "://") {
		s = "sstp://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	user := "vpn"
	pass := "vpn"
	if u.User != nil {
		if u.User.Username() != "" {
			user = u.User.Username()
		}
		if p, ok := u.User.Password(); ok {
			pass = p
		}
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("empty SSTP host")
	}
	port := 443
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p <= 0 || p > 65535 {
			return nil, fmt.Errorf("invalid SSTP port: %s", ps)
		}
		port = p
	}
	q := u.Query()
	verify := q.Get("verify") == "1" || q.Get("insecure") == "0"
	return &SSTPTarget{
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
		Verify:   verify,
	}, nil
}

// SSTPSession represents a live in-process userspace SSTP tunnel (zero root / zero TUN / zero listening ports).
type SSTPSession struct {
	tlsConn      *tls.Conn
	br           *bufio.Reader
	writeMu      sync.Mutex
	tunDev       tun.Device
	tunWriteMu   sync.RWMutex
	tnet         *netstack.Net
	LocalIP      netip.Addr
	lastRecv     atomic.Int64
	lastDataUsed atomic.Int64
	closed       atomic.Bool
	done         chan struct{}
	once         sync.Once
}

func (s *SSTPSession) IsClosed() bool {
	if s.closed.Load() {
		return true
	}
	last := s.lastRecv.Load()
	if last > 0 && time.Now().Unix()-last > 65 {
		s.Close()
		return true
	}
	return false
}

func (s *SSTPSession) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.closed.Store(true)
		close(s.done)
		if s.tlsConn != nil {
			_ = s.tlsConn.Close()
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

func (s *SSTPSession) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.IsClosed() {
		return nil, errors.New("sstp session closed")
	}
	dCtx := ctx
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > 15*time.Second {
		var cancel context.CancelFunc
		dCtx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	conn, err := s.tnet.DialContext(dCtx, "tcp4", addr)
	if err == nil {
		s.lastDataUsed.Store(time.Now().Unix())
	}
	return conn, err
}

func (s *SSTPSession) writeRaw(pkt []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.tlsConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := s.tlsConn.Write(pkt)
	_ = s.tlsConn.SetWriteDeadline(time.Time{})
	return err
}

func (s *SSTPSession) sendPPP(proto uint16, body []byte) error {
	total := 4 + 4 + len(body)
	if total > 4095 {
		return fmt.Errorf("PPP frame too large: %d", total)
	}
	frame := make([]byte, total)
	frame[0] = 0x10
	frame[1] = 0x00
	binary.BigEndian.PutUint16(frame[2:4], uint16(total))
	frame[4] = 0xff
	frame[5] = 0x03
	binary.BigEndian.PutUint16(frame[6:8], proto)
	copy(frame[8:], body)
	return s.writeRaw(frame)
}

func (s *SSTPSession) readSSTPPacket() (bool, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(s.br, hdr[:]); err != nil {
		return false, nil, err
	}
	isCtrl := (hdr[1] & 0x01) != 0
	length := int(binary.BigEndian.Uint16(hdr[2:4]) & 0x0FFF)
	if length < 4 {
		return false, nil, fmt.Errorf("invalid SSTP frame length: %d", length)
	}
	pkt := make([]byte, length)
	copy(pkt[:4], hdr[:])
	if length > 4 {
		if _, err := io.ReadFull(s.br, pkt[4:]); err != nil {
			return false, nil, err
		}
	}
	s.lastRecv.Store(time.Now().Unix())
	return isCtrl, pkt, nil
}

func parsePPPFrame(payload []byte) (uint16, []byte, bool) {
	if len(payload) < 2 {
		return 0, nil, false
	}
	if payload[0] == 0xff && payload[1] == 0x03 {
		payload = payload[2:]
	}
	if len(payload) == 0 {
		return 0, nil, false
	}
	if (payload[0] & 0x01) != 0 {
		return uint16(payload[0]), payload[1:], true
	}
	if len(payload) < 2 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint16(payload[:2]), payload[2:], true
}

func randomGUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("{%s-%s-%s-%s-%s}",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

// DialSSTPSession establishes an in-process SSTP tunnel directly to the target server.
func DialSSTPSession(ctx context.Context, target *SSTPTarget) (*SSTPSession, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 20 * time.Second,
	}
	addr := net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	rawConn, err := dialer.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return nil, err
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         target.Host,
		InsecureSkipVerify: !target.Verify,
	})

	handshakeDeadline := time.Now().Add(22 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(handshakeDeadline) {
		handshakeDeadline = dl
	}
	_ = tlsConn.SetDeadline(handshakeDeadline)

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	var certDER []byte
	if peers := tlsConn.ConnectionState().PeerCertificates; len(peers) > 0 {
		certDER = peers[0].Raw
	}

	req := fmt.Sprintf(
		"SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"Content-Length: 18446744073709551615\r\n"+
			"SSTPCORRELATIONID: %s\r\n\r\n",
		target.Host, randomGUID(),
	)
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(tlsConn, 32768)
	readBoundedHTTPLine := func() (string, error) {
		var buf []byte
		for {
			frag, err := br.ReadSlice('\n')
			if len(buf)+len(frag) > 4096 {
				return "", errors.New("SSTP HTTP header line too long")
			}
			buf = append(buf, frag...)
			if err == nil {
				return string(buf), nil
			}
			if err != bufio.ErrBufferFull {
				return "", err
			}
		}
	}
	statusLine, err := readBoundedHTTPLine()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("read SSTP HTTP status: %w", err)
	}
	if !strings.Contains(statusLine, " 200 ") {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("SSTP HTTP status rejected: %s", strings.TrimSpace(statusLine))
	}
	for hdrCnt := 0; ; hdrCnt++ {
		if hdrCnt >= 64 {
			_ = tlsConn.Close()
			return nil, errors.New("too many SSTP HTTP response headers")
		}
		line, err := readBoundedHTTPLine()
		if err != nil {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("read SSTP HTTP headers: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	sess := &SSTPSession{
		tlsConn: tlsConn,
		br:      br,
		done:    make(chan struct{}),
	}
	sess.lastRecv.Store(time.Now().Unix())

	// SSTP_MSG_CALL_CONNECT_REQUEST (PPP = 0x0001)
	ccReq := []byte{
		0x10, 0x01, 0x00, 0x0e,
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x01, 0x00, 0x06, 0x00, 0x01,
	}
	if _, err := tlsConn.Write(ccReq); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	var (
		hashProto    byte = 0x02
		nonce        [32]byte
		ourLCPAcked  bool
		srvLCPAcked  bool
		papSent      bool
		papOK        bool
		srvIPCPAcked bool
		wantDNSOpts  = true
		reqIP        [4]byte
		reqDNS1      [4]byte
		reqDNS2      [4]byte
		gotIP        bool
		lcpID        byte = 1
		ipcpID       byte = 1
	)

	buildIPCPReq := func() []byte {
		var opts []byte
		opts = append(opts, 0x03, 0x06, reqIP[0], reqIP[1], reqIP[2], reqIP[3])
		if wantDNSOpts {
			opts = append(opts, 0x81, 0x06, reqDNS1[0], reqDNS1[1], reqDNS1[2], reqDNS1[3])
			opts = append(opts, 0x83, 0x06, reqDNS2[0], reqDNS2[1], reqDNS2[2], reqDNS2[3])
		}
		pkt := make([]byte, 4+len(opts))
		pkt[0] = 1
		pkt[1] = ipcpID
		binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
		copy(pkt[4:], opts)
		return pkt
	}

	maybeSendPAP := func() error {
		if ourLCPAcked && srvLCPAcked && !papSent {
			papSent = true
			uBytes := []byte(target.Username)
			pBytes := []byte(target.Password)
			body := make([]byte, 4+1+len(uBytes)+1+len(pBytes))
			body[0] = 1
			body[1] = 1
			binary.BigEndian.PutUint16(body[2:4], uint16(len(body)))
			body[4] = byte(len(uBytes))
			copy(body[5:], uBytes)
			off := 5 + len(uBytes)
			body[off] = byte(len(pBytes))
			copy(body[off+1:], pBytes)
			return sess.sendPPP(0xC023, body)
		}
		return nil
	}

	for step := 0; step < 50; step++ {
		isCtrl, pkt, err := sess.readSSTPPacket()
		if err != nil {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("SSTP negotiation read: %w", err)
		}
		if isCtrl {
			if len(pkt) < 8 {
				continue
			}
			mtype := binary.BigEndian.Uint16(pkt[4:6])
			switch mtype {
			case 0x0002: // CALL_CONNECT_ACK
				if len(pkt) >= 48 {
					hashProto = pkt[15]
					copy(nonce[:], pkt[16:48])
				}
				if err := sess.sendPPP(0xC021, []byte{1, lcpID, 0x00, 0x04}); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
			case 0x0008: // ECHO_REQUEST
				_ = sess.writeRaw([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x09, 0x00, 0x00})
			case 0x0003, 0x0005, 0x0006:
				_ = tlsConn.Close()
				return nil, fmt.Errorf("SSTP control abort/disconnect (type=%d)", mtype)
			}
			continue
		}

		proto, body, ok := parsePPPFrame(pkt[4:])
		if !ok || len(body) < 4 {
			continue
		}
		code := body[0]
		pid := body[1]
		plen := int(binary.BigEndian.Uint16(body[2:4]))
		if plen < 4 || plen > len(body) {
			continue
		}
		opts := body[4:plen]

		switch proto {
		case 0xC021: // LCP
			switch code {
			case 1:
				needPAPNak := false
				for idx := 0; idx+2 <= len(opts); {
					ot, ol := opts[idx], int(opts[idx+1])
					if ol < 2 || idx+ol > len(opts) {
						break
					}
					if ot == 3 {
						authP := uint16(0)
						if ol >= 4 {
							authP = binary.BigEndian.Uint16(opts[idx+2 : idx+4])
						}
						if authP != 0xC023 {
							needPAPNak = true
						}
					}
					idx += ol
				}
				if needPAPNak {
					nak := []byte{3, pid, 0x00, 0x08, 0x03, 0x04, 0xC0, 0x23}
					if err := sess.sendPPP(0xC021, nak); err != nil {
						_ = tlsConn.Close()
						return nil, err
					}
				} else {
					ack := make([]byte, 4+len(opts))
					ack[0] = 2
					ack[1] = pid
					binary.BigEndian.PutUint16(ack[2:4], uint16(len(ack)))
					copy(ack[4:], opts)
					if err := sess.sendPPP(0xC021, ack); err != nil {
						_ = tlsConn.Close()
						return nil, err
					}
					srvLCPAcked = true
					if err := maybeSendPAP(); err != nil {
						_ = tlsConn.Close()
						return nil, err
					}
				}
			case 2:
				ourLCPAcked = true
				if err := maybeSendPAP(); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
			case 9:
				if err := sess.sendPPP(0xC021, []byte{10, pid, 0x00, 0x08, 0, 0, 0, 0}); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
			case 5:
				_ = tlsConn.Close()
				return nil, errors.New("PPP LCP terminated by peer")
			}

		case 0xC023: // PAP
			if code == 2 && !papOK {
				papOK = true
				useSHA256 := (hashProto & 0x02) != 0
				var hp byte = 0x01
				var certHash [32]byte
				var newHash func() hash.Hash
				if useSHA256 {
					hp = 0x02
					sum := sha256.Sum256(certDER)
					certHash = sum
					newHash = sha256.New
				} else {
					sum := sha1.Sum(certDER)
					copy(certHash[:20], sum[:])
					newHash = sha1.New
				}
				var hlak [32]byte
				cmkMac := hmac.New(newHash, hlak[:])
				cmkMac.Write([]byte("SSTP inner method derived CMK\x20\x00\x01"))
				cmk := cmkMac.Sum(nil)

				msg := make([]byte, 112)
				msg[0] = 0x10
				msg[1] = 0x01
				binary.BigEndian.PutUint16(msg[2:4], 112)
				binary.BigEndian.PutUint16(msg[4:6], 0x0004) // CALL_CONNECTED
				binary.BigEndian.PutUint16(msg[6:8], 1)
				msg[8] = 0
				msg[9] = 3 // SSTP_ATTRIB_CRYPTO_BINDING
				binary.BigEndian.PutUint16(msg[10:12], 104)
				msg[15] = hp
				copy(msg[16:48], nonce[:])
				copy(msg[48:80], certHash[:])

				compMac := hmac.New(newHash, cmk)
				compMac.Write(msg)
				copy(msg[80:112], compMac.Sum(nil))

				if err := sess.writeRaw(msg); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
				if err := sess.sendPPP(0x8021, buildIPCPReq()); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
			} else if code == 3 {
				_ = tlsConn.Close()
				return nil, errors.New("PPP PAP authentication rejected")
			}

		case 0x8021: // IPCP
			switch code {
			case 1:
				var unknown []byte
				for idx := 0; idx+2 <= len(opts); {
					ot, ol := opts[idx], int(opts[idx+1])
					if ol < 2 || idx+ol > len(opts) {
						break
					}
					if ot != 3 {
						unknown = append(unknown, opts[idx:idx+ol]...)
					}
					idx += ol
				}
				if len(unknown) > 0 {
					rej := make([]byte, 4+len(unknown))
					rej[0] = 4
					rej[1] = pid
					binary.BigEndian.PutUint16(rej[2:4], uint16(len(rej)))
					copy(rej[4:], unknown)
					_ = sess.sendPPP(0x8021, rej)
				} else {
					ack := make([]byte, 4+len(opts))
					ack[0] = 2
					ack[1] = pid
					binary.BigEndian.PutUint16(ack[2:4], uint16(len(ack)))
					copy(ack[4:], opts)
					if err := sess.sendPPP(0x8021, ack); err != nil {
						_ = tlsConn.Close()
						return nil, err
					}
					srvIPCPAcked = true
				}
			case 3:
				for idx := 0; idx+2 <= len(opts); {
					ot, ol := opts[idx], int(opts[idx+1])
					if ol < 2 || idx+ol > len(opts) {
						break
					}
					if ol == 6 {
						switch ot {
						case 0x03:
							copy(reqIP[:], opts[idx+2:idx+6])
						case 0x81:
							copy(reqDNS1[:], opts[idx+2:idx+6])
						case 0x83:
							copy(reqDNS2[:], opts[idx+2:idx+6])
						}
					}
					idx += ol
				}
				ipcpID++
				if err := sess.sendPPP(0x8021, buildIPCPReq()); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
			case 4:
				wantDNSOpts = false
				ipcpID++
				if err := sess.sendPPP(0x8021, buildIPCPReq()); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
			case 2:
				for idx := 0; idx+2 <= len(opts); {
					ot, ol := opts[idx], int(opts[idx+1])
					if ol < 2 || idx+ol > len(opts) {
						break
					}
					if ol == 6 {
						switch ot {
						case 0x03:
							copy(reqIP[:], opts[idx+2:idx+6])
							gotIP = true
						case 0x81:
							copy(reqDNS1[:], opts[idx+2:idx+6])
						case 0x83:
							copy(reqDNS2[:], opts[idx+2:idx+6])
						}
					}
					idx += ol
				}
			}
			if gotIP && srvIPCPAcked {
				goto ipcpReady
			}

		default:
			if proto >= 0x8000 {
				lcpID++
				rej := make([]byte, 6+len(body))
				rej[0] = 8
				rej[1] = lcpID
				binary.BigEndian.PutUint16(rej[2:4], uint16(len(rej)))
				binary.BigEndian.PutUint16(rej[4:6], proto)
				copy(rej[6:], body)
				_ = sess.sendPPP(0xC021, rej)
			}
		}
	}

	_ = tlsConn.Close()
	return nil, errors.New("IPCP did not complete within handshake limit")

ipcpReady:
	_ = tlsConn.SetDeadline(time.Time{})
	localAddr := netip.AddrFrom4(reqIP)
	var dnsList []netip.Addr
	addDNS := func(a netip.Addr) {
		if !a.IsValid() || a.IsUnspecified() {
			return
		}
		for _, existing := range dnsList {
			if existing == a {
				return
			}
		}
		dnsList = append(dnsList, a)
	}
	addDNS(netip.AddrFrom4(reqDNS1))
	addDNS(netip.AddrFrom4(reqDNS2))
	addDNS(netip.MustParseAddr("1.1.1.1"))
	addDNS(netip.MustParseAddr("8.8.8.8"))

	tunDev, tnet, err := netstack.CreateNetTUN([]netip.Addr{localAddr}, dnsList, 1360)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("CreateNetTUN: %w", err)
	}
	sess.tunDev = tunDev
	sess.tnet = tnet
	sess.LocalIP = localAddr
	sess.lastDataUsed.Store(time.Now().Unix())

	go func() {
		defer sess.Close()
		for {
			isCtrl, pkt, err := sess.readSSTPPacket()
			if err != nil {
				return
			}
			if isCtrl {
				if len(pkt) < 6 {
					continue
				}
				mtype := binary.BigEndian.Uint16(pkt[4:6])
				switch mtype {
				case 0x0008:
					_ = sess.writeRaw([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x09, 0x00, 0x00})
				case 0x0005, 0x0006:
					_ = sess.writeRaw([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x07, 0x00, 0x00})
					return
				}
				continue
			}
			proto, body, ok := parsePPPFrame(pkt[4:])
			if !ok || len(body) == 0 {
				continue
			}
			switch proto {
			case 0x0021:
				pktCopy := append([]byte(nil), body...)
				sess.tunWriteMu.RLock()
				if !sess.closed.Load() {
					_, _ = tunDev.Write([][]byte{pktCopy}, 0)
				}
				sess.tunWriteMu.RUnlock()
			case 0xC021:
				if len(body) >= 4 {
					if body[0] == 9 {
						_ = sess.sendPPP(0xC021, []byte{10, body[1], 0x00, 0x08, 0, 0, 0, 0})
					} else if body[0] == 5 {
						return
					}
				}
			}
		}
	}()

	go func() {
		defer sess.Close()
		buf := make([]byte, 2048)
		sizes := make([]int, 1)
		bufs := [][]byte{buf}
		for {
			n, err := tunDev.Read(bufs, sizes, 0)
			if err != nil || n == 0 {
				return
			}
			if sizes[0] > 0 && !sess.closed.Load() {
				if err := sess.sendPPP(0x0021, buf[:sizes[0]]); err != nil {
					go sess.Close()
				}
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sess.done:
				return
			case <-ticker.C:
				if sess.IsClosed() {
					return
				}
				if err := sess.writeRaw([]byte{0x10, 0x01, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00}); err != nil {
					sess.Close()
					return
				}
			}
		}
	}()

	return sess, nil
}
