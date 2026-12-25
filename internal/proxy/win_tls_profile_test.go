package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
)

type parsedClientHello struct {
	ciphers []uint16
	exts    []uint16
	alpn    []string
	groups  []uint16
	shares  []uint16
}

func parseRawClientHello(raw []byte) (parsedClientHello, error) {
	var out parsedClientHello
	if len(raw) < 44 || raw[0] != 0x16 || raw[5] != 0x01 {
		return out, fmt.Errorf("not a TLS ClientHello (len=%d)", len(raw))
	}
	pos := 43
	sidLen := int(raw[pos])
	pos += 1 + sidLen
	if pos+2 > len(raw) {
		return out, fmt.Errorf("truncated cipher len")
	}
	csLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	for i := 0; i < csLen; i += 2 {
		out.ciphers = append(out.ciphers, binary.BigEndian.Uint16(raw[pos+i:pos+i+2]))
	}
	pos += csLen
	compLen := int(raw[pos])
	pos += 1 + compLen
	if pos+2 > len(raw) {
		return out, fmt.Errorf("truncated ext len")
	}
	extLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(raw) {
		end = len(raw)
	}
	for pos+4 <= end {
		et := binary.BigEndian.Uint16(raw[pos : pos+2])
		el := int(binary.BigEndian.Uint16(raw[pos+2 : pos+4]))
		ev := raw[pos+4 : pos+4+el]
		out.exts = append(out.exts, et)
		switch et {
		case 0x0010: // ALPN
			if len(ev) >= 2 {
				ap := 2
				for ap < len(ev) {
					pl := int(ev[ap])
					ap++
					if ap+pl <= len(ev) {
						out.alpn = append(out.alpn, string(ev[ap:ap+pl]))
					}
					ap += pl
				}
			}
		case 0x000a: // supported_groups
			if len(ev) >= 2 {
				for gp := 2; gp+2 <= len(ev); gp += 2 {
					out.groups = append(out.groups, binary.BigEndian.Uint16(ev[gp:gp+2]))
				}
			}
		case 0x0033: // key_share
			if len(ev) >= 2 {
				sp := 2
				for sp+4 <= len(ev) {
					g := binary.BigEndian.Uint16(ev[sp : sp+2])
					kl := int(binary.BigEndian.Uint16(ev[sp+2 : sp+4]))
					out.shares = append(out.shares, g)
					sp += 4 + kl
				}
			}
		}
		pos += 4 + el
	}
	return out, nil
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func captureClientHello(t *testing.T, fn func(addr string)) parsedClientHello {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	rawCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		n, _ := io.ReadAtLeast(conn, buf, 5)
		if n > 0 {
			recLen := int(binary.BigEndian.Uint16(buf[3:5]))
			total := 5 + recLen
			if total > len(buf) {
				total = len(buf)
			}
			for n < total {
				m, rErr := conn.Read(buf[n:total])
				n += m
				if rErr != nil {
					break
				}
			}
			rawCh <- buf[:n]
		}
	}()
	go fn(ln.Addr().String())
	select {
	case raw := <-rawCh:
		ch, err := parseRawClientHello(raw)
		if err != nil {
			t.Fatalf("parseRawClientHello: %v", err)
		}
		return ch
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for ClientHello")
		return parsedClientHello{}
	}
}

func TestWinSChannelAndChrome154ClientHello(t *testing.T) {
	wantCiphers := []uint16{
		0x1302, 0x1301, 0xc02c, 0xc02b, 0xc030, 0xc02f, 0xc024, 0xc023,
		0xc028, 0xc027, 0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c,
		0x003d, 0x003c, 0x0035, 0x002f,
	}
	wantShares := []uint16{0x001d, 0x0017, 0x0018}

	checkSChannel := func(name string, ch parsedClientHello) {
		t.Helper()
		if !reflect.DeepEqual(ch.ciphers, wantCiphers) {
			t.Fatalf("%s ciphers mismatch:\ngot:  %#x\nwant: %#x", name, ch.ciphers, wantCiphers)
		}
		for _, c := range ch.ciphers {
			if isGREASE(c) {
				t.Fatalf("%s must not contain GREASE cipher %#x", name, c)
			}
		}
		for _, e := range ch.exts {
			if isGREASE(e) {
				t.Fatalf("%s must not contain GREASE ext %#x", name, e)
			}
		}
		if !reflect.DeepEqual(ch.alpn, []string{"http/1.1"}) {
			t.Fatalf("%s ALPN=%v, want [http/1.1]", name, ch.alpn)
		}
		if !reflect.DeepEqual(ch.shares, wantShares) {
			t.Fatalf("%s key shares=%#x, want %#x", name, ch.shares, wantShares)
		}
		hasPHA := false
		for _, e := range ch.exts {
			if e == 0x0031 {
				hasPHA = true
				break
			}
		}
		if !hasPHA {
			t.Fatalf("%s missing post_handshake_auth (0x0031) ext: %#x", name, ch.exts)
		}
	}

	// 1. tls-client HTTP with win_schannel
	chHTTP := captureClientHello(t, func(addr string) {
		b, err := NewHTTPClient(context.Background(), "", "win_schannel", 3, true)
		if err != nil {
			return
		}
		defer b.Close()
		req, _ := fhttp.NewRequest("GET", "https://"+addr+"/test", nil)
		_, _ = b.Client.Do(req)
	})
	checkSChannel("NewHTTPClient(win_schannel)", chHTTP)

	// 2. DialUTLS with win_schannel (#61)
	chWS61 := captureClientHello(t, func(addr string) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = DialUTLS(context.Background(), c, "hatch.metaaivm.com", "win_schannel", []string{"http/1.1"})
	})
	checkSChannel("DialUTLS(win_schannel)", chWS61)

	// 3. DialUTLS with chrome_154 (#64) -> must have GREASE and http/1.1-only ALPN override
	chWS64 := captureClientHello(t, func(addr string) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = DialUTLS(context.Background(), c, "hatch.metaaivm.com", "chrome_154", []string{"http/1.1"})
	})
	hasGREASE := false
	for _, c := range chWS64.ciphers {
		if isGREASE(c) {
			hasGREASE = true
			break
		}
	}
	if !hasGREASE {
		t.Fatalf("DialUTLS(chrome_154) missing GREASE cipher: %#x", chWS64.ciphers)
	}
	if !reflect.DeepEqual(chWS64.alpn, []string{"http/1.1"}) {
		t.Fatalf("DialUTLS(chrome_154) ALPN=%v, want [http/1.1]", chWS64.alpn)
	}
}

func TestNewSiblingBundleConcurrentCloseRaceFree(t *testing.T) {
	b := &ClientBundle{
		Proxy:   "socks5://127.0.0.1:1080",
		Profile: "chrome_154",
		ovpn:    &OVPNSession{},
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			sib, err := b.NewSiblingBundle(context.Background(), "", "chrome_154", 5)
			if err == nil && sib != nil {
				sib.Close()
			}
		}
	}()
	go func() {
		defer wg.Done()
		b.closeMu.Lock()
		b.ovpn = nil
		b.sstp = nil
		b.closeMu.Unlock()
	}()
	wg.Wait()
}
