package proxy

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"muse-go/internal/openvpn"
)

func TestParseAndFormatOVPNURL(t *testing.T) {
	compact := "ovpn://vpn:vpn@106.172.204.253:1597?proto=tcp&cipher=AES-128-CBC&auth=SHA1&profile=vpngate"
	cfg, err := ParseOVPNURL(compact)
	if err != nil {
		t.Fatalf("ParseOVPNURL compact err: %v", err)
	}
	if cfg.RemoteHost != "106.172.204.253" || cfg.RemotePort != 1597 || cfg.Proto != "tcp" || cfg.Cipher != "AES-128-CBC" || cfg.Auth != "SHA1" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if !MatchesDefaultVPNGateCerts(string(cfg.CA), string(cfg.Cert), string(cfg.Key)) {
		t.Fatalf("expected built-in VPNGate certs to match")
	}

	rawProfile := `client
dev tun
proto udp
remote 198.51.100.10 1194
cipher AES-128-CBC
auth SHA1
<ca>
` + DefaultVPNGateCA + `
</ca>
<cert>
` + DefaultVPNGateCert + `
</cert>
<key>
` + DefaultVPNGateKey + `
</key>
`
	cfgProf, uri, err := ParseOVPNProfileText(rawProfile, "", 0, "", "vpn", "vpn")
	if err != nil {
		t.Fatalf("ParseOVPNProfileText err: %v", err)
	}
	if cfgProf.RemoteHost != "198.51.100.10" || cfgProf.RemotePort != 1194 || cfgProf.Proto != "udp" {
		t.Fatalf("unexpected profile parse: %+v", cfgProf)
	}
	if !strings.Contains(uri, "profile=vpngate") || strings.Contains(uri, "ovpn_b64=") {
		t.Fatalf("expected compact profile=vpngate URI for default certs, got %s", uri)
	}

	// Non-default CA/cert/key roundtrip via ovpn_b64 (use a modified CA comment so MatchesDefault returns false cleanly while staying valid PEM)
	customProfile := `client
dev tun
proto tcp
remote 198.51.100.20 1443
cipher AES-128-CBC
auth SHA1
<ca>
` + DefaultVPNGateCA + DefaultVPNGateCA + `
</ca>
<cert>
` + DefaultVPNGateCert + `
</cert>
<key>
` + DefaultVPNGateKey + `
</key>
`
	_, customURI, err := ParseOVPNProfileText(customProfile, "", 0, "", "alice", "s3cr3t")
	if err != nil {
		t.Fatalf("ParseOVPNProfileText custom err: %v", err)
	}
	if !strings.Contains(customURI, "ovpn_b64=") {
		t.Fatalf("expected ovpn_b64 in custom URI, got %s", customURI)
	}
	cfgRound, err := ParseOVPNURL(customURI)
	if err != nil {
		t.Fatalf("ParseOVPNURL roundtrip err: %v", err)
	}
	if cfgRound.RemoteHost != "198.51.100.20" || cfgRound.RemotePort != 1443 || cfgRound.Username != "alice" || cfgRound.Password != "s3cr3t" {
		t.Fatalf("unexpected roundtrip config: %+v", cfgRound)
	}
	masked := MaskProxyDisplay(customURI)
	if strings.Contains(masked, "alice") || strings.Contains(masked, "s3cr3t") || strings.Contains(masked, "ovpn_b64") {
		t.Fatalf("MaskProxyDisplay leaked sensitive/query parts: %s", masked)
	}
}

func TestLiveOVPN(t *testing.T) {
	uri := strings.TrimSpace(os.Getenv("MUSE_TEST_OVPN"))
	if uri == "" {
		t.Skip("MUSE_TEST_OVPN not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	bundle, err := NewHTTPClient(ctx, uri, "chrome131", 30, false)
	if err != nil {
		t.Fatalf("NewHTTPClient(%s) failed: %v", MaskProxyDisplay(uri), err)
	}
	defer bundle.Close()

	resp, err := bundle.Client.Get("http://ip-api.com/json")
	if err != nil {
		t.Fatalf("ip-api GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "countryCode") {
		t.Fatalf("unexpected ip-api response HTTP %d: %s", resp.StatusCode, string(body))
	}
	t.Logf("ip-api: %s", strings.TrimSpace(string(body)))

	mresp, err := bundle.Client.Get("https://muse.ai/")
	if err != nil {
		t.Fatalf("muse.ai GET failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, mresp.Body)
	_ = mresp.Body.Close()
	if mresp.StatusCode != 200 {
		t.Fatalf("unexpected muse.ai HTTP %d", mresp.StatusCode)
	}
	t.Logf("muse.ai HTTP %d OK", mresp.StatusCode)
}

func TestV161OVPNPushPingAndEffectiveInterval(t *testing.T) {
	push, err := openvpn.ParsePushReply("PUSH_REPLY,route-gateway 10.211.0.1,ping 3,ping-restart 10,ifconfig 10.211.1.5 255.255.0.0")
	if err != nil {
		t.Fatalf("ParsePushReply(ping/ping-restart): %v", err)
	}
	if push.PingInterval != 3*time.Second || push.PingRestart != 10*time.Second {
		t.Fatalf("unexpected ping settings parsed: ping=%s ping_restart=%s", push.PingInterval, push.PingRestart)
	}
	if got := effectiveOVPNPingInterval(push); got != 3*time.Second {
		t.Fatalf("expected effective ping interval 3s, got %s", got)
	}

	pushKA, err := openvpn.ParsePushReply("PUSH_REPLY,keepalive 10 30,ifconfig 10.8.0.6 255.255.255.0")
	if err != nil {
		t.Fatalf("ParsePushReply(keepalive): %v", err)
	}
	if pushKA.PingInterval != 10*time.Second || pushKA.PingRestart != 30*time.Second {
		t.Fatalf("unexpected keepalive parsed: ping=%s ping_restart=%s", pushKA.PingInterval, pushKA.PingRestart)
	}
	if got := effectiveOVPNPingInterval(pushKA); got != 8*time.Second {
		t.Fatalf("expected clamped max effective ping interval 8s, got %s", got)
	}

	pushTiny, err := openvpn.ParsePushReply("PUSH_REPLY,ping-restart 3,ifconfig 10.8.0.7 255.255.255.0")
	if err != nil {
		t.Fatalf("ParsePushReply(tiny): %v", err)
	}
	if got := effectiveOVPNPingInterval(pushTiny); got != 2*time.Second {
		t.Fatalf("expected clamped min effective ping interval 2s, got %s", got)
	}

	if got := effectiveOVPNPingInterval(nil); got != 5*time.Second {
		t.Fatalf("expected default effective ping interval 5s, got %s", got)
	}
}
