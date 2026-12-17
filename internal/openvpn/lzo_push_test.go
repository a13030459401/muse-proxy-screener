package openvpn

import (
	"testing"
	"time"
)

func TestV161PushPingOptionsAndLZOPingFrame(t *testing.T) {
	push, err := ParsePushReply("PUSH_REPLY,ping 4,ping-restart 12,ifconfig 10.211.0.2 255.255.0.0")
	if err != nil {
		t.Fatalf("ParsePushReply failed: %v", err)
	}
	if push.PingInterval != 4*time.Second || push.PingRestart != 12*time.Second {
		t.Fatalf("unexpected ping fields: %+v", push)
	}

	framed, err := lzo1xCompressSafe(openVPNPingPacket)
	if err != nil {
		t.Fatalf("lzo1xCompressSafe ping failed: %v", err)
	}
	if len(framed) != 1+len(openVPNPingPacket) || framed[0] != lzoCompressNone {
		t.Fatalf("unexpected framed ping header/len: %x", framed)
	}
	plain, err := lzo1xDecompressSafe(framed)
	if err != nil {
		t.Fatalf("lzo1xDecompressSafe ping failed: %v", err)
	}
	if !IsPingPacket(plain) {
		t.Fatalf("expected IsPingPacket=true after LZO unwrap, got %x", plain)
	}
}
