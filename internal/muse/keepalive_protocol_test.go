package muse

import "testing"

func TestNormalizeKeepaliveProtocol(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", KeepaliveProtocolAuto},
		{"auto", KeepaliveProtocolAuto},
		{"match", KeepaliveProtocolAuto},
		{"original", KeepaliveProtocolAuto},
		{"unknown", KeepaliveProtocolAuto},
		{"windows", ClientModeWindows},
		{"win", ClientModeWindows},
		{"WINDOWS", ClientModeWindows},
		{"ios", ClientModeIOS},
		{"IOS", ClientModeIOS},
		{"iphone", ClientModeIOS},
		{"mobile_ios", ClientModeIOS},
	}
	for _, tc := range cases {
		if got := NormalizeKeepaliveProtocol(tc.in); got != tc.want {
			t.Fatalf("NormalizeKeepaliveProtocol(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveAccountKeepaliveProtocol(t *testing.T) {
	if got := resolveAccountKeepaliveProtocol("auto", ClientModeIOS); got != ClientModeIOS {
		t.Fatalf("auto+ios = %q, want ios", got)
	}
	if got := resolveAccountKeepaliveProtocol("auto", ClientModeWindows); got != ClientModeWindows {
		t.Fatalf("auto+windows = %q, want windows", got)
	}
	if got := resolveAccountKeepaliveProtocol("auto", ClientModeAndroid); got != ClientModeAndroid {
		t.Fatalf("auto+android = %q, want android", got)
	}
	if got := resolveAccountKeepaliveProtocol("auto", ""); got != ClientModeIOS {
		t.Fatalf("auto+empty = %q, want ios", got)
	}
	if got := resolveAccountKeepaliveProtocol("windows", ClientModeIOS); got != ClientModeWindows {
		t.Fatalf("windows+ios = %q, want windows", got)
	}
	if got := resolveAccountKeepaliveProtocol("ios", ClientModeWindows); got != ClientModeIOS {
		t.Fatalf("ios+windows = %q, want ios", got)
	}
}
