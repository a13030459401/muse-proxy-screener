package proxy

import (
	"context"
	"fmt"
	"net"
	"strings"

	http2 "github.com/bogdanfinn/fhttp/http2"
	"github.com/bogdanfinn/tls-client/profiles"
	utls "github.com/bogdanfinn/utls"
)

// WinSChannelClientHelloSpec returns a ClientHelloSpec captured verbatim from
// Windows 11 .NET HttpClient (SChannel) with zero GREASE, exact 20 cipher suites,
// 3 key shares (X25519, P-256, P-384), post_handshake_auth (0x0031), and exact extension order.
func WinSChannelClientHelloSpec(alpn []string) utls.ClientHelloSpec {
	exts := []utls.TLSExtension{
		&utls.SNIExtension{},
		&utls.SupportedVersionsExtension{Versions: []uint16{
			utls.VersionTLS13,
			utls.VersionTLS12,
			utls.VersionTLS11,
			utls.VersionTLS10,
		}},
		&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
			0x0804, // RSA-PSS-SHA256
			0x0805, // RSA-PSS-SHA384
			0x0806, // RSA-PSS-SHA512
			0x0401, // RSA-PKCS1-SHA256
			0x0501, // RSA-PKCS1-SHA384
			0x0201, // RSA-PKCS1-SHA1
			0x0403, // ECDSA-P256-SHA256
			0x0503, // ECDSA-P384-SHA384
			0x0203, // ECDSA-SHA1
			0x0202, // DSA-SHA1 (Windows SChannel legacy)
			0x0601, // RSA-PKCS1-SHA512
			0x0603, // ECDSA-P521-SHA512
		}},
	}
	if len(alpn) > 0 {
		exts = append(exts, &utls.ALPNExtension{AlpnProtocols: alpn})
	}
	exts = append(exts,
		&utls.SessionTicketExtension{},
		&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
			utls.X25519,
			utls.CurveP256,
			utls.CurveP384,
		}},
		&utls.SupportedPointsExtension{SupportedPoints: []byte{0x00}},
		&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
			{Group: utls.X25519},
			{Group: utls.CurveP256},
			{Group: utls.CurveP384},
		}},
		&utls.GenericExtension{Id: 0x0031}, // post_handshake_auth
		&utls.UtlsExtendedMasterSecretExtension{},
		&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateOnceAsClient},
		&utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}},
	)
	return utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS10,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			0x1302, // TLS_AES_256_GCM_SHA384
			0x1301, // TLS_AES_128_GCM_SHA256
			0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
			0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
			0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
			0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
			0xc024, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384
			0xc023, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256
			0xc028, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
			0xc027, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
			0xc00a, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
			0xc009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
			0xc014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
			0xc013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
			0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
			0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
			0x003d, // TLS_RSA_WITH_AES_256_CBC_SHA256
			0x003c, // TLS_RSA_WITH_AES_128_CBC_SHA256
			0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
			0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
		},
		CompressionMethods: []uint8{0x00},
		Extensions:         exts,
	}
}

// WinSChannelClientHelloID builds a custom bogdanfinn/utls ClientHelloID for Windows 11 SChannel.
func WinSChannelClientHelloID(alpn []string) utls.ClientHelloID {
	alpnCopy := append([]string(nil), alpn...)
	return utls.ClientHelloID{
		Client:  "WindowsSChannel",
		Version: "11",
		SpecFactory: func() (utls.ClientHelloSpec, error) {
			return WinSChannelClientHelloSpec(alpnCopy), nil
		},
	}
}

// WindowsSChannelProfile matches official Windows Muse 7.16.0.0 .NET HttpClient SChannel TLS + HTTP/1.1.
var WindowsSChannelProfile = profiles.NewClientProfile(
	WinSChannelClientHelloID([]string{"http/1.1"}),
	map[http2.SettingID]uint32{
		http2.SettingHeaderTableSize:      65536,
		http2.SettingEnablePush:           0,
		http2.SettingMaxConcurrentStreams: 100,
		http2.SettingInitialWindowSize:    65536,
		http2.SettingMaxFrameSize:         16384,
	},
	[]http2.SettingID{
		http2.SettingHeaderTableSize,
		http2.SettingEnablePush,
		http2.SettingMaxConcurrentStreams,
		http2.SettingInitialWindowSize,
		http2.SettingMaxFrameSize,
	},
	[]string{":method", ":authority", ":scheme", ":path"},
	15663105,
	nil,
	nil,
	0,
	false,
	nil,
	nil,
	0,
	nil,
	false,
)

// DialUTLS performs a uTLS handshake on an established TCP/tunnel connection using the named profile.
// When alpnOverride is non-empty, the profile's ALPN extension is replaced so WebSocket upgrades
// always negotiate http/1.1 while preserving all other ClientHello fields.
func DialUTLS(ctx context.Context, rawConn net.Conn, serverName, profileName string, alpnOverride []string) (net.Conn, error) {
	prof := SelectProfile(profileName)
	spec, err := prof.GetClientHelloSpec()
	if err == nil {
		if len(alpnOverride) > 0 {
			alpnCopy := append([]string(nil), alpnOverride...)
			replaced := false
			for i, ext := range spec.Extensions {
				if _, ok := ext.(*utls.ALPNExtension); ok {
					spec.Extensions[i] = &utls.ALPNExtension{AlpnProtocols: alpnCopy}
					replaced = true
					break
				}
			}
			if !replaced {
				spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: alpnCopy})
			}
		}
		uConn := utls.UClient(rawConn, &utls.Config{ServerName: serverName}, utls.HelloCustom, false, len(alpnOverride) == 1 && alpnOverride[0] == "http/1.1", true)
		if err := uConn.ApplyPreset(&spec); err != nil {
			return nil, fmt.Errorf("utls apply preset (%s): %w", strings.TrimSpace(profileName), err)
		}
		if err := uConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("utls handshake (%s): %w", strings.TrimSpace(profileName), err)
		}
		return uConn, nil
	}
	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName: serverName,
		NextProtos: append([]string(nil), alpnOverride...),
	}, prof.GetClientHelloId(), false, len(alpnOverride) == 1 && alpnOverride[0] == "http/1.1", true)
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("utls handshake (%s): %w", strings.TrimSpace(profileName), err)
	}
	return uConn, nil
}
