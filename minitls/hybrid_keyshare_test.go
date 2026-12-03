package minitls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/reclaimprotocol/reclaim-tee/shared"
)

func TestClientHelloOffersHybridBelowX25519(t *testing.T) {
	c := NewClientWithConfig(nil, &Config{})
	hello, err := c.buildClientHello("example.com")
	if err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	extensions := parseClientHelloExtensions(t, hello)

	// Pinned wire IDs and order; not derived from offeredKeyGroups.
	want := []uint16{0x001d, 0x11ec, 0x0017, 0x0018, 0x0019}

	groupsExt := extensions[extensionSupportedGroups]
	if len(groupsExt) < 2 || int(binary.BigEndian.Uint16(groupsExt)) != len(groupsExt)-2 {
		t.Fatalf("malformed supported_groups %x", groupsExt)
	}
	var groups []uint16
	for i := 2; i+1 < len(groupsExt); i += 2 {
		groups = append(groups, binary.BigEndian.Uint16(groupsExt[i:]))
	}
	if !slices.Equal(groups, want) {
		t.Fatalf("supported_groups = %#v, want %#v", groups, want)
	}

	sharesExt := extensions[extensionKeyShare]
	if len(sharesExt) < 2 || int(binary.BigEndian.Uint16(sharesExt)) != len(sharesExt)-2 {
		t.Fatalf("malformed key_share length")
	}
	var shareGroups []uint16
	shares := make(map[uint16][]byte)
	for offset := 2; offset < len(sharesExt); {
		if len(sharesExt)-offset < 4 {
			t.Fatal("truncated key_share entry")
		}
		group := binary.BigEndian.Uint16(sharesExt[offset:])
		size := int(binary.BigEndian.Uint16(sharesExt[offset+2:]))
		offset += 4
		if size > len(sharesExt)-offset {
			t.Fatal("key_share entry exceeds extension")
		}
		shareGroups = append(shareGroups, group)
		shares[group] = sharesExt[offset : offset+size]
		offset += size
	}
	if !slices.Equal(shareGroups, want) {
		t.Fatalf("key_share order = %#v, want %#v (must match supported_groups)", shareGroups, want)
	}

	hybrid := shares[0x11ec]
	if len(hybrid) != mlkem.EncapsulationKeySize768+32 {
		t.Fatalf("hybrid share is %d bytes, want %d", len(hybrid), mlkem.EncapsulationKeySize768+32)
	}
	if !bytes.Equal(hybrid[mlkem.EncapsulationKeySize768:], shares[0x001d]) {
		t.Fatal("hybrid share must carry the same X25519 point as the X25519 share")
	}
}

func TestHybridKeyExchangeInterop(t *testing.T) {
	const serverName = "pq.test"
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate, roots := testTLSCertificateWithLeafKey(t, serverName, leafKey, x509.KeyUsageDigitalSignature)
	shared.SetRootCAPool(roots)
	t.Cleanup(func() { shared.SetRootCAPool(nil) })

	tests := []struct {
		name        string
		maxVersion  uint16
		serverPrefs []tls.CurveID
		want        tls.CurveID
	}{
		{"server default prefers hybrid", tls.VersionTLS13, nil, tls.X25519MLKEM768},
		{"server hybrid only", tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768}, tls.X25519MLKEM768},
		{"server without hybrid keeps X25519", tls.VersionTLS13, []tls.CurveID{tls.X25519, tls.CurveP256}, tls.X25519},
		{"server P-256 only", tls.VersionTLS13, []tls.CurveID{tls.CurveP256}, tls.CurveP256},
		{"TLS 1.2 server ignores hybrid group", tls.VersionTLS12, nil, tls.X25519},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()
			deadline := time.Now().Add(5 * time.Second)
			if err := clientConn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := serverConn.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}

			var serverCurve tls.CurveID
			serverDone := make(chan error, 1)
			go func() {
				server := tls.Server(serverConn, &tls.Config{
					Certificates:           []tls.Certificate{certificate},
					MinVersion:             tls.VersionTLS12,
					MaxVersion:             tt.maxVersion,
					CurvePreferences:       tt.serverPrefs,
					SessionTicketsDisabled: true,
				})
				err := server.Handshake()
				serverCurve = server.ConnectionState().CurveID
				serverDone <- err
			}()

			client := NewClientWithConfig(clientConn, &Config{})
			if err := client.Handshake(serverName); err != nil {
				t.Fatalf("minitls handshake: %v", err)
			}
			if err := <-serverDone; err != nil {
				t.Fatalf("server handshake: %v", err)
			}
			if client.GetNegotiatedVersion() != tt.maxVersion {
				t.Fatalf("negotiated 0x%04x, want 0x%04x", client.GetNegotiatedVersion(), tt.maxVersion)
			}
			if serverCurve != tt.want {
				t.Fatalf("server negotiated %v, want %v", serverCurve, tt.want)
			}
			if client.GetKeyGroup() != uint16(tt.want) {
				t.Fatalf("client key group 0x%04x, want 0x%04x", client.GetKeyGroup(), uint16(tt.want))
			}
		})
	}
}

func TestHybridServerShareValidation(t *testing.T) {
	validLen := mlkem.CiphertextSize768 + 32

	c := NewClientWithConfig(nil, &Config{})
	if _, err := c.keyShareSecret(X25519MLKEM768, make([]byte, validLen)); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("hybrid secret without our keys: %v", err)
	}

	if _, err := c.buildClientHello("example.com"); err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	for _, size := range []int{0, 32, mlkem.CiphertextSize768, validLen - 1, validLen + 1} {
		if _, err := c.keyShareSecret(X25519MLKEM768, make([]byte, size)); err == nil || !strings.Contains(err.Error(), "length") {
			t.Fatalf("hybrid share of %d bytes: %v", size, err)
		}
	}

	// Right length, but the all-zero X25519 point is low order and must fail.
	if _, err := c.keyShareSecret(X25519MLKEM768, make([]byte, validLen)); err == nil {
		t.Fatal("low-order X25519 point in hybrid share was accepted")
	}

	// SecP256r1MLKEM768 is not offered, so a ServerHello selecting it is rejected.
	fresh := NewClientWithConfig(nil, &Config{})
	if _, err := fresh.parseKeyShare([]byte{0x11, 0xeb, 0x00, 0x01, 0x00}); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unoffered hybrid group: %v", err)
	}
	if fresh.GetKeyGroup() != 0 {
		t.Fatalf("rejected group leaked into GetKeyGroup: 0x%04x", fresh.GetKeyGroup())
	}
}

func TestTLS12OnlyClientHelloOmitsHybrid(t *testing.T) {
	c := NewClientWithConfig(nil, &Config{MinVersion: VersionTLS12, MaxVersion: VersionTLS12})
	hello, err := c.buildClientHello("example.com")
	if err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	groupsExt := parseClientHelloExtensions(t, hello)[extensionSupportedGroups]
	want := []byte{0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19}
	if !bytes.Equal(groupsExt, want) {
		t.Fatalf("TLS 1.2-only supported_groups = %x, want %x", groupsExt, want)
	}
	if c.clientMLKEM768 != nil || c.clientPrivateKeyX25519 != nil || c.clientPrivateKeyP521 != nil {
		t.Fatal("TLS 1.2-only hello generated unused key shares")
	}
	if _, present := parseClientHelloExtensions(t, hello)[extensionKeyShare]; present {
		t.Fatal("TLS 1.2-only hello sent key_share")
	}
}

func TestServerKeyShareRequiresExactLength(t *testing.T) {
	c := NewClientWithConfig(nil, &Config{})
	if _, err := c.buildClientHello("example.com"); err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	share := append([]byte{0x00, 0x1d, 0x00, 0x20}, bytes.Repeat([]byte{9}, 32)...)
	if _, err := c.parseKeyShare(share); err != nil {
		t.Fatalf("exact X25519 key_share rejected: %v", err)
	}
	if _, err := c.parseKeyShare(append(share, 0x00)); err == nil || !strings.Contains(err.Error(), "length") {
		t.Fatalf("key_share with trailing byte: %v", err)
	}
}

func TestServerHelloGroupMustMatchHelloRetryRequest(t *testing.T) {
	c := NewClientWithConfig(nil, &Config{})
	if _, err := c.buildClientHello("example.com"); err != nil {
		t.Fatalf("buildClientHello: %v", err)
	}
	if _, err := c.buildClientHelloForHRR("example.com", secp256r1, nil); err != nil {
		t.Fatalf("buildClientHelloForHRR: %v", err)
	}

	for _, group := range []uint16{X25519, X25519MLKEM768} {
		share := []byte{byte(group >> 8), byte(group), 0x00, 0x01, 0x00}
		if _, err := c.parseKeyShare(share); err == nil || !strings.Contains(err.Error(), "differs from HelloRetryRequest") {
			t.Fatalf("ServerHello group 0x%04x after HRR(P-256): %v", group, err)
		}
	}
	if _, err := c.parseKeyShare([]byte{0x00, 0x17, 0x00, 0x01, 0x04}); err != nil {
		t.Fatalf("ServerHello with the HRR group was rejected: %v", err)
	}
	if c.GetKeyGroup() != secp256r1 {
		t.Fatalf("key group 0x%04x, want P-256", c.GetKeyGroup())
	}
}
