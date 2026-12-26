//go:build !pq_required

package enclavetls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"golang.org/x/crypto/acme"
)

func checkTLS12(t *testing.T, got tls12Result) {
	t.Helper()
	if got.clientErr != nil || got.serverErr != nil {
		t.Errorf("client %v, server %v", got.clientErr, got.serverErr)
		return
	}
	if got.server.Version != tls.VersionTLS12 || !got.legacy || !slices.Contains(tls12Suites, got.server.CipherSuite) || got.client.NegotiatedProtocol != "http/1.1" {
		t.Errorf("negotiated %x %s %q", got.server.Version, tls.CipherSuiteName(got.server.CipherSuite), got.client.NegotiatedProtocol)
	}
	if got.exporterErr == nil {
		t.Error("a TLS 1.2 connection must not yield an attestation exporter")
	}
	if !bytes.Equal(got.leaf, got.client.PeerCertificates[0].Raw) {
		t.Error("selected leaf is not the one the client saw")
	}
	if got.client.DidResume {
		t.Error("TLS 1.2 tickets must be off")
	}
}

func checkTLS13(t *testing.T, got tls12Result, resumed bool) {
	t.Helper()
	if got.clientErr != nil || got.serverErr != nil || got.exporterErr != nil {
		t.Errorf("client %v, server %v, exporter %v", got.clientErr, got.serverErr, got.exporterErr)
		return
	}
	if got.server.Version != tls.VersionTLS13 || got.legacy || got.client.DidResume != resumed || !bytes.Equal(got.leaf, got.client.PeerCertificates[0].Raw) {
		t.Errorf("version %x, resumed %v", got.server.Version, got.client.DidResume)
	}
}

func TestTLS12AndTLS13ShareAHost(t *testing.T) {
	g := newTLS12Gateway(t)
	modern := &tls.Config{ServerName: tls12Host, MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	old := tls12Client()
	old.ClientSessionCache, old.NextProtos = tls.NewLRUClientSessionCache(4), []string{"h2", "http/1.1"}

	checkTLS13(t, g.dial(t, modern), false)
	checkTLS12(t, g.dial(t, old))
	checkTLS12(t, g.dial(t, old))
	checkTLS13(t, g.dial(t, modern), true) // the 1.2 clients did not disturb the ticket key

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { checkTLS12(t, g.dial(t, old)) })
		wg.Go(func() {
			checkTLS13(t, g.dial(t, &tls.Config{ServerName: tls12Host, MinVersion: tls.VersionTLS12}), false)
		})
	}
	wg.Wait()

	for _, host := range tls12Hosts[1:] {
		checkTLS13(t, g.dial(t, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}), false)
	}
}

func TestTLS12KeepsTheDowngradeMarker(t *testing.T) {
	// The hello a 1.3 client's peer sees once someone strips 1.3 from it.
	old := tls12Client()
	old.NextProtos = []string{"http/1.1"}
	got := newTLS12Gateway(t).dial(t, old)
	checkTLS12(t, got)
	// Record header 5, handshake header 4, legacy version 2, random 32.
	hello := got.wire
	if len(hello) < 43 || hello[0] != 0x16 || hello[5] != 0x02 || !bytes.Equal(hello[35:43], []byte("DOWNGRD\x01")) {
		t.Fatalf("ServerHello has no TLS 1.3 downgrade marker: %x", hello[:min(43, len(hello))])
	}
}

func TestTLS12RefusedBeforeCertificateLookup(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*tls.Config)
	}{
		{"TLS 1.1", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS11 }},
		{"CBC", func(c *tls.Config) { c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA} }},
		{"RSA only", func(c *tls.Config) { c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256} }},
		{"no P-256", func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }},
		{"no server name", func(c *tls.Config) { c.ServerName, c.InsecureSkipVerify = "", true }},
		{"confidential host", func(c *tls.Config) { c.ServerName = tls12Hosts[1] }},
		{"trusted host", func(c *tls.Config) { c.ServerName = strings.ToUpper(tls12Hosts[2]) }},
		{"HTTP/2 only", func(c *tls.Config) { c.NextProtos = []string{"h2"} }},
		{"strict PQ", func(c *tls.Config) { c.NextProtos = []string{pqtransport.Protocol} }},
		{"ACME challenge", func(c *tls.Config) { c.NextProtos = []string{acme.ALPNProto} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newTLS12Gateway(t)
			config := tls12Client()
			tc.change(config)
			if got := g.dial(t, config); got.clientErr == nil || got.serverErr == nil {
				t.Fatal("handshake succeeded")
			}
			if n := g.cache.gets.Load(); n != 0 {
				t.Fatalf("%d certificate lookups for a refused client", n)
			}
		})
	}
}

// autocert maps these to the confidential host's certificate, so our own name
// checks must refuse them on every TLS version.
func TestServerNameMustBeASCII(t *testing.T) {
	for _, name := range []string{"api.confidential.trustedrouter\u3002com", "api.trusted.trustedrouter\uff0ecom", "\uff41pi.confidential.trustedrouter.com", "api.confidential.trusted\u00adrouter.com"} {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			g := newTLS12Gateway(t)
			got := g.dial(t, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12, MaxVersion: version, InsecureSkipVerify: true}) //nolint:gosec // only the server's refusal matters
			if got.clientErr == nil || g.cache.gets.Load() != 0 {
				t.Errorf("%q over %x: handshake error %v, %d lookups", name, version, got.clientErr, g.cache.gets.Load())
			}
		}
	}
}

func TestAllowsTLS12NeedsEveryProperty(t *testing.T) {
	sound := func() *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{
			ServerName: tls12Host, SupportedVersions: []uint16{tls.VersionTLS12}, CipherSuites: tls12Suites,
			SupportedCurves: []tls.CurveID{tls.CurveP256}, Extensions: []uint16{extendedMasterSecret},
			SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		}
	}
	if !allowsTLS12(sound()) {
		t.Fatal("refused a sound TLS 1.2 client")
	}
	for name, change := range map[string]func(*tls.ClientHelloInfo){
		"no signature schemes":      func(h *tls.ClientHelloInfo) { h.SignatureSchemes = nil },
		"SHA-1 only":                func(h *tls.ClientHelloInfo) { h.SignatureSchemes = []tls.SignatureScheme{tls.ECDSAWithSHA1} },
		"RSA signatures only":       func(h *tls.ClientHelloInfo) { h.SignatureSchemes = []tls.SignatureScheme{tls.PSSWithSHA256} },
		"no extended master secret": func(h *tls.ClientHelloInfo) { h.Extensions = nil },
	} {
		hello := sound()
		if change(hello); allowsTLS12(hello) {
			t.Errorf("accepted a client with %s", name)
		}
	}
}

func TestTLS12StaysOffElsewhere(t *testing.T) {
	selfSigned, err := NewSelfSigned(tls12Host)
	if err != nil {
		t.Fatal(err)
	}
	g := &tls12Gateway{server: selfSigned, roots: x509.NewCertPool()}
	g.roots.AddCert(selfSigned.Certificate.Leaf)
	if got := g.dial(t, tls12Client()); got.clientErr == nil {
		t.Fatal("the self-signed server accepted TLS 1.2")
	}

	t.Setenv("QUILL_TLS_RESUMPTION", "off")
	if got := newTLS12Gateway(t).dial(t, tls12Client()); got.clientErr == nil {
		t.Fatal("TLS 1.2 must be off when resumption is")
	}
}
