//go:build !pq_required

package enclavetls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

const tls12Host = "api.trustedrouter.com"

var tls12Hosts = []string{tls12Host, "api.confidential.trustedrouter.com", "api.trusted.trustedrouter.com"}

// tls12Client is a client that cannot speak TLS 1.3.
func tls12Client() *tls.Config {
	return &tls.Config{ServerName: tls12Host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12} //nolint:gosec // the old client under test
}

type countingCache struct {
	autocert.Cache
	gets atomic.Int32
}

func (c *countingCache) Get(ctx context.Context, key string) ([]byte, error) {
	c.gets.Add(1)
	return c.Cache.Get(ctx, key)
}

type recordingConn struct {
	net.Conn
	read bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Write(p[:n])
	return n, err
}

// tls12Gateway is the production ACME server over a cache that already holds
// every host's certificate. Its CA address refuses connections, so a lookup
// that tried to order a certificate would fail.
type tls12Gateway struct {
	server *Server
	cache  *countingCache
	roots  *x509.CertPool
}

func newTLS12Gateway(t *testing.T) *tls12Gateway {
	t.Helper()
	g := &tls12Gateway{cache: &countingCache{Cache: newMemoryACMECache()}, roots: x509.NewCertPool()}
	for _, host := range tls12Hosts {
		issued, err := NewSelfSigned(host)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := encodeAutocertEntry(issued.Certificate.PrivateKey.(*ecdsa.PrivateKey), issued.Certificate.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		if err := g.cache.Put(t.Context(), host, blob); err != nil {
			t.Fatal(err)
		}
		g.roots.AddCert(issued.Certificate.Leaf)
	}
	var err error
	if g.server, err = NewACMEWithCache(strings.Join(tls12Hosts, ","), "", "http://127.0.0.1:1", g.cache, nil); err != nil {
		t.Fatal(err)
	}
	return g
}

type tls12Result struct {
	client, server       tls.ConnectionState
	leaf, wire           []byte
	legacy               bool
	exporterErr          error
	clientErr, serverErr error
}

// dial completes one real handshake and a one-byte exchange each way.
func (g *tls12Gateway) dial(t *testing.T, config *tls.Config) (out tls12Result) {
	t.Helper()
	inner := newPipeListener(t)
	defer inner.Close()
	listener := g.server.Wrap(inner)
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			out.serverErr = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
		if _, out.serverErr = io.ReadFull(conn, make([]byte, 1)); out.serverErr != nil {
			return
		}
		out.server = conn.(tlsConnectionStateReader).ConnectionState()
		out.legacy, out.leaf = IsTLS12(conn), SelectedLeafDER(conn)
		_, out.exporterErr = SelectedExporter(conn)
		_, out.serverErr = conn.Write([]byte{1})
	}()
	raw, err := inner.dialBuffered()
	if err != nil {
		t.Error(err)
		return out
	}
	_ = raw.SetDeadline(time.Now().Add(2 * time.Minute))
	wire := &recordingConn{Conn: raw}
	config = config.Clone()
	config.RootCAs = g.roots
	conn := tls.Client(wire, config)
	if out.clientErr = conn.Handshake(); out.clientErr == nil {
		out.client = conn.ConnectionState()
		_, _ = conn.Write([]byte{1})
		_, _ = io.ReadFull(conn, make([]byte, 1))
	}
	_ = raw.Close()
	<-done
	out.wire = wire.read.Bytes()
	return out
}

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
