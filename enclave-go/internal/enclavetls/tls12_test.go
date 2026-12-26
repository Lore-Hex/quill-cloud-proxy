//go:build !pq_required

package enclavetls

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"golang.org/x/crypto/acme"
)

type recordingConn struct {
	net.Conn
	read bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Write(p[:n])
	return n, err
}

type tls12Result struct {
	client, server     tls.ConnectionState
	leaf               []byte
	exporterErr        error
	clientErr, tailErr error
}

// dialTLS12 completes one real handshake against the production config chain
// (per-SNI selection, the PQ wrapper, and the tracking listener).
func dialTLS12(t *testing.T, h *resumptionHarness, config *tls.Config) tls12Result {
	t.Helper()
	config = config.Clone()
	config.RootCAs = h.roots
	var out tls12Result
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := h.tls.Accept()
		if err != nil {
			out.tailErr = err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
		if _, out.tailErr = io.ReadFull(conn, make([]byte, 1)); out.tailErr != nil {
			return
		}
		out.server = conn.(tlsConnectionStateReader).ConnectionState()
		out.leaf = SelectedLeafDER(conn)
		_, out.exporterErr = SelectedExporter(conn)
		_, out.tailErr = conn.Write([]byte{1})
	}()
	raw, err := h.inner.dialBuffered()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Minute))
	conn := tls.Client(raw, config)
	if out.clientErr = conn.Handshake(); out.clientErr == nil {
		out.client = conn.ConnectionState()
		_, _ = conn.Write([]byte{1})
		_, _ = io.ReadFull(conn, make([]byte, 1))
	}
	_ = raw.Close()
	<-done
	return out
}

func newTLS12Harness(t *testing.T, name string, lookups *int) *resumptionHarness {
	t.Helper()
	srv, err := NewSelfSigned(name)
	if err != nil {
		t.Fatal(err)
	}
	cert := &srv.Certificate
	return newResumptionHarness(t, []*tls.Certificate{cert}, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if lookups != nil {
			*lookups++
		}
		return cert, nil
	})
}

const tls12Host = "api.trustedrouter.com"

func TestTLS12ClientConnectsButCannotAttest(t *testing.T) {
	h := newTLS12Harness(t, tls12Host, nil)
	cache := tls.NewLRUClientSessionCache(4)
	for i := range 2 {
		got := dialTLS12(t, h, &tls.Config{ServerName: tls12Host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, ClientSessionCache: cache, NextProtos: []string{"h2", "http/1.1"}})
		if got.clientErr != nil || got.tailErr != nil {
			t.Fatalf("client %v, server %v", got.clientErr, got.tailErr)
		}
		if got.server.Version != tls.VersionTLS12 || !slices.Contains(tls12Suites, got.server.CipherSuite) || got.client.NegotiatedProtocol != "http/1.1" {
			t.Fatalf("negotiated %x %s %q", got.server.Version, tls.CipherSuiteName(got.server.CipherSuite), got.client.NegotiatedProtocol)
		}
		if got.exporterErr == nil {
			t.Fatal("a TLS 1.2 connection must not yield an attestation exporter")
		}
		if !bytes.Equal(got.leaf, got.client.PeerCertificates[0].Raw) {
			t.Fatal("selected leaf is not the one the client saw")
		}
		if got.client.DidResume {
			t.Fatalf("connection %d resumed: TLS 1.2 tickets must be off", i)
		}
	}
}

func TestTLS12SupportLeavesTLS13ClientsAlone(t *testing.T) {
	h := newTLS12Harness(t, tls12Host, nil)
	cache := tls.NewLRUClientSessionCache(4)
	for i := range 2 {
		got := dialTLS12(t, h, &tls.Config{ServerName: tls12Host, MinVersion: tls.VersionTLS12, ClientSessionCache: cache})
		if got.clientErr != nil || got.tailErr != nil || got.exporterErr != nil {
			t.Fatalf("client %v, server %v, exporter %v", got.clientErr, got.tailErr, got.exporterErr)
		}
		if got.server.Version != tls.VersionTLS13 || got.client.DidResume != (i == 1) {
			t.Fatalf("connection %d: version %x resumed %v", i, got.server.Version, got.client.DidResume)
		}
	}
	config, err := h.server.tlsConfig.GetConfigForClient(&tls.ClientHelloInfo{ServerName: tls12Host, SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12}})
	if err != nil || config.MinVersion != tls.VersionTLS13 {
		t.Fatalf("a hello that offers 1.3 must keep the 1.3-only config: %v", err)
	}
}

func TestTLS12KeepsTheDowngradeMarker(t *testing.T) {
	base := &tls.Config{MinVersion: tls.VersionTLS13}
	if got := tls12Config(base); got.MaxVersion != 0 || base.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MaxVersion %x, base MinVersion %x", got.MaxVersion, base.MinVersion)
	}

	// Strip 1.3 from a 1.3-capable client's hello, as an attacker on the path
	// would, and check the marker in the ServerHello random.
	h := newTLS12Harness(t, tls12Host, nil)
	go func() {
		if conn, err := h.tls.Accept(); err == nil {
			_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}
	}()
	raw, err := h.inner.dialBuffered()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Minute))
	recorder := &recordingConn{Conn: raw}
	if err := tls.Client(recorder, &tls.Config{RootCAs: h.roots, ServerName: tls12Host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}).Handshake(); err != nil {
		t.Fatal(err)
	}
	// Record header 5, handshake header 4, legacy version 2, random 32.
	if hello := recorder.read.Bytes(); len(hello) < 43 || !bytes.Equal(hello[35:43], []byte("DOWNGRD\x01")) {
		t.Fatalf("ServerHello has no TLS 1.3 downgrade marker: %x", hello[:min(43, len(hello))])
	}
}

func TestTLS12RefusedBeforeCertificateLookup(t *testing.T) {
	ok := tls.Config{ServerName: tls12Host, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	for _, tc := range []struct {
		name, host string
		change     func(*tls.Config)
	}{
		{"TLS 1.1", tls12Host, func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS11 }},
		{"CBC", tls12Host, func(c *tls.Config) { c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA} }},
		{"RSA only", tls12Host, func(c *tls.Config) { c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256} }},
		{"confidential host", "api.confidential.trustedrouter.com", func(*tls.Config) {}},
		{"trusted host", "api.trusted.quillrouter.com", func(*tls.Config) {}},
		{"strict PQ", tls12Host, func(c *tls.Config) { c.NextProtos = []string{pqtransport.Protocol} }},
		{"ACME challenge", tls12Host, func(c *tls.Config) { c.NextProtos = []string{acme.ALPNProto} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookups := 0
			h := newTLS12Harness(t, tc.host, &lookups)
			config := ok.Clone()
			config.ServerName = tc.host
			tc.change(config)
			got := dialTLS12(t, h, config)
			if got.clientErr == nil || got.tailErr == nil {
				t.Fatal("handshake succeeded")
			}
			if lookups != 0 {
				t.Fatalf("%d certificate lookups for a refused client", lookups)
			}
		})
	}
}

func TestTLS12NeedsSHA2Signatures(t *testing.T) {
	hello := &tls.ClientHelloInfo{ServerName: tls12Host, SupportedVersions: []uint16{tls.VersionTLS12}, CipherSuites: tls12Suites}
	for _, schemes := range [][]tls.SignatureScheme{nil, {tls.ECDSAWithSHA1}, {tls.PSSWithSHA256}} {
		if hello.SignatureSchemes = schemes; allowsTLS12(hello) {
			t.Fatalf("accepted signature schemes %v", schemes)
		}
	}
	hello.SignatureSchemes = []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}
	if !allowsTLS12(hello) {
		t.Fatal("refused a sound TLS 1.2 client")
	}
}

func TestNewACMETurnsTLS12OffWithResumption(t *testing.T) {
	t.Setenv("QUILL_TLS_RESUMPTION", "off")
	srv, err := NewACME(tls12Host, "", "", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if srv.tlsConfig.MinVersion != tls.VersionTLS13 || srv.tlsConfig.GetConfigForClient != nil {
		t.Fatal("the emergency switch must leave a plain 1.3-only server")
	}
}
