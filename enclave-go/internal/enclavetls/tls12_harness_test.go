package enclavetls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
