// Package upstreamcert attributes WebPKI leaf certificates to the exact
// pooled connection used by an HTTP request.
package upstreamcert

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

var rawBase64URL = base64.RawURLEncoding

type contextKey struct{}

type carrier struct {
	mu        sync.RWMutex
	cert      string
	epoch     uint64
	active    int
	ambiguous bool
}

// WithCarrier installs the request-scoped mutable attribution carrier. An
// existing carrier is retained so derived provider contexts report back to the
// serving goroutine.
func WithCarrier(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if currentCarrier(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, &carrier{})
}

// Reset clears attribution between provider fallback attempts and invalidates
// any in-flight attribution handle from an earlier attempt.
func Reset(ctx context.Context) {
	c := currentCarrier(ctx)
	if c == nil {
		return
	}
	c.mu.Lock()
	c.cert = ""
	c.epoch++
	c.active = 0
	c.ambiguous = false
	c.mu.Unlock()
}

// FromContext returns a fingerprint only after certain attribution completed.
func FromContext(ctx context.Context) (string, bool) {
	c := currentCarrier(ctx)
	if c == nil {
		return "", false
	}
	c.mu.RLock()
	cert := c.cert
	c.mu.RUnlock()
	return cert, cert != ""
}

func currentCarrier(ctx context.Context) *carrier {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(contextKey{}).(*carrier)
	return c
}

type attribution struct {
	carrier *carrier
	epoch   uint64
}

func begin(ctx context.Context) (attribution, bool) {
	c := currentCarrier(ctx)
	if c == nil {
		return attribution{}, false
	}
	c.mu.Lock()
	if c.active == 0 {
		c.ambiguous = false
	} else {
		c.ambiguous = true
	}
	c.active++
	c.cert = ""
	a := attribution{carrier: c, epoch: c.epoch}
	c.mu.Unlock()
	return a, true
}

func (a attribution) finish(cert string, certain bool) bool {
	c := a.carrier
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if a.epoch != c.epoch || c.active == 0 {
		return false
	}
	if !certain || cert == "" {
		c.ambiguous = true
	}
	c.active--
	if c.active != 0 {
		return false
	}
	if c.ambiguous {
		c.cert = ""
		return false
	}
	c.cert = cert
	return true
}

// Registry binds the identity returned by httptrace.GotConn to the leaf
// certificate observed when that TLS connection was established.
type Registry struct {
	fingerprints sync.Map // map[net.Conn]string
}

// Record stores the unpadded base64url SHA-256 fingerprint of leafDER.
func (r *Registry) Record(conn net.Conn, leafDER []byte) {
	if r == nil || conn == nil || len(leafDER) == 0 {
		return
	}
	digest := sha256.Sum256(leafDER)
	r.fingerprints.Store(conn, rawBase64URL.EncodeToString(digest[:]))
}

// Delete removes a closed connection from the registry.
func (r *Registry) Delete(conn net.Conn) {
	if r != nil && conn != nil {
		r.fingerprints.Delete(conn)
	}
}

// Lookup resolves the exact connection identity reported by GotConn.
func (r *Registry) Lookup(conn net.Conn) (string, bool) {
	if r == nil || conn == nil {
		return "", false
	}
	value, ok := r.fingerprints.Load(conn)
	if !ok {
		return "", false
	}
	fingerprint, ok := value.(string)
	return fingerprint, ok && fingerprint != ""
}

type closeObservedConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *closeObservedConn) Close() error {
	if c.onClose != nil {
		c.once.Do(c.onClose)
	}
	return c.Conn.Close()
}

// Handshake makes the handshake of a TLS client on opened. It closes opened when that
// fails, panics, or takes longer than limit, which 0 leaves out. A dialer that makes its
// own handshake needs the limit: net/http applies its TLSHandshakeTimeout only to its own,
// and a dial goes on after the request that asked for it has ended.
func Handshake(ctx context.Context, opened net.Conn, config *tls.Config, limit time.Duration) (*tls.Conn, error) {
	defer panicguard.CloseOnPanic(opened)
	if limit > 0 {
		limited, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		ctx = limited
	}
	conn := tls.Client(opened, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = opened.Close()
		return nil, err
	}
	return conn, nil
}

// DialTLSContext returns a net/http TLS dial callback that performs WebPKI
// verification and registers the peer leaf against the returned *tls.Conn.
// A timeout during setup gets one fresh attempt under the original caller
// context. This cannot duplicate inference: no HTTP connection was returned.
func (r *Registry) DialTLSContext(
	dialContext func(context.Context, string, string) (net.Conn, error),
	config *tls.Config,
	handshakeTimeout time.Duration,
) func(context.Context, string, string) (net.Conn, error) {
	dialTLS := func(ctx context.Context, network, address string) (net.Conn, error) {
		rawConn, err := dialContext(ctx, network, address)
		if err != nil {
			return nil, &SetupError{Phase: "dial", Err: err}
		}
		defer panicguard.CloseOnPanic(rawConn)
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if config != nil {
			cfg = config.Clone()
		}
		if sendcheck.HTTP1Only(ctx) {
			cfg.NextProtos = []string{"http/1.1"}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		var tlsConn *tls.Conn
		observed := &closeObservedConn{Conn: rawConn}
		observed.onClose = func() { r.Delete(tlsConn) }
		tlsConn, err = Handshake(ctx, observed, cfg, handshakeTimeout)
		if err != nil {
			return nil, &SetupError{Phase: "tls", Err: err}
		}
		state := tlsConn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			r.Record(tlsConn, state.PeerCertificates[0].Raw)
		}
		return tlsConn, nil
	}
	return panicguard.Dial(func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialTLS(ctx, network, address)
		var timeout net.Error
		if err == nil || ctx.Err() != nil || !errors.As(err, &timeout) || !timeout.Timeout() {
			return conn, err
		}
		return dialTLS(ctx, network, address)
	})
}

// SetupError exposes a fixed phase without logging URLs, credentials, or
// provider response bodies. Unwrap preserves cancellation and TLS failures.
type SetupError struct {
	Phase string
	Err   error
}

func (e *SetupError) Error() string { return "upstream " + e.Phase + " setup: " + e.Err.Error() }
func (e *SetupError) Unwrap() error { return e.Err }

// Transport adds per-request GotConn attribution to a pooled transport.
type Transport struct {
	Base     http.RoundTripper
	Registry *Registry
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	a, tracked := begin(req.Context())
	if !tracked {
		return (sendcheck.Transport{Base: t.Base}).RoundTrip(req)
	}

	var state struct {
		sync.Mutex
		gotConn     bool
		fingerprint string
		found       bool
	}
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		fingerprint, found := t.Registry.Lookup(info.Conn)
		state.Lock()
		state.gotConn = true
		state.fingerprint = fingerprint
		state.found = found
		state.Unlock()
	}}
	requestWithTrace := req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	response, err := (sendcheck.Transport{Base: t.Base}).RoundTrip(requestWithTrace)
	state.Lock()
	gotConn := state.gotConn
	fingerprint := state.fingerprint
	found := state.found
	state.Unlock()

	certain := err == nil && response != nil && gotConn && found
	if !a.finish(fingerprint, certain) {
		reason := "overlapping request attribution"
		switch {
		case err != nil:
			reason = "round trip failed"
		case response == nil:
			reason = "round trip returned no response"
		case !gotConn:
			reason = "GotConn was not called"
		case !found:
			reason = "serving connection was not in TLS registry"
		}
		log.Printf("llm.upstream_cert_sha256_omitted reason=%q", reason)
	}
	return response, err
}

// CloseIdleConnections preserves http.Client's pool cleanup behavior.
func (t *Transport) CloseIdleConnections() {
	if closer, ok := t.Base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
