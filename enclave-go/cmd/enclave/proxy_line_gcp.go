//go:build cloud_gcp

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/abuse"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/proxyproto"
)

// The fleet sits behind a Google Cloud global external proxy Network Load
// Balancer. That balancer ends the caller's TCP connection at Google's edge
// and opens its own to this port, so the socket's peer is one of Google's
// proxies, shared by many callers. The failed sign-in limiter counts per
// caller address (internal/abuse); counted per proxy, one caller with a bad
// key would lock out everyone else behind that proxy.
//
// The balancer states the caller: with proxy_header = "PROXY_V1" on its
// target TCP proxy it writes one PROXY protocol version 1 line as the first
// bytes of every connection it opens, ahead of the caller's first byte. The
// line travels outside the TLS session. TLS still ends in this process, and
// nothing here touches the certificate, the exporter or the attestation
// binding.
//
// googleProxyRanges are the source ranges of those connections. Google
// documents them for a global external proxy Network Load Balancer with
// instance group backends ("Firewall rules" and "Source IP addresses" in the
// first page below, and the table in the second), and uses them for all of
// its proxies of this kind:
//
//	https://cloud.google.com/load-balancing/docs/tcp
//	https://cloud.google.com/load-balancing/docs/firewall-rules
//
// The same pages list 2600:2d00:1:1::/64 for IPv6 traffic to backends. The
// balancer reaches these backends over IPv4 only, so that range never
// appears as a peer and is not listed.
//
// A peer in these ranges is the balancer, and the balancer writes the line;
// the gateway never treats bytes the caller wrote as a line. The balancer's
// header setting must therefore be on before this release serves, and must
// not be turned off while it serves.
//
// So the line is required from these peers and never read from any other.
//
// Nothing in this process can check the balancer's setting. With it off, the
// first bytes of a proxied connection are the caller's, and a line the caller
// writes cannot be told from the balancer's. Requiring a line does not make
// that state safe. It only makes it loud: every honest connection starts with
// TLS and is then refused. Two things carry the weight instead:
//
//   - The deploy refuses to roll this code unless every target TCP proxy in
//     the project writes the line (tools/check_gcp_balancer_proxy_header.py).
//   - A caller named by a line is counted in a limiter namespace of its own
//     (abuse.WithProxiedClientIP). Whatever a line says, it can only charge
//     failed sign-ins inside that namespace, and can never refuse a caller
//     who connects to a gateway directly.
//
// What that leaves when the setting is off: before any customer uses the
// balancer, no customer is refused. On the balancer's path, though, the
// limiter is then ineffective against a caller who names a fresh address for
// each attempt. And because both namespaces share one bounded table, enough
// spoofed entries can evict direct callers' failure history (eviction forgets
// failures; it cannot refuse anyone). After the cutover a setting that is off
// is already an outage for the balancer's path, and the false charges it
// allows there end when the buckets refill.
//
// These are constants on purpose. The measured launch profile admits no new
// environment override (docs/runbooks/gcp-measured-launch-profile.md), and a
// setting that widened the list would let whoever controls the setting pick
// the limiter key for any caller.
var googleProxyRanges = [...]netip.Prefix{
	netip.MustParsePrefix("35.191.0.0/16"),
	netip.MustParsePrefix("130.211.0.0/22"),
}

// fromGoogleProxy reports whether a socket's peer is one of Google's load
// balancer proxies. Only a TCP peer address qualifies.
func fromGoogleProxy(peer net.Addr) bool {
	tcp, ok := peer.(*net.TCPAddr)
	if !ok || tcp == nil {
		return false
	}
	// A dual-stack listener reports an IPv4 peer in its IPv4-mapped form.
	address := tcp.AddrPort().Addr().Unmap()
	for _, proxies := range googleProxyRanges {
		if proxies.Contains(address) {
			return true
		}
	}
	return false
}

// proxyLineListener accepts for the public port. A connection from one of
// Google's proxies must begin with a PROXY line, and is wrapped so that the
// line is read before TLS. Every other connection is returned as accepted:
// nothing it sends is ever read as a PROXY line, so a caller that connects
// directly cannot name its own address.
type proxyLineListener struct {
	net.Listener
}

// listenForProxyLines listens on address and wraps the listener, so that
// the public port cannot be bound without it.
func listenForProxyLines(network, address string) (net.Listener, error) {
	listener, err := net.Listen(network, address)
	if err != nil {
		return nil, err
	}
	return proxyLineListener{Listener: listener}, nil
}

func (l proxyLineListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !fromGoogleProxy(conn.RemoteAddr()) {
		return conn, nil
	}
	return &proxyLineConn{Conn: conn, line: proxyproto.NewReader(conn)}, nil
}

var errProxyLineRejected = errors.New("connection from a load balancer proxy did not begin with a valid PROXY line")

// proxyLineConn is a connection from one of Google's proxies. Its first Read
// takes the PROXY line off the front of the stream. If the stream begins with
// anything else, or with a malformed line, every Read fails, every Write is
// refused and the connection is closed without a response byte. Only the
// first line is read: a second one stays in the stream and fails as a bad TLS
// record.
//
// The line is read by whoever reads the connection first, in practice the
// TLS handshake, under whatever read deadline is armed at that moment. The
// first request's budget (requestReadTimeout) therefore covers the line too,
// and no deadline is set here. A connection that sends nothing is closed when
// that budget runs out, as it always was.
//
// RemoteAddr, LocalAddr, the deadlines and Close are the socket's own. The
// caller's address is reported separately, by proxyLineCaller, so that
// nothing which means the real peer changes meaning.
type proxyLineConn struct {
	net.Conn
	// mu serializes Reads until the line is settled. After that Read goes
	// straight to the socket.
	mu      sync.Mutex
	line    *proxyproto.Reader
	settled atomic.Bool
	// caller is set once a line has named the caller.
	caller atomic.Pointer[net.TCPAddr]
	// rejected is set once the stream is known not to begin with a valid
	// line.
	rejected atomic.Bool
}

func (c *proxyLineConn) Read(p []byte) (int, error) {
	if c.settled.Load() {
		return c.Conn.Read(p)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n, err := c.line.Read(p)
	if header, ok := c.line.Header(); ok && !header.Unknown && c.caller.Load() == nil {
		c.caller.Store(net.TCPAddrFromAddrPort(header.Source))
	}
	if proxyproto.Refused(err) && !c.rejected.Swap(true) {
		// The text is one of the parser's fixed strings, never the peer's bytes.
		fmt.Fprintf(os.Stderr, "enclave.proxy_line_rejected reason=%q\n", err.Error())
	}
	if c.line.Done() {
		c.settled.Store(true)
	}
	return n, err
}

// Write refuses once the stream has been rejected: such a connection is
// closed without a single response byte, whatever layer above asks to write.
func (c *proxyLineConn) Write(p []byte) (int, error) {
	if c.rejected.Load() {
		return 0, errProxyLineRejected
	}
	return c.Conn.Write(p)
}

// NetConn exposes the socket to the client disconnect watcher, which polls
// the file descriptor and never reads from it.
func (c *proxyLineConn) NetConn() net.Conn {
	return c.Conn
}

// findProxyLineConn returns the proxyLineConn under conn, or nil for a
// connection that did not come from one of Google's proxies. conn is what
// serveOne holds; the walk follows the same wrappers as the client disconnect
// watcher.
func findProxyLineConn(conn net.Conn) *proxyLineConn {
	current := conn
	for range 8 {
		switch layer := current.(type) {
		case nil:
			return nil
		case *proxyLineConn:
			return layer
		case *responseStatsConn:
			current = layer.Conn
		case interface{ NetConn() net.Conn }:
			current = layer.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// proxyLineCaller returns the caller's address that a Google proxy stated on
// this connection, or nil: for a direct connection, for a proxied one whose
// line is PROXY UNKNOWN or was rejected, and before the line has been read.
func proxyLineCaller(conn net.Conn) net.Addr {
	proxied := findProxyLineConn(conn)
	if proxied == nil {
		return nil
	}
	if caller := proxied.caller.Load(); caller != nil {
		return caller
	}
	return nil
}

// withProxyLineCaller sets the failed sign-in limiter's key for a connection
// from one of Google's proxies: the caller its line named, or for PROXY
// UNKNOWN the proxy itself, and in either case in the limiter's proxied
// namespace, apart from every caller who connects directly. A direct
// connection is left as serveOne keyed it, on its socket peer.
//
// It is called once a request has been read, which is after the line: the
// line precedes the first byte of TLS.
func withProxyLineCaller(ctx context.Context, conn net.Conn) context.Context {
	if isBatchExecutionContext(ctx) {
		return ctx
	}
	proxied := findProxyLineConn(conn)
	if proxied == nil {
		return ctx
	}
	if caller := proxied.caller.Load(); caller != nil {
		return abuse.WithProxiedClientIP(ctx, caller)
	}
	return abuse.WithProxiedClientIP(ctx, proxied.Conn.RemoteAddr())
}
