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

// The fleet can sit behind a Google Cloud global external proxy Network Load
// Balancer. That balancer ends the caller's TCP connection at Google's edge
// and opens its own to this port, so the socket's peer is one of Google's
// proxies, shared by many callers. The failed sign-in limiter counts per
// caller address (internal/abuse); counted per proxy, one caller with a bad
// key would lock out everyone else behind that proxy.
//
// The balancer can state the caller: with proxy_header = "PROXY_V1" on its
// target TCP proxy it sends one PROXY protocol version 1 line ahead of the
// caller's first byte. The line travels outside the TLS session. TLS still
// ends in this process, and nothing here touches the certificate, the
// exporter or the attestation binding.
//
// googleProxyRanges are the only peers believed about a caller's address.
// Google documents them as the source ranges of the connections a global
// external proxy Network Load Balancer opens to instance group backends
// ("Firewall rules" and "Source IP addresses" in the first page below, and
// the table in the second):
//
//	https://cloud.google.com/load-balancing/docs/tcp
//	https://cloud.google.com/load-balancing/docs/firewall-rules
//
// The same pages list 2600:2d00:1:1::/64 for IPv6 traffic to backends. The
// balancer reaches these backends over IPv4 only, so that range is not
// believed. The ranges belong to Google's proxies as a whole, not to this
// fleet's balancer alone.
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
// Google's proxies may begin with a PROXY line, and is wrapped so that the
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

// proxyLineConn is a connection from one of Google's proxies. Its first Read
// takes a PROXY line off the front of the stream if there is one. The
// balancer sends the line only once proxy_header is switched on, so a
// connection without one is served unchanged, and this code and that switch
// can ship in either order.
//
// Accepting both has a cost that the PROXY protocol specification warns
// about. A proxy that sends no line passes on the caller's own first bytes,
// and those can be a line the caller wrote. So a balancer with proxy_header
// off must not be reachable by callers while it fronts a gateway that reads
// lines. Only the first line is ever read: once the balancer sends its own, a
// second one from the caller is left in the stream and fails as a bad TLS
// record. When proxy_header is on for good, a line should become mandatory
// from these peers.
//
// The line is read by whoever reads the connection first, in practice the
// TLS handshake, under whatever read deadline is armed at that moment. The
// first request's budget (requestReadTimeout) therefore covers the line too,
// and no deadline is set here.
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
	// rejected is set once the stream is known to begin with a bad line.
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
	if errors.Is(err, proxyproto.ErrInvalid) && !c.rejected.Swap(true) {
		// The text is one of the parser's fixed strings, never the peer's bytes.
		fmt.Fprintf(os.Stderr, "enclave.proxy_line_rejected reason=%q\n", err.Error())
	}
	if c.line.Done() {
		c.settled.Store(true)
	}
	return n, err
}

// Write refuses once the line has been rejected: such a connection is closed
// without a single response byte, whatever layer above asks to write.
func (c *proxyLineConn) Write(p []byte) (int, error) {
	if c.rejected.Load() {
		return 0, proxyproto.ErrInvalid
	}
	return c.Conn.Write(p)
}

// NetConn exposes the socket to the client disconnect watcher, which polls
// the file descriptor and never reads from it.
func (c *proxyLineConn) NetConn() net.Conn {
	return c.Conn
}

// proxyLineCaller returns the caller's address that a Google proxy stated on
// this connection, or nil: for a direct connection, for a proxied one without
// a line or with PROXY UNKNOWN, and before the line has been read. conn is
// what serveOne holds; the walk follows the same wrappers as the client
// disconnect watcher.
func proxyLineCaller(conn net.Conn) net.Addr {
	current := conn
	for range 8 {
		switch layer := current.(type) {
		case nil:
			return nil
		case *proxyLineConn:
			if caller := layer.caller.Load(); caller != nil {
				return caller
			}
			return nil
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

// withProxyLineCaller makes the failed sign-in limiter count against the
// caller a Google proxy named, in place of the proxy's own address. It is
// called once a request has been read, which is after any line: the line
// precedes the first byte of TLS.
func withProxyLineCaller(ctx context.Context, conn net.Conn) context.Context {
	if isBatchExecutionContext(ctx) {
		return ctx
	}
	if caller := proxyLineCaller(conn); caller != nil {
		return abuse.WithDirectClientIP(ctx, caller)
	}
	return ctx
}
