//go:build cloud_gcp

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/abuse"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/proxyproto"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	lineNamingOtherCaller = "PROXY TCP4 " + otherCallerIP + " 198.51.100.1 40000 443\r\n"
	lineNamingCaller6     = "PROXY TCP6 " + namedCallerIP6 + " 2001:db8::1 56324 443\r\n"
	// A binary version 2 header that names the same caller over TCP4.
	version2NamingCaller = "\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c\xcb\x00\x71\x07\xc6\x33\x64\x01\xdc\x04\x01\xbb"
)

func TestFromGoogleProxyAcceptsOnlyTheTwoDocumentedRanges(t *testing.T) {
	tests := []struct {
		peer net.Addr
		want bool
	}{
		// 35.191.0.0/16
		{peerAddr("35.191.0.0"), true},
		{peerAddr("35.191.0.9"), true},
		{peerAddr("35.191.255.255"), true},
		{peerAddr("35.190.255.255"), false},
		{peerAddr("35.192.0.0"), false},
		// 130.211.0.0/22
		{peerAddr("130.211.0.0"), true},
		{peerAddr("130.211.3.255"), true},
		{peerAddr("130.211.4.0"), false},
		{peerAddr("130.210.255.255"), false},
		// A dual-stack socket reports IPv4 peers in the IPv4-mapped form.
		{&net.TCPAddr{IP: net.ParseIP("35.191.0.9"), Port: 40312}, true},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:130.211.1.1"), Port: 40312}, true},
		{&net.TCPAddr{IP: net.ParseIP("::ffff:198.51.100.20"), Port: 40312}, false},
		// Everything else.
		{peerAddr(directPeerIP), false},
		{peerAddr("127.0.0.1"), false},
		{peerAddr("10.128.0.5"), false},
		{peerAddr("2600:2d00:1:1::1"), false},
		{peerAddr("::1"), false},
		{&net.TCPAddr{}, false},
		{(*net.TCPAddr)(nil), false},
		{nil, false},
		// Only a TCP peer address counts, whatever its text says.
		{testAddr("35.191.0.9:40312"), false},
		{&net.UDPAddr{IP: net.ParseIP("35.191.0.9"), Port: 40312}, false},
		{&net.UnixAddr{Name: "35.191.0.9:40312", Net: "unix"}, false},
	}
	for _, test := range tests {
		if got := fromGoogleProxy(test.peer); got != test.want {
			t.Errorf("fromGoogleProxy(%#v) = %v, want %v", test.peer, got, test.want)
		}
	}
	if len(googleProxyRanges) != 2 ||
		googleProxyRanges[0].String() != "35.191.0.0/16" ||
		googleProxyRanges[1].String() != "130.211.0.0/22" {
		t.Fatalf("googleProxyRanges = %v, want exactly Google's two documented ranges", googleProxyRanges)
	}
}

type oneConnListener struct {
	conn net.Conn
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, net.ErrClosed
	}
	conn := l.conn
	l.conn = nil
	return conn, nil
}
func (l *oneConnListener) Close() error   { return nil }
func (l *oneConnListener) Addr() net.Addr { return testAddr("listener") }

// acceptScripted passes a scripted stream from peer through the production
// listener and returns what the listener handed to the serving loop.
func acceptScripted(t *testing.T, peer net.Addr, stream string) (net.Conn, *scriptedConn) {
	t.Helper()
	scripted := newScriptedConn(stream, nil)
	listener := proxyLineListener{Listener: &oneConnListener{conn: scriptedPeerConn{scriptedConn: scripted, peer: peer}}}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	return conn, scripted
}

func TestListenForProxyLinesWrapsTheListener(t *testing.T) {
	listener, err := listenForProxyLines("tcp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("real socket listen blocked by test sandbox: %v", err)
		}
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	wrapped, ok := listener.(proxyLineListener)
	if !ok {
		t.Fatalf("listener is %T, want proxyLineListener", listener)
	}
	if _, ok := wrapped.Listener.(*net.TCPListener); !ok {
		t.Fatalf("inner listener is %T, want the TCP listener", wrapped.Listener)
	}
	if _, err := listenForProxyLines("tcp", "256.0.0.1:0"); err == nil {
		t.Fatal("a failed listen returned no error")
	}
}

func TestProxyLineListenerPassesAcceptErrorsThrough(t *testing.T) {
	conn, err := proxyLineListener{Listener: &oneConnListener{}}.Accept()
	if conn != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept = %v, %v; want the inner listener's error", conn, err)
	}
}

// A connection from outside Google's proxy ranges is handed on exactly as it
// was accepted. Nothing that could read a PROXY line is put in front of it,
// so whatever a direct caller sends, it cannot name its own address.
func TestDirectPeerIsNeverReadForAProxyLine(t *testing.T) {
	stream := lineNamingCaller + wrongKeyRequest("Connection: close\r\n")
	for _, ip := range []string{directPeerIP, "127.0.0.1", "35.190.255.255", "130.211.4.0", "2600:2d00:1:1::1"} {
		t.Run(ip, func(t *testing.T) {
			conn, scripted := acceptScripted(t, peerAddr(ip), stream)
			if _, wrapped := conn.(*proxyLineConn); wrapped {
				t.Fatal("a direct peer's connection was wrapped to read a PROXY line")
			}
			if direct, ok := conn.(scriptedPeerConn); !ok || direct.scriptedConn != scripted {
				t.Fatalf("Accept returned %T, want the accepted connection itself", conn)
			}
			if caller := proxyLineCaller(&responseStatsConn{Conn: conn}); caller != nil {
				t.Fatalf("a direct peer was given the caller address %v", caller)
			}
			got, err := io.ReadAll(conn)
			if err != nil || string(got) != stream {
				t.Fatalf("stream = %q, %v; want every byte the peer sent, PROXY line included", got, err)
			}
			if caller := proxyLineCaller(&responseStatsConn{Conn: conn}); caller != nil {
				t.Fatalf("after reading, a direct peer was given the caller address %v", caller)
			}
		})
	}
}

// The same, end to end without TLS: the line a direct caller sends reaches
// the HTTP parser as the garbage it is, and no limiter key comes from it.
func TestDirectPeerSendingAProxyLineOverPlaintextIsNotBelieved(t *testing.T) {
	gateway, limiter := newSignInLimiter(t)
	conn, scripted := acceptScripted(t, peerAddr(directPeerIP), lineNamingCaller+wrongKeyRequest("Connection: close\r\n"))
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
	if status := parseHTTPStatus(scripted.writes.Bytes()); status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for a request that starts with a PROXY line: %s", status, scripted.writes.String())
	}
	assertCharged(t, limiter)

	// A real failed sign-in from that peer is charged to the peer.
	conn, scripted = acceptScripted(t, peerAddr(directPeerIP), wrongKeyRequest("Connection: close\r\n"))
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
	if status := parseHTTPStatus(scripted.writes.Bytes()); status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401: %s", status, scripted.writes.String())
	}
	assertCharged(t, limiter, direct(directPeerIP))
}

func TestProxyPeerOverPlaintext(t *testing.T) {
	tests := []struct {
		name    string
		preface string
		charged limiterCaller
		caller  string
	}{
		{"line naming the caller", lineNamingCaller, viaBalancer(namedCallerIP), namedCallerIP + ":56324"},
		{"TCP6 line", lineNamingCaller6, viaBalancer(namedCallerIP6), "[" + namedCallerIP6 + "]:56324"},
		{"PROXY UNKNOWN", "PROXY UNKNOWN\r\n", viaBalancer(proxyPeerIP), ""},
		{"PROXY UNKNOWN with ignored fields", "PROXY UNKNOWN " + namedCallerIP + " 198.51.100.1 56324 443\r\n", viaBalancer(proxyPeerIP), ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gateway, limiter := newSignInLimiter(t)
			conn, scripted := acceptScripted(t, peerAddr(proxyPeerIP), test.preface+wrongKeyRequest("Connection: close\r\n"))
			if _, wrapped := conn.(*proxyLineConn); !wrapped {
				t.Fatalf("Accept returned %T for a Google proxy peer, want *proxyLineConn", conn)
			}
			if caller := proxyLineCaller(&responseStatsConn{Conn: conn}); caller != nil {
				t.Fatalf("caller address %v was known before anything was read", caller)
			}
			serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
			if status := parseHTTPStatus(scripted.writes.Bytes()); status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: %s", status, scripted.writes.String())
			}
			assertCharged(t, limiter, test.charged)
			caller := ""
			if named := proxyLineCaller(&responseStatsConn{Conn: conn}); named != nil {
				caller = named.String()
			}
			if caller != test.caller {
				t.Fatalf("named caller = %q, want %q", caller, test.caller)
			}
		})
	}
}

// serveScripted passes one scripted connection from peerIP through the
// production listener and serveOne, and returns the response status.
func serveScripted(t *testing.T, gateway *trustedrouter.Client, peerIP, stream string) (int, net.Conn) {
	t.Helper()
	conn, scripted := acceptScripted(t, peerAddr(peerIP), stream)
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
	return parseHTTPStatus(scripted.writes.Bytes()), conn
}

// A line can only charge failed sign-ins inside the limiter's proxied
// namespace. This is the case that matters if the balancer's header setting
// is ever off: a caller on the balancer's path then writes the line itself
// and can name anyone. Whoever it names, a caller who connects to a gateway
// directly is not refused.
func TestALineCannotRefuseADirectCaller(t *testing.T) {
	gateway, limiter := newSignInLimiter(t)
	const victim = directPeerIP
	lineNamingVictim := "PROXY TCP4 " + victim + " 198.51.100.1 56324 443\r\n"
	closing := "Connection: close\r\n"

	// The victim connects directly with a good key and is served.
	if status, _ := serveScripted(t, gateway, victim, goodKeyRequest(closing)); status != http.StatusOK {
		t.Fatalf("victim's direct request before the attempt: status %d, want 200", status)
	}
	// Someone on the balancer's path names the victim and uses up the
	// victim's failed sign-ins there.
	if status, _ := serveScripted(t, gateway, proxyPeerIP, lineNamingVictim+wrongKeyRequest(closing)); status != http.StatusUnauthorized {
		t.Fatalf("failed sign-in naming the victim: status %d, want 401", status)
	}
	if status, _ := serveScripted(t, gateway, proxyPeerIP, lineNamingVictim+goodKeyRequest(closing)); status != http.StatusTooManyRequests {
		t.Fatalf("next request naming the victim: status %d, want 429 in the proxied namespace", status)
	}
	assertCharged(t, limiter, viaBalancer(victim))

	// The victim's direct request with a good key is still served.
	if status, _ := serveScripted(t, gateway, victim, goodKeyRequest(closing)); status != http.StatusOK {
		t.Fatalf("victim's direct request after the attempt: status %d, want 200", status)
	}
	// And the victim's own direct allowance is untouched: its first failure
	// is answered as a failure, not as a refusal.
	if status, _ := serveScripted(t, gateway, victim, wrongKeyRequest(closing)); status != http.StatusUnauthorized {
		t.Fatalf("victim's own first failed sign-in: status %d, want 401", status)
	}
	assertCharged(t, limiter, viaBalancer(victim), direct(victim))
}

// The converse: a direct caller that uses up its own failed sign-ins does not
// refuse the same address when the balancer names it.
func TestADirectCallersFailuresDoNotRefuseTheSameAddressThroughTheBalancer(t *testing.T) {
	gateway, limiter := newSignInLimiter(t)
	const address = directPeerIP
	lineNamingAddress := "PROXY TCP4 " + address + " 198.51.100.1 56324 443\r\n"
	closing := "Connection: close\r\n"

	if status, _ := serveScripted(t, gateway, address, wrongKeyRequest(closing)); status != http.StatusUnauthorized {
		t.Fatalf("direct failed sign-in: status %d, want 401", status)
	}
	if status, _ := serveScripted(t, gateway, address, goodKeyRequest(closing)); status != http.StatusTooManyRequests {
		t.Fatalf("direct request after the failure: status %d, want 429", status)
	}
	assertCharged(t, limiter, direct(address))

	if status, _ := serveScripted(t, gateway, proxyPeerIP, lineNamingAddress+goodKeyRequest(closing)); status != http.StatusOK {
		t.Fatalf("the same address through the balancer: status %d, want 200", status)
	}
	if status, _ := serveScripted(t, gateway, proxyPeerIP, lineNamingAddress+wrongKeyRequest(closing)); status != http.StatusUnauthorized {
		t.Fatalf("its first failed sign-in through the balancer: status %d, want 401", status)
	}
	assertCharged(t, limiter, direct(address), viaBalancer(address))
}

// A request header never changes the limiter's key for a proxied connection
// either: it stays the caller the line named, or for PROXY UNKNOWN the proxy.
func TestForwardingHeadersNeverChangeAProxiedCallersLimiterKey(t *testing.T) {
	closing := "Connection: close\r\n"
	tests := []struct {
		name    string
		line    string
		charged limiterCaller
	}{
		{"line naming the caller", lineNamingCaller, viaBalancer(namedCallerIP)},
		{"PROXY UNKNOWN", "PROXY UNKNOWN\r\n", viaBalancer(proxyPeerIP)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gateway, limiter := newSignInLimiter(t)
			if status, _ := serveScripted(t, gateway, proxyPeerIP, test.line+wrongKeyRequest(forwardingHeaders(otherCallerIP)+closing)); status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", status)
			}
			assertCharged(t, limiter, test.charged)
			// Naming a fresh caller, or a direct one, in the headers changes nothing.
			for _, named := range []string{directPeerIP, namedCallerIP6} {
				if status, _ := serveScripted(t, gateway, proxyPeerIP, test.line+goodKeyRequest(forwardingHeaders(named)+closing)); status != http.StatusTooManyRequests {
					t.Fatalf("status = %d, want 429 whatever the headers say", status)
				}
			}
			assertCharged(t, limiter, test.charged)
		})
	}
}

// A TCP6 line whose source is an IPv4-mapped address names the IPv4 caller:
// it is counted in the same bucket as a TCP4 line for that address.
func TestIPv4MappedCallerInATCP6LineIsKeyedAsItsIPv4Address(t *testing.T) {
	gateway, limiter := newSignInLimiter(t)
	closing := "Connection: close\r\n"
	mapped := "PROXY TCP6 ::ffff:" + namedCallerIP + " ::ffff:198.51.100.1 56324 443\r\n"
	status, conn := serveScripted(t, gateway, proxyPeerIP, mapped+wrongKeyRequest(closing))
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	if caller := proxyLineCaller(conn); caller == nil || caller.String() != namedCallerIP+":56324" {
		t.Fatalf("named caller = %v, want %s:56324", caller, namedCallerIP)
	}
	assertCharged(t, limiter, viaBalancer(namedCallerIP))
	if status, _ := serveScripted(t, gateway, proxyPeerIP, lineNamingCaller+goodKeyRequest(closing)); status != http.StatusTooManyRequests {
		t.Fatalf("the same caller named by a TCP4 line: status %d, want 429 from the shared bucket", status)
	}
	assertCharged(t, limiter, viaBalancer(namedCallerIP))
}

// Once the balancer sends its own line, a line the caller sends after it is
// not read: it stays in the stream as the garbage it is.
func TestOnlyTheFirstProxyLineIsRead(t *testing.T) {
	gateway, limiter := newSignInLimiter(t)
	stream := lineNamingCaller + lineNamingOtherCaller + wrongKeyRequest("Connection: close\r\n")
	conn, scripted := acceptScripted(t, peerAddr(proxyPeerIP), stream)
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
	if status := parseHTTPStatus(scripted.writes.Bytes()); status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for a request that starts with a second PROXY line: %s", status, scripted.writes.String())
	}
	if got := proxyLineCaller(&responseStatsConn{Conn: conn}); got == nil || got.String() != namedCallerIP+":56324" {
		t.Fatalf("caller = %v, want the one the first line named", got)
	}
	assertCharged(t, limiter)

	// Over TLS the second line fails the handshake, as it would have alone
	// on a gateway without this code.
	served := startProxyLineGateway(t, peerAddr(proxyPeerIP), true)
	before := startProxyLineGateway(t, peerAddr(proxyPeerIP), false)
	got := served.refusedHandshake(t, lineNamingCaller+lineNamingOtherCaller)
	want := before.refusedHandshake(t, lineNamingOtherCaller)
	if !bytes.Equal(got, want) {
		t.Fatalf("after a second line the server sent %q; a bad TLS record gets %q", got, want)
	}
	assertCharged(t, served.limiter)
}

// A connection from a Google proxy must begin with a valid line. Anything
// else is closed with no response: the request behind it is never read, no
// sign-in is attempted and nothing is charged.
func TestProxyPeerWithoutAValidLineGetsNoResponse(t *testing.T) {
	request := wrongKeyRequest("Connection: close\r\n")
	tests := []struct {
		name   string
		stream string
	}{
		// No line at all.
		{"request without a line", request},
		{"TLS record without a line", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + request},
		{"version 2 binary header", version2NamingCaller + request},
		{"lowercase signature", "proxy tcp4 " + namedCallerIP + " 198.51.100.1 56324 443\r\n" + request},
		{"line after a blank line", "\r\n" + lineNamingCaller + request},
		{"line after a space", " " + lineNamingCaller + request},
		// A line that is not valid.
		{"LF only", "PROXY TCP4 " + namedCallerIP + " 198.51.100.1 56324 443\n" + request},
		{"108 bytes", "PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n" + request},
		{"no line ending", "PROXY " + strings.Repeat("x", 4096)},
		{"wrong family for the address", "PROXY TCP6 " + namedCallerIP + " 198.51.100.1 56324 443\r\n" + request},
		{"port out of range", "PROXY TCP4 " + namedCallerIP + " 198.51.100.1 65536 443\r\n" + request},
		{"port with a leading zero", "PROXY TCP4 " + namedCallerIP + " 198.51.100.1 056324 443\r\n" + request},
		{"lowercase family", "PROXY tcp4 " + namedCallerIP + " 198.51.100.1 56324 443\r\n" + request},
		{"extra field", "PROXY TCP4 " + namedCallerIP + " 198.51.100.1 56324 443 extra\r\n" + request},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gateway, limiter := newSignInLimiter(t)
			conn, scripted := acceptScripted(t, peerAddr(proxyPeerIP), test.stream)
			logs := captureStderr(t, func() {
				serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
			})
			if scripted.writes.Len() != 0 {
				t.Fatalf("wrote %q to a connection without a valid PROXY line, want no bytes", scripted.writes.String())
			}
			if caller := proxyLineCaller(&responseStatsConn{Conn: conn}); caller != nil {
				t.Fatalf("a connection without a valid line named the caller %v", caller)
			}
			assertCharged(t, limiter)
			if got := strings.Count(logs, "enclave.proxy_line_rejected reason="); got != 1 {
				t.Fatalf("logged %d rejections, want 1: %s", got, logs)
			}
			// The request behind the bad start was never read.
			if strings.Contains(logs, "/v1/chat/completions") || strings.Contains(logs, `method="POST"`) {
				t.Fatalf("the request was read on a refused connection: %s", logs)
			}
			if strings.Contains(logs, namedCallerIP) || strings.Contains(logs, "xxxx") {
				t.Fatalf("the rejection log repeats the peer's bytes: %s", logs)
			}
			// Nothing of the stream is ever handed on.
			if n, err := conn.Read(make([]byte, 64)); n != 0 || !proxyproto.Refused(err) {
				t.Fatalf("Read after the refusal = %d, %v; want no bytes", n, err)
			}
		})
	}
}

// A Google proxy peer that sends nothing is closed as an idle connection
// always was: quietly, and not as a rejected line.
func TestProxyPeerThatSendsNothingIsClosedQuietly(t *testing.T) {
	for _, stream := range []string{"", "PRO", "PROXY TCP4 " + namedCallerIP} {
		gateway, limiter := newSignInLimiter(t)
		conn, scripted := acceptScripted(t, peerAddr(proxyPeerIP), stream)
		logs := captureStderr(t, func() {
			serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
		})
		if scripted.writes.Len() != 0 {
			t.Fatalf("stream %q: wrote %q, want no bytes", stream, scripted.writes.String())
		}
		if strings.Contains(logs, "enclave.proxy_line_rejected") {
			t.Fatalf("stream %q: an unfinished start was logged as a rejected line: %s", stream, logs)
		}
		assertCharged(t, limiter)
	}
}

func TestProxyLineConnRefusesWritesAfterARejectedStart(t *testing.T) {
	tests := []struct {
		name   string
		stream string
		want   error
	}{
		{"bad line", "PROXY TCP4 " + namedCallerIP + " 198.51.100.1 56324 443\n", proxyproto.ErrInvalid},
		{"no line", wrongKeyRequest(""), proxyproto.ErrAbsent},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conn, scripted := acceptScripted(t, peerAddr(proxyPeerIP), test.stream)
			var n int
			var err error
			logs := captureStderr(t, func() {
				n, err = conn.Read(make([]byte, 64))
				// A second failing Read is not a second rejection.
				_, _ = conn.Read(make([]byte, 64))
			})
			if n != 0 || !errors.Is(err, test.want) {
				t.Fatalf("Read = %d, %v; want no bytes and %v", n, err, test.want)
			}
			if got := strings.Count(logs, "enclave.proxy_line_rejected"); got != 1 {
				t.Fatalf("logged %d rejections for one connection, want 1: %s", got, logs)
			}
			if !closeWithoutReadErrorResponse(fmt.Errorf("wrapped by a layer above: %w", err)) {
				t.Fatalf("%v is not closed without a response", err)
			}
			if n, err := conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")); n != 0 || err != errProxyLineRejected {
				t.Fatalf("Write = %d, %v; want it refused", n, err)
			}
			if scripted.writes.Len() != 0 {
				t.Fatalf("%q reached the socket after a rejected start", scripted.writes.String())
			}
		})
	}
}

func TestProxyLineConnKeepsTheSocketsOwnAddresses(t *testing.T) {
	peer := peerAddr(proxyPeerIP)
	conn, scripted := acceptScripted(t, peer, lineNamingCaller+"payload")
	wrapped, ok := conn.(*proxyLineConn)
	if !ok {
		t.Fatalf("Accept returned %T, want *proxyLineConn", conn)
	}
	payload, err := io.ReadAll(conn)
	if err != nil || string(payload) != "payload" {
		t.Fatalf("stream after the line = %q, %v", payload, err)
	}
	// The caller is reported on the side. RemoteAddr still means the peer.
	if got := conn.RemoteAddr(); got != net.Addr(peer) {
		t.Fatalf("RemoteAddr = %v, want the socket's peer %v", got, peer)
	}
	if got := conn.LocalAddr(); got != scripted.LocalAddr() {
		t.Fatalf("LocalAddr = %v, want the socket's own %v", got, scripted.LocalAddr())
	}
	if got := proxyLineCaller(conn); got == nil || got.String() != namedCallerIP+":56324" {
		t.Fatalf("caller = %v, want %s:56324", got, namedCallerIP)
	}
	// The client disconnect watcher needs the socket itself.
	if inner, ok := wrapped.NetConn().(scriptedPeerConn); !ok || inner.scriptedConn != scripted {
		t.Fatalf("NetConn = %T, want the accepted socket", wrapped.NetConn())
	}
	if _, err := conn.Write([]byte("response")); err != nil || scripted.writes.String() != "response" {
		t.Fatalf("Write after a good line: %v, socket got %q", err, scripted.writes.String())
	}
}

// Bytes that arrive with the line are held by the line reader. A caller that
// reads one byte at a time must get every one of them, in order, before the
// wrapper starts handing Reads straight to the socket, and the bytes that
// were still on the socket after them.
func TestProxyLineConnReturnsEveryBufferedByteToOneByteReads(t *testing.T) {
	payload := strings.Repeat("0123456789abcdefghijklmnopqrstuvwxyz", 8)
	conn, _ := acceptScripted(t, peerAddr(proxyPeerIP), lineNamingCaller+payload)
	var got []byte
	one := make([]byte, 1)
	for len(got) <= len(payload) {
		n, err := conn.Read(one)
		got = append(got, one[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Read after %d bytes: %v", len(got), err)
		}
	}
	if string(got) != payload {
		t.Fatalf("one byte reads returned %d bytes %q, want the %d bytes after the line unchanged", len(got), got, len(payload))
	}
	if caller := proxyLineCaller(conn); caller == nil || caller.String() != namedCallerIP+":56324" {
		t.Fatalf("named caller = %v, want %s:56324", caller, namedCallerIP)
	}
}

func TestProxyLineCallerIgnoresConnectionsWithoutALine(t *testing.T) {
	for _, conn := range []net.Conn{
		nil,
		newScriptedConn("", nil),
		&responseStatsConn{Conn: newScriptedConn("", nil)},
		&responseStatsConn{},
	} {
		if caller := proxyLineCaller(conn); caller != nil {
			t.Fatalf("proxyLineCaller(%T) = %v, want nil", conn, caller)
		}
	}
	// A batch item is served over an in-memory pipe and has no caller address.
	batch := context.WithValue(context.Background(), batchExecutionContextKey{}, true)
	conn, _ := acceptScripted(t, peerAddr(proxyPeerIP), lineNamingCaller+"payload")
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatal(err)
	}
	if got := withProxyLineCaller(batch, conn); got != batch {
		t.Fatal("a batch execution context was given a caller address")
	}
}

// peerListener gives each accepted connection a chosen peer address, the one
// thing a loopback socket cannot have. Everything else is the real socket.
type peerListener struct {
	net.Listener
	peer net.Addr
	// accepted, if set, receives each connection as the server sees it.
	accepted chan *peerConn
}

func (l peerListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	accepted := &peerConn{Conn: conn, peer: l.peer}
	if l.accepted != nil {
		select {
		case l.accepted <- accepted:
		default:
		}
	}
	return accepted, nil
}

// peerConn is the server's end of a test connection. It counts what the server
// has read, and records every read
// deadline armed on the socket, which is how a test can tell one read budget
// from two without watching a clock.
type peerConn struct {
	net.Conn
	peer net.Addr

	mu            sync.Mutex
	readDeadlines []time.Time
	readDeadline  time.Time // the one in force
	reading       bool      // a read has begun and not ended
	bytesRead     int
}

func (c *peerConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.reading = true
	c.mu.Unlock()
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.reading = false
	c.bytesRead += n
	c.mu.Unlock()
	return n, err
}

// waitForMoreThan returns once the server has read n bytes and asked for more.
func (c *peerConn) waitForMoreThan(n int) bool {
	for deadline := time.Now().Add(hang); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		c.mu.Lock()
		waiting := c.reading && c.bytesRead == n
		c.mu.Unlock()
		if waiting {
			return true
		}
	}
	return false
}

func (c *peerConn) RemoteAddr() net.Addr { return c.peer }
func (c *peerConn) NetConn() net.Conn    { return c.Conn }

func (c *peerConn) recordReadDeadline(deadline time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = deadline
	if !deadline.IsZero() {
		c.readDeadlines = append(c.readDeadlines, deadline)
	}
}

func (c *peerConn) readDeadlineInForce() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readDeadline
}

func (c *peerConn) SetReadDeadline(deadline time.Time) error {
	c.recordReadDeadline(deadline)
	return c.Conn.SetReadDeadline(deadline)
}

func (c *peerConn) SetDeadline(deadline time.Time) error {
	c.recordReadDeadline(deadline)
	return c.Conn.SetDeadline(deadline)
}

// armedReadDeadlines returns every read deadline armed so far, not counting
// the calls that cleared it.
func (c *peerConn) armedReadDeadlines() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.readDeadlines...)
}

type proxyLineGateway struct {
	connect func() (net.Conn, error)
	tls     *tls.Config
	limiter *abuse.Limiter
	// accepted yields the server's end of each connection, in accept order.
	accepted chan *peerConn
}

// startProxyLineGateway serves real sockets through the production chain:
// the proxy line listener, then the TLS wrapper, then serveOne. Every
// connection appears to come from peer. With proxyLines false the proxy line
// listener is left out, which is the gateway as it was before.
func startProxyLineGateway(t *testing.T, peer net.Addr, proxyLines bool) *proxyLineGateway {
	t.Helper()
	network, inner := listenServeOneTestSocket(t)
	return serveProxyLines(t, inner, func() (net.Conn, error) {
		return net.DialTimeout(network, inner.Addr().String(), hang)
	}, peer, proxyLines)
}

// proxyLineGatewayOnPipes is that gateway, for a peer whose lines are read, on
// connections in memory: the clock of a synctest bubble moves on while it
// waits, so how long it took to refuse a connection can be told exactly.
func proxyLineGatewayOnPipes(t *testing.T, peer net.Addr) *proxyLineGateway {
	t.Helper()
	inner := newPipeTestListener()
	return serveProxyLines(t, inner, func() (net.Conn, error) {
		client, server := net.Pipe()
		inner.conns <- server
		return client, nil
	}, peer, true)
}

func serveProxyLines(t *testing.T, inner net.Listener, connect func() (net.Conn, error), peer net.Addr, proxyLines bool) *proxyLineGateway {
	t.Helper()
	gateway, limiter := newSignInLimiter(t)
	tlsServer, err := enclavetls.NewSelfSigned("test.quill.local")
	if err != nil {
		t.Fatalf("NewSelfSigned: %v", err)
	}
	accepted := make(chan *peerConn, 64)
	var raw net.Listener = peerListener{Listener: inner, peer: peer, accepted: accepted}
	if proxyLines {
		raw = proxyLineListener{Listener: raw}
	}
	listener := tlsServer.Wrap(raw)
	var handlers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, tlsServer, []byte("devices"), gateway, nil)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		finished := make(chan struct{})
		go func() {
			<-done
			handlers.Wait()
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(hang):
			t.Error("timed out stopping the test gateway")
		}
	})

	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(tlsServer.Certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	pool.AddCert(leaf)
	return &proxyLineGateway{
		connect:  connect,
		limiter:  limiter,
		accepted: accepted,
		tls:      &tls.Config{RootCAs: pool, ServerName: "test.quill.local", MinVersion: tls.VersionTLS13},
	}
}

func (g *proxyLineGateway) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := g.connect()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(hang))
	return conn
}

// handshake sends preface in the clear, as a load balancer would, and then
// completes a verified TLS 1.3 handshake on the same connection.
func (g *proxyLineGateway) handshake(t *testing.T, preface string) *tls.Conn {
	t.Helper()
	raw := g.dial(t)
	if _, err := io.WriteString(raw, preface); err != nil {
		t.Fatalf("write preface: %v", err)
	}
	conn := tls.Client(raw, g.tls)
	if err := conn.Handshake(); err != nil {
		t.Fatalf("TLS handshake after preface %q: %v", preface, err)
	}
	if state := conn.ConnectionState(); state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 {
		t.Fatalf("TLS state after preface %q: version %x, %d certificates", preface, state.Version, len(state.PeerCertificates))
	}
	return conn
}

// signIn makes one connection and one request with the wrong key, and returns
// the response status.
func (g *proxyLineGateway) signIn(t *testing.T, preface string) int {
	t.Helper()
	conn := g.handshake(t, preface)
	defer conn.Close()
	if _, err := io.WriteString(conn, wrongKeyRequest("Connection: close\r\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	response, _ := readHTTPResponseBody(t, bufio.NewReader(conn))
	return response.StatusCode
}

// serverBytesConn records what the server sends on the raw socket.
type serverBytesConn struct {
	net.Conn
	received bytes.Buffer
}

func (c *serverBytesConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Write(p[:n])
	return n, err
}

// refusedHandshake sends preface and then a real ClientHello, requires the
// TLS handshake to fail with the server closing the connection, and returns
// every byte the server sent.
func (g *proxyLineGateway) refusedHandshake(t *testing.T, preface string) []byte {
	t.Helper()
	raw := &serverBytesConn{Conn: g.dial(t)}
	// On a pipe the server's end can close with the preface half read.
	if _, err := io.WriteString(raw, preface); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write preface: %v", err)
	}
	err := tls.Client(raw, g.tls).Handshake()
	if err == nil {
		t.Fatalf("TLS handshake completed after preface %q", preface)
	}
	// A reset is as good as a clean close here. A timeout is not: it would
	// mean the server kept the connection.
	_, err = io.Copy(io.Discard, raw)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("server kept the connection open after preface %q", preface)
	}
	return raw.received.Bytes()
}

// (a) A Google proxy names the caller: TLS still completes after the line,
// and failed sign-ins are counted against the caller, not the proxy.
func TestProxyPeerWithALineIsServedAndChargedAsTheNamedCaller(t *testing.T) {
	gateway := startProxyLineGateway(t, peerAddr(proxyPeerIP), true)

	if status := gateway.signIn(t, lineNamingCaller); status != http.StatusUnauthorized {
		t.Fatalf("first failed sign-in: status %d, want 401", status)
	}
	assertCharged(t, gateway.limiter, viaBalancer(namedCallerIP))

	// The same caller, through the same proxy, is now refused.
	if status := gateway.signIn(t, lineNamingCaller); status != http.StatusTooManyRequests {
		t.Fatalf("second failed sign-in from the same caller: status %d, want 429", status)
	}
	// Another caller behind the same proxy is not locked out with it.
	if status := gateway.signIn(t, lineNamingOtherCaller); status != http.StatusUnauthorized {
		t.Fatalf("failed sign-in from another caller behind the same proxy: status %d, want 401", status)
	}
	assertCharged(t, gateway.limiter, viaBalancer(namedCallerIP), viaBalancer(otherCallerIP))

	if status := gateway.signIn(t, lineNamingCaller6); status != http.StatusUnauthorized {
		t.Fatalf("failed sign-in named by a TCP6 line: status %d, want 401", status)
	}
	assertCharged(t, gateway.limiter, viaBalancer(namedCallerIP), viaBalancer(otherCallerIP), viaBalancer(namedCallerIP6))
}

// (b) A Google proxy peer whose connection does not begin with a line is
// refused at once: nothing is written, TLS never starts, no request is read
// and nothing is charged. The balancer writes the line on every connection,
// so such a connection can only mean its header setting is off.
func TestProxyPeerWithoutALineIsRefused(t *testing.T) {
	synctest.Test(t, testProxyPeerWithoutALineIsRefused)
}

func testProxyPeerWithoutALineIsRefused(t *testing.T) {
	gateway := proxyLineGatewayOnPipes(t, peerAddr(proxyPeerIP))
	opened := time.Now()

	// A TLS ClientHello with no line in front of it.
	if got := gateway.refusedHandshake(t, ""); len(got) != 0 {
		t.Fatalf("server sent %q to a proxied connection without a line, want no bytes", got)
	}
	// A request in the clear with no line in front of it.
	raw := gateway.dial(t)
	if _, err := io.WriteString(raw, wrongKeyRequest("Connection: close\r\n")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write = %v, want a connection closed before the request was read", err)
	}
	received, err := io.ReadAll(raw)
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("server kept a proxied connection without a line open")
	}
	if len(received) != 0 {
		t.Fatalf("server sent %q to a proxied request without a line, want no bytes", received)
	}
	atOnce(t, opened, "both connections were refused")
	assertCharged(t, gateway.limiter)

	// The gateway still serves a connection that begins with the line.
	if status := gateway.signIn(t, lineNamingCaller); status != http.StatusUnauthorized {
		t.Fatalf("failed sign-in after the refusals: status %d, want 401", status)
	}
	assertCharged(t, gateway.limiter, viaBalancer(namedCallerIP))
}

// PROXY UNKNOWN is a valid line that names nobody: the connection is served
// and charged to the peer.
func TestProxyPeerWithProxyUnknownIsServedAndChargedAsThePeer(t *testing.T) {
	gateway := startProxyLineGateway(t, peerAddr(proxyPeerIP), true)
	if status := gateway.signIn(t, "PROXY UNKNOWN\r\n"); status != http.StatusUnauthorized {
		t.Fatalf("first failed sign-in: status %d, want 401", status)
	}
	assertCharged(t, gateway.limiter, viaBalancer(proxyPeerIP))
	if status := gateway.signIn(t, "PROXY UNKNOWN\r\n"); status != http.StatusTooManyRequests {
		t.Fatalf("second failed sign-in from the same peer: status %d, want 429", status)
	}
}

// (c) A direct caller sends a PROXY line: it is not parsed. The connection
// fails exactly as it does on a gateway with no PROXY line code at all, and
// the address in the line never becomes a limiter key.
func TestDirectPeerSendingAProxyLineFailsAsABadTLSRecord(t *testing.T) {
	gateway := startProxyLineGateway(t, peerAddr(directPeerIP), true)
	before := startProxyLineGateway(t, peerAddr(directPeerIP), false)

	for _, preface := range []string{lineNamingCaller, "PROXY UNKNOWN\r\n", version2NamingCaller} {
		got := gateway.refusedHandshake(t, preface)
		want := before.refusedHandshake(t, preface)
		if !bytes.Equal(got, want) {
			t.Fatalf("after preface %q the server sent %q; before this change it sent %q", preface, got, want)
		}
	}
	assertCharged(t, gateway.limiter)

	// The caller's real failed sign-ins are charged to its own address.
	if status := gateway.signIn(t, ""); status != http.StatusUnauthorized {
		t.Fatalf("failed sign-in: status %d, want 401", status)
	}
	assertCharged(t, gateway.limiter, direct(directPeerIP))
}

func TestProxyPeerSendingABadLineBeforeTLSGetsNoBytes(t *testing.T) {
	synctest.Test(t, testProxyPeerSendingABadLineBeforeTLSGetsNoBytes)
}

func testProxyPeerSendingABadLineBeforeTLSGetsNoBytes(t *testing.T) {
	gateway := proxyLineGatewayOnPipes(t, peerAddr(proxyPeerIP))
	opened := time.Now()
	for _, preface := range []string{
		"PROXY TCP4 " + namedCallerIP + " 198.51.100.1 56324 443\n",
		"PROXY TCP4 " + namedCallerIP + " 198.51.100.1 56324 65536\r\n",
		"PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n",
		// A version 2 header is not a version 1 line, and names nobody.
		version2NamingCaller,
	} {
		if got := gateway.refusedHandshake(t, preface); len(got) != 0 {
			t.Fatalf("server sent %q after preface %q, want no bytes", got, preface)
		}
	}
	atOnce(t, opened, "the connections were refused")
	assertCharged(t, gateway.limiter)
	// The gateway still serves.
	if status := gateway.signIn(t, lineNamingCaller); status != http.StatusUnauthorized {
		t.Fatalf("failed sign-in after the bad lines: status %d, want 401", status)
	}
	assertCharged(t, gateway.limiter, viaBalancer(namedCallerIP))
}

// The line is outside the TLS session: the exporter the attestation binds is
// the one the client derives from its own handshake, and the socket's
// addresses are untouched.
func TestProxyLineLeavesTheTLSExporterBindingUnchanged(t *testing.T) {
	stubAttestationBody(t)
	gateway := startProxyLineGateway(t, peerAddr(proxyPeerIP), true)
	conn := gateway.handshake(t, lineNamingCaller)
	defer conn.Close()

	exporter := hex.EncodeToString(clientTLSExporter(t, conn))
	if _, err := io.WriteString(conn, attestationRequest("aa")); err != nil {
		t.Fatalf("write attestation: %v", err)
	}
	response, body := readHTTPResponseBody(t, bufio.NewReader(conn))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("attestation status = %d body=%s", response.StatusCode, body)
	}
	if !strings.Contains(body, "nonce=aa") || !strings.Contains(body, "exporter="+exporter) {
		t.Fatalf("attestation is not bound to this TLS session's exporter %s: %s", exporter, body)
	}
}

// Every request on a kept-alive connection is charged to the named caller,
// not only the first.
func TestProxyLineCallerHoldsForLaterRequestsOnTheConnection(t *testing.T) {
	t.Setenv("QUILL_KEEPALIVE", "on")
	gateway := startProxyLineGateway(t, peerAddr(proxyPeerIP), true)
	conn := gateway.handshake(t, lineNamingCaller)
	defer conn.Close()
	reader := bufio.NewReader(conn)

	for i, want := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		if _, err := io.WriteString(conn, wrongKeyRequest("")); err != nil {
			t.Fatalf("write request %d: %v", i+1, err)
		}
		response, body := readHTTPResponseBody(t, reader)
		if response.StatusCode != want {
			t.Fatalf("request %d: status %d, want %d: %s", i+1, response.StatusCode, want, body)
		}
	}
	assertCharged(t, gateway.limiter, viaBalancer(namedCallerIP))
}

// The line has no deadline of its own. It is read inside the first request's
// read budget, so a connection that stalls before, inside or after the line
// is closed when that one budget runs out, with no response. In particular a
// line that arrives late, with or without a first byte of TLS behind it, does
// not buy a second budget.
//
// The server's end of each connection records every read deadline armed on its
// socket, and exactly one may be armed: the first request's, still in force
// while the server waits. The budget is too
// long to run out here. Once the server has read what a connection sends and
// waits for more, the test ends the wait as the deadline would.
func TestProxyLineIsReadWithinTheFirstRequestReadBudget(t *testing.T) {
	const budget = time.Hour
	previous := requestReadTimeout
	requestReadTimeout = budget
	t.Cleanup(func() { requestReadTimeout = previous })
	gateway := startProxyLineGateway(t, peerAddr(proxyPeerIP), true)

	for _, s := range []struct{ name, send string }{
		{"nothing sent", ""},
		{"half a line", "PROXY TCP4 " + namedCallerIP},
		{"a whole line, then nothing", lineNamingCaller},
		{"a whole line and one byte of TLS, then nothing", lineNamingCaller + "\x16"},
		{"a whole line and half a TLS record header, then nothing", lineNamingCaller + "\x16\x03\x01"},
	} {
		t.Run(s.name, func(t *testing.T) {
			opened := time.Now()
			raw := gateway.dial(t)
			var server *peerConn
			select {
			case server = <-gateway.accepted:
			case <-time.After(hang):
				t.Fatal("the gateway did not accept the connection")
			}
			// The line comes late: the server waits for it already.
			if !server.waitForMoreThan(0) {
				t.Fatal("the server did not wait for the line")
			}
			if _, err := io.WriteString(raw, s.send); err != nil {
				t.Fatalf("write: %v", err)
			}
			if !server.waitForMoreThan(len(s.send)) {
				t.Fatalf("the server did not read the %d bytes sent and wait for more", len(s.send))
			}
			waiting := time.Now()
			inForce := server.readDeadlineInForce()
			if err := server.Conn.SetReadDeadline(waiting); err != nil {
				t.Fatal(err)
			}
			received, err := io.ReadAll(raw)
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatal("server kept the connection open")
			}
			if len(received) != 0 {
				t.Errorf("server sent %q, want no bytes", received)
			}
			armed := server.armedReadDeadlines()
			if len(armed) != 1 {
				t.Fatalf("%d read deadlines were armed on the socket, want only the first request's", len(armed))
			}
			if armed[0].Before(opened.Add(budget)) || armed[0].After(waiting.Add(budget)) {
				t.Errorf("the read deadline was armed for %v after the connection opened, want one budget of %v", armed[0].Sub(opened), budget)
			}
			if !inForce.Equal(armed[0]) {
				t.Errorf("while the server waited, the read deadline in force was %v, want the first request's, %v", inForce, armed[0])
			}
		})
	}
	assertCharged(t, gateway.limiter)
}

// The accepted connection, as serveOne receives it from the production
// chain, still reports the proxy as its peer; only proxyLineCaller reports
// the caller.
func TestProductionChainKeepsPeerAndCallerApart(t *testing.T) {
	tlsServer, err := enclavetls.NewSelfSigned("test.quill.local")
	if err != nil {
		t.Fatalf("NewSelfSigned: %v", err)
	}
	network, inner := listenServeOneTestSocket(t)
	peer := peerAddr(proxyPeerIP)
	listener := tlsServer.Wrap(proxyLineListener{Listener: peerListener{Listener: inner, peer: peer}})
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			close(accepted)
			return
		}
		accepted <- conn
	}()
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(tlsServer.Certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	pool.AddCert(leaf)
	raw, err := net.DialTimeout(network, inner.Addr().String(), hang)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(hang))
	if _, err := io.WriteString(raw, lineNamingCaller); err != nil {
		t.Fatal(err)
	}
	client := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "test.quill.local", MinVersion: tls.VersionTLS13})
	clientDone := make(chan error, 1)
	go func() { clientDone <- client.Handshake() }()

	server, ok := <-accepted
	if !ok {
		t.Fatal("Accept failed")
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(hang))
	stats := &responseStatsConn{Conn: server}
	if caller := proxyLineCaller(stats); caller != nil {
		t.Fatalf("caller %v was known before the handshake read the line", caller)
	}
	handshaker, ok := server.(interface{ Handshake() error })
	if !ok {
		t.Fatalf("%T has no Handshake", server)
	}
	if err := handshaker.Handshake(); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-clientDone; err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if got := stats.RemoteAddr(); got != net.Addr(peer) {
		t.Fatalf("RemoteAddr = %v, want the proxy %v", got, peer)
	}
	if got := proxyLineCaller(stats); got == nil || got.String() != namedCallerIP+":56324" {
		t.Fatalf("caller = %v, want %s:56324", got, namedCallerIP)
	}
	serverExporter, err := stats.SelectedExporter()
	if err != nil {
		t.Fatalf("server exporter: %v", err)
	}
	if !bytes.Equal(serverExporter, clientTLSExporter(t, client)) {
		t.Fatal("server and client derive different exporters")
	}
	if !bytes.Equal(stats.SelectedLeafDER(), tlsServer.Certificate.Certificate[0]) {
		t.Fatal("the selected leaf is not the certificate the client verified")
	}
}
