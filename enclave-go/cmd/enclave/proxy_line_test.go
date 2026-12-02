package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/abuse"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/authcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// Shared by the GCP tests of the load balancer's PROXY line and by the test
// that no other platform reads one.

const (
	// A peer inside Google's proxy ranges, and one outside them.
	proxyPeerIP  = "35.191.0.9"
	directPeerIP = "198.51.100.20"
	// Callers a PROXY line can name.
	namedCallerIP  = "203.0.113.7"
	otherCallerIP  = "203.0.113.8"
	namedCallerIP6 = "2001:db8::7"

	lineNamingCaller = "PROXY TCP4 " + namedCallerIP + " 198.51.100.1 56324 443\r\n"

	wrongKey = "proxy-line-wrong-key"
)

func peerAddr(ip string) *net.TCPAddr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 40312))
}

func wrongKeyRequest(headers string) string {
	body := `{"model":"test-model","messages":[{"role":"user","content":"hello"}]}`
	return fmt.Sprintf(
		"POST /v1/chat/completions HTTP/1.1\r\nHost: test.quill.local\r\nAuthorization: Bearer %s\r\n%sContent-Length: %d\r\n\r\n%s",
		wrongKey, headers, len(body), body,
	)
}

// newSignInLimiter returns a control plane client that rejects wrongKey and
// allows each caller address exactly one failed sign-in: the first attempt is
// answered 401 and charged, every later one from that address 429.
func newSignInLimiter(t *testing.T) (*trustedrouter.Client, *abuse.Limiter) {
	t.Helper()
	gateway := trustedrouter.New("https://trustedrouter.com", "internal", &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(`{"data":{"workspace_id":"ws","api_key_hash":"credential"}}`)),
			}, nil
		}),
	})
	rejected := authcache.New(time.Minute, 16)
	rejected.Remember(
		trustedrouter.LookupHash(wrongKey),
		&trustedrouter.ControlPlaneError{StatusCode: http.StatusUnauthorized, Type: "invalid_api_key"},
		time.Now(),
	)
	limiter := abuse.NewLimiter(0.001, 1, 16)
	gateway.SetCredentialGuard(abuse.NewProtector(rejected, limiter))
	return gateway, limiter
}

func outOfFailedSignIns(limiter *abuse.Limiter, ip string) bool {
	allowed, _ := limiter.Allow(ip, time.Now())
	return !allowed
}

// assertCharged fails unless exactly the listed addresses have used up their
// failed sign-ins and none of the other addresses these tests use has.
func assertCharged(t *testing.T, limiter *abuse.Limiter, charged ...string) {
	t.Helper()
	want := make(map[string]bool, len(charged))
	for _, ip := range charged {
		want[ip] = true
	}
	for _, ip := range []string{proxyPeerIP, directPeerIP, namedCallerIP, otherCallerIP, namedCallerIP6} {
		if got := outOfFailedSignIns(limiter, ip); got != want[ip] {
			t.Errorf("failed sign-ins charged to %s = %v, want %v", ip, got, want[ip])
		}
	}
	if got := limiter.Len(); got != len(charged) {
		t.Errorf("limiter holds %d addresses, want %d", got, len(charged))
	}
}

// scriptedPeerConn is a scripted connection that reports a chosen TCP peer.
type scriptedPeerConn struct {
	*scriptedConn
	peer net.Addr
}

func (c scriptedPeerConn) RemoteAddr() net.Addr { return c.peer }
