package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/abuse"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/authcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// Shared by the GCP tests of the load balancer's PROXY line and by the tests
// that hold on every platform.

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
	goodKey  = "proxy-line-good-key"
)

func peerAddr(ip string) *net.TCPAddr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 40312))
}

func signInRequest(key, headers string) string {
	body := `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`
	return fmt.Sprintf(
		"POST /v1/chat/completions HTTP/1.1\r\nHost: test.quill.local\r\nAuthorization: Bearer %s\r\n%sContent-Length: %d\r\n\r\n%s",
		key, headers, len(body), body,
	)
}

// wrongKeyRequest is a request whose key the control plane has rejected.
func wrongKeyRequest(headers string) string { return signInRequest(wrongKey, headers) }

// goodKeyRequest is a request the gateway serves with 200 unless the failed
// sign-in limiter refuses its caller.
func goodKeyRequest(headers string) string { return signInRequest(goodKey, headers) }

// newSignInLimiter returns a control plane client that rejects wrongKey,
// serves goodKey, and allows each caller exactly one failed sign-in: the
// first attempt with wrongKey is answered 401 and charged, and every later
// request from that caller, good key or not, is answered 429.
func newSignInLimiter(t *testing.T) (*trustedrouter.Client, *abuse.Limiter) {
	t.Helper()
	gateway := trustedrouter.New("https://trustedrouter.com", "internal", &http.Client{
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			body := `{"data":{"workspace_id":"ws","api_key_hash":"credential"}}`
			switch request.URL.Path {
			case "/internal/gateway/authorize":
				body = `{"data":{"authorization_id":"auth_proxy_line","workspace_id":"ws","api_key_hash":"credential","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`
			case "/internal/gateway/settle":
				body = `{"data":{"settled":true,"generation_id":"gen_proxy_line","cost_microdollars":12,"model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(body)),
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

// A caller as the failed sign-in limiter counts it: an address, and whether
// it was learned from the socket's peer or from a load balancer's PROXY line.
// The two are separate buckets even for one address.
type limiterCaller struct {
	ip      string
	proxied bool
}

func direct(ip string) limiterCaller      { return limiterCaller{ip: ip} }
func viaBalancer(ip string) limiterCaller { return limiterCaller{ip: ip, proxied: true} }

func (c limiterCaller) String() string {
	if c.proxied {
		return c.ip + " via the balancer"
	}
	return c.ip + " directly"
}

// outOfFailedSignIns asks the limiter, through its public surface, whether it
// would refuse this caller's next credential check.
func outOfFailedSignIns(limiter *abuse.Limiter, caller limiterCaller) bool {
	ctx := context.Background()
	if caller.proxied {
		ctx = abuse.WithProxiedClientIP(ctx, peerAddr(caller.ip))
	} else {
		ctx = abuse.WithDirectClientIP(ctx, peerAddr(caller.ip))
	}
	probe := abuse.NewProtector(authcache.New(time.Minute, 1), limiter)
	return probe.BeforeCredentialCheck(ctx, trustedrouter.LookupHash("limiter-probe")) != nil
}

// assertCharged fails unless exactly the listed callers have used up their
// failed sign-ins and no other caller these tests use has, in either
// namespace.
func assertCharged(t *testing.T, limiter *abuse.Limiter, charged ...limiterCaller) {
	t.Helper()
	want := make(map[limiterCaller]bool, len(charged))
	for _, caller := range charged {
		want[caller] = true
	}
	for _, ip := range []string{proxyPeerIP, directPeerIP, namedCallerIP, otherCallerIP, namedCallerIP6} {
		for _, caller := range []limiterCaller{direct(ip), viaBalancer(ip)} {
			if got := outOfFailedSignIns(limiter, caller); got != want[caller] {
				t.Errorf("failed sign-ins charged to %v = %v, want %v", caller, got, want[caller])
			}
		}
	}
	if got := limiter.Len(); got != len(charged) {
		t.Errorf("limiter holds %d callers, want %d", got, len(charged))
	}
}

// scriptedPeerConn is a scripted connection that reports a chosen TCP peer.
type scriptedPeerConn struct {
	*scriptedConn
	peer net.Addr
}

func (c scriptedPeerConn) RemoteAddr() net.Addr { return c.peer }

// forwardingHeaders name another caller in every header a proxy might use to
// state one. The gateway reads none of them.
func forwardingHeaders(ip string) string {
	return "X-Forwarded-For: " + ip + "\r\n" +
		"Forwarded: for=" + ip + ";proto=https\r\n" +
		"X-Real-IP: " + ip + "\r\n" +
		"X-Client-IP: " + ip + "\r\n" +
		"True-Client-IP: " + ip + "\r\n" +
		"CF-Connecting-IP: " + ip + "\r\n" +
		"X-Forwarded-Host: " + ip + "\r\n"
}

// On every platform the limiter's key for a direct connection is the
// socket's peer. No request header changes it.
func TestForwardingHeadersNeverChangeADirectCallersLimiterKey(t *testing.T) {
	gateway, limiter := newSignInLimiter(t)
	serve := func(request string) int {
		scripted := newScriptedConn(request, nil)
		conn := scriptedPeerConn{scriptedConn: scripted, peer: peerAddr(directPeerIP)}
		serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
		return parseHTTPStatus(scripted.writes.Bytes())
	}
	// The headers name another caller. The failure is charged to the peer.
	if status := serve(wrongKeyRequest(forwardingHeaders(namedCallerIP) + "Connection: close\r\n")); status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	assertCharged(t, limiter, direct(directPeerIP))
	// Naming a fresh caller in the headers does not buy the peer a new bucket.
	if status := serve(goodKeyRequest(forwardingHeaders(otherCallerIP) + "Connection: close\r\n")); status != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 for the peer whatever its headers say", status)
	}
	assertCharged(t, limiter, direct(directPeerIP))
}

// The request tests rely on this: a good key from a caller the limiter has
// nothing against is served.
func TestGoodKeyIsServedUntilTheLimiterRefusesItsCaller(t *testing.T) {
	gateway, limiter := newSignInLimiter(t)
	scripted := newScriptedConn(goodKeyRequest("Connection: close\r\n"), nil)
	conn := scriptedPeerConn{scriptedConn: scripted, peer: peerAddr(directPeerIP)}
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
	if status := parseHTTPStatus(scripted.writes.Bytes()); status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, scripted.writes.String())
	}
	assertCharged(t, limiter)
}
