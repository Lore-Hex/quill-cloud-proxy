package trustedrouter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestParseControlPlaneEndpointsOrdersTrimsAndDedupes(t *testing.T) {
	got, err := parseControlPlaneEndpoints(
		" http://127.0.0.1:18080/ , https://trustedrouter.com ,, http://127.0.0.1:18080 ",
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http://127.0.0.1:18080", "https://trustedrouter.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: got %q want %q (order is load-bearing — index 0 is the primary authority)", i, got[i], want[i])
		}
	}
	blank, err := parseControlPlaneEndpoints("   ")
	if err != nil {
		t.Fatal(err)
	}
	if len(blank) != 0 {
		t.Error("a blank value must yield no endpoints, so Enabled() stays false")
	}
	// The single-value case must behave exactly as before this change.
	one, err := parseControlPlaneEndpoints("https://trustedrouter.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 1 {
		t.Errorf("single endpoint must stay single, got %v", one)
	}
}

func TestParseControlPlaneEndpointsRejectsObserverOnlyServices(t *testing.T) {
	for _, value := range []string{
		"https://azure.trustedrouter.com/v1",
		"https://u@azure.trustedrouter.com:443/v1",
		"https://trustedrouter.com,https://aws.trustedrouter.com/v1",
		"https://aws-euw1.trustedrouter.com/v1",
		"https://status-apac.trustedrouter.com/v1",
		"https://STATUS.TRUSTEDROUTER.COM./v1",
	} {
		got, err := parseControlPlaneEndpoints(value)
		if err == nil {
			t.Errorf("observer endpoint %q must return a configuration error, got %v", value, got)
		}
		if len(got) != 0 {
			t.Errorf("observer endpoint %q must reject the entire authority list, got %v", value, got)
		}
	}
}

func TestParseControlPlaneEndpointsRejectsUnsafeOrUnreviewedAuthorities(t *testing.T) {
	for _, value := range []string{
		"https://trustedrouter.com/v1",
		"http://trustedrouter.com",
		"https://trust.trustedrouter.com",
		"https://www.trustedrouter.com",
		"https://x.aws.trustedrouter.com",
		"https://control.example",
		"https://trustedrouter.com?next=observer",
		"https://user@trustedrouter.com",
		"https://trustedrouter.com|tee-env-QUILL_API_HOST=evil.example",
		"://not-a-url",
	} {
		if got, err := parseControlPlaneEndpoints(value); err == nil || len(got) != 0 {
			t.Errorf("unsafe endpoint %q must fail closed, got endpoints=%v err=%v", value, got, err)
		}
	}
}

type failIfCalledTransport struct{ t *testing.T }

func (transport failIfCalledTransport) RoundTrip(*http.Request) (*http.Response, error) {
	transport.t.Helper()
	transport.t.Fatal("invalid control-plane configuration must fail before network I/O")
	return nil, errors.New("unreachable")
}

func TestObserverEndpointKeepsClientEnabledAndFailsClosed(t *testing.T) {
	c := New(
		"https://azure.trustedrouter.com,https://trustedrouter.com",
		"internal-token",
		&http.Client{Transport: failIfCalledTransport{t: t}},
	)
	if !c.Enabled() {
		t.Fatal("invalid configured endpoint must not activate unmetered local mode")
	}

	var out map[string]any
	err := c.postJSON(context.Background(), "/internal/gateway/authorize", map[string]string{}, &out)
	if err == nil || !strings.Contains(err.Error(), "observer-only") {
		t.Fatalf("money-path request must fail with the configuration error, got %v", err)
	}
	if _, err := c.PublicModels(context.Background()); err == nil || !strings.Contains(err.Error(), "observer-only") {
		t.Fatalf("catalog request must fail with the configuration error, got %v", err)
	}
}

func TestNewFromBootstrapValidatesTheBootstrapEndpoint(t *testing.T) {
	t.Setenv("TR_CONTROL_PLANE_BASE_URL", "")
	c := NewFromBootstrap(&qtypes.BootstrapData{
		TrustedRouterBaseURL:       "https://azure.trustedrouter.com",
		TrustedRouterInternalToken: "internal-token",
	})
	if !c.Enabled() {
		t.Fatal("invalid bootstrap configuration must stay on the fail-closed metered path")
	}
	if err := c.ConfigurationError(); err == nil || !strings.Contains(err.Error(), "observer-only") {
		t.Fatalf("bootstrap observer endpoint must be rejected, got %v", err)
	}
}

func TestProductionConfigurationRequiresBillingAuthorityAndToken(t *testing.T) {
	for name, client := range map[string]*Client{
		"missing authority": New("", "internal-token", nil),
		"missing token":     New("https://trustedrouter.com", "", nil),
		"blank token":       New("https://trustedrouter.com", "   ", nil),
	} {
		t.Run(name, func(t *testing.T) {
			if err := client.ProductionConfigurationError(); err == nil {
				t.Fatal("production configuration must fail closed")
			}
		})
	}
	if err := New("https://trustedrouter.com", "internal-token", nil).ProductionConfigurationError(); err != nil {
		t.Fatalf("complete production configuration rejected: %v", err)
	}
}

func TestIsDialFailureOnlyTagsTheDialer(t *testing.T) {
	if !isDialFailure(&dialFailure{err: errors.New("connection refused")}) {
		t.Error("a tagged dial error must be recognised")
	}
	if !isDialFailure(fmt.Errorf("wrapped: %w", &dialFailure{err: errors.New("boom")})) {
		t.Error("must see through wrapping — postJSON wraps errors with %w")
	}
	// Everything below may have reached a server, so failing over could
	// double-escrow or double-bill.
	if isDialFailure(errors.New("plain error")) {
		t.Error("an untagged error must not be treated as a dial failure")
	}
	if isDialFailure(&ControlPlaneError{StatusCode: 503}) {
		t.Error("a control-plane response is NOT a dial failure: the server processed the request")
	}
	if isDialFailure(context.Canceled) || isDialFailure(context.DeadlineExceeded) {
		t.Error("a cancelled/expired caller context must not trigger failover — the caller is giving up")
	}
	// A deadline surfacing THROUGH the dialer is still the caller giving up.
	if isDialFailure(&dialFailure{err: context.DeadlineExceeded}) {
		t.Error("a deadline reaching the dialer must not fail over")
	}
}

// testClient builds a Client over the ordered endpoints with the dialer tagged,
// mirroring what newControlPlaneHTTPClient does in production.
func testClient(endpoints string) *Client {
	tr := markDialFailures(&http.Transport{
		DialContext: (&net.Dialer{}).DialContext,
	})
	c := New(endpoints, "token", &http.Client{Transport: tr})
	return c
}

// unreachable returns a URL that cannot be dialled: port 1 on loopback, closed
// by convention. This exercises the real dialer rather than a stub.
const unreachable = "http://127.0.0.1:1"

// Whichever of its two dialers a transport asks, one that fails or panics has sent nothing.
func TestBothDialersAreTagged(t *testing.T) {
	for name, tc := range map[string]struct {
		dial dialer
		says string // which can become part of a prompt that is paid for
	}{
		"fails":  {func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }, "connection refused"},
		"panics": {func(context.Context, string, string) (net.Conn, error) { panic("a defect") }, "dial tcp: internal error"},
	} {
		client := &http.Client{Transport: markDialFailures(&http.Transport{DialContext: tc.dial, DialTLSContext: tc.dial})}
		for _, url := range []string{"http://a.example", "https://a.example"} {
			if _, err := client.Get(url); !isDialFailure(err) || err.Error() != `Get "`+url+`": `+tc.says {
				t.Errorf("%s %s: err=%v, want a dial failure", name, url, err)
			}
		}
	}
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	transport := markDialFailures(&http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return near, nil }})
	if conn, err := transport.DialTLSContext(t.Context(), "tcp", "a.example:443"); conn != near || err != nil {
		t.Errorf("a dial became %v, %v", conn, err)
	}
	if plain := markDialFailures(&http.Transport{}); plain.DialTLSContext != nil {
		t.Error("a transport without a TLS dialer got one, so net/http makes no TLS connection itself")
	}
}

func TestFallsThroughWhenThePrimaryCannotBeDialled(t *testing.T) {
	var hits int32
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer secondary.Close()

	c := testClient(unreachable + "," + secondary.URL)
	phases := requesttiming.New(time.Now(), nil)
	ctx := requesttiming.WithTimer(context.Background(), phases)
	var out map[string]any
	if err := c.postJSON(ctx, "/internal/gateway/authorize", map[string]string{"a": "b"}, &out); err != nil {
		t.Fatalf("expected fallthrough to the secondary, got %v", err)
	}
	phases.End()
	if got := phases.Snapshot(); got.AuthorizeAttempts != 2 || got.CPEndpoint != "127.0.0.1" {
		t.Fatalf("authorize failover phases = %+v", got)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("secondary should have served exactly once, got %d", hits)
	}
}

// TestDoesNotFailOverOnceTheRequestWasDelivered is THE money-safety property,
// and the only test here that can distinguish the rule from its absence.
//
// The primary accepts the connection, READS THE REQUEST, then drops it without
// answering. httpc.Do therefore returns an error even though the server has
// already seen — and may have acted on — the request. These planes have
// SEPARATE databases and the idempotency key does not travel between them, so
// re-sending `authorize` here can escrow twice and `settle` can bill twice.
//
// Note a plain 500 does NOT exercise this: net/http returns (resp, nil) for any
// status, so a 500 never reaches the failover branch at all. An earlier version
// of this test used a 500 and passed even when the rule was deleted — it was
// green for the wrong reason. Hence the hijack.
func TestDoesNotFailOverOnceTheRequestWasDelivered(t *testing.T) {
	var primaryHits, secondaryHits int32
	primaryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer primaryLn.Close()
	go func() {
		for {
			conn, err := primaryLn.Accept()
			if err != nil {
				return
			}
			// Read what the client sent, then hang up without replying: the
			// request WAS delivered, the answer never arrives.
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			atomic.AddInt32(&primaryHits, 1)
			_ = conn.Close()
		}
	}()

	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&secondaryHits, 1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer secondary.Close()

	c := testClient("http://" + primaryLn.Addr().String() + "," + secondary.URL)
	var out map[string]any
	callErr := c.postJSON(context.Background(), "/internal/gateway/authorize", map[string]string{"a": "b"}, &out)
	if callErr == nil {
		t.Fatal("a dropped connection must surface as an error, not be papered over by the secondary")
	}
	if atomic.LoadInt32(&primaryHits) == 0 {
		t.Fatal("precondition failed: the primary never received the request, so this did not test delivery")
	}
	if n := atomic.LoadInt32(&secondaryHits); n != 0 {
		t.Fatalf(
			"secondary was hit %d time(s) after the primary had ALREADY RECEIVED the request — "+
				"that is a double-escrow / double-bill against a different database",
			n,
		)
	}
}

// A 500 must also not reach the secondary. This cannot fail independently of
// the rule above (net/http reports a 500 as success at the transport layer), but
// it pins the end-to-end behaviour callers depend on.
func TestDoesNotFailOverOnceAServerHasResponded(t *testing.T) {
	var primaryHits, secondaryHits int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&primaryHits, 1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"type":"boom"}}`))
	}))
	defer primary.Close()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&secondaryHits, 1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer secondary.Close()

	c := testClient(primary.URL + "," + secondary.URL)
	var out map[string]any
	err := c.postJSON(context.Background(), "/internal/gateway/authorize", map[string]string{"a": "b"}, &out)
	if err == nil {
		t.Fatal("a 500 from the primary must surface as an error, not be papered over by the secondary")
	}
	if atomic.LoadInt32(&primaryHits) != 1 {
		t.Fatalf("primary should have been hit once, got %d", primaryHits)
	}
	if n := atomic.LoadInt32(&secondaryHits); n != 0 {
		t.Fatalf(
			"secondary was hit %d time(s) after the primary already responded — "+
				"that is a double-escrow / double-bill against a different database",
			n,
		)
	}
}

func TestAllEndpointsUndialableSurfacesAnError(t *testing.T) {
	c := testClient(unreachable + ",http://127.0.0.1:2")
	var out map[string]any
	err := c.postJSON(context.Background(), "/internal/gateway/authorize", map[string]string{}, &out)
	if err == nil {
		t.Fatal("with no endpoint dialable the call must fail rather than silently succeed")
	}
}

func TestEnabledRequiresAtLeastOneEndpoint(t *testing.T) {
	if New("", "token", nil).Enabled() {
		t.Error("no endpoint means not enabled")
	}
	if !New("https://trustedrouter.com", "token", nil).Enabled() {
		t.Error("one endpoint plus a token means enabled")
	}
	if got := New("http://127.0.0.1:1,http://127.0.0.1:2", "t", nil).primaryBaseURL(); got != "http://127.0.0.1:1" {
		t.Errorf("primary must be the FIRST endpoint, got %q", got)
	}
}

func TestAuthorizeTimingUsesActualFailoverHost(t *testing.T) {
	phases := requesttiming.New(time.Now(), nil)
	ctx := requesttiming.WithTimer(t.Context(), phases)
	client := New("https://trustedrouter.com,http://127.0.0.1:8888", "internal", &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Hostname() == "trustedrouter.com" {
			return nil, &dialFailure{err: errors.New("synthetic dial failure")}
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: req}, nil
	})})
	var out map[string]any
	if err := client.postJSON(ctx, "/internal/gateway/authorize", map[string]string{}, &out); err != nil {
		t.Fatal(err)
	}
	phases.End()
	if got := phases.Snapshot(); got.AuthorizeAttempts != 2 || got.CPEndpoint != "127.0.0.1" {
		t.Fatalf("failover phases = %+v", got)
	}
}

type callsOnMarshal func()

func (f callsOnMarshal) MarshalJSON() ([]byte, error) { f(); return []byte("{}"), nil }

// A settle that panics before anything is sent leaves the panic to its caller. One
// that panics on its way is TestASettleThatPanicsIsSentAgainUnchanged.
func TestSettleTimingPanicIsFailed(t *testing.T) {
	now := time.Unix(1000, 0)
	phases := requesttiming.New(now, func() time.Time { return now })
	ctx := requesttiming.WithTimer(t.Context(), phases)
	sentinel := &struct{}{}
	client := New("https://trustedrouter.com", "internal", &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		t.Error("a settle was sent")
		return nil, io.EOF
	})})
	metadata := map[string]any{"defect": callsOnMarshal(func() {
		now = now.Add(7 * time.Millisecond)
		panic(sentinel)
	})}
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = client.Settle(ctx, &Authorization{AuthorizationID: "auth-panic"}, Usage{Metadata: metadata})
	}()
	if recovered != sentinel {
		t.Fatalf("panic was swallowed or changed: %v", recovered)
	}
	phases.End()
	if got := phases.Snapshot(); got.SettleOutcome != "failed" || got.SettleMS != 7 {
		t.Fatalf("panic settlement=%+v", got)
	}
}
