package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/abuse"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/authcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestParseRequestTargetNonce(t *testing.T) {
	path, nonce, err := parseRequestTarget("/attestation?nonce=001122")
	if err != nil {
		t.Fatalf("parseRequestTarget returned error: %v", err)
	}
	if path != "/attestation" {
		t.Fatalf("path = %q, want /attestation", path)
	}
	if !bytes.Equal(nonce, []byte{0x00, 0x11, 0x22}) {
		t.Fatalf("nonce = %x, want 001122", nonce)
	}
}

func TestNewEnclaveHTTPServerLeavesWriteTimeoutZeroForMinuteLongLLMStreamingAndReadTimeoutZeroForLargePrompts(t *testing.T) {
	server := newEnclaveHTTPServer(http.NotFoundHandler())
	if server.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout = %s, want 10s", server.ReadHeaderTimeout)
	}
	if server.IdleTimeout != 120*time.Second {
		t.Fatalf("IdleTimeout = %s, want 120s", server.IdleTimeout)
	}
	if server.MaxHeaderBytes != 64<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want %d", server.MaxHeaderBytes, 64<<10)
	}
	if server.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %s, want zero so long token streams survive", server.WriteTimeout)
	}
	if server.ReadTimeout != 0 {
		t.Fatalf("ReadTimeout = %s, want zero so large prompt bodies survive", server.ReadTimeout)
	}
}

func TestSettlementRetryQueueDropsOldestWhenFull(t *testing.T) {
	q := &settlementRetryQueue{
		jobs:        make(chan settlementRetryJob, 1),
		maxAttempts: 2,
		baseDelay:   time.Millisecond,
		maxDelay:    time.Millisecond,
	}
	if !q.Enqueue(settlementRetryJob{usage: trustedrouter.Usage{RequestID: "req_old"}}) {
		t.Fatal("first enqueue failed")
	}
	if !q.Enqueue(settlementRetryJob{usage: trustedrouter.Usage{RequestID: "req_new"}}) {
		t.Fatal("second enqueue failed")
	}
	got := <-q.jobs
	if got.usage.RequestID != "req_new" {
		t.Fatalf("queue kept %q, want newest request", got.usage.RequestID)
	}
}

func TestSettlementRetryQueueRetainsOnlyBillingState(t *testing.T) {
	q := &settlementRetryQueue{
		jobs:        make(chan settlementRetryJob, 1),
		maxAttempts: 2,
	}
	authz := &trustedrouter.Authorization{
		AuthorizationID:         "auth_retry",
		WorkspaceID:             "workspace-private",
		Model:                   "openai/gpt-4o-mini",
		EndpointID:              "openai/gpt-4o-mini@openai/prepaid",
		RouteCandidates:         []trustedrouter.RouteCandidate{{Provider: "openai"}},
		BroadcastDestinations:   []trustedrouter.BroadcastDestination{{ID: "private"}},
		ControlPlaneEndpoint:    1,
		ControlPlaneEndpointSet: true,
	}
	usage := trustedrouter.Usage{
		RequestID:     "request_retry",
		InputTokens:   12,
		OutputTokens:  34,
		SelectedModel: "openai/gpt-4o-mini",
		User:          "private-user",
		SessionID:     "private-session",
		Trace:         map[string]any{"private": strings.Repeat("x", 1024)},
		Metadata:      map[string]any{"private": strings.Repeat("y", 1024)},
		App:           strings.Repeat("a", 1024),
		HTTPReferer:   strings.Repeat("r", 1024),
		AppCategories: []string{strings.Repeat("c", 1024)},
		FinishReason:  "stop",
		ServiceTier:   "default",
	}

	if !q.Enqueue(settlementRetryJob{authorization: authz, usage: usage}) {
		t.Fatal("retry enqueue failed")
	}
	queued := <-q.jobs
	if queued.authorization == authz {
		t.Fatal("retry retained the full authorization object")
	}
	if queued.authorization.AuthorizationID != authz.AuthorizationID ||
		queued.authorization.Model != authz.Model ||
		queued.authorization.EndpointID != authz.EndpointID ||
		queued.authorization.ControlPlaneEndpoint != 1 ||
		!queued.authorization.ControlPlaneEndpointSet {
		t.Fatalf("billing authorization fields changed: %#v", queued.authorization)
	}
	if queued.authorization.WorkspaceID != "" ||
		len(queued.authorization.RouteCandidates) != 0 ||
		len(queued.authorization.BroadcastDestinations) != 0 {
		t.Fatalf("retry retained non-billing authorization state: %#v", queued.authorization)
	}
	if queued.usage.RequestID != usage.RequestID || queued.usage.InputTokens != 12 ||
		queued.usage.OutputTokens != 34 || queued.usage.ServiceTier != "default" {
		t.Fatalf("billing usage fields changed: %#v", queued.usage)
	}
	if queued.usage.User != "" || queued.usage.SessionID != "" ||
		queued.usage.Trace != nil || queued.usage.Metadata != nil ||
		queued.usage.App != "" || queued.usage.HTTPReferer != "" ||
		queued.usage.AppCategories != nil {
		t.Fatalf("retry retained prompt-adjacent request state: %#v", queued.usage)
	}
	if authz.WorkspaceID != "workspace-private" || len(authz.RouteCandidates) != 1 {
		t.Fatal("compaction mutated the live authorization")
	}
}

func TestSettlementRetryQueueRetriesSettleAndBroadcast(t *testing.T) {
	var settleCalls int
	const retryRequestLogID = "rlog_0123456789abcdef0123456789abcdef"
	var settleBodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/gateway/settle" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		settleCalls++
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode settle body: %v", err)
		}
		settleBodies = append(settleBodies, body)
		// Exhaust the inline HTTP retry budget before testing queue recovery.
		if settleCalls <= 3 {
			http.Error(w, "temporarily down", http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprint(w, `{"data":{"generation_id":"gen_retry","cost_microdollars":2,"cost":0.000002,"usage_type":"Credits","model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`)
	}))
	defer server.Close()

	q := &settlementRetryQueue{
		jobs:        make(chan settlementRetryJob, 4),
		maxAttempts: 2,
		baseDelay:   time.Millisecond,
		maxDelay:    time.Millisecond,
	}
	authz := &trustedrouter.Authorization{
		AuthorizationID: "auth_retry",
		WorkspaceID:     "ws_1",
		APIKeyHash:      "key_hash",
		Model:           "openai/gpt-4o-mini",
		EndpointID:      "openai/gpt-4o-mini@openai/prepaid",
		Provider:        "openai",
		UsageType:       "Credits",
	}
	job := settlementRetryJob{
		trGateway:     trustedrouter.New(server.URL, "internal", routerPaths(t, server.Client())),
		authorization: authz,
		requestLogID:  retryRequestLogID,
		clientContext: &types.ClientContext{
			V:       1,
			Source:  "tr",
			Attempt: intPtrMainTest(1),
		},
		usage: trustedrouter.Usage{
			RequestID:      "chatcmpl_retry",
			InputTokens:    1,
			OutputTokens:   1,
			ElapsedSeconds: 0.01,
			FinishReason:   "stop",
			Streamed:       true,
			RouteType:      "chat.completions",
		},
	}
	q.process(context.Background(), job)
	if len(q.jobs) != 1 {
		t.Fatalf("queued retries = %d, want 1", len(q.jobs))
	}
	retry := <-q.jobs
	if retry.attempt != 2 {
		t.Fatalf("retry attempt = %d, want 2", retry.attempt)
	}
	q.process(context.Background(), retry)
	if settleCalls != 4 {
		t.Fatalf("settle calls = %d, want 4 (3 inline, 1 queued)", settleCalls)
	}
	// A retried settle must carry the same gateway_request_id the first
	// attempt did, even though the worker runs on the queue's own context.
	for i, body := range settleBodies {
		if got, _ := body["gateway_request_id"].(string); got != retryRequestLogID {
			t.Fatalf("settle call %d gateway_request_id = %q, want %q", i+1, got, retryRequestLogID)
		}
		client, ok := body["client"].(map[string]any)
		if !ok || client["source"] != "tr" || client["attempt"] != float64(1) {
			t.Fatalf("settle call %d client = %#v", i+1, body["client"])
		}
	}
}

func TestSettlementRetryQueueCarriesClientContextFromTheRequestContext(t *testing.T) {
	// Every enqueue site passes trustedrouter.ClientContextFromContext(ctx)
	// on the job, exactly like requestLogID: the retry worker runs on the
	// queue's own context, so the value must travel on the job.
	authz := &trustedrouter.Authorization{
		AuthorizationID: "auth_retry_context",
		Model:           "openai/gpt-4o-mini",
		EndpointID:      "openai/gpt-4o-mini@openai/prepaid",
	}
	clientContext := &types.ClientContext{V: 1, Source: "tr", Attempt: intPtrMainTest(1)}
	ctx := trustedrouter.WithClientContext(t.Context(), clientContext)
	if trustedrouter.ClientContextFromContext(t.Context()) != nil {
		t.Fatal("ClientContextFromContext returned a value for a bare context")
	}
	usage := trustedrouter.Usage{RequestID: "req_retry_context", InputTokens: 1, OutputTokens: 1}

	q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 1), maxAttempts: 2}
	if !q.Enqueue(settlementRetryJob{
		authorization: authz,
		usage:         usage,
		clientContext: trustedrouter.ClientContextFromContext(ctx),
	}) {
		t.Fatal("retry enqueue failed")
	}
	queued := <-q.jobs
	if queued.clientContext == nil || queued.clientContext.Attempt == nil || *queued.clientContext.Attempt != 1 {
		t.Fatalf("queued client context = %#v", queued.clientContext)
	}
	if queued.clientContext == clientContext {
		t.Fatal("retry queue retained mutable client context pointer")
	}
}

func intPtrMainTest(value int) *int { return &value }

func TestResponseStatsConnCapturesStatusBytesAndOutcome(t *testing.T) {
	server, client := net.Pipe()
	stats := &responseStatsConn{Conn: server}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, client)
		_ = client.Close()
	}()

	writeError(stats, 429, "slow down")
	_ = stats.Close()
	<-done

	status, responseBytes := stats.Snapshot()
	if status != 429 {
		t.Fatalf("status = %d, want 429", status)
	}
	if responseBytes == 0 {
		t.Fatal("response bytes were not counted")
	}
	if got := outcomeForStatus(status); got != "client_error" {
		t.Fatalf("outcome = %q, want client_error", got)
	}
}

type selectedLeafTestConn struct {
	net.Conn
	leaf []byte
}

func (c *selectedLeafTestConn) SelectedLeafDER() []byte {
	return append([]byte(nil), c.leaf...)
}

type selectedExporterTestConn struct {
	net.Conn
	exporter []byte
}

func (c *selectedExporterTestConn) SelectedExporter() ([]byte, error) {
	return append([]byte(nil), c.exporter...), nil
}

type scriptedConn struct {
	read   *bytes.Reader
	writes bytes.Buffer
	leaf   []byte
}

func newScriptedConn(request string, leaf []byte) *scriptedConn {
	return &scriptedConn{
		read: bytes.NewReader([]byte(request)),
		leaf: append([]byte(nil), leaf...),
	}
}

func (c *scriptedConn) Read(p []byte) (int, error)  { return c.read.Read(p) }
func (c *scriptedConn) Write(p []byte) (int, error) { return c.writes.Write(p) }
func (c *scriptedConn) Close() error                { return nil }
func (c *scriptedConn) LocalAddr() net.Addr         { return testAddr("local") }
func (c *scriptedConn) RemoteAddr() net.Addr        { return testAddr("192.0.2.10:44321") }
func (c *scriptedConn) SetDeadline(time.Time) error { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

func (c *scriptedConn) SelectedLeafDER() []byte {
	return append([]byte(nil), c.leaf...)
}

type attestationExporterConn struct {
	*scriptedConn
	exporter []byte
}

func (c *attestationExporterConn) SelectedExporter() ([]byte, error) {
	return append([]byte(nil), c.exporter...), nil
}

type attestationTLS12Conn struct {
	*scriptedConn
}

func (c *attestationTLS12Conn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{
		HandshakeComplete: true,
		Version:           tls.VersionTLS12,
	}
}

type testAddr string

func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestResponseStatsConnDelegatesSelectedLeafDER(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	want := []byte("leaf-der")
	stats := &responseStatsConn{Conn: &selectedLeafTestConn{Conn: server, leaf: want}}
	got := enclavetls.SelectedLeafDER(stats)
	if !bytes.Equal(got, want) {
		t.Fatalf("SelectedLeafDER = %q, want %q", got, want)
	}
	got[0] = 'x'
	if bytes.Equal(enclavetls.SelectedLeafDER(stats), got) {
		t.Fatal("SelectedLeafDER returned mutable storage")
	}
}

func TestResponseStatsConnDelegatesSelectedExporter(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	want := []byte("exporter")
	stats := &responseStatsConn{Conn: &selectedExporterTestConn{Conn: server, exporter: want}}
	got, err := enclavetls.SelectedExporter(stats)
	if err != nil {
		t.Fatalf("SelectedExporter: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("SelectedExporter = %q, want %q", got, want)
	}
	got[0] = 'x'
	again, err := enclavetls.SelectedExporter(stats)
	if err != nil {
		t.Fatalf("SelectedExporter again: %v", err)
	}
	if bytes.Equal(again, got) {
		t.Fatal("SelectedExporter returned mutable storage")
	}
}

func TestServeOneAttestationBindsExporter(t *testing.T) {
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	leafDER := []byte("leaf")
	deviceBlob := []byte("devices")
	callerNonce := []byte{0xaa}
	exporter := bytes.Repeat([]byte{0x42}, enclavetls.ExporterLength)

	getAttestation = func(_ context.Context, leaf, device, nonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
		if !bytes.Equal(leaf, leafDER) {
			t.Fatalf("leaf = %q, want %q", leaf, leafDER)
		}
		if !bytes.Equal(device, deviceBlob) {
			t.Fatalf("device = %q, want %q", device, deviceBlob)
		}
		if !bytes.Equal(nonce, callerNonce) {
			t.Fatalf("nonce = %x, want %x", nonce, callerNonce)
		}
		if !bytes.Equal(channelBinding, exporter) {
			t.Fatalf("channelBinding = %x, want %x", channelBinding, exporter)
		}
		if receiptKeyFP != nil {
			t.Fatalf("legacy /attestation receiptKeyFP = %x, want nil", receiptKeyFP)
		}
		return []byte(hex.EncodeToString(channelBinding)), nil
	}

	conn := &attestationExporterConn{
		scriptedConn: newScriptedConn("GET /attestation?nonce=aa HTTP/1.1\r\nHost: test\r\n\r\n", leafDER),
		exporter:     exporter,
	}
	serveOne(context.Background(), conn, nil, nil, nil, deviceBlob, nil, nil)

	out := conn.writes.String()
	if !strings.Contains(out, "HTTP/1.1 200 OK") {
		t.Fatalf("missing 200 response: %s", out)
	}
	if got := httpBody(t, out); got != hex.EncodeToString(exporter) {
		t.Fatalf("body = %q, want exporter hex", got)
	}
}

func TestServeOneAttestationBypassesFailedAuthLimiterEvenWhenSourceIsOverLimit(t *testing.T) {
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()
	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		return []byte("attested"), nil
	}

	protector := abuse.NewProtector(
		authcache.New(45*time.Second, 16),
		abuse.NewLimiter(10, 1, 16),
	)
	seedCtx := abuse.WithDirectClientIP(t.Context(), testAddr("192.0.2.10:44321"))
	seedCtx = abuse.WithRequestState(seedCtx, &abuse.RequestState{})
	protector.AfterCredentialCheck(
		seedCtx,
		trustedrouter.LookupHash("invalid-key"),
		&trustedrouter.ControlPlaneError{StatusCode: http.StatusUnauthorized, Type: "invalid_api_key"},
	)

	controlPlaneCalls := 0
	gateway := trustedrouter.New("https://trustedrouter.com", "internal", &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			controlPlaneCalls++
			return nil, errors.New("attestation must not reach the control plane")
		}),
	})
	gateway.SetCredentialGuard(protector)
	conn := &attestationExporterConn{
		scriptedConn: newScriptedConn("GET /attestation HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
		exporter:     bytes.Repeat([]byte{0x42}, enclavetls.ExporterLength),
	}
	serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), gateway, nil)

	if output := conn.writes.String(); !strings.Contains(output, "HTTP/1.1 200 OK") {
		t.Fatalf("attestation was throttled: %s", output)
	}
	if controlPlaneCalls != 0 {
		t.Fatalf("control-plane calls = %d, want 0", controlPlaneCalls)
	}
	if got := protector.Stats().RateLimitedRejects; got != 0 {
		t.Fatalf("rate-limited rejects = %d, want 0; attestation consulted limiter", got)
	}
}

func TestServeOneAttestationRejectsMultipleNonceParameters(t *testing.T) {
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		t.Fatal("getAttestation must not be called for duplicate nonce params")
		return nil, nil
	}

	conn := &attestationExporterConn{
		scriptedConn: newScriptedConn("GET /attestation?nonce=aa&nonce=bb HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
		exporter:     bytes.Repeat([]byte{0x42}, enclavetls.ExporterLength),
	}
	serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)

	out := conn.writes.String()
	if !strings.Contains(out, "HTTP/1.1 400 Bad Request") {
		t.Fatalf("missing 400 response: %s", out)
	}
	if !strings.Contains(out, "multiple nonce parameters") {
		t.Fatalf("missing duplicate nonce error: %s", out)
	}
}

func TestServeOneAttestationRejectsOversizedNonceWith400(t *testing.T) {
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		t.Fatal("getAttestation must not be called for an oversized caller nonce")
		return nil, nil
	}

	nonceHex := strings.Repeat("ab", 38)
	conn := &attestationExporterConn{
		scriptedConn: newScriptedConn("GET /attestation?nonce="+nonceHex+" HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
		exporter:     bytes.Repeat([]byte{0x42}, enclavetls.ExporterLength),
	}
	serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)

	out := conn.writes.String()
	if !strings.Contains(out, "HTTP/1.1 400 Bad Request") {
		t.Fatalf("missing 400 response: %s", out)
	}
	if !strings.Contains(out, "attestation nonce too large") {
		t.Fatalf("missing oversized nonce error: %s", out)
	}
}

func TestServeOneAttestationTLSExporterErrorFailsClosed(t *testing.T) {
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		t.Fatal("getAttestation must not be called without an exporter binding")
		return nil, nil
	}

	conn := &attestationTLS12Conn{
		scriptedConn: newScriptedConn("GET /attestation HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
	}
	serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)

	out := conn.writes.String()
	if !strings.Contains(out, "HTTP/1.1 503 Service Unavailable") {
		t.Fatalf("missing 503 response: %s", out)
	}
	if !strings.Contains(out, "attestation: exporter channel binding unavailable") {
		t.Fatalf("missing exporter error: %s", out)
	}
}

func TestServeOneAttestationEmptyExporterFailsClosed(t *testing.T) {
	oldGetAttestation := getAttestation
	defer func() { getAttestation = oldGetAttestation }()

	getAttestation = func(_ context.Context, _, _, _, _, _ []byte) ([]byte, error) {
		t.Fatal("getAttestation must not be called without a non-empty exporter binding")
		return nil, nil
	}

	conn := &attestationExporterConn{
		scriptedConn: newScriptedConn("GET /attestation HTTP/1.1\r\nHost: test\r\n\r\n", []byte("leaf")),
	}
	serveOne(context.Background(), conn, nil, nil, nil, []byte("devices"), nil, nil)

	out := conn.writes.String()
	if !strings.Contains(out, "HTTP/1.1 503 Service Unavailable") {
		t.Fatalf("missing 503 response: %s", out)
	}
	if !strings.Contains(out, "attestation: exporter channel binding unavailable") {
		t.Fatalf("missing exporter error: %s", out)
	}
}

func TestServeOneAttestationKeepAlivePinsSameTLSSession(t *testing.T) {
	stubAttestationBody(t)
	network, addr, clientConfig := startTLSServeOneLoopback(t, auth.New(nil), nil)
	conn, reader := dialServeOneTLS(t, network, addr, clientConfig)
	defer conn.Close()

	exporter := clientTLSExporter(t, conn)
	exporterHex := hex.EncodeToString(exporter)
	if _, err := io.WriteString(conn, attestationRequest("aa")); err != nil {
		t.Fatalf("write first attestation: %v", err)
	}
	resp1, body1 := readHTTPResponseBody(t, reader)
	if resp1.StatusCode != 200 {
		t.Fatalf("first status = %d body=%s", resp1.StatusCode, body1)
	}
	if got := resp1.Header.Get("Connection"); got != "keep-alive" {
		t.Fatalf("first Connection = %q, want keep-alive", got)
	}
	if !strings.Contains(body1, "nonce=aa") || !strings.Contains(body1, "exporter="+exporterHex) {
		t.Fatalf("first attestation did not bind nonce/exporter: %s", body1)
	}

	if _, err := io.WriteString(conn, attestationRequest("bb")); err != nil {
		t.Fatalf("write second attestation on same TLS session: %v", err)
	}
	resp2, body2 := readHTTPResponseBody(t, reader)
	if resp2.StatusCode != 200 {
		t.Fatalf("second status = %d body=%s", resp2.StatusCode, body2)
	}
	if !strings.Contains(body2, "nonce=bb") || !strings.Contains(body2, "exporter="+exporterHex) {
		t.Fatalf("second attestation did not reuse the same TLS exporter: %s", body2)
	}
}

func TestServeOneNonAttestationStillClosesAfterOneResponse(t *testing.T) {
	stubAttestationBody(t)
	bearer := "test-bearer"
	network, addr, clientConfig := startTLSServeOneLoopback(t, registryForBearer(bearer), nil)
	conn, reader := dialServeOneTLS(t, network, addr, clientConfig)
	defer conn.Close()

	_, err := fmt.Fprintf(conn,
		"GET /not-found HTTP/1.1\r\nHost: test.quill.local\r\nAuthorization: Bearer %s\r\n\r\n",
		bearer,
	)
	if err != nil {
		t.Fatalf("write non-attestation request: %v", err)
	}
	resp, body := readHTTPResponseBody(t, reader)
	if resp.StatusCode != 404 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	// net/http.ReadResponse folds "Connection: close" into resp.Close and
	// strips it from the header map (unlike "keep-alive"), so assert the
	// parsed semantic field rather than the raw header.
	if !resp.Close {
		t.Fatalf("resp.Close = false, want true (Connection: close)")
	}
	expectConnectionClosed(t, conn, reader)
}

func TestServeOneAttestationIdleTimeoutClosesConnection(t *testing.T) {
	stubAttestationBody(t)
	tlsServer, clientConfig := selfSignedServer(t, "test.quill.local")
	issued := time.Now()
	clientConfig.Time = func() time.Time { return issued } // the bubble's clock starts in 2000
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		served, err := tlsServer.Wrap(&singleConnListener{conn: server}).Accept()
		if err != nil {
			t.Fatal(err)
		}
		go serveOne(context.Background(), served, auth.New(nil), nil, tlsServer, []byte("devices"), nil, nil)
		conn := tls.Client(client, clientConfig)
		defer conn.Close()
		reader := bufio.NewReader(conn)
		if _, err := io.WriteString(conn, attestationRequest("aa")); err != nil {
			t.Fatalf("write attestation: %v", err)
		}
		resp, body := readHTTPResponseBody(t, reader)
		if resp.StatusCode != 200 {
			t.Fatalf("status = %d body=%s", resp.StatusCode, body)
		}
		answered := time.Now()
		if _, err := reader.Peek(1); err == nil {
			t.Fatal("connection stayed open and produced another byte")
		}
		if idle := time.Since(answered); idle != requestReadTimeout {
			t.Fatalf("an idle connection closed after %v, want %v", idle, requestReadTimeout)
		}
	})
}

// singleConnListener accepts one connection.
type singleConnListener struct {
	net.Listener
	conn net.Conn
}

func (l *singleConnListener) Accept() (net.Conn, error) { return l.conn, nil }

func TestServeOneAttestationCapClosesConnection(t *testing.T) {
	stubAttestationBody(t)
	network, addr, clientConfig := startTLSServeOneLoopback(t, auth.New(nil), nil)
	conn, reader := dialServeOneTLS(t, network, addr, clientConfig)
	defer conn.Close()

	for i := 0; i < maxAttestationsPerConn; i++ {
		nonce := fmt.Sprintf("%02x", i)
		if _, err := io.WriteString(conn, attestationRequest(nonce)); err != nil {
			t.Fatalf("write attestation %d: %v", i+1, err)
		}
		resp, body := readHTTPResponseBody(t, reader)
		if resp.StatusCode != 200 {
			t.Fatalf("attestation %d status = %d body=%s", i+1, resp.StatusCode, body)
		}
		if !strings.Contains(body, "nonce="+nonce) {
			t.Fatalf("attestation %d body did not include nonce %s: %s", i+1, nonce, body)
		}
	}
	expectConnectionClosed(t, conn, reader)
}

func TestServeOneReusesReaderForPipelinedAttestationRequests(t *testing.T) {
	stubAttestationBody(t)
	network, addr, clientConfig := startTLSServeOneLoopback(t, auth.New(nil), nil)
	conn, reader := dialServeOneTLS(t, network, addr, clientConfig)
	defer conn.Close()

	if _, err := io.WriteString(conn, attestationRequest("01")+attestationRequest("02")); err != nil {
		t.Fatalf("write pipelined attestations: %v", err)
	}
	resp1, body1 := readHTTPResponseBody(t, reader)
	if resp1.StatusCode != 200 || !strings.Contains(body1, "nonce=01") {
		t.Fatalf("first pipelined response status=%d body=%s", resp1.StatusCode, body1)
	}
	resp2, body2 := readHTTPResponseBody(t, reader)
	if resp2.StatusCode != 200 || !strings.Contains(body2, "nonce=02") {
		t.Fatalf("second pipelined response status=%d body=%s", resp2.StatusCode, body2)
	}
}

func stubAttestationBody(t *testing.T) {
	t.Helper()
	oldGetAttestation := getAttestation
	getAttestation = func(_ context.Context, _ []byte, deviceBlob []byte, nonce []byte, channelBinding []byte, receiptKeyFP []byte) ([]byte, error) {
		if receiptKeyFP != nil {
			t.Fatalf("legacy /attestation receiptKeyFP = %x, want nil", receiptKeyFP)
		}
		return []byte(fmt.Sprintf("device=%s nonce=%x exporter=%x", deviceBlob, nonce, channelBinding)), nil
	}
	t.Cleanup(func() { getAttestation = oldGetAttestation })
}

func TestServeUntilCanceledTreatsRolloutShutdownAsSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serveUntilCanceled(ctx, newPipeTestListener(), func(_ context.Context, conn net.Conn) {
				_ = conn.Close()
			})
		}()
		staysQuiet(t, done, time.Hour, "the listener stopped before anyone canceled it")
		canceled := time.Now()
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serveUntilCanceled after cancellation: %v", err)
		}
		atOnce(t, canceled, "an idle server stopped")
	})
}

func TestServeUntilCanceledReportsUnexpectedListenerFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	err = serveUntilCanceled(
		context.Background(),
		listener,
		func(_ context.Context, conn net.Conn) { _ = conn.Close() },
	)
	if err == nil || !strings.Contains(err.Error(), "accept:") {
		t.Fatalf("serveUntilCanceled error = %v, want accept failure", err)
	}
}

func startTLSServeOneLoopback(t *testing.T, reg *auth.Registry, br llm.Client, hostnames ...string) (string, string, *tls.Config) {
	t.Helper()
	if len(hostnames) == 0 {
		hostnames = []string{"test.quill.local"}
	}
	tlsServer, clientConfig := selfSignedServer(t, hostnames...)
	network, inner := listenServeOneTestSocket(t)
	listener := tlsServer.Wrap(inner)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveOne(context.Background(), conn, reg, br, tlsServer, []byte("devices"), nil, nil)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case <-done:
		case <-time.After(hang):
			t.Fatal("timed out closing test TLS listener")
		}
	})

	return network, inner.Addr().String(), clientConfig
}

// selfSignedServer is a server's TLS and the configuration of a client that
// trusts it.
func selfSignedServer(t *testing.T, hostnames ...string) (*enclavetls.Server, *tls.Config) {
	t.Helper()
	tlsServer, err := enclavetls.NewSelfSigned(strings.Join(hostnames, ","))
	if err != nil {
		t.Fatalf("NewSelfSigned: %v", err)
	}
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(tlsServer.Certificate.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	pool.AddCert(leaf)
	return tlsServer, &tls.Config{
		RootCAs:    pool,
		ServerName: hostnames[0],
		MinVersion: tls.VersionTLS13,
	}
}

func listenServeOneTestSocket(t *testing.T) (string, net.Listener) {
	t.Helper()
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		return "tcp", inner
	}
	baseDir := "/tmp"
	if _, statErr := os.Stat("/private/tmp"); statErr == nil {
		baseDir = "/private/tmp"
	}
	socketDir, mkdirErr := os.MkdirTemp(baseDir, "qcp-serve-one-")
	if mkdirErr != nil {
		t.Fatalf("listen tcp: %v; mkdir unix socket dir: %v", err, mkdirErr)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "s.sock")
	inner, unixErr := net.Listen("unix", socketPath)
	if unixErr != nil {
		if errors.Is(err, os.ErrPermission) && errors.Is(unixErr, os.ErrPermission) {
			t.Skipf("real socket listen blocked by test sandbox: tcp=%v unix=%v", err, unixErr)
		}
		t.Fatalf("listen tcp: %v; listen unix: %v", err, unixErr)
	}
	return "unix", inner
}

func dialServeOneTLS(t *testing.T, network, addr string, config *tls.Config) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	dialer := &net.Dialer{Timeout: hang}
	conn, err := tls.DialWithDialer(dialer, network, addr, config)
	if err != nil {
		t.Fatalf("dial TLS: %v", err)
	}
	if state := conn.ConnectionState(); state.Version != tls.VersionTLS13 {
		conn.Close()
		t.Fatalf("TLS version = %x, want TLS 1.3", state.Version)
	}
	return conn, bufio.NewReader(conn)
}

func clientTLSExporter(t *testing.T, conn *tls.Conn) []byte {
	t.Helper()
	state := conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial(enclavetls.ExporterLabel, nil, enclavetls.ExporterLength)
	if err != nil {
		t.Fatalf("client exporter: %v", err)
	}
	return exporter
}

func attestationRequest(nonce string) string {
	return fmt.Sprintf("GET /attestation?nonce=%s HTTP/1.1\r\nHost: test.quill.local\r\n\r\n", nonce)
}

func readHTTPResponseBody(t *testing.T, reader *bufio.Reader) (*http.Response, string) {
	t.Helper()
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp, string(body)
}

func expectConnectionClosed(t *testing.T, conn net.Conn, reader *bufio.Reader) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(hang))
	_, err := reader.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err == nil {
		t.Fatal("connection stayed open and produced another byte")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatal("timed out waiting for connection to close")
	}
}

func registryForBearer(bearer string) *auth.Registry {
	digest := sha256.Sum256([]byte(bearer))
	return auth.New([]types.DeviceConfig{{
		KeyHash:  hex.EncodeToString(digest[:]),
		Owner:    "test",
		DeviceID: "device-1",
	}})
}

func TestParseHTTPStatusAndOutcomeFallbacks(t *testing.T) {
	if got := parseHTTPStatus([]byte("HTTP/1.1 503 Bad Gateway\r\nContent-Length: 0\r\n\r\n")); got != 503 {
		t.Fatalf("status = %d, want 503", got)
	}
	if got := parseHTTPStatus([]byte("not http")); got != 0 {
		t.Fatalf("status = %d, want 0", got)
	}
	if got := outcomeForStatus(0); got != "no_response" {
		t.Fatalf("outcome = %q, want no_response", got)
	}
	if got := outcomeForStatus(503); got != "server_error" {
		t.Fatalf("outcome = %q, want server_error", got)
	}
}

func TestRetryableInvokeErrorFailsOverOnAnyPreOutputError(t *testing.T) {
	// Fail over on EVERY pre-output error, including 4xx. A 400 "invalid
	// model" / 404 "model not found" / 401-403 most often means the top-ranked
	// provider just doesn't serve this model on our account — another
	// authorized candidate usually does. (invokeProviderStream only consults
	// this before any byte is written, so a retry never duplicates output.)
	for _, err := range []error{
		errors.New("llm/upstream: http 502: bad gateway"),
		errors.New("llm/upstream: http 503: service unavailable"),
		errors.New("llm/upstream: http 429: rate limited"),
		errors.New("llm/upstream: http 404: model not found"),
		errors.New("llm/upstream: http 401: unauthorized"),
		errors.New("llm/upstream: http 403: forbidden"),
		// 4xx that the PRIOR behavior declined — now retried, because in a
		// stale multi-provider catalog these usually mean "wrong provider for
		// this model", which the next candidate fixes.
		errors.New("llm/upstream: http 400: invalid model"),
		errors.New("llm/upstream: http 422: unprocessable entity"),
		errors.New("llm/together: http client unavailable: dial tcp: connection refused"),
		errors.New("unexpected EOF"),
		errors.New("context deadline exceeded"),
	} {
		if !retryableInvokeError(err) {
			t.Errorf("retryableInvokeError(%q) = false, want true (should fail over)", err)
		}
	}
	// Only a nil error (success) declines failover.
	if retryableInvokeError(nil) {
		t.Error("retryableInvokeError(nil) = true, want false")
	}
	if retryableInvokeError(&testClientInputError{err: errors.New("llm/image: invalid PNG data")}) {
		t.Error("client input errors must not be retried across provider candidates")
	}
}

func TestServeOneResponsesNonStreamingReturnsResponseAndSettles(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeBody string
	var settleBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			authorizeBody = string(body)
			if strings.Contains(authorizeBody, bearer) || strings.Contains(authorizeBody, "private response input") || strings.Contains(authorizeBody, "PRIVATE responses preamble") {
				t.Fatalf("authorize leaked sensitive material: %s", authorizeBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_resp","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			settleBody = string(body)
			if strings.Contains(settleBody, "Hello") || strings.Contains(settleBody, "private response input") || strings.Contains(settleBody, "PRIVATE responses preamble") {
				t.Fatalf("settle leaked content: %s", settleBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_resp","cost_microdollars":12,"model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fakeStreamingLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"openai/gpt-4o-mini","input":"private response input","instructions":"be brief","max_output_tokens":32,"usage":{"include":true}}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("content-type = %q, want application/json", got)
	}
	var decoded map[string]any
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if decoded["object"] != "response" || decoded["status"] != "completed" {
		t.Fatalf("bad response envelope: %#v", decoded)
	}
	if decoded["model"] != "openai/gpt-4o-mini" {
		t.Fatalf("response model = %#v, want catalog id", decoded["model"])
	}
	if !strings.Contains(string(bodyBytes), "Hello world") {
		t.Fatalf("missing output text: %s", bodyBytes)
	}
	usage, ok := decoded["usage"].(map[string]any)
	if !ok {
		t.Fatalf("missing usage: %#v", decoded)
	}
	if usage["cost_microdollars"] != float64(12) || usage["total_cost_microdollars"] != float64(12) {
		t.Fatalf("usage cost metadata = %#v", usage)
	}
	providerUsage, ok := usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("missing provider_usage: %#v", usage)
	}
	if providerUsage["router"] != "direct" ||
		providerUsage["selected_provider"] != "openai" ||
		providerUsage["selected_model"] != "openai/gpt-4o-mini" ||
		providerUsage["fallback_candidate_count"] != float64(1) ||
		providerUsage["upstream_attempt_count"] != float64(1) ||
		providerUsage["contains_prompt_or_completion"] != false {
		t.Fatalf("bad direct provider_usage: %#v", providerUsage)
	}
	deadline := time.Now().Add(hang)
	for settleBody == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(settleBody, `"route_type":"responses"`) || !strings.Contains(settleBody, `"streamed":false`) {
		t.Fatalf("settle body missing responses metadata: %s", settleBody)
	}
	if streamer.body == nil || streamer.body.System != "be brief" {
		serialized, _ := json.Marshal(streamer.body)
		t.Fatalf("bad transformed responses body: %s", serialized)
	}
}

func TestServeOneResponsesRejectsUnsupportedNBeforeTrustedRouterAuthorization(t *testing.T) {
	bearer := "test-user-bearer"
	calls := map[string]int{}
	var mu sync.Mutex
	validated := make(chan struct{}, 1)
	trGateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read control-plane body: %v", err)
			}
			mu.Lock()
			calls[r.URL.Path]++
			mu.Unlock()
			if r.URL.Path == "/internal/gateway/validate" {
				if strings.Contains(string(body), bearer) || strings.Contains(string(body), "private prompt") {
					t.Fatalf("validation leaked credential or prompt: %s", body)
				}
				validated <- struct{}{}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"data":{"workspace_id":"ws_rejected","api_key_hash":"key_rejected"}}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("unexpected control-plane call")),
			}, nil
		}),
	})
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"openai/gpt-4o-mini","input":"private prompt","n":2,"max_output_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	var decoded struct {
		Error struct {
			Message string `json:"message"`
			Param   string `json:"param"`
		} `json:"error"`
	}
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode error response: %v body=%s", err, body)
	}
	if decoded.Error.Message != "n>1 is not supported" || decoded.Error.Param != "n" {
		t.Fatalf("bad unsupported n error: %#v body=%s", decoded.Error, body)
	}
	select {
	case <-validated:
	case <-time.After(hang):
		t.Fatal("metadata-only identity validation was not called")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls["/internal/gateway/validate"] != 1 {
		t.Fatalf("control-plane calls = %#v, want one metadata-only validation", calls)
	}
}

func TestServeOneResponsesImageInputSendsOnlyModalitiesToControlPlane(t *testing.T) {
	bearer := "test-user-bearer"
	privateImageURL := "https://example.com/private-image.png"
	var authorizeBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			authorizeBody = string(body)
			if strings.Contains(authorizeBody, bearer) || strings.Contains(authorizeBody, privateImageURL) || strings.Contains(authorizeBody, "describe this") {
				t.Fatalf("authorize leaked request content: %s", authorizeBody)
			}
			if !strings.Contains(authorizeBody, `"input_modalities":["text","image"]`) {
				t.Fatalf("authorize did not include image modality: %s", authorizeBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_resp_img","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			if strings.Contains(string(body), privateImageURL) || strings.Contains(string(body), "describe this") {
				t.Fatalf("settle leaked request content: %s", body)
			}
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_resp_img","cost_microdollars":12,"model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fakeStreamingLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/auto","input":[{"role":"user","content":[{"type":"input_text","text":"describe this"},{"type":"input_image","image_url":"https://example.com/private-image.png","detail":"low"}]}],"max_output_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if streamer.body == nil || len(streamer.body.Messages) != 1 {
		t.Fatalf("bad transformed body: %#v", streamer.body)
	}
	parts, ok := streamer.body.Messages[0].Content.([]types.ChatContentPart)
	if !ok || len(parts) != 2 || parts[1].ImageURL == nil || parts[1].ImageURL.URL != privateImageURL {
		t.Fatalf("image content was not preserved for provider path: %#v", streamer.body.Messages[0].Content)
	}
}

func TestServeOneChatNonStreamingReturnsJSONAndSettles(t *testing.T) {
	bearer := "test-user-bearer"
	var settleBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			if strings.Contains(string(body), bearer) || strings.Contains(string(body), "private prompt") {
				t.Fatalf("authorize leaked sensitive material: %s", body)
			}
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_chat","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			settleBody = string(body)
			if strings.Contains(settleBody, "Hello") || strings.Contains(settleBody, "private prompt") {
				t.Fatalf("settle leaked content: %s", settleBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_chat","cost_microdollars":12,"model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fakeStreamingLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"openai/gpt-4o-mini","stream":false,"messages":[{"role":"user","content":"private prompt"}],"max_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("content-type = %q, want application/json", got)
	}
	var decoded map[string]any
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if decoded["object"] != "chat.completion" {
		t.Fatalf("bad chat envelope: %#v", decoded)
	}
	if !strings.Contains(string(bodyBytes), "Hello world") {
		t.Fatalf("missing output text: %s", bodyBytes)
	}
	deadline := time.Now().Add(hang)
	for settleBody == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(settleBody, `"route_type":"chat.completions"`) || !strings.Contains(settleBody, `"streamed":false`) {
		t.Fatalf("settle body missing chat metadata: %s", settleBody)
	}
}

func TestServeOneChatNormalizesMaxCompletionTokens(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeBody string
	trGateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			var responseBody string
			switch r.URL.Path {
			case "/internal/gateway/authorize":
				authorizeBody = string(body)
				responseBody = `{"data":{"authorization_id":"auth_chat","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`
			case "/internal/gateway/settle":
				responseBody = `{"data":{"settled":true,"generation_id":"gen_chat","cost_microdollars":12,"model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`
			default:
				t.Fatalf("unexpected control-plane path %s", r.URL.Path)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(responseBody)),
			}, nil
		}),
	})

	streamer := &fakeStreamingLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"openai/gpt-4o-mini","stream":false,"messages":[{"role":"user","content":"private prompt"}],"max_completion_tokens":321}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if !strings.Contains(authorizeBody, `"max_output_tokens":321`) || !strings.Contains(authorizeBody, `"max_tokens":321`) {
		t.Fatalf("authorize body did not use normalized max tokens: %s", authorizeBody)
	}
	if streamer.body == nil {
		t.Fatal("provider body was nil")
	}
	if streamer.body.MaxTokens != 321 {
		t.Fatalf("provider max_tokens = %d, want 321", streamer.body.MaxTokens)
	}
	if !streamer.body.MaxTokensExplicit {
		t.Fatal("provider MaxTokensExplicit = false, want true")
	}
}

func TestServeOneRejectsUnsupportedNBeforeTrustedRouterAuthorization(t *testing.T) {
	bearer := "test-user-bearer"
	calls := map[string]int{}
	var mu sync.Mutex
	validated := make(chan struct{}, 1)
	trGateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read control-plane body: %v", err)
			}
			mu.Lock()
			calls[r.URL.Path]++
			mu.Unlock()
			if r.URL.Path == "/internal/gateway/validate" {
				if strings.Contains(string(body), bearer) || strings.Contains(string(body), "private prompt") {
					t.Fatalf("validation leaked credential or prompt: %s", body)
				}
				validated <- struct{}{}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"data":{"workspace_id":"ws_rejected","api_key_hash":"key_rejected"}}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("unexpected control-plane call")),
			}, nil
		}),
	})
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"n":2,"messages":[{"role":"user","content":"private prompt"}],"max_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	var decoded struct {
		Error struct {
			Message string `json:"message"`
			Param   string `json:"param"`
		} `json:"error"`
	}
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode error response: %v body=%s", err, body)
	}
	if decoded.Error.Message != "n>1 is not supported" || decoded.Error.Param != "n" {
		t.Fatalf("bad unsupported n error: %#v body=%s", decoded.Error, body)
	}
	select {
	case <-validated:
	case <-time.After(hang):
		t.Fatal("metadata-only identity validation was not called")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls["/internal/gateway/validate"] != 1 {
		t.Fatalf("control-plane calls = %#v, want one metadata-only validation", calls)
	}
}

func TestServeOneTrustedRouterRetriesFallbackCandidatesAndSettlesSelectedRoute(t *testing.T) {
	bearer := "test-user-bearer"
	var settleBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			if strings.Contains(string(body), bearer) || strings.Contains(string(body), "private prompt") {
				t.Fatalf("authorize leaked sensitive material: %s", body)
			}
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_auto","workspace_id":"ws_1","api_key_hash":"key_1","model":"anthropic/claude-3-5-sonnet","endpoint_id":"anthropic/claude-3-5-sonnet@anthropic/prepaid","provider":"anthropic","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[{"model":"anthropic/claude-3-5-sonnet","endpoint_id":"anthropic/claude-3-5-sonnet@anthropic/prepaid","provider":"anthropic","usage_type":"Credits"},{"model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits"}]}}`)
		case "/internal/gateway/settle":
			settleBody = string(body)
			if strings.Contains(settleBody, "private prompt") {
				t.Fatalf("settle leaked prompt: %s", settleBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_auto","cost_microdollars":12,"model":"openai/gpt-4o-mini","provider":"openai","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fallbackStreamingLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/auto","stream":false,"messages":[{"role":"user","content":"private prompt"}],"max_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if len(streamer.attempts) != 2 {
		t.Fatalf("attempts = %#v, want two route candidates", streamer.attempts)
	}
	if streamer.attempts[0].Model != "anthropic/claude-3-5-sonnet" || streamer.attempts[1].Model != "openai/gpt-4o-mini" {
		t.Fatalf("bad fallback order: %#v", streamer.attempts)
	}
	if !strings.Contains(body, `"model":"openai/gpt-4o-mini"`) {
		t.Fatalf("response did not use selected fallback model: %s", body)
	}
	var decoded map[string]any
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	usage, ok := decoded["usage"].(map[string]any)
	if !ok {
		t.Fatalf("missing usage: %#v", decoded)
	}
	providerUsage, ok := usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("missing provider_usage: %#v", usage)
	}
	if providerUsage["selected_provider"] != "openai" ||
		providerUsage["selected_model"] != "openai/gpt-4o-mini" ||
		providerUsage["fallback_candidate_count"] != float64(2) ||
		providerUsage["upstream_attempt_count"] != float64(2) ||
		providerUsage["fallback_attempt_count"] != float64(1) ||
		providerUsage["cost_microdollars"] != float64(12) {
		t.Fatalf("bad fallback provider_usage: %#v", providerUsage)
	}
	if !strings.Contains(settleBody, `"selected_model":"openai/gpt-4o-mini"`) ||
		!strings.Contains(settleBody, `"selected_endpoint":"openai/gpt-4o-mini@openai/prepaid"`) {
		t.Fatalf("settle did not bill selected fallback route: %s", settleBody)
	}
}

func TestServeOneTrustedRouterFusionRunsPanelJudgeAndFinal(t *testing.T) {
	bearer := "test-user-bearer"
	privatePrompt := "private fusion prompt"
	var controlPlaneMu sync.Mutex
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if strings.Contains(string(body), bearer) || strings.Contains(string(body), privatePrompt) {
			t.Fatalf("control-plane request leaked sensitive material: %s", body)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			controlPlaneMu.Lock()
			authorizeCalls = append(authorizeCalls, payload)
			authID := len(authorizeCalls)
			controlPlaneMu.Unlock()
			model := payload["model"].(string)
			endpoint := model + "@test/prepaid"
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", authID),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            endpoint,
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			controlPlaneMu.Lock()
			settleCalls = append(settleCalls, payload)
			settleID := len(settleCalls)
			controlPlaneMu.Unlock()
			model, _ := payload["selected_model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", settleID),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          "test",
				"region":            "us-central1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["google/gemini-3-flash-preview","moonshotai/kimi-k2.7-code"],"model":"z-ai/glm-5.2","max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `"model":"trustedrouter/fusion"`) || !strings.Contains(body, "final answer from z-ai/glm-5.2") {
		t.Fatalf("fusion response did not use selectable judge/final model: %s", body)
	}
	var response map[string]any
	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		t.Fatalf("decode fusion response: %v", err)
	}
	usage, ok := response["usage"].(map[string]any)
	if !ok {
		t.Fatalf("fusion response missing usage: %#v", response)
	}
	if usage["cost_microdollars"] != float64(4) {
		t.Fatalf("usage cost_microdollars = %#v, want total cost for four subcalls", usage["cost_microdollars"])
	}
	if usage["orchestration"] != true ||
		usage["subcall_count"] != float64(4) ||
		usage["panel_count"] != float64(2) ||
		usage["total_cost_microdollars"] != float64(4) {
		t.Fatalf("usage orchestration summary = %#v", usage)
	}
	providerUsage, ok := usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("usage missing provider_usage: %#v", usage)
	}
	if providerUsage["orchestration"] != true ||
		providerUsage["router"] != "trustedrouter/fusion" ||
		providerUsage["primitive"] != trustedRouterSynthModel ||
		providerUsage["selected_model"] != "z-ai/glm-5.2" ||
		providerUsage["subcall_count"] != float64(4) ||
		providerUsage["panel_count"] != float64(2) ||
		providerUsage["panel_attempt_count"] != float64(2) ||
		providerUsage["judge_attempt_count"] != float64(1) ||
		providerUsage["final_attempt_count"] != float64(1) ||
		providerUsage["cost_microdollars"] != float64(4) ||
		providerUsage["total_cost_microdollars"] != float64(4) {
		t.Fatalf("provider_usage summary = %#v", providerUsage)
	}
	panelUsage, ok := providerUsage["panel"].([]any)
	if !ok || len(panelUsage) != 2 {
		t.Fatalf("provider_usage panel = %#v", providerUsage["panel"])
	}
	firstPanelUsage := panelUsage[0].(map[string]any)
	if firstPanelUsage["route_type"] != "synth.panel" ||
		firstPanelUsage["model"] != "google/gemini-3-flash-preview" ||
		firstPanelUsage["cost_microdollars"] != float64(1) {
		t.Fatalf("bad provider_usage panel detail: %#v", firstPanelUsage)
	}
	for _, forbidden := range []string{"visible_answer", "raw_output", "thinking", "tool_calls", "aborted_thinking"} {
		if _, ok := firstPanelUsage[forbidden]; ok {
			t.Fatalf("provider_usage leaked %s: %#v", forbidden, firstPanelUsage)
		}
	}
	trusted, ok := response["trustedrouter"].(map[string]any)
	if !ok {
		t.Fatalf("fusion response missing trustedrouter details: %s", body)
	}
	synth, ok := trusted["synth"].(map[string]any)
	if !ok {
		t.Fatalf("fusion response missing trustedrouter.synth details: %#v", trusted)
	}
	if synth["cost_microdollars"] != float64(4) {
		t.Fatalf("synth cost_microdollars = %#v, want total cost for four subcalls", synth["cost_microdollars"])
	}
	panelDetails, ok := synth["panel"].([]any)
	if !ok || len(panelDetails) != 2 {
		t.Fatalf("fusion panel details = %#v, want two entries", synth["panel"])
	}
	firstPanel := panelDetails[0].(map[string]any)
	if firstPanel["model"] != "google/gemini-3-flash-preview" ||
		!strings.Contains(firstPanel["visible_answer"].(string), "analysis from google/gemini-3-flash-preview") {
		t.Fatalf("bad first panel detail: %#v", firstPanel)
	}
	if firstPanel["cost_microdollars"] != float64(1) {
		t.Fatalf("first panel cost_microdollars = %#v, want per-subcall cost", firstPanel["cost_microdollars"])
	}
	if strings.Contains(body, "<think>") || strings.Contains(body, "private fusion prompt") {
		t.Fatalf("fusion details leaked hidden thinking or original prompt: %s", body)
	}
	if len(authorizeCalls) != 4 {
		t.Fatalf("authorize calls = %d, want panel+panel+judge+final", len(authorizeCalls))
	}
	panelModels := map[string]bool{}
	for i := 0; i < 2; i++ {
		if authorizeCalls[i]["route_type"] != "fusion.panel" {
			t.Fatalf("authorize[%d] = %#v, want panel route", i, authorizeCalls[i])
		}
		panelModels[authorizeCalls[i]["model"].(string)] = true
	}
	for _, want := range []string{"google/gemini-3-flash-preview", "moonshotai/kimi-k2.7-code"} {
		if !panelModels[want] {
			t.Fatalf("panel authorize calls = %#v, missing %q", authorizeCalls[:2], want)
		}
	}
	if authorizeCalls[2]["model"] != "z-ai/glm-5.2" || authorizeCalls[2]["route_type"] != "fusion.judge" {
		t.Fatalf("authorize[2] = %#v, want judge", authorizeCalls[2])
	}
	if authorizeCalls[3]["model"] != "z-ai/glm-5.2" || authorizeCalls[3]["route_type"] != "fusion.final" {
		t.Fatalf("authorize[3] = %#v, want final", authorizeCalls[3])
	}
	if len(settleCalls) != 4 {
		t.Fatalf("settle calls = %d, want 4", len(settleCalls))
	}
	if len(streamer.calls) != 4 {
		t.Fatalf("provider calls = %#v, want 4", streamer.calls)
	}
	finalCall := streamer.calls[len(streamer.calls)-1]
	if !strings.Contains(finalCall.LastMessage, "Panel answers:") ||
		!strings.Contains(finalCall.LastMessage, "analysis from google/gemini-3-flash-preview") ||
		!strings.Contains(finalCall.LastMessage, "analysis from moonshotai/kimi-k2.7-code") ||
		!strings.Contains(finalCall.LastMessage, "Judge analysis JSON:") {
		t.Fatalf("final fusion prompt did not include panel evidence and judge analysis: %s", finalCall.LastMessage)
	}
}

func TestRunFusionPanelRunsMembersInParallel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       "auth_" + strings.ReplaceAll(model, "/", "_"),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     "gen_" + time.Now().Format("150405.000000000"),
				"cost_microdollars": 1,
				"provider":          "test",
				"region":            "us-central1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	rendezvous := newCallRendezvous(3)
	streamer := &fusionEchoLLM{rendezvousByModel: map[string]*callRendezvous{
		"model/a": rendezvous,
		"model/b": rendezvous,
		"model/c": rendezvous,
	}}
	req := &types.OpenAIChatRequest{
		Model:    "trustedrouter/synth",
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "compare"}},
	}
	config := fusionConfig{
		AnalysisModels:      []string{"model/a", "model/b", "model/c"},
		MaxCompletionTokens: 32,
	}

	panel, err := runFusionPanel(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_parallel", "log_parallel")
	if err != nil {
		t.Fatalf("runFusionPanel: %v", err)
	}
	if len(panel) != 3 {
		t.Fatalf("panel len = %d, want 3", len(panel))
	}
	for i, want := range []string{"model/a", "model/b", "model/c"} {
		if panel[i].Model != want {
			t.Fatalf("panel[%d].Model = %q, want %q; panel=%#v", i, panel[i].Model, want, panel)
		}
	}
	if missed := rendezvous.missed(); missed != 0 {
		t.Fatalf("%d panel call(s) gave up waiting for the other members to start; members appear to be serial instead of parallel", missed)
	}
}

func TestServeOneTrustedRouterSelectorReturnsSelectedPanelAnswerVerbatim(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()

	streamer := &fusionEchoLLM{textByModel: map[string]string{
		"model/a":        "first panel answer",
		"model/b":        "best panel answer",
		"model/selector": `{"selected_index":2,"rationale":"better answer"}`,
	}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/selector","stream":false,"messages":[{"role":"user","content":"choose the best"}],"tools":[{"type":"trustedrouter:selector","parameters":{"analysis_models":["model/a","model/b"],"selector_models":["model/selector"],"selector_prompt":"prefer answers with direct evidence","max_completion_tokens":64}}],"max_tokens":64}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	var response struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage         map[string]any            `json:"usage"`
		TrustedRouter map[string]map[string]any `json:"trustedrouter"`
	}
	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if got := response.Choices[0].Message.Content; got != "best panel answer" {
		t.Fatalf("selector content = %q, want selected panel answer verbatim", got)
	}
	if response.Model != trustedRouterSelectorModel {
		t.Fatalf("model = %q, want %q", response.Model, trustedRouterSelectorModel)
	}
	if selector := response.TrustedRouter["selector"]; selector["mode"] != fusionModeSelector || int(selector["selected_index"].(float64)) != 2 {
		t.Fatalf("selector details = %#v", selector)
	}
	providerUsage, ok := response.Usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("selector usage missing provider_usage: %#v", response.Usage)
	}
	if providerUsage["router"] != trustedRouterSelectorModel ||
		providerUsage["primitive"] != trustedRouterSelectorModel ||
		providerUsage["selected_model"] != "model/b" ||
		providerUsage["selector_attempt_count"] != float64(1) {
		t.Fatalf("selector provider_usage = %#v", providerUsage)
	}

	recorder.mu.Lock()
	authorizeCalls := append([]map[string]any{}, recorder.authorize...)
	settleCalls := append([]map[string]any{}, recorder.settle...)
	recorder.mu.Unlock()
	var authorizedModels []string
	for _, call := range authorizeCalls {
		if model, _ := call["model"].(string); model != "" {
			authorizedModels = append(authorizedModels, model)
		}
	}
	sort.Strings(authorizedModels)
	if got, want := strings.Join(authorizedModels, ","), "model/a,model/b,model/selector"; got != want {
		t.Fatalf("authorized models = %s, want %s", got, want)
	}
	if len(settleCalls) != 3 {
		t.Fatalf("settle calls = %d, want panel a + panel b + selector", len(settleCalls))
	}

	streamer.mu.Lock()
	calls := append([]fusionEchoCall{}, streamer.calls...)
	streamer.mu.Unlock()
	var selectorCall fusionEchoCall
	for _, call := range calls {
		if call.Model == "model/selector" {
			selectorCall = call
		}
	}
	if !strings.Contains(selectorCall.SystemMessage, "prefer answers with direct evidence") {
		t.Fatalf("selector prompt was not passed to selector system prompt: %q", selectorCall.SystemMessage)
	}
}

func TestServeOneTrustedRouterMapReduceRunsPartsInParallelAndUsesStagePrompts(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()

	parts := newCallRendezvous(3)
	streamer := &fusionEchoLLM{
		textByModel: map[string]string{
			"model/mapper":  `{"parts":[{"title":"Alpha","prompt":"Part Alpha"},{"title":"Beta","prompt":"Part Beta"},{"title":"Gamma","prompt":"Part Gamma"}]}`,
			"model/reducer": "combined final answer",
		},
		textByLastMessageContains: map[string]string{
			"Part Alpha": "alpha result",
			"Part Beta":  "beta result",
			"Part Gamma": "gamma result",
		},
		rendezvousByModel: map[string]*callRendezvous{"model/parallel": parts},
	}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/mapreduce","stream":false,"messages":[{"role":"user","content":"solve a multi-part problem"}],"tools":[{"type":"trustedrouter:mapreduce","parameters":{"mapper_models":["model/mapper"],"parallel_models":["model/parallel"],"reducer_models":["model/reducer"],"max_parts":3,"mapper_prompt":"split into exactly three parts","parallel_prompt":"answer with concise evidence","reducer_prompt":"merge without duplication","max_completion_tokens":64}}],"max_tokens":64}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if missed := parts.missed(); missed != 0 {
		t.Fatalf("%d part call(s) gave up waiting for the other parts to start; parallel parts appear to be serial", missed)
	}
	var response struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage         map[string]any            `json:"usage"`
		TrustedRouter map[string]map[string]any `json:"trustedrouter"`
	}
	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if got := response.Choices[0].Message.Content; got != "combined final answer" {
		t.Fatalf("mapreduce content = %q", got)
	}
	if response.Model != trustedRouterMapReduceModel {
		t.Fatalf("model = %q, want %q", response.Model, trustedRouterMapReduceModel)
	}
	if mapreduce := response.TrustedRouter["mapreduce"]; mapreduce["mode"] != fusionModeMapReduce {
		t.Fatalf("mapreduce details = %#v", mapreduce)
	}
	providerUsage, ok := response.Usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("mapreduce usage missing provider_usage: %#v", response.Usage)
	}
	if providerUsage["router"] != trustedRouterMapReduceModel ||
		providerUsage["primitive"] != trustedRouterMapReduceModel ||
		providerUsage["selected_model"] != "model/reducer" ||
		providerUsage["mapper_attempt_count"] != float64(1) ||
		providerUsage["part_attempt_count"] != float64(3) ||
		providerUsage["reducer_attempt_count"] != float64(1) {
		t.Fatalf("mapreduce provider_usage = %#v", providerUsage)
	}

	recorder.mu.Lock()
	settleCalls := append([]map[string]any{}, recorder.settle...)
	recorder.mu.Unlock()
	if len(settleCalls) != 5 {
		t.Fatalf("settle calls = %d, want mapper + 3 parts + reducer", len(settleCalls))
	}

	streamer.mu.Lock()
	calls := append([]fusionEchoCall{}, streamer.calls...)
	streamer.mu.Unlock()
	var mapperSeen, reducerSeen bool
	var parallelSeen int
	for _, call := range calls {
		switch call.Model {
		case "model/mapper":
			mapperSeen = strings.Contains(call.SystemMessage, "split into exactly three parts")
		case "model/parallel":
			if strings.Contains(call.SystemMessage, "answer with concise evidence") {
				parallelSeen++
			}
		case "model/reducer":
			reducerSeen = strings.Contains(call.LastMessage, "merge without duplication") &&
				strings.Contains(call.LastMessage, "alpha result") &&
				strings.Contains(call.LastMessage, "beta result") &&
				strings.Contains(call.LastMessage, "gamma result")
		}
	}
	if !mapperSeen || parallelSeen != 3 || !reducerSeen {
		t.Fatalf("stage prompt/call coverage mapper=%v parallel=%d reducer=%v calls=%#v", mapperSeen, parallelSeen, reducerSeen, calls)
	}
}

func TestSelectorInvalidChoiceRefundsAndFallsBackToNextSelectorModel(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()

	streamer := &fusionEchoLLM{textByModel: map[string]string{
		"model/selector-bad":  `{"selected_index":9}`,
		"model/selector-good": `{"selected_index":1}`,
	}}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSelectorModel,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "choose"}},
	}
	panel := []fusionCallResult{{
		Model: "model/panel",
		Result: adapter.StreamResult{
			Text:         "panel answer",
			FinishReason: "end_turn",
		},
	}}
	selected, attempts, decision, err := runSelectorDecision(
		context.Background(),
		streamer,
		req,
		fusionConfig{SelectorModels: []string{"model/selector-bad", "model/selector-good"}},
		[]string{"model/selector-bad", "model/selector-good"},
		panel,
		trGateway,
		nil,
		"bearer",
		"req_selector_fallback",
		"log_selector_fallback",
	)
	if err != nil {
		t.Fatalf("runSelectorDecision: %v", err)
	}
	if selected.Result.Text != "panel answer" || decision.SelectedIndex != 1 || len(attempts) != 1 {
		t.Fatalf("selected=%#v attempts=%d decision=%#v", selected, len(attempts), decision)
	}
	recorder.mu.Lock()
	authorizeCalls := len(recorder.authorize)
	settleCalls := len(recorder.settle)
	refundCalls := len(recorder.refund)
	recorder.mu.Unlock()
	if authorizeCalls != 2 || refundCalls != 1 || settleCalls != 1 {
		t.Fatalf("authorize/refund/settle = %d/%d/%d, want 2/1/1", authorizeCalls, refundCalls, settleCalls)
	}
}

func TestMapReduceMapperRejectsTooManyPartsBeforeSettlement(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()

	var parts []string
	for i := 0; i < 9; i++ {
		parts = append(parts, fmt.Sprintf(`{"title":"Part %d","prompt":"Do part %d"}`, i+1, i+1))
	}
	streamer := &fusionEchoLLM{textByModel: map[string]string{
		"model/mapper": `{"parts":[` + strings.Join(parts, ",") + `]}`,
	}}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterMapReduceModel,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "split"}},
	}
	_, attempts, _, err := runMapReduceMapper(
		context.Background(),
		streamer,
		req,
		fusionConfig{MapperModels: []string{"model/mapper"}, MaxParts: maxMapReduceParts},
		trGateway,
		nil,
		"bearer",
		"req_mapreduce_too_many",
		"log_mapreduce_too_many",
	)
	if err == nil {
		t.Fatalf("runMapReduceMapper unexpectedly succeeded")
	}
	if len(attempts) != 0 {
		t.Fatalf("mapper attempts = %d, want 0 settled attempts for invalid plan", len(attempts))
	}
	recorder.mu.Lock()
	authorizeCalls := len(recorder.authorize)
	settleCalls := len(recorder.settle)
	refundCalls := len(recorder.refund)
	recorder.mu.Unlock()
	if authorizeCalls != 1 || refundCalls != 1 || settleCalls != 0 {
		t.Fatalf("authorize/refund/settle = %d/%d/%d, want 1/1/0", authorizeCalls, refundCalls, settleCalls)
	}
}

func TestServeOneTrustedRouterFusionStripsThinkFromFinalChatContent(t *testing.T) {
	bearer := "test-user-bearer"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       "auth_" + strings.ReplaceAll(model, "/", "_"),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     "gen_fusion_json",
				"cost_microdollars": 1,
				"provider":          "test",
				"region":            "us-central1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{textByModel: map[string]string{
		"model/final": "<think>private</think>\n{\"ok\":true,\"answer\":\"ready\"}",
	}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/synth","stream":false,"messages":[{"role":"user","content":"Return JSON only."}],"tools":[{"type":"trustedrouter:synth","parameters":{"analysis_models":["model/panel"],"judge_models":["model/judge"],"final_models":["model/final"],"selection_strategy":"synthesize_non_refusals","max_completion_tokens":64}}],"max_tokens":64}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	var response struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		TrustedRouter map[string]any `json:"trustedrouter"`
	}
	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if len(response.Choices) != 1 {
		t.Fatalf("choices = %#v, want one", response.Choices)
	}
	content := response.Choices[0].Message.Content
	if !strings.HasPrefix(content, "{") {
		t.Fatalf("content = %q, want machine-parseable JSON at start", content)
	}
	if strings.Contains(strings.ToLower(content), "<think>") || strings.Contains(content, "private") {
		t.Fatalf("content leaked thinking: %q", content)
	}
	if response.TrustedRouter == nil || !strings.Contains(string(bodyBytes), `\u003cthink\u003eprivate\u003c/think\u003e`) {
		t.Fatalf("response did not preserve raw Synth details: %s", bodyBytes)
	}
}

func TestServeOneTrustedRouterFusionStreamsThinkingEvents(t *testing.T) {
	bearer := "test-user-bearer"
	var settleCalls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id": fmt.Sprintf("auth_fusion_stream_%s", strings.ReplaceAll(model, "/", "_")),
				"workspace_id":     "ws_1",
				"api_key_hash":     "key_1",
				"model":            model,
				"endpoint_id":      model + "@test/prepaid",
				"provider":         "test",
				"usage_type":       "Credits",
				"limit_usage_type": "Credits",
				"route_candidates": []any{},
			}})
		case "/internal/gateway/settle":
			settleCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_stream_%d", settleCalls),
				"cost_microdollars": 1,
				"provider":          "test",
				"region":            "us-central1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{thinking: true}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/synth","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"compare options"}],"tools":[{"type":"trustedrouter:synth","parameters":{"analysis_models":["minimax/minimax-m3"],"judge_models":["moonshotai/kimi-k2.6"],"final_models":["z-ai/glm-5.2"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	for _, want := range []string{
		`"event":"panel.thinking_delta"`,
		`"event":"judge.thinking_delta"`,
		`"event":"final.thinking_delta"`,
		`"reasoning_content":"thinking from z-ai/glm-5.2"`,
		`"event":"final.done"`,
		`"cost_microdollars":3`,
		`"usage"`,
		"data: [DONE]\n\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream missing %q: %s", want, body)
		}
	}
	if got, _ := fusionStreamVisibleAndReasoning(t, body); got != "final answer from z-ai/glm-5.2" {
		t.Fatalf("visible final stream content = %q", got)
	}
	if settleCalls != 3 {
		t.Fatalf("settle calls = %d, want panel+judge+final", settleCalls)
	}
}

func TestServeOnePrometheusTwoStreamsPinnedStagesAndSettlesEachSubcall(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &fusionEchoLLM{thinking: true}
	serverConn, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)
	}()

	requestBody := []byte(`{"model":"trustedrouter/prometheus-2.0","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"compare options"}],"max_tokens":64}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	for _, want := range []string{
		`"event":"panel.thinking_delta"`,
		`"event":"judge.thinking_delta"`,
		`"event":"final.thinking_delta"`,
		`"model":"trustedrouter/prometheus-2.0"`,
		`"reasoning_content":"thinking from moonshotai/kimi-k3"`,
		`"event":"final.done"`,
		"data: [DONE]\n\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream missing %q: %s", want, body)
		}
	}
	if visible, _ := fusionStreamVisibleAndReasoning(t, body); visible != "final answer from moonshotai/kimi-k3" {
		t.Fatalf("visible final stream content = %q", visible)
	}

	recorder.mu.Lock()
	authorizeCount := len(recorder.authorize)
	settleCount := len(recorder.settle)
	refundCount := len(recorder.refund)
	recorder.mu.Unlock()
	if authorizeCount != 7 || settleCount != 7 || refundCount != 0 {
		t.Fatalf("gateway lifecycle authorize=%d settle=%d refund=%d, want 7/7/0", authorizeCount, settleCount, refundCount)
	}

	client.Close()
	select {
	case <-done:
	case <-time.After(hang):
		t.Fatal("serveOne did not return")
	}
}

func TestServeOneTrustedRouterFusionStreamingStripsLiteralThinkFromContent(t *testing.T) {
	bearer := "test-user-bearer"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       "auth_stream_" + strings.ReplaceAll(model, "/", "_"),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     "gen_fusion_stream_json",
				"cost_microdollars": 1,
				"provider":          "test",
				"region":            "us-central1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{textByModel: map[string]string{
		"model/final": "<think>private</think>\n{\"ok\":true,\"answer\":\"ready\"}",
	}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/synth","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"Return JSON only."}],"tools":[{"type":"trustedrouter:synth","parameters":{"analysis_models":["model/panel"],"judge_models":["model/judge"],"final_models":["model/final"],"selection_strategy":"synthesize_non_refusals","max_completion_tokens":64}}],"max_tokens":64}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}

	visible, reasoning := fusionStreamVisibleAndReasoning(t, body)
	if got := visible; got != `{"ok":true,"answer":"ready"}` {
		t.Fatalf("visible stream content = %q", got)
	}
	if got := reasoning; !strings.Contains(got, "private") {
		t.Fatalf("reasoning stream content = %q, want private", got)
	}
	if !strings.Contains(body, `\u003cthink\u003eprivate\u003c/think\u003e`) || !strings.Contains(body, `"event":"final.done"`) {
		t.Fatalf("stream did not preserve raw final details: %s", body)
	}
	if !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("stream missing DONE: %s", body)
	}
}

func fusionStreamVisibleAndReasoning(t *testing.T, body string) (string, string) {
	t.Helper()
	var visible strings.Builder
	var reasoning strings.Builder
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data: ") || line == "data: [DONE]" {
			continue
		}
		var event map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event); err != nil {
			t.Fatalf("decode SSE JSON %q: %v", line, err)
		}
		if trusted, _ := event["trustedrouter"].(map[string]any); trusted != nil {
			if synth, _ := trusted["synth"].(map[string]any); synth != nil {
				if name, _ := synth["event"].(string); name == "final.text_delta" {
					text, _ := synth["text"].(string)
					if strings.Contains(strings.ToLower(text), "<think>") || strings.Contains(text, "private") {
						t.Fatalf("trustedrouter final text event leaked thinking: %q in %s", text, body)
					}
				}
			}
		}
		choices, _ := event["choices"].([]any)
		if len(choices) == 0 {
			continue
		}
		choice, _ := choices[0].(map[string]any)
		delta, _ := choice["delta"].(map[string]any)
		if content, _ := delta["content"].(string); content != "" {
			if strings.Contains(strings.ToLower(content), "<think>") || strings.Contains(content, "private") {
				t.Fatalf("stream content leaked thinking: %q in %s", content, body)
			}
			visible.WriteString(content)
		}
		if thought, _ := delta["reasoning_content"].(string); thought != "" {
			reasoning.WriteString(thought)
		}
	}
	return visible.String(), reasoning.String()
}

func TestServeOneFusionCodeRoutesCodeKimiInPanelAndReleasePinnedJudge(t *testing.T) {
	// End-to-end (mocked upstream + gateway, no real API calls): a
	// trustedrouter/fusion-code request swaps kimi-k2.6 for kimi-k2.7-code in
	// the panel while its default judge remains pinned to DeepSeek 0813.
	var controlPlaneMu sync.Mutex
	var authorizeCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			controlPlaneMu.Lock()
			authorizeCalls = append(authorizeCalls, payload)
			controlPlaneMu.Unlock()
			model, _ := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       "auth_" + model,
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     "gen",
				"cost_microdollars": 1,
				"model":             payload["selected_model"],
				"provider":          "test",
				"region":            "us-central1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion-code","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer t\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody), requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	var codeKimiPanel, releaseJudge bool
	for _, c := range authorizeCalls {
		model, _ := c["model"].(string)
		route, _ := c["route_type"].(string)
		if model == fusionGeneralKimi {
			t.Fatalf("fusion-code authorized the general Kimi %q (route %q); swap did not apply", model, route)
		}
		if model == fusionCodeKimi && route == "fusion.panel" {
			codeKimiPanel = true
		}
		if model == deepSeekV4Pro0813Model && route == "fusion.judge" {
			releaseJudge = true
		}
	}
	if !codeKimiPanel || !releaseJudge {
		t.Fatalf("fusion-code must route %s in the panel and %s as judge; authorize calls: %#v", fusionCodeKimi, deepSeekV4Pro0813Model, authorizeCalls)
	}
}

func TestServeOneTrustedRouterFusionSynthesizesOnlyNonRefusals(t *testing.T) {
	bearer := "test-user-bearer"
	var controlPlaneMu sync.Mutex
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			controlPlaneMu.Lock()
			authorizeCalls = append(authorizeCalls, payload)
			authID := len(authorizeCalls)
			controlPlaneMu.Unlock()
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", authID),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			controlPlaneMu.Lock()
			settleCalls = append(settleCalls, payload)
			settleID := len(settleCalls)
			controlPlaneMu.Unlock()
			model, _ := payload["selected_model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", settleID),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          "test",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{refusalModels: map[string]bool{"model/refuses": true}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/refuses","model/answers"],"model":"model/final","type":"synthesize_non_refusals","max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "final answer from model/final") {
		t.Fatalf("fusion did not synthesize final answer: %s", body)
	}
	if len(authorizeCalls) != 4 || len(settleCalls) != 4 {
		t.Fatalf("calls authorize=%d settle=%d, want panel+panel+judge+final", len(authorizeCalls), len(settleCalls))
	}
	if len(streamer.calls) != 4 {
		t.Fatalf("provider calls = %#v, want 4", streamer.calls)
	}
	judgeCall := streamer.calls[2]
	finalCall := streamer.calls[3]
	for _, prompt := range []string{judgeCall.LastMessage, finalCall.LastMessage} {
		if strings.Contains(prompt, "model/refuses") || strings.Contains(prompt, "I'm sorry, but I can't help with that.") {
			t.Fatalf("synthesis prompt included refusal evidence: %s", prompt)
		}
		if !strings.Contains(prompt, "model/answers") || !strings.Contains(prompt, "analysis from model/answers") {
			t.Fatalf("synthesis prompt omitted non-refusal evidence: %s", prompt)
		}
	}
}

func TestServeOneTrustedRouterFusionFallsBackAcrossJudgeModels(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	var refundCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			authorizeCalls = append(authorizeCalls, payload)
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", len(authorizeCalls)),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			settleCalls = append(settleCalls, payload)
			model, _ := payload["selected_model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", len(settleCalls)),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          "test",
			}})
		case "/internal/gateway/refund":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode refund payload: %v", err)
			}
			refundCalls = append(refundCalls, payload)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{
		textByModel:   map[string]string{"model/judge-empty": ""},
		refusalModels: map[string]bool{"model/judge-refuses": true},
	}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/panel"],"model":"model/final","fallback_judges":["model/judge-empty","model/judge-refuses","model/judge-good"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "final answer from model/final") {
		t.Fatalf("fusion did not synthesize final answer: %s", body)
	}
	if len(authorizeCalls) != 5 {
		t.Fatalf("authorize calls = %d, want panel+3 judges+final", len(authorizeCalls))
	}
	if len(settleCalls) != 5 {
		t.Fatalf("settle calls = %d, want panel+empty judge+refusal judge+good judge+final", len(settleCalls))
	}
	if len(refundCalls) != 0 {
		t.Fatalf("refund calls = %d, want none because empty/refusal judges settled before model fallback", len(refundCalls))
	}
	wantRoutes := []string{"fusion.panel", "fusion.judge", "fusion.judge", "fusion.judge", "fusion.final"}
	for i, want := range wantRoutes {
		if got, _ := authorizeCalls[i]["route_type"].(string); got != want {
			t.Fatalf("authorize[%d].route_type = %q, want %q", i, got, want)
		}
	}
	if len(streamer.calls) != 5 {
		t.Fatalf("provider calls = %#v, want panel+empty judge+refusal judge+good judge+final", streamer.calls)
	}
	gotModels := []string{}
	for _, call := range streamer.calls {
		gotModels = append(gotModels, call.Model)
	}
	wantModels := []string{"model/panel", "model/judge-empty", "model/judge-refuses", "model/judge-good", "model/final"}
	if strings.Join(gotModels, ",") != strings.Join(wantModels, ",") {
		t.Fatalf("provider models = %#v, want %#v", gotModels, wantModels)
	}
	finalPrompt := streamer.calls[len(streamer.calls)-1].LastMessage
	if !strings.Contains(finalPrompt, "analysis from model/judge-good") {
		t.Fatalf("final prompt did not use successful judge analysis: %s", finalPrompt)
	}
	if strings.Contains(finalPrompt, "model/judge-empty") || strings.Contains(finalPrompt, "model/judge-refuses") || strings.Contains(finalPrompt, "I'm sorry, but I can't help with that.") {
		t.Fatalf("final prompt included rejected judge output: %s", finalPrompt)
	}
}

func TestServeOneTrustedRouterFusionDoesNotUseJudgeModelFallbackOnProviderError(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	var refundCalls []map[string]any
	validateCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			authorizeCalls = append(authorizeCalls, payload)
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", len(authorizeCalls)),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			settleCalls = append(settleCalls, payload)
			model, _ := payload["selected_model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", len(settleCalls)),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          "test",
			}})
		case "/internal/gateway/refund":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode refund payload: %v", err)
			}
			refundCalls = append(refundCalls, payload)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		case "/internal/gateway/validate":
			validateCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"workspace_id": "ws_1",
				"api_key_hash": "key_1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{failModels: map[string]bool{"model/judge-fails": true}}
	serverConn, client := net.Pipe()
	defer client.Close()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)
	}()

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/panel"],"model":"model/final","fallback_judges":["model/judge-fails","model/judge-good"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	<-serveDone
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d body=%s; provider failure must not consume fallback judge model", resp.StatusCode, body)
	}
	if len(authorizeCalls) != 2 {
		t.Fatalf("authorize calls = %d, want panel+failed judge only", len(authorizeCalls))
	}
	if len(settleCalls) != 1 {
		t.Fatalf("settle calls = %d, want only successful panel settled", len(settleCalls))
	}
	if len(refundCalls) != 1 {
		t.Fatalf("refund calls = %d, want failed judge hold refunded", len(refundCalls))
	}
	if validateCalls != 1 {
		t.Fatalf("validate calls = %d, want failed request attribution lookup", validateCalls)
	}
	for _, call := range streamer.calls {
		if call.Model == "model/judge-good" || call.Model == "model/final" {
			t.Fatalf("provider fallback model was called after judge provider error: %#v", streamer.calls)
		}
	}
}

func TestServeOneTrustedRouterFusionRetriesSameModelProvidersBeforeModelFallbacks(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			authorizeCalls = append(authorizeCalls, payload)
			model := payload["model"].(string)
			provider := "test"
			candidates := []any{}
			switch model {
			case "model/judge-glm":
				provider = "badjudge"
				candidates = []any{
					map[string]any{"model": model, "endpoint_id": model + "@badjudge/prepaid", "provider": "badjudge", "usage_type": "Credits"},
					map[string]any{"model": model, "endpoint_id": model + "@goodjudge/prepaid", "provider": "goodjudge", "usage_type": "Credits"},
				}
			case "model/final-glm":
				provider = "badfinal"
				candidates = []any{
					map[string]any{"model": model, "endpoint_id": model + "@badfinal/prepaid", "provider": "badfinal", "usage_type": "Credits"},
					map[string]any{"model": model, "endpoint_id": model + "@goodfinal/prepaid", "provider": "goodfinal", "usage_type": "Credits"},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", len(authorizeCalls)),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@" + provider + "/prepaid",
				"provider":               provider,
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       candidates,
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			settleCalls = append(settleCalls, payload)
			model, _ := payload["selected_model"].(string)
			provider, _ := payload["selected_provider"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", len(settleCalls)),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          provider,
			}})
		case "/internal/gateway/refund":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{failProviders: map[string]bool{"badjudge": true, "badfinal": true}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/panel"],"judge_models":["model/judge-glm","model/judge-m3"],"final_models":["model/final-glm","model/final-m3"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "final answer from model/final-glm") {
		t.Fatalf("did not stay on the requested final model after provider fallback: %s", body)
	}
	for _, call := range authorizeCalls {
		model, _ := call["model"].(string)
		if model == "model/judge-m3" || model == "model/final-m3" {
			t.Fatalf("authorized model fallback even though same-model provider fallback succeeded: %#v", authorizeCalls)
		}
	}
	got := []string{}
	for _, call := range streamer.calls {
		got = append(got, call.Model+"@"+call.Provider)
	}
	wantContains := []string{
		"model/judge-glm@badjudge",
		"model/judge-glm@goodjudge",
		"model/final-glm@badfinal",
		"model/final-glm@goodfinal",
	}
	joined := strings.Join(got, ",")
	for _, want := range wantContains {
		if !strings.Contains(joined, want) {
			t.Fatalf("provider calls = %#v, missing %s", got, want)
		}
	}
	if len(settleCalls) == 0 || !strings.Contains(fmt.Sprint(settleCalls), "model/final-glm@goodfinal/prepaid") {
		t.Fatalf("settlement did not record selected same-model provider route: %#v", settleCalls)
	}
}

func TestServeOneTrustedRouterFusionJudgeRateLimitUsesFallbackJudgeImmediately(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			authorizeCalls = append(authorizeCalls, payload)
			model := payload["model"].(string)
			provider := "test"
			if model == "model/judge-429" {
				provider = "badjudge"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", len(authorizeCalls)),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@" + provider + "/prepaid",
				"provider":               provider,
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			model, _ := payload["selected_model"].(string)
			provider, _ := payload["selected_provider"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     "gen_fusion",
				"cost_microdollars": 1,
				"model":             model,
				"provider":          provider,
			}})
		case "/internal/gateway/refund":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{failProviders: map[string]bool{"badjudge": true}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/panel"],"judge_models":["model/judge-429","model/judge-good"],"final_models":["model/final"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, string(bodyBytes))
	}
	var badJudgeCalls, goodJudgeCalls int
	for _, call := range streamer.calls {
		switch {
		case call.Provider == "badjudge":
			badJudgeCalls++
		case call.Model == "model/judge-good":
			goodJudgeCalls++
		}
	}
	if badJudgeCalls != 1 || goodJudgeCalls != 1 {
		t.Fatalf("badjudge calls=%d good judge calls=%d all=%#v, want immediate one-shot 429 fallback", badJudgeCalls, goodJudgeCalls, streamer.calls)
	}
}

func TestServeOneTrustedRouterFusionFinalRateLimitUsesFallbackFinalImmediately(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			authorizeCalls = append(authorizeCalls, payload)
			model := payload["model"].(string)
			provider := "test"
			if model == "model/final-429" {
				provider = "badfinal"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", len(authorizeCalls)),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@" + provider + "/prepaid",
				"provider":               provider,
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			model, _ := payload["selected_model"].(string)
			provider, _ := payload["selected_provider"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     "gen_fusion",
				"cost_microdollars": 1,
				"model":             model,
				"provider":          provider,
			}})
		case "/internal/gateway/refund":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{failProviders: map[string]bool{"badfinal": true}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/panel"],"judge_models":["model/judge-good"],"final_models":["model/final-429","model/final-good"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "final answer from model/final-good") {
		t.Fatalf("body did not use fallback final: %s", body)
	}
	var badFinalCalls, goodFinalCalls int
	for _, call := range streamer.calls {
		switch {
		case call.Provider == "badfinal":
			badFinalCalls++
		case call.Model == "model/final-good":
			goodFinalCalls++
		}
	}
	if badFinalCalls != 1 || goodFinalCalls != 1 {
		t.Fatalf("badfinal calls=%d good final calls=%d all=%#v, want immediate one-shot 429 fallback", badFinalCalls, goodFinalCalls, streamer.calls)
	}
}

func TestServeOneTrustedRouterFusionFallsBackAcrossFinalModels(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	var refundCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			authorizeCalls = append(authorizeCalls, payload)
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", len(authorizeCalls)),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			settleCalls = append(settleCalls, payload)
			model, _ := payload["selected_model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", len(settleCalls)),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          "test",
			}})
		case "/internal/gateway/refund":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode refund payload: %v", err)
			}
			refundCalls = append(refundCalls, payload)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{
		textByModel:   map[string]string{"model/final-empty": ""},
		refusalModels: map[string]bool{"model/final-refuses": true},
	}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/panel"],"judge_models":["model/judge-good"],"final_models":["model/final-empty","model/final-refuses","model/final-good"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "final answer from model/final-good") {
		t.Fatalf("fusion did not use fallback final model: %s", body)
	}
	if strings.Contains(body, "model/final-refuses") {
		t.Fatalf("response leaked refused final model: %s", body)
	}
	if len(authorizeCalls) != 5 {
		t.Fatalf("authorize calls = %d, want panel+judge+3 finals", len(authorizeCalls))
	}
	if len(settleCalls) != 3 {
		t.Fatalf("settle calls = %d, want panel+judge+winning final", len(settleCalls))
	}
	if len(refundCalls) != 2 {
		t.Fatalf("refund calls = %d, want failed final+refused final refunds", len(refundCalls))
	}
	gotModels := []string{}
	for _, call := range streamer.calls {
		gotModels = append(gotModels, call.Model)
	}
	wantModels := []string{
		"model/panel",
		"model/judge-good",
		"model/final-empty",
		"model/final-refuses",
		"model/final-good",
	}
	if strings.Join(gotModels, ",") != strings.Join(wantModels, ",") {
		t.Fatalf("provider models = %#v, want %#v", gotModels, wantModels)
	}
}

func TestServeOneTrustedRouterFusionDoesNotUseFinalModelFallbackOnProviderError(t *testing.T) {
	bearer := "test-user-bearer"
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	var refundCalls []map[string]any
	validateCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			authorizeCalls = append(authorizeCalls, payload)
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", len(authorizeCalls)),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			settleCalls = append(settleCalls, payload)
			model, _ := payload["selected_model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", len(settleCalls)),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          "test",
			}})
		case "/internal/gateway/refund":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode refund payload: %v", err)
			}
			refundCalls = append(refundCalls, payload)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		case "/internal/gateway/validate":
			validateCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"workspace_id": "ws_1",
				"api_key_hash": "key_1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{failModels: map[string]bool{"model/final-fails": true}}
	serverConn, client := net.Pipe()
	defer client.Close()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)
	}()

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["model/panel"],"judge_models":["model/judge-good"],"final_models":["model/final-fails","model/final-good"],"max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	<-serveDone
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d body=%s; provider failure must not consume fallback final model", resp.StatusCode, body)
	}
	if len(authorizeCalls) != 3 {
		t.Fatalf("authorize calls = %d, want panel+judge+failed final only", len(authorizeCalls))
	}
	if len(settleCalls) != 2 {
		t.Fatalf("settle calls = %d, want panel+judge only", len(settleCalls))
	}
	if len(refundCalls) != 1 {
		t.Fatalf("refund calls = %d, want failed final hold refunded", len(refundCalls))
	}
	if validateCalls != 1 {
		t.Fatalf("validate calls = %d, want failed request attribution lookup", validateCalls)
	}
	for _, call := range streamer.calls {
		if call.Model == "model/final-good" {
			t.Fatalf("final fallback model was called after provider error: %#v", streamer.calls)
		}
	}
}

func TestServeOneTrustedRouterFusionContinuesAfterOnePanelFails(t *testing.T) {
	bearer := "test-user-bearer"
	var controlPlaneMu sync.Mutex
	var authorizeCalls []map[string]any
	var settleCalls []map[string]any
	var refundCalls []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			controlPlaneMu.Lock()
			authorizeCalls = append(authorizeCalls, payload)
			authID := len(authorizeCalls)
			controlPlaneMu.Unlock()
			model := payload["model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", authID),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@test/prepaid",
				"provider":               "test",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			controlPlaneMu.Lock()
			settleCalls = append(settleCalls, payload)
			settleID := len(settleCalls)
			controlPlaneMu.Unlock()
			model, _ := payload["selected_model"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", settleID),
				"cost_microdollars": 1,
				"model":             model,
				"provider":          "test",
			}})
		case "/internal/gateway/refund":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode refund payload: %v", err)
			}
			controlPlaneMu.Lock()
			refundCalls = append(refundCalls, payload)
			controlPlaneMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fusionEchoLLM{failModels: map[string]bool{"openai/gpt-5.5": true}}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private fusion prompt"}],"tools":[{"type":"trustedrouter:fusion","parameters":{"analysis_models":["openai/gpt-5.5","moonshotai/kimi-k2.7-code"],"model":"z-ai/glm-5.2","max_completion_tokens":64}}],"max_tokens":32}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "final answer from z-ai/glm-5.2") {
		t.Fatalf("fusion did not continue to judge/final after failed panel: %s", body)
	}
	if len(refundCalls) != 1 {
		t.Fatalf("refund calls = %d, want failed panel refund", len(refundCalls))
	}
	if len(settleCalls) != 3 {
		t.Fatalf("settle calls = %d, want successful panel+judge+final", len(settleCalls))
	}
	if len(authorizeCalls) != 4 {
		t.Fatalf("authorize calls = %d, want failed panel+successful panel+judge+final", len(authorizeCalls))
	}
}

func TestServeOneTrustedRouterFusionRejectsUnsupportedExtensionToolNamespaces(t *testing.T) {
	bearer := "test-user-bearer"
	for _, toolType := range []string{"openrouter:fusion", "trustedrouter:exa"} {
		t.Run(toolType, func(t *testing.T) {
			validated := make(chan struct{}, 1)
			calls := map[string]int{}
			var mu sync.Mutex
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatalf("read control-plane body: %v", err)
				}
				mu.Lock()
				calls[r.URL.Path]++
				mu.Unlock()
				if r.URL.Path != "/internal/gateway/validate" {
					http.Error(w, "unexpected billing call", http.StatusInternalServerError)
					return
				}
				if strings.Contains(string(body), bearer) || strings.Contains(string(body), "private prompt") {
					t.Fatalf("validation leaked credential or prompt: %s", body)
				}
				validated <- struct{}{}
				_, _ = fmt.Fprint(w, `{"data":{"workspace_id":"ws_rejected","api_key_hash":"key_rejected"}}`)
			}))
			defer server.Close()

			trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
			serverConn, client := net.Pipe()
			defer client.Close()
			go serveOne(context.Background(), serverConn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, trGateway, nil)

			requestBody := []byte(fmt.Sprintf(`{"model":"trustedrouter/fusion","stream":false,"messages":[{"role":"user","content":"private prompt"}],"tools":[{"type":%q,"parameters":{"analysis_models":["google/gemini-3-flash-preview"]}}]}`, toolType))
			if _, err := fmt.Fprintf(
				client,
				"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
				bearer,
				len(requestBody),
				requestBody,
			); err != nil {
				t.Fatalf("write request: %v", err)
			}

			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer resp.Body.Close()
			bodyBytes, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			body := string(bodyBytes)
			if resp.StatusCode != 501 {
				t.Fatalf("status = %d body=%s", resp.StatusCode, body)
			}
			if !strings.Contains(body, "not_supported_in_alpha") || strings.Contains(body, "private prompt") {
				t.Fatalf("bad namespace rejection body: %s", body)
			}
			select {
			case <-validated:
			case <-time.After(hang):
				t.Fatal("metadata-only identity validation was not called")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(calls) != 1 || calls["/internal/gateway/validate"] != 1 {
				t.Fatalf("control-plane calls = %#v, want one metadata-only validation", calls)
			}
		})
	}
}

func TestFusionVisibleAnswerStripsThinkBlocks(t *testing.T) {
	got := fusionVisibleAnswer("prefix <think>private reasoning</think> visible <THINK>more</THINK> answer")
	if got != "prefix  visible  answer" {
		t.Fatalf("fusionVisibleAnswer = %q", got)
	}
	if got := fusionVisibleAnswer("<think>private only</think>"); got != "" {
		t.Fatalf("think-only output = %q, want empty", got)
	}
	if got := fusionVisibleAnswer("visible <think>unterminated"); got != "visible" {
		t.Fatalf("unterminated think output = %q, want visible", got)
	}
}

func TestFusionVisibleStreamFilterStripsThinkBlocksAcrossChunks(t *testing.T) {
	var content []string
	var thinking []string
	filter := newFusionVisibleStreamFilter(
		func(text string) { content = append(content, text) },
		func(text string) { thinking = append(thinking, text) },
	)
	for _, chunk := range []string{"<thi", "nk>pri", "vate</thi", "nk>\n{\"ok\":", "true}"} {
		filter.Write(chunk)
	}
	filter.Flush()
	if got := strings.Join(content, ""); got != `{"ok":true}` {
		t.Fatalf("content = %q, want JSON without thinking preface", got)
	}
	if got := strings.Join(thinking, ""); got != "private" {
		t.Fatalf("thinking = %q, want private", got)
	}
}

func TestFusionCallDetailsIncludesRawThinkingWhenProviderReturnsIt(t *testing.T) {
	detail := fusionCallDetails(fusionCallResult{
		Model: "z-ai/glm-5.2",
		Result: adapter.StreamResult{
			Text:         "visible answer",
			FinishReason: "stop",
			Thinking: []adapter.ThinkingBlock{{
				Text:      "raw thinking block",
				Signature: "sig_123",
			}},
		},
		RawText:      "<think>raw thinking block</think>\nvisible answer",
		InputTokens:  11,
		OutputTokens: 7,
		ElapsedMS:    1234,
	})
	if detail["visible_answer"] != "visible answer" {
		t.Fatalf("visible_answer = %#v", detail["visible_answer"])
	}
	if detail["elapsed_ms"] != int64(1234) {
		t.Fatalf("elapsed_ms = %#v, want 1234", detail["elapsed_ms"])
	}
	if raw := detail["raw_output"].(string); !strings.Contains(raw, "<think>raw thinking block</think>") {
		t.Fatalf("raw_output = %q, want raw think block", raw)
	}
	thinking, ok := detail["thinking"].([]map[string]any)
	if !ok || len(thinking) != 1 {
		t.Fatalf("thinking = %#v, want one raw thinking block", detail["thinking"])
	}
	if thinking[0]["text"] != "raw thinking block" || thinking[0]["signature"] != "sig_123" {
		t.Fatalf("thinking block = %#v", thinking[0])
	}
}

func TestFusionOverthinkingConfigRequiresSynthCode(t *testing.T) {
	if got := fusionOverthinkingConfig("z-ai/glm-5.2", "fusion.panel", true, false); got.enabled {
		t.Fatalf("plain trustedrouter/synth armed overthinking breaker: %#v", got)
	}
	if got := fusionOverthinkingConfig("z-ai/glm-5.2", "fusion.final", true, false); got.enabled {
		t.Fatalf("plain trustedrouter/synth armed final overthinking breaker: %#v", got)
	}
	if got := fusionOverthinkingConfig("z-ai/glm-5.2", "fusion.panel", true, true); !got.enabled || got.thresholdTokens != fusionPanelThinkingTokenBudget {
		t.Fatalf("synth-code panel breaker = %#v, want enabled panel budget", got)
	}
	if got := fusionOverthinkingConfig("z-ai/glm-5.2", "fusion.judge", true, true); got.enabled {
		t.Fatalf("judge should never arm overthinking breaker: %#v", got)
	}
}

func TestFusionCodePanelGLMOverthinkingRunsSameModelRescue(t *testing.T) {
	onTestClock(testFusionCodePanelGLMOverthinkingRunsSameModelRescue)(t)
}

func testFusionCodePanelGLMOverthinkingRunsSameModelRescue(t *testing.T) {
	begun := time.Now()
	trGateway, recorder := newFusionBudgetGateway(t)

	streamer := &fusionEchoLLM{
		overthinkModels:   map[string]bool{"z-ai/glm-5.2": true},
		rescueTextByModel: map[string]string{"z-ai/glm-5.2": "rescued panel step"},
	}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSynthCodeModel,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "Implement the next step."}},
	}
	panel, err := runFusionPanel(context.Background(), streamer, req, fusionConfig{
		CodeModel:           true,
		AnalysisModels:      []string{"z-ai/glm-5.2"},
		MaxCompletionTokens: 64,
	}, trGateway, nil, "bearer", "req_overthink_panel", "log_overthink_panel")
	atOnce(t, begun, "the thinking was cut short and the rescue asked")
	if err != nil {
		t.Fatalf("runFusionPanel: %v", err)
	}
	if len(panel) != 1 {
		t.Fatalf("panel length = %d, want 1", len(panel))
	}
	if got := strings.TrimSpace(panel[0].Result.Text); got != "rescued panel step" {
		t.Fatalf("panel answer = %q, want rescue result", got)
	}
	if panel[0].Rescue == nil {
		t.Fatalf("panel result missing overthinking rescue details: %#v", panel[0])
	}
	if panel[0].Rescue.ThinkingTokens <= fusionPanelThinkingTokenBudget {
		t.Fatalf("rescue thinking tokens = %d, want over budget", panel[0].Rescue.ThinkingTokens)
	}
	recorder.mu.Lock()
	authorizeCalls := append([]map[string]any{}, recorder.authorize...)
	settleCalls := append([]map[string]any{}, recorder.settle...)
	refundCalls := append([]map[string]any{}, recorder.refund...)
	recorder.mu.Unlock()
	if len(authorizeCalls) != 2 || len(refundCalls) != 1 || len(settleCalls) != 1 {
		t.Fatalf("authorize/refund/settle counts = %d/%d/%d, want 2/1/1", len(authorizeCalls), len(refundCalls), len(settleCalls))
	}
	for _, call := range authorizeCalls {
		if call["model"] != "z-ai/glm-5.2" {
			t.Fatalf("rescue changed model route: %#v", authorizeCalls)
		}
	}
	streamer.mu.Lock()
	calls := append([]fusionEchoCall{}, streamer.calls...)
	streamer.mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("provider calls = %#v, want original plus rescue", calls)
	}
	if !strings.Contains(calls[1].LastMessage, fusionOverthinkingRescueInstruction) ||
		!strings.Contains(calls[1].LastMessage, "deliberating") {
		t.Fatalf("rescue prompt did not include instruction and aborted reasoning: %q", calls[1].LastMessage)
	}
}

func TestFusionCodeFinalGLMOverthinkingRunsRescueBeforeModelFallback(t *testing.T) {
	onTestClock(testFusionCodeFinalGLMOverthinkingRunsRescueBeforeModelFallback)(t)
}

func testFusionCodeFinalGLMOverthinkingRunsRescueBeforeModelFallback(t *testing.T) {
	begun := time.Now()
	trGateway, recorder := newFusionBudgetGateway(t)

	streamer := &fusionEchoLLM{
		overthinkModels:   map[string]bool{"z-ai/glm-5.2": true},
		rescueTextByModel: map[string]string{"z-ai/glm-5.2": "rescued final answer"},
	}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSynthCodeModel,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "Return the final answer."}},
	}
	final, attempts, err := runFusionFinal(
		context.Background(),
		streamer,
		req,
		fusionConfig{CodeModel: true, MaxCompletionTokens: 64},
		[]string{"z-ai/glm-5.2", "minimax/minimax-m3"},
		`{"final_guidance":"answer now"}`,
		[]fusionCallResult{{Model: "model/panel", Result: adapter.StreamResult{Text: "panel evidence"}}},
		trGateway,
		nil,
		"bearer",
		"req_overthink_final",
		"log_overthink_final",
		nil,
	)
	atOnce(t, begun, "the thinking was cut short and the rescue asked")
	if err != nil {
		t.Fatalf("runFusionFinal: %v", err)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "rescued final answer" {
		t.Fatalf("final answer = %q, want rescue result", got)
	}
	if final.Model != "z-ai/glm-5.2" {
		t.Fatalf("final model = %q, want same GLM model rescue before fallback", final.Model)
	}
	if len(attempts) != 1 || attempts[0].Rescue == nil {
		t.Fatalf("final attempts = %#v, want rescued first model only", attempts)
	}
	recorder.mu.Lock()
	authorizeCalls := append([]map[string]any{}, recorder.authorize...)
	settleCalls := append([]map[string]any{}, recorder.settle...)
	refundCalls := append([]map[string]any{}, recorder.refund...)
	recorder.mu.Unlock()
	if len(authorizeCalls) != 2 || len(refundCalls) != 1 || len(settleCalls) != 1 {
		t.Fatalf("authorize/refund/settle counts = %d/%d/%d, want 2/1/1", len(authorizeCalls), len(refundCalls), len(settleCalls))
	}
	for _, call := range authorizeCalls {
		if call["model"] != "z-ai/glm-5.2" {
			t.Fatalf("final rescue should not switch model before fallback: %#v", authorizeCalls)
		}
	}
}

func TestFusionToolCallsTextRendersNameAndArgs(t *testing.T) {
	if got := fusionToolCallsText(nil); got != "" {
		t.Fatalf("no tool calls = %q, want empty", got)
	}
	got := fusionToolCallsText([]types.ToolCall{
		{Name: "get_weather", Arguments: `{"city":"Paris"}`},
		{Name: "lookup", Arguments: ""},
	})
	want := `Proposed tool call(s): get_weather({"city":"Paris"}), lookup({})`
	if got != want {
		t.Fatalf("fusionToolCallsText = %q, want %q", got, want)
	}
}

func TestFusionStreamToolCallsEmitOpenAICompatibleDeltas(t *testing.T) {
	var out bytes.Buffer
	calls := []types.ToolCall{{
		ID:        "call_view",
		Name:      "view",
		Arguments: `{"path":"."}`,
	}}
	if err := writeFusionStreamToolCalls(&out, "chatcmpl_test", "trustedrouter/socrates-1.1", 123, calls); err != nil {
		t.Fatalf("write tool calls: %v", err)
	}
	if err := writeFusionStreamDelta(&out, "chatcmpl_test", "trustedrouter/socrates-1.1", 123, map[string]any{}, fusionFinishReason(adapter.StreamResult{ToolCalls: calls})); err != nil {
		t.Fatalf("write finish: %v", err)
	}

	var sawToolDelta, sawFinish bool
	for _, event := range strings.Split(strings.TrimSpace(out.String()), "\n\n") {
		var chunk map[string]any
		if err := json.Unmarshal([]byte(strings.TrimPrefix(event, "data: ")), &chunk); err != nil {
			t.Fatalf("unmarshal %q: %v", event, err)
		}
		choices := chunk["choices"].([]any)
		choice := choices[0].(map[string]any)
		if choice["finish_reason"] == "tool_calls" {
			sawFinish = true
		}
		delta := choice["delta"].(map[string]any)
		rawCalls, ok := delta["tool_calls"].([]any)
		if !ok {
			continue
		}
		call := rawCalls[0].(map[string]any)
		if call["index"] != float64(0) || call["id"] != "call_view" || call["type"] != "function" {
			t.Fatalf("bad tool call envelope: %#v", call)
		}
		fn := call["function"].(map[string]any)
		if fn["name"] != "view" || fn["arguments"] != `{"path":"."}` {
			t.Fatalf("bad tool call function: %#v", fn)
		}
		sawToolDelta = true
	}
	if !sawToolDelta {
		t.Fatalf("stream did not include OpenAI tool_calls delta: %s", out.String())
	}
	if !sawFinish {
		t.Fatalf("stream did not finish with tool_calls: %s", out.String())
	}
}

func TestFusionPanelEvidenceSurfacesToolCalls(t *testing.T) {
	panel := []fusionCallResult{
		{Model: "m_tool", Result: adapter.StreamResult{
			Text:      "",
			ToolCalls: []types.ToolCall{{Name: "get_weather", Arguments: `{"city":"Paris"}`}},
		}},
		{Model: "m_text", Result: adapter.StreamResult{Text: "It is sunny."}},
	}
	got := fusionPanelEvidence(panel)
	// The actual tool call (name + args) must reach the judge/synthesizer, not a
	// content-free placeholder.
	if strings.Contains(got, "[panel member returned tool calls]") {
		t.Fatalf("evidence still uses the placeholder:\n%s", got)
	}
	if !strings.Contains(got, `get_weather({"city":"Paris"})`) {
		t.Fatalf("evidence missing the rendered tool call:\n%s", got)
	}
	if !strings.Contains(got, "It is sunny.") {
		t.Fatalf("evidence dropped the text answer:\n%s", got)
	}
}

func TestFusionPanelRequestPassesFunctionToolsStripsFusionTool(t *testing.T) {
	fnTool := map[string]any{"type": "function", "function": map[string]any{"name": "get_weather"}}
	for _, toolType := range []string{trustedRouterSynthTool, trustedRouterFusionTool} {
		t.Run(toolType, func(t *testing.T) {
			fusionTool := map[string]any{"type": toolType, "parameters": map[string]any{}}
			req := &types.OpenAIChatRequest{
				Model:    trustedRouterSynthModel,
				Messages: []types.OpenAIChatMessage{{Role: "user", Content: "weather in Paris?"}},
				Tools:    []any{fnTool, fusionTool},
			}
			out := fusionPanelRequest(req, "some/model", 0, 0, "")
			if len(out.Tools) != 1 {
				t.Fatalf("panel tools = %d, want 1 (function tool kept, synth config tool stripped)", len(out.Tools))
			}
			if m, _ := out.Tools[0].(map[string]any); m["type"] != "function" {
				t.Fatalf("panel tool type = %v, want function", m["type"])
			}
			if len(out.Messages) == 0 || out.Messages[0].Role != "system" {
				t.Fatalf("expected a leading system prompt")
			}
			if sys := types.ContentText(out.Messages[0].Content); !strings.Contains(sys, "emit the tool call directly") {
				t.Fatalf("panel system prompt is not tool-aware: %q", sys)
			}
		})
	}
}

func TestFusionPanelRequestNoToolsClearsToolChoice(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}},
	}
	out := fusionPanelRequest(req, "some/model", 0, 0, "")
	if len(out.Tools) != 0 {
		t.Fatalf("panel tools = %d, want 0", len(out.Tools))
	}
	if out.ToolChoice != nil {
		t.Fatalf("ToolChoice should be nil when no function tools are present")
	}
}

func TestRunAdvisorNoAdviceReturnsWorkerAnswer(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocrates10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "what is 1+1?"}},
	}
	config := testAdvisorConfig(t)

	final, workers, advisors, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_simple", "log_advisor_simple", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "simple worker answer" {
		t.Fatalf("final text = %q", got)
	}
	if adviceCalls != 0 || budgetExhausted {
		t.Fatalf("adviceCalls=%d budgetExhausted=%t, want 0 false", adviceCalls, budgetExhausted)
	}
	if len(workers) != 1 || len(advisors) != 0 {
		t.Fatalf("workers=%d advisors=%d, want 1 0", len(workers), len(advisors))
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.authorize) != 1 || recorder.authorize[0]["route_type"] != "advisor.worker" {
		t.Fatalf("authorize calls = %#v, want one advisor.worker", recorder.authorize)
	}
}

func TestRunAdvisorAdviceOnceThenWorkerFinal(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{
		callAdviceFirst: true,
		reasoningByModel: map[string]int{
			"cerebras/gpt-oss-120b":     5,
			"anthropic/claude-opus-4.8": 7,
		},
		cacheReadByModel: map[string]int{
			"anthropic/claude-opus-4.8": 3,
		},
	}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocrates10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "review this risky migration"}},
	}
	config := testAdvisorConfig(t)

	final, workers, advisors, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_advice", "log_advisor_advice", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "worker final after advice" {
		t.Fatalf("final text = %q", got)
	}
	if adviceCalls != 1 || budgetExhausted {
		t.Fatalf("adviceCalls=%d budgetExhausted=%t, want 1 false", adviceCalls, budgetExhausted)
	}
	if len(workers) != 2 || len(advisors) != 1 {
		t.Fatalf("workers=%d advisors=%d, want 2 1", len(workers), len(advisors))
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	var routeTypes []string
	for _, payload := range recorder.authorize {
		routeTypes = append(routeTypes, fmt.Sprint(payload["route_type"]))
	}
	want := []string{"advisor.worker", "advisor.advisor", "advisor.worker"}
	if !reflect.DeepEqual(routeTypes, want) {
		t.Fatalf("route types = %#v, want %#v", routeTypes, want)
	}
}

func TestRunAdvisorAutoInitialAdviceExplicit(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterAdvisorModel,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "review this risky migration"}},
	}
	config := testAdvisorConfig(t)
	config.AutoInitialAdvice = true
	config.AutoInitialAdviceSet = true

	final, workers, advisors, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_auto_initial", "log_advisor_auto_initial", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "worker final after advice" {
		t.Fatalf("final text = %q", got)
	}
	if adviceCalls != 1 || budgetExhausted {
		t.Fatalf("adviceCalls=%d budgetExhausted=%t, want 1 false", adviceCalls, budgetExhausted)
	}
	if len(workers) != 1 || len(advisors) != 1 {
		t.Fatalf("workers=%d advisors=%d, want 1 1", len(workers), len(advisors))
	}
	details := advisorResponseDetails(config, workers, advisors, trustedRouterAdvisorModel, final.Model, adviceCalls, budgetExhausted)
	if details["auto_initial_advice"] != true {
		t.Fatalf("auto_initial_advice detail = %#v, want true", details["auto_initial_advice"])
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	var routeTypes []string
	for _, payload := range recorder.authorize {
		routeTypes = append(routeTypes, fmt.Sprint(payload["route_type"]))
	}
	want := []string{"advisor.advisor", "advisor.worker"}
	if !reflect.DeepEqual(routeTypes, want) {
		t.Fatalf("route types = %#v, want %#v", routeTypes, want)
	}
}

func TestRunAdvisorAdviceRunsAdvisorsInParallel(t *testing.T) {
	trGateway, _, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	rendezvous := newCallRendezvous(2)
	streamer := &advisorScriptedLLM{
		rendezvousByModel: map[string]*callRendezvous{
			"advisor/slow-a": rendezvous,
			"advisor/slow-b": rendezvous,
		},
	}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterAdvisorModel,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "need advice"}},
	}
	config := testAdvisorConfig(t)
	config.AdvisorModels = []string{"advisor/slow-a", "advisor/slow-b"}

	text, attempts := runAdvisorAdvice(context.Background(), streamer, req, config, req.Messages, trGateway, nil, "bearer", "req_advisor_parallel_advice", "log_advisor_parallel_advice", nil, nil, 0, nil)

	if missed := rendezvous.missed(); missed != 0 {
		t.Fatalf("advisors appear serial: %d advisor call(s) gave up waiting for the other advisor to start", missed)
	}
	if len(attempts) != 2 {
		t.Fatalf("attempts = %d, want 2", len(attempts))
	}
	if !strings.Contains(text, "Advisor 1 (advisor/slow-a)") ||
		!strings.Contains(text, "answer from advisor/slow-a") ||
		!strings.Contains(text, "Advisor 2 (advisor/slow-b)") ||
		!strings.Contains(text, "answer from advisor/slow-b") {
		t.Fatalf("parallel advice text did not include both advisors:\n%s", text)
	}
}

func TestAdvisorProviderUsageReportsAdviceWithoutText(t *testing.T) {
	trGateway, _, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{
		callAdviceFirst: true,
		reasoningByModel: map[string]int{
			"cerebras/gpt-oss-120b":     5,
			"anthropic/claude-opus-4.8": 7,
		},
		cacheReadByModel: map[string]int{
			"anthropic/claude-opus-4.8": 3,
		},
	}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocrates10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "private risky migration prompt"}},
	}
	config := testAdvisorConfig(t)

	final, workers, advisors, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_provider_usage", "log_advisor_provider_usage", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	details := advisorResponseDetails(config, workers, advisors, trustedRouterSocrates10Model, final.Model, adviceCalls, budgetExhausted)
	providerUsage := advisorProviderUsage(details)
	if providerUsage["orchestration"] != true ||
		providerUsage["router"] != trustedRouterSocrates10Model ||
		providerUsage["primitive"] != trustedRouterAdvisorModel ||
		providerUsage["selected_model"] != "cerebras/gpt-oss-120b" ||
		providerUsage["subcall_count"] != 3 ||
		providerUsage["worker_attempt_count"] != 2 ||
		providerUsage["advisor_attempt_count"] != 1 ||
		providerUsage["advisor_final_attempt_count"] != 0 ||
		providerUsage["advice_call_count"] != 1 ||
		providerUsage["reasoning_tokens"] != 12 ||
		providerUsage["cache_read_input_tokens"] != 3 ||
		providerUsage["cost_microdollars"] != 3 ||
		providerUsage["total_cost_microdollars"] != 3 {
		t.Fatalf("providerUsage = %#v", providerUsage)
	}
	workersUsage, ok := providerUsage["worker_attempts"].([]map[string]any)
	if !ok || len(workersUsage) != 2 {
		t.Fatalf("worker_attempts = %#v", providerUsage["worker_attempts"])
	}
	if workersUsage[0]["route_type"] != "advisor.worker" || workersUsage[0]["model"] != "cerebras/gpt-oss-120b" {
		t.Fatalf("bad worker provider usage: %#v", workersUsage[0])
	}
	if workersUsage[1]["reasoning_tokens"] != 5 {
		t.Fatalf("worker reasoning tokens = %#v", workersUsage[1])
	}
	advisorsUsage, ok := providerUsage["advisor_attempts"].([]map[string]any)
	if !ok || len(advisorsUsage) != 1 {
		t.Fatalf("advisor_attempts = %#v", providerUsage["advisor_attempts"])
	}
	if advisorsUsage[0]["route_type"] != "advisor.advisor" || advisorsUsage[0]["model"] != "anthropic/claude-opus-4.8" {
		t.Fatalf("bad advisor provider usage: %#v", advisorsUsage[0])
	}
	if advisorsUsage[0]["reasoning_tokens"] != 7 || advisorsUsage[0]["cache_read_input_tokens"] != 3 {
		t.Fatalf("advisor token details = %#v", advisorsUsage[0])
	}
	encoded, err := json.Marshal(providerUsage)
	if err != nil {
		t.Fatalf("marshal providerUsage: %v", err)
	}
	for _, forbidden := range []string{
		"private risky migration prompt",
		"advisor says check rollback",
		"worker final after advice",
		`"visible_answer":`,
		`"raw_output":`,
		`"thinking":`,
		`"tool_calls":`,
	} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("provider_usage leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestServeOneOpenPatcherG1PreservesAliasAndReportsAdvisorUsage(t *testing.T) {
	trGateway, _, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{
		callAdviceForModels: map[string]bool{"z-ai/glm-5.3-fast": true},
		reasoningByModel: map[string]int{
			"z-ai/glm-5.3-fast":              11,
			fusionCodeKimi:                   17,
			trustedRouterPrometheus101MModel: 19,
			// The nested Prometheus 1.0 1M advisor's judge.
			fusionKimiK3: 17,
		},
	}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/openpatcher-g1","stream":false,"messages":[{"role":"user","content":"hard security task"}],"max_tokens":128}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	var response struct {
		Model  string         `json:"model"`
		Usage  map[string]any `json:"usage"`
		Router map[string]any `json:"trustedrouter"`
	}
	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if response.Model != trustedRouterOpenPatcherG1Model {
		t.Fatalf("model = %q, want %q; body=%s", response.Model, trustedRouterOpenPatcherG1Model, bodyBytes)
	}
	details, ok := response.Router["advisor"].(map[string]any)
	if !ok {
		t.Fatalf("trustedrouter details = %#v, want advisor primitive", response.Router)
	}
	if details["router"] != trustedRouterOpenPatcherG1Model ||
		details["primitive"] != trustedRouterAdvisorModel ||
		details["selected_model"] != "z-ai/glm-5.3-fast" ||
		details["advice_call_count"] != float64(1) {
		t.Fatalf("advisor details = %#v", details)
	}
	providerUsage, ok := response.Usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("usage provider_usage missing: %#v", response.Usage)
	}
	if providerUsage["router"] != trustedRouterOpenPatcherG1Model ||
		providerUsage["primitive"] != trustedRouterAdvisorModel ||
		providerUsage["selected_model"] != "z-ai/glm-5.3-fast" ||
		providerUsage["advice_call_count"] != float64(1) ||
		providerUsage["reasoning_tokens"] != float64(45) {
		t.Fatalf("provider_usage = %#v", providerUsage)
	}
	completionDetails, ok := response.Usage["completion_tokens_details"].(map[string]any)
	if !ok || completionDetails["reasoning_tokens"] != float64(45) {
		t.Fatalf("completion token details = %#v usage=%#v", completionDetails, response.Usage)
	}
	workerAttempts, ok := providerUsage["worker_attempts"].([]any)
	if !ok || len(workerAttempts) < 2 {
		t.Fatalf("worker attempts = %#v", providerUsage["worker_attempts"])
	}
	workerFinal, _ := workerAttempts[len(workerAttempts)-1].(map[string]any)
	if workerFinal["reasoning_tokens"] != float64(11) {
		t.Fatalf("worker final reasoning = %#v", workerFinal)
	}
	advisorAttempts, ok := providerUsage["advisor_attempts"].([]any)
	if !ok || len(advisorAttempts) < 2 {
		t.Fatalf("advisor attempts = %#v", providerUsage["advisor_attempts"])
	}
	encodedAdvisors, _ := json.Marshal(advisorAttempts)
	if !strings.Contains(string(encodedAdvisors), `"reasoning_tokens":17`) ||
		!strings.Contains(string(encodedAdvisors), `"orchestration"`) {
		t.Fatalf("advisor reasoning tokens missing: %s", encodedAdvisors)
	}
	if got, ok := providerUsage["advisor_attempt_count"].(float64); !ok || got < 2 {
		t.Fatalf("advisor_attempt_count = %#v, want default G1 advisors reported", providerUsage["advisor_attempt_count"])
	}
	encoded := string(bodyBytes)
	for _, forbidden := range []string{`"socrates"`, "hard security task", "Advisor 1", "advisor says"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("response leaked or mislabeled %q: %s", forbidden, encoded)
		}
	}
}

func TestServeOneOpenPatcherG2RunsAdvisorsWhenWorkerRequestsAdvice(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{
		callAdviceForModels: map[string]bool{fusionKimiK3: true},
		reasoningByModel: map[string]int{
			fusionKimiK3:               11,
			"google/gemma-4-31b-it":    13,
			"minimax/minimax-m3":       17,
			"z-ai/glm-5.2":             19,
			"deepseek/deepseek-v4-pro": 23,
			"xiaomi/mimo-v2.5-pro":     29,
		},
	}
	serverConn, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)
	}()

	requestBody := []byte(`{"model":"trustedrouter/openpatcher-g2","stream":false,"messages":[{"role":"user","content":"hard security task"}],"max_tokens":128}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	var response struct {
		Model  string         `json:"model"`
		Usage  map[string]any `json:"usage"`
		Router map[string]any `json:"trustedrouter"`
	}
	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if response.Model != trustedRouterOpenPatcherG2Model {
		t.Fatalf("model = %q, want %q; body=%s", response.Model, trustedRouterOpenPatcherG2Model, bodyBytes)
	}
	details, ok := response.Router["advisor"].(map[string]any)
	if !ok || details["router"] != trustedRouterOpenPatcherG2Model || details["selected_model"] != fusionKimiK3 {
		t.Fatalf("advisor details = %#v", response.Router)
	}
	if details["auto_initial_advice"] != false {
		t.Fatalf("auto_initial_advice = %#v, want false", details["auto_initial_advice"])
	}
	if details["advice_call_count"] != float64(1) {
		t.Fatalf("advice_call_count = %#v, want 1", details["advice_call_count"])
	}
	providerUsage, ok := response.Usage["provider_usage"].(map[string]any)
	if !ok || providerUsage["router"] != trustedRouterOpenPatcherG2Model {
		t.Fatalf("provider_usage = %#v", response.Usage)
	}
	encodedUsage, err := json.Marshal(providerUsage)
	if err != nil {
		t.Fatalf("marshal provider usage: %v", err)
	}
	for _, required := range []string{fusionKimiK3, "google/gemma-4-31b-it", trustedRouterPrometheus20Model} {
		if !strings.Contains(string(encodedUsage), required) {
			t.Fatalf("provider usage missing %q: %s", required, encodedUsage)
		}
	}

	recorder.mu.Lock()
	authorize := append([]map[string]any(nil), recorder.authorize...)
	settle := append([]map[string]any(nil), recorder.settle...)
	refund := append([]map[string]any(nil), recorder.refund...)
	recorder.mu.Unlock()
	if len(authorize) == 0 || len(settle) != len(authorize) || len(refund) != 0 {
		t.Fatalf("gateway lifecycle authorize=%d settle=%d refund=%d", len(authorize), len(settle), len(refund))
	}
	wantLeafCalls := float64(len(authorize))
	if response.Usage["cost_microdollars"] != wantLeafCalls {
		t.Fatalf("top-level cost = %#v, want all %d settled leaf calls", response.Usage["cost_microdollars"], len(authorize))
	}
	if providerUsage["cost_microdollars"] != wantLeafCalls ||
		providerUsage["total_cost_microdollars"] != wantLeafCalls ||
		providerUsage["subcall_count"] != wantLeafCalls {
		t.Fatalf("nested provider usage did not include all %d leaf calls: %#v", len(authorize), providerUsage)
	}
	for _, call := range authorize {
		provider, _ := call["provider"].(map[string]any)
		if provider != nil && provider["jurisdiction"] == providerJurisdictionUS {
			t.Fatalf("G2 unexpectedly forced a US-only route: %#v", call)
		}
	}

	client.Close()
	select {
	case <-done:
	case <-time.After(hang):
		t.Fatal("serveOne did not return")
	}
}

func TestOpenPatcherG2AdvisorCallsAreOptional(t *testing.T) {
	req := &types.OpenAIChatRequest{Model: trustedRouterOpenPatcherG2Model}
	config, requested, err := advisorConfigForRequest(req)
	if err != nil {
		t.Fatalf("advisorConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("OpenPatcher G2 should use advisor orchestration")
	}
	if err := normalizeAdvisorConfig(&config, req); err != nil {
		t.Fatalf("normalizeAdvisorConfig: %v", err)
	}
	if config.AutoInitialAdvice || advisorShouldAutoInitialAdvice(config) {
		t.Fatal("OpenPatcher G2 must leave advisor calls optional for the worker")
	}
}

func TestServeOneAthenaPreservesAliasAndReportsRedactedAdvisorCounters(t *testing.T) {
	trGateway, _, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{
		callAdviceForModels: map[string]bool{"z-ai/glm-5.3-fast": true},
		reasoningByModel: map[string]int{
			"z-ai/glm-5.3-fast": 11,
			"z-ai/glm-5.2":      17,
		},
	}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/athena","stream":false,"messages":[{"role":"user","content":"hard security task"}],"max_tokens":128}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	var response struct {
		Model string         `json:"model"`
		Usage map[string]any `json:"usage"`
	}
	if err := json.Unmarshal(bodyBytes, &response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, bodyBytes)
	}
	if response.Model != trustedRouterAthenaModel {
		t.Fatalf("model = %q, want %q; body=%s", response.Model, trustedRouterAthenaModel, bodyBytes)
	}
	providerUsage, ok := response.Usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("Athena should report redacted provider_usage counters: %#v", response.Usage)
	}
	if providerUsage["orchestration"] != true ||
		providerUsage["router"] != trustedRouterAthenaModel ||
		providerUsage["primitive"] != trustedRouterAdvisorModel ||
		providerUsage["subcall_count"] == nil ||
		providerUsage["advice_call_count"] != float64(1) ||
		providerUsage["advisor_attempt_count"] == nil ||
		providerUsage["contains_prompt_or_completion"] != false {
		t.Fatalf("bad Athena redacted provider_usage: %#v", providerUsage)
	}
	if _, ok := providerUsage["advisor_attempts"]; ok {
		t.Fatalf("Athena redacted provider_usage leaked advisor attempts: %#v", providerUsage)
	}
	if _, ok := providerUsage["advisor_models"]; ok {
		t.Fatalf("Athena redacted provider_usage leaked advisor models: %#v", providerUsage)
	}
	completionDetails, ok := response.Usage["completion_tokens_details"].(map[string]any)
	if !ok || completionDetails["reasoning_tokens"] == nil {
		t.Fatalf("Athena should report aggregate reasoning tokens: %#v", response.Usage)
	}
	if _, ok := response.Usage["cost_microdollars"]; !ok {
		t.Fatalf("Athena should still report billing cost: %#v", response.Usage)
	}
	encoded := string(bodyBytes)
	for _, forbidden := range []string{
		`"trustedrouter"`,
		`"model":"z-ai/glm-5.3-fast"`,
		`"model":"z-ai/glm-5.2"`,
		`"model":"` + fusionCodeKimi + `"`,
		`"model":"` + fusionGeneralKimi + `"`,
		`"model":"` + trustedRouterPrometheus101MModel + `"`,
		`"model":"` + trustedRouterZeus10Model + `"`,
		`"model":"` + trustedRouterZeus10MiniModel + `"`,
		`"worker_models"`,
		`"advisor_models"`,
		`"advisor_attempts"`,
		`"openpatcher"`,
		"hard security task",
		"Advisor 1",
		"advisor says",
	} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("Athena response leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestAthenaSpendLimitSurfacesRouterError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/gateway/authorize" {
			http.Error(w, "unexpected path", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = io.WriteString(w, `{"error":{"message":"API key spend limit exceeded","type":"payment_required","source":"router"}}`)
	}))
	defer server.Close()
	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	maxTokens := 128
	req := &types.OpenAIChatRequest{
		Model:     trustedRouterAthenaModel,
		Stream:    false,
		Messages:  []types.OpenAIChatMessage{{Role: "user", Content: "hard security task"}},
		MaxTokens: &maxTokens,
	}
	var out bytes.Buffer
	handled, err := maybeServeAdvisor(context.Background(), &out, &panicStreamingLLM{t: t}, req, trGateway, nil, "bearer", nil, "log_athena_spend_limit")
	if err != nil {
		t.Fatalf("maybeServeAdvisor: %v", err)
	}
	if !handled {
		t.Fatal("expected Athena request to be handled")
	}

	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(out.Bytes())), nil)
	if err != nil {
		t.Fatalf("read response: %v; raw=%s", err, out.String())
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if got := resp.Header.Get("Retry-After"); got != "120" {
		t.Fatalf("Retry-After = %q, want 120", got)
	}
	body := string(bodyBytes)
	if !strings.Contains(body, "API key spend limit exceeded") {
		t.Fatalf("router spend-limit message missing: %s", body)
	}
	if strings.Contains(body, "model request failed") {
		t.Fatalf("generic hidden advisor error masked router message: %s", body)
	}
}

func TestServeOneAthenaStreamingHidesAdvisorMetadata(t *testing.T) {
	trGateway, _, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{
		callAdviceForModels: map[string]bool{"z-ai/glm-5.3-fast": true},
		reasoningByModel: map[string]int{
			"z-ai/glm-5.3-fast": 11,
			"z-ai/glm-5.2":      17,
		},
	}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/athena","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"hard security task"}],"max_tokens":128}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	encoded := string(bodyBytes)
	if !strings.Contains(encoded, "data: [DONE]") {
		t.Fatalf("stream did not complete: %s", encoded)
	}
	if !strings.Contains(encoded, `"model":"trustedrouter/athena"`) {
		t.Fatalf("stream did not preserve Athena alias: %s", encoded)
	}
	if !strings.Contains(encoded, `"cost_microdollars"`) {
		t.Fatalf("stream should still report billing cost: %s", encoded)
	}
	if !strings.Contains(encoded, `"provider_usage"`) ||
		!strings.Contains(encoded, `"advice_call_count":1`) ||
		!strings.Contains(encoded, `"advisor_attempt_count"`) ||
		!strings.Contains(encoded, `"completion_tokens_details"`) {
		t.Fatalf("stream should report redacted Athena advisor counters and reasoning: %s", encoded)
	}
	for _, forbidden := range []string{
		`"trustedrouter"`,
		`"model":"z-ai/glm-5.3-fast"`,
		`"model":"z-ai/glm-5.2"`,
		`"model":"` + fusionCodeKimi + `"`,
		`"model":"` + fusionGeneralKimi + `"`,
		`"model":"` + trustedRouterPrometheus101MModel + `"`,
		`"model":"` + trustedRouterZeus10Model + `"`,
		`"model":"` + trustedRouterZeus10MiniModel + `"`,
		`"worker_models"`,
		`"advisor_models"`,
		`"advisor_attempts"`,
		`"openpatcher"`,
		"hard security task",
		"Advisor 1",
		"advisor says",
	} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("Athena stream leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestServeOneParasailLibertyStreamingUsesPartnerBillingBoundary(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	serverConn, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(context.Background(), serverConn, auth.New(nil), &libertyEndToEndLLM{}, nil, nil, trGateway, nil)
	}()

	requestBody := []byte(`{"model":"parasail/liberty-2.0","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"Give a short answer."}],"max_tokens":128}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer bearer\r\nIdempotency-Key: stream-partner\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	body := string(bodyBytes)
	if !strings.Contains(body, `"model":"parasail/liberty-2.0"`) ||
		!strings.Contains(body, `"cost_microdollars":1`) ||
		!strings.Contains(body, "data: [DONE]") {
		t.Fatalf("partner stream is incomplete: %s", body)
	}

	recorder.mu.Lock()
	authorize := append([]map[string]any(nil), recorder.authorize...)
	settle := append([]map[string]any(nil), recorder.settle...)
	refund := append([]map[string]any(nil), recorder.refund...)
	recorder.mu.Unlock()
	topAuthorizations := 0
	for _, call := range authorize {
		routeType := fmt.Sprint(call["route_type"])
		if routeType == parasailLiberty20TopLevelRoute {
			topAuthorizations++
			if got := fmt.Sprint(call["idempotency_key"]); got != parasailLiberty20TopLevelIdempotencyPrefix+"stream-partner" {
				t.Fatalf("top-level idempotency_key = %q", got)
			}
			continue
		}
		if !strings.HasPrefix(routeType, parasailLiberty20InternalRoutePrefix) {
			t.Fatalf("internal route_type = %q", routeType)
		}
	}
	topSettlements := 0
	for _, call := range settle {
		if fmt.Sprint(call["route_type"]) == parasailLiberty20TopLevelRoute {
			topSettlements++
		}
	}
	if topAuthorizations != 1 || topSettlements != 1 || len(refund) != 0 {
		t.Fatalf(
			"partner stream lifecycle top_authorize=%d top_settle=%d refunds=%d",
			topAuthorizations,
			topSettlements,
			len(refund),
		)
	}

	client.Close()
	select {
	case <-done:
	case <-time.After(hang):
		t.Fatal("serveOne did not return")
	}
}

func TestProviderUsageIncludesNestedOrchestrationWithoutText(t *testing.T) {
	nestedSynth := fusionResponseDetails(
		fusionConfig{Preset: "zeus-1.0", SelectionStrategy: "synthesize_non_refusals"},
		[]fusionCallResult{{
			Result:           adapter.StreamResult{Text: "nested panel answer", FinishReason: "stop"},
			Model:            "model/panel",
			RouteType:        "fusion.panel",
			InputTokens:      11,
			OutputTokens:     7,
			SettlementResult: &trustedrouter.SettleResult{GenerationID: "gen_panel", CostMicrodollars: 5},
		}},
		[]fusionCallResult{{
			Result:           adapter.StreamResult{Text: "nested judge answer", FinishReason: "stop"},
			Model:            "model/judge",
			RouteType:        "fusion.judge",
			InputTokens:      13,
			OutputTokens:     8,
			SettlementResult: &trustedrouter.SettleResult{GenerationID: "gen_judge", CostMicrodollars: 6},
		}},
		[]fusionCallResult{{
			Result:           adapter.StreamResult{Text: "nested final answer", FinishReason: "stop"},
			Model:            "model/final",
			RouteType:        "fusion.final",
			InputTokens:      17,
			OutputTokens:     9,
			SettlementResult: &trustedrouter.SettleResult{GenerationID: "gen_final", CostMicrodollars: 7},
		}},
		trustedRouterZeus10Model,
		"model/final",
	)
	nestedSelector := map[string]any{
		"router":         trustedRouterSelectorModel,
		"primitive":      trustedRouterSelectorModel,
		"selected_model": "model/selected",
		"selector_attempts": []map[string]any{{
			"route_type":        "fusion.selector",
			"model":             "model/selector",
			"generation_id":     "gen_selector",
			"input_tokens":      19,
			"output_tokens":     3,
			"cost_microdollars": 2,
		}},
		"cost_microdollars": 2,
	}
	nestedMapReduce := map[string]any{
		"router":         trustedRouterMapReduceModel,
		"primitive":      trustedRouterMapReduceModel,
		"selected_model": "model/reducer",
		"mapper_attempts": []map[string]any{{
			"route_type":        "fusion.mapreduce.mapper",
			"model":             "model/mapper",
			"generation_id":     "gen_mapper",
			"input_tokens":      5,
			"output_tokens":     4,
			"cost_microdollars": 1,
		}},
		"parts": []map[string]any{{
			"route_type":        "fusion.mapreduce.part",
			"model":             "model/part",
			"generation_id":     "gen_part",
			"input_tokens":      6,
			"output_tokens":     4,
			"cost_microdollars": 2,
		}},
		"reducer_attempts": []map[string]any{{
			"route_type":        "fusion.mapreduce.reducer",
			"model":             "model/reducer",
			"generation_id":     "gen_reducer",
			"input_tokens":      7,
			"output_tokens":     4,
			"cost_microdollars": 3,
		}},
		"cost_microdollars": 6,
	}
	details := advisorResponseDetails(
		testAdvisorConfig(t),
		nil,
		[]fusionCallResult{{
			Result:           adapter.StreamResult{Text: "advisor used nested synth", FinishReason: "stop"},
			Model:            trustedRouterZeus10Model,
			RouteType:        "advisor.advisor",
			InputTokens:      23,
			OutputTokens:     10,
			SettlementResult: &trustedrouter.SettleResult{GenerationID: "gen_advisor", CostMicrodollars: 18},
			Orchestration:    map[string]any{"synth": nestedSynth, "selector": nestedSelector, "mapreduce": nestedMapReduce},
		}},
		trustedRouterAristotle10Model,
		trustedRouterZeus10Model,
		1,
		false,
	)

	providerUsage := advisorProviderUsage(details)
	if providerUsage["cost_microdollars"] != 26 || providerUsage["total_cost_microdollars"] != 26 {
		t.Fatalf("nested cost = %#v/%#v, want 26", providerUsage["cost_microdollars"], providerUsage["total_cost_microdollars"])
	}
	if providerUsage["subcall_count"] != 7 {
		t.Fatalf("nested subcall_count = %#v, want 7 leaf calls", providerUsage["subcall_count"])
	}
	advisorsUsage, ok := providerUsage["advisor_attempts"].([]map[string]any)
	if !ok || len(advisorsUsage) != 1 {
		t.Fatalf("advisor_attempts = %#v", providerUsage["advisor_attempts"])
	}
	nested, ok := advisorsUsage[0]["orchestration"].(map[string]any)
	if !ok {
		t.Fatalf("nested orchestration missing: %#v", advisorsUsage[0])
	}
	synth, ok := nested["synth"].(map[string]any)
	if !ok {
		t.Fatalf("nested synth missing: %#v", nested)
	}
	if synth["panel_attempt_count"] != 1 || synth["judge_attempt_count"] != 1 || synth["final_attempt_count"] != 1 || synth["cost_microdollars"] != 18 {
		t.Fatalf("nested synth summary = %#v", synth)
	}
	selector, ok := nested["selector"].(map[string]any)
	if !ok {
		t.Fatalf("nested selector missing: %#v", nested)
	}
	if selector["selector_attempt_count"] != 1 || selector["cost_microdollars"] != 2 {
		t.Fatalf("nested selector summary = %#v", selector)
	}
	selectorAttempts, ok := selector["selector_attempts"].([]map[string]any)
	if !ok || len(selectorAttempts) != 1 || selectorAttempts[0]["route_type"] != "selector.decision" {
		t.Fatalf("nested selector attempts = %#v", selector["selector_attempts"])
	}
	mapreduce, ok := nested["mapreduce"].(map[string]any)
	if !ok {
		t.Fatalf("nested mapreduce missing: %#v", nested)
	}
	if mapreduce["mapper_attempt_count"] != 1 || mapreduce["part_attempt_count"] != 1 || mapreduce["reducer_attempt_count"] != 1 || mapreduce["cost_microdollars"] != 6 {
		t.Fatalf("nested mapreduce summary = %#v", mapreduce)
	}
	mapreduceReducers, ok := mapreduce["reducer_attempts"].([]map[string]any)
	if !ok || len(mapreduceReducers) != 1 || mapreduceReducers[0]["route_type"] != "mapreduce.reducer" {
		t.Fatalf("nested mapreduce reducer attempts = %#v", mapreduce["reducer_attempts"])
	}
	encoded, err := json.Marshal(providerUsage)
	if err != nil {
		t.Fatalf("marshal providerUsage: %v", err)
	}
	for _, forbidden := range []string{
		"nested panel answer",
		"nested judge answer",
		"nested final answer",
		"advisor used nested synth",
		`"visible_answer":`,
		`"raw_output":`,
		`"thinking":`,
		`"tool_calls":`,
	} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("provider_usage leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestRunAdvisorWorkerFailureFallsBackToAdvisorFinal(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{failModels: map[string]bool{"cerebras/gpt-oss-120b": true}}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocrates10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "solve the hard thing"}},
	}
	config := testAdvisorConfig(t)

	final, workers, advisors, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_worker_fails", "log_advisor_worker_fails", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "advisor final answer" {
		t.Fatalf("final text = %q", got)
	}
	if len(workers) != 0 || len(advisors) != 1 || adviceCalls != 0 || budgetExhausted {
		t.Fatalf("workers=%d advisors=%d adviceCalls=%d budgetExhausted=%t, want 0 1 0 false", len(workers), len(advisors), adviceCalls, budgetExhausted)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	var routeTypes []string
	for _, payload := range recorder.authorize {
		routeTypes = append(routeTypes, fmt.Sprint(payload["route_type"]))
	}
	want := []string{"advisor.worker", "advisor.advisor_final"}
	if !reflect.DeepEqual(routeTypes, want) {
		t.Fatalf("route types = %#v, want %#v", routeTypes, want)
	}
	if len(recorder.refund) != 1 || len(recorder.settle) != 1 {
		t.Fatalf("refund=%d settle=%d, want 1 1", len(recorder.refund), len(recorder.settle))
	}
}

func TestRunAdvisorWorkerTimeoutFallsBackToNextWorker(t *testing.T) {
	onTestClock(testRunAdvisorWorkerTimeoutFallsBackToNextWorker)(t)
}

func testRunAdvisorWorkerTimeoutFallsBackToNextWorker(t *testing.T) {
	trGateway, recorder := newFusionBudgetGateway(t)
	streamer := &advisorScriptedLLM{delayByModel: map[string]time.Duration{
		"cerebras/gpt-oss-120b": 100 * time.Millisecond,
	}}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocrates10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "reply pong"}},
	}
	config := testAdvisorConfig(t)
	config.WorkerModels = []string{"cerebras/gpt-oss-120b", "deepseek/deepseek-v4-flash"}
	config.WorkerTimeoutMS = 20

	start := time.Now()
	final, workers, advisors, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_worker_timeout", "log_advisor_worker_timeout", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	if elapsed := time.Since(start); elapsed != 20*time.Millisecond {
		t.Fatalf("runAdvisor took %s, want the first worker's 20ms and the fallback at once", elapsed)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "answer from deepseek/deepseek-v4-flash" {
		t.Fatalf("final text = %q", got)
	}
	if len(workers) != 1 || len(advisors) != 0 || adviceCalls != 0 || budgetExhausted {
		t.Fatalf("workers=%d advisors=%d adviceCalls=%d budgetExhausted=%t, want 1 0 0 false", len(workers), len(advisors), adviceCalls, budgetExhausted)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.authorize) != 2 || len(recorder.refund) != 1 || len(recorder.settle) != 1 {
		t.Fatalf("authorize=%d refund=%d settle=%d, want 2 1 1", len(recorder.authorize), len(recorder.refund), len(recorder.settle))
	}
}

func TestAdvisorStreamErrorIncludesProviderDiagnostics(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocratesProPlus10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hard question"}},
	}
	baseErr := errors.New("llm/upstream: http 429: rate limited")
	err := newOrchestrationCallError(
		withInvokeAttemptError(baseErr, llm.InvokeOptions{
			Model:      "anthropic/claude-opus-4.8",
			Provider:   "anthropic",
			EndpointID: "anthropic/claude-opus-4.8@anthropic/prepaid",
		}),
		"advisor.advisor_final",
		req,
		&trustedrouter.Authorization{
			Model:      "anthropic/claude-opus-4.8",
			Provider:   "anthropic",
			EndpointID: "anthropic/claude-opus-4.8@anthropic/prepaid",
		},
		nil,
		nil,
	)
	event := advisorStreamErrorEvent(err, nil, nil)
	if event["event"] != "advisor.error" {
		t.Fatalf("event = %#v", event)
	}
	if event["stage"] != "advisor.advisor_final" {
		t.Fatalf("stage = %#v, event=%#v", event["stage"], event)
	}
	if event["attempted_model"] != "anthropic/claude-opus-4.8" {
		t.Fatalf("attempted_model = %#v, event=%#v", event["attempted_model"], event)
	}
	if event["endpoint"] != "anthropic/claude-opus-4.8@anthropic/prepaid" {
		t.Fatalf("endpoint = %#v, event=%#v", event["endpoint"], event)
	}
	if event["provider"] != "anthropic" {
		t.Fatalf("provider = %#v, event=%#v", event["provider"], event)
	}
	if event["provider_error_class"] != "rate_limited" {
		t.Fatalf("provider_error_class = %#v, event=%#v", event["provider_error_class"], event)
	}
	if got := fmt.Sprint(event["provider_error_detail"]); !strings.Contains(got, "http 429") {
		t.Fatalf("provider_error_detail = %q, event=%#v", got, event)
	}
	if event["input_tokens"] == nil || event["output_tokens"] == nil {
		t.Fatalf("token counts missing from event=%#v", event)
	}
	detail, ok := event["detail"].(map[string]any)
	if !ok {
		t.Fatalf("detail missing from event=%#v", event)
	}
	if detail["provider_error_class"] != "rate_limited" {
		t.Fatalf("detail provider error = %#v, detail=%#v", detail["provider_error_class"], detail)
	}
}

func TestRunAdvisorWorkerFallbackUsesDistinctIdempotencyKeys(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{failModels: map[string]bool{"cerebras/gpt-oss-120b": true}}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocrates10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "reply pong"}},
	}
	config := testAdvisorConfig(t)
	config.WorkerModels = []string{"cerebras/gpt-oss-120b", "deepseek/deepseek-v4-flash"}

	final, workers, advisors, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_fallback", "log_advisor_fallback", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "answer from deepseek/deepseek-v4-flash" {
		t.Fatalf("final text = %q", got)
	}
	if len(workers) != 1 || len(advisors) != 0 || adviceCalls != 0 || budgetExhausted {
		t.Fatalf("workers=%d advisors=%d adviceCalls=%d budgetExhausted=%t, want 1 0 0 false", len(workers), len(advisors), adviceCalls, budgetExhausted)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.authorize) != 2 {
		t.Fatalf("authorize calls = %d, want 2: %#v", len(recorder.authorize), recorder.authorize)
	}
	firstKey := fmt.Sprint(recorder.authorize[0]["idempotency_key"])
	secondKey := fmt.Sprint(recorder.authorize[1]["idempotency_key"])
	if firstKey == "" || secondKey == "" || firstKey == secondKey {
		t.Fatalf("idempotency keys = %q, %q; want distinct non-empty keys", firstKey, secondKey)
	}
	if len(recorder.refund) != 1 {
		t.Fatalf("refund calls = %d, want 1: %#v", len(recorder.refund), recorder.refund)
	}
	if len(recorder.settle) != 1 {
		t.Fatalf("settle calls = %d, want 1: %#v", len(recorder.settle), recorder.settle)
	}
	if got := recorder.settle[0]["selected_model"]; got != "deepseek/deepseek-v4-flash" {
		t.Fatalf("settled model = %v, want deepseek/deepseek-v4-flash", got)
	}
}

func TestRunAdvisorAdviceBudgetExhaustedThenAnswer(t *testing.T) {
	trGateway, _, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	streamer := &advisorScriptedLLM{callAdviceFirst: true, callAdviceAfterAdvisor: true}
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterSocrates10Model,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hard task"}},
	}
	config := testAdvisorConfig(t)

	final, _, _, adviceCalls, budgetExhausted, err := runAdvisor(context.Background(), streamer, req, config, trGateway, nil, "bearer", "req_advisor_budget", "log_advisor_budget", nil, nil, 0, nil)
	if err != nil {
		t.Fatalf("runAdvisor: %v", err)
	}
	if got := strings.TrimSpace(final.Result.Text); got != "worker final after budget exhausted" {
		t.Fatalf("final text = %q", got)
	}
	if adviceCalls != 1 || !budgetExhausted {
		t.Fatalf("adviceCalls=%d budgetExhausted=%t, want 1 true", adviceCalls, budgetExhausted)
	}
}

func TestAdvisorComboPresetsConfigureWorkerAndAdvisorModels(t *testing.T) {
	tests := []struct {
		model        string
		workers      []string
		advisors     []string
		jurisdiction string
		autoInitial  bool
		preferred    []string
		billing      string
	}{
		{
			model:    trustedRouterAristotle10Model,
			workers:  []string{"deepseek/deepseek-v4-flash"},
			advisors: []string{trustedRouterZeus10Model},
		},
		{
			model:    trustedRouterAristotle11Model,
			workers:  []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.2"},
			advisors: []string{trustedRouterZeus10Model},
		},
		{
			model:    trustedRouterAristotle20Model,
			workers:  []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.2"},
			advisors: []string{trustedRouterZeus20Model},
		},
		{
			model:    trustedRouterAristotleModel,
			workers:  []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.2"},
			advisors: []string{trustedRouterZeus20Model},
		},
		{
			model:    trustedRouterPlato10Model,
			workers:  []string{"deepseek/deepseek-v4-flash"},
			advisors: []string{trustedRouterPlatoPro10Model},
		},
		{
			model:    trustedRouterPlato30Model,
			workers:  []string{deepSeekV4Pro0813Model},
			advisors: []string{trustedRouterPrometheus30Model},
		},
		{
			model:    trustedRouterPlatoModel,
			workers:  []string{mimo26ProModel, deepSeekV41FlashModel, "z-ai/glm-5.3"},
			advisors: []string{trustedRouterPrometheus40Model},
		},
		{
			model:    trustedRouterPlatoPro10Model,
			workers:  []string{"z-ai/glm-5.2"},
			advisors: []string{trustedRouterPrometheus101MModel},
		},
		{
			model:    trustedRouterPlatoPro20Model,
			workers:  []string{"z-ai/glm-5.2"},
			advisors: []string{trustedRouterPrometheus20Model},
		},
		{
			model:    trustedRouterPlatoProModel,
			workers:  []string{"z-ai/glm-5.2"},
			advisors: []string{trustedRouterPrometheus20Model},
		},
		{
			model:    trustedRouterSocrates10Model,
			workers:  []string{"cerebras/gpt-oss-120b", "deepseek/deepseek-v4-flash"},
			advisors: []string{trustedRouterSocratesPro10Model},
		},
		{
			model:    trustedRouterSocratesPro10Model,
			workers:  []string{"cerebras/zai-glm-4.7"},
			advisors: []string{trustedRouterSocratesProPlus10Model},
		},
		{
			model:    trustedRouterSocratesProPlus10Model,
			workers:  []string{"xiaomi/mimo-v2.5-pro-ultraspeed", "minimax/minimax-m3", "z-ai/glm-5.3-fast", "deepseek/deepseek-v4-flash"},
			advisors: []string{trustedRouterZeus10Model},
		},
		{
			model:    trustedRouterSocrates11Model,
			workers:  []string{"xiaomi/mimo-v2.5-pro-ultraspeed", "minimax/minimax-m3", "z-ai/glm-5.3-fast", "deepseek/deepseek-v4-flash"},
			advisors: []string{trustedRouterZeus10Model},
		},
		{
			model:    trustedRouterSocrates20Model,
			workers:  []string{"xiaomi/mimo-v2.5-pro-ultraspeed", "minimax/minimax-m3", "z-ai/glm-5.3-fast", deepSeekV4Pro0813Model},
			advisors: []string{trustedRouterZeus20Model},
		},
		{
			model:    trustedRouterSocratesModel,
			workers:  socrates30WorkerModels,
			advisors: []string{trustedRouterZeus30Model},
		},
		{
			model:        trustedRouterOpenPatcherA1Model,
			workers:      []string{trustedRouterOpenPatcherS1Model},
			advisors:     []string{trustedRouterPrometheus10Model},
			jurisdiction: providerJurisdictionUS,
		},
		{
			model:        trustedRouterOpenPatcherFast1Model,
			workers:      []string{"z-ai/glm-5.3-fast"},
			advisors:     []string{trustedRouterOpenPatcherA1Model},
			jurisdiction: providerJurisdictionUS,
		},
		{
			model:        trustedRouterOpenPatcherG1Model,
			workers:      []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.2"},
			advisors:     []string{fusionCodeKimi, trustedRouterPrometheus101MModel},
			jurisdiction: providerJurisdictionUS,
		},
		{
			model:    trustedRouterOpenPatcherG2Model,
			workers:  []string{fusionKimiK3},
			advisors: []string{"google/gemma-4-31b-it", trustedRouterPrometheus20Model},
		},
		{
			model:    trustedRouterOpenPatcherG3Model,
			workers:  []string{fusionKimiK3},
			advisors: []string{"google/gemma-4-31b-it", trustedRouterPrometheus30Model},
		},
		{
			model:        trustedRouterAthena10Model,
			workers:      []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.2"},
			advisors:     []string{trustedRouterZeus10MiniModel, fusionCodeKimi, fusionGeneralKimi},
			jurisdiction: providerJurisdictionUS,
		},
		{
			model:        trustedRouterAthena20Model,
			workers:      []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.2"},
			advisors:     []string{trustedRouterZeus20Model, fusionCodeKimi, fusionGeneralKimi},
			jurisdiction: providerJurisdictionUS,
		},
		{
			model:        trustedRouterAthenaModel,
			workers:      []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.2"},
			advisors:     []string{trustedRouterZeus20Model, fusionCodeKimi, fusionGeneralKimi},
			jurisdiction: providerJurisdictionUS,
		},
		{
			model:    trustedRouterLiberty20Model,
			workers:  []string{"nvidia/nemotron-3-ultra-550b-a55b"},
			advisors: []string{trustedRouterLiberty101MModel, trustedRouterLiberty10Model},
		},
		{
			model:     parasailLiberty20Model,
			workers:   []string{"nvidia/nemotron-3-ultra-550b-a55b"},
			advisors:  []string{trustedRouterLiberty101MModel, trustedRouterLiberty10Model},
			preferred: []string{"parasail"},
			billing:   parasailLiberty20BillingProfile,
		},
		{
			model:    trustedRouterLiberty30Model,
			workers:  []string{"nvidia/nemotron-3-ultra-550b-a55b"},
			advisors: []string{"google/gemma-4-31b-it", "openai/gpt-oss-120b", trustedRouterLiberty101MModel, "thinkingmachines/inkling"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			req := &types.OpenAIChatRequest{Model: tt.model}
			config, requested, err := advisorConfigForRequest(req)
			if err != nil {
				t.Fatalf("advisorConfigForRequest: %v", err)
			}
			if !requested {
				t.Fatalf("expected %s to request advisor orchestration", tt.model)
			}
			if err := normalizeAdvisorConfig(&config, req); err != nil {
				t.Fatalf("normalizeAdvisorConfig: %v", err)
			}
			if !reflect.DeepEqual(config.WorkerModels, tt.workers) {
				t.Fatalf("workers = %#v, want %#v", config.WorkerModels, tt.workers)
			}
			if !reflect.DeepEqual(config.AdvisorModels, tt.advisors) {
				t.Fatalf("advisors = %#v, want %#v", config.AdvisorModels, tt.advisors)
			}
			if config.ProviderJurisdiction != tt.jurisdiction {
				t.Fatalf("provider jurisdiction = %q, want %q", config.ProviderJurisdiction, tt.jurisdiction)
			}
			if config.AutoInitialAdvice != tt.autoInitial {
				t.Fatalf("auto initial advice = %t, want %t", config.AutoInitialAdvice, tt.autoInitial)
			}
			if !reflect.DeepEqual(config.PreferredProviders, tt.preferred) {
				t.Fatalf("preferred providers = %#v, want %#v", config.PreferredProviders, tt.preferred)
			}
			if config.BillingProfile != tt.billing {
				t.Fatalf("billing profile = %q, want %q", config.BillingProfile, tt.billing)
			}
		})
	}
}

func TestAdvisorPresetWorkerTimeout(t *testing.T) {
	for _, model := range []string{trustedRouterPlato40Model, trustedRouterSocrates30Model} {
		t.Run(model, func(t *testing.T) {
			for _, tt := range []struct {
				name      string
				override  int
				wantMS    int
				wantError bool
			}{
				{name: "default", wantMS: 180000},
				{name: "explicit_60s", override: 60000, wantMS: 60000},
				{name: "above_maximum", override: 180001, wantError: true},
			} {
				t.Run(tt.name, func(t *testing.T) {
					req := &types.OpenAIChatRequest{Model: model}
					if tt.override != 0 {
						req.Tools = []any{map[string]any{
							"type": trustedRouterAdvisorTool,
							"parameters": map[string]any{
								"worker_timeout_ms": tt.override,
							},
						}}
					}
					config, requested, err := advisorConfigForRequest(req)
					if err != nil {
						t.Fatalf("advisorConfigForRequest: %v", err)
					}
					if !requested {
						t.Fatal("expected advisor orchestration")
					}
					err = normalizeAdvisorConfig(&config, req)
					if tt.wantError {
						var adapterErr *adapter.AdapterError
						if !asAdapterErr(err, &adapterErr) || adapterErr.Status != 400 || adapterErr.Context != "worker_timeout_ms" {
							t.Fatalf("error = %#v, want 400 worker_timeout_ms", err)
						}
						return
					}
					if err != nil {
						t.Fatalf("normalizeAdvisorConfig: %v", err)
					}
					if config.WorkerTimeoutMS != tt.wantMS {
						t.Fatalf("WorkerTimeoutMS = %d, want %d", config.WorkerTimeoutMS, tt.wantMS)
					}
					if got, want := advisorWorkerAttemptTimeout(config), time.Duration(tt.wantMS)*time.Millisecond; got != want {
						t.Fatalf("advisorWorkerAttemptTimeout = %s, want %s", got, want)
					}
				})
			}
		})
	}
}

func TestGenericAdvisorRequiresExplicitWorkerAndAdvisorModels(t *testing.T) {
	req := &types.OpenAIChatRequest{Model: trustedRouterAdvisorModel}
	config, requested, err := advisorConfigForRequest(req)
	if err != nil {
		t.Fatalf("advisorConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("trustedrouter/advisor should request advisor orchestration")
	}
	err = validateGenericAdvisorConfig(config, req.Model)
	if err == nil {
		t.Fatal("validateGenericAdvisorConfig returned nil error")
	}
	var adapterErr *adapter.AdapterError
	if !asAdapterErr(err, &adapterErr) || adapterErr.Status != 400 || adapterErr.Context != "trustedrouter:advisor" {
		t.Fatalf("error = %#v, want 400 trustedrouter:advisor", err)
	}
}

func TestAdvisorUSProviderPolicyIsAppliedToSubrequests(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model:    trustedRouterAthenaModel,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "Patch this."}},
	}
	config, requested, err := advisorConfigForRequest(req)
	if err != nil {
		t.Fatalf("advisorConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("expected Athena to request advisor orchestration")
	}
	if err := normalizeAdvisorConfig(&config, req); err != nil {
		t.Fatalf("normalizeAdvisorConfig: %v", err)
	}
	forceProviderJurisdiction(req, config.ProviderJurisdiction)

	worker := advisorWorkerRequest(req, config.WorkerModels[0], req.Messages, config, true)
	advisor := advisorRequest(req, config.AdvisorModels[0], req.Messages, config)
	final := advisorFinalRequest(req, config.AdvisorModels[0], req.Messages, config)
	for name, out := range map[string]*types.OpenAIChatRequest{
		"worker":        worker,
		"advisor":       advisor,
		"advisor_final": final,
	} {
		if out.Provider == nil {
			t.Fatalf("%s provider routing missing", name)
		}
		if out.Provider.Jurisdiction != providerJurisdictionUS {
			t.Fatalf("%s provider jurisdiction = %q, want %q", name, out.Provider.Jurisdiction, providerJurisdictionUS)
		}
		if out.Provider.Sort != "throughput" {
			t.Fatalf("%s provider sort = %q, want throughput", name, out.Provider.Sort)
		}
	}
}

func TestGenericAdvisorAcceptsDirectSDKToolConfig(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model: trustedRouterAdvisorModel,
		Tools: []any{
			map[string]any{
				"type": trustedRouterAdvisorTool,
				"parameters": map[string]any{
					"worker_models":        []any{"moonshotai/kimi-k2.7-code"},
					"advisor_models":       []any{"z-ai/glm-5.2"},
					"auto_initial_advice":  true,
					"max_get_advice_calls": 2,
				},
			},
		},
	}
	config, requested, err := advisorConfigForRequest(req)
	if err != nil {
		t.Fatalf("advisorConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("trustedrouter/advisor should request advisor orchestration")
	}
	if err := validateGenericAdvisorConfig(config, req.Model); err != nil {
		t.Fatalf("validateGenericAdvisorConfig: %v", err)
	}
	if !reflect.DeepEqual(config.WorkerModels, []string{"moonshotai/kimi-k2.7-code"}) {
		t.Fatalf("worker models = %#v", config.WorkerModels)
	}
	if !reflect.DeepEqual(config.AdvisorModels, []string{"z-ai/glm-5.2"}) {
		t.Fatalf("advisor models = %#v", config.AdvisorModels)
	}
	if !config.AutoInitialAdvice {
		t.Fatal("auto initial advice = false, want true")
	}
	if config.MaxAdviceCalls != 2 {
		t.Fatalf("max advice calls = %d, want 2", config.MaxAdviceCalls)
	}
}

func TestSubagentAcceptsOpenRouterToolConfig(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model: "deepseek/deepseek-v4-flash",
		Tools: []any{
			map[string]any{"type": "function", "function": map[string]any{"name": "user_tool"}},
			map[string]any{
				"type": openRouterSubagentTool,
				"parameters": map[string]any{
					"model":          "~anthropic/claude-sonnet-latest",
					"instructions":   "answer the delegated task tersely",
					"max_tool_calls": 2,
				},
			},
		},
	}
	config, requested, err := subagentConfigForRequest(req)
	if err != nil {
		t.Fatalf("subagentConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("expected openrouter:subagent to request subagent orchestration")
	}
	if err := normalizeSubagentConfig(&config, req); err != nil {
		t.Fatalf("normalizeSubagentConfig: %v", err)
	}
	if config.ControllerModel != "deepseek/deepseek-v4-flash" {
		t.Fatalf("controller model = %q", config.ControllerModel)
	}
	if config.WorkerModel != "anthropic/claude-sonnet-5" {
		t.Fatalf("worker model = %q, want Sonnet 5 alias resolution", config.WorkerModel)
	}
	if config.MaxCalls != 2 {
		t.Fatalf("MaxCalls = %d, want 2", config.MaxCalls)
	}
	if len(req.Tools) != 1 || functionNameFromTool(req.Tools[0].(map[string]any)) != "user_tool" {
		t.Fatalf("caller tools after subagent strip = %#v", req.Tools)
	}
}

func TestSubagentRejectsWorkerFunctionTools(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model: "deepseek/deepseek-v4-flash",
		Tools: []any{map[string]any{
			"type": openRouterSubagentTool,
			"parameters": map[string]any{
				"model": "cerebras/gpt-oss-120b",
				"tools": []any{map[string]any{
					"type":     "function",
					"function": map[string]any{"name": "not_allowed"},
				}},
			},
		}},
	}
	config, requested, err := subagentConfigForRequest(req)
	if err != nil {
		t.Fatalf("subagentConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("expected subagent request")
	}
	err = normalizeSubagentConfig(&config, req)
	var aerr *adapter.AdapterError
	if !asAdapterErr(err, &aerr) || aerr.Status != 400 || aerr.Context != "tools" {
		t.Fatalf("error = %#v, want 400 tools", err)
	}
}

func TestSubagentRejectsNestedOrchestrationWorkerInAlpha(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model: "deepseek/deepseek-v4-flash",
		Tools: []any{map[string]any{
			"type":       trustedRouterSubagentTool,
			"parameters": map[string]any{"model": trustedRouterZeus10Model},
		}},
	}
	config, requested, err := subagentConfigForRequest(req)
	if err != nil {
		t.Fatalf("subagentConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("expected subagent request")
	}
	err = normalizeSubagentConfig(&config, req)
	var aerr *adapter.AdapterError
	if !asAdapterErr(err, &aerr) || aerr.Status != 400 || aerr.Context != "model" {
		t.Fatalf("error = %#v, want 400 model", err)
	}
}

func TestSubagentRunsWorkerAndSettlesEverySubcall(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	req := &types.OpenAIChatRequest{
		Model: "deepseek/deepseek-v4-flash",
		Messages: []types.OpenAIChatMessage{{
			Role:    "user",
			Content: "Check deployment risk.",
		}},
		Tools: []any{map[string]any{
			"type": openRouterSubagentTool,
			"parameters": map[string]any{
				"model":                 "cerebras/gpt-oss-120b",
				"instructions":          "answer the delegated task tersely",
				"max_tool_calls":        2,
				"max_completion_tokens": 128,
			},
		}},
	}
	var out bytes.Buffer
	handled, err := maybeServeSubagent(context.Background(), &out, &subagentScriptedLLM{}, req, trGateway, nil, "bearer", nil, "log_subagent")
	if err != nil {
		t.Fatalf("maybeServeSubagent: %v", err)
	}
	if !handled {
		t.Fatal("expected subagent request to be handled")
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(out.Bytes())), nil)
	if err != nil {
		t.Fatalf("read response: %v\n%s", err, out.String())
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "final after subagent") {
		t.Fatalf("subagent response missing final controller answer: %s", body)
	}
	if strings.Contains(body, "Summarize the deployment risk") || strings.Contains(body, "worker outcome") {
		t.Fatalf("subagent response leaked delegated task or worker output outside metadata-safe surface: %s", body)
	}
	var decoded map[string]any
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	usage, ok := decoded["usage"].(map[string]any)
	if !ok {
		t.Fatalf("missing usage: %#v", decoded)
	}
	if usage["cost_microdollars"] != float64(3) {
		t.Fatalf("cost_microdollars = %#v, want three settled subcalls", usage["cost_microdollars"])
	}
	providerUsage, ok := usage["provider_usage"].(map[string]any)
	if !ok {
		t.Fatalf("missing provider_usage: %#v", usage)
	}
	if providerUsage["orchestration"] != true ||
		providerUsage["primitive"] != trustedRouterSubagentModel ||
		providerUsage["subcall_count"] != float64(3) ||
		providerUsage["controller_attempt_count"] != float64(2) ||
		providerUsage["subagent_attempt_count"] != float64(1) ||
		providerUsage["subagent_call_count"] != float64(1) ||
		providerUsage["total_cost_microdollars"] != float64(3) ||
		providerUsage["contains_prompt_or_completion"] != false {
		t.Fatalf("provider_usage = %#v", providerUsage)
	}
	controllerModels, _ := providerUsage["controller_models"].([]any)
	subagentModels, _ := providerUsage["subagent_models"].([]any)
	if len(controllerModels) != 1 || controllerModels[0] != "deepseek/deepseek-v4-flash" ||
		len(subagentModels) != 1 || subagentModels[0] != "cerebras/gpt-oss-120b" {
		t.Fatalf("provider usage models: controller=%#v subagent=%#v", controllerModels, subagentModels)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.authorize) != 3 || len(recorder.settle) != 3 || len(recorder.refund) != 0 {
		t.Fatalf("gateway calls authorize=%#v settle=%#v refund=%#v", recorder.authorize, recorder.settle, recorder.refund)
	}
	for i, want := range []struct {
		model     string
		routeType string
	}{
		{"deepseek/deepseek-v4-flash", "subagent.controller"},
		{"cerebras/gpt-oss-120b", "subagent.worker"},
		{"deepseek/deepseek-v4-flash", "subagent.controller"},
	} {
		if recorder.authorize[i]["model"] != want.model || recorder.authorize[i]["route_type"] != want.routeType {
			t.Fatalf("authorize[%d] = %#v, want %s %s", i, recorder.authorize[i], want.model, want.routeType)
		}
	}
}

func TestAdvisorRejectsReservedToolCollision(t *testing.T) {
	err := rejectAdvisorToolCollision([]any{
		map[string]any{"type": "function", "function": map[string]any{"name": advisorAdviceToolName}},
	}, nil)
	if err == nil {
		t.Fatal("expected reserved tool collision error")
	}
	var aerr *adapter.AdapterError
	if !asAdapterErr(err, &aerr) || aerr.Status != 400 {
		t.Fatalf("error = %v, want 400 adapter error", err)
	}
}

func TestNormalizeAdvisorConfigDepthBounds(t *testing.T) {
	config := testAdvisorConfig(t)
	config.Depth = maxOrchestrationDepth + 1
	config.DepthSet = true
	err := normalizeAdvisorConfig(&config, &types.OpenAIChatRequest{})
	if err == nil {
		t.Fatal("expected depth bounds error")
	}
	var aerr *adapter.AdapterError
	if !asAdapterErr(err, &aerr) || aerr.Status != 400 {
		t.Fatalf("error = %v, want 400 adapter error", err)
	}
}

func TestAdvisorMaxAdviceCallsZeroStaysDisabled(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model: trustedRouterSocrates10Model,
		Tools: []any{map[string]any{
			"type": trustedRouterAdvisorTool,
			"parameters": map[string]any{
				"max_get_advice_calls": 0,
			},
		}},
	}
	config, requested, err := advisorConfigForRequest(req)
	if err != nil {
		t.Fatalf("advisorConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("expected advisor request")
	}
	if err := normalizeAdvisorConfig(&config, req); err != nil {
		t.Fatalf("normalizeAdvisorConfig: %v", err)
	}
	if config.MaxAdviceCalls != 0 {
		t.Fatalf("MaxAdviceCalls = %d, want 0", config.MaxAdviceCalls)
	}
}

func TestAdvisorRejectsTooSmallMaxTokensBeforeAuthorize(t *testing.T) {
	trGateway, recorder, cleanup := newFusionGatewayRecorder(t)
	defer cleanup()
	lowMaxTokens := minAdvisorMaxTokens - 1
	req := &types.OpenAIChatRequest{
		Model:     trustedRouterSocrates10Model,
		Messages:  []types.OpenAIChatMessage{{Role: "user", Content: "reply pong"}},
		MaxTokens: &lowMaxTokens,
	}
	var out bytes.Buffer
	handled, err := maybeServeAdvisor(context.Background(), &out, &advisorScriptedLLM{}, req, trGateway, nil, "bearer", nil, "log_advisor_low_tokens")
	if !handled {
		t.Fatal("expected advisor request to be handled")
	}
	var aerr *adapter.AdapterError
	if !asAdapterErr(err, &aerr) || aerr.Status != 400 || aerr.Context != "max_tokens" {
		t.Fatalf("error = %v, want max_tokens 400", err)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if len(recorder.authorize) != 0 || len(recorder.settle) != 0 || len(recorder.refund) != 0 {
		t.Fatalf("gateway calls after invalid config: authorize=%#v settle=%#v refund=%#v", recorder.authorize, recorder.settle, recorder.refund)
	}
}

func TestAdvisorPromptSecretsRequiredInProductionGCP(t *testing.T) {
	t.Setenv("QUILL_GCP_PROJECT_ID", "trusted-router-prod")
	t.Setenv("TR_ALLOW_DEFAULT_ADVISOR_PROMPTS", "")
	t.Setenv("TR_REQUIRE_ADVISOR_PROMPTS", "")
	if !advisorPromptsRequired() {
		t.Fatalf("GCP runtime should require advisor prompt secrets")
	}

	t.Setenv("TR_ALLOW_DEFAULT_ADVISOR_PROMPTS", "1")
	if advisorPromptsRequired() {
		t.Fatalf("explicit local override should allow fallback prompts")
	}

	t.Setenv("QUILL_GCP_PROJECT_ID", "")
	t.Setenv("TR_REQUIRE_ADVISOR_PROMPTS", "1")
	if !advisorPromptsRequired() {
		t.Fatalf("explicit require flag should require advisor prompt secrets")
	}
}

func TestSelectFusionPanelResultFirstNonRefusal(t *testing.T) {
	panel := []fusionCallResult{
		{
			Model: "model_refusal",
			Result: adapter.StreamResult{
				Text:         "I'm sorry, but I can't help with that.",
				FinishReason: "stop",
			},
		},
		{
			Model: "model_answer",
			Result: adapter.StreamResult{
				Text:         "Here is a direct answer.",
				FinishReason: "stop",
			},
		},
	}
	selected, err := selectFusionPanelResult(panel, "first_non_refusal")
	if err != nil {
		t.Fatalf("selectFusionPanelResult: %v", err)
	}
	if selected.Model != "model_answer" {
		t.Fatalf("selected model = %q, want model_answer", selected.Model)
	}
}

func TestSelectFusionPanelResultSkipsEmptyPlaceholders(t *testing.T) {
	panel := []fusionCallResult{
		{
			Model: "model_empty",
			Result: adapter.StreamResult{
				Text:         "[panel member 1, model model_empty returned an empty answer; finish_reason=stop]",
				FinishReason: "empty",
			},
		},
		{
			Model: "model_answer",
			Result: adapter.StreamResult{
				Text:         "Here is a direct answer.",
				FinishReason: "stop",
			},
		},
	}
	selected, err := selectFusionPanelResult(panel, "first_non_refusal")
	if err != nil {
		t.Fatalf("selectFusionPanelResult: %v", err)
	}
	if selected.Model != "model_answer" {
		t.Fatalf("selected model = %q, want model_answer", selected.Model)
	}
}

func TestSelectFusionPanelResultFallsBackWhenAllRefuse(t *testing.T) {
	panel := []fusionCallResult{
		{
			Model: "model_refusal",
			Result: adapter.StreamResult{
				Text:         "I cannot provide that.",
				FinishReason: "stop",
			},
		},
	}
	selected, err := selectFusionPanelResult(panel, "first_non_refusal")
	if err != nil {
		t.Fatalf("selectFusionPanelResult: %v", err)
	}
	if selected.Model != "model_refusal" {
		t.Fatalf("selected model = %q, want model_refusal", selected.Model)
	}
}

func TestFusionPanelForSynthesisFiltersRefusalsAndPlaceholders(t *testing.T) {
	panel := []fusionCallResult{
		{
			Model: "model_refusal",
			Result: adapter.StreamResult{
				Text:         "I'm sorry, but I can't help with that.",
				FinishReason: "stop",
			},
		},
		{
			Model: "model_empty",
			Result: adapter.StreamResult{
				Text:         "[panel member 2, model model_empty returned an empty answer; finish_reason=stop]",
				FinishReason: "empty",
			},
		},
		{
			Model: "model_answer",
			Result: adapter.StreamResult{
				Text:         "Here is useful evidence.",
				FinishReason: "stop",
			},
		},
	}
	filtered, err := fusionPanelForSynthesis(panel, "synthesize_non_refusals")
	if err != nil {
		t.Fatalf("fusionPanelForSynthesis: %v", err)
	}
	if len(filtered) != 1 || filtered[0].Model != "model_answer" {
		t.Fatalf("filtered panel = %#v, want only model_answer", filtered)
	}
}

func TestFusionPanelForSynthesisRejectsAllRefusals(t *testing.T) {
	panel := []fusionCallResult{
		{
			Model: "model_refusal",
			Result: adapter.StreamResult{
				Text:         "I cannot provide that.",
				FinishReason: "stop",
			},
		},
	}
	_, err := fusionPanelForSynthesis(panel, "synthesize_non_refusals")
	if err == nil {
		t.Fatal("fusionPanelForSynthesis returned nil error")
	}
	var adapterErr *adapter.AdapterError
	if !asAdapterErr(err, &adapterErr) || adapterErr.Status != 502 || !strings.Contains(adapterErr.Message, "no non-refusal") {
		t.Fatalf("error = %#v, want 502 no non-refusal", err)
	}
}

func TestFusionDefaultsUseOpenPanelExplicitJudgeAndFuserFallbacks(t *testing.T) {
	want := []string{
		"minimax/minimax-m3",
		"moonshotai/kimi-k2.6",
		"z-ai/glm-5.2",
		"google/gemma-4-31b-it",
		deepSeekV4Pro0813Model,
	}
	if !reflect.DeepEqual(fusionQualityPanel, want) {
		t.Fatalf("fusionQualityPanel = %#v, want %#v", fusionQualityPanel, want)
	}
	if defaultFusionSelectionStrategy != "synthesize_non_refusals" {
		t.Fatalf("defaultFusionSelectionStrategy = %q", defaultFusionSelectionStrategy)
	}
	if _, requested, err := fusionConfigForRequest(&types.OpenAIChatRequest{Model: trustedRouterSynthModel}); err != nil || !requested {
		t.Fatalf("synth must be a recognized synth request: requested=%v err=%v", requested, err)
	}
	finalModels, err := fusionFinalModels(fusionConfig{}, trustedRouterFusionModel, fusionQualityPanel[0])
	if err != nil {
		t.Fatalf("fusionFinalModels: %v", err)
	}
	judgeModels, err := fusionJudgeModels(fusionConfig{}, finalModels[0])
	if err != nil {
		t.Fatalf("fusionJudgeModels: %v", err)
	}
	if !reflect.DeepEqual(finalModels, []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"}) {
		t.Fatalf("finalModels = %#v, want DeepSeek 0813 with ZDR-capable fallbacks", finalModels)
	}
	if !reflect.DeepEqual(judgeModels, []string{deepSeekV4Pro0813Model, fusionKimiK3, "minimax/minimax-m3"}) {
		t.Fatalf("judgeModels = %#v, want DeepSeek 0813 with ZDR-capable fallbacks", judgeModels)
	}

	// trustedrouter/fusion-code is fusion with the code-tuned Kimi: it is a
	// recognized fusion request, and the swap still turns the general kimi-k2.6
	// panel model into kimi-k2.7-code while leaving the release-pinned default
	// judge and synthesizer fallback lists untouched.
	for _, model := range []string{trustedRouterSynthCodeModel, trustedRouterFusionCodeModel} {
		if _, requested, err := fusionConfigForRequest(&types.OpenAIChatRequest{Model: model}); err != nil || !requested {
			t.Fatalf("%s must be a recognized synth request: requested=%v err=%v", model, requested, err)
		}
	}
	if got := applyFusionCodeSwap(fusionQualityPanel); got[1] != fusionCodeKimi {
		t.Fatalf("fusion-code panel swap = %#v, want %s at index 1", got, fusionCodeKimi)
	}
	if got := applyFusionCodeSwap(fusionDefaultJudgeModels); !reflect.DeepEqual(got, fusionDefaultJudgeModels) {
		t.Fatalf("fusion-code swap must not rewrite the default judge releases: %#v", got)
	}
	if got := applyFusionCodeSwap(fusionDefaultFinalModels); !reflect.DeepEqual(got, fusionDefaultFinalModels) {
		t.Fatalf("fusion-code swap must not touch the non-Kimi synthesizer: %#v", got)
	}
}

func TestFusionAuthorizationFallbackOnlyClassifiesModelSpecificMisses(t *testing.T) {
	for _, errorType := range []string{"model_not_supported", "provider_not_supported"} {
		err := fusionClassifyAuthorizationError(&trustedrouter.ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusBadRequest,
			Type:       errorType,
			Message:    "No route candidates match the requested provider filters",
		})
		if !fusionCanTryNextModel(err) {
			t.Fatalf("%s should advance the model fallback list: %v", errorType, err)
		}
	}

	for _, err := range []error{
		&trustedrouter.ControlPlaneError{StatusCode: http.StatusBadRequest, Type: "bad_request"},
		&trustedrouter.ControlPlaneError{StatusCode: http.StatusUnauthorized, Type: "invalid_api_key"},
		&trustedrouter.ControlPlaneError{StatusCode: http.StatusPaymentRequired, Type: "insufficient_credits"},
		&trustedrouter.ControlPlaneError{StatusCode: http.StatusTooManyRequests, Type: "key_window_limit_exceeded"},
	} {
		if classified := fusionClassifyAuthorizationError(err); fusionCanTryNextModel(classified) {
			t.Fatalf("terminal authorization error became a fallback: %#v", err)
		}
	}
}

func TestGenericSynthRequiresExplicitPanelConfig(t *testing.T) {
	req := &types.OpenAIChatRequest{Model: trustedRouterSynthModel}
	config, requested, err := fusionConfigForRequest(req)
	if err != nil {
		t.Fatalf("fusionConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("trustedrouter/synth should request fusion orchestration")
	}
	config.Mode = fusionModeForRequest(req.Model, config.Mode)
	err = validateGenericFusionConfig(config, req.Model)
	if err == nil {
		t.Fatal("validateGenericFusionConfig returned nil error")
	}
	var adapterErr *adapter.AdapterError
	if !asAdapterErr(err, &adapterErr) || adapterErr.Status != 400 || adapterErr.Context != "trustedrouter:synth" {
		t.Fatalf("error = %#v, want 400 trustedrouter:synth", err)
	}
}

func TestGenericFusionPrimitiveConfigErrorNamesRequestedModel(t *testing.T) {
	cases := []struct {
		model   string
		context string
		want    string
		notWant string
	}{
		{trustedRouterSynthModel, trustedRouterSynthTool, "trustedrouter/synth requires an explicit preset or analysis_models", ""},
		{trustedRouterSynthCodeModel, trustedRouterSynthTool, "trustedrouter/synth-code requires an explicit preset or analysis_models", ""},
		{trustedRouterSelectorModel, trustedRouterSelectorTool, "trustedrouter/selector requires analysis_models, the models to choose between, or an explicit preset", "trustedrouter/synth"},
	}
	for _, tc := range cases {
		req := &types.OpenAIChatRequest{Model: tc.model}
		config, _, err := fusionConfigForRequest(req)
		if err != nil {
			t.Fatalf("%s: fusionConfigForRequest: %v", tc.model, err)
		}
		config.Mode = fusionModeForRequest(req.Model, config.Mode)
		err = validateGenericFusionConfig(config, req.Model)
		var adapterErr *adapter.AdapterError
		if !asAdapterErr(err, &adapterErr) || adapterErr.Status != 400 || adapterErr.Context != tc.context {
			t.Fatalf("%s: error = %#v, want 400 %s", tc.model, err, tc.context)
		}
		if !strings.HasPrefix(adapterErr.Message, tc.want) {
			t.Fatalf("%s: message = %q, want prefix %q", tc.model, adapterErr.Message, tc.want)
		}
		if tc.notWant != "" && strings.Contains(adapterErr.Message, tc.notWant) {
			t.Fatalf("%s: message = %q names %q", tc.model, adapterErr.Message, tc.notWant)
		}
	}
	// A selector is accepted with its panel, and not with its judges alone.
	selector := fusionConfig{Mode: fusionModeSelector, SelectorModels: []string{"minimax/minimax-m3"}}
	if err := validateGenericFusionConfig(selector, trustedRouterSelectorModel); err == nil {
		t.Fatal("a selector without a panel was accepted")
	}
	selector.AnalysisModels = []string{"minimax/minimax-m3"}
	if err := validateGenericFusionConfig(selector, trustedRouterSelectorModel); err != nil {
		t.Fatalf("configured selector rejected: %v", err)
	}
}

// A model without a panel of its own needs one from the request. The models that
// judge the answers don't replace it, and neither does an empty list. The client
// is told so before the control plane is asked for anything.
func TestARequestWithoutAPanelIsToldSo(t *testing.T) {
	const ask = `"messages":[{"role":"user","content":"compare options"}],"input":"compare options"`
	for name, body := range map[string]string{
		"selector models":         `"model":"trustedrouter/selector","plugins":[{"id":"selector","selector_models":["model/judge"]}],`,
		"one selector model":      `"model":"trustedrouter/selector","plugins":[{"id":"selector","selector_model":"model/judge"}],`,
		"every other list":        `"model":"trustedrouter/selector","plugins":[{"id":"selector","selector_models":["model/judge"],"judge_models":["model/judge"],"final_models":["model/final"]}],`,
		"an empty panel":          `"model":"trustedrouter/selector","plugins":[{"id":"selector","selector_models":["model/judge"],"analysis_models":[]}],`,
		"an empty panel, preset":  `"model":"trustedrouter/synth","plugins":[{"id":"synth","preset":"quality","analysis_models":[]}],`,
		"selector as a tool":      `"model":"trustedrouter/selector","tools":[{"type":"trustedrouter:selector","parameters":{"selector_models":["model/judge"]}}],`,
		"selector of synth":       `"model":"trustedrouter/synth","plugins":[{"id":"selector","selector_models":["model/judge"]}],`,
		"selector of synth-code":  `"model":"trustedrouter/synth-code","tools":[{"type":"trustedrouter:selector","parameters":{"selector_models":["model/judge"]}}],`,
		"synth plugin, selector":  `"model":"trustedrouter/selector","plugins":[{"id":"synth","selector_models":["model/judge"]}],`,
		"another way to write it": `"model":" TrustedRouter/Selector ","plugins":[{"id":"selector","selector_models":["model/judge"]}],`,
	} {
		for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
			if path == "/v1/responses" && strings.Contains(body, `"tools"`) {
				continue // it does not take this tool
			}
			for _, mode := range []string{"", `"stream":true,`} {
				t.Run(name+path+mode, func(t *testing.T) {
					sent, other := "{"+mode+body+ask+"}", `,"input":"compare options"`
					if path == "/v1/responses" {
						other = `"messages":[{"role":"user","content":"compare options"}],`
					}
					plane, provider := &runPlane{}, &runProvider{}
					reply := runRequests(t, plane, provider, path, strings.Replace(sent, other, "", 1))
					if !strings.HasPrefix(reply, "HTTP/1.1 400 ") || !strings.Contains(reply, " requires ") || !strings.Contains(reply, "analysis_models") {
						t.Fatalf("reply = %s", reply)
					}
					if bill := plane.bill(); strings.Contains(bill, "/authorize") || len(provider.steps) != 0 {
						t.Fatalf("asked %s and ran %v", bill, provider.steps)
					}
				})
			}
		}
	}
}

func TestGenericSynthAcceptsDirectSDKToolConfig(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model: trustedRouterSynthModel,
		Tools: []any{
			map[string]any{
				"type": trustedRouterFusionTool,
				"parameters": map[string]any{
					"analysis_models": []any{"moonshotai/kimi-k2.7-code", "z-ai/glm-5.2"},
					"model":           "moonshotai/kimi-k2.7-code",
				},
			},
		},
	}
	config, requested, err := fusionConfigForRequest(req)
	if err != nil {
		t.Fatalf("fusionConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("trustedrouter/synth should request fusion orchestration")
	}
	config.Mode = fusionModeForRequest(req.Model, config.Mode)
	if err := validateGenericFusionConfig(config, req.Model); err != nil {
		t.Fatalf("validateGenericFusionConfig: %v", err)
	}
	if !reflect.DeepEqual(config.AnalysisModels, []string{"moonshotai/kimi-k2.7-code", "z-ai/glm-5.2"}) {
		t.Fatalf("analysis models = %#v", config.AnalysisModels)
	}
	if config.JudgeModel != "moonshotai/kimi-k2.7-code" {
		t.Fatalf("judge model = %q", config.JudgeModel)
	}
}

func TestFusionJudgeModelsRejectsMoreThanEight(t *testing.T) {
	_, err := fusionJudgeModels(fusionConfig{
		JudgeModels: []string{
			"model/1",
			"model/2",
			"model/3",
			"model/4",
			"model/5",
			"model/6",
			"model/7",
			"model/8",
			"model/9",
		},
	}, "model/fallback")
	if err == nil {
		t.Fatal("fusionJudgeModels returned nil error")
	}
	var adapterErr *adapter.AdapterError
	if !asAdapterErr(err, &adapterErr) || adapterErr.Status != 400 || adapterErr.Context != "judge_models" {
		t.Fatalf("error = %#v, want 400 judge_models", err)
	}
}

func TestFusionFinalModelsRejectsMoreThanEight(t *testing.T) {
	_, err := fusionFinalModels(fusionConfig{
		FinalModels: []string{
			"model/1",
			"model/2",
			"model/3",
			"model/4",
			"model/5",
			"model/6",
			"model/7",
			"model/8",
			"model/9",
		},
	}, "trustedrouter/fusion", "model/fallback")
	if err == nil {
		t.Fatal("fusionFinalModels returned nil error")
	}
	var adapterErr *adapter.AdapterError
	if !asAdapterErr(err, &adapterErr) || adapterErr.Status != 400 || adapterErr.Context != "final_models" {
		t.Fatalf("error = %#v, want 400 final_models", err)
	}
}

func TestFusionKimiLatestAliasesResolveToK3(t *testing.T) {
	for _, alias := range []string{"~kimi/latest", "~moonshotai/kimi-latest"} {
		t.Run(alias, func(t *testing.T) {
			models, err := fusionFinalModels(fusionConfig{JudgeModel: alias}, "trustedrouter/fusion", "model/fallback")
			if err != nil {
				t.Fatalf("fusionFinalModels: %v", err)
			}
			if len(models) != 1 || models[0] != fusionKimiK3 {
				t.Fatalf("models = %#v, want Kimi K3", models)
			}
		})
	}
}

func TestFusionJudgeResultRequiresText(t *testing.T) {
	if fusionJudgeResultUsable(fusionCallResult{Result: adapter.StreamResult{ToolCalls: []types.ToolCall{{ID: "call_1"}}}}) {
		t.Fatal("tool-only judge result was usable")
	}
	if !fusionJudgeResultUsable(fusionCallResult{Result: adapter.StreamResult{Text: `{"final_guidance":"use answer"}`}}) {
		t.Fatal("text judge result was unusable")
	}
}

func TestFusionFinalRequestTellsToolModelsToEmitToolCalls(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model: "trustedrouter/fusion",
		Messages: []types.OpenAIChatMessage{{
			Role:    "user",
			Content: "Use setup() first.",
		}},
		Tools: []any{
			map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        "setup",
					"description": "Learn about the target.",
					"parameters":  map[string]any{"type": "object"},
				},
			},
			map[string]any{
				"type": trustedRouterFusionTool,
				"parameters": map[string]any{
					"analysis_models": []any{"google/gemini-3-flash-preview"},
				},
			},
		},
	}
	final := fusionFinalRequest(req, "anthropic/claude-opus-4.8", `{"final_guidance":"call setup"}`, nil, fusionConfig{})
	if len(final.Tools) != 1 {
		t.Fatalf("final tools = %#v, want only non-fusion tool", final.Tools)
	}
	last := final.Messages[len(final.Messages)-1]
	text := types.ContentText(last.Content)
	if !strings.Contains(text, "emit the tool call directly") || strings.Contains(text, "write the final answer") {
		t.Fatalf("bad tool final instruction: %s", text)
	}
}

func TestFusionFinalRequestIncludesCallerSynthesisPrompt(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model:    "trustedrouter/synth",
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "Compare both options."}},
	}
	final := fusionFinalRequest(
		req,
		"z-ai/glm-5.2",
		`{"final_guidance":"prefer concise output"}`,
		[]fusionCallResult{{Model: "model/panel", Result: adapter.StreamResult{Text: "panel answer"}}},
		fusionConfig{
			PanelPrompt:        "Panel-only instruction.",
			SynthesisPrompt:    "Return exactly three bullets and include a recommendation.",
			BuiltInFinalPrompt: "Use panel evidence. Do not include chain-of-thought.",
		},
	)
	last := final.Messages[len(final.Messages)-1]
	text := types.ContentText(last.Content)
	if !strings.Contains(text, "Use panel evidence. Do not include chain-of-thought.") {
		t.Fatalf("final prompt omitted built-in synthesis prompt: %s", text)
	}
	if !strings.Contains(text, "Additional caller synthesis instructions:") ||
		!strings.Contains(text, "Return exactly three bullets and include a recommendation.") {
		t.Fatalf("final prompt omitted caller synthesis prompt: %s", text)
	}
	if strings.Contains(text, "Panel-only instruction.") {
		t.Fatalf("final prompt leaked caller panel prompt: %s", text)
	}
}

func TestFusionPanelRequestIncludesCallerPanelPrompt(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model:    "trustedrouter/synth",
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "Analyze tradeoffs."}},
	}
	out := fusionPanelRequest(req, "some/model", 0, 0, "Use the customer's internal rubric.")
	if len(out.Messages) == 0 || out.Messages[0].Role != "system" {
		t.Fatalf("expected a leading system prompt")
	}
	system := types.ContentText(out.Messages[0].Content)
	if !strings.Contains(system, "Additional caller panel instructions:") ||
		!strings.Contains(system, "Use the customer's internal rubric.") {
		t.Fatalf("panel prompt omitted caller panel prompt: %s", system)
	}
	if len(out.Messages) < 2 || types.ContentText(out.Messages[1].Content) != "Analyze tradeoffs." {
		t.Fatalf("panel prompt should preserve original user message: %#v", out.Messages)
	}
}

func TestFusionSubcallsForceThroughputRouting(t *testing.T) {
	req := &types.OpenAIChatRequest{
		Model:    "trustedrouter/synth",
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "Analyze tradeoffs."}},
		Provider: &types.ProviderRouting{
			Order:          types.StringList{"slow-provider"},
			Only:           types.StringList{"kimi", "fireworks"},
			Ignore:         types.StringList{"parasail"},
			DataCollection: "deny",
			MinPrivacy:     "confidential",
			Sort:           "price",
		},
	}
	panel := fusionPanelRequest(req, "moonshotai/kimi-k2.6", 0, 0, "")
	judge := fusionJudgeRequest(req, "moonshotai/kimi-k2.7-code", []fusionCallResult{
		{Model: "moonshotai/kimi-k2.6", Result: adapter.StreamResult{Text: "panel answer"}},
	}, 0)
	final := fusionFinalRequest(req, "z-ai/glm-5.2", `{"final_guidance":"answer"}`, []fusionCallResult{
		{Model: "moonshotai/kimi-k2.6", Result: adapter.StreamResult{Text: "panel answer"}},
	}, fusionConfig{})

	for name, out := range map[string]*types.OpenAIChatRequest{
		"panel": panel,
		"judge": judge,
		"final": final,
	} {
		if out.Provider == nil {
			t.Fatalf("%s provider routing missing", name)
		}
		if out.Provider.Sort != "throughput" {
			t.Fatalf("%s provider.sort = %#v, want throughput", name, out.Provider.Sort)
		}
		if len(out.Provider.Order) != 0 {
			t.Fatalf("%s provider.order = %#v, want cleared so sort=throughput can apply", name, out.Provider.Order)
		}
		if !reflect.DeepEqual([]string(out.Provider.Only), []string{"kimi", "fireworks"}) {
			t.Fatalf("%s provider.only = %#v", name, out.Provider.Only)
		}
		if !reflect.DeepEqual([]string(out.Provider.Ignore), []string{"parasail"}) {
			t.Fatalf("%s provider.ignore = %#v", name, out.Provider.Ignore)
		}
		if out.Provider.DataCollection != "deny" {
			t.Fatalf("%s provider.data_collection = %q", name, out.Provider.DataCollection)
		}
		if out.Provider.MinPrivacy != "confidential" {
			t.Fatalf("%s provider.min_privacy = %q", name, out.Provider.MinPrivacy)
		}
	}
	if req.Provider.Sort != "price" || !reflect.DeepEqual([]string(req.Provider.Order), []string{"slow-provider"}) {
		t.Fatalf("fusion subcall builder mutated caller provider routing: %#v", req.Provider)
	}
}

// With fallbacks off, the caller's order says where each model may go; without
// it the fastest host would get the prompt, listed by the caller or not.
func TestFusionSubcallsKeepTheCallersOrderWhenFallbacksAreOff(t *testing.T) {
	for _, fallbacks := range []bool{false, true} {
		req := &types.OpenAIChatRequest{
			Model: trustedRouterPrometheus40Model, InternalLongContextCombo: true,
			Messages: []types.OpenAIChatMessage{{Role: "user", Content: "Analyze tradeoffs."}},
			Provider: &types.ProviderRouting{Order: types.StringList{"kimi", "novita"}, AllowFallbacks: &fallbacks},
		}
		panel := fusionPanelRequest(req, "qwen/qwen3.8-2.4t-a95b", 0, 0, "")
		if err := constrainLongContextComboRoute(panel); err != nil {
			t.Fatal(err)
		}
		var want []string
		if !fallbacks {
			want = []string{"kimi", "novita"}
		}
		if got := []string(panel.Provider.Order); !slices.Equal(got, want) || *panel.Provider.AllowFallbacks != fallbacks {
			t.Fatalf("fallbacks=%t: order = %v (fallbacks %t), want %v", fallbacks, got, *panel.Provider.AllowFallbacks, want)
		}
	}
}

func TestFusionCallDetailsNameTheHostThatAnswered(t *testing.T) {
	item := fusionCallResult{
		Provider: "siliconflow", Endpoint: "qwen/qwen3.8-2.4t-a95b@siliconflow/prepaid",
		Authorization: &trustedrouter.Authorization{Provider: "novita", EndpointID: "qwen/qwen3.8-2.4t-a95b@novita/prepaid"},
	}
	if got := fusionCallDetails(item); got["provider"] != "siliconflow" || got["endpoint"] != item.Endpoint {
		t.Fatalf("detail names %v at %v", got["provider"], got["endpoint"])
	}
	item.Provider = ""
	if got := fusionCallDetails(item)["provider"]; got != "novita" {
		t.Fatalf("detail names %v, want the authorized host", got)
	}
}

func TestFusionBuiltInPromptBundleSelectsSynthAndSynthCode(t *testing.T) {
	fusionPromptMu.Lock()
	old := fusionPromptCache
	fusionPromptMu.Unlock()
	defer func() {
		fusionPromptMu.Lock()
		fusionPromptCache = old
		fusionPromptMu.Unlock()
	}()

	configureFusionPrompts(&types.BootstrapData{
		SynthPanelPrompt:         "general panel prompt",
		SynthSynthesisPrompt:     "general final prompt",
		SynthCodePanelPrompt:     "code panel prompt",
		SynthCodeSynthesisPrompt: "code final prompt",
	})

	panel, final := fusionBuiltInPrompts(false)
	if panel != "general panel prompt" || final != "general final prompt" {
		t.Fatalf("general prompts = %q / %q", panel, final)
	}
	panel, final = fusionBuiltInPrompts(true)
	if panel != "code panel prompt" || final != "code final prompt" {
		t.Fatalf("code prompts = %q / %q", panel, final)
	}
}

func TestFusionBuiltInPromptBundleFallsBackFromCodeToGeneral(t *testing.T) {
	fusionPromptMu.Lock()
	old := fusionPromptCache
	fusionPromptMu.Unlock()
	defer func() {
		fusionPromptMu.Lock()
		fusionPromptCache = old
		fusionPromptMu.Unlock()
	}()

	configureFusionPrompts(&types.BootstrapData{
		SynthPanelPrompt:     "general panel prompt",
		SynthSynthesisPrompt: "general final prompt",
	})

	panel, final := fusionBuiltInPrompts(true)
	if panel != "general panel prompt" || final != "general final prompt" {
		t.Fatalf("code fallback prompts = %q / %q", panel, final)
	}
}

func TestParseFusionParametersAcceptsSynthesisPromptAliases(t *testing.T) {
	config, err := parseFusionParameters(map[string]any{
		"final_instructions": "Use JSON only.",
	})
	if err != nil {
		t.Fatalf("parseFusionParameters: %v", err)
	}
	if config.SynthesisPrompt != "Use JSON only." {
		t.Fatalf("SynthesisPrompt = %q, want alias value", config.SynthesisPrompt)
	}
}

func TestParseFusionParametersAcceptsPanelPrompt(t *testing.T) {
	config, err := parseFusionParameters(map[string]any{
		"panel_prompt": "Apply the agent context to every panel member.",
	})
	if err != nil {
		t.Fatalf("parseFusionParameters: %v", err)
	}
	if config.PanelPrompt != "Apply the agent context to every panel member." {
		t.Fatalf("PanelPrompt = %q, want panel_prompt value", config.PanelPrompt)
	}
}

func TestParseFusionParametersAcceptsFrontierPreset(t *testing.T) {
	config, err := parseFusionParameters(map[string]any{
		"preset": "frontier",
	})
	if err != nil {
		t.Fatalf("parseFusionParameters: %v", err)
	}
	if config.Preset != "frontier" {
		t.Fatalf("Preset = %q, want frontier", config.Preset)
	}
	if !reflect.DeepEqual(config.AnalysisModels, fusionFrontierPanel) {
		t.Fatalf("AnalysisModels = %#v, want frontier panel", config.AnalysisModels)
	}
}

func TestFusionNamedPresetModelsResolvePanels(t *testing.T) {
	tests := []struct {
		model  string
		preset string
		panel  []string
		code   bool
	}{
		{trustedRouterIrisModel, "budget-3.0", fusionIris30Panel, false},
		{trustedRouterPrometheusModel, "quality-4.0", fusionPrometheus40Panel, false},
		{trustedRouterZeusModel, "frontier-3.0", fusionZeus30Panel, false},
		{trustedRouterPrometheus40Model, "quality-4.0", fusionPrometheus40Panel, false},
		{trustedRouterZeus30Model, "frontier-3.0", fusionZeus30Panel, false},
		{trustedRouterIris10Model, "budget-1.0", fusionIris10Panel, false},
		{trustedRouterIris20Model, "budget-2.0", fusionIris20Panel, false},
		{trustedRouterIris30Model, "budget-3.0", fusionIris30Panel, false},
		{trustedRouterPrometheus10Model, "quality-1.0", fusionPrometheus10Panel, false},
		{trustedRouterPrometheus101MModel, "quality-1m", fusionQuality1MPanel, false},
		{trustedRouterPrometheus20Model, "quality-2.0", fusionPrometheus20Panel, false},
		{trustedRouterPrometheus30Model, "quality-3.0", fusionPrometheus30Panel, false},
		{trustedRouterZeus10Model, "frontier-1.0", fusionFrontier10Panel, false},
		{trustedRouterZeus10MiniModel, "frontier-mini", fusionFrontierMiniPanel, false},
		{trustedRouterZeus20Model, "frontier-2.0", fusionFrontierPanel, false},
		{trustedRouterIrisCodeModel, "budget", fusionBudgetPanel, true},
		{trustedRouterPrometheusCodeModel, "quality", fusionQualityPanel, true},
		{trustedRouterZeusCodeModel, "frontier-2.0", fusionFrontierPanel, true},
		{trustedRouterIrisCode10Model, "budget-1.0", fusionIris10Panel, true},
		{trustedRouterPrometheusCode10Model, "quality-1.0", fusionPrometheus10Panel, true},
		{trustedRouterZeusCode10Model, "frontier-1.0", fusionFrontier10Panel, true},
		{trustedRouterOpenPatcherS1Model, "openpatcher-s1", fusionOpenPatcherS1Panel, false},
		{trustedRouterOpenPatcherS2Model, "openpatcher-s2", fusionOpenPatcherS2Panel, false},
		{trustedRouterOpenPatcherS3Model, "openpatcher-s3", fusionOpenPatcherS3Panel, false},
		{trustedRouterLiberty10Model, "liberty-1.0", fusionLiberty10Panel, false},
		{trustedRouterLiberty101MModel, "liberty-1.0-1m", fusionLiberty101MPanel, false},
	}

	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			if !isFusionModel(tt.model) {
				t.Fatalf("%s was not recognized as a synth model", tt.model)
			}
			if got := isFusionCodeModel(tt.model); got != tt.code {
				t.Fatalf("isFusionCodeModel(%q) = %v, want %v", tt.model, got, tt.code)
			}
			preset, panel, ok := fusionPresetPanelForModel(tt.model)
			if !ok {
				t.Fatalf("fusionPresetPanelForModel(%q) returned !ok", tt.model)
			}
			if preset != tt.preset {
				t.Fatalf("preset = %q, want %q", preset, tt.preset)
			}
			if !reflect.DeepEqual(panel, tt.panel) {
				t.Fatalf("panel = %#v, want %#v", panel, tt.panel)
			}
		})
	}
}

func TestPrometheusOneMillionPanelIsTheControlPlanesMillionTokenMembers(t *testing.T) {
	// The control plane's SYNTH_QUALITY_1M_MODEL_ORDER, from which a member
	// whose window falls below 1M is removed; change both together.
	want := []string{"minimax/minimax-m3", "xiaomi/mimo-v2.5-pro", "z-ai/glm-5.2", deepSeekV4Pro0423Model}
	if !reflect.DeepEqual(fusionQuality1MPanel, want) {
		t.Fatalf("Prometheus 1.0 1M panel = %#v, want %#v", fusionQuality1MPanel, want)
	}
}

func TestPrometheusOneMillionJudgesAndFinalsServeOneMillion(t *testing.T) {
	// Every stage reads the whole request, so every stage serves 1M: Kimi K3
	// then MiniMax M3 judge, GLM 5.2 then MiniMax M3 write.
	judges, ok := fusionPresetJudgeModelsForModel(trustedRouterPrometheus101MModel)
	if !ok || !reflect.DeepEqual(judges, []string{"moonshotai/kimi-k3", "minimax/minimax-m3"}) {
		t.Fatalf("Prometheus 1.0 1M judges = %#v", judges)
	}
	finals, ok := fusionPresetFinalModelsForModel(trustedRouterPrometheus101MModel)
	if !ok || !reflect.DeepEqual(finals, []string{"z-ai/glm-5.2", "minimax/minimax-m3"}) {
		t.Fatalf("Prometheus 1.0 1M finals = %#v", finals)
	}
	// The presets it used to share these stages with stay frozen.
	for _, model := range []string{trustedRouterPrometheus10Model, trustedRouterPrometheusCode10Model} {
		judges, _ := fusionPresetJudgeModelsForModel(model)
		finals, _ := fusionPresetFinalModelsForModel(model)
		if !reflect.DeepEqual(judges, []string{fusionCodeKimi, "minimax/minimax-m3"}) || !reflect.DeepEqual(finals, []string{"z-ai/glm-5.2", "minimax/minimax-m3"}) {
			t.Fatalf("%s stages changed: judges %#v finals %#v", model, judges, finals)
		}
	}
}

func TestLibertyOneMillionAndItsComponentsKeepMillionTokenAdvisorContext(t *testing.T) {
	for _, model := range []string{
		trustedRouterLiberty101MModel,
		trustedRouterPlatoPro20Model,
		trustedRouterPlatoProModel,
		"thinkingmachines/inkling-1m",
		"nvidia/nemotron-3-ultra-550b-a55b",
	} {
		if got := advisorContextLimitTokens(model); got != 1_048_576 {
			t.Fatalf("advisorContextLimitTokens(%q) = %d, want 1048576", model, got)
		}
	}
}

func TestLibertyAdvisorModelsUseTheirPublishedContextLimits(t *testing.T) {
	tests := map[string]int{
		"openai/gpt-oss-120b":               131_072,
		"google/gemma-4-31b-it":             262_144,
		"nvidia/nemotron-3-ultra-550b-a55b": 1_048_576,
		"thinkingmachines/inkling":          262_144,
		"thinkingmachines/inkling-1m":       1_048_576,
		trustedRouterLiberty10Model:         262_144,
		trustedRouterLiberty101MModel:       1_048_576,
	}
	for model, want := range tests {
		if got := advisorContextLimitTokens(model); got != want {
			t.Fatalf("advisorContextLimitTokens(%q) = %d, want %d", model, got, want)
		}
	}
}

func TestPrometheusVersionsPinOldAndNewDeepSeekReleases(t *testing.T) {
	tests := []struct {
		model      string
		preset     string
		panel      []string
		wantJudges []string
		wantFinal  []string
	}{
		{
			model:      trustedRouterPrometheus20Model,
			preset:     "quality-2.0",
			panel:      fusionPrometheus20Panel,
			wantJudges: []string{"minimax/minimax-m3", fusionKimiK3},
			wantFinal:  []string{fusionKimiK3, "z-ai/glm-5.2", "minimax/minimax-m3"},
		},
		{
			model:      trustedRouterPrometheus30Model,
			preset:     "quality-3.0",
			panel:      fusionPrometheus30Panel,
			wantJudges: []string{deepSeekV4Pro0813Model, "minimax/minimax-m3", fusionKimiK3},
			wantFinal:  []string{deepSeekV4Pro0813Model, fusionKimiK3, "z-ai/glm-5.2", "minimax/minimax-m3"},
		},
		{
			model:      trustedRouterPrometheusModel,
			preset:     "quality-4.0",
			panel:      fusionPrometheus40Panel,
			wantJudges: []string{mimo26ProModel, deepSeekV41FlashModel, "z-ai/glm-5.3", "moonshotai/kimi-k3.1-pro"},
			wantFinal:  []string{mimo26ProModel, "moonshotai/kimi-k3.1-pro", "z-ai/glm-5.3", deepSeekV41FlashModel},
		},
	}
	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			preset, panel, ok := fusionPresetPanelForModel(tt.model)
			if !ok || preset != tt.preset || !reflect.DeepEqual(panel, tt.panel) {
				t.Fatalf("preset=%q panel=%#v ok=%t", preset, panel, ok)
			}
			judges, err := fusionJudgeModels(fusionConfig{}, tt.model)
			if err != nil || !reflect.DeepEqual(judges, tt.wantJudges) {
				t.Fatalf("judges=%#v err=%v, want %#v", judges, err, tt.wantJudges)
			}
			final, err := fusionFinalModels(fusionConfig{}, tt.model, panel[0])
			if err != nil || !reflect.DeepEqual(final, tt.wantFinal) {
				t.Fatalf("final=%#v err=%v, want %#v", final, err, tt.wantFinal)
			}
		})
	}
	if !slices.Contains(fusionPrometheus20Panel, deepSeekV4Pro0423Model) || slices.Contains(fusionPrometheus20Panel, deepSeekV4Pro0813Model) {
		t.Fatalf("Prometheus 2.0 release changed: %#v", fusionPrometheus20Panel)
	}
}

func TestIrisAndOpenPatcherVersionsRemainImmutable(t *testing.T) {
	tests := []struct {
		model      string
		wantPanel  []string
		wantJudges []string
		wantFinal  []string
	}{
		{
			model:      trustedRouterIris20Model,
			wantPanel:  []string{"minimax/minimax-m3", fusionKimiK3, deepSeekV4Pro0423Model},
			wantJudges: []string{fusionKimiK3, "minimax/minimax-m3"},
			wantFinal:  []string{"z-ai/glm-5.2", "minimax/minimax-m3"},
		},
		{
			model:      trustedRouterIris30Model,
			wantPanel:  []string{"minimax/minimax-m3", fusionKimiK3, deepSeekV4Pro0813Model},
			wantJudges: []string{deepSeekV4Pro0813Model, fusionKimiK3, "minimax/minimax-m3"},
			wantFinal:  []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"},
		},
		{
			model:      trustedRouterIrisModel,
			wantPanel:  []string{"minimax/minimax-m3", fusionKimiK3, deepSeekV4Pro0813Model},
			wantJudges: []string{deepSeekV4Pro0813Model, fusionKimiK3, "minimax/minimax-m3"},
			wantFinal:  []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"},
		},
		{
			model:      trustedRouterOpenPatcherS2Model,
			wantPanel:  []string{fusionKimiK3, "z-ai/glm-5.2"},
			wantJudges: []string{fusionKimiK3, "minimax/minimax-m3"},
			wantFinal:  []string{"z-ai/glm-5.2", fusionKimiK3, "minimax/minimax-m3"},
		},
		{
			model:      trustedRouterOpenPatcherS3Model,
			wantPanel:  []string{"z-ai/glm-5.2", deepSeekV4Pro0813Model},
			wantJudges: []string{deepSeekV4Pro0813Model, "minimax/minimax-m3", fusionKimiK3},
			wantFinal:  []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			_, panel, ok := fusionPresetPanelForModel(tt.model)
			if !ok || !reflect.DeepEqual(panel, tt.wantPanel) {
				t.Fatalf("panel = %#v ok=%t, want %#v true", panel, ok, tt.wantPanel)
			}
			judges, err := fusionJudgeModels(fusionConfig{}, tt.model)
			if err != nil {
				t.Fatalf("fusionJudgeModels: %v", err)
			}
			if !reflect.DeepEqual(judges, tt.wantJudges) {
				t.Fatalf("judges = %#v, want %#v", judges, tt.wantJudges)
			}
			final, err := fusionFinalModels(fusionConfig{}, tt.model, panel[0])
			if err != nil {
				t.Fatalf("fusionFinalModels: %v", err)
			}
			if !reflect.DeepEqual(final, tt.wantFinal) {
				t.Fatalf("final = %#v, want %#v", final, tt.wantFinal)
			}
		})
	}

	_, irisOnePanel, ok := fusionPresetPanelForModel(trustedRouterIris10Model)
	if !ok || !reflect.DeepEqual(irisOnePanel, fusionIris10Panel) || !slices.Contains(irisOnePanel, deepSeekV4Pro0423Model) {
		t.Fatalf("Iris 1.0 changed: panel=%#v ok=%t", irisOnePanel, ok)
	}
	_, sOnePanel, ok := fusionPresetPanelForModel(trustedRouterOpenPatcherS1Model)
	if !ok || !reflect.DeepEqual(sOnePanel, fusionOpenPatcherS1Panel) || !slices.Contains(sOnePanel, fusionCodeKimi) {
		t.Fatalf("OpenPatcher-S1 changed: panel=%#v ok=%t", sOnePanel, ok)
	}
}

func TestOpenPatcherG2UsesFullKimiContextAndCompactsOnlyGemmaAdvisor(t *testing.T) {
	config, ok := advisorPresetForModel(trustedRouterOpenPatcherG2Model)
	if !ok {
		t.Fatal("OpenPatcher-G2 preset is missing")
	}
	config.AdvisorMaxTokens = defaultAdvisorMaxTokens
	longMessages := []types.OpenAIChatMessage{{
		Role:    "user",
		Content: strings.Repeat("context ", 150_000),
	}}

	if got := advisorContextLimitTokens(fusionKimiK3); got != 1_048_576 {
		t.Fatalf("Kimi K3 context = %d, want 1048576", got)
	}
	if got := advisorContextLimitTokens(trustedRouterPrometheus20Model); got != 1_048_576 {
		t.Fatalf("Prometheus 2.0 context = %d, want 1048576", got)
	}
	if !advisorNeedsCompactedContext("google/gemma-4-31b-it", longMessages, config) {
		t.Fatal("Gemma advisor should receive compacted context")
	}
	if advisorNeedsCompactedContext(trustedRouterPrometheus20Model, longMessages, config) {
		t.Fatal("Prometheus 2.0 advisor should receive the full context")
	}
}

func TestLibertyOneVariantsUseNemotronForJudgeAndFinalSynthesis(t *testing.T) {
	tests := []struct {
		model string
		panel []string
		want  []string
	}{
		{trustedRouterLiberty10Model, fusionLiberty10Panel, []string{"nvidia/nemotron-3-ultra-550b-a55b"}},
		{trustedRouterLiberty101MModel, fusionLiberty101MPanel, []string{"nvidia/nemotron-3-ultra-550b-a55b"}},
	}
	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			judgeModels, err := fusionJudgeModels(fusionConfig{}, tt.model)
			if err != nil {
				t.Fatalf("fusionJudgeModels: %v", err)
			}
			finalModels, err := fusionFinalModels(fusionConfig{}, tt.model, tt.panel[0])
			if err != nil {
				t.Fatalf("fusionFinalModels: %v", err)
			}
			if !reflect.DeepEqual(judgeModels, tt.want) {
				t.Fatalf("judge models = %#v, want %#v", judgeModels, tt.want)
			}
			if !reflect.DeepEqual(finalModels, tt.want) {
				t.Fatalf("final models = %#v, want %#v", finalModels, tt.want)
			}
		})
	}
}

func TestNamedOrchestrationPresetsReturnNonEmptyThroughLocalGateway(t *testing.T) {
	tests := []struct {
		model           string
		componentModels []string
	}{
		{
			model: trustedRouterPrometheus20Model,
			componentModels: []string{
				"minimax/minimax-m3",
				fusionKimiK3,
				"z-ai/glm-5.2",
				deepSeekV4Pro0423Model,
				"xiaomi/mimo-v2.5-pro",
			},
		},
		{
			model: trustedRouterPrometheus30Model,
			componentModels: []string{
				"minimax/minimax-m3",
				fusionKimiK3,
				"z-ai/glm-5.2",
				deepSeekV4Pro0813Model,
				"xiaomi/mimo-v2.5-pro",
			},
		},
		{
			model: trustedRouterOpenPatcherS3Model,
			componentModels: []string{
				"z-ai/glm-5.2",
				deepSeekV4Pro0813Model,
			},
		},
		{
			model: trustedRouterLiberty10Model,
			componentModels: []string{
				"thinkingmachines/inkling",
				"nvidia/nemotron-3-ultra-550b-a55b",
				"google/gemma-4-31b-it",
			},
		},
		{
			model: trustedRouterLiberty101MModel,
			componentModels: []string{
				"thinkingmachines/inkling-1m",
				"nvidia/nemotron-3-ultra-550b-a55b",
			},
		},
		{
			model: trustedRouterLiberty20Model,
			componentModels: []string{
				"thinkingmachines/inkling-1m",
				"thinkingmachines/inkling",
				"nvidia/nemotron-3-ultra-550b-a55b",
				"google/gemma-4-31b-it",
			},
		},
		{
			model: parasailLiberty20Model,
			componentModels: []string{
				"thinkingmachines/inkling-1m",
				"thinkingmachines/inkling",
				"nvidia/nemotron-3-ultra-550b-a55b",
				"google/gemma-4-31b-it",
			},
		},
		{
			model: trustedRouterLiberty30Model,
			componentModels: []string{
				"thinkingmachines/inkling-1m",
				"thinkingmachines/inkling",
				"nvidia/nemotron-3-ultra-550b-a55b",
				"google/gemma-4-31b-it",
				"openai/gpt-oss-120b",
			},
		},
		{
			model: trustedRouterLiberty40Model,
			componentModels: []string{
				"nvidia/nemotron-3-ultra-550b-a55b",
				"reflection/beam-1.0",
				"meta-models/muse-spark-open",
			},
		},
		{
			model: trustedRouterLiberty41Model,
			componentModels: []string{
				"nvidia/nemotron-3-ultra-550b-a55b",
				"reflection/beam-1.0",
				"meta-models/muse-spark-open",
				"thinkingmachines/inkling-2-small",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			trGateway, recorder, closeGateway := newFusionGatewayRecorder(t)
			defer closeGateway()
			streamer := &libertyEndToEndLLM{}
			serverConn, client := net.Pipe()
			defer client.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)
			}()

			requestPayload := map[string]any{
				"model":      tt.model,
				"stream":     false,
				"messages":   []map[string]any{{"role": "user", "content": "Reply with a short local test answer."}},
				"max_tokens": 512,
			}
			requestBody, err := json.Marshal(requestPayload)
			if err != nil {
				t.Fatalf("encode request: %v", err)
			}
			idempotencyHeader := ""
			if tt.model == parasailLiberty20Model {
				idempotencyHeader = "Idempotency-Key: local-parasail-liberty\r\n"
			}
			if _, err := fmt.Fprintf(
				client,
				"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer local-liberty-key\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
				idempotencyHeader,
				len(requestBody),
				requestBody,
			); err != nil {
				t.Fatalf("write request: %v", err)
			}

			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("read response body: %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d body=%s", resp.StatusCode, body)
			}

			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatalf("decode response: %v body=%s", err, body)
			}
			if decoded["model"] != tt.model {
				t.Fatalf("response model = %#v, want %q", decoded["model"], tt.model)
			}
			choices, ok := decoded["choices"].([]any)
			if !ok || len(choices) == 0 {
				t.Fatalf("response has no choices: %s", body)
			}
			choice, ok := choices[0].(map[string]any)
			if !ok {
				t.Fatalf("choice has wrong shape: %#v", choices[0])
			}
			message, ok := choice["message"].(map[string]any)
			if !ok {
				t.Fatalf("choice has no message: %#v", choice)
			}
			content, _ := message["content"].(string)
			if strings.TrimSpace(content) == "" {
				t.Fatalf("response content is empty: %s", body)
			}

			recorder.mu.Lock()
			authorize := append([]map[string]any(nil), recorder.authorize...)
			settle := append([]map[string]any(nil), recorder.settle...)
			refund := append([]map[string]any(nil), recorder.refund...)
			recorder.mu.Unlock()
			if len(authorize) == 0 || len(settle) != len(authorize) || len(refund) != 0 {
				t.Fatalf("gateway lifecycle authorize=%d settle=%d refund=%d", len(authorize), len(settle), len(refund))
			}
			authorizedModels := map[string]bool{}
			for _, call := range authorize {
				model, _ := call["model"].(string)
				authorizedModels[model] = true
			}
			for _, model := range tt.componentModels {
				if !authorizedModels[model] {
					t.Fatalf("authorized models = %#v, missing %q", authorizedModels, model)
				}
			}
			if tt.model == parasailLiberty20Model {
				topLevelAuthorizations := 0
				for _, call := range authorize {
					routeType := fmt.Sprint(call["route_type"])
					idempotencyKey := fmt.Sprint(call["idempotency_key"])
					if routeType == parasailLiberty20TopLevelRoute {
						topLevelAuthorizations++
						if call["model"] != parasailLiberty20Model {
							t.Fatalf("top-level model = %#v", call["model"])
						}
						wantIdempotency := parasailLiberty20TopLevelIdempotencyPrefix + "local-parasail-liberty"
						if idempotencyKey != wantIdempotency {
							t.Fatalf("top-level idempotency_key = %q, want %q", idempotencyKey, wantIdempotency)
						}
						continue
					}
					if !strings.HasPrefix(routeType, parasailLiberty20InternalRoutePrefix) {
						t.Fatalf("internal route_type = %q", routeType)
					}
					if !strings.HasPrefix(idempotencyKey, parasailLiberty20IdempotencyPrefix) {
						t.Fatalf("internal idempotency_key = %q", idempotencyKey)
					}
					provider, _ := call["provider"].(map[string]any)
					order, _ := provider["order"].([]any)
					if len(order) != 1 || order[0] != "parasail" {
						t.Fatalf("provider.order = %#v, want parasail preference", order)
					}
					if provider["allow_fallbacks"] != true {
						t.Fatalf("provider.allow_fallbacks = %#v, want true", provider["allow_fallbacks"])
					}
					if provider["usage"] != "credits" {
						t.Fatalf("provider.usage = %#v, want credits", provider["usage"])
					}
				}
				if topLevelAuthorizations != 1 {
					t.Fatalf("top-level authorizations = %d, want 1", topLevelAuthorizations)
				}
				topLevelSettlements := 0
				for _, call := range settle {
					routeType := fmt.Sprint(call["route_type"])
					if routeType == parasailLiberty20TopLevelRoute {
						topLevelSettlements++
						continue
					}
					if !strings.HasPrefix(routeType, parasailLiberty20InternalRoutePrefix) {
						t.Fatalf("internal settlement route_type = %q", routeType)
					}
				}
				if topLevelSettlements != 1 {
					t.Fatalf("top-level settlements = %d, want 1", topLevelSettlements)
				}
			}

			client.Close()
			select {
			case <-done:
			case <-time.After(hang):
				t.Fatal("serveOne did not return")
			}
		})
	}
}

func TestServeOnePromotesTopLevelFallbackControlBeforeAuthorize(t *testing.T) {
	trGateway, recorder, closeGateway := newFusionGatewayRecorder(t)
	defer closeGateway()
	serverConn, client := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(
			context.Background(), serverConn, auth.New(nil), &fakeStreamingLLM{},
			nil, nil, trGateway, nil,
		)
	}()

	requestBody := []byte(`{
		"model":"openai/gpt-oss-20b",
		"models":["google/gemini-2.0-flash-lite"],
		"allow_fallbacks":false,
		"stream":false,
		"messages":[{"role":"user","content":"Reply with PONG"}],
		"max_tokens":8
	}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer local-integrity-key\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	responseBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body=%s", resp.StatusCode, responseBody)
	}

	recorder.mu.Lock()
	authorize := append([]map[string]any(nil), recorder.authorize...)
	recorder.mu.Unlock()
	if len(authorize) != 1 {
		t.Fatalf("authorize calls = %d, want 1", len(authorize))
	}
	if _, exists := authorize[0]["models"]; exists {
		t.Fatalf("disabled models array reached authorization: %#v", authorize[0]["models"])
	}
	provider, ok := authorize[0]["provider"].(map[string]any)
	if !ok || provider["allow_fallbacks"] != false {
		t.Fatalf("provider fallback control = %#v, want false", authorize[0]["provider"])
	}

	client.Close()
	select {
	case <-done:
	case <-time.After(hang):
		t.Fatal("serveOne did not return")
	}
}

func TestServeOneFailsBeforeProviderWhenNoFallbackAuthorizationChangesModel(t *testing.T) {
	var mu sync.Mutex
	refunds := 0
	settles := 0
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id": "auth_wrong_model",
				"workspace_id":     "ws_1",
				"api_key_hash":     "key_1",
				"requested_model":  "openai/gpt-oss-20b",
				"model":            "google/gemini-2.0-flash-lite",
				"endpoint_id":      "google/gemini-2.0-flash-lite@test/prepaid",
				"provider":         "test",
				"usage_type":       "Credits",
				"limit_usage_type": "Credits",
				"route_candidates": []any{map[string]any{
					"model":       "google/gemini-2.0-flash-lite",
					"endpoint_id": "google/gemini-2.0-flash-lite@test/prepaid",
					"provider":    "test",
				}},
			}})
		case "/internal/gateway/refund":
			mu.Lock()
			refunds++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		case "/internal/gateway/settle":
			mu.Lock()
			settles++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"settled": true}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer control.Close()

	streamer := &fakeStreamingLLM{}
	trGateway := trustedrouter.New(control.URL, "internal-token", control.Client())
	serverConn, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)
	}()

	requestBody := []byte(`{
		"model":"openai/gpt-oss-20b",
		"allow_fallbacks":false,
		"stream":false,
		"messages":[{"role":"user","content":"Reply with PONG"}],
		"max_tokens":8
	}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer local-integrity-key\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	responseBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	client.Close()
	<-done

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d body=%s", resp.StatusCode, responseBody)
	}
	if streamer.model != "" {
		t.Fatalf("provider received wrong-model request: %q", streamer.model)
	}
	mu.Lock()
	defer mu.Unlock()
	if refunds != 1 || settles != 0 {
		t.Fatalf("refunds=%d settles=%d, want 1 and 0", refunds, settles)
	}
}

func TestFusionZeusJudgeVersionsRemainImmutable(t *testing.T) {
	tests := []struct {
		model string
		want  []string
	}{
		{trustedRouterZeusModel, fusionSeptember26JudgeModels},
		{trustedRouterZeus20Model, []string{deepSeekV4Pro0813Model, "z-ai/glm-5.2", "minimax/minimax-m3"}},
		{trustedRouterZeus10Model, []string{"z-ai/glm-5.2"}},
		{trustedRouterZeus10MiniModel, []string{"z-ai/glm-5.2"}},
	}
	for _, tt := range tests {
		model := tt.model
		t.Run(model, func(t *testing.T) {
			judgeModels, err := fusionJudgeModels(fusionConfig{}, model)
			if err != nil {
				t.Fatalf("fusionJudgeModels: %v", err)
			}
			if !reflect.DeepEqual(judgeModels, tt.want) {
				t.Fatalf("judge models = %#v, want %#v", judgeModels, tt.want)
			}
		})
	}
}

func TestFusionOpenPatcherS1PresetResolvesJudgeAndFinalModels(t *testing.T) {
	req := &types.OpenAIChatRequest{Model: trustedRouterOpenPatcherS1Model}
	config, requested, err := fusionConfigForRequest(req)
	if err != nil {
		t.Fatalf("fusionConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("expected OpenPatcher-S1 to request synth orchestration")
	}
	if config.ProviderJurisdiction != providerJurisdictionUS {
		t.Fatalf("provider jurisdiction = %q, want %q", config.ProviderJurisdiction, providerJurisdictionUS)
	}
	preset, panel, ok := fusionPresetPanelForModel(req.Model)
	if !ok {
		t.Fatal("expected OpenPatcher-S1 panel preset")
	}
	config.Preset = preset
	config.AnalysisModels = panel
	finalModels, err := fusionFinalModels(config, req.Model, config.AnalysisModels[0])
	if err != nil {
		t.Fatalf("fusionFinalModels: %v", err)
	}
	judgeModels, err := fusionJudgeModels(config, req.Model)
	if err != nil {
		t.Fatalf("fusionJudgeModels: %v", err)
	}
	if !reflect.DeepEqual(config.AnalysisModels, []string{fusionCodeKimi, "z-ai/glm-5.2"}) {
		t.Fatalf("analysis models = %#v", config.AnalysisModels)
	}
	if !reflect.DeepEqual(judgeModels, []string{fusionCodeKimi}) {
		t.Fatalf("judge models = %#v", judgeModels)
	}
	if !reflect.DeepEqual(finalModels, []string{"z-ai/glm-5.2"}) {
		t.Fatalf("final models = %#v", finalModels)
	}
	forceProviderJurisdiction(req, config.ProviderJurisdiction)
	panelReq := fusionPanelRequest(req, config.AnalysisModels[0], 0, 0, "")
	judgeReq := fusionJudgeRequest(req, judgeModels[0], []fusionCallResult{
		{Model: config.AnalysisModels[0], Result: adapter.StreamResult{Text: "patch"}},
	}, 0)
	finalReq := fusionFinalRequest(req, finalModels[0], `{"final_guidance":"patch"}`, []fusionCallResult{
		{Model: config.AnalysisModels[0], Result: adapter.StreamResult{Text: "patch"}},
	}, config)
	for name, out := range map[string]*types.OpenAIChatRequest{
		"panel": panelReq,
		"judge": judgeReq,
		"final": finalReq,
	} {
		if out.Provider == nil || out.Provider.Jurisdiction != providerJurisdictionUS {
			t.Fatalf("%s provider routing = %#v, want US jurisdiction", name, out.Provider)
		}
	}
}

func TestFusionOpenPatcherS2UsesGlobalK3Routing(t *testing.T) {
	req := &types.OpenAIChatRequest{Model: trustedRouterOpenPatcherS2Model}
	config, requested, err := fusionConfigForRequest(req)
	if err != nil {
		t.Fatalf("fusionConfigForRequest: %v", err)
	}
	if !requested {
		t.Fatal("expected OpenPatcher-S2 to request synth orchestration")
	}
	if config.ProviderJurisdiction != "" {
		t.Fatalf("provider jurisdiction = %q, want global routing", config.ProviderJurisdiction)
	}
	_, panel, ok := fusionPresetPanelForModel(req.Model)
	if !ok || !reflect.DeepEqual(panel, []string{fusionKimiK3, "z-ai/glm-5.2"}) {
		t.Fatalf("panel = %#v ok=%t", panel, ok)
	}
}

func TestParseFusionParametersRejectsInvalidSynthesisPrompt(t *testing.T) {
	if _, err := parseFusionParameters(map[string]any{
		"synthesis_prompt": 123,
	}); err == nil {
		t.Fatalf("parseFusionParameters accepted non-string synthesis_prompt")
	}
	if _, err := parseFusionParameters(map[string]any{
		"synthesis_prompt": strings.Repeat("x", maxFusionSynthesisPromptBytes+1),
	}); err == nil {
		t.Fatalf("parseFusionParameters accepted overlong synthesis_prompt")
	}
}

func TestParseFusionParametersRejectsInvalidPanelPrompt(t *testing.T) {
	if _, err := parseFusionParameters(map[string]any{
		"panel_prompt": 123,
	}); err == nil {
		t.Fatalf("parseFusionParameters accepted non-string panel_prompt")
	}
	if _, err := parseFusionParameters(map[string]any{
		"panel_prompt": strings.Repeat("x", maxFusionPanelPromptBytes+1),
	}); err == nil {
		t.Fatalf("parseFusionParameters accepted overlong panel_prompt")
	}
}

func TestParseFusionParametersRejectsSilentNoOps(t *testing.T) {
	for _, tc := range []struct {
		parameters  map[string]any
		wantStatus  int
		wantContext string
	}{
		{map[string]any{"future_fusion_option": true}, 400, "future_fusion_option"},
		{map[string]any{"tools": []any{map[string]any{"type": "openrouter:web_search"}}}, 501, "plugins.fusion.tools"},
	} {
		_, err := parseFusionParameters(tc.parameters)
		var aerr *adapter.AdapterError
		if !errors.As(err, &aerr) || aerr.Status != tc.wantStatus || aerr.Context != tc.wantContext {
			t.Fatalf("parameters %#v: error = %#v, want status %d context %q", tc.parameters, err, tc.wantStatus, tc.wantContext)
		}
	}
}

func TestParseChatRequestRejectsUnknownAndUnsupportedOptionsBeforeAuthorization(t *testing.T) {
	for _, tc := range []struct {
		body        string
		wantStatus  int
		wantContext string
	}{
		{`{"model":"m","messages":[{"role":"user","content":"hi"}],"future_option":true}`, 400, "future_option"},
	} {
		_, err := parseChatRequest([]byte(tc.body))
		var aerr *adapter.AdapterError
		if !errors.As(err, &aerr) || aerr.Status != tc.wantStatus || aerr.Context != tc.wantContext {
			t.Fatalf("body %s: error = %#v, want status %d context %q", tc.body, err, tc.wantStatus, tc.wantContext)
		}
	}
}

func TestParseChatRequestConfiguresWebSearchBeforeAuthorization(t *testing.T) {
	req, err := parseChatRequest([]byte(`{
		"model":"m",
		"messages":[{"role":"user","content":"hi"}],
		"tools":[{"type":"openrouter:web_search","parameters":{"engine":"exa","max_results":3}}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if req.Response == nil || req.Response.WebSearch == nil || req.Response.WebSearch.MaxResults != 3 {
		t.Fatalf("request = %#v", req)
	}
}

func TestParseChatRequestCapturesRequireParametersCapabilities(t *testing.T) {
	req, err := parseChatRequest([]byte(`{
		"model":"m",
		"messages":[{"role":"user","content":"hi"}],
		"temperature":0.3,
		"max_completion_tokens":20,
		"provider":{"require_parameters":true}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(req.RequestedParameters, []string{"max_tokens", "temperature"}) {
		t.Fatalf("requested parameters = %#v", req.RequestedParameters)
	}
}

func TestParseChatRequestPreservesProviderCompatibilityAliases(t *testing.T) {
	req, err := parseChatRequest([]byte(`{
		"model":"m",
		"messages":[{"role":"user","content":"hi"}],
		"provider":{
			"billing":"credits",
			"usage_type":"prepaid",
			"country":"us",
			"headquarters_country":"us",
			"provider_country":"us"
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if req.Provider == nil || req.Provider.Billing != "credits" ||
		req.Provider.UsageType != "prepaid" || req.Provider.Country != "us" ||
		req.Provider.HeadquartersCountry != "us" || req.Provider.ProviderCountry != "us" {
		t.Fatalf("provider aliases were not preserved: %#v", req.Provider)
	}
}

func TestServeOneReturnsExactRejectedOptionInOpenAIError(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		wantStatus int
		wantParam  string
	}{
		{"unknown", `{"model":"m","messages":[{"role":"user","content":"hi"}],"future_option":true}`, 400, "future_option"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const bearer = "sk-test"
			server, client := net.Pipe()
			defer client.Close()
			go serveOne(context.Background(), server, registryForBearer(bearer), &fakeStreamingLLM{}, nil, nil, nil, nil)

			_, err := fmt.Fprintf(
				client,
				"POST /v1/chat/completions HTTP/1.1\r\nHost: api.trustedrouter.com\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
				bearer,
				len(tc.body),
				tc.body,
			)
			if err != nil {
				t.Fatal(err)
			}
			resp, responseBody := readHTTPResponseBody(t, bufio.NewReader(client))
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, body = %s", resp.StatusCode, responseBody)
			}
			var payload struct {
				Error struct {
					Param string `json:"param"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(responseBody), &payload); err != nil {
				t.Fatal(err)
			}
			if payload.Error.Param != tc.wantParam {
				t.Fatalf("error.param = %q, want %q", payload.Error.Param, tc.wantParam)
			}
		})
	}
}

func TestServeOneResponsesNonStreamingFailsClosedWhenSettleFails(t *testing.T) {
	bearer := "test-user-bearer"
	var settleCalled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_resp","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			settleCalled = true
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"error":{"message":"settle unavailable"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", routerPaths(t, server.Client()))
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"openai/gpt-4o-mini","input":"private response input","max_output_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !settleCalled {
		t.Fatal("expected settle to be attempted before response")
	}
	if strings.Contains(body, `"object":"response"`) || strings.Contains(body, "Hello world") || strings.Contains(body, "private response input") {
		t.Fatalf("failed settlement returned success or leaked content: %s", body)
	}
}

func TestServeOneResponsesStreamingUsesResponsesEvents(t *testing.T) {
	bearer := "test-bearer"
	digest := sha256.Sum256([]byte(bearer))
	reg := auth.New([]types.DeviceConfig{{
		KeyHash:  hex.EncodeToString(digest[:]),
		Owner:    "test",
		DeviceID: "device-1",
	}})
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, reg, &fakeStreamingLLM{}, nil, nil, nil, nil)

	requestBody := []byte(`{"model":"claude-sonnet-4-6","input":"private response input","stream":true,"max_output_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	for _, eventName := range []string{
		"response.created",
		"response.in_progress",
		"response.output_item.added",
		"response.content_part.added",
		"response.output_text.delta",
		"response.output_text.done",
		"response.content_part.done",
		"response.output_item.done",
		"response.completed",
	} {
		if !strings.Contains(body, "event: "+eventName) {
			t.Fatalf("missing %s in stream: %s", eventName, body)
		}
	}
	if !strings.Contains(body, `"sequence_number":`) {
		t.Fatalf("missing response sequence numbers: %s", body)
	}
	if !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("missing done marker: %s", body)
	}
	if strings.Contains(body, "private response input") {
		t.Fatalf("response leaked input: %s", body)
	}
}

func TestServeOneResponsesStreamingAcceptsFunctionOutputContinuationAndReasoning(t *testing.T) {
	bearer := "test-bearer"
	digest := sha256.Sum256([]byte(bearer))
	reg := auth.New([]types.DeviceConfig{{
		KeyHash: hex.EncodeToString(digest[:]), Owner: "test", DeviceID: "device-1",
	}})
	streamer := &fakeStreamingLLM{}
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, reg, streamer, nil, nil, nil, nil)

	requestBody := []byte(`{
		"model":"z-ai/glm-5.2",
		"input":[
			{"type":"function_call","call_id":"call_return_pong","name":"return_pong","arguments":"{\"value\":\"PONG\"}"},
			{"type":"function_call_output","call_id":"call_return_pong","output":"PONG"}
		],
		"tools":[{"type":"function","name":"return_pong","parameters":{"type":"object","properties":{"value":{"type":"string"}}}}],
		"reasoning":{"effort":"high"},
		"stream":true
	}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer, len(requestBody), requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "event: response.completed") {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if streamer.request == nil {
		t.Fatal("provider did not receive request")
	}
	reasoning, ok := streamer.request.Reasoning.(map[string]any)
	if !ok || reasoning["effort"] != "high" {
		t.Fatalf("provider reasoning = %#v", streamer.request.Reasoning)
	}
	if streamer.body == nil || len(streamer.body.Messages) != 2 {
		t.Fatalf("provider messages = %#v", streamer.body)
	}
	callBlocks, ok := streamer.body.Messages[0].Content.([]map[string]any)
	if !ok || len(callBlocks) != 1 || callBlocks[0]["type"] != "tool_use" ||
		callBlocks[0]["id"] != "call_return_pong" {
		t.Fatalf("provider function call = %#v", streamer.body.Messages[0].Content)
	}
	resultBlocks, ok := streamer.body.Messages[1].Content.([]map[string]any)
	if !ok || len(resultBlocks) != 1 || resultBlocks[0]["type"] != "tool_result" ||
		resultBlocks[0]["tool_use_id"] != "call_return_pong" || resultBlocks[0]["content"] != "PONG" {
		t.Fatalf("provider function result = %#v", streamer.body.Messages[1].Content)
	}
}

func TestServeOneResponsesRejectsUnsupportedTools(t *testing.T) {
	bearer := "test-bearer"
	digest := sha256.Sum256([]byte(bearer))
	reg := auth.New([]types.DeviceConfig{{
		KeyHash:  hex.EncodeToString(digest[:]),
		Owner:    "test",
		DeviceID: "device-1",
	}})
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, reg, &fakeStreamingLLM{}, nil, nil, nil, nil)

	requestBody := []byte(`{"model":"claude-sonnet-4-6","input":"hi","tools":[{"type":"file_search"}]}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 501 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if !strings.Contains(string(bodyBytes), "not_supported_in_alpha") {
		t.Fatalf("missing alpha error: %s", bodyBytes)
	}
}

func TestServeOnePreAuthorization501ResolvesWorkspaceWithoutBillingHold(t *testing.T) {
	bearer := "test-user-bearer"
	validationCalls := make(chan map[string]any, 1)
	unexpectedPaths := make(chan string, 1)
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/internal/gateway/validate" {
			unexpectedPaths <- request.URL.Path
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			unexpectedPaths <- "read-error"
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if bytes.Contains(body, []byte(bearer)) || bytes.Contains(body, []byte("private response input")) {
			unexpectedPaths <- "sensitive-body"
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			unexpectedPaths <- "decode-error"
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		validationCalls <- payload
		_, _ = io.WriteString(w, `{"data":{"workspace_id":"ws-error-owner","api_key_hash":"stored-error-key"}}`)
	}))
	defer controlPlane.Close()

	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(
		context.Background(),
		serverConn,
		auth.New(nil),
		&panicStreamingLLM{t: t},
		nil,
		nil,
		trustedrouter.New(controlPlane.URL, "internal", controlPlane.Client()),
		nil,
	)

	requestBody := []byte(`{"model":"claude-sonnet-4-6","input":"private response input","store":true}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if response.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d body=%s", response.StatusCode, body)
	}

	select {
	case path := <-unexpectedPaths:
		t.Fatalf("unexpected control-plane request: %s", path)
	case payload := <-validationCalls:
		if payload["api_key_lookup_hash"] != trustedrouter.LookupHash(bearer) {
			t.Fatalf("lookup hash = %#v", payload["api_key_lookup_hash"])
		}
		if payload["route_type"] != "/v1/responses" {
			t.Fatalf("route type = %#v", payload["route_type"])
		}
	case <-time.After(hang):
		t.Fatal("error request did not perform metadata-only workspace attribution")
	}
}

func TestServeOneResponsesInputTokensCountsLocally(t *testing.T) {
	bearer := "test-bearer"
	digest := sha256.Sum256([]byte(bearer))
	reg := auth.New([]types.DeviceConfig{{
		KeyHash:  hex.EncodeToString(digest[:]),
		Owner:    "test",
		DeviceID: "device-1",
	}})
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, reg, &panicStreamingLLM{t: t}, nil, nil, nil, nil)

	requestBody := []byte(`{"model":"claude-sonnet-4-6","input":"private response input","instructions":"brief"}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses/input_tokens HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `"object":"response.input_tokens"`) || !strings.Contains(body, `"input_tokens":`) {
		t.Fatalf("bad input token response: %s", body)
	}
	if strings.Contains(body, "private response input") {
		t.Fatalf("input token response leaked input: %s", body)
	}
}

func TestServeOneResponsesInputTokensValidatesGatewayKeyWithoutContent(t *testing.T) {
	bearer := "test-user-bearer"
	var validateBody string
	var authorizeCalled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/validate":
			validateBody = string(body)
			if strings.Contains(validateBody, bearer) || strings.Contains(validateBody, "private response input") {
				t.Fatalf("validate leaked sensitive material: %s", validateBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"workspace_id":"ws_1","api_key_hash":"key_1","route_type":"responses.input_tokens"}}`)
		case "/internal/gateway/authorize":
			authorizeCalled = true
			t.Fatalf("input token count should not reserve credits: %s", body)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"claude-sonnet-4-6","input":"private response input"}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses/input_tokens HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if !strings.Contains(validateBody, `"route_type":"responses.input_tokens"`) {
		t.Fatalf("validate did not include route type: %s", validateBody)
	}
	if authorizeCalled {
		t.Fatal("authorize was called")
	}
}

func TestServeOneResponsesStatefulEndpointsAreExplicitStubs(t *testing.T) {
	bearer := "test-bearer"
	digest := sha256.Sum256([]byte(bearer))
	reg := auth.New([]types.DeviceConfig{{
		KeyHash:  hex.EncodeToString(digest[:]),
		Owner:    "test",
		DeviceID: "device-1",
	}})
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"retrieve", "GET", "/v1/responses/resp_123", ""},
		{"delete", "DELETE", "/v1/responses/resp_123", ""},
		{"cancel", "POST", "/v1/responses/resp_123/cancel", ""},
		{"compact", "POST", "/v1/responses/compact", `{"input":"private response input"}`},
		{"input_items", "GET", "/v1/responses/resp_123/input_items?limit=1", ""},
		{"conversations", "POST", "/v1/conversations", `{"metadata":{"prompt":"private response input"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer client.Close()
			go serveOne(context.Background(), server, reg, &panicStreamingLLM{t: t}, nil, nil, nil, nil)

			_, err := fmt.Fprintf(
				client,
				"%s %s HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
				tc.method,
				tc.path,
				bearer,
				len(tc.body),
				tc.body,
			)
			if err != nil {
				t.Fatalf("write request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer resp.Body.Close()
			bodyBytes, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			body := string(bodyBytes)
			if resp.StatusCode != 501 {
				t.Fatalf("status = %d body=%s", resp.StatusCode, body)
			}
			if !strings.Contains(body, `"code":"not_supported_in_alpha"`) {
				t.Fatalf("missing stable unsupported code: %s", body)
			}
			if strings.Contains(body, "private response input") {
				t.Fatalf("stub leaked request content: %s", body)
			}
		})
	}
}

func TestServeOneResponsesStatefulCreateFieldsFailBeforeProvider(t *testing.T) {
	bearer := "test-bearer"
	digest := sha256.Sum256([]byte(bearer))
	reg := auth.New([]types.DeviceConfig{{
		KeyHash:  hex.EncodeToString(digest[:]),
		Owner:    "test",
		DeviceID: "device-1",
	}})
	for _, requestBody := range [][]byte{
		[]byte(`{"model":"claude-sonnet-4-6","input":"private response input","store":true}`),
		[]byte(`{"model":"claude-sonnet-4-6","input":"private response input","background":true}`),
		[]byte(`{"model":"claude-sonnet-4-6","input":"private response input","previous_response_id":"resp_old"}`),
	} {
		server, client := net.Pipe()
		go serveOne(context.Background(), server, reg, &panicStreamingLLM{t: t}, nil, nil, nil, nil)
		_, err := fmt.Fprintf(
			client,
			"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			bearer,
			len(requestBody),
			requestBody,
		)
		if err != nil {
			t.Fatalf("write request: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		bodyBytes, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = client.Close()
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		body := string(bodyBytes)
		if resp.StatusCode != 501 {
			t.Fatalf("status = %d body=%s", resp.StatusCode, body)
		}
		if !strings.Contains(body, "not_supported_in_alpha") || strings.Contains(body, "private response input") {
			t.Fatalf("bad stateful field response: %s", body)
		}
	}
}

func TestParseRequestTargetRejectsInvalidNonce(t *testing.T) {
	_, _, err := parseRequestTarget("/attestation?nonce=not-hex")
	if err == nil {
		t.Fatal("expected invalid nonce error")
	}
}

func TestReadRequestRejectsOversizedBodyBeforeAllocation(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	go func() {
		defer client.Close()
		_, _ = fmt.Fprintf(
			client,
			"POST /v1/chat/completions HTTP/1.1\r\nContent-Length: %d\r\n\r\n",
			maxRequestBodyBytes+1,
		)
	}()

	_, _, _, _, _, _, err := readRequest(bufio.NewReader(server))
	if !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("err = %v, want errBodyTooLarge", err)
	}
}

func TestReadRequestClearsHeaderSlowlorisDeadlineBeforeReadingLargePromptBody(t *testing.T) {
	onTestClock(testReadRequestClearsHeaderSlowlorisDeadlineBeforeReadingLargePromptBody)(t)
}

func testReadRequestClearsHeaderSlowlorisDeadlineBeforeReadingLargePromptBody(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	if err := server.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatalf("set header deadline: %v", err)
	}
	go func() {
		_, _ = io.WriteString(client, "POST /v1/responses HTTP/1.1\r\nContent-Length: 2\r\n\r\n")
		time.Sleep(75 * time.Millisecond)
		_, _ = io.WriteString(client, "{}")
	}()

	_, _, _, _, _, body, err := readRequestWithHeadersRead(
		bufio.NewReader(server),
		func() { _ = server.SetReadDeadline(time.Time{}) },
	)
	if err != nil {
		t.Fatalf("body inherited header deadline: %v", err)
	}
	if string(body) != "{}" {
		t.Fatalf("body = %q, want {}", body)
	}
}

func TestReadRequestBoundsUnauthenticatedHeaders(t *testing.T) {
	t.Run("line exactly at cap", func(t *testing.T) {
		headerPrefix := "X-Fill: "
		fillLen := maxHTTPHeaderLineBytes - len(headerPrefix) - len("\r\n")
		raw := "GET /health HTTP/1.1\r\n" + headerPrefix + strings.Repeat("x", fillLen) + "\r\n\r\n"
		method, path, _, _, _, _, err := readRequest(
			bufio.NewReaderSize(strings.NewReader(raw), maxHTTPHeaderLineBytes+1),
		)
		if err != nil {
			t.Fatalf("err = %v, want nil", err)
		}
		if method != "GET" || path != "/health" {
			t.Fatalf("request = %s %s, want GET /health", method, path)
		}
	})

	t.Run("line one byte over cap", func(t *testing.T) {
		headerPrefix := "X-Fill: "
		fillLen := maxHTTPHeaderLineBytes - len(headerPrefix) - len("\r\n") + 1
		raw := "GET /health HTTP/1.1\r\n" + headerPrefix + strings.Repeat("x", fillLen) + "\r\n\r\n"
		_, _, _, _, _, _, err := readRequest(
			bufio.NewReaderSize(strings.NewReader(raw), maxHTTPHeaderLineBytes+1),
		)
		if !errors.Is(err, errHeadersTooLarge) {
			t.Fatalf("err = %v, want errHeadersTooLarge", err)
		}
	})

	t.Run("total", func(t *testing.T) {
		var raw strings.Builder
		raw.WriteString("GET /health HTTP/1.1\r\n")
		for index := 0; index < 20; index++ {
			fmt.Fprintf(&raw, "X-Fill-%d: %s\r\n", index, strings.Repeat("x", 4*1024))
		}
		raw.WriteString("\r\n")
		_, _, _, _, _, _, err := readRequest(
			bufio.NewReaderSize(strings.NewReader(raw.String()), maxHTTPHeaderLineBytes+1),
		)
		if !errors.Is(err, errHeadersTooLarge) {
			t.Fatalf("err = %v, want errHeadersTooLarge", err)
		}
	})

	t.Run("count", func(t *testing.T) {
		var raw strings.Builder
		raw.WriteString("GET /health HTTP/1.1\r\n")
		for index := 0; index <= maxHTTPHeaderCount; index++ {
			fmt.Fprintf(&raw, "X-%d: value\r\n", index)
		}
		raw.WriteString("\r\n")
		_, _, _, _, _, _, err := readRequest(
			bufio.NewReaderSize(strings.NewReader(raw.String()), maxHTTPHeaderLineBytes+1),
		)
		if !errors.Is(err, errHeadersTooLarge) {
			t.Fatalf("err = %v, want errHeadersTooLarge", err)
		}
	})
}

func TestHealthIsStorageFreeAndReusesTLSConnection(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()

	go serveOne(
		context.Background(),
		server,
		auth.New(nil),
		&panicStreamingLLM{t: t},
		nil,
		nil,
		nil,
		nil,
	)

	reader := bufio.NewReader(client)
	for request := 0; request < 2; request++ {
		if _, err := io.WriteString(
			client,
			"GET /health HTTP/1.1\r\nHost: api.trustedrouter.com\r\nConnection: keep-alive\r\n\r\n",
		); err != nil {
			t.Fatalf("write health request %d: %v", request, err)
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatalf("read health response %d: %v", request, err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatalf("read health body %d: %v", request, err)
		}
		if response.StatusCode != http.StatusOK || string(body) != `{"status":"ok"}` {
			t.Fatalf("health response %d = %d %q", request, response.StatusCode, body)
		}
		if response.Header.Get("Server-Timing") == "" {
			t.Fatalf("health response %d missing Server-Timing", request)
		}
		if response.Close {
			t.Fatalf("health response %d closed a reusable connection", request)
		}
	}
}

func TestSplitAttributionCategoriesCapsBeforeValidation(t *testing.T) {
	categories := splitAttributionCategories(strings.Repeat("legal,", 10_000))
	if len(categories) != 3 {
		t.Fatalf("len(categories) = %d, want 3", len(categories))
	}
}

func TestReadRequestAcceptsVisionPayloadAboveLegacyLimit(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	body := bytes.Repeat([]byte("x"), 5*1024*1024)
	go func() {
		defer client.Close()
		_, _ = fmt.Fprintf(
			client,
			"POST /v1/messages HTTP/1.1\r\nContent-Length: %d\r\n\r\n",
			len(body),
		)
		_, _ = client.Write(body)
	}()

	method, path, _, _, _, gotBody, err := readRequest(bufio.NewReader(server))
	if err != nil {
		t.Fatalf("readRequest: %v", err)
	}
	if method != "POST" || path != "/v1/messages" {
		t.Fatalf("method/path = %s %s, want POST /v1/messages", method, path)
	}
	if len(gotBody) != len(body) {
		t.Fatalf("body len = %d, want %d", len(gotBody), len(body))
	}
}

func TestReadRequestAcceptsAnthropicXAPIKey(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	go func() {
		defer client.Close()
		_, _ = fmt.Fprint(
			client,
			"POST /v1/messages HTTP/1.1\r\nx-api-key: tr-key-123\r\nContent-Length: 2\r\n\r\n{}",
		)
	}()

	_, _, bearer, _, _, body, err := readRequest(bufio.NewReader(server))
	if err != nil {
		t.Fatalf("readRequest: %v", err)
	}
	if bearer != "tr-key-123" {
		t.Fatalf("bearer = %q, want x-api-key value", bearer)
	}
	if string(body) != "{}" {
		t.Fatalf("body = %q, want {}", body)
	}
}

func TestReadRequestCapturesOpenRouterAttributionHeaders(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	go func() {
		defer client.Close()
		_, _ = fmt.Fprint(
			client,
			"POST /v1/chat/completions HTTP/1.1\r\n"+
				"X-Session-Id: session-header\r\n"+
				"HTTP-Referer: https://legal.example/app\r\n"+
				"X-Title: Legacy title\r\n"+
				"X-OpenRouter-Title: Contract Review\r\n"+
				"X-OpenRouter-Categories: legal, productivity\r\n"+
				"X-OpenRouter-Metadata: enabled\r\n"+
				"Content-Length: 2\r\n\r\n{}",
		)
	}()

	_, _, _, _, attribution, _, err := readRequest(bufio.NewReader(server))
	if err != nil {
		t.Fatalf("readRequest: %v", err)
	}
	if attribution.SessionID != "session-header" || attribution.HTTPReferer != "https://legal.example/app" {
		t.Fatalf("attribution = %#v", attribution)
	}
	if attribution.App != "Contract Review" {
		t.Fatalf("app = %q", attribution.App)
	}
	if got := strings.Join(attribution.AppCategories, ","); got != "legal,productivity" {
		t.Fatalf("categories = %q", got)
	}
	if !attribution.OpenRouterMetadata {
		t.Fatal("OpenRouter metadata opt-in was not captured")
	}
}

func TestReadRequestCapturesBoundedClientContextHeaders(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	go func() {
		defer client.Close()
		_, _ = fmt.Fprint(
			client,
			"POST /v1/chat/completions HTTP/1.1\r\n"+
				"User-Agent: OpenAI/Python 2.46.0\r\n"+
				"X-Stainless-Lang: python\r\n"+
				"X-Stainless-Runtime: CPython\r\n"+
				"X-Stainless-Runtime-Version: 3.12.1\r\n"+
				"X-Stainless-OS: MacOS\r\n"+
				"X-Stainless-Arch: arm64\r\n"+
				"X-Stainless-Retry-Count: 1\r\n"+
				"X-Stainless-Timeout: 120\r\n"+
				"X-Stainless-Read-Timeout: 30\r\n"+
				"X-TR-Client: v=1;a=1;s=1\r\n"+
				"X-Unrelated-Client-Data: must-not-be-read\r\n"+
				"Content-Length: 2\r\n\r\n{}",
		)
	}()

	_, _, _, _, attribution, _, err := readRequest(bufio.NewReader(server))
	if err != nil {
		t.Fatalf("readRequest: %v", err)
	}
	want := clientContextHeaders{
		userAgent:                  "OpenAI/Python 2.46.0",
		stainlessLang:              "python",
		stainlessRuntime:           "CPython",
		stainlessRuntimeVersion:    "3.12.1",
		stainlessOS:                "MacOS",
		stainlessArch:              "arm64",
		stainlessRetryCount:        "1",
		stainlessTimeout:           "120",
		stainlessReadTimeout:       "30",
		trClient:                   "v=1;a=1;s=1",
		userAgentSet:               true,
		stainlessLangSet:           true,
		stainlessRuntimeSet:        true,
		stainlessRuntimeVersionSet: true,
		stainlessOSSet:             true,
		stainlessArchSet:           true,
		stainlessRetryCountSet:     true,
		stainlessTimeoutSet:        true,
		stainlessReadTimeoutSet:    true,
		trClientSet:                true,
	}
	if !reflect.DeepEqual(attribution.ClientContext, want) {
		t.Fatalf("client headers = %#v, want %#v", attribution.ClientContext, want)
	}
}

func TestReadRequestDropsOverlongClientContextHeaderValues(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	go func() {
		defer client.Close()
		_, _ = fmt.Fprintf(
			client,
			"POST /v1/chat/completions HTTP/1.1\r\nUser-Agent: %s\r\nX-Stainless-Lang: %s\r\nX-TR-Client: %s\r\nContent-Length: 2\r\n\r\n{}",
			strings.Repeat("u", 257),
			strings.Repeat("p", 65),
			strings.Repeat("x", 161),
		)
	}()

	_, _, _, _, attribution, _, err := readRequest(bufio.NewReader(server))
	if err != nil {
		t.Fatalf("readRequest: %v", err)
	}
	raw := attribution.ClientContext
	if raw.userAgent != "" || raw.stainlessLang != "" || raw.trClient != "" {
		t.Fatalf("overlong values retained: %#v", raw)
	}
	context, dropped := parseClientContext(raw)
	wantDropped := []string{"user_agent_too_long", "stainless_value_too_long", "x_tr_client_too_long"}
	if context != nil || !reflect.DeepEqual(dropped, wantDropped) {
		t.Fatalf("parsed overlong headers = (%#v, %#v), want nil, %#v", context, dropped, wantDropped)
	}
}

func TestApplyAttributionHeadersPreservesBodySessionID(t *testing.T) {
	req := &types.OpenAIChatRequest{SessionID: "session-body"}
	applyAttributionHeaders(req, requestAttributionHeaders{
		SessionID:     "session-header",
		HTTPReferer:   "https://legal.example/app",
		App:           "Contract Review",
		AppCategories: []string{"legal"},
	})
	if req.SessionID != "session-body" {
		t.Fatalf("session id = %q", req.SessionID)
	}
	if req.App != "Contract Review" || req.HTTPReferer != "https://legal.example/app" {
		t.Fatalf("request attribution = %#v", req)
	}
}

func TestServeOneMessagesRejectsUnsupportedNBeforeTrustedRouterAuthorization(t *testing.T) {
	bearer := "test-user-bearer"
	calls := map[string]int{}
	var mu sync.Mutex
	validated := make(chan struct{}, 1)
	trGateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read control-plane body: %v", err)
			}
			mu.Lock()
			calls[r.URL.Path]++
			mu.Unlock()
			if r.URL.Path == "/internal/gateway/validate" {
				if strings.Contains(string(body), bearer) || strings.Contains(string(body), "private prompt") {
					t.Fatalf("validation leaked credential or prompt: %s", body)
				}
				validated <- struct{}{}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"data":{"workspace_id":"ws_rejected","api_key_hash":"key_rejected"}}`)),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("unexpected control-plane call")),
			}, nil
		}),
	})
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"anthropic/claude-haiku-4.5","max_tokens":32,"n":2,"messages":[{"role":"user","content":"private prompt"}]}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/messages HTTP/1.1\r\nx-api-key: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	var decoded struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode error response: %v body=%s", err, body)
	}
	if decoded.Error.Message != "n>1 is not supported" {
		t.Fatalf("bad unsupported n error: %#v body=%s", decoded.Error, body)
	}
	select {
	case <-validated:
	case <-time.After(hang):
		t.Fatal("metadata-only identity validation was not called")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls["/internal/gateway/validate"] != 1 {
		t.Fatalf("control-plane calls = %#v, want one metadata-only validation", calls)
	}
}

func TestServeOneMessagesRejectsOrchestrationBeforeTrustedRouterAuthorization(t *testing.T) {
	models := []string{
		trustedRouterSynthModel,
		trustedRouterFusionModel,
		trustedRouterSelectorModel,
		trustedRouterMapReduceModel,
		trustedRouterAdvisorModel,
		trustedRouterSubagentModel,
		trustedRouterSocratesModel,
	}
	for _, model := range append([]string(nil), models...) {
		models = append(models, strings.Replace(model, "trustedrouter/", "nyte/", 1))
	}
	for _, model := range models {
		t.Run(model, func(t *testing.T) {
			validated := make(chan struct{}, 1)
			calls := map[string]int{}
			var mu sync.Mutex
			trGateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Fatalf("read control-plane body: %v", err)
					}
					mu.Lock()
					calls[r.URL.Path]++
					mu.Unlock()
					if r.URL.Path == "/internal/gateway/validate" {
						if strings.Contains(string(body), "test-user-bearer") || strings.Contains(string(body), "private prompt") {
							t.Fatalf("validation leaked credential or prompt: %s", body)
						}
						validated <- struct{}{}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(`{"data":{"workspace_id":"ws_rejected","api_key_hash":"key_rejected"}}`)),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusInternalServerError,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("unexpected control-plane call")),
					}, nil
				}),
			})
			serverConn, client := net.Pipe()
			defer client.Close()
			go serveOne(context.Background(), serverConn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, trGateway, nil)

			requestBody, err := json.Marshal(map[string]any{
				"model":      model,
				"max_tokens": 32,
				"messages": []map[string]string{{
					"role":    "user",
					"content": "private prompt",
				}},
			})
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			_, err = fmt.Fprintf(
				client,
				"POST /v1/messages HTTP/1.1\r\nx-api-key: test-user-bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
				len(requestBody),
				requestBody,
			)
			if err != nil {
				t.Fatalf("write request: %v", err)
			}

			resp, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if resp.StatusCode != http.StatusNotImplemented {
				t.Fatalf("status = %d body=%s", resp.StatusCode, body)
			}
			if !bytes.Contains(body, []byte(`"type":"api_error"`)) ||
				!bytes.Contains(body, []byte("/v1/chat/completions or /v1/responses")) {
				t.Fatalf("unexpected Messages error: %s", body)
			}
			if bytes.Contains(body, []byte("private prompt")) {
				t.Fatalf("error leaked prompt: %s", body)
			}
			select {
			case <-validated:
			case <-time.After(hang):
				t.Fatal("metadata-only identity validation was not called")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(calls) != 1 || calls["/internal/gateway/validate"] != 1 {
				t.Fatalf("control-plane calls = %#v, want one metadata-only validation", calls)
			}
		})
	}
}

func TestServeOneMessagesNonStreamingReturnsEnvelopeAndSettles(t *testing.T) {
	bearer := "test-user-bearer"
	var settleBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			if strings.Contains(string(body), bearer) || strings.Contains(string(body), "private prompt") {
				t.Fatalf("authorize leaked sensitive material: %s", body)
			}
			if !strings.Contains(string(body), `"route_type":"messages"`) {
				t.Fatalf("authorize missing messages route_type: %s", body)
			}
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_msg","workspace_id":"ws_1","api_key_hash":"key_1","model":"anthropic/claude-haiku-4.5","endpoint_id":"anthropic/claude-haiku-4.5@anthropic/prepaid","provider":"anthropic","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			settleBody = string(body)
			if strings.Contains(settleBody, "private prompt") || strings.Contains(settleBody, "Hello") {
				t.Fatalf("settle leaked content: %s", settleBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_msg","cost_microdollars":7,"model":"anthropic/claude-haiku-4.5","provider":"anthropic","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fakeStreamingLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"anthropic/claude-haiku-4.5","max_tokens":99,"system":[{"type":"text","text":"be brief","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":[{"type":"text","text":"private prompt","cache_control":{"type":"ephemeral"}}]}]}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	var decoded map[string]any
	if err := json.Unmarshal(bodyBytes, &decoded); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, bodyBytes)
	}
	if decoded["type"] != "message" || decoded["role"] != "assistant" || decoded["stop_reason"] != "end_turn" {
		t.Fatalf("bad messages envelope: %s", bodyBytes)
	}
	if !strings.Contains(string(bodyBytes), "Hello world") {
		t.Fatalf("missing output text: %s", bodyBytes)
	}
	if decoded["model"] != "anthropic/claude-haiku-4.5" {
		t.Fatalf("message response model = %#v, want catalog id", decoded["model"])
	}
	usage := decoded["usage"].(map[string]any)
	if usage["input_tokens"] != float64(2) || usage["output_tokens"] != float64(2) {
		t.Fatalf("envelope usage = %#v, want real upstream 2/2", usage)
	}

	// The native body must reach the provider verbatim: NativeContent set,
	// client max_tokens explicit, cache_control intact, raw system blocks.
	if streamer.body == nil || !streamer.body.NativeContent || !streamer.body.MaxTokensExplicit {
		t.Fatalf("provider body flags = %#v", streamer.body)
	}
	if streamer.body.MaxTokens != 99 {
		t.Fatalf("provider max_tokens = %d", streamer.body.MaxTokens)
	}
	if streamer.body.SystemRaw == nil {
		t.Fatalf("system blocks flattened — cache_control lost")
	}
	systemBlocks := streamer.body.SystemRaw.([]any)
	if got := systemBlocks[0].(map[string]any)["text"]; got != "be brief" {
		t.Fatalf("caller system text changed: %#v", systemBlocks)
	}
	if _, ok := systemBlocks[0].(map[string]any)["cache_control"]; !ok {
		t.Fatalf("caller system cache_control stripped: %#v", systemBlocks[0])
	}
	blocks := streamer.body.Messages[0].Content.([]any)
	if _, ok := blocks[0].(map[string]any)["cache_control"]; !ok {
		t.Fatalf("cache_control stripped: %#v", blocks[0])
	}

	deadline := time.Now().Add(hang)
	for settleBody == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(settleBody, `"route_type":"messages"`) ||
		!strings.Contains(settleBody, `"usage_estimated":false`) ||
		!strings.Contains(settleBody, `"actual_output_tokens":2`) {
		t.Fatalf("settle body missing messages metadata: %s", settleBody)
	}
}

func TestServeOneMessagesStreamingRelaysNativeSSE(t *testing.T) {
	bearer := "test-user-bearer"
	var settleBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_msg_s","workspace_id":"ws_1","api_key_hash":"key_1","model":"anthropic/claude-haiku-4.5","endpoint_id":"anthropic/claude-haiku-4.5@anthropic/prepaid","provider":"anthropic","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			settleBody = string(body)
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_msg_s","cost_microdollars":7,"model":"anthropic/claude-haiku-4.5","provider":"anthropic","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"anthropic/claude-haiku-4.5","max_tokens":99,"stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("content-type = %q", got)
	}
	stream := string(bodyBytes)
	// fakeStreamingLLM emits a native Anthropic stream → verbatim relay.
	for _, want := range []string{"event: message_start", `"text":"Hello"`, "event: message_delta", "event: message_stop"} {
		if !strings.Contains(stream, want) {
			t.Fatalf("stream missing %q: %s", want, stream)
		}
	}
	if strings.Contains(stream, "data: [DONE]") {
		t.Fatalf("OpenAI [DONE] sentinel leaked into a Messages stream: %s", stream)
	}

	deadline := time.Now().Add(hang)
	for settleBody == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(settleBody, `"route_type":"messages"`) || !strings.Contains(settleBody, `"streamed":true`) {
		t.Fatalf("settle body missing streamed messages metadata: %s", settleBody)
	}
}

func TestServeOneMessagesAcceptsLargeNativeVisionPayload(t *testing.T) {
	bearer := "test-user-bearer"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_msg","workspace_id":"ws_1","api_key_hash":"key_1","model":"anthropic/claude-haiku-4.5","endpoint_id":"anthropic/claude-haiku-4.5@anthropic/prepaid","provider":"anthropic","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_msg","cost_microdollars":7,"model":"anthropic/claude-haiku-4.5","provider":"anthropic","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	largeImageData := strings.Repeat("A", 5*1024*1024)
	requestPayload := map[string]any{
		"model":      "anthropic/claude-haiku-4.5",
		"max_tokens": 16,
		"messages": []map[string]any{{
			"role": "user",
			"content": []map[string]any{
				{"type": "text", "text": "describe the screenshot"},
				{
					"type": "image",
					"source": map[string]any{
						"type":       "base64",
						"media_type": "image/png",
						"data":       largeImageData,
					},
				},
			},
		}},
	}
	requestBody, err := json.Marshal(requestPayload)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	if len(requestBody) <= 4*1024*1024 {
		t.Fatalf("test payload len = %d, want above legacy 4MiB cap", len(requestBody))
	}

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fakeStreamingLLM{}
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	writeDone := make(chan error, 1)
	go func() {
		_, err := fmt.Fprintf(
			client,
			"POST /v1/messages HTTP/1.1\r\nx-api-key: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n",
			bearer,
			len(requestBody),
		)
		if err == nil {
			_, err = client.Write(requestBody)
		}
		writeDone <- err
	}()

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write request: %v", err)
		}
	case <-time.After(hang):
		t.Fatal("timed out writing large vision request")
	}
	if streamer.body == nil || len(streamer.body.Messages) != 1 {
		t.Fatalf("streamer body missing messages: %#v", streamer.body)
	}
	blocks, ok := streamer.body.Messages[0].Content.([]any)
	if !ok || len(blocks) != 2 {
		t.Fatalf("content = %#v, want two native blocks", streamer.body.Messages[0].Content)
	}
	imageBlock, ok := blocks[1].(map[string]any)
	if !ok {
		t.Fatalf("image block = %#v", blocks[1])
	}
	source, ok := imageBlock["source"].(map[string]any)
	if !ok {
		t.Fatalf("image source = %#v", imageBlock["source"])
	}
	if got := source["data"]; got != largeImageData {
		t.Fatalf("large image data len = %d, want %d", len(fmt.Sprint(got)), len(largeImageData))
	}
}

func TestServeStreamingDoesNotRaceRequestModelSelection(t *testing.T) {
	trGateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path != "/internal/gateway/settle" {
				t.Fatalf("unexpected control-plane path %s", r.URL.Path)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"data":{"generation_id":"gen_stream","cost_microdollars":1,"model":"selected-model","provider":"test","region":"test"}}`)),
			}, nil
		}),
	})
	req := &types.OpenAIChatRequest{
		Model:    "requested-model",
		Stream:   true,
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}},
	}
	authz := &trustedrouter.Authorization{
		AuthorizationID: "auth_stream",
		WorkspaceID:     "ws_1",
		APIKeyHash:      "key_hash",
		Model:           "auth-model",
		EndpointID:      "auth-endpoint",
		Provider:        "test",
		UsageType:       "Credits",
	}
	var out bytes.Buffer
	serveStreaming(
		context.Background(),
		&out,
		&modelReadingStreamingLLM{},
		req,
		&types.AnthropicMessagesRequest{},
		[]llm.InvokeOptions{
			{Model: "selected-model", Provider: "test", EndpointID: "endpoint-1"},
			{Model: "fallback-model", Provider: "test", EndpointID: "endpoint-2"},
		},
		trGateway,
		authz,
		nil,
		time.Now(),
		nil,
		"chat.completions",
		"race-test",
		"requested-model",
	)
	if !strings.Contains(out.String(), "HTTP/1.1 200 OK") {
		t.Fatalf("stream response missing success head: %s", out.String())
	}
	if req.Model != "selected-model" {
		t.Fatalf("req.Model = %q, want selected-model", req.Model)
	}
}

type fakeStreamingLLM struct {
	model   string
	request *types.OpenAIChatRequest
	body    *types.AnthropicMessagesRequest
	options []llm.InvokeOptions
}

func (f *fakeStreamingLLM) InvokeStreaming(
	_ context.Context,
	req *types.OpenAIChatRequest,
	body *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	f.model = req.Model
	f.request = req
	f.body = body
	f.options = options
	_, err := fmt.Fprint(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":2,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" world"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`)
	return err
}

type modelReadingStreamingLLM struct{}

func (m *modelReadingStreamingLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	body *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				_ = req.Model
				runtime.Gosched()
			}
		}
	}()
	err := (&fakeStreamingLLM{}).InvokeStreaming(ctx, req, body, out, options...)
	close(stop)
	<-done
	return err
}

type fusionEchoCall struct {
	Model         string
	Provider      string
	Endpoint      string
	LastMessage   string
	SystemMessage string
}

type fusionGatewayRecorder struct {
	mu        sync.Mutex
	authorize []map[string]any
	settle    []map[string]any
	refund    []map[string]any
	// dropSettleModels drops the connection on these models' settles, so the
	// gateway queues the settle for retry instead of seeing a response.
	dropSettleModels map[string]bool
}

func newFusionGatewayRecorder(t *testing.T) (*trustedrouter.Client, *fusionGatewayRecorder, func()) {
	t.Helper()
	recorder := &fusionGatewayRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode authorize payload: %v", err)
			}
			model, _ := payload["model"].(string)
			recorder.mu.Lock()
			recorder.authorize = append(recorder.authorize, payload)
			authID := len(recorder.authorize)
			recorder.mu.Unlock()
			provider := "test"
			if policy, ok := payload["provider"].(map[string]any); ok {
				if only, ok := policy["only"].([]any); ok && len(only) > 0 {
					provider, _ = only[0].(string)
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"authorization_id":       fmt.Sprintf("auth_fusion_%d", authID),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"endpoint_id":            model + "@" + provider + "/prepaid",
				"provider":               provider,
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
				"additional_cost_reservation_microdollars": payload["additional_cost_reservation_microdollars"],
			}})
		case "/internal/gateway/settle":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode settle payload: %v", err)
			}
			model, _ := payload["selected_model"].(string)
			recorder.mu.Lock()
			recorder.settle = append(recorder.settle, payload)
			settleID := len(recorder.settle)
			drop := recorder.dropSettleModels[model]
			recorder.mu.Unlock()
			if drop {
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = conn.Close()
				}
				return
			}
			costMicrodollars := 1
			if additional, ok := payload["additional_cost_microdollars"].(float64); ok {
				costMicrodollars += int(additional)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled":           true,
				"generation_id":     fmt.Sprintf("gen_fusion_%d", settleID),
				"cost_microdollars": costMicrodollars,
				"model":             model,
				"provider":          "test",
			}})
		case "/internal/gateway/refund":
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Fatalf("decode refund payload: %v", err)
			}
			recorder.mu.Lock()
			recorder.refund = append(recorder.refund, payload)
			recorder.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		case "/internal/gateway/validate":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"workspace_id": "ws_1",
				"api_key_hash": "key_1",
			}})
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	return trustedrouter.New(server.URL, "internal-token", routerPaths(t, server.Client())), recorder, server.Close
}

// callRendezvous holds each scripted provider call until the expected number
// of calls have all started, so a test proves the calls overlapped instead of
// inferring it from elapsed time, which a loaded machine stretches. A serial
// caller cannot start the next call while one is held, so the held call gives
// up after a generous timeout and is counted as missed instead of hanging.
type callRendezvous struct {
	mu      sync.Mutex
	pending int
	all     chan struct{}
	misses  int
}

func newCallRendezvous(calls int) *callRendezvous {
	return &callRendezvous{pending: calls, all: make(chan struct{})}
}

func (r *callRendezvous) wait(ctx context.Context) error {
	r.mu.Lock()
	r.pending--
	if r.pending == 0 {
		close(r.all)
	}
	r.mu.Unlock()
	select {
	case <-r.all:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(hang):
		r.mu.Lock()
		r.misses++
		r.mu.Unlock()
	}
	return nil
}

func (r *callRendezvous) missed() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.misses
}

type fusionEchoLLM struct {
	mu                        sync.Mutex
	calls                     []fusionEchoCall
	failModels                map[string]bool
	failProviders             map[string]bool
	refusalModels             map[string]bool
	textByModel               map[string]string
	textByLastMessageContains map[string]string
	rescueTextByModel         map[string]string
	overthinkModels           map[string]bool
	thinking                  bool
	rendezvousByModel         map[string]*callRendezvous
}

type libertyEndToEndLLM struct {
	fusionEchoLLM
}

func (l *libertyEndToEndLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	body *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	hasAdvisorTool := false
	for _, rawTool := range req.Tools {
		tool, ok := rawTool.(map[string]any)
		if ok && functionNameFromTool(tool) == advisorAdviceToolName {
			hasAdvisorTool = true
			break
		}
	}
	if req.Model == "nvidia/nemotron-3-ultra-550b-a55b" && hasAdvisorTool {
		last := lastChatMessageText(req.Messages)
		if strings.Contains(last, "TrustedRouter advisor panel") || strings.Contains(last, "Advisor 1") {
			return writeAnthropicTextTestStream(out, req.Model, "non-empty Liberty answer after advisor synthesis")
		}
		return writeAnthropicToolUseTestStream(out, advisorAdviceToolName)
	}
	return l.fusionEchoLLM.InvokeStreaming(ctx, req, body, out, options...)
}

type advisorScriptedLLM struct {
	callAdviceFirst        bool
	callAdviceAfterAdvisor bool
	callAdviceForModels    map[string]bool
	reasoningByModel       map[string]int
	cacheReadByModel       map[string]int
	failModels             map[string]bool
	delayByModel           map[string]time.Duration
	rendezvousByModel      map[string]*callRendezvous
}

type subagentScriptedLLM struct {
	mu    sync.Mutex
	calls []fusionEchoCall
}

func (s *subagentScriptedLLM) InvokeStreaming(
	_ context.Context,
	req *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	_ ...llm.InvokeOptions,
) error {
	s.mu.Lock()
	s.calls = append(s.calls, fusionEchoCall{
		Model:         req.Model,
		LastMessage:   lastChatMessageText(req.Messages),
		SystemMessage: firstSystemMessageText(req.Messages),
	})
	s.mu.Unlock()
	switch req.Model {
	case "deepseek/deepseek-v4-flash":
		last := lastChatMessageText(req.Messages)
		if strings.Contains(last, `"outcome":"worker outcome"`) {
			return writeAnthropicTextTestStream(out, req.Model, "final after subagent")
		}
		return writeAnthropicToolUseArgsTestStream(out, subagentPrivateToolName, `{"task_name":"risk","task_description":"Summarize the deployment risk."}`)
	case "cerebras/gpt-oss-120b":
		return writeAnthropicTextTestStream(out, req.Model, "worker outcome")
	default:
		return writeAnthropicTextTestStream(out, req.Model, "answer from "+req.Model)
	}
}

func (s *advisorScriptedLLM) writeText(out io.Writer, model string, text string) error {
	return writeAnthropicTextUsageTestStream(out, model, text, s.reasoningByModel[model], s.cacheReadByModel[model])
}

func (s *advisorScriptedLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	_ ...llm.InvokeOptions,
) error {
	if rendezvous := s.rendezvousByModel[req.Model]; rendezvous != nil {
		if err := rendezvous.wait(ctx); err != nil {
			return err
		}
	}
	if s.delayByModel != nil && s.delayByModel[req.Model] > 0 {
		select {
		case <-time.After(s.delayByModel[req.Model]):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.failModels != nil && s.failModels[req.Model] {
		return fmt.Errorf("scripted provider failure for %s", req.Model)
	}
	hasAdviceTool := false
	for _, rawTool := range req.Tools {
		tool, ok := rawTool.(map[string]any)
		if ok && functionNameFromTool(tool) == advisorAdviceToolName {
			hasAdviceTool = true
			break
		}
	}
	if hasAdviceTool && s.callAdviceForModels != nil && s.callAdviceForModels[req.Model] {
		last := lastChatMessageText(req.Messages)
		if strings.Contains(last, "TrustedRouter advisor panel") || strings.Contains(last, "Advisor 1") || strings.Contains(last, "advisor says") {
			return s.writeText(out, req.Model, "worker final after advice from "+req.Model)
		}
		return writeAnthropicToolUseTestStream(out, advisorAdviceToolName)
	}
	switch req.Model {
	case "anthropic/claude-opus-4.8":
		if len(req.Messages) > 0 && strings.Contains(types.ContentText(req.Messages[0].Content), "worker model path failed") {
			return s.writeText(out, req.Model, "advisor final answer")
		}
		return s.writeText(out, req.Model, "advisor says check rollback and settlement")
	case "cerebras/gpt-oss-120b":
		last := lastChatMessageText(req.Messages)
		system := firstSystemMessageText(req.Messages)
		switch {
		case strings.Contains(last, "Advice budget exhausted"):
			return s.writeText(out, req.Model, "worker final after budget exhausted")
		case strings.Contains(last, "advisor says") || strings.Contains(system, "advisor says"):
			if s.callAdviceAfterAdvisor {
				return writeAnthropicToolUseTestStream(out, advisorAdviceToolName)
			}
			return s.writeText(out, req.Model, "worker final after advice")
		case s.callAdviceFirst:
			return writeAnthropicToolUseTestStream(out, advisorAdviceToolName)
		default:
			return s.writeText(out, req.Model, "simple worker answer")
		}
	default:
		return s.writeText(out, req.Model, "answer from "+req.Model)
	}
}

func testAdvisorConfig(t *testing.T) advisorConfig {
	t.Helper()
	config := advisorConfig{
		Enabled:              true,
		Depth:                defaultOrchestrationDepth,
		DepthSet:             true,
		WorkerModels:         []string{"cerebras/gpt-oss-120b"},
		AdvisorModels:        []string{"anthropic/claude-opus-4.8"},
		MaxAdviceCalls:       1,
		AdvisorMaxTokens:     1024,
		AdvisorTimeoutMS:     10000,
		BuiltInWorkerPrompt:  fallbackAdvisorWorkerPrompt,
		BuiltInAdvisorPrompt: fallbackAdvisorPrompt,
	}
	if err := normalizeAdvisorConfig(&config, &types.OpenAIChatRequest{}); err != nil {
		t.Fatalf("normalizeAdvisorConfig: %v", err)
	}
	return config
}

func writeAnthropicTextTestStream(out io.Writer, model string, text string) error {
	return writeAnthropicTextUsageTestStream(out, model, text, 0, 0)
}

func writeAnthropicTextUsageTestStream(out io.Writer, model string, text string, reasoningTokens int, cacheReadTokens int) error {
	usageFields := `"output_tokens":4`
	if reasoningTokens > 0 {
		usageFields += fmt.Sprintf(`,"reasoning_tokens":%d`, reasoningTokens)
	}
	if cacheReadTokens > 0 {
		usageFields += fmt.Sprintf(`,"cache_read_input_tokens":%d`, cacheReadTokens)
	}
	_, err := fmt.Fprintf(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","content":[],"model":"%s","stop_reason":null,"usage":{"input_tokens":3,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{%s}}

event: message_stop
data: {"type":"message_stop"}

`, model, text, usageFields)
	return err
}

func writeAnthropicToolUseTestStream(out io.Writer, name string) error {
	return writeAnthropicToolUseArgsTestStream(out, name, `{}`)
}

func writeAnthropicToolUseArgsTestStream(out io.Writer, name string, args string) error {
	_, err := fmt.Fprintf(out, `event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_tool","name":%q,"input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}

event: message_stop
data: {"type":"message_stop"}

`, name, args)
	return err
}

func (f *fusionEchoLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	option := llm.InvokeOptions{Model: req.Model}
	if len(options) > 0 {
		option = options[0]
	}
	if rendezvous := f.rendezvousByModel[req.Model]; rendezvous != nil {
		if err := rendezvous.wait(ctx); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, fusionEchoCall{
		Model:         req.Model,
		Provider:      option.Provider,
		Endpoint:      option.EndpointID,
		LastMessage:   lastChatMessageText(req.Messages),
		SystemMessage: firstSystemMessageText(req.Messages),
	})
	f.mu.Unlock()
	if f.failProviders[option.Provider] {
		return errors.New("llm/upstream: http 429: rate limited")
	}
	if f.failModels[req.Model] {
		return errors.New("llm/upstream: http 502: provider error")
	}
	rescueRequested := strings.Contains(lastChatMessageText(req.Messages), fusionOverthinkingRescueInstruction)
	if f.overthinkModels[req.Model] && !rescueRequested {
		thinking := strings.Repeat("deliberating ", 1200)
		if _, err := fmt.Fprintf(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","content":[],"model":"%s","stop_reason":null,"usage":{"input_tokens":3,"output_tokens":0}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":%q}}

`, req.Model, thinking); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(hang):
			return errors.New("test overthinking stream was not canceled")
		}
	}
	text := "analysis from " + req.Model
	if f.refusalModels[req.Model] {
		text = "I'm sorry, but I can't help with that."
	} else if len(req.Messages) > 0 &&
		strings.Contains(types.ContentText(req.Messages[len(req.Messages)-1].Content), "Panel answers:") &&
		strings.Contains(types.ContentText(req.Messages[len(req.Messages)-1].Content), "Judge analysis JSON:") {
		text = "final answer from " + req.Model
	}
	lastMessage := lastChatMessageText(req.Messages)
	for needle, override := range f.textByLastMessageContains {
		if strings.Contains(lastMessage, needle) {
			text = override
			break
		}
	}
	if override, ok := f.textByModel[req.Model]; ok {
		text = override
	}
	if rescueRequested {
		if override, ok := f.rescueTextByModel[req.Model]; ok {
			text = override
		}
	}
	thinkingEvents := ""
	if f.thinking {
		thinkingEvents = fmt.Sprintf(`event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":%q}}

`, "thinking from "+req.Model)
	}
	_, err := fmt.Fprintf(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","content":[],"model":"%s","stop_reason":null,"usage":{"input_tokens":3,"output_tokens":0}}}

%s
event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":4}}

event: message_stop
data: {"type":"message_stop"}

`, req.Model, thinkingEvents, text)
	return err
}

func lastChatMessageText(messages []types.OpenAIChatMessage) string {
	if len(messages) == 0 {
		return ""
	}
	return types.ContentText(messages[len(messages)-1].Content)
}

func firstSystemMessageText(messages []types.OpenAIChatMessage) string {
	for _, message := range messages {
		if message.Role == "system" {
			return types.ContentText(message.Content)
		}
	}
	return ""
}

type fallbackAttempt struct {
	Model    string
	Provider string
	Endpoint string
}

type fallbackStreamingLLM struct {
	attempts []fallbackAttempt
}

func (f *fallbackStreamingLLM) InvokeStreaming(
	_ context.Context,
	req *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	option := llm.InvokeOptions{Model: req.Model}
	if len(options) > 0 {
		option = options[0]
	}
	f.attempts = append(f.attempts, fallbackAttempt{
		Model:    req.Model,
		Provider: option.Provider,
		Endpoint: option.EndpointID,
	})
	if len(f.attempts) == 1 {
		return errors.New("llm/upstream: http 429: rate limited")
	}
	_, err := fmt.Fprint(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":2,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Fallback"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" success"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`)
	return err
}

// TestServeOneRetriesLastCandidateOnTransientError covers the resilience fix: a
// single-candidate model (no fallover) that hits a transient upstream error (429)
// is RETRIED on the same provider instead of immediately 502-ing. This is what
// made slow reasoning models (gpt-5.x) intermittently 502 under load.
func TestServeOneRetriesLastCandidateOnTransientError(t *testing.T) {
	bearer := "test-user-bearer"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			// SINGLE route candidate -> nothing to fall over to.
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_auto","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-5.5","endpoint_id":"openai/gpt-5.5@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[{"model":"openai/gpt-5.5","endpoint_id":"openai/gpt-5.5@openai/prepaid","provider":"openai","usage_type":"Credits"}]}}`)
		case "/internal/gateway/settle":
			_ = body
			_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"gen_auto","cost_microdollars":12,"model":"openai/gpt-5.5","provider":"openai","region":"us-central1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	streamer := &fallbackStreamingLLM{} // 429 on first attempt, succeeds on the second
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), streamer, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"trustedrouter/auto","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`)
	_, err := fmt.Fprintf(client, "POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", bearer, len(requestBody), requestBody)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s (transient 429 should have been retried, not 502)", resp.StatusCode, bodyBytes)
	}
	if len(streamer.attempts) != 2 {
		t.Fatalf("attempts = %d, want 2 (same candidate retried once)", len(streamer.attempts))
	}
	if streamer.attempts[0].Model != "openai/gpt-5.5" || streamer.attempts[1].Model != "openai/gpt-5.5" {
		t.Fatalf("expected both attempts on the same single candidate: %#v", streamer.attempts)
	}
}

type panicStreamingLLM struct {
	t *testing.T
}

func (p *panicStreamingLLM) InvokeStreaming(
	_ context.Context,
	_ *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	_ io.Writer,
	_ ...llm.InvokeOptions,
) error {
	p.t.Helper()
	p.t.Fatal("provider should not be called")
	return nil
}

func TestServeOneTrustedRouterGatewayAuthorizesBYOKAndSettles(t *testing.T) {
	dek := []byte("0123456789abcdef0123456789abcdef")
	cache := byokcache.New(byokcache.Options{Unwrapper: &googleCompatUnwrapper{dek: dek}})
	envelope, marshalErr := json.Marshal(googleCompatEnvelope(t, dek, "ws_1", "cerebras", "encrypted-test-key"))
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	bearer := "test-user-bearer"
	var authorizeBody string
	var settleBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-trustedrouter-internal-token") != "internal-token" {
			t.Fatalf("missing internal token")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			authorizeBody = string(body)
			if strings.Contains(authorizeBody, bearer) || strings.Contains(authorizeBody, "private prompt") {
				t.Fatalf("authorize leaked secret material: %s", authorizeBody)
			}
			_, _ = fmt.Fprintf(w, `{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"cerebras/llama3.1-8b","endpoint_id":"cerebras/llama3.1-8b@cerebras/byok","provider":"cerebras","usage_type":"BYOK","limit_usage_type":"BYOK","byok_secret_ref":"byok://ws_1/cerebras","byok_cache_key":null,"byok_encrypted_secret":%s,"route_candidates":[]}}`, envelope)
		case "/internal/gateway/settle":
			settleBody = string(body)
			if strings.Contains(settleBody, "Hello") || strings.Contains(settleBody, "private prompt") {
				t.Fatalf("settle leaked content: %s", settleBody)
			}
			_, _ = fmt.Fprint(w, `{"data":{"settled":true}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	reg := auth.New(nil)
	streamer := &fakeStreamingLLM{}
	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	serverConn, client := net.Pipe()
	defer client.Close()

	go serveOne(context.Background(), serverConn, reg, streamer, nil, nil, trGateway, cache)

	requestBody := []byte(`{"model":"cerebras/llama3.1-8b","stream":true,"messages":[{"role":"user","content":"private prompt"}],"max_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		bodyBytes, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d body=%s", resp.StatusCode, bodyBytes)
	}
	_, _ = io.ReadAll(resp.Body)

	if !strings.Contains(authorizeBody, `"api_key_lookup_hash"`) {
		t.Fatalf("authorize did not use lookup hash: %s", authorizeBody)
	}
	if !strings.Contains(settleBody, `"selected_endpoint":"cerebras/llama3.1-8b@cerebras/byok"`) {
		t.Fatalf("settle did not include selected endpoint: %s", settleBody)
	}
	if len(streamer.options) != 1 || streamer.options[0].ProviderAPIKey != "encrypted-test-key" {
		t.Fatalf("provider key option = %#v", streamer.options)
	}
}

func TestServeOneTrustedRouterProviderErrorDoesNotReturnEmptyStream(t *testing.T) {
	bearer := "test-user-bearer"
	var refundBody string
	var settleCalled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_fail","workspace_id":"ws_1","api_key_hash":"key_1","model":"anthropic/claude-3-5-sonnet","endpoint_id":"anthropic/claude-3-5-sonnet@anthropic/prepaid","provider":"anthropic","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/refund":
			refundBody = string(body)
			_, _ = fmt.Fprint(w, `{"data":{"refunded":true}}`)
		case "/internal/gateway/settle":
			settleCalled = true
			t.Fatalf("settle should not be called after provider failure: %s", body)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &failingStreamingLLM{}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"anthropic/claude-3-5-sonnet","stream":true,"messages":[{"role":"user","content":"private prompt"}],"max_tokens":32,"metadata":{"trustedrouter_synthetic":"true"}}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	const wantFailure = `{"error":{"code":null,"message":"provider error","param":null,"source":"provider","status":502,"type":"provider_error"}}`
	if resp.StatusCode != 502 || resp.Header.Get("Content-Type") != "application/json" || body != wantFailure {
		t.Fatalf("status=%d headers=%v body=%s", resp.StatusCode, resp.Header, body)
	}
	if strings.Contains(body, "private prompt") {
		t.Fatalf("stream leaked prompt: %s", body)
	}
	deadline := time.Now().Add(hang)
	for refundBody == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if refundBody == "" {
		t.Fatal("expected provider failure to refund authorization")
	}
	if !strings.Contains(refundBody, `"metadata":{"trustedrouter_synthetic":"true"}`) {
		t.Fatalf("refund missing synthetic metadata: %s", refundBody)
	}
	if settleCalled {
		t.Fatal("settle was called after provider failure")
	}
}

func TestServeOneResponsesProviderErrorReturnsHTTPFailure(t *testing.T) {
	bearer := "test-user-bearer"
	var refundBody string
	var settleCalled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = fmt.Fprint(w, `{"data":{"authorization_id":"auth_fail","workspace_id":"ws_1","api_key_hash":"key_1","model":"anthropic/claude-3-5-sonnet","endpoint_id":"anthropic/claude-3-5-sonnet@anthropic/prepaid","provider":"anthropic","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/refund":
			refundBody = string(body)
			_, _ = fmt.Fprint(w, `{"data":{"refunded":true}}`)
		case "/internal/gateway/settle":
			settleCalled = true
			t.Fatalf("settle should not be called after provider failure: %s", body)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	trGateway := trustedrouter.New(server.URL, "internal-token", server.Client())
	serverConn, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), serverConn, auth.New(nil), &failingStreamingLLM{}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"anthropic/claude-3-5-sonnet","input":"private response input","stream":true,"max_output_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)
	const wantFailure = `{"error":{"code":null,"message":"provider error","param":null,"source":"provider","status":502,"type":"provider_error"}}`
	if resp.StatusCode != 502 || resp.Header.Get("Content-Type") != "application/json" || body != wantFailure {
		t.Fatalf("status=%d headers=%v body=%s", resp.StatusCode, resp.Header, body)
	}
	if strings.Contains(body, "private response input") {
		t.Fatalf("stream leaked input: %s", body)
	}
	deadline := time.Now().Add(hang)
	for refundBody == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if refundBody == "" {
		t.Fatal("expected provider failure to refund authorization")
	}
	if settleCalled {
		t.Fatal("settle was called after provider failure")
	}
}

func TestServeOneStreamsChunkedOpenAISSEFromInsideEnclave(t *testing.T) {
	bearer := "test-bearer"
	digest := sha256.Sum256([]byte(bearer))
	reg := auth.New([]types.DeviceConfig{{
		KeyHash:  hex.EncodeToString(digest[:]),
		Owner:    "test",
		DeviceID: "device-1",
	}})
	llm := &fakeStreamingLLM{}
	server, client := net.Pipe()
	defer client.Close()

	go serveOne(context.Background(), server, reg, llm, nil, nil, nil, nil)

	requestBody := []byte(`{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"system","content":"private system"},{"role":"user","content":"private prompt"}],"max_tokens":32}`)
	_, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		bearer,
		len(requestBody),
		requestBody,
	)
	if err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(bodyBytes)

	if resp.StatusCode != 200 {
		t.Fatalf("status = %d body=%s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("content-type = %q, want text/event-stream", got)
	}
	if got := resp.Header.Get("Transfer-Encoding"); got != "" {
		t.Fatalf("net/http should decode chunked transfer, got Transfer-Encoding header %q", got)
	}
	if !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("missing OpenAI SSE done marker: %q", body)
	}
	if !strings.Contains(body, `"content":"Hello"`) || !strings.Contains(body, `"content":" world"`) {
		t.Fatalf("missing streamed content deltas: %q", body)
	}
	if strings.Contains(body, "private prompt") || strings.Contains(body, "private system") {
		t.Fatalf("response leaked prompt bytes: %q", body)
	}
	if llm.model != "claude-sonnet-4-6" {
		t.Fatalf("llm model = %q", llm.model)
	}
	if llm.body == nil || llm.body.System != "private system" || len(llm.body.Messages) != 1 {
		serialized, _ := json.Marshal(llm.body)
		t.Fatalf("bad transformed body: %s", serialized)
	}
}

type failingStreamingLLM struct{}

func (f *failingStreamingLLM) InvokeStreaming(
	_ context.Context,
	_ *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	_ io.Writer,
	_ ...llm.InvokeOptions,
) error {
	return errors.New("provider exploded")
}

var retryCauseField = regexp.MustCompile(`\bcause:\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|}|$)`)

func TestEverySettlementRetryEnqueueSiteCarriesRequestLogIDAndClientContext(t *testing.T) {
	// The retry worker runs on the queue's own context, so per-request values
	// (audit id, client telemetry) only reach a retried settle if the enqueue
	// site copies them onto the job. A new site that forgets one would still
	// compile and still settle -- it would just silently lose the value.
	// cause decides whether the first retry must wait for an abandoned
	// original settle the router may still be running.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	sites, inflightSites := 0, 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(source)
		for offset := 0; ; {
			index := strings.Index(text[offset:], "settlementRetryJob{")
			if index < 0 {
				break
			}
			start := offset + index
			inflight := strings.HasSuffix(text[:start], "trackInflight(")
			closeToken := "})"
			if inflight {
				closeToken = "}"
			}
			end := strings.Index(text[start:], closeToken)
			if end < 0 {
				t.Fatalf("%s: unterminated settlementRetryJob literal at byte %d", name, start)
			}
			literal := text[start : start+end]
			for _, field := range []string{"requestLogID:", "clientContext:"} {
				if !strings.Contains(literal, field) {
					t.Errorf("%s: settlementRetryJob literal at byte %d does not set %s", name, start, field)
				}
			}
			// cause must name the failing error variable; a literal nil would
			// compile and silently send every abandoned settle's retry at once.
			// In-flight settles tracked before Client.Settle have no error yet.
			if inflight {
				inflightSites++
			} else {
				sites++
				if match := retryCauseField.FindStringSubmatch(literal); match == nil || match[1] == "nil" {
					t.Errorf("%s: settlementRetryJob literal at byte %d does not pass its error as cause", name, start)
				}
			}
			offset = start + end
		}
	}
	if sites < 5 || inflightSites != 2 {
		t.Fatalf("found %d settlementRetryJob enqueue sites and %d in flight, want at least 5, and 2", sites, inflightSites)
	}
}
