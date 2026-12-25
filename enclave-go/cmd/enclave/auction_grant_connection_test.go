package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// An invocation that ended in an error without asking the network for a
// connection is the gateway's own refusal, whatever the error says, except
// that an adapter's own refusal of the request (a status the worker reads so)
// is counted as before; one that asked is the provider's, as before. An
// invocation without an error is read the same either way. An AdapterError is
// the gateway's own even after a connection was asked for.
func TestAuctionGrantProviderAttemptNeedsAConnectionForAnError(t *testing.T) {
	type attempt = trustedrouter.AuctionProviderAttempt
	translation := &adapter.AdapterError{Status: http.StatusBadRequest, Message: "unsupported parameter"}
	for _, tc := range []struct {
		name        string
		err         error
		output      int
		cancelled   bool
		asked       bool
		wantCounted bool
		want        attempt
	}{
		{"an error before any connection", errors.New("llm/test: no client for this model"), 0, false, false, false, attempt{}},
		{"a provider status before any connection", auctionProviderStatus(503), 0, false, false, false, attempt{}},
		{"a 404 before any connection", auctionProviderStatus(404), 0, false, false, false, attempt{}},
		{"the adapter's own 400 before any connection", auctionProviderStatus(400), 0, false, false, true, attempt{RawStatus: 400, Failed: true}},
		{"the adapter's own 422 before any connection", auctionProviderStatus(422), 0, false, false, true, attempt{RawStatus: 422, Failed: true}},
		{"cut short before any connection", context.Canceled, 0, true, false, false, attempt{}},
		{"the same error after a connection was asked for", errors.New("llm/test: no client for this model"), 0, false, true, true, attempt{Failed: true}},
		{"a provider status after a connection was asked for", auctionProviderStatus(503), 0, false, true, true, attempt{RawStatus: 503, Failed: true}},
		{"an answer without a connection seen", nil, 12, false, false, true, attempt{Answered: true}},
		{"a clean end without output or a connection seen", nil, 0, false, false, true, attempt{Failed: true}},
		{"a translation failure after a connection was asked for", translation, 0, false, true, false, attempt{}},
		{"a translation failure, wrapped", fmt.Errorf("llm/test: %w", translation), 0, false, true, false, attempt{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counted, got := auctionProviderAttempt(tc.err, tc.output, tc.cancelled, false, tc.asked)
			if counted != tc.wantCounted || got != tc.want {
				t.Fatalf("auctionProviderAttempt = (%t, %+v), want (%t, %+v)", counted, got, tc.wantCounted, tc.want)
			}
		})
	}
}

// auctionHTTPLLM sends every invocation to url with an ordinary HTTP client on
// the invocation's context, as the provider adapters do, and marks nothing
// itself: whether it asked for a connection is seen only through the hook the
// provider loop puts on that context.
type auctionHTTPLLM struct {
	url   string
	calls atomic.Int64
}

func (f *auctionHTTPLLM) InvokeStreaming(
	ctx context.Context,
	_ *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	_ io.Writer,
	_ ...llm.InvokeOptions,
) error {
	f.calls.Add(1)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.url, strings.NewReader("{}"))
	if err != nil {
		return err
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return &upstreamerror.Error{Status: resp.StatusCode, Body: string(body)}
	}
	return errors.New("the test server answered 200")
}

// A granted request run through the provider loop: an adapter that refused
// before sending anything is not held against the provider, nor is a
// translation failure of the request; an adapter's own refusal of the request
// keeps its status, so that the worker makes the item's final result of it;
// a provider that answered with a status, and one whose port refused the
// connection, are counted.
func TestAuctionGrantProviderLoopCountsOnlyInvocationsThatAskedForAConnection(t *testing.T) {
	stubTransientRetrySleep(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")

	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"message":"busy"}}`)
	}))
	defer unavailable.Close()

	type invoker interface {
		llm.Client
	}
	for _, tc := range []struct {
		name        string
		provider    func(*testing.T) (invoker, func() int64)
		wantCounted bool
		wantStatus  int
	}{
		{"an adapter that refused before sending", func(*testing.T) (invoker, func() int64) {
			p := &auctionScriptedLLM{steps: []auctionStep{{beforeSending: true, err: errors.New("llm/test: no client for this model")}}}
			return p, func() int64 { return int64(p.callCount()) }
		}, false, 0},
		{"a translation failure of the request", func(*testing.T) (invoker, func() int64) {
			p := &auctionScriptedLLM{steps: []auctionStep{{err: &adapter.AdapterError{Status: http.StatusBadRequest, Message: "unsupported parameter"}}}}
			return p, func() int64 { return int64(p.callCount()) }
		}, false, 0},
		{"the adapter's own 400 before sending, for a parameter its route lacks", func(*testing.T) (invoker, func() int64) {
			p := &auctionScriptedLLM{steps: []auctionStep{{beforeSending: true, err: auctionProviderStatus(http.StatusBadRequest)}}}
			return p, func() int64 { return int64(p.callCount()) }
		}, true, http.StatusBadRequest},
		{"a provider that answered 503", func(*testing.T) (invoker, func() int64) {
			p := &auctionHTTPLLM{url: unavailable.URL}
			return p, p.calls.Load
		}, true, http.StatusServiceUnavailable},
		{"a provider whose port refused the connection", func(t *testing.T) (invoker, func() int64) {
			// The port is let go here, where the control plane of the case
			// has its own already. Earlier, that could be given this one.
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			p := &auctionHTTPLLM{url: "http://" + listener.Addr().String()}
			if err := listener.Close(); err != nil {
				t.Fatalf("close listener: %v", err)
			}
			return p, p.calls.Load
		}, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider, calls := tc.provider(t)
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, "/v1/chat/completions", []byte(auctionEvidenceChatBody), "tr-batch:connection:0", validAuctionGrant(false),
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if calls() == 0 {
				t.Fatal("control: the adapter must have been invoked")
			}
			if !outcome.Authorized || outcome.Settled || !outcome.Failed {
				t.Fatalf("status = %d body=%s, unexpected outcome: %#v", status, respBody, outcome)
			}
			if !tc.wantCounted {
				if outcome.ProviderAttempts != 0 || outcome.ProviderFailed || outcome.ProviderRawStatus != 0 || outcome.ProviderAnswered {
					t.Fatalf("a refusal of the gateway's own was held against the provider: %#v", outcome)
				}
				return
			}
			if outcome.ProviderAttempts != int(calls()) || !outcome.ProviderFailed || outcome.ProviderRawStatus != tc.wantStatus {
				t.Fatalf("provider calls = %d, outcome %#v; want every call counted, failed, status %d", calls(), outcome, tc.wantStatus)
			}
		})
	}
}

// The hook is put on a granted request's invocations and on no other request:
// an ordinary request reaches its adapter with exactly the context it had.
func TestAuctionGrantConnectionWatchOnlyOnGrantedRequests(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	watched := func(ctx context.Context) bool {
		trace := httptrace.ContextClientTrace(ctx)
		return trace != nil && trace.GetConn != nil
	}

	var ordinarySeen atomic.Int32
	var ordinaryWatched atomic.Bool
	ordinary := streamingProviderFunc(func(ctx context.Context, w io.Writer, _ llm.InvokeOptions) error {
		ordinarySeen.Add(1)
		ordinaryWatched.Store(watched(ctx))
		_, err := io.WriteString(w, providerStreamTestResponse)
		return err
	})
	var out bytes.Buffer
	serveErrorTestRoute(t.Context(), "chat.completions", false, &out, ordinary, nil, nil, []llm.InvokeOptions{{Model: "model-a"}})
	if ordinarySeen.Load() == 0 {
		t.Fatal("control: the ordinary request must have reached its adapter")
	}
	if ordinaryWatched.Load() {
		t.Fatal("an ordinary request's invocation carried the connection hook")
	}

	isolateProviderCircuits(t)
	cp := newAuctionControlPlaneSpy(t)
	var grantedSeen atomic.Int32
	var grantedWatched atomic.Bool
	granted := &auctionWatchRecordingLLM{seen: &grantedSeen, watched: &grantedWatched, check: watched}
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: granted, gateway: cp.gateway(true)}
	if _, _, _, _, err := executor.ExecuteGranted(
		context.Background(), trustedrouter.LookupHash("buyer-secret-bearer"), "/v1/chat/completions",
		[]byte(auctionEvidenceChatBody), "tr-batch:connection:watch", validAuctionGrant(false),
	); err != nil {
		t.Fatalf("ExecuteGranted: %v", err)
	}
	if grantedSeen.Load() == 0 {
		t.Fatal("control: the granted request must have reached its adapter")
	}
	if !grantedWatched.Load() {
		t.Fatal("a granted request's invocation carried no connection hook")
	}
}

// auctionWatchRecordingLLM notes whether its context carries the connection
// hook, then answers as auctionFakeLLM does.
type auctionWatchRecordingLLM struct {
	seen    *atomic.Int32
	watched *atomic.Bool
	check   func(context.Context) bool
	success auctionFakeLLM
}

func (f *auctionWatchRecordingLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	f.seen.Add(1)
	f.watched.Store(f.check(ctx))
	return f.success.InvokeStreaming(ctx, req, anthropicReq, out, options...)
}

// Retries of one candidate are classified one by one: a try that refused
// before sending is not counted, and the try after it that reached the
// provider is, with its own status.
func TestAuctionGrantRetriesAreCountedOneByOne(t *testing.T) {
	stubTransientRetrySleep(t)
	isolateProviderCircuits(t)
	cp := newAuctionControlPlaneSpy(t)
	provider := &auctionScriptedLLM{steps: []auctionStep{
		// A 503 is retried; this one the adapter raised before sending.
		{beforeSending: true, err: auctionProviderStatus(http.StatusServiceUnavailable)},
		{err: auctionProviderStatus(http.StatusServiceUnavailable)},
	}}
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
	_, _, respBody, outcome, err := executor.ExecuteGranted(
		context.Background(), trustedrouter.LookupHash("buyer-secret-bearer"), "/v1/chat/completions",
		[]byte(auctionEvidenceChatBody), "tr-batch:connection:retries", validAuctionGrant(false),
	)
	if err != nil {
		t.Fatalf("ExecuteGranted: %v", err)
	}
	calls := provider.callCount()
	if calls < 2 {
		t.Fatalf("control: the refusal must have been retried; calls = %d body=%s", calls, respBody)
	}
	if outcome.ProviderAttempts != calls-1 || !outcome.ProviderFailed || outcome.ProviderRawStatus != http.StatusServiceUnavailable {
		t.Fatalf("calls = %d, outcome %#v; want every try but the first counted, failed, status 503", calls, outcome)
	}
}
