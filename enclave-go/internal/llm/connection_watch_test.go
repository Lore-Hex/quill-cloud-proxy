//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

// What the Pool worker sees of an adapter's invocation: whether it asked the
// network for a connection (the hook the provider loop puts on a granted
// request's context, or an adapter's own mark), set against whether the stub
// provider was reached at all.

func connectionWatchStub(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"busy"}}`))
	}))
	t.Cleanup(server.Close)
	return server, &hits
}

func connectionWatchRequest() (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	return &qtypes.OpenAIChatRequest{Model: "model-a"},
		&qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}
}

type connectionWatchCase struct {
	name      string
	client    Client
	options   []InvokeOptions
	wantAsked bool
	wantHits  bool
}

func runConnectionWatchCases(t *testing.T, hits *atomic.Int64, cases []connectionWatchCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := hits.Load()
			ctx, watch := upstreamtrace.WithConnectionWatch(t.Context())
			req, body := connectionWatchRequest()
			var out bytes.Buffer
			err := tc.client.InvokeStreaming(ctx, req, body, &out, tc.options...)
			if err == nil {
				t.Fatal("control: every case here must end in an error")
			}
			reached := hits.Load() > before
			if reached != tc.wantHits {
				t.Fatalf("stub reached = %t, want %t (err %v)", reached, tc.wantHits, err)
			}
			if watch.Asked() != tc.wantAsked {
				t.Fatalf("connection asked = %t, want %t (err %v)", watch.Asked(), tc.wantAsked, err)
			}
		})
	}
}

func TestConnectionWatchOpenAICompatible(t *testing.T) {
	server, hits := connectionWatchStub(t)
	runConnectionWatchCases(t, hits, []connectionWatchCase{
		{
			name:      "a request sent to the provider",
			client:    &openAICompatibleClient{provider: "together", baseURL: server.URL + "/v1", apiKey: "key", httpc: server.Client()},
			wantAsked: true, wantHits: true,
		},
		{
			name:      "a key refused before sending",
			client:    &openAICompatibleClient{provider: "minimax", baseURL: server.URL + "/v1", apiKey: "key", httpc: server.Client()},
			options:   []InvokeOptions{{Provider: "together"}},
			wantAsked: false, wantHits: false,
		},
		{
			// Tinfoil's attested client is built on a context of its own and
			// may fetch the provider's attestation while it is built.
			name: "a lazily built client that failed to build",
			client: &openAICompatibleClient{provider: "tinfoil", baseURL: server.URL + "/v1", apiKey: "key",
				httpcGetter: func() (*http.Client, error) { return nil, errors.New("attestation fetch: HTTP 502") }},
			wantAsked: true, wantHits: false,
		},
	})
}

func TestConnectionWatchAnthropic(t *testing.T) {
	server, hits := connectionWatchStub(t)
	runConnectionWatchCases(t, hits, []connectionWatchCase{
		{
			name:      "a request sent to the provider",
			client:    &anthropicClient{provider: "anthropic", url: server.URL, apiKey: "key", httpc: server.Client(), useAuthorizedModelName: true},
			wantAsked: true, wantHits: true,
		},
		{
			name:      "no key, refused before sending",
			client:    &anthropicClient{provider: "anthropic", url: server.URL, httpc: server.Client(), useAuthorizedModelName: true},
			wantAsked: false, wantHits: false,
		},
	})
}

func TestConnectionWatchChutes(t *testing.T) {
	server, hits := connectionWatchStub(t)
	newClient := func(apiKey string) *chutesE2EEClient {
		client := newChutesE2EE(apiKey)
		client.apiBase = server.URL
		client.modelsBase = server.URL
		client.httpc = server.Client()
		client.verifyEvidence = func(context.Context, *chutesEvidenceEnvelope) (*chutesVerificationResult, error) {
			return nil, errors.New("not reached in these cases")
		}
		return client
	}
	runConnectionWatchCases(t, hits, []connectionWatchCase{
		{
			name:      "no key, refused before sending",
			client:    newClient(""),
			wantAsked: false, wantHits: false,
		},
		{
			name:      "a model listing fetched from the provider",
			client:    newClient("operator-key"),
			wantAsked: true, wantHits: true,
		},
	})
}

// An invocation that waits for a model listing another invocation is fetching
// asks for no connection of its own; when that fetch fails, the failure is
// still the provider's, and the invocation is marked so.
func TestConnectionWatchChutesSharedFetch(t *testing.T) {
	var hits atomic.Int64
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := newChutesE2EE("operator-key")
	client.apiBase = server.URL
	client.modelsBase = server.URL
	client.httpc = server.Client()

	invoke := func(ctx context.Context) error {
		req, body := connectionWatchRequest()
		var out bytes.Buffer
		return client.InvokeStreaming(ctx, req, body, &out)
	}
	first := make(chan error, 1)
	go func() { first <- invoke(t.Context()) }()
	<-entered // the first invocation's fetch is at the provider

	ctx, watch := upstreamtrace.WithConnectionWatch(t.Context())
	// The second invocation's own requests, if it made any, would mark it
	// through the hook too; whether it made one is told by hits below.
	second := make(chan error, 1)
	go func() { second <- invoke(ctx) }()
	time.Sleep(300 * time.Millisecond) // let it join the fetch in flight
	close(release)
	if err := <-first; err == nil {
		t.Fatal("control: the shared fetch must fail")
	}
	if err := <-second; err == nil {
		t.Fatal("control: the waiting invocation must fail with the shared fetch")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("provider requests = %d, want 1: the second invocation must have waited for the first one's fetch", got)
	}
	if !watch.Asked() {
		t.Fatal("an invocation that waited for a failed fetch of the provider's was not marked as having reached it")
	}
}
