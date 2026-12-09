//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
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
	var releaseOnce sync.Once
	releaseFetch := func() { releaseOnce.Do(func() { close(release) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	// Deferred after Close, so it runs first: the handler is let go on every
	// way out of the test, and Close never waits for it.
	defer releaseFetch()
	client := newChutesE2EE("operator-key")
	client.apiBase = server.URL
	client.modelsBase = server.URL
	client.httpc = server.Client()

	invoke := func(ctx context.Context) error {
		req, body := connectionWatchRequest()
		var out bytes.Buffer
		return client.InvokeStreaming(ctx, req, body, &out)
	}
	within := func(what string, ch <-chan error) error {
		t.Helper()
		select {
		case err := <-ch:
			return err
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not return within five seconds", what)
			return nil
		}
	}
	first := make(chan error, 1)
	go func() { first <- invoke(t.Context()) }()
	select {
	case <-entered: // the first invocation's fetch is at the provider
	case <-time.After(5 * time.Second):
		t.Fatal("the first invocation's fetch never reached the provider")
	}

	ctx, watch := upstreamtrace.WithConnectionWatch(t.Context())
	second := make(chan error, 1)
	secondID := make(chan string, 1)
	go func() {
		secondID <- currentGoroutineID()
		second <- invoke(ctx)
	}()
	var id string
	select {
	case id = <-secondID:
	case <-time.After(5 * time.Second):
		t.Fatal("the second invocation never started")
	}
	waitForSingleflightWaiter(t, id)
	releaseFetch()
	if err := within("the first invocation", first); err == nil {
		t.Fatal("control: the shared fetch must fail")
	}
	if err := within("the waiting invocation", second); err == nil {
		t.Fatal("control: the waiting invocation must fail with the shared fetch")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("provider requests = %d, want 1: the second invocation must have waited for the first one's fetch", got)
	}
	if !watch.Asked() {
		t.Fatal("an invocation that waited for a failed fetch of the provider's was not marked as having reached it")
	}
}

// currentGoroutineID is the number in the calling goroutine's stack header
// ("goroutine 17 [running]:").
func currentGoroutineID() string {
	buf := make([]byte, 64)
	header := string(buf[:runtime.Stack(buf, false)])
	header = strings.TrimPrefix(header, "goroutine ")
	id, _, _ := strings.Cut(header, " ")
	return id
}

// waitForSingleflightWaiter returns once goroutine id is waiting inside
// singleflight.Group.Do for a call another goroutine is making: its stack
// holds Do with a wait on the call's WaitGroup, and not doCall, which is the
// caller doing the work. It fails the test after five seconds.
func waitForSingleflightWaiter(t *testing.T, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	buf := make([]byte, 1<<20)
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.HasPrefix(stack, "goroutine "+id+" ") &&
				strings.Contains(stack, "singleflight.(*Group).Do(") &&
				strings.Contains(stack, "sync.(*WaitGroup).Wait(") &&
				!strings.Contains(stack, "singleflight.(*Group).doCall(") {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("goroutine %s did not join the fetch in flight within five seconds", id)
}

// Maple's helper process reaches the provider over its own connection: the
// invocation is marked just before the helper is started, and not when Maple
// refuses before that.
func TestConnectionWatchMaple(t *testing.T) {
	for _, tc := range []struct {
		name      string
		model     string
		helper    bool
		wantAsked bool
	}{
		{"a model that is not release-pinned, refused before the helper", "not-a-maple-model", false, false},
		{"the helper relayed a 503 from Maple", maple.Model, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, watch := upstreamtrace.WithConnectionWatch(t.Context())
			var started atomic.Bool
			var out bytes.Buffer
			err := invokeMapleWith(ctx, "synthetic-key", &qtypes.OpenAIChatRequest{Model: "maple/" + tc.model},
				&qtypes.AnthropicMessagesRequest{MaxTokens: 32, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}, &out,
				InvokeOptions{Provider: "maple", UpstreamModel: tc.model, ProviderCacheScope: "test-scope"},
				func(context.Context, string, string, []byte) (int, io.ReadCloser, error) {
					started.Store(true)
					return http.StatusServiceUnavailable, io.NopCloser(strings.NewReader(`{"error":{"message":"busy"}}`)), nil
				})
			if err == nil {
				t.Fatal("control: both cases must end in an error")
			}
			if started.Load() != tc.helper {
				t.Fatalf("helper started = %t, want %t (err %v)", started.Load(), tc.helper, err)
			}
			if watch.Asked() != tc.wantAsked {
				t.Fatalf("connection asked = %t, want %t (err %v)", watch.Asked(), tc.wantAsked, err)
			}
		})
	}
}

// On the BYOK route too, a Tinfoil attested client that failed to build marks
// the invocation; another provider's client marks nothing.
func TestConnectionWatchBYOKTinfoilClient(t *testing.T) {
	failed := func() (*http.Client, error) { return nil, errors.New("attestation fetch: HTTP 502") }

	ctx, watch := upstreamtrace.WithConnectionWatch(t.Context())
	if _, err := byokClient(ctx, "tinfoil", failed); err == nil {
		t.Fatal("control: the failing build must return its error")
	}
	if !watch.Asked() {
		t.Fatal("a failed Tinfoil client build on the BYOK route did not mark the invocation")
	}

	ctx, watch = upstreamtrace.WithConnectionWatch(t.Context())
	if httpc, err := byokClient(ctx, "together", failed); err != nil || httpc == nil {
		t.Fatalf("byokClient(together) = %v, %v", httpc, err)
	}
	if watch.Asked() {
		t.Fatal("building another provider's client marked the invocation")
	}
}
