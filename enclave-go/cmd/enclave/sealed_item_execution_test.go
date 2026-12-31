package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

// endlessStreamLLM is a provider whose candidates do not end by themselves.
// A candidate of the provider "silent" sends nothing until its context ends;
// any other sends its first event at once and then a token every few
// milliseconds until its context ends. Each gives up after five seconds, so
// that a request its deadline does not cut ends the test: the silent one with a provider error, the other by finishing its answer.
type endlessStreamLLM struct {
	sealedFakeLLM
	seenMu    sync.Mutex
	providers []string
	endings   []string
}

func (f *endlessStreamLLM) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	upstreamtrace.MarkAsked(ctx)
	provider := ""
	if len(options) > 0 {
		provider = options[0].Provider
	}
	f.seenMu.Lock()
	f.providers = append(f.providers, provider)
	f.seenMu.Unlock()
	end := func(how string) {
		f.seenMu.Lock()
		f.endings = append(f.endings, provider+": "+how)
		f.seenMu.Unlock()
	}
	guard := time.NewTimer(5 * time.Second)
	defer guard.Stop()
	if provider == "silent" {
		select {
		case <-ctx.Done():
			end(ctx.Err().Error())
			return ctx.Err()
		case <-guard.C:
			end("gave up")
			return errors.New("llm/upstream: http 503: the silent candidate gave up")
		}
	}
	if _, err := io.WriteString(out, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_endless\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"upstream\",\"stop_reason\":null,\"usage\":{\"input_tokens\":12,\"output_tokens\":0}}}\n\n"); err != nil {
		return err
	}
	progress := time.NewTicker(5 * time.Millisecond)
	defer progress.Stop()
	for {
		select {
		case <-ctx.Done():
			end(ctx.Err().Error())
			return ctx.Err()
		case <-guard.C:
			end("finished")
			_, err := io.WriteString(out, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":15}}\n\n"+
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return err
		case <-progress.C:
			if _, err := io.WriteString(out, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"x\"}}\n\n"); err != nil {
				return err
			}
		}
	}
}

// TestSealedItemEndsAtItsDeadline: the one deadline a sealed item runs under
// ends its request whatever the provider client allows one attempt, a
// fallback after a candidate that sent nothing included, and a stream that
// keeps making progress. The item gets the gateway's ordinary answer for a
// provider that failed, 502 provider_error; its hold is refunded and nothing
// is settled, as for any request ended that way. (The item's deadline is
// short here.)
func TestSealedItemEndsAtItsDeadline(t *testing.T) {
	const deadline = 800 * time.Millisecond
	for _, tc := range []struct {
		name       string
		candidates []string
		endings    []string
	}{
		{"a candidate that sends nothing, then a fallback whose stream keeps going",
			[]string{"silent", "steady"}, []string{"silent: context canceled", "steady: context deadline exceeded"}},
		{"one candidate whose stream keeps going",
			[]string{"steady"}, []string{"steady: context deadline exceeded"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			oldBudget, oldFinal := firstByteBudget, finalCandidateFirstByteBudget
			firstByteBudget, finalCandidateFirstByteBudget = 100*time.Millisecond, 100*time.Millisecond
			t.Cleanup(func() { firstByteBudget, finalCandidateFirstByteBudget = oldBudget, oldFinal })
			cp := newSealedRecordingControlPlane(t, tc.candidates[0], "test/model", false)
			var routes []any
			for _, provider := range tc.candidates {
				routes = append(routes, map[string]any{"model": "test/model", "endpoint_id": "test/model@" + provider + "/prepaid", "provider": provider, "usage_type": "Credits"})
			}
			cp.answerRouteCandidates(routes)
			backend := &endlessStreamLLM{}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gatewayWithoutNetwork()}
			marked := trustedrouter.WithSealedItem(context.Background(), "batch_deadline", 3)
			var status int
			var body []byte
			var err error
			onTestClock(func(t *testing.T) {
				ctx, cancel := context.WithTimeout(marked, deadline)
				defer cancel()
				started := time.Now()
				status, _, body, err = executor.Execute(ctx, trustedrouter.LookupHash("sealed-deadline-bearer"), "/v1/chat/completions",
					[]byte(`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`), "tr-batch:batch_deadline:3")
				if elapsed := time.Since(started); elapsed != deadline {
					t.Errorf("the item ended after %v, want it ended at its deadline of %v", elapsed, deadline)
				}
			})(t)
			var decoded struct {
				Error struct {
					Type string `json:"type"`
				} `json:"error"`
			}
			if err != nil || status != http.StatusBadGateway || json.Unmarshal(body, &decoded) != nil || decoded.Error.Type != "provider_error" {
				t.Fatalf("Execute = (%d, %s, %v), want 502 provider_error", status, body, err)
			}
			backend.seenMu.Lock()
			providers, endings := slices.Clone(backend.providers), slices.Clone(backend.endings)
			backend.seenMu.Unlock()
			if !slices.Equal(providers, tc.candidates) || !slices.Equal(endings, tc.endings) {
				t.Fatalf("candidates tried %v, ended %v; want %v, ended %v", providers, endings, tc.candidates, tc.endings)
			}
			var paths []string
			for _, call := range cp.snapshot() {
				paths = append(paths, call.path)
			}
			if want := []string{"/internal/gateway/authorize", "/internal/gateway/refund"}; !slices.Equal(paths, want) {
				t.Fatalf("control-plane calls = %v, want %v", paths, want)
			}
			if settled, ok := trustedrouter.SealedItemSettlement(marked); ok {
				t.Fatalf("the item's mark holds a settlement %+v, want none", settled)
			}
		})
	}
}

// fixedUsageLLM answers every request with one short message whose usage is
// input and output tokens.
type fixedUsageLLM struct {
	sealedFakeLLM
	input, output int
}

func (f *fixedUsageLLM) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	upstreamtrace.MarkAsked(ctx)
	_, err := fmt.Fprintf(out, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_fixed\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"upstream\",\"stop_reason\":null,\"usage\":{\"input_tokens\":%d,\"output_tokens\":0}}}\n\n"+
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"fine\"}}\n\n"+
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":%d}}\n\n"+
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", f.input, f.output)
	return err
}

// pricingControlPlane is a gateway client whose control plane authorizes as
// authorization says, with the candidate's prices, and answers every
// settlement with settle.
func pricingControlPlane(t *testing.T, authorization *trustedrouter.Authorization, settle func(*http.Request) (*http.Response, error)) *trustedrouter.Client {
	t.Helper()
	return trustedrouter.New("http://127.0.0.1:18080", "internal-test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			encoded, err := json.Marshal(map[string]any{"data": authorization})
			if err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(encoded))), Request: r}, nil
		case "/internal/gateway/settle":
			return settle(r)
		default:
			t.Errorf("unexpected control-plane path %s", r.URL.Path)
			return &http.Response{StatusCode: http.StatusInternalServerError, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"unexpected"}}`)), Request: r}, nil
		}
	})})
}

// TestSealedItemKeepsTheChargeTheGatewayPriced: the charge a sealed item's
// mark keeps is the one the gateway reports, after it priced the settlement:
// a settlement whose answer carries no cost is priced by the gateway at the
// candidate's price (twelve tokens in at one microdollar, four out at three,
// and a fee of seven: 31), and that price is the mark's, and known.
func TestSealedItemKeepsTheChargeTheGatewayPriced(t *testing.T) {
	isolateProviderCircuits(t)
	gateway := pricingControlPlane(t, costReportingAuthorization(), func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"data":{"finalization_outcome":"pending"}}`)), Request: r}, nil
	})
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &fixedUsageLLM{input: 12, output: 4}, gateway: gateway}
	marked := trustedrouter.WithSealedItem(context.Background(), "batch_priced", 2)
	status, _, body, err := executor.Execute(marked, trustedrouter.LookupHash("sealed-priced-bearer"), "/v1/chat/completions",
		[]byte(`{"model":"test-model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`), "tr-batch:batch_priced:2")
	if err != nil || status != http.StatusOK {
		t.Fatalf("Execute = (%d, %s, %v), want 200", status, body, err)
	}
	settled, ok := trustedrouter.SealedItemSettlement(marked)
	want := trustedrouter.SealedSettlement{InputTokens: 12, OutputTokens: 4, CostMicrodollars: 31, CostKnown: true}
	if !ok || settled != want {
		t.Fatalf("mark = (%+v, %v), want %+v", settled, ok, want)
	}
	usage, ok := batchapi.SealedItemSettledUsage(marked, batchapi.Usage{})
	if wantUsage := (batchapi.Usage{PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16, CostMicrodollars: 31, Cost: 0.000031}); !ok || usage != wantUsage {
		t.Fatalf("settled usage = (%+v, %v), want %+v", usage, ok, wantUsage)
	}
}

// TestSealedItemWaitsForABusyKey: the control plane refuses the first two
// authorizations of a request because its key has too many under way. An item
// of a sealed batch asks again and ends as if it had been let in at once, run
// and settled one time. An ordinary batch's item ends with the refusal, as
// before.
func TestSealedItemWaitsForABusyKey(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sealed bool
		status int
		calls  []string
	}{
		{"a sealed item", true, http.StatusOK, []string{"authorize", "authorize", "authorize", "settle"}},
		{"an ordinary batch's item", false, http.StatusTooManyRequests, []string{"authorize"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			var mu sync.Mutex
			var calls, authorized []string
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				sent, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				mu.Lock()
				defer mu.Unlock()
				status, answer := http.StatusOK, any(map[string]any{"data": map[string]any{"settled": true, "generation_id": "gen_busy", "cost_microdollars": 5}})
				call := strings.TrimPrefix(r.URL.Path, "/internal/gateway/")
				switch call {
				case "authorize":
					authorized = append(authorized, string(sent))
					answer = map[string]any{"data": costReportingAuthorization()}
					if len(authorized) <= 2 {
						status, answer = http.StatusTooManyRequests, map[string]any{"error": map[string]any{"message": "Too many concurrent requests for this API key", "type": "rate_limited"}}
					}
				case "settle":
				default:
					// Who a refused request was from may be looked up for the log.
					answer = map[string]any{"data": map[string]any{}}
				}
				if call == "authorize" || call == "settle" || call == "refund" {
					calls = append(calls, call)
				}
				encoded, err := json.Marshal(answer)
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(encoded))), Request: r}, nil
			})
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &fixedUsageLLM{input: 12, output: 4}, gateway: gateway}
			ctx := context.Background()
			if tc.sealed {
				ctx = trustedrouter.WithSealedItem(ctx, "batch_busy", 1)
			}
			status, _, body, err := executor.Execute(ctx, trustedrouter.LookupHash("sealed-busy-bearer"), "/v1/chat/completions",
				[]byte(`{"model":"test-model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`), "tr-batch:batch_busy:1")
			if err != nil || status != tc.status {
				t.Fatalf("Execute = (%d, %s, %v), want %d", status, body, err, tc.status)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(calls, tc.calls) {
				t.Fatalf("control-plane calls = %v, want %v", calls, tc.calls)
			}
			for _, sent := range authorized {
				if sent != authorized[0] || !strings.Contains(sent, `"idempotency_key":"tr-batch:batch_busy:1"`) {
					t.Fatalf("an authorization sent %s, want what the first one sent: %s", sent, authorized[0])
				}
			}
			if _, ok := trustedrouter.SealedItemSettlement(ctx); ok != tc.sealed {
				t.Fatalf("the item's mark holds a settlement: %v, want %v", ok, tc.sealed)
			}
		})
	}
}

// TestSealedItemTooLargeToReturnKeepsThePromisedCharge: a sealed item whose
// settlement did not answer in time is left to the settlement retry queue at
// the price the gateway promised (twelve tokens in, fifteen out: 64), and its
// answer, too large to return, keeps that same charge.
func TestSealedItemTooLargeToReturnKeepsThePromisedCharge(t *testing.T) {
	t.Setenv("QUILL_SETTLE_BEFORE_TERMINAL_MS", "5")
	original := settlementRetries
	settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 16)}
	t.Cleanup(func() { settlementRetries = original })
	isolateProviderCircuits(t)
	gateway := pricingControlPlane(t, costReportingAuthorization(), func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &chunkedTextLLM{chunk: 1 << 20, total: 64 << 20}, gateway: gateway}
	marked := trustedrouter.WithSealedItem(context.Background(), "batch_large", 4)
	status, _, body, err := executor.Execute(marked, trustedrouter.LookupHash("sealed-large-bearer"), "/v1/chat/completions",
		[]byte(`{"model":"test-model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`), "tr-batch:batch_large:4")
	var tooLarge *batchapi.ResponseTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("Execute = (%d, %d bytes, %v), want a response too large to return", status, len(body), err)
	}
	want := batchapi.Usage{PromptTokens: 12, CompletionTokens: 15, TotalTokens: 27, CostMicrodollars: 64, Cost: 0.000064}
	if tooLarge.Usage != want {
		t.Fatalf("charge = %+v, want %+v", tooLarge.Usage, want)
	}
	select {
	case job := <-settlementRetries.jobs:
		if job.usage.InputTokens != 12 || job.usage.OutputTokens != 15 || job.reportedCost == nil || *job.reportedCost != 64 {
			t.Fatalf("retry = usage %+v, cost %v; want 12 and 15 tokens at 64", job.usage, job.reportedCost)
		}
	default:
		t.Fatal("no settlement retry was queued")
	}
}

// brokenEmbeddingLLM answers an embedding with a vector that is not JSON.
type brokenEmbeddingLLM struct {
	sealedFakeLLM
}

func (f *brokenEmbeddingLLM) InvokeEmbedding(_ context.Context, req *types.EmbeddingRequest, _ ...llm.InvokeOptions) (*types.EmbeddingResponse, error) {
	return &types.EmbeddingResponse{
		Object: "list",
		Model:  req.Model,
		Data:   []types.EmbeddingData{{Object: "embedding", Index: 0, Embedding: json.RawMessage(`[0.1,`)}},
		Usage:  types.EmbeddingUsage{PromptTokens: 7, TotalTokens: 7},
	}, nil
}

// TestSealedEmbeddingThatCannotBeEncodedKeepsItsSettlement: an embedding the
// gateway settled and then could not encode is answered 500, and the item's
// mark keeps what the settlement charged, for the item's answer to keep.
func TestSealedEmbeddingThatCannotBeEncodedKeepsItsSettlement(t *testing.T) {
	isolateProviderCircuits(t)
	cp := newSealedRecordingControlPlane(t, "test", "test/model", false)
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &brokenEmbeddingLLM{}, gateway: cp.gateway()}
	marked := trustedrouter.WithSealedItem(context.Background(), "batch_embed", 6)
	status, _, body, err := executor.Execute(marked, trustedrouter.LookupHash("sealed-embed-bearer"), "/v1/embeddings",
		[]byte(`{"model":"test/model","input":"hello","provider":{"min_privacy":"open"}}`), "tr-batch:batch_embed:6")
	if err != nil || status != http.StatusInternalServerError || !strings.Contains(string(body), "embeddings encoding error") {
		t.Fatalf("Execute = (%d, %s, %v), want 500 embeddings encoding error", status, body, err)
	}
	usage, ok := batchapi.SealedItemSettledUsage(marked, batchapi.Usage{})
	want := batchapi.Usage{
		PromptTokens: 7, TotalTokens: 7, CostMicrodollars: 9, Cost: 0.000009,
		GenerationID: "gen_sealed_1", Provider: "test", Region: "us-central1",
	}
	if !ok || usage != want {
		t.Fatalf("settled usage of the embedding = (%+v, %v), want %+v", usage, ok, want)
	}
}

// sealedBodyWith is body, a JSON object, with members added at its end.
func sealedBodyWith(body, members string) string {
	return strings.TrimSuffix(body, "}") + "," + members + "}"
}

// The members that make a body unparseable even for a lenient key: a
// parameter only a lenient key may send, and a value no key may send.
const (
	sealedChatUnparseable      = `"safety_settings":[],"temperature":"bad"`
	sealedResponsesUnparseable = `"safety_settings":[{"category":"any"}],"temperature":"bad"`
)

// TestSealedItemClosedRoutesAreFoundInABodyThatDoesNotParse: a sealed item's
// closed route is found from the members of its body that name the route,
// whatever else the body holds: every way to request a closed route, in a
// body that does not parse even for a lenient key, is refused with 400
// sealed_route_unavailable before the control plane is asked anything, the
// key's lenience included, with the key lenient. So is serial selection as
// the one model of a list without fallbacks, said either way, and web
// search with a tool call limit that does not read.
func TestSealedItemClosedRoutesAreFoundInABodyThatDoesNotParse(t *testing.T) {
	cases := append(sealedClosedRouteCases(),
		sealedClosedRouteCase{"serial selection as the one model of a list without fallbacks",
			`{"models":["trustedrouter/polyphemus-1.0"],"allow_fallbacks":false,"stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		sealedClosedRouteCase{"serial selection as the one model of a list the provider allows no fallbacks for",
			`{"models":["trustedrouter/polyphemus-1.0"],"provider":{"allow_fallbacks":false},"stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		sealedClosedRouteCase{"web search with a tool call limit out of range",
			`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}],"max_tool_calls":0}`, ""},
		sealedClosedRouteCase{"web search on responses with a tool call limit out of range",
			`{"model":"test/model","stream":false,"input":"hi","tools":[{"type":"web_search"}],"max_tool_calls":0}`, "/v1/responses"},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			plane := &lenientControlPlane{keyLenient: true}
			control := plane.serve(t)
			provider := &auctionFakeLLM{text: "unexpected"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: trustedrouter.New(control.URL, "internal-test", control.Client())}
			marked := trustedrouter.WithSealedItem(context.Background(), "batch_unparsed", 1)
			endpoint, members := tc.endpoint, sealedChatUnparseable
			if endpoint == "" {
				endpoint = "/v1/chat/completions"
			}
			if endpoint == "/v1/responses" {
				members = sealedResponsesUnparseable
			}
			status, _, body, err := executor.Execute(marked, trustedrouter.LookupHash("sealed-unparsed-bearer"), endpoint, []byte(sealedBodyWith(tc.body, members)), "tr-batch:batch_unparsed:1")
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			var decoded struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if status != http.StatusBadRequest || json.Unmarshal(body, &decoded) != nil || decoded.Error.Code != "sealed_route_unavailable" {
				t.Fatalf("status = %d body = %s, want 400 sealed_route_unavailable", status, body)
			}
			if plane.validate.Load() != 0 || plane.authorize.Load() != 0 || plane.settle.Load() != 0 {
				t.Fatalf("control-plane calls: validate %d, authorize %d, settle %d; want none", plane.validate.Load(), plane.authorize.Load(), plane.settle.Load())
			}
			if calls, _, _, _ := provider.snapshot(); calls != 0 {
				t.Fatalf("provider calls = %d, want 0", calls)
			}
		})
	}
}

// TestSealedItemBodyThatDoesNotParseIsRefusedBeforeTheKeysLenienceIsAsked: a
// sealed item whose body does not parse even for a lenient key is refused
// with the error the lenient parse gives, the one a lenient key's request
// gets, and nothing asks whether its key is lenient. Both questions about a
// key's lenience are covered: the one asked when the body does not parse,
// and the one asked when it parses and the endpoint's later checks refuse a
// parameter lenient mode may drop (which a body with a repeated member does
// not get dropped).
func TestSealedItemBodyThatDoesNotParseIsRefusedBeforeTheKeysLenienceIsAsked(t *testing.T) {
	for _, tc := range []struct {
		name, endpoint, body string
	}{
		{"chat, the parse refuses", "/v1/chat/completions",
			`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],` + sealedChatUnparseable + `}`},
		{"chat, the later checks refuse", "/v1/chat/completions",
			`{"model":"test/model","model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tool_choice":{"type":"allowed_tools"}}`},
		{"responses, the parse refuses", "/v1/responses",
			`{"model":"test/model","stream":false,"input":"hi",` + sealedResponsesUnparseable + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			run := func(t *testing.T, ctx context.Context) (*lenientControlPlane, int, []byte, int) {
				t.Helper()
				plane := &lenientControlPlane{keyLenient: true}
				control := plane.serve(t)
				provider := &auctionFakeLLM{text: "unexpected"}
				executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: trustedrouter.New(control.URL, "internal-test", control.Client())}
				status, _, body, err := executor.Execute(ctx, trustedrouter.LookupHash("sealed-unparsed-bearer"), tc.endpoint, []byte(tc.body), "tr-batch:batch_unparsed:1")
				if err != nil {
					t.Fatalf("Execute: %v", err)
				}
				calls, _, _, _ := provider.snapshot()
				return plane, status, body, calls
			}
			plane, status, body, calls := run(t, trustedrouter.WithSealedItem(context.Background(), "batch_unparsed", 1))
			if plane.validate.Load() != 0 || plane.authorize.Load() != 0 || calls != 0 {
				t.Fatalf("validate %d, authorize %d, provider calls %d; want none", plane.validate.Load(), plane.authorize.Load(), calls)
			}
			// The same body from a lenient key, unmarked: its lenience is
			// asked, and the lenient parse refuses it as the sealed item's was.
			unmarkedPlane, unmarkedStatus, unmarkedBody, _ := run(t, context.Background())
			if unmarkedPlane.validate.Load() == 0 {
				t.Fatal("control: the unmarked request did not ask about the key")
			}
			var sealed, unmarked map[string]any
			if json.Unmarshal(body, &sealed) != nil || json.Unmarshal(unmarkedBody, &unmarked) != nil {
				t.Fatalf("answers = %s and %s, want JSON errors", body, unmarkedBody)
			}
			if status < 400 || status != unmarkedStatus || !reflect.DeepEqual(sealed["error"], unmarked["error"]) {
				t.Fatalf("sealed answer = %d %s, want the lenient key's %d %s", status, body, unmarkedStatus, unmarkedBody)
			}
		})
	}
}

// itemLedger is a control plane that keeps one authorization for the item's
// key and closes it once: it answers a later authorization of the key with
// the first one and its nonce, and a later settlement or refund with how the
// authorization was closed. It takes a later authorization only when it asks
// for what the first one asked for, as the control plane does.
type itemLedger struct {
	mu      sync.Mutex
	asked   map[string]any
	nonce   string
	outcome string
	cost    int
	input   int
	output  int
	calls   []string
	silent  int    // how many terminals still get an answer that says nothing
	vague   bool   // whether that is a reply without an outcome, and not a refusal for now
	unheard func() // called with each such answer when it is set
	// refuses, when it is set, is asked before the ledger what an authorization is
	// refused with, 200 for not at all, and whether the key has one by then.
	refuses func(asked map[string]any, held bool) (int, string)
}

func (l *itemLedger) gateway(t *testing.T) *trustedrouter.Client {
	t.Helper()
	return inMemoryGateway(func(r *http.Request) (*http.Response, error) {
		sent, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		var body struct {
			Nonce  string `json:"invocation_nonce"`
			ID     string `json:"authorization_id"`
			Input  int    `json:"actual_input_tokens"`
			Output int    `json:"actual_output_tokens"`
		}
		var asked map[string]any
		if err := errors.Join(json.Unmarshal(sent, &body), json.Unmarshal(sent, &asked)); err != nil {
			return nil, err
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		call := strings.TrimPrefix(r.URL.Path, "/internal/gateway/")
		answer := map[string]any{}
		switch call {
		case "authorize":
			// These two tell the attempts of one request apart.
			delete(asked, "invocation_nonce")
			delete(asked, "gateway_request_id")
			if l.refuses != nil {
				if status, kind := l.refuses(asked, l.asked != nil); status != http.StatusOK {
					l.calls = append(l.calls, call+"!")
					return jsonResponse(r, status, `{"error":{"message":"refused by the router","type":"`+kind+`"}}`), nil
				}
			}
			if l.asked == nil {
				l.asked = asked
			} else if !reflect.DeepEqual(asked, l.asked) {
				t.Errorf("the key came back with\n%v, want what it came with first:\n%v", asked, l.asked)
			}
			encoded, err := json.Marshal(costReportingAuthorization())
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(encoded, &answer); err != nil {
				return nil, err
			}
			answer["idempotent_replay"] = l.nonce != ""
			if l.nonce == "" {
				l.nonce = body.Nonce
			}
			answer["invocation_nonce"] = l.nonce
		case "settle", "refund":
			if l.silent > 0 {
				l.silent--
				l.calls = append(l.calls, call+"?")
				if l.unheard != nil {
					l.unheard()
				}
				if l.vague {
					return jsonResponse(r, http.StatusOK, fmt.Sprintf(`{"data":{"authorization_id":%q,"settled":false,"already_settled":true,"disposition":"intent_durable","finalization_outcome":"pending"}}`, body.ID)), nil
				}
				return jsonResponse(r, http.StatusTooManyRequests, `{"error":{"message":"Rate limit exceeded","type":"rate_limited"}}`), nil
			}
			answer["authorization_id"] = body.ID
			answer["already_settled"] = l.outcome != ""
			answer["disposition"] = "already_finalized"
			if l.outcome == "" {
				answer["disposition"] = "finalized"
				l.outcome = "refunded"
				if call == "settle" {
					l.outcome, l.input, l.output, l.cost = "settled", body.Input, body.Output, 7+body.Input+3*body.Output
				}
			}
			answer["settled"] = l.outcome == "settled" || answer["already_settled"] == false // as the control plane says it
			answer["finalization_outcome"] = l.outcome
			answer["cost_microdollars"] = l.cost
			if l.outcome == "settled" {
				answer["generation_id"], answer["input_tokens"], answer["output_tokens"] = "gen_first", l.input, l.output
			}
		case "validate": // after a failure, for whose request it was
		default:
			t.Errorf("the control plane was asked %s", r.URL.Path)
		}
		l.calls = append(l.calls, call)
		encoded, err := json.Marshal(map[string]any{"data": answer})
		if err != nil {
			return nil, err
		}
		return jsonResponse(r, http.StatusOK, string(encoded)), nil
	})
}

// attemptLLM is a provider that answers with its attempt's usage, or fails,
// or does not answer until the request ends, each once it is let go on.
type attemptLLM struct {
	sealedFakeLLM
	fails, waits  bool
	asked         chan struct{}
	goOn          chan struct{} // at once when nil
	input, output int
}

func (f *attemptLLM) wait(ctx context.Context) error {
	f.asked <- struct{}{}
	if f.goOn != nil {
		select {
		case <-f.goOn:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if f.fails {
		return errors.New("upstream status 500")
	}
	if !f.waits {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *attemptLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, areq *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	upstreamtrace.MarkAsked(ctx)
	if err := f.wait(ctx); err != nil {
		return err
	}
	return (&fixedUsageLLM{input: f.input, output: f.output}).InvokeStreaming(ctx, req, areq, out, options...)
}

func (f *attemptLLM) InvokeEmbedding(ctx context.Context, req *types.EmbeddingRequest, _ ...llm.InvokeOptions) (*types.EmbeddingResponse, error) {
	if err := f.wait(ctx); err != nil {
		return nil, err
	}
	return &types.EmbeddingResponse{
		Object: "list", Model: req.Model,
		Data:  []types.EmbeddingData{{Object: "embedding", Embedding: json.RawMessage(`[0.1,0.2]`)}},
		Usage: types.EmbeddingUsage{PromptTokens: f.input, TotalTokens: f.input},
	}, nil
}

const againBatch = "batch_00112233445566778899aabbccddeeff"

// againItem marks a run's context with item 7 of the job of againBatch whose
// manifest has this digest.
func againItem(run context.Context, manifest [32]byte) context.Context {
	return trustedrouter.WithSealedItemJob(trustedrouter.WithSealedItem(run, againBatch, 7), manifest, levelFrom)
}

// againRoute is an endpoint that an item can ask, and a request to it whose
// first attempt uses 12 tokens and output, and whose next one uses 20 and
// twice output.
type againRoute struct {
	endpoint, body string
	output         int
}

var againRoutes = []againRoute{
	{"/v1/chat/completions", `{"model":"test-model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`, 4},
	{"/v1/responses", `{"model":"test-model","stream":false,"input":"hello","max_output_tokens":32,"provider":{"min_privacy":"open"}}`, 4},
	{"/v1/messages", `{"model":"test-model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`, 4},
	{"/v1/embeddings", `{"model":"test-model","input":"hello","provider":{"min_privacy":"open"}}`, 0},
}

func (r againRoute) firstCost() int { return 7 + 12 + 3*r.output }
func (r againRoute) nextCost() int  { return 7 + 20 + 6*r.output }

func (r againRoute) execute(ctx context.Context, gateway *trustedrouter.Client, backend *attemptLLM) (int, []byte, error) {
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: gateway}
	status, _, body, err := executor.Execute(ctx, trustedrouter.LookupHash("sealed-again-bearer"), r.endpoint, []byte(r.body), "tr-batch:"+againBatch+":7")
	return status, body, err
}

// wantCost checks the charge that an attempt's answer shows: the one that its
// state is stored with and, when it succeeded, the one in the response.
func (r againRoute) wantCost(t *testing.T, item context.Context, status int, body []byte, cost int) {
	t.Helper()
	usage, settled := batchapi.SealedItemSettledUsage(item, batchapi.Usage{CostMicrodollars: 999})
	if !settled || usage.CostMicrodollars != cost {
		t.Fatalf("the item's state gets (%+v, %v), want a cost of %d", usage, settled, cost)
	}
	if status != http.StatusOK {
		return
	}
	if shown := finalCostUsage(t, body, r.endpoint, false)["cost_microdollars"]; shown != float64(cost) {
		t.Fatalf("the response shows a cost of %v, want %d: %s", shown, cost, body)
	}
}

// TestSealedItemRunsAgainOnTheChargeItHad: an item that has no stored answer
// when its run ends is run again, by this gateway or another, and is charged
// one time in all. An attempt that was stopped leaves its hold to the next
// one, which settles it. An attempt that settled, or gave its hold back,
// before its answer was lost has closed the item's charge, and the next
// one's answer shows that, not a price of its own, also when the control
// plane does not say so at once. An item of another job
// that was given the same id gets nothing of it. An ordinary batch's item
// gives its hold back when it is stopped, as before.
func TestSealedItemRunsAgainOnTheChargeItHad(t *testing.T) {
	job, other := [32]byte{1}, [32]byte{2}
	for _, route := range againRoutes {
		first, next := route.firstCost(), route.nextCost()
		for _, tc := range []struct {
			name          string
			stopped       bool
			fails         bool
			unsealed      bool
			next          [32]byte // the job of the next attempt, none when zero
			nextFails     bool     // at the provider
			silent        int      // answers to the next attempt's terminal that say nothing
			vague         bool     // and are replies without an outcome
			status        int      // of the next attempt
			cost          int      // that its answer shows
			calls         string
			providerCalls int
		}{
			{name: "stopped, then run again", stopped: true, next: job, status: 200, cost: next, calls: "authorize authorize settle", providerCalls: 2},
			{name: "settled, then run again", next: job, status: 200, cost: first, calls: "authorize settle authorize settle", providerCalls: 2},
			{name: "failed, then run again", fails: true, next: job, status: 200, cost: 0, calls: "authorize refund authorize settle", providerCalls: 2},
			{name: "settled, then run again and answered late", next: job, silent: 2, status: 200, cost: first, calls: "authorize settle authorize settle? settle? settle", providerCalls: 2},
			{name: "settled, then run again and told late how", next: job, silent: 2, vague: true, status: 200, cost: first, calls: "authorize settle authorize settle? settle? settle", providerCalls: 2},
			{name: "settled, then run again and failed", next: job, nextFails: true, silent: 1, status: 502, cost: first, calls: "authorize settle authorize refund? refund", providerCalls: 2},
			{name: "settled, then run again, failed and told late how", next: job, nextFails: true, silent: 1, vague: true, status: 502, cost: first, calls: "authorize settle authorize refund? refund", providerCalls: 2},
			{name: "stopped, then another job", stopped: true, next: other, status: 409, calls: "authorize authorize", providerCalls: 1},
			{name: "settled, then another job", next: other, status: 409, calls: "authorize settle authorize", providerCalls: 1},
			{name: "failed, then another job", fails: true, next: other, status: 409, calls: "authorize refund authorize", providerCalls: 1},
			{name: "an ordinary batch's item, stopped", stopped: true, unsealed: true, calls: "authorize refund validate", providerCalls: 1},
		} {
			t.Run(route.endpoint+", "+tc.name, func(t *testing.T) {
				isolateProviderCircuits(t)
				ledger := &itemLedger{}
				gateway := ledger.gateway(t)
				asked := make(chan struct{}, 8)
				run, stop := context.WithCancel(context.Background())
				defer stop()
				ctx := run
				if !tc.unsealed {
					ctx = againItem(run, job)
				}
				providerCalls := 0
				if tc.stopped {
					go func() {
						<-asked
						stop()
					}()
					providerCalls++
				}
				status, body, err := route.execute(ctx, gateway, &attemptLLM{asked: asked, fails: tc.fails, waits: tc.stopped, input: 12, output: route.output})
				if ended := err == nil && status == http.StatusOK; ended != (!tc.stopped && !tc.fails) {
					t.Fatalf("the first attempt = (%d, %s, %v)", status, body, err)
				}
				if tc.next != ([32]byte{}) {
					ledger.mu.Lock()
					ledger.silent, ledger.vague = tc.silent, tc.vague
					ledger.mu.Unlock()
					again := againItem(context.Background(), tc.next)
					status, body, err := route.execute(again, gateway, &attemptLLM{asked: asked, fails: tc.nextFails, input: 20, output: 2 * route.output})
					if err != nil || status != tc.status {
						t.Fatalf("the next attempt = (%d, %s, %v), want %d", status, body, err, tc.status)
					}
					if tc.status == http.StatusConflict {
						if _, settled := batchapi.SealedItemSettledUsage(again, batchapi.Usage{}); settled {
							t.Fatal("a refused attempt was given a charge")
						}
					} else {
						route.wantCost(t, again, status, body, tc.cost)
					}
				}
				ledger.mu.Lock()
				defer ledger.mu.Unlock()
				if calls := strings.Join(ledger.calls, " "); calls != tc.calls {
					t.Fatalf("control-plane calls = %q, want %q", calls, tc.calls)
				}
				if tc.status != 0 && tc.status != http.StatusConflict && ledger.cost != tc.cost {
					t.Fatalf("the item was charged %d, and its answer shows %d", ledger.cost, tc.cost)
				}
				if providerCalls += len(asked); providerCalls != tc.providerCalls {
					t.Fatalf("the provider was asked %d times, want %d", providerCalls, tc.providerCalls)
				}
			})
		}
	}
}

// TestSealedItemsCrossingAttemptsAreOneCharge: an instance that lost a job may
// still have an item in hand when the next one runs it again. Whichever of the
// two closes the item's authorization first sets its charge. The other learns
// that, whatever it used itself, and one whose run was stopped sends nothing.
func TestSealedItemsCrossingAttemptsAreOneCharge(t *testing.T) {
	job := [32]byte{1}
	for _, route := range againRoutes {
		for _, tc := range []struct {
			name                  string
			nextFails, firstFails bool // at the provider
			stopped               bool // the first one, once the next one has ended
			calls                 string
			cost                  int
		}{
			{name: "the next one settles, the first is stopped", stopped: true, calls: "authorize authorize settle", cost: route.nextCost()},
			{name: "the next one fails, the first is stopped", nextFails: true, stopped: true, calls: "authorize authorize refund", cost: 0},
			{name: "the next one settles, then the first", calls: "authorize authorize settle settle", cost: route.nextCost()},
			{name: "the next one settles, the first fails", firstFails: true, calls: "authorize authorize settle refund", cost: route.nextCost()},
			{name: "the next one fails, the first settles", nextFails: true, calls: "authorize authorize refund settle", cost: 0},
		} {
			t.Run(route.endpoint+", "+tc.name, func(t *testing.T) {
				isolateProviderCircuits(t)
				ledger := &itemLedger{}
				gateway := ledger.gateway(t)
				type ended struct {
					status int
					body   []byte
					err    error
				}
				run, stop := context.WithCancel(context.Background())
				defer stop()
				item, asked, goOn, first := againItem(run, job), make(chan struct{}, 8), make(chan struct{}), make(chan ended, 1)
				go func() {
					status, body, err := route.execute(item, gateway, &attemptLLM{asked: asked, goOn: goOn, fails: tc.firstFails, input: 12, output: route.output})
					first <- ended{status, body, err}
				}()
				<-asked

				again := againItem(context.Background(), job)
				status, body, err := route.execute(again, gateway, &attemptLLM{asked: asked, fails: tc.nextFails, input: 20, output: 2 * route.output})
				if ok := status == http.StatusOK; err != nil || ok == tc.nextFails {
					t.Fatalf("the next attempt = (%d, %s, %v)", status, body, err)
				}
				route.wantCost(t, again, status, body, tc.cost)

				if tc.stopped {
					stop()
				} else {
					close(goOn)
				}
				got := <-first
				if tc.stopped {
					if usage, settled := batchapi.SealedItemSettledUsage(item, batchapi.Usage{}); settled {
						t.Fatalf("the stopped attempt closed the charge: %+v", usage)
					}
				} else {
					if ok := got.status == http.StatusOK; got.err != nil || ok == tc.firstFails {
						t.Fatalf("the first attempt = (%d, %s, %v)", got.status, got.body, got.err)
					}
					route.wantCost(t, item, got.status, got.body, tc.cost)
				}
				ledger.mu.Lock()
				defer ledger.mu.Unlock()
				if calls := strings.Join(ledger.calls, " "); calls != tc.calls || ledger.cost != tc.cost {
					t.Fatalf("the control plane was asked %q and charged %d, want %q and %d", calls, ledger.cost, tc.calls, tc.cost)
				}
			})
		}
	}
}

// TestSealedItemsSettlementLeftForLater: the first attempt's settlement got no
// answer. It answered with the price it was promised, left the settlement to
// be sent later, and its answer was lost with its run. The settlement is sent
// before the item is run again, or only after that. The first one to arrive
// is the charge, the next attempt shows it, and nothing is left to send.
func TestSealedItemsSettlementLeftForLater(t *testing.T) {
	job := [32]byte{1}
	for _, route := range againRoutes {
		if route.output == 0 {
			continue // an embedding is promised no price, and leaves nothing for later
		}
		for _, tc := range []struct {
			name  string
			later bool // sent after the next attempt has ended
			cost  int
			calls string
		}{
			{"sent before the item runs again", false, route.firstCost(), "authorize settle? settle authorize settle"},
			{"sent after the item ran again", true, route.nextCost(), "authorize settle? authorize settle settle"},
		} {
			t.Run(route.endpoint+", "+tc.name, func(t *testing.T) {
				retries := settlementsLeft(t)
				isolateProviderCircuits(t)
				ledger := &itemLedger{silent: 1}
				gateway := ledger.gateway(t)
				asked := make(chan struct{}, 8)
				item := againItem(context.Background(), job)
				status, body, err := route.execute(item, gateway, &attemptLLM{asked: asked, input: 12, output: route.output})
				if err != nil || status != http.StatusOK {
					t.Fatalf("the first attempt = (%d, %s, %v)", status, body, err)
				}
				route.wantCost(t, item, status, body, route.firstCost())
				if left := len(retries.jobs); left != 1 {
					t.Fatalf("%d settlements were left for later, want 1", left)
				}
				send := func() {
					retries.process(context.Background(), <-retries.jobs)
				}
				if !tc.later {
					send()
				}
				again := againItem(context.Background(), job)
				status, body, err = route.execute(again, gateway, &attemptLLM{asked: asked, input: 20, output: 2 * route.output})
				if err != nil || status != http.StatusOK {
					t.Fatalf("the next attempt = (%d, %s, %v)", status, body, err)
				}
				route.wantCost(t, again, status, body, tc.cost)
				if tc.later {
					if logs := captureStderr(t, send); !strings.Contains(logs, "enclave.settlement_retry_success") {
						t.Fatalf("the settlement of the first attempt did not end: %s", logs)
					}
				}
				ledger.mu.Lock()
				defer ledger.mu.Unlock()
				if calls := strings.Join(ledger.calls, " "); calls != tc.calls || ledger.cost != tc.cost || len(retries.jobs) != 0 {
					t.Fatalf("the control plane was asked %q and charged %d, and %d settlements are left; want %q and %d and none", calls, ledger.cost, len(retries.jobs), tc.calls, tc.cost)
				}
			})
		}
	}
}

// TestSealedItemsLaterAttemptPromisesNoPrice: the first attempt was charged
// and its answer was lost. The next one's settlement gets no answer before the
// item's time is over, or only ones that do not say how the authorization was
// closed, so it does not know what the item was charged. It ends without an
// answer and without a cost, and leaves nothing to be sent later.
func TestSealedItemsLaterAttemptPromisesNoPrice(t *testing.T) {
	job := [32]byte{1}
	for _, route := range againRoutes {
		for _, vague := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, told nothing: %v", route.endpoint, vague), func(t *testing.T) {
				retries := settlementsLeft(t)
				isolateProviderCircuits(t)
				ledger := &itemLedger{}
				gateway := ledger.gateway(t)
				asked := make(chan struct{}, 8)
				status, body, err := route.execute(againItem(context.Background(), job), gateway, &attemptLLM{asked: asked, input: 12, output: route.output})
				if err != nil || status != http.StatusOK {
					t.Fatalf("the first attempt = (%d, %s, %v)", status, body, err)
				}

				ledger.mu.Lock()
				ledger.silent, ledger.vague = 1000, vague
				ledger.mu.Unlock()
				again, cancel := context.WithTimeout(againItem(context.Background(), job), 300*time.Millisecond)
				defer cancel()
				status, body, err = route.execute(again, gateway, &attemptLLM{asked: asked, input: 20, output: 2 * route.output})
				if err == nil && status == http.StatusOK {
					t.Fatalf("the next attempt = (%d, %s), want no answer: nobody said what the item was charged", status, body)
				}
				if usage, settled := batchapi.SealedItemSettledUsage(again, batchapi.Usage{}); settled || usage.CostMicrodollars != 0 {
					t.Fatalf("the item's state gets (%+v, %v), want no cost", usage, settled)
				}
				if left := len(retries.jobs); left != 0 {
					t.Fatalf("%d settlements were left for later, want none", left)
				}
				ledger.mu.Lock()
				defer ledger.mu.Unlock()
				if calls := strings.Join(ledger.calls, " "); !strings.HasPrefix(calls, "authorize settle authorize settle?") || ledger.cost != route.firstCost() {
					t.Fatalf("the control plane was asked %q and charged %d, want the first attempt's charge of %d", calls, ledger.cost, route.firstCost())
				}
			})
		}
	}
}

// settlementsLeft gives the test a queue of its own for the terminals that
// the gateway leaves to be sent later.
func settlementsLeft(t *testing.T) *settlementRetryQueue {
	t.Helper()
	original := settlementRetries
	settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 16), maxAttempts: 1}
	t.Cleanup(func() { settlementRetries = original })
	return settlementRetries
}

// TestSealedItemStoppedWhileItsRefundWaits: an attempt fails at its provider,
// and its run is stopped before its refund was answered. The refund is not
// sent again and none is left for later, so that the next attempt has the
// hold, and is charged.
func TestSealedItemStoppedWhileItsRefundWaits(t *testing.T) {
	job := [32]byte{1}
	for _, route := range againRoutes {
		for _, later := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, a later attempt: %v", route.endpoint, later), func(t *testing.T) {
				retries := settlementsLeft(t)
				isolateProviderCircuits(t)
				ledger := &itemLedger{}
				gateway := ledger.gateway(t)
				asked := make(chan struct{}, 8)
				want := "authorize refund? authorize settle"
				if later {
					run, stop := context.WithCancel(context.Background())
					go func() {
						<-asked
						stop()
					}()
					_, _, _ = route.execute(againItem(run, job), gateway, &attemptLLM{asked: asked, waits: true})
					want = "authorize " + want
				}

				run, stop := context.WithCancel(context.Background())
				defer stop()
				ledger.mu.Lock()
				ledger.silent, ledger.unheard = 1000, stop
				ledger.mu.Unlock()
				status, body, err := route.execute(againItem(run, job), gateway, &attemptLLM{asked: asked, fails: true})
				if err == nil && status == http.StatusOK {
					t.Fatalf("the attempt = (%d, %s), want it failed", status, body)
				}
				if left := len(retries.jobs); left != 0 {
					t.Fatalf("%d refunds were left for later, want none", left)
				}

				ledger.mu.Lock()
				ledger.silent = 0
				ledger.mu.Unlock()
				again := againItem(context.Background(), job)
				status, body, err = route.execute(again, gateway, &attemptLLM{asked: asked, input: 20, output: 2 * route.output})
				if err != nil || status != http.StatusOK {
					t.Fatalf("the next attempt = (%d, %s, %v)", status, body, err)
				}
				route.wantCost(t, again, status, body, route.nextCost())
				ledger.mu.Lock()
				defer ledger.mu.Unlock()
				var calls []string
				for _, call := range ledger.calls {
					if call != "validate" { // after a failure, for whose request it was
						calls = append(calls, call)
					}
				}
				if got := strings.Join(calls, " "); got != want || ledger.cost != route.nextCost() {
					t.Fatalf("the control plane was asked %q and charged %d, want %q and the next attempt's charge of %d", got, ledger.cost, want, route.nextCost())
				}
			})
		}
	}
}
