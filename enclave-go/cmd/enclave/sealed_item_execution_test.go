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
// that a request its deadline does not cut fails the test instead of hanging
// it: the silent one with a provider error, the other by finishing its answer.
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
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
			marked := trustedrouter.WithSealedItem(context.Background(), "batch_deadline", 3)
			ctx, cancel := context.WithTimeout(marked, deadline)
			defer cancel()
			started := time.Now()
			status, _, body, err := executor.Execute(ctx, trustedrouter.LookupHash("sealed-deadline-bearer"), "/v1/chat/completions",
				[]byte(`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32}`), "tr-batch:batch_deadline:3")
			if elapsed := time.Since(started); elapsed > deadline+2*time.Second {
				t.Fatalf("the item ended after %v, want it ended at its deadline of %v", elapsed, deadline)
			}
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
		[]byte(`{"model":"test-model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32}`), "tr-batch:batch_priced:2")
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
		[]byte(`{"model":"test-model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32}`), "tr-batch:batch_large:4")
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
		[]byte(`{"model":"test/model","input":"hello"}`), "tr-batch:batch_embed:6")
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
