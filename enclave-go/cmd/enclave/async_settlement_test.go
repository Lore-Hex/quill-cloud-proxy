package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type asyncOutput struct {
	mu   sync.Mutex
	body bytes.Buffer
}

func (w *asyncOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.body.Write(p)
}
func (w *asyncOutput) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.body.String() }

type asyncCleanupProvider struct{ release, stopped chan struct{} }

// The authorization under test is an openai endpoint, so the stream carries
// the shape the enclave's OpenAI-compatible translator produces: no native
// message_start usage, the cache-inclusive counts on message_delta. A native
// Anthropic shape under this candidate is what the async settle now refuses
// (internal/trustedrouter: TestAsyncCacheConventionMustMatchStream).
func (p *asyncCleanupProvider) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, native *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if _, err := fmt.Fprint(out, `event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" world"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":2,"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`); err != nil {
		return err
	}
	<-ctx.Done()
	<-p.release
	close(p.stopped)
	return nil
}

// asyncStreamAuthorization is what the control plane answers for a stream that
// may be settled asynchronously. Its ticket is signed with the key of the test.
func asyncStreamAuthorization(t *testing.T, route string) map[string]any {
	t.Helper()
	return asyncStreamAuthorizationOf(t, route, "openai", "openai/billing-v1")
}

func asyncStreamAuthorizationOf(t *testing.T, route, provider, model string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../internal/trustedrouter/testdata/async_settlement/authorize_v1_builder.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Claims   map[string]any `json:"claims"`
		Response struct {
			Data map[string]any `json:"data"`
		} `json:"response"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	f.Claims["streamed"], f.Claims["route_type"] = true, route
	endpoint, frozen := model+"@"+provider+"/prepaid", f.Response.Data["billing_snapshot"].(map[string]any)
	for k, v := range map[string]any{"endpoint_id": endpoint, "provider": provider, "model_id": model, "prompt_convention": billingv1.PromptConvention(provider, model)} {
		frozen["candidates"].([]any)[0].(map[string]any)[k] = v
	}
	raw, _ = json.Marshal(frozen)
	snapshot, err := billingv1.ParseSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := billingv1.CanonicalHash(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	f.Claims["snapshot_hash"], f.Response.Data["billing_snapshot_hash"] = hash, hash
	now := time.Now().Unix()
	f.Claims["iat"], f.Claims["exp"] = now-1, now+299
	claims, _ := json.Marshal(f.Claims)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"test","typ":"tr-async-settle-v1"}`))
	signed := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)), []byte(signed))
	f.Response.Data["settlement_ticket"] = signed + "." + base64.RawURLEncoding.EncodeToString(signature)
	for k, v := range map[string]any{"credit_reservation_id": "res-v1", "workspace_id": "ws-v1", "api_key_hash": "key-v1", "invocation_nonce": "nonce-v1", "usage_type": "Credits", "model": model, "provider": provider, "endpoint_id": endpoint} {
		f.Response.Data[k] = v
	}
	return f.Response.Data
}

func TestAsyncStreamFinalFrameJoinAndPendingMetadata(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", "on")
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public().(ed25519.PublicKey)
	t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", `{"test":"router-fixture~`+base64.RawURLEncoding.EncodeToString(public)+`"}`)
	for _, scenario := range []string{"chat.completions", "responses", "chat.completions-stage-d", "responses-stage-d", "chat.completions-cleanup-timeout", "responses-cleanup-timeout", "chat.completions-stage-d-cleanup-timeout", "responses-stage-d-cleanup-timeout", "chat.completions-cleanup-late", "responses-cleanup-late", "chat.completions-stage-d-cleanup-late", "responses-stage-d-cleanup-late", "chat.completions-cancelled", "responses-cancelled", "responses-stage-d-cancelled"} {
		t.Run(scenario, onTestClock(func(t *testing.T) {
			route, _, slow := strings.Cut(scenario, "-cleanup-")
			late := strings.HasSuffix(scenario, "-late")
			route, cancelled := strings.CutSuffix(route, "-cancelled")
			stageD := strings.HasSuffix(route, "-stage-d")
			route = strings.TrimSuffix(route, "-stage-d")
			t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
			if stageD {
				t.Setenv("QUILL_USAGE_HEARTBEAT", "on")
			}
			authorized := asyncStreamAuthorization(t, route)
			if stageD {
				authorized["stage_d"] = map[string]any{"eligible": true}
			}
			provider := &asyncCleanupProvider{make(chan struct{}), make(chan struct{})}
			var release sync.Once
			defer release.Do(func() { close(provider.release) })
			var out asyncOutput
			settled := make(chan time.Time, 1) // when it was asked for
			router := withoutNetwork(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/internal/gateway/authorize" {
					_ = json.NewEncoder(w).Encode(map[string]any{"data": authorized})
					return
				}
				if strings.HasSuffix(r.URL.Path, "/heartbeat") {
					_, _ = io.WriteString(w, `{"accepted":true,"seq":1,"expires_at_ms":1999999999999,"cap_micro":1000000,"running_micro":0}`)
					return
				}
				if r.URL.Path != "/internal/gateway/settle" {
					t.Errorf("unexpected %s", r.URL.Path)
					w.WriteHeader(500)
					return
				}
				asked := time.Now()
				select {
				case <-provider.stopped:
				default:
					if !slow && !cancelled {
						t.Error("settle before provider completion")
					}
				}
				before := out.String()
				needle := `"finish_reason":"stop"`
				if route == "responses" {
					needle = "response.output_item.done"
				}
				if !strings.Contains(before, needle) || strings.Contains(before, "[DONE]") {
					t.Errorf("settle order: %s", before)
				}
				if r.Header.Get("X-TR-Settlement-Mode") != "async-v1" {
					t.Error("missing async header")
				}
				var body struct {
					Terminal billingv1.TerminalEnvelope `json:"terminal"`
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				hash, err := billingv1.CanonicalHash(body.Terminal)
				if err != nil {
					t.Error(err)
				}
				w.WriteHeader(202)
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"acceptance": map[string]any{"status": "accepted", "payload_hash": hash, "settlement_status": "pending"}, "trusted_router_settlement": map[string]any{"v": 1, "settlement_id": "auth-v1.settle", "settlement_status": "pending", "cost_microdollars": body.Terminal.ChargeMicro, "status_url": "/v1/settlements/auth-v1.settle", "poll_after_ms": 1000}}})
				settled <- asked
			}))
			const address = "http://127.0.0.1:18080"
			t.Setenv("TR_CONTROL_PLANE_BASE_URL", address)
			t.Setenv("TR_INTERNAL_GATEWAY_TOKEN", "test")
			gateway := trustedrouter.New(address, "test", router)
			if stageD {
				signer, err := receipt.NewSigner()
				if err != nil {
					t.Fatal(err)
				}
				gateway.ConfigureStageDBoot(signer)
			}
			req := &types.OpenAIChatRequest{Model: "openai/billing-v1", Stream: true, IdempotencyKey: "stream-test", StreamOptions: &types.ChatStreamOptions{IncludeUsage: true}}
			auth, err := gateway.AuthorizeWithRoute(t.Context(), "key", req, route)
			if err != nil {
				t.Fatal(err)
			}
			if !gateway.AsyncSettlementNegotiated(auth) {
				t.Fatal("not negotiated")
			}
			auth.GatewayRegion = "us-central1"
			done := make(chan struct{})
			streamCtx, cancelStream := context.WithCancel(t.Context())
			defer cancelStream()
			go func() {
				defer close(done)
				serveStreaming(streamCtx, &out, provider, req, &types.AnthropicMessagesRequest{}, []llm.InvokeOptions{{Model: auth.Model, Provider: auth.Provider, EndpointID: auth.EndpointID}}, gateway, auth, nil, time.Now(), nil, route, "async-stream", auth.Model)
			}()
			needle := `"finish_reason":"stop"`
			if route == "responses" {
				needle = "response.output_item.done"
			}
			synctest.Wait()
			if !strings.Contains(out.String(), needle) {
				t.Fatalf("final frame delayed: %s", out.String())
			}
			select {
			case <-settled:
				t.Fatal("settled before provider joined")
			default:
			}
			if cancelled {
				cancelStream()
			}
			// The end of a stream waits five seconds for its provider, settles, and
			// joins it for another five; one that was canceled settles at once.
			// Neither goes on once the provider has ended.
			ends, settles, want := time.Now(), time.Duration(0), time.Duration(0)
			switch {
			case late:
				settles, want = 5*time.Second, 6*time.Second
				time.AfterFunc(want, func() { release.Do(func() { close(provider.release) }) })
			case slow: // it ends only after the stream has
				settles, want = 5*time.Second, 10*time.Second
			case cancelled:
				want = 5 * time.Second
			default:
				release.Do(func() { close(provider.release) })
			}
			<-done
			if waited := time.Since(ends); waited != want {
				t.Fatalf("the stream finished after %s, want %s", waited, want)
			}
			select {
			case asked := <-settled:
				if waited := asked.Sub(ends); waited != settles {
					t.Errorf("the stream settled after %s, want %s", waited, settles)
				}
			default:
				t.Error("settlement was not attempted")
			}
			text := out.String()
			if strings.Contains(text, "response.failed") {
				t.Fatal("delivered output failed")
			}
			if route == "chat.completions" {
				for _, line := range strings.Split(text, "\n") {
					if !strings.HasPrefix(line, "data: ") || !strings.Contains(line, `"trusted_router_settlement"`) {
						continue
					}
					var chunk map[string]any
					if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk); err != nil {
						t.Fatal(err)
					}
					fields, ok := chunk["usage"].(map[string]any)
					if !ok || fields["prompt_tokens"] != float64(2) || fields["completion_tokens"] != float64(2) || fields["total_tokens"] != float64(4) || chunk["created"] == nil || chunk["object"] != "chat.completion.chunk" {
						t.Fatalf("invalid final metadata chunk: %v", chunk)
					}
					routing, _ := fields["provider_usage"].(map[string]any)
					for key, want := range map[string]any{
						"selected_model": auth.Model, "selected_provider": auth.Provider, "selected_endpoint": auth.EndpointID,
						"upstream_attempt_count": float64(1), "fallback_attempt_count": float64(0), "gateway_region": "us-central1",
					} {
						if routing[key] != want {
							t.Errorf("async routing[%q] = %v, want %v", key, routing[key], want)
						}
					}
				}
			}
			pending := strings.Index(text, `"trusted_router_settlement"`)
			end := strings.Index(text, "[DONE]")
			if route == "responses" {
				completed := strings.Index(text, "event: response.completed")
				if pending < 0 || completed < pending || end < completed {
					t.Fatalf("metadata must precede completion: %s", text)
				}
			}
			if pending < 0 || end < pending || strings.Index(text, needle) > pending {
				t.Fatalf("metadata ordering: %s", text)
			}
		}))
	}
}

type cutStreamCounts struct {
	input, cached, created, output, reasoning int
	estimated                                 bool
}

type cutStreamCase struct {
	name, route, reason string
	refused             string // why the control plane refuses the third heartbeat, if not stale_seq
	quiet               string // when that is the cadence's: while the provider "waits", or as it "ends"
	limit               int    // the request's max_tokens
	authorized          int    // the limit in micro-dollars, if the cost is to be estimated: below 0 only the heartbeats' answers tell one
	started             string // the usage in Claude's message_start
	reported            string // by the provider, after the first piece
	settlement          string // the control plane's answer; it refuses if there is none
	selector            *polyphemusReceipt
	submitted           *cutStreamCounts // for settlement, if they are not what the client is told
	want                cutStreamCounts
	wantCost            any
}

// A stream that the gateway cuts off is settled after its last piece of text and
// before its last event, which carries the usage. So that event has to wait for
// the counts and the cost, with an asynchronous settlement as without.
func TestCutStreamReportsTheUsageOfItsSettlement(t *testing.T) {
	const settled = `{"data":{"generation_id":"gen","settled":true,"cost_microdollars":99}}`
	metered := cutStreamCounts{input: 1, output: 128, reasoning: 64, estimated: true} // two pieces of 64 tokens
	cases := []cutStreamCase{
		{name: "cap", route: "responses", reason: "cap_reached", settlement: settled, want: metered, wantCost: 99},
		{name: "heartbeat", route: "responses", reason: "heartbeat_lost", settlement: settled, want: cutStreamCounts{input: 1, output: 512, reasoning: 64, estimated: true}, wantCost: 99},
		{name: "chat cap", route: "chat.completions", reason: "cap_reached", settlement: settled, want: metered, wantCost: 99},
		{name: "chat heartbeat", route: "chat.completions", reason: "heartbeat_lost", settlement: settled, want: cutStreamCounts{input: 1, output: 512, reasoning: 64, estimated: true}, wantCost: 99},
		{name: "heartbeat over the limit", route: "responses", reason: "cap_reached", refused: "usage_exceeds_cap", settlement: settled, want: cutStreamCounts{input: 1, output: 512, reasoning: 64, estimated: true}, wantCost: 99},
		{name: "chat heartbeat over the limit", route: "chat.completions", reason: "cap_reached", refused: "usage_exceeds_cap", settlement: settled, want: cutStreamCounts{input: 1, output: 512, reasoning: 64, estimated: true}, wantCost: 99},
		{name: "no cost", route: "responses", reason: "cap_reached", settlement: `{"data":{"settled":true}}`, want: metered},
		{name: "refused settlement", route: "responses", reason: "cap_reached", want: metered},
		{name: "exact counts and no cost", route: "responses", reason: "cap_reached", settlement: `{"data":{"settled":true}}`,
			reported: `{"input_tokens":20,"cache_read_input_tokens":6,"output_tokens":70,"reasoning_tokens":60}`, want: cutStreamCounts{input: 20, cached: 6, output: 70, reasoning: 60}},
		{name: "last heartbeat was billed", route: "responses", reason: "heartbeat_lost",
			settlement: `{"data":{"settled":true,"already_settled":true,"disposition":"reaped_snapshot","cost_microdollars":31,"input_tokens":10,"cache_read_input_tokens":4,"output_tokens":21,"reasoning_tokens":7}}`,
			submitted:  &cutStreamCounts{input: 1, output: 512, reasoning: 64, estimated: true}, want: cutStreamCounts{input: 10, cached: 4, output: 21, reasoning: 7, estimated: true}, wantCost: 31},
		{name: "last heartbeat was billed, exact counts came later", route: "responses", reason: "heartbeat_lost",
			reported:   `{"input_tokens":20,"output_tokens":310}`,
			settlement: `{"data":{"settled":true,"already_settled":true,"disposition":"reaped_snapshot","cost_microdollars":257,"input_tokens":1,"output_tokens":256}}`,
			submitted:  &cutStreamCounts{input: 20, output: 310}, want: cutStreamCounts{input: 1, output: 256, estimated: true}, wantCost: 257},
		{name: "last heartbeat was billed, counts unknown", route: "responses", reason: "cap_reached", settlement: `{"data":{"settled":true,"already_settled":true,"disposition":"reaped_snapshot"}}`, want: metered},
		{name: "Claude", route: "responses", reason: "cap_reached", settlement: settled, started: `{"input_tokens":20,"output_tokens":4}`,
			want: cutStreamCounts{input: 20, output: 128, reasoning: 64, estimated: true}, wantCost: 99},
		{name: "Claude, chat", route: "chat.completions", reason: "heartbeat_lost", settlement: settled, started: `{"input_tokens":20,"output_tokens":4}`,
			want: cutStreamCounts{input: 20, output: 505, reasoning: 64, estimated: true}, wantCost: 99},
		{name: "Claude, cached prompt", route: "responses", reason: "cap_reached", settlement: settled,
			started:   `{"input_tokens":2,"cache_read_input_tokens":30,"cache_creation_input_tokens":5,"output_tokens":4}`,
			submitted: &cutStreamCounts{input: 2, cached: 30, created: 5, output: 128, reasoning: 64, estimated: true},
			want:      cutStreamCounts{input: 37, cached: 30, output: 128, reasoning: 64, estimated: true}, wantCost: 99},
		{name: "Claude, chat, all of the prompt cached, no cost", route: "chat.completions", reason: "cap_reached", settlement: `{"data":{"settled":true}}`,
			started:   `{"input_tokens":0,"cache_read_input_tokens":30,"output_tokens":0}`,
			submitted: &cutStreamCounts{cached: 30, output: 128, reasoning: 64, estimated: true},
			want:      cutStreamCounts{input: 30, cached: 30, output: 128, reasoning: 64, estimated: true}},
		{name: "Claude, output limit", route: "chat.completions", reason: "cap_reached", limit: 50, settlement: settled, started: `{"input_tokens":20,"output_tokens":4}`,
			want: cutStreamCounts{input: 20, output: 43, reasoning: 43, estimated: true}, wantCost: 99},
		{name: "Claude, chat, first heartbeat was billed", route: "chat.completions", reason: "heartbeat_lost", started: `{"input_tokens":20,"output_tokens":4}`,
			settlement: `{"data":{"settled":true,"already_settled":true,"disposition":"reaped_snapshot","cost_microdollars":24,"input_tokens":20,"output_tokens":4}}`,
			submitted:  &cutStreamCounts{input: 20, output: 505, reasoning: 64, estimated: true}, want: cutStreamCounts{input: 20, output: 4, estimated: true}, wantCost: 24},
		{name: "Claude, no input count", route: "responses", reason: "cap_reached", settlement: settled, started: `{"input_tokens":0,"output_tokens":4}`, want: metered, wantCost: 99},
		{name: "Claude, final count", route: "responses", reason: "cap_reached", settlement: settled, started: `{"input_tokens":20,"output_tokens":4}`,
			reported: `{"output_tokens":70,"reasoning_tokens":60}`, want: cutStreamCounts{input: 20, output: 70, reasoning: 60}, wantCost: 99},
		{name: "selected model", route: "responses", reason: "cap_reached", settlement: settled, selector: &polyphemusReceipt{CostMicrodollars: 3, SelectorCalls: 1}, want: metered, wantCost: 102},
	}
	for _, route := range []string{"responses", "chat.completions"} {
		for _, quiet := range []string{"waits", "ends"} {
			for refused, reason := range map[string]string{"usage_exceeds_cap": "cap_reached", "stale_seq": "heartbeat_lost"} {
				cases = append(cases, cutStreamCase{name: route + ", " + refused + " while the provider " + quiet, route: route, reason: reason,
					refused: refused, quiet: quiet, settlement: settled, want: cutStreamCounts{input: 1, output: 384, reasoning: 64, estimated: true}, wantCost: 99})
			}
		}
	}
	// The control plane can't settle it now, so the client and the retry are told an estimate:
	// 513 tokens at a micro-dollar each, unless that is more than the limit.
	for _, route := range []string{"responses", "chat.completions"} {
		for limit, cost := range map[int]any{-1: nil, 300: nil, 512: nil, 513: 513, 1000: 513} {
			cases = append(cases, cutStreamCase{name: fmt.Sprintf("%s, refused as over the limit of %d, no answer", route, limit), route: route, reason: "cap_reached",
				refused: "usage_exceeds_cap", authorized: limit, want: cutStreamCounts{input: 1, output: 512, reasoning: 64, estimated: true}, wantCost: cost})
		}
	}
	// The provider's own count is 201 tokens here, which is less than the 300 that the
	// heartbeats' answers tell, so a limit that only they tell would show.
	for _, route := range []string{"responses", "chat.completions"} {
		for limit, cost := range map[int]any{-1: nil, 200: nil, 201: 201, 300: 201} {
			cases = append(cases, cutStreamCase{name: fmt.Sprintf("%s, exact counts, refused as over the limit of %d, no answer", route, limit), route: route, reason: "cap_reached",
				refused: "usage_exceeds_cap", authorized: limit, reported: `{"input_tokens":20,"output_tokens":181}`, want: cutStreamCounts{input: 20, output: 181}, wantCost: cost})
		}
	}
	for _, tc := range cases {
		for _, async := range []string{"on", "off"} {
			t.Run(tc.name+"/async "+async, onTestClock(func(t *testing.T) {
				t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", async)
				wire, requests := cutStreamUsage(t, tc)
				submitted := tc.want
				if tc.submitted != nil {
					submitted = *tc.submitted
				}
				for i, sent := range requests {
					for name, value := range map[string]any{
						"actual_input_tokens": submitted.input, "actual_output_tokens": submitted.output,
						"reasoning_tokens": submitted.reasoning, "cache_read_input_tokens": submitted.cached,
						"cache_creation_input_tokens": submitted.created, "usage_estimated": submitted.estimated,
						"finish_reason": tc.reason,
					} {
						got := sent[name]
						if _, there := sent[name]; !there && value == 0 && name != "actual_input_tokens" && name != "actual_output_tokens" {
							got = 0 // the body leaves out a detail that is zero
						}
						if asJSON(t, got) != asJSON(t, value) {
							t.Errorf("settlement %d of %d has %s = %v, want %v", i+1, len(requests), name, got, value)
						}
					}
				}
				cost := map[string]any{"cost_status": "unknown"}
				if tc.wantCost != nil {
					cost = map[string]any{"cost_status": "final", "cost_microdollars": tc.wantCost, "total_cost_microdollars": tc.wantCost}
					if tc.settlement == "" {
						cost["cost_status"] = "estimated"
					}
				}
				provider, model := cutStreamModel(tc)
				if tc.selector != nil {
					model = "trustedrouter/polyphemus-1.0"
					cost["provider_usage"] = map[string]any{
						"router": "polyphemus", "cost_microdollars": 102, "total_cost_microdollars": 102, "generation_cost_microdollars": 99,
						"selected_model": "", "selector_calls": 1, "selector_cost_microdollars": 3, "selector_elapsed_ms": 0,
						"selector_generation_id": "", "selector_input_tokens": 0, "selector_pinned": false, "selector_provider": "telluvian",
						"selector_session_supplied": false, "selector_token_basis": "serialized_context_utf8_bytes_div_4",
						"selector_upstream_cost_known": false, "selector_usage_estimated": true,
					}
				}
				input, output := "input_tokens", "output_tokens"
				if tc.route == "chat.completions" {
					input, output = "prompt_tokens", "completion_tokens"
				}
				usage := map[string]any{
					input: tc.want.input, output: tc.want.output, "total_tokens": tc.want.input + tc.want.output, "usage_estimated": tc.want.estimated,
					input + "_details":  map[string]any{"cached_tokens": tc.want.cached},
					output + "_details": map[string]any{"reasoning_tokens": tc.want.reasoning},
				}
				maps.Copy(usage, cost)
				// An asynchronous settlement is told before the text ends: with the whole
				// usage in a chat, with the cost alone in a response.
				early := cost
				if tc.route == "chat.completions" {
					usage["provider_usage"] = map[string]any{
						"router": "direct", "selected_model": model, "selected_provider": provider, "selected_endpoint": model + "@" + provider + "/prepaid",
						"upstream_attempt_count": 1, "fallback_attempt_count": 0, "fallback_candidate_count": 1, "contains_prompt_or_completion": false,
					}
					early = usage
				}
				if async == "off" {
					early = nil
				}
				holdStream(t, wire, tc.route+" "+tc.reason, model, early, usage)
			}))
		}
	}
}

func asJSON(t *testing.T, value any) string {
	t.Helper()
	text, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

var (
	streamID   = regexp.MustCompile("[0-9a-f]{32}")
	streamText = regexp.MustCompile(`"x+"`)
)

// readStream reads the stream that a client is told, to its one end, and returns each
// event whole, as JSON whose names are sorted. Left out is only what differs with chance
// or with the amount of text: the stream's one random ID is "ID", a text of nothing but
// x is "x", pieces of text one after another are one, and a response's events lose their
// numbers, which must have no gap.
func readStream(t *testing.T, wire []byte) (events []string) {
	t.Helper()
	done, id := false, ""
	for number := 0; len(wire) > 0; {
		raw, rest, whole := nextSSEEvent(wire)
		if !whole {
			t.Fatalf("not a whole event: %q", wire)
		}
		wire = rest
		if raw[0] == ':' && !bytes.Contains(bytes.TrimSpace(raw), []byte{'\n'}) {
			continue // a comment, which keeps a quiet stream open
		}
		if done {
			t.Fatalf("an event after the end: %q", raw)
		}
		if done = string(raw) == "data: [DONE]\n\n"; done {
			continue
		}
		name, data, _, valid := receiptSSEEvent(raw)
		var event map[string]any
		decoder := json.NewDecoder(bytes.NewReader(data)) // a number stays as it is written
		decoder.UseNumber()
		if !valid || !json.Valid(data) || decoder.Decode(&event) != nil || decide.CheckNoDuplicateKeys(data) != nil {
			t.Fatalf("not an event: %q", raw)
		}
		if kind, _ := event["type"].(string); kind != string(name) {
			t.Errorf("an event named %q says that it is %q", name, kind)
		}
		if strings.HasPrefix(string(name), "response.") {
			if number++; event["sequence_number"] != json.Number(strconv.Itoa(number)) {
				t.Errorf("event %d of the response says %#v", number, event["sequence_number"])
			}
			delete(event, "sequence_number")
		}
		if bytes.Contains(data, []byte("ID")) {
			t.Errorf("an event says ID itself: %s", data)
		}
		text := streamID.ReplaceAllStringFunc(asJSON(t, event), func(found string) string {
			if id = cmp.Or(id, found); id != found {
				t.Errorf("the stream has the IDs %s and %s", id, found)
			}
			return "ID"
		})
		text = streamText.ReplaceAllString(text, `"x"`)
		if len(events) > 0 && events[len(events)-1] == text && strings.Contains(text, `"delta":`) && strings.Contains(text, `"x"`) {
			continue
		}
		events = append(events, text)
	}
	if !done {
		t.Fatal("the stream has no end")
	}
	return events
}

// holdStream holds a whole stream against its sample, so that nothing in it can change
// unseen. The sample says where the model stands and where usage is told: before the
// text ends (EARLY; without one there is no such event) and with or after its end.
func holdStream(t *testing.T, wire []byte, sample, model string, early, usage map[string]any) {
	t.Helper()
	file, err := os.ReadFile(filepath.Join("testdata", "cut_streams.json"))
	if err != nil {
		t.Fatal(err)
	}
	var samples map[string][]map[string]any
	if err := json.Unmarshal(file, &samples); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, event := range samples[sample] {
		text := asJSON(t, event)
		if early == nil && strings.Contains(text, `"EARLY"`) {
			continue
		}
		want = append(want, strings.NewReplacer(`"MODEL"`, asJSON(t, model), `"EARLY"`, asJSON(t, early), `"USAGE"`, asJSON(t, usage)).Replace(text))
	}
	got := readStream(t, wire)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("the client is told\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func cutStreamModel(tc cutStreamCase) (provider, model string) {
	if tc.started != "" {
		return "amazon-bedrock", "anthropic/claude-v1"
	}
	return "openai", "openai/billing-v1"
}

// cutStreamUsage serves a stream that the gateway cuts off, and returns what the
// client is told and each settlement: those submitted, then the retry's.
func cutStreamUsage(t *testing.T, tc cutStreamCase) (wire []byte, requests []map[string]any) {
	t.Helper()
	t.Setenv("QUILL_SETTLE_BEFORE_TERMINAL_MS", "2000")
	t.Setenv("TR_ASYNC_SETTLE_SHADOW", "off")
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public().(ed25519.PublicKey)
	t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", `{"test":"router-fixture~`+base64.RawURLEncoding.EncodeToString(public)+`"}`)
	t.Setenv("QUILL_USAGE_HEARTBEAT", "on")
	t.Setenv("QUILL_TERMINATE_AT_CAP", "on")
	provider, model := cutStreamModel(tc)
	authorized := asyncStreamAuthorizationOf(t, tc.route, provider, model)
	authorized["stage_d"] = map[string]any{"eligible": true}
	authorized["cap_micro"] = 150 // a token costs a micro-dollar: two pieces, not three
	refused := cmp.Or(tc.refused, "stale_seq")
	if tc.reason == "heartbeat_lost" || tc.refused != "" {
		authorized["cap_micro"] = 1000
	}
	authorized["candidate_prices"] = []any{map[string]any{
		"endpoint_id": authorized["endpoint_id"], "rounding": "half_up_per_million",
		"rates": map[string]any{"input_micro_per_million": 1000000, "output_micro_per_million": 1000000},
	}}
	told := authorized["cap_micro"]
	if tc.authorized != 0 {
		t.Setenv("QUILL_TERMINATE_AT_CAP", "off") // so that the refusal ends it, and not the meter
		authorized["candidate_cost_reporting"] = true
		authorized["candidate_prices"] = []any{map[string]any{
			"endpoint_id": authorized["endpoint_id"], "rounding": "half_up_per_million", "price_history_version": 1, "request_fee_micro": 0,
			"rates": map[string]any{"input_micro_per_million": 1000000, "output_micro_per_million": 1000000, "cached_input_micro_per_million": 1000000, "cache_creation_micro_per_million": 1000000},
		}}
		if told = max(tc.authorized, 300); tc.authorized < 0 {
			delete(authorized, "cap_micro")
		} else {
			authorized["cap_micro"] = tc.authorized
		}
	}
	retries := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2)}
	queue := settlementRetries
	settlementRetries = retries
	defer func() { settlementRetries = queue }()
	heartbeats, settlements := 0, 0
	ending, ended := make(chan struct{}), make(chan struct{})
	router := withoutNetwork(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/internal/gateway/authorize":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": authorized})
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			if heartbeats++; heartbeats > 2 { // one before the stream, one at 256 tokens
				if tc.quiet == "ends" { // the whole stream has been read before the refusal
					close(ending)
					<-ended
				}
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write(enclaveStageDFixture(t, "rejection_"+refused+".json"))
				return
			}
			_, _ = fmt.Fprintf(w, `{"accepted":true,"seq":%d,"expires_at_ms":1999999999999,"cap_micro":%d,"running_micro":0}`, heartbeats, told)
		case strings.TrimPrefix(r.URL.Path, "/v1") == "/internal/gateway/settle":
			settlements++
			var submitted map[string]any
			if err := json.NewDecoder(r.Body).Decode(&submitted); err != nil {
				t.Error(err)
			}
			requests = append(requests, submitted)
			if tc.authorized != 0 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if tc.settlement == "" {
				w.WriteHeader(http.StatusConflict)
				return
			}
			_, _ = io.WriteString(w, tc.settlement)
		default:
			t.Errorf("unexpected %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	const address = "http://127.0.0.1:18080"
	t.Setenv("TR_CONTROL_PLANE_BASE_URL", address)
	t.Setenv("TR_INTERNAL_GATEWAY_TOKEN", "test")
	gateway := trustedrouter.New(address, "test", router)
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	gateway.ConfigureStageDBoot(signer)
	req := &types.OpenAIChatRequest{Model: model, Stream: true, IdempotencyKey: "cut", StreamOptions: &types.ChatStreamOptions{IncludeUsage: true}}
	if tc.limit > 0 {
		req.MaxTokens = &tc.limit
	}
	auth, err := gateway.AuthorizeWithRoute(t.Context(), "key", req, tc.route)
	if err != nil {
		t.Fatal(err)
	}
	if async := os.Getenv("TR_ASYNC_SETTLE_NEGOTIATE") == "on"; gateway.AsyncSettlementNegotiated(auth) != async {
		t.Fatalf("asynchronous settlement: %t", !async)
	}
	finished := make(chan struct{})
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		defer close(finished)
		piece := func(kind, field string) string { // 64 tokens
			return fmt.Sprintf("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":%q,%q:%q}}\n\n", kind, field, strings.Repeat("x", 256))
		}
		stream := ""
		if tc.started != "" {
			stream = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":" + tc.started + "}}\n\n"
		}
		stream += piece("thinking_delta", "thinking")
		if tc.reported != "" {
			stream += "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{},\"usage\":" + tc.reported + "}\n\n"
		}
		if tc.quiet == "" {
			_, err := io.WriteString(out, stream+strings.Repeat(piece("text_delta", "text"), 12))
			return err
		}
		if _, err := io.WriteString(out, stream+strings.Repeat(piece("text_delta", "text"), 5)); err != nil {
			return err
		}
		if tc.quiet == "ends" {
			<-ending
			defer close(ended) // a write returns once it is read
			_, err := io.WriteString(out, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			return err
		}
		time.Sleep(stageDHeartbeatInterval + time.Second)
		_, err := io.WriteString(out, piece("text_delta", "text"))
		if err == nil {
			t.Error("a provider that waits could still write after the refusal, so one that never writes again keeps the client waiting")
		}
		return err
	}}
	ctx := t.Context()
	if tc.selector != nil {
		ctx = context.WithValue(ctx, polyphemusContextKey{}, tc.selector)
	}
	var out asyncOutput
	serveStreaming(ctx, &out, client, req, &types.AnthropicMessagesRequest{}, []llm.InvokeOptions{{Model: auth.Model, Provider: auth.Provider, EndpointID: auth.EndpointID}}, gateway, auth, nil, time.Now(), nil, tc.route, "cut-stream", auth.Model)
	<-finished
	response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(out.String())), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if wire, err = io.ReadAll(response.Body); err != nil {
		t.Fatal(err)
	}
	attempts := 1
	if tc.authorized != 0 {
		attempts = 3 // their waits are random and fit into the two seconds
	}
	if settlements != attempts || heartbeats > 3 || tc.quiet != "" && heartbeats != 3 {
		t.Fatalf("%d settlements after %d heartbeats: %s", settlements, heartbeats, wire)
	}
	var retried []any // the cost that each retry of the settlement knows
	for len(retries.jobs) > 0 {
		job := <-retries.jobs
		if job.reportedCost == nil {
			retried = append(retried, nil)
		} else {
			retried = append(retried, *job.reportedCost)
		}
		var body map[string]any
		if job.frozen == nil || json.Unmarshal(job.frozen.Body, &body) != nil {
			t.Fatalf("a retry sends no settlement: %v", job.frozenErr)
		}
		requests = append(requests, body)
	}
	if tc.settlement == "" && !slices.Equal(retried, []any{tc.wantCost}) || tc.settlement != "" && len(retried) != 0 {
		t.Errorf("retries with the costs %v, want %v once if the settlement fails", retried, tc.wantCost)
	}
	return wire, requests
}

func TestAsyncPendingResponseMetadata(t *testing.T) {
	pending := &trustedrouter.PendingSettlement{V: 1, SettlementID: "auth.settle", SettlementStatus: "pending", CostMicrodollars: 2, StatusURL: "/v1/settlements/auth.settle", PollAfterMS: 1000}
	result := &trustedrouter.SettleResult{TrustedRouterSettlement: pending, CostMicrodollars: 2, CostMicrodollarsKnown: true}
	body, err := annotateSettledResponseMetadata([]byte(`{"usage":{"prompt_tokens":1,"completion_tokens":1}}`), nil, result, nil, nil, adapter.StreamResult{}, false, cacheRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["trusted_router_settlement"] == nil {
		t.Fatal(string(body))
	}
	usage := decoded["usage"].(map[string]any)
	if usage["cost_microdollars"] != float64(2) {
		t.Fatal(fmt.Sprint(usage))
	}
	if result.Settled || result.GenerationID != "" {
		t.Fatal("pending masquerades as booked")
	}
}

func TestAsyncFailureTerminalOrder(t *testing.T) {
	for _, route := range []string{"responses", "chat.completions"} {
		for _, outcome := range []string{"settled", "refunded", "pending", "none"} {
			t.Run(route+"/"+outcome, func(t *testing.T) {
				var out bytes.Buffer
				var settlement *trustedrouter.SettleResult
				if outcome != "none" {
					settlement = &trustedrouter.SettleResult{CostMicrodollars: 2, CostMicrodollarsKnown: true, FinalizationOutcome: outcome}
				}
				if outcome == "pending" {
					settlement.TrustedRouterSettlement = &trustedrouter.PendingSettlement{V: 1, SettlementStatus: "pending"}
				}
				if err := writeStreamingProviderErrorWithSettlement(&out, route, "id", "model", fmt.Errorf("provider failure"), false, settlement); err != nil {
					t.Fatal(err)
				}
				wire := out.String()
				terminal := `"finish_reason":"error"`
				metadata := `"usage"`
				if route == "responses" {
					terminal = "event: response.failed"
					metadata = "event: trusted_router.settlement"
				}
				end := strings.Index(wire, terminal)
				meta := strings.Index(wire, metadata)
				if end < 0 || strings.Count(wire, "data: [DONE]") != 1 || !strings.HasSuffix(wire, "data: [DONE]\n\n") {
					t.Fatalf("terminal: %s", wire)
				}
				if outcome != "none" && (meta < 0 || meta > end) {
					t.Fatalf("metadata after failure: %s", wire)
				}
				if outcome == "none" && meta >= 0 {
					t.Fatalf("invented settlement: %s", wire)
				}
			})
		}
	}
}

func TestAsyncResponsesOtherFailureTerminals(t *testing.T) {
	var out bytes.Buffer
	emitter := newResponsesWebSearchEmitter(&out, "id", "model", &types.OpenAIChatRequest{})
	if err := emitter.Fail(fmt.Errorf("failed")); err != nil {
		t.Fatal(err)
	}
	wire := out.String()
	if strings.Count(wire, "event: response.failed\n") != 1 || strings.Count(wire, "data: [DONE]") != 1 || !strings.HasSuffix(wire, "data: [DONE]\n\n") {
		t.Fatalf("failure terminator: %s", wire)
	}
	if strings.Contains(wire, "trusted_router.settlement") {
		t.Fatal("invented settlement metadata")
	}
}
