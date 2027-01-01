package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowcoord"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type sealedFakeLLM struct {
	auctionFakeLLM
	embedCalls int
}

func (f *sealedFakeLLM) InvokeEmbedding(_ context.Context, req *types.EmbeddingRequest, _ ...llm.InvokeOptions) (*types.EmbeddingResponse, error) {
	f.mu.Lock()
	f.embedCalls++
	f.mu.Unlock()
	return &types.EmbeddingResponse{
		Object: "list",
		Model:  req.Model,
		Data: []types.EmbeddingData{{
			Object:    "embedding",
			Index:     0,
			Embedding: json.RawMessage(`[0.1,0.2]`),
		}},
		Usage: types.EmbeddingUsage{PromptTokens: 7, TotalTokens: 7},
	}, nil
}

type recordedCPCall struct {
	path string
	raw  []byte
	body map[string]any
}

type sealedRecordingControlPlane struct {
	server *httptest.Server
	mu     sync.Mutex
	calls  []recordedCPCall
	// authorizeProvider overrides the provider returned by /internal/gateway/authorize.
	authorizeProvider string
	// authorizeModel overrides the model returned by /internal/gateway/authorize.
	authorizeModel string
	// echoTags makes /internal/gateway/authorize return request_metadata_version=1 and tags.
	echoTags bool
	// settleRefusal, when set (refuseSettlements), makes
	// /internal/gateway/settle answer 400 with it as the error message.
	settleRefusal string
	// routeCandidates, when set (answerRouteCandidates), are the route
	// candidates /internal/gateway/authorize answers.
	routeCandidates []any
}

// answerRouteCandidates makes every later authorization answer candidates
// as its route candidates.
func (cp *sealedRecordingControlPlane) answerRouteCandidates(candidates []any) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.routeCandidates = candidates
}

// refuseSettlements makes every later settlement answer 400 with message.
func (cp *sealedRecordingControlPlane) refuseSettlements(message string) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.settleRefusal = message
}

func newSealedRecordingControlPlane(t *testing.T, authorizeProvider, authorizeModel string, echoTags bool) *sealedRecordingControlPlane {
	t.Helper()
	if authorizeProvider == "" {
		authorizeProvider = "test"
	}
	if authorizeModel == "" {
		authorizeModel = "test/model"
	}
	cp := &sealedRecordingControlPlane{
		authorizeProvider: authorizeProvider,
		authorizeModel:    authorizeModel,
		echoTags:          echoTags,
	}
	cp.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read control-plane body: %v", err)
		}
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		cp.mu.Lock()
		cp.calls = append(cp.calls, recordedCPCall{path: r.URL.Path, raw: raw, body: body})
		settleRefusal := cp.settleRefusal
		routeCandidates := cp.routeCandidates
		cp.mu.Unlock()
		if routeCandidates == nil {
			routeCandidates = []any{}
		}
		if r.URL.Path == "/internal/gateway/settle" && settleRefusal != "" {
			encoded, _ := json.Marshal(map[string]any{"error": map[string]any{"message": settleRefusal, "type": "invalid_request_error"}})
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(encoded)
			return
		}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			resp := map[string]any{
				"authorization_id": "auth_sealed_1",
				"workspace_id":     "ws_1",
				"api_key_hash":     "key_1",
				"model":            cp.authorizeModel,
				"endpoint_id":      cp.authorizeModel + "@" + cp.authorizeProvider + "/prepaid",
				"provider":         cp.authorizeProvider,
				"usage_type":       "Credits",
				"limit_usage_type": "Credits",
				"route_candidates": routeCandidates,
			}
			if cp.echoTags {
				resp["request_metadata_version"] = 1
				if tags, ok := body["tags"]; ok {
					resp["tags"] = tags
				}
			}
			if rawReserve, ok := body["additional_cost_reservation_microdollars"]; ok {
				resp["additional_cost_reservation_microdollars"] = rawReserve
			}
			if body["rampart_applied"] == true { // the fee for de-identification
				resp["rampart_fee_basis_points"] = 550
			}
			encoded, _ := json.Marshal(map[string]any{"data": resp})
			_, _ = w.Write(encoded)
		case "/internal/gateway/settle":
			encoded, _ := json.Marshal(map[string]any{
				"data": map[string]any{
					"settled":           true,
					"generation_id":     "gen_sealed_1",
					"cost_microdollars": 9,
					"model":             cp.authorizeModel,
					"provider":          cp.authorizeProvider,
					"region":            "us-central1",
				},
			})
			_, _ = w.Write(encoded)
		case "/internal/gateway/refund":
			_, _ = io.WriteString(w, `{"data":{"settled":false}}`)
		case "/internal/gateway/validate":
			_, _ = io.WriteString(w, `{"data":{"workspace_id":"ws_1","api_key_hash":"key_1"}}`)
		default:
			t.Fatalf("unexpected control-plane path %s", r.URL.Path)
		}
	}))
	t.Cleanup(cp.server.Close)
	return cp
}

func (cp *sealedRecordingControlPlane) gateway() *trustedrouter.Client {
	return trustedrouter.New(cp.server.URL, "internal-token", cp.server.Client())
}

// gatewayWithoutNetwork is for a test on the fake clock.
func (cp *sealedRecordingControlPlane) gatewayWithoutNetwork() *trustedrouter.Client {
	return trustedrouter.New(cp.server.URL, "internal-token", withoutNetwork(cp.server.Config.Handler))
}

func (cp *sealedRecordingControlPlane) snapshot() []recordedCPCall {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	out := make([]recordedCPCall, len(cp.calls))
	copy(out, cp.calls)
	return out
}

// sealedClosedRouteCase is a request for a route closed to sealed items:
// its name, its body, and its endpoint when that is not chat completions.
type sealedClosedRouteCase struct {
	name     string
	body     string
	endpoint string
}

// sealedClosedRouteCases are the ways to request a closed route
// (sealedRouteClosed).
func sealedClosedRouteCases() []sealedClosedRouteCase {
	return []sealedClosedRouteCase{
		{"advisor by model", `{"model":"trustedrouter/socrates-1.0","stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"advisor by tool", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"trustedrouter:advisor","parameters":{"worker_model":"deepseek/deepseek-v3.2","advisor_model":"deepseek/deepseek-v3.2"}}]}`, ""},
		{"subagent by model", `{"model":"trustedrouter/subagent","stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"subagent by tool", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"trustedrouter:subagent","parameters":{"controller_model":"deepseek/deepseek-v3.2","worker_model":"deepseek/deepseek-v3.2"}}]}`, ""},
		{"fusion by model", `{"model":"trustedrouter/iris","stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"fusion by plugin", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"plugins":[{"id":"synth","analysis_models":["deepseek/deepseek-v3.2"],"final_models":["deepseek/deepseek-v3.2"]}]}`, ""},
		{"fusion by tool", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"trustedrouter:synth","parameters":{"analysis_models":["deepseek/deepseek-v3.2"],"final_models":["deepseek/deepseek-v3.2"]}}]}`, ""},
		{"serial selection", `{"model":"trustedrouter/polyphemus-1.0","stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"serial selection by its other name", `{"model":"nyte/polyphemus-1.0","stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"generic advisor primitive", `{"model":"trustedrouter/advisor","stream":false,"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"web search by tool", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}]}`, ""},
		{"web search by the router's tool", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"openrouter:web_search"}]}`, ""},
		{"web search by plugin", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"plugins":[{"id":"web"}]}`, ""},
		{"web search by plugin and options", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"plugins":[{"id":"web"}],"web_search_options":{"search_context_size":"low"}}`, ""},
		{"web search on responses", `{"model":"test/model","stream":false,"input":"hi","tools":[{"type":"web_search"}]}`, "/v1/responses"},
		{"a turned-off advisor tool that the fusion settings refuse as sent", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"trustedrouter:advisor","parameters":{"enabled":false}}]}`, ""},
		{"fusion by a plugin whose settings do not read", `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"plugins":[{"id":"synth","unknown_setting":true}]}`, ""},
		{"fusion model with fusion turned off", `{"model":"trustedrouter/iris","stream":false,"messages":[{"role":"user","content":"hi"}],"plugins":[{"id":"synth","enabled":false}]}`, ""},
	}
}

// TestSealedItemClosedRoutesRefusedBeforeProviderAndControlPlane: every way to
// request a closed route (advisor by model/tool, subagent by model/tool, fusion
// by model/plugin/tool, serial selection, the generic advisor primitive, web
// search by tool or plugin) is refused with 400 sealed_route_unavailable, zero
// provider calls, zero control-plane calls (no authorize, no post-failure
// validate), and zero growth frames. The same requests unmarked behave as
// today.
func TestSealedItemClosedRoutesRefusedBeforeProviderAndControlPlane(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("sealed-buyer-bearer")
	const itemKey = "tr-batch:batch_closed:2"

	cases := append(sealedClosedRouteCases(),
		sealedClosedRouteCase{"messages stream", `{"model":"test/model","Stream":true,"max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`, "/v1/messages"},
		sealedClosedRouteCase{"chat stream", `{"model":"test/model","stream":true,"messages":[{"role":"user","content":"hi"}]}`, ""},
		sealedClosedRouteCase{"responses stream", `{"model":"test/model","stream":true,"input":"hi"}`, "/v1/responses"},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionFakeLLM{inputTokens: 11, outputTokens: 13, text: "unexpected"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(false)}

			growth := &attemptStream{instance: "test", source: "test", queue: make(chan trustedrouter.GrowthFrame, 8)}
			markedCtx := context.WithValue(context.Background(), attemptStreamKey{}, growth)
			markedCtx = trustedrouter.WithSealedItem(markedCtx, "batch_closed", 2)

			endpoint := tc.endpoint
			if endpoint == "" {
				endpoint = "/v1/chat/completions"
			}
			status, _, respBody, err := executor.Execute(
				markedCtx, lookupHash, endpoint, []byte(tc.body), itemKey,
			)
			if err != nil {
				t.Fatalf("Execute(marked): %v", err)
			}
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", status, respBody)
			}
			var decoded struct {
				Error struct {
					Message string `json:"message"`
					Type    string `json:"type"`
					Code    string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(respBody, &decoded); err != nil {
				t.Fatalf("decode error body %s: %v", respBody, err)
			}
			if decoded.Error.Type != "invalid_request_error" ||
				decoded.Error.Code != "sealed_route_unavailable" ||
				decoded.Error.Message != "This route is not available for sealed batch items." {
				t.Fatalf("error = %#v, want fixed invalid_request_error / sealed_route_unavailable", decoded.Error)
			}
			if calls, _, _, _ := provider.snapshot(); calls != 0 {
				t.Fatalf("provider calls = %d, want 0", calls)
			}
			cp.assertZeroCalls(t)
			if got := growth.observed.Load(); got != 0 {
				t.Fatalf("growth frames observed = %d, want 0", got)
			}

			// Control: unmarked request is NOT refused with sealed_route_unavailable
			// and records growth frames as today. Return non-retryable 402 from the
			// control plane so the control finishes without authorize backoff.
			unmarkedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusPaymentRequired)
				_, _ = io.WriteString(w, `{"error":{"message":"insufficient credits","type":"insufficient_credits"}}`)
			}))
			defer unmarkedServer.Close()
			unmarkedGateway := trustedrouter.New(unmarkedServer.URL, "internal-token", unmarkedServer.Client())
			unmarkedProvider := &auctionFakeLLM{inputTokens: 11, outputTokens: 13, text: "control"}
			unmarkedExec := &batchEnclaveExecutor{registry: auth.New(nil), backend: unmarkedProvider, gateway: unmarkedGateway}
			unmarkedGrowth := &attemptStream{instance: "test", source: "test", queue: make(chan trustedrouter.GrowthFrame, 8)}
			unmarkedCtx := context.WithValue(context.Background(), attemptStreamKey{}, unmarkedGrowth)

			_, _, unmarkedBody, err := unmarkedExec.Execute(
				unmarkedCtx, lookupHash, endpoint, []byte(tc.body), itemKey,
			)
			if err != nil {
				t.Fatalf("Execute(unmarked): %v", err)
			}
			if bytes.Contains(unmarkedBody, []byte("sealed_route_unavailable")) {
				t.Fatalf("unmarked request unexpectedly returned sealed_route_unavailable: %s", unmarkedBody)
			}
			if got := unmarkedGrowth.observed.Load(); got == 0 {
				t.Fatalf("control: unmarked request observed 0 growth frames, want > 0")
			}
		})
	}

	t.Run("messages keeps its own 501 refusal and redacts model in log", func(t *testing.T) {
		isolateProviderCircuits(t)
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(false)}
		markedCtx := trustedrouter.WithSealedItem(context.Background(), "batch_closed", 2)

		var status int
		var respBody []byte
		logs := captureStderr(t, func() {
			var err error
			status, _, respBody, err = executor.Execute(
				markedCtx, lookupHash, "/v1/messages",
				[]byte(`{"model":"trustedrouter/iris","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}`),
				itemKey,
			)
			if err != nil {
				t.Fatalf("Execute(/v1/messages): %v", err)
			}
		})
		if status != http.StatusNotImplemented {
			t.Fatalf("status = %d body=%s, want 501", status, respBody)
		}
		cp.assertZeroCalls(t)
		if calls, _, _, _ := provider.snapshot(); calls != 0 {
			t.Fatalf("provider calls = %d, want 0", calls)
		}
		if !strings.Contains(logs, "enclave.messages_orchestration_unsupported") || !strings.Contains(logs, "sealed=true") {
			t.Fatalf("logs = %q, want sealed=true messages_orchestration_unsupported", logs)
		}
		if strings.Contains(logs, "trustedrouter/iris") {
			t.Fatalf("logs leaked orchestration model: %q", logs)
		}
	})
}

func assertAllowedKeysOnly(t *testing.T, label string, body map[string]any, allowed map[string]bool) {
	t.Helper()
	for key := range body {
		if !allowed[key] {
			t.Errorf("%s: disallowed control-plane body member %q (value=%v)", label, key, body[key])
		}
	}
}

// TestSealedItemOpenPathsIdempotencyAndAllowlistedBodies: plain chat, responses, messages and embeddings carry the item's key and only
// the control-plane body members that price and route the request. Web search
// is closed to sealed items (TestSealedItemClosedRoutesRefusedBeforeProviderAndControlPlane).
func TestSealedItemOpenPathsIdempotencyAndAllowlistedBodies(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("sealed-open-bearer")
	const (
		batchID = "batch_open"
		index   = int64(5)
		itemKey = "tr-batch:batch_open:5"
	)

	allowedChatAuth := map[string]bool{
		"api_key_lookup_hash": true, "model": true, "estimated_input_tokens": true,
		"max_output_tokens": true, "max_tokens": true, "region": true,
		"route_type": true, "idempotency_key": true, "idempotency_key_source": true,
		"stream": true, "rampart_applied": true, "app": true,
		"invocation_nonce": true, "gateway_request_id": true, "spend_lease_echo": true,
		"models": true, "allow_fallbacks": true, "provider": true, "service_tier": true,
		"requested_parameters": true, "input_modalities": true, "inference_receipt": true,
		"additional_cost_reservation_microdollars": true,
	}
	allowedEmbAuth := map[string]bool{
		"api_key_lookup_hash": true, "model": true, "estimated_input_tokens": true,
		"max_output_tokens": true, "region": true, "route_type": true,
		"idempotency_key": true, "idempotency_key_source": true, "app": true,
		"invocation_nonce": true, "gateway_request_id": true, "spend_lease_echo": true,
		"provider": true,
	}
	allowedSettle := map[string]bool{
		"authorization_id": true, "actual_input_tokens": true, "actual_output_tokens": true,
		"request_id": true, "finish_reason": true, "status": true, "streamed": true,
		"usage_estimated": true, "elapsed_seconds": true, "selected_model": true,
		"selected_endpoint": true, "app": true, "gateway_request_id": true,
		"route_type": true, "additional_cost_microdollars": true,
		"reasoning_tokens": true, "price_tier_input_tokens": true,
		"cache_read_input_tokens": true, "cache_creation_input_tokens": true,
		"cache_creation_1h_input_tokens": true, "service_tier": true,
	}

	cases := []struct {
		name          string
		endpoint      string
		body          string
		wantAuthCount int
		wantKeys      []string
		authAllowlist map[string]bool
	}{
		{
			name:          "chat completions",
			endpoint:      "/v1/chat/completions",
			body:          `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"user":"u1","session_id":"s1","metadata":{"k":"v"},"provider":{"min_privacy":"open"}}`,
			wantAuthCount: 1,
			wantKeys:      []string{itemKey},
			authAllowlist: allowedChatAuth,
		},
		{
			name:          "chat completions with a safety identifier",
			endpoint:      "/v1/chat/completions",
			body:          `{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32,"safety_identifier":"marker_safety_id","provider":{"min_privacy":"open"}}`,
			wantAuthCount: 1,
			wantKeys:      []string{itemKey},
			authAllowlist: allowedChatAuth,
		},
		{
			name:          "responses",
			endpoint:      "/v1/responses",
			body:          `{"model":"test/model","stream":false,"input":"hello","max_output_tokens":32,"user":"u1","metadata":{"k":"v"},"provider":{"min_privacy":"open"}}`,
			wantAuthCount: 1,
			wantKeys:      []string{itemKey},
			authAllowlist: allowedChatAuth,
		},
		{
			name:          "messages",
			endpoint:      "/v1/messages",
			body:          `{"model":"test/model","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}],"metadata":{"user_id":"u1"},"provider":{"min_privacy":"open"}}`,
			wantAuthCount: 1,
			wantKeys:      []string{itemKey},
			authAllowlist: allowedChatAuth,
		},
		{
			name:          "embeddings",
			endpoint:      "/v1/embeddings",
			body:          `{"model":"test/model","input":"hello world","user":"u1","session_id":"s1","metadata":{"k":"v"},"provider":{"min_privacy":"open"}}`,
			wantAuthCount: 1,
			wantKeys:      []string{itemKey},
			authAllowlist: allowedEmbAuth,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newSealedRecordingControlPlane(t, "test", "test/model", false)
			var backend llm.Client = &sealedFakeLLM{auctionFakeLLM: auctionFakeLLM{inputTokens: 12, outputTokens: 15, text: "ok"}}

			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
			markedCtx := trustedrouter.WithSealedItem(context.Background(), batchID, index)
			status, _, respBody, err := executor.Execute(markedCtx, lookupHash, tc.endpoint, []byte(tc.body), itemKey)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if status != http.StatusOK {
				t.Fatalf("status = %d body=%s, want 200", status, respBody)
			}

			var gotAuthKeys []string
			var settleCount int
			for _, call := range cp.snapshot() {
				switch call.path {
				case "/internal/gateway/authorize":
					key, _ := call.body["idempotency_key"].(string)
					gotAuthKeys = append(gotAuthKeys, key)
					assertAllowedKeysOnly(t, tc.name+" authorize", call.body, tc.authAllowlist)
				case "/internal/gateway/settle":
					settleCount++
					assertAllowedKeysOnly(t, tc.name+" settle", call.body, allowedSettle)
				default:
					t.Fatalf("%s: unexpected control-plane call %s", tc.name, call.path)
				}
			}
			if len(gotAuthKeys) != tc.wantAuthCount {
				t.Fatalf("%s: authorize calls = %d (%v), want %d", tc.name, len(gotAuthKeys), gotAuthKeys, tc.wantAuthCount)
			}
			if settleCount != tc.wantAuthCount {
				t.Fatalf("%s: settle calls = %d, want %d", tc.name, settleCount, tc.wantAuthCount)
			}
			for i, wantKey := range tc.wantKeys {
				if gotAuthKeys[i] != wantKey {
					t.Errorf("%s: authorize[%d] idempotency_key = %q, want %q", tc.name, i, gotAuthKeys[i], wantKey)
				}
			}
		})
	}
}

// TestSealedItemVisibilityNoMarkersLeakAndUnmarkedParity: a marked request
// carrying distinct marker strings in every field that neither prices nor
// routes it (messages, tools, metadata, user, session_id, trace, tags) leaks
// zero markers into any control-plane body or log line, and its routing wishes
// and fallback models are sent as they are; the same request unmarked
// preserves today's bodies byte for byte.
func TestSealedItemVisibilityNoMarkersLeakAndUnmarkedParity(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("sealed-vis-bearer")
	const (
		batchID = "batch_vis"
		index   = int64(9)
		itemKey = "tr-batch:batch_vis:9"
	)

	markers := []string{
		"marker_message_content_9f3a",
		"marker_tool_name_8b2c",
		"marker_tool_desc_7c1d",
		"marker_meta_key_6d0e",
		"marker_meta_val_5e9f",
		"marker_user_4f8a",
		"marker_session_3a7b",
		"marker_trace_2b6c",
		"marker_tag_1c5d",
	}

	reqBody := []byte(`{` +
		`"model":"test/model",` +
		`"models":["test/model","test/alt-model"],` +
		`"stream":false,` +
		`"max_tokens":32,` +
		`"service_tier":"flex",` +
		`"messages":[{"role":"user","content":"marker_message_content_9f3a"}],` +
		`"tools":[{"type":"function","function":{"name":"marker_tool_name_8b2c","description":"marker_tool_desc_7c1d","parameters":{"type":"object","properties":{}}}}],` +
		`"metadata":{"marker_meta_key_6d0e":"marker_meta_val_5e9f"},` +
		`"user":"marker_user_4f8a",` +
		`"session_id":"marker_session_3a7b",` +
		`"trace":{"trace_id":"marker_trace_2b6c"},` +
		`"tags":{"env":"marker_tag_1c5d"},` +
		`"provider":{"only":["test"],"ignore":["other-provider"],"min_privacy":"open"}` +
		`}`)

	// Marked run: the routing wishes name provider "test", which the control
	// plane returns: they are sent and held to, as for any request. Labels and
	// content carry markers, and echoTags=false (tags are not sent).
	isolateProviderCircuits(t)
	markedCP := newSealedRecordingControlPlane(t, "test", "test/model", false)
	markedProvider := &auctionFakeLLM{inputTokens: 17, outputTokens: 19, text: "clean"}
	markedExec := &batchEnclaveExecutor{registry: auth.New(nil), backend: markedProvider, gateway: markedCP.gateway()}
	markedCtx := trustedrouter.WithSealedItem(context.Background(), batchID, index)

	var markedStatus int
	var markedResp []byte
	markedLogs := captureStderr(t, func() {
		var err error
		markedStatus, _, markedResp, err = markedExec.Execute(markedCtx, lookupHash, "/v1/chat/completions", reqBody, itemKey)
		if err != nil {
			t.Fatalf("Execute(marked): %v", err)
		}
	})
	if markedStatus != http.StatusOK {
		t.Fatalf("marked status = %d body=%s, want 200", markedStatus, markedResp)
	}
	markedCalls := markedCP.snapshot()
	if len(markedCalls) != 2 {
		t.Fatalf("marked CP calls = %d, want 2 (authorize + settle)", len(markedCalls))
	}
	// A digest of the content is not sent either; the unmarked control below
	// shows the same request does carry one.
	for _, digest := range []string{"cache_affinity_key", "cache_affinity_explicit", "request_fingerprint"} {
		if _, ok := markedCalls[0].body[digest]; ok {
			t.Errorf("marked authorize carried %q: %s", digest, markedCalls[0].raw)
		}
		if _, ok := markedCalls[1].body[digest]; ok {
			t.Errorf("marked settle carried %q: %s", digest, markedCalls[1].raw)
		}
	}
	for _, member := range []string{"provider", "models", "service_tier"} {
		if _, ok := markedCalls[0].body[member]; !ok {
			t.Errorf("marked authorize left out %q, which routes or prices it: %s", member, markedCalls[0].raw)
		}
	}
	for _, marker := range markers {
		for _, call := range markedCalls {
			if bytes.Contains(call.raw, []byte(marker)) {
				t.Errorf("marker %q leaked to control-plane %s: %s", marker, call.path, call.raw)
			}
		}
		if strings.Contains(markedLogs, marker) {
			t.Errorf("marker %q leaked to stderr logs: %s", marker, markedLogs)
		}
	}

	// Marked contract rejection: unknown field carrying marker must not appear
	// in logs or in any control-plane validation body.
	t.Run("contract rejection logs fixed words only", func(t *testing.T) {
		isolateProviderCircuits(t)
		rejectCP := newSealedRecordingControlPlane(t, "test", "test/model", false)
		rejectExec := &batchEnclaveExecutor{registry: auth.New(nil), backend: &auctionFakeLLM{}, gateway: rejectCP.gateway()}
		badBody := []byte(`{"model":"test/model","messages":[{"role":"user","content":"hi"}],"marker_unknown_param":"marker_unknown_val"}`)
		var status int
		logs := captureStderr(t, func() {
			var err error
			status, _, _, err = rejectExec.Execute(markedCtx, lookupHash, "/v1/chat/completions", badBody, itemKey)
			if err != nil {
				t.Fatalf("Execute(marked reject): %v", err)
			}
		})
		if status != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", status)
		}
		if !strings.Contains(logs, "enclave.request_contract_rejected") || !strings.Contains(logs, "sealed=true") {
			t.Fatalf("logs = %q, want sealed=true contract rejection", logs)
		}
		if strings.Contains(logs, "marker_unknown_param") || strings.Contains(logs, "marker_unknown_val") {
			t.Fatalf("contract rejection log leaked marker: %q", logs)
		}
		allowedValidate := map[string]bool{"api_key_lookup_hash": true, "route_type": true}
		for _, call := range rejectCP.snapshot() {
			if call.path != "/internal/gateway/validate" {
				t.Fatalf("unexpected CP path during contract rejection: %s", call.path)
			}
			assertAllowedKeysOnly(t, "contract rejection validate", call.body, allowedValidate)
			if bytes.Contains(call.raw, []byte("marker_unknown_param")) || bytes.Contains(call.raw, []byte("marker_unknown_val")) {
				t.Fatalf("validate body leaked marker: %s", call.raw)
			}
		}
	})

	// Marked routing integrity failure logs fixed words only (no requested_model or err).
	t.Run("routing integrity failure logs fixed words only", func(t *testing.T) {
		isolateProviderCircuits(t)
		mismatchCP := newSealedRecordingControlPlane(t, "test", "other/model", false)
		mismatchExec := &batchEnclaveExecutor{registry: auth.New(nil), backend: &auctionFakeLLM{}, gateway: mismatchCP.gateway()}
		// The check holds an authorization to the request's model when
		// fallbacks are off; a sealed item's routing wishes are held to.
		body := []byte(`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"hi"}],"provider":{"allow_fallbacks":false,"min_privacy":"open"}}`)
		var status int
		logs := captureStderr(t, func() {
			var err error
			status, _, _, err = mismatchExec.Execute(markedCtx, lookupHash, "/v1/chat/completions", body, itemKey)
			if err != nil {
				t.Fatalf("Execute(marked mismatch): %v", err)
			}
		})
		if status != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", status)
		}
		if !strings.Contains(logs, "enclave.routing_integrity_failed") || !strings.Contains(logs, "sealed=true") {
			t.Fatalf("logs = %q, want sealed=true routing_integrity_failed", logs)
		}
		if strings.Contains(logs, "requested_model=") || strings.Contains(logs, "authorized_model=") {
			t.Fatalf("routing integrity log leaked model fields: %q", logs)
		}
	})

	// Unmarked control: same request preserves all attribution and routing fields.
	isolateProviderCircuits(t)
	unmarkedCP := newSealedRecordingControlPlane(t, "test", "test/model", true)
	unmarkedProvider := &auctionFakeLLM{inputTokens: 17, outputTokens: 19, text: "clean"}
	unmarkedExec := &batchEnclaveExecutor{registry: auth.New(nil), backend: unmarkedProvider, gateway: unmarkedCP.gateway()}

	unmarkedStatus, _, unmarkedResp, err := unmarkedExec.Execute(context.Background(), lookupHash, "/v1/chat/completions", reqBody, itemKey)
	if err != nil {
		t.Fatalf("Execute(unmarked): %v", err)
	}
	if unmarkedStatus != http.StatusOK {
		t.Fatalf("unmarked status = %d body=%s, want 200", unmarkedStatus, unmarkedResp)
	}
	unmarkedCalls := unmarkedCP.snapshot()
	if len(unmarkedCalls) != 2 {
		t.Fatalf("unmarked CP calls = %d, want 2", len(unmarkedCalls))
	}
	for _, want := range []string{
		"marker_meta_key_6d0e",
		"marker_meta_val_5e9f",
		"marker_user_4f8a",
		"marker_session_3a7b",
		"marker_trace_2b6c",
		"marker_tag_1c5d",
	} {
		if !bytes.Contains(unmarkedCalls[0].raw, []byte(want)) {
			t.Errorf("unmarked authorize body missing %q: %s", want, unmarkedCalls[0].raw)
		}
	}
	if _, ok := unmarkedCalls[0].body["service_tier"]; !ok {
		t.Errorf("unmarked authorize missing service_tier: %s", unmarkedCalls[0].raw)
	}
	if _, ok := unmarkedCalls[0].body["cache_affinity_key"]; !ok {
		t.Errorf("unmarked authorize missing cache_affinity_key: %s", unmarkedCalls[0].raw)
	}
	for _, want := range []string{"marker_user_4f8a", "marker_session_3a7b", "marker_trace_2b6c", "marker_meta_val_5e9f"} {
		if !bytes.Contains(unmarkedCalls[1].raw, []byte(want)) {
			t.Errorf("unmarked settle body missing %q: %s", want, unmarkedCalls[1].raw)
		}
	}

	// A queued settlement is frozen after the request's context has ended:
	// the authorization a sealed item was given carries the mark, through the
	// retry's compacted copy.
	t.Run("queued retry keeps the sealed mark through its authorization", func(t *testing.T) {
		retryGateway := markedCP.gateway()
		sealedAuth, err := retryGateway.AuthorizeWithRoute(markedCtx, "bearer", &types.OpenAIChatRequest{Model: "test/model", IdempotencyKey: itemKey, Provider: &types.ProviderRouting{MinPrivacy: "open"}}, "chat.completions")
		if err != nil {
			t.Fatalf("marked AuthorizeWithRoute: %v", err)
		}
		job := compactSettlementRetryJob(settlementRetryJob{
			trGateway:     retryGateway,
			authorization: sealedAuth,
			usage: trustedrouter.Usage{
				RequestID:        "chatcmpl_retry",
				InputTokens:      5,
				OutputTokens:     7,
				ElapsedSeconds:   0.2,
				RouteType:        "chat.completions",
				SelectedModel:    "test/model",
				SelectedEndpoint: "test/model@test/prepaid",
				User:             "marker_user_4f8a",
				SessionID:        "marker_session_3a7b",
				Metadata:         map[string]any{"k": "marker_meta_val_5e9f"},
				RouteFallbacks:   1,
				RouteFailures:    []string{"p:502"},
				ServiceTier:      "flex",
			},
			requestLogID:  "rlog_0123456789abcdef0123456789abcdef",
			clientContext: &types.ClientContext{V: 1, Source: "tr", SDK: "tr-go", SDKVersion: "1.0.0"},
		})
		if job.frozenErr != nil || job.frozen == nil {
			t.Fatalf("frozen retry = (%v, %v)", job.frozen, job.frozenErr)
		}
		var frozenBody map[string]any
		if err := json.Unmarshal(job.frozen.Body, &frozenBody); err != nil {
			t.Fatalf("unmarshal frozen retry: %v", err)
		}
		for _, forbidden := range []string{"client", "route_fallbacks", "route_failures", "user", "session_id", "metadata"} {
			if _, ok := frozenBody[forbidden]; ok {
				t.Errorf("sealed frozen retry kept forbidden key %q: %s", forbidden, job.frozen.Body)
			}
		}
		// The tier prices the item; it is kept as for any request.
		if frozenBody["service_tier"] != "flex" {
			t.Errorf("sealed frozen retry service_tier = %v, want flex: %s", frozenBody["service_tier"], job.frozen.Body)
		}
	})
}

// TestSealedItemResolveFailureSkipsValidation: in resolveFailure, a marked
// request makes no post-failure ValidateKeyInfo call, while an
// unmarked control does.
func TestSealedItemResolveFailureSkipsValidation(t *testing.T) {
	cp := newAuctionControlPlaneSpy(t)
	gateway := cp.gateway(false)
	markedCtx := trustedrouter.WithSealedItem(context.Background(), "batch_rf", 1)

	identity := &requestAuditIdentity{}
	identity.bindBearer(batchInternalBearer)
	identity.resolveFailure(markedCtx, gateway, batchInternalBearer, "/v1/chat/completions", http.StatusBadRequest)
	if identity.attribution != "fingerprint_only" || identity.workspaceID != "" {
		t.Fatalf("sealed failure was looked up: %#v", identity)
	}
	cp.assertZeroCalls(t)

	control := &requestAuditIdentity{}
	control.bindBearer(batchInternalBearer)
	control.resolveFailure(context.Background(), gateway, batchInternalBearer, "/v1/chat/completions", http.StatusBadRequest)
	if control.attribution != "unresolved" || cp.total.Load() == 0 {
		t.Fatalf("control: unmarked failure was not looked up: %#v calls=%d", control, cp.total.Load())
	}
}

// TestSealedItemAuthorizeCallSitesPinned: every non-test call (or method
// value) of an authorize method of trustedrouter.Client in the module is
// listed with a classification note. Adding an unlisted call fails this test.
func TestSealedItemAuthorizeCallSitesPinned(t *testing.T) {
	clientAuthorizeMethods := map[string]bool{
		"Authorize":                        true,
		"AuthorizeWithRoute":               true,
		"AuthorizeEmbeddings":              true,
		"AuthorizeEmbeddingsWithRoute":     true,
		"AuthorizeEmbeddingsWithRouteSync": true,
		"AuthorizeVideo":                   true,
		"PurchaseDesign":                   true,
		"PrepareSpendLeaseAdmission":       true,
		"ReserveSpendLeaseAdmission":       true,
	}

	want := map[string]string{
		"cmd/enclave/batch_native_authorizer.go (Authorize) AuthorizeWithRoute":               "not reachable from batch executor: provider-native batch path only (refused for sealed jobs by storageNativeAuthorizer and client route check)",
		"cmd/enclave/batch_native_authorizer.go (Authorize) AuthorizeEmbeddingsWithRoute":     "not reachable from batch executor: provider-native batch path only (refused for sealed jobs by storageNativeAuthorizer and client route check)",
		"cmd/enclave/decide.go (serveHostedDecide) AuthorizeEmbeddingsWithRoute":              "not reachable from batch executor: /v1/decide is not among the four batch endpoints (client also refuses decide route)",
		"cmd/enclave/decide.go (serveHostedDecide) AuthorizeEmbeddingsWithRouteSync":          "not reachable from batch executor: /v1/decide is not among the four batch endpoints (client also refuses decide route)",
		"cmd/enclave/designs.go (maybeServeDesign) PurchaseDesign":                            "not reachable from batch executor: /v1/designs is not among the four batch endpoints (client also refuses PurchaseDesign)",
		"cmd/enclave/embeddings.go (serveEmbeddings) AuthorizeEmbeddings":                     "carries the item's key from the executor's Idempotency-Key header",
		"cmd/enclave/fusion.go (authorizeFusionCall) AuthorizeWithRoute":                      "its callers (advisor, subagent, fusion, web search) are closed for a marked request before they run; the client also refuses their route types and every key but the item's",
		"cmd/enclave/images.go (serveImages) AuthorizeWithRoute":                              "not reachable from batch executor: /v1/images/generations is not among the four batch endpoints (client also refuses images route)",
		"cmd/enclave/main.go (serveMessages) AuthorizeWithRoute":                              "carries the item's key from the executor's Idempotency-Key header",
		"cmd/enclave/main.go (serveOneRequest) AuthorizeWithRoute":                            "carries the item's key from the executor's Idempotency-Key header",
		"cmd/enclave/main.go (serveOneRequest) PrepareSpendLeaseAdmission":                    "carries the item's key; validates sealed route/key and declines local admission for sealed items",
		"cmd/enclave/main.go (serveOneRequest) ReserveSpendLeaseAdmission":                    "not reachable for a sealed item because PrepareSpendLeaseAdmission returns nil; client also refuses",
		"cmd/enclave/partner_billing.go (authorizePartnerTopLevel) AuthorizeWithRoute":        "closed for a marked request: only reachable via maybeServeAdvisor; client also refuses partner route type",
		"cmd/enclave/polyphemus.go (preparePolyphemus) AuthorizeWithRoute":                    "closed for a marked request: serial selection is refused before preparePolyphemus; client also refuses polyphemus route type",
		"cmd/enclave/rerank.go (serveRerank) AuthorizeEmbeddingsWithRouteSync":                "not reachable from batch executor: /v1/rerank is not among the four batch endpoints (client also refuses rerank route)",
		"cmd/enclave/speech.go (serveSpeech) AuthorizeWithRoute":                              "not reachable from batch executor: /v1/audio/speech is not among the four batch endpoints (client also refuses audio.speech route)",
		"cmd/enclave/transcription.go (serveTranscription) AuthorizeWithRoute":                "not reachable from batch executor: /v1/audio/transcriptions is not among the four batch endpoints (client also refuses audio.transcriptions route)",
		"cmd/enclave/video.go (serveCreate) AuthorizeVideo":                                   "not reachable from batch executor: /v1/videos is not among the four batch endpoints (client also refuses AuthorizeVideo)",
		"cmd/enclave/web_fetch.go (serveWebFetch) AuthorizeWithRoute":                         "not reachable from batch executor: /v1/tools/fetch is not among the four batch endpoints (client also refuses tools.fetch route)",
		"internal/trustedrouter/client.go (Authorize) AuthorizeWithRoute":                     "internal client wrapper; delegates to AuthorizeWithRoute, which refuses every key but the item's for a marked request",
		"internal/trustedrouter/client.go (AuthorizeEmbeddings) AuthorizeEmbeddingsWithRoute": "internal client wrapper; delegates to authorizeEmbeddingsWithRoute, which refuses every key but the item's for a marked request",
		"internal/trustedrouter/design_jobs.go (PurchaseDesign) AuthorizeWithRoute":           "refused at entry of PurchaseDesign for a marked context; client also refuses designs route",
		"internal/trustedrouter/video_jobs.go (AuthorizeVideo) AuthorizeWithRoute":            "refused at entry of AuthorizeVideo for a marked context; client also refuses videos route",
		"internal/testutil/fundedrequest/fundedrequest.go (New) AuthorizeWithRoute":           "test support: imported only by _test.go files, never built into the gateway",
	}

	importsTrustedRouter := func(file *ast.File) bool {
		for _, imp := range file.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter" {
				return true
			}
		}
		return false
	}
	isBatchNativeAuthorizer := func(expr ast.Expr) bool {
		sel, ok := expr.(*ast.SelectorExpr)
		return ok && (sel.Sel.Name == "NativeAuthorizer" || sel.Sel.Name == "nativeAuthorizer")
	}

	found := map[string]int{}
	forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
		inClientScope := strings.HasPrefix(relative, "cmd/enclave/") ||
			strings.HasPrefix(relative, "internal/trustedrouter/") ||
			importsTrustedRouter(parsed)
		for _, declaration := range parsed.Decls {
			function := "package level"
			if decl, ok := declaration.(*ast.FuncDecl); ok {
				function = decl.Name.Name
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				sel, ok := node.(*ast.SelectorExpr)
				if !ok || !clientAuthorizeMethods[sel.Sel.Name] {
					return true
				}
				if sel.Sel.Name == "Authorize" {
					if !inClientScope || (strings.HasPrefix(relative, "internal/batch/") && isBatchNativeAuthorizer(sel.X)) {
						return true
					}
				}
				site := fmt.Sprintf("%s (%s) %s", relative, function, sel.Sel.Name)
				found[site]++
				return true
			})
		}
	})

	var unlisted []string
	for site := range found {
		if note := strings.TrimSpace(want[site]); note == "" {
			unlisted = append(unlisted, site)
		}
	}
	var stale []string
	for site := range want {
		if found[site] == 0 {
			stale = append(stale, site)
		}
	}
	sort.Strings(unlisted)
	sort.Strings(stale)
	if len(unlisted) > 0 || len(stale) > 0 {
		t.Fatalf("authorize call sites drifted:\n unlisted=%v\n stale=%v", unlisted, stale)
	}
}

// TestSealedItemMarkReferencesPinned: WithSealedItem and WithSealedItemJob
// appear outside tests only in their declarations and the batch worker's sealed run,
// SealedItem appears outside tests only in its declaration and the pinned list
// of readers, what a settlement under the mark charged is read only by the
// sealed run and the batch executor's size failure, and an item gets its privacy
// level in the handlers of the batch endpoints alone.
func TestSealedItemMarkReferencesPinned(t *testing.T) {
	const (
		sealedFile     = "internal/trustedrouter/sealed_item.go"
		rejectFile     = "internal/trustedrouter/contract_rejection.go"
		designFile     = "internal/trustedrouter/design_jobs.go"
		stageCFile     = "internal/trustedrouter/stage_c.go"
		videoFile      = "internal/trustedrouter/video_jobs.go"
		sealedRunFile  = "internal/batch/storage_sealed_run.go"
		executorFile   = "cmd/enclave/batch_executor.go"
		mainFile       = "cmd/enclave/main.go"
		auditFile      = "cmd/enclave/request_audit.go"
		settlementFile = "cmd/enclave/settlement.go"
		circuitFile    = "cmd/enclave/provider_circuit.go"
	)

	want := []auctionGrantReference{
		// WithSealedItem: declaration + the one batch worker caller.
		{name: "WithSealedItem", file: sealedFile, function: "WithSealedItem"},
		{name: "WithSealedItem", file: sealedRunFile, function: "sealedItemContext"},
		// WithSealedItemJob, which gives every attempt of the item one
		// invocation: declaration + that same caller.
		{name: "WithSealedItemJob", file: sealedFile, function: "WithSealedItemJob"},
		{name: "WithSealedItemJob", file: sealedRunFile, function: "sealedItemContext"},
		// SealedItem: declaration + every reader in trustedrouter and cmd/enclave.
		{name: "SealedItem", file: sealedFile, function: "SealedItem"},
		{name: "SealedItem", file: sealedFile, function: "validateSealedChatAuthorization"},
		{name: "SealedItem", file: sealedFile, function: "validateSealedEmbeddingsAuthorization"},
		{name: "SealedItem", file: sealedFile, function: "sealedRequest"},
		{name: "SealedItem", file: sealedFile, function: "unlessStopped"},
		{name: "SealedItem", file: sealedFile, function: "keepUsableRoutes"},
		{name: "SealedItem", file: "internal/trustedrouter/client.go", function: "CheckCredential"},
		{name: "SealedItem", file: "internal/trustedrouter/client.go", function: "FetchImage"},
		{name: "SealedItem", file: "internal/trustedrouter/spend_lease.go", function: "authorizeAtDecodeSeamWithAdmission"},
		{name: "SealedItem", file: rejectFile, function: "WithContractRejection"},
		{name: "SealedItem", file: "internal/trustedrouter/fault.go", function: "WithFault"},
		{name: "SealedItem", file: designFile, function: "PurchaseDesign"},
		{name: "SealedItem", file: "internal/trustedrouter/frozen_terminal.go", function: "PostFrozenTerminal"},
		{name: "SealedItem", file: stageCFile, function: "ReserveSpendLeaseAdmission"},
		{name: "SealedItem", file: videoFile, function: "AuthorizeVideo"},
		{name: "SealedItem", file: mainFile, function: "serveOneRequest"},
		{name: "SealedItem", file: mainFile, function: "serveResponsesNonStreaming"},
		{name: "SealedItem", file: mainFile, function: "serveMessages"},
		{name: "SealedItem", file: auditFile, function: "resolveFailure"},
		{name: "SealedItem", file: auditFile, function: "recordContractRejectionForContext"},
		{name: "SealedItem", file: settlementFile, function: "settleAndBroadcast"},
		{name: "SealedItem", file: settlementFile, function: "settleFailureText"},
		{name: "SealedItem", file: circuitFile, function: "providerRouteMemoryKey"},
		// What a settlement under the mark charged: its declaration, the
		// batch package's one reader, and that reader's two callers.
		{name: "SealedItemSettlement", file: sealedFile, function: "SealedItemSettlement"},
		{name: "SealedItemSettlement", file: sealedRunFile, function: "SealedItemSettledUsage"},
		{name: "SealedItemSettledUsage", file: sealedRunFile, function: "SealedItemSettledUsage"},
		{name: "SealedItemSettledUsage", file: sealedRunFile, function: "executeAndCheckpointSealed"},
		{name: "SealedItemSettledUsage", file: executorFile, function: "execute"},
		// SealedItemRouting, which gives an item its privacy level when its
		// request names none: its declaration and the handlers of the four batch
		// endpoints.
		{name: "SealedItemRouting", file: sealedFile, function: "SealedItemRouting"},
		{name: "SealedItemRouting", file: mainFile, function: "serveOneRequest"},
		{name: "SealedItemRouting", file: mainFile, function: "serveMessages"},
		{name: "SealedItemRouting", file: "cmd/enclave/embeddings.go", function: "serveEmbeddings"},
	}

	requireAuctionGrantReferences(t, want, "WithSealedItem", "WithSealedItemJob", "SealedItem", "SealedItemSettlement", "SealedItemSettledUsage", "SealedItemRouting")
}

// TestSealedItemTakesNoSpeculativeDecision: with speculation configured, a
// marked request is given no speculative decision before its authorization;
// its input is past the decision's bound, so a decision would be recorded as
// input_bound, as it is for the same request unmarked.
func TestSealedItemTakesNoSpeculativeDecision(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("sealed-spec-bearer")
	const itemKey = "tr-batch:batch_spec:4"
	body := []byte(`{"model":"test/model","stream":false,"messages":[{"role":"user","content":"` + strings.Repeat("x", 9000) + `"}],"max_tokens":32,"provider":{"min_privacy":"open"}}`)

	decisions := func(t *testing.T, ctx context.Context) []string {
		t.Helper()
		isolateProviderCircuits(t)
		cp := newSealedRecordingControlPlane(t, "test", "test/model", false)
		gateway := cp.gateway()
		observer := shadowcoord.New(shadowcoord.Shadow, shadowcoord.Config{}, nil)
		gateway.ConfigureSpeculation(t.Context(), observer)
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &auctionFakeLLM{inputTokens: 12, outputTokens: 15, text: "ok"}, gateway: gateway}
		status, _, respBody, err := executor.Execute(ctx, lookupHash, "/v1/chat/completions", body, itemKey)
		if err != nil || status != http.StatusOK {
			t.Fatalf("Execute = (%d, %s, %v), want 200", status, respBody, err)
		}
		var reasons []string
		for {
			select {
			case rec := <-observer.Records():
				if rec.Kind == "predecision" && rec.Decision != nil {
					reasons = append(reasons, rec.Decision.Reason)
				}
			default:
				return reasons
			}
		}
	}
	hasInputBound := func(reasons []string) bool {
		for _, reason := range reasons {
			if reason == "input_bound" {
				return true
			}
		}
		return false
	}

	if reasons := decisions(t, trustedrouter.WithSealedItem(context.Background(), "batch_spec", 4)); hasInputBound(reasons) {
		t.Fatalf("marked request was given a speculative decision: %v", reasons)
	}
	if reasons := decisions(t, context.Background()); !hasInputBound(reasons) {
		t.Fatalf("control: unmarked request was given no speculative decision: %v", reasons)
	}
}

// TestSealedItemStructuredOutputFailureLogsFixedWords: a sealed response whose
// provider text is not the JSON its format asks for is refused with a log
// line of fixed words; unmarked, the line names the model and the format.
func TestSealedItemStructuredOutputFailureLogsFixedWords(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("sealed-format-bearer")
	const itemKey = "tr-batch:batch_format:1"
	body := []byte(`{"model":"test/model","stream":false,"input":"answer in json","text":{"format":{"type":"json_object"}},"provider":{"min_privacy":"open"}}`)

	run := func(t *testing.T, ctx context.Context) string {
		t.Helper()
		isolateProviderCircuits(t)
		cp := newSealedRecordingControlPlane(t, "test", "test/model", false)
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &auctionFakeLLM{inputTokens: 12, outputTokens: 15, text: "not json"}, gateway: cp.gateway()}
		var status int
		var respBody []byte
		logs := captureStderr(t, func() {
			var err error
			status, _, respBody, err = executor.Execute(ctx, lookupHash, "/v1/responses", body, itemKey)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
		})
		if status != http.StatusBadGateway {
			t.Fatalf("status = %d body=%s, want 502", status, respBody)
		}
		return logs
	}

	marked := run(t, trustedrouter.WithSealedItem(context.Background(), "batch_format", 1))
	if !strings.Contains(marked, "enclave.responses_structured_output_failed sealed=true") ||
		strings.Contains(marked, "enclave.responses_structured_output_failed model=") {
		t.Fatalf("marked logs = %q, want the fixed sealed=true structured output line", marked)
	}
	control := run(t, context.Background())
	if !strings.Contains(control, `enclave.responses_structured_output_failed model="test/model" context="text.format"`) {
		t.Fatalf("control: unmarked logs = %q, want the line naming the model and the format", control)
	}
}

// TestSealedItemResponsesContractRejectionsLogFixedWords: a sealed responses
// item refused for a parameter, while parsing it or while converting it, is
// logged with fixed words only and calls no provider.
func TestSealedItemResponsesContractRejectionsLogFixedWords(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("sealed-reject-bearer")
	const itemKey = "tr-batch:batch_reject:6"
	markedCtx := trustedrouter.WithSealedItem(context.Background(), "batch_reject", 6)

	for _, tc := range []struct{ name, body string }{
		{"parse", `{"model":"test/model","input":"hi","marker_unknown_param":"marker_unknown_val"}`},
		{"parse of the text format", `{"model":"test/model","input":"hi","text":{"format":{"type":"json_schema","name":"marker_schema_name"}}}`},
		{"conversion", `{"model":" ","input":"marker_input_text"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newSealedRecordingControlPlane(t, "test", "test/model", false)
			provider := &auctionFakeLLM{}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway()}
			var status int
			logs := captureStderr(t, func() {
				var err error
				status, _, _, err = executor.Execute(markedCtx, lookupHash, "/v1/responses", []byte(tc.body), itemKey)
				if err != nil {
					t.Fatalf("Execute: %v", err)
				}
			})
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", status)
			}
			if !strings.Contains(logs, "enclave.request_contract_rejected") || !strings.Contains(logs, "sealed=true") {
				t.Fatalf("logs = %q, want sealed=true contract rejection", logs)
			}
			if strings.Contains(logs, "marker_") {
				t.Fatalf("contract rejection log leaked marker: %q", logs)
			}
			if calls, _, _, _ := provider.snapshot(); calls != 0 {
				t.Fatalf("provider calls = %d, want 0", calls)
			}
			allowedValidate := map[string]bool{"api_key_lookup_hash": true, "route_type": true}
			for _, call := range cp.snapshot() {
				if call.path != "/internal/gateway/validate" {
					t.Fatalf("unexpected CP path during contract rejection: %s", call.path)
				}
				assertAllowedKeysOnly(t, "contract rejection validate", call.body, allowedValidate)
			}
		})
	}
}
