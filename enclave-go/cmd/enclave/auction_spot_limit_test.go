//go:build llm_multi

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/bedrock"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// spotLimitLLM builds, for the request it is handed, the request every
// provider family would be sent, and keeps the output limit each one carries.
type spotLimitLLM struct {
	models  []string
	mu      sync.Mutex
	limits  map[string][]int64
	err     error
	success auctionFakeLLM
}

// spotWireLimitKeys are the members that carry an output limit on some wire.
var spotWireLimitKeys = []string{"max_tokens", "max_completion_tokens", "max_output_tokens", "maxOutputTokens"}

func (f *spotLimitLLM) add(family string, wire any, err error) {
	if err == nil {
		var encoded []byte
		if encoded, err = json.Marshal(wire); err == nil {
			var members map[string]any
			err = json.Unmarshal(encoded, &members)
			if config, ok := members["generationConfig"].(map[string]any); ok {
				members = config
			}
			found := 0
			for _, key := range spotWireLimitKeys {
				if limit, ok := members[key].(float64); ok {
					f.limits[family] = append(f.limits[family], int64(limit))
					found++
				}
			}
			if err == nil && found == 0 {
				err = fmt.Errorf("no output limit on the wire: %s", encoded)
			}
		}
	}
	if err != nil && f.err == nil {
		f.err = fmt.Errorf("%s: %w", family, err)
	}
}

func (f *spotLimitLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	body *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	f.mu.Lock()
	for _, model := range f.models {
		f.add("anthropic "+model, llm.BuildAnthropicRequestShape(model, req, body), nil)
	}
	f.add("bedrock", bedrock.BuildRequestShape(body), nil)
	gemini, err := llm.BuildGeminiRequestShape(ctx, req, body, "gemini-3.8-flash")
	f.add("gemini", gemini, err)
	compatible, err := llm.BuildOpenAICompatibleRequestShape(ctx, req, body, "z-ai/glm-5.2", true)
	f.add("openai-compatible", compatible, err)
	f.mu.Unlock()
	return f.success.InvokeStreaming(ctx, req, body, out, options...)
}

// spotLimits runs one request the way a spot run does, as an ordinary request
// of the batch executor, and returns the output limit of each family's wire.
func spotLimits(t *testing.T, endpoint, body string) (map[string][]int64, error) {
	t.Helper()
	isolateProviderCircuits(t)
	gateway := trustedrouter.New("https://trustedrouter.com", "internal", &http.Client{Transport: astraTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/internal/gateway/validate":
			return astraResponse(200, `{"data":{"workspace_id":"ws","key_id":"key"}}`), nil
		case "/internal/gateway/authorize":
			return astraResponse(200, `{"data":{"authorization_id":"auth-spot","workspace_id":"ws","model":"anthropic/claude-opus-5","upstream_model":"claude-opus-5","provider":"anthropic","endpoint_id":"anthropic/claude-opus-5@anthropic/prepaid","usage_type":"Credits"}}`), nil
		case "/internal/gateway/settle":
			return astraResponse(200, `{"data":{"cost_microdollars":1,"model":"anthropic/claude-opus-5"}}`), nil
		}
		return nil, fmt.Errorf("unexpected path %s", r.URL.Path)
	})})
	backend := &spotLimitLLM{
		models: []string{"claude-opus-5", "claude-fable-5", "claude-haiku-5-5", "claude-sonnet-4-6", "claude-opus-4-5", "claude-haiku-4-5"},
		limits: map[string][]int64{},
	}
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: gateway}
	status, _, answer, err := executor.Execute(t.Context(), trustedrouter.LookupHash("buyer-secret-bearer"), endpoint, []byte(body), "tr-batch:spot:0")
	if err != nil {
		t.Fatalf("Execute(%s, %s): %v", endpoint, body, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("status %d: %s", status, answer)
	}
	if backend.err != nil {
		t.Fatalf("Execute(%s, %s): %v", endpoint, body, backend.err)
	}
	return backend.limits, nil
}

var spotLimitEndpoints = []struct{ endpoint, input string }{
	{"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`},
	{"/v1/responses", `"input":"hi"`},
	{"/v1/messages", `"messages":[{"role":"user","content":"hi"}]`},
}

// createPoolBatchOfOne creates a pool batch of one request and returns the
// refusal, or nil, and how many orders were registered for it.
func createPoolBatchOfOne(t *testing.T, endpoint, minPrivacy, body string) (*batchapi.APIError, int) {
	t.Helper()
	var registered atomic.Int64
	gateway := trustedrouter.New("https://trustedrouter.com", "internal", &http.Client{Transport: astraTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/internal/gateway/validate":
			return astraResponse(200, `{"data":{"workspace_id":"ws","key_id":"key"}}`), nil
		case "/internal/gateway/auction/orders/register":
			registered.Add(1)
			var req trustedrouter.AuctionOrderRegisterRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				return nil, err
			}
			return astraResponse(200, fmt.Sprintf(`{"data":{"order_id":%q,"status":"new","workspace_id":"ws","expires_at":"2099-01-01T00:00:00Z","ceiling_price":100,"hold_microdollars":1000}}`, req.OrderID)), nil
		}
		return nil, fmt.Errorf("unexpected path %s", r.URL.Path)
	})})
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &auctionFakeLLM{}, gateway: gateway}
	service, err := batchapi.New(batchapi.Options{
		Store: newE2EMemoryStore(), Protector: e2eTagProtector{}, Keys: gateway, Executor: executor,
		Auction: &batchapi.AuctionOptions{Orders: gateway, Grants: gateway, Executor: executor, Route: trustedrouter.ConfidentialAuctionRoute},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, apiErr := service.Create(t.Context(), "buyer-key", []byte(fmt.Sprintf(
		`{"endpoint":%q,"model":"professional","pool":{"max_price":"100%%","finish_within":"60s","min_privacy":%q},"requests":[{"custom_id":"x","body":%s}]}`,
		endpoint, minPrivacy, body,
	)))
	return apiErr, int(registered.Load())
}

// A request of a pool batch that is left at the deadline runs as an ordinary
// request and is charged as one, so no provider may be sent a higher output
// limit than the request registered. Nothing raises the limit by itself, and
// every setting that raises it for some provider is refused when the batch is
// created, in a batch that can reach that provider.
func TestAuctionSpotRunKeepsTheRegisteredOutputLimit(t *testing.T) {
	raised := func(limits map[string][]int64, limit int64) []string {
		var families []string
		for family, got := range limits {
			for _, value := range got {
				if value != limit {
					families = append(families, fmt.Sprintf("%s: %d", family, value))
				}
			}
		}
		slices.Sort(families)
		return families
	}
	// What a pool request may carry besides: none of it touches the limit.
	plain := map[string][]string{
		"/v1/chat/completions": {``, `"temperature":0.5,"top_p":0.5,"top_k":5`, `"include_reasoning":true`, `"response_format":{"type":"json_object"}`,
			`"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],"tool_choice":"required"`},
		"/v1/responses": {``, `"temperature":0.5,"top_p":0.5`, `"text":{"verbosity":"high"}`,
			`"tools":[{"type":"function","name":"f","parameters":{"type":"object"}}],"tool_choice":"required"`},
		"/v1/messages": {``, `"temperature":0.5,"top_k":5`,
			`"tools":[{"name":"f","input_schema":{"type":"object"}}],"tool_choice":{"type":"any"}`},
	}
	budgets := []string{`"reasoning":{"max_tokens":8192}`, `"reasoning":{"thinking_budget":8192}`, `"reasoning":{"budget_tokens":8192}`, `"reasoning":{"effort":"high"}`, `"reasoning":{"enabled":true}`}
	thinking := map[string][]string{
		"/v1/chat/completions": append(slices.Clone(budgets), `"reasoning":true`, `"reasoning":"high"`, `"reasoning_effort":"high"`,
			`"thinking":{"type":"enabled"}`, `"thinking":{"type":"enabled","budget_tokens":8192}`, `"enable_thinking":true`,
			`"chat_template_kwargs":{"enable_thinking":true}`, `"chat_template_kwargs":{"thinking":true}`, `"output_config":{"effort":"high"}`),
		"/v1/responses": budgets,
		// The limit of a native Messages request is sent as it is, whatever
		// thinking it asks for.
		"/v1/messages": nil,
	}
	for _, ep := range spotLimitEndpoints {
		for _, field := range batchapi.AuctionOutputCapFields(ep.endpoint) {
			// 4096 is what a request without a limit is registered with.
			for _, limit := range []int64{16, 4096, 100_000} {
				for _, extra := range plain[ep.endpoint] {
					body := fmt.Sprintf(`{"model":"trustedrouter/advanced","stream":false,%s,%q:%d%s}`, ep.input, field, limit, strings.TrimSuffix(","+extra, ","))
					limits, err := spotLimits(t, ep.endpoint, body)
					if err != nil {
						t.Fatalf("%s %s: %v", ep.endpoint, body, err)
					}
					if len(limits) != 9 {
						t.Fatalf("control: limits of %d families, want 9: %v", len(limits), limits)
					}
					if got := raised(limits, limit); len(got) != 0 {
						t.Errorf("%s %s: a provider is sent another output limit than %d: %q", ep.endpoint, body, limit, got)
					}
				}
			}
		}
		for _, extra := range thinking[ep.endpoint] {
			field := batchapi.AuctionDefaultOutputCapField(ep.endpoint)
			limits, err := spotLimits(t, ep.endpoint, fmt.Sprintf(`{"model":"trustedrouter/advanced","stream":false,%s,%q:16,%s}`, ep.input, field, extra))
			if err != nil {
				t.Fatalf("%s %s: %v", ep.endpoint, extra, err)
			}
			if got := raised(limits, 16); len(got) == 0 {
				t.Errorf("control: %s %s raises no provider's output limit; is it still to be refused?", ep.endpoint, extra)
			}
			request := fmt.Sprintf(`{%s,%q:16,%s}`, ep.input, field, extra)
			key := strings.SplitN(extra, `"`, 3)[1]
			apiErr, registered := createPoolBatchOfOne(t, ep.endpoint, "open", request)
			if apiErr == nil || apiErr.Status != http.StatusBadRequest || apiErr.Code != "unsupported_parameter" || apiErr.Param != "requests[0].body."+key || registered != 0 {
				t.Errorf("%s %s in an open batch: %#v, %d orders registered, want 400 unsupported_parameter and none", ep.endpoint, request, apiErr, registered)
			}
			if apiErr, registered := createPoolBatchOfOne(t, ep.endpoint, "confidential", request); apiErr != nil || registered != 1 {
				t.Errorf("control: %s %s in a confidential batch: %#v, %d orders registered, want it created", ep.endpoint, request, apiErr, registered)
			}
		}
	}
}
