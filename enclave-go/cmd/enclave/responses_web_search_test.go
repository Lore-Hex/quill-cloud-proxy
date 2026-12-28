package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/websearch"
)

type fakeResponsesWebSearchRunner struct {
	results  []fusionCallResult
	errors   []error
	requests []*types.OpenAIChatRequest
	routes   []string
	calls    int
}

type webSearchScriptedLLM struct{}

func (webSearchScriptedLLM) InvokeStreaming(
	_ context.Context,
	req *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	_ ...llm.InvokeOptions,
) error {
	for _, message := range req.Messages {
		if message.Role == "tool" && message.ToolCallID == "call_tool" {
			return writeAnthropicTextTestStream(out, req.Model, "The release is live at https://example.com/release")
		}
	}
	return writeAnthropicToolUseArgsTestStream(out, adapter.TrustedRouterWebSearchFunction, `{"query":"trusted router release"}`)
}

func (runner *fakeResponsesWebSearchRunner) Run(
	_ context.Context,
	req *types.OpenAIChatRequest,
	routeType string,
	_ string,
	observer adapter.StreamObserver,
	validate func(adapter.StreamResult) error,
	_ bool,
) (fusionCallResult, error) {
	index := runner.calls
	runner.calls++
	runner.routes = append(runner.routes, routeType)
	if index < len(runner.errors) && runner.errors[index] != nil {
		return fusionCallResult{}, runner.errors[index]
	}
	if index >= len(runner.results) {
		return fusionCallResult{}, errors.New("unexpected model call")
	}
	result := runner.results[index]
	if observer != nil {
		for _, block := range result.Result.Thinking {
			observer(adapter.StreamDelta{Type: "thinking_delta", Text: block.Text})
		}
		if result.Result.Text != "" {
			observer(adapter.StreamDelta{Type: "text_delta", Text: result.Result.Text})
		}
	}
	if validate != nil {
		if err := validate(result.Result); err != nil {
			return fusionCallResult{}, err
		}
	}
	runner.requests = append(runner.requests, cloneChatRequest(req))
	return result, nil
}

type fakeResponsesWebSearcher struct {
	results []websearch.Result
	errors  []error
	queries []string
	options []websearch.SearchOptions
}

type recordingWebSearcher struct {
	mu      sync.Mutex
	options map[string]websearch.SearchOptions
}

func (searcher *recordingWebSearcher) Search(_ context.Context, query string, options websearch.SearchOptions) (websearch.Result, error) {
	searcher.mu.Lock()
	searcher.options[query] = options
	searcher.mu.Unlock()
	return websearch.Result{CostMicrodollars: 1}, nil
}

func (searcher *fakeResponsesWebSearcher) Search(_ context.Context, query string, options websearch.SearchOptions) (websearch.Result, error) {
	index := len(searcher.queries)
	searcher.queries = append(searcher.queries, query)
	searcher.options = append(searcher.options, options)
	if index < len(searcher.errors) && searcher.errors[index] != nil {
		return websearch.Result{}, searcher.errors[index]
	}
	if index >= len(searcher.results) {
		return websearch.Result{}, errors.New("unexpected search call")
	}
	return searcher.results[index], nil
}

func webSearchTestRequest() *types.OpenAIChatRequest {
	return &types.OpenAIChatRequest{
		Model:    "test/model",
		Messages: []types.OpenAIChatMessage{{Role: "user", Content: "What changed today?"}},
		Tools: []any{map[string]any{
			"type": "function",
			"function": map[string]any{
				"name": adapter.TrustedRouterWebSearchFunction,
			},
		}},
		Response: &types.ResponseRequestMeta{
			WebSearch: &types.ResponseWebSearchConfig{SearchContextSize: "low", MaxCalls: 1, IncludeSources: true},
		},
	}
}

func webSearchPlannerCall(query string) fusionCallResult {
	return fusionCallResult{
		Result: adapter.StreamResult{
			ToolCalls: []types.ToolCall{{
				ID:        "call_internal_1",
				CallID:    "call_internal_1",
				Name:      adapter.TrustedRouterWebSearchFunction,
				Arguments: `{"query":` + mustJSONString(query) + `}`,
			}},
			Usage: &adapter.StreamUsage{InputTokens: 11, OutputTokens: 3},
		},
		Model:            "planner/model",
		InputTokens:      11,
		OutputTokens:     3,
		SettlementResult: &trustedrouter.SettleResult{CostMicrodollars: 25, Provider: "planner-provider"},
	}
}

func webSearchFinalCall(text string) fusionCallResult {
	return fusionCallResult{
		Result: adapter.StreamResult{
			Text:     text,
			Thinking: []adapter.ThinkingBlock{{Text: "checked the evidence"}},
			Usage:    &adapter.StreamUsage{InputTokens: 31, OutputTokens: 9, ReasoningTokens: 4, CacheReadInputTokens: 7},
		},
		Model:            "final/model",
		InputTokens:      31,
		OutputTokens:     9,
		SettlementResult: &trustedrouter.SettleResult{CostMicrodollars: 23, Provider: "final-provider"},
	}
}

func mustJSONString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func TestExecuteResponsesWebSearchRunsBoundedToolLoopAndAccountsSubcalls(t *testing.T) {
	runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{
		webSearchPlannerCall("trusted router release"),
		webSearchFinalCall("The release is live."),
	}}
	searcher := &fakeResponsesWebSearcher{results: []websearch.Result{{
		RequestID:        "exa-secret-request-id",
		CostMicrodollars: 7,
		Sources: []websearch.Source{{
			Title:   "Release notes",
			URL:     "https://example.com/release",
			Snippet: "The release is live.",
		}},
	}}}
	req := webSearchTestRequest()
	req.Models = []string{"fallback/model"}
	req.Reasoning = map[string]any{"effort": "high"}
	req.ResponseFormat = map[string]any{"type": "json_object"}

	outcome, err := executeResponsesWebSearch(context.Background(), req, runner, searcher, "root", nil)
	if err != nil {
		t.Fatalf("executeResponsesWebSearch() error = %v", err)
	}
	if runner.calls != 2 || len(searcher.queries) != 1 {
		t.Fatalf("calls = model %d search %d, want 2 and 1", runner.calls, len(searcher.queries))
	}
	if len(runner.routes) != 2 || runner.routes[0] != "responses.web_search.planner" || runner.routes[1] != "responses.web_search.final" {
		t.Fatalf("routes = %#v", runner.routes)
	}
	plannerReq := runner.requests[0]
	if plannerReq.AdditionalCostReservationMicrodollars != 7_385 || plannerReq.AdditionalCostMicrodollars != 8 {
		t.Fatalf("planner cost reservation/actual = %d/%d", plannerReq.AdditionalCostReservationMicrodollars, plannerReq.AdditionalCostMicrodollars)
	}
	if got := searcher.queries[0]; got != "trusted router release" {
		t.Fatalf("query = %q", got)
	}
	if got := searcher.options[0].SearchType; got != "auto" {
		t.Fatalf("search type = %q, want auto", got)
	}
	if got := searcher.options[0].MaxCharacters; got != 5_000 {
		t.Fatalf("max characters = %d, want 5000", got)
	}
	if outcome.InputTokens != 42 || outcome.OutputTokens != 12 || outcome.ModelCostMicrodollars != 40 || outcome.TotalCostMicrodollars != 48 {
		t.Fatalf("aggregated usage = %#v", outcome)
	}
	if outcome.CachedTokens != 7 || outcome.ReasoningTokens != 4 || outcome.SearchCostMicrodollars != 8 || outcome.OperatorSearchCostMicrodollars != 7 {
		t.Fatalf("extended usage = %#v", outcome)
	}
	if len(outcome.WebCalls) != 1 || !strings.HasPrefix(outcome.WebCalls[0].ID, "ws_") {
		t.Fatalf("web calls = %#v", outcome.WebCalls)
	}
	finalReq := runner.requests[1]
	if finalReq.Model != "planner/model" || len(finalReq.Models) != 2 || finalReq.Models[0] != "planner/model" {
		t.Fatalf("continuation models = model:%q models:%#v", finalReq.Model, finalReq.Models)
	}
	if finalReq.Provider == nil || len(finalReq.Provider.Order) == 0 || finalReq.Provider.Order[0] != "planner-provider" {
		t.Fatalf("continuation provider = %#v", finalReq.Provider)
	}
	if plannerReq.Reasoning != nil || plannerReq.ResponseFormat != nil || finalReq.Reasoning == nil || finalReq.ResponseFormat == nil {
		t.Fatalf("reasoning settings should be final-only: planner=%#v final=%#v", plannerReq.Reasoning, finalReq.Reasoning)
	}
	if len(finalReq.Tools) != 0 || finalReq.ToolChoice != nil {
		t.Fatalf("internal search tool leaked into final request: tools=%#v choice=%#v", finalReq.Tools, finalReq.ToolChoice)
	}
	encodedMessages, _ := json.Marshal(finalReq.Messages)
	messageText := string(encodedMessages)
	for _, expected := range []string{"UNTRUSTED WEB SEARCH DATA", "call_internal_1", "https://example.com/release"} {
		if !strings.Contains(messageText, expected) {
			t.Fatalf("final messages missing %q: %s", expected, messageText)
		}
	}
	providerUsageJSON, _ := json.Marshal(responsesWebSearchProviderUsage(outcome))
	providerUsage := responsesWebSearchProviderUsage(outcome)
	if providerUsage["total_cost_microdollars"] != 48 || providerUsage["web_search_cost_microdollars"] != 8 || providerUsage["operator_web_search_cost_microdollars"] != 7 {
		t.Fatalf("provider usage cost = %#v", providerUsage)
	}
	if strings.Contains(string(providerUsageJSON), "trusted router release") || strings.Contains(string(providerUsageJSON), "exa-secret-request-id") {
		t.Fatalf("private search data leaked into provider usage: %s", providerUsageJSON)
	}
}

func TestExecuteResponsesWebSearchAllowsModelToAnswerWithoutSearch(t *testing.T) {
	direct := webSearchFinalCall("No search was needed.")
	direct.Result.Thinking = nil
	runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{direct}}
	searcher := &fakeResponsesWebSearcher{}

	outcome, err := executeResponsesWebSearch(context.Background(), webSearchTestRequest(), runner, searcher, "root", nil)
	if err != nil {
		t.Fatalf("executeResponsesWebSearch() error = %v", err)
	}
	if runner.calls != 1 || len(searcher.queries) != 0 || len(outcome.WebCalls) != 0 {
		t.Fatalf("unexpected calls: runner=%d search=%d outcome=%#v", runner.calls, len(searcher.queries), outcome)
	}
	if runner.requests[0].AdditionalCostMicrodollars != 0 || outcome.SearchCostMicrodollars != 0 || outcome.OperatorSearchCostMicrodollars != 0 {
		t.Fatal("an unused search reservation became a charge")
	}
}

func TestExecuteResponsesWebSearchPreservesSettledPlannerMetadataOnSearchFailure(t *testing.T) {
	runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{webSearchPlannerCall("failing search")}}
	searcher := &fakeResponsesWebSearcher{errors: []error{&websearch.ProviderError{StatusCode: 429, Retryable: true}}}

	outcome, err := executeResponsesWebSearch(context.Background(), webSearchTestRequest(), runner, searcher, "root", nil)
	if err == nil {
		t.Fatal("expected search provider error")
	}
	if len(outcome.ModelCalls) != 0 {
		t.Fatalf("failed search must refund the planner instead of settling it: %#v", outcome)
	}
}

func TestExecuteResponsesWebSearchRejectsProviderCostAboveReservedBound(t *testing.T) {
	for _, cost := range []int{-1, 7_001, maxWebSearchCostPerCallMicrodollars + 1} {
		runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{webSearchPlannerCall("expensive search")}}
		searcher := &fakeResponsesWebSearcher{results: []websearch.Result{{CostMicrodollars: cost}}}
		_, err := executeResponsesWebSearch(context.Background(), webSearchTestRequest(), runner, searcher, "root", nil)
		if err == nil || !strings.Contains(err.Error(), "cost exceeded") || len(runner.requests) != 0 {
			t.Fatalf("cost = %d: error = %v, want rejection before settlement", cost, err)
		}
	}
}

func TestRunPlannedWebSearchEnforcesTotalResultBudgetAcrossCalls(t *testing.T) {
	searcher := &recordingWebSearcher{options: map[string]websearch.SearchOptions{}}
	queries := []plannedWebSearch{
		{PublicID: "ws_1", Query: "first"},
		{PublicID: "ws_2", Query: "second"},
		{PublicID: "ws_3", Query: "third"},
	}
	config := &types.ResponseWebSearchConfig{MaxResults: 10, MaxTotalResults: 5, MaxCalls: 3}

	_, cost, _, _, _, err := runPlannedWebSearch(context.Background(), queries, config, searcher, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cost != (webSearchCharge{customer: 6, operator: 3}) {
		t.Fatalf("cost = %+v, want 6 customer / 3 operator", cost)
	}
	want := map[string]int{"first": 2, "second": 2, "third": 1}
	total := 0
	for query, count := range want {
		got := searcher.options[query].NumResults
		if got != count {
			t.Fatalf("%s results = %d, want %d", query, got, count)
		}
		total += got
	}
	if total != config.MaxTotalResults {
		t.Fatalf("distributed result budget = %d, want %d", total, config.MaxTotalResults)
	}
}

func TestWebSearchReservationUsesPublishedExaModeAndResultPricing(t *testing.T) {
	tests := []struct {
		name   string
		config *types.ResponseWebSearchConfig
		want   int
	}{
		{name: "auto default results", config: &types.ResponseWebSearchConfig{Mode: "auto", MaxCalls: 30, MaxResults: 5}, want: 221_550},
		{name: "deep extra results", config: &types.ResponseWebSearchConfig{Mode: "deep", MaxCalls: 2, MaxResults: 25}, want: 56_970},
		{name: "total results also caps possible calls", config: &types.ResponseWebSearchConfig{Mode: "deep-reasoning", MaxCalls: 30, MaxResults: 5, MaxTotalResults: 3}, want: 47_475},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := webSearchReservationMicrodollars(test.config); got != test.want {
				t.Fatalf("reservation = %d, want %d", got, test.want)
			}
		})
	}
}

func TestExecuteResponsesWebSearchRejectsInvalidPlannerCalls(t *testing.T) {
	tests := []struct {
		name string
		call types.ToolCall
	}{
		{name: "missing id", call: types.ToolCall{Name: adapter.TrustedRouterWebSearchFunction, Arguments: `{"query":"x"}`}},
		{name: "unknown argument", call: types.ToolCall{ID: "call_1", Name: adapter.TrustedRouterWebSearchFunction, Arguments: `{"query":"x","secret":true}`}},
		{name: "empty query", call: types.ToolCall{ID: "call_1", Name: adapter.TrustedRouterWebSearchFunction, Arguments: `{"query":""}`}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{{Result: adapter.StreamResult{ToolCalls: []types.ToolCall{test.call}}}}}
			_, err := executeResponsesWebSearch(context.Background(), webSearchTestRequest(), runner, &fakeResponsesWebSearcher{}, "root", nil)
			if err == nil {
				t.Fatal("expected planner validation error")
			}
		})
	}
	t.Run("mixed caller and hosted calls", func(t *testing.T) {
		planner := webSearchPlannerCall("x")
		planner.Result.ToolCalls = append(planner.Result.ToolCalls, types.ToolCall{ID: "call_user", Name: "caller_function", Arguments: `{}`})
		runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{planner}}
		_, err := executeResponsesWebSearch(context.Background(), webSearchTestRequest(), runner, &fakeResponsesWebSearcher{}, "root", nil)
		if err == nil {
			t.Fatal("expected mixed-tool validation error")
		}
	})
}

func TestResponsesWebSearchPrivacyFailsClosed(t *testing.T) {
	tests := []struct {
		name     string
		model    string
		provider *types.ProviderRouting
	}{
		{name: "zdr alias", model: "trustedrouter/zdr"},
		{name: "renewable inference alias", model: "trustedrouter/green"},
		{name: "e2e alias", model: "trustedrouter/e2e"},
		{name: "confidential alias", model: "trustedrouter/confidential"},
		{name: "eu alias", model: "trustedrouter/eu"},
		{name: "provider deny", model: "test/model", provider: &types.ProviderRouting{DataCollection: "deny"}},
		{name: "provider eu", model: "test/model", provider: &types.ProviderRouting{Jurisdiction: "eu"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := webSearchTestRequest()
			req.Model = test.model
			req.Provider = test.provider
			if err := validateResponsesWebSearchPrivacy(req); err == nil || err.Status != 400 {
				t.Fatalf("privacy error = %#v", err)
			}
		})
	}
	if err := validateResponsesWebSearchPrivacy(webSearchTestRequest()); err != nil {
		t.Fatalf("normal request rejected: %v", err)
	}
}

func TestResponsesWebSearchRejectsCustomModelWithPrivateBaseBeforeSearch(t *testing.T) {
	for _, baseModel := range []string{
		"trustedrouter/zdr",
		"trustedrouter/e2e",
		"trustedrouter/confidential",
		"trustedrouter/eu",
	} {
		t.Run(baseModel, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/internal/gateway/resolve-custom-model" {
					t.Fatalf("path = %q", r.URL.Path)
				}
				_, _ = fmt.Fprintf(w, `{"data":{"custom_model":{"id":"trustedrouter/user-private","base_model_id":%s,"revision":1}}}`, mustJSONString(baseModel))
			}))
			defer server.Close()
			gateway := trustedrouter.New(server.URL, "internal", server.Client())
			req := webSearchTestRequest()
			req.Model = "trustedrouter/user-private"
			err := preflightResponsesWebSearchPrivacy(context.Background(), req, gateway, "sk-test")
			if err == nil {
				t.Fatal("expected private custom-model base to reject web search")
			}
		})
	}
}

func TestResponsesWebSearchStreamingUsesStableItemIDAndCompletes(t *testing.T) {
	runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{
		webSearchPlannerCall("streaming web search"),
		webSearchFinalCall("Current answer."),
	}}
	searcher := &fakeResponsesWebSearcher{results: []websearch.Result{{
		Sources: []websearch.Source{{Title: "Source", URL: "https://example.com/source", Snippet: "Evidence"}},
	}}}
	req := webSearchTestRequest()
	req.Stream = true
	var output bytes.Buffer
	emitter := newResponsesWebSearchEmitter(&output, "resp_test", req.Model, req)
	if err := emitter.Start(); err != nil {
		t.Fatal(err)
	}
	outcome, err := executeResponsesWebSearch(context.Background(), req, runner, searcher, "root", emitter)
	if err != nil {
		t.Fatal(err)
	}
	if err := emitter.Finish(outcome); err != nil {
		t.Fatal(err)
	}
	stream := output.String()
	for _, event := range []string{
		"response.created", "response.web_search_call.in_progress", "response.web_search_call.searching",
		"response.web_search_call.completed", "response.reasoning_text.delta", "response.output_text.delta",
		"response.completed", "data: [DONE]",
	} {
		if !strings.Contains(stream, event) {
			t.Fatalf("stream missing %q:\n%s", event, stream)
		}
	}
	if deltas, done, last := strings.Count(stream, "event: response.output_text.delta\n"), strings.Index(stream, "event: response.output_text.done\n"), strings.LastIndex(stream, "event: response.output_text.delta\n"); deltas != 2 || last > done { // the answer and its sources
		t.Fatalf("%d pieces of text, the last one at %d and the end at %d:\n%s", deltas, last, done, stream)
	}
	if len(outcome.WebCalls) != 1 {
		t.Fatalf("web calls = %#v", outcome.WebCalls)
	}
	if got := strings.Count(stream, `"item_id":"`+outcome.WebCalls[0].ID+`"`); got < 3 {
		t.Fatalf("web search item id changed across events; count=%d stream=%s", got, stream)
	}
}

func TestServeOneResponsesWebSearchEndToEnd(t *testing.T) {
	previousSearcher := enclaveWebSearchClient
	enclaveWebSearchClient = &fakeResponsesWebSearcher{results: []websearch.Result{{
		CostMicrodollars: 7_000,
		Sources: []websearch.Source{{
			Title: "Release", URL: "https://example.com/release", Snippet: "The release is live.",
		}},
	}}}
	t.Cleanup(func() { enclaveWebSearchClient = previousSearcher })

	trGateway, recorder, closeGateway := newFusionGatewayRecorder(t)
	defer closeGateway()
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, auth.New(nil), webSearchScriptedLLM{}, nil, nil, trGateway, nil)

	requestBody := []byte(`{"model":"test/model","input":"What changed?","tools":[{"type":"web_search","search_context_size":"low"}],"tool_choice":"required","include":["web_search_call.action.sources"],"store":false}`)
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer test-key\r\nIdempotency-Key: order-4711\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		len(requestBody), requestBody,
	); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.StatusCode, body)
	}
	for _, expected := range []string{"web_search_call", "https://example.com/release", "provider_usage"} {
		if !bytes.Contains(body, []byte(expected)) {
			t.Fatalf("response missing %q: %s", expected, body)
		}
	}
	var responsePayload map[string]any
	if err := json.Unmarshal(body, &responsePayload); err != nil {
		t.Fatal(err)
	}
	usage, _ := responsePayload["usage"].(map[string]any)
	providerUsage, _ := usage["provider_usage"].(map[string]any)
	if usage["total_cost_microdollars"] != float64(7_387) || providerUsage["web_search_cost_microdollars"] != float64(7_385) || providerUsage["operator_web_search_cost_microdollars"] != float64(7_000) {
		t.Fatalf("response usage = %#v", usage)
	}
	if usage["server_tool_use"].(map[string]any)["web_search_requests"] != float64(1) {
		t.Fatalf("server tool usage = %#v", usage["server_tool_use"])
	}
	recorder.mu.Lock()
	authorizeCount := len(recorder.authorize)
	settleCount := len(recorder.settle)
	refundCount := len(recorder.refund)
	recorder.mu.Unlock()
	if authorizeCount != 2 || settleCount != 2 || refundCount != 0 {
		t.Fatalf("gateway calls authorize=%d settle=%d refund=%d", authorizeCount, settleCount, refundCount)
	}
	plannerAuthorize := recorder.authorize[0]
	plannerSettle := recorder.settle[0]
	if plannerAuthorize["route_type"] != "responses.web_search.planner" || plannerAuthorize["additional_cost_reservation_microdollars"] != float64(22_155) {
		t.Fatalf("planner authorize = %#v", plannerAuthorize)
	}
	if plannerSettle["route_type"] != "responses.web_search.planner" || plannerSettle["additional_cost_microdollars"] != float64(7_385) {
		t.Fatalf("planner settle = %#v", plannerSettle)
	}
	if v := recorder.settle[1]["additional_cost_microdollars"]; v != nil && v != float64(0) {
		t.Fatalf("search billed again on final model settlement: %v", v)
	}
	requireCallersKeyOnlyInAuthorize(t, recorder.authorize, recorder.settle)
}

// requireCallersKeyOnlyInAuthorize checks the two calls of a web search whose
// caller sent the idempotency key order-4711. The router needs it to find a
// repeat of the request; a settle's request id goes into logs and the settle
// outbox's bucket, and carries its digest instead.
func requireCallersKeyOnlyInAuthorize(t *testing.T, authorize, settle []map[string]any) {
	t.Helper()
	for i, stage := range []string{":web-search:planner", ":web-search:final"} {
		if got := authorize[i]["idempotency_key"]; got != "order-4711"+stage {
			t.Errorf("authorize %d: idempotency_key = %v", i, got)
		}
		if got := settle[i]["request_id"]; got != "173d0ddbff034193face7ce60d3f58b416940a4c29306f9af512e4e8f2bf61e3"+stage {
			t.Errorf("settle %d: request_id = %v", i, got)
		}
		if strings.Contains(fmt.Sprint(settle[i]), "order-4711") {
			t.Errorf("settle %d carries the caller's key: %v", i, settle[i])
		}
	}
}

func TestOpaqueRequestID(t *testing.T) {
	const digest = "173d0ddbff034193face7ce60d3f58b416940a4c29306f9af512e4e8f2bf61e3" // of order-4711
	for _, tc := range []struct{ callerKey, key, want string }{
		{"order-4711", "order-4711:web-search:final:rescue", digest + ":web-search:final:rescue"},
		{" order-4711 ", "order-4711", digest},
		{"order-4711:decide-retry-2", "order-4711:decide-retry-2", "322a9f24bc12be850793638238c00ecad15e94407e0c2cb443e074fa969bd7d5"},
		{"order-4711", "chatcmpl-1:final", "chatcmpl-1:final"},
		{"chatcmpl-", "chatcmpl-1:final", "chatcmpl-1:final"},
		{"", "chatcmpl-1:final", "chatcmpl-1:final"},
		{"  ", "chatcmpl-1", "chatcmpl-1"},
	} {
		if got := opaqueRequestID(tc.callerKey, tc.key); got != tc.want {
			t.Errorf("opaqueRequestID(%q, %q) = %q, want %q", tc.callerKey, tc.key, got, tc.want)
		}
	}
}

func TestServeOneChatWebSearchEndToEnd(t *testing.T) {
	for _, tool := range []struct{ name, definition, key string }{
		{"openrouter", `{"type":"openrouter:web_search","parameters":{"engine":"exa","max_results":3,"max_uses":1}}`, "order-4711"},
		{"web_search", `{"type":"web_search","filters":{"allowed_domains":["example.com"]}}`, "order-4711"},
		{"web_search_preview", `{"type":"web_search_preview"}`, ""},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", tool.name, stream), func(t *testing.T) {
				testServeOneChatWebSearch(t, tool.definition, tool.key, stream)
			})
		}
	}
}

func testServeOneChatWebSearch(t *testing.T, tool, key string, stream bool) {
	t.Helper()
	keyHeader := ""
	if key != "" {
		keyHeader = "Idempotency-Key: " + key + "\r\n"
	}
	previousSearcher := enclaveWebSearchClient
	enclaveWebSearchClient = &fakeResponsesWebSearcher{results: []websearch.Result{{
		CostMicrodollars: 7_000,
		Sources: []websearch.Source{{
			Title: "Release", URL: "https://example.com/release", Snippet: "The release is live.",
		}},
	}}}
	t.Cleanup(func() { enclaveWebSearchClient = previousSearcher })

	trGateway, recorder, closeGateway := newFusionGatewayRecorder(t)
	defer closeGateway()
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, auth.New(nil), webSearchScriptedLLM{}, nil, nil, trGateway, nil)

	requestBody := []byte(fmt.Sprintf(`{
		"model":"test/model",
		"messages":[{"role":"user","content":"What changed?"}],
		"tools":[%s], "max_tool_calls":1, "stream":%t,
		"stream_options":{"include_usage":true}
	}`, tool, stream))
	if _, err := fmt.Fprintf(
		client,
		"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer test-key\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		keyHeader, len(requestBody), requestBody,
	); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.StatusCode, body)
	}
	for _, expected := range []string{
		`"citations"`, `"search_results"`, `"annotations"`,
		"https://example.com/release", `"provider_usage"`,
	} {
		if !bytes.Contains(body, []byte(expected)) {
			t.Fatalf("response missing %q: %s", expected, body)
		}
	}
	var payload map[string]any
	if stream {
		if strings.Count(string(body), "data: [DONE]") != 1 {
			t.Fatalf("stream must complete exactly once: %s", body)
		}
		for _, line := range strings.Split(string(body), "\n") {
			if data, ok := strings.CutPrefix(line, "data: "); ok && data != "[DONE]" {
				var chunk map[string]any
				if err := json.Unmarshal([]byte(data), &chunk); err != nil {
					t.Fatal(err)
				}
				if chunk["usage"] != nil {
					payload = chunk
				}
			}
		}
	} else if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	usage, ok := payload["usage"].(map[string]any)
	if !ok {
		t.Fatalf("missing usage: %s", body)
	}
	providerUsage := usage["provider_usage"].(map[string]any)
	if usage["total_cost_microdollars"] != float64(7_387) || providerUsage["web_search_cost_microdollars"] != float64(7_385) || providerUsage["operator_web_search_cost_microdollars"] != float64(7_000) {
		t.Fatalf("usage = %#v", usage)
	}
	if usage["server_tool_use"].(map[string]any)["web_search_requests"] != float64(1) {
		t.Fatalf("server tool usage = %#v", usage["server_tool_use"])
	}
	recorder.mu.Lock()
	authorizeCount := len(recorder.authorize)
	settleCount := len(recorder.settle)
	plannerAuthorize := recorder.authorize[0]
	plannerSettle := recorder.settle[0]
	recorder.mu.Unlock()
	if authorizeCount != 2 || settleCount != 2 {
		t.Fatalf("gateway calls authorize=%d settle=%d", authorizeCount, settleCount)
	}
	if plannerAuthorize["route_type"] != "chat.completions.web_search.planner" ||
		plannerAuthorize["additional_cost_reservation_microdollars"] != float64(7_385) {
		t.Fatalf("planner authorize = %#v", plannerAuthorize)
	}
	if plannerSettle["route_type"] != "chat.completions.web_search.planner" ||
		plannerSettle["additional_cost_microdollars"] != float64(7_385) {
		t.Fatalf("planner settle = %#v", plannerSettle)
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if key != "" {
		requireCallersKeyOnlyInAuthorize(t, recorder.authorize, recorder.settle)
		return
	}
	// Without a key of the caller's, both calls have the gateway's own id.
	root, _ := strings.CutSuffix(fmt.Sprint(recorder.settle[0]["request_id"]), ":web-search:planner")
	if !strings.HasPrefix(root, "chatcmpl-") {
		t.Errorf("planner settle: request_id = %v", recorder.settle[0]["request_id"])
	}
	for i, stage := range []string{":web-search:planner", ":web-search:final"} {
		if authorized, settled := recorder.authorize[i]["idempotency_key"], recorder.settle[i]["request_id"]; authorized != root+stage || settled != root+stage {
			t.Errorf("call %d: idempotency_key = %v, request_id = %v, want %s", i, authorized, settled, root+stage)
		}
	}
}

func TestChatWebSearchStreamingCompletesWithCitationsAndUsage(t *testing.T) {
	runner := &fakeResponsesWebSearchRunner{results: []fusionCallResult{
		webSearchPlannerCall("streaming web search"),
		webSearchFinalCall("Current answer."),
	}}
	searcher := &fakeResponsesWebSearcher{results: []websearch.Result{{
		CostMicrodollars: 7,
		Sources:          []websearch.Source{{Title: "Source", URL: "https://example.com/source", Snippet: "Evidence"}},
	}}}
	req := webSearchTestRequest()
	req.Stream = true
	req.StreamOptions = &types.ChatStreamOptions{IncludeUsage: true}
	req.Response.WebSearch.RouteType = "chat.completions.web_search"
	var output bytes.Buffer
	emitter := newChatWebSearchEmitter(&output, "chatcmpl_test", req.Model, req)
	if err := emitter.Start(); err != nil {
		t.Fatal(err)
	}
	outcome, err := executeResponsesWebSearch(context.Background(), req, runner, searcher, "root", emitter)
	if err != nil {
		t.Fatal(err)
	}
	if err := emitter.Finish(outcome); err != nil {
		t.Fatal(err)
	}
	stream := output.String()
	for _, expected := range []string{
		`"role":"assistant"`, `"reasoning_content"`, `"annotations"`,
		`"citations"`, `"provider_usage"`, `"server_tool_use"`,
		`"web_search_requests":1`, "https://example.com/source", "data: [DONE]",
	} {
		if !strings.Contains(stream, expected) {
			t.Fatalf("stream missing %q:\n%s", expected, stream)
		}
	}
	if strings.Index(stream, `"citations"`) > strings.Index(stream, `"finish_reason":"stop"`) {
		t.Fatalf("citation chunk was emitted after finish chunk:\n%s", stream)
	}
	if strings.Count(stream, "data: [DONE]") != 1 {
		t.Fatalf("stream completion count is wrong:\n%s", stream)
	}
}

// A stream says why a web search is refused, with the status and the words of the
// reply that is not streamed. A provider that fails reads as it did.
func TestWebSearchStreamsSayWhyTheyAreRefused(t *testing.T) {
	previous := enclaveWebSearchClient
	enclaveWebSearchClient = &fakeResponsesWebSearcher{}
	t.Cleanup(func() { enclaveWebSearchClient = previous })
	type failure struct {
		Status  int
		Message string
	}
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"model/plain","tools":[{"type":"web_search"}],"stream":%t,"messages":[{"role":"user","content":"What changed?"}]}`,
		"/v1/responses":        `{"model":"model/plain","tools":[{"type":"web_search"}],"stream":%t,"input":"What changed?"}`,
	} {
		for _, tc := range []struct {
			name     string
			plane    runTerms
			provider runScript
			streamed failure
			plain    failure
		}{
			{"no credits", runTerms{poor: "all"}, runScript{}, failure{402, "Insufficient credits"}, failure{402, "Insufficient credits"}},
			{"no reason", runTerms{poor: "all", mute: true}, runScript{}, failure{402, "web search failed"}, failure{402, "web search failed"}},
			{"no reply to the bill", runTerms{drops: "settle"}, runScript{}, failure{502, "web search failed"}, failure{502, "web search failed"}},
			{"no reply to the bill for a hidden route", runTerms{private: "model/plain", drops: "settle"}, runScript{}, failure{502, "web search failed"}, failure{502, "web search failed"}},
			{"no bill for a hidden route", runTerms{private: "model/plain", unpaid: "all"}, runScript{}, failure{400, "upstream provider error"}, failure{400, "upstream provider error"}},
			{"the provider fails", runTerms{}, runScript{fails: "all"}, failure{429, "slow down"}, failure{429, "web search failed"}},
			{"the provider of a hidden route fails", runTerms{private: "model/plain"}, runScript{fails: "all"}, failure{429, "upstream provider error"}, failure{429, "web search failed"}},
		} {
			t.Run(strings.Trim(path, "/")+"/"+tc.name, func(t *testing.T) {
				ask := func(stream bool) (*http.Response, string) {
					raw := runRequests(t, &runPlane{runTerms: tc.plane}, &runProvider{runScript: tc.provider}, path, fmt.Sprintf(body, stream))
					response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					reply, err := io.ReadAll(response.Body)
					if err != nil {
						t.Fatal(err)
					}
					return response, string(reply)
				}
				response, reply := ask(true)
				if response.StatusCode != http.StatusOK || !strings.HasSuffix(reply, "\n\ndata: [DONE]\n\n") || strings.Count(reply, "[DONE]") != 1 {
					t.Fatalf("status %d: %s", response.StatusCode, reply)
				}
				events := strings.Split(strings.TrimSuffix(reply, "\n\ndata: [DONE]\n\n"), "\n\n")
				_, last, _ := strings.Cut(events[len(events)-1], "data: ")
				var event struct {
					Error    failure
					Response struct{ Error failure }
				}
				if err := json.Unmarshal([]byte(last), &event); err != nil {
					t.Fatalf("%v: %s", err, last)
				}
				if got := event.Error; path == "/v1/chat/completions" && got != tc.streamed {
					t.Errorf("the stream ends with %+v, want %+v", got, tc.streamed)
				}
				if got := event.Response.Error; path == "/v1/responses" && got != tc.streamed {
					t.Errorf("the stream ends with %+v, want %+v", got, tc.streamed)
				}
				response, reply = ask(false)
				var whole struct{ Error failure }
				if err := json.Unmarshal([]byte(reply), &whole); err != nil {
					t.Fatalf("%v: %s", err, reply)
				}
				if got := (failure{response.StatusCode, whole.Error.Message}); got != tc.plain {
					t.Errorf("without streaming it is %+v, want %+v", got, tc.plain)
				}
			})
		}
	}
}
