package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/websearch"
)

// A private-proxy model serving one step of an orchestration. The gateway
// routes it to an internal backing model, provider and endpoint; none of the
// three may reach the client when the step's authorization hides them. The
// backing model is a GLM-5.2, so synth-code arms its overthinking rescue.
const (
	hiddenOrchModel    = "private/orchestration-proxy"
	hiddenOrchBacking  = "upstream/glm-5.2-orchestration-backing-2099"
	hiddenOrchProvider = "orchestration-hidden-provider"
	hiddenOrchEndpoint = "orchestration-hidden-endpoint-7f3a"
	hiddenOrchAnswer   = "hidden step answer"
)

var hiddenOrchForbidden = []string{hiddenOrchBacking, hiddenOrchProvider, hiddenOrchEndpoint}

type hiddenOrchGateway struct {
	mu        sync.Mutex
	authorize []map[string]any
	settle    []map[string]any
	// dropSettle fails the hidden step's settlement by closing the connection.
	dropSettle bool
	// dropped counts the settles that it closed the connection on, by
	// authorization.
	dropped map[string]int
	// byokMissingKey makes the hidden route a BYOK route with no key, so its
	// setup fails after authorization with an error naming its endpoint.
	byokMissingKey bool
	// bare hides the route without a public name of its own: no
	// response_model and no requested_model.
	bare bool
	// refuse is the type of the refusal that a request for the backing model
	// gets. It names the route, as does that of the settlement of a call to
	// that model with refuseSettle.
	refuse       string
	refuseSettle bool
}

// newHiddenOrchGateway authorizes hiddenOrchModel onto the internal route.
// With hide it marks that route hidden, as the control plane does for a
// private proxy; without, the same route is returned public, so the internal
// names show up and the test's forbidden-string checks are proven able to
// fail. A web-search continuation or overthinking rescue authorizes the
// backing model itself: that reaches the same internal route but, as a direct
// request for that model, is never hidden.
func newHiddenOrchGateway(t *testing.T, hide bool) (*trustedrouter.Client, *hiddenOrchGateway, func()) {
	t.Helper()
	recorder := &hiddenOrchGateway{dropped: map[string]int{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			model, _ := payload["model"].(string)
			recorder.mu.Lock()
			recorder.authorize = append(recorder.authorize, payload)
			authID := len(recorder.authorize)
			refuse := recorder.refuse
			recorder.mu.Unlock()
			if refuse != "" && model == hiddenOrchBacking {
				refuseHiddenOrch(w, refuse)
				return
			}
			data := map[string]any{
				"authorization_id":       fmt.Sprintf("auth_hidden_orch_%d", authID),
				"workspace_id":           "ws_1",
				"api_key_hash":           "key_1",
				"model":                  model,
				"requested_model":        model,
				"endpoint_id":            model + "@public-provider/prepaid",
				"provider":               "public-provider",
				"usage_type":             "Credits",
				"limit_usage_type":       "Credits",
				"route_candidates":       []any{},
				"broadcast_destinations": []any{},
				"additional_cost_reservation_microdollars": payload["additional_cost_reservation_microdollars"],
			}
			if model == hiddenOrchModel || model == hiddenOrchBacking {
				data["model"], data["endpoint_id"], data["provider"] = hiddenOrchBacking, hiddenOrchEndpoint, hiddenOrchProvider
			}
			if model == hiddenOrchModel {
				recorder.mu.Lock()
				byok, bare := recorder.byokMissingKey, recorder.bare
				recorder.mu.Unlock()
				if hide {
					data["hide_public_metadata"] = true
					if bare {
						delete(data, "requested_model")
					} else {
						data["response_model"] = hiddenOrchModel
					}
				}
				if byok {
					data["usage_type"] = "BYOK"
					data["byok_encrypted_secret"] = map[string]any{"algorithm": "TR-BYOK-ENVELOPE-AES-256-GCM-V2"}
					data["endpoint_id"] = hiddenOrchBacking + "@" + hiddenOrchProvider + "/" + hiddenOrchEndpoint
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
		case "/internal/gateway/settle":
			model, _ := payload["selected_model"].(string)
			recorder.mu.Lock()
			recorder.settle = append(recorder.settle, payload)
			settleID := len(recorder.settle)
			drop := recorder.dropSettle && model == hiddenOrchBacking
			refuse := recorder.refuseSettle && model == hiddenOrchBacking
			if drop {
				id, _ := payload["authorization_id"].(string)
				recorder.dropped[id]++
			}
			recorder.mu.Unlock()
			if drop {
				if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = conn.Close()
				}
				return
			}
			if refuse {
				refuseHiddenOrch(w, "forbidden")
				return
			}
			provider := "public-provider"
			if model == hiddenOrchBacking {
				provider = hiddenOrchProvider
			}
			cost := 1
			if additional, ok := payload["additional_cost_microdollars"].(float64); ok {
				cost += int(additional)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"settled": true, "generation_id": fmt.Sprintf("gen_hidden_orch_%d", settleID),
				"cost_microdollars": cost, "model": model, "provider": provider,
			}})
		case "/internal/gateway/refund":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"refunded": true}})
		case "/internal/gateway/validate":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"workspace_id": "ws_1", "api_key_hash": "key_1"}})
		default:
			http.NotFound(w, r)
		}
	}))
	return trustedrouter.New(server.URL, "internal-token", routerPaths(t, server.Client())), recorder, server.Close
}

// refuseHiddenOrch refuses what is asked for the backing model, and names its route.
func refuseHiddenOrch(w http.ResponseWriter, kind string) {
	status := http.StatusForbidden
	if kind == "idempotency_replay" {
		status = http.StatusConflict
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": kind,
		"message": fmt.Sprintf("%s is not open on %s of %s", hiddenOrchBacking, hiddenOrchEndpoint, hiddenOrchProvider)}})
}

// normalizedSettles drops per-run values (IDs, timing) and sorts, so two runs
// that differ only in visibility compare equal byte for byte.
func (g *hiddenOrchGateway) normalizedSettles(t *testing.T) []string {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, 0, len(g.settle))
	for _, payload := range g.settle {
		clone := map[string]any{}
		for key, value := range payload {
			switch key {
			case "request_id", "gateway_request_id", "authorization_id", "elapsed_seconds", "first_token_seconds", "idempotency_key":
				continue
			}
			clone[key] = value
		}
		encoded, err := json.Marshal(clone)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(encoded))
	}
	sort.Strings(out)
	return out
}

// hiddenOrchFailure is a provider failure that names the route that served
// it. "body" is an HTTP error whose provider body names it, as upstream error
// replies often do; "transport" (and "partial", after some output) is a
// connection failure whose text names it.
func hiddenOrchFailure(kind string) error {
	identity := fmt.Sprintf("%s endpoint %s could not serve %s", hiddenOrchProvider, hiddenOrchEndpoint, hiddenOrchBacking)
	switch kind {
	case "transport":
		return fmt.Errorf("dial upstream: connection reset: %s", identity)
	case "maple":
		// Classified maple_response_invalid, a class that names its provider.
		return fmt.Errorf("llm/maple: encrypted response incomplete or invalid: %s", identity)
	}
	body, _ := json.Marshal(map[string]any{"error": map[string]any{"type": "api_error", "message": identity}})
	return &upstreamerror.Error{Status: 502, Body: string(body)}
}

type hiddenOrchLLM struct {
	*fusionEchoLLM
	// fail maps a backing model to the hiddenOrchFailure kind its final (or
	// only) call fails with.
	fail map[string]string
	// webSearch plans one search, then answers once the result is in.
	webSearch bool
	// subagentController delegates one task, then answers once it returns.
	subagentController string
	// noUsage strips provider usage from every reply, so settlement estimates
	// tokens from the prompt and any prompt change shows up in settle bodies.
	noUsage bool
	// failRescue fails an overthinking rescue with an error naming the route.
	failRescue bool

	promptMu sync.Mutex
	// prompts is every request's model and full message list, as sent.
	prompts []string
}

// usageStrippingWriter drops "usage" objects from each Anthropic stream chunk.
type usageStrippingWriter struct{ out io.Writer }

var hiddenOrchUsageField = regexp.MustCompile(`,"usage":\{[^{}]*\}`)

func (w usageStrippingWriter) Write(p []byte) (int, error) {
	if _, err := w.out.Write(hiddenOrchUsageField.ReplaceAll(p, nil)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (l *hiddenOrchLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, anthropicReq *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if encoded, err := json.Marshal(map[string]any{"model": req.Model, "messages": req.Messages, "tools": req.Tools}); err == nil {
		l.promptMu.Lock()
		l.prompts = append(l.prompts, string(encoded))
		l.promptMu.Unlock()
	}
	if l.noUsage {
		out = usageStrippingWriter{out: out}
	}
	hasToolResult := false
	for _, message := range req.Messages {
		hasToolResult = hasToolResult || message.Role == "tool"
	}
	final := !l.webSearch || hasToolResult
	if l.failRescue && strings.Contains(lastChatMessageText(req.Messages), fusionOverthinkingRescueInstruction) {
		return hiddenOrchFailure("transport")
	}
	if kind := l.fail[req.Model]; final && kind != "" {
		if kind == "partial" {
			// Metered output, then a failure: the step is billed.
			if _, err := fmt.Fprintf(out, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_partial\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"msg-model\",\"stop_reason\":null,\"usage\":{\"input_tokens\":3,\"output_tokens\":0}}}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n"); err != nil {
				return err
			}
			kind = "transport"
		}
		return hiddenOrchFailure(kind)
	}
	if req.Model == l.subagentController && l.subagentController != "" {
		l.fusionEchoLLM.mu.Lock()
		l.fusionEchoLLM.calls = append(l.fusionEchoLLM.calls, fusionEchoCall{Model: req.Model, LastMessage: lastChatMessageText(req.Messages), SystemMessage: firstSystemMessageText(req.Messages)})
		l.fusionEchoLLM.mu.Unlock()
		if hasToolResult {
			return writeAnthropicTextTestStream(out, "msg-model", "final after subagent")
		}
		return writeAnthropicToolUseArgsTestStream(out, subagentPrivateToolName, `{"task_name":"risk","task_description":"Summarize the risk."}`)
	}
	if l.webSearch {
		if !final {
			return writeAnthropicToolUseArgsTestStream(out, adapter.TrustedRouterWebSearchFunction, `{"query":"trusted router release"}`)
		}
		return writeHiddenOrchTierStream(out, "msg-model", "The release is live at https://example.com/release")
	}
	return l.fusionEchoLLM.InvokeStreaming(ctx, req, anthropicReq, out, options...)
}

func newHiddenOrchLLM(fail map[string]string) *hiddenOrchLLM {
	return &hiddenOrchLLM{
		fusionEchoLLM: &fusionEchoLLM{textByModel: map[string]string{
			hiddenOrchBacking: hiddenOrchAnswer,
			"model/selector":  `{"selected_index":2,"rationale":"hidden member answered"}`,
			"model/mapper":    `{"parts":[{"title":"Part A","prompt":"answer part A"},{"title":"Part B","prompt":"answer part B"}]}`,
			// model/refuser declines, so an advisor fallback recorded as an
			// attempt still leaves the run failed.
			"model/refuser": "I can't help with that.",
		}},
		fail: fail,
	}
}

// serveHiddenOrchHTTP sends one request through serveOne and returns the
// decoded HTTP body.
func serveHiddenOrchHTTP(t *testing.T, gateway *trustedrouter.Client, provider llm.Client, path, body string) (int, []byte) {
	t.Helper()
	server, client := net.Pipe()
	defer client.Close()
	go serveOne(context.Background(), server, auth.New(nil), provider, nil, nil, gateway, nil)
	if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body); err != nil {
		t.Fatal(err)
	}
	return readHiddenOrchResponse(t, bufio.NewReader(client))
}

func readHiddenOrchResponse(t *testing.T, reader *bufio.Reader) (int, []byte) {
	t.Helper()
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, body
}

// serveHiddenOrchDirect runs an orchestration entry point that writes the
// whole HTTP response to a buffer.
func serveHiddenOrchDirect(t *testing.T, run func(io.Writer) error) (int, []byte) {
	t.Helper()
	var out bytes.Buffer
	if err := run(&out); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return readHiddenOrchResponse(t, bufio.NewReader(&out))
}

type hiddenOrchCase struct {
	name string
	fail map[string]string
	// webSearch selects the scripted search loop and a fake search engine.
	webSearch bool
	// subagentController is the subagent controller model to script.
	subagentController string
	// dropSettle is how many hidden steps lose their settlement; the enclave
	// then retries it in the background, so settle bodies are not compared.
	dropSettle int
	serve      func(t *testing.T, gateway *trustedrouter.Client, provider llm.Client) (int, []byte)
	// publicMember is published unchanged next to the hidden step.
	publicMember string
	// failed runs end in a provider error rather than an answer.
	failed bool
	// promptOnly failures are never published: they reach only a later
	// model's prompt, which hiding leaves unchanged so settlement is too.
	promptOnly bool
	// byokMissingKey fails the hidden step's route setup.
	byokMissingKey bool
	// bare hides the step's route without a public name of its own.
	bare bool
	// overthink makes the hidden step overthink, so it is rescued;
	// failRescue then fails the rescue.
	overthink, failRescue bool
	// refuse refuses the call that continues a hidden step (a rescue, the
	// answer after a web search) with an error of this type; refuseSettle
	// refuses the settlement of the hidden steps, which the enclave then
	// tries again in the background.
	refuse       string
	refuseSettle bool
	// publicClass is an error class that names the provider: published on
	// the public run, never on the hidden one.
	publicClass string
	// tier: the reply publishes the provider's service tier, which names it.
	tier bool
}

func chatOrchestrationBody(model, tool string, params string, stream bool) string {
	return fmt.Sprintf(`{"model":%q,"stream":%t,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"compare options"}],"tools":[{"type":%q,"parameters":%s}],"max_tokens":64}`, model, stream, tool, params)
}

func hiddenOrchCases() []hiddenOrchCase {
	httpCase := func(path, body string) func(*testing.T, *trustedrouter.Client, llm.Client) (int, []byte) {
		return func(t *testing.T, gateway *trustedrouter.Client, provider llm.Client) (int, []byte) {
			return serveHiddenOrchHTTP(t, gateway, provider, path, body)
		}
	}
	// A caller model that is not an orchestration model gets the selected
	// step's model as the response model.
	const caller = "model/caller"
	selectorParams := `{"analysis_models":["model/b",` + fmt.Sprintf("%q", hiddenOrchModel) + `],"selector_models":["model/selector"],"max_completion_tokens":64}`
	selector := chatOrchestrationBody(trustedRouterSelectorModel, "trustedrouter:selector", selectorParams, false)
	synthParams := `{"analysis_models":[` + fmt.Sprintf("%q", hiddenOrchModel) + `,"model/b"],"judge_models":["model/judge"],"final_models":[` + fmt.Sprintf("%q", hiddenOrchModel) + `],"max_completion_tokens":64}`
	mapReduceParams := `{"mapper_models":["model/mapper"],"parallel_models":[` + fmt.Sprintf("%q", hiddenOrchModel) + `],"reducer_models":[` + fmt.Sprintf("%q", hiddenOrchModel) + `],"max_parts":2,"max_completion_tokens":64}`
	mapReduce := chatOrchestrationBody(trustedRouterMapReduceModel, "trustedrouter:mapreduce", mapReduceParams, false)
	firstSuccess := `{"analysis_models":[` + fmt.Sprintf("%q", hiddenOrchModel) + `,"model/b"],"selection_strategy":"first_success","max_completion_tokens":64}`
	panelFails := `{"analysis_models":[` + fmt.Sprintf("%q", hiddenOrchModel) + `,"model/b"],"judge_models":["model/judge"],"final_models":["model/b"],"max_completion_tokens":64}`
	judgeFails := `{"analysis_models":["model/b"],"judge_models":[` + fmt.Sprintf("%q", hiddenOrchModel) + `],"final_models":["model/b"],"max_completion_tokens":64}`
	chatSearch := func(stream bool) string {
		return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"What changed?"}],"tools":[{"type":"web_search"}],"max_tool_calls":1,"stream":%t,"stream_options":{"include_usage":true}}`, hiddenOrchModel, stream)
	}
	responsesSearch := func(stream bool) string {
		return fmt.Sprintf(`{"model":%q,"input":"What changed?","tools":[{"type":"web_search","search_context_size":"low"}],"tool_choice":"required","store":false,"stream":%t}`, hiddenOrchModel, stream)
	}
	responsesSynthCode := func(stream bool) string {
		return fmt.Sprintf(`{"model":%q,"input":"compare options","plugins":[{"id":"synth",%s],"stream":%t}`, trustedRouterSynthCodeModel, synthParams[1:], stream)
	}
	advisorWith := func(stream bool, worker, adviser string, autoAdvice bool) func(*testing.T, *trustedrouter.Client, llm.Client) (int, []byte) {
		return func(t *testing.T, gateway *trustedrouter.Client, provider llm.Client) (int, []byte) {
			req := &types.OpenAIChatRequest{
				Model:    caller,
				Stream:   stream,
				Messages: []types.OpenAIChatMessage{{Role: "user", Content: "review this"}},
				Tools: []any{map[string]any{"type": trustedRouterAdvisorTool, "parameters": map[string]any{
					"worker_models": []any{worker}, "advisor_models": []any{adviser}, "auto_initial_advice": autoAdvice,
				}}},
			}
			return serveHiddenOrchDirect(t, func(w io.Writer) error {
				_, err := maybeServeAdvisor(context.Background(), w, provider, req, gateway, nil, "bearer", nil, "log_hidden_advisor")
				return err
			})
		}
	}
	advisor := func(stream bool) func(*testing.T, *trustedrouter.Client, llm.Client) (int, []byte) {
		return advisorWith(stream, hiddenOrchModel, "model/b", false)
	}
	subagentWith := func(stream bool, controller, worker string) func(*testing.T, *trustedrouter.Client, llm.Client) (int, []byte) {
		return func(t *testing.T, gateway *trustedrouter.Client, provider llm.Client) (int, []byte) {
			req := &types.OpenAIChatRequest{
				Model:    controller,
				Stream:   stream,
				Messages: []types.OpenAIChatMessage{{Role: "user", Content: "check the risk"}},
				Tools: []any{map[string]any{"type": openRouterSubagentTool, "parameters": map[string]any{
					"model": worker, "max_tool_calls": 1, "max_completion_tokens": 64,
				}}},
			}
			return serveHiddenOrchDirect(t, func(w io.Writer) error {
				_, err := maybeServeSubagent(context.Background(), w, provider, req, gateway, nil, "bearer", nil, "log_hidden_subagent")
				return err
			})
		}
	}
	subagent := func(stream bool) func(*testing.T, *trustedrouter.Client, llm.Client) (int, []byte) {
		return subagentWith(stream, hiddenOrchModel, "model/b")
	}

	cases := []hiddenOrchCase{
		{name: "selector/json", serve: httpCase("/v1/chat/completions", selector), publicMember: "model/b@public-provider/prepaid"},
		{name: "selector/caller-json", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(caller, "trustedrouter:selector", selectorParams, false)), publicMember: "model/b@public-provider/prepaid"},
		{name: "selector/caller-stream", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(caller, "trustedrouter:selector", selectorParams, true)), publicMember: "model/b@public-provider/prepaid"},
		{name: "synth/caller-json", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(caller, "trustedrouter:synth", synthParams, false)), publicMember: "model/b@public-provider/prepaid"},
		{name: "synth/caller-first-success-json", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(caller, "trustedrouter:synth", firstSuccess, false)), publicMember: "model/b@public-provider/prepaid"},
		{name: "mapreduce/caller-json", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(caller, "trustedrouter:mapreduce", mapReduceParams, false)), publicMember: "model/mapper@public-provider/prepaid"},
		{name: "mapreduce/caller-stream", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(caller, "trustedrouter:mapreduce", mapReduceParams, true)), publicMember: "model/mapper@public-provider/prepaid"},
		{name: "synth/json", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthModel, "trustedrouter:synth", synthParams, false)), publicMember: "model/b@public-provider/prepaid"},
		{name: "synth/stream", serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthModel, "trustedrouter:synth", synthParams, true)), publicMember: "model/b@public-provider/prepaid"},
		{name: "mapreduce/json", serve: httpCase("/v1/chat/completions", mapReduce), publicMember: "model/mapper@public-provider/prepaid"},
		{name: "advisor/json", serve: advisor(false)},
		{name: "advisor/stream", serve: advisor(true)},
		{name: "subagent/json", serve: subagent(false)},
		{name: "subagent/stream", serve: subagent(true)},
		{name: "chat-web-search/json", webSearch: true, serve: httpCase("/v1/chat/completions", chatSearch(false)), tier: true},
		{name: "chat-web-search/stream", webSearch: true, serve: httpCase("/v1/chat/completions", chatSearch(true))},
		{name: "responses-web-search/json", webSearch: true, serve: httpCase("/v1/responses", responsesSearch(false))},
		{name: "responses-web-search/stream", webSearch: true, serve: httpCase("/v1/responses", responsesSearch(true))},
		// Provider failures that name the route.
		{name: "selector/panel-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: httpCase("/v1/chat/completions", selector), failed: true, promptOnly: true},
		{name: "synth/stream-final-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthModel, "trustedrouter:synth", `{"analysis_models":["model/b"],"judge_models":["model/judge"],"final_models":[`+fmt.Sprintf("%q", hiddenOrchModel)+`],"max_completion_tokens":64}`, true)), failed: true},
		{name: "advisor/stream-worker-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: advisor(true), failed: true},
		{name: "advisor/stream-adviser-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: advisorWith(true, "model/b", hiddenOrchModel, true)},
		{name: "advisor/stream-worker-settle-failure", fail: map[string]string{hiddenOrchBacking: "partial"}, dropSettle: 1, serve: advisor(true), failed: true},
		{name: "advisor/stream-worker-settle-failure-after-refusal", fail: map[string]string{hiddenOrchBacking: "partial"}, dropSettle: 1, serve: advisorWith(true, hiddenOrchModel, "model/refuser", false), failed: true},
		{name: "advisor/stream-worker-and-final-settle-failure", fail: map[string]string{hiddenOrchBacking: "partial"}, dropSettle: 2, serve: advisorWith(true, hiddenOrchModel, hiddenOrchModel, false), failed: true},
		{name: "synth/stream-panel-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthModel, "trustedrouter:synth", panelFails, true))},
		{name: "synth/json-panel-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthModel, "trustedrouter:synth", panelFails, false))},
		{name: "synth/stream-judge-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthModel, "trustedrouter:synth", judgeFails, true)), failed: true},
		{name: "selector/panel-settle-failure", fail: map[string]string{hiddenOrchBacking: "partial"}, dropSettle: 1, serve: httpCase("/v1/chat/completions", selector), failed: true, promptOnly: true},
		{name: "subagent/stream-worker-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, subagentController: "model/b", serve: subagentWith(true, "model/b", hiddenOrchModel), promptOnly: true},
		{name: "subagent/stream-controller-transport-error", fail: map[string]string{hiddenOrchBacking: "transport"}, serve: subagent(true), failed: true},
		{name: "chat-web-search/stream-final-body-error", webSearch: true, fail: map[string]string{hiddenOrchBacking: "body"}, serve: httpCase("/v1/chat/completions", chatSearch(true)), failed: true},
		{name: "responses-web-search/stream-final-body-error", webSearch: true, fail: map[string]string{hiddenOrchBacking: "body"}, serve: httpCase("/v1/responses", responsesSearch(true)), failed: true},
		// Setup after authorization fails: the error names the endpoint.
		{name: "advisor/stream-worker-key-unavailable", byokMissingKey: true, serve: advisor(true), failed: true},
		{name: "synth/stream-panel-key-unavailable", byokMissingKey: true, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthModel, "trustedrouter:synth", synthParams, true)), failed: true},
		{name: "subagent/stream-controller-key-unavailable", byokMissingKey: true, serve: subagent(true), failed: true},
		// A provider-specific error class.
		{name: "advisor/stream-worker-and-final-maple-error", fail: map[string]string{hiddenOrchBacking: "maple"}, serve: advisorWith(true, hiddenOrchModel, hiddenOrchModel, false), failed: true, publicClass: "maple_response_invalid"},
		{name: "subagent/stream-controller-maple-error", fail: map[string]string{hiddenOrchBacking: "maple"}, serve: subagent(true), failed: true, publicClass: "maple_response_invalid"},
		// The rescue is authorized for the backing model, which is not hidden.
		{name: "synth-code/json-overthinking-rescue", overthink: true, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthCodeModel, "trustedrouter:synth", synthParams, false)), publicMember: "model/b@public-provider/prepaid"},
		{name: "synth-code/stream-overthinking-rescue", overthink: true, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthCodeModel, "trustedrouter:synth", synthParams, true)), publicMember: "model/b@public-provider/prepaid"},
		{name: "synth-code/stream-overthinking-rescue-error", overthink: true, failRescue: true, serve: httpCase("/v1/chat/completions", chatOrchestrationBody(trustedRouterSynthCodeModel, "trustedrouter:synth", synthParams, true)), failed: true},
	}
	// The control plane refuses the rest of a hidden step, or its bill, and names
	// the route.
	chatSynth := func(model, params string) func(bool) string {
		return func(stream bool) string { return chatOrchestrationBody(model, "trustedrouter:synth", params, stream) }
	}
	for _, refused := range []struct {
		name, path string
		body       func(stream bool) string
		run        hiddenOrchCase
	}{
		{"synth-code/rescue", "/v1/chat/completions", chatSynth(trustedRouterSynthCodeModel, synthParams), hiddenOrchCase{overthink: true, refuse: "forbidden"}},
		{"synth-code/rescue-on-responses", "/v1/responses", responsesSynthCode, hiddenOrchCase{overthink: true, refuse: "forbidden"}},
		{"synth-code/rescue-repeated", "/v1/chat/completions", chatSynth(trustedRouterSynthCodeModel, synthParams), hiddenOrchCase{overthink: true, refuse: "idempotency_replay"}},
		{"synth-code/first-rescue-repeated", "/v1/chat/completions", chatSynth(trustedRouterSynthCodeModel, strings.Replace(synthParams, `,"model/b"`, "", 1)), hiddenOrchCase{overthink: true, refuse: "idempotency_replay"}},
		{"synth/bill", "/v1/chat/completions", chatSynth(trustedRouterSynthModel, synthParams), hiddenOrchCase{refuseSettle: true}},
		{"chat-web-search/answer", "/v1/chat/completions", chatSearch, hiddenOrchCase{webSearch: true, refuse: "forbidden"}},
		{"chat-web-search/bill", "/v1/chat/completions", chatSearch, hiddenOrchCase{webSearch: true, refuseSettle: true}},
		{"responses-web-search/answer", "/v1/responses", responsesSearch, hiddenOrchCase{webSearch: true, refuse: "forbidden"}},
		{"responses-web-search/bill", "/v1/responses", responsesSearch, hiddenOrchCase{webSearch: true, refuseSettle: true}},
	} {
		for _, stream := range []bool{false, true} {
			run := refused.run
			run.name, run.serve, run.failed = fmt.Sprintf("%s-refused/stream=%t", refused.name, stream), httpCase(refused.path, refused.body(stream)), true
			cases = append(cases, run)
		}
	}
	return cases
}

func runHiddenOrchCase(t *testing.T, tc hiddenOrchCase, hide, noUsage bool) ([]byte, *hiddenOrchLLM, *hiddenOrchGateway) {
	t.Helper()
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	// Each run starts with closed circuits, so one case's failures never
	// turn the next into a breaker refusal.
	resetProviderCircuitsForTest(t, time.Now)
	if tc.webSearch {
		previous := enclaveWebSearchClient
		enclaveWebSearchClient = &fakeResponsesWebSearcher{results: []websearch.Result{{
			CostMicrodollars: 7_000,
			Sources:          []websearch.Source{{Title: "Release", URL: "https://example.com/release", Snippet: "The release is live."}},
		}}}
		t.Cleanup(func() { enclaveWebSearchClient = previous })
	}
	gateway, recorder, closeGateway := newHiddenOrchGateway(t, hide)
	recorder.dropSettle = tc.dropSettle > 0
	recorder.byokMissingKey = tc.byokMissingKey
	recorder.bare = tc.bare
	recorder.refuse, recorder.refuseSettle = tc.refuse, tc.refuseSettle
	t.Cleanup(closeGateway)
	provider := newHiddenOrchLLM(tc.fail)
	provider.webSearch = tc.webSearch
	provider.subagentController = tc.subagentController
	provider.noUsage = noUsage
	provider.failRescue = tc.failRescue
	if tc.overthink {
		provider.overthinkModels = map[string]bool{hiddenOrchBacking: true}
		provider.rescueTextByModel = map[string]string{hiddenOrchBacking: "rescued " + hiddenOrchAnswer}
	}
	status, body := tc.serve(t, gateway, provider)
	if tc.dropSettle > 0 {
		recorder.mu.Lock()
		dropped := maps.Clone(recorder.dropped)
		recorder.mu.Unlock()
		if len(dropped) != tc.dropSettle {
			t.Fatalf("%d steps lost their settlement, want %d", len(dropped), tc.dropSettle)
		}
		for id, attempts := range dropped {
			if attempts < 3 { // the queue sends it again later
				t.Fatalf("%d settle attempts of %s were dropped, want all three", attempts, id)
			}
		}
	}
	if !tc.failed && status != http.StatusOK {
		t.Fatalf("hide=%t status=%d body=%s", hide, status, body)
	}
	return body, provider, recorder
}

var (
	hiddenOrchGatewayAddr = regexp.MustCompile(`http://[^/]+/internal/gateway/`)
	hiddenOrchClassField  = regexp.MustCompile(`"provider_error_class":"([^"]*)"`)
)

// hiddenOrchPrompts is every prompt the run sent, sorted, since panel members
// run concurrently. Each run's fake gateway listens on its own port, which a
// failed settlement's error text names.
func hiddenOrchPrompts(provider *hiddenOrchLLM) string {
	provider.promptMu.Lock()
	defer provider.promptMu.Unlock()
	prompts := make([]string, 0, len(provider.prompts))
	for _, prompt := range provider.prompts {
		prompts = append(prompts, hiddenOrchGatewayAddr.ReplaceAllString(prompt, "http://gateway/internal/gateway/"))
	}
	sort.Strings(prompts)
	return strings.Join(prompts, "\n")
}

// assertHiddenOrchSameWork checks that hiding changed nothing a model sees or
// settlement bills: the prompts and the settle bodies match the public run.
func assertHiddenOrchSameWork(t *testing.T, tc hiddenOrchCase, hiddenLLM, publicLLM *hiddenOrchLLM, hiddenGateway, publicGateway *hiddenOrchGateway) {
	t.Helper()
	if tc.dropSettle == 0 && !tc.refuseSettle {
		hiddenSettles, publicSettles := hiddenGateway.normalizedSettles(t), publicGateway.normalizedSettles(t)
		if strings.Join(hiddenSettles, "\n") != strings.Join(publicSettles, "\n") {
			t.Fatalf("settle bodies differ with hiding:\nhidden=%s\npublic=%s", hiddenSettles, publicSettles)
		}
		if !tc.failed && len(hiddenSettles) == 0 {
			t.Fatal("no settle bodies recorded")
		}
	}
	if hidden, public := hiddenOrchPrompts(hiddenLLM), hiddenOrchPrompts(publicLLM); hidden != public {
		t.Fatalf("prompts differ with hiding:\nhidden=%s\npublic=%s", hidden, public)
	}
}

func TestHiddenOrchestrationStepsPublishOnlyPublicIdentity(t *testing.T) {
	for _, tc := range hiddenOrchCases() {
		t.Run(tc.name, func(t *testing.T) {
			hiddenBody, hiddenLLM, hiddenGateway := runHiddenOrchCase(t, tc, true, false)
			publicBody, publicLLM, publicGateway := runHiddenOrchCase(t, tc, false, false)

			for _, forbidden := range hiddenOrchForbidden {
				if bytes.Contains(hiddenBody, []byte(forbidden)) {
					t.Fatalf("hidden step published %q:\n%s", forbidden, hiddenBody)
				}
				// Positive control: the same route left public publishes each
				// name, so the check above can fail for every one of them. An
				// unpublished failure must at least reach the next prompt.
				if tc.promptOnly {
					if !strings.Contains(hiddenOrchPrompts(publicLLM), forbidden) {
						t.Fatalf("failure never reached a prompt with %q, so this case proves nothing for it", forbidden)
					}
				} else if !bytes.Contains(publicBody, []byte(forbidden)) {
					t.Fatalf("public run did not publish %q, so this case proves nothing for it:\n%s", forbidden, publicBody)
				}
			}
			if tc.promptOnly {
				// Nothing about the failure is published.
			} else if tc.failed || len(tc.fail) > 0 {
				if !bytes.Contains(hiddenBody, []byte(hiddenUpstreamErrorMessage)) {
					t.Fatalf("hidden failure is not the neutral provider error:\n%s", hiddenBody)
				}
			} else if !bytes.Contains(hiddenBody, []byte(hiddenOrchModel)) {
				t.Fatalf("hidden step does not appear under its public name:\n%s", hiddenBody)
			}
			if tc.publicMember != "" && !bytes.Contains(hiddenBody, []byte(tc.publicMember)) {
				t.Fatalf("public step lost its route %q:\n%s", tc.publicMember, hiddenBody)
			}
			// A hidden failure publishes no class but the neutral one.
			for _, match := range hiddenOrchClassField.FindAllSubmatch(hiddenBody, -1) {
				if string(match[1]) != hiddenUpstreamErrorClass {
					t.Fatalf("hidden step published error class %q:\n%s", match[1], hiddenBody)
				}
			}
			if tc.tier {
				const providerTier = `"service_tier":"standard"`
				if bytes.Contains(hiddenBody, []byte(providerTier)) || !bytes.Contains(publicBody, []byte(providerTier)) {
					t.Fatalf("service tier: hidden=%s\npublic=%s", hiddenBody, publicBody)
				}
			}
			if tc.publicClass != "" {
				if bytes.Contains(hiddenBody, []byte(tc.publicClass)) || !bytes.Contains(hiddenBody, []byte(`"provider_error_class":"`+hiddenUpstreamErrorClass+`"`)) {
					t.Fatalf("hidden step's error class is not the neutral %q:\n%s", hiddenUpstreamErrorClass, hiddenBody)
				}
				if !bytes.Contains(publicBody, []byte(`"provider_error_class":"`+tc.publicClass+`"`)) {
					t.Fatalf("public run did not publish class %q, so this case proves nothing for it:\n%s", tc.publicClass, publicBody)
				}
			}
			// Hiding changes only what is published.
			assertHiddenOrchSameWork(t, tc, hiddenLLM, publicLLM, hiddenGateway, publicGateway)
		})
	}
}

// hiddenOrchReplyModels is the model each reply object names: a JSON reply's
// own, or every streamed answer chunk's (progress events, which carry no
// choices, name the run's request model).
func hiddenOrchReplyModels(t *testing.T, body []byte) []string {
	t.Helper()
	type replyObject struct {
		Object  string `json:"object"`
		Model   string `json:"model"`
		Choices []any  `json:"choices"`
	}
	var reply replyObject
	if json.Unmarshal(body, &reply) == nil && reply.Object != "" {
		return []string{reply.Model}
	}
	var models []string
	for _, line := range strings.Split(string(body), "\n") {
		chunk := replyObject{}
		data, ok := strings.CutPrefix(strings.TrimSpace(line), "data: ")
		if ok && json.Unmarshal([]byte(data), &chunk) == nil && chunk.Object == "chat.completion.chunk" && len(chunk.Choices) > 0 {
			models = append(models, chunk.Model)
		}
	}
	if len(models) == 0 {
		t.Fatalf("no reply objects in:\n%s", body)
	}
	return models
}

// A run whose answer is one step's (a selector's pick, a map-reduce reducer)
// is named for that step: its routed model when public, its public name when
// hidden, and the caller's model when the hidden route has no public name of
// its own (no response_model or requested_model), never an empty one. A
// streamed final step of such a route names the model it asked for.
// Settlement and prompts still match the public run.
func TestBareHiddenStepNeverPublishesEmptyModel(t *testing.T) {
	for _, tc := range hiddenOrchCases() {
		switch tc.name {
		case "selector/caller-json", "selector/caller-stream", "mapreduce/caller-json", "mapreduce/caller-stream":
		default:
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			assertReplyModel := func(body []byte, want string) {
				t.Helper()
				for _, model := range hiddenOrchReplyModels(t, body) {
					if model != want {
						t.Fatalf("reply named %q, want %q:\n%s", model, want, body)
					}
				}
			}
			named, _, _ := runHiddenOrchCase(t, tc, true, false)
			assertReplyModel(named, hiddenOrchModel)
			tc.bare = true
			hiddenBody, hiddenLLM, hiddenGateway := runHiddenOrchCase(t, tc, true, false)
			publicBody, publicLLM, publicGateway := runHiddenOrchCase(t, tc, false, false)
			assertReplyModel(hiddenBody, "model/caller")
			assertReplyModel(publicBody, hiddenOrchBacking)
			for _, forbidden := range hiddenOrchForbidden {
				if bytes.Contains(hiddenBody, []byte(forbidden)) {
					t.Fatalf("bare hidden step published %q:\n%s", forbidden, hiddenBody)
				}
			}
			assertHiddenOrchSameWork(t, tc, hiddenLLM, publicLLM, hiddenGateway, publicGateway)
		})
	}
	t.Run("synth/final-stream", func(t *testing.T) {
		t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
		resetProviderCircuitsForTest(t, time.Now)
		gateway, recorder, closeGateway := newHiddenOrchGateway(t, true)
		defer closeGateway()
		recorder.bare = true
		req := &types.OpenAIChatRequest{Model: trustedRouterSynthModel, Stream: true, Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hard problem"}}}
		var out bytes.Buffer
		if err := serveFusionFinalStreaming(context.Background(), &out, hiddenOrchTierLLM{}, req, fusionConfig{MaxCompletionTokens: 64}, []string{hiddenOrchModel}, "analysis", nil, fusionCallResult{}, gateway, nil, "bearer", "req_bare_final", "log_bare_final", nil); err != nil {
			t.Fatal(err)
		}
		hidden := out.String()
		if strings.Contains(hidden, `"model":""`) || !strings.Contains(hidden, `"model":"`+hiddenOrchModel+`"`) || strings.Contains(hidden, hiddenOrchBacking) {
			t.Fatalf("bare hidden final stream:\n%s", hidden)
		}
	})
}

// Without provider usage, settlement estimates input tokens from each prompt,
// so a prompt that differs with hiding would bill differently.
func TestHiddenOrchestrationSettlesMatchWithoutProviderUsage(t *testing.T) {
	for _, tc := range hiddenOrchCases() {
		if tc.dropSettle > 0 {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			_, hiddenLLM, hiddenGateway := runHiddenOrchCase(t, tc, true, true)
			_, publicLLM, publicGateway := runHiddenOrchCase(t, tc, false, true)
			assertHiddenOrchSameWork(t, tc, hiddenLLM, publicLLM, hiddenGateway, publicGateway)
			// Positive control: settlement really estimated from the prompts.
			if settles := strings.Join(publicGateway.normalizedSettles(t), "\n"); !tc.failed && !strings.Contains(settles, `"usage_estimated":true`) {
				t.Fatalf("settlement used provider usage, so this case proves nothing:\n%s", settles)
			}
		})
	}
}

// hiddenOrchErrorRenderers are the five public renderings of a failed
// orchestration step: the advisor and subagent stream events, the fusion
// stream error, and the HTTP error body and message.
func hiddenOrchErrorRenderers(t *testing.T) map[string]func(error) string {
	return map[string]func(error) string{
		"advisor event": func(err error) string {
			encoded, _ := json.Marshal(advisorStreamErrorEvent(err, nil, nil))
			return string(encoded)
		},
		"subagent stream": func(err error) string {
			var stream bytes.Buffer
			if writeErr := writeSubagentStreamError(&stream, "req", trustedRouterSubagentModel, 1, err, nil, nil); writeErr != nil {
				t.Fatal(writeErr)
			}
			return stream.String()
		},
		"fusion stream": func(err error) string {
			var stream bytes.Buffer
			if writeErr := writeFusionStreamError(&stream, "req", trustedRouterSynthModel, 1, &fusionRefundedProviderError{err: err}); writeErr != nil {
				t.Fatal(writeErr)
			}
			return stream.String()
		},
		"http body": func(err error) string {
			_, body := providerErrorBody(err, nil)
			encoded, _ := json.Marshal(body)
			return string(encoded)
		},
		"http message": func(err error) string {
			_, message := upstreamErrorResponse(err)
			return publicProviderErrorMessage(message, err, nil)
		},
	}
}

func TestHiddenOrchestrationCallErrorEventsAreRedacted(t *testing.T) {
	hidden := &trustedrouter.Authorization{
		Model: hiddenOrchBacking, EndpointID: hiddenOrchEndpoint, Provider: hiddenOrchProvider,
		HidePublicMetadata: true, ResponseModel: hiddenOrchModel, RequestedModel: hiddenOrchModel,
	}
	public := &trustedrouter.Authorization{Model: "model/b", EndpointID: "model/b@public-provider/prepaid", Provider: "public-provider"}
	req := &types.OpenAIChatRequest{Model: hiddenOrchModel}
	renderers := hiddenOrchErrorRenderers(t)
	custom := &trustedrouter.Authorization{Model: hiddenOrchBacking, EndpointID: hiddenOrchEndpoint, Provider: hiddenOrchProvider, CustomModel: &trustedrouter.CustomModel{ID: hiddenOrchModel}}
	// proved records the renderers whose public rendering of some failure
	// publishes every one of the route's names, so their hidden checks can
	// fail.
	proved := map[string]bool{}
	for _, kind := range []string{"transport", "body", "maple"} {
		original := hiddenOrchFailure(kind)
		publicErr := newOrchestrationCallError(original, "advisor.worker", req, public, nil, nil)
		for renderer, render := range renderers {
			published := render(publicErr)
			all := true
			for _, forbidden := range hiddenOrchForbidden {
				all = all && strings.Contains(published, forbidden)
			}
			proved[renderer] = proved[renderer] || all
			if kind == "maple" && renderer == "advisor event" && !strings.Contains(published, `"provider_error_class":"maple_response_invalid"`) {
				t.Fatalf("public %s lacks the provider's class, so the hidden check proves nothing:\n%s", renderer, published)
			}
		}
		for name, authz := range map[string]*trustedrouter.Authorization{"hidden": hidden, "custom": custom} {
			err := newOrchestrationCallError(original, "advisor.worker", req, authz, nil, nil)
			var all strings.Builder
			for renderer, render := range renderers {
				published := render(err)
				all.WriteString(published)
				for _, forbidden := range append([]string{"maple_response_invalid"}, hiddenOrchForbidden...) {
					if strings.Contains(published, forbidden) {
						t.Fatalf("%s %s %s published %q:\n%s", name, kind, renderer, forbidden, published)
					}
				}
			}
			published := all.String()
			if !strings.Contains(published, hiddenOrchModel) || !strings.Contains(published, `"provider_error_class":"`+hiddenUpstreamErrorClass+`"`) {
				t.Fatalf("%s %s lost the public model name or the neutral class:\n%s", name, kind, published)
			}
			// Classification, the error chain and the call error itself
			// still see the original error.
			var callErr *orchestrationCallError
			if !errors.Is(err, original) || err.Error() != original.Error() || errorClass(err) != errorClass(original) ||
				!errors.As(err, &callErr) || callErr.ProviderErrorClass != errorClass(original) || callErr.ProviderErrorDetail != original.Error() {
				t.Fatalf("error chain or class changed: %v", err)
			}
		}
	}
	for renderer := range renderers {
		if !proved[renderer] {
			t.Errorf("public %s never published the route's names, so its hidden check proves nothing", renderer)
		}
	}
}

// hiddenOrchClientInput is a caller's own input error, as an unsupported image
// or content block is: the gateway's text, not the provider's.
type hiddenOrchClientInput struct{}

func (hiddenOrchClientInput) Error() string {
	return "invalid image input: unsupported image URL scheme"
}
func (hiddenOrchClientInput) ClientInputMessage() string { return "invalid image input" }

// A hidden step that fails on the caller's own input publishes that input
// error's class and text, as its error text already does, and still names
// only the public model and provider "trustedrouter".
func TestHiddenOrchestrationClientInputErrorKeepsItsClass(t *testing.T) {
	hidden := &trustedrouter.Authorization{
		Model: hiddenOrchBacking, EndpointID: hiddenOrchEndpoint, Provider: hiddenOrchProvider,
		HidePublicMetadata: true, ResponseModel: hiddenOrchModel, RequestedModel: hiddenOrchModel,
	}
	req := &types.OpenAIChatRequest{Model: hiddenOrchModel}
	event := func(original error) map[string]any {
		return advisorStreamErrorEvent(newOrchestrationCallError(original, "advisor.worker", req, hidden, nil, nil), nil, nil)
	}
	input := hiddenOrchClientInput{}
	got := event(input)
	if got["provider_error_class"] != errorClass(error(input)) || got["provider_error_detail"] != input.Error() || got["error"] != input.Error() {
		t.Fatalf("client input error event = %#v", got)
	}
	if got["model"] != hiddenOrchModel || got["provider"] != "trustedrouter" || got["endpoint"] != "" {
		t.Fatalf("client input error event names the route: %#v", got)
	}
	// Neither does the error of a stream, whatever the failure came with. (A step of a
	// public route is the control.)
	rejected := &auctionClientInputError{err: &providerRequestIDError{requestID: "asked-7", err: &upstreamerror.Error{Status: 400, Body: `{"error":{"message":"private address","code":"address","param":"url"}}`}}}
	for _, authorization := range []*trustedrouter.Authorization{hidden, {Provider: hiddenOrchProvider}} {
		_, body := providerErrorBody(newOrchestrationCallError(withInvokeAttemptError(rejected, llm.InvokeOptions{Provider: hiddenOrchProvider}), "fusion.panel", req, authorization, nil, nil), nil)
		metadata, _ := body["metadata"].(map[string]any)
		if body["message"] != "invalid test input" || body["status"] != 400 {
			t.Fatalf("the error is %#v", body)
		}
		if says := metadata["provider_name"] == hiddenOrchProvider && metadata["provider_request_id"] == "asked-7" && body["code"] == "address" && body["param"] == "url"; authorization != hidden && !says ||
			authorization == hidden && (metadata != nil || body["code"] != nil || body["param"] != nil) {
			t.Fatalf("hidden=%t: the error is %#v", authorization == hidden, body)
		}
	}
	// Positive control: a provider failure on the same route is neutral.
	if failed := event(hiddenOrchFailure("transport")); failed["provider_error_class"] != hiddenUpstreamErrorClass || failed["provider_error_detail"] != hiddenUpstreamErrorMessage {
		t.Fatalf("provider failure event = %#v", failed)
	}
}

// The hidden mark is not part of what failed: an error classified by its Go
// types keeps its class.
func TestHiddenUpstreamMarkKeepsErrorClass(t *testing.T) {
	hidden := &trustedrouter.Authorization{HidePublicMetadata: true, ResponseModel: hiddenOrchModel}
	original := &net.OpError{Op: "read", Err: errors.New("odd failure")}
	marked := markHiddenUpstreamError(original, hidden)
	if !errorHidesUpstream(marked) || errorClass(marked) != errorClass(original) || !strings.HasPrefix(errorClass(original), "other:") {
		t.Fatalf("class = %q, want %q", errorClass(marked), errorClass(original))
	}
	if publicOrchestrationErrorClass(marked) != hiddenUpstreamErrorClass || publicOrchestrationErrorClass(original) != errorClass(original) {
		t.Fatalf("public class = %q / %q", publicOrchestrationErrorClass(marked), publicOrchestrationErrorClass(original))
	}
	// A step that continues or contains a hidden step publishes its own name.
	outer := &trustedrouter.Authorization{HidePublicMetadata: true, ResponseModel: "trustedrouter/athena"}
	callErr := &orchestrationCallError{err: marked, AttemptedModel: hiddenOrchBacking}
	if public := publicOrchestrationCallError(markHiddenUpstreamError(callErr, outer), callErr); public.AttemptedModel != "trustedrouter/athena" {
		t.Fatalf("published model %q, want the outer step's", public.AttemptedModel)
	}
	if again := markHiddenUpstreamError(marked, hidden); again != marked {
		t.Fatal("marked the same route twice")
	}
}

func TestFusionCallDetailsRedactsHiddenSteps(t *testing.T) {
	hidden := &trustedrouter.Authorization{
		Model: hiddenOrchBacking, EndpointID: hiddenOrchEndpoint, Provider: hiddenOrchProvider,
		HidePublicMetadata: true, ResponseModel: hiddenOrchModel,
	}
	item := fusionCallResult{
		Model: hiddenOrchBacking, Endpoint: hiddenOrchEndpoint, Provider: hiddenOrchProvider, Authorization: hidden,
		Rescue:        &fusionOverthinkingRescue{RouteType: "fusion.analysis", Model: hiddenOrchBacking},
		Orchestration: map[string]any{"selected_model": hiddenOrchBacking},
		Result:        adapter.StreamResult{Text: "answer"},
	}
	detail := fusionCallDetails(item)
	encoded, _ := json.Marshal([]any{detail, providerUsageCall(detail, "synth")})
	for _, forbidden := range hiddenOrchForbidden {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("detail published %q: %s", forbidden, encoded)
		}
	}
	if detail["model"] != hiddenOrchModel || detail["provider"] != "trustedrouter" || detail["overthinking_rescue"] != true {
		t.Fatalf("detail = %#v", detail)
	}
	// The call result itself, which settlement reads, is untouched.
	if item.Model != hiddenOrchBacking || item.Endpoint != hiddenOrchEndpoint || item.Authorization.Provider != hiddenOrchProvider || item.Rescue.Model != hiddenOrchBacking {
		t.Fatalf("call result was mutated: %#v", item)
	}
	public := item
	public.Authorization = &trustedrouter.Authorization{Model: hiddenOrchBacking, EndpointID: hiddenOrchEndpoint, Provider: hiddenOrchProvider}
	if got := fusionCallDetails(public); got["endpoint"] != hiddenOrchEndpoint || got["provider"] != hiddenOrchProvider || got["overthinking_model"] != hiddenOrchBacking {
		t.Fatalf("public detail changed: %#v", got)
	}
}

// A step that continues a hidden step, inside a hidden preset (a rescue of a
// hidden route serving trustedrouter/athena's final step, say), publishes the
// preset's name: the outermost hidden parent wins, as it does for errors. A
// public parent never unhides it, and billing keeps the step's own route.
func TestInheritHiddenVisibilityOutermostHiddenParentWins(t *testing.T) {
	inner := &trustedrouter.Authorization{HidePublicMetadata: true, ResponseModel: hiddenOrchModel, RequestedModel: hiddenOrchModel}
	preset := &trustedrouter.Authorization{HidePublicMetadata: true, ResponseModel: trustedRouterAthenaModel, RequestedModel: trustedRouterAthenaModel}
	backing := &trustedrouter.Authorization{Model: hiddenOrchBacking, EndpointID: hiddenOrchEndpoint, Provider: hiddenOrchProvider}
	call := fusionCallResult{
		Model: hiddenOrchBacking, Endpoint: hiddenOrchEndpoint, Provider: hiddenOrchProvider, Authorization: backing,
		Result: adapter.StreamResult{Text: "answer"},
	}
	published := func() (string, string) {
		detail, _ := json.Marshal(fusionCallDetails(call))
		return publicCallModel(call, call.Model), string(detail)
	}
	// Positive control: before any hidden parent, the step's own route is
	// public and publishes the backing names.
	if model, detail := published(); model != hiddenOrchBacking || !strings.Contains(detail, hiddenOrchEndpoint) {
		t.Fatalf("public step published %q, %s", model, detail)
	}
	inheritHiddenVisibility(&call, inner)
	if model, _ := published(); model != hiddenOrchModel {
		t.Fatalf("rescue of a hidden step published %q, want %q", model, hiddenOrchModel)
	}
	inheritHiddenVisibility(&call, preset)
	model, detail := published()
	if model != trustedRouterAthenaModel || strings.Contains(detail, hiddenOrchModel) || !strings.Contains(detail, trustedRouterAthenaModel) {
		t.Fatalf("hidden preset's final step published %q, %s; want only %q", model, detail, trustedRouterAthenaModel)
	}
	for _, forbidden := range hiddenOrchForbidden {
		if strings.Contains(detail, forbidden) {
			t.Fatalf("detail published %q: %s", forbidden, detail)
		}
	}
	inheritHiddenVisibility(&call, &trustedrouter.Authorization{Model: "model/b", EndpointID: "model/b@public-provider/prepaid"})
	inheritHiddenVisibility(&call, nil)
	if model, _ := published(); model != trustedRouterAthenaModel {
		t.Fatalf("a public parent unhid the step: %q", model)
	}
	if call.Authorization != backing || call.Model != hiddenOrchBacking {
		t.Fatalf("billing identity changed: %#v", call)
	}
}

// A preset that hides its composition (trustedrouter/athena) nested as the
// advisor of a public trustedrouter:advisor run publishes only its own name.
// trustedrouter/openpatcher-g1 has the same workers and publishes them, so it
// is the positive control.
func TestNestedHiddenAdvisorPresetPublishesOnlyItsName(t *testing.T) {
	run := func(t *testing.T, preset string, stream bool) []byte {
		t.Helper()
		t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
		resetProviderCircuitsForTest(t, time.Now)
		gateway, _, closeGateway := newHiddenOrchGateway(t, false)
		t.Cleanup(closeGateway)
		provider := &fusionEchoLLM{
			failModels:  map[string]bool{"model/failer": true},
			textByModel: map[string]string{"z-ai/glm-5.3-fast": "nested preset answer"},
		}
		req := &types.OpenAIChatRequest{
			Model:    "model/caller",
			Stream:   stream,
			Messages: []types.OpenAIChatMessage{{Role: "user", Content: "review this"}},
			Tools: []any{map[string]any{"type": trustedRouterAdvisorTool, "parameters": map[string]any{
				"worker_models": []any{"model/failer"}, "advisor_models": []any{preset},
			}}},
		}
		_, body := serveHiddenOrchDirect(t, func(w io.Writer) error {
			_, err := maybeServeAdvisor(context.Background(), w, provider, req, gateway, nil, "bearer", nil, "log_nested_preset")
			return err
		})
		return body
	}
	composition := []string{"z-ai/glm-5.3-fast", "z-ai/glm-5.3-fast@public-provider/prepaid"}
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			hidden := run(t, trustedRouterAthenaModel, stream)
			public := run(t, trustedRouterOpenPatcherG1Model, stream)
			for _, name := range composition {
				if bytes.Contains(hidden, []byte(name)) {
					t.Fatalf("hidden preset published %q:\n%s", name, hidden)
				}
				if !bytes.Contains(public, []byte(name)) {
					t.Fatalf("public preset did not publish %q, so this proves nothing for it:\n%s", name, public)
				}
			}
			if !bytes.Contains(hidden, []byte(trustedRouterAthenaModel)) || !bytes.Contains(hidden, []byte("nested preset answer")) {
				t.Fatalf("hidden preset lost its name or answer:\n%s", hidden)
			}
		})
	}
}

// writeHiddenOrchTierStream answers with "standard", the provider's word for
// the ordinary service tier, which tells which provider served.
func writeHiddenOrchTierStream(out io.Writer, model, text string) error {
	_, err := fmt.Fprintf(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","content":[],"model":%q,"stop_reason":null,"usage":{"input_tokens":3,"output_tokens":0,"service_tier":"standard"}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":4,"service_tier":"standard"}}

event: message_stop
data: {"type":"message_stop"}

`, model, text)
	return err
}

// hiddenOrchTierLLM answers with the provider's tier, or fails with an error
// naming the route: after a ping and before any output, or ("first") before
// writing anything.
type hiddenOrchTierLLM struct{ fail string }

func (l hiddenOrchTierLLM) InvokeStreaming(_ context.Context, req *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	switch l.fail {
	case "first":
		return hiddenOrchFailure("transport")
	case "stream":
		if _, err := io.WriteString(out, "event: ping\ndata: {\"type\":\"ping\"}\n\n"); err != nil {
			return err
		}
		return hiddenOrchFailure("body")
	}
	return writeHiddenOrchTierStream(out, req.Model, "final answer")
}

// serveFusionFinalStreaming streams a final step itself; a hidden route's
// stream names only its public model, with a neutral tier and error.
func TestHiddenFusionFinalStreamPublishesOnlyPublicIdentity(t *testing.T) {
	for _, fail := range []string{"", "stream", "first"} {
		t.Run("fail="+fail, func(t *testing.T) {
			run := func(hide bool) string {
				t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
				resetProviderCircuitsForTest(t, time.Now)
				gateway, _, closeGateway := newHiddenOrchGateway(t, hide)
				defer closeGateway()
				req := &types.OpenAIChatRequest{Model: trustedRouterSynthModel, Stream: true, StreamOptions: &types.ChatStreamOptions{IncludeUsage: true}, Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hard problem"}}}
				var out bytes.Buffer
				err := serveFusionFinalStreaming(context.Background(), &out, hiddenOrchTierLLM{fail: fail}, req, fusionConfig{MaxCompletionTokens: 64}, []string{hiddenOrchModel}, "analysis", nil, fusionCallResult{}, gateway, nil, "bearer", "req_hidden_final", "log_hidden_final", nil)
				if fail == "first" {
					// Nothing is written; the caller publishes the error.
					if err == nil {
						t.Fatal("final stream did not fail")
					}
					return publicOrchestrationErrorText(err)
				}
				return out.String()
			}
			hidden, public := run(true), run(false)
			published := []string{hiddenOrchBacking}
			if fail != "" {
				published = hiddenOrchForbidden
			} else {
				published = append(published, `"service_tier":"standard"`)
			}
			for _, name := range published {
				if strings.Contains(hidden, name) {
					t.Fatalf("hidden final stream published %q:\n%s", name, hidden)
				}
				if !strings.Contains(public, name) {
					t.Fatalf("public final stream did not publish %q, so this proves nothing for it:\n%s", name, public)
				}
			}
			want := hiddenOrchModel
			if fail != "" {
				want = hiddenUpstreamErrorMessage
			}
			if !strings.Contains(hidden, want) {
				t.Fatalf("hidden final stream lacks %q:\n%s", want, hidden)
			}
		})
	}
}

// hiddenOrchNamingFailLLM fails every call with an error naming its model.
type hiddenOrchNamingFailLLM struct{}

func (hiddenOrchNamingFailLLM) InvokeStreaming(_ context.Context, req *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, _ io.Writer, _ ...llm.InvokeOptions) error {
	return fmt.Errorf("dial upstream: connection reset: %s is unavailable", req.Model)
}

// A failure inside a preset that hides its composition is a hidden route's
// failure: its text, which names an inner model, is never published.
func TestNestedHiddenAdvisorPresetFailureIsHidden(t *testing.T) {
	run := func(t *testing.T, preset string) error {
		t.Helper()
		t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
		resetProviderCircuitsForTest(t, time.Now)
		gateway, _, closeGateway := newHiddenOrchGateway(t, false)
		t.Cleanup(closeGateway)
		req := &types.OpenAIChatRequest{Model: "model/caller", Messages: []types.OpenAIChatMessage{{Role: "user", Content: "review this"}}}
		_, err := runNestedAdvisor(context.Background(), hiddenOrchNamingFailLLM{}, req, advisorConfig{Depth: 2}, preset, req.Messages, gateway, nil, "bearer", "req_nested_fail", "log_nested_fail", nil, false)
		if err == nil {
			t.Fatal("nested preset did not fail")
		}
		return err
	}
	hidden, public := run(t, trustedRouterAthenaModel), run(t, trustedRouterOpenPatcherG1Model)
	if text := publicOrchestrationErrorText(hidden); text != hiddenUpstreamErrorMessage || strings.Contains(text, "glm") {
		t.Fatalf("hidden preset failure published %q", text)
	}
	if text := publicOrchestrationErrorText(public); !strings.Contains(text, "z-ai/glm-5.") {
		t.Fatalf("public preset failure %q names no inner model, so this proves nothing", text)
	}
	var callErr *orchestrationCallError
	if !errors.As(hidden, &callErr) {
		t.Fatalf("hidden preset failure %T is not an orchestration call error, so its published fields go unchecked", hidden)
	}
	if public := publicOrchestrationCallError(hidden, callErr); public.AttemptedModel != trustedRouterAthenaModel || public.Endpoint != "" {
		t.Fatalf("hidden preset call error published %#v", public)
	}
}

// A nested preset's details that are marked hidden publish only counts.
func TestProviderUsageNestedHidesHiddenPresetComposition(t *testing.T) {
	details := advisorResponseDetails(advisorConfig{HidePublicMetadata: true}, []fusionCallResult{{Model: "z-ai/glm-5.3-fast", RouteType: "advisor.worker"}}, nil, trustedRouterAthenaModel, "z-ai/glm-5.3-fast", 0, false)
	encoded, _ := json.Marshal(providerUsageNested(map[string]any{"advisor": details}))
	if strings.Contains(string(encoded), "glm-5.3-fast") || !strings.Contains(string(encoded), `"worker_attempt_count":1`) {
		t.Fatalf("nested usage = %s", encoded)
	}
	details["_hide_public_metadata"] = false
	if encoded, _ := json.Marshal(providerUsageNested(map[string]any{"advisor": details})); !strings.Contains(string(encoded), "glm-5.3-fast") {
		t.Fatalf("public nested usage lost its composition, so this proves nothing: %s", encoded)
	}
}

// On /v1/responses no reply names a hidden route either, whatever becomes of its
// calls. The same runs with a public route do name it.
func TestHiddenOrchestrationStepsStayHiddenOnResponses(t *testing.T) {
	hidden := strconv.Quote(hiddenOrchModel)
	for router, models := range map[string]string{
		"synth":     `"analysis_models":[` + hidden + `,"model/b"],"judge_models":[` + hidden + `],"final_models":[` + hidden + `]`,
		"selector":  `"analysis_models":["model/b",` + hidden + `],"selector_models":["model/selector"]`,
		"mapreduce": `"mapper_models":["model/mapper"],"parallel_models":[` + hidden + `],"reducer_models":[` + hidden + `],"max_parts":2`,
	} {
		named := false
		for _, fail := range []string{"", "transport", "partial", "body", "maple"} {
			for _, stream := range []bool{false, true} {
				body := fmt.Sprintf(`{"model":"trustedrouter/%s","input":"compare options","plugins":[{"id":%q,%s}],"max_output_tokens":64,"stream":%t}`, router, router, models, stream)
				run := hiddenOrchCase{failed: fail != "", serve: func(t *testing.T, gateway *trustedrouter.Client, provider llm.Client) (int, []byte) {
					return serveHiddenOrchHTTP(t, gateway, provider, "/v1/responses", body)
				}}
				if fail != "" {
					run.fail = map[string]string{hiddenOrchBacking: fail}
				}
				t.Run(fmt.Sprintf("%s/%s/stream=%t", router, fail, stream), func(t *testing.T) {
					reply, _, _ := runHiddenOrchCase(t, run, true, false)
					public, _, _ := runHiddenOrchCase(t, run, false, false)
					if failed := bytes.Contains(reply, []byte(`"error":{`)); failed != run.failed {
						t.Fatalf("the reply is %s", reply)
					}
					for _, forbidden := range hiddenOrchForbidden {
						named = named || bytes.Contains(public, []byte(forbidden))
						if bytes.Contains(reply, []byte(forbidden)) {
							t.Fatalf("the reply names %q: %s", forbidden, reply)
						}
					}
				})
			}
		}
		if !named {
			t.Errorf("%s: no run with a public route names it, so this proves nothing", router)
		}
	}
}

// A preset that hides its models says why it failed only if the control plane refused
// its caller's key, credits or workspace. The reason of any other failure can name a
// model, whether or not another model may be tried.
func TestHiddenPresetsSayOnlyWhyTheirCallerIsRefused(t *testing.T) {
	refuse := func(status int, kind, message string) error {
		return fmt.Errorf("authorize: %w", &trustedrouter.ControlPlaneError{StatusCode: status, Type: kind, Message: message})
	}
	for _, tt := range []struct {
		err    error
		status int
		says   string
	}{
		{refuse(401, "invalid_api_key", "Invalid API key"), 401, "Invalid API key"},
		{refuse(402, "insufficient_credits", "Insufficient credits"), 402, "Insufficient credits"},
		{refuse(402, "", "API key spend limit exceeded"), 402, "API key spend limit exceeded"},
		{refuse(429, "key_window_limit_exceeded", "API key daily spend limit exceeded"), 429, "API key daily spend limit exceeded"},
		{refuse(429, "rate_limited", "Too many concurrent requests for this API key"), 429, "Too many concurrent requests for this API key"},
		{refuse(429, "provider_rate_limited", "hidden/model is busy"), 429, "model request failed"},
		{refuse(403, "insufficient_scope", "API key is missing required scope: inference"), 403, "API key is missing required scope: inference"},
		{refuse(403, "forbidden", "billing_paused"), 403, "billing_paused"},
		{refuse(503, "service_unavailable", "Workspace billing is paused"), 503, "Workspace billing is paused"},
		{refuse(403, "forbidden", "Workspace is unavailable"), 403, "Workspace is unavailable"},
		{refuse(403, "forbidden", "API key is unavailable"), 403, "API key is unavailable"},
		{refuse(403, "forbidden", "hidden/model is not for this workspace"), 403, "model request failed"},
		{refuse(400, "model_not_supported", "hidden/model is not offered"), 400, "model request failed"},
		{&fusionModelFallbackError{err: refuse(400, "provider_not_supported", "hidden/model has no route")}, 400, "model request failed"},
		{refuse(503, "service_unavailable", "No host for hidden/model is available"), 503, "model request failed"},
		{refuse(402, "insufficient_credits", " "), 402, "model request failed"},
		{&adapter.AdapterError{Status: 400, Message: "hidden/model takes no images"}, 502, "model request failed"},
		{&fusionRefundedProviderError{err: errors.New("hidden/model is overloaded")}, 502, "model request failed"},
		{fmt.Errorf("the run: %w", errAdvisorDeadline), 504, "advisor request deadline exceeded"},
	} {
		if status, says := hiddenPresetFailure(tt.err); status != tt.status || says != tt.says {
			t.Errorf("%v reads as %d %q, want %d %q", tt.err, status, says, tt.status, tt.says)
		}
	}
}
