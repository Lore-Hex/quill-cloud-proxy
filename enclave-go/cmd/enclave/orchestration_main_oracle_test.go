package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

var hexIDs = regexp.MustCompile(`[0-9a-f]{32}`)

// withoutIDs makes the random IDs in a text equal, and keeps its length.
func withoutIDs(text string) string {
	return hexIDs.ReplaceAllString(text, strings.Repeat("0", 32))
}

// runTerms are the terms of a control plane.
type runTerms struct {
	poor    string        // the route type that there are no credits for, or "all"
	closed  string        // the route type whose model it does not offer, or "all"
	bars    string        // the route type whose model it keeps from this workspace, or "all"
	busy    string        // the route type whose model has no room at its provider, or "all"
	unpaid  string        // the route type whose bill it does not take, or "all"
	drops   string        // what it gives no reply to: "authorize" or "settle", with a route type if not for all
	mute    bool          // it does not say why
	again   bool          // it has seen every call before
	private string        // the model whose route does not say what serves it
	refunds time.Duration // how long it takes to give a hold back
}

// runPlane is a control plane for answers that take several model calls. It puts
// each call on a provider that the call allows, and bills a microdollar a token.
type runPlane struct {
	runTerms

	mu    sync.Mutex
	asked []string
}

func (p *runPlane) RoundTrip(r *http.Request) (*http.Response, error) {
	body := map[string]any{}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	status, reply := http.StatusOK, map[string]any{"workspace_id": "ws", "api_key_hash": "key"}
	refusal := map[string]any{"message": "Insufficient credits", "type": "insufficient_credits"}
	switch r.URL.Path {
	case "/internal/gateway/authorize":
		model, _ := body["model"].(string)
		provider := "public-provider"
		if routing, _ := body["provider"].(map[string]any); routing != nil {
			if only, _ := routing["only"].([]any); len(only) > 0 {
				provider, _ = only[0].(string)
			}
		}
		if p.poor == "all" || p.poor != "" && p.poor == body["route_type"] {
			status = http.StatusPaymentRequired
			break
		}
		if p.closed == "all" || p.closed != "" && p.closed == body["route_type"] {
			status, refusal = http.StatusBadRequest, map[string]any{"message": model + " is not offered", "type": "model_not_supported"}
			break
		}
		if p.bars == "all" || p.bars != "" && p.bars == body["route_type"] {
			status, refusal = http.StatusForbidden, map[string]any{"message": model + " is not for this workspace", "type": "forbidden"}
			break
		}
		if p.busy == "all" || p.busy != "" && p.busy == body["route_type"] {
			status, refusal = http.StatusTooManyRequests, map[string]any{"message": model + " is busy", "type": "provider_rate_limited"}
			break
		}
		if p.again {
			status, refusal = http.StatusConflict, map[string]any{"message": "It has been answered", "type": "idempotency_replay"}
			break
		}
		for key, value := range map[string]any{
			"authorization_id": "auth", "model": model, "requested_model": model,
			"endpoint_id": model + "@" + provider + "/prepaid", "provider": provider,
			"usage_type": "Credits", "limit_usage_type": "Credits", "route_candidates": []any{},
			"additional_cost_reservation_microdollars": body["additional_cost_reservation_microdollars"],
		} {
			reply[key] = value
		}
		if p.private != "" && p.private == model {
			reply["hide_public_metadata"], reply["response_model"] = true, model
			reply["model"], reply["provider"], reply["endpoint_id"] = "hidden/model", "hidden-provider", "hidden/model@hidden-provider/prepaid"
		}
	case "/internal/gateway/settle":
		if p.unpaid == "all" || p.unpaid != "" && p.unpaid == body["route_type"] {
			status, refusal = http.StatusBadRequest, map[string]any{"message": fmt.Sprintf("The hold for %v is gone", body["selected_endpoint"]), "type": "bad_request"}
			break
		}
		input, _ := body["actual_input_tokens"].(float64)
		output, _ := body["actual_output_tokens"].(float64)
		reply = map[string]any{"settled": true, "generation_id": "gen", "cost_microdollars": input + output, "model": body["selected_model"], "provider": "public-provider"}
	case "/internal/gateway/refund":
		time.Sleep(p.refunds)
		reply = map[string]any{"refunded": true}
	}
	asked, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.asked = append(p.asked, withoutIDs(fmt.Sprintf("%s %d %s", r.URL.Path, status, asked)))
	p.mu.Unlock()
	if call := strings.TrimPrefix(r.URL.Path, "/internal/gateway/"); p.drops != "" && (p.drops == call || p.drops == fmt.Sprintf("%s %v", call, body["route_type"])) {
		return nil, errors.New("connection reset")
	}
	if p.mute {
		delete(refusal, "message")
	}
	envelope := map[string]any{"data": reply}
	if status != http.StatusOK {
		envelope = map[string]any{"error": refusal}
	}
	encoded, err := json.Marshal(envelope)
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(encoded)))}, err
}

// bill is all that it was asked, in an order that does not depend on the run.
func (p *runPlane) bill() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(slices.Sorted(slices.Values(p.asked)), "\n") + "\n"
}

// runScript is what the models do. A step that has to choose or to plan does so.
// Every other step gives the answer, and so does a model of its own.
type runScript struct {
	thinks   bool          // before it answers
	calls    bool          // the function lookup twice at once, in a step that has it
	advice   bool          // a worker asks for it before it answers
	text     string        // of the answer, if not the usual one, or before the call
	cites    bool          // two pages, whose numbers or addresses are in the text
	stop     string        // the reason, if the answer or the call does not end by itself
	declines string        // the model that does not want to answer
	pause    time.Duration // before each step says anything
	fails    string        // the step or the model that does not succeed, or "all"
	partly   bool          // it fails after 10 tokens of its answer
	hangup   bool          // its provider ends the connection without a reply
	rejects  bool          // it does not take what the client sent, and has a reply that says why
}

type runProvider struct {
	runScript

	mu    sync.Mutex
	steps []string
	asked []string // the models, each with its messages
}

func (p *runProvider) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	step := "model"
	for _, key := range []string{"trustedrouter_advisor_stage", "trustedrouter_fusion_stage"} {
		if stage, _ := req.Metadata[key].(string); stage != "" {
			step = stage
		}
	}
	messages, _ := json.Marshal(req.Messages)
	p.mu.Lock()
	p.steps = append(p.steps, step)
	p.asked = append(p.asked, req.Model+" "+string(messages))
	p.mu.Unlock()
	text, calls, stop := cmp.Or(p.text, "this is an answer"), false, cmp.Or(p.stop, "end_turn")
	switch step {
	case "selector":
		text = `{"selected_index":1,"rationale":"the first"}`
	case "mapreduce.mapper":
		text = `{"parts":[{"title":"A","prompt":"answer part A"}]}`
	case "judge":
	default:
		tools, _ := json.Marshal(req.Tools)
		calls = p.calls && strings.Contains(string(tools), `"lookup"`)
		if p.advice && strings.Contains(string(tools), advisorAdviceToolName) && !strings.Contains(string(messages), `"role":"tool"`) {
			_, err := io.WriteString(out, sseEvents(
				`{"type":"message_start","message":{"id":"msg_up","type":"message","role":"assistant","content":[],"model":"up","stop_reason":null,"usage":{"input_tokens":20,"output_tokens":0,"cache_read_input_tokens":5}}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_advice","name":"`+advisorAdviceToolName+`","input":{}}}`,
				`{"type":"content_block_stop","index":0}`,
				`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":70,"reasoning_tokens":60}}`, `{"type":"message_stop"}`))
			return err
		}
	}
	if p.declines != "" && p.declines == req.Model {
		text, calls = "I can't help with that.", false
	}
	if p.pause > 0 { // several waits of zero at once make Go's race detector crash
		select {
		case <-time.After(p.pause):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var failure error = &upstreamerror.Error{Status: 429, Body: `{"error":{"message":"slow down","type":"rate_limit_error","code":"busy"}}`}
	if p.hangup {
		failure = fmt.Errorf("send the request: %w", io.EOF)
	} else if p.rejects { // as on AWS, where the control plane fetches the images
		failure = &auctionClientInputError{err: &upstreamerror.Error{Status: 400, Body: `{"error":{"message":"private address","code":"address","param":"url"}}`}}
	}
	failing := strings.Fields(p.fails)
	fails := slices.Contains(failing, step) || slices.Contains(failing, req.Model) || p.fails == "all"
	if fails && !p.partly {
		return failure
	}
	events := []string{`{"type":"message_start","message":{"id":"msg_up","type":"message","role":"assistant","content":[],"model":"up","stop_reason":null,"usage":{"input_tokens":20,"output_tokens":0,"cache_read_input_tokens":5}}}`}
	if p.thinks {
		events = append(events,
			`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"some "}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"thought"}}`,
			`{"type":"content_block_stop","index":0}`)
	}
	if !calls || p.text != "" {
		events = append(events, `{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`)
		half := len(text) / 2
		for !utf8.RuneStart(text[half]) {
			half++
		}
		for _, part := range []string{text[:half], text[half:]} {
			encoded, _ := json.Marshal(part)
			events = append(events, fmt.Sprintf(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":%s}}`, encoded))
			if fails {
				break
			}
		}
	}
	if fails {
		events = append(events, `{"type":"message_delta","delta":{},"usage":{"output_tokens":10}}`)
	}
	if !fails {
		events = append(events, `{"type":"content_block_stop","index":1}`)
		if calls {
			second := `{\"q\":2}`
			if p.stop != "" {
				second = `{\"q\":`
			}
			stop = cmp.Or(p.stop, "tool_use") // in the order in which a provider's chat stream is relayed
			events = append(events,
				`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"call_1","name":"lookup","input":{}}}`,
				`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"q\":1}"}}`,
				`{"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"call_2","name":"lookup","input":{}}}`,
				`{"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"`+second+`"}}`,
				`{"type":"content_block_stop","index":2}`, `{"type":"content_block_stop","index":3}`)
		}
		sources := ""
		if p.cites {
			sources = `,"trustedrouter_citations":["https://one.example/","https://two.example/"],"trustedrouter_search_results":[{"title":"One","url":"https://one.example/","snippet":"All about one"}]`
		}
		events = append(events,
			fmt.Sprintf(`{"type":"message_delta","delta":{"stop_reason":%q},"usage":{"output_tokens":40,"reasoning_tokens":12}%s}`, stop, sources),
			`{"type":"message_stop"}`)
	}
	if _, err := io.WriteString(out, sseEvents(events...)); err != nil || !fails {
		return err
	}
	return failure
}

// runClient sends requests on one connection and looks at each write of the
// replies before it takes that.
type runClient struct {
	*scriptedConn
	look func([]byte) error
}

func (c *runClient) Write(p []byte) (int, error) {
	if err := c.look(p); err != nil {
		return 0, err
	}
	return c.scriptedConn.Write(p)
}

// runRequests returns what a client reads that takes everything.
func runRequests(t *testing.T, plane *runPlane, provider llm.Client, path string, bodies ...string) string {
	t.Helper()
	return runRequestsFor(t, func([]byte) error { return nil }, plane, provider, path, bodies...)
}

func runRequestsFor(t *testing.T, look func([]byte) error, plane *runPlane, provider llm.Client, path string, bodies ...string) string {
	t.Helper()
	t.Setenv("QUILL_KEEPALIVE", "on")
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	resetProviderCircuitsForTest(t, time.Now)
	var requests strings.Builder
	for _, body := range bodies {
		fmt.Fprintf(&requests, "POST %s HTTP/1.1\r\nHost: gateway.test\r\nAuthorization: Bearer run-token\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body)
	}
	conn := &runClient{newScriptedConn(requests.String(), nil), look}
	gateway := trustedrouter.New("http://127.0.0.1", "test-token", &http.Client{Transport: plane})
	serveOne(t.Context(), conn, registryForBearer("run-token"), provider, nil, nil, gateway, nil)
	return conn.writes.String()
}

const (
	runTools    = `"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}],`
	runSynth    = `"model":"trustedrouter/synth","plugins":[{"id":"synth","analysis_models":["model/panel"],"judge_models":["model/judge"],"final_models":["model/final"]}],`
	runFirst    = `"model":"trustedrouter/synth","plugins":[{"id":"synth","selection_strategy":"first_success","analysis_models":["model/panel"],"judge_models":["model/judge"],"final_models":["model/final"]}],`
	runSelector = `"model":"trustedrouter/selector","plugins":[{"id":"selector","analysis_models":["model/a","model/b"],"selector_models":["model/selector"]}],`
	runMapped   = `"model":"trustedrouter/mapreduce","plugins":[{"id":"mapreduce","mapper_models":["model/mapper"],"parallel_models":["model/part"],"reducer_models":["model/reducer"]}],`
	runAdvised  = `"model":"trustedrouter/socrates-1.0",`
	runHidden   = `"model":"trustedrouter/athena-1.0",`
	runPartner  = `"model":"parasail/liberty-2.0",`
	runDelegate = `"model":"model/plain","tools":[{"type":"trustedrouter:subagent","parameters":{"model":"model/worker"}},{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}],`
	runModel    = `"model":"model/plain",`
)

// Since /v1/responses answers in its own format for the models with several calls,
// their other routes, and /v1/responses for one model, still reply with the bytes
// that they sent before, and ask the control plane for the same. The files were
// recorded by running this test on the code from before, with
// GENERATE_ORCHESTRATION_MAIN_ORACLE=1. Only the two of the partner's model were made
// again: its totals no longer tell of the tokens that a cache gave to its calls.
func TestOrchestrationsAndResponsesMatchMain(t *testing.T) {
	const chat, messages, responses = "/v1/chat/completions", "/v1/messages", "/v1/responses"
	const ask, input = `"messages":[{"role":"user","content":"compare options"}]`, `"input":"compare options"`
	cited := runScript{cites: true, text: "One [1] and https://two.example/"}
	spaced := runScript{text: "\n So it is.\n"}
	for _, tt := range []struct {
		name, path, body string
		script           runScript
		poor             string
	}{
		{"chat_synth", chat, runSynth + ask, runScript{thinks: true}, ""},
		{"chat_synth_function", chat, runSynth + runTools + ask, runScript{calls: true}, ""},
		{"chat_synth_cut", chat, runSynth + ask, runScript{stop: "max_tokens"}, ""},
		{"chat_synth_sources", chat, runSynth + ask, cited, ""},
		{"chat_synth_first_success", chat, runFirst + ask, runScript{}, ""},
		{"chat_synth_no_panel", chat, runSynth + ask, runScript{fails: "panel"}, ""},
		{"chat_synth_breaks", chat, runSynth + ask, runScript{fails: "final", partly: true}, ""},
		{"chat_synth_no_credits", chat, runSynth + ask, runScript{}, "fusion.judge"},
		{"chat_synth_web_search", chat, strings.Replace(runSynth, "[", `[{"id":"web"},`, 1) + ask, runScript{}, ""},
		{"chat_selector", chat, runSelector + ask, runScript{thinks: true}, ""},
		{"chat_synth_spaces", chat, runSynth + ask, spaced, ""},
		{"chat_selector_sources", chat, runSelector + ask, cited, ""},
		{"chat_selector_no_choice", chat, runSelector + ask, runScript{fails: "selector"}, ""},
		{"chat_mapreduce", chat, runMapped + ask, runScript{thinks: true}, ""},
		{"chat_mapreduce_sources", chat, runMapped + ask, cited, ""},
		{"chat_mapreduce_no_plan", chat, runMapped + ask, runScript{fails: "mapreduce.mapper"}, ""},
		{"chat_advisor", chat, runAdvised + ask, runScript{thinks: true}, ""},
		{"chat_advisor_function", chat, runAdvised + runTools + ask, runScript{calls: true}, ""},
		{"chat_advisor_sources", chat, runAdvised + ask, cited, ""},
		{"chat_advisor_spaces", chat, runAdvised + ask, spaced, ""},
		{"chat_advisor_no_worker", chat, runAdvised + ask, runScript{fails: "all"}, ""},
		{"chat_hidden", chat, runHidden + ask, runScript{thinks: true}, ""},
		{"chat_hidden_no_worker", chat, runHidden + ask, runScript{fails: "all"}, ""},
		{"chat_subagent", chat, runDelegate + ask, runScript{thinks: true}, ""},
		{"chat_subagent_function", chat, runDelegate + ask, runScript{calls: true}, ""},
		{"chat_subagent_sources", chat, runDelegate + ask, cited, ""},
		{"chat_subagent_spaces", chat, runDelegate + ask, spaced, ""},
		{"chat_partner", chat, runPartner + ask, runScript{thinks: true}, ""},
		{"messages_synth", messages, runSynth + `"max_tokens":64,` + ask, runScript{}, ""},
		{"messages_synth_sources", messages, runSynth + `"max_tokens":64,` + ask, cited, ""},
		{"messages_advisor", messages, runAdvised + `"max_tokens":64,` + ask, runScript{}, ""},
		{"responses_bare_advisor", responses, `"model":"trustedrouter/advisor",` + input, runScript{}, ""},
		{"responses_bare_subagent", responses, `"model":"trustedrouter/subagent",` + input, runScript{}, ""},
		{"responses_model", responses, runModel + input, runScript{thinks: true}, ""},
		{"responses_model_function", responses, runModel + `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}],` + input, runScript{thinks: true, calls: true}, ""},
		{"responses_model_sources", responses, runModel + input, cited, ""},
		{"responses_model_cut", responses, runModel + input, runScript{stop: "max_tokens"}, ""},
		{"responses_model_fails", responses, runModel + input, runScript{fails: "all"}, ""},
		{"responses_model_breaks", responses, runModel + input, runScript{fails: "all", partly: true}, ""},
		{"responses_model_no_credits", responses, runModel + input, runScript{}, "responses"},
	} {
		modes := map[string]string{"": "", "_stream": `"stream":true,`}
		if tt.path == chat {
			modes["_stream"] = `"stream":true,"stream_options":{"include_usage":true},`
		}
		if slices.Contains([]string{"chat_synth", "chat_selector", "chat_mapreduce", "chat_advisor"}, tt.name) {
			modes["_stream_without_usage"] = `"stream":true,`
		}
		for mode, options := range modes {
			t.Run(tt.name+mode, onTestClock(func(t *testing.T) {
				plane := &runPlane{runTerms: runTerms{poor: tt.poor}}
				got := withoutIDs(runRequests(t, plane, &runProvider{runScript: tt.script}, tt.path, "{"+options+tt.body+"}")) + "\n" + plane.bill()
				file := filepath.Join("testdata", "orchestration_main", tt.name+mode+".http")
				if os.Getenv("GENERATE_ORCHESTRATION_MAIN_ORACLE") == "1" {
					if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(file, []byte(got), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				want, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if got != string(want) {
					t.Fatalf("differs from main:\n got: %s\nwant: %s", got, want)
				}
			}))
		}
	}
}
