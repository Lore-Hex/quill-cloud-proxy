package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
)

// allRuns begins a request for every model that makes an answer of several model
// calls. Each goes on with its options and its question.
func allRuns() []string {
	requests := []string{runSynth, strings.Replace(runSynth, "/synth", "/synth-code", 1), runFirst, runSelector, runMapped, runPartner}
	for _, model := range strings.Fields(`
		iris iris-1.0 iris-2.0 iris-3.0 iris-code iris-code-1.0
		prometheus prometheus-1.0 prometheus-1.0-1m prometheus-2.0 prometheus-3.0 prometheus-4.0 prometheus-code prometheus-code-1.0
		zeus zeus-1.0 zeus-1.0-mini zeus-2.0 zeus-3.0 zeus-code zeus-code-1.0
		liberty-1.0 liberty-1.0-1m liberty-2.0 liberty-3.0 liberty-4.0 liberty-4.1
		fusion fusion-code openpatcher-s1 openpatcher-s2 openpatcher-s3
		socrates socrates-1.0 socrates-1.1 socrates-2.0 socrates-3.0 socrates-pro socrates-pro-1.0 socrates-pro-plus socrates-pro-plus-1.0
		aristotle aristotle-1.0 aristotle-1.1 aristotle-2.0
		plato plato-1.0 plato-3.0 plato-4.0 plato-pro plato-pro-1.0 plato-pro-2.0
		openpatcher-a1 openpatcher-fast1 openpatcher-g1 openpatcher-g2 openpatcher-g3
		athena athena-1.0 athena-2.0`) {
		requests = append(requests, `"model":"trustedrouter/`+model+`",`)
	}
	return requests
}

// oneOfEach has one request for each way to make an answer.
var oneOfEach = []string{runSynth, runSelector, runMapped, runAdvised, runHidden, runPartner}

// writesLive tells whether the answer to a request goes out as its last model
// writes it, and so with that model's thoughts. The others go out when they are
// whole, on every route.
func writesLive(request string) bool {
	model := requestedModelOf(request)
	return isFusionModel(model) && request != runSelector && request != runMapped
}

func requestedModelOf(request string) string { return strings.Split(request, `"`)[3] }

func responsesBody(request string, stream bool) string {
	return fmt.Sprintf(`{%s"stream":%t,"input":"compare options"}`, request, stream)
}

func chatBody(request string, stream bool) string {
	return fmt.Sprintf(`{%s"stream":%t,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"compare options"}]}`, request, stream)
}

// responsesReply is what a client reads in a reply of /v1/responses.
type responsesReply struct {
	status   int
	comments int
	// events are those of a stream, with the deltas of one text as one, or else the
	// object. Their IDs and sequence numbers are checked and then taken out, and so
	// are the model and the usage, which have to differ between models.
	events  []map[string]any
	model   string
	usage   map[string]any
	details any            // of the run, only without streaming
	fault   map[string]any // the error of a response.failed or of an HTTP status
}

func (r responsesReply) kinds() string {
	var kinds []string
	for _, event := range r.events {
		kinds = append(kinds, strings.TrimPrefix(fmt.Sprint(event["type"]), "response."))
	}
	return strings.Join(kinds, " ")
}

func readResponses(t *testing.T, raw string) responsesReply {
	t.Helper()
	return readNextResponses(t, bufio.NewReader(strings.NewReader(raw)))
}

func readNextResponses(t *testing.T, connection *bufio.Reader) responsesReply {
	t.Helper()
	response, err := http.ReadResponse(connection, nil)
	if err != nil {
		t.Fatal(err)
	}
	read, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("%v after %q", err, read)
	}
	body, reply := string(read), responsesReply{status: response.StatusCode}
	if _, id, _ := strings.Cut(body, `"resp_`); len(id) > 32 {
		body = strings.ReplaceAll(body, id[:32], "ID") // that of the message and the thoughts, too
	}
	take := func(object map[string]any) {
		model := fmt.Sprint(object["model"])
		if object["id"] != "resp_ID" || object["object"] != "response" || reply.model != "" && reply.model != model {
			t.Fatalf("not the response of %q: %v", reply.model, object)
		}
		reply.model, reply.details = model, object["trustedrouter"]
		reply.usage, _ = object["usage"].(map[string]any)
		reply.fault, _ = object["error"].(map[string]any)
		for _, key := range []string{"model", "usage", "error", "trustedrouter"} {
			delete(object, key)
		}
	}
	if !strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		var object map[string]any
		if err := json.Unmarshal([]byte(body), &object); err != nil {
			t.Fatal(err)
		}
		if reply.status != 200 {
			reply.fault, _ = object["error"].(map[string]any)
			return reply
		}
		take(object)
		reply.events = []map[string]any{object}
		return reply
	}
	events, ended := strings.CutSuffix(body, "data: [DONE]\n\n")
	if !ended || strings.Contains(events, "[DONE]") {
		t.Fatalf("the stream does not end with its only [DONE]: %.2000s", body)
	}
	for number, frame := range strings.Split(strings.TrimSuffix(events, "\n\n"), "\n\n") {
		if frame == ": keepalive" {
			reply.comments++
			continue
		}
		name, data, _ := strings.Cut(strings.TrimPrefix(frame, "event: "), "\ndata: ")
		var event map[string]any
		if err := json.Unmarshal([]byte(data), &event); err != nil || event["type"] != name {
			t.Fatalf("not an event of /v1/responses: %.2000s", frame)
		}
		// A response.failed has no number, for one model either.
		if event["sequence_number"] != float64(number+1-reply.comments) && name != "response.failed" {
			t.Fatalf("event %d has the number %v", number+1-reply.comments, event["sequence_number"])
		}
		delete(event, "sequence_number")
		if object, ok := event["response"].(map[string]any); ok {
			take(object)
		}
		if last := len(reply.events) - 1; last >= 0 && strings.HasSuffix(name, ".delta") && reply.events[last]["type"] == name && reply.events[last]["output_index"] == event["output_index"] {
			reply.events[last]["delta"] = reply.events[last]["delta"].(string) + event["delta"].(string)
			continue
		}
		reply.events = append(reply.events, event)
	}
	return reply
}

// asChatBill is the bill of a run on /v1/responses with the route and the IDs of a
// chat.
func asChatBill(plane *runPlane) string {
	asked := strings.NewReplacer("/v1/responses", "/v1/chat/completions", "resp_0", "chatcmpl-0").Replace(plane.bill())
	return (&runPlane{asked: strings.Split(strings.TrimSuffix(asked, "\n"), "\n")}).bill()
}

// settled is what the control plane was asked to bill for the calls of a route type,
// or for all calls if that is "".
func settled(t *testing.T, plane *runPlane, routeType string) (bills []map[string]any) {
	t.Helper()
	for line := range strings.Lines(plane.bill()) {
		asked, ok := strings.CutPrefix(line, "/internal/gateway/settle 200 ")
		if !ok {
			continue
		}
		var bill map[string]any
		if err := json.Unmarshal([]byte(asked), &bill); err != nil {
			t.Fatal(err)
		}
		if routeType == "" || bill["route_type"] == routeType {
			bills = append(bills, bill)
		}
	}
	return bills
}

// chatAccount is the usage in a reply of /v1/chat/completions, with the names that
// /v1/responses has for the tokens, and what a reply without streaming says of its
// run.
func chatAccount(t *testing.T, raw string) (usage map[string]any, details any) {
	t.Helper()
	response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(body)) {
		var object map[string]any
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &object) != nil || object["usage"] == nil {
			continue
		}
		usage = object["usage"].(map[string]any)
		if object["object"] == "chat.completion" {
			details = object["trustedrouter"]
		}
	}
	for from, to := range map[string]string{"prompt_tokens": "input_tokens", "completion_tokens": "output_tokens"} {
		usage[to] = usage[from]
		delete(usage, from)
	}
	for from, to := range map[string][2]string{"prompt_tokens_details": {"input_tokens_details", "cached_tokens"}, "completion_tokens_details": {"output_tokens_details", "reasoning_tokens"}} {
		count, _ := usage[from].(map[string]any)
		tokens, _ := count[to[1]].(float64)
		usage[to[0]] = map[string]any{to[1]: tokens}
		delete(usage, from)
	}
	return usage, details
}

// On /v1/responses a model that makes its answer of several model calls gives the
// events, or the object, that one model gives for the same answer. The calls and
// their bills are those of a chat, and so are the usage and the cost it is told.
func TestRunsAnswerResponsesLikeOneModel(t *testing.T) {
	const functions = `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}],`
	for _, tt := range []struct {
		name       string
		requests   []string
		script     runScript
		asks       string // besides the question
		asksAsChat string // or - if a chat has no such option
		stream     string // how it ends
	}{
		{"text", allRuns(), runScript{thinks: true}, "", "", "completed"},
		{"function", allRuns(), runScript{thinks: true, calls: true}, functions, runTools, "completed"},
		{"function after a text", allRuns(), runScript{calls: true, text: "First {\"a\": 1}, then"}, functions + `"text":{"format":{"type":"json_object"}},`, runTools + `"response_format":{"type":"json_object"},`, "completed"},
		{"function that is cut", allRuns(), runScript{calls: true, stop: "max_tokens"}, functions, runTools, "incomplete"},
		{"function that is refused", oneOfEach, runScript{calls: true, stop: "refusal"}, functions, runTools, "completed"},
		{"sources", allRuns(), runScript{thinks: true, cites: true, text: "One [1], https://two.example/ and again [1]"}, "", "", "completed"},
		{"sources in JSON", oneOfEach, runScript{cites: true, text: "```json\n{\"see\": \"https://two.example/\"}\n```"}, `"text":{"format":{"type":"json_object"}},`, `"response_format":{"type":"json_object"},`, "completed"},
		{"function in a namespace", oneOfEach, runScript{calls: true}, `"tools":[{"type":"namespace","name":"crm","description":"Customers","tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]}],"tool_choice":"required","parallel_tool_calls":false,`, "-", "completed"},
		{"cut", oneOfEach, runScript{stop: "max_tokens"}, "", "", "incomplete"},
		{"refused", oneOfEach, runScript{stop: "refusal"}, "", "", "completed"},
		{"long", []string{runAdvised}, runScript{text: strings.Repeat("many ", 1<<18) + "words"}, "", "", "completed"},
		{"JSON", oneOfEach, runScript{text: "Here it is:\n```json\n{\"a\": 1}\n```"}, `"text":{"format":{"type":"json_object"}},`, `"response_format":{"type":"json_object"},`, "completed"},
		{"options", oneOfEach, runScript{thinks: true}, `"instructions":"Be brief.","max_output_tokens":900,"metadata":{"a":"b"},"temperature":0.5,"include":["reasoning.encrypted_content"],"reasoning":{"effort":"low","summary":"auto"},`, "-", "completed"},
	} {
		for _, stream := range []bool{false, true} {
			for _, request := range tt.requests {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", tt.name, stream, requestedModelOf(request)), onTestClock(func(t *testing.T) {
					plane, chatPlane := &runPlane{}, &runPlane{}
					provider := &runProvider{runScript: tt.script}
					got := readResponses(t, runRequests(t, plane, provider, "/v1/responses", responsesBody(request+tt.asks, stream)))
					one := &runProvider{runScript: tt.script}
					one.thinks = one.thinks && writesLive(request)
					want := readResponses(t, runRequests(t, &runPlane{}, one, "/v1/responses", responsesBody(runModel+tt.asks, stream)))
					if got.status != 200 || got.model != requestedModelOf(request) || !reflect.DeepEqual(got.events, want.events) {
						t.Fatalf("the answer %d of %q differs from that of one model:\n got: %.3000v\nwant: %.3000v", got.status, got.model, got.events, want.events)
					}
					if stream && !strings.HasSuffix(got.kinds(), " "+tt.stream) {
						t.Fatalf("the stream is %s", got.kinds())
					}
					if slices.Contains(provider.steps, "model") {
						t.Fatalf("that was no run: %v", provider.steps)
					}
					if said := fmt.Sprint(got.events); strings.Count(said, "type:url_citation") != 0 != tt.script.cites {
						t.Fatalf("the sources: %s", said)
					}
					if tt.asksAsChat == "-" {
						return
					}
					chat := runRequests(t, chatPlane, &runProvider{runScript: tt.script}, "/v1/chat/completions", chatBody(request+tt.asksAsChat, stream))
					if got, want := asChatBill(plane), chatPlane.bill(); got != want {
						t.Fatalf("the calls differ from those of a chat:\n got: %s\nwant: %s", got, want)
					}
					usage, details := chatAccount(t, chat)
					if usage["cost_microdollars"] == nil || !reflect.DeepEqual(got.usage, usage) || !reflect.DeepEqual(got.details, details) {
						t.Fatalf("the account differs from that of a chat:\n got: %v %v\nwant: %v %v", got.usage, got.details, usage, details)
					}
				}))
			}
		}
	}
}

// A stream says of a run what the whole reply says: its text, how that ends, its
// calls, what the run has used and what it cost. It asks its models for the same and
// counts every call that was paid, also those of models that did not want to answer.
// (A whole chat leaves out the text that comes before a call. Its stream has it, as
// for one model.)
func TestStreamsOfRunsAgreeWithWholeReplies(t *testing.T) {
	const declined = `"model":"trustedrouter/synth","plugins":[{"id":"synth","analysis_models":["model/no","model/panel"],"judge_models":["model/no","model/judge"],"final_models":["model/final"]}],`
	for name, script := range map[string]runScript{
		"text":             {thinks: true},
		"cut":              {stop: "max_tokens"},
		"refused":          {stop: "refusal"},
		"function":         {calls: true, text: "First this"},
		"function, cut":    {calls: true, stop: "max_tokens"},
		"function refused": {calls: true, stop: "refusal"},
	} {
		script.declines = "model/no"
		for _, request := range append([]string{declined, runDelegate}, oneOfEach...) {
			t.Run(name+"/"+requestedModelOf(request), onTestClock(func(t *testing.T) {
				if script.calls && request != runDelegate {
					request += runTools
				}
				reply := func(stream bool) (chatReply, []string) {
					provider := &runProvider{runScript: script}
					reply := readChat(t, runRequests(t, &runPlane{}, provider, "/v1/chat/completions", chatBody(request, stream)))
					if slices.Contains(provider.steps, "model") && request != runDelegate {
						t.Fatalf("that was no run: %v", provider.steps)
					}
					return reply, slices.Sorted(slices.Values(provider.asked))
				}
				whole, wholeAsked := reply(false)
				stream, streamAsked := reply(true)
				if !slices.Equal(streamAsked, wholeAsked) {
					t.Fatalf("a stream asks its models for another thing:\n got: %q\nwant: %q", streamAsked, wholeAsked)
				}
				if whole.finish == "" || len(whole.calls) > 0 != script.calls || script.calls && stream.text != script.text {
					t.Fatalf("the replies are %+v and %+v", whole, stream)
				}
				if script.calls {
					stream.text = whole.text
				}
				if !reflect.DeepEqual(stream, whole) {
					t.Fatalf("a chat's stream says another thing:\n got: %+v\nwant: %+v", stream, whole)
				}
				if request == runDelegate || script.calls { // not for /v1/responses, or another way to ask
					return
				}
				usage := func(stream bool) map[string]any {
					return readResponses(t, runRequests(t, &runPlane{}, &runProvider{runScript: script}, "/v1/responses", responsesBody(request, stream))).usage
				}
				if stream, whole := usage(true), usage(false); !reflect.DeepEqual(stream, whole) {
					t.Fatalf("a stream of /v1/responses has another account:\n got: %v\nwant: %v", stream, whole)
				}
			}))
		}
	}
}

// chatReply is what a client reads in a reply of /v1/chat/completions.
type chatReply struct {
	text   string
	calls  []map[string]any
	finish string
	usage  map[string]any
}

func readChat(t *testing.T, raw string) (reply chatReply) {
	t.Helper()
	response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("%d %v: %s", response.StatusCode, err, body)
	}
	for line := range strings.Lines(string(body)) {
		var object struct {
			Choices []struct {
				Message, Delta struct {
					Content   string           `json:"content"`
					ToolCalls []map[string]any `json:"tool_calls"`
				}
				FinishReason string `json:"finish_reason"`
			}
			Usage map[string]any
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &object) != nil {
			continue
		}
		for _, choice := range object.Choices {
			reply.text += choice.Message.Content + choice.Delta.Content
			reply.calls = append(reply.calls, choice.Message.ToolCalls...)
			for _, call := range choice.Delta.ToolCalls {
				if call["id"] != nil {
					reply.calls = append(reply.calls, call)
					continue
				}
				begun := reply.calls[int(call["index"].(float64))]["function"].(map[string]any)
				begun["arguments"] = begun["arguments"].(string) + call["function"].(map[string]any)["arguments"].(string)
			}
			reply.finish = cmp.Or(choice.FinishReason, reply.finish)
		}
		if object.Usage != nil {
			reply.usage = object.Usage
		}
	}
	return reply
}

// A partner's answer is billed as one: the request and the answer. What the calls
// within it read from a cache is no part of that, nor what the others thought. If a
// synth model gives the answer, all its calls count, but not one that broke off.
func TestPartnerRepliesHaveTheAccountOfTheirBill(t *testing.T) {
	for name, tt := range map[string]struct {
		script         runScript
		steps          string
		output, thinks float64
	}{
		"alone":     {runScript{}, "worker", 40, 12},
		"advised":   {runScript{advice: true}, "final judge panel worker", 40, 12},
		"by others": {runScript{fails: "worker thinkingmachines/inkling-1m", partly: true}, "final judge panel worker", 120, 36},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", name, stream), onTestClock(func(t *testing.T) {
				for route, account := range map[string]func(string) map[string]any{
					"/v1/chat/completions": func(raw string) map[string]any {
						usage, _ := chatAccount(t, raw)
						return usage
					},
					"/v1/responses": func(raw string) map[string]any { return readResponses(t, raw).usage },
				} {
					body := chatBody(runPartner, stream)
					if route == "/v1/responses" {
						body = responsesBody(runPartner, stream)
					}
					plane, provider := &runPlane{}, &runProvider{runScript: tt.script}
					usage := account(runRequests(t, plane, provider, route, body))
					slices.Sort(provider.steps)
					if steps := strings.Join(slices.Compact(provider.steps), " "); steps != tt.steps {
						t.Fatalf("the steps are %s", steps)
					}
					bill := settled(t, plane, "partner.parasail.liberty-2.0.top_level")
					if len(bill) != 1 || bill[0]["actual_input_tokens"] != 7.0 || bill[0]["actual_output_tokens"] != tt.output || bill[0]["reasoning_tokens"] != tt.thinks {
						t.Fatalf("%s: the bill is %v", route, bill)
					}
					for key, want := range map[string]any{"input_tokens": 7.0, "input_tokens_details": map[string]any{"cached_tokens": 0.0}, "output_tokens": tt.output, "output_tokens_details": map[string]any{"reasoning_tokens": tt.thinks}, "total_tokens": 7 + tt.output} {
						if !reflect.DeepEqual(usage[key], want) {
							t.Errorf("%s says %v, and not %v for %s", route, usage, want, key)
						}
					}
				}
			}))
		}
	}
}

// A run tells what it was charged for, also for a panel model that broke off after
// it had begun. What that one had said by then is no answer.
func TestRunsCountAPanelModelThatBreaksOff(t *testing.T) {
	request := strings.Replace(runSynth, `"model/panel"`, `"model/lost","model/panel"`, 1)
	script := runScript{fails: "model/lost", partly: true}
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), onTestClock(func(t *testing.T) {
			plane, provider := &runPlane{}, &runProvider{runScript: script}
			responses := readResponses(t, runRequests(t, plane, provider, "/v1/responses", responsesBody(request, stream))).usage
			chat, _ := chatAccount(t, runRequests(t, &runPlane{}, &runProvider{runScript: script}, "/v1/chat/completions", chatBody(request, stream)))
			var input, output float64
			for _, bill := range settled(t, plane, "") {
				input += bill["actual_input_tokens"].(float64)
				output += bill["actual_output_tokens"].(float64)
			}
			if input != 80 || output != 130 { // of four calls, each with 5 more from a cache
				t.Fatalf("the bill is %s", plane.bill())
			}
			for route, usage := range map[string]map[string]any{"chat": chat, "responses": responses} {
				if usage["input_tokens"] != input+20 || usage["output_tokens"] != output || usage["cost_microdollars"] != input+output || !reflect.DeepEqual(usage["input_tokens_details"], map[string]any{"cached_tokens": 20.0}) {
					t.Errorf("%s says %v, but the bill is %v + %v", route, usage, input, output)
				}
				lost := usage["provider_usage"].(map[string]any)["panel"].([]any)[0].(map[string]any)
				if lost["model"] != "model/lost" || lost["cost_microdollars"] != 30.0 || lost["output_tokens"] != 10.0 || lost["usage_estimated"] != true {
					t.Errorf("%s says of the model that broke off %v", route, lost)
				}
			}
			judged := slices.IndexFunc(provider.asked, func(asked string) bool { return strings.HasPrefix(asked, "model/judge ") })
			if judged < 0 || strings.Contains(provider.asked[judged], "model/lost") {
				t.Errorf("the models read %q", provider.asked)
			}
		}))
	}
}

// A run that fails ends its stream of /v1/responses with one response.failed and
// one [DONE]. If a provider failed, the error is that of one model. What the router
// itself or the control plane says reads as it does without streaming, where a
// client gets what a chat gets. A hidden model gives no reason, unless its caller
// has no credits. The calls and their bills are always those of a chat.
func TestRunsFailResponsesLikeOneModel(t *testing.T) {
	const begun = "created in_progress "
	for _, tt := range []struct {
		name     string
		requests []string
		script   runScript
		terms    runTerms
		events   string // before the failure
		status   int
		router   string // the router's text, or nothing if a provider failed
	}{
		{"no provider", allRuns(), runScript{fails: "all"}, runTerms{}, begun, 429, ""},
		{"no judge", []string{runSynth}, runScript{fails: "judge"}, runTerms{}, begun, 429, ""},
		{"no selector", []string{runSelector}, runScript{fails: "selector"}, runTerms{}, begun, 429, ""},
		{"no sum", []string{runMapped}, runScript{fails: "mapreduce.reducer"}, runTerms{}, begun, 429, ""},
		{"no connection", oneOfEach, runScript{fails: "all", hangup: true}, runTerms{}, begun, 502, ""},
		{"hidden route", []string{runSynth}, runScript{fails: "all"}, runTerms{private: "model/panel"}, begun, 429, ""},
		{"empty answer of a hidden route", []string{runSynth}, runScript{text: "  "}, runTerms{private: "model/panel"}, begun, 502, "trustedrouter/"},
		{"no bill for a hidden route", []string{runSynth}, runScript{}, runTerms{private: "model/panel", unpaid: "fusion.panel"}, begun, 400, "upstream provider error"},
		{"no bill for a hidden partner", []string{runPartner}, runScript{}, runTerms{private: "parasail/liberty-2.0", unpaid: "partner.parasail.liberty-2.0.top_level"}, begun, 400, "upstream provider error"},
		{"broken answer", []string{runSynth}, runScript{thinks: true, fails: "final", partly: true}, runTerms{}, begun + "output_item.added content_part.added reasoning_text.delta output_item.added content_part.added output_text.delta ", 429, ""},
		{"empty answer", oneOfEach, runScript{text: "  "}, runTerms{}, begun, 502, "trustedrouter/"},
		{"no credits", allRuns(), runScript{}, runTerms{poor: "all"}, begun, 402, "Insufficient credits"},
		{"no credits for the answer", []string{runSynth}, runScript{}, runTerms{poor: "fusion.final"}, begun, 402, "Insufficient credits"},
		{"no such model", allRuns(), runScript{}, runTerms{closed: "all"}, begun, 400, " is not offered"},
		{"not allowed", allRuns(), runScript{}, runTerms{bars: "all"}, begun, 403, " is not for this workspace"},
		{"no room", allRuns(), runScript{}, runTerms{busy: "all"}, begun, 429, " is busy"},
		{"repeated", oneOfEach, runScript{}, runTerms{again: true}, begun, 409, "It has been answered"},
		{"repeated and no reason", []string{runSynth, runAdvised}, runScript{}, runTerms{again: true, mute: true}, begun, 409, ""},
		{"no bill", oneOfEach, runScript{}, runTerms{unpaid: "all"}, begun, 400, " is gone"},
		{"no bill and no reason", []string{runSynth, runAdvised}, runScript{}, runTerms{unpaid: "all", mute: true}, begun, 400, "fusion failed"},
		{"no bill for the answer", []string{runSynth}, runScript{}, runTerms{unpaid: "fusion.final"}, begun + "output_item.added content_part.added output_text.delta ", 400, " is gone"},
		{"no bill for the partner", []string{runPartner}, runScript{}, runTerms{unpaid: "partner.parasail.liberty-2.0.top_level"}, begun, 400, " is gone"},
		{"no reply to a call", oneOfEach, runScript{}, runTerms{drops: "authorize"}, begun, 502, "fusion failed"},
		{"no reply to a bill", oneOfEach, runScript{}, runTerms{drops: "settle"}, begun, 502, "fusion failed"},
		{"no reply to the bill for the answer", []string{runSynth}, runScript{}, runTerms{drops: "settle fusion.final"}, begun + "output_item.added content_part.added output_text.delta ", 502, "fusion failed"},
		{"no reply to the bill for a broken answer", []string{runSynth}, runScript{fails: "final", partly: true}, runTerms{drops: "settle fusion.final"}, begun + "output_item.added content_part.added output_text.delta ", 429, "fusion failed"},
		{"no reply to a bill for a hidden route", []string{runSynth}, runScript{}, runTerms{private: "model/panel", drops: "settle"}, begun, 502, "fusion failed"},
	} {
		for _, request := range tt.requests {
			t.Run(tt.name+"/"+requestedModelOf(request), onTestClock(func(t *testing.T) {
				ask := func(stream bool) (reply, chat string) {
					plane, chatPlane := &runPlane{runTerms: tt.terms}, &runPlane{runTerms: tt.terms}
					reply = runRequests(t, plane, &runProvider{runScript: tt.script}, "/v1/responses", responsesBody(request, stream))
					chat = runRequests(t, chatPlane, &runProvider{runScript: tt.script}, "/v1/chat/completions", chatBody(request, stream))
					if got, want := asChatBill(plane), chatPlane.bill(); got != want {
						t.Fatalf("stream=%t: the calls differ from those of a chat:\n got: %s\nwant: %s", stream, got, want)
					}
					return withoutIDs(reply), withoutIDs(chat)
				}
				whole, chat := ask(false)
				if whole != chat {
					t.Fatalf("without streaming a chat gets another reply:\n got: %s\nwant: %s", whole, chat)
				}
				streamed, chat := ask(true)
				got, want := readResponses(t, streamed), readResponses(t, whole)
				hides := strings.Contains(request, "/athena")
				if all := whole + streamed + chat; hides && strings.Contains(all, "z-ai/") || tt.terms.private != "" && strings.Contains(all, "hidden") {
					t.Fatalf("it says what serves it: %s", all)
				}
				if request == runPartner && (tt.terms.poor+tt.terms.closed+tt.terms.bars+tt.terms.busy != "" || tt.terms.again || tt.terms.drops == "authorize") { // it has a hold before its stream begins
					if streamed != chat {
						t.Fatalf("a chat gets another reply:\n got: %s\nwant: %s", streamed, chat)
					}
					return
				}
				if got.kinds() != tt.events+"failed" || got.model != requestedModelOf(request) {
					t.Fatalf("the stream of %q is %s", got.model, got.kinds())
				}
				text := tt.router
				if hides && tt.terms.poor == "" {
					text = "model request failed"
				} else if tt.terms.again { // the other reply has the form that it has for one model
					want.fault = map[string]any{"status": 409.0, "code": "idempotency_replay", "message": want.fault["message"], "source": want.fault["source"]}
				} else if text == "" {
					one := &runPlane{}
					if tt.terms.private != "" {
						one.private = "model/plain"
					}
					want = readResponses(t, runRequests(t, one, &runProvider{runScript: runScript{fails: "all", hangup: tt.script.hangup}}, "/v1/responses", responsesBody(runModel, true)))
					if metadata, _ := got.fault["metadata"].(map[string]any); metadata["provider_name"] != nil {
						metadata["provider_name"] = "public-provider" // some runs have others
					}
				}
				if got.fault["status"] != float64(tt.status) || !strings.Contains(fmt.Sprint(got.fault["message"]), text) || !reflect.DeepEqual(got.fault, want.fault) {
					t.Fatalf("another error:\n got: %v\nwant: %v", got.fault, want.fault)
				}
			}))
		}
	}
}

// A step that does not take what the client sent says so on a hidden route, too, but
// not who serves it, also if it has a reply of somebody else that says why.
func TestRunsDoNotSayWhoRejectsTheInput(t *testing.T) {
	onTestClock(func(t *testing.T) {
		ask := func(private, path, body string) string {
			return runRequests(t, &runPlane{runTerms: runTerms{private: private}}, &runProvider{runScript: runScript{fails: "all", rejects: true}}, path, body)
		}
		for _, stream := range []bool{false, true} {
			replies := ask("model/panel", "/v1/responses", responsesBody(runSynth, stream)) + ask("model/panel", "/v1/chat/completions", chatBody(runSynth, stream))
			if strings.Contains(replies, "hidden") {
				t.Errorf("stream=%t: it says what serves it: %s", stream, replies)
			}
		}
		want := map[string]any{"status": 400.0, "message": "invalid test input", "type": "invalid_request_error", "source": "router", "code": nil, "param": nil}
		if got := readResponses(t, ask("model/panel", "/v1/responses", responsesBody(runSynth, true))).fault; !reflect.DeepEqual(got, want) {
			t.Errorf("another error:\n got: %v\nwant: %v", got, want)
		}
		public := readResponses(t, ask("", "/v1/responses", responsesBody(runSynth, true))).fault
		if metadata, _ := public["metadata"].(map[string]any); public["code"] != "address" || metadata["provider_name"] != "public-provider" {
			t.Errorf("on a public route it does not say all: %v", public)
		}
	})(t)
}

// When the time for an answer with advice is up, the stream says so, as the whole
// reply does. That is no secret of a hidden model. The holds are given back before
// that, and the comments go on meanwhile.
func TestRunsSayOnResponsesThatTheirTimeIsUp(t *testing.T) {
	limit := advisorRequestTimeout
	advisorRequestTimeout = time.Minute
	t.Cleanup(func() { advisorRequestTimeout = limit })
	for _, request := range []string{runAdvised, runHidden, runPartner} {
		t.Run(requestedModelOf(request), onTestClock(func(t *testing.T) {
			for _, stream := range []bool{false, true} {
				began := time.Now()
				raw := runRequests(t, &runPlane{runTerms: runTerms{refunds: 9 * time.Second}}, &runProvider{runScript: runScript{pause: time.Hour}}, "/v1/responses", responsesBody(request, stream))
				got, open := readResponses(t, raw), time.Since(began)
				if want := int(open / sseKeepaliveEvery); stream && got.comments != want {
					t.Errorf("%d comments in %s, want %d", got.comments, open, want)
				}
				if got.fault["status"] != 504.0 || got.fault["message"] != "advisor request deadline exceeded" || got.fault["source"] != "router" {
					t.Errorf("stream=%t: the answer %d is %v", stream, got.status, got.fault)
				}
			}
		}))
	}
}

// The time of a run can end while the hold of a partner's model is given back. Then a
// stream says that, as a whole reply does, and not why the run failed before.
func TestRunsSayTheSameIfTheirTimeEndsAfterTheyFailed(t *testing.T) {
	limit := advisorRequestTimeout
	advisorRequestTimeout = time.Minute
	t.Cleanup(func() { advisorRequestTimeout = limit })
	onTestClock(func(t *testing.T) {
		for _, stream := range []bool{false, true} {
			// No bill is taken: those of the worker and of two fallbacks, until second 54.
			plane := &runPlane{runTerms: runTerms{unpaid: "all", refunds: 9 * time.Second}}
			began := time.Now()
			raw := runRequests(t, plane, &runProvider{runScript: runScript{pause: 18 * time.Second}}, "/v1/responses", responsesBody(runPartner, stream))
			got, took := readResponses(t, raw), time.Since(began)
			if took != 63*time.Second || got.fault["status"] != 504.0 || got.fault["message"] != "advisor request deadline exceeded" {
				t.Errorf("stream=%t: the answer after %s is %v", stream, took, got.fault)
			}
			if stream && (got.comments != 4 || got.kinds() != "created in_progress failed") || !stream && got.status != 504 {
				t.Errorf("stream=%t: the answer %d has %d comments and the events %q", stream, got.status, got.comments, got.kinds())
			}
		}
	})(t)
}

// A run gives a long answer in more deltas than one, for the relay and the encoder
// behind it read no line without a limit. It cuts only between two letters, and what
// a client puts together is the answer.
func TestRunsGiveLongAnswersInParts(t *testing.T) {
	limit := maxDeltaText
	if frame := 1 << 10; 2*6*limit+frame > adapter.MaxSSEBlockBytes {
		t.Fatalf("a delta of %d bytes can be too long in JSON", limit)
	}
	t.Cleanup(func() { maxDeltaText = limit })
	for limit, script := range map[int]runScript{5: {thinks: true, text: "Gr\u00f6\u00dfe: 5 \u20ac \U0001f600\u20ac <b>"}, 3: {calls: true}} {
		maxDeltaText = limit
		for _, request := range oneOfEach {
			t.Run(fmt.Sprintf("calls=%t/%s", script.calls, requestedModelOf(request)), onTestClock(func(t *testing.T) {
				asked, functions := request, ""
				if script.calls {
					asked, functions = request+runTools, `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}],`
				}
				raw := runRequests(t, &runPlane{}, &runProvider{runScript: script}, "/v1/chat/completions", chatBody(asked, true))
				longest := 0
				for line := range strings.Lines(raw) {
					var chunk struct {
						Choices []struct{ Delta map[string]any }
					}
					if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk) != nil {
						continue
					}
					for _, choice := range chunk.Choices {
						said := []any{choice.Delta["content"], choice.Delta["reasoning_content"], choice.Delta["thinking"]}
						if calls, _ := choice.Delta["tool_calls"].([]any); len(calls) > 0 {
							said = append(said, calls[0].(map[string]any)["function"].(map[string]any)["arguments"])
						}
						for _, text := range said {
							text, _ := text.(string)
							longest = max(longest, len(text))
						}
					}
				}
				if longest != limit {
					t.Fatalf("a delta has %d bytes: %s", longest, raw)
				}
				whole := readChat(t, runRequests(t, &runPlane{}, &runProvider{runScript: script}, "/v1/chat/completions", chatBody(asked, false)))
				if stream := readChat(t, raw); !reflect.DeepEqual(stream, whole) {
					t.Fatalf("a chat's stream says another thing:\n got: %+v\nwant: %+v", stream, whole)
				}
				one := &runProvider{runScript: script}
				one.thinks = one.thinks && writesLive(request)
				got := readResponses(t, runRequests(t, &runPlane{}, &runProvider{runScript: script}, "/v1/responses", responsesBody(request+functions, true)))
				want := readResponses(t, runRequests(t, &runPlane{}, one, "/v1/responses", responsesBody(runModel+functions, true)))
				if !reflect.DeepEqual(got.events, want.events) {
					t.Fatalf("the answer differs from that of one model:\n got: %v\nwant: %v", got.events, want.events)
				}
			}))
		}
	}
}

// A model that fails does not end the stream of a run that goes on without it.
func TestRunsAnswerResponsesWithoutOneOfTheirModels(t *testing.T) {
	for lost, request := range map[string]string{
		"model/lost": strings.Replace(runSynth, `"model/panel"`, `"model/lost","model/panel"`, 1), "model/b": runSelector, "cerebras/gpt-oss-120b": runAdvised,
	} {
		t.Run(requestedModelOf(request), onTestClock(func(t *testing.T) {
			plane := &runPlane{}
			raw := runRequests(t, plane, &runProvider{runScript: runScript{fails: lost}}, "/v1/responses", responsesBody(request, true))
			if reply := readResponses(t, raw); !strings.HasSuffix(reply.kinds(), " completed") || !strings.Contains(plane.bill(), "refund") {
				t.Fatalf("%s\n%s", raw, plane.bill())
			}
		}))
	}
}

// The connection takes another request after a run, also after one that failed.
func TestRunsLeaveTheConnectionOfResponsesOpen(t *testing.T) {
	for _, script := range []runScript{{}, {fails: "all"}} {
		for _, request := range oneOfEach {
			t.Run(fmt.Sprintf("fails=%s/%s", script.fails, requestedModelOf(request)), onTestClock(func(t *testing.T) {
				body := responsesBody(request, true)
				connection := bufio.NewReader(strings.NewReader(runRequests(t, &runPlane{}, &runProvider{runScript: script}, "/v1/responses", body, body)))
				first, second := readNextResponses(t, connection), readNextResponses(t, connection)
				if !reflect.DeepEqual(first, second) {
					t.Fatalf("two replies to one request:\n%v\n%v", first, second)
				}
			}))
		}
	}
}

// With a run switched on for a model of its own, a stream has the name that was
// asked for in all events: its first one goes out before the run knows which model
// will answer. The other reply names that one, as a chat does.
func TestRunsNameTheModelOnResponses(t *testing.T) {
	request := strings.Replace(runSynth, "trustedrouter/synth", "model/plain", 1)
	for stream, want := range map[bool]string{false: "model/final", true: "model/plain"} {
		onTestClock(func(t *testing.T) {
			reply := readResponses(t, runRequests(t, &runPlane{}, &runProvider{}, "/v1/responses", responsesBody(request, stream)))
			if reply.status != 200 || reply.model != want {
				t.Errorf("stream=%t: %d %q, want %q", stream, reply.status, reply.model, want)
			}
		})(t)
	}
}

// The first event goes out at once, and a comment every 15 seconds. None follows the
// last event, however slowly the client takes that.
func TestRunsKeepResponsesStreamsAlive(t *testing.T) {
	for _, script := range []runScript{{pause: 22 * time.Second}, {pause: 22 * time.Second, fails: "all"}, {pause: 40 * time.Second, fails: "final", partly: true}} {
		for _, request := range oneOfEach {
			t.Run(fmt.Sprintf("fails=%s/%s", script.fails, requestedModelOf(request)), onTestClock(func(t *testing.T) {
				began, silent := time.Now(), time.Duration(0)
				raw := runRequestsFor(t, func(p []byte) error {
					if strings.Contains(string(p), "[DONE]") {
						silent = time.Since(began)
						time.Sleep(20 * time.Second)
					}
					return nil
				}, &runPlane{}, &runProvider{runScript: script}, "/v1/responses", responsesBody(request, true))
				reply := readResponses(t, raw)
				if want := int(silent / (15 * time.Second)); want == 0 || reply.comments != want {
					t.Fatalf("%d comments in %s: %s", reply.comments, silent, raw)
				}
				if strings.Index(raw, "response.in_progress") > strings.Index(raw, ": keepalive") {
					t.Fatalf("the client waits for the beginning: %s", raw)
				}
			}))
		}
	}
}

// Whenever the client of a stream leaves, its run goes on as for a chat, to the
// same bill. If only one write to it fails, nothing follows that on its connection,
// not even the answer to its next request. Nothing of a run stays behind: this test
// ends only with its goroutines.
func TestRunsGoOnWhenTheClientOfResponsesLeaves(t *testing.T) {
	for _, request := range oneOfEach {
		for _, script := range []runScript{{thinks: true, pause: 22 * time.Second}, {fails: "all"}} {
			t.Run(fmt.Sprintf("fails=%s/%s", script.fails, requestedModelOf(request)), func(t *testing.T) {
				serve := func(path string, takes int, comesBack bool, bodies ...string) (reply, bill string) {
					onTestClock(func(t *testing.T) {
						plane := &runPlane{}
						reply = runRequestsFor(t, func(p []byte) error {
							if takes -= len(p); takes < 0 {
								if comesBack {
									takes = 1 << 30
								}
								return errors.New("write: broken pipe")
							}
							return nil
						}, plane, &runProvider{runScript: script}, path, bodies...)
						bill = asChatBill(plane)
					})(t)
					return withoutIDs(reply), bill
				}
				body := responsesBody(request, true)
				_, chat := serve("/v1/chat/completions", 1<<30, false, chatBody(request, true))
				whole, bill := serve("/v1/responses", 1<<30, false, body)
				if bill != chat {
					t.Fatalf("another bill than for a chat:\n got: %s\nwant: %s", bill, chat)
				}
				for takes := strings.Index(whole, "\r\n\r\n") + 4; takes < len(whole); takes += len(whole) / 20 {
					for _, comesBack := range []bool{false, true} {
						if reply, bill := serve("/v1/responses", takes, comesBack, body, body); bill != chat || !strings.HasPrefix(whole, reply) {
							t.Fatalf("after %d bytes the bill is\n%sand not\n%sand the client has %s", takes, bill, chat, reply)
						}
					}
				}
			})
		}
	}
}

// The calls of an answer are paid. So one that lacks the JSON that was asked for
// goes out as it is, as on the chat route.
func TestRunsAnswerResponsesWithoutTheJSON(t *testing.T) {
	for _, request := range oneOfEach {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("stream=%t/%s", stream, requestedModelOf(request)), onTestClock(func(t *testing.T) {
				plane := &runPlane{}
				raw := runRequests(t, plane, &runProvider{}, "/v1/responses", responsesBody(request+`"text":{"format":{"type":"json_object"}},`, stream))
				if reply := readResponses(t, raw); reply.status != 200 || !strings.Contains(raw, `"text":"this is an answer"`) || strings.Contains(plane.bill(), "refund") {
					t.Fatalf("%s\n%s", raw, plane.bill())
				}
			}))
		}
	}
}

// What /v1/responses refuses for one model it refuses here, before any call.
func TestRunsRefuseWhatResponsesRefuses(t *testing.T) {
	for _, option := range []string{
		`"previous_response_id":"resp_1",`, `"conversation":"conv_1",`, `"prompt":{"id":"pmpt_1"},`, `"store":true,`, `"background":true,`,
		`"truncation":"auto",`, `"top_logprobs":2,`, `"include":["message.output_text.logprobs"],`, `"max_tool_calls":1,`,
		`"tools":[{"type":"custom","name":"lookup"}],`, `"tools":[{"type":"trustedrouter:synth"}],`,
	} {
		for _, stream := range []bool{false, true} {
			for _, request := range oneOfEach {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", option, stream, requestedModelOf(request)), onTestClock(func(t *testing.T) {
					provider := &runProvider{}
					got := withoutIDs(runRequests(t, &runPlane{}, provider, "/v1/responses", responsesBody(request+option, stream)))
					want := withoutIDs(runRequests(t, &runPlane{}, provider, "/v1/responses", responsesBody(runModel+option, stream)))
					if status := readResponses(t, got).status; got != want || status < 400 || len(provider.steps) > 0 {
						t.Fatalf("after %v:\n got: %s\nwant: %s", provider.steps, got, want)
					}
				}))
			}
		}
	}
}
