package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

var messagesPictureColour = color.NRGBA{R: 10, G: 200, B: 90, A: 255}

func messagesPicture(t *testing.T) string {
	t.Helper()
	picture := image.NewNRGBA(image.Rect(0, 0, 1, 1))
	picture.SetNRGBA(0, 0, messagesPictureColour)
	var out bytes.Buffer
	if err := png.Encode(&out, picture); err != nil {
		t.Fatal(err)
	}
	return `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + base64.StdEncoding.EncodeToString(out.Bytes()) + `"}}`
}

// messagesCall is one /v1/messages request, and what came of it.
type messagesCall struct {
	reply      string
	authorized []map[string]any // what the router was asked, each time
	settled    []map[string]any
	provider   string // the messages in the form that a provider of Chat Completions is sent, with {picture} for the picture
	chat       string // and as the routes that read the chat form of the request are given them
}

// messagesProvider keeps what it is given in both forms and says hello, and what
// that used unless it is silent.
type messagesProvider struct {
	sent   chan [2]any
	silent bool
}

func (p messagesProvider) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	wire, err := llm.BuildOpenAICompatibleRequestShape(ctx, req, body, "gpt-5.4-mini", false)
	if err != nil {
		return err
	}
	p.sent <- [2]any{wire["messages"], req.Messages}
	if p.silent {
		_, err := io.WriteString(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","content":[],"model":"test","stop_reason":null}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null}}

event: message_stop
data: {"type":"message_stop"}

`)
		return err
	}
	return writeAnthropicTextTestStream(out, req.Model, "Hello")
}

// withPictures is the JSON of messages, with {picture} for the test's picture.
func withPictures(t *testing.T, messages any) string {
	t.Helper()
	encoded, err := json.Marshal(messages)
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`(data:image/png;base64,|"data":")([A-Za-z0-9+/=]+)`).ReplaceAllStringFunc(string(encoded), func(found string) string {
		at := strings.LastIndexAny(found, `,"`) + 1
		data, _ := base64.StdEncoding.DecodeString(found[at:])
		picture, err := png.Decode(bytes.NewReader(data))
		if err != nil || color.NRGBAModel.Convert(picture.At(0, 0)) != messagesPictureColour {
			t.Errorf("another picture was sent: %v", err)
		}
		return found[:at] + "{picture}"
	})
}

func callMessages(t *testing.T, messages string, stream, keyed bool, refuses func(body map[string]any) (int, string)) messagesCall {
	t.Helper()
	return callMessagesOf(t, messagesProvider{sent: make(chan [2]any, 1)}, messages, stream, keyed, refuses)
}

func callMessagesOf(t *testing.T, provider messagesProvider, messages string, stream, keyed bool, refuses func(body map[string]any) (int, string)) messagesCall {
	t.Helper()
	var call messagesCall
	gateway := trustedrouter.New("http://127.0.0.1", "test-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		status, payload := 200, ""
		switch r.URL.Path {
		case "/internal/gateway/validate":
			payload = `{"data":{"workspace_id":"ws_1","api_key_hash":"key_1"}}`
		case "/internal/gateway/authorize":
			call.authorized = append(call.authorized, body)
			payload = `{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-5.4-mini","endpoint_id":"openai/gpt-5.4-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`
			if code, kind := refuses(body); code != 200 {
				status, payload = code, `{"error":{"message":"refused by the router","type":"`+kind+`"}}`
			}
		case "/internal/gateway/settle":
			call.settled = append(call.settled, body)
			payload = `{"data":{"settled":true,"generation_id":"gen_1","cost_microdollars":1,"model":"openai/gpt-5.4-mini","provider":"openai"}}`
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(payload))}, nil
	})})
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(context.Background(), server, registryForBearer("test-bearer"), provider, nil, nil, gateway, nil)
	}()
	request := fmt.Sprintf(`{"model":"openai/gpt-5.4-mini","max_tokens":32,"provider":{"order":["openai"],"allow_fallbacks":false},"stream":%t,"messages":%s}`, stream, messages)
	key := ""
	if keyed {
		key = "Idempotency-Key: once\r\n"
	}
	go fmt.Fprintf(client, "POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer test-bearer\r\n"+key+"Content-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(request), request)
	reply, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	call.reply = string(reply)
	if len(provider.sent) > 0 {
		sent := <-provider.sent
		call.provider, call.chat = withPictures(t, sent[0]), withPictures(t, sent[1])
	}
	return call
}

// What the router is asked for a request with a picture, and what the provider
// is then sent. A router whose model has no route for pictures refuses them. A
// picture in an old tool result must not end an agent's conversation there.
func TestMessagesWithPictures(t *testing.T) {
	picture := messagesPicture(t)
	const (
		note     = `[An image was here. This model does not accept images.]`
		noRoute  = "model_not_supported"
		call     = `{"role":"assistant","content":[{"type":"tool_use","id":"toolu_7","name":"peek_at","input":{"path":"a cat"}}]}`
		chatCall = `{"role":"assistant","content":"","tool_calls":[{"id":"toolu_7","type":"function","function":{"name":"peek_at","arguments":"{\"path\":\"a cat\"}"}}]}`
	)
	question := `{"role":"user","content":[{"type":"text","text":"whose?"},` + picture + `]}`
	result := func(content string) string {
		return `{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_7","content":[` + content + `]}]}`
	}
	chatPicture := `{"type":"image_url","image_url":{"url":"data:image/png;base64,{picture}"}}`
	chatQuestion := `{"role":"user","content":[{"type":"text","text":"whose?"},` + chatPicture + `]}`
	chatResult := `{"role":"tool","tool_call_id":"toolu_7","content":"Image 1 is in the next user message."},{"role":"user","content":[{"type":"text","text":"Image 1:"},` + chatPicture + `]}`
	plain := `{"role":"user","content":"whose?"}`
	refusal := func(status int, kind string) func(map[string]any) (int, string) {
		return func(map[string]any) (int, string) { return status, kind }
	}
	// Each authorization's modalities and estimate of tokens: 1,024 for a
	// picture, a quarter of the letters of a text, and four for a message.
	const asked, askedHistory, askedBoth, askedNote, askedPlain = "[text image] 1029", "[text image] 1033", "[text image] 2062", "<nil> 22", "<nil> 5"
	for name, tc := range map[string]struct {
		messages string
		refuses  func(body map[string]any) (int, string)
		asked    []string
		status   int
		provider string // what a provider of Chat Completions is sent
		chat     string // the request's chat form, where it is not messages
	}{
		"a question":                          {question, refusal(200, ""), []string{asked}, 200, chatQuestion, ""},
		"a tool result":                       {call + "," + result(picture), refusal(200, ""), []string{askedHistory}, 200, chatCall + "," + chatResult, ""},
		"no picture":                          {plain, textAlone, []string{askedPlain}, 200, plain, ""},
		"a tool result, text alone":           {call + "," + result(picture), textAlone, []string{askedHistory, askedNote}, 200, chatCall + `,{"role":"tool","tool_call_id":"toolu_7","content":"` + note + `"}`, call + "," + result(`{"type":"text","text":"`+note+`"}`)},
		"a question, text alone":              {question, textAlone, []string{asked}, 400, "", ""},
		"a question and a result, text alone": {call + "," + result(picture) + "," + question, textAlone, []string{askedBoth}, 400, "", ""},
		"a tool result, no credit":            {call + "," + result(picture), refusal(402, noRoute), []string{askedHistory}, 402, "", ""},
		"a tool result, a key of another's":   {call + "," + result(picture), refusal(409, "conflict"), []string{askedHistory}, 409, "", ""},
		"a tool result, another refusal":      {call + "," + result(picture), refusal(400, "bad_request"), []string{askedHistory}, 400, "", ""},
		"no picture, no route at all":         {plain, refusal(400, noRoute), []string{askedPlain}, 400, "", ""},
		// Part of what such a result says would be lost without a word.
		"a result with a bare text, text alone":    {call + "," + result(picture+`,"seen"`), textAlone, []string{askedHistory}, 400, "", ""},
		"a result with a result in it, text alone": {call + "," + result(picture) + "," + result(`{"type":"tool_result","tool_use_id":"toolu_8","content":[`+picture+`]}`), textAlone, []string{"[text image] 2061"}, 400, "", ""},
		"a tool result, no route at all":           {call + "," + result(picture), refusal(400, noRoute), []string{askedHistory, askedNote}, 400, "", ""},
		// No picture may stand in these messages, and without one they would be
		// read as if they had none: with a call lost, or with nothing in them.
		"the assistant's result, text alone": {strings.Replace(result(picture), `"user"`, `"assistant"`, 1) + "," + plain, textAlone, []string{"[text image] 1033"}, 400, "", ""},
		"a result and a call, text alone":    {strings.Replace(result(picture), `]}]}`, `]},{"type":"tool_use","id":"toolu_8","name":"peek_at","input":{}}]}`, 1), textAlone, []string{"[text image] 1028"}, 400, "", ""},
	} {
		for _, how := range [][3]bool{{false, true}, {true, true}, {false, false}, {false, true, true}, {true, true, true}} {
			stream, keyed, silent := how[0], how[1], how[2]
			t.Run(fmt.Sprintf("%s/stream=%t/keyed=%t/silent=%t", name, stream, keyed, silent), func(t *testing.T) {
				call := callMessagesOf(t, messagesProvider{make(chan [2]any, 1), silent}, "["+tc.messages+"]", stream, keyed, tc.refuses)
				if !strings.HasPrefix(call.reply, fmt.Sprintf("HTTP/1.1 %d ", tc.status)) {
					t.Fatalf("want status %d, got %s", tc.status, call.reply)
				}
				// The router is never told of the conversation.
				told, err := json.Marshal([]any{call.authorized, call.settled})
				if err != nil {
					t.Fatal(err)
				}
				for _, private := range []string{"whose?", "toolu_7", "peek_at", "a cat", "An image was here", "iVBOR"} {
					if strings.Contains(string(told), private) {
						t.Errorf("the router was told %q in %s", private, told)
					}
				}
				var asked []string
				keys := map[any]bool{}
				for _, body := range call.authorized {
					// Without a key of the caller's, each authorization has one of
					// ours: the refused one held nothing, so none need find it.
					keys[body["idempotency_key"]] = true
					if (body["idempotency_key"] == "once") != keyed || body["idempotency_key"] == "" || body["idempotency_key"] == nil {
						t.Errorf("asked with the key %v", body["idempotency_key"])
					}
					delete(body, "idempotency_key")
					asked = append(asked, fmt.Sprint(body["input_modalities"], " ", body["estimated_input_tokens"]))
					if body["max_output_tokens"] != 32.0 || body["stream"] != stream {
						t.Errorf("asked for %v", body)
					}
					// All else about the second is what the first one was.
					delete(body, "input_modalities")
					delete(body, "estimated_input_tokens")
					if !reflect.DeepEqual(body, call.authorized[0]) {
						t.Errorf("asked first for %v, then for %v", call.authorized[0], body)
					}
				}
				if !keyed && len(keys) != len(call.authorized) {
					t.Errorf("%d authorizations with %d keys", len(call.authorized), len(keys))
				}
				if !slices.Equal(asked, tc.asked) {
					t.Errorf("the router was asked for %q, want %q", asked, tc.asked)
				}
				if tc.status != 200 {
					if len(call.settled) != 0 || call.provider != "" || !strings.Contains(call.reply, "refused by the router") {
						t.Fatalf("a refused request was served or settled, or lost its reason: %+v", call)
					}
					return
				}
				if len(call.settled) != 1 {
					t.Fatalf("settled %d times", len(call.settled))
				}
				input, output := 3.0, 4.0
				if silent { // it is settled as what was sent in the end is estimated
					_, tokens, _ := strings.Cut(strings.ReplaceAll(tc.asked[len(tc.asked)-1], "[text image]", "[]"), " ")
					if _, err := fmt.Sscan(tokens, &input); err != nil {
						t.Fatal(err)
					}
					output = 1
				}
				for field, want := range map[string]any{"authorization_id": "auth_1", "route_type": "messages", "selected_endpoint": "openai/gpt-5.4-mini@openai/prepaid", "actual_input_tokens": input, "actual_output_tokens": output, "usage_estimated": silent, "streamed": stream} {
					if call.settled[0][field] != want {
						t.Errorf("settled with %s %v, want %v", field, call.settled[0][field], want)
					}
				}
				if tc.chat == "" {
					tc.chat = tc.messages
				}
				for form, sent := range map[string][2]string{"provider": {call.provider, tc.provider}, "chat": {call.chat, tc.chat}} {
					var got, want any
					if json.Unmarshal([]byte(sent[0]), &got) != nil || json.Unmarshal([]byte("["+sent[1]+"]"), &want) != nil {
						t.Fatalf("%s: not JSON: %s or %s", form, sent[0], sent[1])
					}
					if want := withPictures(t, want); withPictures(t, got) != want {
						t.Errorf("%s: sent %s\nwant %s", form, sent[0], want)
					}
				}
			})
		}
	}
}

// A sealed batch's item that is run again after it had gone on without its
// pictures finds the hold that it had, which only a request without them has. It
// is charged once. The router may look for the key before it looks for routes, or
// after. Another job's item gets nothing of it.
func TestSealedMessagesWithoutPicturesRunAgainOnTheirHold(t *testing.T) {
	route := againRoute{"/v1/messages", `{"model":"test-model","stream":false,"max_tokens":32,"provider":{"min_privacy":"open"},"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"toolu_7","name":"peek_at","input":{}}]},` +
		`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_7","content":[` + messagesPicture(t) + `]}]}]}`, 4}
	keyFirst := func(asked map[string]any, held bool) (int, string) {
		if held && asked["input_modalities"] != nil {
			return http.StatusConflict, "conflict"
		}
		return textAlone(asked)
	}
	routesFirst := func(asked map[string]any, _ bool) (int, string) { return textAlone(asked) }
	job, other := [32]byte{1}, [32]byte{2}
	for name, tc := range map[string]struct {
		refuses func(map[string]any, bool) (int, string)
		stopped bool
		next    [32]byte
		status  int
		cost    int
		calls   string
	}{
		"stopped, the key first":     {keyFirst, true, job, 200, route.nextCost(), "authorize! authorize authorize! authorize settle"},
		"stopped, the routes first":  {routesFirst, true, job, 200, route.nextCost(), "authorize! authorize authorize! authorize settle"},
		"settled, the key first":     {keyFirst, false, job, 200, route.firstCost(), "authorize! authorize settle authorize! authorize settle"},
		"another job, the key first": {keyFirst, true, other, 409, 0, "authorize! authorize authorize! authorize"},
	} {
		t.Run(name, func(t *testing.T) {
			isolateProviderCircuits(t)
			ledger := &itemLedger{refuses: tc.refuses}
			gateway := ledger.gateway(t)
			asked := make(chan struct{}, 8)
			run, stop := context.WithCancel(t.Context())
			defer stop()
			if tc.stopped {
				go func() {
					<-asked
					stop()
				}()
			}
			status, body, err := route.execute(againItem(run, job), gateway, &attemptLLM{asked: asked, waits: tc.stopped, input: 12, output: route.output})
			if ended := err == nil && status == http.StatusOK; ended == tc.stopped {
				t.Fatalf("the first attempt = (%d, %s, %v)", status, body, err)
			}
			again := againItem(t.Context(), tc.next)
			status, body, err = route.execute(again, gateway, &attemptLLM{asked: asked, input: 20, output: 2 * route.output})
			if err != nil || status != tc.status {
				t.Fatalf("the next attempt = (%d, %s, %v), want %d", status, body, err, tc.status)
			}
			if status == http.StatusOK {
				route.wantCost(t, again, status, body, tc.cost)
			}
			ledger.mu.Lock()
			defer ledger.mu.Unlock()
			if calls := strings.Join(ledger.calls, " "); calls != tc.calls || ledger.cost != tc.cost {
				t.Fatalf("the router was asked %q and charged %d, want %q and %d", calls, ledger.cost, tc.calls, tc.cost)
			}
			if ledger.asked["input_modalities"] != nil {
				t.Errorf("the hold is for %v", ledger.asked)
			}
		})
	}
}

func textAlone(body map[string]any) (int, string) {
	if body["input_modalities"] != nil {
		return http.StatusBadRequest, "model_not_supported"
	}
	return http.StatusOK, ""
}

// The routes that serve a request without its pictures are remembered for such
// requests and their size, and not for one that needs a route for pictures.
func TestMessagesWithoutPicturesKeepNoRoutesForPictures(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	remembered := func(messages string, refuses func(map[string]any) (int, string)) map[string]int {
		resetProviderCircuitsForTest(t, func() time.Time { return now })
		failCircuitAttempt(t, providerCircuits, llm.InvokeOptions{Provider: "openai", Model: "openai/gpt-5.4-mini"}, providerCircuitTenant(&trustedrouter.Authorization{WorkspaceID: "ws_1"}))
		callMessages(t, messages, false, true, refuses)
		providerCircuits.mu.Lock()
		defer providerCircuits.mu.Unlock()
		demands := map[string]int{}
		for key, routes := range providerCircuits.routes {
			demands[key] = routes.minDemand
		}
		return demands
	}
	result := `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_7","content":[` + messagesPicture(t) + `]}]}]`
	withPictures := remembered(result, func(map[string]any) (int, string) { return http.StatusOK, "" })
	text := remembered(`[{"role":"user","content":"whose?"}]`, textAlone)
	without := remembered(result, textAlone)
	if len(withPictures) != 1 || len(text) != 1 || len(without) != 1 {
		t.Fatalf("remembered %v, %v and %v, want one set of routes each", withPictures, text, without)
	}
	for key := range text {
		if _, ok := withPictures[key]; ok {
			t.Error("requests with and without pictures share their routes")
		}
		// 13 tokens for the note, four for the message and 32 for the answer.
		if without[key] != 49 {
			t.Errorf("the routes are remembered as %v, want 49 under %s", without, key)
		}
	}
}

// The routes that serve a request without its pictures may all be known to be
// down. It is then refused as one that never had a picture is: without a hold.
func TestMessagesWithoutPicturesAskForNoRouteThatIsDown(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	resetProviderCircuitsForTest(t, func() time.Time { return now })
	option := llm.InvokeOptions{Provider: "openai", Model: "openai/gpt-5.4-mini", EndpointID: "openai/gpt-5.4-mini@openai/prepaid"}
	tenant := providerCircuitTenant(&trustedrouter.Authorization{WorkspaceID: "ws_1"})
	// One failure, so that the routes of the next request are remembered.
	failCircuitAttempt(t, providerCircuits, option, tenant)
	text := `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_7","content":"[An image was here. This model does not accept images.]"}]}]`
	if call := callMessages(t, text, false, true, textAlone); len(call.authorized) != 1 || len(call.settled) != 1 {
		t.Fatalf("control: a request without pictures was not served: %+v", call)
	}
	for range providerCircuits.threshold {
		failCircuitAttempt(t, providerCircuits, option, tenant)
	}
	if !circuitBlocked(providerCircuits, option, tenant) {
		t.Fatal("control: the route is not known to be down")
	}
	call := callMessages(t, `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_7","content":[`+messagesPicture(t)+`]}]}]`, false, true, textAlone)
	if len(call.authorized) != 1 || call.authorized[0]["input_modalities"] == nil {
		t.Errorf("the router was asked for %v, want one request with pictures alone", call.authorized)
	}
	if !strings.HasPrefix(call.reply, "HTTP/1.1 503 ") || call.provider != "" {
		t.Errorf("got %s", call.reply)
	}
}
