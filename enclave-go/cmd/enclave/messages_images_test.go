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
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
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
	provider   string // the messages that the provider was sent, with {picture} for the picture
}

func callMessages(t *testing.T, messages string, stream bool, refuses func(body map[string]any) (int, string)) messagesCall {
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
	provider := historyProjectionProvider{wire: make(chan map[string]any, 1)}
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(context.Background(), server, registryForBearer("test-bearer"), provider, nil, nil, gateway, nil)
	}()
	request := fmt.Sprintf(`{"model":"openai/gpt-5.4-mini","max_tokens":32,"stream":%t,"messages":%s}`, stream, messages)
	go fmt.Fprintf(client, "POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer test-bearer\r\nIdempotency-Key: once\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(request), request)
	reply, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	call.reply = string(reply)
	if len(provider.wire) > 0 {
		encoded, err := json.Marshal((<-provider.wire)["messages"])
		if err != nil {
			t.Fatal(err)
		}
		call.provider = regexp.MustCompile(`data:image/png;base64,[A-Za-z0-9+/=]+`).ReplaceAllStringFunc(string(encoded), func(url string) string {
			data, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(url, "data:image/png;base64,"))
			picture, err := png.Decode(bytes.NewReader(data))
			if err != nil || color.NRGBAModel.Convert(picture.At(0, 0)) != messagesPictureColour {
				t.Errorf("the provider was sent another picture: %v", err)
			}
			return "{picture}"
		})
	}
	return call
}

// What the router is asked for a request with a picture, and what the provider
// is then sent. A router whose model has no route for pictures refuses them. A
// picture in an old tool result must not end an agent's conversation there.
func TestMessagesWithPictures(t *testing.T) {
	picture := messagesPicture(t)
	question := `[{"role":"user","content":[{"type":"text","text":"what?"},` + picture + `]}]`
	history := `{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"read","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[` + picture + `]}]}`
	refusal := func(status int, kind string) func(map[string]any) (int, string) {
		return func(map[string]any) (int, string) { return status, kind }
	}
	// Each authorization's modalities and estimate of tokens: 1,024 for a
	// picture, a quarter of the letters of a text, and four for a message.
	const (
		asked, askedHistory, askedBoth, askedNote = "[text image] 1029", "[text image] 1033", "[text image] 2062", "<nil> 22"
		note                                      = `[An image was here. This model does not accept images.]`
		noRoute                                   = "model_not_supported"
	)
	for name, tc := range map[string]struct {
		messages string
		refuses  func(body map[string]any) (int, string)
		asked    []string
		status   int
		sent     string // within what the provider is sent
	}{
		"a question":                          {question, refusal(200, ""), []string{asked}, 200, `[{"text":"what?","type":"text"},{"image_url":{"url":"{picture}"},"type":"image_url"}]`},
		"a tool result":                       {`[` + history + `]`, refusal(200, ""), []string{askedHistory}, 200, `{"image_url":{"url":"{picture}"},"type":"image_url"}`},
		"no picture":                          {`[{"role":"user","content":"what?"}]`, textAlone, []string{"<nil> 5"}, 200, `"what?"`},
		"a tool result, text alone":           {`[` + history + `]`, textAlone, []string{askedHistory, askedNote}, 200, note},
		"a question, text alone":              {question, textAlone, []string{asked}, 400, ""},
		"a question and a result, text alone": {`[` + history + `,` + question[1:], textAlone, []string{askedBoth}, 400, ""},
		"a tool result, no credit":            {`[` + history + `]`, refusal(402, noRoute), []string{askedHistory}, 402, ""},
		"a tool result, another refusal":      {`[` + history + `]`, refusal(400, "bad_request"), []string{askedHistory}, 400, ""},
		"no picture, no route at all":         {`[{"role":"user","content":"what?"}]`, refusal(400, noRoute), []string{"<nil> 5"}, 400, ""},
		"a tool result, no route at all":      {`[` + history + `]`, refusal(400, noRoute), []string{askedHistory, askedNote}, 400, ""},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", name, stream), func(t *testing.T) {
				call := callMessages(t, tc.messages, stream, tc.refuses)
				if !strings.HasPrefix(call.reply, fmt.Sprintf("HTTP/1.1 %d ", tc.status)) {
					t.Fatalf("want status %d, got %s", tc.status, call.reply)
				}
				var asked []string
				key, _ := call.authorized[0]["idempotency_key"].(string)
				for _, body := range call.authorized {
					asked = append(asked, fmt.Sprint(body["input_modalities"], " ", body["estimated_input_tokens"]))
					if key == "" || body["idempotency_key"] != key {
						t.Errorf("one request was authorized under %q and %q", key, body["idempotency_key"])
					}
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
				for field, want := range map[string]any{"authorization_id": "auth_1", "route_type": "messages", "selected_endpoint": "openai/gpt-5.4-mini@openai/prepaid", "actual_input_tokens": 3.0, "actual_output_tokens": 4.0, "streamed": stream} {
					if call.settled[0][field] != want {
						t.Errorf("settled with %s %v, want %v", field, call.settled[0][field], want)
					}
				}
				if !strings.Contains(call.provider, tc.sent) || strings.Count(call.provider, "{picture}") != strings.Count(tc.sent, "{picture}") || strings.Contains(call.provider, "base64") {
					t.Errorf("the provider was sent %s, want %s in it", call.provider, tc.sent)
				}
			})
		}
	}
}

func textAlone(body map[string]any) (int, string) {
	if body["input_modalities"] != nil {
		return http.StatusBadRequest, "model_not_supported"
	}
	return http.StatusOK, ""
}

// The routes that serve a request without its pictures are remembered for such
// requests, and not for one that needs a route which takes pictures.
func TestMessagesWithoutPicturesKeepNoRoutesForPictures(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	resetProviderCircuitsForTest(t, func() time.Time { return now })
	tenant := providerCircuitTenant(&trustedrouter.Authorization{WorkspaceID: "ws_1"})
	remembered := func() int {
		providerCircuits.mu.Lock()
		defer providerCircuits.mu.Unlock()
		return len(providerCircuits.routes)
	}
	failCircuitAttempt(t, providerCircuits, llm.InvokeOptions{Provider: "openai", Model: "openai/gpt-5.4-mini"}, tenant)
	callMessages(t, `[{"role":"user","content":"what?"}]`, false, textAlone)
	if remembered() != 1 {
		t.Fatalf("%d sets of routes after a request without pictures, want 1", remembered())
	}
	failCircuitAttempt(t, providerCircuits, llm.InvokeOptions{Provider: "openai", Model: "openai/gpt-5.4-mini"}, tenant)
	call := callMessages(t, `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[`+messagesPicture(t)+`]}]}]`, false, textAlone)
	if len(call.authorized) != 2 || remembered() != 1 {
		t.Errorf("asked %d times, %d sets of routes, want 2 and 1", len(call.authorized), remembered())
	}
}
