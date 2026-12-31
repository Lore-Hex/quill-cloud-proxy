package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	messagesPicture     = `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAAEElEQVR4nGL6z8AACAAA//8DCQECWLbVUAAAAABJRU5ErkJggg=="}}`
	messagesPictureURL  = `data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAAEElEQVR4nGL6z8AACAAA//8DCQECWLbVUAAAAABJRU5ErkJggg==`
	messagesPictureNote = `[An image was here. This model does not accept images.]`
)

// What the router is asked for a request with a picture, and what the provider
// is then sent. A router whose model has no route for pictures refuses them. A
// picture in an old tool result must not end an agent's conversation there.
func TestMessagesWithPictures(t *testing.T) {
	const modalities = `["text","image"]`
	question := `[{"role":"user","content":[{"type":"text","text":"what?"},` + messagesPicture + `]}]`
	history := `{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"read","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[` + messagesPicture + `]}]}`
	for name, tc := range map[string]struct {
		messages string
		refuses  func(body map[string]any) int // the router's status
		asked    []string                      // the modalities of each authorization
		status   int
		sent     string // within what the provider is sent
	}{
		"a question":                          {question, takesPictures, []string{modalities}, 200, messagesPictureURL},
		"a tool result":                       {`[` + history + `]`, takesPictures, []string{modalities}, 200, messagesPictureURL},
		"no picture":                          {`[{"role":"user","content":"what?"}]`, textAlone, []string{"null"}, 200, "what?"},
		"a tool result, text alone":           {`[` + history + `]`, textAlone, []string{modalities, "null"}, 200, messagesPictureNote},
		"a question, text alone":              {question, textAlone, []string{modalities}, 400, ""},
		"a question and a result, text alone": {`[` + history + `,` + question[1:], textAlone, []string{modalities}, 400, ""},
		"a tool result, no credit":            {`[` + history + `]`, func(map[string]any) int { return 402 }, []string{modalities}, 402, ""},
		"no picture, no route at all":         {`[{"role":"user","content":"what?"}]`, func(map[string]any) int { return 400 }, []string{"null"}, 400, ""},
		"a tool result, no route at all":      {`[` + history + `]`, func(map[string]any) int { return 400 }, []string{modalities, "null"}, 400, ""},
	} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", name, stream), func(t *testing.T) {
				var asked, keys []string
				settled := 0
				gateway := trustedrouter.New("http://127.0.0.1", "test-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					status, payload := 200, ""
					switch r.URL.Path {
					case "/internal/gateway/validate":
						payload = `{"data":{"workspace_id":"ws_1","api_key_hash":"key_1"}}`
					case "/internal/gateway/authorize":
						var body map[string]any
						if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
							t.Error(err)
						}
						named, _ := json.Marshal(body["input_modalities"])
						asked, keys = append(asked, string(named)), append(keys, fmt.Sprint(body["idempotency_key"]))
						payload = `{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-5.4-mini","endpoint_id":"openai/gpt-5.4-mini@openai/prepaid","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`
						if status = tc.refuses(body); status != 200 {
							payload = `{"error":{"message":"refused by the router","type":"invalid_request"}}`
						}
					case "/internal/gateway/settle":
						settled++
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
				request := fmt.Sprintf(`{"model":"openai/gpt-5.4-mini","max_tokens":32,"stream":%t,"messages":%s}`, stream, tc.messages)
				go fmt.Fprintf(client, "POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer test-bearer\r\nIdempotency-Key: once\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(request), request)
				reply, err := io.ReadAll(client)
				if err != nil {
					t.Fatal(err)
				}
				<-done
				if !bytes.HasPrefix(reply, fmt.Appendf(nil, "HTTP/1.1 %d ", tc.status)) {
					t.Fatalf("want status %d, got %s", tc.status, reply)
				}
				if fmt.Sprint(asked) != fmt.Sprint(tc.asked) {
					t.Errorf("the router was asked for %v, want %v", asked, tc.asked)
				}
				if keys[0] != keys[len(keys)-1] {
					t.Errorf("one request was authorized under two keys: %v", keys)
				}
				if tc.status != 200 {
					if settled != 0 || len(provider.wire) != 0 || !strings.Contains(string(reply), "refused by the router") {
						t.Fatalf("a refused request was served or settled, or lost its reason: %s", reply)
					}
					return
				}
				encoded, _ := json.Marshal((<-provider.wire)["messages"])
				if !strings.Contains(string(encoded), tc.sent) || settled != 1 {
					t.Errorf("settled %d times; the provider was sent %s, want %s in it", settled, encoded, tc.sent)
				}
				if tc.sent != messagesPictureURL && strings.Contains(string(encoded), "base64") {
					t.Errorf("a route for text alone was sent a picture: %s", encoded)
				}
			})
		}
	}
}

func takesPictures(map[string]any) int { return http.StatusOK }

func textAlone(body map[string]any) int {
	if body["input_modalities"] != nil {
		return http.StatusBadRequest
	}
	return http.StatusOK
}
