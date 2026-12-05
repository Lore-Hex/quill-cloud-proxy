package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	upstreamIdentityMessageID = "msg_bdrk_01UpstreamIdentity"
	upstreamIdentityModel     = "claude-upstream-identity-2099"
	routedIdentityModel       = "anthropic/claude-routed-identity"
	hiddenIdentityModel       = "private/proxy-model"
)

// upstreamIdentityLLM is a native Anthropic relay whose message_start carries
// the provider's own message ID and model name.
type upstreamIdentityLLM struct{}

func (upstreamIdentityLLM) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	_, err := fmt.Fprintf(out, `event: message_start
data: {"type":"message_start","message":{"id":%q,"type":"message","role":"assistant","content":[],"model":%q,"stop_reason":null,"usage":{"input_tokens":14,"output_tokens":1}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":6}}

event: message_stop
data: {"type":"message_stop"}

`, upstreamIdentityMessageID, upstreamIdentityModel)
	return err
}

// Private-proxy and custom-model routes hide what serves them. No reply on
// any route or format carries the provider's message ID or model name, or the
// routed model; the
// native Messages stream's message_start carries the gateway's message ID
// (the one settlement records) and the public model name. A public native
// stream still relays the provider's message_start unchanged.
func TestHiddenRoutesDoNotRelayUpstreamIdentity(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	for _, access := range []string{"public", "private-proxy", "custom-model"} {
		for _, route := range []string{"messages", "chat.completions", "responses"} {
			for _, stream := range []bool{false, true} {
				// serveMessages authorizes for itself, and authorization refuses a
				// custom model (410, retired) before any reply is written.
				if route == "messages" && access == "custom-model" {
					continue
				}
				t.Run(fmt.Sprintf("%s/%s/stream=%t", access, route, stream), func(t *testing.T) {
					settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 100)}
					auth := costReportingAuthorization()
					auth.AuthorizationID, auth.Model = "identity-auth", routedIdentityModel
					switch access {
					case "private-proxy":
						auth.HidePublicMetadata, auth.ResponseModel = true, hiddenIdentityModel
					case "custom-model":
						auth.CustomModel, auth.RequestedModel, auth.ResponseModel = &trustedrouter.CustomModel{ID: "custom/legal-review"}, "custom/legal-review", "custom/legal-review"
					}
					var settleRequestIDs []string
					gateway := trustedrouter.New("http://127.0.0.1:18080", "test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						body := ""
						switch r.URL.Path {
						case "/internal/gateway/authorize":
							encoded, _ := json.Marshal(map[string]any{"data": auth})
							body = string(encoded)
						case "/internal/gateway/settle":
							var wire struct {
								RequestID string `json:"request_id"`
							}
							if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
								t.Error(err)
							}
							settleRequestIDs = append(settleRequestIDs, wire.RequestID)
							body = `{"data":{"cost_microdollars":21,"disposition":"finalized"}}`
						default:
							t.Errorf("unexpected path %s", r.URL.Path)
							return &http.Response{StatusCode: 500, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
						}
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
					})})
					req := &types.OpenAIChatRequest{Model: routedIdentityModel, Stream: stream, StreamOptions: &types.ChatStreamOptions{IncludeUsage: true}, Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}}}
					options := []llm.InvokeOptions{{Model: routedIdentityModel, Provider: "anthropic", EndpointID: "served"}}
					var out bytes.Buffer
					switch {
					case route == "messages":
						body := []byte(fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, routedIdentityModel, stream))
						serveMessages(context.Background(), &out, upstreamIdentityLLM{}, body, gateway, nil, "test-key", "", "upstream-identity", requestAttributionHeaders{})
					case stream:
						serveStreaming(context.Background(), &out, upstreamIdentityLLM{}, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, time.Now(), nil, route, "upstream-identity", routedIdentityModel)
					case route == "responses":
						serveResponsesNonStreaming(context.Background(), &out, upstreamIdentityLLM{}, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, time.Now(), nil, "upstream-identity", routedIdentityModel)
					default:
						serveChatNonStreaming(context.Background(), &out, upstreamIdentityLLM{}, req, &types.AnthropicMessagesRequest{}, options, gateway, auth, nil, time.Now(), nil, "upstream-identity", routedIdentityModel)
					}
					response, err := http.ReadResponse(bufio.NewReader(&out), nil)
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(response.Body)
					response.Body.Close()
					if err != nil || response.StatusCode != 200 {
						t.Fatalf("status = %d, err = %v: %s", response.StatusCode, err, body)
					}
					if len(settleRequestIDs) != 1 || settleRequestIDs[0] == "" {
						t.Fatalf("settle request IDs = %q", settleRequestIDs)
					}
					if access == "public" {
						// A public native stream relays the provider's message_start as is.
						if route == "messages" && stream && (!bytes.Contains(body, []byte(upstreamIdentityMessageID)) || !bytes.Contains(body, []byte(upstreamIdentityModel))) {
							t.Fatalf("public native stream changed the provider's message_start: %s", body)
						}
						return
					}
					for _, leak := range []string{upstreamIdentityMessageID, upstreamIdentityModel, routedIdentityModel} {
						if bytes.Contains(body, []byte(leak)) {
							t.Fatalf("hidden route leaked %q: %s", leak, body)
						}
					}
					if route != "messages" {
						return
					}
					// The Messages reply names the gateway's message and the public model.
					var message map[string]any
					if stream {
						for _, line := range strings.Split(string(body), "\n") {
							var event map[string]any
							if strings.HasPrefix(line, "data: {") && json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event) == nil && event["type"] == "message_start" {
								message, _ = event["message"].(map[string]any)
							}
						}
					} else if err := json.Unmarshal(body, &message); err != nil {
						t.Fatal(err)
					}
					if message["id"] != settleRequestIDs[0] || !strings.HasPrefix(settleRequestIDs[0], "msg_") || message["model"] != hiddenIdentityModel {
						t.Fatalf("message id = %v, model = %v; want id %q, model %q: %s", message["id"], message["model"], settleRequestIDs[0], hiddenIdentityModel, body)
					}
				})
			}
		}
	}
}

func TestHidesUpstreamIdentity(t *testing.T) {
	for _, tc := range []struct {
		auth *trustedrouter.Authorization
		want bool
	}{
		{nil, false},
		{&trustedrouter.Authorization{}, false},
		{&trustedrouter.Authorization{HidePublicMetadata: true}, true},
		{&trustedrouter.Authorization{CustomModel: &trustedrouter.CustomModel{ID: "custom/legal-review"}}, true},
	} {
		if got := hidesUpstreamIdentity(tc.auth); got != tc.want {
			t.Fatalf("hidesUpstreamIdentity(%+v) = %t, want %t", tc.auth, got, tc.want)
		}
	}
}
