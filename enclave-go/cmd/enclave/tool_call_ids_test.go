package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/toolcallid"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const providerToolID = "toolu_bdrk_01ProviderToolCall"

func testToolCallKeyring(t *testing.T) string {
	t.Helper()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	return "3:" + base64.RawURLEncoding.EncodeToString(secret)
}

// useToolCallIDs installs a keyring for one test and restores "off" after.
func useToolCallIDs(t *testing.T, spec, wrap string) {
	t.Helper()
	configureToolCallIDs(spec, wrap)
	t.Cleanup(func() { toolCallIDs.Store(nil) })
}

// toolCallIDLLM answers every turn with one tool_use block carrying the
// provider's own ID, and records what each turn sent upstream.
type toolCallIDLLM struct {
	mu   sync.Mutex
	sent []string
}

func (f *toolCallIDLLM) InvokeStreaming(_ context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	upstream, _ := json.Marshal(map[string]any{"req": req, "body": body})
	f.mu.Lock()
	f.sent = append(f.sent, string(upstream))
	f.mu.Unlock()
	_, err := io.WriteString(out, `event: message_start
data: {"type":"message_start","message":{"id":"msg_upstream","type":"message","role":"assistant","content":[],"model":"claude-upstream","usage":{"input_tokens":9,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"`+providerToolID+`","name":"lookup","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"q\":\"x\"}"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}

event: message_stop
data: {"type":"message_stop"}

`)
	return err
}

func (f *toolCallIDLLM) lastSent() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.sent) == 0 {
		return ""
	}
	return f.sent[len(f.sent)-1]
}

// toolCallGateway authorizes every request for one route and records each
// settle body.
type toolCallGateway struct {
	mu      sync.Mutex
	hidden  bool
	settles []map[string]any
}

func (g *toolCallGateway) serve(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			authorization := map[string]any{
				"authorization_id": "auth_tool_ids", "workspace_id": "ws_1", "api_key_hash": "key_1",
				"model": "anthropic/claude-routed", "endpoint_id": "served", "provider": "anthropic",
				"usage_type": "Credits", "limit_usage_type": "Credits", "route_candidates": []any{},
			}
			if g.hidden {
				authorization["hide_public_metadata"], authorization["response_model"] = true, "private/proxy-model"
			}
			encoded, _ := json.Marshal(map[string]any{"data": authorization})
			_, _ = w.Write(encoded)
		case "/internal/gateway/settle":
			var settle map[string]any
			_ = json.Unmarshal(body, &settle)
			g.mu.Lock()
			g.settles = append(g.settles, settle)
			g.mu.Unlock()
			_, _ = io.WriteString(w, `{"data":{"settled":true,"generation_id":"generation","cost_microdollars":12}}`)
		case "/internal/gateway/refund":
			_, _ = io.WriteString(w, `{"data":{"refunded":true}}`)
		default:
			t.Errorf("unexpected control-plane path %s", r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	}))
}

func postThroughEnclave(t *testing.T, client llm.Client, gateway *trustedrouter.Client, path, body string) string {
	t.Helper()
	serverConn, conn := net.Pipe()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	go serveOne(context.Background(), serverConn, auth.New(nil), client, nil, nil, gateway, nil)
	if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nAuthorization: Bearer test-user-bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	out, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("%s: status %d, err %v: %s", path, response.StatusCode, err, out)
	}
	return string(out)
}

// replyToolIDs returns the IDs the client sees for the one tool call: the ID it
// replays and, for Responses, the item id.
func replyToolIDs(t *testing.T, route string, stream bool, body string) (replayed, item string) {
	t.Helper()
	var docs []map[string]any
	if stream {
		for _, line := range strings.Split(body, "\n") {
			var event map[string]any
			if strings.HasPrefix(line, "data: {") && json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event) == nil {
				docs = append(docs, event)
			}
		}
	} else {
		var doc map[string]any
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatal(err)
		}
		docs = append(docs, doc)
	}
	for _, doc := range docs {
		switch route {
		case "/v1/chat/completions":
			key := "message"
			if stream {
				key = "delta"
			}
			for _, raw := range asList(doc["choices"]) {
				message, _ := raw.(map[string]any)[key].(map[string]any)
				for _, call := range asList(message["tool_calls"]) {
					if id, _ := call.(map[string]any)["id"].(string); id != "" {
						return id, ""
					}
				}
			}
		case "/v1/responses":
			response := doc
			if stream {
				if doc["type"] != "response.completed" {
					continue
				}
				response, _ = doc["response"].(map[string]any)
			}
			for _, raw := range asList(response["output"]) {
				if item, _ := raw.(map[string]any); item["type"] == "function_call" {
					return item["call_id"].(string), item["id"].(string)
				}
			}
		case "/v1/messages":
			blocks := asList(doc["content"])
			if stream {
				blocks = []any{doc["content_block"]}
			}
			for _, raw := range blocks {
				if block, _ := raw.(map[string]any); block["type"] == "tool_use" {
					return block["id"].(string), ""
				}
			}
		}
	}
	t.Fatalf("%s reply has no tool call: %s", route, body)
	return "", ""
}

func asList(value any) []any {
	list, _ := value.([]any)
	return list
}

func toolCallTurnBodies(route string, stream bool, replayed, item string) (first, second string) {
	switch route {
	case "/v1/chat/completions":
		tools := `"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]`
		first = fmt.Sprintf(`{"model":"anthropic/claude-routed","stream":%t,%s,"messages":[{"role":"user","content":"hi"}]}`, stream, tools)
		second = fmt.Sprintf(`{"model":"anthropic/claude-routed","stream":%t,%s,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"","tool_calls":[{"id":%q,"type":"function","function":{"name":"lookup","arguments":"{\"q\":\"x\"}"}}]},{"role":"tool","tool_call_id":%q,"content":"42"}]}`, stream, tools, replayed, replayed)
	case "/v1/responses":
		tools := `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}]`
		first = fmt.Sprintf(`{"model":"anthropic/claude-routed","stream":%t,%s,"input":"hi"}`, stream, tools)
		second = fmt.Sprintf(`{"model":"anthropic/claude-routed","stream":%t,%s,"input":[{"role":"user","content":"hi"},{"type":"function_call","id":%q,"call_id":%q,"name":"lookup","arguments":"{\"q\":\"x\"}"},{"type":"function_call_output","call_id":%q,"output":"42"}]}`, stream, tools, item, replayed, replayed)
	case "/v1/messages":
		tools := `"tools":[{"name":"lookup","input_schema":{"type":"object"}}]`
		first = fmt.Sprintf(`{"model":"anthropic/claude-routed","max_tokens":32,"stream":%t,%s,"messages":[{"role":"user","content":"hi"}]}`, stream, tools)
		second = fmt.Sprintf(`{"model":"anthropic/claude-routed","max_tokens":32,"stream":%t,%s,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"tool_use","id":%q,"name":"lookup","input":{"q":"x"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":%q,"content":"42"}]}]}`, stream, tools, replayed, replayed)
	}
	return first, second
}

// End to end through the HTTP server: on a hidden route with wrapping on, no
// reply in any shape carries the provider's tool-call ID; the client replays
// the gateway ID it got, and the upstream receives the provider's ID in both
// the assistant turn and the tool result. Public routes, and hidden routes
// with wrapping off, relay the provider ID as before. Settlement is identical
// with wrapping on and off.
func TestToolCallIDsWrapAndReplayEndToEnd(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	originalQueue := settlementRetries
	t.Cleanup(func() { settlementRetries = originalQueue })
	spec := testToolCallKeyring(t)
	for _, route := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages"} {
		for _, stream := range []bool{false, true} {
			settleByMode := map[string][]map[string]any{}
			for _, mode := range []string{"public", "hidden-wrap-off", "hidden"} {
				t.Run(fmt.Sprintf("%s/stream=%t/%s", route, stream, mode), func(t *testing.T) {
					settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 100)}
					wrapFlag := "on"
					if mode == "hidden-wrap-off" {
						wrapFlag = ""
					}
					useToolCallIDs(t, spec, wrapFlag)
					control := &toolCallGateway{hidden: mode != "public"}
					server := control.serve(t)
					defer server.Close()
					gateway := trustedrouter.New(server.URL, "internal-token", server.Client())
					client := &toolCallIDLLM{}

					first, _ := toolCallTurnBodies(route, stream, "", "")
					reply := postThroughEnclave(t, client, gateway, route, first)
					replayed, item := replyToolIDs(t, route, stream, reply)
					if mode != "hidden" {
						if replayed != providerToolID || (item != "" && item != providerToolID) {
							t.Fatalf("%s reply changed the provider ID: %q %q", mode, replayed, item)
						}
					} else {
						prefix := toolcallid.CallPrefix
						if route == "/v1/messages" {
							prefix = toolcallid.MessagesPrefix
						}
						if strings.Contains(reply, providerToolID) || strings.Contains(reply, "bdrk") || !strings.HasPrefix(replayed, prefix+"tr1") {
							t.Fatalf("hidden reply carries the provider ID or a wrong prefix (%q): %s", replayed, reply)
						}
						if route == "/v1/responses" && (!strings.HasPrefix(item, toolcallid.ItemPrefix+"tr1") || item == replayed) {
							t.Fatalf("Responses item id = %q", item)
						}
					}

					_, second := toolCallTurnBodies(route, stream, replayed, item)
					postThroughEnclave(t, client, gateway, route, second)
					sent := client.lastSent()
					// The assistant call and the tool result both reach the
					// upstream with the provider's ID, and nothing wrapped does.
					if got := strings.Count(sent, providerToolID); got != 4 {
						t.Fatalf("upstream got %d provider IDs, want 4 (call and result, in the chat and Anthropic bodies) for %s: %s", got, mode, sent)
					}
					if mode == "hidden" && strings.Contains(sent, replayed) {
						t.Fatalf("upstream received the gateway ID %q: %s", replayed, sent)
					}

					control.mu.Lock()
					settles := control.settles
					control.mu.Unlock()
					if len(settles) != 2 {
						t.Fatalf("settles = %d", len(settles))
					}
					settleByMode[mode] = settles
				})
			}
			// Wrapping changes only what the client sees: settlement is the same
			// with it on and off, apart from per-request IDs and timings.
			on, off := settleByMode["hidden"], settleByMode["hidden-wrap-off"]
			if len(on) != 2 || len(off) != 2 {
				continue
			}
			for i := range on {
				a, b := stableSettle(on[i]), stableSettle(off[i])
				if a != b {
					t.Fatalf("%s stream=%t settle %d differs with wrapping on:\n%s\n%s", route, stream, i, a, b)
				}
			}
		}
	}
}

func stableSettle(settle map[string]any) string {
	copied := map[string]any{}
	for key, value := range settle {
		switch key {
		case "request_id", "gateway_request_id", "elapsed_seconds", "first_token_seconds":
			continue
		}
		copied[key] = value
	}
	encoded, _ := json.Marshal(copied)
	return string(encoded)
}

func TestHidesToolCallIDs(t *testing.T) {
	for _, tc := range []struct {
		auth *trustedrouter.Authorization
		want bool
	}{
		{nil, false},
		{&trustedrouter.Authorization{}, false},
		{&trustedrouter.Authorization{HidePublicMetadata: true}, true},
		{&trustedrouter.Authorization{CustomModel: &trustedrouter.CustomModel{ID: "custom/legal-review"}}, true},
	} {
		if got := hidesToolCallIDs(tc.auth); got != tc.want {
			t.Fatalf("hidesToolCallIDs(%+v) = %t, want %t", tc.auth, got, tc.want)
		}
	}
}

// The wrapper exists only with a keyring, wrapping on, and a hidden route;
// a malformed keyring turns everything off, including unwrapping.
func TestToolCallIDWrapperGating(t *testing.T) {
	spec := testToolCallKeyring(t)
	hidden := &trustedrouter.Authorization{HidePublicMetadata: true}
	custom := &trustedrouter.Authorization{CustomModel: &trustedrouter.CustomModel{ID: "custom/legal-review"}}
	for _, tc := range []struct {
		spec, wrap string
		auth       *trustedrouter.Authorization
		wraps      bool
		unwraps    bool
	}{
		{"", "on", hidden, false, false},
		{"3:short", "on", hidden, false, false},
		{spec, "", hidden, false, true},
		{spec, "off", hidden, false, true},
		{spec, "on", &trustedrouter.Authorization{}, false, true},
		{spec, "on", hidden, true, true},
		{spec, "on", custom, true, true},
	} {
		useToolCallIDs(t, spec, "on")
		wrapped := toolCallIDWrapper(hidden)(toolcallid.CallPrefix, "call_upstream")
		configureToolCallIDs(tc.spec, tc.wrap)
		if got := toolCallIDWrapper(tc.auth) != nil; got != tc.wraps {
			t.Fatalf("%+v: wrapper present = %t", tc, got)
		}
		req := &types.OpenAIChatRequest{Messages: []types.OpenAIChatMessage{{Role: "tool", ToolCallID: wrapped}}}
		unwrapChatToolCallIDs(req)
		if got := req.Messages[0].ToolCallID == "call_upstream"; got != tc.unwraps {
			t.Fatalf("%+v: unwrapped = %t", tc, got)
		}
	}
}

// Unwrapping restores every replay field, copies what it changes, and leaves
// IDs it did not wrap alone.
func TestUnwrapRequestHistory(t *testing.T) {
	useToolCallIDs(t, testToolCallKeyring(t), "on")
	wrap := toolCallIDWrapper(&trustedrouter.Authorization{HidePublicMetadata: true})
	wrappedCall, wrappedTool := wrap(toolcallid.CallPrefix, "call_upstream"), wrap(toolcallid.MessagesPrefix, providerToolID)

	clientMessages := []types.OpenAIChatMessage{
		{Role: "assistant", ToolCalls: []types.OpenAIToolCall{{ID: wrappedCall}, {ID: "call_client_made"}}},
		{Role: "tool", ToolCallID: wrappedCall},
		{Role: "tool", ToolCallID: "call_client_made"},
	}
	req := &types.OpenAIChatRequest{
		Messages: clientMessages,
		Response: &types.ResponseRequestMeta{NativeCustom: &types.NativeCustomTools{
			CallIDs: map[string]bool{wrappedCall: true}, OutputIDs: map[string]bool{wrappedCall: true, "call_client_made": true},
		}},
	}
	unwrapChatToolCallIDs(req)
	if req.Messages[0].ToolCalls[0].ID != "call_upstream" || req.Messages[0].ToolCalls[1].ID != "call_client_made" ||
		req.Messages[1].ToolCallID != "call_upstream" || req.Messages[2].ToolCallID != "call_client_made" {
		t.Fatalf("chat history = %+v", req.Messages)
	}
	if clientMessages[0].ToolCalls[0].ID != wrappedCall || clientMessages[1].ToolCallID != wrappedCall {
		t.Fatal("unwrapping edited the client's copy of the history")
	}
	custom := req.Response.NativeCustom
	if !custom.CallIDs["call_upstream"] || !custom.OutputIDs["call_upstream"] || !custom.OutputIDs["call_client_made"] || len(custom.CallIDs) != 1 || len(custom.OutputIDs) != 2 {
		t.Fatalf("native custom IDs = %+v", custom)
	}

	toolUse := map[string]any{"type": "tool_use", "id": wrappedTool, "name": "lookup", "input": map[string]any{}}
	toolResult := map[string]any{"type": "tool_result", "tool_use_id": wrappedTool, "content": "42"}
	foreign := map[string]any{"type": "tool_result", "tool_use_id": "toolu_client_made", "content": "7"}
	native := []types.AnthropicMessage{
		{Role: "user", Content: "hi"},
		{Role: "assistant", Content: []any{map[string]any{"type": "text", "text": wrappedTool}, toolUse}},
		{Role: "user", Content: []any{toolResult, foreign}},
	}
	restored := unwrapMessagesToolCallIDs(native)
	blocks := restored[1].Content.([]any)
	results := restored[2].Content.([]any)
	if blocks[1].(map[string]any)["id"] != providerToolID || results[0].(map[string]any)["tool_use_id"] != providerToolID ||
		results[1].(map[string]any)["tool_use_id"] != "toolu_client_made" || blocks[0].(map[string]any)["text"] != wrappedTool {
		t.Fatalf("messages history = %+v", restored)
	}
	if toolUse["id"] != wrappedTool || toolResult["tool_use_id"] != wrappedTool || native[1].Content.([]any)[1].(map[string]any)["id"] != wrappedTool {
		t.Fatal("unwrapping edited the client's copy of the Messages history")
	}
}
