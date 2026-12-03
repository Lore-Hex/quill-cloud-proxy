package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type pqFunctionClient struct{ turns int }
type pqFunctionFactory struct {
	providerCircuitTestUpstream
	client pqFunctionClient
}

func (f *pqFunctionFactory) StrictPQClient(path, provider string) llm.Client { return &f.client }

func (c *pqFunctionClient) InvokeStreaming(_ context.Context, req *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	c.turns++
	if len(req.Tools) != 1 {
		return fmt.Errorf("provider did not receive function declaration")
	}
	if c.turns == 2 {
		if len(req.Messages) != 3 {
			return fmt.Errorf("provider did not receive tool history")
		}
		calls, result := req.Messages[1].ToolCalls, req.Messages[2]
		if len(calls) != 1 || calls[0].Function.Name != "read_clock" || calls[0].ID != "call_clock" || result.ToolCallID != "call_clock" || result.Role != "tool" || result.Content != "12:00" {
			return fmt.Errorf("provider received incorrect client tool result")
		}
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}
	_, err := io.WriteString(out, `event: message_start
data: {"type":"message_start","message":{"role":"assistant","usage":{"input_tokens":1,"output_tokens":0}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_clock","name":"read_clock","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":1}}

event: message_stop
data: {"type":"message_stop"}

`)
	return err
}

func TestPQClientFunctionRoundTrip(t *testing.T) {
	const model = "openai/gpt-5"
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint("stream=", stream), func(t *testing.T) {
			cp := newProviderCircuitControlPlane(t, model, providerCircuitTestCandidate{"openai", model + "@openai/prepaid"})
			f := &pqFunctionFactory{}
			fields := map[string]any{"model": model, "stream": stream, "tools": []any{map[string]any{"type": "function", "function": map[string]any{"name": "read_clock", "parameters": map[string]any{"type": "object"}}}}}
			history := []any{map[string]any{"role": "user", "content": "What time is it?"}}
			call := func() string {
				t.Helper()
				fields["messages"] = history
				body, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				conn := newScriptedConn(fmt.Sprintf("POST %s HTTP/1.1\r\nAuthorization: Bearer fixture\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", pqChatPath, len(body), body), nil)
				serveOne(t.Context(), pqTestConn{conn, tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, NegotiatedProtocol: pqtransport.Protocol, CurveID: tls.X25519MLKEM768}}, auth.New(nil), f, nil, nil, cp.gateway, nil)
				res, b := readRawHTTPResponse(t, conn.writes.Bytes())
				if res.StatusCode != 200 {
					t.Fatalf("status %d: %s", res.StatusCode, b)
				}
				return string(b)
			}
			first := call()
			for _, expected := range []string{"read_clock", "call_clock", "tool_calls"} {
				if !strings.Contains(first, expected) {
					t.Fatalf("missing %s: %s", expected, first)
				}
			}
			if f.client.turns != 1 || cp.settles.Load() != 1 {
				t.Fatal("gateway took another turn without the caller")
			}
			history = append(history, map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"type": "function", "id": "call_clock", "function": map[string]any{"name": "read_clock", "arguments": "{}"}}}}, map[string]any{"role": "tool", "tool_call_id": "call_clock", "content": "12:00"})
			second := call()
			if !strings.Contains(second, "ok") || (stream && (!strings.Contains(first, "[DONE]") || !strings.Contains(second, "[DONE]"))) || f.client.turns != 2 || len(f.calls) != 0 || cp.settles.Load() != 2 {
				t.Fatalf("incorrect second turn: %s", second)
			}
		})
	}
}
