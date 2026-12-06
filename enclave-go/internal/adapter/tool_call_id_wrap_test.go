package adapter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"testing/iotest"
)

const upstreamToolID = "toolu_bdrk_01UpstreamToolCall"

// testWrap stands in for the keyring: provider-neutral, deterministic, and
// never containing the ID it replaces.
func testWrap(prefix, id string) string {
	sum := sha256.Sum256([]byte(id))
	return prefix + "gw" + hex.EncodeToString(sum[:8])
}

func toolUseStream(native bool) string {
	var b strings.Builder
	if native {
		b.WriteString("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_up\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-up\",\"usage\":{\"input_tokens\":9,\"output_tokens\":1}}}\n\n")
	}
	b.WriteString("event: content_block_start\nid: evt-7\nretry: 1500\n: upstream comment\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"" + upstreamToolID + "\",\"name\":\"lookup\",\"input\":{}}}\n\n")
	b.WriteString("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"q\\\":\\\"x\\\"}\"}}\n\n")
	b.WriteString("event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n")
	b.WriteString("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":7}}\n\n")
	b.WriteString("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	return b.String()
}

func TestChatStreamWrapsToolCallIDs(t *testing.T) {
	for _, wrap := range []bool{false, true} {
		control := &StreamControl{}
		if wrap {
			control.WrapToolCallID = testWrap
		}
		var out bytes.Buffer
		result, err := TransformStreamCaptureControlled(iotest.OneByteReader(strings.NewReader(toolUseStream(true))), &out, "chatcmpl-1", "model", false, nil, nil, control)
		if err != nil {
			t.Fatal(err)
		}
		want := upstreamToolID
		if wrap {
			want = testWrap("call_", upstreamToolID)
			if strings.Contains(out.String(), upstreamToolID) {
				t.Fatalf("chat stream leaked the provider ID: %s", out.String())
			}
		}
		if !strings.Contains(out.String(), `"id":"`+want+`"`) {
			t.Fatalf("chat stream tool call id is not %q: %s", want, out.String())
		}
		if len(result.ToolCalls) != 1 || result.ToolCalls[0].ID != want || result.ToolCalls[0].Arguments != `{"q":"x"}` {
			t.Fatalf("result tool calls = %+v", result.ToolCalls)
		}
	}
}

func TestResponsesStreamWrapsToolCallIDs(t *testing.T) {
	control := &StreamControl{WrapToolCallID: testWrap}
	var out bytes.Buffer
	result, err := TransformResponsesStreamControlled(iotest.OneByteReader(strings.NewReader(toolUseStream(true))), &out, "resp_1", "model", 9, nil, nil, nil, control)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), upstreamToolID) {
		t.Fatalf("Responses stream leaked the provider ID: %s", out.String())
	}
	itemID, callID := testWrap("fc_", upstreamToolID), testWrap("call_", upstreamToolID)
	seen := map[string]int{}
	for _, line := range strings.Split(out.String(), "\n") {
		var event map[string]any
		if !strings.HasPrefix(line, "data: {") || json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event) != nil {
			continue
		}
		eventType, _ := event["type"].(string)
		if item, _ := event["item"].(map[string]any); item != nil && item["type"] == "function_call" {
			if item["id"] != itemID || item["call_id"] != callID {
				t.Fatalf("%s item = %v", eventType, item)
			}
			seen[eventType]++
		}
		if id, ok := event["item_id"]; ok && strings.HasPrefix(eventType, "response.function_call_arguments") {
			if id != itemID {
				t.Fatalf("%s item_id = %v", eventType, id)
			}
			seen[eventType]++
		}
		if response, _ := event["response"].(map[string]any); eventType == "response.completed" {
			output, _ := response["output"].([]any)
			for _, raw := range output {
				if item, _ := raw.(map[string]any); item["type"] == "function_call" {
					if item["id"] != itemID || item["call_id"] != callID {
						t.Fatalf("completed output item = %v", item)
					}
					seen[eventType]++
				}
			}
		}
	}
	for _, eventType := range []string{"response.output_item.added", "response.function_call_arguments.delta", "response.function_call_arguments.done", "response.output_item.done", "response.completed"} {
		if seen[eventType] == 0 {
			t.Fatalf("no %s naming the call: %v\n%s", eventType, seen, out.String())
		}
	}
	if len(result.ToolCalls) != 1 || result.ToolCalls[0].Arguments != `{"q":"x"}` {
		t.Fatalf("result tool calls = %+v", result.ToolCalls)
	}
}

// The Messages relay replaces the tool_use ID in native (passthrough) and
// translated (synthetic) streams, keeps a native event's id, retry and comment
// lines, survives one-byte reads, and leaves a stream without the option
// byte for byte. The result keeps the provider ID.
func TestMessagesRelayWrapsToolCallIDs(t *testing.T) {
	for _, native := range []bool{true, false} {
		stream := toolUseStream(native)
		var plain bytes.Buffer
		if _, err := RelayAnthropicStreamWithOptions(strings.NewReader(stream), &plain, "msg_gw", "model", AnthropicRelayOptions{}); err != nil {
			t.Fatal(err)
		}
		if native && plain.String() != stream {
			t.Fatalf("native stream without the option changed:\n%s", plain.String())
		}
		var out bytes.Buffer
		result, err := RelayAnthropicStreamWithOptions(iotest.OneByteReader(strings.NewReader(stream)), &out, "msg_gw", "model", AnthropicRelayOptions{WrapToolCallID: testWrap})
		if err != nil {
			t.Fatal(err)
		}
		body := out.String()
		if strings.Contains(body, upstreamToolID) || !strings.Contains(body, `"id":"`+testWrap("toolu_", upstreamToolID)+`"`) {
			t.Fatalf("native=%t relay did not replace the tool_use id:\n%s", native, body)
		}
		if native {
			if !strings.Contains(body, "event: content_block_start\nid: evt-7\nretry: 1500\n: upstream comment\ndata: {") {
				t.Fatalf("native event lost its envelope:\n%s", body)
			}
			// Only the tool_use event changes.
			if strings.Replace(body, events(body)["content_block_start"], events(stream)["content_block_start"], 1) != stream {
				t.Fatalf("relay changed more than the tool_use event:\n%s", body)
			}
		}
		if len(result.ToolCalls) != 1 || result.ToolCalls[0].ID != upstreamToolID || result.ToolCalls[0].Arguments != `{"q":"x"}` {
			t.Fatalf("result tool calls = %+v", result.ToolCalls)
		}
	}
}

// events maps an event name to its first whole SSE block.
func events(stream string) map[string]string {
	out := map[string]string{}
	for _, block := range strings.Split(stream, "\n\n") {
		name, _ := ParseSSEBlock([]byte(block))
		if _, ok := out[name]; !ok {
			out[name] = block
		}
	}
	return out
}

func TestReplaceSSEData(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"event: x\ndata: {\"a\":1}", "event: x\ndata: {\"b\":2}"},
		{"event: x\r\nid: 4\r\ndata: {\"a\":1}\r\n: note", "event: x\r\nid: 4\r\ndata: {\"b\":2}\r\n: note"},
		{"data: {\"a\":1}\ndata: not json", "data: {\"b\":2}\ndata: not json"},
		{"data: {\"a\":1}\ndata: {\"c\":3}", "data: {\"a\":1}\ndata: {\"b\":2}"},
		{"event: ping\n: keepalive", "event: ping\n: keepalive"},
	} {
		if got := string(ReplaceSSEData([]byte(tc.in), []byte(`{"b":2}`))); got != tc.want {
			t.Fatalf("ReplaceSSEData(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
