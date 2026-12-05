package adapter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// upstreamIdentityStream is a native stream whose message_start names the
// serving provider (a Bedrock-style message ID) and the upstream model.
const upstreamIdentityStream = `event: message_start
data: {"type":"message_start","message":{"id":"msg_bdrk_01UpstreamIdentity","type":"message","role":"assistant","content":[],"model":"claude-upstream-identity-2099","stop_reason":null,"usage":{"input_tokens":3,"cache_read_input_tokens":6034,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}

event: message_stop
data: {"type":"message_stop"}

`

// HideUpstreamIdentity puts the relay's own message ID and model in a native
// message_start and leaves every other field, and the usage settlement
// reads, as the provider sent them. Without it the stream passes through
// byte for byte.
func TestRelayAnthropicStreamHidesUpstreamIdentity(t *testing.T) {
	for _, hide := range []bool{false, true} {
		var out bytes.Buffer
		result, err := RelayAnthropicStreamWithOptions(strings.NewReader(upstreamIdentityStream), &out, "msg_gateway", "private/proxy-model", AnthropicRelayOptions{HideUpstreamIdentity: hide})
		if err != nil {
			t.Fatal(err)
		}
		if result.Usage == nil || result.Usage.CacheReadInputTokens != 6034 || result.Usage.OutputTokens != 10 || result.Text != "hi" {
			t.Fatalf("hide=%t: result = %+v usage = %+v", hide, result, result.Usage)
		}
		if !hide {
			if out.String() != upstreamIdentityStream {
				t.Fatalf("public passthrough changed:\n%s", out.String())
			}
			continue
		}
		if strings.Contains(out.String(), "msg_bdrk_01UpstreamIdentity") || strings.Contains(out.String(), "claude-upstream-identity-2099") {
			t.Fatalf("hidden relay leaked the upstream identity:\n%s", out.String())
		}
		events := strings.Split(out.String(), "\n\n")
		var start struct {
			Type    string         `json:"type"`
			Message map[string]any `json:"message"`
		}
		if !strings.HasPrefix(events[0], "event: message_start\ndata: ") || json.Unmarshal([]byte(strings.TrimPrefix(events[0], "event: message_start\ndata: ")), &start) != nil {
			t.Fatalf("message_start = %q", events[0])
		}
		usage, _ := start.Message["usage"].(map[string]any)
		if start.Type != "message_start" || start.Message["id"] != "msg_gateway" || start.Message["model"] != "private/proxy-model" || start.Message["role"] != "assistant" || usage["cache_read_input_tokens"] != float64(6034) {
			t.Fatalf("message_start = %+v", start)
		}
		// The other events are untouched.
		if rest := strings.Join(events[1:], "\n\n"); rest != strings.Join(strings.Split(upstreamIdentityStream, "\n\n")[1:], "\n\n") {
			t.Fatalf("events after message_start changed:\n%s", rest)
		}
	}
}
