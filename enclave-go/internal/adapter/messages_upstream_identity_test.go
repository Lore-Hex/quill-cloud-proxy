package adapter

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"testing/iotest"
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

// relayHidden runs the relay with or without HideUpstreamIdentity and fails
// the test on a relay error.
func relayHidden(t *testing.T, r io.Reader, hide bool) (string, StreamResult) {
	t.Helper()
	var out bytes.Buffer
	result, err := RelayAnthropicStreamWithOptions(r, &out, "msg_gateway", "private/proxy-model", AnthropicRelayOptions{HideUpstreamIdentity: hide})
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), result
}

// leadingPingStream is a native stream whose first event is a ping, with its
// own text block framing.
const leadingPingStream = `event: ping
data: {"type":"ping"}

event: message_start
data: {"type":"message_start","message":{"id":"msg_bdrk_01UpstreamIdentity","type":"message","role":"assistant","content":[],"model":"claude-upstream-identity-2099","stop_reason":null,"usage":{"input_tokens":3,"output_tokens":0}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}

event: message_stop
data: {"type":"message_stop"}

`

// A ping before message_start is relayed and does not select synthetic
// framing: the native message_start survives and no block is framed twice.
func TestRelayAnthropicStreamLeadingPingKeepsNativeMode(t *testing.T) {
	public, result := relayHidden(t, strings.NewReader(leadingPingStream), false)
	if public != leadingPingStream {
		t.Fatalf("public native stream with a leading ping changed:\n%s", public)
	}
	if result.Text != "hi" || result.Usage == nil || result.Usage.OutputTokens != 10 {
		t.Fatalf("result = %+v", result)
	}
	hidden, _ := relayHidden(t, strings.NewReader(leadingPingStream), true)
	if !strings.HasPrefix(hidden, "event: ping\ndata: {\"type\":\"ping\"}\n\nevent: message_start\n") {
		t.Fatalf("hidden stream lost the ping or message_start:\n%s", hidden)
	}
	if strings.Count(hidden, "event: message_start") != 1 || strings.Count(hidden, "event: content_block_start") != 1 || strings.Count(hidden, "event: content_block_stop") != 1 {
		t.Fatalf("hidden stream framing duplicated:\n%s", hidden)
	}
	if strings.Contains(hidden, "msg_bdrk_01UpstreamIdentity") || strings.Contains(hidden, "claude-upstream-identity-2099") || !strings.Contains(hidden, `"id":"msg_gateway"`) {
		t.Fatalf("hidden stream identity:\n%s", hidden)
	}
}

// envelopeStream carries SSE id, retry and comment fields that repeat the
// upstream identity, and a text delta in which the model names itself.
const envelopeStream = `: served by claude-upstream-identity-2099
id: msg_bdrk_01UpstreamIdentity-0
retry: 3000
event: message_start
data: {"type":"message_start","message":{"id":"msg_bdrk_01UpstreamIdentity","type":"message","role":"assistant","content":[],"model":"claude-upstream-identity-2099","stop_reason":null,"usage":{"input_tokens":3,"output_tokens":0}}}

id: msg_bdrk_01UpstreamIdentity-1
event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"I am claude-upstream-identity-2099"}}

id: msg_bdrk_01UpstreamIdentity-2
event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}

event: message_stop
data: {"type":"message_stop"}

`

// The rewrite replaces only the JSON payload: id, retry and comment lines
// stay, with the upstream identity they repeat replaced, and the model's own
// text is untouched. A public stream is relayed byte for byte.
func TestRelayAnthropicStreamKeepsSSEEnvelope(t *testing.T) {
	if public, _ := relayHidden(t, strings.NewReader(envelopeStream), false); public != envelopeStream {
		t.Fatalf("public stream changed:\n%s", public)
	}
	hidden, _ := relayHidden(t, strings.NewReader(envelopeStream), true)
	blocks := strings.Split(hidden, "\n\n")
	wantStart := ": served by private/proxy-model\nid: msg_gateway-0\nretry: 3000\nevent: message_start\ndata: "
	if !strings.HasPrefix(blocks[0], wantStart) || !strings.Contains(blocks[0], `"id":"msg_gateway"`) || !strings.Contains(blocks[0], `"model":"private/proxy-model"`) {
		t.Fatalf("message_start envelope = %q", blocks[0])
	}
	wantDelta := "id: msg_gateway-1\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"I am claude-upstream-identity-2099\"}}"
	if blocks[1] != wantDelta {
		t.Fatalf("content_block_delta = %q, want %q", blocks[1], wantDelta)
	}
	if !strings.Contains(hidden, "\nid: msg_gateway-2\nevent: message_delta\n") {
		t.Fatalf("deferred terminal event SSE id not rewritten:\n%s", hidden)
	}
	if strings.Contains(strings.Replace(hidden, "I am claude-upstream-identity-2099", "", 1), "upstream-identity") {
		t.Fatalf("hidden stream leaked the upstream identity outside the model's text:\n%s", hidden)
	}
}

// A message_start with no message, or a null one, is relayed as sent.
func TestRelayAnthropicStreamMissingMessage(t *testing.T) {
	for _, start := range []string{`{"type":"message_start"}`, `{"type":"message_start","message":null}`} {
		stream := "event: message_start\ndata: " + start + "\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
		for _, hide := range []bool{false, true} {
			if out, _ := relayHidden(t, strings.NewReader(stream), hide); out != stream {
				t.Fatalf("hide=%t: %s relayed as\n%s", hide, start, out)
			}
		}
	}
}

// Reads that split events anywhere produce the same hidden stream.
func TestRelayAnthropicStreamHiddenFragmentedReads(t *testing.T) {
	for _, stream := range []string{upstreamIdentityStream, leadingPingStream, envelopeStream} {
		whole, wholeResult := relayHidden(t, strings.NewReader(stream), true)
		split, splitResult := relayHidden(t, iotest.OneByteReader(strings.NewReader(stream)), true)
		if split != whole || splitResult.Text != wholeResult.Text || *splitResult.Usage != *wholeResult.Usage {
			t.Fatalf("one-byte reads changed the relay:\n%s\nvs\n%s", split, whole)
		}
	}
}

// A hidden route publishes the API shape's word for the ordinary tier, keeps
// priority, and omits a tier only some providers have. Settlement keeps the
// provider's value.
func TestRelayAnthropicStreamNeutralServiceTier(t *testing.T) {
	for _, tc := range []struct{ reported, want string }{
		{"default", `"service_tier":"standard"`},
		{"standard", `"service_tier":"standard"`},
		{"priority", `"service_tier":"priority"`},
		{"batch", ""},
		{"flex", ""},
	} {
		stream := `event: message_start
data: {"type":"message_start","message":{"id":"msg_bdrk_01UpstreamIdentity","type":"message","role":"assistant","content":[],"model":"claude-upstream-identity-2099","usage":{"input_tokens":3,"output_tokens":0,"service_tier":"` + tc.reported + `"}}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10,"service_tier":"` + tc.reported + `"}}

event: message_stop
data: {"type":"message_stop"}

`
		public, publicResult := relayHidden(t, strings.NewReader(stream), false)
		if public != stream || publicResult.Usage.ServiceTier != tc.reported {
			t.Fatalf("%s: public stream changed:\n%s", tc.reported, public)
		}
		hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
		if hiddenResult.Usage.ServiceTier != tc.reported {
			t.Fatalf("%s: settlement tier = %q", tc.reported, hiddenResult.Usage.ServiceTier)
		}
		if got := strings.Count(hidden, `"service_tier"`); tc.want == "" && got != 0 || tc.want != "" && strings.Count(hidden, tc.want) != 2 {
			t.Fatalf("%s: hidden tiers in\n%s", tc.reported, hidden)
		}
	}
}

func TestNeutralServiceTier(t *testing.T) {
	for _, tc := range []struct {
		reported string
		messages bool
		want     string
	}{
		{"standard", true, "standard"}, {"default", true, "standard"}, {" Default ", false, "default"},
		{"standard", false, "default"}, {"priority", true, "priority"}, {"priority", false, "priority"},
		{"batch", true, ""}, {"flex", false, ""}, {"scale", false, ""}, {"", false, ""},
	} {
		if got := NeutralServiceTier(tc.reported, tc.messages); got != tc.want {
			t.Fatalf("NeutralServiceTier(%q, %t) = %q, want %q", tc.reported, tc.messages, got, tc.want)
		}
	}
}

// An upstream error event on a hidden route keeps its standard type and
// loses the provider's message and request ID, before and after the first
// frame. A public route relays it as sent.
func TestRelayAnthropicStreamHiddenProviderError(t *testing.T) {
	providerError := "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Bedrock claude-upstream-identity-2099 is overloaded\"},\"request_id\":\"req_bdrk_upstream\"}\n\n"
	oddError := "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"Bedrock.ThrottlingException\",\"message\":\"slow down\"}}\n\n"
	start := strings.SplitAfter(upstreamIdentityStream, "\n\n")[0]
	for _, stream := range []string{providerError, start + providerError, oddError} {
		public, _ := relayHidden(t, strings.NewReader(stream), false)
		if public != stream {
			t.Fatalf("public error relay changed:\n%s", public)
		}
		hidden, _ := relayHidden(t, strings.NewReader(stream), true)
		wantType := "overloaded_error"
		if stream == oddError {
			wantType = "api_error"
		}
		want := "event: error\ndata: {\"error\":{\"message\":\"upstream provider error\",\"type\":\"" + wantType + "\"},\"type\":\"error\"}\n\n"
		if !strings.HasSuffix(hidden, want) || strings.Contains(hidden, "Bedrock") || strings.Contains(hidden, "req_bdrk_upstream") || strings.Contains(hidden, "upstream-identity") {
			t.Fatalf("hidden error relay:\n%s", hidden)
		}
	}
}

// The private price-tier field is removed from a native terminal event
// without dropping the event's SSE id.
func TestRelayAnthropicStreamPriceTierKeepsEnvelope(t *testing.T) {
	stream := strings.Replace(upstreamIdentityStream, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":10}}",
		"id: 7\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":10,\"price_tier_input_tokens\":9}}", 1)
	public, result := relayHidden(t, strings.NewReader(stream), false)
	if result.Usage.PriceTierInputTokens != 9 || strings.Contains(public, "price_tier") {
		t.Fatalf("price tier: usage = %+v\n%s", result.Usage, public)
	}
	if !strings.Contains(public, "id: 7\nevent: message_delta\ndata: {") {
		t.Fatalf("terminal event lost its SSE id:\n%s", public)
	}
}

// The chat stream's usage chunk shows the neutral tier on a hidden route,
// and the StreamResult settlement reads keeps the provider's.
func TestChatStreamNeutralTierKeepsProviderTier(t *testing.T) {
	stream := strings.Replace(upstreamIdentityStream, `"usage":{"output_tokens":10}`, `"usage":{"output_tokens":10,"service_tier":"standard"}`, 1)
	for _, hide := range []bool{false, true} {
		var out bytes.Buffer
		result, err := TransformStreamCaptureControlled(strings.NewReader(stream), &out, "chatcmpl-identity", "private/proxy-model", true, nil, nil, &StreamControl{HideProviderServiceTier: hide})
		if err != nil {
			t.Fatal(err)
		}
		if result.Usage == nil || result.Usage.ServiceTier != "standard" {
			t.Fatalf("hide=%t: settlement tier = %+v", hide, result.Usage)
		}
		want := `"service_tier":"standard"`
		if hide {
			want = `"service_tier":"default"`
		}
		if strings.Count(out.String(), `"service_tier"`) != 1 || !strings.Contains(out.String(), want) {
			t.Fatalf("hide=%t: usage chunk tier, want %s:\n%s", hide, want, out.String())
		}
	}
}
