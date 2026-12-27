package adapter

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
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

// A hidden route writes each event as one event line and one data line: SSE
// id, retry and comment lines, which repeat or locate the upstream, are
// dropped rather than rewritten, so no field name can be rewritten either.
// The model's own text is untouched. A public stream is relayed byte for byte.
func TestRelayAnthropicStreamHiddenCanonicalEnvelope(t *testing.T) {
	// The upstream model is also an SSE field name here.
	fieldNamed := strings.ReplaceAll(envelopeStream, "claude-upstream-identity-2099", "retry")
	for _, stream := range []string{envelopeStream, fieldNamed} {
		public, publicResult := relayHidden(t, strings.NewReader(stream), false)
		if public != stream {
			t.Fatalf("public stream changed:\n%s", public)
		}
		hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
		assertCanonicalSSE(t, hidden)
		blocks := strings.Split(hidden, "\n\n")
		if !strings.HasPrefix(blocks[0], "event: message_start\ndata: ") || !strings.Contains(blocks[0], `"id":"msg_gateway"`) || !strings.Contains(blocks[0], `"model":"private/proxy-model"`) {
			t.Fatalf("message_start = %q", blocks[0])
		}
		// The text delta is re-encoded without its id line, its payload intact.
		var got, want map[string]any
		_, wantData, _ := strings.Cut(strings.SplitN(stream, "\n\n", 3)[1], "\ndata: ")
		if json.Unmarshal([]byte(strings.TrimPrefix(blocks[1], "event: content_block_delta\ndata: ")), &got) != nil ||
			json.Unmarshal([]byte(wantData), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("content_block_delta = %q, want payload %s", blocks[1], wantData)
		}
		if strings.Contains(strings.Replace(hidden, "I am claude-upstream-identity-2099", "", 1), "upstream-identity") {
			t.Fatalf("hidden stream leaked the upstream identity outside the model's text:\n%s", hidden)
		}
		assertSameSettlement(t, hiddenResult, publicResult)
	}
}

// assertCanonicalSSE checks that every block of a hidden stream is exactly
// "event: <type>" and one data line holding a JSON object of that type.
func assertCanonicalSSE(t *testing.T, out string) {
	t.Helper()
	if !strings.HasSuffix(out, "\n\n") {
		t.Fatalf("stream does not end with a blank line:\n%s", out)
	}
	for _, block := range strings.Split(strings.TrimSuffix(out, "\n\n"), "\n\n") {
		name, data, ok := strings.Cut(block, "\ndata: ")
		var payload map[string]any
		if !ok || !strings.HasPrefix(name, "event: ") || strings.ContainsAny(name[len("event: "):], "\r\n") ||
			strings.ContainsAny(data, "\r\n") || json.Unmarshal([]byte(data), &payload) != nil || payload["type"] != name[len("event: "):] {
			t.Fatalf("block is not one event line and one data line: %q\nin\n%s", block, out)
		}
	}
}

// assertSameSettlement checks that hiding changed nothing settlement reads.
func assertSameSettlement(t *testing.T, hidden, public StreamResult) {
	t.Helper()
	if hidden.Usage == nil || public.Usage == nil || *hidden.Usage != *public.Usage || hidden.Text != public.Text ||
		hidden.FinishReason != public.FinishReason || !reflect.DeepEqual(hidden.ToolCalls, public.ToolCalls) {
		t.Fatalf("settlement differs:\nhidden %+v usage %+v\npublic %+v usage %+v", hidden, hidden.Usage, public, public.Usage)
	}
}

// relayWithHook runs the relay with a settlement hook that records what it
// saw and annotates the terminal usage, as the gateway's does.
func relayWithHook(t *testing.T, stream string, hide bool) (string, StreamResult, []StreamTerminal) {
	t.Helper()
	var out bytes.Buffer
	var seen []StreamTerminal
	result, err := RelayAnthropicStreamWithOptions(strings.NewReader(stream), &out, "msg_gateway", "private/proxy-model", AnthropicRelayOptions{
		HideUpstreamIdentity: hide,
		BeforeTerminal: func(terminal StreamTerminal) error {
			seen = append(seen, terminal)
			terminal.UsageFields["cost"] = 0.5
			return terminal.Emit()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), result, seen
}

// providerMetadataStream is a native stream with the keys providers add to
// the standard ones: usage.inference_geo, Bedrock's invocation metrics on
// message_stop, and others at each level.
const providerMetadataStream = `event: message_start
data: {"type":"message_start","amazon-bedrock-trace":"bedrock-us-east-1","message":{"id":"msg_bdrk_01UpstreamIdentity","type":"message","role":"assistant","content":[],"model":"claude-upstream-identity-2099","stop_reason":null,"stop_sequence":null,"provider_region":"bedrock-us-east-1","usage":{"input_tokens":3,"cache_read_input_tokens":6034,"output_tokens":1,"inference_geo":"bedrock-us-east-1","service_tier":"standard"}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""},"amazon-bedrock-trace":"bedrock-us-east-1"}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null,"amazon-bedrock-stop":"bedrock-us-east-1"},"usage":{"output_tokens":10,"inference_geo":"bedrock-us-east-1"}}

event: message_stop
data: {"type":"message_stop","amazon-bedrock-invocationMetrics":{"inputTokenCount":3,"outputTokenCount":10,"invocationLatency":412,"firstByteLatency":180}}

`

// A hidden route relays only the standard Anthropic fields, in native and
// synthetic framing, with or without the settlement hook: inference_geo,
// Bedrock's invocation metrics and other provider keys are gone, settlement
// and the hook see what a public route does, and the hook's own usage
// annotation survives. A public route relays the provider keys as sent.
func TestRelayAnthropicStreamHiddenProviderMetadata(t *testing.T) {
	synthetic := strings.SplitN(providerMetadataStream, "\n\n", 3)[2]
	for _, stream := range []string{providerMetadataStream, synthetic} {
		public, publicResult := relayHidden(t, strings.NewReader(stream), false)
		if stream == providerMetadataStream && public != stream {
			t.Fatalf("public stream changed:\n%s", public)
		}
		if !strings.Contains(public, `"inference_geo":"bedrock-us-east-1"`) || !strings.Contains(public, "amazon-bedrock-invocationMetrics") {
			t.Fatalf("public stream lost provider keys:\n%s", public)
		}
		hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
		hooked, hookedResult, terminals := relayWithHook(t, stream, true)
		publicHooked, publicHookedResult, publicTerminals := relayWithHook(t, stream, false)
		if !strings.Contains(publicHooked, "amazon-bedrock-invocationMetrics") || len(terminals) != 1 || len(publicTerminals) != 1 {
			t.Fatalf("hook ran %d/%d times; public:\n%s", len(terminals), len(publicTerminals), publicHooked)
		}
		for _, out := range []string{hidden, hooked} {
			assertCanonicalSSE(t, out)
			for _, leak := range []string{"bedrock", "inference_geo", "msg_bdrk", "upstream-identity", "invocation"} {
				if strings.Contains(out, leak) {
					t.Fatalf("hidden stream leaked %q:\n%s", leak, out)
				}
			}
			if !strings.Contains(out, `"stop_reason":"end_turn"`) || !strings.Contains(out, `"output_tokens":10`) || !strings.Contains(out, `"text":"hi"`) {
				t.Fatalf("hidden stream lost standard fields:\n%s", out)
			}
		}
		if stream == providerMetadataStream && (!strings.Contains(hidden, `"cache_read_input_tokens":6034`) || !strings.Contains(hidden, `"stop_sequence":null`)) {
			t.Fatalf("hidden native stream lost standard usage or delta fields:\n%s", hidden)
		}
		if !strings.Contains(hooked, `"cost":0.5`) {
			t.Fatalf("hidden stream lost the hook's usage annotation:\n%s", hooked)
		}
		assertSameSettlement(t, hiddenResult, publicResult)
		assertSameSettlement(t, hookedResult, publicHookedResult)
		assertSameSettlement(t, terminals[0].Result, publicTerminals[0].Result)
		if hiddenResult.Usage.OutputTokens != 10 || stream == providerMetadataStream && hiddenResult.Usage.CacheReadInputTokens != 6034 {
			t.Fatalf("settlement usage = %+v", hiddenResult.Usage)
		}
	}
}

// Events before and after the first frame get the same envelope: a hidden
// route drops SSE id, retry and comment lines from a ping or error whether or
// not a message_start has been seen, and drops events that are not part of
// the Messages stream. A public route relays all of it as sent.
func TestRelayAnthropicStreamHiddenPreambleEnvelope(t *testing.T) {
	start := strings.SplitAfter(upstreamIdentityStream, "\n\n")
	stream := ": served by claude-upstream-identity-2099\nid: 41\nretry: 3000\nevent: ping\ndata: {\"type\":\"ping\"}\n\n" +
		"id: 42\nevent: bedrock_trace\ndata: {\"type\":\"bedrock_trace\",\"region\":\"bedrock-us-east-1\"}\n\n" +
		": upstream note\nid: 43\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\"}}\n\n" +
		"id: 44\n" + start[0] +
		": keepalive\nid: 45\nevent: ping\ndata: {\"type\":\"ping\"}\n\n" +
		"event: ping\ndata: {\"type\":\"ping\"}\n: trailing comment\n\n" +
		"event: bedrock_trace\ndata: {\"type\":\"bedrock_trace\",\"region\":\"bedrock-us-east-1\"}\n\n" +
		// The event field names this event, whatever the data's type says.
		"event:bedrock_trace\ndata: {\"type\":\"ping\",\"region\":\"bedrock-us-east-1\"}\n\n" +
		strings.Replace(strings.Join(start[1:], ""), "\"hi\"}}\n\n", "\"hi\"}}\nid: 46\n\n", 1)
	public, publicResult := relayHidden(t, strings.NewReader(stream), false)
	if public != stream {
		t.Fatalf("public stream changed:\n%s", public)
	}
	hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
	assertCanonicalSSE(t, hidden)
	wantPreamble := "event: ping\ndata: {\"type\":\"ping\"}\n\nevent: error\ndata: {\"error\":{\"message\":\"upstream provider error\",\"type\":\"overloaded_error\"},\"type\":\"error\"}\n\nevent: message_start\n"
	if !strings.HasPrefix(hidden, wantPreamble) || strings.Count(hidden, "event: ping\ndata: {\"type\":\"ping\"}\n\n") != 3 {
		t.Fatalf("hidden preamble, want prefix %q:\n%s", wantPreamble, hidden)
	}
	if strings.Contains(hidden, "bedrock") || strings.Contains(hidden, "upstream-identity") || strings.Contains(hidden, "busy") {
		t.Fatalf("hidden stream leaked:\n%s", hidden)
	}
	assertSameSettlement(t, hiddenResult, publicResult)
}

// An "event:" line without the space, or no event line at all, names the
// event for publication as a spaced one would, before and after the mode is
// chosen: the native framing is kept and a hidden route rewrites the frame.
// Settlement and the terminal hold read such a block as they always have, as no
// frame, the same on both routes (TestMessagesStreamSettlementMatchesMain pins
// this to main), and the settlement hook then runs without one. A public route's
// bytes are unchanged. No provider's stream gets here like this
// (llm.RelayAnthropicStream).
func TestRelayAnthropicStreamEventLineVariants(t *testing.T) {
	blocks := strings.SplitAfter(upstreamIdentityStream, "\n\n")
	delta := strings.NewReplacer(`"usage":{"output_tokens":10}`, `"usage":{"output_tokens":10,"inference_geo":"us-east-1"}`,
		`"stop_reason":"end_turn"`, `"stop_reason":"max_tokens"`).Replace(blocks[2])
	for name, tc := range map[string]struct {
		stream            string
		cacheRead, output int
		finish            string
	}{
		"spaceless start": {strings.Replace(blocks[0], "event: ", "event:", 1) + blocks[1] + delta + blocks[3], 0, 10, "length"},
		"unnamed start":   {strings.TrimPrefix(blocks[0], "event: message_start\n") + blocks[1] + delta + blocks[3], 0, 10, "length"},
		"spaceless delta": {blocks[0] + blocks[1] + strings.Replace(delta, "event: ", "event:", 1) + strings.TrimPrefix(blocks[3], "event: message_stop\n"), 6034, 0, "stop"},
		"spaced delta":    {blocks[0] + blocks[1] + delta + blocks[3], 6034, 10, "length"},
	} {
		public, publicResult := relayHidden(t, strings.NewReader(tc.stream), false)
		if public != tc.stream {
			t.Fatalf("%s: public stream changed:\n%s", name, public)
		}
		if publicResult.Usage == nil || publicResult.Usage.CacheReadInputTokens != tc.cacheRead || publicResult.Usage.OutputTokens != tc.output ||
			publicResult.Text != "hi" || publicResult.FinishReason != tc.finish {
			t.Fatalf("%s: settlement = %+v usage %+v", name, publicResult, publicResult.Usage)
		}
		hidden, hiddenResult := relayHidden(t, strings.NewReader(tc.stream), true)
		assertCanonicalSSE(t, hidden)
		if strings.Count(hidden, "event: message_start\n") != 1 || strings.Count(hidden, "event: message_stop\n") != 1 ||
			!strings.Contains(hidden, `"stop_reason":"max_tokens"`) || strings.Contains(hidden, "msg_bdrk") ||
			strings.Contains(hidden, "upstream-identity") || strings.Contains(hidden, "inference_geo") {
			t.Fatalf("%s: hidden stream:\n%s", name, hidden)
		}
		assertSameSettlement(t, hiddenResult, publicResult)
		for _, hide := range []bool{false, true} {
			_, hookedResult, terminals := relayWithHook(t, tc.stream, hide)
			if len(terminals) != 1 || *terminals[0].Result.Usage != *publicResult.Usage {
				t.Fatalf("%s hide=%t: settlement hook saw %+v", name, hide, terminals)
			}
			assertSameSettlement(t, hookedResult, publicResult)
		}
	}
}

// Rewriting a block's payload leaves exactly one data line: SSE joins data
// lines, so one left behind would corrupt the event or carry what the rewrite
// removed. Other lines stay as sent.
func TestReplaceSSEDataDropsOtherDataLines(t *testing.T) {
	block := "id: 7\nevent: message_delta\ndata: {\"stale\":\"price_tier_input_tokens\"}\ndata: [1]\ndata:{\"spaceless\":true}\ndata: {\"type\":\"message_delta\"}\r"
	got, err := replaceSSEData([]byte(block), map[string]any{"type": "message_delta", "usage": map[string]any{"output_tokens": 10}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "id: 7\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\r"; string(got) != want {
		t.Fatalf("replaceSSEData = %q, want %q", got, want)
	}
	// Through the relay: the public price-tier rewrite and a hidden route.
	stream := strings.Replace(upstreamIdentityStream, "event: message_delta\ndata: ", "id: 7\nevent: message_delta\ndata: {\"stale\":\"price_tier_input_tokens\"}\ndata: ", 1)
	stream = strings.Replace(stream, `"usage":{"output_tokens":10}`, `"usage":{"output_tokens":10,"price_tier_input_tokens":9}`, 1)
	public, publicResult := relayHidden(t, strings.NewReader(stream), false)
	if want := "id: 7\nevent: message_delta\ndata: {\"delta\":{\"stop_reason\":\"end_turn\"},\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\n\n"; !strings.Contains(public, want) || strings.Contains(public, "price_tier") {
		t.Fatalf("public price-tier rewrite, want %q:\n%s", want, public)
	}
	hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
	assertCanonicalSSE(t, hidden)
	if strings.Contains(hidden, "price_tier") || publicResult.Usage.PriceTierInputTokens != 9 ||
		!strings.Contains(hidden, "event: message_delta\ndata: {\"delta\":{\"stop_reason\":\"end_turn\"},\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\n\n") {
		t.Fatalf("hidden stream:\n%s\nusage %+v", hidden, publicResult.Usage)
	}
	assertSameSettlement(t, hiddenResult, publicResult)
}

// A hidden error keeps only one of Anthropic's own error types; a provider's
// type, even one shaped like a standard one, becomes api_error.
func TestNeutralAnthropicErrorStandardTypes(t *testing.T) {
	for reported, want := range map[string]string{
		"invalid_request_error": "invalid_request_error", "authentication_error": "authentication_error",
		"permission_error": "permission_error", "not_found_error": "not_found_error",
		"request_too_large": "request_too_large", "rate_limit_error": "rate_limit_error",
		"api_error": "api_error", "overloaded_error": "overloaded_error",
		"bedrock_throttling_error": "api_error", "vertex_quota_error": "api_error", "service_unavailable_error": "api_error",
		"Bedrock.ThrottlingException": "api_error", "OVERLOADED_ERROR": "api_error", "": "api_error",
	} {
		got := neutralAnthropicError(map[string]any{"type": "error", "error": map[string]any{"type": reported, "message": "Bedrock says no"}, "request_id": "req_bdrk"})
		body, _ := json.Marshal(got)
		if string(body) != `{"error":{"message":"upstream provider error","type":"`+want+`"},"type":"error"}` {
			t.Fatalf("neutralAnthropicError(%q) = %s, want type %q", reported, body, want)
		}
	}
}

// A hidden route's own work on a plain, canonical block with nothing to
// remove, in a relayed stream, allocates nothing: the block is relayed as
// received. (Synthetic framing and the settlement hook's emit re-encode the
// event, and so read it again to keep its numbers' digits.) This measures
// only that work, after the parse both routes share, so it is exact under
// the race detector too; messages_alloc_norace_test.go measures whole
// streams.
func TestHiddenRelayBlockAllocatesNothingForCanonicalBlocks(t *testing.T) {
	blocks := strings.Split(strings.TrimSuffix(leadingPingStream, "\n\n"), "\n\n")
	for _, block := range blocks[2:] { // every frame after message_start
		raw := []byte(block)
		name, data := parseSSEBlock(raw)
		var out []byte
		hidden := hiddenRelay{messageID: "msg_gateway", model: "private/proxy-model"}
		allocs := testing.AllocsPerRun(100, func() {
			var err error
			if _, out, err = hidden.block(raw, name, data, false, true, false); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 || string(out) != block {
			t.Fatalf("%s: %.1f allocations, relayed %q", name, allocs, out)
		}
	}
	ping := []byte(blocks[0])
	name, data := parseSSEBlock(ping)
	hidden := hiddenRelay{messageID: "msg_gateway", model: "private/proxy-model"}
	if allocs := testing.AllocsPerRun(100, func() {
		_, _, _ = hidden.block(ping, name, data, false, true, false)
	}); allocs != 0 {
		t.Fatalf("ping: %.1f allocations", allocs)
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
		result, err := TransformStreamCaptureControlled(strings.NewReader(stream), &out, "chatcmpl-identity", "private/proxy-model", true, nil, nil, &StreamControl{HideUpstreamIdentity: hide})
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
