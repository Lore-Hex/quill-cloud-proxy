package adapter

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

// sseEventsForTest reads a stream by the SSE rules, independently of the
// relay's reader: lines end in CRLF, LF or CR, a blank line ends an event,
// the last event line names it (else its data's type), and data lines join
// with "\n". Events that are not part of a Messages stream are left out.
func sseEventsForTest(t *testing.T, stream string) (names []string, payloads []map[string]any) {
	t.Helper()
	stream = strings.ReplaceAll(strings.ReplaceAll(stream, "\r\n", "\n"), "\r", "\n")
	for _, block := range strings.Split(stream, "\n\n") {
		name, named := "", false
		var data []string
		for _, line := range strings.Split(block, "\n") {
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "event":
				name, named = value, true
			case "data":
				data = append(data, value)
			}
		}
		if len(data) == 0 {
			continue
		}
		var payload map[string]any
		if json.Unmarshal([]byte(strings.Join(data, "\n")), &payload) != nil {
			t.Fatalf("event data is not a JSON object: %q", block)
		}
		if !named || name == "" {
			name = getString(payload, "type")
		}
		if name == "ping" || name == "error" || anthropicStructuralEvent(name) {
			names, payloads = append(names, name), append(payloads, payload)
		}
	}
	return names, payloads
}

// assertSameSettlementOrNone is assertSameSettlement for streams that may
// carry no usage at all: then neither route may report any.
func assertSameSettlementOrNone(t *testing.T, hidden, public StreamResult) {
	t.Helper()
	if hidden.Usage == nil && public.Usage == nil {
		if hidden.Text != public.Text || hidden.FinishReason != public.FinishReason || !reflect.DeepEqual(hidden.ToolCalls, public.ToolCalls) {
			t.Fatalf("settlement differs:\nhidden %+v\npublic %+v", hidden, public)
		}
		return
	}
	assertSameSettlement(t, hidden, public)
}

// splitDataStream carries a text delta and a message_delta each split across
// data lines, as SSE allows; a client joins them with "\n". One line of each
// also parses on its own, as a fragment of the event.
const splitDataStream = "event: message_start\n" +
	`data: {"type":"message_start","message":{"id":"msg_bdrk_01UpstreamIdentity","type":"message","role":"assistant","content":[],"model":"claude-upstream-identity-2099","stop_reason":null,"usage":{"input_tokens":3,"cache_read_input_tokens":6034,"output_tokens":0}}}` + "\n\n" +
	"event: content_block_delta\n" +
	`data: {"type":"content_block_delta","index":0,"delta":` + "\n" +
	`data: {"type":"text_delta","text":"hi"}` + "\n" +
	"data: }\n\n" +
	"event: message_delta\n" +
	`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":` + "\n" +
	`data: {"output_tokens":10,"inference_geo":"bedrock-us-east-1"}` + "\n" +
	"data: }\n\n" +
	"event: message_stop\n" +
	`data: {"type":"message_stop"}` + "\n\n"

// A hidden route publishes an event's data lines joined, as SSE defines, so
// an event split across data lines keeps its text, index and usage, and
// loses only what the allowlist removes. Settlement reads each block as it
// did, the same on both routes, and a public route relays the bytes as sent.
func TestRelayAnthropicStreamHiddenJoinsDataLines(t *testing.T) {
	public, publicResult := relayHidden(t, strings.NewReader(splitDataStream), false)
	if public != splitDataStream {
		t.Fatalf("public stream changed:\n%s", public)
	}
	hidden, hiddenResult := relayHidden(t, strings.NewReader(splitDataStream), true)
	assertCanonicalSSE(t, hidden)
	for _, want := range []string{
		"event: content_block_delta\ndata: {\"delta\":{\"text\":\"hi\",\"type\":\"text_delta\"},\"index\":0,\"type\":\"content_block_delta\"}\n\n",
		"event: message_delta\ndata: {\"delta\":{\"stop_reason\":\"end_turn\"},\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\n\n",
	} {
		if !strings.Contains(hidden, want) {
			t.Fatalf("hidden stream lacks %q:\n%s", want, hidden)
		}
	}
	if strings.Contains(hidden, "bedrock") || strings.Contains(hidden, "inference_geo") || strings.Contains(hidden, "upstream-identity") {
		t.Fatalf("hidden stream leaked:\n%s", hidden)
	}
	assertSameSettlement(t, hiddenResult, publicResult)
	split, splitResult := relayHidden(t, iotest.OneByteReader(strings.NewReader(splitDataStream)), true)
	if split != hidden {
		t.Fatalf("one-byte reads changed the hidden stream:\n%s", split)
	}
	assertSameSettlement(t, splitResult, publicResult)
	// With the settlement hook: the hook runs when, and as often as, it does
	// on a public route, though the joined message_delta carries a
	// stop_reason that the block's fragment does not.
	hooked, hookedResult, terminals := relayWithHook(t, splitDataStream, true)
	_, publicHookedResult, publicTerminals := relayWithHook(t, splitDataStream, false)
	if len(terminals) != len(publicTerminals) {
		t.Fatalf("hook ran %d times hidden, %d public", len(terminals), len(publicTerminals))
	}
	assertCanonicalSSE(t, hooked)
	if !strings.Contains(hooked, `"text":"hi"`) || !strings.Contains(hooked, `"stop_reason":"end_turn"`) || strings.Contains(hooked, "bedrock") {
		t.Fatalf("hidden hooked stream:\n%s", hooked)
	}
	assertSameSettlement(t, hookedResult, publicHookedResult)
}

// toLineEnding rewrites a stream's LF line ends.
func toLineEnding(stream, end string) string { return strings.ReplaceAll(stream, "\n", end) }

// A hidden route publishes the same events a public route does whatever line
// ends frame them (CRLF, CR, or a mix): where the public route relays a
// block's bytes, the hidden route publishes every event those bytes carry,
// redacted and canonical. Settlement reads each block as it did, the same on
// both routes, and the public bytes are unchanged.
func TestRelayAnthropicStreamHiddenLineEndings(t *testing.T) {
	blocks := strings.SplitAfter(providerMetadataStream, "\n\n")
	start, rest := blocks[0], strings.Join(blocks[1:], "")
	crlfTerminal := toLineEnding(blocks[1]+blocks[2]+blocks[3], "\r\n") +
		strings.TrimSuffix(toLineEnding(blocks[4], "\r\n"), "\r\n") + "\n" + blocks[5]
	for name, tc := range map[string]struct {
		stream string
		// raw: a public route relays the bytes as sent; content: and so the
		// text and the terminal usage.
		raw, content bool
	}{
		"crlf after start":        {start + toLineEnding(rest, "\r\n"), true, true},
		"cr after start":          {start + toLineEnding(rest, "\r"), false, false},
		"mixed after start":       {start + toLineEnding(blocks[1], "\r\n") + toLineEnding(blocks[2], "\r") + blocks[3] + toLineEnding(blocks[4], "\r\n") + blocks[5], true, true},
		"crlf until message_stop": {start + crlfTerminal, true, true},
		"crlf throughout":         {toLineEnding(providerMetadataStream, "\r\n"), false, false},
		// SSE names this event by its event line, not its data's type.
		"crlf provider event": {start + toLineEnding("event: bedrock_trace\ndata: {\"type\":\"ping\",\"region\":\"bedrock-us-east-1\"}\n\n"+rest, "\r\n"), true, true},
	} {
		public, publicResult := relayHidden(t, strings.NewReader(tc.stream), false)
		if tc.raw && (!strings.HasPrefix(public, tc.stream) || strings.Trim(public[len(tc.stream):], "\n") != "") {
			t.Fatalf("%s: public stream changed:\n%q", name, public)
		}
		publicHooked, publicHookedResult, publicTerminals := relayWithHook(t, tc.stream, false)
		hidden, hiddenResult := relayHidden(t, strings.NewReader(tc.stream), true)
		hooked, hookedResult, terminals := relayWithHook(t, tc.stream, true)
		for _, run := range []struct{ hidden, public string }{{hidden, public}, {hooked, publicHooked}} {
			assertCanonicalSSE(t, run.hidden)
			for _, leak := range []string{"bedrock", "inference_geo", "msg_bdrk", "upstream-identity", "invocation"} {
				if strings.Contains(run.hidden, leak) {
					t.Fatalf("%s: hidden stream leaked %q:\n%s", name, leak, run.hidden)
				}
			}
			hiddenNames, _ := sseEventsForTest(t, run.hidden)
			publicNames, _ := sseEventsForTest(t, run.public)
			if !reflect.DeepEqual(hiddenNames, publicNames) {
				t.Fatalf("%s: hidden events %v, public events %v\nhidden:\n%s\npublic:\n%q", name, hiddenNames, publicNames, run.hidden, run.public)
			}
		}
		if tc.content && (!strings.Contains(hidden, `"text":"hi"`) || !strings.Contains(hidden, `"output_tokens":10`) || !strings.Contains(hidden, `"stop_reason":"end_turn"`)) {
			t.Fatalf("%s: hidden stream lost content the public route relays:\n%s\npublic:\n%q", name, hidden, public)
		}
		if len(terminals) != 1 || len(publicTerminals) != 1 {
			t.Fatalf("%s: hook ran %d times hidden, %d public, want once", name, len(terminals), len(publicTerminals))
		}
		if terminals[0].UsageFields["output_tokens"] != nil && !strings.Contains(hooked, `"cost":0.5`) {
			t.Fatalf("%s: hidden stream lost the hook's usage annotation:\n%s", name, hooked)
		}
		assertSameSettlementOrNone(t, hiddenResult, publicResult)
		assertSameSettlementOrNone(t, hookedResult, publicHookedResult)
		split, _ := relayHidden(t, iotest.OneByteReader(strings.NewReader(tc.stream)), true)
		if split != hidden {
			t.Fatalf("%s: one-byte reads changed the hidden stream:\n%s\nvs\n%s", name, split, hidden)
		}
	}
}

// Each field a hidden route keeps must have its standard JSON type, nested
// usage objects keep only their standard keys, and an event's type is its
// event name: a value of another type, or a provider's own key, can name what
// served the request. A public route relays the events as sent.
func TestRelayAnthropicStreamHiddenFieldTypes(t *testing.T) {
	stop := "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for name, tc := range map[string]struct{ stream, want string }{
		"ping type": {
			"event: ping\ndata: {\"type\":\"bedrock_keepalive_us_east_1\"}\n\n" + strings.SplitAfter(upstreamIdentityStream, "\n\n")[0] + stop,
			"event: ping\ndata: {\"type\":\"ping\"}\n\n",
		},
		"message string": {
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":\"bedrock/claude-upstream-identity-2099\"}\n\n" + stop,
			"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		},
		"message fields": {
			"event: message_start\ndata: {\"type\":\"bedrock_start\",\"message\":{\"id\":\"msg_bdrk_01\",\"type\":\"bedrock_message\",\"role\":\"bedrock_agent\",\"content\":\"bedrock\",\"model\":\"claude-upstream-identity-2099\",\"stop_reason\":{\"bedrock\":1},\"stop_sequence\":null," +
				"\"usage\":{\"input_tokens\":\"bedrock\",\"output_tokens\":1,\"cache_creation\":{\"ephemeral_5m_input_tokens\":2,\"bedrock_region\":\"us-east-1\"},\"server_tool_use\":{\"web_search_requests\":1,\"bedrock_tool\":\"x\"}}}}\n\n" + stop,
			"event: message_start\ndata: {\"message\":{\"id\":\"msg_gateway\",\"model\":\"private/proxy-model\",\"role\":\"assistant\",\"stop_sequence\":null,\"type\":\"message\",\"usage\":{\"cache_creation\":{\"ephemeral_5m_input_tokens\":2},\"output_tokens\":1,\"server_tool_use\":{\"web_search_requests\":1}}},\"type\":\"message_start\"}\n\n",
		},
		// A block or delta that is not an object of a standard type is not
		// published at all.
		"block fields": {
			strings.SplitAfter(upstreamIdentityStream, "\n\n")[0] +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":\"bedrock-0\",\"content_block\":\"bedrock\"}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":\"bedrock\"}\n\n" + stop,
			"\"type\":\"message_start\"}\n\n" + stop,
		},
		"delta fields": {
			strings.SplitAfter(upstreamIdentityStream, "\n\n")[0] +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":{\"bedrock\":1}},\"usage\":{\"output_tokens\":\"bedrock\",\"cache_read_input_tokens\":null}}\n\n" + stop,
			"event: message_delta\ndata: {\"delta\":{\"stop_reason\":\"end_turn\"},\"type\":\"message_delta\",\"usage\":{\"cache_read_input_tokens\":null}}\n\n",
		},
		"missing type": {
			strings.SplitAfter(upstreamIdentityStream, "\n\n")[0] + "event: content_block_stop\ndata: {\"index\":0}\n\n" + stop,
			"event: content_block_stop\ndata: {\"index\":0,\"type\":\"content_block_stop\"}\n\n",
		},
		"delta not objects": {
			strings.SplitAfter(upstreamIdentityStream, "\n\n")[0] +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":\"bedrock\",\"usage\":\"bedrock\"}\n\n" + stop,
			"event: message_delta\ndata: {\"type\":\"message_delta\"}\n\n",
		},
	} {
		public, publicResult := relayHidden(t, strings.NewReader(tc.stream), false)
		if public != tc.stream {
			t.Fatalf("%s: public stream changed:\n%s", name, public)
		}
		hidden, hiddenResult := relayHidden(t, strings.NewReader(tc.stream), true)
		assertCanonicalSSE(t, hidden)
		if !strings.Contains(hidden, tc.want) || strings.Contains(hidden, "bedrock") || strings.Contains(hidden, "upstream-identity") {
			t.Fatalf("%s: hidden stream, want %q:\n%s", name, tc.want, hidden)
		}
		assertSameSettlementOrNone(t, hiddenResult, publicResult)
	}
}

// A hidden route names each event it publishes from a block's bytes as SSE
// does, by its last event line, spaced or not, and re-encodes the event the
// relay read wherever a public route does, with or without the settlement
// hook. The relay's own reading of the block, which settlement uses, is
// unchanged and the same on both routes.
func TestRelayAnthropicStreamHiddenLastEventLineNames(t *testing.T) {
	blocks := strings.SplitAfter(upstreamIdentityStream, "\n\n")
	geoDelta := strings.Replace(strings.TrimPrefix(blocks[2], "event: message_delta\n"), `"usage":{"output_tokens":10}`, `"usage":{"output_tokens":10,"inference_geo":"bedrock-us-east-1"}`, 1)
	for name, tc := range map[string]struct {
		stream string
		drop   string // a hidden route publishes no event holding this
	}{
		// SSE names this a provider event; the relay acts on message_start.
		"provider after start": {
			"event: message_start\nevent:bedrock_trace\ndata: {\"type\":\"bedrock_trace\",\"region\":\"bedrock-us-east-1\"}\n\n" + strings.Join(blocks, ""),
			"bedrock",
		},
		// SSE names this message_start; the relay reads a ping.
		"start after ping": {
			"event: ping\nevent:message_start\n" + strings.TrimPrefix(blocks[0], "event: message_start\n") + strings.Join(blocks[1:], ""),
			"msg_bdrk",
		},
		// An empty event line leaves SSE the data's type, message_start.
		"start after empty event line": {
			"event: ping\nevent:\n" + strings.TrimPrefix(blocks[0], "event: message_start\n") + strings.Join(blocks[1:], ""),
			"msg_bdrk",
		},
		// The relay holds a terminal message_delta that SSE names otherwise.
		"ping name on terminal": {
			blocks[0] + blocks[1] + "event: message_delta\nevent:ping\n" + geoDelta + blocks[3],
			"inference_geo",
		},
		"provider name on terminal": {
			blocks[0] + blocks[1] + "event: message_delta\nevent:bedrock_stop\n" + geoDelta + blocks[3],
			"inference_geo",
		},
	} {
		public, publicResult := relayHidden(t, strings.NewReader(tc.stream), false)
		hidden, hiddenResult := relayHidden(t, strings.NewReader(tc.stream), true)
		publicHooked, publicHookedResult, publicTerminals := relayWithHook(t, tc.stream, false)
		hooked, hookedResult, terminals := relayWithHook(t, tc.stream, true)
		for _, run := range []struct{ hidden, public string }{{hidden, public}, {hooked, publicHooked}} {
			assertCanonicalSSE(t, run.hidden)
			if strings.Contains(run.hidden, tc.drop) || strings.Contains(run.hidden, "bedrock") || strings.Contains(run.hidden, "upstream-identity") {
				t.Fatalf("%s: hidden stream leaked:\n%s", name, run.hidden)
			}
			hiddenNames, _ := sseEventsForTest(t, run.hidden)
			publicNames, _ := sseEventsForTest(t, run.public)
			if !reflect.DeepEqual(hiddenNames, publicNames) {
				t.Fatalf("%s: hidden events %v, public events %v\nhidden:\n%s\npublic:\n%s", name, hiddenNames, publicNames, run.hidden, run.public)
			}
		}
		if len(terminals) != len(publicTerminals) {
			t.Fatalf("%s: hook ran %d times hidden, %d public", name, len(terminals), len(publicTerminals))
		}
		assertSameSettlementOrNone(t, hiddenResult, publicResult)
		assertSameSettlementOrNone(t, hookedResult, publicHookedResult)
	}
}

// SSE joins an event's data lines with "\n", so a JSON object split between
// tokens parses and one split inside a string does not, nor does a block
// that repeats its data line, though the relay's reading finds an object in
// one line of each. Any CR makes a block not plain: SSE ends a line there,
// where the relay's reading does not.
func TestSSEEventsReadBySSERules(t *testing.T) {
	for _, tc := range []struct {
		data []string
		want string
	}{
		{[]string{`{"a":`, `1}`}, `{"a":1}`},
		{[]string{`{"text":"h`, `i"}`}, `null`},
		{[]string{`{"stale":true}`, `[1]`, `{"a":1}`, `{`}, `null`},
		{[]string{`{"a":1}`, `{"a":2}`}, `null`},
		{[]string{`null`}, `null`},
	} {
		got, _ := json.Marshal(sseEvent{data: tc.data}.payload())
		if string(got) != tc.want {
			t.Fatalf("payload(%q) = %s, want %s", tc.data, got, tc.want)
		}
	}
	events := sseEvents([]byte("event: a\r\ndata: 1\r\n\r\n: note\revent:b\rdata:2\r\revent: c\n\ndata: 3\ndata: 4"))
	if want := []sseEvent{{"a", []string{"1"}}, {"b", []string{"2"}}, {"", []string{"3", "4"}}}; !reflect.DeepEqual(events, want) {
		t.Fatalf("sseEvents = %+v, want %+v", events, want)
	}
	for block, want := range map[string]bool{
		"event: message_delta\ndata: {\"type\":\"message_delta\"}":             true,
		"id: 1\nevent: message_delta\ndata: {\"type\":\"message_delta\"}\n: x": true,
		"data: {\"type\":\"message_delta\"}":                                   true,
		"event: message_delta\r\ndata: {\"type\":\"message_delta\"}":           false,
		"event: message_delta\ndata: {\"type\":\"message_delta\",\r\"x\":1}":   false,
		"event: message_delta\ndata: {\"type\":\"message_delta\"}\ndata: {}":   false,
		"event: message_delta\nevent:ping\ndata: {\"type\":\"message_delta\"}": false,
		"event: message_delta\nevent:\ndata: {\"type\":\"ping\"}":              false,
	} {
		name, data := parseSSEBlock([]byte(block))
		if got := plainSSEBlock([]byte(block), anthropicEventName([]byte(block), name, data), data); got != want {
			t.Fatalf("plainSSEBlock(%q) = %t, want %t", block, got, want)
		}
	}
}
