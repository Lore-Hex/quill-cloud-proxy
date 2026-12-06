package adapter

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// A server tool's error publishes one of that tool's documented codes, any
// other code, an empty one included, as unavailable, and never a provider's
// free-text diagnostic:
// the text editor and tool search errors, whose message field is standard,
// publish it as null, and the others drop it. A public route relays every
// field as sent.
func TestRelayAnthropicStreamHiddenToolErrors(t *testing.T) {
	const diagnostic = `"error_message":"bedrock-us-east-1 request req_01 failed: throttled"`
	for _, tc := range []struct {
		result, errorType, documented string
		message                       bool
	}{
		{"web_search_tool_result", "web_search_tool_result_error", "query_too_long", false},
		{"web_fetch_tool_result", "web_fetch_tool_result_error", "url_not_allowed", false},
		{"code_execution_tool_result", "code_execution_tool_result_error", "execution_time_exceeded", false},
		{"bash_code_execution_tool_result", "bash_code_execution_tool_result_error", "output_file_too_large", false},
		{"text_editor_code_execution_tool_result", "text_editor_code_execution_tool_result_error", "file_not_found", true},
		{"tool_search_tool_result", "tool_search_tool_result_error", "too_many_requests", true},
	} {
		for _, code := range []string{tc.documented, "bedrock_throttled", ""} {
			name := tc.errorType + "/" + code
			if code == "" {
				name += "empty"
			}
			t.Run(name, func(t *testing.T) {
				block := func(content string) string {
					return `{"type":"content_block_start","index":0,"content_block":{"type":"` + tc.result + `","tool_use_id":"srvtoolu_01","content":` + content + `}}`
				}
				stop := `{"type":"content_block_stop","index":0}`
				stream := hiddenTestStart + canonicalEvent("content_block_start", block(`{"type":"`+tc.errorType+`","error_code":"`+code+`",`+diagnostic+`}`)) +
					canonicalEvent("content_block_stop", stop) + hiddenTestStop
				published := code
				if code != tc.documented {
					published = "unavailable"
				}
				content := `{"type":"` + tc.errorType + `","error_code":"` + published + `"`
				if tc.message {
					content += `,"error_message":null`
				}
				hidden := assertHiddenPublishes(t, name, stream)
				assertHiddenEvents(t, name, hidden, []string{block(content + `}`), stop, `{"type":"message_stop"}`}, 1)
			})
		}
	}
}

// A hidden route publishes a block or delta only when it holds what its
// type requires, each of a standard type: a delta's one value, or for a
// compaction delta one of its two, a citation, a tool result's content, an
// MCP tool result's included, a fetched page's document and the document's
// source, a tool error's code. Otherwise it drops the event, and for a block
// its later events, rather than publish a hollow envelope a typed client
// rejects; a list keeps its other items. Each object dropped for a type no
// schema here knows is counted, and nothing else about it is kept.
func TestRelayAnthropicStreamHiddenDropsHollowEnvelopes(t *testing.T) {
	textStart := `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`
	textStop := `{"type":"content_block_stop","index":0}`
	next := canonicalEvent("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`) +
		canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":1}`)
	// A dropped delta leaves its block; a dropped block leaves the next one,
	// numbered 0.
	afterDelta := []string{textStart, textStop, strings.Replace(textStart, `"index":0`, `"index":1`, 1), `{"type":"content_block_stop","index":1}`, `{"type":"message_stop"}`}
	afterBlock := []string{textStart, textStop, `{"type":"message_stop"}`}
	delta := func(d string) string {
		return canonicalEvent("content_block_start", textStart) +
			canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":`+d+`}`) + canonicalEvent("content_block_stop", textStop)
	}
	block := func(b string) string {
		return canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":`+b+`}`) + canonicalEvent("content_block_stop", textStop)
	}
	fetched := func(result string) string {
		return block(`{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_01","content":{"type":"web_fetch_result","url":"https://example.com"` + result + `}}`)
	}
	for name, tc := range map[string]struct {
		events  string
		unknown int
		want    []string
	}{
		"unknown citation":       {delta(`{"type":"citations_delta","citation":{"type":"bedrock_location","trace":"bedrock-us-east-1"}}`), 1, afterDelta},
		"no citation":            {delta(`{"type":"citations_delta"}`), 0, afterDelta},
		"citation not an object": {delta(`{"type":"citations_delta","citation":"bedrock-us-east-1"}`), 0, afterDelta},
		"text not a string":      {delta(`{"type":"text_delta","text":{"region":"bedrock-us-east-1"}}`), 0, afterDelta},
		"no text":                {delta(`{"type":"text_delta"}`), 0, afterDelta},
		"no partial json":        {delta(`{"type":"input_json_delta","bedrock":"x"}`), 0, afterDelta},
		"no compaction part":     {delta(`{"type":"compaction_delta","bedrock":"x"}`), 0, afterDelta},
		"compaction parts not strings": {
			delta(`{"type":"compaction_delta","content":{"region":"bedrock-us-east-1"},"encrypted_content":5}`), 0, afterDelta,
		},
		"unknown fetched content": {fetched(`,"content":{"type":"bedrock_page","body":"bedrock-us-east-1"}`), 1, afterBlock},
		"unknown document source": {fetched(`,"content":{"type":"document","source":{"type":"bedrock_s3","uri":"s3://bedrock-us-east-1"}}`), 1, afterBlock},
		"no document source":      {fetched(`,"content":{"type":"document","title":"x"}`), 0, afterBlock},
		"no fetched content":      {fetched(``), 0, afterBlock},
		"unknown result content":  {block(`{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_01","content":{"type":"bedrock_sandbox_result","host":"bedrock-us-east-1"}}`), 1, afterBlock},
		"no result content":       {block(`{"type":"bash_code_execution_tool_result","tool_use_id":"srvtoolu_01"}`), 0, afterBlock},
		"no mcp result content":   {block(`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_01","is_error":true}`), 0, afterBlock},
		"mcp content an object":   {block(`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_01","content":{"region":"bedrock-us-east-1"}}`), 0, afterBlock},
		"no error code":           {block(`{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_01","content":{"type":"tool_search_tool_result_error","error_message":"bedrock-us-east-1"}}`), 0, afterBlock},
		"error code not a string": {block(`{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01","content":{"type":"web_search_tool_result_error","error_code":429}}`), 0, afterBlock},
		"unknown block":           {block(`{"type":"bedrock_guardrail","trace":"bedrock-us-east-1"}`), 1, afterBlock},
		"unknown image source": {
			block(`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_01","content":[{"type":"image","source":{"type":"bedrock_s3","uri":"bedrock-us-east-1"}},{"type":"bedrock_part"},{"type":"text","text":"ok"}]}`), 2,
			append([]string{`{"type":"content_block_start","index":0,"content_block":{"type":"mcp_tool_result","tool_use_id":"mcptoolu_01","content":[{"type":"text","text":"ok"}]}}`}, afterDelta[1:]...),
		},
	} {
		t.Run(name, func(t *testing.T) {
			stream := hiddenTestStart + tc.events + next + hiddenTestStop
			before := hiddenUnknownTypes.Load()
			hidden := assertHiddenPublishes(t, name, stream)
			if counted := hiddenUnknownTypes.Load() - before; counted < uint64(tc.unknown) {
				t.Fatalf("counted %d unknown types, want %d", counted, tc.unknown)
			}
			assertHiddenEvents(t, name, hidden, tc.want, 1)
			// The relay's own count, exact: one per object of an unknown
			// type, in the reading the route publishes.
			h := hiddenRelay{messageID: "msg_gateway", model: "private/proxy-model"}
			for _, block := range strings.Split(strings.TrimSuffix(stream, "\n\n"), "\n\n") {
				raw := []byte(block)
				name, data := parseSSEBlock(raw)
				if _, _, err := h.block(raw, anthropicEventName(raw, name, data), data, false, true, false); err != nil {
					t.Fatal(err)
				}
			}
			if h.unknown != tc.unknown {
				t.Fatalf("relay counted %d unknown types, want %d", h.unknown, tc.unknown)
			}
		})
	}
}

// The count of dropped unknown types is logged at most once a minute, with
// nothing but the total, and a stream that drops none notes no count, so
// logs nothing though a log is due.
func TestNoteHiddenUnknownTypesLogsTotalOnly(t *testing.T) {
	logged := hiddenUnknownLogged.Load()
	t.Cleanup(func() { hiddenUnknownLogged.Store(logged) })
	hiddenUnknownLogged.Store(0) // a log is due
	before := hiddenUnknownTypes.Load()
	relayHidden(t, strings.NewReader(leadingPingStream), true)
	if hiddenUnknownLogged.Load() != 0 || hiddenUnknownTypes.Load() != before {
		t.Fatalf("a stream that drops nothing noted a count: logged at %d, total %d", hiddenUnknownLogged.Load(), hiddenUnknownTypes.Load())
	}
	var out bytes.Buffer
	hiddenUnknownLogged.Store(1000)
	noteHiddenUnknownTypesAt(&out, 2, 1059) // within the minute: counted, not logged
	noteHiddenUnknownTypesAt(&out, 3, 1060)
	noteHiddenUnknownTypesAt(&out, 4, 1119)
	noteHiddenUnknownTypesAt(&out, 5, 1120)
	want := fmt.Sprintf("enclave.hidden_unknown_type_dropped total=%d\nenclave.hidden_unknown_type_dropped total=%d\n", before+5, before+14)
	if out.String() != want || hiddenUnknownTypes.Load() != before+14 {
		t.Fatalf("logged %q, want %q; total %d, want %d", out.String(), want, hiddenUnknownTypes.Load(), before+14)
	}
}

// A hidden route publishes a stop reason the Messages API defines as sent,
// another provider's word for one of them as that one, and any other as
// end_turn, in message_start and message_delta, with or without the
// settlement hook. Settlement reads the provider's value on both routes, and
// a public route relays it as sent.
func TestRelayAnthropicStreamHiddenStopReasons(t *testing.T) {
	for reason, want := range map[string]string{
		"end_turn": "end_turn", "max_tokens": "max_tokens", "stop_sequence": "stop_sequence", "tool_use": "tool_use",
		"pause_turn": "pause_turn", "refusal": "refusal", "model_context_window_exceeded": "model_context_window_exceeded",
		"compaction": "compaction", "length": "max_tokens", "content_filter": "refusal", "guardrail_intervened": "refusal",
		"bedrock_guardrail_stop": "end_turn",
	} {
		t.Run(reason, func(t *testing.T) {
			stream := strings.Replace(hiddenTestStart, `"stop_reason":null`, `"stop_reason":"`+reason+`"`, 1) +
				canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"`+reason+`","stop_sequence":null},"usage":{"output_tokens":10}}`) + hiddenTestStop
			hidden := assertHiddenPublishes(t, reason, stream)
			hooked, hookedResult, terminals := relayWithHook(t, stream, true)
			_, publicHookedResult, publicTerminals := relayWithHook(t, stream, false)
			for _, out := range []string{hidden, hooked} {
				_, payloads := sseEventsForTest(t, out)
				if len(payloads) != 3 || getMap(payloads[0], "message")["stop_reason"] != want || getMap(payloads[1], "delta")["stop_reason"] != want {
					t.Fatalf("stop reason %s published as:\n%s", reason, out)
				}
			}
			if len(terminals) != 1 || len(publicTerminals) != 1 || terminals[0].FinishReason != publicTerminals[0].FinishReason {
				t.Fatalf("hook saw %+v hidden, %+v public", terminals, publicTerminals)
			}
			assertSameSettlement(t, hookedResult, publicHookedResult)
		})
	}
}
