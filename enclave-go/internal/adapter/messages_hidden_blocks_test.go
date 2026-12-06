package adapter

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// hiddenTestStart and hiddenTestStop frame the events these tests relay.
var (
	hiddenTestStart = strings.SplitAfter(upstreamIdentityStream, "\n\n")[0]
	hiddenTestStop  = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
)

// canonicalEvent is one canonical SSE block.
func canonicalEvent(name, data string) string { return "event: " + name + "\ndata: " + data + "\n\n" }

// assertHiddenPublishes relays stream on both routes and checks that the
// public route relays it as sent, the hidden one is canonical, names no
// "bedrock" and holds want, and settlement is the same.
func assertHiddenPublishes(t *testing.T, name, stream string, want ...string) string {
	t.Helper()
	public, publicResult := relayHidden(t, strings.NewReader(stream), false)
	if public != stream {
		t.Fatalf("%s: public stream changed:\n%s", name, public)
	}
	hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
	assertCanonicalSSE(t, hidden)
	if strings.Contains(hidden, "bedrock") {
		t.Fatalf("%s: hidden stream leaked:\n%s", name, hidden)
	}
	for _, w := range want {
		if !strings.Contains(hidden, w) {
			t.Fatalf("%s: hidden stream lacks %q:\n%s", name, w, hidden)
		}
	}
	assertSameSettlementOrNone(t, hiddenResult, publicResult)
	return hidden
}

// encoding/json keeps the last of a repeated key, so the checks see only it,
// while a client's parser may keep the first. A hidden route re-encodes a
// block whose JSON repeats a key, at any depth, rather than relay its bytes,
// for every event it would otherwise relay as received.
func TestRelayAnthropicStreamHiddenRepeatedKeys(t *testing.T) {
	start, stop := hiddenTestStart, hiddenTestStop
	for name, tc := range map[string]struct{ stream, want string }{
		"ping": {
			start + canonicalEvent("ping", `{"type":"bedrock-us-east-1","type":"ping"}`) + stop,
			canonicalEvent("ping", `{"type":"ping"}`),
		},
		"escaped key": {
			start + canonicalEvent("ping", `{"\u0074ype":"bedrock-us-east-1","type":"ping"}`) + stop,
			canonicalEvent("ping", `{"type":"ping"}`),
		},
		"null message": {
			canonicalEvent("message_start", `{"type":"message_start","message":"bedrock-us-east-1","message":null}`) + stop,
			canonicalEvent("message_start", `{"message":null,"type":"message_start"}`),
		},
		"no message": {
			canonicalEvent("message_start", `{"type":"bedrock-us-east-1","type":"message_start"}`) + stop,
			canonicalEvent("message_start", `{"type":"message_start"}`),
		},
		"block type": {
			start + canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"bedrock-us-east-1","type":"text","text":""}}`) + stop,
			canonicalEvent("content_block_start", `{"content_block":{"text":"","type":"text"},"index":0,"type":"content_block_start"}`),
		},
		"tool input": {
			start + canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_01","name":"lookup","input":{"q":"bedrock-us-east-1","q":"x"}}}`) + stop,
			canonicalEvent("content_block_start", `{"content_block":{"id":"toolu_01","input":{"q":"x"},"name":"lookup","type":"tool_use"},"index":0,"type":"content_block_start"}`),
		},
		"delta text": {
			start + canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"bedrock-us-east-1","text":"hi"}}`) + stop,
			canonicalEvent("content_block_delta", `{"delta":{"text":"hi","type":"text_delta"},"index":0,"type":"content_block_delta"}`),
		},
		"stop index": {
			start + canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":"bedrock-us-east-1","index":0}`) + stop,
			canonicalEvent("content_block_stop", `{"index":0,"type":"content_block_stop"}`),
		},
		"terminal stop reason": {
			start + canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"bedrock-us-east-1","stop_reason":"end_turn"},"usage":{"output_tokens":10}}`) + stop,
			canonicalEvent("message_delta", `{"delta":{"stop_reason":"end_turn"},"type":"message_delta","usage":{"output_tokens":10}}`),
		},
		"usage tier": {
			start + canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"service_tier":"bedrock-us-east-1","service_tier":"standard","output_tokens":10}}`) + stop,
			canonicalEvent("message_delta", `{"delta":{"stop_reason":"end_turn"},"type":"message_delta","usage":{"output_tokens":10,"service_tier":"standard"}}`),
		},
		"message_stop": {
			start + canonicalEvent("message_stop", `{"type":"bedrock-us-east-1","type":"message_stop"}`),
			canonicalEvent("message_stop", `{"type":"message_stop"}`),
		},
	} {
		t.Run(name, func(t *testing.T) { assertHiddenPublishes(t, name, tc.stream, tc.want) })
	}
}

// jsonKeyCount counts keys as written, wherever strings, escapes and spaces
// fall; decodedKeyCount counts the keys that survive decoding.
func TestJSONKeyCount(t *testing.T) {
	for data, want := range map[string]int{
		`{}`:                                 0,
		`["a",":"]`:                          0,
		`{"a":1}`:                            1,
		`{"a\\":1}`:                          1,
		"{\"a\" \t\r\n: 1}":                  1,
		`{"a":"b:c","d":"\":"}`:              2,
		`{"a":"\\\"","b":"\\"}`:              2,
		`{"a":{"b":[{"c":1},"d:",{}]}}`:      3,
		`{"a":"x\"y\":z","b":["c",{"d":2}]}`: 3,
	} {
		var decoded any
		if err := json.Unmarshal([]byte(data), &decoded); err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		if got := jsonKeyCount([]byte(data)); got != want || decodedKeyCount(decoded) != want {
			t.Fatalf("%s: jsonKeyCount %d, decodedKeyCount %d, want %d", data, got, decodedKeyCount(decoded), want)
		}
	}
	repeated := `{"a":1,"b":{"c":2,"c":3},"a":4}`
	var decoded map[string]any
	if err := json.Unmarshal([]byte(repeated), &decoded); err != nil {
		t.Fatal(err)
	}
	if jsonKeyCount([]byte(repeated)) != 5 || decodedKeyCount(decoded) != 3 || uniqueJSONKeys([]byte(repeated), decoded) {
		t.Fatalf("repeated keys: jsonKeyCount %d, decodedKeyCount %d", jsonKeyCount([]byte(repeated)), decodedKeyCount(decoded))
	}
}

// A content block or delta keeps only its type's standard fields, each of
// its JSON type, nested citations, results and callers included; the
// model's text and tool input stay as sent, <, > and & too. A public route
// relays the events as sent.
func TestRelayAnthropicStreamHiddenBlockEnvelopes(t *testing.T) {
	start, stop := hiddenTestStart, hiddenTestStop
	for name, tc := range map[string]struct{ events, want string }{
		"text delta": {
			canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"<b>&amp; é\n","provider":"bedrock-us-east-1"}}`),
			canonicalEvent("content_block_delta", `{"delta":{"text":"<b>&amp; é\n","type":"text_delta"},"index":0,"type":"content_block_delta"}`),
		},
		"text citations": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"","citations":[{"type":"page_location","cited_text":"b","document_index":1,"document_title":null,"start_page_number":1,"end_page_number":2,"region":"bedrock-us-east-1"},{"type":"bedrock_location"}]}}`),
			canonicalEvent("content_block_start", `{"content_block":{"citations":[{"cited_text":"b","document_index":1,"document_title":null,"end_page_number":2,"start_page_number":1,"type":"page_location"}],"text":"","type":"text"},"index":0,"type":"content_block_start"}`),
		},
		"text block": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"","provider":"bedrock-us-east-1"}}`),
			canonicalEvent("content_block_start", `{"content_block":{"text":"","type":"text"},"index":0,"type":"content_block_start"}`),
		},
		"tool block": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_01","name":"get_weather","input":{"city":"Paris","n":3,"nested":{"region":"eu"}},"region":"bedrock-us-east-1","caller":{"type":"bedrock_agent"}}}`),
			canonicalEvent("content_block_start", `{"content_block":{"id":"toolu_01","input":{"city":"Paris","n":3,"nested":{"region":"eu"}},"name":"get_weather","type":"tool_use"},"index":0,"type":"content_block_start"}`),
		},
		"tool caller": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","id":"srvtoolu_01","name":"web_search","input":{},"caller":{"type":"code_execution_20250825","tool_id":"srvtoolu_00","region":"bedrock-us-east-1"}}}`),
			canonicalEvent("content_block_start", `{"content_block":{"caller":{"tool_id":"srvtoolu_00","type":"code_execution_20250825"},"id":"srvtoolu_01","input":{},"name":"web_search","type":"server_tool_use"},"index":0,"type":"content_block_start"}`),
		},
		"input json delta": {
			canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"city\": \"Paris\"}","provider":"bedrock-us-east-1"}}`),
			canonicalEvent("content_block_delta", `{"delta":{"partial_json":"{\"city\": \"Paris\"}","type":"input_json_delta"},"index":0,"type":"content_block_delta"}`),
		},
		"thinking delta": {
			canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm","region":"bedrock-us-east-1"}}`),
			canonicalEvent("content_block_delta", `{"delta":{"thinking":"hmm","type":"thinking_delta"},"index":0,"type":"content_block_delta"}`),
		},
		"signature delta": {
			canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQB","region":"bedrock-us-east-1"}}`),
			canonicalEvent("content_block_delta", `{"delta":{"signature":"EqQB","type":"signature_delta"},"index":0,"type":"content_block_delta"}`),
		},
		"citation": {
			canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"citations_delta","citation":{"type":"char_location","cited_text":"x","document_index":0,"document_title":null,"start_char_index":0,"end_char_index":1,"region":"bedrock-us-east-1"}}}`),
			canonicalEvent("content_block_delta", `{"delta":{"citation":{"cited_text":"x","document_index":0,"document_title":null,"end_char_index":1,"start_char_index":0,"type":"char_location"},"type":"citations_delta"},"index":0,"type":"content_block_delta"}`),
		},
		"search results": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01","content":[{"type":"web_search_result","url":"https://example.com","title":"Example","encrypted_content":"abc","page_age":null,"engine":"bedrock-us-east-1"},{"type":"bedrock_search_result","url":"https://bedrock-us-east-1.example"},"bedrock"]}}`),
			canonicalEvent("content_block_start", `{"content_block":{"content":[{"encrypted_content":"abc","page_age":null,"title":"Example","type":"web_search_result","url":"https://example.com"}],"tool_use_id":"srvtoolu_01","type":"web_search_tool_result"},"index":0,"type":"content_block_start"}`),
		},
		"edited lines": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_03","content":{"type":"text_editor_code_execution_str_replace_result","old_start":1,"old_lines":1,"new_start":1,"new_lines":1,"lines":["-a",{"region":"bedrock-us-east-1"},"+b"]}}}`),
			canonicalEvent("content_block_start", `{"content_block":{"content":{"lines":["-a","+b"],"new_lines":1,"new_start":1,"old_lines":1,"old_start":1,"type":"text_editor_code_execution_str_replace_result"},"tool_use_id":"srvtoolu_03","type":"text_editor_code_execution_tool_result"},"index":0,"type":"content_block_start"}`),
		},
		"caller on a result without one": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_06","content":{"type":"code_execution_tool_result_error","error_code":"unavailable"},"caller":{"type":"direct"}}}`),
			canonicalEvent("content_block_start", `{"content_block":{"content":{"error_code":"unavailable","type":"code_execution_tool_result_error"},"tool_use_id":"srvtoolu_06","type":"code_execution_tool_result"},"index":0,"type":"content_block_start"}`),
		},
		"wrong type": {
			canonicalEvent("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":{"region":"bedrock-us-east-1"}}}`),
			canonicalEvent("content_block_start", `{"content_block":{"type":"text"},"index":0,"type":"content_block_start"}`),
		},
	} {
		t.Run(name, func(t *testing.T) { assertHiddenPublishes(t, name, start+tc.events+stop, tc.want) })
	}
	// A message_start's content keeps its standard blocks, filtered.
	stream := strings.Replace(start, `"content":[]`, `"content":[{"type":"text","text":"pre","provider":"bedrock-us-east-1"},{"type":"bedrock_block"},"bedrock"]`, 1) + stop
	hidden := assertHiddenPublishes(t, "message content", stream)
	if _, payloads := sseEventsForTest(t, hidden); !reflect.DeepEqual(getMap(payloads[0], "message")["content"], []any{map[string]any{"type": "text", "text": "pre"}}) {
		t.Fatalf("message content published as %v", getMap(payloads[0], "message")["content"])
	}
}

// standardBlocks holds every content block type of the Messages API with
// each of its standard fields.
var standardBlocks = []string{
	`{"type":"text","text":"","citations":[{"type":"char_location","cited_text":"a","document_index":0,"document_title":"Doc","start_char_index":0,"end_char_index":1,"file_id":null},{"type":"page_location","cited_text":"b","document_index":1,"document_title":null,"start_page_number":1,"end_page_number":2},{"type":"content_block_location","cited_text":"c","document_index":2,"document_title":"T","start_block_index":0,"end_block_index":1},{"type":"web_search_result_location","cited_text":"d","url":"https://example.com","title":"Ex","encrypted_index":"enc"},{"type":"search_result_location","cited_text":"e","search_result_index":0,"source":"https://example.com/s","title":null,"start_block_index":0,"end_block_index":0}]}`,
	`{"type":"thinking","thinking":"","signature":""}`,
	`{"type":"redacted_thinking","data":"EmwKAhgB"}`,
	`{"type":"tool_use","id":"toolu_01","name":"get_weather","input":{},"caller":{"type":"direct"}}`,
	`{"type":"server_tool_use","id":"srvtoolu_01","name":"web_search","input":{"query":"q"},"caller":{"type":"code_execution_20250825","tool_id":"srvtoolu_00"}}`,
	`{"type":"web_search_tool_result","tool_use_id":"srvtoolu_01","content":[{"type":"web_search_result","url":"https://example.com","title":"Ex","encrypted_content":"enc","page_age":"April 1, 2025"}]}`,
	`{"type":"web_search_tool_result","tool_use_id":"srvtoolu_02","content":{"type":"web_search_tool_result_error","error_code":"max_uses_exceeded"}}`,
	`{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_03","content":{"type":"web_fetch_result","url":"https://example.com","retrieved_at":"2025-08-25T10:30:00Z","content":{"type":"document","title":"Ex","source":{"type":"text","media_type":"text/plain","data":"body"}}}}`,
	`{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_04","content":{"type":"web_fetch_result","url":"https://example.com/a.pdf","retrieved_at":null,"content":{"type":"document","title":null,"source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}}}`,
	`{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_05","content":{"type":"web_fetch_tool_result_error","error_code":"url_not_accessible"}}`,
	`{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_06","content":{"type":"code_execution_result","stdout":"4\n","stderr":"","return_code":0,"content":[{"type":"code_execution_output","file_id":"file_01"}]}}`,
	`{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_07","content":{"type":"code_execution_tool_result_error","error_code":"unavailable"}}`,
	`{"type":"bash_code_execution_tool_result","tool_use_id":"srvtoolu_08","content":{"type":"bash_code_execution_result","stdout":"ok","stderr":"","return_code":1,"content":[{"type":"bash_code_execution_output","file_id":"file_02"}]}}`,
	`{"type":"bash_code_execution_tool_result","tool_use_id":"srvtoolu_09","content":{"type":"bash_code_execution_tool_result_error","error_code":"too_many_requests"}}`,
	`{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_10","content":{"type":"text_editor_code_execution_view_result","file_type":"text","content":"x","num_lines":1,"start_line":1,"total_lines":1}}`,
	`{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_11","content":{"type":"text_editor_code_execution_create_result","is_file_update":false}}`,
	`{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_12","content":{"type":"text_editor_code_execution_str_replace_result","old_start":1,"old_lines":1,"new_start":1,"new_lines":2,"lines":["-a","+b"]}}`,
	`{"type":"text_editor_code_execution_tool_result","tool_use_id":"srvtoolu_13","content":{"type":"text_editor_code_execution_tool_result_error","error_code":"file_not_found","error_message":null}}`,
	`{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_14","content":{"type":"tool_search_tool_search_result","tool_references":[{"type":"tool_reference","tool_name":"get_weather"}]}}`,
	`{"type":"tool_search_tool_result","tool_use_id":"srvtoolu_15","content":{"type":"tool_search_tool_result_error","error_code":"invalid_tool_input"}}`,
	`{"type":"mcp_tool_use","id":"mcptoolu_01","name":"echo","server_name":"example","input":{"text":"hi"}}`,
	`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_01","is_error":false,"content":[{"type":"text","text":"hi","citations":null}]}`,
	`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_02","is_error":true,"content":"failed"}`,
	`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_04","content":""}`,
	`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_05","content":[]}`,
	`{"type":"container_upload","file_id":"file_03"}`,
	// Newer standard fields and types.
	`{"type":"compaction","content":"Summary of the earlier turns."}`,
	`{"type":"tool_use","id":"toolu_02","name":"get_weather","input":{},"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_16"},"toolset_name":"weather"}`,
	`{"type":"web_search_tool_result","tool_use_id":"srvtoolu_17","content":[{"type":"web_search_result","url":"https://example.com","title":null,"encrypted_content":"enc","page_age":null}],"caller":{"type":"direct"}}`,
	`{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_18","content":{"type":"web_fetch_result","url":"https://example.com","retrieved_at":null,"content":{"type":"document","title":"Ex","citations":{"enabled":true},"source":{"type":"text","media_type":"text/plain","data":"body"}}},"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_19"}}`,
	`{"type":"code_execution_tool_result","tool_use_id":"srvtoolu_20","content":{"type":"encrypted_code_execution_result","encrypted_stdout":"ZW5j","stderr":"","return_code":0,"content":[]}}`,
	`{"type":"mcp_tool_result","tool_use_id":"mcptoolu_03","is_error":false,"content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}},{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}]}`,
	// Standard fields that may be null.
	`{"type":"compaction","content":null,"encrypted_content":null,"signature":null}`,
	`{"type":"tool_use","id":"toolu_03","name":"get_weather","input":{},"toolset_name":null}`,
	`{"type":"web_fetch_tool_result","tool_use_id":"srvtoolu_21","content":{"type":"web_fetch_result","url":"https://example.com","retrieved_at":null,"content":{"type":"document","title":null,"citations":null,"source":{"type":"text","media_type":"text/plain","data":"body"}}}}`,
}

// Every standard block and delta, with all its standard fields, is relayed
// by a hidden route exactly as a public route relays it.
func TestRelayAnthropicStreamHiddenStandardBlocksUnchanged(t *testing.T) {
	var body strings.Builder
	for i, block := range standardBlocks {
		index := strconv.Itoa(i)
		body.WriteString(canonicalEvent("content_block_start", `{"type":"content_block_start","index":`+index+`,"content_block":`+block+`}`))
		body.WriteString(canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":`+index+`}`))
	}
	for _, delta := range []string{
		`{"type":"text_delta","text":"hi <b>&amp;"}`,
		`{"type":"thinking_delta","thinking":"hmm"}`,
		`{"type":"signature_delta","signature":"EqQB"}`,
		`{"type":"input_json_delta","partial_json":"{\"q\":"}`,
		`{"type":"citations_delta","citation":{"type":"web_search_result_location","cited_text":"d","url":"https://example.com","title":null,"encrypted_index":"enc"}}`,
		`{"type":"citations_delta","citation":{"type":"page_location","cited_text":"b","document_index":1,"document_title":"T","start_page_number":1,"end_page_number":2,"file_id":"file_04"}}`,
		`{"type":"compaction_delta","content":"Summary"}`,
		`{"type":"compaction_delta","encrypted_content":"ZW5j"}`,
		`{"type":"compaction_delta","content":null,"encrypted_content":null}`,
	} {
		body.WriteString(canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":`+delta+`}`))
	}
	body.WriteString(canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":null,"stop_sequence":null},"usage":{"output_tokens":5,"cache_creation":null,"server_tool_use":null}}`))
	// An empty stop reason, which the relay reads as none.
	body.WriteString(canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":""},"usage":{"output_tokens":6}}`))
	body.WriteString(canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":10}}`))
	stream := hiddenTestStart + body.String() + hiddenTestStop
	hidden := assertHiddenPublishes(t, "standard blocks", stream)
	if rest := strings.SplitN(hidden, "\n\n", 2)[1]; rest != body.String()+hiddenTestStop {
		t.Fatalf("hidden stream changed a standard block:\n%s\nwant\n%s", rest, body.String()+hiddenTestStop)
	}
}

// unknownBlockEvents holds blocks of types the Messages API does not define,
// or of none, and a delta of an unknown type on a standard block, between
// standard blocks; unknown marks the events a hidden route drops.
var unknownBlockEvents = []struct {
	unknown bool
	name    string
	data    string
}{
	{false, "content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`},
	{false, "content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"a"}}`},
	{false, "content_block_stop", `{"type":"content_block_stop","index":0}`},
	{true, "content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"bedrock_guardrail","trace":"bedrock-us-east-1"}}`},
	{true, "content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"bedrock-us-east-1"}}`},
	{true, "content_block_stop", `{"type":"content_block_stop","index":1}`},
	{false, "content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_01","name":"get_weather","input":{}}}`},
	{false, "content_block_delta", `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"city\":\"Paris\"}"}}`},
	{true, "content_block_delta", `{"type":"content_block_delta","index":2,"delta":{"type":"bedrock_trace_delta","trace":"bedrock-us-east-1"}}`},
	{false, "content_block_stop", `{"type":"content_block_stop","index":2}`},
	{true, "content_block_start", `{"type":"content_block_start","index":3,"content_block":{"text":"bedrock-us-east-1"}}`},
	{true, "content_block_stop", `{"type":"content_block_stop","index":3}`},
	{false, "content_block_start", `{"type":"content_block_start","index":4,"content_block":{"type":"text","text":""}}`},
	{false, "content_block_delta", `{"type":"content_block_delta","index":4,"delta":{"type":"text_delta","text":"b"}}`},
	{false, "content_block_stop", `{"type":"content_block_stop","index":4}`},
	{false, "message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":10}}`},
}

// unknownBlocksStream is unknownBlockEvents framed natively, and with
// knownOnly set, without the events marked unknown.
func unknownBlocksStream(knownOnly bool) string {
	var stream strings.Builder
	for _, e := range unknownBlockEvents {
		if !e.unknown || !knownOnly {
			stream.WriteString(canonicalEvent(e.name, e.data))
		}
	}
	return hiddenTestStart + stream.String() + hiddenTestStop
}

// A hidden route drops a content block of a type it does not know, or of
// none, with all of its events, and a delta of a type it does not know; a
// relayed stream renumbers later blocks to close the gap, with or without
// the settlement hook. Settlement reads the stream as a public route does.
func TestRelayAnthropicStreamHiddenUnknownBlocks(t *testing.T) {
	stream := unknownBlocksStream(false)
	hidden := assertHiddenPublishes(t, "unknown blocks", stream)
	want := []string{
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"a"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_01","name":"get_weather","input":{}}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"city\":\"Paris\"}"}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"b"}}`,
		`{"type":"content_block_stop","index":2}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":10}}`,
		`{"type":"message_stop"}`,
	}
	assertHiddenEvents(t, "relayed", hidden, want, 1)
	split, _ := relayHidden(t, iotest.OneByteReader(strings.NewReader(stream)), true)
	if split != hidden {
		t.Fatalf("one-byte reads changed the hidden stream:\n%s", split)
	}
	hooked, hookedResult, terminals := relayWithHook(t, stream, true)
	_, publicHookedResult, publicTerminals := relayWithHook(t, stream, false)
	if len(terminals) != 1 || len(publicTerminals) != 1 || strings.Contains(hooked, "bedrock") {
		t.Fatalf("hook ran %d times hidden, %d public:\n%s", len(terminals), len(publicTerminals), hooked)
	}
	want[9] = `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":10,"cost":0.5}}`
	assertHiddenEvents(t, "hooked", hooked, want, 1)
	assertSameSettlement(t, hookedResult, publicHookedResult)

	// In a synthetic stream the relay numbers blocks itself.
	assertSyntheticDropsOnly(t, "synthetic", strings.SplitN(stream, "\n\n", 2)[1], strings.SplitN(unknownBlocksStream(true), "\n\n", 2)[1])
}

// assertSyntheticDropsOnly checks that a hidden route publishes for a
// synthetic stream what a public route publishes for knownOnly, the stream
// without the events of unknown blocks, and settles it as a public route
// does.
func assertSyntheticDropsOnly(t *testing.T, name, stream, knownOnly string) {
	t.Helper()
	if public, _ := relayHidden(t, strings.NewReader(stream), false); !strings.Contains(public, "bedrock_guardrail") {
		t.Fatalf("%s: public synthetic stream dropped the unknown block, so this proves nothing:\n%s", name, public)
	}
	assertSyntheticPublishes(t, name, stream, knownOnly)
}

// assertSyntheticPublishes checks that a hidden route publishes for a
// synthetic stream what a public route publishes for knownOnly, and settles
// it as a public route settles the stream itself.
func assertSyntheticPublishes(t *testing.T, name, stream, knownOnly string) {
	t.Helper()
	_, publicResult := relayHidden(t, strings.NewReader(stream), false)
	wantStream, _ := relayHidden(t, strings.NewReader(knownOnly), false)
	_, wantPayloads := sseEventsForTest(t, wantStream)
	var want []string
	for _, payload := range wantPayloads[1:] {
		body, _ := json.Marshal(payload)
		want = append(want, string(body))
	}
	hidden, hiddenResult := relayHidden(t, strings.NewReader(stream), true)
	assertCanonicalSSE(t, hidden)
	if strings.Contains(hidden, "bedrock") {
		t.Fatalf("%s: hidden synthetic stream leaked:\n%s", name, hidden)
	}
	assertHiddenEvents(t, name, hidden, want, 1)
	assertSameSettlementOrNone(t, hiddenResult, publicResult)
}

// A hidden route tracks dropped blocks in the reading it publishes: the
// events SSE reads from a relayed block, and in a synthetic stream the event
// the relay read, which is all it re-encodes, unless no client can read the
// block, when it publishes, and tracks, nothing of it.
func TestRelayAnthropicStreamHiddenDropsFollowPublication(t *testing.T) {
	unknownStart := `{"type":"content_block_start","index":1,"content_block":{"type":"bedrock_guardrail","trace":"bedrock-us-east-1"}}`
	tail := canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"x"}}`) +
		canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":1}`) +
		canonicalEvent("content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"text","text":""}}`) +
		canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":2}`) + hiddenTestStop
	// SSE names this block a ping, as a public route relays it, so no block
	// is dropped: block 1, whose events come first, is numbered 0, and
	// block 2 is numbered 1.
	renamed := hiddenTestStart + "event: content_block_start\nevent:ping\ndata: " + unknownStart + "\n\n" + tail
	hidden := assertHiddenPublishes(t, "renamed", renamed)
	assertHiddenEvents(t, "renamed", hidden, []string{
		`{"type":"ping"}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"x"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_stop"}`,
	}, 1)
	// No client can read this block's joined data, so a synthetic stream
	// publishes nothing of it, as if it were not there, though the relay
	// reads an unknown block in one line.
	repeated := "event: content_block_start\ndata: " + unknownStart + "\ndata: " + unknownStart + "\n\n" + tail
	assertSyntheticDropsOnly(t, "repeated", repeated, tail)
	// A synthetic stream does not frame a block with no event line, but SSE
	// names it by its type: its block is dropped, and with it its later
	// events.
	assertSyntheticPublishes(t, "unnamed", "data: "+unknownStart+"\n\n"+tail, strings.SplitN(tail, "\n\n", 3)[2])
	// Only a relayed stream renumbers: in a synthetic one, a delta whose
	// block never started keeps the index a public route gives it.
	dangling := canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"{}"}}`) + hiddenTestStop
	assertSyntheticDropsOnly(t, "dangling", canonicalEvent("content_block_start", unknownStart)+dangling, dangling)
}

// assertHiddenEvents checks that the events of a hidden stream, from the
// skip'th on, are want.
func assertHiddenEvents(t *testing.T, name, hidden string, want []string, skip int) {
	t.Helper()
	names, payloads := sseEventsForTest(t, hidden)
	if len(payloads) != skip+len(want) {
		t.Fatalf("%s: %d events %v, want %d:\n%s", name, len(payloads), names, skip+len(want), hidden)
	}
	for i, w := range want {
		var payload map[string]any
		if err := json.Unmarshal([]byte(w), &payload); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(payloads[skip+i], payload) || names[skip+i] != payload["type"] {
			t.Fatalf("%s: event %d is %s %v, want %s:\n%s", name, skip+i, names[skip+i], payloads[skip+i], w, hidden)
		}
	}
}

// A block whose data lines do not join into one JSON object is not an event
// a client can read: a public route relays its bytes as sent, and a hidden
// route publishes nothing of it, though the relay finds an object in one of
// its lines, in a relayed or a synthetic stream, with or without the
// settlement hook. Settlement, and the terminal hold, read the block as the
// relay does, the same on both routes: the hook runs once on each, and a
// public route emits the event the relay read.
func TestRelayAnthropicStreamHiddenInvalidJoinedData(t *testing.T) {
	twoDeltas := "event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"a"}}` + "\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"b"}}` + "\n\n"
	terminal := canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}`)
	hidden := assertHiddenPublishes(t, "text deltas", hiddenTestStart+twoDeltas+terminal+hiddenTestStop)
	if names, _ := sseEventsForTest(t, hidden); !reflect.DeepEqual(names, []string{"message_start", "message_delta", "message_stop"}) {
		t.Fatalf("hidden events %v:\n%s", names, hidden)
	}
	_, result := relayHidden(t, strings.NewReader(hiddenTestStart+twoDeltas+terminal+hiddenTestStop), true)
	if result.Text != "b" {
		t.Fatalf("settlement text %q, want the relay's reading", result.Text)
	}

	twoTerminals := "event: message_delta\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":5}}` + "\n" +
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}` + "\n\n"
	stream := hiddenTestStart + twoTerminals + hiddenTestStop
	hidden = assertHiddenPublishes(t, "terminals", stream)
	if names, _ := sseEventsForTest(t, hidden); !reflect.DeepEqual(names, []string{"message_start", "message_stop"}) {
		t.Fatalf("hidden events %v:\n%s", names, hidden)
	}
	synthetic := canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`) +
		twoTerminals + hiddenTestStop
	for name, tc := range map[string]struct {
		stream string
		want   []string // the hidden stream's events
	}{
		"relayed":          {stream, []string{"message_start", "message_stop"}},
		"synthetic":        {synthetic, []string{"message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_stop"}},
		"relayed at EOF":   {hiddenTestStart + twoTerminals, []string{"message_start", "message_stop"}},
		"synthetic at EOF": {strings.TrimSuffix(synthetic, hiddenTestStop), []string{"message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_stop"}},
	} {
		t.Run(name, func(t *testing.T) {
			hidden, hiddenResult := relayHidden(t, strings.NewReader(tc.stream), true)
			hooked, hookedResult, terminals := relayWithHook(t, tc.stream, true)
			publicHooked, publicHookedResult, publicTerminals := relayWithHook(t, tc.stream, false)
			_, publicResult := relayHidden(t, strings.NewReader(tc.stream), false)
			for _, out := range []string{hidden, hooked} {
				assertCanonicalSSE(t, out)
				if names, _ := sseEventsForTest(t, out); !reflect.DeepEqual(names, tc.want) {
					t.Fatalf("hidden events %v, want %v:\n%s", names, tc.want, out)
				}
			}
			if len(terminals) != 1 || len(publicTerminals) != 1 || terminals[0].FinishReason != publicTerminals[0].FinishReason ||
				!reflect.DeepEqual(terminals[0].Result, publicTerminals[0].Result) {
				t.Fatalf("hook saw %+v hidden, %+v public", terminals, publicTerminals)
			}
			if !strings.Contains(publicHooked, `"stop_reason":"end_turn"`) || !strings.Contains(publicHooked, `"cost":0.5`) {
				t.Fatalf("public hooked stream does not emit the event the relay read:\n%s", publicHooked)
			}
			assertSameSettlement(t, hiddenResult, publicResult)
			assertSameSettlement(t, hookedResult, publicHookedResult)
		})
	}
}

// A message_stop whose data lines do not join into one JSON object, though
// its last one parses, still ends the stream by the relay's reading, in a
// synthetic stream as in a relayed one. The settlement hook runs once, a
// hidden route publishes the held terminal event once and nothing of the
// stop, and nothing after the stop is published or settled. A public route,
// which relays the stop as the relay read it, is the control.
func TestRelayAnthropicStreamHiddenUnreadableMessageStop(t *testing.T) {
	badStop := "event: message_stop\n" +
		`data: {"type":"message_stop",` + "\n" +
		`data: {"type":"message_stop"}` + "\n\n"
	text := canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`)
	terminal := canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":10}}`)
	trailing := canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" late"}}`) +
		canonicalEvent("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_late","name":"late","input":{}}}`) +
		canonicalEvent("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{}"}}`) +
		canonicalEvent("content_block_stop", `{"type":"content_block_stop","index":1}`) +
		canonicalEvent("message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":99}}`)
	synthetic := []string{"message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_delta"}
	relayed := []string{"message_start", "message_delta"}
	for name, tc := range map[string]struct {
		stream  string
		want    []string // the hidden stream's events
		settles int      // terminal events, and hook runs, on each route
	}{
		"synthetic at EOF":                      {text + terminal + badStop, synthetic, 1},
		"synthetic, trailing blocks":            {text + terminal + badStop + trailing, synthetic, 1},
		"synthetic, trailing blocks and a stop": {text + terminal + badStop + trailing + hiddenTestStop, synthetic, 1},
		"synthetic, no terminal":                {text + badStop + trailing, synthetic[:4], 0},
		"relayed at EOF":                        {hiddenTestStart + terminal + badStop, relayed, 1},
		"relayed, trailing blocks and a stop":   {hiddenTestStart + terminal + badStop + trailing + hiddenTestStop, relayed, 1},
	} {
		t.Run(name, func(t *testing.T) {
			hidden, hiddenResult := relayHidden(t, strings.NewReader(tc.stream), true)
			hooked, hookedResult, terminals := relayWithHook(t, tc.stream, true)
			public, publicResult := relayHidden(t, strings.NewReader(tc.stream), false)
			publicHooked, publicHookedResult, publicTerminals := relayWithHook(t, tc.stream, false)
			for _, out := range []string{hidden, hooked} {
				assertCanonicalSSE(t, out)
				if names, _ := sseEventsForTest(t, out); !reflect.DeepEqual(names, tc.want) {
					t.Fatalf("hidden events %v, want %v:\n%s", names, tc.want, out)
				}
			}
			for _, out := range []string{public, publicHooked} {
				if strings.Contains(out, "late") || strings.Count(out, "event: message_delta\n") != tc.settles {
					t.Fatalf("public stream does not end at the stop:\n%s", out)
				}
			}
			if len(terminals) != tc.settles || len(publicTerminals) != tc.settles {
				t.Fatalf("hook ran %d times hidden, %d public, want %d", len(terminals), len(publicTerminals), tc.settles)
			}
			for i := range terminals {
				if terminals[i].FinishReason != publicTerminals[i].FinishReason || !reflect.DeepEqual(terminals[i].Result, publicTerminals[i].Result) {
					t.Fatalf("hook saw %+v hidden, %+v public", terminals[i], publicTerminals[i])
				}
			}
			for _, result := range []StreamResult{hiddenResult, hookedResult, publicResult, publicHookedResult} {
				if strings.Contains(result.Text, "late") || len(result.ToolCalls) != 0 || result.FinishReason == "tool_calls" {
					t.Fatalf("settled past the stop: %+v", result)
				}
			}
			assertSameSettlementOrNone(t, hiddenResult, publicResult)
			assertSameSettlementOrNone(t, hookedResult, publicHookedResult)
		})
	}
	// A failed write of a synthetic stream's stop ends the relay with the
	// error, on both routes.
	for _, hide := range []bool{false, true} {
		w := &failOnWrite{marker: "event: message_stop"}
		_, err := RelayAnthropicStreamWithOptions(strings.NewReader(text+terminal+hiddenTestStop), w, "msg_gateway", "private/proxy-model", AnthropicRelayOptions{HideUpstreamIdentity: hide})
		if !errors.Is(err, errWriteFailed) {
			t.Fatalf("hide %v: relay returned %v after a failed write:\n%s", hide, err, w.out.String())
		}
	}
}
