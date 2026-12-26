package adapter

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// anthropicEvents is a provider's stream of these events.
func anthropicEvents(events ...string) string {
	var out strings.Builder
	for _, event := range events {
		var data struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(event), &data); err != nil {
			panic(err)
		}
		out.WriteString("event: " + data.Type + "\ndata: " + event + "\n\n")
	}
	return out.String()
}

func TestCollectAnthropicMessageKeepsTheMessage(t *testing.T) {
	for name, tc := range map[string]struct {
		events []string
		want   string
	}{
		"thinking, then the provider's tool next to the caller's": {
			events: []string{
				`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Look "}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"it up."}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}`,
				`{"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"opaque"}}`,
				`{"type":"content_block_start","index":2,"content_block":{"type":"server_tool_use","id":"s1","name":"web_search","input":{}}}`,
				`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"go\"}"}}`,
				`{"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"t1","name":"save","input":{}}}`,
				`{"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"{\"note\":\"a\"}"}}`,
				`{"type":"content_block_start","index":4,"content_block":{"type":"tool_use","id":"t2","name":"now","input":{}}}`,
				`{"type":"content_block_delta","index":4,"delta":{"type":"input_json_delta","partial_json":""}}`,
			},
			want: `[{"type":"thinking","thinking":"Look it up.","signature":"sig"},{"type":"redacted_thinking","data":"opaque"},
				{"type":"server_tool_use","id":"s1","name":"web_search","input":{"query":"go"}},
				{"type":"tool_use","id":"t1","name":"save","input":{"note":"a"}},{"type":"tool_use","id":"t2","name":"now","input":{}}]`,
		},
		"blocks that start with content": {
			events: []string{
				`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"A","signature":"s"}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"B"}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"t"}}`,
				`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"C","citations":[{"url":"1"}]}}`,
				`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"D"}}`,
				`{"type":"content_block_delta","index":1,"delta":{"type":"citations_delta","citation":{"url":"2"}}}`,
				`{"type":"content_block_delta","index":1,"delta":{"type":"citations_delta"}}`,
			},
			want: `[{"type":"thinking","thinking":"AB","signature":"st"},{"type":"text","text":"CD","citations":[{"url":"1"},{"url":"2"}]}]`,
		},
		"in the order of their index": {
			events: []string{
				`{"type":"content_block_start","index":2,"content_block":{"type":"text","text":"third"}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"first"}}`,
				`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"second"}}`,
			},
			want: `[{"type":"text","text":"first"},{"type":"text","text":"second"},{"type":"text","text":"third"}]`,
		},
		"an empty answer": {want: `[]`},
	} {
		t.Run(name, func(t *testing.T) {
			events := append([]string{`{"type":"message_start","message":{"usage":{"input_tokens":1}}}`}, tc.events...)
			events = append(events, `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}`, `{"type":"message_stop"}`)
			result, err := CollectAnthropicMessage(strings.NewReader(anthropicEvents(events...)))
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(result.Hosted.Content)
			if err != nil {
				t.Fatal(err)
			}
			var gotBlocks, want any
			if err := json.Unmarshal(got, &gotBlocks); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotBlocks, want) || result.Hosted.Paused {
				t.Errorf("paused=%v content=%s", result.Hosted.Paused, got)
			}
		})
	}
}

func TestCollectAnthropicMessageStopReason(t *testing.T) {
	for want, reasons := range map[bool][]string{true: {"pause_turn"}, false: {"pause_turn", "end_turn"}} {
		events := []string{`{"type":"message_start","message":{}}`}
		for _, reason := range reasons {
			events = append(events, `{"type":"message_delta","delta":{"stop_reason":"`+reason+`"}}`)
		}
		// A usage object may hold nothing but the searches.
		events = append(events, `{"type":"message_delta","delta":{},"usage":{"server_tool_use":{"web_search_requests":2}}}`, `{"type":"message_stop"}`)
		result, err := CollectAnthropicMessage(strings.NewReader(anthropicEvents(events...)))
		if err != nil {
			t.Fatal(err)
		}
		if result.Hosted.Paused != want || result.Usage == nil || result.Usage.WebSearchRequests != 2 {
			t.Errorf("%v: paused=%v usage=%+v", reasons, result.Hosted.Paused, result.Usage)
		}
	}
}
