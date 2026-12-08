package adapter

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestAsyncStageDTerminalOrder(t *testing.T) {
	for _, route := range []string{"responses", "chat"} {
		for _, reason := range []string{"cap_reached", "heartbeat_lost"} {
			t.Run(route+"/"+reason, func(t *testing.T) {
				var out bytes.Buffer
				seen, metadataCalls := 0, 0
				control := &StreamControl{
					BeforeSlice: func(delta StreamDelta) error {
						if delta.Type == "text_delta" {
							seen++
						}
						if seen == 2 {
							return &ControlledTermination{FinishReason: "length", TRFinishReason: reason}
						}
						return nil
					},
					BeforeTerminal: func(terminal StreamTerminal) error { return terminal.Emit() },
					AfterTerminal: func(StreamResult) (map[string]any, error) {
						metadataCalls++
						return map[string]any{"trusted_router_settlement": map[string]any{"settlement_status": "settled"}}, nil
					},
				}
				var err error
				terminal := `"tr_finish_reason":"` + reason + `"`
				if route == "responses" {
					_, err = TransformResponsesStreamControlled(strings.NewReader(stageDTextProvider()), &out, "id", "model", 1, nil, nil, nil, control)
					terminal = "event: response.incomplete"
				} else {
					_, err = TransformStreamCaptureControlled(strings.NewReader(stageDTextProvider()), &out, "id", "model", true, nil, nil, control)
				}
				if err != nil {
					t.Fatal(err)
				}
				wire := out.String()
				meta := strings.Index(wire, `"trusted_router_settlement"`)
				end := strings.Index(wire, terminal)
				if metadataCalls != 1 || meta < 0 || end < meta || strings.Count(wire, "data: [DONE]") != 1 || !strings.HasSuffix(wire, "data: [DONE]\n\n") {
					t.Fatalf("terminal order: %s", wire)
				}
				if route == "responses" {
					closed := strings.Index(wire, "event: response.output_item.done")
					if closed < 0 || closed > meta {
						t.Fatalf("closing events must precede metadata: %s", wire)
					}
				}
			})
		}
	}
}

// A chat client keeps the last usage it reads. The settlement's repeats the
// usage chunk's, except where it says otherwise.
func TestSettlementUsageRepeatsTheUsageChunk(t *testing.T) {
	const provider = `event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":14,"output_tokens":1,"cache_read_input_tokens":6}}}

event: content_block_delta
data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Hi"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}

event: message_stop
data: {"type":"message_stop"}

`
	const chunk = `{"added":"before","completion_tokens":5,"prompt_tokens":20,"prompt_tokens_details":{"cached_tokens":6},"total_tokens":25}`
	for _, tc := range []struct {
		name         string
		includeUsage bool
		settlement   map[string]any
		want         []string
	}{
		{"cost", true, map[string]any{"usage": map[string]any{"completion_tokens": 7, "cost_microdollars": 3}}, []string{chunk,
			`{"added":"before","completion_tokens":7,"cost_microdollars":3,"prompt_tokens":20,"prompt_tokens_details":{"cached_tokens":6},"total_tokens":25}`}},
		{"no cost", true, map[string]any{"trusted_router_settlement": "pending"}, []string{chunk}},
		{"no usage chunk", false, map[string]any{"usage": map[string]any{"cost_microdollars": 3}}, []string{`{"cost_microdollars":3}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			control := &StreamControl{
				BeforeTerminal: func(terminal StreamTerminal) error {
					terminal.UsageFields["added"] = "before"
					return terminal.Emit()
				},
				AfterTerminal: func(StreamResult) (map[string]any, error) { return tc.settlement, nil },
			}
			if _, err := TransformStreamCaptureControlled(strings.NewReader(provider), &out, "id", "model", tc.includeUsage, nil, nil, control); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, line := range strings.Split(out.String(), "\n") {
				var payload struct {
					Usage map[string]any `json:"usage"`
				}
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &payload) == nil && payload.Usage != nil {
					usage, _ := json.Marshal(payload.Usage)
					got = append(got, string(usage))
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("usage %q, want %q\n%s", got, tc.want, out.String())
			}
		})
	}
}
