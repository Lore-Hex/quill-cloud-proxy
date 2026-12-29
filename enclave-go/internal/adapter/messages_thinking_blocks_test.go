package adapter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A translated stream starts a thinking block and never stops it. The public
// Messages stream has one block open at a time, each stopped before the next.
func TestRelayStopsATranslatedThinkingBlockBeforeTheNextBlock(t *testing.T) {
	start := func(index int, kind string) string {
		return fmt.Sprintf("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,\"content_block\":{\"type\":%q}}\n\n", index, kind)
	}
	delta := func(index int, body string) string {
		return fmt.Sprintf("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":%d,\"delta\":%s}\n\n", index, body)
	}
	stop := func(index int) string {
		return fmt.Sprintf("event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", index)
	}
	think := delta(0, `{"type":"thinking_delta","thinking":"hm"}`)
	text := delta(0, `{"type":"text_delta","text":"hi"}`)
	tool := start(1, "tool_use") + delta(1, `{"type":"input_json_delta","partial_json":"{}"}`) + stop(1)
	end := "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for name, tc := range map[string]struct{ stream, want string }{
		"text":           {start(0, "thinking") + think + think + text + text, "thinking text"},
		"tool":           {start(0, "thinking") + think + tool, "thinking tool_use"},
		"only thinking":  {start(0, "thinking") + think, "thinking"},
		"thinking again": {start(0, "thinking") + think + text + think + text, "thinking text thinking text"},
		"after a tool":   {start(0, "thinking") + think + tool + think + text, "thinking tool_use thinking text"},
		"stopped itself": {start(0, "thinking") + think + stop(0) + text, "thinking text"},
		"no thinking":    {text + tool, "text tool_use"},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if _, err := RelayAnthropicStream(strings.NewReader(tc.stream+end), &out, "msg_1", "m"); err != nil {
				t.Fatal(err)
			}
			open, next := -1, 0
			var kinds []string
			for _, line := range strings.Split(out.String(), "\n") {
				data, found := strings.CutPrefix(line, "data: ")
				if !found {
					continue
				}
				var event struct {
					Type  string `json:"type"`
					Index int    `json:"index"`
					Block struct {
						Type string `json:"type"`
					} `json:"content_block"`
				}
				if err := json.Unmarshal([]byte(data), &event); err != nil {
					t.Fatal(err)
				}
				switch event.Type {
				case "content_block_start":
					if open != -1 || event.Index != next {
						t.Fatalf("block %d started with block %d open, next is %d:\n%s", event.Index, open, next, out.String())
					}
					open, next = event.Index, next+1
					kinds = append(kinds, event.Block.Type)
				case "content_block_delta", "content_block_stop":
					if event.Index != open {
						t.Fatalf("%s for block %d while %d is open:\n%s", event.Type, event.Index, open, out.String())
					}
					if event.Type == "content_block_stop" {
						open = -1
					}
				case "message_delta":
					if open != -1 {
						t.Fatalf("block %d left open:\n%s", open, out.String())
					}
				}
			}
			if got := strings.Join(kinds, " "); got != tc.want {
				t.Fatalf("blocks %q, want %q", got, tc.want)
			}
		})
	}
}
