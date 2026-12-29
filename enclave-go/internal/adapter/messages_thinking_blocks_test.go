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

// Chat translators number thinking and the first tool alike, and parallel tools
// stay open together: more thinking must not take over a tool's block.
func TestRelayKeepsAnOpenToolApartFromMoreThinking(t *testing.T) {
	event := func(kind, body string) string {
		return "event: " + kind + "\ndata: {\"type\":\"" + kind + "\"," + body + "}\n\n"
	}
	think := event("content_block_delta", `"index":0,"delta":{"type":"thinking_delta","thinking":"hm"}`)
	thinking := event("content_block_start", `"index":0,"content_block":{"type":"thinking"}`) + think
	toolA := event("content_block_start", `"index":0,"content_block":{"type":"tool_use","id":"a","name":"a"}`)
	toolB := event("content_block_start", `"index":1,"content_block":{"type":"tool_use","id":"b","name":"b"}`)
	end := event("content_block_delta", `"index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}`) +
		event("content_block_stop", `"index":0`) + event("content_block_stop", `"index":1`) +
		event("message_delta", `"delta":{"stop_reason":"tool_use"},"usage":{"input_tokens":1,"output_tokens":1}`) +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for name, tc := range map[string]struct {
		stream string
		blocks int
	}{
		"thinking first and again": {thinking + toolA + toolB + think + end, 4},
		"thinking between tools":   {toolA + thinking + toolB + end, 3},
		"thinking after tools":     {toolA + toolB + thinking + end, 3},
	} {
		t.Run(name, func(t *testing.T) { checkBlocks(t, tc.stream, tc.blocks) })
	}
}

func checkBlocks(t *testing.T, stream string, blocks int) {
	t.Helper()
	var out bytes.Buffer
	if _, err := RelayAnthropicStream(strings.NewReader(stream), &out, "msg_1", "m"); err != nil {
		t.Fatal(err)
	}
	kinds, stops := map[int]string{}, map[int]int{}
	for _, line := range strings.Split(out.String(), "\n") {
		data, found := strings.CutPrefix(line, "data: ")
		if !found {
			continue
		}
		var e struct {
			Type  string `json:"type"`
			Index int    `json:"index"`
			Block struct {
				Type string `json:"type"`
			} `json:"content_block"`
			Delta struct {
				Type string `json:"type"`
			} `json:"delta"`
		}
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			t.Fatal(err)
		}
		switch e.Type {
		case "content_block_start":
			kinds[e.Index] = e.Block.Type
		case "content_block_delta":
			if (e.Delta.Type == "thinking_delta") != (kinds[e.Index] == "thinking") {
				t.Fatalf("%s went to a %s block:\n%s", e.Delta.Type, kinds[e.Index], out.String())
			}
		case "content_block_stop":
			stops[e.Index]++
		}
	}
	if len(kinds) != blocks {
		t.Fatalf("blocks = %v", kinds)
	}
	for index := range kinds {
		if stops[index] != 1 {
			t.Fatalf("block %d stopped %d times:\n%s", index, stops[index], out.String())
		}
	}
}
