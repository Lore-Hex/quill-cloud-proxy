package adapter

import (
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strings"
)

// HostedMessage is a message as the provider wrote it, block by block. A reply
// in which the provider ran a tool of its own needs it: the search, its results
// and the citations have no place in StreamResult's other fields, and the
// caller has to send them back unchanged on the next turn.
type HostedMessage struct {
	Content []map[string]any
	// Paused is a turn the provider stopped early (pause_turn). The caller
	// continues it by sending the message back.
	Paused bool
}

// CollectAnthropicMessage is CollectAnthropicText that also keeps the message
// as the provider wrote it.
func CollectAnthropicMessage(r io.Reader) (StreamResult, error) {
	message := &hostedMessageBuilder{blocks: map[int]*hostedBlock{}}
	result, err := collectAnthropicText(r, nil, false, false, message)
	if err == nil {
		result.Hosted = message.result()
	}
	return result, err
}

type hostedMessageBuilder struct {
	blocks map[int]*hostedBlock
	paused bool
}

type hostedBlock struct {
	fields    map[string]any
	text      strings.Builder
	thinking  strings.Builder
	signature strings.Builder
	input     strings.Builder
	citations []any
}

func (m *hostedMessageBuilder) read(event string, data map[string]any) {
	if m == nil {
		return
	}
	index := getInt(data, "index")
	switch event {
	case "content_block_start":
		if fields := getMap(data, "content_block"); fields != nil && m.blocks[index] == nil {
			m.blocks[index] = &hostedBlock{fields: fields}
		}
	case "content_block_delta":
		block, delta := m.blocks[index], getMap(data, "delta")
		if block == nil {
			return
		}
		switch getString(delta, "type") {
		case "text_delta":
			block.text.WriteString(getString(delta, "text"))
		case "thinking_delta":
			block.thinking.WriteString(getString(delta, "thinking"))
		case "signature_delta":
			block.signature.WriteString(getString(delta, "signature"))
		case "input_json_delta":
			block.input.WriteString(getString(delta, "partial_json"))
		case "citations_delta":
			if citation := delta["citation"]; citation != nil {
				block.citations = append(block.citations, citation)
			}
		}
	case "message_delta":
		if reason := getString(getMap(data, "delta"), "stop_reason"); reason != "" {
			m.paused = reason == "pause_turn"
		}
	}
}

func (m *hostedMessageBuilder) result() *HostedMessage {
	out := &HostedMessage{Content: make([]map[string]any, 0, len(m.blocks)), Paused: m.paused}
	for _, index := range slices.Sorted(maps.Keys(m.blocks)) {
		block := m.blocks[index]
		block.add("text", &block.text)
		block.add("thinking", &block.thinking)
		block.add("signature", &block.signature)
		var input map[string]any
		if json.Unmarshal([]byte(block.input.String()), &input) == nil && input != nil {
			block.fields["input"] = input
		}
		if len(block.citations) > 0 {
			started, _ := block.fields["citations"].([]any)
			block.fields["citations"] = append(started, block.citations...)
		}
		out.Content = append(out.Content, block.fields)
	}
	return out
}

// add appends what was streamed for a field to what the block started with.
func (b *hostedBlock) add(field string, streamed *strings.Builder) {
	if streamed.Len() > 0 {
		b.fields[field] = getString(b.fields, field) + streamed.String()
	}
}
