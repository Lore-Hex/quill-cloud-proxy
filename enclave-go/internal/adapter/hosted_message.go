package adapter

import (
	"encoding/json"
	"io"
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
	order  []int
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
			m.order = append(m.order, index)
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
			block.citations = append(block.citations, delta["citation"])
		}
	case "message_delta":
		if getString(getMap(data, "delta"), "stop_reason") == "pause_turn" {
			m.paused = true
		}
	}
}

func (m *hostedMessageBuilder) result() *HostedMessage {
	out := &HostedMessage{Content: make([]map[string]any, 0, len(m.order)), Paused: m.paused}
	for _, index := range m.order {
		block := m.blocks[index]
		for key, streamed := range map[string]*strings.Builder{"text": &block.text, "thinking": &block.thinking, "signature": &block.signature} {
			if streamed.Len() > 0 {
				block.fields[key] = getString(block.fields, key) + streamed.String()
			}
		}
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
