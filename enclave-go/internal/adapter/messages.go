// Native Anthropic Messages API support (/v1/messages).
//
// The gateway pipeline is already Anthropic-shaped internally — inbound
// OpenAI requests are converted TO AnthropicMessagesRequest and every
// provider path emits native-Anthropic SSE into the adapter. So the
// Messages route is mostly pass-through: parse the native body, keep
// content blocks verbatim (NativeContent), and relay the internal SSE
// straight back to the client, normalizing the synthetic streams the
// OpenAI→Anthropic translate layer produces (they lack message_start /
// content_block_start framing that Anthropic SDKs require).
package adapter

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// AnthropicNativeRequest is the inbound POST /v1/messages shape. Fields
// the gateway cannot faithfully proxy are rejected in MessagesToAnthropic
// rather than silently dropped.
type AnthropicNativeRequest struct {
	Deidentify    types.DeidentifyFlag       `json:"deidentify,omitempty"`
	Provider      *types.ProviderRouting     `json:"provider,omitempty"`
	Model         string                     `json:"model"`
	Messages      []types.AnthropicMessage   `json:"messages"`
	System        any                        `json:"system,omitempty"`
	MaxTokens     int                        `json:"max_tokens"`
	Temperature   *float64                   `json:"temperature,omitempty"`
	TopP          *float64                   `json:"top_p,omitempty"`
	Stream        bool                       `json:"stream,omitempty"`
	Tools         []types.AnthropicTool      `json:"tools,omitempty"`
	ToolChoice    *types.AnthropicToolChoice `json:"tool_choice,omitempty"`
	StopSequences []string                   `json:"stop_sequences,omitempty"`
	Thinking      any                        `json:"thinking,omitempty"`
	N             *int                       `json:"n,omitempty"`
	TopK          *int                       `json:"top_k,omitempty"`
	OutputConfig  any                        `json:"output_config,omitempty"`
	Metadata      map[string]any             `json:"metadata,omitempty"`
	Trace         map[string]any             `json:"trace,omitempty"`
	User          string                     `json:"user,omitempty"`
	SessionID     string                     `json:"session_id,omitempty"`
	Tags          *types.RequestTags         `json:"tags,omitempty"`
}

// MessagesToAnthropic validates the native request and builds the
// internal body. Content blocks pass through verbatim (NativeContent).
func MessagesToAnthropic(req *AnthropicNativeRequest) (*types.AnthropicMessagesRequest, error) {
	if strings.TrimSpace(req.Model) == "" {
		return nil, &AdapterError{Status: 400, Message: "model is required", Context: "model"}
	}
	if len(req.Messages) == 0 {
		return nil, &AdapterError{Status: 400, Message: "messages must contain at least one entry", Context: "messages"}
	}
	// Anthropic's API requires max_tokens on /v1/messages; mirroring that
	// keeps MaxTokensExplicit semantics exact (the client always chose).
	if req.MaxTokens <= 0 {
		return nil, &AdapterError{Status: 400, Message: "max_tokens is required", Context: "max_tokens"}
	}
	messages, err := RewriteSystemMessages(req.Messages)
	if err != nil {
		return nil, err
	}

	systemText, systemRaw := flattenSystem(req.System)
	out := &types.AnthropicMessagesRequest{
		AnthropicVersion:  "bedrock-2023-05-31",
		System:            systemText,
		SystemRaw:         systemRaw,
		Messages:          sanitizeAnthropicMessages(messages),
		MaxTokens:         req.MaxTokens,
		MaxTokensExplicit: true,
		Temperature:       req.Temperature,
		TopP:              req.TopP,
		Tools:             req.Tools,
		ToolChoice:        req.ToolChoice,
		StopSequences:     req.StopSequences,
		Thinking:          req.Thinking,
		Metadata:          req.Metadata,
		TopK:              req.TopK,
		OutputConfig:      req.OutputConfig,
		NativeContent:     true,
	}
	return out, nil
}

// RewriteSystemMessages bridges mid-conversation system text into user content:
// into the user message just before it, otherwise into the next message that
// is not itself a system entry when that one is a user message (after its
// existing blocks, so tool_result blocks stay first and still answer the
// tool_use before them), otherwise into a user message of its own. A run of
// system entries is placed as one, in order. It validates roles and system
// content using original input indices and never changes the caller's slice
// or content lists. Per-turn settings have already been discarded by
// AnthropicMessage decoding.
func RewriteSystemMessages(messages []types.AnthropicMessage) ([]types.AnthropicMessage, error) {
	pending := append([]types.AnthropicMessage(nil), messages...)
	out := make([]types.AnthropicMessage, 0, len(messages))
	appendText := func(content any, blocks []any) []any {
		var result []any
		switch value := content.(type) {
		case string:
			result = []any{map[string]any{"type": "text", "text": value}}
		case []any:
			result = append([]any(nil), value...)
		default:
			// Preserve other user content for existing downstream validation.
			result = []any{value}
		}
		return append(result, blocks...)
	}
	for i, m := range pending {
		if m.Role != "system" {
			if m.Role != "user" && m.Role != "assistant" {
				return nil, &AdapterError{Status: 400, Message: "unsupported role", Context: fmt.Sprintf("messages[%d].role=%q", i, m.Role)}
			}
			out = append(out, m)
			continue
		}
		badContent := &AdapterError{Status: 400, Message: "unsupported system message content", Context: fmt.Sprintf("messages[%d].content", i)}
		var blocks []any
		switch value := m.Content.(type) {
		case string:
			blocks = []any{map[string]any{"type": "text", "text": value}}
		case []any:
			blocks = value
		default:
			return nil, badContent
		}
		hasText := false
		for _, item := range blocks {
			block, ok := item.(map[string]any)
			if !ok || block["type"] != "text" {
				return nil, badContent
			}
			text, ok := block["text"].(string)
			if !ok {
				return nil, badContent
			}
			hasText = hasText || strings.TrimSpace(text) != ""
		}
		if !hasText {
			continue
		}
		if n := len(out); n > 0 && out[n-1].Role == "user" {
			out[n-1].Content = appendText(out[n-1].Content, blocks)
		} else if next := nextNonSystem(pending, i+1); next >= 0 && pending[next].Role == "user" {
			pending[next].Content = appendText(pending[next].Content, blocks)
		} else {
			out = append(out, types.AnthropicMessage{Role: "user", Content: append([]any(nil), blocks...)})
		}
	}
	return out, nil
}

// nextNonSystem returns the index of the first entry at or after from whose
// role is not "system", or -1.
func nextNonSystem(messages []types.AnthropicMessage, from int) int {
	for i := from; i < len(messages); i++ {
		if messages[i].Role != "system" {
			return i
		}
	}
	return -1
}

// sanitizeAnthropicMessages drops empty/whitespace-only text blocks from each
// message's content before the body is forwarded to Anthropic.
//
// Anthropic rejects a text content block whose text is empty or all-whitespace
// ("text content blocks must be non-empty"), returning a 400 that the gateway
// surfaces as a generic 502. Multi-turn agentic clients hit this routinely: a
// model can emit a near-empty turn (e.g. a lone whitespace token, output_tokens
// ~1), and when that assistant turn is replayed verbatim in the next request —
// as the Anthropic SDK / Claude Code and other tool-loop clients do — every
// subsequent call 400s, killing the conversation. An empty text block carries
// no information, so stripping it is semantically a no-op; tool_use, tool_result,
// image, thinking, and non-empty text blocks are all preserved untouched. A
// message left with an empty content list ([]) is accepted by Anthropic, so we
// leave it rather than dropping the turn (which would desync tool_use/tool_result
// pairing or user/assistant alternation).
func sanitizeAnthropicMessages(messages []types.AnthropicMessage) []types.AnthropicMessage {
	if len(messages) == 0 {
		return messages
	}
	out := make([]types.AnthropicMessage, len(messages))
	for i, m := range messages {
		out[i] = m
		blocks, ok := m.Content.([]any)
		if !ok {
			continue // string content or unknown shape: leave verbatim
		}
		changed := false
		kept := make([]any, 0, len(blocks))
		for _, b := range blocks {
			if bm, ok := b.(map[string]any); ok {
				if t, _ := bm["type"].(string); t == "text" {
					if txt, _ := bm["text"].(string); strings.TrimSpace(txt) == "" {
						changed = true
						continue // drop empty/whitespace-only text block
					}
				}
			}
			kept = append(kept, b)
		}
		if changed {
			out[i].Content = kept
		}
	}
	return out
}

// flattenSystem splits the native system field into (flattened text,
// raw passthrough). Raw is non-nil only for block arrays — a plain
// string needs no special casing anywhere.
func flattenSystem(system any) (string, any) {
	switch value := system.(type) {
	case nil:
		return "", nil
	case string:
		return value, nil
	case []any:
		var parts []string
		for _, item := range value {
			if block, ok := item.(map[string]any); ok {
				if text, ok := block["text"].(string); ok && text != "" {
					parts = append(parts, text)
				}
			}
		}
		return strings.Join(parts, "\n\n"), value
	default:
		return "", value
	}
}

// MessagesToChatShim builds the OpenAIChatRequest used for control-plane
// authorization, token estimation, and settlement metadata. Tools are
// converted to OpenAI shape so non-Anthropic upstream dispatch (which
// reads req.Tools) still sees them. Invalid roles or system content return nil;
// callers needing error details should validate with MessagesToAnthropic first.
func MessagesToChatShim(req *AnthropicNativeRequest) *types.OpenAIChatRequest {
	rewritten, err := RewriteSystemMessages(req.Messages)
	if err != nil {
		return nil
	}
	maxTokens := req.MaxTokens
	var stop any
	if len(req.StopSequences) > 0 {
		stop = append([]string(nil), req.StopSequences...)
	}
	messages := make([]types.OpenAIChatMessage, 0, len(rewritten)+1)
	if text, _ := flattenSystem(req.System); text != "" {
		messages = append(messages, types.OpenAIChatMessage{Role: "system", Content: text})
	}
	for _, m := range rewritten {
		messages = append(messages, types.OpenAIChatMessage{Role: m.Role, Content: m.Content})
	}
	return &types.OpenAIChatRequest{
		Provider:    req.Provider,
		Model:       req.Model,
		Messages:    messages,
		Stream:      req.Stream,
		MaxTokens:   &maxTokens,
		Stop:        stop,
		N:           req.N,
		Reasoning:   req.Thinking,
		Temperature: req.Temperature,
		TopP:        req.TopP,
		Tools:       ChatToolsFromAnthropicTools(req.Tools),
		ToolChoice:  chatToolChoiceFromAnthropic(req.ToolChoice),
		Metadata:    req.Metadata,
		Trace:       req.Trace,
		User:        req.User,
		SessionID:   req.SessionID,
		Tags:        types.CloneRequestTags(req.Tags),
	}
}

// ChatToolsFromAnthropicTools is the inverse of
// AnthropicToolsFromChatTools, for dispatching native-Messages requests
// to OpenAI-compatible upstreams.
func ChatToolsFromAnthropicTools(tools []types.AnthropicTool) []any {
	if len(tools) == 0 {
		return nil
	}
	out := make([]any, 0, len(tools))
	for _, tool := range tools {
		fn := map[string]any{
			"name":       tool.Name,
			"parameters": tool.InputSchema,
		}
		if tool.Description != "" {
			fn["description"] = tool.Description
		}
		out = append(out, map[string]any{"type": "function", "function": fn})
	}
	return out
}

func chatToolChoiceFromAnthropic(choice *types.AnthropicToolChoice) any {
	if choice == nil {
		return nil
	}
	switch choice.Type {
	case "any":
		return "required"
	case "tool":
		return map[string]any{"type": "function", "function": map[string]any{"name": choice.Name}}
	default:
		return "auto"
	}
}

// mapFinishReasonToAnthropic reverses mapStopReason for the non-streaming
// Messages envelope (the collectors report OpenAI-style finish reasons).
func mapFinishReasonToAnthropic(finishReason string) string {
	switch finishReason {
	case "length":
		return "max_tokens"
	case "content_filter":
		return types.SyntheticStopReasonContentFilter
	case "tool_calls":
		return "tool_use"
	default:
		return "end_turn"
	}
}

func normalizeAnthropicSSEStopReason(reason string) string {
	switch reason {
	case "length":
		return "max_tokens"
	case "content_filter", types.SyntheticStopReasonContentFilter:
		return types.SyntheticStopReasonContentFilter
	default:
		return reason
	}
}

// WriteMessagesResponse writes the non-streaming Messages envelope.
func WriteMessagesResponse(
	w io.Writer,
	messageID string,
	model string,
	result StreamResult,
	inputTokens int,
	outputTokens int,
) error {
	content := make([]map[string]any, 0, len(result.Thinking)+1+len(result.ToolCalls))
	// Thinking blocks come first (before text/tool_use) and carry their
	// signature — Anthropic requires them replayed verbatim on the next
	// tool-use turn when extended thinking is on.
	for _, th := range result.Thinking {
		block := map[string]any{"type": "thinking", "thinking": th.Text}
		if th.Signature != "" {
			block["signature"] = th.Signature
		}
		content = append(content, block)
	}
	// Emit a text block when the model produced text, or as the lone block
	// for a genuinely empty turn (no thinking, no tool calls).
	if result.Text != "" || (len(result.ToolCalls) == 0 && len(result.Thinking) == 0) {
		content = append(content, map[string]any{"type": "text", "text": result.Text})
	}
	for _, call := range result.ToolCalls {
		var input map[string]any
		if err := json.Unmarshal([]byte(call.Arguments), &input); err != nil || input == nil {
			input = map[string]any{}
		}
		content = append(content, map[string]any{
			"type":  "tool_use",
			"id":    call.ID,
			"name":  call.Name,
			"input": input,
		})
	}
	usageBody := map[string]any{
		"input_tokens":  inputTokens,
		"output_tokens": outputTokens,
	}
	if result.Usage != nil {
		if result.Usage.CacheReadInputTokens > 0 {
			usageBody["cache_read_input_tokens"] = result.Usage.CacheReadInputTokens
		}
		if result.Usage.CacheCreationInputTokens > 0 {
			usageBody["cache_creation_input_tokens"] = result.Usage.CacheCreationInputTokens
		}
	}
	payload := map[string]any{
		"id":            messageID,
		"type":          "message",
		"role":          "assistant",
		"model":         model,
		"content":       content,
		"stop_reason":   mapFinishReasonToAnthropic(result.FinishReason),
		"stop_sequence": nil,
		"usage":         usageBody,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

// RelayAnthropicStream pipes the internal Anthropic-SSE contract out to a
// /v1/messages client, capturing text/tools/usage/stop_reason for
// settlement on the way through.
//
// Native upstream streams (anthropic-direct, bedrock) begin with
// message_start and pass through verbatim — thinking deltas and all.
// Synthetic streams from the OpenAI→Anthropic translate layer carry only
// content_block_delta / tool events / message_delta / message_stop, so
// the relay injects the framing Anthropic SDKs require (message_start,
// content_block_start/stop) and remaps block indexes so a text block and
// the first tool block don't collide on index 0.
func RelayAnthropicStream(r io.Reader, w io.Writer, messageID, model string) (StreamResult, error) {
	return RelayAnthropicStreamWithTerminalHook(r, w, messageID, model, nil)
}

// RelayAnthropicStreamWithTerminalHook lets the gateway annotate the existing
// terminal message_delta usage before encoding it. All event ordering and
// native message fields are preserved.
func RelayAnthropicStreamWithTerminalHook(r io.Reader, w io.Writer, messageID, model string, beforeTerminal func(StreamTerminal) error) (StreamResult, error) {
	return RelayAnthropicStreamWithOptions(r, w, messageID, model, AnthropicRelayOptions{BeforeTerminal: beforeTerminal})
}

// AnthropicRelayOptions configures RelayAnthropicStreamWithOptions.
type AnthropicRelayOptions struct {
	// BeforeTerminal annotates the terminal message_delta usage before it is
	// encoded, and must call Emit.
	BeforeTerminal func(StreamTerminal) error
	// HideUpstreamIdentity is for routes that hide what serves them. Each
	// relayed event is written as one event line and one data line: SSE id,
	// retry and comment lines are dropped, as are events other than the
	// Messages frames, ping and error. Where a public route relays a block's
	// bytes, a hidden route publishes every event those bytes hold, read by
	// the SSE rules (CRLF, LF or CR line ends, data lines joined, the last
	// event line naming the event); where a public route re-encodes the event
	// the relay read, so does a hidden route. Payloads keep only the standard
	// Anthropic fields, each of its standard JSON type (hiddenEventFields), and
	// an event's type is its name: a native message_start carries the relay's
	// messageID and model, usage loses provider-only keys such as
	// inference_geo, its service_tier becomes NeutralServiceTier, and an error
	// keeps only a standard error type. Content blocks, tool_use IDs included,
	// are not rewritten. Synthetic streams already use messageID and model.
	// Settlement reads every value before it is rewritten, from the relay's
	// own reading of the stream, the same on both routes.
	HideUpstreamIdentity bool
}

// RelayAnthropicStreamWithOptions is RelayAnthropicStream with a terminal
// hook and upstream-identity redaction.
func RelayAnthropicStreamWithOptions(r io.Reader, w io.Writer, messageID, model string, options AnthropicRelayOptions) (StreamResult, error) {
	beforeTerminal := options.BeforeTerminal
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), MaxSSEBlockBytes)
	scanner.Split(SplitDoubleNewline)

	passthrough := false
	modeChosen := false
	started := false       // synthetic message_start written
	textBlockOpen := false // synthetic text block open
	nextIndex := 0
	textIndex := 0
	toolIndexMap := map[int]int{}

	finishReason := "stop"
	var captured strings.Builder
	var usage *StreamUsage
	toolCallsByIndex := map[int]*types.ToolCall{}
	var toolOrder []int
	sawUpstreamBytes := false

	writeEvent := func(name string, payload map[string]any) error {
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, body)
		return err
	}
	// writeTerminal writes the held terminal message_delta, through the
	// settlement hook when there is one. The relay's own reading of the
	// stream decides which event is terminal, never what a route publishes.
	writeTerminal := func(payload map[string]any) error {
		emit := func() error { return writeEvent("message_delta", payload) }
		if beforeTerminal == nil {
			return emit()
		}
		// Translated and native providers may omit usage. Attach the map
		// before the hook so settled cost is encoded by emit as well.
		if getMap(payload, "usage") == nil {
			payload["usage"] = map[string]any{}
		}
		return beforeTerminal(StreamTerminal{
			Result:      relayResult(captured.String(), finishReason, usage, toolCallsByIndex, toolOrder),
			UsageFields: getMap(payload, "usage"), FinishReason: finishReason, Emit: emit,
		})
	}
	ensureStarted := func() error {
		if passthrough || started {
			return nil
		}
		started = true
		return writeEvent("message_start", map[string]any{
			"type": "message_start",
			"message": map[string]any{
				"id":            messageID,
				"type":          "message",
				"role":          "assistant",
				"model":         model,
				"content":       []any{},
				"stop_reason":   nil,
				"stop_sequence": nil,
				"usage":         map[string]int{"input_tokens": 0, "output_tokens": 0},
			},
		})
	}
	closeTextBlock := func() error {
		if !textBlockOpen {
			return nil
		}
		textBlockOpen = false
		return writeEvent("content_block_stop", map[string]any{
			"type":  "content_block_stop",
			"index": textIndex,
		})
	}
	var terminalDelta map[string]any
	var terminalRaw string
	flushTerminal := func() error {
		if terminalDelta == nil {
			return nil
		}
		if passthrough && beforeTerminal == nil {
			if terminalRaw == "" {
				return nil // a hidden route publishes nothing of the block
			}
			_, err := io.WriteString(w, terminalRaw+"\n\n")
			return err
		}
		return writeTerminal(terminalDelta)
	}

	for scanner.Scan() {
		sawUpstreamBytes = true
		raw := scanner.Bytes()
		eventName, dataJSON := parseSSEBlock(raw)
		if dataJSON == nil {
			continue
		}
		eventName = anthropicEventName(raw, eventName, dataJSON)
		if !modeChosen && anthropicStructuralEvent(eventName) {
			modeChosen = true
			passthrough = eventName == "message_start"
		}

		// Harvest settlement data regardless of mode.
		rewritten := false // dataJSON no longer matches the block's data line
		switch eventName {
		case "message_start":
			// Route through mergeMessageStartUsage so native /v1/messages
			// streaming records the Anthropic cache convention identically to
			// the chat and non-streaming paths — otherwise a full cache hit
			// (input_tokens:0) would settle on the chars/4 estimate here.
			mergeMessageStartUsage(&usage, getMap(dataJSON, "message"))
		case "content_block_start":
			if block := getMap(dataJSON, "content_block"); block != nil && getString(block, "type") == "tool_use" {
				index := getInt(dataJSON, "index")
				if _, ok := toolCallsByIndex[index]; !ok {
					toolOrder = append(toolOrder, index)
				}
				id := getString(block, "id")
				toolCallsByIndex[index] = &types.ToolCall{ID: id, CallID: id, Name: getString(block, "name")}
			}
		case "content_block_delta":
			if delta := getMap(dataJSON, "delta"); delta != nil {
				switch getString(delta, "type") {
				case "text_delta":
					captured.WriteString(getString(delta, "text"))
				case "input_json_delta":
					if call := toolCallsByIndex[getInt(dataJSON, "index")]; call != nil {
						call.Arguments += getString(delta, "partial_json")
					}
				}
			}
		case "message_delta":
			if delta := getMap(dataJSON, "delta"); delta != nil {
				if reason := getString(delta, "stop_reason"); reason != "" {
					finishReason = mapStopReason(reason)
				}
			}
			usageBody := getMap(dataJSON, "usage")
			mergeUsage(&usage, usageBody)
			if _, private := usageBody["price_tier_input_tokens"]; private {
				delete(usageBody, "price_tier_input_tokens")
				rewritten = true
			}
		}
		// pub is the event a write that re-encodes it publishes, out what a
		// preamble or passthrough write sends (nil drops the block). On a
		// public route they are the block as read and its bytes. Both come
		// after the harvest above, so settlement keeps every provider value.
		pub := dataJSON
		var out []byte
		wantOut := !modeChosen || passthrough
		if options.HideUpstreamIdentity {
			var err error
			if pub, out, err = hiddenRelayBlock(raw, eventName, dataJSON, rewritten, wantOut, messageID, model); err != nil {
				return StreamResult{}, err
			}
		} else if wantOut {
			var err error
			if out, err = publicSSEBlock(raw, dataJSON, rewritten); err != nil {
				return StreamResult{}, err
			}
		}
		if !modeChosen {
			// A preamble event (a ping, say) precedes the first frame. Relay it
			// and pick the mode at the first frame, so a native stream is never
			// mistaken for one that needs synthetic framing.
			if err := writeSSEBlock(w, out); err != nil {
				return StreamResult{}, err
			}
			continue
		}

		if eventName == "message_delta" && getString(getMap(dataJSON, "delta"), "stop_reason") != "" {
			// A stop_reason is not upstream success: an error may still follow.
			// Hold terminal usage (and its settlement hook) until message_stop
			// or clean EOF, just as the Chat and Responses adapters do.
			if !passthrough {
				if err := ensureStarted(); err != nil {
					return StreamResult{}, err
				}
				if err := closeTextBlock(); err != nil {
					return StreamResult{}, err
				}
				if delta := getMap(pub, "delta"); getString(delta, "stop_reason") != "" {
					delta["stop_reason"] = normalizeAnthropicSSEStopReason(getString(delta, "stop_reason"))
				}
			}
			terminalDelta, terminalRaw = pub, string(out)
			continue
		}
		if eventName == "message_stop" {
			if err := flushTerminal(); err != nil {
				return StreamResult{}, err
			}
		}

		if passthrough {
			if eventName == "message_delta" && beforeTerminal != nil {
				if err := writeEvent(eventName, pub); err != nil {
					return StreamResult{}, err
				}
				continue
			}
			if err := writeSSEBlock(w, out); err != nil {
				return StreamResult{}, err
			}
			if eventName == "message_stop" {
				return relayResult(captured.String(), finishReason, usage, toolCallsByIndex, toolOrder), nil
			}
			continue
		}

		// Synthetic mode: inject framing + remap indexes.
		switch eventName {
		case "content_block_start":
			if err := ensureStarted(); err != nil {
				return StreamResult{}, err
			}
			if err := closeTextBlock(); err != nil {
				return StreamResult{}, err
			}
			origIndex := getInt(pub, "index")
			outIndex := nextIndex
			nextIndex++
			toolIndexMap[origIndex] = outIndex
			pub["index"] = outIndex
			if err := writeEvent(eventName, pub); err != nil {
				return StreamResult{}, err
			}
		case "content_block_delta":
			if err := ensureStarted(); err != nil {
				return StreamResult{}, err
			}
			delta := getMap(pub, "delta")
			if delta != nil && getString(delta, "type") == "text_delta" {
				if !textBlockOpen {
					textBlockOpen = true
					textIndex = nextIndex
					nextIndex++
					if err := writeEvent("content_block_start", map[string]any{
						"type":          "content_block_start",
						"index":         textIndex,
						"content_block": map[string]any{"type": "text", "text": ""},
					}); err != nil {
						return StreamResult{}, err
					}
				}
				pub["index"] = textIndex
			} else if mapped, ok := toolIndexMap[getInt(pub, "index")]; ok {
				pub["index"] = mapped
			}
			if err := writeEvent(eventName, pub); err != nil {
				return StreamResult{}, err
			}
		case "content_block_stop":
			if mapped, ok := toolIndexMap[getInt(pub, "index")]; ok {
				pub["index"] = mapped
			}
			if err := writeEvent(eventName, pub); err != nil {
				return StreamResult{}, err
			}
		case "message_delta":
			if err := ensureStarted(); err != nil {
				return StreamResult{}, err
			}
			if err := closeTextBlock(); err != nil {
				return StreamResult{}, err
			}
			if delta := getMap(pub, "delta"); delta != nil {
				if reason := getString(delta, "stop_reason"); reason != "" {
					delta["stop_reason"] = normalizeAnthropicSSEStopReason(reason)
				}
			}
			if err := writeEvent(eventName, pub); err != nil {
				return StreamResult{}, err
			}
		case "message_stop":
			if err := ensureStarted(); err != nil {
				return StreamResult{}, err
			}
			if err := closeTextBlock(); err != nil {
				return StreamResult{}, err
			}
			if err := writeEvent(eventName, pub); err != nil {
				return StreamResult{}, err
			}
			return relayResult(captured.String(), finishReason, usage, toolCallsByIndex, toolOrder), nil
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		return StreamResult{}, err
	}
	if !sawUpstreamBytes {
		return StreamResult{}, errEmptyUpstreamResponse
	}
	if terminalDelta != nil {
		if err := flushTerminal(); err != nil {
			return StreamResult{}, err
		}
		if err := writeEvent("message_stop", map[string]any{"type": "message_stop"}); err != nil {
			return StreamResult{}, err
		}
	}
	return relayResult(captured.String(), finishReason, usage, toolCallsByIndex, toolOrder), nil
}

// anthropicStructuralEvent reports the events that frame a Messages stream.
func anthropicStructuralEvent(name string) bool {
	switch name {
	case "message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop":
		return true
	}
	return false
}

// anthropicEventName is the block's event name. ParseSSEBlock reads only
// "event: " lines; an "event:" line without the space, or no event line at
// all, falls back to that line's value or the data's type, so neither can
// slip a frame past the relay's handling.
func anthropicEventName(block []byte, parsed string, data map[string]any) string {
	if parsed != "" {
		return parsed
	}
	name := ""
	for _, line := range strings.Split(string(block), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "event:"); ok {
			name = strings.TrimPrefix(value, " ")
		}
	}
	if name != "" {
		return name
	}
	return getString(data, "type")
}

// replaceSSEData re-encodes payload into the block's JSON data line, the one
// parseSSEBlock reads, drops any other data line, and keeps every other line
// (event, id, retry, comments) as the upstream sent it.
func replaceSSEData(block []byte, payload map[string]any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(block), "\n")
	target := -1
	for i, line := range lines {
		if data, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "data: "); ok {
			var parsed map[string]any
			if json.Unmarshal([]byte(data), &parsed) == nil {
				target = i
			}
		}
	}
	if target < 0 {
		return block, nil
	}
	suffix := ""
	if strings.HasSuffix(lines[target], "\r") {
		suffix = "\r"
	}
	lines[target] = "data: " + string(body) + suffix
	kept := lines[:0]
	for i, line := range lines {
		if i == target || !strings.HasPrefix(line, "data:") {
			kept = append(kept, line)
		}
	}
	return []byte(strings.Join(kept, "\n")), nil
}

// publicSSEBlock is what a public route writes for a block it relays: the
// upstream bytes, re-encoding only the data line when the payload was
// rewritten.
func publicSSEBlock(block []byte, payload map[string]any, rewritten bool) ([]byte, error) {
	if !rewritten {
		return block, nil
	}
	return replaceSSEData(block, payload)
}

// hiddenRelayBlock is what a hidden route publishes for a block the relay
// read as eventName and dataJSON: pub for a write that re-encodes the event,
// and out (when wantOut) for a write that relays the block, nil to drop it.
// A plain block (plainSSEBlock), as providers send, is the event the relay
// read; a canonical one with nothing to remove is relayed as received,
// without allocating. Any other block is read again by the SSE rules
// (hiddenSSEEvents), so no event it holds is lost or misnamed.
func hiddenRelayBlock(raw []byte, eventName string, dataJSON map[string]any, rewritten, wantOut bool, messageID, model string) (map[string]any, []byte, error) {
	if !plainSSEBlock(raw, eventName, dataJSON) {
		return hiddenSSEEvents(raw, eventName, dataJSON, messageID, model)
	}
	if hideAnthropicEventIdentity(eventName, dataJSON, messageID, model) {
		rewritten = true
	}
	if !wantOut {
		return dataJSON, nil, nil
	}
	out, err := hiddenSSEBlock(raw, eventName, dataJSON, rewritten)
	return dataJSON, out, err
}

// hiddenSSEBlock is a plain block as a hidden route writes it: just
// "event: <name>" and one data line, for the Messages frames, ping and a
// neutral error; any other event is dropped (nil).
func hiddenSSEBlock(block []byte, eventName string, payload map[string]any, rewritten bool) ([]byte, error) {
	published, ok := hiddenEventPayload(eventName, payload)
	switch {
	case !ok:
		return nil, nil
	case eventName != "error" && !rewritten && isCanonicalSSEBlock(block, eventName):
		return block, nil
	}
	return canonicalSSEBlock(eventName, published)
}

// hiddenEventPayload is the payload a hidden route publishes for an event
// whose fields hideAnthropicEventIdentity has already filtered: a neutral
// error, or the payload itself for a Messages frame or ping. Other events
// are not published (false).
func hiddenEventPayload(eventName string, payload map[string]any) (map[string]any, bool) {
	switch {
	case eventName == "error":
		return neutralAnthropicError(payload), true
	case eventName == "ping" || anthropicStructuralEvent(eventName):
		return payload, true
	}
	return nil, false
}

// hiddenSSEEvents is hiddenRelayBlock for a block that is not plain: one
// framed with CR line ends, which can hold several events, one with an event
// split across data lines, or one whose event lines name it otherwise than
// the relay read it. It is read again by the SSE rules (sseEvents), and out
// holds each event in it a hidden route may publish, redacted and canonical,
// in order. pub is the block's last event when SSE gives it the name the
// relay read, else the event as the relay read it, redacted.
func hiddenSSEEvents(raw []byte, eventName string, dataJSON map[string]any, messageID, model string) (map[string]any, []byte, error) {
	var out []byte
	var pub map[string]any
	for _, event := range sseEvents(raw) {
		payload := event.payload()
		if payload == nil {
			continue
		}
		name := event.name
		if name == "" {
			name = getString(payload, "type")
		}
		hideAnthropicEventIdentity(name, payload, messageID, model)
		published, ok := hiddenEventPayload(name, payload)
		if pub = nil; !ok {
			continue
		}
		if name == eventName {
			pub = published
		}
		block, err := canonicalSSEBlock(name, published)
		if err != nil {
			return nil, nil, err
		}
		if out != nil {
			out = append(out, "\n\n"...)
		}
		out = append(out, block...)
	}
	if pub == nil {
		pub = dataJSON
		hideAnthropicEventIdentity(eventName, pub, messageID, model)
		if eventName == "error" {
			pub = neutralAnthropicError(dataJSON)
		}
	}
	return pub, out, nil
}

// sseEvent is one event of a block read by the SSE rules.
type sseEvent struct {
	name string   // its last event field
	data []string // its data fields, in order
}

// sseEvents reads block by the SSE rules: a line ends in CRLF, LF or CR, a
// blank line ends an event, a field's value loses one leading space, and an
// event without a data field is not dispatched. The block's end ends its
// last event, as the relay's own reading does.
func sseEvents(block []byte) []sseEvent {
	var events []sseEvent
	var event sseEvent
	for rest, more := block, true; more; {
		var line []byte
		line, rest, more = cutSSELine(rest)
		if len(line) == 0 {
			if len(event.data) > 0 {
				events = append(events, event)
			}
			event = sseEvent{}
			continue
		}
		switch field, value := sseField(line); {
		case bytes.Equal(field, sseEventField):
			event.name = string(value)
		case bytes.Equal(field, sseDataField):
			event.data = append(event.data, string(value))
		}
	}
	if len(event.data) > 0 {
		events = append(events, event)
	}
	return events
}

// payload is the event's data as a JSON object: its data fields joined with
// "\n", as SSE defines, else the last one that is an object on its own, as
// parseSSEBlock reads a block that repeats its data line.
func (e sseEvent) payload() map[string]any {
	var parsed map[string]any
	if json.Unmarshal([]byte(strings.Join(e.data, "\n")), &parsed) == nil && parsed != nil {
		return parsed
	}
	for i := len(e.data) - 1; i >= 0; i-- {
		parsed = nil
		if json.Unmarshal([]byte(e.data[i]), &parsed) == nil && parsed != nil {
			return parsed
		}
	}
	return nil
}

var sseEventField, sseDataField = []byte("event"), []byte("data")

// cutSSELine splits off s's first line, which ends in CRLF, LF or CR; more
// is false when s held no line end.
func cutSSELine(s []byte) (line, rest []byte, more bool) {
	i := bytes.IndexAny(s, "\r\n")
	if i < 0 {
		return s, nil, false
	}
	if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
		return s[:i], s[i+2:], true
	}
	return s[:i], s[i+1:], true
}

// sseField splits an SSE line into its field name and value, which loses one
// leading space. A comment line has no field.
func sseField(line []byte) (field, value []byte) {
	if len(line) == 0 || line[0] == ':' {
		return nil, nil
	}
	i := bytes.IndexByte(line, ':')
	if i < 0 {
		return line, nil
	}
	value = line[i+1:]
	if len(value) > 0 && value[0] == ' ' {
		value = value[1:]
	}
	return line[:i], value
}

// plainSSEBlock reports, without allocating, whether block is one event with
// one data line and no CR, which SSE names eventName (by its last event line,
// else its data's type). parseSSEBlock reads such a block whole.
func plainSSEBlock(block []byte, eventName string, data map[string]any) bool {
	if bytes.IndexByte(block, '\r') >= 0 {
		return false
	}
	dataLines := 0
	var name []byte
	for rest, more := block, true; more; {
		var line []byte
		line, rest, more = cutSSELine(rest)
		switch field, value := sseField(line); {
		case bytes.Equal(field, sseEventField):
			name = value
		case bytes.Equal(field, sseDataField):
			dataLines++
		}
	}
	if dataLines != 1 {
		return false
	}
	if len(name) == 0 {
		return getString(data, "type") == eventName
	}
	return string(name) == eventName
}

// isCanonicalSSEBlock reports, without allocating, whether block is exactly
// "event: <name>" and one data line.
func isCanonicalSSEBlock(block []byte, name string) bool {
	const eventField, dataField = "event: ", "\ndata: "
	nameEnd := len(eventField) + len(name)
	if len(block) < nameEnd+len(dataField) || string(block[:len(eventField)]) != eventField ||
		string(block[len(eventField):nameEnd]) != name || string(block[nameEnd:nameEnd+len(dataField)]) != dataField {
		return false
	}
	return bytes.IndexAny(block[nameEnd+len(dataField):], "\r\n") < 0
}

func canonicalSSEBlock(name string, payload map[string]any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return []byte("event: " + name + "\ndata: " + string(body)), nil
}

func writeSSEBlock(w io.Writer, block []byte) error {
	if block == nil {
		return nil
	}
	if _, err := w.Write(block); err != nil {
		return err
	}
	_, err := w.Write([]byte("\n\n"))
	return err
}

// hiddenEventFields are the standard Anthropic top-level fields a hidden
// route relays in each event, each with the JSON type it must have.
// Providers add their own (Bedrock's amazon-bedrock-invocationMetrics on
// message_stop, say), and any of them, or a standard field holding a value
// of another type, can name or locate what served the request. A content
// block's own body (content_block, delta) is the model's output and is
// relayed as sent, tool_use IDs included.
var (
	hiddenEventFields = map[string]map[string]hiddenKind{
		"message_start":       {"type": kindAny, "message": kindObjectOrNull},
		"content_block_start": {"type": kindAny, "index": kindNumber, "content_block": kindObject},
		"content_block_delta": {"type": kindAny, "index": kindNumber, "delta": kindObject},
		"content_block_stop":  {"type": kindAny, "index": kindNumber},
		"message_delta":       {"type": kindAny, "delta": kindObject, "usage": kindObject},
		"message_stop":        {"type": kindAny},
		"ping":                {"type": kindAny},
	}
	// The relay sets id and model, and normalizes type and role.
	hiddenMessageFields = map[string]hiddenKind{
		"id": kindAny, "type": kindAny, "role": kindAny, "model": kindAny, "content": kindArray,
		"stop_reason": kindStringOrNull, "stop_sequence": kindStringOrNull, "usage": kindObject,
	}
	hiddenDeltaFields = map[string]hiddenKind{"stop_reason": kindStringOrNull, "stop_sequence": kindStringOrNull}
	// usage.inference_geo and other provider-only usage keys locate or name
	// the provider; token counts, cache detail and the tier stay.
	// neutralizeServiceTier handles service_tier.
	hiddenUsageFields = map[string]hiddenKind{
		"input_tokens": kindNumberOrNull, "output_tokens": kindNumberOrNull,
		"cache_creation_input_tokens": kindNumberOrNull, "cache_read_input_tokens": kindNumberOrNull,
		"cache_creation": kindObjectOrNull, "server_tool_use": kindObjectOrNull, "service_tier": kindAny,
	}
	hiddenCacheCreationFields = map[string]hiddenKind{"ephemeral_5m_input_tokens": kindNumberOrNull, "ephemeral_1h_input_tokens": kindNumberOrNull}
	hiddenServerToolUseFields = map[string]hiddenKind{"web_search_requests": kindNumberOrNull, "web_fetch_requests": kindNumberOrNull}
)

// hiddenKind is the JSON type a field a hidden route keeps must have.
type hiddenKind uint8

const (
	kindAny hiddenKind = iota // the relay sets or checks the value itself
	kindNumber
	kindNumberOrNull
	kindStringOrNull
	kindObject
	kindObjectOrNull
	kindArray
)

// holds reports whether v, as encoding/json decodes it, is of kind k.
func (k hiddenKind) holds(v any) bool {
	if k == kindAny {
		return true
	}
	switch v.(type) {
	case nil:
		return k == kindNumberOrNull || k == kindStringOrNull || k == kindObjectOrNull
	case float64:
		return k == kindNumber || k == kindNumberOrNull
	case string:
		return k == kindStringOrNull
	case map[string]any:
		return k == kindObject || k == kindObjectOrNull
	case []any:
		return k == kindArray
	}
	return false
}

// hideAnthropicEventIdentity rewrites a frame's payload for a hidden route,
// reporting whether it changed anything: only hiddenEventFields of the right
// type survive, the type is the event's name, a message_start names
// messageID and model, and usage keeps only hiddenUsageFields with a neutral
// service tier. Other events are left alone.
func hideAnthropicEventIdentity(eventName string, data map[string]any, messageID, model string) bool {
	fields, ok := hiddenEventFields[eventName]
	if !ok {
		return false
	}
	changed := keepFields(data, fields)
	if setString(data, "type", eventName, true) {
		changed = true
	}
	switch eventName {
	case "message_start":
		if message := getMap(data, "message"); message != nil {
			message["id"], message["model"] = messageID, model
			keepFields(message, hiddenMessageFields)
			setString(message, "type", "message", false)
			setString(message, "role", "assistant", false)
			hideUsageIdentity(getMap(message, "usage"))
			changed = true
		}
	case "message_delta":
		if keepFields(getMap(data, "delta"), hiddenDeltaFields) {
			changed = true
		}
		if hideUsageIdentity(getMap(data, "usage")) {
			changed = true
		}
	}
	return changed
}

// setString sets m[key] to want unless it already is, reporting whether it
// changed m. A missing key is added only when always is set.
func setString(m map[string]any, key, want string, always bool) bool {
	v, ok := m[key]
	if s, _ := v.(string); s == want || !ok && !always {
		return false
	}
	m[key] = want
	return true
}

func hideUsageIdentity(usageBody map[string]any) bool {
	filtered := keepFields(usageBody, hiddenUsageFields)
	if keepFields(getMap(usageBody, "cache_creation"), hiddenCacheCreationFields) {
		filtered = true
	}
	if keepFields(getMap(usageBody, "server_tool_use"), hiddenServerToolUseFields) {
		filtered = true
	}
	return neutralizeServiceTier(usageBody) || filtered
}

// keepFields deletes every key of m not in allowed or not of its kind,
// reporting whether it deleted any. A nil map has none.
func keepFields(m map[string]any, allowed map[string]hiddenKind) bool {
	deleted := false
	for key, value := range m {
		if kind, ok := allowed[key]; !ok || !kind.holds(value) {
			delete(m, key)
			deleted = true
		}
	}
	return deleted
}

// NeutralServiceTier is the service tier a route that hides what serves it
// may publish. Providers name the ordinary tier differently (Anthropic
// "standard", OpenAI "default"), so the raw word tells which one served. The
// ordinary tier is published as the API shape's own word, priority as is, and
// a tier only some providers have is omitted (""). Settlement keeps the
// provider's value.
func NeutralServiceTier(reported string, messagesShape bool) string {
	switch strings.ToLower(strings.TrimSpace(reported)) {
	case "standard", "default":
		if messagesShape {
			return "standard"
		}
		return "default"
	case "priority":
		return "priority"
	}
	return ""
}

// neutralizeServiceTier rewrites an Anthropic usage object's service_tier to
// NeutralServiceTier, reporting whether it changed anything.
func neutralizeServiceTier(usageBody map[string]any) bool {
	raw, ok := usageBody["service_tier"]
	if !ok {
		return false
	}
	reported, _ := raw.(string)
	neutral := NeutralServiceTier(reported, true)
	if neutral == "" {
		delete(usageBody, "service_tier")
		return true
	}
	if neutral == raw {
		return false
	}
	usageBody["service_tier"] = neutral
	return true
}

// neutralAnthropicError is the error event a hidden route relays: one of
// Anthropic's standard error types (else api_error), without the provider's
// message or request ID.
func neutralAnthropicError(event map[string]any) map[string]any {
	errorType := getString(getMap(event, "error"), "type")
	switch errorType {
	case "invalid_request_error", "authentication_error", "permission_error", "not_found_error",
		"request_too_large", "rate_limit_error", "api_error", "overloaded_error":
	default:
		// A provider's own type (bedrock_throttling_error, say) names it.
		errorType = "api_error"
	}
	return map[string]any{
		"type":  "error",
		"error": map[string]any{"type": errorType, "message": "upstream provider error"},
	}
}

func relayResult(
	text string,
	finishReason string,
	usage *StreamUsage,
	toolCallsByIndex map[int]*types.ToolCall,
	toolOrder []int,
) StreamResult {
	return StreamResult{
		Text:         text,
		FinishReason: finishReason,
		Usage:        usage,
		ToolCalls:    orderedToolCalls(toolCallsByIndex, toolOrder),
	}
}
