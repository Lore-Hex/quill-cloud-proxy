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
	// Messages frames, ping and error. Payloads keep only the standard
	// Anthropic fields (hiddenEventFields): a native message_start carries the
	// relay's messageID and model, usage loses provider-only keys such as
	// inference_geo, its service_tier becomes NeutralServiceTier, and an error
	// keeps only a standard error type. Content blocks, tool_use IDs included,
	// are not rewritten. Synthetic streams already use messageID and model.
	// Settlement reads every value before it is rewritten.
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
		emit := func() error {
			body, err := json.Marshal(payload)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, body)
			return err
		}
		if name == "message_delta" && beforeTerminal != nil && getString(getMap(payload, "delta"), "stop_reason") != "" {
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
		return emit()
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
			_, err := io.WriteString(w, terminalRaw+"\n\n")
			return err
		}
		return writeEvent("message_delta", terminalDelta)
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
		// After the harvest above, so settlement keeps every provider value.
		if options.HideUpstreamIdentity && hideAnthropicEventIdentity(eventName, dataJSON, messageID, model) {
			rewritten = true
		}
		// out is what a preamble or passthrough write sends; nil drops the block.
		var out []byte
		if !modeChosen || passthrough {
			var err error
			if out, err = relayedSSEBlock(raw, eventName, dataJSON, rewritten, options.HideUpstreamIdentity); err != nil {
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
				delta := getMap(dataJSON, "delta")
				delta["stop_reason"] = normalizeAnthropicSSEStopReason(getString(delta, "stop_reason"))
			}
			terminalDelta, terminalRaw = dataJSON, string(out)
			continue
		}
		if eventName == "message_stop" {
			if err := flushTerminal(); err != nil {
				return StreamResult{}, err
			}
		}

		if passthrough {
			if eventName == "message_delta" && beforeTerminal != nil {
				if err := writeEvent(eventName, dataJSON); err != nil {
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
			origIndex := getInt(dataJSON, "index")
			outIndex := nextIndex
			nextIndex++
			toolIndexMap[origIndex] = outIndex
			dataJSON["index"] = outIndex
			if err := writeEvent(eventName, dataJSON); err != nil {
				return StreamResult{}, err
			}
		case "content_block_delta":
			if err := ensureStarted(); err != nil {
				return StreamResult{}, err
			}
			delta := getMap(dataJSON, "delta")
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
				dataJSON["index"] = textIndex
			} else if mapped, ok := toolIndexMap[getInt(dataJSON, "index")]; ok {
				dataJSON["index"] = mapped
			}
			if err := writeEvent(eventName, dataJSON); err != nil {
				return StreamResult{}, err
			}
		case "content_block_stop":
			if mapped, ok := toolIndexMap[getInt(dataJSON, "index")]; ok {
				dataJSON["index"] = mapped
			}
			if err := writeEvent(eventName, dataJSON); err != nil {
				return StreamResult{}, err
			}
		case "message_delta":
			if err := ensureStarted(); err != nil {
				return StreamResult{}, err
			}
			if err := closeTextBlock(); err != nil {
				return StreamResult{}, err
			}
			if delta := getMap(dataJSON, "delta"); delta != nil {
				if reason := getString(delta, "stop_reason"); reason != "" {
					delta["stop_reason"] = normalizeAnthropicSSEStopReason(reason)
				}
			}
			if err := writeEvent(eventName, dataJSON); err != nil {
				return StreamResult{}, err
			}
		case "message_stop":
			if err := ensureStarted(); err != nil {
				return StreamResult{}, err
			}
			if err := closeTextBlock(); err != nil {
				return StreamResult{}, err
			}
			if err := writeEvent(eventName, dataJSON); err != nil {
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

// relayedSSEBlock is what the relay writes for a block it passes through, nil
// to drop it. A public route keeps the upstream bytes, re-encoding only the
// data line when the payload was rewritten. A hidden route writes just
// "event: <name>" and one data line, for the Messages frames, ping and a
// neutral error; any other event is dropped.
func relayedSSEBlock(block []byte, eventName string, payload map[string]any, rewritten, hide bool) ([]byte, error) {
	if !hide {
		if !rewritten {
			return block, nil
		}
		return replaceSSEData(block, payload)
	}
	switch {
	case eventName == "error":
		return canonicalSSEBlock(eventName, neutralAnthropicError(payload))
	case eventName == "ping" || anthropicStructuralEvent(eventName):
		if !rewritten && isCanonicalSSEBlock(block, eventName) {
			return block, nil
		}
		return canonicalSSEBlock(eventName, payload)
	}
	return nil, nil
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
// route relays in each event. Providers add their own (Bedrock's
// amazon-bedrock-invocationMetrics on message_stop, say), and any of them
// can name or locate what served the request. A content block's own body
// (content_block, delta) is the model's output and is relayed as sent,
// tool_use IDs included.
var (
	hiddenEventFields = map[string]map[string]bool{
		"message_start":       {"type": true, "message": true},
		"content_block_start": {"type": true, "index": true, "content_block": true},
		"content_block_delta": {"type": true, "index": true, "delta": true},
		"content_block_stop":  {"type": true, "index": true},
		"message_delta":       {"type": true, "delta": true, "usage": true},
		"message_stop":        {"type": true},
		"ping":                {"type": true},
	}
	hiddenMessageFields = map[string]bool{"id": true, "type": true, "role": true, "model": true, "content": true, "stop_reason": true, "stop_sequence": true, "usage": true}
	hiddenDeltaFields   = map[string]bool{"stop_reason": true, "stop_sequence": true}
	// usage.inference_geo and other provider-only usage keys locate or name
	// the provider; token counts, cache detail and the tier stay.
	hiddenUsageFields = map[string]bool{
		"input_tokens": true, "output_tokens": true, "cache_creation_input_tokens": true,
		"cache_read_input_tokens": true, "cache_creation": true, "server_tool_use": true, "service_tier": true,
	}
)

// hideAnthropicEventIdentity rewrites a frame's payload for a hidden route,
// reporting whether it changed anything: only hiddenEventFields survive, a
// message_start names messageID and model, and usage keeps only
// hiddenUsageFields with a neutral service tier.
func hideAnthropicEventIdentity(eventName string, data map[string]any, messageID, model string) bool {
	changed := false
	if fields, ok := hiddenEventFields[eventName]; ok {
		changed = keepFields(data, fields)
	}
	switch eventName {
	case "message_start":
		if message := getMap(data, "message"); message != nil {
			message["id"], message["model"] = messageID, model
			keepFields(message, hiddenMessageFields)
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

func hideUsageIdentity(usageBody map[string]any) bool {
	filtered := keepFields(usageBody, hiddenUsageFields)
	return neutralizeServiceTier(usageBody) || filtered
}

// keepFields deletes every key of m not in allowed, reporting whether it
// deleted any. A nil map has none.
func keepFields(m map[string]any, allowed map[string]bool) bool {
	deleted := false
	for key := range m {
		if !allowed[key] {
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
