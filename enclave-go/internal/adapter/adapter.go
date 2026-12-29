// Package adapter translates OpenAI Chat Completions ↔ Anthropic Messages.
//
// Bedrock's InvokeModelWithResponseStream returns AWS event-stream chunks
// whose payload is identical to native Anthropic SSE event JSON; we unwrap
// once in the bedrock package and feed those events here verbatim.
package adapter

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// DefaultMaxTokens applied when the client doesn't specify one. Bedrock requires
// max_tokens, so we always provide a value.
const DefaultMaxTokens = 4096

// MaxSSEBlockBytes bounds each internal Anthropic SSE block.
const MaxSSEBlockBytes = 64 << 20

// AdapterError signals a 4xx-class translation failure.
type AdapterError struct {
	Status  int
	Message string
	Context string
}

func (e *AdapterError) Error() string {
	if e.Context != "" {
		return fmt.Sprintf("adapter: %s [%s] (status %d)", e.Message, e.Context, e.Status)
	}
	return fmt.Sprintf("adapter: %s (status %d)", e.Message, e.Status)
}

// NormalizeChatRoles rewrites a chat request's "developer" messages to
// "system". "developer" is the role newer OpenAI clients send in place of
// "system"; ResponsesToChat maps it the same way for /v1/responses input.
//
// The chat completions parse calls this once, before anything reads the
// roles, so for a request that came through that parse every later stage sees
// the role it already handles: ToAnthropic, the provider translations that
// read req.Messages directly, the orchestration handlers that rebuild the
// message list, and cache affinity. A developer message then behaves exactly
// as the same message sent as system: hoisted into the system prompt wherever
// it sits, joined with the others in order, and refused under the same
// conditions. Any other unknown role is left alone and is still refused by
// ToAnthropic.
//
// Two paths read a chat body without that parse and are not covered. The
// speculation serializer (internal/speculation) decodes the original body
// itself and calls ToAnthropic, which still refuses "developer": such a
// request is not speculated and is served on the ordinary path. Native batch
// (cmd/enclave/batch_native_authorizer.go, internal/batch) forwards each item's
// body to the provider as the client wrote it, roles included.
func NormalizeChatRoles(messages []types.OpenAIChatMessage) {
	for i := range messages {
		if messages[i].Role == "developer" {
			messages[i].Role = "system"
		}
	}
}

// ToAnthropic translates an OpenAI request into an Anthropic Messages body.
func ToAnthropic(req *types.OpenAIChatRequest, defaultModel string) (*types.AnthropicMessagesRequest, error) {
	if err := RejectUnsupportedN(req); err != nil {
		return nil, err
	}
	if len(req.Messages) == 0 {
		return nil, &AdapterError{Status: 400, Message: "messages must contain at least one entry"}
	}
	var systemParts []string
	var systemBlocks []map[string]any
	systemHasCacheControl := false
	var msgs []types.AnthropicMessage
	for i, m := range req.Messages {
		if types.ContentEmpty(m.Content) && len(m.ToolCalls) == 0 && m.Role != "tool" {
			continue
		}
		switch m.Role {
		case "system":
			if types.ContentImageCount(m.Content) > 0 {
				return nil, &AdapterError{
					Status:  400,
					Message: "system messages cannot contain images",
					Context: fmt.Sprintf("message[%d].content", i),
				}
			}
			systemParts = append(systemParts, types.ContentText(m.Content))
			for _, block := range anthropicSystemBlocks(m.Content) {
				if _, ok := block["cache_control"]; ok {
					systemHasCacheControl = true
				}
				systemBlocks = append(systemBlocks, block)
			}
		case "user":
			msgs = append(msgs, types.AnthropicMessage{Role: m.Role, Content: m.Content})
		case "assistant":
			msgs = append(msgs, types.AnthropicMessage{Role: "assistant", Content: anthropicAssistantContent(m)})
		case "tool":
			msgs = append(msgs, types.AnthropicMessage{Role: "user", Content: anthropicToolResultContent(m)})
		default:
			return nil, &AdapterError{
				Status:  400,
				Message: "unsupported role",
				Context: fmt.Sprintf("message[%d].role=%q", i, m.Role),
			}
		}
	}
	if len(msgs) == 0 {
		return nil, &AdapterError{Status: 400, Message: "messages must contain a user/assistant turn"}
	}
	maxTokens := DefaultMaxTokens
	if req.MaxTokens != nil {
		maxTokens = *req.MaxTokens
	}
	out := &types.AnthropicMessagesRequest{
		AnthropicVersion: "bedrock-2023-05-31",
		Messages:         msgs,
		MaxTokens:        maxTokens,
		// Anthropic/Bedrock require max_tokens, so MaxTokens always has a
		// value; MaxTokensExplicit lets the OpenAI-compatible path omit the
		// parameter when the client never asked for a cap (see the field's
		// comment in types.go).
		MaxTokensExplicit: req.MaxTokens != nil,
		Temperature:       req.Temperature,
		TopP:              req.TopP,
		TopK:              req.TopK,
		StopSequences:     req.StopSequences(),
		Metadata:          anthropicUserIDMetadata(req.Metadata),
	}
	if thinking := anthropicThinkingFromChat(req, out.MaxTokens); thinking != nil {
		out.Thinking = thinking
		out.AnthropicMaxTokens = anthropicMaxTokensForThinking(out.MaxTokens, thinking)
	}
	if len(systemParts) > 0 {
		out.System = strings.Join(systemParts, "\n\n")
	}
	// When the client pinned a prompt-cache breakpoint on a system block, send
	// the system field as Anthropic content blocks (SystemRaw) so the marker
	// survives — the system prompt is the dominant prompt-cache target. Only when
	// a breakpoint is actually present, so the common case keeps the flattened
	// string form. out.System stays populated for token estimation and any
	// upstream that reads only the string.
	if systemHasCacheControl {
		raw := make([]any, len(systemBlocks))
		for i, block := range systemBlocks {
			raw[i] = block
		}
		out.SystemRaw = raw
	}
	tools, err := AnthropicToolsFromChatTools(req.Tools)
	if err != nil {
		return nil, err
	}
	out.Tools = tools
	toolChoice, err := AnthropicToolChoiceFromChat(req.ToolChoice)
	if err != nil {
		return nil, err
	}
	out.ToolChoice = toolChoice
	_ = defaultModel // model is only used for response chunks, not the body
	return out, nil
}

func anthropicUserIDMetadata(m map[string]any) map[string]any {
	v, ok := m["user_id"].(string)
	if !ok || v == "" {
		return nil
	}
	return map[string]any{"user_id": v}
}

// ConstrainReasoningBudget makes an orchestration-owned total output allowance
// include thinking. Ordinary caller requests retain the adapter's historical
// behavior. Copy the reasoning object: inner requests share it with their parent.
func ConstrainReasoningBudget(req *types.OpenAIChatRequest, total int) {
	if req == nil || total <= 0 {
		return
	}
	req.InternalOutputTokenLimit = total
	original, ok := req.Reasoning.(map[string]any)
	if !ok {
		return
	}
	reasoning := map[string]any{}
	for key, value := range original {
		reasoning[key] = value
	}
	for _, key := range []string{"max_tokens", "thinking_budget", "budget_tokens"} {
		if raw, exists := original[key]; exists {
			budget := intFromAny(raw)
			if budget < 0 || budget >= total {
				budget = total - 1
			}
			// Anthropic requires at least 1,024 thinking tokens plus visible
			// output. Small rescue/configured budgets disable explicit thinking.
			if total <= 1024 {
				budget = 0
				reasoning["enabled"] = false
				delete(reasoning, "type")
				delete(reasoning, "effort")
				req.ReasoningEffort = "none"
			}
			delete(reasoning, "thinking_budget")
			delete(reasoning, "budget_tokens")
			reasoning["max_tokens"] = budget
			req.Reasoning = reasoning
			return
		}
	}
}

func anthropicThinkingFromChat(req *types.OpenAIChatRequest, maxTokens int) any {
	budget, ok := anthropicThinkingBudget(req)
	if !ok {
		return nil
	}
	return anthropicBudgetThinking(req, budget, maxTokens)
}

// AnthropicBudgetThinking is the Claude thinking object for a token budget and
// the max_tokens that leaves room for it, built exactly as ToAnthropic builds
// them. The Claude dispatch calls it when the selected model's effort ladder
// names a budget the shared projection did not. Thinking is nil, and the
// limit 0, when the budget cannot be sent.
func AnthropicBudgetThinking(req *types.OpenAIChatRequest, budget, maxTokens int) (any, int) {
	if req == nil {
		return nil, 0
	}
	thinking := anthropicBudgetThinking(req, budget, maxTokens)
	if thinking == nil {
		return nil, 0
	}
	return thinking, anthropicMaxTokensForThinking(maxTokens, thinking)
}

func anthropicBudgetThinking(req *types.OpenAIChatRequest, budget, maxTokens int) any {
	if limit := req.InternalOutputTokenLimit; limit > 0 {
		if limit <= 1024 {
			return nil
		}
		budget = min(budget, limit-1)
	}
	if budget <= 0 {
		return nil
	}
	if maxTokens > 1 && budget >= maxTokens {
		return map[string]any{"type": "enabled", "budget_tokens": budget}
	}
	if maxTokens > 1 && budget == maxTokens {
		budget = maxTokens - 1
	}
	return map[string]any{"type": "enabled", "budget_tokens": budget}
}

func anthropicMaxTokensForThinking(maxTokens int, thinking any) int {
	budget := anthropicThinkingBudgetFromConfig(thinking)
	if budget <= 0 || maxTokens > budget {
		return maxTokens
	}
	if maxTokens > 0 {
		return budget + maxTokens
	}
	return budget + DefaultMaxTokens
}

func anthropicThinkingBudgetFromConfig(thinking any) int {
	m, ok := thinking.(map[string]any)
	if !ok {
		return 0
	}
	return intFromAny(m["budget_tokens"])
}

func anthropicThinkingBudget(req *types.OpenAIChatRequest) (int, bool) {
	if req == nil {
		return 0, false
	}
	if budget, ok := anthropicThinkingBudgetFromReasoning(req.Reasoning); ok {
		return budget, true
	}
	if budget, ok := anthropicReasoningEffortBudget(req.ReasoningEffort); ok {
		return budget, true
	}
	return 0, false
}

func anthropicThinkingBudgetFromReasoning(reasoning any) (int, bool) {
	switch value := reasoning.(type) {
	case nil:
		return 0, false
	case bool:
		if value {
			return anthropicEffortBudget("medium"), true
		}
		return 0, false
	case string:
		return anthropicReasoningEffortBudget(value)
	case map[string]any:
		if n := ExplicitThinkingBudget(value); n > 0 {
			return n, true
		}
		if effort, _ := value["effort"].(string); effort != "" {
			return anthropicReasoningEffortBudget(effort)
		}
		if typ, _ := value["type"].(string); strings.EqualFold(typ, "enabled") || strings.EqualFold(typ, "adaptive") {
			return anthropicEffortBudget("medium"), true
		}
		if enabled, _ := value["enabled"].(bool); enabled {
			return anthropicEffortBudget("medium"), true
		}
	}
	return 0, false
}

// ExplicitThinkingBudget is the thinking token budget a reasoning object
// names, or 0 when it names none.
func ExplicitThinkingBudget(reasoning any) int {
	value, _ := reasoning.(map[string]any)
	for _, key := range []string{"max_tokens", "thinking_budget", "budget_tokens"} {
		if n := intFromAny(value[key]); n > 0 {
			return n
		}
	}
	return 0
}

func anthropicReasoningEffortBudget(effort string) (int, bool) {
	normalized := strings.TrimSpace(strings.ToLower(effort))
	switch normalized {
	case "low":
		return anthropicEffortBudget(normalized), true
	case "medium":
		return anthropicEffortBudget(normalized), true
	case "high", "xhigh":
		return anthropicEffortBudget(normalized), true
	case "", "none", "off", "disable", "disabled", "minimal":
		return 0, false
	default:
		return 0, false
	}
}

func anthropicEffortBudget(effort string) int {
	switch effort {
	case "low":
		return 1024
	case "high", "xhigh":
		return 8192
	default:
		return 4096
	}
}

func intFromAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0
		}
		return int(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i)
		}
	}
	return 0
}

func RejectUnsupportedN(req *types.OpenAIChatRequest) error {
	if req == nil || req.N == nil || *req.N <= 1 {
		return nil
	}
	return &AdapterError{Status: 400, Message: "n>1 is not supported", Context: "n"}
}

func RejectUnsupportedNForProvider(req *types.OpenAIChatRequest, provider, model string) error {
	_ = provider
	_ = model
	return RejectUnsupportedN(req)
}

// anthropicSystemBlocks converts a chat `system` message's content into
// Anthropic system content blocks, preserving any client-sent cache_control on
// each text part. A plain string becomes a single text block. Non-text parts
// (images are already rejected upstream) and empty text are skipped. Callers
// only promote these to SystemRaw when at least one carries a breakpoint.
func anthropicSystemBlocks(content any) []map[string]any {
	appendPart := func(blocks []map[string]any, text string, cacheControl any) []map[string]any {
		if strings.TrimSpace(text) == "" {
			return blocks
		}
		block := map[string]any{"type": "text", "text": text}
		if cacheControl != nil {
			block["cache_control"] = cacheControl
		}
		return append(blocks, block)
	}
	switch value := content.(type) {
	case string:
		return appendPart(nil, value, nil)
	case []types.ChatContentPart:
		var blocks []map[string]any
		for _, part := range value {
			if isSystemTextPart(part.Type) {
				blocks = appendPart(blocks, part.Text, part.CacheControl)
			}
		}
		return blocks
	case []any:
		var blocks []map[string]any
		for _, item := range value {
			m, ok := item.(map[string]any)
			if !ok || !isSystemTextPart(stringValue(m["type"])) {
				continue
			}
			blocks = appendPart(blocks, stringValue(m["text"]), m["cache_control"])
		}
		return blocks
	default:
		return nil
	}
}

func isSystemTextPart(partType string) bool {
	switch partType {
	case "", "text", "input_text":
		return true
	default:
		return false
	}
}

func anthropicAssistantContent(m types.OpenAIChatMessage) any {
	if len(m.ToolCalls) == 0 {
		return m.Content
	}
	blocks := make([]map[string]any, 0, 1+len(m.ToolCalls))
	if text := strings.TrimSpace(types.ContentText(m.Content)); text != "" {
		blocks = append(blocks, map[string]any{"type": "text", "text": text})
	}
	for _, call := range m.ToolCalls {
		id := strings.TrimSpace(call.ID)
		if id == "" {
			id = strings.TrimSpace(call.Function.Name)
		}
		blocks = append(blocks, map[string]any{
			"type":  "tool_use",
			"id":    id,
			"name":  call.Function.Name,
			"input": toolCallInput(call.Function.Arguments),
		})
	}
	return blocks
}

func anthropicToolResultContent(m types.OpenAIChatMessage) []map[string]any {
	toolUseID := strings.TrimSpace(m.ToolCallID)
	if toolUseID == "" {
		toolUseID = strings.TrimSpace(m.Name)
	}
	content := m.Content
	if types.ContentEmpty(content) {
		content = ""
	}
	return []map[string]any{{
		"type":        "tool_result",
		"tool_use_id": toolUseID,
		"content":     content,
	}}
}

func toolCallInput(arguments string) any {
	arguments = strings.TrimSpace(arguments)
	if arguments == "" {
		return map[string]any{}
	}
	var parsed any
	if err := json.Unmarshal([]byte(arguments), &parsed); err != nil {
		return map[string]any{"arguments": arguments}
	}
	if parsed == nil {
		return map[string]any{}
	}
	return parsed
}

func AnthropicToolsFromChatTools(tools []any) ([]types.AnthropicTool, error) {
	if len(tools) == 0 {
		return nil, nil
	}
	out := make([]types.AnthropicTool, 0, len(tools))
	for _, tool := range tools {
		m, ok := tool.(map[string]any)
		if !ok {
			return nil, &AdapterError{Status: 400, Message: "tool must be an object", Context: "tools"}
		}
		if stringValue(m["type"]) != "function" {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools"}
		}
		fn, ok := m["function"].(map[string]any)
		if !ok {
			return nil, &AdapterError{Status: 400, Message: "function tool is missing function object", Context: "tools.function"}
		}
		name := strings.TrimSpace(stringValue(fn["name"]))
		if name == "" {
			return nil, &AdapterError{Status: 400, Message: "function tool name is required", Context: "tools.function.name"}
		}
		schema, ok := fn["parameters"].(map[string]any)
		if !ok || len(schema) == 0 {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		out = append(out, types.AnthropicTool{
			Name:        name,
			Description: stringValue(fn["description"]),
			InputSchema: schema,
		})
	}
	return out, nil
}

func AnthropicToolChoiceFromChat(choice any) (*types.AnthropicToolChoice, error) {
	switch value := choice.(type) {
	case nil:
		return nil, nil
	case string:
		switch value {
		case "", "auto":
			return &types.AnthropicToolChoice{Type: "auto"}, nil
		case "none":
			return nil, nil
		case "required":
			return &types.AnthropicToolChoice{Type: "any"}, nil
		default:
			return nil, &AdapterError{Status: 400, Message: "invalid tool_choice", Context: "tool_choice"}
		}
	case map[string]any:
		if stringValue(value["type"]) != "function" {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tool_choice"}
		}
		name := stringValue(value["name"])
		if name == "" {
			if fn, ok := value["function"].(map[string]any); ok {
				name = stringValue(fn["name"])
			}
		}
		if strings.TrimSpace(name) == "" {
			return nil, &AdapterError{Status: 400, Message: "function tool_choice name is required", Context: "tool_choice.name"}
		}
		return &types.AnthropicToolChoice{Type: "tool", Name: name}, nil
	default:
		return nil, &AdapterError{Status: 400, Message: "invalid tool_choice", Context: "tool_choice"}
	}
}

// TransformStream reads native-Anthropic SSE events from `r` and writes
// OpenAI ChatCompletion chunks to `w`, finishing with `data: [DONE]\n\n`.
//
// Input is the unwrapped stream of `event: ...\ndata: {...}\n\n` framings.
func TransformStream(r io.Reader, w io.Writer, requestID, model string) error {
	_, err := TransformStreamCapture(r, w, requestID, model)
	return err
}

type StreamResult struct {
	Text         string
	FinishReason string
	ToolCalls    []types.ToolCall
	// Citations and SearchResults preserve provider-native search provenance
	// (for example Perplexity Sonar's top-level response fields) through the
	// enclave's normalized stream. They are returned to the caller only.
	Citations     []string
	SearchResults []types.ProviderSearchResult
	// Decision is provider answer data, not telemetry. Never put it in Usage,
	// settlement, routing metadata or logs: labels may contain customer data.
	Decision map[string]any
	// Thinking holds extended-thinking blocks (in order, before any text /
	// tool_use), reassembled from the upstream SSE. opus-4.7+ emits these
	// when output_config.effort is set; Anthropic requires them replayed
	// verbatim (with signature) on the next tool-use turn, so the
	// non-streaming Messages response must surface them — otherwise a
	// multi-turn agent loop loses its thinking and the next request 400s.
	Thinking []ThinkingBlock
	// Usage carries REAL upstream token counts when the provider reported
	// them (Anthropic message_start/message_delta usage, or the OpenAI-
	// compatible stream_options.include_usage final chunk relayed by
	// llm/stream_translate.go). nil when the upstream never reported usage
	// — callers fall back to the chars/4 estimates in that case.
	Usage *StreamUsage
	// Hosted is set only by CollectAnthropicMessage.
	Hosted *HostedMessage
}

// ThinkingBlock is one reassembled extended-thinking block: the thinking
// text plus the cryptographic signature Anthropic requires on replay.
type ThinkingBlock struct {
	Text      string
	Signature string
}

func JoinThinking(thinking []ThinkingBlock) string {
	if len(thinking) == 0 {
		return ""
	}
	var joined strings.Builder
	for _, block := range thinking {
		joined.WriteString(block.Text)
	}
	return joined.String()
}

// StreamUsage is the provider-reported token accounting for one stream.
type StreamUsage struct {
	InputTokens  int
	OutputTokens int
	// OutputUnfinished is true while OutputTokens is only what a message_start
	// said: the few tokens that Anthropic had written by then, not the answer's.
	// A later count above zero ends it.
	OutputUnfinished bool
	ReasoningTokens  int // subset of OutputTokens; 0 when not reported
	ServiceTier      string
	// PriceTierInputTokens is the provider's original prompt count when its
	// separately billable orchestration tokens must not select a context tier.
	// It is an enclave-to-control-plane billing field and is never public output.
	PriceTierInputTokens int
	// Prompt-cache accounting. CacheReadInputTokens were served from the
	// provider's prompt cache (Anthropic cache_read_input_tokens, OpenAI
	// prompt_tokens_details.cached_tokens, Gemini cachedContentTokenCount);
	// CacheCreationInputTokens were written to it (Anthropic only).
	CacheReadInputTokens     int
	CacheCreationInputTokens int
	// CacheCreation1hInputTokens is the part of CacheCreationInputTokens written
	// with a one-hour lifetime (Anthropic usage.cache_creation
	// .ephemeral_1h_input_tokens), which settles at a higher rate than the
	// five-minute writes. It is stored as reported; applyCacheUsage clamps it to
	// the total. It is a billing field and is never public output.
	CacheCreation1hInputTokens int
	// CacheCreation5mInputTokens is the five-minute part of the same split
	// (ephemeral_5m_input_tokens), as reported. Only usage.cache reads it, for
	// the lifetime it shows; settlement never gets it.
	CacheCreation5mInputTokens int
	// InputExcludesCache is true when InputTokens counts ONLY the uncached
	// prompt remainder (the Anthropic convention: input_tokens excludes cache
	// reads/writes, which are reported separately). It is false for
	// OpenAI-compatible and Gemini upstreams, whose prompt counts already
	// INCLUDE the cached subset. Set only when native-Anthropic usage arrives
	// on a message_start event (the OpenAI/Gemini translators never emit one).
	// chatCompletionUsage uses it to fold cache tokens back into prompt_tokens
	// for Anthropic without double-counting providers that already include them.
	InputExcludesCache bool
	// WebSearchRequests is how many of its own web searches the provider ran
	// and bills (Anthropic usage.server_tool_use.web_search_requests).
	WebSearchRequests int
}

func WriteChatCompletionResponse(
	w io.Writer,
	requestID string,
	model string,
	text string,
	reasoning string,
	toolCalls []types.ToolCall,
	inputTokens int,
	outputTokens int,
	usage *StreamUsage,
	created int64,
	finishReason string,
) error {
	if finishReason == "" {
		finishReason = "stop"
	}
	// Cached/reasoning detail counts come from the upstream-reported usage.
	// NOTE: usage may be non-nil even when inputTokens is a chars/4 estimate
	// (realOrEstimatedTokens substitutes an estimated input while returning the
	// real usage), so the prompt_tokens fold in chatCompletionUsage clamps
	// cached_tokens to remain a subset. inputTokens/outputTokens stay as the
	// real-or-estimated totals the caller computed.
	cachedTokens, cacheCreationTokens, reasoningTokens := 0, 0, 0
	inputExcludesCache := false
	if usage != nil {
		cachedTokens = usage.CacheReadInputTokens
		cacheCreationTokens = usage.CacheCreationInputTokens
		reasoningTokens = usage.ReasoningTokens
		inputExcludesCache = usage.InputExcludesCache
	}
	message := map[string]any{
		"role":    "assistant",
		"content": text,
	}
	if len(toolCalls) > 0 {
		if finishReason == "" || finishReason == "stop" {
			finishReason = "tool_calls"
		}
		message["content"] = nil
		message["tool_calls"] = chatToolCalls(toolCalls)
	}
	if reasoning != "" {
		message["reasoning"] = reasoning
		message["reasoning_content"] = reasoning
	}
	payload := map[string]any{
		"id":      requestID,
		"object":  "chat.completion",
		"created": created,
		"model":   model,
		"choices": []map[string]any{
			{
				"index":         0,
				"message":       message,
				"finish_reason": finishReason,
			},
		},
		"usage": chatCompletionUsage(inputTokens, outputTokens, cachedTokens, cacheCreationTokens, reasoningTokens, inputExcludesCache),
	}
	if usage != nil && usage.ServiceTier != "" {
		payload["service_tier"] = usage.ServiceTier
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

// WriteChatCompletionResponseWithProviderMetadata preserves provider response
// extensions while also emitting OpenRouter's standardized message.annotations
// shape. The original writer remains the common response builder for ordinary
// completions so existing callers cannot diverge on usage or tool-call fields.
func WriteChatCompletionResponseWithProviderMetadata(
	w io.Writer,
	requestID string,
	model string,
	text string,
	reasoning string,
	toolCalls []types.ToolCall,
	inputTokens int,
	outputTokens int,
	usage *StreamUsage,
	created int64,
	finishReason string,
	citations []string,
	searchResults []types.ProviderSearchResult,
	decision map[string]any,
) error {
	var base bytes.Buffer
	if err := WriteChatCompletionResponse(
		&base, requestID, model, text, reasoning, toolCalls,
		inputTokens, outputTokens, usage, created, finishReason,
	); err != nil {
		return err
	}
	if len(citations) == 0 && len(searchResults) == 0 && decision == nil {
		_, err := w.Write(base.Bytes())
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(base.Bytes(), &payload); err != nil {
		return err
	}
	cleanCitations, cleanResults := normalizeProviderProvenance(citations, searchResults)
	if len(cleanCitations) > 0 {
		payload["citations"] = cleanCitations
	}
	if len(cleanResults) > 0 {
		payload["search_results"] = cleanResults
	}
	if decision != nil {
		payload["decision"] = decision
	}
	choices, _ := payload["choices"].([]any)
	if len(choices) > 0 {
		choice, _ := choices[0].(map[string]any)
		message, _ := choice["message"].(map[string]any)
		if annotations := ChatCitationAnnotations(text, cleanCitations, cleanResults); len(annotations) > 0 {
			message["annotations"] = annotations
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = w.Write(encoded)
	return err
}

func chatToolCalls(toolCalls []types.ToolCall) []map[string]any {
	out := make([]map[string]any, 0, len(toolCalls))
	for i, call := range toolCalls {
		id := call.ID
		if id == "" {
			id = call.CallID
		}
		if id == "" {
			id = fmt.Sprintf("call_%d", i+1)
		}
		out = append(out, map[string]any{
			"id":    id,
			"type":  "function",
			"index": i,
			"function": map[string]any{
				"name":      call.Name,
				"arguments": call.Arguments,
			},
		})
	}
	return out
}

func TransformStreamCapture(r io.Reader, w io.Writer, requestID, model string) (StreamResult, error) {
	return TransformStreamCaptureWithOptions(r, w, requestID, model, false)
}

// StreamDelta is one provider-native streaming delta after it has been
// normalized to the enclave's Anthropic-shaped internal stream contract.
type StreamDelta struct {
	Type      string
	Index     int
	Text      string
	Signature string
	// Internal cumulative count, authoritative only for an independently
	// authorized local worker. Never copied into the client event.
	LocalOutputTokens int
}

func textStreamDelta(event, delta map[string]any) StreamDelta {
	return StreamDelta{Type: "text_delta", Index: getInt(event, "index"), Text: getString(delta, "text"),
		LocalOutputTokens: getInt(delta, "local_output_tokens")}
}

type StreamObserver func(StreamDelta)
type StreamFinishHook func(created int64) error

const MAX_METER_CHUNK_TOKENS = 64
const MaxMeterChunkTokens = MAX_METER_CHUNK_TOKENS
const MaxMeterSliceBytes = MaxMeterChunkTokens * 4

// StreamControl supports metered slices and final settlement metadata.
// BeforeSlice runs before a semantic UTF-8 slice becomes client-visible;
// BeforeTerminal owns the final protocol event and may synchronously settle
// before calling Emit.
type StreamControl struct {
	ExcludeReasoning bool
	// AfterTerminal emits optional settlement metadata after the final provider frame.
	AfterTerminal func(StreamResult) (map[string]any, error)
	// Opt-in: existing Responses callers retain their original usage payload.
	ExposeResponsesUsage bool
	BeforeSlice          func(StreamDelta) error
	AfterSlice           func(StreamDelta) error
	ObserveUsage         func(*StreamUsage)
	Termination          func() *ControlledTermination
	BeforeTerminal       func(StreamTerminal) error
	// ToolCallID rewrites the call_id the client sees for each function call.
	ToolCallID func(string) string
	// HideUpstreamIdentity is for routes that hide what serves them. The
	// stream publishes NeutralServiceTier in place of the provider's service
	// tier, and none of a provider's own extensions: no search result's
	// source, the provider's label for it, and no routing decision, which
	// only one provider sends. The StreamResult keeps the provider's values.
	HideUpstreamIdentity bool
}

// publicServiceTier is the service tier a chat or Responses stream shows.
func (control *StreamControl) publicServiceTier(reported string) string {
	if control.hidesUpstreamIdentity() {
		return NeutralServiceTier(reported, false)
	}
	return reported
}

// hidesUpstreamIdentity reports whether the stream is for a route that hides
// what serves it.
func (control *StreamControl) hidesUpstreamIdentity() bool {
	return control != nil && control.HideUpstreamIdentity
}

// WithoutProviderSource is results without the source each names, a
// provider's own label for where a result came from, for a route that hides
// what serves it.
func WithoutProviderSource(results []types.ProviderSearchResult) []types.ProviderSearchResult {
	if results == nil {
		return nil
	}
	out := make([]types.ProviderSearchResult, len(results))
	for i, result := range results {
		result.Source = ""
		out[i] = result
	}
	return out
}

type StreamTerminal struct {
	Result StreamResult
	// UsageFields is metadata supplied by the trusted caller before Emit. It is
	// never populated from provider deltas, and is covered by the receipt hook.
	UsageFields    map[string]any
	Created        int64
	FinishReason   string
	TRFinishReason string
	// Ended is set if a client has read the end of the stream already, in an
	// event that the adapter does not read as one. The answer is whole then,
	// whatever has become of the connection, and nothing may follow.
	Ended bool
	Emit  func() error
}

// ControlledTermination asks an adapter to stop consuming provider output and
// close the client protocol through its terminal sentinel.
type ControlledTermination struct {
	FinishReason   string
	TRFinishReason string
}

func (e *ControlledTermination) Error() string {
	if e == nil {
		return ""
	}
	return "adapter: controlled stream termination: " + e.TRFinishReason
}

// SemanticSlices splits before JSON/SSE encoding and never cuts inside a UTF-8
// sequence. The byte bound is exact for the Stage D bytes/4 meter.
func SemanticSlices(text string) []string {
	if text == "" {
		return nil
	}
	const maxBytes = MaxMeterSliceBytes
	result := make([]string, 0, (len(text)+maxBytes-1)/maxBytes)
	for len(text) > 0 {
		end := min(len(text), maxBytes)
		for end > 0 && end < len(text) && !utf8.RuneStart(text[end]) {
			end--
		}
		if end == 0 {
			_, size := utf8.DecodeRuneInString(text)
			end = size
		}
		result = append(result, text[:end])
		text = text[end:]
	}
	return result
}

var errEmptyUpstreamResponse = errors.New("adapter: empty upstream response")

// TransformStreamCaptureWithOptions is TransformStreamCapture plus the
// OpenAI stream_options.include_usage behavior: when emitUsageChunk is
// true and the upstream reported usage, a final chunk with empty
// `choices` and a populated `usage` object is written after the
// finish-reason chunk and before `data: [DONE]` — the shape OpenAI SDKs
// expect. Usage is captured into the StreamResult either way so
// settlement can bill real token counts instead of chars/4 estimates.
func TransformStreamCaptureWithOptions(r io.Reader, w io.Writer, requestID, model string, emitUsageChunk bool) (StreamResult, error) {
	return TransformStreamCaptureWithRouterMetadata(r, w, requestID, model, emitUsageChunk, nil)
}

func TransformStreamCaptureWithRouterMetadata(
	r io.Reader,
	w io.Writer,
	requestID string,
	model string,
	emitUsageChunk bool,
	routerMetadata map[string]any,
) (StreamResult, error) {
	return TransformStreamCaptureWithRouterMetadataAndFinishHook(
		r, w, requestID, model, emitUsageChunk, routerMetadata, nil,
	)
}

func TransformStreamCaptureWithRouterMetadataAndFinishHook(
	r io.Reader,
	w io.Writer,
	requestID string,
	model string,
	emitUsageChunk bool,
	routerMetadata map[string]any,
	finishHook StreamFinishHook,
) (StreamResult, error) {
	return TransformStreamCaptureControlled(r, w, requestID, model, emitUsageChunk, routerMetadata, finishHook, nil)
}

func TransformStreamCaptureControlled(
	r io.Reader,
	w io.Writer,
	requestID string,
	model string,
	emitUsageChunk bool,
	routerMetadata map[string]any,
	finishHook StreamFinishHook,
	control *StreamControl,
) (StreamResult, error) {
	created := time.Now().Unix()
	finishReason := "stop"
	roleSent := false
	var captured strings.Builder
	var usage *StreamUsage
	toolByBlock := map[int]*streamToolCall{}
	var toolBlockOrder []int
	thinkingByIndex := map[int]*ThinkingBlock{}
	var thinkingOrder []int
	var citations []string
	var searchResults []types.ProviderSearchResult
	var decision map[string]any
	sawUpstreamBytes := false

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), MaxSSEBlockBytes)
	scanner.Split(SplitDoubleNewline)

	// OpenAI streams open with a role chunk before any delta — text or
	// tool_calls alike.
	sendRole := func() error {
		if roleSent {
			return nil
		}
		roleSent = true
		return writeChunk(w, requestID, model, created, map[string]any{"role": "assistant", "content": ""}, "")
	}

	finish := func(runHook bool, termination *ControlledTermination) (StreamResult, error) {
		if len(citations) > 0 || len(searchResults) > 0 {
			if err := sendRole(); err != nil {
				return StreamResult{}, err
			}
			published := searchResults
			if control.hidesUpstreamIdentity() {
				published = WithoutProviderSource(searchResults)
			}
			if err := writeProviderProvenanceChunk(
				w, requestID, model, created, captured.String(), citations, published,
			); err != nil {
				return StreamResult{}, err
			}
		}
		result := StreamResult{
			Text: captured.String(), FinishReason: finishReason, Usage: usage,
			Decision:  decision,
			Thinking:  orderedThinking(thinkingByIndex, thinkingOrder),
			Citations: append([]string(nil), citations...), SearchResults: append([]types.ProviderSearchResult(nil), searchResults...),
		}
		for _, blockIndex := range toolBlockOrder {
			call := toolByBlock[blockIndex]
			result.ToolCalls = append(result.ToolCalls, types.ToolCall{
				ID:        call.id,
				CallID:    call.id,
				Name:      call.name,
				Arguments: call.args.String(),
			})
		}
		terminalFinishReason := finishReason
		trFinishReason := ""
		if termination != nil {
			terminalFinishReason = termination.FinishReason
			trFinishReason = termination.TRFinishReason
			result.FinishReason = terminalFinishReason
		}
		usageFields := map[string]any{}
		emit := func() error {
			if decision != nil && !control.hidesUpstreamIdentity() {
				if err := writeDecisionChunk(w, requestID, model, created, decision); err != nil {
					return err
				}
			}
			// Controlled Stage D termination has a terminal finish chunk. Its
			// settlement outcome must be visible before that chunk.
			if trFinishReason != "" {
				if err := writeSettlementMetadata(w, control, result, nil, false); err != nil {
					return err
				}
			}
			var err error
			if trFinishReason == "" {
				err = writeChunk(w, requestID, model, created, map[string]any{}, terminalFinishReason)
			} else {
				err = writeTerminalChunk(w, requestID, model, created, terminalFinishReason, trFinishReason)
			}
			if err != nil {
				return err
			}
			var shown map[string]any
			if emitUsageChunk && (usage != nil || len(usageFields) > 0) {
				chunkUsage := usage
				if usage != nil && control.publicServiceTier(usage.ServiceTier) != usage.ServiceTier {
					// A copy, so the StreamResult keeps the provider's tier.
					public := *usage
					public.ServiceTier = control.publicServiceTier(usage.ServiceTier)
					chunkUsage = &public
				}
				if shown, err = writeUsageChunk(w, requestID, model, created, chunkUsage, usageFields); err != nil {
					return err
				}
			}
			if len(routerMetadata) > 0 {
				if err := writeRouterMetadataChunk(w, requestID, model, created, routerMetadata); err != nil {
					return err
				}
			}
			if runHook && finishHook != nil {
				if err := finishHook(created); err != nil {
					return err
				}
			}
			if trFinishReason == "" {
				if err := writeSettlementMetadata(w, control, result, shown, false); err != nil {
					return err
				}
			}
			_, err = w.Write([]byte("data: [DONE]\n\n"))
			return err
		}
		if control != nil && control.BeforeTerminal != nil {
			err := control.BeforeTerminal(StreamTerminal{Result: result, UsageFields: usageFields, Created: created, FinishReason: terminalFinishReason, TRFinishReason: trFinishReason, Emit: emit})
			return result, err
		}
		return result, emit()
	}

	emitSemantic := func(delta StreamDelta, emit func(string) error) error {
		slices := []string{delta.Text}
		if control != nil && (control.BeforeSlice != nil || control.AfterSlice != nil) {
			slices = SemanticSlices(delta.Text)
		}
		for _, slice := range slices {
			delta.Text = slice
			if control != nil && control.BeforeSlice != nil {
				if err := control.BeforeSlice(delta); err != nil {
					return err
				}
			}
			if err := emit(slice); err != nil {
				return err
			}
			if control != nil && control.AfterSlice != nil {
				if err := control.AfterSlice(delta); err != nil {
					return err
				}
			}
		}
		return nil
	}

	for scanner.Scan() {
		if control != nil && control.Termination != nil {
			if termination := control.Termination(); termination != nil {
				return finish(true, termination)
			}
		}
		sawUpstreamBytes = true
		block := scanner.Bytes()
		eventName, dataJSON := parseSSEBlock(block)
		if dataJSON == nil {
			continue
		}
		switch eventName {
		case "message_start":
			// Native Anthropic streams report input_tokens up front:
			// {"type":"message_start","message":{...,"usage":{"input_tokens":N,...}}}
			mergeMessageStartUsage(&usage, getMap(dataJSON, "message"))
			if control != nil && control.ObserveUsage != nil {
				control.ObserveUsage(usage)
			}
		case "content_block_start":
			blockJSON := getMap(dataJSON, "content_block")
			if blockJSON == nil {
				continue
			}
			if getString(blockJSON, "type") == "thinking" {
				blockIndex := getInt(dataJSON, "index")
				if _, ok := thinkingByIndex[blockIndex]; !ok {
					thinkingOrder = append(thinkingOrder, blockIndex)
				}
				thinkingByIndex[blockIndex] = &ThinkingBlock{
					Text:      getString(blockJSON, "thinking"),
					Signature: getString(blockJSON, "signature"),
				}
				continue
			}
			if getString(blockJSON, "type") != "tool_use" {
				continue
			}
			blockIndex := getInt(dataJSON, "index")
			if _, ok := toolByBlock[blockIndex]; ok {
				continue
			}
			call := &streamToolCall{
				openAIIndex: len(toolBlockOrder),
				id:          getString(blockJSON, "id"),
				name:        getString(blockJSON, "name"),
			}
			toolByBlock[blockIndex] = call
			toolBlockOrder = append(toolBlockOrder, blockIndex)
			if err := sendRole(); err != nil {
				return StreamResult{}, err
			}
			if err := writeChunk(w, requestID, model, created, map[string]any{
				"tool_calls": []map[string]any{{
					"index": call.openAIIndex,
					"id":    call.id,
					"type":  "function",
					"function": map[string]any{
						"name":      call.name,
						"arguments": "",
					},
				}},
			}, ""); err != nil {
				return StreamResult{}, err
			}
		case "content_block_delta":
			delta := getMap(dataJSON, "delta")
			if delta == nil {
				continue
			}
			switch getString(delta, "type") {
			case "text_delta":
				text := textStreamDelta(dataJSON, delta)
				if text.Text == "" {
					continue
				}
				if err := emitSemantic(text, func(slice string) error {
					if err := sendRole(); err != nil {
						return err
					}
					_, _ = captured.WriteString(slice)
					return writeChunk(w, requestID, model, created, map[string]any{"content": slice}, "")
				}); err != nil {
					var termination *ControlledTermination
					if errors.As(err, &termination) {
						return finish(true, termination)
					}
					return StreamResult{}, err
				}
			case "thinking_delta":
				deltaText := getString(delta, "thinking")
				if deltaText == "" {
					continue
				}
				blockIndex := getInt(dataJSON, "index")
				if err := emitSemantic(StreamDelta{Type: "thinking_delta", Index: blockIndex, Text: deltaText}, func(slice string) error {
					if err := sendRole(); err != nil {
						return err
					}
					if tb := thinkingByIndex[blockIndex]; tb != nil {
						tb.Text += slice
					}
					if control != nil && control.ExcludeReasoning {
						return nil
					}
					return writeChunk(w, requestID, model, created, map[string]any{
						"reasoning": slice, "reasoning_content": slice, "thinking": slice,
					}, "")
				}); err != nil {
					var termination *ControlledTermination
					if errors.As(err, &termination) {
						return finish(true, termination)
					}
					return StreamResult{}, err
				}
			case "signature_delta":
				signature := getString(delta, "signature")
				if signature == "" {
					continue
				}
				blockIndex := getInt(dataJSON, "index")
				if tb := thinkingByIndex[blockIndex]; tb != nil {
					tb.Signature += signature
				}
			case "input_json_delta":
				call := toolByBlock[getInt(dataJSON, "index")]
				if call == nil {
					continue
				}
				partial := getString(delta, "partial_json")
				if partial == "" {
					continue
				}
				if err := emitSemantic(StreamDelta{Type: "input_json_delta", Index: getInt(dataJSON, "index"), Text: partial}, func(slice string) error {
					call.args.WriteString(slice)
					return writeChunk(w, requestID, model, created, map[string]any{
						"tool_calls": []map[string]any{{"index": call.openAIIndex, "function": map[string]any{"arguments": slice}}},
					}, "")
				}); err != nil {
					var termination *ControlledTermination
					if errors.As(err, &termination) {
						return finish(true, termination)
					}
					return StreamResult{}, err
				}
			}
		case "message_delta":
			delta := getMap(dataJSON, "delta")
			if delta != nil {
				if reason := getString(delta, "stop_reason"); reason != "" {
					finishReason = mapStopReason(reason)
				}
			}
			// Anthropic puts cumulative output_tokens on message_delta;
			// stream_translate.go's synthetic stop event also carries
			// input_tokens/reasoning_tokens relayed from OpenAI-compatible
			// upstreams' include_usage final chunk.
			mergeUsage(&usage, getMap(dataJSON, "usage"))
			if control != nil && control.ObserveUsage != nil {
				control.ObserveUsage(usage)
			}
			citations, searchResults = providerProvenanceFromInternalEvent(dataJSON, citations, searchResults)
			if value := getMap(dataJSON, "trustedrouter_decision"); value != nil {
				decision = value
			}
		case "message_stop":
			return finish(true, nil)
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		if control != nil && control.Termination != nil {
			if termination := control.Termination(); termination != nil {
				return finish(true, termination)
			}
		}
		return StreamResult{}, err
	}
	if control != nil && control.Termination != nil {
		if termination := control.Termination(); termination != nil {
			return finish(true, termination)
		}
	}
	if !sawUpstreamBytes {
		return StreamResult{}, errEmptyUpstreamResponse
	}
	// EOF without message_stop is a tolerated compatibility behavior for
	// ordinary streams, but it is not a receipt-worthy clean terminator.
	return finish(false, nil)
}

func providerProvenanceFromInternalEvent(
	event map[string]any,
	citations []string,
	searchResults []types.ProviderSearchResult,
) ([]string, []types.ProviderSearchResult) {
	if raw, ok := event["trustedrouter_citations"].([]any); ok {
		for _, item := range raw {
			if value, ok := item.(string); ok {
				citations = append(citations, value)
			}
		}
	}
	if raw, ok := event["trustedrouter_search_results"].([]any); ok {
		for _, item := range raw {
			encoded, err := json.Marshal(item)
			if err != nil {
				continue
			}
			var result types.ProviderSearchResult
			if json.Unmarshal(encoded, &result) == nil {
				searchResults = append(searchResults, result)
			}
		}
	}
	return normalizeProviderProvenance(citations, searchResults)
}

func normalizeProviderProvenance(
	citations []string,
	searchResults []types.ProviderSearchResult,
) ([]string, []types.ProviderSearchResult) {
	cleanCitations := make([]string, 0, min(len(citations)+len(searchResults), 50))
	seenCitations := map[string]struct{}{}
	citationCandidates := append([]string(nil), citations...)
	for _, result := range searchResults {
		citationCandidates = append(citationCandidates, result.URL)
	}
	for _, raw := range citationCandidates {
		clean := safeCitationURL(raw)
		if clean == "" {
			continue
		}
		if _, duplicate := seenCitations[clean]; duplicate {
			continue
		}
		seenCitations[clean] = struct{}{}
		cleanCitations = append(cleanCitations, clean)
		if len(cleanCitations) >= 50 {
			break
		}
	}
	cleanResults := make([]types.ProviderSearchResult, 0, min(len(searchResults), 50))
	seenResults := map[string]struct{}{}
	for _, result := range searchResults {
		result.URL = safeCitationURL(result.URL)
		if result.URL == "" {
			continue
		}
		if _, duplicate := seenResults[result.URL]; duplicate {
			continue
		}
		seenResults[result.URL] = struct{}{}
		result.Title = truncateCitationMetadata(result.Title, 512)
		result.Date = truncateCitationMetadata(result.Date, 128)
		result.LastUpdated = truncateCitationMetadata(result.LastUpdated, 128)
		result.Snippet = truncateCitationMetadata(result.Snippet, 8192)
		result.Source = truncateCitationMetadata(result.Source, 64)
		cleanResults = append(cleanResults, result)
		if len(cleanResults) >= 50 {
			break
		}
	}
	return cleanCitations, cleanResults
}

func safeCitationURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	parsed.User = nil
	address := strings.TrimSpace(parsed.String())
	return address[:min(len(address), 4096)] // to the byte: sources are told apart by it
}

func truncateCitationMetadata(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return strings.ToValidUTF8(value[:limit], "") // no part of a character at the end
}

// ChatCitationAnnotations maps numbered provider references ([1], [2], ...)
// and directly rendered source URLs to OpenRouter's Chat annotation schema.
func ChatCitationAnnotations(
	text string,
	citations []string,
	searchResults []types.ProviderSearchResult,
) []map[string]any {
	byURL := make(map[string]types.ProviderSearchResult, len(searchResults))
	for _, result := range searchResults {
		byURL[result.URL] = result
	}
	annotations := []map[string]any{}
	for index, citation := range citations {
		appendOccurrences := func(needle string) {
			from := 0
			for {
				relative := strings.Index(text[from:], needle)
				if relative < 0 {
					break
				}
				startByte := from + relative
				endByte := startByte + len(needle)
				result := byURL[citation]
				urlCitation := map[string]any{
					"url": citation, "title": result.Title,
					"start_index": utf8.RuneCountInString(text[:startByte]),
					"end_index":   utf8.RuneCountInString(text[:endByte]),
				}
				if result.Snippet != "" {
					urlCitation["content"] = result.Snippet
				}
				annotations = append(annotations, map[string]any{
					"type": "url_citation", "url_citation": urlCitation,
				})
				from = endByte
			}
		}
		appendOccurrences(fmt.Sprintf("[%d]", index+1))
		if citation != "" {
			appendOccurrences(citation)
		}
	}
	return annotations
}

func writeDecisionChunk(w io.Writer, id, model string, created int64, decision map[string]any) error {
	payload := map[string]any{
		"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
		"choices":  []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": nil}},
		"decision": decision,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "data: %s\n\n", body)
	return err
}

func writeProviderProvenanceChunk(
	w io.Writer,
	id string,
	model string,
	created int64,
	text string,
	citations []string,
	searchResults []types.ProviderSearchResult,
) error {
	cleanCitations, cleanResults := normalizeProviderProvenance(citations, searchResults)
	payload := map[string]any{
		"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
		"choices": []map[string]any{{
			"index":         0,
			"delta":         map[string]any{"annotations": ChatCitationAnnotations(text, cleanCitations, cleanResults)},
			"finish_reason": nil,
		}},
	}
	if len(cleanCitations) > 0 {
		payload["citations"] = cleanCitations
	}
	if len(cleanResults) > 0 {
		payload["search_results"] = cleanResults
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "data: %s\n\n", body)
	return err
}

// WriteProviderProvenanceChunk exposes the normalized OpenRouter citation
// chunk to enclave-owned orchestration handlers. Callers must emit it before
// the terminal finish chunk and [DONE].
func WriteProviderProvenanceChunk(
	w io.Writer,
	id string,
	model string,
	created int64,
	text string,
	citations []string,
	searchResults []types.ProviderSearchResult,
) error {
	return writeProviderProvenanceChunk(w, id, model, created, text, citations, searchResults)
}

func writeRouterMetadataChunk(
	w io.Writer,
	id string,
	model string,
	created int64,
	metadata map[string]any,
) error {
	payload := map[string]any{
		"id":                  id,
		"object":              "chat.completion.chunk",
		"created":             created,
		"model":               model,
		"choices":             []any{},
		"openrouter_metadata": metadata,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "data: %s\n\n", body)
	return err
}

// streamToolCall accumulates one tool_use block while its OpenAI-shaped
// deltas stream out incrementally.
type streamToolCall struct {
	openAIIndex int
	id          string
	name        string
	args        strings.Builder
}

// mergeMessageStartUsage folds a native-Anthropic message_start usage object
// into the running total and records the Anthropic accounting convention
// (input_tokens EXCLUSIVE of cache). Only native Anthropic emits message_start;
// the OpenAI-compatible and Gemini translators relay usage on a synthetic
// message_delta with a cache-INCLUSIVE input_tokens (see llm/stream_translate.go
// writeAnthropicStop), so this is the reliable point to distinguish the two.
//
// The convention is marked whenever the event carried a usage OBJECT — even an
// all-zero one — so a stream that reports input_tokens:0 up front and only
// carries cache_read_input_tokens on a later message_delta is still recognized
// as Anthropic. Otherwise mergeUsage would not allocate for the all-zero
// message_start, InputExcludesCache would stay false, and the fully-cached
// prompt would surface as cached_tokens > prompt_tokens (prompt_tokens:0).
func mergeMessageStartUsage(usage **StreamUsage, message map[string]any) {
	if message == nil {
		return
	}
	m := getMap(message, "usage")
	if m == nil {
		return
	}
	mergeUsage(usage, m)
	if *usage == nil {
		*usage = &StreamUsage{}
	}
	(*usage).InputExcludesCache = true
	(*usage).OutputUnfinished = true
}

// mergeUsage folds one Anthropic-shaped usage object into the running
// total, keeping previously seen non-zero fields (input_tokens arrives in
// message_start, output_tokens in message_delta).
func mergeUsage(usage **StreamUsage, m map[string]any) {
	if m == nil {
		return
	}
	in := getInt(m, "input_tokens")
	out := getInt(m, "output_tokens")
	reasoning := getInt(m, "reasoning_tokens")
	priceTierInput := getInt(m, "price_tier_input_tokens")
	cacheRead := getInt(m, "cache_read_input_tokens")
	cacheCreation := getInt(m, "cache_creation_input_tokens")
	// The one-hour count only splits the total above, so it does not by itself
	// make a usage object non-empty. A missing or non-object breakdown reads 0.
	split := getMap(m, "cache_creation")
	cacheCreation1h := getInt(split, "ephemeral_1h_input_tokens")
	cacheCreation5m := getInt(split, "ephemeral_5m_input_tokens")
	serviceTier := getString(m, "service_tier")
	searches := getInt(getMap(m, "server_tool_use"), "web_search_requests")
	if in == 0 && out == 0 && reasoning == 0 && priceTierInput == 0 && cacheRead == 0 && cacheCreation == 0 && serviceTier == "" && searches == 0 {
		return
	}
	if *usage == nil {
		*usage = &StreamUsage{}
	}
	if in > 0 {
		(*usage).InputTokens = in
	}
	if out > 0 {
		(*usage).OutputTokens = out
		(*usage).OutputUnfinished = false
	}
	if reasoning > 0 {
		(*usage).ReasoningTokens = reasoning
	}
	if priceTierInput > 0 {
		(*usage).PriceTierInputTokens = priceTierInput
	}
	if cacheRead > 0 {
		(*usage).CacheReadInputTokens = cacheRead
	}
	if cacheCreation > 0 {
		(*usage).CacheCreationInputTokens = cacheCreation
	}
	if cacheCreation1h > 0 {
		(*usage).CacheCreation1hInputTokens = cacheCreation1h
	}
	if cacheCreation5m > 0 {
		(*usage).CacheCreation5mInputTokens = cacheCreation5m
	}
	if serviceTier != "" {
		(*usage).ServiceTier = serviceTier
	}
	if searches > 0 {
		(*usage).WebSearchRequests = searches
	}
}

// FullPromptTokens returns the OpenAI-style FULL prompt token count, shared by
// the chat-completions and Responses usage builders. Anthropic reports its input
// count EXCLUSIVE of cache (inputExcludesCache), so cache read/creation tokens
// are added back to keep the prompt total a superset of cached_tokens;
// OpenAI-compatible and Gemini upstreams already include the cached subset, so
// their count passes through unchanged.
func FullPromptTokens(inputTokens, cachedTokens, cacheCreationTokens int, inputExcludesCache bool) int {
	prompt := inputTokens
	if inputExcludesCache {
		prompt += cachedTokens + cacheCreationTokens
	}
	// Guarantee cached_tokens stays a subset of prompt_tokens even when
	// inputTokens is a chars/4 estimate that undershoots the reported cache
	// (e.g. a degenerate upstream usage with prompt_tokens:0 but cache_read>0):
	// the cached and cache-written tokens are by definition part of the prompt.
	if floor := cachedTokens + cacheCreationTokens; prompt < floor {
		prompt = floor
	}
	return prompt
}

// chatCompletionUsage builds the OpenAI `usage` object shared by the streaming
// (writeUsageChunk) and non-streaming (WriteChatCompletionResponse) paths. It
// adds the prompt_tokens_details.cached_tokens and
// completion_tokens_details.reasoning_tokens sub-objects only when those counts
// are present, matching OpenAI's documented shape. Keeping a single builder
// ensures both response shapes surface prompt-cache savings identically.
//
// OpenAI semantics require prompt_tokens to be the FULL prompt with
// cached_tokens as a subset. When inputExcludesCache is true the provider
// reported inputTokens EXCLUSIVE of cache (Anthropic), so cache-read and
// cache-write tokens are folded back into prompt_tokens/total_tokens —
// otherwise a cache hit would surface cached_tokens > prompt_tokens and any
// client computing uncached = prompt_tokens - cached_tokens goes negative.
// When false (OpenAI-compatible / Gemini) inputTokens already INCLUDES the
// cached subset, so folding would double-count and is skipped.
func chatCompletionUsage(inputTokens, outputTokens, cachedTokens, cacheCreationTokens, reasoningTokens int, inputExcludesCache bool) map[string]any {
	promptTokens := FullPromptTokens(inputTokens, cachedTokens, cacheCreationTokens, inputExcludesCache)
	body := map[string]any{
		"prompt_tokens":     promptTokens,
		"completion_tokens": outputTokens,
		"total_tokens":      promptTokens + outputTokens,
	}
	if reasoningTokens > 0 {
		body["completion_tokens_details"] = map[string]any{
			"reasoning_tokens": reasoningTokens,
		}
	}
	if cachedTokens > 0 {
		body["prompt_tokens_details"] = map[string]any{
			"cached_tokens": cachedTokens,
		}
	}
	return body
}

// writeUsageChunk writes the stream_options.include_usage final chunk:
// empty choices, populated usage, matching OpenAI's documented shape. It
// returns the usage it wrote.
func writeUsageChunk(w io.Writer, id, model string, created int64, usage *StreamUsage, fields map[string]any) (map[string]any, error) {
	if usage == nil {
		usage = &StreamUsage{}
	}
	usageBody := chatCompletionUsage(usage.InputTokens, usage.OutputTokens, usage.CacheReadInputTokens, usage.CacheCreationInputTokens, usage.ReasoningTokens, usage.InputExcludesCache)
	for key, value := range fields {
		usageBody[key] = value
	}
	chunk := map[string]any{
		"id":      id,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": []map[string]any{},
		"usage":   usageBody,
	}
	if usage.ServiceTier != "" {
		chunk["service_tier"] = usage.ServiceTier
	}
	body, err := json.Marshal(chunk)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write([]byte("data: ")); err != nil {
		return nil, err
	}
	if _, err := w.Write(body); err != nil {
		return nil, err
	}
	_, err = w.Write([]byte("\n\n"))
	return usageBody, err
}

// SplitDoubleNewline is a bufio.Scanner SplitFunc that emits each "\n\n"-terminated block.
func SplitDoubleNewline(data []byte, atEOF bool) (int, []byte, error) {
	for i := 0; i+1 < len(data); i++ {
		if data[i] == '\n' && data[i+1] == '\n' {
			return i + 2, data[:i], nil
		}
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// ParseSSEBlock extracts the last event name and data lines using the relay's
// exact field rules. Callers validating an error report can join the data lines.
func ParseSSEBlock(block []byte) (eventName string, dataLines []string) {
	for _, raw := range strings.Split(string(block), "\n") {
		line := strings.TrimRight(raw, "\r")
		switch {
		case strings.HasPrefix(line, "event: "):
			eventName = line[len("event: "):]
		case strings.HasPrefix(line, "data: "):
			dataLines = append(dataLines, line[len("data: "):])
		}
	}
	return
}

func parseSSEBlock(block []byte) (eventName string, dataJSON map[string]any) {
	eventName, dataLines := ParseSSEBlock(block)
	for _, data := range dataLines {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(data), &parsed); err == nil {
			dataJSON = parsed
		}
	}
	return
}

func getMap(m map[string]any, key string) map[string]any {
	v, ok := m[key]
	if !ok {
		return nil
	}
	out, _ := v.(map[string]any)
	return out
}

func getString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func getInt(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok {
		return 0
	}
	switch value := v.(type) {
	case float64:
		return int(value)
	case int:
		return value
	case json.Number: // a hidden route's lossless reading (losslessObject)
		f, _ := value.Float64()
		return int(f)
	default:
		return 0
	}
}

func mapStopReason(reason string) string {
	switch reason {
	case "end_turn", "stop_sequence":
		return "stop"
	case "max_tokens", "length":
		return "length"
	case types.SyntheticStopReasonContentFilter, "content_filter":
		return "content_filter"
	case "tool_use":
		return "tool_calls"
	default:
		return "stop"
	}
}

func writeChunk(
	w io.Writer,
	id, model string,
	created int64,
	delta map[string]any,
	finishReason string,
) error {
	chunk := map[string]any{
		"id":      id,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   model,
		"choices": []map[string]any{
			{"index": 0, "delta": delta, "finish_reason": orNil(finishReason)},
		},
	}
	body, err := json.Marshal(chunk)
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte("data: ")); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	_, err = w.Write([]byte("\n\n"))
	return err
}

func writeTerminalChunk(w io.Writer, id, model string, created int64, finishReason, trFinishReason string) error {
	chunk := map[string]any{
		"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
		"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": orNil(finishReason)}},
	}
	if trFinishReason != "" {
		chunk["tr_finish_reason"] = trFinishReason
	}
	body, err := json.Marshal(chunk)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "data: %s\n\n", body)
	return err
}

func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// writeSettlementMetadata is dormant unless the caller negotiated async-v1.
// shown is the usage a chat stream's usage chunk gave. A client keeps the last
// usage it reads, so usage here repeats it, under what settlement says.
func writeSettlementMetadata(w io.Writer, control *StreamControl, result StreamResult, shown map[string]any, responses bool) error {
	if control == nil || control.AfterTerminal == nil {
		return nil
	}
	metadata, err := control.AfterTerminal(result)
	if err != nil || len(metadata) == 0 {
		return err
	}
	if usage, ok := metadata["usage"].(map[string]any); ok {
		for key, value := range shown {
			if _, settled := usage[key]; !settled {
				usage[key] = value
			}
		}
	}
	body, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	prefix := ""
	if responses {
		prefix = "event: trusted_router.settlement\n"
	}
	_, err = fmt.Fprintf(w, "%sdata: %s\n\n", prefix, body)
	return err
}
