package llm

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

type upstreamHTTPError struct {
	status int
	body   string
	// requestID is the provider's own request ID header, kept so an operator
	// can quote it to the provider. upstreamerror.RequestID bounds it.
	requestID string
}

func (e *upstreamHTTPError) Error() string {
	return fmt.Sprintf("llm/upstream: http %d: %s", e.status, e.body)
}

func (e *upstreamHTTPError) UpstreamResponse() (int, string) { return e.status, e.body }

func (e *upstreamHTTPError) UpstreamRequestID() string { return e.requestID }

// providerRequestID reads the provider's request ID from a failed response.
// Only the ID is read; no other header is retained.
func providerRequestID(header http.Header) string {
	for _, name := range []string{"X-Request-Id", "Request-Id", "X-Amzn-Requestid"} {
		if value := header.Get(name); value != "" {
			return value
		}
	}
	return ""
}

// HTTPStatusFromError returns the upstream HTTP status code carried by err when
// it originated as a non-2xx upstream response, and ok=false otherwise (e.g.
// transport, timeout, or cancellation errors that never reached an HTTP
// status). Used by the gateway's provider-failover logic to decide which
// failures are worth retrying on the next authorized provider.
func HTTPStatusFromError(err error) (status int, ok bool) {
	var inputLimit *EmbeddingInputLimitError
	if errors.As(err, &inputLimit) {
		return 400, true
	}
	var httpErr interface{ UpstreamResponse() (int, string) }
	if errors.As(err, &httpErr) {
		status, _ := httpErr.UpstreamResponse()
		return status, true
	}
	return 0, false
}

// translateOpenAIStreamToAnthropic reads OpenAI Chat Completions SSE chunks
// and writes native Anthropic SSE events for the existing adapter pipeline.
func translateOpenAIStreamToAnthropic(r io.Reader, w io.Writer) error {
	return translateOpenAIStreamToAnthropicForProvider(r, w, "")
}

// RelayOpenAIStream translates a provider response body without performing any
// network I/O. Gateway integration fixtures use this same production relay
// without granting their local HTTP servers an inference-egress exception.
func RelayOpenAIStream(r io.Reader, w io.Writer, provider string) error {
	return translateOpenAIStreamToAnthropicForProvider(r, w, provider)
}

func translateOpenAIStreamToAnthropicForProvider(r io.Reader, w io.Writer, provider string) error {
	return translateChatStream(r, w, provider, standardChatStream)
}

type chatStreamPolicy uint8

const (
	standardChatStream chatStreamPolicy = iota
	strictChatStream
	mapleToolStream
)

func translateChatStream(r io.Reader, w io.Writer, provider string, policy chatStreamPolicy) error {
	onton := provider == "onton"
	strict := policy != standardChatStream || onton
	attestedConfAI := provider == "confidential-ai"
	var confAIModelSeen bool
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)

	stopReason := "end_turn"
	toolCalls := map[int]*openAIToolCallAccumulator{}
	var toolOrder []int
	var usage *openAIStreamUsage
	serviceTier := ""
	thinkingStarted := false
	sawDone, sawFinish := false, false
	var citations []string
	var searchResults []qtypes.ProviderSearchResult
	var decision map[string]any
	var errorTail string
	var completionID string
	// The empty-choice trailer must be one data line between blank lines, as both
	// providers send it. Nothing else can then belong to its event.
	var sawVisible, sawUsageOnly, sawTrailer, trailerOpen bool
	afterBlank := true
	var finishReason string
	var peak billedUsage // Highest billed counts so far; strict streams only.
	invalid := func() error {
		return &upstreamHTTPError{status: http.StatusBadGateway, body: "Invalid upstream chat completion stream"}
	}
	for scanner.Scan() {
		line := scanner.Text()
		if trailerOpen && line != "" {
			return invalid()
		}
		trailerOpen = false
		startsEvent := afterBlank
		afterBlank = line == ""
		if !strings.HasPrefix(line, "data:") || (!strict && !strings.HasPrefix(line, "data: ")) {
			if line == "" { // Only a blank line ends the SSE event.
				errorTail = ""
			}
			continue
		}
		payload := strings.TrimPrefix(line[len("data:"):], " ")
		if payload == "[DONE]" {
			sawDone = true
			break
		}

		var chunk struct {
			ID            json.RawMessage               `json:"id"`
			Model         json.RawMessage               `json:"model"`
			Error         *json.RawMessage              `json:"error"`
			ServiceTier   string                        `json:"service_tier"`
			Citations     []string                      `json:"citations"`
			SearchResults []qtypes.ProviderSearchResult `json:"search_results"`
			Decision      json.RawMessage               `json:"decision"`
			Choices       []struct {
				Index json.RawMessage `json:"index"`
				Delta struct {
					Error   *json.RawMessage `json:"error"`
					Content json.RawMessage  `json:"content"`
					// Several Chinese OpenAI-compatible providers (Z.AI/Zhipu,
					// Moonshot in some configs) emit chain-of-thought tokens
					// in `reasoning_content` and only fill `content` for the
					// final answer. Keep it on the enclave's internal
					// thinking channel so downstream adapters can stream it as
					// reasoning_content without mixing it into the visible
					// assistant answer.
					ReasoningContent string `json:"reasoning_content"`
					Reasoning        string `json:"reasoning"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Type     string `json:"type"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
			// usage arrives on the final stream_options.include_usage chunk
			// (choices: []) — byok.go requests it from every OpenAI-
			// compatible upstream. Some providers instead attach usage to
			// the last content chunk; both shapes land here.
			Usage *openAIStreamUsage `json:"usage"`
		}
		if err := upstreamerror.CheckLine(payload, &errorTail); err != nil {
			if provider == "tencent" {
				return &upstreamHTTPError{status: http.StatusBadGateway, body: "Tencent TokenHub stream failed"}
			}
			return err
		}
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			if strict {
				return invalid()
			}
			if provider == "privatemode" || provider == "maple" {
				return fmt.Errorf("llm/%s: malformed encrypted response chunk", provider)
			}
			if provider == "tencent" {
				return &upstreamHTTPError{status: http.StatusBadGateway, body: "Tencent TokenHub returned a malformed stream chunk"}
			}
			continue
		}
		if onton {
			// Check every event, including the usage trailer. A different
			// upstream ID is not an alias just because the text looks valid.
			var model string
			if json.Unmarshal(chunk.Model, &model) != nil || model != ontonNative {
				return invalid()
			}
		}
		if attestedConfAI {
			if len(chunk.Model) != 0 {
				var model string
				if json.Unmarshal(chunk.Model, &model) != nil || model != confAINative {
					return invalid()
				}
				confAIModelSeen = true
			}
			// Usage trailers may omit model, but never emit a choice before
			// the response has identified the exact approved upstream.
			if len(chunk.Choices) != 0 && !confAIModelSeen {
				return invalid()
			}
		}
		if strict {
			if len(chunk.ID) != 0 {
				var id string
				if json.Unmarshal(chunk.ID, &id) != nil || id == "" || (completionID != "" && id != completionID) {
					return invalid()
				}
				completionID = id
			}
			// This gateway accepts a single choice; usage-only trailers are
			// valid, but a second choice must never join the first answer.
			if chunk.Error != nil || len(chunk.Choices) > 1 || (len(chunk.Choices) == 1 &&
				((len(chunk.Choices[0].Index) != 0 && string(chunk.Choices[0].Index) != "0") || chunk.Choices[0].Delta.Error != nil)) {
				return invalid()
			}
			if sawTrailer {
				return invalid()
			}
			// After the finish reason nothing may be added to the answer.
			if sawFinish && len(chunk.Choices) == 1 {
				if !startsEvent || sawUsageOnly || (serviceTier != "" && chunk.ServiceTier != "" && standardTier(chunk.ServiceTier) != standardTier(serviceTier)) ||
					!emptyChoiceUsageTrailer(provider, payload, finishReason, chunk.Usage, peak) {
					return invalid()
				}
				sawTrailer, trailerOpen = true, true
			}
			if chunk.Usage != nil {
				sawUsageOnly = sawUsageOnly || (sawFinish && len(chunk.Choices) == 0)
				peak.add(chunk.Usage)
			}
		}
		if provider == "tencent" {
			// TokenHub reports post-200 failures inside SSE before [DONE]. Do
			// not convert them to a successful stop or expose upstream text.
			hasError := chunk.Error != nil
			for _, choice := range chunk.Choices {
				hasError = hasError || choice.Delta.Error != nil
			}
			if hasError {
				return &upstreamHTTPError{status: http.StatusBadGateway, body: "Tencent TokenHub stream failed"}
			}
		}
		if chunk.ServiceTier != "" {
			serviceTier = chunk.ServiceTier
		}
		citations = mergeProviderCitations(citations, chunk.Citations)
		searchResults = mergeProviderSearchResults(searchResults, chunk.SearchResults)
		if provider == "neurometric" && len(chunk.Decision) > 0 && len(chunk.Decision) <= 64*1024 {
			var value map[string]any
			if json.Unmarshal(chunk.Decision, &value) == nil && value != nil {
				decision = value
			}
		}
		if chunk.Usage != nil {
			usage = chunk.Usage
			// Regolo's SSE totals exclude separately reported reasoning, unlike
			// its non-streaming JSON. Normalize each fresh cumulative report once.
			if provider == "regolo" && usage.CompletionTokensDetails != nil {
				usage.CompletionTokens += max(usage.CompletionTokensDetails.ReasoningTokens, 0)
				usage.TotalTokens = max(usage.TotalTokens, usage.PromptTokens+usage.CompletionTokens)
			}
		}
		if usage == nil && serviceTier != "" {
			usage = &openAIStreamUsage{}
		}
		if usage != nil && serviceTier != "" {
			usage.ServiceTier = serviceTier
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		choice := chunk.Choices[0]
		if onton && len(choice.Delta.ToolCalls) != 0 {
			return invalid()
		}
		content, contentReasoning, err := openAIStreamContent(choice.Delta.Content)
		if err != nil {
			return err
		}

		// Parasail and Cerebras use reasoning; other providers use
		// reasoning_content. Prefer the latter if both aliases are populated.
		reasoning := choice.Delta.ReasoningContent
		if reasoning == "" {
			reasoning = choice.Delta.Reasoning
		}
		if reasoning == "" {
			reasoning = contentReasoning
		}
		if reasoning != "" {
			if !thinkingStarted {
				thinkingStarted = true
				if err := writeAnthropicThinkingStart(w, 0); err != nil {
					return err
				}
			}
			if err := writeAnthropicThinkingDelta(w, 0, reasoning); err != nil {
				return err
			}
		}
		if content != "" {
			if strict && !sawVisible {
				sawVisible = strings.TrimSpace(content) != ""
			}
			if err := writeAnthropicTextDelta(w, content); err != nil {
				return err
			}
		}
		for _, delta := range choice.Delta.ToolCalls {
			call := toolCalls[delta.Index]
			if strict && (delta.Index < 0 || (delta.Type != "" && delta.Type != "function") ||
				(call == nil && (delta.ID == "" || delta.Function.Name == "")) ||
				(call != nil && ((delta.ID != "" && delta.ID != call.ID) ||
					(delta.Function.Name != "" && delta.Function.Name != call.Name)))) {
				return invalid()
			}
			if call == nil {
				id := delta.ID
				if id == "" {
					id = fmt.Sprintf("call_%d", delta.Index)
				}
				call = &openAIToolCallAccumulator{ID: id, Name: delta.Function.Name}
				toolCalls[delta.Index] = call
				toolOrder = append(toolOrder, delta.Index)
				if err := writeAnthropicToolStart(w, delta.Index, call.ID, call.Name); err != nil {
					return err
				}
			}
			if call.Name == "" && delta.Function.Name != "" {
				call.Name = delta.Function.Name
			}
			if delta.Function.Arguments != "" {
				call.Arguments += delta.Function.Arguments
				if err := writeAnthropicToolDelta(w, delta.Index, delta.Function.Arguments); err != nil {
					return err
				}
			}
		}
		if choice.FinishReason != nil && *choice.FinishReason != "" {
			if strict {
				switch *choice.FinishReason {
				case "stop", "tool_calls", "length", "content_filter":
				default:
					return invalid()
				}
			}
			sawFinish = true
			finishReason = *choice.FinishReason
			stopReason = mapOpenAIFinishReason(*choice.FinishReason)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("llm/openai-stream: scan: %w", err)
	}
	if strict {
		if !sawDone || !sawFinish || (stopReason == "end_turn" && !sawVisible && len(toolCalls) == 0) ||
			(stopReason == "tool_use" && len(toolCalls) == 0) {
			return invalid()
		}
		if stopReason == "end_turn" || stopReason == "tool_use" {
			for _, call := range toolCalls {
				args := strings.TrimSpace(call.Arguments)
				if !strings.HasPrefix(args, "{") || !json.Valid([]byte(args)) {
					return invalid()
				}
			}
		}
	}
	if onton && (usage == nil || usage.PromptTokens <= 0 || usage.CompletionTokens <= 0 ||
		usage.TotalTokens <= 0 || usage.TotalTokens != usage.PromptTokens+usage.CompletionTokens ||
		usage.cachedTokens() > usage.PromptTokens) {
		return invalid()
	}
	if (provider == "privatemode" || provider == "maple" || attestedConfAI) && (!sawDone || !sawFinish || usage == nil || usage.PromptTokens <= 0 || usage.CompletionTokens < 0) {
		return fmt.Errorf("llm/%s: incomplete encrypted stream or missing billable usage", provider)
	}
	// Maple Ergo and Inkling i02 can finish a named call with "stop".
	// Only upgrade a validated call after authenticated EOF.
	if policy == mapleToolStream && stopReason == "end_turn" && len(toolCalls) > 0 {
		stopReason = "tool_use"
	}
	if provider == "tencent" && (!sawDone || !sawFinish || usage == nil || usage.PromptTokens <= 0 || usage.CompletionTokens < 0) {
		return &upstreamHTTPError{status: http.StatusBadGateway, body: "Tencent TokenHub stream is incomplete or missing billable usage"}
	}

	for _, index := range toolOrder {
		if err := writeAnthropicToolStop(w, index); err != nil {
			return err
		}
	}
	return writeAnthropicStop(w, stopReason, usage, citations, searchResults, decision)
}

// maxStreamTokens is far above any context window, and safe to add.
const maxStreamTokens = 1 << 30

// billedUsage holds the highest counts that a stream has reported so far.
type billedUsage struct {
	input, output, total, cached, uncached int
	// unclear: a report had impossible counts, or orchestration counts that the
	// providers below never send. No trailer can be compared with it safely.
	unclear bool
}

func (b *billedUsage) add(usage *openAIStreamUsage) {
	cached, reasoning := usage.baseCachedTokens(), 0
	counts := []int{usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens, usage.CachedTokensTop, usage.PromptCacheHitTokens}
	if d := usage.PromptTokensDetails; d != nil {
		counts = append(counts, d.CachedTokens)
		b.unclear = b.unclear || d.OrchestrationInputTokens != 0 || d.OrchestrationInputCachedTokens != 0
	}
	if d := usage.CompletionTokensDetails; d != nil {
		reasoning = d.ReasoningTokens
		counts = append(counts, reasoning)
		b.unclear = b.unclear || d.OrchestrationOutputTokens != 0
	}
	for _, count := range counts {
		b.unclear = b.unclear || count < 0 || count > maxStreamTokens
	}
	// A missing total is zero. Any other must cover the counts beside it.
	b.unclear = b.unclear || cached > usage.PromptTokens ||
		(usage.TotalTokens != 0 && usage.TotalTokens < usage.PromptTokens+max(usage.CompletionTokens, reasoning))
	if b.unclear {
		return
	}
	b.input = max(b.input, usage.PromptTokens)
	b.cached = max(b.cached, cached)
	b.total = max(b.total, usage.TotalTokens)
	if usage.PromptTokens == 0 { // A partial report; its total may include input.
		b.output = max(b.output, usage.CompletionTokens, reasoning)
		return
	}
	output := max(usage.outputTokens(), reasoning)
	b.output = max(b.output, output)
	// Cloudflare first reports the input alone, before it knows the cache hits.
	// Once a report has both counts, a later one may not discount more input.
	if output > 0 {
		b.uncached = max(b.uncached, usage.PromptTokens-cached)
	}
}

func standardTier(tier string) string {
	tier = strings.ToLower(strings.TrimSpace(tier))
	if tier == "standard" {
		return "default"
	}
	return tier
}

// emptyChoiceUsageTrailer reports whether payload is the final usage chunk that
// Cloudflare Workers AI and Neurometric send with one empty choice instead of
// no choice. Keys must be unique and any field that is not listed must be null
// (or a zero token detail), so nothing is dropped silently. The counters must
// agree with each other and may not lower what earlier chunks would have billed.
func emptyChoiceUsageTrailer(provider, payload, finishReason string, usage *openAIStreamUsage, peak billedUsage) bool {
	// A bare CR also ends an SSE line, so it could hide the rest of the payload.
	if usage == nil || strings.Contains(payload, "\r") ||
		(provider != "cloudflare-workers-ai" && provider != "neurometric") {
		return false
	}
	var top, choice, delta, counts, input, output map[string]json.RawMessage
	var choices []map[string]json.RawMessage
	if !plainUniqueKeys(json.NewDecoder(strings.NewReader(payload))) || json.Unmarshal([]byte(payload), &top) != nil ||
		json.Unmarshal(top["choices"], &choices) != nil || len(choices) != 1 {
		return false
	}
	choice = choices[0]
	if json.Unmarshal(choice["delta"], &delta) != nil || json.Unmarshal(top["usage"], &counts) != nil ||
		(counts["prompt_tokens_details"] != nil && json.Unmarshal(counts["prompt_tokens_details"], &input) != nil) ||
		(counts["completion_tokens_details"] != nil && json.Unmarshal(counts["completion_tokens_details"], &output) != nil) {
		return false
	}
	for _, required := range []string{"prompt_tokens", "completion_tokens", "total_tokens"} {
		if value := counts[required]; len(value) == 0 || string(value) == "null" {
			return false
		}
	}
	for _, details := range []map[string]json.RawMessage{input, output} {
		maps.DeleteFunc(details, func(_ string, value json.RawMessage) bool { return string(value) == "0" })
	}
	if !nullExcept(top, "p", "id", "object", "created", "model", "system_fingerprint", "service_tier", "choices", "usage") ||
		!nullExcept(choice, "index", "delta") || !nullExcept(delta) ||
		!nullExcept(counts, "prompt_tokens", "completion_tokens", "total_tokens", "prompt_tokens_details", "completion_tokens_details", "neurons") ||
		!nullExcept(input, "cached_tokens", "created_cache_tokens") || !nullExcept(output, "reasoning_tokens") {
		return false
	}
	// Neurons are Cloudflare's own billing unit. Settlement reads neither them
	// nor created_cache_tokens, on this or any other stream.
	var neurons float64
	var created int
	if (counts["neurons"] != nil && json.Unmarshal(counts["neurons"], &neurons) != nil) || neurons < 0 ||
		(input["created_cache_tokens"] != nil && json.Unmarshal(input["created_cache_tokens"], &created) != nil) ||
		created < 0 || created > usage.PromptTokens {
		return false
	}
	cached, reasoning := 0, 0
	if usage.PromptTokensDetails != nil {
		cached = usage.PromptTokensDetails.CachedTokens
	}
	if usage.CompletionTokensDetails != nil {
		reasoning = usage.CompletionTokensDetails.ReasoningTokens
	}
	// Only a filtered answer can finish without any output.
	return !peak.unclear && usage.PromptTokens > 0 && usage.PromptTokens <= maxStreamTokens &&
		usage.CompletionTokens >= 0 && usage.CompletionTokens <= maxStreamTokens &&
		(usage.CompletionTokens > 0 || finishReason == "content_filter") &&
		usage.TotalTokens == usage.PromptTokens+usage.CompletionTokens &&
		cached >= 0 && cached <= usage.PromptTokens-created && reasoning >= 0 && reasoning <= usage.CompletionTokens &&
		usage.PromptTokens >= peak.input && usage.CompletionTokens >= peak.output && cached >= peak.cached &&
		usage.TotalTokens >= peak.total &&
		usage.PromptTokens-cached >= peak.uncached
}

func nullExcept(fields map[string]json.RawMessage, allowed ...string) bool {
	for name, value := range fields {
		if string(value) != "null" && !slices.Contains(allowed, name) {
			return false
		}
	}
	return true
}

// plainUniqueKeys reads one JSON value and reports whether every object key in
// it is lower-case ASCII and used once. Go matches struct fields without regard
// to case and keeps parts of repeated objects, so other keys could change what
// the typed decoder saw.
func plainUniqueKeys(decoder *json.Decoder) bool {
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	open, nested := token.(json.Delim)
	if !nested {
		return true
	}
	seen := map[string]bool{}
	for decoder.More() {
		if open == '{' {
			token, err := decoder.Token()
			key, ok := token.(string)
			if err != nil || !ok || seen[key] || strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
				return false
			}
			seen[key] = true
		}
		if !plainUniqueKeys(decoder) {
			return false
		}
	}
	_, err = decoder.Token()
	return err == nil
}

// Mistral uses thinking blocks; Databricks uses reasoning/summary blocks.
// Preserve both without mixing reasoning into the visible answer or losing
// the chunk's finish reason, usage, and tool calls.
func openAIStreamContent(raw json.RawMessage) (string, string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", "", nil
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text, "", nil
	}
	type textBlock struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	var blocks []struct {
		Type     string      `json:"type"`
		Text     string      `json:"text"`
		Thinking []textBlock `json:"thinking"`
		Summary  []textBlock `json:"summary"`
	}
	invalid := errors.New("llm/openai-stream: unsupported content block format")
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return "", "", invalid
	}
	var visible, reasoning strings.Builder
	for _, block := range blocks {
		switch block.Type {
		case "text":
			visible.WriteString(block.Text)
		case "thinking":
			for _, inner := range block.Thinking {
				if inner.Type != "text" {
					return "", "", invalid
				}
				reasoning.WriteString(inner.Text)
			}
		case "reasoning":
			for _, inner := range block.Summary {
				if inner.Type != "summary_text" {
					return "", "", invalid
				}
				reasoning.WriteString(inner.Text)
			}
		default:
			return "", "", invalid
		}
	}
	return visible.String(), reasoning.String(), nil
}

type openAIToolCallAccumulator struct {
	ID        string
	Name      string
	Arguments string
}

// openAIStreamUsage is the OpenAI chat-completions stream usage object.
// Also constructed by the Gemini path from usageMetadata.
type openAIStreamUsage struct {
	PromptTokens            int                       `json:"prompt_tokens"`
	CompletionTokens        int                       `json:"completion_tokens"`
	TotalTokens             int                       `json:"total_tokens"`
	CompletionTokensDetails *openAIStreamUsageDetails `json:"completion_tokens_details"`
	PromptTokensDetails     *openAIPromptTokenDetails `json:"prompt_tokens_details"`
	// Non-standard prompt-cache fields some OpenAI-compatible providers use
	// INSTEAD of prompt_tokens_details.cached_tokens (verified 2026-06-20):
	//   Moonshot/Kimi (kimi-k2.* automatic prefix cache) -> top-level usage.cached_tokens
	//   DeepSeek ("context caching on disk", on by default) -> usage.prompt_cache_hit_tokens
	// Without these, those providers' cache hits are silently dropped because
	// the gateway only read the OpenAI-standard nested field.
	CachedTokensTop      int    `json:"cached_tokens"`
	PromptCacheHitTokens int    `json:"prompt_cache_hit_tokens"`
	ServiceTier          string `json:"-"`
}

// baseCachedTokens normalizes the non-orchestration cache field. The OpenAI-
// standard nested placement wins; then Moonshot/Kimi's top-level field; then
// DeepSeek's prompt_cache_hit_tokens.
func (u *openAIStreamUsage) baseCachedTokens() int {
	if u == nil {
		return 0
	}
	if u.PromptTokensDetails != nil && u.PromptTokensDetails.CachedTokens > 0 {
		return u.PromptTokensDetails.CachedTokens
	}
	if u.CachedTokensTop > 0 {
		return u.CachedTokensTop
	}
	if u.PromptCacheHitTokens > 0 {
		return u.PromptCacheHitTokens
	}
	return 0
}

// cachedTokens returns every provider-reported prompt-cache hit. Cached counts
// are subsets of input; inputTokens conservatively expands malformed parent
// counters so settlement never treats an impossible cache detail as a discount
// on tokens that were never counted.
func (u *openAIStreamUsage) cachedTokens() int {
	if u == nil {
		return 0
	}
	cached := u.baseCachedTokens()
	if u.PromptTokensDetails != nil && u.PromptTokensDetails.OrchestrationInputCachedTokens > 0 {
		cached += u.PromptTokensDetails.OrchestrationInputCachedTokens
	}
	if input := u.inputTokens(); cached > input {
		return input
	}
	return cached
}

// inputTokens includes provider-side orchestration input. Sakana's Fugu
// routes report the user input sent to the first model in prompt_tokens and
// the panel/router work in prompt_tokens_details.orchestration_input_tokens;
// both are billable.
func (u *openAIStreamUsage) inputTokens() int {
	if u == nil {
		return 0
	}
	input := u.PromptTokens
	if cached := u.baseCachedTokens(); cached > input {
		input = cached
	}
	if u.PromptTokensDetails != nil {
		orchestrationInput := max(u.PromptTokensDetails.OrchestrationInputTokens, 0)
		if cached := u.PromptTokensDetails.OrchestrationInputCachedTokens; cached > orchestrationInput {
			orchestrationInput = cached
		}
		input += orchestrationInput
	}
	return input
}

// priceTierInputTokens preserves the provider's original prompt count when
// the request also incurred separately billable orchestration work. Sakana
// selects Fugu's long-context tier from this count, not from the additive
// orchestration tokens included by inputTokens.
func (u *openAIStreamUsage) priceTierInputTokens() int {
	if u == nil || u.PromptTokensDetails == nil {
		return 0
	}
	if u.PromptTokensDetails.OrchestrationInputTokens <= 0 &&
		u.PromptTokensDetails.OrchestrationInputCachedTokens <= 0 {
		return 0
	}
	return max(u.PromptTokens, u.baseCachedTokens())
}

// outputTokens returns every provider-reported non-input token. Most OpenAI-
// compatible providers include reasoning inside completion_tokens. Google AI
// Studio currently reports visible tokens in completion_tokens while including
// hidden thinking only in total_tokens. Prefer the larger coherent total so
// settlement cannot silently underbill those tokens.
func (u *openAIStreamUsage) outputTokens() int {
	if u == nil {
		return 0
	}
	output := u.CompletionTokens
	if u.CompletionTokensDetails != nil && u.CompletionTokensDetails.OrchestrationOutputTokens > 0 {
		output += u.CompletionTokensDetails.OrchestrationOutputTokens
	}
	// OpenAI-compatible providers disagree on whether total_tokens includes
	// provider-side orchestration. Subtract every known input token so either
	// convention can only contribute an otherwise-unclassified output residual.
	if fromTotal := u.TotalTokens - u.inputTokens(); fromTotal > output {
		output = fromTotal
	}
	return output
}

func (u *openAIStreamUsage) reasoningTokens() int {
	if u == nil {
		return 0
	}
	if u.CompletionTokensDetails != nil && u.CompletionTokensDetails.ReasoningTokens > 0 {
		return u.CompletionTokensDetails.ReasoningTokens
	}
	// When an upstream omits reasoning_tokens, only output beyond all explicitly
	// classified visible and orchestration output can represent hidden work.
	classified := u.CompletionTokens
	if u.CompletionTokensDetails != nil {
		classified += max(u.CompletionTokensDetails.OrchestrationOutputTokens, 0)
	}
	if residual := u.outputTokens() - classified; residual > 0 {
		return residual
	}
	return 0
}

type openAIStreamUsageDetails struct {
	ReasoningTokens           int `json:"reasoning_tokens"`
	OrchestrationOutputTokens int `json:"orchestration_output_tokens"`
}

type openAIPromptTokenDetails struct {
	CachedTokens                   int `json:"cached_tokens"`
	OrchestrationInputTokens       int `json:"orchestration_input_tokens"`
	OrchestrationInputCachedTokens int `json:"orchestration_input_cached_tokens"`
}

func writeAnthropicTextDelta(w io.Writer, text string) error {
	payload := map[string]any{
		"type":  "content_block_delta",
		"index": 0,
		"delta": map[string]any{"type": "text_delta", "text": text},
	}
	body, _ := json.Marshal(payload)
	_, err := fmt.Fprintf(w, "event: content_block_delta\ndata: %s\n\n", body)
	return err
}

func writeAnthropicThinkingStart(w io.Writer, index int) error {
	payload := map[string]any{
		"type":  "content_block_start",
		"index": index,
		"content_block": map[string]any{
			"type":     "thinking",
			"thinking": "",
		},
	}
	body, _ := json.Marshal(payload)
	_, err := fmt.Fprintf(w, "event: content_block_start\ndata: %s\n\n", body)
	return err
}

func writeAnthropicThinkingDelta(w io.Writer, index int, text string) error {
	payload := map[string]any{
		"type":  "content_block_delta",
		"index": index,
		"delta": map[string]any{
			"type":     "thinking_delta",
			"thinking": text,
		},
	}
	body, _ := json.Marshal(payload)
	_, err := fmt.Fprintf(w, "event: content_block_delta\ndata: %s\n\n", body)
	return err
}

func writeAnthropicToolStart(w io.Writer, index int, id string, name string) error {
	payload := map[string]any{
		"type":  "content_block_start",
		"index": index,
		"content_block": map[string]any{
			"type":  "tool_use",
			"id":    id,
			"name":  name,
			"input": map[string]any{},
		},
	}
	body, _ := json.Marshal(payload)
	_, err := fmt.Fprintf(w, "event: content_block_start\ndata: %s\n\n", body)
	return err
}

func writeAnthropicToolDelta(w io.Writer, index int, partialJSON string) error {
	payload := map[string]any{
		"type":  "content_block_delta",
		"index": index,
		"delta": map[string]any{
			"type":         "input_json_delta",
			"partial_json": partialJSON,
		},
	}
	body, _ := json.Marshal(payload)
	_, err := fmt.Fprintf(w, "event: content_block_delta\ndata: %s\n\n", body)
	return err
}

func writeAnthropicToolStop(w io.Writer, index int) error {
	payload := map[string]any{
		"type":  "content_block_stop",
		"index": index,
	}
	body, _ := json.Marshal(payload)
	_, err := fmt.Fprintf(w, "event: content_block_stop\ndata: %s\n\n", body)
	return err
}

func writeAnthropicStop(
	w io.Writer,
	stopReason string,
	usage *openAIStreamUsage,
	citations []string,
	searchResults []qtypes.ProviderSearchResult,
	decision map[string]any,
) error {
	mDelta := map[string]any{
		"type":  "message_delta",
		"delta": map[string]any{"stop_reason": stopReason},
	}
	if len(citations) > 0 {
		mDelta["trustedrouter_citations"] = citations
	}
	if len(searchResults) > 0 {
		mDelta["trustedrouter_search_results"] = searchResults
	}
	if decision != nil {
		mDelta["trustedrouter_decision"] = decision
	}
	if usage != nil {
		// Relay the upstream-reported usage on the synthetic message_delta.
		// Native Anthropic splits input (message_start) from output
		// (message_delta) but this event is OUR internal contract with
		// adapter.TransformStreamCapture/CollectAnthropicText, which read
		// whichever keys are present.
		usageBody := map[string]any{
			"input_tokens":  usage.inputTokens(),
			"output_tokens": usage.outputTokens(),
		}
		if tierInput := usage.priceTierInputTokens(); tierInput > 0 {
			usageBody["price_tier_input_tokens"] = tierInput
		}
		if reasoningTokens := usage.reasoningTokens(); reasoningTokens > 0 {
			usageBody["reasoning_tokens"] = reasoningTokens
		}
		if cached := usage.cachedTokens(); cached > 0 {
			usageBody["cache_read_input_tokens"] = cached
		}
		if usage.ServiceTier != "" {
			usageBody["service_tier"] = usage.ServiceTier
		}
		mDelta["usage"] = usageBody
	}
	body, _ := json.Marshal(mDelta)
	if _, err := fmt.Fprintf(w, "event: message_delta\ndata: %s\n\n", body); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	return err
}

func mergeProviderCitations(existing, incoming []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, values := range [][]string{existing, incoming} {
		for _, raw := range values {
			clean := safeProviderCitationURL(raw)
			if clean == "" {
				continue
			}
			if _, duplicate := seen[clean]; duplicate {
				continue
			}
			seen[clean] = struct{}{}
			out = append(out, clean)
			if len(out) >= 50 {
				return out
			}
		}
	}
	return out
}

func mergeProviderSearchResults(existing, incoming []qtypes.ProviderSearchResult) []qtypes.ProviderSearchResult {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]qtypes.ProviderSearchResult, 0, len(existing)+len(incoming))
	for _, values := range [][]qtypes.ProviderSearchResult{existing, incoming} {
		for _, result := range values {
			result.URL = safeProviderCitationURL(result.URL)
			if result.URL == "" {
				continue
			}
			if _, duplicate := seen[result.URL]; duplicate {
				continue
			}
			seen[result.URL] = struct{}{}
			result.Title = truncateProviderMetadata(result.Title, 512)
			result.Date = truncateProviderMetadata(result.Date, 128)
			result.LastUpdated = truncateProviderMetadata(result.LastUpdated, 128)
			result.Snippet = truncateProviderMetadata(result.Snippet, 8192)
			result.Source = truncateProviderMetadata(result.Source, 64)
			out = append(out, result)
			if len(out) >= 50 {
				return out
			}
		}
	}
	return out
}

func safeProviderCitationURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	parsed.User = nil
	return truncateProviderMetadata(parsed.String(), 4096)
}

func truncateProviderMetadata(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

func mapOpenAIFinishReason(reason string) string {
	switch reason {
	case "stop":
		return "end_turn"
	case "length":
		return "max_tokens"
	case "tool_calls":
		return "tool_use"
	case "content_filter":
		return qtypes.SyntheticStopReasonContentFilter
	default:
		return "end_turn"
	}
}
