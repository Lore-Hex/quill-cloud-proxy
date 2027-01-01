package llm

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

type upstreamHTTPError struct {
	status int
	body   string
	// requestID is the provider's own request ID header, kept so an operator
	// can quote it to the provider. upstreamerror.RequestID bounds it.
	requestID string
	// local marks a fixed message this gateway wrote before dispatch. It holds
	// no provider text, so hidden routes may show it to the caller.
	local bool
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

// RelayOwnChatStream is RelayOpenAIStream for a chat stream that this gateway has
// written itself, for an answer made of several model calls. One delta there can
// be a whole answer, so a line may be as long as a block of the encoders behind it.
func RelayOwnChatStream(r io.Reader, w io.Writer) error {
	return translateChatStreamWithLines(r, w, "", standardChatStream, "", adapter.MaxSSEBlockBytes)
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

const relicNative = "relic-y2k-20b-chat"

func translateChatStream(r io.Reader, w io.Writer, provider string, policy chatStreamPolicy) error {
	return translateChatStreamForModel(r, w, provider, policy, "")
}

func translateChatStreamForModel(r io.Reader, w io.Writer, provider string, policy chatStreamPolicy, native string) error {
	return translateChatStreamWithLines(r, w, provider, policy, native, 1<<20)
}

func translateChatStreamWithLines(r io.Reader, w io.Writer, provider string, policy chatStreamPolicy, native string, maxLineBytes int) error {
	invalid := func() error {
		return &upstreamHTTPError{status: http.StatusBadGateway, body: "Invalid upstream chat completion stream"}
	}
	// A mixed rollout must never accept a different dated model, even
	// when both revisions have independently approved transports.
	if provider == "confidential-ai" && (policy != strictChatStream || confAIModelFor(native) == "") {
		return errConfAI
	}
	normalized := normalizeDirectProvider(provider)
	riverBase := normalized == "river" && native == riverBaseNative
	var expectedModel string
	switch provider {
	case "onton":
		expectedModel = ontonNative
	case "general-reasoning":
		// The serving checkpoint is returned on every chunk, including usage.
		expectedModel = relicNative + "/lc7chat-s3r400-step425"
	}
	edition := openEditionProvider(normalized)
	if edition {
		if !managedTextID(normalized, native) {
			return invalid()
		}
		expectedModel = native
		if normalized == "lebrel" {
			_, expectedModel = lebrelReceipt(native)
			if expectedModel == "" {
				return invalid()
			}
		}
	} else if normalized == "river" {
		if !riverChatID(native) {
			return invalid()
		}
		expectedModel = native
	} else if normalized == "subquadratic" {
		if !subquadraticChatID(native) {
			return invalid()
		}
		expectedModel = native
	}
	strict := policy != standardChatStream || expectedModel != ""
	attestedConfAI := provider == "confidential-ai"
	subq := normalized == "subquadratic"
	var confAIModelSeen bool
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)

	stopReason := "end_turn"
	toolCalls := map[int]*openAIToolCallAccumulator{}
	var toolOrder []int
	studio := isGoogleGeminiProvider(provider)
	var studioIndexes studioToolIndexes
	firstCall := "" // its signature or ID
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
	var sawText bool
	var finishReason string
	var earlier usageHistory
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
			OU struct {
				Estimated bool `json:"usage_estimated"`
			} `json:"ou"`
			UsageEstimated bool                          `json:"usage_estimated"`
			ID             json.RawMessage               `json:"id"`
			Model          json.RawMessage               `json:"model"`
			Error          *json.RawMessage              `json:"error"`
			ServiceTier    string                        `json:"service_tier"`
			Citations      []string                      `json:"citations"`
			SearchResults  []qtypes.ProviderSearchResult `json:"search_results"`
			Decision       json.RawMessage               `json:"decision"`
			Choices        []struct {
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
						// Raw, because only Google's shape is known.
						ExtraContent json.RawMessage `json:"extra_content"`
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
			if subq {
				return subquadraticSanitizedStreamError(err)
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
		if riverBase {
			text, ok := riverBaseEvent(payload, sawFinish, sawUsageOnly)
			if !ok {
				return invalid()
			}
			if text != nil {
				chunk.Choices[0].Delta.Content = text
			}
		}
		if expectedModel != "" {
			// Check every event, including the usage trailer. A different
			// upstream ID is not an alias just because the text looks valid.
			var model string
			if edition && (chunk.UsageEstimated || chunk.OU.Estimated || (chunk.Usage != nil && chunk.Usage.Estimated)) {
				return invalid()
			}
			// Some direct editions omit the model on their usage-only trailer.
			// Never allow that exception on an answer or a conflicting ID.
			meterOnly := edition && sawFinish && len(chunk.Model) == 0 && len(chunk.Choices) == 0 && chunk.Usage != nil
			if !meterOnly && (json.Unmarshal(chunk.Model, &model) != nil || model != expectedModel) {
				return invalid()
			}
			// Only chat text and metering are part of the preview contract.
			chunk.Citations, chunk.SearchResults, chunk.ServiceTier = nil, nil, ""
			if chunk.Usage != nil {
				chunk.Usage.ServiceTier = ""
			}
		}
		if attestedConfAI {
			if len(chunk.Model) != 0 {
				var model string
				if json.Unmarshal(chunk.Model, &model) != nil || model != native {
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
				noOutput := finishReason == "content_filter" && !sawText && !thinkingStarted && len(toolCalls) == 0
				if !sendsEmptyChoiceTrailer(provider) || !startsEvent || sawUsageOnly || (serviceTier != "" && chunk.ServiceTier != "" && standardTier(chunk.ServiceTier) != standardTier(serviceTier)) ||
					!emptyChoiceUsageTrailer(payload, noOutput, earlier) {
					return invalid()
				}
				sawTrailer, trailerOpen = true, true
			}
			sawUsageOnly = sawUsageOnly || (sawFinish && len(chunk.Choices) == 0 && chunk.Usage != nil)
			if sendsEmptyChoiceTrailer(provider) {
				earlier.add(payload)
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
		if managedTextProvider(provider) && expectedModel != "" && len(choice.Delta.ToolCalls) != 0 {
			return invalid()
		}
		content, contentReasoning, err := openAIStreamContent(choice.Delta.Content)
		if err != nil {
			return err
		}

		// SubQ Savant returns an encrypted opaque string in delta.reasoning
		// (e.g. "rt1...."). Never surface it as readable reasoning text or
		// content; reasoning_tokens are still metered from usage.
		var reasoning string
		if !subq {
			// Parasail and Cerebras use reasoning; other providers use
			// reasoning_content. Prefer the latter if both aliases are populated.
			reasoning = choice.Delta.ReasoningContent
			if reasoning == "" {
				reasoning = choice.Delta.Reasoning
			}
			if reasoning == "" {
				reasoning = contentReasoning
			}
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
			sawText = true
			if strict && !sawVisible {
				sawVisible = strings.TrimSpace(content) != ""
			}
			if err := writeAnthropicTextDelta(w, content); err != nil {
				return err
			}
		}
		for _, delta := range choice.Delta.ToolCalls {
			if studio {
				var finished int
				delta.Index, finished = studioIndexes.resolve(delta.Index, delta.ID, delta.Function.Name)
				if finished >= 0 {
					// A Messages client expects a block to end before the next.
					toolOrder = slices.DeleteFunc(toolOrder, func(index int) bool { return index == finished })
					if err := writeAnthropicToolStop(w, finished); err != nil {
						return err
					}
				}
			}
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
				if studio {
					signature := studioSignature(delta.ExtraContent)
					if len(toolCalls) == 0 {
						firstCall = cmp.Or(signature, delta.ID)
					} else if delta.ID == "" {
						id = geminiUnsignedCallID(delta.Index, firstCall)
					}
					if signature != "" {
						id += geminiStudioSignatureDelimiter + signature
					}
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
				// Only strict mode reads the arguments back, to check that they
				// are complete JSON. A Builder, because += copies everything
				// received so far for every fragment.
				if strict {
					call.Arguments.WriteString(delta.Function.Arguments)
				}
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
		if riverBase && (!sawUsageOnly || !sawVisible) {
			return invalid()
		}
		if !sawDone || !sawFinish || (stopReason == "end_turn" && !sawVisible && len(toolCalls) == 0) ||
			(stopReason == "tool_use" && len(toolCalls) == 0) {
			return invalid()
		}
		if stopReason == "end_turn" || stopReason == "tool_use" {
			for _, call := range toolCalls {
				args := strings.TrimSpace(call.Arguments.String())
				if !strings.HasPrefix(args, "{") || !json.Valid([]byte(args)) {
					return invalid()
				}
			}
		}
	}
	if expectedModel != "" && (usage == nil || usage.PromptTokens <= 0 || usage.CompletionTokens <= 0 ||
		usage.TotalTokens <= 0 || usage.TotalTokens != usage.PromptTokens+usage.CompletionTokens ||
		usage.cachedTokens() > usage.PromptTokens) {
		return invalid()
	}
	if (provider == "privatemode" || provider == "maple" || attestedConfAI) && (!sawDone || !sawFinish || usage == nil || usage.PromptTokens <= 0 || usage.CompletionTokens < 0) {
		return fmt.Errorf("llm/%s: incomplete encrypted stream or missing billable usage", provider)
	}
	// A Maple worker can finish a named call with "stop".
	// Only upgrade a validated call after authenticated EOF.
	// AI Studio finishes every call that way. Nothing else counts there: not a
	// stream that was cut off, nor a reason that we don't know.
	if (policy == mapleToolStream || (studio && finishReason == "stop")) && stopReason == "end_turn" && len(toolCalls) > 0 {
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

// usageHistory holds the highest counts that a stream from one of the providers
// with an empty-choice trailer has reported so far.
type usageHistory struct {
	input, output, reasoning, cached, uncached int
	// unclear: a chunk was ambiguous or a report did not add up, so no trailer
	// can be compared with it safely.
	unclear bool
}

func sendsEmptyChoiceTrailer(provider string) bool {
	return provider == "cloudflare-workers-ai" || provider == "neurometric"
}

func (h *usageHistory) add(payload string) {
	var top map[string]json.RawMessage
	if !plainUniqueKeys(json.NewDecoder(strings.NewReader(payload))) || json.Unmarshal([]byte(payload), &top) != nil {
		h.unclear = true
		return
	}
	if raw := top["usage"]; len(raw) == 0 || string(raw) == "null" {
		return
	}
	report, ok := parseStrictUsage(top["usage"])
	if !ok {
		h.unclear = true
		return
	}
	h.input = max(h.input, report.prompt)
	h.output = max(h.output, report.completion)
	h.reasoning = max(h.reasoning, report.reasoning)
	h.cached = max(h.cached, report.cached)
	h.uncached = max(h.uncached, report.created) // Written to the cache, so not read from it.
	// Cloudflare first reports the input alone with zero hits, before it knows
	// them. After any output or hits, a later report may not discount more input.
	if report.completion > 0 || report.cached > 0 {
		h.uncached = max(h.uncached, report.prompt-report.cached)
	}
}

type strictUsage struct{ prompt, completion, reasoning, cached, created int }

// parseStrictUsage reads a usage object whose keys are already known to be
// unique. Every field that is not read here must be null (or a zero token
// detail), and the counts must agree with each other.
func parseStrictUsage(raw json.RawMessage) (strictUsage, bool) {
	var counts, input, output map[string]json.RawMessage
	if json.Unmarshal(raw, &counts) != nil ||
		(counts["prompt_tokens_details"] != nil && json.Unmarshal(counts["prompt_tokens_details"], &input) != nil) ||
		(counts["completion_tokens_details"] != nil && json.Unmarshal(counts["completion_tokens_details"], &output) != nil) {
		return strictUsage{}, false
	}
	ok := true
	count := func(fields map[string]json.RawMessage, name string, required bool) int {
		value := fields[name]
		if len(value) == 0 || string(value) == "null" {
			ok = ok && !required
			return 0
		}
		var n int
		// The limit is far above any context window, and safe to add.
		if json.Unmarshal(value, &n) != nil || n < 0 || n > 1<<30 {
			ok = false
			return 0
		}
		return n
	}
	prompt, completion := count(counts, "prompt_tokens", true), count(counts, "completion_tokens", true)
	total := count(counts, "total_tokens", true)
	cached, created := count(input, "cached_tokens", false), count(input, "created_cache_tokens", false)
	reasoning := count(output, "reasoning_tokens", false)
	// Neurons are Cloudflare's own billing unit. Settlement reads neither them
	// nor created_cache_tokens, on this or any other stream.
	var neurons float64
	if counts["neurons"] != nil && json.Unmarshal(counts["neurons"], &neurons) != nil {
		return strictUsage{}, false
	}
	for _, details := range []map[string]json.RawMessage{input, output} {
		maps.DeleteFunc(details, func(_ string, value json.RawMessage) bool { return string(value) == "0" })
	}
	return strictUsage{prompt, completion, reasoning, cached, created}, ok && neurons >= 0 &&
		total == prompt+completion && cached+created <= prompt && reasoning <= completion &&
		nullExcept(counts, "prompt_tokens", "completion_tokens", "total_tokens", "prompt_tokens_details", "completion_tokens_details", "neurons") &&
		nullExcept(input, "cached_tokens", "created_cache_tokens") && nullExcept(output, "reasoning_tokens")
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
// no choice. Any field that is not listed must be null, so nothing is dropped
// silently, and the counts may not lower what earlier chunks would have billed.
// Output may be zero only if the stream had none.
func emptyChoiceUsageTrailer(payload string, noOutput bool, earlier usageHistory) bool {
	// A bare CR also ends an SSE line, so it could hide the rest of the payload.
	if earlier.unclear || strings.Contains(payload, "\r") || !plainUniqueKeys(json.NewDecoder(strings.NewReader(payload))) {
		return false
	}
	var top, delta map[string]json.RawMessage
	var choices []map[string]json.RawMessage
	if json.Unmarshal([]byte(payload), &top) != nil || json.Unmarshal(top["choices"], &choices) != nil ||
		len(choices) != 1 || json.Unmarshal(choices[0]["delta"], &delta) != nil ||
		!nullExcept(top, "p", "id", "object", "created", "model", "system_fingerprint", "service_tier", "choices", "usage") ||
		!nullExcept(choices[0], "index", "delta") || !nullExcept(delta) {
		return false
	}
	usage, ok := parseStrictUsage(top["usage"])
	return ok && usage.prompt > 0 && (usage.completion > 0 || noOutput) &&
		usage.prompt >= earlier.input && usage.completion >= earlier.output && usage.reasoning >= earlier.reasoning &&
		usage.cached >= earlier.cached && usage.prompt-usage.cached >= earlier.uncached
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
	Arguments strings.Builder
}

// openAIStreamUsage is the OpenAI chat-completions stream usage object.
// Also constructed by the Gemini path from usageMetadata.
type openAIStreamUsage struct {
	Estimated               bool                      `json:"usage_estimated,omitempty"`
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
	return writeTextDelta(w, text, 0)
}

func writeTextDelta(w io.Writer, text string, localTokens int) error {
	delta := map[string]any{"type": "text_delta", "text": text}
	if localTokens > 0 {
		delta["local_output_tokens"] = localTokens
	}
	payload := map[string]any{
		"type":  "content_block_delta",
		"index": 0,
		"delta": delta,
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
	address := strings.TrimSpace(parsed.String())
	return address[:min(len(address), 4096)] // to the byte: sources are told apart by it
}

func truncateProviderMetadata(value string, limit int) string {
	value = strings.TrimSpace(value)
	if len(value) <= limit {
		return value
	}
	return strings.ToValidUTF8(value[:limit], "") // no part of a character at the end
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
