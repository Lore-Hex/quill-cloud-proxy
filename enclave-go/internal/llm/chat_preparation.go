package llm

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// ChatPreparationOptions contains already resolved, trusted adapter inputs.
// Secrets, image fetching and random cache isolation stay at dispatch.
type ChatPreparationOptions struct {
	OpenAISafetyIdentifier string
	ProviderCacheScope     string
	privateWire            *openAICompatibleRequest
	// wireModel, when set, is the name sent as "model" (an Azure BYOK
	// deployment). Every model-specific decision still uses the authorized
	// upstream model, so an alias never changes how the request is built.
	wireModel string
}

// PreparedChatRequest owns the exact ordinary-dispatch wire bytes and routing metadata.
type PreparedChatRequest struct {
	Bytes              []byte
	Path               string
	DecisionCompletion bool
	NativeResponses    bool
}

// PrepareChatRequest is the shared, side-effect-free ordinary Chat preparation:
// no I/O, secret resolution, randomness, clock reads, or input mutation. Messages
// must already be normalized (including system additions and fetched media).
// Client stream=false still uses upstream streaming, except structured decisions,
// exactly as ordinary dispatch does. Callers must send Bytes without rewriting.
func PrepareChatRequest(provider, upstreamModel string, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, msgs []ChatMessage, options ChatPreparationOptions) (PreparedChatRequest, error) {
	model := upstreamModel
	if req != nil {
		model = req.Model
	}
	upstreamID := directModelID(provider, model, upstreamModel)
	if strings.TrimSpace(upstreamID) == "" {
		return PreparedChatRequest{}, fmt.Errorf("llm/%s: missing authorized upstream model", provider)
	}
	// From here on the request is built for the model OpenAI knows.
	upstreamID, ultrafast := openAIUltrafastBase(provider, upstreamID)
	if err := validateKimiReasoningEffort(provider, req, upstreamID); err != nil {
		return PreparedChatRequest{}, err
	}
	if normalizeDirectProvider(provider) == "coralbricks" && req != nil && len(req.PromptCacheOptions) != 0 {
		return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "CoralBricks paid cache retention options are not supported"}
	}
	if normalizeDirectProvider(provider) == "abliteration" && req != nil {
		// Native search/fetch carry separate charges and are outside the ZDR
		// policy. Only caller-executed function tools belong on this route.
		for _, raw := range req.Tools {
			tool, ok := raw.(map[string]any)
			if !ok || tool["type"] != "function" {
				return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "Abliteration supports function tools only; native web tools are not enabled"}
			}
		}
	}
	reqBody := buildOpenAICompatibleRequest(provider, upstreamID, req, body, msgs)
	if provider == "openuncensored" {
		host := ouHost(model, upstreamID)
		if host == "" {
			return PreparedChatRequest{}, fmt.Errorf("llm/openuncensored: missing authorized host")
		}
		reqBody.Routing = &ouRouting{Only: []string{host}, AllowFallbacks: false}
	}
	functionEdition := managedFunctionEdition(provider, model, upstreamID)
	if managedTextProvider(provider) {
		// Only the default text tariff is metered. No paid search or priority.
		if req == nil || (req.ServiceTier != "" && req.ServiceTier != "default" && req.ServiceTier != "auto") ||
			(!functionEdition && len(req.Tools) != 0) || len(req.PromptCacheOptions) != 0 || req.PromptCacheKey != "" {
			return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "This route supports default text chat only"}
		}
		if functionEdition {
			if err := validateFunctionToolsOnly(provider, req, reqBody.Tools); err != nil {
				return PreparedChatRequest{}, err
			}
			// GLM can report multiple upstream attempts for named calls
			// without this additional filter. Still require the exact receipt.
			if provider == "openuncensored" && upstreamID == "glm-5.3-flash-uncensored" && len(reqBody.Tools) != 0 {
				reqBody.Routing.Compliance = []string{"zdr"}
			}
		}
		reqBody.ServiceTier = ""
	}
	if provider == "onton" || provider == "general-reasoning" {
		if len(req.ResponseFormat) != 0 || req.ToolChoice != nil || req.ParallelTools != nil || options.wireModel != "" ||
			reqBody.TopK != nil || reqBody.Thinking != nil || reqBody.Reasoning != nil || reqBody.ReasoningEffort != "" {
			return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "This route supports plain text chat only"}
		}
		for _, msg := range msgs {
			if msg.Role == "tool" || msg.ToolCallID != "" || len(msg.ToolCalls) != 0 {
				return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "This route does not support tool messages"}
			}
		}
	}
	if provider == "doubleword" {
		// Only the organization realtime tariff is advertised. Never forward
		// client-selected cache lifetimes or request a queued service tier.
		if req != nil {
			switch req.ServiceTier {
			case "", "default", "auto", "priority":
			default:
				return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "Doubleword requires realtime inference"}
			}
			if req.PromptCacheKey != "" || len(req.PromptCacheOptions) != 0 {
				return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "Doubleword does not support explicit cache controls on this route"}
			}
			if len(req.Tools) != 0 {
				return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "Doubleword tool calls are not enabled on this route"}
			}
		}
		reqBody.ServiceTier = "priority"
	}
	if normalizeDirectProvider(provider) == "river" {
		if err := validateRiverChatRequest(upstreamID, req, reqBody); err != nil {
			return PreparedChatRequest{}, err
		}
		reqBody.ServiceTier = ""
	}
	if normalizeDirectProvider(provider) == "subquadratic" {
		if err := validateSubquadraticChatRequest(req, body, msgs, reqBody); err != nil {
			return PreparedChatRequest{}, err
		}
		reqBody.ServiceTier = ""
	}
	if normalizeDirectProvider(provider) == "openai" {
		reqBody.SafetyIdentifier = options.OpenAISafetyIdentifier
	}
	// Wharf omits decision confidence/probabilities from SSE. Fetch this small
	// task result once as JSON, then use the same response pipeline for both
	// caller modes. Other Neurometric models keep incremental upstream streams.
	decisionCompletion := normalizeDirectProvider(provider) == "neurometric" && upstreamID == "neurometric/structured-decisions"
	if decisionCompletion {
		reqBody.Stream = false
		reqBody.StreamOptions = nil
	}
	if normalizeDirectProvider(provider) == "tencent" {
		if err := validateTencentThinking(reqBody); err != nil {
			return PreparedChatRequest{}, err
		}
	}
	if explicitHybridThinkingConflict(provider, req, reqBody) {
		return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "reasoning on is not supported with tools on this provider route"}
	}
	if normalizeDirectProvider(provider) == "tinfoil" {
		reqBody.UserCacheSecret = strings.TrimSpace(options.ProviderCacheScope)
	}
	if requiresCacheSalt(provider, upstreamID) {
		if options.privateWire == nil || options.privateWire.CacheSalt == "" {
			return PreparedChatRequest{}, fmt.Errorf("llm/%s: unresolved cache isolation", normalizeDirectProvider(provider))
		}
		reqBody.CacheSalt = options.privateWire.CacheSalt
	}
	if normalizeDirectProvider(provider) == "privatemode" {
		if options.privateWire == nil {
			return PreparedChatRequest{}, fmt.Errorf("llm/privatemode: unresolved cache isolation")
		}
		reqBody.Thinking, reqBody.Reasoning = nil, nil
		reqBody.ReasoningEffort = options.privateWire.ReasoningEffort
		reqBody.CacheSalt = options.privateWire.CacheSalt
	}
	if options.wireModel != "" {
		reqBody.Model = options.wireModel
	}
	var err error
	var payload any = reqBody
	path := directChatCompletionsPath(provider)
	if ultrafast {
		// The route is the tier: a tier the caller names does not change it.
		reqBody.Model, reqBody.ServiceTier = upstreamID, qtypes.ServiceTierUltrafast
	}
	nativeResponses := useOpenAIResponses(provider, reqBody)
	chatRules := ultrafast && !nativeResponses
	nativeResponses = nativeResponses || ultrafast
	if req != nil && req.Response != nil && req.Response.NativeCustom != nil {
		if normalizeDirectProvider(provider) != "openai" || bool(req.Deidentify) || !nativeResponses || !qtypes.NativeCustomModel(reqBody.Model) {
			return PreparedChatRequest{}, responsesInputError("native custom tool route")
		}
		reqBody.NativeCustom = req.Response.NativeCustom
	}
	if nativeResponses {
		// Chat normalization retains effort only. Responses also understands
		// summary preferences; validate the original object in its wire builder.
		if chatRules {
			// The plain model would answer this one on Chat Completions: read its
			// reasoning controls as that route does, so both names take the same
			// requests and get the same answer.
			if err := applyOpenAIChatReasoning(upstreamID, req, &reqBody); err != nil {
				return PreparedChatRequest{}, err
			}
			dropUnsetChatOptions(&reqBody)
		} else if req != nil {
			reqBody.Reasoning = req.Reasoning
		}
		// Responses has no thinking field. The reasoning object above carries
		// the switch; a native thinking configuration still fails closed.
		dropSynthesizedThinkingBudget(body, &reqBody)
		var cacheOptions map[string]any
		if chatRules {
			// Both APIs take these, but only Responses sells a 12-hour write,
			// at a price that is not charged here.
			cacheOptions, reqBody.PromptCacheOptions = reqBody.PromptCacheOptions, nil
			if ttl, set := cacheOptions["ttl"]; set && ttl != "30m" {
				return PreparedChatRequest{}, responsesInputError("prompt_cache_options.ttl")
			}
		}
		wire, err := buildOpenAIResponsesRequest(reqBody)
		if err != nil {
			return PreparedChatRequest{}, err
		}
		if chatRules {
			if len(cacheOptions) != 0 {
				wire["prompt_cache_options"] = cacheOptions
			}
			// Chat Completions returns no reasoning summary.
			if reasoning, ok := wire["reasoning"].(map[string]any); ok {
				delete(reasoning, "summary")
				if len(reasoning) == 0 {
					delete(wire, "reasoning")
				}
			}
		}
		payload = wire
		path = "/responses"
	} else if normalizeDirectProvider(provider) == "river" && upstreamID == riverBaseNative {
		if options.wireModel != "" || !riverBaseInput(req, body) {
			return PreparedChatRequest{}, invalidRiverBaseInput()
		}
		path = "/completions"
		payload, err = riverBasePayload(reqBody)
		if err != nil {
			return PreparedChatRequest{}, err
		}
	} else if normalizeDirectProvider(provider) == "openai" {
		if err := applyOpenAIChatReasoning(upstreamID, req, &reqBody); err != nil {
			return PreparedChatRequest{}, err
		}
		payload = reqBody
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return PreparedChatRequest{}, fmt.Errorf("llm/%s: marshal body: %w", provider, err)
	}
	if provider == "doubleword" || managedTextProvider(provider) {
		// Cache markers on nested blocks or automatic placement opt the entire
		// request into a different write tariff. Inspect the actual wire shape,
		// not user text or just the top-level cache options.
		var wire any
		if json.Unmarshal(bodyBytes, &wire) != nil || hasDoublewordCacheMarker(wire) {
			return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "Explicit cache writes are not enabled on this route"}
		}
		if managedTextProvider(provider) && !defaultTextWire(wire, upstreamID, functionEdition) {
			return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "Unsupported content or options on text route"}
		}
	}
	if normalizeDirectProvider(provider) == "subquadratic" {
		var wire any
		if json.Unmarshal(bodyBytes, &wire) != nil || !subquadraticTextToolWire(wire, upstreamID) {
			return PreparedChatRequest{}, &upstreamHTTPError{status: http.StatusBadRequest, body: "Subquadratic Savant supports text and function tools only"}
		}
	}
	return PreparedChatRequest{bodyBytes, path, decisionCompletion, nativeResponses}, nil
}

// Check the serialized shape as well: translated Messages requests can
// introduce tools and content blocks not present on the original chat object.
func defaultTextWire(value any, native string, allowFunctions bool) bool {
	wire, ok := value.(map[string]any)
	if !ok || wire["model"] != native {
		return false
	}
	if wire["tools"] != nil {
		tools, ok := wire["tools"].([]any)
		if !allowFunctions || !ok || validateFunctionToolsOnly("Managed chat", nil, tools) != nil {
			return false
		}
	}
	for _, field := range []string{"web_search_options", "service_tier", "audio", "modalities"} {
		if wire[field] != nil {
			return false
		}
	}
	msgs, ok := wire["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return false
	}
	for _, raw := range msgs {
		msg, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		switch content := msg["content"].(type) {
		case nil:
			// Assistant turns that contain only calls normally have null content.
			calls, ok := msg["tool_calls"].([]any)
			if !allowFunctions || msg["role"] != "assistant" || !ok || len(calls) == 0 {
				return false
			}
		case string:
		case []any:
			for _, item := range content {
				block, ok := item.(map[string]any)
				if !ok || block["type"] != "text" {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func hasDoublewordCacheMarker(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if key == "cache_control" || hasDoublewordCacheMarker(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if hasDoublewordCacheMarker(child) {
				return true
			}
		}
	}
	return false
}

func requiresCacheSalt(provider, model string) bool {
	return hixtubeCacheEnabled(provider, model) ||
		(normalizeDirectProvider(provider) == "near-ai" && model == nearGLM)
}

func hixtubeCacheEnabled(provider, model string) bool {
	return normalizeDirectProvider(provider) == "hixtube" && model == "dealignai/deepseek-v4.1-flash-1017-uncensored-fp8"
}
