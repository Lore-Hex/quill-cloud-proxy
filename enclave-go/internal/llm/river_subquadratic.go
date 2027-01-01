package llm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

const riverBaseNative = "river/River-1-Base"
const riverBaseModel = "river/river-1-base"

func riverChatID(id string) bool {
	switch id {
	case riverBaseNative, "GLM-5.3",
		"Qwen/Qwen3.8-27B-FP8",
		"Qwen/Qwen4-35B-A3B-FP8",
		"deepseek-ai/DeepSeek-V4.1-Flash",
		"deepseek-ai/DeepSeek-V4.1-Flash-1017",
		"deepseek-ai/DeepSeek-V4.1-Flash-1214",
		"moonshotai/Kimi-K3",
		"moonshotai/Kimi-K3.1-Pro",
		"nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4",
		"zai-org/GLM-5.3-Flash",
		"zai-org/GLM-5.4":
		return true
	}
	return false
}

func subquadraticChatID(id string) bool {
	return id == "subq-savant-1.4" || id == "subq-savant-1.5"
}

func isRiverChatEndpoint(option InvokeOptions) bool {
	return strings.HasSuffix(strings.ToLower(option.EndpointID), "@river/prepaid")
}

func isSubquadraticChatRoute(req *qtypes.OpenAIChatRequest, option InvokeOptions) bool {
	if strings.HasSuffix(strings.ToLower(option.EndpointID), "@subquadratic/prepaid") {
		return true
	}
	for _, id := range []string{option.Model, option.UpstreamModel} {
		if strings.HasPrefix(strings.ToLower(id), "subquadratic/") || subquadraticChatID(id) {
			return true
		}
	}
	return req != nil && (strings.HasPrefix(strings.ToLower(req.Model), "subquadratic/") || subquadraticChatID(req.Model))
}

type subquadraticHTTPError struct {
	*upstreamHTTPError
}

func (e *subquadraticHTTPError) Unwrap() error         { return e.upstreamHTTPError }
func (e *subquadraticHTTPError) OmitUpstreamRaw() bool { return true }

func hasSubquadraticEncryptedReasoning(s string) bool {
	return strings.Contains(strings.ToLower(s), "rt1.")
}

func subquadraticSafeScalar(v any) any {
	switch val := v.(type) {
	case string:
		if hasSubquadraticEncryptedReasoning(val) {
			return nil
		}
		return val
	case json.Number:
		return val
	default:
		return nil
	}
}

// subquadraticSanitizedError keeps only the useful parsed error fields
// (status, type, message, code, param) when they carry no encrypted reasoning
// token ("rt1."), and always drops raw upstream payloads for Savant.
func subquadraticSanitizedError(status int, rawBody, requestID, fallbackMessage string) error {
	if status < 100 || status >= 600 {
		status = http.StatusBadGateway
	}
	if hasSubquadraticEncryptedReasoning(requestID) {
		requestID = ""
	}
	errObj := map[string]any{
		"message": fallbackMessage,
		"type":    "provider_error",
	}
	if strings.TrimSpace(rawBody) != "" {
		d := upstreamerror.Parse(&upstreamerror.Error{Status: status, Body: rawBody})
		if d.Type != "" && !hasSubquadraticEncryptedReasoning(d.Type) {
			errObj["type"] = d.Type
		}
		if d.Parsed && strings.TrimSpace(d.Message) != "" && !hasSubquadraticEncryptedReasoning(d.Message) {
			errObj["message"] = d.Message
		}
		if code := subquadraticSafeScalar(d.Code); code != nil {
			errObj["code"] = code
		}
		if param := subquadraticSafeScalar(d.Param); param != nil {
			errObj["param"] = param
		}
	}
	encoded, err := json.Marshal(map[string]any{"error": errObj})
	if err != nil {
		encoded = []byte(`{"error":{"message":"` + fallbackMessage + `","type":"provider_error"}}`)
	}
	return &subquadraticHTTPError{
		upstreamHTTPError: &upstreamHTTPError{
			status:    status,
			body:      string(encoded),
			requestID: requestID,
		},
	}
}

func subquadraticResponseError(resp *http.Response) error {
	const limit = 4096
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if readErr != nil {
		clear(body)
		return fmt.Errorf("llm/subquadratic: read error body: %w", readErr)
	}
	raw := ""
	if len(body) <= limit {
		raw = string(body)
	}
	clear(body)
	return subquadraticSanitizedError(resp.StatusCode, raw, providerRequestID(resp.Header), "Subquadratic request failed")
}

func subquadraticSanitizedStreamError(err error) error {
	status := http.StatusBadGateway
	raw := ""
	var resp interface{ UpstreamResponse() (int, string) }
	if errors.As(err, &resp) {
		status, raw = resp.UpstreamResponse()
	}
	return subquadraticSanitizedError(status, raw, "", "Subquadratic stream failed")
}

func riverModelRejectsReasoningOff(upstreamID string) bool {
	switch upstreamID {
	case "GLM-5.3", "zai-org/GLM-5.3-Flash", "zai-org/GLM-5.4":
		return true
	}
	return false
}

func managedReasoningAsk(req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) (off, on, budget bool, effort string) {
	if req != nil {
		ask := claudeReasoningAskOf(req)
		off, on, budget, effort = ask.off, ask.on, ask.budget, ask.effort
	}
	if body != nil {
		if thinking, ok := body.Thinking.(map[string]any); ok {
			kind, _ := thinking["type"].(string)
			switch strings.ToLower(strings.TrimSpace(kind)) {
			case "disabled":
				off = true
			case "enabled", "adaptive":
				if body.NativeContent || req == nil || (req.Reasoning == nil && strings.TrimSpace(req.ReasoningEffort) == "") {
					on = true
				}
			}
			if body.NativeContent && thinking["budget_tokens"] != nil {
				budget = true
			}
		}
		if config, ok := body.OutputConfig.(map[string]any); ok && effort == "" {
			word, _ := config["effort"].(string)
			effort = strings.ToLower(strings.TrimSpace(word))
		}
	}
	if adapter.ReasoningEffortOff(effort) {
		off = true
	}
	return off, on, budget, effort
}

// applyRiverReasoningContract projects caller reasoning controls onto River's
// top-level reasoning_effort contract per model family.
func applyRiverReasoningContract(provider, upstreamID string, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, wire *openAICompatibleRequest) {
	if wire == nil || normalizeDirectProvider(provider) != "river" {
		return
	}
	wire.Thinking = nil
	wire.Reasoning = nil
	wire.ReasoningEffort = riverReasoningEffort(upstreamID, req, body)
}

func riverReasoningEffort(upstreamID string, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) string {
	off, on, budget, effort := managedReasoningAsk(req, body)
	if off {
		return "none"
	}
	if effort == "" {
		// DeepSeek models default to reasoning off on River; explicitly enabling
		// thinking without an effort level uses "high". All other documented
		// River models default to reasoning on.
		if (on || budget) && strings.HasPrefix(upstreamID, "deepseek-ai/DeepSeek-V4.1-Flash") {
			return "high"
		}
		return ""
	}
	if effort == "auto" {
		return ""
	}
	switch upstreamID {
	case "GLM-5.3", "zai-org/GLM-5.3-Flash", "zai-org/GLM-5.4",
		"moonshotai/Kimi-K3", "moonshotai/Kimi-K3.1-Pro",
		"deepseek-ai/DeepSeek-V4.1-Flash", "deepseek-ai/DeepSeek-V4.1-Flash-1017", "deepseek-ai/DeepSeek-V4.1-Flash-1214":
		switch effort {
		case "minimal", "low":
			return "low"
		case "medium", "high":
			return "high"
		case "xhigh", "max":
			return "max"
		default:
			return effort
		}
	case "nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4":
		switch effort {
		case "minimal", "low", "medium":
			return "medium"
		case "high", "xhigh", "max":
			return "high"
		default:
			return effort
		}
	case "Qwen/Qwen3.8-27B-FP8":
		switch effort {
		case "minimal", "low":
			return "low"
		case "medium":
			return "medium"
		case "high", "xhigh", "max":
			return "xhigh"
		default:
			return effort
		}
	default:
		if effort == "minimal" {
			return "low"
		}
		return effort
	}
}

func validateRiverChatRequest(upstreamID string, req *qtypes.OpenAIChatRequest, wire openAICompatibleRequest) error {
	if riverModelRejectsReasoningOff(upstreamID) && wire.ReasoningEffort == "none" {
		return &upstreamHTTPError{status: http.StatusBadRequest, body: "River GLM models do not support disabling reasoning"}
	}
	if err := validateFunctionToolsOnly("River", req, wire.Tools); err != nil {
		return err
	}
	if req != nil && req.ServiceTier != "" && req.ServiceTier != "default" && req.ServiceTier != "auto" {
		return &upstreamHTTPError{status: http.StatusBadRequest, body: "River does not support service tiers"}
	}
	return nil
}

// applySubquadraticParameterContract rewrites Savant requests to omit fixed or
// refused parameters and project reasoning onto reasoning_effort only.
func applySubquadraticParameterContract(provider string, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, wire *openAICompatibleRequest) {
	if wire == nil || normalizeDirectProvider(provider) != "subquadratic" {
		return
	}
	wire.Temperature = nil
	wire.Logprobs = nil
	wire.TopLogprobs = nil
	wire.LogitBias = nil
	wire.Thinking = nil
	wire.Reasoning = nil
	wire.PromptCacheOptions = nil
	wire.ReasoningEffort = subquadraticReasoningEffort(req, body)
}

func subquadraticReasoningEffort(req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) string {
	off, _, _, effort := managedReasoningAsk(req, body)
	if off {
		// Reasoning cannot be turned off on Savant; send "low", the least it
		// supports, rather than failing.
		return "low"
	}
	switch effort {
	case "":
		return ""
	case "minimal", "low":
		return "low"
	case "medium", "high":
		return "high"
	case "xhigh", "max":
		return "max"
	case "auto":
		return ""
	default:
		return effort
	}
}

func validateFunctionToolsOnly(label string, req *qtypes.OpenAIChatRequest, wireTools []any) error {
	if req != nil && len(req.WebSearchOptions) != 0 {
		return &upstreamHTTPError{status: http.StatusBadRequest, body: label + " supports function tools only; server search tools are not enabled"}
	}
	for _, list := range [][]any{
		func() []any {
			if req != nil {
				return req.Tools
			}
			return nil
		}(),
		wireTools,
	} {
		for _, raw := range list {
			tool, ok := raw.(map[string]any)
			if !ok || tool["type"] != "function" {
				return &upstreamHTTPError{status: http.StatusBadRequest, body: label + " supports function tools only"}
			}
		}
	}
	return nil
}

// validateSubquadraticMessages refuses image, file, audio, and any other
// non-text content parts before image fetching or upstream dispatch.
func validateSubquadraticMessages(req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, msgs []ChatMessage) error {
	if req != nil {
		for _, msg := range req.Messages {
			if err := validateSubquadraticContent(msg.Content); err != nil {
				return err
			}
		}
	}
	if body != nil {
		if err := validateSubquadraticSystem(body.SystemRaw); err != nil {
			return err
		}
		for _, msg := range body.Messages {
			if err := validateSubquadraticContent(msg.Content); err != nil {
				return err
			}
		}
	}
	for _, msg := range msgs {
		if err := validateSubquadraticContent(msg.Content); err != nil {
			return err
		}
	}
	return nil
}

func validateSubquadraticSystem(raw any) error {
	refuse := func() error {
		return &upstreamHTTPError{status: http.StatusBadRequest, body: "Subquadratic Savant supports text and function tools only; image, file, and audio inputs are not enabled"}
	}
	switch value := raw.(type) {
	case nil, string:
		return nil
	case []qtypes.ChatContentPart:
		for _, part := range value {
			if part.Type != "text" {
				return refuse()
			}
		}
		return nil
	case []map[string]any:
		for _, block := range value {
			if stringValue(block["type"]) != "text" {
				return refuse()
			}
			if _, ok := block["text"].(string); !ok {
				return refuse()
			}
		}
		return nil
	case []any:
		for _, item := range value {
			block, ok := item.(map[string]any)
			if !ok || stringValue(block["type"]) != "text" {
				return refuse()
			}
			if _, ok := block["text"].(string); !ok {
				return refuse()
			}
		}
		return nil
	default:
		return refuse()
	}
}

func validateSubquadraticContent(content any) error {
	refuse := func() error {
		return &upstreamHTTPError{status: http.StatusBadRequest, body: "Subquadratic Savant supports text and function tools only; image, file, and audio inputs are not enabled"}
	}
	switch value := content.(type) {
	case nil, string:
		return nil
	case []qtypes.ChatContentPart:
		for _, part := range value {
			if !subquadraticAllowedPartType(part.Type) {
				return refuse()
			}
		}
		return nil
	case []map[string]any:
		for _, block := range value {
			if err := validateSubquadraticBlock(block, refuse); err != nil {
				return err
			}
		}
		return nil
	case []any:
		for _, item := range value {
			block, ok := item.(map[string]any)
			if !ok {
				return refuse()
			}
			if err := validateSubquadraticBlock(block, refuse); err != nil {
				return err
			}
		}
		return nil
	default:
		return refuse()
	}
}

func validateSubquadraticBlock(block map[string]any, refuse func() error) error {
	kind := stringValue(block["type"])
	if kind == "tool_result" {
		return validateSubquadraticContent(block["content"])
	}
	if kind == "tool_use" || subquadraticAllowedPartType(kind) {
		return nil
	}
	return refuse()
}

func subquadraticAllowedPartType(kind string) bool {
	switch kind {
	case "", "text", "input_text", "output_text":
		return true
	default:
		return isProviderHistoryBlock(kind)
	}
}

func validateSubquadraticChatRequest(req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, msgs []ChatMessage, wire openAICompatibleRequest) error {
	if err := validateSubquadraticMessages(req, body, msgs); err != nil {
		return err
	}
	if err := validateFunctionToolsOnly("Subquadratic Savant", req, wire.Tools); err != nil {
		return err
	}
	if req != nil && req.ServiceTier != "" && req.ServiceTier != "default" && req.ServiceTier != "auto" {
		return &upstreamHTTPError{status: http.StatusBadRequest, body: "Subquadratic Savant does not support service tiers"}
	}
	return nil
}

// subquadraticTextToolWire verifies the marshaled Savant payload carries only
// the authorized model ID, text message parts, function tools, and none of the
// parameters Savant refuses.
func subquadraticTextToolWire(value any, native string) bool {
	wire, ok := value.(map[string]any)
	if !ok || wire["model"] != native {
		return false
	}
	for _, field := range []string{"temperature", "logprobs", "top_logprobs", "logit_bias", "thinking", "reasoning", "service_tier", "web_search_options", "audio", "modalities"} {
		if wire[field] != nil {
			return false
		}
	}
	if tools, ok := wire["tools"].([]any); ok {
		for _, raw := range tools {
			tool, ok := raw.(map[string]any)
			if !ok || tool["type"] != "function" {
				return false
			}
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
		case nil, string:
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
