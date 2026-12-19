package llm

import "strings"

// Mistral 5 always reasons, and its API refuses the settings that reasoning
// controls. Each of these was a 400 or 422 through the production gateway on
// 2026-12-19, on Mistral 5 Flash, Nano or both:
//
//   - temperature other than 1, top_p other than 1, and any frequency_penalty
//     or presence_penalty other than 0 ("... is controlled by reasoning_effort
//     for this model; omit it");
//   - every reasoning_effort except low, high and max;
//   - a reasoning or thinking object, even one that only says "on".
//
// A client sends most of these by default, so without this every such request
// failed. Mistral's other models take a temperature and a medium effort.
const mistral5Prefix = "mistral-5"

// isMistral5 matches the whole family on Mistral's own API, so a later size or
// a dated release is covered before anyone adds it here.
func isMistral5(provider, modelID string) bool {
	if normalizeDirectProvider(provider) != "mistral" {
		return false
	}
	model := strings.ToLower(strings.TrimSpace(modelID))
	model = strings.TrimPrefix(model, "mistralai/")
	return model == mistral5Prefix || strings.HasPrefix(model, mistral5Prefix+"-")
}

// mistral5Effort gives an effort the model lacks the nearest one it has,
// rounding down, as docs/reasoning-output.md does for Claude. Off and unknown
// words are sent as written: the model cannot stop reasoning, and the provider
// says so better than a request that quietly reasons anyway.
func mistral5Effort(effort string) string {
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "minimal", "medium":
		return "low"
	case "xhigh":
		return "high"
	}
	return effort
}

// applyMistral5ParameterContract rewrites a request bound for Mistral 5 on
// Mistral's own API. Other models and hosts are untouched.
func applyMistral5ParameterContract(provider, modelID string, wire *openAICompatibleRequest) {
	if wire == nil || !isMistral5(provider, modelID) {
		return
	}
	wire.Temperature = nil
	wire.TopP = nil
	wire.FrequencyPenalty = nil
	wire.PresencePenalty = nil
	wire.ReasoningEffort = mistral5Effort(wire.ReasoningEffort)
	if !switchesReasoningOff(wire.Reasoning) && !switchesReasoningOff(wire.Thinking) {
		wire.Reasoning = nil
		wire.Thinking = nil
	}
}

// switchesReasoningOff reports a reasoning or thinking object that asks for no
// reasoning: {"enabled": false} or {"type": "disabled"}.
func switchesReasoningOff(value any) bool {
	switch object := value.(type) {
	case map[string]any:
		if enabled, ok := object["enabled"].(bool); ok && !enabled {
			return true
		}
		kind, _ := object["type"].(string)
		return strings.EqualFold(strings.TrimSpace(kind), "disabled")
	case map[string]string:
		return strings.EqualFold(strings.TrimSpace(object["type"]), "disabled")
	}
	return false
}
