package llm

import (
	"slices"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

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
	return normalizeDirectProvider(provider) == "mistral" && isMistral5Model(modelID)
}

func isMistral5Model(modelID string) bool {
	model := strings.ToLower(strings.TrimSpace(modelID))
	model = strings.TrimPrefix(model, "mistralai/")
	return model == mistral5Prefix || strings.HasPrefix(model, mistral5Prefix+"-")
}

// applyMistral5ParameterContract rewrites a request bound for Mistral 5 on
// Mistral's own API. Other models and hosts are untouched. It replaces fields
// of wire and never writes through them: a fallback attempt shares the values.
func applyMistral5ParameterContract(provider, modelID string, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, wire *openAICompatibleRequest) {
	if wire == nil || !isMistral5(provider, modelID) {
		return
	}
	wire.Temperature = nil
	wire.TopP = nil
	wire.FrequencyPenalty = nil
	wire.PresencePenalty = nil
	wire.ReasoningEffort = mistral5Effort(req, body)
	wire.Reasoning = nil
	wire.Thinking = nil
}

// mistral5Effort is the one reasoning control the API takes, from whichever
// field the request used. An effort the model lacks becomes the nearest one it
// has, rounding down, as docs/reasoning-output.md does for Claude.
//
// Off is sent as "none", which the API refuses. The model cannot stop
// reasoning, so dropping the Off would reason, and bill for it, after being
// told not to. An unknown word is sent as written, for the same plain refusal.
func mistral5Effort(req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) string {
	effort := ""
	if req != nil {
		ask := claudeReasoningAskOf(req)
		if ask.off {
			return "none"
		}
		effort = ask.effort
	}
	if body != nil {
		// Native Messages: the switch is thinking, the effort output_config.
		if thinking, ok := body.Thinking.(map[string]any); ok {
			if kind, _ := thinking["type"].(string); strings.EqualFold(strings.TrimSpace(kind), "disabled") {
				return "none"
			}
		}
		if config, ok := body.OutputConfig.(map[string]any); ok && effort == "" {
			word, _ := config["effort"].(string)
			effort = strings.ToLower(strings.TrimSpace(word))
		}
	}
	switch effort {
	case "minimal", "medium":
		return "low"
	case "xhigh":
		return "high"
	}
	return effort
}

// KeepsReasoningOff reports a request that asks Mistral 5 for no reasoning. A
// stage that clears the caller's reasoning settings must leave this one in
// place: without it the model reasons, where the same request sent directly is
// refused. A fallback model counts, because the stage may be served by it.
func KeepsReasoningOff(req *qtypes.OpenAIChatRequest) bool {
	if req == nil || !claudeReasoningAskOf(req).off {
		return false
	}
	return isMistral5Model(req.Model) || slices.ContainsFunc(req.Models, isMistral5Model)
}
