package main

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// Add only aggregate billing metadata, never private route configuration or
// content. Missing settlement is unreported, not a fabricated zero charge.
func annotateChatTerminalUsage(terminal adapter.StreamTerminal, settlement *trustedrouter.SettleResult, usage trustedrouter.Usage) {
	annotateEstimatedTokenUsage(terminal.UsageFields, usage)
	annotateStreamUsageCost(terminal.UsageFields, settlement)
	if usage.FinishReason == "cap_reached" || usage.FinishReason == "heartbeat_lost" {
		annotateCutUsage(terminal.UsageFields, settlement, usage)
		return
	}
	if !settlement.HasCost() || terminal.UsageFields == nil {
		return
	}
	prompt := fullPromptTokens(usage)
	terminal.UsageFields["prompt_tokens"] = prompt
	terminal.UsageFields["completion_tokens"] = usage.OutputTokens
	terminal.UsageFields["total_tokens"] = prompt + usage.OutputTokens
	terminal.UsageFields["usage_estimated"] = usage.UsageEstimated
}

// annotateCutUsage gives a stream that the gateway itself has cut off the counts
// that were submitted for settlement. If the control plane had billed the
// stream's last heartbeat by then, and says for which counts, it is those, so
// that they fit the cost.
func annotateCutUsage(fields map[string]any, settlement *trustedrouter.SettleResult, usage trustedrouter.Usage) {
	if fields == nil {
		return
	}
	prompt, cached, output, reasoning := fullPromptTokens(usage), usage.CacheReadInputTokens, usage.OutputTokens, usage.ReasoningTokens
	if settlement != nil && settlement.Disposition == trustedrouter.DispositionReapedSnapshot && settlement.InputTokens+settlement.OutputTokens > 0 {
		prompt, cached, output, reasoning = settlement.InputTokens, settlement.CacheReadInputTokens, settlement.OutputTokens, settlement.ReasoningTokens
		fields["usage_estimated"] = true // a heartbeat counts the bytes of the output
	}
	in, out := "input_tokens", "output_tokens"
	if usage.RouteType == "chat.completions" {
		in, out = "prompt_tokens", "completion_tokens"
	}
	fields[in], fields[out], fields["total_tokens"] = prompt, output, prompt+output
	fields[in+"_details"] = map[string]any{"cached_tokens": cached}
	fields[out+"_details"] = map[string]any{"reasoning_tokens": reasoning}
}

func fullPromptTokens(usage trustedrouter.Usage) int {
	if usage.UsageEstimated && !usage.InputReported {
		return usage.InputTokens
	}
	// Anthropic's count leaves out the cached tokens; an estimate does not.
	return adapter.FullPromptTokens(usage.InputTokens, usage.CacheReadInputTokens, usage.CacheCreationInputTokens, usage.InputExcludesCache)
}

// Decorate existing usage frames at emission time, after winner selection and
// settlement hooks. Do not change usage opt-out, settlement timing, or framing.
func withChatRoutingMetadata(control *adapter.StreamControl, auth *trustedrouter.Authorization, selected *selectedRouteTracker, options []llm.InvokeOptions) *adapter.StreamControl {
	if auth == nil || selected == nil || auth.CustomModel != nil {
		return control
	}
	if control == nil {
		control = &adapter.StreamControl{}
	}
	annotate := func(fields map[string]any) {
		if fields != nil {
			fields["provider_usage"] = pruneEmptyProviderUsage(selectedRouteUsage(auth, nil, selected, options))
		}
	}
	before := control.BeforeTerminal
	control.BeforeTerminal = func(terminal adapter.StreamTerminal) error {
		emit := terminal.Emit
		terminal.Emit = func() error {
			annotate(terminal.UsageFields)
			return emit()
		}
		if before != nil {
			return before(terminal)
		}
		return terminal.Emit()
	}
	if after := control.AfterTerminal; after != nil {
		control.AfterTerminal = func(result adapter.StreamResult) (map[string]any, error) {
			metadata, err := after(result)
			if err == nil {
				fields, _ := metadata["usage"].(map[string]any)
				annotate(fields)
			}
			return metadata, err
		}
	}
	return control
}
