package llm

import (
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// openAIUltrafastBase returns the name OpenAI knows an Ultrafast route's model
// by, or the name it was given.
func openAIUltrafastBase(provider, upstreamID string) (string, bool) {
	if normalizeDirectProvider(provider) != "openai" {
		return upstreamID, false
	}
	base, ok := qtypes.OpenAIUltrafastBase("openai/" + upstreamID)
	if !ok {
		return upstreamID, false
	}
	return strings.TrimPrefix(base, "openai/"), true
}

// dropUnsetChatOptions removes the Chat options that ask for nothing: clients
// send them at their default, Chat Completions ignores them there, and the
// Responses API has no field for them. One that asks for something stays, and
// is refused.
func dropUnsetChatOptions(req *openAICompatibleRequest) {
	if req.Logprobs != nil && !*req.Logprobs {
		req.Logprobs = nil
	}
	if req.Logprobs == nil && req.TopLogprobs != nil && *req.TopLogprobs == 0 {
		req.TopLogprobs = nil
	}
	for _, penalty := range []**float64{&req.FrequencyPenalty, &req.PresencePenalty} {
		if *penalty != nil && **penalty == 0 {
			*penalty = nil
		}
	}
}
