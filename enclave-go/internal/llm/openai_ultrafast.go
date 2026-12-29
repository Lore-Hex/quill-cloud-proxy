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
