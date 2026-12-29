package llm

import "strings"

// ServiceTierUltrafast is OpenAI's fastest processing tier, asked for per
// request and named in the response it served.
const ServiceTierUltrafast = "ultrafast"

const openAIUltrafastSuffix = "-ultrafast"

// openAIUltrafastModels are the catalog's Ultrafast routes on OpenAI: the
// model's own name with a suffix, sold at the Ultrafast price. OpenAI has no
// such model: it takes the plain name with service_tier ultrafast, on the
// Responses API only
// (https://developers.openai.com/api/docs/guides/ultrafast-mode).
var openAIUltrafastModels = map[string]bool{
	"gpt-6-astra-ultrafast":   true,
	"gpt-6.2-astra-ultrafast": true,
}

// openAIUltrafastBase returns the name OpenAI knows an Ultrafast route's model by.
func openAIUltrafastBase(provider, upstreamID string) (string, bool) {
	if normalizeDirectProvider(provider) != "openai" || !openAIUltrafastModels[upstreamID] {
		return upstreamID, false
	}
	return strings.TrimSuffix(upstreamID, openAIUltrafastSuffix), true
}

// OpenAIUltrafastModel reports whether a catalog model ID is one of them.
func OpenAIUltrafastModel(model string) bool {
	name, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(model)), "openai/")
	return ok && openAIUltrafastModels[name]
}
