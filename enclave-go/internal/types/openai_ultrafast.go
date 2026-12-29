package types

import "strings"

// ServiceTierUltrafast is OpenAI's fastest processing tier, asked for per
// request and named in the response it served.
const ServiceTierUltrafast = "ultrafast"

// openAIUltrafastModels are the catalog's Ultrafast routes on OpenAI and the
// model OpenAI knows each by. OpenAI has no such models: it takes the plain
// name with service_tier ultrafast, on the Responses API only
// (https://developers.openai.com/api/docs/guides/ultrafast-mode).
var openAIUltrafastModels = map[string]string{
	"openai/gpt-6-astra-ultrafast":   "openai/gpt-6-astra",
	"openai/gpt-6.2-astra-ultrafast": "openai/gpt-6.2-astra",
}

// OpenAIUltrafastBase returns the plain model of an Ultrafast catalog model.
// Callers may leave out the publisher or add a routing modifier (:nitro), as
// the catalog lets them.
func OpenAIUltrafastBase(model string) (string, bool) {
	name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(model)), ":")
	name = strings.TrimPrefix(name, "openai/")
	base, ok := openAIUltrafastModels["openai/"+name]
	return base, ok
}

// OpenAIUltrafastEndpoint reports whether a catalog endpoint is one's own
// route on OpenAI. Its price is the Ultrafast price.
func OpenAIUltrafastEndpoint(endpointID string) bool {
	model, host, ok := strings.Cut(endpointID, "@")
	_, ultrafast := OpenAIUltrafastBase(model)
	return ok && ultrafast && strings.HasPrefix(host, "openai/")
}
