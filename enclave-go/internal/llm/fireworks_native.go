package llm

import "net/http"

const fireworksBase = "https://api.fireworks.ai/inference/v1"
const fireworksEmbed = "qwen/qwen3-embedding-8b"
const fireworksRerank = "fireworks/qwen3-reranker-8b"
const fireworksRune = "fireworks/rune"

func fireworksPrepaid(o InvokeOptions, model string) bool {
	native := ""
	switch model {
	case fireworksEmbed:
		native = "accounts/fireworks/models/qwen3-embedding-8b"
	case fireworksRerank:
		native = "accounts/fireworks/models/qwen3-reranker-8b"
	case fireworksRune:
		native = "accounts/fireworks/models/rune"
	default:
		return false
	}
	return o.Provider == "fireworks" && o.Model == model && o.UpstreamModel == native && o.EndpointID == model+"@fireworks/prepaid" && o.UsageType == "Credits" && o.ProviderAPIKey == ""
}

func fireworksFixedClient(client *http.Client) *http.Client {
	if client == nil {
		client = defaultHTTPClient()
	}
	fixed := *client
	fixed.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &fixed
}
