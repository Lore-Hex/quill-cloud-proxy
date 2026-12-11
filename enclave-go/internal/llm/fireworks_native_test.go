//go:build llm_multi

package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestFireworksNativeContracts(t *testing.T) {
	for _, tc := range []struct{ model, slug, path, response string }{
		{fireworksEmbed, "qwen3-embedding-8b", "embeddings", `{"model":"NATIVE","data":[{"object":"embedding","index":0,"embedding":[0.2]}],"usage":{"prompt_tokens":9,"total_tokens":9,"completion_tokens":0}}`},
		{fireworksRerank, "qwen3-reranker-8b", "rerank", `{"model":"NATIVE","data":[{"index":0,"relevance_score":0.9}],"usage":{"prompt_tokens":9,"total_tokens":9,"completion_tokens":0}}`},
		{fireworksRune, "rune", "systemone", `{"model":"NATIVE","answers":{"on":{"type":"noul","noul":0.9}},"usage":{"input_tokens":9,"cached_input_tokens":3,"output_tokens":0}}`},
	} {
		t.Run(tc.slug, func(t *testing.T) {
			native := "accounts/fireworks/models/" + tc.slug
			base := InvokeOptions{Model: tc.model, Provider: "fireworks", UsageType: "Credits", EndpointID: tc.model + "@fireworks/prepaid", UpstreamModel: native}
			for _, mode := range []string{"ok", "wrong-model", "bad-usage", "missing-usage", "wrong-native", "wrong-endpoint", "wrong-provider", "byok"} {
				t.Run(mode, func(t *testing.T) {
					option := base
					switch mode {
					case "wrong-native":
						option.UpstreamModel += "x"
					case "wrong-endpoint":
						option.EndpointID += "x"
					case "wrong-provider":
						option.Provider = "together"
					case "byok":
						option.ProviderAPIKey = "synthetic"
						option.UsageType = "BYOK"
					}
					calls := 0
					c := &openAICompatibleClient{provider: "fireworks", baseURL: fireworksBase, apiKey: "synthetic", httpc: &http.Client{Transport: rerankTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						var body map[string]any
						if r.URL.String() != fireworksBase+"/"+tc.path || r.Header.Get("Authorization") != "Bearer synthetic" || json.NewDecoder(r.Body).Decode(&body) != nil || body["model"] != native {
							t.Fatal("unexpected request")
						}
						reply := strings.ReplaceAll(tc.response, "NATIVE", native)
						switch mode {
						case "wrong-model":
							reply = strings.ReplaceAll(reply, native, "unlisted")
						case "bad-usage":
							reply = strings.ReplaceAll(strings.ReplaceAll(reply, `"total_tokens":9`, `"total_tokens":1`), `"cached_input_tokens":3`, `"cached_input_tokens":12`)
						case "missing-usage":
							reply = strings.ReplaceAll(reply, `"usage"`, `"ignored"`)
						}
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply)), Header: make(http.Header)}, nil
					})}}
					var err error
					switch tc.model {
					case fireworksEmbed:
						_, err = c.InvokeEmbedding(t.Context(), &qtypes.EmbeddingRequest{Model: tc.model, Input: "hello"}, option)
					case fireworksRerank:
						_, err = c.InvokeRerank(t.Context(), &qtypes.RerankRequest{EmbeddingRequest: qtypes.EmbeddingRequest{Model: tc.model}, Query: "hello", Documents: []string{"hello"}}, option)
					case fireworksRune:
						var got *DecideResponse
						got, err = c.InvokeDecide(t.Context(), &DecideRequest{Model: tc.model, State: json.RawMessage(`"on"`), Questions: map[string]decide.Question{"on": {Type: "boolean", Instructions: "Is it on?"}}}, option)
						if err == nil && (got.InputTokens != 9 || got.CachedInputTokens != 3 || got.OutputTokens != 0) {
							t.Fatal("lost the cached input discount")
						}
					}
					if (err == nil) != (mode == "ok") {
						t.Fatalf("unexpected result: %v", err)
					}
					expected := 1
					if mode == "byok" || mode == "wrong-native" || mode == "wrong-endpoint" || mode == "wrong-provider" {
						expected = 0
					}
					if calls != expected {
						t.Fatalf("%d upstream calls, want %d", calls, expected)
					}
				})
			}
		})
	}
}
