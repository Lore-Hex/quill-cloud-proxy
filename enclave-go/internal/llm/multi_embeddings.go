//go:build llm_multi

package llm

import (
	"context"
	"fmt"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const phalaEmbeddingModel = "qwen/qwen3-embedding-8b"
const phalaEmbeddingID = phalaEmbeddingModel + "-phala"

// InvokeEmbedding implements EmbeddingClient for the multi-provider gateway.
// It dispatches to the per-provider embeddings client by the provider slug
// the control plane assigned in the authorization. Only the embedding-capable
// providers are wired. Google AI Studio exposes OpenAI-compatible embeddings;
// Vertex embeddings remain disabled until the native :predict adapter exists.
func (m *multiClient) InvokeEmbedding(
	ctx context.Context,
	req *qtypes.EmbeddingRequest,
	options ...InvokeOptions,
) (*qtypes.EmbeddingResponse, error) {
	option := firstOptions(options)
	if req != nil && req.Provider != nil && len(req.Provider.Only) > 0 {
		ctx = trustedrouter.WithRequestPrivacy(ctx, req.Model, nil, req.Provider)
	}
	if !trustedrouter.PrivateDispatchAllowed(ctx, option.Provider, option.Model, option.UpstreamModel, option.UsageType, option.ProviderAPIKey != "") {
		return nil, fmt.Errorf("llm: private embedding dispatch not approved")
	}
	provider := normalizeDirectProvider(option.Provider)
	if provider == "phala" {
		return m.invokePhalaEmbedding(ctx, req, option)
	}
	if provider == "doubleword" && (req == nil || option.UsageType != "Credits" || option.ProviderAPIKey != "" ||
		option.Model != "qwen/qwen3-embedding-8b" || option.EndpointID != option.Model+"@doubleword/prepaid" ||
		option.UpstreamModel != "Qwen/Qwen3-Embedding-8B") {
		return nil, fmt.Errorf("llm/doubleword: managed realtime embedding route required")
	}
	if client := m.direct[provider]; client != nil {
		return client.InvokeEmbedding(ctx, req, options...)
	}
	switch provider {
	case "fireworks":
		if m.fireworks == nil || req == nil || !fireworksPrepaid(option, fireworksEmbed) || req.Model != option.Model {
			return nil, fmt.Errorf("llm/fireworks: managed embedding route required")
		}
		return m.fireworks.InvokeEmbedding(ctx, req, options...)
	case "tinfoil":
		if m.tinfoil == nil {
			return nil, fmt.Errorf("llm/tinfoil: attested embedding client unavailable")
		}
		return m.tinfoil.InvokeEmbedding(ctx, req, options...)
	case "openai":
		return m.openai.InvokeEmbedding(ctx, req, options...)
	case "mistral":
		return m.mistral.InvokeEmbedding(ctx, req, options...)
	case "together":
		return m.together.InvokeEmbedding(ctx, req, options...)
	case "cohere":
		return m.cohere.InvokeEmbedding(ctx, req, options...)
	case "voyage":
		return m.voyage.InvokeEmbedding(ctx, req, options...)
	case "deepinfra":
		// Qwen3-Embedding-8B etc. — DeepInfra is OpenAI-shaped at
		// api.deepinfra.com/v1/openai/embeddings; reuses the chat client's key.
		return m.deepinfra.InvokeEmbedding(ctx, req, options...)
	case "google-ai-studio", "gemini":
		// `gemini` remains the compatibility slug for old embedding
		// authorizations, whose implementation was always AI Studio.
		return m.googleAIStudio.InvokeEmbedding(ctx, req, options...)
	default:
		return nil, fmt.Errorf("llm/multi: provider %q does not support embeddings", provider)
	}
}
