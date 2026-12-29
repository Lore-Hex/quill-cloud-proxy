package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/privatemode"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// EmbeddingClient is implemented by gateway clients that can serve
// POST /v1/embeddings. It is intentionally SEPARATE from the Client
// interface so single-backend builds (llm_anthropic, llm_vertex) don't have
// to implement embeddings — the embeddings route does a runtime type
// assertion and 501s if the running build's client doesn't support it.
//
// Embeddings are non-streaming: the upstream returns a complete JSON
// document, which we adapt to the OpenAI embeddings envelope and return.
type EmbeddingClient interface {
	InvokeEmbedding(ctx context.Context, req *qtypes.EmbeddingRequest, options ...InvokeOptions) (*qtypes.EmbeddingResponse, error)
}

// embeddingUpstreamModel resolves the model id sent to the upstream
// provider. It prefers the control-plane-provided UpstreamModel verbatim
// (the catalog already stores the exact provider-native id for each
// embedding endpoint), because directModelID's generic author-strip would
// corrupt author-prefixed ids like "togethercomputer/m2-bert-80M-8k-retrieval"
// or "BAAI/bge-large-en-v1.5" that Together serves under their full name.
func embeddingUpstreamModel(provider, model, upstreamModel string) string {
	if u := strings.TrimSpace(upstreamModel); u != "" {
		return stripOpenRouterModelVariant(u)
	}
	return directModelID(provider, model, "")
}

// InvokeEmbedding implements EmbeddingClient for OpenAI-shaped providers
// (openai, together): POST {baseURL}/embeddings with {model, input}.
func (c *openAICompatibleClient) InvokeEmbedding(
	ctx context.Context,
	req *qtypes.EmbeddingRequest,
	options ...InvokeOptions,
) (*qtypes.EmbeddingResponse, error) {
	option := firstOptions(options)
	provider := c.provider
	if option.Provider != "" {
		provider = normalizeDirectProvider(option.Provider)
	}
	if c.provider == "tencent" || provider == "tencent" {
		if provider != c.provider || req == nil || req.Model != option.Model || option.Model != "tencent/"+option.UpstreamModel {
			return nil, fmt.Errorf("llm/tencent: embedding route mismatch")
		}
	}
	if c.provider == "phala" || provider == "phala" {
		return nil, errPhalaACI
	}
	if c.provider == "maple" || provider == "maple" {
		return nil, fmt.Errorf("llm/maple: embeddings are unsupported")
	}
	if managedEditionID(c.provider) != "" || managedEditionID(provider) != "" {
		return nil, fmt.Errorf("llm: chat-only provider")
	}
	if c.provider == "lithosai" || provider == "lithosai" {
		return nil, fmt.Errorf("llm/lithosai: embeddings are unsupported")
	}
	if c.provider == "river" || provider == "river" {
		return nil, fmt.Errorf("llm/river: embeddings are unsupported")
	}
	if c.provider == "subquadratic" || provider == "subquadratic" {
		return nil, fmt.Errorf("llm/subquadratic: embeddings are unsupported")
	}
	if c.provider == "hetzner" || provider == "hetzner" {
		if c.provider != provider || req == nil || option.UsageType != "Credits" || option.ProviderAPIKey != "" ||
			option.Model != "baai/bge-m3" || req.Model != option.Model || option.EndpointID != option.Model+"@hetzner/prepaid" ||
			option.UpstreamModel != "BAAI/bge-m3" || (req.Dimensions != nil && *req.Dimensions != 1024) {
			return nil, fmt.Errorf("llm/hetzner: managed BGE-M3 embedding route required")
		}
	}
	if (provider == "fireworks" || c.provider == "fireworks") && (req == nil || req.Model != fireworksEmbed || c.provider != provider || c.baseURL != fireworksBase || !fireworksPrepaid(option, fireworksEmbed)) {
		return nil, fmt.Errorf("llm/fireworks: managed embedding route required")
	}
	if c.provider == "privatemode" || provider == "privatemode" {
		if c.provider != "privatemode" || provider != "privatemode" || option.ProviderAPIKey != "" {
			return nil, fmt.Errorf("llm/privatemode: provider override or BYOK is unsupported")
		}
		if !privatemode.AllowedEmbeddingModel(option.UpstreamModel) {
			return nil, fmt.Errorf("llm/privatemode: embedding model is not release-pinned")
		}
		if req == nil || (req.Dimensions != nil && *req.Dimensions != 1024 && *req.Dimensions != 2560) {
			return nil, &upstreamHTTPError{status: http.StatusBadRequest, body: "Privatemode embedding dimensions must be 1024 or 2560"}
		}
		client := privateModeHTTPClient.Load()
		if client == nil {
			return nil, fmt.Errorf("llm/privatemode: attested proxy unavailable")
		}
		return invokeOpenAICompatibleEmbeddings(ctx, client, provider, privatemode.BaseURL, c.apiKey, req, option.UpstreamModel)
	}
	var apiKey string
	baseURL := c.baseURL
	// BYOK: the customer's key (resolved upstream) overrides the bootstrap
	// key, and the base URL is re-derived from the provider slug.
	if option.ProviderAPIKey != "" {
		apiKey = option.ProviderAPIKey
		baseURL = directBaseURL(provider)
	} else {
		var err error
		apiKey, err = c.managedKey(option)
		if err != nil {
			return nil, err
		}
	}
	httpc, err := c.resolveHTTPClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("llm/%s: http client unavailable: %w", provider, err)
	}
	if (c.provider == "tinfoil" || provider == "tinfoil") &&
		(c.provider != "tinfoil" || provider != "tinfoil" || c.httpcGetter == nil || httpc == nil) {
		return nil, fmt.Errorf("llm/tinfoil: verified embedding transport unavailable")
	}
	return invokeOpenAICompatibleEmbeddings(ctx, httpc, provider, baseURL, apiKey, req, option.UpstreamModel)
}

func invokeOpenAICompatibleEmbeddings(
	ctx context.Context,
	httpc *http.Client,
	provider, baseURL, apiKey string,
	req *qtypes.EmbeddingRequest,
	upstreamModel string,
) (*qtypes.EmbeddingResponse, error) {
	if normalizeDirectProvider(provider) == "phala" {
		return nil, errPhalaACI
	}
	if normalizeDirectProvider(provider) == "maple" {
		return nil, fmt.Errorf("llm/maple: ordinary HTTP transport is forbidden")
	}
	if strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("llm/%s: missing api key", provider)
	}
	if strings.TrimSpace(baseURL) == "" {
		return nil, fmt.Errorf("llm/%s: missing base URL", provider)
	}
	payload, err := openAICompatibleEmbeddingWirePayload(provider, req, upstreamModel)
	if err != nil {
		return nil, err
	}
	path := "/embeddings"
	if provider == "tencent" {
		if baseURL != directBaseURL("tencent") {
			return nil, fmt.Errorf("llm/tencent: invalid embedding endpoint")
		}
		path, err = prepareKinfraEmbedding(req, upstreamModel, payload)
		if err != nil {
			return nil, err
		}
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("llm/%s: marshal body: %w", provider, err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("User-Agent", "TrustedRouter/1.0")
	if httpc == nil {
		httpc = defaultHTTPClient()
	}
	if provider == "fireworks" {
		httpc = fireworksFixedClient(httpc)
	}
	if provider == "tencent" {
		fixed := *httpc
		fixed.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		httpc = &fixed
	}
	resp, err := httpc.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("llm/%s: invoke: %w", provider, err)
	}
	defer resp.Body.Close()
	if provider == "tencent" {
		return decodeKinfraEmbedding(resp, req, upstreamModel)
	}
	if resp.StatusCode != http.StatusOK {
		if provider == "privatemode" {
			return nil, privatemodeResponseError(resp)
		}
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if readErr != nil {
			return nil, fmt.Errorf("llm/%s: read error body: %w", provider, readErr)
		}
		return nil, classifyEmbeddingHTTPError(provider, resp.StatusCode, errBody)
	}
	var parsed struct {
		Model string `json:"model"`
		Data  []struct {
			Object    string          `json:"object"`
			Embedding json.RawMessage `json:"embedding"`
			Index     int             `json:"index"`
		} `json:"data"`
		Usage struct {
			PromptTokens     int  `json:"prompt_tokens"`
			CompletionTokens *int `json:"completion_tokens"`
			TotalTokens      int  `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("llm/%s: decode embeddings response: %w", provider, err)
	}
	if provider == "hetzner" && (parsed.Model != upstreamModel || parsed.Usage.PromptTokens <= 0 ||
		parsed.Usage.TotalTokens != parsed.Usage.PromptTokens || len(parsed.Data) != len(req.Inputs()) ||
		(parsed.Usage.CompletionTokens != nil && *parsed.Usage.CompletionTokens != 0)) {
		return nil, fmt.Errorf("llm/hetzner: invalid embedding identity, count or usage")
	}
	if provider == "doubleword" && (parsed.Model != upstreamModel || parsed.Usage.PromptTokens <= 0 ||
		len(parsed.Data) != len(req.Inputs())) {
		return nil, fmt.Errorf("llm/doubleword: invalid embedding identity, count or usage")
	}
	if provider == "fireworks" && (parsed.Model != upstreamModel || parsed.Usage.PromptTokens <= 0 || parsed.Usage.PromptTokens != parsed.Usage.TotalTokens || parsed.Usage.CompletionTokens == nil || *parsed.Usage.CompletionTokens != 0 || len(parsed.Data) != len(req.Inputs())) {
		return nil, fmt.Errorf("llm/fireworks: invalid embedding identity, count or usage")
	}
	data := make([]qtypes.EmbeddingData, 0, len(parsed.Data))
	for _, row := range parsed.Data {
		object := row.Object
		if object == "" {
			object = "embedding"
		}
		data = append(data, qtypes.EmbeddingData{
			Object:    object,
			Embedding: row.Embedding,
			Index:     row.Index,
		})
	}
	promptTokens := parsed.Usage.PromptTokens
	if promptTokens <= 0 {
		promptTokens = qtypes.EstimateEmbeddingInputTokens(req.Inputs())
	}
	return &qtypes.EmbeddingResponse{
		Object: "list",
		Data:   data,
		Model:  req.Model,
		Usage:  qtypes.EmbeddingUsage{PromptTokens: promptTokens, TotalTokens: promptTokens},
	}, nil
}

func openAICompatibleEmbeddingWirePayload(
	provider string,
	req *qtypes.EmbeddingRequest,
	upstreamModel string,
) (map[string]any, error) {
	inputs := req.Inputs()
	if len(inputs) == 0 {
		return nil, fmt.Errorf("llm/%s: empty embedding input", provider)
	}
	payload := map[string]any{
		"model": embeddingUpstreamModel(provider, req.Model, upstreamModel),
		"input": inputs,
	}
	if provider == "doubleword" {
		payload["service_tier"] = "priority"
	}
	if req.EncodingFormat != "" {
		payload["encoding_format"] = req.EncodingFormat
	}
	if req.Dimensions != nil && provider != "hetzner" {
		field := "dimensions"
		if provider == "mistral" {
			field = "output_dimension"
		}
		payload[field] = *req.Dimensions
	}
	return payload, nil
}
