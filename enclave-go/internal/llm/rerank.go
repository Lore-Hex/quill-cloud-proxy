package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type RerankClient interface {
	InvokeRerank(context.Context, *qtypes.RerankRequest, ...InvokeOptions) (*qtypes.RerankResponse, error)
}

var ErrRerankUnsupported = errors.New("rerank not supported by this provider")
var ErrRerankInputLimit = errors.New("rerank input is too large; reduce query or document sizes")

// Embeddings use the shared HTTP timeout and a 4096-byte error-body limit.
// Rerank additionally bounds successful responses because it never needs vectors.
const maxRerankResponseBytes = 10 << 20

// The native model is a URL path component. Only reviewed concrete targets
// may receive the managed key; never construct a URL from a customer model.
const nemotron35Rerank = "nvidia/Nemotron-3.5-Rerank-8B-BF16"

func DeepInfraRerankModel(model, upstream string) bool {
	switch upstream {
	case "Qwen/Qwen3-Reranker-0.6B", "Qwen/Qwen3-Reranker-4B", "Qwen/Qwen3-Reranker-8B",
		"nvidia/llama-nemotron-rerank-vl-1b-v2", nemotron35Rerank:
		return model == strings.ToLower(upstream)
	default:
		return false
	}
}

func invokeRerank(ctx context.Context, httpc *http.Client, provider, baseURL, apiKey string, req *qtypes.RerankRequest, option InvokeOptions) (*qtypes.RerankResponse, error) {
	if provider != "voyage" && provider != "cohere" && provider != "deepinfra" && provider != "fireworks" {
		return nil, ErrRerankUnsupported
	}
	if provider == "fireworks" && (req == nil || req.Model != fireworksRerank || baseURL != fireworksBase || !fireworksPrepaid(option, fireworksRerank)) {
		return nil, ErrRerankUnsupported
	}
	if option.ProviderAPIKey != "" || strings.EqualFold(option.UsageType, "BYOK") {
		return nil, errors.New("rerank requires Credits")
	}
	if strings.TrimSpace(apiKey) == "" {
		return nil, errors.New("rerank provider key unavailable")
	}
	if option.UpstreamModel == "" {
		return nil, errors.New("rerank upstream model unavailable")
	}
	payload := map[string]any{"model": option.UpstreamModel, "query": req.Query, "documents": req.Documents}
	url := baseURL + "/rerank"
	if provider == "deepinfra" {
		if baseURL != "https://api.deepinfra.com/v1/openai" || !DeepInfraRerankModel(option.Model, option.UpstreamModel) || option.UsageType != "Credits" {
			return nil, ErrRerankUnsupported
		}
		url = "https://api.deepinfra.com/v1/inference/" + option.UpstreamModel
		payload = map[string]any{"queries": []string{req.Query}, "documents": req.Documents}
	}
	// Fetch all ranks so a top_n boundary can be resolved by index on tied scores.
	if provider == "voyage" {
		payload["return_documents"] = false
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("rerank request encoding failed")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("rerank request creation failed")
	}
	request.Header.Set("Authorization", "Bearer "+apiKey)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "TrustedRouter/1.0")
	if httpc == nil {
		httpc = defaultHTTPClient()
	}
	if provider == "deepinfra" {
		fixedOrigin := *httpc
		fixedOrigin.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		httpc = &fixedOrigin
	}
	if provider == "fireworks" {
		httpc = fireworksFixedClient(httpc)
	}
	resp, err := httpc.Do(request)
	if err != nil {
		return nil, errors.New("rerank provider request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusRequestEntityTooLarge {
			return nil, ErrRerankInputLimit
		}
		// Keep status classification without retaining provider text in the error.
		return nil, &upstreamHTTPError{status: resp.StatusCode, body: "rerank provider error"}
	}
	raw, err = io.ReadAll(io.LimitReader(resp.Body, maxRerankResponseBytes+1))
	if err != nil || len(raw) > maxRerankResponseBytes {
		return nil, errors.New("invalid rerank provider response")
	}
	if provider == "deepinfra" {
		return parseDeepInfraRerank(option.UpstreamModel, raw, len(req.Documents))
	}
	return parseRerankResponse(provider, raw, len(req.Documents))
}

func parseDeepInfraRerank(native string, raw []byte, count int) (*qtypes.RerankResponse, error) {
	invalid := errors.New("invalid rerank provider response")
	var wire struct {
		Scores []*float64 `json:"scores"`
		Input  int        `json:"input_tokens"`
		Status struct {
			Tokens int `json:"tokens_input"`
		} `json:"inference_status"`
	}
	if json.Unmarshal(raw, &wire) != nil || count < 1 || len(wire.Scores) != count || wire.Input <= 0 || wire.Status.Tokens != wire.Input {
		return nil, invalid
	}
	r := &qtypes.RerankResponse{Results: make([]qtypes.RerankResult, count), InputTokens: &wire.Input}
	for i, score := range wire.Scores {
		if score == nil || math.IsNaN(*score) || math.IsInf(*score, 0) {
			return nil, invalid
		}
		value := *score
		// Nemotron 3.5 emits raw relevance logits, including for values
		// inside [0,1]. All other pinned endpoints return bounded scores.
		if native == nemotron35Rerank {
			value = 1 / (1 + math.Exp(-value))
		} else if value < 0 || value > 1 {
			return nil, invalid
		}
		r.Results[i] = qtypes.RerankResult{Index: i, RelevanceScore: value}
	}
	return r, nil
}

func parseRerankResponse(provider string, raw []byte, count int) (*qtypes.RerankResponse, error) {
	invalid := errors.New("invalid rerank provider response")
	type row struct {
		Index *int     `json:"index"`
		Score *float64 `json:"relevance_score"`
	}
	var wire struct {
		Model   string `json:"model"`
		Data    *[]row `json:"data"`
		Results *[]row `json:"results"`
		Usage   struct {
			Total  *float64 `json:"total_tokens"`
			Prompt *int     `json:"prompt_tokens"`
			Output *int     `json:"completion_tokens"`
		} `json:"usage"`
		Meta struct {
			Billed struct {
				Input  *float64 `json:"input_tokens"`
				Search *float64 `json:"search_units"`
			} `json:"billed_units"`
		} `json:"meta"`
	}
	if json.Unmarshal(raw, &wire) != nil {
		return nil, invalid
	}
	rows, tokens := wire.Data, wire.Usage.Total
	var search *float64
	if provider == "cohere" {
		rows, tokens, search = wire.Results, wire.Meta.Billed.Input, wire.Meta.Billed.Search
	} else if provider == "fireworks" {
		if wire.Model != "accounts/fireworks/models/qwen3-reranker-8b" || rows == nil || len(*rows) != count || count < 1 || tokens == nil || wire.Usage.Prompt == nil || *wire.Usage.Prompt <= 0 || float64(*wire.Usage.Prompt) != *tokens || wire.Usage.Output == nil || *wire.Usage.Output != 0 {
			return nil, invalid
		}
	} else if provider != "voyage" {
		return nil, ErrRerankUnsupported
	}
	if rows == nil || len(*rows) > count {
		return nil, invalid
	}
	toInt := func(v *float64) (*int, bool) {
		if v == nil {
			return nil, true
		}
		if *v < 0 || math.IsInf(*v, 0) || math.IsNaN(*v) || *v >= float64(math.MaxInt) || math.Trunc(*v) != *v {
			return nil, false
		}
		n := int(*v)
		return &n, true
	}
	input, ok := toInt(tokens)
	if !ok {
		return nil, invalid
	}
	units, ok := toInt(search)
	if !ok {
		return nil, invalid
	}
	result := &qtypes.RerankResponse{Results: make([]qtypes.RerankResult, 0, len(*rows)), InputTokens: input, SearchUnits: units}
	seen := make(map[int]bool, len(*rows))
	for _, r := range *rows {
		if r.Index == nil || r.Score == nil || *r.Index < 0 || *r.Index >= count || seen[*r.Index] || math.IsNaN(*r.Score) || math.IsInf(*r.Score, 0) {
			return nil, invalid
		}
		seen[*r.Index] = true
		result.Results = append(result.Results, qtypes.RerankResult{Index: *r.Index, RelevanceScore: *r.Score})
	}
	return result, nil
}
