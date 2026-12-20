package websearch

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"
)

// Direct Search Lite only. Managed WebRouter is free under our agreement.
const NimblewayLiteMicrodollars = 1_100

type NimblewayClient struct{ *bearerClient }
type WebRouterClient struct{ *bearerClient }

type nimbleHit struct {
	Title       string `json:"title"`
	URL         string `json:"url"`
	Description string `json:"description"`
}

func NewNimblewayClient(options BearerOptions) (*NimblewayClient, error) {
	client, err := newBearerClient(options, "https://api.nimbleway.com/v2/search")
	if err != nil {
		return nil, err
	}
	return &NimblewayClient{client}, nil
}

func NewWebRouterClient(options BearerOptions) (*WebRouterClient, error) {
	client, err := newBearerClient(options, "https://api.nimbleway.com/v2/web-router/search")
	if err != nil {
		return nil, err
	}
	return &WebRouterClient{client}, nil
}

func nimbleLitePayload(query string, options SearchOptions) (map[string]any, int, error) {
	query = strings.TrimSpace(query)
	if query == "" || !utf8.ValidString(query) || len(query) > MaxQueryBytes {
		return nil, 0, errors.New("invalid Nimbleway search query")
	}
	if options.SearchType != "" && options.SearchType != "auto" {
		return nil, 0, errors.New("Nimbleway does not support Exa search modes")
	}
	count := options.NumResults
	if count < 1 {
		count = defaultNumResults
	}
	count = min(count, maxNumResults)
	payload := map[string]any{
		"query": query, "max_results": count, "search_depth": "lite",
	}
	if len(options.IncludeDomains) > 0 {
		payload["include_domains"] = options.IncludeDomains
	}
	if len(options.ExcludeDomains) > 0 {
		payload["exclude_domains"] = options.ExcludeDomains
	}
	if options.UserLocation != "" {
		payload["country"] = strings.ToUpper(options.UserLocation)
	}
	return payload, count, nil
}

func (c *NimblewayClient) Search(ctx context.Context, query string, options SearchOptions) (Result, error) {
	payload, count, err := nimbleLitePayload(query, options)
	if err != nil {
		return Result{}, err
	}
	payload["full_content"] = false
	var decoded struct {
		RequestID string      `json:"request_id"`
		Results   []nimbleHit `json:"results"`
	}
	if _, err := c.post(ctx, payload, &decoded); err != nil {
		return Result{}, err
	}
	result, err := nimbleLiteResult(decoded.RequestID, decoded.Results, count, options.MaxCharacters)
	if err == nil {
		result.CostMicrodollars = NimblewayLiteMicrodollars
	}
	return result, err
}

func (c *WebRouterClient) Search(ctx context.Context, query string, options SearchOptions) (Result, error) {
	payload, count, err := nimbleLitePayload(query, options)
	if err != nil {
		return Result{}, err
	}
	var decoded struct {
		Meta struct {
			Tool string `json:"tool"`
		} `json:"meta"`
		Result struct {
			Provider string      `json:"provider"`
			OwnKey   *bool       `json:"own_key"`
			Results  []nimbleHit `json:"results"`
		} `json:"result"`
	}
	headers, err := c.post(ctx, payload, &decoded)
	if err != nil {
		return Result{}, err
	}
	// Our free, ZDR agreement covers Nimble-managed routing only. This is
	// a receipt check; the Nimble account must have no linked provider keys.
	r := decoded.Result
	if decoded.Meta.Tool != "search" || r.OwnKey == nil || *r.OwnKey || r.Provider != "nimble_selection" {
		return Result{}, errors.New("unexpected WebRouter search response")
	}
	result, err := nimbleLiteResult(headers.Get("X-Nimble-Request-Id"), r.Results, count, options.MaxCharacters)
	if err != nil {
		return Result{}, err
	}
	if len(r.Results) != 0 && len(result.Sources) == 0 {
		return Result{}, errors.New("invalid WebRouter sources")
	}
	result.RoutedProvider = r.Provider
	return result, nil
}

func nimbleLiteResult(id string, hits []nimbleHit, count, maxCharacters int) (Result, error) {
	if strings.TrimSpace(id) == "" || hits == nil || len(hits) > count {
		return Result{}, errors.New("invalid Nimbleway search response")
	}
	rows := make([]exaResult, 0, len(hits))
	for _, row := range hits {
		description := row.Description
		if maxCharacters > 0 {
			description = truncateUTF8(description, maxCharacters)
		}
		rows = append(rows, exaResult{Title: row.Title, URL: row.URL, Text: description})
	}
	return Result{
		RequestID: truncateUTF8(strings.TrimSpace(id), 256),
		Sources:   sanitizeSources(rows, count),
	}, nil
}
