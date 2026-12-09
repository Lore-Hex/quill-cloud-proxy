package websearch

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"
)

// Published Search Lite list price ($1.10 per 1,000), not an invoice reading.
// This tariff is only valid with Lite depth and no full-content extraction.
const NimblewayLiteMicrodollars = 1_100

type NimblewayClient struct{ *bearerClient }

func NewNimblewayClient(options BearerOptions) (*NimblewayClient, error) {
	client, err := newBearerClient(options, "https://api.nimbleway.com/v2/search")
	if err != nil {
		return nil, err
	}
	return &NimblewayClient{client}, nil
}

func (c *NimblewayClient) Search(ctx context.Context, query string, options SearchOptions) (Result, error) {
	query = strings.TrimSpace(query)
	if query == "" || !utf8.ValidString(query) || len(query) > MaxQueryBytes {
		return Result{}, errors.New("invalid Nimbleway search query")
	}
	if options.SearchType != "" && options.SearchType != "auto" {
		return Result{}, errors.New("Nimbleway does not support Exa search modes")
	}
	count := options.NumResults
	if count < 1 {
		count = defaultNumResults
	}
	count = min(count, maxNumResults)
	payload := map[string]any{
		"query": query, "max_results": count, "search_depth": "lite", "full_content": false,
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
	var decoded struct {
		RequestID string `json:"request_id"`
		Results   []struct {
			Title       string `json:"title"`
			URL         string `json:"url"`
			Description string `json:"description"`
		} `json:"results"`
	}
	if _, err := c.post(ctx, payload, &decoded); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(decoded.RequestID) == "" || decoded.Results == nil || len(decoded.Results) > count {
		return Result{}, errors.New("invalid Nimbleway search response")
	}
	rows := make([]exaResult, 0, len(decoded.Results))
	for _, row := range decoded.Results {
		description := row.Description
		if options.MaxCharacters > 0 {
			description = truncateUTF8(description, options.MaxCharacters)
		}
		rows = append(rows, exaResult{Title: row.Title, URL: row.URL, Text: description})
	}
	return Result{
		RequestID:        truncateUTF8(strings.TrimSpace(decoded.RequestID), 256),
		Sources:          sanitizeSources(rows, count),
		CostMicrodollars: NimblewayLiteMicrodollars,
	}, nil
}
