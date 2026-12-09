package websearch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type BearerOptions struct {
	APIKey     string
	Endpoint   string
	HTTPClient *http.Client
}

type bearerClient struct {
	apiKey   string
	endpoint string
	http     *http.Client
}

func newBearerClient(options BearerOptions, defaultEndpoint string) (*bearerClient, error) {
	key := strings.TrimSpace(options.APIKey)
	if key == "" {
		return nil, errors.New("web search is not configured")
	}
	endpoint := options.Endpoint
	if endpoint == "" {
		endpoint = defaultEndpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && !isLocalTestEndpoint(u)) {
		return nil, errors.New("web search endpoint is invalid")
	}
	client := http.Client{Timeout: 15 * time.Second}
	if options.HTTPClient != nil {
		client = *options.HTTPClient
	}
	// Never forward the managed credential to a redirect destination.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &bearerClient{apiKey: key, endpoint: endpoint, http: &client}, nil
}

func (c *bearerClient) post(ctx context.Context, payload, decoded any) (http.Header, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("could not encode web search request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not create web search request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("web search provider unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32<<10))
		return nil, &ProviderError{StatusCode: resp.StatusCode, Retryable: resp.StatusCode == 429 || resp.StatusCode >= 500}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return nil, errors.New("invalid web search response size")
	}
	if json.Unmarshal(raw, decoded) != nil {
		return nil, errors.New("web search provider returned invalid JSON")
	}
	return resp.Header, nil
}
