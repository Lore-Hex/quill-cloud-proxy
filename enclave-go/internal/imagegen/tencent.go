package imagegen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

const (
	tencentImageEndpoint = "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/hunyuan-image/v35-generation"
	tencentImageHost     = "aigc-output-image-hk-1326893053.cos.ap-hongkong.myqcloud.com"
	tencentImageVersion  = "HY-Image-3.5-Preview-4090-Tob-v1.1"
)

func (r *Registry) generateTencent(ctx context.Context, resolved *ResolvedRequest, key string) (*Result, error) {
	spec, ok := Spec(resolved.Request.Model)
	if !ok || spec.Provider != "tencent" || spec.UpstreamID != resolved.Spec.UpstreamID || resolved.N != 1 ||
		resolved.Resolution != "1K" || resolved.AspectRatio != "1:1" || resolved.Format != "png" || len(resolved.Request.InputReferences) != 0 {
		return nil, errors.New("unsupported Tencent image parameters")
	}
	body, err := json.Marshal(map[string]any{
		"model": spec.UpstreamID, "size": "1024x1024",
		"messages": []any{map[string]any{"role": "user", "content": []any{map[string]string{"type": "text", "text": resolved.Request.Prompt}}}},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tencentImageEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	raw, status, err := r.doLimited(req, 64<<10)
	if err != nil {
		return nil, errors.New("Tencent image request failed")
	}
	if status >= 400 && status <= 599 {
		return nil, &ProviderError{StatusCode: status, Message: http.StatusText(status)}
	}
	var reply struct {
		Model string          `json:"model"`
		Error json.RawMessage `json:"error"`
		Usage struct {
			Tokens int `json:"total_tokens"`
		} `json:"tokenhub_usage"`
		Choices []struct {
			Delta struct {
				Image struct {
					URL    string `json:"url"`
					Width  int    `json:"width"`
					Height int    `json:"height"`
				} `json:"image"`
			} `json:"delta"`
		} `json:"choices"`
	}
	// TokenHub bills 15,000 tokens per 1K result. Never deliver an unmetered
	// response, a different checkpoint, or a stream of partial artifacts.
	if status != http.StatusOK || decodeExactJSON(raw, &reply) != nil || len(reply.Error) != 0 ||
		reply.Model != tencentImageVersion || reply.Usage.Tokens != 15000 || len(reply.Choices) != 1 {
		return nil, errors.New("Tencent image response does not match the quote")
	}
	img := reply.Choices[0].Delta.Image
	u, err := url.Parse(img.URL)
	if img.Width != 1024 || img.Height != 1024 || err != nil || u.Scheme != "https" || u.Host != tencentImageHost ||
		u.User != nil || u.Fragment != "" || u.Path == "" {
		return nil, errors.New("invalid Tencent image origin or size")
	}
	result, err := r.downloadProviderPNGOrJPEG(ctx, u, resolved)
	if err != nil || result == nil || len(result.Images) != 1 || result.Images[0].MediaType != "image/png" {
		return nil, errors.New("invalid Tencent image artifact")
	}
	return result, nil
}
