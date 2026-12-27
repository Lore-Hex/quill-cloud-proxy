package imagegen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"
)

const (
	tencentImageEndpoint    = "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/hunyuan-image/v35-generation"
	tencentImageHost        = "aigc-output-image-hk-1326893053.cos.ap-hongkong.myqcloud.com"
	tencentImageVersion     = "HY-Image-3.5-Preview-4090-Tob-v1.1"
	tencentGAEndpoint       = "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/hunyuan-image/generation"
	tencentGAHost           = "cos.tj-global.qq.com"
	tencentGAVersion        = "HY-Image-3.5-Tob-v1.0"
	tencentSeedreamEndpoint = "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/si-image/generation"
)

// TokenHub's synchronous PNG checkpoints differ from BytePlus's 2K JPEG route.
var tencentSeedream = map[string]struct {
	checkpoint string
	tokens     int
}{
	"seedream-image-v5.0-flash": {"doubao-seedream-5-0-flash-260915", 11250},
	"seedream-image-v5.5":       {"doubao-seedream-5-5-261028", 12500},
}

func validateSeedreamPrompt(prompt string) error {
	if utf8.RuneCountInString(prompt) > 600 {
		return &RequestError{Message: "Tencent Seedream supports up to 600 characters", Param: "prompt"}
	}
	return nil
}

func (r *Registry) generateTencent(ctx context.Context, resolved *ResolvedRequest, key string) (*Result, error) {
	spec, ok := Spec(resolved.Request.Model)
	if ok && spec.Pricing == PricingTokenHub && spec.Provider == "tencent" && resolved.Spec.UpstreamID == spec.UpstreamID && resolved.N == 1 {
		return r.generateTokenHub(ctx, resolved, key)
	}
	if !ok || spec.Provider != "tencent" || spec.UpstreamID != resolved.Spec.UpstreamID || resolved.N != 1 ||
		resolved.Resolution != "1K" || resolved.AspectRatio != "1:1" || resolved.Format != "png" || len(resolved.Request.InputReferences) != 0 {
		return nil, errors.New("unsupported Tencent image parameters")
	}
	seedream, inline := tencentSeedream[spec.UpstreamID]
	endpoint, host, version := tencentImageEndpoint, tencentImageHost, tencentImageVersion
	payload := map[string]any{
		"model": spec.UpstreamID, "size": "1024x1024",
		"messages": []any{map[string]any{"role": "user", "content": []any{map[string]string{"type": "text", "text": resolved.Request.Prompt}}}},
	}
	limit := 64 << 10
	switch {
	case inline:
		if err := validateSeedreamPrompt(resolved.Request.Prompt); err != nil {
			return nil, err
		}
		endpoint, limit = tencentSeedreamEndpoint, maxInlineImageResponse
		payload = map[string]any{
			"model": spec.UpstreamID, "prompt": resolved.Request.Prompt,
			"size": "1024x1024", "output_format": "png", "response_format": "b64_json",
		}
	case spec.UpstreamID == "hy-image-v3.5-preview":
	case spec.UpstreamID == "hy-image-v3.5":
		endpoint, host, version = tencentGAEndpoint, tencentGAHost, tencentGAVersion
		payload["task_type"] = "text2image"
		payload["allow_auto_multi"] = false
		payload["messages"] = []map[string]string{{"role": "user", "content": resolved.Request.Prompt}}
	default:
		return nil, errors.New("unsupported Tencent image model")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	raw, status, err := r.doLimitedByStatus(req, limit, 64<<10)
	if err != nil {
		return nil, errors.New("Tencent image request failed")
	}
	if status >= 400 && status <= 599 {
		return nil, &ProviderError{StatusCode: status, Message: http.StatusText(status)}
	}
	if inline {
		if status != http.StatusOK {
			return nil, errors.New("unexpected Tencent Seedream status")
		}
		return decodeSeedream(raw, resolved, seedream.checkpoint, seedream.tokens)
	}
	var reply struct {
		Model         string `json:"model"`
		Status        string `json:"status"`
		UpstreamUsage struct {
			Tokens int `json:"total_tokens"`
		} `json:"usage"`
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
		reply.Model != version || reply.Usage.Tokens != 15000 || len(reply.Choices) != 1 ||
		(spec.UpstreamID == "hy-image-v3.5" && (reply.Status != "succeeded" || reply.UpstreamUsage.Tokens != reply.Usage.Tokens)) {
		return nil, errors.New("Tencent image response does not match the quote")
	}
	img := reply.Choices[0].Delta.Image
	u, err := url.Parse(img.URL)
	if img.Width != 1024 || img.Height != 1024 || err != nil || u.Scheme != "https" || u.Host != host ||
		u.User != nil || u.Fragment != "" || u.Path == "" {
		return nil, errors.New("invalid Tencent image origin or size")
	}
	result, err := r.downloadProviderPNGOrJPEG(ctx, u, resolved)
	if err != nil || result == nil || len(result.Images) != 1 || result.Images[0].MediaType != "image/png" {
		return nil, errors.New("invalid Tencent image artifact")
	}
	return result, nil
}

func decodeSeedream(raw []byte, resolved *ResolvedRequest, checkpoint string, tokens int) (*Result, error) {
	var reply struct {
		Model string          `json:"model"`
		Error json.RawMessage `json:"error"`
		Usage struct {
			Tokens int `json:"total_tokens"`
		} `json:"tokenhub_usage"`
		Data []struct {
			Image  string          `json:"b64_json"`
			Size   string          `json:"size"`
			Format string          `json:"output_format"`
			Error  json.RawMessage `json:"error"`
		} `json:"data"`
	}
	if decodeExactJSON(raw, &reply) != nil || reply.Model != checkpoint || len(reply.Error) != 0 ||
		reply.Usage.Tokens != tokens || len(reply.Data) != 1 {
		return nil, errors.New("Tencent Seedream response does not match the quote")
	}
	item := reply.Data[0]
	if item.Format != "png" || item.Size != "1024x1024" || len(item.Error) != 0 {
		return nil, errors.New("unexpected Tencent Seedream image metadata")
	}
	image, err := ValidateImage(item.Image, resolved.Format)
	if err != nil || image.MediaType != "image/png" || validateOutputShape(resolved, image) != nil {
		return nil, errors.New("invalid Tencent Seedream output")
	}
	return &Result{Created: time.Now().Unix(), Images: []GeneratedImage{*image}}, nil
}
