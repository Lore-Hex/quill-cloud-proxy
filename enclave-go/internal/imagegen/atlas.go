package imagegen

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const atlasModelBase = "https://api.atlascloud.ai/api/v1/model/"

var atlasPredictionID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func atlasSpec(id string) ModelSpec {
	spec := fixedSquareSpec(id, "atlas-cloud", id+"/text-to-image", "png", map[string]int{"1k": 85_714})
	spec.NMin, spec.NMax, spec.FixedPerJob = 4, 4, true
	spec.NativeSizes = map[string]string{"1:1": "1024x1024"}
	return spec
}

func validateAtlasPrompt(prompt string) error {
	if utf8.RuneCountInString(prompt) > 1024 {
		return &RequestError{Message: "Atlas Cloud image prompts are limited to 1024 characters", Param: "prompt"}
	}
	// Midjourney interprets switches inside the text, including model, aspect
	// ratio and HD overrides. Only the quoted text-to-image contract is enabled.
	if strings.Contains(prompt, "--") || strings.ContainsAny(prompt, "\u2014\u2013\uff0d") {
		return &RequestError{Message: "Midjourney prompt flags are not supported", Param: "prompt"}
	}
	return nil
}

type atlasResponse struct {
	Code int `json:"code"`
	Data struct {
		ID      string      `json:"id"`
		Model   string      `json:"model"`
		Status  string      `json:"status"`
		Charge  string      `json:"charge_status"`
		Price   json.Number `json:"price"`
		Outputs []string    `json:"outputs"`
	} `json:"data"`
}

func (r *Registry) atlasCall(ctx context.Context, key, path string, payload []byte) (*atlasResponse, error) {
	method, limit := http.MethodGet, maxInlineImageResponse
	if payload != nil {
		method, limit = http.MethodPost, maxProviderErrorBytes
	}
	req, err := http.NewRequestWithContext(ctx, method, atlasModelBase+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	raw, status, err := r.doLimitedByStatus(req, limit, maxProviderErrorBytes)
	if err != nil {
		return nil, fmt.Errorf("Atlas Cloud image request failed: %w", err)
	}
	if status != http.StatusOK {
		return nil, &ProviderError{StatusCode: status, Message: "Atlas Cloud image request failed"}
	}
	var response atlasResponse
	if decodeExactJSON(raw, &response) != nil || response.Code != http.StatusOK {
		return nil, fmt.Errorf("invalid Atlas Cloud image response")
	}
	return &response, nil
}

func (r *Registry) generateAtlas(ctx context.Context, resolved *ResolvedRequest, key string) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	model := resolved.Spec.UpstreamID
	body, err := json.Marshal(map[string]any{
		"model": model, "prompt": resolved.Request.Prompt,
		"aspect_ratio": resolved.AspectRatio, "enable_base64_output": true,
	})
	if err != nil {
		return nil, err
	}
	quote, err := r.atlasCall(ctx, key, "calculate", body)
	if err != nil {
		return nil, err
	}
	price, err := exactUSDMicrodollars(quote.Data.Price)
	if err != nil || price != resolved.FixedProviderCostMicrodollars() {
		return nil, fmt.Errorf("Atlas Cloud image price does not match the catalog")
	}
	job, err := r.atlasCall(ctx, key, "generateImage", body)
	if err != nil {
		return nil, err
	}
	id := job.Data.ID
	if !atlasPredictionID.MatchString(id) || job.Data.Model != model {
		return nil, fmt.Errorf("invalid Atlas Cloud image job")
	}
	for delay := bflInitialPollDelay; ; delay = nextImagePollDelay(delay) {
		if err := waitForImagePoll(ctx, delay); err != nil {
			return nil, err
		}
		// Never send a credential to a provider-supplied polling or artifact URL.
		poll, err := r.atlasCall(ctx, key, "prediction/"+id, nil)
		if err != nil {
			return nil, err
		}
		result, err := poll.result(resolved, id, price)
		if result != nil || err != nil {
			return result, err
		}
	}
}

func (a *atlasResponse) result(resolved *ResolvedRequest, id string, price int) (*Result, error) {
	data := a.Data
	if data.Model != resolved.Spec.UpstreamID || data.ID != id {
		return nil, fmt.Errorf("Atlas Cloud image job identity changed")
	}
	switch data.Status {
	case "created", "pending", "queued", "processing", "running":
		return nil, nil
	case "completed", "succeeded":
		// Atlas can finish rendering before it publishes the final charge.
		if data.Charge == "pending" {
			return nil, nil
		}
	default:
		return nil, fmt.Errorf("Atlas Cloud image generation failed")
	}
	charged, err := exactUSDMicrodollars(data.Price)
	if err != nil || data.Charge != "charged" || charged != price || len(data.Outputs) != resolved.N {
		return nil, fmt.Errorf("Atlas Cloud image charge or count does not match the quote")
	}
	result := &Result{Created: time.Now().Unix(), Images: make([]GeneratedImage, 0, resolved.N)}
	for _, output := range data.Outputs {
		encoded, ok := strings.CutPrefix(output, "data:image/png;base64,")
		if !ok {
			return nil, fmt.Errorf("expected an inline Atlas Cloud PNG")
		}
		img, err := ValidateImage(encoded, resolved.Format)
		if err != nil {
			return nil, err
		}
		if err := validateOutputShape(resolved, img); err != nil {
			return nil, err
		}
		result.Images = append(result.Images, *img)
	}
	return result, nil
}
