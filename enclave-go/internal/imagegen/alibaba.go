package imagegen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

const alibabaImageEndpoint = "https://ws-el6e4bpnggpx7g88.eu-central-1.maas.aliyuncs.com/api/v1/services/aigc/multimodal-generation/generation" // gitleaks:allow public workspace origin

func (r *Registry) generateAlibaba(ctx context.Context, resolved *ResolvedRequest, key string) (*Result, error) {
	spec, ok := Spec(resolved.Request.Model)
	if !ok || spec.Provider != "alibaba" || spec.UpstreamID != resolved.Spec.UpstreamID || resolved.N != 1 ||
		resolved.Resolution != "1K" || resolved.AspectRatio != "1:1" || resolved.Format != "png" || len(resolved.Request.InputReferences) != 0 {
		return nil, errors.New("unsupported Alibaba image parameters")
	}
	payload := map[string]any{
		"model": spec.UpstreamID, "input": map[string]any{"messages": []any{map[string]any{
			"role": "user", "content": []any{map[string]string{"text": resolved.Request.Prompt}},
		}}},
		"parameters": map[string]any{"size": "1024*1024", "n": 1, "watermark": false, "prompt_extend": false},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, alibabaImageEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	raw, code, err := r.doLimited(req, 64<<10)
	if err != nil {
		return nil, errors.New("Alibaba image generation failed")
	}
	if code != http.StatusOK {
		if code < 400 || code > 599 {
			return nil, errors.New("unexpected Alibaba image status")
		}
		return nil, &ProviderError{StatusCode: code, Message: http.StatusText(code)}
	}
	var reply struct {
		Output struct {
			Choices []struct {
				Finish  string `json:"finish_reason"`
				Message struct {
					Content []struct {
						Image string `json:"image"`
					} `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		} `json:"output"`
		Usage struct {
			OutputCount  int  `json:"output_image_count"`
			InputCount   *int `json:"input_image_count"`
			OutputWidth  int  `json:"output_width"`
			OutputHeight int  `json:"output_height"`
			ImageCount   int  `json:"image_count"`
			Width        int  `json:"width"`
			Height       int  `json:"height"`
		} `json:"usage"`
	}
	if decodeExactJSON(raw, &reply) != nil || len(reply.Output.Choices) != 1 {
		return nil, errors.New("invalid Alibaba image response")
	}
	usage := reply.Usage
	count, width, height := usage.OutputCount, usage.OutputWidth, usage.OutputHeight
	if spec.UpstreamID == "qwen-image-2.1-pro" || spec.UpstreamID == "qwen-image-2.1-turbo" {
		count, width, height = usage.ImageCount, usage.Width, usage.Height
	} else if usage.InputCount == nil {
		return nil, errors.New("missing Alibaba input image count")
	}
	choice := reply.Output.Choices[0]
	if count != 1 || width != 1024 || height != 1024 ||
		(usage.InputCount != nil && *usage.InputCount != 0) || choice.Finish != "stop" || len(choice.Message.Content) != 1 {
		return nil, errors.New("Alibaba image response does not match the quote")
	}
	u, err := url.Parse(choice.Message.Content[0].Image)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Host != "dashscope-a717.oss-accelerate.aliyuncs.com" {
		return nil, errors.New("untrusted Alibaba result origin")
	}
	result, err := r.downloadProviderPNGOrJPEG(ctx, u, resolved)
	if err != nil {
		return nil, errors.New("invalid Alibaba image artifact")
	} // Never log a signed URL.
	return result, nil
}
