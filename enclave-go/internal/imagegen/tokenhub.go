package imagegen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
)

type tokenHubImage struct {
	path, query, origin, format string
	width, limit                int
	exact, edit, long           bool
}

const hiDreamOrigin = "hidream-imagegen-ashburn-1326893053.cos.na-ashburn.myqcloud.com"
const vegaImageOrigin = "data-singapore-1378942524.cos.ap-singapore.myqcloud.com"

var tokenHubImages = map[string]tokenHubImage{
	"hidream-image-o1-1.5":       {"hidream-image/images/generations", "", hiDreamOrigin, "png", 2048, 50000, true, false, false},
	"hidream-image-o1-1.5-edit":  {"hidream-image/images/edits", "", hiDreamOrigin, "png", 2048, 62500, true, true, false},
	"kling-image-v4":             {"kling/image-generation", "kling-image/tasks/", tencentImageHost, "png", 2048, 39375, true, false, false},
	"kling-image-v4-long":        {"kling/long-image-generation", "kling-image/tasks/", tencentImageHost, "png", 1024, 343125, true, false, true},
	"minimax-image-h3":           {"minimax-image/generation", "", "", "png", 1024, 65536, false, false, false},
	"minimax-image-h3-highspeed": {"minimax-image/generation", "", "", "png", 1024, 65536, false, false, false},
	"wand-vega-image-2.0-flash":  {"vega-images/generations", "vega-images/tasks/", vegaImageOrigin, "jpeg", 1024, 65536, false, false, false},
}

func tokenHubSpec(native string) ModelSpec {
	p := tokenHubImages[native]
	s := fixedSquareSpec("tencent/"+native, "tencent", native, p.format, nil)
	s.Pricing = PricingTokenHub
	if p.width == 2048 {
		s.Resolutions = []string{"2K"}
	}
	if p.edit {
		s.MinInputReferences = 1
		s.MaxInputReferences = 1
	}
	if p.long {
		s.AspectRatios = nil
	}
	return s
}

const hubImageBase = "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/"

var hubTaskID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,160}$`)

type hubImageReply struct {
	Error               json.RawMessage
	Model, Size, Status string
	TaskID              string `json:"task_id"`
	OutputFormat        string `json:"output_format"`
	Code                int
	Usage               struct {
		Tokens int `json:"total_tokens"`
	}
	TokenHub struct {
		Tokens int `json:"total_tokens"`
	} `json:"tokenhub_usage"`
	Data []struct {
		ID, Status, URL, Size string
		B64                   string `json:"b64_json"`
		Outputs               []struct{ Type, URL string }
	}
}

func (p tokenHubImage) post(ctx context.Context, r *ResolvedRequest) (*http.Request, error) {
	n, prompt := r.Spec.UpstreamID, r.Request.Prompt
	var body bytes.Buffer
	contentType := "application/json"
	if p.edit {
		if len(r.Request.InputReferences) != 1 {
			return nil, errors.New("one source image is required")
		}
		_, data, err := llm.LoadNormalizedImage(ctx, r.Request.InputReferences[0].ImageURL.URL)
		if err != nil {
			return nil, errors.New("invalid source image")
		}
		writer := multipart.NewWriter(&body)
		for field, val := range map[string]string{"model": n, "prompt": prompt, "size": "2048x2048"} {
			if err := writer.WriteField(field, val); err != nil {
				return nil, err
			}
		}
		part, err := writer.CreateFormFile("image", "input.png")
		if err != nil {
			return nil, err
		}
		if _, err := part.Write(data); err != nil {
			return nil, err
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		contentType = writer.FormDataContentType()
	} else {
		b := map[string]any{"model": n, "prompt": prompt, "size": "1024x1024"}
		switch p.origin {
		case "":
			b["n"], b["response_format"], b["output_format"], b["disable_prompt_enhanced"] = 1, "b64_json", "png", true
		case hiDreamOrigin:
			b["size"] = "2048x2048"
		case tencentImageHost:
			settings := map[string]any{"result_type": "single", "n": 1, "resolution": "2k", "aspect_ratio": "1:1"}
			if p.long {
				settings = map[string]any{"skill": "webpage", "length": "short", "resolution": "1k"}
			}
			b = map[string]any{"model": n, "contents": []map[string]string{{"type": "prompt", "text": prompt}}, "settings": settings}
		}
		if err := json.NewEncoder(&body).Encode(b); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hubImageBase+p.path, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return req, nil
}

func (r *Registry) hubCall(req *http.Request, key string, limit int) ([]byte, error) {
	req.Header.Set("Authorization", "Bearer "+key)
	raw, status, err := r.doLimitedByStatus(req, limit, maxProviderErrorBytes)
	if err != nil {
		return nil, errors.New("Tencent image request failed")
	}
	if status >= 400 && status < 600 {
		return nil, &ProviderError{StatusCode: status, Message: http.StatusText(status)}
	}
	if status != 200 {
		return nil, errors.New("unexpected Tencent image status")
	}
	return raw, nil
}

var badHubImage = errors.New("unexpected Tencent image result or tariff")

func (r *Registry) generateTokenHub(ctx context.Context, q *ResolvedRequest, key string) (*Result, error) {
	p, ok := tokenHubImages[q.Spec.UpstreamID]
	if !ok || q.Format != p.format || q.Resolution != q.Spec.Resolutions[0] || len(q.Request.InputReferences) != q.Spec.MinInputReferences {
		return nil, badHubImage
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := p.post(ctx, q)
	if err != nil {
		return nil, err
	}
	limit := 256 << 10
	if p.origin == "" {
		limit = maxInlineImageResponse
	}
	raw, err := r.hubCall(req, key, limit)
	if err != nil {
		return nil, err
	}
	id := ""
	if p.query != "" {
		var start struct {
			TaskID string `json:"task_id"`
			Data   struct{ ID string }
			Code   int
			Error  json.RawMessage
		}
		if decodeExactJSON(raw, &start) != nil || start.Code != 0 || len(start.Error) > 0 {
			return nil, badHubImage
		}
		id = start.TaskID
		if p.origin == tencentImageHost {
			id = start.Data.ID
		}
		if !hubTaskID.MatchString(id) {
			return nil, badHubImage
		}
	}
	for {
		if id != "" {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
			}
			poll, err := http.NewRequestWithContext(ctx, http.MethodGet, hubImageBase+p.query+id, nil)
			if err != nil {
				return nil, err
			}
			raw, err = r.hubCall(poll, key, limit)
			if err != nil {
				return nil, err
			}
		}
		var reply hubImageReply
		if decodeExactJSON(raw, &reply) != nil || reply.Code != 0 || (len(reply.Error) > 0 && string(reply.Error) != "null") || (reply.Model != "" && reply.Model != q.Spec.UpstreamID) {
			return nil, badHubImage
		}
		if id != "" {
			task, status := reply.TaskID, reply.Status
			if p.origin == tencentImageHost {
				if len(reply.Data) != 1 {
					return nil, badHubImage
				}
				task, status = reply.Data[0].ID, reply.Data[0].Status
			}
			if task != id {
				return nil, badHubImage
			}
			switch status {
			case "submitted", "queued", "pending", "running", "processing", "in_progress":
				continue
			case "succeeded", "completed":
			default:
				return nil, badHubImage
			}
		}
		return r.hubResult(ctx, q, p, reply)
	}
}

func (r *Registry) hubResult(ctx context.Context, q *ResolvedRequest, p tokenHubImage, j hubImageReply) (*Result, error) {
	tokens := j.TokenHub.Tokens
	if p.origin == vegaImageOrigin {
		if tokens != 0 && tokens != j.Usage.Tokens {
			return nil, badHubImage
		}
		tokens = j.Usage.Tokens
	}
	if len(j.Data) != 1 || tokens <= 0 || tokens > p.limit || (p.exact && tokens != p.limit) {
		return nil, badHubImage
	}
	item := j.Data[0]
	var res *Result
	if p.origin == "" {
		if j.OutputFormat != "png" || item.Size != "1024x1024" {
			return nil, badHubImage
		}
		img, err := ValidateImage(item.B64, q.Format)
		if err != nil || validateOutputShape(q, img) != nil {
			return nil, badHubImage
		}
		res = &Result{Created: time.Now().Unix(), Images: []GeneratedImage{*img}}
	} else {
		link := item.URL
		if p.origin == hiDreamOrigin && j.Size != "2048x2048" {
			return nil, badHubImage
		}
		if p.origin == tencentImageHost {
			if len(item.Outputs) != 1 || item.Outputs[0].Type != "image" {
				return nil, badHubImage
			}
			link = item.Outputs[0].URL
		}
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "https" || u.Host != p.origin || u.Fragment != "" || u.User != nil || u.Path == "" {
			return nil, badHubImage
		}
		res, err = r.downloadProviderPNGOrJPEG(ctx, u, q)
		if err != nil {
			return nil, badHubImage
		}
	}
	res.Usage = Usage{OutputTokens: tokens, TotalTokens: tokens}
	return res, nil
}
