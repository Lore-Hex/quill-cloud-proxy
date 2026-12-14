package video

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	defaultFALVideoBaseURL = "https://queue.fal.run"
	falH3MaxModelID        = "minimax/h3-max"
	falH3MaxRoot           = "minimax/h3-max"
	falMagiID              = "sand-ai/magi-2"
	maxFALVideoBytes       = 32 * 1024 * 1024
)

type FALVideoClient struct {
	apiKey  string
	baseURL string
	httpc   *http.Client
}

func NewFALVideoClient(apiKey string, httpc *http.Client) *FALVideoClient {
	return NewFALVideoClientAt(apiKey, defaultFALVideoBaseURL, httpc)
}

func NewFALVideoClientAt(apiKey, baseURL string, httpc *http.Client) *FALVideoClient {
	if httpc == nil {
		httpc = http.DefaultClient
	}
	client := *httpc
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &FALVideoClient{
		apiKey: strings.TrimSpace(apiKey), baseURL: strings.TrimRight(baseURL, "/"), httpc: &client,
	}
}

func (c *FALVideoClient) ID() string    { return "fal" }
func (c *FALVideoClient) Enabled() bool { return c != nil && c.apiKey != "" }

func (c *FALVideoClient) Supports(request *ResolvedRequest) bool {
	if request == nil || request.NegativePrompt != "" || (request.LastFrame != "" && request.FirstFrame == "") {
		return false
	}
	refs := len(request.ReferenceImages) > 0 || request.AudioReference != "" || request.VideoReference != ""
	if request.Model.ID == falMagiID {
		return falMediaAvailable && request.Resolution == "1080p" &&
			(request.UpstreamModel == "" || request.UpstreamModel == falMagiID+"/text-to-video") &&
			request.DurationSeconds >= 4 && request.DurationSeconds <= 30 &&
			(!refs || request.FirstFrame == "") && len(request.ReferenceImages) <= 10 &&
			(request.Seed == nil || (*request.Seed >= 0 && *request.Seed <= 4294967295))
	}
	if request.Model.ID != falH3MaxModelID || refs {
		return false
	}
	switch strings.ToLower(request.Resolution) {
	case "480p", "768p":
		return true
	default:
		return false
	}
}

func (c *FALVideoClient) QuoteResolved(_ context.Context, request *ResolvedRequest) (int, error) {
	if !c.Supports(request) {
		return 0, fmt.Errorf("fal video provider does not support this request")
	}
	if request.Model.ID == falMagiID {
		return staticCustomerQuote(100_000, request.DurationSeconds, 0)
	}
	rate := 50_000
	switch strings.ToLower(request.Resolution) {
	case "480p":
	case "768p":
		rate = 80_000
	default:
		return 0, fmt.Errorf("fal video provider does not support this resolution")
	}
	// Use fal's standard, non-promotional list price. A temporary launch
	// discount must not create an automatic undercharge when it expires.
	return staticCustomerQuote(rate, request.DurationSeconds, 0)
}

func (c *FALVideoClient) QueueResolved(ctx context.Context, request *ResolvedRequest) (*QueueResult, error) {
	if !c.Supports(request) {
		return nil, fmt.Errorf("fal video provider does not support this request")
	}
	root := request.Model.ID
	providerModel := root + "/text-to-video"
	payload := map[string]any{
		"prompt":                request.Prompt,
		"duration":              request.DurationSeconds,
		"enable_safety_checker": true,
	}
	if root == falMagiID {
		payload["generate_audio"] = request.GenerateAudio
		payload["aspect_ratio"] = request.AspectRatio
		if len(request.ReferenceImages) > 0 || request.AudioReference != "" || request.VideoReference != "" {
			providerModel = root + "/reference-to-video"
			if len(request.ReferenceImages) > 0 {
				payload["reference_image_urls"] = request.ReferenceImages
			}
			if request.AudioReference != "" {
				payload["reference_audio_urls"] = []string{request.AudioReference}
			}
			if request.VideoReference != "" {
				payload["reference_video_urls"] = []string{request.VideoReference}
			}
		}
	} else {
		payload["resolution"] = strings.ToUpper(request.Resolution)
		payload["prompt_expansion_mode"] = "balanced"
		payload["sync_mode"] = true
		if request.FirstFrame == "" {
			payload["aspect_ratio"] = request.AspectRatio
		}
	}
	if request.Seed != nil {
		payload["seed"] = *request.Seed
	}
	if request.FirstFrame != "" {
		providerModel = root + "/image-to-video"
		payload["image_url"] = request.FirstFrame
		if request.LastFrame != "" {
			payload["end_image_url"] = request.LastFrame
		}
	}
	resp, err := c.request(ctx, http.MethodPost, "/"+providerModel, payload)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := requireProviderSuccess(c.ID(), resp); err != nil {
		return nil, err
	}
	var body struct {
		RequestID string `json:"request_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&body); err != nil || !validFALRequestID(body.RequestID) {
		return nil, fmt.Errorf("fal video queue: invalid response")
	}
	return &QueueResult{ProviderModel: providerModel, QueueID: body.RequestID}, nil
}

// PollModels advertises only models that require explicit worker negotiation.
// Legacy models continue to use the original claim protocol.
func (r *Registry) PollModels() []string {
	if _, enabled := r.Provider("fal"); enabled && falMediaAvailable {
		return []string{falMagiID}
	}
	return nil
}

func (c *FALVideoClient) Retrieve(ctx context.Context, providerModel string, queueID string) (*PollResult, error) {
	var root string
	switch providerModel {
	case falH3MaxRoot + "/text-to-video", falH3MaxRoot + "/image-to-video":
		root = falH3MaxRoot
	case falMagiID + "/text-to-video", falMagiID + "/image-to-video", falMagiID + "/reference-to-video":
		if !falMediaAvailable {
			return nil, fmt.Errorf("fal video retrieve: media not supported on this worker")
		}
		root = falMagiID
	default:
		// A newer worker can own this model. This is not a provider rejection:
		// a permanent HTTPError would refund and fail the job on every worker.
		return nil, fmt.Errorf("fal video retrieve: model not supported on this worker")
	}
	queueID = strings.TrimSpace(queueID)
	if !validFALRequestID(queueID) {
		return nil, fmt.Errorf("fal video retrieve: invalid request id")
	}
	resp, err := c.request(ctx, http.MethodGet, "/"+root+"/requests/"+queueID+"/status", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := requireProviderSuccess(c.ID(), resp); err != nil {
		return nil, err
	}
	var statusBody struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&statusBody); err != nil {
		return nil, fmt.Errorf("fal video retrieve: invalid status response")
	}
	status := strings.ToUpper(strings.TrimSpace(statusBody.Status))
	switch status {
	case "IN_QUEUE", "IN_PROGRESS", "PENDING", "PROCESSING", "RUNNING", "QUEUED":
		return &PollResult{State: PollProcessing, ProviderStatus: status}, nil
	case "FAILED", "CANCELLED", "CANCELED", "EXPIRED":
		return &PollResult{State: PollFailed, ProviderStatus: status}, nil
	case "COMPLETED", "SUCCEEDED":
		return c.retrieveCompleted(ctx, root, queueID, status)
	default:
		return nil, fmt.Errorf("fal video retrieve: unknown status")
	}
}

func (c *FALVideoClient) retrieveCompleted(ctx context.Context, root, queueID, status string) (*PollResult, error) {
	resp, err := c.request(ctx, http.MethodGet, "/"+root+"/requests/"+queueID, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := requireProviderSuccess(c.ID(), resp); err != nil {
		return nil, err
	}
	var body struct {
		Video struct {
			URL         string `json:"url"`
			ContentType string `json:"content_type"`
			FileSize    int64  `json:"file_size"`
		} `json:"video"`
	}
	const maxJSONBytes = maxFALVideoBytes*4/3 + 1024*1024
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBytes+1)).Decode(&body); err != nil {
		return nil, fmt.Errorf("fal video retrieve: invalid result response")
	}
	if root == falMagiID {
		if body.Video.ContentType != "video/mp4" || body.Video.FileSize <= 0 || body.Video.FileSize > maxMagiBytes || !validMagiURL(body.Video.URL) {
			return nil, falPermanentResultError()
		}
		return &PollResult{State: PollCompleted, ProviderStatus: status, DownloadURL: body.Video.URL}, nil
	}
	if body.Video.ContentType != "video/mp4" || body.Video.FileSize <= 0 || body.Video.FileSize > maxFALVideoBytes {
		return nil, falPermanentResultError()
	}
	const prefix = "data:video/mp4;base64,"
	rawURL := strings.TrimSpace(body.Video.URL)
	encoded := strings.TrimPrefix(rawURL, prefix)
	if encoded == rawURL || encoded == "" || len(encoded) > base64.StdEncoding.EncodedLen(maxFALVideoBytes) {
		return nil, falPermanentResultError()
	}
	decodedSize, err := io.Copy(
		io.Discard,
		io.LimitReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(encoded)), maxFALVideoBytes+1),
	)
	if err != nil || decodedSize != body.Video.FileSize {
		return nil, falPermanentResultError()
	}
	return &PollResult{
		State: PollCompleted, ProviderStatus: status,
		Body: io.NopCloser(base64.NewDecoder(base64.StdEncoding, strings.NewReader(encoded))), ContentType: "video/mp4",
	}, nil
}

func (c *FALVideoClient) Complete(context.Context, string, string) error { return nil }

func falPermanentResultError() error {
	return &HTTPError{Provider: "fal", Status: http.StatusBadGateway, Retryable: false}
}

func (c *FALVideoClient) request(ctx context.Context, method, path string, payload map[string]any) (*http.Response, error) {
	if !c.Enabled() {
		return nil, fmt.Errorf("fal video provider is not configured")
	}
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Key "+c.apiKey)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
		if method == http.MethodPost && strings.HasPrefix(path, "/"+falMagiID+"/") {
			// MAGI returns a CDN file, not an inline result. Limit its lifetime
			// to the download window and opt out of fal's payload history.
			req.Header.Set("X-Fal-Object-Lifecycle-Preference", `{"expiration_duration_seconds":86400}`)
			req.Header.Set("X-Fal-Store-IO", "0")
		}
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fal video request failed: %w", err)
	}
	return resp, nil
}

func validFALRequestID(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '-' || char == '_' {
			continue
		}
		return false
	}
	return true
}
