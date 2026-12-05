// Package design handles native, asynchronous HTML design providers.
package design

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const juiceURL = "https://api.tryjuice.ai/v1/generations"
const JuiceModel = "juice-1"
const maxReceiptBytes = 8 << 20

var jobID = regexp.MustCompile(`^gen_[a-zA-Z0-9_-]{1,128}$`)
var operationID = regexp.MustCompile(`^[a-zA-Z0-9_-]{16,128}$`)

// Juice has no chat or streaming interface. The caller must reserve credit
// and persist its own workspace-scoped operation ID before creating a job.
type Juice struct {
	key  string
	http *http.Client
}

func NewJuice(key string, transport http.RoundTripper) (*Juice, error) {
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("juice: missing credential")
	}
	return &Juice{key, &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

type Usage struct {
	Prompt     *int64 `json:"prompt_tokens"`
	Completion *int64 `json:"completion_tokens"`
	Images     *int64 `json:"images_generated"`
}

type Job struct {
	ID        string `json:"id"`
	Object    string `json:"object"`
	Reference string `json:"external_reference"`
	Model     string `json:"model"`
	Status    string `json:"status"`
	Usage     *Usage `json:"usage"`
	Artifacts *struct {
		HTML string `json:"html"`
	} `json:"artifacts"`
}

func (j *Juice) do(ctx context.Context, method, url, reference string, body []byte) (*Job, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+j.key)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", reference)
		req.GetBody = nil // never transparently replay a generation
	}
	resp, err := j.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("juice: request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("juice: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReceiptBytes+1))
	if err != nil || len(raw) > maxReceiptBytes {
		return nil, errors.New("juice: invalid response size")
	}
	var job Job
	if err := json.Unmarshal(raw, &job); err != nil {
		return nil, errors.New("juice: invalid JSON")
	}
	if job.Object != "generation" || !jobID.MatchString(job.ID) || job.Model != JuiceModel || job.Reference != reference {
		return nil, errors.New("juice: generation identity mismatch")
	}
	switch job.Status {
	case "pending", "processing", "failed", "canceled":
	case "completed":
		if _, err := job.Usage.RetailMicroUSD(); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("juice: unrecognized generation status")
	}
	return &job, nil
}

func (j *Juice) Create(ctx context.Context, reference, prompt string) (*Job, error) {
	prompt = strings.TrimSpace(prompt)
	if !operationID.MatchString(reference) || prompt == "" || !utf8.ValidString(prompt) || utf8.RuneCountInString(prompt) > 32000 {
		return nil, errors.New("juice: invalid generation request")
	}
	body, err := json.Marshal(map[string]any{"model": JuiceModel, "prompt": prompt,
		"wait": "none", "external_reference": reference})
	if err != nil {
		return nil, err
	}
	return j.do(ctx, http.MethodPost, juiceURL, reference, body)
}

// Retrieve accepts only the reference and upstream ID from the caller's
// authenticated job store. HTML is untrusted output, never a same-origin UI.
func (j *Juice) Retrieve(ctx context.Context, reference, id string, artifacts bool) (*Job, error) {
	if !operationID.MatchString(reference) || !jobID.MatchString(id) {
		return nil, errors.New("juice: invalid job reference")
	}
	url := juiceURL + "/" + id
	if artifacts {
		url += "?include=artifacts"
	}
	job, err := j.do(ctx, http.MethodGet, url, reference, nil)
	if err != nil {
		return nil, err
	}
	if job.ID != id {
		return nil, errors.New("juice: returned a different generation")
	}
	if artifacts && job.Status == "completed" && (job.Artifacts == nil || strings.TrimSpace(job.Artifacts.HTML) == "") {
		return nil, errors.New("juice: completed design has no HTML")
	}
	return job, nil
}
