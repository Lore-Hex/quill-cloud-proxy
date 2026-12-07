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
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/asyncjob"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
)

const juiceURL = directproviders.JuiceBaseURL + "/generations"
const JuiceModel = "juice-1"
const MaxPromptCharacters = 32000
const maxReceiptBytes = 8 << 20

type upstreamStatus int

func (s upstreamStatus) Error() string { return fmt.Sprintf("juice: HTTP %d", int(s)) }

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

// Asset URLs are output for the caller. The gateway must never fetch them
// with its Juice credential or use the list length as a billing counter.
type Asset struct {
	URL         string `json:"url"`
	Width       int64  `json:"width"`
	Height      int64  `json:"height"`
	Alt         string `json:"alt"`
	ContentType string `json:"content_type"`
	Bytes       int64  `json:"bytes"`
}

type Artifacts struct {
	HTML   string  `json:"html"`
	Assets []Asset `json:"assets"`
}

type Job struct {
	ID        string     `json:"id"`
	Object    string     `json:"object"`
	Reference string     `json:"external_reference"`
	ClientTag string     `json:"client_user_id"`
	Model     string     `json:"model"`
	Status    string     `json:"status"`
	Usage     *Usage     `json:"usage"`
	Artifacts *Artifacts `json:"artifacts"`
	Warnings  []string   `json:"warnings"`
}

func (j *Juice) request(ctx context.Context, method, url, reference string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+j.key)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", reference)
		req.Header.Set("X-Client-User-Id", reference)
		req.GetBody = nil // never transparently replay a generation
	}
	resp, err := j.http.Do(req)
	if err != nil {
		return nil, errors.New("juice: request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, upstreamStatus(resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReceiptBytes+1))
	if err != nil || len(raw) > maxReceiptBytes {
		return nil, errors.New("juice: invalid response size")
	}
	return raw, nil
}

func decodeJob(raw []byte, reference string) (*Job, error) {
	var job Job
	if err := json.Unmarshal(raw, &job); err != nil {
		return nil, errors.New("juice: invalid JSON")
	}
	if job.Object != "generation" || !jobID.MatchString(job.ID) || job.Model != JuiceModel || job.Reference != reference || job.ClientTag != reference {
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

func (j *Juice) do(ctx context.Context, method, url, reference string, body []byte) (*Job, error) {
	raw, err := j.request(ctx, method, url, reference, body)
	if err != nil {
		return nil, err
	}
	return decodeJob(raw, reference)
}

// Recover locates an ambiguously submitted job using an opaque per-operation
// tag from the durable store, never a user email or an account-wide listing.
// An empty result is inconclusive: it must not trigger resubmission or refund.
func (j *Juice) Recover(ctx context.Context, reference string) (*Job, error) {
	if !operationID.MatchString(reference) {
		return nil, errors.New("juice: invalid job reference")
	}
	q := url.Values{"source": {"api"}, "client_user_id": {reference}, "limit": {"2"}}
	raw, err := j.request(ctx, http.MethodGet, juiceURL+"?"+q.Encode(), reference, nil)
	if err != nil {
		return nil, err
	}
	var page struct {
		Object string            `json:"object"`
		Data   []json.RawMessage `json:"data"`
		Cursor json.RawMessage   `json:"next_cursor"`
	}
	if json.Unmarshal(raw, &page) != nil || page.Object != "list" || len(page.Data) != 1 || string(page.Cursor) != "null" {
		return nil, errors.New("juice: unique job not confirmed")
	}
	return decodeJob(page.Data[0], reference)
}

func ValidPrompt(prompt string) bool {
	return strings.TrimSpace(prompt) != "" && utf8.ValidString(prompt) && utf8.RuneCountInString(prompt) <= MaxPromptCharacters
}

func (j *Juice) Create(ctx context.Context, reference, prompt string) (*Job, error) {
	if !operationID.MatchString(reference) || !ValidPrompt(prompt) {
		return nil, errors.New("juice: invalid generation request")
	}
	body, err := json.Marshal(map[string]any{"model": JuiceModel, "prompt": strings.TrimSpace(prompt),
		"wait": "none", "external_reference": reference})
	if err != nil {
		return nil, err
	}
	job, err := j.do(ctx, http.MethodPost, juiceURL, reference, body)
	var status upstreamStatus
	errors.As(err, &status)
	return job, asyncjob.SubmissionError(err, int(status))
}

// Retrieve accepts only the reference and upstream ID from the caller's
// authenticated job store. HTML is untrusted output, never a same-origin UI.
func (j *Juice) Retrieve(ctx context.Context, reference, id string, artifacts bool) (*Job, error) {
	if !operationID.MatchString(reference) || !jobID.MatchString(id) {
		return nil, errors.New("juice: invalid job reference")
	}
	endpoint := juiceURL + "/" + id
	if artifacts {
		endpoint += "?include=artifacts"
	}
	job, err := j.do(ctx, http.MethodGet, endpoint, reference, nil)
	if err != nil {
		return nil, err
	}
	if job.ID != id {
		return nil, errors.New("juice: returned a different generation")
	}
	if artifacts && job.Status == "completed" {
		if job.Artifacts == nil || strings.TrimSpace(job.Artifacts.HTML) == "" || job.Artifacts.Assets == nil {
			return nil, errors.New("juice: incomplete design artifacts")
		}
		for _, asset := range job.Artifacts.Assets {
			u, err := url.Parse(asset.URL)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return nil, errors.New("juice: invalid hosted image URL")
			}
		}
	}
	return job, nil
}
