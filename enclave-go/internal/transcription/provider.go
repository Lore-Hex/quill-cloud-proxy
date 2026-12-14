package transcription

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strconv"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

type Client struct {
	http        *http.Client
	keys        map[string]string
	chirpToken  func(context.Context) (string, error)
	tinfoil     func() (*http.Client, error)
	privatemode func() (*http.Client, error)
}

func New(client *http.Client, keys map[string]string, tinfoil func() (*http.Client, error)) *Client {
	return &Client{http: client, keys: keys, tinfoil: tinfoil}
}

func (c *Client) WithPrivatemodeAttestation(get func() (*http.Client, error)) *Client {
	c.privatemode = get
	return c
}

func (c *Client) WithChirpToken(get func(context.Context) (string, error)) *Client {
	c.chirpToken = get
	return c
}

type ProviderError struct{ Status int }

func (e *ProviderError) Error() string { return "transcription provider failed" }

func (c *Client) Transcribe(ctx context.Context, req *Request) (map[string]any, error) {
	spec, ok := Models[req.Model]
	if !ok || (spec.Provider == "google-cloud-speech" && c.chirpToken == nil) || (spec.Provider != "google-cloud-speech" && c.keys[spec.Provider] == "") {
		return nil, errors.New("transcription credentials unavailable")
	}
	client := c.http
	if spec.Confidential() {
		get := c.tinfoil
		if spec.Provider == "privatemode" {
			get = c.privatemode
		}
		if get == nil {
			return nil, errors.New("transcription attestation unavailable")
		}
		verified, err := get()
		if err != nil || verified == nil {
			return nil, errors.New("transcription attestation failed")
		}
		client = verified
	}
	if client == nil {
		return nil, errors.New("transcription transport unavailable")
	}
	bounded := *client
	bounded.Timeout = 3 * time.Minute
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if spec.Provider == "google-cloud-speech" {
		return transcribeChirp(ctx, &bounded, c.chirpToken, req, spec)
	}
	if spec.TokenBilled() {
		if spec.Provider == "google-ai-studio" {
			return transcribeGemini(ctx, &bounded, c.keys[spec.Provider], req, spec)
		}
		return transcribeTokenBilled(ctx, &bounded, c.keys[spec.Provider], req, spec)
	}
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	fileField := "file"
	if spec.basicBatch() && !req.batchOptionsAllowed() {
		return nil, errors.New("unsupported transcription options")
	}
	if spec.Provider == "deepinfra" {
		// The model is pinned in the native URL, not supplied as form data.
		fileField = "audio"
		if req.Format != "json" || req.Prompt != "" || req.Language != "" || req.Temperature != nil || req.Diarize || len(req.Keyterms) != 0 || len(req.Timestamps) != 0 {
			return nil, errors.New("unsupported native transcription options")
		}
	} else if spec.Provider == "meta" {
		if req.AudioFormat != "wav" {
			return nil, errors.New("Meta requires normalized WAV")
		}
		fileField = "audio"
		settings, err := w.CreatePart(textproto.MIMEHeader{
			"Content-Disposition": {`form-data; name="request"`}, "Content-Type": {"application/json"},
		})
		if err != nil {
			return nil, err
		}
		if err := json.NewEncoder(settings).Encode(map[string]string{"model": spec.Upstream, "audioEncoding": "WAV", "mode": "PUSH_TO_TALK"}); err != nil {
			return nil, err
		}
	} else if spec.Provider == "fish-audio" {
		fileField = "audio"
		_ = w.WriteField("diarize", "false")
	} else if spec.Provider == "elevenlabs" {
		_ = w.WriteField("model_id", spec.Upstream)
	} else {
		_ = w.WriteField("model", spec.Upstream)
	}
	if spec.Provider == "cohere" {
		// Request duration internally. The public JSON response is text only.
		_ = w.WriteField("language", "auto")
		_ = w.WriteField("response_format", "verbose_json")
	} else if spec.Provider != "mistral" && spec.Provider != "deepinfra" && spec.Provider != "elevenlabs" && !spec.reportsDuration() {
		_ = w.WriteField("response_format", req.Format)
	}
	if req.Language != "" {
		_ = w.WriteField("language", req.Language)
	}
	if req.Prompt != "" {
		_ = w.WriteField("prompt", req.Prompt)
	}
	if req.Temperature != nil {
		_ = w.WriteField("temperature", strconv.FormatFloat(*req.Temperature, 'f', -1, 64))
	}
	for _, granularity := range req.Timestamps {
		field := "timestamp_granularities[]"
		if spec.Provider == "mistral" {
			field = "timestamp_granularities"
		}
		_ = w.WriteField(field, granularity)
	}
	if req.Diarize {
		_ = w.WriteField("diarize", "true")
	}
	for _, term := range req.Keyterms {
		_ = w.WriteField("context_bias", term)
	}
	var file io.Writer
	var err error
	if spec.basicBatch() {
		mimeType := map[string]string{"mp3": "audio/mpeg", "wav": "audio/wav"}[req.AudioFormat]
		if mimeType == "" {
			return nil, errors.New("unsupported transcription file type")
		}
		file, err = w.CreatePart(textproto.MIMEHeader{
			"Content-Disposition": {`form-data; name="` + fileField + `"; filename="audio.` + req.AudioFormat + `"`},
			"Content-Type":        {mimeType},
		})
	} else {
		file, err = w.CreateFormFile(fileField, "audio."+req.AudioFormat)
	}
	if err != nil {
		return nil, errors.New("transcription upload encoding failed")
	}
	_, _ = file.Write(req.Audio)
	_ = w.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL, &body)
	if err != nil {
		return nil, errors.New("transcription endpoint configuration failed")
	}
	if spec.Provider == "elevenlabs" {
		request.Header.Set("xi-api-key", c.keys[spec.Provider])
	} else {
		request.Header.Set("Authorization", "Bearer "+c.keys[spec.Provider])
	}
	request.Header.Set("Content-Type", w.FormDataContentType())
	request.Header.Set("Accept", "application/json")
	if spec.Provider == "fish-audio" {
		request.Header.Set("model", spec.Upstream)
	}
	response, err := bounded.Do(request)
	if err != nil {
		return nil, errors.New("transcription transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, &ProviderError{response.StatusCode}
	}
	const responseLimit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
	if err != nil || len(data) > responseLimit {
		return nil, errors.New("invalid transcription response size")
	}
	var upstream map[string]json.RawMessage
	if json.Unmarshal(data, &upstream) != nil {
		return nil, errors.New("invalid transcription JSON")
	}
	var text string
	if spec.reportsDuration() {
		var seconds float64
		var returnedModel string
		if spec.Provider == "meta" {
			var ms int
			if json.Unmarshal(upstream["audioDurationMs"], &ms) != nil {
				return nil, errors.New("missing transcription duration")
			}
			seconds = float64(ms) / 1000
			upstream["text"] = upstream["transcript"]
		} else if json.Unmarshal(upstream["duration"], &seconds) != nil {
			return nil, errors.New("missing transcription duration")
		}
		if decide.CheckNoDuplicateKeys(data) != nil || req.DurationMS < 1 || req.DurationMS > MaxDurationMS || seconds <= 0 ||
			math.Ceil(seconds) != float64(req.WholeSeconds()) ||
			(upstream["model"] != nil && (json.Unmarshal(upstream["model"], &returnedModel) != nil || returnedModel != spec.Upstream)) {
			return nil, errors.New("transcription provider duration or identity mismatch")
		}
	}
	if spec.UsesProviderSeconds() {
		// The control plane quotes whole seconds. Never settle the quoted
		// amount when the provider reports a different or missing meter.
		var meter struct {
			Type    string `json:"type"`
			Seconds int    `json:"seconds"`
		}
		var returnedModel string
		if decide.CheckNoDuplicateKeys(data) != nil ||
			req.DurationMS < 1 || req.DurationMS > MaxDurationMS ||
			json.Unmarshal(upstream["usage"], &meter) != nil || meter.Type != "duration" || meter.Seconds != req.WholeSeconds() ||
			(upstream["model"] != nil && (json.Unmarshal(upstream["model"], &returnedModel) != nil || returnedModel != spec.Upstream)) {
			return nil, errors.New("transcription provider duration or identity mismatch")
		}
	}
	if upstream["text"] == nil || bytes.Equal(upstream["text"], []byte("null")) || json.Unmarshal(upstream["text"], &text) != nil {
		return nil, errors.New("missing transcription text")
	}
	// Silence legitimately produces empty text. Never forward request echoes,
	// arbitrary top-level response fields, headers, or upstream error bodies.
	result := map[string]any{"text": text}
	if req.Format == "verbose_json" {
		result["task"], result["duration"] = "transcribe", float64(req.DurationMS)/1000
		for _, field := range []string{"language", "segments", "words"} {
			if value := upstream[field]; value != nil {
				var decoded any
				if json.Unmarshal(value, &decoded) != nil {
					return nil, errors.New("invalid transcription details")
				}
				result[field] = decoded
			}
		}
		if spec.Provider == "mistral" && len(req.Timestamps) == 1 && req.Timestamps[0] == "word" {
			segments, ok := result["segments"].([]any)
			if !ok {
				return nil, errors.New("provider omitted word timestamps")
			}
			words := make([]map[string]any, 0, len(segments))
			for _, value := range segments {
				segment, ok := value.(map[string]any)
				if !ok {
					return nil, errors.New("invalid word timestamp")
				}
				words = append(words, map[string]any{"word": segment["text"], "start": segment["start"], "end": segment["end"]})
			}
			result["words"] = words
		}
		for _, granularity := range req.Timestamps {
			field := "segments"
			if granularity == "word" {
				field = "words"
			}
			if _, ok := result[field].([]any); !ok {
				if _, converted := result[field].([]map[string]any); converted {
					continue
				}
				return nil, errors.New("provider omitted requested timestamps")
			}
		}
	}
	return result, nil
}
