// Package speech normalizes the OpenRouter/OpenAI speech contract without
// forwarding prompt content to the control plane or arbitrary provider URLs.
package speech

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const MaxAudioBytes = 64 << 20

type Spec struct {
	Provider, Upstream string
	Voices, Formats    []string
	MaxCharacters      int
	MinSpeed, MaxSpeed float64
}

func (s Spec) TokenBilled() bool { return s.Provider == "google-ai-studio" }

const GeminiInputLimit = 8192
const GeminiOutputLimit = 16384

var geminiVoices = strings.Fields("Zephyr Puck Charon Kore Fenrir Leda Orus Aoede Callirrhoe Autonoe Enceladus Iapetus Umbriel Algieba Despina Erinome Algenib Rasalgethi Laomedeia Achernar Alnilam Schedar Gacrux Pulcherrima Achird Zubenelgenubi Vindemiatrix Sadachbia Sadaltager Sulafat")

var elevenLabsVoices = []string{
	"JBFqnCBsd6RMkjVDRZzb", // George
	"EXAVITQu4vr4xnSDxMaL", // Sarah
	"Xb7hH8MSUJpSbSDYk0k2", // Alice
	"XrExE9yKIg1WjnnlVkGX", // Matilda
	"hpp4J3VqNfWAUOO0d1Us", // Bella
	"cgSgspJ2msm6clMCkdW9", // Jessica
	"FGY2WhTYpPnrIDTdsKH5", // Laura
	"pFZP5JQG7iQjIQuC4Bku", // Lily
}

var Models = map[string]Spec{
	"tencent/mureka-music-v9.5":           {"tencent", "mureka-music-v9.5", []string{"instrumental"}, []string{"mp3"}, 256, 1, 1},
	"fish-audio/s3-pro":                   {"fish-audio", "s3-pro", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"fish-audio/s2-pro":                   {"fish-audio", "s2-pro", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"fish-audio/s2.1-pro":                 {"fish-audio", "s2.1-pro", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"fish-audio/drama-3":                  {"fish-audio", "drama-3", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"google/gemini-2.5-flash-tts":         {"google-ai-studio", "gemini-2.5-flash-preview-tts", geminiVoices, []string{"pcm"}, 8192, 1, 1},
	"google/gemini-2.5-pro-tts":           {"google-ai-studio", "gemini-2.5-pro-preview-tts", geminiVoices, []string{"pcm"}, 8192, 1, 1},
	"google/gemini-3.1-flash-tts-preview": {"google-ai-studio", "gemini-3.1-flash-tts-preview", geminiVoices, []string{"pcm"}, 8192, 1, 1},
	"minimax/speech-2.8-hd":               {"minimax", "speech-2.8-hd", []string{miniMaxVoice}, []string{"mp3"}, 256, 1, 1},
	"minimax/speech-2.8-turbo":            {"minimax", "speech-2.8-turbo", []string{miniMaxVoice}, []string{"mp3"}, 256, 1, 1},
	"elevenlabs/eleven-v4":                {"elevenlabs", "eleven_v4", elevenLabsVoices, []string{"pcm", "mp3"}, 10000, 1, 1},
	"elevenlabs/eleven-v4-turbo":          {"elevenlabs", "eleven_v4_turbo", elevenLabsVoices, []string{"pcm", "mp3"}, 5000, 1, 1},
	"elevenlabs/eleven-v3-conversational": {"elevenlabs", "eleven_v3_conversational", elevenLabsVoices, []string{"pcm", "mp3"}, 5000, 1, 1},
	"elevenlabs/eleven-flash-v2":          {"elevenlabs", "eleven_flash_v2", elevenLabsVoices, []string{"pcm", "mp3"}, 30000, 1, 1},

	"hexgrad/kokoro-82m":                 {"deepinfra", "hexgrad/Kokoro-82M", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"sesame/csm-1b":                      {"deepinfra", "sesame/csm-1b", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"resembleai/chatterbox-turbo":        {"deepinfra", "ResembleAI/chatterbox-turbo", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"resembleai/chatterbox-multilingual": {"deepinfra", "ResembleAI/chatterbox-multilingual", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"inworld-ai/realtime-tts-2":          {"deepinfra", "inworld-ai/realtime-tts-2", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"canopylabs/orpheus-3b-0.1-ft":       {"deepinfra", "canopylabs/orpheus-3b-0.1-ft", []string{"default"}, []string{"wav"}, 256, 1, 1},
	"qwen/qwen3-tts":                     {"tinfoil", "qwen3-tts", strings.Fields("aiden dylan eric ono_anna ryan serena sohee uncle_fu vivian"), []string{"wav"}, 4096, 1, 1},
	"mistralai/voxtral-4b-tts-2603":      {"tinfoil", "voxtral-tts", strings.Fields("neutral_female neutral_male casual_female casual_male cheerful_female ar_male de_female de_male es_female es_male fr_female fr_male hi_female hi_male it_female it_male nl_female nl_male pt_female pt_male"), []string{"wav"}, 4096, 1, 1},
	"x-ai/grok-voice-tts-1.0":            {"grok", "grok-voice-tts-1.0", []string{"eve", "ara", "rex", "sal", "leo"}, []string{"mp3", "pcm"}, 60000, 0.7, 1.5},
	"mistralai/voxtral-mini-tts-2603":    {"mistral", "voxtral-mini-tts-2603", []string{"en_paul_neutral"}, []string{"mp3"}, 10000, 1, 1},
	"mistralai/voxtral-mini-tts-3":       {"mistral", "voxtral-mini-tts-3", []string{"en_paul_neutral"}, []string{"mp3"}, 4096, 1, 1},
	"google/gemini-3.8-flash-tts":        {"google-ai-studio", "gemini-3.8-flash-tts", geminiVoices, []string{"pcm", "wav"}, 8192, 1, 1},
	"google/gemini-3.8-flash-lite-tts":   {"google-ai-studio", "gemini-3.8-flash-lite-tts", geminiVoices, []string{"pcm", "wav"}, 8192, 1, 1},
	"elevenlabs/eleven-v3":               {"elevenlabs", "eleven_v3", elevenLabsVoices, []string{"pcm", "mp3"}, 5000, 1, 1},
	"elevenlabs/eleven-multilingual-v2":  {"elevenlabs", "eleven_multilingual_v2", elevenLabsVoices, []string{"pcm", "mp3"}, 10000, 1, 1},
	"elevenlabs/eleven-flash-v2.5":       {"elevenlabs", "eleven_flash_v2_5", elevenLabsVoices, []string{"pcm", "mp3"}, 40000, 1, 1},
	"elevenlabs/eleven-turbo-v2.5":       {"elevenlabs", "eleven_turbo_v2_5", elevenLabsVoices, []string{"pcm", "mp3"}, 40000, 1, 1},
	"microsoft/mai-voice-2.1":            {"azure", "MAI-Voice-2.1", []string{"en-US-Harper", "en-US-Grant"}, []string{"pcm", "mp3"}, 5000, 1, 1},
	"microsoft/mai-voice-2.1-flash":      {"azure", "MAI-Voice-2.1-Flash", []string{"en-US-Harper", "en-US-Grant"}, []string{"pcm", "mp3"}, 5000, 1, 1},
}

type Request struct {
	Model     string                 `json:"model"`
	Input     string                 `json:"input"`
	Voice     string                 `json:"voice"`
	Format    string                 `json:"response_format,omitempty"`
	Speed     *float64               `json:"speed,omitempty"`
	Provider  *types.ProviderRouting `json:"provider,omitempty"`
	User      string                 `json:"user,omitempty"`
	SessionID string                 `json:"session_id,omitempty"`
	Metadata  map[string]any         `json:"metadata,omitempty"`
	Tags      *types.RequestTags     `json:"tags,omitempty"`
}

type RequestError struct{ Param, Message string }

func (e *RequestError) Error() string { return e.Message }

func Parse(raw []byte) (*Request, error) {
	if !utf8.Valid(raw) {
		return nil, &RequestError{"input", "request must be valid UTF-8"}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var req Request
	if err := d.Decode(&req); err != nil {
		return nil, &RequestError{"", "invalid or unsupported speech request field"}
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, &RequestError{"", "request must contain one JSON object"}
	}
	spec, ok := Models[req.Model]
	if !ok {
		return nil, &RequestError{"model", "model does not support speech"}
	}
	if strings.TrimSpace(req.Input) == "" || utf8.RuneCountInString(req.Input) > spec.MaxCharacters {
		return nil, &RequestError{"input", "input must be non-empty text within the model character limit"}
	}
	if spec.Music() && req.Voice == "" {
		req.Voice = "instrumental"
	}
	if !slices.Contains(spec.Voices, req.Voice) {
		return nil, &RequestError{"voice", "unsupported voice; see the model's supported_voices"}
	}
	if spec.Provider == "minimax" && !miniMaxBillableText(req.Input) {
		return nil, &RequestError{"input", "These MiniMax routes support printable ASCII text only"}
	}
	if req.Format == "" {
		req.Format = "pcm"
		if spec.Provider == "tinfoil" || spec.Provider == "deepinfra" || spec.Provider == "fish-audio" {
			req.Format = "wav"
		}
		if spec.Provider == "minimax" || spec.Music() {
			req.Format = "mp3"
		}
	}
	if !slices.Contains(spec.Formats, req.Format) {
		return nil, &RequestError{"response_format", "unsupported response_format; see the model's response_formats"}
	}
	if req.Speed == nil {
		speed := 1.0
		req.Speed = &speed
	}
	if *req.Speed < spec.MinSpeed || *req.Speed > spec.MaxSpeed {
		return nil, &RequestError{"speed", "speed is outside this model's supported range"}
	}
	// Never silently forward unpriced options, voice cloning, or URL inputs.
	if req.Provider != nil && req.Provider.Options != nil {
		return nil, &RequestError{"provider.options", "speech provider options are not supported"}
	}
	return &req, nil
}

type Result struct {
	Audio                     []byte
	ContentType               string
	InputTokens, OutputTokens int
}
type ProviderError struct{ Status int }

func (e *ProviderError) Error() string { return "speech provider failed" }

// ErrNotConfigured means this gateway holds no key for the model's provider.
var ErrNotConfigured = errors.New("speech provider is not configured")

// ResponseError is an answer the provider called a success but whose audio or
// usage failed our checks. Err says which check, never any of the content.
type ResponseError struct{ Err error }

func (e *ResponseError) Error() string { return e.Err.Error() }
func (e *ResponseError) Unwrap() error { return e.Err }

type Client struct {
	artifactClient    func(*http.Client, string) (*http.Client, error)
	http              *http.Client
	keys              map[string]string
	tinfoilHTTPClient func() (*http.Client, error)
}

func (c *Client) WithArtifactClient(factory func(*http.Client, string) (*http.Client, error)) *Client {
	c.artifactClient = factory
	return c
}

// WithTinfoilAttestation configures the verified transport at startup. There is
// deliberately no ordinary HTTPS fallback when verification is unavailable.
func (c *Client) WithTinfoilAttestation(getter func() (*http.Client, error)) *Client {
	c.tinfoilHTTPClient = getter
	return c
}

func New(client *http.Client, keys map[string]string) *Client {
	copyClient := *client
	copyClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	copyClient.Timeout = 3 * time.Minute
	return &Client{http: &copyClient, keys: keys}
}

func (c *Client) Generate(ctx context.Context, req *Request) (*Result, error) {
	spec, ok := Models[req.Model]
	if !ok {
		return nil, errors.New("unknown speech model")
	}
	key := c.keys[spec.Provider]
	if key == "" {
		return nil, ErrNotConfigured
	}
	if spec.Music() {
		return c.generateMusic(ctx, spec, req, key)
	}
	if spec.Provider == "minimax" {
		return c.generateMiniMax(ctx, spec, req, key)
	}
	if spec.Provider == "fish-audio" && (req.Format != "wav" || req.Voice != "default" || req.Speed == nil || *req.Speed != 1) {
		return nil, errors.New("invalid Fish speech options")
	}
	url := "https://api.x.ai/v1/tts"
	body := map[string]any{
		"text": req.Input, "voice_id": req.Voice, "language": "auto",
		"speed": *req.Speed, "output_format": map[string]any{"codec": req.Format, "sample_rate": 24000},
	}
	if spec.Provider == "mistral" {
		url = "https://api.mistral.ai/v1/audio/speech"
		body = map[string]any{"model": spec.Upstream, "input": req.Input, "voice_id": req.Voice, "response_format": req.Format}
	}
	if spec.Provider == "deepinfra" {
		if req.Format != "wav" || req.Voice != "default" || *req.Speed != 1 {
			return nil, errors.New("unsupported DeepInfra speech settings")
		}
		url = "https://api.deepinfra.com/v1/inference/" + spec.Upstream
		field := "text"
		if spec.Upstream == "canopylabs/orpheus-3b-0.1-ft" {
			field = "input"
		}
		body = map[string]any{field: req.Input, "output_format": "wav"}
	}
	if spec.Provider == "tinfoil" {
		url = "https://inference.tinfoil.sh/v1/audio/speech"
		body = map[string]any{"model": spec.Upstream, "input": req.Input, "voice": req.Voice}
	}
	if spec.Provider == "elevenlabs" {
		format := "pcm_24000"
		if req.Format == "mp3" {
			format = "mp3_44100_128"
		}
		url = "https://api.elevenlabs.io/v1/text-to-speech/" + req.Voice + "?output_format=" + format
		body = map[string]any{"text": req.Input, "model_id": spec.Upstream}
	}
	legacy := spec.TokenBilled() && strings.Contains(spec.Upstream, "preview")
	if spec.Provider == "fish-audio" {
		url = "https://api.fish.audio/v1/tts"
		body = map[string]any{"text": req.Input, "format": "wav"}
	} else if legacy {
		url = "https://generativelanguage.googleapis.com/v1beta/models/" + spec.Upstream + ":generateContent"
		body = map[string]any{
			"contents": []any{map[string]any{"parts": []any{map[string]any{"text": req.Input}}}},
			"generationConfig": map[string]any{"maxOutputTokens": GeminiOutputLimit, "responseModalities": []string{"AUDIO"},
				"speechConfig": map[string]any{"voiceConfig": map[string]any{"prebuiltVoiceConfig": map[string]string{"voiceName": req.Voice}}}},
		}
	} else if spec.TokenBilled() {
		url = "https://generativelanguage.googleapis.com/v1beta/interactions"
		mimeType := "audio/l16"
		if req.Format == "wav" {
			mimeType = "audio/wav"
		}
		body = map[string]any{
			"model": spec.Upstream, "store": false,
			"input":             []any{map[string]any{"type": "user_input", "content": []any{map[string]any{"type": "text", "text": req.Input}}}},
			"response_format":   map[string]any{"type": "audio", "mime_type": mimeType, "sample_rate": 24000},
			"generation_config": map[string]any{"speech_config": []any{map[string]any{"voice": req.Voice}}, "max_output_tokens": GeminiOutputLimit},
		}
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, errors.New("invalid speech request")
	}
	if spec.Provider == "azure" {
		url = "https://eastus2.tts.speech.microsoft.com/cognitiveservices/v1"
		var ssml bytes.Buffer
		ssml.WriteString(`<speak version="1.0" xmlns="http://www.w3.org/2001/10/synthesis" xml:lang="en-US"><voice name="`)
		_ = xml.EscapeText(&ssml, []byte(req.Voice+":"+spec.Upstream))
		ssml.WriteString(`">`)
		_ = xml.EscapeText(&ssml, []byte(req.Input))
		ssml.WriteString(`</voice></speak>`)
		encoded = ssml.Bytes()
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(encoded))
	if err != nil {
		return nil, errors.New("invalid speech endpoint")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if spec.Provider == "fish-audio" {
		httpReq.Header.Set("model", spec.Upstream)
	}
	if spec.TokenBilled() {
		httpReq.Header.Set("x-goog-api-key", key)
	} else if spec.Provider == "elevenlabs" {
		httpReq.Header.Set("xi-api-key", key)
	} else if spec.Provider == "azure" {
		httpReq.Header.Set("Ocp-Apim-Subscription-Key", key)
		httpReq.Header.Set("Content-Type", "application/ssml+xml")
		format := "raw-24khz-16bit-mono-pcm"
		if req.Format == "mp3" {
			format = "audio-24khz-160kbitrate-mono-mp3"
		}
		httpReq.Header.Set("X-Microsoft-OutputFormat", format)
	} else {
		httpReq.Header.Set("Authorization", "Bearer "+key)
	}
	client := c.http
	if spec.Provider == "tinfoil" {
		if c.tinfoilHTTPClient == nil || ctx.Err() != nil {
			return nil, errors.New("speech attestation unavailable")
		}
		verified, err := c.tinfoilHTTPClient()
		if err != nil || verified == nil || verified.Transport == nil {
			return nil, errors.New("speech attestation unavailable")
		}
		copyClient := *verified
		copyClient.Timeout = 3 * time.Minute
		copyClient.CheckRedirect = c.http.CheckRedirect
		client = &copyClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, errors.New("speech provider unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &ProviderError{Status: resp.StatusCode}
	}
	result, err := readAudio(resp, req, spec, legacy)
	if err != nil {
		return nil, &ResponseError{Err: err}
	}
	return result, nil
}

// readAudio checks a successful answer and takes the audio out of it. Mistral
// wraps audio in base64 JSON; xAI returns binary. It is buffered before
// charging so truncated/error payloads cannot become successful generations.
func readAudio(resp *http.Response, req *Request, spec Spec, legacy bool) (*Result, error) {
	limit := int64(MaxAudioBytes)
	if spec.Provider == "mistral" || spec.Provider == "deepinfra" || spec.TokenBilled() {
		limit = MaxAudioBytes*4/3 + 65536
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid speech response")
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, errors.New("invalid speech content type")
	}
	if spec.TokenBilled() {
		if mediaType != "application/json" {
			return nil, errors.New("invalid speech response type")
		}
		if legacy {
			return decodePreviewAudio(data, spec)
		}
		return decodeGeminiAudio(data, spec, req.Format)
	}
	if spec.Provider == "fish-audio" {
		if mediaType != "audio/wav" || !finishFishWAV(data) {
			return nil, errors.New("invalid Fish WAV")
		}
		return &Result{Audio: data, ContentType: "audio/wav"}, nil
	}
	if spec.Provider == "deepinfra" {
		var envelope struct {
			Audio           string `json:"audio"`
			InputCharacters int    `json:"input_character_length"`
		}
		if mediaType != "application/json" || json.Unmarshal(data, &envelope) != nil ||
			envelope.InputCharacters != utf8.RuneCountInString(req.Input) {
			return nil, errors.New("DeepInfra speech usage mismatch")
		}
		encoded := strings.TrimPrefix(envelope.Audio, "data:audio/wav;base64,")
		if len(encoded) > base64.StdEncoding.EncodedLen(MaxAudioBytes) {
			return nil, errors.New("oversized DeepInfra speech audio")
		}
		audio, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(audio) > MaxAudioBytes || !validWAV(audio) {
			return nil, errors.New("invalid DeepInfra speech WAV")
		}
		return &Result{Audio: audio, ContentType: "audio/wav"}, nil
	}
	if spec.Provider == "tinfoil" {
		if (mediaType != "audio/wav" && mediaType != "audio/x-wav") || !validWAV(data) {
			return nil, errors.New("invalid speech WAV response")
		}
		return &Result{Audio: data, ContentType: "audio/wav"}, nil
	}
	if spec.Provider == "mistral" {
		if mediaType != "application/json" {
			return nil, errors.New("invalid speech response type")
		}
		var envelope struct {
			Audio string `json:"audio_data"`
		}
		if json.Unmarshal(data, &envelope) != nil {
			return nil, errors.New("invalid speech envelope")
		}
		data, err = base64.StdEncoding.Strict().DecodeString(envelope.Audio)
		if err != nil {
			return nil, errors.New("invalid speech encoding")
		}
	} else if (req.Format == "mp3" && mediaType != "audio/mpeg") || (req.Format == "pcm" && mediaType != "audio/pcm" && !(spec.Provider == "azure" && (mediaType == "application/octet-stream" || mediaType == "audio/basic"))) {
		return nil, errors.New("speech content type mismatch")
	}
	if len(data) == 0 || len(data) > MaxAudioBytes {
		return nil, errors.New("empty or oversized audio")
	}
	if req.Format == "mp3" {
		if len(data) < 4 || !(bytes.HasPrefix(data, []byte("ID3")) || (data[0] == 0xff && data[1]&0xe0 == 0xe0)) {
			return nil, errors.New("invalid MP3 response")
		}
		return &Result{Audio: data, ContentType: "audio/mpeg"}, nil
	}
	if len(data)%2 != 0 {
		return nil, errors.New("invalid PCM response")
	}
	return &Result{Audio: data, ContentType: "audio/pcm;rate=24000;channels=1"}, nil
}
