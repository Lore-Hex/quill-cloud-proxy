package imagegen

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
)

func TestNanoBanana3OnlyQualifiedSizes(t *testing.T) {
	const prefix = `{"model":"google/gemini-nano-banana-3","prompt":"blue"`
	for field, units := range map[string]int{"": 1120, `,"resolution":"2K"`: 1680, `,"size":"2048x2048"`: 1680} {
		r, err := Parse([]byte(prefix + field + "}"))
		if err != nil || r.Spec.UpstreamID != "gemini-nano-banana-3" || r.BilledGeminiOutputTokens() != units || r.MaxOutputTokens() != units {
			t.Fatalf("%s: unexpected quote: %+v, %v", field, r, err)
		}
	}
	for _, field := range []string{`"resolution":"512"`, `"resolution":"4K"`, `"size":"4096x4096"`, `"size":"512x512"`, `"size":"1376x768"`, `"aspect_ratio":"16:9"`, `"n":2`, `"input_references":[{}]`} {
		if _, err := Parse([]byte(prefix + "," + field + "}")); err == nil {
			t.Errorf("accepted %s", field)
		}
	}
}

func TestGeminiSquareOnly(t *testing.T) {
	for _, name := range []string{"gemini-3.1-flash-lite-image", "gemini-3-pro-image"} {
		prefix := `{"model":"google/` + name + `","prompt":"blue"`
		r, err := Parse([]byte(prefix + "}"))
		if err != nil || r.Spec.UpstreamID != name || r.MaxOutputTokens() != 1120 || r.BilledGeminiOutputTokens() != 1120 {
			t.Fatal(name, err)
		}
		for _, option := range []string{`"resolution":"2K"`, `"size":"2048x2048"`, `"aspect_ratio":"16:9"`, `"n":2`} {
			if _, err := Parse([]byte(prefix + "," + option + "}")); err == nil {
				t.Fatal(option)
			}
		}
	}
}

func TestModelRegistryIsExactAndDefensivelyCopied(t *testing.T) {
	want := []string{
		"black-forest-labs/flux-1-dev",
		"black-forest-labs/flux-1-kontext-max",
		"black-forest-labs/flux-1-kontext-pro",
		"black-forest-labs/flux-1-krea-dev",
		"black-forest-labs/flux-1.1-pro",
		"black-forest-labs/flux-2-dev",
		"black-forest-labs/flux-2-flex",
		"black-forest-labs/flux-2-klein-4b",
		"black-forest-labs/flux-2-klein-4b-base",
		"black-forest-labs/flux-2-klein-9b",
		"black-forest-labs/flux-2-klein-9b-base",
		"black-forest-labs/flux-2-max",
		"black-forest-labs/flux-2-pro",
		"black-forest-labs/flux-3-1-image",
		"black-forest-labs/flux-3-image",
		"black-forest-labs/flux-3-image-klein",
		"black-forest-labs/flux.1-schnell",
		"bytedance-seed/seedream-4.5",
		"bytedance-seed/seedream-5-0-flash",
		"bytedance-seed/seedream-5-0-pro",
		"decart/lucy-image-2",
		"fal/flux-1-schnell",
		"fal/flux-1-srpo",
		"fal/flux-2-flash",
		"fal/flux-2-turbo",
		"google/gemini-3-pro-image",
		"google/gemini-3.1-flash-image",
		"google/gemini-3.1-flash-image-preview",
		"google/gemini-3.1-flash-lite-image",
		"google/gemini-nano-banana-3",
		"ideogram/ideogram-v4",
		"ideogram/ideogram-v4-fast",
		"ideogram/ideogram-v4-instant",
		"krea/krea-2-large",
		"krea/krea-2-medium",
		"krea/krea-2-medium-turbo",
		"krea/krea-2-turbo",
		"krea/krea-3",
		"midjourney/niji-8",
		"midjourney/v8.1",
		"midjourney/v8.2",
		"openai/gpt-image-1",
		"openai/gpt-image-1-mini",
		"openai/gpt-image-2",
		"openai/gpt-image-2.5-flare",
		"openai/gpt-image-2.5-sunburst",
		"openai/gpt-image-2.6-flare",
		"openai/gpt-image-2.6-sunburst",
		"qwen/qwen-image",
		"qwen/qwen-image-2.1-pro",
		"qwen/qwen-image-2.1-turbo",
		"qwen/qwen-image-2512",
		"qwen/qwen-image-3",
		"qwen/qwen-image-3-pro",
		"recraft/recraft-v4.1-flash-v2",
		"recraft/recraftv2",
		"recraft/recraftv3",
		"recraft/recraftv4",
		"recraft/recraftv4_1",
		"recraft/recraftv4_1_pro",
		"recraft/recraftv4_1_utility",
		"recraft/recraftv4_1_utility_pro",
		"recraft/recraftv4_pro",
		"riverflow/riverflow-2-fast",
		"tencent/hidream-image-o1-1.5",
		"tencent/hidream-image-o1-1.5-edit",
		"tencent/hy-image-v3.5",
		"tencent/hy-image-v3.5-preview",
		"tencent/kling-image-v4",
		"tencent/kling-image-v4-long",
		"tencent/minimax-image-h3",
		"tencent/minimax-image-h3-highspeed",
		"tencent/seedream-image-v5.0-flash",
		"tencent/seedream-image-v5.5",
		"tencent/wand-vega-image-2.0-flash",
		"tongyi-mai/z-image-turbo",
		"tongyi-mai/z-image-turbo-tiling",
		"x-ai/grok-imagine-image-2.0",
		"x-ai/grok-imagine-image-quality",
	}
	if got := ModelIDs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("model ids = %#v, want %#v", got, want)
	}
	spec, ok := Spec("openai/gpt-image-2")
	if !ok {
		t.Fatal("missing GPT Image 2 spec")
	}
	spec.AspectRatios[0] = "mutated"
	again, _ := Spec("openai/gpt-image-2")
	if again.AspectRatios[0] == "mutated" {
		t.Fatal("caller mutated the registry")
	}
}

func TestMaximumOutputReservationsComeFromTheResolvedModel(t *testing.T) {
	for _, tt := range []struct {
		body string
		want int
	}{
		{body: `{"model":"google/gemini-3.1-flash-image","prompt":"cat","resolution":"2K"}`, want: 1680},
		{body: `{"model":"openai/gpt-image-2","prompt":"cat","n":3}`, want: 24_000},
		{body: `{"model":"x-ai/grok-imagine-image-2.0","prompt":"cat"}`, want: 1},
	} {
		resolved, err := Parse([]byte(tt.body))
		if err != nil {
			t.Fatal(err)
		}
		if got := resolved.MaxOutputTokens(); got != tt.want {
			t.Fatalf("MaxOutputTokens() = %d, want %d for %s", got, tt.want, tt.body)
		}
	}
}

func TestParseUsesModelSpecForNormalizedParameters(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		wantRes     string
		wantAspect  string
		wantQuality string
		wantFormat  string
		wantQuote   int
		wantParam   string
	}{
		{
			name:    "gemini native pixels",
			body:    `{"model":"google/gemini-3.1-flash-image","prompt":"cat","size":"2752x1536","quality":"high"}`,
			wantRes: "2K", wantAspect: "16:9",
		},
		{
			name:      "gemini size conflict",
			body:      `{"model":"google/gemini-3.1-flash-image","prompt":"cat","size":"2K","resolution":"1K"}`,
			wantParam: "size",
		},
		{
			name:       "openai normalized",
			body:       `{"model":"openai/gpt-image-2","prompt":"cat","aspect_ratio":"16:9","quality":"high","output_format":"webp","background":"opaque","output_compression":72,"n":10,"provider":{"options":{"openai":{"moderation":"auto"}}}}`,
			wantAspect: "16:9", wantQuality: "high", wantFormat: "webp",
		},
		{
			name:       "openai explicit pixels",
			body:       `{"model":"openai/gpt-image-2","prompt":"cat","size":"1536x864"}`,
			wantAspect: "16:9", wantQuality: "auto", wantFormat: "png",
		},
		{
			name:      "openai references not advertised",
			body:      `{"model":"openai/gpt-image-1","prompt":"cat","input_references":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}`,
			wantParam: "input_references",
		},
		{
			name:      "transparent jpeg conflict",
			body:      `{"model":"openai/gpt-image-1","prompt":"cat","background":"transparent","output_format":"jpeg"}`,
			wantParam: "background",
		},
		{
			name:    "grok defaults",
			body:    `{"model":"x-ai/grok-imagine-image-2.0","prompt":"cat"}`,
			wantRes: "1K", wantAspect: "auto", wantQuality: "medium", wantQuote: 63_300,
		},
		{
			name:    "grok low 2k",
			body:    `{"model":"x-ai/grok-imagine-image-2.0","prompt":"cat","resolution":"2k","quality":"low"}`,
			wantRes: "2K", wantAspect: "auto", wantQuality: "low", wantQuote: 63_300,
		},
		{
			name:       "recraft fixed price",
			body:       `{"model":"recraft/recraftv4_1","prompt":"cat"}`,
			wantRes:    "1K",
			wantAspect: "1:1",
			wantQuote:  36_925,
		},
		{
			name:       "bfl fixed price",
			body:       `{"model":"black-forest-labs/flux-2-klein-4b","prompt":"cat"}`,
			wantRes:    "1K",
			wantAspect: "1:1",
			wantFormat: "jpeg",
			wantQuote:  14_770,
		},
		{
			name:       "nscale per megapixel fixed price",
			body:       `{"model":"black-forest-labs/flux.1-schnell","prompt":"cat"}`,
			wantRes:    "1K",
			wantAspect: "1:1",
			wantFormat: "png",
			wantQuote:  1_440,
		},
		{
			name:       "krea fixed price",
			body:       `{"model":"krea/krea-2-medium","prompt":"cat"}`,
			wantRes:    "1K",
			wantAspect: "1:1",
			wantQuote:  31_650,
		},
		{
			name:      "decart requires a reference",
			body:      `{"model":"decart/lucy-image-2","prompt":"edit it"}`,
			wantParam: "input_references",
		},
		{
			name:    "decart fixed price",
			body:    `{"model":"decart/lucy-image-2","prompt":"edit it","resolution":"480p","input_references":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aW1hZ2U="}}]}`,
			wantRes: "480p", wantQuote: 10_550,
		},
		{
			name:    "decart resolution is case insensitive",
			body:    `{"model":"decart/lucy-image-2","prompt":"edit it","resolution":"720P","input_references":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aW1hZ2U="}}]}`,
			wantRes: "720p", wantQuote: 21_100,
		},
		{
			name:      "unknown passthrough",
			body:      `{"model":"openai/gpt-image-2","prompt":"cat","provider":{"options":{"openai":{"secret":true}}}}`,
			wantParam: "provider.options.openai.secret",
		},
		{
			name:       "completion-only streaming",
			body:       `{"model":"openai/gpt-image-2","prompt":"cat","stream":true}`,
			wantAspect: "auto", wantQuality: "auto", wantFormat: "png",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse([]byte(tt.body))
			if tt.wantParam != "" {
				if err == nil {
					t.Fatalf("expected error, got %#v", got)
				}
				requestErr, ok := err.(*RequestError)
				if !ok || requestErr.Param != tt.wantParam {
					t.Fatalf("error = %#v, want param %q", err, tt.wantParam)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if got.Resolution != tt.wantRes || got.AspectRatio != tt.wantAspect ||
				got.Quality != tt.wantQuality || got.Format != tt.wantFormat {
				t.Fatalf("resolved = res=%q aspect=%q quality=%q format=%q", got.Resolution, got.AspectRatio, got.Quality, got.Format)
			}
			if quote := got.FixedCustomerCostMicrodollars(); quote != tt.wantQuote {
				t.Fatalf("quote = %d, want %d", quote, tt.wantQuote)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestNativeProviderTranslationAndValidatedResponse(t *testing.T) {
	for _, tt := range []struct {
		name       string
		request    string
		wantHost   string
		wantBody   map[string]any
		managedKey string
		wantMedia  string
		width      int
		height     int
	}{
		{
			name:     "openai",
			request:  `{"model":"openai/gpt-image-2","prompt":"cat","aspect_ratio":"16:9","quality":"high","output_format":"png","output_compression":72,"n":2,"provider":{"options":{"openai":{"moderation":"auto"}}}}`,
			wantHost: "api.openai.com", managedKey: "openai-key", wantMedia: "image/png",
			width: 1536, height: 864,
			wantBody: map[string]any{"model": "gpt-image-2", "prompt": "cat", "n": float64(2), "size": "1536x864", "quality": "high", "output_format": "png", "moderation": "auto"},
		},
		{
			name:     "xai",
			request:  `{"model":"x-ai/grok-imagine-image-2.0","prompt":"cat","resolution":"2K","quality":"low","aspect_ratio":"3:2"}`,
			wantHost: "api.x.ai", managedKey: "xai-key", wantMedia: "image/png",
			width: 2496, height: 1664,
			wantBody: map[string]any{"model": "grok-imagine-image-2.0", "prompt": "cat", "n": float64(1), "response_format": "b64_json", "resolution": "2k", "quality": "low", "aspect_ratio": "3:2"},
		},
		{
			name:     "recraft",
			request:  `{"model":"recraft/recraftv4_1","prompt":"cat"}`,
			wantHost: "external.api.recraft.ai", managedKey: "recraft-key", wantMedia: "image/png",
			width: 1024, height: 1024,
			wantBody: map[string]any{"model": "recraftv4_1", "prompt": "cat", "n": float64(1), "response_format": "b64_json", "size": "1024x1024"},
		},
		{
			name:     "nscale",
			request:  `{"model":"black-forest-labs/flux.1-schnell","prompt":"cat"}`,
			wantHost: "inference.api.nscale.com", managedKey: "nscale-key", wantMedia: "image/png",
			width: 1024, height: 1024,
			wantBody: map[string]any{"model": "black-forest-labs/FLUX.1-schnell", "prompt": "cat", "n": float64(1), "size": "1024x1024"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resolved, err := Parse([]byte(tt.request))
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != tt.wantHost {
					t.Fatalf("host = %q", req.URL.Host)
				}
				if req.Header.Get("Authorization") != "Bearer "+tt.managedKey {
					t.Fatalf("authorization header missing")
				}
				if req.Header.Get("Idempotency-Key") != "image-one" {
					t.Fatalf("idempotency = %q", req.Header.Get("Idempotency-Key"))
				}
				var body map[string]any
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(body, tt.wantBody) {
					t.Fatalf("body = %#v, want %#v", body, tt.wantBody)
				}
				payload, _ := json.Marshal(map[string]any{
					"created": 123, "data": []map[string]any{{"b64_json": testPNG(t, tt.width, tt.height)}},
					"usage": map[string]any{"input_tokens": 7, "output_tokens": 11, "total_tokens": 18},
				})
				return &http.Response{
					StatusCode: 200, Body: io.NopCloser(bytes.NewReader(payload)), Header: make(http.Header),
				}, nil
			})}
			keys := ProviderKeys{}
			switch resolved.Spec.Provider {
			case "openai":
				keys.OpenAI = tt.managedKey
			case "grok":
				keys.XAI = tt.managedKey
			case "recraft":
				keys.Recraft = tt.managedKey
			case "nscale":
				keys.Nscale = tt.managedKey
			default:
				t.Fatalf("unhandled provider %q", resolved.Spec.Provider)
			}
			result, err := NewRegistry(keys, client).Generate(context.Background(), resolved, "", "image-one")
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if len(result.Images) != 1 || result.Images[0].MediaType != tt.wantMedia ||
				result.Usage.InputTokens != 7 || result.Usage.OutputTokens != 11 {
				t.Fatalf("result = %#v", result)
			}
		})
	}
}

func TestBFLUsesProviderReturnedRegionalPollingURL(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"black-forest-labs/flux-2-klein-4b","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		response := func(status int, body []byte) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
		}
		switch requests {
		case 1:
			if req.Method != http.MethodPost || req.URL.String() != "https://api.bfl.ai/v1/flux-2-klein-4b" {
				t.Fatalf("submit request = %s %s", req.Method, req.URL)
			}
			if req.Header.Get("x-key") != "bfl-key" || req.Header.Get("Idempotency-Key") != "bfl-one" {
				t.Fatalf("submit headers = %#v", req.Header)
			}
			return response(200, []byte(`{"id":"job-one","polling_url":"https://api.eu2.bfl.ai/v1/get_result?id=job-one"}`))
		case 2:
			if req.Method != http.MethodGet || req.URL.String() != "https://api.eu2.bfl.ai/v1/get_result?id=job-one" {
				t.Fatalf("poll request = %s %s", req.Method, req.URL)
			}
			if req.Header.Get("x-key") != "bfl-key" {
				t.Fatalf("poll x-key = %q", req.Header.Get("x-key"))
			}
			return response(200, []byte(`{"status":"Ready","result":{"sample":"https://delivery.eu2.bfl.ai/generated/job-one.jpg?sig=short-lived"}}`))
		case 3:
			if req.Method != http.MethodGet || req.URL.Host != "delivery.eu2.bfl.ai" {
				t.Fatalf("download request = %s %s", req.Method, req.URL)
			}
			return response(200, testJPEGBytes(t, 1024, 1024))
		default:
			t.Fatalf("unexpected request %d: %s", requests, req.URL)
			return nil, nil
		}
	})}
	result, err := NewRegistry(ProviderKeys{BFL: "bfl-key"}, client).Generate(
		t.Context(), resolved, "", "bfl-one",
	)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if requests != 3 || len(result.Images) != 1 || result.Images[0].MediaType != "image/jpeg" {
		t.Fatalf("requests=%d result=%#v", requests, result)
	}
}

func TestBFLPollingBacksOffAcrossTransientStatus(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"black-forest-labs/flux-3-image-klein","prompt":"blue square"}`))
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		response := func(status int, body []byte) (*http.Response, error) {
			return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
		}
		switch requests {
		case 1:
			if req.Method != http.MethodPost || req.URL.String() != "https://api.bfl.ai/v1/flux-3-image-klein" {
				t.Fatal("wrong submit method or native route")
			}
			return response(200, []byte(`{"id":"job-one","polling_url":"https://api.bfl.ai/v1/get_result?id=job-one"}`))
		case 2:
			return response(http.StatusTooManyRequests, []byte(`{"message":"slow down"}`))
		case 3:
			return response(200, []byte(`{"status":"Reasoning"}`))
		case 4:
			return response(200, []byte(`{"status":"Generating"}`))
		case 5:
			return response(200, []byte(`{"status":"Ready","result":{"sample":"https://delivery.bfl.ai/generated/job-one.jpg"}}`))
		case 6:
			return response(200, testJPEGBytes(t, 1024, 1024))
		default:
			t.Fatalf("unexpected request %d: %s", requests, req.URL)
			return nil, nil
		}
	})}
	result, err := NewRegistry(ProviderKeys{BFL: "bfl-key"}, client).Generate(
		t.Context(), resolved, "", "bfl-retry",
	)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 6 || len(result.Images) != 1 {
		t.Fatalf("requests=%d result=%#v", requests, result)
	}
}

func TestFlux3ImageRejectsUnqualifiedQuoteBeforePolling(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"black-forest-labs/flux-3-image","prompt":"blue square"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, quote := range []string{"null", "0", "5.8", `"4.8"`} {
		t.Run(quote, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodPost || req.URL.Path != "/v1/flux-3-image" {
					t.Fatal("unexpected poll or wrong model")
				}
				var body map[string]any
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil || body["grounding"] != "off" || body["width"] != float64(1024) || body["height"] != float64(1024) || body["output_format"] != nil {
					t.Fatal("invalid fixed-price request")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"test","cost":` + quote + `}`))}, nil
			})}
			_, err := NewRegistry(ProviderKeys{BFL: "test"}, client).Generate(t.Context(), resolved, "", "")
			if err == nil || !strings.Contains(err.Error(), "quote") {
				t.Fatalf("expected quote rejection, got %v", err)
			}
		})
	}
}

func TestBFL31QualityQuote(t *testing.T) {
	r, err := Parse([]byte(`{"model":"black-forest-labs/flux-3-1-image","prompt":"blue square"}`))
	if err != nil {
		t.Fatalf("wrong contract: %v", err)
	}
	if got := r.FixedCustomerCostMicrodollars(); got != 31650 {
		t.Errorf("wrong customer cost: got %d, want 31650", got)
	}
	for _, tc := range []struct {
		quote string
		valid bool
	}{{"3", true}, {"1.5", false}, {"6", false}, {"0.75", false}, {`"3"`, false}, {"null", false}} {
		t.Run(tc.quote, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				var body map[string]any
				if req.Method != "POST" || req.URL.String() != "https://api.bfl.ai/v1/flux-3.1-image" || json.NewDecoder(req.Body).Decode(&body) != nil || body["mode"] != "quality" || body["grounding"] != "off" || body["resolution"] != "1k" || body["aspect_ratio"] != "1:1" || body["output_format"] != "png" || len(body) != 6 {
					t.Fatal("wrong model or request shape")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"one","polling_url":"https://invalid.example/","cost":` + tc.quote + `}`))}, nil
			})}
			_, err := NewRegistry(ProviderKeys{BFL: "test"}, client).Generate(t.Context(), r, "", "")
			// A matching quote advances to polling-URL validation, never to the network.
			if err == nil || strings.Contains(err.Error(), "quote") == tc.valid {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestBFLDoesNotRetryDeniedEgress(t *testing.T) {
	// The real guard rejects this before DNS or any network connection.
	response, denied := llm.NewProviderHTTPClient().Get("https://unapproved.invalid/")
	if response != nil {
		_ = response.Body.Close()
	}
	if !llm.IsProviderEgressDenied(denied) {
		t.Fatalf("expected egress policy error, got %v", denied)
	}
	resolved, err := Parse([]byte(`{"model":"black-forest-labs/flux-2-klein-4b","prompt":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.Method == http.MethodPost {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"id":"job-one","polling_url":"https://api.bfl.ai/v1/get_result?id=job-one"}`)),
				Header:     make(http.Header),
			}, nil
		}
		return nil, denied
	})}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	_, err = NewRegistry(ProviderKeys{BFL: "bfl-key"}, client).Generate(ctx, resolved, "", "bfl-denied")
	if !llm.IsProviderEgressDenied(err) || requests != 2 {
		t.Fatalf("policy error retried or hidden: requests=%d err=%v", requests, err)
	}
}

func TestBFLRejectsUntrustedOrMismatchedPollingURLs(t *testing.T) {
	for _, raw := range []string{
		"https://evil.example/v1/get_result?id=job-one",
		"http://api.eu2.bfl.ai/v1/get_result?id=job-one",
		"https://api.eu2.bfl.ai/v1/other?id=job-one",
		"https://api.eu2.bfl.ai/v1/get_result?id=another",
		"https://api.eu2.bfl.ai/v1/get_result?id=job-one&next=https://evil.example",
		"https://api.eu2.bfl.ai:8443/v1/get_result?id=job-one",
		"https://user@api.eu2.bfl.ai/v1/get_result?id=job-one",
	} {
		if got, err := validateBFLPollingURL(raw, "job-one"); err == nil {
			t.Fatalf("accepted polling URL %q as %q", raw, got)
		}
	}
	got, err := validateBFLPollingURL("https://api.eu2.bfl.ai/v1/get_result?id=job-one", "job-one")
	if err != nil || got == "" {
		t.Fatalf("rejected valid polling URL: got=%q err=%v", got, err)
	}
}

func TestDecartUsesValidatedMultipartImageInput(t *testing.T) {
	input := testPNG(t, 8, 8)
	resolved, err := Parse([]byte(`{"model":"decart/lucy-image-2","prompt":"make it blue","resolution":"480p","input_references":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + input + `"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.String() != "https://api.decart.ai/v1/generate/lucy-image-2" {
			t.Fatalf("request = %s %s", req.Method, req.URL)
		}
		if req.Header.Get("X-API-KEY") != "decart-key" || req.Header.Get("Idempotency-Key") != "decart-one" {
			t.Fatalf("headers = %#v", req.Header)
		}
		_, params, parseErr := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		reader := multipart.NewReader(req.Body, params["boundary"])
		fields := map[string][]byte{}
		for {
			part, nextErr := reader.NextPart()
			if nextErr == io.EOF {
				break
			}
			if nextErr != nil {
				t.Fatal(nextErr)
			}
			fields[part.FormName()], nextErr = io.ReadAll(part)
			if nextErr != nil {
				t.Fatal(nextErr)
			}
		}
		if string(fields["prompt"]) != "make it blue" || string(fields["resolution"]) != "480p" {
			t.Fatalf("multipart fields = %#v", fields)
		}
		if _, _, decodeErr := image.DecodeConfig(bytes.NewReader(fields["data"])); decodeErr != nil {
			t.Fatalf("data field is not a normalized image: %v", decodeErr)
		}
		output, _ := base64.StdEncoding.DecodeString(testPNG(t, 512, 512))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(output)), Header: make(http.Header)}, nil
	})}
	result, err := NewRegistry(ProviderKeys{Decart: "decart-key"}, client).Generate(
		t.Context(), resolved, "", "decart-one",
	)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(result.Images) != 1 || result.Images[0].MediaType != "image/png" {
		t.Fatalf("result = %#v", result)
	}
}

func TestKreaSubmitsPollsAndDownloadsModelResult(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"krea/krea-2-medium","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	dataURL := "data:image/png;base64," + testPNG(t, 1024, 1024)
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		response := func(status int, value any) (*http.Response, error) {
			body, _ := json.Marshal(value)
			return &http.Response{
				StatusCode: status,
				Body:       io.NopCloser(bytes.NewReader(body)),
				Header:     make(http.Header),
			}, nil
		}
		switch requests {
		case 1:
			if req.Method != http.MethodPost || req.URL.String() != "https://api.krea.ai/generate/image/krea/krea-2/medium" {
				t.Fatalf("submit = %s %s", req.Method, req.URL)
			}
			if req.Header.Get("Authorization") != "Bearer krea-key" ||
				req.Header.Get("Idempotency-Key") != "krea-one" ||
				req.Header.Get("X-Api-Zero-Data-Retention") != "" {
				t.Fatalf("submit headers = %#v", req.Header)
			}
			var body map[string]any
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"prompt": "cat", "aspect_ratio": "1:1", "resolution": "1K",
			}
			if !reflect.DeepEqual(body, want) {
				t.Fatalf("submit body = %#v, want %#v", body, want)
			}
			return response(200, map[string]any{"job_id": "job-one", "status": "queued"})
		case 2:
			if req.Method != http.MethodGet || req.URL.String() != "https://api.krea.ai/jobs/job-one" {
				t.Fatalf("poll = %s %s", req.Method, req.URL)
			}
			if req.Header.Get("Authorization") != "Bearer krea-key" {
				t.Fatalf("poll authorization = %q", req.Header.Get("Authorization"))
			}
			return response(200, map[string]any{
				"job_id": "job-one", "status": "completed",
				"result": map[string]any{"urls": []map[string]any{
					{"type": "preview", "url": "data:image/png;base64,ignored"},
					{"type": "model", "url": dataURL},
				}},
			})
		default:
			t.Fatalf("unexpected request %d: %s", requests, req.URL)
			return nil, nil
		}
	})}
	result, err := NewRegistry(ProviderKeys{Krea: "krea-key"}, client).Generate(
		t.Context(), resolved, "", "krea-one",
	)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if requests != 2 || len(result.Images) != 1 || result.Images[0].MediaType != "image/png" {
		t.Fatalf("requests=%d result=%#v", requests, result)
	}
}

func TestFALReturnsPrivateValidatedImage(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"fal/flux-1-schnell","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	dataURL := "data:image/png;base64," + testPNG(t, 1024, 1024)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.String() != "https://fal.run/fal-ai/flux/schnell" {
			t.Fatalf("request = %s %s", req.Method, req.URL)
		}
		if req.Header.Get("Authorization") != "Key fal-key" ||
			req.Header.Get("Idempotency-Key") != "fal-one" {
			t.Fatalf("headers = %#v", req.Header)
		}
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["sync_mode"] != true || body["output_format"] != "png" ||
			body["num_images"] != float64(1) {
			t.Fatalf("body = %#v", body)
		}
		response, _ := json.Marshal(map[string]any{
			"images": []map[string]any{{
				"url": dataURL, "width": 1024, "height": 1024, "content_type": "image/png",
			}},
			"has_nsfw_concepts": []bool{false},
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(bytes.NewReader(response)),
			Header:     make(http.Header),
		}, nil
	})}
	result, err := NewRegistry(ProviderKeys{FAL: "fal-key"}, client).Generate(
		t.Context(), resolved, "", "fal-one",
	)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(result.Images) != 1 || result.Images[0].Width != 1024 ||
		result.Images[0].Height != 1024 || result.Images[0].MediaType != "image/png" {
		t.Fatalf("result = %#v", result)
	}
}

func TestFALProJPEG(t *testing.T) {
	valid := base64.StdEncoding.EncodeToString(testJPEGBytes(t, 1024, 1024))
	pngBytes := testPNG(t, 1024, 1024)
	for _, tc := range []struct {
		id, upstream string
		price        int
		kontext      bool
	}{
		{"black-forest-labs/flux-1.1-pro", "fal-ai/flux-pro/v1.1", 40000, false},
		{"black-forest-labs/flux-1-kontext-pro", "fal-ai/flux-pro/kontext/text-to-image", 40000, true},
		{"black-forest-labs/flux-1-kontext-max", "fal-ai/flux-pro/kontext/max/text-to-image", 80000, true},
	} {
		t.Run(tc.id, func(t *testing.T) {
			prefix := `{"model":"` + tc.id + `","prompt":"test"`
			resolved, err := Parse([]byte(prefix + "}"))
			if err != nil || resolved.Format != "jpeg" || resolved.Spec.FixedOutputPrices["1k"] != tc.price {
				t.Fatal("unexpected JPEG quote", err)
			}
			if _, err := Parse([]byte(prefix + `,"output_format":"png"}`)); err == nil {
				t.Fatal("advertised unsupported PNG")
			}
			meter, safety, encoded := "1", "[false]", valid
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				var b map[string]any
				if req.URL.String() != "https://fal.run/"+tc.upstream || json.NewDecoder(req.Body).Decode(&b) != nil ||
					b["output_format"] != "jpeg" || b["sync_mode"] != true || b["safety_tolerance"] != "1" ||
					b["enable_safety_checker"] != nil || b["num_images"] != float64(1) {
					t.Fatal("wrong Pro request")
				}
				if tc.kontext {
					if b["aspect_ratio"] != "1:1" || b["image_size"] != nil {
						t.Fatal("wrong Kontext shape")
					}
				} else if b["aspect_ratio"] != nil || !reflect.DeepEqual(b["image_size"], map[string]any{"width": float64(1024), "height": float64(1024)}) {
					t.Fatal("wrong Pro shape")
				}
				data := `{"images":[{"width":1024,"height":1024,"content_type":"image/jpeg","url":"data:image/jpeg;base64,` + encoded + `"}],"has_nsfw_concepts":` + safety + `}`
				return &http.Response{StatusCode: 200, Header: http.Header{"X-Fal-Billable-Units": {meter}}, Body: io.NopCloser(strings.NewReader(data))}, nil
			})}
			r := NewRegistry(ProviderKeys{FAL: "test"}, client)
			result, err := r.Generate(t.Context(), resolved, "", "")
			if err != nil || result.Images[0].MediaType != "image/jpeg" {
				t.Fatal("expected inline jpeg", err)
			}
			for _, bad := range [][3]string{{"2", "[false]", valid}, {"1", "[true]", valid}, {"1", "[]", valid}, {"1", "[false]", pngBytes}} {
				meter, safety, encoded = bad[0], bad[1], bad[2]
				if _, err = r.Generate(t.Context(), resolved, "", ""); err == nil {
					t.Fatal("accepted bad billing, safety or bytes")
				}
			}
		})
	}
}

func TestFALSquareMeterAndRoute(t *testing.T) {
	dataURL := "data:image/png;base64," + testPNG(t, 1024, 1024)
	for _, tc := range []struct {
		id, endpoint, meter string
		price               int
	}{
		{"black-forest-labs/flux-1-dev", "fal-ai/flux/dev", "1", 25000},
		{"black-forest-labs/flux-2-dev", "fal-ai/flux-2", "1", 12000},
		{"black-forest-labs/flux-1-krea-dev", "fal-ai/flux/krea", "1", 25000},
		{"krea/krea-3", "krea/v3/text-to-image", "1.2", 30000},
		{"qwen/qwen-image", "fal-ai/qwen-image", "1", 20000},
		{"qwen/qwen-image-2512", "fal-ai/qwen-image-2512", "1", 20000},
		{"tongyi-mai/z-image-turbo", "fal-ai/z-image/turbo", "1", 5000},
		{"fal/flux-2-flash", "fal-ai/flux-2/flash", "1", 5000},
		{"fal/flux-2-turbo", "fal-ai/flux-2/turbo", "1", 8000},
		{"krea/krea-2-turbo", "fal-ai/krea-2/turbo", "1", 8000},
		{"black-forest-labs/flux-2-klein-4b-base", "fal-ai/flux-2/klein/4b/base", "1", 9000},
		{"black-forest-labs/flux-2-klein-9b-base", "fal-ai/flux-2/klein/9b/base", "1", 11000},
		{"fal/flux-1-srpo", "fal-ai/flux-1/srpo", "1", 25000},
		{"ideogram/ideogram-v4", "ideogram/v4", "1.5", 15000},
		{"ideogram/ideogram-v4-fast", "ideogram/v4/fast", "1.5", 10500},
		{"ideogram/ideogram-v4-instant", "ideogram/v4/instant", "1.5", 7500},
		{"tongyi-mai/z-image-turbo-tiling", "fal-ai/z-image/turbo/tiling", "1", 20000},
	} {
		t.Run(tc.id, func(t *testing.T) {
			resolved, err := Parse([]byte(`{"model":"` + tc.id + `","prompt":"test"}`))
			if err != nil || resolved.Spec.FixedOutputPrices["1k"] != tc.price {
				t.Fatal("unexpected quote", err)
			}
			if _, err = Parse([]byte(`{"model":"` + tc.id + `","prompt":"test","n":2}`)); err == nil {
				t.Fatal("unpriced batch")
			}
			meter := tc.meter
			calls := 0
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				var body map[string]any
				if req.URL.String() != "https://fal.run/"+tc.endpoint || req.Header.Get("X-Fal-Store-IO") != "0" || req.Header.Get("X-App-Fal-Disable-Fallback") != "true" || json.NewDecoder(req.Body).Decode(&body) != nil || body["sync_mode"] != true || body["enable_safety_checker"] != true || body["num_inference_steps"] != nil || body["acceleration"] != nil || (body["num_images"] == nil) != (tc.id == "krea/krea-3") {
					t.Fatal("wrong FAL request")
				}
				response := `{"images":[{"width":1024,"height":1024,"content_type":"image/png","url":"` + dataURL + `"}],"has_nsfw_concepts":[false]}`
				return &http.Response{StatusCode: 200, Header: http.Header{"X-Fal-Billable-Units": {meter}}, Body: io.NopCloser(strings.NewReader(response))}, nil
			})}
			r := NewRegistry(ProviderKeys{FAL: "test"}, client)
			if _, err = r.Generate(t.Context(), resolved, "", ""); err != nil {
				t.Fatal(err)
			}
			for _, meter = range []string{"", "2", "NaN"} {
				if _, err = r.Generate(t.Context(), resolved, "", ""); err == nil {
					t.Fatal("accepted bad meter", meter)
				}
			}
			resolved.Spec.UpstreamID = "fal-ai/flux/schnell"
			if _, err = r.Generate(t.Context(), resolved, "", ""); err == nil || calls != 4 {
				t.Fatal("accepted wrong model")
			}
		})
	}
}

func TestFALErrorResponseUsesSmallLimit(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"fal/flux-1-schnell","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusBadGateway,
			Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), maxProviderErrorBytes+1))),
			Header:     make(http.Header),
		}, nil
	})}
	_, err = NewRegistry(ProviderKeys{FAL: "fal-key"}, client).Generate(
		t.Context(), resolved, "", "",
	)
	if err == nil || !strings.Contains(err.Error(), "response exceeds the output limit") {
		t.Fatalf("Generate error = %v", err)
	}
}

func TestRiverflowSubmitsPollsValidatesReceiptAndDownloadsResult(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"riverflow/riverflow-2-fast","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	dataURL := "data:image/webp;base64," + testWebP(t, "testdata/riverflow-1024.webp")
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		response := func(status int, value any) (*http.Response, error) {
			body, _ := json.Marshal(value)
			return &http.Response{
				StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header),
			}, nil
		}
		switch requests {
		case 1:
			if req.Method != http.MethodPost || req.URL.String() != "https://design-api.sourceful.com/v2/generations/t2i" {
				t.Fatalf("submit = %s %s", req.Method, req.URL)
			}
			if req.Header.Get("X-API-Key") != "riverflow-key" {
				t.Fatalf("submit headers = %#v", req.Header)
			}
			var body map[string]any
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"model": "riverflow-2-fast", "instruction": "cat",
				"idempotencyKey": "riverflow-one", "resolution": "1K",
			}
			if !reflect.DeepEqual(body, want) {
				t.Fatalf("submit body = %#v, want %#v", body, want)
			}
			return response(201, map[string]any{"data": map[string]any{"jobId": "job-one", "status": "queued"}, "error": nil})
		case 2:
			if req.Method != http.MethodGet || req.URL.String() != "https://design-api.sourceful.com/v2/generations/job-one" {
				t.Fatalf("poll = %s %s", req.Method, req.URL)
			}
			if req.Header.Get("X-API-Key") != "riverflow-key" {
				t.Fatalf("poll headers = %#v", req.Header)
			}
			return response(200, map[string]any{
				"data": map[string]any{
					"job": map[string]any{
						"id": "job-one", "status": "completed",
						"cost": map[string]any{"currency": "USD", "taskCost": 0.02},
					},
					"artifacts": []map[string]any{{"type": "image", "status": "ready", "url": dataURL}},
				},
				"error": nil,
			})
		default:
			t.Fatalf("unexpected request %d: %s", requests, req.URL)
			return nil, nil
		}
	})}
	result, err := NewRegistry(ProviderKeys{Riverflow: "riverflow-key"}, client).Generate(
		t.Context(), resolved, "", "riverflow-one",
	)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if requests != 2 || len(result.Images) != 1 || result.Images[0].Width != 1024 ||
		result.Images[0].MediaType != "image/webp" {
		t.Fatalf("requests=%d result=%#v", requests, result)
	}
}

func TestRiverflowReceiptUsesExactMicrodollars(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want int
		ok   bool
	}{
		{raw: "0.02", want: 20_000, ok: true},
		{raw: "0.020000", want: 20_000, ok: true},
		{raw: "0.0200001", ok: false},
		{raw: "1e1000000", ok: false},
		{raw: "9999999999999999999999999", ok: false},
		{raw: "0", ok: false},
		{raw: "not-money", ok: false},
	} {
		got, err := exactUSDMicrodollars(json.Number(tt.raw))
		if tt.ok && (err != nil || got != tt.want) {
			t.Fatalf("exactUSDMicrodollars(%q) = %d, %v; want %d", tt.raw, got, err, tt.want)
		}
		if !tt.ok && err == nil {
			t.Fatalf("exactUSDMicrodollars(%q) accepted %d", tt.raw, got)
		}
	}
}

// A job that ends in a GIF, a whole one or one that breaks off, brought no picture
// that may be charged for, whatever the provider calls it.
func TestKreaResultThatIsAGIFIsNoPicture(t *testing.T) {
	var whole bytes.Buffer
	frame := image.NewPaletted(image.Rect(0, 0, 1024, 1024), color.Palette{color.Black, color.White})
	if err := gif.EncodeAll(&whole, &gif.GIF{Image: []*image.Paletted{frame, frame}, Delay: []int{1, 1}}); err != nil {
		t.Fatal(err)
	}
	broken := whole.Bytes()[:whole.Len()*3/4]
	if first, format, err := image.Decode(bytes.NewReader(broken)); err != nil || format != "gif" || first.Bounds().Dx() != 1024 {
		t.Fatalf("the broken one has no first frame: %q, %v", format, err)
	}
	for name, data := range map[string][]byte{"whole": whole.Bytes(), "broken": broken} {
		for _, declared := range []string{"image/gif", "image/png"} {
			t.Run(name+", "+declared, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					resolved, err := Parse([]byte(`{"model":"krea/krea-2-medium","prompt":"cat"}`))
					if err != nil {
						t.Fatal(err)
					}
					polled := 0
					client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
						body := `{"job_id":"job-one","status":"queued"}`
						if req.Method == http.MethodGet {
							polled++
							body = `{"job_id":"job-one","status":"completed","result":{"urls":["data:` + declared + `;base64,` + base64.StdEncoding.EncodeToString(data) + `"]}}`
						}
						return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
					})}
					result, err := NewRegistry(ProviderKeys{Krea: "krea-key"}, client).Generate(t.Context(), resolved, "", "krea-one")
					if result != nil || err == nil || !strings.Contains(err.Error(), "load Krea result") || polled != 1 {
						t.Errorf("result %v after %d polls, err = %v", result != nil, polled, err)
					}
				})
			})
		}
	}
}

func TestKreaResultURLShapesAndTerminalFailures(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want string
	}{
		{raw: `{"urls":["https://cdn.example/image.png"]}`, want: "https://cdn.example/image.png"},
		{raw: `{"urls":[{"type":"preview","url":"https://cdn.example/preview.png"},{"type":"model","url":"https://cdn.example/model.png"}]}`, want: "https://cdn.example/model.png"},
		{raw: `{"urls":{"preview":"https://cdn.example/preview.png","model":"https://cdn.example/model.png"}}`, want: "https://cdn.example/model.png"},
	} {
		got, err := kreaResultURL(json.RawMessage(tt.raw))
		if err != nil || got != tt.want {
			t.Fatalf("kreaResultURL(%s) = %q, %v; want %q", tt.raw, got, err, tt.want)
		}
	}
	for _, raw := range []string{`null`, `{}`, `{"urls":[]}`, `{"urls":{"model":""}}`} {
		if got, err := kreaResultURL(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted invalid Krea result %s as %q", raw, got)
		}
	}
}

func TestOpenAICompressionIsForwardedOnlyForCompressibleFormats(t *testing.T) {
	for _, tt := range []struct {
		format string
		want   bool
	}{
		{format: "png", want: false},
		{format: "jpeg", want: true},
		{format: "webp", want: true},
	} {
		t.Run(tt.format, func(t *testing.T) {
			resolved, err := Parse([]byte(`{"model":"openai/gpt-image-2","prompt":"cat","output_format":"` + tt.format + `","output_compression":72}`))
			if err != nil {
				t.Fatal(err)
			}
			_, payload, err := nativeRequest(resolved)
			if err != nil {
				t.Fatal(err)
			}
			_, got := payload["output_compression"]
			if got != tt.want {
				t.Fatalf("output_compression present = %v, want %v; payload=%#v", got, tt.want, payload)
			}
		})
	}
}

func TestNativeProviderOutputShapeMustMatchTheNormalizedRequest(t *testing.T) {
	for _, tt := range []struct {
		body      string
		generated GeneratedImage
		wantError bool
	}{
		{
			body:      `{"model":"openai/gpt-image-2","prompt":"cat","aspect_ratio":"16:9"}`,
			generated: GeneratedImage{Width: 1024, Height: 1024}, wantError: true,
		},
		{
			body:      `{"model":"openai/gpt-image-2","prompt":"cat","aspect_ratio":"16:9"}`,
			generated: GeneratedImage{Width: 1536, Height: 864},
		},
		{
			body:      `{"model":"x-ai/grok-imagine-image-2.0","prompt":"cat","resolution":"1K","aspect_ratio":"3:2"}`,
			generated: GeneratedImage{Width: 1024, Height: 1024}, wantError: true,
		},
		{
			body:      `{"model":"x-ai/grok-imagine-image-2.0","prompt":"cat","resolution":"1K","aspect_ratio":"3:2"}`,
			generated: GeneratedImage{Width: 1248, Height: 832},
		},
		{
			body:      `{"model":"recraft/recraftv4_1","prompt":"cat"}`,
			generated: GeneratedImage{Width: 2048, Height: 2048}, wantError: true,
		},
		{
			body:      `{"model":"recraft/recraftv4_1","prompt":"cat"}`,
			generated: GeneratedImage{Width: 1024, Height: 1024},
		},
		{
			body:      `{"model":"black-forest-labs/flux-2-klein-4b","prompt":"cat"}`,
			generated: GeneratedImage{Width: 2048, Height: 2048}, wantError: true,
		},
		{
			body:      `{"model":"black-forest-labs/flux-2-klein-4b","prompt":"cat"}`,
			generated: GeneratedImage{Width: 1024, Height: 1024},
		},
		{
			body:      `{"model":"black-forest-labs/flux.1-schnell","prompt":"cat"}`,
			generated: GeneratedImage{Width: 2048, Height: 2048}, wantError: true,
		},
		{
			body:      `{"model":"black-forest-labs/flux.1-schnell","prompt":"cat"}`,
			generated: GeneratedImage{Width: 1024, Height: 1024},
		},
		{
			body:      `{"model":"fal/flux-1-schnell","prompt":"cat"}`,
			generated: GeneratedImage{Width: 2048, Height: 2048}, wantError: true,
		},
		{
			body:      `{"model":"fal/flux-1-schnell","prompt":"cat"}`,
			generated: GeneratedImage{Width: 1024, Height: 1024},
		},
		{
			body:      `{"model":"decart/lucy-image-2","prompt":"edit","resolution":"480p","input_references":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aW1hZ2U="}}]}`,
			generated: GeneratedImage{Width: 720, Height: 720}, wantError: true,
		},
		{
			body:      `{"model":"decart/lucy-image-2","prompt":"edit","resolution":"480p","input_references":[{"type":"image_url","image_url":{"url":"data:image/png;base64,aW1hZ2U="}}]}`,
			generated: GeneratedImage{Width: 480, Height: 480},
		},
	} {
		resolved, err := Parse([]byte(tt.body))
		if err != nil {
			t.Fatal(err)
		}
		err = validateOutputShape(resolved, &tt.generated)
		if (err != nil) != tt.wantError {
			t.Fatalf("validateOutputShape(%s, %#v) = %v", tt.body, tt.generated, err)
		}
	}
}

func TestNativeProviderRejectsRedirectsAndCorruptImages(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"openai/gpt-image-1-mini","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		payload := `{"data":[{"b64_json":"bm90LWFuLWltYWdl"}],"usage":{"input_tokens":1,"output_tokens":1}}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewBufferString(payload)), Header: make(http.Header)}, nil
	})}
	if _, err := NewRegistry(ProviderKeys{OpenAI: "key"}, client).Generate(t.Context(), resolved, "", ""); err == nil {
		t.Fatal("accepted corrupt image bytes")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	caller := &http.Client{Jar: jar}
	registry := NewRegistry(ProviderKeys{OpenAI: "key"}, caller)
	if registry.http.Jar != nil || caller.Jar != jar {
		t.Fatal("registry retained the caller cookie jar or mutated the caller")
	}
	redirectReq, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err := registry.http.CheckRedirect(redirectReq, []*http.Request{redirectReq}); err != http.ErrUseLastResponse {
		t.Fatalf("redirect policy = %v", err)
	}
}

func TestNativeProviderRejectsTrailingJSON(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"openai/gpt-image-1-mini","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"data":  []map[string]any{{"b64_json": testPNG(t, 2, 2)}},
		"usage": map[string]any{"input_tokens": 1, "output_tokens": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewReader(append(payload, []byte(` {}`)...))),
			Header:     make(http.Header),
		}, nil
	})}
	if _, err := NewRegistry(ProviderKeys{OpenAI: "key"}, client).Generate(t.Context(), resolved, "", ""); err == nil {
		t.Fatal("accepted trailing provider JSON")
	}
}

func TestNativeProviderRejectsInvalidUsage(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"openai/gpt-image-1-mini","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"data": []map[string]any{{"b64_json": testPNG(t, 1024, 1024)}},
		"usage": map[string]any{
			"input_tokens": 8, "output_tokens": 13, "total_tokens": 20,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewReader(payload)),
			Header:     make(http.Header),
		}, nil
	})}
	if _, err := NewRegistry(ProviderKeys{OpenAI: "key"}, client).Generate(t.Context(), resolved, "", ""); err == nil {
		t.Fatal("accepted a provider total smaller than input plus output usage")
	}
}

func TestNativeProviderUsesThePerCallBYOKCredential(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"x-ai/grok-imagine-image-2.0","prompt":"cat"}`))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"data":  []map[string]any{{"b64_json": testPNG(t, 1024, 1024)}},
		"usage": map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer workspace-xai-key" {
			t.Fatalf("authorization = %q", req.Header.Get("Authorization"))
		}
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewReader(payload)),
			Header:     make(http.Header),
		}, nil
	})}
	registry := NewRegistry(ProviderKeys{}, client)
	if _, err := registry.Generate(
		t.Context(), resolved, "workspace-xai-key", "byok-image-one",
	); err != nil {
		t.Fatalf("Generate with BYOK key: %v", err)
	}
}

func testPNG(t *testing.T, width, height int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out.Bytes())
}

func testWebP(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(data)
}

func testJPEGBytes(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, nil); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// BFL's result endpoint can lag behind the one that took the job: it answers
// "Task not found" for a job that is then delivered.
func TestBFLJobOutcomes(t *testing.T) {
	const missing = `{"status":"Task not found"}`
	ready := `{"status":"Ready","result":{"sample":"https://delivery.bfl.ai/generated/job-one.jpg"}}`
	picture := testJPEGBytes(t, 1024, 1024)
	for name, tc := range map[string]struct {
		polls  []string // The last one repeats. "404" is a bare not-found answer.
		status int      // 0 is a picture.
		reason string
		waited time.Duration
	}{
		"found on the third look": {[]string{missing, "404", `{"status":"Pending"}`, ready}, 0, "", 7500 * time.Millisecond},
		// Waiting starts over once BFL has shown it knows the job.
		"lost and found twice":   {[]string{missing, missing, missing, missing, `{"status":"Pending"}`, missing, missing, ready}, 0, "", 39500 * time.Millisecond},
		"never found":            {[]string{missing}, 502, ReasonJobMissing, 23500 * time.Millisecond},
		"never found, by code":   {[]string{"404"}, 502, ReasonJobMissing, 23500 * time.Millisecond},
		"prompt refused":         {[]string{`{"status":"Request Moderated"}`}, 400, ReasonJobRefused, 500 * time.Millisecond},
		"picture refused":        {[]string{`{"status":"Content Moderated"}`}, 400, ReasonJobRefused, 500 * time.Millisecond},
		"failed":                 {[]string{`{"status":"Error"}`}, 502, ReasonJobFailed, 500 * time.Millisecond},
		"a status we don't know": {[]string{`{"status":"No Card Generated"}`}, 502, ReasonJobStatus, 500 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				resolved, err := Parse([]byte(`{"model":"black-forest-labs/flux-2-max","prompt":"blue square"}`))
				if err != nil {
					t.Fatal(err)
				}
				submitted, polled := 0, 0
				client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					status, body := 200, []byte(nil)
					switch {
					case req.Method == http.MethodPost:
						submitted++
						body = []byte(`{"id":"job-one","polling_url":"https://api.bfl.ai/v1/get_result?id=job-one"}`)
					case req.URL.Host == "delivery.bfl.ai":
						body = picture
					default:
						body = []byte(tc.polls[min(polled, len(tc.polls)-1)])
						polled++
						if string(body) == "404" {
							status, body = 404, []byte(`{"detail":"private","error":{"message":"private"}}`)
						}
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
				})}
				started := time.Now()
				result, err := NewRegistry(ProviderKeys{BFL: "bfl-key"}, client).Generate(t.Context(), resolved, "", "")
				if waited := time.Since(started); waited != tc.waited || submitted != 1 {
					t.Errorf("waited %v, submitted %d times", waited, submitted)
				}
				if tc.status == 0 {
					if err != nil || len(result.Images) != 1 {
						t.Fatal("no picture", err)
					}
					return
				}
				var failure *ProviderError
				if !errors.As(err, &failure) || failure.StatusCode != tc.status || failure.Reason != tc.reason || strings.Contains(err.Error(), "private") {
					t.Fatalf("%#v", err)
				}
			})
		})
	}
}

// The message of a provider has a limit. No character is broken at it.
func TestLongProviderErrorsEndWithAWholeCharacter(t *testing.T) {
	long := strings.Repeat("語", 300) // of three bytes
	body, err := json.Marshal(map[string]any{"error": map[string]any{"message": long}})
	if err != nil {
		t.Fatal(err)
	}
	var failure *ProviderError
	if !errors.As(decodeProviderError(http.StatusBadGateway, body), &failure) || failure.Message != long[:510] {
		t.Fatalf("the error is %#v", failure)
	}
}
