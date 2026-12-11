//go:build live_provider_wave

package imagegen

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
)

func TestLiveProviderWaveImageModels(t *testing.T) {
	if os.Getenv("TR_LIVE_PROVIDER_WAVE") != "1" {
		t.Skip("set TR_LIVE_PROVIDER_WAVE=1 to run paid provider-wave image smokes")
	}
	keys := ProviderKeys{
		Recraft: os.Getenv("RECRAFT_API_KEY"),
		BFL:     os.Getenv("BFL_API_KEY"),
		Decart:  os.Getenv("DECART_API_KEY"),
	}
	if keys.Recraft == "" || keys.BFL == "" || keys.Decart == "" {
		t.Fatal("RECRAFT_API_KEY, BFL_API_KEY, and DECART_API_KEY are required")
	}
	registry := NewRegistry(keys, llm.NewProviderHTTPClient())
	models := []string{
		"recraft/recraftv4_1_pro",
		"recraft/recraftv4_1_utility_pro",
		"recraft/recraftv4_1",
		"recraft/recraftv4_1_utility",
		"recraft/recraftv4_pro",
		"recraft/recraftv4",
		"recraft/recraftv3",
		"recraft/recraftv2",
		"black-forest-labs/flux-2-klein-4b",
		"black-forest-labs/flux-2-klein-9b",
		"black-forest-labs/flux-2-pro",
		"black-forest-labs/flux-2-max",
		"black-forest-labs/flux-2-flex",
		"black-forest-labs/flux-3-image-klein",
	}
	for _, model := range models {
		t.Run(model, func(t *testing.T) {
			resolved, err := Parse([]byte(`{"model":"` + model + `","prompt":"A small solid blue square centered on a white background."}`))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
			defer cancel()
			result, err := registry.Generate(ctx, resolved, "", "provider-wave-live-"+model)
			if err != nil {
				var u *url.Error
				host := ""
				if errors.As(err, &u) {
					if parsed, e := url.Parse(u.URL); e == nil && strings.HasSuffix(parsed.Hostname(), ".bfl.ai") {
						host = parsed.Hostname()
					}
				}
				t.Fatalf("image generation failed: class=%T egress_denied=%t bfl_host=%q", err, llm.IsProviderEgressDenied(err), host)
			}
			if len(result.Images) != 1 || result.Images[0].Width <= 0 || result.Images[0].Height <= 0 {
				t.Fatalf("invalid result metadata: %#v", result)
			}
			t.Logf("generated %s %dx%d", result.Images[0].MediaType, result.Images[0].Width, result.Images[0].Height)
		})
	}

	t.Run("decart/lucy-image-2", func(t *testing.T) {
		input := testPNG(t, 64, 64)
		resolved, err := Parse([]byte(`{"model":"decart/lucy-image-2","prompt":"Turn the square blue.","resolution":"480p","input_references":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + input + `"}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
		defer cancel()
		result, err := registry.Generate(ctx, resolved, "", "provider-wave-live-decart")
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Images) != 1 || result.Images[0].Width <= 0 || result.Images[0].Height <= 0 {
			t.Fatalf("invalid result metadata: %#v", result)
		}
		t.Logf("generated %s %dx%d", result.Images[0].MediaType, result.Images[0].Width, result.Images[0].Height)
	})
}

func TestLiveNscaleImageModel(t *testing.T) {
	if os.Getenv("TR_LIVE_PROVIDER_WAVE") != "1" {
		t.Skip("set TR_LIVE_PROVIDER_WAVE=1 to run paid provider-wave image smokes")
	}
	key := os.Getenv("NSCALE_API_KEY")
	if key == "" {
		t.Skip("NSCALE_API_KEY not set")
	}
	resolved, err := Parse([]byte(`{"model":"black-forest-labs/flux.1-schnell","prompt":"A small solid blue square centered on a white background."}`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	result, err := NewRegistry(ProviderKeys{Nscale: key}, nil).Generate(
		ctx, resolved, "", "nscale-provider-wave-live",
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Images) != 1 || result.Images[0].Width != 1024 || result.Images[0].Height != 1024 {
		t.Fatalf("invalid result metadata: %#v", result)
	}
}

func TestLiveBFLFlux3Image(t *testing.T) {
	liveBFLSquarePNG(t, "black-forest-labs/flux-3-image", "tr-dec11-flux3-image-gateway-1k")
}

func TestLiveBFLFlux31Quality(t *testing.T) {
	liveBFLSquarePNG(t, "black-forest-labs/flux-3-1-image", "tr-dec11-flux31-quality-gateway-1k")
}

func liveBFLSquarePNG(t *testing.T, model, keyID string) {
	t.Helper()
	key := os.Getenv("BFL_API_KEY")
	if os.Getenv("TR_LIVE_PROVIDER_WAVE") != "1" || key == "" {
		t.Skip("requires explicit paid smoke opt-in and BFL key")
	}
	request, err := Parse([]byte(`{"model":"` + model + `","prompt":"Draw a blue circle on white."}`))
	if err != nil {
		t.Fatal(err)
	}
	result, err := NewRegistry(ProviderKeys{BFL: key}, llm.NewProviderHTTPClient()).Generate(t.Context(), request, "", keyID)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			host, _ := url.Parse(u.URL)
			t.Fatalf("transport failure: %T host=%s denied=%t", u.Err, host.Hostname(), llm.IsProviderEgressDenied(err))
		}
		t.Fatal(err)
	}
	if len(result.Images) != 1 || result.Images[0].Width != 1024 || result.Images[0].Height != 1024 || result.Images[0].MediaType != "image/png" {
		t.Fatal("unexpected dimensions or format")
	}
}

func TestLiveTencentSquareImage(t *testing.T) {
	key := os.Getenv("TENCENT_API_KEY")
	if os.Getenv("TR_LIVE_TENCENT_IMAGE") != "1" || key == "" {
		t.Skip("paid smoke requires explicit opt-in")
	}
	registry := NewRegistry(ProviderKeys{Tencent: key}, llm.NewProviderHTTPClient())
	req, err := Parse([]byte(`{"model":"tencent/hy-image-v3.5-preview","prompt":"Draw a blue square on white."}`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	got, err := registry.Generate(ctx, req, "", "id")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Images) != 1 || got.Images[0].Width != 1024 || got.Images[0].Height != 1024 || got.Images[0].MediaType != "image/png" {
		t.Fatal("invalid image")
	}
}

func TestLiveAlibabaSquareImages(t *testing.T) {
	key := os.Getenv("ALIBABA_API_KEY")
	if os.Getenv("TR_LIVE_PROVIDER_WAVE") != "1" || key == "" {
		t.Skip("requires explicit paid smoke opt-in and Alibaba key")
	}
	registry := NewRegistry(ProviderKeys{Alibaba: key}, llm.NewProviderHTTPClient())
	for _, model := range []string{"qwen/qwen-image-3", "qwen/qwen-image-3-pro", "qwen/qwen-image-2.1-pro"} {
		t.Run(model, func(t *testing.T) {
			resolved, err := Parse([]byte(`{"model":"` + model + `","prompt":"A blue circle on white."}`))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			result, err := registry.Generate(ctx, resolved, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Images) != 1 || result.Images[0].Width != 1024 || result.Images[0].Height != 1024 || result.Images[0].MediaType != "image/png" {
				t.Fatal("invalid asset")
			}
		})
	}
}

func TestLiveQualifiedSquareImages(t *testing.T) {
	if os.Getenv("TR_LIVE_PROVIDER_WAVE") != "1" {
		t.Skip("paid provider tests require opt-in")
	}
	registry := NewRegistry(ProviderKeys{BytePlus: os.Getenv("BYTEPLUS_API_KEY"), Krea: os.Getenv("KREA_API_KEY"), Recraft: os.Getenv("RECRAFT_API_KEY")}, llm.NewProviderHTTPClient())
	for model, edge := range map[string]int{
		"krea/krea-2-large": 1024, "krea/krea-2-medium-turbo": 1024, "recraft/recraft-v4.1-flash-v2": 1024,
		"bytedance-seed/seedream-4.5": 2048, "bytedance-seed/seedream-5-0-flash": 2048, "bytedance-seed/seedream-5-0-pro": 2048,
	} {
		t.Run(model, func(t *testing.T) {
			req, err := Parse([]byte(`{"model":"` + model + `","prompt":"A blue circle centered on white."}`))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
			defer cancel()
			result, err := registry.Generate(ctx, req, "", "")
			if err != nil {
				t.Fatalf("provider call failed: %T", err)
			}
			if len(result.Images) != 1 || result.Images[0].Width != edge || result.Images[0].Height != edge {
				t.Fatal("image does not match quote")
			}
			t.Logf("validated 1 %s %dx%d", result.Images[0].MediaType, edge, edge)
		})
	}
}

func TestLiveOpenAI25ImageModels(t *testing.T) {
	if os.Getenv("TR_LIVE_PROVIDER_WAVE") != "1" || os.Getenv("OPENAI_API_KEY") == "" {
		t.Skip("requires explicit paid smoke opt-in and OpenAI key")
	}
	registry := NewRegistry(ProviderKeys{OpenAI: os.Getenv("OPENAI_API_KEY")}, nil)
	for _, model := range []string{"openai/gpt-image-2.5-flare", "openai/gpt-image-2.5-sunburst"} {
		t.Run(model, func(t *testing.T) {
			resolved, err := Parse([]byte(`{"model":"` + model + `","prompt":"A red square on white.","quality":"low","size":"1024x1024"}`))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			result, err := registry.Generate(ctx, resolved, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Images) != 1 || result.Images[0].Width != 1024 || result.Images[0].Height != 1024 || result.Usage.InputTokens <= 0 || result.Usage.OutputTokens <= 0 {
				t.Fatal("invalid image metadata or usage")
			}
			t.Logf("validated image and usage: %+v", result.Usage)
		})
	}
}
