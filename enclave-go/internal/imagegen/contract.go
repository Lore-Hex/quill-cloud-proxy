// Package imagegen implements the normalized /v1/images contract and native
// provider adapters. ModelSpec is the enclave's single source of truth for
// validation, parameter translation, and billing quotes.
package imagegen

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const MaxPromptBytes = 512 << 10

type PricingKind string

const (
	PricingGeminiTokens PricingKind = "gemini_tokens"
	PricingOpenAITokens PricingKind = "openai_tokens"
	PricingFixed        PricingKind = "fixed"
	PricingTokenHub     PricingKind = "tokenhub"
)

type ModelSpec struct {
	ID                 string
	Provider           string
	UpstreamID         string
	Pricing            PricingKind
	SupportsStreaming  bool
	NMin               int
	NMax               int
	Resolutions        []string
	AspectRatios       []string
	Qualities          []string
	Backgrounds        []string
	OutputFormats      []string
	NativeSizes        map[string]string // normalized aspect ratio -> provider-native pixels
	Compression        bool
	MinInputReferences int
	MaxInputReferences int
	AllowedPassthrough []string
	FixedOutputPrices  map[string]int // provider list-price microdollars
	FixedPerJob        bool           // one billable job even when n images are returned
	FixedInputPrice    int
}

type NativeSize struct {
	Resolution  string
	AspectRatio string
}

type nativeImageShape struct {
	AspectRatio string
	Size        string
}

type ImageReference struct {
	Type     string `json:"type"`
	ImageURL struct {
		URL string `json:"url"`
	} `json:"image_url"`
}

type Request struct {
	Model             string                 `json:"model"`
	Prompt            string                 `json:"prompt"`
	N                 *int                   `json:"n,omitempty"`
	Resolution        string                 `json:"resolution,omitempty"`
	AspectRatio       string                 `json:"aspect_ratio,omitempty"`
	Size              string                 `json:"size,omitempty"`
	Quality           string                 `json:"quality,omitempty"`
	OutputFormat      string                 `json:"output_format,omitempty"`
	Background        string                 `json:"background,omitempty"`
	OutputCompression *int                   `json:"output_compression,omitempty"`
	Seed              *int                   `json:"seed,omitempty"`
	Stream            bool                   `json:"stream,omitempty"`
	InputReferences   []ImageReference       `json:"input_references,omitempty"`
	Provider          *types.ProviderRouting `json:"provider,omitempty"`
	Metadata          map[string]any         `json:"metadata,omitempty"`
	Trace             map[string]any         `json:"trace,omitempty"`
	User              string                 `json:"user,omitempty"`
	SessionID         string                 `json:"session_id,omitempty"`
	Tags              *types.RequestTags     `json:"tags,omitempty"`
}

type ResolvedRequest struct {
	ManagedKeyGeneration   string `json:"-"`
	OpenAISafetyIdentifier string `json:"-"`
	Request                Request
	Spec                   ModelSpec
	N                      int
	Resolution             string
	AspectRatio            string
	Quality                string
	Background             string
	Format                 string
}

type RequestError struct {
	Message string
	Param   string
}

func (e *RequestError) Error() string { return e.Message }

var googleOutputTokensByResolution = map[string]int{
	"512": 747,
	"1K":  1120,
	"2K":  1680,
	"4K":  2520,
}

var googleAspectRatios = []string{
	"1:1", "1:4", "1:8", "2:3", "3:2", "3:4", "4:1", "4:3", "4:5", "5:4",
	"8:1", "9:16", "16:9", "21:9",
}

var xaiAspectRatios = []string{
	"1:1", "3:4", "4:3", "9:16", "16:9", "2:3", "3:2", "9:19.5", "19.5:9",
	"9:20", "20:9", "1:2", "2:1", "auto",
}

var googleNativeSizes = buildGoogleNativeSizes()

func buildGoogleNativeSizes() map[string]NativeSize {
	base := map[string][2]int{
		"1:1": {512, 512}, "1:4": {256, 1024}, "1:8": {192, 1536}, "2:3": {424, 632},
		"3:2": {632, 424}, "3:4": {448, 600}, "4:1": {1024, 256}, "4:3": {600, 448},
		"4:5": {464, 576}, "5:4": {576, 464}, "8:1": {1536, 192}, "9:16": {384, 688},
		"16:9": {688, 384}, "21:9": {792, 168},
	}
	tiers := []struct {
		name       string
		multiplier int
	}{{"512", 1}, {"1K", 2}, {"2K", 4}, {"4K", 8}}
	result := make(map[string]NativeSize, len(base)*len(tiers))
	for _, tier := range tiers {
		for ratio, size := range base {
			key := fmt.Sprintf("%dx%d", size[0]*tier.multiplier, size[1]*tier.multiplier)
			result[key] = NativeSize{Resolution: tier.name, AspectRatio: ratio}
		}
	}
	return result
}

func googleSquareSpec(upstream string) ModelSpec {
	return ModelSpec{ID: "google/" + upstream, Provider: "google-ai-studio", UpstreamID: upstream,
		Pricing: PricingGeminiTokens, NMin: 1, NMax: 1, Resolutions: []string{"1K"}, AspectRatios: []string{"1:1"}}
}

func googleSpec(id string) ModelSpec {
	return ModelSpec{
		ID: id, Provider: "google-ai-studio", UpstreamID: strings.TrimPrefix(id, "google/"),
		Pricing: PricingGeminiTokens, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{"512", "1K", "2K", "4K"}, AspectRatios: slices.Clone(googleAspectRatios),
		MaxInputReferences: 14,
	}
}

func openAISpec(id string, shapes []nativeImageShape, backgrounds []string) ModelSpec {
	ratios := make([]string, 0, len(shapes)+1)
	nativeSizes := make(map[string]string, len(shapes))
	for _, shape := range shapes {
		ratios = append(ratios, shape.AspectRatio)
		nativeSizes[shape.AspectRatio] = shape.Size
	}
	ratios = append(ratios, "auto")
	return ModelSpec{
		ID: id, Provider: "openai", UpstreamID: strings.TrimPrefix(id, "openai/"),
		Pricing: PricingOpenAITokens, SupportsStreaming: false, NMin: 1, NMax: 10,
		AspectRatios: ratios, Qualities: []string{"auto", "low", "medium", "high"},
		Backgrounds: slices.Clone(backgrounds), OutputFormats: []string{"png", "jpeg", "webp"},
		NativeSizes: nativeSizes, Compression: true, AllowedPassthrough: []string{"moderation"},
	}
}

func openAI25Spec(id string, shapes []nativeImageShape) ModelSpec {
	spec := openAISpec(id, shapes, []string{"auto", "transparent", "opaque"})
	spec.NMax = 1
	// Edits need modality-specific input billing before they can be enabled.
	spec.Qualities = []string{"auto", "low", "medium", "high", "xhigh", "max"}
	return spec
}

// The initial 2.6 qualification is text-only at the exact paid 1024px setting.
func openAI26Spec(id string) ModelSpec {
	return ModelSpec{
		ID: id, Provider: "openai", UpstreamID: strings.TrimPrefix(id, "openai/"),
		Pricing: PricingOpenAITokens, NMin: 1, NMax: 1,
		AspectRatios: []string{"1:1"}, NativeSizes: map[string]string{"1:1": "1024x1024"},
		Qualities: []string{"low"}, Backgrounds: []string{"auto"}, OutputFormats: []string{"png"},
	}
}

func xaiSpec(id string, qualities []string, prices map[string]int) ModelSpec {
	return ModelSpec{
		ID: id, Provider: "grok", UpstreamID: strings.TrimPrefix(id, "x-ai/"),
		Pricing: PricingFixed, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{"1K", "2K"}, AspectRatios: slices.Clone(xaiAspectRatios),
		Qualities: slices.Clone(qualities), FixedOutputPrices: maps.Clone(prices),
	}
}

func fixedSquareSpec(id, provider, upstreamID, format string, prices map[string]int) ModelSpec {
	formats := []string(nil)
	if format != "" {
		formats = []string{format}
	}
	return ModelSpec{
		ID: id, Provider: provider, UpstreamID: upstreamID,
		Pricing: PricingFixed, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{"1K"}, AspectRatios: []string{"1:1"},
		OutputFormats: formats, FixedOutputPrices: maps.Clone(prices),
	}
}

func recraftSpec(id, upstreamID, resolution, nativeSize string, price int) ModelSpec {
	return ModelSpec{
		ID: id, Provider: "recraft", UpstreamID: upstreamID,
		Pricing: PricingFixed, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{resolution}, AspectRatios: []string{"1:1"},
		NativeSizes:       map[string]string{"1:1": nativeSize},
		FixedOutputPrices: map[string]int{strings.ToLower(resolution): price},
	}
}

func byteplusSquareSpec(id, upstream string, price int) ModelSpec {
	spec := fixedSquareSpec(id, "byteplus", upstream, "jpeg", map[string]int{"2k": price})
	spec.Resolutions = []string{"2K"}
	return spec
}

func nscaleSpec() ModelSpec {
	return ModelSpec{
		ID: "black-forest-labs/flux.1-schnell", Provider: "nscale",
		UpstreamID: "black-forest-labs/FLUX.1-schnell",
		Pricing:    PricingFixed, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{"1K"}, AspectRatios: []string{"1:1"},
		OutputFormats: []string{"png"}, NativeSizes: map[string]string{"1:1": "1024x1024"},
		// Nscale bills FLUX.1-schnell at $0.0013/megapixel. A 1024x1024
		// output is 1.048576 megapixels, rounded up to the nearest microdollar.
		FixedOutputPrices: map[string]int{"1k": 1_364},
	}
}

func decartSpec() ModelSpec {
	return ModelSpec{
		ID: "decart/lucy-image-2", Provider: "decart", UpstreamID: "lucy-image-2",
		Pricing: PricingFixed, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{"480p", "720p"}, MinInputReferences: 1, MaxInputReferences: 2,
		FixedOutputPrices: map[string]int{"480p": 10_000, "720p": 20_000},
	}
}

func riverflowSpec() ModelSpec {
	return ModelSpec{
		ID: "riverflow/riverflow-2-fast", Provider: "riverflow", UpstreamID: "riverflow-2-fast",
		Pricing: PricingFixed, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{"1K"}, AspectRatios: []string{"1:1"},
		OutputFormats: []string{"webp"}, NativeSizes: map[string]string{"1:1": "1024x1024"},
		FixedOutputPrices: map[string]int{"1k": 20_000},
	}
}

// Only fixed square requests with a verified inline image, safety signal and
// stable billable unit count. Schnell keeps its original generation settings.
var falSquares = map[string]struct {
	upstream string
	price    int
	units    float64
}{
	"fal/flux-1-schnell":                     {"fal-ai/flux/schnell", 3146, 0},
	"black-forest-labs/flux-1.1-pro":         {"fal-ai/flux-pro/v1.1", 40000, 1},
	"black-forest-labs/flux-1-kontext-pro":   {"fal-ai/flux-pro/kontext/text-to-image", 40000, 1},
	"black-forest-labs/flux-1-kontext-max":   {"fal-ai/flux-pro/kontext/max/text-to-image", 80000, 1},
	"black-forest-labs/flux-1-dev":           {"fal-ai/flux/dev", 25000, 1},
	"black-forest-labs/flux-2-dev":           {"fal-ai/flux-2", 12000, 1},
	"black-forest-labs/flux-1-krea-dev":      {"fal-ai/flux/krea", 25000, 1},
	"krea/krea-3":                            {"krea/v3/text-to-image", 30000, 1.2},
	"qwen/qwen-image":                        {"fal-ai/qwen-image", 20000, 1},
	"qwen/qwen-image-2512":                   {"fal-ai/qwen-image-2512", 20000, 1},
	"tongyi-mai/z-image-turbo":               {"fal-ai/z-image/turbo", 5000, 1},
	"fal/flux-2-flash":                       {"fal-ai/flux-2/flash", 5000, 1},
	"fal/flux-2-turbo":                       {"fal-ai/flux-2/turbo", 8000, 1},
	"krea/krea-2-turbo":                      {"fal-ai/krea-2/turbo", 8000, 1},
	"black-forest-labs/flux-2-klein-4b-base": {"fal-ai/flux-2/klein/4b/base", 9000, 1},
	"black-forest-labs/flux-2-klein-9b-base": {"fal-ai/flux-2/klein/9b/base", 11000, 1},
	"fal/flux-1-srpo":                        {"fal-ai/flux-1/srpo", 25000, 1},
	"ideogram/ideogram-v4":                   {"ideogram/v4", 15000, 1.5},
	"ideogram/ideogram-v4-fast":              {"ideogram/v4/fast", 10500, 1.5},
	"ideogram/ideogram-v4-instant":           {"ideogram/v4/instant", 7500, 1.5},
	"tongyi-mai/z-image-turbo-tiling":        {"fal-ai/z-image/turbo/tiling", 20000, 1},
}

// These endpoints return JPEG even when asked for PNG. Advertise only the
// verified format and check it against both metadata and decoded bytes.
func falSquareFormat(upstream string) string {
	switch upstream {
	case "fal-ai/flux-pro/v1.1", "fal-ai/flux-pro/kontext/text-to-image", "fal-ai/flux-pro/kontext/max/text-to-image":
		return "jpeg"
	}
	return "png"
}

func falSpec(id string) ModelSpec {
	route := falSquares[id]
	return ModelSpec{
		ID: id, Provider: "fal", UpstreamID: route.upstream,
		Pricing: PricingFixed, SupportsStreaming: false, NMin: 1, NMax: 1,
		Resolutions: []string{"1K"}, AspectRatios: []string{"1:1"},
		OutputFormats: []string{falSquareFormat(route.upstream)}, NativeSizes: map[string]string{"1:1": "1024x1024"},
		FixedOutputPrices: map[string]int{"1k": route.price},
	}
}

var modelSpecs = func() map[string]ModelSpec {
	classicShapes := []nativeImageShape{
		{AspectRatio: "1:1", Size: "1024x1024"},
		{AspectRatio: "3:2", Size: "1536x1024"},
		{AspectRatio: "2:3", Size: "1024x1536"},
	}
	gpt2Shapes := append(slices.Clone(classicShapes),
		nativeImageShape{AspectRatio: "4:3", Size: "1536x1152"},
		nativeImageShape{AspectRatio: "3:4", Size: "1152x1536"},
		nativeImageShape{AspectRatio: "16:9", Size: "1536x864"},
		nativeImageShape{AspectRatio: "9:16", Size: "864x1536"},
		nativeImageShape{AspectRatio: "21:9", Size: "1536x672"},
	)
	specs := []ModelSpec{
		atlasSpec("midjourney/niji-8"),
		atlasSpec("midjourney/v8.1"),
		atlasSpec("midjourney/v8.2"),
		googleSquareSpec("gemini-3.1-flash-lite-image"),
		googleSquareSpec("gemini-3-pro-image"),
		googleSpec("google/gemini-3.1-flash-image"),
		{
			ID: "google/gemini-nano-banana-3", Provider: "google-ai-studio", UpstreamID: "gemini-nano-banana-3",
			Pricing: PricingGeminiTokens, NMin: 1, NMax: 1,
			// Only these two square tiers share the Flash Image output meter.
			Resolutions: []string{"1K", "2K"}, AspectRatios: []string{"1:1"},
		},
		googleSpec("google/gemini-3.1-flash-image-preview"),
		openAISpec("openai/gpt-image-1-mini", classicShapes, []string{"auto", "transparent", "opaque"}),
		openAISpec("openai/gpt-image-1", classicShapes, []string{"auto", "transparent", "opaque"}),
		openAISpec("openai/gpt-image-2", gpt2Shapes, []string{"auto", "opaque"}),
		openAI25Spec("openai/gpt-image-2.5-flare", gpt2Shapes),
		openAI25Spec("openai/gpt-image-2.5-sunburst", gpt2Shapes),
		openAI26Spec("openai/gpt-image-2.6-flare"),
		openAI26Spec("openai/gpt-image-2.6-sunburst"),
		xaiSpec("x-ai/grok-imagine-image-quality", nil, map[string]int{"1k": 50_000, "2k": 70_000}),
		xaiSpec("x-ai/grok-imagine-image-2.0", []string{"low", "medium"}, map[string]int{
			"low_1k": 40_000, "low_2k": 60_000, "medium_1k": 60_000, "medium_2k": 80_000,
		}),
		recraftSpec("recraft/recraftv4_1_pro", "recraftv4_1_pro", "2K", "2048x2048", 210_000),
		recraftSpec("recraft/recraftv4_1_utility_pro", "recraftv4_1_utility_pro", "2K", "2048x2048", 210_000),
		recraftSpec("recraft/recraftv4_1", "recraftv4_1", "1K", "1024x1024", 35_000),
		recraftSpec("recraft/recraftv4_1_utility", "recraftv4_1_utility", "1K", "1024x1024", 35_000),
		recraftSpec("recraft/recraftv4_pro", "recraftv4_pro", "2K", "2048x2048", 250_000),
		recraftSpec("recraft/recraftv4", "recraftv4", "1K", "1024x1024", 40_000),
		recraftSpec("recraft/recraftv3", "recraftv3", "1K", "1024x1024", 40_000),
		recraftSpec("recraft/recraftv2", "recraftv2", "1K", "1024x1024", 22_000),
		nscaleSpec(),
		fixedSquareSpec("black-forest-labs/flux-2-klein-4b", "bfl", "flux-2-klein-4b", "jpeg", map[string]int{"1k": 14_000}),
		fixedSquareSpec("black-forest-labs/flux-2-klein-9b", "bfl", "flux-2-klein-9b", "jpeg", map[string]int{"1k": 15_000}),
		fixedSquareSpec("black-forest-labs/flux-2-pro", "bfl", "flux-2-pro", "jpeg", map[string]int{"1k": 30_000}),
		fixedSquareSpec("black-forest-labs/flux-2-max", "bfl", "flux-2-max", "jpeg", map[string]int{"1k": 70_000}),
		fixedSquareSpec("black-forest-labs/flux-2-flex", "bfl", "flux-2-flex", "jpeg", map[string]int{"1k": 50_000}),
		fixedSquareSpec("black-forest-labs/flux-3-image-klein", "bfl", "flux-3-image-klein", "jpeg", map[string]int{"1k": 9_000}),
		fixedSquareSpec("black-forest-labs/flux-3-image", "bfl", "flux-3-image", "png", map[string]int{"1k": 48_000}),
		fixedSquareSpec("black-forest-labs/flux-3-1-image", "bfl", "flux-3.1-image", "png", map[string]int{"1k": 30_000}),
		fixedSquareSpec("qwen/qwen-image-3", "alibaba", "qwen-image-3.0", "png", map[string]int{"1k": 24_754}),
		fixedSquareSpec("tencent/hy-image-v3.5-preview", "tencent", "hy-image-v3.5-preview", "png", map[string]int{"1k": 24_000}),
		fixedSquareSpec("tencent/hy-image-v3.5", "tencent", "hy-image-v3.5", "png", map[string]int{"1k": 24_000}),
		fixedSquareSpec("tencent/seedream-image-v5.0-flash", "tencent", "seedream-image-v5.0-flash", "png", map[string]int{"1k": 18_000}),
		fixedSquareSpec("tencent/seedream-image-v5.5", "tencent", "seedream-image-v5.5", "png", map[string]int{"1k": 20_000}),
		tokenHubSpec("minimax-image-h3"),
		tokenHubSpec("minimax-image-h3-highspeed"),
		tokenHubSpec("hidream-image-o1-1.5"),
		tokenHubSpec("hidream-image-o1-1.5-edit"),
		tokenHubSpec("kling-image-v4"),
		tokenHubSpec("kling-image-v4-long"),
		tokenHubSpec("wand-vega-image-2.0-flash"),
		fixedSquareSpec("qwen/qwen-image-3-pro", "alibaba", "qwen-image-3.0-pro", "png", map[string]int{"1k": 34_380}),
		fixedSquareSpec("qwen/qwen-image-2.1-pro", "alibaba", "qwen-image-2.1-pro", "png", map[string]int{"1k": 35_333}),
		fixedSquareSpec("qwen/qwen-image-2.1-turbo", "alibaba", "qwen-image-2.1-turbo", "png", map[string]int{"1k": 14_133}),
		fixedSquareSpec("krea/krea-2-medium", "krea", "krea/krea-2/medium", "", map[string]int{"1k": 30_000}),
		fixedSquareSpec("krea/krea-2-large", "krea", "krea/krea-2/large", "", map[string]int{"1k": 60_000}),
		fixedSquareSpec("krea/krea-2-medium-turbo", "krea", "krea/krea-2/medium-turbo", "", map[string]int{"1k": 15_000}),
		recraftSpec("recraft/recraft-v4.1-flash-v2", "recraftv4_1_flash_v2", "1K", "1024x1024", 7_000),
		byteplusSquareSpec("bytedance-seed/seedream-4.5", "seedream-4-5-251128", 40_000),
		byteplusSquareSpec("bytedance-seed/seedream-5-0-flash", "dola-seedream-5-0-flash-260915", 18_000),
		byteplusSquareSpec("bytedance-seed/seedream-5-0-pro", "dola-seedream-5-0-pro-260628", 90_000),
		riverflowSpec(),
		decartSpec(),
	}
	for id := range falSquares {
		specs = append(specs, falSpec(id))
	}
	result := make(map[string]ModelSpec, len(specs))
	for _, spec := range specs {
		result[spec.ID] = cloneSpec(spec)
	}
	return result
}()

func cloneSpec(spec ModelSpec) ModelSpec {
	spec.Resolutions = slices.Clone(spec.Resolutions)
	spec.AspectRatios = slices.Clone(spec.AspectRatios)
	spec.Qualities = slices.Clone(spec.Qualities)
	spec.Backgrounds = slices.Clone(spec.Backgrounds)
	spec.OutputFormats = slices.Clone(spec.OutputFormats)
	spec.NativeSizes = maps.Clone(spec.NativeSizes)
	spec.AllowedPassthrough = slices.Clone(spec.AllowedPassthrough)
	spec.FixedOutputPrices = maps.Clone(spec.FixedOutputPrices)
	return spec
}

func Spec(model string) (ModelSpec, bool) {
	spec, ok := modelSpecs[model]
	return cloneSpec(spec), ok
}

func ModelIDs() []string {
	ids := slices.Collect(maps.Keys(modelSpecs))
	slices.Sort(ids)
	return ids
}

func Parse(raw []byte) (*ResolvedRequest, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var req Request
	if err := decoder.Decode(&req); err != nil {
		return nil, &RequestError{Message: "invalid image request"}
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, &RequestError{Message: "invalid image request"}
	}
	req.Model = strings.TrimSpace(req.Model)
	spec, ok := Spec(req.Model)
	if !ok {
		return nil, &RequestError{Message: "model does not support image generation", Param: "model"}
	}
	if strings.TrimSpace(req.Prompt) == "" {
		return nil, &RequestError{Message: "prompt is required", Param: "prompt"}
	}
	if len(req.Prompt) > MaxPromptBytes {
		return nil, &RequestError{Message: "prompt is too long", Param: "prompt"}
	}
	if _, ok := tencentSeedream[spec.UpstreamID]; spec.Provider == "tencent" && ok {
		if err := validateSeedreamPrompt(req.Prompt); err != nil {
			return nil, err
		}
	}
	if spec.Provider == "atlas-cloud" {
		if err := validateAtlasPrompt(req.Prompt); err != nil {
			return nil, err
		}
	}
	n := spec.NMin
	if req.N != nil {
		n = *req.N
	}
	if n < spec.NMin || n > spec.NMax {
		return nil, unsupportedRange("n", spec.NMin, spec.NMax)
	}
	if len(req.InputReferences) < spec.MinInputReferences || len(req.InputReferences) > spec.MaxInputReferences {
		return nil, unsupportedRange("input_references", spec.MinInputReferences, spec.MaxInputReferences)
	}
	for i, reference := range req.InputReferences {
		if reference.Type != "image_url" || strings.TrimSpace(reference.ImageURL.URL) == "" {
			return nil, &RequestError{
				Message: "each input reference must be an image_url with a non-empty url",
				Param:   fmt.Sprintf("input_references[%d]", i),
			}
		}
	}
	if err := validateProviderOptions(req.Provider, spec); err != nil {
		return nil, err
	}
	if req.Seed != nil {
		return nil, &RequestError{Message: "seed is not supported by the selected endpoint", Param: "seed"}
	}
	if req.OutputCompression != nil {
		if !spec.Compression {
			return nil, &RequestError{Message: "output_compression is not supported by the selected endpoint", Param: "output_compression"}
		}
		if *req.OutputCompression < 0 || *req.OutputCompression > 100 {
			return nil, unsupportedRange("output_compression", 0, 100)
		}
	}

	resolution, err := resolveEnum("resolution", req.Resolution, spec.Resolutions, defaultResolution(spec))
	if err != nil {
		return nil, err
	}
	aspectRatio, err := resolveEnum("aspect_ratio", req.AspectRatio, spec.AspectRatios, defaultAspectRatio(spec))
	if err != nil {
		return nil, err
	}
	quality, err := resolveQuality(req.Quality, spec)
	if err != nil {
		return nil, err
	}
	background, err := resolveEnum("background", req.Background, spec.Backgrounds, defaultValue(spec.Backgrounds))
	if err != nil {
		return nil, err
	}
	format, err := resolveEnum("output_format", req.OutputFormat, spec.OutputFormats, defaultOutputFormat(spec))
	if err != nil {
		return nil, err
	}
	if background == "transparent" && format != "png" && format != "webp" {
		return nil, &RequestError{Message: "transparent background requires png or webp output", Param: "background"}
	}
	if req.Size != "" {
		resolution, aspectRatio, err = resolveSize(
			req.Size, resolution, aspectRatio, spec,
			strings.TrimSpace(req.Resolution) != "", strings.TrimSpace(req.AspectRatio) != "",
		)
		if err != nil {
			return nil, err
		}
	}
	return &ResolvedRequest{
		Request: req, Spec: spec, N: n, Resolution: resolution, AspectRatio: aspectRatio,
		Quality: quality, Background: background, Format: format,
	}, nil
}

func defaultResolution(spec ModelSpec) string {
	if spec.Pricing == PricingGeminiTokens {
		return "1K"
	}
	if (spec.Pricing == PricingFixed || spec.Pricing == PricingTokenHub) && len(spec.Resolutions) > 0 {
		return spec.Resolutions[0]
	}
	return ""
}

func defaultAspectRatio(spec ModelSpec) string {
	if slices.Contains(spec.AspectRatios, "auto") {
		return "auto"
	}
	if slices.Contains(spec.AspectRatios, "1:1") {
		return "1:1"
	}
	return ""
}

func defaultOutputFormat(spec ModelSpec) string {
	if spec.Provider == "openai" {
		return "png"
	}
	if len(spec.OutputFormats) > 0 {
		return spec.OutputFormats[0]
	}
	return ""
}

func defaultValue(values []string) string {
	if slices.Contains(values, "auto") {
		return "auto"
	}
	if len(values) > 0 {
		return values[0]
	}
	return ""
}

func resolveQuality(raw string, spec ModelSpec) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if len(spec.Qualities) == 0 {
		// OpenRouter's normalized contract explicitly ignores quality for
		// providers without a native quality knob.
		return "", nil
	}
	fallback := defaultValue(spec.Qualities)
	if spec.ID == "x-ai/grok-imagine-image-2.0" {
		fallback = "medium"
	}
	return resolveEnum("quality", value, spec.Qualities, fallback)
}

func resolveEnum(field, raw string, values []string, fallback string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return fallback, nil
	}
	if field == "resolution" {
		value = normalizeResolution(value)
	} else if field != "aspect_ratio" {
		value = strings.ToLower(value)
	}
	if len(values) == 0 || !slices.Contains(values, value) {
		return "", &RequestError{Message: field + " is not supported by the selected endpoint", Param: field}
	}
	return value, nil
}

func normalizeResolution(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "512":
		return "512"
	case "1K":
		return "1K"
	case "2K":
		return "2K"
	case "4K":
		return "4K"
	case "480P":
		return "480p"
	case "720P":
		return "720p"
	default:
		return strings.TrimSpace(raw)
	}
}

func resolveSize(
	raw, resolution, aspectRatio string,
	spec ModelSpec,
	resolutionExplicit, aspectRatioExplicit bool,
) (string, string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	if tier := normalizeResolution(value); slices.Contains(spec.Resolutions, tier) {
		if resolutionExplicit && resolution != tier {
			return "", "", &RequestError{Message: "size conflicts with resolution", Param: "size"}
		}
		return tier, aspectRatio, nil
	}
	if spec.Pricing == PricingGeminiTokens {
		native, ok := googleNativeSizes[value]
		if !ok || !slices.Contains(spec.Resolutions, native.Resolution) || !slices.Contains(spec.AspectRatios, native.AspectRatio) {
			return "", "", &RequestError{Message: "size is not a native size for this model", Param: "size"}
		}
		if resolutionExplicit && resolution != native.Resolution {
			return "", "", &RequestError{Message: "size conflicts with resolution", Param: "size"}
		}
		if aspectRatioExplicit && aspectRatio != native.AspectRatio {
			return "", "", &RequestError{Message: "size conflicts with aspect_ratio", Param: "size"}
		}
		return native.Resolution, native.AspectRatio, nil
	}
	if len(spec.NativeSizes) != 0 && (spec.Provider == "openai" || spec.Provider == "atlas-cloud") {
		ratio := ""
		for candidate, size := range spec.NativeSizes {
			if size == value {
				ratio = candidate
				break
			}
		}
		if ratio == "" {
			return "", "", &RequestError{Message: "size is not a native size for this model", Param: "size"}
		}
		if aspectRatioExplicit && aspectRatio != ratio {
			return "", "", &RequestError{Message: "size conflicts with aspect_ratio", Param: "size"}
		}
		return resolution, ratio, nil
	}
	return "", "", &RequestError{Message: "size is not supported by the selected endpoint", Param: "size"}
}

func validateProviderOptions(provider *types.ProviderRouting, spec ModelSpec) error {
	if provider == nil || len(provider.Options) == 0 {
		return nil
	}
	for slug, rawOptions := range provider.Options {
		if slug != spec.Provider {
			return &RequestError{Message: "provider.options contains an unsupported provider", Param: "provider.options." + slug}
		}
		options, ok := rawOptions.(map[string]any)
		if !ok {
			return &RequestError{Message: "provider options must be an object", Param: "provider.options." + slug}
		}
		for key := range options {
			if !slices.Contains(spec.AllowedPassthrough, key) {
				return &RequestError{Message: "provider option is not allowed by the selected endpoint", Param: "provider.options." + slug + "." + key}
			}
		}
	}
	return nil
}

func unsupportedRange(field string, minimum, maximum int) *RequestError {
	return &RequestError{
		Message: field + " must be between " + strconv.Itoa(minimum) + " and " + strconv.Itoa(maximum),
		Param:   field,
	}
}

func (r *ResolvedRequest) MaxOutputTokens() int {
	if r.Spec.Pricing == PricingTokenHub {
		return tokenHubImages[r.Spec.UpstreamID].limit
	}
	if r.Spec.Pricing == PricingGeminiTokens {
		return googleOutputTokensByResolution[r.Resolution]
	}
	if r.Spec.Pricing == PricingOpenAITokens {
		if strings.HasPrefix(r.Spec.ID, "openai/gpt-image-2.5-") {
			// The 2.5 quality ladder includes xhigh/max. Reserve separately
			// from older GPT Image models and settle only reported usage.
			return 32_768 * r.N
		}
		// All normalized OpenAI sizes are at most 1536 px on the long edge.
		// Eight thousand covers the high-quality output-token ceiling for those
		// native sizes without placing a punitive 20k-token hold on every image.
		return 8_000 * r.N
	}
	return 1
}

func (r *ResolvedRequest) BilledGeminiOutputTokens() int {
	return googleOutputTokensByResolution[r.Resolution]
}

func (r *ResolvedRequest) FixedProviderCostMicrodollars() int {
	if r.Spec.Pricing != PricingFixed {
		return 0
	}
	variant := strings.ToLower(r.Resolution)
	if r.Quality != "" {
		variant = r.Quality + "_" + variant
	}
	units := r.N
	if r.Spec.FixedPerJob {
		units = 1
	}
	return r.Spec.FixedOutputPrices[variant]*units + r.Spec.FixedInputPrice*len(r.Request.InputReferences)
}

func (r *ResolvedRequest) FixedCustomerCostMicrodollars() int {
	providerCost := r.FixedProviderCostMicrodollars()
	if providerCost == 0 {
		return 0
	}
	// ceil(provider * 1.055), exactly matching control-plane prepaid markup.
	return (providerCost*211 + 199) / 200
}

func (r *ResolvedRequest) PassthroughOptions() map[string]any {
	if r.Request.Provider == nil {
		return nil
	}
	options, _ := r.Request.Provider.Options[r.Spec.Provider].(map[string]any)
	return maps.Clone(options)
}

func GoogleNativeDimensions(resolution, aspectRatio string) (int, int, bool) {
	for size, native := range googleNativeSizes {
		if native.Resolution != resolution || native.AspectRatio != aspectRatio {
			continue
		}
		var width, height int
		if _, err := fmt.Sscanf(size, "%dx%d", &width, &height); err == nil {
			return width, height, true
		}
	}
	return 0, 0, false
}
