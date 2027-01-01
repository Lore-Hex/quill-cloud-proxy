package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type byokRoundTripFunc func(*http.Request) (*http.Response, error)

func (f byokRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestOpenAICompatibleBYOKProvidersIncludeTogether(t *testing.T) {
	for _, provider := range []string{
		"openai",
		"cerebras",
		"deepseek",
		"mistral",
		"kimi",
		"gemini",
		"google-ai-studio",
		"zai",
		"together",
		"fireworks",
		"grok",
		"novita",
		"phala",
		"siliconflow",
		"tinfoil",
		"venice",
		"parasail",
		"lightning",
		"gmi",
		"deepinfra",
		"friendli",
		"baseten",
		"telnyx",
		"thinkingmachines",
		"wafer",
		"crusoe",
		"makora",
		"nebius",
		"minimax",
		"xiaomi",
		"stepfun",
		"relace",
		"tencent",
	} {
		if !isOpenAICompatibleBYOKProvider(provider) {
			t.Fatalf("%s should be an OpenAI-compatible BYOK provider", provider)
		}
		if directBaseURL(provider) == "" {
			t.Fatalf("%s is missing a direct base URL", provider)
		}
	}
	if isOpenAICompatibleBYOKProvider("anthropic") {
		t.Fatal("anthropic should use the native BYOK adapter")
	}
	if isOpenAICompatibleBYOKProvider("google-vertex") {
		t.Fatal("Vertex must use workload identity, not an AI Studio BYOK key")
	}
}

func TestNewProviderDirectBaseURLs(t *testing.T) {
	for provider, want := range map[string]string{
		"stepfun": "https://api.stepfun.ai/v1",
		"relace":  "https://models.relace.ai/v1",
	} {
		if got := directBaseURL(provider); got != want {
			t.Fatalf("directBaseURL(%q) = %q, want %q", provider, got, want)
		}
	}
}

func TestPerplexityUsesSonarPathAndPinnedLowContext(t *testing.T) {
	httpc := &http.Client{Transport: byokRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://api.perplexity.ai/v1/sonar" {
			t.Fatalf("url = %q", req.URL.String())
		}
		var payload map[string]any
		if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload["model"] != "sonar" || payload["search_context_size"] != "low" {
			t.Fatalf("payload = %#v", payload)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body: io.NopCloser(strings.NewReader(strings.Join([]string{
				`data: {"id":"x","choices":[{"delta":{"content":"PONG"},"finish_reason":null}]}`,
				``,
				`data: {"id":"x","choices":[{"delta":{},"finish_reason":"stop"}]}`,
				``,
				`data: [DONE]`,
				``,
			}, "\n"))),
		}, nil
	})}
	err := invokeOpenAICompatibleStreamingWithClientOptions(
		t.Context(), httpc, "perplexity", "https://api.perplexity.ai/v1", "key",
		&qtypes.OpenAIChatRequest{Model: "perplexity/sonar"},
		&qtypes.AnthropicMessagesRequest{
			Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply PONG"}},
		},
		io.Discard, "sonar", openAICompatibleInvocationOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
}

func TestBuildOpenAICompatibleRequestCarriesInboundParams(t *testing.T) {
	seed := 7
	frequencyPenalty := 0.4
	presencePenalty := 0.8
	topK := 32
	n := 3
	logprobs := true
	topLogprobs := 2
	thinking := map[string]any{"type": "enabled", "budget_tokens": 1024}
	req := &qtypes.OpenAIChatRequest{
		Seed:             &seed,
		FrequencyPenalty: &frequencyPenalty,
		PresencePenalty:  &presencePenalty,
		N:                &n,
		LogitBias:        map[string]float64{"42": -1.5},
		Logprobs:         &logprobs,
		TopLogprobs:      &topLogprobs,
		Stop:             []string{"END"},
	}
	body := &qtypes.AnthropicMessagesRequest{
		MaxTokens:         123,
		MaxTokensExplicit: true,
		TopK:              &topK,
		Thinking:          thinking,
	}
	got := buildOpenAICompatibleRequest(
		"openai",
		"gpt-4o-mini",
		req,
		body,
		[]chatMessage{{Role: "user", Content: "hi"}},
	)
	if got.Seed == nil || *got.Seed != seed {
		t.Fatalf("seed = %#v, want %d", got.Seed, seed)
	}
	if got.FrequencyPenalty == nil || *got.FrequencyPenalty != frequencyPenalty {
		t.Fatalf("frequency_penalty = %#v", got.FrequencyPenalty)
	}
	if got.PresencePenalty == nil || *got.PresencePenalty != presencePenalty {
		t.Fatalf("presence_penalty = %#v", got.PresencePenalty)
	}
	if got.TopK == nil || *got.TopK != topK {
		t.Fatalf("top_k = %#v, want %d", got.TopK, topK)
	}
	if got.Thinking == nil {
		t.Fatal("thinking was not forwarded")
	}
	if got.LogitBias["42"] != -1.5 {
		t.Fatalf("logit_bias = %#v", got.LogitBias)
	}
	stop, ok := got.Stop.([]string)
	if !ok || len(stop) != 1 || stop[0] != "END" {
		t.Fatalf("stop = %#v", got.Stop)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	for _, key := range []string{"n"} {
		if _, ok := payload[key]; ok {
			t.Fatalf("%s present in payload: %s", key, encoded)
		}
	}
	if payload["logprobs"] != true || payload["top_logprobs"] != float64(topLogprobs) {
		t.Fatalf("logprobs fields were not forwarded: %s", encoded)
	}
}

func TestBuildOpenAICompatibleRequestCarriesOpenAIServiceTier(t *testing.T) {
	req := &qtypes.OpenAIChatRequest{ServiceTier: "priority"}
	got := buildOpenAICompatibleRequest(
		"openai",
		"gpt-5.6-sol",
		req,
		&qtypes.AnthropicMessagesRequest{},
		[]chatMessage{{Role: "user", Content: "hi"}},
	)
	if got.ServiceTier != "priority" {
		t.Fatalf("service_tier = %q, want priority", got.ServiceTier)
	}

	otherProvider := buildOpenAICompatibleRequest(
		"together",
		"openai/gpt-oss-120b",
		req,
		&qtypes.AnthropicMessagesRequest{},
		[]chatMessage{{Role: "user", Content: "hi"}},
	)
	if otherProvider.ServiceTier != "" {
		t.Fatalf("non-OpenAI service_tier = %q, want omitted", otherProvider.ServiceTier)
	}
}

func TestBuildGoogleAIStudioRequestUsesCostConsciousFlashReasoningDefaults(t *testing.T) {
	cases := []struct {
		name   string
		model  string
		effort string
	}{
		{
			name:   "Gemini 2.5 Flash disables thinking",
			model:  "gemini-2.5-flash",
			effort: "none",
		},
		{
			name:   "Gemini 3.6 Flash uses minimal thinking",
			model:  "gemini-3.6-flash",
			effort: "minimal",
		},
		{
			name:   "Gemini 3.7 Flash uses low thinking",
			model:  "gemini-3.7-flash",
			effort: "low",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildOpenAICompatibleRequest(
				"google-ai-studio",
				tc.model,
				&qtypes.OpenAIChatRequest{},
				&qtypes.AnthropicMessagesRequest{},
				[]chatMessage{{Role: "user", Content: "Reply PONG"}},
			)
			if got.ReasoningEffort != tc.effort {
				t.Fatalf("reasoning_effort = %q, want %q", got.ReasoningEffort, tc.effort)
			}
		})
	}
}

func TestBuildGoogleAIStudioRequestPreservesExplicitReasoningAndImageDefaults(t *testing.T) {
	explicit := buildOpenAICompatibleRequest(
		"google-ai-studio",
		"gemini-3.6-flash",
		&qtypes.OpenAIChatRequest{ReasoningEffort: "high"},
		&qtypes.AnthropicMessagesRequest{},
		nil,
	)
	if explicit.ReasoningEffort != "high" {
		t.Fatalf("explicit reasoning_effort = %q, want high", explicit.ReasoningEffort)
	}

	image := buildOpenAICompatibleRequest(
		"google-ai-studio",
		"gemini-3.1-flash-image-preview",
		&qtypes.OpenAIChatRequest{},
		&qtypes.AnthropicMessagesRequest{},
		nil,
	)
	if image.ReasoningEffort != "" {
		t.Fatalf("image reasoning_effort = %q, want empty", image.ReasoningEffort)
	}

	pro := buildOpenAICompatibleRequest(
		"google-ai-studio",
		"gemini-3.1-pro-preview",
		&qtypes.OpenAIChatRequest{},
		&qtypes.AnthropicMessagesRequest{},
		nil,
	)
	if pro.ReasoningEffort != "" {
		t.Fatalf("pro reasoning_effort = %q, want empty", pro.ReasoningEffort)
	}
}

func TestBuildGoogleAIStudioRequestNormalizesGemini37MinimalThinking(t *testing.T) {
	t.Run("top-level effort", func(t *testing.T) {
		got := buildOpenAICompatibleRequest(
			"google-ai-studio",
			"gemini-3.7-flash",
			&qtypes.OpenAIChatRequest{ReasoningEffort: "minimal"},
			&qtypes.AnthropicMessagesRequest{},
			nil,
		)
		if got.ReasoningEffort != "low" {
			t.Fatalf("reasoning_effort = %q, want low", got.ReasoningEffort)
		}
	})

	t.Run("reasoning object without mutating caller", func(t *testing.T) {
		original := map[string]any{"effort": "minimal", "exclude": true}
		got := buildOpenAICompatibleRequest(
			"google-ai-studio",
			"gemini-3.7-flash",
			&qtypes.OpenAIChatRequest{Reasoning: original},
			&qtypes.AnthropicMessagesRequest{},
			nil,
		)
		if got.ReasoningEffort != "low" || got.Reasoning != nil {
			t.Fatalf("effort=%q reasoning=%#v, want native low without unsupported reasoning object", got.ReasoningEffort, got.Reasoning)
		}
		if original["effort"] != "minimal" {
			t.Fatalf("caller reasoning mutated: %#v", original)
		}
	})
}

func TestBuildEngyQwenRequestDisablesThinkingForVisibleOutput(t *testing.T) {
	got := buildOpenAICompatibleRequest(
		"engy",
		"qwen3.6-35b-a3b",
		&qtypes.OpenAIChatRequest{},
		&qtypes.AnthropicMessagesRequest{},
		[]chatMessage{{Role: "user", Content: "Reply PONG"}},
	)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	kwargs, ok := payload["chat_template_kwargs"].(map[string]any)
	if !ok {
		t.Fatalf("chat_template_kwargs missing from Engy Qwen payload: %s", encoded)
	}
	if enableThinking, ok := kwargs["enable_thinking"].(bool); !ok || enableThinking {
		t.Fatalf("enable_thinking = %#v, want false", kwargs["enable_thinking"])
	}

	other := buildOpenAICompatibleRequest(
		"engy",
		"glm-5.2",
		&qtypes.OpenAIChatRequest{},
		&qtypes.AnthropicMessagesRequest{},
		nil,
	)
	otherEncoded, err := json.Marshal(other)
	if err != nil {
		t.Fatalf("marshal other request: %v", err)
	}
	if strings.Contains(string(otherEncoded), "chat_template_kwargs") {
		t.Fatalf("Engy GLM payload unexpectedly changed: %s", otherEncoded)
	}
}

func TestBuildMetaOpenRouterRequestCarriesReasoningWithoutThinkingAlias(t *testing.T) {
	reasoning := map[string]any{"effort": "minimal"}
	req := &qtypes.OpenAIChatRequest{
		Reasoning:       reasoning,
		ReasoningEffort: "minimal",
	}
	body := &qtypes.AnthropicMessagesRequest{
		Thinking: map[string]any{"type": "enabled", "budget_tokens": 128},
	}

	got := buildOpenAICompatibleRequest(
		"meta",
		"meta/muse-spark-1.1",
		req,
		body,
		[]chatMessage{{Role: "user", Content: "Reply PONG"}},
	)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload["reasoning_effort"] != "minimal" {
		t.Fatalf("reasoning_effort = %#v, want minimal", payload["reasoning_effort"])
	}
	if _, ok := payload["reasoning"]; ok {
		t.Fatalf("Meta native chat must use reasoning_effort, not reasoning: %s", encoded)
	}
	if _, ok := payload["thinking"]; ok {
		t.Fatalf("Meta must receive reasoning_effort, not thinking: %s", encoded)
	}
	if got := directBaseURL("meta"); got != "https://api.meta.ai/v1" {
		t.Fatalf("directBaseURL(meta) = %q", got)
	}
	if got := directModelID("meta", "meta/muse-spark-1.1", "meta/muse-spark-1.1"); got != "muse-spark-1.1" {
		t.Fatalf("directModelID(meta) = %q", got)
	}
}

func TestInvokeMetaUsesDirectKeyAndExactMuseID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Path; got != "/chat/completions" {
			t.Errorf("path = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer meta-test" {
			t.Errorf("authorization = %q", got)
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if payload["model"] != "muse-spark-1.1" {
			t.Errorf("model = %#v", payload["model"])
		}
		if payload["reasoning_effort"] != "minimal" {
			t.Errorf("reasoning_effort = %#v", payload["reasoning_effort"])
		}
		if _, ok := payload["thinking"]; ok {
			t.Errorf("unexpected thinking alias in request: %#v", payload)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"PONG\"},\"finish_reason\":\"stop\"}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	req := &qtypes.OpenAIChatRequest{
		Model:           "meta/muse-spark-1.1",
		ReasoningEffort: "minimal",
	}
	body := &qtypes.AnthropicMessagesRequest{
		Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply PONG"}},
	}
	var out bytes.Buffer
	err := invokeOpenAICompatibleStreamingWithClient(
		context.Background(),
		server.Client(),
		"meta",
		server.URL,
		"meta-test",
		req,
		body,
		&out,
		"meta/muse-spark-1.1",
	)
	if err != nil {
		t.Fatalf("invoke Muse: %v", err)
	}
	if !strings.Contains(out.String(), `"text":"PONG"`) {
		t.Fatalf("translated output lost PONG: %s", out.String())
	}
}

func TestBuildOpenAICompatibleRequestOmitsRouterOnlyMetadata(t *testing.T) {
	req := &qtypes.OpenAIChatRequest{
		User:          "user-123",
		SessionID:     "matter-456",
		Trace:         map[string]any{"source": "eval"},
		Tags:          qtypes.NewRequestTags(qtypes.TagMap{"team": "legal"}),
		App:           "Contract Review",
		HTTPReferer:   "https://legal.example/app",
		AppCategories: []string{"legal"},
	}
	got := buildOpenAICompatibleRequest(
		"openai",
		"gpt-4o-mini",
		req,
		&qtypes.AnthropicMessagesRequest{},
		[]chatMessage{{Role: "user", Content: "private input"}},
	)
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, forbidden := range []string{
		"user-123",
		"matter-456",
		"source",
		"team",
		"Contract Review",
		"legal.example",
	} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("provider payload leaked %q: %s", forbidden, body)
		}
	}
}

func TestBuildOpenAICompatibleRequestForwardsSupportedOpenRouterParameters(t *testing.T) {
	topA := 0.7
	minP := 0.05
	repetitionPenalty := 1.1
	logprobs := true
	topLogprobs := 3
	topK := 40
	req := &qtypes.OpenAIChatRequest{
		TopA:               &topA,
		MinP:               &minP,
		RepetitionPenalty:  &repetitionPenalty,
		Logprobs:           &logprobs,
		TopLogprobs:        &topLogprobs,
		Prediction:         map[string]any{"type": "content", "content": "prefix"},
		PromptCacheKey:     "tenant-cache",
		PromptCacheOptions: map[string]any{"retention": "24h"},
	}
	body := &qtypes.AnthropicMessagesRequest{TopK: &topK}

	got := buildOpenAICompatibleRequest("deepinfra", "test/model", req, body, nil)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatal(err)
	}
	for field := range map[string]struct{}{
		"top_a": {}, "min_p": {}, "repetition_penalty": {}, "logprobs": {},
		"top_logprobs": {}, "prediction": {}, "prompt_cache_key": {},
		"prompt_cache_options": {}, "top_k": {},
	} {
		if _, ok := payload[field]; !ok {
			t.Fatalf("missing %s in upstream payload: %s", field, encoded)
		}
	}
}

func TestBuildOpenAICompatibleRequestOmitsAbsentInboundParams(t *testing.T) {
	got := buildOpenAICompatibleRequest(
		"openai",
		"gpt-4o-mini",
		&qtypes.OpenAIChatRequest{},
		&qtypes.AnthropicMessagesRequest{},
		nil,
	)
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	for _, key := range []string{
		"seed",
		"frequency_penalty",
		"presence_penalty",
		"logit_bias",
		"logprobs",
		"top_logprobs",
		"n",
		"stop",
		"top_k",
		"thinking",
	} {
		if _, ok := payload[key]; ok {
			t.Fatalf("%s present in payload: %s", key, encoded)
		}
	}
}

func TestBuildOpenAICompatibleRequestUsesSharedMaxTokensNotAnthropicThinkingBump(t *testing.T) {
	maxTokens := 100
	req := &qtypes.OpenAIChatRequest{
		Messages:        []qtypes.OpenAIChatMessage{{Role: "user", Content: "think"}},
		MaxTokens:       &maxTokens,
		ReasoningEffort: "high",
	}
	body, err := adapter.ToAnthropic(req, "model-ignored")
	if err != nil {
		t.Fatalf("ToAnthropic: %v", err)
	}
	if body.MaxTokens != maxTokens {
		t.Fatalf("shared MaxTokens = %d, want %d", body.MaxTokens, maxTokens)
	}
	if body.AnthropicDispatchMaxTokens() <= body.MaxTokens {
		t.Fatalf("AnthropicDispatchMaxTokens = %d, shared MaxTokens = %d", body.AnthropicDispatchMaxTokens(), body.MaxTokens)
	}
	got := buildOpenAICompatibleRequest(
		"openai",
		"gpt-4o-mini",
		req,
		body,
		[]chatMessage{{Role: "user", Content: "think"}},
	)
	if got.MaxTokens != maxTokens {
		t.Fatalf("OpenAI-compatible max_tokens = %d, want %d", got.MaxTokens, maxTokens)
	}
}

func TestTogetherDirectModelMapping(t *testing.T) {
	got := directModelID("together", "meta-llama/llama-3.3-70b-instruct", "")
	want := "meta-llama/Llama-3.3-70B-Instruct-Turbo"
	if got != want {
		t.Fatalf("directModelID for Together = %q, want %q", got, want)
	}
}

// TestGemma4DispatchMaps locks in the per-provider native-id mapping
// for the gemma-4 family. The bug this guards against is the one we
// hit live on 2026-05-11 where the generic `directModelID` fall-
// through stripped the `google/` author prefix and shipped a bare
// `gemma-4-31b-it` to providers that expected their own native
// slugs ⇒ HTTP 400 "failed to find the model" for ALL five new
// gemma-4 hosts.
func TestGemma4DispatchMaps(t *testing.T) {
	cases := []struct {
		provider string
		want     string
	}{
		{"lightning", "lightning-ai/gemma-4-31B-it"},
		{"parasail", "parasail-gemma-4-31b-it"},
		{"deepinfra", "google/gemma-4-31B-it"},
		{"gmi", "google/gemma-4-31b-it"},
	}
	for _, tc := range cases {
		got := directModelID(tc.provider, "google/gemma-4-31b-it", "google/gemma-4-31b-it")
		if got != tc.want {
			t.Errorf("directModelID(%q, google/gemma-4-31b-it) = %q, want %q", tc.provider, got, tc.want)
		}
	}
}

// TestPerProviderNativeMaps covers the broader audit — every entry
// in `providerNativeModelMaps` should resolve to its mapped native
// id when dispatched against that provider. The non-gemma-4
// regressions caught during the 2026-05-11 audit (tinfoil's
// `kimi-k2-6`, together's backfilled `Llama-3.1-70B-Instruct-Turbo`,
// deepinfra's `Meta-Llama-3.1-70B-Instruct`, etc.) all live here
// so future strip-author refactors fail loudly.
func TestPerProviderNativeMaps(t *testing.T) {
	cases := []struct {
		provider, orID, want string
	}{
		// tinfoil — every model has a dot→dash or strip-author transform
		{"tinfoil", "moonshotai/kimi-k2.6", "kimi-k2-6"},
		{"tinfoil", "moonshotai/kimi-k2.7-code", "kimi-k2-7-code"},
		{"tinfoil", "z-ai/glm-5.2", "glm-5-2"},
		{"tinfoil", "google/gemma-4-31b-it", "gemma4-31b"},
		{"tinfoil", "meta-llama/llama-3.3-70b-instruct", "llama3-3-70b"},
		{"tinfoil", "openai/gpt-oss-120b", "gpt-oss-120b"},
		{"tinfoil", "nomic-ai/nomic-embed-text", "nomic-embed-text"},
		{"tinfoil", "qwen/qwen3-embedding-0.6b-tinfoil", "qwen-embed-text"},
		// together — newly backfilled
		{"together", "meta-llama/llama-3.1-70b-instruct", "meta-llama/Llama-3.1-70B-Instruct-Turbo"},
		{"together", "mistralai/mixtral-8x7b-instruct", "mistralai/Mixtral-8x7B-Instruct-v0.1"},
		{"together", "deepseek/deepseek-v3-ocr", "deepseek-ai/DeepSeek-V3-OCR"},
		{"together", "z-ai/glm-5.2", "zai-org/GLM-5.2"},
		// lightning — non-gemma
		{"lightning", "meta-llama/llama-3.3-70b-instruct", "lightning-ai/llama-3.3-70b"},
		{"lightning", "deepseek/deepseek-v3.1", "lightning-ai/DeepSeek-V3.1"},
		// parasail — non-gemma
		{"parasail", "meta-llama/llama-3.3-70b-instruct", "parasail-llama-33-70b-fp8"},
		{"parasail", "qwen/qwen2.5-vl-72b-instruct", "parasail-qwen25-vl-72b-instruct"},
		// deepinfra — non-gemma
		{"deepinfra", "meta-llama/llama-3.3-70b-instruct", "meta-llama/Llama-3.3-70B-Instruct"},
		{"deepinfra", "deepseek/deepseek-v3.1", "deepseek-ai/DeepSeek-V3.1"},
		{"deepinfra", "qwen/qwen3.5-27b", "Qwen/Qwen3.5-27B"},
		// gmi — non-gemma
		{"gmi", "deepseek/deepseek-v4-pro", "deepseek-ai/DeepSeek-V4-Pro"},
		{"gmi", "z-ai/glm-5.1", "zai-org/GLM-5.1-FP8"},
		{"gmi", "openai/gpt-5.5", "openai/gpt-5.5"},
		// novita — confirmed via live 2026-05-11 audit (no scraper
		// map, but strip-author still 404s on gemma-4)
		{"novita", "google/gemma-4-31b-it", "google/gemma-4-31b-it"},
		{"novita", "google/gemma-4-26b-a4b-it", "google/gemma-4-26b-a4b-it"},
		{"novita", "moonshotai/kimi-k2.6", "moonshotai/kimi-k2.6"},
		{"novita", "moonshotai/kimi-k2.7-code", "moonshotai/kimi-k2.7-code"},
		{"novita", "moonshotai/kimi-k3", "moonshotai/kimi-k3"},
		{"novita", "deepseek/deepseek-v4-flash", "deepseek/deepseek-v4-flash"},
		{"novita", "qwen/qwen3.5-27b", "qwen/qwen3.5-27b"},
		{"novita", "Sao10K/L3-8B-Stheno-v3.2", "Sao10K/L3-8B-Stheno-v3.2"},
		{"nebius", "Qwen/Qwen3.5-397B-A17B", "Qwen/Qwen3.5-397B-A17B"},
		{"nebius", "deepseek-ai/DeepSeek-V4-Pro", "deepseek-ai/DeepSeek-V4-Pro"},
		{"minimax", "minimax/minimax-m2.7", "MiniMax-M2.7"},
		{"minimax", "minimax/minimax-m2.7-highspeed", "MiniMax-M2.7-highspeed"},
		// parasail — 2026-05-12 expansion to 31 models; sample
		// covers each native-id pattern: parasail-* slug, mixed-
		// case proprietary author paths, dot-versioned models.
		{"parasail", "deepseek/deepseek-v4-pro", "parasail-deepseek-v4-pro"},
		{"parasail", "z-ai/glm-5.1", "parasail-glm-51"},
		{"parasail", "z-ai/glm-5.2", "parasail-glm-52"},
		{"parasail", "moonshotai/kimi-k2.6", "parasail-kimi-k26"},
		{"parasail", "openai/gpt-oss-120b", "parasail-gpt-oss-120b"},
		{"parasail", "thedrummer/cydonia-24b-v4.1", "parasail-cydonia-24-v41"},
		{"parasail", "arcee-ai/trinity-large-thinking", "parasail-trinity-large-thinking"},
		{"parasail", "bytedance/ui-tars-1.5-7b", "parasail-ui-tars-1p5-7b"},
		{"parasail", "qwen/qwen3-next-80b-a3b-instruct", "parasail-qwen-3-next-80b-instruct"},
		// phala — 2026-05-13 fix after the 2026-05-12 re-enable
		// returned 401 on every chat. Phala's TEE confidential-AI
		// product uses `phala/<bare>` as the model id (per their
		// docs at docs.phala.com/phala-cloud/confidential-ai/...);
		// the upstream-author form (`openai/gpt-5.5`,
		// `anthropic/claude-haiku-4.5`) hits a non-TEE
		// pass-through tier the key isn't entitled to.
		{"phala", "openai/gpt-oss-120b", "phala/gpt-oss-120b"},
		{"phala", "z-ai/glm-5", "phala/glm-5"},
		{"phala", "z-ai/glm-5.2", "z-ai/glm-5.2"},
		{"phala", "deepseek/deepseek-v3.2", "phala/deepseek-v3.2"},
		{"phala", "moonshotai/kimi-k2.6", "phala/kimi-k2.6"},
		{"phala", "moonshotai/kimi-k3", "moonshotai/kimi-k3"},
		{"phala", "google/gemma-3-27b-it", "phala/gemma-3-27b-it"},
		{"venice", "z-ai/glm-5.2", "zai-org-glm-5-2"},
		{"friendli", "z-ai/glm-5.2", "zai-org/GLM-5.2"},
		{"friendli", "meta-llama/llama-3.3-70b-instruct", "meta-llama-3.3-70b-instruct"},
		{"friendli", "qwen/qwen3-235b-a22b-2507", "Qwen/Qwen3-235B-A22B-Instruct-2507"},
		{"baseten", "z-ai/glm-5.2", "zai-org/GLM-5.2"},
		{"baseten", "moonshotai/kimi-k2.7-code", "moonshotai/Kimi-K2.7-Code"},
		{"baseten", "deepseek/deepseek-v4-pro", "deepseek-ai/DeepSeek-V4-Pro"},
		{"baseten", "nvidia/nemotron-3-ultra-550b-a55b", "nvidia/NVIDIA-Nemotron-3-Ultra-550B-A55B"},
		{"baseten", "thinkingmachines/inkling-1m", "thinkingmachines/inkling"},
		{"telnyx", "google/gemma-2b-it", "google/gemma-2b-it"},
		{"telnyx", "meta-llama/llama-3.3-70b-instruct", "meta-llama/Llama-3.3-70B-Instruct"},
		{"telnyx", "meta-llama/llama-3.1-70b-instruct", "meta-llama/Meta-Llama-3.1-70B-Instruct"},
		{"telnyx", "meta-llama/llama-3.1-8b-instruct", "meta-llama/Meta-Llama-3.1-8B-Instruct"},
		{"telnyx", "minimax/minimax-m2.7", "MiniMaxAI/MiniMax-M2.7"},
		{"telnyx", "minimax/minimax-m3", "MiniMaxAI/MiniMax-M3-MXFP8"},
		{"telnyx", "moonshotai/kimi-k2.5", "moonshotai/Kimi-K2.5"},
		{"telnyx", "moonshotai/kimi-k2.6", "moonshotai/Kimi-K2.6"},
		{"telnyx", "moonshotai/kimi-k3", "moonshotai/Kimi-K3"},
		{"telnyx", "qwen/qwen3-235b-a22b", "Qwen/Qwen3-235B-A22B"},
		{"telnyx", "z-ai/glm-5.1", "zai-org/GLM-5.1-FP8"},
		{"telnyx", "z-ai/glm-5.2", "zai-org/GLM-5.2"},
		{"thinkingmachines", "thinkingmachines/inkling", "thinkingmachines/Inkling:peft:262144"},
		{"thinkingmachines", "z-ai/glm-5.3", "zai-org/GLM-5.3:peft:262144"},
		{"wafer", "z-ai/glm-5.2", "GLM-5.2"},
		{"wafer", "moonshotai/kimi-k2.7-code", "Kimi-K2.7-Code"},
		{"wafer", "minimax/minimax-m3", "MiniMax-M3"},
		{"crusoe", "z-ai/glm-5.2", "zai/GLM-5.2"},
		{"crusoe", "deepseek/deepseek-v4-flash", "deepseek-ai/Deepseek-V4-Flash"},
		{"crusoe", "moonshotai/kimi-k2.6", "moonshotai/Kimi-K2.6"},
		{"crusoe", "qwen/qwen3-235b-a22b-2507", "Qwen/Qwen3-235B-A22B-Instruct-2507"},
		{"makora", "deepseek/deepseek-v4-flash", "deepseek-ai/DeepSeek-V4-Flash"},
		{"makora", "deepseek/deepseek-v4-pro", "deepseek-ai/DeepSeek-V4-Pro"},
		{"makora", "google/gemma-4-26b-a4b-it", "google/gemma-4-26B-A4B"},
		{"makora", "z-ai/glm-5.2", "zai-org/GLM-5.2-FP8"},
		{"makora", "z-ai/glm-5.2-nvfp4", "zai-org/GLM-5.2-NVFP4"},
		{"makora", "moonshotai/kimi-k2.7-code", "moonshotai/Kimi-K2.7-Code"},
		{"makora", "qwen/qwen3.6-27b", "unsloth/Qwen3.6-27B-NVFP4"},
		{"makora", "qwen/qwen3.6-35b-a3b", "unsloth/Qwen3.6-35B-A3B-NVFP4"},
	}
	for _, tc := range cases {
		got := directModelID(tc.provider, tc.orID, tc.orID)
		if got != tc.want {
			t.Errorf("directModelID(%q, %q) = %q, want %q", tc.provider, tc.orID, got, tc.want)
		}
	}
}

// Regression for the 2026-06-04 Together outage: in production the control
// plane sends the OR-canonical id in `model` and the endpoint's
// provider-native catalog id in `upstreamModel`. For Together that catalog id
// is MIXED-CASE ("moonshotai/Kimi-K2.6"), which misses the lowercase
// togetherModelMap key and used to fall through to the author-strip fallback,
// shipping a bare "Kimi-K2.6" that Together rejects ("Unable to access model
// Kimi-K2.6"). directModelID must resolve via the canonical `model` key
// regardless of the upstreamModel casing. (TestPerProviderNativeMaps passes
// orID as BOTH args, so it never caught this.)
func TestDirectModelIDResolvesMixedCaseUpstreamID(t *testing.T) {
	cases := []struct {
		provider, model, upstream, want string
	}{
		// Together native ids verified against api.together.xyz/v1/models.
		{"together", "moonshotai/kimi-k2.6", "moonshotai/Kimi-K2.6", "moonshotai/Kimi-K2.6"},
		{"together", "minimax/minimax-m3", "MiniMaxAI/MiniMax-M3", "MiniMaxAI/MiniMax-M3"},
		{"together", "qwen/qwen-2.5-72b-instruct", "Qwen/Qwen2.5-72B-Instruct-Turbo", "Qwen/Qwen2.5-72B-Instruct-Turbo"},
		{"together", "qwen/qwen-2.5-7b-instruct", "Qwen/Qwen2.5-7B-Instruct-Turbo", "Qwen/Qwen2.5-7B-Instruct-Turbo"},
		// SiliconFlow native ids verified against api.siliconflow.com/v1/models
		// (mixed-case, different author prefix — deepseek-ai/*, zai-org/*).
		{"siliconflow", "deepseek/deepseek-v4-flash", "deepseek/deepseek-v4-flash", "deepseek-ai/DeepSeek-V4-Flash"},
		{"siliconflow", "deepseek/deepseek-v4-flash-0731", "deepseek-ai/DeepSeek-V4-Flash-0731", "deepseek-ai/DeepSeek-V4-Flash-0731"},
		{"siliconflow", "deepseek/deepseek-v4-pro", "deepseek/deepseek-v4-pro", "deepseek-ai/DeepSeek-V4-Pro"},
		{"siliconflow", "minimax/minimax-m3", "minimax/minimax-m3", "MiniMaxAI/MiniMax-M3"},
		{"siliconflow", "tencent/hunyuan-a13b-instruct", "tencent/hunyuan-a13b-instruct", "tencent/Hunyuan-A13B-Instruct"},
		{"siliconflow", "z-ai/glm-5", "z-ai/glm-5", "zai-org/GLM-5"},
		{"siliconflow", "z-ai/glm-5.2", "z-ai/glm-5.2", "zai-org/GLM-5.2"},
		{"siliconflow", "z-ai/glm-5v-turbo", "z-ai/glm-5v-turbo", "zai-org/GLM-5V-Turbo"},
		// DeepInfra keeps the upstream author path and mixed-case GLM
		// version. Without this provider-specific map, directModelID strips
		// the author and sends bare "GLM-5.2", which DeepInfra rejects.
		{"deepinfra", "z-ai/glm-5.2", "zai-org/GLM-5.2", "zai-org/GLM-5.2"},
		{"gmi", "z-ai/glm-5.2", "zai-org/GLM-5.2-FP8", "zai-org/GLM-5.2-FP8"},
		{"friendli", "z-ai/glm-5.2", "zai-org/GLM-5.2", "zai-org/GLM-5.2"},
		{"baseten", "z-ai/glm-5.2", "zai-org/GLM-5.2", "zai-org/GLM-5.2"},
		{"baseten", "nvidia/nemotron-3-ultra-550b-a55b", "nvidia/NVIDIA-Nemotron-3-Ultra-550B-A55B", "nvidia/NVIDIA-Nemotron-3-Ultra-550B-A55B"},
		{"baseten", "thinkingmachines/inkling-1m", "thinkingmachines/inkling", "thinkingmachines/inkling"},
		{"telnyx", "moonshotai/kimi-k3", "moonshotai/Kimi-K3", "moonshotai/Kimi-K3"},
		{"telnyx", "minimax/minimax-m3", "MiniMaxAI/MiniMax-M3-MXFP8", "MiniMaxAI/MiniMax-M3-MXFP8"},
		{"thinkingmachines", "thinkingmachines/inkling", "thinkingmachines/Inkling:peft:262144", "thinkingmachines/Inkling:peft:262144"},
		{"thinkingmachines", "z-ai/glm-5.3", "zai-org/GLM-5.3:peft:262144", "zai-org/GLM-5.3:peft:262144"},
		{"wafer", "z-ai/glm-5.2", "GLM-5.2", "GLM-5.2"},
		// zai-direct accepts only the bare id; glm-4.7 was mis-mapped to
		// "zai-glm-4.7" by the global directModelMap.
		{"zai", "z-ai/glm-4.7", "z-ai/glm-4.7", "glm-4.7"},
		{"zai", "z-ai/glm-5.2", "z-ai/glm-5.2", "glm-5.2"},
		// zai glm-4.5 has no override — must still strip-prefix to the bare
		// id (regression guard: adding zai to providerNativeModelMaps must
		// not break the models that already worked via strip-author).
		{"zai", "z-ai/glm-4.5", "z-ai/glm-4.5", "glm-4.5"},
		// mistral rejects bare "mistral-large" ("Invalid model"); directModelMap
		// remaps it to the "mistral-large-latest" alias.
		{"mistral", "mistralai/mistral-large", "mistralai/mistral-large", "mistral-large-latest"},
		{"mistral", "mistralai/mistral-small-3.2-24b-instruct", "mistralai/mistral-small-3.2-24b-instruct", "mistral-small-2506"},
		{"mistral", "mistralai/mistral-nemo", "mistralai/mistral-nemo", "open-mistral-nemo"},
		{"kimi", "moonshotai/kimi-k3", "kimi-k3", "kimi-k3"},
		{"kimi", "moonshotai/kimi-k2.7-code", "moonshotai/kimi-k2.7-code", "moonshotai/Kimi-K2.7-Code"},
		// anthropic path calls directModelID FIRST, so claude-4.0's dated-id
		// remap must resolve here (the bare "claude-opus-4" 404s on Anthropic).
		{"anthropic", "anthropic/claude-opus-4.8", "anthropic/claude-opus-4.8", "claude-opus-4-8"},
		{"anthropic", "anthropic/claude-haiku-4.5", "anthropic/claude-haiku-4.5", "claude-haiku-4-5-20251001"},
		{"anthropic", "anthropic/claude-sonnet-4.5", "anthropic/claude-sonnet-4.5", "claude-sonnet-4-5-20250929"},
		{"anthropic", "anthropic/claude-opus-4.5", "anthropic/claude-opus-4.5", "claude-opus-4-5-20251101"},
		{"anthropic", "anthropic/claude-opus-4.1", "anthropic/claude-opus-4.1", "claude-opus-4-1-20250805"},
		{"anthropic", "anthropic/claude-opus-4", "anthropic/claude-opus-4", "claude-opus-4-20250514"},
		{"anthropic", "anthropic/claude-sonnet-4", "anthropic/claude-sonnet-4", "claude-sonnet-4-20250514"},
	}
	for _, tc := range cases {
		got := directModelID(tc.provider, tc.model, tc.upstream)
		if got != tc.want {
			t.Errorf("directModelID(%q, %q, %q) = %q, want %q", tc.provider, tc.model, tc.upstream, got, tc.want)
		}
	}
}

// Without an authorized ID the control plane's own model name takes its place
// (cmd/enclave/settlement.go), and nobody priced what the provider makes of it.
func TestDirectModelIDSendsNoGuessedInklingSmall(t *testing.T) {
	if id, ok := thinkingMachinesModelMap["thinkingmachines/inkling-small"]; ok {
		t.Errorf("Inkling Small has a fixed ID again: %q", id)
	}
	for _, upstream := range []string{"", "  ", "thinkingmachines/inkling-small", "inkling-small", "thinkingmachines/Inkling:peft:262144"} {
		if got := directModelID("thinkingmachines", "thinkingmachines/inkling-small", upstream); got != "" {
			t.Errorf("directModelID with upstream %q = %q, want none", upstream, got)
		}
	}
}

func TestDirectModelIDUsesNewlyDiscoveredAuthorizedUpstreamID(t *testing.T) {
	cases := []struct {
		provider, model, upstream string
	}{
		{"together", "openai/gpt-oss-120b", "openai/gpt-oss-120b"},
		{"together", "moonshotai/kimi-k2.7-code", "moonshotai/Kimi-K2.7-Code"},
		{"together", "nvidia/nemotron-3-ultra-550b-a55b", "nvidia/nemotron-3-ultra-550b-a55b"},
		{"deepinfra", "minimax/minimax-m3", "MiniMaxAI/MiniMax-M3"},
		{"lightning", "qwen/future-model", "Qwen/Future-Model"},
		{"cerebras", "google/gemma-4-31b-it", "gemma-4-31b"},
		// Precisions of one model, each with its own price, sent as they are.
		{"thinkingmachines", "thinkingmachines/inkling-small", "thinkingmachines/Inkling-Small:peft:262144:extended"},
		{"thinkingmachines", "thinkingmachines/inkling-small", "thinkingmachines/Inkling-Small:peft:262144:sampling-nvfp4"},
		{"thinkingmachines", "thinkingmachines/inkling-small", "thinkingmachines/Inkling-Small:peft:262144"},
	}
	for _, tc := range cases {
		if got := directModelID(tc.provider, tc.model, tc.upstream); got != tc.upstream {
			t.Errorf("directModelID(%q, %q, %q) = %q, want exact authorized upstream id", tc.provider, tc.model, tc.upstream, got)
		}
	}
}

func TestDirectModelIDRejectsUnmappedPhalaPassThrough(t *testing.T) {
	if got := directModelID("phala", "openai/gpt-5.5", "openai/gpt-5.5"); got != "" {
		t.Fatalf("directModelID(phala pass-through) = %q, want fail-closed empty id", got)
	}
}

func TestPhalaQwen4UncensoredWireIdentity(t *testing.T) {
	const exact = "phala/qwen4-35b-a3b-uncensored"
	for _, tc := range []struct{ model, upstream string }{
		{exact, exact}, {exact, ""}, {exact, "qwen/qwen4-35b-a3b"},
		{"qwen/qwen4-35b-a3b", exact}, {exact, "lyber/qwen4-35b-a3b-abliterated"},
		{exact, "phala/glm-5.2"}, {"z-ai/glm-5.2", exact},
	} {
		req := &qtypes.OpenAIChatRequest{Model: tc.model,
			Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "test"}}}
		body, err := adapter.ToAnthropic(req, req.Model)
		if err != nil {
			t.Fatal(err)
		}
		p, err := PrepareChatRequest("phala", tc.upstream, req, body, []ChatMessage{{Role: "user", Content: "test"}}, ChatPreparationOptions{})
		if tc.model != exact || tc.upstream != exact {
			if err == nil {
				t.Errorf("accepted mismatched route: %q / %q", tc.model, tc.upstream)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		var wire openAICompatibleRequest
		if err := json.Unmarshal(p.Bytes, &wire); err != nil || wire.Model != exact || p.Path != "/chat/completions" {
			t.Errorf("incorrect Phala wire request: model=%q path=%q err=%v", wire.Model, p.Path, err)
		}
	}
}

func TestPhalaGLM52PreservesReviewedAuthorizedRoute(t *testing.T) {
	cases := []struct {
		name, upstream, want string
	}{
		{"current_catalog", "z-ai/glm-5.2", "z-ai/glm-5.2"},
		{"confidential_alias", "phala/glm-5.2", "phala/glm-5.2"},
		{"legacy_without_authorized_id", "", "phala/glm-5.2"},
		{"unreviewed_alias", "phala/glm-5.2-new", ""},
		{"different_model", "z-ai/glm-5.3", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := directModelID("phala", "z-ai/glm-5.2", tc.upstream)
			if got != tc.want {
				t.Fatalf("authorized upstream %q resolved to %q, want %q", tc.upstream, got, tc.want)
			}
			for _, responses := range []bool{false, true} {
				maxTokens := 32
				req := &qtypes.OpenAIChatRequest{Model: "z-ai/glm-5.2", MaxTokens: &maxTokens,
					Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "Reply PONG"}}}
				if responses {
					var err error
					req, err = adapter.ResponsesToChat(&qtypes.OpenAIResponsesRequest{Model: req.Model, Input: "Reply PONG"})
					if err != nil {
						t.Fatal(err)
					}
				}
				body, err := adapter.ToAnthropic(req, req.Model)
				if err != nil {
					t.Fatal(err)
				}
				prepared, err := PrepareChatRequest("phala", tc.upstream, req, body, []ChatMessage{{Role: "user", Content: "Reply PONG"}}, ChatPreparationOptions{})
				if tc.want == "" {
					if err == nil {
						t.Fatal("unreviewed upstream reached wire preparation")
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				var wire openAICompatibleRequest
				if err := json.Unmarshal(prepared.Bytes, &wire); err != nil {
					t.Fatal(err)
				}
				if wire.Model != tc.want || prepared.Path != "/chat/completions" {
					t.Fatalf("responses=%t wire model=%q path=%q", responses, wire.Model, prepared.Path)
				}
			}
		})
	}
}

func TestDirectModelIDStripsOpenRouterVariantBeforeMapping(t *testing.T) {
	base := directModelID("anthropic", "anthropic/claude-opus-4.7", "anthropic/claude-opus-4.7")
	if base != "claude-opus-4-7" {
		t.Fatalf("directModelID(base) = %q, want claude-opus-4-7", base)
	}
	for _, model := range []string{
		"anthropic/claude-opus-4.7:extended",
		"anthropic/claude-opus-4.7:floor",
		"anthropic/claude-opus-4.7:nitro",
		"anthropic/claude-opus-4.7:online",
	} {
		if got := directModelID("anthropic", model, model); got != base {
			t.Fatalf("directModelID(%q) = %q, want %q", model, got, base)
		}
	}
	if got := stripOpenRouterModelVariant("provider:namespace/model"); got != "provider:namespace/model" {
		t.Fatalf("stripOpenRouterModelVariant stripped unknown colon segment: %q", got)
	}
}

func TestFireworksDirectModelIDPreservesFullUpstreamResource(t *testing.T) {
	got := directModelID(
		"fireworks",
		"openai/gpt-oss-120b",
		"accounts/fireworks/models/gpt-oss-120b",
	)
	want := "accounts/fireworks/models/gpt-oss-120b"
	if got != want {
		t.Fatalf("directModelID(fireworks) = %q, want %q", got, want)
	}
}

func TestAnthropicBYOKOmitsTemperatureForSuffixedOpusVariant(t *testing.T) {
	temp := 0.5
	var payload map[string]any
	httpc := &http.Client{
		Transport: byokRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://api.anthropic.com/v1/messages" {
				t.Fatalf("url = %q", req.URL.String())
			}
			if got := req.Header.Get("x-api-key"); got != "sk-test" {
				t.Fatalf("x-api-key = %q", got)
			}
			if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
				t.Fatalf("decode request body: %v", err)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")),
			}, nil
		}),
	}
	err := invokeAnthropicBYOKStreamingWithClient(
		t.Context(),
		httpc,
		&qtypes.OpenAIChatRequest{Model: "anthropic/claude-opus-4.7:extended"},
		&qtypes.AnthropicMessagesRequest{
			Messages:    []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
			MaxTokens:   8,
			Temperature: &temp,
		},
		io.Discard,
		"sk-test",
		"",
	)
	if err != nil {
		t.Fatalf("invokeAnthropicBYOKStreaming: %v", err)
	}
	if payload["model"] != "claude-opus-4-7" {
		t.Fatalf("model = %#v, want claude-opus-4-7; payload=%#v", payload["model"], payload)
	}
	if _, ok := payload["temperature"]; ok {
		t.Fatalf("opus temperature present: %#v", payload["temperature"])
	}
}

func TestProviderSpecificTemperatureOmission(t *testing.T) {
	zero := 0.0
	if got := openAICompatibleTemperature("kimi", "kimi-k2.6", &zero); got != nil {
		t.Fatalf("Kimi K2.6 temperature = %v, want omitted", *got)
	}
	if got := openAICompatibleTemperature("kimi", "kimi-k3", &zero); got != nil {
		t.Fatalf("Kimi K3 temperature = %v, want omitted", *got)
	}
	for _, tc := range []struct {
		provider string
		model    string
	}{
		{"novita", "moonshotai/kimi-k2.5"},
		{"novita", "moonshotai/kimi-k2.6"},
		{"novita", "moonshotai/kimi-k3"},
		{"gmi", "moonshotai/kimi-k3"},
	} {
		if got := openAICompatibleTemperature(tc.provider, tc.model, &zero); got != nil {
			t.Fatalf("%s %s temperature = %v, want omitted", tc.provider, tc.model, *got)
		}
	}
	if got := openAICompatibleTemperature("openai", "gpt-4o-mini", &zero); got == nil || *got != 0 {
		t.Fatalf("OpenAI temperature = %v, want 0", got)
	}
	// GPT 5+ / o-series reject temperature != 1; must be omitted (this is what
	// 400'd the Fusion panel's gpt-5.5 panelist).
	for _, m := range []string{"gpt-5.5", "openai/gpt-5.5", "gpt-5.4-mini", "gpt-6-astra", "openai/gpt-6-astra", "o3"} {
		if got := openAICompatibleTemperature("openai", m, &zero); got != nil {
			t.Fatalf("OpenAI %s temperature = %v, want omitted", m, *got)
		}
	}
	if got := anthropicTemperature("claude-opus-4-8", &zero); got != nil {
		t.Fatalf("Claude Opus 4.8 temperature = %v, want omitted", *got)
	}
	if got := anthropicTemperature("claude-opus-4-7", &zero); got != nil {
		t.Fatalf("Claude Opus 4.7 temperature = %v, want omitted", *got)
	}
	for _, model := range []string{
		"claude-fable-5",
		"anthropic/claude-fable-5",
		"claude-sonnet-5-20260901",
		"claude-haiku-5",
	} {
		if got := anthropicTemperature(model, &zero); got != nil {
			t.Fatalf("%s temperature = %v, want omitted", model, *got)
		}
	}
	if got := anthropicTemperature("claude-sonnet-4-6", &zero); got == nil || *got != 0 {
		t.Fatalf("Claude Sonnet temperature = %v, want 0", got)
	}
	hot := 1.7
	if got := anthropicTemperature("claude-sonnet-4-6", &hot); got == nil || *got != 1.0 {
		t.Fatalf("Claude Sonnet high temperature = %v, want 1.0", got)
	}
}

func TestOpenAIGPTGenerationsUseModernCompletionTokenField(t *testing.T) {
	t.Parallel()

	maxTokens := 32
	temperature := 0.0
	for _, tc := range []struct {
		name     string
		provider string
		model    string
	}{
		{name: "astra direct", provider: "openai", model: "gpt-6-astra"},
		{name: "unversioned chat alias", provider: "openai", model: "chat-latest"},
		{name: "canonical chat alias", provider: "openai", model: "openai/chat-latest"},
		{name: "astra canonical id", provider: "openai", model: "openai/gpt-6-astra"},
		{name: "future generation", provider: "openai", model: "gpt-10"},
		{name: "azure astra deployment", provider: "azure", model: "gpt-6-astra"},
		{name: "lightning GPT 5.4", provider: "lightning", model: "openai/gpt-5.4-2026-03-05"},
		{name: "lightning alias", provider: "lightning-ai", model: "openai/gpt-5.4-2026-03-05"},
		{name: "lightning o series", provider: "lightning", model: "openai/o3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := buildOpenAICompatibleRequest(
				tc.provider,
				tc.model,
				&qtypes.OpenAIChatRequest{},
				&qtypes.AnthropicMessagesRequest{
					MaxTokens:         maxTokens,
					MaxTokensExplicit: true,
					Temperature:       &temperature,
				},
				nil,
			)
			if got.MaxCompletionTokens != maxTokens || got.MaxTokens != 0 {
				t.Fatalf(
					"token fields = (max_tokens=%d, max_completion_tokens=%d), want (0, %d)",
					got.MaxTokens,
					got.MaxCompletionTokens,
					maxTokens,
				)
			}
			if got.Temperature != nil {
				t.Fatalf("temperature = %v, want omitted", *got.Temperature)
			}
		})
	}

	for _, tc := range []struct {
		provider string
		model    string
	}{
		{provider: "openai", model: "gpt-4o-mini"},
		{provider: "openai", model: "chat-latest-preview"},
		{provider: "novita", model: "chat-latest"},
		{provider: "openai", model: "gpt-oss-120b"},
		{provider: "deepinfra", model: "openai/gpt-6-astra"},
		{provider: "lightning", model: "openai/gpt-4"},
		{provider: "lightning", model: "lightning-ai/gpt-oss-120b"},
		{provider: "lightning", model: "google/gemini-2.5-pro"},
	} {
		if requiresMaxCompletionTokens(tc.provider, tc.model) {
			t.Fatalf("requiresMaxCompletionTokens(%q, %q) = true", tc.provider, tc.model)
		}
	}
}

func TestLightningGPT54CompletionBudgetWire(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(fmt.Sprintf("explicit=%t", explicit), func(t *testing.T) {
			maxTokens := 37
			req := &qtypes.OpenAIChatRequest{
				Model:    "openai/gpt-5.4-2026-03-05",
				Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "PONG"}},
			}
			if explicit {
				req.MaxTokens = &maxTokens
			}
			body, err := adapter.ToAnthropic(req, req.Model)
			if err != nil {
				t.Fatal(err)
			}
			called := false
			client := &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Fatal(err)
				}
				if _, ok := payload["max_tokens"]; ok {
					t.Errorf("legacy token field sent to Lightning GPT 5.4: %v", payload)
				}
				budget, present := payload["max_completion_tokens"]
				if present != explicit || (explicit && budget != float64(maxTokens)) {
					t.Errorf("max_completion_tokens=%v present=%t explicit=%t", budget, present, explicit)
				}
				if payload["model"] != req.Model {
					t.Errorf("model changed: %v", payload["model"])
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("data: [DONE]\n\n"))}, nil
			})}
			var out bytes.Buffer
			if err := invokeOpenAICompatibleStreamingWithClient(context.Background(), client, "lightning", "https://lightning.example/v1", "test-key", req, body, &out, req.Model); err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatal("provider request was not sent")
			}
		})
	}
}

func TestGPT6AstraResponsesUsesModernCompletionTokenField(t *testing.T) {
	t.Parallel()

	maxOutputTokens := 32
	chat, err := adapter.ResponsesToChat(&qtypes.OpenAIResponsesRequest{
		Model:           "openai/gpt-6-astra",
		Input:           "Reply with exactly PONG",
		MaxOutputTokens: &maxOutputTokens,
	})
	if err != nil {
		t.Fatalf("ResponsesToChat: %v", err)
	}
	body, err := adapter.ToAnthropic(chat, chat.Model)
	if err != nil {
		t.Fatalf("ToAnthropic: %v", err)
	}
	wire := buildOpenAICompatibleRequest("openai", "gpt-6-astra", chat, body, nil)
	encoded, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("marshal provider request: %v", err)
	}

	var payload map[string]any
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatalf("decode provider request: %v", err)
	}
	if payload["max_completion_tokens"] != float64(maxOutputTokens) {
		t.Fatalf("max_completion_tokens = %#v, want %d; payload=%s", payload["max_completion_tokens"], maxOutputTokens, encoded)
	}
	if _, ok := payload["max_tokens"]; ok {
		t.Fatalf("legacy max_tokens must be absent; payload=%s", encoded)
	}
}

func TestNovitaUsesCurrentOpenAICompatibleBaseURL(t *testing.T) {
	if got, want := directBaseURL("novita"), "https://api.novita.ai/openai/v1"; got != want {
		t.Fatalf("directBaseURL(novita) = %q, want %q", got, want)
	}
}

func TestHostedKimiFixedSamplingParametersAreOmitted(t *testing.T) {
	zero := 0.0
	one := 1.0
	body := buildOpenAICompatibleRequest(
		"novita",
		"moonshotai/kimi-k3",
		&qtypes.OpenAIChatRequest{
			FrequencyPenalty: &one,
			PresencePenalty:  &one,
		},
		&qtypes.AnthropicMessagesRequest{
			Temperature: &zero,
			TopP:        &one,
		},
		nil,
	)
	if body.Temperature != nil || body.TopP != nil || body.FrequencyPenalty != nil || body.PresencePenalty != nil {
		t.Fatalf("fixed Kimi sampling fields were forwarded: %#v", body)
	}
}

func TestAzureKimiDeploymentRulesAreExactAndCheckpointSpecific(t *testing.T) {
	t.Parallel()

	tools := []any{map[string]any{
		"type": "function",
		"function": map[string]any{
			"name":       "pong",
			"parameters": map[string]any{"type": "object"},
		},
	}}
	toolChoice := map[string]any{
		"type":     "function",
		"function": map[string]any{"name": "pong"},
	}
	for _, model := range []string{"kimi-k2-5", "kimi-k2-6", "kimi-k2-7-code"} {
		t.Run(model, func(t *testing.T) {
			t.Parallel()
			if !isAzureKimiDeployment("azure", model) {
				t.Fatal("authorized Azure Kimi deployment was not recognized")
			}
			if !kimiUsesFixedSampling("azure", model) {
				t.Fatal("Azure Kimi deployment did not use fixed sampling")
			}
			if kimiToolsNeedThinkingDisabled("azure", model, tools) {
				t.Fatal("Azure Kimi tool call must omit, not disable, thinking")
			}

			zero := 0.0
			one := 1.0
			request := buildOpenAICompatibleRequest(
				"azure",
				model,
				&qtypes.OpenAIChatRequest{
					Tools:            tools,
					ToolChoice:       toolChoice,
					FrequencyPenalty: &one,
					PresencePenalty:  &one,
				},
				&qtypes.AnthropicMessagesRequest{
					Temperature: &zero,
					TopP:        &one,
					Thinking:    map[string]string{"type": "enabled"},
				},
				nil,
			)
			if request.Temperature != nil || request.TopP != nil ||
				request.FrequencyPenalty != nil || request.PresencePenalty != nil {
				t.Fatalf("fixed Kimi sampling fields were forwarded: %#v", request)
			}
			if request.Thinking != nil {
				t.Fatalf("Azure Kimi thinking = %#v, want omitted", request.Thinking)
			}
			if len(request.Tools) != 1 {
				t.Fatalf("tools = %#v, want one tool", request.Tools)
			}
			gotChoice, ok := request.ToolChoice.(map[string]any)
			if !ok || gotChoice["type"] != "function" {
				t.Fatalf("tool_choice = %#v, want named function choice", request.ToolChoice)
			}

			toolFree := buildOpenAICompatibleRequest(
				"azure",
				model,
				nil,
				&qtypes.AnthropicMessagesRequest{
					Thinking: map[string]string{"type": "enabled"},
				},
				nil,
			)
			if toolFree.Thinking != nil {
				t.Fatalf("tool-free Azure Kimi thinking = %#v, want omitted", toolFree.Thinking)
			}
		})
	}

	for _, tc := range []struct {
		name              string
		provider          string
		model             string
		wantFixedSampling bool
	}{
		{name: "different provider", provider: "openai", model: "kimi-k2-5"},
		{name: "future suffix", provider: "azure", model: "kimi-k2-5-preview"},
		{name: "hyphenated canonical lookalike", provider: "azure", model: "moonshotai/kimi-k2-5"},
		{
			name:              "dotted canonical id is not deployment id",
			provider:          "azure",
			model:             "moonshotai/kimi-k2.6",
			wantFixedSampling: true,
		},
		{name: "lookalike prefix", provider: "azure", model: "other-kimi-k2-6"},
	} {
		t.Run("negative "+tc.name, func(t *testing.T) {
			t.Parallel()
			if isAzureKimiDeployment(tc.provider, tc.model) {
				t.Fatal("lookalike unexpectedly matched an Azure Kimi deployment")
			}
			if got := kimiUsesFixedSampling(tc.provider, tc.model); got != tc.wantFixedSampling {
				t.Fatalf("fixed-sampling rule = %v, want %v", got, tc.wantFixedSampling)
			}
		})
	}
}

func TestAzureKimiThinkingOmissionDoesNotChangeDirectKimiOrLookalikes(t *testing.T) {
	t.Parallel()

	tools := []any{map[string]any{"type": "function"}}
	for _, tc := range []struct {
		model        string
		wantThinking string
	}{
		{model: "moonshotai/kimi-k2.5", wantThinking: "disabled"},
		{model: "moonshotai/kimi-k2.6", wantThinking: "disabled"},
		{model: "moonshotai/kimi-k2.7-code", wantThinking: "enabled"},
	} {
		t.Run(tc.model, func(t *testing.T) {
			t.Parallel()
			request := buildOpenAICompatibleRequest(
				"kimi",
				tc.model,
				&qtypes.OpenAIChatRequest{Tools: tools},
				&qtypes.AnthropicMessagesRequest{
					Thinking: map[string]string{"type": "enabled"},
				},
				nil,
			)
			thinking, ok := request.Thinking.(map[string]string)
			if !ok || thinking["type"] != tc.wantThinking {
				t.Fatalf("direct Kimi thinking = %#v, want %q", request.Thinking, tc.wantThinking)
			}
		})
	}

	zero := 0.0
	one := 1.0
	if kimiUsesFixedSampling("azure", "other-kimi-k2-6") {
		t.Fatal("unrelated hyphenated Azure model unexpectedly used Kimi fixed sampling")
	}
	request := buildOpenAICompatibleRequest(
		"azure",
		"other-kimi-k2-6",
		&qtypes.OpenAIChatRequest{
			Tools:            tools,
			FrequencyPenalty: &one,
			PresencePenalty:  &one,
		},
		&qtypes.AnthropicMessagesRequest{
			Temperature: &zero,
			TopP:        &one,
			Thinking:    map[string]string{"type": "enabled"},
		},
		nil,
	)
	thinking, ok := request.Thinking.(map[string]string)
	if !ok || thinking["type"] != "enabled" {
		t.Fatalf("unrelated Azure model thinking = %#v, want preserved", request.Thinking)
	}
	if request.Temperature == nil || request.TopP == nil ||
		request.FrequencyPenalty == nil || request.PresencePenalty == nil {
		t.Fatalf("unrelated Azure model sampling was omitted: %#v", request)
	}
}

func TestClaude5GenerationRegexp(t *testing.T) {
	tests := []struct {
		model string
		want  bool
	}{
		{"claude-fable-5", true},
		{"anthropic/claude-fable-5", true},
		{"claude-sonnet-5-20260901", true},
		{"claude-haiku-5", true},
		{"claude-sonnet-4-6", false},
		{"claude-opus-4-8", false},
		{"claude-3-5-sonnet", false},
		{"claude-3-5-sonnet-20241022", false},
	}
	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			if got := claude5Generation.MatchString(strings.ToLower(tt.model)); got != tt.want {
				t.Fatalf("claude5Generation.MatchString(%q) = %v, want %v", tt.model, got, tt.want)
			}
		})
	}
}

func TestWaferZDRHeaderContract(t *testing.T) {
	tests := []struct {
		name          string
		model         string
		upstreamModel string
		wantModel     string
		wantZDR       bool
		zdrRequired   bool
	}{
		{
			name:          "glm remains zdr native",
			model:         "z-ai/glm-5.2",
			upstreamModel: "GLM-5.2",
			wantModel:     "GLM-5.2",
			wantZDR:       true,
		},
		{
			name:          "new catalog model uses authorized policy bit",
			model:         "moonshotai/kimi-k3",
			upstreamModel: "Kimi-K3",
			wantModel:     "Kimi-K3",
			wantZDR:       true,
			zdrRequired:   true,
		},
		{
			name:          "kimi k2.6 is standard tier",
			model:         "moonshotai/kimi-k2.6",
			upstreamModel: "Kimi-K2.6",
			wantModel:     "Kimi-K2.6",
			wantZDR:       false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			httpc := &http.Client{
				Transport: byokRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.String() != "https://pass.wafer.ai/v1/chat/completions" {
						t.Fatalf("url = %q", req.URL.String())
					}
					gotZDR := req.Header.Get("Wafer-ZDR")
					if tt.wantZDR && gotZDR != "required" {
						t.Fatalf("Wafer-ZDR header = %q, want required", gotZDR)
					}
					if !tt.wantZDR && gotZDR != "" {
						t.Fatalf("Wafer-ZDR header = %q, want omitted", gotZDR)
					}

					var payload map[string]any
					if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
						t.Fatalf("decode request body: %v", err)
					}
					if payload["model"] != tt.wantModel {
						t.Fatalf("model = %#v, want %q; payload=%#v", payload["model"], tt.wantModel, payload)
					}

					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
						Body: io.NopCloser(strings.NewReader(strings.Join([]string{
							`data: {"id":"x","choices":[{"delta":{"content":"ok"},"finish_reason":null}]}`,
							``,
							`data: {"id":"x","choices":[{"delta":{},"finish_reason":"stop"}]}`,
							``,
							`data: [DONE]`,
							``,
						}, "\n"))),
					}, nil
				}),
			}

			err := invokeOpenAICompatibleStreamingWithClientOptions(
				t.Context(),
				httpc,
				"wafer",
				"https://pass.wafer.ai/v1",
				"sk-test",
				&qtypes.OpenAIChatRequest{Model: tt.model},
				&qtypes.AnthropicMessagesRequest{
					Messages:  []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
					MaxTokens: 8,
				},
				io.Discard,
				tt.upstreamModel,
				openAICompatibleInvocationOptions{waferZDRRequired: tt.zdrRequired},
			)
			if err != nil {
				t.Fatalf("invokeOpenAICompatibleStreamingWithClient: %v", err)
			}
		})
	}
}

func TestPhalaDirectRoutesAreExactAndPinnedToPhalaMachines(t *testing.T) {
	prepare := func(provider, model, upstream string) (map[string]json.RawMessage, error) {
		req := &qtypes.OpenAIChatRequest{Model: model,
			Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "test"}}}
		body, err := adapter.ToAnthropic(req, req.Model)
		if err != nil {
			t.Fatal(err)
		}
		p, err := PrepareChatRequest(provider, upstream, req, body, []ChatMessage{{Role: "user", Content: "test"}}, ChatPreparationOptions{})
		if err != nil {
			return nil, err
		}
		var wire map[string]json.RawMessage
		if err := json.Unmarshal(p.Bytes, &wire); err != nil {
			t.Fatal(err)
		}
		return wire, nil
	}
	if len(phalaDirectRoutes) != 16 {
		t.Fatalf("phalaDirectRoutes has %d rows", len(phalaDirectRoutes))
	}
	for model, native := range phalaDirectRoutes {
		wire, err := prepare("phala", model, native)
		if err != nil {
			t.Fatalf("%s: %v", model, err)
		}
		if string(wire["model"]) != `"`+native+`"` || string(wire["provider"]) != `{"only":["phala"],"aci_verified":true}` {
			t.Errorf("%s: model=%s provider=%s", model, wire["model"], wire["provider"])
		}
		// Another upstream ID for the same model is not this route.
		if wire, err := prepare("phala", model, "phala/unreviewed"); err == nil && wire["provider"] != nil {
			t.Errorf("%s: pinned an unreviewed upstream ID", model)
		}
	}
	// An existing Phala route that names no upstream keeps its old mapping.
	if got := directModelID("phala", "qwen/qwen-2.5-7b-instruct", ""); got != "phala/qwen-2.5-7b-instruct" {
		t.Errorf("qwen/qwen-2.5-7b-instruct without upstream mapped to %q", got)
	}
	if got := directModelID("phala", "z-ai/glm-5.3", "phala/glm-5.3"); got != "" {
		t.Errorf("z-ai/glm-5.3 accepted upstream %q", got)
	}
	// Only Phala direct routes carry the constraint.
	for _, other := range [][3]string{
		{"phala", "openai/gpt-oss-120b", "phala/gpt-oss-120b"},
		{"phala", "z-ai/glm-5.2", "z-ai/glm-5.2"},
		{"near-ai", "z-ai/glm-5.3-flash", ""},
		{"tinfoil", "z-ai/glm-5.3", "glm-5-3"},
	} {
		wire, err := prepare(other[0], other[1], other[2])
		if err != nil {
			t.Fatalf("%v: %v", other, err)
		}
		if _, set := wire["provider"]; set {
			t.Errorf("%v carries a provider constraint", other)
		}
	}
}
