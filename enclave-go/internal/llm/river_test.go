//go:build llm_multi

package llm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

var riverAllowedIDs = []string{
	riverBaseNative,
	"GLM-5.3",
	"Qwen/Qwen3.8-27B-FP8",
	"Qwen/Qwen4-35B-A3B-FP8",
	"deepseek-ai/DeepSeek-V4.1-Flash",
	"deepseek-ai/DeepSeek-V4.1-Flash-1017",
	"deepseek-ai/DeepSeek-V4.1-Flash-1214",
	"moonshotai/Kimi-K3",
	"moonshotai/Kimi-K3.1-Pro",
	"nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4",
	"zai-org/GLM-5.3-Flash",
	"zai-org/GLM-5.4",
}

func TestRiverBaseCompletion(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"river": "fixture-river"})
	if !approvedProviderHost("api.river.ai") {
		if clients["river"] != nil {
			t.Fatal("unexpected River client")
		}
		return
	}
	m := &multiClient{direct: clients}
	opt := InvokeOptions{Provider: "river", Model: riverBaseModel, UpstreamModel: riverBaseNative,
		EndpointID: riverBaseModel + "@river/prepaid", UsageType: "Credits"}
	limit := 6
	req := &qtypes.OpenAIChatRequest{Model: riverBaseModel, MaxTokens: &limit,
		Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "prefix\n  "}}}
	body, err := adapter.ToAnthropic(req, riverBaseModel)
	if err != nil {
		t.Fatal(err)
	}
	// The adapter must use the transformed body, not re-read the raw request.
	req.Messages[0].Content = "original"
	const header = `data: {"object":"text_completion","id":"one","model":"river/River-1-Base","choices":`
	const first = header + `[{"index":0,"text":"a","logprobs":null,"finish_reason":null}]}` + "\n\n"
	const last = header + `[{"index":0,"text":"b","matched_stop":null,"finish_reason":"length"}]}` + "\n\n"
	const meter = header + `[],"usage":{"prompt_tokens":6,"completion_tokens":6,"total_tokens":12,"prompt_tokens_details":{"cached_tokens":2}}}` + "\n\n"
	const done = "data: [DONE]\n\n"
	stream := first + last + meter + done
	prep, err := prepareOpenAICompatible(t.Context(), "river", riverBaseNative, riverBaseNative, req, body, openAICompatibleInvocationOptions{})
	if err != nil || prep.Path != "/completions" {
		t.Fatalf("prepare: %v, path %q", err, prep.Path)
	}
	calls := 0
	clients["river"].httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var wire map[string]any
		if r.Method != "POST" || r.URL.String() != "https://api.river.ai/v1/completions" ||
			r.Header.Get("Authorization") != "Bearer fixture-river" ||
			json.NewDecoder(r.Body).Decode(&wire) != nil ||
			!reflect.DeepEqual(wire, map[string]any{"model": riverBaseNative, "prompt": "prefix\n  ",
				"max_tokens": float64(6), "stream": true, "stream_options": map[string]any{"include_usage": true}}) {
			t.Fatalf("unexpected River completion request: %v", wire)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
	})}
	for _, callerStream := range []bool{false, true} {
		req.Stream = callerStream
		var out bytes.Buffer
		if err := m.InvokeStreaming(t.Context(), req, body, &out, opt); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"text":"a"`, `"text":"b"`, `"input_tokens":6`, `"output_tokens":6`, `"cache_read_input_tokens":2`, "message_stop"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("missing %q: %s", want, out.String())
			}
		}
	}
	if calls != 2 {
		t.Fatal("expected one request in each client mode")
	}
	for _, bad := range []string{
		first + last + done, first + last + meter, first + last + meter + meter + done,
		first + last + strings.Replace(meter, "one", "two", 1) + done,
		first + last + strings.Replace(meter, riverBaseNative, "GLM-5.3", 1) + done,
		first + last + strings.Replace(meter, `"cached_tokens":2`, `"cached_tokens":7`, 1) + done,
		first + last + strings.Replace(meter, `"total_tokens":12`, `"total_tokens":10`, 1) + done,
		strings.Replace(first, `"text":"a"`, `"delta":{"content":"a"}`, 1) + last + meter + done,
		strings.Replace(first, `"index":0`, `"index":1`, 1) + last + meter + done,
	} {
		stream = bad
		var out bytes.Buffer
		if err := m.InvokeStreaming(t.Context(), req, body, &out, opt); err == nil || strings.Contains(out.String(), "message_stop") {
			t.Fatalf("accepted invalid stream %s", bad)
		}
	}
	before := calls
	for _, change := range []func(*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest, *InvokeOptions){
		func(r *qtypes.OpenAIChatRequest, b *qtypes.AnthropicMessagesRequest, o *InvokeOptions) {
			r.Tools = []any{"tool"}
		},
		func(r *qtypes.OpenAIChatRequest, b *qtypes.AnthropicMessagesRequest, o *InvokeOptions) {
			b.System = "system"
		},
		func(r *qtypes.OpenAIChatRequest, b *qtypes.AnthropicMessagesRequest, o *InvokeOptions) {
			b.Messages = append(b.Messages, b.Messages[0])
		},
		func(r *qtypes.OpenAIChatRequest, b *qtypes.AnthropicMessagesRequest, o *InvokeOptions) {
			b.Messages = []qtypes.AnthropicMessage{{Role: "user", Content: []qtypes.ChatContentPart{{Type: "image_url"}}}}
		},
		func(r *qtypes.OpenAIChatRequest, b *qtypes.AnthropicMessagesRequest, o *InvokeOptions) {
			o.UpstreamModel = "GLM-5.3"
		},
		func(r *qtypes.OpenAIChatRequest, b *qtypes.AnthropicMessagesRequest, o *InvokeOptions) {
			o.UsageType = "BYOK"
		},
	} {
		r, b, o := *req, *body, opt
		change(&r, &b, &o)
		if err := m.InvokeStreaming(t.Context(), &r, &b, io.Discard, o); err == nil || calls != before {
			t.Fatal("invalid base route reached provider")
		}
	}
}

func TestRiverCatalogIdentities(t *testing.T) {
	for _, id := range riverAllowedIDs {
		if got := directModelID("river", "ignored", id); got != id {
			t.Errorf("directModelID(river, %q) = %q, want %q", id, got, id)
		}
		if got := directModelID("river", id, ""); got != "" {
			t.Errorf("directModelID inferred %q from caller model without upstream id", got)
		}
		if lower := strings.ToLower(id); lower != id {
			if got := directModelID("river", "ignored", lower); got != "" {
				t.Errorf("directModelID accepted wrong-case id %q -> %q", lower, got)
			}
		}
	}
	for _, rejected := range []string{
		"",
		"Qwen/Qwen3.5-9B",
		"river-code-reviewer-v1",
		"river://run_1/sampler_weights/ckpt_1",
		"GLM-5.3:free",
		"zai-org/GLM-5.3",
		"GLM-5.4",
		"subq-savant-1.5",
		"other/model",
	} {
		if got := directModelID("river", "ignored", rejected); got != "" {
			t.Errorf("directModelID accepted unapproved River id %q -> %q", rejected, got)
		}
	}
}

func TestRiverManagedChatDispatchToolsAndImages(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"river": "fixture-river"})
	client := clients["river"]
	if !approvedProviderHost("api.river.ai") {
		if client != nil {
			t.Fatal("River client compiled outside GCP egress policy")
		}
		return
	}
	if client == nil {
		t.Fatal("missing compiled River client on GCP")
	}
	m := &multiClient{direct: clients}
	if !m.prepaidChatReady("river") {
		t.Fatal("River prepaid chat not ready")
	}

	var calls int
	var lastWire map[string]any
	var stream string
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.String() != "https://api.river.ai/v1/chat/completions" ||
			r.Header.Get("Authorization") != "Bearer fixture-river" {
			t.Fatalf("unexpected River HTTP request: %s %s auth=%q", r.Method, r.URL.String(), r.Header.Get("Authorization"))
		}
		var wire map[string]any
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
			t.Fatalf("decode River wire: %v", err)
		}
		lastWire = wire
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(stream)),
		}, nil
	})}

	const model = "nvidia/nemotron-3.5-super-vl"
	const native = "nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4"
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(testPNG(t))
	fnTool := map[string]any{
		"type": "function",
		"function": map[string]any{
			"name":        "get_weather",
			"description": "Get weather",
			"parameters":  map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}},
		},
	}
	baseReq := func() *qtypes.OpenAIChatRequest {
		return &qtypes.OpenAIChatRequest{
			Model:      model,
			Tools:      []any{fnTool},
			ToolChoice: "auto",
		}
	}
	baseBody := func() *qtypes.AnthropicMessagesRequest {
		return &qtypes.AnthropicMessagesRequest{
			MaxTokens:         256,
			MaxTokensExplicit: true,
			Messages: []qtypes.AnthropicMessage{{
				Role: "user",
				Content: []qtypes.ChatContentPart{
					{Type: "text", Text: "Describe and check weather."},
					{Type: "image_url", ImageURL: &qtypes.ChatImageURL{URL: dataURI}},
				},
			}},
		}
	}
	baseOpt := InvokeOptions{
		Provider:      "river",
		UsageType:     "Credits",
		Model:         model,
		UpstreamModel: native,
		EndpointID:    model + "@river/prepaid",
	}

	// Valid request with function tool + image passes through.
	stream = strings.Join([]string{
		`data: {"id":"chatcmpl-r1","object":"chat.completion.chunk","model":"` + native + `","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"check weather"},"finish_reason":null}]}`,
		`data: {"id":"chatcmpl-r1","object":"chat.completion.chunk","model":"` + native + `","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"NYC\"}"}}]},"finish_reason":"tool_calls"}]}`,
		`data: {"id":"chatcmpl-r1","object":"chat.completion.chunk","model":"` + native + `","choices":[],"usage":{"prompt_tokens":26,"completion_tokens":50,"total_tokens":76,"prompt_tokens_details":{"cached_tokens":0},"completion_tokens_details":{"reasoning_tokens":47}}}`,
		`data: [DONE]`, "",
	}, "\n\n")
	var out bytes.Buffer
	if err := m.InvokeStreaming(t.Context(), baseReq(), baseBody(), &out, baseOpt); err != nil {
		t.Fatalf("valid River call failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
	if lastWire["model"] != native || lastWire["stream"] != true {
		t.Fatalf("unexpected model/stream: %#v", lastWire)
	}
	so, _ := lastWire["stream_options"].(map[string]any)
	if so == nil || so["include_usage"] != true {
		t.Fatalf("missing stream_options.include_usage: %#v", lastWire["stream_options"])
	}
	if lastWire["service_tier"] != nil {
		t.Fatalf("unexpected service_tier: %#v", lastWire["service_tier"])
	}
	tools, _ := lastWire["tools"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["type"] != "function" {
		t.Fatalf("function tool did not pass through: %#v", lastWire["tools"])
	}
	msgs, _ := lastWire["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("messages = %#v", msgs)
	}
	parts, _ := msgs[0].(map[string]any)["content"].([]any)
	sawImage := false
	for _, p := range parts {
		block, _ := p.(map[string]any)
		if block["type"] == "image_url" {
			img, _ := block["image_url"].(map[string]any)
			if url, _ := img["url"].(string); strings.HasPrefix(url, "data:image/png;base64,") {
				sawImage = true
			}
		}
	}
	if !sawImage {
		t.Fatalf("image_url did not pass through to River: %#v", parts)
	}
	for _, want := range []string{"check weather", "get_weather", `"input_tokens":26`, `"output_tokens":50`, `"reasoning_tokens":47`, "message_stop"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("River translated stream missing %s:\n%s", want, out.String())
		}
	}

	// Invalid routes, unknown ids, BYOK, wrong endpoint/provider, server tools,
	// and service tiers must all fail before any upstream call.
	before := calls
	for name, mutate := range map[string]func(*qtypes.OpenAIChatRequest, *InvokeOptions){
		"unknown Qwen3.5-9B": func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UpstreamModel = "Qwen/Qwen3.5-9B" },
		"unknown reviewer":   func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UpstreamModel = "river-code-reviewer-v1" },
		"empty upstream":     func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UpstreamModel = "" },
		"wrong case id":      func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UpstreamModel = strings.ToLower(native) },
		"byok usage":         func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UsageType = "BYOK" },
		"byok key":           func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.ProviderAPIKey = "rv_customer" },
		"wrong endpoint":     func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.EndpointID = model + "@other/prepaid" },
		"empty endpoint":     func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.EndpointID = "" },
		"wrong provider":     func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.Provider = "subquadratic" },
		"req.Model mismatches option.Model": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.Model = "wrong/model"
		},
		"server web tool": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.Tools = []any{map[string]any{"type": "web_search"}}
		},
		"web_search_options": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.WebSearchOptions = map[string]any{"search_context_size": "low"}
		},
		"service_tier priority": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) { r.ServiceTier = "priority" },
		"service_tier flex":     func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) { r.ServiceTier = "flex" },
	} {
		req, opt := baseReq(), baseOpt
		mutate(req, &opt)
		if err := m.InvokeStreaming(t.Context(), req, baseBody(), io.Discard, opt); err == nil || calls != before {
			t.Fatalf("%s: err=%v calls=%d (before=%d)", name, err, calls, before)
		}
	}

	// Embeddings and Decisions are unsupported on River and make no upstream call.
	if _, err := m.InvokeEmbedding(t.Context(), &qtypes.EmbeddingRequest{Model: model, Input: "hi"}, baseOpt); err == nil || calls != before {
		t.Fatalf("River embedding unexpectedly succeeded or reached upstream: err=%v calls=%d", err, calls)
	}
	if _, err := m.InvokeDecide(t.Context(), basetenDecideRequest(), baseOpt); DecideErrorClass(err) != DecideErrConfig || calls != before {
		t.Fatalf("River decide unexpectedly reached upstream: err=%v calls=%d", err, calls)
	}
}

func TestRiverReasoningControls(t *testing.T) {
	wireFor := func(t *testing.T, native, fields string) (map[string]any, error) {
		t.Helper()
		req, body := parsedChatFields(t, "river/test", fields)
		beforeReq, _ := json.Marshal(req)
		beforeBody, _ := json.Marshal(body)
		prepared, err := PrepareChatRequest("river", native, req, body, []ChatMessage{{Role: "user", Content: "test"}}, ChatPreparationOptions{})
		if afterReq, _ := json.Marshal(req); !bytes.Equal(beforeReq, afterReq) {
			t.Fatalf("%s %s: mutated req", native, fields)
		}
		if afterBody, _ := json.Marshal(body); !bytes.Equal(beforeBody, afterBody) {
			t.Fatalf("%s %s: mutated body", native, fields)
		}
		if err != nil {
			return nil, err
		}
		var wire map[string]any
		if err := json.Unmarshal(prepared.Bytes, &wire); err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"thinking", "reasoning"} {
			if wire[forbidden] != nil {
				t.Fatalf("%s %s: sent forbidden %s=%#v", native, fields, forbidden, wire[forbidden])
			}
		}
		return wire, nil
	}

	// DeepSeek defaults to reasoning off; enabling without effort sends "high";
	// off sends "none"; efforts map onto low/high/max.
	for _, ds := range []string{
		"deepseek-ai/DeepSeek-V4.1-Flash",
		"deepseek-ai/DeepSeek-V4.1-Flash-1017",
		"deepseek-ai/DeepSeek-V4.1-Flash-1214",
	} {
		for _, tc := range []struct {
			fields string
			want   any
		}{
			{"", nil},
			{`"reasoning":{"enabled":true}`, "high"},
			{`"thinking":{"type":"enabled"}`, "high"},
			{`"enable_thinking":true`, "high"},
			{`"chat_template_kwargs":{"thinking":true}`, "high"},
			{`"reasoning":{"enabled":false}`, "none"},
			{`"thinking":{"type":"disabled"}`, "none"},
			{`"reasoning_effort":"none"`, "none"},
			{`"reasoning_effort":"minimal"`, "low"},
			{`"reasoning_effort":"low"`, "low"},
			{`"reasoning_effort":"medium"`, "high"},
			{`"reasoning_effort":"high"`, "high"},
			{`"reasoning_effort":"xhigh"`, "max"},
			{`"reasoning_effort":"max"`, "max"},
			{`"reasoning":{"effort":"low"}`, "low"},
			{`"output_config":{"effort":"max"}`, "max"},
		} {
			wire, err := wireFor(t, ds, tc.fields)
			if err != nil {
				t.Fatalf("%s %s: unexpected error %v", ds, tc.fields, err)
			}
			if wire["reasoning_effort"] != tc.want {
				t.Errorf("%s %s: reasoning_effort = %#v, want %#v", ds, tc.fields, wire["reasoning_effort"], tc.want)
			}
		}
	}

	// GLM-5.3, GLM-5.3-Flash and GLM-5.4 reject reasoning off with 400 before upstream.
	for _, glm := range []string{"GLM-5.3", "zai-org/GLM-5.3-Flash", "zai-org/GLM-5.4"} {
		for _, offFields := range []string{
			`"reasoning_effort":"none"`,
			`"reasoning_effort":"off"`,
			`"reasoning":{"enabled":false}`,
			`"reasoning":false`,
			`"thinking":{"type":"disabled"}`,
			`"enable_thinking":false`,
			`"chat_template_kwargs":{"thinking":false}`,
		} {
			_, err := wireFor(t, glm, offFields)
			status, ok := HTTPStatusFromError(err)
			if !ok || status != http.StatusBadRequest {
				t.Errorf("%s %s: err = %v (status %d, ok %v), want 400", glm, offFields, err, status, ok)
			}
		}
		// Native Messages thinking=disabled also rejected with 400.
		nativeBody := &qtypes.AnthropicMessagesRequest{NativeContent: true, Thinking: map[string]any{"type": "disabled"}}
		_, err := PrepareChatRequest("river", glm, &qtypes.OpenAIChatRequest{Model: glm}, nativeBody, []ChatMessage{{Role: "user", Content: "hi"}}, ChatPreparationOptions{})
		if status, ok := HTTPStatusFromError(err); !ok || status != http.StatusBadRequest {
			t.Errorf("%s native disabled: err = %v (status %d, ok %v), want 400", glm, err, status, ok)
		}
		for _, tc := range []struct {
			fields string
			want   any
		}{
			{"", nil},
			{`"reasoning":{"enabled":true}`, nil},
			{`"reasoning_effort":"minimal"`, "low"},
			{`"reasoning_effort":"low"`, "low"},
			{`"reasoning_effort":"medium"`, "high"},
			{`"reasoning_effort":"high"`, "high"},
			{`"reasoning_effort":"xhigh"`, "max"},
			{`"reasoning_effort":"max"`, "max"},
		} {
			wire, err := wireFor(t, glm, tc.fields)
			if err != nil {
				t.Fatalf("%s %s: %v", glm, tc.fields, err)
			}
			if wire["reasoning_effort"] != tc.want {
				t.Errorf("%s %s: reasoning_effort = %#v, want %#v", glm, tc.fields, wire["reasoning_effort"], tc.want)
			}
		}
	}

	// Kimi, Nemotron, Qwen3.8, and Qwen4 effort tables.
	for _, tc := range []struct {
		native, fields string
		want           any
	}{
		{"moonshotai/Kimi-K3", `"reasoning":{"enabled":false}`, "none"},
		{"moonshotai/Kimi-K3", `"reasoning_effort":"medium"`, "high"},
		{"moonshotai/Kimi-K3.1-Pro", `"reasoning_effort":"none"`, "none"},
		{"moonshotai/Kimi-K3.1-Pro", `"reasoning_effort":"max"`, "max"},
		{"nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4", `"reasoning":{"enabled":false}`, "none"},
		{"nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4", `"reasoning_effort":"low"`, "medium"},
		{"nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4", `"reasoning_effort":"medium"`, "medium"},
		{"nvidia/NVIDIA-Nemotron-3.5-Super-VL-120B-A12B-NVFP4", `"reasoning_effort":"max"`, "high"},
		{"Qwen/Qwen3.8-27B-FP8", `"reasoning":{"enabled":false}`, "none"},
		{"Qwen/Qwen3.8-27B-FP8", `"reasoning_effort":"low"`, "low"},
		{"Qwen/Qwen3.8-27B-FP8", `"reasoning_effort":"medium"`, "medium"},
		{"Qwen/Qwen3.8-27B-FP8", `"reasoning_effort":"high"`, "xhigh"},
		{"Qwen/Qwen3.8-27B-FP8", `"reasoning_effort":"max"`, "xhigh"},
		{"Qwen/Qwen4-35B-A3B-FP8", `"reasoning":{"enabled":false}`, "none"},
		{"Qwen/Qwen4-35B-A3B-FP8", `"reasoning_effort":"high"`, "high"},
	} {
		wire, err := wireFor(t, tc.native, tc.fields)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.native, tc.fields, err)
		}
		if !reflect.DeepEqual(wire["reasoning_effort"], tc.want) {
			t.Errorf("%s %s: reasoning_effort = %#v, want %#v", tc.native, tc.fields, wire["reasoning_effort"], tc.want)
		}
	}

	// Native Messages output_config.effort reaches River as reasoning_effort.
	var native adapter.AnthropicNativeRequest
	if err := json.Unmarshal([]byte(`{"model":"deepseek","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"thinking":{"type":"adaptive"},"output_config":{"effort":"low"}}`), &native); err != nil {
		t.Fatal(err)
	}
	body, err := adapter.MessagesToAnthropic(&native)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareChatRequest("river", "deepseek-ai/DeepSeek-V4.1-Flash", adapter.MessagesToChatShim(&native), body, []ChatMessage{{Role: "user", Content: "hi"}}, ChatPreparationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(prepared.Bytes, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["reasoning_effort"] != "low" || wire["thinking"] != nil || wire["reasoning"] != nil {
		t.Fatalf("native Messages River wire = %#v", wire)
	}
}

func TestRiverStreamMeteringAndModelIdentity(t *testing.T) {
	const model = "z-ai/glm-5.3"
	const native = "GLM-5.3"
	const first = `data: {"id":"chatcmpl-r-glm","object":"chat.completion.chunk","model":"` + native + `","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"step 1","content":"Half"},"finish_reason":null}]}` + "\n\n"
	const finish = `data: {"id":"chatcmpl-r-glm","object":"chat.completion.chunk","model":"` + native + `","choices":[{"index":0,"delta":{"content":" done"},"finish_reason":"stop"}]}` + "\n\n"
	const usage = `data: {"id":"chatcmpl-r-glm","object":"chat.completion.chunk","model":"` + native + `","choices":[],"usage":{"prompt_tokens":26,"completion_tokens":50,"total_tokens":76,"prompt_tokens_details":{"cached_tokens":10},"completion_tokens_details":{"reasoning_tokens":47}}}` + "\n\n"
	const done = "data: [DONE]\n\n"

	clients := newBootstrapDirectClients(map[string]string{"river": "fixture-river"})
	client := clients["river"]
	if !approvedProviderHost("api.river.ai") {
		if client != nil {
			t.Fatal("River client compiled outside GCP egress policy")
		}
		return
	}
	if client == nil {
		t.Fatal("missing compiled River client on GCP")
	}
	m := &multiClient{direct: clients}
	var stream string
	var calls int
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(stream)),
		}, nil
	})}
	opt := InvokeOptions{
		Provider:      "river",
		UsageType:     "Credits",
		Model:         model,
		UpstreamModel: native,
		EndpointID:    model + "@river/prepaid",
	}
	body := &qtypes.AnthropicMessagesRequest{
		MaxTokens:         128,
		MaxTokensExplicit: true,
		Messages:          []qtypes.AnthropicMessage{{Role: "user", Content: "ping"}},
	}

	for _, tc := range []struct {
		name      string
		data      string
		wantOK    bool
		noContent bool
	}{
		{name: "valid_metered_cached", data: first + finish + usage + done, wantOK: true},
		{name: "truncated_mid_answer_no_finish_no_done", data: first},
		{name: "truncated_before_done", data: first + finish + usage},
		{name: "missing_finish_reason", data: first + usage + done},
		{name: "missing_usage", data: first + finish + done},
		{name: "zero_prompt_tokens", data: first + finish + strings.Replace(usage, `"prompt_tokens":26,"completion_tokens":50,"total_tokens":76`, `"prompt_tokens":0,"completion_tokens":50,"total_tokens":50`, 1) + done},
		{name: "negative_prompt_tokens", data: first + finish + strings.Replace(usage, `"prompt_tokens":26,"completion_tokens":50,"total_tokens":76`, `"prompt_tokens":-1,"completion_tokens":50,"total_tokens":49`, 1) + done},
		{name: "zero_completion_tokens", data: first + finish + strings.Replace(usage, `"prompt_tokens":26,"completion_tokens":50,"total_tokens":76`, `"prompt_tokens":26,"completion_tokens":0,"total_tokens":26`, 1) + done},
		{name: "negative_completion_tokens", data: first + finish + strings.Replace(usage, `"prompt_tokens":26,"completion_tokens":50,"total_tokens":76`, `"prompt_tokens":26,"completion_tokens":-2,"total_tokens":24`, 1) + done},
		{name: "total_not_sum", data: first + finish + strings.Replace(usage, `"total_tokens":76`, `"total_tokens":77`, 1) + done},
		{name: "cached_above_prompt", data: first + finish + strings.Replace(usage, `"cached_tokens":10`, `"cached_tokens":27`, 1) + done},
		{name: "cached_above_prompt_and_bad_total", data: first + finish + `data: {"id":"chatcmpl-r-glm","object":"chat.completion.chunk","model":"` + native + `","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":10,"total_tokens":999,"prompt_tokens_details":{"cached_tokens":500}}}` + "\n\n" + done},
		{name: "wrong_model_on_content", data: strings.Replace(first, native, "zai-org/GLM-5.3-Flash", 1) + finish + usage + done, noContent: true},
		{name: "wrong_model_on_usage", data: first + finish + strings.Replace(usage, native, "zai-org/GLM-5.3-Flash", 1) + done},
		{name: "missing_model_on_first_chunk", data: strings.Replace(first, `"model":"`+native+`",`, "", 1) + finish + usage + done, noContent: true},
		{name: "missing_model_on_usage_chunk", data: first + finish + strings.Replace(usage, `"model":"`+native+`",`, "", 1) + done},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, callerStream := range []bool{true, false} {
				calls, stream = 0, tc.data
				var out bytes.Buffer
				err := m.InvokeStreaming(t.Context(), &qtypes.OpenAIChatRequest{Model: model, Stream: callerStream}, body, &out, opt)
				if calls != 1 || (err == nil) != tc.wantOK || strings.Contains(out.String(), "message_stop") != tc.wantOK {
					t.Fatalf("stream=%v: calls=%d err=%v out=%s", callerStream, calls, err, out.String())
				}
				if tc.wantOK {
					for _, want := range []string{"step 1", "Half", " done", `"input_tokens":26`, `"output_tokens":50`, `"cache_read_input_tokens":10`, `"reasoning_tokens":47`} {
						if !strings.Contains(out.String(), want) {
							t.Fatalf("stream=%v: missing %s in %s", callerStream, want, out.String())
						}
					}
					continue
				}
				if status, ok := HTTPStatusFromError(err); !ok || status != http.StatusBadGateway {
					t.Fatalf("stream=%v: err=%v (status=%d ok=%v), want 502", callerStream, err, status, ok)
				}
				if tc.noContent && strings.Contains(out.String(), "Half") {
					t.Fatalf("stream=%v: forwarded content without valid model identity: %s", callerStream, out.String())
				}
			}
		})
	}

	// Direct translator rejects missing or unlisted River native model IDs.
	for _, badNative := range []string{"", "Qwen/Qwen3.5-9B"} {
		if err := translateChatStreamForModel(strings.NewReader(first+finish+usage+done), io.Discard, "river", standardChatStream, badNative); err == nil {
			t.Fatalf("translateChatStreamForModel accepted bad River native id %q", badNative)
		}
	}
}
