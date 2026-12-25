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
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	savantCapturedEncrypted = "rt1.1.pqJza19fFTfzjf4zsAYOcrBxPhLkg2b9C+FZdvkKOwHun+fDftoYn/255g=="
	savantCapturedStream    = "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1798230909,\"model\":\"subq-savant-1.5\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"\"},\"finish_reason\":null,\"logprobs\":null}]}\n\n" +
		"data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1798230909,\"model\":\"subq-savant-1.5\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning\":null},\"finish_reason\":null,\"logprobs\":null}]}\n\n" +
		"data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1798230909,\"model\":\"subq-savant-1.5\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"17 × 23 = 391\",\"reasoning\":\"" + savantCapturedEncrypted + "\"},\"finish_reason\":\"stop\",\"logprobs\":null}]}\n\n" +
		"data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1798230909,\"model\":\"subq-savant-1.5\",\"choices\":[],\"usage\":{\"prompt_tokens\":108,\"completion_tokens\":17,\"total_tokens\":125,\"prompt_tokens_details\":{\"cached_tokens\":0},\"completion_tokens_details\":{\"reasoning_tokens\":8}}}\n\n" +
		"data: [DONE]\n\n"
)

func TestSubquadraticSavantIdentities(t *testing.T) {
	for _, id := range []string{"subq-savant-1.4", "subq-savant-1.5"} {
		if got := directModelID("subquadratic", "ignored", id); got != id {
			t.Errorf("directModelID(subquadratic, %q) = %q, want %q", id, got, id)
		}
		if got := directModelID("subquadratic", "subquadratic/"+id, ""); got != "" {
			t.Errorf("directModelID inferred %q without upstream id", got)
		}
	}
	for _, rejected := range []string{
		"",
		"subq-savant-latest",
		"subq-snap-1.3",
		"subq-snap-latest",
		"subq-preview",
		"subq-1p2-medium",
		"SubQ-Savant-1.5",
		"subq-savant-1.5:free",
		"subquadratic/subq-savant-1.5",
	} {
		if got := directModelID("subquadratic", "ignored", rejected); got != "" {
			t.Errorf("directModelID accepted unapproved SubQ id %q -> %q", rejected, got)
		}
	}
}

func TestSubquadraticSavantDispatchWireAndGating(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"subquadratic": "fixture-subq"})
	client := clients["subquadratic"]
	if !approvedProviderHost("api.subq.ai") {
		if client != nil {
			t.Fatal("Subquadratic client compiled outside GCP egress policy")
		}
		return
	}
	if client == nil {
		t.Fatal("missing compiled Subquadratic client on GCP")
	}
	m := &multiClient{direct: clients}
	if !m.prepaidChatReady("subquadratic") {
		t.Fatal("Subquadratic prepaid chat not ready")
	}

	var calls int
	var lastWire map[string]any
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.String() != "https://api.subq.ai/v1/chat/completions" ||
			r.Header.Get("Authorization") != "Bearer fixture-subq" {
			t.Fatalf("unexpected SubQ HTTP request: %s %s auth=%q", r.Method, r.URL.String(), r.Header.Get("Authorization"))
		}
		var wire map[string]any
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
			t.Fatalf("decode SubQ wire: %v", err)
		}
		lastWire = wire
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(savantCapturedStream)),
		}, nil
	})}

	fnTool := map[string]any{
		"type": "function",
		"function": map[string]any{
			"name":       "lookup",
			"parameters": map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}

	// Both subq-savant-1.4 and subq-savant-1.5 dispatch with exact URL, key, and tools.
	for _, native := range []string{"subq-savant-1.4", "subq-savant-1.5"} {
		publicModel := "subquadratic/" + native
		temp, topP, seed := 0.2, 0.9, 7
		logprobs, topLogprobs := true, 5
		req := &qtypes.OpenAIChatRequest{
			Model:          publicModel,
			Tools:          []any{fnTool},
			ToolChoice:     "auto",
			Seed:           &seed,
			Logprobs:       &logprobs,
			TopLogprobs:    &topLogprobs,
			LogitBias:      map[string]float64{"42": 1.0},
			PromptCacheKey: "sess-1",
		}
		body := &qtypes.AnthropicMessagesRequest{
			MaxTokens:         1024,
			MaxTokensExplicit: true,
			Temperature:       &temp,
			TopP:              &topP,
			Messages:          []qtypes.AnthropicMessage{{Role: "user", Content: "17 * 23?"}},
		}
		opt := InvokeOptions{
			Provider:      "subquadratic",
			UsageType:     "Credits",
			Model:         publicModel,
			UpstreamModel: native,
			EndpointID:    publicModel + "@subquadratic/prepaid",
		}
		var out bytes.Buffer
		if err := m.InvokeStreaming(t.Context(), req, body, &out, opt); err != nil {
			t.Fatalf("%s failed: %v", native, err)
		}
		if lastWire["model"] != native || lastWire["stream"] != true {
			t.Fatalf("%s wire model/stream = %#v", native, lastWire)
		}
		if lastWire["max_tokens"] != float64(1024) || lastWire["max_completion_tokens"] != nil {
			t.Fatalf("%s max_tokens=%v max_completion_tokens=%v", native, lastWire["max_tokens"], lastWire["max_completion_tokens"])
		}
		if lastWire["top_p"] != 0.9 || lastWire["seed"] != float64(7) || lastWire["prompt_cache_key"] != "sess-1" {
			t.Fatalf("%s lost supported fields: %#v", native, lastWire)
		}
		tools, _ := lastWire["tools"].([]any)
		if len(tools) != 1 || tools[0].(map[string]any)["type"] != "function" {
			t.Fatalf("%s lost function tool: %#v", native, lastWire["tools"])
		}
		for _, dropped := range []string{"temperature", "logprobs", "top_logprobs", "logit_bias", "thinking", "reasoning", "service_tier"} {
			if _, present := lastWire[dropped]; present {
				t.Fatalf("%s leaked refused param %s=%#v", native, dropped, lastWire[dropped])
			}
		}
		if strings.Contains(out.String(), "rt1.1.") || strings.Contains(out.String(), savantCapturedEncrypted) {
			t.Fatalf("%s leaked encrypted reasoning into internal stream", native)
		}
	}

	// Reject mismatched public/native models, unknown ids, BYOK, wrong endpoint,
	// wrong provider, server tools, service tiers, and embeddings with zero calls.
	before := calls
	baseReq := func() *qtypes.OpenAIChatRequest {
		return &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5"}
	}
	baseBody := func() *qtypes.AnthropicMessagesRequest {
		return &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}
	}
	baseOpt := InvokeOptions{
		Provider:      "subquadratic",
		UsageType:     "Credits",
		Model:         "subquadratic/subq-savant-1.5",
		UpstreamModel: "subq-savant-1.5",
		EndpointID:    "subquadratic/subq-savant-1.5@subquadratic/prepaid",
	}
	for name, mutate := range map[string]func(*qtypes.OpenAIChatRequest, *InvokeOptions){
		"public 1.4 with native 1.5": func(r *qtypes.OpenAIChatRequest, o *InvokeOptions) {
			r.Model = "subquadratic/subq-savant-1.4"
			o.Model = "subquadratic/subq-savant-1.4"
			o.EndpointID = o.Model + "@subquadratic/prepaid"
		},
		"public 1.5 with native 1.4": func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) {
			o.UpstreamModel = "subq-savant-1.4"
		},
		"req.Model mismatches option.Model": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.Model = "subquadratic/subq-savant-1.4"
		},
		"public latest alias": func(r *qtypes.OpenAIChatRequest, o *InvokeOptions) {
			r.Model = "subquadratic/subq-savant-latest"
			o.Model = "subquadratic/subq-savant-latest"
			o.EndpointID = o.Model + "@subquadratic/prepaid"
		},
		"wrong namespace public model": func(r *qtypes.OpenAIChatRequest, o *InvokeOptions) {
			r.Model = "other/subq-savant-1.5"
			o.Model = "other/subq-savant-1.5"
			o.EndpointID = o.Model + "@subquadratic/prepaid"
		},
		"unknown native latest": func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UpstreamModel = "subq-savant-latest" },
		"snap id on chat":       func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UpstreamModel = "subq-snap-1.3" },
		"byok usage":            func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UsageType = "BYOK" },
		"byok key":              func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.ProviderAPIKey = "sq_customer" },
		"wrong endpoint":        func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.EndpointID = o.Model + "@river/prepaid" },
		"empty endpoint":        func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.EndpointID = "" },
		"wrong provider":        func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.Provider = "river" },
		"server web tool": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.Tools = []any{map[string]any{"type": "web_search"}}
		},
		"web_search_options": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.WebSearchOptions = map[string]any{"search_context_size": "low"}
		},
		"service_tier": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) { r.ServiceTier = "priority" },
	} {
		req, opt := baseReq(), baseOpt
		mutate(req, &opt)
		if err := m.InvokeStreaming(t.Context(), req, baseBody(), io.Discard, opt); err == nil || calls != before {
			t.Fatalf("%s: err=%v calls=%d (before=%d)", name, err, calls, before)
		}
	}
	if _, err := m.InvokeEmbedding(t.Context(), &qtypes.EmbeddingRequest{Model: baseOpt.Model, Input: "hi"}, baseOpt); err == nil || calls != before {
		t.Fatalf("SubQ embedding unexpectedly reached upstream: err=%v calls=%d", err, calls)
	}
}

func TestSubquadraticSavantRefusesMediaPartsWith400(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"subquadratic": "fixture-subq"})
	client := clients["subquadratic"]
	if !approvedProviderHost("api.subq.ai") {
		if client != nil {
			t.Fatal("Subquadratic client compiled outside GCP egress policy")
		}
		return
	}
	calls := 0
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		t.Fatal("media request reached SubQ upstream")
		return nil, nil
	})}
	m := &multiClient{direct: clients}
	opt := InvokeOptions{
		Provider:      "subquadratic",
		UsageType:     "Credits",
		Model:         "subquadratic/subq-savant-1.4",
		UpstreamModel: "subq-savant-1.4",
		EndpointID:    "subquadratic/subq-savant-1.4@subquadratic/prepaid",
	}
	pngURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(testPNG(t))

	cases := map[string]any{
		"image_url data uri": []qtypes.ChatContentPart{
			{Type: "text", Text: "What is this?"},
			{Type: "image_url", ImageURL: &qtypes.ChatImageURL{URL: pngURI}},
		},
		"image_url remote https": []qtypes.ChatContentPart{
			{Type: "image_url", ImageURL: &qtypes.ChatImageURL{URL: "https://example.com/invoice.png"}},
		},
		"input_image": []any{
			map[string]any{"type": "input_image", "image_url": pngURI},
		},
		"native anthropic image": []any{
			map[string]any{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": "AA=="}},
		},
		"file inline pdf": []any{
			map[string]any{"type": "file", "file": map[string]any{"filename": "doc.pdf", "file_data": "data:application/pdf;base64,JVBERi0="}},
		},
		"file_id": []any{
			map[string]any{"type": "file", "file_id": "file_abc123"},
		},
		"input_file": []any{
			map[string]any{"type": "input_file", "file_id": "file_abc123"},
		},
		"document": []any{
			map[string]any{"type": "document", "source": map[string]any{"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}},
		},
		"input_audio": []any{
			map[string]any{"type": "input_audio", "input_audio": map[string]any{"data": "AA==", "format": "wav"}},
		},
		"audio": []any{
			map[string]any{"type": "audio", "data": "AA=="},
		},
		"image inside tool_result": []map[string]any{
			{"type": "tool_result", "tool_use_id": "call_1", "content": []map[string]any{{"type": "image", "source": map[string]any{"type": "base64"}}}},
		},
	}

	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			req := &qtypes.OpenAIChatRequest{
				Model:    opt.Model,
				Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: content}},
			}
			body := &qtypes.AnthropicMessagesRequest{
				Messages: []qtypes.AnthropicMessage{{Role: "user", Content: content}},
			}
			err := m.InvokeStreaming(t.Context(), req, body, io.Discard, opt)
			status, ok := HTTPStatusFromError(err)
			if !ok || status != http.StatusBadRequest || calls != 0 {
				t.Fatalf("InvokeStreaming %s: err=%v status=%d ok=%v calls=%d, want 400 and 0 calls", name, err, status, ok, calls)
			}
			_, prepErr := PrepareChatRequest("subquadratic", "subq-savant-1.4", req, body, []ChatMessage{{Role: "user", Content: content}}, ChatPreparationOptions{})
			if pStatus, pOK := HTTPStatusFromError(prepErr); !pOK || pStatus != http.StatusBadRequest {
				t.Fatalf("PrepareChatRequest %s: err=%v status=%d ok=%v, want 400", name, prepErr, pStatus, pOK)
			}
		})
	}
}

func TestSubquadraticSavantParametersAndReasoning(t *testing.T) {
	// Temperature is always omitted (even when set to 1), and refused params are
	// dropped without mutating the shared request/body.
	for _, temp := range []float64{0, 0.7, 1.0} {
		tVal := temp
		logprobs, topLogprobs := true, 3
		req := &qtypes.OpenAIChatRequest{
			Model:       "subquadratic/subq-savant-1.5",
			Temperature: &tVal,
			Logprobs:    &logprobs,
			TopLogprobs: &topLogprobs,
			LogitBias:   map[string]float64{"10": -1},
		}
		body := &qtypes.AnthropicMessagesRequest{
			Temperature: &tVal,
			Messages:    []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
		}
		for _, callerStream := range []bool{false, true} {
			req.Stream = callerStream
			beforeReq, _ := json.Marshal(req)
			beforeBody, _ := json.Marshal(body)
			prepared, err := PrepareChatRequest("subquadratic", "subq-savant-1.5", req, body, []ChatMessage{{Role: "user", Content: "hi"}}, ChatPreparationOptions{})
			if err != nil {
				t.Fatalf("temperature=%v stream=%v failed: %v", temp, callerStream, err)
			}
			if afterReq, _ := json.Marshal(req); !bytes.Equal(beforeReq, afterReq) {
				t.Fatal("mutated shared req")
			}
			if afterBody, _ := json.Marshal(body); !bytes.Equal(beforeBody, afterBody) {
				t.Fatal("mutated shared body")
			}
			var wire map[string]any
			if err := json.Unmarshal(prepared.Bytes, &wire); err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"temperature", "logprobs", "top_logprobs", "logit_bias", "thinking", "reasoning"} {
				if _, present := wire[field]; present {
					t.Errorf("temp=%v stream=%v: %s leaked as %#v", temp, callerStream, field, wire[field])
				}
			}
		}
	}

	// Reasoning mapping across Chat, Responses, and native Messages inputs:
	// - Any Off spelling -> "low" (never fails, never "none")
	// - minimal/low -> "low", medium/high -> "high", xhigh/max -> "max"
	// - Omitted / On alone -> omitted (uses Savant's default)
	// - Never sends "thinking" or "reasoning" object.
	for _, tc := range []struct {
		fields string
		want   any
	}{
		{"", nil},
		{`"reasoning":{"enabled":true}`, nil},
		{`"reasoning":true`, nil},
		{`"thinking":{"type":"enabled"}`, nil},
		{`"enable_thinking":true`, nil},
		{`"reasoning_effort":"none"`, "low"},
		{`"reasoning_effort":"off"`, "low"},
		{`"reasoning_effort":"disable"`, "low"},
		{`"reasoning_effort":"disabled"`, "low"},
		{`"reasoning":{"enabled":false}`, "low"},
		{`"reasoning":{"enabled":false,"effort":"max"}`, "low"},
		{`"reasoning":{"enabled":false},"reasoning_effort":"max"`, "low"},
		{`"reasoning":false`, "low"},
		{`"reasoning":{"type":"disabled"}`, "low"},
		{`"reasoning":"none"`, "low"},
		{`"thinking":{"type":"disabled"}`, "low"},
		{`"enable_thinking":false`, "low"},
		{`"chat_template_kwargs":{"thinking":false}`, "low"},
		{`"chat_template_kwargs":{"enable_thinking":false}`, "low"},
		{`"reasoning_effort":"minimal"`, "low"},
		{`"reasoning_effort":"low"`, "low"},
		{`"reasoning_effort":"medium"`, "high"},
		{`"reasoning_effort":"high"`, "high"},
		{`"reasoning_effort":"xhigh"`, "max"},
		{`"reasoning_effort":"max"`, "max"},
		{`"reasoning":{"effort":"minimal"}`, "low"},
		{`"reasoning":{"effort":"medium"}`, "high"},
		{`"reasoning":{"effort":"xhigh"}`, "max"},
		{`"output_config":{"effort":"medium"}`, "high"},
		{`"output_config":{"effort":"xhigh"}`, "max"},
	} {
		req, body := parsedChatFields(t, "subquadratic/subq-savant-1.5", tc.fields)
		prepared, err := PrepareChatRequest("subquadratic", "subq-savant-1.5", req, body, []ChatMessage{{Role: "user", Content: "test"}}, ChatPreparationOptions{})
		if err != nil {
			t.Fatalf("%s: unexpected error %v", tc.fields, err)
		}
		var wire map[string]any
		if err := json.Unmarshal(prepared.Bytes, &wire); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(wire["reasoning_effort"], tc.want) {
			t.Errorf("%s: reasoning_effort = %#v, want %#v", tc.fields, wire["reasoning_effort"], tc.want)
		}
		for _, forbidden := range []string{"thinking", "reasoning"} {
			if wire[forbidden] != nil {
				t.Errorf("%s: sent forbidden %s=%#v", tc.fields, forbidden, wire[forbidden])
			}
		}
	}

	// Native Messages disabled -> "low", output_config medium -> "high".
	for _, tc := range []struct {
		thinking     any
		outputConfig any
		want         any
	}{
		{map[string]any{"type": "disabled"}, nil, "low"},
		{map[string]any{"type": "disabled"}, map[string]any{"effort": "max"}, "low"},
		{map[string]any{"type": "adaptive"}, map[string]any{"effort": "medium"}, "high"},
		{map[string]any{"type": "enabled", "budget_tokens": 2048}, nil, nil},
	} {
		body := &qtypes.AnthropicMessagesRequest{NativeContent: true, Thinking: tc.thinking, OutputConfig: tc.outputConfig}
		prepared, err := PrepareChatRequest("subquadratic", "subq-savant-1.5", &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5"}, body, []ChatMessage{{Role: "user", Content: "hi"}}, ChatPreparationOptions{})
		if err != nil {
			t.Fatalf("native %#v: %v", tc, err)
		}
		var wire map[string]any
		if err := json.Unmarshal(prepared.Bytes, &wire); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(wire["reasoning_effort"], tc.want) || wire["thinking"] != nil || wire["reasoning"] != nil {
			t.Errorf("native %#v: wire effort=%#v thinking=%#v reasoning=%#v", tc, wire["reasoning_effort"], wire["thinking"], wire["reasoning"])
		}
	}
}

func TestSubquadraticSavantHidesEncryptedReasoningOnAllAdapters(t *testing.T) {
	assertNoEncrypted := func(t *testing.T, label, raw string) {
		t.Helper()
		for _, secret := range []string{savantCapturedEncrypted, "rt1.1.", "pqJza19f"} {
			if strings.Contains(raw, secret) {
				t.Fatalf("%s leaked encrypted reasoning (%q): %s", label, secret, raw)
			}
		}
	}

	// Run through full multiClient.InvokeStreaming on GCP (for both caller
	// stream=true and stream=false) so the provider slug propagation into
	// translateChatStreamForModel is exercised end to end; on non-GCP builds
	// exercise translateChatStreamForModel directly.
	var native bytes.Buffer
	if approvedProviderHost("api.subq.ai") {
		clients := newBootstrapDirectClients(map[string]string{"subquadratic": "fixture-subq"})
		clients["subquadratic"].httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(savantCapturedStream)),
			}, nil
		})}
		m := &multiClient{direct: clients}
		for _, callerStream := range []bool{true, false} {
			var buf bytes.Buffer
			req := &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5", Stream: callerStream}
			body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "17 * 23?"}}}
			opt := InvokeOptions{
				Provider:      "subquadratic",
				UsageType:     "Credits",
				Model:         "subquadratic/subq-savant-1.5",
				UpstreamModel: "subq-savant-1.5",
				EndpointID:    "subquadratic/subq-savant-1.5@subquadratic/prepaid",
			}
			if err := m.InvokeStreaming(t.Context(), req, body, &buf, opt); err != nil {
				t.Fatalf("InvokeStreaming(stream=%v): %v", callerStream, err)
			}
			assertNoEncrypted(t, "invoke_streaming", buf.String())
			if native.Len() == 0 {
				native = buf
			}
		}
	} else if err := translateChatStreamForModel(strings.NewReader(savantCapturedStream), &native, "subquadratic", standardChatStream, "subq-savant-1.5"); err != nil {
		t.Fatalf("translate Savant stream: %v", err)
	}
	assertNoEncrypted(t, "internal_anthropic_sse", native.String())
	if strings.Contains(native.String(), "thinking_delta") || strings.Contains(native.String(), `"type":"thinking"`) {
		t.Fatalf("internal SSE emitted thinking block for encrypted Savant reasoning: %s", native.String())
	}

	const publicModel = "subquadratic/subq-savant-1.5"

	assertMetering := func(t *testing.T, label string, res adapter.StreamResult) {
		t.Helper()
		if res.Text != "17 × 23 = 391" {
			t.Fatalf("%s text = %q, want %q", label, res.Text, "17 × 23 = 391")
		}
		if len(res.Thinking) != 0 {
			t.Fatalf("%s exposed thinking blocks: %#v", label, res.Thinking)
		}
		if res.Usage == nil || res.Usage.InputTokens != 108 || res.Usage.OutputTokens != 17 || res.Usage.ReasoningTokens != 8 {
			t.Fatalf("%s usage = %#v, want in=108 out=17 reasoning=8", label, res.Usage)
		}
	}

	// 1. Chat streaming
	t.Run("chat_stream", func(t *testing.T) {
		var out bytes.Buffer
		res, err := adapter.TransformStreamCaptureWithOptions(strings.NewReader(native.String()), &out, "chatcmpl_subq", publicModel, true)
		if err != nil {
			t.Fatal(err)
		}
		assertMetering(t, "chat_stream", res)
		assertNoEncrypted(t, "chat_stream", out.String())
		if !strings.Contains(out.String(), "17 × 23 = 391") || !strings.Contains(out.String(), `"reasoning_tokens":8`) ||
			strings.Contains(out.String(), `"reasoning":`) || strings.Contains(out.String(), `"reasoning_content":`) {
			t.Fatalf("chat_stream output wrong: %s", out.String())
		}
	})

	// 2. Chat non-streaming
	t.Run("chat_json", func(t *testing.T) {
		res, err := adapter.CollectAnthropicText(strings.NewReader(native.String()))
		if err != nil {
			t.Fatal(err)
		}
		assertMetering(t, "chat_json", res)
		var out bytes.Buffer
		if err := adapter.WriteChatCompletionResponse(&out, "chatcmpl_subq", publicModel, res.Text, adapter.JoinThinking(res.Thinking), res.ToolCalls, 108, 17, res.Usage, 1798230909, "stop"); err != nil {
			t.Fatal(err)
		}
		assertNoEncrypted(t, "chat_json", out.String())
		var parsed struct {
			Choices []struct {
				Message map[string]any `json:"message"`
			} `json:"choices"`
			Usage struct {
				CompletionTokens int `json:"completion_tokens"`
				Details          struct {
					ReasoningTokens int `json:"reasoning_tokens"`
				} `json:"completion_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Choices) != 1 || parsed.Choices[0].Message["content"] != "17 × 23 = 391" ||
			parsed.Choices[0].Message["reasoning"] != nil || parsed.Choices[0].Message["reasoning_content"] != nil ||
			parsed.Usage.CompletionTokens != 17 || parsed.Usage.Details.ReasoningTokens != 8 {
			t.Fatalf("chat_json parsed = %s", out.String())
		}
	})

	// 3. Messages streaming
	t.Run("messages_stream", func(t *testing.T) {
		var out bytes.Buffer
		res, err := adapter.RelayAnthropicStream(strings.NewReader(native.String()), &out, "msg_subq", publicModel)
		if err != nil {
			t.Fatal(err)
		}
		assertMetering(t, "messages_stream", res)
		assertNoEncrypted(t, "messages_stream", out.String())
		if !strings.Contains(out.String(), "17 × 23 = 391") || strings.Contains(out.String(), "thinking_delta") {
			t.Fatalf("messages_stream output wrong: %s", out.String())
		}
	})

	// 4. Messages non-streaming
	t.Run("messages_json", func(t *testing.T) {
		res, err := adapter.CollectAnthropicText(strings.NewReader(native.String()))
		if err != nil {
			t.Fatal(err)
		}
		assertMetering(t, "messages_json", res)
		var out bytes.Buffer
		if err := adapter.WriteMessagesResponse(&out, "msg_subq", publicModel, res, 108, 17); err != nil {
			t.Fatal(err)
		}
		assertNoEncrypted(t, "messages_json", out.String())
		if !strings.Contains(out.String(), "17 × 23 = 391") || strings.Contains(out.String(), `"type":"thinking"`) {
			t.Fatalf("messages_json output wrong: %s", out.String())
		}
	})

	// 5. Responses streaming
	t.Run("responses_stream", func(t *testing.T) {
		var out bytes.Buffer
		res, err := adapter.TransformResponsesStream(strings.NewReader(native.String()), &out, "resp_subq", publicModel, 108, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		assertMetering(t, "responses_stream", res)
		assertNoEncrypted(t, "responses_stream", out.String())
		if !strings.Contains(out.String(), "17 × 23 = 391") || !strings.Contains(out.String(), `"reasoning_tokens":8`) ||
			strings.Contains(out.String(), "response.reasoning_text") {
			t.Fatalf("responses_stream output wrong: %s", out.String())
		}
	})

	// 6. Responses non-streaming
	t.Run("responses_json", func(t *testing.T) {
		res, err := adapter.CollectAnthropicText(strings.NewReader(native.String()))
		if err != nil {
			t.Fatal(err)
		}
		assertMetering(t, "responses_json", res)
		var out bytes.Buffer
		if err := adapter.WriteResponsesResponse(&out, "resp_subq", publicModel, res.Text, res.ToolCalls, res.FinishReason, 108, 17, res.Usage, 1798230909, nil, nil); err != nil {
			t.Fatal(err)
		}
		assertNoEncrypted(t, "responses_json", out.String())
		if !strings.Contains(out.String(), "17 × 23 = 391") || !strings.Contains(out.String(), `"reasoning_tokens":8`) ||
			strings.Contains(out.String(), `"type":"reasoning"`) {
			t.Fatalf("responses_json output wrong: %s", out.String())
		}
	})

	// Length-capped response spent entirely on reasoning: no encrypted string,
	// reasoning tokens still metered.
	t.Run("length_capped_reasoning_only", func(t *testing.T) {
		spent := strings.Join([]string{
			`data: {"id":"chatcmpl-len","object":"chat.completion.chunk","model":"subq-savant-1.5","choices":[{"index":0,"delta":{"content":null,"reasoning":"` + savantCapturedEncrypted + `"},"finish_reason":"length"}]}`,
			`data: {"id":"chatcmpl-len","object":"chat.completion.chunk","model":"subq-savant-1.5","choices":[],"usage":{"prompt_tokens":126,"completion_tokens":64,"total_tokens":190,"completion_tokens_details":{"reasoning_tokens":64}}}`,
			`data: [DONE]`, "",
		}, "\n\n")
		var buf bytes.Buffer
		if err := translateChatStreamForModel(strings.NewReader(spent), &buf, "subquadratic", standardChatStream, "subq-savant-1.5"); err != nil {
			t.Fatalf("length-capped Savant stream failed: %v", err)
		}
		assertNoEncrypted(t, "length_capped", buf.String())
		res, err := adapter.CollectAnthropicText(strings.NewReader(buf.String()))
		if err != nil {
			t.Fatal(err)
		}
		if res.Text != "" || len(res.Thinking) != 0 || res.FinishReason != "length" ||
			res.Usage == nil || res.Usage.OutputTokens != 64 || res.Usage.ReasoningTokens != 64 {
			t.Fatalf("length_capped result = %#v usage=%#v", res, res.Usage)
		}
	})

	// Non-streaming JSON translator path also drops encrypted reasoning.
	t.Run("completion_json_translator", func(t *testing.T) {
		jsonReply := `{"id":"chatcmpl-j","object":"chat.completion","model":"subq-savant-1.5","choices":[{"index":0,"message":{"role":"assistant","content":"17 × 23 = 391","reasoning":"` + savantCapturedEncrypted + `"},"finish_reason":"stop"}],"usage":{"prompt_tokens":108,"completion_tokens":17,"total_tokens":125,"completion_tokens_details":{"reasoning_tokens":8}}}`
		var buf bytes.Buffer
		if err := translateOpenAICompletionToAnthropic(strings.NewReader(jsonReply), &buf, "subquadratic"); err != nil {
			t.Fatal(err)
		}
		assertNoEncrypted(t, "completion_json", buf.String())
		res, err := adapter.CollectAnthropicText(strings.NewReader(buf.String()))
		if err != nil {
			t.Fatal(err)
		}
		assertMetering(t, "completion_json", res)
	})

	// Stream ending before data: [DONE] fails as incomplete.
	t.Run("truncated_without_done", func(t *testing.T) {
		truncated := strings.TrimSuffix(savantCapturedStream, "data: [DONE]\n\n")
		if err := translateChatStreamForModel(strings.NewReader(truncated), io.Discard, "subquadratic", standardChatStream, "subq-savant-1.5"); err == nil {
			t.Fatal("accepted truncated Savant stream missing [DONE]")
		}
	})
}

func TestSubquadraticSnapDecision(t *testing.T) {
	const (
		publicModel = "subquadratic/subq-snap-1.3"
		nativeModel = "subq-snap-1.3"
	)
	if host, native := decide.ManagedDecision(publicModel); host != "subquadratic" || native != nativeModel {
		t.Fatalf("ManagedDecision(%q) = (%q, %q)", publicModel, host, native)
	}
	if !decide.IsHostedModel(publicModel) {
		t.Fatalf("IsHostedModel(%q) = false", publicModel)
	}

	req := &DecideRequest{
		Model: publicModel,
		State: json.RawMessage(`"The sky is bright blue."`),
		Questions: map[string]decide.Question{
			"red":  {Type: decide.TypeBoolean, Instructions: "Is it red?"},
			"team": {Type: decide.TypeChoice, Instructions: "Which team?", Criteria: json.RawMessage(`{"blue":null,"grey":null}`)},
			"s":    {Type: decide.TypeScore, Instructions: "How bright?", Criteria: json.RawMessage(`["dark","cloudy","bright"]`)},
		},
	}
	opt := InvokeOptions{
		Provider:      "subquadratic",
		Model:         publicModel,
		UpstreamModel: nativeModel,
		EndpointID:    publicModel + "@subquadratic/prepaid",
		UsageType:     "Credits",
	}

	clients := newBootstrapDirectClients(map[string]string{"subquadratic": "fixture-subq"})
	client := clients["subquadratic"]
	m := &multiClient{direct: clients}
	if !approvedProviderHost("api.subq.ai") {
		if client != nil {
			t.Fatal("Subquadratic client compiled outside GCP egress policy")
		}
		if _, err := m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrConfig {
			t.Fatalf("non-GCP Snap decide = %v, want config error", err)
		}
		return
	}
	if client == nil {
		t.Fatal("missing compiled Subquadratic client on GCP")
	}

	// Real captured Snap reply from .facts/captured.md.
	const capturedValid = `{"model":"subq-snap-1.3","answers":{"red":{"type":"noul","noul":0.0000477},"team":{"type":"choice","choice":"blue","probabilities":{"blue":0.99992,"grey":0.00008},"confidence":0.99984},"s":{"type":"score","score":1.99987,"legend":{"0":"dark","1":"cloudy","2":"bright"},"probabilities":{"0":0.00005,"1":0.00003,"2":0.99992},"confidence":0.9998}},"usage":{"input_tokens":139,"output_tokens":0}}`
	reply := capturedValid
	status := http.StatusOK
	location := ""
	calls := 0
	// Deliberately omit CheckRedirect on the test client to prove postDecideJSON
	// itself enforces no-redirects for subquadratic.
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.String() != "https://api.subq.ai/v1/systemone" ||
			r.Header.Get("Authorization") != "Bearer fixture-subq" {
			t.Fatalf("unexpected Snap request: %s %s auth=%q", r.Method, r.URL.String(), r.Header.Get("Authorization"))
		}
		var wire map[string]any
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
			t.Fatalf("decode Snap wire: %v", err)
		}
		if wire["model"] != nativeModel {
			t.Fatalf("wire model = %#v, want %q", wire["model"], nativeModel)
		}
		storeVal, hasStore := wire["store"]
		if !hasStore || storeVal != false {
			t.Fatalf("Snap wire must carry store:false, got present=%v val=%#v", hasStore, storeVal)
		}
		if _, hasImages := wire["images"]; hasImages {
			t.Fatalf("Snap text-only wire carried images: %#v", wire["images"])
		}
		qs, _ := wire["questions"].(map[string]any)
		if qs["red"].(map[string]any)["type"] != "noul" {
			t.Fatalf("boolean question was not mapped to noul: %#v", qs["red"])
		}
		hdr := make(http.Header)
		if location != "" {
			hdr.Set("Location", location)
		}
		return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})}

	// Valid captured reply passes InvokeDecide and decide.Verify.
	resp, err := m.InvokeDecide(t.Context(), req, opt)
	if err != nil || resp.InputTokens != 139 || resp.OutputTokens != 0 || calls != 1 {
		t.Fatalf("valid Snap reply: resp=%#v err=%v calls=%d", resp, err, calls)
	}
	specs, err := decide.Parse(req.Questions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decide.Verify(specs, resp.Answers); err != nil {
		t.Fatalf("Verify captured Snap answers: %v", err)
	}

	// Boundary input_tokens: 1 and 393216 are accepted.
	for _, boundary := range []string{"1", "393216"} {
		reply = strings.Replace(capturedValid, `"input_tokens":139`, `"input_tokens":`+boundary, 1)
		if _, err := m.InvokeDecide(t.Context(), req, opt); err != nil {
			t.Fatalf("valid boundary input_tokens=%s rejected: %v", boundary, err)
		}
	}

	// Bad replies must all fail with DecideErrDecode.
	for name, bad := range map[string]string{
		"wrong model alias":    strings.Replace(capturedValid, `"subq-snap-1.3"`, `"subq-snap-latest"`, 1),
		"public model echoed":  strings.Replace(capturedValid, `"subq-snap-1.3"`, `"subquadratic/subq-snap-1.3"`, 1),
		"missing model":        strings.Replace(capturedValid, `"model":"subq-snap-1.3",`, "", 1),
		"input_tokens zero":    strings.Replace(capturedValid, `"input_tokens":139`, `"input_tokens":0`, 1),
		"input_tokens neg":     strings.Replace(capturedValid, `"input_tokens":139`, `"input_tokens":-1`, 1),
		"input_tokens >393216": strings.Replace(capturedValid, `"input_tokens":139`, `"input_tokens":393217`, 1),
		"input_tokens missing": strings.Replace(capturedValid, `"input_tokens":139,`, "", 1),
		"output_tokens absent": strings.Replace(capturedValid, `,"output_tokens":0`, "", 1),
		"output_tokens null":   strings.Replace(capturedValid, `"output_tokens":0`, `"output_tokens":null`, 1),
		"output_tokens 1":      strings.Replace(capturedValid, `"output_tokens":0`, `"output_tokens":1`, 1),
		"output_tokens neg":    strings.Replace(capturedValid, `"output_tokens":0`, `"output_tokens":-1`, 1),
	} {
		reply = bad
		if _, err := m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrDecode {
			t.Fatalf("bad reply %s: err=%v (class %q), want decode error", name, err, DecideErrorClass(err))
		}
	}

	// Redirects must NOT be followed.
	beforeRedirect := calls
	status, location, reply = http.StatusFound, "https://redirect.example/steal", ""
	if _, err := m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != "http_status_302" || calls != beforeRedirect+1 {
		t.Fatalf("redirect handling: err=%v calls=%d (before=%d)", err, calls, beforeRedirect)
	}
	status, location, reply = http.StatusOK, "", capturedValid

	// Invalid routes make zero upstream calls.
	beforeInvalid := calls
	for name, mutate := range map[string]func(*DecideRequest, *InvokeOptions){
		"unknown model":   func(r *DecideRequest, _ *InvokeOptions) { r.Model = "subquadratic/subq-snap-latest" },
		"savant on snap":  func(r *DecideRequest, _ *InvokeOptions) { r.Model = "subquadratic/subq-savant-1.5" },
		"wrong upstream":  func(_ *DecideRequest, o *InvokeOptions) { o.UpstreamModel = "subq-snap-latest" },
		"empty endpoint":  func(_ *DecideRequest, o *InvokeOptions) { o.EndpointID = "" },
		"wrong endpoint":  func(_ *DecideRequest, o *InvokeOptions) { o.EndpointID = publicModel + "@river/prepaid" },
		"byok usage":      func(_ *DecideRequest, o *InvokeOptions) { o.UsageType = "BYOK" },
		"byok key":        func(_ *DecideRequest, o *InvokeOptions) { o.ProviderAPIKey = "sq_customer" },
		"wrong provider":  func(_ *DecideRequest, o *InvokeOptions) { o.Provider = "near-ai" },
		"images supplied": func(r *DecideRequest, _ *InvokeOptions) { r.Images = []string{"data:image/png;base64,AA=="} },
	} {
		badReq := *req
		badOpt := opt
		mutate(&badReq, &badOpt)
		if _, err := m.InvokeDecide(t.Context(), &badReq, badOpt); DecideErrorClass(err) != DecideErrConfig || calls != beforeInvalid {
			t.Fatalf("invalid Snap route %s: err=%v calls=%d (before=%d)", name, err, calls, beforeInvalid)
		}
	}
}

func TestOtherDecisionProvidersDoNotSendStoreField(t *testing.T) {
	// Verify that adding store:false for SubQ Snap never adds a "store" key to
	// any other System One decision provider's wire request.
	for _, tc := range []struct {
		provider, baseURL, model, upstream, replyModel string
	}{
		{"near-ai", nearCloudAPI, decide.Sage2, decide.Sage2, "levanto-sage-2.1"},
		{"upstage", "https://api.upstage.ai/v1", "upstage/solar-decide", "solar-decide", "solar-decide"},
		{"siliconflow", "https://api.siliconflow.com/v1", "jaredpalmer/kev-4b", "Kev-4B", "Kev-4B"},
		{"typesafe", "https://api.typesafe.ai/v1", "typesafe-ai/jev", "typesafe-ai/jev", "typesafe-ai/jev"},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			req := basetenDecideRequest()
			req.Model = tc.model
			opt := InvokeOptions{
				Provider:      tc.provider,
				Model:         tc.model,
				UpstreamModel: tc.upstream,
				EndpointID:    tc.model + "@" + tc.provider + "/prepaid",
				UsageType:     "Credits",
			}
			valid := strings.Replace(basetenDecisionBody, basetenMammoth, tc.replyModel, 1)
			valid = strings.Replace(valid, `"output_tokens":3`, `"output_tokens":0`, 1)
			client := newOpenAICompatibleAt(tc.provider, tc.baseURL, "fixture-key")
			called := false
			client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				var wire map[string]any
				if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
					t.Fatalf("decode %s wire: %v", tc.provider, err)
				}
				if _, hasStore := wire["store"]; hasStore {
					t.Fatalf("%s unexpectedly sent store=%#v", tc.provider, wire["store"])
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(valid))}, nil
			})}
			if _, err := client.InvokeDecide(t.Context(), req, opt); err != nil || !called {
				t.Fatalf("%s InvokeDecide: called=%v err=%v", tc.provider, called, err)
			}
		})
	}
}
