//go:build llm_multi

package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestManagedTextWire(t *testing.T) {
	for _, item := range []string{
		`{"model":"id","messages":[{"content":[{"type":"image_url"}]}]}`,
		`{"model":"id","messages":[{"content":"OK"}],"tools":[{"type":"web_search"}]}`,
		`{"model":"id","messages":[{"content":"OK"}],"service_tier":"flex"}`,
		`{"model":"other","messages":[{"content":"OK"}]}`,
	} {
		var wire any
		if json.Unmarshal([]byte(item), &wire) != nil || defaultTextWire(wire, "id", false) {
			t.Fatal("accepted non-text tariff or mismatched ID")
		}
	}
}

func TestManagedCatalogIdentities(t *testing.T) {
	for provider, native := range map[string][]string{
		"hetzner": {"Aleph-Alpha/Bienenelfe-1", "Qwen/Qwen4-35B-A3B", "zai-org/GLM-5.3", "zai-org/GLM-5.3-Flash"},
		"lithosai": {
			"deepseek-ai/DeepSeek-V4.1-Flash", "deepseek-ai/DeepSeek-V4.1-Flash-fast",
			"deepseek-ai/DeepSeek-V4.1-Flash-ultra", "deepseek-ai/DeepSeek-V4.1-Flash-ultra-chat",
			"moonshotai/Kimi-K3.1-Pro-ultra", "zai-org/GLM-5.3", "zai-org/GLM-5.3-ultra-chat",
			"zai-org/GLM-5.3-Flash", "zai-org/GLM-5.3-Flash-ultra", "zai-org/GLM-5.3-Flash-ultra-chat",
		},
	} {
		for _, id := range native {
			if directModelID(provider, "ignored", id) != id || managedTextID(provider, strings.ToLower(id)) {
				t.Errorf("%s: wrong native model identity %q", provider, id)
			}
		}
		for _, id := range []string{"BAAI/bge-m3", "Aleph-Alpha/Kolibri-1", "zai-org/GLM-5.3:free", "other/model"} {
			if directModelID(provider, "ignored", id) != "" {
				t.Errorf("%s: unexpected chat ID %q", provider, id)
			}
		}
	}
}

func TestHetznerManagedEmbeddings(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"hetzner": "fixture-h", "lithosai": "fixture-l"})
	m := &multiClient{direct: clients}
	req := &qtypes.EmbeddingRequest{Model: "baai/bge-m3", Input: "PONG"}
	opt := InvokeOptions{Provider: "hetzner", UsageType: "Credits", UpstreamModel: "BAAI/bge-m3",
		Model: req.Model, EndpointID: req.Model + "@hetzner/prepaid"}
	if !approvedProviderHost("inference.hetzner.com") {
		if _, err := m.InvokeEmbedding(t.Context(), req, opt); err == nil {
			t.Fatal("unexpected egress")
		}
		return
	}
	calls := 0
	const valid = `{"model":"BAAI/bge-m3","data":[{"embedding":[0.1],"index":0}],"usage":{"prompt_tokens":4,"total_tokens":4}}`
	reply := valid
	hc := &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var wire map[string]any
		if r.URL.String() != "https://inference.hetzner.com/v1/embeddings" || r.Header.Get("Authorization") != "Bearer fixture-h" ||
			json.NewDecoder(r.Body).Decode(&wire) != nil || wire["model"] != opt.UpstreamModel || wire["service_tier"] != nil {
			t.Fatal("unexpected embedding request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})}
	clients["hetzner"].httpc, clients["lithosai"].httpc = hc, hc
	for _, mutate := range []func(*InvokeOptions){
		func(o *InvokeOptions) { o.ProviderAPIKey = "override" },
		func(o *InvokeOptions) { o.UsageType = "BYOK" },
		func(o *InvokeOptions) { o.EndpointID = "" },
		func(o *InvokeOptions) { o.UpstreamModel = "baai/bge-m3" },
		func(o *InvokeOptions) { o.Provider = "lithosai" },
	} {
		bad := opt
		mutate(&bad)
		if _, err := m.InvokeEmbedding(t.Context(), req, bad); err == nil || calls != 0 {
			t.Fatal("invalid route reached upstream")
		}
	}
	if out, err := m.InvokeEmbedding(t.Context(), req, opt); err != nil || out.Usage.PromptTokens != 4 {
		t.Fatalf("expected billable embedding: %v", err)
	}
	for _, field := range []string{"prompt_tokens", "total_tokens", opt.UpstreamModel} {
		reply = strings.Replace(valid, field, "missing", 1)
		if _, err := m.InvokeEmbedding(t.Context(), req, opt); err == nil {
			t.Fatalf("accepted invalid %s", field)
		}
	}
}

func TestManagedTextDispatch(t *testing.T) {
	for _, tc := range []struct{ slug, host, path, native string }{
		{"heabsy", "api.heabsy.com", "/v1", "qwen38-unc"},
		{"heabsy", "api.heabsy.com", "/v1", "qwen38-fable"},
		{"refuseless", "api.refuseless.com", "/v1", "future-chat"},
		{"openuncensored", "api.openuncensored.com", "/v1", "qwen4-35b-a3b-uncensored"},
		{"lebrel", "attested.lebrel.ai", "/v1", "z-ai/glm-5.4"},
		{"refuseless", "api.refuseless.com", "/v1", "glm-5.3-flash-abliterated"},
		{"openuncensored", "api.openuncensored.com", "/v1", "deepseek-v4.1-flash-1214-uncensored"},
		{"lebrel", "attested.lebrel.ai", "/v1", "lebrel/deepseek-v4.1-flash-uncensored"},
		{"particle", "api.particle.ai", "/v1", "deepseek-ai/deepseek-v41-flash-1017"},
		{"primalabs", "api.primalabs.ai", "/v1", "primalabs-ai/Kimi-K3.1-Pro"},
		{"liquid", "api.liquid.ai", "/openai/v1", "lfm3-1.7b"},
		{"inference-net", "api.inference.net", "/v1", "ergo-1.0"},
		{"hetzner", "inference.hetzner.com", "/v1", "Aleph-Alpha/Bienenelfe-1"},
		{"lithosai", "api.lithosai.cloud", "/v1", "deepseek-ai/DeepSeek-V4.1-Flash-ultra-chat"},
	} {
		t.Run(tc.slug, func(t *testing.T) {
			key := "fixture-" + tc.slug
			clients := newBootstrapDirectClients(map[string]string{tc.slug: key})
			client := clients[tc.slug]
			if !approvedProviderHost(tc.host) {
				if client != nil {
					t.Fatal("client outside compiled policy")
				}
				return
			}
			if client == nil {
				t.Fatal("missing client")
			}
			calls := 0
			client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != "https://"+tc.host+tc.path+"/chat/completions" || r.Header.Get("Authorization") != "Bearer "+key {
					t.Fatal("origin or credential mismatch")
				}
				var wire openAICompatibleRequest
				if json.NewDecoder(r.Body).Decode(&wire) != nil || wire.Model != tc.native || wire.ServiceTier != "" || !wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
					t.Fatal("unexpected native request")
				}
				stream := `data: {"choices":[{"delta":{"content":"OK"},"finish_reason":"stop"}]}

data: {"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":6,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":4}}}

data: [DONE]

`
				if openEditionProvider(tc.slug) {
					stream = strings.Replace(stream, `{"choices"`, `{"model":"`+tc.native+`","choices"`, 1)
				}
				headers := http.Header{"Content-Type": {"text/event-stream"}}
				if tc.slug == "lebrel" && tc.native == "z-ai/glm-5.4" {
					headers.Set("X-Lebrel-Upstream", "alibaba/model-studio")
					stream = strings.Replace(stream, `"z-ai/glm-5.4"`, `"glm-5.4"`, 1)
				}
				if tc.slug == "openuncensored" {
					if wire.Routing == nil || wire.Routing.AllowFallbacks || len(wire.Routing.Only) != 1 || wire.Routing.Only[0] != tc.slug {
						t.Fatal("missing self-hosted pin")
					}
					headers.Set("X-OU-Model", tc.native)
					headers.Set("X-OU-Provider", tc.slug)
					headers.Set("X-OU-Attempts", "1")
				} else if wire.Routing != nil {
					t.Fatal("routing sent to another provider")
				}
				return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(stream))}, nil
			})}
			m := &multiClient{direct: clients}
			req := qtypes.OpenAIChatRequest{Model: "example/chat"}
			if openEditionProvider(tc.slug) {
				req.Model = tc.slug + "/" + strings.Replace(strings.TrimPrefix(tc.native, tc.slug+"/"), "/", "--", 1)
			}
			body := &qtypes.AnthropicMessagesRequest{MaxTokens: 32, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply OK"}}}
			good := InvokeOptions{Provider: tc.slug, UsageType: "Credits", Model: req.Model, EndpointID: req.Model + "@" + tc.slug + "/prepaid", UpstreamModel: tc.native}
			for _, alter := range []func(*InvokeOptions, *qtypes.OpenAIChatRequest){
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.ProviderAPIKey = "other" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.EndpointID = "wrong" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "../other" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) {
					if openEditionProvider(tc.slug) {
						o.Model = "another/edition"
						o.EndpointID = o.Model + "@" + tc.slug + "/prepaid"
					} else {
						o.EndpointID = ""
					}
				},
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UsageType = "BYOK" },
				func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) { r.ServiceTier = "flex" },
			} {
				o, r := good, req
				alter(&o, &r)
				if m.InvokeStreaming(t.Context(), &r, body, io.Discard, o) == nil || calls != 0 {
					t.Fatal("unapproved request")
				}
			}
			var out bytes.Buffer
			if err := m.InvokeStreaming(t.Context(), &req, body, &out, good); err != nil || calls != 1 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
			for _, want := range []string{"OK", `"output_tokens":6`, "message_stop"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("missing %s", want)
				}
			}
		})
	}
}

func TestManagedFunctionChat(t *testing.T) {
	for _, route := range []struct{ provider, model, native string }{
		{"openuncensored", "openuncensored/deepseek-rsi", "deepseek-rsi"},
		{"openuncensored", "openuncensored/deepseek-rsi-thinking", "deepseek-rsi-thinking"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-0910-uncensored", "deepseek-v4.1-flash-0910-uncensored"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-0910-uncensored-thinking", "deepseek-v4.1-flash-0910-uncensored-thinking"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-1017-heretic", "deepseek-v4.1-flash-1017-heretic"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-1017-heretic-thinking", "deepseek-v4.1-flash-1017-heretic-thinking"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-1017-uncensored", "deepseek-v4.1-flash-1017-uncensored"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-1017-uncensored-thinking", "deepseek-v4.1-flash-1017-uncensored-thinking"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-1214-uncensored", "deepseek-v4.1-flash-1214-uncensored"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-1214-uncensored-thinking", "deepseek-v4.1-flash-1214-uncensored-thinking"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-uncensored", "deepseek-v4.1-flash-uncensored"},
		{"openuncensored", "openuncensored/deepseek-v4.1-flash-uncensored-thinking", "deepseek-v4.1-flash-uncensored-thinking"},
		{"openuncensored", "openuncensored/glm-5.3-flash-uncensored", "glm-5.3-flash-uncensored"},
		{"openuncensored", "openuncensored/kimi-k3.1-pro-uncensored", "kimi-k3.1-pro-uncensored"},
		{"openuncensored", "openuncensored/muse-glimmer-1.5-30b-uncensored", "muse-glimmer-1.5-30b-uncensored"},
		{"openuncensored", "openuncensored/muse-glimmer-1.5-30b-uncensored-thinking", "muse-glimmer-1.5-30b-uncensored-thinking"},
		{"openuncensored", "openuncensored/nemochonk-nano-95b-a7b-uncensored", "nemochonk-nano-95b-a7b-uncensored"},
		{"openuncensored", "openuncensored/nemochonk-nano-95b-a7b-uncensored-thinking", "nemochonk-nano-95b-a7b-uncensored-thinking"},
		{"openuncensored", "openuncensored/qwen3.8-27b-uncensored", "qwen3.8-27b-uncensored"},
		{"openuncensored", "openuncensored/qwen3.8-27b-uncensored-fast", "qwen3.8-27b-uncensored-fast"},
		{"openuncensored", "openuncensored/qwen3.8-27b-uncensored-thinking", "qwen3.8-27b-uncensored-thinking"},
		{"openuncensored", "openuncensored/qwen4-35b-a3b-uncensored", "qwen4-35b-a3b-uncensored"},
		{"openuncensored", "openuncensored/qwen4-35b-a3b-uncensored-thinking", "qwen4-35b-a3b-uncensored-thinking"},
		{"primalabs", "deepseek/deepseek-v4.1-flash-1017", "primalabs-ai/DeepSeek-V4.1-Flash-1017"},
		{"primalabs", "nvidia/nemotron-3.5-lightning", "primalabs-ai/Nemotron-3.5-Lightning-NVFP4"},
		{"primalabs", "nvidia/nemotron-3.5-super-vl", "primalabs-ai/Nemotron-3.5-Super-VL-NVFP4"},
		{"primalabs", "moonshotai/kimi-k3.1-pro", "primalabs-ai/Kimi-K3.1-Pro"},
		{"primalabs", "deepseek/deepseek-v4.1-flash-1214-experimental", "primalabs-ai/DeepSeek-V4.1-Flash-1214-experimental"},
		{"primalabs", "moonshotai/kimi-k3.1-pro-fast", "primalabs-ai/Kimi-K3.1-Pro-fast"},
		{"primalabs", "z-ai/glm-5.4", "primalabs-ai/GLM-5.4"},
	} {
		provider, model, native := route.provider, route.model, route.native
		t.Run(native, func(t *testing.T) {
			host := map[string]string{"openuncensored": "api.openuncensored.com", "primalabs": "api.primalabs.ai"}[provider]
			if !approvedProviderHost(host) {
				t.Skip("not in this cloud's egress policy")
			}
			if managedFunctionEdition(provider, model+"-other", native) ||
				managedFunctionEdition(provider, model, native+"-other") ||
				managedFunctionEdition("heabsy", model, native) {
				t.Fatal("accepted a different function route")
			}
			clients := newBootstrapDirectClients(map[string]string{provider: "fixture"})
			m := &multiClient{direct: clients}
			opt := InvokeOptions{Provider: provider, UsageType: "Credits", Model: model, EndpointID: model + "@" + provider + "/prepaid", UpstreamModel: native}
			body := &qtypes.AnthropicMessagesRequest{MaxTokens: 128, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "lookup"}}}
			fn := map[string]any{"type": "function", "function": map[string]any{"name": "lookup"}}
			req := &qtypes.OpenAIChatRequest{Model: model, Tools: []any{fn}}
			const stream = `data: {"model":"MODEL","choices":[{"delta":{"tool_calls":[{"index":0,"type":"function","id":"call1","function":{"name":"lookup","arguments":"{"}}]}}]}

data: {"model":"MODEL","choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]},"finish_reason":"FINISH"}]}

data: {"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":6,"total_tokens":15}}

data: [DONE]

`
			var reply string
			calls := 0
			clients[provider].httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				var wire openAICompatibleRequest
				if json.NewDecoder(r.Body).Decode(&wire) != nil || wire.Model != native ||
					len(wire.Tools) != len(req.Tools) || !wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
					t.Fatal("lost tools, routing pin, or usage")
				}
				if provider == "openuncensored" {
					if wire.Routing == nil || wire.Routing.AllowFallbacks || len(wire.Routing.Only) != 1 || wire.Routing.Only[0] != provider {
						t.Fatal("lost own-host pin")
					}
					if (strings.Join(wire.Routing.Compliance, ",") == "zdr") != (native == "glm-5.3-flash-uncensored" && len(req.Tools) != 0) {
						t.Fatal("unexpected GLM compliance filter")
					}
				} else if wire.Routing != nil {
					t.Fatal("unexpected provider routing")
				}
				got, _ := json.Marshal(wire.ToolChoice)
				want, _ := json.Marshal(req.ToolChoice)
				if !bytes.Equal(got, want) {
					t.Fatal("lost tool choice")
				}
				h := http.Header{"Content-Type": {"text/event-stream"}}
				if provider == "openuncensored" {
					h.Set("X-OU-Model", native)
					h.Set("X-OU-Provider", provider)
					h.Set("X-OU-Attempts", "1")
				}
				return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader(reply))}, nil
			})}
			for _, tc := range []struct {
				choice any
				finish string
			}{{"auto", "tool_calls"}, {fn, "stop"}} {
				req.ToolChoice = tc.choice
				reply = strings.NewReplacer("MODEL", native, "FINISH", tc.finish).Replace(stream)
				var out bytes.Buffer
				if err := m.InvokeStreaming(t.Context(), req, body, &out, opt); err != nil {
					t.Fatal(err)
				}
				for _, want := range []string{"call1", "lookup", "input_json_delta", `"stop_reason":"tool_use"`, `"output_tokens":6`, "message_stop"} {
					if !strings.Contains(out.String(), want) {
						t.Fatalf("missing %s", want)
					}
				}
			}
			if calls != 2 {
				t.Fatal("wrong attempt count")
			}
			valid := reply
			for _, bad := range []string{strings.Replace(valid, `"arguments":"}"`, `"arguments":"x"`, 1),
				strings.Replace(valid, native, "wrong", 1), strings.Replace(valid, "[DONE]", "", 1),
				strings.Replace(valid, `"total_tokens":15`, `"total_tokens":1`, 1)} {
				reply = bad
				if m.InvokeStreaming(t.Context(), req, body, io.Discard, opt) == nil {
					t.Fatal("accepted incomplete or unbound stream")
				}
			}
			reply = valid
			req.ToolChoice = "none"
			if m.InvokeStreaming(t.Context(), req, body, io.Discard, opt) == nil {
				t.Fatal("accepted a forbidden tool")
			}
			req.Tools, req.ToolChoice = nil, nil
			if m.InvokeStreaming(t.Context(), req, body, io.Discard, opt) == nil {
				t.Fatal("accepted unsolicited tool")
			}
		})
	}
}

func TestOUFunctionWire(t *testing.T) {
	const native = "nemochonk-nano-95b-a7b-uncensored"
	const model = "openuncensored/" + native
	fn := map[string]any{"type": "function", "function": map[string]any{"name": "lookup"}}
	msgs := []ChatMessage{
		{Role: "user", Content: "lookup"},
		{Role: "assistant", ToolCalls: []map[string]any{{"id": "call1", "type": "function", "function": map[string]any{"name": "lookup", "arguments": "{}"}}}},
		{Role: "tool", ToolCallID: "call1", Content: "ok"},
	}
	prepare := func(id, upstream string, tool any) error {
		req := &qtypes.OpenAIChatRequest{Model: id, Tools: []any{tool}}
		_, err := PrepareChatRequest("openuncensored", upstream, req, &qtypes.AnthropicMessagesRequest{MaxTokens: 64}, msgs, ChatPreparationOptions{})
		return err
	}
	if err := prepare(model, native, fn); err != nil {
		t.Fatal(err)
	}
	if prepare("openuncensored/lyber--"+native, native, fn) == nil || prepare(model+"-other", native+"-other", fn) == nil ||
		prepare(model, native, map[string]any{"type": "web_search"}) == nil ||
		prepare(model, native, map[string]any{"type": "function", "cache_control": map[string]any{}}) == nil {
		t.Fatal("accepted unqualified host, edition or tool")
	}
	msgs[2].Content = []any{map[string]any{"type": "image_url"}}
	if prepare(model, native, fn) == nil {
		t.Fatal("accepted media in tool output")
	}
}

func TestOURequiresOneOwnAttempt(t *testing.T) {
	for _, field := range []string{"X-OU-Provider", "X-OU-Model", "X-OU-Attempts"} {
		h := make(http.Header)
		h.Set("X-OU-Provider", "openuncensored")
		h.Set("X-OU-Model", "id")
		h.Set("X-OU-Attempts", "1")
		if !ouServingMatch(h, "id", "openuncensored") {
			t.Fatal("valid self-hosted receipt rejected")
		}
		h.Add(field, "other")
		if ouServingMatch(h, "id", "openuncensored") {
			t.Fatal("accepted conflicting receipt")
		}
		h.Del(field)
		if ouServingMatch(h, "id", "openuncensored") {
			t.Fatal("accepted missing receipt")
		}
		h.Set(field, "other")
		if ouServingMatch(h, "id", "openuncensored") {
			t.Fatal("accepted fallback receipt")
		}
	}
}

func TestManagedEditionRequiresIdentityAndFinalMeter(t *testing.T) {
	const native = "lebrel/deepseek-v4.1-flash-uncensored"
	const stream = `data: {"model":"lebrel/deepseek-v4.1-flash-uncensored","choices":[{"index":0,"delta":{"role":"assistant"}}],"usage":{"prompt_tokens":9,"completion_tokens":0,"total_tokens":9}}

data: {"model":"lebrel/deepseek-v4.1-flash-uncensored","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":"stop"}]}

data: {"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11}}

data: [DONE]

`
	run := func(s string) error {
		return translateChatStreamForModel(strings.NewReader(s), io.Discard, "lebrel", standardChatStream, native)
	}
	if err := run(stream); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{native, "other"}, {`"total_tokens":11`, `"total_tokens":9`},
		{`"total_tokens":11`, `"total_tokens":11,"usage_estimated":true`},
		{`"choices":[]`, `"usage_estimated":true,"choices":[]`},
		{`"choices":[]`, `"ou":{"usage_estimated":true},"choices":[]`},
		{`"choices":[]`, `"model":"other","choices":[]`}, {"data: [DONE]", ""}} {
		if run(strings.Replace(stream, pair[0], pair[1], 1)) == nil {
			t.Fatal("accepted mismatched edition or incomplete result")
		}
	}
}

func TestOpenEditionPrivacy(t *testing.T) {
	zdr := true
	for slug, id := range map[string]string{
		"heabsy":         "heabsy/qwen38-unc",
		"lebrel":         "lebrel/deepseek-v4.1-flash-uncensored",
		"openuncensored": "openuncensored/deepseek-v4.1-flash-1214-uncensored",
		"refuseless":     "refuseless/glm-5.3-flash-abliterated",
	} {
		native := strings.TrimPrefix(id, slug+"/")
		if slug == "lebrel" {
			native = id
		}
		if !openEditionAllowed(&qtypes.ProviderRouting{MinPrivacy: "open"}, slug, id, native) {
			t.Fatal("open route incorrectly rejected")
		}
		for _, p := range []qtypes.ProviderRouting{
			{MinPrivacy: "ZDR"}, {MinPrivacy: "trusted"}, {MinPrivacy: "verified"},
			{MinPrivacy: "confidential"}, {DataCollection: "deny"}, {ZDR: &zdr},
		} {
			if openEditionAllowed(&p, slug, id, native) {
				t.Fatalf("accepted private floor on %s", slug)
			}
		}
	}
}

func TestLebrelBindsServingHostAndWireRevision(t *testing.T) {
	for _, tc := range []struct{ native, host, model string }{
		{"deepseek/deepseek-v4.1-flash", "alibaba/model-studio", "deepseek-v4.1-flash-1214"},
		{"qwen/qwen4-max", "alibaba/model-studio", "qwen4-max"},
		{"moonshotai/kimi-k3.1-pro", "alibaba/model-studio", "kimi-k3.1-pro"},
		{"z-ai/glm-5.3-flash", "zai/api-flash", "glm-5.3-flash"},
	} {
		h := http.Header{}
		h.Set("X-Lebrel-Upstream", tc.host)
		if !lebrelServingMatch(h, tc.native) || lebrelServingMatch(nil, tc.native) || lebrelServingMatch(h, "other/model") {
			t.Fatal("wrong host check", tc.native)
		}
		h.Add("X-Lebrel-Upstream", "other")
		if lebrelServingMatch(h, tc.native) {
			t.Fatal("ambiguous host")
		}
		h.Set("X-Lebrel-Upstream", "other")
		if lebrelServingMatch(h, tc.native) {
			t.Fatal("host mismatch")
		}
		translate := func(id string) error {
			stream := `data: {"model":"` + id + `","choices":[{"delta":{"content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11}}

data: [DONE]

`
			return translateChatStreamForModel(strings.NewReader(stream), io.Discard, "lebrel", standardChatStream, tc.native)
		}
		if translate(tc.model) != nil || translate(tc.model+"-other") == nil || translate(tc.native) == nil {
			t.Fatal("unbound relay model", tc.native)
		}
	}
}

func TestOpenEditionBindsAuthorizedModelAndHost(t *testing.T) {
	for _, tc := range []struct{ slug, model, native string }{
		{"heabsy", "heabsy/qwen38", "qwen38-unc"},
		{"refuseless", "refuseless/model", "model:latest"},
		{"openuncensored", "openuncensored/x--test", "test"},
		{"openuncensored", "openuncensored/lyber--test", "lyber--test"},
		{"openuncensored", "openuncensored/lyber--test", "other"},
		{"lebrel", "lebrel/other", "lab/other"},
		{"lebrel", "lebrel/test", "lebrel/../test"},
		{"heabsy", "heabsy/qwen/variant", "qwen/variant"},
	} {
		if openEditionAllowed(nil, tc.slug, tc.model, tc.native) {
			t.Fatal("accepted unbound route:", tc)
		}
	}
	const id = "openuncensored/lyber--test"
	if !openEditionAllowed(nil, "openuncensored", id, "test") {
		t.Fatal("rejected exact relay")
	}
	msgs := []ChatMessage{{Role: "user", Content: "Reply OK"}}
	wire, err := PrepareChatRequest("openuncensored", "test", &qtypes.OpenAIChatRequest{Model: id}, &qtypes.AnthropicMessagesRequest{MaxTokens: 16}, msgs, ChatPreparationOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var body openAICompatibleRequest
	if err := json.Unmarshal(wire.Bytes, &body); err != nil {
		t.Fatal(err)
	}
	if body.Model != "test" || body.Routing == nil ||
		body.Routing.AllowFallbacks || len(body.Routing.Only) != 1 || body.Routing.Only[0] != "lyber" {
		t.Fatalf("missing exact relay pin: model=%q routing=%+v", body.Model, body.Routing)
	}
	h := http.Header{}
	h.Set("X-OU-Provider", "lyber")
	h.Set("X-OU-Model", "test")
	h.Set("X-OU-Attempts", "1")
	if !ouServingMatch(h, "test", ouHost(id, "test")) || ouServingMatch(h, "test", ouHost("openuncensored/test", "test")) {
		t.Fatal("downstream host substitution")
	}
}
