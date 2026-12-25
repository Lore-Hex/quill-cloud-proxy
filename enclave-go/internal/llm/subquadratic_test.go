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
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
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
		wireModel, _ := wire["model"].(string)
		stream := strings.ReplaceAll(savantCapturedStream, `"subq-savant-1.5"`, `"`+wireModel+`"`)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader(stream)),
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
		"req.Model unprefixed savant mismatch": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.Model = "subq-savant-1.4"
		},
		"req.Model unrelated mismatch": func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.Model = "wrong/model"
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
	fetches := 0
	prevImageTransport := imageFetchTransportForTest
	imageFetchTransportForTest = byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		fetches++
		t.Errorf("remote image URL was fetched before Savant refusal: %s", r.URL.String())
		// Return a valid 200 PNG so removing the pre-fetch check fails strictly
		// because the fetch ran, not because the sandbox blocked network access.
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"image/png"}},
			Body:       io.NopCloser(bytes.NewReader(testPNG(t))),
		}, nil
	})
	t.Cleanup(func() { imageFetchTransportForTest = prevImageTransport })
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
			if !ok || status != http.StatusBadRequest || calls != 0 || fetches != 0 {
				t.Fatalf("InvokeStreaming %s: err=%v status=%d ok=%v calls=%d fetches=%d, want 400 and 0 calls/fetches", name, err, status, ok, calls, fetches)
			}
			_, prepErr := PrepareChatRequest("subquadratic", "subq-savant-1.4", req, body, []ChatMessage{{Role: "user", Content: content}}, ChatPreparationOptions{})
			if pStatus, pOK := HTTPStatusFromError(prepErr); !pOK || pStatus != http.StatusBadRequest {
				t.Fatalf("PrepareChatRequest %s: err=%v status=%d ok=%v, want 400", name, prepErr, pStatus, pOK)
			}
		})
	}

	// /v1/messages system block arrays with non-text blocks (image, document,
	// audio, etc.) must be refused with 400 before any image fetch or upstream call.
	for name, systemJSON := range map[string]string{
		"messages_system_image":    `[{"type":"text","text":"Inspect this image."},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}]`,
		"messages_system_document": `[{"type":"text","text":"Read this PDF."},{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}]`,
		"messages_system_audio":    `[{"type":"audio","data":"AA=="}]`,
		"messages_system_tool_use": `[{"type":"tool_use","id":"call_1","name":"lookup","input":{}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			var native adapter.AnthropicNativeRequest
			payload := `{"model":"subquadratic/subq-savant-1.4","max_tokens":128,"system":` + systemJSON + `,"messages":[{"role":"user","content":"What do you see?"}]}`
			if err := json.Unmarshal([]byte(payload), &native); err != nil {
				t.Fatal(err)
			}
			body, err := adapter.MessagesToAnthropic(&native)
			if err != nil {
				t.Fatal(err)
			}
			req := adapter.MessagesToChatShim(&native)
			if req == nil {
				t.Fatal("MessagesToChatShim returned nil")
			}
			err = m.InvokeStreaming(t.Context(), req, body, io.Discard, opt)
			status, ok := HTTPStatusFromError(err)
			if !ok || status != http.StatusBadRequest || calls != 0 || fetches != 0 {
				t.Fatalf("%s InvokeStreaming: err=%v status=%d ok=%v calls=%d fetches=%d, want 400 and 0 calls/fetches", name, err, status, ok, calls, fetches)
			}
			_, prepErr := PrepareChatRequest("subquadratic", "subq-savant-1.4", req, body, []ChatMessage{{Role: "user", Content: "What do you see?"}}, ChatPreparationOptions{})
			if pStatus, pOK := HTTPStatusFromError(prepErr); !pOK || pStatus != http.StatusBadRequest {
				t.Fatalf("%s PrepareChatRequest: err=%v status=%d ok=%v, want 400", name, prepErr, pStatus, pOK)
			}
		})
	}

	// Control: /v1/messages system with text-only block array is allowed.
	t.Run("messages_system_text_blocks_allowed", func(t *testing.T) {
		var native adapter.AnthropicNativeRequest
		payload := `{"model":"subquadratic/subq-savant-1.4","max_tokens":128,"system":[{"type":"text","text":"Be concise."}],"messages":[{"role":"user","content":"Hi"}]}`
		if err := json.Unmarshal([]byte(payload), &native); err != nil {
			t.Fatal(err)
		}
		body, err := adapter.MessagesToAnthropic(&native)
		if err != nil {
			t.Fatal(err)
		}
		req := adapter.MessagesToChatShim(&native)
		if _, err := PrepareChatRequest("subquadratic", "subq-savant-1.4", req, body, []ChatMessage{{Role: "system", Content: "Be concise."}, {Role: "user", Content: "Hi"}}, ChatPreparationOptions{}); err != nil {
			t.Fatalf("text-only /v1/messages system unexpectedly refused: %v", err)
		}
	})

	// End-to-end /v1/responses input_image (both data URI and remote HTTPS URL)
	// must be refused with 400 before any image fetch or upstream call.
	for name, imageURL := range map[string]string{
		"responses_input_image_data_uri": pngURI,
		"responses_input_image_remote":   "https://example.com/invoice.png",
	} {
		t.Run(name, func(t *testing.T) {
			var respReq qtypes.OpenAIResponsesRequest
			payload := `{"model":"subquadratic/subq-savant-1.4","input":[{"role":"user","content":[{"type":"input_text","text":"What is this?"},{"type":"input_image","image_url":` + strconvQuote(imageURL) + `}]}]}`
			if err := json.Unmarshal([]byte(payload), &respReq); err != nil {
				t.Fatal(err)
			}
			chatReq, err := adapter.ResponsesToChat(&respReq)
			if err != nil {
				t.Fatal(err)
			}
			body, err := adapter.ToAnthropic(chatReq, chatReq.Model)
			if err != nil {
				t.Fatal(err)
			}
			err = m.InvokeStreaming(t.Context(), chatReq, body, io.Discard, opt)
			status, ok := HTTPStatusFromError(err)
			if !ok || status != http.StatusBadRequest || calls != 0 || fetches != 0 {
				t.Fatalf("%s InvokeStreaming: err=%v status=%d ok=%v calls=%d fetches=%d, want 400 and 0 calls/fetches", name, err, status, ok, calls, fetches)
			}
		})
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestSubquadraticSerializedWireGuard(t *testing.T) {
	// Exercise reachable inputs that pass validateSubquadraticChatRequest and
	// rely on the serialized-body check in chat_preparation.go:197-202.
	t.Run("wireModel_override_refused", func(t *testing.T) {
		req := &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5"}
		body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}
		_, err := PrepareChatRequest("subquadratic", "subq-savant-1.5", req, body, []ChatMessage{{Role: "user", Content: "hi"}}, ChatPreparationOptions{wireModel: "subq-savant-latest"})
		if status, ok := HTTPStatusFromError(err); !ok || status != http.StatusBadRequest {
			t.Fatalf("wireModel override: err=%v (status=%d ok=%v), want 400", err, status, ok)
		}
	})

	t.Run("untranslated_wire_block_refused", func(t *testing.T) {
		req := &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5"}
		body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}
		for _, block := range []map[string]any{
			{"type": "input_text", "text": "hi"},
			{"type": "tool_use", "id": "call_1", "name": "lookup", "input": map[string]any{}},
		} {
			_, err := PrepareChatRequest("subquadratic", "subq-savant-1.5", req, body, []ChatMessage{{Role: "user", Content: []any{block}}}, ChatPreparationOptions{})
			if status, ok := HTTPStatusFromError(err); !ok || status != http.StatusBadRequest {
				t.Fatalf("untranslated wire block %v: err=%v (status=%d ok=%v), want 400", block["type"], err, status, ok)
			}
		}
	})

	t.Run("provider_history_only_empties_wire_messages", func(t *testing.T) {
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
			t.Fatal("empty messages payload reached SubQ upstream")
			return nil, nil
		})}
		m := &multiClient{direct: clients}
		historyOnly := []any{map[string]any{"type": "thinking", "thinking": "prior"}}
		req := &qtypes.OpenAIChatRequest{
			Model:    "subquadratic/subq-savant-1.5",
			Messages: []qtypes.OpenAIChatMessage{{Role: "assistant", Content: historyOnly}},
		}
		body := &qtypes.AnthropicMessagesRequest{
			Messages: []qtypes.AnthropicMessage{{Role: "assistant", Content: historyOnly}},
		}
		opt := InvokeOptions{
			Provider:      "subquadratic",
			UsageType:     "Credits",
			Model:         "subquadratic/subq-savant-1.5",
			UpstreamModel: "subq-savant-1.5",
			EndpointID:    "subquadratic/subq-savant-1.5@subquadratic/prepaid",
		}
		err := m.InvokeStreaming(t.Context(), req, body, io.Discard, opt)
		if status, ok := HTTPStatusFromError(err); !ok || status != http.StatusBadRequest || calls != 0 {
			t.Fatalf("history-only empty wire messages: err=%v status=%d ok=%v calls=%d, want 400 and 0 calls", err, status, ok, calls)
		}
	})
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

	// Tool-call turn carrying delta.reasoning: encrypted reasoning must never
	// appear on any streaming or non-streaming adapter, while tool calls and
	// reasoning tokens are preserved.
	t.Run("tool_call_turn_with_encrypted_reasoning", func(t *testing.T) {
		toolStream := strings.Join([]string{
			`data: {"id":"chatcmpl-tc","object":"chat.completion.chunk","created":1798230909,"model":"subq-savant-1.5","choices":[{"index":0,"delta":{"role":"assistant","content":null,"reasoning":null},"finish_reason":null}]}`,
			`data: {"id":"chatcmpl-tc","object":"chat.completion.chunk","created":1798230909,"model":"subq-savant-1.5","choices":[{"index":0,"delta":{"content":null,"reasoning":"` + savantCapturedEncrypted + `","tool_calls":[{"index":0,"id":"call_sq1","type":"function","function":{"name":"lookup","arguments":"{\"q\":\"alpha\"}"}}]},"finish_reason":"tool_calls"}]}`,
			`data: {"id":"chatcmpl-tc","object":"chat.completion.chunk","created":1798230909,"model":"subq-savant-1.5","choices":[],"usage":{"prompt_tokens":95,"completion_tokens":29,"total_tokens":124,"prompt_tokens_details":{"cached_tokens":15},"completion_tokens_details":{"reasoning_tokens":14}}}`,
			`data: [DONE]`, "",
		}, "\n\n")

		var toolNative bytes.Buffer
		if approvedProviderHost("api.subq.ai") {
			clients := newBootstrapDirectClients(map[string]string{"subquadratic": "fixture-subq"})
			clients["subquadratic"].httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"text/event-stream"}},
					Body:       io.NopCloser(strings.NewReader(toolStream)),
				}, nil
			})}
			m := &multiClient{direct: clients}
			for _, callerStream := range []bool{true, false} {
				var buf bytes.Buffer
				req := &qtypes.OpenAIChatRequest{Model: publicModel, Stream: callerStream}
				body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "look up alpha"}}}
				opt := InvokeOptions{
					Provider:      "subquadratic",
					UsageType:     "Credits",
					Model:         publicModel,
					UpstreamModel: "subq-savant-1.5",
					EndpointID:    publicModel + "@subquadratic/prepaid",
				}
				if err := m.InvokeStreaming(t.Context(), req, body, &buf, opt); err != nil {
					t.Fatalf("tool InvokeStreaming(stream=%v): %v", callerStream, err)
				}
				assertNoEncrypted(t, "tool_invoke_streaming", buf.String())
				if toolNative.Len() == 0 {
					toolNative = buf
				}
			}
		} else if err := translateChatStreamForModel(strings.NewReader(toolStream), &toolNative, "subquadratic", standardChatStream, "subq-savant-1.5"); err != nil {
			t.Fatalf("translate Savant tool stream: %v", err)
		}
		assertNoEncrypted(t, "tool_internal_sse", toolNative.String())
		if strings.Contains(toolNative.String(), "thinking_delta") || strings.Contains(toolNative.String(), `"type":"thinking"`) {
			t.Fatalf("tool internal SSE emitted thinking block: %s", toolNative.String())
		}

		checkToolRes := func(t *testing.T, label string, res adapter.StreamResult) {
			t.Helper()
			if len(res.Thinking) != 0 || len(res.ToolCalls) != 1 || res.ToolCalls[0].Name != "lookup" || res.ToolCalls[0].ID != "call_sq1" {
				t.Fatalf("%s result wrong: %#v", label, res)
			}
			if res.Usage == nil || res.Usage.InputTokens != 95 || res.Usage.OutputTokens != 29 || res.Usage.ReasoningTokens != 14 || res.Usage.CacheReadInputTokens != 15 {
				t.Fatalf("%s usage wrong: %#v", label, res.Usage)
			}
		}

		var chatStreamOut bytes.Buffer
		res, err := adapter.TransformStreamCaptureWithOptions(strings.NewReader(toolNative.String()), &chatStreamOut, "chatcmpl_sqtc", publicModel, true)
		if err != nil {
			t.Fatal(err)
		}
		checkToolRes(t, "tool_chat_stream", res)
		assertNoEncrypted(t, "tool_chat_stream", chatStreamOut.String())
		if !strings.Contains(chatStreamOut.String(), `"name":"lookup"`) || !strings.Contains(chatStreamOut.String(), `"reasoning_tokens":14`) ||
			strings.Contains(chatStreamOut.String(), `"reasoning":`) || strings.Contains(chatStreamOut.String(), `"reasoning_content":`) {
			t.Fatalf("tool_chat_stream wrong: %s", chatStreamOut.String())
		}

		collected, err := adapter.CollectAnthropicText(strings.NewReader(toolNative.String()))
		if err != nil {
			t.Fatal(err)
		}
		checkToolRes(t, "tool_collected", collected)

		var chatJSONOut bytes.Buffer
		if err := adapter.WriteChatCompletionResponse(&chatJSONOut, "chatcmpl_sqtc", publicModel, collected.Text, adapter.JoinThinking(collected.Thinking), collected.ToolCalls, 95, 29, collected.Usage, 1798230909, collected.FinishReason); err != nil {
			t.Fatal(err)
		}
		assertNoEncrypted(t, "tool_chat_json", chatJSONOut.String())
		if !strings.Contains(chatJSONOut.String(), `"name":"lookup"`) || strings.Contains(chatJSONOut.String(), `"reasoning":`) || strings.Contains(chatJSONOut.String(), `"reasoning_content":`) {
			t.Fatalf("tool_chat_json wrong: %s", chatJSONOut.String())
		}

		var msgStreamOut bytes.Buffer
		res, err = adapter.RelayAnthropicStream(strings.NewReader(toolNative.String()), &msgStreamOut, "msg_sqtc", publicModel)
		if err != nil {
			t.Fatal(err)
		}
		checkToolRes(t, "tool_messages_stream", res)
		assertNoEncrypted(t, "tool_messages_stream", msgStreamOut.String())
		if !strings.Contains(msgStreamOut.String(), `"name":"lookup"`) || strings.Contains(msgStreamOut.String(), "thinking_delta") {
			t.Fatalf("tool_messages_stream wrong: %s", msgStreamOut.String())
		}

		var msgJSONOut bytes.Buffer
		if err := adapter.WriteMessagesResponse(&msgJSONOut, "msg_sqtc", publicModel, collected, 95, 29); err != nil {
			t.Fatal(err)
		}
		assertNoEncrypted(t, "tool_messages_json", msgJSONOut.String())
		if !strings.Contains(msgJSONOut.String(), `"name":"lookup"`) || strings.Contains(msgJSONOut.String(), `"type":"thinking"`) {
			t.Fatalf("tool_messages_json wrong: %s", msgJSONOut.String())
		}

		var respStreamOut bytes.Buffer
		res, err = adapter.TransformResponsesStream(strings.NewReader(toolNative.String()), &respStreamOut, "resp_sqtc", publicModel, 95, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		checkToolRes(t, "tool_responses_stream", res)
		assertNoEncrypted(t, "tool_responses_stream", respStreamOut.String())
		if !strings.Contains(respStreamOut.String(), `"name":"lookup"`) || !strings.Contains(respStreamOut.String(), `"reasoning_tokens":14`) || strings.Contains(respStreamOut.String(), "response.reasoning_text") {
			t.Fatalf("tool_responses_stream wrong: %s", respStreamOut.String())
		}

		var respJSONOut bytes.Buffer
		if err := adapter.WriteResponsesResponse(&respJSONOut, "resp_sqtc", publicModel, collected.Text, collected.ToolCalls, collected.FinishReason, 95, 29, collected.Usage, 1798230909, nil, nil); err != nil {
			t.Fatal(err)
		}
		assertNoEncrypted(t, "tool_responses_json", respJSONOut.String())
		if !strings.Contains(respJSONOut.String(), `"name":"lookup"`) || !strings.Contains(respJSONOut.String(), `"reasoning_tokens":14`) || strings.Contains(respJSONOut.String(), `"type":"reasoning"`) {
			t.Fatalf("tool_responses_json wrong: %s", respJSONOut.String())
		}
	})

	// Non-streaming JSON completion helper has no native model identity for
	// Savant and fails closed without leaking encrypted reasoning.
	t.Run("completion_json_translator_fails_closed", func(t *testing.T) {
		jsonReply := `{"id":"chatcmpl-j","object":"chat.completion","model":"subq-savant-1.5","choices":[{"index":0,"message":{"role":"assistant","content":"17 × 23 = 391","reasoning":"` + savantCapturedEncrypted + `"},"finish_reason":"stop"}],"usage":{"prompt_tokens":108,"completion_tokens":17,"total_tokens":125,"completion_tokens_details":{"reasoning_tokens":8}}}`
		var buf bytes.Buffer
		if err := translateOpenAICompletionToAnthropic(strings.NewReader(jsonReply), &buf, "subquadratic"); err == nil {
			t.Fatal("expected completion JSON helper without native model identity to fail closed for subquadratic")
		}
		assertNoEncrypted(t, "completion_json_fail_closed", buf.String())
	})

	// Stream ending before data: [DONE] fails as incomplete.
	t.Run("truncated_without_done", func(t *testing.T) {
		truncated := strings.TrimSuffix(savantCapturedStream, "data: [DONE]\n\n")
		if err := translateChatStreamForModel(strings.NewReader(truncated), io.Discard, "subquadratic", standardChatStream, "subq-savant-1.5"); err == nil {
			t.Fatal("accepted truncated Savant stream missing [DONE]")
		}
	})
}

func TestSubquadraticSavantStreamMeteringAndModelIdentity(t *testing.T) {
	const model = "subquadratic/subq-savant-1.5"
	const native = "subq-savant-1.5"
	const roleChunk = `data: {"id":"chatcmpl-x","object":"chat.completion.chunk","created":1798230909,"model":"` + native + `","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null,"logprobs":null}]}` + "\n\n"
	const contentChunk = `data: {"id":"chatcmpl-x","object":"chat.completion.chunk","created":1798230909,"model":"` + native + `","choices":[{"index":0,"delta":{"content":"17 × 23 = 391","reasoning":"` + savantCapturedEncrypted + `"},"finish_reason":"stop","logprobs":null}]}` + "\n\n"
	const noFinishChunk = `data: {"id":"chatcmpl-x","object":"chat.completion.chunk","created":1798230909,"model":"` + native + `","choices":[{"index":0,"delta":{"content":"17 × 23 = 391","reasoning":"` + savantCapturedEncrypted + `"},"finish_reason":null,"logprobs":null}]}` + "\n\n"
	const lengthChunk = `data: {"id":"chatcmpl-x","object":"chat.completion.chunk","created":1798230909,"model":"` + native + `","choices":[{"index":0,"delta":{"content":null,"reasoning":"` + savantCapturedEncrypted + `"},"finish_reason":"length"}]}` + "\n\n"
	const toolChunk = `data: {"id":"chatcmpl-x","object":"chat.completion.chunk","created":1798230909,"model":"` + native + `","choices":[{"index":0,"delta":{"content":null,"reasoning":"` + savantCapturedEncrypted + `","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}` + "\n\n"
	const usageChunk = `data: {"id":"chatcmpl-x","object":"chat.completion.chunk","created":1798230909,"model":"` + native + `","choices":[],"usage":{"prompt_tokens":108,"completion_tokens":17,"total_tokens":125,"prompt_tokens_details":{"cached_tokens":20},"completion_tokens_details":{"reasoning_tokens":8}}}` + "\n\n"
	const done = "data: [DONE]\n\n"

	clients := newBootstrapDirectClients(map[string]string{"subquadratic": "fixture-subq"})
	client := clients["subquadratic"]
	if !approvedProviderHost("api.subq.ai") {
		if client != nil {
			t.Fatal("Subquadratic client compiled outside GCP egress policy")
		}
		return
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
		Provider:      "subquadratic",
		UsageType:     "Credits",
		Model:         model,
		UpstreamModel: native,
		EndpointID:    model + "@subquadratic/prepaid",
	}
	body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "17 * 23?"}}}

	for _, tc := range []struct {
		name      string
		data      string
		wantOK    bool
		noContent bool
	}{
		{name: "valid_metered_cached", data: roleChunk + contentChunk + usageChunk + done, wantOK: true},
		{name: "truncated_before_done", data: roleChunk + contentChunk + usageChunk},
		{name: "missing_finish_reason", data: roleChunk + noFinishChunk + usageChunk + done},
		{name: "missing_usage_text_turn", data: roleChunk + contentChunk + done},
		{name: "missing_usage_length_reasoning_only", data: roleChunk + lengthChunk + done},
		{name: "missing_usage_tool_call_only", data: roleChunk + toolChunk + done},
		{name: "zero_prompt_tokens", data: roleChunk + contentChunk + strings.Replace(usageChunk, `"prompt_tokens":108,"completion_tokens":17,"total_tokens":125`, `"prompt_tokens":0,"completion_tokens":17,"total_tokens":17`, 1) + done},
		{name: "negative_prompt_tokens", data: roleChunk + contentChunk + strings.Replace(usageChunk, `"prompt_tokens":108,"completion_tokens":17,"total_tokens":125`, `"prompt_tokens":-1,"completion_tokens":17,"total_tokens":16`, 1) + done},
		{name: "zero_completion_tokens", data: roleChunk + contentChunk + strings.Replace(usageChunk, `"prompt_tokens":108,"completion_tokens":17,"total_tokens":125`, `"prompt_tokens":108,"completion_tokens":0,"total_tokens":108`, 1) + done},
		{name: "negative_completion_tokens", data: roleChunk + contentChunk + strings.Replace(usageChunk, `"prompt_tokens":108,"completion_tokens":17,"total_tokens":125`, `"prompt_tokens":108,"completion_tokens":-5,"total_tokens":103`, 1) + done},
		{name: "total_not_sum", data: roleChunk + contentChunk + strings.Replace(usageChunk, `"total_tokens":125`, `"total_tokens":126`, 1) + done},
		{name: "cached_above_prompt", data: roleChunk + contentChunk + strings.Replace(usageChunk, `"cached_tokens":20`, `"cached_tokens":109`, 1) + done},
		{name: "cached_above_prompt_and_bad_total", data: roleChunk + contentChunk + `data: {"id":"chatcmpl-x","object":"chat.completion.chunk","model":"` + native + `","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":10,"total_tokens":999,"prompt_tokens_details":{"cached_tokens":500}}}` + "\n\n" + done},
		{name: "wrong_model_on_content", data: strings.Replace(contentChunk, native, "subq-savant-1.4", 1) + usageChunk + done, noContent: true},
		{name: "alias_model_on_usage", data: roleChunk + contentChunk + strings.Replace(usageChunk, native, "subq-savant-latest", 1) + done},
		{name: "missing_model_on_content", data: strings.Replace(contentChunk, `"model":"`+native+`",`, "", 1) + usageChunk + done, noContent: true},
		{name: "missing_model_on_usage", data: roleChunk + contentChunk + strings.Replace(usageChunk, `"model":"`+native+`",`, "", 1) + done},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, callerStream := range []bool{true, false} {
				calls, stream = 0, tc.data
				var out bytes.Buffer
				err := m.InvokeStreaming(t.Context(), &qtypes.OpenAIChatRequest{Model: model, Stream: callerStream}, body, &out, opt)
				if calls != 1 || (err == nil) != tc.wantOK || strings.Contains(out.String(), "message_stop") != tc.wantOK {
					t.Fatalf("stream=%v: calls=%d err=%v out=%s", callerStream, calls, err, out.String())
				}
				if strings.Contains(out.String(), "rt1.") || strings.Contains(out.String(), "pqJza19f") {
					t.Fatalf("stream=%v: leaked encrypted reasoning in %s", callerStream, out.String())
				}
				if tc.wantOK {
					for _, want := range []string{"17 × 23 = 391", `"input_tokens":108`, `"output_tokens":17`, `"cache_read_input_tokens":20`, `"reasoning_tokens":8`} {
						if !strings.Contains(out.String(), want) {
							t.Fatalf("stream=%v: missing %s in %s", callerStream, want, out.String())
						}
					}
					continue
				}
				if status, ok := HTTPStatusFromError(err); !ok || status != http.StatusBadGateway {
					t.Fatalf("stream=%v: err=%v (status=%d ok=%v), want 502", callerStream, err, status, ok)
				}
				if tc.noContent && strings.Contains(out.String(), "17 × 23 = 391") {
					t.Fatalf("stream=%v: forwarded content without valid model identity: %s", callerStream, out.String())
				}
			}
		})
	}

	// Direct translator rejects missing or unlisted Savant native model IDs.
	for _, badNative := range []string{"", "subq-savant-latest", "subq-snap-1.3"} {
		if err := translateChatStreamForModel(strings.NewReader(savantCapturedStream), io.Discard, "subquadratic", standardChatStream, badNative); err == nil {
			t.Fatalf("translateChatStreamForModel accepted bad Savant native id %q", badNative)
		}
	}
}

func TestSubquadraticSavantErrorsNeverLeakEncryptedReasoning(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"subquadratic": "fixture-subq"})
	client := clients["subquadratic"]
	if !approvedProviderHost("api.subq.ai") {
		if client != nil {
			t.Fatal("Subquadratic client compiled outside GCP egress policy")
		}
		return
	}
	m := &multiClient{direct: clients}
	var respStatus int
	var respBody string
	var respContentType string
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: respStatus,
			Header:     http.Header{"Content-Type": {respContentType}, "X-Request-Id": {"req_sq_123"}},
			Body:       io.NopCloser(strings.NewReader(respBody)),
		}, nil
	})}
	opt := InvokeOptions{
		Provider:      "subquadratic",
		UsageType:     "Credits",
		Model:         "subquadratic/subq-savant-1.5",
		UpstreamModel: "subq-savant-1.5",
		EndpointID:    "subquadratic/subq-savant-1.5@subquadratic/prepaid",
	}
	body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}

	assertClean := func(t *testing.T, label string, err error, wantStatus int, wantType, wantMsg string, wantCode, wantParam any, forbidden ...string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected error", label)
		}
		// Check both direct error and post-WithCredentialRedaction error (matching provider_stream.go).
		_, redact := upstreamerror.WithCredentialRedaction(t.Context(), "fixture-subq")
		for _, variant := range []struct {
			name string
			err  error
		}{
			{"direct", err},
			{"redacted", redact(err)},
		} {
			d := upstreamerror.Parse(variant.err)
			if d.Status != wantStatus {
				t.Fatalf("%s (%s): status = %d, want %d (err=%v)", label, variant.name, d.Status, wantStatus, variant.err)
			}
			if d.Type != wantType {
				t.Fatalf("%s (%s): type = %q, want %q", label, variant.name, d.Type, wantType)
			}
			if d.Message != wantMsg {
				t.Fatalf("%s (%s): message = %q, want %q", label, variant.name, d.Message, wantMsg)
			}
			if wantCode != nil && d.Code != wantCode {
				t.Fatalf("%s (%s): code = %#v, want %#v", label, variant.name, d.Code, wantCode)
			}
			if wantParam != nil && d.Param != wantParam {
				t.Fatalf("%s (%s): param = %#v, want %#v", label, variant.name, d.Param, wantParam)
			}
			if d.Raw != "" {
				t.Fatalf("%s (%s): raw payload was not dropped: %q", label, variant.name, d.Raw)
			}
			for _, secret := range append([]string{savantCapturedEncrypted, "rt1.", "pqJza19f"}, forbidden...) {
				for _, surface := range []string{variant.err.Error(), d.Message, d.Type, d.Raw} {
					if strings.Contains(strings.ToLower(surface), strings.ToLower(secret)) {
						t.Fatalf("%s (%s): leaked %q into %q", label, variant.name, secret, surface)
					}
				}
			}
		}
	}

	for _, tc := range []struct {
		name        string
		status      int
		contentType string
		payload     string
		wantStatus  int
		wantType    string
		wantMsg     string
		wantCode    any
		wantParam   any
		forbidden   []string
	}{
		{
			name:        "sse_error_chunk_with_delta_reasoning",
			status:      http.StatusOK,
			contentType: "text/event-stream",
			payload:     `data: {"id":"chatcmpl-x","model":"subq-savant-1.5","choices":[{"index":0,"delta":{"content":"","reasoning":"` + savantCapturedEncrypted + `"},"error":{"message":"backend error","type":"server_error"}}]}` + "\n\n",
			wantStatus:  http.StatusBadGateway,
			wantType:    "server_error",
			wantMsg:     "backend error",
			forbidden:   []string{"chatcmpl-x", "choices"},
		},
		{
			name:        "truncated_sse_error_line_with_reasoning",
			status:      http.StatusOK,
			contentType: "text/event-stream",
			payload:     `data: {"error":{"message":"cut"},"choices":[{"index":0,"delta":{"reasoning":"` + savantCapturedEncrypted + `"` + "\n\n",
			wantStatus:  http.StatusBadGateway,
			wantType:    "provider_error",
			wantMsg:     "Subquadratic stream failed",
			forbidden:   []string{"cut", "choices"},
		},
		{
			name:        "http_400_with_rt1_in_message",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			payload:     `{"error":{"message":"invalid reasoning token ` + savantCapturedEncrypted + `","type":"invalid_request_error","code":"invalid_value","param":"messages"}}`,
			wantStatus:  http.StatusBadRequest,
			wantType:    "invalid_request_error",
			wantMsg:     "Subquadratic request failed",
			wantCode:    "invalid_value",
			wantParam:   "messages",
		},
		{
			name:        "http_400_with_escaped_rt1_in_message",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			payload:     `{"error":{"message":"bad \u0072t1.1.pqJza19f token","type":"invalid_request_error"}}`,
			wantStatus:  http.StatusBadRequest,
			wantType:    "invalid_request_error",
			wantMsg:     "Subquadratic request failed",
		},
		{
			name:        "http_400_clean_message_with_extra_raw_reasoning",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			payload:     `{"error":{"message":"Context length exceeded","type":"invalid_request_error","code":"context_length_exceeded","param":"messages"},"debug_reasoning":"` + savantCapturedEncrypted + `"}`,
			wantStatus:  http.StatusBadRequest,
			wantType:    "invalid_request_error",
			wantMsg:     "Context length exceeded",
			wantCode:    "context_length_exceeded",
			wantParam:   "messages",
			forbidden:   []string{"debug_reasoning"},
		},
		{
			name:        "http_400_clean_refusal_drops_raw",
			status:      http.StatusBadRequest,
			contentType: "application/json",
			payload:     `{"error":{"message":"max_tokens must be at least 1","type":"invalid_request_error","code":"validation_error","param":"max_tokens"}}`,
			wantStatus:  http.StatusBadRequest,
			wantType:    "invalid_request_error",
			wantMsg:     "max_tokens must be at least 1",
			wantCode:    "validation_error",
			wantParam:   "max_tokens",
		},
		{
			name:        "http_502_plain_text_with_rt1",
			status:      http.StatusBadGateway,
			contentType: "text/plain",
			payload:     "upstream failed with " + savantCapturedEncrypted,
			wantStatus:  http.StatusBadGateway,
			wantType:    "provider_error",
			wantMsg:     "Subquadratic request failed",
			forbidden:   []string{"upstream failed"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, callerStream := range []bool{true, false} {
				respStatus, respContentType, respBody = tc.status, tc.contentType, tc.payload
				var out bytes.Buffer
				err := m.InvokeStreaming(t.Context(), &qtypes.OpenAIChatRequest{Model: opt.Model, Stream: callerStream}, body, &out, opt)
				assertClean(t, tc.name, err, tc.wantStatus, tc.wantType, tc.wantMsg, tc.wantCode, tc.wantParam, tc.forbidden...)
				if strings.Contains(out.String(), "rt1.") || strings.Contains(out.String(), "pqJza19f") {
					t.Fatalf("%s (stream=%v): leaked encrypted reasoning into stream output: %s", tc.name, callerStream, out.String())
				}
			}
		})
	}

	// FundingExhausted classification still recognizes a SubQ HTTP 402.
	t.Run("http_402_preserves_funding_classification", func(t *testing.T) {
		respStatus = http.StatusPaymentRequired
		respContentType = "application/json"
		respBody = `{"error":{"message":"Out of credits","type":"billing_error","code":"insufficient_credits"}}`
		err := m.InvokeStreaming(t.Context(), &qtypes.OpenAIChatRequest{Model: opt.Model}, body, io.Discard, opt)
		if !upstreamerror.FundingExhausted(err) || upstreamerror.Parse(err).Raw != "" {
			t.Fatalf("402 funding classification failed: err=%v funding=%v raw=%q", err, upstreamerror.FundingExhausted(err), upstreamerror.Parse(err).Raw)
		}
	})
}

func TestRiverAndSubquadraticWrongProviderNeverFallsThrough(t *testing.T) {
	// Full llm.New client configured with other providers' keys as well as
	// River and Subquadratic. Any attempt to dispatch a subquadratic/* chat
	// model, Savant native id, or @river/prepaid / @subquadratic/prepaid
	// endpoint with a wrong or empty option.Provider must fail with zero calls.
	full := New(&qtypes.BootstrapData{
		OpenAIAPIKey:    "oa-key",
		AnthropicAPIKey: "ant-key",
		TogetherAPIKey:  "tog-key",
		ProviderAPIKeys: map[string]string{
			"river":        "rv-key",
			"subquadratic": "sq-key",
		},
	})
	m, ok := full.(*multiClient)
	if !ok {
		t.Fatalf("llm.New returned %T, want *multiClient", full)
	}
	var calls int
	failTransport := byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		t.Errorf("wrong-provider route reached upstream %s %s", r.Method, r.URL.String())
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader("data: [DONE]\n\n")),
		}, nil
	})
	failClient := &http.Client{Transport: failTransport}
	m.openai.httpc = failClient
	m.anthropic.httpc = failClient
	m.together.httpc = failClient
	if c := m.direct["river"]; c != nil {
		c.httpc = failClient
	}
	if c := m.direct["subquadratic"]; c != nil {
		c.httpc = failClient
	}

	body := &qtypes.AnthropicMessagesRequest{
		MaxTokens: 64,
		Messages:  []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
	}

	cases := []struct {
		name string
		req  *qtypes.OpenAIChatRequest
		opt  InvokeOptions
	}{
		{
			name: "savant_with_openai_provider",
			req:  &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5"},
			opt: InvokeOptions{
				Provider:      "openai",
				UsageType:     "Credits",
				Model:         "subquadratic/subq-savant-1.5",
				UpstreamModel: "subq-savant-1.5",
				EndpointID:    "subquadratic/subq-savant-1.5@subquadratic/prepaid",
			},
		},
		{
			name: "savant_with_empty_provider_no_anthropic_fallthrough",
			req:  &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5"},
			opt: InvokeOptions{
				Provider:      "",
				UsageType:     "Credits",
				Model:         "subquadratic/subq-savant-1.5",
				UpstreamModel: "subq-savant-1.5",
				EndpointID:    "subquadratic/subq-savant-1.5@subquadratic/prepaid",
			},
		},
		{
			name: "savant_model_with_openai_provider_and_openai_endpoint",
			req:  &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.4"},
			opt: InvokeOptions{
				Provider:      "openai",
				UsageType:     "Credits",
				Model:         "subquadratic/subq-savant-1.4",
				UpstreamModel: "subq-savant-1.4",
				EndpointID:    "subquadratic/subq-savant-1.4@openai/prepaid",
			},
		},
		{
			name: "savant_req_model_only_with_empty_provider",
			req:  &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-savant-1.5"},
			opt:  InvokeOptions{Provider: ""},
		},
		{
			name: "savant_native_id_in_upstream_with_openai",
			req:  &qtypes.OpenAIChatRequest{Model: "gpt-4o"},
			opt: InvokeOptions{
				Provider:      "openai",
				UsageType:     "Credits",
				Model:         "gpt-4o",
				UpstreamModel: "subq-savant-1.5",
				EndpointID:    "gpt-4o@openai/prepaid",
			},
		},
		{
			name: "savant_native_id_in_req_model_with_empty_provider",
			req:  &qtypes.OpenAIChatRequest{Model: "subq-savant-1.4"},
			opt:  InvokeOptions{Provider: ""},
		},
		{
			name: "subquadratic_snap_model_on_chat_with_openai",
			req:  &qtypes.OpenAIChatRequest{Model: "subquadratic/subq-snap-1.3"},
			opt: InvokeOptions{
				Provider:      "openai",
				UsageType:     "Credits",
				Model:         "subquadratic/subq-snap-1.3",
				UpstreamModel: "subq-snap-1.3",
			},
		},
		{
			name: "subquadratic_endpoint_with_unrelated_model_and_together",
			req:  &qtypes.OpenAIChatRequest{Model: "gpt-4o"},
			opt: InvokeOptions{
				Provider:      "together",
				UsageType:     "Credits",
				Model:         "gpt-4o",
				UpstreamModel: "gpt-4o",
				EndpointID:    "gpt-4o@subquadratic/prepaid",
			},
		},
		{
			name: "river_endpoint_with_openai_provider",
			req:  &qtypes.OpenAIChatRequest{Model: "z-ai/glm-5.3"},
			opt: InvokeOptions{
				Provider:      "openai",
				UsageType:     "Credits",
				Model:         "z-ai/glm-5.3",
				UpstreamModel: "GLM-5.3",
				EndpointID:    "z-ai/glm-5.3@river/prepaid",
			},
		},
		{
			name: "river_endpoint_with_empty_provider_no_anthropic_fallthrough",
			req:  &qtypes.OpenAIChatRequest{Model: "z-ai/glm-5.3"},
			opt: InvokeOptions{
				Provider:      "",
				UsageType:     "Credits",
				Model:         "z-ai/glm-5.3",
				UpstreamModel: "GLM-5.3",
				EndpointID:    "z-ai/glm-5.3@river/prepaid",
			},
		},
		{
			name: "river_endpoint_with_subquadratic_provider",
			req:  &qtypes.OpenAIChatRequest{Model: "z-ai/glm-5.3"},
			opt: InvokeOptions{
				Provider:      "subquadratic",
				UsageType:     "Credits",
				Model:         "z-ai/glm-5.3",
				UpstreamModel: "GLM-5.3",
				EndpointID:    "z-ai/glm-5.3@river/prepaid",
			},
		},
		{
			name: "river_req_model_mismatch",
			req:  &qtypes.OpenAIChatRequest{Model: "wrong/model"},
			opt: InvokeOptions{
				Provider:      "river",
				UsageType:     "Credits",
				Model:         "z-ai/glm-5.3",
				UpstreamModel: "GLM-5.3",
				EndpointID:    "z-ai/glm-5.3@river/prepaid",
			},
		},
		{
			name: "savant_unprefixed_req_model_mismatch",
			req:  &qtypes.OpenAIChatRequest{Model: "subq-savant-1.4"},
			opt: InvokeOptions{
				Provider:      "subquadratic",
				UsageType:     "Credits",
				Model:         "subquadratic/subq-savant-1.5",
				UpstreamModel: "subq-savant-1.5",
				EndpointID:    "subquadratic/subq-savant-1.5@subquadratic/prepaid",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := calls
			err := full.InvokeStreaming(t.Context(), tc.req, body, io.Discard, tc.opt)
			if err == nil || calls != before {
				t.Fatalf("%s: err=%v calls=%d (before=%d), want error and 0 upstream calls", tc.name, err, calls, before)
			}
		})
	}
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

func TestOtherDecisionProvidersExactWireBytes(t *testing.T) {
	// Verify byte-for-byte wire equality for every other decision provider that
	// uses invokeSystemOne (Cloudflare included), so any added or changed field
	// (such as leaking "store") fails immediately.
	const cfBase = "https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/v1"
	for _, tc := range []struct {
		name       string
		provider   string
		baseURL    string
		model      string
		upstream   string
		wireModel  string
		images     []string
		reply      string
		respHeader http.Header
	}{
		{
			name:      "cloudflare-workers-ai",
			provider:  cfDecisionHost,
			baseURL:   cfBase,
			model:     "cloudflare/clef-2",
			upstream:  "@cf/cloudflare/clef-2",
			wireModel: "clef-2",
			reply:     `{"success":true,"errors":[],"result":` + strings.NewReplacer(basetenMammoth, "clef-2", `"output_tokens":3`, `"output_tokens":0`).Replace(basetenDecisionBody) + `}`,
		},
		{
			name:      "near-ai",
			provider:  "near-ai",
			baseURL:   nearCloudAPI,
			model:     decide.Sage2,
			upstream:  decide.Sage2,
			wireModel: decide.Sage2,
			reply:     strings.NewReplacer(basetenMammoth, "levanto-sage-2.1", `"output_tokens":3`, `"output_tokens":0`).Replace(basetenDecisionBody),
		},
		{
			name:      "fireworks",
			provider:  "fireworks",
			baseURL:   fireworksBase,
			model:     fireworksRune,
			upstream:  "accounts/fireworks/models/rune",
			wireModel: "accounts/fireworks/models/rune",
			reply:     strings.NewReplacer(basetenMammoth, "accounts/fireworks/models/rune", `"output_tokens":3`, `"cached_input_tokens":0,"output_tokens":0`).Replace(basetenDecisionBody),
		},
		{
			name:      "deepinfra",
			provider:  "deepinfra",
			baseURL:   "https://api.deepinfra.com/v1/openai",
			model:     "nace-ai/drex-max",
			upstream:  "nace-ai/drex-max",
			wireModel: "nace-ai/drex-max",
			reply:     strings.Replace(basetenDecisionBody, basetenMammoth, "nace-ai/drex-max", 1),
		},
		{
			name:      "upstage",
			provider:  "upstage",
			baseURL:   "https://api.upstage.ai/v1",
			model:     "upstage/solar-decide",
			upstream:  "solar-decide",
			wireModel: "solar-decide",
			reply:     strings.NewReplacer(basetenMammoth, "solar-decide", `"output_tokens":3`, `"output_tokens":0`).Replace(basetenDecisionBody),
		},
		{
			name:      "siliconflow",
			provider:  "siliconflow",
			baseURL:   "https://api.siliconflow.com/v1",
			model:     "jaredpalmer/kev-4b",
			upstream:  "Kev-4B",
			wireModel: "Kev-4B",
			reply:     strings.NewReplacer(basetenMammoth, "Kev-4B", `"output_tokens":3`, `"output_tokens":0`).Replace(basetenDecisionBody),
		},
		{
			name:      "typesafe",
			provider:  "typesafe",
			baseURL:   "https://api.typesafe.ai/v1",
			model:     "typesafe-ai/jev",
			upstream:  "typesafe-ai/jev",
			wireModel: "typesafe-ai/jev",
			reply:     strings.Replace(basetenDecisionBody, basetenMammoth, "typesafe-ai/jev", 1),
		},
		{
			name:       "system1models",
			provider:   "system1models",
			baseURL:    "https://api.system1models.example/v1",
			model:      "system1models/s1-global",
			upstream:   "system1models/s1-global",
			wireModel:  "system1models/s1-global",
			reply:      strings.NewReplacer(`"model":"`+basetenMammoth+`"`, `"model":"system1models/s1-global","tier":"global"`, `"output_tokens":3`, `"output_tokens":0,"decisions":1`).Replace(basetenDecisionBody),
			respHeader: http.Header{"S1-Region": {"global"}},
		},
		{
			name:       "system1models-eu",
			provider:   "system1models-eu",
			baseURL:    "https://api.system1models.example/v1",
			model:      "system1models-eu/s1-eu",
			upstream:   "system1models-eu/s1-eu",
			wireModel:  "system1models-eu/s1-eu",
			reply:      strings.NewReplacer(`"model":"`+basetenMammoth+`"`, `"model":"system1models-eu/s1-eu","tier":"eu"`, `"output_tokens":3`, `"output_tokens":0,"decisions":1`).Replace(basetenDecisionBody),
			respHeader: http.Header{"S1-Region": {"eu"}},
		},
		{
			name:      "regolo",
			provider:  "regolo",
			baseURL:   "https://api.regolo.ai/v1",
			model:     "cloudflare/clef-flash",
			upstream:  "clef-flash",
			wireModel: "clef-flash",
			reply:     strings.NewReplacer(basetenMammoth, "clef-flash", `"output_tokens":3`, `"output_tokens":0`).Replace(basetenDecisionBody),
		},
		{
			name:      "baseten_text",
			provider:  "baseten",
			baseURL:   "https://inference.baseten.co/v1",
			model:     basetenMammoth,
			upstream:  basetenMammoth,
			wireModel: basetenMammoth,
			reply:     basetenDecisionBody,
		},
		{
			name:      "baseten_images",
			provider:  "baseten",
			baseURL:   "https://inference.baseten.co/v1",
			model:     basetenMammoth,
			upstream:  basetenMammoth,
			wireModel: basetenMammoth,
			images:    []string{"data:image/png;base64,AA=="},
			reply:     basetenDecisionBody,
		},
		{
			name:      "azure",
			provider:  "azure",
			baseURL:   "https://azure.example/providers/microsoft/v1",
			model:     "microsoft/microsoft-decision-1",
			upstream:  "tr-decision-1",
			wireModel: "tr-decision-1",
			reply:     strings.Replace(basetenDecisionBody, basetenMammoth, "microsoft-decision-1", 1),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := basetenDecideRequest()
			req.Model = tc.model
			req.Images = tc.images
			opt := InvokeOptions{
				Provider:      tc.provider,
				Model:         tc.model,
				UpstreamModel: tc.upstream,
				EndpointID:    tc.model + "@" + tc.provider + "/prepaid",
				UsageType:     "Credits",
			}
			wantQuestions := make(map[string]decide.Question, len(req.Questions))
			for name, q := range req.Questions {
				if q.Type == decide.TypeBoolean {
					q.Type = typeSafeBoolean
				}
				wantQuestions[name] = q
			}
			wantWire, err := json.Marshal(struct {
				Model     string                     `json:"model"`
				State     json.RawMessage            `json:"state"`
				Questions map[string]decide.Question `json:"questions"`
				Images    []string                   `json:"images,omitempty"`
			}{
				Model:     tc.wireModel,
				State:     req.State,
				Questions: wantQuestions,
				Images:    req.Images,
			})
			if err != nil {
				t.Fatal(err)
			}

			client := newOpenAICompatibleAt(tc.provider, tc.baseURL, "fixture-key")
			var gotWire []byte
			called := false
			client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				called = true
				var readErr error
				gotWire, readErr = io.ReadAll(r.Body)
				if readErr != nil {
					t.Fatalf("read %s wire: %v", tc.name, readErr)
				}
				hdr := make(http.Header)
				for k, v := range tc.respHeader {
					hdr[k] = append([]string(nil), v...)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: hdr, Body: io.NopCloser(strings.NewReader(tc.reply))}, nil
			})}
			if _, err := client.InvokeDecide(t.Context(), req, opt); err != nil || !called {
				t.Fatalf("%s InvokeDecide: called=%v err=%v", tc.name, called, err)
			}
			if !bytes.Equal(gotWire, wantWire) {
				t.Fatalf("%s wire bytes changed:\ngot:  %s\nwant: %s", tc.name, gotWire, wantWire)
			}
		})
	}
}
