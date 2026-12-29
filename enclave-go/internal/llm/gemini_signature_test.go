//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const studioModel = "google/gemini-3.8-flash"

// AI Studio's stream for two parallel calls: both have index 0, only the first
// is signed, and the finish reason is "stop".
func studioCallStream(turn int) string {
	return fmt.Sprintf(`data: {"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"extra_content":{"google":{"thought_signature":"SIG+/%[1]d=="}},"function":{"arguments":"{\"to\":\"Bob\"}","name":"message_agent"},"id":"function-call-%[1]d1","index":0,"type":"function"}]}}]}

data: {"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"function":{"arguments":"{\"to\":\"Ann\"}","name":"message_agent"},"id":"function-call-%[1]d2","index":0,"type":"function"}]}}]}

data: {"choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":7,"total_tokens":16}}

data: [DONE]

`, turn)
}

type studioWire struct {
	Messages []struct {
		Role       string
		ToolCallID string `json:"tool_call_id"`
		ToolCalls  []struct {
			ID           string
			Function     struct{ Name, Arguments string }
			ExtraContent *struct {
				Google struct {
					ThoughtSignature string `json:"thought_signature"`
				}
			} `json:"extra_content"`
		} `json:"tool_calls"`
	}
}

// fakeStudio answers as AI Studio does: 400 unless the first call of every
// assistant message has a signature that Google issued, or the stand-in.
func fakeStudio(t *testing.T, sent *[]studioWire) *openAICompatibleClient {
	t.Helper()
	c := newOpenAICompatible("google-ai-studio", "fixture")
	c.httpc = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var wire studioWire
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
			t.Error(err)
		}
		*sent = append(*sent, wire)
		status, body := 200, studioCallStream(len(*sent))
		for _, message := range wire.Messages {
			for i, call := range message.ToolCalls {
				if call.ExtraContent == nil {
					if i == 0 {
						status, body = 400, `[{"error":{"code":400,"message":"Function call is missing a thought_signature in functionCall parts."}}]`
					}
				} else if s := call.ExtraContent.Google.ThoughtSignature; !strings.HasPrefix(s, "SIG+/") && s != geminiSkipSignature {
					status, body = 400, `[{"error":{"code":400,"message":"Thought signature is not valid"}}]`
				}
			}
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	return c
}

func invokeChat(t *testing.T, m *multiClient, messages []qtypes.OpenAIChatMessage, model string, option InvokeOptions) (adapter.StreamResult, error) {
	t.Helper()
	req := &qtypes.OpenAIChatRequest{Model: model, Stream: true, Messages: messages}
	body, err := adapter.ToAnthropic(req, model)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal([]any{req, body})
	var native, client bytes.Buffer
	invokeErr := m.InvokeStreaming(t.Context(), req, body, &native, option)
	if after, _ := json.Marshal([]any{req, body}); !bytes.Equal(before, after) {
		t.Fatal("the caller's request was changed")
	}
	if invokeErr != nil {
		return adapter.StreamResult{}, invokeErr
	}
	result, err := adapter.TransformStreamCapture(&native, &client, "req", model)
	if err != nil {
		t.Fatal(err)
	}
	return result, nil
}

// answered appends the assistant's calls and their results, with the IDs as the
// client keeps them.
func answered(messages []qtypes.OpenAIChatMessage, calls []qtypes.ToolCall, keep func(string) string) []qtypes.OpenAIChatMessage {
	turn := qtypes.OpenAIChatMessage{Role: "assistant"}
	results := []qtypes.OpenAIChatMessage{}
	for _, call := range calls {
		id := keep(call.ID)
		turn.ToolCalls = append(turn.ToolCalls, qtypes.OpenAIToolCall{ID: id, Type: "function",
			Function: qtypes.OpenAIToolFunction{Name: call.Name, Arguments: call.Arguments}})
		results = append(results, qtypes.OpenAIChatMessage{Role: "tool", ToolCallID: id, Content: "sent"})
	}
	return append(append(slices.Clone(messages), turn), results...)
}

func sameID(id string) string { return id }

// Three turns against a server that enforces Google's rule. Before the fix the
// second turn failed with "missing a thought_signature", and the two calls of a
// turn reached the client as one with both arguments joined.
func TestAIStudioToolConversationKeepsSignatures(t *testing.T) {
	option := InvokeOptions{Provider: "google-ai-studio", UpstreamModel: "gemini-3.8-flash"}
	for name, keep := range map[string]func(string) string{
		"client returns IDs": sameID,
		"client renames IDs": func(id string) string { return "own_" + shortToolHash(id, 4) },
	} {
		t.Run(name, func(t *testing.T) {
			var sent []studioWire
			m := &multiClient{googleAIStudio: fakeStudio(t, &sent)}
			messages := []qtypes.OpenAIChatMessage{{Role: "user", Content: "Tell Bob and Ann."}}
			for turn := 1; turn <= 3; turn++ {
				result, err := invokeChat(t, m, messages, studioModel, option)
				if err != nil {
					t.Fatalf("turn %d: %v", turn, err)
				}
				if len(result.ToolCalls) != 2 || result.ToolCalls[0].Arguments != `{"to":"Bob"}` ||
					result.ToolCalls[1].Arguments != `{"to":"Ann"}` || result.FinishReason != "tool_calls" {
					t.Fatalf("turn %d: calls %+v, finish %q", turn, result.ToolCalls, result.FinishReason)
				}
				messages = answered(messages, result.ToolCalls, keep)
			}
			seen, turn := map[string]bool{}, 0
			last := sent[len(sent)-1].Messages
			for i, message := range last {
				if len(message.ToolCalls) == 0 {
					continue
				}
				turn++
				signature := geminiSkipSignature
				ids := []string{message.ToolCalls[0].ID, message.ToolCalls[1].ID}
				if name == "client returns IDs" {
					signature = fmt.Sprintf("SIG+/%d==", turn)
					if want := []string{fmt.Sprintf("function-call-%d1", turn), fmt.Sprintf("function-call-%d2", turn)}; !slices.Equal(ids, want) {
						t.Fatalf("IDs %v, want Google's own %v", ids, want)
					}
				}
				if got := message.ToolCalls[0].ExtraContent.Google.ThoughtSignature; got != signature {
					t.Fatalf("turn %d signature %q, want %q", turn, got, signature)
				}
				if message.ToolCalls[1].ExtraContent != nil {
					t.Fatalf("turn %d: a signature on the call that had none", turn)
				}
				if results := []string{last[i+1].ToolCallID, last[i+2].ToolCallID}; !slices.Equal(results, ids) {
					t.Fatalf("results %v do not match calls %v", results, ids)
				}
				for _, id := range ids {
					if seen[id] || strings.Contains(id, ":") {
						t.Fatalf("ID %q is repeated or still signed", id)
					}
					seen[id] = true
				}
			}
			if turn != 2 {
				t.Fatalf("last request had %d assistant turns, want 2", turn)
			}
		})
	}
}

// A signature goes only to the host that issued it. The other host, and a call
// from another model, get the stand-in.
func TestGeminiSignatureGoesOnlyToItsHost(t *testing.T) {
	const vertexID, studioID = "call_1" + geminiSignatureDelimiter + "VERTEX", "function-call-1" + geminiStudioSignatureDelimiter + "STUDIO"
	for _, tc := range []struct{ id, vertex, studio, old string }{
		{vertexID, "VERTEX", geminiSkipSignature, ""},
		{studioID, geminiSkipSignature, "STUDIO", "STUDIO"},
		{"call_abc", geminiSkipSignature, geminiSkipSignature, ""},
	} {
		req := &qtypes.OpenAIChatRequest{Messages: answered(
			[]qtypes.OpenAIChatMessage{{Role: "user", Content: "go"}},
			[]qtypes.ToolCall{{ID: tc.id, Name: "a", Arguments: "{}"}, {ID: "call_2", Name: "b", Arguments: "{}"}}, sameID)}
		payload, err := vertexGeminiPayload(t.Context(), req, nil, "gemini-3.8-flash")
		if err != nil {
			t.Fatal(err)
		}
		parts := payload["contents"].([]map[string]any)[1]["parts"].([]map[string]any)
		if parts[0]["thoughtSignature"] != tc.vertex {
			t.Errorf("Vertex got %v for %q, want %q", parts[0]["thoughtSignature"], tc.id, tc.vertex)
		}
		if got, ok := parts[1]["thoughtSignature"]; ok {
			t.Errorf("Vertex got %v for a parallel call that Google never signs", got)
		}
		for model, want := range map[string]string{
			"gemini-3.8-flash": tc.studio, "gemini-flash-latest": tc.studio, "gemini-2.5-flash": tc.old, "gemma-4-31b-it": tc.old,
		} {
			for _, provider := range []string{"google-ai-studio", "gemini"} { // "gemini" is AI Studio with a customer's key.
				req.Model = "google/" + model
				body, err := adapter.ToAnthropic(req, req.Model)
				if err != nil {
					t.Fatal(err)
				}
				messages, err := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
				if err != nil {
					t.Fatal(err)
				}
				prepared, err := PrepareChatRequest(provider, model, req, body, messages, ChatPreparationOptions{})
				if err != nil {
					t.Fatal(err)
				}
				var wire studioWire
				if err := json.Unmarshal(prepared.Bytes, &wire); err != nil {
					t.Fatal(err)
				}
				got := ""
				if extra := wire.Messages[1].ToolCalls[0].ExtraContent; extra != nil {
					got = extra.Google.ThoughtSignature
				}
				if got != want || wire.Messages[1].ToolCalls[1].ExtraContent != nil {
					t.Errorf("%s %s got %q for %q, want %q", provider, model, got, tc.id, want)
				}
			}
		}
	}
}

// A conversation that started on Gemini can continue on any other model.
func TestSignedToolIDsArePlainForOtherModels(t *testing.T) {
	signed := func(delimiter, value string) string { return "call_1" + delimiter + strings.Repeat(value, 200) }
	first, second, studio := signed(geminiSignatureDelimiter, "A+/="), signed(geminiSignatureDelimiter, "B+/="), signed(geminiStudioSignatureDelimiter, "C+/=")
	messages := []qtypes.OpenAIChatMessage{{Role: "user", Content: "go"}}
	for _, id := range []string{first, second, studio, "call_own"} {
		messages = answered(messages, []qtypes.ToolCall{{ID: id, Name: "a", Arguments: "{}"}}, sameID)
	}
	nativeContent := []qtypes.OpenAIChatMessage{{Role: "user", Content: "go"}}
	for _, id := range []string{first, second, studio, "call_own"} {
		nativeContent = append(nativeContent,
			qtypes.OpenAIChatMessage{Role: "assistant", Content: []any{map[string]any{"type": "tool_use", "id": id, "name": "a", "input": map[string]any{}}}},
			qtypes.OpenAIChatMessage{Role: "user", Content: []any{map[string]any{"type": "tool_result", "tool_use_id": id, "content": "sent"}}})
	}
	pattern := regexp.MustCompile(`"(?:id|tool_call_id|tool_use_id|call_id)":"([^"]*)"`)
	accepted := regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	for _, tc := range []struct{ name, provider, model, upstream string }{
		{"openai chat", "openai", "openai/gpt-4o-mini", "gpt-4o-mini"},
		{"deepseek", "deepseek", "deepseek/deepseek-chat", "deepseek-chat"},
		{"anthropic", "anthropic", "anthropic/claude-haiku-4.5", "claude-haiku-4-5"},
		{"claude on vertex", "google-vertex", "anthropic/claude-haiku-4.5", "claude-haiku-4-5"},
	} {
		for _, shape := range []string{"chat", "messages", "strict chat"} {
			if shape == "strict chat" && tc.provider != "openai" && tc.provider != "anthropic" {
				continue
			}
			t.Run(tc.name+" "+shape, func(t *testing.T) {
				var wire string
				httpc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if strings.Contains(r.URL.Host, "metadata") {
						return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"access_token":"fixture","expires_in":3600}`))}, nil
					}
					raw, err := io.ReadAll(r.Body)
					wire = string(raw)
					return &http.Response{StatusCode: 418, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("enough"))}, err
				})}
				compatible := newOpenAICompatible(tc.provider, "fixture")
				compatible.httpc = httpc
				m := &multiClient{openai: compatible, deepseek: compatible,
					anthropic:    &anthropicClient{provider: "anthropic", url: "https://anthropic.invalid", apiKey: "fixture", httpc: httpc},
					googleVertex: &vertexGeminiClient{auth: &gcpClient{projectID: "p", region: "global", httpc: httpc}}}
				req := &qtypes.OpenAIChatRequest{Model: tc.model, Stream: true, Messages: messages}
				var body *qtypes.AnthropicMessagesRequest
				var err error
				if shape == "messages" {
					req.Messages = nativeContent
					body = &qtypes.AnthropicMessagesRequest{NativeContent: true, MaxTokens: 10}
					for _, message := range nativeContent {
						body.Messages = append(body.Messages, qtypes.AnthropicMessage{Role: message.Role, Content: message.Content})
					}
				} else if body, err = adapter.ToAnthropic(req, tc.model); err != nil {
					t.Fatal(err)
				}
				before, _ := json.Marshal([]any{req, body})
				var client Client = m
				if shape == "strict chat" { // The post-quantum route picks the provider's adapter itself.
					client = pqClient{tc.provider, func(provider string) Client {
						if provider == "anthropic" {
							return m.anthropic
						}
						return compatible
					}}
				}
				_ = client.InvokeStreaming(t.Context(), req, body, io.Discard, InvokeOptions{Provider: tc.provider, UpstreamModel: tc.upstream, UsageType: "Credits"})
				if after, _ := json.Marshal([]any{req, body}); !bytes.Equal(before, after) {
					t.Fatal("the caller's request was changed")
				}
				var ids []string
				for _, match := range pattern.FindAllStringSubmatch(wire, -1) {
					ids = append(ids, match[1])
				}
				if len(ids) != 8 {
					t.Fatalf("found %d IDs, want 8: %s", len(ids), wire)
				}
				distinct := map[string]bool{}
				for i := 0; i < len(ids); i += 2 {
					if ids[i] != ids[i+1] || !accepted.MatchString(ids[i]) || distinct[ids[i]] {
						t.Fatalf("call %q, result %q: unpaired, repeated or not accepted", ids[i], ids[i+1])
					}
					distinct[ids[i]] = true
				}
				if ids[6] != "call_own" {
					t.Fatalf("an unsigned ID changed to %q", ids[6])
				}
			})
		}
	}
}

// AI Studio's native API, which serves the image models, signs for AI Studio.
func TestNativeAIStudioUsesItsOwnSignatures(t *testing.T) {
	var sent map[string]any
	m := &multiClient{aiStudioNative: &aiStudioGeminiClient{apiKey: "fixture", baseURL: googleAIStudioNativeBaseURL,
		httpc: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			err := json.NewDecoder(r.Body).Decode(&sent)
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
				geminiCallEvent(`"thoughtSignature":"c2ln","functionCall":{"name":"a","args":{}}`) + geminiToolFinish))}, err
		})}}}
	for id, want := range map[string]string{
		"x" + geminiStudioSignatureDelimiter + "STUDIO": "STUDIO",
		"x" + geminiSignatureDelimiter + "VERTEX":       geminiSkipSignature,
	} {
		messages := answered([]qtypes.OpenAIChatMessage{{Role: "user", Content: "go"}}, []qtypes.ToolCall{{ID: id, Name: "a", Arguments: "{}"}}, sameID)
		result, err := invokeChat(t, m, messages, "google/gemini-3.1-flash-image", InvokeOptions{Provider: "google-ai-studio", UpstreamModel: "gemini-3.1-flash-image"})
		if err != nil {
			t.Fatal(err)
		}
		part := sent["contents"].([]any)[1].(map[string]any)["parts"].([]any)[0].(map[string]any)
		if part["thoughtSignature"] != want {
			t.Errorf("sent %v for %q, want %q", part["thoughtSignature"], id, want)
		}
		if len(result.ToolCalls) != 1 || result.ToolCalls[0].ID != "call_1"+geminiStudioSignatureDelimiter+"c2ln" {
			t.Errorf("calls %+v do not name AI Studio", result.ToolCalls)
		}
	}
}

// A Messages client expects each block to end before the next one starts.
func TestStudioParallelCallsAreSeparateBlocks(t *testing.T) {
	var native bytes.Buffer
	if err := translateChatStreamForModel(strings.NewReader(studioCallStream(1)), &native, "google-ai-studio", standardChatStream, "m"); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(native.String(), "\n") {
		var event struct {
			Type  string
			Index int
		}
		if data, ok := strings.CutPrefix(line, "data: "); ok && json.Unmarshal([]byte(data), &event) == nil && strings.HasPrefix(event.Type, "content_block_") {
			got = append(got, fmt.Sprintf("%s %d", strings.TrimPrefix(event.Type, "content_block_"), event.Index))
		}
	}
	if want := []string{"start 0", "delta 0", "stop 0", "start 1", "delta 1", "stop 1"}; !slices.Equal(got, want) {
		t.Fatalf("blocks %v, want %v", got, want)
	}
}

// Gemini 2.5 signs nothing. Its calls must not repeat an ID in the next turn.
func TestVertexUnsignedCallsDifferBetweenTurns(t *testing.T) {
	seen := map[string]bool{}
	ids := regexp.MustCompile(`"id":"(call_[^"]*)"`)
	for _, turn := range []string{"response-1", "response-2"} {
		var native bytes.Buffer
		stream := `data: {"responseId":"` + turn + `","candidates":[{"content":{"parts":[{"functionCall":{"name":"f","args":{}}},{"functionCall":{"name":"f","args":{}}}]},"finishReason":"STOP"}]}` + "\n\n"
		if err := translateGeminiStreamToAnthropic(strings.NewReader(stream), &native); err != nil {
			t.Fatal(err)
		}
		for _, match := range ids.FindAllStringSubmatch(native.String(), -1) {
			seen[match[1]] = true
		}
	}
	if len(seen) != 4 {
		t.Fatalf("IDs of two turns with two calls each: %v", seen)
	}
}

// AI Studio may leave IDs out. Ours must not repeat in the next turn.
func TestStudioCallsWithoutIDsDifferBetweenTurns(t *testing.T) {
	seen := map[string]bool{}
	for _, first := range []string{`"extra_content":{"google":{"thought_signature":"U0lH"}}`, `"extra_content":{"google":{"thought_signature":"U0lI"}}`, `"id":"a"`, `"id":"b"`} {
		stream := `data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"type":"function","function":{"name":"f","arguments":"{}"},` + first + `},{"index":0,"type":"function","function":{"name":"f","arguments":"{}"}}]}}]}` +
			"\n\n" + `data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n"
		var native bytes.Buffer
		if err := translateChatStreamForModel(strings.NewReader(stream), &native, "google-ai-studio", standardChatStream, "m"); err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(native.String(), "\n") {
			var event struct {
				ContentBlock struct{ ID string } `json:"content_block"`
			}
			if data, ok := strings.CutPrefix(line, "data: "); ok && json.Unmarshal([]byte(data), &event) == nil && event.ContentBlock.ID != "" {
				seen[event.ContentBlock.ID] = true
			}
		}
	}
	if len(seen) != 8 || !seen["call_0::gas::U0lH"] || !seen["a"] {
		t.Fatalf("IDs of four turns with two calls each: %v", seen)
	}
}

// Two IDs that differ only in their signature stay two IDs, with their results.
func TestStudioKeepsSimilarIDsApart(t *testing.T) {
	signed := "x" + geminiStudioSignatureDelimiter + "U0lH"
	wire := studioToolCalls("gemini-3.8-flash", []chatMessage{
		{Role: "assistant", ToolCalls: []map[string]any{{"id": signed}, {"id": "x"}}},
		{Role: "tool", ToolCallID: "x"}, {Role: "tool", ToolCallID: signed}})
	first, second := wire[0].ToolCalls[0]["id"], wire[0].ToolCalls[1]["id"]
	if first != "x" || first == second || wire[1].ToolCallID != second || wire[2].ToolCallID != first {
		t.Fatalf("calls %v and %v, results %q and %q", first, second, wire[1].ToolCallID, wire[2].ToolCallID)
	}
}

// Builds with one backend have no dispatcher that picks a provider, but take
// customers' own keys and build Claude's messages themselves.
func TestSingleBackendRoutesCleanSignedIDs(t *testing.T) {
	body := &qtypes.AnthropicMessagesRequest{NativeContent: true, Messages: []qtypes.AnthropicMessage{
		{Role: "assistant", Content: []any{map[string]any{"type": "tool_use", "id": "call_1::gas::U0lH"}}}}}
	for name, build := range map[string]func(context.Context, *qtypes.AnthropicMessagesRequest) ([]qtypes.AnthropicMessage, error){
		"direct": anthropicUpstreamMessages, "Vertex and Bedrock": anthropicMessagesWithFetchedImages,
	} {
		messages, err := build(t.Context(), body)
		if err != nil {
			t.Fatal(err)
		}
		if id := messages[0].Content.([]any)[0].(map[string]any)["id"]; id != plainToolID("call_1::gas::U0lH") {
			t.Errorf("%s: Claude gets %q", name, id)
		}
	}
	previous := cloudBYOKInvoker
	t.Cleanup(func() { cloudBYOKInvoker = previous })
	for model, want := range map[string]string{"claude-haiku-4-5": plainToolID("x::gts::U0lH"), "gemini-3.8-flash": "x::gts::U0lH"} {
		got := ""
		cloudBYOKInvoker = func(_ context.Context, _ string, req *qtypes.OpenAIChatRequest, _ *qtypes.AnthropicMessagesRequest, _ io.Writer, _ InvokeOptions) (bool, error) {
			got = req.Messages[0].ToolCallID
			return true, nil
		}
		req := &qtypes.OpenAIChatRequest{Messages: []qtypes.OpenAIChatMessage{{Role: "tool", ToolCallID: "x::gts::U0lH"}}}
		if _, err := invokeBYOKStreaming(t.Context(), req, nil, io.Discard, InvokeOptions{Provider: "google-vertex", UpstreamModel: model, ProviderAPIKey: "fixture"}); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s with a customer's key gets %q, want %q", model, got, want)
		}
	}
}

// Only Gemini's own routes get an ID with its signature.
func TestForRouteKeepsSignaturesForGemini(t *testing.T) {
	for _, tc := range []struct {
		provider, model string
		signed          bool
	}{
		{"gemini", "gemini-3.8-flash", true}, {"google-ai-studio", "gemini-3.8-flash", true},
		{"google-vertex", "gemini-3.8-flash", true}, {"google-vertex", "claude-haiku-4-5", false},
		{"anthropic", "claude-haiku-4-5", false}, {"openai", "gpt-4o-mini", false}, {"mistral", "mistral-small-latest", false},
	} {
		want := "x::gas::U0lH"
		if !tc.signed {
			want = plainToolID(want)
		}
		req := &qtypes.OpenAIChatRequest{Messages: []qtypes.OpenAIChatMessage{
			{Role: "assistant", ToolCalls: []qtypes.OpenAIToolCall{{ID: "x::gas::U0lH"}}}, {Role: "tool", ToolCallID: "x::gas::U0lH"}}}
		sent, _ := forRoute(req, nil, InvokeOptions{Provider: tc.provider, UpstreamModel: tc.model})
		if call, result := sent.Messages[0].ToolCalls[0].ID, sent.Messages[1].ToolCallID; call != want || result != want {
			t.Errorf("%s on %s gets call %q and result %q, want %q", tc.model, tc.provider, call, result, want)
		}
	}
}

// Results are matched on the whole ID, so two IDs that differ only in their
// signature don't share a name. The marker is spelled out: IDs in clients'
// histories have it, so it must not change.
func TestVertexMatchesResultsOnTheWholeID(t *testing.T) {
	req := &qtypes.OpenAIChatRequest{Messages: answered([]qtypes.OpenAIChatMessage{{Role: "user", Content: "go"}}, []qtypes.ToolCall{
		{ID: "x::gts::U0lH", Name: "weather", Arguments: "{}"}, {ID: "x", Name: "temperature", Arguments: "{}"}}, sameID)}
	payload, err := vertexGeminiPayload(t.Context(), req, nil, "gemini-3.8-flash")
	if err != nil {
		t.Fatal(err)
	}
	if got := payload["contents"].([]map[string]any)[1]["parts"].([]map[string]any)[0]["thoughtSignature"]; got != "U0lH" {
		t.Errorf("an ID from a client's history gives signature %v", got)
	}
	parts := payload["contents"].([]map[string]any)[2]["parts"].([]map[string]any)
	for i, want := range []string{"weather", "temperature"} {
		if got := parts[i]["functionResponse"].(map[string]any)["name"]; got != want {
			t.Errorf("result %d is labelled %v, want %s", i, got, want)
		}
	}
}

// Gemini gives the first result to the first call of that name, so results that
// arrive in another order must go out in the calls' order.
func TestVertexResultsFollowTheirCalls(t *testing.T) {
	call := func(id, city string) qtypes.OpenAIToolCall {
		return qtypes.OpenAIToolCall{ID: id, Type: "function", Function: qtypes.OpenAIToolFunction{Name: "weather", Arguments: `{"city":"` + city + `"}`}}
	}
	result := func(id, text string) qtypes.OpenAIChatMessage {
		return qtypes.OpenAIChatMessage{Role: "tool", ToolCallID: id, Content: text}
	}
	req := &qtypes.OpenAIChatRequest{Messages: []qtypes.OpenAIChatMessage{
		{Role: "user", Content: "go"},
		{Role: "assistant", ToolCalls: []qtypes.OpenAIToolCall{call("p", "Paris"), call("b", "Berlin"), call("r", "Rome")}},
		result("unknown", "?"), result("r", "Rome"), result("b", "Berlin"), result("p", "Paris"),
		// The same IDs again, as Vertex numbers its calls from 1 in every turn.
		{Role: "assistant", ToolCalls: []qtypes.OpenAIToolCall{call("b", "Bonn"), call("p", "Porto")}},
		result("p", "Porto"), result("b", "Bonn"),
	}}
	payload, err := vertexGeminiPayload(t.Context(), req, nil, "gemini-3.8-flash")
	if err != nil {
		t.Fatal(err)
	}
	contents := payload["contents"].([]map[string]any)
	for at, want := range map[int][]string{2: {"Paris", "Berlin", "Rome", "?"}, 4: {"Bonn", "Porto"}} {
		var got []string
		for _, part := range contents[at]["parts"].([]map[string]any) {
			got = append(got, part["functionResponse"].(map[string]any)["response"].(map[string]any)["result"].(string))
		}
		if !slices.Equal(got, want) {
			t.Errorf("results %v, want %v", got, want)
		}
	}
}

func TestPlainToolIDsKeepCustomToolListsInStep(t *testing.T) {
	id := "call_1" + geminiSignatureDelimiter + "c2ln"
	custom := &qtypes.NativeCustomTools{CallIDs: map[string]bool{id: true, "call_own": true}, OutputIDs: map[string]bool{id: true}}
	req := &qtypes.OpenAIChatRequest{Response: &qtypes.ResponseRequestMeta{NativeCustom: custom}}
	plain, _ := withPlainToolIDs(req, nil)
	short := plainToolID(id)
	if got := plain.Response.NativeCustom; !reflect.DeepEqual(got.CallIDs, map[string]bool{short: true, "call_own": true}) || !reflect.DeepEqual(got.OutputIDs, map[string]bool{short: true}) {
		t.Fatalf("lists out of step: %+v", got)
	}
	if !custom.CallIDs[id] || req.Response.NativeCustom != custom {
		t.Fatal("the caller's request was changed")
	}
	req.Response.NativeCustom = &qtypes.NativeCustomTools{CallIDs: map[string]bool{"call_own": true}}
	if same, _ := withPlainToolIDs(req, nil); same != req {
		t.Fatal("a request without signed IDs was copied")
	}
}

func TestStudioToolIndexes(t *testing.T) {
	type delta struct {
		index    int
		id, name string
	}
	for name, tc := range map[string]struct {
		deltas         []delta
		want, finished []int
	}{
		"every call has index 0":       {[]delta{{0, "a", "f"}, {0, "b", "f"}, {0, "c", "g"}}, []int{0, 1, 2}, []int{-1, 0, 1}},
		"calls without an ID":          {[]delta{{0, "", "f"}, {0, "", "f"}}, []int{0, 1}, []int{-1, 0}},
		"arguments in later pieces":    {[]delta{{0, "a", "f"}, {0, "", ""}, {0, "b", "f"}, {0, "", ""}}, []int{0, 0, 1, 1}, []int{-1, -1, 0, -1}},
		"ID on every piece":            {[]delta{{0, "a", "f"}, {0, "a", ""}, {0, "a", "f"}}, []int{0, 0, 0}, []int{-1, -1, -1}},
		"correct indexes, interleaved": {[]delta{{0, "a", "f"}, {1, "b", "f"}, {0, "", ""}, {1, "", ""}}, []int{0, 1, 0, 1}, []int{-1, -1, -1, -1}},
	} {
		var indexes studioToolIndexes
		var got, finished []int
		for _, d := range tc.deltas {
			at, done := indexes.resolve(d.index, d.id, d.name)
			got, finished = append(got, at), append(finished, done)
		}
		if !slices.Equal(got, tc.want) || !slices.Equal(finished, tc.finished) {
			t.Errorf("%s: %v finishing %v, want %v finishing %v", name, got, finished, tc.want, tc.finished)
		}
	}
}

// Only AI Studio's streams are read this way, and a stream that was cut off is
// not reported as a finished call.
func TestStudioStreamRulesAreScoped(t *testing.T) {
	whole := studioCallStream(1)
	cut := whole[:strings.Index(whole, `data: {"choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason"`)]
	for _, tc := range []struct {
		provider, stream, finish string
		calls                    int
		signed                   bool
	}{
		{"google-ai-studio", whole, "tool_calls", 2, true},
		{"gemini", whole, "tool_calls", 2, true},
		{"google-ai-studio", strings.Replace(whole, `"stop"`, `"length"`, 1), "length", 2, true},
		{"google-ai-studio", cut, "stop", 2, true},
		{"google-ai-studio", strings.Replace(whole, `"stop"`, `"MALFORMED_FUNCTION_CALL"`, 1), "stop", 2, true},
		{"deepseek", whole, "stop", 1, false},
	} {
		var native, client bytes.Buffer
		if err := translateChatStreamForModel(strings.NewReader(tc.stream), &native, tc.provider, standardChatStream, "m"); err != nil {
			t.Fatal(err)
		}
		result, err := adapter.TransformStreamCapture(&native, &client, "req", "m")
		if err != nil {
			t.Fatal(err)
		}
		if len(result.ToolCalls) != tc.calls || result.FinishReason != tc.finish ||
			strings.Contains(result.ToolCalls[0].ID, geminiStudioSignatureDelimiter) != tc.signed {
			t.Errorf("%s: calls %+v, finish %q", tc.provider, result.ToolCalls, result.FinishReason)
		}
	}
	// Another provider's extra_content of any shape must not cost the chunk.
	var out bytes.Buffer
	odd := strings.Replace(whole, `{"google":{"thought_signature":"SIG+/1=="}}`, `"text"`, 1)
	for _, provider := range []string{"deepseek", "google-ai-studio"} {
		out.Reset()
		if err := translateChatStreamForModel(strings.NewReader(odd), &out, provider, standardChatStream, "m"); err != nil || !strings.Contains(out.String(), "Bob") {
			t.Fatalf("%s lost the call: %v", provider, err)
		}
	}
}
