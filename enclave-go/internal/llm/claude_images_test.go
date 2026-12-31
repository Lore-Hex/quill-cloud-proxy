//go:build llm_multi

package llm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color/palette"
	"image/gif"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func claudeImage(mediaType string, data []byte) string {
	return `{"type":"image","source":{"type":"base64","media_type":"` + mediaType + `","data":"` + base64.StdEncoding.EncodeToString(data) + `"}}`
}

func claudeRequest(t *testing.T, messages string) (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	t.Helper()
	native := adapter.AnthropicNativeRequest{Model: "test", MaxTokens: 64}
	if err := json.Unmarshal([]byte(messages), &native.Messages); err != nil {
		t.Fatal(err)
	}
	body, err := adapter.MessagesToAnthropic(&native)
	if err != nil {
		t.Fatal(err)
	}
	return adapter.MessagesToChatShim(&native), body
}

func sameJSON(t *testing.T, got any, want string) {
	t.Helper()
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var g, w any
	if json.Unmarshal(encoded, &g) != nil || json.Unmarshal([]byte(want), &w) != nil {
		t.Fatalf("not JSON: %s or %s", encoded, want)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("got  %s\nwant %s", encoded, want)
	}
}

// A picture of a /v1/messages request reaches a provider that speaks Chat
// Completions, Responses or Gemini, in that provider's own form, also when it
// came back from a tool. Tool messages hold text alone, so it follows them.
func TestClaudePicturesReachEveryKindOfProvider(t *testing.T) {
	png := testPNG(t)
	b64 := base64.StdEncoding.EncodeToString(png)
	url := "data:image/png;base64," + b64
	picture := claudeImage("image/png", png)
	call := `{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"read","input":{}},{"type":"tool_use","id":"t2","name":"shot","input":{}}]}`
	chatCall := `{"role":"assistant","content":"","tool_calls":[{"id":"t1","type":"function","function":{"name":"read","arguments":"{}"}},{"id":"t2","type":"function","function":{"name":"shot","arguments":"{}"}}]}`
	chatPicture := `{"type":"image_url","image_url":{"url":"` + url + `"}}`
	inputPicture := `{"type":"input_image","image_url":"` + url + `"}`
	geminiPicture := `{"inlineData":{"mimeType":"image/png","data":"` + b64 + `"}}`
	calls := `{"type":"function_call","call_id":"t1","name":"read","arguments":"{}"},{"type":"function_call","call_id":"t2","name":"shot","arguments":"{}"}`
	geminiCalls := `{"role":"model","parts":[{"functionCall":{"name":"read","args":{}},"thoughtSignature":"skip_thought_signature_validator"},{"functionCall":{"name":"shot","args":{}}}]}`
	for name, tc := range map[string]struct{ messages, chat, responses, gemini string }{
		"in a question": {
			`[{"role":"user","content":[{"type":"text","text":"what?"},` + picture + `]}]`,
			`[{"role":"user","content":[{"type":"text","text":"what?"},` + chatPicture + `]}]`,
			`[{"role":"user","content":[{"type":"input_text","text":"what?"},` + inputPicture + `]}]`,
			`[{"role":"user","parts":[{"text":"what?"},` + geminiPicture + `]}]`,
		},
		"in tool results": {
			`[` + call + `,{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"a file"},` + picture + `]},{"type":"tool_result","tool_use_id":"t2","content":[` + picture + `]},{"type":"text","text":"go on"},` + picture + `]}]`,
			`[` + chatCall + `,{"role":"tool","tool_call_id":"t1","content":"a file"},{"role":"tool","tool_call_id":"t2","content":"The result is an image. It is in the next user message."},{"role":"user","content":[{"type":"text","text":"Image in the result of tool call t1:"},` + chatPicture + `,{"type":"text","text":"Image in the result of tool call t2:"},` + chatPicture + `,{"type":"text","text":"go on"},` + chatPicture + `]}]`,
			`[` + calls + `,{"type":"function_call_output","call_id":"t1","output":"a file"},{"type":"function_call_output","call_id":"t2","output":"The result is an image. It is in the next user message."},{"role":"user","content":[{"type":"input_text","text":"Image in the result of tool call t1:"},` + inputPicture + `,{"type":"input_text","text":"Image in the result of tool call t2:"},` + inputPicture + `,{"type":"input_text","text":"go on"},` + inputPicture + `]}]`,
			`[` + geminiCalls + `,{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"result":"a file"}}},{"functionResponse":{"name":"shot","response":{"result":"The result is an image. It is in the next user message."}}}]},{"role":"user","parts":[{"text":"Image in the result of tool call t1:"},` + geminiPicture + `,{"text":"Image in the result of tool call t2:"},` + geminiPicture + `,{"text":"go on"},` + geminiPicture + `]}]`,
		},
		"in no tool result": {
			`[` + call + `,{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"1"},{"type":"tool_result","tool_use_id":"t2","content":[{"type":"text","text":"2"}]},{"type":"text","text":"go on"}]}]`,
			`[` + chatCall + `,{"role":"tool","tool_call_id":"t1","content":"1"},{"role":"tool","tool_call_id":"t2","content":"2"},{"role":"user","content":"go on"}]`,
			`[` + calls + `,{"type":"function_call_output","call_id":"t1","output":"1"},{"type":"function_call_output","call_id":"t2","output":"2"},{"role":"user","content":"go on"}]`,
			`[` + geminiCalls + `,{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"result":"1"}}},{"functionResponse":{"name":"shot","response":{"result":"2"}}}]},{"role":"user","parts":[{"text":"go on"}]}]`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			req, body := claudeRequest(t, tc.messages)
			wire, err := BuildOpenAICompatibleRequestShape(t.Context(), req, body, "test", false)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, wire["messages"], tc.chat)
			encoded, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			var chat openAICompatibleRequest
			if err := json.Unmarshal(encoded, &chat); err != nil {
				t.Fatal(err)
			}
			responses, err := buildOpenAIResponsesRequest(chat)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, responses["input"], tc.responses)
			gemini, err := vertexGeminiPayload(t.Context(), req, body, "gemini-test")
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, gemini["contents"], tc.gemini)
		})
	}
}

// A Claude route is sent the blocks as they came.
func TestClaudePicturesReachClaudeUnchanged(t *testing.T) {
	picture := claudeImage("image/png", testPNG(t))
	messages := `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[` + picture + `]},` + picture + `]}]`
	_, body := claudeRequest(t, messages)
	got, err := anthropicMessagesWithFetchedImages(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, got, messages)
}

func TestClaudePictureSources(t *testing.T) {
	png := testPNG(t)
	previous := imageFetchTransportForTest
	imageFetchTransportForTest = byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"image/png"}}, Body: io.NopCloser(bytes.NewReader(png)), Request: r}, nil
	})
	t.Cleanup(func() { imageFetchTransportForTest = previous })
	var frames bytes.Buffer
	if err := gif.Encode(&frames, image.NewPaletted(image.Rect(0, 0, 2, 3), palette.Plan9), nil); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ block, refusal string }{
		"its address":     {`{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}`, ""},
		"a GIF":           {claudeImage("image/gif", frames.Bytes()), ""},
		"a stored file":   {`{"type":"image","source":{"type":"file","file_id":"file_1"}}`, "image source must be base64 data or a url"},
		"no source":       {`{"type":"image"}`, "image source must be base64 data or a url"},
		"no data":         {`{"type":"image","source":{"type":"base64","media_type":"image/png","data":" "}}`, "image source must be base64 data or a url"},
		"another format":  {claudeImage("image/tiff", png), "invalid image input"},
		"not a picture":   {claudeImage("image/png", []byte("text")), "invalid image input"},
		"no such address": {`{"type":"image","source":{"type":"url","url":"file:///etc/hosts"}}`, "invalid image input"},
	} {
		for _, place := range []string{"question", "tool result"} {
			t.Run(name+"/"+place, func(t *testing.T) {
				content := tc.block
				if place == "tool result" {
					content = `{"type":"tool_result","tool_use_id":"t1","content":[` + tc.block + `]}`
				}
				_, body := claudeRequest(t, `[{"role":"user","content":[`+content+`]}]`)
				messages, err := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
				if tc.refusal != "" {
					var refused interface{ ClientInputMessage() string }
					if !errors.As(err, &refused) || refused.ClientInputMessage() != tc.refusal {
						t.Fatalf("err = %v, want %q", err, tc.refusal)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				encoded, _ := json.Marshal(messages[len(messages)-1].Content)
				if n := strings.Count(string(encoded), `"url":"data:image/png;base64,`); n != 1 {
					t.Fatalf("%d pictures as PNG in %s", n, encoded)
				}
			})
		}
	}
}

// A chat request can hold such a block too, and Claude is told where to cache.
func TestClaudePictureKeepsItsCacheMark(t *testing.T) {
	var block any
	if err := json.Unmarshal([]byte(`{"cache_control":{"type":"ephemeral"},`+claudeImage("image/png", testPNG(t))[1:]), &block); err != nil {
		t.Fatal(err)
	}
	part, err := chatPartFromAny(block)
	if err != nil {
		t.Fatal(err)
	}
	sameJSON(t, part.CacheControl, `{"type":"ephemeral"}`)
}
