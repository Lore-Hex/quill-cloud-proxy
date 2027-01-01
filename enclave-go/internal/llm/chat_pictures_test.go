//go:build llm_multi && !cloud_aws

package llm

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type noPictureHost struct{ t *testing.T }

func (h noPictureHost) RoundTrip(r *http.Request) (*http.Response, error) {
	h.t.Errorf("fetched %s", r.URL)
	return nil, errors.New("no network")
}

// A Chat Completions request may hold pictures where that format has none:
// Anthropic's block, or any in a tool message or beside the assistant's calls.
// None is fetched, and no provider is told of its address, which may be signed.
func TestChatRequestsPicturesOutOfPlaceStay(t *testing.T) {
	const (
		address = "https://pictures.example/red.png?signed=yes"
		claudes = `{"type":"image","source":{"type":"url","url":"` + address + `"}}`
		chats   = `{"type":"image_url","image_url":{"url":"` + address + `"}}`
		called  = `{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"shot","arguments":"{}"}}]}`
		tools   = `[{"type":"function","function":{"name":"shot","parameters":{"type":"object","properties":{}}}}]`
	)
	previous := imageFetchTransportForTest
	t.Cleanup(func() { imageFetchTransportForTest = previous })
	imageFetchTransportForTest = noPictureHost{t}
	answered := func(text string) string {
		return `[{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"shot","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","content":"` + text + `"}]`
	}
	for name, tc := range map[string]struct {
		messages string
		sent     string // to a provider of another format than Claude's, or none if it is refused
		claude   bool   // whether Claude is sent it without its address, which it is told of a chat one
	}{
		"Claude's in a tool message":     {called + `,{"role":"tool","tool_call_id":"c1","content":[` + claudes + `]}`, answered(""), true},
		"a chat one in a tool message":   {called + `,{"role":"tool","tool_call_id":"c1","content":[{"type":"text","text":"taken"},` + chats + `]}`, answered("taken"), false},
		"Claude's from the assistant":    {`{"role":"assistant","content":[{"type":"text","text":"here"},` + claudes + `]},{"role":"user","content":"go on"}`, "", false},
		"Claude's beside a text of ours": {`{"role":"user","content":[{"type":"text","text":"what?"},` + claudes + `]}`, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			var req qtypes.OpenAIChatRequest
			if err := json.Unmarshal([]byte(`{"model":"test","tools":`+tools+`,"messages":[`+tc.messages+`]}`), &req); err != nil {
				t.Fatal(err)
			}
			body, err := adapter.ToAnthropic(&req, "")
			if err != nil {
				t.Fatal(err)
			}
			wire, err := BuildOpenAICompatibleRequestShape(t.Context(), &req, body, "test", false)
			var refused interface{ ClientInputMessage() string }
			if tc.sent == "" {
				if !errors.As(err, &refused) || refused.ClientInputMessage() != `unsupported content block type "image"` {
					t.Errorf("another format: err = %v", err)
				}
			} else if err != nil {
				t.Errorf("another format: err = %v", err)
			} else {
				sameJSON(t, wire["messages"], tc.sent)
			}
			if tc.claude {
				sent, err := anthropicMessagesWithFetchedImages(t.Context(), body)
				if err != nil {
					t.Fatal(err)
				}
				if encoded, err := json.Marshal(sent); err != nil || strings.Contains(string(encoded), "example") {
					t.Errorf("Claude is sent %s, %v", encoded, err)
				}
			}
		})
	}
}
