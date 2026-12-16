package llm

import (
	"io"
	"net/http"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestFriendliBillingTeam(t *testing.T) {
	const scoped = `{"api_key":"managed","team_id":"testTeam_A-1"}`
	for _, tt := range []struct {
		name, credential, team string
		byok, reject           bool
	}{
		{name: "managed", credential: scoped, team: "testTeam_A-1"},
		{name: "legacy", credential: "managed"},
		{name: "customer", credential: "customer", byok: true},
		{name: "broken", credential: `{"api_key":"managed"`, reject: true},
		{name: "missing team", credential: `{"api_key":"managed"}`, reject: true},
		{name: "missing key", credential: `{"team_id":"test"}`, reject: true},
		{name: "invalid team", credential: `{"api_key":"managed","team_id":"a\r\nB"}`, reject: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := &qtypes.OpenAIChatRequest{Model: "z-ai/glm-5.3"}
			body := &qtypes.AnthropicMessagesRequest{
				Messages:  []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
				MaxTokens: 8,
			}
			opt := InvokeOptions{Provider: "friendli", UpstreamModel: "zai-org/GLM-5.3", UsageType: "Credits"}
			calls := 0
			client := &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if tt.reject {
					t.Fatal("sent an invalid managed credential")
				}
				want := "Bearer managed"
				if tt.byok {
					want = "Bearer customer"
				}
				if r.URL.String() != "https://api.friendli.ai/serverless/v1/chat/completions" ||
					r.Header.Get("Authorization") != want || r.Header.Get("X-Friendli-Team") != tt.team {
					t.Fatal("incorrect Friendli origin, credential or team")
				}
				return &http.Response{
					StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/event-stream"}},
					Body: io.NopCloser(strings.NewReader("data: {\"id\":\"x\",\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")),
				}, nil
			})}
			var err error
			if tt.byok {
				opt.UsageType, opt.ProviderAPIKey = "BYOK", tt.credential
				err = invokeOpenAICompatibleBYOKStreamingWithClient(t.Context(), client, "friendli", req, body, io.Discard, opt)
			} else {
				c := newOpenAICompatible("friendli", tt.credential)
				c.httpc = client
				err = c.InvokeStreaming(t.Context(), req, body, io.Discard, opt)
			}
			if tt.reject {
				if err == nil || strings.Contains(err.Error(), "managed") || calls != 0 {
					t.Fatal("invalid credential did not fail safely")
				}
			} else if err != nil || calls != 1 {
				t.Fatalf("calls=%d, err=%v", calls, err)
			}
		})
	}
}
