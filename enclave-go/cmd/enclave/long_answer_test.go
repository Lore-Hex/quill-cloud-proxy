package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// slowProvider answers over HTTP with one word a minute, through the client that
// real providers have.
type slowProvider struct {
	words int           // of the answer
	stall int           // says nothing more after this many, if not zero
	ended time.Duration // when the call was over, from its start
	err   error
}

func (p *slowProvider) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	began := time.Now()
	client := &http.Client{Timeout: 10 * time.Minute, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(&slowBody{ctx: r.Context(), provider: p})}, nil
	})}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://provider.test/v1/messages", nil)
	if err != nil {
		return err
	}
	response, err := streamhttp.Do(client, request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	upstreamerror.Open(out)
	_, p.err = io.Copy(out, response.Body)
	p.ended = time.Since(began)
	return p.err
}

type slowBody struct {
	ctx      context.Context
	provider *slowProvider
	said     int
	rest     string
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.rest == "" {
		switch {
		case b.said == 0:
			b.rest = sseEvents(
				`{"type":"message_start","message":{"id":"msg_up","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":20,"output_tokens":1}}}`,
				`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
		case b.said > b.provider.words+1:
			return 0, io.EOF
		default:
			pause := time.Minute
			if b.provider.stall > 0 && b.said > b.provider.stall {
				pause = 24 * time.Hour
			}
			timer := time.NewTimer(pause)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-b.ctx.Done():
				return 0, b.ctx.Err()
			}
			b.rest = sseEvents(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"word "}}`)
			if b.said > b.provider.words {
				b.rest = sseEvents(
					`{"type":"content_block_stop","index":0}`,
					`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":`+fmt.Sprint(b.provider.words)+`}}`,
					`{"type":"message_stop"}`)
			}
		}
		b.said++
	}
	n := copy(p, b.rest)
	b.rest = b.rest[n:]
	return n, nil
}

// slowGateway notes what the control plane is asked, as "path" or, for a refund,
// "refund status reason".
func slowGateway(t *testing.T) (*trustedrouter.Client, chan string) {
	t.Helper()
	calls := make(chan string, 16)
	return trustedrouter.New("http://127.0.0.1", "test-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := map[string]any{}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		data := map[string]any{"workspace_id": "ws", "api_key_hash": "key"}
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			data = map[string]any{"authorization_id": "auth", "workspace_id": "ws", "api_key_hash": "key", "model": "anthropic/claude-haiku-4.5",
				"endpoint_id": "anthropic/claude-haiku-4.5@anthropic/prepaid", "provider": "anthropic", "usage_type": "Credits", "limit_usage_type": "Credits",
				"route_candidates": []any{}}
		case "/internal/gateway/settle":
			calls <- "settle"
			data = map[string]any{"settled": true, "generation_id": "gen", "cost_microdollars": 12345, "model": "anthropic/claude-haiku-4.5", "provider": "anthropic"}
		case "/internal/gateway/refund":
			calls <- fmt.Sprintf("refund %v %v", body["error_status"], body["error_type"])
			data = map[string]any{"refunded": true}
		}
		payload, err := json.Marshal(map[string]any{"data": data})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(payload)))}, err
	})}), calls
}

// watchedClient makes the gateway able to see that a client left, and has this
// one leave at at, if that is not zero.
func watchedClient(t *testing.T, at time.Duration) {
	t.Helper()
	oldWatchable, oldLeaves := clientWatchable, clientLeaves
	t.Cleanup(func() { clientWatchable, clientLeaves = oldWatchable, oldLeaves })
	began := time.Now()
	clientWatchable = func(io.Writer) bool { return true }
	clientLeaves = func(ctx context.Context, _ io.Writer) <-chan struct{} {
		left := make(chan struct{})
		if at != 0 {
			stop := time.AfterFunc(time.Until(began.Add(at)), func() { close(left) })
			context.AfterFunc(ctx, func() { stop.Stop() })
		}
		return left
	}
}

func TestAnswersThatTakeLongerThanTenMinutes(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const never = -time.Second
	for _, api := range []struct{ name, path, body, delta string }{
		{"chat", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, `"content":"word "`},
		{"responses", "/v1/responses", `"input":"hi"`, `"delta":"word "`},
		{"messages", "/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, `"text":"word "`},
	} {
		for _, tt := range []struct {
			name         string
			stream       bool
			words, stall int
			leaves       time.Duration // never: the gateway cannot see it
			ends         time.Duration // the call of the provider
			billing      string
		}{
			{name: "streamed", stream: true, words: 45, leaves: never, ends: 46 * time.Minute, billing: "settle"},
			{name: "streamed, longer than an hour", stream: true, words: 90, leaves: never, ends: time.Hour, billing: "refund 502 provider_error"},
			{name: "streamed, falls silent", stream: true, words: 45, stall: 20, leaves: never, ends: 25 * time.Minute, billing: "refund 502 provider_error"},
			{name: "whole", words: 45, ends: 46 * time.Minute, billing: "settle"},
			{name: "whole, longer than an hour", words: 90, ends: time.Hour, billing: "refund 502 provider_error"},
			{name: "whole, client leaves", words: 45, leaves: 20*time.Minute + time.Second, ends: 20*time.Minute + time.Second, billing: "refund 499 client_closed"},
			{name: "whole, client left before ten minutes", words: 45, leaves: 3 * time.Minute, ends: 10 * time.Minute, billing: "refund 499 client_closed"},
			{name: "whole within ten minutes, client left", words: 8, leaves: 3 * time.Minute, ends: 9 * time.Minute, billing: "settle"},
			{name: "whole, client cannot be watched", words: 45, leaves: never, ends: 10 * time.Minute, billing: "refund 502 provider_error"},
			{name: "whole within ten minutes, client cannot be watched", words: 8, leaves: never, ends: 9 * time.Minute, billing: "settle"},
		} {
			t.Run(api.name+"/"+tt.name, onTestClock(func(t *testing.T) {
				if tt.leaves != never {
					watchedClient(t, tt.leaves)
				}
				provider := &slowProvider{words: tt.words, stall: tt.stall}
				gateway, calls := slowGateway(t)
				server, client := net.Pipe()
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer server.Close()
					serveOne(t.Context(), server, registryForBearer("slow-token"), provider, nil, nil, gateway, nil)
				}()
				request := fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","stream":%t,%s}`, tt.stream, api.body)
				if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nAuthorization: Bearer slow-token\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", api.path, len(request), request); err != nil {
					t.Fatal(err)
				}
				var reply []byte
				status := 0
				if response, err := http.ReadResponse(bufio.NewReader(client), nil); err == nil {
					status = response.StatusCode
					reply, _ = io.ReadAll(response.Body)
				}
				_ = client.Close()
				<-done

				if provider.ended != tt.ends {
					t.Errorf("the provider's call took %s, want %s (%v)", provider.ended, tt.ends, provider.err)
				}
				close(calls)
				var billing []string
				for call := range calls {
					billing = append(billing, call)
				}
				if got := strings.Join(billing, ", "); got != tt.billing {
					t.Errorf("billing: %s, want %s", got, tt.billing)
				}
				words := strings.Count(string(reply), "word ")
				switch {
				case tt.billing == "refund 499 client_closed":
					if status != 0 {
						t.Errorf("answered %d to a client that had left", status)
					}
				case tt.billing != "settle":
					if !strings.Contains(string(reply), `"error"`) || tt.stream != (status == 200) {
						t.Errorf("status %d, reply %s", status, reply)
					}
				case status != 200 || words < tt.words || strings.Contains(string(reply), `"error":{`):
					t.Errorf("status %d with %d words, want %d: %s", status, words, tt.words, reply)
				case tt.stream && strings.Count(string(reply), api.delta) != tt.words:
					t.Errorf("%d deltas, want %d", strings.Count(string(reply), api.delta), tt.words)
				}
			}))
		}
	}
}

// Every model call of a web search has a hold of its own, and so the whole time.
func TestWebSearchAnswersThatTakeLongerThanTenMinutes(t *testing.T) {
	for _, tt := range []struct {
		streamed bool
		ends     time.Duration
		billing  string
	}{
		{true, 46 * time.Minute, "settle"},
		{false, 10 * time.Minute, "refund 502 provider_error"},
	} {
		t.Run(fmt.Sprintf("streamed=%t", tt.streamed), onTestClock(func(t *testing.T) {
			provider := &slowProvider{words: 45}
			gateway, calls := slowGateway(t)
			runner := liveResponsesWebSearchModelRunner{br: provider, trGateway: gateway, bearer: "slow-token", requestLogID: "slow"}
			_, err := runner.Run(t.Context(), &types.OpenAIChatRequest{Model: "anthropic/claude-haiku-4.5", Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}}},
				"responses.web_search", "slow-key", nil, nil, tt.streamed)
			if (err == nil) != (tt.billing == "settle") {
				t.Errorf("error = %v", err)
			}
			if provider.ended != tt.ends {
				t.Errorf("the provider's call took %s, want %s (%v)", provider.ended, tt.ends, provider.err)
			}
			if got := <-calls; got != tt.billing || len(calls) != 0 {
				t.Errorf("billing: %s and %d more, want %s", got, len(calls), tt.billing)
			}
		}))
	}
}
