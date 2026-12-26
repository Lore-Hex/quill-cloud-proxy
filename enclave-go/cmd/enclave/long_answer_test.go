package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/websearch"
)

// slowProvider answers over HTTP with one word a minute, through the client that
// real providers have.
type slowProvider struct {
	words int           // of the answer
	stall int           // says nothing more after this many, if not zero
	pause time.Duration // before each word, if not a minute
	limit time.Duration // of the client, if it is not the usual one
	other bool          // has a client that is not one of streamhttp's
	plans bool          // and so ends with a web search
	ended time.Duration // when the call was over, from its start
	err   error
}

func (p *slowProvider) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	began := time.Now()
	if p.other {
		upstreamerror.Open(out)
		_, p.err = io.Copy(out, &slowBody{ctx: ctx, provider: p})
		p.ended = time.Since(began)
		return p.err
	}
	client := &http.Client{Timeout: max(0, cmp.Or(p.limit, 10*time.Minute)), Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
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
			pause := cmp.Or(b.provider.pause, time.Minute)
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
				b.rest = sseEvents(`{"type":"content_block_stop","index":0}`)
				if b.provider.plans {
					b.rest += sseEvents(
						`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call_tool","name":"`+adapter.TrustedRouterWebSearchFunction+`","input":{}}}`,
						`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"news\"}"}}`,
						`{"type":"content_block_stop","index":1}`)
				}
				b.rest += sseEvents(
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

var slowRefundsFail bool

func refundsFail(t *testing.T) {
	slowRefundsFail = true
	t.Cleanup(func() { slowRefundsFail = false })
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
				"route_candidates": []any{}, "additional_cost_reservation_microdollars": body["additional_cost_reservation_microdollars"]}
		case "/internal/gateway/settle":
			calls <- "settle"
			data = map[string]any{"settled": true, "generation_id": "gen", "cost_microdollars": 12345, "model": "anthropic/claude-haiku-4.5", "provider": "anthropic"}
		case "/internal/gateway/refund":
			calls <- fmt.Sprintf("refund %v %v", body["error_status"], body["error_type"])
			if slowRefundsFail {
				return nil, errors.New("the control plane is not there")
			}
			data = map[string]any{"refunded": true}
		}
		payload, err := json.Marshal(map[string]any{"data": data})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(payload)))}, err
	})}), calls
}

// watchedClient makes the gateway able to see whether its client is there. This
// one leaves after leaves, and cannot be seen any more after lost, if they are
// not zero.
func watchedClient(t *testing.T, leaves, lost time.Duration) {
	t.Helper()
	old, began := clientConnected, time.Now()
	t.Cleanup(func() { clientConnected = old })
	clientConnected = func(io.Writer) (bool, error) {
		now := time.Since(began)
		if lost != 0 && now >= lost {
			return false, errors.New("poll failed")
		}
		return leaves == 0 || now < leaves, nil
	}
}

// slowRequest has serveOne answer one request and returns its status and body,
// and what the control plane was told.
func slowRequest(t *testing.T, provider llm.Client, path, request string) (int, string, string) {
	t.Helper()
	gateway, calls := slowGateway(t)
	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(t.Context(), server, registryForBearer("slow-token"), provider, nil, nil, gateway, nil)
	}()
	if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nAuthorization: Bearer slow-token\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, len(request), request); err != nil {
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
	return status, string(reply), told(calls)
}

// end is the part of a long reply that says how it ended.
func end(reply string) string { return reply[max(0, len(reply)-700):] }

func told(calls chan string) string {
	close(calls)
	var all []string
	for call := range calls {
		all = append(all, call)
	}
	return strings.Join(all, ", ")
}

func TestAnswersThatTakeLongerThanTenMinutes(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const never = -time.Second
	const unlimited = -time.Second
	for _, api := range []struct{ name, path, body, delta, failed string }{
		{"chat", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, `"content":"word "`, `"finish_reason":"error"`},
		{"responses", "/v1/responses", `"input":"hi"`, `"delta":"word "`, "event: response.failed\n"},
		{"messages", "/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, `"text":"word "`, "event: error\n"},
	} {
		for _, tt := range []struct {
			name         string
			stream       bool
			words, stall int
			limit        time.Duration
			other        bool
			leaves, lost time.Duration // never: the gateway cannot see the client
			ends         time.Duration // the call of the provider
			billing      string
			status       int
		}{
			{name: "streamed", stream: true, words: 45, leaves: never, ends: 46 * time.Minute, billing: "settle", status: 200},
			{name: "streamed, longer than an hour", stream: true, words: 90, leaves: never, ends: time.Hour, billing: "refund 502 provider_error", status: 200},
			{name: "streamed, longer than an hour, provider has no limit", stream: true, words: 90, limit: unlimited, leaves: never, ends: time.Hour, billing: "refund 502 provider_error", status: 200},
			{name: "streamed, longer than an hour, other client", stream: true, words: 90, other: true, leaves: never, ends: time.Hour, billing: "refund 502 provider_error", status: 200},
			{name: "streamed, falls silent", stream: true, words: 45, stall: 20, leaves: never, ends: 25 * time.Minute, billing: "refund 502 provider_error", status: 200},
			{name: "whole", words: 45, ends: 46 * time.Minute, billing: "settle", status: 200},
			{name: "whole, longer than an hour", words: 90, ends: time.Hour, billing: "refund 502 provider_error", status: 502},
			{name: "whole, client leaves", words: 45, leaves: 20*time.Minute + time.Second, ends: 20*time.Minute + time.Second, billing: "refund 499 client_closed"},
			{name: "whole, client leaves just before the end", words: 19, leaves: 20*time.Minute - time.Millisecond, ends: 20 * time.Minute, billing: "refund 499 client_closed"},
			{name: "whole, client left before ten minutes", words: 45, leaves: 3 * time.Minute, ends: 10 * time.Minute, billing: "refund 499 client_closed"},
			{name: "whole within ten minutes, client left", words: 8, leaves: 3 * time.Minute, ends: 9 * time.Minute, billing: "settle", status: 200},
			{name: "whole, client gets out of sight", words: 45, lost: 15 * time.Minute, ends: 15 * time.Minute, billing: "refund 502 provider_error", status: 502},
			{name: "whole, client gets out of sight just before the end", words: 19, lost: 20*time.Minute - time.Millisecond, ends: 20 * time.Minute, billing: "refund 502 provider_error", status: 502},
			{name: "whole, client cannot be watched", words: 45, leaves: never, ends: 10 * time.Minute, billing: "refund 502 provider_error", status: 502},
			{name: "whole, client cannot be watched, provider allows more", words: 45, limit: 15 * time.Minute, leaves: never, ends: 10 * time.Minute, billing: "refund 502 provider_error", status: 502},
			{name: "whole within ten minutes, client cannot be watched", words: 8, leaves: never, ends: 9 * time.Minute, billing: "settle", status: 200},
		} {
			t.Run(api.name+"/"+tt.name, onTestClock(func(t *testing.T) {
				if tt.leaves != never {
					watchedClient(t, tt.leaves, tt.lost)
				}
				provider := &slowProvider{words: tt.words, stall: tt.stall, limit: tt.limit, other: tt.other}
				status, reply, billing := slowRequest(t, provider, api.path, fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","stream":%t,%s}`, tt.stream, api.body))
				if provider.ended != tt.ends {
					t.Errorf("the provider's call took %s, want %s (%v)", provider.ended, tt.ends, provider.err)
				}
				if billing != tt.billing {
					t.Errorf("billing: %s, want %s", billing, tt.billing)
				}
				if status != tt.status {
					t.Errorf("status %d, want %d", status, tt.status)
				}
				words := strings.Count(reply, "word ")
				switch {
				case tt.status == 0:
					if reply != "" {
						t.Errorf("answered a client that had left: %s", reply)
					}
				case tt.billing != "settle":
					if tt.stream && strings.Count(reply, api.failed) != 1 || !tt.stream && !strings.Contains(reply, `"error":{`) {
						t.Errorf("the failure is not told: %s", end(reply))
					}
				case words < tt.words || strings.Contains(reply, `"error":{`):
					t.Errorf("%d words, want %d: %s", words, tt.words, end(reply))
				case tt.stream && strings.Count(reply, api.delta) != tt.words:
					t.Errorf("%d deltas, want %d", strings.Count(reply, api.delta), tt.words)
				}
			}))
		}
	}
}

// A client that has left is not charged even if the first refund fails.
func TestRefundForAClientThatLeftIsRepeated(t *testing.T) {
	for _, api := range []struct{ path, body string }{
		{"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`},
		{"/v1/responses", `"input":"hi"`},
		{"/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`},
	} {
		t.Run(api.path, onTestClock(func(t *testing.T) {
			queue := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4)}
			old := settlementRetries
			settlementRetries = queue
			t.Cleanup(func() { settlementRetries = old })
			watchedClient(t, 15*time.Minute, 0)
			refundsFail(t)
			_, _, billing := slowRequest(t, &slowProvider{words: 45}, api.path, `{"model":"anthropic/claude-haiku-4.5",`+api.body+`}`)
			if billing != "refund 499 client_closed" || len(queue.jobs) != 1 {
				t.Fatalf("billing: %s, %d repeated", billing, len(queue.jobs))
			}
			if job := <-queue.jobs; job.kind != "refund" || job.refundStatus != 499 || job.refundType != "client_closed" {
				t.Errorf("repeated: %s %d %s", job.kind, job.refundStatus, job.refundType)
			}
		}))
	}
}

// quickProvider has its whole answer ready.
type quickProvider struct{ words int }

func (p quickProvider) InvokeStreaming(_ context.Context, req *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	upstreamerror.Open(out)
	_, err := io.WriteString(out, sseEvents(
		`{"type":"message_start","message":{"id":"msg_up","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":20,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)+
		strings.Repeat(sseEvents(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"word "}}`), p.words)+
		sseEvents(`{"type":"content_block_stop","index":0}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":7}}`,
			`{"type":"message_stop"}`))
	return err
}

// A client that takes each piece just in time does not keep the request open
// until its hold on the credit has ended.
func TestSlowReaderIsCutOffBeforeTheHoldEnds(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	onTestClock(func(t *testing.T) {
		gateway, calls := slowGateway(t)
		server, client := net.Pipe()
		began := time.Now()
		done := make(chan time.Duration, 1)
		go func() {
			serveOne(t.Context(), server, registryForBearer("slow-token"), quickProvider{words: 1000}, nil, nil, gateway, nil)
			done <- time.Since(began)
		}()
		request := `{"model":"anthropic/claude-haiku-4.5","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`
		if _, err := fmt.Fprintf(client, "POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer slow-token\r\nContent-Length: %d\r\n\r\n%s", len(request), request); err != nil {
			t.Fatal(err)
		}
		piece := make([]byte, 32<<10)
		for {
			if _, err := client.Read(piece); err != nil {
				break
			}
			time.Sleep(20 * time.Second)
		}
		if took := <-done; took != deliveryLimit {
			t.Errorf("the request took %s, want %s", took, deliveryLimit)
		}
		if got := told(calls); got != "refund 499 client_write_failed" {
			t.Errorf("billing: %s", got)
		}
	})(t)
}

func TestNextRequestHasItsOwnDeliveryLimit(t *testing.T) {
	onTestClock(func(t *testing.T) {
		server, client := net.Pipe()
		defer client.Close()
		go func() { _, _ = io.Copy(io.Discard, client) }()
		conn := &responseStatsConn{Conn: server}
		limitDelivery(conn, time.Now())
		time.Sleep(deliveryLimit)
		if _, err := conn.Write([]byte("late")); err == nil {
			t.Error("wrote after the limit")
		}
		conn.BeginRequest("next")
		if _, err := conn.Write([]byte("next")); err != nil {
			t.Error(err)
		}
	})(t)
}

// searchingProvider answers with one slowProvider after the other.
type searchingProvider []*slowProvider

func (p *searchingProvider) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if len(*p) == 0 {
		return errors.New("unexpected model call")
	}
	next := (*p)[0]
	*p = (*p)[1:]
	return next.InvokeStreaming(ctx, req, body, out, options...)
}

// All model calls of a web search make one answer. What an earlier one cost
// stays charged when a later one fails.
func TestWebSearchAnswersThatTakeLongerThanTenMinutes(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, api := range []struct{ path, body string }{
		{"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`},
		{"/v1/responses", `"input":"hi"`},
	} {
		for _, tt := range []struct {
			name    string
			stream  bool
			plan    int // words before the search, if there is one
			words   int
			pause   time.Duration
			leaves  time.Duration
			planned time.Duration // the call that plans
			ends    time.Duration // the call that answers
			took    time.Duration
			billing string
		}{
			{name: "without a search", stream: true, words: 45, ends: 46 * time.Minute, took: 46 * time.Minute, billing: "settle"},
			{name: "long plan", stream: true, plan: 29, words: 9, planned: 30 * time.Minute, ends: 10 * time.Minute, took: 40 * time.Minute, billing: "settle, settle"},
			{name: "one hour in all", stream: true, plan: 19, words: 45, planned: 20 * time.Minute, ends: 40 * time.Minute, took: time.Hour, billing: "settle, refund 502 provider_error"},
			{name: "client leaves during the plan", stream: true, plan: 29, leaves: 14*time.Minute + time.Second, planned: 14*time.Minute + 15*time.Second, took: 14*time.Minute + 15*time.Second, billing: "refund 499 client_closed"},
			{name: "client leaves during the answer", stream: true, plan: 3, words: 45, leaves: 20*time.Minute + time.Second, planned: 4 * time.Minute, ends: 16*time.Minute + 15*time.Second, took: 20*time.Minute + 15*time.Second, billing: "settle, refund 499 client_closed"},
			{name: "client leaves just before a word", stream: true, plan: 3, words: 45, pause: 61 * time.Second, leaves: 5*time.Minute + time.Second/2, planned: 4 * time.Minute, ends: 61 * time.Second, took: 5*time.Minute + time.Second, billing: "settle, refund 499 client_closed"},
			{name: "whole, without a search", words: 45, ends: 10 * time.Minute, took: 10 * time.Minute, billing: "refund 502 provider_error"},
			{name: "whole", plan: 7, words: 8, planned: 8 * time.Minute, ends: 9 * time.Minute, took: 17 * time.Minute, billing: "settle, settle"},
		} {
			t.Run(api.path+"/"+tt.name, onTestClock(func(t *testing.T) {
				old := enclaveWebSearchClient
				enclaveWebSearchClient = &fakeResponsesWebSearcher{results: []websearch.Result{{CostMicrodollars: 7000}}}
				t.Cleanup(func() { enclaveWebSearchClient = old })
				plan, answer := &slowProvider{words: tt.plan, plans: true}, &slowProvider{words: tt.words, pause: tt.pause}
				provider := &searchingProvider{plan, answer}
				if tt.plan == 0 {
					provider = &searchingProvider{answer}
				}
				gateway, calls := slowGateway(t)
				server, client := net.Pipe()
				began := time.Now()
				done := make(chan time.Duration, 1)
				go func() {
					serveOne(t.Context(), server, registryForBearer("slow-token"), provider, nil, nil, gateway, nil)
					done <- time.Since(began)
				}()
				request := fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","stream":%t,"tools":[{"type":"web_search"}],%s}`, tt.stream, api.body)
				if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nAuthorization: Bearer slow-token\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", api.path, len(request), request); err != nil {
					t.Fatal(err)
				}
				if tt.leaves != 0 {
					time.AfterFunc(tt.leaves, func() { _ = client.Close() })
				}
				reply, _ := io.ReadAll(client)
				_ = client.Close()
				if took := <-done; took != tt.took {
					t.Errorf("the request took %s, want %s", took, tt.took)
				}
				if plan.ended != tt.planned || answer.ended != tt.ends {
					t.Errorf("planned %s, answered %s, want %s and %s", plan.ended, answer.ended, tt.planned, tt.ends)
				}
				if got := told(calls); got != tt.billing {
					t.Errorf("billing: %s, want %s", got, tt.billing)
				}
				whole := !strings.Contains(tt.billing, "refund")
				if tt.leaves == 0 && whole != (strings.Count(string(reply), "word ") >= tt.words && !strings.Contains(string(reply), "web_search_failed")) {
					t.Errorf("reply: %s", end(string(reply)))
				}
			}))
		}
	}
}

// Batch items keep the time that their provider's client gives them. Nobody
// waits on their connection, so nothing ends them when it cannot be seen.
func TestBatchItemsKeepTheirTime(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, streamed := range []bool{false, true} {
		for _, tt := range []struct {
			limit, ends time.Duration
			billing     string
		}{
			{10 * time.Minute, 10 * time.Minute, "refund 502 provider_error"},
			{50 * time.Minute, 46 * time.Minute, "settle"},
		} {
			t.Run(fmt.Sprintf("streamed=%t/%s", streamed, tt.limit), onTestClock(func(t *testing.T) {
				provider := &slowProvider{words: 45, limit: tt.limit}
				gateway, calls := slowGateway(t)
				executor := batchEnclaveExecutor{registry: registryForBearer(batchInternalBearer), backend: provider, gateway: gateway}
				body := fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"stream":%t}`, streamed)
				if _, _, _, err := executor.Execute(t.Context(), strings.Repeat("a", 64), "/v1/messages", json.RawMessage(body), "batch-item"); err != nil {
					t.Fatal(err)
				}
				if got := told(calls); got != tt.billing || provider.ended != tt.ends {
					t.Errorf("billing: %s after %s, want %s after %s", got, provider.ended, tt.billing, tt.ends)
				}
			}))
		}
	}
}
