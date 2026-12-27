package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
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
	words int           // of the answer, or less than zero for a provider that refuses
	stall int           // says nothing more after this many, if not zero
	pause time.Duration // before each word, if not a minute
	limit time.Duration // of the client, if it is not the usual one
	other bool          // has a client that is not one of streamhttp's
	plans bool          // and so ends with a web search
	waits time.Duration // before it takes the request
	calls int
	ended time.Duration // when the call was over, from its start
	err   error
}

func (p *slowProvider) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	began := time.Now()
	p.calls++
	if time.Sleep(p.waits); p.words < 0 {
		return errors.New("no")
	}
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

// slowLedger is what a fake control plane was told: "settle" or, for a refund,
// "refund status reason".
type slowLedger struct {
	mu          sync.Mutex
	open        map[string]bool // holds
	calls       []string
	check       time.Duration // how long checking a key takes
	ack         time.Duration // and answering an authorization
	bill        time.Duration // and settling
	refundsFail bool
}

func (l *slowLedger) close(hold any, call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.open, fmt.Sprint(hold))
	l.calls = append(l.calls, call)
}

// told returns all calls, and fails the test if a hold is still open.
func (l *slowLedger) told(t *testing.T) string {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.open) != 0 {
		t.Errorf("%d holds are still open", len(l.open))
	}
	return strings.Join(l.calls, ", ")
}

func slowGateway(*testing.T) (*trustedrouter.Client, *slowLedger) {
	ledger := &slowLedger{open: map[string]bool{}}
	return trustedrouter.New("http://127.0.0.1", "test-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := map[string]any{}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		data := map[string]any{"workspace_id": "ws", "api_key_hash": "key"}
		switch r.URL.Path {
		case "/internal/gateway/validate":
			time.Sleep(ledger.check)
			data["lenient"] = true
		case "/internal/gateway/authorize":
			ledger.mu.Lock()
			hold := fmt.Sprintf("auth%d", len(ledger.open)+len(ledger.calls))
			ledger.open[hold] = true
			ledger.mu.Unlock()
			select {
			case <-time.After(ledger.ack):
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			data = map[string]any{"authorization_id": hold, "workspace_id": "ws", "api_key_hash": "key", "model": "anthropic/claude-haiku-4.5",
				"endpoint_id": "anthropic/claude-haiku-4.5@anthropic/prepaid", "provider": "anthropic", "usage_type": "Credits", "limit_usage_type": "Credits",
				"route_candidates": []any{}, "additional_cost_reservation_microdollars": body["additional_cost_reservation_microdollars"]}
		case "/internal/gateway/settle":
			ledger.close(body["authorization_id"], "settle")
			time.Sleep(ledger.bill)
			data = map[string]any{"settled": true, "generation_id": "gen", "cost_microdollars": 12345, "model": "anthropic/claude-haiku-4.5", "provider": "anthropic"}
		case "/internal/gateway/refund":
			ledger.close(body["authorization_id"], fmt.Sprintf("refund %v %v", body["error_status"], body["error_type"]))
			if ledger.refundsFail {
				return nil, errors.New("the control plane is not there")
			}
			data = map[string]any{"refunded": true}
		}
		payload, err := json.Marshal(map[string]any{"data": data})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(payload)))}, err
	})}), ledger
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

// slowReply is what came of a request.
type slowReply struct {
	status int
	body   string
	err    error // of reading it
	took   time.Duration
}

// slowRequest has serveOne answer one request on a connection that stays open.
// The client closes it after hangsUp, if that is not zero, or else once it has
// the reply.
func slowRequest(t *testing.T, provider llm.Client, gateway *trustedrouter.Client, path, request string, hangsUp time.Duration) slowReply {
	t.Helper()
	t.Setenv("QUILL_KEEPALIVE", "on")
	server, client := net.Pipe()
	began := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(t.Context(), server, registryForBearer("slow-token"), provider, nil, nil, gateway, nil)
	}()
	if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nHost: gateway.test\r\nAuthorization: Bearer slow-token\r\nX-TrustedRouter-Lenient: true\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(request), request); err != nil {
		t.Fatal(err)
	}
	if hangsUp != 0 {
		time.AfterFunc(hangsUp, func() { _ = client.Close() })
	}
	var reply slowReply
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err == nil {
		var body []byte
		body, err = io.ReadAll(response.Body)
		reply.status, reply.body = response.StatusCode, string(body)
	}
	reply.err = err
	_ = client.Close()
	<-done
	reply.took = time.Since(began)
	return reply
}

// end is the part of a long reply that says how it ended.
func end(reply string) string { return reply[max(0, len(reply)-700):] }

func TestAnswersThatTakeLongerThanTenMinutes(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const never = -time.Second
	const unlimited = -time.Second
	const unseen = time.Minute + 5*time.Millisecond // twenty end between two looks at the client
	for _, api := range []struct{ name, path, body, delta, failed string }{
		{"chat", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, `"content":"word "`, `"finish_reason":"error"`},
		{"responses", "/v1/responses", `"input":"hi"`, `"delta":"word "`, "event: response.failed\n"},
		{"messages", "/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, `"text":"word "`, "event: error\n"},
	} {
		for _, tt := range []struct {
			name         string
			stream       bool
			words, stall int
			pause, limit time.Duration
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
			{name: "whole, client leaves", words: 45, leaves: 20*time.Minute + time.Second, ends: 20*time.Minute + time.Second, billing: "refund 499 client_closed", status: 499},
			{name: "whole, client leaves just before the end", words: 19, pause: unseen, leaves: 20*time.Minute + 50*time.Millisecond, ends: 20 * unseen, billing: "refund 499 client_closed", status: 499},
			{name: "whole, client left before ten minutes", words: 45, leaves: 3 * time.Minute, ends: 10 * time.Minute, billing: "refund 499 client_closed", status: 499},
			{name: "whole within ten minutes, client left", words: 8, leaves: 3 * time.Minute, ends: 9 * time.Minute, billing: "settle", status: 200},
			{name: "whole, client gets out of sight", words: 45, lost: 15 * time.Minute, ends: 15 * time.Minute, billing: "refund 504 client_unwatched", status: 504},
			{name: "whole, client gets out of sight just before the end", words: 19, pause: unseen, lost: 20*time.Minute + 50*time.Millisecond, ends: 20 * unseen, billing: "refund 504 client_unwatched", status: 504},
			{name: "whole, client cannot be watched", words: 45, leaves: never, ends: 10 * time.Minute, billing: "refund 504 client_unwatched", status: 504},
			{name: "whole, client cannot be watched, provider allows more", words: 45, limit: 15 * time.Minute, leaves: never, ends: 10 * time.Minute, billing: "refund 504 client_unwatched", status: 504},
			{name: "whole within ten minutes, client cannot be watched", words: 8, leaves: never, ends: 9 * time.Minute, billing: "settle", status: 200},
		} {
			t.Run(api.name+"/"+tt.name, onTestClock(func(t *testing.T) {
				if tt.leaves != never {
					watchedClient(t, tt.leaves, tt.lost)
				}
				provider := &slowProvider{words: tt.words, stall: tt.stall, pause: tt.pause, limit: tt.limit, other: tt.other}
				gateway, ledger := slowGateway(t)
				reply := slowRequest(t, provider, gateway, api.path, fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","stream":%t,%s}`, tt.stream, api.body), 0)
				if provider.ended != tt.ends {
					t.Errorf("the provider's call took %s, want %s (%v)", provider.ended, tt.ends, provider.err)
				}
				if billing := ledger.told(t); billing != tt.billing {
					t.Errorf("billing: %s, want %s", billing, tt.billing)
				}
				if reply.status != tt.status || reply.err != nil {
					t.Errorf("status %d, %v, want %d", reply.status, reply.err, tt.status)
				}
				words := strings.Count(reply.body, "word ")
				switch {
				case tt.billing != "settle":
					if tt.stream && strings.Count(reply.body, api.failed) != 1 || !tt.stream && !strings.Contains(reply.body, `"error":{`) {
						t.Errorf("the failure is not told: %s", end(reply.body))
					}
				case words < tt.words || strings.Contains(reply.body, `"error":{`):
					t.Errorf("%d words, want %d: %s", words, tt.words, end(reply.body))
				case tt.stream && strings.Count(reply.body, api.delta) != tt.words:
					t.Errorf("%d deltas, want %d", strings.Count(reply.body, api.delta), tt.words)
				}
			}))
		}
	}
}

// The time counts from when the gateway has the request, and not from when it is
// done with checking it. Here that takes a second.
func TestAnswersThatTakeLongerThanTenMinutesCountFromTheRequest(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, tt := range []struct {
		stream  bool
		words   int
		leaves  time.Duration
		ends    time.Duration
		billing string
	}{
		{false, 9, 10*time.Minute + time.Second/2, 10*time.Minute - time.Second/2, "refund 499 client_closed"},
		{true, 90, 0, time.Hour - time.Second, "refund 502 provider_error"},
	} {
		t.Run(fmt.Sprintf("stream=%t", tt.stream), onTestClock(func(t *testing.T) {
			old := keyLenience
			keyLenience = &keyLenienceCache{entries: map[string]keyLenienceEntry{}}
			t.Cleanup(func() { keyLenience = old })
			watchedClient(t, tt.leaves, 0)
			provider := &slowProvider{words: tt.words}
			gateway, ledger := slowGateway(t)
			ledger.check = time.Second
			slowRequest(t, provider, gateway, "/v1/chat/completions", fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","stream":%t,"nobody_knows_this":1,"messages":[{"role":"user","content":"hi"}]}`, tt.stream), 0)
			if billing := ledger.told(t); billing != tt.billing || provider.ended != tt.ends {
				t.Errorf("billing: %s after %s, want %s after %s", billing, provider.ended, tt.billing, tt.ends)
			}
		}))
	}
}

// A client that has left is not charged even if the first refund fails.
func TestRefundForAClientThatLeftIsRepeated(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const gone, unwatched, hungUp, failed = "refund 499 client_closed", "refund 504 client_unwatched", "refund 499 client_write_failed", "refund 502 provider_error"
	for _, tt := range []struct {
		name, path, body string
		leaves, lost     time.Duration // what the socket tells
		hangsUp          time.Duration // what a write tells
		billing          string
	}{
		{"chat", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, 15 * time.Minute, 0, 0, gone},
		{"chat, unwatched", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, 0, 15 * time.Minute, 0, unwatched},
		{"responses", "/v1/responses", `"input":"hi"`, 15 * time.Minute, 0, 0, gone},
		{"responses, unwatched", "/v1/responses", `"input":"hi"`, 0, 15 * time.Minute, 0, unwatched},
		{"messages", "/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 15 * time.Minute, 0, 0, gone},
		{"messages, unwatched", "/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 0, 15 * time.Minute, 0, unwatched},
		{"messages stream, provider refuses", "/v1/messages", `"stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 0, 0, 0, failed},
		{"messages stream before its start", "/v1/messages", `"stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 0, 0, time.Second, hungUp},
		{"messages stream before the first word", "/v1/messages", `"stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 0, 0, time.Second, hungUp},
		{"messages stream", "/v1/messages", `"stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 0, 0, 15 * time.Minute, hungUp},
		{"messages stream, provider fails", "/v1/messages", `"stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 0, 0, 0, failed},
		{"web search", "/v1/responses", `"input":"hi","tools":[{"type":"web_search"}]`, 15 * time.Minute, 0, 0, gone},
		{"web search, unwatched", "/v1/responses", `"input":"hi","tools":[{"type":"web_search"}]`, 0, 15 * time.Minute, 0, unwatched},
		{"web search stream", "/v1/responses", `"stream":true,"input":"hi","tools":[{"type":"web_search"}]`, 0, 0, 15 * time.Minute, gone},
	} {
		t.Run(tt.name, onTestClock(func(t *testing.T) {
			queue := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4)}
			old, oldSearch := settlementRetries, enclaveWebSearchClient
			settlementRetries, enclaveWebSearchClient = queue, &fakeResponsesWebSearcher{}
			t.Cleanup(func() { settlementRetries, enclaveWebSearchClient = old, oldSearch })
			watchedClient(t, tt.leaves, tt.lost)
			gateway, ledger := slowGateway(t)
			ledger.refundsFail = true
			provider := &slowProvider{words: 90}
			if tt.name == "messages stream, provider refuses" {
				provider.words = -1
			}
			if tt.name == "messages stream before its start" {
				provider.waits = time.Minute
			}
			slowRequest(t, provider, gateway, tt.path, `{"model":"anthropic/claude-haiku-4.5",`+tt.body+`}`, tt.hangsUp)
			if billing := ledger.told(t); billing != tt.billing || len(queue.jobs) != 1 {
				t.Fatalf("billing: %s, %d repeated, want %s", billing, len(queue.jobs), tt.billing)
			}
			job := <-queue.jobs
			if repeated := fmt.Sprintf("%s %d %s", job.kind, job.refundStatus, job.refundType); repeated != tt.billing {
				t.Errorf("repeated: %s, want %s", repeated, tt.billing)
			}
		}))
	}
}

// Nothing is missing from a chat answer once its last event is there. A client
// that hangs up right then is charged, though the reply's own end never came.
func TestClientThatLeftOnTheLastEventIsCharged(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	onTestClock(func(t *testing.T) {
		gateway, ledger := slowGateway(t)
		server, client := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			serveOne(t.Context(), server, registryForBearer("slow-token"), &slowProvider{words: 3}, nil, nil, gateway, nil)
		}()
		request := `{"model":"anthropic/claude-haiku-4.5","stream":true,"messages":[{"role":"user","content":"hi"}]}`
		if _, err := fmt.Fprintf(client, "POST /v1/chat/completions HTTP/1.1\r\nHost: gateway.test\r\nAuthorization: Bearer slow-token\r\nContent-Length: %d\r\n\r\n%s", len(request), request); err != nil {
			t.Fatal(err)
		}
		var reply strings.Builder
		for next := make([]byte, 1); !strings.HasSuffix(reply.String(), "data: [DONE]\n\n"); {
			if _, err := io.ReadFull(client, next); err != nil {
				t.Fatalf("%v after %s", err, end(reply.String()))
			}
			reply.Write(next)
		}
		_ = client.Close()
		<-done
		if billing := ledger.told(t); billing != "settle" {
			t.Errorf("billing: %s", billing)
		}
	})(t)
}

// failingOnce fails one write, as a connection does whose deadline is over.
type failingOnce struct {
	bytes.Buffer
	left int // before that write
}

func (w *failingOnce) Write(p []byte) (int, error) {
	if w.left--; w.left == -1 {
		return 0, os.ErrDeadlineExceeded
	}
	return w.Buffer.Write(p)
}

// Whatever comes after a chunk whose end is missing would be read as part of it.
func TestChunkedWriterWritesNothingAfterABrokenChunk(t *testing.T) {
	conn := &failingOnce{left: 2} // the length, the chunk and its end
	chunked := newChunkedWriter(conn)
	if n, err := chunked.Write([]byte("whole")); n != 5 || err != nil {
		t.Errorf("the client has the chunk, but: %d, %v", n, err)
	}
	if n, err := chunked.Write([]byte("next")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("next: %d, %v", n, err)
	}
	if err := chunked.Complete(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("complete: %v", err)
	}
	if got := conn.String(); got != "5\r\nwhole" {
		t.Errorf("wrote %q", got)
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
		gateway, ledger := slowGateway(t)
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
		if got := ledger.told(t); got != "refund 499 client_write_failed" {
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
		_, endWatch := limitAnswer(t.Context(), conn, true)
		defer endWatch()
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

// endlessSearcher finds nothing until its time is over.
type endlessSearcher struct{}

func (endlessSearcher) Search(ctx context.Context, _ string, _ websearch.SearchOptions) (websearch.Result, error) {
	<-ctx.Done()
	return websearch.Result{}, ctx.Err()
}

// All model calls and searches of a web search make one answer. What an earlier
// call cost stays charged when a later one fails.
func TestWebSearchAnswersThatTakeLongerThanTenMinutes(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	quarter := time.Minute / 4 // between two comments
	for _, api := range []struct{ path, body string }{
		{"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`},
		{"/v1/responses", `"input":"hi"`},
	} {
		for _, tt := range []struct {
			name         string
			stream       bool
			plan, answer *slowProvider
			search       websearch.Client
			ack, bill    time.Duration // of each authorization and settlement
			leaves       time.Duration
			unwatched    bool
			planned      time.Duration // the call that plans
			ends         time.Duration // the call that answers
			took         time.Duration
			billing      string
		}{
			{name: "without a search", stream: true, answer: &slowProvider{words: 45}, ends: 46 * time.Minute, took: 46 * time.Minute, billing: "settle"},
			{name: "without a search, client leaves just before the end", stream: true, answer: &slowProvider{words: 10, pause: 61 * time.Second}, leaves: 11*time.Minute + time.Second,
				ends: 671 * time.Second, took: 671 * time.Second, billing: "refund 499 client_closed"},
			{name: "long plan", stream: true, plan: &slowProvider{words: 29}, answer: &slowProvider{words: 9}, planned: 30 * time.Minute, ends: 10 * time.Minute, took: 40 * time.Minute, billing: "settle, settle"},
			{name: "one hour in all", stream: true, plan: &slowProvider{words: 19}, answer: &slowProvider{words: 45}, planned: 20 * time.Minute, ends: 40 * time.Minute, took: time.Hour, billing: "settle, refund 502 provider_error"},
			{name: "endless search", stream: true, plan: &slowProvider{words: 29}, answer: &slowProvider{}, search: endlessSearcher{}, planned: 30 * time.Minute, took: time.Hour, billing: "refund 502 fusion_validation_error"},
			{name: "client leaves during the plan", stream: true, plan: &slowProvider{words: 29}, answer: &slowProvider{}, leaves: 14*time.Minute + time.Second,
				planned: 14*time.Minute + quarter, took: 14*time.Minute + quarter, billing: "refund 499 client_closed"},
			{name: "client leaves during the search", stream: true, plan: &slowProvider{words: 29}, answer: &slowProvider{}, search: endlessSearcher{}, leaves: 40*time.Minute + time.Second,
				planned: 30 * time.Minute, took: 40*time.Minute + quarter, billing: "refund 499 client_closed"},
			{name: "client leaves during the authorization", stream: true, plan: &slowProvider{words: 9, pause: 67200 * time.Millisecond}, answer: &slowProvider{}, ack: 2 * time.Second, leaves: 674500 * time.Millisecond,
				planned: 672 * time.Second, took: 676 * time.Second, billing: "settle, refund 499 client_closed"},
			{name: "hour ends before the answer", stream: true, plan: &slowProvider{words: 59, pause: 59990 * time.Millisecond}, answer: &slowProvider{}, bill: 2 * time.Second,
				planned: 59*time.Minute + 59400*time.Millisecond, took: time.Hour + 1400*time.Millisecond, billing: "settle"},
			{name: "whole, client leaves before the answer", plan: &slowProvider{words: 10}, answer: &slowProvider{}, bill: 2 * time.Second, leaves: 11*time.Minute + time.Second,
				planned: 11 * time.Minute, took: 11*time.Minute + 2*time.Second, billing: "settle"},
			{name: "client leaves during the answer", stream: true, plan: &slowProvider{words: 3}, answer: &slowProvider{words: 45}, leaves: 20*time.Minute + time.Second,
				planned: 4 * time.Minute, ends: 16*time.Minute + quarter, took: 20*time.Minute + quarter, billing: "settle, refund 499 client_closed"},
			{name: "client leaves just before a word", stream: true, plan: &slowProvider{words: 3}, answer: &slowProvider{words: 45, pause: 61 * time.Second}, leaves: 5*time.Minute + time.Second/2,
				planned: 4 * time.Minute, ends: 61 * time.Second, took: 5*time.Minute + time.Second, billing: "settle, refund 499 client_closed"},
			{name: "whole", plan: &slowProvider{words: 7}, answer: &slowProvider{words: 45}, planned: 8 * time.Minute, ends: 46 * time.Minute, took: 54 * time.Minute, billing: "settle, settle"},
			{name: "whole, client leaves", plan: &slowProvider{words: 7}, answer: &slowProvider{words: 45}, leaves: 11 * time.Minute, planned: 8 * time.Minute, ends: 3 * time.Minute, took: 11 * time.Minute, billing: "settle, refund 499 client_closed"},
			{name: "whole, client leaves just before the end", plan: &slowProvider{words: 7}, answer: &slowProvider{words: 9, pause: 60010 * time.Millisecond}, leaves: 18*time.Minute + 50*time.Millisecond, planned: 8 * time.Minute, ends: 10 * 60010 * time.Millisecond, took: 18*time.Minute + 100*time.Millisecond, billing: "settle, refund 499 client_closed"},
			{name: "whole, client cannot be watched", answer: &slowProvider{words: 45, limit: time.Hour}, unwatched: true, ends: 10 * time.Minute, took: 10 * time.Minute, billing: "refund 504 client_unwatched"},
			{name: "whole within ten minutes, client cannot be watched", plan: &slowProvider{words: 2}, answer: &slowProvider{words: 5}, unwatched: true, planned: 3 * time.Minute, ends: 6 * time.Minute, took: 9 * time.Minute, billing: "settle, settle"},
		} {
			t.Run(api.path+"/"+tt.name, onTestClock(func(t *testing.T) {
				old := enclaveWebSearchClient
				enclaveWebSearchClient = &fakeResponsesWebSearcher{results: []websearch.Result{{CostMicrodollars: 7000}}}
				if tt.search != nil {
					enclaveWebSearchClient = tt.search
				}
				t.Cleanup(func() { enclaveWebSearchClient = old })
				hangsUp := tt.leaves
				if !tt.stream && !tt.unwatched {
					watchedClient(t, tt.leaves, 0)
					hangsUp = 0
				}
				answer, plan := *tt.answer, slowProvider{}
				provider := &searchingProvider{&answer}
				if tt.plan != nil {
					plan = *tt.plan
					plan.plans = true
					provider = &searchingProvider{&plan, &answer}
				}
				gateway, ledger := slowGateway(t)
				ledger.ack, ledger.bill = tt.ack, tt.bill
				reply := slowRequest(t, provider, gateway, api.path, fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","stream":%t,"tools":[{"type":"web_search"}],%s}`, tt.stream, api.body), hangsUp)
				if reply.took != tt.took {
					t.Errorf("the request took %s, want %s", reply.took, tt.took)
				}
				if plan.ended != tt.planned || answer.ended != tt.ends {
					t.Errorf("planned %s, answered %s, want %s and %s", plan.ended, answer.ended, tt.planned, tt.ends)
				}
				if (answer.calls != 0) != (tt.ends != 0) {
					t.Errorf("the answer was asked for %d times", answer.calls)
				}
				if got := ledger.told(t); got != tt.billing {
					t.Errorf("billing: %s, want %s", got, tt.billing)
				}
				if hangsUp != 0 {
					return
				}
				if reply.err != nil {
					t.Errorf("the reply does not end: %v", reply.err)
				}
				whole := tt.ends != 0 && !strings.Contains(tt.billing, "refund")
				if whole != (strings.Count(reply.body, "word ") >= answer.words && !strings.Contains(reply.body, `"error":{`)) {
					t.Errorf("reply: %s", end(reply.body))
				}
			}))
		}
	}
}

// Batch items keep the time that their provider's client gives them. Nobody
// waits on their connection, so nothing ends them when it cannot be seen.
func TestBatchItemsKeepTheirTime(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, api := range []struct{ name, path, body string }{
		{"messages", "/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`},
		{"web search", "/v1/responses", `"input":"hi","tools":[{"type":"web_search"}]`},
	} {
		for _, streamed := range []bool{false, true} {
			for _, tt := range []struct {
				limit, ends time.Duration
				billing     string
			}{
				{10 * time.Minute, 10 * time.Minute, "refund 502 provider_error"},
				{50 * time.Minute, 46 * time.Minute, "settle"},
			} {
				t.Run(fmt.Sprintf("%s/streamed=%t/%s", api.name, streamed, tt.limit), onTestClock(func(t *testing.T) {
					old := enclaveWebSearchClient
					enclaveWebSearchClient = &fakeResponsesWebSearcher{}
					t.Cleanup(func() { enclaveWebSearchClient = old })
					provider := &slowProvider{words: 45, limit: tt.limit}
					gateway, ledger := slowGateway(t)
					executor := batchEnclaveExecutor{registry: registryForBearer(batchInternalBearer), backend: provider, gateway: gateway}
					body := fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5",%s,"stream":%t}`, api.body, streamed)
					if _, _, _, err := executor.Execute(t.Context(), strings.Repeat("a", 64), api.path, json.RawMessage(body), "batch-item"); err != nil {
						t.Fatal(err)
					}
					if got := ledger.told(t); got != tt.billing || provider.ended != tt.ends {
						t.Errorf("billing: %s after %s, want %s after %s", got, provider.ended, tt.billing, tt.ends)
					}
				}))
			}
		}
	}
}
