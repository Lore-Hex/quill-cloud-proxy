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
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/websearch"
)

// slowProvider answers over HTTP with one word a minute, through the client that
// real providers have.
type slowProvider struct {
	words   int             // of the answer, or less than zero for a provider that refuses
	stall   int             // says nothing more after this many, if not zero
	pause   time.Duration   // before each word, if not a minute
	limit   time.Duration   // of the client, if it is not the usual one
	other   bool            // has a client that is not one of streamhttp's
	plans   bool            // ends with a web search
	asks    bool            // ends with a call of the function get_weather
	after   []*slowProvider // answer the calls before this one's
	hangs   bool            // keeps the connection open after its last event
	lingers time.Duration   // does so for that long
	waits   time.Duration   // before it takes the request
	edits   []string        // of what it says, as for strings.NewReplacer
	calls   int
	ended   time.Duration // when the call was over, from its start
	err     error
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
		case b.said > b.provider.words+1 && b.provider.hangs:
			<-b.ctx.Done()
			return 0, b.ctx.Err()
		case b.said > b.provider.words+1:
			time.Sleep(b.provider.lingers)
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
				if b.provider.asks {
					b.rest += sseEvents(
						`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"call_weather","name":"get_weather","input":{}}}`,
						`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"city\":\"Oslo\"}"}}`,
						`{"type":"content_block_stop","index":1}`)
				}
				b.rest += sseEvents(
					`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":`+fmt.Sprint(b.provider.words)+`}}`,
					`{"type":"message_stop"}`)
			}
		}
		b.rest = strings.NewReplacer(b.provider.edits...).Replace(b.rest)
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
	billLost    bool          // the answer to a settlement does not arrive
	refundsFail bool          // and leave the hold open
	refuses     bool          // no authorization but for the choice of a model
	heartbeat   bool          // a stream has to say what it uses, and cannot
	beats       int           // that did not get through
}

func (l *slowLedger) close(hold any, call string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, call)
	if !l.refundsFail || call == "settle" {
		delete(l.open, fmt.Sprint(hold))
	}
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

func slowGateway(t *testing.T) (*trustedrouter.Client, *slowLedger) {
	ledger := &slowLedger{open: map[string]bool{}}
	client := trustedrouter.New("http://127.0.0.1", "test-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := map[string]any{}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		data := map[string]any{"workspace_id": "ws", "api_key_hash": "key"}
		switch strings.TrimPrefix(r.URL.Path, "/v1") { // a second attempt has it
		case "/models":
			catalog := `{"data":[{"id":"anthropic/claude-haiku-4.5","trustedrouter":{"supports_chat":true,"prepaid_available":true}}]}`
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(catalog))}, nil
		case "/internal/gateway/validate":
			time.Sleep(ledger.check)
			data["lenient"] = true
		case trustedrouter.HeartbeatPath:
			ledger.mu.Lock()
			ledger.beats++
			ledger.mu.Unlock()
			return nil, errors.New("the control plane is not there")
		case "/internal/gateway/authorize":
			if ledger.refuses && body["route_type"] != polyphemusSelectRoute {
				return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"unavailable"}}`))}, nil
			}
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
			if ledger.heartbeat {
				data["stage_d"] = map[string]any{"eligible": true}
			}
			if body["route_type"] == polyphemusSelectRoute {
				data["model"], data["provider"], data["endpoint_id"] = polyphemusModel, "telluvian", "selector"
			}
		case "/internal/gateway/settle":
			ledger.close(body["authorization_id"], "settle")
			time.Sleep(ledger.bill)
			if ledger.billLost {
				return nil, errors.New("the connection is lost")
			}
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
	})})
	signer, err := receipt.NewSigner() // of heartbeats
	if err != nil {
		t.Fatal(err)
	}
	client.ConfigureStageDBoot(signer)
	return client, ledger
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
	retry  string // what x-should-retry says
	err    error  // of reading it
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
		reply.status, reply.body, reply.retry = response.StatusCode, string(body), response.Header.Get("X-Should-Retry")
	}
	reply.err = err
	_ = client.Close()
	<-done
	reply.took = time.Since(began)
	return reply
}

// saysWhy tells whether a reply with an error status fits the last refund. That
// nobody waits for the answer is no fault of the provider or of the request.
func saysWhy(body, billing string) bool {
	var reply struct {
		Error struct{ Type, Code, Source, Message string } `json:"error"`
	}
	if json.Unmarshal([]byte(body), &reply) != nil || reply.Error.Message == "" {
		return false
	}
	_, code, gone := strings.Cut(billing[strings.LastIndex(billing, " ")+1:], "client_")
	if !gone {
		return !strings.HasPrefix(reply.Error.Code, "client_")
	}
	return reply.Error.Code == "client_"+code && reply.Error.Source == "router" && (reply.Error.Type == "server_error" || reply.Error.Type == "api_error")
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
			{name: "streamed, client leaves just before the end", stream: true, words: 19, leaves: 20*time.Minute - time.Second, ends: 20 * time.Minute, billing: "refund 499 client_closed", status: 200},
			{name: "streamed within ten minutes, client left", stream: true, words: 8, leaves: 9*time.Minute - time.Second, ends: 9 * time.Minute, billing: "settle", status: 200},
			{name: "streamed, client gets out of sight", stream: true, words: 19, lost: 15 * time.Minute, ends: 20 * time.Minute, billing: "settle", status: 200},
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
					if tt.stream && strings.Count(reply.body, api.failed) != 1 || !tt.stream && !saysWhy(reply.body, tt.billing) {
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

// A refund that does not get through must not cost a settlement its place in the
// queue, or the worker's time (see refundHold). So one that ends a long answer is
// sent once, like all the others, and the hold then ends by itself. The streams of
// chat and Responses have always queued theirs.
func TestRefundsTakeNoPlaceInTheRetryQueue(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const gone, unwatched, hungUp, failed = "refund 499 client_closed", "refund 504 client_unwatched", "refund 499 client_write_failed", "refund 502 provider_error"
	const search = `"tools":[{"type":"web_search"}]`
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
		{"chat, one hour", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, 0, 0, 0, failed},
		{"responses, one hour", "/v1/responses", `"input":"hi"`, 0, 0, 0, failed},
		{"messages, one hour", "/v1/messages", `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, 0, 0, 0, failed},
		{"responses, not as asked", "/v1/responses", `"input":"hi","text":{"format":{"type":"json_schema","name":"x","schema":{"type":"object"}}}`, 0, 0, 0, "refund 502 provider_structured_output_error"},
		{"web search, one hour", "/v1/responses", `"input":"hi",` + search, 0, 0, 0, failed},
		{"web search stream, one hour", "/v1/chat/completions", `"stream":true,"messages":[{"role":"user","content":"hi"}],` + search, 0, 0, 0, failed},
		{"endless web search", "/v1/responses", `"input":"hi",` + search, 0, 0, 0, "refund 502 fusion_validation_error"},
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
			if tt.name == "responses, not as asked" {
				provider.words = 45
			}
			if tt.name == "endless web search" {
				provider.words, provider.plans = 29, true
				enclaveWebSearchClient = endlessSearcher{}
			}
			slowRequest(t, provider, gateway, tt.path, `{"model":"anthropic/claude-haiku-4.5",`+tt.body+`}`, tt.hangsUp)
			if billing := strings.Join(ledger.calls, ", "); billing != tt.billing || len(ledger.open) != 1 || len(queue.jobs) != 0 {
				t.Errorf("billing: %s, %d holds open, %d refunds wait, want %s", billing, len(ledger.open), len(queue.jobs), tt.billing)
			}
		}))
	}
}

// Nothing begins for an answer that nobody waits for any more.
func TestAnswerContextEndsAtOnceIfTheClientHasLeft(t *testing.T) {
	for range 100 {
		ctx, endWatch := limitAnswer(t.Context(), nil, true)
		answerWatchFrom(ctx).leave(errClientLeft)
		answer, cancel := answerContext(ctx)
		err := answer.Err()
		cancel()
		endWatch()
		if err == nil {
			t.Fatal("the work for the answer may still begin")
		}
	}
}

// A client that hangs up after an event knows that it is there before the
// gateway can tell: only the end of the event's chunk fails to be written. That
// ends the request, but not if it was the last event of its answer. Then nothing
// is missing, and the client is charged.
func TestClientThatHangsUpRightAfterAnEvent(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const chat, messages, search = `"messages":[{"role":"user","content":"hi"}]`, `"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`, `,"tools":[{"type":"web_search"}]`
	for _, tt := range []struct {
		name, path, body string
		provider         slowProvider
		event            string // has this
		times            int    // and is the one with that number
		ends             time.Duration
		billing          string
	}{
		{"last", "/v1/chat/completions", chat, slowProvider{words: 3}, "[DONE]", 1, 4 * time.Minute, "settle"},
		{"word", "/v1/responses", `"input":"hi"`, slowProvider{words: 45, pause: 61 * time.Second}, `"delta":"word "`, 20, 20 * 61 * time.Second, "refund 499 client_write_failed"},
		// Words of a chat go out from a buffer, so the next comment tells.
		{"word", "/v1/chat/completions", chat, slowProvider{words: 45, pause: 61 * time.Second}, "word ", 20, 20*time.Minute + 30*time.Second, "refund 499 client_write_failed"},
		{"last before the bill", "/v1/messages", messages, slowProvider{words: 3}, `"type":"content_block_stop"`, 1, 4 * time.Minute, "refund 499 client_write_failed"},
		{"last", "/v1/messages", messages, slowProvider{words: 3}, "message_stop", 2, 4 * time.Minute, "settle"},
		{"last, no reason to stop", "/v1/messages", messages, slowProvider{words: 3, edits: []string{`"stop_reason":"end_turn"`, `"stop_reason":null`}}, "message_stop", 2, 4 * time.Minute, "settle"},
		{"last, no space in the event before", "/v1/messages", messages, slowProvider{words: 3, edits: []string{"event: message_delta", "event:message_delta"}}, "message_stop", 2, 4 * time.Minute, "settle"},
		{"last, no frame", "/v1/messages", messages, slowProvider{words: 3, edits: []string{"event: message_start", "event: ping", `"type":"message_start"`, `"type":"ping"`, `"stop_reason":"end_turn"`, `"stop_reason":null`}}, "message_stop", 2, 4 * time.Minute, "settle"},
		{"text before the bill", "/v1/chat/completions", chat + search, slowProvider{words: 3}, "word ", 3, 4 * time.Minute, "refund 499 client_closed"},
		{"text before the bill", "/v1/responses", `"input":"hi"` + search, slowProvider{words: 3}, `"delta":"word word word "`, 1, 4 * time.Minute, "refund 499 client_closed"},
		{"results of a search", "/v1/responses", `"input":"hi","include":["web_search_call.action.sources"]` + search, slowProvider{words: 3, plans: true}, "https://example.com/found", 1, 4 * time.Minute, "settle"},
		{"function before the bill", "/v1/chat/completions", chat + `,"tools":[{"type":"web_search"},{"type":"function","function":{"name":"get_weather"}}]`, slowProvider{asks: true}, "Oslo", 1, time.Minute, "refund 499 client_closed"},
		{"function before the bill", "/v1/responses", `"input":"hi","tools":[{"type":"web_search"},{"type":"function","name":"get_weather"}]`, slowProvider{asks: true}, "Oslo", 1, time.Minute, "refund 499 client_closed"},
		{"function after a search, before the bill", "/v1/chat/completions", chat + `,"tools":[{"type":"web_search"},{"type":"function","function":{"name":"get_weather"}}]`, slowProvider{asks: true, after: []*slowProvider{{plans: true}}}, "Oslo", 1, time.Minute, "settle, refund 499 client_closed"},
		{"function after a search, before the bill", "/v1/responses", `"input":"hi","tools":[{"type":"web_search"},{"type":"function","name":"get_weather"}]`, slowProvider{asks: true, after: []*slowProvider{{plans: true}}}, "Oslo", 1, time.Minute, "settle, refund 499 client_closed"},
		{"comment", "/v1/chat/completions", chat, slowProvider{words: 9, pause: 4*time.Minute - time.Second}, ": keepalive", 44, 11 * time.Minute, "refund 499 client_write_failed"},
		{"comment while a web search is planned", "/v1/chat/completions", chat + search, slowProvider{words: 11, plans: true, pause: time.Minute - time.Second}, ": keepalive", 44, 11 * time.Minute, "refund 499 client_closed"},
		{"comment while a web search is planned", "/v1/responses", `"input":"hi"` + search, slowProvider{words: 11, plans: true, pause: time.Minute - time.Second}, ": keepalive", 44, 11 * time.Minute, "refund 499 client_closed"},
	} {
		t.Run(tt.path+"/"+tt.name, onTestClock(func(t *testing.T) {
			old := enclaveWebSearchClient
			enclaveWebSearchClient = &fakeResponsesWebSearcher{results: []websearch.Result{{CostMicrodollars: 7000, Sources: []websearch.Source{{URL: "https://example.com/found"}}}}}
			t.Cleanup(func() { enclaveWebSearchClient = old })
			gateway, ledger := slowGateway(t)
			server, client := net.Pipe()
			done := make(chan struct{})
			provider := tt.provider
			go func() {
				defer close(done)
				calls := searchingProvider(append(tt.provider.after, &provider))
				serveOne(t.Context(), server, registryForBearer("slow-token"), &calls, nil, nil, gateway, nil)
			}()
			request := `{"model":"anthropic/claude-haiku-4.5","stream":true,` + tt.body + `}`
			if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nHost: gateway.test\r\nAuthorization: Bearer slow-token\r\nContent-Length: %d\r\n\r\n%s", tt.path, len(request), request); err != nil {
				t.Fatal(err)
			}
			var reply strings.Builder
			// The length of a chunk ends with a line break of its own.
			for next := make([]byte, 1); !strings.HasSuffix(reply.String(), "\n\n") || strings.HasSuffix(reply.String(), "\r\n\n") || strings.Count(reply.String(), tt.event) < tt.times; {
				if _, err := io.ReadFull(client, next); err != nil {
					t.Fatalf("%v after %s", err, end(reply.String()))
				}
				reply.Write(next)
			}
			_ = client.Close()
			<-done
			if billing := ledger.told(t); billing != tt.billing || provider.calls != 1 || provider.ended != tt.ends {
				t.Errorf("billing: %s after %d calls and %s, want %s after %s", billing, provider.calls, provider.ended, tt.billing, tt.ends)
			}
		}))
	}
}

// lateConn takes a second for each write that has slow in it.
type lateConn struct {
	*scriptedConn
	slow string
}

func (c lateConn) Write(p []byte) (int, error) {
	if strings.Contains(string(p), c.slow) {
		time.Sleep(time.Second)
	}
	return c.scriptedConn.Write(p)
}

// A client can leave while the gateway writes that it searches. Then it does not
// search.
func TestNoSearchBeginsForNobody(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, tt := range []struct {
		name     string
		leaves   time.Duration
		searches int
		billing  string
	}{
		{"client stays", 2 * time.Hour, 1, "settle, settle"},
		{"client leaves", 657 * time.Second, 0, "refund 499 client_closed"},
	} {
		t.Run(tt.name, onTestClock(func(t *testing.T) {
			searcher := &fakeResponsesWebSearcher{results: []websearch.Result{{CostMicrodollars: 7000}}}
			old := enclaveWebSearchClient
			enclaveWebSearchClient = searcher
			t.Cleanup(func() { enclaveWebSearchClient = old })
			watchedClient(t, tt.leaves, 0)
			gateway, ledger := slowGateway(t)
			plan := &slowProvider{words: 10, pause: 59700 * time.Millisecond, plans: true} // 656.7 seconds
			request := `{"model":"anthropic/claude-haiku-4.5","stream":true,"tools":[{"type":"web_search"}],"input":"hi"}`
			conn := lateConn{newScriptedConn(fmt.Sprintf("POST /v1/responses HTTP/1.1\r\nAuthorization: Bearer slow-token\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(request), request), nil), "response.web_search_call.searching"}
			serveOne(t.Context(), conn, registryForBearer("slow-token"), &searchingProvider{plan, &slowProvider{words: 1}}, nil, nil, gateway, nil)
			if billing := ledger.told(t); len(searcher.queries) != tt.searches || billing != tt.billing {
				t.Errorf("%d searches, billing: %s, want %d and %s", len(searcher.queries), billing, tt.searches, tt.billing)
			}
		}))
	}
}

// Polyphemus bills the selection of a model before that model answers. So every
// error after it has to say that another try costs that again.
func TestPaidSelectionIsNotRepeated(t *testing.T) {
	const schema = `,"text":{"format":{"type":"json_schema","name":"x","schema":{"type":"object"}}}`
	for _, tt := range []struct {
		name    string
		model   string // Polyphemus, if not set
		more    string // of the request
		words   int
		lacks   string // what the control plane does not do
		broken  bool   // no model can be selected
		watched bool
		status  int
		retry   string
		billing string
	}{
		{name: "client cannot be watched", words: 45, status: 504, retry: "false", billing: "settle, refund 504 client_unwatched"},
		{name: "longer than an hour", words: 90, watched: true, status: 502, retry: "false", billing: "settle, refund 502 provider_error"},
		{name: "provider refuses", words: -1, status: 502, retry: "false", billing: "settle, refund 502 provider_error"},
		{name: "streamed, provider refuses", more: `,"stream":true`, words: -1, status: 502, retry: "false", billing: "settle, refund 502 provider_error"},
		{name: "answer is not authorized", lacks: "authorize", status: 503, retry: "false", billing: "settle"},
		{name: "streamed, no heartbeat", more: `,"stream":true`, words: 3, lacks: "heartbeat", status: 503, retry: "false", billing: "settle, refund 503 heartbeat_unavailable"},
		{name: "answer has another form", more: schema, words: 3, status: 502, retry: "false", billing: "settle, refund 502 provider_structured_output_error"},
		{name: "long answer has another form", more: schema, words: 12, watched: true, status: 502, retry: "false", billing: "settle, refund 502 provider_structured_output_error"},
		{name: "bill of the selection is lost", lacks: "settle", status: 502, retry: "false", billing: "settle"},
		{name: "nothing is selected", words: -1, broken: true, status: 502, billing: "refund 502 model_selection_failed, refund 502 provider_error"},
		{name: "no selection", model: "anthropic/claude-haiku-4.5", words: 45, status: 504, billing: "refund 504 client_unwatched"},
	} {
		t.Run(tt.name, onTestClock(func(t *testing.T) {
			t.Setenv("QUILL_USAGE_HEARTBEAT", map[bool]string{true: "on", false: "off"}[tt.lacks == "heartbeat"])
			old := enclaveModelSelector
			t.Cleanup(func() { enclaveModelSelector = old })
			enclaveModelSelector = selectionStub(func(context.Context, string, llm.SelectionControls, string) (*llm.ModelSelection, error) {
				if tt.broken {
					return nil, errors.New("the selector is not there")
				}
				return &llm.ModelSelection{Model: "anthropic/claude-haiku-4.5"}, nil
			})
			if tt.watched {
				watchedClient(t, 2*time.Hour, 0)
			}
			gateway, ledger := slowGateway(t)
			ledger.refuses, ledger.heartbeat, ledger.billLost = tt.lacks == "authorize", tt.lacks == "heartbeat", tt.lacks == "settle"
			reply := slowRequest(t, &slowProvider{words: tt.words}, gateway, "/v1/responses", fmt.Sprintf(`{"model":%q,"input":"hi","max_output_tokens":2048%s}`, cmp.Or(tt.model, polyphemusModel), tt.more), 0)
			if billing := ledger.told(t); reply.err != nil || reply.status != tt.status || reply.retry != tt.retry || billing != tt.billing {
				t.Errorf("%d, x-should-retry: %q, billing: %s, %v, %s", reply.status, reply.retry, billing, reply.err, end(reply.body))
			}
			if (ledger.beats != 0) != ledger.heartbeat {
				t.Errorf("%d heartbeats", ledger.beats)
			}
		}))
	}
}

// The comments of a stream stop before its last event, even if the client takes so
// long to read that one that the next comment is due.
func TestNoCommentFollowsTheLastEvent(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, tt := range []struct{ name, path, body string }{
		{"chat", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`},
		{"responses", "/v1/responses", `"input":"hi"`},
		{"chat web search", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search"}]`},
		{"responses web search", "/v1/responses", `"input":"hi","tools":[{"type":"web_search"}]`},
	} {
		for _, words := range []int{3, -1} { // -1 fails
			t.Run(fmt.Sprintf("%s/%d", tt.name, words), onTestClock(func(t *testing.T) {
				old := enclaveWebSearchClient
				enclaveWebSearchClient = &fakeResponsesWebSearcher{}
				t.Cleanup(func() { enclaveWebSearchClient = old })
				gateway, ledger := slowGateway(t)
				server, client := net.Pipe()
				done := make(chan struct{})
				go func() {
					defer close(done)
					serveOne(t.Context(), server, registryForBearer("slow-token"), &slowProvider{words: words, waits: 20 * time.Second}, nil, nil, gateway, nil)
				}()
				request := `{"model":"anthropic/claude-haiku-4.5","stream":true,` + tt.body + `}`
				if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nAuthorization: Bearer slow-token\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", tt.path, len(request), request); err != nil {
					t.Fatal(err)
				}
				var reply strings.Builder
				next, waited := make([]byte, 1), false
				for {
					if _, err := io.ReadFull(client, next); err != nil {
						break
					}
					reply.Write(next)
					if !waited && strings.HasSuffix(reply.String(), "[DONE]\n\n") {
						waited = true
						time.Sleep(16 * time.Second)
					}
				}
				<-done
				if _, after, _ := strings.Cut(reply.String(), "[DONE]\n\n"); after != "\r\n0\r\n\r\n" && (waited || words > 0) {
					t.Errorf("the reply ends with %q", end(reply.String()))
				}
				if billing := ledger.told(t); (billing == "settle") != (words > 0) {
					t.Errorf("billing: %s", billing)
				}
			}))
		}
	}
}

// The model may think in silence until its tokens are used up. A client that has
// left in the meantime has got nothing, and pays nothing.
func TestClientThatLeavesWhileNothingIsSaid(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for path, body := range map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"include_reasoning":false,"stream_options":{"include_usage":true}`,
		"/v1/responses":        `"input":"hi","reasoning":{"exclude":true}`,
		"/v1/messages":         `"messages":[{"role":"user","content":"hi"}],"max_tokens":64`,
	} {
		edits := onlyThinks
		if path == "/v1/messages" {
			edits = []string{sseEvents(`{"type":"content_block_stop","index":0}`), "", `"text":"word "`, `"text":""`} // its reasoning is never hidden
		}
		for _, tt := range []struct {
			pause, leaves time.Duration // the last comment is written after eleven minutes
			billing       string
		}{
			{61 * time.Second, 11*time.Minute + time.Second, "refund 499 client_write_failed"},
			{60017 * time.Millisecond, 11*time.Minute + 100*time.Millisecond, "refund 499 client_write_failed"},
			{61 * time.Second, 0, "settle"},
		} {
			t.Run(fmt.Sprint(path, "/", tt.leaves), onTestClock(func(t *testing.T) {
				gateway, ledger := slowGateway(t)
				provider := &slowProvider{words: 10, pause: tt.pause, edits: edits}
				reply := slowRequest(t, provider, gateway, path, `{"model":"anthropic/claude-haiku-4.5","stream":true,`+body+`}`, tt.leaves)
				if billing := ledger.told(t); billing != tt.billing || reply.took != 11*tt.pause || strings.Contains(reply.body, "word ") {
					t.Errorf("billing: %s after %s, want %s: %s", billing, reply.took, tt.billing, end(reply.body))
				}
			}))
		}
	}
}

// A call of a function may be complete long before the provider ends its answer,
// and then nothing is written in between.
func TestClientThatLeavesAfterACallOfItsFunction(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const tool = `"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}`
	for path, body := range map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{` + tool + `}}]`,
		"/v1/responses":        `"input":"hi","tools":[{"type":"function",` + tool + `}]`,
	} {
		for leaves, want := range map[time.Duration]string{0: "settle", 11*time.Minute + time.Second: "refund 499 client_write_failed"} {
			t.Run(fmt.Sprint(path, "/", leaves), onTestClock(func(t *testing.T) {
				gateway, ledger := slowGateway(t)
				provider := streamingProviderFunc(func(_ context.Context, out io.Writer, _ llm.InvokeOptions) error {
					upstreamerror.Open(out)
					for _, part := range []struct {
						pause  time.Duration
						events string
					}{
						{0, sseEvents(`{"type":"message_start","message":{"id":"msg_up","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":20,"output_tokens":1}}}`)},
						{11 * time.Minute, sseEvents(
							`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_weather","name":"get_weather","input":{}}}`,
							`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"city\":\"Oslo\"}"}}`,
							`{"type":"content_block_stop","index":0}`)},
						{5 * time.Second, sseEvents(`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}`, `{"type":"message_stop"}`)},
					} {
						time.Sleep(part.pause)
						if _, err := io.WriteString(out, part.events); err != nil {
							return err
						}
					}
					return nil
				})
				reply := slowRequest(t, provider, gateway, path, `{"model":"anthropic/claude-haiku-4.5","stream":true,`+body+`}`, leaves)
				if billing := ledger.told(t); billing != want || reply.took != 11*time.Minute+5*time.Second || !strings.Contains(reply.body, "Oslo") {
					t.Errorf("billing: %s after %s, want %s: %s", billing, reply.took, want, end(reply.body))
				}
			}))
		}
	}
}

// A Messages stream is billed before its last event, however it ends. So its
// client is always looked for first, and nothing that happens after the last event
// takes the bill back.
func TestMessagesStreamIsBilledBeforeItsLastEvent(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	noReason := []string{`"stop_reason":"end_turn"`, `"stop_reason":null`}
	const stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for _, tt := range []struct {
		name   string
		edits  []string
		silent bool // the provider sends pings instead of words
		stops  bool // the reply ends with message_stop
	}{
		{"usual", nil, false, true},
		{"no reason to stop", noReason, false, true},
		{"no last event", []string{stop, ""}, false, true},
		{"neither", append([]string{stop, ""}, noReason...), false, false},
		{"an end that the relay does not read", append([]string{stop, ""}, "event: message_delta", "event:message_delta"), false, false},
		{"neither, and no words", append([]string{stop, ""}, noReason...), true, false},
	} {
		if tt.silent {
			tt.edits = append(tt.edits, "event: content_block_delta\n", "event: ping\n", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"word "}}`, `{"type":"ping"}`)
		}
		for _, leaves := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/leaves=%t", tt.name, leaves), onTestClock(func(t *testing.T) {
				want := "settle"
				if leaves {
					watchedClient(t, 11*time.Minute, 0)
					want = "refund 499 client_closed"
				}
				gateway, ledger := slowGateway(t)
				provider := &slowProvider{words: 19, edits: tt.edits, hangs: tt.stops && tt.name != "no last event"}
				reply := slowRequest(t, provider, gateway, "/v1/messages", `{"model":"anthropic/claude-haiku-4.5","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`, 0)
				if billing := ledger.told(t); billing != want || reply.took != 20*time.Minute {
					t.Errorf("billing: %s after %s, want %s", billing, reply.took, want)
				}
				if stops := strings.Count(reply.body, `{"type":"message_stop"}`); !leaves && (reply.err != nil || strings.Contains(reply.body, `"type":"error"`) || (stops == 1) != tt.stops ||
					strings.Contains(reply.body, "word ") == tt.silent || tt.stops && !strings.Contains(reply.body, `"output_tokens":19`)) {
					t.Errorf("%v, %s", reply.err, end(reply.body))
				}
			}))
		}
	}
}

// A client may read the end of a Messages stream in an event that the relay does
// not read as one. It has the whole answer then: it need not wait for the end of
// the connection to pay for it, and nothing may follow.
func TestMessagesStreamWithAnUnusualLastEvent(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	const stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	const noNames = "event: message_start\n,,event: message_delta\n,,event: message_stop\n,"
	for _, tt := range []struct {
		name  string
		edits []string
	}{
		{"no space", []string{"event: message_", "event:message_"}},
		{"no space in the last one", []string{"event: message_stop", "event:message_stop"}},
		{"no names", strings.Split(noNames, ",")},
		{"no names, escaped", append(strings.Split(noNames, ","), `{"type":"message_stop"}`, `{"type":"message\u005fstop"}`)},
		{"the last of two in crlf", []string{"event: message_delta", "event:message_delta", stop, "event: ping\r\ndata: {\"type\":\"ping\"}\r\n\r\nevent:message_stop\r\ndata: {\"type\":\"message_stop\"}\r\n\r\n\n\n"}},
	} {
		for _, then := range []struct {
			name         string
			leaves, lost time.Duration // for watchedClient
			hangs        bool
			billing      string
		}{
			{"stays", 0, 0, false, "settle"},
			{"leaves", 10*time.Minute + 2250*time.Millisecond, 0, false, "settle"},
			{"cannot be looked at", 0, time.Minute, false, "settle"},
			{"stays, provider says nothing more", 0, 0, true, "refund 502 provider_error"}, // as ever
		} {
			t.Run(tt.name+"/"+then.name, onTestClock(func(t *testing.T) {
				watchedClient(t, then.leaves, then.lost)
				gateway, ledger := slowGateway(t)
				ledger.ack = 2 * time.Second
				provider := &slowProvider{words: 9, edits: tt.edits, hangs: then.hangs, lingers: 500 * time.Millisecond}
				reply := slowRequest(t, provider, gateway, "/v1/messages", `{"model":"anthropic/claude-haiku-4.5","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`, then.leaves)
				if billing := ledger.told(t); billing != then.billing {
					t.Errorf("billing: %s, want %s", billing, then.billing)
				}
				var last []string // what a client reads after the words
				for _, block := range strings.Split(strings.ReplaceAll(reply.body, "\r\n", "\n"), "\n\n") {
					var event struct {
						Type  string
						Delta struct {
							StopReason string `json:"stop_reason"`
						}
						Usage struct {
							OutputTokens int `json:"output_tokens"`
						}
					}
					_, data, _ := strings.Cut(block, "data: ")
					if json.Unmarshal([]byte(data), &event) == nil && (event.Type == "message_delta" || event.Type == "message_stop" || event.Type == "error") {
						last = append(last, strings.TrimSpace(fmt.Sprintf("%s %s %d", event.Type, event.Delta.StopReason, event.Usage.OutputTokens)))
					}
				}
				want := []string{"message_delta end_turn 9", "message_stop  0"}
				if tt.name == "no space in the last one" { // the relay holds the first one back until the end
					want = []string{"message_stop  0", "message_delta end_turn 9", "message_stop  0"}
				}
				switch {
				case then.hangs && len(want) == 3:
					want = []string{"message_stop  0", "error  0"}
				case then.hangs:
					want = append(want, "error  0")
				case then.leaves != 0 && len(want) == 3: // it has left by the end
					want = want[:1]
				}
				if strings.Count(reply.body, "word ") != 9 || strings.Contains(reply.body, ": keepalive") || !slices.Equal(last, want) {
					t.Errorf("%q, want %q: %s", last, want, end(reply.body))
				}
			}))
		}
	}
	// The end is missing: neither the stop nor the answer is whole.
	t.Run("cut off", onTestClock(func(t *testing.T) {
		gateway, ledger := slowGateway(t)
		provider := &slowProvider{words: 3, edits: []string{stop, strings.TrimSpace(strings.Replace(stop, " ", "", 1))}, hangs: true}
		slowRequest(t, provider, gateway, "/v1/messages", `{"model":"anthropic/claude-haiku-4.5","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`, 0)
		if billing := ledger.told(t); billing != "refund 502 provider_error" {
			t.Errorf("billing: %s", billing)
		}
	}))
}

// Claude's own web search has been paid for by the time that anyone knows of it.
func TestClaudeSearchIsChargedThoughTheClientHasLeft(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for tools, want := range map[string]string{
		`,"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":1}]`: "settle",
		``: "refund 499 client_closed",
	} {
		t.Run(want, onTestClock(func(t *testing.T) {
			watchedClient(t, 11*time.Minute, 0)
			gateway, ledger := slowGateway(t)
			slowRequest(t, &slowProvider{words: 19}, gateway, "/v1/messages", `{"model":"anthropic/claude-haiku-4.5","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]`+tools+`}`, 0)
			if billing := ledger.told(t); billing != want {
				t.Errorf("billing: %s, want %s", billing, want)
			}
		}))
	}
}

// failingOnce fails one write, as a connection does whose deadline is over.
type failingOnce struct {
	bytes.Buffer
	left  int // before that write
	takes int // bytes of it
}

func (w *failingOnce) Write(p []byte) (int, error) {
	if w.left--; w.left == -1 {
		n, _ := w.Buffer.Write(p[:w.takes])
		return n, os.ErrDeadlineExceeded
	}
	return w.Buffer.Write(p)
}

// Whatever comes after a chunk that is not whole would be read as part of it.
func TestChunkedWriterWritesNothingAfterABrokenChunk(t *testing.T) {
	const event, last = "data: 1\n\n", "data: 1\n\ndata: [DONE]\n\n"
	for _, tt := range []struct {
		name, payload string
		conn          failingOnce
		n             int
		err           error
		wire          string
	}{
		{"length", event, failingOnce{left: 0, takes: 1}, 0, os.ErrDeadlineExceeded, "9"},
		{"payload", event, failingOnce{left: 1, takes: 4}, 4, os.ErrDeadlineExceeded, "9\r\ndata"},
		{"end", event, failingOnce{left: 2, takes: 1}, len(event), os.ErrDeadlineExceeded, "9\r\n" + event + "\r"},
		{"end of the last event", last, failingOnce{left: 2}, len(last), nil, "17\r\n" + last},
	} {
		t.Run(tt.name, func(t *testing.T) {
			chunked := newChunkedWriter(&tt.conn)
			if n, err := chunked.Write([]byte(tt.payload)); n != tt.n || !errors.Is(err, tt.err) {
				t.Errorf("%d, %v, want %d, %v", n, err, tt.n, tt.err)
			}
			if n, err := chunked.Write([]byte("next")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("next: %d, %v", n, err)
			}
			if err := chunked.Complete(); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("complete: %v", err)
			}
			if got := tt.conn.String(); got != tt.wire {
				t.Errorf("wrote %q, want %q", got, tt.wire)
			}
		})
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

// slowSearcher finds something after that long.
type slowSearcher time.Duration

func (s slowSearcher) Search(context.Context, string, websearch.SearchOptions) (websearch.Result, error) {
	time.Sleep(time.Duration(s))
	return websearch.Result{CostMicrodollars: 7000}, nil
}

// onlyThinks makes a slowProvider run out of tokens before it says anything.
var onlyThinks = []string{`"type":"text","text":`, `"type":"thinking","thinking":`, `"type":"text_delta","text":`, `"type":"thinking_delta","thinking":`, `"end_turn"`, `"max_tokens"`}

// All model calls and searches of a web search make one answer. What an earlier
// call cost stays charged when a later one fails.
func TestWebSearchAnswersThatTakeLongerThanTenMinutes(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	quarter := time.Minute / 4 // between two comments
	for _, api := range []struct {
		path, body, tool string
		unthought        string // asks for an answer without thoughts
		oslo             int    // how often a call of the function is there
		done, failed     string
	}{
		{"/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`, `{"type":"function","function":{"name":"get_weather"}}`, `,"include_reasoning":false`, 1, `"finish_reason":"`, `"code":"web_search_failed"`},
		{"/v1/responses", `"input":"hi"`, `{"type":"function","name":"get_weather"}`, `,"reasoning":{"exclude":true}`, 3, "event: response.completed\n", "event: response.failed\n"},
	} {
		for _, tt := range []struct {
			name         string
			stream       bool
			plan, answer *slowProvider
			search       websearch.Client
			ack, bill    time.Duration // of each authorization and settlement
			billLost     bool
			leaves       time.Duration
			unwatched    bool
			looked       bool          // the gateway sees at once that the client of a stream has left
			unsearched   bool          // nothing may be searched
			unthought    bool          // the request does not want to have the thoughts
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
			{name: "client leaves between two comments of the plan", stream: true, plan: &slowProvider{words: 10, pause: 61 * time.Second}, answer: &slowProvider{}, leaves: 11*time.Minute + time.Second,
				planned: 671 * time.Second, took: 671 * time.Second, unsearched: true, billing: "refund 499 client_closed"},
			{name: "client leaves between two comments of a short plan", stream: true, plan: &slowProvider{pause: 70 * time.Second}, answer: &slowProvider{}, leaves: time.Minute + time.Second,
				planned: 70 * time.Second, took: 70 * time.Second, unsearched: true, billing: "refund 499 client_closed"},
			{name: "client leaves right after a comment of the plan", stream: true, plan: &slowProvider{words: 10, pause: 60017 * time.Millisecond}, answer: &slowProvider{}, leaves: 11*time.Minute + 100*time.Millisecond,
				planned: 660187 * time.Millisecond, took: 660187 * time.Millisecond, unsearched: true, billing: "refund 499 client_closed"},
			{name: "client leaves right after a comment of an answer without text", stream: true, answer: &slowProvider{words: 10, pause: 60017 * time.Millisecond, edits: onlyThinks}, unthought: true, leaves: 11*time.Minute + 100*time.Millisecond,
				ends: 660187 * time.Millisecond, took: 660187 * time.Millisecond, billing: "refund 499 client_closed"},
			{name: "client leaves, but writing still works", stream: true, looked: true, plan: &slowProvider{words: 10, pause: 61 * time.Second}, answer: &slowProvider{}, leaves: 11*time.Minute + time.Second,
				planned: 671 * time.Second, took: 671 * time.Second, unsearched: true, billing: "refund 499 client_closed"},
			{name: "client leaves between two comments of the search", stream: true, plan: &slowProvider{}, answer: &slowProvider{}, search: slowSearcher(70 * time.Second), leaves: 2*time.Minute + time.Second,
				planned: time.Minute, took: 130 * time.Second, billing: "refund 499 client_closed"},
			{name: "client leaves between two comments of an answer without text", stream: true, answer: &slowProvider{words: 10, pause: 61 * time.Second, edits: onlyThinks}, unthought: true, leaves: 11*time.Minute + time.Second,
				ends: 671 * time.Second, took: 671 * time.Second, billing: "refund 499 client_closed"},
			{name: "answer without text", stream: true, answer: &slowProvider{words: 10, pause: 61 * time.Second, edits: onlyThinks}, unthought: true, ends: 671 * time.Second, took: 671 * time.Second, billing: "settle"},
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
			{name: "function without a search", stream: true, answer: &slowProvider{asks: true, pause: 70 * time.Second}, ends: 70 * time.Second, took: 70 * time.Second, billing: "settle"},
			{name: "function without a search, client leaves", stream: true, answer: &slowProvider{asks: true, pause: 70 * time.Second}, leaves: time.Minute + time.Second,
				ends: 70 * time.Second, took: 70 * time.Second, billing: "refund 499 client_closed"},
			{name: "function", stream: true, plan: &slowProvider{}, answer: &slowProvider{asks: true, pause: 70 * time.Second}, planned: time.Minute, ends: 70 * time.Second, took: 130 * time.Second, billing: "settle, settle"},
			{name: "function, client leaves", stream: true, plan: &slowProvider{}, answer: &slowProvider{asks: true, pause: 70 * time.Second}, leaves: 2*time.Minute + time.Second,
				planned: time.Minute, ends: 70 * time.Second, took: 130 * time.Second, billing: "settle, refund 499 client_closed"},
			{name: "whole, function", plan: &slowProvider{}, answer: &slowProvider{asks: true}, planned: time.Minute, ends: time.Minute, took: 2 * time.Minute, billing: "settle, settle"},
			{name: "whole", plan: &slowProvider{words: 7}, answer: &slowProvider{words: 45}, planned: 8 * time.Minute, ends: 46 * time.Minute, took: 54 * time.Minute, billing: "settle, settle"},
			{name: "whole, client leaves", plan: &slowProvider{words: 7}, answer: &slowProvider{words: 45}, leaves: 11 * time.Minute, planned: 8 * time.Minute, ends: 3 * time.Minute, took: 11 * time.Minute, billing: "settle, refund 499 client_closed"},
			{name: "whole, client leaves just before the end", plan: &slowProvider{words: 7}, answer: &slowProvider{words: 9, pause: 60010 * time.Millisecond}, leaves: 18*time.Minute + 50*time.Millisecond, planned: 8 * time.Minute, ends: 10 * 60010 * time.Millisecond, took: 18*time.Minute + 100*time.Millisecond, billing: "settle, refund 499 client_closed"},
			{name: "whole, client cannot be watched", answer: &slowProvider{words: 45, limit: time.Hour}, unwatched: true, ends: 10 * time.Minute, took: 10 * time.Minute, billing: "refund 504 client_unwatched"},
			{name: "whole, client cannot be watched after a search", plan: &slowProvider{words: 4}, answer: &slowProvider{words: 45, limit: time.Hour}, unwatched: true, planned: 5 * time.Minute, ends: 5 * time.Minute, took: 10 * time.Minute, billing: "settle, refund 504 client_unwatched"},
			{name: "whole, bill of the plan is lost", plan: &slowProvider{words: 10}, answer: &slowProvider{}, billLost: true, planned: 11 * time.Minute, took: 11 * time.Minute, billing: "settle"},
			{name: "whole, one hour in all", plan: &slowProvider{words: 19}, answer: &slowProvider{words: 45}, planned: 20 * time.Minute, ends: 40 * time.Minute, took: time.Hour, billing: "settle, refund 502 provider_error"},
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
				if !tt.stream && !tt.unwatched || tt.looked {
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
				ledger.ack, ledger.bill, ledger.billLost = tt.ack, tt.bill, tt.billLost
				body := api.body
				if tt.unthought {
					body += api.unthought
				}
				reply := slowRequest(t, provider, gateway, api.path, fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5","stream":%t,"tools":[{"type":"web_search"},%s],%s}`, tt.stream, api.tool, body), hangsUp)
				if searcher, ok := enclaveWebSearchClient.(*fakeResponsesWebSearcher); ok && tt.unsearched && len(searcher.queries) != 0 {
					t.Error("searched for a client that had left")
				}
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
				words := answer.words
				if tt.unthought {
					words = 0
				}
				said := reply.body
				if tt.stream && api.path == "/v1/responses" { // the last events repeat it
					said = strings.Join(regexp.MustCompile(`event: response\.output_text\.delta\ndata: .*`).FindAllString(said, -1), "")
				}
				if whole != (strings.Count(said, "word ") >= words && !strings.Contains(reply.body, `"error":{`)) {
					t.Errorf("reply: %s", end(reply.body))
				}
				if !whole && !tt.stream && reply.status < 400 || !whole && !tt.stream && strings.Contains(tt.billing, "refund") && !saysWhy(reply.body, tt.billing) {
					t.Errorf("the failure is not told: %d, %s", reply.status, reply.body)
				}
				if want := map[bool]string{true: "false"}[!whole && !tt.stream && strings.HasPrefix(tt.billing, "settle")]; reply.retry != want {
					t.Errorf("x-should-retry: %q, want %q", reply.retry, want) // it would cost again
				}
				if tt.stream {
					// One event ends the reply, and one mark after it.
					want := map[bool]int{true: 1}
					last := reply.body[strings.LastIndex(strings.TrimSuffix(reply.body, "\n\ndata: [DONE]\n\n"), "\n\n")+2:]
					if !strings.HasSuffix(reply.body, "\n\ndata: [DONE]\n\n") || strings.Count(reply.body, "[DONE]") != 1 || !strings.Contains(last, map[bool]string{true: api.done, false: api.failed}[whole]) ||
						strings.Count(reply.body, api.done) != want[whole] || strings.Count(reply.body, api.failed) != want[!whole] {
						t.Errorf("the reply does not end as it should: %s", end(reply.body))
					}
				}
				if calls := strings.Count(reply.body, "Oslo"); answer.asks && calls != map[bool]int{true: api.oslo, false: 1}[tt.stream] || !answer.asks && calls != 0 {
					t.Errorf("%d function calls: %s", calls, end(reply.body))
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
				words            int
				limit, ack, ends time.Duration
				billing          string
			}{
				{45, 10 * time.Minute, 0, 10 * time.Minute, "refund 502 provider_error"},
				{45, 50 * time.Minute, 0, 46 * time.Minute, "settle"},
				{59, 2 * time.Hour, 2 * time.Second, 60 * time.Minute, "settle"}, // over an hour in all
			} {
				t.Run(fmt.Sprintf("%s/streamed=%t/%s", api.name, streamed, tt.limit), onTestClock(func(t *testing.T) {
					old := enclaveWebSearchClient
					enclaveWebSearchClient = &fakeResponsesWebSearcher{}
					t.Cleanup(func() { enclaveWebSearchClient = old })
					provider := &slowProvider{words: tt.words, limit: tt.limit}
					gateway, ledger := slowGateway(t)
					ledger.ack = tt.ack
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

// A batch item with a web search is two calls. Neither has ever had to be over
// by a time that counts from the start of the item.
func TestBatchItemOfTwoLongCalls(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for path, input := range map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}]`,
		"/v1/responses":        `"input":"hi"`,
	} {
		for _, streamed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/streamed=%t", path, streamed), onTestClock(func(t *testing.T) {
				old := enclaveWebSearchClient
				enclaveWebSearchClient = &fakeResponsesWebSearcher{results: []websearch.Result{{CostMicrodollars: 7000}}}
				t.Cleanup(func() { enclaveWebSearchClient = old })
				calls := searchingProvider{{plans: true, words: 49, limit: time.Hour}, {words: 49, limit: time.Hour}}
				gateway, ledger := slowGateway(t)
				executor := batchEnclaveExecutor{registry: registryForBearer(batchInternalBearer), backend: &calls, gateway: gateway}
				began := time.Now()
				body := fmt.Sprintf(`{"model":"anthropic/claude-haiku-4.5",%s,"tools":[{"type":"web_search"}],"stream":%t}`, input, streamed)
				status, _, reply, err := executor.Execute(t.Context(), strings.Repeat("a", 64), path, json.RawMessage(body), "batch-item")
				want := 49
				if streamed && path == "/v1/responses" {
					want = 5 * 49 // in pieces, and whole at the end of the text, its part, its item and the response
				}
				if words := strings.Count(string(reply), "word "); err != nil || status != 200 || words != want {
					t.Errorf("%d, %v, %d words, %s", status, err, words, end(string(reply)))
				}
				if billing := ledger.told(t); billing != "settle, settle" || time.Since(began) < deliveryLimit {
					t.Errorf("billing: %s after %s", billing, time.Since(began))
				}
			}))
		}
	}
}
