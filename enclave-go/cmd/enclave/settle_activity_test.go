package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// A settle with a ticket says of its request what the settle without one says,
// where the request's authorization allows it. Where it doesn't, it says what it
// used and nothing else, as before.
func TestSettleWithATicketSaysWhoAsked(t *testing.T) {
	for _, route := range []struct{ name, path, body string }{
		{"chat.completions", "/v1/chat/completions", `{"model":"openai/billing-v1","stream":%t,"user":"user-7","metadata":%s,"messages":[{"role":"user","content":"private prompt"}]}`},
		{"responses", "/v1/responses", `{"model":"openai/billing-v1","stream":%t,"user":"user-7","metadata":%s,"input":"private prompt"}`},
		{"messages", "/v1/messages", `{"model":"openai/billing-v1","stream":%t,"metadata":%s,"max_tokens":32,"messages":[{"role":"user","content":"private prompt"}]}`},
	} {
		for _, stream := range []bool{false, true} {
			for _, monitor := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/stream=%t/monitor=%t", route.name, stream, monitor), onTestClock(func(t *testing.T) {
					metadata := `{}`
					if monitor {
						metadata = `{"trustedrouter_synthetic":"true"}`
					}
					call := activityCall{route: route.name, path: route.path, body: fmt.Sprintf(route.body, stream, metadata), stream: stream}
					older, _ := call.settle(t, "")
					plain, _ := call.settle(t, `null`)
					with, id := call.settle(t, `true`)

					want := map[string]any{
						"v": 1.0, "app": "Example App", "finish_reason": "stop", "elapsed_ms": 1500.0,
						"http_referer": "https://app.example/chat?of=1", "app_categories": []any{"cli-agent", "chat"}, "gateway_request_id": id,
						"client": map[string]any{"v": 1.0, "source": "stainless", "sdk": "openai-python", "sdk_version": "1.2.3", "lang": "python", "os": "linux", "arch": "arm64", "attempt": 1.0},
					}
					if route.name != "messages" { // whose settle has never said these two
						want["user"], want["session_id"] = "user-7", "session-7"
					}
					if stream {
						want["first_token_ms"] = 300.0
					}
					if monitor {
						want["synthetic"] = true
					}
					if got := with["activity"]; !reflect.DeepEqual(got, want) {
						t.Fatalf("the settle says\n%v\nwant\n%v", got, want)
					}
					// The older wire says the same, each in its own words.
					if older["user"] != want["user"] || older["session_id"] != want["session_id"] {
						t.Errorf("the older wire has the user %v and the session %v", older["user"], older["session_id"])
					}
					for name, value := range want {
						same := older[name]
						switch name {
						case "v":
							continue
						case "elapsed_ms", "first_token_ms":
							seconds, _ := older[strings.TrimSuffix(name, "_ms")+"_seconds"].(float64)
							same = math.Round(seconds * 1000)
						case "synthetic":
							tags, _ := older["metadata"].(map[string]any)
							same = tags["trustedrouter_synthetic"] == "true"
						case "gateway_request_id":
							continue // each request has its own
						}
						if !reflect.DeepEqual(same, value) {
							t.Errorf("the older wire's %s is %v, and this one's %v", name, same, value)
						}
					}
					// And nothing else of the settle changes.
					delete(with, "activity")
					if len(with) != 5 || len(plain) != 5 {
						t.Fatalf("the settle has %d members beside it, and had %d", len(with), len(plain))
					}
					with["settlement_ticket"], plain["settlement_ticket"] = nil, nil // which says when it was given, and settle has looked at
					if !reflect.DeepEqual(with, plain) {
						t.Fatalf("what it used is\n%v\nand was\n%v", with, plain)
					}
				}))
			}
		}
	}
}

// A stream's times are those of its answer, whichever way it is settled: to the
// last word, and not to the provider's goodbye or to what the gateway adds. Only
// a chat stream without heartbeats or a shown usage is timed to its [DONE] where
// it is settled after it, and a settle with a ticket comes before.
func TestSettleWithATicketTakesTheSameTimes(t *testing.T) {
	const withUsage = `{"model":"openai/billing-v1","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"private prompt"}]}`
	for _, route := range []struct {
		name, path, body string
		slowly           bool // the client reads, so that the last event takes its time
	}{
		{"chat.completions", "/v1/chat/completions", `{"model":"openai/billing-v1","stream":true,"messages":[{"role":"user","content":"private prompt"}]}`, false},
		{"chat.completions", "/v1/chat/completions", `{"model":"openai/billing-v1","stream":true,"messages":[{"role":"user","content":"private prompt"}]}`, true},
		{"chat.completions", "/v1/chat/completions", withUsage, false},
		{"chat.completions", "/v1/chat/completions", withUsage, true},
		{"responses", "/v1/responses", `{"model":"openai/billing-v1","stream":true,"input":"private prompt"}`, false},
		{"responses", "/v1/responses", `{"model":"openai/billing-v1","stream":true,"input":"private prompt"}`, true},
		{"messages", "/v1/messages", `{"model":"openai/billing-v1","stream":true,"max_tokens":32,"messages":[{"role":"user","content":"private prompt"}]}`, false},
	} {
		for _, heartbeats := range []bool{false, true} {
			for _, silent := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/usage=%t/slowly=%t/heartbeats=%t/silent=%t", route.name, route.body == withUsage, route.slowly, heartbeats, silent), onTestClock(func(t *testing.T) {
					call := activityCall{route: route.name, path: route.path, body: route.body, stream: true, heartbeats: heartbeats, slowly: route.slowly, provider: inTime{silent: silent, burst: !silent}}
					done := 0.0
					if route.slowly && !heartbeats && route.name == "chat.completions" && route.body != withUsage {
						done = 20 // the two lines of a [DONE], which the client takes 10 ms each for
					}
					older, _ := call.settle(t, "")
					with, _ := call.settle(t, `true`)
					said, _ := with["activity"].(map[string]any)
					for _, name := range []string{"elapsed", "first_token"} {
						seconds, there := older[name+"_seconds"].(float64)
						milliseconds, too := said[name+"_ms"].(float64)
						after := 0.0
						if name == "elapsed" {
							after = done
						}
						if there != too || math.Round(seconds*1000) != milliseconds+after {
							t.Errorf("%s is %v s on the older wire, and %v ms here", name, older[name+"_seconds"], said[name+"_ms"])
						}
					}
					if route.slowly {
						return
					}
					if said["elapsed_ms"] != 1500.0 || !silent && said["first_token_ms"] != 300.0 {
						t.Errorf("it took %v ms, and the first word came after %v", said["elapsed_ms"], said["first_token_ms"])
					}
				}))
			}
		}
	}
}

// A settle with a ticket that ends on the older wire says there what it always
// has, its times too, whether it might have said more or not.
func TestSettleThatFallsBackIsAsItWas(t *testing.T) {
	for _, heartbeats := range []bool{false, true} {
		t.Run(fmt.Sprintf("heartbeats=%t", heartbeats), onTestClock(func(t *testing.T) {
			call := activityCall{
				route: "chat.completions", path: "/v1/chat/completions", stream: true, heartbeats: heartbeats, slowly: true,
				body:     `{"model":"openai/billing-v1","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"private prompt"}]}`,
				provider: inTime{uncounted: true}, // what it used is an estimate, and no ticket's settle
			}
			plain, _ := call.settle(t, `null`)
			with, _ := call.settle(t, `true`)
			for _, settle := range []map[string]any{plain, with} {
				if settle["settlement_ticket"] != nil || settle["usage_estimated"] != true {
					t.Fatalf("it did not fall back: %v", settle)
				}
				// The provider lets go 700 ms after its last word.
				if settle["elapsed_seconds"] != 2.2 || settle["first_token_seconds"] != 0.3 {
					t.Errorf("it took %v s, and the first word came after %v", settle["elapsed_seconds"], settle["first_token_seconds"])
				}
				delete(settle, "request_id")
				delete(settle, "gateway_request_id")
			}
			if !reflect.DeepEqual(with, plain) {
				t.Fatalf("the settle is\n%v\nand was\n%v", with, plain)
			}
		}))
	}
}

type activityCall struct {
	route, path, body          string
	stream, heartbeats, slowly bool
	provider                   inTime
}

// inTime streams its first words after 300 milliseconds and its end 1200 later,
// and lets go of the connection 700 after that. A silent one has only the end. One
// with a burst has two more words right before it, of which the gateway holds one
// back for a moment. An uncounted one doesn't say what it used.
type inTime struct{ silent, burst, uncounted bool }

func (p inTime) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	wire := openAICacheWire
	if p.uncounted {
		wire = cacheWire("", "Hello", "")
	}
	first, end, _ := strings.Cut(wire, "event: message_delta")
	end = "event: message_delta" + end
	if p.burst {
		word := cacheEvent("content_block_delta", `,"index":0,"delta":{"type":"text_delta","text":" again"}`)
		end = word + word + end
	}
	time.Sleep(300 * time.Millisecond)
	if !p.silent {
		if _, err := io.WriteString(out, first); err != nil {
			return err
		}
	}
	time.Sleep(1200 * time.Millisecond)
	_, err := io.WriteString(out, end)
	time.Sleep(700 * time.Millisecond)
	return err
}

// settle sends the request as a client does, and returns its settle and the
// request id that the client reads. allowed is what authorize says of the
// activity; without any it gives no ticket either.
func (c activityCall) settle(t *testing.T, allowed string) (settled map[string]any, requestID string) {
	t.Helper()
	t.Setenv("QUILL_USAGE_HEARTBEAT", map[bool]string{true: "on", false: "off"}[c.heartbeats])
	for name, value := range map[string]string{
		"QUILL_TERMINATE_AT_CAP": "off", "TR_ASYNC_SETTLE_NEGOTIATE": "on",
		// Words are held back for a moment, as in production.
		"TR_SSE_BATCH_MS": "40", "TR_SSE_BATCH_MAX_BYTES": "4096",
		// The rest as the code has it, whatever the machine says.
		"QUILL_SETTLE_BEFORE_TERMINAL_MS": "", "QUILL_HEARTBEAT_BUDGET_MS": "", "QUILL_FIRST_BYTE_TIMEOUT_SECONDS": "",
		"QUILL_FINAL_FIRST_BYTE_TIMEOUT_SECONDS": "", "TR_REQUEST_METADATA_ENFORCEMENT": "",
	} {
		t.Setenv(name, value)
	}
	resetProviderCircuitsForTest(t, time.Now)
	raw, err := json.Marshal(asyncAuthorizeResponse(t, c.route, "openai", c.stream, c.heartbeats))
	if err != nil {
		t.Fatal(err)
	}
	var authorized struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &authorized); err != nil {
		t.Fatal(err)
	}
	if allowed == "" {
		delete(authorized.Data, "settlement_ticket")
	} else {
		authorized.Data["settlement_activity"] = json.RawMessage(allowed)
	}
	var noted sync.Mutex
	heartbeats, settles := 0, 0
	router := withoutNetwork(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		noted.Lock()
		defer noted.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_ = json.NewEncoder(w).Encode(authorized)
		case trustedrouter.HeartbeatPath:
			heartbeats++
			_, _ = w.Write(enclaveStageDFixture(t, "heartbeat_response_accepted.json"))
		case "/internal/gateway/settle":
			settles++
			if strings.Contains(string(body), "private prompt") {
				t.Errorf("the settle holds a word of the prompt: %s", body)
			}
			if err := json.Unmarshal(body, &settled); err != nil {
				t.Error(err)
			}
			if settled["settlement_ticket"] == nil {
				_, _ = io.WriteString(w, `{"data":{"settled":true,"disposition":"finalized","cost_microdollars":347}}`)
				return
			}
			var sent struct {
				Ticket   json.RawMessage            `json:"settlement_ticket"`
				Terminal billingv1.TerminalEnvelope `json:"terminal"`
			}
			if err := json.Unmarshal(body, &sent); err != nil {
				t.Error(err)
			}
			if string(sent.Ticket) != string(authorized.Data["settlement_ticket"]) {
				t.Errorf("the settle's ticket is %s, and the request's was %s", sent.Ticket, authorized.Data["settlement_ticket"])
			}
			hash, err := billingv1.CanonicalHash(sent.Terminal)
			if err != nil {
				t.Error(err)
			}
			w.WriteHeader(202)
			_, _ = fmt.Fprintf(w, `{"data":{"acceptance":{"status":"accepted","payload_hash":%q,"settlement_status":"pending"},"trusted_router_settlement":{"v":1,"settlement_id":"auth-v1.settle","settlement_status":"pending","cost_microdollars":%d,"status_url":"/v1/settlements/auth-v1.settle","poll_after_ms":1000}}}`, hash, sent.Terminal.ChargeMicro)
		default:
			t.Errorf("unexpected call to %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	gateway := trustedrouter.New("http://127.0.0.1:18080", "test", router)
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	gateway.ConfigureStageDBoot(signer)
	served, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(t.Context(), served, auth.New(nil), c.provider, nil, nil, gateway, nil)
	}()
	if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\nAuthorization: Bearer key\r\nContent-Type: application/json\r\n"+
		"X-Title: Example App\r\nHTTP-Referer: https://app.example/chat?of=1\r\nX-OpenRouter-Categories: cli-agent, chat\r\nX-Session-Id: session-7\r\n"+
		"User-Agent: OpenAI/Python 1.2.3\r\nX-Stainless-Lang: python\r\nX-Stainless-OS: Linux\r\nX-Stainless-Arch: arm64\r\nX-Stainless-Retry-Count: 1\r\n"+
		"Content-Length: %d\r\n\r\n%s", c.path, len(c.body), c.body); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	var reply []byte
	for lines := bufio.NewReader(response.Body); err == nil; {
		var line []byte
		line, err = lines.ReadBytes('\n')
		reply = append(reply, line...)
		if c.slowly {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if err != io.EOF {
		t.Fatal(err)
	}
	_ = client.Close()
	<-done
	noted.Lock()
	defer noted.Unlock()
	if response.StatusCode != 200 || settles != 1 || (heartbeats > 0) != (c.heartbeats && c.route != "messages") {
		t.Fatalf("status %d, %d heartbeats, %d settles: %s", response.StatusCode, heartbeats, settles, reply)
	}
	return settled, response.Header.Get("X-Request-Id")
}
