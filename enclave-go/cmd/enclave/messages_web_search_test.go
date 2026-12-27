package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// claudeSearchStream is an answer in which Claude searched twice; the second
// search failed, which the provider does not bill.
var claudeSearchStream = sseEvents(
	`{"type":"message_start","message":{"id":"msg_up","type":"message","role":"assistant","content":[],"model":"claude","stop_reason":null,"usage":{"input_tokens":20,"output_tokens":1}}}`,
	`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"I will "}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"search."}}`,
	`{"type":"content_block_stop","index":0}`,
	`{"type":"content_block_start","index":1,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"query\":"}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"go release\"}"}}`,
	`{"type":"content_block_stop","index":1}`,
	`{"type":"content_block_start","index":2,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://go.dev","title":"Go","encrypted_content":"abc","page_age":null}]}}`,
	`{"type":"content_block_stop","index":2}`,
	`{"type":"content_block_start","index":3,"content_block":{"type":"server_tool_use","id":"srvtoolu_2","name":"web_search","input":{}}}`,
	`{"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":"{\"query\":\"go\"}"}}`,
	`{"type":"content_block_stop","index":3}`,
	`{"type":"content_block_start","index":4,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_2","content":{"type":"web_search_tool_result_error","error_code":"unavailable"}}}`,
	`{"type":"content_block_stop","index":4}`,
	`{"type":"content_block_start","index":5,"content_block":{"type":"text","text":"","citations":[]}}`,
	`{"type":"content_block_delta","index":5,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","url":"https://go.dev","encrypted_index":"xyz"}}}`,
	`{"type":"content_block_delta","index":5,"delta":{"type":"text_delta","text":"Go 1.27."}}`,
	`{"type":"content_block_stop","index":5}`,
	`{"type":"message_delta","delta":{"stop_reason":"pause_turn","stop_sequence":null},"usage":{"input_tokens":9000,"output_tokens":40,"server_tool_use":{"web_search_requests":1}}}`,
	`{"type":"message_stop"}`,
)

const claudeSearchContent = `[
	{"type":"text","text":"I will search."},
	{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"go release"}},
	{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","url":"https://go.dev","title":"Go","encrypted_content":"abc","page_age":null}]},
	{"type":"server_tool_use","id":"srvtoolu_2","name":"web_search","input":{"query":"go"}},
	{"type":"web_search_tool_result","tool_use_id":"srvtoolu_2","content":{"type":"web_search_tool_result_error","error_code":"unavailable"}},
	{"type":"text","text":"Go 1.27.","citations":[{"type":"web_search_result_location","url":"https://go.dev","encrypted_index":"xyz"}]}]`

func sseEvents(events ...string) string {
	var out strings.Builder
	for _, event := range events {
		var data struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(event), &data); err != nil {
			panic(err)
		}
		fmt.Fprintf(&out, "event: %s\ndata: %s\n\n", data.Type, event)
	}
	return out.String()
}

// claudeSearchLLM fails after a stream that has no end, as the real one does.
type claudeSearchLLM struct {
	stream string
	body   *types.AnthropicMessagesRequest
}

func (s *claudeSearchLLM) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	s.body = body
	err := llm.RelayAnthropicStream(strings.NewReader(s.stream), out)
	if err == nil && !strings.Contains(s.stream, `"type":"message_stop"`) {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// claudeSearchCall sends one /v1/messages request through the handler and
// returns the reply with the bodies of the authorize and settle calls.
func claudeSearchCall(t *testing.T, fields, stream string) (status int, reply []byte, authorize, settle map[string]any, provider *claudeSearchLLM) {
	t.Helper()
	exchange := claudeSearchExchange(t, fields, stream, "", nil)
	if exchange.readErr != nil || exchange.refund != nil {
		t.Fatalf("read error %v, refund %v", exchange.readErr, exchange.refund)
	}
	return exchange.status, exchange.reply, exchange.authorize, exchange.settle, exchange.provider
}

type claudeSearchResult struct {
	status                    int
	reply                     []byte
	readErr                   error
	authorize, settle, refund map[string]any
	provider                  *claudeSearchLLM
}

// claudeSearchExchange is claudeSearchCall for a client that hangs up as soon as
// the reply holds last, if that is set, and for a connection of its own.
func claudeSearchExchange(t *testing.T, fields, stream, last string, conn func(net.Conn) net.Conn) (out claudeSearchResult) {
	t.Helper()
	calls := make(chan [2]any, 8)
	gateway := trustedrouter.New("http://127.0.0.1", "test-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := map[string]any{}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		calls <- [2]any{r.URL.Path, body}
		data := map[string]any{"workspace_id": "ws", "api_key_hash": "key"}
		if strings.HasSuffix(r.URL.Path, "/authorize") {
			data = map[string]any{"authorization_id": "auth", "workspace_id": "ws", "api_key_hash": "key", "model": "anthropic/claude-haiku-4.5",
				"endpoint_id": "anthropic/claude-haiku-4.5@anthropic/prepaid", "provider": "anthropic", "usage_type": "Credits", "limit_usage_type": "Credits",
				"route_candidates": []any{}, "additional_cost_reservation_microdollars": body["additional_cost_reservation_microdollars"]}
		}
		if strings.HasSuffix(r.URL.Path, "/settle") {
			data = map[string]any{"settled": true, "generation_id": "gen", "cost_microdollars": 12345, "model": "anthropic/claude-haiku-4.5", "provider": "anthropic"}
		}
		payload, err := json.Marshal(map[string]any{"data": data})
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(payload)))}, err
	})})
	provider := &claudeSearchLLM{stream: stream}
	server, client := net.Pipe()
	defer client.Close()
	if conn != nil {
		server = conn(server)
	}
	if err := client.SetDeadline(time.Now().Add(hang)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		serveOne(context.Background(), server, registryForBearer("search-token"), provider, nil, nil, gateway, nil)
	}()
	request := `{"model":"anthropic/claude-haiku-4.5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],` + fields + `}`
	if _, err := fmt.Fprintf(client, "POST /v1/messages HTTP/1.1\r\nAuthorization: Bearer search-token\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(request), request); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	for last == "" || !strings.Contains(string(out.reply), last) {
		var part [512]byte
		n, err := response.Body.Read(part[:])
		out.reply = append(out.reply, part[:n]...)
		if err != nil {
			if err != io.EOF {
				out.readErr = err
			}
			break
		}
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(hang):
		t.Fatal("handler did not finish")
	}
	close(calls)
	for call := range calls {
		switch body := call[1].(map[string]any); call[0] {
		case "/internal/gateway/authorize":
			out.authorize = body
		case "/internal/gateway/settle":
			if out.settle != nil {
				t.Error("settled twice")
			}
			out.settle = body
		case "/internal/gateway/refund":
			out.refund = body
		case "/internal/gateway/validate":
		default:
			t.Errorf("unexpected control-plane call %s", call[0])
		}
	}
	out.status, out.provider = response.StatusCode, provider
	return out
}

func TestMessagesClaudeSearchReservesTheLimitAndSettlesTheCount(t *testing.T) {
	const tool = `"tools":[{"type":"web_search_20250305","name":"web_search","max_uses":3,"allowed_domains":["go.dev"]}]`
	_, _, plain, _, _ := claudeSearchCall(t, `"stream":false`, claudeSearchStream)
	for _, stream := range []string{"false", "true"} {
		t.Run("stream "+stream, func(t *testing.T) {
			status, reply, authorize, settle, provider := claudeSearchCall(t, tool+`,"stream":`+stream, claudeSearchStream)
			if status != 200 {
				t.Fatalf("status=%d body=%s", status, reply)
			}
			wire, _ := json.Marshal(provider.body.Tools)
			if string(wire) != `[{"allowed_domains":["go.dev"],"max_uses":3,"name":"web_search","type":"web_search_20250305"}]` {
				t.Errorf("tools sent = %s", wire)
			}
			if got := authorize["additional_cost_reservation_microdollars"]; got != float64(3*10_550) {
				t.Errorf("reserved %v for searches, want %d", got, 3*10_550)
			}
			if got := authorize["estimated_input_tokens"].(float64) - plain["estimated_input_tokens"].(float64); got < 30_000 || got > 30_100 {
				t.Errorf("the tool adds %v tokens to the reserved prompt, want 30000 and its own definition", got)
			}
			if only := authorize["provider"].(map[string]any)["only"]; !reflect.DeepEqual(only, []any{"anthropic", "azure"}) {
				t.Errorf("provider.only = %v", only)
			}
			if got := settle["additional_cost_microdollars"]; got != float64(10_550) {
				t.Errorf("settled %v for searches, want one search", got)
			}
			if got := settle["actual_input_tokens"]; got != float64(9_000) {
				t.Errorf("settled %v input tokens, want the provider's 9000", got)
			}
			if stream == "true" {
				for _, want := range []string{`"server_tool_use"`, `"encrypted_content":"abc"`, `"encrypted_index":"xyz"`, `"pause_turn"`, `"web_search_requests":1`} {
					if !strings.Contains(string(reply), want) {
						t.Errorf("stream lacks %s: %s", want, reply)
					}
				}
				return
			}
			var got struct {
				Content    []any  `json:"content"`
				StopReason string `json:"stop_reason"`
				Usage      struct {
					ServerToolUse map[string]any `json:"server_tool_use"`
				} `json:"usage"`
			}
			var want []any
			if err := json.Unmarshal(reply, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(claudeSearchContent), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Content, want) || got.StopReason != "pause_turn" || got.Usage.ServerToolUse["web_search_requests"] != float64(1) {
				t.Errorf("reply = %s", reply)
			}
		})
	}
}

// The results of a search come long before the number of searches. A client
// that leaves with them pays like one that stays.
func TestMessagesClaudeSearchIsSettledWhenTheClientHangsUp(t *testing.T) {
	const search = `"stream":true,"tools":[{"type":"web_search_20250305","name":"web_search"}]`
	check := func(t *testing.T, got claudeSearchResult) {
		t.Helper()
		if strings.Contains(string(got.reply), "message_delta") {
			t.Fatalf("the client read the end of the answer: %s", got.reply)
		}
		if got.refund != nil || got.settle["additional_cost_microdollars"] != float64(10_550) || got.settle["actual_input_tokens"] != float64(9_000) || got.settle["actual_output_tokens"] != float64(40) {
			t.Fatalf("settled %v, refunded %v", got.settle, got.refund)
		}
	}
	t.Run("closed", func(t *testing.T) {
		check(t, claudeSearchExchange(t, search, claudeSearchStream, `"encrypted_content":"abc"`, nil))
	})
	for name, spelled := range map[string][]string{
		"no spaces": {"event: ", "event:", "data: ", "data:"}, "crlf": {"\n", "\r\n"}, "data in two lines": {"data: {", "data: {\ndata: "},
	} {
		stream := strings.NewReplacer(spelled...).Replace(claudeSearchStream)
		t.Run("closed, "+name, func(t *testing.T) {
			check(t, claudeSearchExchange(t, search, stream, `"encrypted_content":"abc"`, nil))
		})
		t.Run("not streamed, "+name, func(t *testing.T) {
			check(t, claudeSearchExchange(t, strings.Replace(search, "true", "false", 1), stream, "", nil))
		})
	}
	t.Run("one write timed out", func(t *testing.T) {
		got := claudeSearchExchange(t, search, claudeSearchStream, "", func(conn net.Conn) net.Conn {
			return &stallingConn{Conn: conn, after: `"encrypted_content":"abc"`}
		})
		check(t, got)
		if got.readErr != io.ErrUnexpectedEOF {
			t.Fatalf("the cut reply ends with %v, want an unexpected EOF", got.readErr)
		}
	})
	t.Run("then the provider fails", func(t *testing.T) {
		broken := claudeSearchStream[:strings.Index(claudeSearchStream, "event: message_delta")]
		got := claudeSearchExchange(t, search, broken, `"encrypted_content":"abc"`, nil)
		if got.settle != nil || got.refund == nil || got.refund["error_type"] == "client_write_failed" {
			t.Fatalf("settled %v, refunded %v", got.settle, got.refund)
		}
	})
}

// stallingConn fails one write, the next after it wrote after: the client did
// not read for as long as a write may take.
type stallingConn struct {
	net.Conn
	after       string
	due, failed bool
}

func (c *stallingConn) Write(p []byte) (int, error) {
	// The end of the chunk comes first, so that the cut is between two chunks.
	if c.due && !c.failed && string(p) != "\r\n" {
		c.failed = true
		return 0, os.ErrDeadlineExceeded
	}
	c.due = c.due || strings.Contains(string(p), c.after)
	return c.Conn.Write(p)
}

func TestFinishingWriterLimitsTheTimeItWaits(t *testing.T) {
	now, aborts := time.Unix(0, 0), 0
	client := &slowClient{wait: func() { now = now.Add(responseWriteTimeout / 3) }}
	w := &finishingWriter{client: client, abort: func() { aborts++ }, now: func() time.Time { return now }}
	for i := range 5 {
		if n, err := w.Write([]byte("event")); n != 5 || err != nil {
			t.Fatalf("write %d = %d, %v", i, n, err)
		}
		if i == 2 && aborts != 0 {
			t.Fatal("a reply that ends here has reached the client, but looks incomplete")
		}
		now = now.Add(time.Hour) // the provider's pauses do not count
	}
	if client.writes != 3 || aborts != 1 {
		t.Fatalf("%d writes reached the client and it was given up %d times, want 3 and 1", client.writes, aborts)
	}
}

type slowClient struct {
	wait   func()
	writes int
}

func (c *slowClient) Write(p []byte) (int, error) {
	c.writes++
	c.wait()
	return len(p), nil
}

func TestMessagesClaudeSearchLimits(t *testing.T) {
	const search = `"tools":[{"type":"web_search_20250305","name":"web_search"%s}]`
	t.Run("a request without max_uses gets one", func(t *testing.T) {
		_, _, authorize, _, provider := claudeSearchCall(t, fmt.Sprintf(search, ""), claudeSearchStream)
		wire, _ := json.Marshal(provider.body.Tools)
		if string(wire) != `[{"max_uses":5,"name":"web_search","type":"web_search_20250305"}]` || authorize["additional_cost_reservation_microdollars"] != float64(5*10_550) {
			t.Fatalf("sent %s, reserved %v", wire, authorize["additional_cost_reservation_microdollars"])
		}
	})
	t.Run("never settles more than was reserved", func(t *testing.T) {
		_, _, _, settle, _ := claudeSearchCall(t, fmt.Sprintf(search, `,"max_uses":1`), strings.Replace(claudeSearchStream, `"web_search_requests":1`, `"web_search_requests":7`, 1))
		if settle["additional_cost_microdollars"] != float64(10_550) {
			t.Fatalf("settled %v", settle["additional_cost_microdollars"])
		}
	})
	t.Run("an impossible count is settled as the reservation", func(t *testing.T) {
		_, _, _, settle, _ := claudeSearchCall(t, fmt.Sprintf(search, ""), strings.Replace(claudeSearchStream, `"web_search_requests":1`, `"web_search_requests":1000000000000000`, 1))
		if settle["additional_cost_microdollars"] != float64(5*10_550) {
			t.Fatalf("settled %v", settle["additional_cost_microdollars"])
		}
	})
	t.Run("an answer without a search costs none", func(t *testing.T) {
		_, _, _, settle, _ := claudeSearchCall(t, fmt.Sprintf(search, ""), strings.Replace(claudeSearchStream, `"web_search_requests":1`, `"web_search_requests":0`, 1))
		if _, charged := settle["additional_cost_microdollars"]; charged || settle == nil {
			t.Fatalf("settled %v", settle)
		}
	})
	t.Run("keeps the caller's choice among the providers that have it", func(t *testing.T) {
		_, _, authorize, _, _ := claudeSearchCall(t, fmt.Sprintf(search, "")+`,"provider":{"only":["amazon-bedrock","Anthropic"],"sort":"price"}`, claudeSearchStream)
		if got := authorize["provider"].(map[string]any); !reflect.DeepEqual(got["only"], []any{"Anthropic"}) || got["sort"] != "price" {
			t.Fatalf("provider = %v", got)
		}
	})
	const uses = "tools.0.max_uses must be a whole number from 1 to 10"
	for name, tc := range map[string][2]string{
		"too many":            {fmt.Sprintf(search, `,"max_uses":11`), uses},
		"zero":                {fmt.Sprintf(search, `,"max_uses":0`), uses},
		"a fraction":          {fmt.Sprintf(search, `,"max_uses":1.5`), uses},
		"text":                {fmt.Sprintf(search, `,"max_uses":"3"`), uses},
		"two search tools":    {`"tools":[{"type":"web_search_20250305","name":"web_search"},{"type":"web_search_20250305","name":"again"}]`, "tools.1: a request takes one web search tool"},
		"no provider has it":  {fmt.Sprintf(search, "") + `,"provider":{"only":["amazon-bedrock"]}`, "Claude's web search is available only from the providers anthropic and azure"},
		"no data collection":  {fmt.Sprintf(search, "") + `,"provider":{"data_collection":"deny"}`, webSearchPrivacyError().Message},
		"EU only":             {fmt.Sprintf(search, "") + `,"provider":{"jurisdiction":"eu"}`, webSearchPrivacyError().Message},
		"zero data retention": {fmt.Sprintf(search, "") + `,"provider":{"zdr":true}`, webSearchPrivacyError().Message},
	} {
		t.Run(name, func(t *testing.T) {
			status, reply, authorize, _, provider := claudeSearchCall(t, tc[0], claudeSearchStream)
			var got struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			_ = json.Unmarshal(reply, &got)
			if status != 400 || got.Error.Message != tc[1] || authorize != nil || provider.body != nil {
				t.Fatalf("status=%d body=%s authorized=%v provider called=%v", status, reply, authorize != nil, provider.body != nil)
			}
		})
	}
}
