package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A Messages request asks for a ticket. With one it is settled by it, streamed
// or not, and the client reads the reply that it reads without: the cost, what
// served, and nothing more. A control plane that gives none is sent the settle
// that it is sent today.
func TestMessagesSettlesWithATicket(t *testing.T) {
	served := []struct {
		provider, wire string
		usage          billingv1.NormalizedUsage
		charge         int64
	}{
		// At 0.5, 0.25, 0.625 and 0.5 dollars a million for input, cached input,
		// cache writes and output. Anthropic counts its cached tokens apart:
		// 14 * 0.5 + 6081 * 0.25 + 2000 * 0.625 + 6 * 0.5 = 2780.25.
		{"anthropic", anthropicCacheWire, billingv1.NormalizedUsage{UncachedInputTokens: 14, TotalPromptTokens: 8095, CacheReadTokens: 6081, CacheCreationTokens: 2000, OutputTokens: 6}, 2780},
		// The others count them in: 176 * 0.5 + 1024 * 0.25 + 6 * 0.5 = 347.
		{"openai", openAICacheWire, billingv1.NormalizedUsage{UncachedInputTokens: 176, TotalPromptTokens: 1200, CacheReadTokens: 1024, OutputTokens: 6}, 347},
	}
	for _, tc := range served {
		for _, shape := range []struct{ stream, hidden bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
			t.Run(fmt.Sprintf("%s/stream=%t/hidden=%t", tc.provider, shape.stream, shape.hidden), onTestClock(func(t *testing.T) {
				plain := messagesTicketCall{provider: tc.provider, wire: tc.wire, stream: shape.stream, hidden: shape.hidden, cost: tc.charge}
				asked, given := plain, plain
				asked.asks, given.asks, given.ticket = true, true, true
				want := plain.run(t)
				if want.mode != "" || want.terminal != nil {
					t.Fatalf("a gateway that asks for no ticket settled with one: %s", want.settle)
				}
				if got := lastUsage(want.reply)["cost_microdollars"]; got != float64(tc.charge) {
					t.Fatalf("the reply's cost is %v, want %d", got, tc.charge)
				}
				if got := asked.run(t); got != want {
					t.Fatalf("a refused ticket changed the reply or the settle:\n%+v\nwant\n%+v", got, want)
				}
				with := given.run(t)
				if with.reply != want.reply {
					t.Fatalf("a ticket changed the reply:\n%s\nwant\n%s", with.reply, want.reply)
				}
				if with.mode != "async-v1" || with.terminal == nil {
					t.Fatalf("settled in mode %q: %s", with.mode, with.settle)
				}
				got := *with.terminal
				if got.RouteType != "messages" || got.Streamed != shape.stream || got.ChargeMicro != tc.charge || got.TerminalKind != "settle" || got.Usage != tc.usage {
					t.Fatalf("settled %+v, want %+v for %d", got, tc.usage, tc.charge)
				}
			}))
		}
	}
}

type messagesTicketCall struct {
	provider, wire string
	stream         bool
	hidden         bool // a private-proxy route, whose reply names no provider
	asks, ticket   bool // the gateway asks for a ticket; the control plane gives one
	cost           int64
}

type messagesTicketRun struct {
	reply, settle, mode string // what the client read, and the one settle's body and mode
	terminal            *billingv1.TerminalEnvelope
}

func (c messagesTicketCall) run(t *testing.T) (ran messagesTicketRun) {
	t.Helper()
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
	t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", map[bool]string{true: "on", false: "off"}[c.asks])
	originalQueue := settlementRetries
	defer func() { settlementRetries = originalQueue }()
	settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 10)}

	model := c.provider + "/billing-v1"
	raw, err := json.Marshal(asyncAuthorizeResponse(t, "messages", c.provider, c.stream, false))
	if err != nil {
		t.Fatal(err)
	}
	var authorized map[string]map[string]any
	if err := json.Unmarshal(raw, &authorized); err != nil {
		t.Fatal(err)
	}
	if c.hidden {
		authorized["data"]["hide_public_metadata"], authorized["data"]["response_model"] = true, "private/proxy-model"
	}
	if !c.ticket {
		for _, name := range []string{"settlement_ticket", "billing_snapshot", "billing_snapshot_hash", "settlement_status_url"} {
			delete(authorized["data"], name)
		}
		authorized["data"]["async_eligible"] = false
	}
	settles := 0
	router := withoutNetwork(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			want := ""
			if c.asks {
				want = "async-v1"
			}
			if got := r.Header.Get("X-TR-Settlement-Mode"); got != want {
				t.Errorf("authorize asked for %q, want %q", got, want)
			}
			_ = json.NewEncoder(w).Encode(authorized)
		case "/internal/gateway/settle":
			settles++
			ran.settle = cacheClocks.ReplaceAllString(normalizeShadowClocks(string(body)), "")
			if ran.mode = r.Header.Get("X-TR-Settlement-Mode"); ran.mode == "" {
				_, _ = fmt.Fprintf(w, `{"data":{"settled":true,"disposition":"finalized","cost_microdollars":%d,"usage_type":"Credits","model":%q,"provider":%q}}`, c.cost, model, c.provider)
				return
			}
			var sent struct {
				Terminal billingv1.TerminalEnvelope `json:"terminal"`
			}
			if err := json.Unmarshal(body, &sent); err != nil {
				t.Error(err)
			}
			ran.terminal = &sent.Terminal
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
	var out asyncOutput
	gateway := trustedrouter.New("http://127.0.0.1:18080", "test", router)
	request := fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, model, c.stream)
	serveMessages(t.Context(), &out, rawMessagesStream(c.wire), []byte(request), gateway, nil, "key", "", "ticket", requestAttributionHeaders{})
	response, body := readRawHTTPResponse(t, []byte(out.String()))
	if response.StatusCode != 200 || settles != 1 || len(settlementRetries.jobs) != 0 {
		t.Fatalf("status %d, %d settles, %d retries: %s", response.StatusCode, settles, len(settlementRetries.jobs), body)
	}
	ran.reply = normalizeShadowClocks(string(body))
	return ran
}

// lastUsage is the usage of a reply, or of the last event of a stream that has one.
func lastUsage(reply string) (usage map[string]any) {
	for _, line := range strings.Split(reply, "\n") {
		var event struct {
			Usage map[string]any `json:"usage"`
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event) == nil && event.Usage != nil {
			usage = event.Usage
		}
	}
	return usage
}
