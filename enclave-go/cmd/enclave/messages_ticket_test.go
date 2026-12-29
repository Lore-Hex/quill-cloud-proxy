package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// A Messages request asks for a ticket. With one it is settled by it, streamed
// or not, and the client reads the reply that it reads without: the cost, what
// served, and nothing more. A control plane that gives none is sent the settle
// that it is sent today.
func TestMessagesSettlesWithATicket(t *testing.T) {
	served := []struct {
		first, provider, wire string // first is a route that fails before it
		usage                 billingv1.NormalizedUsage
		charge                int64
	}{
		// At 0.5, 0.25, 0.625 and 0.5 dollars a million for input, cached input,
		// cache writes and output. Anthropic counts its cached tokens apart:
		// 14 * 0.5 + 6081 * 0.25 + 2000 * 0.625 + 6 * 0.5 = 2780.25.
		{"", "anthropic", anthropicCacheWire, billingv1.NormalizedUsage{UncachedInputTokens: 14, TotalPromptTokens: 8095, CacheReadTokens: 6081, CacheCreationTokens: 2000, OutputTokens: 6}, 2780},
		// The others count them in: 176 * 0.5 + 1024 * 0.25 + 6 * 0.5 = 347.
		{"", "openai", openAICacheWire, billingv1.NormalizedUsage{UncachedInputTokens: 176, TotalPromptTokens: 1200, CacheReadTokens: 1024, OutputTokens: 6}, 347},
		{"anthropic", "openai", openAICacheWire, billingv1.NormalizedUsage{UncachedInputTokens: 176, TotalPromptTokens: 1200, CacheReadTokens: 1024, OutputTokens: 6}, 347},
	}
	for _, tc := range served {
		for _, shape := range []struct{ stream, hidden bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
			// How the settle with a ticket is answered: taken, or found settled by
			// an earlier try; sent on to the ordinary settle; or not in time, as
			// the ordinary one then is not either.
			for _, answer := range []string{"taken", "settled", "sync", "late"} {
				name := fmt.Sprintf("%s/stream=%t/hidden=%t/%s", strings.TrimPrefix(tc.first+"-then-"+tc.provider, "-then-"), shape.stream, shape.hidden, answer)
				t.Run(name, onTestClock(func(t *testing.T) {
					plain := messagesTicketCall{first: tc.first, provider: tc.provider, wire: tc.wire, stream: shape.stream, hidden: shape.hidden, cost: tc.charge, answer: answer}
					asked, given := plain, plain
					asked.asks, given.asks, given.ticket = true, true, true
					want := plain.run(t)
					if want.mode != "" || want.terminal != nil || want.asked != "" {
						t.Fatalf("a gateway that asks for no ticket asked for %q and settled with one: %s", want.asked, want.settle)
					}
					usage := lastUsage(want.reply)
					if got := usage["cost_microdollars"]; got != float64(tc.charge) {
						t.Fatalf("the reply's cost is %v, want %d", got, tc.charge)
					}
					if usage["cache"] == nil && !shape.hidden {
						t.Fatalf("the reply says nothing of the cache: %s", want.reply)
					}
					if !shape.stream {
						names, _ := usage["provider_usage"].(map[string]any)
						model, provider, paid := any(tc.provider+"/billing-v1"), any(tc.provider), any("Credits")
						if answer == "late" {
							model, provider, paid = nil, nil, nil // nobody has said
						}
						if shape.hidden {
							model, provider = "private/proxy-model", "trustedrouter"
						}
						if names["selected_model"] != model || names["selected_provider"] != provider || names["usage_type"] != paid {
							t.Fatalf("the reply names %v, want %v, %v and %v", names, model, provider, paid)
						}
					}
					got := asked.run(t)
					if got.asked != "async-v1" {
						t.Fatalf("authorize asked for %q", got.asked)
					}
					got.asked = ""
					if got != want {
						t.Fatalf("a refused ticket changed more than what authorize asks for:\n%+v\nwant\n%+v", got, want)
					}
					with := given.run(t)
					if with.asked != "async-v1" || with.authorize != want.authorize {
						t.Fatalf("authorize asked for %q:\n%s\nwant\n%s", with.asked, with.authorize, want.authorize)
					}
					if with.reply != want.reply {
						t.Fatalf("a ticket changed the reply:\n%s\nwant\n%s", with.reply, want.reply)
					}
					mode := "async-v1"
					if answer == "sync" {
						mode = "sync"
					}
					if with.mode != mode || with.terminal == nil || !with.ticket {
						t.Fatalf("settled in mode %q, with its ticket: %t: %s", with.mode, with.ticket, with.settle)
					}
					sent := *with.terminal
					endpoint := tc.provider + "/billing-v1@" + tc.provider + "/prepaid"
					if sent.RouteType != "messages" || sent.Streamed != shape.stream || sent.ChargeMicro != tc.charge || sent.TerminalKind != "settle" || sent.SelectedEndpoint != endpoint || sent.Usage != tc.usage {
						t.Fatalf("settled %+v, want %+v for %d on %s", sent, tc.usage, tc.charge, endpoint)
					}
				}))
			}
		}
	}
}

type messagesTicketCall struct {
	first, provider, wire string
	stream                bool
	hidden                bool // a private-proxy route, whose reply names no provider
	asks, ticket          bool // the gateway asks for a ticket; the control plane gives one
	cost                  int64
	answer                string // to the settle: taken, settled, sync or late
}

type messagesTicketRun struct {
	reply, settle, mode string // what the client read, and the last settle's body and mode
	authorize, asked    string // the authorize without the mode that it asked for, and that
	ticket              bool   // the settle carried the ticket that authorize gave
	terminal            *billingv1.TerminalEnvelope
}

// afterAFailedRoute is a provider's stream on every route but one.
type afterAFailedRoute struct {
	fails string
	then  rawMessagesStream
}

func (p afterAFailedRoute) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if len(options) > 0 && options[0].Provider == p.fails {
		return errors.New("llm/upstream: http 503: overloaded")
	}
	return p.then.InvokeStreaming(ctx, req, body, out, options...)
}

// madeIDs are the identifiers that a gateway makes up for each request.
var madeIDs = regexp.MustCompile(`"(?:idempotency_key|invocation_nonce|request_id)":"[^"]*"`)

func (c messagesTicketCall) run(t *testing.T) (ran messagesTicketRun) {
	t.Helper()
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
	t.Setenv("QUILL_SETTLE_BEFORE_TERMINAL_MS", "2000")
	t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", map[bool]string{true: "on", false: "off"}[c.asks])
	resetProviderCircuitsForTest(t, time.Now)
	originalQueue := settlementRetries
	defer func() { settlementRetries = originalQueue }()
	settlementRetries = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 10)}

	own, fallbacks := c.provider, []string(nil)
	if c.first != "" {
		own, fallbacks = c.first, []string{c.provider}
	}
	raw, err := json.Marshal(asyncAuthorizeResponse(t, "messages", own, c.stream, true, fallbacks...))
	if err != nil {
		t.Fatal(err)
	}
	var authorized map[string]map[string]any
	if err := json.Unmarshal(raw, &authorized); err != nil {
		t.Fatal(err)
	}
	data := authorized["data"]
	data["candidate_cost_reporting"], data["candidate_prices"] = true, data["billing_snapshot"].(map[string]any)["candidates"]
	if c.hidden {
		data["hide_public_metadata"], data["response_model"] = true, "private/proxy-model"
	}
	ticket := data["settlement_ticket"]
	if !c.ticket {
		for _, name := range []string{"settlement_ticket", "billing_snapshot", "billing_snapshot_hash", "settlement_status_url"} {
			delete(data, name)
		}
		data["async_eligible"] = false
	}
	// noted is held to write or read what the router was sent: a settle that is
	// late is still with the router when the request has been answered.
	var noted sync.Mutex
	settles, authorizes := 0, 0
	router := withoutNetwork(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mode := r.Header.Get("X-TR-Settlement-Mode")
		noted.Lock()
		defer noted.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			authorizes++
			ran.asked = mode
			r.Header.Del("X-TR-Settlement-Mode")
			headers, _ := json.Marshal(r.Header)
			ran.authorize = string(headers) + madeIDs.ReplaceAllString(string(body), "")
			_ = json.NewEncoder(w).Encode(authorized)
		case "/internal/gateway/settle", "/v1/internal/gateway/settle": // the second goes around the serving nodes
			settles++
			ran.settle, ran.mode = cacheClocks.ReplaceAllString(normalizeTranscriptClocks(string(body)), ""), mode
			var sent struct {
				Ticket   string                      `json:"settlement_ticket"`
				Endpoint string                      `json:"selected_endpoint"`
				Terminal *billingv1.TerminalEnvelope `json:"terminal"`
			}
			if err := json.Unmarshal(body, &sent); err != nil {
				t.Error(err)
			}
			ran.ticket = sent.Ticket != "" && sent.Ticket == ticket
			if ran.terminal = sent.Terminal; sent.Terminal != nil {
				sent.Endpoint = sent.Terminal.SelectedEndpoint
			}
			if c.answer == "late" {
				noted.Unlock()
				<-r.Context().Done()
				noted.Lock()
				return
			}
			if mode != "async-v1" {
				// The ordinary answer names what served.
				model, provider, _ := strings.Cut(strings.TrimSuffix(sent.Endpoint, "/prepaid"), "@")
				_, _ = fmt.Fprintf(w, `{"data":{"settled":true,"disposition":"finalized","cost_microdollars":%d,"usage_type":"Credits","model":%q,"provider":%q}}`, c.cost, model, provider)
				return
			}
			if c.answer == "sync" {
				_, _ = io.WriteString(w, `{"data":{"acceptance":{"status":"sync_required","payload_hash":null,"settlement_status":null},"reason":"disabled"}}`)
				return
			}
			hash, err := billingv1.CanonicalHash(*sent.Terminal)
			if err != nil {
				t.Error(err)
			}
			status, acceptance, state, poll := 202, "accepted", "pending", "1000"
			if c.answer == "settled" {
				status, acceptance, state, poll = 200, "duplicate", "settled", "null"
			}
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, `{"data":{"acceptance":{"status":%q,"payload_hash":%q,"settlement_status":%q},"trusted_router_settlement":{"v":1,"settlement_id":"auth-v1.settle","settlement_status":%q,"cost_microdollars":%d,"status_url":"/v1/settlements/auth-v1.settle","poll_after_ms":%s}}}`, acceptance, hash, state, state, sent.Terminal.ChargeMicro, poll)
		default:
			t.Errorf("unexpected call to %s", r.URL.Path)
			w.WriteHeader(500)
		}
	}))
	var out asyncOutput
	gateway := trustedrouter.New("http://127.0.0.1:18080", "test", router)
	request := fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":%t,"messages":[{"role":"user","content":"hi"}]}`, own+"/billing-v1", c.stream)
	ctx := withRequestReceived(t.Context(), time.Now())
	serveMessages(ctx, &out, afterAFailedRoute{c.first, rawMessagesStream(c.wire)}, []byte(request), gateway, nil, "key", "", "ticket", requestAttributionHeaders{})
	response, body := readRawHTTPResponse(t, []byte(out.String()))
	noted.Lock()
	defer noted.Unlock()
	wantSettles, wantRetries := 1, 0
	if c.answer == "late" {
		wantRetries = 1
	} else if c.answer == "sync" && c.ticket {
		wantSettles = 2
	}
	if response.StatusCode != 200 || authorizes != 1 || settles != wantSettles || len(settlementRetries.jobs) != wantRetries {
		t.Fatalf("status %d, %d authorizes, %d settles, %d retries: %s", response.StatusCode, authorizes, settles, len(settlementRetries.jobs), body)
	}
	ran.reply = normalizeTranscriptClocks(string(body))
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
