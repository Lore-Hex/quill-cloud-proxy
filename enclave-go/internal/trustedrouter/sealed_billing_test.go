package trustedrouter

import (
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const settledReply = `{"data":{"authorization_id":"a","settled":true,"disposition":"finalized","finalization_outcome":"settled","cost_microdollars":53}}`
const replayedReply = `{"data":{"authorization_id":"a","settled":true,"already_settled":true,"disposition":"already_finalized","finalization_outcome":"settled","cost_microdollars":71,"input_tokens":7,"output_tokens":3}}`

func billingClient(reply string, code int, calls *int) *Client {
	return New("http://127.0.0.1:1", "fixture", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		*calls++
		if r.URL.Path == "/internal/gateway/authorize" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":{"authorization_id":"a","route_type":"chat.completions"}}`)), Header: http.Header{}, Request: r}, nil
		}
		h := make(http.Header)
		if code == 307 {
			h.Set("Location", "https://other.example/redirect")
		}
		if r.URL.Host != "127.0.0.1:1" {
			code = 200
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(reply)), Header: h, Request: r}, nil
	})})
}

func markedHold(t *testing.T, client *Client) (context.Context, *Authorization) {
	t.Helper()
	ctx := WithSealedItem(context.Background(), "batch_0123456789abcdef0123456789abcdef", 0)
	req := &qtypes.OpenAIChatRequest{Model: "example", IdempotencyKey: "tr-batch:batch_0123456789abcdef0123456789abcdef:0", Provider: anyProvider()}
	auth, err := client.AuthorizeWithRoute(ctx, "fixture", req, "chat.completions")
	if err != nil || !auth.ForSealedItem() || auth.AuthorizationID != "a" {
		t.Fatalf("marked authorization failed: %v", err)
	}
	return ctx, auth
}

func TestSealedBillingEvidence(t *testing.T) {
	for _, invalid := range []Usage{
		{InputTokens: -1},
		{CacheReadInputTokens: -1},
		{CacheCreationInputTokens: -1},
		{CacheCreation1hInputTokens: -1},
		{CacheCreation1hInputTokens: 1},
		// The two additions together would wrap back to zero.
		{InputTokens: math.MaxInt, CacheReadInputTokens: math.MaxInt, CacheCreationInputTokens: 2, InputExcludesCache: true},
	} {
		if _, valid := sealedCounts(invalid); valid {
			t.Fatal("invalid prompt counts")
		}
	}
	sent := Usage{InputTokens: 7, OutputTokens: 3}
	cached := Usage{InputTokens: 2, CacheReadInputTokens: 4, CacheCreationInputTokens: 1, InputExcludesCache: true, OutputTokens: 3}
	for _, tc := range []struct {
		name, reply string
		usage       Usage
		booked      bool
	}{
		{"fresh", settledReply, sent, true},
		{"zero", strings.Replace(settledReply, ":53", ":0", 1), sent, true},
		{"replay", replayedReply, sent, true},
		{"inclusive", replayedReply, Usage{InputTokens: 7, CacheReadInputTokens: 4, CacheCreationInputTokens: 1, OutputTokens: 3}, true},
		{"exclusive", replayedReply, cached, true},
		{"exclusive fresh", settledReply, cached, true},
		{"overflow", settledReply, Usage{InputTokens: math.MaxInt, CacheCreationInputTokens: 1, InputExcludesCache: true}, false},
		{"negative", settledReply, Usage{InputTokens: -1}, false},
		{"fresh refund for settle", `{"data":{"authorization_id":"a","settled":true,"disposition":"finalized","finalization_outcome":"refunded","cost_microdollars":0}}`, sent, false},
		{"negative output", settledReply, Usage{OutputTokens: -1}, false},
		{"wrong input", strings.Replace(replayedReply, ":7,", ":8,", 1), sent, false},
		{"wrong output", strings.Replace(replayedReply, ":3}", ":2}", 1), sent, false},
		{"missing counts", strings.Replace(replayedReply, `,"input_tokens":7,"output_tokens":3`, "", 1), sent, false},
		{"zero replay", strings.Replace(replayedReply, ":71", ":0", 1), sent, false},
		{"other authorization", strings.Replace(settledReply, `"a"`, `"b"`, 1), sent, false},
		{"case", strings.Replace(settledReply, "settled", "Settled", 1), sent, false},
		{"null amount", strings.Replace(settledReply, ":53", ":null", 1), sent, false},
		{"wrong decimal", strings.Replace(settledReply, ":53", `:53,"cost":0.000054`, 1), sent, false},
		{"duplicate", strings.Replace(settledReply, ":53", `:9,"cost_microdollars":53`, 1), sent, false},
		{"duplicate envelope", strings.Replace(settledReply, `{"data":`, `{"data":{},"data":`, 1), sent, false},
		{"trailing", settledReply + " {}", sent, false},
		{"oversize", settledReply + strings.Repeat(" ", 1<<20), sent, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := billingClient(tc.reply, 200, &calls)
			ctx, auth := markedHold(t, c)
			result, err := c.Settle(ctx, auth, tc.usage)
			got, present, booked := SealedItemPrice(ctx)
			if booked != tc.booked || (booked && (err != nil || !present || !got.CostKnown || got.InputTokens != 7 || got.OutputTokens != 3)) {
				t.Fatalf("present %v, booked %v, input %d, output %d, err %v", present, booked, got.InputTokens, got.OutputTokens, err)
			}
			if tc.name == "wrong input" {
				RecordSealedItemCharge(ctx, tc.usage, result)
				if marked, _, accepted := SealedItemPrice(ctx); accepted || marked.InputTokens != 8 {
					t.Fatal("reply usage replaced by the sent counts")
				}
			}
		})
	}
}

func TestSealedBillingContextAndRetries(t *testing.T) {
	usage := Usage{InputTokens: 7, OutputTokens: 3}
	for _, refund := range []bool{false, true} {
		for _, mode := range []string{"other", "detached", "frozen", "live"} {
			name := "settle"
			if refund {
				name = "refund"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				calls := 0
				c := billingClient(settledReply, 307, &calls)
				ctx, auth := markedHold(t, c)
				if mode == "other" {
					ctx = WithSealedItem(ctx, "batch_0123456789abcdef0123456789abcdef", 1)
				}
				if mode == "detached" || mode == "frozen" {
					ctx = context.Background()
					auth = auth.CopyForRetry()
				}
				var err error
				if mode == "frozen" {
					var terminal *FrozenTerminal
					if refund {
						terminal, err = c.FreezeRefund(ctx, auth, 502, "provider_error", 0, nil)
					} else {
						terminal, err = c.FreezeSettle(ctx, auth, usage)
					}
					if err != nil {
						t.Fatal(err)
					}
					_, err = c.PostFrozenTerminal(ctx, *terminal)
				} else if refund {
					err = c.Refund(ctx, auth, 502, "provider_error", 0, nil)
				} else {
					_, err = c.Settle(ctx, auth, usage)
				}
				want := 2
				if mode == "other" {
					want = 1
				}
				if err == nil || calls != want {
					t.Fatalf("got %d requests, err %v, want %d requests and refusal", calls, err, want)
				}
				if _, _, booked := SealedItemPrice(ctx); booked {
					t.Fatal("unverified booking")
				}
				if _, ok := UnansweredSealedSettlement(ctx); mode == "live" && !ok {
					t.Fatal("missing outcome was lost")
				}
			})
		}
	}
}
func TestSealedUsageAndRefundEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, reply string
		booked      bool
		input       int
	}{
		{"fresh", strings.Replace(settledReply, `"finalization_outcome":"settled","cost_microdollars":53`, `"finalization_outcome":"refunded","cost_microdollars":0`, 1), true, 0},
		{"replay", replayedReply, true, 7},
		{"default counts", strings.NewReplacer("input_tokens\":7", "input_tokens\":0", "output_tokens\":3", "output_tokens\":0").Replace(replayedReply), false, 0},
		{"different outcome", settledReply, false, 0},
		{"invalid envelope", settledReply + "[]", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c := billingClient(tc.reply, 200, &calls)
			ctx, auth := markedHold(t, c)
			_, _ = c.RefundDetailed(ctx, auth, 502, "provider_error", 0, nil)
			got, present, booked := SealedItemPrice(ctx)
			if booked != tc.booked || (booked && (!present || !got.CostKnown || got.InputTokens != tc.input)) {
				t.Fatal("wrong refund evidence")
			}
			if _, unknown := UnansweredSealedSettlement(ctx); unknown == tc.booked {
				t.Fatal("ambiguous reply lost")
			}
		})
	}
}

func TestSealedGrantAndPolicyBoundaries(t *testing.T) {
	calls := 0
	c := billingClient(settledReply, 200, &calls)
	ctx, auth := markedHold(t, c)
	mixed := context.WithValue(ctx, auctionGrantRunContextKey{}, &AuctionGrantRun{})
	req := &qtypes.OpenAIChatRequest{Model: "example", IdempotencyKey: "tr-batch:batch_0123456789abcdef0123456789abcdef:0", Provider: anyProvider()}
	for _, tc := range []struct {
		context context.Context
		deny    bool
	}{{ctx, false}, {mixed, true}} {
		chat, chatErr := validateSealedChatAuthorization(tc.context, req, "chat.completions", "/internal/gateway/authorize")
		emb := &qtypes.EmbeddingRequest{Model: req.Model, IdempotencyKey: req.IdempotencyKey, Provider: anyProvider()}
		embed, embedErr := validateSealedEmbeddingsAuthorization(tc.context, emb, "embeddings", "/internal/gateway/authorize")
		if !chat || !embed || (chatErr != nil) != tc.deny || (embedErr != nil) != tc.deny {
			t.Fatal("unexpected grant validation")
		}
	}
	if _, err := c.AuthorizeWithRoute(mixed, "fixture", req, "chat.completions"); err == nil {
		t.Fatal("mixed grant allowed")
	}
	grant := &Authorization{AuthorizationID: "a", auctionRun: &AuctionGrantRun{}}
	for _, freezeCtx := range []context.Context{context.Background(), ctx} {
		if _, err := c.FreezeSettle(freezeCtx, grant, Usage{}); err == nil {
			t.Fatal("local grant settle frozen")
		}
		if _, err := c.FreezeRefund(freezeCtx, grant, 502, "provider_error", 0, nil); err == nil {
			t.Fatal("local grant refund frozen")
		}
	}
	copied := grant.CopyForRetry()
	if copied != nil {
		t.Fatal("local grant copied for retry")
	}
	if _, err := c.FreezeSettle(ctx, copied, Usage{}); err == nil {
		t.Fatal("local grant frozen")
	}
	if _, _, err := c.postToControlPlane(ctx, "/internal/gateway/video/jobs/lookup", nil, -1); err == nil || calls != 1 {
		t.Fatal("unlisted path reached transport")
	}
	if _, err := c.Settle(ctx, auth, Usage{InputTokens: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, booked := SealedItemPrice(ctx); !booked {
		t.Fatal("first terminal outcome missing")
	}
	if _, err := c.Settle(ctx, auth, Usage{InputTokens: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, booked := SealedItemPrice(ctx); booked {
		t.Fatal("second outcome must reconcile")
	}
	if calls != 3 {
		t.Fatal("unexpected billing calls")
	}
}
func TestSealedThresholds(t *testing.T) {
	for _, v := range []any{true, "1", json.Number("-1"), map[string]any{"p90": "a"}, map[string]any{"p50": nil}, map[string]any{"label": true}} {
		if _, ok := keepSealedThreshold(v); ok {
			t.Fatal("mistyped preference accepted")
		}
	}
	if v, ok := keepSealedThreshold(json.Number("0")); !ok || v != json.Number("0") {
		t.Fatal("zero changed")
	}
	for _, name := range []string{"p50", "p75", "p90", "p99"} {
		v, ok := keepSealedThreshold(map[string]any{name: json.Number("5"), "label": "omitted"})
		if !ok || len(v.(map[string]any)) != 1 || v.(map[string]any)[name] != json.Number("5") {
			t.Fatal("wrong preference")
		}
	}
}
func TestSealedAdmissionReplyAndFreeze(t *testing.T) {
	t.Run("unknown authority", func(t *testing.T) {
		c := New("http://127.0.0.1:1", "fixture", nil)
		c.baseURLs = append(c.baseURLs, "http://127.0.0.1:2")
		auth := &Authorization{sealed: true, AuthorizationID: "example"}
		if _, err := c.FreezeSettle(context.Background(), auth, Usage{}); err == nil {
			t.Fatal("unpinned settlement")
		}
		if _, err := c.FreezeRefund(context.Background(), auth, 502, "error", 0, nil); err == nil {
			t.Fatal("unpinned refund")
		}
	})
	for _, path := range []string{"/internal/gateway/authorize", "/internal/gateway/validate"} {
		t.Run(path, func(t *testing.T) {
			calls := 0
			c := New("http://127.0.0.1:1", "fixture", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls > 1 {
					return nil, io.ErrUnexpectedEOF
				}
				h := make(http.Header)
				h.Set("Location", "https://other.example/redirect")
				return &http.Response{StatusCode: 307, Body: io.NopCloser(strings.NewReader(`{"data":{"authorization_id":"a"}}`)), Header: h, Request: r}, nil
			})})
			var response json.RawMessage
			ctx := WithSealedItem(context.Background(), "batch_a", 1)
			if _, err := c.postJSONBytesAtEndpoint(ctx, path, []byte("{}"), &response, 0); err == nil || calls != 1 || len(response) != 0 {
				t.Fatal("accepted a redirect body")
			}
		})
	}
	calls := 0
	c := billingClient(settledReply, 200, &calls)
	ctx, a := markedHold(t, c)
	other := WithSealedItem(ctx, "batch_b", 1)
	for _, auth := range []*Authorization{a, a.CopyForRetry(), {AuthorizationID: "ordinary"}} {
		if _, err := c.FreezeSettle(other, auth, Usage{}); err == nil {
			t.Fatal("crossed settle")
		}
		if _, err := c.FreezeRefund(other, auth, 502, "error", 0, nil); err == nil {
			t.Fatal("crossed refund")
		}
	}
	if _, err := c.Disposition(context.Background(), a); err == nil {
		t.Fatal("unexpected disposition")
	}
	if _, err := c.Heartbeat(context.Background(), a, HeartbeatRequest{}); err == nil {
		t.Fatal("unexpected heartbeat")
	}
	if calls != 1 {
		t.Fatal("unexpected post")
	}
}

func TestSealedDetachedReply(t *testing.T) {
	for _, reply := range []string{"{}", strings.Replace(settledReply, `"a"`, `"b"`, 1), settledReply} {
		calls := 0
		c := billingClient(reply, 200, &calls)
		mark, a := markedHold(t, c)
		ctx := context.Background()
		terminal, err := c.FreezeSettle(ctx, a.CopyForRetry(), Usage{InputTokens: 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.PostFrozenTerminal(ctx, *terminal); (err == nil) != (reply == settledReply) {
			t.Fatal("wrong frozen result")
		}
		if _, err = c.Settle(ctx, a, Usage{InputTokens: 1}); (err == nil) != (reply == settledReply) {
			t.Fatal("wrong detached result")
		}
		if err = c.Refund(ctx, a, 502, "error", 0, nil); err == nil {
			t.Fatal("accepted an unconfirmed refund")
		}
		if _, ok, _ := SealedItemPrice(mark); ok {
			t.Fatal("detached attempt certified the caller")
		}
	}
}

func TestSealedLostUsage(t *testing.T) {
	calls := 0
	c := billingClient("", 400, &calls)
	ctx, a := markedHold(t, c)
	if _, err := c.Settle(ctx, a, Usage{InputTokens: 2, CacheReadInputTokens: 4, CacheCreationInputTokens: 1, InputExcludesCache: true}); err == nil {
		t.Fatal("expected missing settlement")
	}
	if v, ok := UnansweredSealedSettlement(ctx); !ok || v.InputTokens != 7 {
		t.Fatal("lost normalized prompt count")
	}
	if _, valid := sealedCounts(Usage{InputTokens: math.MaxInt, OutputTokens: 1}); valid {
		t.Fatal("overflowing total")
	}
}
