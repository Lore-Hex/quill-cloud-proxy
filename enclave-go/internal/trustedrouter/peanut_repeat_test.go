package trustedrouter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

func repeatFixture(t *testing.T, model string) (*Client, *PeanutConnection, context.Context, map[string]any, *Authorization, *SettleResult) {
	t.Helper()
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{region: "us-west1", baseURLs: []string{"https://control.invalid"}}
	c.ConfigureStageDBoot(signer)
	conn := new(PeanutConnection)
	ctx := conn.Begin(t.Context())
	body := map[string]any{"api_key_lookup_hash": "lookup", "model": model, "estimated_input_tokens": 20, "provider": map[string]any{"only": []string{"hixtube"}}, "stream": true, "max_tokens": 32, "idempotency_key": "old", "peanut_open_ms": 123, "region": c.region}
	o := &opening{start: time.Now(), proof: &openProof{RepeatWindowMS: 1000, AuthorizationID: "aid", Nonce: strings.Repeat("a", 32), Endpoint: LocalEndpoint(model)}}
	o.offer.SelectedEndpointID = LocalEndpoint(model)
	if c.takePeanutRepeat(ctx, o, body, o.proof.Nonce) != nil {
		t.Fatal("first call local")
	}
	a := &Authorization{peanutOpen: o, AuthorizationID: "aid", Region: c.region, WorkspaceID: "ws", APIKeyHash: "key", InvocationNonce: o.proof.Nonce, CapMicro: 1, EndpointID: LocalEndpoint(model), Provider: "trustedrouter", UpstreamModel: LocalNative(model), UsageType: "Credits", Model: model}
	a.pinControlPlaneEndpoint(0)
	body["idempotency_key"] = "new"
	body["peanut_open_ms"] = 456
	return c, conn, ctx, body, a, &SettleResult{Settled: true, CostMicrodollars: 1, CostMicrodollarsKnown: true, Disposition: "finalized", FinalizationOutcome: "settled"}
}

func TestPeanutOneUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, conn, ctx, body, a, paid := repeatFixture(t, PeanutModel)
		c.ConfirmPeanutRepeat(ctx, a, paid)
		next := conn.Begin(ctx)
		c.ConfirmPeanutRepeat(ctx, a, paid)
		if conn.next.Load() != nil {
			t.Fatal("renewed without a new payment")
		}
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				if p := c.takePeanutRepeat(next, &opening{}, body, strings.Repeat("b", 32)); p != nil {
					if p.Authority != 0 || p.Grant.Key != "key" || p.Grant.Workspace != "ws" {
						t.Error("wrong scope")
					}
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		if accepted.Load() != 1 {
			t.Fatal("not exactly one winner", accepted.Load())
		}
	})
}

func TestPeanutRepeatDispatch(t *testing.T) {
	for _, model := range []string{PeanutModel, WalnutModel} {
		t.Run(model, func(t *testing.T) { testRepeatDispatch(t, model) })
	}
}

func testRepeatDispatch(t *testing.T, model string) {
	if !trustedManagedRoutes[[3]string{"trustedrouter", model, LocalNative(model)}] {
		t.Skip("local workers are GCP Linux amd64 only")
	}
	synctest.Test(t, func(t *testing.T) {
		c, conn, ctx, body, a, paid := repeatFixture(t, model)
		body["idempotency_key_source"] = idempotencyKeySourceGateway
		body["route_type"] = "chat.completions"
		body["peanut_delivery_v1"] = true
		a.peanutOpen.repeatShape, _ = repeatShape(ctx, body)
		c.ConfirmPeanutRepeat(ctx, a, paid)
		var posts atomic.Int32
		c.httpc = &http.Client{Transport: stageDWireRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			posts.Add(1)
			var got map[string]any
			if r.URL.Path != spendlease.AuthorizePath || r.Header.Get(spendlease.BootAuthHeader) == "" ||
				json.NewDecoder(r.Body).Decode(&got) != nil || got["peanut_delivery_v1"] != nil ||
				got["model"] != model || got["idempotency_key"] != "new" || got["invocation_nonce"] == a.InvocationNonce {
				t.Error("payment was not a freshly signed ordinary authorization")
			}
			return &http.Response{StatusCode: 402, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"no credit"}}`))}, nil
		})}
		next := c.WithLocalOpening(WithAuthorizationInvocation(conn.Begin(t.Context())), model, time.Now(), 20)
		delivered, authority, err := c.authorizeAtDecodeSeam(next, "lookup", body, spendlease.EstimateRequest{})
		if err != nil || !delivered.PeanutDelivery() || delivered.AuthorizationID != "" || authority != 0 || posts.Load() != 0 {
			t.Fatal("local authorization did not produce a delivery-only decision")
		}
		if delivered.Model != model || delivered.RequestedModel != model || !validLocalAuthorization(delivered) {
			t.Fatal("wrong local model on repeat")
		}
		first, second := delivered.StartPeanutPayment(), delivered.StartPeanutPayment()
		if first() != nil || second() != nil || posts.Load() != 1 || conn.next.Load() != nil {
			t.Fatal("declined payment duplicated, charged or renewed")
		}
	})
}

func TestLocalRepeatModelBound(t *testing.T) {
	for _, model := range []string{PeanutModel, WalnutModel} {
		t.Run(model, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, conn, ctx, body, a, paid := repeatFixture(t, model)
				c.ConfirmPeanutRepeat(ctx, a, paid)
				if conn.next.Load() == nil {
					t.Fatal("missing signed approval")
				}
				other := WalnutModel
				if model == WalnutModel {
					other = PeanutModel
				}
				body["model"] = other
				if p := c.takePeanutRepeat(conn.Begin(ctx), &opening{}, body, strings.Repeat("b", 32)); p != nil || conn.next.Load() != nil {
					t.Fatal("other model must consume but never use the approval")
				}
			})
		})
	}
}

func TestPeanutRepeatRestrictions(t *testing.T) {
	for _, reason := range []string{"key", "provider", "limit", "tokens", "stale", "host", "other connection", "skipped", "old boot", "tamper", "nonce", "region", "waived", "pending", "expired", "not offered", "too long", "replay", "refund", "canceled"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, conn, ctx, body, a, paid := repeatFixture(t, PeanutModel)
				switch reason {
				case "waived":
					paid.CostMicrodollars = 0
				case "pending":
					paid.Disposition = DispositionIntentDurable
				case "not offered":
					a.peanutOpen.proof.RepeatWindowMS = 0
				case "too long":
					a.peanutOpen.proof.RepeatWindowMS = 1001
				case "replay":
					paid.AlreadySettled = true
				case "refund":
					paid.FinalizationOutcome = "refunded"
				case "expired":
					time.Sleep(time.Second)
				case "canceled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				}
				c.ConfirmPeanutRepeat(ctx, a, paid)
				next := conn.Begin(t.Context())
				nonce := strings.Repeat("b", 32)
				switch reason {
				case "key":
					body["api_key_lookup_hash"] = "other"
				case "provider":
					body["provider"] = map[string]string{"only": "not-hixtube"}
				case "limit":
					body["max_tokens"] = 64
				case "tokens":
					body["estimated_input_tokens"] = 21
				case "host":
					next = WithTrustedOnly(next)
				case "other connection":
					other := new(PeanutConnection)
					other.next.Store(next.Value(peanutRequestKey{}).(*peanutRequest).prior.Load())
					next = other.Begin(ctx)
				case "skipped":
					next = conn.Begin(ctx)
				case "old boot":
					signer, err := receipt.NewSigner()
					if err != nil {
						t.Fatal(err)
					}
					c.ConfigureStageDBoot(signer)
				case "tamper":
					next.Value(peanutRequestKey{}).(*peanutRequest).prior.Load().Grant.Workspace = "another"
				case "nonce":
					nonce = a.InvocationNonce
				case "region":
					c.region = "us-east4"
				case "stale":
					time.Sleep(time.Second)
				}
				if c.takePeanutRepeat(next, &opening{}, body, nonce) != nil {
					t.Fatal("unexpected delivery")
				}
			})
		})
	}
}
