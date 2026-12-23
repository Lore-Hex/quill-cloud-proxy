package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// closedAnswer is what the control plane answers to every later terminal of an
// authorization that an earlier attempt settled.
const closedAnswer = `{"data":{"authorization_id":"auth_first","settled":true,"already_settled":true,"disposition":"already_finalized","finalization_outcome":"settled","cost_microdollars":31,"input_tokens":12,"output_tokens":4}}`

// sealedTerminals closes an attempt that used 20 tokens and 8, or that failed.
var sealedTerminals = map[string]func(context.Context, *Client, *Authorization) (*SettleResult, error){
	"settle": func(ctx context.Context, c *Client, auth *Authorization) (*SettleResult, error) {
		return c.Settle(ctx, auth, Usage{InputTokens: 20, OutputTokens: 8, RouteType: "chat.completions"})
	},
	"refund": func(ctx context.Context, c *Client, auth *Authorization) (*SettleResult, error) {
		return c.RefundDetailed(ctx, auth, http.StatusBadGateway, "provider_error", 1, nil)
	},
}

// notAnswered are the ways in which it stays open what became of a terminal.
var notAnswered = map[string]func() (int, string, error){
	"500":                       refusedWith(http.StatusInternalServerError, "internal_error"),
	"502":                       refusedWith(http.StatusBadGateway, ""),
	"503":                       refusedWith(http.StatusServiceUnavailable, "service_unavailable"),
	"504":                       refusedWith(http.StatusGatewayTimeout, ""),
	"408":                       refusedWith(http.StatusRequestTimeout, ""),
	"429":                       refusedWith(http.StatusTooManyRequests, "rate_limited"),
	"a broken connection":       func() (int, string, error) { return 0, "", io.ErrUnexpectedEOF },
	"another transport error":   func() (int, string, error) { return 0, "", errors.New("no route") },
	"an answer that ends early": func() (int, string, error) { return http.StatusOK, `{"data":{"authorization_id":"auth_f`, nil },
}

func refusedWith(status int, kind string) func() (int, string, error) {
	return func() (int, string, error) {
		return status, fmt.Sprintf(`{"error":{"message":"no","type":%q}}`, kind), nil
	}
}

// authorizedOnce has a request authorized, as one that was authorized before
// when replay says so, on a control plane that answers what comes after it
// with answer.
func authorizedOnce(ctx context.Context, t *testing.T, replay bool, answer func() (int, string, error)) (*admissionControlPlane, *Client, *Authorization) {
	t.Helper()
	cp := &admissionControlPlane{retryAfter: "7"}
	cp.answer = func(attempt int, _ *http.Request) (int, string, error) {
		if attempt > 1 {
			return answer()
		}
		var sent struct {
			Nonce string `json:"invocation_nonce"`
		}
		if err := json.Unmarshal([]byte(cp.bodies[0]), &sent); err != nil {
			return 0, "", err
		}
		return http.StatusOK, fmt.Sprintf(`{"data":{"authorization_id":"auth_first","invocation_nonce":%q,"idempotent_replay":%t}}`, sent.Nonce, replay), nil
	}
	client := cp.client("http://127.0.0.1:18081", true)
	auth, err := authorizeForItem["chat"](ctx, client)
	if err != nil || auth.IdempotentReplay != replay {
		t.Fatalf("authorize = (%+v, %v), want an authorization, a repeated one: %v", auth, err, replay)
	}
	return cp, client, auth
}

// TestSealedItemsLaterAttemptWaitsForItsPrice: an earlier attempt may have
// been charged under a later attempt's authorization, so only the control
// plane knows the item's price. The later attempt sends its settlement or
// refund, the same bytes each time, until it is told.
func TestSealedItemsLaterAttemptWaitsForItsPrice(t *testing.T) {
	for terminal, send := range sealedTerminals {
		for name, silence := range notAnswered {
			t.Run(terminal+", "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					const out = 10 * time.Minute
					started := time.Now()
					ctx := itemOf(t.Context(), "the job", 4)
					cp, client, auth := authorizedOnce(ctx, t, true, func() (int, string, error) {
						if time.Since(started) < out {
							return silence()
						}
						return http.StatusOK, closedAnswer, nil
					})
					result, err := send(ctx, client, auth)
					if err != nil || !result.HasCost() || result.CostMicrodollars != 31 || !result.AlreadySettled {
						t.Fatalf("%s = (%+v, %v), want the charge that there is", terminal, result, err)
					}
					if settled, ok := SealedItemSettlement(ctx); !ok || !settled.CostKnown || settled.CostMicrodollars != 31 || settled.InputTokens != 12 || settled.OutputTokens != 4 {
						t.Fatalf("the item has the price (%+v, %v), want that of the first attempt", settled, ok)
					}
					if took := time.Since(started); took < out || took > out+21*time.Second {
						t.Fatalf("the item was priced after %v, want it soon after %v", took, out)
					}
					for _, body := range cp.bodies[1:] {
						if body != cp.bodies[1] || !strings.Contains(body, `"authorization_id":"auth_first"`) {
							t.Fatalf("sent %s, want what was sent first: %s", body, cp.bodies[1])
						}
					}
					if least := slices.Min(cp.pauses); name == "429" && least < 7*time.Second {
						t.Fatalf("a pause took %v, want none shorter than the Retry-After", least)
					}
				})
			})
		}
	}
}

// TestSealedItemsWaitForItsPriceEnds: a refusal of the terminal itself is its
// answer, and an attempt that was stopped, whose time is over or whose job may
// send nothing more does not go on asking. The item has no price then.
func TestSealedItemsWaitForItsPriceEnds(t *testing.T) {
	const after = 5 * time.Minute
	type attempt struct {
		answer func() (int, string, error)
		ctx    func(context.Context) (context.Context, context.CancelFunc)
		took   time.Duration // at least; and at most a pause more
	}
	asItIs := func(ctx context.Context) (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }
	cases := map[string]attempt{
		"stopped": {notAnswered["503"], func(ctx context.Context) (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(ctx)
			time.AfterFunc(after, cancel)
			return ctx, cancel
		}, after},
		"out of time": {notAnswered["503"], func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, after)
		}, after},
		"not allowed to send": {notAnswered["503"], func(ctx context.Context) (context.Context, context.CancelFunc) {
			end := time.Now().Add(after)
			return context.WithCancel(sendcheck.With(ctx, func() error {
				if !time.Now().Before(end) {
					return errors.New("the job's hard end")
				}
				return nil
			}))
		}, after},
	}
	for _, status := range []int{400, 401, 402, 403, 404, 409, 410, 422} {
		cases[fmt.Sprintf("refused with %d", status)] = attempt{refusedWith(status, "no"), asItIs, 0}
	}
	for terminal, send := range sealedTerminals {
		for name, tc := range cases {
			t.Run(terminal+", "+name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					started := time.Now()
					run, cancel := tc.ctx(t.Context())
					defer cancel()
					ctx := itemOf(run, "the job", 4)
					cp, client, auth := authorizedOnce(ctx, t, true, tc.answer)
					result, err := send(ctx, client, auth)
					if result != nil || err == nil {
						t.Fatalf("%s = (%+v, %v), want it without an answer", terminal, result, err)
					}
					if settled, ok := SealedItemSettlement(ctx); ok {
						t.Fatalf("the item has the price %+v, want none", settled)
					}
					if sent := len(cp.bodies) - 1; (tc.took == 0) != (sent == 1) {
						t.Fatalf("the terminal was sent %d times", sent)
					}
					if last := cp.times[len(cp.times)-1].Sub(started); tc.took > 0 && last >= tc.took {
						t.Fatalf("the terminal was sent after %v, want nothing sent from %v on", last, tc.took)
					}
					if took := time.Since(started); took < tc.took || took > tc.took+20*time.Second {
						t.Fatalf("the attempt went on for %v, want %v and a pause at most", took, tc.took)
					}
				})
			})
		}
	}
}

// TestOnlyALaterAttemptWaitsForItsPrice: an item's first attempt and a
// request that is no item's are priced as before, and their terminals are
// sent as often as before.
func TestOnlyALaterAttemptWaitsForItsPrice(t *testing.T) {
	for _, tc := range []struct {
		name           string
		sealed, replay bool
	}{
		{"an item's first attempt", true, false},
		{"a request whose authorization was answered twice", false, true},
		{"a request", false, false},
	} {
		for terminal, send := range sealedTerminals {
			for silence, want := range map[string]int{"503": 3, "429": 1, "another transport error": 1} {
				if terminal == "refund" {
					want = 1
				}
				t.Run(tc.name+", "+terminal+", "+silence, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						ctx := t.Context()
						if tc.sealed {
							ctx = itemOf(ctx, "the job", 4)
						}
						cp, client, auth := authorizedOnce(ctx, t, tc.replay, notAnswered[silence])
						if auth.SealedItemAgain() {
							t.Fatal("the authorization counts as that of an item's later attempt")
						}
						if result, err := send(ctx, client, auth); result != nil || err == nil {
							t.Fatalf("%s = (%+v, %v), want it without an answer", terminal, result, err)
						}
						if sent := len(cp.bodies) - 1; sent != want || len(cp.pauses) != 0 {
							t.Fatalf("the terminal was sent %d times, with %d pauses, want %d and none", sent, len(cp.pauses), want)
						}
					})
				})
			}
		}
	}
}

// TestSettlementLeftForLaterEndsWithItsAuthorization: a settlement whose
// answer was lost is sent again later. If another attempt of the item closed
// the authorization before it arrives, it is told how, with that attempt's
// counts, and nothing is left to send. It is not done when the answer is for
// another authorization or does not say what was charged.
func TestSettlementLeftForLaterEndsWithItsAuthorization(t *testing.T) {
	const refunded = `{"data":{"authorization_id":"auth_first","settled":false,"already_settled":true,"disposition":"already_finalized","finalization_outcome":"refunded","cost_microdollars":0}}`
	for name, tc := range map[string]struct {
		answer string
		cost   int // below zero when there is more to send
	}{
		"settled by another attempt":              {closedAnswer, 31},
		"given back by another attempt":           {refunded, 0},
		"settled by itself":                       {strings.NewReplacer(`:12`, `:20`, `:4}`, `:8}`).Replace(closedAnswer), 31},
		"for another authorization":               {strings.Replace(closedAnswer, "auth_first", "auth_other", 1), -1},
		"without counts":                          {strings.Replace(closedAnswer, `,"input_tokens":12,"output_tokens":4`, "", 1), -1},
		"without a cost":                          {strings.Replace(closedAnswer, `"cost_microdollars":31,`, "", 1), -1},
		"a charge of nothing, which may be a gap": {strings.Replace(closedAnswer, ":31", ":0", 1), -1},
		"closed now, with other counts":           {strings.NewReplacer(`"already_settled":true,`, "", "already_finalized", "finalized").Replace(closedAnswer), -1},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := itemOf(t.Context(), "the job", 4)
			_, client, auth := authorizedOnce(ctx, t, false, func() (int, string, error) { return http.StatusOK, tc.answer, nil })
			usage := Usage{InputTokens: 20, OutputTokens: 8, RouteType: "chat.completions"}
			frozen, err := client.FreezeSettle(context.Background(), auth.CopyForRetry(), usage)
			if err != nil {
				t.Fatal(err)
			}
			for way, send := range map[string]func() (*SettleResult, error){
				"as it was first sent": func() (*SettleResult, error) { return client.PostFrozenTerminal(context.Background(), *frozen) },
				"made anew":            func() (*SettleResult, error) { return client.Settle(context.Background(), auth.CopyForRetry(), usage) },
			} {
				result, err := send()
				if tc.cost < 0 {
					if result != nil || err == nil {
						t.Fatalf("%s = (%+v, %v), want it still to be sent", way, result, err)
					}
					continue
				}
				if err != nil || !result.HasCost() || result.CostMicrodollars != tc.cost {
					t.Fatalf("%s = (%+v, %v), want it done, and a charge of %d", way, result, err, tc.cost)
				}
			}
			if _, ok := SealedItemSettlement(ctx); ok {
				t.Fatal("the item's answer was given a price after it was written")
			}
		})
	}
}
