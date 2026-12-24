package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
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

// refundedAnswer is the same for one that an earlier attempt gave back, and
// freeAnswer for one that it settled with a model that costs nothing.
const refundedAnswer = `{"data":{"authorization_id":"auth_first","settled":false,"already_settled":true,"disposition":"already_finalized","finalization_outcome":"refunded","cost_microdollars":0}}`

var freeAnswer = strings.Replace(closedAnswer, ":31", ":0", 1)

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

// saysNothing are replies that a client can read, and that do not say how the
// authorization was closed, or not for how much.
var saysNothing = map[string]string{
	"an empty reply":                          `{}`,
	"a reply without an outcome":              `{"data":{"authorization_id":"auth_first","settled":false,"already_settled":true,"disposition":"intent_durable","finalization_outcome":"pending"}}`,
	"a charge that is still to be booked":     `{"data":{"authorization_id":"auth_first","settled":false,"already_settled":false,"disposition":"intent_durable","finalization_outcome":"pending","cost_microdollars":77}}`,
	"another authorization's charge":          strings.NewReplacer("auth_first", "auth_other", ":31", ":77").Replace(closedAnswer),
	"a charge without its amount":             strings.Replace(closedAnswer, `"cost_microdollars":31,`, "", 1),
	"a charge of nothing, without its tokens": strings.NewReplacer(":12", ":0", ":4}", ":0}").Replace(freeAnswer),
	"a charge of nothing, still to be booked": strings.NewReplacer("already_finalized", "intent_durable", `outcome":"settled"`, `outcome":"pending"`).Replace(freeAnswer),
}

// everySilence is notAnswered and saysNothing in one.
func everySilence() map[string]func() (int, string, error) {
	all := maps.Clone(notAnswered)
	for name, reply := range saysNothing {
		all[name] = func() (int, string, error) { return http.StatusOK, reply, nil }
	}
	return all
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
// refund, the same bytes each time, until it is told. A reply that does not
// say how the authorization was closed tells it nothing.
func TestSealedItemsLaterAttemptWaitsForItsPrice(t *testing.T) {
	for terminal, send := range sealedTerminals {
		for name, silence := range everySilence() {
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

// TestSealedItemsLaterAttemptTakesTheChargeItIsTold: one answer that says how
// the authorization was closed is enough: by this attempt, or by an earlier
// one, whose charge and counts are the item's then, also when that is nothing.
func TestSealedItemsLaterAttemptTakesTheChargeItIsTold(t *testing.T) {
	const closedNow = `{"data":{"authorization_id":"auth_first","settled":true,"already_settled":false,"disposition":"finalized","finalization_outcome":"settled","cost_microdollars":44}}`
	const givenBackNow = `{"data":{"authorization_id":"auth_first","settled":true,"already_settled":false,"disposition":"finalized","finalization_outcome":"refunded","cost_microdollars":0}}`
	type told struct {
		answer              string
		cost, input, output int
	}
	cases := map[string]map[string]told{
		"settle": {"closed by itself": {closedNow, 44, 20, 8}},
		"refund": {"closed by itself": {givenBackNow, 0, 0, 0}},
	}
	for terminal := range sealedTerminals {
		cases[terminal]["settled before"] = told{closedAnswer, 31, 12, 4}
		cases[terminal]["settled before, for nothing"] = told{freeAnswer, 0, 12, 4}
		cases[terminal]["given back before"] = told{refundedAnswer, 0, 0, 0}
	}
	for terminal, send := range sealedTerminals {
		for name, tc := range cases[terminal] {
			t.Run(terminal+", "+name, func(t *testing.T) {
				ctx := itemOf(t.Context(), "the job", 4)
				cp, client, auth := authorizedOnce(ctx, t, true, func() (int, string, error) { return http.StatusOK, tc.answer, nil })
				result, err := send(ctx, client, auth)
				if err != nil || !result.HasCost() || result.CostMicrodollars != tc.cost {
					t.Fatalf("%s = (%+v, %v), want a charge of %d", terminal, result, err, tc.cost)
				}
				settled, ok := SealedItemSettlement(ctx)
				if !ok || !settled.CostKnown || settled.CostMicrodollars != tc.cost || settled.InputTokens != tc.input || settled.OutputTokens != tc.output {
					t.Fatalf("the item has the price (%+v, %v), want %d for %d tokens and %d", settled, ok, tc.cost, tc.input, tc.output)
				}
				if sent := len(cp.bodies) - 1; sent != 1 {
					t.Fatalf("the terminal was sent %d times, want once", sent)
				}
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
		took   time.Duration // at least; and at most a pause more, and the quick repeats of a settlement before it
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
	for _, name := range []string{"stopped", "out of time"} {
		tc := cases[name]
		for silence, reply := range saysNothing {
			tc.answer = func() (int, string, error) { return http.StatusOK, reply, nil }
			cases[name+", told "+silence] = tc
		}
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
					if result, err := send(ctx, client, auth); result != nil || err == nil {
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
					if took := time.Since(started); took < tc.took || took > tc.took+21*time.Second {
						t.Fatalf("the attempt went on for %v, want %v and a pause at most after the last try", took, tc.took)
					}
				})
			})
		}
	}
}

// TestNothingLeavesAfterTheEndThatTheJobWasAskedIn: the job is asked before
// each repetition and again as each terminal leaves, and its answer can take
// a while. What ends in that time counts although the job allows the send. A
// run that was stopped sends no refund any more, not the first one either. The
// first refund of an item whose own time is over still leaves: it does not end
// with its request. The first settlement does, and leaves if the request goes
// on, because it is for work that was done.
func TestNothingLeavesAfterTheEndThatTheJobWasAskedIn(t *testing.T) {
	const asking = refundDeadline / 2
	ends := map[string]func(context.Context) (ctx context.Context, end func()){
		"the run is stopped": func(ctx context.Context) (context.Context, func()) {
			run, stop := context.WithCancel(ctx)
			return itemOf(run, "the job", 4), stop
		},
		"the run is stopped, and the request does not see it": func(ctx context.Context) (context.Context, func()) {
			run, stop := context.WithCancel(ctx)
			return context.WithoutCancel(itemOf(run, "the job", 4)), stop
		},
		"the item's time is over": func(ctx context.Context) (context.Context, func()) {
			item, cancel := context.WithTimeout(itemOf(ctx, "the job", 4), asking/2)
			context.AfterFunc(ctx, cancel)
			return item, func() {}
		},
	}
	for name, ending := range ends {
		for terminal, send := range sealedTerminals {
			for _, again := range []bool{false, true} {
				// The first time, the first terminal leaves. The second time is
				// before a repetition, and the third as that leaves.
				for asked := 1; asked <= 3 && (again || asked == 1); asked++ {
					t.Run(fmt.Sprintf("%s, %s, a later attempt: %v, asked %d", name, terminal, again, asked), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							ctx, end := ending(t.Context())
							cp, client, auth := authorizedOnce(ctx, t, again, notAnswered["429"])
							cp.retryAfter = "1"
							times := 0
							ctx = sendcheck.With(ctx, func() error {
								if times++; times == asked {
									time.Sleep(asking)
									end()
								}
								return nil
							})
							if result, err := send(ctx, client, auth); result != nil || err == nil {
								t.Fatalf("%s = (%+v, %v), want it without an answer", terminal, result, err)
							}
							want := 1
							if asked == 1 {
								want = map[string]int{
									"refund, the item's time is over":                             1,
									"settle, the run is stopped, and the request does not see it": 1,
								}[terminal+", "+name]
							}
							if sent := len(cp.bodies) - 1; sent != want || times < asked {
								t.Fatalf("the terminal was sent %d times and the job asked %d times, want %d sent", sent, times, want)
							}
							if settled, ok := SealedItemSettlement(ctx); ok {
								t.Fatalf("the item has the price %+v, want none", settled)
							}
						})
					})
				}
			}
		}
	}
}

// TestOnlyALaterAttemptWaitsForItsPrice: an item's first attempt and a
// request that is no item's are priced as before, and their terminals are
// sent as often as before. A reply that the client can read is their answer.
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
			for silence, reply := range saysNothing {
				t.Run(tc.name+", "+terminal+", "+silence, func(t *testing.T) {
					ctx := t.Context()
					if tc.sealed {
						ctx = itemOf(ctx, "the job", 4)
					}
					cp, client, auth := authorizedOnce(ctx, t, tc.replay, func() (int, string, error) { return http.StatusOK, reply, nil })
					result, err := send(ctx, client, auth)
					if unread := tc.sealed && reply == `{}`; unread != (err != nil) || unread != (result == nil) {
						t.Fatalf("%s = (%+v, %v), want the reply as it is", terminal, result, err)
					}
					if sent := len(cp.bodies) - 1; sent != 1 || len(cp.pauses) != 0 {
						t.Fatalf("the terminal was sent %d times, with %d pauses, want once", sent, len(cp.pauses))
					}
				})
			}
		}
	}
}

// TestTerminalLeftForLaterEndsWithItsAuthorization: a settlement or refund
// whose answer was lost is sent again later. If another attempt of the item
// closed the authorization before it arrives, it is told how, with that
// attempt's counts, and nothing is left to send. It is not done when the
// answer is for another authorization or does not say what was charged.
func TestTerminalLeftForLaterEndsWithItsAuthorization(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		cost   int // below zero when there is more to send
	}{
		"settled by another attempt":              {closedAnswer, 31},
		"settled by another attempt, for nothing": {freeAnswer, 0},
		"given back by another attempt":           {refundedAnswer, 0},
		"settled by itself":                       {strings.NewReplacer(`:12`, `:20`, `:4}`, `:8}`).Replace(closedAnswer), 31},
		"without counts":                          {strings.Replace(closedAnswer, `,"input_tokens":12,"output_tokens":4`, "", 1), -1},
		"closed now, with other counts":           {strings.NewReplacer(`"already_settled":true,`, "", "already_finalized", "finalized").Replace(closedAnswer), -1},
		"told nothing":                            {saysNothing["an empty reply"], -1},
		"without an outcome":                      {saysNothing["a reply without an outcome"], -1},
		"still to be booked":                      {saysNothing["a charge that is still to be booked"], -1},
		"for another authorization":               {saysNothing["another authorization's charge"], -1},
		"without a cost":                          {saysNothing["a charge without its amount"], -1},
		"a charge of nothing, without its tokens": {saysNothing["a charge of nothing, without its tokens"], -1},
		"a charge of nothing, still to be booked": {saysNothing["a charge of nothing, still to be booked"], -1},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := itemOf(t.Context(), "the job", 4)
			_, client, auth := authorizedOnce(ctx, t, false, func() (int, string, error) { return http.StatusOK, tc.answer, nil })
			usage := Usage{InputTokens: 20, OutputTokens: 8, RouteType: "chat.completions"}
			frozen, err := client.FreezeSettle(context.Background(), auth.CopyForRetry(), usage)
			if err != nil {
				t.Fatal(err)
			}
			frozenRefund, err := client.FreezeRefund(context.Background(), auth.CopyForRetry(), http.StatusBadGateway, "provider_error", 1, nil)
			if err != nil {
				t.Fatal(err)
			}
			for way, send := range map[string]func() (*SettleResult, error){
				"a settlement as it was first sent": func() (*SettleResult, error) { return client.PostFrozenTerminal(context.Background(), *frozen) },
				"a settlement made anew":            func() (*SettleResult, error) { return client.Settle(context.Background(), auth.CopyForRetry(), usage) },
				"a refund as it was first sent":     func() (*SettleResult, error) { return client.PostFrozenTerminal(context.Background(), *frozenRefund) },
				"a refund made anew": func() (*SettleResult, error) {
					return client.RefundDetailed(context.Background(), auth.CopyForRetry(), http.StatusBadGateway, "provider_error", 1, nil)
				},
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
