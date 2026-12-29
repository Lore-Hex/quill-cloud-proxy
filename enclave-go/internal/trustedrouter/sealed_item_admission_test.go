package trustedrouter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	admissionBatch = "batch_00112233445566778899aabbccddeeff"
	admissionKey   = "tr-batch:" + admissionBatch + ":4"
	busyKeyAnswer  = `{"error":{"message":"Too many concurrent reserves for this API key","type":"rate_limited"}}`
	busyHostAnswer = `{"error":{"message":"Rate limit exceeded","type":"rate_limited"}}`
	admittedAnswer = `{"data":{"authorization_id":"auth_admitted"}}`
)

// admissionControlPlane answers the authorizations of one test and records
// what it was sent, when, and the pauses the client made between them.
type admissionControlPlane struct {
	answer func(attempt int, r *http.Request) (status int, body string, err error)
	// retryAfter is the Retry-After of every 429, a second when it is empty.
	// hints, when there are any, are those of one 429 after the other.
	retryAfter string
	hints      []string
	hosts      []string
	bodies     []string
	headers    []http.Header
	times      []time.Time
	pauses     []time.Duration
}

// client is a client of cp whose pauses take no time, unless the test runs on
// a clock of its own. Like Go's own transport it sends nothing for a request
// that is over.
func (cp *admissionControlPlane) client(baseURLs string, ownClock bool) *Client {
	client := New(baseURLs, "internal", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		defer func() { _ = r.Body.Close() }()
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		sent, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		cp.hosts = append(cp.hosts, r.URL.Host)
		cp.bodies = append(cp.bodies, string(sent))
		cp.headers = append(cp.headers, r.Header.Clone())
		cp.times = append(cp.times, time.Now())
		status, body, err := cp.answer(len(cp.hosts), r)
		if err != nil {
			return nil, err
		}
		header := make(http.Header)
		if status == http.StatusTooManyRequests {
			header.Set("Retry-After", cp.retryAfter)
			if cp.retryAfter == "" {
				header.Set("Retry-After", "1")
			}
			if len(cp.hints) > 0 {
				header.Set("Retry-After", cp.hints[0])
				cp.hints = cp.hints[1:]
			}
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})})
	pause := client.authorizeRetry.sleep
	client.authorizeRetry.sleep = func(ctx context.Context, delay time.Duration) error {
		cp.pauses = append(cp.pauses, delay)
		if ownClock {
			return pause(ctx, delay)
		}
		return ctx.Err()
	}
	return client
}

// authorizeForItem authorizes one request of each kind that an item can be.
var authorizeForItem = map[string]func(context.Context, *Client) (*Authorization, error){
	"chat":      authorizeChatRoute("chat.completions"),
	"responses": authorizeChatRoute("responses"),
	"messages":  authorizeChatRoute("messages"),
	"embeddings": func(ctx context.Context, c *Client) (*Authorization, error) {
		return c.AuthorizeEmbeddings(ctx, "sk-test", &qtypes.EmbeddingRequest{Model: "test/embed", IdempotencyKey: admissionKey, Provider: anyProvider()}, 10)
	},
}

func authorizeChatRoute(route string) func(context.Context, *Client) (*Authorization, error) {
	return func(ctx context.Context, c *Client) (*Authorization, error) {
		return c.AuthorizeWithRoute(ctx, "sk-test", &qtypes.OpenAIChatRequest{Model: "test/model", IdempotencyKey: admissionKey, Provider: anyProvider()}, route)
	}
}

func wantRefusal(t *testing.T, auth *Authorization, err error, status int, kind string) *ControlPlaneError {
	t.Helper()
	var refused *ControlPlaneError
	if auth != nil || !errors.As(err, &refused) || refused.StatusCode != status || refused.Type != kind {
		t.Fatalf("authorize = (%v, %v), want the control plane's %d %q", auth, err, status, kind)
	}
	return refused
}

// TestSealedItemAsksUntilItIsLetIn: a refusal for how many requests there are
// is not an item's answer. The item sends the same authorization again, after
// pauses that never fall short of the Retry-After it was given, that grow, and
// that have a bound.
func TestSealedItemAsksUntilItIsLetIn(t *testing.T) {
	const refusals = 12
	for name, authorize := range authorizeForItem {
		for _, tc := range []struct {
			retryAfter  string
			first, last time.Duration // the shortest pause, and the first one's bound
		}{
			{"1", time.Second, time.Second},
			{"7", 7 * time.Second, 7 * time.Second},
			{"120", 20 * time.Second, 20 * time.Second},
		} {
			t.Run(name+", Retry-After "+tc.retryAfter, func(t *testing.T) {
				cp := &admissionControlPlane{retryAfter: tc.retryAfter, answer: func(attempt int, _ *http.Request) (int, string, error) {
					switch {
					case attempt > refusals:
						return http.StatusOK, admittedAnswer, nil
					case attempt%2 == 0:
						return http.StatusTooManyRequests, busyHostAnswer, nil
					default:
						return http.StatusTooManyRequests, busyKeyAnswer, nil
					}
				}}
				auth, err := authorize(WithSealedItem(t.Context(), admissionBatch, 4), cp.client("http://127.0.0.1:18081", false))
				if err != nil || auth.AuthorizationID != "auth_admitted" || !auth.ForSealedItem() {
					t.Fatalf("authorize = (%+v, %v), want the item let in", auth, err)
				}
				if len(cp.bodies) != refusals+1 || len(cp.pauses) != refusals {
					t.Fatalf("%d attempts and %d pauses, want %d and %d", len(cp.bodies), len(cp.pauses), refusals+1, refusals)
				}
				for _, body := range cp.bodies {
					if body != cp.bodies[0] || !strings.Contains(body, `"idempotency_key":"`+admissionKey+`"`) || !strings.Contains(body, `"invocation_nonce":"`) {
						t.Fatalf("an attempt sent %s, want what the first one sent: %s", body, cp.bodies[0])
					}
				}
				// Where in the room it has each pause lies, from 0 to 1.
				bound, least, most := tc.last, 1.0, 0.0
				for i, pause := range cp.pauses {
					if pause < tc.first || pause > bound {
						t.Fatalf("pause %d is %v, want between %v and %v", i+1, pause, tc.first, bound)
					}
					if room := bound - tc.first; room > 0 {
						share := float64(pause-tc.first) / float64(room)
						least, most = min(least, share), max(most, share)
					}
					bound = min(2*bound, 20*time.Second)
				}
				if tc.first < 20*time.Second && most-least < 0.01 {
					t.Fatalf("the pauses are %v, want them drawn at random", cp.pauses)
				}
			})
		}
	}
}

// TestSealedItemsPauseGoesByTheRefusalBeforeIt: each pause goes by the
// Retry-After of the refusal it follows, and one that is no number of seconds
// counts as none. Every attempt has the headers of the first one, with the
// boot's signature of the bytes that they all send.
func TestSealedItemsPauseGoesByTheRefusalBeforeIt(t *testing.T) {
	signer, err := receipt.NewSignerFromSeed(bootCapabilitiesFixtureSeed)
	if err != nil {
		t.Fatal(err)
	}
	type bounds struct{ least, most time.Duration }
	want := []bounds{
		{0, 500 * time.Millisecond}, // "soon"
		{15 * time.Second, 20 * time.Second},
		{2 * time.Second, 8 * time.Second},
		{15 * time.Second, 20 * time.Second},
		{0, 8 * time.Second}, // "-3"
	}
	for name, authorize := range authorizeForItem {
		// On a clock of its own: a header tells how much time is left.
		t.Run(name, onOwnClock(func(t *testing.T) {
			cp := &admissionControlPlane{hints: []string{"soon", "15", "2", "15", "-3"}}
			cp.answer = func(attempt int, _ *http.Request) (int, string, error) {
				if attempt > len(want) {
					return http.StatusOK, admittedAnswer, nil
				}
				return http.StatusTooManyRequests, busyKeyAnswer, nil
			}
			client := cp.client("http://127.0.0.1:18081", false)
			client.ConfigureStageDBoot(signer)
			if _, err := authorize(WithSealedItem(t.Context(), admissionBatch, 4), client); err != nil {
				t.Fatal(err)
			}
			if len(cp.pauses) != len(want) || len(cp.headers) != len(want)+1 {
				t.Fatalf("%d pauses and %d attempts, want %d and one more", len(cp.pauses), len(cp.headers), len(want))
			}
			for i, pause := range cp.pauses {
				if pause < want[i].least || pause > want[i].most {
					t.Fatalf("pause %d is %v, want between %v and %v", i+1, pause, want[i].least, want[i].most)
				}
			}
			for i, header := range cp.headers {
				if header.Get("X-TR-Boot-Auth") == "" || !reflect.DeepEqual(header, cp.headers[0]) || cp.bodies[i] != cp.bodies[0] {
					t.Fatalf("attempt %d sent %s with %v, want what the first one sent: %s with %v", i+1, cp.bodies[i], header, cp.bodies[0], cp.headers[0])
				}
			}
		}))
	}
}

// TestOnlyASealedItemAsksUntilItIsLetIn: whoever waits for a request's answer
// is told at once, as before.
func TestOnlyASealedItemAsksUntilItIsLetIn(t *testing.T) {
	for name, authorize := range authorizeForItem {
		t.Run(name, func(t *testing.T) {
			cp := &admissionControlPlane{answer: func(attempt int, _ *http.Request) (int, string, error) {
				if attempt > 1 {
					t.Fatal("a request without a sealed item's mark asked again")
				}
				return http.StatusTooManyRequests, busyKeyAnswer, nil
			}}
			auth, err := authorize(t.Context(), cp.client("http://127.0.0.1:18081", false))
			wantRefusal(t, auth, err, http.StatusTooManyRequests, "rate_limited")
			if len(cp.bodies) != 1 || len(cp.pauses) != 0 {
				t.Fatalf("%d attempts and %d pauses, want one attempt", len(cp.bodies), len(cp.pauses))
			}
		})
	}
}

// TestSealedItemTakesEveryOtherRefusalAsItsAnswer: asking again changes
// nothing for a limit that the key's owner set, an empty account or a request
// that is refused for what it is, as its first answer or after a wait.
func TestSealedItemTakesEveryOtherRefusalAsItsAnswer(t *testing.T) {
	for _, tc := range []struct {
		status int
		kind   string
	}{
		{http.StatusTooManyRequests, "key_window_limit_exceeded"},
		{http.StatusTooManyRequests, "provider_rate_limited"},
		{http.StatusTooManyRequests, ""},
		{http.StatusPaymentRequired, "insufficient_credits"},
		{http.StatusPaymentRequired, "rate_limited"},
		{http.StatusForbidden, "forbidden"},
		{http.StatusBadRequest, "bad_request"},
		{http.StatusConflict, "conflict"},
	} {
		for name, authorize := range authorizeForItem {
			for waited := range 2 {
				cp := &admissionControlPlane{answer: func(attempt int, _ *http.Request) (int, string, error) {
					if attempt <= waited {
						return http.StatusTooManyRequests, busyKeyAnswer, nil
					}
					if attempt > waited+1 {
						t.Fatalf("%s, %d %q: the item asked again after its answer", name, tc.status, tc.kind)
					}
					return tc.status, `{"error":{"message":"no","type":"` + tc.kind + `"}}`, nil
				}}
				auth, err := authorize(WithSealedItem(t.Context(), admissionBatch, 4), cp.client("http://127.0.0.1:18081", false))
				if refused := wantRefusal(t, auth, err, tc.status, tc.kind); refused.Message != "no" {
					t.Fatalf("%s, %d %q: the item ends with %q, want the refusal's own message", name, tc.status, tc.kind, refused.Message)
				}
				if len(cp.bodies) != waited+1 || len(cp.pauses) != waited {
					t.Fatalf("%s, %d %q: %d attempts and %d pauses, want %d and %d", name, tc.status, tc.kind, len(cp.bodies), len(cp.pauses), waited+1, waited)
				}
			}
		}
	}
}

// numbered is the refusal of attempt n, with a message that says which it is.
func numbered(n int) string {
	return fmt.Sprintf(`{"error":{"message":"busy %d","type":"rate_limited"}}`, n)
}

// TestSealedItemStopsAskingInTime: a key that stays busy ends the item with
// the last refusal. No attempt begins half an hour after the first one began
// or later, whatever each one takes, and the last ones begin close to it.
func TestSealedItemStopsAskingInTime(t *testing.T) {
	for _, took := range []time.Duration{0, 3 * time.Second, 5 * time.Minute} {
		t.Run(fmt.Sprintf("an attempt takes %v", took), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cp := &admissionControlPlane{answer: func(attempt int, _ *http.Request) (int, string, error) {
					time.Sleep(took)
					return http.StatusTooManyRequests, numbered(attempt), nil
				}}
				client := cp.client("http://127.0.0.1:18081", true)
				auth, err := authorizeForItem["chat"](WithSealedItem(t.Context(), admissionBatch, 4), client)
				refused := wantRefusal(t, auth, err, http.StatusTooManyRequests, "rate_limited")
				if want := fmt.Sprintf("busy %d", len(cp.times)); refused.Message != want {
					t.Fatalf("the item ends with %q, want its last refusal, %q", refused.Message, want)
				}
				last := cp.times[len(cp.times)-1]
				if after := last.Sub(cp.times[0]); after >= 30*time.Minute || after < 30*time.Minute-took-21*time.Second {
					t.Fatalf("the last of %d attempts began after %v, want it shortly before half an hour", len(cp.times), after)
				}
				if waited := time.Since(last); waited != took {
					t.Fatalf("the item ended %v after its last attempt began, want it ended with that refusal, after %v", waited, took)
				}
				longest := time.Duration(0)
				for _, pause := range cp.pauses {
					longest = max(longest, pause)
				}
				if longest > 20*time.Second || (took < time.Minute && longest <= 17*time.Second) {
					t.Fatalf("the longest of %d pauses is %v, want them to grow, up to 20 seconds", len(cp.pauses), longest)
				}
			})
		})
	}
}

// TestSealedItemBeginsNoAttemptAfterALatePause: a pause that ends late, with
// the half hour or the item's own time or after them, is not followed by an
// attempt.
func TestSealedItemBeginsNoAttemptAfterALatePause(t *testing.T) {
	for _, tc := range []struct {
		name      string
		itemsTime time.Duration // none when zero
		wakesAt   time.Duration // counted from the first attempt
	}{
		{"at the half hour", 0, 30 * time.Minute},
		{"after the half hour", 0, 31 * time.Minute},
		{"at the end of the item's time", 10 * time.Minute, 10 * time.Minute},
		{"after the item's time", 10 * time.Minute, 11 * time.Minute},
		{"after both", 10 * time.Minute, 31 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				cp := &admissionControlPlane{answer: func(attempt int, _ *http.Request) (int, string, error) {
					if attempt > 1 {
						t.Fatal("the item asked again after its time")
					}
					return http.StatusTooManyRequests, numbered(attempt), nil
				}}
				client := cp.client("http://127.0.0.1:18081", true)
				client.authorizeRetry.sleep = func(context.Context, time.Duration) error {
					time.Sleep(time.Until(started.Add(tc.wakesAt)))
					return nil
				}
				ctx := t.Context()
				if tc.itemsTime > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.itemsTime)
					defer cancel()
				}
				auth, err := authorizeForItem["chat"](WithSealedItem(ctx, admissionBatch, 4), client)
				if tc.itemsTime == 0 {
					wantRefusal(t, auth, err, http.StatusTooManyRequests, "rate_limited")
				} else if auth != nil || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("authorize = (%v, %v), want the end of the item's time", auth, err)
				}
			})
		})
	}
}

// TestSealedItemsLastAttemptIsNotCut: the half hour says when an attempt may
// begin. One that began in time and is answered after it counts.
func TestSealedItemsLastAttemptIsNotCut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// With pauses of 20 seconds the ninetieth attempt is the last one that
		// begins in time. It takes a second longer than is left.
		const last = 29*time.Minute + 40*time.Second
		started := time.Now()
		cp := &admissionControlPlane{retryAfter: "20", answer: func(attempt int, r *http.Request) (int, string, error) {
			if time.Since(started) < last {
				return http.StatusTooManyRequests, numbered(attempt), nil
			}
			select {
			case <-time.After(21 * time.Second):
				return http.StatusOK, admittedAnswer, nil
			case <-r.Context().Done():
				return 0, "", r.Context().Err()
			}
		}}
		auth, err := authorizeForItem["chat"](WithSealedItem(t.Context(), admissionBatch, 4), cp.client("http://127.0.0.1:18081", true))
		if err != nil || auth.AuthorizationID != "auth_admitted" {
			t.Fatalf("authorize = (%+v, %v), want the item let in by its last attempt", auth, err)
		}
		if began := cp.times[len(cp.times)-1].Sub(started); len(cp.times) != 90 || began != last || time.Since(started) <= 30*time.Minute {
			t.Fatalf("the last of %d attempts began after %v and the item was let in after %v", len(cp.times), began, time.Since(started))
		}
	})
}

// TestSealedItemsWaitEndsWithItsRun: a run that is stopped, or an item whose
// own time is over, does not go on asking.
func TestSealedItemsWaitEndsWithItsRun(t *testing.T) {
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(want.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cp := &admissionControlPlane{answer: func(int, *http.Request) (int, string, error) {
					return http.StatusTooManyRequests, busyKeyAnswer, nil
				}}
				client := cp.client("http://127.0.0.1:18081", true)
				const after = 5 * time.Minute
				var ctx context.Context
				var cancel context.CancelFunc
				if want == context.Canceled {
					ctx, cancel = context.WithCancel(t.Context())
					time.AfterFunc(after, cancel)
				} else {
					ctx, cancel = context.WithTimeout(t.Context(), after)
				}
				defer cancel()
				started := time.Now()
				auth, err := authorizeForItem["chat"](WithSealedItem(ctx, admissionBatch, 4), client)
				if auth != nil || !errors.Is(err, want) {
					t.Fatalf("authorize = (%v, %v), want %v", auth, err, want)
				}
				if took := time.Since(started); took != after {
					t.Fatalf("the item asked for %v, want it ended after %v", took, after)
				}
			})
		})
	}
}

// lateTimer is a context whose deadline has come before its timer says so.
type lateTimer struct{ context.Context }

func (lateTimer) Done() <-chan struct{} { return nil }
func (lateTimer) Err() error            { return nil }

// TestSealedItemBeginsNoFirstAttemptOutOfTime: an item whose run was stopped,
// or whose time was over, before it asked at all does not ask.
func TestSealedItemBeginsNoFirstAttemptOutOfTime(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now())
	defer cancelExpired()
	for name, tc := range map[string]struct {
		ctx  context.Context
		want error
	}{
		"stopped":                     {canceled, context.Canceled},
		"out of time":                 {expired, context.DeadlineExceeded},
		"out of time, the timer late": {lateTimer{expired}, context.DeadlineExceeded},
	} {
		for kind, authorize := range authorizeForItem {
			t.Run(name+", "+kind, func(t *testing.T) {
				cp := &admissionControlPlane{answer: func(int, *http.Request) (int, string, error) {
					return http.StatusOK, admittedAnswer, nil
				}}
				auth, err := authorize(WithSealedItem(tc.ctx, admissionBatch, 4), cp.client("http://127.0.0.1:18081", false))
				if auth != nil || !errors.Is(err, tc.want) || len(cp.bodies) != 0 {
					t.Fatalf("authorize = (%v, %v) after %d attempts, want none and %v", auth, err, len(cp.bodies), tc.want)
				}
			})
		}
	}
}

// TestSealedItemAsksWhereItAskedBefore: an attempt whose answer was lost may
// have been taken by the authority it went to, and the next ones go there
// too, after a refusal for now as well. Each attempt has the retries of any
// authorization.
func TestSealedItemAsksWhereItAskedBefore(t *testing.T) {
	const first, second = "127.0.0.1:18081", "127.0.0.1:18082"
	cp := &admissionControlPlane{}
	cp.answer = func(attempt int, r *http.Request) (int, string, error) {
		switch attempt {
		case 1:
			return 0, "", &dialFailure{err: errors.New("unavailable")}
		case 2, 5, 6:
			return http.StatusServiceUnavailable, `{"error":{"message":"lost","type":"service_unavailable"}}`, nil
		case 3, 4:
			return http.StatusTooManyRequests, busyKeyAnswer, nil
		default:
			return http.StatusOK, admittedAnswer, nil
		}
	}
	auth, err := authorizeForItem["chat"](WithSealedItem(t.Context(), admissionBatch, 4), cp.client("http://"+first+",http://"+second, false))
	if err != nil || auth.AuthorizationID != "auth_admitted" {
		t.Fatalf("authorize = (%+v, %v), want the item let in", auth, err)
	}
	if want := []string{first, second, second, second, second, second, second}; !slices.Equal(cp.hosts, want) {
		t.Fatalf("attempts went to %v, want %v", cp.hosts, want)
	}
}
