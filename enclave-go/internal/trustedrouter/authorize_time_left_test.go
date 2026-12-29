package trustedrouter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const authorizedReply = `{"data":{"authorization_id":"auth_once","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"endpoint_1","provider":"openai","usage_type":"Credits","limit_usage_type":"Credits","additional_cost_reservation_microdollars":100,"route_candidates":[]}}`

// timeLeftPlane is a control plane whose nth reply takes the nth of takes and
// is a 503, but for the last, which authorizes. A reply that its caller stops
// waiting for never comes. told are the times left that each try told, which
// must be what its request really has, and signed whether each had a signature.
type timeLeftPlane struct {
	t      *testing.T
	takes  []time.Duration
	told   [][]string
	signed []bool
	// undialable are the hosts that nothing connects to, a second late.
	undialable string
}

func (p *timeLeftPlane) RoundTrip(r *http.Request) (*http.Response, error) {
	told := r.Header.Values(timeLeftHeader)
	p.told, p.signed = append(p.told, told), append(p.signed, r.Header.Get(spendlease.BootAuthHeader) != "")
	if deadline, ok := r.Context().Deadline(); !ok || !slices.Equal(told, []string{strconv.FormatInt(time.Until(deadline).Milliseconds(), 10)}) {
		p.t.Errorf("a try told %q and has %v (a deadline: %v)", told, time.Until(deadline), ok)
	}
	if r.URL.Host == p.undialable {
		time.Sleep(time.Second)
		return nil, &dialFailure{err: errors.New("refused")}
	}
	if len(p.takes) == 0 {
		return nil, fmt.Errorf("one request too many, to %s", r.URL.Path)
	}
	takes := p.takes[0]
	p.takes = p.takes[1:]
	answers := time.NewTimer(takes)
	defer answers.Stop()
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-answers.C:
	}
	status, body := http.StatusServiceUnavailable, `{"error":{"message":"contended","type":"service_unavailable"}}`
	if len(p.takes) == 0 {
		status, body = http.StatusOK, authorizedReply
	}
	return &http.Response{StatusCode: status, Header: make(http.Header), Request: r, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// onOwnClock runs a test on a clock that moves only when everything waits.
func onOwnClock(test func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) { synctest.Test(t, test) }
}

// TestEachTryTellsHowLongTheClientStillWaits: every try of an authorize tells
// what is left of the one budget that all its tries share, or of its caller's
// own deadline when that ends first.
func TestEachTryTellsHowLongTheClientStillWaits(t *testing.T) {
	const second = time.Second
	for _, tc := range []struct {
		name       string
		caller     time.Duration
		takes      []time.Duration
		undialable string
		want       [][]string
		fails      bool
	}{
		{"one try", 0, []time.Duration{second}, "", [][]string{{"28000"}}, false},
		{"a first try of twenty seconds", 0, []time.Duration{20 * second, 6 * second}, "", [][]string{{"28000"}, {"7000"}}, false},
		{"three tries", 0, []time.Duration{second, 2*second + 1, second}, "", [][]string{{"28000"}, {"26000"}, {"22999"}}, false},
		{"a caller that waits less", 9 * second, []time.Duration{2 * second, second}, "", [][]string{{"9000"}, {"6000"}}, false},
		{"a caller that waits longer", time.Hour, []time.Duration{second}, "", [][]string{{"28000"}}, false},
		{"another endpoint", 0, []time.Duration{second}, "127.0.0.1:1", [][]string{{"28000"}, {"27000"}}, false},
		{"no time for the second try", 0, []time.Duration{20 * second, 8 * second}, "", [][]string{{"28000"}, {"7000"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				plane := &timeLeftPlane{t: t, takes: tc.takes, undialable: tc.undialable}
				client := New("http://127.0.0.1:1,http://127.0.0.1:2", "internal", &http.Client{Transport: plane})
				client.authorizeRetry.sleep = aSecondLater
				ctx := t.Context()
				if tc.caller > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.caller)
					defer cancel()
				}
				_, err := client.Authorize(ctx, "sk-test", &qtypes.OpenAIChatRequest{Model: "openai/gpt-4o-mini",
					Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "private input"}}})
				if (err != nil) != tc.fails {
					t.Fatalf("Authorize: %v", err)
				}
				if !slices.EqualFunc(plane.told, tc.want, slices.Equal) {
					t.Fatalf("told %q, want %q", plane.told, tc.want)
				}
			})
		})
	}
}

// withoutAsyncSwitches is for clients whose switches a test sets by itself: New
// reads them from the environment.
func withoutAsyncSwitches(t *testing.T) {
	t.Helper()
	for _, name := range []string{"TR_ASYNC_SETTLE_SHADOW", "TR_ASYNC_SETTLE_NEGOTIATE"} {
		t.Setenv(name, "") // puts the old value back afterwards
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

// aSecondLater is a retry policy's wait, always of one second.
func aSecondLater(ctx context.Context, _ time.Duration) error {
	time.Sleep(time.Second)
	return ctx.Err()
}

// TestEveryKindOfAuthorizeTellsItsTime: a first try and a second one tell it for
// each route, for a sealed item, for an item of a provider's own batch, for a
// video whose providers are named, whatever else a client has switched on, as
// the enclave's has, and whether the budget ends first or the caller.
func TestEveryKindOfAuthorizeTellsItsTime(t *testing.T) {
	withoutAsyncSwitches(t)
	signer, err := receipt.NewSignerFromSeed(bootCapabilitiesFixtureSeed)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]func(context.Context, *Client) (*Authorization, error){
		"rerank": func(ctx context.Context, c *Client) (*Authorization, error) {
			return c.AuthorizeEmbeddingsWithRouteSync(ctx, "sk-test", &qtypes.EmbeddingRequest{Model: "test/rerank"}, 3, "rerank")
		},
		"video": func(ctx context.Context, c *Client) (*Authorization, error) {
			auth, _, err := c.AuthorizeVideo(ctx, "sk-test", "test/video", "720p", admissionKey, "", nil, 100)
			return auth, err
		},
		"video of named providers": func(ctx context.Context, c *Client) (*Authorization, error) {
			auth, _, err := c.AuthorizeVideo(WithVideoAllowedProviders(ctx, []string{"openai"}), "sk-test", "test/video", "720p", admissionKey, "", nil, 100)
			return auth, err
		},
	}
	for _, route := range []string{"images", "audio.speech", "audio.transcriptions", "designs", "decide", "tools.fetch",
		"responses.web_search", "fusion.panel", "polyphemus.select"} {
		kinds[route] = authorizeChatRoute(route)
	}
	embeddings := func(route string) func(context.Context, *Client) (*Authorization, error) {
		return func(ctx context.Context, c *Client) (*Authorization, error) {
			return c.AuthorizeEmbeddingsWithRoute(ctx, "sk-test", &qtypes.EmbeddingRequest{Model: "test/model", IdempotencyKey: admissionKey}, 10, route)
		}
	}
	// A decision goes as a chat request to a provider's own model, and as an
	// embedding to one that is hosted.
	kinds["hosted decide"] = embeddings("decide")
	kinds["hosted decide with images"] = func(ctx context.Context, c *Client) (*Authorization, error) {
		return c.AuthorizeEmbeddingsWithRouteSync(ctx, "sk-test", &qtypes.EmbeddingRequest{Model: "test/model", IdempotencyKey: admissionKey}, 10, "decide")
	}
	// The item of a provider's own batch has no key at hand, only its hash.
	for route, authorize := range map[string]func(context.Context, *Client) (*Authorization, error){
		"batch.native.chat.completions": authorizeChatRoute("batch.native.chat.completions"),
		"batch.native.embeddings":       embeddings("batch.native.embeddings"),
	} {
		kinds[route] = func(ctx context.Context, c *Client) (*Authorization, error) {
			ctx, err := WithAPIKeyLookupHash(ctx, strings.Repeat("ab", 32))
			if err != nil {
				return nil, err
			}
			return authorize(WithAuthorizationInvocation(ctx), c)
		}
	}
	for name, authorize := range authorizeForItem {
		kinds[name] = authorize
		kinds["sealed "+name] = func(ctx context.Context, c *Client) (*Authorization, error) {
			return authorize(WithSealedItem(ctx, admissionBatch, 4), c)
		}
	}
	negotiate := func(c *Client) {
		c.asyncNegotiate, c.asyncTicketKeys = true, map[string]asyncTicketKey{"test": {}}
	}
	clients := map[string]func(*Client){
		"plain":         func(*Client) {},
		"signed":        func(c *Client) { c.ConfigureStageDBoot(signer) },
		"OpenAI safety": func(c *Client) { c.EnableOpenAISafetyIdentifiers() },
		"negotiating":   negotiate,
		"shadowing":     func(c *Client) { c.asyncShadow = true },
		"all": func(c *Client) {
			c.ConfigureStageDBoot(signer)
			c.EnableOpenAISafetyIdentifiers()
			negotiate(c)
			c.asyncShadow = true
		},
	}
	for kind, authorize := range kinds {
		for with, configure := range clients {
			for caller, want := range map[time.Duration][][]string{
				time.Hour:        {{"28000"}, {"7000"}},
				26 * time.Second: {{"26000"}, {"5000"}},
			} {
				t.Run(fmt.Sprintf("%s, %s, %v", kind, with, caller), onOwnClock(func(t *testing.T) {
					plane := &timeLeftPlane{t: t, takes: []time.Duration{20 * time.Second, time.Second}}
					client := New("http://127.0.0.1:1", "internal", &http.Client{Transport: plane})
					client.authorizeRetry.sleep = aSecondLater
					configure(client)
					ctx, cancel := context.WithTimeout(t.Context(), caller)
					defer cancel()
					if _, err := authorize(ctx, client); err != nil {
						t.Fatal(err)
					}
					if !slices.EqualFunc(plane.told, want, slices.Equal) {
						t.Fatalf("told %q, want %q", plane.told, want)
					}
				}))
			}
		}
	}
}

// TestEveryClientTellsItsTime, however it was made: the enclave's is made from
// what it is started with. Its transport waits for an answer longer than the
// control plane may work for one, which is 20 seconds however much it is told:
// one that gave up sooner would leave holds that nobody uses.
func TestEveryClientTellsItsTime(t *testing.T) {
	withoutAsyncSwitches(t)
	const url, token = "http://127.0.0.1:1", "internal"
	boot := &qtypes.BootstrapData{TrustedRouterBaseURL: url, TrustedRouterInternalToken: token, Region: "us-central1"}
	for name, makes := range map[string]func(*testing.T) *Client{
		"New":              func(*testing.T) *Client { return New(url, token, nil) },
		"NewFromBootstrap": func(*testing.T) *Client { return NewFromBootstrap(boot) },
		"NewFromEnv": func(t *testing.T) *Client {
			t.Setenv("TR_CONTROL_PLANE_BASE_URL", url)
			t.Setenv("TR_INTERNAL_GATEWAY_TOKEN", token)
			return NewFromEnv()
		},
	} {
		t.Run(name, func(t *testing.T) {
			for _, name := range []string{"TR_CONTROL_PLANE_BASE_URL", "TR_INTERNAL_GATEWAY_TOKEN", "TR_REGION"} {
				t.Setenv(name, "")
			}
			client := makes(t)
			const works = 20 * time.Second
			transport, ok := client.httpc.Transport.(*http.Transport)
			if !ok || transport.ResponseHeaderTimeout != 0 && transport.ResponseHeaderTimeout <= works {
				t.Fatalf("the transport %T waits %v for an answer, want more than %v", client.httpc.Transport, transport.ResponseHeaderTimeout, works)
			}
			synctest.Test(t, func(t *testing.T) {
				// Its own but for the network and the length of a pause.
				plane := &timeLeftPlane{t: t, takes: []time.Duration{20 * time.Second, time.Second}}
				client.httpc.Transport, client.authorizeRetry.sleep = plane, aSecondLater
				if _, err := authorizeForItem["chat"](t.Context(), client); err != nil {
					t.Fatal(err)
				}
				if want := [][]string{{"28000"}, {"7000"}}; !slices.EqualFunc(plane.told, want, slices.Equal) {
					t.Fatalf("told %q, want %q", plane.told, want)
				}
			})
		})
	}
}

// TestASealedItemThatAsksAgainTellsWhatItsCallerHasLeft: one that is refused
// for now has the whole budget again after its pause, or less when its caller's
// deadline ends that.
func TestASealedItemThatAsksAgainTellsWhatItsCallerHasLeft(t *testing.T) {
	withoutAsyncSwitches(t)
	for caller, want := range map[time.Duration][]string{
		time.Hour:        {"28000", "28000", "28000"},
		31 * time.Second: {"28000", "28000", "6000"},
	} {
		for name, authorize := range authorizeForItem {
			t.Run(fmt.Sprintf("%s, %v", name, caller), onOwnClock(func(t *testing.T) {
				cp := &admissionControlPlane{answer: func(attempt int, _ *http.Request) (int, string, error) {
					switch attempt {
					case 1:
						return http.StatusTooManyRequests, busyKeyAnswer, nil
					case 2:
						time.Sleep(19 * time.Second)
						return http.StatusTooManyRequests, busyKeyAnswer, nil
					}
					return http.StatusOK, admittedAnswer, nil
				}}
				client := cp.client("http://127.0.0.1:1", false)
				pauses := []time.Duration{time.Second, 5 * time.Second}
				client.authorizeRetry.sleep = func(ctx context.Context, _ time.Duration) error {
					time.Sleep(pauses[0])
					pauses = pauses[1:]
					return ctx.Err()
				}
				ctx, cancel := context.WithTimeout(WithSealedItem(t.Context(), admissionBatch, 4), caller)
				defer cancel()
				if _, err := authorize(ctx, client); err != nil {
					t.Fatal(err)
				}
				var told []string
				for _, header := range cp.headers {
					told = append(told, header.Values(timeLeftHeader)...)
				}
				if !slices.Equal(told, want) {
					t.Fatalf("told %q, want %q", told, want)
				}
			}))
		}
	}
}

// TestALeasesReserveTellsItsTime: the authorize behind a request that a lease
// already let in ends with the lease, or with its caller, when that is sooner
// than the budget.
func TestALeasesReserveTellsItsTime(t *testing.T) {
	withoutAsyncSwitches(t)
	const second = time.Second
	for _, tc := range []struct {
		lease, caller time.Duration
		want          [][]string
	}{
		{41 * second, time.Hour, [][]string{{"28000"}, {"7000"}}},
		{26 * second, time.Hour, [][]string{{"26000"}, {"5000"}}},
		{41 * second, 26 * second, [][]string{{"26000"}, {"5000"}}},
		{25 * second, 26 * second, [][]string{{"25000"}, {"4000"}}},
		{26 * second, 25 * second, [][]string{{"25000"}, {"4000"}}},
	} {
		t.Run(fmt.Sprintf("a lease of %v, a caller of %v", tc.lease, tc.caller), onOwnClock(func(t *testing.T) {
			client, _, _ := stageCAdmissionClient(t, "admission_accepted_response.json", http.StatusOK, nil)
			ctx, cancel := context.WithTimeout(fixedStageCContext(), tc.caller)
			defer cancel()
			plan, request := prepareReplayPlan(t, client, ctx)
			plan.admission.Lease.Deadline = time.Now().Add(tc.lease)
			plane := &timeLeftPlane{t: t, takes: []time.Duration{20 * second, second}}
			client.httpc.Transport = plane
			client.authorizeRetry = defaultAuthorizeRetryPolicy()
			client.authorizeRetry.sleep = aSecondLater
			if _, _, err := client.ReserveSpendLeaseAdmission(ctx, plan, request); err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(plane.told, tc.want, slices.Equal) || !slices.Equal(plane.signed, []bool{true, true}) {
				t.Fatalf("told %q, signed %v, want %q, both signed", plane.told, plane.signed, tc.want)
			}
		}))
	}
}

// TestADeliveredAnswersPaymentTellsItsTime: the authorize that pays for an
// answer already on its way has two seconds, and one try.
func TestADeliveredAnswersPaymentTellsItsTime(t *testing.T) {
	withoutAsyncSwitches(t)
	signer, err := receipt.NewSignerFromSeed(bootCapabilitiesFixtureSeed)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		plane := &timeLeftPlane{t: t, takes: []time.Duration{time.Second, time.Second}}
		client := New("http://127.0.0.1:1", "internal", &http.Client{Transport: plane})
		client.ConfigureStageDBoot(signer)
		delivered, err := client.peanutPayment(&opening{}, peanutGrant{}, map[string]any{}, "nonce", 0)
		if err != nil {
			t.Fatal(err)
		}
		if paid := delivered.StartPeanutPayment()(); paid != nil || !slices.EqualFunc(plane.told, [][]string{{"2000"}}, slices.Equal) || !slices.Equal(plane.signed, []bool{true}) {
			t.Fatalf("told %q, signed %v (%v), want one signed try that tells 2000", plane.told, plane.signed, paid)
		}
	})
}

// TestOnlyAnAuthorizeWithADeadlineTellsItsTime: a request without a deadline
// says nothing, one whose deadline has passed says 0, and no other request
// says anything, whether it is signed or not and whichever way it goes.
func TestOnlyAnAuthorizeWithADeadlineTellsItsTime(t *testing.T) {
	for _, tc := range []struct {
		path     string
		deadline time.Duration
		want     []string
	}{
		{spendlease.AuthorizePath, 5 * time.Second, []string{"5000"}},
		{spendlease.AuthorizePath, 250 * time.Millisecond, []string{"250"}},
		{spendlease.AuthorizePath, time.Millisecond, []string{"1"}},
		{spendlease.AuthorizePath, time.Millisecond - 1, []string{"0"}},
		{spendlease.AuthorizePath, -time.Second, []string{"0"}},
		{spendlease.AuthorizePath, 0, nil},
		{settlePath, 5 * time.Second, nil},
		{refundPath, 5 * time.Second, nil},
		{HeartbeatPath, 5 * time.Second, nil},
		{"/internal/gateway/validate", 5 * time.Second, nil},
	} {
		for _, signature := range []string{"", "kid=boot,sig=x"} {
			for _, around := range []bool{false, true} {
				synctest.Test(t, func(t *testing.T) {
					ctx := t.Context()
					if around {
						ctx = aroundNodesContext(ctx)
					}
					if tc.deadline != 0 {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, tc.deadline)
						defer cancel()
					}
					var told [][]string
					client := New("http://127.0.0.1:1", "internal", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if r.URL.Path != sentPath(ctx, tc.path) || r.Header.Get(spendlease.BootAuthHeader) != signature {
							t.Errorf("%s (around %v) was sent to %s with signature %q", tc.path, around, r.URL.Path, r.Header.Get(spendlease.BootAuthHeader))
						}
						told = append(told, r.Header.Values(timeLeftHeader))
						return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: r, Body: http.NoBody}, nil
					})})
					resp, _, err := client.postToControlPlaneWithBootAuth(ctx, tc.path, []byte("{}"), -1, signature)
					if err == nil {
						resp.Body.Close()
					}
					if len(told) != 1 || !slices.Equal(told[0], tc.want) {
						t.Errorf("%s with %v left (signature %q, around %v) told %q, want %q (%v)", tc.path, tc.deadline, signature, around, told, tc.want, err)
					}
				})
			}
		}
	}
}
