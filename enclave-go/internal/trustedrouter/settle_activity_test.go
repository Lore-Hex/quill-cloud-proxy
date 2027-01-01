package trustedrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const activityRequestID = "rlog_0123456789abcdef0123456789abcdef"

func activityContext(t *testing.T) context.Context {
	attempt, stream := 2, true
	return WithClientContext(WithRequestLogID(t.Context(), activityRequestID), &qtypes.ClientContext{
		V: 1, Source: "tr", SDK: "tr-py", SDKVersion: "1.2.3-rc.1", Runtime: "cpython/3.12.1", TimeoutMS: 60_000, Attempt: &attempt, Stream: &stream,
	})
}

// activityUsage is the fixture's usage, with all that an activity says.
func activityUsage() Usage {
	u := fixtureUsage()
	u.App, u.FinishReason, u.ElapsedSeconds, u.FirstTokenSeconds = "Example App", "tool_calls", 1.234, 0.321
	u.User, u.SessionID, u.HTTPReferer, u.AppCategories = "user-7", "session-7", "https://app.example/chat", []string{"cli-agent", "chat"}
	u.Metadata = map[string]any{"trustedrouter_synthetic": true, "private": "private metadata"}
	u.Trace = map[string]any{"private": "private trace"}
	return u
}

const wholeActivity = `{"v":1,"app":"Example App","finish_reason":"tool_calls","elapsed_ms":1234,"first_token_ms":321,"synthetic":true,` +
	`"user":"user-7","session_id":"session-7","http_referer":"https://app.example/chat","app_categories":["cli-agent","chat"],` +
	`"gateway_request_id":"` + activityRequestID + `","client":{"attempt":2,"runtime":"cpython/3.12.1","sdk":"tr-py","sdk_version":"1.2.3-rc.1","source":"tr","stream":true,"timeout_ms":60000,"v":1}}`

func TestSettleActivityWords(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx   context.Context
		usage Usage
		want  string
	}{
		"whole": {activityContext(t), activityUsage(), wholeActivity},
		"least": {t.Context(), Usage{}, `{"v":1,"app":"attested-gateway","finish_reason":"stop","elapsed_ms":1}`},
	} {
		got, err := json.Marshal(settleActivityOf(tc.ctx, tc.usage))
		if err != nil || !reflect.DeepEqual(activityWords(t, got), activityWords(t, []byte(tc.want))) {
			t.Errorf("%s: %s, %v, want %s", name, got, err, tc.want)
		}
	}
}

// What the reader would refuse is left out or said in another way, and the
// bounds are its own: a fault in one member would refuse the whole settle.
func TestSettleActivityKeepsToTheReadersRules(t *testing.T) {
	wide := func(n int) string { return strings.Repeat("\U0001f600", n) }
	address := func(n int) string { return "https://a.example/" + strings.Repeat("a", n-len("https://a.example/")) }
	for _, tc := range []struct {
		name   string
		change func(*Usage)
		member string
		want   any // nil: it isn't there
	}{
		{"longest app", func(u *Usage) { u.App = wide(120) }, "app", wide(120)},
		{"too long an app", func(u *Usage) { u.App = wide(121) }, "app", "attested-gateway"},
		{"no app", func(u *Usage) { u.App = "" }, "app", "attested-gateway"},
		{"blank app", func(u *Usage) { u.App = " \t\u00a0" }, "app", "attested-gateway"},
		{"app in space", func(u *Usage) { u.App = " \u2003An App\r\n" }, "app", "An App"},
		{"app between separators", func(u *Usage) { u.App = "\x1c\x1dAn\x1fApp\x1e\x1f" }, "app", "An\x1fApp"},
		{"app of separators", func(u *Usage) { u.App = "\x1c\x1f" }, "app", "attested-gateway"},
		{"our monitor's name", func(u *Usage) { u.App = " trustedrouter SYNTHETIC\u00a0" }, "app", "attested-gateway"},
		{"no finish reason", func(u *Usage) { u.FinishReason = "" }, "finish_reason", "stop"},
		{"blank finish reason", func(u *Usage) { u.FinishReason = " " }, "finish_reason", "stop"},
		{"finish reason in space", func(u *Usage) { u.FinishReason = " length " }, "finish_reason", "length"},
		{"finish reason between separators", func(u *Usage) { u.FinishReason = "\x1clength\x1f" }, "finish_reason", "length"},
		{"longest finish reason", func(u *Usage) { u.FinishReason = strings.Repeat("~", 64) }, "finish_reason", strings.Repeat("~", 64)},
		{"too long a finish reason", func(u *Usage) { u.FinishReason = strings.Repeat("a", 65) }, "finish_reason", "unknown"},
		{"finish reason in words", func(u *Usage) { u.FinishReason = "it is over" }, "finish_reason", "unknown"},
		{"finish reason not in ASCII", func(u *Usage) { u.FinishReason = "zu\u00ebnde" }, "finish_reason", "unknown"},
		{"no time", func(u *Usage) { u.ElapsedSeconds = 0 }, "elapsed_ms", 1.0},
		{"a time before the start", func(u *Usage) { u.ElapsedSeconds = -5 }, "elapsed_ms", 1.0},
		{"less than a millisecond", func(u *Usage) { u.ElapsedSeconds = 0.0004 }, "elapsed_ms", 1.0},
		{"rounded up", func(u *Usage) { u.ElapsedSeconds = 0.0016 }, "elapsed_ms", 2.0},
		{"a half is even", func(u *Usage) { u.ElapsedSeconds = 0.0625 }, "elapsed_ms", 62.0},
		{"a day", func(u *Usage) { u.ElapsedSeconds = 86_400 }, "elapsed_ms", 86_400_000.0},
		{"more than a day", func(u *Usage) { u.ElapsedSeconds = 86_400.001 }, "elapsed_ms", 86_400_000.0},
		{"no number", func(u *Usage) { u.ElapsedSeconds = math.NaN() }, "elapsed_ms", 1.0},
		{"no end of time", func(u *Usage) { u.ElapsedSeconds = math.Inf(1) }, "elapsed_ms", 86_400_000.0},
		{"a first token at no number", func(u *Usage) { u.FirstTokenSeconds = math.NaN() }, "first_token_ms", nil},
		{"no first token", func(u *Usage) { u.FirstTokenSeconds = 0 }, "first_token_ms", nil},
		{"a first token before the start", func(u *Usage) { u.FirstTokenSeconds = -1 }, "first_token_ms", nil},
		{"a first token at once", func(u *Usage) { u.FirstTokenSeconds = 0.0001 }, "first_token_ms", 1.0},
		{"longest user", func(u *Usage) { u.User = wide(256) }, "user", wide(256)},
		{"too long a user", func(u *Usage) { u.User = wide(257) }, "user", nil},
		{"user in space", func(u *Usage) { u.User = "\vu 1 " }, "user", "u 1"},
		{"user between separators", func(u *Usage) { u.User = "\x1cu\x1f" }, "user", "u"},
		{"blank user", func(u *Usage) { u.User = "  " }, "user", nil},
		{"longest session", func(u *Usage) { u.SessionID = wide(256) }, "session_id", wide(256)},
		{"too long a session", func(u *Usage) { u.SessionID = wide(257) }, "session_id", nil},
		{"session in space", func(u *Usage) { u.SessionID = " s 1\n" }, "session_id", "s 1"},
		{"session between separators", func(u *Usage) { u.SessionID = "\x1cs\x1f" }, "session_id", "s"},
		{"longest address", func(u *Usage) { u.HTTPReferer = address(2048) }, "http_referer", address(2048)},
		{"too long an address", func(u *Usage) { u.HTTPReferer = address(2049) }, "http_referer", nil},
		{"address in space", func(u *Usage) { u.HTTPReferer = " http://a.example " }, "http_referer", "http://a.example"},
		{"an address by its space alone", func(u *Usage) { u.HTTPReferer = "https://private-text@ " }, "http_referer", nil},
		{"address between separators", func(u *Usage) { u.HTTPReferer = "\x1chttp://a.example\x1f" }, "http_referer", "http://a.example"},
		{"no address", func(u *Usage) { u.HTTPReferer = "private text" }, "http_referer", nil},
		{"another scheme's", func(u *Usage) { u.HTTPReferer = "android-app://a.example" }, "http_referer", nil},
		{"no host", func(u *Usage) { u.HTTPReferer = "https:///private" }, "http_referer", nil},
		{"the last port", func(u *Usage) { u.HTTPReferer = "http://a.example:65535/a" }, "http_referer", "http://a.example:65535/a"},
		{"a port past the last", func(u *Usage) { u.HTTPReferer = "http://a.example:65536/a" }, "http_referer", nil},
		{"a port of no digits", func(u *Usage) { u.HTTPReferer = "http://a.example:/a" }, "http_referer", "http://a.example:/a"},
		{"a name with every sign", func(u *Usage) { u.HTTPReferer = "http://A-1_b.example" }, "http_referer", "http://A-1_b.example"},
		{"who asks in an address", func(u *Usage) { u.HTTPReferer = "http://a:b@a.example/" }, "http_referer", "http://a:b@a.example/"},
		{"an IPv6 address", func(u *Usage) { u.HTTPReferer = "http://[2001:db8::1]:80/" }, "http_referer", "http://[2001:db8::1]:80/"},
		{"an IPv4 address as IPv6", func(u *Usage) { u.HTTPReferer = "http://[::ffff:1.2.3.4]/" }, "http_referer", "http://[::ffff:1.2.3.4]/"},
		{"a zone", func(u *Usage) { u.HTTPReferer = "http://[fe80::1%25en0]/" }, "http_referer", nil},
		{"a zone with a space", func(u *Usage) { u.HTTPReferer = "http://[::1%25a%20b]/" }, "http_referer", nil},
		{"an IPv4 address in brackets", func(u *Usage) { u.HTTPReferer = "http://[1.2.3.4]/" }, "http_referer", nil},
		{"a name in brackets", func(u *Usage) { u.HTTPReferer = "http://[a.example]/" }, "http_referer", nil},
		{"a bracket alone", func(u *Usage) { u.HTTPReferer = "http://a.example]/" }, "http_referer", nil},
		{"another form of a sign", func(u *Usage) { u.HTTPReferer = "http://a.example\uff03b/a" }, "http_referer", nil},
		{"a path not in ASCII", func(u *Usage) { u.HTTPReferer = "http://a.example/\u00fc?\uff03" }, "http_referer", "http://a.example/\u00fc?\uff03"},
		{"a fragment that can't be read", func(u *Usage) { u.HTTPReferer = "http://a.example/?a#%zz" }, "http_referer", nil},
		{"longest category", func(u *Usage) { u.AppCategories = []string{strings.Repeat("a", 30)} }, "app_categories", []any{strings.Repeat("a", 30)}},
		{"too long a category", func(u *Usage) { u.AppCategories = []string{"chat", strings.Repeat("a", 31)} }, "app_categories", nil},
		{"a category in words", func(u *Usage) { u.AppCategories = []string{"Chat App"} }, "app_categories", nil},
		{"three categories", func(u *Usage) { u.AppCategories = []string{"a", "b", "c"} }, "app_categories", nil},
		{"no categories", func(u *Usage) { u.AppCategories = []string{} }, "app_categories", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := activityUsage()
			tc.change(&u)
			got := activityMembers(t, settleActivityOf(activityContext(t), u))
			if _, there := got[tc.member]; there != (tc.want != nil) || !reflect.DeepEqual(got[tc.member], tc.want) {
				t.Fatalf("%s is %v (there: %t), want %v", tc.member, got[tc.member], there, tc.want)
			}
			// It changes nothing else.
			want := activityMembers(t, settleActivityOf(activityContext(t), activityUsage()))
			delete(want, tc.member)
			delete(got, tc.member)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("the others are %v, want %v", got, want)
			}
		})
	}
}

// The client and the request's id come with the context, and go by their own rules.
func TestSettleActivityOfARequestsContext(t *testing.T) {
	for name, tc := range map[string]struct {
		ctx        context.Context
		id, client bool
	}{
		"both":             {activityContext(t), true, true},
		"an id alone":      {WithRequestLogID(t.Context(), activityRequestID), true, false},
		"a client alone":   {WithClientContext(t.Context(), &qtypes.ClientContext{V: 1, Source: "tr", SDK: "tr-py"}), false, true},
		"no id's form":     {WithRequestLogID(t.Context(), "private"), false, false},
		"no known library": {WithClientContext(t.Context(), &qtypes.ClientContext{V: 1, SDK: "private"}), false, false},
		"an empty client":  {WithClientContext(t.Context(), &qtypes.ClientContext{}), false, false},
	} {
		got := activityMembers(t, settleActivityOf(tc.ctx, activityUsage()))
		_, id := got["gateway_request_id"]
		_, client := got["client"]
		if id != tc.id || client != tc.client {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The mark of our own monitor is read as the older wire's reader reads it.
func TestSettleActivityOfOurMonitor(t *testing.T) {
	for _, tc := range []struct {
		mark any
		want bool
	}{
		{true, true}, {"true", true}, {" TRUE ", true}, {"\x1cyes\x1f", true}, {"yes", true}, {"On", true}, {"1", true}, {1.0, true}, {1, true},
		{false, false}, {"false", false}, {"", false}, {0.0, false}, {2.0, false}, {nil, false}, {"truely", false}, {[]any{true}, false},
	} {
		u := activityUsage()
		u.Metadata = map[string]any{"trustedrouter_synthetic": tc.mark}
		if got := settleActivityOf(t.Context(), u).Synthetic; got != tc.want {
			t.Errorf("%#v is synthetic: %t", tc.mark, got)
		}
	}
	u := activityUsage()
	u.Metadata = map[string]any{"synthetic": true}
	if settleActivityOf(t.Context(), u).Synthetic {
		t.Error("another mark is taken for the monitor's")
	}
}

// Every try of a settle sends the same bytes, whatever the later ones are told,
// and nothing of the activity is logged or decides the charge.
func TestSettleSendsItsActivityUnchangedOnEveryTry(t *testing.T) {
	t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", fixtureKeyring)
	synctest.Test(t, testSettleSendsItsActivityUnchangedOnEveryTry) // the waits between tries are of a test's clock
}

func testSettleSendsItsActivityUnchangedOnEveryTry(t *testing.T) {
	var bodies, modes []string
	first, stop := context.WithCancel(activityContext(t))
	defer stop()
	a := fixtureAuthorization(t, true)
	a.SettlementActivity = true
	c := bindFixture(t, a)
	c.baseURLs = []string{"http://router.invalid"}
	c.httpc = &http.Client{Transport: asyncRoundTripper(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		bodies, modes = append(bodies, string(raw)), append(modes, r.Header.Get(asyncSettlementHeader))
		answer := httptest.NewRecorder()
		switch len(modes) {
		case 1, 2, 3:
			answer.WriteHeader(503)
		case 4: // the caller stops waiting, and comes again later
			stop()
			return nil, context.Canceled
		default:
			_, _ = answer.Write(asyncFixture(t, "snapshot_sync_v1"))
		}
		return answer.Result(), nil
	})}
	a.pinControlPlaneEndpoint(0)
	logged := captureAsyncLogs(t, func() {
		if _, err := c.Settle(first, a, activityUsage()); !errors.Is(err, context.Canceled) {
			t.Errorf("the first settle ended with %v", err)
		}
		changed := activityUsage()
		changed.App, changed.ElapsedSeconds = "Another App", 9
		if _, err := c.Settle(t.Context(), a, changed); err != nil {
			t.Error(err)
		}
	})
	if !slices.Equal(modes, []string{"async-v1", "async-v1", "async-v1", "sync", "sync"}) {
		t.Fatalf("the tries were %q", modes)
	}
	for _, body := range bodies {
		if body != bodies[0] {
			t.Fatalf("a later try sent\n%s\nafter\n%s", body, bodies[0])
		}
	}
	var sent struct {
		Activity json.RawMessage `json:"activity"`
	}
	if err := json.Unmarshal([]byte(bodies[0]), &sent); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(activityWords(t, sent.Activity), activityWords(t, []byte(wholeActivity))) || strings.Contains(bodies[0], "private metadata") || strings.Contains(bodies[0], "private trace") {
		t.Fatalf("the settle is %s", bodies[0])
	}
	logsNothingOfIt(t, logged)
}

// logsNothingOfIt is for the log of a settle whose facts are activityUsage's.
func logsNothingOfIt(t *testing.T, logged string) {
	t.Helper()
	for _, word := range []string{"Example App", "Another App", "tool_calls", "user-7", "session-7", "app.example", "cli-agent", "tr-py", activityRequestID, "private metadata", "private trace"} {
		if strings.Contains(logged, word) {
			t.Errorf("%q is logged: %s", word, logged)
		}
	}
	if logged == "" {
		t.Error("nothing is logged, so this looks at nothing")
	}
}

// plainSettle is what a settle of the fixture's has said since before there was an
// activity, to the byte: a router that doesn't know the word takes only this.
func plainSettle(t *testing.T, a *Authorization) string {
	t.Helper()
	var snapshot bytes.Buffer
	if err := json.Compact(&snapshot, a.BillingSnapshot); err != nil {
		t.Fatal(err)
	}
	return `{"billing_snapshot":` + snapshot.String() + `,"settlement_ticket":"` + a.SettlementTicket + `",` +
		`"raw_usage":{"input_tokens":1,"output_tokens":1,"cache_read_tokens":0,"cache_creation_tokens":0,"reasoning_tokens":0},"observed":{"typed":true,"usage_type":"Credits","authority":"local","route_type":"chat.completions","streamed":false,"service_tier":null,"app_markup":0,"custom_markup":0,"receipt_fee":0,"request_fee":0,"custom_model":false,"user_model":false,"tool_cost":false,"search_cost":false,"image_cost":false,"video_cost":false,"partner":false,"liberty":false,"native_batch":false,"fusion":false,"polyphemus":false,"private_tier_basis":false},` +
		`"terminal":{"v":1,"authorization_id":"auth-v1","generation_id":"gen-c7a73498dd8a5d59a705f482070c9e56","workspace_id":"ws-v1","key_id":"key-v1","invocation_nonce":"nonce-v1","billing_authority":"local","journal_region":"us-central1","epoch":1,"selected_endpoint":"openai/billing-v1@openai/prepaid","snapshot_version":1,"snapshot_hash":"cb8feaf08da381f0d356dcd8ed4c6577f1d44a130e7f3b8029647fa3814872b4","usage":{"uncached_input_tokens":1,"total_prompt_tokens":1,"output_tokens":1,"cache_read_tokens":0,"cache_creation_tokens":0,"reasoning_tokens":0},"charge_micro":2,"terminal_kind":"settle","route_type":"chat.completions","streamed":false}}`
}

// Only the answer to the request's own authorize allows it, by a plain yes, and
// not that of a request before it on the same client.
func TestSettleSaysNothingUnlessItsAuthorizationAllowsIt(t *testing.T) {
	t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", fixtureKeyring)
	var settles [][]byte
	c := fixtureClient()
	c.baseURLs = []string{"http://router.invalid"}
	c.httpc = &http.Client{Transport: asyncRoundTripper(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		settles = append(settles, raw)
		answer := httptest.NewRecorder()
		answer.WriteHeader(202)
		_, _ = answer.Write(asyncFixture(t, "pending_v1"))
		return answer.Result(), nil
	})}
	for _, allowed := range []string{"true", "", "true", "false", "null", `"true"`, "1", "{}", "true"} {
		var fixture struct {
			Response struct {
				Data map[string]json.RawMessage `json:"data"`
			} `json:"response"`
		}
		if err := json.Unmarshal(asyncFixture(t, "authorize_v1_builder"), &fixture); err != nil {
			t.Fatal(err)
		}
		if allowed != "" {
			fixture.Response.Data["settlement_activity"] = json.RawMessage(allowed)
		}
		answer, err := json.Marshal(fixture.Response.Data)
		if err != nil {
			t.Fatal(err)
		}
		a := fixtureAuthorization(t, true)
		if err := json.Unmarshal(answer, a); err != nil {
			t.Fatalf("%s: %v", allowed, err)
		}
		c.bindAsyncAuthorization(a, &qtypes.OpenAIChatRequest{}, "chat.completions")
		a.pinControlPlaneEndpoint(0)
		settles = nil
		logsNothingOfIt(t, captureAsyncLogs(t, func() {
			if _, err := c.Settle(activityContext(t), a, activityUsage()); err != nil {
				t.Errorf("%q: %v", allowed, err)
			}
		}))
		if len(settles) != 1 {
			t.Fatalf("after %q there are %d settles", allowed, len(settles))
		}
		sent, plain := settles[0], plainSettle(t, a)
		if allowed != "true" {
			if string(sent) != plain {
				t.Errorf("after %q the settle is\n%s\nwant\n%s", allowed, sent, plain)
			}
			continue
		}
		got, want := activityWords(t, sent), activityWords(t, []byte(plain))
		want["activity"] = any(activityWords(t, []byte(wholeActivity)))
		if !reflect.DeepEqual(got, want) {
			t.Errorf("the settle is\n%v\nwant\n%v", got, want)
		}
	}
}

// A settle that is refused for its activity goes again without it, on the same
// wire. Refused without one, it ends as it always has.
func TestSettleRefusedForItsActivityIsSentWithoutIt(t *testing.T) {
	t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", fixtureKeyring)
	for _, tc := range []struct {
		name    string
		answers []int
		modes   []string
		with    int // the tries with the activity, the first ones
		settled bool
		refusal func() io.ReadCloser // nil: a short one
	}{
		{"at once", []int{400, 202}, []string{"async-v1", "async-v1"}, 1, true, nil},
		{"at its last asynchronous try", []int{503, 503, 400, 200}, []string{"async-v1", "async-v1", "async-v1", "sync"}, 3, true, nil},
		{"when it is recorded at once", []int{503, 503, 503, 400, 200}, []string{"async-v1", "async-v1", "async-v1", "sync", "sync"}, 4, true, nil},
		{"at the last of all", []int{503, 503, 503, 503, 503, 400, 200}, []string{"async-v1", "async-v1", "async-v1", "sync", "sync", "sync", ""}, 6, true, nil},
		{"and without it too", []int{400, 400, 400, 400, 400}, []string{"async-v1", "async-v1", "async-v1", "sync", "sync"}, 1, false, nil},
		{"at once, at length", []int{400, 202}, []string{"async-v1", "async-v1"}, 1, true, longRefusal},
		{"at once, in a broken answer", []int{400, 202}, []string{"async-v1", "async-v1"}, 1, true, brokenRefusal},
		{"at once, in an answer without an end", []int{400, 202}, []string{"async-v1", "async-v1"}, 1, true, endlessRefusal},
		{"when it is recorded at once, at length", []int{503, 503, 503, 400, 200}, []string{"async-v1", "async-v1", "async-v1", "sync", "sync"}, 4, true, longRefusal},
		{"when it is recorded at once, in a broken answer", []int{503, 503, 503, 400, 200}, []string{"async-v1", "async-v1", "async-v1", "sync", "sync"}, 4, true, brokenRefusal},
		{"when it is recorded at once, in an answer without an end", []int{503, 503, 503, 400, 200}, []string{"async-v1", "async-v1", "async-v1", "sync", "sync"}, 4, true, endlessRefusal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { // the waits between tries are of a test's clock
				var bodies, modes []string
				a := fixtureAuthorization(t, true)
				a.SettlementActivity = true
				c := bindFixture(t, a)
				c.baseURLs = []string{"http://router.invalid"}
				c.httpc = &http.Client{Transport: asyncRoundTripper(func(r *http.Request) (*http.Response, error) {
					raw, _ := io.ReadAll(r.Body)
					bodies, modes = append(bodies, string(raw)), append(modes, r.Header.Get(asyncSettlementHeader))
					answer := httptest.NewRecorder()
					status := tc.answers[min(len(modes), len(tc.answers))-1]
					answer.WriteHeader(status)
					switch {
					case status == 202:
						_, _ = answer.Write(asyncFixture(t, "pending_v1"))
					case status == 200 && modes[len(modes)-1] == "sync":
						_, _ = answer.Write(asyncFixture(t, "snapshot_sync_v1"))
					case status == 200:
						_, _ = io.WriteString(answer, `{"data":{"settled":true,"cost_microdollars":2}}`)
					default:
						_, _ = io.WriteString(answer, `{"error":{"message":"refused"}}`)
					}
					response := answer.Result()
					if status == 400 && tc.refusal != nil {
						response.Body = tc.refusal()
					}
					return response, nil
				})}
				a.pinControlPlaneEndpoint(0)
				settle := func() {
					result, err := c.Settle(activityContext(t), a, activityUsage())
					if tc.settled && (err != nil || result == nil || result.CostMicrodollars != 2) || !tc.settled && (err == nil || result != nil) {
						t.Errorf("it ended with %+v, %v", result, err)
					}
				}
				logged := captureAsyncLogs(t, func() {
					settle()
					if !tc.settled { // and if it is asked for once more
						settle()
					}
				})
				if !slices.Equal(modes, tc.modes) {
					t.Fatalf("the tries were %q", modes)
				}
				plain := plainSettle(t, a)
				whole := any(activityWords(t, []byte(wholeActivity)))
				for i, body := range bodies {
					switch {
					case modes[i] == "":
						if older := olderSettle(t); body != older {
							t.Errorf("the older wire's settle is\n%s\nwant\n%s", body, older)
						}
					case i < tc.with && (body != bodies[0] || !reflect.DeepEqual(activityWords(t, []byte(body))["activity"], whole)):
						t.Errorf("try %d is\n%s", i, body)
					case i >= tc.with && body != plain:
						t.Errorf("try %d is\n%s\nwant\n%s", i, body, plain)
					}
				}
				if strings.Count(logged, `event="activity_refused"`) != 1 {
					t.Errorf("the log is %s", logged)
				}
				logsNothingOfIt(t, logged)
			})
		})
	}
}

// olderSettle is what the older wire says of the fixture's settle when its request
// had no ticket.
func olderSettle(t *testing.T) (sent string) {
	t.Helper()
	a := fixtureAuthorization(t, true)
	c := fixtureClient() // and it stays without one: nothing binds it
	c.baseURLs = []string{"http://router.invalid"}
	c.httpc = &http.Client{Transport: asyncRoundTripper(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		if mode := r.Header.Get(asyncSettlementHeader); mode != "" || sent != "" {
			t.Errorf("a settle without a ticket is sent as %q, after %q", mode, sent)
		}
		sent = string(raw)
		answer := httptest.NewRecorder()
		_, _ = io.WriteString(answer, `{"data":{"settled":true,"cost_microdollars":2}}`)
		return answer.Result(), nil
	})}
	a.pinControlPlaneEndpoint(0)
	if _, err := c.Settle(activityContext(t), a, activityUsage()); err != nil {
		t.Error(err)
	}
	if !strings.Contains(sent, "user-7") {
		t.Errorf("the older wire's settle says nobody: %s", sent)
	}
	return sent
}

// Any other answer is none to the activity: the settle goes on with it, and ends as
// one without any does.
func TestSettleKeepsItsActivityAfterAnyOtherAnswer(t *testing.T) {
	t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", fixtureKeyring)
	for _, status := range []int{401, 403, 404, 409, 413, 422, 429, 500, 503} {
		var without []string
		for _, allowed := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) {
				var tries []string
				a := fixtureAuthorization(t, true)
				if allowed {
					a.SettlementActivity = true
				}
				c := bindFixture(t, a)
				c.baseURLs = []string{"http://router.invalid"}
				c.httpc = &http.Client{Transport: asyncRoundTripper(func(r *http.Request) (*http.Response, error) {
					raw, _ := io.ReadAll(r.Body)
					mode := r.Header.Get(asyncSettlementHeader)
					tries = append(tries, mode)
					if _, has := activityWords(t, raw)["activity"]; has != (allowed && mode != "") {
						t.Errorf("after %d, try %d (%q) has an activity: %v", status, len(tries), mode, has)
					}
					answer := httptest.NewRecorder()
					answer.WriteHeader(status)
					_, _ = io.WriteString(answer, `{"error":{"message":"refused"}}`)
					return answer.Result(), nil
				})}
				a.pinControlPlaneEndpoint(0)
				logged := captureAsyncLogs(t, func() {
					if _, err := c.Settle(activityContext(t), a, activityUsage()); err == nil {
						t.Errorf("a settle answered with %d is no error", status)
					}
				})
				if strings.Contains(logged, "activity_refused") || len(tries) < 2 {
					t.Errorf("after %d the tries were %q, the log %s", status, tries, logged)
				}
				logsNothingOfIt(t, logged)
				if !allowed {
					without = tries
				} else if !slices.Equal(tries, without) {
					t.Errorf("after %d the tries were %q, and without an activity %q", status, tries, without)
				}
			})
		}
	}
}

func longRefusal() io.ReadCloser {
	return io.NopCloser(strings.NewReader(`{"error":"` + strings.Repeat("x", 65537) + `"}`))
}

func brokenRefusal() io.ReadCloser {
	return io.NopCloser(io.MultiReader(strings.NewReader(`{"error":`), iotest.ErrReader(io.ErrUnexpectedEOF)))
}

// endlessRefusal never comes to its end: a read of it waits until it is closed.
func endlessRefusal() io.ReadCloser {
	read, _ := io.Pipe()
	return read
}

func activityMembers(t *testing.T, said *settleActivity) (members map[string]any) {
	t.Helper()
	raw, err := json.Marshal(said)
	if err != nil {
		t.Fatal(err)
	}
	return activityWords(t, raw)
}

func activityWords(t *testing.T, raw []byte) (members map[string]any) {
	t.Helper()
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return members
}
