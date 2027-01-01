package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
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
		if err != nil || string(got) != tc.want {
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
		{"our monitor's name", func(u *Usage) { u.App = " trustedrouter SYNTHETIC\u00a0" }, "app", "attested-gateway"},
		{"no finish reason", func(u *Usage) { u.FinishReason = "" }, "finish_reason", "stop"},
		{"blank finish reason", func(u *Usage) { u.FinishReason = " " }, "finish_reason", "stop"},
		{"finish reason in space", func(u *Usage) { u.FinishReason = " length " }, "finish_reason", "length"},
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
		{"no end of time", func(u *Usage) { u.ElapsedSeconds = math.Inf(1) }, "elapsed_ms", 86_400_000.0},
		{"no first token", func(u *Usage) { u.FirstTokenSeconds = 0 }, "first_token_ms", nil},
		{"a first token before the start", func(u *Usage) { u.FirstTokenSeconds = -1 }, "first_token_ms", nil},
		{"a first token at once", func(u *Usage) { u.FirstTokenSeconds = 0.0001 }, "first_token_ms", 1.0},
		{"longest user", func(u *Usage) { u.User = wide(256) }, "user", wide(256)},
		{"too long a user", func(u *Usage) { u.User = wide(257) }, "user", nil},
		{"user in space", func(u *Usage) { u.User = "\vu 1 " }, "user", "u 1"},
		{"blank user", func(u *Usage) { u.User = "  " }, "user", nil},
		{"longest session", func(u *Usage) { u.SessionID = wide(256) }, "session_id", wide(256)},
		{"too long a session", func(u *Usage) { u.SessionID = wide(257) }, "session_id", nil},
		{"session in space", func(u *Usage) { u.SessionID = " s 1\n" }, "session_id", "s 1"},
		{"longest address", func(u *Usage) { u.HTTPReferer = address(2048) }, "http_referer", address(2048)},
		{"too long an address", func(u *Usage) { u.HTTPReferer = address(2049) }, "http_referer", nil},
		{"address in space", func(u *Usage) { u.HTTPReferer = " http://a.example " }, "http_referer", "http://a.example"},
		{"an address by its space alone", func(u *Usage) { u.HTTPReferer = "https://private-text@ " }, "http_referer", nil},
		{"no address", func(u *Usage) { u.HTTPReferer = "private text" }, "http_referer", nil},
		{"another scheme's", func(u *Usage) { u.HTTPReferer = "android-app://a.example" }, "http_referer", nil},
		{"no host", func(u *Usage) { u.HTTPReferer = "https:///private" }, "http_referer", nil},
		{"the last port", func(u *Usage) { u.HTTPReferer = "http://a.example:65535/a" }, "http_referer", "http://a.example:65535/a"},
		{"a port past the last", func(u *Usage) { u.HTTPReferer = "http://a.example:65536/a" }, "http_referer", nil},
		{"a port of no digits", func(u *Usage) { u.HTTPReferer = "http://a.example:/a" }, "http_referer", "http://a.example:/a"},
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
			if !reflect.DeepEqual(got[tc.member], tc.want) {
				t.Fatalf("%s is %v, want %v", tc.member, got[tc.member], tc.want)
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
		"no id's form":     {WithRequestLogID(t.Context(), "private"), false, false},
		"no known library": {WithClientContext(t.Context(), &qtypes.ClientContext{V: 1, SDK: "private"}), false, false},
		"an empty client":  {WithClientContext(t.Context(), &qtypes.ClientContext{}), false, false},
	} {
		got := activityMembers(t, settleActivityOf(tc.ctx, activityUsage()))
		if (got["gateway_request_id"] != nil) != tc.id || (got["client"] != nil) != tc.client {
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
		{true, true}, {"true", true}, {" TRUE ", true}, {"yes", true}, {"On", true}, {"1", true}, {1.0, true}, {1, true},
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
	if !strings.HasSuffix(bodies[0], `,"activity":`+wholeActivity+`}`) || strings.Contains(bodies[0], "private metadata") || strings.Contains(bodies[0], "private trace") {
		t.Fatalf("the settle is %s", bodies[0])
	}
	for _, word := range []string{"Example App", "Another App", "tool_calls", "user-7", "session-7", "app.example", "cli-agent", "tr-py", activityRequestID} {
		if strings.Contains(logged, word) {
			t.Errorf("%q is logged: %s", word, logged)
		}
	}
	if logged == "" {
		t.Error("nothing is logged, so this looks at nothing")
	}
}

// Only the answer to the request's own authorize allows it, by a plain yes.
func TestSettleSaysNothingUnlessItsAuthorizationAllowsIt(t *testing.T) {
	for raw, want := range map[string]bool{"true": true, "false": false, "null": false, `"true"`: false, "1": false, "{}": false, "": false} {
		var fixture struct {
			Response struct {
				Data map[string]json.RawMessage `json:"data"`
			} `json:"response"`
		}
		if err := json.Unmarshal(asyncFixture(t, "authorize_v1_builder"), &fixture); err != nil {
			t.Fatal(err)
		}
		if raw != "" {
			fixture.Response.Data["settlement_activity"] = json.RawMessage(raw)
		}
		answer, err := json.Marshal(fixture.Response.Data)
		if err != nil {
			t.Fatal(err)
		}
		a := fixtureAuthorization(t, true)
		if err := json.Unmarshal(answer, a); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		c := bindFixture(t, a)
		var sent []byte
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sent, _ = io.ReadAll(r.Body)
			w.WriteHeader(202)
			_, _ = w.Write(asyncFixture(t, "pending_v1"))
		}))
		c.baseURLs, c.httpc = []string{server.URL}, server.Client()
		a.pinControlPlaneEndpoint(0)
		if _, err := c.Settle(activityContext(t), a, activityUsage()); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
		server.Close()
		var members map[string]json.RawMessage
		if err := json.Unmarshal(sent, &members); err != nil {
			t.Fatal(err)
		}
		names := slices.Sorted(maps.Keys(members))
		wanted := []string{"billing_snapshot", "observed", "raw_usage", "settlement_ticket", "terminal"}
		if want {
			wanted = append([]string{"activity"}, wanted...)
		}
		if !slices.Equal(names, wanted) {
			t.Errorf("after %q the settle has %q", raw, names)
		}
	}
}

func activityMembers(t *testing.T, said *settleActivity) (members map[string]any) {
	t.Helper()
	raw, err := json.Marshal(said)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	return members
}
