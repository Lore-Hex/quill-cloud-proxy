package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// quotaRefused has the form of the Privatemode adapter's own error.
type quotaRefused struct{}

func (quotaRefused) Error() string {
	return "llm/upstream: http 429: Privatemode encrypted upstream request failed"
}

func (quotaRefused) UpstreamResponse() (int, string) {
	return http.StatusTooManyRequests, "Privatemode encrypted upstream request failed"
}

var errQuotaRefused error = quotaRefused{}

// quotaProvider refuses every request until the given number of UTC minutes
// have begun since the first one, as a quota per minute does.
func quotaProvider(minutes int, asked *[]time.Time) streamingProviderFunc {
	return func(_ context.Context, out io.Writer, _ llm.InvokeOptions) error {
		now := time.Now()
		*asked = append(*asked, now)
		first := (*asked)[0].Truncate(time.Minute)
		if now.Truncate(time.Minute).Sub(first) < time.Duration(minutes)*time.Minute {
			return errQuotaRefused
		}
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}
}

func askOnTestClock(t *testing.T, provider string, client streamingProviderFunc, others ...llm.InvokeOptions) ([]byte, error) {
	t.Helper()
	// The caller moved the clock to the middle of a minute.
	options := append([]llm.InvokeOptions{{Model: "m", Provider: provider, EndpointID: "first"}}, others...)
	invocation := startProviderInvocation(t.Context(), client,
		&types.OpenAIChatRequest{Model: "m"}, nil, options, true, nil, "quota-test")
	defer invocation.join()
	defer invocation.reader.Close()
	return io.ReadAll(invocation.reader)
}

func TestMinuteQuotaRefusalIsRepeatedInTheNextMinute(t *testing.T) {
	for _, second := range []time.Duration{0, 24, 59} {
		onTestClock(func(t *testing.T) {
			time.Sleep(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute + second*time.Second)))
			var asked []time.Time
			body, err := askOnTestClock(t, "privatemode", quotaProvider(1, &asked))
			if err != nil || string(body) != providerStreamTestResponse {
				t.Fatalf("second %d: body=%q err=%v", second, body, err)
			}
			if len(asked) != 2 {
				t.Fatalf("second %d: asked %d times, want 2: the used-up minute must not be asked again", second, len(asked))
			}
			next := asked[0].Truncate(time.Minute).Add(time.Minute)
			if into := asked[1].Sub(next); into < providerQuotaMargin || into >= providerQuotaMargin+providerQuotaSpread {
				t.Fatalf("second %d: asked again %s into the next minute", second, into)
			}
		})(t)
	}
}

func TestMinuteQuotaRefusalEndsAfterTheRetryCap(t *testing.T) {
	onTestClock(func(t *testing.T) {
		var asked []time.Time
		body, err := askOnTestClock(t, "privatemode", quotaProvider(100, &asked))
		status, _ := upstreamerror.Status(err)
		if len(body) != 0 || status != http.StatusTooManyRequests || len(asked) != maxTransientUpstreamRetries+1 {
			t.Fatalf("body=%q err=%v asked=%d", body, err, len(asked))
		}
		for i := 1; i < len(asked); i++ {
			if !asked[i].Truncate(time.Minute).After(asked[i-1].Truncate(time.Minute)) {
				t.Fatalf("tries %d and %d were in the same minute", i-1, i)
			}
		}
	})(t)
}

func TestMinuteQuotaRefusalGoesToTheNextProviderAtOnce(t *testing.T) {
	onTestClock(func(t *testing.T) {
		begun := time.Now()
		var endpoints []string
		body, err := askOnTestClock(t, "privatemode", func(_ context.Context, out io.Writer, option llm.InvokeOptions) error {
			endpoints = append(endpoints, option.EndpointID)
			if option.EndpointID == "first" {
				return errQuotaRefused
			}
			_, err := io.WriteString(out, providerStreamTestResponse)
			return err
		}, llm.InvokeOptions{Model: "m", Provider: "other", EndpointID: "second"})
		if err != nil || string(body) != providerStreamTestResponse || strings.Join(endpoints, ",") != "first,second" {
			t.Fatalf("body=%q err=%v endpoints=%v", body, err, endpoints)
		}
		if waited := time.Since(begun); waited != 0 {
			t.Fatalf("waited %s with another provider left", waited)
		}
	})(t)
}

func TestOtherRetriesKeepTheShortWait(t *testing.T) {
	now := time.Unix(1_800_000_024, 0)
	for name, c := range map[string]struct {
		provider string
		err      error
	}{
		"another provider's limit": {"maple", errQuotaRefused},
		"Privatemode's own error":  {"privatemode", errors.New("llm/upstream: HTTP 503")},
	} {
		if got := sameProviderRetryWait(c.provider, c.err, 0, now); got != time.Second {
			t.Errorf("%s: wait %s, want 1s", name, got)
		}
	}
}

func TestMinuteQuotaRefusalTellsTheCallerWhenToRetry(t *testing.T) {
	onTestClock(func(t *testing.T) {
		time.Sleep(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute + 24*time.Second)))
		for provider, want := range map[string]string{"privatemode": "37", "maple": ""} {
			for _, route := range []string{"chat.completions", "messages", "responses"} {
				var out bytes.Buffer
				writeUpstreamError(&out, route, withInvokeAttemptError(errQuotaRefused, llm.InvokeOptions{Provider: provider}), nil)
				head, _, _ := strings.Cut(out.String(), "\r\n\r\n")
				if !strings.HasPrefix(head, "HTTP/1.1 429") {
					t.Fatalf("%s %s: %q", provider, route, head)
				}
				got := ""
				for _, line := range strings.Split(head, "\r\n") {
					if name, value, ok := strings.Cut(line, ": "); ok && http.CanonicalHeaderKey(name) == "Retry-After" {
						got = value
					}
				}
				if got != want {
					t.Errorf("%s %s: Retry-After %q, want %q", provider, route, got, want)
				}
			}
		}
	})(t)
}
