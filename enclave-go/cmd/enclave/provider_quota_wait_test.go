package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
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
			isolateProviderCircuits(t)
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
		isolateProviderCircuits(t)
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
		isolateProviderCircuits(t)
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

// waitsBeforeRetries returns the waits of a request that provider always refuses
// with err.
func waitsBeforeRetries(t *testing.T, ctx context.Context, provider string, err error) []time.Duration {
	t.Helper()
	isolateProviderCircuits(t)
	var waits []time.Duration
	original := sleepBeforeTransientRetry
	defer func() { sleepBeforeTransientRetry = original }()
	sleepBeforeTransientRetry = func(_ context.Context, wait time.Duration) error {
		waits = append(waits, wait)
		return nil
	}
	invocation := startProviderInvocation(ctx, streamingProviderFunc(func(context.Context, io.Writer, llm.InvokeOptions) error { return err }),
		&types.OpenAIChatRequest{Model: "m"}, nil, []llm.InvokeOptions{{Model: "m", Provider: provider, EndpointID: "first"}}, true, nil, "quota-test")
	_, _ = io.ReadAll(invocation.reader)
	invocation.join()
	return waits
}

func TestOtherRetriesKeepTheShortWait(t *testing.T) {
	batch := context.WithValue(t.Context(), batchExecutionContextKey{}, true)
	for name, c := range map[string]struct {
		ctx      context.Context
		provider string
		err      error
	}{
		"another provider's limit":  {t.Context(), "maple", errQuotaRefused},
		"Privatemode's own error":   {t.Context(), "privatemode", errors.New("llm/upstream: http 503: overloaded")},
		"an account without funds":  {t.Context(), "privatemode", errors.New(`llm/upstream: http 429: {"error":{"code":"insufficient_quota"}}`)},
		"the gateway's own refusal": {t.Context(), "privatemode", &upstreamerror.Local{Err: errQuotaRefused}},
		"a batch item":              {batch, "privatemode", errQuotaRefused},
	} {
		got := waitsBeforeRetries(t, c.ctx, c.provider, c.err)
		if len(got) != 2 || got[0] != time.Second || got[1] != 2*time.Second {
			t.Errorf("%s: waits %v, want 1s and 2s", name, got)
		}
	}
	if got := waitsBeforeRetries(t, t.Context(), "privatemode", errQuotaRefused); len(got) != 2 || got[0] == time.Second {
		t.Errorf("control: waits %v", got)
	}
}

// openCircuit keeps requests away from option, as failures of several accounts do.
func openCircuit(t *testing.T, circuits *providerCircuitRegistry, option llm.InvokeOptions) {
	t.Helper()
	for i := range circuits.threshold {
		ticket, _, _ := circuits.Admit(option, strconv.Itoa(i))
		circuits.Fail(ticket)
	}
	if _, blocked := circuits.Blocked(option, ""); !blocked {
		t.Fatal("control: the circuit must be open")
	}
}

func TestMinuteQuotaRefusalOfAProbeIsNotWaitedFor(t *testing.T) {
	onTestClock(func(t *testing.T) {
		circuits := isolateProviderCircuits(t)
		option := llm.InvokeOptions{Model: "m", Provider: "privatemode", EndpointID: "first"}
		openCircuit(t, circuits, option)
		time.Sleep(circuits.openFor + time.Second)
		if ticket, _, admitted := circuits.Admit(option, ""); !admitted || !circuits.Tripped(ticket) {
			t.Fatal("control: the next request must be a probe")
		} else {
			circuits.Release(ticket)
		}
		begun := time.Now()
		var asked []time.Time
		if _, err := askOnTestClock(t, "privatemode", quotaProvider(100, &asked)); err == nil {
			t.Fatal("no error")
		}
		if len(asked) != 1 || time.Since(begun) != 0 {
			t.Fatalf("the probe asked %d times and took %s", len(asked), time.Since(begun))
		}
		if _, blocked := circuits.Blocked(option, ""); blocked {
			t.Fatal("the probe still keeps other requests away")
		}
	})(t)
}

func TestNobodyWaitsForAClientThatLeft(t *testing.T) {
	for _, streamed := range []bool{false, true} {
		onTestClock(func(t *testing.T) {
			isolateProviderCircuits(t)
			watchedClient(t, time.Second, 0)
			ctx, end := limitAnswer(t.Context(), io.Discard, streamed)
			defer end()
			var asked []time.Time
			invocation := startProviderInvocation(ctx, quotaProvider(1, &asked), &types.OpenAIChatRequest{Model: "m"}, nil,
				[]llm.InvokeOptions{{Model: "m", Provider: "privatemode", EndpointID: "first"}}, true, nil, "quota-test")
			_, err := io.ReadAll(invocation.reader)
			invocation.join()
			if len(asked) != 1 || !errors.Is(err, errClientLeft) {
				t.Fatalf("streamed %t: asked %d times, err %v", streamed, len(asked), err)
			}
			if gone := answerWatchFrom(ctx).err(); !errors.Is(gone, errClientLeft) {
				t.Fatalf("streamed %t: the hold would not be given back: %v", streamed, gone)
			}
		})(t)
	}
}

func TestMinuteQuotaWaitLeavesTimeForTheRetry(t *testing.T) {
	old := finalCandidateFirstByteBudget
	finalCandidateFirstByteBudget = 90 * time.Second
	t.Cleanup(func() { finalCandidateFirstByteBudget = old })
	onTestClock(func(t *testing.T) {
		isolateProviderCircuits(t)
		var asked []time.Time
		if _, err := askOnTestClock(t, "privatemode", quotaProvider(1, &asked)); err == nil || len(asked) != 1 {
			t.Fatalf("asked %d times with too little time left, err %v", len(asked), err)
		}
	})(t)
}

// The other provider's circuit is open for a minute, so it takes requests again
// after the first wait. The new minute is used first, and there is no second wait.
func TestMinuteQuotaWaitIsNotRepeatedWhenAnotherProviderIsBack(t *testing.T) {
	onTestClock(func(t *testing.T) {
		circuits := isolateProviderCircuits(t)
		other := llm.InvokeOptions{Model: "m", Provider: "other", EndpointID: "second"}
		openCircuit(t, circuits, other)
		begun := time.Now()
		var endpoints []string
		body, err := askOnTestClock(t, "privatemode", func(_ context.Context, out io.Writer, option llm.InvokeOptions) error {
			endpoints = append(endpoints, option.EndpointID)
			if option.EndpointID == "first" {
				return errQuotaRefused
			}
			_, err := io.WriteString(out, providerStreamTestResponse)
			return err
		}, other)
		if err != nil || string(body) != providerStreamTestResponse || strings.Join(endpoints, ",") != "first,first,second" {
			t.Fatalf("body=%q err=%v endpoints=%v", body, err, endpoints)
		}
		if waited := time.Since(begun); waited >= time.Minute+providerQuotaMargin+providerQuotaSpread {
			t.Fatalf("waited %s, more than once", waited)
		}
	})(t)
}

func TestMinuteQuotaWaitEndsWhenTheProviderWentDown(t *testing.T) {
	onTestClock(func(t *testing.T) {
		circuits := isolateProviderCircuits(t)
		time.AfterFunc(30*time.Second, func() {
			openCircuit(t, circuits, llm.InvokeOptions{Model: "m", Provider: "privatemode", EndpointID: "first"})
		})
		var asked []time.Time
		if _, err := askOnTestClock(t, "privatemode", quotaProvider(1, &asked)); err == nil || len(asked) != 1 {
			t.Fatalf("asked %d times, err %v", len(asked), err)
		} else if _, got := retryAfter("messages", err, nil); got != "1" {
			t.Fatalf("Retry-After %q, want 1: the refusal was in the minute before", got)
		}
	})(t)
}

// The refund says that the client left, whatever an earlier provider answered.
func TestAClientThatLeftIsTheReasonForTheRefund(t *testing.T) {
	onTestClock(func(t *testing.T) {
		isolateProviderCircuits(t)
		watchedClient(t, time.Second, 0)
		ctx, end := limitAnswer(t.Context(), io.Discard, true)
		defer end()
		invocation := startProviderInvocation(ctx, streamingProviderFunc(func(_ context.Context, _ io.Writer, option llm.InvokeOptions) error {
			if option.Provider == "other" {
				return errors.New(`llm/upstream: http 404: {"error":{"message":"no such model"}}`)
			}
			return errQuotaRefused
		}), &types.OpenAIChatRequest{Model: "m"}, nil, []llm.InvokeOptions{
			{Model: "m", Provider: "other", EndpointID: "first"}, {Model: "m", Provider: "privatemode", EndpointID: "second"},
		}, true, nil, "quota-test")
		_, err := io.ReadAll(invocation.reader)
		invocation.join()
		if status, _ := upstreamErrorResponse(err); status != 499 || failureReason(err) != "client_closed" {
			t.Fatalf("status %d, reason %q, err %v", status, failureReason(err), err)
		}
	})(t)
}

// retryAfter returns the status line and the Retry-After of the reply to err.
func retryAfter(route string, err error, authorization *trustedrouter.Authorization) (string, string) {
	var out bytes.Buffer
	writeUpstreamError(&out, route, err, authorization)
	head, _, _ := strings.Cut(out.String(), "\r\n\r\n")
	lines := strings.Split(head, "\r\n")
	for _, line := range lines[1:] {
		if name, value, ok := strings.Cut(line, ": "); ok && http.CanonicalHeaderKey(name) == "Retry-After" {
			return lines[0], value
		}
	}
	return lines[0], ""
}

func TestMinuteQuotaRefusalTellsTheCallerWhenToRetry(t *testing.T) {
	onTestClock(func(t *testing.T) {
		at := func(second time.Duration) {
			time.Sleep(time.Until(time.Now().Truncate(time.Minute).Add(time.Minute + second*time.Second)))
		}
		refused := func(provider string, err error) error {
			return withInvokeAttemptError(err, llm.InvokeOptions{Provider: provider})
		}
		at(24)
		noFunds := errors.New(`llm/upstream: http 429: {"error":{"code":"insufficient_quota"}}`)
		custom := &trustedrouter.Authorization{HidePublicMetadata: true}
		for _, route := range []string{"chat.completions", "messages", "responses"} {
			for name, c := range map[string]struct {
				err    error
				auth   *trustedrouter.Authorization
				status string
				want   string
			}{
				"Privatemode":              {refused("privatemode", errQuotaRefused), nil, "429", "37"},
				"another provider":         {refused("maple", errQuotaRefused), nil, "429", ""},
				"a hidden provider":        {refused("privatemode", errQuotaRefused), custom, "429", ""},
				"marked as hidden":         {markHiddenUpstreamError(refused("privatemode", errQuotaRefused), custom), nil, "429", ""},
				"an account without funds": {refused("privatemode", noFunds), nil, "503", ""},
			} {
				status, got := retryAfter(route, c.err, c.auth)
				if !strings.HasPrefix(status, "HTTP/1.1 "+c.status) || got != c.want {
					t.Errorf("%s, %s: %q, Retry-After %q, want %s and %q", route, name, status, got, c.status, c.want)
				}
			}
		}
		// The minute that counts is that of the refusal, not of the reply.
		at(59)
		late := refused("privatemode", errQuotaRefused)
		time.Sleep(2 * time.Second)
		if _, got := retryAfter("messages", late, nil); got != "1" {
			t.Errorf("Retry-After %q for a minute that has begun, want 1", got)
		}
	})(t)
}
