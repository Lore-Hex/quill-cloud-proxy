//go:build cloud_gcp

package byokcache

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// twinsForTest returns two twins. The launcher and Google take a second each to
// answer: attestation n with token n, for an hour, unless refused has n. asked
// returns what the two were asked so far, in order and with the second.
func twinsForTest(t *testing.T, refused ...int) (one, other *ConfidentialSpaceTokenSource, asked func() []string) {
	t.Helper()
	began := time.Now()
	var mu sync.Mutex
	var log []string
	note := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		log = append(log, fmt.Sprintf("%v: ", time.Since(began))+fmt.Sprintf(format, args...))
	}
	wait := func(ctx context.Context) error {
		select {
		case <-time.After(time.Second):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	client := &http.Client{Transport: kmsRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		subject := values.Get("subject_token")
		note("exchange %s", subject)
		if err := wait(r.Context()); err != nil {
			return nil, err
		}
		status, answer := http.StatusOK, `{"access_token":"token of `+subject+`","expires_in":3600}`
		if slices.ContainsFunc(refused, func(n int) bool { return subject == fmt.Sprint(n) }) {
			status, answer = http.StatusServiceUnavailable, "unavailable"
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(answer))}, nil
	})}
	one, err := NewConfidentialSpaceTokenSource(custodyTestProvider, client)
	if err != nil {
		t.Fatal(err)
	}
	mints := 0
	one.MintToken = func(ctx context.Context, _ string) ([]byte, error) {
		mu.Lock()
		mints++
		n := mints
		mu.Unlock()
		note("mint %d", n)
		if err := wait(ctx); err != nil {
			return nil, err
		}
		return []byte(fmt.Sprint(n)), nil
	}
	return one, one.Twin(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		slices.Sort(log)
		return slices.Clone(log)
	}
}

// tokenOf starts a call of Token, and returns what waits for its answer.
func tokenOf(ctx context.Context, source *ConfidentialSpaceTokenSource) func() string {
	answer := make(chan string, 1)
	go func() {
		token, err := source.Token(ctx)
		if err != nil {
			token = err.Error()
		}
		answer <- token
	}()
	return func() string { return <-answer }
}

func TestTwinsAskTheLauncherOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, other, asked := twinsForTest(t)
		first := tokenOf(t.Context(), one)
		synctest.Wait()
		second := tokenOf(t.Context(), other)
		if a, b := first(), second(); a != "token of 1" || b != "token of 1" {
			t.Errorf("the twins got %q and %q", a, b)
		}
		// What one has, the other has: until half a minute before its end.
		time.Sleep(3568*time.Second - time.Millisecond) // two have passed
		if got := tokenOf(t.Context(), other)(); got != "token of 1" {
			t.Errorf("got %q of a token that still has time", got)
		}
		time.Sleep(time.Millisecond)
		if got := tokenOf(t.Context(), other)(); got != "token of 2" {
			t.Errorf("got %q after the first token's time", got)
		}
		want := []string{"0s: mint 1", "1s: exchange 1", "1s: exchange 1", "59m30s: mint 2", "59m31s: exchange 2"}
		if got := asked(); !slices.Equal(got, want) {
			t.Errorf("asked %q, want %q", got, want)
		}
	})
}

// A twin that got nothing from the other's attestation asks for its own in the
// same call. The other's caller has its error, as it would have had alone.
func TestATwinAsksForAnAttestationOfItsOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, other, asked := twinsForTest(t, 1)
		first := tokenOf(t.Context(), one)
		synctest.Wait()
		second := tokenOf(t.Context(), other)
		if a, b := first(), second(); a != "confidential identity: STS http 503: unavailable" || b != "token of 2" {
			t.Errorf("the twins got %q and %q", a, b)
		}
		want := []string{"0s: mint 1", "1s: exchange 1", "1s: exchange 1", "2s: mint 2", "3s: exchange 2"}
		if got := asked(); !slices.Equal(got, want) {
			t.Errorf("asked %q, want %q", got, want)
		}
	})
}

// A caller that gives up does not take from its twin what the launcher is
// about to give, nor what it gave and Google has not answered for.
func TestAnAttestationOutlivesItsCaller(t *testing.T) {
	for _, tc := range []struct {
		name  string
		given time.Duration // up after
		want  []string
	}{
		{"at the launcher", 500 * time.Millisecond, []string{"0s: mint 1", "1s: exchange 1"}},
		{"at Google", 1500 * time.Millisecond, []string{"0s: mint 1", "1.5s: exchange 1", "1s: exchange 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				one, other, asked := twinsForTest(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				first := tokenOf(ctx, one)
				time.Sleep(tc.given)
				cancel()
				if got := first(); !strings.Contains(got, context.Canceled.Error()) {
					t.Errorf("the caller that gave up got %q", got)
				}
				if got := tokenOf(t.Context(), other)(); got != "token of 1" {
					t.Errorf("its twin got %q", got)
				}
				if got := asked(); !slices.Equal(got, tc.want) {
					t.Errorf("asked %q, want %q", got, tc.want)
				}
			})
		})
	}
}

// The launcher is left when the caller that asked it would have left it, so
// that its twin does not wait longer for it than that.
func TestAMintEndsAtItsCallersDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one, other, _ := twinsForTest(t)
		began, calls := time.Now(), 0
		mint := func(ctx context.Context, _ string) ([]byte, error) {
			if calls++; calls == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, errors.New("launcher unavailable")
		}
		one.MintToken, other.MintToken = mint, mint
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		first := tokenOf(ctx, one)
		synctest.Wait()
		got := tokenOf(t.Context(), other)()
		if took := time.Since(began); got != "confidential identity: mint attestation token: launcher unavailable" || took != 20*time.Second {
			t.Errorf("the twin got %q after %s, want its own call's answer after 20s", got, took)
		}
		if got := first(); !strings.Contains(got, context.DeadlineExceeded.Error()) {
			t.Errorf("the caller got %q at its deadline", got)
		}
	})
}

func TestATwinSharesNoConnections(t *testing.T) {
	one, err := NewConfidentialSpaceTokenSource(custodyTestProvider, NewVsockKMSClient())
	if err != nil {
		t.Fatal(err)
	}
	other := one.Twin()
	own, ok := other.HTTPClient.Transport.(*http.Transport)
	if !ok || own == http.DefaultTransport || one.HTTPClient.Transport != nil {
		t.Errorf("the twins send through %v and %v, want the process's connections and others", one.HTTPClient.Transport, other.HTTPClient.Transport)
	}
	if other.HTTPClient.Timeout != 30*time.Second {
		t.Errorf("the twin's calls end after %s, want 30s", other.HTTPClient.Timeout)
	}
}

// An answer for one attestation leaves the next one, asked for meanwhile.
func TestAnAnswerIsForItsOwnAttestation(t *testing.T) {
	earlier, next := &mintCall{}, &mintCall{}
	held := &heldToken{mint: next}
	if held.answered(earlier); held.mint != next {
		t.Error("the next call to the launcher is forgotten")
	}
	if held.answered(next); held.mint != nil {
		t.Error("the call that is answered for is kept")
	}
}
