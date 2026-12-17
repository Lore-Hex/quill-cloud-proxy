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

func TestConfidentialSpaceTokenSourceExchangesAttestationAndCaches(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	mintCalls := 0
	stsCalls := 0
	client := &http.Client{Transport: kmsRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		stsCalls++
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		if values.Get("subject_token") != "attestation-jwt" || values.Get("audience") != "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/trusted/providers/confidential-space" {
			return nil, fmt.Errorf("STS values = %#v", values)
		}
		if values.Get("scope") != cloudPlatformScope || request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			return nil, fmt.Errorf("STS request scope/header = %q / %q", values.Get("scope"), request.Header.Get("Content-Type"))
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"access_token":"federated-token-` + string(rune('0'+stsCalls)) + `","expires_in":120,"token_type":"Bearer"}`)),
		}, nil
	})}
	source, err := NewConfidentialSpaceTokenSource(
		"//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/trusted/providers/confidential-space",
		client,
	)
	if err != nil {
		t.Fatalf("NewConfidentialSpaceTokenSource: %v", err)
	}
	source.Now = func() time.Time { return now }
	source.STSEndpoint = "https://sts.invalid/token"
	source.MintToken = func(_ context.Context, audience string) ([]byte, error) {
		mintCalls++
		if audience != confidentialSpaceSTSAudience {
			return nil, fmt.Errorf("mint audience = %q", audience)
		}
		return []byte("attestation-jwt"), nil
	}

	first, err := source.Token(t.Context())
	if err != nil {
		t.Fatalf("first Token: %v", err)
	}
	second, err := source.Token(t.Context())
	if err != nil || second != first || mintCalls != 1 || stsCalls != 1 {
		t.Fatalf("cached token=%q err=%v mint=%d sts=%d", second, err, mintCalls, stsCalls)
	}
	now = now.Add(91 * time.Second)
	third, err := source.Token(t.Context())
	if err != nil || third == first || mintCalls != 2 || stsCalls != 2 {
		t.Fatalf("refreshed token=%q err=%v mint=%d sts=%d", third, err, mintCalls, stsCalls)
	}
}

func TestNewConfidentialSpaceTokenSourceRejectsNonProviderAudience(t *testing.T) {
	t.Parallel()

	if _, err := NewConfidentialSpaceTokenSource("https://attacker.example", nil); err == nil {
		t.Fatal("accepted invalid provider audience")
	}
}

// keptSource is a source whose launcher answers each call as mint says, given
// its number from 1, and whose tokens are named by the attestation and last for
// the given time.
func keptSource(t *testing.T, lasts time.Duration, mint func(ctx context.Context, call int) error) *ConfidentialSpaceTokenSource {
	t.Helper()
	source, err := NewConfidentialSpaceTokenSource(
		"//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/trusted/providers/confidential-space",
		&http.Client{Transport: kmsRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			if err := r.ParseForm(); err != nil {
				return nil, err
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(
				fmt.Sprintf(`{"access_token":%q,"expires_in":%d}`, r.PostForm.Get("subject_token"), int(lasts.Seconds()))))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	calls := make(chan int, 1)
	calls <- 0
	source.MintToken = func(ctx context.Context, _ string) ([]byte, error) {
		call := <-calls + 1
		calls <- call
		if err := mint(ctx, call); err != nil {
			return nil, err
		}
		return fmt.Appendf(nil, "token %d", call), nil
	}
	return source
}

// unlocked fails the test if Keep holds a lock while it fetches. That is looked
// at before the fetch goes on, since a caller blocked on the lock would stop the
// bubble's clock.
func unlocked(t *testing.T, locks ...*sync.Mutex) error {
	t.Helper()
	for i, lock := range locks {
		if !lock.TryLock() {
			t.Errorf("Keep holds lock %d of %d while it fetches", i+1, len(locks))
			return errors.New("locked")
		}
		lock.Unlock()
	}
	return nil
}

// Keep has the next token long before the last one ends, however long that
// takes, and no one who asks meanwhile waits or fetches one.
func TestKeepHasATokenAtHand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var minted []time.Duration
		var source *ConfidentialSpaceTokenSource
		source = keptSource(t, time.Hour, func(ctx context.Context, call int) error {
			minted = append(minted, time.Since(start))
			if err := unlocked(t, &source.mu); err != nil {
				return err
			}
			switch call {
			case 1:
				time.Sleep(2 * time.Second)
			case 2:
				return errors.New("launcher unavailable")
			case 3:
				time.Sleep(5 * time.Minute)
			}
			return nil
		})
		ctx, stop := context.WithCancel(t.Context())
		var failures []string
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			source.Keep(ctx, func(err error) { failures = append(failures, err.Error()) })
		}()
		synctest.Wait()

		first, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if token, err := source.Kept().Token(first); err != nil || token != "token 1" || time.Since(start) != 2*time.Second {
			t.Fatalf("token = %q, %v after %s, want token 1 after 2s", token, err, time.Since(start))
		}
		// The second call fails at 50m0s, and the third takes from 50m30s to 55m30s.
		for _, ask := range []struct {
			at   time.Duration
			want string
		}{{50 * time.Minute, "token 1"}, {55 * time.Minute, "token 1"}, {55*time.Minute + 31*time.Second, "token 3"}, {100 * time.Minute, "token 3"}} {
			time.Sleep(ask.at - time.Since(start))
			synctest.Wait()
			for _, tokens := range []interface {
				Token(context.Context) (string, error)
			}{source, source.Kept()} {
				if token, err := tokens.Token(t.Context()); err != nil || token != ask.want || time.Since(start) != ask.at {
					t.Errorf("%T at %s = %q, %v after %s, want %s at once", tokens, ask.at, token, err, time.Since(start)-ask.at, ask.want)
				}
			}
		}
		// The third token was asked for at 50m30s and lasts an hour from then.
		time.Sleep(time.Minute)
		stop()
		synctest.Wait()
		select {
		case <-ended:
		default:
			t.Error("Keep goes on after its context has ended")
		}
		if want := []time.Duration{0, 50 * time.Minute, 50*time.Minute + 30*time.Second, 100*time.Minute + 30*time.Second}; !slices.Equal(minted, want) {
			t.Errorf("fetched at %v, want %v", minted, want)
		}
		if want := []string{"confidential identity: mint attestation token: launcher unavailable"}; !slices.Equal(failures, want) {
			t.Errorf("failures = %q, want %q", failures, want)
		}
	})
}

// A token that does not last long is fetched again halfway, and one that hardly
// lasts at all not without a pause.
func TestKeepRefreshesInTime(t *testing.T) {
	for lasts, want := range map[time.Duration]time.Duration{
		time.Hour: 50 * time.Minute, 20 * time.Minute: 10 * time.Minute, 2 * time.Minute: time.Minute, time.Second: 30 * time.Second,
	} {
		t.Run(lasts.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start, second := time.Now(), make(chan time.Duration, 1)
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				source := keptSource(t, lasts, func(_ context.Context, call int) error {
					if call == 2 {
						second <- time.Since(start)
						stop()
					}
					return nil
				})
				source.Keep(ctx, func(err error) { t.Errorf("failed: %v", err) })
				if got := <-second; got != want {
					t.Errorf("the second token was asked for after %s, want %s", got, want)
				}
			})
		})
	}
}

// With no token at hand, Token fetches one itself and does not wait for Keep's,
// which may be slow to come, and which then does not replace the newer one.
func TestTokenDoesNotWaitForKeep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var source *ConfidentialSpaceTokenSource
		source = keptSource(t, time.Hour, func(ctx context.Context, call int) error {
			if call == 1 {
				if err := unlocked(t, &source.mu, &source.fetching); err != nil {
					return err
				}
				time.Sleep(time.Minute)
			} else {
				time.Sleep(time.Second)
			}
			return nil
		})
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		go source.Keep(ctx, func(err error) { t.Errorf("failed: %v", err) })
		time.Sleep(time.Second)
		if token, err := source.Token(t.Context()); err != nil || token != "token 2" || time.Since(start) != 2*time.Second {
			t.Errorf("Token = %q, %v after %s, want token 2 after 2s", token, err, time.Since(start))
		}
		time.Sleep(2 * time.Minute)
		if token, err := source.Token(t.Context()); err != nil || token != "token 2" {
			t.Errorf("Token = %q, %v once Keep has its own, want the newer token 2", token, err)
		}
	})
}

// With no token at hand, Token takes Keep's if that comes first, and ends its
// own fetch.
func TestTokenTakesTheOneThatKeepWasFetching(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var ended time.Duration
		var source *ConfidentialSpaceTokenSource
		source = keptSource(t, time.Hour, func(ctx context.Context, call int) error {
			if call == 1 {
				if err := unlocked(t, &source.mu, &source.fetching); err != nil {
					return err
				}
				time.Sleep(5 * time.Second)
				return nil
			}
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
			ended = time.Since(start)
			return ctx.Err()
		})
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		go source.Keep(ctx, func(err error) { t.Errorf("failed: %v", err) })
		time.Sleep(4 * time.Second)
		if token, err := source.Token(t.Context()); err != nil || token != "token 1" || time.Since(start) != 5*time.Second {
			t.Errorf("Token = %q, %v after %s, want token 1 after 5s", token, err, time.Since(start))
		}
		synctest.Wait()
		if ended != 5*time.Second {
			t.Errorf("its own fetch ended after %s, want 5s", ended)
		}
	})
}

// When its own fetch fails, Token still takes the one that Keep is fetching, and
// fails only once that has failed as well, or its context has ended.
func TestTokenWaitsForKeepOnceItsOwnFails(t *testing.T) {
	for _, tc := range []struct {
		name      string
		keeps     error
		allows    time.Duration
		wantToken string
		wantAfter time.Duration
	}{
		{"and takes it", nil, time.Minute, "token 1", 5 * time.Second},
		{"which fails too", errors.New("launcher unavailable"), time.Minute, "", 5 * time.Second},
		{"as long as it may", nil, 3 * time.Second, "", 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				source := keptSource(t, time.Hour, func(_ context.Context, call int) error {
					if call > 1 {
						return errors.New("queue full")
					}
					time.Sleep(5 * time.Second)
					return tc.keeps
				})
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				go source.Keep(ctx, func(error) {})
				time.Sleep(time.Second)
				ask, cancel := context.WithTimeout(t.Context(), tc.allows)
				defer cancel()
				token, err := source.Token(ask)
				if token != tc.wantToken || time.Since(start) != tc.wantAfter {
					t.Errorf("Token = %q after %s, want %q after %s", token, time.Since(start), tc.wantToken, tc.wantAfter)
				}
				if want := "confidential identity: mint attestation token: queue full"; (tc.wantToken == "") != (err != nil) || err != nil && err.Error() != want {
					t.Errorf("err = %v, want its own (%s) with no token alone", err, want)
				}
				time.Sleep(10 * time.Second) // Keep's fetch ends
				if token == "" && tc.keeps != nil {
					// Keep waits for its next turn, and Token for nothing.
					again := time.Now()
					if _, err := source.Token(t.Context()); err == nil || time.Since(again) != 0 {
						t.Errorf("err = %v after %s, want its own at once", err, time.Since(again))
					}
				}
			})
		})
	}
}

// Once its context has ended, Keep fetches no other token. The one it is
// fetching still comes, or is told to have failed.
func TestKeepEndsWithTheFetchUnderWay(t *testing.T) {
	for _, fails := range []bool{false, true} {
		t.Run(fmt.Sprintf("fails %t", fails), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				start, calls := time.Now(), 0
				source := keptSource(t, time.Hour, func(ctx context.Context, call int) error {
					calls = call
					stop()
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(5 * time.Second):
					}
					if fails {
						return errors.New("launcher unavailable")
					}
					return nil
				})
				var failures []string
				source.Keep(ctx, func(err error) { failures = append(failures, err.Error()) })
				if calls != 1 || time.Since(start) != 5*time.Second {
					t.Errorf("Keep ended after %s and %d fetches, want 5s and 1", time.Since(start), calls)
				}
				token, _ := source.atHand()
				if fails {
					if want := []string{"confidential identity: mint attestation token: launcher unavailable"}; token != "" || !slices.Equal(failures, want) {
						t.Errorf("token %q, failures %q, want none and %q", token, failures, want)
					}
				} else if token != "token 1" || failures != nil {
					t.Errorf("token %q, failures %q, want token 1 and none", token, failures)
				}
			})
		})
	}
}

// Callers of Token that find none at hand fetch one between them.
func TestCallersOfTokenShareOneFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		source := keptSource(t, 2*time.Minute, func(_ context.Context, call int) error {
			calls = call
			return nil
		})
		now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
		source.Now = func() time.Time { return now }
		if token, err := source.Token(t.Context()); err != nil || token != "token 1" {
			t.Fatalf("Token = %q, %v", token, err)
		}
		// That one has ended. One caller is fetching the next when another finds
		// none at hand.
		looked := make(chan struct{}, 1)
		source.Now = func() time.Time {
			select {
			case looked <- struct{}{}:
			default:
			}
			return now.Add(2 * time.Minute)
		}
		source.fetching.Lock()
		got := make(chan string, 1)
		go func() {
			token, err := source.Token(t.Context())
			got <- fmt.Sprint(token, " ", err)
		}()
		<-looked
		if _, err := source.fetch(t.Context()); err != nil {
			t.Fatal(err)
		}
		source.fetching.Unlock()
		token := <-got
		synctest.Wait()
		if token != "token 2 <nil>" || calls != 2 {
			t.Errorf("the other got %q with %d fetched in all, want token 2 and 2", token, calls)
		}
	})
}

// Kept's token is one that another call has fetched. It waits for that as long
// as it may, and again once that token has ended.
func TestKeptNeverFetchesAToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		source := keptSource(t, 2*time.Minute, func(_ context.Context, call int) error {
			calls = call
			return nil
		})
		for round, want := range []string{"token 1", "token 2"} {
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			token, err := source.Kept().Token(ctx)
			cancel()
			if token != "" || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 5*time.Second || calls != round {
				t.Fatalf("Kept = %q, %v after %s and %d fetched, want nothing after 5s and %d", token, err, time.Since(start), calls, round)
			}
			got := make(chan string, 2)
			for range 2 {
				go func() {
					ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
					defer cancel()
					token, err := source.Kept().Token(ctx)
					got <- fmt.Sprint(token, " ", err)
				}()
			}
			synctest.Wait()
			if _, err := source.Token(t.Context()); err != nil {
				t.Fatal(err)
			}
			if a, b := <-got, <-got; a != want+" <nil>" || b != a || calls != round+1 {
				t.Fatalf("Kept = %q and %q with %d fetched, want %s twice", a, b, calls, want)
			}
			time.Sleep(90 * time.Second) // it ends 30 s before its time
		}
	})
}
