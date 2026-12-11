//go:build cloud_gcp

package byokcache

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
)

const custodyTestProvider = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/trusted/providers/confidential-space"

func TestCustodyCredentialUsesItsOwnMintEntry(t *testing.T) {
	s, err := NewCustodyTokenSource(custodyTestProvider, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.source.ProviderAudience != custodyTestProvider {
		t.Fatalf("provider = %q", s.source.ProviderAudience)
	}
	if _, err := NewCustodyTokenSource("https://invalid.example", nil); err == nil {
		t.Fatal("accepted an invalid provider")
	}
	if reflect.ValueOf(s.source.MintToken).Pointer() != reflect.ValueOf(attestation.MintCustodyOIDCToken).Pointer() {
		t.Fatal("drop credential uses the public mint entry")
	}
	ordinary, err := NewConfidentialSpaceTokenSource(custodyTestProvider, nil)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.ValueOf(ordinary.MintToken).Pointer() != reflect.ValueOf(attestation.MintOIDCToken).Pointer() {
		t.Fatal("ordinary token source changed lanes")
	}
}

func TestCustodyCredentialFailureBackoff(t *testing.T) {
	for _, failure := range []string{"mint", "exchange"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				failing := true
				mints, exchanges := 0, 0
				client := &http.Client{Transport: kmsRoundTripFunc(func(*http.Request) (*http.Response, error) {
					exchanges++
					time.Sleep(2 * time.Second)
					if failing {
						return nil, errors.New("exchange failed")
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"ok","expires_in":120}`)), Header: make(http.Header)}, nil
				})}
				s, err := NewCustodyTokenSource(custodyTestProvider, client)
				if err != nil {
					t.Fatal(err)
				}
				s.source.MintToken = func(context.Context, string) ([]byte, error) {
					mints++
					time.Sleep(time.Second)
					if failing && failure == "mint" {
						return nil, errors.New("mint failed")
					}
					return []byte("jwt"), nil
				}
				for attempt, delay := range []time.Duration{5, 10, 20, 40, 60, 60} {
					_, firstErr := s.Token(t.Context())
					if firstErr == nil {
						t.Fatal("expected failure")
					}
					if mints != attempt+1 {
						t.Fatalf("attempt %d mints=%d", attempt, mints)
					}
					failedAt := time.Now()
					beforeExchanges := exchanges
					for _, elapsed := range []time.Duration{0, delay*time.Second - time.Nanosecond} {
						time.Sleep(elapsed - time.Since(failedAt))
						for range 3 {
							before := time.Now()
							_, err := s.Token(t.Context())
							if err != firstErr || mints != attempt+1 || exchanges != beforeExchanges || time.Now() != before {
								t.Fatalf("failure not cached: err=%v mints=%d exchanges=%d", err, mints, exchanges)
							}
						}
					}
					time.Sleep(time.Nanosecond)
				}
				failing = false
				if token, err := s.Token(t.Context()); err != nil || token != "ok" {
					t.Fatalf("recovery: %q %v", token, err)
				}
				beforeMints := mints
				if _, err := s.Token(t.Context()); err != nil || mints != beforeMints {
					t.Fatalf("successful cache: %v mints=%d", err, mints)
				}
				time.Sleep(121 * time.Second)
				failing = true
				if _, err := s.Token(t.Context()); err == nil {
					t.Fatal("expected renewed failure")
				}
				if s.backoff != 5*time.Second {
					t.Fatalf("success did not reset backoff: %s", s.backoff)
				}
			})
		})
	}
}

func TestCanceledCustodyCredentialWaiterLeavesGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, err := NewCustodyTokenSource(custodyTestProvider, nil)
		if err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		done := make(chan error, 1)
		mints := 0
		s.source.MintToken = func(ctx context.Context, _ string) ([]byte, error) {
			mints++
			<-release
			return nil, errors.New("failed")
		}
		go func() { _, err := s.Token(t.Context()); done <- err }()
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		waiting := make(chan error, 1)
		go func() { _, err := s.Token(ctx); waiting <- err }()
		synctest.Wait()
		cancel()
		if err := <-waiting; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		close(release)
		<-done
		if _, err := s.Token(t.Context()); err == nil || mints != 1 {
			t.Fatalf("gate/cache recovery: %v mints=%d", err, mints)
		}
		if len(s.gate) != 0 {
			t.Fatal("gate leaked")
		}
	})
}

// A fetch that its caller's own context ends, such as an hourly report's
// fetch at the exit's signal, is no failure of the launcher or the exchange:
// it arms no back-off, and a fetch right after it, such as the closed
// report's, mints again and gets its token.
func TestEndedCustodyCredentialFetchArmsNoBackoff(t *testing.T) {
	for _, end := range []string{"canceled", "deadline"} {
		t.Run(end, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := &http.Client{Transport: kmsRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"access_token":"ok","expires_in":3600}`)), Header: make(http.Header)}, nil
				})}
				s, err := NewCustodyTokenSource(custodyTestProvider, client)
				if err != nil {
					t.Fatal(err)
				}
				mints := 0
				s.source.MintToken = func(ctx context.Context, _ string) ([]byte, error) {
					mints++
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(500 * time.Millisecond):
						return []byte("jwt"), nil
					}
				}
				var caller context.Context
				var stop context.CancelFunc
				if end == "canceled" {
					caller, stop = context.WithCancel(context.Background())
				} else {
					caller, stop = context.WithTimeout(context.Background(), 200*time.Millisecond)
				}
				defer stop()
				done := make(chan error, 1)
				go func() {
					_, err := s.Token(caller)
					done <- err
				}()
				time.Sleep(200 * time.Millisecond)
				stop()
				if err := <-done; err == nil || caller.Err() == nil {
					t.Fatalf("the ended fetch: %v", err)
				}
				time.Sleep(time.Second)
				next, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if token, err := s.Token(next); err != nil || token != "ok" || mints != 2 {
					t.Fatalf("the fetch after it: %q, %v, mints %d", token, err, mints)
				}
				if s.failure != nil || s.backoff != 0 {
					t.Fatalf("back-off armed: %v, %s", s.failure, s.backoff)
				}
			})
		})
	}
}
