//go:build cloud_gcp

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
)

// A GCP build reaches GCS with the Batch identity: a configured bucket turns
// the outbox on. Nothing is contacted at construction.
func TestSettleOutboxStoreIsAvailableOnGCP(t *testing.T) {
	stores, err := newSettleOutboxStores("outbox-bucket")
	if err != nil || stores.Store == nil || stores.copies == nil || stores.keepToken == nil {
		t.Fatalf("newSettleOutboxStores = %+v, %v", stores, err)
	}
	// Each of the two has connections of its own, so that a copy stuck on one
	// cannot hold a charge up. A client with no transport set has the shared one.
	transport := func(store any) reflect.Value {
		return reflect.ValueOf(store).Elem().FieldByName("httpc").Elem().FieldByName("Transport")
	}
	entries, copies := transport(stores.Store), transport(stores.copies)
	if entries.IsNil() || copies.IsNil() || entries.Elem().Pointer() == copies.Elem().Pointer() {
		t.Errorf("the entries' and the copies' transports are %v and %v, want each its own", entries, copies)
	}
}

// testIdentity is the outbox's token source with Google's answers from exchange.
func testIdentity(t *testing.T, exchange roundTripFunc) *byokcache.ConfidentialSpaceTokenSource {
	t.Helper()
	identity, err := byokcache.NewConfidentialSpaceTokenSource(
		"//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/trusted/providers/confidential-space",
		&http.Client{Transport: exchange})
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

// The launcher takes five calls at a time and refuses the next. When the fifth
// is the one for the gateway's own token, a charge refused at each of its tries
// is saved with that token, as early as if it had had the fifth place itself.
func TestAChargeTheLauncherRefusesUsesTheTokenUnderWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		boot := time.Now()
		identity := testIdentity(t, func(r *http.Request) (*http.Response, error) {
			time.Sleep(100 * time.Millisecond)
			return jsonResponse(r, http.StatusOK, `{"access_token":"token","expires_in":3600}`), nil
		})
		// As attestation.launcherTokens: one call at a time, four more wait 15 s.
		places, active := make(chan struct{}, 5), make(chan struct{}, 1)
		var mu sync.Mutex
		var refused, saved []time.Duration
		after := func(times *[]time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			*times = append(*times, time.Since(boot))
		}
		launcher := func(ctx context.Context, _ string) ([]byte, error) {
			if time.Since(boot) == 0 {
				return nil, errors.New("launcher unavailable")
			}
			select {
			case places <- struct{}{}:
				defer func() { <-places }()
			default:
				after(&refused)
				return nil, errors.New("queue full")
			}
			select {
			case active <- struct{}{}:
				defer func() { <-active }()
			case <-time.After(15 * time.Second):
				return nil, errors.New("queue timeout")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			time.Sleep(2500 * time.Millisecond)
			return []byte("attestation"), nil
		}
		identity.MintToken = launcher
		bucket := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			time.Sleep(200 * time.Millisecond)
			after(&saved)
			return jsonResponse(r, http.StatusOK, `{"generation":"1"}`), nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		plan := prepareSettleOutbox("outbox-bucket", func(string) (settleOutboxStores, error) {
			return settleOutboxStoresOf(identity, func(tokens batch.AccessTokenSource) *batch.GCSStore {
				return batch.NewGCSStoreForTest("outbox-bucket", &http.Client{Transport: bucket}, tokens)
			}), nil
		})
		plan.keepToken(ctx)
		writer := startSettleOutbox(ctx, plan, nil)

		// Four callers want an attestation just before the gateway's second try.
		time.Sleep(29900 * time.Millisecond)
		for range 4 {
			go func() {
				if _, err := launcher(ctx, ""); err != nil {
					t.Errorf("a caller's attestation: %v", err)
				}
			}()
			synctest.Wait()
		}
		time.Sleep(200 * time.Millisecond)
		q := &settlementRetryQueue{} // takes no job: each is written at once
		q.SetOutbox(writer)
		q.Enqueue(inMemorySettleJob(inMemoryGateway(nil), "refused"))
		flush, stopFlush := context.WithTimeout(ctx, time.Minute)
		defer stopFlush()
		if err := writer.Flush(flush); err != nil {
			t.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if want := []time.Duration{30100 * time.Millisecond, 30600 * time.Millisecond, 31600 * time.Millisecond}; !slices.Equal(refused, want) {
			t.Errorf("the launcher refused the charge's calls after %v, want %v", refused, want)
		}
		// 29.9 s and five calls of 2.5 s, the exchange and the write.
		if want := []time.Duration{42700 * time.Millisecond}; !slices.Equal(saved, want) {
			t.Errorf("the charge was saved after %v, want %v", saved, want)
		}
	})
}

// When the gateway stops, the charge of a queued job is saved with the token
// there is, whatever has become of the next one. Only a boot that has no token
// fetches one then, for the charge and for nothing else: the launcher answers
// one call at a time, and would otherwise be busy with a token for the copy of
// the job at the router, or with the next try of a boot whose last one failed.
// One already on its way is used, and not waited for.
func TestAChargeSavedAtShutdownWaitsForNoCopysToken(t *testing.T) {
	const (
		mint     = 4200 * time.Millisecond
		exchange = 100 * time.Millisecond
		write    = 200 * time.Millisecond
	)
	for _, tc := range []struct {
		name string
		// mints says how long each call to the launcher takes; one of 0 fails.
		mints []time.Duration
		// exchanges says how Google answers what it is asked so long after the
		// boot: how long that takes, and whether it gives a token. With nil it
		// gives one after exchange.
		exchanges func(asked time.Duration) (takes time.Duration, gives bool)
		stops     time.Duration // after the boot
		// wantMints is when each call is made, and wantSaved when the charge is
		// there, after the gateway began to stop.
		wantMints []time.Duration
		wantSaved time.Duration
	}{
		{"a token at hand", []time.Duration{mint}, nil, time.Minute, []time.Duration{0}, 3*time.Second + write},
		{"its next one slow to come", []time.Duration{mint, time.Hour}, nil, 3001 * time.Second,
			[]time.Duration{0, 3000 * time.Second}, 3*time.Second + write},
		{"no token yet", []time.Duration{0, mint}, nil, 28 * time.Second,
			[]time.Duration{0, 31 * time.Second}, 3*time.Second + mint + exchange + write},
		{"the first one under way", []time.Duration{0, mint, mint}, nil, 31 * time.Second,
			[]time.Duration{0, 30 * time.Second, 34 * time.Second}, 3*time.Second + 300*time.Millisecond + write},
		{"none is given yet", []time.Duration{mint, mint}, func(asked time.Duration) (time.Duration, bool) {
			return exchange, asked >= 39*time.Second
		}, 32 * time.Second,
			[]time.Duration{0, 35 * time.Second}, 3*time.Second + mint + exchange + write},
		{"the one under way is slow, and the charge's first is refused", []time.Duration{0, time.Second, time.Second, time.Second},
			func(asked time.Duration) (time.Duration, bool) {
				if asked == 31*time.Second {
					return 12 * time.Second, true
				}
				return exchange, asked >= 37*time.Second
			}, 32 * time.Second,
			[]time.Duration{0, 30 * time.Second, 35 * time.Second, 36600 * time.Millisecond}, 4600*time.Millisecond + time.Second + exchange + write},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				boot := time.Now()
				var mu sync.Mutex
				var minted []time.Duration
				saved := map[string]time.Time{}
				over := ctx.Done() // the test, and Keep's fetch goes on until then
				identity := testIdentity(t, func(r *http.Request) (*http.Response, error) {
					takes, gives := exchange, true
					if tc.exchanges != nil {
						takes, gives = tc.exchanges(time.Since(boot))
					}
					select {
					case <-time.After(takes):
					case <-over:
						return nil, errors.New("over")
					}
					if !gives {
						return jsonResponse(r, http.StatusServiceUnavailable, `{}`), nil
					}
					return jsonResponse(r, http.StatusOK, `{"access_token":"token","expires_in":3600}`), nil
				})
				launcher := make(chan struct{}, 1)
				identity.MintToken = func(ctx context.Context, _ string) ([]byte, error) {
					mu.Lock()
					call := len(minted)
					minted = append(minted, time.Since(boot))
					mu.Unlock()
					// Answered at once: the caller may hold a lock that another waits
					// for, which would stop the bubble's clock.
					if call >= len(tc.mints) || time.Since(boot) != tc.wantMints[call] {
						t.Errorf("call %d to the launcher after %s, want them after %v", call+1, time.Since(boot), tc.wantMints)
						return nil, errors.New("not expected")
					}
					select {
					case launcher <- struct{}{}:
						defer func() { <-launcher }()
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					if tc.mints[call] == 0 {
						return nil, errors.New("launcher unavailable")
					}
					select {
					case <-time.After(tc.mints[call]):
						return []byte("attestation"), nil
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-over:
						return nil, errors.New("over")
					}
				}
				// The bucket takes charges, and no copies: the jobs have none to
				// fall back on.
				bucket := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					if r.Header.Get("Authorization") != "Bearer token" {
						t.Errorf("sent with %q", r.Header.Get("Authorization"))
					}
					if strings.Contains(string(body), `"reason":"first_failure"`) {
						<-r.Context().Done()
						return nil, r.Context().Err()
					}
					if !strings.Contains(string(body), `"reason":"shutdown"`) {
						t.Errorf("sent %s", body)
					}
					time.Sleep(write)
					mu.Lock()
					defer mu.Unlock()
					saved[authOfObject(r.URL.Query().Get("name"))] = time.Now()
					return jsonResponse(r, http.StatusOK, `{"generation":"1"}`), nil
				})
				plan := prepareSettleOutbox("outbox-bucket", func(string) (settleOutboxStores, error) {
					return settleOutboxStoresOf(identity, func(tokens batch.AccessTokenSource) *batch.GCSStore {
						return batch.NewGCSStoreForTest("outbox-bucket", &http.Client{Transport: bucket}, tokens)
					}), nil
				})
				tokenContext, stopToken := context.WithCancel(ctx)
				plan.keepToken(tokenContext)
				writer := startSettleOutbox(ctx, plan, nil)
				time.Sleep(tc.stops)

				answer := make(chan struct{})
				gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
					select {
					case <-answer:
						return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":10}}`), nil
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
				})
				q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 2}
				q.SetOutbox(writer)
				for _, id := range []string{"at_router", "queued"} {
					if !q.Enqueue(inMemorySettleJob(gateway, id)) {
						t.Fatalf("Enqueue %s refused", id)
					}
					synctest.Wait()
					q.Start(ctx)
					synctest.Wait()
				}

				began := time.Now()
				flushSettlements(q, writer, stopToken)
				if writer.Pending() != 1 || time.Since(began) != 8*time.Second {
					t.Errorf("flushed after %s, %d left, want 1 left after 8s", time.Since(began), writer.Pending())
				}
				mu.Lock()
				if len(saved) != 1 || saved["queued"].Sub(began) != tc.wantSaved {
					t.Errorf("saved %v, want the queued job's charge alone, %s after %s", saved, tc.wantSaved, began)
				}
				if !slices.Equal(minted, tc.wantMints) {
					t.Errorf("the launcher was called after %v, want %v", minted, tc.wantMints)
				}
				mu.Unlock()
				// The process would be gone by now. Here the answer ends the last job.
				close(answer)
				if err := writer.Flush(ctx); err != nil {
					t.Error(err)
				}
			})
		})
	}
}
