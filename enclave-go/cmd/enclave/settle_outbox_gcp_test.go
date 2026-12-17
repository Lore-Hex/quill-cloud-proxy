//go:build cloud_gcp

package main

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/settleoutbox"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A GCP build reaches GCS with the Batch identity: a configured bucket turns
// the outbox on. Nothing is contacted at construction.
func TestSettleOutboxStoreIsAvailableOnGCP(t *testing.T) {
	stores, err := newSettleOutboxStores("outbox-bucket")
	if err != nil || stores.Store == nil || stores.copies == nil {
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

// A charge is in the bucket as early with the copies of other jobs as without
// them, or earlier: a copy's token is the charge's too, and what a copy waits
// for at the launcher, a charge waits for with it. Only if what the copy had
// begun there comes to nothing is the charge later, by what was left of it.
func TestACopyHoldsUpNoCharge(t *testing.T) {
	const (
		ms       = time.Millisecond
		mint     = 2500 * ms
		exchange = 100 * ms
		write    = 200 * ms
	)
	// Google's answer to what it is asked so long after the copy: how long it
	// takes, and whether it is a token. nil: a token, after exchange.
	type google func(asked time.Duration) (time.Duration, bool)
	for _, tc := range []struct {
		name    string
		others  bool          // four calls to the launcher go before the copy's
		fails   bool          // what the launcher is asked with the copy fails
		google  google        // answers
		refused int           // writes of the charge that the bucket refuses
		dropped time.Duration // when the copy is
		offered time.Duration // when the charge is
		with    time.Duration // when the charge is in the bucket
		without time.Duration // and when, if there is no copy
	}{
		{name: "the copy has its token", offered: 60000 * ms, with: 60200 * ms, without: 62800 * ms},
		{name: "the copy waits for the launcher", offered: 1000 * ms, with: 2800 * ms, without: 3800 * ms},
		{name: "the copy is dropped then", dropped: 1000 * ms, offered: 1000 * ms, with: 2800 * ms, without: 3800 * ms},
		{name: "the copy is dropped when it has its attestation", dropped: 2550 * ms, offered: 2550 * ms, with: 2850 * ms, without: 5350 * ms},
		{name: "Google is slow to answer the copy", google: func(asked time.Duration) (time.Duration, bool) {
			if asked == mint {
				return 15 * time.Second, true
			}
			return exchange, true
		}, offered: 2550 * ms, with: 2850 * ms, without: 5350 * ms},
		{name: "the copy has the last place at the launcher", others: true, offered: 200 * ms, with: 12800 * ms, without: 12800 * ms},
		{name: "and the bucket refuses a write", others: true, refused: 1, offered: 200 * ms, with: 13500 * ms, without: 13500 * ms},
		{name: "and Google gives no token at first", others: true, google: func(asked time.Duration) (time.Duration, bool) {
			return exchange, asked > 5*mint
		}, offered: 200 * ms, with: 15400 * ms, without: 15900 * ms},
		// These two are the ones that are later.
		{name: "Google gives the copy no token", google: func(asked time.Duration) (time.Duration, bool) {
			return exchange, asked > mint
		}, offered: 1000 * ms, with: 5400 * ms, without: 3800 * ms},
		{name: "the launcher gives the copy nothing", fails: true, offered: 1000 * ms, with: 5300 * ms, without: 3800 * ms},
	} {
		for _, copies := range []bool{true, false} {
			name, want := tc.name, tc.with
			if !copies {
				name, want = tc.name+", without it", tc.without
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					boot := time.Now()
					var mu sync.Mutex
					var saved []time.Duration
					refused := 0
					wait := func(ctx context.Context, d time.Duration) error {
						select {
						case <-time.After(d):
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					}

					identity, err := byokcache.NewConfidentialSpaceTokenSource(
						"//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/trusted/providers/confidential-space",
						&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
							takes, gives := exchange, true
							if tc.google != nil {
								takes, gives = tc.google(time.Since(boot))
							}
							if err := wait(r.Context(), takes); err != nil {
								return nil, err
							}
							if !gives {
								return jsonResponse(r, http.StatusServiceUnavailable, `{}`), nil
							}
							return jsonResponse(r, http.StatusOK, `{"access_token":"token","expires_in":3600}`), nil
						})})
					if err != nil {
						t.Fatal(err)
					}
					// As attestation.launcherTokens: one call at a time, and four wait
					// for up to 15 s.
					places, active := make(chan struct{}, 5), make(chan struct{}, 1)
					identity.MintToken = func(ctx context.Context, _ string) ([]byte, error) {
						select {
						case places <- struct{}{}:
							defer func() { <-places }()
						default:
							return nil, errors.New("queue full")
						}
						waits, stop := context.WithTimeout(ctx, 15*time.Second)
						defer stop()
						select {
						case active <- struct{}{}:
							defer func() { <-active }()
						case <-waits.Done():
							return nil, waits.Err()
						}
						fails := tc.fails && time.Since(boot) == 0
						if err := wait(ctx, mint); err != nil {
							return nil, err
						}
						if fails {
							return nil, errors.New("launcher unavailable")
						}
						return []byte("attestation"), nil
					}
					launcher := identity.MintToken
					bucket := roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if r.Header.Get("Authorization") != "Bearer token" {
							t.Errorf("sent with %q", r.Header.Get("Authorization"))
						}
						if authOfObject(r.URL.Query().Get("name")) == "copy" {
							<-r.Context().Done()
							return nil, r.Context().Err()
						}
						if err := wait(r.Context(), write); err != nil {
							return nil, err
						}
						mu.Lock()
						defer mu.Unlock()
						if refused < tc.refused {
							refused++
							return jsonResponse(r, http.StatusServiceUnavailable, `{}`), nil
						}
						saved = append(saved, time.Since(boot))
						return jsonResponse(r, http.StatusOK, `{"generation":"1"}`), nil
					})
					plan := prepareSettleOutbox("outbox-bucket", func(string) (settleOutboxStores, error) {
						return settleOutboxStoresOf(identity, func(tokens batch.AccessTokenSource) *batch.GCSStore {
							return batch.NewGCSStoreForTest("outbox-bucket", &http.Client{Transport: bucket}, tokens)
						}), nil
					})
					writer := startSettleOutbox(ctx, plan, nil)
					terminal := func(id string) trustedrouter.FrozenTerminal {
						return trustedrouter.FrozenTerminal{
							Path: "/internal/gateway/settle", BaseURL: "https://trustedrouter.com",
							Body: []byte(`{"authorization_id":"` + id + `"}`),
						}
					}

					if tc.others {
						for range 4 {
							go func() {
								if _, err := launcher(ctx, ""); err != nil {
									t.Errorf("another caller: %v", err)
								}
							}()
							synctest.Wait()
						}
					}
					var copied *settleoutbox.Copy
					if copies {
						copied = writer.Copy(terminal("copy"), 1)
					}
					if tc.dropped > 0 {
						time.Sleep(tc.dropped)
						copied.Drop()
					}
					time.Sleep(tc.offered - tc.dropped)
					if !writer.Offer(settleoutbox.Entry{Terminal: terminal("charge"), Reason: "shutdown", Attempts: 1}) {
						t.Fatal("the charge was not taken")
					}
					time.Sleep(time.Minute)
					mu.Lock()
					defer mu.Unlock()
					if !slices.Equal(saved, []time.Duration{want}) {
						t.Errorf("the charge was in the bucket after %v, want %v", saved, want)
					}
					cancel()
					synctest.Wait()
				})
			})
		}
	}
}
