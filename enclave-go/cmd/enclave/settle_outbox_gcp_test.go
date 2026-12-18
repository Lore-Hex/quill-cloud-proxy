//go:build cloud_gcp

package main

import (
	"context"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/settleoutbox"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A GCP build reaches GCS with the Batch identity: a configured bucket turns
// the outbox on. Nothing is contacted at construction.
func TestSettleOutboxStoreIsAvailableOnGCP(t *testing.T) {
	store, err := settleOutboxStore("outbox-bucket")
	if err != nil || store == nil {
		t.Fatalf("settleOutboxStore = %v, %v", store, err)
	}
}

func TestThereAreNoCopiesWithoutABatchWorker(t *testing.T) {
	if copies := settleOutboxCopies("outbox-bucket", nil); copies != nil {
		t.Fatalf("copies go to %v", copies)
	}
}

// A copy stuck on a connection must not hold up an entry on it. An http.Client
// with no transport set has the process's shared one.
func TestCopiesHaveConnectionsOfTheirOwn(t *testing.T) {
	transport := func(store any) reflect.Value {
		return reflect.ValueOf(store).Elem().FieldByName("httpc").Elem().FieldByName("Transport")
	}
	if own := transport(settleOutboxCopies("outbox-bucket", &byokcache.ConfidentialSpaceTokenSource{})); own.IsNil() || own.Elem().Pointer() == reflect.ValueOf(http.DefaultTransport).Pointer() {
		t.Errorf("copies are sent through %v, want connections of their own", own)
	}
	entries, err := settleOutboxStore("outbox-bucket")
	if err != nil || !transport(entries).IsNil() {
		t.Errorf("entries are sent through %v (%v), want the shared connections as before", transport(entries), err)
	}
}

// Copies and their sweeper reach the bucket with the token that the Batch worker
// has. Without one they do without, and nobody is asked for one. Entries and
// their sweeper have a client of their own.
func TestCopiesUseTheBatchWorkersToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		began := time.Now()
		var mu sync.Mutex
		var asked []string
		note := func(what string) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, time.Since(began).String()+" "+what)
		}
		expect := func(step string, want ...string) {
			t.Helper()
			synctest.Wait()
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(asked, want) {
				t.Errorf("%s: asked\n got %q\nwant %q", step, asked, want)
			}
			asked = nil
		}
		worker, err := byokcache.NewConfidentialSpaceTokenSource(
			"//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/trusted/providers/confidential-space",
			&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, `{"access_token":"workers","expires_in":3600}`), nil
			})})
		if err != nil {
			t.Fatal(err)
		}
		worker.MintToken = func(context.Context, string) ([]byte, error) {
			note("launcher")
			return []byte("attestation"), nil
		}
		bucket := http.DefaultTransport
		http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			query := r.URL.Query()
			what := query.Get("prefix") // of a list
			if name := query.Get("name"); name != "" {
				what = strings.Join(strings.Split(name, "/")[2:5], "/")
			} else if r.Method == http.MethodDelete {
				what = strings.Join(strings.Split(r.URL.Path, "/")[8:11], "/")
			}
			if r.Header.Get("Authorization") != "Bearer workers" || !strings.Contains(r.URL.Path, "/storage/v1/b/outbox-bucket/o") {
				t.Errorf("%s %s with %q", r.Method, r.URL, r.Header.Get("Authorization"))
			}
			note(r.Method + " " + what)
			if r.Method == http.MethodDelete {
				return jsonResponse(r, http.StatusNoContent, ""), nil
			}
			return jsonResponse(r, http.StatusOK, `{"generation":"1"}`), nil
		})
		defer func() { http.DefaultTransport = bucket }()

		store := newTimedOutboxStore(time.Now)
		plan := prepareSettleOutbox("outbox-bucket", func(string) (settleoutbox.Store, error) { return store, nil })
		copies := settleOutboxCopies("outbox-bucket", worker)
		writer := startSettleOutbox(ctx, plan, copies, nil)
		terminal := func(id string) trustedrouter.FrozenTerminal {
			return trustedrouter.FrozenTerminal{
				Path: "/internal/gateway/settle", BaseURL: "https://trustedrouter.com",
				Body: []byte(`{"authorization_id":"` + id + `"}`),
			}
		}
		early := writer.Copy(terminal("early"), 1)
		startSettleOutboxSweeper(ctx, plan, copies, true, inMemoryGateway(nil))
		time.Sleep(time.Minute)
		early.Drop()
		expect("no token")
		if _, err := worker.Token(ctx); err != nil {
			t.Fatal(err)
		}
		late := writer.Copy(terminal("late"), 1)
		writer.Offer(settleoutbox.Entry{Terminal: terminal("entry"), Reason: "shutdown", Attempts: 1})
		expect("a token", "1m0s launcher", "1m0s POST copies/settle/late")
		late.Drop()
		expect("answered", "1m0s DELETE copies/settle/late")
		time.Sleep(time.Minute)
		expect("a sweep",
			"2m0s GET trustedrouter-settle-outbox/v1/copies/",
			"2m0s GET trustedrouter-settle-outbox/v1/copy-lease/")
		for _, object := range store.decodeAll(t, settleoutbox.ObjectPrefix) {
			if object.AuthorizationID != "entry" {
				t.Errorf("the entries' client has %+v", object)
			}
		}
		if names := store.names(outboxPrefix); len(names) != 1 {
			t.Errorf("the entries' client has %q, want one entry", names)
		}
	})
}
