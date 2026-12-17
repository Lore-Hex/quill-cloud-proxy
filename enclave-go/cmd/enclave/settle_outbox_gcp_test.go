//go:build cloud_gcp

package main

import (
	"context"
	"net/http"
	"reflect"
	"slices"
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

// Copies reach the bucket with the token that the Batch worker has. Without one
// they are given up, and nobody is asked for one. Entries go to their own store.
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
			note(authOfObject(r.URL.Query().Get("name")) + " with " + r.Header.Get("Authorization") + " to " + r.URL.Path)
			return jsonResponse(r, http.StatusOK, `{"generation":"1"}`), nil
		})
		defer func() { http.DefaultTransport = bucket }()

		store := newOutboxTestStore()
		plan := prepareSettleOutbox("outbox-bucket", func(string) (settleoutbox.Store, error) { return store, nil })
		writer := startSettleOutbox(ctx, plan, settleOutboxCopies("outbox-bucket", worker), nil)
		terminal := func(id string) trustedrouter.FrozenTerminal {
			return trustedrouter.FrozenTerminal{
				Path: "/internal/gateway/settle", BaseURL: "https://trustedrouter.com",
				Body: []byte(`{"authorization_id":"` + id + `"}`),
			}
		}
		early := writer.Copy(terminal("early"), 1)
		time.Sleep(time.Minute)
		if early.Drop() {
			t.Error("a copy was written without a token")
		}
		if _, err := worker.Token(ctx); err != nil {
			t.Fatal(err)
		}
		late := writer.Copy(terminal("late"), 1)
		writer.Offer(settleoutbox.Entry{Terminal: terminal("entry"), Reason: "shutdown", Attempts: 1})
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if !late.Drop() {
			t.Error("the copy with a token was not written")
		}
		if objects := store.parked(t, 1); objects[0].AuthorizationID != "entry" {
			t.Errorf("the entries' store has %+v", objects)
		}
		mu.Lock()
		defer mu.Unlock()
		want := []string{"1m0s launcher", "1m0s late with Bearer workers to /upload/storage/v1/b/outbox-bucket/o"}
		if !slices.Equal(asked, want) {
			t.Errorf("asked %q, want %q", asked, want)
		}
	})
}
