//go:build storeacceptance

package main

import (
	"context"
	"flag"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
)

// The store's acceptance test against the real batch bucket (rollout plan,
// stage 2a: once, before storage leaves `off`). It is compiled only with the
// build tag storeacceptance, which no image and no ordinary test run sets,
// and it writes only with an access token it is handed in a file. No
// workflow runs it yet: how the run is made, and with which identity (the
// rollout plan says the deploy's), is the owner's to decide. Run by hand:
//
//	go test -tags cloud_gcp,llm_multi,storeacceptance -run '^TestStoreAcceptance$' \
//	    -timeout 15m ./cmd/enclave -args -store-acceptance-access-file FILE
//
// The -timeout has to leave batchapi.StoreAcceptanceTimeout (12m): a binary
// that reaches its -timeout stops at once and does not clear what the run
// wrote, so the test refuses to begin when less is left (go test's default
// of 10m is less).
//
// The bucket is the one the gateway is built with (productionBatchConfig) and
// the store is the gateway's own adapter, made the way main makes it; only
// the source of the token differs. A second adapter of the same kind, with
// its own client and connections, is the other instance through which a
// listing that follows a write is made. The run's prefix and its end go to
// stderr, which keeps them whatever the flags and however the binary ends.
//
// The checks are internal/batch's (store_acceptance.go). There they are also
// run, under the same tag and without any network, against the fake store
// and through this adapter against an in-process stand-in for Cloud Storage,
// each also with stores that break the promises one by one.

var storeAcceptanceAccessFile = flag.String("store-acceptance-access-file", "",
	"a file holding the access token the store's acceptance test uses; without it the test does not run")

// storeAcceptanceToken is the access token the run was handed. It is used as
// it is: a run is over in minutes, long before it ends.
type storeAcceptanceToken string

func (t storeAcceptanceToken) Token(context.Context) (string, error) { return string(t), nil }

func TestStoreAcceptance(t *testing.T) {
	config, ok := productionBatchConfig()
	if !ok || config.Bucket == "" {
		t.Fatal("this build has no batch bucket: the store's acceptance test runs in a cloud_gcp build")
	}
	path := *storeAcceptanceAccessFile
	if path == "" {
		t.Fatal("no -store-acceptance-access-file: the test writes to the batch bucket only with a token it is handed")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the file named on the command line
	if err != nil {
		t.Fatalf("the access file: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		t.Fatal("the access file does not hold one token")
	}
	// Before anything is written: the run has to fit before the binary's
	// deadline.
	deadline, hasDeadline := t.Deadline()
	if err := batchapi.StoreAcceptanceFits(time.Now(), deadline, hasDeadline); err != nil {
		t.Fatal(err)
	}

	store := batchapi.NewGCSStoreWithTokenSource(config.Bucket, storeAcceptanceToken(token))
	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t.Fatal("the default HTTP transport is not an *http.Transport")
	}
	other := batchapi.NewGCSStoreForTest(config.Bucket,
		&http.Client{Timeout: 45 * time.Second, Transport: transport.Clone()}, storeAcceptanceToken(token))
	run := batchapi.NewStoreAcceptance(store, other, batchapi.RealStoreAcceptanceClock())
	t.Logf("bucket %s, the run's prefix %s", config.Bucket, run.Prefix())

	result := run.Run(t.Context(), os.Stderr)
	for _, check := range result.Checks {
		t.Run(check.Name, func(t *testing.T) {
			if check.Err != nil {
				t.Fatal(check.Err)
			}
		})
	}
	for _, note := range result.Notes {
		t.Log("note:", note)
	}
	if result.Clear != nil {
		t.Errorf("clearing %s: %v", run.Prefix(), result.Clear)
	}
	switch {
	case result.Listing != nil:
		t.Errorf("the last listing of %s failed, so what is left there is not known: %v", run.Prefix(), result.Listing)
	case len(result.Left) > 0:
		t.Errorf("left under %s: %q", run.Prefix(), result.Left)
	default:
		t.Logf("the last listing of %s is empty", run.Prefix())
	}
}
