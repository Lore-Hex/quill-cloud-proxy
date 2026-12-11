//go:build storeacceptance

package main

import (
	"context"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
)

// The store's acceptance test against the real batch bucket (rollout plan,
// stage 2a: once, before storage leaves `off`). It is compiled only with the
// build tag storeacceptance, which no image and no ordinary test run sets,
// and it writes only with an access token it is handed in a file:
// .github/workflows/store-acceptance-gcp.yml does both, with the deploy's
// identity. The bucket is the one the gateway is built with
// (productionBatchConfig) and the store is the gateway's own adapter, made
// the way main makes it; only the source of the token differs. The checks
// are internal/batch's (store_acceptance.go). There they are also run, under
// the same tag and without any network, against the fake store and through
// this adapter against an in-process stand-in for Cloud Storage, each also
// with stores that break the promises one by one.

var storeAcceptanceAccessFile = flag.String("store-acceptance-access-file", "",
	"a file holding the access token the store's acceptance test uses; without it the test does not run")

const (
	// storeAcceptanceChecksFor bounds the five checks together, and
	// storeAcceptanceClearFor what is done after them: removing everything
	// under the run's prefix and the last listing. Both end well before the
	// limit of the test binary, so Clear runs whatever the checks did.
	storeAcceptanceChecksFor = 8 * time.Minute
	storeAcceptanceClearFor  = 3 * time.Minute
)

// storeAcceptanceToken is the access token the workflow obtained for this
// run. It is used as it is: the run is over in minutes, long before it ends.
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
	raw, err := os.ReadFile(path) // #nosec G304 -- the file the workflow names on the command line
	if err != nil {
		t.Fatalf("the access file: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		t.Fatal("the access file does not hold one token")
	}

	store := batchapi.NewGCSStoreWithTokenSource(config.Bucket, storeAcceptanceToken(token))
	run := batchapi.NewStoreAcceptance(store, batchapi.RealStoreAcceptanceClock())
	t.Logf("bucket %s, the run's prefix %s", config.Bucket, run.Prefix())

	// Registered before anything is written, so that it runs however the
	// checks end.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), storeAcceptanceClearFor)
		defer cancel()
		if err := run.Clear(ctx); err != nil {
			t.Errorf("clearing %s: %v", run.Prefix(), err)
		}
		left, err := run.Remaining(ctx)
		switch {
		case err != nil:
			t.Errorf("the last listing of %s failed, so what is left there is not known: %v", run.Prefix(), err)
		case len(left) > 0:
			t.Errorf("left under %s: %q", run.Prefix(), left)
		default:
			t.Logf("the last listing of %s is empty", run.Prefix())
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), storeAcceptanceChecksFor)
	defer cancel()
	for _, check := range run.Checks() {
		t.Run(check.Name, func(t *testing.T) {
			if err := check.Run(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
