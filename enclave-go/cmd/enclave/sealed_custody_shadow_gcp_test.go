//go:build cloud_gcp

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// The batch service of these tests is configured and never started: nothing
// calls its store, protector, keys or executor.
type (
	idleBatchStore     struct{ batch.TimedStore }
	idleBatchProtector struct{ batch.Protector }
	idleBatchKeys      struct{ batch.KeyValidator }
	idleBatchExecutor  struct{ batch.Executor }
)

// countingRand counts reads of the manager's randomness. Making the boot's
// identity, as PinIdentity does when none is pinned yet, reads it.
type countingRand struct{ reads atomic.Int64 }

func (r *countingRand) Read(p []byte) (int, error) {
	r.reads.Add(1)
	return rand.Read(p)
}

// At the storage switch this tree ships, configuring the batch service's
// storage starts no reporting: the service keeps no facts, nothing more is
// drawn, no closure is set for main to wait for, and no goroutine is left
// behind. The manager has pinned its identity first, as custody start does,
// so a reporter started here would find a boot to report and go on.
func TestSealedShadowReportsStartNothingAtOff(t *testing.T) {
	if sealedStorageMode != "off" {
		t.Fatal("revisit this test when moving the storage switch")
	}
	synctest.Test(t, func(t *testing.T) {
		random := &countingRand{}
		digest := "sha256:" + strings.Repeat("a", 64)
		mgr, err := manager.New(manager.Options{
			Store: &inMemDropStore{},
			Mint: func(context.Context, string, [32]byte) ([]byte, error) {
				return nil, errors.New("no mint in this test")
			},
			SelfClaims: func([]byte) (string, string, string, error) { return digest, "us-central1-a", "vm-1", nil },
			Tokens:     staticCustodyTokenVerifier{digest: digest},
			Lists:      staticCustodyListVerifier{integrated: time.Now()},
			FetchLists: func(context.Context) ([]manager.ListPair, error) {
				return nil, errors.New("no lists in this test")
			},
			Now: time.Now, Rand: random, Logf: func(string, ...any) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		service, err := batch.New(batch.Options{
			Store: idleBatchStore{}, Protector: idleBatchProtector{}, Keys: idleBatchKeys{}, Executor: idleBatchExecutor{},
		})
		if err != nil {
			t.Fatal(err)
		}
		withShadowClosing(t, nil)
		if _, pinned := mgr.PinIdentity(); !pinned {
			t.Fatal("the manager pinned no identity")
		}
		reads := random.reads.Load()
		ctx, exit := context.WithCancel(context.Background())
		defer exit()
		if err := configureSealedStorage(ctx, service, mgr); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if service.ShadowFacts() != nil {
			t.Error("the service keeps facts at off")
		}
		if sealedShadowClose != nil {
			t.Error("reporting started at off")
		}
		if got := random.reads.Load(); got != reads {
			t.Errorf("%d reads of the manager's randomness at off", got-reads)
		}
		exit()
		if waited := awaitedFor(); waited != 0 {
			t.Errorf("main waited %s at off", waited)
		}
		synctest.Wait()
	})
}
