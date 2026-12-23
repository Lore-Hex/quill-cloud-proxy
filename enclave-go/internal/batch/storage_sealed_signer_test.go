package batch

import (
	"errors"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// A configuration that hands over the sealed create's keys without the
// signer is refused whatever the storage mode, and sets up no held storage:
// the create would have keys and nothing to sign its answers with. The
// signer alone is taken, and the service then has no key of the create.
func TestHeldStorageTakesTheSignerApartFromTheCreate(t *testing.T) {
	t.Run("the create's keys without the signer", func(t *testing.T) {
		for _, c := range []struct {
			name string
			mode string
			keys bool
		}{
			{"off", StorageModeOff, true},
			{"held", StorageModeHeld, true},
			{"without the held keys", StorageModeOff, false},
		} {
			t.Run(c.name, func(t *testing.T) {
				service := &Service{store: newFakeTimedStore()}
				runtime := HeldRuntime{Mode: c.mode, Sealed: &unusedSealedKeyring{t: t}, Clocks: newFakeClocks().clocks()}
				if c.keys {
					runtime.Keys = &unusedHeldKeyring{t: t}
				}
				if err := service.ConfigureHeldStorage(runtime); err == nil {
					t.Fatal("the configuration was taken")
				}
				if service.storage != nil || service.heldKeyring != nil {
					t.Fatal("held storage was set up")
				}
				if service.createHeld != (c.mode == StorageModeHeld) {
					t.Fatalf("createHeld is %v in mode %q", service.createHeld, c.mode)
				}
			})
		}
	})
	t.Run("the signer alone", func(t *testing.T) {
		service := &Service{store: newFakeTimedStore()}
		signer := &unusedSealedKeyring{t: t}
		if err := service.ConfigureHeldStorage(HeldRuntime{Keys: &unusedHeldKeyring{t: t}, Signer: signer, Clocks: newFakeClocks().clocks()}); err != nil {
			t.Fatal(err)
		}
		if service.storage == nil || service.storage.signer == nil || service.storage.signer.signer != signer {
			t.Fatal("the service did not keep the signer")
		}
		if service.storage.sealed != nil {
			t.Fatal("the service has keys of the create")
		}
	})
}

// A permitted signer without a signer refuses every signature as the
// permission refuses one, and never panics: also when the permission allows
// the epoch. A signer without the permission table is never asked.
func TestPermittedSealedSignerWithoutASigner(t *testing.T) {
	for _, signer := range []*permittedSealedSigner{nil, {}} {
		if _, err := signer.forEpoch(heldTestEpoch)([]byte("message")); !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("the signature without a signer: %v", err)
		}
	}

	f := newMarksFixture(heldTestEpoch)
	f.marks.writeAll(t.Context())
	keys := &permittedKeys{keyring: f.keyring, permissions: f.permissions}
	if !keys.MayUse(heldTestEpoch) {
		t.Fatal("the permission does not allow the epoch")
	}
	if _, err := (&permittedSealedSigner{keys: keys}).forEpoch(heldTestEpoch)([]byte("message")); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("the signature with the permission and without a signer: %v", err)
	}
	signer := newFakeSealedKeyring(t, f.clocks.clocks().Custody().Unix())
	if _, err := (&permittedSealedSigner{signer: signer}).forEpoch(heldTestEpoch)([]byte("message")); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("the signature without the permission table: %v", err)
	}
	if _, _, _, signatures := signer.counts(); signatures != 0 {
		t.Fatalf("the signer was asked %d times", signatures)
	}
}

// A worker of an image whose create is off has the signer and none of the
// create's keys. It runs a sealed managed job and finishes it, and the
// summary and every answer carry the epoch's signature, which the client's
// checks accept.
func TestSealedWorkerSignsWithoutTheCreatesKeys(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	worker := f.newWorkerConfigured(t, "batch_worker_sealed_2", func(runtime *HeldRuntime) { runtime.Sealed = nil })
	if worker.storage.sealed != nil || worker.storage.signer == nil {
		t.Fatal("the worker is not configured as an image with the create off")
	}
	before := f.signatures()
	if err := f.work(t, worker); err != nil {
		t.Fatalf("the worker: %v", err)
	}
	now := f.now()
	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: now, endedAt: now,
	})
	// The worker signed the two answers and the summary itself.
	if signed := f.signatures() - before; signed < 3 {
		t.Fatalf("the worker made %d signatures", signed)
	}
	if lines := f.linesWith("batch.sealed_run_failed "); len(lines) != 0 {
		t.Fatalf("the run failed: %q", lines)
	}
}
