//go:build cloud_gcp

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// heldAdapterRand permits a deterministic failure or pause of a wrap's
// randomness after startup. The keyring serializes calls to Read.
type heldAdapterRand struct {
	fail            atomic.Bool
	entered, resume chan struct{}
}

func (r *heldAdapterRand) Read(p []byte) (int, error) {
	if r.fail.Load() {
		return 0, io.ErrUnexpectedEOF
	}
	if r.entered != nil {
		close(r.entered)
		<-r.resume
	}
	if r.fail.Load() {
		return 0, io.ErrUnexpectedEOF
	}
	return rand.Read(p)
}

type heldAdapterFixture struct {
	keys   *sealedCustodyHeldKeyring
	mgr    *manager.Manager
	random *heldAdapterRand
	offset atomic.Int64
}

// Use the same real manager, memory store, accepted list and test verifiers
// as the custody route tests. No listener or gateway is started.
func newHeldAdapterFixture(t *testing.T) *heldAdapterFixture {
	t.Helper()
	f := &heldAdapterFixture{random: &heldAdapterRand{}}
	now := time.Now()
	digest := "sha256:" + strings.Repeat("a", 64)
	document, err := json.Marshal(map[string]any{
		"schema": "tr.custody-accepted/1", "plane": "gcp",
		"issued_at": now.Unix() - 60, "expires_at": now.Unix() + 14*24*3600,
		"image_digests": []string{digest},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.mgr, err = manager.New(manager.Options{
		Store: &inMemDropStore{},
		Mint: func(_ context.Context, audience string, binding [32]byte) ([]byte, error) {
			return []byte(fmt.Sprintf("tok.%s.%x", audience, binding[:4])), nil
		},
		SelfClaims: func([]byte) (string, string, string, error) { return digest, "us-central1-a", "vm-1", nil },
		Tokens:     staticCustodyTokenVerifier{digest: digest},
		Lists:      staticCustodyListVerifier{integrated: now.Add(-time.Minute)},
		FetchLists: func(context.Context) ([]manager.ListPair, error) {
			return []manager.ListPair{{Document: document, Bundle: []byte("signed-bundle")}}, nil
		},
		Now:  func() time.Time { return time.Now().Add(time.Duration(f.offset.Load())) },
		Rand: f.random, Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.keys = &sealedCustodyHeldKeyring{manager: f.mgr}
	return f
}

func (f *heldAdapterFixture) start(t *testing.T) custody.EpochRecord {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); f.mgr.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	synctest.Wait()
	if f.mgr.Keyring() == nil {
		t.Fatal("manager did not publish its keyring")
	}
	record, err := f.mgr.Keyring().Create()
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func requireHeldAdapterUnavailable(t *testing.T, keys batch.HeldKeyring, epoch format3.EpochID) {
	t.Helper()
	if keys.Has(epoch) {
		t.Error("unavailable epoch is held")
	}
	for _, size := range []int{0, format3.DEKSize} {
		out, err := keys.WrapDEK(epoch, make([]byte, size), []byte("aad"))
		if out != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Errorf("wrap size %d: %x, %v", size, out, err)
		}
	}
	for _, size := range []int{0, 60} {
		out, err := keys.UnwrapDEK(epoch, make([]byte, size), []byte("aad"))
		if out != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Errorf("unwrap size %d: %x, %v", size, out, err)
		}
	}
	if out, err := keys.MAC(epoch, []byte("message")); out != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
		t.Errorf("MAC: %x, %v", out, err)
	}
}

func TestHeldAdapterUnavailableAndLateKeyring(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		for _, keys := range []*sealedCustodyHeldKeyring{nil, {}, f.keys} {
			requireHeldAdapterUnavailable(t, keys, format3.EpochID{})
			if len(keys.Held()) != 0 {
				t.Error("epochs before keyring exists")
			}
		}
		record := f.start(t)
		epoch := format3.EpochID(record.EpochID)
		if !f.keys.Has(epoch) {
			t.Fatal("adapter kept the pre-start nil keyring")
		}
		other := epoch
		other[7] ^= 1
		f.random.fail.Store(true)
		requireHeldAdapterUnavailable(t, f.keys, other)
		// A previous successful Has is not permission for a later operation.
		f.offset.Store(int64(42 * 24 * time.Hour))
		requireHeldAdapterUnavailable(t, f.keys, epoch)
		if len(f.keys.Held()) != 0 {
			t.Error("expired epochs returned before sweep")
		}
		f.mgr.Keyring().Sweep()
		requireHeldAdapterUnavailable(t, f.keys, epoch)
	})
}

func TestHeldAdapterBytesEpochsAndOwnership(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		record := f.start(t)
		epoch := format3.EpochID(record.EpochID)
		ring := f.mgr.Keyring()
		dek, aad, message := bytes.Repeat([]byte{37}, 32), []byte("additional data"), []byte("record")
		wrapped, err := f.keys.WrapDEK(epoch, dek, aad)
		if err != nil || len(wrapped) != 60 {
			t.Fatalf("wrap: %x, %v", wrapped, err)
		}
		opened, err := ring.UnwrapDEK(record.EpochID, wrapped, aad)
		if err != nil || !bytes.Equal(opened, dek) {
			t.Fatalf("direct unwrap: %x, %v", opened, err)
		}
		clear(opened)
		opened, err = f.keys.UnwrapDEK(epoch, wrapped, aad)
		if err != nil || !bytes.Equal(opened, dek) {
			t.Fatalf("adapter unwrap: %x, %v", opened, err)
		}
		clear(opened)
		mac, err := f.keys.MAC(epoch, message)
		wantMAC, directErr := ring.MAC(record.EpochID, message)
		if err != nil || directErr != nil || len(mac) != 32 || !bytes.Equal(mac, wantMAC) {
			t.Fatalf("MAC: %x, %v, %v", mac, err, directErr)
		}
		clear(mac)
		mac, err = f.keys.MAC(epoch, message)
		if err != nil || !bytes.Equal(mac, wantMAC) {
			t.Fatal("clearing MAC changed later MAC")
		}
		if !bytes.Equal(dek, bytes.Repeat([]byte{37}, 32)) || string(aad) != "additional data" || string(message) != "record" {
			t.Fatal("input changed")
		}
		copyWrapped := bytes.Clone(wrapped)
		_, _ = f.keys.UnwrapDEK(epoch, wrapped, aad)
		if !bytes.Equal(copyWrapped, wrapped) {
			t.Fatal("unwrap changed wrapped input")
		}
		clear(dek)
		clear(aad)
		clear(message)
		clear(wrapped)
		opened, err = f.keys.UnwrapDEK(epoch, copyWrapped, []byte("additional data"))
		if err != nil || !bytes.Equal(opened, bytes.Repeat([]byte{37}, 32)) {
			t.Fatal("operation kept caller bytes")
		}

		// Compare every exported epoch field, both pending and advertised.
		for _, advance := range []time.Duration{0, 31 * time.Minute} {
			f.offset.Store(int64(advance))
			public := ring.Public()
			held := f.keys.Held()
			if len(held) != len(public) || len(held) != 1 {
				t.Fatal("held epochs differ")
			}
			p := public[0]
			want := batch.HeldEpoch{ID: format3.EpochID(p.Record.EpochID), CreatedAt: p.Record.CreatedAt, SealNotAfter: p.Record.SealNotAfter, OpenNotAfter: p.Record.OpenNotAfter, Advertised: p.Advertised, Preferred: p.Preferred}
			if held[0] != want {
				t.Fatalf("held: %+v, want %+v", held[0], want)
			}
			if held[0].Advertised != (advance != 0) {
				t.Fatal("fixture did not cover both advertisement states")
			}
			held[0] = batch.HeldEpoch{}
			if f.keys.Held()[0] != want {
				t.Fatal("returned epochs share memory")
			}
		}
		// No truncation, reordering or text conversion of any epoch byte.
		for i := range epoch {
			other := epoch
			other[i] ^= 1
			requireHeldAdapterUnavailable(t, f.keys, other)
		}
	})
}

func TestHeldAdapterErrorKinds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		record := f.start(t)
		epoch := format3.EpochID(record.EpochID)
		dek, aad := make([]byte, 32), []byte("aad")
		wrapped, err := f.keys.WrapDEK(epoch, dek, aad)
		if err != nil {
			t.Fatal(err)
		}
		second, err := f.mgr.Keyring().Create()
		if err != nil {
			t.Fatal(err)
		}
		damaged := bytes.Clone(wrapped)
		damaged[20] ^= 1
		for name, act := range map[string]func() ([]byte, error){
			"short wrap":           func() ([]byte, error) { return f.keys.WrapDEK(epoch, nil, aad) },
			"short unwrap":         func() ([]byte, error) { return f.keys.UnwrapDEK(epoch, nil, aad) },
			"changed wrap":         func() ([]byte, error) { return f.keys.UnwrapDEK(epoch, damaged, aad) },
			"different aad":        func() ([]byte, error) { return f.keys.UnwrapDEK(epoch, wrapped, []byte("other")) },
			"different held epoch": func() ([]byte, error) { return f.keys.UnwrapDEK(format3.EpochID(second.EpochID), wrapped, aad) },
		} {
			out, err := act()
			if out != nil || err == nil || errors.Is(err, batch.ErrHeldEpochNotHeld) {
				t.Errorf("%s: %x, %v", name, out, err)
			}
		}
		f.random.fail.Store(true)
		if out, err := f.keys.WrapDEK(epoch, dek, aad); out != nil || !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Fatalf("randomness error: %x, %v", out, err)
		}
		// MAC has no fallible randomness operation. Ordinary errors of a key
		// operation are preserved by the common translator, including wrapped ones.
		ordinary := fmt.Errorf("operation: %w", io.ErrUnexpectedEOF)
		if sealedCustodyHeldError(ordinary) != ordinary || sealedCustodyHeldError(nil) != nil {
			t.Fatal("ordinary error changed")
		}
		if !errors.Is(sealedCustodyHeldError(fmt.Errorf("operation: %w", custody.ErrEpochNotHeld)), batch.ErrHeldEpochNotHeld) {
			t.Fatal("wrapped unavailability not translated")
		}
		if _, err := f.keys.MAC(epoch, aad); err != nil {
			t.Fatal(err)
		}
	})
}

func TestHeldAdapterExpiryDuringWrapAndMemoryReads(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("randomness_failure_%v", fail), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newHeldAdapterFixture(t)
				record := f.start(t)
				epoch := format3.EpochID(record.EpochID)
				f.random.entered, f.random.resume = make(chan struct{}), make(chan struct{})
				done := make(chan error, 1)
				go func() { _, err := f.keys.WrapDEK(epoch, make([]byte, 32), nil); done <- err }()
				<-f.random.entered
				// Wrap is paused outside the keyring lock. Reads must finish
				// without its randomness or any work from the manager.
				if !f.keys.Has(epoch) || len(f.keys.Held()) != 1 {
					t.Fatal("memory read while wrapping")
				}
				f.offset.Store(int64(42 * 24 * time.Hour))
				f.random.fail.Store(fail)
				close(f.random.resume)
				err := <-done
				if fail {
					// An ordinary failure stays one even if a later Has would
					// say no. The operation's own answer is what counts.
					if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, batch.ErrHeldEpochNotHeld) {
						t.Fatalf("operation error changed after expiry: %v", err)
					}
				} else if !errors.Is(err, batch.ErrHeldEpochNotHeld) {
					t.Fatalf("expiry during wrap: %v", err)
				}
			})
		})
	}
}

func TestHeldAdapterConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		record := f.start(t)
		epoch := format3.EpochID(record.EpochID)
		var wg sync.WaitGroup
		for n := 0; n < 64; n++ {
			wg.Go(func() {
				for i := 0; i < 32; i++ {
					dek, aad := bytes.Repeat([]byte{byte(n)}, 32), []byte{byte(i)}
					if !f.keys.Has(epoch) || len(f.keys.Held()) != 1 {
						t.Error("held epoch missing")
						return
					}
					wrapped, err := f.keys.WrapDEK(epoch, dek, aad)
					if err != nil {
						t.Error(err)
						return
					}
					opened, err := f.keys.UnwrapDEK(epoch, wrapped, aad)
					if err != nil || !bytes.Equal(opened, dek) {
						t.Errorf("unwrap: %v", err)
						return
					}
					mac, err := f.keys.MAC(epoch, aad)
					if err != nil || len(mac) != 32 {
						t.Errorf("MAC: %v", err)
						return
					}
					clear(wrapped)
					clear(opened)
					clear(mac)
				}
			})
		}
		wg.Wait()
	})
}

// In GCP builds running custody constructs the adapter around the
// manager, before the manager is ready.
func TestSealedStorageConstructionGCP(t *testing.T) {
	for _, mode := range []string{"dark"} {
		mgr := &manager.Manager{}
		keys, ok := sealedStorageKeys(mode, mgr).(*sealedCustodyHeldKeyring)
		if !ok || keys.manager != mgr {
			t.Fatalf("mode %s did not retain the manager", mode)
		}
		if keys.keyring() != nil {
			t.Fatal("manager is not ready")
		}
	}
}

func TestHeldAdapterKeepsAdvertisementDecision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		record := f.start(t)
		ring := f.mgr.Keyring()
		f.offset.Store(int64(31 * time.Minute))
		want := batch.HeldEpoch{ID: format3.EpochID(record.EpochID), CreatedAt: record.CreatedAt, SealNotAfter: record.SealNotAfter, OpenNotAfter: record.OpenNotAfter}
		for range 100 {
			got := f.keys.Held()
			if len(got) != 1 || got[0] != want {
				t.Fatalf("pending inventory = %+v, want %+v", got, want)
			}
		}
		ring.SetDraining(true)
		if public := ring.Public(); len(public) != 1 || public[0].Advertised {
			t.Fatal("Held changed custody's latch")
		}
		ring.SetDraining(false)
		public := ring.Public()
		if len(public) != 1 || !public[0].Advertised || !public[0].Preferred {
			t.Fatal("custody did not advertise")
		}
		want.Advertised, want.Preferred = true, true
		for _, at := range []int64{record.SealNotAfter - 1, record.SealNotAfter, record.SealNotAfter + 1, record.OpenNotAfter - 1, record.OpenNotAfter, record.OpenNotAfter + 1} {
			f.offset.Store(int64(time.Duration(at-time.Now().Unix()) * time.Second))
			got := f.keys.Held()
			if at >= record.OpenNotAfter {
				if len(got) != 0 || f.keys.Has(want.ID) {
					t.Fatal("expired inventory")
				}
				continue
			}
			want.Advertised = at < record.SealNotAfter
			want.Preferred = at < record.SealNotAfter
			if len(got) != 1 || got[0] != want {
				t.Fatalf("time %d: inventory = %+v, want %+v", at, got, want)
			}
			public = ring.Public()
			if len(public) != 1 || public[0].Advertised != want.Advertised || public[0].Preferred != want.Preferred {
				t.Fatal("advertised or preferred differs from Public")
			}
		}
	})
}

// A failed custody start hands the batch service a nil manager. A held
// build must still configure the storage switch and refuse new jobs.
func TestSealedStorageStartupNoManager(t *testing.T) {
	service, err := batch.New(batch.Options{
		Store: idleBatchStore{}, Protector: idleBatchProtector{}, Keys: idleBatchKeys{}, Executor: idleBatchExecutor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = configureSealedStorage(t.Context(), service, nil)
	if (err != nil) != (sealedStorageMode == batch.StorageModeHeld) {
		t.Fatalf("storage %s without a manager: %v", sealedStorageMode, err)
	}
}
