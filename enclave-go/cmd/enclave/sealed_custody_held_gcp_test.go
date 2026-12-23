//go:build cloud_gcp

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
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

// heldAdapterLasting is the end of the batch permission of an act that holds
// through every test: its custody end lies after every clock of the tests,
// and its running clock stands still before its end. A test of the end
// itself makes its own.
var heldAdapterLasting = batch.HeldUntil{
	Clocks: batch.HeldClocks{
		Running: func() time.Duration { return 0 },
		Custody: func() time.Time { return time.Unix(0, 0) },
	},
	Custody: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
	Running: 1,
}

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
		out, err := keys.WrapDEK(epoch, heldAdapterLasting, make([]byte, size), []byte("aad"))
		if out != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Errorf("wrap size %d: %x, %v", size, out, err)
		}
	}
	for _, size := range []int{0, 60} {
		out, err := keys.UnwrapDEK(epoch, heldAdapterLasting, make([]byte, size), []byte("aad"))
		if out != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Errorf("unwrap size %d: %x, %v", size, out, err)
		}
	}
	if out, err := keys.MAC(epoch, heldAdapterLasting, []byte("message")); out != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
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
		wrapped, err := f.keys.WrapDEK(epoch, heldAdapterLasting, dek, aad)
		if err != nil || len(wrapped) != 60 {
			t.Fatalf("wrap: %x, %v", wrapped, err)
		}
		opened, err := ring.UnwrapDEK(record.EpochID, sealedCustodyPermit(heldAdapterLasting), wrapped, aad)
		if err != nil || !bytes.Equal(opened, dek) {
			t.Fatalf("direct unwrap: %x, %v", opened, err)
		}
		clear(opened)
		opened, err = f.keys.UnwrapDEK(epoch, heldAdapterLasting, wrapped, aad)
		if err != nil || !bytes.Equal(opened, dek) {
			t.Fatalf("adapter unwrap: %x, %v", opened, err)
		}
		clear(opened)
		mac, err := f.keys.MAC(epoch, heldAdapterLasting, message)
		wantMAC, directErr := ring.MAC(record.EpochID, sealedCustodyPermit(heldAdapterLasting), message)
		if err != nil || directErr != nil || len(mac) != 32 || !bytes.Equal(mac, wantMAC) {
			t.Fatalf("MAC: %x, %v, %v", mac, err, directErr)
		}
		clear(mac)
		mac, err = f.keys.MAC(epoch, heldAdapterLasting, message)
		if err != nil || !bytes.Equal(mac, wantMAC) {
			t.Fatal("clearing MAC changed later MAC")
		}
		if !bytes.Equal(dek, bytes.Repeat([]byte{37}, 32)) || string(aad) != "additional data" || string(message) != "record" {
			t.Fatal("input changed")
		}
		copyWrapped := bytes.Clone(wrapped)
		_, _ = f.keys.UnwrapDEK(epoch, heldAdapterLasting, wrapped, aad)
		if !bytes.Equal(copyWrapped, wrapped) {
			t.Fatal("unwrap changed wrapped input")
		}
		clear(dek)
		clear(aad)
		clear(message)
		clear(wrapped)
		opened, err = f.keys.UnwrapDEK(epoch, heldAdapterLasting, copyWrapped, []byte("additional data"))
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
		wrapped, err := f.keys.WrapDEK(epoch, heldAdapterLasting, dek, aad)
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
			"short wrap":    func() ([]byte, error) { return f.keys.WrapDEK(epoch, heldAdapterLasting, nil, aad) },
			"short unwrap":  func() ([]byte, error) { return f.keys.UnwrapDEK(epoch, heldAdapterLasting, nil, aad) },
			"changed wrap":  func() ([]byte, error) { return f.keys.UnwrapDEK(epoch, heldAdapterLasting, damaged, aad) },
			"different aad": func() ([]byte, error) { return f.keys.UnwrapDEK(epoch, heldAdapterLasting, wrapped, []byte("other")) },
			"different held epoch": func() ([]byte, error) {
				return f.keys.UnwrapDEK(format3.EpochID(second.EpochID), heldAdapterLasting, wrapped, aad)
			},
		} {
			out, err := act()
			if out != nil || err == nil || errors.Is(err, batch.ErrHeldEpochNotHeld) {
				t.Errorf("%s: %x, %v", name, out, err)
			}
		}
		f.random.fail.Store(true)
		if out, err := f.keys.WrapDEK(epoch, heldAdapterLasting, dek, aad); out != nil || !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, batch.ErrHeldEpochNotHeld) {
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
		if _, err := f.keys.MAC(epoch, heldAdapterLasting, aad); err != nil {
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
				go func() { _, err := f.keys.WrapDEK(epoch, heldAdapterLasting, make([]byte, 32), nil); done <- err }()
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
					wrapped, err := f.keys.WrapDEK(epoch, heldAdapterLasting, dek, aad)
					if err != nil {
						t.Error(err)
						return
					}
					opened, err := f.keys.UnwrapDEK(epoch, heldAdapterLasting, wrapped, aad)
					if err != nil || !bytes.Equal(opened, dek) {
						t.Errorf("unwrap: %v", err)
						return
					}
					mac, err := f.keys.MAC(epoch, heldAdapterLasting, aad)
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

func sealToTestKey(t *testing.T, kem hpke.KEM, publicKey, info, aad, plaintext []byte) (enc, ciphertext []byte) {
	t.Helper()
	key, err := kem.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	ciphertext, err = sender.Seal(aad, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return enc, ciphertext
}

func TestSealedAdapterUnavailableAndRoundTrip(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		for _, keys := range []*sealedCustodyHeldKeyring{nil, {}, f.keys} {
			var sealed batch.SealedKeyring = keys
			if got, ok := sealed.EpochOfKey(custody.SuiteX25519, "00112233445566778899aabbccddeeff"); ok || got != (batch.HeldEpoch{}) {
				t.Errorf("unavailable EpochOfKey = %+v, %v", got, ok)
			}
			if open, err := sealed.OpenCreate(format3.EpochID{}, heldAdapterLasting, "00112233445566778899aabbccddeeff", nil, nil); open != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
				t.Errorf("unavailable OpenCreate = %v, %v; want nil, ErrHeldEpochNotHeld", open != nil, err)
			}
			if key, err := sealed.ResultSigningPublicKey(format3.EpochID{}, heldAdapterLasting); key != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
				t.Errorf("unavailable ResultSigningPublicKey = %v, want ErrHeldEpochNotHeld", err)
			}
			if sig, err := sealed.Sign(format3.EpochID{}, heldAdapterLasting, []byte("message")); sig != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
				t.Errorf("unavailable Sign = %x, %v; want nil, ErrHeldEpochNotHeld", sig, err)
			}
			if key, err := sealed.ResultSigningKey(format3.EpochID{}); key != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
				t.Errorf("unavailable ResultSigningKey = %x, %v; want nil, ErrHeldEpochNotHeld", key, err)
			}
		}

		record := f.start(t)
		epoch := format3.EpochID(record.EpochID)
		ring := f.mgr.Keyring()
		pub := ring.Public()[0]
		key := pub.Keys[0]

		wantEpoch := batch.HeldEpoch{
			ID:           epoch,
			CreatedAt:    record.CreatedAt,
			SealNotAfter: record.SealNotAfter,
			OpenNotAfter: record.OpenNotAfter,
		}
		if got, ok := f.keys.EpochOfKey(key.Suite, key.KeyID); !ok || got != wantEpoch {
			t.Fatalf("EpochOfKey = %+v, %v; want %+v, true", got, ok, wantEpoch)
		}
		if _, ok := f.keys.EpochOfKey(custody.SuiteXWing, key.KeyID); ok {
			t.Fatal("EpochOfKey matched key id under wrong suite")
		}

		header := []byte("header")
		aad := []byte("0")
		plain := []byte("sealed request")
		enc, ciphertext := sealToTestKey(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, header, aad, plain)

		open, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, enc, header)
		if err != nil {
			t.Fatalf("OpenCreate: %v", err)
		}
		gotPlain, err := open(heldAdapterLasting, aad, ciphertext)
		if err != nil || !bytes.Equal(gotPlain, plain) {
			t.Fatalf("open = %q, %v; want %q", gotPlain, err, plain)
		}

		// Another key id answers ErrSealedKeyUnknown.
		if _, err := f.keys.OpenCreate(epoch, heldAdapterLasting, "00000000000000000000000000000000", enc, header); !errors.Is(err, batch.ErrSealedKeyUnknown) {
			t.Fatalf("unknown key id: err = %v, want ErrSealedKeyUnknown", err)
		}

		// A key id belonging to another held epoch answers ErrSealedKeyUnknown.
		second, err := ring.Create()
		if err != nil {
			t.Fatal(err)
		}
		var secondKey custody.PublicKeyInfo
		for _, candidate := range ring.Public() {
			if candidate.Record.EpochID == second.EpochID {
				secondKey = candidate.Keys[0]
				break
			}
		}
		secondEnc, _ := sealToTestKey(t, hpke.DHKEM(ecdh.X25519()), secondKey.PublicKey, header, aad, plain)
		if _, err := f.keys.OpenCreate(epoch, heldAdapterLasting, secondKey.KeyID, secondEnc, header); !errors.Is(err, batch.ErrSealedKeyUnknown) {
			t.Fatalf("other epoch key id: err = %v, want ErrSealedKeyUnknown", err)
		}

		// A changed encapsulation answers ErrSealedEncapsulation.
		if _, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, enc[:len(enc)-1], header); !errors.Is(err, batch.ErrSealedEncapsulation) {
			t.Fatalf("short enc: err = %v, want ErrSealedEncapsulation", err)
		}

		// A changed ciphertext returns an error that is none of the four named errors.
		openBad, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, enc, header)
		if err != nil {
			t.Fatal(err)
		}
		badCiphertext := bytes.Clone(ciphertext)
		badCiphertext[len(badCiphertext)-1] ^= 1
		if _, err := openBad(heldAdapterLasting, aad, badCiphertext); err == nil ||
			errors.Is(err, batch.ErrHeldEpochNotHeld) ||
			errors.Is(err, batch.ErrSealedKeyUnknown) ||
			errors.Is(err, batch.ErrSealedWindowClosed) ||
			errors.Is(err, batch.ErrSealedEncapsulation) {
			t.Fatalf("changed ciphertext: err = %v, want unnamed open error", err)
		}

		// Both epochs are held. The result key must be a copy for the
		// requested epoch even after a new one arrives.
		for _, candidate := range ring.Public() {
			id := format3.EpochID(candidate.Record.EpochID)
			public, err := f.keys.ResultSigningPublicKey(id, heldAdapterLasting)
			if err != nil || !bytes.Equal(public, candidate.ResultSigningKey) {
				t.Fatalf("wrong verification key for held epoch, err = %v", err)
			}
			clear(public)
			public, err = f.keys.ResultSigningPublicKey(id, heldAdapterLasting)
			if err != nil || !bytes.Equal(public, candidate.ResultSigningKey) {
				t.Fatal("caller changed the held public key")
			}
		}

		// A signature verifies under the epoch's ResultSigningKey.
		msg := []byte("receipt message")
		sig, err := f.keys.Sign(epoch, heldAdapterLasting, msg)
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub.ResultSigningKey, msg, sig) {
			t.Fatalf("Sign = len %d, err = %v", len(sig), err)
		}
		// The adapter answers the same key, which the run checks a stored
		// answer's signature under.
		if got, err := f.keys.ResultSigningKey(epoch); err != nil || !bytes.Equal(got, pub.ResultSigningKey) {
			t.Fatalf("ResultSigningKey = %x, %v; want %x", got, err, pub.ResultSigningKey)
		}
		if _, err := f.keys.ResultSigningKey(format3.EpochID{}); !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Fatalf("ResultSigningKey of an epoch not held = %v, want ErrHeldEpochNotHeld", err)
		}
	})
}

func TestSealedAdapterWindowAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		record := f.start(t)
		epoch := format3.EpochID(record.EpochID)
		key := f.mgr.Keyring().Public()[0].Keys[0]

		header := []byte("header")
		aad := []byte("0")
		plain := []byte("sealed request")
		enc, ciphertext := sealToTestKey(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, header, aad, plain)
		encLate, ciphertextLate := sealToTestKey(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, header, aad, plain)

		setTime := func(at int64) {
			f.offset.Store(int64(time.Duration(at-time.Now().Unix()) * time.Second))
		}

		// At SealNotAfter + 119, OpenCreate succeeds.
		setTime(record.SealNotAfter + 119)
		open, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, enc, header)
		if err != nil {
			t.Fatalf("at SealNotAfter+119: OpenCreate = %v", err)
		}
		if got, err := open(heldAdapterLasting, aad, ciphertext); err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("at SealNotAfter+119: open = %q, %v", got, err)
		}
		lateOpen, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, encLate, header)
		if err != nil {
			t.Fatal(err)
		}

		// At SealNotAfter + 120, OpenCreate answers ErrSealedWindowClosed while
		// EpochOfKey still finds the epoch.
		setTime(record.SealNotAfter + 120)
		if _, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, enc, header); !errors.Is(err, batch.ErrSealedWindowClosed) {
			t.Fatalf("at SealNotAfter+120: OpenCreate = %v, want ErrSealedWindowClosed", err)
		}
		if got, ok := f.keys.EpochOfKey(key.Suite, key.KeyID); !ok || got.ID != epoch {
			t.Fatalf("at SealNotAfter+120: EpochOfKey = %+v, %v; want %s, true", got, ok, epoch)
		}

		// At OpenNotAfter, the returned function and Sign answer ErrHeldEpochNotHeld,
		// and EpochOfKey finds nothing.
		setTime(record.OpenNotAfter)
		if _, err := lateOpen(heldAdapterLasting, aad, ciphertextLate); !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Fatalf("at OpenNotAfter: open = %v, want ErrHeldEpochNotHeld", err)
		}
		if key, err := f.keys.ResultSigningPublicKey(epoch, heldAdapterLasting); key != nil || !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Fatalf("at OpenNotAfter: ResultSigningPublicKey = %v, want ErrHeldEpochNotHeld", err)
		}
		if _, err := f.keys.Sign(epoch, heldAdapterLasting, []byte("msg")); !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Fatalf("at OpenNotAfter: Sign = %v, want ErrHeldEpochNotHeld", err)
		}
		if _, err := f.keys.ResultSigningKey(epoch); !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Fatalf("at OpenNotAfter: ResultSigningKey = %v, want ErrHeldEpochNotHeld", err)
		}
		if _, err := f.keys.OpenCreate(epoch, heldAdapterLasting, key.KeyID, enc, header); !errors.Is(err, batch.ErrHeldEpochNotHeld) {
			t.Fatalf("at OpenNotAfter: OpenCreate = %v, want ErrHeldEpochNotHeld", err)
		}
		if _, ok := f.keys.EpochOfKey(key.Suite, key.KeyID); ok {
			t.Fatal("at OpenNotAfter: EpochOfKey still found expired epoch")
		}
	})
}

func TestSealedAdapterKeepsAdvertisementDecision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newHeldAdapterFixture(t)
		record := f.start(t)
		ring := f.mgr.Keyring()
		f.offset.Store(int64(31 * time.Minute))

		for range 100 {
			if _, ok := f.keys.EpochOfKey(custody.SuiteX25519, "00000000000000000000000000000000"); ok {
				t.Fatal("unknown key id found")
			}
		}
		ring.SetDraining(true)
		public := ring.Public()
		if len(public) != 1 || public[0].Advertised {
			t.Fatal("EpochOfKey with unknown id changed custody's latch")
		}
		key := public[0].Keys[0]
		want := batch.HeldEpoch{
			ID:           format3.EpochID(record.EpochID),
			CreatedAt:    record.CreatedAt,
			SealNotAfter: record.SealNotAfter,
			OpenNotAfter: record.OpenNotAfter,
		}
		for range 100 {
			got, ok := f.keys.EpochOfKey(key.Suite, key.KeyID)
			if !ok || got != want {
				t.Fatalf("EpochOfKey = %+v, %v; want %+v, true", got, ok, want)
			}
		}
		if public := ring.Public(); len(public) != 1 || public[0].Advertised {
			t.Fatal("EpochOfKey with real id changed custody's latch")
		}
		ring.SetDraining(false)
		if public := ring.Public(); len(public) != 1 || !public[0].Advertised {
			t.Fatal("custody did not advertise after drain cleared")
		}
	})
}
