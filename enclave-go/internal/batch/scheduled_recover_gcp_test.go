//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func newTestScheduledRecoverArgs(job *heldJob) (loadrun.Classifier, loadrun.JobIdentity, loadrun.Run, []byte, int64) {
	var classifier loadrun.Classifier
	identity := loadrun.JobIdentity{
		OwnerHash: job.owner,
		BatchID:   job.batchID,
		Kind:      "managed",
		OrderID:   "",
		Endpoint:  job.manifest.Endpoint,
		Model:     job.manifest.Model,
		Quantity:  int(job.manifest.Count),
	}
	run := loadrun.Run{
		WorkspaceID:  "ws-synthetic",
		OwnerHash:    job.owner,
		Name:         "run-synthetic",
		Generation:   1,
		WorkDeadline: job.endBound,
	}
	original := []byte("{\"synthetic\":true,\"secret\":\"synthetic-original-input\"}\n")
	expiresAt := run.WorkDeadline - 60
	return classifier, identity, run, original, expiresAt
}

func assertZeroRecovered(t *testing.T, cls loadrun.Classification, pin loadrun.JobPin) {
	t.Helper()
	var zeroClass loadrun.Classification
	var zeroDigest [sha256.Size]byte
	if cls != zeroClass {
		t.Fatal("expected zero classification")
	}
	if pin.Format != 0 || pin.Digest != zeroDigest {
		t.Fatalf("expected zero pin, got format=%v", pin.Format)
	}
}

func TestScheduledRecoverValidationRefusals(t *testing.T) {
	job, _, _, _, protector, protected := newTestScheduledFixture(t)
	classifier, identity, run, original, expiresAt := newTestScheduledRecoverArgs(job)

	t.Run("nil inputs and missing sendcheck", func(t *testing.T) {
		ctx := testScheduledContext(t)
		noSendcheckCtx := t.Context()
		var absent context.Context

		cases := []struct {
			name string
			run  func(store *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error)
		}{
			{"nil ctx", func(s *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error) {
				return recoverScheduledRecord(absent, s, protector, job, 1, classifier, identity, run, orig, expiresAt, testScheduledCurrentOK)
			}},
			{"nil store", func(_ *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error) {
				return recoverScheduledRecord(ctx, nil, protector, job, 1, classifier, identity, run, orig, expiresAt, testScheduledCurrentOK)
			}},
			{"nil protector", func(s *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error) {
				return recoverScheduledRecord(ctx, s, nil, job, 1, classifier, identity, run, orig, expiresAt, testScheduledCurrentOK)
			}},
			{"nil protector keys", func(s *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error) {
				return recoverScheduledRecord(ctx, s, &heldProtector{}, job, 1, classifier, identity, run, orig, expiresAt, testScheduledCurrentOK)
			}},
			{"nil job", func(s *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error) {
				return recoverScheduledRecord(ctx, s, protector, nil, 1, classifier, identity, run, orig, expiresAt, testScheduledCurrentOK)
			}},
			{"nil current", func(s *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error) {
				return recoverScheduledRecord(ctx, s, protector, job, 1, classifier, identity, run, orig, expiresAt, nil)
			}},
			{"missing sendcheck", func(s *recordingScheduledStore, orig []byte) (loadrun.Classification, loadrun.JobPin, error) {
				return recoverScheduledRecord(noSendcheckCtx, s, protector, job, 1, classifier, identity, run, orig, expiresAt, testScheduledCurrentOK)
			}},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				store := newRecordingScheduledStore()
				store.storeDirect(scheduledRecordName(job.batchID), protected, 1)
				orig := bytes.Clone(original)
				cls, pin, err := tc.run(store, orig)
				if !errors.Is(err, errScheduledRecordInvalid) {
					t.Fatalf("err = %v, want errScheduledRecordInvalid", err)
				}
				assertZeroRecovered(t, cls, pin)
				assertNoStoreCalls(t, store)
				if !bytes.Equal(orig, original) {
					t.Fatal("recover mutated caller original slice")
				}
			})
		}
	})

	t.Run("committed and original bounds", func(t *testing.T) {
		cases := []struct {
			name      string
			committed int64
			orig      []byte
		}{
			{"zero committed", 0, bytes.Clone(original)},
			{"negative committed", -3, bytes.Clone(original)},
			{"nil original", 1, nil},
			{"empty original", 1, []byte{}},
			{"oversized original", 1, make([]byte, maxScheduledPlaintextBytes+1)},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				store := newRecordingScheduledStore()
				store.storeDirect(scheduledRecordName(job.batchID), protected, 1)
				origBefore := bytes.Clone(tc.orig)
				cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, tc.committed, classifier, identity, run, tc.orig, expiresAt, testScheduledCurrentOK)
				if !errors.Is(err, errScheduledRecordInvalid) {
					t.Fatalf("err = %v, want errScheduledRecordInvalid", err)
				}
				assertZeroRecovered(t, cls, pin)
				assertNoStoreCalls(t, store)
				if !bytes.Equal(tc.orig, origBefore) {
					t.Fatal("recover mutated caller original slice")
				}
			})
		}
	})

	t.Run("malformed held job makes no store calls", func(t *testing.T) {
		badJobs := []struct {
			name   string
			mutate func(*heldJob, *loadrun.JobIdentity, *loadrun.Run)
		}{
			{"unsealed", func(j *heldJob, _ *loadrun.JobIdentity, _ *loadrun.Run) { j.sealed = false }},
			{"nil seal", func(j *heldJob, _ *loadrun.JobIdentity, _ *loadrun.Run) { j.seal = nil }},
			{"schema 1", func(j *heldJob, _ *loadrun.JobIdentity, _ *loadrun.Run) { j.schema = format3.RecordSchema }},
			{"non-managed kind", func(j *heldJob, _ *loadrun.JobIdentity, _ *loadrun.Run) { j.manifest.Kind = "pool" }},
			{"pool metadata", func(j *heldJob, _ *loadrun.JobIdentity, _ *loadrun.Run) { j.manifest.Pool = &format3.PoolTerms{} }},
			{"bad batch id", func(j *heldJob, id *loadrun.JobIdentity, _ *loadrun.Run) {
				j.batchID = "batch_short"
				j.manifest.BatchID = "batch_short"
				id.BatchID = "batch_short"
			}},
			{"zero owner", func(j *heldJob, id *loadrun.JobIdentity, r *loadrun.Run) {
				zero := strings.Repeat("0", 64)
				j.owner = zero
				j.manifest.Owner = zero
				id.OwnerHash = zero
				r.OwnerHash = zero
			}},
			{"zero manifest hash", func(j *heldJob, _ *loadrun.JobIdentity, _ *loadrun.Run) {
				j.manifestHash = [format3.HashSize]byte{}
			}},
			{"zero epoch", func(j *heldJob, _ *loadrun.JobIdentity, _ *loadrun.Run) {
				j.epoch = format3.EpochID{}
				j.manifest.Epoch = format3.EpochID{}
			}},
			{"wrong endpoint", func(j *heldJob, id *loadrun.JobIdentity, _ *loadrun.Run) {
				j.manifest.Endpoint = "/v1/responses"
				id.Endpoint = "/v1/responses"
			}},
			{"count zero", func(j *heldJob, id *loadrun.JobIdentity, _ *loadrun.Run) {
				j.manifest.Count = 0
				id.Quantity = 0
			}},
			{"count over 60", func(j *heldJob, id *loadrun.JobIdentity, _ *loadrun.Run) {
				j.manifest.Count = 61
				id.Quantity = 61
			}},
			{"empty job model", func(j *heldJob, id *loadrun.JobIdentity, _ *loadrun.Run) {
				j.manifest.Model = ""
				id.Model = ""
			}},
			{"whitespace job model", func(j *heldJob, id *loadrun.JobIdentity, _ *loadrun.Run) {
				j.manifest.Model = "   "
				id.Model = "   "
			}},
		}

		for _, tc := range badJobs {
			t.Run(tc.name, func(t *testing.T) {
				badJob := newTestScheduledJob()
				c, id, r, orig, exp := newTestScheduledRecoverArgs(badJob)
				tc.mutate(badJob, &id, &r)
				origBefore := bytes.Clone(orig)

				store := newRecordingScheduledStore()
				store.storeDirect(scheduledRecordName(job.batchID), protected, 1)
				cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, badJob, 1, c, id, r, orig, exp, testScheduledCurrentOK)
				if !errors.Is(err, errScheduledRecordInvalid) {
					t.Fatalf("err = %v, want errScheduledRecordInvalid", err)
				}
				assertZeroRecovered(t, cls, pin)
				assertNoStoreCalls(t, store)
				if !bytes.Equal(orig, origBefore) {
					t.Fatal("recover mutated caller original slice")
				}
			})
		}
	})

	t.Run("identity run and deadline mismatches make no store calls", func(t *testing.T) {
		otherOwner := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
		otherBatchID := "batch_fedcba9876543210fedcba9876543210"

		cases := []struct {
			name   string
			mutate func(*loadrun.JobIdentity, *loadrun.Run, *int64)
		}{
			{"identity owner mismatch", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.OwnerHash = otherOwner }},
			{"identity batch id mismatch", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.BatchID = otherBatchID }},
			{"identity kind pool", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Kind = "pool" }},
			{"identity kind empty", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Kind = "" }},
			{"identity order id nonempty", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.OrderID = "order_1" }},
			{"identity endpoint mismatch", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Endpoint = "/v1/responses" }},
			{"identity model empty", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Model = "" }},
			{"identity model different", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Model = "other-model" }},
			{"identity model padded", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Model = " " + id.Model }},
			{"identity model case diff", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Model = "SYNTHETIC-MODEL" }},
			{"identity quantity zero", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Quantity = 0 }},
			{"identity quantity negative", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Quantity = -1 }},
			{"identity quantity mismatch", func(id *loadrun.JobIdentity, _ *loadrun.Run, _ *int64) { id.Quantity = 4 }},
			{"run owner mismatch", func(_ *loadrun.JobIdentity, r *loadrun.Run, _ *int64) { r.OwnerHash = otherOwner }},
			{"run owner empty", func(_ *loadrun.JobIdentity, r *loadrun.Run, _ *int64) { r.OwnerHash = "" }},
			{"expiresAt zero", func(_ *loadrun.JobIdentity, _ *loadrun.Run, exp *int64) { *exp = 0 }},
			{"expiresAt negative", func(_ *loadrun.JobIdentity, _ *loadrun.Run, exp *int64) { *exp = -5 }},
			{"work deadline zero", func(_ *loadrun.JobIdentity, r *loadrun.Run, _ *int64) { r.WorkDeadline = 0 }},
			{"work deadline negative", func(_ *loadrun.JobIdentity, r *loadrun.Run, _ *int64) { r.WorkDeadline = -10 }},
			{"expiresAt after work deadline", func(_ *loadrun.JobIdentity, r *loadrun.Run, exp *int64) { *exp = r.WorkDeadline + 1 }},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
				tc.mutate(&id, &r, &exp)
				origBefore := bytes.Clone(orig)

				store := newRecordingScheduledStore()
				store.storeDirect(scheduledRecordName(job.batchID), protected, 1)
				cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, 1, c, id, r, orig, exp, testScheduledCurrentOK)
				if !errors.Is(err, errScheduledRecordInvalid) {
					t.Fatalf("err = %v, want errScheduledRecordInvalid", err)
				}
				assertZeroRecovered(t, cls, pin)
				assertNoStoreCalls(t, store)
				if !bytes.Equal(orig, origBefore) {
					t.Fatal("recover mutated caller original slice")
				}
			})
		}
	})
}

func TestScheduledRecoverCanceledContextAndCurrentFailures(t *testing.T) {
	job, _, _, _, protector, protected := newTestScheduledFixture(t)
	name := scheduledRecordName(job.batchID)

	t.Run("pre-canceled context", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		baseCtx, cancel := context.WithCancel(t.Context())
		cancel()
		ctx := sendcheck.With(baseCtx, func() error { return nil })

		store := newRecordingScheduledStore()
		store.storeDirect(name, protected, 1)
		cls, pin, err := recoverScheduledRecord(ctx, store, protector, job, 1, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) {
			t.Fatalf("err = %v, want errScheduledRecordInactive", err)
		}
		assertZeroRecovered(t, cls, pin)
		assertNoStoreCalls(t, store)
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})

	t.Run("denied sendcheck before call", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		ctx := sendcheck.With(t.Context(), func() error { return errors.New("secret-recover-sendcheck-denied") })

		store := newRecordingScheduledStore()
		store.storeDirect(name, protected, 1)
		cls, pin, err := recoverScheduledRecord(ctx, store, protector, job, 1, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) {
			t.Fatalf("err = %v, want errScheduledRecordInactive", err)
		}
		assertZeroRecovered(t, cls, pin)
		assertOpaqueError(t, err, "secret-recover-sendcheck-denied", string(orig))
		assertNoStoreCalls(t, store)
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})

	t.Run("canceled during get", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		baseCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ctx := sendcheck.With(baseCtx, func() error { return nil })

		store := newRecordingScheduledStore()
		store.onGet = func(_ context.Context, objName string) (StoredObject, error, bool) {
			cancel()
			return StoredObject{Name: objName, Data: bytes.Clone(protected), Generation: 1}, nil, true
		}

		cls, pin, err := recoverScheduledRecord(ctx, store, protector, job, 1, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) {
			t.Fatalf("err = %v, want errScheduledRecordInactive", err)
		}
		assertZeroRecovered(t, cls, pin)
		puts, gets, deletes, lists := store.counts()
		if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
		}
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})

	t.Run("sendcheck withdrawn during get", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		withdrawn := false
		ctx := sendcheck.With(t.Context(), func() error {
			if withdrawn {
				return errors.New("secret-recover-sendcheck-mid-get")
			}
			return nil
		})

		store := newRecordingScheduledStore()
		store.onGet = func(_ context.Context, objName string) (StoredObject, error, bool) {
			withdrawn = true
			return StoredObject{Name: objName, Data: bytes.Clone(protected), Generation: 1}, nil, true
		}

		cls, pin, err := recoverScheduledRecord(ctx, store, protector, job, 1, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) {
			t.Fatalf("err = %v, want errScheduledRecordInactive", err)
		}
		assertZeroRecovered(t, cls, pin)
		assertOpaqueError(t, err, "secret-recover-sendcheck-mid-get", string(orig))
		puts, gets, deletes, lists := store.counts()
		if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
		}
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})

	t.Run("current withdrawal at boundaries", func(t *testing.T) {
		cases := []struct {
			failAt   int
			wantGets int
		}{
			{failAt: 1, wantGets: 0}, // before get
			{failAt: 2, wantGets: 1}, // after get, before open
			{failAt: 3, wantGets: 1}, // after open, before read return
			{failAt: 4, wantGets: 1}, // before classifier
			{failAt: 5, wantGets: 1}, // after classifier
		}

		for _, tc := range cases {
			c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
			origBefore := bytes.Clone(orig)
			store := newRecordingScheduledStore()
			store.storeDirect(name, protected, 1)

			calls := 0
			current := func() error {
				calls++
				if calls == tc.failAt {
					return errors.New("secret-recover-withdrawn")
				}
				return nil
			}

			cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, 1, c, id, r, orig, exp, current)
			if !errors.Is(err, errScheduledRecordInactive) {
				t.Fatalf("failAt=%d err = %v, want errScheduledRecordInactive", tc.failAt, err)
			}
			assertZeroRecovered(t, cls, pin)
			assertOpaqueError(t, err, "secret-recover-withdrawn", string(orig))
			puts, gets, deletes, lists := store.counts()
			if puts != 0 || gets != tc.wantGets || deletes != 0 || lists != 0 {
				t.Fatalf("failAt=%d counts = (%d,%d,%d,%d), want (0,%d,0,0)", tc.failAt, puts, gets, deletes, lists, tc.wantGets)
			}
			if !bytes.Equal(orig, origBefore) {
				t.Fatalf("failAt=%d recover mutated caller original slice", tc.failAt)
			}
		}
	})

	t.Run("canceled during current check", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		ctx, cancel := context.WithCancel(testScheduledContext(t))
		defer cancel()

		store := newRecordingScheduledStore()
		store.storeDirect(name, protected, 1)
		current := func() error {
			cancel()
			return nil
		}

		cls, pin, err := recoverScheduledRecord(ctx, store, protector, job, 1, c, id, r, orig, exp, current)
		if !errors.Is(err, errScheduledRecordInactive) {
			t.Fatalf("err = %v, want errScheduledRecordInactive", err)
		}
		assertZeroRecovered(t, cls, pin)
		assertNoStoreCalls(t, store)
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})
}

func TestScheduledRecoverMissingRecordAndWrongGeneration(t *testing.T) {
	job, plaintext, _, _, protector, protected := newTestScheduledFixture(t)
	name := scheduledRecordName(job.batchID)

	t.Run("missing record", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		store := newRecordingScheduledStore()

		cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, 1, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordNotFound) {
			t.Fatalf("err = %v, want errScheduledRecordNotFound", err)
		}
		assertZeroRecovered(t, cls, pin)
		assertOpaqueError(t, err, string(plaintext), string(orig), job.batchID, job.owner)
		puts, gets, deletes, lists := store.counts()
		if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
		}
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})

	t.Run("store get error", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		store := newRecordingScheduledStore()
		store.onGet = func(_ context.Context, _ string) (StoredObject, error, bool) {
			return StoredObject{}, errors.New("secret-recover-store-error"), true
		}

		cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, 1, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordStore) {
			t.Fatalf("err = %v, want errScheduledRecordStore", err)
		}
		assertZeroRecovered(t, cls, pin)
		assertOpaqueError(t, err, "secret-recover-store-error", string(orig))
		puts, gets, deletes, lists := store.counts()
		if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
		}
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})

	t.Run("wrong generation even for identical stored data", func(t *testing.T) {
		cases := []struct {
			name      string
			storedGen int64
			committed int64
		}{
			{"stored newer generation", 2, 1},
			{"stored older generation", 1, 2},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
				origBefore := bytes.Clone(orig)
				store := newRecordingScheduledStore()
				store.storeDirect(name, protected, tc.storedGen)

				cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, tc.committed, c, id, r, orig, exp, testScheduledCurrentOK)
				if !errors.Is(err, errScheduledRecordCommitCheck) {
					t.Fatalf("err = %v, want errScheduledRecordCommitCheck", err)
				}
				assertZeroRecovered(t, cls, pin)
				assertOpaqueError(t, err, string(plaintext), string(orig), job.batchID, job.owner)
				puts, gets, deletes, lists := store.counts()
				if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
					t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
				}
				if !bytes.Equal(orig, origBefore) {
					t.Fatal("recover mutated caller original slice")
				}
			})
		}
	})

	t.Run("corrupted ciphertext at committed generation", func(t *testing.T) {
		c, id, r, orig, exp := newTestScheduledRecoverArgs(job)
		origBefore := bytes.Clone(orig)
		corrupted := bytes.Clone(protected)
		corrupted[len(corrupted)-1] ^= 0x01

		store := newRecordingScheduledStore()
		store.storeDirect(name, corrupted, 4)

		cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, 4, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordAuth) {
			t.Fatalf("err = %v, want errScheduledRecordAuth", err)
		}
		assertZeroRecovered(t, cls, pin)
		assertOpaqueError(t, err, string(plaintext), string(orig), "synthetic-secret-payload")
		puts, gets, deletes, lists := store.counts()
		if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
		}
		if !bytes.Equal(orig, origBefore) {
			t.Fatal("recover mutated caller original slice")
		}
	})
}

func TestScheduledRecoverInvalidClassifierAndUnchangedOriginal(t *testing.T) {
	for _, count := range []int64{1, 3, 60} {
		job, plaintext, _, keys, writer, _ := newTestScheduledFixture(t)
		job.manifest.Count = count
		name := scheduledRecordName(job.batchID)
		protected, err := writer.seal(job, name, plaintext)
		if err != nil {
			t.Fatalf("seal count=%d: %v", count, err)
		}

		store := newRecordingScheduledStore()
		store.storeDirect(name, protected, 7)

		reader := &heldProtector{keys: keys}
		readerJob := newTestScheduledJob()
		readerJob.manifest.Count = count
		c, id, r, orig, exp := newTestScheduledRecoverArgs(readerJob)
		if count == 60 {
			exp = r.WorkDeadline
		}
		origBefore := bytes.Clone(orig)

		sendcheckCalls := 0
		ctx := sendcheck.With(t.Context(), func() error {
			sendcheckCalls++
			return nil
		})

		cls, pin, err := recoverScheduledRecord(ctx, store, reader, readerJob, 7, c, id, r, orig, exp, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordAuth) {
			t.Fatalf("count=%d err = %v, want errScheduledRecordAuth", count, err)
		}
		assertZeroRecovered(t, cls, pin)
		assertOpaqueError(t, err, string(plaintext), string(orig), "synthetic-secret-payload", "synthetic-original-input", readerJob.batchID, readerJob.owner, readerJob.manifest.Model)

		puts, gets, deletes, lists := store.counts()
		if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("count=%d counts = (%d,%d,%d,%d), want (0,1,0,0)", count, puts, gets, deletes, lists)
		}
		if sendcheckCalls == 0 {
			t.Fatalf("count=%d expected original sendcheck context to be checked", count)
		}
		if !bytes.Equal(orig, origBefore) {
			t.Fatalf("count=%d recover mutated or cleared caller original slice", count)
		}
	}
}

func TestScheduledRecoverChecksCallerStateBeforeClassification(t *testing.T) {
	for _, change := range []string{"input", "manifest", "header", "result", "suite", "model", "seal"} {
		t.Run(change, func(t *testing.T) {
			job, _, _, _, protector, protected := newTestScheduledFixture(t)
			c, id, run, original, expires := newTestScheduledRecoverArgs(job)
			store := newRecordingScheduledStore()
			store.storeDirect(scheduledRecordName(job.batchID), protected, 1)
			want := errScheduledRecordAuth
			calls := 0
			current := func() error {
				calls++
				if calls == 4 {
					switch change {
					case "input":
						original[0] ^= 1
						want = errScheduledRecordDigest
					case "manifest":
						job.manifestHash[0] ^= 1
					case "header":
						job.seal.HeaderHash[0] ^= 1
					case "result":
						job.seal.ResultKey[0] ^= 1
					case "suite":
						job.seal.ResultSuite += "x"
					case "model":
						job.manifest.Model += "x"
					case "seal":
						job.seal = nil
					}
				}
				return nil
			}
			cls, pin, err := recoverScheduledRecord(testScheduledContext(t), store, protector, job, 1, c, id, run, original, expires, current)
			if calls != 4 || err != want {
				t.Fatal("changed caller state reached classification")
			}
			assertZeroRecovered(t, cls, pin)
			if puts, gets, deletes, lists := store.counts(); puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
				t.Fatal("unexpected storage operations")
			}
		})
	}
}
