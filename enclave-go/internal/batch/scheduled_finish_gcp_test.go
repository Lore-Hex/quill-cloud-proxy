//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type scheduledFinishDeleteCall struct {
	name       string
	generation int64
}

type fakeScheduledFinishStore struct {
	ObjectStore

	getFn    func(ctx context.Context, name string) (StoredObject, error)
	deleteFn func(ctx context.Context, name string, generation int64) error

	getNames    []string
	deleteCalls []scheduledFinishDeleteCall
}

func (s *fakeScheduledFinishStore) Get(ctx context.Context, name string) (StoredObject, error) {
	s.getNames = append(s.getNames, name)
	if s.getFn != nil {
		return s.getFn(ctx, name)
	}
	return StoredObject{}, ErrNotFound
}

func (s *fakeScheduledFinishStore) Delete(ctx context.Context, name string, generation int64) error {
	s.deleteCalls = append(s.deleteCalls, scheduledFinishDeleteCall{name: name, generation: generation})
	if s.deleteFn != nil {
		return s.deleteFn(ctx, name, generation)
	}
	return nil
}

func assertScheduledFinishOpaqueErr(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	msg := err.Error()
	for _, s := range forbidden {
		if s != "" && strings.Contains(msg, s) {
			t.Fatalf("error %q leaked %q", msg, s)
		}
	}
}

func TestFinishScheduledRecordIdempotentAbsence(t *testing.T) {
	job, _, pin, _, protector, _ := newTestScheduledFixture(t)
	wantName := scheduledRecordName(job.batchID)
	store := &fakeScheduledFinishStore{}

	if err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 7, testScheduledCurrentOK); err != nil {
		t.Fatalf("expected nil error for absent record, got %v", err)
	}
	if len(store.getNames) != 1 || store.getNames[0] != wantName {
		t.Fatalf("unexpected gets: %v", store.getNames)
	}
	if len(store.deleteCalls) != 0 {
		t.Fatalf("expected no deletes, got %v", store.deleteCalls)
	}
}

func TestFinishScheduledRecordSuccessAndVerification(t *testing.T) {
	job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
	wantName := scheduledRecordName(job.batchID)
	present := true
	store := &fakeScheduledFinishStore{}
	store.getFn = func(_ context.Context, name string) (StoredObject, error) {
		if !present {
			return StoredObject{}, ErrNotFound
		}
		return StoredObject{Name: name, Generation: 7, Data: sealed}, nil
	}
	store.deleteFn = func(_ context.Context, name string, generation int64) error {
		if name != wantName || generation != 7 {
			t.Fatalf("unexpected delete (%q, %d)", name, generation)
		}
		present = false
		return nil
	}

	if err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 7, testScheduledCurrentOK); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if len(store.getNames) != 2 || store.getNames[0] != wantName || store.getNames[1] != wantName {
		t.Fatalf("expected initial and verification gets for %q, got %v", wantName, store.getNames)
	}
	if len(store.deleteCalls) != 1 || store.deleteCalls[0] != (scheduledFinishDeleteCall{name: wantName, generation: 7}) {
		t.Fatalf("unexpected deletes: %v", store.deleteCalls)
	}
}

func TestFinishScheduledRecordGenerationGuard(t *testing.T) {
	for _, tc := range []struct {
		name string
		gen  int64
	}{
		{name: "zero", gen: 0},
		{name: "negative", gen: -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
			store := &fakeScheduledFinishStore{
				getFn: func(_ context.Context, name string) (StoredObject, error) {
					return StoredObject{Name: name, Generation: tc.gen, Data: sealed}, nil
				},
			}

			err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 7, testScheduledCurrentOK)
			if err == nil {
				t.Fatal("expected error for non-positive generation")
			}
			if len(store.deleteCalls) != 0 {
				t.Fatalf("expected no deletes, got %v", store.deleteCalls)
			}
		})
	}
}

func TestFinishScheduledRecordWrongPin(t *testing.T) {
	t.Run("unrecorded", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		pin.Format = 0
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 2, Data: sealed}, nil
			},
		}

		if err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 2, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error for unrecorded pin")
		}
		if len(store.getNames) != 0 || len(store.deleteCalls) != 0 {
			t.Fatalf("expected no I/O before pin validation, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("zero_digest", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		pin.Digest = [32]byte{}
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 2, Data: sealed}, nil
			},
		}

		if err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 2, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error for zero digest pin")
		}
		if len(store.getNames) != 0 || len(store.deleteCalls) != 0 {
			t.Fatalf("expected no I/O before pin validation, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("digest_mismatch", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		pin.Digest[0] ^= 0xff
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 2, Data: sealed}, nil
			},
		}

		err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 2, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordDigest) {
			t.Fatalf("expected errScheduledRecordDigest, got %v", err)
		}
		if len(store.getNames) != 1 || len(store.deleteCalls) != 0 {
			t.Fatalf("expected 1 get and 0 deletes, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})
}

func TestFinishScheduledRecordBadCiphertext(t *testing.T) {
	job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
	bad := append([]byte(nil), sealed...)
	if len(bad) == 0 {
		bad = []byte("corrupt")
	} else {
		bad[len(bad)-1] ^= 0xff
	}
	store := &fakeScheduledFinishStore{
		getFn: func(_ context.Context, name string) (StoredObject, error) {
			return StoredObject{Name: name, Generation: 4, Data: bad}, nil
		},
	}

	if err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 4, testScheduledCurrentOK); err == nil {
		t.Fatal("expected error for tampered ciphertext")
	}
	if len(store.getNames) != 1 || len(store.deleteCalls) != 0 {
		t.Fatalf("expected 1 get and 0 deletes, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
	}
}

func TestFinishScheduledRecordAuthContextAndNilInputs(t *testing.T) {
	t.Run("no_authorization", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 3, Data: sealed}, nil
			},
		}

		if err := finishScheduledRecord(context.Background(), store, protector, job, pin, 3, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error without send authorization")
		}
		if len(store.getNames) != 0 || len(store.deleteCalls) != 0 {
			t.Fatalf("expected no I/O without authorization, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("canceled_context", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		ctx, cancel := context.WithCancel(testScheduledContext(t))
		cancel()
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 3, Data: sealed}, nil
			},
		}

		if err := finishScheduledRecord(ctx, store, protector, job, pin, 3, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error for canceled context")
		}
		if len(store.getNames) != 0 || len(store.deleteCalls) != 0 {
			t.Fatalf("expected no I/O on canceled context, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("nil_inputs", func(t *testing.T) {
		job, _, pin, _, protector, _ := newTestScheduledFixture(t)
		store := &fakeScheduledFinishStore{}
		ctx := testScheduledContext(t)
		var nilCtx context.Context

		if err := finishScheduledRecord(nilCtx, store, protector, job, pin, 3, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error for nil ctx")
		}
		if err := finishScheduledRecord(ctx, nil, protector, job, pin, 3, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error for nil store")
		}
		if err := finishScheduledRecord(ctx, store, nil, job, pin, 3, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error for nil protector")
		}
		if err := finishScheduledRecord(ctx, store, protector, nil, pin, 3, testScheduledCurrentOK); err == nil {
			t.Fatal("expected error for nil job")
		}
		if err := finishScheduledRecord(ctx, store, protector, job, pin, 3, nil); err == nil {
			t.Fatal("expected error for nil current callback")
		}
		if len(store.deleteCalls) != 0 {
			t.Fatalf("expected no deletes on nil inputs, got %v", store.deleteCalls)
		}
	})
}

func TestFinishScheduledRecordCallbackWithdrawn(t *testing.T) {
	t.Run("before_read", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 3, Data: sealed}, nil
			},
		}
		current := func() error { return errors.New("secret-withdrawn-before-read") }

		err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 3, current)
		assertScheduledFinishOpaqueErr(t, err, "secret-withdrawn-before-read")
		if len(store.getNames) != 0 || len(store.deleteCalls) != 0 {
			t.Fatalf("expected no I/O, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("before_delete", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		withdrawn := false
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				withdrawn = true
				return StoredObject{Name: name, Generation: 3, Data: sealed}, nil
			},
		}
		current := func() error {
			if withdrawn {
				return errors.New("secret-withdrawn-before-delete")
			}
			return nil
		}

		err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 3, current)
		assertScheduledFinishOpaqueErr(t, err, "secret-withdrawn-before-delete")
		if len(store.getNames) != 1 || len(store.deleteCalls) != 0 {
			t.Fatalf("expected 1 get and 0 deletes, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("after_delete", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		withdrawn := false
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 3, Data: sealed}, nil
			},
			deleteFn: func(_ context.Context, _ string, _ int64) error {
				withdrawn = true
				return nil
			},
		}
		current := func() error {
			if withdrawn {
				return errors.New("secret-withdrawn-after-delete")
			}
			return nil
		}

		err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 3, current)
		assertScheduledFinishOpaqueErr(t, err, "secret-withdrawn-after-delete")
		if len(store.deleteCalls) != 1 || len(store.getNames) != 1 {
			t.Fatalf("expected 1 delete and no verification get, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("after_failed_delete", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		failedDelete := false
		postFailChecks := 0
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 3, Data: sealed}, nil
			},
			deleteFn: func(_ context.Context, _ string, _ int64) error {
				failedDelete = true
				return errors.New("secret-delete-failure")
			},
		}
		current := func() error {
			if failedDelete {
				postFailChecks++
				return errors.New("secret-withdrawn-after-failed-delete")
			}
			return nil
		}

		err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 3, current)
		assertScheduledFinishOpaqueErr(t, err, "secret-delete-failure", "secret-withdrawn-after-failed-delete")
		if postFailChecks == 0 {
			t.Fatal("expected current callback to be re-checked after failed delete")
		}
		if len(store.deleteCalls) != 1 || len(store.getNames) != 1 {
			t.Fatalf("expected 1 get and 1 delete, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})

	t.Run("after_verification_get", func(t *testing.T) {
		job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
		withdrawn := false
		gets := 0
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				gets++
				if gets == 1 {
					return StoredObject{Name: name, Generation: 3, Data: sealed}, nil
				}
				withdrawn = true
				return StoredObject{}, ErrNotFound
			},
		}
		current := func() error {
			if withdrawn {
				return errors.New("secret-withdrawn-after-verify")
			}
			return nil
		}

		err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 3, current)
		assertScheduledFinishOpaqueErr(t, err, "secret-withdrawn-after-verify")
		if len(store.deleteCalls) != 1 || len(store.getNames) != 2 {
			t.Fatalf("expected 2 gets and 1 delete, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
		}
	})
}

func TestFinishScheduledRecordReplacementRefused(t *testing.T) {
	job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
	wantName := scheduledRecordName(job.batchID)
	gen := int64(5)
	store := &fakeScheduledFinishStore{
		getFn: func(_ context.Context, name string) (StoredObject, error) {
			return StoredObject{Name: name, Generation: gen, Data: sealed}, nil
		},
		deleteFn: func(_ context.Context, _ string, _ int64) error {
			gen = 6
			return nil
		},
	}

	err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 5, testScheduledCurrentOK)
	if !errors.Is(err, errScheduledRecordStore) {
		t.Fatalf("expected errScheduledRecordStore on replacement, got %v", err)
	}
	if len(store.getNames) != 2 {
		t.Fatalf("expected 2 gets, got %v", store.getNames)
	}
	if len(store.deleteCalls) != 1 || store.deleteCalls[0] != (scheduledFinishDeleteCall{name: wantName, generation: 5}) {
		t.Fatalf("must not touch successor generation, got deletes=%v", store.deleteCalls)
	}
}

func TestFinishScheduledRecordUnknownWriteOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		deleteErr error
		secret    string
	}{
		{name: "precondition", deleteErr: ErrPrecondition},
		{name: "not_found", deleteErr: ErrNotFound},
		{name: "transport", deleteErr: errors.New("secret-write-timeout"), secret: "secret-write-timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
			deleted := false
			postDeleteChecks := 0
			store := &fakeScheduledFinishStore{
				getFn: func(_ context.Context, name string) (StoredObject, error) {
					return StoredObject{Name: name, Generation: 9, Data: sealed}, nil
				},
				deleteFn: func(_ context.Context, _ string, _ int64) error {
					deleted = true
					return tc.deleteErr
				},
			}
			current := func() error {
				if deleted {
					postDeleteChecks++
				}
				return nil
			}

			err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 9, current)
			if !errors.Is(err, errScheduledRecordStore) {
				t.Fatalf("expected errScheduledRecordStore, got %v", err)
			}
			assertScheduledFinishOpaqueErr(t, err, tc.secret)
			if postDeleteChecks == 0 {
				t.Fatal("expected boundary re-check after failed delete")
			}
			if len(store.deleteCalls) != 1 || len(store.getNames) != 1 {
				t.Fatalf("expected single delete and no retry/verification get, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
			}
		})
	}
}

func TestFinishScheduledRecordAbsenceVerificationErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		verifyErr error
		secret    string
	}{
		{name: "precondition", verifyErr: ErrPrecondition},
		{name: "transport", verifyErr: errors.New("secret-verify-get-err"), secret: "secret-verify-get-err"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
			gets := 0
			store := &fakeScheduledFinishStore{
				getFn: func(_ context.Context, name string) (StoredObject, error) {
					gets++
					if gets == 1 {
						return StoredObject{Name: name, Generation: 8, Data: sealed}, nil
					}
					return StoredObject{}, tc.verifyErr
				},
			}

			err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 8, testScheduledCurrentOK)
			if !errors.Is(err, errScheduledRecordStore) {
				t.Fatalf("expected errScheduledRecordStore, got %v", err)
			}
			assertScheduledFinishOpaqueErr(t, err, tc.secret)
			if len(store.deleteCalls) != 1 || len(store.getNames) != 2 {
				t.Fatalf("expected 1 delete and 2 gets, got gets=%v deletes=%v", store.getNames, store.deleteCalls)
			}
		})
	}
}

func TestFinishScheduledRecordAmbiguousAbsence(t *testing.T) {
	job, _, pin, _, protector, ciphertext := newTestScheduledFixture(t)
	name := scheduledRecordName(job.batchID)
	valid := StoredObject{Name: name, Generation: 33, Data: ciphertext}
	for _, tc := range []struct {
		label string
		obj   StoredObject
		err   error
	}{
		{"mixed errors", StoredObject{}, errors.Join(ErrNotFound, ErrThrottled)},
		{"returned object", valid, ErrNotFound},
		{"partial metadata", StoredObject{Generation: 1}, ErrNotFound},
		{"explicit data", StoredObject{Data: []byte{}}, ErrNotFound},
	} {
		for _, first := range []bool{true, false} {
			step := "verify"
			if first {
				step = "initial"
			}
			t.Run(tc.label+"/"+step, func(t *testing.T) {
				store := &fakeScheduledFinishStore{}
				store.getFn = func(_ context.Context, n string) (StoredObject, error) {
					if n != name {
						t.Fatal("unexpected read")
					}
					if !first && len(store.getNames) == 1 {
						return valid, nil
					}
					return tc.obj, tc.err
				}
				if finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 33, testScheduledCurrentOK) != errScheduledRecordStore {
					t.Fatal("indeterminate read treated as absence")
				}
				count := 1
				if first {
					count = 0
				}
				if len(store.deleteCalls) != count || len(store.getNames) != 1+count {
					t.Fatal("unexpected additional operations")
				}
			})
		}
	}
}

func TestFinishScheduledRecordRequiresOriginalGeneration(t *testing.T) {
	job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
	for _, committed := range []int64{-1, 0, 6, 8} {
		store := &fakeScheduledFinishStore{
			getFn: func(_ context.Context, name string) (StoredObject, error) {
				return StoredObject{Name: name, Generation: 7, Data: sealed}, nil
			},
		}
		err := finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, committed, testScheduledCurrentOK)
		if err == nil || len(store.deleteCalls) != 0 || len(store.getNames) > 1 || (committed <= 0 && len(store.getNames) != 0) {
			t.Fatal("accepted a generation other than the original commit")
		}
	}
}

func TestFinishScheduledRecordLostAckAndRetry(t *testing.T) {
	job, _, pin, _, protector, sealed := newTestScheduledFixture(t)
	gen := int64(7)
	store := &fakeScheduledFinishStore{
		getFn: func(_ context.Context, name string) (StoredObject, error) {
			return StoredObject{Name: name, Generation: gen, Data: sealed}, nil
		},
		deleteFn: func(_ context.Context, _ string, g int64) error {
			if g != 7 {
				t.Fatal("tried to delete a replacement")
			}
			gen = 8
			return context.DeadlineExceeded
		},
	}
	for range 2 {
		if finishScheduledRecord(testScheduledContext(t), store, protector, job, pin, 7, testScheduledCurrentOK) != errScheduledRecordStore {
			t.Fatal("accepted unknown outcome or same-content replacement")
		}
	}
	if len(store.deleteCalls) != 1 || len(store.getNames) != 2 {
		t.Fatal("unexpected operations")
	}
}
