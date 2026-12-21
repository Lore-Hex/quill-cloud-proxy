//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

type recordedScheduledPut struct {
	name      string
	data      []byte
	condition PutCondition
}

type recordingScheduledStore struct {
	mu      sync.Mutex
	nextGen int64
	objects map[string]StoredObject

	puts    []recordedScheduledPut
	gets    []string
	deletes []string
	lists   []string

	onPut func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error, bool)
	onGet func(ctx context.Context, name string) (StoredObject, error, bool)
}

var _ ObjectStore = (*recordingScheduledStore)(nil)

func newRecordingScheduledStore() *recordingScheduledStore {
	return &recordingScheduledStore{
		objects: make(map[string]StoredObject),
	}
}

func (s *recordingScheduledStore) Put(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
	s.mu.Lock()
	s.puts = append(s.puts, recordedScheduledPut{
		name:      name,
		data:      bytes.Clone(data),
		condition: cond,
	})
	hook := s.onPut
	s.mu.Unlock()

	if hook != nil {
		if obj, err, handled := hook(ctx, name, bytes.Clone(data), cond); handled {
			return obj, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	existing, exists := s.objects[name]
	if cond.Generation == 0 {
		if exists {
			return StoredObject{}, ErrPrecondition
		}
	} else if !exists || existing.Generation != cond.Generation {
		return StoredObject{}, ErrPrecondition
	}
	s.nextGen++
	obj := StoredObject{
		Name:       name,
		Data:       bytes.Clone(data),
		Generation: s.nextGen,
	}
	s.objects[name] = obj
	return StoredObject{
		Name:       obj.Name,
		Data:       bytes.Clone(obj.Data),
		Generation: obj.Generation,
	}, nil
}

func (s *recordingScheduledStore) Get(ctx context.Context, name string) (StoredObject, error) {
	s.mu.Lock()
	s.gets = append(s.gets, name)
	hook := s.onGet
	s.mu.Unlock()

	if hook != nil {
		if obj, err, handled := hook(ctx, name); handled {
			return obj, err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	obj, exists := s.objects[name]
	if !exists {
		return StoredObject{}, ErrNotFound
	}
	return StoredObject{
		Name:       obj.Name,
		Data:       bytes.Clone(obj.Data),
		Generation: obj.Generation,
	}, nil
}

func (s *recordingScheduledStore) Delete(_ context.Context, name string, _ int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes = append(s.deletes, name)
	return errors.New("unexpected delete")
}

func (s *recordingScheduledStore) List(_ context.Context, prefix string, _ int, _ string) ([]ObjectMeta, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists = append(s.lists, prefix)
	return nil, "", errors.New("unexpected list")
}

func (s *recordingScheduledStore) storeDirect(name string, data []byte, gen int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.objects[name] = StoredObject{
		Name:       name,
		Data:       bytes.Clone(data),
		Generation: gen,
	}
	if gen > s.nextGen {
		s.nextGen = gen
	}
}

func (s *recordingScheduledStore) counts() (puts, gets, deletes, lists int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.puts), len(s.gets), len(s.deletes), len(s.lists)
}

func newTestScheduledJob() *heldJob {
	const (
		batchID = "batch_0123456789abcdef0123456789abcdef"
		owner   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	var manifestHash [format3.HashSize]byte
	manifestHash[0] = 0x5a
	manifestHash[len(manifestHash)-1] = 0xa5

	seal := &sealedfmt.ManifestSeal{
		ResultSuite: "synthetic-suite",
		ResultKey:   []byte{1, 2, 3, 4},
	}
	seal.HeaderHash[0] = 0x3c

	return &heldJob{
		batchID: batchID,
		schema:  sealedfmt.RecordSchema,
		epoch:   heldTestEpoch,
		manifest: format3.Manifest{
			BatchID:       batchID,
			Kind:          format3.KindManaged,
			Owner:         owner,
			Endpoint:      "/v1/chat/completions",
			Model:         "synthetic-model",
			Count:         3,
			CreatedAt:     1700000000,
			DeadlineBound: 1700086400,
			Epoch:         heldTestEpoch,
		},
		manifestHash: manifestHash,
		sealed:       true,
		endBound:     1700086400,
		seal:         seal,
		owner:        owner,
	}
}

func newTestScheduledFixture(t *testing.T) (*heldJob, []byte, loadrun.JobPin, *fakeHeldKeys, *heldProtector, []byte) {
	t.Helper()
	job := newTestScheduledJob()
	plaintext := []byte("\x00TRBI\x01{\"synthetic\":true,\"secret\":\"synthetic-secret-payload\"}\n")
	pin := loadrun.JobPin{
		Format: loadrun.RecordedRestricted,
		Digest: sha256.Sum256(plaintext),
	}
	keys := newFakeHeldKeys(heldTestEpoch)
	protector := &heldProtector{keys: keys}
	protected, err := protector.seal(job, scheduledRecordName(job.batchID), plaintext)
	if err != nil {
		t.Fatalf("seal fixture: %v", err)
	}
	return job, plaintext, pin, keys, protector, protected
}

func testScheduledContext(t *testing.T) context.Context {
	t.Helper()
	return sendcheck.With(t.Context(), func() error { return nil })
}

func testScheduledCurrentOK() error {
	return nil
}

func assertNoStoreCalls(t *testing.T, store *recordingScheduledStore) {
	t.Helper()
	puts, gets, deletes, lists := store.counts()
	if puts != 0 || gets != 0 || deletes != 0 || lists != 0 {
		t.Fatalf("expected no store calls, got puts=%d gets=%d deletes=%d lists=%d", puts, gets, deletes, lists)
	}
}

func assertOpaqueError(t *testing.T, err error, forbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected non-nil error")
	}
	msg := err.Error()
	for _, secret := range forbidden {
		if secret != "" && strings.Contains(msg, secret) {
			t.Fatalf("error leaked sensitive value %q in %q", secret, msg)
		}
	}
}

func assertStoreHasNoPlaintext(t *testing.T, store *recordingScheduledStore, plaintext []byte) {
	t.Helper()
	marker := []byte("synthetic-secret-payload")
	store.mu.Lock()
	defer store.mu.Unlock()
	for i, put := range store.puts {
		if bytes.Contains(put.data, plaintext) || bytes.Contains(put.data, marker) {
			t.Fatalf("put[%d] contains plaintext", i)
		}
	}
	for name, obj := range store.objects {
		if bytes.Contains(obj.Data, plaintext) || bytes.Contains(obj.Data, marker) {
			t.Fatalf("stored object %q contains plaintext", name)
		}
	}
}

func TestScheduledRecordName(t *testing.T) {
	const id = "batch_0123456789abcdef0123456789abcdef"
	got := scheduledRecordName(id)
	want := "scheduled/" + id + "/admission"
	if got != want {
		t.Fatalf("scheduledRecordName = %q, want %q", got, want)
	}
}

func TestScheduledRecordPersistAndIndependentRead(t *testing.T) {
	for _, count := range []int64{1, 3, 60} {
		job, plaintext, pin, keys, writer, _ := newTestScheduledFixture(t)
		job.manifest.Count = count
		protected, err := writer.seal(job, scheduledRecordName(job.batchID), plaintext)
		if err != nil {
			t.Fatalf("seal count=%d: %v", count, err)
		}
		origProtected := bytes.Clone(protected)

		store := newRecordingScheduledStore()
		ctx := testScheduledContext(t)

		gen, err := persistScheduledRecord(ctx, store, writer, job, pin, protected, testScheduledCurrentOK)
		if err != nil {
			t.Fatalf("persist count=%d: %v", count, err)
		}
		if gen != 1 {
			t.Fatalf("persist gen = %d, want 1", gen)
		}
		if !bytes.Equal(protected, origProtected) {
			t.Fatal("persist mutated caller protected slice")
		}
		puts, gets, deletes, lists := store.counts()
		if puts != 1 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts after persist = (%d,%d,%d,%d), want (1,1,0,0)", puts, gets, deletes, lists)
		}
		if store.puts[0].name != scheduledRecordName(job.batchID) || store.puts[0].condition.Generation != 0 {
			t.Fatalf("unexpected put record: name=%q cond=%+v", store.puts[0].name, store.puts[0].condition)
		}
		if !bytes.Equal(store.puts[0].data, origProtected) {
			t.Fatal("stored put bytes differ from exact sealed ciphertext")
		}
		assertStoreHasNoPlaintext(t, store, plaintext)

		// Independent reader on a fresh protector and job copy with no prior generation.
		reader := &heldProtector{keys: keys}
		readerJob := newTestScheduledJob()
		readerJob.manifest.Count = count
		readCtx := testScheduledContext(t)

		gotFrame, readGen, err := readScheduledRecord(readCtx, store, reader, readerJob, testScheduledCurrentOK)
		if err != nil {
			t.Fatalf("independent read count=%d: %v", count, err)
		}
		if readGen != gen {
			t.Fatalf("read gen = %d, want %d", readGen, gen)
		}
		if !bytes.Equal(gotFrame, plaintext) {
			t.Fatal("independent read plaintext mismatch")
		}
		clear(gotFrame)

		puts, gets, deletes, lists = store.counts()
		if puts != 1 || gets != 2 || deletes != 0 || lists != 0 {
			t.Fatalf("counts after read = (%d,%d,%d,%d), want (1,2,0,0)", puts, gets, deletes, lists)
		}
	}

	// Put that omits echoed Data (nil) still succeeds after fresh Get verification.
	job, _, pin, _, writer, protected := newTestScheduledFixture(t)
	store := newRecordingScheduledStore()
	store.onPut = func(_ context.Context, name string, data []byte, _ PutCondition) (StoredObject, error, bool) {
		store.storeDirect(name, data, 9)
		return StoredObject{Name: name, Generation: 9}, nil, true
	}
	gen, err := persistScheduledRecord(testScheduledContext(t), store, writer, job, pin, protected, testScheduledCurrentOK)
	if err != nil || gen != 9 {
		t.Fatalf("persist with nil put echo = (%d, %v), want (9, nil)", gen, err)
	}
}

func TestScheduledRecordChangedOwnerNameManifest(t *testing.T) {
	otherOwner := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	otherBatchID := "batch_fedcba9876543210fedcba9876543210"

	t.Run("persist rejects changed seal bindings", func(t *testing.T) {
		job, plaintext, pin, _, protector, _ := newTestScheduledFixture(t)

		cases := []struct {
			name string
			seal func() ([]byte, error)
		}{
			{
				name: "wrong object name",
				seal: func() ([]byte, error) {
					return protector.seal(job, "input", plaintext)
				},
			},
			{
				name: "other batch scheduled name",
				seal: func() ([]byte, error) {
					return protector.seal(job, scheduledRecordName(otherBatchID), plaintext)
				},
			},
			{
				name: "changed owner",
				seal: func() ([]byte, error) {
					alt := newTestScheduledJob()
					alt.owner = otherOwner
					alt.manifest.Owner = otherOwner
					return protector.seal(alt, scheduledRecordName(alt.batchID), plaintext)
				},
			},
			{
				name: "changed manifest hash",
				seal: func() ([]byte, error) {
					alt := newTestScheduledJob()
					alt.manifestHash[0] ^= 0xff
					return protector.seal(alt, scheduledRecordName(alt.batchID), plaintext)
				},
			},
			{
				name: "changed batch id",
				seal: func() ([]byte, error) {
					alt := newTestScheduledJob()
					alt.batchID = otherBatchID
					alt.manifest.BatchID = otherBatchID
					return protector.seal(alt, scheduledRecordName(job.batchID), plaintext)
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				badCiphertext, err := tc.seal()
				if err != nil {
					t.Fatalf("seal: %v", err)
				}
				store := newRecordingScheduledStore()
				gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, pin, badCiphertext, testScheduledCurrentOK)
				if !errors.Is(err, errScheduledRecordAuth) || gen != 0 {
					t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordAuth)", gen, err)
				}
				assertOpaqueError(t, err, string(plaintext), job.batchID, job.owner)
				assertNoStoreCalls(t, store)
			})
		}
	})

	t.Run("read rejects changed owner manifest or name", func(t *testing.T) {
		job, plaintext, pin, keys, writer, protected := newTestScheduledFixture(t)
		store := newRecordingScheduledStore()
		if _, err := persistScheduledRecord(testScheduledContext(t), store, writer, job, pin, protected, testScheduledCurrentOK); err != nil {
			t.Fatalf("persist: %v", err)
		}

		reader := &heldProtector{keys: keys}

		changedOwnerJob := newTestScheduledJob()
		changedOwnerJob.owner = otherOwner
		changedOwnerJob.manifest.Owner = otherOwner
		frame, gen, err := readScheduledRecord(testScheduledContext(t), store, reader, changedOwnerJob, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordAuth) || frame != nil || gen != 0 {
			t.Fatalf("read changed owner = (%v, %d, %v), want (nil, 0, errScheduledRecordAuth)", frame, gen, err)
		}
		assertOpaqueError(t, err, string(plaintext), otherOwner)

		changedManifestJob := newTestScheduledJob()
		changedManifestJob.manifestHash[1] ^= 0x01
		frame, gen, err = readScheduledRecord(testScheduledContext(t), store, reader, changedManifestJob, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordAuth) || frame != nil || gen != 0 {
			t.Fatalf("read changed manifest = (%v, %d, %v), want (nil, 0, errScheduledRecordAuth)", frame, gen, err)
		}

		// Copy ciphertext under another batch's object name: read must still reject.
		otherJob := newTestScheduledJob()
		otherJob.batchID = otherBatchID
		otherJob.manifest.BatchID = otherBatchID
		store.storeDirect(scheduledRecordName(otherBatchID), protected, 2)
		frame, gen, err = readScheduledRecord(testScheduledContext(t), store, reader, otherJob, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordAuth) || frame != nil || gen != 0 {
			t.Fatalf("read relocated ciphertext = (%v, %d, %v), want (nil, 0, errScheduledRecordAuth)", frame, gen, err)
		}
	})
}

func TestScheduledRecordMalformedShapeAndContext(t *testing.T) {
	job, _, pin, _, protector, protected := newTestScheduledFixture(t)

	t.Run("nil inputs and missing sendcheck", func(t *testing.T) {
		ctx := testScheduledContext(t)
		noSendcheckCtx := t.Context()
		// Deliberately exercise the zero value, distinct from an unchecked context.
		var absent context.Context

		nilCases := []struct {
			name string
			run  func(store *recordingScheduledStore) error
		}{
			{"persist nil ctx", func(s *recordingScheduledStore) error {
				_, err := persistScheduledRecord(absent, s, protector, job, pin, protected, testScheduledCurrentOK)
				return err
			}},
			{"persist nil store", func(_ *recordingScheduledStore) error {
				_, err := persistScheduledRecord(ctx, nil, protector, job, pin, protected, testScheduledCurrentOK)
				return err
			}},
			{"persist nil protector", func(s *recordingScheduledStore) error {
				_, err := persistScheduledRecord(ctx, s, nil, job, pin, protected, testScheduledCurrentOK)
				return err
			}},
			{"persist nil protector keys", func(s *recordingScheduledStore) error {
				_, err := persistScheduledRecord(ctx, s, &heldProtector{}, job, pin, protected, testScheduledCurrentOK)
				return err
			}},
			{"persist nil job", func(s *recordingScheduledStore) error {
				_, err := persistScheduledRecord(ctx, s, protector, nil, pin, protected, testScheduledCurrentOK)
				return err
			}},
			{"persist nil current", func(s *recordingScheduledStore) error {
				_, err := persistScheduledRecord(ctx, s, protector, job, pin, protected, nil)
				return err
			}},
			{"persist missing sendcheck", func(s *recordingScheduledStore) error {
				_, err := persistScheduledRecord(noSendcheckCtx, s, protector, job, pin, protected, testScheduledCurrentOK)
				return err
			}},
			{"read nil ctx", func(s *recordingScheduledStore) error {
				_, _, err := readScheduledRecord(absent, s, protector, job, testScheduledCurrentOK)
				return err
			}},
			{"read nil store", func(_ *recordingScheduledStore) error {
				_, _, err := readScheduledRecord(ctx, nil, protector, job, testScheduledCurrentOK)
				return err
			}},
			{"read nil protector", func(s *recordingScheduledStore) error {
				_, _, err := readScheduledRecord(ctx, s, nil, job, testScheduledCurrentOK)
				return err
			}},
			{"read nil protector keys", func(s *recordingScheduledStore) error {
				_, _, err := readScheduledRecord(ctx, s, &heldProtector{}, job, testScheduledCurrentOK)
				return err
			}},
			{"read nil job", func(s *recordingScheduledStore) error {
				_, _, err := readScheduledRecord(ctx, s, protector, nil, testScheduledCurrentOK)
				return err
			}},
			{"read nil current", func(s *recordingScheduledStore) error {
				_, _, err := readScheduledRecord(ctx, s, protector, job, nil)
				return err
			}},
			{"read missing sendcheck", func(s *recordingScheduledStore) error {
				_, _, err := readScheduledRecord(noSendcheckCtx, s, protector, job, testScheduledCurrentOK)
				return err
			}},
		}

		for _, tc := range nilCases {
			t.Run(tc.name, func(t *testing.T) {
				store := newRecordingScheduledStore()
				err := tc.run(store)
				if !errors.Is(err, errScheduledRecordInvalid) {
					t.Fatalf("err = %v, want errScheduledRecordInvalid", err)
				}
				assertNoStoreCalls(t, store)
			})
		}
	})

	t.Run("malformed job scope makes no store calls", func(t *testing.T) {
		badJobs := []struct {
			name   string
			mutate func(*heldJob)
		}{
			{"unsealed", func(j *heldJob) { j.sealed = false }},
			{"nil seal", func(j *heldJob) { j.seal = nil }},
			{"schema 1", func(j *heldJob) { j.schema = format3.RecordSchema }},
			{"non-managed kind", func(j *heldJob) { j.manifest.Kind = "pool" }},
			{"uppercase batch id", func(j *heldJob) {
				up := "batch_0123456789ABCDEF0123456789abcdef"
				j.batchID = up
				j.manifest.BatchID = up
			}},
			{"bad batch id format", func(j *heldJob) {
				j.batchID = "batch_short"
				j.manifest.BatchID = "batch_short"
			}},
			{"batch id mismatch", func(j *heldJob) {
				j.manifest.BatchID = "batch_fedcba9876543210fedcba9876543210"
			}},
			{"owner mismatch", func(j *heldJob) {
				j.manifest.Owner = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
			}},
			{"zero manifest hash", func(j *heldJob) {
				j.manifestHash = [format3.HashSize]byte{}
			}},
			{"zero owner", func(j *heldJob) {
				zero := strings.Repeat("0", 64)
				j.owner = zero
				j.manifest.Owner = zero
			}},
			{"uppercase owner", func(j *heldJob) {
				up := "A" + strings.Repeat("1", 63)
				j.owner = up
				j.manifest.Owner = up
			}},
			{"short owner", func(j *heldJob) {
				short := strings.Repeat("a", 63)
				j.owner = short
				j.manifest.Owner = short
			}},
			{"non-hex owner", func(j *heldJob) {
				bad := "g" + strings.Repeat("a", 63)
				j.owner = bad
				j.manifest.Owner = bad
			}},
			{"absent manifest epoch", func(j *heldJob) { j.manifest.Epoch = format3.EpochID{} }},
			{"absent job epoch", func(j *heldJob) { j.epoch = format3.EpochID{} }},
			{"pool metadata", func(j *heldJob) { j.manifest.Pool = &format3.PoolTerms{} }},
			{"mismatched manifest epoch", func(j *heldJob) {
				j.manifest.Epoch[0] ^= 0x01
			}},
			{"wrong endpoint", func(j *heldJob) {
				j.manifest.Endpoint = "/v1/responses"
			}},
			{"count zero", func(j *heldJob) {
				j.manifest.Count = 0
			}},
			{"count over 60", func(j *heldJob) {
				j.manifest.Count = 61
			}},
		}

		for _, tc := range badJobs {
			t.Run(tc.name, func(t *testing.T) {
				badJob := newTestScheduledJob()
				tc.mutate(badJob)

				store := newRecordingScheduledStore()
				gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, badJob, pin, protected, testScheduledCurrentOK)
				if !errors.Is(err, errScheduledRecordInvalid) || gen != 0 {
					t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordInvalid)", gen, err)
				}
				assertNoStoreCalls(t, store)

				frame, gen, err := readScheduledRecord(testScheduledContext(t), store, protector, badJob, testScheduledCurrentOK)
				if !errors.Is(err, errScheduledRecordInvalid) || frame != nil || gen != 0 {
					t.Fatalf("read = (%v, %d, %v), want (nil, 0, errScheduledRecordInvalid)", frame, gen, err)
				}
				assertNoStoreCalls(t, store)
			})
		}
	})

	t.Run("malformed pin and protected bounds", func(t *testing.T) {
		badPins := []loadrun.JobPin{
			{Format: 0, Digest: pin.Digest},
			{Format: loadrun.LegacyOrdinary, Digest: pin.Digest},
			{Format: loadrun.RecordedOrdinary, Digest: pin.Digest},
			{Format: loadrun.RecordedRestricted, Digest: [32]byte{}},
		}
		for i, badPin := range badPins {
			store := newRecordingScheduledStore()
			gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, badPin, protected, testScheduledCurrentOK)
			if !errors.Is(err, errScheduledRecordInvalid) || gen != 0 {
				t.Fatalf("badPin[%d] = (%d, %v), want (0, errScheduledRecordInvalid)", i, gen, err)
			}
			assertNoStoreCalls(t, store)
		}

		for _, badBlob := range [][]byte{nil, {}, make([]byte, maxScheduledCiphertextBytes+1)} {
			store := newRecordingScheduledStore()
			gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, pin, badBlob, testScheduledCurrentOK)
			if !errors.Is(err, errScheduledRecordInvalid) || gen != 0 {
				t.Fatalf("badBlob len=%d -> (%d, %v), want (0, errScheduledRecordInvalid)", len(badBlob), gen, err)
			}
			assertNoStoreCalls(t, store)
		}
	})
}

func TestScheduledRecordShortChangedAndEmptyCiphertext(t *testing.T) {
	job, plaintext, pin, _, protector, protected := newTestScheduledFixture(t)
	emptySealed, err := protector.seal(job, scheduledRecordName(job.batchID), []byte{})
	if err != nil {
		t.Fatalf("seal empty plaintext: %v", err)
	}

	flippedHead := bytes.Clone(protected)
	flippedHead[0] ^= 0x01
	flippedTail := bytes.Clone(protected)
	flippedTail[len(flippedTail)-1] ^= 0x80

	cases := []struct {
		name string
		blob []byte
		pin  loadrun.JobPin
	}{
		{"raw plaintext", bytes.Clone(plaintext), pin},
		{"short prefix", bytes.Clone(protected[:4]), pin},
		{"truncated tail", bytes.Clone(protected[:len(protected)-1]), pin},
		{"flipped header byte", flippedHead, pin},
		{"flipped tail byte", flippedTail, pin},
		{"sealed empty plaintext", emptySealed, loadrun.JobPin{
			Format: loadrun.RecordedRestricted,
			Digest: sha256.Sum256([]byte{}),
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newRecordingScheduledStore()
			gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, tc.pin, tc.blob, testScheduledCurrentOK)
			if !errors.Is(err, errScheduledRecordAuth) || gen != 0 {
				t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordAuth)", gen, err)
			}
			assertOpaqueError(t, err, string(plaintext), "synthetic-secret-payload")
			assertNoStoreCalls(t, store)

			// Same invalid blob in store must be refused on read with no fallback.
			store.storeDirect(scheduledRecordName(job.batchID), tc.blob, 3)
			frame, readGen, err := readScheduledRecord(testScheduledContext(t), store, protector, job, testScheduledCurrentOK)
			if !errors.Is(err, errScheduledRecordAuth) || frame != nil || readGen != 0 {
				t.Fatalf("read = (%v, %d, %v), want (nil, 0, errScheduledRecordAuth)", frame, readGen, err)
			}
			assertOpaqueError(t, err, string(plaintext), "synthetic-secret-payload")
		})
	}
}

func TestScheduledRecordWrongPlaintextDigest(t *testing.T) {
	job, plaintext, pin, _, protector, protected := newTestScheduledFixture(t)
	badPin := pin
	badPin.Digest[0] ^= 0x01

	store := newRecordingScheduledStore()
	gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, badPin, protected, testScheduledCurrentOK)
	if !errors.Is(err, errScheduledRecordDigest) || gen != 0 {
		t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordDigest)", gen, err)
	}
	assertOpaqueError(t, err, string(plaintext), "synthetic-secret-payload")
	assertNoStoreCalls(t, store)
}

func TestScheduledRecordGenerationAndUnexpectedEcho(t *testing.T) {
	job, _, pin, _, protector, protected := newTestScheduledFixture(t)
	name := scheduledRecordName(job.batchID)

	altered := bytes.Clone(protected)
	altered[len(altered)-1] ^= 0x01

	putCases := []struct {
		name string
		obj  StoredObject
	}{
		{"zero generation", StoredObject{Name: name, Data: bytes.Clone(protected), Generation: 0}},
		{"negative generation", StoredObject{Name: name, Data: bytes.Clone(protected), Generation: -2}},
		{"wrong name", StoredObject{Name: "scheduled/other/admission", Data: bytes.Clone(protected), Generation: 1}},
		{"altered data echo", StoredObject{Name: name, Data: altered, Generation: 1}},
		{"empty non-nil data echo", StoredObject{Name: name, Data: []byte{}, Generation: 1}},
	}

	for _, tc := range putCases {
		t.Run("persist/"+tc.name, func(t *testing.T) {
			store := newRecordingScheduledStore()
			store.onPut = func(_ context.Context, _ string, _ []byte, _ PutCondition) (StoredObject, error, bool) {
				return tc.obj, nil, true
			}
			gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, pin, protected, testScheduledCurrentOK)
			if !errors.Is(err, errScheduledRecordCommitCheck) || gen != 0 {
				t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordCommitCheck)", gen, err)
			}
			puts, gets, deletes, lists := store.counts()
			if puts != 1 || gets != 0 || deletes != 0 || lists != 0 {
				t.Fatalf("counts = (%d,%d,%d,%d), want (1,0,0,0)", puts, gets, deletes, lists)
			}
		})
	}

	readCases := []struct {
		name    string
		obj     StoredObject
		getErr  error
		wantErr error
	}{
		{"not found", StoredObject{}, ErrNotFound, errScheduledRecordNotFound},
		{"store error", StoredObject{}, errors.New("secret-get-failure-detail"), errScheduledRecordStore},
		{"zero generation", StoredObject{Name: name, Data: bytes.Clone(protected), Generation: 0}, nil, errScheduledRecordStore},
		{"negative generation", StoredObject{Name: name, Data: bytes.Clone(protected), Generation: -1}, nil, errScheduledRecordStore},
		{"wrong name", StoredObject{Name: "other/name", Data: bytes.Clone(protected), Generation: 1}, nil, errScheduledRecordStore},
		{"empty data", StoredObject{Name: name, Data: nil, Generation: 1}, nil, errScheduledRecordStore},
		{"oversized data", StoredObject{Name: name, Data: make([]byte, maxScheduledCiphertextBytes+1), Generation: 1}, nil, errScheduledRecordStore},
	}

	for _, tc := range readCases {
		t.Run("read/"+tc.name, func(t *testing.T) {
			store := newRecordingScheduledStore()
			store.onGet = func(_ context.Context, _ string) (StoredObject, error, bool) {
				return tc.obj, tc.getErr, true
			}
			frame, gen, err := readScheduledRecord(testScheduledContext(t), store, protector, job, testScheduledCurrentOK)
			if !errors.Is(err, tc.wantErr) || frame != nil || gen != 0 {
				t.Fatalf("read = (%v, %d, %v), want (nil, 0, %v)", frame, gen, err, tc.wantErr)
			}
			assertOpaqueError(t, err, "secret-get-failure-detail")
			puts, gets, deletes, lists := store.counts()
			if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
				t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
			}
		})
	}
}

func TestScheduledRecordMissingCommit(t *testing.T) {
	job, _, pin, _, protector, protected := newTestScheduledFixture(t)
	store := newRecordingScheduledStore()
	store.onPut = func(_ context.Context, name string, data []byte, _ PutCondition) (StoredObject, error, bool) {
		// Claim success without committing object into the store.
		return StoredObject{Name: name, Data: bytes.Clone(data), Generation: 7}, nil, true
	}

	gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, pin, protected, testScheduledCurrentOK)
	if !errors.Is(err, errScheduledRecordCommitCheck) || gen != 0 {
		t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordCommitCheck)", gen, err)
	}
	puts, gets, deletes, lists := store.counts()
	if puts != 1 || gets != 1 || deletes != 0 || lists != 0 {
		t.Fatalf("counts = (%d,%d,%d,%d), want (1,1,0,0)", puts, gets, deletes, lists)
	}
}

func TestScheduledRecordRejectedOrLostWriteReply(t *testing.T) {
	t.Run("rejected write", func(t *testing.T) {
		job, _, pin, _, protector, protected := newTestScheduledFixture(t)
		store := newRecordingScheduledStore()
		store.onPut = func(_ context.Context, _ string, _ []byte, _ PutCondition) (StoredObject, error, bool) {
			return StoredObject{}, errors.New("secret-backend-refused-500"), true
		}

		gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordStore) || gen != 0 {
			t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordStore)", gen, err)
		}
		assertOpaqueError(t, err, "secret-backend-refused-500")
		puts, gets, deletes, lists := store.counts()
		if puts != 1 || gets != 0 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (1,0,0,0)", puts, gets, deletes, lists)
		}
	})

	t.Run("lost write reply after successful store", func(t *testing.T) {
		job, plaintext, pin, keys, writer, protected := newTestScheduledFixture(t)
		store := newRecordingScheduledStore()
		store.onPut = func(_ context.Context, name string, data []byte, _ PutCondition) (StoredObject, error, bool) {
			store.storeDirect(name, data, 1)
			return StoredObject{}, errors.New("secret-timeout-after-commit"), true
		}

		gen, err := persistScheduledRecord(testScheduledContext(t), store, writer, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordStore) || gen != 0 {
			t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordStore)", gen, err)
		}
		assertOpaqueError(t, err, "secret-timeout-after-commit")
		puts, gets, deletes, lists := store.counts()
		if puts != 1 || gets != 0 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (1,0,0,0)", puts, gets, deletes, lists)
		}
		assertStoreHasNoPlaintext(t, store, plaintext)

		// Data was not deleted or overwritten; another boot can recover it.
		reader := &heldProtector{keys: keys}
		got, readGen, err := readScheduledRecord(testScheduledContext(t), store, reader, newTestScheduledJob(), testScheduledCurrentOK)
		if err != nil || readGen != 1 || !bytes.Equal(got, plaintext) {
			t.Fatalf("recovery read = (%v, %d, %v), want plaintext at gen 1", got, readGen, err)
		}
		clear(got)
	})
}

func TestScheduledRecordReadChangedAfterWrite(t *testing.T) {
	job, _, pin, _, protector, protected := newTestScheduledFixture(t)
	name := scheduledRecordName(job.batchID)

	mutated := bytes.Clone(protected)
	mutated[len(mutated)-1] ^= 0x04

	cases := []struct {
		name   string
		obj    StoredObject
		getErr error
	}{
		{"changed bytes", StoredObject{Name: name, Data: mutated, Generation: 1}, nil},
		{"changed generation", StoredObject{Name: name, Data: bytes.Clone(protected), Generation: 2}, nil},
		{"changed name", StoredObject{Name: "scheduled/other/admission", Data: bytes.Clone(protected), Generation: 1}, nil},
		{"get error", StoredObject{}, errors.New("secret-readback-err")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newRecordingScheduledStore()
			store.onGet = func(_ context.Context, _ string) (StoredObject, error, bool) {
				return tc.obj, tc.getErr, true
			}
			gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, pin, protected, testScheduledCurrentOK)
			if !errors.Is(err, errScheduledRecordCommitCheck) || gen != 0 {
				t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordCommitCheck)", gen, err)
			}
			assertOpaqueError(t, err, "secret-readback-err")
			puts, gets, deletes, lists := store.counts()
			if puts != 1 || gets != 1 || deletes != 0 || lists != 0 {
				t.Fatalf("counts = (%d,%d,%d,%d), want (1,1,0,0)", puts, gets, deletes, lists)
			}
		})
	}
}

func TestScheduledRecordWithdrawalAtBoundaries(t *testing.T) {
	t.Run("current withdrawal on persist boundaries", func(t *testing.T) {
		job, _, pin, _, protector, protected := newTestScheduledFixture(t)
		cases := []struct {
			failAt   int
			wantPuts int
			wantGets int
		}{
			{failAt: 1, wantPuts: 0, wantGets: 0}, // before open
			{failAt: 2, wantPuts: 0, wantGets: 0}, // after open, before put
			{failAt: 3, wantPuts: 1, wantGets: 0}, // after put, before get
			{failAt: 4, wantPuts: 1, wantGets: 1}, // after get, before return
		}

		for _, tc := range cases {
			store := newRecordingScheduledStore()
			calls := 0
			current := func() error {
				calls++
				if calls == tc.failAt {
					return errors.New("secret-worker-withdrawn")
				}
				return nil
			}
			gen, err := persistScheduledRecord(testScheduledContext(t), store, protector, job, pin, protected, current)
			if !errors.Is(err, errScheduledRecordInactive) || gen != 0 {
				t.Fatalf("failAt=%d persist = (%d, %v), want (0, errScheduledRecordInactive)", tc.failAt, gen, err)
			}
			assertOpaqueError(t, err, "secret-worker-withdrawn")
			puts, gets, deletes, lists := store.counts()
			if puts != tc.wantPuts || gets != tc.wantGets || deletes != 0 || lists != 0 {
				t.Fatalf("failAt=%d counts = (%d,%d,%d,%d), want (%d,%d,0,0)", tc.failAt, puts, gets, deletes, lists, tc.wantPuts, tc.wantGets)
			}
		}
	})

	t.Run("current withdrawal on read boundaries", func(t *testing.T) {
		job, _, _, _, protector, protected := newTestScheduledFixture(t)
		cases := []struct {
			failAt   int
			wantGets int
		}{
			{failAt: 1, wantGets: 0}, // before get
			{failAt: 2, wantGets: 1}, // after get, before open
			{failAt: 3, wantGets: 1}, // after open, before return
		}

		for _, tc := range cases {
			store := newRecordingScheduledStore()
			store.storeDirect(scheduledRecordName(job.batchID), protected, 4)
			calls := 0
			current := func() error {
				calls++
				if calls == tc.failAt {
					return errors.New("secret-read-withdrawn")
				}
				return nil
			}
			frame, gen, err := readScheduledRecord(testScheduledContext(t), store, protector, job, current)
			if !errors.Is(err, errScheduledRecordInactive) || frame != nil || gen != 0 {
				t.Fatalf("failAt=%d read = (%v, %d, %v), want (nil, 0, errScheduledRecordInactive)", tc.failAt, frame, gen, err)
			}
			assertOpaqueError(t, err, "secret-read-withdrawn")
			puts, gets, deletes, lists := store.counts()
			if puts != 0 || gets != tc.wantGets || deletes != 0 || lists != 0 {
				t.Fatalf("failAt=%d counts = (%d,%d,%d,%d), want (0,%d,0,0)", tc.failAt, puts, gets, deletes, lists, tc.wantGets)
			}
		}
	})

	t.Run("sendcheck withdrawal before and during store calls", func(t *testing.T) {
		job, _, pin, _, protector, protected := newTestScheduledFixture(t)

		// Before call.
		store := newRecordingScheduledStore()
		ctx := sendcheck.With(t.Context(), func() error { return errors.New("secret-sendcheck-denied") })
		gen, err := persistScheduledRecord(ctx, store, protector, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || gen != 0 {
			t.Fatalf("persist denied sendcheck = (%d, %v)", gen, err)
		}
		assertOpaqueError(t, err, "secret-sendcheck-denied")
		assertNoStoreCalls(t, store)

		// Withdrawn during Put: post-Put Get must not run.
		store = newRecordingScheduledStore()
		withdrawn := false
		ctx = sendcheck.With(t.Context(), func() error {
			if withdrawn {
				return errors.New("secret-sendcheck-mid-put")
			}
			return nil
		})
		store.onPut = func(_ context.Context, name string, data []byte, _ PutCondition) (StoredObject, error, bool) {
			withdrawn = true
			store.storeDirect(name, data, 1)
			return StoredObject{Name: name, Data: bytes.Clone(data), Generation: 1}, nil, true
		}
		gen, err = persistScheduledRecord(ctx, store, protector, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || gen != 0 {
			t.Fatalf("persist withdrawn in Put = (%d, %v)", gen, err)
		}
		assertOpaqueError(t, err, "secret-sendcheck-mid-put")
		puts, gets, deletes, lists := store.counts()
		if puts != 1 || gets != 0 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (1,0,0,0)", puts, gets, deletes, lists)
		}

		// Withdrawn during post-Put Get: must fail closed and return 0.
		store = newRecordingScheduledStore()
		withdrawn = false
		ctx = sendcheck.With(t.Context(), func() error {
			if withdrawn {
				return errors.New("secret-sendcheck-mid-post-get")
			}
			return nil
		})
		store.onGet = func(_ context.Context, name string) (StoredObject, error, bool) {
			withdrawn = true
			return StoredObject{Name: name, Data: bytes.Clone(protected), Generation: 1}, nil, true
		}
		gen, err = persistScheduledRecord(ctx, store, protector, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || gen != 0 {
			t.Fatalf("persist withdrawn in post-Put Get = (%d, %v)", gen, err)
		}
		assertOpaqueError(t, err, "secret-sendcheck-mid-post-get")
		puts, gets, deletes, lists = store.counts()
		if puts != 1 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (1,1,0,0)", puts, gets, deletes, lists)
		}

		// Withdrawn during read Get: open must not succeed.
		store = newRecordingScheduledStore()
		store.storeDirect(scheduledRecordName(job.batchID), protected, 2)
		withdrawn = false
		readCtx := sendcheck.With(t.Context(), func() error {
			if withdrawn {
				return errors.New("secret-sendcheck-mid-get")
			}
			return nil
		})
		store.onGet = func(_ context.Context, name string) (StoredObject, error, bool) {
			withdrawn = true
			return StoredObject{Name: name, Data: bytes.Clone(protected), Generation: 2}, nil, true
		}
		frame, readGen, err := readScheduledRecord(readCtx, store, protector, job, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || frame != nil || readGen != 0 {
			t.Fatalf("read withdrawn in Get = (%v, %d, %v)", frame, readGen, err)
		}
		assertOpaqueError(t, err, "secret-sendcheck-mid-get")
	})
}

func TestScheduledRecordCanceledContext(t *testing.T) {
	job, _, pin, _, protector, protected := newTestScheduledFixture(t)

	t.Run("pre-canceled", func(t *testing.T) {
		baseCtx, cancel := context.WithCancel(t.Context())
		cancel()
		ctx := sendcheck.With(baseCtx, func() error { return nil })

		store := newRecordingScheduledStore()
		gen, err := persistScheduledRecord(ctx, store, protector, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || gen != 0 {
			t.Fatalf("persist canceled = (%d, %v)", gen, err)
		}
		assertNoStoreCalls(t, store)

		frame, gen, err := readScheduledRecord(ctx, store, protector, job, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || frame != nil || gen != 0 {
			t.Fatalf("read canceled = (%v, %d, %v)", frame, gen, err)
		}
		assertNoStoreCalls(t, store)
	})

	t.Run("canceled during put stops before get", func(t *testing.T) {
		baseCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ctx := sendcheck.With(baseCtx, func() error { return nil })

		store := newRecordingScheduledStore()
		store.onPut = func(_ context.Context, name string, data []byte, _ PutCondition) (StoredObject, error, bool) {
			cancel()
			store.storeDirect(name, data, 1)
			return StoredObject{Name: name, Data: bytes.Clone(data), Generation: 1}, nil, true
		}

		gen, err := persistScheduledRecord(ctx, store, protector, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || gen != 0 {
			t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordInactive)", gen, err)
		}
		puts, gets, deletes, lists := store.counts()
		if puts != 1 || gets != 0 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (1,0,0,0)", puts, gets, deletes, lists)
		}
	})

	t.Run("canceled during post-put get", func(t *testing.T) {
		baseCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ctx := sendcheck.With(baseCtx, func() error { return nil })

		store := newRecordingScheduledStore()
		store.onGet = func(_ context.Context, name string) (StoredObject, error, bool) {
			cancel()
			return StoredObject{Name: name, Data: bytes.Clone(protected), Generation: 1}, nil, true
		}

		gen, err := persistScheduledRecord(ctx, store, protector, job, pin, protected, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || gen != 0 {
			t.Fatalf("persist = (%d, %v), want (0, errScheduledRecordInactive)", gen, err)
		}
		puts, gets, deletes, lists := store.counts()
		if puts != 1 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (1,1,0,0)", puts, gets, deletes, lists)
		}
	})

	t.Run("canceled during read get", func(t *testing.T) {
		baseCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ctx := sendcheck.With(baseCtx, func() error { return nil })

		store := newRecordingScheduledStore()
		store.storeDirect(scheduledRecordName(job.batchID), protected, 5)
		store.onGet = func(_ context.Context, name string) (StoredObject, error, bool) {
			cancel()
			return StoredObject{Name: name, Data: bytes.Clone(protected), Generation: 5}, nil, true
		}

		frame, gen, err := readScheduledRecord(ctx, store, protector, job, testScheduledCurrentOK)
		if !errors.Is(err, errScheduledRecordInactive) || frame != nil || gen != 0 {
			t.Fatalf("read = (%v, %d, %v), want (nil, 0, errScheduledRecordInactive)", frame, gen, err)
		}
		puts, gets, deletes, lists := store.counts()
		if puts != 0 || gets != 1 || deletes != 0 || lists != 0 {
			t.Fatalf("counts = (%d,%d,%d,%d), want (0,1,0,0)", puts, gets, deletes, lists)
		}
	})
}

func TestScheduledRecordDuplicateAndNoOverwrite(t *testing.T) {
	job, plaintext, pin, keys, writer, protected1 := newTestScheduledFixture(t)
	store := newRecordingScheduledStore()
	ctx := testScheduledContext(t)

	gen1, err := persistScheduledRecord(ctx, store, writer, job, pin, protected1, testScheduledCurrentOK)
	if err != nil || gen1 != 1 {
		t.Fatalf("first persist = (%d, %v), want (1, nil)", gen1, err)
	}

	// Second sealed ciphertext for the same job must fail create-only without overwrite or delete.
	protected2, err := writer.seal(job, scheduledRecordName(job.batchID), plaintext)
	if err != nil {
		t.Fatalf("second seal: %v", err)
	}
	gen2, err := persistScheduledRecord(ctx, store, writer, job, pin, protected2, testScheduledCurrentOK)
	if !errors.Is(err, errScheduledRecordExists) || gen2 != 0 {
		t.Fatalf("duplicate persist = (%d, %v), want (0, errScheduledRecordExists)", gen2, err)
	}

	puts, gets, deletes, lists := store.counts()
	if puts != 2 || gets != 1 || deletes != 0 || lists != 0 {
		t.Fatalf("counts = (%d,%d,%d,%d), want (2,1,0,0)", puts, gets, deletes, lists)
	}
	if store.puts[1].condition.Generation != 0 {
		t.Fatalf("second put condition = %+v, want create-only Generation 0", store.puts[1].condition)
	}

	// Original generation 1 ciphertext must remain untouched.
	storedObj := store.objects[scheduledRecordName(job.batchID)]
	if storedObj.Generation != 1 || !bytes.Equal(storedObj.Data, protected1) {
		t.Fatal("duplicate persist modified original stored object")
	}
	assertStoreHasNoPlaintext(t, store, plaintext)

	reader := &heldProtector{keys: keys}
	got, readGen, err := readScheduledRecord(testScheduledContext(t), store, reader, newTestScheduledJob(), testScheduledCurrentOK)
	if err != nil || readGen != 1 || !bytes.Equal(got, plaintext) {
		t.Fatalf("read after duplicate = (%v, %d, %v), want original plaintext at gen 1", got, readGen, err)
	}
	clear(got)
}

func TestScheduledRecordCanceledDuringStoragePermission(t *testing.T) {
	for _, mode := range []string{"read", "write"} {
		t.Run(mode, func(t *testing.T) {
			job, _, pin, _, protector, protected := newTestScheduledFixture(t)
			store := newRecordingScheduledStore()
			ctx, cancel := context.WithCancel(testScheduledContext(t))
			defer cancel()
			current := func() error { cancel(); return nil }
			var err error
			if mode == "read" {
				_, _, err = readScheduledRecord(ctx, store, protector, job, current)
			} else {
				_, err = persistScheduledRecord(ctx, store, protector, job, pin, protected, current)
			}
			if !errors.Is(err, errScheduledRecordInactive) {
				t.Fatal("accepted canceled authorization", err)
			}
			assertNoStoreCalls(t, store)
		})
	}
}

func TestScheduledRecordMissingEchoAndMissingCommit(t *testing.T) {
	job, _, pin, _, writer, protected := newTestScheduledFixture(t)
	store := newRecordingScheduledStore()
	store.onPut = func(_ context.Context, name string, data []byte, _ PutCondition) (StoredObject, error, bool) {
		return StoredObject{Name: name, Generation: 9}, nil, true
	}
	gen, err := persistScheduledRecord(testScheduledContext(t), store, writer, job, pin, protected, testScheduledCurrentOK)
	if !errors.Is(err, errScheduledRecordCommitCheck) || gen != 0 {
		t.Fatal("unconfirmed generation")
	}
	if p, g, d, l := store.counts(); p != 1 || g != 1 || d != 0 || l != 0 {
		t.Fatal("expected one creation and one verification")
	}
}
