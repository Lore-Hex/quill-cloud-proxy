package batch

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// unknownSchema is a record schema no image knows, used by tests that check
// unknown-schema pass-over and refusal.
const unknownSchema = sealedfmt.RecordSchema + 1

func schema2ManagedManifest(id, owner string, epoch format3.EpochID, createdAt int64, sealed bool) sealedfmt.Manifest {
	m := sealedfmt.Manifest{
		BatchID:       id,
		Kind:          format3.KindManaged,
		Sealed:        sealed,
		Owner:         owner,
		Endpoint:      "/v1/chat/completions",
		Model:         "openai/gpt-4o-mini",
		Count:         2,
		CreatedAt:     createdAt,
		DeadlineBound: createdAt + 86400,
		Epoch:         epoch,
		EndBound:      createdAt + 86400 + 3600,
	}
	if sealed {
		var headerHash [sealedfmt.HashSize]byte
		headerHash[0] = 0x11
		headerHash[31] = 0x22
		m.Seal = &sealedfmt.ManifestSeal{
			HeaderHash:  headerHash,
			ResultSuite: sealedfmt.SuiteX25519,
			ResultKey:   bytes.Repeat([]byte{9}, 32),
		}
	}
	return m
}

func sealSchema2Manifest(t *testing.T, p *heldProtector, m sealedfmt.Manifest, name string) ([]byte, *heldJob) {
	t.Helper()
	return sealSchema2ManifestAs(t, p, m, m.BatchID, m.Epoch, name)
}

// sealSchema2ManifestAs stores m as the manifest of a batch id and under an
// epoch that need not be the ones m names itself.
func sealSchema2ManifestAs(
	t *testing.T, p *heldProtector, m sealedfmt.Manifest, batchID string, epoch format3.EpochID, name string,
) ([]byte, *heldJob) {
	t.Helper()
	plaintext, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	aad, err := format3.ManifestKeyAAD(batchID)
	if err != nil {
		t.Fatal(err)
	}
	dek := make([]byte, format3.DEKSize)
	defer clear(dek)
	if err := p.readRandom(dek); err != nil {
		t.Fatal(err)
	}
	stored, err := p.sealUnder(epoch, dek, aad, batchID, name, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	job := &heldJob{
		batchID:      m.BatchID,
		schema:       sealedfmt.RecordSchema,
		epoch:        m.Epoch,
		manifest:     m.Common(),
		manifestHash: format3.ManifestHash(plaintext),
		sealed:       m.Sealed,
		endBound:     m.EndBound,
		seal:         copyManifestSeal(m.Seal),
		owner:        m.Owner,
	}
	return stored, job
}

func TestKnownSchema(t *testing.T) {
	cases := []struct {
		name   string
		schema int64
		want   bool
	}{
		{"schema 1", format3.RecordSchema, true},
		{"schema 2", sealedfmt.RecordSchema, true},
		{"zero", 0, false},
		{"schema 3", unknownSchema, false},
		{"negative", -1, false},
		{"very large", 1 << 53, false},
	}
	for _, tc := range cases {
		if got := knownSchema(tc.schema); got != tc.want {
			t.Errorf("%s (%d): knownSchema = %v, want %v", tc.name, tc.schema, got, tc.want)
		}
	}
}

func TestOpenJobSchema2SealedManaged(t *testing.T) {
	keys := newFakeHeldKeys(heldTestEpoch)
	writer := &heldProtector{keys: keys}
	manifestName := manifestObjectName(heldTestID)
	activeName := activeJobName(heldTestID)

	m := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
	storedManifest, wantJob := sealSchema2Manifest(t, writer, m, manifestName)
	record := []byte(`{"id":"` + heldTestID + `","status":"validating","sealed":true,"end_bound":1800090000}`)
	storedRecord, err := writer.sealRecord(wantJob, activeName, record)
	if err != nil {
		t.Fatal(err)
	}

	reader := &heldProtector{keys: keys}
	fetches := 0
	gotJob, gotRecord, err := reader.openJob(context.Background(), heldTestID, activeName, manifestName, storedRecord, fetchBytes(storedManifest, &fetches))
	if err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Errorf("fetches = %d, want 1", fetches)
	}
	if gotJob.schema != sealedfmt.RecordSchema || !gotJob.sealed || gotJob.endBound != m.EndBound {
		t.Fatalf("schema2 context fields: schema=%d sealed=%v endBound=%d", gotJob.schema, gotJob.sealed, gotJob.endBound)
	}
	if !reflect.DeepEqual(gotJob.seal, m.Seal) {
		t.Errorf("seal = %+v, want %+v", gotJob.seal, m.Seal)
	}
	if !reflect.DeepEqual(gotJob, wantJob) {
		t.Errorf("opened = %+v, want %+v", gotJob, wantJob)
	}
	if !bytes.Equal(gotRecord, record) {
		t.Errorf("record = %q, want %q", gotRecord, record)
	}

	// Mutating the returned context's result key does not affect what is kept
	// in memory, nor does mutating a caller context affect the job context.
	gotJob.seal.ResultKey[0] ^= 0xff
	again, _, err := reader.openJob(context.Background(), heldTestID, activeName, manifestName, storedRecord, fetchBytes(storedManifest, &fetches))
	if err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Errorf("cached open fetched %d times, want 1", fetches)
	}
	if !reflect.DeepEqual(again.seal, m.Seal) {
		t.Errorf("kept seal changed with caller's copy: %+v", again.seal)
	}
	callerCtx, isOwner := again.forCaller(heldTestOwner)
	if !isOwner || callerCtx.schema != sealedfmt.RecordSchema || !callerCtx.sealed || callerCtx.endBound != m.EndBound || !reflect.DeepEqual(callerCtx.seal, m.Seal) {
		t.Fatalf("forCaller = %+v, owner=%v", callerCtx, isOwner)
	}
	callerCtx.seal.ResultKey[0] ^= 0xaa
	if !reflect.DeepEqual(again.seal, m.Seal) {
		t.Errorf("job seal changed with caller context: %+v", again.seal)
	}

	// The same holds for a context that came out of memory: a third open
	// does not see what was done to the second.
	again.seal.ResultKey[0] ^= 0x55
	third, _, err := reader.openJob(context.Background(), heldTestID, activeName, manifestName, storedRecord, fetchBytes(storedManifest, &fetches))
	if err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Errorf("third open fetched %d times, want 1", fetches)
	}
	if !reflect.DeepEqual(third.seal, m.Seal) {
		t.Errorf("kept seal changed with the copy a kept manifest gave out: %+v", third.seal)
	}
}

func TestOpenJobSchemaAndManifestVersionMustMatch(t *testing.T) {
	keys := newFakeHeldKeys(heldTestEpoch)
	writer := &heldProtector{keys: keys}
	manifestName := manifestObjectName(heldTestID)
	activeName := activeJobName(heldTestID)
	record := []byte(`{"id":"` + heldTestID + `","status":"validating"}`)

	v1Manifest, v1Job, err := writer.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
	if err != nil {
		t.Fatal(err)
	}
	v1Env, err := writer.sealRecord(v1Job, activeName, record)
	if err != nil {
		t.Fatal(err)
	}

	v2Manifest, v2Job := sealSchema2Manifest(t, writer, schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true), manifestName)
	v2Env, err := writer.sealRecord(v2Job, activeName, record)
	if err != nil {
		t.Fatal(err)
	}

	// Valid envelopes whose schema differs from the manifest version they name.
	schema2ForV1Job := *v1Job
	schema2ForV1Job.schema = sealedfmt.RecordSchema
	schema2OnV1, err := writer.sealRecord(&schema2ForV1Job, activeName, record)
	if err != nil {
		t.Fatal(err)
	}
	schema1ForV2Job := *v2Job
	schema1ForV2Job.schema = format3.RecordSchema
	schema1OnV2, err := writer.sealRecord(&schema1ForV2Job, activeName, record)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		manifest []byte
		warmEnv  []byte
		testEnv  []byte
	}{
		{"schema 2 envelope beside v1 manifest, nothing kept", v1Manifest, nil, schema2OnV1},
		{"schema 2 envelope beside v1 manifest, v1 kept", v1Manifest, v1Env, schema2OnV1},
		{"schema 1 envelope beside v2 manifest, nothing kept", v2Manifest, nil, schema1OnV2},
		{"schema 1 envelope beside v2 manifest, v2 kept", v2Manifest, v2Env, schema1OnV2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := &heldProtector{keys: keys}
			fetches := 0
			fetch := fetchBytes(tc.manifest, &fetches)
			if tc.warmEnv != nil {
				if _, _, err := reader.openJob(context.Background(), heldTestID, activeName, manifestName, tc.warmEnv, fetch); err != nil {
					t.Fatalf("warm-up open: %v", err)
				}
				if fetches != 1 {
					t.Fatalf("warm-up fetches = %d, want 1", fetches)
				}
			}
			job, gotRecord, err := reader.openJob(context.Background(), heldTestID, activeName, manifestName, tc.testEnv, fetch)
			var failed *heldCheckError
			if !errors.As(err, &failed) || failed.check != 2 || job != nil || gotRecord != nil {
				t.Errorf("got job=%v record=%q err=%v; want check 2 failure", job, gotRecord, err)
			}
			// Cold cases read the store once; kept cases must not read the store again.
			if fetches != 1 {
				t.Errorf("fetches = %d, want 1", fetches)
			}
		})
	}
}

func TestSealRecordUsesContextSchemaAndRefusesUnknown(t *testing.T) {
	keys := newFakeHeldKeys(heldTestEpoch)
	protector := &heldProtector{keys: keys}
	activeName := activeJobName(heldTestID)
	manifestName := manifestObjectName(heldTestID)
	record := []byte(`{"id":"` + heldTestID + `","status":"validating"}`)

	_, v1Job, err := protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
	if err != nil {
		t.Fatal(err)
	}
	_, v2Job := sealSchema2Manifest(t, protector, schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true), manifestName)

	for _, tc := range []struct {
		name   string
		job    *heldJob
		schema int64
	}{
		{"schema 1 context", v1Job, format3.RecordSchema},
		{"schema 2 context", v2Job, sealedfmt.RecordSchema},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := protector.sealRecord(tc.job, activeName, record)
			if err != nil {
				t.Fatal(err)
			}
			env, ok := format3.ParseEnvelope(sealed)
			if !ok {
				t.Fatal("sealRecord did not return an envelope")
			}
			if env.Schema != tc.schema {
				t.Errorf("envelope schema = %d, want %d", env.Schema, tc.schema)
			}
			if !bytes.Equal(env.Record, record) {
				t.Errorf("envelope record = %q, want %q", env.Record, record)
			}
			if err := protector.checkRecordMAC(context.Background(), activeName, env); err != nil {
				t.Errorf("checkRecordMAC: %v", err)
			}
		})
	}

	for _, tc := range []struct {
		name   string
		schema int64
	}{
		{"schema 0", 0},
		{"schema 3", unknownSchema},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := *v1Job
			bad.schema = tc.schema
			_, _, _, macsBefore := keys.counts()
			sealed, err := protector.sealRecord(&bad, activeName, record)
			if !errors.Is(err, errHeldKeyOperation) || sealed != nil {
				t.Errorf("got sealed=%q err=%v; want nil, errHeldKeyOperation", sealed, err)
			}
			if _, _, _, macs := keys.counts(); macs != macsBefore {
				t.Errorf("MAC was called %d times for refused schema %d", macs-macsBefore, tc.schema)
			}
		})
	}
}

func TestSchema2ManifestIsCheckedForWhatItSays(t *testing.T) {
	// As for a schema 1 manifest: one that opens under the epoch and has the
	// hash the record names still has to name the batch id asked for and
	// that epoch.
	f := newHeldFixture(t)
	name := manifestObjectName(heldTestID)
	encode := func(id string, epoch format3.EpochID) []byte {
		t.Helper()
		plaintext, err := schema2ManagedManifest(id, heldTestOwner, epoch, 1800000000, true).Encode()
		if err != nil {
			t.Fatal(err)
		}
		return plaintext
	}
	open := func(plaintext []byte) (heldOpenedManifest, error) {
		t.Helper()
		stored, hash := wrongManifest(t, f.keys, heldTestEpoch, heldTestID, name, plaintext)
		return f.fresh().manifestForSchema(context.Background(), heldTestID, name, sealedfmt.RecordSchema, heldTestEpoch, hash, fetchBytes(stored, nil))
	}

	good := encode(heldTestID, heldTestEpoch)
	opened, err := open(good)
	if err != nil {
		t.Fatalf("the helper's own good manifest does not open: %v", err)
	}
	if opened.schema != sealedfmt.RecordSchema || opened.manifest.BatchID != heldTestID || opened.manifest.Epoch != heldTestEpoch || !opened.sealed {
		t.Fatalf("opened = %+v", opened)
	}

	cases := map[string][]byte{
		"it names another batch id": encode(heldOtherID, heldTestEpoch),
		"it names another epoch":    encode(heldTestID, heldOtherEpoch),
		"it is not a manifest":      []byte(`{"v":2}`),
		"it has a space at the end": append(bytes.Clone(good), ' '),
	}
	for label, plaintext := range cases {
		opened, err := open(plaintext)
		var failed *heldCheckError
		if !errors.As(err, &failed) || failed.check != 2 {
			t.Errorf("%s: %v", label, err)
		}
		if !reflect.DeepEqual(opened, heldOpenedManifest{}) {
			t.Errorf("%s: something of the manifest came back: %+v", label, opened)
		}
	}
}

func TestSchema2RecordEnvelopeNamesItsManifestsVersion(t *testing.T) {
	// The two numbers are on disk beside every job, and a record's is the
	// "v" of the manifest it stands beside. Neither moves with a constant.
	if format3.RecordSchema != 1 || sealedfmt.RecordSchema != 2 {
		t.Fatalf("record schemas = %d and %d", format3.RecordSchema, sealedfmt.RecordSchema)
	}
	protector := &heldProtector{keys: newFakeHeldKeys(heldTestEpoch)}
	manifestName := manifestObjectName(heldTestID)
	activeName := activeJobName(heldTestID)
	record := []byte(`{"id":"` + heldTestID + `","status":"validating"}`)

	m := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
	plaintext, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(plaintext, []byte(`{"v":2,"batch_id":"`)) {
		t.Errorf("a schema 2 manifest opens with %.24q", plaintext)
	}
	_, v2Job := sealSchema2Manifest(t, protector, m, manifestName)
	stored, err := protector.sealRecord(v2Job, activeName, record)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(stored, []byte(`{"format":3,"schema":2,"epoch":"`)) {
		t.Errorf("a schema 2 record envelope opens with %.36q", stored)
	}

	v1Plaintext, err := heldTestManifest(heldTestID, heldTestEpoch).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(v1Plaintext, []byte(`{"v":1,"batch_id":"`)) {
		t.Errorf("a schema 1 manifest opens with %.24q", v1Plaintext)
	}
	_, v1Job, err := protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
	if err != nil {
		t.Fatal(err)
	}
	stored, err = protector.sealRecord(v1Job, activeName, record)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(stored, []byte(`{"format":3,"schema":1,"epoch":"`)) {
		t.Errorf("a schema 1 record envelope opens with %.36q", stored)
	}
}

// unreadRandomness is a random source that nothing may read.
type unreadRandomness struct{ t *testing.T }

func (r unreadRandomness) Read([]byte) (int, error) {
	r.t.Error("the random source was read")
	return 0, errors.New("no randomness")
}

func TestSealAndOpenSealedManifest(t *testing.T) {
	keys := newFakeHeldKeys(heldTestEpoch, heldOtherEpoch)
	writer := &heldProtector{keys: keys}
	manifestName := manifestObjectName(heldTestID)
	activeName := activeJobName(heldTestID)

	poolTerms := &format3.PoolTerms{
		OrderID:         "ord_1",
		Grade:           "efficient",
		LimitBPS:        5000,
		LifetimeSeconds: 3600,
		OnDeadline:      "spot",
		MinPrivacy:      "confidential",
		MaxPrice:        "50%",
		FinishWithin:    "1h",
	}
	poolSealed := schema2ManagedManifest("batch_pool_00112233445566778899aabbccddeeff", heldTestOwner, heldTestEpoch, 1800000000, true)
	poolSealed.Kind = format3.KindPool
	poolSealed.DeadlineBound = poolSealed.CreatedAt + poolTerms.LifetimeSeconds + 3600
	poolSealed.Pool = poolTerms

	sealedWithoutSeal := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
	sealedWithoutSeal.Seal = nil

	managedWithPool := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
	managedWithPool.Pool = poolTerms

	// Each of these two differs from a sealed managed manifest in the one
	// member its name says, so that only the clause about that member can
	// refuse it.
	poolKindAlone := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
	poolKindAlone.Kind = format3.KindPool

	unsealedWithSeal := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
	unsealedWithSeal.Sealed = false

	// sealSealedManifest refuses non-sealed-managed manifests without any key operation.
	refused := []struct {
		name     string
		manifest sealedfmt.Manifest
	}{
		{"unsealed managed", schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, false)},
		{"sealed pool", poolSealed},
		{"sealed without Seal", sealedWithoutSeal},
		{"managed with Pool", managedWithPool},
		{"Pool kind without Pool terms", poolKindAlone},
		{"unsealed with a Seal", unsealedWithSeal},
	}
	for _, tc := range refused {
		t.Run("refuse/"+tc.name, func(t *testing.T) {
			askedBefore, wrapsBefore, unwrapsBefore, macsBefore := keys.counts()
			stored, job, err := writer.sealSealedManifest(tc.manifest, manifestName)
			if !errors.Is(err, errSealedManifest) || stored != nil || job != nil {
				t.Fatalf("got stored=%v job=%v err=%v; want nil, nil, errSealedManifest", stored != nil, job, err)
			}
			asked, wraps, unwraps, macs := keys.counts()
			if asked != askedBefore || wraps != wrapsBefore || unwraps != unwrapsBefore || macs != macsBefore {
				t.Errorf("key operations moved: (%d,%d,%d,%d) -> (%d,%d,%d,%d)",
					askedBefore, wrapsBefore, unwrapsBefore, macsBefore, asked, wraps, unwraps, macs)
			}
		})
	}

	// An epoch that may not be used is answered before the manifest gets a
	// key: nothing is read from the random source and nothing is wrapped.
	t.Run("refuse/epoch that may not be used", func(t *testing.T) {
		keys.setUsable(heldTestEpoch, false)
		defer keys.setUsable(heldTestEpoch, true)
		_, wrapsBefore, _, _ := keys.counts()
		strict := &heldProtector{keys: keys, rand: unreadRandomness{t}}
		manifest := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
		stored, job, err := strict.sealSealedManifest(manifest, manifestName)
		if !errors.Is(err, errHeldKeyUnavailable) || stored != nil || job != nil {
			t.Fatalf("got stored=%v job=%v err=%v; want nil, nil, errHeldKeyUnavailable", stored != nil, job, err)
		}
		if _, wraps, _, _ := keys.counts(); wraps != wrapsBefore {
			t.Errorf("wraps moved from %d to %d", wrapsBefore, wraps)
		}
	})

	// Round trip: write with sealSealedManifest, open with openSealedManifest
	// and with openJob, and verify caller/returned/cached independence.
	m := schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, true)
	origKey := bytes.Clone(m.Seal.ResultKey)
	storedManifest, writtenJob, err := writer.sealSealedManifest(m, manifestName)
	if err != nil {
		t.Fatalf("sealSealedManifest: %v", err)
	}
	// Mutating the caller's manifest changes neither the returned context nor
	// what the writer kept in memory.
	m.Seal.ResultKey[0] ^= 0xff
	if !bytes.Equal(writtenJob.seal.ResultKey, origKey) {
		t.Fatal("returned context shares result key with caller manifest")
	}

	record := []byte(`{"id":"` + heldTestID + `","status":"validating","sealed":true,"end_bound":1800090000}`)
	storedRecord, err := writer.sealRecord(writtenJob, activeName, record)
	if err != nil {
		t.Fatal(err)
	}

	// Open with openSealedManifest on a fresh protector.
	reader := &heldProtector{keys: keys}
	openedJob, err := reader.openSealedManifest(context.Background(), heldTestID, manifestName, heldTestEpoch, storedManifest)
	if err != nil {
		t.Fatalf("openSealedManifest: %v", err)
	}
	if !reflect.DeepEqual(openedJob, writtenJob) {
		t.Fatalf("openSealedManifest = %+v, want %+v", openedJob, writtenJob)
	}

	// openJob on a fresh protector yields the same context field by field.
	freshReader := &heldProtector{keys: keys}
	jobFromRecord, _, err := freshReader.openJob(context.Background(), heldTestID, activeName, manifestName, storedRecord, fetchBytes(storedManifest, nil))
	if err != nil {
		t.Fatalf("openJob: %v", err)
	}
	if !reflect.DeepEqual(jobFromRecord, writtenJob) {
		t.Fatalf("openJob = %+v, want %+v", jobFromRecord, writtenJob)
	}

	// Mutating the contexts returned by sealSealedManifest and
	// openSealedManifest does not affect what each protector kept in memory.
	writtenJob.seal.ResultKey[0] ^= 0xaa
	writerFetches := 0
	fromWriterCache, _, err := writer.openJob(context.Background(), heldTestID, activeName, manifestName, storedRecord, fetchBytes(storedManifest, &writerFetches))
	if err != nil {
		t.Fatalf("writer cached openJob: %v", err)
	}
	if writerFetches != 0 {
		t.Errorf("writer cached openJob fetched %d times, want 0", writerFetches)
	}
	if !bytes.Equal(fromWriterCache.seal.ResultKey, origKey) {
		t.Fatal("writer cache shares result key with returned context")
	}

	openedJob.seal.ResultKey[0] ^= 0x55
	readerFetches := 0
	fromReaderCache, _, err := reader.openJob(context.Background(), heldTestID, activeName, manifestName, storedRecord, fetchBytes(storedManifest, &readerFetches))
	if err != nil {
		t.Fatalf("reader cached openJob: %v", err)
	}
	if readerFetches != 0 {
		t.Errorf("reader cached openJob fetched %d times, want 0", readerFetches)
	}
	if !bytes.Equal(fromReaderCache.seal.ResultKey, origKey) {
		t.Fatal("reader cache shares result key with returned context")
	}

	// openSealedManifest check 2 refusals.
	damaged := bytes.Clone(storedManifest)
	damaged[len(damaged)-8] ^= 1

	v1Stored, _, err := writer.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
	if err != nil {
		t.Fatal(err)
	}
	unsealedV2Stored, _ := sealSchema2Manifest(t, writer, schema2ManagedManifest(heldTestID, heldTestOwner, heldTestEpoch, 1800000000, false), manifestName)
	poolV2Stored, _ := sealSchema2Manifest(t, writer, poolSealed, auctionManifestObjectName(poolSealed.BatchID))
	// A sealed managed manifest that opens under the batch id and the epoch
	// asked for, and names another batch id, or another epoch, itself.
	otherIDStored, _ := sealSchema2ManifestAs(t, writer,
		schema2ManagedManifest(heldOtherID, heldTestOwner, heldTestEpoch, 1800000000, true), heldTestID, heldTestEpoch, manifestName)
	otherEpochStored, _ := sealSchema2ManifestAs(t, writer,
		schema2ManagedManifest(heldTestID, heldTestOwner, heldOtherEpoch, 1800000000, true), heldTestID, heldTestEpoch, manifestName)
	// The stored manifest with nothing changed but the epoch its artifact
	// names: its key still unwraps under the epoch asked for.
	artifact, err := format3.ParseArtifact(storedManifest)
	if err != nil {
		t.Fatal(err)
	}
	artifact.Epoch = heldOtherEpoch
	renamedEpoch, err := artifact.Encode()
	if err != nil {
		t.Fatal(err)
	}

	check2Cases := []struct {
		name    string
		batchID string
		objName string
		epoch   format3.EpochID
		stored  []byte
	}{
		{"another batch id", heldOtherID, manifestName, heldTestEpoch, storedManifest},
		{"another epoch", heldTestID, manifestName, heldOtherEpoch, storedManifest},
		{"changed byte", heldTestID, manifestName, heldTestEpoch, damaged},
		{"schema 1 manifest", heldTestID, manifestName, heldTestEpoch, v1Stored},
		{"unsealed schema 2 manifest", heldTestID, manifestName, heldTestEpoch, unsealedV2Stored},
		{"sealed pool schema 2 manifest", poolSealed.BatchID, auctionManifestObjectName(poolSealed.BatchID), heldTestEpoch, poolV2Stored},
		{"manifest of another batch id", heldTestID, manifestName, heldTestEpoch, otherIDStored},
		{"manifest of another epoch", heldTestID, manifestName, heldTestEpoch, otherEpochStored},
		{"artifact of another epoch", heldTestID, manifestName, heldTestEpoch, renamedEpoch},
		{"no artifact", heldTestID, manifestName, heldTestEpoch, []byte("{}")},
	}
	for _, tc := range check2Cases {
		t.Run("openRefuse/"+tc.name, func(t *testing.T) {
			p := &heldProtector{keys: keys}
			job, err := p.openSealedManifest(context.Background(), tc.batchID, tc.objName, tc.epoch, tc.stored)
			var failed *heldCheckError
			if !errors.As(err, &failed) || failed.check != 2 || job != nil {
				t.Fatalf("got job=%v err=%v; want nil, check 2 failure", job, err)
			}
		})
	}

	// The permission goes while the held key is unwrapping: the answer is
	// "not usable now", not a failed check.
	keys.onUnwrap = func() { keys.setUsable(heldTestEpoch, false) }
	job, err := (&heldProtector{keys: keys}).openSealedManifest(context.Background(), heldTestID, manifestName, heldTestEpoch, storedManifest)
	keys.onUnwrap = nil
	if !errors.Is(err, errHeldKeyUnavailable) || job != nil {
		t.Fatalf("the permission lost at the unwrap: job=%v err=%v; want nil, errHeldKeyUnavailable", job, err)
	}

	// An epoch that may not be used answers errHeldKeyUnavailable whatever is
	// stored, and before the held key is asked for anything.
	keys.setUsable(heldTestEpoch, false)
	defer keys.setUsable(heldTestEpoch, true)
	for name, stored := range map[string][]byte{"the manifest": storedManifest, "a changed byte": damaged, "no artifact": []byte("{}")} {
		_, _, unwrapsBefore, _ := keys.counts()
		job, err := (&heldProtector{keys: keys}).openSealedManifest(context.Background(), heldTestID, manifestName, heldTestEpoch, stored)
		if !errors.Is(err, errHeldKeyUnavailable) || job != nil {
			t.Errorf("unavailable epoch, %s: job=%v err=%v; want nil, errHeldKeyUnavailable", name, job, err)
		}
		if _, _, unwraps, _ := keys.counts(); unwraps != unwrapsBefore {
			t.Errorf("unavailable epoch, %s: unwraps moved from %d to %d", name, unwrapsBefore, unwraps)
		}
	}
}
