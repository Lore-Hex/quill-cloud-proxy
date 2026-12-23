package batch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// endBound is a record's end_bound member with the given value.
func endBound(value int64) *int64 { return &value }

// showEndBound prints a record's end_bound member, or that it has none.
func showEndBound(value *int64) string {
	if value == nil {
		return "none"
	}
	return strconv.FormatInt(*value, 10)
}

func newSchema2StorageFixture(t *testing.T, pool, sealed bool) *storageFixture {
	t.Helper()
	return newSchema2StorageFixtureWith(t, pool, sealed, func(*sealedfmt.Manifest) {})
}

// newSchema2StorageFixtureWith is newSchema2StorageFixture whose manifest is
// changed before it is stored. The record is written from the manifest as
// changed.
func newSchema2StorageFixtureWith(t *testing.T, pool, sealed bool, change func(*sealedfmt.Manifest)) *storageFixture {
	t.Helper()
	f := &storageFixture{store: newFakeTimedStore(), clocks: newFakeClocks(), keys: newFakeKeyring(heldTestEpoch), isPool: pool}
	opts := Options{Store: f.store, Protector: noCloudProtector{t}, Keys: allowKeys{"owner": true, "other": true}, Executor: &fakeOrdinaryExecutor{}, Now: f.clocks.clocks().Custody}
	if pool {
		opts.Auction = &AuctionOptions{Orders: &fakeAuctionOrders{}, Grants: &fakeAuctionGrants{}, Executor: &fakeAuctionGrantExecutor{}, Route: trustedrouter.ConfidentialAuctionRoute}
	}
	var err error
	f.service, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureHeldStorage(HeldRuntime{Keys: f.keys, Clocks: f.clocks.clocks()}); err != nil {
		t.Fatal(err)
	}
	f.service.storage.marks.writeAll(t.Context())
	f.writer = &heldProtector{keys: &permittedKeys{keyring: f.keys, permissions: f.service.storage.marks.permissions}}
	f.id = heldTestID
	f.name = activeJobName(f.id)
	f.manifestName = manifestObjectName(f.id)
	req := CreateRequest{Endpoint: "/v1/chat/completions", Model: "test-model", Requests: []Request{{CustomID: "one", Body: json.RawMessage(`{"messages":[{"role":"user","content":"hello"}]}`)}}}
	owner := trustedrouter.LookupHash("owner")
	createdAt := f.clocks.clocks().Custody().Unix()
	m := sealedfmt.Manifest{
		BatchID:       f.id,
		Kind:          format3.KindManaged,
		Sealed:        sealed,
		Owner:         owner,
		Endpoint:      req.Endpoint,
		Model:         req.Model,
		Count:         1,
		CreatedAt:     createdAt,
		DeadlineBound: createdAt + 86400,
		Epoch:         heldTestEpoch,
		EndBound:      createdAt + 86400 + 3600,
	}
	if sealed {
		var headerHash [sealedfmt.HashSize]byte
		headerHash[0] = 0x33
		m.Seal = &sealedfmt.ManifestSeal{
			HeaderHash:  headerHash,
			ResultSuite: sealedfmt.SuiteX25519,
			ResultKey:   bytes.Repeat([]byte{7}, 32),
		}
	}
	var input []byte
	if pool {
		f.id = "batch_pool_" + strings.Repeat("1", 32)
		f.name = auctionActiveJobName(f.id)
		f.manifestName = auctionManifestObjectName(f.id)
		req.Model = "trustedrouter/efficient"
		req.pool = &auctionPoolConfig{Grade: "efficient", LimitBPS: 5000, LifetimeSeconds: 28 * 86400, OnDeadline: auctionOnDeadlineCancel, MinPrivacy: auctionMinPrivacyConfidential, MaxPrice: "50%", FinishWithin: "28d"}
		f.pool = newAuctionJob(f.id, auctionOrderIDForBatch(f.id), owner, req, f.clocks.clocks().Custody())
		m.BatchID = f.id
		m.Kind = format3.KindPool
		m.Model = req.Model
		m.DeadlineBound = m.CreatedAt + int64(req.pool.LifetimeSeconds) + 3600
		m.EndBound = m.DeadlineBound + 86400
		change(&m)
		f.pool.Sealed = sealed
		f.pool.EndBound = endBound(m.EndBound)
		m.Pool = &format3.PoolTerms{OrderID: f.pool.OrderID, Grade: f.pool.Grade, LimitBPS: int64(f.pool.LimitBPS), LifetimeSeconds: int64(f.pool.LifetimeSeconds), OnDeadline: f.pool.OnDeadline, MinPrivacy: f.pool.MinPrivacy, MaxPrice: f.pool.MaxPrice, FinishWithin: f.pool.FinishWithin}
		f.record, _ = json.Marshal(f.pool)
		input, _ = json.Marshal(auctionEncryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	} else {
		change(&m)
		f.managed = newJob(f.id, owner, req, f.clocks.clocks().Custody())
		f.managed.Sealed = sealed
		f.managed.EndBound = endBound(m.EndBound)
		f.record, _ = json.Marshal(f.managed)
		input, _ = json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	}
	manifest, h := sealSchema2Manifest(t, f.writer, m, f.manifestName)
	f.held = h
	f.put(t, f.manifestName, manifest)
	inputName := inputObjectName(f.id)
	if pool {
		inputName = auctionInputObjectName(f.id)
	}
	encrypted, err := f.writer.seal(h, inputName, input)
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, inputName, encrypted)
	f.writeRecord(t, f.record)
	return f
}

func moveRecordToFinished(t *testing.T, f *storageFixture) {
	t.Helper()
	old := f.name
	f.name = terminalJobName(f.id)
	if f.isPool {
		f.name = auctionTerminalJobName(f.id)
	}
	f.writeRecord(t, f.record)
	o, err := f.store.Get(t.Context(), old)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Delete(t.Context(), old, o.Generation); err != nil {
		t.Fatal(err)
	}
}

func TestStorageSchema2RewriteAndCheck4(t *testing.T) {
	f := newSchema2StorageFixture(t, false, true)
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := f.service.openRecord(t.Context(), stored, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := storageContext(t.Context(), op)

	rewritten := f.managed
	rewritten.Status = StatusCompleted
	rewritten.EndedAt = *rewritten.EndBound - 10
	encoded, err := json.Marshal(rewritten)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.putObject(ctx, f.name, encoded, PutCondition{Generation: stored.Generation}); err != nil {
		t.Fatalf("schema 2 rewrite failed: %v", err)
	}
	after, err := f.store.Get(ctx, f.name)
	if err != nil {
		t.Fatal(err)
	}
	env, ok := format3.ParseEnvelope(after.Data)
	if !ok {
		t.Fatal("rewritten record is not a format 3 envelope")
	}
	if env.Schema != sealedfmt.RecordSchema {
		t.Errorf("rewritten envelope schema = %d, want %d", env.Schema, sealedfmt.RecordSchema)
	}
	if err := f.writer.checkRecordMAC(ctx, f.name, env); err != nil {
		t.Errorf("rewritten record MAC failed: %v", err)
	}
	decoded, err := decodeJob(env.Record)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.Sealed || !reflect.DeepEqual(decoded.EndBound, rewritten.EndBound) || decoded.EndedAt != rewritten.EndedAt {
		t.Errorf("rewritten schema 2 fields: sealed=%v end_bound=%s ended_at=%d; want true, %s, %d",
			decoded.Sealed, showEndBound(decoded.EndBound), decoded.EndedAt, showEndBound(rewritten.EndBound), rewritten.EndedAt)
	}

	// Check 4 refuses a schema 2 rewrite when sealed or end_bound differs alone.
	for name, change := range map[string]func(*job){
		"sealed differs":    func(j *job) { j.Sealed = false },
		"end_bound differs": func(j *job) { j.EndBound = endBound(*j.EndBound + 1) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := rewritten
			change(&bad)
			b, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.service.putObject(ctx, f.name, b, PutCondition{Generation: after.Generation})
			var failed *heldCheckError
			if !errors.As(err, &failed) || failed.check != 4 {
				t.Errorf("got %v, want check 4 failure", err)
			}
			now, _ := f.store.Get(ctx, f.name)
			if now.Generation != after.Generation || !bytes.Equal(now.Data, after.Data) {
				t.Error("refused rewrite changed the stored record")
			}
		})
	}

	// Under a schema 1 context, sealed true and a nonzero end_bound are each refused.
	f1 := newStorageFixture(t, false)
	op1, err := f1.load(t)
	if err != nil {
		t.Fatal(err)
	}
	ctx1 := storageContext(t.Context(), op1)
	stored1, _ := f1.store.Get(ctx1, f1.name)
	for name, change := range map[string]func(*job){
		"schema 1 with sealed true": func(j *job) { j.Sealed = true },
		"schema 1 with end_bound":   func(j *job) { j.EndBound = endBound(j.ExpiresAt + 3600) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := f1.managed
			change(&bad)
			b, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			_, err = f1.service.putObject(ctx1, f1.name, b, PutCondition{Generation: stored1.Generation})
			var failed *heldCheckError
			if !errors.As(err, &failed) || failed.check != 4 {
				t.Errorf("got %v, want check 4 failure", err)
			}
		})
	}

	// validRecordFor refuses a valid Pool record under a schema 2 Pool context,
	// while accepting the same kind of record under a schema 1 Pool context.
	f1Pool := newStorageFixture(t, true)
	op1Pool := &storageOperation{job: f1Pool.held, protector: f1Pool.service.storage.protector}
	if !validRecordFor(op1Pool, f1Pool.record) {
		t.Error("validRecordFor refused a valid schema 1 Pool record")
	}
	for _, sealed := range []bool{false, true} {
		fp := newSchema2StorageFixture(t, true, sealed)
		opPool := &storageOperation{job: fp.held, protector: fp.service.storage.protector}
		if validRecordFor(opPool, fp.record) {
			t.Errorf("validRecordFor accepted a Pool record under schema 2 (sealed=%v)", sealed)
		}
	}
}

// TestPoolRecordsAreCheckedWhereTheyAreWritten: the write of a Pool record
// passes the same check as the write of a managed one, at the one place
// every record is written. A refused write leaves the stored record as it
// was, bytes and generation.
func TestPoolRecordsAreCheckedWhereTheyAreWritten(t *testing.T) {
	write := func(t *testing.T, f *storageFixture, record []byte) (before, after StoredObject, err error) {
		t.Helper()
		if before, err = f.store.Get(t.Context(), f.name); err != nil {
			t.Fatal(err)
		}
		op, _, err := f.service.openRecord(t.Context(), before, "")
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.service.putObject(storageContext(t.Context(), op), f.name, record, PutCondition{Generation: before.Generation})
		if after, err = f.store.Get(t.Context(), f.name); err != nil {
			t.Fatal(err)
		}
		return before, after, writeErr
	}
	refused := func(t *testing.T, f *storageFixture, record []byte) {
		t.Helper()
		before, after, err := write(t, f, record)
		var failed *heldCheckError
		if !errors.As(err, &failed) || failed.check != 4 {
			t.Errorf("the write = %v, want a failure of check 4", err)
		}
		if after.Generation != before.Generation || !bytes.Equal(after.Data, before.Data) {
			t.Error("a refused write changed the stored record")
		}
	}

	// Schema 1: a record that agrees with its manifest is written.
	f := newStorageFixture(t, true)
	agreeing := f.pool
	agreeing.SpotStarted = true
	record, err := json.Marshal(agreeing)
	if err != nil {
		t.Fatal(err)
	}
	before, after, err := write(t, f, record)
	if err != nil || after.Generation == before.Generation {
		t.Fatalf("a Pool record that agrees with its manifest: write = %v, generation %d then %d", err, before.Generation, after.Generation)
	}
	// One that differs from its manifest is not, whichever copy differs. Each
	// is a record that decodes, so what refuses it is the comparison with
	// the manifest.
	for name, change := range map[string]func(*auctionJob){
		// The limit's three copies in the record agree with each other
		// and differ from the manifest's.
		"another limit": func(j *auctionJob) {
			j.LimitBPS, j.MaxPrice = 5100, "51%"
			if j.Pool != nil {
				pool := *j.Pool
				pool.MaxPrice = j.MaxPrice
				j.Pool = &pool
			}
		},
		"sealed":               func(j *auctionJob) { j.Sealed = true },
		"an end_bound":         func(j *auctionJob) { j.EndBound = endBound(j.ExpiresAt + 3600) },
		"an end_bound of zero": func(j *auctionJob) { j.EndBound = endBound(0) },
	} {
		t.Run("schema 1/"+name, func(t *testing.T) {
			differing := f.pool
			change(&differing)
			record, err := json.Marshal(differing)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAuctionJob(record); err != nil {
				t.Fatalf("the record does not decode: %v", err)
			}
			refused(t, f, record)
		})
	}

	// Schema 2: no Pool record is written, the stored one as it is included.
	for _, sealed := range []bool{false, true} {
		t.Run(fmt.Sprintf("schema 2/sealed=%v", sealed), func(t *testing.T) {
			f := newSchema2StorageFixture(t, true, sealed)
			refused(t, f, f.record)
		})
	}
}

func TestJobJSONSchema2Fields(t *testing.T) {
	req := CreateRequest{Endpoint: "/v1/chat/completions", Model: "test-model", Requests: []Request{{CustomID: "one", Body: json.RawMessage(`{}`)}}}
	owner := trustedrouter.LookupHash("owner")
	base := newJob(heldTestID, owner, req, time.Unix(1800000000, 0).UTC())

	rawZero, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"sealed"`, `"end_bound"`, `"ended_at"`} {
		if bytes.Contains(rawZero, []byte(field)) {
			t.Errorf("zero-valued job JSON contains %s: %s", field, rawZero)
		}
	}
	decodedZero, err := decodeJob(rawZero)
	if err != nil {
		t.Fatal(err)
	}
	if decodedZero.Sealed || decodedZero.EndBound != nil || decodedZero.EndedAt != 0 {
		t.Errorf("decoded zero job: sealed=%v end_bound=%s ended_at=%d", decodedZero.Sealed, showEndBound(decodedZero.EndBound), decodedZero.EndedAt)
	}

	withFields := base
	withFields.Sealed = true
	withFields.EndBound = endBound(base.ExpiresAt + 3600)
	withFields.EndedAt = base.CreatedAt + 1200
	rawSet, err := json.Marshal(withFields)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"sealed":true`, fmt.Sprintf(`"end_bound":%d`, *withFields.EndBound), fmt.Sprintf(`"ended_at":%d`, withFields.EndedAt)} {
		if !bytes.Contains(rawSet, []byte(field)) {
			t.Errorf("schema 2 job JSON missing %s: %s", field, rawSet)
		}
	}
	decodedSet, err := decodeJob(rawSet)
	if err != nil {
		t.Fatal(err)
	}
	if !decodedSet.Sealed || !reflect.DeepEqual(decodedSet.EndBound, withFields.EndBound) || decodedSet.EndedAt != withFields.EndedAt {
		t.Errorf("decoded schema 2 job: sealed=%v end_bound=%s ended_at=%d; want true, %s, %d",
			decodedSet.Sealed, showEndBound(decodedSet.EndBound), decodedSet.EndedAt, showEndBound(withFields.EndBound), withFields.EndedAt)
	}

	// The public Batch object carries none of the three storage members.
	rawBatch, err := json.Marshal(withFields.Batch)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"sealed"`, `"end_bound"`, `"ended_at"`} {
		if bytes.Contains(rawBatch, []byte(field)) {
			t.Errorf("public Batch JSON contains %s: %s", field, rawBatch)
		}
	}
}

// The Pool record has the two members that check 4 compares. A record that
// carries neither is written as it was before it had them: nothing is added
// to the record of any Pool job that exists.
func TestPoolRecordJSONSchema2Fields(t *testing.T) {
	f := newStorageFixture(t, true)
	rawZero, err := json.Marshal(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawZero, f.record) {
		t.Fatalf("the fixture's record is not its Pool record: %s", f.record)
	}
	for _, field := range []string{`"sealed"`, `"end_bound"`} {
		if bytes.Contains(rawZero, []byte(field)) {
			t.Errorf("a Pool record without the members contains %s: %s", field, rawZero)
		}
	}
	decodedZero, err := decodeAuctionJob(rawZero)
	if err != nil {
		t.Fatal(err)
	}
	if decodedZero.Sealed || decodedZero.EndBound != nil {
		t.Errorf("decoded Pool record: sealed=%v end_bound=%s, want false and none", decodedZero.Sealed, showEndBound(decodedZero.EndBound))
	}

	withFields := f.pool
	withFields.Sealed = true
	withFields.EndBound = endBound(f.pool.ExpiresAt + 3600)
	rawSet, err := json.Marshal(withFields)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"sealed":true`, fmt.Sprintf(`"end_bound":%d`, *withFields.EndBound)} {
		if !bytes.Contains(rawSet, []byte(field)) {
			t.Errorf("a Pool record with the members lacks %s: %s", field, rawSet)
		}
	}
	decodedSet, err := decodeAuctionJob(rawSet)
	if err != nil {
		t.Fatal(err)
	}
	if !decodedSet.Sealed || !reflect.DeepEqual(decodedSet.EndBound, withFields.EndBound) {
		t.Errorf("decoded Pool record: sealed=%v end_bound=%s, want true and %s", decodedSet.Sealed, showEndBound(decodedSet.EndBound), showEndBound(withFields.EndBound))
	}

	// The public Batch object carries neither member.
	rawBatch, err := json.Marshal(withFields.Batch)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"sealed"`, `"end_bound"`} {
		if bytes.Contains(rawBatch, []byte(field)) {
			t.Errorf("public Batch JSON contains %s: %s", field, rawBatch)
		}
	}
}

func TestStorageSchema2ReadsWorkersAndSurvival(t *testing.T) {
	kinds := []struct {
		name   string
		pool   bool
		sealed bool
	}{
		{"sealed managed", false, true},
		{"unsealed managed", false, false},
		{"unsealed pool", true, false},
		{"sealed pool", true, true},
	}
	for _, tc := range kinds {
		t.Run(tc.name, func(t *testing.T) {
			f := newSchema2StorageFixture(t, tc.pool, tc.sealed)
			before, err := f.store.Get(t.Context(), f.name)
			if err != nil {
				t.Fatal(err)
			}
			// A sealed managed job is served; every other job of schema 2
			// is passed over.
			served := tc.sealed && !tc.pool

			_, ownerErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if served {
				// The owner's read without the two sealed headers ends at
				// check six.
				if ownerErr == nil || ownerErr.Status != 400 || ownerErr.Code != "sealed_header_required" {
					t.Fatalf("owner read = %+v, want 400 sealed_header_required", ownerErr)
				}
			} else if ownerErr == nil || ownerErr.Status != 503 || ownerErr.Code != "batch_format_newer" || ownerErr.RetryAfter != 30 {
				// Owner's read answers 503 batch_format_newer with Retry-After 30.
				t.Fatalf("owner read = %+v, want 503 batch_format_newer RetryAfter=30", ownerErr)
			}

			// Another caller gets the 404 of an unknown batch.
			absentID := strings.ReplaceAll(f.id, "1", "2")
			_, absentErr := f.service.PrepareGet(t.Context(), "other", absentID)
			_, otherErr := f.service.PrepareGet(t.Context(), "other", f.id)
			if otherErr == nil || otherErr.Status != 404 || otherErr.Code != "not_found" || !reflect.DeepEqual(otherErr, absentErr) {
				t.Fatalf("other caller read = %+v, absent = %+v", otherErr, absentErr)
			}

			// A worker that meets a record that is passed over does not
			// claim it. A sealed managed job is claimed for the sealed run,
			// which this fixture, without a signer, cannot start: its record
			// stays where it is.
			switch {
			case tc.pool:
				if _, err := f.service.loadAuctionJob(t.Context(), before, ""); !errors.Is(err, errFormatNewer) {
					t.Errorf("pool worker load = %v, want errFormatNewer", err)
				}
				f.service.scanAuctionObject(t.Context(), ObjectMeta{Name: f.name, Generation: before.Generation})
				f.service.waitAuctionWorkerIdle()
			case served:
				claimed, _, ok, err := f.service.claim(t.Context(), f.name)
				if !ok || err != nil || !sealedManagedJob(claimed) {
					t.Errorf("sealed managed claim = ok:%v err:%v, want it claimed for the sealed run", ok, err)
				}
				_ = f.service.runAvailable(t.Context())
			default:
				_, _, ok, err := f.service.claim(t.Context(), f.name)
				if ok || !errors.Is(err, errFormatNewer) {
					t.Errorf("managed claim = ok:%v err:%v, want false, errFormatNewer", ok, err)
				}
				_ = f.service.runAvailable(t.Context())
			}

			after, err := f.store.Get(t.Context(), f.name)
			if served && err != nil {
				t.Errorf("the sealed managed job's active record: %v", err)
			}
			if !served && (before.Generation != after.Generation || !bytes.Equal(before.Data, after.Data)) {
				t.Error("schema 2 record changed after reads and worker pass")
			}
			if _, err := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(err, ErrNotFound) {
				t.Error("schema 2 job got a lost marker while epoch was usable")
			}

			// Three hours pass with the epoch usable while workers and both searches run.
			f.store.advance(3 * time.Hour)
			f.clocks.advance(3 * time.Hour)
			f.service.storage.marks.writeAll(t.Context())
			if tc.pool {
				f.service.scanAuctionObject(t.Context(), ObjectMeta{Name: f.name, Generation: before.Generation})
				f.service.waitAuctionWorkerIdle()
			} else {
				_ = f.service.runAvailable(t.Context())
			}
			f.service.storage.jobs.run(t.Context())
			f.service.storage.markers.run(t.Context())

			afterThreeHours, err := f.store.Get(t.Context(), f.name)
			if served && err != nil {
				t.Errorf("the sealed managed job's active record after 3 hours: %v", err)
			}
			if !served && (before.Generation != afterThreeHours.Generation || !bytes.Equal(before.Data, afterThreeHours.Data)) {
				t.Error("schema 2 record changed after 3 hours of workers and searches")
			}
			if _, err := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(err, ErrNotFound) {
				t.Error("schema 2 job got a lost marker after 3 hours with usable epoch")
			}
		})
	}

	// The checks come first: check 2, 3 and 4 failures answer 500 batch_state_invalid
	// with their custody_invalid log line, before the schema 2 pass-over.
	checkCases := []struct {
		name   string
		check  int
		change func(*testing.T, *storageFixture)
		pool   bool
		sealed bool
	}{
		{name: "check 2 manifest", check: 2, sealed: true, change: func(t *testing.T, f *storageFixture) {
			f.put(t, f.manifestName, []byte(`{}`))
		}},
		{name: "check 3 MAC", check: 3, sealed: true, change: func(t *testing.T, f *storageFixture) {
			o, _ := f.store.Get(t.Context(), f.name)
			e, _ := format3.ParseEnvelope(o.Data)
			e.MAC[0] ^= 1
			b, _ := e.Encode()
			f.put(t, f.name, b)
		}},
		{name: "check 4 sealed copy is false", check: 4, sealed: true, change: func(t *testing.T, f *storageFixture) {
			bad := f.managed
			bad.Sealed = false
			b, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			f.writeRecord(t, b)
		}},
		{name: "check 4 end_bound differs", check: 4, sealed: true, change: func(t *testing.T, f *storageFixture) {
			bad := f.managed
			bad.EndBound = endBound(*bad.EndBound + 1)
			b, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			f.writeRecord(t, b)
		}},
		// A Pool record's copies are compared in the same way, before the
		// job is passed over.
		{name: "pool check 4 sealed copy is false", check: 4, pool: true, sealed: true, change: func(t *testing.T, f *storageFixture) {
			writePoolRecord(t, f, func(j *auctionJob) { j.Sealed = false })
		}},
		{name: "pool check 4 sealed copy is true", check: 4, pool: true, sealed: false, change: func(t *testing.T, f *storageFixture) {
			writePoolRecord(t, f, func(j *auctionJob) { j.Sealed = true })
		}},
		{name: "pool check 4 end_bound differs", check: 4, pool: true, sealed: true, change: func(t *testing.T, f *storageFixture) {
			writePoolRecord(t, f, func(j *auctionJob) { j.EndBound = endBound(*j.EndBound + 1) })
		}},
		{name: "pool check 4 end_bound left out", check: 4, pool: true, sealed: false, change: func(t *testing.T, f *storageFixture) {
			writePoolRecord(t, f, func(j *auctionJob) { j.EndBound = nil })
		}},
	}
	for _, tc := range checkCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSchema2StorageFixture(t, tc.pool, tc.sealed)
			var lines []string
			f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
			tc.change(t, f)
			_, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if apiErr == nil || apiErr.Status != 500 || apiErr.Code != "batch_state_invalid" {
				t.Fatalf("got %+v, want 500 batch_state_invalid", apiErr)
			}
			wantLine := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=%d", f.id, heldTestEpoch.String(), tc.check)
			if len(lines) != 1 || lines[0] != wantLine {
				t.Errorf("invalid lines = %q, want %q", lines, wantLine)
			}
			// A worker meets the same check, not the pass-over.
			var failed *heldCheckError
			if _, err := f.load(t); !errors.As(err, &failed) || failed.check != tc.check {
				t.Errorf("worker load = %v, want a failure of check %d", err, tc.check)
			}
		})
	}
}

// writePoolRecord writes the fixture's Pool record with one change, under the
// record's own authentication.
func writePoolRecord(t *testing.T, f *storageFixture, change func(*auctionJob)) []byte {
	t.Helper()
	bad := f.pool
	change(&bad)
	b, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(b, f.record) {
		t.Fatal("the record did not change")
	}
	f.writeRecord(t, b)
	return b
}

func TestStorageSchema2EpochNotUsable(t *testing.T) {
	for _, finished := range []bool{false, true} {
		name := "active"
		if finished {
			name = "finished"
		}
		t.Run(name, func(t *testing.T) {
			f := newSchema2StorageFixture(t, false, true)
			if finished {
				moveRecordToFinished(t, f)
			}
			before, err := f.store.Get(t.Context(), f.name)
			if err != nil {
				t.Fatal(err)
			}
			// Instance does not hold the epoch, and its holder mark is fresh (not lost).
			f.keys.setUsable(heldTestEpoch, false)
			f.store.mu.Lock()
			putsBefore := len(f.store.puts)
			f.store.mu.Unlock()

			_, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "sealing_key_unavailable" || apiErr.RetryAfter != 30 {
				t.Fatalf("got %+v, want 503 sealing_key_unavailable RetryAfter=30", apiErr)
			}
			if _, err := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(err, ErrNotFound) {
				t.Error("a marker was written while epoch was not lost")
			}
			after, _ := f.store.Get(t.Context(), f.name)
			if before.Generation != after.Generation || !bytes.Equal(before.Data, after.Data) {
				t.Error("record changed while epoch was not usable")
			}
			f.store.mu.Lock()
			newPuts := append([]string(nil), f.store.puts[putsBefore:]...)
			f.store.mu.Unlock()
			if finished {
				if len(newPuts) != 0 {
					t.Errorf("finished schema 2 read wrote %v, want nothing", newPuts)
				}
			} else {
				for _, putName := range newPuts {
					if putName != clockMarkName(f.service.workerID) {
						t.Errorf("active schema 2 read wrote unexpected object %q", putName)
					}
				}
			}
		})
	}
}

func TestStorageSchema2LossActive(t *testing.T) {
	for _, sealed := range []bool{true, false} {
		label := "sealed true"
		if !sealed {
			label = "sealed omitted"
		}
		t.Run(label+"/from search", func(t *testing.T) {
			f := newSchema2StorageFixture(t, false, sealed)
			if sealed != bytes.Contains(f.record, []byte(`"sealed"`)) {
				t.Fatalf("fixture record sealed presence = %v, want %v: %s", bytes.Contains(f.record, []byte(`"sealed"`)), sealed, f.record)
			}
			f.keys.setUsable(heldTestEpoch, false)
			f.store.advance(3 * time.Hour)
			f.clocks.advanceRunning(3 * time.Hour)

			f.service.storage.jobs.run(t.Context())

			look, err := lookForMarker(t.Context(), f.store, f.id)
			if err != nil || look.state != markerClosed || look.marker.Epoch != heldTestEpoch || look.marker.Owner != trustedrouter.LookupHash("owner") {
				t.Fatalf("marker after search = %+v, %v", look, err)
			}
			if _, err := f.store.Get(t.Context(), f.name); err != nil {
				t.Error("giving up removed active record")
			}
			_, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if apiErr == nil || apiErr.Status != 410 || apiErr.Code != "sealing_key_lost" {
				t.Fatalf("owner read after search = %+v, want 410 sealing_key_lost", apiErr)
			}
			_, otherErr := f.service.PrepareGet(t.Context(), "other", f.id)
			if otherErr == nil || otherErr.Status != 404 || otherErr.Code != "not_found" {
				t.Fatalf("other read after search = %+v, want 404 not_found", otherErr)
			}
		})

		t.Run(label+"/from owner read", func(t *testing.T) {
			f := newSchema2StorageFixture(t, false, sealed)
			if sealed != bytes.Contains(f.record, []byte(`"sealed"`)) {
				t.Fatalf("fixture record sealed presence = %v, want %v: %s", bytes.Contains(f.record, []byte(`"sealed"`)), sealed, f.record)
			}
			f.keys.setUsable(heldTestEpoch, false)
			f.store.advance(3 * time.Hour)
			f.clocks.advanceRunning(3 * time.Hour)

			_, firstErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if firstErr == nil || firstErr.Status != 410 || firstErr.Code != "sealing_key_lost" {
				t.Fatalf("first owner read = %+v, want 410 sealing_key_lost", firstErr)
			}
			look, err := lookForMarker(t.Context(), f.store, f.id)
			if err != nil || look.state != markerMarked || look.marker.Epoch != heldTestEpoch || look.marker.Owner != trustedrouter.LookupHash("owner") {
				t.Fatalf("marker after owner read = %+v, %v", look, err)
			}
			if _, err := f.store.Get(t.Context(), f.name); err != nil {
				t.Error("giving up removed active record")
			}
			_, nextErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if nextErr == nil || nextErr.Status != 410 || nextErr.Code != "sealing_key_lost" {
				t.Fatalf("next owner read = %+v, want 410 sealing_key_lost", nextErr)
			}
		})
	}
}

func TestStorageFinishedLossDiffersBySchema(t *testing.T) {
	cases := []struct {
		name       string
		newFixture func(*testing.T) *storageFixture
		wantStatus int
		wantCode   string
		wantMarker bool
	}{
		{
			name:       "schema 2 finished is never given up",
			newFixture: func(t *testing.T) *storageFixture { return newSchema2StorageFixture(t, false, true) },
			wantStatus: 503,
			wantCode:   "sealing_key_unavailable",
			wantMarker: false,
		},
		{
			name:       "schema 1 finished writes closed marker",
			newFixture: func(t *testing.T) *storageFixture { return newStorageFixture(t, false) },
			wantStatus: 410,
			wantCode:   "sealing_key_lost",
			wantMarker: true,
		},
		{
			name:       "schema 2 finished pool is never given up",
			newFixture: func(t *testing.T) *storageFixture { return newSchema2StorageFixture(t, true, false) },
			wantStatus: 503,
			wantCode:   "sealing_key_unavailable",
			wantMarker: false,
		},
		{
			name:       "schema 1 finished pool writes closed marker",
			newFixture: func(t *testing.T) *storageFixture { return newStorageFixture(t, true) },
			wantStatus: 410,
			wantCode:   "sealing_key_lost",
			wantMarker: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.newFixture(t)
			moveRecordToFinished(t, f)
			f.keys.setUsable(heldTestEpoch, false)
			f.store.advance(3 * time.Hour)
			f.clocks.advanceRunning(3 * time.Hour)

			_, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if apiErr == nil || apiErr.Status != tc.wantStatus || apiErr.Code != tc.wantCode {
				t.Fatalf("owner read = %+v, want %d %s", apiErr, tc.wantStatus, tc.wantCode)
			}
			if tc.wantMarker {
				look, err := lookForMarker(t.Context(), f.store, f.id)
				if err != nil || look.state != markerClosed || look.marker.Epoch != heldTestEpoch {
					t.Fatalf("marker = %+v, %v; want closed", look, err)
				}
			} else {
				if _, err := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(err, ErrNotFound) {
					t.Fatalf("marker exists for finished schema 2 record: %v", err)
				}
				// An existing marker still wins on read.
				existing := format3.Marker{
					BatchID: f.id, Epoch: heldTestEpoch, Owner: trustedrouter.LookupHash("owner"),
					Phase: format3.PhaseClosed, At: f.clocks.clocks().Custody().Unix(), Released: format3.ReleasedAll,
				}
				b, err := existing.Encode()
				if err != nil {
					t.Fatal(err)
				}
				f.put(t, lostMarkerName(f.id), b)
				f.clocks.advanceRunning(heldReadLookFor + time.Nanosecond)
				_, markedErr := f.service.PrepareGet(t.Context(), "owner", f.id)
				if markedErr == nil || markedErr.Status != 410 || markedErr.Code != "sealing_key_lost" {
					t.Fatalf("read with existing marker = %+v, want 410 sealing_key_lost", markedErr)
				}
			}
		})
	}
}

// A worker's gate comes before its look for a marker: a schema 2 job that a
// worker passes over costs no read of the marker's name. A schema 1 job in the
// same place is looked up, which is what makes the first statement mean
// something, and so is a sealed managed job, which workers serve.
func TestWorkerPassesSchema2OverBeforeItLooksForAMarker(t *testing.T) {
	t.Run("sealed managed", func(t *testing.T) {
		f := newSchema2StorageFixture(t, false, true)
		stored, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		f.store.mu.Lock()
		from := len(f.store.gets)
		f.store.mu.Unlock()
		if _, err := f.service.loadJob(t.Context(), stored, ""); err != nil {
			t.Fatalf("worker load = %v, want the job served", err)
		}
		f.store.mu.Lock()
		gets := append([]string(nil), f.store.gets[from:]...)
		f.store.mu.Unlock()
		if !slices.Contains(gets, lostMarkerName(f.id)) {
			t.Fatalf("reads = %q: the served job's marker was not looked for", gets)
		}
	})
	for _, pool := range []bool{false, true} {
		for _, schema2 := range []bool{true, false} {
			t.Run(fmt.Sprintf("pool=%v/schema2=%v", pool, schema2), func(t *testing.T) {
				f := newStorageFixture(t, pool)
				if schema2 {
					// An unsealed job, managed or Pool, is passed over.
					f = newSchema2StorageFixture(t, pool, false)
				}
				stored, err := f.store.Get(t.Context(), f.name)
				if err != nil {
					t.Fatal(err)
				}
				f.store.mu.Lock()
				from := len(f.store.gets)
				f.store.mu.Unlock()
				if pool {
					_, err = f.service.loadAuctionJob(t.Context(), stored, "")
				} else {
					_, err = f.service.loadJob(t.Context(), stored, "")
				}
				if schema2 != errors.Is(err, errFormatNewer) || (!schema2 && err != nil) {
					t.Fatalf("worker load = %v", err)
				}
				f.store.mu.Lock()
				gets := append([]string(nil), f.store.gets[from:]...)
				f.store.mu.Unlock()
				looked := false
				for _, name := range gets {
					looked = looked || name == lostMarkerName(f.id)
				}
				if looked == schema2 {
					t.Fatalf("reads = %q: looked for a marker = %v, want %v", gets, looked, !schema2)
				}
			})
		}
	}
}

// Check 4 compares the record's sealed and end_bound with the context's on
// every read, and for schema 1 the context's are false and none: a schema 1
// record that carries either is not this job's record.
func TestSchema1RecordWithSchema2FieldsFailsCheck4(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, name := range []string{"end_bound", "sealed"} {
			t.Run(fmt.Sprintf("pool=%v/%s", pool, name), func(t *testing.T) {
				f := newStorageFixture(t, pool)
				var lines []string
				f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
				// The record as it is passes, for a reader and for a rewrite.
				op := &storageOperation{job: f.held, protector: f.service.storage.protector}
				if !validRecordFor(op, f.record) {
					t.Fatal("the unchanged record is not valid for a rewrite")
				}
				if _, err := f.load(t); err != nil {
					t.Fatalf("the unchanged record did not load: %v", err)
				}
				var b []byte
				if pool {
					b = writePoolRecord(t, f, func(j *auctionJob) {
						if name == "sealed" {
							j.Sealed = true
						} else {
							j.EndBound = endBound(j.ExpiresAt + 3600)
						}
					})
				} else {
					bad := f.managed
					if name == "sealed" {
						bad.Sealed = true
					} else {
						bad.EndBound = endBound(bad.ExpiresAt + 3600)
					}
					var err error
					if b, err = json.Marshal(bad); err != nil {
						t.Fatal(err)
					}
					if bytes.Equal(b, f.record) {
						t.Fatal("the record did not change")
					}
					f.writeRecord(t, b)
				}
				if !bytes.Contains(b, []byte(`"`+name+`":`)) {
					t.Fatalf("the record does not carry %s: %s", name, b)
				}
				_, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
				if apiErr == nil || apiErr.Status != 500 || apiErr.Code != "batch_state_invalid" {
					t.Fatalf("got %+v, want 500 batch_state_invalid", apiErr)
				}
				wantLine := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=4", f.id, heldTestEpoch.String())
				if len(lines) != 1 || lines[0] != wantLine {
					t.Errorf("invalid lines = %q, want %q", lines, wantLine)
				}
				var failed *heldCheckError
				if _, err := f.load(t); !errors.As(err, &failed) || failed.check != 4 {
					t.Fatalf("worker load = %v, want a failure of check 4", err)
				}
				if validRecordFor(op, b) {
					t.Error("the record is valid for a rewrite")
				}
			})
		}
	}
}

// A job that finishes writes its finished name without having read and bound
// what is there. A record of another schema under that name is passed over:
// it is neither replaced nor repaired, nothing of it is opened, and the job's
// active record stays.
// respellRecord returns a record's JSON with one member given another
// spelling, added when the record does not have it, or taken out when the
// spelling is empty.
func respellRecord(t *testing.T, record []byte, member, spelling string) []byte {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal(record, &members); err != nil {
		t.Fatal(err)
	}
	if spelling == "" {
		if _, there := members[member]; !there {
			t.Fatalf("the record has no %s to take out", member)
		}
		delete(members, member)
	} else {
		members[member] = json.RawMessage(spelling)
	}
	respelled, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	return respelled
}

// appendMember returns a record's JSON with one more member written after
// its last one, whether or not the record already has a member of that name.
func appendMember(t *testing.T, record []byte, member, spelling string) []byte {
	t.Helper()
	body, closed := bytes.CutSuffix(record, []byte("}"))
	if !closed || len(body) < 2 {
		t.Fatalf("not a record to append to: %s", record)
	}
	appended := fmt.Appendf(bytes.Clone(body), `,"%s":%s}`, member, spelling)
	if !json.Valid(appended) {
		t.Fatalf("the appended record is no JSON: %s", appended)
	}
	return appended
}

// TestCheck4ReadsTheRecordsOwnSpelling: check 4 compares the two members of
// a schema 2 record as the record spells them. A member that is left out,
// one that is null and one that is zero are three different records, which
// a decoded struct does not tell apart.
func TestCheck4ReadsTheRecordsOwnSpelling(t *testing.T) {
	const schema1, unsealed, sealed, zeroBound = "schema 1", "schema 2 unsealed", "schema 2 sealed", "schema 2 with end_bound 0"
	fixtures := map[string]func(*testing.T, bool) *storageFixture{
		schema1:  func(t *testing.T, pool bool) *storageFixture { return newStorageFixture(t, pool) },
		unsealed: func(t *testing.T, pool bool) *storageFixture { return newSchema2StorageFixture(t, pool, false) },
		sealed:   func(t *testing.T, pool bool) *storageFixture { return newSchema2StorageFixture(t, pool, true) },
		zeroBound: func(t *testing.T, pool bool) *storageFixture {
			return newSchema2StorageFixtureWith(t, pool, false, func(m *sealedfmt.Manifest) { m.EndBound = 0 })
		},
	}
	cases := []struct {
		fixture, member, spelling string
		stands                    bool
	}{
		// Schema 1 has no end_bound at all, and its sealed is false.
		{schema1, "", "", true},
		{schema1, "sealed", "false", true},
		{schema1, "sealed", "null", false},
		{schema1, "sealed", "0", false},
		{schema1, "end_bound", "0", false},
		{schema1, "end_bound", "null", false},
		// Schema 2: sealed is a Boolean or left out, end_bound is there.
		{unsealed, "", "", true},
		{unsealed, "sealed", "false", true},
		{unsealed, "sealed", "null", false},
		{unsealed, "sealed", `"false"`, false},
		{unsealed, "end_bound", "", false},
		{unsealed, "end_bound", "null", false},
		{sealed, "", "", true},
		{sealed, "sealed", "", false},
		{sealed, "sealed", "null", false},
		{sealed, "sealed", "1", false},
		{sealed, "end_bound", "", false},
		// The value of end_bound is not judged: zero is a bound like another,
		// and it has to be in the record like another.
		{zeroBound, "", "", true},
		{zeroBound, "end_bound", "", false},
		{zeroBound, "end_bound", "null", false},
		{zeroBound, "end_bound", "-0", false},
		{zeroBound, "end_bound", "1", false},
		// A member written twice, or under a name the decoder reads as the
		// same one: the comparison reads the member the decoder reads, which
		// is the last. ("+" appends the member to the record as it is.)
		{sealed, "+sealed", "false", false},
		{sealed, "+SEALED", "false", false},
		{sealed, "+sealed", "true", true},
		{sealed, "+end_bound", "1", false},
		{sealed, "+End_Bound", "1", false},
		{sealed, "+end_bound", "null", false},
		{unsealed, "+Sealed", "true", false},
		{unsealed, "+Sealed", "false", true},
		{schema1, "+End_Bound", "0", false},
		{schema1, "+SEALED", "true", false},
		{schema1, "+SEALED", "null", false},
	}
	for _, pool := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("pool=%v/%s/%s=%s", pool, tc.fixture, tc.member, tc.spelling), func(t *testing.T) {
				f := fixtures[tc.fixture](t, pool)
				var lines []string
				f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
				record := f.record
				if name, appended := strings.CutPrefix(tc.member, "+"); appended {
					record = appendMember(t, f.record, name, tc.spelling)
					f.writeRecord(t, record)
				} else if tc.member != "" {
					record = respellRecord(t, f.record, tc.member, tc.spelling)
					f.writeRecord(t, record)
				}
				if tc.fixture == zeroBound && tc.member == "" && !bytes.Contains(record, []byte(`"end_bound":0`)) {
					t.Fatalf("the record does not carry its end_bound of zero: %s", record)
				}
				op := &storageOperation{job: f.held, protector: f.service.storage.protector}
				// A Pool record of schema 2 is never valid for a rewrite.
				rewritable := tc.stands && !(pool && tc.fixture != schema1)
				if got := validRecordFor(op, record); got != rewritable {
					t.Errorf("valid for a rewrite = %v, want %v", got, rewritable)
				}
				_, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
				_, loadErr := f.load(t)
				var failed *heldCheckError
				switch {
				case !tc.stands:
					if apiErr == nil || apiErr.Status != 500 || apiErr.Code != "batch_state_invalid" {
						t.Errorf("the owner's read = %+v, want 500 batch_state_invalid", apiErr)
					}
					if !errors.As(loadErr, &failed) || failed.check != 4 {
						t.Errorf("worker load = %v, want a failure of check 4", loadErr)
					}
					wantLine := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=4", f.id, heldTestEpoch.String())
					if len(lines) == 0 || lines[0] != wantLine {
						t.Errorf("invalid lines = %q, want %q first", lines, wantLine)
					}
				case tc.fixture == schema1:
					if apiErr != nil || loadErr != nil {
						t.Errorf("the owner's read = %+v, worker load = %v; want both to pass", apiErr, loadErr)
					}
				case tc.fixture == sealed && !pool:
					// Every check passed, and a sealed managed job is served:
					// the owner's read without the two sealed headers ends at
					// check six, and a worker takes the job.
					if apiErr == nil || apiErr.Status != 400 || apiErr.Code != "sealed_header_required" {
						t.Errorf("the owner's read = %+v, want 400 sealed_header_required", apiErr)
					}
					if loadErr != nil {
						t.Errorf("worker load = %v, want the job served", loadErr)
					}
				default:
					// Every check passed, and the job is passed over.
					if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "batch_format_newer" {
						t.Errorf("the owner's read = %+v, want 503 batch_format_newer", apiErr)
					}
					if !errors.Is(loadErr, errFormatNewer) {
						t.Errorf("worker load = %v, want the pass-over", loadErr)
					}
				}
				if tc.stands && len(lines) != 0 {
					t.Errorf("lines of a record that stands: %q", lines)
				}
			})
		}
	}

	// What is no JSON object has neither member, and matches no context.
	plain := newStorageFixture(t, false)
	for _, record := range []string{"", "{", "[]", "null", " null", `"sealed"`, `{"sealed":false,}`} {
		if matchesSchema2Copies([]byte(record), plain.held) {
			t.Errorf("%q matches a context of schema 1", record)
		}
	}
	if !matchesSchema2Copies([]byte("{}"), plain.held) {
		t.Error("a record without the two members does not match a context of schema 1")
	}

	// A rewrite keeps a bound of zero: the record that is decoded and
	// written again still has the member, and is still valid.
	f := fixtures[zeroBound](t, false)
	op := &storageOperation{job: f.held, protector: f.service.storage.protector}
	decoded, err := decodeJob(f.record)
	if err != nil {
		t.Fatal(err)
	}
	decoded.Status = StatusCompleted
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(again, []byte(`"end_bound":0`)) || !validRecordFor(op, again) {
		t.Errorf("a rewritten record lost its end_bound of zero or is not valid: %s", again)
	}
	// A Pool record's decoding keeps it too. No Pool record of schema 2 is
	// written, so what is compared is the record's own copies with its
	// context, not the write's check.
	pool := fixtures[zeroBound](t, true)
	decodedPool, err := decodeAuctionJob(pool.record)
	if err != nil {
		t.Fatal(err)
	}
	if decodedPool.EndBound == nil || *decodedPool.EndBound != 0 {
		t.Fatalf("the decoded Pool record's end_bound = %v, want 0", decodedPool.EndBound)
	}
	decodedPool.Status = StatusCompleted
	againPool, err := json.Marshal(decodedPool)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(againPool, []byte(`"end_bound":0`)) || !matchesSchema2Copies(againPool, pool.held) {
		t.Errorf("a Pool record decoded and written again lost its end_bound of zero: %s", againPool)
	}
}

func TestFinishingPassesOverARecordOfAnotherSchema(t *testing.T) {
	incumbents := []string{"schema 2", "schema 2 that fails its check", "unknown schema"}
	for _, pool := range []bool{false, true} {
		for _, incumbent := range incumbents {
			t.Run(fmt.Sprintf("pool=%v/%s", pool, incumbent), func(t *testing.T) {
				f := newStorageFixture(t, pool)
				// The worker's load keeps the schema 1 manifest in memory.
				op, err := f.load(t)
				if err != nil {
					t.Fatal(err)
				}
				ctx := storageContext(t.Context(), op)
				finished := terminalJobName(f.id)
				var data []byte
				if pool {
					f.pool.Status = StatusCompleted
					f.pool.State = auctionStateRegistered
					f.pool.WorkspaceID = "fixture"
					data, _ = json.Marshal(f.pool)
					finished = auctionTerminalJobName(f.id)
				} else {
					f.managed.Status = StatusCompleted
					data, _ = json.Marshal(f.managed)
				}
				f.writeRecord(t, data)
				active, err := f.store.Get(ctx, f.name)
				if err != nil {
					t.Fatal(err)
				}

				// A job of schema 2 with the same id: its manifest takes the
				// stored one's place, and its record is under the finished name.
				m := sealedfmt.Manifest{
					BatchID: f.id, Kind: op.job.manifest.Kind, Sealed: !pool, Owner: op.job.manifest.Owner,
					Endpoint: op.job.manifest.Endpoint, Model: op.job.manifest.Model, Count: op.job.manifest.Count,
					CreatedAt: op.job.manifest.CreatedAt, DeadlineBound: op.job.manifest.DeadlineBound,
					Epoch: heldTestEpoch, EndBound: op.job.manifest.DeadlineBound + 3600, Pool: op.job.manifest.Pool,
				}
				record := data
				if !pool {
					var headerHash [sealedfmt.HashSize]byte
					headerHash[0] = 0x44
					m.Seal = &sealedfmt.ManifestSeal{HeaderHash: headerHash, ResultSuite: sealedfmt.SuiteX25519, ResultKey: bytes.Repeat([]byte{5}, 32)}
					other := f.managed
					other.Sealed, other.EndBound = true, endBound(m.EndBound)
					record, _ = json.Marshal(other)
				}
				manifest, other := sealSchema2Manifest(t, f.writer, m, f.manifestName)
				f.put(t, f.manifestName, manifest)
				sealedFor := finished
				if incumbent == "schema 2 that fails its check" {
					// An envelope made for the active name has the wrong MAC here.
					sealedFor = f.name
				}
				stored, err := f.writer.sealRecord(other, sealedFor, record)
				if err != nil {
					t.Fatal(err)
				}
				if incumbent == "unknown schema" {
					e, ok := format3.ParseEnvelope(stored)
					if !ok {
						t.Fatal("envelope")
					}
					e.Schema = unknownSchema
					if stored, err = e.Encode(); err != nil {
						t.Fatal(err)
					}
				}
				f.put(t, finished, stored)
				before, err := f.store.Get(ctx, finished)
				if err != nil {
					t.Fatal(err)
				}
				if e, ok := format3.ParseEnvelope(before.Data); !ok || e.Schema == format3.RecordSchema {
					t.Fatalf("incumbent envelope = %+v, %v", e.Schema, ok)
				}
				unchanged := func(when string) {
					t.Helper()
					after, err := f.store.Get(ctx, finished)
					if err != nil || after.Generation != before.Generation || !bytes.Equal(after.Data, before.Data) {
						t.Fatalf("%s: the finished record of another schema changed (%v)", when, err)
					}
					still, err := f.store.Get(ctx, f.name)
					if err != nil || still.Generation != active.Generation {
						t.Fatalf("%s: the active record did not stay (%v)", when, err)
					}
				}

				f.store.mu.Lock()
				from := len(f.store.gets)
				f.store.mu.Unlock()
				if err := f.service.finishStoredRecord(ctx, finished, active.Data); !errors.Is(err, errFormatNewer) {
					t.Fatalf("finishStoredRecord = %v, want errFormatNewer", err)
				}
				// The one read is of the finished name: nothing of the other
				// job is opened, so its manifest is not fetched.
				f.store.mu.Lock()
				gets := append([]string(nil), f.store.gets[from:]...)
				f.store.mu.Unlock()
				if !reflect.DeepEqual(gets, []string{finished}) {
					t.Fatalf("reads = %q, want only %q", gets, finished)
				}
				unchanged("after finishStoredRecord")

				// And through the worker that meets the finished active record.
				if pool {
					f.service.scanAuctionObject(ctx, ObjectMeta{Name: f.name, Generation: active.Generation})
					f.service.waitAuctionWorkerIdle()
				} else if _, _, _, err := f.service.claim(ctx, f.name); !errors.Is(err, errFormatNewer) {
					t.Fatalf("claim = %v, want errFormatNewer", err)
				}
				unchanged("after the worker")
			})
		}
	}

	// The comparison is with the job's own schema, in both directions: a job
	// of schema 2 does not replace a schema 1 record either.
	t.Run("schema 1 under a schema 2 job", func(t *testing.T) {
		f := newSchema2StorageFixture(t, false, true)
		stored, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		op, _, err := f.service.openRecord(t.Context(), stored, "")
		if err != nil {
			t.Fatal(err)
		}
		ctx := storageContext(t.Context(), op)
		finished := terminalJobName(f.id)
		m := op.job.manifest
		_, older, err := f.writer.sealManifest(m, f.manifestName)
		if err != nil {
			t.Fatal(err)
		}
		plain := f.managed
		plain.Sealed, plain.EndBound = false, nil
		record, _ := json.Marshal(plain)
		incumbent, err := f.writer.sealRecord(older, finished, record)
		if err != nil {
			t.Fatal(err)
		}
		f.put(t, finished, incumbent)
		before, _ := f.store.Get(ctx, finished)
		if e, ok := format3.ParseEnvelope(before.Data); !ok || e.Schema != format3.RecordSchema {
			t.Fatalf("incumbent envelope = %+v, %v", e.Schema, ok)
		}
		if err := f.service.finishStoredRecord(ctx, finished, f.record); !errors.Is(err, errFormatNewer) {
			t.Fatalf("finishStoredRecord = %v, want errFormatNewer", err)
		}
		after, err := f.store.Get(ctx, finished)
		if err != nil || after.Generation != before.Generation || !bytes.Equal(after.Data, before.Data) {
			t.Fatalf("the schema 1 record changed (%v)", err)
		}
	})
}

// The guard of the finishing write is for a record of another schema, and
// for nothing else. A record without an envelope and a record of the job's
// own schema are met as they were before the guard: what does not pass its
// checks is repaired, and the job's own finished record is kept as it is.
func TestFinishingRepairsAndKeepsARecordOfItsOwnSchema(t *testing.T) {
	fixtures := map[string]func(*testing.T) (*storageFixture, *storageOperation, string, []byte){
		"schema 1 managed": func(t *testing.T) (*storageFixture, *storageOperation, string, []byte) {
			f := newStorageFixture(t, false)
			op, err := f.load(t)
			if err != nil {
				t.Fatal(err)
			}
			f.managed.Status = StatusCompleted
			data, _ := json.Marshal(f.managed)
			return f, op, terminalJobName(f.id), data
		},
		"schema 1 pool": func(t *testing.T) (*storageFixture, *storageOperation, string, []byte) {
			f := newStorageFixture(t, true)
			op, err := f.load(t)
			if err != nil {
				t.Fatal(err)
			}
			f.pool.Status = StatusCompleted
			f.pool.State = auctionStateRegistered
			f.pool.WorkspaceID = "fixture"
			data, _ := json.Marshal(f.pool)
			return f, op, auctionTerminalJobName(f.id), data
		},
		"schema 2 sealed managed": func(t *testing.T) (*storageFixture, *storageOperation, string, []byte) {
			f := newSchema2StorageFixture(t, false, true)
			stored, err := f.store.Get(t.Context(), f.name)
			if err != nil {
				t.Fatal(err)
			}
			op, _, err := f.service.openRecord(t.Context(), stored, "")
			if err != nil {
				t.Fatal(err)
			}
			f.managed.Status = StatusCompleted
			f.managed.EndedAt = *f.managed.EndBound - 10
			data, _ := json.Marshal(f.managed)
			return f, op, terminalJobName(f.id), data
		},
	}
	for name, make := range fixtures {
		// holdsTheJobsRecord reads the finished name as any reader does.
		holdsTheJobsRecord := func(t *testing.T, f *storageFixture, op *storageOperation, finished string, data []byte) StoredObject {
			t.Helper()
			after, err := f.store.Get(t.Context(), finished)
			if err != nil {
				t.Fatal(err)
			}
			e, ok := format3.ParseEnvelope(after.Data)
			if !ok || e.Schema != op.job.schema {
				t.Fatalf("finished envelope = %+v, %v, want schema %d", e.Schema, ok, op.job.schema)
			}
			h, plain, err := f.service.openRecord(t.Context(), after, "")
			if err != nil || h == nil || h.job.manifestHash != op.job.manifestHash {
				t.Fatalf("the finished record does not open as the job's: %v", err)
			}
			var a, b any
			if decodeExactJSON(plain, &a) != nil || decodeExactJSON(data, &b) != nil || !reflect.DeepEqual(a, b) {
				t.Fatalf("the finished record is not the job's: %s", plain)
			}
			return after
		}
		for _, incumbent := range []string{"the record without an envelope", "bytes that are no record"} {
			t.Run(name+"/"+incumbent, func(t *testing.T) {
				f, op, finished, data := make(t)
				ctx := storageContext(t.Context(), op)
				raw := data
				if incumbent == "bytes that are no record" {
					raw = []byte(`{}`)
				}
				if _, ok := format3.ParseEnvelope(raw); ok {
					t.Fatal("the incumbent has an envelope")
				}
				f.put(t, finished, raw)
				before, _ := f.store.Get(ctx, finished)
				if err := f.service.finishStoredRecord(ctx, finished, data); err != nil {
					t.Fatalf("finishStoredRecord = %v, want the repair", err)
				}
				if after := holdsTheJobsRecord(t, f, op, finished, data); after.Generation == before.Generation {
					t.Fatal("the incumbent was not replaced")
				}
			})
		}
		t.Run(name+"/a record of its own schema that fails its check", func(t *testing.T) {
			f, op, finished, data := make(t)
			ctx := storageContext(t.Context(), op)
			// An envelope made for the active name has the wrong MAC here.
			wrong, err := f.writer.sealRecord(f.held, f.name, data)
			if err != nil {
				t.Fatal(err)
			}
			if e, ok := format3.ParseEnvelope(wrong); !ok || e.Schema != op.job.schema {
				t.Fatalf("incumbent envelope = %+v, %v", e.Schema, ok)
			}
			f.put(t, finished, wrong)
			before, _ := f.store.Get(ctx, finished)
			if err := f.service.finishStoredRecord(ctx, finished, data); err != nil {
				t.Fatalf("finishStoredRecord = %v, want the repair", err)
			}
			if after := holdsTheJobsRecord(t, f, op, finished, data); after.Generation == before.Generation {
				t.Fatal("the incumbent was not replaced")
			}
		})
		// An incumbent that opens, and is the job's record as a JSON value,
		// but fails check 4 is repaired like any record that fails its
		// checks: kept, it would be the job's only record and no reader could
		// read it. Two such records differ only in a member the record
		// repeats, which a JSON value keeps once.
		variants := []struct {
			name string
			// schema2 is for a variant whose member only a record of
			// schema 2 has: a record of schema 1 without it would not be
			// the job's record as a JSON value.
			schema2 bool
			make    func(op *storageOperation, data []byte) (finishing, incumbent []byte)
		}{
			{name: "sealed repeated in another case, in the other order", make: func(op *storageOperation, data []byte) ([]byte, []byte) {
				own, other := strconv.FormatBool(op.job.sealed), strconv.FormatBool(!op.job.sealed)
				body := data[:len(data)-1]
				finishing := append(append([]byte{}, body...), `,"SEALED":`+other+`,"sealed":`+own+`}`...)
				incumbent := append(append([]byte{}, body...), `,"sealed":`+own+`,"SEALED":`+other+`}`...)
				return finishing, incumbent
			}},
			{name: "the id with another type before its copy", make: func(_ *storageOperation, data []byte) ([]byte, []byte) {
				return data, append([]byte(`{"id":0,`), data[1:]...)
			}},
			{name: "sealed with another type before its copy", schema2: true, make: func(_ *storageOperation, data []byte) ([]byte, []byte) {
				return data, append([]byte(`{"sealed":"true",`), data[1:]...)
			}},
			{name: "end_bound with another type before its copy", schema2: true, make: func(_ *storageOperation, data []byte) ([]byte, []byte) {
				return data, append([]byte(`{"end_bound":"0",`), data[1:]...)
			}},
		}
		for _, v := range variants {
			if v.schema2 && !strings.HasPrefix(name, "schema 2") {
				continue
			}
			t.Run(name+"/a record equal as JSON that fails check 4: "+v.name, func(t *testing.T) {
				f, op, finished, data := make(t)
				ctx := storageContext(t.Context(), op)
				finishing, incumbent := v.make(op, data)
				if !validRecordFor(op, finishing) {
					t.Fatalf("the job's record fails check 4: %s", finishing)
				}
				if validRecordFor(op, incumbent) {
					t.Fatalf("the incumbent passes check 4: %s", incumbent)
				}
				var a, b any
				if decodeExactJSON(incumbent, &a) != nil || decodeExactJSON(finishing, &b) != nil || !reflect.DeepEqual(a, b) {
					t.Fatalf("the incumbent is not the job's record as a JSON value: %s", incumbent)
				}
				envelope, err := f.writer.sealRecord(f.held, finished, incumbent)
				if err != nil {
					t.Fatal(err)
				}
				f.put(t, finished, envelope)
				before, _ := f.store.Get(ctx, finished)
				if h, plain, err := f.service.openRecord(ctx, before, ""); err != nil || h == nil || !bytes.Equal(plain, incumbent) {
					t.Fatalf("the incumbent does not open as the job's: %v", err)
				}
				if err := f.service.finishStoredRecord(ctx, finished, finishing); err != nil {
					t.Fatalf("finishStoredRecord = %v, want the repair", err)
				}
				after := holdsTheJobsRecord(t, f, op, finished, finishing)
				if after.Generation == before.Generation {
					t.Fatal("the incumbent that fails check 4 was kept")
				}
				if _, plain, err := f.service.openRecord(ctx, after, ""); err != nil || !validRecordFor(op, plain) {
					t.Fatalf("the finished record fails check 4 (%v): %s", err, plain)
				}
			})
		}
		// An incumbent that opens, passes check 4 and is the job's record as
		// a JSON value, but decodes to another record, is replaced as well:
		// kept, it would be the job's only record, and its readers would read
		// another job than the one finishing wrote. The two differ only in
		// which copy of a member repeated in another case comes last, which a
		// JSON value does not see and the decoder takes.
		t.Run(name+"/a record equal as JSON that passes check 4 and decodes otherwise", func(t *testing.T) {
			f, op, finished, data := make(t)
			ctx := storageContext(t.Context(), op)
			body := data[:len(data)-1]
			last, first := `"next_attempt_at":2`, `"NEXT_ATTEMPT_AT":1`
			if op.job.manifest.Kind == format3.KindPool {
				last, first = `"kept_results":[{"run":"1-1","items":"0"}]`, `"KEPT_RESULTS":[]`
			}
			finishing := append(append([]byte{}, body...), ","+first+","+last+"}"...)
			incumbent := append(append([]byte{}, body...), ","+last+","+first+"}"...)
			if !validRecordFor(op, finishing) || !validRecordFor(op, incumbent) {
				t.Fatalf("a record fails check 4:\n%s\n%s", finishing, incumbent)
			}
			var a, b any
			if decodeExactJSON(incumbent, &a) != nil || decodeExactJSON(finishing, &b) != nil || !reflect.DeepEqual(a, b) {
				t.Fatalf("the incumbent is not the job's record as a JSON value: %s", incumbent)
			}
			// As a reader decodes them, the two are different jobs.
			decodedAlike := func() bool {
				if op.job.manifest.Kind == format3.KindPool {
					x, errX := decodeAuctionJob(incumbent)
					y, errY := decodeAuctionJob(finishing)
					return errX != nil || errY != nil || reflect.DeepEqual(x, y) || len(x.KeptResults) == len(y.KeptResults)
				}
				x, errX := decodeJob(incumbent)
				y, errY := decodeJob(finishing)
				return errX != nil || errY != nil || reflect.DeepEqual(x, y) || x.NextAttemptAt == y.NextAttemptAt
			}
			if decodedAlike() {
				t.Fatalf("the two records decode alike: %s", incumbent)
			}
			envelope, err := f.writer.sealRecord(f.held, finished, incumbent)
			if err != nil {
				t.Fatal(err)
			}
			f.put(t, finished, envelope)
			before, _ := f.store.Get(ctx, finished)
			if err := f.service.finishStoredRecord(ctx, finished, finishing); err != nil {
				t.Fatalf("finishStoredRecord = %v, want the repair", err)
			}
			after := holdsTheJobsRecord(t, f, op, finished, finishing)
			if after.Generation == before.Generation {
				t.Fatal("an incumbent that decodes to another record was kept")
			}
			// The same record again is kept: what decides is how it decodes.
			if err := f.service.finishStoredRecord(ctx, finished, finishing); err != nil {
				t.Fatalf("finishing again = %v", err)
			}
			if again, _ := f.store.Get(ctx, finished); again.Generation != after.Generation {
				t.Fatal("the job's own record was replaced")
			}
		})
		t.Run(name+"/its own finished record", func(t *testing.T) {
			f, op, finished, data := make(t)
			ctx := storageContext(t.Context(), op)
			if err := f.service.finishStoredRecord(ctx, finished, data); err != nil {
				t.Fatalf("the first finishing write = %v", err)
			}
			before := holdsTheJobsRecord(t, f, op, finished, data)
			if err := f.service.finishStoredRecord(ctx, finished, data); err != nil {
				t.Fatalf("finishStoredRecord = %v over the job's own record", err)
			}
			after, err := f.store.Get(ctx, finished)
			if err != nil || after.Generation != before.Generation || !bytes.Equal(after.Data, before.Data) {
				t.Fatalf("the job's own finished record changed (%v)", err)
			}
		})
	}
}

// Check 4 reads the copy of end_bound as it is spelt, and the decoder reads
// -0 as 0. So under a bound of zero, which a manifest may hold, a stored
// record can be the job's record as a JSON value and decode to the same job
// as the record finishing writes, and still fail check 4: its last copy of
// end_bound, in another case, is -0. Finishing replaces it, so that what is
// kept passes the check every reader makes.
func TestFinishingReplacesARecordThatOnlyCheck4Refuses(t *testing.T) {
	f := newSchema2StorageFixtureWith(t, false, true, func(m *sealedfmt.Manifest) { m.EndBound = 0 })
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatal(err)
	}
	op, _, err := f.service.openRecord(t.Context(), stored, "")
	if err != nil {
		t.Fatal(err)
	}
	if op.job.schema != sealedfmt.RecordSchema || !op.job.sealed || op.job.endBound != 0 {
		t.Fatalf("the job is not a sealed job of schema 2 with a bound of zero: %+v", op.job)
	}
	f.managed.Status = StatusCompleted
	data, _ := json.Marshal(f.managed)
	if !bytes.Contains(data, []byte(`"end_bound":0`)) {
		t.Fatalf("the job's record has no bound of zero: %s", data)
	}
	body := data[:len(data)-1]
	finishing := append(append([]byte{}, body...), `,"END_BOUND":-0,"end_bound":0}`...)
	incumbent := append(append([]byte{}, body...), `,"end_bound":0,"END_BOUND":-0}`...)
	if !validRecordFor(op, finishing) || validRecordFor(op, incumbent) {
		t.Fatalf("check 4 does not tell the two apart:\n%s\n%s", finishing, incumbent)
	}
	var a, b any
	if decodeExactJSON(incumbent, &a) != nil || decodeExactJSON(finishing, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Fatalf("the incumbent is not the job's record as a JSON value: %s", incumbent)
	}
	x, errX := decodeJob(incumbent)
	y, errY := decodeJob(finishing)
	if errX != nil || errY != nil || !reflect.DeepEqual(x, y) {
		t.Fatalf("the two records do not decode alike: %v %v", errX, errY)
	}
	ctx := storageContext(t.Context(), op)
	finished := terminalJobName(f.id)
	envelope, err := f.writer.sealRecord(f.held, finished, incumbent)
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, finished, envelope)
	before, _ := f.store.Get(ctx, finished)
	if err := f.service.finishStoredRecord(ctx, finished, finishing); err != nil {
		t.Fatalf("finishStoredRecord = %v, want the repair", err)
	}
	after, err := f.store.Get(ctx, finished)
	if err != nil {
		t.Fatal(err)
	}
	if after.Generation == before.Generation {
		t.Fatal("a record that check 4 refuses was kept")
	}
	h, plain, err := f.service.openRecord(ctx, after, "")
	if err != nil || h == nil || !validRecordFor(h, plain) {
		t.Fatalf("what finishing left does not pass check 4: %v %s", err, plain)
	}
}

func TestLoadSealedJob(t *testing.T) {
	// Valid sealed managed schema 2 job loads with its operation and writes nothing.
	f := newSchema2StorageFixture(t, false, true)
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatal(err)
	}
	f.store.mu.Lock()
	putsBefore := len(f.store.puts)
	f.store.mu.Unlock()
	loaded, err := f.service.loadSealedJob(t.Context(), stored)
	if err != nil {
		t.Fatalf("loadSealedJob: %v", err)
	}
	if loaded.ID != f.id || !loaded.Sealed || !reflect.DeepEqual(loaded.EndBound, f.managed.EndBound) || loaded.EndBound == nil {
		t.Fatalf("loaded job = %+v", loaded)
	}
	if loaded.storage == nil || loaded.storage.job == nil ||
		loaded.storage.job.schema != sealedfmt.RecordSchema ||
		!loaded.storage.job.sealed || loaded.storage.job.seal == nil ||
		loaded.storage.job.manifest.Kind != format3.KindManaged {
		t.Fatalf("loaded operation = %+v", loaded.storage)
	}
	f.store.mu.Lock()
	putsAfter := len(f.store.puts)
	f.store.mu.Unlock()
	if putsAfter != putsBefore {
		t.Fatalf("loadSealedJob wrote %d objects, want 0", putsAfter-putsBefore)
	}

	// Non-sealed-managed records answer errSealedConflict and write nothing.
	readFixture := func(t *testing.T, f *storageFixture) (*storageFixture, StoredObject) {
		t.Helper()
		o, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		return f, o
	}
	conflictCases := []struct {
		name  string
		setup func(*testing.T) (*storageFixture, StoredObject)
	}{
		{"unsealed schema 2 managed", func(t *testing.T) (*storageFixture, StoredObject) {
			return readFixture(t, newSchema2StorageFixture(t, false, false))
		}},
		{"sealed schema 2 pool", func(t *testing.T) (*storageFixture, StoredObject) {
			return readFixture(t, newSchema2StorageFixture(t, true, true))
		}},
		{"unsealed schema 2 pool", func(t *testing.T) (*storageFixture, StoredObject) {
			return readFixture(t, newSchema2StorageFixture(t, true, false))
		}},
		{"schema 1 managed", func(t *testing.T) (*storageFixture, StoredObject) { return readFixture(t, newStorageFixture(t, false)) }},
		{"format 2 record", func(t *testing.T) (*storageFixture, StoredObject) {
			f := newStorageFixture(t, false)
			f.put(t, f.name, f.record)
			return readFixture(t, f)
		}},
	}
	for _, tc := range conflictCases {
		t.Run("conflict/"+tc.name, func(t *testing.T) {
			f, obj := tc.setup(t)
			f.store.mu.Lock()
			before := len(f.store.puts)
			f.store.mu.Unlock()
			_, err := f.service.loadSealedJob(t.Context(), obj)
			if !errors.Is(err, errSealedConflict) {
				t.Fatalf("loadSealedJob = %v, want errSealedConflict", err)
			}
			f.store.mu.Lock()
			after := len(f.store.puts)
			f.store.mu.Unlock()
			if after != before {
				t.Fatalf("loadSealedJob wrote %d objects, want 0", after-before)
			}
		})
	}

	// A record that is not an envelope and does not decode as a job of
	// today's format is not a job at all: check 1 fails, as for a read, with
	// its line, and nothing is written.
	for _, data := range []string{"{", "{}", `{"id":"batch_0"}`} {
		t.Run("check 1 failure/"+data, func(t *testing.T) {
			f := newSchema2StorageFixture(t, false, true)
			var lines []string
			f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
			f.store.mu.Lock()
			before := len(f.store.puts)
			f.store.mu.Unlock()
			_, err := f.service.loadSealedJob(t.Context(), StoredObject{Name: f.name, Data: []byte(data)})
			if !errors.Is(err, errStorageInvalid) || errors.Is(err, errSealedConflict) {
				t.Fatalf("loadSealedJob = %v, want check 1 failure", err)
			}
			wantLine := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=unavailable check=1", f.id)
			if len(lines) != 1 || lines[0] != wantLine {
				t.Errorf("log lines = %q, want %q", lines, wantLine)
			}
			f.store.mu.Lock()
			after := len(f.store.puts)
			f.store.mu.Unlock()
			if after != before {
				t.Fatalf("loadSealedJob wrote %d objects, want 0", after-before)
			}
		})
	}

	// Check 4 failure answers a check error, writes batch.custody_invalid, and
	// writes no store object.
	t.Run("check 4 failure", func(t *testing.T) {
		f := newSchema2StorageFixture(t, false, true)
		var lines []string
		f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
		bad := f.managed
		bad.EndBound = endBound(*bad.EndBound + 1)
		b, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		f.writeRecord(t, b)
		obj, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		f.store.mu.Lock()
		before := len(f.store.puts)
		f.store.mu.Unlock()
		_, err = f.service.loadSealedJob(t.Context(), obj)
		var failed *heldCheckError
		if !errors.As(err, &failed) || failed.check != 4 {
			t.Fatalf("loadSealedJob = %v, want check 4 failure", err)
		}
		wantLine := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=4", f.id, heldTestEpoch.String())
		if len(lines) != 1 || lines[0] != wantLine {
			t.Errorf("log lines = %q, want %q", lines, wantLine)
		}
		f.store.mu.Lock()
		after := len(f.store.puts)
		f.store.mu.Unlock()
		if after != before {
			t.Fatalf("loadSealedJob wrote %d objects, want 0", after-before)
		}
	})

	// Without permission, or with a lost epoch, loadSealedJob answers
	// errHeldKeyUnavailable and writes no marker or other object.
	t.Run("without permission", func(t *testing.T) {
		f := newSchema2StorageFixture(t, false, true)
		obj, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		f.clocks.advanceRunning(heldPermissionFor)
		f.store.mu.Lock()
		before := len(f.store.puts)
		f.store.mu.Unlock()
		_, err = f.service.loadSealedJob(t.Context(), obj)
		if !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("loadSealedJob = %v, want errHeldKeyUnavailable", err)
		}
		f.store.mu.Lock()
		after := len(f.store.puts)
		f.store.mu.Unlock()
		if after != before {
			t.Fatalf("loadSealedJob wrote %d objects, want 0", after-before)
		}
	})

	t.Run("epoch lost never writes marker", func(t *testing.T) {
		f := newSchema2StorageFixture(t, false, true)
		obj, err := f.store.Get(t.Context(), f.name)
		if err != nil {
			t.Fatal(err)
		}
		f.keys.setUsable(heldTestEpoch, false)
		f.store.advance(3 * time.Hour)
		f.clocks.advanceRunning(3 * time.Hour)
		f.store.mu.Lock()
		before := len(f.store.puts)
		f.store.mu.Unlock()
		_, err = f.service.loadSealedJob(t.Context(), obj)
		if !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("loadSealedJob = %v, want errHeldKeyUnavailable", err)
		}
		if _, markerErr := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(markerErr, ErrNotFound) {
			t.Fatalf("loadSealedJob wrote a lost marker: %v", markerErr)
		}
		f.store.mu.Lock()
		after := len(f.store.puts)
		f.store.mu.Unlock()
		if after != before {
			t.Fatalf("loadSealedJob wrote %d objects, want 0", after-before)
		}
	})
}

func TestRequestEpochsRateLimit(t *testing.T) {
	// A service without a held runtime does nothing.
	unconfigured := &Service{}
	unconfigured.requestEpochs()
	unconfigured.requestMissingEpoch(heldTestEpoch)

	// A service configured without AskPeers does nothing.
	noAsk := &Service{store: newFakeTimedStore()}
	if err := noAsk.ConfigureHeldStorage(HeldRuntime{Keys: newFakeKeyring(heldTestEpoch), Clocks: newFakeClocks().clocks()}); err != nil {
		t.Fatal(err)
	}
	noAsk.requestEpochs()
	noAsk.requestMissingEpoch(heldOtherEpoch)

	// With AskPeers, calls are limited to once in 30 seconds on the running
	// clock, shared between requestEpochs and requestMissingEpoch.
	clocks := newFakeClocks()
	asks := 0
	s := &Service{store: newFakeTimedStore()}
	if err := s.ConfigureHeldStorage(HeldRuntime{
		Keys:     newFakeKeyring(heldTestEpoch),
		Clocks:   clocks.clocks(),
		AskPeers: func() { asks++ },
	}); err != nil {
		t.Fatal(err)
	}
	s.requestEpochs()
	s.requestEpochs()
	if asks != 1 {
		t.Fatalf("two immediate calls asked %d times, want 1", asks)
	}
	clocks.advanceRunning(29 * time.Second)
	s.requestEpochs()
	if asks != 1 {
		t.Fatalf("call at 29s asked %d times, want 1", asks)
	}
	clocks.advanceRunning(time.Second)
	s.requestEpochs()
	if asks != 2 {
		t.Fatalf("call at 30s asked %d times, want 2", asks)
	}

	// Held epoch does not ask; missing epoch asks under the same 30s limit.
	clocks.advanceRunning(30 * time.Second)
	s.requestMissingEpoch(heldTestEpoch)
	if asks != 2 {
		t.Fatalf("requestMissingEpoch for held epoch asked %d times, want 2", asks)
	}
	s.requestMissingEpoch(heldOtherEpoch)
	if asks != 3 {
		t.Fatalf("requestMissingEpoch for missing epoch asked %d times, want 3", asks)
	}
	s.requestEpochs()
	if asks != 3 {
		t.Fatalf("requestEpochs inside shared 30s window asked %d times, want 3", asks)
	}
	clocks.advanceRunning(30 * time.Second)
	s.requestEpochs()
	if asks != 4 {
		t.Fatalf("requestEpochs after shared 30s window asked %d times, want 4", asks)
	}
}

// A running clock that cannot be read answers its failure value. Nothing is
// asked on it, and no next time is set from it: the first reading that works
// asks at once.
func TestRequestEpochsOnAFailedClock(t *testing.T) {
	var reading time.Duration
	asks := 0
	s := &Service{store: newFakeTimedStore()}
	clocks := newFakeClocks().clocks()
	clocks.Running = func() time.Duration { return reading }
	if err := s.ConfigureHeldStorage(HeldRuntime{
		Keys:     newFakeKeyring(heldTestEpoch),
		Clocks:   clocks,
		AskPeers: func() { asks++ },
	}); err != nil {
		t.Fatal(err)
	}
	reading = runningClockFailed
	for range 3 {
		s.requestEpochs()
		s.requestMissingEpoch(heldOtherEpoch)
	}
	if asks != 0 {
		t.Fatalf("asked %d times on a failed clock, want 0", asks)
	}
	reading = time.Hour
	s.requestEpochs()
	if asks != 1 {
		t.Fatalf("asked %d times on the first reading that works, want 1", asks)
	}
	s.requestEpochs()
	if asks != 1 {
		t.Fatalf("asked %d times inside 30s of the last ask, want 1", asks)
	}
}

// A Pool record under its own name is checked as a read of that name checks
// it, with the Pool decoder and against its manifest, before it is a
// conflict: one whose copy of the model is not its manifest's fails check 4,
// with its line, and nothing is written.
//
// The model is changed in two ways: to one that is no Pool model, which the
// Pool decoder refuses by itself, and to another spelling of the manifest's
// grade than the manifest's model, which only the comparison with the
// manifest refuses.
func TestLoadSealedJobChecksAPoolRecordAsAReadDoes(t *testing.T) {
	for _, tc := range []struct {
		name, model string
		decodes     bool
	}{
		{name: "a model that is no Pool model", model: "trustedrouter/other"},
		{name: "the grade spelled apart from the manifest's model", model: "efficient", decodes: true},
	} {
		for _, sealed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, sealed: %v", tc.name, sealed), func(t *testing.T) {
				f := newSchema2StorageFixture(t, true, sealed)
				changed := f.pool
				if changed.Model != "trustedrouter/efficient" {
					t.Fatalf("the fixture's model is %q, want trustedrouter/efficient", changed.Model)
				}
				changed.Model = tc.model
				b, err := json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := decodeAuctionJob(b); (err == nil) != tc.decodes {
					t.Fatalf("the Pool decoder reads the model %q: %v, want it read: %v", tc.model, err, tc.decodes)
				}
				f.writeRecord(t, b)
				obj, err := f.store.Get(t.Context(), f.name)
				if err != nil {
					t.Fatal(err)
				}
				var lines []string
				f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
				f.store.mu.Lock()
				before := len(f.store.puts)
				f.store.mu.Unlock()

				_, err = f.service.loadSealedJob(t.Context(), obj)
				var failed *heldCheckError
				if !errors.As(err, &failed) || failed.check != 4 || errors.Is(err, errSealedConflict) {
					t.Fatalf("loadSealedJob = %v, want check 4 failure", err)
				}
				wantLine := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=4", f.id, heldTestEpoch.String())
				if len(lines) != 1 || lines[0] != wantLine {
					t.Errorf("log lines = %q, want %q", lines, wantLine)
				}
				f.store.mu.Lock()
				after := len(f.store.puts)
				f.store.mu.Unlock()
				if after != before {
					t.Fatalf("loadSealedJob wrote %d objects, want 0", after-before)
				}
				if _, err := f.service.loadAuctionJob(t.Context(), obj, ""); !errors.As(err, &failed) || failed.check != 4 {
					t.Fatalf("a read of the record = %v, want check 4 failure", err)
				}
			})
		}
	}
}
