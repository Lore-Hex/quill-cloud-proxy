package batch

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func newSchema2StorageFixture(t *testing.T, pool, sealed bool) *storageFixture {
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
		m.Pool = &format3.PoolTerms{OrderID: f.pool.OrderID, Grade: f.pool.Grade, LimitBPS: int64(f.pool.LimitBPS), LifetimeSeconds: int64(f.pool.LifetimeSeconds), OnDeadline: f.pool.OnDeadline, MinPrivacy: f.pool.MinPrivacy, MaxPrice: f.pool.MaxPrice, FinishWithin: f.pool.FinishWithin}
		f.record, _ = json.Marshal(f.pool)
		input, _ = json.Marshal(auctionEncryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	} else {
		f.managed = newJob(f.id, owner, req, f.clocks.clocks().Custody())
		f.managed.Sealed = sealed
		f.managed.EndBound = m.EndBound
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
	rewritten.EndedAt = rewritten.EndBound - 10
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
	if err := f.writer.checkRecordMAC(f.name, env); err != nil {
		t.Errorf("rewritten record MAC failed: %v", err)
	}
	decoded, err := decodeJob(env.Record)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.Sealed || decoded.EndBound != rewritten.EndBound || decoded.EndedAt != rewritten.EndedAt {
		t.Errorf("rewritten schema 2 fields: sealed=%v end_bound=%d ended_at=%d; want true, %d, %d",
			decoded.Sealed, decoded.EndBound, decoded.EndedAt, rewritten.EndBound, rewritten.EndedAt)
	}

	// Check 4 refuses a schema 2 rewrite when sealed or end_bound differs alone.
	for name, change := range map[string]func(*job){
		"sealed differs":    func(j *job) { j.Sealed = false },
		"end_bound differs": func(j *job) { j.EndBound++ },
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
		"schema 1 with end_bound":   func(j *job) { j.EndBound = j.ExpiresAt + 3600 },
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
	if decodedZero.Sealed || decodedZero.EndBound != 0 || decodedZero.EndedAt != 0 {
		t.Errorf("decoded zero job: sealed=%v end_bound=%d ended_at=%d", decodedZero.Sealed, decodedZero.EndBound, decodedZero.EndedAt)
	}

	withFields := base
	withFields.Sealed = true
	withFields.EndBound = base.ExpiresAt + 3600
	withFields.EndedAt = base.CreatedAt + 1200
	rawSet, err := json.Marshal(withFields)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"sealed":true`, fmt.Sprintf(`"end_bound":%d`, withFields.EndBound), fmt.Sprintf(`"ended_at":%d`, withFields.EndedAt)} {
		if !bytes.Contains(rawSet, []byte(field)) {
			t.Errorf("schema 2 job JSON missing %s: %s", field, rawSet)
		}
	}
	decodedSet, err := decodeJob(rawSet)
	if err != nil {
		t.Fatal(err)
	}
	if !decodedSet.Sealed || decodedSet.EndBound != withFields.EndBound || decodedSet.EndedAt != withFields.EndedAt {
		t.Errorf("decoded schema 2 job: sealed=%v end_bound=%d ended_at=%d; want true, %d, %d",
			decodedSet.Sealed, decodedSet.EndBound, decodedSet.EndedAt, withFields.EndBound, withFields.EndedAt)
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

			// Owner's read answers 503 batch_format_newer with Retry-After 30.
			_, ownerErr := f.service.PrepareGet(t.Context(), "owner", f.id)
			if ownerErr == nil || ownerErr.Status != 503 || ownerErr.Code != "batch_format_newer" || ownerErr.RetryAfter != 30 {
				t.Fatalf("owner read = %+v, want 503 batch_format_newer RetryAfter=30", ownerErr)
			}

			// Another caller gets the 404 of an unknown batch.
			absentID := strings.ReplaceAll(f.id, "1", "2")
			_, absentErr := f.service.PrepareGet(t.Context(), "other", absentID)
			_, otherErr := f.service.PrepareGet(t.Context(), "other", f.id)
			if otherErr == nil || otherErr.Status != 404 || otherErr.Code != "not_found" || !reflect.DeepEqual(otherErr, absentErr) {
				t.Fatalf("other caller read = %+v, absent = %+v", otherErr, absentErr)
			}

			// A worker that meets the record does not claim it.
			if tc.pool {
				if _, err := f.service.loadAuctionJob(t.Context(), before, ""); !errors.Is(err, errFormatNewer) {
					t.Errorf("pool worker load = %v, want errFormatNewer", err)
				}
				f.service.scanAuctionObject(t.Context(), ObjectMeta{Name: f.name, Generation: before.Generation})
				f.service.waitAuctionWorkerIdle()
			} else {
				_, _, ok, err := f.service.claim(t.Context(), f.name)
				if ok || !errors.Is(err, errFormatNewer) {
					t.Errorf("managed claim = ok:%v err:%v, want false, errFormatNewer", ok, err)
				}
				_ = f.service.runAvailable(t.Context())
			}

			after, _ := f.store.Get(t.Context(), f.name)
			if before.Generation != after.Generation || !bytes.Equal(before.Data, after.Data) {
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

			afterThreeHours, _ := f.store.Get(t.Context(), f.name)
			if before.Generation != afterThreeHours.Generation || !bytes.Equal(before.Data, afterThreeHours.Data) {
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
	}{
		{"check 2 manifest", 2, func(t *testing.T, f *storageFixture) {
			f.put(t, f.manifestName, []byte(`{}`))
		}},
		{"check 3 MAC", 3, func(t *testing.T, f *storageFixture) {
			o, _ := f.store.Get(t.Context(), f.name)
			e, _ := format3.ParseEnvelope(o.Data)
			e.MAC[0] ^= 1
			b, _ := e.Encode()
			f.put(t, f.name, b)
		}},
		{"check 4 sealed copy is false", 4, func(t *testing.T, f *storageFixture) {
			bad := f.managed
			bad.Sealed = false
			b, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			f.writeRecord(t, b)
		}},
	}
	for _, tc := range checkCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSchema2StorageFixture(t, false, true)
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
		})
	}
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
