package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type noCloudProtector struct{ t *testing.T }

func (p noCloudProtector) Seal(context.Context, string, string, []byte) ([]byte, error) {
	p.t.Fatal("format 3 reached cloud sealing")
	return nil, nil
}
func (p noCloudProtector) Open(context.Context, string, string, []byte) ([]byte, error) {
	p.t.Fatal("format 3 reached cloud opening")
	return nil, nil
}

type storageFixture struct {
	service                *Service
	store                  *fakeTimedStore
	clocks                 *fakeClocks
	keys                   *fakeKeyring
	writer                 *heldProtector
	held                   *heldJob
	managed                job
	pool                   auctionJob
	isPool                 bool
	id, name, manifestName string
	record                 []byte
}

func newStorageFixture(t *testing.T, pool bool) *storageFixture {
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
	m := format3.Manifest{BatchID: f.id, Kind: format3.KindManaged, Owner: owner, Endpoint: req.Endpoint, Model: req.Model, Count: 1, CreatedAt: f.clocks.clocks().Custody().Unix(), Epoch: heldTestEpoch}
	m.DeadlineBound = m.CreatedAt + 86400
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
		m.Pool = &format3.PoolTerms{OrderID: f.pool.OrderID, Grade: f.pool.Grade, LimitBPS: int64(f.pool.LimitBPS), LifetimeSeconds: int64(f.pool.LifetimeSeconds), OnDeadline: f.pool.OnDeadline, MinPrivacy: f.pool.MinPrivacy, MaxPrice: f.pool.MaxPrice, FinishWithin: f.pool.FinishWithin}
		f.record, _ = json.Marshal(f.pool)
		input, _ = json.Marshal(auctionEncryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	} else {
		f.managed = newJob(f.id, owner, req, f.clocks.clocks().Custody())
		f.record, _ = json.Marshal(f.managed)
		input, _ = json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests})
	}
	manifest, h, err := f.writer.sealManifest(m, f.manifestName)
	if err != nil {
		t.Fatal(err)
	}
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
	// The reader starts with no manifest or content keys cached.
	return f
}
func (f *storageFixture) put(t *testing.T, name string, data []byte) {
	t.Helper()
	cond := PutCondition{Generation: 0}
	if obj, err := f.store.Get(t.Context(), name); err == nil {
		cond.Generation = obj.Generation
	}
	if _, err := f.store.Put(t.Context(), name, data, cond); err != nil {
		t.Fatal(err)
	}
}
func (f *storageFixture) writeRecord(t *testing.T, data []byte) {
	t.Helper()
	encoded, err := f.writer.sealRecord(f.held, f.name, data)
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, f.name, encoded)
}
func (f *storageFixture) load(t *testing.T) (*storageOperation, error) {
	t.Helper()
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		return nil, err
	}
	if f.isPool {
		j, err := f.service.loadAuctionJob(t.Context(), stored, "")
		return j.storage, err
	}
	j, err := f.service.loadJob(t.Context(), stored, "")
	return j.storage, err
}
func expectStorageCode(t *testing.T, s *Service, id, caller, code string) {
	t.Helper()
	_, err := s.PrepareGet(t.Context(), caller, id)
	if err == nil || err.Code != code {
		t.Fatalf("code=%v want %s", err, code)
	}
}

func TestStoragePathsAndChecks(t *testing.T) {
	for _, pool := range []bool{false, true} {
		kind := "managed"
		if pool {
			kind = "pool"
		}
		t.Run(kind, func(t *testing.T) {
			cases := []struct {
				name, code string
				change     func(*storageFixture)
			}{
				{"valid", "", func(*storageFixture) {}},
				{"without custody", "sealing_key_unavailable", func(f *storageFixture) { f.service.storage = nil; f.service.heldKeyring = nil }},
				{"without permission", "sealing_key_unavailable", func(f *storageFixture) { f.clocks.advanceRunning(heldPermissionFor) }},
				{"without epoch", "sealing_key_unavailable", func(f *storageFixture) { f.keys.setUsable(heldTestEpoch, false) }},
				{"new schema", "batch_format_newer", func(f *storageFixture) {
					o, _ := f.store.Get(t.Context(), f.name)
					e, _ := format3.ParseEnvelope(o.Data)
					e.Schema = unknownSchema
					b, _ := e.Encode()
					f.put(t, f.name, b)
				}},
				{"check one", "batch_state_invalid", func(f *storageFixture) {
					o, _ := f.store.Get(t.Context(), f.name)
					f.put(t, f.name, append(o.Data[:len(o.Data)-1], []byte(`,"extra":1}`)...))
				}},
				{"check two", "batch_state_invalid", func(f *storageFixture) { f.put(t, f.manifestName, []byte(`{}`)) }},
				{"check three", "batch_state_invalid", func(f *storageFixture) {
					o, _ := f.store.Get(t.Context(), f.name)
					e, _ := format3.ParseEnvelope(o.Data)
					e.MAC[0] ^= 1
					b, _ := e.Encode()
					f.put(t, f.name, b)
				}},
				{"check four", "batch_state_invalid", func(f *storageFixture) {
					var record map[string]any
					_ = json.Unmarshal(f.record, &record)
					record["owner_lookup_hash"] = trustedrouter.LookupHash("other")
					b, _ := json.Marshal(record)
					f.writeRecord(t, b)
				}},
				{"check five", "not_found", func(*storageFixture) {}},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					f := newStorageFixture(t, pool)
					tc.change(f)
					caller := "owner"
					if tc.name == "check five" {
						caller = "other"
					}
					if tc.code == "" {
						if _, e := f.service.PrepareGet(t.Context(), caller, f.id); e != nil {
							t.Fatal(e)
						}
						if _, e := f.load(t); e != nil {
							t.Fatal(e)
						}
						return
					}
					expectStorageCode(t, f.service, f.id, caller, tc.code)
					before, _ := f.store.Get(t.Context(), f.name)
					if tc.name == "check five" {
						var err error
						if pool {
							_, err = f.service.loadAuctionJob(t.Context(), before, trustedrouter.LookupHash(caller))
						} else {
							_, err = f.service.loadJob(t.Context(), before, trustedrouter.LookupHash(caller))
						}
						if !errors.Is(err, errStorageOwner) {
							t.Fatal("context was not bound to the caller")
						}
					}
					if tc.name != "check five" {
						if _, e := f.load(t); e == nil {
							t.Fatal("worker accepted refused record")
						}
					}
					after, _ := f.store.Get(t.Context(), f.name)
					if !bytes.Equal(before.Data, after.Data) || before.Generation != after.Generation {
						t.Fatal("refused job changed")
					}
					if _, e := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(e, ErrNotFound) {
						t.Fatal("check failure gave up job")
					}
				})
			}
		})
	}
}

func TestStorageLegacyRecordWithFormatField(t *testing.T) {
	f := newStorageFixture(t, false)
	f.service.protector = copyProtector{}
	var r map[string]any
	_ = json.Unmarshal(f.record, &r)
	r["format"] = 3
	b, _ := json.Marshal(r)
	f.put(t, f.name, b)
	j, e := f.service.PrepareGet(t.Context(), "owner", f.id)
	if e != nil || j.storage != nil {
		t.Fatalf("legacy path: %v", e)
	}
}

func TestStorageMarkerPrecedesRecordAndStopsSends(t *testing.T) {
	for _, pool := range []bool{false, true} {
		f := newStorageFixture(t, pool)
		op, err := f.load(t)
		if err != nil {
			t.Fatal(err)
		}
		prepared, e := f.service.PrepareGet(t.Context(), "owner", f.id)
		if e != nil {
			t.Fatal(e)
		}
		marker := format3.Marker{BatchID: f.id, Epoch: heldTestEpoch, Owner: trustedrouter.LookupHash("owner"), Phase: format3.PhaseClosed, At: f.clocks.clocks().Custody().Unix(), Released: format3.ReleasedAll}
		b, _ := marker.Encode()
		f.put(t, lostMarkerName(f.id), b)
		f.clocks.advanceRunning(heldReadLookFor + time.Nanosecond)
		f.store.mu.Lock()
		f.store.gets = nil
		f.store.mu.Unlock()
		expectStorageCode(t, f.service, f.id, "owner", "sealing_key_lost")
		expectStorageCode(t, f.service, f.id, "other", "not_found")
		f.store.mu.Lock()
		for _, name := range f.store.gets {
			if name == f.name {
				t.Error("marker read opened record")
			}
		}
		f.store.mu.Unlock()
		if op.check() == nil {
			t.Fatal("marker allowed worker send")
		}
		if err := prepared.CheckRead(); err != nil {
			t.Fatal("started read stopped at marker")
		}
	}
}

func TestStorageFinishingAndRecovery(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(map[bool]string{false: "managed", true: "pool"}[pool], func(t *testing.T) {
			f := newStorageFixture(t, pool)
			op, err := f.load(t)
			if err != nil {
				t.Fatal(err)
			}
			ctx := storageContext(t.Context(), op)
			var data []byte
			finished := terminalJobName(f.id)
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
			active, _ := f.store.Get(ctx, f.name)
			// An active envelope copied under the finished name has the wrong MAC.
			f.put(t, finished, active.Data)
			if err := f.service.finishStoredRecord(ctx, finished, active.Data); err != nil {
				t.Fatal(err)
			}
			stored, _ := f.store.Get(ctx, finished)
			e, _ := format3.ParseEnvelope(stored.Data)
			if err := f.writer.checkRecordMAC(context.Background(), finished, e); err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(stored.Data, active.Data) {
				t.Fatal("finished MAC reused")
			}
			// A stop before deleting active is recovered without rewriting equal finished bytes.
			if pool {
				if !f.service.scanAuctionObject(ctx, ObjectMeta{Name: f.name, Generation: active.Generation}) {
					t.Fatal("scan stopped")
				}
				f.service.waitAuctionWorkerIdle()
			} else {
				_, _, _, err = f.service.claim(ctx, f.name)
				if err != nil {
					t.Fatal(err)
				}
			}
			after, _ := f.store.Get(ctx, finished)
			if after.Generation != stored.Generation {
				t.Fatal("equal finished record rewritten")
			}
			if _, err := f.store.Get(ctx, f.name); !errors.Is(err, ErrNotFound) {
				t.Fatal("active record remained")
			}
		})
	}
}

func TestStoragePermissionEndsBeforeWriteAndReadPart(t *testing.T) {
	f := newStorageFixture(t, false)
	op, err := f.load(t)
	if err != nil {
		t.Fatal(err)
	}
	ctx := storageContext(t.Context(), op)
	prepared, e := f.service.PrepareGet(t.Context(), "owner", f.id)
	if e != nil {
		t.Fatal(e)
	}
	f.clocks.advanceRunning(heldPermissionFor)
	before, _ := f.store.Get(ctx, f.name)
	if _, err = f.service.putObject(ctx, f.name, f.record, PutCondition{Generation: before.Generation}); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("write: %v", err)
	}
	var response bytes.Buffer
	if _, err = prepared.Writer(&response).Write([]byte("part")); !errors.Is(err, errHeldKeyUnavailable) || response.Len() != 0 {
		t.Fatal("expired read sent bytes")
	}
	f.service.storage.marks.writeAll(t.Context())
	op, err = f.load(t)
	if err != nil {
		t.Fatal(err)
	}
	ctx = storageContext(t.Context(), op)
	if _, err = f.service.putObject(ctx, f.name, f.record, PutCondition{Generation: before.Generation}); err != nil {
		t.Fatal(err)
	}
}

func TestStorageLostEpochAndExpiredFinishedJob(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, finished := range []bool{false, true} {
			f := newStorageFixture(t, pool)
			if finished {
				old := f.name
				f.name = terminalJobName(f.id)
				if pool {
					f.name = auctionTerminalJobName(f.id)
				}
				f.writeRecord(t, f.record)
				o, _ := f.store.Get(t.Context(), old)
				_ = f.store.Delete(t.Context(), old, o.Generation)
			}
			f.keys.setUsable(heldTestEpoch, false)
			expectStorageCode(t, f.service, f.id, "owner", "sealing_key_unavailable")
			f.store.advance(2 * time.Hour)
			f.clocks.advanceRunning(2 * time.Hour)
			expectStorageCode(t, f.service, f.id, "owner", "sealing_key_lost")
			if _, err := f.store.Get(t.Context(), f.name); err != nil {
				t.Fatal("loss removed record")
			}
		}
	}
}

func TestStoragePoolLivesTwentyEightDays(t *testing.T) {
	f := newStorageFixture(t, true)
	for day := 0; day <= 28; day++ {
		if day > 0 {
			f.store.advance(24 * time.Hour)
			f.clocks.advanceRunning(24 * time.Hour)
			f.clocks.advanceCustody(24 * time.Hour)
		}
		f.service.storage.marks.writeAll(t.Context())
		if _, err := f.service.PrepareGet(t.Context(), "owner", f.id); err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
		op, err := f.load(t)
		if err != nil {
			t.Fatal(err)
		}
		name := auctionItemResultName(f.id, 0, "run")
		sealed, err := f.service.sealArtifact(storageContext(t.Context(), op), f.id, itemResultKind(0), name, []byte("result"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.service.openArtifact(storageContext(t.Context(), op), f.id, itemResultKind(0), name, sealed); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStorageManagedWorkerAndStream(t *testing.T) {
	f := newStorageFixture(t, false)
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	if err = f.service.process(t.Context(), claimed, generation); err != nil {
		t.Fatal(err)
	}
	prepared, e := f.service.PrepareGet(t.Context(), "owner", f.id)
	if e != nil {
		t.Fatal(e)
	}
	if prepared.Batch.Status != StatusCompleted {
		t.Fatal("worker did not finish")
	}
	result, ok, err := prepared.Next(t.Context())
	if err != nil || !ok || result.CustomID != "one" {
		t.Fatalf("result %v %v", ok, err)
	}
	f.clocks.advanceRunning(heldPermissionFor)
	if _, _, err = prepared.Next(t.Context()); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatal("stream continued after permission ended")
	}
}

func TestStorageNativeWorkerUsesHeldArtifacts(t *testing.T) {
	f := newStorageFixture(t, false)
	authorizer := &fakeNativeAuthorizer{provider: "parasail"}
	provider := &fakeNativeProvider{name: "parasail", results: []NativeProviderResult{
		{Index: 0, StatusCode: 200, RequestID: "result", Body: json.RawMessage(`{"choices":[{"message":{"content":"one"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)},
	}}
	f.service.nativeAuthorizer = storageNativeAuthorizer{authorizer}
	f.service.nativeProviders = map[string]NativeProvider{"parasail": storageNativeProvider{provider}}
	f.service.nativeSubmitProviders = map[string]struct{}{"parasail": {}}
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	if err = f.service.process(t.Context(), claimed, generation); err != nil {
		t.Fatal(err)
	}
	prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	if prepared.Batch.Status != StatusCompleted || provider.submitCalls != 1 || len(authorizer.settled) != 1 {
		t.Fatalf("native status=%s submits=%d settlements=%d", prepared.Batch.Status, provider.submitCalls, len(authorizer.settled))
	}
	if _, ok, err := prepared.Next(t.Context()); err != nil || !ok {
		t.Fatalf("native result %v %v", ok, err)
	}
}

func TestStorageNativeReleaseUsesCompiledProviders(t *testing.T) {
	f := newStorageFixture(t, false)
	// Only the existence of this object matters; its bytes are never opened.
	f.put(t, nativeStateName(f.id), []byte("unreadable"))
	provider := &fakeNativeProvider{name: "openai"}
	f.service.nativeProviders = map[string]NativeProvider{"openai": provider}
	r := storageReleaser{f.service}
	if released, complete, err := r.ReleaseNative(t.Context(), f.id); !released || complete || err == nil {
		t.Fatal("missing compiled adapter counted as a completed release")
	}
	f.service.nativeProviders["parasail"] = &fakeNativeProvider{name: "parasail", recoverMisses: 1}
	if released, complete, err := r.ReleaseNative(t.Context(), f.id); !released || !complete || err != nil {
		t.Fatalf("release %v %v %v", released, complete, err)
	}
	if provider.cancelCalls != 2 || provider.cleanupCalls != 2 {
		t.Fatal("found native job was not cancelled and cleaned")
	}
	provider.cancelFailures = 3
	other := &fakeNativeProvider{name: "parasail"}
	f.service.nativeProviders["parasail"] = other
	if _, complete, err := r.ReleaseNative(t.Context(), f.id); complete || err == nil || other.cleanupCalls != 1 {
		t.Fatal("one provider's failure prevented another provider's release")
	}
}

func TestStorageAllArtifactNamesStayWithHeldProtector(t *testing.T) {
	for _, pool := range []bool{false, true} {
		f := newStorageFixture(t, pool)
		op, err := f.load(t)
		if err != nil {
			t.Fatal(err)
		}
		ctx := storageContext(t.Context(), op)
		names := []string{inputObjectName(f.id), itemResultName(f.id, 0), itemStateName(f.id, 0), finalResultsName(f.id), nativeStateName(f.id), nativeLedgerName(f.id, 0), nativeAuthorizationName(f.id, 0)}
		if pool {
			names = []string{auctionInputObjectName(f.id), auctionFinalResultsName(f.id), auctionItemResultName(f.id, 0, "run"), auctionItemStateName(f.id, 0, "run"), auctionGrantRecordName(f.id, "grant")}
		}
		for _, name := range names {
			encoded, err := f.service.sealArtifact(ctx, f.id, "kind", name, []byte("content"))
			if err != nil {
				t.Fatal(err)
			}
			plain, err := f.service.openArtifact(ctx, f.id, "kind", name, encoded)
			if err != nil || string(plain) != "content" {
				t.Fatal("held round trip failed")
			}
			variants := [][]byte{[]byte(`{"version":2,"kms_key":"key"}`), append(bytes.Clone(encoded[:len(encoded)-1]), []byte(`,"kms_key":"key"}`)...), []byte(`{}`)}
			for _, data := range variants {
				if _, err = f.service.openArtifact(ctx, f.id, "kind", name, data); err == nil {
					t.Fatal("invalid artifact opened")
				}
			}
			if _, err = f.service.openArtifact(ctx, f.id, "kind", name+"-other", encoded); err == nil {
				t.Fatal("other object name opened")
			}
			f.keys.setUsable(heldTestEpoch, false)
			for _, data := range append(variants, encoded) {
				if _, err = f.service.openArtifact(ctx, f.id, "kind", name, data); !errors.Is(err, errHeldKeyUnavailable) {
					t.Fatal("missing epoch did not stop opening")
				}
			}
			f.keys.setUsable(heldTestEpoch, true)
			op, err = f.load(t)
			if err != nil {
				t.Fatal(err)
			}
			ctx = storageContext(t.Context(), op)
		}
	}
}

func TestStorageNotReadyDoesNotJudgeOrChange(t *testing.T) {
	f := newStorageFixture(t, false)
	f.service.storage.ready = func() bool { return false }
	f.keys.setUsable(heldTestEpoch, false)
	f.store.advance(3 * time.Hour)
	expectStorageCode(t, f.service, f.id, "owner", "sealing_key_unavailable")
	f.service.storage.searchJobs(t.Context())
	f.service.storage.searchMarkers(t.Context())
	if _, err := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(err, ErrNotFound) {
		t.Fatal("not ready instance gave up job")
	}
}

func TestStorageBackgroundMarkerStopsExistingWorker(t *testing.T) {
	f := newStorageFixture(t, false)
	op, err := f.load(t)
	if err != nil {
		t.Fatal(err)
	}
	f.keys.setUsable(heldTestEpoch, false)
	f.store.advance(2 * time.Hour)
	f.service.storage.jobs.run(t.Context())
	f.keys.setUsable(heldTestEpoch, true)
	if op.check() == nil {
		t.Fatal("background marker allowed send")
	}
}

func TestStoragePoolClaimsRewritesAndPermissionOnCollaborators(t *testing.T) {
	f := newStorageFixture(t, true)
	stored, _ := f.store.Get(t.Context(), f.name)
	j, err := f.service.loadAuctionJob(t.Context(), stored, "")
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := f.service.claimAuctionJob(t.Context(), stored, j)
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	ctx := storageContext(t.Context(), j.storage)
	if err = lease.update(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err = lease.releaseAt(ctx, 1); err != nil {
		t.Fatal(err)
	}
	stored, _ = f.store.Get(ctx, f.name)
	e, ok := format3.ParseEnvelope(stored.Data)
	if !ok {
		t.Fatal("rewrite lost envelope")
	}
	if err = f.writer.checkRecordMAC(context.Background(), f.name, e); err != nil {
		t.Fatal(err)
	}
	f.clocks.advanceRunning(heldPermissionFor)
	if _, err = f.service.auction.Orders.AuctionOrderStatus(ctx, trustedrouter.AuctionOrderStatusRequest{}); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatal("order send was allowed")
	}
	if _, err = f.service.auction.Grants.AuctionGrantRenew(ctx, trustedrouter.AuctionGrantRenewRequest{}); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatal("grant renewal was allowed")
	}
	if _, _, _, err = f.service.executor.Execute(ctx, "owner", "endpoint", nil, "key"); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatal("provider send was allowed")
	}
	if err = lease.update(ctx, nil); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatal("lease write was allowed")
	}
}

func TestStorageRecordCopiesAndDeadlineAreChecked(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, field := range []string{"id", "owner_lookup_hash", "endpoint", "model", "created_at", "expires_at", "request_counts"} {
			t.Run(field+map[bool]string{false: "-managed", true: "-pool"}[pool], func(t *testing.T) {
				f := newStorageFixture(t, pool)
				var r map[string]any
				_ = json.Unmarshal(f.record, &r)
				switch field {
				case "id":
					r[field] = strings.Replace(f.id, "1", "2", 1)
					if r[field] == f.id {
						r[field] = f.id[:len(f.id)-1] + "f"
					}
				case "owner_lookup_hash":
					r[field] = trustedrouter.LookupHash("other")
				case "endpoint":
					r[field] = "/v1/messages"
				case "model":
					r[field] = "other-model"
				case "created_at", "expires_at":
					r[field] = r[field].(float64) + 3601
				case "request_counts":
					r[field] = RequestCounts{Total: 2}
				}
				b, _ := json.Marshal(r)
				f.writeRecord(t, b)
				expectStorageCode(t, f.service, f.id, "owner", "batch_state_invalid")
			})
		}
	}
}

func TestStoragePreparedResultsUseExactNames(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, damaged := range []bool{false, true} {
			f := newStorageFixture(t, pool)
			var record []byte
			name := itemResultName(f.id, 0)
			if pool {
				f.pool.Status = StatusCompleted
				f.pool.State = auctionStateRegistered
				f.pool.WorkspaceID = "fixture"
				f.pool.RequestCounts.Completed = 1
				f.pool.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0"}}
				record, _ = json.Marshal(f.pool)
				name = auctionItemResultName(f.id, 0, "1-1")
			} else {
				f.managed.Status = StatusCompleted
				f.managed.RequestCounts.Completed = 1
				record, _ = json.Marshal(f.managed)
			}
			f.writeRecord(t, record)
			content, _ := json.Marshal(itemCheckpoint{Result: Result{CustomID: "one", Response: &ResultResponse{StatusCode: 200}}})
			stored, err := f.writer.seal(f.held, name, content)
			if err != nil {
				t.Fatal(err)
			}
			if damaged {
				stored = []byte(`{"version":2,"kms_key":"other"}`)
			}
			f.put(t, name, stored)
			p, e := f.service.PrepareGet(t.Context(), "owner", f.id)
			if e != nil {
				t.Fatal(e)
			}
			r, ok, err := p.Next(t.Context())
			if damaged {
				if !errors.Is(err, errHeldArtifact) {
					t.Fatalf("damaged artifact: %v", err)
				}
			} else if err != nil || !ok || r.CustomID != "one" {
				t.Fatalf("result: %v %v", ok, err)
			}
		}
	}
}

func TestStorageNewerSchemaSurvivesWorkersAndSearches(t *testing.T) {
	for _, pool := range []bool{false, true} {
		f := newStorageFixture(t, pool)
		stored, _ := f.store.Get(t.Context(), f.name)
		e, _ := format3.ParseEnvelope(stored.Data)
		e.Schema = unknownSchema
		b, _ := e.Encode()
		f.put(t, f.name, b)
		before, _ := f.store.Get(t.Context(), f.name)
		f.keys.setUsable(heldTestEpoch, false)
		f.store.advance(3 * time.Hour)
		if pool {
			f.service.scanAuctionObject(t.Context(), ObjectMeta{Name: f.name, Generation: before.Generation})
			f.service.waitAuctionWorkerIdle()
		} else {
			_ = f.service.runAvailable(t.Context())
		}
		f.service.storage.jobs.run(t.Context())
		f.service.storage.markers.run(t.Context())
		after, _ := f.store.Get(t.Context(), f.name)
		if before.Generation != after.Generation || !bytes.Equal(before.Data, after.Data) {
			t.Fatal("new schema changed")
		}
		if _, err := f.store.Get(t.Context(), lostMarkerName(f.id)); !errors.Is(err, ErrNotFound) {
			t.Fatal("new schema was given up")
		}
	}
}

func TestStorageRefusedSendStaysStoppedAfterPermissionReturns(t *testing.T) {
	f := newStorageFixture(t, false)
	f.service.executor = storageExecutor{&fakeOrdinaryExecutor{fn: func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
		f.clocks.advanceRunning(heldPermissionFor)
		if !errors.Is(storageCheck(ctx), errHeldKeyUnavailable) {
			t.Fatal("send was not stopped")
		}
		f.service.storage.marks.writeAll(t.Context())
		return 200, "", []byte(`{"answer":"done"}`), nil
	}}}
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok {
		t.Fatal("claim failed")
	}
	if err = f.service.process(t.Context(), claimed, generation); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("process: %v", err)
	}
	if _, err = f.store.Get(t.Context(), itemResultName(f.id, 0)); !errors.Is(err, ErrNotFound) {
		t.Fatal("refused attempt stored a result")
	}
	if _, err = f.load(t); err != nil {
		t.Fatal("fresh operation did not recover")
	}
}

// A format 3 job's record stays sealed through the paced progress writes:
// every write of its active record while it is processed is a format 3
// envelope, as saveProgress's writes are.
func TestStorageManagedPacedWritesStaySealed(t *testing.T) {
	f := newStorageFixture(t, false)
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	var writes, plain atomic.Int32
	f.store.afterPut = func(name string) error {
		if name != f.name {
			return nil
		}
		writes.Add(1)
		if object, err := f.store.Get(t.Context(), name); err != nil {
			plain.Add(1)
		} else if _, ok := format3.ParseEnvelope(object.Data); !ok {
			plain.Add(1)
		}
		return nil
	}
	if err := f.service.process(t.Context(), claimed, generation); err != nil {
		t.Fatal(err)
	}
	if writes.Load() == 0 || plain.Load() != 0 {
		t.Fatalf("record writes = %d, not sealed = %d", writes.Load(), plain.Load())
	}
	prepared, e := f.service.PrepareGet(t.Context(), "owner", f.id)
	if e != nil || prepared.Batch.Status != StatusCompleted {
		t.Fatalf("job did not finish: %v", e)
	}
}

// The paced heartbeat renews a format 3 job's clearance, as the original
// heartbeat does; without it the clearance lapses after heldClearFor and the
// job's sends are refused mid-job.
func TestStorageManagedHeartbeatRenewsClearance(t *testing.T) {
	f := newStorageFixture(t, false)
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	if claimed.storage == nil {
		t.Fatal("format 3 job loaded without an operation")
	}
	lease := &jobLease{service: f.service, storage: claimed.storage, job: claimed, generation: generation, managed: true, wroteAt: f.service.now()}
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	ticks := 0
	renewed := make(chan struct{})
	f.service.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
		if ticks == 3 {
			close(renewed)
			<-ctx.Done()
			return ctx.Err()
		}
		ticks++
		// Each heartbeat comes after most of a clearance's life has passed.
		f.clocks.advanceRunning(heldClearFor - 30*time.Second)
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stop := lease.maintain(ctx, cancel)
	select {
	case <-renewed:
	case <-ctx.Done():
		// The heartbeat cancels the job when a renewal or a lease write fails.
		stop()
		t.Fatal("heartbeat ended the job: the clearance was not renewed")
	}
	stop()
	if ctx.Err() != nil {
		t.Fatal("heartbeat ended the job")
	}
	if err := claimed.storage.check(); err != nil {
		t.Fatalf("clearance lapsed under the paced heartbeat: %v", err)
	}
}

// A throttled paced write of a format 3 record is retried, and the retried
// attempt is sealed and asked for permission like the first.
func TestStorageManagedThrottledRetryStaysSealed(t *testing.T) {
	f := newStorageFixture(t, false)
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	var throttled atomic.Bool
	var writes, plain atomic.Int32
	f.store.beforePut = func(name string) error {
		if name == f.name && throttled.CompareAndSwap(false, true) {
			return ErrThrottled
		}
		return nil
	}
	f.store.afterPut = func(name string) error {
		if name != f.name {
			return nil
		}
		writes.Add(1)
		if object, err := f.store.Get(t.Context(), name); err != nil {
			plain.Add(1)
		} else if _, ok := format3.ParseEnvelope(object.Data); !ok {
			plain.Add(1)
		}
		return nil
	}
	if err := f.service.process(t.Context(), claimed, generation); err != nil {
		t.Fatal(err)
	}
	if !throttled.Load() || writes.Load() == 0 || plain.Load() != 0 {
		t.Fatalf("throttled=%t record writes = %d, not sealed = %d", throttled.Load(), writes.Load(), plain.Load())
	}
}
