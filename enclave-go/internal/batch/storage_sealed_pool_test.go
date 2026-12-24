package batch

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const sealedPoolTestDay = 24 * 60 * 60

// sealedPoolFixture is a gateway that holds one sealed Pool job of three
// items, with the control plane and the executor that it calls, a real
// signing key behind sealed, and the client's result key.
type sealedPoolFixture struct {
	*storageFixture
	orders    *fakeAuctionOrders
	grants    *fakeAuctionGrants
	executor  *fakeAuctionGrantExecutor
	sealed    *fakeSealedKeyring
	resultKey hpke.PrivateKey
}

// newSealedPoolFixture stores a sealed Pool job of the first version, for an
// order of three days, as a gateway holds it. change changes the record
// before it is stored; the manifest takes the order's terms from the record
// as changed.
func newSealedPoolFixture(t *testing.T, change func(*auctionJob)) *sealedPoolFixture {
	t.Helper()
	f := &sealedPoolFixture{
		storageFixture: &storageFixture{store: newFakeTimedStore(), clocks: newFakeClocks(), keys: newFakeKeyring(heldTestEpoch), isPool: true},
		orders:         &fakeAuctionOrders{}, grants: &fakeAuctionGrants{}, executor: &fakeAuctionGrantExecutor{},
	}
	f.sealed = newFakeSealedKeyring(t, f.clocks.clocks().Custody().Unix())
	var err error
	if f.resultKey, err = hpke.DHKEM(ecdh.X25519()).GenerateKey(); err != nil {
		t.Fatal(err)
	}
	f.service, err = New(Options{
		Store: f.store, Protector: noCloudProtector{t}, Keys: allowKeys{"owner": true, "other": true},
		Executor: &fakeOrdinaryExecutor{}, Now: f.clocks.clocks().Custody,
		Auction: &AuctionOptions{Orders: f.orders, Grants: f.grants, Executor: f.executor, Route: trustedrouter.ConfidentialAuctionRoute},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = f.service.ConfigureHeldStorage(HeldRuntime{Keys: f.keys, Sealed: f.sealed, Signer: f.sealed, Clocks: f.clocks.clocks()}); err != nil {
		t.Fatal(err)
	}
	f.service.storage.marks.writeAll(t.Context())
	f.writer = &heldProtector{keys: &permittedKeys{keyring: f.keys, permissions: f.service.storage.marks.permissions}}

	f.id = "batch_pool_" + strings.Repeat("1", 32)
	f.name = auctionActiveJobName(f.id)
	f.manifestName = auctionManifestObjectName(f.id)
	owner := trustedrouter.LookupHash("owner")
	req := CreateRequest{
		Endpoint: "/v1/chat/completions", Model: "trustedrouter/efficient",
		Requests: defaultSealedRunRequests(),
		pool: &auctionPoolConfig{
			Grade: "efficient", LimitBPS: 5000, LifetimeSeconds: 3 * sealedPoolTestDay,
			OnDeadline: auctionOnDeadlineCancel, MinPrivacy: auctionMinPrivacyConfidential, MaxPrice: "50%", FinishWithin: "3d",
		},
	}
	f.pool = newSealedPoolJob(f.id, owner, req, f.clocks.clocks().Custody())
	if change != nil {
		change(&f.pool)
	}
	m := sealedPoolManifest(f.pool, heldTestEpoch, sealedfmt.ManifestSeal{
		HeaderHash: [sealedfmt.HashSize]byte{0x33}, ResultSuite: sealedfmt.SuiteX25519, ResultKey: f.resultKey.PublicKey().Bytes(),
	})
	stored, h := sealSchema2Manifest(t, f.writer, m, f.manifestName)
	f.held = h
	f.put(t, f.manifestName, stored)
	bounds := make([]trustedrouter.AuctionRequestBound, len(req.Requests))
	for i, item := range req.Requests {
		bounds[i] = trustedrouter.AuctionRequestBound{int64(len(item.Body)), 16}
	}
	input, err := json.Marshal(auctionEncryptedPayload{APIKeyLookupHash: owner, Requests: req.Requests, Bounds: bounds})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := f.writer.seal(h, auctionInputObjectName(f.id), input)
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, auctionInputObjectName(f.id), encrypted)
	if f.record, err = json.Marshal(f.pool); err != nil {
		t.Fatal(err)
	}
	f.writeRecord(t, f.record)
	return f
}

// sealedPoolRegistered makes a record that of a job whose order is
// registered.
func sealedPoolRegistered(aj *auctionJob) {
	aj.State, aj.WorkspaceID = auctionStateRegistered, "workspace-test"
}

// The held files spell the terms a second time. They have to be the Pool's.
func TestSealedPoolTermsAreThePools(t *testing.T) {
	if sealedPoolOnDeadline != auctionOnDeadlineCancel || sealedPoolMinPrivacy != auctionMinPrivacyConfidential ||
		sealedPoolMinLifetimeSeconds != minAuctionLifetimeSeconds {
		t.Fatalf("terms = %q, %q, %d", sealedPoolOnDeadline, sealedPoolMinPrivacy, sealedPoolMinLifetimeSeconds)
	}
	if got := sealedPoolMaxLifetimeSeconds; got != 3*sealedPoolTestDay {
		t.Fatalf("the longest life is %d s, want three days", got)
	}
}

// The bounds of a sealed Pool job: C + L + one hour, and H = C + L + 25 hours.
func TestSealedPoolJobsBounds(t *testing.T) {
	f := newSealedPoolFixture(t, nil)
	const created, life = 1800000000, 3 * sealedPoolTestDay
	m := sealedPoolManifest(f.pool, heldTestEpoch, sealedfmt.ManifestSeal{})
	if m.CreatedAt != created || m.DeadlineBound != created+life+3600 || m.EndBound != created+life+25*3600 {
		t.Fatalf("manifest: created %d, deadline %d, end %d", m.CreatedAt, m.DeadlineBound, m.EndBound)
	}
	if f.pool.EndBound == nil || *f.pool.EndBound != m.EndBound || f.pool.ExpiresAt != created+life ||
		f.pool.State != auctionStateRegistering || f.pool.publicBatch().Status != StatusValidating || !f.pool.Sealed {
		t.Fatalf("record = %+v", f.pool)
	}
}

// The decision to end: what its record has to say, and what a caller sees.
func TestSealedPoolEnding(t *testing.T) {
	all := []auctionKeptResults{{Run: "5-1", Items: "0,2"}, {Run: "9-1", Items: "1"}}
	selected := func(aj *auctionJob) {
		aj.Ending.Selected, aj.KeptResults, aj.Usage = true, all, &Usage{}
		aj.RequestCounts.Completed, aj.RequestCounts.Failed = 2, 1
	}
	for _, tc := range []struct {
		name   string
		change func(*auctionJob)
		valid  bool
	}{
		{"decided while registering", func(*auctionJob) {}, true},
		{"decided once registered", func(aj *auctionJob) { sealedPoolRegistered(aj) }, true},
		{"completed", func(aj *auctionJob) { aj.Ending.Status = StatusCompleted }, true},
		{"expired", func(aj *auctionJob) { aj.Ending.Status = StatusExpired }, true},
		{"selected", selected, true},
		{"cancelled", func(aj *auctionJob) { aj.Ending.Status = StatusCancelled }, false},
		{"without a status", func(aj *auctionJob) { aj.Ending.Status = "" }, false},
		{"without a code", func(aj *auctionJob) { aj.Ending.Code = "" }, false},
		{"another status shown", func(aj *auctionJob) { aj.Status = StatusFailed }, false},
		{"not a sealed job", func(aj *auctionJob) { aj.Sealed, aj.EndBound = false, nil }, false},
		{"selected without one item", func(aj *auctionJob) { selected(aj); aj.KeptResults = all[:1] }, false},
		{"selected without a count", func(aj *auctionJob) { selected(aj); aj.RequestCounts.Failed = 0 }, false},
		{"selected without a usage", func(aj *auctionJob) { selected(aj); aj.Usage = nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolFixture(t, nil)
			aj := f.pool
			aj.Status = StatusFinalizing
			aj.Ending = &sealedPoolEnding{Status: StatusFailed, Code: "pool_insufficient_balance"}
			tc.change(&aj)
			data, err := json.Marshal(aj)
			if err != nil {
				t.Fatal(err)
			}
			back, err := decodeAuctionJob(data)
			if (err == nil) != tc.valid {
				t.Fatalf("decoded with %v, want valid = %v", err, tc.valid)
			}
			if !tc.valid {
				return
			}
			if !reflect.DeepEqual(back.Ending, aj.Ending) || back.publicBatch().Status != StatusFinalizing {
				t.Fatalf("read back %+v, shown as %q", back.Ending, back.publicBatch().Status)
			}
			shown, err := json.Marshal(back.publicBatch())
			if err != nil || strings.Contains(string(shown), "ending") || strings.Contains(string(shown), "pool_insufficient_balance") {
				t.Fatalf("the caller sees %s, %v", shown, err)
			}
		})
	}
	// No other record has the member.
	f := newSealedPoolFixture(t, nil)
	if strings.Contains(string(f.record), `"ending"`) {
		t.Fatalf("a record without the decision says %s", f.record)
	}
}

// changedPoolTerms are the terms that a sealed Pool job of the first version
// cannot have, and the two ends of the lives it can have.
func changedPoolTerms() []struct {
	name   string
	change func(*format3.PoolTerms)
	served bool
} {
	return []struct {
		name   string
		change func(*format3.PoolTerms)
		served bool
	}{
		{"three days", func(*format3.PoolTerms) {}, true},
		{"a minute", func(p *format3.PoolTerms) { p.LifetimeSeconds = 60 }, true},
		{"a second under a minute", func(p *format3.PoolTerms) { p.LifetimeSeconds = 59 }, false},
		{"a second over three days", func(p *format3.PoolTerms) { p.LifetimeSeconds = 3*sealedPoolTestDay + 1 }, false},
		{"the rest at the spot price", func(p *format3.PoolTerms) { p.OnDeadline = "spot" }, false},
		{"no rule at the deadline", func(p *format3.PoolTerms) { p.OnDeadline = "" }, false},
		{"open providers", func(p *format3.PoolTerms) { p.MinPrivacy = "open" }, false},
		{"no privacy named", func(p *format3.PoolTerms) { p.MinPrivacy = "" }, false},
		{"instant", func(p *format3.PoolTerms) { p.Instant = true }, false},
	}
}

func sealedPoolTestTerms() format3.PoolTerms {
	return format3.PoolTerms{
		OrderID: "order-" + strings.Repeat("1", 32), Grade: "efficient", LimitBPS: 5000, LifetimeSeconds: 3 * sealedPoolTestDay,
		OnDeadline: "cancel", MinPrivacy: "confidential", MaxPrice: "50%", FinishWithin: "3d",
	}
}

func TestServesSealedPoolJob(t *testing.T) {
	seal := &sealedfmt.ManifestSeal{ResultSuite: sealedfmt.SuiteX25519, ResultKey: bytes.Repeat([]byte{7}, 32)}
	contextWith := func(terms *format3.PoolTerms) heldJob {
		return heldJob{schema: sealedfmt.RecordSchema, sealed: true, seal: seal, manifest: format3.Manifest{Kind: format3.KindPool, Pool: terms}}
	}
	for _, tc := range changedPoolTerms() {
		t.Run(tc.name, func(t *testing.T) {
			terms := sealedPoolTestTerms()
			tc.change(&terms)
			job := contextWith(&terms)
			if servesHeldJob(&job) != tc.served || sealedPoolContext(&job) != tc.served {
				t.Fatalf("served = %v, a sealed Pool job = %v, want %v", servesHeldJob(&job), sealedPoolContext(&job), tc.served)
			}
			if sealedManagedContext(&job) {
				t.Fatal("a Pool job passed for a managed one")
			}
		})
	}
	terms := sealedPoolTestTerms()
	for name, change := range map[string]func(*heldJob){
		"without terms":      func(j *heldJob) { j.manifest.Pool = nil },
		"without a seal":     func(j *heldJob) { j.seal = nil },
		"unsealed":           func(j *heldJob) { j.sealed = false },
		"a managed job":      func(j *heldJob) { j.manifest.Kind = format3.KindManaged; j.manifest.Pool = &terms },
		"of a later schema":  func(j *heldJob) { j.schema = unknownSchema },
		"of the first shape": func(j *heldJob) { j.schema = format3.RecordSchema },
	} {
		job := contextWith(&terms)
		change(&job)
		if sealedPoolContext(&job) {
			t.Errorf("%s: taken for a sealed Pool job", name)
		}
	}
}

// A sealed Pool job's manifest is written and opened as a managed one's is,
// and one with other terms is refused at both.
func TestSealedPoolManifest(t *testing.T) {
	keys := newFakeHeldKeys(heldTestEpoch)
	id := "batch_pool_" + strings.Repeat("1", 32)
	name := auctionManifestObjectName(id)
	manifest := func(terms format3.PoolTerms) sealedfmt.Manifest {
		m := schema2ManagedManifest(id, heldTestOwner, heldTestEpoch, 1800000000, true)
		m.Kind, m.Pool = format3.KindPool, &terms
		m.DeadlineBound = m.CreatedAt + terms.LifetimeSeconds + 3600
		m.EndBound = m.CreatedAt + terms.LifetimeSeconds + 25*3600
		return m
	}
	for _, tc := range changedPoolTerms() {
		t.Run(tc.name, func(t *testing.T) {
			terms := sealedPoolTestTerms()
			tc.change(&terms)
			m := manifest(terms)
			writer := &heldProtector{keys: keys}
			stored, job, err := writer.sealSealedManifest(m, name)
			if !tc.served {
				if !errors.Is(err, errSealedManifest) || stored != nil || job != nil {
					t.Fatalf("seal = %v, want errSealedManifest", err)
				}
				if m.Pool.OnDeadline == "" || m.Pool.MinPrivacy == "" {
					return // the format itself has no such manifest
				}
				stored, _ = sealSchema2Manifest(t, writer, m, name)
				_, err = (&heldProtector{keys: keys}).openSealedManifest(t.Context(), id, name, heldTestEpoch, stored)
				var failed *heldCheckError
				if !errors.As(err, &failed) || failed.check != 2 {
					t.Fatalf("open = %v, want check 2 to fail", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// What the caller does with its manifest afterwards changes nothing.
			m.Pool.Grade, m.Seal.ResultKey[0] = "advanced", 0xff
			opened, err := (&heldProtector{keys: keys}).openSealedManifest(t.Context(), id, name, heldTestEpoch, stored)
			if err != nil {
				t.Fatal(err)
			}
			for from, h := range map[string]*heldJob{"written": job, "opened": opened} {
				if h.manifest.Pool == nil || *h.manifest.Pool != terms || h.seal == nil || h.seal.ResultKey[0] == 0xff ||
					!h.sealed || h.schema != sealedfmt.RecordSchema || h.endBound != manifest(terms).EndBound || !sealedPoolContext(h) {
					t.Errorf("%s: job = %+v, terms %+v", from, h, h.manifest.Pool)
				}
			}
		})
	}
}

// Every ordinary path of the Pool's worker leaves a sealed job alone,
// whatever its record says and however old it is: nothing is written or
// deleted, and the control plane is not called. (The hooks that take one
// are scanSealedPoolJob and sealedPoolOrderReady.)
func TestOrdinaryPoolPathsLeaveASealedJobAlone(t *testing.T) {
	registered := func(change func(*auctionJob)) func(*auctionJob) {
		return func(aj *auctionJob) {
			sealedPoolRegistered(aj)
			change(aj)
		}
	}
	ended := func(status string) func(*auctionJob) {
		return registered(func(aj *auctionJob) { aj.Status = status })
	}
	for name, change := range map[string]func(*auctionJob){
		"registering":              nil,
		"registered":               sealedPoolRegistered,
		"registered, let go":       registered(func(aj *auctionJob) { aj.NextAttemptAt = 1 }),
		"registered, worker gone":  registered(func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "gone", 1 }),
		"registered, being ended":  ended(StatusFinalizing),
		"marked as expired":        ended(StatusExpired),
		"marked as completed":      ended(StatusCompleted),
		"registering, worker gone": func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "gone", 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSealedPoolFixture(t, change)
			before, err := f.store.Get(t.Context(), f.name)
			if err != nil {
				t.Fatal(err)
			}
			for _, wait := range []time.Duration{0, 10 * time.Minute, 74 * time.Hour, 72 * time.Hour} {
				f.clocks.advance(wait)
				f.service.storage.marks.writeAll(t.Context())
				aj, err := f.service.loadAuctionJob(t.Context(), before, "")
				if err != nil || !sealedPoolJob(aj) {
					t.Fatalf("load = %v, sealed = %v", err, sealedPoolJob(aj))
				}
				if !f.service.scanAuctionObject(t.Context(), ObjectMeta{Name: f.name, Generation: before.Generation}) {
					t.Fatal("the scan could not deal with the job")
				}
				f.service.waitAuctionWorkerIdle()
				f.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: aj.OrderID, BatchID: aj.ID})
				f.service.sweepRegisteringAuctionJob(t.Context(), before, aj)
				f.service.processAuctionDeadline(t.Context(), before, aj)
			}
			after, err := f.store.Get(t.Context(), f.name)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Errorf("the record changed: %v", err)
			}
			for _, name := range []string{f.manifestName, auctionInputObjectName(f.id)} {
				if _, err := f.store.Get(t.Context(), name); err != nil {
					t.Errorf("%s: %v", name, err)
				}
			}
			if n := len(f.orders.registerReqs) + len(f.orders.statusReqs) + len(f.orders.cancelReqs) + len(f.grants.claimReqs) + len(f.grants.settleReqs); n != 0 {
				t.Errorf("%d calls to the control plane", n)
			}
		})
	}
}

// A read without the two sealed headers ends for the owner at the seal, and
// for anyone else where an unknown batch ends.
func TestSealedPoolJobNeedsItsHeaders(t *testing.T) {
	f := newSealedPoolFixture(t, sealedPoolRegistered)
	for range 2 {
		if _, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id); apiErr == nil || apiErr.Status != 400 || apiErr.Code != "sealed_header_required" {
			t.Fatalf("the owner's read = %+v", apiErr)
		}
		_, otherErr := f.service.PrepareGet(t.Context(), "other", f.id)
		_, absentErr := f.service.PrepareGet(t.Context(), "other", strings.ReplaceAll(f.id, "1", "2"))
		if otherErr == nil || otherErr.Status != 404 || !reflect.DeepEqual(otherErr, absentErr) {
			t.Fatalf("another caller's read = %+v, an unknown batch = %+v", otherErr, absentErr)
		}
		moveRecordToFinished(t, f.storageFixture)
	}
}

// load is the job as a worker loads it, with the operation of a worker that
// holds it for two minutes.
func (f *sealedPoolFixture) load(t *testing.T) auctionJob {
	t.Helper()
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatal(err)
	}
	aj, err := f.service.loadAuctionJob(t.Context(), stored, "")
	if err != nil {
		t.Fatal(err)
	}
	return aj
}
