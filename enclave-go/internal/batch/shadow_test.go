package batch

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The tests of shadow (design, "Shadow"). Every check of a field is made here
// with the byte format's own reader and the test keyring, never with the
// service's own checks, so that a defect in those is seen.

// lastingUntil is the HeldUntil of a key operation that a test asks of a
// fake keyring itself, to check what the service wrote: it holds through
// every test.
var lastingUntil = HeldUntil{
	Clocks: HeldClocks{
		Running: func() time.Duration { return 0 },
		Custody: func() time.Time { return time.Unix(0, 0) },
	},
	Custody: time.Unix(1, 0),
	Running: 1,
}

// shadowKeyring is the fake keyring with each epoch's record, as the custody
// keyring hands it over.
type shadowKeyring struct {
	*fakeKeyring
	mu      sync.Mutex
	records map[format3.EpochID]HeldEpoch
}

// newShadowKeyring holds the epochs, the first preferred, all advertised,
// inside their seal window and open for 41 days from now.
func newShadowKeyring(now time.Time, epochs ...format3.EpochID) *shadowKeyring {
	k := &shadowKeyring{fakeKeyring: newFakeKeyring(epochs...), records: map[format3.EpochID]HeldEpoch{}}
	for i, epoch := range epochs {
		k.records[epoch] = HeldEpoch{
			ID: epoch, CreatedAt: now.Unix() - 3600 + int64(i),
			SealNotAfter: now.Unix() + 6*86400, OpenNotAfter: now.Unix() + 41*86400,
			Advertised: true, Preferred: i == 0,
		}
	}
	return k
}

func (k *shadowKeyring) Held() []HeldEpoch {
	held := k.fakeKeyring.Held()
	k.mu.Lock()
	defer k.mu.Unlock()
	for i := range held {
		if record, ok := k.records[held[i].ID]; ok {
			held[i] = record
		}
	}
	return held
}

func (k *shadowKeyring) change(epoch format3.EpochID, change func(*HeldEpoch)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	record := k.records[epoch]
	change(&record)
	k.records[epoch] = record
}

// shadowRecorder is an observer that keeps every observation, and the count
// the service had for it when it was told.
type shadowRecorder struct {
	mu      sync.Mutex
	service *Service
	got     []ShadowObservation
	before  []uint64
}

func (r *shadowRecorder) ObserveShadow(o ShadowObservation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, o)
	if r.service != nil && r.service.shadow != nil {
		r.before = append(r.before, r.service.shadow.counts[o.Outcome][o.Operation][o.Kind].Load())
	}
}

func (r *shadowRecorder) observations() []ShadowObservation {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ShadowObservation(nil), r.got...)
}

const shadowTestKMSKey = "projects/test/locations/global/keyRings/batch/cryptoKeys/batch"

// shadowFixture is one instance: a service on a store, a cloud key service
// and a keyring that other instances of the same test may share.
type shadowFixture struct {
	*workerHarness
	timed  *fakeTimedStore
	clocks *fakeClocks
	keys   *shadowKeyring
	kms    *fakeKMS
	seen   *shadowRecorder
}

func newShadowFixture(t *testing.T, mode string) *shadowFixture {
	t.Helper()
	return newShadowInstance(t, mode, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
}

// another is a second instance on the same store, cloud key service,
// keyring and clocks, with its own worker id and its own switch.
func (f *shadowFixture) another(t *testing.T, mode, workerID string) *shadowFixture {
	t.Helper()
	g := newShadowInstance(t, mode, workerID, f.timed, f.kms, f.keys, f.clocks)
	g.clock = f.clock
	g.service.now = f.clock.Now
	return g
}

// shadowUnconfigured makes an instance whose held storage is never
// configured, as in a build without custody.
const shadowUnconfigured = "unconfigured"

func newShadowInstance(t *testing.T, mode, workerID string, store *fakeTimedStore, kms *fakeKMS, keys *shadowKeyring, clocks *fakeClocks) *shadowFixture {
	t.Helper()
	f := &shadowFixture{timed: store, kms: kms, keys: keys, clocks: clocks, seen: &shadowRecorder{}}
	f.workerHarness = newWorkerHarness(t, func(o *Options, _ *AuctionOptions) {
		o.Store = store
		o.Protector = &EnvelopeProtector{KMS: kms, KeyName: shadowTestKMSKey}
		o.WorkerID = workerID
	})
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	now := f.clock.Now()
	if f.clocks == nil {
		f.clocks = &fakeClocks{running: time.Hour, custody: now}
	}
	if f.keys == nil {
		f.keys = newShadowKeyring(now, heldTestEpoch)
	}
	f.seen.service = f.service
	if mode != shadowUnconfigured {
		if err := f.service.ConfigureHeldStorage(HeldRuntime{Mode: mode, Keys: f.keys, Clocks: f.clocks.clocks(), Shadow: f.seen}); err != nil {
			t.Fatal(err)
		}
		f.service.storage.marks.writeAll(t.Context())
	}
	return f
}

func (f *shadowFixture) create(t *testing.T, pool bool) *Batch {
	t.Helper()
	body := twoRequestBatch()
	if pool {
		body = validPoolCreateBody()
	}
	created, apiErr := f.service.Create(t.Context(), "sk-tr-owner", body)
	if apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}
	return created
}

// runPool lets the instance's Pool worker run the job to its end under one
// grant, as TestAuctionWorkerT3OneGrantTwoItems does.
func (f *shadowFixture) runPool(t *testing.T, created *Batch) {
	t.Helper()
	orderID := created.Pool.OrderID
	f.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{
			{OrderID: orderID, BatchID: created.ID, Grade: "professional", OfferedGrants: 1, OfferedQuantity: 2},
		}}, nil
	}
	var claimed atomic.Int32
	f.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claimed.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{{
			GrantID: "grant_shadow_1", OrderID: orderID, Quantity: 2, Price: 987654,
			Model: "moonshotai/kimi-k3", Provider: "chutes", LeaseExpiresAt: "2026-08-04T12:10:00Z",
		}}}, nil
	}
	f.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, idempotencyKey string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		index := 0
		if strings.HasSuffix(idempotencyKey, ":1") {
			index = 1
		}
		body := fmt.Sprintf(`{"id":"chatcmpl-%d","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"answer-%d"}}],"usage":{"prompt_tokens":20,"completion_tokens":10}}`, index, grant.Model, index)
		return http.StatusOK, fmt.Sprintf("req-%d", index), []byte(body), trustedrouter.AuctionGrantOutcome{
			Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
			Usage: trustedrouter.Usage{InputTokens: 20, OutputTokens: 10},
		}, nil
	}
	f.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 7500}, nil
	}
	runAuctionTickAndWait(t.Context(), f.service)
}

// run lets the instance's workers run the job to its end.
func (f *shadowFixture) run(t *testing.T, created *Batch, pool bool) {
	t.Helper()
	if pool {
		f.runPool(t, created)
	} else if err := f.service.runAvailable(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := f.read(t, created.ID); got.Status != StatusCompleted || len(got.Results) != 2 {
		t.Fatalf("job did not finish: %s with %d results", got.Status, len(got.Results))
	}
}

func (f *shadowFixture) read(t *testing.T, id string) *Batch {
	t.Helper()
	got, apiErr := getBatchForTest(t.Context(), f.service, "sk-tr-owner", id)
	if apiErr != nil {
		t.Fatalf("read: %#v", apiErr)
	}
	return got
}

func (f *shadowFixture) object(t *testing.T, name string) []byte {
	t.Helper()
	stored, err := f.timed.Get(t.Context(), name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return bytes.Clone(stored.Data)
}

func (f *shadowFixture) put(t *testing.T, name string, data []byte) {
	t.Helper()
	condition := PutCondition{}
	if stored, err := f.timed.Get(t.Context(), name); err == nil {
		condition.Generation = stored.Generation
	}
	if _, err := f.timed.Put(t.Context(), name, data, condition); err != nil {
		t.Fatal(err)
	}
}

// jobObjects are the names of every stored object of the batch.
func (f *shadowFixture) jobObjects(id string) []string {
	f.timed.mu.Lock()
	defer f.timed.mu.Unlock()
	var names []string
	for name := range f.timed.objects {
		if strings.Contains(name, id) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// count is the service's count of one cell, without setting it back.
func (f *shadowFixture) count(outcome ShadowOutcome, op ShadowOperation, kind ShadowKind) uint64 {
	return f.service.shadow.counts[outcome][op][kind].Load()
}

// total is the service's count of an outcome over every operation and kind.
func (f *shadowFixture) total(outcome ShadowOutcome) uint64 {
	var sum uint64
	for op := range shadowOperations {
		for kind := range shadowKinds {
			sum += f.service.shadow.counts[outcome][op][kind].Load()
		}
	}
	return sum
}

func shadowTestKind(pool bool) ShadowKind {
	if pool {
		return ShadowPool
	}
	return ShadowManaged
}

func shadowTestKindName(pool bool) string {
	if pool {
		return "pool"
	}
	return "managed"
}

func activeName(id string) string {
	if validAuctionBatchID(id) {
		return auctionActiveJobName(id)
	}
	return activeJobName(id)
}

func finishedName(id string) string {
	if validAuctionBatchID(id) {
		return auctionTerminalJobName(id)
	}
	return terminalJobName(id)
}

func inputName(id string) string {
	if validAuctionBatchID(id) {
		return auctionInputObjectName(id)
	}
	return inputObjectName(id)
}

// lastKey returns the last key of a JSON object's top level.
func lastKey(t *testing.T, stored []byte) string {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(stored))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		t.Fatalf("not an object: %q", stored)
	}
	last := ""
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		last = token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			t.Fatal(err)
		}
	}
	return last
}

// recordField checks a stored record's side field: it is the record's last
// field, and its MAC is the keyring's over the name, the schema, the epoch,
// the manifest hash and the stored bytes before the field with the closing
// brace. It returns the field and those bytes.
func (f *shadowFixture) recordField(t *testing.T, name string) (format3.Side, []byte) {
	t.Helper()
	stored := f.object(t, name)
	without, side := format3.CutSide(stored, true)
	if side.Kind != format3.SideRecord {
		t.Fatalf("%s carries %+v, want a record field", name, side)
	}
	if key := lastKey(t, stored); key != "side" {
		t.Fatalf("%s: the last field is %q", name, key)
	}
	if !bytes.HasPrefix(stored, without[:len(without)-1]) {
		t.Fatalf("%s: the bytes without the field are not the stored ones", name)
	}
	input, err := format3.RecordSideMACInput(name, side.Schema, side.Epoch, side.Manifest, without)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := f.keys.MAC(side.Epoch, lastingUntil, input)
	if err != nil || !hmac.Equal(mac, side.MAC[:]) {
		t.Fatalf("%s: the MAC does not verify over the stored bytes (%v)", name, err)
	}
	return side, without
}

// note returns the reason of the note an object carries as its last field.
func note(t *testing.T, stored []byte, record bool) string {
	t.Helper()
	_, side := format3.CutSide(stored, record)
	if side.Kind != format3.SideNote {
		t.Fatalf("carries %+v, want a note", side)
	}
	if key := lastKey(t, stored); key != "side" {
		t.Fatalf("the last field is %q", key)
	}
	return side.Note
}

// manifestOf opens a job's stored manifest with the keyring alone.
func (f *shadowFixture) manifestOf(t *testing.T, id string) (format3.Manifest, [format3.HashSize]byte) {
	t.Helper()
	name := shadowManifestName(id)
	artifact, err := format3.ParseArtifact(f.object(t, name))
	if err != nil {
		t.Fatal(err)
	}
	aad, err := format3.ManifestKeyAAD(id)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := f.keys.UnwrapDEK(artifact.Epoch, lastingUntil, artifact.WrappedDEK[:], aad)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := format3.DecryptContent(dek, artifact.Nonce, id, name, artifact.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := format3.ParseManifest(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return manifest, format3.ManifestHash(plaintext)
}

// cloudKey is the data key the fake cloud key service wrapped for a stored
// artifact of today's format: its wrap is the key behind a prefix.
func cloudKey(t *testing.T, stored []byte) []byte {
	t.Helper()
	var artifact encryptedArtifact
	if err := json.Unmarshal(stored, &artifact); err != nil {
		t.Fatal(err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(artifact.WrappedDEK)
	if err != nil || !bytes.HasPrefix(wrapped, []byte("wrapped:")) {
		t.Fatalf("not a wrap of the fake cloud key service: %v", err)
	}
	return wrapped[len("wrapped:"):]
}

// artifactField checks a stored artifact's side field: under the epoch and
// format 3's binding its wrap gives the data key the cloud key service
// wrapped for the artifact.
func (f *shadowFixture) artifactField(t *testing.T, id, name string, manifest [format3.HashSize]byte) format3.Side {
	t.Helper()
	stored := f.object(t, name)
	_, side := format3.CutSide(stored, false)
	if side.Kind != format3.SideArtifact {
		t.Fatalf("%s carries %+v, want an artifact field", name, side)
	}
	if key := lastKey(t, stored); key != "side" {
		t.Fatalf("%s: the last field is %q", name, key)
	}
	aad, err := format3.ContentKeyAAD(id, trustedrouter.LookupHash("sk-tr-owner"), manifest)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := f.keys.UnwrapDEK(side.Epoch, lastingUntil, side.WrappedDEK[:], aad)
	if err != nil || !bytes.Equal(dek, cloudKey(t, stored)) {
		t.Fatalf("%s: the epoch's wrap does not give the cloud's data key (%v)", name, err)
	}
	return side
}

// artifacts are the stored artifacts of a job, its manifest left out.
func (f *shadowFixture) artifacts(id string) []string {
	var names []string
	for _, name := range f.jobObjects(id) {
		if strings.HasSuffix(name, ".enc") && name != shadowManifestName(id) {
			names = append(names, name)
		}
	}
	return names
}

func TestShadowCreateWritesTheManifestFirstAndTheFieldsBeside(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			id, kind := created.ID, shadowTestKind(pool)

			// The manifest is written before anything else of the job.
			var order []string
			f.timed.mu.Lock()
			for _, name := range f.timed.puts {
				if strings.Contains(name, id) {
					order = append(order, name)
				}
			}
			f.timed.mu.Unlock()
			if len(order) < 3 || order[0] != shadowManifestName(id) || order[1] != inputName(id) || order[2] != activeName(id) {
				t.Fatalf("writes in order %v", order)
			}

			// The manifest is format 3's, of the preferred epoch.
			manifest, hash := f.manifestOf(t, id)
			stored := f.object(t, activeName(id))
			var want format3.Manifest
			if pool {
				aj, err := decodeAuctionJob(stored)
				if err != nil {
					t.Fatal(err)
				}
				want = shadowPoolManifest(aj)
				if want.DeadlineBound != aj.CreatedAt+int64(aj.LifetimeSeconds)+3600 || aj.ExpiresAt > want.DeadlineBound {
					t.Fatalf("Pool deadline bound %d for a record ending %d", want.DeadlineBound, aj.ExpiresAt)
				}
			} else {
				j, err := decodeJob(stored)
				if err != nil {
					t.Fatal(err)
				}
				want = shadowManagedManifest(j)
			}
			want.Epoch = heldTestEpoch
			if manifest.Pool != nil && want.Pool != nil && *manifest.Pool != *want.Pool {
				t.Fatalf("Pool terms %+v, want %+v", *manifest.Pool, *want.Pool)
			}
			manifest.Pool, want.Pool = nil, nil
			if manifest != want {
				t.Fatalf("manifest %+v, want %+v", manifest, want)
			}

			// The input: today's artifact, which today's reader opens, and the
			// epoch's wrap of the same data key beside it.
			input := f.object(t, inputName(id))
			if side := f.artifactField(t, id, inputName(id), hash); side.Epoch != heldTestEpoch {
				t.Fatalf("input field of epoch %s", side.Epoch)
			}
			if _, err := (&EnvelopeProtector{KMS: &fakeKMS{}, KeyName: shadowTestKMSKey}).Open(t.Context(), id, "input", input); err != nil {
				t.Fatalf("today's reader cannot open the input: %v", err)
			}

			// The record: its field is last, and its MAC is over the stored
			// bytes; without the field the bytes are today's record.
			side, without := f.recordField(t, activeName(id))
			if side.Epoch != heldTestEpoch || side.Schema != format3.RecordSchema || side.Manifest != hash {
				t.Fatalf("record field %+v", side)
			}
			if pool {
				aj, err := decodeAuctionJob(without)
				if err != nil {
					t.Fatal(err)
				}
				if again, _ := json.Marshal(aj); !bytes.Equal(again, without) {
					t.Fatalf("the record without its field is not today's:\n%s\n%s", without, again)
				}
			} else {
				j, err := decodeJob(without)
				if err != nil {
					t.Fatal(err)
				}
				if again, _ := json.Marshal(j); !bytes.Equal(again, without) {
					t.Fatalf("the record without its field is not today's:\n%s\n%s", without, again)
				}
			}

			// One create, every check of it agreed, and nothing else.
			wantOK := uint64(2) // the input and the record
			if pool {
				wantOK = 3 // and the record's rewrite at the registration
			}
			if f.count(ShadowCreated, ShadowCreate, kind) != 1 || f.count(ShadowOK, ShadowCreate, kind) != wantOK {
				t.Fatalf("created %d, side_ok %d", f.count(ShadowCreated, ShadowCreate, kind), f.count(ShadowOK, ShadowCreate, kind))
			}
			for _, outcome := range []ShadowOutcome{ShadowNoEpochAtCreate, ShadowNoManifestAtCreate, ShadowFailed, ShadowMissing, ShadowNoneNoEpoch, ShadowNoneNoManifest, ShadowNoneNotUsable, ShadowSelfStopped, ShadowUnknownSchema} {
				if n := f.total(outcome); n != 0 {
					t.Errorf("outcome %d counted %d times", outcome, n)
				}
			}
			seen := f.seen.observations()
			if len(seen) < 2 || seen[0] != (ShadowObservation{ShadowCreate, kind, ShadowCreated}) || seen[1] != (ShadowObservation{ShadowCreate, kind, ShadowReady}) {
				t.Fatalf("observations begin %v", seen)
			}
			for i, before := range f.seen.before {
				if before != 0 && seen[i].Outcome != ShadowEntered && seen[i].Outcome != ShadowOK {
					t.Fatalf("observation %v was told after its count moved", seen[i])
				}
			}
		})
	}
}

func TestShadowObserverIsToldBeforeTheCountMoves(t *testing.T) {
	f := newShadowFixture(t, StorageModeShadow)
	f.create(t, false)
	seen, before := f.seen.observations(), f.seen.before
	if len(seen) != len(before) || len(seen) == 0 {
		t.Fatalf("%d observations, %d counts", len(seen), len(before))
	}
	// Every observation is told with the count as it was before it: the n-th
	// observation of a cell finds n-1.
	cells := map[ShadowObservation]uint64{}
	for i, o := range seen {
		if before[i] != cells[o] {
			t.Fatalf("observation %d (%v) found the count at %d, want %d", i, o, before[i], cells[o])
		}
		cells[o]++
	}
}

func TestShadowCreateWithoutAUsableEpochWritesNotes(t *testing.T) {
	cases := map[string]func(f *shadowFixture){
		"the keyring holds no epoch": func(f *shadowFixture) { f.keys.setUsable(heldTestEpoch, false) },
		"no permission":              func(f *shadowFixture) { f.clocks.advanceRunning(heldPermissionFor) },
		"past its seal window": func(f *shadowFixture) {
			f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.SealNotAfter = f.clock.Now().Unix() })
		},
		"open less than seven days after the deadline bound": func(f *shadowFixture) {
			// The latest deadline bound of the two kinds is the Pool one:
			// create time plus four hours plus one hour.
			f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.OpenNotAfter = f.clock.Now().Unix() + 7*86400 + 5*3600 - 1 })
		},
		"neither advertised nor held by another seen": func(f *shadowFixture) {
			f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.Advertised, e.Preferred = false, false })
		},
		"not ready": func(f *shadowFixture) { f.service.storage.ready = func() bool { return false } },
	}
	for name, change := range cases {
		for _, pool := range []bool{false, true} {
			t.Run(name+"/"+shadowTestKindName(pool), func(t *testing.T) {
				f := newShadowFixture(t, StorageModeShadow)
				change(f)
				created := f.create(t, pool)
				id, kind := created.ID, shadowTestKind(pool)
				if got := note(t, f.object(t, activeName(id)), true); got != format3.NoteNoEpoch {
					t.Fatalf("record note %q", got)
				}
				if got := note(t, f.object(t, inputName(id)), false); got != format3.NoteNoEpoch {
					t.Fatalf("input note %q", got)
				}
				if _, err := f.timed.Get(t.Context(), shadowManifestName(id)); !errors.Is(err, ErrNotFound) {
					t.Fatal("a manifest was written without an epoch")
				}
				writes := uint64(2)
				if pool {
					writes = 3
				}
				if f.count(ShadowCreated, ShadowCreate, kind) != 1 || f.count(ShadowNoEpochAtCreate, ShadowCreate, kind) != 1 ||
					f.count(ShadowNoneNoEpoch, ShadowCreate, kind) != writes || f.total(ShadowOK) != 0 {
					t.Fatalf("created %d no_epoch_at_create %d side_none %d side_ok %d", f.count(ShadowCreated, ShadowCreate, kind),
						f.count(ShadowNoEpochAtCreate, ShadowCreate, kind), f.count(ShadowNoneNoEpoch, ShadowCreate, kind), f.total(ShadowOK))
				}
				for _, o := range f.seen.observations() {
					if o.Outcome == ShadowReady {
						t.Fatal("readiness without a usable epoch")
					}
				}
				// The job is today's: it runs to its end, its notes with it.
				f.run(t, created, pool)
				if got := note(t, f.object(t, finishedName(id)), true); got != format3.NoteNoEpoch {
					t.Fatalf("finished record note %q", got)
				}
			})
		}
	}
}

func TestShadowCreateChoosesTheEpochAsHeldWould(t *testing.T) {
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	newer := format3.EpochID{0xe3, 1}
	cases := []struct {
		name   string
		change func(f *shadowFixture)
		want   format3.EpochID
	}{
		{"the preferred one, though older", func(*shadowFixture) {}, heldTestEpoch},
		{"the newest usable one when the preferred is not usable", func(f *shadowFixture) {
			f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.SealNotAfter = now.Unix() })
		}, newer},
		{"the newest usable one when none is preferred", func(f *shadowFixture) {
			f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.Preferred = false })
		}, newer},
		{"the lowest id of two equally new", func(f *shadowFixture) {
			f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.Preferred = false; e.CreatedAt = now.Unix() })
			f.keys.change(newer, func(e *HeldEpoch) { e.CreatedAt = now.Unix() })
		}, heldTestEpoch},
		{"an epoch not advertised whose other holder was seen", func(f *shadowFixture) {
			f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.Preferred, e.Advertised = false, false })
			f.keys.change(newer, func(e *HeldEpoch) { e.Advertised = false; e.CreatedAt = now.Unix() - 7200 })
			f.timed.plant(holderMarkName(heldTestEpoch, "batch_worker_other"), 10*time.Minute)
			f.service.storage.marks.pass(context.Background(), time.Now().Add(time.Minute))
		}, heldTestEpoch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newShadowInstance(t, StorageModeShadow, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, newShadowKeyring(now, heldTestEpoch, newer), nil)
			f.keys.change(newer, func(e *HeldEpoch) { e.CreatedAt = now.Unix() - 60 })
			tc.change(f)
			created := f.create(t, false)
			side, _ := f.recordField(t, activeName(created.ID))
			if side.Epoch != tc.want {
				t.Fatalf("epoch %s, want %s", side.Epoch, tc.want)
			}
		})
	}
}

func TestShadowCreateWithoutItsManifestWritesNotes(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			f.timed.beforePut = func(name string) error {
				if strings.HasSuffix(name, "/manifest.enc") {
					return errors.New("store unavailable")
				}
				return nil
			}
			created := f.create(t, pool)
			id, kind := created.ID, shadowTestKind(pool)
			if got := note(t, f.object(t, activeName(id)), true); got != format3.NoteNoManifest {
				t.Fatalf("record note %q", got)
			}
			if got := note(t, f.object(t, inputName(id)), false); got != format3.NoteNoManifest {
				t.Fatalf("input note %q", got)
			}
			if f.count(ShadowNoManifestAtCreate, ShadowCreate, kind) != 1 || f.count(ShadowNoEpochAtCreate, ShadowCreate, kind) != 0 || f.total(ShadowOK) != 0 {
				t.Fatal("counts")
			}
			ready := false
			for _, o := range f.seen.observations() {
				ready = ready || o.Outcome == ShadowReady
			}
			if !ready {
				t.Fatal("a usable epoch was found and not reported")
			}
		})
	}
}

// TestShadowOffIsToday: with the switch off (or never configured), what a
// job gets is what today's code gives it. Records and artifacts are exactly
// today's encodings, nothing is written beside a job, the held key is never
// used for a job, and nothing is counted or observed.
func TestShadowOffIsToday(t *testing.T) {
	// The calls of an instance whose held storage was never configured, as
	// in a build without custody, are today's; the others' are compared with
	// them, kind by kind.
	baseline := map[bool][]string{}
	for _, mode := range []string{shadowUnconfigured, StorageModeOff, ""} {
		for _, pool := range []bool{false, true} {
			t.Run(mode+"/"+shadowTestKindName(pool), func(t *testing.T) {
				f := newShadowFixture(t, mode)
				if f.service.shadow != nil {
					t.Fatal("the switch off made a shadow runtime")
				}
				created := f.create(t, pool)
				id := created.ID
				stored := f.object(t, activeName(id))
				var again []byte
				if pool {
					aj, err := decodeAuctionJob(stored)
					if err != nil {
						t.Fatal(err)
					}
					again, _ = json.Marshal(aj)
				} else {
					j, err := decodeJob(stored)
					if err != nil {
						t.Fatal(err)
					}
					// Exactly the record a create of today writes.
					req, apiErr := parseCreate(twoRequestBatch(), true)
					if apiErr != nil {
						t.Fatal(apiErr)
					}
					again, _ = json.Marshal(newJob(id, trustedrouter.LookupHash("sk-tr-owner"), req, time.Unix(j.CreatedAt, 0)))
				}
				if !bytes.Equal(stored, again) {
					t.Fatalf("record:\n%s\nwant\n%s", stored, again)
				}
				f.run(t, created, pool)
				names := f.jobObjects(id)
				for _, name := range names {
					data := f.object(t, name)
					if bytes.Contains(data, []byte(`"side"`)) || strings.HasSuffix(name, "/manifest.enc") {
						t.Fatalf("%s: something beside the job", name)
					}
					if strings.HasSuffix(name, ".enc") {
						var artifact encryptedArtifact
						if err := json.Unmarshal(data, &artifact); err != nil {
							t.Fatal(err)
						}
						if encoded, _ := json.Marshal(artifact); !bytes.Equal(encoded, data) {
							t.Fatalf("%s is not today's artifact", name)
						}
					}
				}
				if !strings.Contains(strings.Join(names, " "), finishedName(id)) {
					t.Fatalf("objects %v", names)
				}
				if _, wraps, unwraps, macs := f.keys.counts(); wraps+unwraps+macs != 0 {
					t.Fatalf("the held key was used %d times", wraps+unwraps+macs)
				}
				if seen := f.seen.observations(); len(seen) != 0 {
					t.Fatalf("observed %v", seen)
				}
				// The same storage calls, each as often, as today's, and none
				// of them about a manifest.
				calls := f.storeCalls(id)
				for _, call := range calls {
					if strings.HasSuffix(call, "/manifest.enc") {
						t.Fatalf("with the switch off: %s", call)
					}
				}
				if mode == shadowUnconfigured {
					baseline[pool] = calls
				} else if !slices.Equal(calls, baseline[pool]) {
					t.Fatalf("storage calls differ from an instance without held storage:\n got %v\nwant %v", calls, baseline[pool])
				}
			})
		}
	}
}

// shadowRunName matches the run in a Pool item's name, whose first number
// is the store generation of the job's claim.
var shadowRunName = regexp.MustCompile(`\.[0-9]+-([0-9]+)\.enc$`)

// storeCalls are the store's calls for the job (its id written as ID, a
// Pool run's generation as G), and its listings, sorted, without the holder
// and clock marks that held storage writes for itself. How many times the
// worker writes the job's record depends on how its items' completions fall
// together, so each record name's writes count once; every other call counts
// as often as it is made.
func (f *shadowFixture) storeCalls(id string) []string {
	hexID := id[strings.LastIndex(id, "_")+1:]
	f.timed.mu.Lock()
	defer f.timed.mu.Unlock()
	var calls []string
	add := func(call, name string) {
		if strings.HasPrefix(name, holdersPrefix) {
			return
		}
		name = shadowRunName.ReplaceAllString(strings.ReplaceAll(name, hexID, "ID"), ".G-$1.enc")
		calls = append(calls, call+" "+name)
	}
	written := map[string]bool{}
	for _, name := range f.timed.puts {
		if _, record := recordBatchID(name); record {
			if written[name] {
				continue
			}
			written[name] = true
		}
		add("put", name)
	}
	for _, name := range f.timed.gets {
		add("get", name)
	}
	for _, prefix := range f.timed.lists {
		add("list", prefix)
	}
	for _, deleted := range f.timed.deletes {
		name, _, _ := strings.Cut(deleted, "@")
		add("delete", name)
	}
	sort.Strings(calls)
	return calls
}

func TestShadowConfigurationTakesOnlyTheBuiltModes(t *testing.T) {
	held := newShadowFixture(t, "held")
	if held.service.shadow != nil || held.service.storage == nil || !held.service.createHeld {
		t.Fatal("held must configure format 3 creates without shadow")
	}
	for _, mode := range []string{"held ", "HELD", "closed", "Shadow", "unknown"} {
		f := newShadowFixture(t, shadowUnconfigured)
		err := f.service.ConfigureHeldStorage(HeldRuntime{Mode: mode, Keys: f.keys, Clocks: f.clocks.clocks()})
		if err == nil || f.service.shadow != nil || f.service.storage != nil {
			t.Errorf("mode %q was taken", mode)
		}
	}
	f := newShadowFixture(t, StorageModeShadow)
	if f.service.shadow == nil {
		t.Fatal("shadow made no runtime")
	}
}

// The cloud key service is asked exactly what it is asked with the switch
// off: a shadow job wraps and unwraps nothing more and nothing less.
func TestShadowAsksTheCloudKeyServiceAsToday(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			calls := map[string][2]int{}
			for _, mode := range []string{StorageModeOff, StorageModeShadow} {
				f := newShadowFixture(t, mode)
				created := f.create(t, pool)
				f.run(t, created, pool)
				f.read(t, created.ID)
				wraps, unwraps := f.kms.calls()
				calls[mode] = [2]int{wraps, unwraps}
			}
			if calls[StorageModeOff] != calls[StorageModeShadow] || calls[StorageModeOff][0] == 0 {
				t.Fatalf("cloud key service calls off %v, shadow %v", calls[StorageModeOff], calls[StorageModeShadow])
			}
		})
	}
}

func TestShadowCountsLine(t *testing.T) {
	r := newShadowRuntime(nil)
	r.observe(ShadowCreate, ShadowManaged, ShadowCreated)
	r.observe(ShadowCreate, ShadowPool, ShadowCreated)
	r.observe(ShadowCreate, ShadowPool, ShadowNoEpochAtCreate)
	r.observe(ShadowRead, ShadowManaged, ShadowOK)
	r.observe(ShadowRecovery, ShadowPool, ShadowOK)
	r.observe(ShadowClaim, ShadowManaged, ShadowNoneNotUsable)
	r.observe(ShadowRewrite, ShadowManaged, ShadowFailed)
	r.observe(ShadowRead, ShadowPool, ShadowUnknownSchema)
	r.observe(ShadowSearch, ShadowPool, ShadowWouldGiveUp)
	r.observe(ShadowRead, ShadowPool, ShadowEntered)
	r.observe(ShadowCreate, ShadowPool, ShadowReady)
	want := "batch.custody created=2 no_epoch_at_create=1 no_manifest_at_create=0 " +
		"side_ok_create=0 side_ok_read=1 side_ok_claim=0 side_ok_rewrite=0 side_ok_finishing=0 side_ok_recovery=1 " +
		"side_none_no_epoch=0 side_none_no_manifest=0 side_none_not_usable=1 " +
		"side_missing=0 side_failed=1 side_unknown_schema=1 self_stopped=0 would_give_up=1"
	if got := r.countsLine(); got != want {
		t.Fatalf("line\n got %s\nwant %s", got, want)
	}
	zero := "batch.custody created=0 no_epoch_at_create=0 no_manifest_at_create=0 " +
		"side_ok_create=0 side_ok_read=0 side_ok_claim=0 side_ok_rewrite=0 side_ok_finishing=0 side_ok_recovery=0 " +
		"side_none_no_epoch=0 side_none_no_manifest=0 side_none_not_usable=0 " +
		"side_missing=0 side_failed=0 side_unknown_schema=0 self_stopped=0 would_give_up=0"
	if got := r.countsLine(); got != zero {
		t.Fatalf("the counts were not set back: %s", got)
	}
	// Values outside the enums are not counted and do not reach the observer.
	recorder := &shadowRecorder{}
	r = newShadowRuntime(recorder)
	r.observe(shadowOperations, ShadowManaged, ShadowOK)
	r.observe(ShadowRead, shadowKinds, ShadowOK)
	r.observe(ShadowRead, ShadowManaged, shadowOutcomes)
	if len(recorder.observations()) != 0 || r.countsLine() != zero {
		t.Fatal("an observation outside the enums was taken")
	}
}

func TestTheCountsAreLoggedAfterALineThatPanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 2*shadowCountsEvery+time.Second)
		defer stop()
		lines := 0
		newShadowRuntime(nil).logCounts(ctx, shadowCountsEvery, func(string, ...any) {
			if lines++; lines == 1 {
				panic("a defect")
			}
		})
		if lines != 2 {
			t.Errorf("%d lines, want 2", lines)
		}
	})
}

// A side field is encoded with the artifact, as its last field, and today's
// reader opens the artifact; a field that is not JSON is left out, so that a
// field can never make a seal fail.
func TestShadowSealSideNeverFailsASeal(t *testing.T) {
	protector := &EnvelopeProtector{KMS: &fakeKMS{}, KeyName: shadowTestKMSKey}
	field := []byte(`{"none":"no_manifest"}`)
	for _, tc := range []struct {
		name string
		side []byte
		want bool
	}{
		{"a field", field, true},
		{"no field", nil, false},
		{"a field that is not JSON", []byte(`{"none":`), false},
	} {
		sealed, err := protector.sealSide(t.Context(), heldTestID, "input", []byte("payload"), func([]byte) []byte { return tc.side })
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if plain, err := protector.Open(t.Context(), heldTestID, "input", sealed); err != nil || string(plain) != "payload" {
			t.Fatalf("%s: today's reader opens %q, %v", tc.name, plain, err)
		}
		var artifact encryptedArtifact
		if err := json.Unmarshal(sealed, &artifact); err != nil {
			t.Fatal(err)
		}
		artifact.Side = nil
		today, _ := json.Marshal(artifact)
		if tc.want {
			if want := append(append(today[:len(today)-1:len(today)-1], `,"side":`...), append(field, '}')...); !bytes.Equal(sealed, want) {
				t.Fatalf("%s: sealed %s", tc.name, sealed)
			}
		} else if !bytes.Equal(sealed, today) {
			t.Fatalf("%s: sealed %s, want today's %s", tc.name, sealed, today)
		}
	}
}
