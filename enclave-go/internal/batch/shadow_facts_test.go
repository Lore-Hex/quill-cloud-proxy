package batch

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowfacts"
)

// The tests of the facts a service in shadow keeps (design, "What shadow
// reports", with C1 and C2). The expected bits are written out from the
// design's table and Appendix B here, not taken from the observer.

// shadowFactsCells are Appendix B's twelve cells in order: cell i has its
// seen bit at i and its ok bit at 12+i.
var shadowFactsCells = []struct {
	op   ShadowOperation
	kind ShadowKind
}{
	{ShadowCreate, ShadowManaged}, {ShadowCreate, ShadowPool},
	{ShadowRead, ShadowManaged}, {ShadowRead, ShadowPool},
	{ShadowClaim, ShadowManaged}, {ShadowClaim, ShadowPool},
	{ShadowRewrite, ShadowManaged}, {ShadowRewrite, ShadowPool},
	{ShadowFinishing, ShadowManaged}, {ShadowFinishing, ShadowPool},
	{ShadowRecovery, ShadowManaged}, {ShadowRecovery, ShadowPool},
}

// shadowFactsCellOf returns the cell of an operation and a kind, if it has
// one: the search for jobs has none.
func shadowFactsCellOf(op ShadowOperation, kind ShadowKind) (int, bool) {
	for i, c := range shadowFactsCells {
		if c.op == op && c.kind == kind {
			return i, true
		}
	}
	return 0, false
}

const shadowFactsDisqualified uint32 = 1 << 24

// shadowFactsRule is what the design's table says one outcome does.
type shadowFactsRule struct {
	seen, ok bool
	// readies: the boot becomes ready; nothing exported changes.
	readies bool
	// disqualifies whenever it is observed; afterReady only after readiness.
	disqualifies, afterReady bool
}

var shadowFactsRules = map[ShadowOutcome]shadowFactsRule{
	ShadowEntered:            {seen: true},
	ShadowCreated:            {seen: true},
	ShadowReady:              {readies: true},
	ShadowNoEpochAtCreate:    {afterReady: true},
	ShadowNoManifestAtCreate: {},
	ShadowOK:                 {seen: true, ok: true},
	ShadowNoneNoEpoch:        {},
	ShadowNoneNoManifest:     {},
	ShadowNoneNotUsable:      {afterReady: true},
	ShadowMissing:            {disqualifies: true},
	ShadowFailed:             {disqualifies: true},
	ShadowUnknownSchema:      {},
	ShadowSelfStopped:        {disqualifies: true},
	ShadowWouldGiveUp:        {disqualifies: true},
}

// wantShadowFacts is the exported facts after one observation, from nothing,
// in a boot that is ready or not.
func wantShadowFacts(t *testing.T, o ShadowObservation, ready bool) uint32 {
	t.Helper()
	if o.Operation >= shadowOperations || o.Kind >= shadowKinds || o.Outcome >= shadowOutcomes {
		return 0
	}
	rule, ok := shadowFactsRules[o.Outcome]
	if !ok {
		t.Fatalf("outcome %d has no rule", o.Outcome)
	}
	var want uint32
	if i, inCell := shadowFactsCellOf(o.Operation, o.Kind); inCell {
		if rule.seen {
			want |= 1 << i
		}
		if rule.ok {
			want |= 1 << (12 + i)
		}
	}
	if rule.disqualifies || (rule.afterReady && ready) {
		want |= shadowFactsDisqualified
	}
	return want
}

// Every observation, of every operation and kind, before and after
// readiness, sets exactly the facts of the design's table.
func TestShadowFactsObserverFollowsTheTable(t *testing.T) {
	if len(shadowFactsRules) != int(shadowOutcomes) {
		t.Fatalf("%d rules for %d outcomes", len(shadowFactsRules), shadowOutcomes)
	}
	for op := range shadowOperations + 2 {
		for kind := range shadowKinds + 2 {
			for outcome := range shadowOutcomes + 2 {
				for _, ready := range []bool{false, true} {
					o := ShadowObservation{Operation: op, Kind: kind, Outcome: outcome}
					facts := &shadowfacts.Facts{}
					observer := ShadowFactsObserver(facts)
					if ready {
						observer.ObserveShadow(ShadowObservation{ShadowCreate, ShadowManaged, ShadowReady})
					}
					observer.ObserveShadow(o)
					if got, want := facts.Snapshot(), wantShadowFacts(t, o, ready); got != want {
						t.Errorf("%+v, ready %v: facts %#08x, want %#08x", o, ready, got, want)
					}
					// Readiness is not exported, and only a ready boot is
					// disqualified by no epoch at a create.
					if o.Outcome < shadowOutcomes && o.Operation < shadowOperations && o.Kind < shadowKinds && !ready {
						before := facts.Snapshot()
						observer.ObserveShadow(ShadowObservation{ShadowCreate, ShadowPool, ShadowNoEpochAtCreate})
						readied := shadowFactsRules[o.Outcome].readies
						if after := facts.Snapshot(); (after&shadowFactsDisqualified != 0) != (readied || before&shadowFactsDisqualified != 0) {
							t.Errorf("%+v: readiness %v, then no epoch gives %#08x", o, readied, after)
						}
					}
				}
			}
		}
	}
	if ShadowFactsObserver(nil) != nil {
		t.Fatal("an observer without facts")
	}
}

func TestShadowFactsObserverAllocatesNothing(t *testing.T) {
	observer := ShadowFactsObserver(&shadowfacts.Facts{})
	for outcome := range shadowOutcomes {
		o := ShadowObservation{Operation: ShadowRewrite, Kind: ShadowPool, Outcome: outcome}
		if n := testing.AllocsPerRun(100, func() { observer.ObserveShadow(o) }); n != 0 {
			t.Errorf("outcome %d allocates %g", outcome, n)
		}
	}
}

// shadowTee tells each observer in turn.
type shadowTee []ShadowObserver

func (t shadowTee) ObserveShadow(o ShadowObservation) {
	for _, observer := range t {
		observer.ObserveShadow(o)
	}
}

// newShadowFactsInstance is newShadowInstance whose observations keep facts
// too: the recorder is told each first, then the facts' observer.
func newShadowFactsInstance(t *testing.T, mode, workerID string, store *fakeTimedStore, kms *fakeKMS, keys *shadowKeyring, clocks *fakeClocks) (*shadowFixture, *shadowfacts.Facts) {
	t.Helper()
	f := newShadowInstance(t, shadowUnconfigured, workerID, store, kms, keys, clocks)
	facts := &shadowfacts.Facts{}
	if err := f.service.ConfigureHeldStorage(HeldRuntime{Mode: mode, Keys: f.keys, Clocks: f.clocks.clocks(), Shadow: shadowTee{f.seen, ShadowFactsObserver(facts)}}); err != nil {
		t.Fatal(err)
	}
	f.service.storage.marks.writeAll(t.Context())
	return f, facts
}

// anotherWithFacts is a second instance with facts on the same store, cloud
// key service and clock, with the given keyring and clocks of its own.
func (f *shadowFixture) anotherWithFacts(t *testing.T, workerID string, keys *shadowKeyring, clocks *fakeClocks) (*shadowFixture, *shadowfacts.Facts) {
	t.Helper()
	g, facts := newShadowFactsInstance(t, StorageModeShadow, workerID, f.timed, f.kms, keys, clocks)
	g.clock = f.clock
	g.service.now = f.clock.Now
	return g, facts
}

// wantFromObservations is the facts the design's table gives for the
// observations an instance recorded, in their order.
func wantFromObservations(t *testing.T, seen []ShadowObservation) uint32 {
	t.Helper()
	var want uint32
	ready := false
	for _, o := range seen {
		want |= wantShadowFacts(t, o, ready)
		ready = ready || o.Outcome == ShadowReady
	}
	return want
}

// A service at work: the facts are the table's for what it observed, and a
// create, the read and the work of a job set the seen and ok bits of their
// cells of the job's kind, and nothing else.
func TestShadowFactsOfAServiceAtWork(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f, facts := newShadowFactsInstance(t, StorageModeShadow, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
			created := f.create(t, pool)
			f.run(t, created, pool)
			f.read(t, created.ID)
			got := facts.Snapshot()
			if want := wantFromObservations(t, f.seen.observations()); got != want {
				t.Fatalf("facts %#08x, the table gives %#08x", got, want)
			}
			kind := shadowTestKind(pool)
			var want uint32
			for _, op := range []ShadowOperation{ShadowCreate, ShadowRead, ShadowClaim, ShadowRewrite, ShadowFinishing} {
				i, _ := shadowFactsCellOf(op, kind)
				want |= 1<<i | 1<<(12+i)
			}
			if got != want {
				t.Fatalf("facts %#08x, want %#08x", got, want)
			}
		})
	}
}

// Recovery after a stop sets its own cell.
func TestShadowFactsOfARecovery(t *testing.T) {
	f := newShadowFixture(t, StorageModeShadow)
	created := f.create(t, false)
	if _, _, ok, err := f.service.claim(t.Context(), activeJobName(created.ID)); err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	f.clock.Advance(3 * time.Minute)
	g, facts := f.anotherWithFacts(t, "shadow-worker-2", nil, nil)
	g.run(t, created, false)
	i, _ := shadowFactsCellOf(ShadowRecovery, ShadowManaged)
	if got := facts.Snapshot(); got&(1<<i|1<<(12+i)) != 1<<i|1<<(12+i) || got&shadowFactsDisqualified != 0 {
		t.Fatalf("facts %#08x", got)
	}
	if got, want := facts.Snapshot(), wantFromObservations(t, g.seen.observations()); got != want {
		t.Fatalf("facts %#08x, the table gives %#08x", got, want)
	}
}

// C1 through the service: a create without a usable epoch before the boot
// was ready is allowed; after a create found one, the same disqualifies, and
// a later loss of the epoch does not bring the allowance back.
func TestShadowFactsNoEpochAtCreateCountsOnlyAfterReadiness(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f, facts := newShadowFactsInstance(t, StorageModeShadow, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
			i, _ := shadowFactsCellOf(ShadowCreate, shadowTestKind(pool))
			f.keys.setUsable(heldTestEpoch, false)
			f.create(t, pool)
			f.create(t, pool)
			if got := facts.Snapshot(); got != 1<<i {
				t.Fatalf("before readiness: %#08x", got)
			}
			f.keys.setUsable(heldTestEpoch, true)
			f.create(t, pool)
			if got := facts.Snapshot(); got != 1<<i|1<<(12+i) {
				t.Fatalf("ready: %#08x", got)
			}
			f.keys.setUsable(heldTestEpoch, false)
			f.create(t, pool)
			if got := facts.Snapshot(); got != 1<<i|1<<(12+i)|shadowFactsDisqualified {
				t.Fatalf("after readiness: %#08x", got)
			}
			if f.count(ShadowNoEpochAtCreate, ShadowCreate, shadowTestKind(pool)) != 3 {
				t.Fatal("the counts")
			}
		})
	}
}

// A create that found a usable epoch makes the boot ready even when its
// manifest cannot be written. The failed write itself sets only the create's
// seen bit, and creates that all fail so never set its ok bit.
func TestShadowFactsManifestWriteFailure(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f, facts := newShadowFactsInstance(t, StorageModeShadow, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
			f.timed.beforePut = func(name string) error {
				if strings.HasSuffix(name, "/manifest.enc") {
					return errors.New("store unavailable")
				}
				return nil
			}
			i, _ := shadowFactsCellOf(ShadowCreate, shadowTestKind(pool))
			for range 3 {
				f.create(t, pool)
			}
			if got := facts.Snapshot(); got != 1<<i {
				t.Fatalf("facts %#08x, want only the create's seen bit", got)
			}
			if f.count(ShadowNoManifestAtCreate, ShadowCreate, shadowTestKind(pool)) != 3 {
				t.Fatal("the counts")
			}
			// The boot is ready: a create without an epoch now disqualifies.
			f.keys.setUsable(heldTestEpoch, false)
			f.create(t, pool)
			if got := facts.Snapshot(); got != 1<<i|shadowFactsDisqualified {
				t.Fatalf("no epoch after a usable selection: %#08x", got)
			}
		})
	}
}

// C2 through the service: an instance whose keyring does not hold a job's
// epoch reads the job. Before the instance was ready that is allowed; once a
// create of its own found an epoch, the same read disqualifies.
func TestShadowFactsNotUsableCountsOnlyAfterReadiness(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			g, facts := f.anotherWithFacts(t, "shadow-worker-2", newShadowKeyring(f.clock.Now(), heldOtherEpoch), nil)
			i, _ := shadowFactsCellOf(ShadowRead, shadowTestKind(pool))
			g.read(t, created.ID)
			if g.count(ShadowNoneNotUsable, ShadowRead, shadowTestKind(pool)) == 0 {
				t.Fatal("the read did not find the epoch unusable")
			}
			if got := facts.Snapshot(); got != 1<<i {
				t.Fatalf("before readiness: %#08x", got)
			}
			// A create of its own finds its epoch usable.
			g.create(t, pool)
			if got := facts.Snapshot(); got&shadowFactsDisqualified != 0 {
				t.Fatalf("readiness disqualified: %#08x", got)
			}
			g.read(t, created.ID)
			if got := facts.Snapshot(); got&shadowFactsDisqualified == 0 {
				t.Fatalf("after readiness: %#08x", got)
			}
		})
	}
}

// What always disqualifies does so before readiness too, and a field of an
// unknown schema only marks its cell seen.
func TestShadowFactsOfWhatAReadFinds(t *testing.T) {
	cases := []struct {
		name    string
		tamper  func(t *testing.T, f *shadowFixture, id string)
		outcome ShadowOutcome
		want    func(seen int) uint32
	}{
		{"a changed record", func(t *testing.T, f *shadowFixture, id string) {
			f.put(t, activeName(id), swapBytes(t, f.object(t, activeName(id)), `"error":null`, `"error":"changed"`))
		}, ShadowFailed, func(i int) uint32 { return 1<<i | shadowFactsDisqualified }},
		{"a missing field", func(t *testing.T, f *shadowFixture, id string) {
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			f.put(t, activeName(id), without)
		}, ShadowMissing, func(i int) uint32 { return 1<<i | shadowFactsDisqualified }},
		{"a field of another schema", func(t *testing.T, f *shadowFixture, id string) {
			f.put(t, activeName(id), swapBytes(t, f.object(t, activeName(id)), `"schema":1,`, `"schema":2,`))
		}, ShadowUnknownSchema, func(i int) uint32 { return 1 << i }},
		{"a note of no_manifest", func(t *testing.T, f *shadowFixture, id string) {
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			field, _ := format3.NoteSideField(format3.NoteNoManifest)
			stored, _ := format3.WithSide(without, field)
			f.put(t, activeName(id), stored)
		}, ShadowNoneNoManifest, nil},
		{"a note of no_epoch", func(t *testing.T, f *shadowFixture, id string) {
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			field, _ := format3.NoteSideField(format3.NoteNoEpoch)
			stored, _ := format3.WithSide(without, field)
			f.put(t, activeName(id), stored)
		}, ShadowNoneNoEpoch, func(i int) uint32 { return 1 << i }},
	}
	for _, tc := range cases {
		for _, pool := range []bool{false, true} {
			t.Run(tc.name+"/"+shadowTestKindName(pool), func(t *testing.T) {
				f := newShadowFixture(t, StorageModeShadow)
				created := f.create(t, pool)
				tc.tamper(t, f, created.ID)
				g, facts := f.anotherWithFacts(t, "shadow-worker-2", nil, nil)
				g.read(t, created.ID)
				if g.count(tc.outcome, ShadowRead, shadowTestKind(pool)) != 1 {
					t.Fatalf("outcome %d counted %d times", tc.outcome, g.count(tc.outcome, ShadowRead, shadowTestKind(pool)))
				}
				got := facts.Snapshot()
				if want := wantFromObservations(t, g.seen.observations()); got != want {
					t.Fatalf("facts %#08x, the table gives %#08x", got, want)
				}
				i, _ := shadowFactsCellOf(ShadowRead, shadowTestKind(pool))
				if tc.want != nil && got != tc.want(i) {
					t.Fatalf("facts %#08x, want %#08x", got, tc.want(i))
				}
				if tc.want == nil && (got&(1<<i) == 0 || got&shadowFactsDisqualified != 0) {
					t.Fatalf("facts %#08x", got)
				}
			})
		}
	}
}

// An instance whose permission ran out stops itself: that disqualifies,
// ready or not.
func TestShadowFactsSelfStopped(t *testing.T) {
	f := newShadowFixture(t, StorageModeShadow)
	created := f.create(t, false)
	g, facts := f.anotherWithFacts(t, "shadow-worker-2", newShadowKeyring(f.clock.Now(), heldTestEpoch), nil)
	g.clocks.advanceRunning(heldPermissionFor)
	g.read(t, created.ID)
	if g.count(ShadowSelfStopped, ShadowRead, ShadowManaged) == 0 {
		t.Fatal("not self_stopped")
	}
	if got := facts.Snapshot(); got&shadowFactsDisqualified == 0 {
		t.Fatalf("facts %#08x", got)
	}
}

// With the switch off the observer is never told anything, though it is
// handed over: the facts stay at no.
func TestShadowFactsOffKeepsNothing(t *testing.T) {
	for _, mode := range []string{StorageModeOff, ""} {
		for _, pool := range []bool{false, true} {
			f, facts := newShadowFactsInstance(t, mode, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
			if f.service.shadow != nil {
				t.Fatal("the switch off made a shadow runtime")
			}
			created := f.create(t, pool)
			f.run(t, created, pool)
			f.read(t, created.ID)
			f.keys.setUsable(heldTestEpoch, false)
			f.create(t, pool)
			if got := facts.Snapshot(); got != 0 || len(f.seen.observations()) != 0 {
				t.Fatalf("mode %q: facts %#08x", mode, got)
			}
		}
	}
}

// The facts are the same whatever the jobs hold: another model, owner,
// prompts, custom ids and answers, with the same checks in the same order.
func TestShadowFactsDoNotDependOnContent(t *testing.T) {
	type variant struct{ key, body, answer string }
	variants := []variant{
		{"sk-tr-owner", `{"endpoint":"/v1/chat/completions","model":"test/model","requests":[` +
			`{"custom_id":"a","body":{"messages":[{"role":"user","content":"first"}]}},` +
			`{"custom_id":"b","body":{"messages":[{"role":"user","content":"second"}]}}]}`,
			`{"id":"chatcmpl-one","usage":{"prompt_tokens":8,"completion_tokens":4,"cost_microdollars":2500}}`},
		{"sk-tr-other", `{"endpoint":"/v1/chat/completions","model":"other/model-with-a-longer-name","requests":[` +
			`{"custom_id":"a-much-longer-custom-id","body":{"messages":[{"role":"user","content":"a prompt of another length entirely"}],"max_tokens":7}},` +
			`{"custom_id":"z","body":{"messages":[{"role":"user","content":"x"}]}}]}`,
			`{"id":"chatcmpl-two","choices":[{"message":{"content":"a longer answer"}}],"usage":{"prompt_tokens":80,"completion_tokens":40,"cost_microdollars":25000}}`},
	}
	var got []uint32
	for _, v := range variants {
		f, facts := newShadowFactsInstance(t, StorageModeShadow, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
		f.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
			return http.StatusOK, "req-1", []byte(v.answer), nil
		}
		created, apiErr := f.service.Create(t.Context(), v.key, []byte(v.body))
		if apiErr != nil {
			t.Fatalf("create: %#v", apiErr)
		}
		if err := f.service.runAvailable(t.Context()); err != nil {
			t.Fatal(err)
		}
		if read, apiErr := getBatchForTest(t.Context(), f.service, v.key, created.ID); apiErr != nil || read.Status != StatusCompleted {
			t.Fatalf("read: %#v", apiErr)
		}
		got = append(got, facts.Snapshot())
	}
	if got[0] != got[1] || got[0] == 0 {
		t.Fatalf("facts %#08x and %#08x", got[0], got[1])
	}
}

// Many goroutines observing at once: the facts are the table's for all of
// them together, and a snapshot taken meanwhile never holds an ok bit
// without its seen bit and never goes back.
func TestShadowFactsObservedConcurrently(t *testing.T) {
	facts := &shadowfacts.Facts{}
	observer := ShadowFactsObserver(facts)
	stop := make(chan struct{})
	problems := make(chan string, 1)
	var reader sync.WaitGroup
	reader.Add(1)
	go func() {
		defer reader.Done()
		var last uint32
		for {
			select {
			case <-stop:
				return
			default:
			}
			now := facts.Snapshot()
			if (now>>12)&^now&0xfff != 0 || now&last != last {
				select {
				case problems <- fmt.Sprintf("%#08x after %#08x", now, last):
				default:
				}
			}
			last = now
		}
	}()
	var writers sync.WaitGroup
	for _, c := range shadowFactsCells {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for range 50 {
				observer.ObserveShadow(ShadowObservation{c.op, c.kind, ShadowEntered})
				observer.ObserveShadow(ShadowObservation{c.op, c.kind, ShadowOK})
				observer.ObserveShadow(ShadowObservation{c.op, c.kind, ShadowNoneNoManifest})
			}
		}()
	}
	writers.Wait()
	close(stop)
	reader.Wait()
	select {
	case problem := <-problems:
		t.Fatal(problem)
	default:
	}
	if got := facts.Snapshot(); got != 0x00ffffff {
		t.Fatalf("facts %#08x", got)
	}
}

// Every observation is made at one of these call sites, each with fixed
// values: an operation and a kind of the call site or of the job's form, and
// an outcome named here, or the result of a check. A new site is a change of
// what the facts say, and is reviewed as one. Readiness is reported in one
// place only, the choice of a create's epoch.
func TestShadowObservationCallSites(t *testing.T) {
	want := []string{
		"shadow.go shadowRuntime.observe: r.observer.ObserveShadow(ShadowObservation{Operation: op, Kind: kind, Outcome: outcome})",
		"shadow_fields.go Service.shadowArtifactField: s.shadow.observe(op, job.kind, ShadowEntered)",
		"shadow_fields.go Service.shadowCheckArtifact: s.shadow.observe(op, job.kind, ShadowEntered)",
		"shadow_fields.go Service.shadowCheckArtifact: s.shadow.observe(op, job.kind, outcome)",
		"shadow_fields.go Service.shadowCheckRecord: s.shadow.observe(op, kind, ShadowEntered)",
		"shadow_fields.go Service.shadowCheckRecord: s.shadow.observe(op, kind, ShadowFailed)",
		"shadow_fields.go Service.shadowCheckRecord: s.shadow.observe(op, kind, s.shadowUnusable(side.Epoch))",
		"shadow_fields.go Service.shadowCheckRecord: s.shadow.observe(op, kind, why)",
		"shadow_fields.go Service.shadowCount: s.shadow.observe(op, kind, outcome)",
		"shadow_fields.go Service.shadowCreate: r.observe(ShadowCreate, kind, ShadowCreated)",
		"shadow_fields.go Service.shadowCreate: r.observe(ShadowCreate, kind, ShadowNoEpochAtCreate)",
		"shadow_fields.go Service.shadowCreate: r.observe(ShadowCreate, kind, ShadowNoManifestAtCreate)",
		"shadow_fields.go Service.shadowEpoch: s.shadow.observe(ShadowCreate, kind, ShadowReady)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, ShadowEntered)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, ShadowEntered)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, ShadowEntered)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, ShadowEntered)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, ShadowFailed)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, ShadowMissing)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, ShadowUnknownSchema)",
		"shadow_fields.go Service.shadowLoad: s.shadow.observe(op, kind, shadowNoteOutcome(side.Note))",
		"shadow_fields.go Service.shadowNote: s.shadow.observe(op, job.kind, ShadowEntered)",
		"shadow_fields.go Service.shadowNote: s.shadow.observe(op, job.kind, ShadowSelfStopped)",
		"shadow_fields.go Service.shadowNote: s.shadow.observe(op, job.kind, shadowNoteOutcome(reason))",
		"shadow_fields.go Service.shadowRecordReal: s.shadow.observe(op, job.kind, ShadowEntered)",
		"storage.go Service.ConfigureHeldStorage: runtime.observe(ShadowSearch, shadowKindOf(batchID), ShadowWouldGiveUp)",
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var got []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			in := fn.Name.Name
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				receiver := fn.Recv.List[0].Type
				if star, ok := receiver.(*ast.StarExpr); ok {
					receiver = star.X
				}
				if ident, ok := receiver.(*ast.Ident); ok {
					in = ident.Name + "." + in
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || (selector.Sel.Name != "observe" && selector.Sel.Name != "ObserveShadow") {
					return true
				}
				var text strings.Builder
				if err := printer.Fprint(&text, fset, call); err != nil {
					t.Fatal(err)
				}
				got = append(got, name+" "+in+": "+text.String())
				return true
			})
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("observation call sites:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// shadowEventLog is one order of events from several sources.
type shadowEventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *shadowEventLog) add(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *shadowEventLog) first(event string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Index(l.events, event)
}

// shadowOrderedKeyring logs each question whether it holds an epoch: the
// first question a create's choice of epoch asks about each one.
type shadowOrderedKeyring struct {
	*shadowKeyring
	log *shadowEventLog
}

func (k shadowOrderedKeyring) Has(epoch format3.EpochID) bool {
	k.log.add("has " + epoch.String())
	return k.shadowKeyring.Has(epoch)
}

// shadowReadyLog logs readiness into the same order.
type shadowReadyLog struct{ log *shadowEventLog }

func (o shadowReadyLog) ObserveShadow(observed ShadowObservation) {
	if observed.Outcome == ShadowReady {
		o.log.add("ready")
	}
}

// A create is ready the moment it finds the first epoch usable for it: before
// it looks at the next one, even when the next one is the one it takes.
func TestShadowReadyAtTheFirstUsableEpoch(t *testing.T) {
	f := newShadowInstance(t, shadowUnconfigured, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
	keys := newShadowKeyring(f.clock.Now(), heldTestEpoch, heldOtherEpoch)
	keys.change(heldTestEpoch, func(e *HeldEpoch) { e.Preferred = false })
	keys.change(heldOtherEpoch, func(e *HeldEpoch) { e.Preferred = true })
	log := &shadowEventLog{}
	facts := &shadowfacts.Facts{}
	if err := f.service.ConfigureHeldStorage(HeldRuntime{
		Mode: StorageModeShadow, Keys: shadowOrderedKeyring{keys, log}, Clocks: f.clocks.clocks(),
		Shadow: shadowTee{f.seen, shadowReadyLog{log}, ShadowFactsObserver(facts)},
	}); err != nil {
		t.Fatal(err)
	}
	f.keys = keys
	f.service.storage.marks.writeAll(t.Context())
	log.mu.Lock()
	log.events = nil
	log.mu.Unlock()
	created := f.create(t, false)
	first, second, ready := log.first("has "+heldTestEpoch.String()), log.first("has "+heldOtherEpoch.String()), log.first("ready")
	if first < 0 || second < 0 || ready < 0 || !(first < ready && ready < second) {
		t.Fatalf("events %v", log.events)
	}
	readies := 0
	for _, o := range f.seen.observations() {
		if o.Outcome == ShadowReady {
			readies++
		}
	}
	if readies != 1 {
		t.Fatalf("%d readiness observations for one create", readies)
	}
	// The create took the preferred epoch all the same.
	if side, _ := f.recordField(t, activeName(created.ID)); side.Epoch != heldOtherEpoch {
		t.Fatalf("epoch %s", side.Epoch)
	}
}

// A write that can only carry a note enters its operation's check: an
// instance without the job's epoch works on it, and the cells of the
// writes it made with notes are seen, with no ok bit.
func TestShadowFactsNoteOnlyWritesAreSeen(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			g, facts := f.anotherWithFacts(t, "shadow-worker-2", newShadowKeyring(f.clock.Now(), heldOtherEpoch), nil)
			g.run(t, created, pool)
			if got := note(t, f.object(t, finishedName(created.ID)), true); got != format3.NoteNotUsable {
				t.Fatalf("finished record note %q", got)
			}
			got := facts.Snapshot()
			if want := wantFromObservations(t, g.seen.observations()); got != want {
				t.Fatalf("facts %#08x, the table gives %#08x", got, want)
			}
			for _, op := range []ShadowOperation{ShadowRewrite, ShadowFinishing} {
				i, _ := shadowFactsCellOf(op, shadowTestKind(pool))
				if got&(1<<i) == 0 || got&(1<<(12+i)) != 0 {
					t.Errorf("operation %d: facts %#08x", op, got)
				}
			}
			if got&shadowFactsDisqualified != 0 {
				t.Fatalf("not_usable before readiness disqualified: %#08x", got)
			}
		})
	}
}
