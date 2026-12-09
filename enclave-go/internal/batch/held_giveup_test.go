package batch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// fakeReleaser records what was asked to be released and answers as a test
// says.
type fakeReleaser struct {
	pool   []string // "order id|owner hash"
	native []string // batch ids
	// poolErr is the answer of a Pool cancel; nativeReleased, nativeComplete
	// and nativeErr the answer of a native release.
	poolErr        error
	nativeReleased bool
	nativeComplete bool
	nativeErr      error
	// during, when set, runs inside every release.
	during func()
}

func (r *fakeReleaser) CancelPoolOrder(_ context.Context, orderID, ownerHash string) error {
	r.pool = append(r.pool, orderID+"|"+ownerHash)
	if r.during != nil {
		r.during()
	}
	return r.poolErr
}

func (r *fakeReleaser) ReleaseNative(_ context.Context, batchID string) (bool, bool, error) {
	r.native = append(r.native, batchID)
	if r.during != nil {
		r.during()
	}
	return r.nativeReleased, r.nativeComplete, r.nativeErr
}

// givingFixture is an instance that does not hold the test epoch and gives
// jobs up.
type givingFixture struct {
	*judgeFixture
	releaser *fakeReleaser
	giving   *heldGivingUp
	lines    []string
}

func newGivingFixture() *givingFixture {
	f := &givingFixture{judgeFixture: newJudgeFixture(), releaser: &fakeReleaser{nativeComplete: true}}
	f.giving = &heldGivingUp{
		store:    f.store,
		judge:    f.judge,
		releaser: f.releaser,
		custody:  f.clocks.clocks().Custody,
		logf:     func(format string, args ...any) { f.lines = append(f.lines, fmt.Sprintf(format, args...)) },
	}
	return f
}

// lose makes the store show the epoch as lost: marks exist and the newest is
// three hours old.
func (f *givingFixture) lose(epoch format3.EpochID) {
	f.store.plant(holderMarkName(epoch, judgeOtherWorker), 3*time.Hour)
}

// storedRecord is a format 3 record as an instance without the key meets
// it: an envelope whose MAC nobody here can check.
func storedRecord(t *testing.T, epoch format3.EpochID, inside string) []byte {
	t.Helper()
	envelope := format3.Envelope{Schema: format3.RecordSchema, Epoch: epoch, Record: []byte(inside)}
	envelope.Manifest[0], envelope.MAC[0] = 7, 9
	stored, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

func recordInside(id, owner string) string {
	return `{"id":"` + id + `","object":"batch","owner_lookup_hash":"` + owner + `","status":"in_progress"}`
}

func TestRecordFactsAreReadWithoutTheKey(t *testing.T) {
	facts := readRecordFacts(storedRecord(t, heldTestEpoch, recordInside(heldTestID, heldTestOwner)))
	want := heldRecordFacts{envelope: true, schema: format3.RecordSchema, epoch: heldTestEpoch, id: heldTestID, owner: heldTestOwner}
	if facts != want {
		t.Errorf("facts %+v, want %+v", facts, want)
	}
	// What is not an envelope gives nothing, whatever it says.
	for label, stored := range map[string][]byte{
		"today's record": []byte(recordInside(heldTestID, heldTestOwner)),
		"nothing":        nil,
		"an envelope with one field more": append(append([]byte(nil),
			storedRecord(t, heldTestEpoch, recordInside(heldTestID, heldTestOwner))[:1]...), []byte(`"x":1,`)...),
	} {
		if got := readRecordFacts(stored); got != (heldRecordFacts{}) {
			t.Errorf("%s: %+v", label, got)
		}
	}
	// An envelope whose record does not read keeps the envelope's facts and
	// has no id and no owner.
	unreadable := readRecordFacts(storedRecord(t, heldTestEpoch, `{"id":`))
	if !unreadable.envelope || unreadable.epoch != heldTestEpoch || unreadable.id != "" || unreadable.owner != "" {
		t.Errorf("a record that does not read: %+v", unreadable)
	}
}

func TestAnActiveJobIsMarkedAfterASecondJudgement(t *testing.T) {
	ctx := context.Background()
	facts := readRecordFacts(storedRecord(t, heldTestEpoch, recordInside(heldTestID, heldTestOwner)))

	// The epoch is lost: the marker is written, at marked, with the epoch
	// and the owner the record gives and the time of step 1's clock. Before
	// the marker's write comes a new judgement: its clock mark.
	f := newGivingFixture()
	f.lose(heldTestEpoch)
	if verdict, _ := f.judge.verdict(ctx, heldTestEpoch); verdict != heldLost {
		t.Fatalf("the fixture's epoch is judged %v", verdict)
	}
	writesBefore := len(f.store.puts)
	look, err := f.giving.markActive(ctx, heldTestID, facts)
	want := format3.Marker{BatchID: heldTestID, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: format3.PhaseMarked, At: f.clocks.clocks().Custody().Unix()}
	if err != nil || look.state != markerMarked || look.marker != want {
		t.Fatalf("marking: %+v, %v; want %+v", look, err, want)
	}
	wrote := f.store.puts[writesBefore:]
	if len(wrote) != 2 || wrote[0] != clockMarkName(marksTestWorker) || wrote[1] != lostMarkerName(heldTestID) {
		t.Errorf("writes of the step: %v, want a clock mark and then the marker", wrote)
	}
	if len(f.releaser.pool)+len(f.releaser.native) != 0 || len(f.lines) != 0 {
		t.Error("writing the marker released something or logged the job as closed")
	}

	// A holder came back after the first judgement: the second one does not
	// say lost, and no marker is written, although a judgement that says
	// lost is still kept.
	f = newGivingFixture()
	f.lose(heldTestEpoch)
	if verdict, _ := f.judge.verdict(ctx, heldTestEpoch); verdict != heldLost {
		t.Fatal("the fixture's epoch is not judged lost")
	}
	f.store.plant(holderMarkName(heldTestEpoch, judgeThirdWorker), time.Minute)
	look, err = f.giving.markActive(ctx, heldTestID, facts)
	if err != nil || look.state != markerAbsent {
		t.Errorf("a holder came back: %+v, %v", look, err)
	}
	if _, ok := f.store.object(lostMarkerName(heldTestID)); ok {
		t.Error("a marker was written for an epoch that is held again")
	}
	// The second judgement is the one kept now.
	if kept, ok := f.judge.keptVerdict(heldTestEpoch); !ok || kept != heldSomewhere {
		t.Errorf("the kept judgement is %v, %v", kept, ok)
	}

	// A second judgement that concludes nothing writes no marker either.
	f = newGivingFixture()
	f.lose(heldTestEpoch)
	f.store.beforeList = func(context.Context, string) error { return errors.New("store: unavailable") }
	if look, err := f.giving.markActive(ctx, heldTestID, facts); err != nil || look.state != markerAbsent {
		t.Errorf("a judgement that concludes nothing: %+v, %v", look, err)
	}
	if _, ok := f.store.object(lostMarkerName(heldTestID)); ok {
		t.Error("a marker was written after a judgement that concluded nothing")
	}

	// A record that is not a format 3 record of this job with an owner of
	// form leads to no marker and to no judgement.
	other := readRecordFacts(storedRecord(t, heldTestEpoch, recordInside(heldOtherID, heldTestOwner)))
	noOwner := readRecordFacts(storedRecord(t, heldTestEpoch, recordInside(heldTestID, "nobody")))
	newer := facts
	newer.schema = format3.RecordSchema + 1
	for label, tc := range map[string]struct {
		id    string
		facts heldRecordFacts
	}{
		"today's record":                    {heldTestID, heldRecordFacts{}},
		"a schema this image does not know": {heldTestID, newer},
		"an id that is not the name's":      {heldTestID, other},
		"an owner hash of no form":          {heldTestID, noOwner},
		"a name of no form":                 {"batch_XYZ", heldRecordFacts{envelope: true, schema: format3.RecordSchema, epoch: heldTestEpoch, id: "batch_XYZ", owner: heldTestOwner}},
	} {
		f := newGivingFixture()
		f.lose(heldTestEpoch)
		look, err := f.giving.markActive(ctx, tc.id, tc.facts)
		if err != nil || look.state != markerAbsent || len(f.store.puts) != 0 {
			t.Errorf("%s: %+v, %v, writes %v", label, look, err, f.store.puts)
		}
	}

	// A marker that is already there stays, and is what the step returns.
	f = newGivingFixture()
	f.lose(heldTestEpoch)
	theirs := format3.Marker{BatchID: heldTestID, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: format3.PhaseClosed, At: 1700000000, Released: format3.ReleasedPart}
	if _, err := writeMarker(ctx, f.store, theirs); err != nil {
		t.Fatal(err)
	}
	look, err = f.giving.markActive(ctx, heldTestID, facts)
	if err != nil || look.state != markerClosed || look.marker != theirs {
		t.Errorf("a marker that was there: %+v, %v", look, err)
	}
}

func TestAFinishedJobsMarkerIsWrittenClosed(t *testing.T) {
	ctx := context.Background()
	f := newGivingFixture()
	look, err := f.giving.markFinished(ctx, heldTestID, heldTestEpoch, heldTestOwner)
	want := format3.Marker{BatchID: heldTestID, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: format3.PhaseClosed,
		At: f.clocks.clocks().Custody().Unix(), Released: format3.ReleasedAll}
	if err != nil || look.state != markerClosed || look.marker != want {
		t.Fatalf("a finished job: %+v, %v", look, err)
	}
	if len(f.releaser.pool)+len(f.releaser.native) != 0 {
		t.Error("something was released for a finished job")
	}
	if len(f.lines) != 1 || !strings.Contains(f.lines[0], "batch.key_lost") || !strings.Contains(f.lines[0], heldTestID) ||
		!strings.Contains(f.lines[0], heldTestEpoch.String()) || strings.Contains(f.lines[0], heldTestOwner) {
		t.Errorf("the lines: %q", f.lines)
	}

	// A marker that was already there stays as it is: nothing is written
	// over, and this instance did not close anything, so it logs nothing.
	f = newGivingFixture()
	theirs := format3.Marker{BatchID: heldTestID, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: format3.PhaseMarked, At: 1700000000}
	first, err := writeMarker(ctx, f.store, theirs)
	if err != nil {
		t.Fatal(err)
	}
	look, err = f.giving.markFinished(ctx, heldTestID, heldTestEpoch, heldTestOwner)
	if err != nil || look.state != markerMarked || look.marker != theirs || look.generation != first.generation || len(f.lines) != 0 {
		t.Errorf("a marker that was there: %+v, %v, lines %q", look, err, f.lines)
	}

	// The write is not acknowledged and nothing shows a marker: an error,
	// and no line.
	f = newGivingFixture()
	lost := errors.New("store: no answer")
	f.store.beforePut = func(string) error { return lost }
	if look, err := f.giving.markFinished(ctx, heldTestID, heldTestEpoch, heldTestOwner); !errors.Is(err, lost) || look.givenUp() || len(f.lines) != 0 {
		t.Errorf("a marker that could not be written: %+v, %v, lines %q", look, err, f.lines)
	}
}

func TestTakingUpAMarkerReleasesAndThenCloses(t *testing.T) {
	ctx := context.Background()
	const poolID = "batch_pool_ffeeddccbbaa99887766554433221100"
	marked := func(f *givingFixture, id string) heldMarkerLook {
		t.Helper()
		look, err := writeMarker(ctx, f.store, format3.Marker{BatchID: id, Epoch: heldTestEpoch, Owner: heldTestOwner,
			Phase: format3.PhaseMarked, At: f.clocks.clocks().Custody().Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return look
	}
	stored := func(f *givingFixture, id string) heldMarkerLook {
		t.Helper()
		look, err := lookForMarker(ctx, f.store, id)
		if err != nil {
			t.Fatal(err)
		}
		return look
	}

	// A Pool job: the order whose id is in the batch id is cancelled, with
	// the marker's owner hash. Then the marker is closed at the generation
	// that was read, and the line is written.
	f := newGivingFixture()
	look := marked(f, poolID)
	f.clocks.advance(time.Hour)
	closed, err := f.giving.takeUp(ctx, look)
	if err != nil || closed.state != markerClosed || closed.marker.Released != format3.ReleasedAll ||
		closed.marker.At != f.clocks.clocks().Custody().Unix() || closed.marker.Owner != heldTestOwner {
		t.Fatalf("a Pool job: %+v, %v", closed, err)
	}
	if fmt.Sprint(f.releaser.pool) != fmt.Sprint([]string{"pool_ffeeddccbbaa99887766554433221100|" + heldTestOwner}) || len(f.releaser.native) != 0 {
		t.Errorf("released: Pool %v, native %v", f.releaser.pool, f.releaser.native)
	}
	if f.store.conditions[len(f.store.conditions)-1] != look.generation {
		t.Error("the marker was not closed at the generation read")
	}
	if got := stored(f, poolID); got.state != markerClosed || got.marker != closed.marker {
		t.Errorf("what is stored: %+v", got)
	}
	if len(f.lines) != 1 || !strings.Contains(f.lines[0], poolID) || !strings.Contains(f.lines[0], `kind="pool"`) {
		t.Errorf("the lines: %q", f.lines)
	}
	// Taken up again, a closed marker does nothing.
	again, err := f.giving.takeUp(ctx, closed)
	if err != nil || again != closed || len(f.releaser.pool) != 1 || len(f.lines) != 1 {
		t.Errorf("a closed marker taken up: %+v, %v", again, err)
	}

	// A managed job: the release at the providers of provider-native
	// batches, by the batch id alone.
	f = newGivingFixture()
	f.releaser.nativeReleased = true
	look = marked(f, heldTestID)
	closed, err = f.giving.takeUp(ctx, look)
	if err != nil || closed.state != markerClosed || closed.marker.Released != format3.ReleasedAll {
		t.Fatalf("a managed job: %+v, %v", closed, err)
	}
	if fmt.Sprint(f.releaser.native) != fmt.Sprint([]string{heldTestID}) || len(f.releaser.pool) != 0 {
		t.Errorf("released: Pool %v, native %v", f.releaser.pool, f.releaser.native)
	}

	// A release that fails, or a lookup that gave no answer: the marker
	// stays at marked and is taken up again next time. Nothing is logged.
	broken := errors.New("control plane: unavailable")
	for label, arrange := range map[string]func(*givingFixture) string{
		"a Pool cancel that fails":          func(f *givingFixture) string { f.releaser.poolErr = broken; return poolID },
		"a native release that fails":       func(f *givingFixture) string { f.releaser.nativeErr = broken; return heldTestID },
		"a native lookup without an answer": func(f *givingFixture) string { f.releaser.nativeComplete = false; return heldTestID },
		"a native release, part, incomplete": func(f *givingFixture) string {
			f.releaser.nativeReleased, f.releaser.nativeComplete = true, false
			return heldTestID
		},
	} {
		f := newGivingFixture()
		id := arrange(f)
		look := marked(f, id)
		writes := len(f.store.puts)
		got, err := f.giving.takeUp(ctx, look)
		if got.state != markerMarked || got != look || len(f.store.puts) != writes || len(f.lines) != 0 {
			t.Errorf("%s: %+v, %v, lines %q", label, got, err, f.lines)
		}
		if strings.Contains(label, "fails") != (err != nil) {
			t.Errorf("%s: error %v", label, err)
		}
		if state := stored(f, id).state; state != markerMarked {
			t.Errorf("%s: the stored marker is in state %d", label, state)
		}
	}

	// Another instance closes the marker while this one releases: the
	// generation read is gone, nothing is written over, what is there is
	// returned, and this instance logs nothing.
	f = newGivingFixture()
	look = marked(f, poolID)
	var theirs heldMarkerLook
	f.releaser.during = func() {
		var err error
		theirs, err = closeMarker(ctx, f.store, look, format3.ReleasedPart, 1700000123)
		if err != nil {
			t.Fatal(err)
		}
	}
	closed, err = f.giving.takeUp(ctx, look)
	if err != nil || closed != theirs || len(f.lines) != 0 {
		t.Errorf("closed by another instance meanwhile: %+v, %v, lines %q", closed, err, f.lines)
	}

	// A marker more than 24 hours old: closed without another try, saying
	// that nothing was released by this step.
	for _, age := range []time.Duration{heldReleaseFor, heldReleaseFor + time.Second} {
		f = newGivingFixture()
		look = marked(f, poolID)
		f.clocks.advance(age)
		got, err := f.giving.takeUp(ctx, look)
		old := age > heldReleaseFor
		if err != nil || len(f.releaser.pool) != map[bool]int{true: 0, false: 1}[old] {
			t.Fatalf("a marker of %v: %+v, %v, releases %v", age, got, err, f.releaser.pool)
		}
		if old && (got.state != markerClosed || got.marker.Released != format3.ReleasedNone || len(f.lines) != 1 || !strings.Contains(f.lines[0], "24 hours")) {
			t.Errorf("a marker older than a day: %+v, lines %q", got, f.lines)
		}
		if !old && (got.state != markerClosed || got.marker.Released != format3.ReleasedAll) {
			t.Errorf("a marker of exactly a day: %+v", got)
		}
	}

	// What is not a marker at marked is left alone.
	f = newGivingFixture()
	for _, state := range []heldMarkerLook{{state: markerAbsent}, {state: markerUnreadable, generation: 3}} {
		if got, err := f.giving.takeUp(ctx, state); err != nil || got != state {
			t.Errorf("state %d taken up: %+v, %v", state.state, got, err)
		}
	}
	if len(f.store.puts)+len(f.releaser.pool)+len(f.releaser.native) != 0 {
		t.Error("something was written or released for what is not a marker")
	}
}
