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
	f.giving = newHeldGivingUp(f.store, f.judge, f.releaser, f.clocks.clocks().Custody, f.clocks.clocks().Running,
		func(format string, args ...any) { f.lines = append(f.lines, fmt.Sprintf(format, args...)) })
	return f
}

// linesOf returns the fixture's lines of one event.
func (f *givingFixture) linesOf(event string) []string {
	var lines []string
	for _, line := range f.lines {
		if strings.HasPrefix(line, event+" ") {
			lines = append(lines, line)
		}
	}
	return lines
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
	if _, _, err := writeMarker(ctx, f.store, theirs); err != nil {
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
	wantLine := fmt.Sprintf(`batch.key_lost level=error id=%q epoch=%s kind="managed" released="all" how="finished" unsettled="charged_answers_not_refunded"`,
		heldTestID, heldTestEpoch.String())
	if len(f.lines) != 1 || f.lines[0] != wantLine {
		t.Errorf("the lines: %q, want %q", f.lines, wantLine)
	}
	if strings.Contains(f.lines[0], heldTestOwner) {
		t.Error("the owner's key hash is in the line")
	}

	// A second instance does the same for the same job in the same second,
	// so its marker would say exactly what the first one's says. The create
	// is refused and it reads the first one's marker. It created nothing,
	// and logs nothing.
	look, err = f.giving.markFinished(ctx, heldTestID, heldTestEpoch, heldTestOwner)
	if err != nil || look.state != markerClosed || look.marker != want || len(f.lines) != 1 {
		t.Errorf("the same step once more in the same second: %+v, %v, lines %q", look, err, f.lines)
	}

	// A marker that was already there stays as it is: nothing is written
	// over, and this instance did not close anything, so it logs nothing.
	f = newGivingFixture()
	theirs := format3.Marker{BatchID: heldTestID, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: format3.PhaseMarked, At: 1700000000}
	first, _, err := writeMarker(ctx, f.store, theirs)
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

	// The write lands and its answer is lost. The next try finds a marker
	// and the step returns it: the job is given up. Whether that marker is
	// this instance's write or another's cannot be told from what it says,
	// so no line is written. The line is a help, not the record.
	f = newGivingFixture()
	answers := 0
	f.store.afterPut = func(string) error {
		answers++
		if answers == 1 {
			return lost
		}
		return nil
	}
	if look, err := f.giving.markFinished(ctx, heldTestID, heldTestEpoch, heldTestOwner); err != nil || look.state != markerClosed || len(f.lines) != 0 {
		t.Errorf("a write whose answer was lost: %+v, %v, lines %q", look, err, f.lines)
	}
}

func TestTakingUpAMarkerReleasesAndThenCloses(t *testing.T) {
	ctx := context.Background()
	const poolID = "batch_pool_ffeeddccbbaa99887766554433221100"
	marked := func(f *givingFixture, id string) heldMarkerLook {
		t.Helper()
		look, _, err := writeMarker(ctx, f.store, format3.Marker{BatchID: id, Epoch: heldTestEpoch, Owner: heldTestOwner,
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
	wantLine := fmt.Sprintf(`batch.key_lost level=error id=%q epoch=%s kind="pool" released="all" how="released" unsettled="charged_answers_not_refunded,charged_item_not_stored,pool_claimed_work_unpaid"`,
		poolID, heldTestEpoch.String())
	if len(f.lines) != 1 || f.lines[0] != wantLine {
		t.Errorf("the lines: %q, want %q", f.lines, wantLine)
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
	wantLine = fmt.Sprintf(`batch.key_lost level=error id=%q epoch=%s kind="managed" released="all" how="released" unsettled="charged_answers_not_refunded,charged_item_not_stored,native_authorizations_unsettled,native_job_may_run_on"`,
		heldTestID, heldTestEpoch.String())
	if len(f.lines) != 1 || f.lines[0] != wantLine {
		t.Errorf("the lines: %q, want %q", f.lines, wantLine)
	}
	// The same job when every lookup was answered and found nothing.
	f = newGivingFixture()
	look = marked(f, heldTestID)
	if closed, err = f.giving.takeUp(ctx, look); err != nil || closed.state != markerClosed || closed.marker.Released != format3.ReleasedAll {
		t.Fatalf("a managed job with nothing at the providers: %+v, %v", closed, err)
	}
	if len(f.lines) != 1 || !strings.Contains(f.lines[0], `how="nothing_found"`) {
		t.Errorf("the lines: %q", f.lines)
	}

	// A release that fails, or a lookup that gave no answer: the marker
	// stays at marked and is taken up again next time. The retry line says
	// so, with one of two fixed reasons and nothing of the error's text.
	broken := errors.New("control plane: unavailable for sk-secret")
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
		if got.state != markerMarked || got != look || len(f.store.puts) != writes || len(f.linesOf("batch.key_lost")) != 0 {
			t.Errorf("%s: %+v, %v, lines %q", label, got, err, f.lines)
		}
		if strings.Contains(label, "fails") != (err != nil) {
			t.Errorf("%s: error %v", label, err)
		}
		if state := stored(f, id).state; state != markerMarked {
			t.Errorf("%s: the stored marker is in state %d", label, state)
		}
		kind, reason := "managed", "release_incomplete"
		if id == poolID {
			kind = "pool"
		}
		if err != nil {
			reason = "release_failed"
		}
		wantRetry := fmt.Sprintf(`batch.key_lost_retry level=warn id=%q epoch=%s kind=%q reason=%q`, id, heldTestEpoch.String(), kind, reason)
		if len(f.lines) != 1 || f.lines[0] != wantRetry {
			t.Errorf("%s: the lines: %q, want %q", label, f.lines, wantRetry)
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
		theirs, _, err = closeMarker(ctx, f.store, look, format3.ReleasedPart, 1700000123)
		if err != nil {
			t.Fatal(err)
		}
	}
	closed, err = f.giving.takeUp(ctx, look)
	if err != nil || closed != theirs || len(f.lines) != 0 {
		t.Errorf("closed by another instance meanwhile: %+v, %v, lines %q", closed, err, f.lines)
	}
	// The same when the other instance closes it with exactly what this one
	// is about to write, in the same second: this instance's write is
	// refused all the same, it closed nothing, and it logs nothing.
	f = newGivingFixture()
	look = marked(f, poolID)
	f.releaser.during = func() {
		var err error
		theirs, _, err = closeMarker(ctx, f.store, look, format3.ReleasedAll, f.clocks.clocks().Custody().Unix())
		if err != nil {
			t.Fatal(err)
		}
	}
	closed, err = f.giving.takeUp(ctx, look)
	if err != nil || closed != theirs || len(f.lines) != 0 {
		t.Errorf("closed by another instance with the same values meanwhile: %+v, %v, lines %q", closed, err, f.lines)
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
		wantOld := fmt.Sprintf(`batch.key_lost level=error id=%q epoch=%s kind="pool" released="none" how="not_released_in_24h" unsettled="charged_answers_not_refunded,charged_item_not_stored,pool_claimed_work_unpaid,pool_order_not_cancelled"`,
			poolID, heldTestEpoch.String())
		if old && (got.state != markerClosed || got.marker.Released != format3.ReleasedNone || len(f.lines) != 1 || f.lines[0] != wantOld) {
			t.Errorf("a marker older than a day: %+v, lines %q, want %q", got, f.lines, wantOld)
		}
		if !old && (got.state != markerClosed || got.marker.Released != format3.ReleasedAll) {
			t.Errorf("a marker of exactly a day: %+v", got)
		}
	}

	// Two instances close a marker that is more than a day old, in the same
	// second and so with the same values. The second one's write is refused:
	// it closed nothing and logs nothing.
	f = newGivingFixture()
	look = marked(f, poolID)
	f.clocks.advance(heldReleaseFor + time.Minute)
	if got, err := f.giving.takeUp(ctx, look); err != nil || got.state != markerClosed || len(f.lines) != 1 {
		t.Fatalf("the first instance: %+v, %v, lines %q", got, err, f.lines)
	}
	if got, err := f.giving.takeUp(ctx, look); err != nil || got.state != markerClosed || got.marker.Released != format3.ReleasedNone || len(f.lines) != 1 {
		t.Errorf("the second instance, with the marker as it read it before: %+v, %v, lines %q", got, err, f.lines)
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

func TestARetryLineIsWrittenOnceAnHourForAJob(t *testing.T) {
	ctx := context.Background()
	const poolID = "batch_pool_ffeeddccbbaa99887766554433221100"
	f := newGivingFixture()
	f.releaser.poolErr = errors.New("control plane: unavailable")
	f.releaser.nativeComplete = false
	mark := func(id string) heldMarkerLook {
		t.Helper()
		look, _, err := writeMarker(ctx, f.store, format3.Marker{BatchID: id, Epoch: heldTestEpoch, Owner: heldTestOwner,
			Phase: format3.PhaseMarked, At: f.clocks.clocks().Custody().Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return look
	}
	pool, managed := mark(poolID), mark(heldTestID)
	retries := func() int { return len(f.linesOf("batch.key_lost_retry")) }

	// The first failure of a job gets its line; the next ones within the
	// hour do not. Another job has its own hour.
	for range 3 {
		_, _ = f.giving.takeUp(ctx, pool)
	}
	if retries() != 1 {
		t.Fatalf("%d retry lines after three failures of one job, want 1: %q", retries(), f.lines)
	}
	_, _ = f.giving.takeUp(ctx, managed)
	if retries() != 2 {
		t.Fatalf("%d retry lines after another job failed, want 2: %q", retries(), f.lines)
	}
	// The hour is counted on the clock that keeps running while the instance
	// is suspended; the other clock does not shorten it.
	f.clocks.advanceRunning(heldRetryLineEvery - time.Second)
	f.clocks.advanceCustody(2 * time.Hour)
	_, _ = f.giving.takeUp(ctx, pool)
	if retries() != 2 {
		t.Errorf("%d retry lines a second before the hour is over, want 2", retries())
	}
	f.clocks.advanceRunning(time.Second)
	_, _ = f.giving.takeUp(ctx, pool)
	if retries() != 3 {
		t.Errorf("%d retry lines after the hour, want 3", retries())
	}

	// No more jobs are remembered than the limit. When that many had a line
	// in the last hour, a further job gets none: the limit of one line per
	// job an hour is kept, not the line. When the hour of the others is
	// over, it gets its line.
	lines := &heldRetryLines{running: f.clocks.clocks().Running, last: map[string]time.Duration{}}
	for i := range heldSearchRemembered {
		if !lines.allow(managedID(i)) {
			t.Fatalf("job %d got no line", i)
		}
	}
	if lines.allow(poolID) || len(lines.last) != heldSearchRemembered {
		t.Errorf("a job beyond the limit got a line, or was remembered: %d remembered", len(lines.last))
	}
	if lines.allow(managedID(0)) {
		t.Error("a job that had its line got another within the hour")
	}
	f.clocks.advanceRunning(heldRetryLineEvery)
	if !lines.allow(poolID) || len(lines.last) != 1 {
		t.Errorf("after the hour: %d remembered, want the one job that just got its line", len(lines.last))
	}
}

func TestTheLineOfAJobGivenUpNamesWhatCanBeLeftToSettle(t *testing.T) {
	// Each way a marker comes to be closed, for each kind of job: the fixed
	// names of what that can leave for a person to settle (design, "Money").
	for _, tc := range []struct {
		kind, how, want string
	}{
		{format3.KindManaged, heldClosedFinished, "charged_answers_not_refunded"},
		{format3.KindPool, heldClosedFinished, "charged_answers_not_refunded"},
		{format3.KindManaged, heldClosedReleased, "charged_answers_not_refunded,charged_item_not_stored,native_authorizations_unsettled,native_job_may_run_on"},
		{format3.KindManaged, heldClosedNothingFound, "charged_answers_not_refunded,charged_item_not_stored,native_authorizations_unsettled,native_job_may_run_on"},
		{format3.KindManaged, heldClosedByAge, "charged_answers_not_refunded,charged_item_not_stored,native_authorizations_unsettled,native_job_not_cancelled"},
		{format3.KindPool, heldClosedReleased, "charged_answers_not_refunded,charged_item_not_stored,pool_claimed_work_unpaid"},
		{format3.KindPool, heldClosedByAge, "charged_answers_not_refunded,charged_item_not_stored,pool_claimed_work_unpaid,pool_order_not_cancelled"},
	} {
		if got := heldUnsettled(tc.kind, tc.how); got != tc.want {
			t.Errorf("%s job, %s: %q, want %q", tc.kind, tc.how, got, tc.want)
		}
	}
}
