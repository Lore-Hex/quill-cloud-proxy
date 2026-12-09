package batch

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

func putObject(t *testing.T, store *fakeTimedStore, name string, data []byte) {
	t.Helper()
	if _, err := store.Put(context.Background(), name, data, PutCondition{}); err != nil {
		t.Fatal(err)
	}
}

// walkContext is the context of a walk in a test. It ends after ten seconds,
// so that a walk that never comes to an end fails its test and does not hold
// it up.
func walkContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestWalkGoesOnFromWhereItStopped(t *testing.T) {
	ctx := walkContext(t)
	store := newFakeTimedStore()
	var all []string
	for _, prefix := range []string{"p/", "q/"} {
		for _, name := range []string{"a", "b", "c", "d", "e"} {
			putObject(t, store, prefix+name, []byte("x"))
			all = append(all, prefix+name)
		}
	}
	putObject(t, store, "r/other", []byte("x"))
	walk := &heldWalk{store: store, prefixes: []string{"p/", "q/"}, page: 2}

	var visited []string
	stopAt := ""
	visit := func(_ context.Context, prefix string, object ObjectMeta) bool {
		if !strings.HasPrefix(object.Name, prefix) || object.Generation == 0 {
			t.Errorf("visited %q with generation %d under %q", object.Name, object.Generation, prefix)
		}
		if object.Name == stopAt {
			return false
		}
		visited = append(visited, object.Name)
		return true
	}

	// A run that is stopped at an object begins the next run with it.
	stopAt = "p/d"
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all[:3]) {
		t.Fatalf("visited %v, want %v", visited, all[:3])
	}
	stopAt = "q/b"
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all[:6]) {
		t.Fatalf("after the second run: %v, want %v", visited, all[:6])
	}
	// To the end of the last prefix, and no further: nothing is visited
	// twice in a run, and nothing outside the prefixes ever.
	stopAt = ""
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all) {
		t.Fatalf("after the third run: %v, want %v", visited, all)
	}
	// The run after the end begins at the beginning.
	visited = nil
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all) {
		t.Fatalf("the round after the end: %v, want %v", visited, all)
	}

	// A listing that fails ends the run. The next run goes on behind the
	// last name that was finished: nothing is visited twice and nothing is
	// left out.
	visited = nil
	listings := 0
	failing := &walkListFailingStore{fakeTimedStore: store, fail: func() bool { listings++; return listings == 3 }}
	walk = &heldWalk{store: failing, prefixes: []string{"p/", "q/"}, page: 2}
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all[:4]) {
		t.Fatalf("up to the failed listing: %v, want %v", visited, all[:4])
	}
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all) {
		t.Fatalf("after the failed listing: %v, want %v", visited, all)
	}

	// A context that has ended visits nothing and loses no place.
	visited = nil
	walk = &heldWalk{store: store, prefixes: []string{"p/", "q/"}, page: 2}
	stopAt = "p/c"
	walk.run(ctx, visit)
	ended, cancel := context.WithCancel(ctx)
	cancel()
	stopAt = ""
	walk.run(ended, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all[:2]) {
		t.Fatalf("a run with an ended context visited: %v", visited)
	}
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != fmt.Sprint(all) {
		t.Fatalf("after the ended run: %v, want %v", visited, all)
	}
}

// walkListFailingStore fails a listing when fail says so.
type walkListFailingStore struct {
	*fakeTimedStore
	fail func() bool
}

func (s *walkListFailingStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if s.fail() {
		return nil, false, errors.New("store: unavailable")
	}
	return s.fakeTimedStore.ListAfter(ctx, prefix, after, limit)
}

// slowLister lists as the store does, and each listing takes a fixed time.
type slowLister struct {
	*fakeTimedStore
	each time.Duration
}

func (s *slowLister) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	select {
	case <-time.After(s.each):
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	return s.fakeTimedStore.ListAfter(ctx, prefix, after, limit)
}

func TestWalkReachesEveryObjectWhenAllListingsDoNotFitIntoOneRun(t *testing.T) {
	// Twenty objects, two a listing, and every listing takes 35 seconds: six
	// listings fit into a run of four minutes, and the seventh ends with the
	// run. A run spends nothing on the names that are finished, so the
	// second run begins behind the twelfth object and reaches the end. A
	// walk that listed the prefix from its beginning in every run would
	// stand at the twelfth object for ever.
	synctest.Test(t, func(t *testing.T) {
		store := newFakeTimedStore()
		var all []string
		for i := range 20 {
			name := fmt.Sprintf("p/%02d", i)
			putObject(t, store, name, []byte("x"))
			all = append(all, name)
		}
		walk := &heldWalk{store: &slowLister{fakeTimedStore: store, each: 35 * time.Second}, prefixes: []string{"p/"}, page: 2}
		var visited []string
		visit := func(_ context.Context, _ string, object ObjectMeta) bool {
			visited = append(visited, object.Name)
			return true
		}
		run := func() {
			ctx, cancel := context.WithTimeout(context.Background(), heldSearchFor)
			defer cancel()
			walk.run(ctx, visit)
		}
		run()
		if fmt.Sprint(visited) != fmt.Sprint(all[:12]) {
			t.Fatalf("the first run visited %v, want the first twelve", visited)
		}
		run()
		if fmt.Sprint(visited) != fmt.Sprint(all) {
			t.Fatalf("after the second run: %v, want all twenty, each once", visited)
		}
		// The round is over: the next run begins at the beginning.
		visited = nil
		run()
		if fmt.Sprint(visited) != fmt.Sprint(all[:12]) {
			t.Errorf("the run after the end visited %v, want the first twelve again", visited)
		}
	})
}

// fixedLister answers every listing with the same names, whatever name it is
// asked to begin behind.
type fixedLister struct {
	names []string
	more  bool
}

func (s *fixedLister) ListAfter(context.Context, string, string, int) ([]ObjectMeta, bool, error) {
	out := make([]ObjectMeta, 0, len(s.names))
	for _, name := range s.names {
		out = append(out, ObjectMeta{Name: name, Generation: 1})
	}
	return out, s.more, nil
}

func TestWalkTakesNothingFromAListingThatDoesNotKeepToItsOrder(t *testing.T) {
	// A listing that gives a name again that is finished, or a name before
	// it, is not one the walk can go on from: it visits nothing more in that
	// run, visits nothing twice, and does not move.
	ctx := walkContext(t)
	var visited []string
	visit := func(_ context.Context, _ string, object ObjectMeta) bool {
		visited = append(visited, object.Name)
		return true
	}
	lister := &fixedLister{names: []string{"p/a", "p/b"}, more: true}
	walk := &heldWalk{store: lister, prefixes: []string{"p/"}, page: 2}
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != "[p/a p/b]" || walk.done != "p/b" {
		t.Fatalf("visited %v and stands behind %q", visited, walk.done)
	}
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != "[p/a p/b]" || walk.done != "p/b" || walk.prefix != 0 {
		t.Errorf("after a run on the same names again: visited %v, stands behind %q in prefix %d", visited, walk.done, walk.prefix)
	}
	// More is promised and nothing is given: the run ends where it stands.
	lister.names = nil
	walk.run(ctx, visit)
	if fmt.Sprint(visited) != "[p/a p/b]" || walk.done != "p/b" || walk.prefix != 0 {
		t.Errorf("after a listing that gives nothing and promises more: visited %v, stands behind %q in prefix %d", visited, walk.done, walk.prefix)
	}
}

// blockedLister never answers a listing before its context ends.
type blockedLister struct{ *fakeTimedStore }

func (s *blockedLister) ListAfter(ctx context.Context, _, _ string, _ int) ([]ObjectMeta, bool, error) {
	<-ctx.Done()
	return nil, false, ctx.Err()
}

func TestARunOfEitherTaskEndsAfterFourMinutes(t *testing.T) {
	// The four minutes are a limit that the run itself sets, whatever
	// context it is given: a listing that never answers is ended by it.
	synctest.Test(t, func(t *testing.T) {
		f := newSearchFixture()
		blocked := &blockedLister{fakeTimedStore: f.store}
		f.jobs.walk.store, f.markers.walk.store = blocked, blocked
		for name, run := range map[string]func(context.Context){"Looking for jobs": f.jobs.run, "Markers": f.markers.run} {
			began := time.Now()
			run(context.Background())
			if took := time.Since(began); took != heldSearchFor {
				t.Errorf("a run of %s with a listing that never answers took %v, want %v", name, took, heldSearchFor)
			}
		}
	})
}

func TestRememberedKeepsTheMostRecentlyMet(t *testing.T) {
	r := newHeldRemembered[string](3)
	r.put("a", 1, "A")
	r.put("b", 1, "B")
	r.put("c", 1, "C")
	if got, ok := r.get("a", 1); !ok || got != "A" {
		t.Fatalf("a: %q, %v", got, ok)
	}
	// a was met again just now, so b is the one met longest ago.
	r.put("d", 1, "D")
	if _, ok := r.get("b", 1); ok {
		t.Error("the object met longest ago was not forgotten")
	}
	for _, name := range []string{"a", "c", "d"} {
		if _, ok := r.get(name, 1); !ok {
			t.Errorf("%s was forgotten", name)
		}
	}
	// At another generation the object has changed: not found, and what is
	// put then replaces what was there.
	if _, ok := r.get("a", 2); ok {
		t.Error("an object was found at a generation it was not met at")
	}
	r.put("a", 2, "A2")
	if got, ok := r.get("a", 2); !ok || got != "A2" {
		t.Errorf("a at its new generation: %q, %v", got, ok)
	}
	if _, ok := r.get("a", 1); ok {
		t.Error("the old generation is still found")
	}
	// Meeting the same few objects for ever does not grow what is kept.
	for i := 0; i < 5000; i++ {
		r.put(fmt.Sprintf("n%d", i%3), 1, "x")
		r.get(fmt.Sprintf("n%d", i%3), 1)
	}
	if len(r.items) != 3 || len(r.queue) > 2*3+16 {
		t.Errorf("%d items and %d queue entries are kept for 3 objects", len(r.items), len(r.queue))
	}
}

// searchFixture is an instance that looks for jobs and takes up markers.
type searchFixture struct {
	*givingFixture
	jobs    *heldJobSearch
	markers *heldMarkerSearch
}

func newSearchFixture(held ...format3.EpochID) *searchFixture {
	f := &searchFixture{givingFixture: newGivingFixture()}
	for _, epoch := range held {
		f.keyring.setUsable(epoch, true)
	}
	f.jobs = newHeldJobSearch(f.store, f.keyring, f.judge, f.giving)
	f.markers = newHeldMarkerSearch(f.store, f.giving)
	return f
}

func (f *searchFixture) getsOf(name string) int {
	n := 0
	for _, got := range f.store.gets {
		if got == name {
			n++
		}
	}
	return n
}

func testEpoch(n byte) format3.EpochID {
	return format3.EpochID{0xa0, n, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
}

func managedID(n int) string { return fmt.Sprintf("batch_%032x", n) }
func poolID(n int) string    { return fmt.Sprintf("batch_pool_%032x", n) }

func TestLookingForJobsGivesUpTheJobsOfALostEpoch(t *testing.T) {
	ctx := context.Background()
	lost, heldElsewhere, unknown, heldHere := testEpoch(1), testEpoch(2), testEpoch(3), testEpoch(4)
	f := newSearchFixture(heldHere)
	f.lose(lost)
	f.store.plant(holderMarkName(heldElsewhere, judgeOtherWorker), time.Minute)

	record := func(id string, epoch format3.EpochID) []byte {
		return storedRecord(t, epoch, recordInside(id, heldTestOwner))
	}
	putObject(t, f.store, activeJobName(managedID(1)), record(managedID(1), lost))
	putObject(t, f.store, activeJobName(managedID(2)), record(managedID(2), heldElsewhere))
	putObject(t, f.store, activeJobName(managedID(3)), record(managedID(3), unknown))
	putObject(t, f.store, activeJobName(managedID(4)), record(managedID(4), heldHere))
	putObject(t, f.store, activeJobName(managedID(5)), []byte(recordInside(managedID(5), heldTestOwner))) // today's record
	newer := format3.Envelope{Schema: format3.RecordSchema + 1, Epoch: lost, Record: []byte(recordInside(managedID(6), heldTestOwner))}
	newerStored, err := newer.Encode()
	if err != nil {
		t.Fatal(err)
	}
	putObject(t, f.store, activeJobName(managedID(6)), newerStored)
	putObject(t, f.store, activePrefix+"not-a-record.txt", record(managedID(7), lost))
	putObject(t, f.store, activePrefix+"batch_XYZ.json", record("batch_XYZ", lost))
	putObject(t, f.store, activePrefix+poolID(8)+".json", record(poolID(8), lost)) // a Pool id under the managed prefix
	putObject(t, f.store, auctionActiveJobName(poolID(9)), record(poolID(9), lost))
	// A finished record and an artifact are not under the prefixes.
	putObject(t, f.store, terminalJobName(managedID(10)), record(managedID(10), lost))

	f.jobs.run(ctx)

	// The two jobs of the lost epoch are given up, each through its marker,
	// and what the name calls for is released.
	for _, id := range []string{managedID(1), poolID(9)} {
		look, err := lookForMarker(ctx, f.store, id)
		if err != nil || look.state != markerClosed || look.marker.Epoch != lost || look.marker.Owner != heldTestOwner {
			t.Errorf("%s: marker %+v, %v", id, look, err)
		}
	}
	if fmt.Sprint(f.releaser.native) != fmt.Sprint([]string{managedID(1)}) ||
		fmt.Sprint(f.releaser.pool) != fmt.Sprint([]string{"pool_" + strings.TrimPrefix(poolID(9), "batch_pool_") + "|" + heldTestOwner}) {
		t.Errorf("released: native %v, Pool %v", f.releaser.native, f.releaser.pool)
	}
	// Nothing else has a marker: an epoch held somewhere, an epoch without
	// marks, an epoch this instance holds, today's record, a schema this
	// image does not know, and names that are not a record's of the prefix.
	markers := 0
	for name := range f.store.objects {
		if strings.HasPrefix(name, lostPrefix) {
			markers++
		}
	}
	if markers != 2 {
		t.Errorf("%d markers were written, want 2", markers)
	}
	// The records are left where they are.
	for _, name := range []string{activeJobName(managedID(1)), auctionActiveJobName(poolID(9))} {
		if _, ok := f.store.object(name); !ok {
			t.Errorf("%s was removed", name)
		}
	}
	for _, name := range []string{activePrefix + "not-a-record.txt", activePrefix + "batch_XYZ.json", activePrefix + poolID(8) + ".json", terminalJobName(managedID(10))} {
		if f.getsOf(name) != 0 {
			t.Errorf("%s was read", name)
		}
	}

	// The next run reads no record again that it remembers at its
	// generation, and looks no more for the marker of a job it saw closed.
	readsBefore := len(f.store.gets)
	f.clocks.advance(heldSearchEvery)
	f.jobs.run(ctx)
	if got := f.store.gets[readsBefore:]; len(got) != 0 {
		t.Errorf("the second run read %v", got)
	}
	// A record that changed is read again.
	putObjectAt := func(name string, data []byte) {
		t.Helper()
		object, _ := f.store.object(name)
		if _, err := f.store.Put(ctx, name, data, PutCondition{Generation: object.generation}); err != nil {
			t.Fatal(err)
		}
	}
	putObjectAt(activeJobName(managedID(2)), record(managedID(2), heldElsewhere))
	f.clocks.advance(heldSearchEvery)
	f.jobs.run(ctx)
	if f.getsOf(activeJobName(managedID(2))) != 2 {
		t.Errorf("a changed record was read %d times in all, want 2", f.getsOf(activeJobName(managedID(2))))
	}
}

func TestLookingForJobsMakesSixteenNewJudgementsARunAndKeepsTheOrder(t *testing.T) {
	ctx := context.Background()
	f := newSearchFixture()
	// Twenty records, each naming an epoch nobody has a mark for: each costs
	// a new judgement, as an id planted in a forged record does. The last
	// record is a real job of a lost epoch.
	const forged = 20
	for i := 0; i < forged; i++ {
		id := managedID(i)
		putObject(t, f.store, activeJobName(id), storedRecord(t, testEpoch(byte(i)), recordInside(id, heldTestOwner)))
	}
	lost := testEpoch(200)
	f.lose(lost)
	last := managedID(forged)
	putObject(t, f.store, activeJobName(last), storedRecord(t, lost, recordInside(last, heldTestOwner)))

	judgements := func() int {
		n := 0
		for _, name := range f.store.puts {
			if name == clockMarkName(marksTestWorker) {
				n++
			}
		}
		return n
	}
	f.jobs.run(ctx)
	if judgements() != heldSearchJudgements {
		t.Fatalf("the first run made %d judgements, want %d", judgements(), heldSearchJudgements)
	}
	// It stopped at the seventeenth record and did not go past it: the job
	// behind the forged records keeps its turn, and is not reached yet.
	if f.jobs.walk.done != activeJobName(managedID(heldSearchJudgements-1)) {
		t.Errorf("the run stopped behind %q", f.jobs.walk.done)
	}
	if look, _ := lookForMarker(ctx, f.store, last); look.state != markerAbsent {
		t.Error("the job behind the forged records was reached in the first run")
	}
	// The next run goes on from that record. The judgements of the first run
	// are five minutes old and gone, but the run does not begin again at the
	// beginning: it makes the four that are left, then the lost epoch's two
	// (the task's and the one before the marker), and gives the job up.
	f.clocks.advance(heldSearchEvery)
	before := judgements()
	f.jobs.run(ctx)
	if got := judgements() - before; got != forged-heldSearchJudgements+2 {
		t.Errorf("the second run made %d judgements, want %d", got, forged-heldSearchJudgements+2)
	}
	if look, _ := lookForMarker(ctx, f.store, last); look.state != markerClosed {
		t.Errorf("the job behind the forged records after the second run: state %d", look.state)
	}
}

func TestTheJudgementBeforeAMarkerIsOneOfTheRunsSixteen(t *testing.T) {
	// Twenty active jobs of one lost epoch. The epoch's judgement is made
	// once and kept; the judgement that is made once more before each marker
	// is a new one each time. So a run gives up fifteen jobs (one judgement
	// for the epoch and fifteen before markers) and stops at the sixteenth,
	// which the next run begins with.
	ctx := context.Background()
	f := newSearchFixture()
	lost := testEpoch(7)
	f.lose(lost)
	const jobs = 20
	for i := range jobs {
		id := managedID(i)
		putObject(t, f.store, activeJobName(id), storedRecord(t, lost, recordInside(id, heldTestOwner)))
	}
	judgements := func() int {
		n := 0
		for _, name := range f.store.puts {
			if name == clockMarkName(marksTestWorker) {
				n++
			}
		}
		return n
	}
	givenUp := func() int {
		n := 0
		for i := range jobs {
			if look, _ := lookForMarker(ctx, f.store, managedID(i)); look.state == markerClosed {
				n++
			}
		}
		return n
	}

	f.jobs.run(ctx)
	if judgements() != heldSearchJudgements || givenUp() != heldSearchJudgements-1 {
		t.Fatalf("the first run made %d judgements and gave up %d jobs, want %d and %d",
			judgements(), givenUp(), heldSearchJudgements, heldSearchJudgements-1)
	}
	// It stopped at the sixteenth job, which is not finished and has no
	// marker.
	if f.jobs.walk.done != activeJobName(managedID(heldSearchJudgements-2)) {
		t.Errorf("the run stopped behind %q", f.jobs.walk.done)
	}
	if look, _ := lookForMarker(ctx, f.store, managedID(heldSearchJudgements-1)); look.state != markerAbsent {
		t.Errorf("the job the run stopped at has a marker in state %d", look.state)
	}

	// The next run goes on from it. The kept judgement is gone after five
	// minutes: one for the epoch, and one before each of the five markers
	// that are left.
	f.clocks.advance(heldSearchEvery)
	before := judgements()
	f.jobs.run(ctx)
	if got := judgements() - before; got != 1+jobs-(heldSearchJudgements-1) || givenUp() != jobs {
		t.Errorf("the second run made %d judgements and %d jobs are given up, want %d and %d",
			got, givenUp(), 1+jobs-(heldSearchJudgements-1), jobs)
	}
}

func TestOnlyAMarkerThatIsToBeWrittenCostsAJudgement(t *testing.T) {
	// Jobs of a lost epoch that need no judgement before a marker: one whose
	// marker another instance has written already, and one whose record is
	// not this job's (the id inside is another one), which gets no marker.
	// Forty of each cost the run nothing beyond the epoch's one judgement,
	// and the job behind them is reached and given up.
	ctx := context.Background()
	f := newSearchFixture()
	lost := testEpoch(7)
	f.lose(lost)
	const each = 40
	for i := range each {
		marked := managedID(i)
		putObject(t, f.store, activeJobName(marked), storedRecord(t, lost, recordInside(marked, heldTestOwner)))
		if _, _, err := writeMarker(ctx, f.store, format3.Marker{BatchID: marked, Epoch: lost, Owner: heldTestOwner,
			Phase: format3.PhaseMarked, At: f.clocks.clocks().Custody().Unix()}); err != nil {
			t.Fatal(err)
		}
		other := managedID(1000 + i)
		putObject(t, f.store, activeJobName(other), storedRecord(t, lost, recordInside(managedID(5000+i), heldTestOwner)))
	}
	last := managedID(9000)
	putObject(t, f.store, activeJobName(last), storedRecord(t, lost, recordInside(last, heldTestOwner)))

	f.jobs.run(ctx)
	judgements := 0
	for _, name := range f.store.puts {
		if name == clockMarkName(marksTestWorker) {
			judgements++
		}
	}
	// The epoch's, and the one before the last job's marker.
	if judgements != 2 {
		t.Errorf("%d judgements, want 2", judgements)
	}
	if look, _ := lookForMarker(ctx, f.store, last); look.state != markerClosed {
		t.Errorf("the job behind them: marker in state %d", look.state)
	}
	for i := range each {
		if look, _ := lookForMarker(ctx, f.store, managedID(i)); look.state != markerClosed {
			t.Errorf("a job whose marker was written already: state %d", look.state)
		}
		if look, _ := lookForMarker(ctx, f.store, managedID(1000+i)); look.state != markerAbsent {
			t.Errorf("a record that is not this job's got a marker in state %d", look.state)
		}
	}
}

func TestAJudgementThatSomebodyElseIsMakingCostsARunNothing(t *testing.T) {
	// A reader is having an epoch judged when the task reaches a record of
	// that epoch. The task waits for the reader's pass and has started
	// none: all of its sixteen are still there. And a run that has none
	// left still takes a pass that somebody else is making, and does not
	// stop at that record.
	for _, left := range []int{heldSearchJudgements, 0} {
		synctest.Test(t, func(t *testing.T) {
			ctx := context.Background()
			f := newSearchFixture()
			epoch := testEpoch(9)
			f.store.plant(holderMarkName(epoch, judgeOtherWorker), time.Minute)
			id := managedID(1)
			putObject(t, f.store, activeJobName(id), storedRecord(t, epoch, recordInside(id, heldTestOwner)))
			object, _ := f.store.object(activeJobName(id))

			gate := holdListings(f.judgeFixture, epoch)
			go func() { _, _ = f.judge.verdict(ctx, epoch) }()
			<-gate.started
			f.jobs.judgements = left
			visited := make(chan bool, 1)
			go func() {
				visited <- f.jobs.visit(ctx, activePrefix, ObjectMeta{Name: activeJobName(id), Generation: object.generation})
			}()
			// Wait returns when every goroutine stands still: the pass at its
			// listing, and the visit, which can only be waiting for it. The
			// visit has neither gone on nor stopped, and has begun no pass.
			synctest.Wait()
			if len(visited) != 0 || len(gate.started) != 0 {
				t.Fatalf("with %d judgements left, while a pass was at its listing: the visit was over (%d) or began a pass (%d)", left, len(visited), len(gate.started))
			}
			gate.let()
			if goesOn := <-visited; !goesOn || f.jobs.judgements != left {
				t.Errorf("with %d judgements left: the run goes on %v and has %d left, want true and %d", left, goesOn, f.jobs.judgements, left)
			}
		})
	}
}

func TestAKeptJudgementCostsARunNoneOfItsNewOnes(t *testing.T) {
	// Forty jobs of one epoch that nobody has a mark for, and behind them one
	// job of a lost epoch. The first of the forty costs a judgement; the
	// other thirty-nine are answered by the one that is kept. So the run has
	// judgements left for the job behind them and gives it up.
	ctx := context.Background()
	f := newSearchFixture()
	unknown, lost := testEpoch(1), testEpoch(2)
	const same = 40
	for i := 0; i < same; i++ {
		id := managedID(i)
		putObject(t, f.store, activeJobName(id), storedRecord(t, unknown, recordInside(id, heldTestOwner)))
	}
	f.lose(lost)
	last := managedID(same)
	putObject(t, f.store, activeJobName(last), storedRecord(t, lost, recordInside(last, heldTestOwner)))

	f.jobs.run(ctx)
	judgements := 0
	for _, name := range f.store.puts {
		if name == clockMarkName(marksTestWorker) {
			judgements++
		}
	}
	// One for the forty, one for the lost epoch, and one more before its
	// marker.
	if judgements != 3 {
		t.Errorf("%d judgements for two epochs, want 3", judgements)
	}
	if look, _ := lookForMarker(ctx, f.store, last); look.state != markerClosed {
		t.Errorf("the job behind forty jobs of one epoch: marker in state %d", look.state)
	}
}

func TestMarkersAreTakenUpUntilTheyAreClosed(t *testing.T) {
	ctx := context.Background()
	f := newSearchFixture()
	marker := func(id string, phase string) {
		t.Helper()
		m := format3.Marker{BatchID: id, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: phase, At: f.clocks.clocks().Custody().Unix()}
		if phase == format3.PhaseClosed {
			m.Released = format3.ReleasedAll
		}
		if _, _, err := writeMarker(ctx, f.store, m); err != nil {
			t.Fatal(err)
		}
	}
	marker(poolID(1), format3.PhaseMarked)
	marker(managedID(2), format3.PhaseMarked)
	marker(managedID(3), format3.PhaseClosed)
	putObject(t, f.store, lostMarkerName(managedID(4)), []byte(`{"v":1}`)) // does not read as a marker
	putObject(t, f.store, lostPrefix+"notes.txt", []byte("x"))             // not a marker's name

	// The Pool cancel fails this time.
	f.releaser.poolErr = errors.New("control plane: unavailable")
	f.markers.run(ctx)
	state := func(id string) heldMarkerState {
		t.Helper()
		look, err := lookForMarker(ctx, f.store, id)
		if err != nil {
			t.Fatal(err)
		}
		return look.state
	}
	if state(managedID(2)) != markerClosed || state(poolID(1)) != markerMarked || state(managedID(3)) != markerClosed || state(managedID(4)) != markerUnreadable {
		t.Errorf("after the first run: %d %d %d %d", state(managedID(2)), state(poolID(1)), state(managedID(3)), state(managedID(4)))
	}
	if fmt.Sprint(f.releaser.native) != fmt.Sprint([]string{managedID(2)}) || len(f.releaser.pool) != 1 {
		t.Errorf("released: native %v, Pool %v", f.releaser.native, f.releaser.pool)
	}
	if f.getsOf(lostPrefix+"notes.txt") != 0 {
		t.Error("an object that is not a marker by its name was read")
	}

	// The next run takes up what is still at marked and nothing else: the
	// markers it saw closed are remembered and not read again.
	f.releaser.poolErr = nil
	f.store.gets = nil
	f.markers.run(ctx)
	if state(poolID(1)) != markerClosed || len(f.releaser.pool) != 2 || len(f.releaser.native) != 1 {
		t.Errorf("after the second run: state %d, Pool %v, native %v", state(poolID(1)), f.releaser.pool, f.releaser.native)
	}
	f.store.gets = nil
	f.markers.run(ctx)
	for _, id := range []string{poolID(1), managedID(2), managedID(3)} {
		if f.getsOf(lostMarkerName(id)) != 0 {
			t.Errorf("a marker that was seen closed was read again: %s", id)
		}
	}
	if f.getsOf(lostMarkerName(managedID(4))) != 1 {
		t.Error("what does not read as a marker is looked at each run, and released nothing")
	}
	if len(f.releaser.pool) != 2 || len(f.releaser.native) != 1 {
		t.Error("a closed marker was released again")
	}
}
