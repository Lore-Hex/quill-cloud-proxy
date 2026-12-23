package batch

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// duringGetStore runs a function inside every read of the store: during
// after the read was asked for and before the store looks, and after once
// the store has its answer and before the caller has it.
type duringGetStore struct {
	*fakeTimedStore
	during func(name string) error
	after  func(name string)
}

func (s *duringGetStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if s.during != nil {
		if err := s.during(name); err != nil {
			return StoredObject{}, err
		}
	}
	object, err := s.fakeTimedStore.Get(ctx, name)
	if s.after != nil {
		s.after(name)
	}
	return object, err
}

// looksFixture is an instance's looks for markers, over a store whose reads
// a test can slow down or fail.
type looksFixture struct {
	store  *duringGetStore
	clocks *fakeClocks
	looks  *heldLooks
}

func newLooksFixture() *looksFixture {
	f := &looksFixture{store: &duringGetStore{fakeTimedStore: newFakeTimedStore()}, clocks: newFakeClocks()}
	f.looks = newHeldLooks(f.store, f.clocks.clocks().Running)
	return f
}

// mark writes the job's marker as another instance would.
func (f *looksFixture) mark(t *testing.T, id, phase string) {
	t.Helper()
	marker := format3.Marker{BatchID: id, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: phase, At: 1800000100}
	if phase == format3.PhaseClosed {
		marker.Released = format3.ReleasedAll
	}
	data, err := marker.Encode()
	if err != nil {
		t.Fatal(err)
	}
	object, _ := f.store.object(lostMarkerName(id))
	if _, err := f.store.fakeTimedStore.Put(context.Background(), lostMarkerName(id), data, PutCondition{Generation: object.generation}); err != nil {
		t.Fatal(err)
	}
}

func (f *looksFixture) reads(id string) int {
	n := 0
	for _, name := range f.store.gets {
		if name == lostMarkerName(id) {
			n++
		}
	}
	return n
}

func TestTheNumbersOfTheLooks(t *testing.T) {
	if heldReadLookFor != 5*time.Minute || heldClearFor != 90*time.Second || heldLooksKept != 10000 || heldMarkersSeenKept != 100000 {
		t.Errorf("a read's look %v, clear for %v, %d looks kept, %d seen markers remembered", heldReadLookFor, heldClearFor, heldLooksKept, heldMarkersSeenKept)
	}
	// The two memories of an instance's looks are made with these sizes.
	looks := newLooksFixture().looks
	if looks.kept.limit != heldLooksKept || looks.seen.limit != heldMarkersSeenKept {
		t.Errorf("the looks kept have room for %d and the markers seen for %d", looks.kept.limit, looks.seen.limit)
	}
}

func TestAReadStartsOnALookAtMostFiveMinutesOld(t *testing.T) {
	ctx := context.Background()
	f := newLooksFixture()

	// The first read of a job looks. For five minutes the reads that follow
	// start on that look, and the store is not asked.
	look, err := f.looks.forRead(ctx, heldTestID)
	if err != nil || look.state != markerAbsent || f.reads(heldTestID) != 1 {
		t.Fatalf("the first read: %+v, %v, %d looks", look, err, f.reads(heldTestID))
	}
	// A marker is written just after that look. Reads still start for up to
	// five minutes.
	f.mark(t, heldTestID, format3.PhaseMarked)
	f.clocks.advanceRunning(heldReadLookFor)
	if look, err = f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerAbsent || f.reads(heldTestID) != 1 {
		t.Errorf("five minutes after the look: %+v, %v, %d looks", look, err, f.reads(heldTestID))
	}
	// Then the read looks again and sees the marker.
	f.clocks.advanceRunning(time.Second)
	if look, err = f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked || f.reads(heldTestID) != 2 {
		t.Fatalf("a second after five minutes: %+v, %v, %d looks", look, err, f.reads(heldTestID))
	}
	// From the first look that sees the marker, this instance refuses the
	// job's reads, whatever the look's age, and without asking again.
	f.clocks.advanceRunning(100 * heldReadLookFor)
	if look, err = f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked || look.marker.Owner != heldTestOwner || f.reads(heldTestID) != 2 {
		t.Errorf("long after the marker was seen: %+v, %v, %d looks", look, err, f.reads(heldTestID))
	}

	// The five minutes are on the clock that keeps running while the
	// instance is suspended: the other clock does not lengthen them.
	g := newLooksFixture()
	if _, err := g.looks.forRead(ctx, heldTestID); err != nil {
		t.Fatal(err)
	}
	g.clocks.mu.Lock()
	g.clocks.custody = g.clocks.custody.Add(-24 * time.Hour)
	g.clocks.mu.Unlock()
	g.clocks.advanceRunning(heldReadLookFor + time.Second)
	if _, err := g.looks.forRead(ctx, heldTestID); err != nil || g.reads(heldTestID) != 2 {
		t.Errorf("after five minutes with the other clock set back: %v, %d looks", err, g.reads(heldTestID))
	}
}

func TestAReadsLookIsAsOldAsItsBeginning(t *testing.T) {
	// A look that took four minutes to be answered is four minutes old when
	// it arrives: a read starts on it for one more minute, not five.
	ctx := context.Background()
	f := newLooksFixture()
	f.store.during = func(string) error { f.clocks.advanceRunning(4 * time.Minute); return nil }
	if _, err := f.looks.forRead(ctx, heldTestID); err != nil {
		t.Fatal(err)
	}
	f.store.during = nil
	f.clocks.advanceRunning(time.Minute)
	if _, err := f.looks.forRead(ctx, heldTestID); err != nil || f.reads(heldTestID) != 1 {
		t.Errorf("five minutes after the look began: %v, %d looks", err, f.reads(heldTestID))
	}
	f.clocks.advanceRunning(time.Second)
	if _, err := f.looks.forRead(ctx, heldTestID); err != nil || f.reads(heldTestID) != 2 {
		t.Errorf("a second later: %v, %d looks, want a new one", err, f.reads(heldTestID))
	}
	// The new look is the one that is kept from then on: reads start on it
	// for its own five minutes.
	f.clocks.advanceRunning(heldReadLookFor)
	if _, err := f.looks.forRead(ctx, heldTestID); err != nil || f.reads(heldTestID) != 2 {
		t.Errorf("five minutes after the second look: %v, %d looks, want still two", err, f.reads(heldTestID))
	}
}

func TestAReadsLookWhenTheStoreFailsOrHoldsSomethingElse(t *testing.T) {
	ctx := context.Background()

	// The store fails: there is no look, nothing is kept, and the next read
	// asks again.
	f := newLooksFixture()
	down := errors.New("store: unavailable")
	f.store.during = func(string) error { return down }
	if look, err := f.looks.forRead(ctx, heldTestID); !errors.Is(err, down) || look.givenUp() {
		t.Errorf("a failed look: %+v, %v", look, err)
	}
	f.store.during = nil
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerAbsent || f.reads(heldTestID) != 1 {
		t.Errorf("the read after a failed look: %+v, %v, %d looks answered", look, err, f.reads(heldTestID))
	}

	// What is at the name and does not read as the job's marker is what the
	// look says; it is kept like a look that found nothing, five minutes.
	g := newLooksFixture()
	putObject(t, g.store.fakeTimedStore, lostMarkerName(heldTestID), []byte(`{"v":1}`))
	if look, err := g.looks.forRead(ctx, heldTestID); err != nil || look.state != markerUnreadable {
		t.Fatalf("something else at the marker's name: %+v, %v", look, err)
	}
	g.clocks.advanceRunning(heldReadLookFor)
	if look, err := g.looks.forRead(ctx, heldTestID); err != nil || look.state != markerUnreadable || g.reads(heldTestID) != 1 {
		t.Errorf("five minutes later: %+v, %v, %d looks", look, err, g.reads(heldTestID))
	}
	g.clocks.advanceRunning(time.Second)
	if _, err := g.looks.forRead(ctx, heldTestID); err != nil || g.reads(heldTestID) != 2 {
		t.Errorf("after five minutes: %v, %d looks, want a new one", err, g.reads(heldTestID))
	}
}

func TestAMarkerThatWasSeenStaysSeen(t *testing.T) {
	// The instance saw the job's marker. Then the marker is gone from the
	// store: the job is given up for good all the same, and neither a read
	// nor a worker's look takes it back.
	ctx := context.Background()
	f := newLooksFixture()
	f.mark(t, heldTestID, format3.PhaseClosed)
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerClosed {
		t.Fatalf("the look that sees the marker: %+v, %v", look, err)
	}
	object, _ := f.store.object(lostMarkerName(heldTestID))
	if err := f.store.Delete(ctx, lostMarkerName(heldTestID), object.generation); err != nil {
		t.Fatal(err)
	}
	working := f.looks.clearance(heldTestID)
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Errorf("a worker's look after the marker was seen and then removed: %v", err)
	}
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerClosed {
		t.Errorf("a read after the marker was removed: %+v, %v", look, err)
	}

	// A marker seen at marked and then closed is seen closed: the later look
	// is the one kept.
	g := newLooksFixture()
	g.mark(t, markerPoolID, format3.PhaseMarked)
	if counts, err := g.looks.look(ctx, markerPoolID); err != nil || counts.look.state != markerMarked {
		t.Fatalf("the look that sees the marker at marked: %+v, %v", counts, err)
	}
	g.mark(t, markerPoolID, format3.PhaseClosed)
	if counts, err := g.looks.look(ctx, markerPoolID); err != nil || counts.look.state != markerClosed {
		t.Fatalf("the look that sees it closed: %+v, %v", counts, err)
	}
	if look, err := g.looks.forRead(ctx, markerPoolID); err != nil || look.state != markerClosed {
		t.Errorf("a read after both looks: %+v, %v", look, err)
	}
}

func TestLooksAreKeptForTenThousandJobs(t *testing.T) {
	ctx := context.Background()
	f := newLooksFixture()
	for i := range heldLooksKept + 1 {
		if _, err := f.looks.forRead(ctx, managedID(i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.looks.kept.items) != heldLooksKept {
		t.Fatalf("%d looks are kept, want %d", len(f.looks.kept.items), heldLooksKept)
	}
	// The job looked for longest ago was forgotten and is looked for again;
	// the newest is kept.
	if _, err := f.looks.forRead(ctx, managedID(heldLooksKept)); err != nil || f.reads(managedID(heldLooksKept)) != 1 {
		t.Errorf("the newest job was looked for %d times", f.reads(managedID(heldLooksKept)))
	}
	if _, err := f.looks.forRead(ctx, managedID(0)); err != nil || f.reads(managedID(0)) != 2 {
		t.Errorf("the job looked for longest ago was looked for %d times, want again", f.reads(managedID(0)))
	}
}

func TestAJobIsClearForNinetySecondsFromALookThatFoundNoMarker(t *testing.T) {
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(heldTestID)

	// Before its first look a job is not clear.
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Fatalf("before any look: %v", err)
	}
	// A look that finds no marker: clear for 90 seconds, and not a moment
	// longer. Asking costs the store nothing.
	if err := working.look(ctx); err != nil {
		t.Fatalf("the first look: %v", err)
	}
	f.clocks.advanceRunning(heldClearFor - time.Nanosecond)
	if err := working.maySend(); err != nil {
		t.Errorf("just under 90 seconds after the look: %v", err)
	}
	f.clocks.advanceRunning(time.Nanosecond)
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("90 seconds after the look: %v", err)
	}
	if f.reads(heldTestID) != 1 {
		t.Errorf("the store was read %d times, want once", f.reads(heldTestID))
	}
	// Each look that finds nothing gives 90 seconds from its own beginning,
	// as a worker's looks with every renewal of its lease do.
	for range 5 {
		if err := working.look(ctx); err != nil {
			t.Fatalf("a renewal's look: %v", err)
		}
		f.clocks.advanceRunning(40 * time.Second)
		if err := working.maySend(); err != nil {
			t.Fatalf("40 seconds after a renewal's look: %v", err)
		}
	}
	// The 90 seconds are on the clock that keeps running while the instance
	// is suspended; the other one decides nothing.
	f.clocks.mu.Lock()
	f.clocks.custody = f.clocks.custody.Add(-time.Hour)
	f.clocks.mu.Unlock()
	f.clocks.advanceRunning(50 * time.Second)
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("90 seconds after the last look, with the other clock set back: %v", err)
	}
}

func TestClearanceIsCountedFromTheBeginningOfALook(t *testing.T) {
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(heldTestID)

	// The look takes a minute to be answered: half a minute is left.
	f.store.during = func(string) error { f.clocks.advanceRunning(time.Minute); return nil }
	if err := working.look(ctx); err != nil {
		t.Fatalf("a look that took a minute: %v", err)
	}
	f.store.during = nil
	f.clocks.advanceRunning(30*time.Second - time.Nanosecond)
	if err := working.maySend(); err != nil {
		t.Errorf("just under 90 seconds after the look began: %v", err)
	}
	f.clocks.advanceRunning(time.Nanosecond)
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("90 seconds after the look began: %v", err)
	}

	// A look that takes longer than 90 seconds gives nothing: the job is not
	// clear when it arrives, and the look says so.
	f.store.during = func(string) error { f.clocks.advanceRunning(heldClearFor); return nil }
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Errorf("a look that took 90 seconds: %v", err)
	}

	// While a new look is on its way and the earlier one has run out, the
	// job is not clear: nothing waits for the look, and nothing is sent.
	f.store.during = nil
	if err := working.look(ctx); err != nil {
		t.Fatal(err)
	}
	f.clocks.advanceRunning(heldClearFor)
	asked := make(chan error, 1)
	f.store.during = func(string) error {
		asked <- working.maySend()
		return nil
	}
	if err := working.look(ctx); err != nil {
		t.Fatalf("the look that was on its way: %v", err)
	}
	if during := <-asked; !errors.Is(during, errHeldNotClear) {
		t.Errorf("while the new look was on its way: %v", during)
	}
}

func TestALookThatFailsChangesNothing(t *testing.T) {
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(heldTestID)
	if err := working.look(ctx); err != nil {
		t.Fatal(err)
	}
	// The renewal's look fails 40 seconds later: the job stays clear for
	// what is left of the 90 seconds of the earlier look, and no longer.
	f.clocks.advanceRunning(40 * time.Second)
	down := errors.New("store: unavailable")
	f.store.during = func(string) error { return down }
	if err := working.look(ctx); !errors.Is(err, down) {
		t.Fatalf("a failed look: %v", err)
	}
	if err := working.maySend(); err != nil {
		t.Errorf("after a failed look, 40 seconds after a good one: %v", err)
	}
	f.clocks.advanceRunning(50 * time.Second)
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("90 seconds after the last good look: %v", err)
	}
}

func TestAJobWhoseMarkerWasSeenIsNeverClearAgain(t *testing.T) {
	ctx := context.Background()
	for _, phase := range []string{format3.PhaseMarked, format3.PhaseClosed} {
		f := newLooksFixture()
		working := f.looks.clearance(heldTestID)
		if err := working.look(ctx); err != nil {
			t.Fatal(err)
		}
		// The marker is written while the job is being worked on. The job
		// stays clear until the next look, at most 90 seconds after the
		// last one began; the look that sees the marker ends it at once.
		f.mark(t, heldTestID, phase)
		f.clocks.advanceRunning(40 * time.Second)
		if err := working.maySend(); err != nil {
			t.Errorf("%s: before the next look: %v", phase, err)
		}
		if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
			t.Errorf("%s: the look that sees the marker: %v", phase, err)
		}
		if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
			t.Errorf("%s: after the marker was seen: %v", phase, err)
		}
		// Nothing makes it clear again: not a later look after the marker
		// was removed, and not a new claim of the job on this instance.
		object, _ := f.store.object(lostMarkerName(heldTestID))
		if err := f.store.Delete(ctx, lostMarkerName(heldTestID), object.generation); err != nil {
			t.Fatal(err)
		}
		if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
			t.Errorf("%s: a look after the marker was removed: %v", phase, err)
		}
		if err := f.looks.clearance(heldTestID).look(ctx); !errors.Is(err, errHeldNotClear) {
			t.Errorf("%s: a new claim after the marker was seen: %v", phase, err)
		}
		// A read on this instance is refused from the worker's look on,
		// without a look of its own.
		reads := f.reads(heldTestID)
		if look, err := f.looks.forRead(ctx, heldTestID); err != nil || !look.givenUp() || f.reads(heldTestID) != reads {
			t.Errorf("%s: a read after the worker saw the marker: %+v, %v", phase, look, err)
		}
	}
}

func TestSomethingElseAtTheMarkersNameIsNotClearWhileItIsThere(t *testing.T) {
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(heldTestID)
	if err := working.look(ctx); err != nil {
		t.Fatal(err)
	}
	putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte("x"))
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Fatalf("a look that finds something that is not the job's marker: %v", err)
	}
	// The earlier look's 90 seconds do not hold any longer.
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("after that look: %v", err)
	}
	// It is not the job's marker, so the job is not given up: when it is
	// gone a look makes the job clear again.
	object, _ := f.store.object(lostMarkerName(heldTestID))
	if err := f.store.Delete(ctx, lostMarkerName(heldTestID), object.generation); err != nil {
		t.Fatal(err)
	}
	if err := working.look(ctx); err != nil {
		t.Errorf("a look after it was removed: %v", err)
	}
}

func TestJobsAreClearEachOnItsOwn(t *testing.T) {
	ctx := context.Background()
	f := newLooksFixture()
	first, second := f.looks.clearance(managedID(1)), f.looks.clearance(managedID(2))
	f.mark(t, managedID(2), format3.PhaseMarked)
	errs := fmt.Sprint(first.look(ctx), second.look(ctx), first.maySend(), second.maySend())
	if want := fmt.Sprint(nil, errHeldNotClear, nil, errHeldNotClear); errs != want {
		t.Errorf("two jobs, one with a marker: %s, want %s", errs, want)
	}
}

func TestTheJobItselfRemembersThatItsMarkerWasSeen(t *testing.T) {
	// A worker's look saw the job's marker. Since then this instance saw
	// more markers of other jobs than it remembers (its memory of seen
	// markers holds one job here), looked for more other jobs than it keeps
	// looks of, and the marker is gone from the store. So the instance knows
	// nothing of the job's marker any more. The job is not clear all the
	// same: the job's own state says that its marker was seen.
	ctx := context.Background()
	f := newLooksFixture()
	f.looks.seen = newHeldRemembered[heldMarkerLook](1)
	working := f.looks.clearance(markerPoolID)
	f.mark(t, markerPoolID, format3.PhaseMarked)
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Fatalf("the look that sees the marker: %v", err)
	}
	f.mark(t, heldTestID, format3.PhaseMarked)
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked {
		t.Fatalf("the look that sees another job's marker: %+v, %v", look, err)
	}
	if f.looks.markerSeen(markerPoolID) {
		t.Fatal("the instance still remembers the job's marker")
	}
	for i := range heldLooksKept {
		if _, err := f.looks.forRead(ctx, managedID(i)); err != nil {
			t.Fatal(err)
		}
	}
	object, _ := f.store.object(lostMarkerName(markerPoolID))
	if err := f.store.Delete(ctx, lostMarkerName(markerPoolID), object.generation); err != nil {
		t.Fatal(err)
	}
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Errorf("a look after the marker was seen, forgotten by the kept looks and removed: %v", err)
	}
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("after that look: %v", err)
	}
}

func TestALookThatBeganEarlierTakesNothingFromOneThatBeganLater(t *testing.T) {
	// Two looks for one job are on their way at once, as a claim's and a
	// renewal's can be. The one that began first is answered last. What
	// counts is the later beginning: for the job's clearance and for the age
	// of the look that reads start on.
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(heldTestID)
	inner := false
	f.store.during = func(string) error {
		if inner {
			return nil
		}
		inner = true
		// Half a minute after the first look began, a second one begins and
		// is answered at once.
		f.clocks.advanceRunning(30 * time.Second)
		if err := working.look(ctx); err != nil {
			t.Errorf("the look that began later: %v", err)
		}
		return nil
	}
	if err := working.look(ctx); err != nil {
		t.Fatalf("the look that began first: %v", err)
	}
	f.store.during = nil
	// 90 seconds from the later beginning, which is two minutes after the
	// earlier one.
	f.clocks.advanceRunning(heldClearFor - time.Nanosecond)
	if err := working.maySend(); err != nil {
		t.Errorf("just under 90 seconds after the later look began: %v", err)
	}
	f.clocks.advanceRunning(time.Nanosecond)
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("90 seconds after the later look began: %v", err)
	}
	// The same for reads: five minutes from the later beginning.
	reads := f.reads(heldTestID)
	f.clocks.advanceRunning(heldReadLookFor - heldClearFor)
	if _, err := f.looks.forRead(ctx, heldTestID); err != nil || f.reads(heldTestID) != reads {
		t.Errorf("five minutes after the later look began a read looked again: %v, %d looks more", err, f.reads(heldTestID)-reads)
	}
	f.clocks.advanceRunning(time.Second)
	if _, err := f.looks.forRead(ctx, heldTestID); err != nil || f.reads(heldTestID) != reads+1 {
		t.Errorf("a second after that: %v, %d looks more, want one", err, f.reads(heldTestID)-reads)
	}
}

func TestAKeptLookIsJudgedByTheTimeItIsRead(t *testing.T) {
	// A read that has to wait before it can look at what is kept is answered
	// by the clock at the moment it looks, not at the moment it asked: here
	// the kept look runs out while the read waits.
	ctx := context.Background()
	f := newLooksFixture()
	if _, err := f.looks.forRead(ctx, heldTestID); err != nil {
		t.Fatal(err)
	}
	// read is closed the first time the asking goroutine reads the clock. A
	// caller that read it before waiting lets the test know at once; one
	// that reads it with the lock held cannot before the lock is free, and
	// the test goes on after a short wait.
	read := make(chan struct{})
	var once sync.Once
	running := f.looks.running
	asking := make(chan struct{})
	f.looks.running = func() time.Duration {
		select {
		case <-asking:
			once.Do(func() { close(read) })
		default:
		}
		return running()
	}

	f.looks.mu.Lock()
	done := make(chan error, 1)
	close(asking)
	go func() {
		_, err := f.looks.forRead(ctx, heldTestID)
		done <- err
	}()
	select {
	case <-read:
	case <-time.After(200 * time.Millisecond):
	}
	f.clocks.advanceRunning(heldReadLookFor + time.Second)
	f.looks.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if f.reads(heldTestID) != 2 {
		t.Errorf("a read that waited past the kept look's end started on it: %d looks, want a new one", f.reads(heldTestID))
	}
}

// remove takes whatever is at the job's marker name out of the store.
func (f *looksFixture) remove(t *testing.T, id string) {
	t.Helper()
	object, _ := f.store.object(lostMarkerName(id))
	if err := f.store.Delete(context.Background(), lostMarkerName(id), object.generation); err != nil {
		t.Fatal(err)
	}
}

func TestAReadsLookThatWasLongInComingIsNoLook(t *testing.T) {
	// A look is as old as its beginning also for the read that made it. One
	// that took five minutes to be answered is used; one that took a second
	// longer is no look, and the read does not start, although the store
	// reported nothing wrong.
	ctx := context.Background()
	f := newLooksFixture()
	f.store.during = func(string) error { f.clocks.advanceRunning(heldReadLookFor); return nil }
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerAbsent {
		t.Fatalf("a look that took exactly five minutes: %+v, %v", look, err)
	}

	g := newLooksFixture()
	g.store.during = func(string) error { g.clocks.advanceRunning(heldReadLookFor + time.Second); return nil }
	if _, err := g.looks.forRead(ctx, heldTestID); !errors.Is(err, errHeldLookTooOld) {
		t.Fatalf("a look that took five minutes and a second: %v, want errHeldLookTooOld", err)
	}
	// The next read looks again.
	g.store.during = nil
	if look, err := g.looks.forRead(ctx, heldTestID); err != nil || look.state != markerAbsent || g.reads(heldTestID) != 2 {
		t.Errorf("the read after it: %+v, %v, %d looks", look, err, g.reads(heldTestID))
	}

	// A look that saw the job's marker is what it is at any age.
	h := newLooksFixture()
	h.mark(t, heldTestID, format3.PhaseMarked)
	h.store.during = func(string) error { h.clocks.advanceRunning(10 * heldReadLookFor); return nil }
	if look, err := h.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked {
		t.Errorf("a look that saw the marker and took long: %+v, %v", look, err)
	}
}

func TestAMarkerSeenByAnyLookOfTheInstanceEndsAJobsClearance(t *testing.T) {
	ctx := context.Background()
	// Two workers of this instance on one job. The first is clear. The
	// marker is written, and the second one's look sees it: the first is not
	// clear from that moment, inside its own 90 seconds and without a look
	// of its own.
	f := newLooksFixture()
	first, second := f.looks.clearance(heldTestID), f.looks.clearance(heldTestID)
	if err := first.look(ctx); err != nil {
		t.Fatal(err)
	}
	f.mark(t, heldTestID, format3.PhaseMarked)
	if err := first.maySend(); err != nil {
		t.Fatalf("before any look of the instance saw the marker: %v", err)
	}
	if err := second.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Fatalf("the look that sees the marker: %v", err)
	}
	if err := first.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("a job that was clear, after another look of the instance saw its marker: %v", err)
	}
	// It stays so when the marker is gone and the first one looks again.
	f.remove(t, heldTestID)
	if err := first.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Errorf("its own look after the marker was removed: %v", err)
	}

	// The same when it is a read that sees the marker. Looks for other jobs
	// push the job's own look out first, so that the read looks again.
	g := newLooksFixture()
	working := g.looks.clearance(markerPoolID)
	if err := working.look(ctx); err != nil {
		t.Fatal(err)
	}
	g.mark(t, markerPoolID, format3.PhaseClosed)
	for i := range heldLooksKept {
		if _, err := g.looks.forRead(ctx, managedID(i)); err != nil {
			t.Fatal(err)
		}
	}
	if look, err := g.looks.forRead(ctx, markerPoolID); err != nil || look.state != markerClosed {
		t.Fatalf("the read that sees the marker: %+v, %v", look, err)
	}
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("a job that was clear, after a read of the instance saw its marker: %v", err)
	}
}

func TestAMarkerThatWasSeenIsNotPushedOutByLooksForOtherJobs(t *testing.T) {
	ctx := context.Background()
	// The marker is seen, the instance looks for more other jobs than it
	// keeps looks of, and the marker is removed from the store. The job's
	// reads are refused all the same, without asking the store.
	f := newLooksFixture()
	f.mark(t, heldTestID, format3.PhaseMarked)
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked {
		t.Fatalf("the look that sees the marker: %+v, %v", look, err)
	}
	for i := range heldLooksKept + 1 {
		if _, err := f.looks.forRead(ctx, managedID(i)); err != nil {
			t.Fatal(err)
		}
	}
	f.remove(t, heldTestID)
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked || f.reads(heldTestID) != 1 {
		t.Errorf("a read after 10,001 other looks and the marker's removal: %+v, %v, %d looks", look, err, f.reads(heldTestID))
	}

	// A look whose answer, nothing, the store has given is still on its way
	// back when the marker is written, another look sees it and the
	// instance looks for 10,001 other jobs. Then the answer arrives. It does
	// not count: the read that made that look is given the marker.
	g := newLooksFixture()
	inner := false
	g.store.after = func(name string) {
		if inner || name != lostMarkerName(heldTestID) {
			return
		}
		inner = true
		g.mark(t, heldTestID, format3.PhaseMarked)
		if look, err := g.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked {
			t.Errorf("the look that sees the marker: %+v, %v", look, err)
		}
		for i := range heldLooksKept + 1 {
			if _, err := g.looks.forRead(ctx, managedID(i)); err != nil {
				t.Error(err)
			}
		}
	}
	if look, err := g.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked {
		t.Errorf("the look that was answered nothing before the marker and came back after it was seen: %+v, %v", look, err)
	}
	g.store.after = nil
	if look, err := g.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked {
		t.Errorf("the read after that: %+v, %v", look, err)
	}

	// A marker seen closed is not seen marked again by an answer that was on
	// its way from before.
	h := newLooksFixture()
	h.mark(t, markerPoolID, format3.PhaseMarked)
	inner = false
	h.store.after = func(name string) {
		if inner || name != lostMarkerName(markerPoolID) {
			return
		}
		inner = true
		h.mark(t, markerPoolID, format3.PhaseClosed)
		if look, err := h.looks.forRead(ctx, markerPoolID); err != nil || look.state != markerClosed {
			t.Errorf("the look that sees the marker closed: %+v, %v", look, err)
		}
	}
	if look, err := h.looks.forRead(ctx, markerPoolID); err != nil || look.state != markerClosed {
		t.Errorf("the look that was answered marked before and came back after closed was seen: %+v, %v", look, err)
	}
}

func TestTheMarkersSeenMostRecentlyAreRemembered(t *testing.T) {
	// The memory of seen markers has a size (its number is pinned with the
	// other numbers). Here it is three. Four markers are seen and then all
	// removed from the store: the three seen last are refused all the same,
	// and the one seen first is looked for again and found gone.
	ctx := context.Background()
	f := newLooksFixture()
	f.looks.seen = newHeldRemembered[heldMarkerLook](3)
	for i := range 4 {
		f.mark(t, managedID(i), format3.PhaseMarked)
		if look, err := f.looks.forRead(ctx, managedID(i)); err != nil || look.state != markerMarked {
			t.Fatalf("job %d: %+v, %v", i, look, err)
		}
	}
	for i := range 4 {
		f.remove(t, managedID(i))
	}
	for i := 1; i < 4; i++ {
		if look, err := f.looks.forRead(ctx, managedID(i)); err != nil || look.state != markerMarked || f.reads(managedID(i)) != 1 {
			t.Errorf("job %d, one of the three seen last: %+v, %v, %d looks", i, look, err, f.reads(managedID(i)))
		}
	}
	if look, err := f.looks.forRead(ctx, managedID(0)); err != nil || look.state != markerAbsent || f.reads(managedID(0)) != 2 {
		t.Errorf("the job whose marker was seen first of four: %+v, %v, %d looks", look, err, f.reads(managedID(0)))
	}
}

func TestOfTwoLooksTheOneThatBeganLaterCountsWhateverTheyFound(t *testing.T) {
	// Two looks for one job are on their way at once, and what is at the
	// marker's name changes between them. The one that began first is
	// answered last. The later one counts, for the job's clearance and for
	// the look that reads start on, in both orders of nothing and something
	// that does not read, and also when both began at one reading of the
	// clock.
	ctx := context.Background()
	for _, tick := range []time.Duration{time.Second, 0} {
		for _, first := range []heldMarkerState{markerAbsent, markerUnreadable} {
			f := newLooksFixture()
			working := f.looks.clearance(heldTestID)
			if first == markerUnreadable {
				putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte("x"))
			}
			inner := false
			f.store.after = func(name string) {
				if inner || name != lostMarkerName(heldTestID) {
					return
				}
				inner = true
				// The store has given the first look its answer. Before that
				// answer is back, what is there changes and a second look
				// begins and is answered.
				f.clocks.advanceRunning(tick)
				if first == markerAbsent {
					putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte("x"))
				} else {
					f.remove(t, heldTestID)
				}
				err := working.look(ctx)
				if first == markerAbsent && !errors.Is(err, errHeldNotClear) {
					t.Errorf("tick %v: the later look, which found something that does not read: %v", tick, err)
				}
				if first == markerUnreadable && err != nil {
					t.Errorf("tick %v: the later look, which found nothing: %v", tick, err)
				}
			}
			err := working.look(ctx)
			f.store.after = nil
			looks := f.reads(heldTestID)
			read, readErr := f.looks.forRead(ctx, heldTestID)
			if readErr != nil || f.reads(heldTestID) != looks {
				t.Fatalf("tick %v, first %v: a read after both looks: %v, %d looks more", tick, first, readErr, f.reads(heldTestID)-looks)
			}
			if first == markerAbsent {
				// The later look found something that does not read.
				if !errors.Is(err, errHeldNotClear) || !errors.Is(working.maySend(), errHeldNotClear) || read.state != markerUnreadable {
					t.Errorf("tick %v: nothing, then something that does not read: the first look's call %v, may send %v, a read starts on state %v", tick, err, working.maySend(), read.state)
				}
				continue
			}
			// The later look found nothing.
			if err != nil || working.maySend() != nil || read.state != markerAbsent {
				t.Errorf("tick %v: something that does not read, then nothing: the first look's call %v, may send %v, a read starts on state %v", tick, err, working.maySend(), read.state)
			}
		}
	}
}

func TestAnAnswerThatArrivesAfterALaterLookWasForgottenChangesNothingForTheJob(t *testing.T) {
	// Two looks of one worker are on their way. The later one finds
	// something that does not read at the marker's name, so the job is not
	// clear. Then the instance looks for more other jobs than it keeps looks
	// of, and no longer keeps that look. Then the answer of the earlier
	// look, nothing, arrives. For the job it changes nothing: the job knows
	// the turn of the look that counts for it.
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(heldTestID)
	inner := false
	f.store.after = func(name string) {
		if inner || name != lostMarkerName(heldTestID) {
			return
		}
		inner = true
		putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte("x"))
		if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
			t.Errorf("the later look, which found something that does not read: %v", err)
		}
		for i := range heldLooksKept + 1 {
			if _, err := f.looks.forRead(ctx, managedID(i)); err != nil {
				t.Error(err)
			}
		}
	}
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Errorf("the earlier look, answered last, after the later one was forgotten: %v", err)
	}
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("after both looks: %v", err)
	}
}

func TestAJobKeepsTheMarkerItsOwnLookSawWhenTheInstanceForgetsItAtOnce(t *testing.T) {
	// A worker's look sees the job's marker. Before the job has taken that
	// look into its state, the instance sees another job's marker, and its
	// memory of seen markers, one job here, no longer holds the first. The
	// job is given up all the same: the look itself says that it saw the
	// marker.
	ctx := context.Background()
	f := newLooksFixture()
	f.looks.seen = newHeldRemembered[heldMarkerLook](1)
	working := f.looks.clearance(markerPoolID)
	if err := working.look(ctx); err != nil {
		t.Fatal(err)
	}
	f.mark(t, markerPoolID, format3.PhaseMarked)
	counts, err := f.looks.look(ctx, markerPoolID)
	if err != nil || counts.look.state != markerMarked {
		t.Fatalf("the look that sees the marker: %+v, %v", counts, err)
	}
	f.mark(t, heldTestID, format3.PhaseMarked)
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked {
		t.Fatalf("the look that sees another job's marker: %+v, %v", look, err)
	}
	if f.looks.markerSeen(markerPoolID) {
		t.Fatal("the instance still remembers the job's marker")
	}
	if err := working.count(counts); !errors.Is(err, errHeldNotClear) {
		t.Errorf("the look that saw the marker, counted after the instance forgot it: %v", err)
	}
	// It stays so: the marker is removed, and a later look finds nothing.
	f.remove(t, markerPoolID)
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Errorf("a look after that, with the marker removed: %v", err)
	}
}

func TestALaterLookCountsForAReadAlsoWhenItIsNoLongerKept(t *testing.T) {
	// A read's look is answered nothing by the store. Before the answer is
	// back, something that does not read is put at the marker's name, a
	// second look finds it, and a look for another job pushes that second
	// look out of the kept looks (which hold one job here). Then the first
	// answer arrives. The read is given the later look all the same: what
	// a later look found is remembered while an earlier one is on its way.
	ctx := context.Background()
	f := newLooksFixture()
	f.looks.kept = newHeldRemembered[heldKeptLook](1)
	inner := false
	f.store.after = func(name string) {
		if inner || name != lostMarkerName(heldTestID) {
			return
		}
		inner = true
		putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte("x"))
		if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerUnreadable {
			t.Errorf("the later look: %+v, %v", look, err)
		}
		if _, err := f.looks.forRead(ctx, managedID(0)); err != nil {
			t.Error(err)
		}
		if _, ok := f.looks.kept.items[heldTestID]; ok {
			t.Error("the later look is still among the kept looks")
		}
	}
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerUnreadable {
		t.Errorf("the read whose own look began first and was answered last: %+v, %v", look, err)
	}
	if len(f.looks.flying) != 0 {
		t.Errorf("%d jobs are remembered as having a look on its way, with none on its way", len(f.looks.flying))
	}
}

func TestALookCountedAfterOneThatBeganLaterChangesNothingForTheJob(t *testing.T) {
	// Two looks of one job are answered one after the other and reach the
	// job's state the other way round. The one that began later counts, in
	// both orders of nothing and something that does not read.
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(heldTestID)
	first, err := f.looks.look(ctx, heldTestID)
	if err != nil {
		t.Fatal(err)
	}
	putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte("x"))
	second, err := f.looks.look(ctx, heldTestID)
	if err != nil || second.look.state != markerUnreadable || second.turn <= first.turn {
		t.Fatalf("the later look: %+v, %v", second, err)
	}
	if err := working.count(second); !errors.Is(err, errHeldNotClear) {
		t.Fatalf("the later look, which found something that does not read: %v", err)
	}
	if err := working.count(first); !errors.Is(err, errHeldNotClear) {
		t.Errorf("the earlier look, which found nothing, counted last: %v", err)
	}
	if err := working.maySend(); !errors.Is(err, errHeldNotClear) {
		t.Errorf("after both: %v", err)
	}

	g := newLooksFixture()
	other := g.looks.clearance(heldTestID)
	putObject(t, g.store.fakeTimedStore, lostMarkerName(heldTestID), []byte("x"))
	if first, err = g.looks.look(ctx, heldTestID); err != nil {
		t.Fatal(err)
	}
	g.remove(t, heldTestID)
	if second, err = g.looks.look(ctx, heldTestID); err != nil || second.look.state != markerAbsent {
		t.Fatalf("the later look: %+v, %v", second, err)
	}
	if err := other.count(second); err != nil {
		t.Fatalf("the later look, which found nothing: %v", err)
	}
	if err := other.count(first); err != nil {
		t.Errorf("the earlier look, which found something that does not read, counted last: %v", err)
	}
	if err := other.maySend(); err != nil {
		t.Errorf("after both: %v", err)
	}
}

func TestAMarkerThatIsAskedAboutStaysRemembered(t *testing.T) {
	// The memory of seen markers keeps the jobs whose marker was seen or
	// asked about most recently. With room for two: the markers of A and B
	// are seen, a read asks about A (it is answered from the memory, the
	// store is not asked), and the marker of C is seen. A and C are
	// remembered; B, seen later than A and not asked about since, is not.
	ctx := context.Background()
	f := newLooksFixture()
	f.looks.seen = newHeldRemembered[heldMarkerLook](2)
	a, b, c := managedID(1), managedID(2), managedID(3)
	for _, id := range []string{a, b} {
		f.mark(t, id, format3.PhaseMarked)
		if look, err := f.looks.forRead(ctx, id); err != nil || look.state != markerMarked {
			t.Fatalf("%s: %+v, %v", id, look, err)
		}
	}
	if look, err := f.looks.forRead(ctx, a); err != nil || look.state != markerMarked || f.reads(a) != 1 {
		t.Fatalf("a read that asks about A: %+v, %v, %d looks", look, err, f.reads(a))
	}
	f.mark(t, c, format3.PhaseMarked)
	if look, err := f.looks.forRead(ctx, c); err != nil || look.state != markerMarked {
		t.Fatalf("C: %+v, %v", look, err)
	}
	for _, id := range []string{a, b, c} {
		f.remove(t, id)
	}
	for _, id := range []string{a, c} {
		if look, err := f.looks.forRead(ctx, id); err != nil || look.state != markerMarked || f.reads(id) != 1 {
			t.Errorf("%s, remembered: %+v, %v, %d looks", id, look, err, f.reads(id))
		}
	}
	if look, err := f.looks.forRead(ctx, b); err != nil || look.state != markerAbsent || f.reads(b) != 2 {
		t.Errorf("B, not asked about since it was seen: %+v, %v, %d looks", look, err, f.reads(b))
	}
}

// setRunning sets the running clock to a reading, such as the one it gives
// when it cannot be read.
func (f *looksFixture) setRunning(reading time.Duration) {
	f.clocks.mu.Lock()
	defer f.clocks.mu.Unlock()
	f.clocks.running = reading
}

func TestAKeptLookWithNoKnownAgeIsLookedForAgain(t *testing.T) {
	ctx := context.Background()

	// A look that began while the running clock could not be read found no
	// marker. Once the clock reads again, that look's age is not known: a
	// read looks again, however soon it comes, and sees a marker written
	// since.
	f := newLooksFixture()
	working := f.clocks.clocks().Running()
	f.setRunning(runningClockFailed)
	if counts, err := f.looks.look(ctx, heldTestID); err != nil || counts.look.state != markerAbsent || counts.began != runningClockFailed {
		t.Fatalf("a look on the failed clock: %+v, %v", counts, err)
	}
	// While the clock still cannot be read, a read does not start on that
	// look either. It looks again, and its new look begins on the failed
	// clock too: a look that found no marker and has no age a read can
	// trust is no look, whoever made it, so the read does not start.
	if look, err := f.looks.forRead(ctx, heldTestID); !errors.Is(err, errHeldLookTooOld) || f.reads(heldTestID) != 2 {
		t.Fatalf("a read while the clock still fails: %+v, %v, %d looks, want a new look and %v", look, err, f.reads(heldTestID), errHeldLookTooOld)
	}
	f.setRunning(working)
	f.mark(t, heldTestID, format3.PhaseMarked)
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked || f.reads(heldTestID) != 3 {
		t.Fatalf("a read just after the clock reads again: %+v, %v, %d looks, want a new look that sees the marker", look, err, f.reads(heldTestID))
	}
	// The marker that look saw stays remembered, also while the clock
	// fails again: the store is not asked.
	f.setRunning(runningClockFailed)
	if look, err := f.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked || f.reads(heldTestID) != 3 {
		t.Errorf("a read on the failed clock after the marker was seen: %+v, %v, %d looks", look, err, f.reads(heldTestID))
	}

	// A kept look that the clock puts after the moment of the read has no
	// age a read can trust either.
	g := newLooksFixture()
	if _, err := g.looks.forRead(ctx, heldTestID); err != nil {
		t.Fatal(err)
	}
	g.clocks.advanceRunning(-time.Minute)
	g.mark(t, heldTestID, format3.PhaseMarked)
	if look, err := g.looks.forRead(ctx, heldTestID); err != nil || look.state != markerMarked || g.reads(heldTestID) != 2 {
		t.Errorf("a read a minute before the kept look began: %+v, %v, %d looks, want a new look that sees the marker", look, err, g.reads(heldTestID))
	}

	// A look on a clock that works is kept as before: a read a minute
	// later starts on it and the store is not asked.
	h := newLooksFixture()
	if _, err := h.looks.forRead(ctx, heldTestID); err != nil {
		t.Fatal(err)
	}
	h.clocks.advanceRunning(time.Minute)
	if look, err := h.looks.forRead(ctx, heldTestID); err != nil || look.state != markerAbsent || h.reads(heldTestID) != 1 {
		t.Errorf("a read a minute after a look on a clock that works: %+v, %v, %d looks", look, err, h.reads(heldTestID))
	}
}

// A watch tells what ended the clearance since it began, and keeps to it: a
// later look that makes the job clear again does not unsay it. A renewed
// clearance ends nothing.
func TestHeldClearanceWatchTellsWhatEndsIt(t *testing.T) {
	ctx := context.Background()
	remove := func(t *testing.T, f *looksFixture) {
		object, _ := f.store.object(lostMarkerName(heldTestID))
		if err := f.store.Delete(ctx, lostMarkerName(heldTestID), object.generation); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		come  func(*testing.T, *looksFixture, *heldClearance)
		ended bool
		clear bool
	}{
		{"nothing", func(*testing.T, *looksFixture, *heldClearance) {}, false, true},
		{"a later look that finds nothing", func(t *testing.T, f *looksFixture, c *heldClearance) {
			f.clocks.advanceRunning(time.Second)
			if err := c.look(ctx); err != nil {
				t.Fatal(err)
			}
		}, false, true},
		{"a look that the store does not answer", func(t *testing.T, f *looksFixture, c *heldClearance) {
			f.store.during = func(string) error { return errors.New("down") }
			if err := c.look(ctx); err == nil {
				t.Fatal("the look was answered")
			}
		}, false, true},
		{"no marker at the marker's name", func(t *testing.T, f *looksFixture, c *heldClearance) {
			putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte(`{"v":1}`))
			if err := c.look(ctx); !errors.Is(err, errHeldNotClear) {
				t.Fatalf("the look = %v, want errHeldNotClear", err)
			}
		}, true, false},
		{"no marker there, and then nothing", func(t *testing.T, f *looksFixture, c *heldClearance) {
			putObject(t, f.store.fakeTimedStore, lostMarkerName(heldTestID), []byte(`{"v":1}`))
			if err := c.look(ctx); !errors.Is(err, errHeldNotClear) {
				t.Fatalf("the look = %v, want errHeldNotClear", err)
			}
			remove(t, f)
			if err := c.look(ctx); err != nil {
				t.Fatal(err)
			}
		}, true, true},
		{"a look whose beginning is not known", func(t *testing.T, f *looksFixture, c *heldClearance) {
			working := f.clocks.clocks().Running()
			f.clocks.setRunning(runningClockFailed)
			err := c.look(ctx)
			f.clocks.setRunning(working)
			if !errors.Is(err, errHeldNotClear) {
				t.Fatalf("the look = %v, want errHeldNotClear", err)
			}
		}, true, false},
		{"the job's marker, seen by its own look", func(t *testing.T, f *looksFixture, c *heldClearance) {
			f.mark(t, heldTestID, format3.PhaseMarked)
			if err := c.look(ctx); !errors.Is(err, errHeldNotClear) {
				t.Fatalf("the look = %v, want errHeldNotClear", err)
			}
		}, true, false},
		{"the job's marker, seen by another look", func(_ *testing.T, f *looksFixture, _ *heldClearance) {
			f.looks.remember(heldTestID, heldMarkerLook{state: markerMarked})
		}, true, false},
		{"another job's marker", func(_ *testing.T, f *looksFixture, _ *heldClearance) {
			f.looks.remember(managedID(7), heldMarkerLook{state: markerMarked})
		}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLooksFixture()
			working := f.looks.clearance(heldTestID)
			if err := working.look(ctx); err != nil {
				t.Fatal(err)
			}
			watch := working.watch()
			tc.come(t, f, working)
			if got := watch.ended(); got != tc.ended {
				t.Errorf("ended = %v, want %v", got, tc.ended)
			}
			if err := working.maySend(); (err == nil) != tc.clear {
				t.Errorf("the job is clear: %v, want %v", err == nil, tc.clear)
			}
			if again := working.watch(); again.ended() && tc.clear {
				t.Error("a watch that began after it tells it too")
			}
		})
	}
}

// Whoever kept the place of the last marker is told, for each job, whether
// its marker was seen after that place: by a look of any kind, or by one of
// the searches. A look that found no marker, or that says nothing of the
// job, is no news.
func TestHeldLooksTellWhichMarkersWereSeenSince(t *testing.T) {
	f := newLooksFixture()
	ctx := context.Background()
	first, second, third := managedID(1), managedID(2), managedID(3)
	told := func(place *heldMarkerNews) [3]bool {
		return [3]bool{place.markedSince(first), place.markedSince(second), place.markedSince(third)}
	}

	start := f.looks.place()
	if _, err := f.looks.forRead(ctx, first); err != nil {
		t.Fatal(err)
	}
	f.looks.remember(second, heldMarkerLook{state: markerAbsent})
	if got := told(start); got != [3]bool{} || f.looks.place() != start {
		t.Fatalf("with no marker seen: %v", got)
	}

	f.mark(t, first, format3.PhaseMarked)
	f.clocks.advance(heldReadLookFor + time.Second)
	if look, err := f.looks.forRead(ctx, first); err != nil || !look.givenUp() {
		t.Fatalf("the look = %+v, %v, want the marker", look, err)
	}
	afterFirst := f.looks.place()
	f.looks.remember(second, heldMarkerLook{state: markerMarked})
	afterSecond := f.looks.place()
	f.mark(t, third, format3.PhaseClosed)
	if err := f.looks.clearance(third).look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Fatalf("the worker's look = %v, want errHeldNotClear", err)
	}
	for _, tc := range []struct {
		name  string
		place *heldMarkerNews
		want  [3]bool
	}{
		{"the start", start, [3]bool{true, true, true}},
		{"after the first", afterFirst, [3]bool{false, true, true}},
		{"after the second", afterSecond, [3]bool{false, false, true}},
		{"after the third", f.looks.place(), [3]bool{}},
	} {
		if got := told(tc.place); got != tc.want {
			t.Errorf("since %s: %v, want %v", tc.name, got, tc.want)
		}
	}

	// A marker known to be closed is not seen again.
	last := f.looks.place()
	f.looks.remember(third, heldMarkerLook{state: markerMarked})
	if f.looks.place() != last {
		t.Fatal("a marker that was seen closed was told again")
	}
}
