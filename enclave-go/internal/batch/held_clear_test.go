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

// duringGetStore runs a function inside every read of the store, after the
// read was asked for and before it is answered.
type duringGetStore struct {
	*fakeTimedStore
	during func(name string) error
}

func (s *duringGetStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if s.during != nil {
		if err := s.during(name); err != nil {
			return StoredObject{}, err
		}
	}
	return s.fakeTimedStore.Get(ctx, name)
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
	if heldReadLookFor != 5*time.Minute || heldClearFor != 90*time.Second || heldLooksKept != 10000 {
		t.Errorf("a read's look %v, clear for %v, %d looks kept", heldReadLookFor, heldClearFor, heldLooksKept)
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
	if look, _, err := g.looks.look(ctx, markerPoolID); err != nil || look.state != markerMarked {
		t.Fatalf("the look that sees the marker at marked: %+v, %v", look, err)
	}
	g.mark(t, markerPoolID, format3.PhaseClosed)
	if look, _, err := g.looks.look(ctx, markerPoolID); err != nil || look.state != markerClosed {
		t.Fatalf("the look that sees it closed: %+v, %v", look, err)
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
	// A worker's look saw the job's marker. Since then this instance looked
	// for so many other jobs that its kept looks no longer hold this one,
	// and the marker is gone from the store. The job is not clear all the
	// same: the job's own state says that its marker was seen.
	ctx := context.Background()
	f := newLooksFixture()
	working := f.looks.clearance(markerPoolID)
	f.mark(t, markerPoolID, format3.PhaseMarked)
	if err := working.look(ctx); !errors.Is(err, errHeldNotClear) {
		t.Fatalf("the look that sees the marker: %v", err)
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
