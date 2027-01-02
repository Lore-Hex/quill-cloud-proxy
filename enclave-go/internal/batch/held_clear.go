package batch

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// A job that has a marker is given up whatever its record says (design,
// "Giving a job up"). Two rules keep an instance from acting on a job whose
// marker was written, each by a look for the marker that is only so old:
//
//   - A read looks for the marker before it starts, with a look that is at
//     most five minutes old. So reads can still start for up to five minutes
//     after a marker is written, and a read that has started runs to its
//     end. From the first look that sees the marker, reads are refused.
//   - A job that is being worked on is clear for 90 seconds from the moment
//     the instance began a look that found no marker. A worker looks when it
//     claims the job and with every renewal of its lease. Every act that
//     sends something out for the job asks whether the job is clear at that
//     moment. A job that is not clear sends nothing, also while a new look
//     is still on its way.
//
// Both times are counted from the moment a look began, not from its answer,
// and on the clock that keeps running while the instance is suspended. Of
// two looks for one job, the one that began later counts, whichever is
// answered first. A look that began while that clock could not be read, or
// that the clock now puts after the moment of the read, has no age a read
// can trust: a kept one is looked again for; a new one, whether the read's
// own or another that counts after it, is no look, and the read does not
// start.
//
// A marker that this instance has seen is remembered apart from the other
// looks, for as long as the instance runs and for the 100,000 jobs whose
// marker it saw or was asked about most recently. Such a job is given up
// on this instance whatever a later look finds and whatever other jobs are
// looked for meanwhile: its reads are refused, and it is not clear for any
// worker, also one that was clear when another look saw the marker.

const (
	// heldReadLookFor: a read may start on a look for the marker that began
	// at most this long ago.
	heldReadLookFor = 5 * time.Minute
	// heldClearFor: a job that is being worked on is clear for this long
	// from the beginning of a look that found no marker.
	heldClearFor = 90 * time.Second
	// heldLooksKept: the looks of at most this many jobs are kept for reads,
	// the jobs looked for most recently.
	heldLooksKept = 10000
	// heldMarkersSeenKept: the markers of at most this many jobs are
	// remembered, the ones seen or asked about most recently.
	heldMarkersSeenKept = 100000
)

// errHeldNotClear: the job is not clear to send at this moment: no look that
// found no marker began in the last 90 seconds, or a look saw the job's
// marker. Nothing is sent for the job.
var errHeldNotClear = errors.New("batch: the job is not clear to send now")

// errHeldLookTooOld: the look that counts after a new look for a read found
// no marker and has no age a read can trust: it was more than five minutes
// old when it was there, or it began while the running clock could not be
// read, or the clock now puts its beginning after the moment of the read.
// It is no look: the read does not start.
var errHeldLookTooOld = errors.New("batch: the look for the job's marker was too old when it was there")

// heldLooks makes the looks for markers, remembers the markers it saw, and
// keeps, for reads, the look that counts for each other job.
type heldLooks struct {
	store ObjectStore
	// running is the clock that keeps running while the instance is
	// suspended.
	running func() time.Duration

	mu sync.Mutex
	// seen: the jobs whose marker this instance has seen, each with the look
	// that saw it. It is apart from kept, so that looks for other jobs do
	// not push a seen marker out.
	seen *heldRemembered[heldMarkerLook]
	// kept: for a job whose marker was not seen, the look that counts: the
	// one that began last.
	kept *heldRemembered[heldKeptLook]
	// turns counts the looks of this instance in the order they began.
	turns uint64
	// news is the place that the next marker takes that is seen.
	news *heldMarkerNews
	// flying: for each job that a look is on its way for, how many are, and
	// the look that began last among those that were answered meanwhile.
	// It is what tells an answer that arrives late that a later look has
	// counted already, whatever kept still holds. A job is in it only while
	// a look for it is on its way.
	flying map[string]*heldFlying
}

// heldMarkerNews is a place in the order in which this instance sees markers.
// Whoever keeps one can tell, without a lock, which markers were seen since;
// what lies before every place that is kept is dropped.
type heldMarkerNews struct {
	// told is closed once a marker has taken the place: batchID is its job's
	// and next the place after it, both set before.
	told    chan struct{}
	batchID string
	next    *heldMarkerNews
}

func newHeldMarkerNews() *heldMarkerNews {
	return &heldMarkerNews{told: make(chan struct{})}
}

// markedSince reports whether the job's marker has been seen since the place
// was the next one. It takes no lock and waits for nothing.
func (n *heldMarkerNews) markedSince(batchID string) bool {
	for {
		select {
		case <-n.told:
			if n.batchID == batchID {
				return true
			}
			n = n.next
		default:
			return false
		}
	}
}

// heldFlying is the looks that are on their way for one job.
type heldFlying struct {
	outstanding int
	// latest: of the looks that saw no marker and were answered while a
	// look for the job was on its way, the one that began last. Its turn is
	// zero while there is none.
	latest heldKeptLook
}

// heldKeptLook is a look, the moment it began, and its turn: its place among
// this instance's looks in the order they began. Two looks can begin at the
// same reading of the clock; their turns still tell which began later.
type heldKeptLook struct {
	look  heldMarkerLook
	began time.Duration
	turn  uint64
}

func newHeldLooks(store ObjectStore, running func() time.Duration) *heldLooks {
	return &heldLooks{
		store:   store,
		running: running,
		seen:    newHeldRemembered[heldMarkerLook](heldMarkersSeenKept),
		kept:    newHeldRemembered[heldKeptLook](heldLooksKept),
		news:    newHeldMarkerNews(),
		flying:  map[string]*heldFlying{},
	}
}

// see remembers the job's marker as look saw it, and tells whoever keeps a
// place (markedSince). The caller holds mu.
func (l *heldLooks) see(batchID string, look heldMarkerLook) {
	l.seen.put(batchID, 0, look)
	place := l.news
	l.news = newHeldMarkerNews()
	place.batchID, place.next = batchID, l.news
	close(place.told)
}

// place returns the place that the next marker takes that is seen.
func (l *heldLooks) place() *heldMarkerNews {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.news
}

// forRead returns the look that a read of the job starts on: the look that
// saw the job's marker, whatever its age; or the look that counts, if it
// began at most five minutes ago by a reading of the clock that worked; or
// the look that counts after a new one (startingLook).
//
// An error is no look, and the read does not start: the store's error, or
// errHeldLookTooOld when the look that counts after the new one found
// nothing at the marker's name and has no age a read can trust.
func (l *heldLooks) forRead(ctx context.Context, batchID string) (heldMarkerLook, error) {
	l.mu.Lock()
	// The clock is read with the lock held, so that a caller that waited
	// for the lock is answered by the time it has it.
	now := l.running()
	if seen, ok := l.seen.get(batchID, 0); ok {
		l.mu.Unlock()
		return seen, nil
	}
	if kept, ok := l.kept.get(batchID, 0); ok && keptLookIsRecent(now, kept.began) {
		l.mu.Unlock()
		return kept.look, nil
	}
	l.mu.Unlock()
	return l.startingLook(ctx, batchID)
}

// startingLook looks for the job's marker now and returns the look that a
// read or a create starts on: the look that counts after this one, which
// may be another call's, begun before or after it (look). A look that found
// something at the marker's name counts whatever its age: the job's marker,
// and also what does not read as a marker, which the caller answers as
// stored state that is not valid. Only a look that found nothing there is
// held to the rule of a kept look, by a reading of the clock taken now that
// it is there: a look is as old as its beginning, also one whose answer was
// long in coming, and a look whose beginning is not known, as one begun
// while the running clock could not be read, by this call or by another, has
// no age to start on. Such a look is errHeldLookTooOld.
func (l *heldLooks) startingLook(ctx context.Context, batchID string) (heldMarkerLook, error) {
	counts, err := l.look(ctx, batchID)
	if err != nil {
		return heldMarkerLook{}, err
	}
	if counts.look.state == markerAbsent && !keptLookIsRecent(l.running(), counts.began) {
		return heldMarkerLook{}, errHeldLookTooOld
	}
	return counts.look, nil
}

// keptLookIsRecent reports whether a read at now may start on a look that
// found no marker and began at began: both are readings of the running clock
// that worked, and the look began at most five minutes before now and not
// after it. A look whose beginning is not known, as one that began while the
// clock could not be read, is no look to start on.
func keptLookIsRecent(now, began time.Duration) bool {
	if now == runningClockFailed || began == runningClockFailed {
		return false
	}
	age := now - began
	return age >= 0 && age <= heldReadLookFor
}

// look looks for the job's marker now. It returns the look that counts for
// the job after that, with the moment and the turn at which that look
// began:
//
//   - a look that sees the job's marker is remembered and counts from then
//     on, whatever any other look finds, an earlier one that is answered
//     later included. A marker seen closed is not seen marked again;
//   - of looks that see no marker, the one that began last counts,
//     whichever was answered first.
//
// An error is the store's, and nothing changes.
func (l *heldLooks) look(ctx context.Context, batchID string) (heldKeptLook, error) {
	l.mu.Lock()
	l.turns++
	mine := heldKeptLook{began: l.running(), turn: l.turns}
	flying := l.flying[batchID]
	if flying == nil {
		flying = &heldFlying{}
		l.flying[batchID] = flying
	}
	flying.outstanding++
	l.mu.Unlock()
	var look heldMarkerLook
	err := panicguard.Try("held_look", "", func() (err error) {
		look, err = lookForMarker(ctx, l.store, batchID)
		return err
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	if flying.outstanding--; flying.outstanding == 0 {
		delete(l.flying, batchID)
	}
	if err != nil {
		return heldKeptLook{}, err
	}
	mine.look = look
	seen, wasSeen := l.seen.get(batchID, 0)
	if look.givenUp() {
		if wasSeen && seen.state == markerClosed {
			mine.look = seen
			return mine, nil
		}
		l.see(batchID, look)
		return mine, nil
	}
	if wasSeen {
		mine.look = seen
		return mine, nil
	}
	if flying.latest.turn > mine.turn {
		// A look that began later was answered while this one was on its
		// way. It counts, also when it is no longer among the kept looks.
		return flying.latest, nil
	}
	flying.latest = mine
	l.kept.put(batchID, 0, mine)
	return mine, nil
}

// markerSeen reports whether this instance has seen the job's marker. It
// asks nothing of the store.
func (l *heldLooks) markerSeen(batchID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.seen.get(batchID, 0)
	return ok
}

// heldClearance is whether one job that this instance works on is clear to
// send.
type heldClearance struct {
	looks   *heldLooks
	batchID string

	mu sync.Mutex
	// turn: the turn of the look that counts for this job: of those that
	// saw no marker, the one that began last. Zero before the first.
	turn uint64
	// until: the job is clear while the running clock reads less than this.
	// Zero unless the look that counts found nothing at the marker's name.
	// It changes in setUntil alone.
	until time.Duration
	// withdrawn is closed when until is set lower than it was. What is given
	// after that has a new one.
	withdrawn chan struct{}
	// givenUp: this instance has seen the job's marker. until is zero from
	// then on and no look raises it: the job is never clear again.
	givenUp bool
}

// clearance returns the state of a job that this instance begins to work on.
// The job is not clear before its first look.
func (l *heldLooks) clearance(batchID string) *heldClearance {
	return &heldClearance{looks: l, batchID: batchID, withdrawn: make(chan struct{})}
}

// setUntil sets the end of the job's clearance. An end that is earlier than
// it was takes a clearance back, and whoever watches it is told. The caller
// holds mu.
func (c *heldClearance) setUntil(until time.Duration) {
	if until < c.until {
		close(c.withdrawn)
		c.withdrawn = make(chan struct{})
	}
	c.until = until
}

// heldClearanceWatch tells, without a lock, whether something has ended a
// job's clearance before its time since the watch began: a look that counts
// for the job has taken it back, or a look of this instance has seen the
// job's marker, whether or not the job's worker has learned of it.
type heldClearanceWatch struct {
	withdrawn <-chan struct{}
	markers   *heldMarkerNews
	batchID   string
}

// watch begins a watch. The caller asks for the clearance (maySendWith) after
// it, so that nothing comes between the two unseen.
func (c *heldClearance) watch() *heldClearanceWatch {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &heldClearanceWatch{withdrawn: c.withdrawn, markers: c.looks.place(), batchID: c.batchID}
}

// ended takes no lock and waits for nothing.
func (w *heldClearanceWatch) ended() bool {
	select {
	case <-w.withdrawn:
		return true
	default:
		return w.markers.markedSince(w.batchID)
	}
}

// look looks for the job's marker, as a worker does when it claims the job
// and with every renewal of its lease on it.
//
//   - No marker: the job is clear for 90 seconds from the moment the look
//     that counts began.
//   - The job's marker, in either phase, seen by this look or by any other
//     look of this instance: the job is given up. It is not clear, and no
//     later look makes it clear again.
//   - Something that does not read as the job's marker: the job is not
//     clear, as a job whose state is invalid is passed over; a later look
//     that finds nothing there makes it clear again.
//   - An error of the store: no look, and the error is returned as it is.
//     The job stays clear for as long as an earlier look says, and no
//     longer.
//
// A look that began before the one that counts changes nothing. After a
// look it returns nil when the job is clear at that moment, and
// errHeldNotClear when it is not.
func (c *heldClearance) look(ctx context.Context) error {
	return c.lookUnder(ctx, nil)
}

// lookUnder is look for a worker that holds a lease on the job: a look
// that finds nothing at the marker's name, which would make the job clear,
// counts only once decide, the lease's decision, has let it, after the
// look's answer is there; when decide refuses, its error is returned and
// the look gives the worker no clearance. A look that finds the job's
// marker, or something at its name that does not read as one, counts
// whatever decide says: it makes the job clear for no one. A nil decide
// lets every look count.
func (c *heldClearance) lookUnder(ctx context.Context, decide func() error) error {
	counts, err := c.looks.look(ctx, c.batchID)
	if err != nil {
		return err
	}
	if decide != nil && counts.look.state == markerAbsent {
		if err := decide(); err != nil {
			return err
		}
	}
	return c.count(counts)
}

// count takes a look into the job's state and reports whether the job is
// clear after it. Looks reach it one at a time, and not always in the order
// they began: of two looks that are answered one after the other, the
// second can get here first.
func (c *heldClearance) count(counts heldKeptLook) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.givenUp:
		// The job's own knowledge: no look makes it clear again.
	case c.turn > counts.turn:
		// A look that began later has counted already.
	default:
		var until time.Duration
		if counts.look.state == markerAbsent {
			until = counts.began + heldClearFor
		}
		c.turn = counts.turn
		c.setUntil(until)
	}
	return c.clearLocked(counts.look.givenUp(), nil)
}

// clearLocked returns nil when the job is clear at this moment, and
// errHeldNotClear when it is not. The job's marker ends its clearance for
// good, from two sources: sawMarker, the look that the caller has just
// counted, and the instance's memory, for a marker that another look saw (a
// read's, or that of another worker on the job). The job keeps the
// knowledge by itself from then on, whatever the instance still remembers.
// A worker judges its permission and clearance together by clocks alone
// with both locks held. Its permission refusal takes precedence.
func (c *heldClearance) clearLocked(sawMarker bool, decide func(time.Duration) error) error {
	c.looks.mu.Lock()
	defer c.looks.mu.Unlock()
	_, seen := c.looks.seen.get(c.batchID, 0)
	if !c.givenUp && (sawMarker || seen) {
		c.givenUp = true
		c.setUntil(0)
	}
	if decide != nil {
		return decide(c.until)
	}
	if c.looks.running() >= c.until {
		return errHeldNotClear
	}
	return nil
}

// maySend reports whether something may be sent out for the job at this
// moment: nil when the job is clear, errHeldNotClear when it is not. It asks
// nothing of the store.
func (c *heldClearance) maySend() error {
	return c.maySendWith(nil)
}

func (c *heldClearance) maySendWith(decide func(time.Duration) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.clearLocked(false, decide)
}

// remember records a marker observed by either background search as soon as
// it is known, so already running workers stop their next send as well.
func (l *heldLooks) remember(batchID string, look heldMarkerLook) {
	if !look.givenUp() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if prior, ok := l.seen.get(batchID, 0); ok && prior.state == markerClosed {
		return
	}
	l.see(batchID, look)
}
