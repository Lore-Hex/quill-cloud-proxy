package batch

import (
	"context"
	"errors"
	"sync"
	"time"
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
// and on the clock that keeps running while the instance is suspended.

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
)

// errHeldNotClear: the job is not clear to send at this moment: no look that
// found no marker began in the last 90 seconds, or a look saw the job's
// marker. Nothing is sent for the job.
var errHeldNotClear = errors.New("batch: the job is not clear to send now")

// heldLooks makes the looks for markers and keeps, for reads, the last look
// for each job.
type heldLooks struct {
	store ObjectStore
	// running is the clock that keeps running while the instance is
	// suspended.
	running func() time.Duration

	mu   sync.Mutex
	kept *heldRemembered[heldKeptLook]
}

// heldKeptLook is a look and the moment it began.
type heldKeptLook struct {
	look  heldMarkerLook
	began time.Duration
}

func newHeldLooks(store ObjectStore, running func() time.Duration) *heldLooks {
	return &heldLooks{store: store, running: running, kept: newHeldRemembered[heldKeptLook](heldLooksKept)}
}

// forRead returns the look that a read of the job starts on: a kept one that
// began at most five minutes ago, or a new one. A look that saw the job's
// marker is returned whatever its age: once a marker exists the job is given
// up for good, and from the first look that sees it this instance refuses
// the job's reads.
//
// An error is the store's: there is no look, and the read does not start.
func (l *heldLooks) forRead(ctx context.Context, batchID string) (heldMarkerLook, error) {
	l.mu.Lock()
	// The clock is read with the lock held, so that a caller that waited
	// for the lock is answered by the time it has it.
	now := l.running()
	if kept, ok := l.kept.get(batchID, 0); ok && (kept.look.givenUp() || now-kept.began <= heldReadLookFor) {
		l.mu.Unlock()
		return kept.look, nil
	}
	l.mu.Unlock()
	look, _, err := l.look(ctx, batchID)
	return look, err
}

// look looks for the job's marker now and keeps what it saw. began is the
// moment the look began.
func (l *heldLooks) look(ctx context.Context, batchID string) (look heldMarkerLook, began time.Duration, err error) {
	began = l.running()
	look, err = lookForMarker(ctx, l.store, batchID)
	if err != nil {
		return heldMarkerLook{}, began, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if kept, ok := l.kept.get(batchID, 0); ok {
		if kept.look.givenUp() && !look.givenUp() {
			// This instance has seen the job's marker. A later look that
			// does not see it changes nothing: the job is given up for
			// good, whatever happened to the marker since.
			return kept.look, began, nil
		}
		if kept.began > began && kept.look.givenUp() == look.givenUp() {
			// A look that began later was kept meanwhile.
			return look, began, nil
		}
	}
	l.kept.put(batchID, 0, heldKeptLook{look: look, began: began})
	return look, began, nil
}

// heldClearance is whether one job that this instance works on is clear to
// send.
type heldClearance struct {
	looks   *heldLooks
	batchID string

	mu sync.Mutex
	// until: the job is clear while the running clock reads less than this.
	// Zero when no look that found no marker stands.
	until time.Duration
	// givenUp: a look saw the job's marker. until is zero from then on and
	// no later look raises it: the job is never clear again.
	givenUp bool
}

// clearance returns the state of a job that this instance begins to work on.
// The job is not clear before its first look.
func (l *heldLooks) clearance(batchID string) *heldClearance {
	return &heldClearance{looks: l, batchID: batchID}
}

// look looks for the job's marker, as a worker does when it claims the job
// and with every renewal of its lease on it.
//
//   - No marker: the job is clear for 90 seconds from the moment this look
//     began.
//   - The job's marker, in either phase: the job is given up. It is not
//     clear, and no later look makes it clear again.
//   - Something that does not read as the job's marker: the job is not
//     clear, as a job whose state is invalid is passed over; a later look
//     that finds nothing there makes it clear again.
//   - An error of the store: no look, and the error is returned as it is.
//     The job stays clear for as long as an earlier look says, and no
//     longer.
//
// After a look it returns nil when the job is clear at that moment, and
// errHeldNotClear when it is not.
func (c *heldClearance) look(ctx context.Context) error {
	look, began, err := c.looks.look(ctx, c.batchID)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch look.state {
	case markerAbsent:
		if until := began + heldClearFor; !c.givenUp && until > c.until {
			c.until = until
		}
	case markerUnreadable:
		c.until = 0
	default:
		c.givenUp, c.until = true, 0
	}
	return c.clearLocked()
}

// clearLocked returns nil when the job is clear at this moment, and
// errHeldNotClear when it is not. A job whose marker was seen has until at
// zero, and look never raises it again: such a job is not clear at any
// moment.
func (c *heldClearance) clearLocked() error {
	if c.looks.running() >= c.until {
		return errHeldNotClear
	}
	return nil
}

// maySend reports whether something may be sent out for the job at this
// moment: nil when the job is clear, errHeldNotClear when it is not. It asks
// nothing of the store and waits for nothing.
func (c *heldClearance) maySend() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.clearLocked()
}
