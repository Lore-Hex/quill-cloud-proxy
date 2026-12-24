package batch

import (
	"context"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The look for sealed Pool jobs that are due (docs/design/sealed-pool-orders.md,
// "The end", 17). The scan of the stored Pool jobs is part of a tick that the
// book has answered, because an ordinary job has nothing to do without the
// book. A sealed job has an end of its own, whatever the book says. So a tick
// looks for sealed jobs before it asks the book anything, and a gateway
// without the Pool's clients does nothing else.

const (
	// sealedPoolLookRemembered: it is remembered of this many jobs whether
	// they are sealed ones.
	sealedPoolLookRemembered = 10000
	// sealedPoolLookHandsOver: the records that a look keeps for the scan
	// have at most this many bytes together.
	sealedPoolLookHandsOver = 8 << 20
)

// sealedPoolLook is what is kept from one look to the next. It has its own
// time and its own place among the jobs, so that neither the scan nor its
// place moves them. Only the worker's loop uses it, as it does the scan's
// fields. A gateway that cannot work on sealed jobs has none (nil).
type sealedPoolLook struct {
	// last is when the last look began that has used up its interval.
	last time.Time
	// walk goes through the active Pool jobs in the order of their names. A
	// look that stops goes on behind the last job it has dealt with.
	walk *heldWalk
	// sealed says of a job, by its record's name, whether it is a sealed one.
	// That never changes, so a look reads the record of an ordinary job once
	// at most, and the scan leaves the jobs to the look that it says are
	// sealed.
	sealed *heldRemembered[bool]
	// handed holds the records of ordinary jobs that the last look read, for
	// the scan, which then does not read them again. handedBytes is how many
	// bytes they had.
	handed      map[string]StoredObject
	handedBytes int
}

func newSealedPoolLook(store heldLister) *sealedPoolLook {
	return &sealedPoolLook{
		walk:   &heldWalk{store: store, prefixes: []string{auctionActivePrefix}},
		sealed: newHeldRemembered[bool](sealedPoolLookRemembered),
	}
}

// begin is the begin of a look: nothing is handed over yet.
func (l *sealedPoolLook) begin() {
	l.handed, l.handedBytes = map[string]StoredObject{}, 0
}

// leaveToScan remembers a job as one that is not sealed, and keeps the record
// that was read for the scan as long as there is room.
func (l *sealedPoolLook) leaveToScan(name string, stored StoredObject) {
	l.notSealed(name)
	if len(stored.Data) > sealedPoolLookHandsOver-l.handedBytes {
		return
	}
	l.handed[name] = stored
	l.handedBytes += len(stored.Data)
}

// notSealed remembers a job as one that is not sealed.
func (l *sealedPoolLook) notSealed(name string) {
	if l != nil {
		l.sealed.put(name, 0, false)
	}
}

// has reports whether the look takes care of a job that the scan met.
func (l *sealedPoolLook) has(name string) bool {
	if l == nil {
		return false
	}
	sealed, known := l.sealed.get(name, 0)
	return known && sealed
}

// take returns the record that the look has read of a job that the scan met,
// if the record is still the one that the scan's listing names.
func (l *sealedPoolLook) take(object ObjectMeta) (StoredObject, bool) {
	if l == nil {
		return StoredObject{}, false
	}
	stored, ok := l.handed[object.Name]
	delete(l.handed, object.Name)
	return stored, ok && stored.Generation == object.Generation
}

// lookForSealedPoolJobs goes through the stored Pool jobs, once in an
// interval, and starts a pass over each sealed one that is due. It goes on
// from the place where the last look stopped, so that jobs that are due again
// every time cannot keep the ones behind them from being reached. When it
// stops, and what that means for its interval, is as for the scan:
//
//   - When no worker is free before it begins, its interval is not used up,
//     and the next tick looks.
//   - When its time is over, for which the tick waits, the next tick goes on
//     with it.
//   - When it gives away the last free worker, its interval is used up. So
//     sealed jobs have the first choice of the free workers once in an
//     interval, and all other work has it at the ticks in between.
//
// It reports whether the next tick has to look, whatever the interval says.
func (s *Service) lookForSealedPoolJobs(ctx context.Context) (goesOn bool) {
	look := s.auctionWorker.sealedLook
	if look == nil {
		return false
	}
	interval := defaultAuctionScanInterval
	if s.auction != nil {
		interval = s.auction.ScanInterval
	}
	began := s.now()
	if !look.last.IsZero() && began.Sub(look.last) < interval {
		return false
	}
	if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
		return true
	}
	look.begin()
	stopAt, dealtWithOne := began.Add(auctionScanTimeLimit), false
	look.walk.run(ctx, func(ctx context.Context, _ string, object ObjectMeta) bool {
		if dealtWithOne && !s.now().Before(stopAt) {
			goesOn = true
			return false
		}
		if s.auctionWorker.isPoolFull() {
			return false
		}
		dealtWithOne = true
		return s.lookAtPoolJob(ctx, look, object)
	})
	if !goesOn {
		look.last = began
	}
	return goesOn
}

// lookAtPoolJob deals with one listed job. It reports false when no worker was
// free for it, and the look has to stop there. A record that cannot be read,
// or not by this image, is passed over until the next look: it does not hold
// up the others.
func (s *Service) lookAtPoolJob(ctx context.Context, look *sealedPoolLook, object ObjectMeta) bool {
	batchID, ok := auctionBatchIDFromActiveObject(object.Name)
	if !ok || s.auctionWorker.isInFlight(batchID) {
		return true
	}
	if sealed, known := look.sealed.get(object.Name, 0); known && !sealed {
		return true
	}
	stored, err := s.store.Get(ctx, object.Name)
	if err != nil {
		return true
	}
	// The envelope says which schema the record has. Only that of sealed jobs
	// is loaded here, with its manifest and the look for a marker.
	if envelope, ok := format3.ParseEnvelope(stored.Data); !ok || envelope.Schema != sealedfmt.RecordSchema {
		look.leaveToScan(object.Name, stored)
		return true
	}
	aj, err := s.loadAuctionJob(ctx, stored, "")
	if err != nil || !sealedPoolJob(aj) {
		return true
	}
	look.sealed.put(object.Name, 0, true)
	return s.scanSealedPoolJob(storageContext(ctx, aj.storage), stored, aj)
}
