package batch

import (
	"context"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// The look for sealed Pool jobs that are due (docs/design/sealed-pool-orders.md,
// "The end", 17). In a tick that the book has answered, the scan of the stored
// jobs finds them together with the ordinary ones. A tick that the book did
// not answer has no scan, because an ordinary job has nothing to do without the
// book, and a scan that cannot list the jobs finds none and begins at the
// beginning the next time. A sealed job has an end of its own, whatever the
// book says. So such ticks look for sealed jobs, and a gateway without the
// Pool's clients does nothing else.

// sealedPoolLookRemembered: this many jobs are remembered as ordinary ones.
const sealedPoolLookRemembered = 10000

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
	// ordinary has the records that a look has read as those of ordinary jobs,
	// each at the generation it was read at. A record that is written again is
	// read again: what stands there may be another job's by then.
	ordinary *heldRemembered[struct{}]
}

func newSealedPoolLook(store heldLister) *sealedPoolLook {
	return &sealedPoolLook{
		walk:     &heldWalk{store: store, prefixes: []string{auctionActivePrefix}},
		ordinary: newHeldRemembered[struct{}](sealedPoolLookRemembered),
	}
}

// lookForSealedPoolJobs goes through the stored Pool jobs, once in the scan's
// interval, and starts a pass over each sealed one that is due. It goes on
// from the place where the last look stopped, so that jobs that are due again
// every time cannot keep the ones behind them from being reached. When it
// stops, and what that means for its interval, is as for the scan:
//
//   - When no worker is free before it begins, its interval is not used up,
//     and the next tick looks.
//   - When its time is over, for which the tick waits, the next tick goes on
//     with it.
//   - When it gives away the last free worker, its interval is used up.
//
// until, unless it is zero, is when the book is asked again: a read that is on
// its way then is given up. Only one that waits for the store's sign-in to be
// renewed cannot be, and the look ends as soon as that has ended. The job of such
// a read is not finished, and the next look begins with it, so that none is left
// out because its turn comes late every time. When it was the first one after a
// question (afterPoll), it had all the time that there is between two questions.
// Then it is passed over, so that one that cannot be read does not hold up the
// others.
//
// It reports whether the next tick has to look, whatever the interval says.
func (s *Service) lookForSealedPoolJobs(ctx context.Context, until time.Time, afterPoll bool) (goesOn bool) {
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
	stopAt, reads := began.Add(auctionScanTimeLimit), ctx
	if !until.IsZero() {
		var cancel context.CancelFunc
		reads, cancel = context.WithTimeout(ctx, until.Sub(began))
		defer cancel()
	}
	over := func() bool { return !until.IsZero() && !s.now().Before(until) }
	dealtWithOne := false
	look.walk.run(reads, func(reads context.Context, _ string, object ObjectMeta) bool {
		if dealtWithOne && (over() || !s.now().Before(stopAt)) {
			goesOn = true
			return false
		}
		if s.auctionWorker.isPoolFull() {
			return false
		}
		hadAllTheTime := afterPoll && !dealtWithOne
		dealtWithOne = true
		// As in scanAuctionObjects, a job that this code fails on is passed over.
		dealtWith := true
		panicguard.Step("sealed_pool_scan", "", func() { dealtWith = s.lookAtPoolJob(ctx, reads, look, object) })
		return dealtWith && (hadAllTheTime || !over())
	})
	if over() {
		goesOn = true
	}
	if !goesOn {
		look.last = began
	}
	return goesOn
}

// lookBeforeNextPoll looks for sealed jobs in a tick where no scan finds them,
// and returns how long after it the next tick comes. The book is asked again at
// nextPoll, or right after the look when that could not end in time. A look that
// has to go on does so before that, in ticks that do not ask the book. afterPoll
// says that this tick has asked it.
func (s *Service) lookBeforeNextPoll(ctx context.Context, nextPoll time.Time, afterPoll bool) time.Duration {
	goesOn := !s.auctionWorker.isPoolFull() && s.lookForSealedPoolJobs(ctx, nextPoll, afterPoll)
	wait := max(nextPoll.Sub(s.now()), 0)
	if goesOn && wait > s.auction.LivePollInterval {
		s.auctionWorker.quietUntil = nextPoll
		return s.auction.LivePollInterval
	}
	return wait
}

// lookAtPoolJob deals with one listed job. It reports false when no worker was
// free for it, and the look has to stop there. It reports true for a record that
// cannot be read, or not by this image, and nothing is remembered of that one.
// reads is the context of the look's own reads; a pass that is started goes on
// after the look and has ctx.
func (s *Service) lookAtPoolJob(ctx, reads context.Context, look *sealedPoolLook, object ObjectMeta) bool {
	batchID, ok := auctionBatchIDFromActiveObject(object.Name)
	if !ok || s.auctionWorker.isInFlight(batchID) {
		return true
	}
	if _, ordinary := look.ordinary.get(object.Name, object.Generation); ordinary {
		return true
	}
	stored, err := s.store.Get(reads, object.Name)
	if err != nil {
		return true
	}
	envelope, held := format3.ParseEnvelope(stored.Data)
	if held && envelope.Schema == sealedfmt.RecordSchema {
		// Only a record of this schema, that of sealed jobs, is loaded here,
		// with its manifest and the look for a marker.
		aj, err := s.loadAuctionJob(reads, stored, "")
		if err != nil || !sealedPoolJob(aj) {
			return true
		}
		_, dealtWith := s.startDueSealedPoolJob(storageContext(ctx, aj.storage), stored, aj)
		return dealtWith
	}
	if held && envelope.Schema == format3.RecordSchema || !held && ordinaryPoolRecord(stored.Data) {
		look.ordinary.put(object.Name, stored.Generation, struct{}{})
	}
	return true
}
