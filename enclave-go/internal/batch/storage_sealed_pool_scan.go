package batch

import (
	"context"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The look for sealed Pool jobs that are due (docs/design/sealed-pool-orders.md,
// "The end", 17). In a tick that the book has answered, the scan of the stored
// jobs finds them together with the ordinary ones. A tick that the book did
// not answer has no scan, because an ordinary job has nothing to do without the
// book. A sealed job has an end of its own, whatever the book says. So such a
// tick looks for sealed jobs, and a gateway without the Pool's clients does
// nothing else.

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
	// ordinary has the names of the records that a look has read as those of
	// ordinary jobs. An ordinary job never becomes a sealed one, so each of
	// them is read once.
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
// up the others, and nothing is remembered of it.
func (s *Service) lookAtPoolJob(ctx context.Context, look *sealedPoolLook, object ObjectMeta) bool {
	batchID, ok := auctionBatchIDFromActiveObject(object.Name)
	if !ok || s.auctionWorker.isInFlight(batchID) {
		return true
	}
	if _, ordinary := look.ordinary.get(object.Name, 0); ordinary {
		return true
	}
	stored, err := s.store.Get(ctx, object.Name)
	if err != nil {
		return true
	}
	envelope, held := format3.ParseEnvelope(stored.Data)
	if held && envelope.Schema == sealedfmt.RecordSchema {
		// Only a record of this schema, that of sealed jobs, is loaded here,
		// with its manifest and the look for a marker.
		aj, err := s.loadAuctionJob(ctx, stored, "")
		if err != nil || !sealedPoolJob(aj) {
			return true
		}
		return s.scanSealedPoolJob(storageContext(ctx, aj.storage), stored, aj)
	}
	ordinary := held && envelope.Schema == format3.RecordSchema
	if !held {
		// A gateway without held storage writes the job itself.
		_, err := decodeAuctionJob(stored.Data)
		ordinary = err == nil
	}
	if ordinary {
		look.ordinary.put(object.Name, 0, struct{}{})
	}
	return true
}
