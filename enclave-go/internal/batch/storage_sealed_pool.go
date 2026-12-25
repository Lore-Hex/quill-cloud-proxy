package batch

import (
	"context"
	"slices"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// Sealed Pool jobs (docs/design/sealed-pool-orders.md).

// sealedPoolContext reports whether a verified context is a sealed Pool job
// of schema 2 with its seal and with terms of the first version.
func sealedPoolContext(job *heldJob) bool {
	return job.schema == sealedfmt.RecordSchema && job.sealed && job.seal != nil &&
		job.manifest.Kind == format3.KindPool && sealedPoolTerms(job.manifest.Pool)
}

// sealedPoolJob reports whether a Pool job that a worker or a caller loaded
// is a sealed one. A record says so only after it was checked against its
// manifest, so a job without a storage operation is never sealed.
func sealedPoolJob(aj auctionJob) bool {
	return aj.storage != nil && aj.storage.job != nil && sealedPoolContext(aj.storage.job)
}

// The two bounds of a sealed Pool job after its order's life (design, "The
// end"): until the first a portion may still be brought to its end and
// settled, and the second is H, the hard end.
const (
	sealedPoolDeadlineMarginSeconds int64 = 60 * 60
	sealedPoolEndMarginSeconds      int64 = 25 * 60 * 60
)

// newSealedPoolJob is the first record of a sealed Pool job, the one whose
// write accepts the job: an ordinary Pool job's with an order that is not
// registered yet, marked as sealed and with its hard end. The order's id
// follows from the batch's, as an ordinary job's does.
func newSealedPoolJob(id, ownerHash string, req CreateRequest, now time.Time) auctionJob {
	aj := newAuctionJob(id, auctionOrderIDForBatch(id), ownerHash, req, now)
	end := aj.CreatedAt + int64(aj.LifetimeSeconds) + sealedPoolEndMarginSeconds
	aj.Sealed, aj.EndBound = true, &end
	return aj
}

// sealedPoolEnding is the decision that a sealed Pool job ends, in the job's
// active record (design, "The end"). The first write that says so stands, and
// every later worker finishes the job by it. The job's status is finalizing
// from then on, whatever its order's state is, and until the summary exists.
type sealedPoolEnding struct {
	// Status is the status that the summary will have.
	Status string `json:"status"`
	// Code is the code of the error answer of every item without an answer.
	Code string `json:"code"`
	// Selected says that the record names an answer for every item and holds
	// the summary's counts and usage, and that none of them changes any more.
	Selected bool `json:"selected,omitempty"`
}

// validSealedPoolEnding reports whether a record's decision to end, if it has
// one, has its form. Only a sealed job has one.
func validSealedPoolEnding(aj auctionJob) bool {
	if aj.Ending == nil {
		return true
	}
	switch aj.Ending.Status {
	case StatusCompleted, StatusFailed, StatusExpired:
	default:
		return false
	}
	if !aj.Sealed || aj.Status != StatusFinalizing || aj.Ending.Code == "" {
		return false
	}
	if !aj.Ending.Selected {
		return true
	}
	runs, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
	return err == nil && !slices.Contains(runs, "") && aj.Usage != nil &&
		aj.RequestCounts.Completed+aj.RequestCounts.Failed == aj.RequestCounts.Total
}

// sealedPoolManifest is the manifest of that job, whose fields the record
// repeats.
func sealedPoolManifest(aj auctionJob, epoch format3.EpochID, seal sealedfmt.ManifestSeal) sealedfmt.Manifest {
	return sealedfmt.Manifest{
		BatchID: aj.ID, Kind: format3.KindPool, Sealed: true, Owner: aj.OwnerLookupHash,
		Endpoint: aj.Endpoint, Model: aj.Model, Count: int64(aj.RequestCounts.Total),
		CreatedAt:     aj.CreatedAt,
		DeadlineBound: aj.CreatedAt + int64(aj.LifetimeSeconds) + sealedPoolDeadlineMarginSeconds,
		Epoch:         epoch,
		Pool: &format3.PoolTerms{
			OrderID: aj.OrderID, Grade: aj.Grade, LimitBPS: int64(aj.LimitBPS),
			LifetimeSeconds: int64(aj.LifetimeSeconds), OnDeadline: aj.OnDeadline,
			MinPrivacy: aj.MinPrivacy, MaxPrice: aj.MaxPrice, FinishWithin: aj.FinishWithin,
			Instant: aj.Instant,
		},
		EndBound: aj.CreatedAt + int64(aj.LifetimeSeconds) + sealedPoolEndMarginSeconds,
		Seal:     &seal,
	}
}

// startSealedPoolJob starts the work on a sealed Pool job whose first record
// this gateway has just written, or has found after a write of its own that was
// not acknowledged, and does not wait for it. The scan of any worker would find the
// job too, so nothing is lost when no worker is free here. The record is read
// again: the create's operation is not a worker's. When another worker has the
// job by then, its lease keeps this one away.
func (s *Service) startSealedPoolJob(stored StoredObject, aj auctionJob) {
	if s.auctionWorker == nil {
		return
	}
	s.auctionWorker.inFlightMu.Lock()
	ctx := s.auctionWorker.workerCtx
	s.auctionWorker.inFlightMu.Unlock()
	s.startAuctionPass(ctx, aj.ID, func(runCtx context.Context) {
		current, err := s.store.Get(runCtx, stored.Name)
		if err != nil {
			return
		}
		loaded, err := s.loadAuctionJob(runCtx, current, "")
		if err != nil || !sealedPoolJob(loaded) {
			return
		}
		// A gateway that is being replaced places the order. A job that
		// another gateway has begun by now is left to the others.
		begun := loaded.State != auctionStateRegistering || loaded.LeaseOwner != "" || loaded.NextAttemptAt != 0
		if begun && s.draining() {
			return
		}
		s.runSealedPoolJob(runCtx, current, loaded)
	})
}

// The worker's two ways to a sealed Pool job. The ordinary paths of the
// Pool's worker (the sweep of registrations, the deadline, giving up and
// finishing) never take one: a sealed job was accepted by its record, and it
// ends with signed answers and a signed summary or with a marker.

// scanSealedPoolJob starts a pass over a sealed Pool job that the scan of the
// active jobs found, if one is due. It reports false when it could not,
// because no worker was free or the scan was stopped, as scanAuctionObject
// does. When it gives the job a worker, the ready orders come before the next
// scan (readyFirst).
func (s *Service) scanSealedPoolJob(ctx context.Context, stored StoredObject, aj auctionJob) bool {
	started, dealtWith := s.startDueSealedPoolJob(ctx, stored, aj)
	if started {
		s.auctionWorker.readyFirst = true
	}
	return dealtWith
}

// startDueSealedPoolJob starts a pass over a stored sealed Pool job, if one
// is due. started tells whether the job was given a worker. dealtWith is false
// when no worker was free for it, or none is given any more.
func (s *Service) startDueSealedPoolJob(ctx context.Context, stored StoredObject, aj auctionJob) (started, dealtWith bool) {
	if !s.sealedPoolJobDue(aj) {
		return false, true
	}
	status := s.tryStartAuctionBatch(ctx, aj.ID, func(runCtx context.Context) {
		s.runSealedPoolJob(runCtx, stored, aj)
	})
	return status == auctionStartStarted, status != auctionStartPoolFull && status != auctionStartContextDone
}

// sealedPoolOrderReady makes a pass over a sealed Pool job whose order the
// book lists as one that has work. It runs on a worker already.
func (s *Service) sealedPoolOrderReady(ctx context.Context, stored StoredObject, aj auctionJob) {
	s.runSealedPoolJob(ctx, stored, aj)
}
