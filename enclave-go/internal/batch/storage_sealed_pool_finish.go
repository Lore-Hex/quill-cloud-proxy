package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// Finishing a sealed Pool job (docs/design/sealed-pool-orders.md, "The end",
// 18 and 19). It is that of a sealed managed job with two writes of the active
// record before it, because a Pool item can have an answer of more than one
// run: the first decides that the job ends, and how, and the second names the
// one answer of each item with the totals. A worker that goes on after another
// one stopped goes on from what the record says, and signs what it says.

// sealedPoolMaxInteger is the largest number that a signed summary names.
const sealedPoolMaxInteger int64 = 1 << 53

// finish brings a job to its end, from whatever its record says was done
// before.
func (p *sealedPoolPass) finish(ctx context.Context) error {
	s := p.service
	job, _ := p.lease.snapshot()
	if job.Ending == nil || !job.Ending.Selected {
		if err := p.selectAnswers(ctx); err != nil {
			return err
		}
		job, _ = p.lease.snapshot()
	}
	if len(job.Grants) > 0 {
		// The line comes before the summary: when the key is lost between the
		// summary and the finished record, no worker can check the active
		// record any more, and none comes here again.
		s.logf("batch.hard_end id=%q kind=%s what=pool_grant_unsettled grants=%q level=error",
			p.op.job.batchID, p.op.job.manifest.Kind, sealedPoolUnsettled(job.Grants))
	}
	summary, wrote, err := s.writeSealedSummary(ctx, p.op, p.summaryOf(job), p.replaceSummary)
	if err != nil {
		return err
	}
	if wrote {
		// Only the instance whose write of the summary succeeded says that
		// the job ended, as for a managed job.
		s.logf("batch.final id=%q status=%s completed=%d failed=%d", p.op.job.batchID, summary.Status, summary.Completed, summary.Failed)
	}
	return p.finishFrom(ctx, summary)
}

// selectAnswers writes the decision, if the record has none, gives every item
// without a kept answer an error answer, and writes the selection. All three go
// by one look at the stored answers, right before the decision. What the pass
// knew of them before does not count: an answer can be gone since its grant was
// closed, and a summary that names it could not be read.
func (p *sealedPoolPass) selectAnswers(ctx context.Context) error {
	job, _ := p.lease.snapshot()
	states, err := p.loadStates(ctx, job)
	if err != nil {
		return err
	}
	var pending []int
	for index := range states {
		if !states[index].finished {
			pending = append(pending, index)
		}
	}
	if job.Ending == nil {
		status := StatusCompleted
		if len(pending) > 0 {
			status = StatusExpired
		}
		if err := p.lease.update(ctx, sealedPoolEnds(status, sealedNotRunCode)); err != nil {
			return err
		}
		job, _ = p.lease.snapshot()
	}
	p.cancelOrder(ctx, *job.Ending)
	if err := p.storeErrorAnswers(ctx, pending, states, job.Ending.Code); err != nil {
		return err
	}
	return p.lease.update(ctx, sealedPoolSelects(states))
}

// sealedPoolSelects is the change of a job's record that names the answer of
// every item, with the summary's counts and usage. states has a finished one
// for each item. The grants that are not settled stay as unresolved, each with
// the numbers that it is to be settled for: those of its close, or, for one
// that was still open, those of the answers that the record names for it.
func sealedPoolSelects(states []auctionItemState) func(*auctionJob) {
	kept := encodeAuctionKeptResults(states)
	failed := 0
	for _, state := range states {
		if state.failed {
			failed++
		}
	}
	return func(aj *auctionJob) {
		ending := *aj.Ending
		ending.Selected = true
		aj.Ending = &ending
		aj.KeptResults = kept
		aj.RequestCounts.Completed, aj.RequestCounts.Failed = len(states)-failed, failed
		aj.Usage = sealedPoolUsage(states, aj.GrantCostMicrodollars)
		grants := slices.Clone(aj.Grants)
		for i := range grants {
			if grants[i].Settle == nil {
				numbers := settleNumbersForGrant(states, grants[i].ID)
				grants[i].Settle = &numbers
			}
			grants[i].State = auctionGrantStateUnresolved
		}
		aj.Grants = grants
	}
}

// sealedPoolUsage is the usage of a job's selected answers, each counted once,
// and what the book confirmed for the job's grants. The create bounds what the
// items can add up to and the registration what the grants can; a number of
// the book that is above all that does not keep the job from its summary.
func sealedPoolUsage(states []auctionItemState, grantCostMicrodollars int64) *Usage {
	usage := aggregateAuctionUsage(states, grantCostMicrodollars, true)
	return sealedFinishedUsage(sealedfmt.Usage{
		PromptTokens:     min(int64(usage.PromptTokens), sealedPoolMaxInteger),
		CompletionTokens: min(int64(usage.CompletionTokens), sealedPoolMaxInteger),
		CostMicrodollars: min(grantCostMicrodollars, sealedPoolMaxInteger),
	})
}

// summaryOf is the summary of a job whose record names the selection. Apart
// from the time it is made at, it says what the record says, so every worker
// makes the same one.
func (p *sealedPoolPass) summaryOf(job auctionJob) sealedfmt.Summary {
	held := p.op.job
	finalizedAt := p.service.storage.custody().Unix()
	kept := make([]sealedfmt.Kept, len(job.KeptResults))
	for i, entry := range job.KeptResults {
		kept[i] = sealedfmt.Kept{Run: entry.Run, Items: entry.Items}
	}
	return sealedfmt.Summary{
		BatchID:     held.batchID,
		HeaderHash:  held.seal.HeaderHash,
		Epoch:       held.epoch,
		Status:      job.Ending.Status,
		Count:       held.manifest.Count,
		Completed:   int64(job.RequestCounts.Completed),
		Failed:      int64(job.RequestCounts.Failed),
		CreatedAt:   held.manifest.CreatedAt,
		FinalizedAt: finalizedAt,
		EndedAt:     min(finalizedAt, held.endBound),
		Usage: sealedfmt.Usage{
			PromptTokens:     int64(job.Usage.PromptTokens),
			CompletionTokens: int64(job.Usage.CompletionTokens),
			CostMicrodollars: min(job.GrantCostMicrodollars, sealedPoolMaxInteger),
		},
		Kept: kept,
	}
}

// cancelOrder asks the book to cancel an order that may still stand once the
// job is ending: one whose registration was not confirmed, or one that has
// more to be filled than the job has items left. The end does not wait for the
// answer, and an order that is not cancelled ends with its life.
func (p *sealedPoolPass) cancelOrder(ctx context.Context, ending sealedPoolEnding) {
	if p.late || p.orderEnded || p.service.auction == nil || ending.Code == sealedPoolBalanceCode {
		return
	}
	s, m := p.service, p.op.job.manifest
	p.canceling.Add(1)
	go func() {
		defer p.canceling.Done()
		defer panicguard.Catch("sealed_pool_cancel", "", nil)
		answer, err := s.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{
			OrderID: m.Pool.OrderID, APIKeyLookupHash: m.Owner,
		})
		s.logf("batch.auction_order_canceled id=%q order_id=%q ended=%t", m.BatchID, m.Pool.OrderID, auctionOrderCancelEnded(m.Pool.OrderID, answer, err))
	}()
}

// storeErrorAnswers gives each of the pending items the job's error answer,
// under one run of this worker, and puts its state into states. The input is
// opened for the custom_id that every answer carries, and for nothing else.
func (p *sealedPoolPass) storeErrorAnswers(ctx context.Context, pending []int, states []auctionItemState, code string) error {
	if len(pending) == 0 {
		return nil
	}
	input, err := p.openInput(ctx)
	if err != nil {
		return err
	}
	s, run := p.service, p.lease.nextRunName()
	message := sealedPoolErrorMessage(code)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	indexes := make(chan int)
	var workers sync.WaitGroup
	for range min(max(1, s.concurrency), len(pending)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer panicguard.Catch("sealed_pool_answers", "", func(err error) { cancel(err) })
			for index := range indexes {
				customID := input.Requests[index].CustomID
				state, err := s.storeSealedPoolAnswerAgain(ctx, p.op, index, run, Result{
					ID:       resultID(p.op.job.batchID, customID),
					CustomID: customID,
					Error:    map[string]any{"code": code, "message": message},
				}, "", auctionCappedTokens{})
				if err != nil {
					cancel(err)
					continue
				}
				states[index] = state
			}
		}()
	}
	for _, index := range pending {
		select {
		case indexes <- index:
			continue
		case <-ctx.Done():
		}
		break
	}
	close(indexes)
	workers.Wait()
	return context.Cause(ctx)
}

// storeSealedPoolAnswerAgain is storeSealedPoolAnswer, made again when the
// store did not answer, as an ordinary Pool job's result is.
func (s *Service) storeSealedPoolAnswerAgain(ctx context.Context, op *storageOperation, index int, run string, result Result, grantID string, capped auctionCappedTokens) (auctionItemState, error) {
	store := func(ctx context.Context) (state auctionItemState, err error) {
		err = panicguard.Try("sealed_pool_answer", "", func() (err error) {
			state, err = s.storeSealedPoolAnswer(ctx, op, index, run, result, grantID, capped)
			return err
		})
		return state, err
	}
	state, err := store(ctx)
	if err == nil || op.stoppedError() != nil || ctx.Err() != nil {
		return state, err
	}
	return repeatUnanswered(ctx, s, store)
}

// sealedPoolErrorMessage is the text beside the code of an item that has no
// answer of its own. The bytes of a sealed create are used up with its job, so
// a caller that wants the items to run seals them again.
func sealedPoolErrorMessage(code string) string {
	switch code {
	case sealedNotRunCode:
		return "The batch ended without an answer for this item."
	case sealedPoolBalanceCode:
		return "The account did not have enough credit for the batch's Pool order. No item ran and nothing was charged. " +
			"After adding credit, seal the requests again and create a new batch."
	default:
		return "The Pool did not take the batch's order. No item ran and nothing was charged. " +
			"To try again, seal the requests again and create a new batch."
	}
}

// finishFrom completes a job from its stored summary: the finished record, the
// input, and the active record, last (clearFinishedSealed).
func (p *sealedPoolPass) finishFrom(ctx context.Context, summary sealedfmt.Summary) error {
	id := p.op.job.batchID
	if err := p.storeFinished(ctx, summary); err != nil {
		return err
	}
	err := p.service.clearFinishedSealed(ctx, auctionInputObjectName(id), auctionActiveJobName(id), p.stopHeartbeat, func() (int64, int64, time.Time) {
		active, generation, limit := p.lease.snapshotHeld()
		return generation, active.LeaseUntil, limit
	})
	p.finished = err == nil
	return err
}

// storeFinished stores the job's finished record, made from the summary. The
// grants that were not settled are known only from the active record that holds
// the summary's selection, and go from there into the finished one. Any other
// active record is a create's that came after the job was finished and cleaned
// up. It knows nothing of the grants, so the finished record that is there
// already stands as it is.
func (p *sealedPoolPass) storeFinished(ctx context.Context, summary sealedfmt.Summary) error {
	name := auctionTerminalJobName(p.op.job.batchID)
	active, _ := p.lease.snapshot()
	record := sealedPoolFinishedRecord(active, summary)
	if active.Ending == nil || !active.Ending.Selected || !reflect.DeepEqual(active.KeptResults, record.KeptResults) {
		record.Grants = nil
		if stands, err := p.finishedStands(ctx, name, record); stands || err != nil {
			return err
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return p.service.finishStoredRecord(ctx, name, encoded)
}

// sealedPoolUnsettled names grants with the numbers that they are to be settled
// for. A person settles them, and has them in the log also when no worker can
// check the active record any more.
func sealedPoolUnsettled(grants []auctionJobGrant) string {
	named := make([]string, len(grants))
	for i, grant := range grants {
		named[i] = fmt.Sprintf("%s delivered=%d input_tokens=%d cached_tokens=%d output_tokens=%d",
			grant.ID, grant.Settle.DeliveredQuantity, grant.Settle.InputTokens, grant.Settle.CachedTokens, grant.Settle.OutputTokens)
	}
	return strings.Join(named, ", ")
}

// finishedStands reports whether the finished record of this job and this
// summary is stored: under the job's manifest, and with all that record takes
// from the summary. What else it says is not looked at.
func (p *sealedPoolPass) finishedStands(ctx context.Context, name string, record auctionJob) (bool, error) {
	s, op := p.service, p.op
	stored, err := s.store.Get(ctx, name)
	if definitelyAbsent(stored, err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	there, err := s.loadAuctionJob(ctx, stored, "")
	if err != nil {
		if errors.As(err, new(*heldCheckError)) || errors.Is(err, errStorageInvalid) {
			// It is no record of this job. What becomes of it is decided
			// where a finished record is written.
			return false, nil
		}
		return false, err
	}
	if !sealedPoolJob(there) || there.storage.job.manifestHash != op.job.manifestHash || there.storage.job.epoch != op.job.epoch ||
		!sameSealedPoolEnd(there, record) {
		return false, nil
	}
	return true, op.checkLease()
}

// sameSealedPoolEnd reports whether two finished records say the same of the
// summary they were made from.
func sameSealedPoolEnd(a, b auctionJob) bool {
	end := func(j auctionJob) any {
		usage := *j.Usage
		// It is not stored: the stored cost is in dollars.
		usage.CostMicrodollars = 0
		return []any{j.Status, *j.FinalizedAt, j.RequestCounts, usage, j.KeptResults}
	}
	return a.Usage != nil && b.Usage != nil && a.FinalizedAt != nil && b.FinalizedAt != nil && reflect.DeepEqual(end(a), end(b))
}

// sealedPoolFinishedRecord is the finished record of a sealed Pool job, made
// from its active record and its stored summary, as sealedFinishedRecord makes
// a managed job's: all that the summary says is the summary's.
func sealedPoolFinishedRecord(active auctionJob, summary sealedfmt.Summary) auctionJob {
	finished := active
	finished.Status = summary.Status
	finalizedAt := summary.FinalizedAt
	finished.FinalizedAt = &finalizedAt
	finished.RequestCounts.Completed = int(summary.Completed)
	finished.RequestCounts.Failed = int(summary.Failed)
	finished.Usage = sealedFinishedUsage(summary.Usage)
	finished.KeptResults = make([]auctionKeptResults, len(summary.Kept))
	for i, kept := range summary.Kept {
		finished.KeptResults[i] = auctionKeptResults{Run: kept.Run, Items: kept.Items}
	}
	finished.Ending = nil
	finished.LeaseOwner = ""
	finished.LeaseUntil = 0
	finished.NextAttemptAt = 0
	finished.ExpiryAttempts = 0
	finished.Results = nil
	finished.Error = nil
	return finished
}
