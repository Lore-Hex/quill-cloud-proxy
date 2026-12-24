package batch

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The grants of a sealed Pool job (docs/design/sealed-pool-orders.md,
// "Running"). They are worked off by the code and in the order of an ordinary
// Pool job's (resumeAuctionGrants, claimAndRunAuctionGrants). What is different
// for a sealed job is here: how its items' states are read, what an item's
// sends are asked, and how its answers are stored.

// errAuctionGrantLost refuses a send for an item of a sealed job once the
// claim on the grant that the item runs under is not held any more.
var errAuctionGrantLost = errors.New("batch: the claim on the item's grant has ended")

// work goes on with a job whose order is registered: with the grants that its
// record lists, and then with those that the book has for it. From the job's
// deadline on it brings the order to its end. It returns the states of the
// job's items, and whether the job has nothing more to wait for: every grant is
// settled, and either every item has an answer or the order has ended.
func (p *sealedPoolPass) work(ctx context.Context) (states []auctionItemState, ended bool, err error) {
	s := p.service
	job, _ := p.lease.snapshot()
	if states, err = p.loadStates(ctx, job); err != nil {
		return nil, false, err
	}
	pending := pendingAuctionIndexes(states)
	var input auctionEncryptedPayload
	if len(pending) > 0 {
		opened, err := p.openInput(ctx)
		if err != nil {
			return nil, false, err
		}
		input = *opened
	}
	if _, err := s.resumeAuctionGrants(ctx, p.endWork, p.lease, job, input, states, &pending); err != nil {
		return nil, false, err
	}
	if _, err := s.claimAndRunAuctionGrants(ctx, p.endWork, p.lease, job, input, states, &pending, true); err != nil {
		return nil, false, err
	}
	if len(pending) == 0 || s.storage.custody().Unix() < job.ExpiresAt {
		return states, len(pending) == 0, nil
	}
	ended, err = p.endOrder(ctx, job, input, states, &pending)
	return states, ended, err
}

// endOrder brings the order of a job to its end once the job's deadline has
// come (design, "The end", 15). The book is asked to cancel it, so that it
// matches nothing more for it, and what it has matched is worked off as at the
// deadline of an ordinary Pool job (endAuctionGrants). That does not depend on
// the cancellation: the book asks for the owner's key there, which can be gone,
// and a claim needs none. It reports whether the job can be finished: no item is
// open any more, or the book says that the order has ended and that none of its
// work is under a grant.
func (p *sealedPoolPass) endOrder(ctx context.Context, job auctionJob, input auctionEncryptedPayload, states []auctionItemState, pending *[]int) (bool, error) {
	s := p.service
	answer, canceled := s.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{
		OrderID: job.OrderID, APIKeyLookupHash: job.OwnerLookupHash,
	})
	p.orderEnded = auctionOrderCancelEnded(job.OrderID, answer, canceled)
	if _, err := s.claimAndRunAuctionGrants(ctx, p.endWork, p.lease, job, input, states, pending, false); err != nil {
		return false, err
	}
	switch {
	case len(*pending) == 0 || isAuctionOrderNotFound(canceled):
		return true, nil
	case canceled != nil:
		return false, auctionPoolError{canceled}
	}
	status, err := s.auctionOrderStatus(ctx, job)
	if err != nil {
		return false, auctionPoolError{err}
	}
	if reason := auctionDeadlineWaitReason(status); reason != "" {
		s.logAuctionDeadlineWait(job, status, reason)
		return false, errAuctionDeadlineWait
	}
	return true, nil
}

// loadStates reads the answers that the job's record names
// (loadSealedPoolStates) and returns the state of each item. An item whose
// answer the store says it does not have any more is marked as gone.
func (p *sealedPoolPass) loadStates(ctx context.Context, job auctionJob) ([]auctionItemState, error) {
	states, missing, err := p.service.loadSealedPoolStates(ctx, job)
	if err != nil || len(missing) == 0 {
		return states, err
	}
	runs, err := decodeAuctionKeptResults(job.KeptResults, job.RequestCounts.Total)
	if err != nil {
		return nil, err
	}
	for _, index := range missing {
		states[index] = auctionItemState{gone: true, run: runs[index]}
	}
	return states, nil
}

// logGoneSealedAnswers writes a line when answers that a job's record names are
// gone at the moment at which the numbers of a grant are fixed, or, without a
// grant, the job's one answer for each item. They count for nothing in either.
func (s *Service) logGoneSealedAnswers(id, grantID string, states []auctionItemState) {
	count, first := 0, 0
	for index, state := range states {
		if state.gone {
			if count == 0 {
				first = index
			}
			count++
		}
	}
	if count > 0 {
		s.logf("batch.sealed_answer_gone id=%q grant_id=%q count=%d first_index=%d level=error", id, grantID, count, first)
	}
}

// sealedPoolItem is one run of an item of a sealed Pool job under a grant. It
// remembers whether the check before a send refused one.
type sealedPoolItem struct{ refused atomic.Bool }

// refusedBy reports whether the run ended because a send was refused, the first
// one or a later one. err is what the run returned. An item of an ordinary job
// has no sealedPoolItem, and nothing is refused this way.
func (i *sealedPoolItem) refusedBy(err error) bool {
	return i != nil && (i.refused.Load() || errors.Is(err, errSealedTooLateToStart))
}

// sealedPoolItemContext is the context in which one item of a sealed Pool job
// runs under a grant: a sealed item's (sealedItemContext), with one question
// more before each send, the first and every later one: whether the claim on
// the grant is still held. It comes after what the job's operation is asked,
// so that no wait follows it.
func (s *Service) sealedPoolItemContext(ctx context.Context, op *storageOperation, index int, renewer *auctionGrantRenewer) (context.Context, *sealedPoolItem) {
	item := &sealedPoolItem{}
	held := alsoAllowed(sealedItemContext(ctx, op, op.job.batchID, int64(index)), func() error {
		if !renewer.heldAt(s.now()) {
			return errAuctionGrantLost
		}
		return nil
	})
	return sendcheck.With(held, func() error {
		err := sendcheck.Check(held)
		if err != nil {
			item.refused.Store(true)
		}
		return err
	}), item
}

// sealedPoolItemStore is what stores the answers of a sealed job's items, in
// the place of storeAuctionItemCheckpoint. An answer that the store did not take
// leaves its item open, as an ordinary job's does. An operation that has stopped
// ends the pass.
func (s *Service) sealedPoolItemStore(op *storageOperation) func(context.Context, string, int, string, Result, string, auctionCappedTokens) (auctionItemState, error) {
	return func(ctx context.Context, _ string, index int, run string, result Result, grantID string, capped auctionCappedTokens) (auctionItemState, error) {
		state, err := s.storeSealedPoolAnswerAgain(ctx, op, index, run, result, grantID, capped)
		if err != nil && op.stoppedError() == nil {
			err = fmt.Errorf("%w: %w", errAuctionResultWrite, err)
		}
		return state, err
	}
}
