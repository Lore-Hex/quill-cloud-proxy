package batch

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The grants of a sealed Pool job (docs/design/sealed-pool-orders.md,
// "Running"). They are worked off by the code and in the order of an ordinary
// Pool job's (resumeAuctionGrants, claimAndRunAuctionGrants). What is different
// for a sealed job is here: how its items' states are read, what an item's
// sends are asked, and how its answers are stored.

var (
	// errAuctionGrantLost refuses a send for an item of a sealed job once the
	// claim on the grant that the item runs under is not held any more.
	errAuctionGrantLost = errors.New("batch: the claim on the item's grant has ended")
	// errSealedPoolNotSettled says that the book's answer to a settlement does
	// not say that this grant is settled, so that nothing is known of it.
	errSealedPoolNotSettled = errors.New("batch: the answer to a settlement does not say that its grant is settled")
)

// work goes on with a job whose order is registered: with the grants that its
// record lists, and then with those that the book has for it. From the job's
// deadline on it brings the order to its end. It reports whether the job has
// nothing more to wait for: every grant is settled, and either every item has an
// answer or the order has ended.
//
// A pass that begins at the deadline or later asks the book to cancel the order
// before it asks for anything else (design, "The end", 15). No pass gets any
// further than a settlement that stays undecided, and until the order is
// cancelled the book can go on matching it. A pass that the deadline comes in
// asks once it has worked off what it has, or, when it breaks off before that,
// before it lets the job go (leavesOrder).
func (p *sealedPoolPass) work(ctx context.Context) (bool, error) {
	s := p.service
	job, _ := p.lease.snapshot()
	atDeadline := func() bool { return s.storage.custody().Unix() >= job.ExpiresAt }
	if atDeadline() {
		p.askToCancel(ctx, job)
	}
	states, err := p.loadStates(ctx, job)
	if err != nil {
		return false, err
	}
	pending := pendingAuctionIndexes(states)
	var input auctionEncryptedPayload
	if len(pending) > 0 {
		opened, err := p.openInput(ctx)
		if err != nil {
			return false, err
		}
		input = *opened
	}
	if _, err := s.resumeAuctionGrants(ctx, p.endWork, p.lease, job, input, states, &pending); err != nil {
		return false, err
	}
	if _, err := s.claimAndRunAuctionGrants(ctx, p.endWork, p.lease, job, input, states, &pending, true); err != nil {
		return false, err
	}
	if len(pending) == 0 || !atDeadline() {
		return len(pending) == 0, nil
	}
	return p.endOrder(ctx, job, input, states, &pending)
}

// askToCancel asks the book to cancel the job's order, so that it matches
// nothing more for it, and keeps what came of it. Nothing waits for a
// cancellation that the book refuses or does not answer: it asks for the
// owner's key there, which can be gone, and a claim or a settlement needs none.
func (p *sealedPoolPass) askToCancel(ctx context.Context, job auctionJob) {
	answer, err := p.service.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{
		OrderID: job.OrderID, APIKeyLookupHash: job.OwnerLookupHash,
	})
	p.orderEnded = auctionOrderCancelEnded(job.OrderID, answer, err)
	p.cancelAsked, p.cancelErr = true, err
}

// leavesOrder reports whether a pass that ended with err would let the job go
// with an order that it has not asked the book to cancel, although the job's
// deadline has come: it broke off somewhere, or waits for a settlement. job is the
// record as it is then. A job that is ending has a request of its own
// (cancelOrder), and a late pass asks the book for nothing.
func (p *sealedPoolPass) leavesOrder(job auctionJob, err error) bool {
	s := p.service
	return (err != nil || p.again) && !p.cancelAsked && !p.late && s.auction != nil &&
		job.State == auctionStateRegistered && job.Ending == nil &&
		s.storage.custody().Unix() >= job.ExpiresAt
}

// endOrder brings the order of a job to its end once the job's deadline has
// come (design, "The end", 15). The book is asked to cancel it, unless this
// pass has asked already, and what it has matched is worked off as at the
// deadline of an ordinary Pool job (endAuctionGrants), whatever came of the
// cancellation. It reports whether the job can be finished: no item is open any
// more, or the book says that the order has ended and that none of its work is
// under a grant.
func (p *sealedPoolPass) endOrder(ctx context.Context, job auctionJob, input auctionEncryptedPayload, states []auctionItemState, pending *[]int) (bool, error) {
	s := p.service
	if !p.cancelAsked {
		p.askToCancel(ctx, job)
	}
	if _, err := s.claimAndRunAuctionGrants(ctx, p.endWork, p.lease, job, input, states, pending, false); err != nil {
		return false, err
	}
	switch {
	case len(*pending) == 0 || isAuctionOrderNotFound(p.cancelErr):
		return true, nil
	case p.cancelErr != nil:
		return false, auctionPoolError{p.cancelErr}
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

// startSealedPoolGrantRenewer renews the claim on a grant of a sealed job, when
// a claim that was sent at claimSentAt was answered with the grant.
//
// The book answers a claim with the grants that it gave out before as well, and
// does not extend them: when its first answer was lost, a claim is older than
// the call that brought it. So nothing starts under the grant before the book
// has confirmed one renewal, which is sent at once. The book's own clock says
// whether the claim still stood then, and a renewal gives it a whole lease from
// a moment that is not before the renewal was sent. The claim counts from that
// sending, as it does with every later renewal, and no clock is compared with
// another one.
//
// A renewal that the book does not answer is sent again after the usual delay.
// When it refuses one, or the time of a claim as young as claimSentAt is over,
// the claim is lost.
func (s *Service) startSealedPoolGrantRenewer(ctx context.Context, batchID, grantID string, claimSentAt time.Time) *auctionGrantRenewer {
	return s.startGrantRenewer(ctx, batchID, grantID, claimSentAt, false)
}

// loadStates reads the answers that the job's record names
// (loadSealedPoolStates) and returns the state of each item. An item whose
// answer the store says it does not have any more is marked as gone, and counts
// for nothing from then on. The pass writes a line when it finds that, once for
// each of them.
func (p *sealedPoolPass) loadStates(ctx context.Context, job auctionJob) ([]auctionItemState, error) {
	states, missing, err := p.service.loadSealedPoolStates(ctx, job)
	if err != nil || len(missing) == 0 {
		return states, err
	}
	runs, err := decodeAuctionKeptResults(job.KeptResults, job.RequestCounts.Total)
	if err != nil {
		return nil, err
	}
	var found []int
	for _, index := range missing {
		states[index] = auctionItemState{gone: true, run: runs[index]}
		if _, known := slices.BinarySearch(p.gone, index); !known {
			found = append(found, index)
		}
	}
	p.gone = missing
	if len(found) > 0 {
		p.service.logf("batch.sealed_answer_gone id=%q count=%d first_index=%d level=error", job.ID, len(found), found[0])
	}
	return states, nil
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
// and reads the clock last, so that no wait follows it.
func (s *Service) sealedPoolItemContext(ctx context.Context, op *storageOperation, index int, renewer *auctionGrantRenewer) (context.Context, *sealedPoolItem) {
	item := &sealedPoolItem{}
	held := alsoAllowed(sealedItemContext(ctx, op, op.job.batchID, int64(index)), func() error {
		if !renewer.heldBy(s.now) {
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
