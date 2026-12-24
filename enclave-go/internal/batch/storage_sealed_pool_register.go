package batch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The registration of a sealed Pool job's order (docs/design/sealed-pool-orders.md,
// "Accepted by its record, as every sealed job"). An ordinary Pool job is
// registered by its create, before the create is answered. A sealed one was
// accepted by its record, so its worker registers it, with the same request as
// often as it takes, and the book answers a request that it has seen with the
// order as it is.

// sealedPoolRegisterSeconds is how long after its create a job's order may be
// registered at the latest.
const sealedPoolRegisterSeconds int64 = 60 * 60

// sealedPoolMaxHoldMicrodollars is the largest hold that a job's record takes
// from the book: a signed summary names no larger number.
const sealedPoolMaxHoldMicrodollars int64 = 1 << 53

// sealedPoolRefusedCode stands for the code of a refusal that does not have
// the form of one.
const sealedPoolRefusedCode = "pool_order_refused"

var (
	errSealedPoolRegisterEnded = errors.New("batch: the time for registering the job's order is over")
	errSealedPoolUnconfirmed   = errors.New("batch: the book has not confirmed the job's order")
)

// sealedPoolRegisterBefore is the time from which on a job's order is not
// registered any more (design, "Names used below", R): the end of the order's
// life after the create, or an hour if that is shorter.
func sealedPoolRegisterBefore(createdAt, lifetimeSeconds int64) int64 {
	return createdAt + min(lifetimeSeconds, sealedPoolRegisterSeconds)
}

// register brings a job out of registering, by what the book answers or, from
// R on, by the time. The custody clock is read right before a registration is
// sent and right before a write that rests on the book's answer is, and from R
// on neither goes out. A job that is still registering then is ending.
//
// A write that was sent before R can be the one that stands, although this
// worker never learned of it. So whatever is written next is written over the
// record as this worker last saw it: the store takes the first change, and a
// worker whose change is refused has lost the job and leaves it to the next
// one, which reads the record.
func (p *sealedPoolPass) register(ctx context.Context) error {
	s, m := p.service, p.op.job.manifest
	before := sealedPoolRegisterBefore(m.CreatedAt, m.Pool.LifetimeSeconds)
	inTime := func() error {
		if s.storage.custody().Unix() >= before {
			return errSealedPoolRegisterEnded
		}
		return nil
	}
	err := inTime()
	if err == nil {
		if s.auction == nil {
			return nil
		}
		err = p.registerInTime(ctx, inTime)
	}
	if err == nil || inTime() == nil {
		return err
	}
	return p.lease.update(ctx, sealedPoolEnds(StatusExpired, sealedNotRunCode))
}

// sealedPoolEnds is the change of a job's record that decides that the job
// ends (design, "The end", 18).
func sealedPoolEnds(status, code string) func(*auctionJob) {
	return func(aj *auctionJob) {
		aj.Status = StatusFinalizing
		aj.Ending = &sealedPoolEnding{Status: status, Code: code}
	}
}

// registerInTime sends the registration and writes what the answer means. An
// error says that the record says the same as before, as far as this worker
// knows.
func (p *sealedPoolPass) registerInTime(ctx context.Context, inTime func() error) error {
	input, err := p.openInput(ctx)
	if err != nil {
		return err
	}
	order, err := p.askForOrder(alsoAllowed(ctx, inTime), input.Bounds)
	var refused sealedPoolRefusal
	if errors.As(err, &refused) {
		if err := p.lease.updateWhile(ctx, inTime, sealedPoolEnds(StatusFailed, refused.code)); err != nil {
			return err
		}
		p.service.logf("batch.auction_refused id=%q order_id=%q request_count=%d status=%d code=%q",
			p.op.job.batchID, p.op.job.manifest.Pool.OrderID, p.op.job.manifest.Count, refused.status, refused.code)
		return nil
	}
	if err != nil {
		return auctionPoolError{err}
	}
	if err := p.lease.updateWhile(ctx, inTime, order.registers(p.op.job.manifest.DeadlineBound, p.service.storage.custody().Unix())); err != nil {
		return err
	}
	p.service.logf("batch.auction_registered id=%q order_id=%q request_count=%d status=%q",
		p.op.job.batchID, p.op.job.manifest.Pool.OrderID, p.op.job.manifest.Count, order.Status)
	return nil
}

// openInput is the job's input, opened once for the whole pass: the
// registration's bounds and the requests that are run come from the same one.
func (p *sealedPoolPass) openInput(ctx context.Context) (*auctionEncryptedPayload, error) {
	if p.input != nil {
		return p.input, nil
	}
	op := p.op
	plaintext, err := p.service.openSealedObject(ctx, op, auctionInputObjectName(op.job.batchID))
	if err != nil {
		return nil, err
	}
	input := new(auctionEncryptedPayload)
	err = json.Unmarshal(plaintext, input)
	clear(plaintext)
	if err != nil || input.APIKeyLookupHash != op.job.manifest.Owner ||
		int64(len(input.Requests)) != op.job.manifest.Count || len(input.Bounds) != len(input.Requests) {
		clearRequests(input.Requests)
		return nil, errSealedInput
	}
	if err := op.checkLease(); err != nil {
		clearRequests(input.Requests)
		return nil, err
	}
	p.input = input
	return input, nil
}

// sealedPoolRefusal is a certain refusal of a job's order: nothing was placed,
// and the job ends with this code for every item.
type sealedPoolRefusal struct {
	status int
	code   string
}

func (r sealedPoolRefusal) Error() string {
	return "batch: the book refused the job's order: " + r.code
}

// sealedPoolOrder is an order that the book has placed, with an answer that
// can be used.
type sealedPoolOrder struct {
	trustedrouter.AuctionOrderRegisterResult
	expiresAt int64
}

// askForOrder sends the registration of the job's order. It returns the order,
// or a sealedPoolRefusal, or any other error when the answer says neither and
// the registration has to be sent again: it was not certain, it said to come
// back later, or it cannot be used, as an answer about another order whatever
// that one says.
func (p *sealedPoolPass) askForOrder(ctx context.Context, bounds []trustedrouter.AuctionRequestBound) (sealedPoolOrder, error) {
	s, m := p.service, p.op.job.manifest
	answer, err := s.auction.Orders.AuctionOrderRegister(ctx, trustedrouter.AuctionOrderRegisterRequest{
		OrderID:          m.Pool.OrderID,
		BatchID:          m.BatchID,
		APIKeyLookupHash: m.Owner,
		Grade:            auctionRegisterGrade(m.Pool.Grade, m.Pool.MinPrivacy),
		LimitBPS:         int(m.Pool.LimitBPS),
		LifetimeSeconds:  int(m.Pool.LifetimeSeconds),
		OnDeadline:       m.Pool.OnDeadline,
		Requests:         bounds,
	})
	if err != nil {
		refusal, certain := classifyAuctionRegisterError(err)
		if !certain || refusal.Status == http.StatusServiceUnavailable ||
			(refusal.Status == http.StatusTooManyRequests && refusal.Code != sealedPoolWindowLimitCode) {
			return sealedPoolOrder{}, err
		}
		return sealedPoolOrder{}, sealedPoolRefusal{status: refusal.Status, code: sealedPoolRefusalCode(refusal.Code)}
	}
	if answer == nil || (answer.OrderID != "" && answer.OrderID != m.Pool.OrderID) {
		return sealedPoolOrder{}, errSealedPoolUnconfirmed
	}
	order := sealedPoolOrder{AuctionOrderRegisterResult: *answer}
	if order.Status == "pending_new" {
		placed, ok := s.pollAuctionPendingOrder(ctx, m.Pool.OrderID, m.Owner, *answer, sealedPoolOrderPlaced)
		if !ok {
			return sealedPoolOrder{}, errSealedPoolUnconfirmed
		}
		order.AuctionOrderRegisterResult = placed
	}
	if order.Status == "rejected" {
		return sealedPoolOrder{}, sealedPoolRefusal{status: http.StatusPaymentRequired, code: sealedPoolBalanceCode}
	}
	expiresAt, ok := parseAuctionExpiresAt(order.ExpiresAt)
	if !sealedPoolOrderPlaced(order.Status) || !ok || order.WorkspaceID == "" || order.CeilingPrice < 0 ||
		order.HoldMicrodollars < 0 || order.HoldMicrodollars > sealedPoolMaxHoldMicrodollars {
		return sealedPoolOrder{}, errSealedPoolUnconfirmed
	}
	order.expiresAt = expiresAt.Unix()
	return order, nil
}

// sealedPoolOrderPlaced reports whether an order with this status was placed.
// One that has ended was placed as well: what the book matched before it ended
// is still brought to its end.
func sealedPoolOrderPlaced(status string) bool {
	switch status {
	case "new", "partially_filled", "filled", "canceled", "expired":
		return true
	default:
		return false
	}
}

// registers is the change of a job's record that says that its order is
// registered. The job's deadline is the order's, but never after the bound that
// the manifest gives; a book that would keep the order for longer has placed it
// all the same. An order that has ended already has no life left: its deadline
// is there, and the job is brought to its end at once.
func (o sealedPoolOrder) registers(deadlineBound, now int64) func(*auctionJob) {
	deadline := min(o.expiresAt, deadlineBound)
	if o.Status == "canceled" || o.Status == "expired" {
		deadline = min(deadline, now)
	}
	return func(aj *auctionJob) {
		aj.State = auctionStateRegistered
		aj.Status = StatusInProgress
		aj.ExpiresAt = deadline
		aj.CeilingPrice = o.CeilingPrice
		aj.HoldMicrodollars = o.HoldMicrodollars
		aj.WorkspaceID = o.WorkspaceID
	}
}

// sealedPoolBalanceCode is the code of an order that was rejected because the
// account does not have the credit for its hold.
const sealedPoolBalanceCode = "pool_insufficient_balance"

// sealedPoolWindowLimitCode is the code of an order whose hold is above what is
// left of its key's daily, weekly or monthly limit. The control plane answers it
// with a 429, but does not mean "come back later": it says why the book has
// rejected this order, and a rejected order stays rejected.
const sealedPoolWindowLimitCode = "key_window_limit_exceeded"

// sealedPoolRefusalCode is the code of a refusal as the job's record, its
// signed answers and its log line take it: up to 64 small letters, digits and
// underscores, as the book's codes are.
func sealedPoolRefusalCode(code string) string {
	if code == "" || len(code) > 64 {
		return sealedPoolRefusedCode
	}
	for _, c := range []byte(code) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return sealedPoolRefusedCode
		}
	}
	return code
}
