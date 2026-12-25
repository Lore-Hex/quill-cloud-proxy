package maple

import (
	"context"
	"sync"
	"time"
)

// A try that opens a session of its own (OpensOwnSession) does so from this
// gateway's one address. The items of a batch come many at a
// time. A front that counts the sessions of an address would turn most of them
// away, and this gateway's other requests with them. Items can wait, so their
// first tries take turns: in any paceWindow at most itemsInWindow items have one,
// and only while fewer than sessionsInWindow tries of any kind were counted in
// the paceWindow before. All other tries are counted and never wait. A session
// opens a little after its try is counted, so this is an estimate of what the
// front counts: about 20 in a minute. The shared helper may open 3 more
// (SESSIONS_IN_WINDOW in maple-transport/sdk-dependencies.patch). An opening has
// 20 seconds (SESSION_OPEN_TIME there), so a late one does not meet too many that
// had their turn after it.
//
// The other tries share a session. Maple counts them too, by account: 200 in a
// minute, over all gateways, and then it refuses everything for a minute. Items
// among them take turns as well, with requestsInWindow and sharedItemsInWindow in
// any sharedPaceWindow.
const (
	paceWindow          = 85 * time.Second // the front's minute, and the time that an opening may take
	sharedPaceWindow    = 65 * time.Second
	sessionsInWindow    = 15
	itemsInWindow       = 12
	requestsInWindow    = 60
	sharedItemsInWindow = 30
)

// Pace knows when a gateway's last tries at Maple were counted.
type Pace struct {
	window time.Duration
	line   chan struct{} // held by the item that is next, so the first to come is the first to go
	mu     sync.Mutex
	all    turns     // tries of every kind
	items  turns     // the turns of items among them
	closed time.Time // no item goes before this
}

// NewPace is the pace of the tries that open a session of their own.
func NewPace() *Pace { return newPace(paceWindow, sessionsInWindow, itemsInWindow) }

// NewSharedPace is the pace of the tries that share a session.
func NewSharedPace() *Pace { return newPace(sharedPaceWindow, requestsInWindow, sharedItemsInWindow) }

func newPace(window time.Duration, all, items int) *Pace {
	return &Pace{
		window: window,
		line:   make(chan struct{}, 1),
		all:    make(turns, 0, all),
		items:  make(turns, 0, items),
	}
}

// Count notes a try that waits for no turn. One more than there may be in a
// window may be one that Maple turns away, and what follows it too, so the items then stay
// back for a whole window.
func (p *Pace) Count() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.all.wait(now, p.window) > 0 {
		p.closed = now.Add(p.window)
	}
	p.all.add(now)
}

// Wait returns nil when an item of a batch has its turn, or ctx's error if ctx
// ends first. Items go in the order in which they came.
func (p *Pace) Wait(ctx context.Context) error {
	select {
	case p.line <- struct{}{}:
		defer func() { <-p.line }()
	case <-ctx.Done():
		return ctx.Err()
	}
	for {
		wait, err := p.take(ctx)
		if err != nil || wait <= 0 {
			return err
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
}

// Try takes an item's turn if there is one right now. If there is none, or
// another item is in the line, the error is ErrCapacityExhausted.
func (p *Pace) Try(ctx context.Context) error {
	select {
	case p.line <- struct{}{}:
		defer func() { <-p.line }()
	default:
		return ErrCapacityExhausted
	}
	wait, err := p.take(ctx)
	if err == nil && wait > 0 {
		err = ErrCapacityExhausted
	}
	return err
}

// TryAny takes a turn for a try that is no item's, if there is one right now. If
// there is none, the error is ErrCapacityExhausted.
func (p *Pace) TryAny() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.all.wait(now, p.window) > 0 {
		return ErrCapacityExhausted
	}
	p.all.add(now)
	return nil
}

// take takes an item's turn and returns 0 or less, or returns how long there is
// none. Once ctx has ended it takes none and returns ctx's error.
func (p *Pace) take(ctx context.Context) (time.Duration, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
	wait := max(p.closed.Sub(now), p.all.wait(now, p.window), p.items.wait(now, p.window))
	if wait <= 0 {
		p.all.add(now)
		p.items.add(now)
	}
	return wait, nil
}

// turns is when the last turns were taken, the oldest first. Its capacity is
// how many there may be in one window.
type turns []time.Time

// wait returns how long it takes until there is room for one more: 0 or less if
// there is room now.
func (t turns) wait(now time.Time, window time.Duration) time.Duration {
	if len(t) < cap(t) {
		return 0
	}
	return t[0].Add(window).Sub(now)
}

func (t *turns) add(now time.Time) {
	if len(*t) == cap(*t) {
		copy(*t, (*t)[1:])
		*t = (*t)[:len(*t)-1]
	}
	*t = append(*t, now)
}
