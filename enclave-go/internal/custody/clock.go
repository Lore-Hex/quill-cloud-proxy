package custody

import (
	"sync"
	"time"
)

// steadyClock is a clock that never goes back: the latest time it has given.
// An instance has one, made with its list state and shared by its keyring
// and its hand-off, so that a time one of them has used is never earlier
// than a time another has used. A platform clock that steps back therefore
// cannot make an expired list or an expired epoch valid again, whichever
// part of custody saw the later time.
type steadyClock struct {
	mu     sync.Mutex
	latest time.Time
}

// read returns the later of base() and the latest time the clock has given.
func (c *steadyClock) read(base func() time.Time) time.Time {
	// Round(0) drops the monotonic reading. The decisions made with this
	// clock use wall-clock seconds, so it is the wall clock that must not
	// go back; with the monotonic reading left in, After would compare
	// that instead and let a stepped-back wall clock through.
	now := base().Round(0)
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.After(c.latest) {
		c.latest = now
	}
	return c.latest
}

// over returns the clock as a function that reads base.
func (c *steadyClock) over(base func() time.Time) func() time.Time {
	return func() time.Time { return c.read(base) }
}

// NonDecreasing returns a clock that never goes back: each call returns the
// later of base() and the latest time the returned clock has given. Every
// time decision in this package uses such a clock. A caller need not wrap
// the clock it gives to a constructor: NewListState makes the one clock of
// an instance's custody state, and NewKeyring and NewHandoff join it.
//
// The returned clock is safe for concurrent use.
func NonDecreasing(base func() time.Time) func() time.Time {
	return new(steadyClock).over(base)
}
