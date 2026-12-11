package main

import (
	"context"
	"sync"
	"time"
)

// sealedShadowCloseLimit bounds the closure of this process's shadow facts at
// its orderly exit (docs/design/sealed-batches.md, "What shadow reports"): it
// ends within the time the exit already gives the serving loop to drain and
// cancel its requests, so reporting never extends the shutdown.
const sealedShadowCloseLimit = requestDrainTimeout + requestCancelTimeout

// shadowClosing is the closure of this process's shadow facts: begun when
// signal ends, done once the batch work has joined and the closed snapshot is
// written, or once that can no longer happen.
type shadowClosing struct {
	signal   context.Context
	once     sync.Once
	deadline time.Time
	done     chan struct{}
}

// begin returns the closure's deadline. The first call fixes it,
// sealedShadowCloseLimit after the first of the closure and main to see that
// the exit began; every later call returns the same deadline.
func (c *shadowClosing) begin() time.Time {
	c.once.Do(func() { c.deadline = time.Now().Add(sealedShadowCloseLimit) })
	return c.deadline
}

// sealedShadowClose is this process's closure when it reports shadow facts,
// set before the batch service starts; nil otherwise.
var sealedShadowClose *shadowClosing

// awaitSealedShadowClose waits, at the end of an orderly exit, for the
// closure of the shadow facts, never past its deadline. It returns at once
// when the process reports no facts, or when no orderly exit began.
func awaitSealedShadowClose() {
	closing := sealedShadowClose
	if closing == nil || closing.signal.Err() == nil {
		return
	}
	timer := time.NewTimer(max(time.Until(closing.begin()), 0))
	defer timer.Stop()
	select {
	case <-closing.done:
	case <-timer.C:
	}
}
