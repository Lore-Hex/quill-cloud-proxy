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

// newShadowClosing returns the closure that signal begins. Its deadline is
// fixed when signal ends, sealedShadowCloseLimit later, however late the
// closure or main gets to it.
func newShadowClosing(signal context.Context) *shadowClosing {
	c := &shadowClosing{signal: signal, done: make(chan struct{})}
	context.AfterFunc(signal, func() { c.begin() })
	return c
}

// begin returns the closure's deadline. The first call fixes it,
// sealedShadowCloseLimit after the call; every later call returns the same
// deadline.
func (c *shadowClosing) begin() time.Time {
	c.once.Do(func() { c.deadline = time.Now().Add(sealedShadowCloseLimit) })
	return c.deadline
}

// run waits for the signal, then calls closeFacts with a context that ends at
// the closure's deadline, and then marks the closure done. A panic in
// closeFacts ends the closure with one fixed log line: the boot's closed
// sample is lost, not the enclave.
func (c *shadowClosing) run(logf func(string, ...any), closeFacts func(context.Context)) {
	defer close(c.done)
	defer recoverShadowReport(logf, "closed")
	<-c.signal.Done()
	ctx, cancel := context.WithDeadline(context.Background(), c.begin())
	defer cancel()
	closeFacts(ctx)
}

// recoverShadowReport ends a reporting goroutine that panicked with one fixed
// log line, of the kind of report it made: a defect in reporting loses
// samples, never the enclave. It is deferred by the goroutine itself.
func recoverShadowReport(logf func(string, ...any), kind string) {
	if recover() != nil {
		logf("custody.shadow_report kind=%s outcome=panic", kind)
	}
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
