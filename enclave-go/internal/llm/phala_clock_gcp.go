//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
)

// At most one independent time sample per minute-long ACI binding. Never
// change the system clock, trust a provider's Date header, or replay input.
type phalaClock struct {
	read   func(context.Context) (time.Time, time.Time, time.Time, error)
	sample atomic.Pointer[phalaTimeSample]

	mu   sync.Mutex // held during the reading
	done bool       // the binding has had its reading
}

func newPhalaClock() *phalaClock {
	return &phalaClock{read: attestation.ReceiptTime}
}

type phalaTimeSample struct {
	before, after, issued time.Time
}

// iat is truncated to seconds and was minted somewhere in [before, after].
// Use monotonic differences, including when projecting backwards to an
// exchange that finished before the mint. Never count mint latency as time
// the provider could have spent serving the request.
func (s *phalaTimeSample) earliest(t time.Time) time.Time {
	return s.issued.Add(t.Sub(s.after))
}

func (s *phalaTimeSample) latest(t time.Time) time.Time {
	return s.issued.Add(time.Second - time.Nanosecond + t.Sub(s.before))
}

// calibrate reads the clock once for the binding. A reading during which the
// caller's own time ended says nothing about the clock: it does not count, and
// the next caller that needs one makes it.
func (c *phalaClock) calibrate(caller context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	ctx, cancel := context.WithTimeout(caller, 5*time.Second)
	defer cancel()
	before, after, issued, err := c.read(ctx)
	if caller.Err() != nil {
		return
	}
	c.done = true
	// A long or ambiguous sample cannot establish a slow guest clock.
	// Only correct a proven lag; reject gross clock faults.
	if err != nil || ctx.Err() != nil || after.Before(before) || after.Sub(before) > 2*time.Second ||
		!issued.After(after) || issued.Sub(before) > 15*time.Second {
		return
	}
	c.sample.Store(&phalaTimeSample{before, after, issued})
}

func (p phalaBinding) live(now time.Time) bool {
	if !now.Before(p.expires) || p.clock == nil {
		return false
	}
	s := p.clock.sample.Load()
	return s == nil || s.latest(now).Unix() < p.NotAfter
}

func (p phalaBinding) verifyExchange(ctx context.Context, raw []byte, rid string, req, res []byte, start, end time.Time) error {
	err := p.verifyReceipt(raw, rid, req, res, start, end)
	if err != nil && err != phalaReceiptLate {
		return err
	}
	if !p.live(end) || ctx.Err() != nil {
		return phalaExpired
	}
	if err == phalaReceiptLate {
		p.clock.calibrate(ctx)
	}
	s := p.clock.sample.Load()
	if s == nil {
		return err
	}
	if !p.live(time.Now()) || ctx.Err() != nil {
		return phalaExpired
	}
	// Require the original three-second test to pass for every possible
	// clock in the independently authenticated interval.
	return p.verifyReceipt(raw, rid, req, res, s.latest(start), s.earliest(end))
}
