package trustedrouter

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// The control plane lets an API key have only so many authorizations under
// way at once, and an address send only so many requests, and refuses the
// next one at its door, before it reserves anything for it. Somebody who
// waits for an answer is told so at once and tries again. Nobody waits for an
// item of a batch, and what it ends with is stored as its answer. So an item
// of a sealed batch asks again, with pauses, until it is let in.
const (
	// sealedAdmissionWait is how long after its first attempt began an item
	// may still begin another. An attempt that has begun is not cut by it.
	// The batch worker gives an item's whole execution 50 minutes.
	sealedAdmissionWait = 30 * time.Minute
	// sealedAdmissionMaxDelay bounds one pause. Pauses grow up to it and are
	// drawn at random, so that the items of a busy key do not all come back
	// at the same moment.
	sealedAdmissionMaxDelay = 20 * time.Second
)

// refusedForNow reports whether err is the control plane's refusal of an
// authorization only for how many requests there are at this moment, the
// key's or the address's. A spending limit that the key's owner set is
// refused with a 429 too, of another type: that is an item's answer, as every
// other refusal is.
func refusedForNow(err error) bool {
	var refused *ControlPlaneError
	return errors.As(err, &refused) &&
		refused.StatusCode == http.StatusTooManyRequests && refused.Type == "rate_limited"
}

// untilAdmitted sends a sealed item's authorization with post, and again
// after a pause for as long as it is refused for now. post sends the same
// bytes each time, so the idempotency key and the nonce stay those of the
// first attempt. It is given the authority that answered last: an attempt
// before the refusal may have been taken there and its answer lost.
//
// No attempt begins once ctx has ended or sealedAdmissionWait is over, also
// when a pause ends late or at that same moment, and not the first one either
// when ctx has ended by then. The item then ends with ctx's error, or with
// the last refusal.
func (c *Client) untilAdmitted(ctx context.Context, authority int, post func(authority int) (int, error)) (int, error) {
	policy := normalizeRetryPolicy(c.authorizeRetry)
	policy.maxDelay = sealedAdmissionMaxDelay
	until := time.Now().Add(sealedAdmissionWait)
	var refusal error
	for attempt := 1; ; attempt++ {
		if over := endOf(ctx); over != nil {
			return authority, over
		}
		if !time.Now().Before(until) {
			return authority, refusal
		}
		authority, refusal = post(authority)
		if !refusedForNow(refusal) {
			return authority, refusal
		}
		delay := authorizationRetryDelay(attempt, policy, retryAfterDuration(refusal))
		if !time.Now().Add(delay).Before(until) {
			return authority, refusal
		}
		if stopped := policy.sleep(ctx, delay); stopped != nil {
			return authority, stopped
		}
	}
}

// endOf is what ended ctx, or nil. A deadline ends it at its time, also in
// the moment before ctx's own timer has said so.
func endOf(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}
