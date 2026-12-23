package trustedrouter

import (
	"context"
	"errors"
	"net/http"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// SealedItemAgain reports whether a was given out for a sealed item before
// this attempt of it. An earlier attempt may have been charged under a, and
// the control plane closes an authorization once. So what the item costs is
// what the control plane answers to its terminal, and never a price worked
// out from this attempt's usage.
func (a *Authorization) SealedItemAgain() bool {
	return a.ForSealedItem() && a.IdempotentReplay
}

// untilAnswered sends auth's settlement or refund with send. When the answer
// is the only source of a sealed item's price (SealedItemAgain), it is sent
// again, with pauses, until it is answered: nobody waits for the item, and
// the control plane answers a terminal sent twice with how the authorization
// was closed. It is not sent again once the item's time is over, its run was
// stopped, or its job may send nothing more. The last error is returned then,
// and the item has no price.
func (c *Client) untilAnswered(ctx context.Context, auth *Authorization, send func() error) error {
	err := send()
	if !auth.SealedItemAgain() {
		return err
	}
	policy := normalizeRetryPolicy(c.authorizeRetry)
	policy.maxDelay = sealedAdmissionMaxDelay
	for attempt := 1; unanswered(err); attempt++ {
		delay := authorizationRetryDelay(attempt, policy, retryAfterDuration(err))
		if policy.sleep(ctx, delay) != nil || endOf(ctx) != nil || sendcheck.Check(ctx) != nil {
			return err
		}
		err = send()
	}
	return err
}

// unanswered reports whether err leaves open what became of a terminal. A
// refusal of the terminal itself is an answer; one for the moment is not.
func unanswered(err error) bool {
	if err == nil {
		return false
	}
	var refused *ControlPlaneError
	if !errors.As(err, &refused) || refused.StatusCode < 400 || refused.StatusCode >= 500 {
		return true
	}
	return refused.StatusCode == http.StatusRequestTimeout || refused.StatusCode == http.StatusTooManyRequests
}
