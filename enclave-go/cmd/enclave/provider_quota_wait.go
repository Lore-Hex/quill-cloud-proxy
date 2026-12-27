package main

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// Privatemode counts requests and tokens for our whole organization in fixed
// UTC minutes (docs.privatemode.ai/rate-limits). Once a minute's quota is used
// up, every request in the rest of that minute is refused, so the ordinary
// retries after one and two seconds mostly fail too.
const (
	providerQuotaWindow = time.Minute
	// The provider's clock may differ a little from ours, so no retry is sent
	// at the very start of the next minute.
	providerQuotaMargin = time.Second
	// The waiting requests are spread out, so that they do not all arrive in
	// the same instant.
	providerQuotaSpread = 15 * time.Second
	// A retry needs at least this long for its first output. With less time
	// left it is not worth waiting for.
	providerQuotaMinAttempt = time.Minute
)

// minuteQuotaRefusal reports whether err is provider's refusal for a quota that
// starts again with the next UTC minute. An account without funds, or a refusal
// of the gateway's own, does not get better with the next minute.
func minuteQuotaRefusal(provider string, err error) bool {
	if provider != "privatemode" || isClientInputError(err) || upstreamerror.IsLocal(err) || upstreamerror.FundingExhausted(err) {
		return false
	}
	status, ok := upstreamerror.Status(err)
	return ok && status == http.StatusTooManyRequests
}

// waitsForQuotaMinute reports whether the request should wait for the next
// minute after err. Batch items and Pool grants keep the short waits: their
// schedulers have to hear of the refusal soon, and a wait would hold a worker.
func waitsForQuotaMinute(ctx context.Context, authorization *trustedrouter.Authorization, provider string, err error) bool {
	return minuteQuotaRefusal(provider, err) && !isBatchExecutionContext(ctx) &&
		!authorization.AuctionGranted() && !authorization.ForSealedItem()
}

func nextQuotaMinute(after time.Time) time.Time {
	return after.Truncate(providerQuotaWindow).Add(providerQuotaWindow + providerQuotaMargin)
}

// quotaMinuteWait is how long to wait from now before asking again.
func quotaMinuteWait(now time.Time) time.Duration {
	// #nosec G404 -- spreads retries over time; nothing depends on its secrecy.
	return nextQuotaMinute(now).Sub(now) + rand.N(providerQuotaSpread)
}

// quotaRetryHeaders tells the caller when a quota refusal is worth repeating.
// It returns nil for every other error, and for a route whose provider is not
// public: only one provider's refusals have this header.
func quotaRetryHeaders(err error, authorization *trustedrouter.Authorization, now time.Time) map[string]string {
	var attempt *invokeAttemptError
	if !errors.As(err, &attempt) || !minuteQuotaRefusal(attempt.option.Provider, err) ||
		hidesUpstreamIdentity(authorization) || errorHidesUpstream(err) {
		return nil
	}
	return map[string]string{"Retry-After": strconv.Itoa(retryAfterSeconds(nextQuotaMinute(attempt.at).Sub(now)))}
}
