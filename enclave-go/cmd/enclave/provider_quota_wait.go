package main

import (
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"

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
)

// minuteQuotaRefusal reports whether err is provider's refusal for a quota that
// starts again with the next UTC minute.
func minuteQuotaRefusal(provider string, err error) bool {
	if provider != "privatemode" || isClientInputError(err) {
		return false
	}
	status, ok := upstreamerror.Status(err)
	return ok && status == http.StatusTooManyRequests
}

// untilNextQuotaMinute is the time from now until the next UTC minute has
// safely begun.
func untilNextQuotaMinute(now time.Time) time.Duration {
	return now.Truncate(providerQuotaWindow).Add(providerQuotaWindow + providerQuotaMargin).Sub(now)
}

// sameProviderRetryWait is how long to wait before asking provider again.
func sameProviderRetryWait(provider string, err error, tryN int, now time.Time) time.Duration {
	if minuteQuotaRefusal(provider, err) {
		// #nosec G404 -- spreads retries over time; nothing depends on its secrecy.
		return untilNextQuotaMinute(now) + rand.N(providerQuotaSpread)
	}
	return transientUpstreamBackoff(tryN)
}

// quotaRetryHeaders tells the caller when a quota refusal is worth repeating.
// It returns nil for every other error.
func quotaRetryHeaders(err error, now time.Time) map[string]string {
	option, ok := invokeAttemptOption(err)
	if !ok || !minuteQuotaRefusal(option.Provider, err) {
		return nil
	}
	return map[string]string{"Retry-After": strconv.Itoa(retryAfterSeconds(untilNextQuotaMinute(now)))}
}
