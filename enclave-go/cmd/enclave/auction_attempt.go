package main

import (
	"errors"
	"io"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// auctionProviderAttempt classifies one invocation of a provider adapter for
// a granted item's record, from the error it returned, the bytes of output it
// wrote, and whether the invocation's context had ended by then. It says
// whether the invocation counts as an attempt on the provider, and what to
// note of it.
//
// An error the gateway raised itself, marked local or a fault in the
// request's own input, is not an attempt on the provider and carries no
// provider status, whatever its text looks like. Every other invocation is
// counted, since the provider was called.
//
// An invocation whose context had ended was cut short, by the end of the
// request or by the gateway cancelling it once it needed nothing more, so
// however it then returned is not held against the provider. The same goes
// for a write refused because the gateway closed its own end of the stream
// (io.ErrClosedPipe). Otherwise an invocation that returned an error failed,
// and so did one that returned cleanly without output: the caller turns that
// into an empty-response error.
func auctionProviderAttempt(err error, outputBytes int, cancelled bool) (bool, trustedrouter.AuctionProviderAttempt) {
	if err != nil && (upstreamerror.IsLocal(err) || isClientInputError(err)) {
		return false, trustedrouter.AuctionProviderAttempt{}
	}
	attempt := trustedrouter.AuctionProviderAttempt{
		Answered:  outputBytes > 0,
		Cancelled: cancelled,
	}
	switch {
	case cancelled || errors.Is(err, io.ErrClosedPipe):
	case err == nil:
		attempt.Failed = outputBytes == 0
	default:
		attempt.Failed = true
		if status, ok := upstreamerror.Status(err); ok {
			attempt.RawStatus = status
		}
	}
	return true, attempt
}
