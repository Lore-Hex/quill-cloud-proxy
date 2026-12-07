package main

import (
	"errors"
	"io"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// auctionProviderAttempt classifies one invocation of a provider adapter for
// a granted item's record, from the error it returned, the bytes of output it
// wrote, and whether the invocation had been cancelled by then. It says
// whether the invocation counts as an attempt on the provider, and what to
// note of it.
//
// An error the gateway raised itself, marked local or a fault in the
// request's own input, is not an attempt on the provider and carries no
// provider status, whatever its text looks like. Every other invocation is
// counted, since the provider was called.
//
// A cancelled invocation was cut short, by the end of the request or by the
// gateway cancelling it once it needed nothing more, so however it then
// returned is not held against the provider. The same goes for a write
// refused because the gateway closed its own end of the stream
// (io.ErrClosedPipe). Otherwise an invocation that returned an error failed,
// and so did one that returned cleanly without output: the caller turns that
// into an empty-response error.
//
// Cancelled does not cover the gateway's wait for the first output. When
// that runs out the gateway ends the one try and nothing else, the caller
// passes cancelled as false, and the try is a failure of the provider's
// without a status: it sent nothing in the time it had.
//
// The HTTP status the error carried is noted in every counted case: being
// cut short changes whose failure it was, not what the provider answered.
func auctionProviderAttempt(err error, outputBytes int, cancelled bool) (bool, trustedrouter.AuctionProviderAttempt) {
	if err != nil && (upstreamerror.IsLocal(err) || isClientInputError(err)) {
		return false, trustedrouter.AuctionProviderAttempt{}
	}
	attempt := trustedrouter.AuctionProviderAttempt{
		Answered:  outputBytes > 0,
		Cancelled: cancelled,
	}
	if status, ok := upstreamerror.Status(err); ok {
		attempt.RawStatus = status
	}
	switch {
	case cancelled || errors.Is(err, io.ErrClosedPipe):
	case err == nil:
		attempt.Failed = outputBytes == 0
	default:
		attempt.Failed = true
	}
	return true, attempt
}
