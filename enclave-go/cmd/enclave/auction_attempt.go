package main

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// auctionProviderAttempt classifies one invocation of a provider adapter for
// a granted item's record, from the error it returned, the bytes of output it
// wrote, whether the invocation had been cancelled by then, and whether the
// gateway's own end of the stream refused one of its writes. It says whether
// the invocation counts as an attempt on the provider, and what to note of
// it.
//
// An error the gateway raised itself is not an attempt on the provider and
// carries no provider status, whatever its text looks like. That is an error
// marked local, a fault in the request's own input, a translation failure of
// the request (adapter.AdapterError), and any error from an invocation that
// never asked the network for a connection (connectionAsked false): the
// adapter refused before anything was sent, for instance a model it does not
// map or a client it does not have. connectionAsked comes from a
// upstreamtrace.Watch on the invocation's context. Every other invocation is
// counted, since the provider was called. An invocation that returned no
// error is classified the same whatever connectionAsked says.
//
// A cancelled invocation was cut short, by the end of the request or by the
// gateway cancelling it once it needed nothing more, so however it then
// returned is not held against the provider. The same goes for an invocation
// one of whose writes the gateway refused, having closed its own end of the
// stream. The writer says that, and the error is not consulted for it: an
// adapter may return the refusal reworded as an error of its own, and a
// closed pipe inside an adapter is that adapter's failure. Otherwise an
// invocation that returned an error failed, and so did one that returned
// cleanly without output: the caller turns that into an empty-response
// error.
//
// Cancelled does not cover the gateway's wait for the first output. When
// that runs out the gateway ends the one try and nothing else, the caller
// passes cancelled as false, and the try is a failure of the provider's
// without a status: it sent nothing in the time it had.
//
// The HTTP status the error carried is noted in every counted case: being
// cut short changes whose failure it was, not what the provider answered.
func auctionProviderAttempt(err error, outputBytes int, cancelled, writeRefused, connectionAsked bool) (bool, trustedrouter.AuctionProviderAttempt) {
	if err != nil {
		var translation *adapter.AdapterError
		if !connectionAsked || upstreamerror.IsLocal(err) || isClientInputError(err) || asAdapterErr(err, &translation) {
			return false, trustedrouter.AuctionProviderAttempt{}
		}
	}
	attempt := trustedrouter.AuctionProviderAttempt{
		Answered:  outputBytes > 0,
		Cancelled: cancelled,
	}
	if status, ok := upstreamerror.Status(err); ok {
		attempt.RawStatus = status
	}
	switch {
	case cancelled || writeRefused:
	case err == nil:
		attempt.Failed = outputBytes == 0
	default:
		attempt.Failed = true
	}
	return true, attempt
}
