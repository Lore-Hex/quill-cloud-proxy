package main

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// auctionProviderAttempt classifies one invocation of a provider adapter for
// a granted item's record: whether it counts as an attempt on the provider,
// and the HTTP status its error carried (0 when it carried none). An error the
// gateway raised itself, marked local or a fault in the request's own input,
// is not an attempt on the provider and carries no provider status, whatever
// its text looks like.
func auctionProviderAttempt(err error) (counted bool, rawStatus int) {
	if err == nil {
		return true, 0
	}
	if upstreamerror.IsLocal(err) || isClientInputError(err) {
		return false, 0
	}
	if status, ok := upstreamerror.Status(err); ok {
		return true, status
	}
	return true, 0
}
