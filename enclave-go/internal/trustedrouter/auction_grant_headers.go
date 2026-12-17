package trustedrouter

import (
	"context"
	"net/http"
	"strconv"
)

// The headers that mark a request to a provider as Pool work, so the provider
// can tell it from an ordinary TrustedRouter request in its own logs. Both
// values are the ones on the provider's Pool statement: the grant's ID, and
// the price its buyer pays before Pool's fee.
const (
	PoolGrantHeader = "X-TrustedRouter-Pool-Grant"
	PoolPriceHeader = "X-TrustedRouter-Pool-Price"

	// poolPriceUnit names the unit of PoolPriceHeader in its value. The
	// statement's price column has the same unit in its name.
	poolPriceUnit = "; unit=microdollars-per-billion-weighted-tokens"

	maxPoolGrantHeaderBytes = 256
)

// SetPoolHeaders marks header as Pool work when ctx carries a pool grant, and
// does nothing for any other request. Nothing about the buyer is in either
// value, and the buyer knows both (its usage record is named after the grant,
// its order lists the price), so a provider that quotes one in an error tells
// it nothing new. A missing header is never a reason not to run the item: a
// grant ID that cannot be sent as it stands marks nothing, and a grant without
// a positive price is marked without one.
//
// The request builder that OpenAI-compatible routes share calls it. A route
// served by a native adapter (Chutes, Maple, Anthropic's own API, Bedrock's
// runtime, Vertex) is sent neither header.
func SetPoolHeaders(ctx context.Context, header http.Header) {
	run := auctionGrantRunFromContext(ctx)
	if run == nil {
		return
	}
	grant := run.Grant()
	if !sendablePoolGrantID(grant.GrantID) {
		return
	}
	header.Set(PoolGrantHeader, grant.GrantID)
	if grant.Price > 0 {
		header.Set(PoolPriceHeader, strconv.FormatInt(grant.Price, 10)+poolPriceUnit)
	}
}

// sendablePoolGrantID reports whether id is safe to send as a header value.
// The HTTP client refuses to send a request with an invalid one, so the item
// would fail for the sake of a label.
func sendablePoolGrantID(id string) bool {
	if id == "" || len(id) > maxPoolGrantHeaderBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == ':':
		default:
			return false
		}
	}
	return true
}
