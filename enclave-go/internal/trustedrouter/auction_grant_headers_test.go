package trustedrouter

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func poolHeadersFor(t *testing.T, grant AuctionGrant) http.Header {
	t.Helper()
	ctx, _, err := WithAuctionGrant(t.Context(), grant)
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	header := http.Header{}
	SetPoolHeaders(ctx, header)
	return header
}

func TestSetPoolHeadersNamesTheGrantAndItsPrice(t *testing.T) {
	grant := validTestAuctionGrant()
	grant.GrantID = "grant-0000000000000012345-0000001-0123456789abcdef0123456789abcdef"
	grant.Price = 71_500_000
	header := poolHeadersFor(t, grant)

	// Two headers and no more: a third could carry something of the buyer's.
	if len(header) != 2 {
		t.Fatalf("headers = %v, want exactly the grant and the price", header)
	}
	if got := header.Values("X-TrustedRouter-Pool-Grant"); len(got) != 1 || got[0] != grant.GrantID {
		t.Fatalf("X-TrustedRouter-Pool-Grant = %q, want %q", got, grant.GrantID)
	}
	const want = "71500000; unit=microdollars-per-billion-weighted-tokens"
	if got := header.Values("X-TrustedRouter-Pool-Price"); len(got) != 1 || got[0] != want {
		t.Fatalf("X-TrustedRouter-Pool-Price = %q, want %q", got, want)
	}
	for name, values := range header {
		for _, private := range []string{grant.WorkspaceID, grant.OrderID} {
			if strings.Contains(strings.Join(values, " "), private) {
				t.Fatalf("%s = %q names the buyer's %q", name, values, private)
			}
		}
	}
}

func TestSetPoolHeadersLeavesAnOrdinaryRequestAlone(t *testing.T) {
	for name, ctx := range map[string]context.Context{"no grant": t.Context(), "nil context": nil} {
		header := http.Header{"User-Agent": {"TrustedRouter/1.0"}}
		SetPoolHeaders(ctx, header)
		if len(header) != 1 {
			t.Fatalf("%s: headers = %v, want none added", name, header)
		}
	}
}

// A price that is not known is left out: a zero would read as free work.
func TestSetPoolHeadersWithoutAPriceStillNamesTheGrant(t *testing.T) {
	for _, price := range []int64{0, -1} {
		grant := validTestAuctionGrant()
		grant.Price = price
		header := poolHeadersFor(t, grant)
		if header.Get(PoolGrantHeader) != grant.GrantID || len(header) != 1 {
			t.Fatalf("price %d: headers = %v, want the grant alone", price, header)
		}
	}
}

// The HTTP client refuses to send a request with an invalid header value, and
// the item would fail as if the provider had failed it.
func TestSetPoolHeadersNeverSetsAGrantIDItCannotSend(t *testing.T) {
	for _, id := range []string{"grant\nX-Injected: 1", "grant 1", "grant,1", "gränt", strings.Repeat("g", 257)} {
		grant := validTestAuctionGrant()
		grant.GrantID = id
		grant.Price = 2500
		if header := poolHeadersFor(t, grant); len(header) != 0 {
			t.Fatalf("grant id %q: headers = %v, want none", id, header)
		}
	}
	grant := validTestAuctionGrant()
	grant.GrantID = strings.Repeat("g", 256)
	if header := poolHeadersFor(t, grant); header.Get(PoolGrantHeader) != grant.GrantID {
		t.Fatalf("a 256 byte grant id was not sent: %v", header)
	}
}
