package privatemode

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// TestSealedPoolItemIsNotGivenToTheProxy: the proxy is a process of its own and
// cannot ask the check of the batch worker, so an item of a sealed Pool batch
// with a grant for this provider is refused before a connection is made,
// whatever the check answers. The Watch of the provider loop notes it.
func TestSealedPoolItemIsNotGivenToTheProxy(t *testing.T) {
	const digits = "0123456789abcdef0123456789abcdef"
	upstream, ok := trustedrouter.ConfidentialAuctionRoute("privatemode", "openai/gpt-oss-120b")
	if !ok {
		t.Fatal("control: privatemode does not run the model for a Pool")
	}
	ctx := sendcheck.With(t.Context(), func() error { return nil })
	ctx = trustedrouter.WithSealedItem(ctx, "batch_pool_"+digits, 3)
	ctx, _, err := trustedrouter.WithAuctionGrant(ctx, trustedrouter.AuctionGrant{
		GrantID: "grant_1", OrderID: "pool_" + digits, WorkspaceID: "ws_1", Provider: "privatemode",
		Model: "openai/gpt-oss-120b", UpstreamModel: upstream, EndpointID: "openai/gpt-oss-120b@privatemode/prepaid",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, sends := sendcheck.WithWatch(ctx)
	dials := 0
	transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		dials++
		return nil, errors.New("offline dial")
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, BaseURL+"/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (restrictedTransport{base: transport}).RoundTrip(req); !errors.Is(err, sendcheck.ErrHelperUnavailable) || dials != 0 || !sends.Refused() {
		t.Fatalf("RoundTrip = %v after %d connections, refused %v; want it refused before any", err, dials, sends.Refused())
	}
}
