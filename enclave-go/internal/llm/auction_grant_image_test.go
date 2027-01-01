package llm

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A granted item makes one outbound request, to its provider. An image the
// gateway would have to fetch is refused before any fetch, as a fault in the
// request; an image carried inline is still read.
func TestAuctionGrantRefusesARemoteImageBeforeAnyFetch(t *testing.T) {
	const refusal = "a granted request cannot name a remote image"
	grantCtx, _, err := trustedrouter.WithAuctionGrant(context.Background(), trustedrouter.AuctionGrant{
		GrantID:       "grant_image_1",
		OrderID:       "order_image_1",
		WorkspaceID:   "ws_buyer_1",
		Provider:      "chutes",
		Model:         "deepseek/deepseek-v3.2",
		UpstreamModel: "deepseek-ai/DeepSeek-V3.2-TEE",
		EndpointID:    "deepseek/deepseek-v3.2@chutes/prepaid",
	})
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	// Nothing listens on this loopback port: a fetch that is attempted fails
	// in its own way without leaving the machine.
	for _, remote := range []string{"http://127.0.0.1:9/x.png", "https://127.0.0.1:9/x.png", " HTTPS://127.0.0.1:9/x.png "} {
		_, _, err := loadImageBytes(grantCtx, remote, true)
		if err == nil || !strings.Contains(err.Error(), refusal) {
			t.Fatalf("loadImageBytes(%q) under a grant = %v, want the refusal", remote, err)
		}
		var input interface{ ClientInputMessage() string }
		if !errors.As(err, &input) || input.ClientInputMessage() == "" {
			t.Fatalf("the refusal of %q is not marked as a fault in the request: %T", remote, err)
		}
		// Control: without a grant the same reference is not refused by this
		// rule; it goes on to the fetch, which fails for its own reason.
		_, _, err = loadImageBytes(context.Background(), remote, true)
		if err == nil || strings.Contains(err.Error(), refusal) {
			t.Fatalf("loadImageBytes(%q) without a grant = %v, want the fetch's own failure", remote, err)
		}
	}

	inline := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("not really a png"))
	mediaType, data, err := loadImageBytes(grantCtx, inline, true)
	if err != nil || mediaType != "image/png" || string(data) != "not really a png" {
		t.Fatalf("an inline image under a grant = (%q, %q, %v)", mediaType, data, err)
	}
}
