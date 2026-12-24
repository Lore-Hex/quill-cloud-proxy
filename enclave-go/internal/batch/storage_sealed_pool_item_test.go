package batch

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// TestSealedPoolItemMatchesItsOwnOrder: the client lets an item of a sealed
// Pool batch run under a grant of its own batch's order alone, and finds that
// order from the batch's id. The two ids are made here, so a change to either
// that the client does not know shows in this test. The grant is that of the
// order this package registers for the batch, the context and the key those
// the batch worker gives the item.
func TestSealedPoolItemMatchesItsOwnOrder(t *testing.T) {
	id, other := randomID("batch_pool_", 16), randomID("batch_pool_", 16)
	if id == other {
		t.Fatal("control: two batches have one id")
	}
	const index = 7
	authorize := func(t *testing.T, batchID, orderID string) error {
		t.Helper()
		grant := trustedrouter.AuctionGrant{
			GrantID: "grant_1", OrderID: orderID, WorkspaceID: "ws_1",
			Model: "deepseek/deepseek-v3.2", UpstreamModel: "deepseek-ai/DeepSeek-V3.2-TEE",
			Provider: "chutes", EndpointID: "deepseek/deepseek-v3.2@chutes/prepaid",
		}
		ctx, _, err := trustedrouter.WithAuctionGrant(sealedItemContext(context.Background(), nil, batchID, index), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = trustedrouter.WithRequestPrivacy(ctx, grant.Model, nil, &types.ProviderRouting{MinPrivacy: "confidential", Only: []string{grant.Provider}})
		client := trustedrouter.New("http://127.0.0.1:1", "internal-token", nil)
		client.ConfigureAuctionGrants(true)
		auth, err := client.AuthorizeWithRoute(ctx, "batch-internal", &types.OpenAIChatRequest{
			Model: grant.Model, IdempotencyKey: fmt.Sprintf("tr-batch:%s:%d", batchID, index),
		}, "chat.completions")
		if err == nil && (!auth.ForSealedItem() || !auth.AuctionGranted()) {
			t.Fatalf("authorization = %+v, want one for a sealed item under a grant", auth)
		}
		return err
	}
	if err := authorize(t, id, auctionOrderIDForBatch(id)); err != nil {
		t.Fatalf("under its own order: %v", err)
	}
	if err := authorize(t, id, auctionOrderIDForBatch(other)); err == nil {
		t.Fatal("authorized under the order of another batch")
	}
	managed := "batch_" + strings.TrimPrefix(id, "batch_pool_")
	if err := authorize(t, managed, auctionOrderIDForBatch(managed)); err == nil {
		t.Fatal("an item of a managed batch was authorized under a grant")
	}
}
