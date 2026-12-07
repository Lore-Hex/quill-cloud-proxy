package trustedrouter

import (
	"errors"
	"net/http"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// The host's own routing rule is checked before the grant is looked at. On a
// confidential-only host a granted request whose routing lacks the
// confidential floor is refused as any other request is, and the grant is
// left unused.
func TestAuctionGrantHostRoutingIsValidatedBeforeTheGrant(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)
	ctx = WithConfidentialOnly(ctx)

	auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
	if auth != nil {
		t.Fatalf("authorized without the host's routing rule: %#v", auth)
	}
	assertControlPlaneError(t, err, http.StatusBadRequest, "confidential_privacy_required")
	assertAuctionRunUnused(t, run)

	// Control: with the floor in its routing the same request is authorized
	// on the same run, so the refusal above was the host's rule and it left
	// the grant unused.
	auth, err = client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{
		Model:    grant.Model,
		Provider: &qtypes.ProviderRouting{MinPrivacy: "confidential", Only: []string{grant.Provider}},
	}, "chat.completions")
	if err != nil || auth == nil || !auth.AuctionGranted() {
		t.Fatalf("AuthorizeWithRoute with the floor = (%#v, %v), want a granted authorization", auth, err)
	}
	cp.assertZeroCalls(t)
}

// Heartbeat and Disposition refuse on either sign of a grant: a granted
// authorization under any context, which another test covers, and any
// authorization under a granted context, which is this one.
func TestAuctionGrantHeartbeatAndDispositionRefuseUnderAGrantedContext(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	ctx, _ := grantedContext(t, validTestAuctionGrant())
	ordinary := &Authorization{AuthorizationID: "gwa-ordinary", WorkspaceID: "ws_other"}
	if ordinary.AuctionGranted() {
		t.Fatal("control: the ordinary authorization carries a grant")
	}
	if _, err := client.Heartbeat(ctx, ordinary, HeartbeatRequest{Seq: 1}); !errors.Is(err, errAuctionGrantNoControlPlane) {
		t.Fatalf("Heartbeat err = %v, want %v", err, errAuctionGrantNoControlPlane)
	}
	if _, err := client.Disposition(ctx, ordinary); !errors.Is(err, errAuctionGrantNoControlPlane) {
		t.Fatalf("Disposition err = %v, want %v", err, errAuctionGrantNoControlPlane)
	}
	cp.assertZeroCalls(t)
}
