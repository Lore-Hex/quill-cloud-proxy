package trustedrouter

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type countingCredentialGuard struct{ before, after atomic.Int64 }

func (g *countingCredentialGuard) BeforeCredentialCheck(context.Context, string) error {
	g.before.Add(1)
	return nil
}

func (g *countingCredentialGuard) AfterCredentialCheck(context.Context, string, error) {
	g.after.Add(1)
}

// The two key lookups refuse a grant context before the credential guard
// hears of them, so a granted request's refusals are never counted against
// the buyer's key.
func TestAuctionGrantKeyLookupsLeaveTheCredentialGuardAlone(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	guard := &countingCredentialGuard{}
	client.SetCredentialGuard(guard)
	ctx, _ := grantedContext(t, validTestAuctionGrant())

	_, err := client.ValidateKeyInfo(ctx, "b", "chat.completions")
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_control_plane_forbidden")
	_, _, err = client.KeyInfo(ctx, "b")
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_control_plane_forbidden")
	if before, after := guard.before.Load(), guard.after.Load(); before != 0 || after != 0 {
		t.Fatalf("the credential guard heard of a granted request: before=%d after=%d", before, after)
	}
	cp.assertZeroCalls(t)

	// Control: without a grant each lookup passes through the guard, so the
	// zero counts above are the refusals' doing.
	_, _ = client.ValidateKeyInfo(context.Background(), "b", "chat.completions")
	_, _, _ = client.KeyInfo(context.Background(), "b")
	if before, after := guard.before.Load(), guard.after.Load(); before != 2 || after != 2 {
		t.Fatalf("control: the credential guard counted before=%d after=%d, want 2 and 2", before, after)
	}
}

// With the switch off, an authorize on a run that already has its end leaves
// that end, and everything else on the run, as it was.
func TestAuctionGrantSwitchOffLeavesAFinishedRunAsItWas(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)
	req := &qtypes.OpenAIChatRequest{Model: grant.Model}

	auth, err := client.AuthorizeWithRoute(ctx, "b", req, "chat.completions")
	if err != nil {
		t.Fatalf("AuthorizeWithRoute: %v", err)
	}
	if _, err := client.Settle(ctx, auth, Usage{InputTokens: 5, OutputTokens: 7}); err != nil {
		t.Fatalf("Settle: %v", err)
	}
	before := run.Outcome()

	client.ConfigureAuctionGrants(false)
	_, err = client.AuthorizeWithRoute(ctx, "b", req, "chat.completions")
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grants_disabled")

	after := run.Outcome()
	if !after.Settled || after.Failed || after.DuplicateTerminals != 0 || after.ErrorStatus != 0 || after.ErrorType != "" ||
		after.Usage.InputTokens != before.Usage.InputTokens || after.Usage.OutputTokens != before.Usage.OutputTokens {
		t.Fatalf("the refusal changed a finished run: before %#v, after %#v", before, after)
	}
	cp.assertZeroCalls(t)
}
