package trustedrouter

import (
	"context"
	"net/http"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func assertAuctionRunUnused(t *testing.T, run *AuctionGrantRun) {
	t.Helper()
	if o := run.Outcome(); o.Authorized || o.Settled || o.Failed || o.ErrorStatus != 0 || o.ErrorType != "" ||
		o.ProviderAttempts != 0 || o.DuplicateTerminals != 0 {
		t.Fatalf("the run was touched: %#v", o)
	}
}

// A route the grant seam does not serve is refused without touching the run:
// that refusal is not the item's outcome, and the run can still be used once
// on a supported route.
func TestAuctionGrantUnsupportedRouteLeavesTheRunUnused(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)
	req := &qtypes.OpenAIChatRequest{Model: grant.Model}

	auth, err := client.AuthorizeWithRoute(ctx, "b", req, "images")
	if auth != nil {
		t.Fatalf("an unsupported route returned an authorization: %#v", auth)
	}
	assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_unsupported_route")
	assertAuctionRunUnused(t, run)

	auth, err = client.AuthorizeWithRoute(ctx, "b", req, "chat.completions")
	if err != nil || !auth.AuctionGranted() {
		t.Fatalf("the run could not be used after an unsupported route: (%#v, %v)", auth, err)
	}
	if o := run.Outcome(); !o.Authorized || o.Failed || o.Settled {
		t.Fatalf("outcome after the supported authorize = %#v", o)
	}
	cp.assertZeroCalls(t)
}

// The checks every authorization passes before the grant branch run under a
// grant too: a retired model id, as the model or among the fallbacks, is
// refused as it is for any request, and that refusal does not use the run up.
func TestAuctionGrantRetiredModelIsRefusedBeforeTheGrantBranch(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)

	for _, req := range []*qtypes.OpenAIChatRequest{
		{Model: "tr-custom-model/abc"},
		{Model: grant.Model, Models: []string{"nyte/user-1"}},
	} {
		auth, err := client.AuthorizeWithRoute(ctx, "b", req, "chat.completions")
		if auth != nil {
			t.Fatalf("a retired model returned an authorization: %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusGone, "model_not_supported")
		assertAuctionRunUnused(t, run)
	}

	auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
	if err != nil || !auth.AuctionGranted() {
		t.Fatalf("the run could not be used after the retired-model refusals: (%#v, %v)", auth, err)
	}
	cp.assertZeroCalls(t)
}

func TestAuctionGrantLocalAuthorizationCarriesTheGatewayRegion(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	client.region = "europe-west4"
	grant := validTestAuctionGrant()
	ctx, _ := grantedContext(t, grant)

	auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "messages")
	if err != nil {
		t.Fatalf("AuthorizeWithRoute: %v", err)
	}
	if auth.GatewayRegion != "europe-west4" || auth.RouteType != "messages" {
		t.Fatalf("local authorization = (region %q, route %q), want (europe-west4, messages)", auth.GatewayRegion, auth.RouteType)
	}
	cp.assertZeroCalls(t)
}

// Both transports every control-plane call goes through refuse a context that
// carries a grant, whatever called them.
func TestAuctionGrantTransportsRefuseAGrantContext(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	ctx, _ := grantedContext(t, validTestAuctionGrant())
	const path = "/internal/gateway/auction-guard-probe"

	resp, endpoint, err := client.postToControlPlaneWithBootAuth(ctx, path, []byte(`{}`), -1, "")
	if resp != nil || endpoint != -1 {
		t.Fatalf("POST under a grant = (%v, %d), want (nil, -1)", resp, endpoint)
	}
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_control_plane_forbidden")
	resp, endpoint, err = client.getFromControlPlaneWithBootAuth(ctx, path, -1, "")
	if resp != nil || endpoint != -1 {
		t.Fatalf("GET under a grant = (%v, %d), want (nil, -1)", resp, endpoint)
	}
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_control_plane_forbidden")
	cp.assertZeroCalls(t)

	// Control: the same two calls without a grant reach the server, so the
	// zero count above is the guard's doing.
	for _, call := range []func() (*http.Response, int, error){
		func() (*http.Response, int, error) {
			return client.postToControlPlaneWithBootAuth(context.Background(), path, []byte(`{}`), -1, "")
		},
		func() (*http.Response, int, error) {
			return client.getFromControlPlaneWithBootAuth(context.Background(), path, -1, "")
		},
	} {
		before := cp.total.Load()
		resp, _, _ := call()
		if resp != nil {
			_ = resp.Body.Close()
		}
		if cp.total.Load() == before {
			t.Fatal("control: a call without a grant did not reach the server")
		}
	}
}

func TestAuctionGrantIsNeverSettledThroughTheAsyncPath(t *testing.T) {
	c := New("https://trustedrouter.com", "internal-token", nil)
	c.asyncNegotiate, c.asyncShadow = true, false
	ordinary := &Authorization{async: &asyncAuthorization{}}
	if !c.AsyncSettlementNegotiated(ordinary) {
		t.Fatal("control: a negotiated ordinary authorization must report true")
	}
	granted := &Authorization{async: &asyncAuthorization{}, auctionRun: &AuctionGrantRun{}}
	if c.AsyncSettlementNegotiated(granted) {
		t.Fatal("a grant authorization reported asynchronous settlement")
	}
}

// What Settle is given is recorded as a copy the caller cannot change
// afterwards, with every token count and without the ShadowObservation.
func TestAuctionGrantOutcomeUsageIsACopyWithoutTheShadowObservation(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)
	auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "responses")
	if err != nil {
		t.Fatalf("AuthorizeWithRoute: %v", err)
	}
	usage := Usage{
		RequestID:            "req_copy",
		InputTokens:          17,
		OutputTokens:         29,
		ReasoningTokens:      3,
		CacheReadInputTokens: 5,
		ShadowObservation:    ObserveShadowUsage(true, "default"),
		RouteFailures:        []string{"failure"},
		AppCategories:        []string{"category"},
		Trace: map[string]any{
			"trace":  "kept",
			"nested": map[string]any{"value": "kept"},
			"list":   []any{map[string]any{"value": "kept"}, "plain"},
		},
		Metadata: map[string]any{
			"meta":   "kept",
			"nested": map[string]any{"value": "kept"},
			"tags":   []string{"kept"},
			"labels": map[string]string{"value": "kept"},
		},
	}
	// nestedValues reads every nested value of a usage's two objects.
	nestedValues := func(u Usage) []any {
		return []any{
			u.Trace["nested"].(map[string]any)["value"],
			u.Trace["list"].([]any)[0].(map[string]any)["value"],
			u.Metadata["nested"].(map[string]any)["value"],
			u.Metadata["tags"].([]string)[0],
			u.Metadata["labels"].(map[string]string)["value"],
		}
	}
	changeNested := func(u Usage) {
		u.Trace["nested"].(map[string]any)["value"] = "changed"
		u.Trace["list"].([]any)[0].(map[string]any)["value"] = "changed"
		u.Metadata["nested"].(map[string]any)["value"] = "changed"
		u.Metadata["tags"].([]string)[0] = "changed"
		u.Metadata["labels"].(map[string]string)["value"] = "changed"
	}
	allKept := func(values []any) bool {
		for _, value := range values {
			if value != "kept" {
				return false
			}
		}
		return len(values) == 5
	}
	if usage.ShadowObservation == (ShadowObservation{}) {
		t.Fatal("control: the observation handed to Settle must not be empty")
	}
	if _, err := client.Settle(ctx, auth, usage); err != nil {
		t.Fatalf("Settle: %v", err)
	}
	usage.RouteFailures[0], usage.AppCategories[0] = "changed", "changed"
	usage.Trace["trace"], usage.Metadata["meta"] = "changed", "changed"
	changeNested(usage)

	got := run.Outcome().Usage
	if got.RequestID != "req_copy" || got.InputTokens != 17 || got.OutputTokens != 29 ||
		got.ReasoningTokens != 3 || got.CacheReadInputTokens != 5 {
		t.Fatalf("recorded usage lost a count: %#v", got)
	}
	if got.ShadowObservation != (ShadowObservation{}) {
		t.Fatalf("recorded usage kept the shadow observation: %#v", got.ShadowObservation)
	}
	if len(got.RouteFailures) != 1 || got.RouteFailures[0] != "failure" ||
		len(got.AppCategories) != 1 || got.AppCategories[0] != "category" ||
		got.Trace["trace"] != "kept" || got.Metadata["meta"] != "kept" || !allKept(nestedValues(got)) {
		t.Fatalf("recorded usage shares memory with the caller's: %#v", got)
	}
	got.RouteFailures[0], got.Metadata["meta"] = "changed", "changed"
	changeNested(got)
	again := run.Outcome().Usage
	if again.RouteFailures[0] != "failure" || again.Metadata["meta"] != "kept" || !allKept(nestedValues(again)) {
		t.Fatalf("a snapshot shares memory with the record: %#v", again)
	}
	cp.assertZeroCalls(t)
}

// The exported recorder is a no-op for anything but a grant authorization.
func TestAuctionGrantProviderAttemptRecorderIgnoresOtherAuthorizations(t *testing.T) {
	var none *Authorization
	none.RecordAuctionProviderAttempt(AuctionProviderAttempt{RawStatus: 529, Answered: true})
	(&Authorization{}).RecordAuctionProviderAttempt(AuctionProviderAttempt{RawStatus: 529, Answered: true})

	ended, end := context.WithCancel(context.Background())
	end()
	_, run, err := WithAuctionGrant(ended, validTestAuctionGrant())
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	(&Authorization{auctionRun: run}).RecordAuctionProviderAttempt(AuctionProviderAttempt{RawStatus: 503, Answered: true, Failed: true, Cancelled: true})
	if o := run.Outcome(); o.ProviderAttempts != 1 || o.ProviderRawStatus != 503 || !o.ProviderAnswered || !o.ProviderFailed || !o.ProviderInterrupted {
		t.Fatalf("the recorder did not reach the run: %#v", o)
	}
}
