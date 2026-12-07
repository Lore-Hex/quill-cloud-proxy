package trustedrouter

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// AuctionGrant identifies one pre-matched confidential route allocated to an
// auction batch item. It carries only slugs and IDs: provider endpoints,
// credentials, and pricing remain enclave-owned or settled in aggregate.
type AuctionGrant struct {
	GrantID        string
	OrderID        string
	WorkspaceID    string
	Provider       string
	Model          string
	UpstreamModel  string
	EndpointID     string
	RevealProvider bool
}

// AuctionGrantOutcome is a snapshot of one granted item's execution record.
type AuctionGrantOutcome struct {
	Authorized bool
	Settled    bool
	Failed     bool
	// Usage is the usage Settle was given, without its ShadowObservation:
	// that is bookkeeping for the control plane's shadow comparison, which a
	// granted item takes no part in.
	Usage       Usage
	ErrorStatus int
	ErrorType   string
	// ProviderAttempts counts the invocations of the provider's adapter made
	// for this item, whatever became of the item afterwards. An invocation
	// that ended in an error the gateway raised itself (marked local, or a
	// fault in the request's own input) is not counted. An adapter that
	// refuses a request before sending it without marking the error so is
	// counted: the gateway cannot tell that from a failed send.
	ProviderAttempts int
	// ProviderRawStatus and ProviderAnswered describe the last counted
	// invocation only. ProviderRawStatus is the HTTP status its error
	// carried, and 0 when it succeeded or failed without one (a connection
	// failure, a time limit, a response that broke off). ProviderAnswered
	// says the provider answered it with a success status line or with
	// output, whatever became of that response afterwards. Both are kept
	// apart from ErrorStatus, which is what the buyer was answered, and a
	// cancellation after the invocation leaves them as they were.
	ProviderRawStatus  int
	ProviderAnswered   bool
	DuplicateTerminals int
}

// AuctionGrantRun is the per-item execution record attached to a request
// context by WithAuctionGrant. All methods are safe for concurrent use.
type AuctionGrantRun struct {
	mu                 sync.Mutex
	grant              AuctionGrant
	claimed            bool
	authorized         bool
	settled            bool
	failed             bool
	usage              Usage
	errorStatus        int
	errorType          string
	providerRawStatus  int
	providerAnswered   bool
	providerAttempts   int
	duplicateTerminals int
}

type auctionGrantRunContextKey struct{}

// WithAuctionGrant validates the grant's identifying fields and binds one
// single-use AuctionGrantRun to ctx. A context that already carries a run is
// refused.
func WithAuctionGrant(ctx context.Context, grant AuctionGrant) (context.Context, *AuctionGrantRun, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, nil, fmt.Errorf("trustedrouter: context already carries a pool grant")
	}
	normalized := AuctionGrant{
		GrantID:        strings.TrimSpace(grant.GrantID),
		OrderID:        strings.TrimSpace(grant.OrderID),
		WorkspaceID:    strings.TrimSpace(grant.WorkspaceID),
		Provider:       strings.TrimSpace(grant.Provider),
		Model:          strings.TrimSpace(grant.Model),
		UpstreamModel:  strings.TrimSpace(grant.UpstreamModel),
		EndpointID:     strings.TrimSpace(grant.EndpointID),
		RevealProvider: grant.RevealProvider,
	}
	for _, field := range []struct {
		name  string
		value string
	}{
		{"grant_id", normalized.GrantID},
		{"order_id", normalized.OrderID},
		{"workspace_id", normalized.WorkspaceID},
		{"provider", normalized.Provider},
		{"model", normalized.Model},
		{"upstream_model", normalized.UpstreamModel},
		{"endpoint_id", normalized.EndpointID},
	} {
		if field.value == "" {
			return nil, nil, fmt.Errorf("trustedrouter: pool grant %s is required", field.name)
		}
	}
	run := &AuctionGrantRun{grant: normalized}
	return context.WithValue(ctx, auctionGrantRunContextKey{}, run), run, nil
}

// HasAuctionGrant reports whether ctx carries an auction grant run.
func HasAuctionGrant(ctx context.Context) bool {
	return auctionGrantRunFromContext(ctx) != nil
}

func auctionGrantRunFromContext(ctx context.Context) *AuctionGrantRun {
	if ctx == nil {
		return nil
	}
	run, _ := ctx.Value(auctionGrantRunContextKey{}).(*AuctionGrantRun)
	return run
}

// Grant returns the validated grant bound to this run.
func (r *AuctionGrantRun) Grant() AuctionGrant {
	if r == nil {
		return AuctionGrant{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.grant
}

// Outcome returns a consistent snapshot of the run's outcome.
func (r *AuctionGrantRun) Outcome() AuctionGrantOutcome {
	if r == nil {
		return AuctionGrantOutcome{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return AuctionGrantOutcome{
		Authorized:         r.authorized,
		Settled:            r.settled,
		Failed:             r.failed,
		Usage:              cloneAuctionUsage(r.usage),
		ErrorStatus:        r.errorStatus,
		ErrorType:          r.errorType,
		ProviderRawStatus:  r.providerRawStatus,
		ProviderAnswered:   r.providerAnswered,
		ProviderAttempts:   r.providerAttempts,
		DuplicateTerminals: r.duplicateTerminals,
	}
}

func (r *AuctionGrantRun) claim() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.claimed {
		return false
	}
	r.claimed = true
	return true
}

func (r *AuctionGrantRun) markAuthorized() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.authorized = true
}

func (r *AuctionGrantRun) recordAuthorizeFailureIfUnclaimed(status int, errorType string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.claimed {
		return
	}
	r.claimed = true
	if r.settled || r.failed {
		r.duplicateTerminals++
		return
	}
	r.failed = true
	r.errorStatus = status
	r.errorType = errorType
}

func (r *AuctionGrantRun) recordSettled(usage Usage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled || r.failed {
		r.duplicateTerminals++
		return
	}
	r.settled = true
	r.usage = cloneAuctionUsage(usage)
}

func (r *AuctionGrantRun) recordFailed(status int, errorType string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled || r.failed {
		r.duplicateTerminals++
		return
	}
	r.failed = true
	r.errorStatus = status
	r.errorType = errorType
}

func (r *AuctionGrantRun) recordProviderAttempt(rawStatus int, answered bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providerAttempts++
	r.providerRawStatus = max(rawStatus, 0)
	r.providerAnswered = answered
}

// ConfigureAuctionGrants controls whether this client may issue local
// authorizations for auction grants. Call once at startup from the measured
// binary switch before serving traffic. Defaults to false (fail closed).
func (c *Client) ConfigureAuctionGrants(enabled bool) {
	if c != nil {
		c.auctionGrantsEnabled = enabled
	}
}

// AuctionGranted reports whether this authorization was issued locally for an
// auction grant. It is false for nil and for every authorization the control
// plane issued.
func (a *Authorization) AuctionGranted() bool {
	return a != nil && a.auctionRun != nil
}

// RecordAuctionProviderAttempt records one invocation of the provider's
// adapter on an auction grant authorization: it counts the attempt and
// replaces what is kept of the one before it with this one's HTTP status (0
// for none) and whether the provider answered. A number and a flag only: no
// error text is accepted or retained. It is a no-op for nil or non-grant
// authorizations.
func (a *Authorization) RecordAuctionProviderAttempt(rawStatus int, answered bool) {
	if a == nil || a.auctionRun == nil {
		return
	}
	a.auctionRun.recordProviderAttempt(rawStatus, answered)
}

var errAuctionGrantNoControlPlane = errors.New("trustedrouter: pool grant authorization cannot be sent to the control plane")

func auctionGrantUnsupportedRouteError(path string) *ControlPlaneError {
	return &ControlPlaneError{
		Path:       path,
		StatusCode: http.StatusBadRequest,
		Type:       "pool_grant_unsupported_route",
		Message:    "pool grants are not supported for this route",
	}
}

func auctionGrantControlPlaneForbiddenError(path string) *ControlPlaneError {
	return &ControlPlaneError{
		Path:       path,
		StatusCode: http.StatusServiceUnavailable,
		Type:       "pool_grant_control_plane_forbidden",
		Message:    "control-plane calls are disabled for pool grants",
	}
}

func providerPinAllowsExact(ctx context.Context, provider string) bool {
	if provider == "" {
		return false
	}
	pin, ok := ctx.Value(providerPinKey{}).(providerPin)
	if !ok || len(pin) != 1 {
		return false
	}
	_, allowed := pin[provider]
	return allowed
}

func (c *Client) authorizeAuctionGrant(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	routeType string,
	run *AuctionGrantRun,
) (*Authorization, error) {
	if c == nil || !c.auctionGrantsEnabled {
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusServiceUnavailable,
			Type:       "pool_grants_disabled",
			Message:    "pool grant execution is disabled",
		}
		run.recordAuthorizeFailureIfUnclaimed(err.StatusCode, err.Type)
		return nil, err
	}
	switch routeType {
	case "chat.completions", "responses", "messages":
	default:
		return nil, auctionGrantUnsupportedRouteError("/internal/gateway/authorize")
	}
	if !run.claim() {
		return nil, &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusConflict,
			Type:       "pool_grant_already_used",
			Message:    "pool grant has already been used",
		}
	}
	grant := run.Grant()
	if strings.TrimSpace(grant.Provider) == "" || strings.TrimSpace(grant.Model) == "" || strings.TrimSpace(grant.UpstreamModel) == "" {
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusServiceUnavailable,
			Type:       "invalid_pool_grant",
			Message:    "pool grant is missing route identity",
		}
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	if req == nil || req.Model != grant.Model {
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusBadRequest,
			Type:       "pool_grant_model_mismatch",
			Message:    "request model does not match pool grant",
		}
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	if !ConfidentialOnly(ctx) {
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusServiceUnavailable,
			Type:       "pool_grant_confidential_required",
			Message:    "pool grant requires confidential privacy floor",
		}
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	if !HasProviderPin(ctx) {
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusServiceUnavailable,
			Type:       "pool_grant_provider_pin_required",
			Message:    "pool grant requires a provider pin",
		}
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	if !providerPinAllowsExact(ctx, grant.Provider) {
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusServiceUnavailable,
			Type:       "pool_grant_provider_pin_mismatch",
			Message:    "pool grant requires an exact provider pin",
		}
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	routing := req.Provider
	if routing != nil && len(req.InternalDecisionHosts) != 0 {
		generated := *routing
		generated.Only = nil
		routing = &generated
	}
	ctx = WithRequestPrivacy(ctx, req.Model, req.Models, routing)

	auth := &Authorization{
		WorkspaceID:        grant.WorkspaceID,
		Model:              grant.Model,
		UpstreamModel:      grant.UpstreamModel,
		EndpointID:         grant.EndpointID,
		Provider:           grant.Provider,
		RequestedModel:     req.Model,
		ResponseModel:      grant.Model,
		HidePublicMetadata: !grant.RevealProvider,
		UsageType:          "Credits",
		RouteType:          routeType,
		GatewayRegion:      c.region,
		auctionRun:         run,
	}
	if err := validateConfidentialAuthorization(ctx, auth); err != nil {
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	auth.trackHold()
	run.markAuthorized()
	return auth, nil
}

func cloneAuctionUsage(usage Usage) Usage {
	cloned := usage
	cloned.ShadowObservation = ShadowObservation{}
	cloned.RouteFailures = slices.Clone(usage.RouteFailures)
	cloned.AppCategories = slices.Clone(usage.AppCategories)
	if usage.Trace != nil {
		cloned.Trace = maps.Clone(usage.Trace)
	}
	if usage.Metadata != nil {
		cloned.Metadata = maps.Clone(usage.Metadata)
	}
	return cloned
}
