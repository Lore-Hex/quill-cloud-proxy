package trustedrouter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// AuctionGrant identifies one pre-matched route allocated to an auction batch
// item. Unless Open is true, the route requires the confidential privacy floor.
// It carries slugs, IDs and the grant's price. Provider endpoints and
// credentials remain enclave-owned, and charges are settled in aggregate.
type AuctionGrant struct {
	GrantID        string
	OrderID        string
	WorkspaceID    string
	Provider       string
	Model          string
	UpstreamModel  string
	EndpointID     string
	RevealProvider bool
	Open           bool
	// Price is what the buyer pays, in microdollars per billion weighted
	// tokens. It is only told to the provider (SetPoolHeaders): nothing is
	// charged from it here, and it may be zero when it is not known.
	Price int64
}

// AuctionGrantOutcome is a snapshot of one granted item's execution record.
type AuctionGrantOutcome struct {
	Authorized bool
	Settled    bool
	Failed     bool
	// Usage is the usage Settle was given: every count and plain member,
	// and a copy of each of its two lists. Two members are left out: Trace and Metadata
	// are free-form objects that nothing reads from a run. Without them the
	// record holds no memory that the caller of Settle, or the holder of an
	// earlier snapshot, can still reach. For an item of a sealed batch it is
	// the token counts alone.
	Usage       Usage
	ErrorStatus int
	ErrorType   string
	// ProviderAttempts counts the invocations of the provider's adapter made
	// for this item, whatever became of the item afterwards. An invocation
	// that ended in an error the gateway raised itself is not counted: an
	// error marked local, a fault in the request's own input, an
	// adapter.AdapterError, or an error from an invocation that asked the
	// network for no connection (an adapter that refused before sending
	// anything). The provider loop in cmd/enclave tells the last from a
	// failed send with an upstreamtrace.Watch on the invocation's context.
	// For compatibility, an error raised before sending with 400, 413, 415 or
	// 422 is counted with that status, so the worker reads it as it reads a
	// provider's refusal with that status. For an item of a sealed batch, an
	// invocation without output is not counted either when the batch worker's
	// own check (sendcheck) refused one of its sends.
	ProviderAttempts int
	// The four fields below describe the last counted invocation only, and
	// are kept apart from ErrorStatus, which is what the buyer was answered.
	// Nothing that happens after that invocation returned changes them: not
	// a wait before another try that a deadline cut short, and not a failure
	// of the gateway's own afterwards.
	//
	// ProviderRawStatus is the HTTP status its error carried, and 0 when it
	// succeeded or failed without one (a connection failure, a time limit,
	// a response that broke off). It is noted whatever the three flags say.
	// ProviderAnswered says its output had begun: at least one byte of the
	// answer had arrived. A success status line alone does not count.
	// ProviderFailed says it ended of its own accord in an error, or without
	// output. It is false when the invocation completed with output,
	// whatever the gateway did with that output afterwards, and false when
	// the invocation was cut short: by the gateway closing the stream the
	// provider was writing to, by the gateway cancelling it once it needed
	// nothing more or after a failure of its own, or by the end of the
	// request. One limit of the gateway's is not such a cut: when no output
	// has begun within the gateway's wait for the first output, the gateway
	// ends that one try, and the try is noted as failed without a status,
	// since the provider sent nothing in the time it had.
	// ProviderInterrupted says it was cut short by the end of the request:
	// the context the grant was bound to had ended when it returned, so its
	// end may be a deadline's doing and not the provider's. An invocation
	// the gateway cancelled while the request was still live is not
	// interrupted in this sense.
	ProviderRawStatus   int
	ProviderAnswered    bool
	ProviderFailed      bool
	ProviderInterrupted bool
	DuplicateTerminals  int
}

// Tokens returns the whole prompt, cached tokens included, and the output that
// the settled usage counts, and zeros for counts that cannot be right.
func (o AuctionGrantOutcome) Tokens() (prompt, output int) {
	counts, ok := sealedCounts(o.Usage)
	if !ok {
		return 0, 0
	}
	return counts.InputTokens, counts.OutputTokens
}

// AuctionProviderAttempt is what is noted about one counted invocation of
// the provider's adapter for a granted item: a number and three flags,
// never error text. RawStatus, Answered and Failed become the outcome's
// fields of those names. Cancelled says the invocation had been cancelled
// when it returned: the context the gateway cancels at the end of the
// request, once it has the whole answer, or after a failure of its own had
// ended. The end of one try's wait for the first output does not cancel
// that context and is not meant. The run notes the invocation as
// interrupted only when the context the grant was bound to had ended as
// well.
type AuctionProviderAttempt struct {
	RawStatus int
	Answered  bool
	Failed    bool
	Cancelled bool
}

// AuctionGrantRun is the per-item execution record attached to a request
// context by WithAuctionGrant. All methods are safe for concurrent use.
type AuctionGrantRun struct {
	mu                  sync.Mutex
	grant               AuctionGrant
	requestDone         <-chan struct{}
	claimed             bool
	authorized          bool
	settled             bool
	failed              bool
	usage               Usage
	errorStatus         int
	errorType           string
	providerRawStatus   int
	providerAnswered    bool
	providerFailed      bool
	providerInterrupted bool
	providerAttempts    int
	duplicateTerminals  int
}

type auctionGrantRunContextKey struct{}

// WithAuctionGrant validates the grant's identifying fields and binds one
// single-use AuctionGrantRun to ctx. A context that already carries a run is
// refused. The run watches for the end of ctx, which is how it tells an
// invocation that the request's end cut short from one the gateway ended
// itself.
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
		Open:           grant.Open,
		Price:          grant.Price,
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
	run := &AuctionGrantRun{grant: normalized, requestDone: ctx.Done()}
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
		Authorized:          r.authorized,
		Settled:             r.settled,
		Failed:              r.failed,
		Usage:               cloneAuctionUsage(r.usage),
		ErrorStatus:         r.errorStatus,
		ErrorType:           r.errorType,
		ProviderRawStatus:   r.providerRawStatus,
		ProviderAnswered:    r.providerAnswered,
		ProviderFailed:      r.providerFailed,
		ProviderInterrupted: r.providerInterrupted,
		ProviderAttempts:    r.providerAttempts,
		DuplicateTerminals:  r.duplicateTerminals,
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

func (r *AuctionGrantRun) recordProviderAttempt(attempt AuctionProviderAttempt) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providerAttempts++
	r.providerRawStatus = max(attempt.RawStatus, 0)
	r.providerAnswered = attempt.Answered
	r.providerFailed = attempt.Failed
	r.providerInterrupted = attempt.Cancelled && r.requestEnded()
}

// requestEnded reports whether the context the grant was bound to has ended.
func (r *AuctionGrantRun) requestEnded() bool {
	select {
	case <-r.requestDone:
		return true
	default:
		return false
	}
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
// for none) and three flags. No error text is accepted or retained. It is a
// no-op for nil or non-grant authorizations.
func (a *Authorization) RecordAuctionProviderAttempt(attempt AuctionProviderAttempt) {
	if a == nil || a.auctionRun == nil {
		return
	}
	a.auctionRun.recordProviderAttempt(attempt)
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
	return ProviderPinAllows(ctx, provider)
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
	if req.AdditionalCostReservationMicrodollars != 0 {
		// A grant settles tokens only.
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusBadRequest,
			Type:       "pool_grant_hosted_tool",
			Message:    "a pool grant does not cover hosted tools",
		}
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	if len(qtypes.RequestInputModalities(req)) != 0 {
		// A grant is sold for text, and bounds what text can cost. No run of this
		// request can succeed, and the grant has no part in that: "client_error"
		// ends the request and leaves the grant to the others.
		err := &ControlPlaneError{
			Path:       "/internal/gateway/authorize",
			StatusCode: http.StatusBadRequest,
			Type:       "pool_grant_text_only",
			Message:    "a pool grant covers text alone",
		}
		run.recordFailed(err.StatusCode, "client_error")
		return nil, err
	}
	if !grant.Open && !ConfidentialOnly(ctx) {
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
	// An item of a sealed batch was let in by validateSealedChatAuthorization.
	// Its authorization carries its mark, as one of the control plane's does.
	item, marked := ctx.Value(sealedItemKey{}).(sealedItem)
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
		sealed:             marked,
		sealedMark:         item.settled,
	}
	if err := validateConfidentialAuthorization(ctx, auth); err != nil {
		run.recordFailed(err.StatusCode, err.Type)
		return nil, err
	}
	auth.trackHold()
	run.markAuthorized()
	return auth, nil
}

// sealedAuctionUsage is what the run of a sealed item keeps of a settlement:
// its token counts, which is all that a portion is settled for. The labels that
// came with the request (a user, a session, an app and its categories) were
// sealed with it, and nothing reads them from a run.
func sealedAuctionUsage(usage Usage) Usage {
	return Usage{
		InputTokens:                usage.InputTokens,
		OutputTokens:               usage.OutputTokens,
		UsageEstimated:             usage.UsageEstimated,
		ReasoningTokens:            usage.ReasoningTokens,
		CacheReadInputTokens:       usage.CacheReadInputTokens,
		CacheCreationInputTokens:   usage.CacheCreationInputTokens,
		CacheCreation1hInputTokens: usage.CacheCreation1hInputTokens,
		InputExcludesCache:         usage.InputExcludesCache,
	}
}

// cloneAuctionUsage is the usage a run keeps and the usage a snapshot hands
// out: every plain member, a copy of each list, and neither of the two
// members that could carry memory shared with someone else.
func cloneAuctionUsage(usage Usage) Usage {
	cloned := usage
	cloned.Trace = nil
	cloned.Metadata = nil
	cloned.RouteFailures = slices.Clone(usage.RouteFailures)
	cloned.AppCategories = slices.Clone(usage.AppCategories)
	return cloned
}
