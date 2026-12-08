package trustedrouter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	auctionRoutePrefix = "/internal/gateway/auction/"

	// Per-call timeouts for internal auction control-plane RPCs.
	// Existing internal calls rely on newControlPlaneHTTPClient's 30s client
	// timeout (and 25s ResponseHeaderTimeout on direct builds) or per-call
	// budgets such as refundDeadline (10s) and spendlease.ReserveBudget (28s).
	// Registration may send up to 50,000 request bounds and place a Spanner
	// hold, so it gets 25s; the smaller control/grant RPCs get 10s.
	auctionRegisterTimeout = 25 * time.Second
	auctionCallTimeout     = 10 * time.Second

	auctionMaxRegisterRequests = 50_000
	auctionMaxReadyLimit       = 500
	auctionMaxClaimLimit       = 100
	auctionMaxLeaseSeconds     = 3600
	auctionMaxOverloadDetail   = 200
)

// AuctionRequestBound is one [input_tokens, max_output_tokens] pair registered
// for a Pool batch request.
type AuctionRequestBound [2]int64

type AuctionOrderRegisterRequest struct {
	OrderID          string                `json:"order_id"`
	BatchID          string                `json:"batch_id"`
	APIKeyLookupHash string                `json:"api_key_lookup_hash"`
	Grade            string                `json:"grade"`
	LimitBPS         int                   `json:"limit_bps"`
	LifetimeSeconds  int                   `json:"lifetime_seconds"`
	OnDeadline       string                `json:"on_deadline"`
	Instant          bool                  `json:"instant,omitempty"`
	Requests         []AuctionRequestBound `json:"requests"`
}

type AuctionOrderRegisterResult struct {
	OrderID          string `json:"order_id"`
	Status           string `json:"status"`
	CeilingPrice     int64  `json:"ceiling_price"`
	HoldMicrodollars int64  `json:"hold_microdollars"`
	ExpiresAt        string `json:"expires_at"`
	Created          bool   `json:"created"`
	WorkspaceID      string `json:"workspace_id"`
}

type AuctionOrderCancelRequest struct {
	OrderID          string `json:"order_id"`
	APIKeyLookupHash string `json:"api_key_lookup_hash"`
}

type AuctionOrderCancelResult struct {
	OrderID string `json:"order_id"`
	Status  string `json:"status"`
}

type AuctionOrderStatusRequest struct {
	OrderID          string `json:"order_id"`
	APIKeyLookupHash string `json:"api_key_lookup_hash"`
}

type AuctionOrderStatusResult struct {
	OrderID             string `json:"order_id"`
	Status              string `json:"status"`
	Quantity            int    `json:"quantity"`
	FilledQuantity      int    `json:"filled_quantity"`
	OpenQuantity        int    `json:"open_quantity"`
	HoldMicrodollars    int64  `json:"hold_microdollars"`
	ChargedMicrodollars int64  `json:"charged_microdollars"`
	ExpiresAt           string `json:"expires_at"`
	OnDeadline          string `json:"on_deadline"`
	WorkspaceID         string `json:"workspace_id"`
}

type AuctionOrdersReadyRequest struct {
	Limit        int    `json:"limit"`
	AfterOrderID string `json:"after_order_id,omitempty"`
}

type AuctionReadyOrder struct {
	OrderID         string `json:"order_id"`
	BatchID         string `json:"batch_id"`
	Grade           string `json:"grade"`
	OfferedGrants   int    `json:"offered_grants"`
	OfferedQuantity int    `json:"offered_quantity"`
}

type AuctionOrdersReadyResult struct {
	Orders []AuctionReadyOrder `json:"orders"`
}

type AuctionGrantsClaimRequest struct {
	OrderID      string `json:"order_id"`
	GatewayID    string `json:"gateway_id"`
	Limit        int    `json:"limit"`
	LeaseSeconds int    `json:"lease_seconds"`
}

type AuctionClaimedGrant struct {
	GrantID        string `json:"grant_id"`
	OrderID        string `json:"order_id"`
	Quantity       int    `json:"quantity"`
	Price          int64  `json:"price"`
	Model          string `json:"model"`
	UpstreamModel  string `json:"upstream_model,omitempty"`
	Provider       string `json:"provider"`
	RevealProvider bool   `json:"reveal_provider"`
	LeaseExpiresAt string `json:"lease_expires_at"`
}

type AuctionGrantsClaimResult struct {
	Grants []AuctionClaimedGrant `json:"grants"`
}

type AuctionGrantRenewRequest struct {
	GrantID      string `json:"grant_id"`
	GatewayID    string `json:"gateway_id"`
	LeaseSeconds int    `json:"lease_seconds"`
}

type AuctionGrantRenewResult struct {
	LeaseExpiresAt string `json:"lease_expires_at"`
}

type AuctionGrantSettleRequest struct {
	GrantID           string `json:"grant_id"`
	GatewayID         string `json:"gateway_id"`
	DeliveredQuantity int    `json:"delivered_quantity"`
	InputTokens       int64  `json:"input_tokens"`
	OutputTokens      int64  `json:"output_tokens"`
	CachedTokens      int64  `json:"cached_tokens"`
}

type AuctionGrantSettleResult struct {
	GrantID              string `json:"grant_id"`
	Status               string `json:"status"`
	ChargedMicrodollars  int64  `json:"charged_microdollars"`
	ProviderMicrodollars int64  `json:"provider_microdollars"`
	FeeMicrodollars      int64  `json:"fee_microdollars"`
}

type AuctionGrantOverloadRequest struct {
	GrantID    string `json:"grant_id"`
	GatewayID  string `json:"gateway_id"`
	StatusCode int    `json:"status_code"`
	Detail     string `json:"detail,omitempty"`
}

type AuctionGrantOverloadResult struct {
	OfferPaused bool `json:"offer_paused"`
}

// AuctionUnavailable reports whether err indicates that the control plane does
// not serve Pool or has it switched off:
//   - a *ControlPlaneError with status 404 and an empty type (missing route),
//   - a *ControlPlaneError with status 503 and type "pool_unavailable", or
//   - any other non-nil error that is not a *ControlPlaneError, except
//     context.Canceled (transport failures and timeouts).
func AuctionUnavailable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var cpErr *ControlPlaneError
	if errors.As(err, &cpErr) {
		errType := strings.TrimSpace(cpErr.Type)
		if cpErr.StatusCode == http.StatusNotFound && errType == "" {
			return true
		}
		return cpErr.StatusCode == http.StatusServiceUnavailable && errType == "pool_unavailable"
	}
	return true
}

// auctionBillingAuthorityEndpoint is the index, in the client's ordered
// endpoints, of the one every Pool route is called on.
const auctionBillingAuthorityEndpoint = 0

func (c *Client) postAuctionJSON(
	ctx context.Context,
	route string,
	timeout time.Duration,
	payload any,
	out any,
) error {
	path := auctionRoutePrefix + route
	if auctionGrantRunFromContext(ctx) != nil {
		return auctionGrantControlPlaneForbiddenError(path)
	}
	if c == nil || c.httpc == nil {
		return fmt.Errorf("trustedrouter: control-plane client is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Orders, grants and holds live with the billing authority, the first
	// configured endpoint. A Pool call goes there and nowhere else: it is
	// made once, it never moves to a fallback endpoint (whose answer about
	// an order would be another database's), and so the transport writes no
	// failover line for it, however often the worker asks.
	_, err := c.postJSONAtEndpoint(callCtx, path, payload, out, auctionBillingAuthorityEndpoint)
	return err
}

func (c *Client) AuctionOrderRegister(
	ctx context.Context,
	req AuctionOrderRegisterRequest,
) (*AuctionOrderRegisterResult, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantControlPlaneForbiddenError(auctionRoutePrefix + "orders/register")
	}
	if len(req.Requests) < 1 || len(req.Requests) > auctionMaxRegisterRequests {
		return nil, fmt.Errorf("trustedrouter: auction order register requires 1 to %d requests", auctionMaxRegisterRequests)
	}
	var decoded struct {
		Data *AuctionOrderRegisterResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "orders/register", auctionRegisterTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction orders/register: missing data in response")
	}
	return decoded.Data, nil
}

func (c *Client) AuctionOrderCancel(
	ctx context.Context,
	req AuctionOrderCancelRequest,
) (*AuctionOrderCancelResult, error) {
	var decoded struct {
		Data *AuctionOrderCancelResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "orders/cancel", auctionCallTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction orders/cancel: missing data in response")
	}
	return decoded.Data, nil
}

func (c *Client) AuctionOrderStatus(
	ctx context.Context,
	req AuctionOrderStatusRequest,
) (*AuctionOrderStatusResult, error) {
	var decoded struct {
		Data *AuctionOrderStatusResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "orders/status", auctionCallTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction orders/status: missing data in response")
	}
	return decoded.Data, nil
}

func (c *Client) AuctionOrdersReady(
	ctx context.Context,
	req AuctionOrdersReadyRequest,
) (*AuctionOrdersReadyResult, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantControlPlaneForbiddenError(auctionRoutePrefix + "orders/ready")
	}
	if req.Limit < 1 || req.Limit > auctionMaxReadyLimit {
		return nil, fmt.Errorf("trustedrouter: auction orders ready limit must be between 1 and %d", auctionMaxReadyLimit)
	}
	var decoded struct {
		Data *AuctionOrdersReadyResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "orders/ready", auctionCallTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction orders/ready: missing data in response")
	}
	return decoded.Data, nil
}

func (c *Client) AuctionGrantsClaim(
	ctx context.Context,
	req AuctionGrantsClaimRequest,
) (*AuctionGrantsClaimResult, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantControlPlaneForbiddenError(auctionRoutePrefix + "grants/claim")
	}
	if req.Limit < 1 || req.Limit > auctionMaxClaimLimit {
		return nil, fmt.Errorf("trustedrouter: auction grants claim limit must be between 1 and %d", auctionMaxClaimLimit)
	}
	if req.LeaseSeconds < 1 || req.LeaseSeconds > auctionMaxLeaseSeconds {
		return nil, fmt.Errorf("trustedrouter: auction grants claim lease_seconds must be between 1 and %d", auctionMaxLeaseSeconds)
	}
	var decoded struct {
		Data *AuctionGrantsClaimResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "grants/claim", auctionCallTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction grants/claim: missing data in response")
	}
	return decoded.Data, nil
}

func (c *Client) AuctionGrantRenew(
	ctx context.Context,
	req AuctionGrantRenewRequest,
) (*AuctionGrantRenewResult, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantControlPlaneForbiddenError(auctionRoutePrefix + "grants/renew")
	}
	if req.LeaseSeconds < 1 {
		return nil, fmt.Errorf("trustedrouter: auction grant renew lease_seconds must be positive")
	}
	var decoded struct {
		Data *AuctionGrantRenewResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "grants/renew", auctionCallTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction grants/renew: missing data in response")
	}
	return decoded.Data, nil
}

func (c *Client) AuctionGrantSettle(
	ctx context.Context,
	req AuctionGrantSettleRequest,
) (*AuctionGrantSettleResult, error) {
	var decoded struct {
		Data *AuctionGrantSettleResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "grants/settle", auctionCallTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction grants/settle: missing data in response")
	}
	return decoded.Data, nil
}

func (c *Client) AuctionGrantOverload(
	ctx context.Context,
	req AuctionGrantOverloadRequest,
) (*AuctionGrantOverloadResult, error) {
	if auctionGrantRunFromContext(ctx) != nil {
		return nil, auctionGrantControlPlaneForbiddenError(auctionRoutePrefix + "grants/overload")
	}
	if utf8.RuneCountInString(req.Detail) > auctionMaxOverloadDetail {
		return nil, fmt.Errorf("trustedrouter: auction grant overload detail exceeds %d characters", auctionMaxOverloadDetail)
	}
	var decoded struct {
		Data *AuctionGrantOverloadResult `json:"data"`
	}
	if err := c.postAuctionJSON(ctx, "grants/overload", auctionCallTimeout, req, &decoded); err != nil {
		return nil, err
	}
	if decoded.Data == nil {
		return nil, fmt.Errorf("trustedrouter: auction grants/overload: missing data in response")
	}
	return decoded.Data, nil
}
