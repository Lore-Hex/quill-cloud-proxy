package batch

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	auctionActivePrefix   = "trustedrouter-batches/v1/auction/active/"
	auctionTerminalPrefix = "trustedrouter-batches/v1/auction/jobs/"
	auctionArtifactPrefix = "trustedrouter-batches/v1/auction/artifacts/"

	auctionStateRegistering = "registering"
	auctionStateRegistered  = "registered"

	auctionPendingMaxPolls     = 5
	auctionPendingPollInterval = time.Second
)

// AuctionOrderClient is the control-plane surface used to register, inspect,
// and cancel Pool batch orders. *trustedrouter.Client satisfies this interface.
type AuctionOrderClient interface {
	AuctionOrderRegister(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error)
	AuctionOrderStatus(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error)
	AuctionOrderCancel(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error)
}

// AuctionOptions enables Pool batches on a batch Service. A nil pointer on
// Options keeps Pool batches disabled.
type AuctionOptions struct {
	Orders AuctionOrderClient
}

type auctionEncryptedPayload struct {
	APIKeyLookupHash string                              `json:"api_key_lookup_hash"`
	Requests         []Request                           `json:"requests"`
	Bounds           []trustedrouter.AuctionRequestBound `json:"bounds"`
}

type auctionJob struct {
	Batch
	OwnerLookupHash string `json:"owner_lookup_hash"`
	InputObject     string `json:"input_object"`
	ResultsObject   string `json:"results_object,omitempty"`
	LeaseOwner      string `json:"lease_owner,omitempty"`
	LeaseUntil      int64  `json:"lease_until,omitempty"`
	NextAttemptAt   int64  `json:"next_attempt_at,omitempty"`
	ExpiryAttempts  int    `json:"expiry_attempts,omitempty"`
	ExpiresAt       int64  `json:"expires_at"`
	OrderID         string `json:"order_id"`
	Grade           string `json:"grade"`
	LimitBPS        int    `json:"limit_bps"`
	LifetimeSeconds int    `json:"lifetime_seconds"`
	OnDeadline      string `json:"on_deadline"`
	MinPrivacy      string `json:"min_privacy"`
	MaxPrice        string `json:"max_price"`
	FinishWithin    string `json:"finish_within"`
	WorkspaceID     string `json:"workspace_id,omitempty"`
	// CeilingPrice is informational only (orders/status does not carry it, so
	// it can be 0 after a pending_new registration): nothing may read it for
	// money or billing decisions.
	CeilingPrice     int64  `json:"ceiling_price,omitempty"`
	HoldMicrodollars int64  `json:"hold_microdollars,omitempty"`
	State            string `json:"state"`
}

func (j auctionJob) publicBatch() Batch {
	b := j.Batch
	b.Pool = &PoolInfo{
		MaxPrice:     j.MaxPrice,
		FinishWithin: j.FinishWithin,
		OnDeadline:   j.OnDeadline,
		MinPrivacy:   j.MinPrivacy,
		OrderID:      j.OrderID,
	}
	if j.State == auctionStateRegistering {
		b.Status = StatusValidating
	}
	return b
}

func newAuctionJob(id, orderID, ownerHash string, req CreateRequest, now time.Time) auctionJob {
	cfg := req.pool
	grade := cfg.Grade
	if grade == "" {
		grade, _ = parseAuctionGrade(req.Model)
	}
	return auctionJob{
		Batch: Batch{
			ID:               id,
			Object:           ObjectType,
			Endpoint:         req.Endpoint,
			Model:            req.Model,
			CompletionWindow: cfg.FinishWithin,
			Status:           StatusValidating,
			CreatedAt:        now.Unix(),
			RequestCounts:    RequestCounts{Total: len(req.Requests)},
			Pool: &PoolInfo{
				MaxPrice:     cfg.MaxPrice,
				FinishWithin: cfg.FinishWithin,
				OnDeadline:   cfg.OnDeadline,
				MinPrivacy:   cfg.MinPrivacy,
				OrderID:      orderID,
			},
		},
		OwnerLookupHash: ownerHash,
		InputObject:     auctionInputObjectName(id),
		ExpiresAt:       now.Add(time.Duration(cfg.LifetimeSeconds) * time.Second).Unix(),
		OrderID:         orderID,
		Grade:           grade,
		LimitBPS:        cfg.LimitBPS,
		LifetimeSeconds: cfg.LifetimeSeconds,
		OnDeadline:      cfg.OnDeadline,
		MinPrivacy:      cfg.MinPrivacy,
		MaxPrice:        cfg.MaxPrice,
		FinishWithin:    cfg.FinishWithin,
		State:           auctionStateRegistering,
	}
}

func decodeAuctionJob(data []byte) (auctionJob, error) {
	var aj auctionJob
	if err := json.Unmarshal(data, &aj); err != nil {
		return aj, err
	}
	modelGrade, modelGradeOK := parseAuctionGrade(aj.Model)
	if !validAuctionBatchID(aj.ID) || !validLookupHash(aj.OwnerLookupHash) ||
		aj.Object != ObjectType || !validAuctionEndpoint(aj.Endpoint) ||
		!validAuctionGrade(aj.Grade) || !modelGradeOK || modelGrade != aj.Grade ||
		aj.OrderID != auctionOrderIDForBatch(aj.ID) ||
		aj.InputObject != auctionInputObjectName(aj.ID) ||
		(aj.ResultsObject != "" && aj.ResultsObject != auctionFinalResultsName(aj.ID)) ||
		aj.CreatedAt <= 0 || aj.ExpiresAt <= 0 ||
		aj.RequestCounts.Total <= 0 || aj.RequestCounts.Total > maxBatchRequests ||
		aj.RequestCounts.Completed < 0 || aj.RequestCounts.Failed < 0 ||
		aj.RequestCounts.Completed+aj.RequestCounts.Failed > aj.RequestCounts.Total ||
		!validBatchStatus(aj.Status) {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if aj.LimitBPS < minAuctionLimitBPS || aj.LimitBPS > maxAuctionLimitBPS ||
		aj.LifetimeSeconds < minAuctionLifetimeSeconds || aj.LifetimeSeconds > maxAuctionLifetimeSeconds ||
		(aj.OnDeadline != auctionOnDeadlineSpot && aj.OnDeadline != auctionOnDeadlineCancel) ||
		(aj.MinPrivacy != auctionMinPrivacyConfidential && aj.MinPrivacy != auctionMinPrivacyOpen) {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	parsedBPS, bpsErr := parseAuctionMaxPrice(aj.MaxPrice)
	if bpsErr != nil || parsedBPS != aj.LimitBPS {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	parsedSecs, secsErr := parseAuctionFinishWithin(aj.FinishWithin)
	if secsErr != nil || parsedSecs != aj.LifetimeSeconds || aj.CompletionWindow != aj.FinishWithin {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if aj.CeilingPrice < 0 || aj.HoldMicrodollars < 0 {
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	switch aj.State {
	case auctionStateRegistering:
	case auctionStateRegistered:
		if aj.WorkspaceID == "" {
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
	default:
		return aj, fmt.Errorf("invalid auction batch metadata")
	}
	if aj.Pool != nil {
		if aj.Pool.MaxPrice != aj.MaxPrice ||
			aj.Pool.FinishWithin != aj.FinishWithin ||
			aj.Pool.OnDeadline != aj.OnDeadline ||
			aj.Pool.MinPrivacy != aj.MinPrivacy ||
			aj.Pool.OrderID != aj.OrderID {
			return aj, fmt.Errorf("invalid auction batch metadata")
		}
	}
	return aj, nil
}

func validAuctionBatchID(id string) bool {
	suffix, ok := strings.CutPrefix(id, "batch_pool_")
	if !ok || len(suffix) != 32 || suffix != strings.ToLower(suffix) {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil
}

func auctionOrderIDForBatch(id string) string {
	return "pool_" + strings.TrimPrefix(id, "batch_pool_")
}

func auctionActiveJobName(id string) string    { return auctionActivePrefix + id + ".json" }
func auctionTerminalJobName(id string) string  { return auctionTerminalPrefix + id + ".json" }
func auctionInputObjectName(id string) string  { return auctionArtifactPrefix + id + "/input.enc" }
func auctionFinalResultsName(id string) string { return auctionArtifactPrefix + id + "/results.enc" }
func auctionItemResultName(id string, index int) string {
	return fmt.Sprintf("%s%s/items/%08d.enc", auctionArtifactPrefix, id, index)
}
func auctionItemStateName(id string, index int) string {
	return fmt.Sprintf("%s%s/states/%08d.enc", auctionArtifactPrefix, id, index)
}
func auctionItemResultPrefix(id string) string { return auctionArtifactPrefix + id + "/items/" }

func auctionSleepDefault(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseAuctionExpiresAt(raw string) (time.Time, bool) {
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || parsed.Unix() <= 0 {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

// auctionCleanupTimeout bounds the removal of a refused pool batch's stored
// objects.
const auctionCleanupTimeout = 10 * time.Second

// removeAuctionObjects deletes the stored objects of a pool batch that was
// refused. It runs apart from the request's context and within its own time
// limit: a caller that has gone away, or whose time ran out, does not leave
// the objects behind.
func (s *Service) removeAuctionObjects(ctx context.Context, objects ...StoredObject) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auctionCleanupTimeout)
	defer cancel()
	for _, object := range objects {
		_ = s.store.Delete(cleanupCtx, object.Name, object.Generation)
	}
}

func (s *Service) createAuction(ctx context.Context, bearer string, req CreateRequest) (*Batch, *APIError) {
	id := randomID("batch_pool_", 16)
	orderID := auctionOrderIDForBatch(id)
	now := s.now()
	ownerLookupHash := trustedrouter.LookupHash(bearer)
	aj := newAuctionJob(id, orderID, ownerLookupHash, req, now)

	payload, err := json.Marshal(auctionEncryptedPayload{
		APIKeyLookupHash: ownerLookupHash,
		Requests:         req.Requests,
		Bounds:           req.auctionBounds,
	})
	if err != nil {
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "encode_input")
		return nil, internalAPIError("could not encode batch")
	}
	if batchPlaintextTooLarge(len(payload)) {
		clear(payload)
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "batch_too_large")
		return nil, &APIError{
			Status:  http.StatusRequestEntityTooLarge,
			Message: "batch input is too large",
			Type:    "invalid_request_error",
			Code:    "batch_too_large",
			Param:   "requests",
		}
	}
	encrypted, err := s.protector.Seal(ctx, id, "input", payload)
	clear(payload)
	if err != nil {
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "encryption_unavailable")
		return nil, internalAPIError("batch storage encryption unavailable")
	}
	inputObject, err := s.store.Put(ctx, aj.InputObject, encrypted, PutCondition{Generation: 0})
	if err != nil {
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "storage_unavailable")
		return nil, internalAPIError("batch storage unavailable")
	}

	jobData, err := json.Marshal(aj)
	if err != nil {
		s.removeAuctionObjects(ctx, inputObject)
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "encode_job")
		return nil, internalAPIError("could not encode batch")
	}
	activeObject, err := s.store.Put(ctx, auctionActiveJobName(id), jobData, PutCondition{Generation: 0})
	if err != nil {
		s.removeAuctionObjects(ctx, inputObject)
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), "storage_unavailable")
		return nil, internalAPIError("batch storage unavailable")
	}

	cleanup := func() {
		s.removeAuctionObjects(ctx, activeObject, inputObject)
	}
	unknownOutcome := func(reason string) (*Batch, *APIError) {
		_, _ = s.auction.Orders.AuctionOrderCancel(context.WithoutCancel(ctx), trustedrouter.AuctionOrderCancelRequest{
			OrderID:          orderID,
			APIKeyLookupHash: ownerLookupHash,
		})
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d reason=%q", id, orderID, len(req.Requests), reason)
		return nil, &APIError{
			Status:  http.StatusServiceUnavailable,
			Message: "pool batch registration could not be confirmed",
			Type:    "server_error",
			Code:    "pool_unavailable",
		}
	}

	regRes, regErr := s.auction.Orders.AuctionOrderRegister(ctx, trustedrouter.AuctionOrderRegisterRequest{
		OrderID:          orderID,
		BatchID:          id,
		APIKeyLookupHash: ownerLookupHash,
		Grade:            aj.Grade,
		LimitBPS:         req.pool.LimitBPS,
		LifetimeSeconds:  req.pool.LifetimeSeconds,
		OnDeadline:       req.pool.OnDeadline,
		Requests:         req.auctionBounds,
	})
	if regErr != nil {
		if apiErr, definite := classifyAuctionRegisterError(regErr); definite {
			cleanup()
			s.logf("batch.auction_refused id=%q order_id=%q request_count=%d status=%d code=%q", id, orderID, len(req.Requests), apiErr.Status, apiErr.Code)
			return nil, apiErr
		}
		return unknownOutcome("register_unknown")
	}
	if regRes == nil || (regRes.OrderID != "" && regRes.OrderID != orderID) {
		return unknownOutcome("register_invalid_response")
	}

	outcome := *regRes
	if outcome.Status == "pending_new" {
		resolved, ok := s.pollAuctionPendingOrder(ctx, orderID, ownerLookupHash, outcome)
		if !ok {
			return unknownOutcome("pending_unresolved")
		}
		outcome = resolved
	}

	switch outcome.Status {
	case "rejected":
		cleanup()
		s.logf("batch.auction_refused id=%q order_id=%q request_count=%d status=402 code=%q", id, orderID, len(req.Requests), "pool_insufficient_balance")
		return nil, &APIError{
			Status:  http.StatusPaymentRequired,
			Message: "insufficient balance for pool batch hold",
			Type:    "insufficient_balance_error",
			Code:    "pool_insufficient_balance",
		}
	case "new", "partially_filled", "filled":
		expiresAt, ok := parseAuctionExpiresAt(outcome.ExpiresAt)
		if !ok || outcome.WorkspaceID == "" || outcome.CeilingPrice < 0 || outcome.HoldMicrodollars < 0 {
			return unknownOutcome("register_unusable_fields")
		}
		aj.State = auctionStateRegistered
		aj.Status = StatusInProgress
		aj.ExpiresAt = expiresAt.Unix()
		aj.CeilingPrice = outcome.CeilingPrice
		aj.HoldMicrodollars = outcome.HoldMicrodollars
		aj.WorkspaceID = outcome.WorkspaceID

		updatedData, err := json.Marshal(aj)
		if err != nil {
			return unknownOutcome("encode_registered")
		}
		if _, err := s.store.Put(ctx, activeObject.Name, updatedData, PutCondition{Generation: activeObject.Generation}); err != nil {
			return unknownOutcome("update_registered_failed")
		}
		s.logf("batch.auction_created id=%q order_id=%q endpoint=%q grade=%q request_count=%d", id, orderID, req.Endpoint, aj.Grade, len(req.Requests))
		publicBatch := aj.publicBatch()
		return &publicBatch, nil
	default:
		return unknownOutcome("register_unknown_status")
	}
}

func (s *Service) pollAuctionPendingOrder(
	ctx context.Context,
	orderID string,
	ownerLookupHash string,
	initial trustedrouter.AuctionOrderRegisterResult,
) (trustedrouter.AuctionOrderRegisterResult, bool) {
	sleep := s.auctionSleep
	if sleep == nil {
		sleep = auctionSleepDefault
	}
	for range auctionPendingMaxPolls {
		if err := sleep(ctx, auctionPendingPollInterval); err != nil {
			return trustedrouter.AuctionOrderRegisterResult{}, false
		}
		statusRes, err := s.auction.Orders.AuctionOrderStatus(ctx, trustedrouter.AuctionOrderStatusRequest{
			OrderID:          orderID,
			APIKeyLookupHash: ownerLookupHash,
		})
		if err != nil {
			if ctx.Err() != nil {
				return trustedrouter.AuctionOrderRegisterResult{}, false
			}
			continue
		}
		if statusRes == nil || (statusRes.OrderID != "" && statusRes.OrderID != orderID) {
			return trustedrouter.AuctionOrderRegisterResult{}, false
		}
		switch statusRes.Status {
		case "pending_new":
			continue
		case "rejected":
			merged := initial
			merged.Status = "rejected"
			return merged, true
		case "new", "partially_filled", "filled":
			if statusRes.HoldMicrodollars < 0 {
				return trustedrouter.AuctionOrderRegisterResult{}, false
			}
			merged := initial
			merged.Status = statusRes.Status
			if statusRes.ExpiresAt != "" {
				merged.ExpiresAt = statusRes.ExpiresAt
			}
			if statusRes.WorkspaceID != "" {
				merged.WorkspaceID = statusRes.WorkspaceID
			}
			if statusRes.HoldMicrodollars > 0 || merged.HoldMicrodollars == 0 {
				merged.HoldMicrodollars = statusRes.HoldMicrodollars
			}
			return merged, true
		default:
			return trustedrouter.AuctionOrderRegisterResult{}, false
		}
	}
	return trustedrouter.AuctionOrderRegisterResult{}, false
}

// classifyAuctionRegisterError maps definite control-plane refusals of
// orders/register (where no order was placed) to client APIErrors. Returns
// definite=false for every ambiguous/unknown outcome.
func classifyAuctionRegisterError(err error) (*APIError, bool) {
	var cpErr *trustedrouter.ControlPlaneError
	if !errors.As(err, &cpErr) {
		return nil, false
	}
	errType := strings.TrimSpace(cpErr.Type)
	message := strings.TrimSpace(cpErr.Message)
	switch cpErr.StatusCode {
	case http.StatusBadRequest:
		if errType == "" {
			return nil, false
		}
		if message == "" {
			message = "invalid pool batch"
		}
		return &APIError{
			Status:  http.StatusBadRequest,
			Message: message,
			Type:    "invalid_request_error",
			Code:    errType,
		}, true
	case http.StatusTooManyRequests:
		if errType == "" {
			return nil, false
		}
		if message == "" {
			message = "too many pool batches, retry later"
		}
		return &APIError{
			Status:  http.StatusTooManyRequests,
			Message: message,
			Type:    "rate_limit_error",
			Code:    errType,
		}, true
	case http.StatusForbidden:
		code := errType
		if code == "" {
			code = "forbidden"
		}
		if message == "" {
			message = "pool batch forbidden"
		}
		return &APIError{
			Status:  http.StatusForbidden,
			Message: message,
			Type:    "permission_error",
			Code:    code,
		}, true
	case http.StatusNotFound:
		if errType != "" {
			if message == "" {
				message = "invalid API key"
			}
			return &APIError{
				Status:  http.StatusUnauthorized,
				Message: message,
				Type:    "authentication_error",
				Code:    errType,
			}, true
		}
		if trustedrouter.AuctionUnavailable(err) {
			return &APIError{
				Status:  http.StatusServiceUnavailable,
				Message: "pool batches are temporarily unavailable",
				Type:    "server_error",
				Code:    "pool_unavailable",
			}, true
		}
		return nil, false
	case http.StatusConflict, http.StatusUnprocessableEntity:
		// Without the control plane's error type the answer is not known to
		// be its own refusal, as for 400 and 429.
		if errType == "" {
			return nil, false
		}
		code := errType
		if message == "" {
			message = "invalid pool batch"
		}
		return &APIError{
			Status:  http.StatusBadRequest,
			Message: message,
			Type:    "invalid_request_error",
			Code:    code,
		}, true
	case http.StatusServiceUnavailable:
		if errType == "pool_unavailable" && trustedrouter.AuctionUnavailable(err) {
			if message == "" {
				message = "pool batches are temporarily unavailable"
			}
			return &APIError{
				Status:  http.StatusServiceUnavailable,
				Message: message,
				Type:    "server_error",
				Code:    "pool_unavailable",
			}, true
		}
		if errType == "pool_index_unavailable" {
			if message == "" {
				message = "pool index price is temporarily unavailable"
			}
			return &APIError{
				Status:  http.StatusServiceUnavailable,
				Message: message,
				Type:    "server_error",
				Code:    "pool_index_unavailable",
			}, true
		}
		return nil, false
	default:
		return nil, false
	}
}

func (s *Service) prepareGetAuction(ctx context.Context, bearer, id string) (*PreparedBatch, *APIError) {
	stored, err := s.store.Get(ctx, auctionActiveJobName(id))
	if errors.Is(err, ErrNotFound) {
		stored, err = s.store.Get(ctx, auctionTerminalJobName(id))
	}
	if errors.Is(err, ErrNotFound) {
		return nil, &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	}
	if err != nil {
		return nil, internalAPIError("batch storage unavailable")
	}
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil {
		return nil, internalAPIError("batch metadata unavailable")
	}
	if aj.OwnerLookupHash != trustedrouter.LookupHash(bearer) {
		return nil, &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	}
	prepared := &PreparedBatch{Batch: aj.publicBatch(), service: s, batchID: id, auction: true}
	if prepared.Batch.Status == StatusCompleted || prepared.Batch.Status == StatusExpired {
		prepared.ResultSet = true
		if aj.ResultsObject != "" {
			resultObject, err := s.store.Get(ctx, aj.ResultsObject)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			plaintext, err := s.protector.Open(ctx, id, "results", resultObject.Data)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			if err := json.Unmarshal(plaintext, &prepared.legacy); err != nil {
				clear(plaintext)
				return nil, internalAPIError("batch results unavailable")
			}
			clear(plaintext)
		} else {
			prepared.present, err = s.listItemResultPresenceAt(
				ctx, id, prepared.Batch.RequestCounts.Total, auctionItemResultPrefix(id), auctionItemResultName,
			)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			if prepared.Batch.Status == StatusCompleted {
				for _, exists := range prepared.present {
					if !exists {
						return nil, internalAPIError("batch results unavailable")
					}
				}
			}
		}
	}
	return prepared, nil
}
