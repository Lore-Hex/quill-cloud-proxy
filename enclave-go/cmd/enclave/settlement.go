package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/broadcast"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

var contentBroadcasts = broadcast.NewQueueFromEnv()

// settleFailureText is what a settlement failure's log line says of err. For
// a sealed item's request (marked context or authorization) it is a fixed
// class with the numeric status only (controlPlaneErrorClass), never text the
// control plane wrote; for any other request it is the error, as before.
func settleFailureText(ctx context.Context, authorization *trustedrouter.Authorization, err error) string {
	if _, _, sealed := trustedrouter.SealedItem(ctx); sealed || authorization.ForSealedItem() {
		return controlPlaneErrorClass(err)
	}
	return fmt.Sprint(err)
}

// A promised candidate price lets bodies finish after the same bounded settle
// wait as terminal stream usage. Retry the original billing usage on failure.
// Without that promise the existing synchronous/error behavior is unchanged.
func settleForUsageResponse(
	ctx context.Context,
	trGateway *trustedrouter.Client,
	authorization *trustedrouter.Authorization,
	secretCache *byokcache.Cache,
	usage trustedrouter.Usage,
	req *types.OpenAIChatRequest,
	originalInput any,
	output string,
	requestLogID string,
) (*trustedrouter.SettleResult, error) {
	settleCtx := ctx
	if candidateSettlement(nil, authorization, usage, nil).HasCost() {
		var cancel context.CancelFunc
		settleCtx, cancel = context.WithTimeout(ctx, stageDConfigFromEnv().settleBeforeTerminal)
		defer cancel()
	}
	settlement, err := settleAndBroadcast(settleCtx, trGateway, authorization, secretCache, usage, req, originalInput, output)
	reported := reportedSettlement(settlement, authorization, usage, err)
	// A sealed item keeps the charge as priced here: what was settled now,
	// or the price promised to the retry queue below.
	trustedrouter.RecordSealedItemCharge(ctx, usage, reported)
	if err != nil && reported.HasCost() {
		fmt.Fprintf(os.Stderr, "enclave.response_settle_failed authorization_id=%q route_type=%q err=%v\n", authorization.AuthorizationID, usage.RouteType, settleFailureText(ctx, authorization, err))
		settlementRetries.Enqueue(settlementRetryJob{
			cause:     err,
			trGateway: trGateway, authorization: authorization, usage: usage,
			reportedCost: costForRetry(reported),
			requestLogID: requestLogID, clientContext: trustedrouter.ClientContextFromContext(ctx),
		})
		return reported, nil
	}
	return reported, err
}

func settleAndBroadcast(
	ctx context.Context,
	trGateway *trustedrouter.Client,
	authorization *trustedrouter.Authorization,
	secretCache *byokcache.Cache,
	usage trustedrouter.Usage,
	req *types.OpenAIChatRequest,
	originalInput any,
	output string,
) (*trustedrouter.SettleResult, error) {
	if trGateway == nil || !trGateway.Enabled() || authorization == nil {
		return nil, nil
	}
	// From here the request is charged for this call: settled now, or by the
	// retry queue when this attempt fails.
	markRequestCharged(ctx)
	result, err := settlementRetries.trackInflight(settlementRetryJob{
		trGateway:     trGateway,
		authorization: authorization,
		usage:         usage,
		requestLogID:  trustedrouter.RequestLogIDFromContext(ctx),
		clientContext: trustedrouter.ClientContextFromContext(ctx),
	}, func() (*trustedrouter.SettleResult, error) {
		return trGateway.Settle(ctx, authorization, usage)
	})
	if err != nil {
		return nil, err
	}
	// A reaped snapshot owns the authorization's generation. A late enclave
	// settle is classified as lost and must not attach current response content
	// to the snapshot generation returned by the router.
	if stageDDispositionLost(result) {
		return result, nil
	}
	// An intent_durable response has committed the retry intent but does not
	// yet name a generation to broadcast.
	if result.GenerationID == "" {
		return result, nil
	}
	if _, _, sealed := trustedrouter.SealedItem(ctx); sealed {
		return result, nil
	}
	contentBroadcasts.Enqueue(broadcast.Job{
		Cache: secretCache,
		// DevProof G5: never honor content-broadcast destinations from the
		// (unattested) control plane — strip IncludeContent so the enclave
		// cannot be told to exfiltrate prompt+completion to an operator-injected
		// endpoint. Metadata broadcast is control-plane-side and unaffected.
		Destinations: broadcast.StripContent(authorization.BroadcastDestinations),
		Generation: broadcast.Generation{
			ID:                result.GenerationID,
			WorkspaceID:       authorization.WorkspaceID,
			APIKeyHash:        authorization.APIKeyHash,
			Model:             result.Model,
			Provider:          result.Provider,
			Region:            result.Region,
			RouteType:         usage.RouteType,
			RequestID:         usage.RequestID,
			InputTokens:       usage.InputTokens,
			OutputTokens:      usage.OutputTokens,
			ElapsedSeconds:    usage.ElapsedSeconds,
			FirstTokenSeconds: usage.FirstTokenSeconds,
			Streamed:          usage.Streamed,
			FinishReason:      usage.FinishReason,
			CostMicrodollars:  result.CostMicrodollars,
			User:              req.User,
			SessionID:         req.SessionID,
			Trace:             req.Trace,
			Metadata:          req.Metadata,
		},
		Input:  originalInput,
		Output: output,
	})
	return result, nil
}

func invokeOptionsForAuthorization(
	ctx context.Context,
	cache *byokcache.Cache,
	authorization *trustedrouter.Authorization,
) ([]llm.InvokeOptions, error) {
	if err := validatePQAuthorization(ctx, authorization); err != nil {
		return nil, err
	}
	if authorization == nil {
		return nil, nil
	}
	callerID, err := trustedrouter.CallerOpenAISafety(ctx, authorization)
	if err != nil {
		return nil, err
	}
	candidates := authorization.RouteCandidates
	if len(candidates) == 0 {
		candidates = []trustedrouter.RouteCandidate{{
			EndpointID:          authorization.EndpointID,
			Model:               authorization.Model,
			UpstreamModel:       authorization.UpstreamModel,
			Provider:            authorization.Provider,
			UsageType:           authorization.UsageType,
			BYOKSecretRef:       authorization.BYOKSecretRef,
			BYOKEncryptedSecret: authorization.BYOKEncryptedSecret,
			BYOKCacheKey:        authorization.BYOKCacheKey,
			BYOKProvider:        authorization.BYOKProvider,
			WaferZDRRequired:    authorization.WaferZDRRequired,
		}}
	}
	options := make([]llm.InvokeOptions, 0, len(candidates))
	var unavailable []string
	for _, candidate := range candidates {
		if candidate.Model == "" {
			candidate.Model = authorization.Model
		}
		if candidate.UpstreamModel == "" {
			candidate.UpstreamModel = candidate.Model
		}
		if candidate.EndpointID == "" {
			candidate.EndpointID = authorization.EndpointID
		}
		if candidate.Provider == "" {
			candidate.Provider = authorization.Provider
		}
		if candidate.UsageType == "" {
			candidate.UsageType = authorization.UsageType
		}
		// A retired or unknown encrypted-key format is an authorization
		// integrity failure, not ordinary provider unavailability. Do not skip
		// it and silently serve a later credits route under different key
		// custody and billing semantics.
		if strings.EqualFold(candidate.UsageType, "BYOK") {
			if candidate.BYOKEncryptedSecret == nil {
				return nil, errors.New("BYOK requires a workspace-bound encrypted credential")
			}
			if candidate.BYOKEncryptedSecret.Algorithm != byokcache.AlgorithmV2 {
				return nil, fmt.Errorf(
					"authorized BYOK route %s uses unsupported encrypted secret envelope algorithm %q",
					candidate.EndpointID,
					candidate.BYOKEncryptedSecret.Algorithm,
				)
			}
		}
		providerKey, err := providerAPIKeyForRoute(ctx, cache, authorization.WorkspaceID, candidate)
		if err != nil {
			unavailable = append(unavailable, fmt.Sprintf("%s: %v", candidate.EndpointID, err))
			continue
		}
		safetyID := openAISafetyIdentifier(candidate.Provider, authorization)
		if candidate.Provider == "openai" && callerID != "" {
			safetyID = callerID
		}
		options = append(options, llm.InvokeOptions{
			LocalStreamMeter:       stageDLocalMeter(authorization, candidate.EndpointID),
			ManagedKeyGeneration:   authorization.ManagedKeyGeneration(candidate.Provider, candidate.UsageType),
			Model:                  candidate.Model,
			UpstreamModel:          candidate.UpstreamModel,
			ProviderAPIKey:         providerKey,
			Provider:               candidate.Provider,
			EndpointID:             candidate.EndpointID,
			UsageType:              candidate.UsageType,
			ProviderCacheScope:     providerCacheScope(authorization.WorkspaceID),
			OpenAISafetyIdentifier: safetyID,
			OpenAICallerSafety:     candidate.Provider == "openai" && callerID != "",
			WaferZDRRequired:       candidate.WaferZDRRequired,
		})
	}
	if len(options) == 0 && len(unavailable) > 0 {
		return nil, fmt.Errorf("no authorized route candidate has an available provider key: %s", strings.Join(unavailable, "; "))
	}
	return options, nil
}

// Older control planes have no owner digest. Use the authenticated workspace
// during a rolling upgrade; never substitute a client-provided identifier.
func openAISafetyIdentifier(provider string, a *trustedrouter.Authorization) string {
	if provider != "openai" || a == nil {
		return ""
	}
	if value := a.OpenAISafetyIdentifier; len(value) == sha256.Size*2 && strings.ToLower(value) == value {
		if _, err := hex.DecodeString(value); err == nil {
			return value
		}
	}
	if a.WorkspaceID == "" {
		return ""
	}
	digest := sha256.Sum256([]byte("trustedrouter/openai-safety/v1\x00workspace\x00" + a.WorkspaceID))
	return hex.EncodeToString(digest[:])
}

// providerCacheScope gives cache-capable providers a stable, opaque namespace
// per TrustedRouter workspace. The source workspace UUID never leaves the
// enclave, and separate workspaces cannot observe each other's cache timing.
func providerCacheScope(workspaceID string) string {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("trustedrouter/provider-cache/v1\x00" + workspaceID))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func providerAPIKeyForRoute(
	ctx context.Context,
	cache *byokcache.Cache,
	workspaceID string,
	candidate trustedrouter.RouteCandidate,
) (string, error) {
	if !strings.EqualFold(candidate.UsageType, "BYOK") {
		return "", nil
	}
	if candidate.BYOKEncryptedSecret != nil {
		if cache == nil {
			return "", fmt.Errorf("byok cache is not configured")
		}
		envelopeProvider := strings.TrimSpace(candidate.BYOKProvider)
		if envelopeProvider == "" {
			envelopeProvider = candidate.Provider
		}
		secret, _, err := cache.Resolve(
			ctx,
			workspaceID,
			envelopeProvider,
			candidate.BYOKCacheKey,
			*candidate.BYOKEncryptedSecret,
		)
		return secret, err
	}
	return "", errors.New("BYOK requires a workspace-bound encrypted credential")
}

func statusFromControlPlaneError(err error) int {
	var controlErr *trustedrouter.ControlPlaneError
	if errors.As(err, &controlErr) && controlErr.StatusCode > 0 {
		return controlErr.StatusCode
	}
	message := err.Error()
	for _, status := range []int{400, 401, 402, 403, 404, 429} {
		if strings.Contains(message, fmt.Sprintf("http %d", status)) {
			return status
		}
	}
	return 502
}

// messageFromControlPlaneError is what a client reads of the control plane's
// refusal, or fallback if err is none. It may name what serves a hidden step.
func messageFromControlPlaneError(err error, fallback string) string {
	var controlErr *trustedrouter.ControlPlaneError
	if errors.As(err, &controlErr) && strings.TrimSpace(controlErr.Message) != "" {
		return publicOrchestrationErrorMessage(controlErr.Message, err)
	}
	return fallback
}

// retryHeadersFromControlPlaneError relays the control plane's Retry-After
// (e.g. seconds until a per-key window spend limit resets) so agents can back
// off precisely. Nil when the error carries none — writers skip empty maps.
func retryHeadersFromControlPlaneError(err error) map[string]string {
	var controlErr *trustedrouter.ControlPlaneError
	if errors.As(err, &controlErr) && controlErr.RetryAfter != "" {
		return map[string]string{"Retry-After": controlErr.RetryAfter}
	}
	return nil
}
