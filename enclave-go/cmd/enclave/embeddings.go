package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// serveEmbeddings handles POST /v1/embeddings. Non-streaming: authorize
// (metadata-only) → dispatch to the per-provider embeddings client → settle
// on INPUT tokens (output=0) → return the OpenAI embeddings envelope. The
// caller's input text is sent ONLY to the upstream provider and never to the
// control plane or any log.
func serveEmbeddings(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	rawBody []byte,
	trGateway *trustedrouter.Client,
	trEnabled bool,
	bearer string,
	secretCache *byokcache.Cache,
	idempotencyKey string,
	attribution requestAttributionHeaders,
	requestLogID string,
) {
	requestStarted := time.Now()

	var req types.EmbeddingRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		if message, ok := tagValidationMessage(err); ok {
			writeOpenAIError(conn, 400, message, "invalid_request_error", "invalid_tags", "tags")
			return
		}
		writeOpenAIError(conn, 400, "invalid JSON", "invalid_request_error", "bad_request", "")
		return
	}
	req.IdempotencyKey = idempotencyKey
	req.Provider = trustedrouter.SealedItemRouting(ctx, req.Provider)
	ctx = trustedrouter.WithRequestPrivacy(ctx, req.Model, nil, req.Provider)
	if trustedrouter.ConfidentialOnly(ctx) && !trEnabled {
		writeOpenAIError(conn, 503, "Private route authorization unavailable.", "server_error", "private_route_unavailable", "")
		return
	}
	if req.SessionID == "" {
		req.SessionID = attribution.SessionID
	}
	req.App = attribution.App
	req.HTTPReferer = attribution.HTTPReferer
	req.AppCategories = append([]string(nil), attribution.AppCategories...)
	chatAttribution := &types.OpenAIChatRequest{
		User:          req.User,
		SessionID:     req.SessionID,
		Trace:         req.Trace,
		Tags:          types.CloneRequestTags(req.Tags),
		App:           req.App,
		HTTPReferer:   req.HTTPReferer,
		AppCategories: req.AppCategories,
	}
	if err := validateOrObserveRequestMetadata(chatAttribution, requestLogID); err != nil {
		if message, ok := tagValidationMessage(err); ok {
			writeOpenAIError(conn, 400, message, "invalid_request_error", "invalid_tags", "tags")
			return
		}
		writeOpenAIError(conn, 400, err.Error(), "invalid_request_error", "invalid_request_metadata", "")
		return
	}
	req.User = chatAttribution.User
	req.SessionID = chatAttribution.SessionID
	req.Trace = chatAttribution.Trace
	req.Tags = types.CloneRequestTags(chatAttribution.Tags)
	req.App = chatAttribution.App
	req.HTTPReferer = chatAttribution.HTTPReferer
	req.AppCategories = append([]string(nil), chatAttribution.AppCategories...)
	if req.Model == "" {
		writeOpenAIError(conn, 400, "model is required", "invalid_request_error", "bad_request", "model")
		return
	}
	inputs := req.Inputs()
	if len(inputs) == 0 {
		writeOpenAIError(conn, 400, "input must be a non-empty string or array of strings", "invalid_request_error", "bad_request", "input")
		return
	}
	inputTokens := types.EstimateEmbeddingInputTokens(inputs)
	requestedModel := req.Model

	var authorization *trustedrouter.Authorization
	var invokeOptions []llm.InvokeOptions
	var settlement *trustedrouter.SettleResult
	// An exit that neither settled nor refunded the hold is refunded on the way out.
	defer func() {
		refundUnclosedHold(ctx, trGateway, authorization, "embeddings", requestStarted, nil)
	}()
	if trEnabled {
		var err error
		authorization, err = trGateway.AuthorizeEmbeddings(ctx, bearer, &req, inputTokens)
		if err != nil {
			writeGatewayAuthorizationError(conn, err)
			return
		}
		invokeOptions, err = invokeOptionsForAuthorization(ctx, secretCache, authorization)
		if err != nil {
			refundHold(ctx, trGateway, authorization, 502, "byok_secret_error", time.Since(requestStarted).Seconds(), nil)
			writeError(conn, 502, "BYOK provider key unavailable")
			return
		}
		if len(invokeOptions) > 0 && invokeOptions[0].Model != "" {
			req.Model = invokeOptions[0].Model
		} else {
			req.Model = authorization.Model
		}
	}

	embedder, ok := br.(llm.EmbeddingClient)
	if !ok {
		if trEnabled {
			refundHold(ctx, trGateway, authorization, 501, "embeddings_unsupported", time.Since(requestStarted).Seconds(), nil)
		}
		writeError(conn, 501, "embeddings not supported by this gateway build")
		return
	}

	phases := requesttiming.FromContext(ctx)
	invocation := phases.InvokeStart()
	if len(invokeOptions) > 0 {
		authorization.RecordShadowInvocation(invokeOptions[0].EndpointID, invokeOptions[0].Provider)
	}
	resp, err := embedder.InvokeEmbedding(ctx, &req, invokeOptions...)
	// The embedding interface exposes no first-byte timestamp.
	phases.InvokeComplete(invocation)
	if err != nil {
		// Billing keeps the upstream status. Only a recognized, sanitized
		// input-limit error is safe to expose as a non-retryable client error.
		refundStatus := 502
		if status, hasStatus := llm.HTTPStatusFromError(err); hasStatus {
			refundStatus = status
		}
		if errors.Is(err, llm.ErrKinfraInput) {
			refundStatus = 400
		}
		if trEnabled {
			refundHold(ctx, trGateway, authorization, refundStatus, "provider_error", time.Since(requestStarted).Seconds(), nil)
		}
		if errors.Is(err, llm.ErrKinfraInput) {
			writeOpenAIError(conn, 400, llm.ErrKinfraInput.Error(), "invalid_request_error", "bad_request", "input")
			return
		}
		var inputLimit *llm.EmbeddingInputLimitError
		if errors.As(err, &inputLimit) {
			fmt.Fprintf(os.Stderr, "enclave.embeddings_failed request_log_id=%q model=%q upstream_status=%d error_class=input_limit\n", requestLogID, req.Model, refundStatus)
			writeOpenAIError(conn, 400, inputLimit.Error(), "invalid_request_error", "embedding_input_too_long", "input")
			return
		}
		// Provider error bodies can echo customer input; never write them to logs.
		fmt.Fprintf(os.Stderr, "enclave.embeddings_failed request_log_id=%q model=%q upstream_status=%d error_class=provider_error\n", requestLogID, req.Model, refundStatus)
		if stage := llm.PhalaEmbeddingFailure(err); stage != "" && !hidesUpstreamIdentity(authorization) {
			writeErrorWithSourceHeaders(conn, 502, "provider error", "provider", map[string]string{
				"X-TrustedRouter-Verification-Stage": stage,
				shouldRetryHeader:                    "false",
			})
			return
		}
		writeProviderError(conn, 502, "provider error")
		return
	}
	// Always echo the public model id, never the upstream-native one. A route
	// that hides what serves it names its public model, not the routed one;
	// settlement below still records the routed model.
	resp.Model = req.Model
	if hidesUpstreamIdentity(authorization) {
		resp.Model = publicResponseModel(requestedModel, req.Model, authorization)
	}

	if trEnabled {
		billedInput := resp.Usage.PromptTokens
		if billedInput <= 0 {
			billedInput = inputTokens
		}
		// The client asks the first option. That is another route than the
		// authorization's own when the own one needs a key of the caller's that
		// could not be read (invokeOptionsForAuthorization leaves it out). A
		// sealed item and a request for confidential providers alone are settled
		// as the route that was asked. Any other request names the
		// authorization's own, as it always has.
		settledEndpoint := authorization.EndpointID
		if (authorization.ForSealedItem() || trustedrouter.ConfidentialOnly(ctx)) && len(invokeOptions) > 0 && invokeOptions[0].EndpointID != "" {
			settledEndpoint = invokeOptions[0].EndpointID
		}
		usage := trustedrouter.Usage{
			RequestID:        newRequestID(),
			InputTokens:      billedInput,
			OutputTokens:     0, // embeddings have no completion phase
			ElapsedSeconds:   maxDurationSeconds(time.Since(requestStarted), 0.001),
			UsageEstimated:   !resp.UsageVerified || resp.Usage.PromptTokens <= 0,
			FinishReason:     "stop",
			Streamed:         false,
			RouteType:        "embeddings",
			SelectedModel:    req.Model,
			SelectedEndpoint: settledEndpoint,
			User:             req.User,
			SessionID:        req.SessionID,
			Trace:            req.Trace,
			Metadata:         req.Metadata,
			App:              req.App,
			HTTPReferer:      req.HTTPReferer,
			AppCategories:    append([]string(nil), req.AppCategories...),
		}
		settlement, err = trGateway.Settle(ctx, authorization, usage)
		if err != nil {
			fmt.Fprintf(os.Stderr, "enclave.embeddings_settle_failed model=%q err=%v\n", req.Model, settleFailureText(ctx, authorization, err))
			writeSpentError(conn, 502, "settlement failed")
			return
		}
	}

	responseUsage := map[string]any{
		"prompt_tokens": resp.Usage.PromptTokens,
		"total_tokens":  resp.Usage.TotalTokens,
	}
	annotateUsageCost(responseUsage, settlement)
	// Overlay usage without decoding the raw embedding vectors.
	out, err := json.Marshal(struct {
		*types.EmbeddingResponse
		Usage map[string]any `json:"usage"`
	}{resp, responseUsage})
	if err != nil {
		writeSpentError(conn, 500, "embeddings encoding error")
		return
	}
	out, err = annotateBatchSettlementOnlyUsage(ctx, out, settlement, authorization)
	if err != nil {
		writeSpentError(conn, 500, "embeddings encoding error")
		return
	}
	writeJSONResponse(conn, 200, out)
}
