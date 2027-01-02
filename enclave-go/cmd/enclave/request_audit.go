package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const errorIdentityLookupTimeout = 750 * time.Millisecond

// requestAuditIdentity contains identifiers and sanitized configuration previews. The credential
// fingerprint is the same one-way lookup digest already sent to the control
// plane; credentialID is the salted stored-key digest returned by that plane.
// Neither value can be used as an API credential.
type requestAuditIdentity struct {
	credentialFingerprint   string
	workspaceID             string
	credentialID            string
	attribution             string
	rejectionStatus         int
	rejectionParameter      string
	rejectionValuePreview   string
	rejectionValueTruncated bool
	fault                   *panicguard.Report // where this request's handler panicked
}

func (identity *requestAuditIdentity) bindBearer(bearer string) {
	if bearer == "" {
		identity.attribution = "anonymous"
		return
	}
	identity.credentialFingerprint = trustedrouter.LookupHash(bearer)
	identity.attribution = "fingerprint_only"
}

func (identity *requestAuditIdentity) bindAuthorization(authorization *trustedrouter.Authorization) {
	if authorization == nil {
		return
	}
	identity.workspaceID = authorization.WorkspaceID
	identity.credentialID = authorization.APIKeyHash
	identity.attribution = "authorization"
}

// resolveFailure fills the ownership gap for requests rejected before the
// normal billing authorization call. Validation is metadata-only and creates
// no hold. It runs only for failed requests, after the response bytes have
// already been written, so successful-request latency and billing are
// unchanged. The bounded timeout prevents observability from delaying close.
func (identity *requestAuditIdentity) resolveFailure(
	ctx context.Context,
	gateway *trustedrouter.Client,
	bearer string,
	route string,
	status int,
) {
	// A granted or sealed request makes no post-failure validation call to the
	// control plane, so nothing is looked up for its failure.
	if _, _, sealed := trustedrouter.SealedItem(ctx); trustedrouter.HasAuctionGrant(ctx) || sealed {
		return
	}
	if status > 0 && status < 400 && identity.fault == nil {
		return
	}
	if identity.workspaceID != "" && identity.fault == nil || bearer == "" || gateway == nil || !gateway.Enabled() {
		return
	}
	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), errorIdentityLookupTimeout)
	defer cancel()
	lookupCtx = trustedrouter.WithContractRejection(lookupCtx, identity.rejectionStatus, identity.rejectionParameter, identity.rejectionValuePreview, identity.rejectionValueTruncated)
	// What this process writes to its log cannot be read from a confidential machine.
	lookupCtx = trustedrouter.WithFault(lookupCtx, identity.fault)
	verified, err := gateway.ValidateKeyInfo(lookupCtx, bearer, route)
	if identity.workspaceID != "" {
		return // the authorization has named the owner
	}
	if err != nil || verified == nil || verified.WorkspaceID == "" {
		identity.attribution = "unresolved"
		return
	}
	identity.workspaceID = verified.WorkspaceID
	identity.credentialID = verified.APIKeyHash
	identity.attribution = "validation"
}

func (identity *requestAuditIdentity) recordContractRejection(
	w io.Writer, requestLogID string, route string, status int, parameter string, body []byte,
) {
	identity.rejectionStatus = status
	// Keep the field context inside the enclave until the log/RPC boundaries
	// independently derive a safe path and category. Categorizing here loses it.
	identity.rejectionParameter = parameter
	identity.rejectionValuePreview, identity.rejectionValueTruncated = trustedrouter.ContractParameterValue(body, parameter)
	writeRequestContractRejection(w, requestLogID, route, status, parameter, identity.rejectionValuePreview, identity.rejectionValueTruncated)
}

func (identity *requestAuditIdentity) recordContractRejectionForContext(
	ctx context.Context, w io.Writer, requestLogID string, route string, status int, parameter string, body []byte,
) {
	if _, _, sealed := trustedrouter.SealedItem(ctx); sealed {
		fmt.Fprintf(w, "enclave.request_contract_rejected request_log_id=%q route=%q status=%d sealed=true\n", requestLogID, route, status)
		return
	}
	identity.recordContractRejection(w, requestLogID, route, status, parameter, body)
}

func writeRequestStartLog(
	w io.Writer,
	requestLogID string,
	method string,
	route string,
	bodyBytes int,
	identity requestAuditIdentity,
) {
	fmt.Fprintf(w,
		"enclave.request_start request_log_id=%q method=%q route=%q body_bytes=%d credential_fingerprint=%q\n",
		requestLogID,
		method,
		route,
		bodyBytes,
		identity.credentialFingerprint,
	)
}

// request_end timing fields follow requesttiming's phase-sum contract:
// accept_to_start + authorize + route + upstream + retry_wait + settle + receipt
// equals request_ms before truncation when Start precedes the first invocation,
// authorization is serial and between Start and first invoke, retry waits are
// complete and
// disjoint from each other and other phases, settlement is outside pre-invoke
// phases/retry waits, and retry waits/settlements cover all gaps between
// invocations. Upstream is a
// wall-clock union; settle excludes that union, counting overlap only once.
// Partial means any invocation is active at End, including normal streams;
// its elapsed part runs through End and receipt is zero. Otherwise receipt is
// the post-invocation tail minus settlement in that tail. Rejections, concurrent
// authorization/retry work, unfinished waits and unmeasured orchestration gaps
// need not sum to request_ms. Logged millisecond truncation can also lower the sum.
// body_read_ms is a client-upload-bound sub-interval of accept_to_start_ms,
// from the end of idle through the unauthenticated body read's return (including
// errors), clamped to accept_to_start_ms and zero when unmarked or before Start.
// It includes headers and first-request TLS. Consumers may subtract it from
// request_ms - upstream_ms for control-plane-only overhead; the phase sum and
// accept_to_start_ms are unchanged.
func writeRequestEndLog(
	w io.Writer,
	requestLogID string,
	method string,
	route string,
	status int,
	bodyBytes int,
	responseBytes int,
	elapsed time.Duration,
	identity requestAuditIdentity,
	outcome string,
	phases requesttiming.Fields,
) {
	if outcome == "" {
		outcome = outcomeForStatus(status)
	}
	if phases.SettleOutcome == "" {
		phases.SettleOutcome = "skipped"
	}
	fmt.Fprintf(w,
		// Append-only layout: every field up to cp_endpoint keeps its historical
		// position; idle_wait_ms and request_ms retain their appended positions.
		// body_read_ms follows request_ms so positional readers keep working.
		"enclave.request_end request_log_id=%q method=%q route=%q status=%d outcome=%q body_bytes=%d response_bytes=%d elapsed_ms=%d workspace_id=%q credential_id=%q credential_fingerprint=%q attribution=%q accept_to_start_ms=%d authorize_ms=%d authorize_attempts=%d route_ms=%d upstream_ms=%d upstream_partial=%d ttfb_ms=%d retry_wait_ms=%d settle_ms=%d settle_outcome=%q receipt_ms=%d cp_endpoint=%q idle_wait_ms=%d request_ms=%d body_read_ms=%d\n",
		requestLogID,
		method,
		route,
		status,
		outcome,
		bodyBytes,
		responseBytes,
		elapsed.Milliseconds(),
		identity.workspaceID,
		identity.credentialID,
		identity.credentialFingerprint,
		identity.attribution,
		phases.AcceptToStartMS,
		phases.AuthorizeMS,
		phases.AuthorizeAttempts,
		phases.RouteMS,
		phases.UpstreamMS,
		phases.UpstreamPartial,
		phases.TTFBMS,
		phases.RetryWaitMS,
		phases.SettleMS,
		phases.SettleOutcome,
		phases.ReceiptMS,
		phases.CPEndpoint,
		phases.IdleWaitMS,
		phases.RequestMS,
		phases.BodyReadMS,
	)
}

// writeRequestContractRejection records the bounded option name, sanitized
// configuration preview and status. It excludes content and credentials. The
// enclave has no Sentry SDK. recordContractRejection also attaches a sanitized
// category to the existing post-response lookup for a control-plane warning.
func writeRequestContractRejection(
	w io.Writer,
	requestLogID string,
	route string,
	status int,
	parameter string,
	preview string,
	truncated bool,
) {
	parameterPath := trustedrouter.ContractParameterPath(parameter)
	preview, trimmed := trustedrouter.SanitizeContractParameterValue(parameter, preview)
	parameter = trustedrouter.ContractParameterCategory(parameter)
	fmt.Fprintf(
		w,
		"enclave.request_contract_rejected request_log_id=%q route=%q status=%d parameter=%q parameter_path=%q value_preview=%q value_truncated=%t\n",
		requestLogID,
		route,
		status,
		parameter,
		parameterPath,
		preview,
		preview != "" && (truncated || trimmed),
	)
}
