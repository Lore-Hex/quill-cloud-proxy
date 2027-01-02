package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A failed response must leave a terminal billing decision, even when the
// immediate refund is unavailable. The existing outbox preserves the exact
// refund for recovery; the control plane still chooses the first terminal winner.
func refundFailedStream(ctx context.Context, gateway *trustedrouter.Client, auth *trustedrouter.Authorization, requestLogID string, status int, reason string, elapsed float64, metadata map[string]any) *trustedrouter.SettleResult {
	if gateway == nil || !gateway.Enabled() || auth == nil {
		return nil
	}
	ctx = trustedrouter.WithRequestLogID(ctx, requestLogID)
	result, err := func() (result *trustedrouter.SettleResult, err error) {
		// A refund that panicked may not have been sent, so it is asked again.
		defer panicguard.Catch("refund", requestLogID, func(failure error) { result, err = nil, failure })
		return gateway.RefundDetailed(ctx, auth, status, reason, elapsed, metadata)
	}()
	if stageDDispositionLost(result) {
		fmt.Fprintf(os.Stderr, "enclave.stage_d_refund_lost request_log_id=%q auth_id=%q disposition=%q\n", requestLogID, authorizationID(auth), result.Disposition)
	}
	if err != nil {
		settlementRetries.Enqueue(settlementRetryJob{
			cause: err, trGateway: gateway, authorization: auth, requestLogID: requestLogID,
			clientContext: trustedrouter.ClientContextFromContext(ctx), kind: "refund",
			refundStatus: status, refundType: reason, refundElapsed: elapsed, refundMetadata: metadata,
		})
	}
	return result
}

// streamRefundCause is the status and reason recorded for a stream that failed
// after its head was sent. A client that hangs up aborts the provider too, so
// err alone reads as a provider failure and would count against a provider
// that did nothing wrong. clientErr is the first failed write to the client.
func streamRefundCause(err, clientErr error) (int, string) {
	if clientErr != nil {
		return 499, "client_write_failed"
	}
	if gone, reason := answerGone(err); gone != nil {
		return gone.Status, reason
	}
	status, _ := upstreamErrorResponse(err)
	return status, failureReason(err)
}
