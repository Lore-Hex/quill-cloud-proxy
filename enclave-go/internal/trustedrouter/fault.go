package trustedrouter

import (
	"context"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

type faultContextKey struct{}

// gatewayFault tells the control plane where in this code a request ended in a
// panic. It holds names and lines of this code and nothing of the request.
type gatewayFault struct {
	RequestID string `json:"request_id"`
	*panicguard.Report
}

// WithFault annotates the identity lookup that follows a failed request. It adds
// nothing to a request without a fault, nor to a sealed one.
func WithFault(ctx context.Context, report *panicguard.Report) context.Context {
	if _, _, sealed := SealedItem(ctx); sealed || report == nil {
		return ctx
	}
	return context.WithValue(ctx, faultContextKey{}, gatewayFault{RequestID: requestLogIDFromContext(ctx), Report: report})
}

func addFault(ctx context.Context, body map[string]any) {
	if fault, ok := ctx.Value(faultContextKey{}).(gatewayFault); ok {
		body["gateway_fault"] = fault
	}
}

// catchBilling ends the panic of a settle or a refund on its way. It may have been
// sent, so it fails as on a connection that was cut: whoever sent it sends the same
// bytes again. Any other call leaves its panic to the request it is made for.
func catchBilling(ctx context.Context, path string, failed func(error)) {
	if path != settlePath && path != refundPath {
		return
	}
	panicguard.Recovered("billing", requestLogIDFromContext(ctx), recover(), failed)
}
