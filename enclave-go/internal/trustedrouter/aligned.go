package trustedrouter

import "context"

type alignedOnlyKey struct{}

// WithAlignedOnly marks a request that came in on the aligned-only path. The
// mark is on the context so that it holds for every model call the request
// leads to, those an orchestrator makes on its own included.
func WithAlignedOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, alignedOnlyKey{}, true)
}

// AlignedOnly reports whether every model this request reaches has to be one
// the control plane lists as aligned.
func AlignedOnly(ctx context.Context) bool {
	only, _ := ctx.Value(alignedOnlyKey{}).(bool)
	return only
}

// validateAlignedAuthorization refuses an authorization that does not say the
// aligned-only rule was applied. The control plane holds the list of models;
// one that predates the rule ignores the field, and must not be read as a yes.
func validateAlignedAuthorization(ctx context.Context, authorization *Authorization) *ControlPlaneError {
	if !AlignedOnly(ctx) || (authorization != nil && authorization.AlignedOnly) {
		return nil
	}
	return &ControlPlaneError{Path: "/internal/gateway/authorize", StatusCode: 503, Type: "aligned_route_unavailable",
		Message: "The aligned-only model rule could not be applied to this request."}
}
