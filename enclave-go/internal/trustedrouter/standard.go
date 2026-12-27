package trustedrouter

import "context"

type standardOnlyKey struct{}

// WithStandardOnly marks a request that came in on the standard-only path. The
// mark is on the context so that it holds for every model call the request
// leads to, those an orchestrator makes on its own included.
func WithStandardOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, standardOnlyKey{}, true)
}

// StandardOnly reports whether every model this request reaches has to be one
// the control plane lists as standard.
func StandardOnly(ctx context.Context) bool {
	only, _ := ctx.Value(standardOnlyKey{}).(bool)
	return only
}

// validateStandardAuthorization refuses an authorization that does not say the
// standard-only rule was applied. The control plane holds the list of models;
// one that predates the rule ignores the field, and must not be read as a yes.
func validateStandardAuthorization(ctx context.Context, authorization *Authorization) *ControlPlaneError {
	if !StandardOnly(ctx) || (authorization != nil && authorization.StandardOnly) {
		return nil
	}
	return &ControlPlaneError{Path: "/internal/gateway/authorize", StatusCode: 503, Type: "standard_route_unavailable",
		Message: "The standard-only model rule could not be applied to this request."}
}
