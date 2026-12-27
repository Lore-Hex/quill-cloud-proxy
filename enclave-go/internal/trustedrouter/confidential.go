package trustedrouter

import (
	"context"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type confidentialOnlyKey struct{}
type requestFloorKey struct{}

// WithRequestPrivacy carries the strongest requested floor through subcalls,
// even when a dispatcher constructs a fresh request or chooses a fallback. It
// knows a floor by every name that the control plane takes for it. Confidential
// has the most: "verified" is the one the control plane prefers.
func WithRequestPrivacy(ctx context.Context, model string, models []string, provider *qtypes.ProviderRouting) context.Context {
	local := ""
	if len(models) == 0 {
		local = LocalEndpoint(model)
	}
	ctx = withProviderPin(ctx, provider, local)
	if TrustedOnly(ctx) {
		return ctx
	}
	floor := ""
	if provider != nil {
		switch strings.ToLower(strings.TrimSpace(provider.MinPrivacy)) {
		case "trusted":
			floor = "trusted"
		case "verified", "confidential", "e2e", "e2ee", "max", "maximum":
			floor = "confidential"
		}
	}
	consider := func(id string) {
		base, _, _ := strings.Cut(qtypes.CanonicalRouterModelID(strings.ToLower(strings.TrimSpace(id))), ":")
		switch base {
		case "trustedrouter/trusted":
			floor = "trusted"
		case "trustedrouter/verified", "trustedrouter/e2e", "trustedrouter/confidential":
			if floor != "trusted" {
				floor = "confidential"
			}
		}
	}
	consider(model)
	for _, id := range models {
		consider(id)
	}
	if floor == "" || ctx.Value(requestFloorKey{}) == floor {
		return ctx
	}
	return context.WithValue(ctx, requestFloorKey{}, floor)
}

// WithConfidentialOnly makes the ingress constraint survive internal subcalls.
// Never silently repair a missing filter: that would hide a lost privacy policy.
func WithConfidentialOnly(ctx context.Context) context.Context {
	if TrustedOnly(ctx) {
		return ctx
	}
	return context.WithValue(ctx, confidentialOnlyKey{}, "confidential")
}

func WithTrustedOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, confidentialOnlyKey{}, "trusted")
}

func TrustedOnly(ctx context.Context) bool {
	return ctx.Value(confidentialOnlyKey{}) == "trusted" || ctx.Value(requestFloorKey{}) == "trusted"
}

func ConfidentialOnly(ctx context.Context) bool {
	return TrustedOnly(ctx) || ctx.Value(confidentialOnlyKey{}) == "confidential" || ctx.Value(requestFloorKey{}) == "confidential"
}

func ValidateHostRouting(ctx context.Context, provider *qtypes.ProviderRouting) *ControlPlaneError {
	if ctx.Value(confidentialOnlyKey{}) == nil {
		return nil
	}
	if ctx.Value(confidentialOnlyKey{}) == "trusted" {
		if provider == nil || provider.MinPrivacy != "trusted" {
			return &ControlPlaneError{StatusCode: 400, Type: "trusted_privacy_required",
				Message: `This hostname requires provider.min_privacy="trusted". No lower-tier fallback is permitted.`}
		}
		return nil
	}
	return ValidateConfidentialRouting(provider)
}

func ValidateConfidentialRouting(provider *qtypes.ProviderRouting) *ControlPlaneError {
	if provider == nil || provider.MinPrivacy != "confidential" {
		return &ControlPlaneError{
			StatusCode: 400,
			Type:       "confidential_privacy_required",
			Message:    `This hostname requires provider.min_privacy="confidential". No ordinary provider fallback is permitted.`,
		}
	}
	return nil
}

func validateConfidentialAuthorization(ctx context.Context, authorization *Authorization) *ControlPlaneError {
	if err := validateStandardAuthorization(ctx, authorization); err != nil {
		return err
	}
	if !validLocalAuthorization(authorization) {
		return &ControlPlaneError{StatusCode: 503, Type: "local_route_unavailable", Message: "Invalid local inference authorization."}
	}
	if authorization != nil && authorization.CustomModel != nil {
		return &ControlPlaneError{StatusCode: 410, Type: "model_not_supported", Message: "Custom models and user-provided models have been retired."}
	}
	if HasProviderPin(ctx) {
		deny := &ControlPlaneError{StatusCode: 503, Type: "provider_pin_unavailable", Message: "No route matches the requested provider list."}
		if authorization == nil || !pinAllowsRoute(ctx, authorization.Provider, authorization.Model, authorization.UpstreamModel, authorization.EndpointID, authorization.UsageType, authorization.BYOKProvider != "") ||
			(authorization.BYOKProvider != "" && authorization.BYOKProvider != authorization.Provider) {
			return deny
		}
		for _, candidate := range authorization.RouteCandidates {
			if !pinAllowsRoute(ctx, candidate.Provider, candidate.Model, candidate.UpstreamModel, candidate.EndpointID, candidate.UsageType, candidate.BYOKProvider != "") ||
				(candidate.BYOKProvider != "" && candidate.BYOKProvider != candidate.Provider) {
				return deny
			}
		}
	}
	if ConfidentialOnly(ctx) {
		deny := &ControlPlaneError{StatusCode: 503, Type: "confidential_route_unavailable", Message: ExplainSealedLevel(ctx, "No verified Confidential route is available.")}
		if TrustedOnly(ctx) {
			deny = &ControlPlaneError{StatusCode: 503, Type: "trusted_route_unavailable", Message: "No verified Trusted route is available."}
		}
		if authorization == nil || !privateRouteAllowed(ctx, authorization.RouteType, authorization.Provider, authorization.Model, authorization.UpstreamModel, authorization.UsageType, authorization.BYOKProvider,
			authorization.BYOKSecretRef != "" || authorization.BYOKEncryptedSecret != nil || authorization.BYOKCacheKey != "") {
			return deny
		}
		for _, candidate := range authorization.RouteCandidates {
			if !privateRouteAllowed(ctx, authorization.RouteType, candidate.Provider, candidate.Model, candidate.UpstreamModel, candidate.UsageType, candidate.BYOKProvider,
				candidate.BYOKSecretRef != "" || candidate.BYOKEncryptedSecret != nil || candidate.BYOKCacheKey != "") {
				return deny
			}
		}
		for _, destination := range authorization.BroadcastDestinations {
			if destination.IncludeContent {
				return deny
			}
		}
	}
	return nil
}

// Embeddings and separate-process verifiers are not eligible for Pool grants.
// As in confidentialRoutes, the value controls BYOK, not membership.
var confidentialNonAuctionRoutes = map[[3]string]bool{}

// Operator admission is narrower than Confidential. New deployments must not
// inherit Trusted, and each binary must still support the exact verified route.
var trustedManagedRoutes = map[[3]string]bool{
	{"maple", "deepseek/deepseek-v4.1-flash-1214", "deepseek-v4-1-flash-1214"}:                           true,
	{"maple", "benthecarman/deepseek-v4.1-flash-1214-uncensored", "deepseek-v4-1-flash-1214-uncensored"}: true,
	{"maple", "benthecarman/inkling-2-small-uncensored", "inkling-2-small-uncensored"}:                   true,
}

// privateRoute is privateRouteAllowed for route, one of a's.
func (a *Authorization) privateRoute(ctx context.Context, route RouteCandidate) bool {
	return privateRouteAllowed(ctx, a.RouteType, route.Provider, route.Model, route.UpstreamModel, route.UsageType, route.BYOKProvider,
		route.BYOKSecretRef != "" || route.BYOKEncryptedSecret != nil || route.BYOKCacheKey != "")
}

func privateRouteAllowed(ctx context.Context, routeType, provider, model, upstream, usage, keyProvider string, hasSecret bool) bool {
	// RouteType is set locally, not decoded from the control-plane response.
	if native := decide.TinfoilNative(model); native != "" {
		return routeType == "decide" && provider == "tinfoil" && upstream == native &&
			usage == "Credits" && !hasSecret && keyProvider == ""
	}
	route := [3]string{provider, model, upstream}
	if TrustedOnly(ctx) && provider != "tinfoil" && provider != "privatemode" {
		if !trustedManagedRoutes[route] || usage != "Credits" || hasSecret || keyProvider != "" {
			return false
		}
	}
	byok, ok := confidentialRoutes[route]
	if !ok {
		byok, ok = confidentialNonAuctionRoutes[route]
	}
	if !ok {
		return false
	}
	return (usage == "Credits" && !hasSecret && keyProvider == "") ||
		(usage == "BYOK" && byok && keyProvider == provider && hasSecret)
}

// PrivateDispatchAllowed checks the actual adapter arguments, including a
// resolved BYOK credential, again on every dispatch attempt.
func PrivateDispatchAllowed(ctx context.Context, provider, model, upstream, usage string, hasKey bool) bool {
	return PrivateEndpointDispatchAllowed(ctx, provider, model, upstream, "", usage, hasKey)
}

// PrivateEndpointDispatchAllowed also binds endpoint-scoped pins to the actual chat adapter.
func PrivateEndpointDispatchAllowed(ctx context.Context, provider, model, upstream, endpoint, usage string, hasKey bool) bool {
	if !pinAllowsRoute(ctx, provider, model, upstream, endpoint, usage, hasKey) {
		return false
	}
	if !ConfidentialOnly(ctx) {
		return true
	}
	keyProvider := ""
	if hasKey {
		keyProvider = provider
	}
	return privateRouteAllowed(ctx, "", provider, model, upstream, usage, keyProvider, hasKey)
}
