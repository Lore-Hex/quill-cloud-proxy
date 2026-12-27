package trustedrouter

// These local models are part of the measured gateway. Their namespace is
// unrelated to Hixtube's remote pilot; only this local operator can serve it.
const (
	LocalMaxOutputTokens = 1024
	PeanutModel          = "hixtube/peanut"
	PeanutNative         = "vertex-0.6-15m-instruct-q4-0"
	PeanutEndpoint       = PeanutModel + "@trustedrouter/prepaid"
	WalnutModel          = "hixtube/walnut"
	WalnutNative         = "nkthebass/tinybrainbot-53m-a9m-hybrid-instruct-pure-q4-0"
	WalnutEndpoint       = WalnutModel + "@trustedrouter/prepaid"
)

func LocalNative(model string) string {
	switch model {
	case PeanutModel:
		return PeanutNative
	case WalnutModel:
		return WalnutNative
	}
	return ""
}

func LocalEndpoint(model string) string {
	switch model {
	case PeanutModel:
		return PeanutEndpoint
	case WalnutModel:
		return WalnutEndpoint
	}
	return ""
}

// Any local identity field forces the guarded path, including mixed tuples.
func LocalRoute(model, native, endpoint string) bool {
	return LocalEndpoint(model) != "" || native == PeanutNative || native == WalnutNative ||
		endpoint == PeanutEndpoint || endpoint == WalnutEndpoint
}

func LocalIdentity(provider, model, native, endpoint, usage string) bool {
	return provider == "trustedrouter" && usage == "Credits" && endpoint == LocalEndpoint(model) &&
		native != "" && native == LocalNative(model)
}

func validLocalAuthorization(a *Authorization) bool {
	if a == nil {
		return true
	}
	local := LocalRoute(a.Model, a.UpstreamModel, a.EndpointID) || LocalEndpoint(a.RequestedModel) != ""
	if local && (!LocalIdentity(a.Provider, a.Model, a.UpstreamModel, a.EndpointID, a.UsageType) ||
		(a.RequestedModel != "" && a.RequestedModel != a.Model) ||
		a.BYOKProvider != "" || a.BYOKSecretRef != "" || a.BYOKEncryptedSecret != nil || a.BYOKCacheKey != "" ||
		len(a.RouteCandidates) > 1 || len(a.BroadcastDestinations) != 0) {
		return false
	}
	for _, c := range a.RouteCandidates {
		if local {
			if c.Model != a.Model || !LocalIdentity(c.Provider, c.Model, c.UpstreamModel, c.EndpointID, c.UsageType) ||
				c.BYOKProvider != "" || c.BYOKSecretRef != "" || c.BYOKEncryptedSecret != nil || c.BYOKCacheKey != "" {
				return false
			}
		} else if LocalRoute(c.Model, c.UpstreamModel, c.EndpointID) {
			return false
		}
	}
	return true
}
