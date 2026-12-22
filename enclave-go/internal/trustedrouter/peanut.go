package trustedrouter

// Peanut is part of the measured gateway. The public model namespace is
// unrelated to Hixtube's remote pilot; only this local operator can serve it.
const (
	PeanutModel    = "hixtube/peanut"
	PeanutNative   = "vertex-0.6-15m-instruct-q4-0"
	PeanutEndpoint = PeanutModel + "@trustedrouter/prepaid"
)

func PeanutIdentity(provider, model, native, endpoint, usage string) bool {
	return provider == "trustedrouter" && model == PeanutModel && native == PeanutNative &&
		endpoint == PeanutEndpoint && usage == "Credits"
}

func validPeanutAuthorization(a *Authorization) bool {
	if a == nil {
		return true
	}
	local := a.Model == PeanutModel || a.UpstreamModel == PeanutNative || a.EndpointID == PeanutEndpoint || a.RequestedModel == PeanutModel
	if local && (!PeanutIdentity(a.Provider, a.Model, a.UpstreamModel, a.EndpointID, a.UsageType) ||
		a.BYOKProvider != "" || a.BYOKSecretRef != "" || a.BYOKEncryptedSecret != nil || a.BYOKCacheKey != "" ||
		len(a.RouteCandidates) > 1 || len(a.BroadcastDestinations) != 0) {
		return false
	}
	for _, c := range a.RouteCandidates {
		if local {
			if !PeanutIdentity(c.Provider, c.Model, c.UpstreamModel, c.EndpointID, c.UsageType) ||
				c.BYOKProvider != "" || c.BYOKSecretRef != "" || c.BYOKEncryptedSecret != nil || c.BYOKCacheKey != "" {
				return false
			}
		} else if c.Model == PeanutModel || c.UpstreamModel == PeanutNative || c.EndpointID == PeanutEndpoint {
			return false
		}
	}
	return true
}
