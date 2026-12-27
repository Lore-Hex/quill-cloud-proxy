//go:build cloud_gcp && linux && amd64 && llm_multi

package trustedrouter

func init() {
	route := [3]string{"trustedrouter", PeanutModel, PeanutNative}
	confidentialNonAuctionRoutes[route] = false
	trustedManagedRoutes[route] = true
	walnut := [3]string{"trustedrouter", WalnutModel, WalnutNative}
	confidentialNonAuctionRoutes[walnut] = false
	trustedManagedRoutes[walnut] = true
}
