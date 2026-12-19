//go:build cloud_gcp && llm_multi

package trustedrouter

func init() {
	// Only this image ships /near-transport for the reviewed dedicated worker.
	const model = "z-ai/glm-5.3-flash"
	confidentialNonAuctionRoutes[[3]string{"near-ai", model, model}] = false
}
