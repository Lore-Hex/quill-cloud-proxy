//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package trustedrouter

// Only this fleet is being qualified with the attested text adapter. The
// false value excludes BYOK. Trusted remains restricted in privateRouteAllowed.
func init() {
	confidentialRoutes[[3]string{"confidential-ai", "deepseek/deepseek-v4.1-flash-1017", "deepseek-ai/DeepSeek-V4.1-Flash-1017"}] = false
}
