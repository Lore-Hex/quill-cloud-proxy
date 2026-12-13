//go:build !llm_multi || (!cloud_gcp && !cloud_aws && !cloud_azure)

package trustedrouter

const wantConfidentialAI = false
