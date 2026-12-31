//go:build cloud_aws

// AWS Nitro variant of the URL-image fetch.
//
// Nitro Enclaves have NO network stack. Outbound HTTP for arbitrary
// user-supplied image URLs can't be done locally — the parent's
// vsock-proxy daemon only knows about a small allowlist of upstream
// LLM provider hosts (api.anthropic.com, api.openai.com, etc.) plus
// the TR control-plane tunnel on port 8040.
//
// So image-URL fetches travel: enclave → vsock(8040) →
// trustedrouter.com (the TR control plane), which does DNS + SSRF
// rejection + HTTP fetch + size cap server-side and returns
// base64+media_type. The TR side replicates the same IP-class
// rejection rules as multimodal_direct.go's safeImageDialContext.
//
// Trust property: the URL is in the metadata layer (parent's
// vsock-proxy never sees prompt content; the URL is metadata about
// what content the user wants the model to see, not the response
// itself). The image bytes pass through TR → enclave over the
// existing TLS-passthrough vsock tunnel, then the enclave normalizes
// and base64-embeds them into the upstream provider request.
//
// The gateway hands over its own client at boot (FetchImagesThrough). One made
// from the environment alone has no token here: an enclave's comes with its
// bootstrap data.

package llm

import (
	"context"
	"fmt"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

var imageFetchClient *trustedrouter.Client

// FetchImagesThrough sets the client that fetches pictures by their address. It
// is called once, before the first request is served.
func FetchImagesThrough(client *trustedrouter.Client) { imageFetchClient = client }

func fetchHTTPImage(ctx context.Context, rawURL string) (string, []byte, error) {
	tr := imageFetchClient
	if tr == nil || !tr.Enabled() {
		// Match the message used by multimodal_direct.go on resolve
		// failure so callers see consistent errors. The enclave is
		// truly unable to reach this URL — TR isn't configured.
		return "", nil, fmt.Errorf("llm/image: fetch failed")
	}
	mediaType, data, err := tr.FetchImage(ctx, rawURL)
	if err != nil {
		// Surface the TR-control-plane error via the same wrapper
		// other llm/image paths use. The TR side returns the
		// IP-class rejection (private/loopback) as an HTTP 400 with
		// "private address" in the message; bubble that up so the
		// downstream provider call doesn't blindly retry.
		return "", nil, fmt.Errorf("llm/image: %w", err)
	}
	return mediaType, data, nil
}
