package trustedrouter

import (
	"context"
	"net/http"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

// The control plane's load balancer can give the unversioned authorize, settle
// and heartbeat to the router's fast-path nodes. Under this prefix it gives the
// same three to the control plane itself, which answers them alike, by the same
// idempotency key and in the same database. So the first attempt of a request
// goes where the balancer sends it, and each retry goes around the nodes: a
// request is not lost with them.
const aroundNodesPrefix = "/v1"

type aroundNodesKey struct{}

func aroundNodesContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, aroundNodesKey{}, true)
}

// sentPath is the path that a request for path is sent to under ctx.
func sentPath(ctx context.Context, path string) string {
	if around, _ := ctx.Value(aroundNodesKey{}).(bool); !around {
		return path
	}
	switch path {
	case spendlease.AuthorizePath, settlePath, HeartbeatPath:
		return aroundNodesPrefix + path
	default:
		return path
	}
}

// aroundNodes returns the context and the boot signature for a retry. The
// signature covers the path, so it is made again. A terminal that another boot
// signed cannot be signed here and keeps the path it was signed for.
func (c *Client) aroundNodes(ctx context.Context, path string, body []byte, bootAuthHeader string) (context.Context, string) {
	around := aroundNodesContext(ctx)
	if bootAuthHeader == "" || sentPath(around, path) == path {
		return around, bootAuthHeader
	}
	signer := c.stageDBootDigestSigner()
	if signer == nil || !strings.HasPrefix(bootAuthHeader, "kid="+signer.Kid()+",") {
		return ctx, bootAuthHeader
	}
	bootAuth, err := spendlease.SignAuthorize(signer, http.MethodPost, sentPath(around, path), body)
	if err != nil {
		return ctx, bootAuthHeader
	}
	return around, bootAuth.HeaderValue()
}
