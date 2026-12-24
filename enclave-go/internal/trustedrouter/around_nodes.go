package trustedrouter

import (
	"context"
	"errors"
	"net/http"
	"net/url"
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

// nameFirstPath puts path back into the text of a failed attempt that was sent
// to sent. That text goes further than the attempt: a panel member's failure is
// in the prompt of the call after it, whose tokens are counted and billed. It
// must not say which way an attempt went.
func nameFirstPath(err error, sent, path string) {
	var failed *url.Error
	if sent == path || !errors.As(err, &failed) {
		return
	}
	if base, ok := strings.CutSuffix(failed.URL, sent); ok {
		failed.URL = base + path
	}
}

// aroundNodes returns the context and the boot signature for a retry. The
// signature covers the path, so it is made again, and only in the place of one
// that this boot made for this path and body: a saved terminal may carry another
// boot's, or one that does not verify. It keeps that one, and its path with it,
// for the router to judge.
func (c *Client) aroundNodes(ctx context.Context, path string, body []byte, bootAuthHeader string) (context.Context, string) {
	around := aroundNodesContext(ctx)
	if bootAuthHeader == "" || sentPath(around, path) == path {
		return around, bootAuthHeader
	}
	signer := c.stageDBootDigestSigner()
	if signer == nil {
		return ctx, bootAuthHeader
	}
	// Ed25519 gives one key one signature for one message.
	own, err := spendlease.SignAuthorize(signer, http.MethodPost, path, body)
	if err != nil || own.HeaderValue() != bootAuthHeader {
		return ctx, bootAuthHeader
	}
	bootAuth, err := spendlease.SignAuthorize(signer, http.MethodPost, sentPath(around, path), body)
	if err != nil {
		return ctx, bootAuthHeader
	}
	return around, bootAuth.HeaderValue()
}
