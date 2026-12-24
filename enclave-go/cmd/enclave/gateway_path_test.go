package main

import (
	"net/http"
	"strings"
)

// gatewayPath is the path that the router serves r for. It has the handlers of
// an authorize, a settle and a heartbeat under /v1 too, where the enclave sends
// their retries (internal/trustedrouter/around_nodes.go; which attempt goes
// where is tested there). Every other path is itself.
func gatewayPath(r *http.Request) string {
	switch path := strings.TrimPrefix(r.URL.Path, "/v1"); path {
	case "/internal/gateway/authorize", "/internal/gateway/settle", "/internal/gateway/heartbeat":
		return path
	default:
		return r.URL.Path
	}
}
