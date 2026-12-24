package main

import (
	"net/http"
	"strings"
)

// gatewayPath is the path that the router serves r for. It has the same
// handlers under /v1, where the enclave sends the retry of an authorize, a
// settle and a heartbeat (internal/trustedrouter/around_nodes.go).
func gatewayPath(r *http.Request) string {
	if path := strings.TrimPrefix(r.URL.Path, "/v1"); strings.HasPrefix(path, "/internal/gateway/") {
		return path
	}
	return r.URL.Path
}
