package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// routerPaths is client as it reaches the router, which has the handlers of an
// authorize, a settle and a heartbeat under /v1 too. The test's own router
// knows them by their first path only: this gives it each request on that one,
// after holding the request to the path that the enclave must send it to
// (internal/trustedrouter/around_nodes.go). The first request of a body goes
// where the balancer sends it, the one after it, if that failed, around the
// nodes, and a snapshot's sync settle always around them. One that ran out of
// time is not sent again: what comes later for its body is a new first.
func routerPaths(t testing.TB, client *http.Client) *http.Client {
	t.Helper()
	next := client.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	const first, around = 1, 2
	var mu sync.Mutex
	failed := map[string]int{} // by path and body: where the last attempt failed
	routed := *client
	routed.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		path := strings.TrimPrefix(r.URL.Path, "/v1")
		switch path {
		case "/internal/gateway/authorize", "/internal/gateway/settle", "/internal/gateway/heartbeat":
		default:
			return next.RoundTrip(r)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		sent := first
		if path != r.URL.Path {
			sent = around
		}
		key := path + "\n" + string(body)
		mu.Lock()
		last := failed[key]
		mu.Unlock()
		switch {
		case r.Header.Get("X-TR-Settlement-Mode") == "sync":
			if sent != around {
				t.Errorf("a snapshot's sync settle went to %s", r.URL.Path)
			}
		case last == 0 && sent != first, last == first && sent != around:
			t.Errorf("%s was sent after an attempt that failed at %d", r.URL.Path, last)
		}
		plain := r.Clone(r.Context())
		plain.URL.Path = path
		plain.Body = io.NopCloser(bytes.NewReader(body))
		response, err := next.RoundTrip(plain)
		if errors.Is(err, context.DeadlineExceeded) || err == nil && response.StatusCode < http.StatusInternalServerError {
			sent = 0
		}
		mu.Lock()
		failed[key] = sent
		mu.Unlock()
		return response, err
	})
	return &routed
}
