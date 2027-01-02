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
// (internal/trustedrouter/around_nodes.go). In each loop of attempts the first
// request of a body goes where the balancer sends it and the others around the
// nodes; a snapshot's sync settle always goes around them. A loop ends with an
// answer, with its last attempt, or with one that ran out of time.
func routerPaths(t testing.TB, client *http.Client) *http.Client {
	t.Helper()
	next := client.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	const attempts = 3 // of one loop, in internal/trustedrouter
	var mu sync.Mutex
	failed := map[string]int{} // by path, settlement mode and body: the loop's failed attempts so far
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
		mode := r.Header.Get("X-TR-Settlement-Mode")
		key := path + "\n" + mode + "\n" + string(body)
		mu.Lock()
		before := failed[key]
		mu.Unlock()
		snapshot := mode == "sync" && path == "/internal/gateway/settle"
		if around := snapshot || before > 0; around != (path != r.URL.Path) {
			t.Errorf("%s was sent after %d failed attempts of its loop (settlement mode %q)", r.URL.Path, before, mode)
		}
		plain := r.Clone(r.Context())
		plain.URL.Path = path
		plain.Body = io.NopCloser(bytes.NewReader(body))
		returned := false
		defer func() {
			if !returned { // it panicked, which is a failed attempt too
				mu.Lock()
				failed[key] = (before + 1) % attempts
				mu.Unlock()
			}
		}()
		response, err := next.RoundTrip(plain)
		returned = true
		before++
		if before == attempts || errors.Is(err, context.DeadlineExceeded) || err == nil && response.StatusCode < http.StatusInternalServerError {
			before = 0
		}
		mu.Lock()
		failed[key] = before
		mu.Unlock()
		return response, err
	})
	return &routed
}
