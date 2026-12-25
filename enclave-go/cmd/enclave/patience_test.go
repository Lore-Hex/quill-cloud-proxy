package main

import (
	"os"
	"testing"
	"time"
)

// hang only ends a test that would never end. How long a healthy one takes is
// up to the machine: a CI runner may stop it for seconds.
const hang = 2 * time.Minute

// productionReadTimeout is the time a request's head has outside the tests.
var productionReadTimeout = requestReadTimeout

// The tests' control planes answer at once, unless the machine stops. A
// connection that has to close closes long before it is idle, or waits for a
// request, for too long: with limits this long, neither can be what closed it.
// The tests of these limits set their own.
func init() {
	requestReadTimeout = time.Hour
	_ = os.Setenv("QUILL_HEARTBEAT_BUDGET_MS", "120000")
	_ = os.Setenv("QUILL_KEEPALIVE_IDLE_TIMEOUT", "1h")
}

func TestARequestsHeadHasTenSeconds(t *testing.T) {
	if productionReadTimeout != 10*time.Second {
		t.Fatalf("a request's head has %s, want 10s", productionReadTimeout)
	}
}

// atOnce fails the test if time went by since then on the test's clock: what
// it waited for came by itself, and not from a limit that ran out.
func atOnce(t *testing.T, since time.Time, what string) {
	t.Helper()
	if took := time.Since(since); took != 0 {
		t.Errorf("%s only after %s, want at once", what, took)
	}
}

// staysQuiet fails the test if ch has something, or is closed, before limit has
// gone by on the test's clock. That everything stands still at one moment does
// not say so: what waits for a limit of its own stands still too.
func staysQuiet[T any](t *testing.T, ch <-chan T, limit time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
		t.Error(what)
	case <-time.After(limit):
	}
}
