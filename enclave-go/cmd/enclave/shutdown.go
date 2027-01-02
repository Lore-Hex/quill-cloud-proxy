package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// Leave time for forced cancellation and the settlement queue before the host
// terminates the process. DNS draining alone cannot drain pinned connections.
const requestCancelTimeout = 10 * time.Second

type connectionDrain struct {
	mu       sync.Mutex
	draining bool
	shutdown context.Context
	active   map[*drainConnection]bool
}

type drainConnection struct {
	owner *connectionDrain
	conn  net.Conn
}

type drainConnectionKey struct{}

func beginConnectionRequest(ctx context.Context) bool {
	c, ok := ctx.Value(drainConnectionKey{}).(*drainConnection)
	if !ok {
		return ctx.Err() == nil
	}
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	if c.owner.draining || c.owner.shutdown.Err() != nil {
		return false
	}
	c.owner.active[c] = true
	return true
}

// beforeConnectionCloses runs change unless shutdown has begun, and reports
// whether it did. Shutdown closes idle connections, one that still waits for a
// request's body among them, under a write deadline of its own: a change to
// that deadline made here can never come after shutdown's.
func beforeConnectionCloses(ctx context.Context, change func()) bool {
	c, ok := ctx.Value(drainConnectionKey{}).(*drainConnection)
	if !ok {
		change()
		return true
	}
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	if c.owner.draining || c.owner.shutdown.Err() != nil {
		return false
	}
	change()
	return true
}

func markConnectionIdle(ctx context.Context) bool {
	c, ok := ctx.Value(drainConnectionKey{}).(*drainConnection)
	if !ok {
		return ctx.Err() == nil
	}
	c.owner.mu.Lock()
	c.owner.active[c] = false
	draining := c.owner.draining || c.owner.shutdown.Err() != nil
	c.owner.mu.Unlock()
	if draining {
		_ = c.conn.SetWriteDeadline(time.Now())
		_ = c.conn.Close()
	}
	return !draining
}

func (d *connectionDrain) closeConnections(force bool) int {
	d.mu.Lock()
	d.draining = true
	var closing []net.Conn
	active := 0
	for c, busy := range d.active {
		if busy {
			active++
		}
		if force || !busy {
			closing = append(closing, c.conn)
		}
	}
	d.mu.Unlock()
	for _, conn := range closing {
		// Bound TLS close_notify writes to clients which stopped reading.
		_ = conn.SetWriteDeadline(time.Now())
		_ = conn.Close()
	}
	return active
}

type onGraceEndKey struct{}

// withOnGraceEnd attaches a callback invoked once the gateway's request drain
// grace period ends (either because all active handlers completed or because
// the grace timer expired and requests were force-canceled).
func withOnGraceEnd(ctx context.Context, fn func()) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, onGraceEndKey{}, fn)
}

func serveUntilCanceled(ctx context.Context, listener net.Listener, handle func(context.Context, net.Conn)) error {
	return serveWithDrain(ctx, listener, handle, requestDrainTimeout, requestCancelTimeout)
}

func serveWithDrain(ctx context.Context, listener net.Listener, handle func(context.Context, net.Conn), grace, cleanup time.Duration) error {
	onGraceEnd, _ := ctx.Value(onGraceEndKey{}).(func())
	return serveWithDrainClock(ctx, listener, handle, grace, cleanup, nil, onGraceEnd)
}

func serveWithDrainClock(
	ctx context.Context,
	listener net.Listener,
	handle func(context.Context, net.Conn),
	grace, cleanup time.Duration,
	after func(time.Duration) <-chan time.Time,
	onGraceEnd func(),
) error {
	defer listener.Close()
	waitTimer := func(d time.Duration) (<-chan time.Time, func()) {
		if after != nil {
			return after(d), func() {}
		}
		t := time.NewTimer(d)
		return t.C, func() { t.Stop() }
	}
	var graceOnce sync.Once
	endGrace := func() {
		graceOnce.Do(func() {
			if onGraceEnd != nil {
				onGraceEnd()
			}
		})
	}
	defer endGrace()
	requestContext, cancelRequests := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelRequests()
	drain := &connectionDrain{active: make(map[*drainConnection]bool), shutdown: ctx}
	var handlers sync.WaitGroup
	watcherDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
		case <-watcherDone:
		}
	}()
	defer close(watcherDone)
	var acceptErr error
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				acceptErr = fmt.Errorf("accept: %w", err)
			}
			break
		}
		if ctx.Err() != nil {
			_ = conn.Close()
			break
		}
		c := &drainConnection{owner: drain, conn: conn}
		drain.mu.Lock()
		drain.active[c] = true
		drain.mu.Unlock()
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			// A request catches its own. This one is for what runs between requests, and
			// for the end of the connection.
			defer panicguard.Catch("connection", "", nil)
			defer func() {
				drain.mu.Lock()
				delete(drain.active, c)
				drain.mu.Unlock()
				_ = conn.SetWriteDeadline(time.Now())
				_ = conn.Close()
			}()
			handle(context.WithValue(requestContext, drainConnectionKey{}, c), conn)
		}()
	}
	active := drain.closeConnections(false)
	fmt.Fprintf(os.Stderr, "enclave.shutdown_drain active=%d grace_ms=%d\n", active, grace.Milliseconds())
	done := make(chan struct{})
	go func() {
		handlers.Wait()
		close(done)
	}()
	graceCh, stopGrace := waitTimer(grace)
	defer stopGrace()
	select {
	case <-done:
		endGrace()
		return acceptErr
	case <-graceCh:
		cancelRequests()
		endGrace()
		active = drain.closeConnections(true)
		fmt.Fprintf(os.Stderr, "enclave.shutdown_forced active=%d\n", active)
	}
	cleanupCh, stopCleanup := waitTimer(cleanup)
	defer stopCleanup()
	select {
	case <-done:
	case <-cleanupCh:
		fmt.Fprintln(os.Stderr, "enclave.shutdown_handlers_pending")
	}
	return acceptErr
}

// readinessPath is the one path of the health port that answers readiness;
// every other path answers liveness. The gateway load balancer's health check
// asks one of them (quill-router infra/gateway_lb.tf). The DNS reconciler
// publishes the balancer only while it asks this one, and then judges only
// the instances that check reports healthy (tools/reconcile-enclave-dns.py,
// evaluate_balancer, P2 and P4): a new instance takes no balancer
// connection, and is not judged, until it can attest
// (docs/runbooks/gateway-balancer.md).
const readinessPath = "/ready"

// attestationServed latches once this process has served an attestation
// document over its TLS listener (serveAttestationContext). That is the
// evidence of readiness: the workload held a certificate for one of its API
// names, completed a TLS handshake with it, and minted an attestation bound
// to that connection. Nothing here dials the gateway or mints a token to find
// out; the first success is normally the DNS reconciler's own probe of the
// instance by its address, which every pass makes. It never clears: a later
// failure is the reconciler's to find, and a readiness that came and went
// with a stopped reconciler would empty the balancer.
var attestationServed atomic.Bool

func markAttestationServed() {
	attestationServed.Store(true)
}

// shutdownHealthHandler answers the plaintext health port.
//
// Liveness, every path except readinessPath, is what it always was: 200 "ok"
// while the workload accepts work, 503 "draining" once it has been told to
// stop.
//
// Readiness, readinessPath: 503 "draining" once told to stop, as liveness;
// before that 503 "starting" until this process has served an attestation
// over TLS, and 200 "ready" from then on. "ready" is the body the balancer's
// check is to require: an image from before this answer replies to every
// path, this one included, with "ok", so such a check can never take an
// older image for a ready one. "starting" does not contain it either.
func shutdownHealthHandler(ctx context.Context) http.Handler {
	return healthHandler(ctx, attestationServed.Load)
}

func healthHandler(ctx context.Context, ready func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "draining\n")
			return
		}
		if r.URL.Path == readinessPath {
			if !ready() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "starting\n")
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ready\n")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
}
