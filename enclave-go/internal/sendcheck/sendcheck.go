// Package sendcheck carries a local permission check to each outbound attempt.
package sendcheck

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
)

type key struct{}
type check func() error

// With attaches a memory-only check. It is asked again at every send.
func With(ctx context.Context, fn func() error) context.Context {
	return context.WithValue(ctx, key{}, check(fn))
}

// Present reports whether a live check is attached. It never evaluates the
// check or records a refusal. Call Check at each decision.
func Present(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	fn, _ := ctx.Value(key{}).(check)
	return fn != nil
}

// Check asks the operation's current permission, if any.
func Check(ctx context.Context) error {
	if fn, _ := ctx.Value(key{}).(check); fn != nil {
		return fn()
	}
	return nil
}

// Accounting is for settlement or refund already queued for completed work.
// It removes only this check, retaining cancellation and all other context.
func Accounting(ctx context.Context) context.Context { return With(ctx, nil) }

// ErrHelperUnavailable is retryable: a route through a separate process whose
// requests this process cannot hold back.
var ErrHelperUnavailable = errors.New("sendcheck: format 3 helper route unavailable")

type refusalKey struct{}

// OnRefusal retains a route refusal in the operation, even if a caller replaces
// the returned error while translating a provider response.
func OnRefusal(ctx context.Context, fn func(error)) context.Context {
	return context.WithValue(ctx, refusalKey{}, fn)
}

// RefuseHelper keeps checked operations off a route through a separate process,
// which cannot ask the check, when nothing on this side can ask it for the
// process right before its requests leave. internal/maple can: its process sends
// through a tunnel of the gateway, and is asked for there.
func RefuseHelper(ctx context.Context) error {
	if fn, _ := ctx.Value(key{}).(check); fn == nil {
		return nil
	}
	if remember, _ := ctx.Value(refusalKey{}).(func(error)); remember != nil {
		remember(ErrHelperUnavailable)
	}
	return ErrHelperUnavailable
}

// Watch notes whether a send was refused while it was on a context: by the
// check, or by a route through a separate process (RefuseHelper). It also notes
// a permission that came too late, after the end of the context.
type Watch struct {
	refused atomic.Bool
	held    atomic.Bool  // a question asked in time was refused, or allowed too late
	open    atomic.Int64 // questions asked in time that have no answer yet
	outcome atomic.Bool  // see NoteOutcome
	outer   *Watch       // the Watch that the context had before
}

type watchKey struct{}

// WithWatch returns ctx with the check and the refusal callback that it has,
// and a Watch that notes every refusal of either. A provider client may
// reword the error that a refused send gave it, and may have noted before the
// send that it reached its provider. A caller that must not take a refused
// send for a failure of the provider asks the Watch. Without a check nothing
// is refused, and ctx is returned as it is.
func WithWatch(ctx context.Context) (context.Context, *Watch) {
	w := &Watch{}
	ask, _ := ctx.Value(key{}).(check)
	if ask == nil {
		return ctx, w
	}
	w.outer, _ = ctx.Value(watchKey{}).(*Watch)
	remember, _ := ctx.Value(refusalKey{}).(func(error))
	watched := ctx
	ctx = With(context.WithValue(ctx, watchKey{}, w), func() error {
		inTime := watched.Err() == nil
		if inTime {
			w.open.Add(1)
			defer w.open.Add(-1) // when the answer has been noted
		}
		err := ask()
		if err != nil {
			w.refused.Store(true)
		}
		if inTime && (err != nil || watched.Err() != nil) {
			w.held.Store(true)
		}
		return err
	})
	return OnRefusal(ctx, func(err error) {
		w.refused.Store(true)
		if remember != nil {
			remember(err)
		}
	}), w
}

// Refused reports whether a send was refused. A nil Watch saw none.
func (w *Watch) Refused() bool { return w != nil && w.refused.Load() }

// HeldBack reports whether a send was refused, or was allowed too late: the
// context ended while the check was asked, which left the provider no time. The
// answer may still be to come, for a caller that left at that end. A permission
// asked for after it is not noted, since the time may have gone to a request
// before it. HeldBack is false when the error is that of a request which was
// sent all the same (NoteOutcome). A nil Watch saw nothing.
func (w *Watch) HeldBack() bool {
	return w != nil && !w.outcome.Load() && (w.refused.Load() || w.heldInTime())
}

// HeldBackLater reports whether the check also held a send back after the
// request that the error is about (NoteOutcome), and was asked for it in time.
// When the time for the call has ended, it ended with the check then, and not
// with that request.
func (w *Watch) HeldBackLater() bool { return w != nil && w.outcome.Load() && w.heldInTime() }

func (w *Watch) heldInTime() bool { return w.open.Load() > 0 || w.held.Load() }

// NoteOutcome is for a provider client that sends more than once in one call.
// It says that the error which the client is about to return is how a request
// ended that was sent, although a later one was held back. Every Watch of ctx
// takes the call for that request then, as it would without a check.
func NoteOutcome(ctx context.Context) {
	for w, _ := ctx.Value(watchKey{}).(*Watch); w != nil; w = w.outer {
		w.outcome.Store(true)
	}
}

// Transport isolates checked requests on an HTTP/1 connection owned by that
// attempt. Custom transports must apply Transport to their underlying
// *http.Transport after their own preparation (for example, signing or pinning).
// Unchecked requests retain the original transport, pools and protocols.
type Transport struct {
	Base http.RoundTripper
	pool *checkedPool
}

type checkedPool struct {
	once      sync.Once
	transport *http.Transport
}

// NewTransport retains a checked-only pool across attempts. HTTP/1 assigns a
// connection exclusively to one request until its response has been consumed.
func NewTransport(base *http.Transport) *Transport {
	return &Transport{Base: base, pool: &checkedPool{}}
}

// HTTP1Only tells custom TLS dialers to offer only HTTP/1 for an isolated send.
// The dialer still owns all certificate validation and address policy.
func HTTP1Only(ctx context.Context) bool {
	isolated, _ := ctx.Value(isolatedKey{}).(bool)
	return isolated
}

type isolatedKey struct{}

func cloneHTTP1(original *http.Transport) *http.Transport {
	isolated := original.Clone()
	isolated.ForceAttemptHTTP2 = false
	isolated.Protocols = new(http.Protocols)
	isolated.Protocols.SetHTTP1(true)
	isolated.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	if isolated.TLSClientConfig != nil {
		isolated.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	return isolated
}

func (t Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if fn, _ := req.Context().Value(key{}).(check); fn == nil {
		return base.RoundTrip(req)
	}
	if err := Check(req.Context()); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	original, ok := base.(*http.Transport)
	if !ok {
		// Policy wrappers perform their own preparation and reach this wrapper
		// again at the underlying transport. Never close their shared connection.
		return base.RoundTrip(req)
	}

	var isolated *http.Transport
	if t.pool != nil {
		t.pool.once.Do(func() { t.pool.transport = cloneHTTP1(original) })
		isolated = t.pool.transport
	} else {
		isolated = cloneHTTP1(original)
		// Short-lived wrappers must not leave idle connections behind.
		isolated.DisableKeepAlives = true
		defer isolated.CloseIdleConnections()
	}

	ctx, cancel := context.WithCancelCause(req.Context())

	previous := httptrace.ContextClientTrace(ctx)
	trace := &httptrace.ClientTrace{}
	ctx = context.WithValue(httptrace.WithClientTrace(ctx, trace), isolatedKey{}, true)
	// Install this hook after trace composition so attribution and caller hooks
	// finish before the final check. Only this request owns the HTTP/1 connection.
	trace.GotConn = func(info httptrace.GotConnInfo) {
		if previous != nil && previous.GotConn != nil {
			previous.GotConn(info)
		}
		// ConnectionState can wait for the handshake lock. Complete the
		// protocol check before asking permission for this connection.
		if conn, ok := info.Conn.(*tls.Conn); ok {
			proto := conn.ConnectionState().NegotiatedProtocol
			if proto != "" && proto != "http/1.1" {
				cancel(errors.New("sendcheck: HTTP/1 required"))
				_ = info.Conn.Close()
				return
			}
		}
		if err := Check(ctx); err != nil {
			cancel(err)
			_ = info.Conn.Close()
		}
	}

	response, err := isolated.RoundTrip(req.Clone(ctx))
	if cause := context.Cause(ctx); cause != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		cancel(cause)
		return nil, cause
	}
	if err != nil {
		cancel(err)
		return response, err
	}
	if response.Body == nil {
		cancel(nil)
	} else {
		response.Body = &cancelBody{ReadCloser: response.Body, cancel: cancel}
	}
	return response, nil
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelCauseFunc
}

func (b *cancelBody) Close() error { defer b.cancel(nil); return b.ReadCloser.Close() }

func (t Transport) CloseIdleConnections() {
	if t.pool != nil {
		t.pool.once.Do(func() { t.pool.transport = cloneHTTP1(t.Base.(*http.Transport)) })
		t.pool.transport.CloseIdleConnections()
	}
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if closer, ok := base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// Do preserves the client's redirect policy, timeout and jar.
// Contexts without a check use the original client without any wrapping.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	if fn, _ := req.Context().Value(key{}).(check); fn == nil {
		return client.Do(req)
	}
	checked := *client
	checked.Transport = Transport{Base: client.Transport}
	return checked.Do(req)
}
