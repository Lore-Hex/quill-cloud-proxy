// Package sendcheck carries a local permission check to each outbound attempt.
package sendcheck

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
)

type key struct{}
type check func() error

// With attaches a memory-only check. It is asked again at every send.
func With(ctx context.Context, fn func() error) context.Context {
	return context.WithValue(ctx, key{}, check(fn))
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

// ErrHelperUnavailable is retryable: separate processes cannot ask this check.
var ErrHelperUnavailable = errors.New("sendcheck: format 3 helper route unavailable")

type refusalKey struct{}

// OnRefusal retains a route refusal in the operation, even if a caller replaces
// the returned error while translating a provider response.
func OnRefusal(ctx context.Context, fn func(error)) context.Context {
	return context.WithValue(ctx, refusalKey{}, fn)
}

// RefuseHelper keeps checked operations off separate-process routes until a
// reviewed cross-process permission and clearance protocol exists.
func RefuseHelper(ctx context.Context) error {
	if fn, _ := ctx.Value(key{}).(check); fn == nil {
		return nil
	}
	if remember, _ := ctx.Value(refusalKey{}).(func(error)); remember != nil {
		remember(ErrHelperUnavailable)
	}
	return ErrHelperUnavailable
}

// Transport checks redirects at RoundTrip and transport-internal retries at
// GotConn. Both Go HTTP/1 and HTTP/2 call GotConn before each request attempt.
// A refused connection is closed synchronously: cancellation alone can race
// the HTTP/1 writer. An HTTP/2 refusal can therefore close a shared connection.
// Successful sends retain the original transport and its connection pools.
type Transport struct{ Base http.RoundTripper }
type tracedKey struct{}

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
	if req.Context().Value(tracedKey{}) != nil {
		return base.RoundTrip(req)
	}
	ctx, cancel := context.WithCancelCause(req.Context())
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		if err := Check(ctx); err != nil {
			cancel(err)
			_ = info.Conn.Close()
		}
	}}
	ctx = context.WithValue(httptrace.WithClientTrace(ctx, trace), tracedKey{}, true)
	response, err := base.RoundTrip(req.Clone(ctx))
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
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if closer, ok := base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// Do preserves the client's redirect policy, timeout, jar and pooled transport.
// Contexts without a check use the original client without any wrapping.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	if fn, _ := req.Context().Value(key{}).(check); fn == nil {
		return client.Do(req)
	}
	checked := *client
	checked.Transport = Transport{Base: client.Transport}
	return checked.Do(req)
}
