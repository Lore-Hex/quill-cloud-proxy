// Package upstreamtrace notes whether one invocation of a provider adapter
// asked the network for a connection. The Pool worker uses it to tell a
// refusal the gateway made on its own, before anything was sent anywhere,
// from a failure of the provider.
package upstreamtrace

import (
	"context"
	"net/http/httptrace"
	"sync/atomic"
)

type watchKey struct{}

// Watch records whether a connection was asked for during one invocation.
type Watch struct {
	asked atomic.Bool
}

// WithConnectionWatch returns a context whose HTTP requests mark the
// returned Watch when an http.Transport is asked for a connection (the
// GetConn hook of net/http/httptrace: a new connection or a reused one,
// before any dial; HTTP/2 calls it for a reused connection too). A trace
// already on ctx, or one added later on a derived context, keeps working:
// httptrace composes them.
func WithConnectionWatch(ctx context.Context) (context.Context, *Watch) {
	w := &Watch{}
	ctx = context.WithValue(ctx, watchKey{}, w)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { w.asked.Store(true) },
	})
	return ctx, w
}

// MarkAsked marks the Watch on ctx, if there is one. An adapter calls it
// where it reached the provider other than through an http.Transport on
// ctx: a client built on a context of its own, or a fetch another
// invocation started and this one waited for. A failure there then counts
// as the provider's, as it would have through the hook.
func MarkAsked(ctx context.Context) {
	if w, ok := ctx.Value(watchKey{}).(*Watch); ok && w != nil {
		w.asked.Store(true)
	}
}

// Asked reports whether a connection was asked for. A nil Watch reports
// true: where nothing was watched nothing is known, and a failure counts as
// the provider's.
func (w *Watch) Asked() bool {
	return w == nil || w.asked.Load()
}
