// Package sendcheck carries a local permission check to each outbound attempt.
package sendcheck

import (
	"context"
	"net/http"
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

// Do checks after request preparation, on every attempt made by the caller.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	if err := Check(req.Context()); err != nil {
		return nil, err
	}
	return client.Do(req)
}
