package main

import (
	"context"
	"io"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
)

// unwatchedAnswer is how long a request that is not streamed goes on whether or
// not its client is still there. Client libraries stop waiting after ten minutes
// unless they are told otherwise, and nothing else says that one has: such a
// request writes nothing to its connection before the answer is complete.
const unwatchedAnswer = 10 * time.Minute

// clientWatchable and clientLeaves are how a request learns that its client
// closed the connection. Tests replace both.
var (
	clientWatchable = canWatchClient
	clientLeaves    = clientDisconnect
)

// allowLongAnswer lets the provider take streamhttp.LongAnswer from the start of
// the request to answer it. One that is not streamed gets that only if it can be
// stopped when its client leaves (stopWhenClientLeaves), so that nobody pays for
// an answer that came after they had given up.
func allowLongAnswer(ctx context.Context, conn io.Writer, streamed bool, started time.Time) context.Context {
	if !streamed && !clientWatchable(conn) {
		return ctx
	}
	return streamhttp.WithLongAnswer(ctx, started)
}

// stopWhenClientLeaves ends the invocation if the client of a request that is
// not streamed closes its connection later than unwatchedAnswer after started.
// The function it returns ends the watch and reports whether that happened; the
// caller then refunds the request. It starts that late because the watch keeps a
// thread, and because a client that leaves earlier is charged as ever.
func (i *providerInvocation) stopWhenClientLeaves(ctx context.Context, conn io.Writer, started time.Time) func() bool {
	ctx, stop := context.WithCancel(ctx)
	var left atomic.Bool
	timer := time.AfterFunc(time.Until(started.Add(unwatchedAnswer)), func() {
		select {
		case <-clientLeaves(ctx, conn): // nil, which never comes, if it cannot be watched
			left.Store(true)
			i.cancel()
		case <-ctx.Done():
		}
	})
	return func() bool {
		timer.Stop()
		stop()
		return left.Load()
	}
}
