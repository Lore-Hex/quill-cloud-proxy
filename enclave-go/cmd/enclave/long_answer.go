package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
)

const (
	// unwatchedAnswer is how long a request that is not streamed goes on whether
	// or not its client is still there. Client libraries stop waiting after ten
	// minutes unless they are told otherwise, and nothing else says that one has:
	// such a request writes nothing to its connection before its answer is whole.
	unwatchedAnswer = 10 * time.Minute

	// deliveryLimit is how long after its start a request may still write. A
	// client that reads slowly must not keep it from being billed until its hold
	// on the credit, which lasts two hours, has ended.
	deliveryLimit = streamhttp.LongAnswer + 30*time.Minute

	// clientCheckEvery is how often a client is looked for.
	clientCheckEvery = 250 * time.Millisecond
)

var (
	errClientLeft      = errors.New("the client closed the connection")
	errClientUnwatched = fmt.Errorf("the client's connection cannot be watched: %w", context.DeadlineExceeded)
)

// limitAnswer ends the answer to a request streamhttp.LongAnswer after its
// start. A streamed one has all of that time. One that is not streamed has it if
// its client can be watched: see stopWhenClientLeaves. All others, and the items
// of a batch, keep what their provider's client allows, mostly ten minutes.
func limitAnswer(ctx context.Context, conn io.Writer, streamed bool, started time.Time) context.Context {
	limitDelivery(conn, started)
	_, unwatched := clientConnected(conn)
	long := (streamed || unwatched == nil) && !isBatchExecutionContext(ctx)
	return streamhttp.WithAnswerLimit(ctx, started, long)
}

func limitDelivery(conn io.Writer, started time.Time) {
	if conn, ok := conn.(*responseStatsConn); ok {
		conn.deliverBy(started.Add(deliveryLimit))
	}
}

// stopWhenClientLeaves ends the invocation for a request that is not streamed if
// its client is not there any more, or cannot be seen, once unwatchedAnswer has
// passed since started. So nobody pays for an answer that came after they had
// given up. The function it returns ends the watch, looks a last time, and
// returns what the answer's error now is: errClientLeft, errClientUnwatched or
// err. A client that leaves earlier is charged for an answer that is ready by
// then, as ever. Nobody waits for a batch item on its connection.
func (i *providerInvocation) stopWhenClientLeaves(ctx context.Context, conn io.Writer, started time.Time) func(err error) error {
	if isBatchExecutionContext(ctx) {
		return func(err error) error { return err }
	}
	var mu sync.Mutex
	var gone error
	var ended bool
	look := func() error {
		if gone == nil && time.Since(started) >= unwatchedAnswer {
			if connected, err := clientConnected(conn); err != nil {
				gone = errClientUnwatched
			} else if !connected {
				gone = errClientLeft
			}
		}
		return gone
	}
	mu.Lock()
	defer mu.Unlock()
	var timer *time.Timer
	timer = time.AfterFunc(time.Until(started.Add(unwatchedAnswer)), func() {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case ended:
		case look() != nil:
			i.cancel()
		default:
			timer.Reset(clientCheckEvery)
		}
	})
	return func(err error) error {
		mu.Lock()
		defer mu.Unlock()
		ended = true
		timer.Stop()
		if look() != nil {
			return gone
		}
		return err
	}
}

// streamWebSearch returns a context for the model calls of a streamed web search
// and what its reply is written to. The model writes nothing while it plans, so
// comments go out in between, as in every other stream. When the client does not
// take the reply any more, the context ends with errClientLeft as its cause. The
// function it returns ends the comments and the context.
func streamWebSearch(ctx context.Context, chunked *chunkedWriter) (context.Context, io.Writer, func()) {
	ctx, stop := context.WithCancelCause(ctx)
	failed := func(error) {
		chunked.Abort()
		stop(errClientLeft)
	}
	out, quiet := startSSEKeepalive(ctx, chunked, sseKeepaliveEvery, failed)
	return ctx, clientWriter{out, failed}, func() {
		quiet()
		stop(nil)
	}
}

type clientWriter struct {
	io.Writer
	failed func(error)
}

func (w clientWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err != nil {
		w.failed(err)
	}
	return n, err
}
