package main

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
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
	errClientLeft      = &adapter.AdapterError{Status: 499, Message: "the client closed the connection"}
	errClientUnwatched = &adapter.AdapterError{Status: 504, Message: "the answer took longer than ten minutes, and the connection does not tell whether anyone still waits"}
)

// answerGone returns the one of these that err is, and its code, or nil.
func answerGone(err error) (*adapter.AdapterError, string) {
	switch {
	case errors.Is(err, errClientLeft):
		return errClientLeft, "client_closed"
	case errors.Is(err, errClientUnwatched):
		return errClientUnwatched, "client_unwatched"
	}
	return nil, ""
}

// answerWatch knows whether the client of a request is gone. That ends the work
// for the answer (answerContext) but never a call about the bill: a hold whose
// authorization was broken off could not be given back.
type answerWatch struct {
	gone     context.Context // its cause is errClientLeft or errClientUnwatched
	leave    context.CancelCauseFunc
	conn     io.Writer // to look at, if there is one
	from     time.Time // and from when on
	streamed bool      // so it need not be possible to look
	ask      func()    // writes to the client of a stream, and leaves if that fails
}

type answerWatchKey struct{}

func answerWatchFrom(ctx context.Context) *answerWatch {
	watch, _ := ctx.Value(answerWatchKey{}).(*answerWatch)
	return watch
}

// limitAnswer ends the answer to a request streamhttp.LongAnswer after the
// gateway has received it. A streamed one has all of that time. One that is not
// streamed has it as long as its client is there: from unwatchedAnswer on, the
// request ends if the client is not, or if the connection cannot tell. So nobody
// pays for an answer that came after they had given up. A client that leaves
// earlier is charged for an answer that is ready by then, as ever. Writing tells
// when the client of a stream has left, but not at once: the first write after
// that still succeeds. So a stream is looked at too, from the same time on, right
// before it is billed. A batch item gets no limit here, not even on writing its
// answer: nobody waits for it on its connection, and it keeps what its provider's
// client allows for each call, mostly ten minutes. The function that limitAnswer
// returns ends the watch.
func limitAnswer(ctx context.Context, conn io.Writer, streamed bool) (context.Context, func()) {
	began := requestReceived(ctx)
	watch := &answerWatch{streamed: streamed}
	watch.gone, watch.leave = context.WithCancelCause(context.WithoutCancel(ctx))
	end := func() { watch.leave(nil) }
	ctx = context.WithValue(ctx, answerWatchKey{}, watch)
	if isBatchExecutionContext(ctx) {
		return ctx, end
	}
	if conn, ok := conn.(*responseStatsConn); ok {
		conn.deliverBy(began.Add(deliveryLimit))
	}
	long := true
	watch.conn, watch.from = conn, began.Add(unwatchedAnswer)
	if !streamed {
		_, unwatched := clientConnected(conn)
		long = unwatched == nil
		looked := make(chan struct{})
		timer := time.AfterFunc(time.Until(watch.from), func() {
			defer close(looked)
			defer panicguard.Catch("answer_watch", "", nil)
			watch.look()
		})
		end = func() {
			watch.leave(nil)
			if !timer.Stop() {
				<-looked // the next request may be the connection's by then
			}
		}
	}
	return streamhttp.WithAnswerLimit(ctx, began, long), end
}

func (w *answerWatch) look() {
	ticker := time.NewTicker(clientCheckEvery)
	defer ticker.Stop()
	for w.err() == nil {
		select {
		case <-ticker.C:
		case <-w.gone.Done():
		}
	}
}

// err looks for the client now, if it is time to, and says why nobody waits for
// the answer any more.
func (w *answerWatch) err() error {
	if w == nil {
		return nil
	}
	if w.conn != nil && time.Until(w.from) <= 0 {
		if connected, err := clientConnected(w.conn); err == nil && !connected {
			w.leave(errClientLeft)
		} else if err != nil && !w.streamed {
			w.leave(errClientUnwatched)
		}
	}
	if w.ask != nil {
		w.ask()
	}
	return context.Cause(w.gone)
}

// clientLeft looks for the client now, however early it is, and returns
// errClientLeft if it is gone. A connection that cannot tell counts as there.
func (w *answerWatch) clientLeft() error {
	if w == nil || w.conn == nil {
		return nil
	}
	if connected, err := clientConnected(w.conn); err != nil || connected {
		return nil
	}
	w.leave(errClientLeft)
	return errClientLeft
}

// answerContext is for the work that an answer needs. It ends with the answer's
// time, and when nobody waits for the answer any more.
func answerContext(ctx context.Context) (context.Context, context.CancelFunc) {
	limited, cancelLimit := streamhttp.BoundAnswer(ctx)
	limited, cancel := context.WithCancel(limited)
	unlink := func() bool { return true }
	if watch := answerWatchFrom(ctx); watch != nil {
		unlink = context.AfterFunc(watch.gone, cancel)
		if watch.gone.Err() != nil {
			cancel() // now, and not when AfterFunc gets to it
		}
	}
	return limited, func() {
		unlink()
		cancel()
		cancelLimit()
	}
}

// answerOver says why nothing more should begin for an answer, if that is so.
func answerOver(ctx context.Context) error {
	if gone := answerWatchFrom(ctx).err(); gone != nil {
		return gone
	}
	ctx, cancel := streamhttp.BoundAnswer(ctx)
	defer cancel()
	return ctx.Err()
}

// refundIfGone gives the hold back if nobody waits for the answer any more, and
// says why. Every request that is not settled yet asks this right before.
func refundIfGone(ctx context.Context, gateway *trustedrouter.Client, auth *trustedrouter.Authorization, started time.Time, metadata map[string]any) error {
	gone := answerWatchFrom(ctx).err()
	if gone == nil {
		return nil
	}
	refund, reason := answerGone(gone)
	refundHold(ctx, gateway, auth, refund.Status, reason, time.Since(started).Seconds(), metadata)
	return gone
}

// tookLong tells whether the request has run for so long that its client may
// have given up.
func tookLong(ctx context.Context) bool {
	return time.Since(requestReceived(ctx)) >= unwatchedAnswer
}

// streamWebSearch returns what the reply to a streamed web search is written to.
// The model writes nothing while it plans, so comments go out in between, as in
// every other stream. A client that does not take the reply any more is gone. The
// watch writes one more before each step that costs something, but in the first ten
// minutes only if the last word is older than clientCheckEvery. The function that it
// returns ends the comments.
func streamWebSearch(ctx context.Context, chunked *chunkedWriter) (io.Writer, func()) {
	watch := answerWatchFrom(ctx)
	failed := func(error) {
		chunked.Abort()
		watch.leave(errClientLeft)
	}
	out, quiet := startSSEKeepalive(ctx, chunked, sseKeepaliveEvery, failed)
	watch.ask = func() {
		silence := clientCheckEvery
		if tookLong(ctx) {
			silence = 0
		}
		if err := out.pingAfter(silence); err != nil {
			failed(err)
		}
	}
	return clientWriter{out, failed}, quiet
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
