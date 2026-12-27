// Package streamhttp applies request-scoped deadlines to upstream inference.
package streamhttp

import (
	"context"
	"fmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

type fusionTimeoutKey struct{}
type timeouts struct{ idle, total time.Duration }

// WithFusionTimeout opts a fusion inference call into a progress deadline.
// Panel/judge calls stream upstream even when their collected response does not.
// Direct calls keep their total deadlines and also receive an idle deadline.
func WithFusionTimeout(ctx context.Context) context.Context {
	// Match the existing five-minute last-candidate first-byte allowance so
	// a reasoning model that is initially silent does not get a shorter budget.
	return context.WithValue(ctx, fusionTimeoutKey{}, timeouts{5 * time.Minute, 30 * time.Minute})
}

// LongAnswer is how long after its request began an answer may still arrive.
// The hold on the caller's credit lasts two hours, and the load balancer lets a
// connection carry nothing for one.
const LongAnswer = time.Hour

type answerLimitKey struct{}
type answerLimit struct {
	end  time.Time
	long bool
}

// WithAnswerLimit ends the inference calls of a request that began at began
// LongAnswer after that. If long is set they have all of that time, even where
// their client allows less in all. They keep the idle deadline. The end is
// counted from the request and not from the call, so several slow calls in a row
// cannot outlast the hold. Fusion calls keep their own total.
func WithAnswerLimit(ctx context.Context, began time.Time, long bool) context.Context {
	return context.WithValue(ctx, answerLimitKey{}, answerLimit{began.Add(LongAnswer), long})
}

// BoundAnswer gives ctx the end of its answer as its deadline. It is for the
// provider's side only: a request is billed after its answer is over.
func BoundAnswer(ctx context.Context) (context.Context, context.CancelFunc) {
	if limit, ok := ctx.Value(answerLimitKey{}).(answerLimit); ok {
		return context.WithDeadline(ctx, limit.end)
	}
	return ctx, func() {}
}

// Total is how long one inference call of ctx may take in all. usual is what its
// client allows, and zero is no limit.
func Total(ctx context.Context, usual time.Duration) time.Duration {
	limit, ok := ctx.Value(answerLimitKey{}).(answerLimit)
	if !ok {
		return usual
	}
	left := max(time.Until(limit.end), 1) // zero would be no limit
	if limit.long || usual <= 0 {
		return left
	}
	return min(usual, left)
}

// Client adapts Do for SDKs that accept an HTTP client interface.
type Client struct{ Base *http.Client }

func (c Client) Do(req *http.Request) (*http.Response, error) { return Do(c.Base, req) }

// Do preserves the client's transport (including attestation/vsock), redirects
// and cookie policy. Only opted-in requests replace its total timeout
// (WithFusionTimeout, WithAnswerLimit).
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	for name, values := range req.Header {
		if upstreamerror.IsCredentialName(name) {
			for _, value := range values {
				upstreamerror.RecordCredential(req.Context(), value)
			}
		}
	}
	limits, ok := req.Context().Value(fusionTimeoutKey{}).(timeouts)
	if !ok {
		limits = timeouts{5 * time.Minute, Total(req.Context(), client.Timeout)}
		if ms, err := strconv.Atoi(os.Getenv("QUILL_STREAM_IDLE_TIMEOUT_MS")); err == nil && ms > 0 {
			limits.idle = time.Duration(ms) * time.Millisecond
		}
	}
	ctx, cancel := context.WithCancelCause(req.Context())
	watch := &progressWatch{cancel: cancel, idle: limits.idle, last: time.Now()}
	watch.mu.Lock()
	watch.timer = time.AfterFunc(limits.idle, watch.expire)
	watch.mu.Unlock()
	copyClient := *client
	copyClient.Timeout = limits.total
	resp, err := sendcheck.Do(&copyClient, req.Clone(ctx))
	if err != nil {
		cause := context.Cause(ctx)
		watch.stop()
		if cause != nil {
			return nil, cause
		}
		return nil, err
	}
	watch.progress()
	resp.Body = &progressBody{ReadCloser: resp.Body, watch: watch, ctx: ctx}
	return resp, nil
}

// One timer per request, with no goroutine per Read. Canceling the request
// interrupts both header waits and blocked body reads, including HTTP/2 streams.
type progressWatch struct {
	mu      sync.Mutex
	timer   *time.Timer
	cancel  context.CancelCauseFunc
	idle    time.Duration
	last    time.Time
	stopped bool
}

func (w *progressWatch) expire() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	// A read may have made progress while this callback waited for the lock.
	if remaining := w.idle - time.Since(w.last); remaining > 0 {
		w.timer.Reset(remaining)
		return
	}
	w.stopped = true
	w.cancel(fmt.Errorf("upstream idle timeout after %s: %w", w.idle, context.DeadlineExceeded))
}

func (w *progressWatch) progress() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.stopped {
		w.last = time.Now()
	}
}

func (w *progressWatch) stopTimer() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	w.timer.Stop()
}

func (w *progressWatch) stop() {
	w.stopTimer()
	w.cancel(context.Canceled)
}

type progressBody struct {
	io.ReadCloser
	watch *progressWatch
	ctx   context.Context
	eof   bool
}

func (b *progressBody) Read(p []byte) (int, error) {
	if b.eof {
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.watch.progress()
	}
	if err != nil {
		cause := context.Cause(b.ctx)
		if err == io.EOF {
			// SDKs may consume bytes returned with EOF, then read again.
			// Keep EOF sticky and leave context cleanup to Close.
			b.eof = true
			b.watch.stopTimer()
		} else {
			b.watch.stop()
		}
		if cause != nil {
			return n, cause
		}
	}
	return n, err
}

func (b *progressBody) Close() error {
	b.watch.stop()
	return b.ReadCloser.Close()
}
