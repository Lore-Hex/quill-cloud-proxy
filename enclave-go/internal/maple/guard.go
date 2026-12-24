package maple

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// ErrTunnelUnused says that the helper came back with an answer of Maple's
// although nothing went to Maple through the tunnel that it was given.
var ErrTunnelUnused = errors.New("maple: encrypted adapter did not use its tunnel")

var errQuestionsEnded = errors.New("maple: nothing more is let out")

// sendGuard asks the batch worker's check (internal/sendcheck) on behalf of one
// helper process, which cannot ask it itself. The helper of a request that
// carries a check is given the gateway's tunnel to connect through, and the
// check is asked there: before each connection, and right before each piece of
// what the helper sends goes out. The helper runs for one request, sends it at
// most once, and has its connections to itself. The tunnel sees ciphertext and
// cannot tell the request from the exchange of keys before it, so it asks
// about all of it.
//
// A refusal ends the attempt: nothing more is let out, the connections are
// closed, the process is stopped, and start returns the refusal.
//
// The questions end when start has read the helper's first line, or its end
// without one. If the line says that Maple's answer has begun, the request was
// let out by then, and a connection that has sent something goes on unasked:
// with the rest of the request, if Maple answered early, and with its own
// bookkeeping. On any other connection nothing is let out any more.
type sendGuard struct {
	ctx  context.Context // carries the check
	stop context.CancelFunc

	mu       sync.Mutex
	refusal  error // the first one
	sent     int   // pieces that went to Maple, or are on their way
	over     bool  // the questions have ended
	answered bool  // with Maple's answer
}

type sendGuardKey struct{}

// withSendGuard returns ctx with a guard if it carries a check, and as it is,
// with no guard, if it does not. stop ends ctx.
func withSendGuard(ctx context.Context, stop context.CancelFunc) (context.Context, *sendGuard) {
	if !sendcheck.Present(ctx) {
		return ctx, nil
	}
	g := &sendGuard{ctx: ctx, stop: stop}
	return context.WithValue(ctx, sendGuardKey{}, g), g
}

func sendGuardOf(ctx context.Context) *sendGuard {
	g, _ := ctx.Value(sendGuardKey{}).(*sendGuard)
	return g
}

// mayConnect asks before a connection is made for the helper, and again before
// it is handed over: to connect can take long.
func (g *sendGuard) mayConnect() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.over {
		return errQuestionsEnded
	}
	return g.ask()
}

// maySend asks before a piece of what the helper sends goes out on w.
func (g *sendGuard) maySend(w *guardedWriter) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.over {
		if g.answered && w.begun {
			return nil
		}
		return errQuestionsEnded
	}
	if err := g.ask(); err != nil {
		return err
	}
	w.begun = true
	if w.toMaple {
		g.sent++
	}
	return nil
}

// notSent takes back a piece that was let out and did not go.
func (g *sendGuard) notSent(w *guardedWriter) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if w.toMaple {
		g.sent--
	}
}

// ask is called with mu held, so the answers come one after the other, and
// none that allows comes after one that refuses.
func (g *sendGuard) ask() error {
	if g.refusal == nil {
		if g.refusal = sendcheck.Check(g.ctx); g.refusal != nil {
			g.stop()
		}
	}
	if g.refusal != nil {
		return g.refusal
	}
	// The check can be waited for, and the attempt can end meanwhile.
	return g.ctx.Err()
}

// answer ends the questions. start calls it when it has read the helper's first
// line, or its end, and says whether the line begins Maple's answer. An open
// question is waited for. answer returns the refusal if there was one: whatever
// the helper said, its attempt was cut off. An answer of Maple's is not taken
// if nothing went there through the tunnel.
func (g *sendGuard) answer(begun bool) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.over = true
	if g.refusal != nil || !begun {
		return g.refusal
	}
	if g.sent == 0 {
		return ErrTunnelUnused
	}
	g.answered = true
	return nil
}

// guarded is where the pieces of one connection of the helper go: out, and with
// a guard a writer that asks before every write. toMaple says that out is Maple,
// and not the public history of its measurements.
func (g *sendGuard) guarded(out io.Writer, toMaple bool) io.Writer {
	if g == nil {
		return out
	}
	return &guardedWriter{guard: g, out: out, toMaple: toMaple}
}

type guardedWriter struct {
	guard   *sendGuard
	out     io.Writer
	toMaple bool
	begun   bool // a piece was let out; under guard.mu
}

func (w *guardedWriter) Write(piece []byte) (int, error) {
	if err := w.guard.maySend(w); err != nil {
		return 0, err
	}
	n, err := w.out.Write(piece)
	if n == 0 {
		w.guard.notSent(w)
	}
	return n, err
}
