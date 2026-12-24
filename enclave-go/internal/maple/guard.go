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

var errAnswerBegun = errors.New("maple: the answer has begun")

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
// closed, the process is stopped, and start returns the refusal. The questions
// end when the helper's first line says that it has Maple's answer. The request
// was let out by then. What a connection still sends is the rest of it, if Maple
// answered early, and the connection's own bookkeeping. A new connection is not
// made any more.
type sendGuard struct {
	ctx  context.Context // carries the check
	stop context.CancelFunc

	mu       sync.Mutex
	refusal  error // the first one
	sent     bool  // something was let out to Maple
	answered bool  // the helper's first line is there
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

// mayConnect asks before the helper is given a connection.
func (g *sendGuard) mayConnect() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.answered {
		return errAnswerBegun
	}
	return g.ask()
}

// maySend asks before a piece of what the helper sends goes out. toMaple says
// that it goes to Maple, and not to the public history of its measurements.
func (g *sendGuard) maySend(toMaple bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.answered {
		return nil
	}
	if err := g.ask(); err != nil {
		return err
	}
	g.sent = g.sent || toMaple
	return nil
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

// answer is told that the helper's first line, or its end, was read, and
// whether the line says that Maple's answer has begun, which ends the
// questions. It returns the refusal if there was one until then: whatever the
// helper said, its attempt was cut off. An answer of Maple's is not taken if
// nothing went there through the tunnel.
func (g *sendGuard) answer(begun bool) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refusal != nil || !begun {
		return g.refusal
	}
	if !g.sent {
		return ErrTunnelUnused
	}
	g.answered = true
	return nil
}

// guarded is out, and with a guard one that asks before every write.
func (g *sendGuard) guarded(out io.Writer, toMaple bool) io.Writer {
	if g == nil {
		return out
	}
	return guardedWriter{guard: g, out: out, toMaple: toMaple}
}

type guardedWriter struct {
	guard   *sendGuard
	out     io.Writer
	toMaple bool
}

func (w guardedWriter) Write(piece []byte) (int, error) {
	if err := w.guard.maySend(w.toMaple); err != nil {
		return 0, err
	}
	return w.out.Write(piece)
}
