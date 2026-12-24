package maple

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

const (
	eventAllowed = "allowed"
	eventRefused = "refused"
)

var errWorkerLostJob = errors.New("the worker lost the job")

// sendEvents notes, in order, what the check was asked and what left the
// tunnel. The check refuses question refuseAt, and allows all others.
type sendEvents struct {
	mu       sync.Mutex
	events   []string
	asked    int
	refuseAt int
}

func (e *sendEvents) add(event string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, event)
}

func (e *sendEvents) check() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.asked++
	if e.asked == e.refuseAt {
		e.events = append(e.events, eventRefused)
		return errWorkerLostJob
	}
	e.events = append(e.events, eventAllowed)
	return nil
}

func (e *sendEvents) all() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.events)
}

// dial makes a connection whose other side answers every piece with "ok".
func (e *sendEvents) dial(port uint32) (net.Conn, error) {
	for destination, its := range tunnelPorts {
		if its == port {
			e.add("connected to " + destination)
		}
	}
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		buf := make([]byte, 1024)
		for {
			if _, err := far.Read(buf); err != nil {
				return
			}
			if _, err := far.Write([]byte("ok")); err != nil {
				return
			}
		}
	}()
	return notedConn{Conn: near, events: e}, nil
}

type notedConn struct {
	net.Conn
	events *sendEvents
}

func (c notedConn) Write(piece []byte) (int, error) {
	c.events.add("sent: " + string(piece))
	return c.Conn.Write(piece)
}

// standIn is a helper process of the tests: a goroutine that connects through
// the tunnel, as the real one does with HTTPS_PROXY.
type standIn struct {
	ctx    context.Context
	tunnel string
	stdout io.Writer
}

// answerRead waits until start has read the first line.
func (h *standIn) answerRead() {
	guard := sendGuardOf(h.ctx)
	for h.ctx.Err() == nil {
		guard.mu.Lock()
		answered := guard.answered
		guard.mu.Unlock()
		if answered {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func (h *standIn) connect(destination string) (net.Conn, error) {
	conn, err := net.Dial("tcp", h.tunnel)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", destination, destination); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	answer, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || answer.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("CONNECT %s: %v, %v", destination, answer, err)
	}
	return conn, nil
}

// say sends piece and waits for the other side to have it.
func say(conn net.Conn, piece string) error {
	if _, err := io.WriteString(conn, piece); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, len("ok")))
	return err
}

// launchStandIn runs a stand-in under a tunnel to e. It ends with ctx, as the
// process does, whose output ends then.
func launchStandIn(e *sendEvents, run func(*standIn)) processStarter {
	return func(ctx context.Context, _ []byte, _ uint32) (process, error) {
		setting, stop, err := startTunnel(ctx, e.dial)
		if err != nil {
			return process{}, err
		}
		reader, writer := io.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			run(&standIn{ctx: ctx, tunnel: strings.TrimPrefix(setting, "HTTPS_PROXY=http://"), stdout: writer})
			_ = writer.Close()
		}()
		context.AfterFunc(ctx, func() { _ = writer.CloseWithError(io.EOF) })
		return process{stdout: reader, wait: func() error { <-done; stop(); return nil }}, nil
	}
}

const history = "raw.githubusercontent.com:443"

// likeTheHelper takes the steps of the real helper: the public history of
// measurements, Maple's attestation and the exchange of keys, the request in
// two pieces, and with Maple's answer the first line. If a step fails it says
// all the same that Maple has answered.
func likeTheHelper(t *testing.T) func(*standIn) {
	return func(h *standIn) {
		err := func() error {
			public, err := h.connect(history)
			if err != nil {
				return err
			}
			defer public.Close()
			if err := say(public, "the history"); err != nil {
				return err
			}
			front, err := h.connect(mapleFront)
			if err != nil {
				return err
			}
			defer front.Close()
			for _, piece := range []string{"the keys", "the request, first piece", "the request, last piece"} {
				if err := say(front, piece); err != nil {
					return err
				}
			}
			if _, err := io.WriteString(h.stdout, "{\"status\":200}\ndata: {}\n\n"); err != nil {
				return err
			}
			h.answerRead()
			if err := say(front, "bookkeeping"); err != nil {
				t.Errorf("a connection's own bookkeeping after the answer: %v", err)
			}
			if conn, err := h.connect(mapleFront); err == nil {
				_ = conn.Close()
				t.Error("a new connection was made after the answer")
			}
			_, err = io.WriteString(h.stdout, "data: [DONE]\n\n")
			return err
		}()
		if err != nil {
			_, _ = io.WriteString(h.stdout, "{\"status\":200}\n")
		}
	}
}

// TestHelperOfAnItemAsksBeforeEverythingItSends: the check on the request is
// asked before the helper is started, before each of its connections is made,
// and before each piece that it sends goes out. The check is then made to
// refuse at each of these questions in turn: nothing is connected to or sent
// after that, and start returns the refusal, whatever the helper says. After
// Maple's answer nothing is asked and nothing new is connected to.
func TestHelperOfAnItemAsksBeforeEverythingItSends(t *testing.T) {
	run := func(t *testing.T, refuseAt int) (*sendEvents, *sendcheck.Watch, int, string, error) {
		t.Helper()
		events := &sendEvents{refuseAt: refuseAt}
		ctx, sends := sendcheck.WithWatch(sendcheck.With(t.Context(), events.check))
		status, body, err := start(ctx, "synthetic-key", "scope", testBody(), launchStandIn(events, likeTheHelper(t)))
		var answer []byte
		if body != nil {
			var readErr error
			if answer, readErr = io.ReadAll(body); readErr != nil {
				t.Fatalf("the answer broke off: %v", readErr)
			}
			_ = body.Close()
		}
		if len(slots) != concurrency {
			t.Fatal("a slot was not given back")
		}
		return events, sends, status, string(answer), err
	}

	allowed, sends, status, answer, err := run(t, 0)
	if err != nil || status != http.StatusOK || answer != "data: {}\n\ndata: [DONE]\n\n" || sends.Refused() {
		t.Fatalf("start = %d, %q, %v, refused %v; want the whole answer", status, answer, err, sends.Refused())
	}
	want := []string{
		eventAllowed,
		eventAllowed, "connected to " + history, eventAllowed, "sent: the history",
		eventAllowed, "connected to " + mapleFront, eventAllowed, "sent: the keys",
		eventAllowed, "sent: the request, first piece", eventAllowed, "sent: the request, last piece",
		"sent: bookkeeping",
	}
	if got := allowed.all(); !slices.Equal(got, want) {
		t.Fatalf("asked, connected and sent: %q, want %q", got, want)
	}
	for refuseAt := 1; refuseAt <= allowed.asked; refuseAt++ {
		events, sends, status, answer, err := run(t, refuseAt)
		if status != 0 || answer != "" || !errors.Is(err, errWorkerLostJob) || !sends.HeldBack() {
			t.Fatalf("refused at question %d: start = %d, %q, %v, held back %v; want the refusal", refuseAt, status, answer, err, sends.HeldBack())
		}
		questions, until := 0, slices.IndexFunc(want, func(event string) bool { return event == eventAllowed })
		for i, event := range want {
			if event == eventAllowed {
				questions++
				if until = i; questions == refuseAt {
					break
				}
			}
		}
		if got := events.all(); !slices.Equal(got, append(slices.Clone(want[:until]), eventRefused)) {
			t.Fatalf("refused at question %d: %q, want %q and then the refusal alone", refuseAt, got, want[:until])
		}
	}
}

// TestHelperOfAnItemHasToUseItsTunnel: an answer of Maple's is not taken from a
// helper that sent nothing to Maple through the tunnel, for then nothing was
// asked before its request. A request without a check has no tunnel of this kind.
func TestHelperOfAnItemHasToUseItsTunnel(t *testing.T) {
	answers := func(h *standIn) { _, _ = io.WriteString(h.stdout, "{\"status\":200}\ndata: [DONE]\n\n") }
	for name, run := range map[string]func(*standIn){
		"nothing": answers,
		"the history alone": func(h *standIn) {
			if conn, err := h.connect(history); err != nil {
				t.Error(err)
			} else {
				if err := say(conn, "the history"); err != nil {
					t.Error(err)
				}
				_ = conn.Close()
			}
			answers(h)
		},
		"a connection to Maple and nothing on it": func(h *standIn) {
			if conn, err := h.connect(mapleFront); err != nil {
				t.Error(err)
			} else {
				defer conn.Close()
			}
			answers(h)
		},
	} {
		t.Run(name, func(t *testing.T) {
			events := &sendEvents{}
			status, body, err := start(sendcheck.With(t.Context(), events.check), "synthetic-key", "scope", testBody(), launchStandIn(events, run))
			if status != 0 || body != nil || !errors.Is(err, ErrTunnelUnused) || StartFailureClass(err) != "maple_tunnel_unused" || len(slots) != concurrency {
				t.Fatalf("start = %d, %v, want %v", status, err, ErrTunnelUnused)
			}
			status, body, err = start(t.Context(), "synthetic-key", "scope", testBody(), launchStandIn(events, run))
			if err != nil || status != http.StatusOK {
				t.Fatalf("a request without a check: %d, %v", status, err)
			}
			_ = body.Close()
		})
	}
}

// TestSendGuardAfterARefusal: what was refused once stays refused, although the
// check would allow it again, on every connection of the helper, and its end
// comes with the refusal. Many pieces at once get no other answers.
func TestSendGuardAfterARefusal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	events := &sendEvents{refuseAt: 20}
	ctx, guard := withSendGuard(sendcheck.With(ctx, events.check), cancel)
	var pieces sync.WaitGroup
	for range 50 {
		pieces.Go(func() { _, _ = io.WriteString(guard.guarded(notedWriter{events}, true), "a piece") })
	}
	pieces.Wait()
	if err := guard.maySend(true); !errors.Is(err, errWorkerLostJob) || events.asked != 20 || ctx.Err() == nil {
		t.Fatalf("after the refusal: %v, %d questions, ended %v", err, events.asked, ctx.Err())
	}
	if err := guard.mayConnect(); !errors.Is(err, errWorkerLostJob) {
		t.Fatalf("a connection after the refusal: %v", err)
	}
	for _, begun := range []bool{true, false} {
		if err := guard.answer(begun); !errors.Is(err, errWorkerLostJob) {
			t.Fatalf("an answer after the refusal: %v", err)
		}
	}
	if sent := len(slices.DeleteFunc(events.all(), func(event string) bool { return event != "sent: a piece" })); sent != 19 {
		t.Fatalf("%d pieces went out, want the 19 that were allowed", sent)
	}
}

type notedWriter struct{ events *sendEvents }

func (w notedWriter) Write(piece []byte) (int, error) {
	w.events.add("sent: " + string(piece))
	return len(piece), nil
}

// TestHelperOfAnItemThatEndsWithoutAnAnswer: the questions end with Maple's
// answer alone. A helper that says that it failed, or something else, has them
// go on until its attempt has ended, and gets the failure that it says.
func TestHelperOfAnItemThatEndsWithoutAnAnswer(t *testing.T) {
	for line, want := range map[string]error{
		"{\"error\":\"encrypted_request_failed\"}\n": ErrRequestFailed,
		"{\"status\":302}\n":                         ErrInvalidAdapterStatus,
		"":                                           ErrInvalidAdapterStatus,
	} {
		events := &sendEvents{}
		ctx, sends := sendcheck.WithWatch(sendcheck.With(t.Context(), events.check))
		var guard *sendGuard
		status, body, err := start(ctx, "synthetic-key", "scope", testBody(), launchStandIn(events, func(h *standIn) {
			guard = sendGuardOf(h.ctx)
			conn, err := h.connect(mapleFront)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			if err := say(conn, "the keys"); err != nil {
				t.Error(err)
			}
			_, _ = io.WriteString(h.stdout, line)
		}))
		if status != 0 || body != nil || !errors.Is(err, want) || sends.HeldBack() || len(slots) != concurrency {
			t.Fatalf("a helper that says %q: start = %d, %v, held back %v; want %v", line, status, err, sends.HeldBack(), want)
		}
		if err := guard.maySend(true); guard.answered || !errors.Is(err, context.Canceled) {
			t.Fatalf("a helper that says %q: the questions ended %v, a later piece %v", line, guard.answered, err)
		}
	}
}

// TestHelperOfAnItemRefusedWhileItStarts: a helper that is given its input when
// the check refuses cannot be started, and the refusal is what start returns.
func TestHelperOfAnItemRefusedWhileItStarts(t *testing.T) {
	events := &sendEvents{refuseAt: 2}
	status, body, err := start(sendcheck.With(t.Context(), events.check), "synthetic-key", "scope", testBody(), func(ctx context.Context, _ []byte, _ uint32) (process, error) {
		if sendGuardOf(ctx).mayConnect() == nil || ctx.Err() == nil {
			t.Error("control: the connection was allowed")
		}
		return process{}, errors.New("maple: adapter input failed")
	})
	if status != 0 || body != nil || !errors.Is(err, errWorkerLostJob) || len(slots) != concurrency {
		t.Fatalf("start = %d, %v, want the refusal", status, err)
	}
}

// TestSendGuardAfterTheEnd: a permission that comes when the attempt has ended
// lets nothing out, and is no refusal.
func TestSendGuardAfterTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release, events := make(chan struct{}), &sendEvents{}
		_, guard := withSendGuard(sendcheck.With(ctx, func() error { <-release; return nil }), cancel)
		ended := make(chan error, 1)
		go func() {
			_, err := io.WriteString(guard.guarded(notedWriter{events}, true), "a piece")
			ended <- err
		}()
		synctest.Wait()
		cancel()
		close(release)
		if err := <-ended; !errors.Is(err, context.Canceled) || len(events.all()) != 0 || guard.sent {
			t.Fatalf("a piece allowed after the end: %v, sent %q", err, events.all())
		}
		if err := guard.answer(false); err != nil {
			t.Fatalf("the end was taken for a refusal: %v", err)
		}
	})
}
