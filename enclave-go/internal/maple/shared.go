package maple

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Maple's front limits how many sessions an address may open, and a session
// serves about a million requests for an hour. So this gateway's requests share
// one: a helper that keeps running (maple-transport --serve) holds it, and every
// request has a connection of its own to that helper. A request still brings its
// own credential and provider-cache root, and its connection says where its
// answer ends and whether it is complete.

// sharedRequests is how many requests the shared helper serves at once. They
// also share a connection to the front, which takes 100 at once.
const sharedRequests = 64

const (
	sharedCheckTime  = 10 * time.Second // for a new helper to answer
	sharedRetryAfter = time.Minute      // after one that could not be started
)

// answerEnd ends a complete answer: maple-transport's END. An answer without it
// was cut off.
const answerEnd = 0x04

var sharedSlots = make(chan uint32, sharedRequests)

var shared = &sharedAdapter{launch: startShared}

// sharedHelper is a helper process that serves requests until it is stopped.
type sharedHelper struct {
	dial  func(context.Context) (net.Conn, error)
	stop  func()          // ends the process
	ended <-chan struct{} // closed when it has ended

	// Under sharedAdapter.mu:
	requests int       // that use it
	retired  bool      // it gets no new ones, and is stopped after the last
	answered time.Time // when Maple last answered one
}

// sharedAdapter has the helper that requests share, and starts another when that
// one ended or was retired.
type sharedAdapter struct {
	launch func() (*sharedHelper, error)

	launching sync.Mutex // held to start a helper; taken before mu
	retryAt   time.Time  // under launching: no other start before this

	mu      sync.Mutex
	current *sharedHelper
}

// start sends a request through the shared helper. If there is none and none can
// be started, the request gets a helper of its own (alone), as it did before
// there was a shared one.
func (a *sharedAdapter) start(ctx context.Context, key, scope string, body []byte, alone processStarter) (int, io.ReadCloser, error) {
	helper := a.take()
	if helper == nil {
		return start(ctx, key, scope, body, alone)
	}
	began := time.Now()
	status, answer, err := startIn(sharedSlots, ctx, key, scope, body, helper.open)
	a.note(helper, began, err)
	if err != nil {
		a.release(helper)
		return 0, nil, err
	}
	return status, &sharedAnswer{ReadCloser: answer, release: sync.OnceFunc(func() { a.release(helper) })}, nil
}

type sharedAnswer struct {
	io.ReadCloser
	release func()
}

func (b *sharedAnswer) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

// take returns the helper for one request, which releases it, or nil.
func (a *sharedAdapter) take() *sharedHelper {
	if helper := a.running(); helper != nil {
		return helper
	}
	a.launching.Lock()
	defer a.launching.Unlock()
	if helper := a.running(); helper != nil {
		return helper
	}
	if time.Now().Before(a.retryAt) {
		return nil
	}
	helper, err := a.launch()
	if err == nil {
		if err = helper.check(); err != nil {
			helper.stop()
		}
	}
	if err != nil {
		a.retryAt = time.Now().Add(sharedRetryAfter)
		logShared("unavailable")
		return nil
	}
	logShared("started")
	a.mu.Lock()
	defer a.mu.Unlock()
	a.current, helper.requests = helper, 1
	return helper
}

func (a *sharedAdapter) running() *sharedHelper {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current == nil {
		return nil
	}
	select {
	case <-a.current.ended:
		a.current = nil
		logShared("ended")
		return nil
	default:
		a.current.requests++
		return a.current
	}
}

func (a *sharedAdapter) release(helper *sharedHelper) {
	a.mu.Lock()
	defer a.mu.Unlock()
	helper.requests--
	if helper.retired && helper.requests == 0 {
		helper.stop()
	}
}

// note looks at how a request began. The helper is retired when Maple's front
// was refused, or did not answer this request nor another one since it began: a
// new helper has nothing left over from before.
func (a *sharedAdapter) note(helper *sharedHelper, began time.Time, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err == nil {
		helper.answered = time.Now()
		return
	}
	stuck := errors.Is(err, ErrResponseStartTimeout) && helper.answered.Before(began)
	if a.current == helper && (stuck || errors.Is(err, ErrAttestationRejected)) {
		a.current, helper.retired = nil, true
		logShared("retired")
	}
}

// check has the helper refuse an empty request, which shows that it runs, can
// be reached and knows this process.
func (h *sharedHelper) check() error {
	ctx, cancel := context.WithTimeout(context.Background(), sharedCheckTime)
	defer cancel()
	p, err := h.open(ctx, nil, sharedUID)
	if err != nil {
		return err
	}
	defer func() { _ = p.wait() }()
	reply, err := io.ReadAll(io.LimitReader(p.stdout, 65))
	if err == nil && !bytes.Equal(reply, []byte("{\"error\":\"invalid_request\"}\n")) {
		err = errors.New("maple: shared adapter gave another answer")
	}
	return err
}

// open is a processStarter. What it starts is a connection to the helper.
func (h *sharedHelper) open(ctx context.Context, input []byte, _ uint32) (process, error) {
	conn, err := h.dial(ctx)
	if err != nil {
		return process{}, errors.New("maple: shared adapter unreachable")
	}
	cut := context.AfterFunc(ctx, func() { _ = conn.Close() })
	size := binary.BigEndian.AppendUint32(nil, uint32(len(input))) // #nosec G115 -- at most requestLimit
	if _, err = conn.Write(size); err == nil && len(input) > 0 {
		_, err = conn.Write(input)
	}
	if err != nil {
		cut()
		_ = conn.Close()
		return process{}, errors.New("maple: shared adapter input failed")
	}
	answer := &markedAnswer{Conn: conn}
	return process{stdout: answer, wait: func() error {
		cut()
		_ = conn.Close()
		if !answer.complete {
			return errors.New("maple: shared adapter answer incomplete")
		}
		return nil
	}}, nil
}

// markedAnswer reads an answer up to answerEnd. It is read and waited for by one
// goroutine at a time.
type markedAnswer struct {
	net.Conn
	complete bool
}

func (m *markedAnswer) Read(p []byte) (int, error) {
	if m.complete {
		return 0, io.EOF
	}
	n, err := m.Conn.Read(p)
	end := bytes.IndexByte(p[:n], answerEnd)
	if end < 0 {
		return n, err
	}
	if end != n-1 {
		return 0, errors.New("maple: shared adapter answer goes on after its end")
	}
	m.complete = true
	return end, nil
}

// logSessions logs each session that the shared helper reports, until it ends.
func logSessions(reports io.Reader) {
	lines := bufio.NewScanner(reports)
	for lines.Scan() {
		if lines.Text() == "session" {
			logShared("session")
		}
	}
}

var logShared = func(event string) {
	fmt.Fprintf(os.Stderr, "enclave.maple_shared event=%q\n", event)
}
