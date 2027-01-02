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

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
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
	sharedInputTime  = 30 * time.Second // for a helper to take a request
	sharedRetryAfter = time.Minute      // from one start to the next, whether or not it worked
	sharedSilentTime = 15 * time.Second // for a helper in use to give no answer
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
	silent   time.Time // since when it answered none; zero if none ended without one
}

// sharedAdapter has the helper that requests share, and starts another when that
// one ended or was retired.
type sharedAdapter struct {
	launch func() (*sharedHelper, error)

	mu       sync.Mutex
	current  *sharedHelper
	starting chan struct{} // closed when the start that is under way ends
	retryAt  time.Time     // no other start before this
}

// start sends a request through the shared helper. If there is none and none can
// be started, the request gets a helper of its own (alone), as it did before
// there was a shared one.
func (a *sharedAdapter) start(ctx context.Context, key, scope string, body []byte, alone processStarter) (int, io.ReadCloser, error) {
	helper, err := a.take(ctx)
	if err != nil {
		return 0, nil, err
	}
	if helper == nil {
		if err := OwnSessionTurn(ctx); err != nil {
			return 0, nil, err
		}
		return start(ctx, key, scope, body, alone)
	}
	answered := false
	defer func() {
		if !answered {
			a.release(helper)
		}
	}()
	began := time.Now()
	status, answer, err := startIn(sharedSlots, ctx, key, scope, body, helper.open)
	a.note(helper, began, err, ctx.Err() != nil)
	if err != nil {
		return 0, nil, err
	}
	answered = true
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

// take returns the helper for one request, which releases it. It returns nil if
// there is none and none can be started, and an error only if ctx ends first.
func (a *sharedAdapter) take(ctx context.Context) (*sharedHelper, error) {
	for range 2 { // the first one may end before it is taken
		helper, starting := a.takeOrStart()
		if helper != nil || starting == nil {
			return helper, nil
		}
		select {
		case <-starting:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	helper, _ := a.takeOrStart()
	return helper, nil
}

// takeOrStart returns the helper, or what closes when the start of one ends, or
// neither if it is too early to start another.
func (a *sharedAdapter) takeOrStart() (*sharedHelper, <-chan struct{}) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != nil {
		select {
		case <-a.current.ended:
			a.current = nil
			logShared("ended")
		default:
			a.current.requests++
			return a.current, nil
		}
	}
	if a.starting == nil {
		if time.Now().Before(a.retryAt) {
			return nil, nil
		}
		// On its own, so that a request that ends does not wait for it.
		a.starting = make(chan struct{})
		go a.startHelper()
	}
	return nil, a.starting
}

// launchChecked returns a helper that runs and answers.
func (a *sharedAdapter) launchChecked() (helper *sharedHelper, err error) {
	var launched *sharedHelper
	defer panicguard.Catch("maple_start", "", func(failure error) {
		helper, err = nil, failure
		if launched != nil {
			launched.stop()
		}
	})
	if launched, err = a.launch(); err != nil {
		return nil, err
	}
	if err = launched.check(); err != nil {
		launched.stop()
		return nil, err
	}
	return launched, nil
}

func (a *sharedAdapter) startHelper() {
	defer panicguard.Catch("maple_start", "", nil)
	helper, err := a.launchChecked()
	a.mu.Lock()
	defer a.mu.Unlock()
	close(a.starting)
	a.starting = nil
	if err != nil {
		a.retryAt = time.Now().Add(sharedRetryAfter)
		logShared("unavailable")
		return
	}
	// A helper counts the sessions that it opens, and the next one does not know
	// of them. So no two start within this time.
	a.retryAt = time.Now().Add(sharedRetryAfter)
	a.current = helper
	logShared("started")
}

func (a *sharedAdapter) release(helper *sharedHelper) {
	a.mu.Lock()
	defer a.mu.Unlock()
	helper.requests--
	if helper.retired && helper.requests == 0 {
		helper.stop()
	}
}

// note looks at how a request began. The helper is retired when it did not take
// the request, and when it has given nobody an answer for sharedSilentTime: a new
// one has nothing left over from before. gone says that the request ended before
// it had an answer, because its time was over or its client left. That says
// something only together with the others, so the silence is that of all.
func (a *sharedAdapter) note(helper *sharedHelper, began time.Time, err error, gone bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err == nil {
		helper.answered, helper.silent = time.Now(), time.Time{}
		return
	}
	gone = gone || errors.Is(err, ErrResponseStartTimeout)
	if gone {
		since := began
		if helper.answered.After(began) {
			since = helper.answered
		}
		if helper.silent.IsZero() || since.Before(helper.silent) {
			helper.silent = since
		}
	}
	stuck := errors.Is(err, ErrAdapterUnavailable) && !gone ||
		gone && time.Since(helper.silent) >= sharedSilentTime
	if a.current == helper && stuck {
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
	dialing, dialed := context.WithTimeout(ctx, sharedCheckTime)
	defer dialed()
	conn, err := h.dial(dialing)
	if err != nil {
		return process{}, errors.New("maple: shared adapter unreachable")
	}
	cut := context.AfterFunc(ctx, func() {
		defer panicguard.Catch("maple_shared", "", nil)
		_ = conn.Close()
	})
	_ = conn.SetWriteDeadline(time.Now().Add(sharedInputTime))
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
