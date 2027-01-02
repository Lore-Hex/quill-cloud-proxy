package maple

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
)

const sharedStream = "{\"status\":200}\ndata: {}\n\ndata: [DONE]\n\n"

// helpers starts shared helpers that are goroutines, and notes what they get.
type helpers struct {
	// answer writes the answer to one request. The connection closes after it.
	answer func(request []byte, conn net.Conn)
	broken bool // cannot be started

	mu       sync.Mutex
	started  int
	stopped  int
	requests [][]byte
	end      func() // ends the last one, as a crash does
}

func (h *helpers) launch() (*sharedHelper, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.started++
	if h.broken {
		return nil, errors.New("no such process")
	}
	ended, connections := make(chan struct{}), []net.Conn(nil)
	end := sync.OnceFunc(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		close(ended)
		for _, conn := range connections {
			_ = conn.Close()
		}
	})
	h.end = end
	return &sharedHelper{
		dial: func(context.Context) (net.Conn, error) {
			ours, theirs := net.Pipe()
			h.mu.Lock()
			connections = append(connections, theirs)
			h.mu.Unlock()
			go h.serve(theirs)
			return ours, nil
		},
		stop: func() {
			end()
			h.mu.Lock()
			h.stopped++
			h.mu.Unlock()
		},
		ended: ended,
	}, nil
}

func (h *helpers) serve(conn net.Conn) {
	defer conn.Close()
	var size uint32
	if binary.Read(conn, binary.BigEndian, &size) != nil {
		return
	}
	request := make([]byte, size)
	if _, err := io.ReadFull(conn, request); err != nil {
		return
	}
	if size == 0 {
		_, _ = io.WriteString(conn, "{\"error\":\"invalid_request\"}\n")
		return
	}
	h.mu.Lock()
	h.requests = append(h.requests, request)
	h.mu.Unlock()
	h.answer(request, conn)
}

func (h *helpers) counts() (started, stopped int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.started, h.stopped
}

func says(text string) func([]byte, net.Conn) {
	return func(_ []byte, conn net.Conn) { _, _ = io.WriteString(conn, text) }
}

func noOther(t *testing.T) processStarter {
	return func(context.Context, []byte, uint32) (process, error) {
		t.Error("the request got a helper of its own")
		return process{}, errors.New("no such process")
	}
}

func ask(t *testing.T, a *sharedAdapter, scope string) (int, string, error) {
	t.Helper()
	status, body, err := a.start(t.Context(), "synthetic-key", scope, testBody(), noOther(t))
	if err != nil {
		return status, "", err
	}
	answer, err := io.ReadAll(body)
	_ = body.Close()
	return status, string(answer), err
}

func slotsFree(t *testing.T) {
	t.Helper()
	if len(sharedSlots) != sharedRequests || len(slots) != concurrency {
		t.Errorf("%d shared slots and %d others are free, want all", len(sharedSlots), len(slots))
	}
}

// TestRequestsShareOneHelper: many requests at once start one helper, and each
// brings the cache root of its own workspace.
func TestRequestsShareOneHelper(t *testing.T) {
	h := &helpers{answer: says(sharedStream + "\x04")}
	a := &sharedAdapter{launch: h.launch}
	var all sync.WaitGroup
	for i := range 40 {
		all.Go(func() {
			status, answer, err := ask(t, a, []string{"workspace-a", "workspace-b"}[i%2])
			if status != 200 || err != nil || answer != "data: {}\n\ndata: [DONE]\n\n" {
				t.Errorf("answer = %d, %q, %v", status, answer, err)
			}
		})
	}
	all.Wait()
	if started, stopped := h.counts(); started != 1 || stopped != 0 || a.current.requests != 0 {
		t.Fatalf("%d helpers started, %d stopped, %d requests open", started, stopped, a.current.requests)
	}
	slotsFree(t)
	roots := map[string]int{}
	for _, request := range h.requests {
		var input struct {
			Key  string `json:"api_key"`
			Root string `json:"cache_root"`
		}
		if json.Unmarshal(request, &input) != nil || input.Key != "synthetic-key" {
			t.Fatal("a request did not bring its credential")
		}
		roots[input.Root]++
	}
	if len(roots) != 2 || roots[rootOf(t, "workspace-a")] != 20 || roots[rootOf(t, "workspace-b")] != 20 {
		t.Fatalf("%d cache roots, want each workspace's own for its 20 requests", len(roots))
	}
}

// TestSharedAnswerMustBeComplete: an answer that was cut off anywhere, as by a
// helper that crashed, never becomes a finished stream.
func TestSharedAnswerMustBeComplete(t *testing.T) {
	for _, tc := range []struct {
		name, says string
		status     int
		want       error // of the start
		complete   bool
	}{
		{"complete", sharedStream + "\x04", 200, nil, true},
		{"no end", sharedStream, 200, nil, false},
		{"cut off in the stream", "{\"status\":200}\ndata: {}\n\n", 200, nil, false},
		{"end before the stream's", "{\"status\":200}\ndata: {}\n\n\x04", 200, nil, false},
		{"more after the end", sharedStream + "\x04data", 0, ErrInvalidAdapterStatus, false},
		{"an error status", "{\"status\":403,\"code\":\"usage_limit_reached\"}\n\x04", 403, nil, true},
		{"an error status without an end", "{\"status\":403}\n", 0, errors.New("any"), false},
		{"a reason", "{\"error\":\"encrypted_request_failed\"}\n", 0, ErrRequestFailed, false},
		{"nothing", "", 0, ErrInvalidAdapterStatus, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &helpers{answer: says(tc.says)}
			status, answer, err := ask(t, &sharedAdapter{launch: h.launch}, "scope")
			if status != tc.status || (err == nil) != tc.complete || strings.Contains(answer, "[DONE]") != (tc.complete && status == 200) {
				t.Fatalf("answer = %d, %q, %v", status, answer, err)
			}
			if tc.status == 0 && StartFailure(tc.want) != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			slotsFree(t)
		})
	}
	source, err := os.ReadFile("../../maple-transport/src/bin/maple-transport.rs")
	if err != nil || !strings.Contains(string(source), "const END: u8 = 0x04;") {
		t.Fatalf("maple-transport ends its answers with something else: %v", err)
	}
}

// TestClosingEndsTheSharedRequest: the helper sees that nobody reads the answer
// any more, and other requests go on.
func TestClosingEndsTheSharedRequest(t *testing.T) {
	gone := make(chan struct{})
	h := &helpers{answer: func(_ []byte, conn net.Conn) {
		_, _ = io.WriteString(conn, "{\"status\":200}\n")
		_, _ = conn.Read(make([]byte, 1))
		close(gone)
	}}
	a := &sharedAdapter{launch: h.launch}
	_, body, err := a.start(t.Context(), "synthetic-key", "scope", testBody(), noOther(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = body.Close()
	_ = body.Close()
	<-gone
	if started, stopped := h.counts(); started != 1 || stopped != 0 || a.current.requests != 0 {
		t.Fatalf("%d helpers started, %d stopped, %d requests open", started, stopped, a.current.requests)
	}
	slotsFree(t)
}

// TestEndedSharedHelperIsReplaced: a minute after it started at the earliest, as
// a new helper does not know which sessions the last one opened. Until then a
// request has its own.
func TestEndedSharedHelperIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &helpers{answer: says(sharedStream + "\x04")}
		a := &sharedAdapter{launch: h.launch}
		for want := 1; want <= 3; want++ {
			if _, _, err := ask(t, a, "scope"); err != nil {
				t.Fatal(err)
			}
			if started, _ := h.counts(); started != want {
				t.Fatalf("%d helpers started, want %d", started, want)
			}
			h.end()
			time.Sleep(sharedRetryAfter - time.Second)
			if helper, err := a.take(t.Context()); helper != nil || err != nil {
				t.Fatalf("take = %v, %v within a minute of the last start, want none", helper, err)
			}
			time.Sleep(time.Second)
		}
	})
}

// TestWithoutASharedHelperEachRequestHasItsOwn: and it is not tried again with
// every request.
func TestWithoutASharedHelperEachRequestHasItsOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &helpers{broken: true, answer: says(sharedStream + "\x04")}
		a, own := &sharedAdapter{launch: h.launch}, 0
		ask := func() {
			t.Helper()
			status, body, err := a.start(t.Context(), "synthetic-key", "scope", testBody(), func(context.Context, []byte, uint32) (process, error) {
				own++
				return process{stdout: io.NopCloser(strings.NewReader(sharedStream)), wait: func() error { return nil }}, nil
			})
			if status != 200 || err != nil {
				t.Fatalf("start = %d, %v", status, err)
			}
			_, _ = io.Copy(io.Discard, body)
			_ = body.Close()
		}
		ask()
		time.Sleep(sharedRetryAfter - time.Second)
		ask()
		if started, _ := h.counts(); started != 1 || own != 2 {
			t.Fatalf("tried %d times, %d requests had their own", started, own)
		}
		// One that has no turn to open a session opens none.
		ctx := WithOwnSessionTurn(t.Context(), func() error { return ErrCapacityExhausted })
		if _, _, err := a.start(ctx, "synthetic-key", "scope", testBody(), noOther(t)); !errors.Is(err, ErrCapacityExhausted) {
			t.Fatalf("err = %v, want that of the turn", err)
		}
		h.broken = false
		time.Sleep(time.Second)
		ask()
		if started, _ := h.counts(); started != 2 || own != 2 {
			t.Fatalf("tried %d times, %d requests had their own", started, own)
		}
		// With a shared helper nobody needs that turn.
		if status, body, err := a.start(ctx, "synthetic-key", "scope", testBody(), noOther(t)); status != 200 || err != nil {
			t.Fatalf("start = %d, %v", status, err)
		} else {
			_ = body.Close()
		}
		h.end()
	})
}

// TestSharedHelperThatDoesNotKnowUsIsNotUsed: it runs, and answers nobody.
func TestSharedHelperThatDoesNotKnowUsIsNotUsed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stopped := false
		a := &sharedAdapter{launch: func() (*sharedHelper, error) {
			return &sharedHelper{
				dial: func(context.Context) (net.Conn, error) {
					ours, theirs := net.Pipe()
					go func() { _, _ = io.Copy(io.Discard, theirs) }()
					return ours, nil
				},
				stop: func() { stopped = true },
			}, nil
		}}
		began := time.Now()
		// A request that ends does not wait for the start.
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if helper, err := a.take(ctx); helper != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != time.Second {
			t.Fatalf("take = %v, %v after %s, want the end of the request", helper, err, time.Since(began))
		}
		if helper, err := a.take(t.Context()); helper != nil || err != nil || !stopped || time.Since(began) != sharedCheckTime {
			t.Fatalf("a mute helper was taken, or not stopped (%v), after %s", stopped, time.Since(began))
		}
	})
}

// TestSharedHelperThatTakesNoRequestIsReplaced: it answered once, and then reads
// nothing any more.
func TestSharedHelperThatTakesNoRequestIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, wedged := &helpers{answer: says(sharedStream + "\x04")}, atomic.Bool{}
		a := &sharedAdapter{launch: func() (*sharedHelper, error) {
			helper, err := h.launch()
			dial := helper.dial
			helper.dial = func(ctx context.Context) (net.Conn, error) {
				if wedged.Load() {
					ours, _ := net.Pipe()
					return ours, nil
				}
				return dial(ctx)
			}
			return helper, err
		}}
		if _, _, err := ask(t, a, "scope"); err != nil {
			t.Fatal(err)
		}
		wedged.Store(true)
		began := time.Now()
		if _, _, err := ask(t, a, "scope"); !errors.Is(err, ErrAdapterUnavailable) || time.Since(began) != sharedInputTime {
			t.Fatalf("err = %v after %s", err, time.Since(began))
		}
		wedged.Store(false)
		time.Sleep(sharedRetryAfter)
		if _, _, err := ask(t, a, "scope"); err != nil {
			t.Fatal(err)
		}
		if started, stopped := h.counts(); started != 2 || stopped != 1 {
			t.Fatalf("%d helpers started, %d stopped, want 2 and 1", started, stopped)
		}
		// Requests whose own time ends first, one after the other.
		wedged.Store(true)
		for i := range 3 {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			_, _, err := a.start(ctx, "synthetic-key", "scope", testBody(), noOther(t))
			cancel()
			if _, stopped := h.counts(); err == nil || (stopped == 2) != (i == 2) {
				t.Fatalf("request %d: err %v, %d helpers stopped", i, err, stopped)
			}
		}
		wedged.Store(false)
		time.Sleep(sharedRetryAfter)
		if _, _, err := ask(t, a, "scope"); err != nil {
			t.Fatal(err)
		}
		h.end()
	})
}

// TestSharedRequestTime: each request has its own time with the helper that it
// shares, and one that ends does not end the others.
func TestSharedRequestTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &helpers{answer: func(_ []byte, conn net.Conn) {
			_, err := io.WriteString(conn, "{\"status\":200}\n")
			for minute := 0; err == nil && minute < 45; minute++ {
				time.Sleep(time.Minute)
				_, err = io.WriteString(conn, "data: {}\n\n")
			}
			_, _ = io.WriteString(conn, "data: [DONE]\n\n\x04")
		}}
		a := &sharedAdapter{launch: h.launch}
		began := time.Now()
		var all sync.WaitGroup
		for _, tc := range []struct {
			name  string
			long  bool
			spent time.Duration // before Maple was asked
			took  time.Duration
			whole bool
		}{
			{"usual", false, 0, 10 * time.Minute, false},
			{"long answer", true, 0, 45 * time.Minute, true},
			{"long answer that began late", true, 26 * time.Minute, 34 * time.Minute, false},
		} {
			all.Go(func() {
				ctx := streamhttp.WithAnswerLimit(t.Context(), began.Add(-tc.spent), tc.long)
				_, body, err := a.start(ctx, "synthetic-key", "scope", testBody(), noOther(t))
				if err != nil {
					t.Errorf("%s: %v", tc.name, err)
					return
				}
				answer, err := io.ReadAll(body)
				_ = body.Close()
				if took := time.Since(began); took != tc.took || (err == nil) != tc.whole || strings.Contains(string(answer), "[DONE]") != tc.whole {
					t.Errorf("%s took %s, want %s: %v", tc.name, took, tc.took, err)
				}
			})
		}
		all.Wait()
		if started, stopped := h.counts(); started != 1 || stopped != 0 {
			t.Errorf("%d helpers started, %d stopped", started, stopped)
		}
		slotsFree(t)
	})
}

// TestStuckSharedHelperIsRetired: when Maple answers nobody, the next request
// gets a new helper. The old one ends with its last request.
func TestStuckSharedHelperIsRetired(t *testing.T) {
	for _, tc := range []struct {
		name     string
		answered time.Duration // after the request began; negative is before
		lasted   time.Duration
		err      error
		gone     bool // the request ended by itself
		retired  bool
	}{
		{"no answer to anyone", -time.Second, sharedSilentTime, ErrResponseStartTimeout, false, true},
		{"no answer until its time was over", -time.Second, sharedSilentTime, ErrInvalidAdapterStatus, true, true},
		{"none before its client left", -time.Second, sharedSilentTime - 1, ErrInvalidAdapterStatus, true, false},
		{"an answer to another one", time.Second, sharedSilentTime, ErrResponseStartTimeout, false, false},
		{"an answer to another one, and then none", time.Second, sharedSilentTime + time.Second, ErrResponseStartTimeout, false, true},
		{"not taken", time.Second, sharedInputTime, ErrAdapterUnavailable, false, true},
		{"not taken before it ended", time.Second, sharedSilentTime, ErrAdapterUnavailable, true, false},
		// The front would refuse a new helper too, which would not know that this
		// one was refused just before.
		{"front refused", -time.Second, time.Minute, ErrAttestationRejected, false, false},
		{"another failure", -time.Second, time.Minute, ErrRequestFailed, false, false},
		{"an answer", -time.Second, time.Minute, nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := &helpers{answer: says(sharedStream + "\x04")}
				a := &sharedAdapter{launch: h.launch}
				take := func() *sharedHelper {
					helper, err := a.take(t.Context())
					if err != nil {
						t.Fatal(err)
					}
					return helper
				}
				first, second := take(), take()
				if first == nil || first != second {
					t.Fatal("control: two requests do not share a helper")
				}
				began := time.Now().Add(-tc.lasted)
				first.answered = began.Add(tc.answered)
				a.note(first, began, tc.err, tc.gone)
				a.release(first)
				if _, stopped := h.counts(); stopped != 0 {
					t.Fatal("stopped while a request uses it")
				}
				time.Sleep(sharedRetryAfter)
				third := take()
				if (third != first) != tc.retired {
					t.Fatalf("a new helper: %v, want %v", third != first, tc.retired)
				}
				a.release(third)
				a.release(second)
				want := map[bool]int{true: 1}[tc.retired]
				if _, stopped := h.counts(); stopped != want {
					t.Fatalf("%d helpers stopped, want %d", stopped, want)
				}
			})
		})
	}
}

// TestOnlyCheckedRequestsHaveTheirOwnSession: a check is asked about one
// request's own connection, so that request cannot share.
func TestOnlyCheckedRequestsHaveTheirOwnSession(t *testing.T) {
	previous := shared
	t.Cleanup(func() { shared = previous })
	for _, checked := range []bool{true, false} {
		h := &helpers{answer: says(sharedStream + "\x04")}
		shared = &sharedAdapter{launch: h.launch}
		ctx := t.Context()
		if checked {
			// A refusal, so that no helper starts if this machine has one.
			ctx = sendcheck.With(ctx, func() error { return errors.New("refused") })
		}
		_, body, err := Start(ctx, "synthetic-key", "scope", testBody())
		if body != nil {
			_ = body.Close()
		}
		if started, _ := h.counts(); (started == 0) != checked || OpensOwnSession(ctx) != checked || (err != nil) != checked {
			t.Fatalf("checked %v: %d shared helpers started, err %v", checked, started, err)
		}
	}
}

func TestSharedCapacityIsBounded(t *testing.T) {
	h := &helpers{answer: says(sharedStream + "\x04")}
	a := &sharedAdapter{launch: h.launch}
	for range sharedRequests {
		<-sharedSlots
	}
	_, _, err := ask(t, a, "scope")
	for range sharedRequests {
		sharedSlots <- sharedUID
	}
	if !errors.Is(err, ErrCapacityExhausted) || a.current.requests != 0 {
		t.Fatalf("err = %v with %d requests open", err, a.current.requests)
	}
}

// TestTunnelEndsWhenItIsQuiet: a connection that is used goes on for as long as
// it is, in either direction.
func TestTunnelEndsWhenItIsQuiet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		helper, conn := net.Pipe()
		upstream, front := net.Pipe()
		ended := make(chan struct{})
		go func() { splice(conn, conn, upstream, upstream); close(ended) }()
		piece := make([]byte, 4)
		for i := range 12 {
			time.Sleep(tunnelIdle - time.Second)
			from, to := helper, front
			if i%2 == 1 {
				from, to = front, helper
			}
			go func() { _, _ = from.Write([]byte("ping")) }()
			if _, err := io.ReadFull(to, piece); err != nil {
				t.Fatalf("after %d pieces: %v", i, err)
			}
		}
		quiet := time.Now()
		<-ended
		if time.Since(quiet) != tunnelIdle {
			t.Fatalf("ended after %s, want %s", time.Since(quiet), tunnelIdle)
		}
	})
}

// TestTunnelEndsWithEitherSide: also while a piece cannot get out on the other.
func TestTunnelEndsWithEitherSide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for closes, want := range map[string]time.Duration{
			"helper": 0,
			// A front that closes shows only once a copy reads or writes there, and so
			// does a helper.
			"front":                        tunnelStuck,
			"front, with both stuck":       0,
			"helper, with its piece stuck": tunnelStuck,
		} {
			helper, conn := net.Pipe()
			upstream, front := net.Pipe()
			ended := make(chan struct{})
			go func() { splice(conn, conn, upstream, upstream); close(ended) }()
			if strings.HasPrefix(closes, "helper") {
				_, _ = helper.Write([]byte("nobody reads this"))
				synctest.Wait()
				if closes == "helper" {
					go func() { _, _ = front.Write([]byte("an answer")) }()
					synctest.Wait()
				}
				_ = helper.Close()
			} else {
				_, _ = front.Write([]byte("nobody reads this"))
				if closes != "front" {
					_, _ = helper.Write([]byte("nor this"))
				}
				synctest.Wait()
				_ = front.Close()
			}
			began := time.Now()
			<-ended
			if waited := time.Since(began); waited != want {
				t.Fatalf("%s closed, and the tunnel went on for %s, want %s", closes, waited, want)
			}
			_, _, _ = helper.Close(), front.Close(), upstream.Close()
		}
	})
}

// TestSharedPace: items that share the session have more turns than those that
// open one.
func TestSharedPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, turns := NewSharedPace(), 0
		for p.Try(t.Context()) == nil {
			turns++
		}
		if turns != sharedItemsInWindow {
			t.Fatalf("%d turns at once, want %d", turns, sharedItemsInWindow)
		}
	})
}

// A start that panics is one that failed: nobody waits for it, the request has its own
// helper, and the next start is not before its time.
func TestASharedStartThatPanicsIsAStartThatFailed(t *testing.T) {
	for _, at := range []string{"launch", "check"} {
		t.Run(at, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				launched, stopped := 0, 0
				a := &sharedAdapter{launch: func() (*sharedHelper, error) {
					launched++
					if at == "launch" {
						panic("private-content")
					}
					return &sharedHelper{
						dial: func(context.Context) (net.Conn, error) { panic("private-content") },
						stop: func() { stopped++ },
					}, nil
				}}
				for range 2 {
					if helper, err := a.take(t.Context()); helper != nil || err != nil {
						t.Fatalf("take = %v, %v, want none", helper, err)
					}
				}
				if launched != 1 || at == "check" && stopped != 1 || a.starting != nil {
					t.Fatalf("launched %d times, stopped %d, still starting=%v", launched, stopped, a.starting)
				}
			})
		})
	}
}
