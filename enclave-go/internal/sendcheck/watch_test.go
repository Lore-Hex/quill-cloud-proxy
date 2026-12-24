package sendcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
)

// A Watch notes a refusal wherever it is made: before a request is handed to
// its transport, at the connection the request got, and at a route through a
// separate process. The caller's own refusal callback is told as it was, once
// for each refusal, and an allowed send is not noted.
func TestWatchNotesEveryRefusal(t *testing.T) {
	stopped := errors.New("permission ended")
	var received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	for _, tc := range []struct {
		name string
		// refuseAt is the question, counted from 1, from which the check refuses.
		refuseAt int32
		helper   bool
		want     error
		sent     int32
	}{
		{name: "allowed throughout", refuseAt: 100, sent: 1},
		{name: "refused before the request", refuseAt: 1, want: stopped},
		{name: "refused at the connection", refuseAt: 2, want: stopped},
		{name: "a separate process", refuseAt: 100, helper: true, want: ErrHelperUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			received.Store(0)
			var asked atomic.Int32
			var told []error
			ctx := OnRefusal(With(t.Context(), func() error {
				if asked.Add(1) >= tc.refuseAt {
					return stopped
				}
				return nil
			}), func(err error) { told = append(told, err) })
			ctx, watch := WithWatch(ctx)
			var err error
			if tc.helper {
				err = RefuseHelper(ctx)
			} else {
				req, buildErr := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, strings.NewReader("{}"))
				if buildErr != nil {
					t.Fatal(buildErr)
				}
				resp, sendErr := (&http.Client{Transport: NewTransport(&http.Transport{})}).Do(req)
				if err = sendErr; err == nil {
					_ = resp.Body.Close()
				}
			}
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("the send ended with %v, want %v", err, tc.want)
			}
			if watch.Refused() != (tc.want != nil) || watch.HeldBack() != watch.Refused() {
				t.Fatalf("Refused() = %v, HeldBack() = %v, want %v for both", watch.Refused(), watch.HeldBack(), tc.want != nil)
			}
			if received.Load() != tc.sent {
				t.Fatalf("the server received %d requests, want %d", received.Load(), tc.sent)
			}
			if tc.helper && (len(told) != 1 || !errors.Is(told[0], ErrHelperUnavailable)) {
				t.Fatalf("the caller was told %v, want the refusal once", told)
			}
		})
	}
}

// A permission that comes after the end of the context is too late: the send
// was held back, though it was not refused. A question that is asked after that
// end does not say what the time went to, since that may have been a request
// before it. So a refusal then holds the send back, but it is not what the time
// ended with when the call ends with that request.
func TestWatchNotesALatePermission(t *testing.T) {
	refused := errors.New("refused")
	for _, tc := range []struct {
		name            string
		before, during  bool  // when the context ends
		answer          error // what the check says
		heldBack, later bool  // what the Watch says, without and with an earlier outcome
	}{
		{name: "in time"},
		{name: "the context ends while the check is asked", during: true, heldBack: true, later: true},
		{name: "the context had ended before", before: true},
		{name: "refused in time", answer: refused, heldBack: true, later: true},
		{name: "refused, and the context ends while the check is asked", during: true, answer: refused, heldBack: true, later: true},
		{name: "refused, and the context had ended before", before: true, answer: refused, heldBack: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, end := context.WithCancel(t.Context())
			defer end()
			ctx, watch := WithWatch(With(ctx, func() error {
				if tc.during {
					end()
				}
				return tc.answer
			}))
			if tc.before {
				end()
			}
			if err := Check(ctx); err != tc.answer || watch.Refused() != (tc.answer != nil) || watch.HeldBack() != tc.heldBack || watch.HeldBackLater() {
				t.Fatalf("Check() = %v, Refused() = %v, HeldBack() = %v, HeldBackLater() = %v, want held back %v", err, watch.Refused(), watch.HeldBack(), watch.HeldBackLater(), tc.heldBack)
			}
			if NoteOutcome(ctx); watch.HeldBack() || watch.HeldBackLater() != tc.later {
				t.Fatalf("with an earlier outcome: HeldBack() = %v, HeldBackLater() = %v, want false and %v", watch.HeldBack(), watch.HeldBackLater(), tc.later)
			}
		})
	}
}

// A client can leave at the end of its context while the check is still asked
// for it on another goroutine. The send was held back then as well, also when
// the client returns how an earlier request ended. A question that is asked
// after that end says nothing, here too.
func TestWatchCountsAnOpenQuestion(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("asked after the end %v", late), func(t *testing.T) {
			ctx, end := context.WithCancel(t.Context())
			defer end()
			asking, answerNow, answered := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			ctx, watch := WithWatch(With(ctx, func() error {
				close(asking)
				<-answerNow
				return nil
			}))
			if late {
				end()
			}
			go func() { answered <- Check(ctx) }()
			<-asking
			end()
			if watch.HeldBack() == late || watch.Refused() {
				t.Errorf("while the check is asked: HeldBack() = %v, Refused() = %v, want %v and false", watch.HeldBack(), watch.Refused(), !late)
			}
			if NoteOutcome(ctx); watch.HeldBack() || watch.HeldBackLater() == late {
				t.Errorf("after an earlier outcome: HeldBack() = %v, HeldBackLater() = %v, want false and %v", watch.HeldBack(), watch.HeldBackLater(), !late)
			}
			close(answerNow)
			if err := <-answered; err != nil || watch.HeldBackLater() == late {
				t.Errorf("after its answer %v: HeldBackLater() = %v, want %v", err, watch.HeldBackLater(), !late)
			}
		})
	}
}

// A client that sends more than once in one call can return how an earlier
// request ended although a later one was refused. Every Watch that the client's
// context has takes the call for that request then. One further in, for a part
// of the call alone, is not told.
func TestWatchTakesAnEarlierOutcome(t *testing.T) {
	refused := errors.New("refused")
	call, outer := WithWatch(With(t.Context(), func() error { return refused }))
	client, inner := WithWatch(call)
	part, innermost := WithWatch(client)
	if err := Check(part); !errors.Is(err, refused) || !outer.HeldBack() || !inner.HeldBack() || !innermost.HeldBack() || outer.HeldBackLater() {
		t.Fatalf("control: Check() = %v, held back %v, %v, %v, later %v", err, outer.HeldBack(), inner.HeldBack(), innermost.HeldBack(), outer.HeldBackLater())
	}
	NoteOutcome(context.WithoutCancel(client))
	if outer.HeldBack() || inner.HeldBack() || !innermost.HeldBack() {
		t.Fatalf("held back %v, %v, %v; want only the part of the call", outer.HeldBack(), inner.HeldBack(), innermost.HeldBack())
	}
	if !outer.Refused() || !outer.HeldBackLater() || !inner.Refused() || !inner.HeldBackLater() || innermost.HeldBackLater() {
		t.Fatal("the refusal itself was forgotten")
	}
	NoteOutcome(t.Context()) // without a Watch there is nobody to tell
}

// A context without a check is returned as it is, so an adapter gets exactly
// the context it had; and a caller that took no Watch may still ask.
func TestWatchWithoutACheck(t *testing.T) {
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{})
	watched, watch := WithWatch(ctx)
	if watched != ctx {
		t.Fatal("a context without a check was changed")
	}
	if err := RefuseHelper(watched); err != nil || watch.HeldBack() || (*Watch)(nil).Refused() || (*Watch)(nil).HeldBack() || (*Watch)(nil).HeldBackLater() {
		t.Fatalf("RefuseHelper = %v, refused %v", err, watch.Refused())
	}
}
