package sendcheck

import (
	"errors"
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
			if watch.Refused() != (tc.want != nil) {
				t.Fatalf("Refused() = %v, want %v", watch.Refused(), tc.want != nil)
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

// A context without a check is returned as it is, so an adapter gets exactly
// the context it had; and a caller that took no Watch may still ask.
func TestWatchWithoutACheck(t *testing.T) {
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{})
	watched, watch := WithWatch(ctx)
	if watched != ctx {
		t.Fatal("a context without a check was changed")
	}
	if err := RefuseHelper(watched); err != nil || watch.Refused() || (*Watch)(nil).Refused() {
		t.Fatalf("RefuseHelper = %v, refused %v", err, watch.Refused())
	}
}
