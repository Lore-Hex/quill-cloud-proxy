package streamhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type finalEOFBody struct{ *strings.Reader }

func (b finalEOFBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if b.Len() == 0 {
		err = io.EOF
	}
	return n, err
}

func (b finalEOFBody) Close() error { return nil }

func TestProgressBodyPreservesEOF(t *testing.T) {
	for _, payload := range []string{"final checksum", ""} {
		t.Run(map[bool]string{true: "bytes with EOF", false: "empty EOF"}[payload != ""], func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: finalEOFBody{strings.NewReader(payload)}}, nil
			})}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://provider.invalid/chat", nil)
			resp, err := Do(client, req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			p := make([]byte, 64)
			if n, err := resp.Body.Read(p); n != len(payload) || err != io.EOF || string(p[:n]) != payload {
				t.Fatalf("final read = (%q, %v), want (%q, EOF)", p[:n], err, payload)
			}
			for i := 0; i < 2; i++ {
				if n, err := resp.Body.Read(p); n != 0 || err != io.EOF {
					t.Errorf("read after EOF = (%d, %v), want (0, EOF)", n, err)
				}
			}
			body := resp.Body.(*progressBody)
			if cause := context.Cause(body.ctx); cause != nil {
				t.Errorf("clean EOF canceled upstream context: %v", cause)
			}
			body.watch.mu.Lock()
			stopped := body.watch.stopped
			body.watch.mu.Unlock()
			if !stopped {
				t.Error("EOF left idle timer running")
			}
			_ = resp.Body.Close()
			if n, err := resp.Body.Read(p); n != 0 || err != io.EOF {
				t.Errorf("read after EOF and close = (%d, %v), want (0, EOF)", n, err)
			}
		})
	}
}

type tickingBody struct {
	ctx       context.Context
	ticker    *time.Ticker
	remaining int
}

func (b *tickingBody) Read(p []byte) (int, error) {
	if b.remaining == 0 {
		return 0, io.EOF
	}
	select {
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	case <-b.ticker.C:
		if b.remaining > 0 {
			b.remaining--
		}
		p[0] = 'x'
		return 1, nil
	}
}
func (b *tickingBody) Close() error { b.ticker.Stop(); return nil }

func TestFusionProgressTimeout(t *testing.T) {
	// Scale the old ten-minute total to 40ms. Progress lasts six times longer.
	const oldTotal = 40 * time.Millisecond
	for _, tt := range []struct {
		name                string
		fusion              bool
		headersStall        bool
		period, idle, total time.Duration
		count               int
		wantError           bool
	}{
		{"progress survives old total", true, false, 20 * time.Millisecond, 150 * time.Millisecond, 2 * time.Second, 12, false},
		{"direct retains old total", false, false, 20 * time.Millisecond, 150 * time.Millisecond, 2 * time.Second, 12, true},
		{"body stalls", true, false, time.Hour, 60 * time.Millisecond, time.Second, -1, true},
		{"headers stall", true, true, time.Hour, 60 * time.Millisecond, time.Second, -1, true},
		{"total bounds continuous progress", true, false, 10 * time.Millisecond, 150 * time.Millisecond, 100 * time.Millisecond, -1, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.fusion {
				ctx = context.WithValue(ctx, fusionTimeoutKey{}, timeouts{tt.idle, tt.total})
			}
			client := &http.Client{Timeout: oldTotal, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if tt.headersStall {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &tickingBody{r.Context(), time.NewTicker(tt.period), tt.count}}, nil
			})}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://provider.test/chat", nil)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			resp, err := Do(client, req)
			var got []byte
			if err == nil {
				defer resp.Body.Close()
				got, err = io.ReadAll(resp.Body)
			}
			if tt.wantError {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("error = %v, want deadline exceeded", err)
				}
			} else {
				if err != nil || len(got) != tt.count {
					t.Fatalf("got %q, error %v", got, err)
				}
				if time.Since(start) <= oldTotal {
					t.Fatal("did not exceed old total")
				}
			}
			if tt.fusion && strings.Contains(tt.name, "stall") && !strings.Contains(err.Error(), "idle timeout") {
				t.Fatalf("wrong deadline: %v", err)
			}
			if client.Timeout != oldTotal {
				t.Fatal("mutated shared client")
			}
		})
	}
}

func TestFusionTimeoutCancellationAndClose(t *testing.T) {
	for _, cancelParent := range []bool{false, true} {
		t.Run(map[bool]string{false: "close", true: "parent cancellation"}[cancelParent], inBubble(func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithCancel(WithFusionTimeout(context.Background()))
			defer cancel()
			var upstream context.Context
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				upstream = r.Context()
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &tickingBody{r.Context(), time.NewTicker(time.Hour), -1}}, nil
			})}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://provider.test/chat", nil)
			resp, err := Do(client, req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if cancelParent {
				cancel()
				if _, err := io.ReadAll(resp.Body); !errors.Is(err, context.Canceled) {
					t.Fatalf("error = %v", err)
				}
			} else {
				_ = resp.Body.Close()
			}
			<-upstream.Done()
			if waited := time.Since(start); waited != 0 {
				t.Fatalf("upstream context released only after %s", waited)
			}
			body := resp.Body.(*progressBody)
			body.watch.mu.Lock()
			stopped := body.watch.stopped
			body.watch.mu.Unlock()
			if !stopped {
				t.Fatal("idle timer not stopped")
			}
		}))
	}
}

func inBubble(test func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) { synctest.Test(t, test) }
}

// A zero-timeout client models NEAR's pinned connection. No sockets are used.
func TestDirectStreamIdleDeadline(t *testing.T) {
	t.Setenv("QUILL_STREAM_IDLE_TIMEOUT_MS", "100")
	for _, progress := range []bool{false, true} {
		t.Run(map[bool]string{false: "silent_200", true: "stalls_after_progress"}[progress], inBubble(func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			start := time.Now()
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				pr, pw := io.Pipe()
				go func() {
					stop := context.AfterFunc(r.Context(), func() { _ = pw.CloseWithError(r.Context().Err()) })
					defer stop()
					defer pw.Close()
					if progress {
						for i := 0; i < 12; i++ {
							if _, err := pw.Write([]byte(": thinking\n\n")); err != nil {
								return
							}
							time.Sleep(20 * time.Millisecond)
						}
					}
					<-r.Context().Done()
				}()
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: pr}, nil
			})}
			req, _ := http.NewRequestWithContext(ctx, "POST", "https://provider.invalid/chat", nil)
			resp, err := Do(client, req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "idle timeout") {
				t.Fatalf("silent accepted stream not bounded by idle deadline: %v", err)
			}
			if progress && len(got) != 12*len(": thinking\n\n") {
				t.Fatalf("raw keepalives failed to reset idle deadline: %q", got)
			}
			want := 100 * time.Millisecond
			if progress {
				want += 11 * 20 * time.Millisecond
			}
			if took := time.Since(start); took != want {
				t.Fatalf("the stream ended after %s, want %s", took, want)
			}
		}))
	}
}

// The end of a long answer is counted from the request, not from the call.
func TestAnswerLimit(t *testing.T) {
	const usual = 10 * time.Minute
	limited := func(began time.Duration, long bool) func(context.Context) context.Context {
		return func(ctx context.Context) context.Context {
			return WithAnswerLimit(ctx, time.Now().Add(-began), long)
		}
	}
	bound := func(began time.Duration) func(context.Context) context.Context {
		return func(ctx context.Context) context.Context {
			ctx, cancel := BoundAnswer(limited(began, true)(ctx))
			t.Cleanup(cancel)
			return ctx
		}
	}
	for _, tt := range []struct {
		name  string
		with  func(context.Context) context.Context
		usual time.Duration
		ends  time.Duration // zero: it goes on
	}{
		{"not asked for", func(ctx context.Context) context.Context { return ctx }, usual, usual},
		{"client has no limit", func(ctx context.Context) context.Context { return ctx }, 0, 0},
		{"long, at the start", limited(0, true), usual, time.Hour},
		{"long, twenty minutes in", limited(20*time.Minute, true), usual, 40 * time.Minute},
		{"long, near the end", limited(55*time.Minute, true), usual, 5 * time.Minute},
		{"long, client allows more", limited(0, true), 2 * time.Hour, time.Hour},
		{"long, client has no limit", limited(0, true), 0, time.Hour},
		{"not long, at the start", limited(0, false), usual, usual},
		{"not long, near the end", limited(55*time.Minute, false), usual, 5 * time.Minute},
		{"not long, client allows more", limited(0, false), 2 * time.Hour, time.Hour},
		{"not long, client has no limit", limited(0, false), 0, time.Hour},
		{"as a deadline", bound(20 * time.Minute), usual, 40 * time.Minute},
		{"fusion has its own", func(ctx context.Context) context.Context { return limited(0, true)(WithFusionTimeout(ctx)) }, usual, 30 * time.Minute},
	} {
		t.Run(tt.name, inBubble(func(t *testing.T) {
			ctx, cancel := context.WithTimeout(tt.with(context.Background()), 24*time.Hour)
			defer cancel()
			client := &http.Client{Timeout: tt.usual, Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: &tickingBody{r.Context(), time.NewTicker(time.Second), 3 * 60 * 60}}, nil
			})}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://provider.test/chat", nil)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			resp, err := Do(client, req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			_, err = io.Copy(io.Discard, resp.Body)
			if tt.ends == 0 {
				if err != nil || time.Since(start) != 3*time.Hour {
					t.Fatalf("ended after %s: %v", time.Since(start), err)
				}
				return
			}
			if took := time.Since(start); took != tt.ends || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("ended after %s, want %s: %v", took, tt.ends, err)
			}
		}))
	}
}

// A call that starts after the end gets no time, and not all the time there is.
func TestAnswerLimitIsOver(t *testing.T) {
	inBubble(func(t *testing.T) {
		for _, long := range []bool{true, false} {
			ctx := WithAnswerLimit(context.Background(), time.Now().Add(-LongAnswer), long)
			if left := Total(ctx, 0); left != 1 {
				t.Errorf("long=%t: %s left, want almost none", long, left)
			}
			bound, cancel := BoundAnswer(ctx)
			defer cancel()
			if bound.Err() == nil {
				t.Errorf("long=%t: the provider may still be asked", long)
			}
		}
	})(t)
}
