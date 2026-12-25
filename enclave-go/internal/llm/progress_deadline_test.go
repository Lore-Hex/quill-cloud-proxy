package llm

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLongStreamingClientIsProviderScoped(t *testing.T) {
	ordinary := newOpenAICompatible("deepinfra", "test")
	long := newOpenAICompatible("hixtube", "test")
	if ordinary.httpc.Timeout != defaultStreamingHTTPTimeout || long.httpc.Timeout != time.Hour {
		t.Fatal("incorrect scoped total deadline")
	}
	transport, ok := long.httpc.Transport.(*progressDeadlineTransport)
	if !ok || transport.base == nil || transport.timeout != 30*time.Second {
		t.Fatal("long requests must retain a cloud transport and progress deadline")
	}
	if _, ok := ordinary.httpc.Transport.(*progressDeadlineTransport); ok {
		t.Fatal("unrelated provider transport changed")
	}
}

type stallingTransport func(*http.Request) (*http.Response, error)

func (f stallingTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// stallingBody gives its first bytes and then nothing more until its request
// ends.
type stallingBody struct {
	ctx   context.Context
	first []byte
}

func (b *stallingBody) Read(p []byte) (int, error) {
	if len(b.first) != 0 {
		n := copy(p, b.first)
		b.first = b.first[n:]
		return n, nil
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *stallingBody) Close() error { return nil }

func TestProgressDeadlineStopsStalls(t *testing.T) {
	for _, stage := range []string{"headers", "first-byte", "later-byte"} {
		t.Run(stage, onTestClock(func(t *testing.T) {
			stalls := stallingTransport(func(r *http.Request) (*http.Response, error) {
				if stage == "headers" {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
				body := &stallingBody{ctx: r.Context()}
				if stage == "later-byte" {
					body.first = []byte("x")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body, Request: r}, nil
			})
			client := &http.Client{Timeout: 3 * time.Second, Transport: &progressDeadlineTransport{base: stalls, timeout: 100 * time.Millisecond}}
			start := time.Now()
			response, err := client.Get("https://provider.test")
			if err == nil {
				_, err = io.ReadAll(response.Body)
				_ = response.Body.Close()
			}
			if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took != 100*time.Millisecond {
				t.Fatalf("the stall ended after %s with %v, want the deadline of 100ms", took, err)
			}
		}))
	}
}

func TestProgressDeadlineAllowsProgressAndCallerCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 10 {
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
		}
	}))
	defer server.Close()
	for _, cancelEarly := range []bool{false, true} {
		client := server.Client()
		client.Timeout = 3 * time.Second
		client.Transport = &progressDeadlineTransport{base: client.Transport, timeout: 200 * time.Millisecond}
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		response, err := client.Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if cancelEarly {
			cancel()
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		cancel()
		if cancelEarly && !errors.Is(err, context.Canceled) {
			t.Fatal("caller cancellation was ignored")
		}
		if !cancelEarly && (err != nil || string(body) != "xxxxxxxxxx") {
			t.Fatalf("active stream cut short: %d bytes, %v", len(body), err)
		}
	}
}

func TestProgressDeadlineRestartsAfterHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(160 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(160 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	client := server.Client()
	client.Transport = &progressDeadlineTransport{base: client.Transport, timeout: 250 * time.Millisecond}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "ok" {
		t.Fatalf("headers did not reset progress deadline: %q, %v", body, err)
	}
}

func TestProgressDeadlinePreservesTLSVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("untrusted TLS must fail before the handler")
	}))
	defer server.Close()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: &progressDeadlineTransport{base: transport, timeout: time.Second}}
	_, err := client.Get(server.URL)
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("expected original TLS verification failure: %v", err)
	}
}

func TestProgressCannotExtendTotalDeadline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for {
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 200 * time.Millisecond
	client.Transport = &progressDeadlineTransport{base: client.Transport, timeout: time.Second}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, err = io.ReadAll(response.Body)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("total deadline lost: %v", err)
	}
}
