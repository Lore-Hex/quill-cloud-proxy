package upstreamtrace

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"testing"
)

// get sends one GET on ctx and returns the response's protocol major version.
func get(t *testing.T, ctx context.Context, client *http.Client, url string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get: status %d", resp.StatusCode)
	}
	return resp.ProtoMajor
}

func TestWatchIsMarkedByARequestOnItsContextOnly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	ctx, watch := WithConnectionWatch(context.Background())
	if watch.Asked() {
		t.Fatal("a new watch reported a connection")
	}
	get(t, context.Background(), server.Client(), server.URL)
	if watch.Asked() {
		t.Fatal("a request on another context marked the watch")
	}
	get(t, ctx, server.Client(), server.URL)
	if !watch.Asked() {
		t.Fatal("a request on the watched context did not mark the watch")
	}
}

// HTTP/2 reuses one connection for many requests; each request still asks
// the pool for a connection and marks its own watch.
func TestWatchIsMarkedOnAReusedHTTP2Connection(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	client := server.Client()

	first, firstWatch := WithConnectionWatch(context.Background())
	if proto := get(t, first, client, server.URL); proto != 2 {
		t.Fatalf("control: first request used HTTP/%d, want HTTP/2", proto)
	}
	var reused bool
	second, secondWatch := WithConnectionWatch(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	}))
	if proto := get(t, second, client, server.URL); proto != 2 {
		t.Fatalf("control: second request used HTTP/%d, want HTTP/2", proto)
	}
	if !firstWatch.Asked() || !secondWatch.Asked() {
		t.Fatalf("watches = %t, %t; want both marked", firstWatch.Asked(), secondWatch.Asked())
	}
	if !reused {
		t.Fatal("control: the second request must have reused the first one's connection")
	}
}

// A trace already on the context, and one added below the watch, keep
// firing alongside it.
func TestWatchComposesWithOtherTraces(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	var outerGot, innerGot, outerGet bool
	outer := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GetConn: func(string) { outerGet = true },
		GotConn: func(httptrace.GotConnInfo) { outerGot = true },
	})
	ctx, watch := WithConnectionWatch(outer)
	inner := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { innerGot = true },
	})
	get(t, inner, server.Client(), server.URL)
	if !watch.Asked() || !outerGet || !outerGot || !innerGot {
		t.Fatalf("watch=%t outer GetConn=%t outer GotConn=%t inner GotConn=%t; want all", watch.Asked(), outerGet, outerGot, innerGot)
	}
}

func TestMarkAsked(t *testing.T) {
	MarkAsked(context.Background()) // no watch: nothing to mark, no panic

	ctx, watch := WithConnectionWatch(context.Background())
	derived, cancel := context.WithCancel(ctx)
	defer cancel()
	MarkAsked(derived)
	if !watch.Asked() {
		t.Fatal("MarkAsked on a derived context did not mark the watch")
	}

	var nothing *Watch
	if !nothing.Asked() {
		t.Fatal("a nil watch must report a connection: nothing watched, nothing known")
	}
}
