package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// never is a clock on which the requests' grace period does not end, so a drain
// that ends has not waited for it.
func never(time.Duration) <-chan time.Time { return nil }

func TestServeUntilCanceledWaitsForActiveHandler(t *testing.T) {
	for name, tc := range map[string]struct {
		takes    time.Duration // how long the request goes on after the shutdown began
		canceled bool
	}{
		"inside the grace period": {takes: requestDrainTimeout - time.Millisecond},
		"beyond the grace period": {takes: requestDrainTimeout + time.Millisecond, canceled: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				listener := newPipeTestListener()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				started, release := make(chan struct{}), make(chan struct{})
				var canceled bool
				done := make(chan error, 1)
				go func() {
					done <- serveUntilCanceled(ctx, listener, func(requestContext context.Context, conn net.Conn) {
						defer conn.Close()
						close(started)
						<-release
						canceled = requestContext.Err() != nil
					})
				}()
				client, server := net.Pipe()
				defer client.Close()
				listener.conns <- server
				<-started
				cancel()
				staysQuiet(t, done, tc.takes, "shutdown returned before the active request completed")
				released := time.Now()
				close(release)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				atOnce(t, released, "shutdown finished after the request completed")
				if canceled != tc.canceled {
					t.Fatalf("a request that took %s of the %s was canceled=%t, want %t", tc.takes, requestDrainTimeout, canceled, tc.canceled)
				}
			})
		})
	}
}

func TestDrainForceCancelsStuckRequestButWaitsForCleanup(t *testing.T) {
	onTestClock(func(t *testing.T) {
		listener := newPipeTestListener()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		started := make(chan struct{})
		canceled := make(chan struct{})
		cleanup := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- serveWithDrain(ctx, listener, func(requestContext context.Context, conn net.Conn) {
				close(started)
				<-requestContext.Done()
				close(canceled)
				<-cleanup
			}, 30*time.Millisecond, time.Second)
		}()
		client, server := net.Pipe()
		defer client.Close()
		listener.conns <- server
		<-started
		cancel()
		shutdown := time.Now()
		<-canceled
		if waited := time.Since(shutdown); waited != 30*time.Millisecond {
			t.Errorf("the stuck provider was canceled after %s, want the drain's 30ms", waited)
		}
		time.Sleep(time.Second - time.Millisecond)
		select {
		case <-done:
			t.Error("server did not wait for cancellation cleanup")
		default:
		}
		released := time.Now()
		close(cleanup)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		atOnce(t, released, "shutdown finished after the cleanup")
	})(t)
}

func TestDrainClosesIdleConnectionsWithoutWaitingForGrace(t *testing.T) {
	onTestClock(func(t *testing.T) {
		listener := newPipeTestListener()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		idle := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- serveWithDrain(ctx, listener, func(requestContext context.Context, conn net.Conn) {
				markConnectionIdle(requestContext)
				close(idle)
				_, _ = conn.Read(make([]byte, 1))
			}, time.Minute, time.Second)
		}()
		client, server := net.Pipe()
		defer client.Close()
		listener.conns <- server
		<-idle
		cancel()
		shutdown := time.Now()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(shutdown); waited != 0 {
			t.Fatalf("an idle connection held the drain for %s of the requests' grace period", waited)
		}
	})(t)
}

func TestDrainClosesPartialUploadAndCachedAddressWithoutAuthorizing(t *testing.T) {
	var calls atomic.Int32
	billing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer billing.Close()
	gateway := trustedrouter.New(billing.URL, "fixture", billing.Client())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// Retain the actual endpoint, modeling a client that never refreshes DNS.
	cachedAddress := listener.Addr().String()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- serveWithDrainClock(ctx, listener, func(requestContext context.Context, conn net.Conn) {
			markConnectionIdle(requestContext)
			close(ready)
			serveOne(requestContext, conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
		}, time.Minute, time.Second, never, nil)
	}()
	client, err := net.DialTimeout("tcp", cachedAddress, hang)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	<-ready
	_, err = io.WriteString(client, "POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer fixture\r\nContent-Length: 100\r\n\r\n{\"model\":")
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(hang):
		t.Fatal("partial upload held drain open")
	}
	_ = client.SetReadDeadline(time.Now().Add(hang))
	if _, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("partial upload remained open: %v", err)
	}
	stale, err := net.DialTimeout("tcp", cachedAddress, hang)
	if err == nil {
		stale.Close()
		t.Fatal("cached address admitted a new connection after drain")
	}
	if calls.Load() != 0 {
		t.Fatalf("incomplete upload reached billing %d times", calls.Load())
	}
}

func TestDrainIsBoundedWhenHandlerIgnoresCancellation(t *testing.T) {
	onTestClock(func(t *testing.T) {
		listener := newPipeTestListener()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		started := make(chan struct{})
		release := make(chan struct{})
		defer close(release)
		done := make(chan error, 1)
		go func() {
			done <- serveWithDrain(ctx, listener, func(_ context.Context, _ net.Conn) {
				close(started)
				<-release
			}, 20*time.Millisecond, 10*time.Millisecond)
		}()
		client, server := net.Pipe()
		defer client.Close()
		listener.conns <- server
		<-started
		cancel()
		shutdown := time.Now()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(shutdown); waited != 30*time.Millisecond {
			t.Fatalf("an uncooperative handler held the shutdown for %s, want the 20ms of the drain and the 10ms of the cleanup", waited)
		}
	})(t)
}

func TestDrainRejectsNewRequestBeforeListenerWatcherRuns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	drain := &connectionDrain{shutdown: ctx, active: make(map[*drainConnection]bool)}
	c := &drainConnection{owner: drain, conn: server}
	requestContext := context.WithValue(context.Background(), drainConnectionKey{}, c)
	if !beginConnectionRequest(requestContext) {
		t.Fatal("live server rejected a request")
	}
	cancel()
	if beginConnectionRequest(requestContext) {
		t.Fatal("canceled server admitted another request")
	}
	if markConnectionIdle(requestContext) {
		t.Fatal("canceled server allowed keepalive reuse")
	}
}

func TestShutdownHealthFailsClosedDuringDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler := shutdownHealthHandler(ctx)
	before := httptest.NewRecorder()
	handler.ServeHTTP(before, httptest.NewRequest("GET", "/health", nil))
	if before.Code != http.StatusOK {
		t.Fatalf("live health = %d", before.Code)
	}
	cancel()
	after := httptest.NewRecorder()
	handler.ServeHTTP(after, httptest.NewRequest("GET", "/health", nil))
	if after.Code != http.StatusServiceUnavailable || after.Body.String() != "draining\n" {
		t.Fatalf("draining health = %d %q", after.Code, after.Body.String())
	}
}

func healthAnswer(t *testing.T, handler http.Handler, method, path string) (int, string) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(method, path, nil))
	return recorder.Code, recorder.Body.String()
}

// Liveness is what the balancer's health check reads today and what every
// image before readiness answers: it must not move.
func TestLivenessAnswersEveryOtherPathAsBeforeReadyOrNot(t *testing.T) {
	for _, ready := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		handler := healthHandler(ctx, func() bool { return ready })
		for _, path := range []string{"/", "/health", "/healthz", "/ready/", "/readyz", "/READY", "/x?ready=1"} {
			if code, body := healthAnswer(t, handler, "GET", path); code != http.StatusOK || body != "ok\n" {
				t.Fatalf("ready=%t %s = %d %q, want liveness 200 ok", ready, path, code, body)
			}
		}
		cancel()
		for _, path := range []string{"/", "/health", "/ready"} {
			if code, body := healthAnswer(t, handler, "GET", path); code != http.StatusServiceUnavailable || body != "draining\n" {
				t.Fatalf("ready=%t draining %s = %d %q", ready, path, code, body)
			}
		}
	}
}

func TestReadinessWaitsForAnAttestationAndDrainsLikeLiveness(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ready atomic.Bool
	handler := healthHandler(ctx, ready.Load)
	code, body := healthAnswer(t, handler, "GET", readinessPath)
	if code != http.StatusServiceUnavailable || body != "starting\n" {
		t.Fatalf("readiness before an attestation = %d %q", code, body)
	}
	// The balancer's check is to require "ready" in the body. Nothing a
	// gateway that is not ready says, and nothing an older image says on
	// this path (liveness, "ok"), may contain it.
	for _, notReady := range []string{body, "ok\n", "draining\n"} {
		if strings.Contains(notReady, "ready") {
			t.Fatalf("a not-ready answer %q contains the readiness body", notReady)
		}
	}
	if code, _ := healthAnswer(t, handler, "HEAD", readinessPath); code != http.StatusServiceUnavailable {
		t.Fatalf("HEAD readiness before an attestation = %d", code)
	}
	ready.Store(true)
	if code, body := healthAnswer(t, handler, "GET", readinessPath); code != http.StatusOK || body != "ready\n" {
		t.Fatalf("readiness after an attestation = %d %q", code, body)
	}
	cancel()
	if code, body := healthAnswer(t, handler, "GET", readinessPath); code != http.StatusServiceUnavailable || body != "draining\n" {
		t.Fatalf("readiness while draining = %d %q", code, body)
	}
}

func TestTheHealthPortReadsTheProcessWideAttestationLatch(t *testing.T) {
	old := attestationServed.Load()
	defer attestationServed.Store(old)
	attestationServed.Store(false)
	server := httptest.NewServer(shutdownHealthHandler(context.Background()))
	defer server.Close()
	get := func(path string) (int, string) {
		response, err := server.Client().Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(response.Body)
		return response.StatusCode, string(body)
	}
	if code, body := get(readinessPath); code != http.StatusServiceUnavailable || body != "starting\n" {
		t.Fatalf("readiness before = %d %q", code, body)
	}
	if code, body := get("/"); code != http.StatusOK || body != "ok\n" {
		t.Fatalf("liveness before = %d %q", code, body)
	}
	markAttestationServed()
	if code, body := get(readinessPath); code != http.StatusOK || body != "ready\n" {
		t.Fatalf("readiness after = %d %q", code, body)
	}
}

func TestDrainAllowsRealSettlementAndHTTPResponseToFinish(t *testing.T) {
	var settlementCalls atomic.Int32
	billing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/gateway/settle" {
			t.Errorf("unexpected billing path %q", r.URL.Path)
		}
		settlementCalls.Add(1)
		_, _ = io.WriteString(w, `{"data":{"generation_id":"gen_drain","cost_microdollars":42}}`)
	}))
	defer billing.Close()
	gateway := trustedrouter.New(billing.URL, "internal-test", billing.Client())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	defer finish()
	done := make(chan error, 1)
	go func() {
		done <- serveWithDrainClock(ctx, listener, func(requestContext context.Context, conn net.Conn) {
			if !beginConnectionRequest(requestContext) {
				return
			}
			close(started)
			<-release
			if requestContext.Err() != nil {
				return
			}
			_, settleErr := gateway.Settle(requestContext,
				&trustedrouter.Authorization{AuthorizationID: "auth_drain", Model: "test/model"},
				trustedrouter.Usage{RequestID: "req_drain", InputTokens: 1, OutputTokens: 1})
			if settleErr != nil {
				t.Errorf("settlement was interrupted by shutdown: %v", settleErr)
				return
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			markConnectionIdle(requestContext)
		}, requestDrainTimeout, requestCancelTimeout, never, nil)
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(hang))
	<-started
	cancel()
	finish()
	body, err := io.ReadAll(client)
	if err != nil || !strings.HasSuffix(string(body), "\r\n\r\nok") {
		t.Fatalf("response interrupted during drain: %q %v", body, err)
	}
	if settlementCalls.Load() != 1 {
		t.Fatalf("settlement calls = %d, want exactly one", settlementCalls.Load())
	}
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestServeOneDrainsChatAndDoesNotAuthorizePipelinedRequests(t *testing.T) {
	for _, streamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", streamed), func(t *testing.T) {
			t.Setenv("QUILL_KEEPALIVE", "on")
			var authorizations, settlements atomic.Int32
			settleStarted := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			finish := func() { once.Do(func() { close(release) }) }
			billing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/internal/gateway/authorize":
					authorizations.Add(1)
					_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_drain","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-4o-mini","endpoint_id":"openai/gpt-4o-mini@openai/prepaid","provider":"openai","usage_type":"Credits","route_candidates":[]}}`)
				case "/internal/gateway/settle":
					if settlements.Add(1) == 1 {
						close(settleStarted)
					}
					select {
					case <-release:
					case <-r.Context().Done():
						t.Error("in-flight settlement canceled by shutdown")
						return
					}
					_, _ = io.WriteString(w, `{"data":{"settled":true,"generation_id":"gen_drain","cost_microdollars":12}}`)
				default:
					t.Errorf("unexpected billing call %s", r.URL.Path)
					w.WriteHeader(500)
				}
			}))
			defer billing.Close()
			defer finish()
			gateway := trustedrouter.New(billing.URL, "internal-test", billing.Client())
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- serveWithDrainClock(ctx, listener, func(requestContext context.Context, conn net.Conn) {
					serveOne(requestContext, conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
				}, requestDrainTimeout, requestCancelTimeout, never, nil)
			}()
			client, err := net.Dial("tcp", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(hang))
			body := fmt.Sprintf(`{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"test"}],"stream":%t}`, streamed)
			request := fmt.Sprintf("POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer test-user-bearer\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			if _, err := io.WriteString(client, request+request); err != nil {
				t.Fatal(err)
			}
			select {
			case <-settleStarted:
			case <-time.After(hang):
				t.Fatal("request did not reach settlement")
			}
			cancel()
			finish()
			reader := bufio.NewReader(client)
			response, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			output, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || response.StatusCode != 200 {
				t.Fatalf("drained response: status=%d body=%s err=%v", response.StatusCode, output, err)
			}
			if streamed && !strings.Contains(string(output), "[DONE]") {
				t.Fatalf("stream was truncated: %s", output)
			}
			if !streamed && !strings.Contains(string(output), "Hello world") {
				t.Fatalf("response lost output: %s", output)
			}
			if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("connection stayed reusable during drain: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if authorizations.Load() != 1 || settlements.Load() != 1 {
				t.Fatalf("authorization/settlement calls = %d/%d, want 1/1", authorizations.Load(), settlements.Load())
			}
		})
	}
}

func TestSettlementDrainWaitsForInFlightRetry(t *testing.T) {
	onTestClock(testSettlementDrainWaitsForInFlightRetry)(t)
}

func testSettlementDrainWaitsForInFlightRetry(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	defer finish()
	router := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		close(started)
		<-release
		return replayHTTPResponse(request, http.StatusOK, `{"data":{"generation_id":"gen_drain"}}`), nil
	})}
	workerContext, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 1), maxAttempts: 1}
	q.Start(workerContext)
	q.Enqueue(settlementRetryJob{
		trGateway:     trustedrouter.New("https://trustedrouter.com", "internal-test", router),
		authorization: &trustedrouter.Authorization{AuthorizationID: "auth_drain"},
	})
	<-started
	if len(q.jobs) != 0 {
		t.Fatal("test requires a dequeued but in-flight job")
	}
	short, stopShort := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer stopShort()
	if err := q.WaitForIdle(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("in-flight retry reported idle: %v", err)
	}
	released := time.Now()
	finish()
	flush, stopFlush := context.WithTimeout(context.Background(), hang)
	defer stopFlush()
	if err := q.WaitForIdle(flush); err != nil {
		t.Fatalf("finished retry did not report idle: %v", err)
	}
	atOnce(t, released, "the drain was over")
}

func TestSettlementDrainDisabledQueueDoesNotWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (*settlementRetryQueue)(nil).WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}
