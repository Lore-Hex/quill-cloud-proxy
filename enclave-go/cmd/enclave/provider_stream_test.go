package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"golang.org/x/sys/unix"
)

const providerStreamTestResponse = `event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":1,"output_tokens":0}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}

event: message_stop
data: {"type":"message_stop"}

`

type scriptedProviderStreamClient struct {
	mu       sync.Mutex
	attempts []llm.InvokeOptions
	invoke   func(llm.InvokeOptions, io.Writer) error
}

type blockingFirstByteClient struct {
	started chan struct{}
	release chan struct{}
}

type stageCCancelClient struct {
	started             chan struct{}
	done                chan struct{}
	speculativeResponse string
	redispatchResponse  string

	mu                    sync.Mutex
	attempts              []llm.InvokeOptions
	speculativeWriteBytes int
}

func (c *stageCCancelClient) InvokeStreaming(
	ctx context.Context,
	_ *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	option := llm.InvokeOptions{}
	if len(options) > 0 {
		option = options[0]
	}
	c.mu.Lock()
	c.attempts = append(c.attempts, option)
	attempt := len(c.attempts)
	c.mu.Unlock()

	if attempt == 1 {
		close(c.started)
		if c.speculativeResponse != "" {
			written, _ := io.WriteString(out, c.speculativeResponse)
			c.mu.Lock()
			c.speculativeWriteBytes = written
			c.mu.Unlock()
		}
		<-ctx.Done()
		close(c.done)
		return ctx.Err()
	}
	_, err := io.WriteString(out, c.redispatchResponse)
	return err
}

func (c *stageCCancelClient) snapshot() ([]string, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	endpoints := make([]string, 0, len(c.attempts))
	for _, attempt := range c.attempts {
		endpoints = append(endpoints, attempt.EndpointID)
	}
	return endpoints, c.speculativeWriteBytes
}

func (c *blockingFirstByteClient) InvokeStreaming(
	_ context.Context,
	_ *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	_ ...llm.InvokeOptions,
) error {
	close(c.started)
	<-c.release
	_, err := io.WriteString(out, providerStreamTestResponse)
	return err
}

type synchronizedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *synchronizedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *synchronizedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Len()
}

func (b *synchronizedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func (c *scriptedProviderStreamClient) InvokeStreaming(
	_ context.Context,
	_ *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	option := llm.InvokeOptions{}
	if len(options) > 0 {
		option = options[0]
	}
	c.mu.Lock()
	c.attempts = append(c.attempts, option)
	c.mu.Unlock()
	return c.invoke(option, out)
}

func (c *scriptedProviderStreamClient) endpoints() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	endpoints := make([]string, 0, len(c.attempts))
	for _, attempt := range c.attempts {
		endpoints = append(endpoints, attempt.EndpointID)
	}
	return endpoints
}

func runProviderStreamTest(
	t *testing.T,
	client llm.Client,
	options []llm.InvokeOptions,
) ([]byte, error, *selectedRouteTracker) {
	t.Helper()
	pr, pw := io.Pipe()
	selected := newSelectedRouteTracker()
	done := make(chan struct{})
	go func() {
		defer close(done)
		invokeProviderStream(
			context.Background(), client,
			&types.OpenAIChatRequest{Model: "requested-model"},
			&types.AnthropicMessagesRequest{}, pw, options,
			true, nil, selected, "zero-byte-test", false, false,
		)
	}()
	body, err := io.ReadAll(pr)
	<-done
	return body, err, selected
}

func TestStageCMarkerlessCancellationCanRedispatchOrdinaryCandidate(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}}
	local := startProviderInvocation(
		context.Background(), client,
		&types.OpenAIChatRequest{Model: "model-a"}, &types.AnthropicMessagesRequest{},
		[]llm.InvokeOptions{{Model: "model-a", Provider: "provider-a", EndpointID: "snapshot"}},
		true, nil, "stage-c-unmarked-test",
	)
	<-local.selectedRoute.Ready()
	local.abort(errors.New("unmarked authorization"))
	<-local.done
	ordinary := startProviderInvocation(
		context.Background(), client,
		&types.OpenAIChatRequest{Model: "model-b"}, &types.AnthropicMessagesRequest{},
		[]llm.InvokeOptions{{Model: "model-b", Provider: "provider-b", EndpointID: "ordinary"}},
		true, nil, "stage-c-unmarked-test",
	)
	body, err := io.ReadAll(ordinary.reader)
	if err != nil || string(body) != providerStreamTestResponse {
		t.Fatalf("ordinary redispatch body=%q err=%v", body, err)
	}
	<-ordinary.done
	if got := strings.Join(client.endpoints(), ","); got != "snapshot,ordinary" {
		t.Fatalf("candidate attempts=%q", got)
	}
}

// Mutation guard: deleting the err==nil/zero-byte conversion in
// invokeProviderStream makes this test stop after the first candidate.
func TestInvokeProviderStreamEmptySuccessFallsBack(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(option llm.InvokeOptions, out io.Writer) error {
		if option.EndpointID == "empty" {
			return nil
		}
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}}
	options := []llm.InvokeOptions{
		{Model: "model-a", Provider: "provider-a", EndpointID: "empty"},
		{Model: "model-b", Provider: "provider-b", EndpointID: "success"},
	}

	body, err, selected := runProviderStreamTest(t, client, options)
	if err != nil {
		t.Fatalf("invokeProviderStream: %v", err)
	}
	if string(body) != providerStreamTestResponse {
		t.Fatalf("body = %q, want normal fallback response", body)
	}
	if got := strings.Join(client.endpoints(), ","); got != "empty,success" {
		t.Fatalf("attempt endpoints = %q, want empty,success", got)
	}
	if got := selected.Endpoint("", nil); got != "success" {
		t.Fatalf("selected endpoint = %q, want success", got)
	}
}

func TestInvokeProviderStreamEmptySuccessFailsWhenCandidatesExhausted(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(llm.InvokeOptions, io.Writer) error {
		return nil
	}}
	options := []llm.InvokeOptions{
		{Model: "model-a", Provider: "provider-a", EndpointID: "empty-a"},
		{Model: "model-b", Provider: "provider-b", EndpointID: "empty-b"},
	}

	body, err, _ := runProviderStreamTest(t, client, options)
	if len(body) != 0 {
		t.Fatalf("body = %q, want empty failed response", body)
	}
	if !errors.Is(err, errEmptyUpstreamResponse) {
		t.Fatalf("error = %v, want empty upstream response", err)
	}
	if got := strings.Join(client.endpoints(), ","); got != "empty-a,empty-b" {
		t.Fatalf("attempt endpoints = %q, want empty-a,empty-b", got)
	}
}

func TestInvokeProviderStreamEmptySuccessRespectsTransientRetryCap(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(llm.InvokeOptions, io.Writer) error {
		return nil
	}}
	oldSleep := sleepBeforeTransientRetry
	sleepBeforeTransientRetry = func(context.Context, time.Duration) error { return nil }
	t.Cleanup(func() { sleepBeforeTransientRetry = oldSleep })

	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		invokeProviderStream(
			context.Background(), client,
			&types.OpenAIChatRequest{Model: "model-a"},
			&types.AnthropicMessagesRequest{}, pw,
			[]llm.InvokeOptions{{Model: "model-a", EndpointID: "empty"}},
			true, nil, newSelectedRouteTracker(), "retry-cap-test", true, true,
		)
	}()
	_, err := io.ReadAll(pr)
	<-done

	if !errors.Is(err, errEmptyUpstreamResponse) {
		t.Fatalf("error = %v, want empty upstream response", err)
	}
	if got, want := len(client.endpoints()), maxTransientUpstreamRetries+1; got != want {
		t.Fatalf("attempt count = %d, want initial try plus %d retries", got, maxTransientUpstreamRetries)
	}
}

func TestInvokeProviderStreamNormalResponsePasses(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}}

	body, err, _ := runProviderStreamTest(t, client, []llm.InvokeOptions{{Model: "model-a", EndpointID: "normal"}})
	if err != nil {
		t.Fatalf("invokeProviderStream: %v", err)
	}
	if string(body) != providerStreamTestResponse {
		t.Fatalf("body = %q, want normal response", body)
	}
}

func TestInvokeProviderStreamDoesNotFallbackAfterFirstByte(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(option llm.InvokeOptions, out io.Writer) error {
		if option.EndpointID == "partial" {
			if _, err := io.WriteString(out, "x"); err != nil {
				return err
			}
			return errors.New("provider stream failed after output")
		}
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}}
	options := []llm.InvokeOptions{
		{Model: "model-a", Provider: "provider-a", EndpointID: "partial"},
		{Model: "model-b", Provider: "provider-b", EndpointID: "must-not-run"},
	}

	body, err, _ := runProviderStreamTest(t, client, options)
	if string(body) != "x" {
		t.Fatalf("body = %q, want first provider byte only", body)
	}
	if err == nil || !strings.Contains(err.Error(), "failed after output") {
		t.Fatalf("error = %v, want post-output provider failure", err)
	}
	if got := strings.Join(client.endpoints(), ","); got != "partial" {
		t.Fatalf("attempt endpoints = %q, want no post-output fallback", got)
	}
}

func TestInvokeProviderStreamDoesNotFallbackAfterCommittedWriteReturnsZero(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		_, err := io.WriteString(out, "provider output")
		return err
	}}
	options := []llm.InvokeOptions{
		{Model: "model-a", Provider: "provider-a", EndpointID: "committed"},
		{Model: "model-b", Provider: "provider-b", EndpointID: "must-not-run"},
	}
	pr, pw := io.Pipe()
	_ = pr.CloseWithError(errors.New("client stopped reading after response head"))

	invokeProviderStream(
		context.Background(), client,
		&types.OpenAIChatRequest{Model: "requested-model"},
		&types.AnthropicMessagesRequest{}, pw, options,
		true, nil, newSelectedRouteTracker(), "zero-write-test", false, false,
	)

	if got := strings.Join(client.endpoints(), ","); got != "committed" {
		t.Fatalf("attempt endpoints = %q, want no fallback after output was committed", got)
	}
}

func TestInvokeProviderStreamSwallowedZeroByteWriteFailsWithoutFallback(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		_, _ = io.WriteString(out, "provider output")
		return nil
	}}
	options := []llm.InvokeOptions{
		{Model: "model-a", Provider: "provider-a", EndpointID: "committed"},
		{Model: "model-b", Provider: "provider-b", EndpointID: "must-not-run"},
	}
	pr, pw := io.Pipe()
	_ = pr.CloseWithError(errors.New("client stopped reading after response head"))

	logs := captureProviderStreamStderr(t, func() *providerInvocation {
		invokeProviderStream(
			context.Background(), client,
			&types.OpenAIChatRequest{Model: "requested-model"},
			&types.AnthropicMessagesRequest{}, pw, options,
			true, nil, newSelectedRouteTracker(), "swallowed-write-test", false, false,
		)
		return nil // invokeProviderStream runs synchronously here.
	})

	if got := strings.Join(client.endpoints(), ","); got != "committed" {
		t.Fatalf("attempt endpoints = %q, want no fallback after output was committed", got)
	}
	if !strings.Contains(logs, `outcome=fail`) || !strings.Contains(logs, `last_err="empty upstream response"`) {
		t.Fatalf("logs = %q, want failed empty-upstream completion", logs)
	}
}

var stderrCaptureMu sync.Mutex

// fn must start any provider invocation inside the capture scope and return it
// after serving the stream. Return nil only for synchronous provider calls.
func captureProviderStreamStderr(t *testing.T, fn func() *providerInvocation) string {
	t.Helper()
	stderrCaptureMu.Lock()
	defer stderrCaptureMu.Unlock()
	file, err := os.CreateTemp(t.TempDir(), "stderr-")
	if err != nil {
		t.Fatalf("capture stderr: %v", err)
	}
	defer file.Close()
	stderrFD := int(os.Stderr.Fd())
	originalFD, err := unix.Dup(stderrFD)
	if err != nil {
		t.Fatalf("duplicate stderr: %v", err)
	}
	defer unix.Close(originalFD)
	restored := false
	restore := func() {
		if !restored {
			if err := unix.Dup2(originalFD, stderrFD); err != nil {
				t.Errorf("restore stderr: %v", err)
			}
			restored = true
		}
	}
	defer restore()
	// Other requests can finish logging after their tests return. Redirect the
	// descriptor, never the shared os.Stderr pointer those goroutines read.
	if err := unix.Dup2(int(file.Fd()), stderrFD); err != nil {
		t.Fatalf("redirect stderr: %v", err)
	}

	if invocation := fn(); invocation != nil {
		// Also support captures that invoke providers without a handler.
		select {
		case <-invocation.done:
		case <-time.After(hang):
			t.Fatal("provider invocation did not finish before restoring captured stderr")
		}
	}
	restore()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("rewind captured stderr: %v", err)
	}
	captured, err := io.ReadAll(file)
	if err != nil {
		t.Fatalf("read captured stderr: %v", err)
	}
	return string(captured)
}

func TestCaptureProviderStreamStderrKeepsProcessPointerStable(t *testing.T) {
	original := os.Stderr
	logs := captureProviderStreamStderr(t, func() *providerInvocation {
		if os.Stderr != original {
			t.Fatal("capture replaced os.Stderr while unrelated providers may still be logging")
		}
		_, _ = io.WriteString(os.Stderr, "stable stderr pointer\n")
		return nil
	})
	if !strings.Contains(logs, "stable stderr pointer\n") {
		t.Fatalf("missing captured log: %q", logs)
	}
}

func TestCaptureProviderStreamStderrWaitsForProviderCompletion(t *testing.T) {
	release := make(chan struct{})
	const lateLog = "provider log after pipe closed\n"
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		_, err := io.WriteString(out, providerStreamTestResponse)
		// Hold the invocation open until the pipe closes, then log from that
		// goroutine to exercise the capture helper's completion wait.
		<-release
		_, _ = io.WriteString(os.Stderr, lateLog)
		return err
	}}
	logs := captureProviderStreamStderr(t, func() *providerInvocation {
		ctx := t.Context()
		req := &types.OpenAIChatRequest{Model: "model-a", Stream: true}
		anthropicReq := &types.AnthropicMessagesRequest{}
		options := []llm.InvokeOptions{{Model: "model-a", EndpointID: "normal"}}
		invocation := startProviderInvocation(ctx, client, req, anthropicReq, options, false, nil, "capture-wait-test")
		// Also join during cleanup so removing the helper's wait as a negative
		// control still lets the detector observe the late log before test exit.
		t.Cleanup(func() {
			select {
			case <-invocation.done:
			case <-time.After(hang):
				t.Error("provider invocation did not finish during cleanup")
			}
		})
		_ = invocation.reader.Close()
		close(release)
		return invocation
	})
	if !strings.Contains(logs, lateLog) || !strings.Contains(logs, "enclave.invoke_complete") {
		t.Fatalf("logs = %q, want provider logs emitted after pipe closed", logs)
	}
}

func TestServeStreamingDoesNotWriteSuccessHeadBeforeProviderFirstByte(t *testing.T) {
	onTestClock(testServeStreamingDoesNotWriteSuccessHeadBeforeProviderFirstByte)(t)
}

func testServeStreamingDoesNotWriteSuccessHeadBeforeProviderFirstByte(t *testing.T) {
	client := &blockingFirstByteClient{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	out := &synchronizedBuffer{}
	done := make(chan struct{})
	begun := time.Now()
	go func() {
		defer close(done)
		serveStreaming(
			context.Background(), out, client,
			&types.OpenAIChatRequest{Model: "model-a", Stream: true},
			&types.AnthropicMessagesRequest{},
			[]llm.InvokeOptions{{Model: "model-a", EndpointID: "normal"}},
			nil, nil, nil, time.Now(), nil,
			"chat.completions", "head-boundary-test", "model-a",
		)
	}()

	<-client.started
	if got := out.Len(); got != 0 {
		t.Fatalf("response bytes before provider first byte = %d, want 0", got)
	}
	close(client.release)
	<-done
	atOnce(t, begun, "serveStreaming finished")
	if got := out.String(); !strings.Contains(got, "HTTP/1.1 200 OK") || !strings.Contains(got, "data: [DONE]") {
		t.Fatalf("completed stream = %q, want success head and terminal event", got)
	}
}

func TestStageCProviderPipeBlocksFirstByteUntilReserveGate(t *testing.T) {
	onTestClock(testStageCProviderPipeBlocksFirstByteUntilReserveGate)(t)
}

func testStageCProviderPipeBlocksFirstByteUntilReserveGate(t *testing.T) {
	started := make(chan struct{})
	writeReturned := make(chan struct{})
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		close(started)
		_, err := io.WriteString(out, providerStreamTestResponse)
		close(writeReturned)
		return err
	}}
	invocation := startProviderInvocation(
		context.Background(), client,
		&types.OpenAIChatRequest{Model: "model-a"}, &types.AnthropicMessagesRequest{},
		[]llm.InvokeOptions{{Model: "model-a", EndpointID: "endpoint-a"}}, true, nil, "stage-c-gate-test",
	)
	defer invocation.cancel()
	<-started
	staysQuiet(t, writeReturned, time.Hour, "provider first byte passed the unbuffered gate before reserve resolution")
	if _, err := io.ReadAll(invocation.reader); err != nil {
		t.Fatal(err)
	}
	<-writeReturned
}

func TestStageCRejectedReserveCancelsSpeculativeProvider(t *testing.T) {
	onTestClock(testStageCRejectedReserveCancelsSpeculativeProvider)(t)
}

func testStageCRejectedReserveCancelsSpeculativeProvider(t *testing.T) {
	client := &stageCCancelClient{started: make(chan struct{}), done: make(chan struct{})}
	invocation := startProviderInvocation(
		context.Background(), client,
		&types.OpenAIChatRequest{Model: "model-a"}, &types.AnthropicMessagesRequest{},
		[]llm.InvokeOptions{{Model: "model-a", EndpointID: "endpoint-a"}}, true, nil, "stage-c-cancel-test",
	)
	<-client.started
	rejected := time.Now()
	invocation.abort(errors.New("admission_rejected"))
	<-client.done
	atOnce(t, rejected, "the speculative provider was cancelled")
}

func TestServeStreamingEmptyProviderDoesNotDeadlockBeforeHead(t *testing.T) {
	onTestClock(testServeStreamingEmptyProviderDoesNotDeadlockBeforeHead)(t)
}

func testServeStreamingEmptyProviderDoesNotDeadlockBeforeHead(t *testing.T) {
	client := &scriptedProviderStreamClient{invoke: func(llm.InvokeOptions, io.Writer) error {
		return nil
	}}
	out := &synchronizedBuffer{}
	done := make(chan struct{})
	begun := time.Now()
	go func() {
		defer close(done)
		serveStreaming(
			context.Background(), out, client,
			&types.OpenAIChatRequest{Model: "model-a", Stream: true},
			&types.AnthropicMessagesRequest{},
			[]llm.InvokeOptions{
				{Model: "model-a", EndpointID: "empty"},
				{Model: "model-b", EndpointID: "unused-without-router"},
			},
			nil, nil, nil, time.Now(), nil,
			"chat.completions", "empty-head-test", "model-a",
		)
	}()

	<-done
	atOnce(t, begun, "serveStreaming read the provider's failure")
	assertJSONFailure(t, out.String(), 502, map[string]any{"error": map[string]any{"message": "provider error", "type": "provider_error", "code": nil, "param": nil, "source": "provider", "status": 502}})
}

func TestInvokeProviderStreamRetryPhaseTimings(t *testing.T) {
	clock := &phaseAuditClock{now: time.Unix(1000, 0)}
	phases := requesttiming.New(clock.Now(), clock.Now)
	phases.Start()
	attempts, sleeps := 0, 0
	client := &scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		attempts++
		clock.advance(100)
		if attempts == 1 {
			return io.ErrUnexpectedEOF
		}
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}}
	oldSleep := sleepBeforeTransientRetry
	sleepBeforeTransientRetry = func(_ context.Context, wait time.Duration) error {
		sleeps++
		if wait != time.Second {
			t.Errorf("retry wait=%s, want 1s", wait)
		}
		clock.advance(1000)
		return nil
	}
	t.Cleanup(func() { sleepBeforeTransientRetry = oldSleep })
	pr, pw := io.Pipe()
	defer pr.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		invokeProviderStream(requesttiming.WithTimer(t.Context(), phases), client,
			&types.OpenAIChatRequest{Model: "model-a"}, &types.AnthropicMessagesRequest{}, pw,
			[]llm.InvokeOptions{{Model: "model-a", EndpointID: "retry"}},
			true, nil, newSelectedRouteTracker(), "retry-timing-test", true, true)
	}()
	body, err := io.ReadAll(pr)
	<-done
	if err != nil || string(body) != providerStreamTestResponse || attempts != 2 || sleeps != 1 {
		t.Fatalf("response=%q err=%v attempts=%d sleeps=%d", body, err, attempts, sleeps)
	}
	elapsed := phases.End()
	f := phases.Snapshot()
	if f.UpstreamMS != 200 || f.RetryWaitMS != 1000 || f.RouteMS != 0 || f.ReceiptMS != 0 || f.UpstreamPartial != 0 || f.TTFBMS != 100 || elapsed != 1200*time.Millisecond {
		t.Fatalf("retry phases=%+v elapsed=%s", f, elapsed)
	}
	sum := f.AcceptToStartMS + f.AuthorizeMS + f.RouteMS + f.UpstreamMS + f.RetryWaitMS + f.SettleMS + f.ReceiptMS
	if sum != f.RequestMS {
		t.Fatalf("phase sum=%d request=%d", sum, f.RequestMS)
	}
	var log bytes.Buffer
	writeRequestEndLog(&log, "retry-timing-test", "POST", "/v1/chat/completions", 200, 0, len(body), elapsed, requestAuditIdentity{}, "ok", f)
	if got := parseAuditEvent(t, log.String(), "enclave.request_end")["retry_wait_ms"]; got != "1000" {
		t.Fatalf("logged retry_wait_ms=%q", got)
	}
}

// Fusion panels and Combo calls through Fusion share a context while invoking
// this wrapper concurrently. Keep both provider lifetimes under
// explicit control so the request can end with B still running.
func TestInvokeProviderStreamOverlappingPhaseTimings(t *testing.T) {
	clock := &phaseAuditClock{now: time.Unix(1000, 0)}
	phases := requesttiming.New(clock.Now(), clock.Now)
	phases.Start()
	ctx := requesttiming.WithTimer(t.Context(), phases)
	startedA, startedB := make(chan struct{}), make(chan struct{})
	writeA, wroteA := make(chan struct{}), make(chan struct{})
	finishA, finishB := make(chan struct{}), make(chan struct{})
	type response struct {
		body string
		err  error
	}
	responses := make(chan response, 2)
	start := func(client *scriptedProviderStreamClient) <-chan struct{} {
		pr, pw := io.Pipe()
		go func() {
			defer pr.Close()
			body, err := io.ReadAll(pr)
			responses <- response{string(body), err}
		}()
		done := make(chan struct{})
		go func() {
			defer close(done)
			invokeProviderStream(ctx, client, &types.OpenAIChatRequest{Model: "model-a"},
				&types.AnthropicMessagesRequest{}, pw,
				[]llm.InvokeOptions{{Model: "model-a"}}, true, nil,
				newSelectedRouteTracker(), "overlap-timing-test", true, false)
		}()
		return done
	}
	doneA := start(&scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		close(startedA)
		<-writeA
		_, err := io.WriteString(out, providerStreamTestResponse)
		close(wroteA)
		<-finishA
		return err
	}})
	<-startedA
	clock.advance(10)
	doneB := start(&scriptedProviderStreamClient{invoke: func(_ llm.InvokeOptions, out io.Writer) error {
		close(startedB)
		<-finishB
		_, err := io.WriteString(out, providerStreamTestResponse)
		return err
	}})
	<-startedB
	clock.advance(10)
	close(writeA)
	<-wroteA
	clock.advance(10)
	close(finishA)
	<-doneA
	clock.advance(10)
	elapsed := phases.End()
	before := phases.Snapshot()
	clock.advance(100)
	close(finishB)
	<-doneB
	for i := 0; i < 2; i++ {
		got := <-responses
		if got.err != nil || got.body != providerStreamTestResponse {
			t.Fatalf("response=%q err=%v", got.body, got.err)
		}
	}
	if before.UpstreamMS != 40 || before.TTFBMS != 20 || before.UpstreamPartial != 1 || before.ReceiptMS != 0 || elapsed != 40*time.Millisecond {
		t.Fatalf("overlapping provider calls=%+v elapsed=%s", before, elapsed)
	}
	if after := phases.Snapshot(); after != before || phases.End() != elapsed {
		t.Fatalf("late completion changed snapshot: %+v -> %+v", before, after)
	}
}

type cleanupProviderClient struct {
	cancelled chan struct{}
	release   chan struct{}
}

func (c *cleanupProviderClient) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	_, _ = io.WriteString(out, providerStreamTestResponse)
	<-ctx.Done()
	close(c.cancelled)
	<-c.release
	return ctx.Err()
}

func TestHandlersWaitForProviderCleanup(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, route := range []string{"messages", "chat.completions", "responses"} {
		for _, scenario := range []string{"head-failure", "body-failure", "terminal", "non-streaming"} {
			t.Run(route+"/"+scenario, onTestClock(func(t *testing.T) {
				begun := time.Now()
				client := &cleanupProviderClient{cancelled: make(chan struct{}), release: make(chan struct{})}
				var releaseOnce sync.Once
				release := func() { releaseOnce.Do(func() { close(client.release) }) }
				defer release()
				out := &costUsageFailWriter{failAt: "never written"}
				switch scenario {
				case "head-failure":
					out.failAt = "HTTP/1.1"
				case "body-failure":
					out.failAt = "data:"
				}
				returned := make(chan struct{})
				go func() {
					defer close(returned)
					ctx := t.Context()
					req := &types.OpenAIChatRequest{Model: "model-a", Stream: scenario != "non-streaming"}
					switch {
					case route == "messages":
						body := []byte(`{"model":"model-a","max_tokens":32,"stream":true,"messages":[{"role":"user","content":"hi"}]}`)
						if !req.Stream {
							body = bytes.Replace(body, []byte(`"stream":true`), []byte(`"stream":false`), 1)
						}
						serveMessages(ctx, out, client, body, nil, nil, "", "", "cleanup-test", requestAttributionHeaders{})
					case req.Stream:
						serveStreaming(ctx, out, client, req, &types.AnthropicMessagesRequest{}, nil, nil, nil, nil, time.Now(), nil, route, "cleanup-test", req.Model)
					case route == "responses":
						serveResponsesNonStreaming(ctx, out, client, req, &types.AnthropicMessagesRequest{}, nil, nil, nil, nil, time.Now(), nil, "cleanup-test", req.Model)
					default:
						serveChatNonStreaming(ctx, out, client, req, &types.AnthropicMessagesRequest{}, nil, nil, nil, nil, time.Now(), nil, "cleanup-test", req.Model)
					}
				}()
				<-client.cancelled
				atOnce(t, begun, "the handler cancelled the provider")
				// The join waits five seconds.
				staysQuiet(t, returned, 4900*time.Millisecond, "handler returned before provider cleanup finished")
				release()
				released := time.Now()
				<-returned
				atOnce(t, released, "the handler returned with the provider")
				if strings.HasSuffix(scenario, "failure") && len(out.failed) == 0 {
					t.Fatal("client write did not fail")
				}
			}))
		}
	}
}

func TestProviderInvocationAbortDuringBackoff(t *testing.T) {
	onTestClock(testProviderInvocationAbortDuringBackoff)(t)
}

func testProviderInvocationAbortDuringBackoff(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	oldSleep := sleepBeforeTransientRetry
	sleepBeforeTransientRetry = func(ctx context.Context, wait time.Duration) error {
		close(entered)
		err := oldSleep(ctx, wait)
		// Hold the cleanup tail so prompt cancellation cannot mask an abort
		// that incorrectly waits for provider completion.
		<-release
		return err
	}
	defer func() { sleepBeforeTransientRetry = oldSleep }()
	client := &scriptedProviderStreamClient{invoke: func(llm.InvokeOptions, io.Writer) error {
		return io.ErrUnexpectedEOF
	}}
	invocation := startProviderInvocation(t.Context(), client,
		&types.OpenAIChatRequest{Model: "model-a"}, &types.AnthropicMessagesRequest{},
		nil, false, nil, "rejected-backoff")
	// Model rejection work followed by handler-exit cleanup.
	func() {
		defer invocation.join()
		defer unblock()
		defer invocation.abort(io.ErrClosedPipe)
		<-entered
		start := time.Now()
		invocation.abort(errors.New("admission_rejected"))
		elapsed := time.Since(start)
		if elapsed != 0 {
			t.Errorf("abort blocked for %s", elapsed)
		}
		select {
		case <-invocation.done:
			t.Error("provider finished before rejection work could proceed")
		default:
		}
	}()
	select {
	case <-invocation.done:
	default:
		t.Fatal("handler-exit join did not observe provider completion")
	}
	if got := len(client.endpoints()); got != 1 {
		t.Fatalf("provider attempts = %d, want 1", got)
	}
}

// onTestClock runs a test on a clock that moves only when the whole test waits,
// so its times are exact. One that never waits keeps the clock from moving and
// with it any limit of its own, so a limit on the real clock ends that.
func onTestClock(test func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) {
		name := t.Name()
		defer time.AfterFunc(hang, func() { panic(name + " still runs") }).Stop()
		synctest.Test(t, test)
	}
}

func TestProviderInvocationJoinWaitsAtMostOnce(t *testing.T) {
	onTestClock(testProviderInvocationJoinWaitsAtMostOnce)(t)
}

func testProviderInvocationJoinWaitsAtMostOnce(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithCancel(t.Context())
	invocation := &providerInvocation{reader: pr, cancel: cancel, done: make(chan struct{})}
	defer close(invocation.done)
	start := time.Now()
	invocation.abort(io.ErrClosedPipe)
	invocation.join()
	first := time.Since(start)
	if ctx.Err() != context.Canceled || first != 5*time.Second {
		t.Fatalf("first abort/join = %s, context error = %v", first, ctx.Err())
	}
	start = time.Now()
	invocation.abort(io.ErrClosedPipe)
	invocation.join()
	if second := time.Since(start); second != 0 {
		t.Fatalf("repeated abort/join waited again: %s", second)
	}
}

func TestProviderBackoffCancellationKeepsOutcome(t *testing.T) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
	for _, route := range []string{"messages", "chat.completions", "responses"} {
		for _, stream := range []bool{false, true} {
			for _, backoff := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/stream=%t/backoff=%t", route, stream, backoff), onTestClock(func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					oldSleep := sleepBeforeTransientRetry
					sleeps := 0
					sleepBeforeTransientRetry = func(ctx context.Context, wait time.Duration) error {
						sleeps++
						if wait != time.Second {
							t.Errorf("backoff = %s, want 1s", wait)
						}
						// Cancel during the one-second timer, not before entering it.
						timer := time.AfterFunc(10*time.Millisecond, cancel)
						defer timer.Stop()
						start := time.Now()
						err := oldSleep(ctx, wait)
						if elapsed := time.Since(start); elapsed != 10*time.Millisecond {
							t.Errorf("cancelled backoff took %s", elapsed)
						}
						return err
					}
					defer func() { sleepBeforeTransientRetry = oldSleep }()
					attempts := 0
					provider := streamingProviderFunc(func(ctx context.Context, _ io.Writer, _ llm.InvokeOptions) error {
						attempts++
						if backoff && attempts == 1 {
							return io.ErrUnexpectedEOF
						}
						cancel()
						return ctx.Err()
					})
					auth := &trustedrouter.Authorization{AuthorizationID: "cancel-auth", Model: "model-a", Provider: "anthropic", EndpointID: "first", UsageType: "Credits"}
					refunds := 0
					gateway := trustedrouter.New("https://trustedrouter.com", "test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						switch r.URL.Path {
						case "/internal/gateway/authorize":
							return stageCMarkerlessHTTPResponse(r, map[string]any{"data": auth})
						case "/internal/gateway/refund":
							refunds++
							var body map[string]any
							if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
								t.Error(err)
							}
							if body["error_status"] != float64(502) || body["error_type"] != "provider_error" || r.Context().Err() != nil {
								t.Errorf("cancellation refund = %v, context error = %v", body, r.Context().Err())
							}
						default:
							t.Errorf("unexpected billing call: %s", r.URL.Path)
						}
						return replayHTTPResponse(r, http.StatusOK, `{"data":{"refunded":true}}`), nil
					})})
					var out bytes.Buffer
					logs := captureProviderStreamStderr(t, func() *providerInvocation {
						serveErrorTestRoute(ctx, route, stream, &out, provider, gateway, auth, []llm.InvokeOptions{{Model: "model-a"}})
						return nil // The handler has joined the invocation.
					})
					if attempts != 1 || refunds != 1 || (backoff && sleeps != 1) || (!backoff && sleeps != 0) {
						t.Fatalf("attempts=%d refunds=%d sleeps=%d", attempts, refunds, sleeps)
					}
					complete := parseAuditEvent(t, logs, "enclave.invoke_complete")
					if complete["outcome"] != "fail" || complete["last_err"] != "ctx_canceled" {
						t.Fatalf("cancellation outcome = %v", complete)
					}
					if !strings.Contains(out.String(), "HTTP/1.1 502") {
						t.Fatalf("cancellation response = %s", out.String())
					}
				}))
			}
		}
	}
}
