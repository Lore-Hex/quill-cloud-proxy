//go:build llm_multi

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/websearch"
)

// panicText stands for what a panic's value can hold: a part of the request.
const panicText = "private-content of the request"

func wirePost(path, body string) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\nAuthorization: Bearer sk-panic\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", path, len(body), body)
}

// panickingGateway is ledger's control plane, whose calls to the named path panic
// in the goroutine that makes them, as often as allowed by times.
func panickingGateway(t *testing.T, ledger *holdLedger, path string, times int32) *trustedrouter.Client {
	t.Helper()
	return panicsAt(t, ledger.transport(t), path, times)
}

func panicsAt(t *testing.T, plane http.RoundTripper, path string, times int32) *trustedrouter.Client {
	t.Helper()
	var left atomic.Int32
	left.Store(times)
	return trustedrouter.New("https://trustedrouter.com", "internal-token", routerPaths(t, &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == path && left.Add(-1) >= 0 {
				panic(panicText)
			}
			return plane.RoundTrip(r)
		}),
	}))
}

// A panic before the hold exists: the client gets a 500 in the words of its route,
// the end of the request is recorded as that 500, and the log names the code but
// quotes nothing.
func TestARequestThatPanicsIsAnsweredWith500(t *testing.T) {
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`,
		"/v1/responses":        `{"model":"openai/gpt-4o-mini","input":"hi"}`,
		"/v1/messages":         `{"model":"anthropic/claude-haiku-5.5","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`,
	} {
		t.Run(path, func(t *testing.T) {
			ledger := &holdLedger{}
			gateway := panickingGateway(t, ledger, "/internal/gateway/authorize", 1)
			conn := newScriptedConn(wirePost(path, body), nil)
			logs := captureStderr(t, func() {
				serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
			})
			response, answer := readRawHTTPResponse(t, conn.writes.Bytes())
			if response.StatusCode != 500 || !response.Close {
				t.Fatalf("status=%d close=%t body=%s, want a 500 that ends the connection", response.StatusCode, response.Close, answer)
			}
			var payload struct {
				Type  string `json:"type"`
				Error struct {
					Type, Code, Message string
				} `json:"error"`
			}
			if err := json.Unmarshal(answer, &payload); err != nil || payload.Error.Message != "internal error" {
				t.Fatalf("answer=%s err=%v", answer, err)
			}
			if anthropic := payload.Type == "error"; anthropic != (path == "/v1/messages") {
				t.Fatalf("answer=%s is not in the words of %s", answer, path)
			}
			ledger.wantCalls(t, 0, 0, 0)
			fault := ledger.fault(t)
			frames := fmt.Sprint(fault["frames"])
			if fault["where"] != "request" || fault["kind"] != "string" || !strings.HasPrefix(fmt.Sprint(fault["request_id"]), "rlog_") ||
				!strings.Contains(frames, "panic_guard_test.go:") || !strings.Contains(frames, "AuthorizeWithRoute(") || strings.Contains(frames, panicText) {
				t.Fatalf("the control plane was told %v, want where the code panicked", fault)
			}
			if strings.Contains(logs, panicText) || strings.Contains(string(answer), panicText) {
				t.Fatalf("the value of the panic left the handler: logs=%s answer=%s", logs, answer)
			}
			for _, want := range []string{
				`enclave.panic where="request" request_log_id="rlog_`, `kind="string"`, "panic_guard_test.go:",
				"AuthorizeWithRoute(", `route="` + path + `" status=500 `,
			} {
				if !strings.Contains(logs, want) {
					t.Fatalf("the log lacks %q:\n%s", want, logs)
				}
			}
		})
	}
}

// oncePanickingConn panics in its first write, as a defect after the hold would.
type oncePanickingConn struct {
	*scriptedConn
	panicked bool
}

func (c *oncePanickingConn) Write(p []byte) (int, error) {
	if !c.panicked {
		c.panicked = true
		panic(panicText)
	}
	return c.scriptedConn.Write(p)
}

// A panic after the authorize gives the hold back, once.
func TestAPanicAfterTheHoldRefundsIt(t *testing.T) {
	isolateSettlementRetries(t)
	ledger := &holdLedger{}
	conn := &oncePanickingConn{scriptedConn: newScriptedConn(wirePost("/v1/chat/completions",
		`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`), nil)}
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, ledger.gateway(t), nil)
	if response, body := readRawHTTPResponse(t, conn.writes.Bytes()); response.StatusCode != 500 {
		t.Fatalf("status=%d body=%s, want 500", response.StatusCode, body)
	}
	ledger.wantCalls(t, 1, 0, 1)
	if fault := ledger.fault(t); fault["where"] != "request" {
		t.Fatalf("the control plane was told %v of a panic after the authorize", fault)
	}
}

// A request that fails without a panic tells the control plane of none.
func TestAnOrdinaryFailureReportsNoFault(t *testing.T) {
	ledger := &holdLedger{}
	if status, body := postChat(t, ledger.gateway(t), &fakeStreamingLLM{}, `{"model":"openai/gpt-4o-mini","messages":"hi"}`); status != 400 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	if ledger.validated() != 1 || ledger.faults != nil {
		t.Fatalf("validations=%d faults=%v, want one without a fault", ledger.validated(), ledger.faults)
	}
}

// panickingLLM panics for the models it is given, or for all.
type panickingLLM struct {
	models map[string]bool
	inner  fakeStreamingLLM
}

func (p *panickingLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if p.models == nil || p.models[req.Model] {
		panic(panicText)
	}
	inner := fakeStreamingLLM{}
	return inner.InvokeStreaming(ctx, req, body, out, options...)
}

// A provider's adapter runs in a goroutine of its own, which the handler's recover
// does not reach.
func TestAProviderThatPanicsFailsItsRequestOnly(t *testing.T) {
	isolateSettlementRetries(t)
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			ledger := &holdLedger{}
			status, body := postChat(t, ledger.gateway(t), &panickingLLM{},
				fmt.Sprintf(`{"model":"openai/gpt-4o-mini","stream":%t,"messages":[{"role":"user","content":"hi"}]}`, stream))
			if status != 502 || strings.Contains(body, panicText) {
				t.Fatalf("status=%d body=%s, want a 502", status, body)
			}
			ledger.wantCalls(t, 1, 0, 1)
		})
	}
}

// The one probe of a circuit that is opening again must not stay taken.
func TestAProviderThatPanicsGivesItsCircuitProbeBack(t *testing.T) {
	clock := enableProviderCircuitsForTest(t)
	const model, provider = "circuit-panic/glm-5.3-flash", "circuit-panic"
	plane := newProviderCircuitControlPlane(t, model, providerCircuitTestCandidate{provider, model + "@circuit-panic/prepaid"})
	upstream := &providerCircuitTestUpstream{}
	upstream.setFailure(provider, providerCircuitUpstreamStatus(503))
	openSharedCircuit(t, plane, upstream, model, provider)
	clock.Advance(61 * time.Second)
	upstream.setFailure(provider, nil)

	conn := newScriptedConn(wirePost("/v1/chat/completions", chatBodyForCircuit(model, false)), nil)
	serveOne(context.Background(), conn, auth.New(nil), &panickingLLM{}, nil, nil, plane.gateway, nil)
	if response, body := readRawHTTPResponse(t, conn.writes.Bytes()); response.StatusCode != 502 {
		t.Fatalf("status=%d body=%s, want the probe to panic as a 502", response.StatusCode, body)
	}
	response, body := serveProviderCircuitRequest(t, plane, upstream, "circuit-panic-next", "/v1/chat/completions", chatBodyForCircuit(model, false))
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s, want the next probe to be let through", response.StatusCode, body)
	}
}

// One connection's panic leaves the others, and the listener, as they were.
func TestAConnectionThatPanicsLeavesTheOthersAlone(t *testing.T) {
	listener := newPipeTestListener()
	ctx, stop := context.WithCancel(t.Context())
	started, release := make(chan struct{}), make(chan struct{})
	served := make(chan error, 1)
	var connections atomic.Int32
	go func() {
		served <- serveWithDrain(ctx, listener, func(_ context.Context, conn net.Conn) {
			switch connections.Add(1) {
			case 2:
				panic(panicText)
			case 3:
				return
			}
			close(started)
			<-release
			_, _ = io.WriteString(conn, "done")
		}, time.Hour, time.Hour)
	}()
	open := func() net.Conn {
		client, server := net.Pipe()
		listener.conns <- server
		return client
	}
	first := open()
	<-started
	if rest, err := io.ReadAll(open()); err != nil || len(rest) != 0 {
		t.Fatalf("the connection that panicked answered %q (%v), want it closed", rest, err)
	}
	// The end of a connection is outside of every request.
	closing := make(chan struct{})
	listener.conns <- panicsInClose{newScriptedConn("", nil), closing}
	<-closing
	close(release)
	if rest, err := io.ReadAll(first); err != nil || string(rest) != "done" {
		t.Fatalf("the other connection answered %q (%v)", rest, err)
	}
	stop()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

type panicsInClose struct {
	net.Conn
	closing chan struct{}
}

func (c panicsInClose) Close() error {
	defer close(c.closing)
	panic(panicText)
}

// A panel goes on without the member that panicked, wherever that was, and every
// hold has one end.
func TestAPanelMemberThatPanicsIsAMemberThatFailed(t *testing.T) {
	isolateSettlementRetries(t)
	config := fusionConfig{AnalysisModels: []string{"model/ok", "model/bad"}}
	request := func() *types.OpenAIChatRequest {
		return &types.OpenAIChatRequest{Model: "trustedrouter/synth", Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hello"}}}
	}
	t.Run("provider", func(t *testing.T) {
		ledger := &holdLedger{}
		panel, err := runFusionPanel(t.Context(), &panickingLLM{models: map[string]bool{"model/bad": true}}, request(), config, ledger.gateway(t), nil, "bearer", "panel", "rlog_panel")
		if err != nil || len(panel) != 2 || panel[0].Result.Text != "Hello world" || panel[1].Result.FinishReason != "error" {
			t.Fatalf("panel=%+v err=%v", panel, err)
		}
		ledger.wantCalls(t, 2, 1, 1)
	})
	t.Run("settlement", func(t *testing.T) {
		ledger := &holdLedger{}
		queue := isolateSettlementRetries(t)
		panel, err := runFusionPanel(t.Context(), allModels(), request(), config, panickingGateway(t, ledger, "/internal/gateway/settle", 1), nil, "bearer", "panel", "rlog_panel")
		if err != nil || len(panel) != 2 || panel[0].Result.Text != "Hello world" || panel[1].Result.Text != "Hello world" {
			t.Fatalf("panel=%+v err=%v, want both answers", panel, err)
		}
		ledger.wantCalls(t, 2, 2, 0)
		if len(queue.jobs) != 0 {
			t.Fatalf("%d settlements wait for a retry, want none: it was sent again at once", len(queue.jobs))
		}
	})
	t.Run("event", func(t *testing.T) {
		ledger := &holdLedger{}
		stream := &panicsOn{text: `"panel.done"`}
		panel, err := runFusionPanelObserved(t.Context(), allModels(), request(), config, ledger.gateway(t), nil, "bearer", "panel", "rlog_panel", stream, 0, nil)
		if err != nil || len(panel) != 2 || panel[0].Result.Text != "Hello world" || panel[1].Result.Text != "Hello world" {
			t.Fatalf("panel=%+v err=%v, want both answers, which were charged for", panel, err)
		}
		ledger.wantCalls(t, 2, 2, 0)
	})
	t.Run("start", func(t *testing.T) {
		ledger := &holdLedger{}
		stream := &panicsOn{text: `"panel.started"`}
		if panel, err := runFusionPanelObserved(t.Context(), allModels(), request(), config, ledger.gateway(t), nil, "bearer", "panel", "rlog_panel", stream, 0, nil); err == nil {
			t.Fatalf("panel=%+v, want none", panel)
		}
		ledger.wantCalls(t, 2, 0, 2)
	})
	t.Run("admission", func(t *testing.T) {
		ledger := &holdLedger{}
		_, err := runFusionPanel(t.Context(), allModels(), request(), config, panickingGateway(t, ledger, "/internal/gateway/authorize", 1), nil, "bearer", "panel", "rlog_panel")
		if err == nil {
			t.Fatal("a panel that could not be admitted ran")
		}
		ledger.wantCalls(t, 1, 0, 1)
	})
	t.Run("refund of an admission", func(t *testing.T) {
		ledger := &holdLedger{}
		var refunds atomic.Int32
		plane := ledger.transport(t)
		gateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/internal/gateway/refund":
				if refunds.Add(1) == 1 {
					panic(panicText)
				}
			case "/internal/gateway/authorize":
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), `"model/bad"`) {
					return &http.Response{StatusCode: 402, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"no credits","type":"insufficient_credits"}}`)), Request: r}, nil
				}
				r.Body = io.NopCloser(strings.NewReader(string(raw)))
			}
			return plane(r)
		})})
		three := fusionConfig{AnalysisModels: []string{"model/ok", "model/too", "model/bad"}}
		if _, err := runFusionPanel(t.Context(), allModels(), request(), three, gateway, nil, "bearer", "panel", "rlog_panel"); err == nil {
			t.Fatal("a panel that could not be admitted ran")
		}
		ledger.wantCalls(t, 2, 0, 1)
	})
}

// allModels answers every model, and keeps nothing that two members could share.
func allModels() llm.Client { return &panickingLLM{models: map[string]bool{}} }

// panicsOn panics in each write that holds text.
type panicsOn struct{ text string }

func (w *panicsOn) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.text) {
		panic(panicText)
	}
	return len(p), nil
}

// A hold that the authorize gave is given back when what follows it panics, before the
// caller has it.
func TestAnAuthorizedCallThatPanicsGivesItsHoldBack(t *testing.T) {
	ledger := &holdLedger{}
	plane := ledger.transport(t)
	gateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		response, err := plane(r)
		if r.URL.Path == "/internal/gateway/authorize" {
			raw, _ := io.ReadAll(response.Body)
			response.Body = io.NopCloser(strings.NewReader(strings.Replace(string(raw), `"usage_type":"Credits","limit_usage_type"`, `"byok_encrypted_secret":{"algorithm":"`+byokcache.AlgorithmV2+`"},"usage_type":"BYOK","limit_usage_type"`, 1)))
		}
		return response, err
	})})
	var failure error
	func() {
		defer panicguard.Catch("test", "", func(err error) { failure = err })
		keys := byokcache.New(byokcache.Options{Now: func() time.Time { panic(panicText) }})
		_, _, _ = authorizeFusionCall(t.Context(), &types.OpenAIChatRequest{Model: "openai/gpt-4o-mini", Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}}}, gateway, keys, "bearer", "fusion.panel", "id")
	}()
	if failure == nil {
		t.Fatal("resolving the key did not panic")
	}
	ledger.wantCalls(t, 1, 0, 1)
}

// A settle that panicked may have been sent: it is asked again, not given up.
func TestASettlementRetryThatPanicsIsRetried(t *testing.T) {
	onTestClock(testASettlementRetryThatPanicsIsRetried)(t)
}

func testASettlementRetryThatPanicsIsRetried(t *testing.T) {
	queue := isolateSettlementRetries(t)
	queue.maxAttempts = 3
	ledger := &holdLedger{}
	gateway := panickingGateway(t, ledger, "/internal/gateway/settle", 2*3) // each sends it three times
	if status, body := postChat(t, gateway, &fakeStreamingLLM{}, `{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`); status != 200 {
		t.Fatalf("status=%d body=%s", status, body)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if len(queue.jobs) != 1 {
			t.Fatalf("attempt %d: %d settlements wait, want one", attempt, len(queue.jobs))
		}
		queue.process(t.Context(), <-queue.jobs)
	}
	ledger.wantCalls(t, 1, 1, 0)
	if len(queue.jobs) != 0 {
		t.Fatalf("%d settlements still wait", len(queue.jobs))
	}
}

// While a settle waits for its retry nobody gives the hold back, even if the one that
// panicked had not got to the router.
func TestASettleThatPanicsKeepsItsHold(t *testing.T) {
	queue, ledger := isolateSettlementRetries(t), &holdLedger{}
	gateway := ledger.gateway(t)
	authorization, err := gateway.AuthorizeWithRoute(t.Context(), "bearer", &types.OpenAIChatRequest{Model: "openai/gpt-4o-mini", Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hi"}}}, "chat.completions")
	if err != nil {
		t.Fatal(err)
	}
	result, err := queue.trackInflight(settlementRetryJob{authorization: authorization}, func() (*trustedrouter.SettleResult, error) { panic(panicText) })
	if result != nil || err == nil {
		t.Fatalf("result=%+v err=%v, want a failure", result, err)
	}
	refundUnclosedHold(t.Context(), gateway, authorization, "chat.completions", time.Now(), nil)
	ledger.wantCalls(t, 1, 0, 0)
}

// The end of a request asks who sent it. A panic there is reported too.
func TestThePanicOfARequestsEndIsReported(t *testing.T) {
	ledger := &holdLedger{}
	conn := newScriptedConn(wirePost("/v1/chat/completions", `{"model":"openai/gpt-4o-mini","messages":"hi"}`), nil)
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, panickingGateway(t, ledger, "/internal/gateway/validate", 1), nil)
	if response, body := readRawHTTPResponse(t, conn.writes.Bytes()); response.StatusCode != 400 {
		t.Fatalf("status=%d body=%s, want the answer it already had", response.StatusCode, body)
	}
	if fault := ledger.fault(t); fault["where"] != "request_end" {
		t.Fatalf("the control plane was told %v", fault)
	}
}

// The status of an answer that has begun says 200, whatever ends it, so the client must
// see that the end is missing.
func TestAPanicInsideAnAnswerIsReported(t *testing.T) {
	isolateSettlementRetries(t)
	ledger := &holdLedger{}
	conn := &panicsAfterHead{scriptedConn: newScriptedConn(wirePost("/v1/chat/completions",
		`{"model":"openai/gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`), nil)}
	serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, ledger.gateway(t), nil)
	if fault := ledger.fault(t); fault["where"] != "request" || !strings.Contains(fmt.Sprint(fault["frames"]), "panic_guard_test.go:") {
		t.Fatalf("the control plane was told %v", fault)
	}
	if answer := conn.writes.String(); !strings.HasPrefix(answer, "HTTP/1.1 200 ") || strings.HasSuffix(answer, "0\r\n\r\n") {
		t.Fatalf("answer=%q, want it cut off", answer)
	}
}

// A sealed read that panics after its head says no more to the control plane than one
// that ends there. An ordinary read says where.
func TestASealedReadThatPanicsAddsNoCall(t *testing.T) {
	store := newRouteBatchStore()
	service := serveRouteBatches(t, store)
	job := plantSealedRouteJob(t, store, "owner-key", 1)
	ordinary, apiErr := service.Create(t.Context(), "owner-key",
		[]byte(`{"endpoint":"/v1/chat/completions","model":"test-model","requests":[{"custom_id":"one","body":{"messages":[{"role":"user","content":"hello"}]}}]}`))
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	read := func(id, headers string) *holdLedger {
		ledger := &holdLedger{}
		conn := &panicsAfterHead{scriptedConn: newScriptedConn("GET /api/beta/batches/"+id+" HTTP/1.1\r\nAuthorization: Bearer owner-key\r\n"+headers+"\r\n", nil)}
		serveOne(t.Context(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, ledger.gateway(t), nil)
		if !conn.panicked || !strings.HasPrefix(conn.writes.String(), "HTTP/1.1 200 ") {
			t.Fatalf("answer=%q, want one that panicked after its head", conn.writes.String())
		}
		return ledger
	}
	sealed := read(job.batch.ID, "TR-Sealed-Header: "+job.headers.Header+"\r\nTR-Sealed-Enc: "+job.headers.Enc+"\r\n")
	if calls := sealed.validated(); calls != 0 {
		t.Fatalf("%d calls for a sealed read, want none", calls)
	}
	read(ordinary.ID, "").fault(t)

	// A read that failed is looked up once. If that panics it is not asked again.
	refused := &holdLedger{}
	conn := newScriptedConn("GET /api/beta/batches/"+ordinary.ID+" HTTP/1.1\r\nAuthorization: Bearer owner-key\r\nTR-Sealed-Enc: x\r\n\r\n", nil)
	serveOne(t.Context(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, panickingGateway(t, refused, "/internal/gateway/validate", 1), nil)
	if calls := refused.validated(); calls != 0 || !strings.HasPrefix(conn.writes.String(), "HTTP/1.1 404 ") {
		t.Fatalf("%d more calls for a sealed read that failed, answer=%q", calls, conn.writes.String())
	}
}

// panicsAfterHead panics in its second write, and then works.
type panicsAfterHead struct {
	*scriptedConn
	wrote, panicked bool
}

func (c *panicsAfterHead) Write(p []byte) (int, error) {
	if c.wrote && !c.panicked {
		c.panicked = true
		panic(panicText)
	}
	c.wrote = true
	return c.scriptedConn.Write(p)
}

// What runs beside the handler ends its stream as a failed write or heartbeat does.
func TestWhatRunsBesideAStreamCatchesItsPanics(t *testing.T) {
	t.Run("heartbeat", func(t *testing.T) {
		signer, err := receipt.NewSigner()
		if err != nil {
			t.Fatal(err)
		}
		canceled, asked := false, false
		gateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			asked = r.URL.Path == trustedrouter.HeartbeatPath
			panic(panicText)
		})})
		gateway.ConfigureStageDBoot(signer)
		c := &stageDController{
			auth: &trustedrouter.Authorization{AuthorizationID: "auth_1"}, cancel: func() { canceled = true },
			gateway: gateway, ctx: t.Context(), config: stageDConfig{heartbeatBudget: time.Minute},
		}
		c.heartbeatIfIdle()
		if !asked || !canceled || !c.heartbeatLost || !c.mu.TryLock() {
			t.Fatalf("asked=%t canceled=%t lost=%t, want the stream ended and the meter free", asked, canceled, c.heartbeatLost)
		}
	})
	t.Run("disconnect", onTestClock(func(t *testing.T) {
		old, questions := clientConnected, 0
		defer func() { clientConnected = old }()
		clientConnected = func(io.Writer) (bool, error) {
			if questions++; questions == 2 {
				panic(panicText)
			}
			return true, nil
		}
		gone := clientDisconnect(t.Context(), nil)
		time.Sleep(time.Hour)
		synctest.Wait()
		select {
		case <-gone:
			t.Fatal("the client counts as gone")
		default:
		}
		if questions != 2 {
			t.Fatalf("asked %d times, want 2", questions)
		}
	}))
	t.Run("keepalive", onTestClock(func(t *testing.T) {
		failed := make(chan error, 1)
		_, stop := startSSEKeepalive(t.Context(), &panicsOn{text: "keepalive"}, time.Second, func(err error) { failed <- err })
		if err := <-failed; err.Error() != "internal error" {
			t.Fatal(err)
		}
		stop()
	}))
	t.Run("flush", onTestClock(func(t *testing.T) {
		w := newSSEBatchWriter(&panicsOn{text: `"content":"b"`})
		if _, err := io.WriteString(w, contentEvent("a")+contentEvent("b")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		if _, err := io.WriteString(w, contentEvent("c")); err == nil || err.Error() != "internal error" {
			t.Fatalf("err=%v, want that of the flush", err)
		}
	}))
}

type panickingSearch struct{}

func (panickingSearch) Search(context.Context, string, websearch.SearchOptions) (websearch.Result, error) {
	panic(panicText)
}

func TestASearchThatPanicsIsASearchThatFailed(t *testing.T) {
	_, _, _, _, _, err := runPlannedWebSearch(t.Context(), []plannedWebSearch{{Query: "a"}, {Query: "b"}}, &types.ResponseWebSearchConfig{Engine: "exa", MaxResults: 1, MaxCalls: 2}, panickingSearch{}, nil)
	if err == nil || strings.Contains(err.Error(), panicText) {
		t.Fatalf("err=%v", err)
	}
}

// unguardedStarts are the goroutines and timers of this package that do no work for a
// request, or only wait, or guard each step: how many a function starts, and why they
// need no more. Anything that reads what a caller or a provider sent, or that writes to
// one, defers panicguard.Catch.
var unguardedStarts = map[string]struct {
	starts int
	why    string
}{
	"cancelOnClientDisconnect":              {1, "waits"},
	"answerContext":                         {1, "cancels"},
	"serveWithDrainClock":                   {2, "wait"},
	"startCadenceLocked":                    {1, "each heartbeat guards itself"},
	"startProviderInvocation":               {1, "invokeProviderStream guards itself"},
	"runAuthorizedFusionCallAttempt":        {1, "invokeProviderStream guards itself"},
	"invokeProviderStream":                  {1, "closes a pipe"},
	"startDesignWorker":                     {1, "each step is guarded"},
	"Start":                                 {2, "each step is guarded"},
	"deferUntilDue":                         {1, "waits"},
	"startProviderCircuitStats":             {1, "counts"},
	"execute":                               {1, "writes a request of our own to a pipe"},
	"main":                                  {1, "starts the process's own loops"},
	"startHealthListener":                   {1, "net/http recovers in each request"},
	"maybeStartAttestSidecar":               {1, "waits for a child"},
	"startGrowthAttempts":                   {1, "sends the attempts"},
	"initializeReceiptSignerWithSpendLease": {1, "mints the receipts' attestation"},
	"initializeSpeculation":                 {1, "has a recover of its own"},
	"startSealingDrain":                     {1, "asks the control plane whether to drain"},
	"startSealedCustodyWithMode":            {1, "the custody manager has recovers of its own"},
	"startSealedShadowReports":              {2, "have recovers of their own"},
	"newShadowClosing":                      {1, "closes"},
}

// starting returns what a go statement or a timer runs, or nil.
func starting(node ast.Node) ast.Expr {
	switch node := node.(type) {
	case *ast.GoStmt:
		return node.Call.Fun
	case *ast.CallExpr:
		if function, ok := node.Fun.(*ast.SelectorExpr); ok && function.Sel.Name == "AfterFunc" {
			return node.Args[len(node.Args)-1]
		}
	}
	return nil
}

// cannotPanic is whether a statement may come before the guard: a defer, a variable, a
// name for a function, or the taking of a lock. A panic in anything else goes past it.
func cannotPanic(statement ast.Stmt) bool {
	switch statement := statement.(type) {
	case *ast.DeferStmt, *ast.DeclStmt:
		return true
	case *ast.AssignStmt:
		for _, value := range statement.Rhs {
			if _, ok := value.(*ast.FuncLit); !ok {
				return false
			}
		}
		return true
	case *ast.ExprStmt:
		call, ok := statement.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		function, ok := call.Fun.(*ast.SelectorExpr)
		return ok && function.Sel.Name == "Lock" && len(call.Args) == 0
	}
	return false
}

func TestWhateverARequestStartsCatchesItsPanics(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	starts := map[string]int{}
	places := map[string][]string{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		called := func(call *ast.CallExpr) string {
			switch function := call.Fun.(type) {
			case *ast.Ident:
				return function.Name
			case *ast.SelectorExpr:
				if from, ok := function.X.(*ast.Ident); ok {
					return from.Name + "." + function.Sel.Name
				}
			}
			return ""
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				work := starting(node)
				if work == nil {
					return true
				}
				if named, ok := work.(*ast.Ident); ok && named.Name == "invokeProviderStream" {
					return true // it defers its own
				}
				if literal, ok := work.(*ast.FuncLit); ok {
					for _, statement := range literal.Body.List {
						if !cannotPanic(statement) {
							break
						}
						if deferred, ok := statement.(*ast.DeferStmt); ok && called(deferred.Call) == "panicguard.Catch" {
							return true
						}
					}
				}
				starts[function.Name.Name]++
				places[function.Name.Name] = append(places[function.Name.Name], set.Position(node.Pos()).String())
				return true
			})
		}
	}
	for name, n := range starts {
		if known := unguardedStarts[name]; known.starts != n {
			t.Errorf("%s starts %d goroutines or timers without panicguard.Catch (%s), want %d: one panic there stops the gateway", name, n, strings.Join(places[name], ", "), known.starts)
		}
	}
	for name := range unguardedStarts {
		if starts[name] == 0 {
			t.Errorf("%s starts nothing unguarded: take it off the list", name)
		}
	}
}

// A charge goes with an answer. The settle of an answer that panics on its way is sent
// again, and the client gets what it pays for.
func TestTheSettleOfADecisionThatPanicsIsSentAgain(t *testing.T) {
	onTestClock(func(t *testing.T) {
		queue, ledger := isolateSettlementRetries(t), &holdLedger{}
		plane := ledger.transport(t)
		backend := &usageScriptedLLM{replies: []string{goodNative, goodNative}, inputTokens: 400}
		status, raw := rawDecide(t.Context(), backend, panicsAt(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
			response, err := plane(r)
			if err == nil && r.URL.Path == "/internal/gateway/authorize" {
				response.Body = io.NopCloser(strings.NewReader(`{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"openai/gpt-oss-20b","endpoint_id":"e@p/prepaid","provider":"deepinfra","upstream_model":"gpt-oss-20b","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`))
			}
			return response, err
		}), "/internal/gateway/settle", 1), nativeBody)
		if status != 200 || backend.calls != 1 || len(queue.jobs) != 0 {
			t.Fatalf("status=%d provider calls=%d waiting=%d\n%s", status, backend.calls, len(queue.jobs), raw)
		}
		ledger.wantCalls(t, 1, 1, 0)
	})(t)
}

// panicsAfterItsUsage is an adapter with a defect that shows once the provider has said
// what the answer uses.
type panicsAfterItsUsage struct{}

func (panicsAfterItsUsage) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	_, _ = io.WriteString(out, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":9,\"output_tokens\":1}}}\n\n"+
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"half\"}}\n\n")
	panic(panicText)
}

// An orchestration pays for the tokens of a provider that broke off. It does not when
// this code did: nobody got the answer.
func TestAnAnswerLostToAPanicIsNotCharged(t *testing.T) {
	for _, route := range []string{"fusion.final", "fusion.panel", "advisor.final", "chat.completions"} {
		t.Run(route, func(t *testing.T) {
			queue, ledger := isolateSettlementRetries(t), &holdLedger{}
			request := &types.OpenAIChatRequest{Model: "model/one", Messages: []types.OpenAIChatMessage{{Role: "user", Content: "hello"}}}
			if call, err := runFusionCall(t.Context(), panicsAfterItsUsage{}, request, ledger.gateway(t), nil, "bearer", route, "key", "rlog_lost", nil, false); err == nil {
				t.Fatalf("call=%+v, want a failure", call)
			}
			ledger.wantCalls(t, 1, 0, 1)
			if len(queue.jobs) != 0 {
				t.Fatalf("%d settlements wait", len(queue.jobs))
			}
		})
	}
}

type panicsOnceOnMarshal struct{ done atomic.Bool }

func (p *panicsOnceOnMarshal) MarshalJSON() ([]byte, error) {
	if !p.done.Swap(true) {
		panic(panicText)
	}
	return []byte("1"), nil
}

// A refund that panics, before it is sent or on its way, is asked again like one that
// failed.
func TestARefundThatPanicsIsAskedAgain(t *testing.T) {
	for name, metadata := range map[string]map[string]any{"on its way": nil, "before": {"defect": &panicsOnceOnMarshal{}}} {
		t.Run(name, func(t *testing.T) {
			queue, ledger := isolateSettlementRetries(t), &holdLedger{}
			gateway := ledger.gateway(t)
			if metadata == nil {
				gateway = panickingGateway(t, ledger, "/internal/gateway/refund", 1)
			}
			authorization := &trustedrouter.Authorization{AuthorizationID: "auth_1", Model: "model/one"}
			if result := refundFailedStream(t.Context(), gateway, authorization, "rlog_00112233445566778899aabbccddeeff", 503, "heartbeat_unavailable", 1, metadata); result != nil {
				t.Fatalf("result=%+v, want none", result)
			}
			if len(queue.jobs) != 1 {
				t.Fatalf("%d refunds wait, want one", len(queue.jobs))
			}
			queue.process(t.Context(), <-queue.jobs)
			ledger.wantCalls(t, 0, 0, 1)
		})
	}
}

func TestADeliveryOfAttemptsThatPanicsIsRepeated(t *testing.T) {
	onTestClock(func(t *testing.T) {
		s := &attemptStream{source: attemptDigest("source"), queue: make(chan trustedrouter.GrowthFrame, 1)}
		closing := make(chan struct{})
		s.queue <- trustedrouter.GrowthFrame{Attempt: "id", At: time.Now().UnixMilli()}
		var sent []string
		s.run(t.Context(), func(_ context.Context, frames []trustedrouter.GrowthFrame, _ *trustedrouter.GrowthDelivery) error {
			for _, frame := range frames {
				sent = append(sent, frame.Attempt)
				if len(sent) == 1 {
					close(closing)
					panic(panicText)
				}
			}
			return nil
		}, closing)
		if !slices.Equal(sent, []string{"id", "id"}) || s.delivered.Load() != 1 {
			t.Fatalf("sent=%v delivered=%d", sent, s.delivered.Load())
		}
	})(t)
}

// A panic can come between the parts of any write. Whatever it cuts off, no other
// answer follows on that connection: a client would read it as the rest of the first.
func TestNoAnswerFollowsOneThatAPanicCutOff(t *testing.T) {
	isolateSettlementRetries(t)
	const ask, input = `"messages":[{"role":"user","content":"compare options"}]}`, `"input":"compare options"}`
	for _, tt := range []struct{ name, path, body string }{
		{"chat", "/v1/chat/completions", `{"stream":true,` + runModel + ask},
		{"chat whole", "/v1/chat/completions", `{` + runModel + ask},
		{"chat selector", "/v1/chat/completions", `{"stream":true,` + runSelector + ask},
		{"messages", "/v1/messages", `{"stream":true,"max_tokens":9,` + runModel + ask},
		{"responses", "/v1/responses", `{"stream":true,` + runModel + input},
		{"responses selector", "/v1/responses", `{"stream":true,` + runSelector + input},
		{"responses synth", "/v1/responses", `{"stream":true,` + runSynth + input},
		{"responses mapreduce", "/v1/responses", `{"stream":true,` + runMapped + input},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for at := int32(1); ; at++ {
				var writes atomic.Int32
				answers := runRequestsFor(t, func([]byte) error {
					if writes.Add(1) == at {
						panic(panicText)
					}
					return nil
				}, &runPlane{}, &runProvider{}, tt.path, tt.body, tt.body)
				wire := bufio.NewReader(strings.NewReader(answers))
				for {
					if _, err := wire.Peek(1); err != nil {
						break
					}
					response, err := http.ReadResponse(wire, nil)
					if err != nil {
						break // cut off in its head, and nothing follows
					}
					body, err := io.ReadAll(response.Body)
					if strings.Contains(string(body), "HTTP/1.1 ") {
						t.Fatalf("write %d: an answer is inside another:\n%s", at, answers)
					}
					if rest, _ := io.ReadAll(wire); err != nil && len(rest) != 0 {
						t.Fatalf("write %d: an answer that was cut off (%v) is followed by %q", at, err, rest)
					} else {
						wire = bufio.NewReader(strings.NewReader(string(rest)))
					}
				}
				if writes.Load() < at {
					if strings.Count(answers, "HTTP/1.1 200 ") != 2 {
						t.Fatalf("without a panic:\n%s", answers)
					}
					return
				}
			}
		})
	}
}
