//go:build llm_multi

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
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
	plane := ledger.transport(t)
	var left atomic.Int32
	left.Store(times)
	return trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == path && left.Add(-1) >= 0 {
				panic(panicText)
			}
			return plane(r)
		}),
	})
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
			if connections.Add(1) == 2 {
				panic(panicText)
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
	close(release)
	if rest, err := io.ReadAll(first); err != nil || string(rest) != "done" {
		t.Fatalf("the other connection answered %q (%v)", rest, err)
	}
	stop()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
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
		panel, err := runFusionPanel(t.Context(), &fakeStreamingLLM{}, request(), config, panickingGateway(t, ledger, "/internal/gateway/settle", 1), nil, "bearer", "panel", "rlog_panel")
		if err != nil || len(panel) != 2 {
			t.Fatalf("panel=%+v err=%v", panel, err)
		}
		if _, settles, _ := ledger.calls(); settles != 1 {
			t.Fatalf("settles=%d, want the other member settled", settles)
		}
	})
	t.Run("admission", func(t *testing.T) {
		ledger := &holdLedger{}
		_, err := runFusionPanel(t.Context(), &fakeStreamingLLM{}, request(), config, panickingGateway(t, ledger, "/internal/gateway/authorize", 1), nil, "bearer", "panel", "rlog_panel")
		if err == nil {
			t.Fatal("a panel that could not be admitted ran")
		}
		ledger.wantCalls(t, 1, 0, 1)
	})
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

// unguardedGoroutines are the goroutines of this package that do no work for a
// request or that only wait: a panic in one of them is a defect no request can reach.
// Anything that reads what a caller or a provider sent belongs behind panicguard.Catch.
var unguardedGoroutines = map[string]string{
	"clientDisconnect":                      "asks the socket whether the client is there",
	"cancelOnClientDisconnect":              "waits",
	"serveWithDrainClock":                   "waits",
	"startSSEKeepalive":                     "writes a fixed comment",
	"startCadenceLocked":                    "sends a heartbeat",
	"startProviderCircuitStats":             "counts",
	"Start":                                 "starts a loop whose steps are guarded",
	"deferUntilDue":                         "waits",
	"launchProbe":                           "asks Privatemode's fixed question",
	"execute":                               "writes a request of our own to a pipe",
	"main":                                  "starts the process's own loops",
	"startHealthListener":                   "net/http recovers in each request",
	"maybeStartAttestSidecar":               "waits for a child",
	"startGrowthAttempts":                   "sends the attempts",
	"initializeReceiptSignerWithSpendLease": "mints the receipts' attestation",
	"initializeSpeculation":                 "has a recover of its own",
	"startSealingDrain":                     "asks the control plane whether to drain",
	"startSealedCustodyWithMode":            "the custody manager has recovers of its own",
	"startSealedShadowReports":              "has a recover of its own",
}

func TestEveryGoroutineOfARequestCatchesItsPanics(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	starts := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				statement, ok := node.(*ast.GoStmt)
				if !ok {
					return true
				}
				text := string(source[set.Position(statement.Pos()).Offset:set.Position(statement.End()).Offset])
				guarded := strings.Contains(text, "defer panicguard.Catch(") || strings.Contains(text, "panicguard.Step(") ||
					strings.Contains(text, "invokeProviderStream(") // guards itself
				if guarded {
					return true
				}
				starts[function.Name.Name] = true
				if _, known := unguardedGoroutines[function.Name.Name]; !known {
					t.Errorf("%s: %s starts a goroutine without panicguard.Catch: one panic there stops the gateway", set.Position(statement.Pos()), function.Name.Name)
				}
				return true
			})
		}
	}
	for name := range unguardedGoroutines {
		if !starts[name] {
			t.Errorf("%s starts no unguarded goroutine: take it off the list", name)
		}
	}
}
