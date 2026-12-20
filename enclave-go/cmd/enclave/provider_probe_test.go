package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/privatemode"
)

func TestHealthReportsBoundedBootProbeEvidence(t *testing.T) {
	saved := privatemodeHealth.save()
	privatemodeHealth.reset()
	t.Cleanup(func() { privatemodeHealth.restore(saved) })

	var initial bytes.Buffer
	writeHealthResponse(&initial, false, time.Now())
	_, initialBody := readRawHTTPResponse(t, initial.Bytes())
	if string(initialBody) != `{"status":"ok"}` {
		t.Fatalf("unconfigured health changed: %s", initialBody)
	}
	for i := 0; i < 4; i++ {
		recordPrivatemodeProbe(llm.PrivatemodeProbeResult{
			Event: "privatemode.encrypted_probe", Model: "glm-5.3", Success: true, Reason: "ok",
			InputTokens: 21, OutputTokens: 4,
		})
	}
	for i := 0; i < 2; i++ {
		var out bytes.Buffer
		writeHealthResponse(&out, false, time.Now())
		_, body := readRawHTTPResponse(t, out.Bytes())
		var result struct {
			Status string                       `json:"status"`
			Probes []llm.PrivatemodeProbeResult `json:"privatemode_probes"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		if result.Status != "ok" || len(result.Probes) != 3 || !result.Probes[0].Success {
			t.Fatalf("unexpected health metadata: %s", body)
		}
	}
}

func TestHealthReportsPrivatemodeReleaseStatusAndLastCheck(t *testing.T) {
	saved := privatemodeHealth.save()
	privatemodeHealth.reset()
	t.Cleanup(func() { privatemodeHealth.restore(saved) })

	for _, want := range []privatemode.ReleaseStatus{
		privatemode.CompiledReleaseStatus(),
		{
			Tag:         "v1.70.0",
			SHA256:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Source:      privatemode.ReleaseSourceSigned,
			LastCheck:   "ok",
			LastCheckAt: "2026-12-20T12:00:00Z",
		},
		{
			Tag:         "v1.70.0",
			SHA256:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Source:      privatemode.ReleaseSourceSigned,
			LastCheck:   "privatemode attestations fetch failed",
			LastCheckAt: "2026-12-20T12:04:00Z",
		},
	} {
		recordPrivatemodeReleaseStatus(want)
		var out bytes.Buffer
		writeHealthResponse(&out, false, time.Now())
		_, body := readRawHTTPResponse(t, out.Bytes())
		var parsed struct {
			Status  string                     `json:"status"`
			Release *privatemode.ReleaseStatus `json:"privatemode_release"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Status != "ok" || parsed.Release == nil || *parsed.Release != want {
			t.Fatalf("got %+v (body=%s), want %+v", parsed.Release, body, want)
		}
	}

	// Verify JSON field names explicitly match privatemode_release.last_check and last_check_at.
	var rawOut bytes.Buffer
	writeHealthResponse(&rawOut, false, time.Now())
	_, rawBody := readRawHTTPResponse(t, rawOut.Bytes())
	var rawMap map[string]any
	if err := json.Unmarshal(rawBody, &rawMap); err != nil {
		t.Fatal(err)
	}
	relObj, ok := rawMap["privatemode_release"].(map[string]any)
	if !ok {
		t.Fatalf("missing privatemode_release object: %s", rawBody)
	}
	if relObj["last_check"] != "privatemode attestations fetch failed" || relObj["last_check_at"] != "2026-12-20T12:04:00Z" {
		t.Fatalf("unexpected last_check fields: %v", relObj)
	}
}

func TestPrivatemodeProbeRunnerRerunsOnSwitchAndDropsStaleResults(t *testing.T) {
	saved := privatemodeHealth.save()
	privatemodeHealth.reset()
	t.Cleanup(func() { privatemodeHealth.restore(saved) })

	var mu sync.Mutex
	calls := 0
	firstStarted := make(chan struct{})
	firstCanceled := make(chan struct{})
	secondDone := make(chan struct{})

	runner := newPrivatemodeProbeRunner(t.Context(), "synthetic-key")
	runner.probeFn = func(ctx context.Context, _ string, emit func(llm.PrivatemodeProbeResult)) {
		mu.Lock()
		calls++
		call := calls
		mu.Unlock()
		if call == 1 {
			emit(llm.PrivatemodeProbeResult{Event: "privatemode.encrypted_probe", Model: "old-model", Success: true, Reason: "ok"})
			close(firstStarted)
			<-ctx.Done()
			// A late stale result after switch must be ignored.
			emit(llm.PrivatemodeProbeResult{Event: "privatemode.encrypted_probe", Model: "stale-model", Success: false, Reason: "timeout_or_cancel"})
			close(firstCanceled)
			return
		}
		emit(llm.PrivatemodeProbeResult{Event: "privatemode.encrypted_probe", Model: "new-model", Success: true, Reason: "ok"})
		close(secondDone)
	}

	runner.trigger()
	<-firstStarted
	runner.trigger()
	<-firstCanceled
	<-secondDone

	got, _ := snapshotPrivatemodeHealth()
	if len(got) != 1 || got[0].Model != "new-model" {
		t.Fatalf("probe results after switch = %+v, want only new-model", got)
	}
}

func TestHealthAtomicSnapshotAndStaleGenerationCannotWriteAfterReset(t *testing.T) {
	t.Run("older generation cannot write even when probes are nil after switch", func(t *testing.T) {
		var st privatemodeHealthState
		r1 := privatemode.ReleaseStatus{Tag: "v1.69.0", SHA256: "1111", Source: privatemode.ReleaseSourceCompiled}
		r2 := privatemode.ReleaseStatus{Tag: "v1.70.0", SHA256: "2222", Source: privatemode.ReleaseSourceSigned}

		gen1 := st.recordRelease(r1, true)
		if !st.recordProbe(gen1, llm.PrivatemodeProbeResult{Model: "v1.69.0", Success: true, Reason: "ok"}) {
			t.Fatal("gen1 probe failed to record")
		}

		// Switch to r2: clears probes to nil and advances generation in one lock.
		gen2 := st.recordRelease(r2, true)
		if gen2 <= gen1 {
			t.Fatalf("generation did not advance: gen1=%d gen2=%d", gen1, gen2)
		}

		// A paused gen1 probe attempting to write while probes == nil MUST fail!
		if st.recordProbe(gen1, llm.PrivatemodeProbeResult{Model: "v1.69.0-stale", Success: true, Reason: "ok"}) {
			t.Fatal("stale generation wrote into empty probe slice after release switch")
		}
		probes, rel := st.snapshot()
		if len(probes) != 0 || rel == nil || *rel != r2 {
			t.Fatalf("snapshot after stale write = probes=%+v rel=%+v, want empty probes and r2", probes, rel)
		}

		// Updating last_check without switching (clearProbes=false) preserves probes of gen2.
		if !st.recordProbe(gen2, llm.PrivatemodeProbeResult{Model: "v1.70.0", Success: true, Reason: "ok"}) {
			t.Fatal("gen2 probe failed to record")
		}
		r2Updated := r2
		r2Updated.LastCheck = "privatemode attestations fetch failed"
		r2Updated.LastCheckAt = "2026-12-20T12:10:00Z"
		st.recordRelease(r2Updated, false)
		probes, rel = st.snapshot()
		if len(probes) != 1 || probes[0].Model != "v1.70.0" || rel == nil || *rel != r2Updated {
			t.Fatalf("non-switch status update disturbed probes: probes=%+v rel=%+v", probes, rel)
		}
	})

	t.Run("concurrent readers never observe mismatched release and probes", func(t *testing.T) {
		var st privatemodeHealthState
		stopReaders := make(chan struct{})
		errCh := make(chan error, 4)

		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stopReaders:
						return
					default:
						probes, rel := st.snapshot()
						if rel == nil {
							continue
						}
						for _, p := range probes {
							if p.Model != rel.Tag {
								select {
								case errCh <- fmt.Errorf("mismatched health snapshot: release=%s probe=%s", rel.Tag, p.Model):
								default:
								}
								return
							}
						}
					}
				}
			}()
		}

		for i := range 200 {
			tag := fmt.Sprintf("v1.%d.0", 70+i)
			rel := privatemode.ReleaseStatus{Tag: tag, SHA256: fmt.Sprintf("%064x", i), Source: privatemode.ReleaseSourceSigned}
			gen := st.recordRelease(rel, true)
			// Simulate concurrent stale probe from previous generation alongside current generation.
			var pwg sync.WaitGroup
			pwg.Add(2)
			go func(oldGen uint64, oldTag string) {
				defer pwg.Done()
				st.recordProbe(oldGen, llm.PrivatemodeProbeResult{Model: oldTag, Success: true, Reason: "ok"})
			}(gen-1, fmt.Sprintf("v1.%d.0", 69+i))
			go func(curGen uint64, curTag string) {
				defer pwg.Done()
				st.recordProbe(curGen, llm.PrivatemodeProbeResult{Model: curTag, Success: true, Reason: "ok"})
			}(gen, tag)
			pwg.Wait()
		}

		close(stopReaders)
		wg.Wait()
		select {
		case err := <-errCh:
			t.Fatal(err)
		default:
		}
	})
}

type pipeTestListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeTestListener() *pipeTestListener {
	return &pipeTestListener{
		conns:  make(chan net.Conn, 4),
		closed: make(chan struct{}),
	}
}

func (l *pipeTestListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeTestListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeTestListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}

func TestPrivatemodeProxiesOutliveSignalDuringGraceAndStopWhenGraceEnds(t *testing.T) {
	t.Run("active request uses live proxy during grace and stops proxy immediately on completion", func(t *testing.T) {
		signalCtx, cancelSignal := context.WithCancel(context.Background())
		life := newPrivatemodeLifecycle(signalCtx)
		proxyStopped := make(chan struct{})
		go func() {
			defer close(life.done)
			<-life.proxyCtx.Done()
			close(proxyStopped)
		}()

		ln := newPipeTestListener()
		handlerStarted := make(chan struct{})
		allowHandlerFinish := make(chan struct{})
		graceArmed := make(chan struct{}, 1)
		graceCh := make(chan time.Time, 1)

		serveDone := make(chan error, 1)
		go func() {
			serveDone <- serveWithDrainClock(
				withOnGraceEnd(signalCtx, life.stop),
				ln,
				func(requestContext context.Context, conn net.Conn) {
					defer conn.Close()
					close(handlerStarted)
					<-allowHandlerFinish
					if requestContext.Err() != nil {
						t.Error("request context canceled before grace ended")
					}
					if life.proxyCtx.Err() != nil {
						t.Error("privatemode proxy context canceled before in-flight request finished")
					}
				},
				90*time.Second,
				10*time.Second,
				func(d time.Duration) <-chan time.Time {
					if d == 90*time.Second {
						graceArmed <- struct{}{}
						return graceCh
					}
					return make(chan time.Time)
				},
				life.stop,
			)
		}()

		c1, c2 := net.Pipe()
		defer c1.Close()
		ln.conns <- c2
		<-handlerStarted

		// SIGTERM arrives -> enter shutdown drain grace period.
		cancelSignal()
		<-graceArmed

		// Proxy MUST still be alive while request handler is running during grace.
		if life.proxyCtx.Err() != nil {
			t.Fatal("proxy stopped immediately on SIGTERM instead of outliving signal during grace")
		}

		// Request finishes cleanly -> grace ends immediately, proxy stops immediately without waiting for 90s!
		close(allowHandlerFinish)
		if err := <-serveDone; err != nil {
			t.Fatalf("serveWithDrainClock: %v", err)
		}
		life.stopAndWait()
		select {
		case <-proxyStopped:
		default:
			t.Fatal("proxy was not stopped when grace ended")
		}
	})

	t.Run("stuck request keeps proxy alive until grace expires then stops proxy in parallel with cleanup", func(t *testing.T) {
		signalCtx, cancelSignal := context.WithCancel(context.Background())
		life := newPrivatemodeLifecycle(signalCtx)
		proxyStopped := make(chan struct{})
		go func() {
			defer close(life.done)
			<-life.proxyCtx.Done()
			close(proxyStopped)
		}()

		ln := newPipeTestListener()
		handlerStarted := make(chan struct{})
		handlerCanceled := make(chan struct{})
		allowHandlerExit := make(chan struct{})
		graceArmed := make(chan struct{}, 1)
		graceCh := make(chan time.Time, 1)
		cleanupArmed := make(chan struct{}, 1)

		serveDone := make(chan error, 1)
		go func() {
			serveDone <- serveWithDrainClock(
				withOnGraceEnd(signalCtx, life.stop),
				ln,
				func(requestContext context.Context, conn net.Conn) {
					defer conn.Close()
					close(handlerStarted)
					<-requestContext.Done()
					close(handlerCanceled)
					<-allowHandlerExit
				},
				90*time.Second,
				10*time.Second,
				func(d time.Duration) <-chan time.Time {
					if d == 90*time.Second {
						graceArmed <- struct{}{}
						return graceCh
					}
					cleanupArmed <- struct{}{}
					return make(chan time.Time)
				},
				life.stop,
			)
		}()

		c1, c2 := net.Pipe()
		defer c1.Close()
		ln.conns <- c2
		<-handlerStarted

		// SIGTERM arrives -> proxy stays alive while grace timer has not fired.
		cancelSignal()
		<-graceArmed
		if life.proxyCtx.Err() != nil {
			t.Fatal("proxy stopped before grace timer fired")
		}

		// Grace expires -> BOTH requestContext AND proxyCtx cancel immediately during cleanup!
		graceCh <- time.Time{}
		<-handlerCanceled
		<-cleanupArmed
		<-proxyStopped
		<-life.done

		close(allowHandlerExit)
		if err := <-serveDone; err != nil {
			t.Fatalf("serveWithDrainClock: %v", err)
		}
		life.stopAndWait()
	})
}

func TestPrivatemodeAutoReleaseOffSwitch(t *testing.T) {
	t.Setenv("QUILL_PRIVATEMODE_AUTO_RELEASE", "")
	if !privatemodeAutoReleaseEnabled() {
		t.Fatal("auto release should be enabled by default")
	}
	t.Setenv("QUILL_PRIVATEMODE_AUTO_RELEASE", "off")
	if privatemodeAutoReleaseEnabled() {
		t.Fatal("QUILL_PRIVATEMODE_AUTO_RELEASE=off did not disable auto release")
	}
}

func TestPrivatemodeSupervisorGoroutinePassesSignalContextAsArgument(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var mainFn *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "main" {
			mainFn = fn
			break
		}
	}
	if mainFn == nil {
		t.Fatal("main() not found in main.go")
	}

	found := false
	ast.Inspect(mainFn.Body, func(n ast.Node) bool {
		goStmt, ok := n.(*ast.GoStmt)
		if !ok {
			return true
		}
		var callsSupervise bool
		ast.Inspect(goStmt.Call, func(inner ast.Node) bool {
			sel, ok := inner.(*ast.SelectorExpr)
			if ok && sel.Sel.Name == "SuperviseWithReleases" {
				callsSupervise = true
				return false
			}
			return true
		})
		if !callsSupervise {
			return true
		}
		found = true

		fnLit, ok := goStmt.Call.Fun.(*ast.FuncLit)
		if !ok {
			t.Fatalf("SuperviseWithReleases goroutine is not a FuncLit: %T", goStmt.Call.Fun)
		}
		if len(goStmt.Call.Args) == 0 {
			t.Fatal("SuperviseWithReleases goroutine captures ctx instead of passing it as an argument")
		}
		ctxArgIdx := -1
		for i, arg := range goStmt.Call.Args {
			if id, ok := arg.(*ast.Ident); ok && id.Name == "ctx" {
				ctxArgIdx = i
				break
			}
		}
		if ctxArgIdx < 0 {
			t.Fatal("SuperviseWithReleases goroutine does not pass signal ctx as an argument")
		}
		var paramNames []string
		for _, field := range fnLit.Type.Params.List {
			for _, name := range field.Names {
				paramNames = append(paramNames, name.Name)
			}
		}
		if ctxArgIdx >= len(paramNames) {
			t.Fatalf("missing parameter name for ctx arg index %d", ctxArgIdx)
		}
		pollParam := paramNames[ctxArgIdx]

		pollFieldMatches := false
		ast.Inspect(fnLit.Body, func(inner ast.Node) bool {
			if id, ok := inner.(*ast.Ident); ok && id.Name == "ctx" && pollParam != "ctx" {
				t.Errorf("SuperviseWithReleases goroutine references outer reassigned ctx (want param %q)", pollParam)
			}
			if kv, ok := inner.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "PollContext" {
					if val, ok := kv.Value.(*ast.Ident); ok && val.Name == pollParam {
						pollFieldMatches = true
					} else {
						t.Errorf("PollContext assigned %T instead of goroutine param %q", kv.Value, pollParam)
					}
				}
			}
			return true
		})
		if !pollFieldMatches {
			t.Errorf("SuperviseWithReleases did not wire PollContext to goroutine parameter %q", pollParam)
		}
		return false
	})
	if !found {
		t.Fatal("SuperviseWithReleases goroutine not found in main()")
	}
}

func TestPrivatemodeLifecycleStopAndWaitIsBoundedAndFitsPlatformBudget(t *testing.T) {
	t.Run("stalled supervisor wait is bounded to 5s", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			life := newPrivatemodeLifecycle(context.Background())
			started := time.Now()
			life.stopAndWait()
			waited := time.Since(started)
			if waited != privatemodeShutdownWait {
				t.Fatalf("stopAndWait waited %s, want %s", waited, privatemodeShutdownWait)
			}
			if life.proxyCtx.Err() == nil {
				t.Fatal("stopAndWait did not cancel proxyCtx")
			}
		})
	})

	t.Run("supervisor finishing before 5s returns immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			life := newPrivatemodeLifecycle(context.Background())
			go func() {
				<-life.proxyCtx.Done()
				time.Sleep(time.Second)
				close(life.done)
			}()
			started := time.Now()
			life.stopAndWait()
			if waited := time.Since(started); waited != time.Second {
				t.Fatalf("stopAndWait waited %s, want 1s", waited)
			}
		})
	})

	t.Run("elapsed cancel and flush time after grace end counts toward 5s supervisor wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			life := newPrivatemodeLifecycle(context.Background())
			// Grace ends -> stop() begins supervisor shutdown concurrently with
			// forced cancellation cleanup and settlement flush.
			life.stop()
			time.Sleep(requestCancelTimeout + 3*time.Second)
			started := time.Now()
			life.stopAndWait()
			if waited := time.Since(started); waited != 0 {
				t.Fatalf("stopAndWait added %s past existing cancel+flush shutdown window, want 0s", waited)
			}
		})
	})

	t.Run("total shutdown stays inside platform stop budget", func(t *testing.T) {
		if privatemodeShutdownWait != 5*time.Second {
			t.Fatalf("privatemodeShutdownWait = %s, want 5s", privatemodeShutdownWait)
		}
		const settlementRetryFlush = 3 * time.Second
		const settlementOutboxFlush = 5 * time.Second
		if requestDrainTimeout == 90*time.Second {
			// GCP Confidential Space stop budget: 120s.
			const gcpStopBudget = 120 * time.Second
			postGrace := max(privatemodeShutdownWait, requestCancelTimeout+settlementRetryFlush+settlementOutboxFlush)
			total := requestDrainTimeout + postGrace
			if total > gcpStopBudget {
				t.Fatalf("GCP worst-case shutdown %s exceeds %s budget", total, gcpStopBudget)
			}
		} else {
			// Non-GCP (AWS Nitro / Azure ACI) stop budget: 30s (shutdown_other.go);
			// settle outbox is disabled on !cloud_gcp.
			const otherStopBudget = 30 * time.Second
			postGrace := max(privatemodeShutdownWait, requestCancelTimeout+settlementRetryFlush)
			total := requestDrainTimeout + postGrace
			if total > otherStopBudget {
				t.Fatalf("non-GCP worst-case shutdown %s exceeds %s budget", total, otherStopBudget)
			}
		}
	})
}
