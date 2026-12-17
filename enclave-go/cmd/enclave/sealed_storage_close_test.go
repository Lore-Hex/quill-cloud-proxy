package main

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// withShadowClosing makes closing this process's closure for one test.
func withShadowClosing(t *testing.T, closing *shadowClosing) {
	t.Helper()
	previous := sealedShadowClose
	sealedShadowClose = closing
	t.Cleanup(func() { sealedShadowClose = previous })
}

// awaitedFor runs awaitSealedShadowClose and returns how long it waited.
func awaitedFor() time.Duration {
	started := time.Now()
	awaitSealedShadowClose()
	return time.Since(started)
}

// The closure's limit is the time the exit already gives the serving loop:
// its drain and the cancellation after it.
func TestSealedShadowCloseLimitIsTheDrainsOwn(t *testing.T) {
	if sealedShadowCloseLimit != requestDrainTimeout+requestCancelTimeout {
		t.Fatalf("the closure's limit is %s", sealedShadowCloseLimit)
	}
}

// main waits for the closure only after the exit's signal, only until the
// closure is done, and never past its deadline: sealedShadowCloseLimit after
// the first of the closure and main to see the signal.
func TestSealedShadowCloseIsAwaitedWithinItsLimit(t *testing.T) {
	closing := func(t *testing.T, signaled bool) *shadowClosing {
		t.Helper()
		signal, exit := context.WithCancel(context.Background())
		t.Cleanup(exit)
		if signaled {
			exit()
		}
		c := &shadowClosing{signal: signal, done: make(chan struct{})}
		withShadowClosing(t, c)
		return c
	}
	t.Run("no reporting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			withShadowClosing(t, nil)
			if waited := awaitedFor(); waited != 0 {
				t.Fatalf("waited %s", waited)
			}
		})
	})
	t.Run("no orderly exit", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := closing(t, false)
			if waited := awaitedFor(); waited != 0 || !c.deadline.IsZero() {
				t.Fatalf("waited %s, deadline %v", waited, c.deadline)
			}
		})
	})
	t.Run("closure done", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := closing(t, true)
			c.begin()
			close(c.done)
			if waited := awaitedFor(); waited != 0 {
				t.Fatalf("waited %s", waited)
			}
		})
	})
	t.Run("closure ends while main waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := closing(t, true)
			go func() {
				c.begin()
				time.Sleep(sealedShadowCloseLimit / 10)
				close(c.done)
			}()
			if waited := awaitedFor(); waited != sealedShadowCloseLimit/10 {
				t.Fatalf("waited %s", waited)
			}
		})
	})
	t.Run("closure never ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := closing(t, true)
			if waited := awaitedFor(); waited != sealedShadowCloseLimit {
				t.Fatalf("waited %s", waited)
			}
			select {
			case <-c.done:
				t.Fatal("the closure ended")
			default:
			}
		})
	})
	t.Run("closure began earlier", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := closing(t, true)
			deadline := c.begin()
			time.Sleep(sealedShadowCloseLimit / 4)
			if waited := awaitedFor(); waited != sealedShadowCloseLimit-sealedShadowCloseLimit/4 {
				t.Fatalf("waited %s", waited)
			}
			if !time.Now().Equal(deadline) {
				t.Fatalf("returned at %v, deadline %v", time.Now(), deadline)
			}
		})
	})
	t.Run("deadline passed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := closing(t, true)
			c.begin()
			time.Sleep(sealedShadowCloseLimit + time.Minute)
			if waited := awaitedFor(); waited != 0 {
				t.Fatalf("waited %s", waited)
			}
		})
	})
	t.Run("one deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c := closing(t, true)
			first := c.begin()
			time.Sleep(time.Minute)
			if again := c.begin(); !again.Equal(first) || !first.Equal(time.Now().Add(sealedShadowCloseLimit-time.Minute)) {
				t.Fatalf("deadline %v, then %v", first, again)
			}
		})
	})
}

// logLines records log lines for a test.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logLines) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

// The closure's deadline is fixed by the signal itself, however late the
// closure or main gets to it.
func TestSealedShadowCloseDeadlineIsTheSignals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signal, exit := context.WithCancel(context.Background())
		closing := newShadowClosing(signal)
		time.Sleep(time.Hour)
		exit()
		signaled := time.Now()
		time.Sleep(30 * time.Second)
		if deadline := closing.begin(); !deadline.Equal(signaled.Add(sealedShadowCloseLimit)) {
			t.Fatalf("deadline %v, signal at %v", deadline, signaled)
		}
	})
}

// run closes the facts only once the signal has come, with a context that
// ends at the closure's deadline, and then marks the closure done.
func TestSealedShadowClosureRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signal, exit := context.WithCancel(context.Background())
		closing := newShadowClosing(signal)
		var lines logLines
		var closedAt, deadline time.Time
		go closing.run(lines.logf, func(ctx context.Context) {
			closedAt = time.Now()
			deadline, _ = ctx.Deadline()
			time.Sleep(sealedShadowCloseLimit / 4)
		})
		time.Sleep(time.Hour)
		synctest.Wait()
		if !closedAt.IsZero() {
			t.Fatal("the facts were closed before the signal")
		}
		exit()
		signaled := time.Now()
		select {
		case <-closing.done:
		case <-time.After(sealedShadowCloseLimit):
			t.Fatal("the closure did not end")
		}
		if !closedAt.Equal(signaled) || !deadline.Equal(signaled.Add(sealedShadowCloseLimit)) || !time.Now().Equal(signaled.Add(sealedShadowCloseLimit/4)) {
			t.Fatalf("closed at %v with deadline %v, done at %v; signal at %v", closedAt, deadline, time.Now(), signaled)
		}
		if got := lines.all(); len(got) != 0 {
			t.Fatalf("log lines %q", got)
		}
	})
}

// A panic in reporting ends its goroutine with one fixed line, and the
// enclave goes on: the closure is still done, so main does not wait for its
// deadline.
func TestSealedShadowReportPanicsAreRecovered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var lines logLines
		hourly := make(chan struct{})
		go func() {
			defer close(hourly)
			defer recoverShadowReport(lines.logf, "hour")
			panic("a defect in reporting")
		}()
		<-hourly
		signal, exit := context.WithCancel(context.Background())
		closing := newShadowClosing(signal)
		go closing.run(lines.logf, func(context.Context) { panic("a defect in reporting") })
		exit()
		<-closing.done
		want := []string{"custody.shadow_report kind=hour outcome=panic", "custody.shadow_report kind=closed outcome=panic"}
		if got := lines.all(); !slices.Equal(got, want) {
			t.Fatalf("log lines %q", got)
		}
		withShadowClosing(t, closing)
		if waited := awaitedFor(); waited != 0 {
			t.Fatalf("main waited %s after a closure that panicked", waited)
		}
	})
}

// The wiring of shadow reporting, by name across the module's source: what
// starts it, what it starts, and where main waits for its closure.
func TestSealedShadowReportsWiringSourcePins(t *testing.T) {
	const (
		reportsFile = "cmd/enclave/sealed_custody_shadow_gcp.go"
		heldFile    = "cmd/enclave/sealed_custody_held_gcp.go"
		closeFile   = "cmd/enclave/sealed_storage_close.go"
		custodyFile = "cmd/enclave/sealed_custody_gcp.go"
		mainFile    = "cmd/enclave/main.go"
		shadowFile  = "internal/custody/manager/shadow.go"
	)
	requireAuctionGrantReferences(t, []auctionGrantReference{
		// Reporting starts in one place: the storage configuration, in shadow.
		{name: "startSealedShadowReports", file: reportsFile, function: "startSealedShadowReports"},
		{name: "startSealedShadowReports", file: heldFile, function: "configureSealedStorage"},
		{name: "ShadowFacts", file: "internal/batch/shadow_facts.go", function: "ShadowFacts"},
		{name: "ShadowFacts", file: heldFile, function: "configureSealedStorage"},
		// The publisher, its client and the bucket: made and started there only.
		{name: "ReportShadowFacts", file: shadowFile, function: "ReportShadowFacts"},
		{name: "ReportShadowFacts", file: reportsFile, function: "startSealedShadowReports"},
		{name: "PublishHourly", file: shadowFile, function: "PublishHourly"},
		{name: "PublishHourly", file: reportsFile, function: "startSealedShadowReports"},
		{name: "NewReports", file: "internal/custody/gcsdrop/reports.go", function: "NewReports"},
		{name: "NewReports", file: reportsFile, function: "startSealedShadowReports"},
		{name: "ReportBucket", file: "internal/custody/gcsdrop/reports.go", function: "package level"},
		{name: "ReportBucket", file: "internal/custody/gcsdrop/reports.go", function: "newReports"},
		// Only the closure sets closed.
		{name: "SetClosed", file: "internal/shadowfacts/shadowfacts.go", function: "SetClosed"},
		{name: "SetClosed", file: reportsFile, function: "startSealedShadowReports"},
		// The identity is pinned as custody starts, and only read, without a
		// draw, for reporting.
		{name: "PinIdentity", file: "internal/custody/manager/manager.go", function: "PinIdentity"},
		{name: "PinIdentity", file: custodyFile, function: "startSealedCustodyWithMode"},
		{name: "PinnedBootID", file: "internal/custody/manager/manager.go", function: "PinnedBootID"},
		{name: "PinnedBootID", file: reportsFile, function: "startSealedShadowReports"},
		// The closure is made and run there only; a panic in reporting is
		// recovered in its two goroutines.
		{name: "newShadowClosing", file: closeFile, function: "newShadowClosing"},
		{name: "newShadowClosing", file: reportsFile, function: "startSealedShadowReports"},
		{name: "recoverShadowReport", file: closeFile, function: "recoverShadowReport"},
		{name: "recoverShadowReport", file: closeFile, function: "run"},
		{name: "recoverShadowReport", file: reportsFile, function: "startSealedShadowReports"},
		// The closure: set by reporting, awaited by main once.
		{name: "sealedShadowClose", file: closeFile, function: "package level"},
		{name: "sealedShadowClose", file: closeFile, function: "awaitSealedShadowClose"},
		{name: "sealedShadowClose", file: reportsFile, function: "startSealedShadowReports"},
		{name: "awaitSealedShadowClose", file: closeFile, function: "awaitSealedShadowClose"},
		{name: "awaitSealedShadowClose", file: mainFile, function: "main"},
	}, "startSealedShadowReports", "ShadowFacts", "ReportShadowFacts", "PublishHourly", "NewReports",
		"ReportBucket", "SetClosed", "PinIdentity", "PinnedBootID", "newShadowClosing", "recoverShadowReport",
		"sealedShadowClose", "awaitSealedShadowClose")

	fset := token.NewFileSet()
	source := func(node ast.Node) string {
		var text strings.Builder
		if err := printer.Fprint(&text, fset, node); err != nil {
			t.Fatal(err)
		}
		return text.String()
	}
	body := func(file, name string) []ast.Stmt {
		parsed, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
				return fn.Body.List
			}
		}
		t.Fatalf("%s has no %s", file, name)
		return nil
	}

	// In configureSealedStorage, reporting starts only when the service keeps
	// facts, which it does in shadow alone.
	starts := 0
	for _, statement := range body("sealed_custody_held_gcp.go", "configureSealedStorage") {
		if !strings.Contains(source(statement), "startSealedShadowReports") {
			continue
		}
		starts++
		want := "if facts := service.ShadowFacts(); facts != nil {\n\tstartSealedShadowReports(ctx, service, mgr, facts)\n}"
		if got := source(statement); got != want {
			t.Errorf("reporting starts with\n%s\nwant\n%s", got, want)
		}
	}
	if starts != 1 {
		t.Fatalf("configureSealedStorage starts reporting in %d statements", starts)
	}

	// The hourly publisher, its panics recovered; then the closure: begun by
	// the exit's signal, it stops the batch service and only then closes the
	// facts, by the publisher's Close, within the closure's deadline.
	want := map[string]int{
		"go func() {\n\tdefer recoverShadowReport(logf, \"hour\")\n\tpublisher.PublishHourly(ctx)\n}()": 0,
		"closing := newShadowClosing(ctx)": 0,
		"sealedShadowClose = closing":      0,
		"go closing.run(logf, func(closeCtx context.Context) {\n\tpublisher.Close(closeCtx, service.Stop, facts.SetClosed)\n})": 0,
	}
	var order []string
	for _, statement := range body("sealed_custody_shadow_gcp.go", "startSealedShadowReports") {
		text := source(statement)
		if _, ok := want[text]; ok {
			want[text]++
			order = append(order, text)
		}
		if strings.Contains(text, "service.Stop") || strings.Contains(text, "SetClosed") {
			if _, ok := want[text]; !ok {
				t.Errorf("the batch service is stopped or the facts closed in %q", text)
			}
		}
	}
	for text, count := range want {
		if count != 1 {
			t.Errorf("%d statements %q", count, text)
		}
	}
	if len(order) == 4 && (!strings.HasPrefix(order[0], "go func()") || order[1] != "closing := newShadowClosing(ctx)" ||
		order[2] != "sealedShadowClose = closing" || !strings.HasPrefix(order[3], "go closing.run(")) {
		t.Errorf("the reporting goroutines start in the order %q", order)
	}

	// main waits for the closure once, at the top level, after serving ended
	// and the settlement flushes ran, before it exits.
	statements := body("main.go", "main")
	index := func(match func(string) bool) int {
		found := -1
		for i, statement := range statements {
			if match(source(statement)) {
				if found >= 0 {
					t.Fatalf("two statements of main match: %d and %d", found, i)
				}
				found = i
			}
		}
		if found < 0 {
			t.Fatal("a statement of main is missing")
		}
		return found
	}
	served := index(func(text string) bool { return strings.Contains(text, "serveWithShadowV2Startup(") })
	flushed := index(func(text string) bool {
		return strings.HasPrefix(text, "if trGateway.Enabled() {") && strings.Contains(text, "flushSettlements(settlementRetries, settleOutbox, stopOutboxToken)")
	})
	awaited := index(func(text string) bool { return text == "awaitSealedShadowClose()" })
	exited := index(func(text string) bool {
		return strings.HasPrefix(text, "if err != nil {") && strings.Contains(text, "enclave listener stopped unexpectedly")
	})
	if !(served < flushed && flushed < awaited && awaited < exited) {
		t.Fatalf("main serves at %d, flushes at %d, awaits the closure at %d and exits at %d", served, flushed, awaited, exited)
	}
}

// Every read of the batch service that main serves is released when its
// handler returns: the one call of PrepareGet outside tests is followed, once
// its error is answered, by a deferred Release of the read it returned. An
// orderly exit lets a read prepared before it finish, and waits for it until
// it is released.
func TestBatchReadsAreReleased(t *testing.T) {
	var calls []string
	forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "PrepareGet" {
						calls = append(calls, relative+" ("+fn.Name.Name+")")
					}
				}
				return true
			})
		}
	})
	if len(calls) != 1 || calls[0] != "cmd/enclave/batch.go (maybeServeBatchRoute)" {
		t.Fatalf("PrepareGet is called in %v", calls)
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "batch.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	source := func(node ast.Node) string {
		var text strings.Builder
		if err := printer.Fprint(&text, fset, node); err != nil {
			t.Fatal(err)
		}
		return text.String()
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "maybeServeBatchRoute" {
			continue
		}
		statements := fn.Body.List
		for i, statement := range statements {
			if source(statement) != "result, apiErr := batchGateway.PrepareGet(ctx, bearer, id)" {
				continue
			}
			if i+2 >= len(statements) || !strings.HasPrefix(source(statements[i+1]), "if apiErr != nil {") ||
				source(statements[i+2]) != "defer result.Release()" {
				t.Fatal("the prepared read is not released as soon as its error is answered")
			}
			return
		}
	}
	t.Fatal("maybeServeBatchRoute does not prepare a read")
}
