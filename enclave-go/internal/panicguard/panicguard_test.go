package panicguard

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const private = "private-content of the request"

func caught(t *testing.T, work func()) *Report {
	t.Helper()
	var failures []error
	func() {
		defer Catch("test", "rlog_1", func(err error) { failures = append(failures, err) })
		work()
	}()
	var report *Report
	if len(failures) != 1 || !errors.As(failures[0], &report) || failures[0].Error() != "internal error" {
		t.Fatalf("failures=%v, want one that says nothing", failures)
	}
	return report
}

//go:noinline
func indexPastTheEnd(values []int, index int) int { return values[index] }

func TestCatchNamesTheFaultAndTheLine(t *testing.T) {
	report := caught(t, func() { indexPastTheEnd([]int{1, 2, 3}, 5) })
	if report.Where != "test" || report.Kind != "runtime error: index out of range [5] with length 3" {
		t.Fatalf("report=%+v", *report)
	}
	if len(report.Frames) < 2 || !regexp.MustCompile(`^panicguard\.indexPastTheEnd\(panicguard_test\.go:\d+\)$`).MatchString(report.Frames[0]) {
		t.Fatalf("frames=%q, want the function that did it first", report.Frames)
	}
}

func TestCatchNamesTheTypesOfAFailedConversion(t *testing.T) {
	var value any = private
	report := caught(t, func() { _ = value.(map[string]any) })
	if report.Kind != "interface conversion: interface {} is string, not map[string]interface {}" {
		t.Fatalf("kind=%q", report.Kind)
	}
}

// claimed is an error of ours that says it is the runtime's.
type claimed struct{}

func (claimed) Error() string { return private }
func (claimed) RuntimeError() {}

// rude panics when it is asked anything.
type rude struct{ error }

func (*rude) RuntimeError() {}

func TestCatchQuotesNoValue(t *testing.T) {
	for _, value := range []any{
		claimed{}, &claimed{}, (*claimed)(nil), (*url.Error)(nil), (*rude)(nil), &rude{}, (*runtime.TypeAssertionError)(nil), &runtime.TypeAssertionError{},
		fmt.Errorf("%s: %w", private, claimed{}),
		private, errors.New(private), fmt.Errorf("%s", private), struct{ S string }{private}} {
		report := caught(t, func() { panic(value) })
		var log bytes.Buffer
		write(&log, "rlog_1", report)
		if strings.Contains(log.String(), "private-content") || strings.Contains(fmt.Sprintf("%+v", *report), "private-content") {
			t.Fatalf("the value left: %s %+v", log.String(), *report)
		}
		if !strings.HasPrefix(log.String(), `enclave.panic where="test" request_log_id="rlog_1" kind="`) || strings.Count(log.String(), "\n") != 1 {
			t.Fatalf("log=%q", log.String())
		}
	}
}

func TestCatchIsBounded(t *testing.T) {
	var deep func(int)
	deep = func(n int) {
		if n == 0 {
			panic(private)
		}
		deep(n - 1)
	}
	if report := caught(t, func() { deep(500) }); len(report.Frames) != maxFrames {
		t.Fatalf("%d frames, want %d", len(report.Frames), maxFrames)
	}
	if got := shorten(strings.Repeat("x", 5000)); len(got) != maxText {
		t.Fatalf("%d bytes, want %d", len(got), maxText)
	}
}

func TestWorkThatDoesNotPanicIsLeftAlone(t *testing.T) {
	ran := false
	func() {
		defer Catch("test", "", func(error) { t.Error("told of a failure") })
		Step("test", "", func() { ran = true })
	}()
	if !ran {
		t.Fatal("the step did not run")
	}
}

func TestALoopOutlivesAStepThatPanics(t *testing.T) {
	ran := 0
	for range 3 {
		Step("test", "", func() { ran++; panic(private) })
	}
	if ran != 3 {
		t.Fatalf("ran %d steps, want 3", ran)
	}
}

func TestAFailureThatPanicsGoesNoFurther(t *testing.T) {
	told := false
	func() {
		defer Catch("test", "", func(error) { told = true; panic(private) })
		panic(private)
	}()
	if !told {
		t.Fatal("nobody was told of the first panic")
	}
}

// Files that may name little else of this module import this package
// (internal/batch/held_source_test.go).
func TestThePanicGuardIsOfTheStandardLibrary(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			if strings.Contains(spec.Path.Value, ".") {
				t.Errorf("%s imports %s", name, spec.Path.Value)
			}
		}
	}
}

// unguardedStarts are the goroutines and timers of internal/ that may go without
// panicguard.Catch: the function that starts them, how many, and why.
var unguardedStarts = map[string]struct {
	starts int
	why    string
}{
	"batch.admitUntilStop":                  {1, "cancels or closes, and no more"},
	"batch.loadKeptAuctionItemStates":       {2, "hands on numbers and waits for the workers"},
	"batch.loadPresentItemStates":           {2, "hands on numbers and waits for the workers"},
	"batch.passSealedPoolJob":               {1, "cancels or closes, and no more"},
	"batch.process":                         {2, "hands on numbers and waits for the workers"},
	"batch.runAuctionGrant":                 {2, "hands on numbers and waits for the workers"},
	"batch.runAuctionSpotFallback":          {2, "hands on numbers and waits for the workers"},
	"batch.runSealed":                       {2, "hands on numbers and waits for the workers"},
	"batch.startLocked":                     {1, "what it runs defers its own"},
	"batch.writeTogether":                   {1, "what it runs recovers by itself"},
	"bootstrap.fetchAWSLegacy":              {1, "cancels or closes, and no more"},
	"bootstrap/awssealed.recipientExchange": {1, "cancels or closes, and no more"},
	"broadcast.Start":                       {1, "what it runs defers its own"},
	"custody/cstoken.Key":                   {1, "what it runs recovers by itself"},
	"custody/manager.Close":                 {1, "what it runs recovers by itself"},
	"custody/manager.Run":                   {1, "what it runs recovers by itself"},
	"custody/manager.tokensLoop":            {1, "what it runs recovers by itself"},
	"custody/manager.wakeProofVerification": {1, "what it runs recovers by itself"},
	"enclavetls.StartDNS01Renewer":          {1, "what it runs defers its own"},
	"llm.RoundTrip":                         {1, "cancels or closes, and no more"},
	"llm.invokePeanut":                      {1, "cancels or closes, and no more"},
	"llm.prepare":                           {1, "what it runs defers its own"},
	"llm.preload":                           {3, "writes to a helper, kills it or starts the next"},
	"maple.startIn":                         {1, "cancels or closes, and no more"},
	"maple.startShared":                     {1, "waits for a helper's end"},
	"maple.startTunnel":                     {1, "serves HTTP, and each handler defers its own"},
	"maple.takeOrStart":                     {1, "what it runs defers its own"},
	"privatemode.SuperviseWithReleases":     {1, "what it runs defers its own"},
	"privatemode.derivePollerContext":       {1, "cancels or closes, and no more"},
	"privatemode.platformEnvironment":       {1, "serves HTTP, and each handler defers its own"},
	"privatemode.roundTripTracked":          {1, "cancels or closes, and no more"},
	"privatemode.startProcessOnPortWith":    {1, "waits for a helper's end"},
	"settleoutbox.Copy":                     {1, "what it runs defers its own"},
	"settleoutbox.Drop":                     {1, "what it runs defers its own"},
	"settleoutbox.Flush":                    {1, "waits for the writer"},
	"settleoutbox.Start":                    {2, "what it runs defers its own"},
	"streamhttp.Do":                         {1, "cancels or closes, and no more"},
	"trustedrouter.ConfigureSpeculation":    {1, "what it runs recovers by itself"},
}

// A panic that no one recovers ends the process, in which every other request and job
// runs too. cmd/enclave has the same test for itself.
func TestWhateverStartsInAPackageCatchesItsPanics(t *testing.T) {
	starts := map[string][]string{}
	err := filepath.WalkDir("..", func(name string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() && entry.Name() == "testdata" {
			return filepath.SkipDir
		}
		if err != nil || entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return err
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			return err
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				if work := started(node); work != nil && !catches(work) {
					where := strings.TrimPrefix(filepath.ToSlash(filepath.Dir(name)), "../") + "." + function.Name.Name
					starts[where] = append(starts[where], set.Position(node.Pos()).String())
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for where, places := range starts {
		if want := unguardedStarts[where].starts; len(places) != want {
			t.Errorf("%s starts %d goroutines or timers without panicguard.Catch (%s), want %d: one panic there stops the gateway", where, len(places), strings.Join(places, ", "), want)
		}
	}
	for where := range unguardedStarts {
		if starts[where] == nil {
			t.Errorf("%s starts nothing unguarded: take it off the list", where)
		}
	}
}

// started is what a go statement or a timer of node runs, and nil for another node.
func started(node ast.Node) ast.Expr {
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

func catches(work ast.Expr) bool {
	literal, ok := work.(*ast.FuncLit)
	if !ok {
		return false
	}
	for _, statement := range literal.Body.List {
		deferred, ok := statement.(*ast.DeferStmt)
		if !ok {
			continue
		}
		if function, ok := deferred.Call.Fun.(*ast.SelectorExpr); ok && function.Sel.Name == "Catch" {
			if from, ok := function.X.(*ast.Ident); ok && from.Name == "panicguard" {
				return true
			}
		}
	}
	return false
}
