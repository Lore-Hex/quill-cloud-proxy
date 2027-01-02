package panicguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/testutil/guardcheck"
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
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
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

// An http.Transport dials on a goroutine of its own, where no request would catch it.
func TestADialThatPanicsHasFailed(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	refused := errors.New("refused")
	ours := t.Context()
	connects := func(ctx context.Context, network, address string) (net.Conn, error) {
		switch {
		case ctx == ours && network == "tcp" && address == "a.example:80":
			return near, nil
		case ctx == ours && network == "tcp" && address == "c.example:80":
			return nil, refused
		}
		panic(private)
	}
	if conn, err := Dial(connects)(ours, "tcp", "a.example:80"); conn != near || err != nil {
		t.Errorf("a dial became %v, %v", conn, err)
	}
	if conn, err := Dial(connects)(ours, "tcp", "c.example:80"); conn != nil || err != refused {
		t.Errorf("a dial that fails became %v, %v", conn, err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: Dial(connects)}}
	_, err := client.Get("http://b.example")
	var failed *net.OpError
	if !errors.As(err, &failed) || failed.Op != "dial" || failed.Err != ErrInternal || Is(err) || strings.Contains(err.Error(), private) {
		t.Errorf("a dial that panics became %v", err)
	}
}

type countedCloses struct {
	net.Conn
	closes int
}

func (c *countedCloses) Close() error { c.closes++; return nil }

// A dial keeps what it has opened when its check passes, and closes it in any other case.
func TestAConnectionIsKeptOnlyAfterItsCheck(t *testing.T) {
	refused := errors.New("refused")
	for name, tc := range map[string]struct {
		check  func() error
		kept   bool
		err    error
		closes int
	}{
		"passes": {func() error { return nil }, true, nil, 0},
		"fails":  {func() error { return refused }, false, refused, 1},
		"panics": {func() error { panic(private) }, false, ErrInternal, 1},
	} {
		opened := &countedCloses{}
		conn, err := Dial(func(context.Context, string, string) (net.Conn, error) { return Checked(opened, tc.check) })(t.Context(), "tcp", "a.example:80")
		if (conn == opened) != tc.kept || (conn == nil) == tc.kept || !errors.Is(err, tc.err) || opened.closes != tc.closes {
			t.Errorf("%s: conn=%v err=%v, closed %d times", name, conn, err, opened.closes)
		}
	}
}

func at(values []int, i int) int { return values[i] }

// What a dial has opened is closed when a check of it panics, and only then.
func TestAPanicClosesWhatADialHasOpened(t *testing.T) {
	var panicked, returned countedCloses
	_, err := Dial(func(context.Context, string, string) (net.Conn, error) {
		defer CloseOnPanic(&panicked)
		panic(private)
	})(t.Context(), "tcp", "a.example:80")
	if panicked.closes != 1 || !errors.Is(err, ErrInternal) {
		t.Errorf("closed %d times, err=%v", panicked.closes, err)
	}
	func() { defer CloseOnPanic(&returned) }()
	if returned.closes != 0 {
		t.Errorf("closed %d times without a panic", returned.closes)
	}
	var report *Report
	err = Try("test", "", func() error {
		defer CloseOnPanic(&panicked)
		return errors.New(strings.Repeat("a", at(nil, 1)))
	})
	if !errors.As(err, &report) || !strings.Contains(strings.Join(report.Frames, " "), "panicguard.at(") || !strings.Contains(report.Kind, "index out of range") {
		t.Errorf("the report lost its place: %+v", report)
	}
}

// unguardedStarts are the goroutines, timers, shared calls and dialers of internal/ that
// may go without panicguard: the function that has them, how many, and why.
var unguardedStarts = map[string]struct {
	starts int
	why    string
}{
	"batch.NewOpenAIFileBatchProvider":              {1, "Go's own dialer"},
	"batch.Service.loadKeptAuctionItemStates":       {2, "hands on numbers and waits for the workers"},
	"batch.Service.loadPresentItemStates":           {2, "hands on numbers and waits for the workers"},
	"batch.Service.passSealedPoolJob":               {1, "cancels or closes, and no more"},
	"batch.Service.process":                         {2, "hands on numbers and waits for the workers"},
	"batch.Service.runAuctionGrant":                 {2, "hands on numbers and waits for the workers"},
	"batch.Service.runAuctionSpotFallback":          {2, "hands on numbers and waits for the workers"},
	"batch.Service.runSealed":                       {2, "hands on numbers and waits for the workers"},
	"batch.StoreAcceptance.writeTogether":           {1, "what it runs recovers by itself"},
	"batch.heldJudge.startLocked":                   {1, "what it runs defers its own"},
	"batch.serviceWork.admitUntilStop":              {1, "cancels or closes, and no more"},
	"bootstrap.fetchAWSLegacy":                      {1, "cancels or closes, and no more"},
	"bootstrap/awssealed.recipientExchange":         {1, "cancels or closes, and no more"},
	"broadcast.Queue.Start":                         {1, "what it runs guards each step of its loop"},
	"custody/cstoken.GoogleKeys.Key":                {1, "what it runs recovers by itself"},
	"custody/cstoken.newKeyTransport":               {1, "Go's own dialer"},
	"custody/gcsdrop.newTransport":                  {1, "Go's own dialer"},
	"custody/manager.Manager.Run":                   {1, "what it runs recovers by itself"},
	"custody/manager.Manager.tokensLoop":            {1, "what it runs recovers by itself"},
	"custody/manager.Manager.wakeProofVerification": {1, "what it runs recovers by itself"},
	"custody/manager.ShadowReports.Close":           {1, "what it runs recovers by itself"},
	"custody/trustfetch.newTransport":               {1, "Go's own dialer"},
	"enclavetls.StartDNS01Renewer":                  {1, "what it runs guards each step of its loop"},
	"llm.invokePeanut":                              {1, "cancels or closes, and no more"},
	"llm.peanutScheduler.preload":                   {2, "kills a helper, or starts the next in a Step"},
	"llm.peanutScheduler.prepare":                   {1, "what it runs defers its own"},
	"llm.progressDeadlineTransport.RoundTrip":       {1, "cancels or closes, and no more"},
	"loadroute.loadConsumer":                        {2, "no gateway calls it"},
	"maple.sharedAdapter.takeOrStart":               {1, "what it runs defers its own"},
	"maple.startIn":                                 {1, "cancels or closes, and no more"},
	"maple.startTunnel":                             {1, "serves HTTP, and each handler defers its own"},
	"privatemode.SuperviseWithReleases":             {1, "what it runs defers its own"},
	"privatemode.derivePollerContext":               {1, "cancels or closes, and no more"},
	"privatemode.platformEnvironment":               {1, "serves HTTP, and each handler defers its own"},
	"privatemode.roundTripTracked":                  {1, "counts the call as over, and no more"},
	"settleoutbox.Copy.Drop":                        {1, "what it runs defers its own"},
	"settleoutbox.Sweeper.Start":                    {1, "what it runs guards each step of its loop"},
	"settleoutbox.Writer.Copy":                      {1, "what it runs defers its own"},
	"settleoutbox.Writer.Flush":                     {1, "waits for the writer"},
	"settleoutbox.Writer.Start":                     {1, "what it runs defers its own"},
	"streamhttp.Do":                                 {1, "cancels, or sets its timer again, and no more"},
	"trustedrouter.Client.ConfigureSpeculation":     {1, "what it runs recovers by itself"},
	"trustedrouter.markDialFailures":                {2, "returns what a guarded dial has left"},
	"trustedrouter.newControlPlaneHTTPClient":       {1, "Go's own dialer"},
	"upstreamcert.Handshake":                        {1, "makes the handshake for every dialer"},
}

// A panic that no one recovers ends the process, in which every other request and job
// runs too. cmd/enclave has the same test for itself.
func TestWhateverStartsInAPackageCatchesItsPanics(t *testing.T) {
	starts := map[string][]string{}
	err := filepath.WalkDir("..", func(folder string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}
		if entry.Name() == "testdata" || entry.Name() == "testutil" {
			return filepath.SkipDir
		}
		found, err := guardcheck.Unguarded(folder)
		for function, places := range found {
			starts[strings.TrimPrefix(filepath.ToSlash(folder), "../")+"."+function] = places
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for where, places := range starts {
		if want := unguardedStarts[where].starts; len(places) != want {
			t.Errorf("%s has %d goroutines, timers, shared calls or dialers without panicguard (%s), want %d: one panic there stops the gateway", where, len(places), strings.Join(places, ", "), want)
		}
	}
	for where := range unguardedStarts {
		if starts[where] == nil {
			t.Errorf("%s starts nothing unguarded: take it off the list", where)
		}
	}
}

func TestAnAttemptThatPanicsIsAnError(t *testing.T) {
	if err := Try("test", "", func() error { panic("a defect") }); !Is(err) || err.Error() != "internal error" {
		t.Errorf("a panic became %v", err)
	}
	want := errors.New("no answer")
	if err := Try("test", "", func() error { return want }); err != want {
		t.Errorf("an error became %v", err)
	}
	if err := Try("test", "", func() error { return nil }); err != nil {
		t.Errorf("a success became %v", err)
	}
}
