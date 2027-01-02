package panicguard

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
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
