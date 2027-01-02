// Package panicguard keeps a defect that one piece of work hits from stopping the
// process, which does every other piece of work too.
package panicguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"reflect"
	"runtime"
	"strings"
)

// ErrInternal is what a step that did not end has left.
var ErrInternal = errors.New("internal error")

const (
	maxFrames = 16
	maxText   = 200 // of a kind, and of a frame
)

// Report says which code panicked. It holds functions, files, lines and what the
// runtime itself says of a fault (an index, a length, the names of types), never the
// panic's value, which can quote a request.
//
// It is the error of the work that ended in the panic. A caller may see its text.
type Report struct {
	Where  string   `json:"where"`
	Kind   string   `json:"kind"`
	Frames []string `json:"frames"` // innermost first
}

func (*Report) Error() string { return ErrInternal.Error() }

// Is reports whether err is that of work which ended in a panic.
func Is(err error) bool {
	var report *Report
	return errors.As(err, &report)
}

// Catch ends the panic of the function that defers it, writes where it was to the
// log, and calls failed, when given, with a *Report: it leaves what a failure of that
// work leaves.
//
// It works only when it is itself deferred ("defer panicguard.Catch(...)"), because
// recover does, and only for its own goroutine: each goroutine that does work for a
// request defers its own. The defers registered after this one have run by then, so a
// hold that they give back is given back.
func Catch(where, requestLogID string, failed func(error)) {
	Recovered(where, requestLogID, recover(), failed)
}

// Recovered is Catch for a deferred function that has to call recover itself. It does
// nothing when value is nil, and must run before that function returns.
func Recovered(where, requestLogID string, value any, failed func(error)) {
	if value == nil {
		return
	}
	report := describe(where, value)
	write(os.Stderr, requestLogID, report)
	if failed != nil {
		// What is left to do can hit a defect of its own.
		defer func() {
			if again := recover(); again != nil {
				write(os.Stderr, requestLogID, describe(where+" failure", again))
			}
		}()
		failed(report)
	}
}

// Step runs one step of a loop that must outlive a step that panics.
func Step(where, requestLogID string, step func()) {
	defer Catch(where, requestLogID, nil)
	step()
}

// Try makes one attempt of something that the caller can do without or make again, and
// returns a panic as the attempt's error.
func Try(where, requestLogID string, attempt func() error) (err error) {
	defer Catch(where, requestLogID, func(failure error) { err = failure })
	return attempt()
}

// Dial is dial for an http.Transport, which calls it on a goroutine of its own. A dial
// that panics is one that failed, like any other: nothing was sent, and whoever asked for
// the connection does what follows a failed dial. So its error is none that Is reports.
func Dial(dial func(ctx context.Context, network, address string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (conn net.Conn, err error) {
		defer Catch("dial", "", func(error) {
			conn, err = nil, &net.OpError{Op: "dial", Net: network, Err: ErrInternal}
		})
		return dial(ctx, network, address)
	}
}

// CloseOnPanic closes what a dial has opened when a check of it panics, as the dial does
// itself when the check fails. The panic goes on. Like Catch it has to be deferred itself.
func CloseOnPanic(opened io.Closer) {
	if value := recover(); value != nil {
		_ = opened.Close()
		panic(value)
	}
}

// Checked is what a dial returns of a connection that it has opened and now checks: the
// connection, or the error of check. It closes the connection when check fails or panics.
func Checked(opened net.Conn, check func() error) (net.Conn, error) {
	defer CloseOnPanic(opened)
	if err := check(); err != nil {
		_ = opened.Close()
		return nil, err
	}
	return opened, nil
}

func write(w io.Writer, requestLogID string, report *Report) {
	fmt.Fprintf(w, "enclave.panic where=%q request_log_id=%q kind=%q stack=%q\n",
		report.Where, requestLogID, report.Kind, strings.Join(report.Frames, " < "))
}

// describe must run while the panic is being recovered: the frames of a panicking
// goroutine are still there while its deferred functions run.
func describe(where string, value any) *Report {
	return &Report{Where: where, Kind: shorten(kindOf(value)), Frames: frames()}
}

// kindOf asks only the runtime's own errors for their text. The method of any other
// type can quote a request, or panic itself.
func kindOf(value any) string {
	kind := reflect.TypeOf(value)
	fault, ok := value.(runtime.Error)
	if !ok {
		return kind.String()
	}
	named := kind
	if kind.Kind() == reflect.Pointer {
		if reflect.ValueOf(value).IsNil() {
			return kind.String()
		}
		named = kind.Elem()
	}
	if named.PkgPath() != "runtime" {
		return kind.String()
	}
	return said(fault, kind.String())
}

// said is the text of fault, or instead: the zero value of an error has parts that its
// method follows and that are not there.
func said(fault runtime.Error, instead string) (text string) {
	defer func() {
		if recover() != nil {
			text = instead
		}
	}()
	return fault.Error()
}

func frames() []string {
	callers := make([]uintptr, 64)
	walk := runtime.CallersFrames(callers[:runtime.Callers(1, callers)])
	named := []string{}
	raised := false
	for {
		frame, more := walk.Next()
		if strings.HasPrefix(frame.Function, "runtime.") {
			raised = raised || frame.Function == "runtime.gopanic"
		} else if raised && len(named) < maxFrames {
			named = append(named, shorten(fmt.Sprintf("%s(%s:%d)", path.Base(frame.Function), path.Base(frame.File), frame.Line)))
		}
		if !more {
			return named
		}
	}
}

func shorten(text string) string {
	if len(text) > maxText {
		return text[:maxText]
	}
	return text
}
