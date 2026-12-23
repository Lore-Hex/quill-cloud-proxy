package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"net/http"
	"strings"
	"testing"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
)

// sealedRunningFake is the answer to a read of a running job whose checks
// refuse before the head (refuseHead) or at the body (refuseBody), and
// count every time they are asked.
type sealedRunningFake struct {
	refuseHead, refuseBody bool
	asked                  int
}

func (a *sealedRunningFake) CheckRead() *batchapi.APIError {
	a.asked++
	if a.refuseHead {
		return &batchapi.APIError{Status: http.StatusServiceUnavailable, Message: "sealing_key_unavailable", Type: "server_error", Code: "sealing_key_unavailable", RetryAfter: 5}
	}
	return nil
}

func (a *sealedRunningFake) Writer(w io.Writer) io.Writer { return sealedRunningFakeWriter{a: a, w: w} }

type sealedRunningFakeWriter struct {
	a *sealedRunningFake
	w io.Writer
}

func (w sealedRunningFakeWriter) Write(data []byte) (int, error) {
	w.a.asked++
	if w.a.refuseBody {
		return 0, errors.New("the permission ended")
	}
	return w.w.Write(data)
}

// The answer to a read of a running job is written as its checks say: its
// head only once CheckRead lets it, and its body only through Writer. A
// refusal before the head is the refusal's answer, with its Retry-After,
// and nothing of the body; a refusal at the body leaves the head alone on
// the connection, which then carries no other response, so the client
// reads a body cut short and never an answer.
func TestSealedRunningReadIsWrittenThroughItsChecks(t *testing.T) {
	body := []byte(`{"id":"batch_running","status":"in_progress"}`)

	t.Run("the checks stand", func(t *testing.T) {
		conn := &sealedReadConn{}
		answer := &sealedRunningFake{}
		writeSealedRunningRead(conn, answer, body)
		response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(conn.Bytes())), nil)
		if err != nil {
			t.Fatalf("the answer is not an HTTP response: %v", err)
		}
		got, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK || response.ContentLength != int64(len(body)) || !bytes.Equal(got, body) {
			t.Fatalf("answer = %d %d %q %v", response.StatusCode, response.ContentLength, got, err)
		}
		if conn.disabled || answer.asked != 2 {
			t.Fatalf("reuse disabled %v, checks asked %d times", conn.disabled, answer.asked)
		}
	})

	t.Run("refused before the head", func(t *testing.T) {
		conn := &sealedReadConn{}
		writeSealedRunningRead(conn, &sealedRunningFake{refuseHead: true}, body)
		response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(conn.Bytes())), nil)
		if err != nil {
			t.Fatalf("the answer is not an HTTP response: %v", err)
		}
		var decoded struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "5" || decoded.Error.Code != "sealing_key_unavailable" {
			t.Fatalf("answer = %d %q %q", response.StatusCode, response.Header.Get("Retry-After"), decoded.Error.Code)
		}
		if bytes.Contains(conn.Bytes(), body) {
			t.Fatal("the body was written")
		}
	})

	t.Run("refused at the body", func(t *testing.T) {
		conn := &sealedReadConn{}
		writeSealedRunningRead(conn, &sealedRunningFake{refuseBody: true}, body)
		written := conn.String()
		if !strings.HasPrefix(written, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(written, "\r\n\r\n") || strings.Contains(written, "in_progress") {
			t.Fatalf("written %q", written)
		}
		if !conn.disabled {
			t.Fatal("the connection may carry another response")
		}
		response, err := http.ReadResponse(bufio.NewReader(strings.NewReader(written)), nil)
		if err != nil {
			t.Fatalf("the head is not an HTTP head: %v", err)
		}
		if _, err := io.ReadAll(response.Body); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("the body read %v, want a body cut short", err)
		}
	})
}

// serveSealedRead writes the answer to a read of a running job only through
// writeSealedRunningRead, with the read's own checks: nothing else in it
// writes an answer of its own.
func TestServeSealedReadWritesARunningReadThroughItsChecks(t *testing.T) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "batch.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "serveSealedRead" {
			continue
		}
		var calls []string
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var text strings.Builder
			if err := printer.Fprint(&text, fset, call); err != nil {
				t.Fatal(err)
			}
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				if strings.HasPrefix(fun.Name, "write") {
					calls = append(calls, text.String())
				}
			case *ast.SelectorExpr:
				if fun.Sel.Name == "Write" {
					calls = append(calls, text.String())
				}
			}
			return true
		})
		want := []string{
			"writeBatchError(conn, apiErr)",
			"writeSealedFinishedRead(ctx, conn, read.Finished)",
			"writeSealedRunningRead(conn, read, read.Running)",
		}
		if strings.Join(calls, "\n") != strings.Join(want, "\n") {
			t.Fatalf("serveSealedRead writes by %q, want %q", calls, want)
		}
		return
	}
	t.Fatal("serveSealedRead is not declared")
}
