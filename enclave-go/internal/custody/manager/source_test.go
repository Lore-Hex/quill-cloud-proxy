package manager

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// packageSource parses every non-test Go source file in package manager.
func packageSource(t *testing.T) map[string]*ast.File {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files[name] = file
	}
	if len(files) < 5 {
		t.Fatalf("only %d source files were found", len(files))
	}
	return files
}

// TestSourceImports verifies the package imports only the standard library
// (and none of os, flag, net, syscall, log, unsafe) plus internal/custody.
func TestSourceImports(t *testing.T) {
	allowed := []string{
		"bytes",
		"container/list",
		"context",
		"encoding/binary",
		"encoding/json",
		"errors",
		"io",
		"sort",
		"strconv",
		"strings",
		"sync",
		"sync/atomic",
		"time",
		"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody",
	}
	seen := map[string]bool{}
	for fileName, file := range packageSource(t) {
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			seen[path] = true
			if !slices.Contains(allowed, path) {
				t.Errorf("%s imports %q, which this package may not use", fileName, path)
			}
			if spec.Name != nil {
				t.Errorf("%s imports %q under an alias", fileName, path)
			}
		}
	}
	for _, path := range allowed {
		if !seen[path] {
			t.Errorf("%q is allowed and no longer imported: remove it from the allowlist", path)
		}
	}
}

// TestSourceNoInitAndOnlyErrorVars verifies the package has no init function
// and no package-level variable other than fixed errors created with errors.New.
func TestSourceNoInitAndOnlyErrorVars(t *testing.T) {
	for fileName, file := range packageSource(t) {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "init" {
				t.Errorf("%s defines an init function", fileName)
			}
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					fixed := false
					if i < len(vs.Values) {
						if call, ok := vs.Values[i].(*ast.CallExpr); ok {
							if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
								pkg, _ := sel.X.(*ast.Ident)
								fixed = pkg != nil && pkg.Name == "errors" && sel.Sel.Name == "New"
							}
						}
					}
					if !fixed {
						t.Errorf("%s: package-level variable %s is not a fixed errors.New value", fileName, name.Name)
					}
				}
			}
		}
	}
}

// TestSourceNeverPrintsTokensOrMessages verifies that nothing in the package
// calls a direct printing function (fmt.Print*, log.*, slog.*, print/println),
// and that no logging or formatting call ever receives a token variable,
// message/document/bundle bytes variable, or raw external error.
func TestSourceNeverPrintsTokensOrMessages(t *testing.T) {
	secretNames := map[string]bool{
		"token":         true,
		"peerToken":     true,
		"docToken":      true,
		"selfToken":     true,
		"requestBytes":  true,
		"responseBytes": true,
		"documentBytes": true,
		"envelopeBytes": true,
		"listDocument":  true,
		"listBundle":    true,
		"lockBytes":     true,
		"pair":          true,
		"pairs":         true,
	}
	secretSelectors := map[string]bool{
		"Token":    true,
		"Document": true,
		"Bundle":   true,
	}

	for fileName, file := range packageSource(t) {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			// Reject builtin print/println.
			if ident, ok := call.Fun.(*ast.Ident); ok {
				if ident.Name == "print" || ident.Name == "println" {
					t.Errorf("%s calls builtin %s", fileName, ident.Name)
				}
			}
			// Check selector calls.
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			// Reject any fmt.Print*, fmt.Fprint*, log.*, slog.* calls.
			if pkg, ok := sel.X.(*ast.Ident); ok {
				switch {
				case pkg.Name == "fmt" && (strings.HasPrefix(sel.Sel.Name, "Print") || strings.HasPrefix(sel.Sel.Name, "Fprint")):
					t.Errorf("%s calls fmt.%s", fileName, sel.Sel.Name)
				case pkg.Name == "log" || pkg.Name == "slog":
					t.Errorf("%s calls %s.%s", fileName, pkg.Name, sel.Sel.Name)
				}
			}
			// For any logging or formatting call (logf, Logf, Sprintf, Errorf),
			// ensure no argument references a secret token/message variable,
			// secret field selector, or raw error variable.
			switch sel.Sel.Name {
			case "logf", "Logf", "Sprintf", "Errorf":
				for _, arg := range call.Args {
					ast.Inspect(arg, func(sub ast.Node) bool {
						switch n := sub.(type) {
						case *ast.Ident:
							if secretNames[n.Name] {
								t.Errorf("%s passes secret variable %q to %s", fileName, n.Name, sel.Sel.Name)
							}
							if n.Name == "err" || strings.HasSuffix(n.Name, "Err") {
								t.Errorf("%s passes raw error %q to %s", fileName, n.Name, sel.Sel.Name)
							}
						case *ast.SelectorExpr:
							if secretSelectors[n.Sel.Name] {
								t.Errorf("%s passes secret field .%s to %s", fileName, n.Sel.Name, sel.Sel.Name)
							}
						}
						return true
					})
				}
			}
			return true
		})
	}
}

// TestSourceRequestPathAndLockRules verifies that SealingKey performs only an
// atomic pointer load and that Store.Read is never called on lock objects.
func TestSourceRequestPathAndLockRules(t *testing.T) {
	files := packageSource(t)

	// 1. Check Manager.SealingKey body has only m.published.Load() and no locks/calls.
	foundSealingKey := false
	for fileName, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "SealingKey" {
				continue
			}
			foundSealingKey = true
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Load" {
					t.Errorf("%s: SealingKey makes unexpected call %#v", fileName, call.Fun)
				}
				return true
			})
		}
	}
	if !foundSealingKey {
		t.Fatal("Manager.SealingKey not found in source")
	}

	// 2. Check Store.Read is never passed lockCreateObject or prefixLocks.
	for fileName, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Read" {
				return true
			}
			for _, arg := range call.Args {
				ast.Inspect(arg, func(sub ast.Node) bool {
					if ident, ok := sub.(*ast.Ident); ok {
						if ident.Name == "lockCreateObject" || ident.Name == "prefixLocks" {
							t.Errorf("%s passes %s to Read (lock content must never be read)", fileName, ident.Name)
						}
					}
					return true
				})
			}
			return true
		})
	}

	// 3. Check no non-test file invokes Store methods directly on opts.Store
	// (every Store call must go through timeoutStore).
	for fileName, file := range files {
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			outer, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			inner, ok := outer.X.(*ast.SelectorExpr)
			if !ok || inner.Sel.Name != "Store" {
				return true
			}
			t.Errorf("%s calls Store.%s directly instead of through timeoutStore", fileName, outer.Sel.Name)
			return true
		})
	}
}

// diagnosticCallErrors pins every reference to the start history entry point
// to its pre-loop call sites. Values, method expressions and package-level
// aliases are rejected, even if a later call would use a permitted name.
func diagnosticCallErrors(files map[string]*ast.File) []string {
	var problems []string
	for name, file := range files {
		var stack []ast.Node
		ast.Inspect(file, func(node ast.Node) bool {
			if node == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			var parent ast.Node
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, node)
			sel, ok := node.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "recordStartError" && sel.Sel.Name != "runStartAttempt") {
				return true
			}
			fn := ""
			var enclosing *ast.FuncDecl
			for _, ancestor := range stack {
				if decl, ok := ancestor.(*ast.FuncDecl); ok {
					fn = decl.Name.Name
					enclosing = decl
				}
			}
			call, direct := parent.(*ast.CallExpr)
			valid := false
			if direct && call.Fun == sel {
				if sel.Sel.Name == "recordStartError" && name == "manager.go" && len(call.Args) == 1 {
					if arg, ok := call.Args[0].(*ast.BasicLit); ok && arg.Kind == token.STRING {
						value, _ := strconv.Unquote(arg.Value)
						valid = (fn == "Run" && value == "start_panic") || (fn == "runStartAttempt" && slices.Contains([]string{
							"new_identity", "mint_peer", "self_claims", "new_list_state", "new_keyring", "new_handoff", "verify_self_token",
						}, value))
					}
				}
			}
			if sel.Sel.Name == "runStartAttempt" {
				valid = name == "manager.go" && fn == "Run" && direct && call.Fun == sel &&
					selectorPath(sel) == "m.runStartAttempt" && len(call.Args) == 1 && selectorPath(call.Args[0]) == "ctx"
			}
			// A literal is rejected even if immediately invoked: history sites
			// must stay in the synchronous statement tree we audit here.
			valid = valid && synchronousDiagnosticPath(stack)
			if fn == "Run" {
				boundary := startupBoundary(enclosing)
				valid = valid && boundary.IsValid() && sel.Pos() < boundary
			}
			if !valid {
				problems = append(problems, fmt.Sprintf("%s: forbidden %s reference in %s", name, sel.Sel.Name, fn))
			}
			return true
		})
	}
	return problems
}

func TestSourceDiagnosticCalls(t *testing.T) {
	files := packageSource(t)
	for _, problem := range append(diagnosticCallErrors(files), diagnosticStartupShapeErrors(files)...) {
		t.Error(problem)
	}
}

func TestSourceDiagnosticCallFixtures(t *testing.T) {
	for _, tc := range []struct{ file, fn, method, arg string }{
		{"manager.go", "runStartAttempt", "recordStartError", `"mint_peer"`},
		{"manager.go", "Run", "recordStartError", `"start_panic"`},
	} {
		for _, fixture := range []struct {
			body  string
			valid bool
		}{
			{`m.METHOD(ARG)`, true},
			{`f := m.METHOD; f(ARG)`, false},
			{`consume(m.METHOD)`, false},
			{`f := (*Manager).METHOD; f(m, ARG)`, false},
			{`m.METHOD("unknown")`, false},
		} {
			body := strings.ReplaceAll(strings.ReplaceAll(fixture.body, "METHOD", tc.method), "ARG", tc.arg)
			for _, fn := range []string{tc.fn, "tokensLoop"} {
				file, err := parser.ParseFile(token.NewFileSet(), tc.file, "package manager; func "+fn+"() {"+body+"; started: return}", 0)
				if err != nil {
					t.Fatal(err)
				}
				problems := diagnosticCallErrors(map[string]*ast.File{tc.file: file})
				if (len(problems) == 0) != (fixture.valid && fn == tc.fn) {
					t.Fatalf("%s %s: %v", fn, body, problems)
				}
			}
		}
		file, err := parser.ParseFile(token.NewFileSet(), tc.file, "package manager; var alias = m."+tc.method, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(diagnosticCallErrors(map[string]*ast.File{tc.file: file})) == 0 {
			t.Fatal("package alias allowed")
		}
	}
}

// Only these functions may even reference the history atomics; each reference
// must be the receiver of its direct Load/Store, preventing aliases too.
func TestSourceHistoryWriters(t *testing.T) {
	stores := map[string]int{}
	for name, file := range packageSource(t) {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			allowed := map[*ast.SelectorExpr]bool{}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if call, ok := node.(*ast.CallExpr); ok {
					if method, ok := call.Fun.(*ast.SelectorExpr); ok {
						if field, ok := method.X.(*ast.SelectorExpr); ok {
							writer := ""
							switch field.Sel.Name {
							case "lastOpError":
								writer = "recordStartError"
							}
							if writer != "" {
								if method.Sel.Name == "Load" && (fn.Name.Name == "Status" || fn.Name.Name == "freezeStartError") {
									allowed[field] = true
								}
								if method.Sel.Name == "Store" && fn.Name.Name == writer {
									allowed[field] = true
									stores[field.Sel.Name]++
								}
							}
						}
					}
				}
				return true
			})
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if field, ok := node.(*ast.SelectorExpr); ok && field.Sel.Name == "lastOpError" && !allowed[field] {
					t.Errorf("%s: unexpected history reference in %s", name, fn.Name.Name)
				}
				return true
			})
		}
	}
	for _, field := range []string{"lastOpError"} {
		if stores[field] != 1 {
			t.Errorf("%s has %d writers", field, stores[field])
		}
	}
}

// Method names alone do not exclude a wrapper whose Store schedules a later
// rewrite. Check the compiled field types, including the frozen copy's type.
func historyAtomicTypeError(owner reflect.Type, name string) error {
	field, ok := owner.FieldByName(name)
	if !ok {
		return fmt.Errorf("%v has no field %s", owner, name)
	}
	if field.Type != reflect.TypeFor[atomic.Value]() {
		return fmt.Errorf("%v.%s has type %v, want sync/atomic.Value", owner, name, field.Type)
	}
	return nil
}

func TestSourceHistoryAtomicTypes(t *testing.T) {
	for _, tc := range []struct {
		owner reflect.Type
		field string
	}{
		{reflect.TypeFor[summaryCounters](), "lastOpError"},
		{reflect.TypeFor[Manager](), "frozenStartError"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			if err := historyAtomicTypeError(tc.owner, tc.field); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestSourceHistoryAtomicTypeFixtures(t *testing.T) {
	type wrappedValue struct{ atomic.Value }
	type valueAlias = atomic.Value
	for _, field := range []string{"lastOpError", "frozenStartError"} {
		t.Run(field, func(t *testing.T) {
			// An alias denotes the standard type; embedding it defines a new
			// type, even when all the atomic methods are promoted unchanged.
			good := reflect.TypeFor[struct {
				lastOpError      valueAlias
				frozenStartError valueAlias
			}]()
			bad := reflect.TypeFor[struct {
				lastOpError      wrappedValue
				frozenStartError wrappedValue
			}]()
			if err := historyAtomicTypeError(good, field); err != nil {
				t.Fatalf("standard type alias rejected: %v", err)
			}
			if err := historyAtomicTypeError(bad, field); err == nil {
				t.Fatal("atomic.Value wrapper accepted")
			}
		})
	}
}

func selectorPath(expr ast.Expr) string {
	switch n := expr.(type) {
	case *ast.Ident:
		return n.Name
	case *ast.SelectorExpr:
		return selectorPath(n.X) + "." + n.Sel.Name
	}
	return ""
}

func TestSourceStatusOnlyLoadsAtomics(t *testing.T) {
	found := false
	for name, file := range packageSource(t) {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "Status" {
				continue
			}
			found = true
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch selectorPath(call.Fun) {
				case "m.counts.lastOpError.Load", "m.frozenStartError.Load",
					"m.published.Load", "m.keyring.Load", "m.hasEpoch.Load",
					"m.requestWritten.Load", "m.lists.HasAccepted":
					if len(call.Args) != 0 {
						t.Errorf("%s: Status call has arguments", name)
					}
				default:
					t.Errorf("%s: Status calls something other than an approved atomic accessor", name)
				}
				return true
			})
		}
	}
	if !found {
		t.Fatal("Status not found")
	}
}
