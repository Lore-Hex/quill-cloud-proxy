package manager

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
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
