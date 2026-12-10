package custody

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// These tests read the package's own source. They pin, by name, where seed
// bytes are touched, the one function that serializes them and its one
// caller, and what the package is allowed to import.

// sourceUse is one use of a name in the package's non-test source.
type sourceUse struct {
	file string
	// in names the function the use is in, as Type.method or function; it
	// is "" outside any function.
	in string
	// call reports that the name is being called here.
	call bool
}

// packageSource parses every non-test Go file of the package.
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
	if len(files) < 10 {
		t.Fatalf("only %d source files were found", len(files))
	}
	return files
}

// functionName names a function declaration as Type.method or function.
func functionName(decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return decl.Name.Name
	}
	receiver := decl.Recv.List[0].Type
	if star, ok := receiver.(*ast.StarExpr); ok {
		receiver = star.X
	}
	if ident, ok := receiver.(*ast.Ident); ok {
		return ident.Name + "." + decl.Name.Name
	}
	return "?." + decl.Name.Name
}

// usesOf finds every use of an identifier in the non-test source, except
// the name of a function declaration itself.
func usesOf(t *testing.T, name string) []sourceUse {
	t.Helper()
	var uses []sourceUse
	for fileName, file := range packageSource(t) {
		for _, decl := range file.Decls {
			in := ""
			var declared *ast.Ident
			if function, ok := decl.(*ast.FuncDecl); ok {
				in = functionName(function)
				declared = function.Name
			}
			calls := map[*ast.Ident]bool{}
			ast.Inspect(decl, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					calls[fun] = true
				case *ast.SelectorExpr:
					calls[fun.Sel] = true
				}
				return true
			})
			ast.Inspect(decl, func(node ast.Node) bool {
				ident, ok := node.(*ast.Ident)
				if !ok || ident.Name != name || ident == declared {
					return true
				}
				uses = append(uses, sourceUse{file: fileName, in: in, call: calls[ident]})
				return true
			})
		}
	}
	sort.Slice(uses, func(i, j int) bool {
		if uses[i].file != uses[j].file {
			return uses[i].file < uses[j].file
		}
		return uses[i].in < uses[j].in
	})
	return uses
}

// functionsUsing returns the distinct functions that use a name, sorted.
func functionsUsing(t *testing.T, name string) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, use := range usesOf(t, name) {
		seen[use.file+": "+use.in] = true
	}
	var out []string
	for function := range seen {
		out = append(out, function)
	}
	sort.Strings(out)
	return out
}

// Only these functions touch the bytes of a seed, and only encodeBundle
// writes them anywhere.
func TestSourceSeedBytesAreTouchedInSixFunctions(t *testing.T) {
	want := []string{
		"bundle.go: encodeBundle", // serializes them: the one exporting function
		"seed.go: ",               // the field's declaration
		"seed.go: Seed.destroy",   // zeroes them
		"seed.go: Seed.equal",     // compares them in constant time
		"seed.go: Seed.extract",   // feeds them to HKDF
		"seed.go: importSeed",     // writes them from a bundle
		"seed.go: newSeed",        // writes them from the randomness source
	}
	if got := functionsUsing(t, "material"); !slices.Equal(got, want) {
		t.Fatalf("seed bytes are touched in\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	// The state of a seed is reached through Seed.box, and only by the same
	// functions and the one that makes the handle.
	wantBox := []string{
		"bundle.go: encodeBundle",
		"seed.go: ",
		"seed.go: Seed.destroy",
		"seed.go: Seed.equal",
		"seed.go: Seed.extract",
		"seed.go: boxed",
		"seed.go: importSeed",
		"seed.go: newSeed",
	}
	if got := functionsUsing(t, "box"); !slices.Equal(got, wantBox) {
		t.Fatalf("a seed's state is reached in\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(wantBox, "\n  "))
	}
}

// wantOneCaller fails unless name is used exactly once in the non-test
// source, as a call, in the given function.
func wantOneCaller(t *testing.T, name, file, function string) {
	t.Helper()
	uses := usesOf(t, name)
	if len(uses) != 1 || !uses[0].call || uses[0].file != file || uses[0].in != function {
		t.Fatalf("%s must be used once, as a call in %s (%s); found %+v", name, function, file, uses)
	}
}

// One function serializes a seed, and only the hand-off's answer path calls
// it. The plaintext it returns is used in exactly one place, as the argument
// of the sealing function. The paths by which a seed enters or leaves the
// keyring have one caller each as well.
func TestSourceOneExportingFunctionAndItsOneCaller(t *testing.T) {
	// Out: the bundle encoder, the sealing function, and the keyring's
	// hand-out of seed handles.
	wantOneCaller(t, "encodeBundle", "handoff.go", "Handoff.Answer")
	wantOneCaller(t, "sealBundle", "handoff.go", "Handoff.Answer")
	wantOneCaller(t, "exportable", "handoff.go", "Handoff.Answer")
	// In: the opening function, the bundle decoder, the seed import, and
	// the merge.
	wantOneCaller(t, "openBundle", "handoff.go", "Handoff.Accept")
	wantOneCaller(t, "decodeBundle", "handoff.go", "Handoff.Accept")
	wantOneCaller(t, "importSeed", "bundle.go", "decodeBundle")
	wantOneCaller(t, "merge", "handoff.go", "Handoff.Accept")
	// Made here: a fresh seed.
	wantOneCaller(t, "newSeed", "keyring.go", "Keyring.freshEpoch")
	wantOneCaller(t, "freshEpoch", "keyring.go", "Keyring.Create")

	// The plaintext returned by encodeBundle is used in exactly one place:
	// as the argument of sealBundle.
	file := packageSource(t)["handoff.go"]
	var answerDecl *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && functionName(fn) == "Handoff.Answer" {
			answerDecl = fn
			break
		}
	}
	if answerDecl == nil {
		t.Fatal("Handoff.Answer not found in handoff.go")
	}
	var assignedIdent *ast.Ident
	ast.Inspect(answerDecl.Body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) < 1 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		fn, ok := call.Fun.(*ast.Ident)
		if !ok || fn.Name != "encodeBundle" {
			return true
		}
		lhs, ok := assign.Lhs[0].(*ast.Ident)
		if !ok {
			t.Fatalf("encodeBundle result is not assigned to an identifier")
		}
		if assignedIdent != nil {
			t.Fatalf("encodeBundle is assigned more than once")
		}
		assignedIdent = lhs
		return true
	})
	if assignedIdent == nil {
		t.Fatal("encodeBundle assignment not found in Handoff.Answer")
	}
	var declaredIdents = map[*ast.Ident]bool{assignedIdent: true}
	var sealArgs = map[*ast.Ident]bool{}
	ast.Inspect(answerDecl.Body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.ValueSpec:
			for _, name := range n.Names {
				if name.Name == assignedIdent.Name {
					declaredIdents[name] = true
				}
			}
		case *ast.CallExpr:
			if fn, ok := n.Fun.(*ast.Ident); ok && fn.Name == "sealBundle" {
				for _, arg := range n.Args {
					if id, ok := arg.(*ast.Ident); ok && id.Name == assignedIdent.Name {
						sealArgs[id] = true
					}
				}
			}
		}
		return true
	})
	var uses []*ast.Ident
	ast.Inspect(answerDecl.Body, func(node ast.Node) bool {
		id, ok := node.(*ast.Ident)
		if !ok || id.Name != assignedIdent.Name || declaredIdents[id] {
			return true
		}
		uses = append(uses, id)
		return true
	})
	if len(uses) != 1 || !sealArgs[uses[0]] {
		t.Fatalf("plaintext from encodeBundle (%s) must be used once, as an argument of sealBundle; found %d uses (in sealBundle: %d)",
			assignedIdent.Name, len(uses), len(sealArgs))
	}
}

// The recipient rules are the compiled set. Nothing assigns another lookup.
func TestSourceRulesAreTheCompiledSet(t *testing.T) {
	for fileName, file := range packageSource(t) {
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && key.Name == "rules" {
					if value, ok := n.Value.(*ast.Ident); !ok || value.Name != "ruleByID" || fileName != "handoff.go" {
						t.Errorf("%s: the rule lookup is set to something other than ruleByID", fileName)
					}
				}
			case *ast.AssignStmt:
				for _, target := range n.Lhs {
					if selector, ok := target.(*ast.SelectorExpr); ok && selector.Sel.Name == "rules" {
						t.Errorf("%s: the rule lookup is assigned after construction", fileName)
					}
				}
			}
			return true
		})
	}
	uses := usesOf(t, "ruleByID")
	want := []sourceUse{
		{file: "handoff.go", in: "NewHandoff"},
		{file: "keyring.go", in: "Keyring.merge", call: true},
	}
	if !slices.Equal(uses, want) {
		t.Fatalf("ruleByID is used in %+v, want %+v", uses, want)
	}
}

// The package depends on the standard library only, and on none of it that
// reads the environment, the file system, the network or the process. It also
// does not import log/slog: the gateway links what the core imports, and the
// gateway itself does not link log/slog.
func TestSourceImports(t *testing.T) {
	allowed := []string{
		"bytes", "context",
		"crypto/aes", "crypto/cipher", "crypto/ecdh", "crypto/ed25519", "crypto/hkdf", "crypto/hmac",
		"crypto/hpke", "crypto/sha256", "crypto/subtle",
		"encoding/base64", "encoding/binary", "encoding/hex", "encoding/json",
		"errors", "fmt", "io", "math", "reflect", "slices", "strconv", "strings", "sync", "sync/atomic", "time", "unicode/utf8",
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
				t.Errorf("%s imports %q under another name", fileName, path)
			}
		}
	}
	for _, path := range allowed {
		if !seen[path] {
			t.Errorf("%q is allowed and no longer imported: take it off the list", path)
		}
	}
}

// The package starts no goroutine, runs nothing at load time, keeps no
// package-level state but its fixed errors, and never prints or logs.
func TestSourceIsPureLogic(t *testing.T) {
	for fileName, file := range packageSource(t) {
		// Refuse log/slog (and log) imports altogether in non-test files:
		// the gateway links what the core imports, so importing log/slog here
		// would pull log/slog, its internal packages, and its startup init
		// into the gateway binary.
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path == "log/slog" || strings.HasPrefix(path, "log/slog/") || path == "log" {
				t.Errorf("%s imports %q: the package does not log and the gateway links what the core imports", fileName, path)
			}
		}
		for _, decl := range file.Decls {
			if function, ok := decl.(*ast.FuncDecl); ok && function.Recv == nil && function.Name.Name == "init" {
				t.Errorf("%s has an init function", fileName)
			}
			general, ok := decl.(*ast.GenDecl)
			if !ok || general.Tok != token.VAR {
				continue
			}
			for _, spec := range general.Specs {
				for i, name := range spec.(*ast.ValueSpec).Names {
					values := spec.(*ast.ValueSpec).Values
					fixed := false
					if i < len(values) {
						if call, ok := values[i].(*ast.CallExpr); ok {
							if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
								pkg, _ := selector.X.(*ast.Ident)
								fixed = pkg != nil && pkg.Name == "errors" && selector.Sel.Name == "New"
							}
						}
					}
					if !fixed {
						t.Errorf("%s: package-level variable %s is not a fixed error", fileName, name.Name)
					}
				}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.GoStmt:
				t.Errorf("%s starts a goroutine", fileName)
			case *ast.SelectorExpr:
				pkg, ok := n.X.(*ast.Ident)
				if !ok {
					return true
				}
				switch {
				case pkg.Name == "fmt" && (strings.HasPrefix(n.Sel.Name, "Print") || strings.HasPrefix(n.Sel.Name, "Fprint")):
					t.Errorf("%s prints with fmt.%s", fileName, n.Sel.Name)
				case pkg.Name == "slog" || pkg.Name == "log":
					t.Errorf("%s uses %s.%s: the package does not log", fileName, pkg.Name, n.Sel.Name)
				}
			}
			return true
		})
	}
}
