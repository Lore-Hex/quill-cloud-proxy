package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// auctionGrantReference is one place in non-test source that names one of the
// identifiers through which a request context can come to carry a grant.
type auctionGrantReference struct {
	name     string
	file     string
	function string
}

func (r auctionGrantReference) String() string {
	return r.name + " in " + r.file + " (" + r.function + ")"
}

// auctionGrantReferences reads every non-test Go file of the module, whatever
// its build constraints, and returns each mention of the given names: as an
// identifier (a declaration, a call, a method value, an interface method) or
// inside a string literal (a lookup by name).
func auctionGrantReferences(t *testing.T, names ...string) []auctionGrantReference {
	t.Helper()
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		wanted[name] = true
	}
	const moduleRoot = "../.."
	var found []auctionGrantReference
	files := 0
	fset := token.NewFileSet()
	err := filepath.WalkDir(moduleRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != moduleRoot && (name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files++
		relative, err := filepath.Rel(moduleRoot, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		record := func(node ast.Node, function string) {
			ast.Inspect(node, func(inner ast.Node) bool {
				switch value := inner.(type) {
				case *ast.Ident:
					if wanted[value.Name] {
						found = append(found, auctionGrantReference{name: value.Name, file: relative, function: function})
					}
				case *ast.BasicLit:
					if value.Kind != token.STRING {
						return true
					}
					text, err := strconv.Unquote(value.Value)
					if err != nil {
						text = value.Value
					}
					for name := range wanted {
						if strings.Contains(text, name) {
							found = append(found, auctionGrantReference{name: name, file: relative, function: function + ", string literal"})
						}
					}
				}
				return true
			})
		}
		for _, declaration := range parsed.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				record(declaration, "package level")
				continue
			}
			record(function, function.Name.Name)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read module source: %v", err)
	}
	// The walk must have seen the module, not an empty directory.
	if files < 100 {
		t.Fatalf("read only %d non-test Go files under %s", files, moduleRoot)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].String() < found[j].String() })
	return found
}

// With the measured switch off, the binary behaves as it did before auction
// grants existed only if no request context can carry a grant. This test pins
// how a context comes to carry one: the context key is written in one place
// (WithAuctionGrant), WithAuctionGrant is called in one place
// (ExecuteGranted), and nothing outside test files calls ExecuteGranted. The
// change that adds a caller has to change this test, and with it has to show
// that the caller runs only when auctionGrantsEnabled is true.
func TestAuctionGrantHasNoProductionCaller(t *testing.T) {
	const (
		grantFile    = "internal/trustedrouter/auction_grant.go"
		executorFile = "cmd/enclave/batch_executor.go"
	)
	want := []auctionGrantReference{
		// The executor method: its declaration only. No call, no method
		// value, no interface that names it.
		{name: "ExecuteGranted", file: executorFile, function: "ExecuteGranted"},
		// The constructor: its declaration and the executor's one call.
		{name: "WithAuctionGrant", file: executorFile, function: "ExecuteGranted"},
		{name: "WithAuctionGrant", file: grantFile, function: "WithAuctionGrant"},
		// The context key: its type, the one write and the one read.
		{name: "auctionGrantRunContextKey", file: grantFile, function: "WithAuctionGrant"},
		{name: "auctionGrantRunContextKey", file: grantFile, function: "auctionGrantRunFromContext"},
		{name: "auctionGrantRunContextKey", file: grantFile, function: "package level"},
	}
	requireAuctionGrantReferences(t, want, "ExecuteGranted", "WithAuctionGrant", "auctionGrantRunContextKey")
}

func requireAuctionGrantReferences(t *testing.T, want []auctionGrantReference, names ...string) {
	t.Helper()
	sort.Slice(want, func(i, j int) bool { return want[i].String() < want[j].String() })
	got := auctionGrantReferences(t, names...)
	same := len(got) == len(want)
	for index := 0; same && index < len(want); index++ {
		same = got[index] == want[index]
	}
	if !same {
		t.Fatalf("references to %v:\n got %v\nwant %v", names, got, want)
	}
}

// The switch is one constant, written `false` in the source, and the client
// learns it in one place: main hands that constant, by name, to
// ConfigureAuctionGrants. Nothing else names the constant, the client's field
// or the method, so no other code can turn grants on. Turning them on is a
// change to auction_config.go and to this test.
func TestAuctionGrantSwitchIsOneFalseConstantHandedToTheClientOnce(t *testing.T) {
	const (
		grantFile  = "internal/trustedrouter/auction_grant.go"
		clientFile = "internal/trustedrouter/client.go"
		configFile = "cmd/enclave/auction_config.go"
		mainFile   = "cmd/enclave/main.go"
	)
	requireAuctionGrantReferences(t, []auctionGrantReference{
		// The method: its declaration and main's one call.
		{name: "ConfigureAuctionGrants", file: grantFile, function: "ConfigureAuctionGrants"},
		{name: "ConfigureAuctionGrants", file: mainFile, function: "main"},
		// The constant in package main: its declaration and main's one use.
		{name: "auctionGrantsEnabled", file: configFile, function: "package level"},
		{name: "auctionGrantsEnabled", file: mainFile, function: "main"},
		// The client's field of the same name: its declaration, the one
		// write and the one read.
		{name: "auctionGrantsEnabled", file: clientFile, function: "package level"},
		{name: "auctionGrantsEnabled", file: grantFile, function: "ConfigureAuctionGrants"},
		{name: "auctionGrantsEnabled", file: grantFile, function: "authorizeAuctionGrant"},
	}, "ConfigureAuctionGrants", "auctionGrantsEnabled")

	fset := token.NewFileSet()
	config, err := parser.ParseFile(fset, "auction_config.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Decls) != 1 {
		t.Fatalf("auction_config.go holds %d declarations, want the one constant", len(config.Decls))
	}
	declaration, ok := config.Decls[0].(*ast.GenDecl)
	if !ok || declaration.Tok != token.CONST || len(declaration.Specs) != 1 {
		t.Fatalf("auction_config.go must hold exactly one const declaration")
	}
	spec, ok := declaration.Specs[0].(*ast.ValueSpec)
	if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "auctionGrantsEnabled" || spec.Type != nil || len(spec.Values) != 1 {
		t.Fatalf("auction_config.go must declare auctionGrantsEnabled alone, with one value and no type")
	}
	if value, ok := spec.Values[0].(*ast.Ident); !ok || value.Name != "false" {
		t.Fatalf("auctionGrantsEnabled must be written as the literal false")
	}

	mainSource, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, declaration := range mainSource.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Recv != nil || function.Name.Name != "main" {
			continue
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "ConfigureAuctionGrants" {
				return true
			}
			calls++
			if len(call.Args) != 1 {
				t.Errorf("main must call ConfigureAuctionGrants with one argument")
				return true
			}
			if argument, ok := call.Args[0].(*ast.Ident); !ok || argument.Name != "auctionGrantsEnabled" {
				t.Errorf("main must call ConfigureAuctionGrants(auctionGrantsEnabled) and nothing else")
			}
			return true
		})
	}
	if calls != 1 {
		t.Fatalf("main calls ConfigureAuctionGrants %d times, want once", calls)
	}
}
