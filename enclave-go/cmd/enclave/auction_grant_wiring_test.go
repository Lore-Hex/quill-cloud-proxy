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
	var found []auctionGrantReference
	forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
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
	})
	sort.Slice(found, func(i, j int) bool { return found[i].String() < found[j].String() })
	return found
}

// forEachAuctionSourceFile parses every non-test Go file of the module,
// whatever its build constraints, and hands each to visit with its path
// relative to the module root.
func forEachAuctionSourceFile(t *testing.T, visit func(relative string, parsed *ast.File)) {
	t.Helper()
	const moduleRoot = "../.."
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
		visit(filepath.ToSlash(relative), parsed)
		return nil
	})
	if err != nil {
		t.Fatalf("read module source: %v", err)
	}
	// The walk must have seen the module, not an empty directory.
	if files < 100 {
		t.Fatalf("read only %d non-test Go files under %s", files, moduleRoot)
	}
}

// With the measured switch off, the binary behaves as it did before auction
// grants existed only if no request context can come to carry a grant. This
// test pins the full chain: the context key is written in one place
// (WithAuctionGrant), WithAuctionGrant is called in one place (ExecuteGranted),
// ExecuteGranted is declared on the enclave executor and the batch worker
// interface, and there is exactly one non-test call to a method named
// ExecuteGranted: invokeAuctionGrantedItem in internal/batch/auction_worker.go.
func TestAuctionGrantProductionCallerIsPinned(t *testing.T) {
	const (
		grantFile        = "internal/trustedrouter/auction_grant.go"
		executorFile     = "cmd/enclave/batch_executor.go"
		batchServiceFile = "internal/batch/auction_service.go"
		batchWorkerFile  = "internal/batch/auction_worker.go"
	)
	want := []auctionGrantReference{
		// The executor method declaration, the worker interface method, and the
		// single non-test call in the Pool worker.
		{name: "ExecuteGranted", file: executorFile, function: "ExecuteGranted"},
		{name: "ExecuteGranted", file: batchServiceFile, function: "package level"},
		{name: "ExecuteGranted", file: batchWorkerFile, function: "invokeAuctionGrantedItem"},
		// The constructor: its declaration and the executor's one call.
		{name: "WithAuctionGrant", file: executorFile, function: "ExecuteGranted"},
		{name: "WithAuctionGrant", file: grantFile, function: "WithAuctionGrant"},
		// The context key: its type, the one write and the one read.
		{name: "auctionGrantRunContextKey", file: grantFile, function: "WithAuctionGrant"},
		{name: "auctionGrantRunContextKey", file: grantFile, function: "auctionGrantRunFromContext"},
		{name: "auctionGrantRunContextKey", file: grantFile, function: "package level"},
	}
	requireAuctionGrantReferences(t, want, "ExecuteGranted", "WithAuctionGrant", "auctionGrantRunContextKey")

	// Also pin explicitly every non-test call expression targeting a method
	// named ExecuteGranted.
	var calls []string
	forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
		for _, declaration := range parsed.Decls {
			function := "package level"
			if decl, ok := declaration.(*ast.FuncDecl); ok {
				function = decl.Name.Name
			}
			ast.Inspect(declaration, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch fun := call.Fun.(type) {
				case *ast.SelectorExpr:
					if fun.Sel.Name == "ExecuteGranted" {
						calls = append(calls, relative+" ("+function+")")
					}
				case *ast.Ident:
					if fun.Name == "ExecuteGranted" {
						calls = append(calls, relative+" ("+function+")")
					}
				}
				return true
			})
		}
	})
	sort.Strings(calls)
	wantCalls := []string{batchWorkerFile + " (invokeAuctionGrantedItem)"}
	if strings.Join(calls, "\n") != strings.Join(wantCalls, "\n") {
		t.Fatalf("non-test calls to ExecuteGranted:\n got %v\nwant %v", calls, wantCalls)
	}
}

// AuctionOptions activates the Pool worker and buyer routes on batch.Service.
// Outside tests it must be constructed only inside `if auctionGrantsEnabled { ... }`
// in main, so the measured switch alone controls whether the worker runs.
func TestAuctionOptionsConstructedOnlyUnderMeasuredSwitchInMain(t *testing.T) {
	const mainFile = "cmd/enclave/main.go"

	var constructions []string
	forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
		for _, declaration := range parsed.Decls {
			function := "package level"
			if decl, ok := declaration.(*ast.FuncDecl); ok {
				function = decl.Name.Name
			}
			var stack []ast.Node
			ast.Inspect(declaration, func(node ast.Node) bool {
				if node == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, node)

				isAuctionOptionsType := func(expr ast.Expr) bool {
					switch typ := expr.(type) {
					case *ast.Ident:
						return typ.Name == "AuctionOptions"
					case *ast.SelectorExpr:
						return typ.Sel.Name == "AuctionOptions"
					default:
						return false
					}
				}

				inMeasuredIfBody := func() bool {
					if relative != mainFile || function != "main" {
						return false
					}
					for i := len(stack) - 2; i >= 0; i-- {
						ifStmt, ok := stack[i].(*ast.IfStmt)
						if !ok {
							continue
						}
						cond, ok := ifStmt.Cond.(*ast.Ident)
						if !ok || cond.Name != "auctionGrantsEnabled" {
							continue
						}
						if i+1 < len(stack) && stack[i+1] == ifStmt.Body {
							return true
						}
					}
					return false
				}

				switch value := node.(type) {
				case *ast.CompositeLit:
					if isAuctionOptionsType(value.Type) {
						loc := relative + " (" + function + ")"
						if inMeasuredIfBody() {
							constructions = append(constructions, "guarded:"+loc)
						} else {
							constructions = append(constructions, "unguarded:"+loc)
						}
					}
				case *ast.CallExpr:
					if ident, ok := value.Fun.(*ast.Ident); ok && ident.Name == "new" && len(value.Args) == 1 && isAuctionOptionsType(value.Args[0]) {
						constructions = append(constructions, "new:"+relative+" ("+function+")")
					}
				}
				return true
			})
		}
	})
	sort.Strings(constructions)
	want := []string{"guarded:" + mainFile + " (main)"}
	if strings.Join(constructions, "\n") != strings.Join(want, "\n") {
		t.Fatalf("non-test AuctionOptions constructions:\n got %v\nwant %v", constructions, want)
	}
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
		// The constant in package main: its declaration and main's two uses
		// (ConfigureAuctionGrants and gating batch.Options.Auction).
		{name: "auctionGrantsEnabled", file: configFile, function: "package level"},
		{name: "auctionGrantsEnabled", file: mainFile, function: "main"},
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
	ifGuards := 0
	for _, declaration := range mainSource.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Recv != nil || function.Name.Name != "main" {
			continue
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if ifStmt, ok := node.(*ast.IfStmt); ok {
				if cond, ok := ifStmt.Cond.(*ast.Ident); ok && cond.Name == "auctionGrantsEnabled" {
					ifGuards++
				}
			}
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
	if ifGuards != 1 {
		t.Fatalf("main guards batch AuctionOptions with `if auctionGrantsEnabled` %d times, want once", ifGuards)
	}
}

// A granted authorization exists only if authorizeAuctionGrant made it, and a
// run exists only if WithAuctionGrant made it: those two functions hold every
// check. This test pins both from the source. The authorization's auctionRun
// member is set in one place (a composite literal there; no assignment, no
// address taken anywhere), and an AuctionGrantRun is made in one place (every
// other mention of the type is the pointer type or the declaration itself).
func TestAuctionGrantRunAndAuthorizationAreEachMadeInOnePlace(t *testing.T) {
	const grantFile = "internal/trustedrouter/auction_grant.go"
	var got []string
	forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
		got = append(got, auctionRunConstructionNotes(relative, parsed)...)
	})
	sort.Strings(got)
	want := []string{
		"AuctionGrantRun made in " + grantFile + " (WithAuctionGrant)",
		"auctionRun set in a composite literal in " + grantFile + " (authorizeAuctionGrant)",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("where a run and a granted authorization are made:\n got %v\nwant %v", got, want)
	}
}

// auctionRunConstructionNotes lists, for one parsed file, every place that
// sets an authorization's auctionRun member or that makes, or could make, an
// AuctionGrantRun other than through its pointer type alone.
func auctionRunConstructionNotes(relative string, parsed *ast.File) []string {
	var got []string
	for _, declaration := range parsed.Decls {
		function := "package level"
		if decl, ok := declaration.(*ast.FuncDecl); ok {
			function = decl.Name.Name
		}
		var stack []ast.Node
		ast.Inspect(declaration, func(node ast.Node) bool {
			if node == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, node)
			parent := func(depth int) ast.Node {
				if len(stack) <= depth {
					return nil
				}
				return stack[len(stack)-1-depth]
			}
			note := func(what string) {
				got = append(got, what+" in "+relative+" ("+function+")")
			}
			switch value := node.(type) {
			case *ast.KeyValueExpr:
				if key, ok := value.Key.(*ast.Ident); ok && key.Name == "auctionRun" {
					note("auctionRun set in a composite literal")
				}
			case *ast.CompositeLit:
				// A literal without field names could set the run by its
				// position, where no key would show it. Only this package
				// can write one, the member being unexported. An element of
				// a list or map literal may be written without its type,
				// which is then read from the literal around it.
				if auctionLiteralMakesAuthorization(value, stack) &&
					strings.HasPrefix(relative, "internal/trustedrouter/") && len(value.Elts) > 0 {
					if _, keyed := value.Elts[0].(*ast.KeyValueExpr); !keyed {
						note("Authorization made without field names")
					}
				}
			case *ast.AssignStmt:
				for _, target := range value.Lhs {
					if selector, ok := ast.Unparen(target).(*ast.SelectorExpr); ok && selector.Sel.Name == "auctionRun" {
						note("auctionRun assigned")
					}
				}
			case *ast.UnaryExpr:
				if selector, ok := ast.Unparen(value.X).(*ast.SelectorExpr); ok && value.Op == token.AND && selector.Sel.Name == "auctionRun" {
					note("address of auctionRun taken")
				}
			case *ast.Ident:
				if value.Name != "AuctionGrantRun" {
					return true
				}
				// The mention itself, or the qualified name it is the
				// last part of in another package.
				use, depth := ast.Node(value), 1
				if selector, ok := parent(1).(*ast.SelectorExpr); ok && selector.Sel == value {
					use, depth = selector, 2
				}
				switch around := parent(depth).(type) {
				case *ast.StarExpr:
					// The pointer type: a parameter, a result, a member.
					// It is noted where it could make a run after all:
					// as a declared type, alone or inside list and map
					// types, and inside the list or map type of a
					// literal, whose elements and keys may be written
					// without their type.
					inner := ast.Node(around)
					for up := depth + 1; ; up++ {
						outer := parent(up)
						switch typed := outer.(type) {
						case *ast.ArrayType, *ast.MapType, *ast.ParenExpr:
							inner = outer
							continue
						case *ast.CompositeLit:
							if typed.Type == inner {
								note("AuctionGrantRun pointers listed in a literal")
							}
						case *ast.TypeSpec:
							note("AuctionGrantRun pointer type declared")
						}
						break
					}
				case *ast.TypeSpec:
					if around.Name != value {
						note("AuctionGrantRun used as a value type")
					}
				case *ast.CompositeLit:
					if around.Type == use {
						note("AuctionGrantRun made")
					} else {
						note("AuctionGrantRun used as a value")
					}
				default:
					note("AuctionGrantRun used as a value")
				}
			}
			return true
		})
	}
	return got
}

// auctionLiteralMakesAuthorization reports whether a literal makes an
// Authorization: its own type names it, or it is written without a type
// inside a list or map literal whose elements are Authorizations or
// pointers to them. The stack ends with the literal itself.
func auctionLiteralMakesAuthorization(literal *ast.CompositeLit, stack []ast.Node) bool {
	if literal.Type != nil {
		name, ok := literal.Type.(*ast.Ident)
		return ok && name.Name == "Authorization"
	}
	for index := len(stack) - 2; index >= 0; index-- {
		if around, ok := stack[index].(*ast.CompositeLit); ok && around.Type != nil {
			return auctionTypeHoldsAuthorization(around.Type)
		}
	}
	return false
}

func auctionTypeHoldsAuthorization(expr ast.Expr) bool {
	switch typed := expr.(type) {
	case *ast.Ident:
		return typed.Name == "Authorization"
	case *ast.StarExpr:
		return auctionTypeHoldsAuthorization(typed.X)
	case *ast.ParenExpr:
		return auctionTypeHoldsAuthorization(typed.X)
	case *ast.ArrayType:
		return auctionTypeHoldsAuthorization(typed.Elt)
	case *ast.MapType:
		return auctionTypeHoldsAuthorization(typed.Key) || auctionTypeHoldsAuthorization(typed.Value)
	}
	return false
}

// The scanner above notes each way a run or a granted authorization could be
// made outside the two functions that hold the checks, and notes nothing for
// the uses the source legitimately has.
func TestAuctionGrantConstructionScannerSeesEachWayToMakeARun(t *testing.T) {
	const inPackage = "internal/trustedrouter/snippet.go"
	for _, tc := range []struct{ name, relative, source, want string }{
		{"a literal", inPackage, `var x = AuctionGrantRun{}`, "AuctionGrantRun made"},
		{"the address of a literal", inPackage, `var x = &AuctionGrantRun{}`, "AuctionGrantRun made"},
		{"new", inPackage, `var x = new(AuctionGrantRun)`, "AuctionGrantRun used as a value"},
		{"a variable of the type", inPackage, `var x AuctionGrantRun`, "AuctionGrantRun used as a value"},
		{"a list of values", inPackage, `var x [1]AuctionGrantRun`, "AuctionGrantRun used as a value"},
		{"an element written without its type", inPackage, `var x = []*AuctionGrantRun{{}}`, "AuctionGrantRun pointers listed in a literal"},
		{"an element two lists deep", inPackage, `var x = map[string][]*AuctionGrantRun{"a": {{}}}`, "AuctionGrantRun pointers listed in a literal"},
		{"a map key written without its type", inPackage, `var x = map[*AuctionGrantRun]bool{{}: true}`, "AuctionGrantRun pointers listed in a literal"},
		{"an element in another package", "cmd/enclave/snippet.go", `var x = []*trustedrouter.AuctionGrantRun{{}}`, "AuctionGrantRun pointers listed in a literal"},
		{"a declared list type", inPackage, `type runs []*AuctionGrantRun`, "AuctionGrantRun pointer type declared"},
		{"a declared pointer type", inPackage, `type runPointer = *AuctionGrantRun`, "AuctionGrantRun pointer type declared"},
		{"a second struct type", inPackage, `type other AuctionGrantRun`, "AuctionGrantRun used as a value type"},
		{"the member assigned", inPackage, `func f(a *Authorization, r *AuctionGrantRun) { a.auctionRun = r }`, "auctionRun assigned"},
		{"the member's address taken", inPackage, `func f(a *Authorization) { _ = &a.auctionRun }`, "address of auctionRun taken"},
		{"the member set by name", inPackage, `func f(r *AuctionGrantRun) *Authorization { return &Authorization{auctionRun: r} }`, "auctionRun set in a composite literal"},
		{"the member set by position", inPackage, `var x = Authorization{nil, nil}`, "Authorization made without field names"},
		{"the member set by position in a list", inPackage, `var x = []*Authorization{{nil, nil}}`, "Authorization made without field names"},
		{"the member set by position in a list of values", inPackage, `var x = [2]Authorization{{nil, nil}}`, "Authorization made without field names"},
		{"the member set by position in a map", inPackage, `var x = map[string]*Authorization{"a": {nil, nil}}`, "Authorization made without field names"},
		// Controls: what the source legitimately has is not noted.
		{"the pointer type in a signature", inPackage, `func f(r *AuctionGrantRun) *AuctionGrantRun { return r }`, ""},
		{"a list of pointers in a signature", inPackage, `func f(r []*AuctionGrantRun, m map[string]*AuctionGrantRun) {}`, ""},
		{"the pointer type as a member", inPackage, `type holder struct{ run *AuctionGrantRun }`, ""},
		{"the declaration itself", inPackage, `type AuctionGrantRun struct{ used bool }`, ""},
		{"a list of authorizations made elsewhere", inPackage, `func f(a, b *Authorization) []*Authorization { return []*Authorization{a, b} }`, ""},
		{"authorizations listed with field names", inPackage, `var x = []*Authorization{{Model: "m"}, {}}`, ""},
		{"another type set by position in a list", inPackage, `var x = []pair{{nil, nil}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := parser.ParseFile(token.NewFileSet(), "snippet.go", "package snippet\n\n"+tc.source+"\n", parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("the snippet does not parse: %v", err)
			}
			got := auctionRunConstructionNotes(tc.relative, parsed)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("noted %v, want nothing", got)
				}
				return
			}
			if len(got) != 1 || !strings.HasPrefix(got[0], tc.want+" in "+tc.relative+" (") {
				t.Fatalf("noted %v, want one note of %q", got, tc.want)
			}
		})
	}
}
