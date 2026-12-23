package main

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"
)

// The epoch's signer reaches the batch service wherever custody runs:
// configureSealedStorage hands it over once, in its own body and not under
// any switch, after the return for a build without a manager. Workers then
// sign each answer and summary of a sealed job whatever the create switch
// says, while the create's keys stay behind the create switch.
func TestSealedSignerIsHandedOverWheneverCustodyRuns(t *testing.T) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "sealed_custody_held_gcp.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	source := func(node ast.Node) string {
		var text strings.Builder
		if err := printer.Fprint(&text, fset, node); err != nil {
			t.Fatal(err)
		}
		return text.String()
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "configureSealedStorage" {
			continue
		}
		assignments := 0
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Lhs) == 1 && source(assign.Lhs[0]) == "config.Signer" {
				assignments++
			}
			return true
		})
		if assignments != 1 {
			t.Fatalf("configureSealedStorage sets the signer %d times, want once", assignments)
		}
		withoutManager, handed := -1, -1
		for i, statement := range fn.Body.List {
			text := source(statement)
			if strings.HasPrefix(text, "if mgr == nil {") {
				withoutManager = i
			}
			if text == "config.Signer = &sealedCustodyHeldKeyring{manager: mgr}" {
				handed = i
			}
		}
		if handed < 0 || withoutManager < 0 || handed < withoutManager {
			t.Fatalf("the signer is not handed over in the body after the return without a manager (at %d, the return at %d)", handed, withoutManager)
		}
		return
	}
	t.Fatal("configureSealedStorage is not declared")
}
