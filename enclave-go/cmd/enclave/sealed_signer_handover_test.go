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
// says, while the create's keys stay behind the create switch: they are
// handed over once as well, by a statement of the same body that asks that
// switch and does nothing else.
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
		assignments := map[string]int{}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if assign, ok := n.(*ast.AssignStmt); ok {
				for _, to := range assign.Lhs {
					assignments[source(to)]++
				}
			}
			return true
		})
		if assignments["config.Signer"] != 1 || assignments["config.Sealed"] != 1 {
			t.Fatalf("configureSealedStorage sets the signer %d times and the create's keys %d times, want once each",
				assignments["config.Signer"], assignments["config.Sealed"])
		}
		withoutManager, handed, created := -1, -1, -1
		for i, statement := range fn.Body.List {
			text := source(statement)
			if strings.HasPrefix(text, "if mgr == nil {") {
				withoutManager = i
			}
			if text == "config.Signer = &sealedCustodyHeldKeyring{manager: mgr}" {
				handed = i
			}
			if text == "if sealedCreateMode != \"off\" {\n\tconfig.Sealed = &sealedCustodyHeldKeyring{manager: mgr}\n}" {
				created = i
			}
		}
		if handed < 0 || withoutManager < 0 || handed < withoutManager {
			t.Fatalf("the signer is not handed over in the body after the return without a manager (at %d, the return at %d)", handed, withoutManager)
		}
		if created < withoutManager {
			t.Fatalf("the create's keys are not handed over in the body under the create switch, after the return without a manager (at %d, the return at %d)", created, withoutManager)
		}
		return
	}
	t.Fatal("configureSealedStorage is not declared")
}
