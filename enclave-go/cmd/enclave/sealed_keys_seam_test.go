package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"testing"
)

// TestSealedKeysHandedOver pins how the sealed key interface reaches the
// batch service: one statement of this package sets a held runtime's Sealed,
// in configureSealedStorage, to the adapter over the manager that function
// was given. Nothing else builds the adapter for it or sets it elsewhere.
func TestSealedKeysHandedOver(t *testing.T) {
	const file, function, want = "sealed_custody_held_gcp.go", "configureSealedStorage", "&sealedCustodyHeldKeyring{manager: mgr}"
	files := token.NewFileSet()
	parsed, err := parser.ParseFile(files, file, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	assigned := 0
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			assign, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, left := range assign.Lhs {
				target, ok := left.(*ast.SelectorExpr)
				if !ok || target.Sel.Name != "Sealed" {
					continue
				}
				assigned++
				if fn.Name.Name != function {
					t.Errorf("%s sets a Sealed", fn.Name.Name)
				}
				if assign.Tok != token.ASSIGN || len(assign.Lhs) != len(assign.Rhs) {
					t.Errorf("%s sets Sealed in a statement of another form", fn.Name.Name)
					continue
				}
				var value bytes.Buffer
				if err := printer.Fprint(&value, files, assign.Rhs[i]); err != nil {
					t.Fatal(err)
				}
				if value.String() != want {
					t.Errorf("Sealed is set to %s, want %s", value.String(), want)
				}
			}
			return true
		})
		// A composite literal that names the member would set it as well.
		ast.Inspect(fn, func(n ast.Node) bool {
			pair, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			if key, ok := pair.Key.(*ast.Ident); ok && key.Name == "Sealed" {
				t.Errorf("%s sets Sealed in a literal", fn.Name.Name)
			}
			return true
		})
	}
	if assigned != 1 {
		t.Fatalf("Sealed is set %d times in %s, want once", assigned, file)
	}
}
