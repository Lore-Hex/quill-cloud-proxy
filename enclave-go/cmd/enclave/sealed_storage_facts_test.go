package main

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"
)

// The process's shadow facts reach the batch service in one place, with the
// storage switch: the one batch.HeldRuntime that configureSealedStorage
// builds hands over their observer as its Shadow. Nothing else names the
// facts or the observer's constructor. The service tells the observer
// anything only in shadow (internal/batch, TestShadowFactsOffKeepsNothing),
// and the switch ships "off" (TestSealedStorageSourceSeam).
func TestSealedShadowFactsAreHandedOverWithTheSwitch(t *testing.T) {
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "sealedShadowFacts", file: "cmd/enclave/sealed_storage_facts_gcp.go", function: "package level"},
		{name: "sealedShadowFacts", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "configureSealedStorage"},
		{name: "ShadowFactsObserver", file: "internal/batch/shadow_facts.go", function: "ShadowFactsObserver"},
		{name: "ShadowFactsObserver", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "configureSealedStorage"},
	}, "sealedShadowFacts", "ShadowFactsObserver")

	fset := token.NewFileSet()
	held, err := parser.ParseFile(fset, "sealed_custody_held_gcp.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	shadows := 0
	ast.Inspect(held, func(n ast.Node) bool {
		literal, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if selector, ok := literal.Type.(*ast.SelectorExpr); !ok || selector.Sel.Name != "HeldRuntime" {
			return true
		}
		for _, element := range literal.Elts {
			pair, ok := element.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			if key, ok := pair.Key.(*ast.Ident); !ok || key.Name != "Shadow" {
				continue
			}
			shadows++
			var value strings.Builder
			if err := printer.Fprint(&value, fset, pair.Value); err != nil {
				t.Fatal(err)
			}
			if value.String() != "batch.ShadowFactsObserver(&sealedShadowFacts)" {
				t.Errorf("the held runtime's Shadow is %s", value.String())
			}
		}
		return true
	})
	if shadows != 1 {
		t.Fatalf("the held runtime's Shadow is set %d times, want once", shadows)
	}

	// The facts are one value of the process, declared without a value: no
	// work at initialization, and nothing else in their file.
	declared, err := parser.ParseFile(fset, "sealed_storage_facts_gcp.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	vars := 0
	for _, decl := range declared.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			t.Fatal("sealed_storage_facts_gcp.go declares a function")
		}
		if gen.Tok == token.IMPORT {
			continue
		}
		if gen.Tok != token.VAR || len(gen.Specs) != 1 {
			t.Fatal("sealed_storage_facts_gcp.go must declare the facts and nothing else")
		}
		spec := gen.Specs[0].(*ast.ValueSpec)
		var typ strings.Builder
		if err := printer.Fprint(&typ, fset, spec.Type); err != nil {
			t.Fatal(err)
		}
		if len(spec.Names) != 1 || spec.Names[0].Name != "sealedShadowFacts" || len(spec.Values) != 0 || typ.String() != "shadowfacts.Facts" {
			t.Fatalf("the facts are declared as %v %s with %d values", spec.Names, typ.String(), len(spec.Values))
		}
		vars++
	}
	if vars != 1 {
		t.Fatalf("%d declarations of the facts", vars)
	}
}
