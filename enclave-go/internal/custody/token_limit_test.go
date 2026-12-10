package custody

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"testing"
)

// TestTheTokenLimitIsTheSameInEveryLayer ties three limits together. The
// gateway bounds the size of an attestation token where it asks the launcher
// for one, where it verifies one and in the custody messages. If the limit
// of the messages were the smallest, an image whose token had grown past it
// would still get and verify tokens and could hand no key on or take one,
// and nothing would say why. So all three are one number.
func TestTheTokenLimitIsTheSameInEveryLayer(t *testing.T) {
	for _, file := range []string{
		"cstoken/cstoken.go",
		"../attestation/attestation_gcp.go",
	} {
		got, ok := sourceConstant(t, file, "maxTokenBytes")
		if !ok {
			t.Errorf("%s declares no constant maxTokenBytes", file)
			continue
		}
		if got != maxTokenBytes {
			t.Errorf("%s: maxTokenBytes is %d, custody's is %d", file, got, maxTokenBytes)
		}
	}
}

// sourceConstant returns the value of the integer constant name declared at
// the top level of a Go source file.
func sourceConstant(t *testing.T, file, name string) (int64, bool) {
	t.Helper()
	source, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, file, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range parsed.Decls {
		gen, isGen := decl.(*ast.GenDecl)
		if !isGen || gen.Tok != token.CONST {
			continue
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			for i, ident := range value.Names {
				if ident.Name != name || i >= len(value.Values) {
					continue
				}
				text := string(source[fset.Position(value.Values[i].Pos()).Offset:fset.Position(value.Values[i].End()).Offset])
				evaluated, err := types.Eval(token.NewFileSet(), nil, token.NoPos, text)
				if err != nil || evaluated.Value == nil {
					t.Fatalf("%s: cannot evaluate %s = %s", file, name, text)
				}
				n, exact := constant.Int64Val(evaluated.Value)
				if !exact {
					t.Fatalf("%s: %s is not an integer", file, name)
				}
				return n, true
			}
		}
	}
	return 0, false
}
