package batch

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestStorageServiceBoundaries(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, "storage_create") || name == "storage_sealed_run.go" {
			requireHeldCreateBoundary(t, name, file)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && (id.Name == "decodeJob" || id.Name == "decodeAuctionJob") && name != "storage.go" {
					t.Errorf("record decoder outside storage boundary: %s %s", name, fn.Name.Name)
				}
				method, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				// The shadow seam of today's protector is reached from the
				// format dispatch alone, and from the protector's own Seal and
				// Open, which are it with nothing shown.
				if method.Sel.Name == "sealSide" || method.Sel.Name == "openSide" {
					switch {
					case name == "storage.go" && (fn.Name.Name == "openArtifact" || fn.Name.Name == "sealArtifact"):
					case name == "crypto.go" && (fn.Name.Name == "Seal" || fn.Name.Name == "Open"):
					default:
						t.Errorf("cloud protector's shadow seam outside format dispatch: %s %s", name, fn.Name.Name)
					}
					return true
				}
				receiver, ok := method.X.(*ast.SelectorExpr)
				if !ok || receiver.Sel.Name != "protector" {
					return true
				}
				if method.Sel.Name != "Seal" && method.Sel.Name != "Open" {
					return true
				}
				// Format 2 creates seal their input through sealArtifact too.
				switch fn.Name.Name {
				case "openArtifact", "sealArtifact":
				default:
					t.Errorf("cloud protector outside format dispatch: %s %s", name, fn.Name.Name)
				}
				return true
			})
		}
	}
}

// The service owns today's protector as well as the held one. The create
// path for format 3 must never name the former or call the helpers that
// fall back to it for an operation with no storage context.
func requireHeldCreateBoundary(t *testing.T, name string, file *ast.File) {
	t.Helper()
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			switch x.Name {
			case "KMS", "Protector", "EnvelopeProtector", "sideProtector",
				"sealArtifact", "openArtifact", "writeManagedFormat2", "writePoolFormat2":
				t.Errorf("%s: format 3 create refers to %s", name, x.Name)
			}
		case *ast.SelectorExpr:
			if x.Sel.Name == "protector" {
				if parent, ok := x.X.(*ast.SelectorExpr); !ok || parent.Sel.Name != "storage" {
					t.Errorf("%s: format 3 create may reach only storage.protector", name)
				}
			}
		}
		return true
	})
}
