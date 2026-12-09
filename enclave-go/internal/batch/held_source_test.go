package batch

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The format 3 half of this package lives in the files named held_*.go. This
// test reads them. No path leads from a format 3 job to the cloud key
// service, and the first place to keep it so is the source: these files do
// not name today's protector, its key service or anything that belongs to
// them, and they import nothing that could.

func heldSourceFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "held_") || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files[name] = file
	}
	if len(files) < 2 {
		t.Fatalf("only %d held_*.go files were found", len(files))
	}
	return files
}

func TestHeldSourceDoesNotNameTodaysProtectorOrItsKeyService(t *testing.T) {
	// Everything today's protector is made of and reached by, by name.
	forbidden := map[string]bool{
		"KMS": true, "Protector": true, "EnvelopeProtector": true, "protector": true,
		"encryptedArtifact": true, "batchDEKCacheEntry": true, "batchDEKFlight": true,
		"batchKeyAAD": true, "artifactAAD": true, "batchDEKCacheKey": true,
		"encryptedArtifactVersion": true, "legacyEncryptedArtifactVersion": true,
		"Seal": true, "Open": true, "sealKey": true, "openKey": true,
	}
	// The test's own list has to name things that exist, or it pins nothing.
	declared := map[string]bool{}
	fset := token.NewFileSet()
	today, err := parser.ParseFile(fset, "crypto.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(today, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok {
			declared[ident.Name] = true
		}
		return true
	})
	for name := range forbidden {
		if name != "protector" && !declared[name] {
			t.Errorf("%q is on the list and is not a name in crypto.go any more", name)
		}
	}

	for fileName, file := range heldSourceFiles(t) {
		ast.Inspect(file, func(node ast.Node) bool {
			if ident, ok := node.(*ast.Ident); ok && forbidden[ident.Name] {
				t.Errorf("%s names %q", fileName, ident.Name)
			}
			return true
		})
	}
}

func TestHeldSourceImports(t *testing.T) {
	const format3Path = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	seenFormat3 := false
	for fileName, file := range heldSourceFiles(t) {
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path == format3Path {
				seenFormat3 = true
				continue
			}
			// Anything else has to be a package of the standard library: no
			// dot in the first element of its path.
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") {
				t.Errorf("%s imports %q", fileName, path)
			}
		}
	}
	if !seenFormat3 {
		t.Error("no held_*.go file imports the formats package")
	}
}
