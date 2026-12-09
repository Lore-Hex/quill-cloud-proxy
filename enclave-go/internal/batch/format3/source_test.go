package format3

import (
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// These tests read the package's own source. They pin what it may import,
// and that it has no name for the cloud key service: format 3 has no path to
// that service, and the first place to keep it so is here.

// sourceFiles returns the names of the package's Go files that are not tests.
func sourceFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		names = append(names, name)
	}
	if len(names) < 8 {
		t.Fatalf("only %d source files were found", len(names))
	}
	return names
}

func TestSourceImportsOnlyTheseStandardPackages(t *testing.T) {
	allowed := []string{
		"bytes",
		"crypto/aes", "crypto/cipher", "crypto/sha256",
		"encoding/base64", "encoding/binary", "encoding/hex",
		"errors", "math", "strconv",
	}
	seen := map[string]bool{}
	fset := token.NewFileSet()
	for _, name := range sourceFiles(t) {
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			seen[path] = true
			if !slices.Contains(allowed, path) {
				t.Errorf("%s imports %q, which this package may not use", name, path)
			}
			if spec.Name != nil {
				t.Errorf("%s imports %q under another name", name, path)
			}
		}
	}
	for _, path := range allowed {
		if !seen[path] {
			t.Errorf("%q is allowed and no longer imported: take it off the list", path)
		}
		if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") {
			t.Errorf("%q on the list is not a package of the standard library", path)
		}
	}
}

func TestSourceHasNoNameForTheCloudKeyService(t *testing.T) {
	// Not in an identifier, a string or a comment, in any letter case. The
	// tests name it, as input that a reader has to refuse.
	for _, name := range sourceFiles(t) {
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(source))
		for _, word := range []string{"kms", "byokcache", "unwrapper"} {
			if at := strings.Index(lower, word); at >= 0 {
				line := 1 + strings.Count(lower[:at], "\n")
				t.Errorf("%s:%d names %q", name, line, word)
			}
		}
	}
}
