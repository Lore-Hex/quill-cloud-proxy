package shadowaudit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	gateway   = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go"
	collector = gateway + "/collector"
	shared    = gateway + "/internal/custody"
)

// The verifier is a separate offline module. Inspect source across build
// tags, including files that the gateway's tests never compile.
func allowedFile(file *ast.File, offline bool) bool {
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return false
		}
		if !offline {
			if path == collector || strings.HasPrefix(path, collector+"/") {
				return false
			}
			continue
		}
		if spec.Name != nil {
			return false
		}
		switch path {
		case "bytes", "context", "crypto/rsa", "crypto/sha256", "crypto/x509", "errors", "regexp", "strconv", "time", shared, shared + "/cstoken":
		default:
			return false
		}
	}
	if !offline {
		return true
	}
	ok := true
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.FuncDecl:
			if n.Name.Name == "init" {
				ok = false
			}
		case *ast.Ident:
			switch n.Name {
			case "print", "println", "SelfClaims", "SelfImageDigest":
				ok = false
			}
		case *ast.SelectorExpr:
			if pkg, is := n.X.(*ast.Ident); is && (pkg.Name == "custody" || pkg.Name == "cstoken") {
				switch n.Sel.Name {
				case "BootID", "VerifyShadowSnapshot", "CheckShadowSnapshotName", "AudiencePeer", "ShadowSampleBounds", "ShadowSnapshotFresh", "KeySource", "Verifier", "ProductionPolicy":
				default:
					ok = false
				}
			}
		}
		return ok
	})
	return ok
}

func TestOfflineBoundary(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	mod, err := os.ReadFile(filepath.Join(root, "collector", "go.mod"))
	if err != nil || string(mod) != "module "+collector+"\n\ngo 1.26.12\n\nrequire "+gateway+" v0.0.0\n\nreplace "+gateway+" => ..\n" {
		t.Fatal("keep the offline module pinned to the reviewed parent")
	}
	gatewayFiles, offlineFiles := 0, 0
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		offline := strings.HasPrefix(rel, "collector/")
		if offline && entry.Name() == "go.mod" && rel != "collector/go.mod" {
			t.Error("unexpected nested module")
		}
		if entry.IsDir() || !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		mode := parser.ImportsOnly
		if offline {
			offlineFiles++
			mode = parser.SkipObjectResolution
		} else {
			gatewayFiles++
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, mode)
		if err != nil {
			return err
		}
		if !allowedFile(file, offline) {
			t.Errorf("unexpected offline boundary in %s", rel)
		}
		return nil
	})
	if err != nil || offlineFiles == 0 || gatewayFiles < 100 {
		t.Fatal("incomplete source scan", err)
	}
}

func TestOfflineBoundaryExamples(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		offline    bool
	}{
		{"reverse", "import \"" + collector + "/internal/shadowaudit\"", false},
		{"transport", "import \"net/http\"", true},
		{"alias", "import other \"" + shared + "\"", true},
		{"init", "func init(){}", true},
		{"output", "func f(){println(0)}", true},
		{"unsigned", "var f=cstoken.SelfClaims", true},
		{"identity", "var f=custody.NewIdentity", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file, err := parser.ParseFile(token.NewFileSet(), "", "package sample\n"+tc.body, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if allowedFile(file, tc.offline) {
				t.Fatal("unexpected source accepted")
			}
		})
	}
}
