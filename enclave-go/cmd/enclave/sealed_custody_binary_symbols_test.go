//go:build cloud_gcp && llm_multi

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

const sealedCustodyModulePath = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go"

var sealedCustodyPackagePaths = []string{
	sealedCustodyModulePath + "/internal/custody",
	sealedCustodyModulePath + "/internal/custody/cstoken",
	sealedCustodyModulePath + "/internal/custody/manager",
	sealedCustodyModulePath + "/internal/custody/gcsdrop",
	sealedCustodyModulePath + "/internal/custody/trustfetch",
}

// TestSealedCustodyBuiltBinarySymbols builds the production GCP/multi gateway
// binary (without ever executing it) and inspects its linked symbol table with
// `go tool nm`.
//
// This is the check of the real property: that none of the five custody
// packages contributes start-up initialization work to the built gateway, and
// that with sealedCustodyMode at "off" the linker drops the custody wiring
// symbols in main as well as every code symbol (type T or t) of the five
// custody packages. The source rules beside it exist to give a precise source
// position early.
func TestSealedCustodyBuiltBinarySymbols(t *testing.T) {
	goBin := findGoToolBinary(t)
	moduleRoot := resolveEnclaveModuleRoot(t)

	outBin := filepath.Join(t.TempDir(), "enclave-symbol-check")

	buildCtx, buildCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer buildCancel()
	buildCmd := exec.CommandContext(buildCtx, goBin, "build", "-tags", "cloud_gcp,llm_multi", "-o", outBin, "./cmd/enclave")
	buildCmd.Dir = moduleRoot
	buildCmd.Env = os.Environ()
	buildOut, err := buildCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build -tags cloud_gcp,llm_multi ./cmd/enclave failed: %v\nlast build output lines:\n%s",
			err, lastOutputLines(string(buildOut), 40))
	}

	nmCtx, nmCancel := context.WithTimeout(context.Background(), time.Minute)
	defer nmCancel()
	nmCmd := exec.CommandContext(nmCtx, goBin, "tool", "nm", outBin)
	nmCmd.Dir = moduleRoot
	nmCmd.Env = os.Environ()
	var nmStdout, nmStderr bytes.Buffer
	nmCmd.Stdout = &nmStdout
	nmCmd.Stderr = &nmStderr
	if err := nmCmd.Run(); err != nil {
		t.Fatalf("go tool nm failed: %v\nlast stderr lines:\n%s",
			err, lastOutputLines(nmStderr.String(), 40))
	}

	offForbiddenMainSymbols := []string{
		"main.startSealedCustody",
		"main.startSealedCustodyWithMode",
		"main.maybeServeSealingKey",
		"main.serveSealingKey",
		"main.sealedCustodyManager",
	}

	var (
		symbols         []nmSymbol
		sawMainMain     bool
		custodyInits    []string
		custodyCodeSyms []string
		custodyDataSyms []string
		offMainFound    []string
	)

	scanner := bufio.NewScanner(&nmStdout)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		sym, ok := parseGoToolNMSymbol(scanner.Text())
		if !ok {
			continue
		}
		symbols = append(symbols, sym)
		if sym.name == "main.main" {
			sawMainMain = true
		}
		for _, pkg := range sealedCustodyPackagePaths {
			if isCustodyInitSymbol(sym.name, pkg) {
				custodyInits = append(custodyInits, sym.name)
			}
			if strings.HasPrefix(sym.name, pkg+".") {
				entry := sym.typ + " " + sym.name
				if sym.typ == "T" || sym.typ == "t" {
					custodyCodeSyms = append(custodyCodeSyms, entry)
				} else {
					custodyDataSyms = append(custodyDataSyms, entry)
				}
			}
		}
		for _, forbidden := range offForbiddenMainSymbols {
			if sym.name == forbidden || strings.HasPrefix(sym.name, forbidden+".") {
				offMainFound = append(offMainFound, sym.name)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan go tool nm output: %v", err)
	}
	if len(symbols) == 0 || !sawMainMain {
		t.Fatalf("go tool nm output did not look like a gateway binary (parsed %d symbols, saw main.main=%v)", len(symbols), sawMainMain)
	}

	if len(custodyDataSyms) == 0 {
		t.Log("remaining non-code custody symbols in built gateway: none")
	} else {
		t.Logf("remaining non-code custody symbols in built gateway (%d):\n%s",
			len(custodyDataSyms), strings.Join(custodyDataSyms, "\n"))
	}

	for _, sym := range custodyInits {
		t.Errorf("built gateway contains custody initialization symbol %q", sym)
	}

	if sealedCustodyMode != "off" {
		t.Fatalf("sealedCustodyMode = %q, want \"off\"; revisit this test when changing the compiled switch", sealedCustodyMode)
	}

	for _, sym := range offMainFound {
		t.Errorf("built gateway with sealedCustodyMode=%q contains symbol %q (linker should have dropped it)", sealedCustodyMode, sym)
	}

	if len(custodyCodeSyms) > 0 {
		const maxShown = 10
		shown := custodyCodeSyms
		if len(shown) > maxShown {
			shown = shown[:maxShown]
		}
		t.Errorf("built gateway with sealedCustodyMode=%q contains %d custody code symbol(s) (showing %d):\n%s",
			sealedCustodyMode, len(custodyCodeSyms), len(shown), strings.Join(shown, "\n"))
	}
}

// TestSealedCustodyImportClosure checks that the five custody packages add no
// package to the gateway's import closure under cloud_gcp,llm_multi. A custody
// package may import only packages that ./cmd/enclave already links without
// custody.
func TestSealedCustodyImportClosure(t *testing.T) {
	goBin := findGoToolBinary(t)
	moduleRoot := resolveEnclaveModuleRoot(t)

	listCtx, listCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer listCancel()
	listCmd := exec.CommandContext(listCtx, goBin, "list", "-deps", "-tags", "cloud_gcp,llm_multi", "-json", "./cmd/enclave")
	listCmd.Dir = moduleRoot
	listCmd.Env = os.Environ()
	var stdout, stderr bytes.Buffer
	listCmd.Stdout = &stdout
	listCmd.Stderr = &stderr
	if err := listCmd.Run(); err != nil {
		errOut := stderr.String()
		if strings.TrimSpace(errOut) == "" {
			errOut = stdout.String()
		}
		t.Fatalf("go list -deps -tags cloud_gcp,llm_multi -json ./cmd/enclave failed: %v\nlast output lines:\n%s",
			err, lastOutputLines(errOut, 40))
	}

	importsByPkg, err := decodeGoListImports(&stdout)
	if err != nil {
		t.Fatalf("decode go list -json output: %v", err)
	}
	const rootPkg = sealedCustodyModulePath + "/cmd/enclave"
	if _, ok := importsByPkg[rootPkg]; !ok {
		t.Fatalf("go list -deps output missing root package %q (parsed %d packages)", rootPkg, len(importsByPkg))
	}

	extras := findCustodyOnlyImports(rootPkg, importsByPkg, sealedCustodyPackagePaths)
	for _, extra := range extras {
		t.Errorf("custody adds package %q to gateway import closure (imported by %s; paths: %s)",
			extra.pkg, strings.Join(extra.custodyImporters, ", "), strings.Join(extra.chains, "; "))
	}
}

func resolveEnclaveModuleRoot(t *testing.T) string {
	t.Helper()
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(moduleRoot, "go.mod")); err != nil {
		t.Fatalf("expected enclave-go go.mod at %s: %v", moduleRoot, err)
	}
	return moduleRoot
}

type nmSymbol struct {
	typ  string
	name string
}

func findGoToolBinary(t *testing.T) string {
	t.Helper()
	if goroot := os.Getenv("GOROOT"); goroot != "" {
		candidate := filepath.Join(goroot, "bin", "go")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	path, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("locate go tool: %v", err)
	}
	return path
}

// parseGoToolNMSymbol extracts the symbol type and name from one line of
// `go tool nm` output, handling both addressed lines ("<hex> <type> <name>")
// and undefined lines ("         U <name>"), including symbol names containing
// spaces.
func parseGoToolNMSymbol(line string) (nmSymbol, bool) {
	line = strings.TrimRight(line, "\r\n")
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" {
		return nmSymbol{}, false
	}
	idx := strings.IndexAny(trimmed, " \t")
	if idx < 0 {
		return nmSymbol{}, false
	}
	first := trimmed[:idx]
	rest := strings.TrimLeft(trimmed[idx:], " \t")
	if rest == "" {
		return nmSymbol{}, false
	}
	if first == "U" {
		return nmSymbol{typ: "U", name: rest}, true
	}
	idx2 := strings.IndexAny(rest, " \t")
	if idx2 < 0 {
		return nmSymbol{}, false
	}
	typ := rest[:idx2]
	if len(typ) != 1 {
		return nmSymbol{}, false
	}
	sym := strings.TrimLeft(rest[idx2:], " \t")
	if sym == "" {
		return nmSymbol{}, false
	}
	return nmSymbol{typ: typ, name: sym}, true
}

func isCustodyInitSymbol(sym, pkgPath string) bool {
	if sym == pkgPath+".init" || strings.HasPrefix(sym, pkgPath+".init.") {
		return true
	}
	if sym == pkgPath+"..inittask" || strings.HasPrefix(sym, pkgPath+"..inittask.") {
		return true
	}
	return false
}

type goListPackage struct {
	ImportPath string   `json:"ImportPath"`
	Imports    []string `json:"Imports"`
}

func decodeGoListImports(r io.Reader) (map[string][]string, error) {
	dec := json.NewDecoder(r)
	importsByPkg := map[string][]string{}
	for {
		var pkg goListPackage
		err := dec.Decode(&pkg)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if pkg.ImportPath == "" {
			return nil, fmt.Errorf("decoded package with empty ImportPath")
		}
		importsByPkg[pkg.ImportPath] = pkg.Imports
	}
	return importsByPkg, nil
}

type custodyExtraImport struct {
	pkg              string
	custodyImporters []string
	chains           []string
}

func findCustodyOnlyImports(root string, importsByPkg map[string][]string, custodyPackages []string) []custodyExtraImport {
	custodySet := make(map[string]bool, len(custodyPackages))
	for _, pkg := range custodyPackages {
		custodySet[pkg] = true
	}

	allReach := reachablePackages(root, importsByPkg, nil)
	withoutCustody := reachablePackages(root, importsByPkg, custodySet)

	var extraPkgs []string
	for pkg := range allReach {
		if !withoutCustody[pkg] && !custodySet[pkg] {
			extraPkgs = append(extraPkgs, pkg)
		}
	}
	sort.Strings(extraPkgs)
	if len(extraPkgs) == 0 {
		return nil
	}

	sortedCustody := slices.Clone(custodyPackages)
	sort.Strings(sortedCustody)

	importersByExtra := make(map[string][]string, len(extraPkgs))
	chainsByExtra := make(map[string][]string, len(extraPkgs))
	for _, custodyPkg := range sortedCustody {
		if !allReach[custodyPkg] {
			continue
		}
		parent := map[string]string{}
		var queue []string
		for _, dep := range importsByPkg[custodyPkg] {
			if custodySet[dep] || withoutCustody[dep] {
				continue
			}
			if _, seen := parent[dep]; !seen {
				parent[dep] = custodyPkg
				queue = append(queue, dep)
			}
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, dep := range importsByPkg[cur] {
				if custodySet[dep] || withoutCustody[dep] {
					continue
				}
				if _, seen := parent[dep]; !seen {
					parent[dep] = cur
					queue = append(queue, dep)
				}
			}
		}
		for _, extra := range extraPkgs {
			if _, ok := parent[extra]; !ok {
				continue
			}
			importersByExtra[extra] = append(importersByExtra[extra], custodyPkg)
			var rev []string
			for cur := extra; cur != ""; cur = parent[cur] {
				rev = append(rev, cur)
				if cur == custodyPkg {
					break
				}
			}
			slices.Reverse(rev)
			chainsByExtra[extra] = append(chainsByExtra[extra], strings.Join(rev, " -> "))
		}
	}

	out := make([]custodyExtraImport, 0, len(extraPkgs))
	for _, extra := range extraPkgs {
		importers := importersByExtra[extra]
		if len(importers) == 0 {
			importers = []string{"(unknown custody package)"}
		}
		out = append(out, custodyExtraImport{
			pkg:              extra,
			custodyImporters: importers,
			chains:           chainsByExtra[extra],
		})
	}
	return out
}

func reachablePackages(root string, importsByPkg map[string][]string, excluded map[string]bool) map[string]bool {
	seen := map[string]bool{}
	if excluded[root] {
		return seen
	}
	seen[root] = true
	queue := []string{root}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, dep := range importsByPkg[cur] {
			if excluded[dep] || seen[dep] {
				continue
			}
			seen[dep] = true
			queue = append(queue, dep)
		}
	}
	return seen
}

func lastOutputLines(s string, maxLines int) string {
	trimmed := strings.TrimRight(s, "\r\n")
	if trimmed == "" {
		return "(no output)"
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}

func TestSealedCustodyParseGoToolNMSymbol(t *testing.T) {
	cases := []struct {
		line     string
		wantOK   bool
		wantTyp  string
		wantName string
	}{
		{"100565b20 T github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken.NewGoogleKeys", true, "T", "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken.NewGoogleKeys"},
		{"100565b20 t github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody.helper", true, "t", "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody.helper"},
		{"100ed7200 D github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody..typeAssert.2", true, "D", "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody..typeAssert.2"},
		{"         U _malloc", true, "U", "_malloc"},
		{"100123456 T some/pkg.func (with space)", true, "T", "some/pkg.func (with space)"},
		{"", false, "", ""},
		{"   ", false, "", ""},
		{"100123456", false, "", ""},
		{"100123456 TT badtype", false, "", ""},
	}
	for _, tc := range cases {
		got, ok := parseGoToolNMSymbol(tc.line)
		if ok != tc.wantOK || got.typ != tc.wantTyp || got.name != tc.wantName {
			t.Errorf("parseGoToolNMSymbol(%q) = (%+v, %v), want ({%q %q}, %v)",
				tc.line, got, ok, tc.wantTyp, tc.wantName, tc.wantOK)
		}
	}
}

func TestSealedCustodyImportClosureGraph(t *testing.T) {
	const (
		root = "example.com/cmd/enclave"
		c1   = "example.com/internal/custody"
		c2   = "example.com/internal/custody/cstoken"
	)
	custody := []string{c1, c2}

	t.Run("clean graph has no extra packages", func(t *testing.T) {
		graph := map[string][]string{
			root:         {c1, c2, "net/http", "crypto/tls"},
			c1:           {"crypto/tls"},
			c2:           {"net/http"},
			"net/http":   {"io"},
			"crypto/tls": {"io"},
			"io":         nil,
		}
		if extras := findCustodyOnlyImports(root, graph, custody); len(extras) != 0 {
			t.Fatalf("got %+v, want none", extras)
		}
	})

	t.Run("direct and transitive custody-only imports are attributed to the importing custody package", func(t *testing.T) {
		graph := map[string][]string{
			root:             {c1, c2, "io"},
			c1:               {c2, "io"},
			c2:               {"container/ring", "extra/top", "io"},
			"container/ring": nil,
			"extra/top":      {"extra/sub"},
			"extra/sub":      {"io"},
			"io":             nil,
		}
		extras := findCustodyOnlyImports(root, graph, custody)
		if len(extras) != 3 {
			t.Fatalf("got %d extras %+v, want 3", len(extras), extras)
		}
		if extras[0].pkg != "container/ring" || !slices.Equal(extras[0].custodyImporters, []string{c2}) {
			t.Errorf("extras[0] = %+v, want container/ring from %s", extras[0], c2)
		}
		if extras[1].pkg != "extra/sub" || !slices.Equal(extras[1].custodyImporters, []string{c2}) {
			t.Errorf("extras[1] = %+v, want extra/sub from %s", extras[1], c2)
		}
		if extras[2].pkg != "extra/top" || !slices.Equal(extras[2].custodyImporters, []string{c2}) {
			t.Errorf("extras[2] = %+v, want extra/top from %s", extras[2], c2)
		}
	})
}
