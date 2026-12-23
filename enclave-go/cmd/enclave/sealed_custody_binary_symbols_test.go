// Guards for what of sealed-batch key custody is linked into the gateway.
//
// The compiled switch of this tree is "dark". Two states are guarded, for each
// of the five CI build tag sets (cloud_aws,llm_bedrock; cloud_aws,llm_multi;
// cloud_azure,llm_multi; cloud_gcp,llm_vertex; cloud_gcp,llm_multi).
//
// The "off" state, in a build of this tree whose switch reads "off", and with
// it the sealed create's, since custody is "off" only with every other switch
// at "off" (TestSealedCustodyOffBuild). It is a build for this test: once a
// sealed job is stored, an image without custody may neither run nor be rolled
// back to. To stop new sealed jobs and still finish those that exist,
// sealedCreateMode alone goes to "off". The test makes a copy of each switch's
// file in which the literal reads "off", has the go command build this tree
// with the copies in the files' places (its -overlay flag; nothing in the tree
// is written), and checks the result as this tree was checked while its own
// switch was "off":
//   (a) Work in the initialization of any of the five custody packages.
//   (b) Any custody code linked into the gateway while sealedCustodyMode is
//       "off", including when the caller is a function of package main (caught
//       by a second build with inlining turned off for cmd/enclave).
//   (c) Any custody data symbol linked beyond the exact expected table set
//       recorded in this file (missing expected symbols also fail so the list
//       stays current).
//   (f) /sealing-key answered in any way other than an unknown route is
//       (TestSealedCustodyOffIsOff, built the same way and run).
//
// The "dark" state, in this tree (TestSealedCustodyBuiltBinarySymbols):
//   (a) as above: custody still does no work at initialization.
//   (g) On the two GCP tag sets, custody not being linked at all: the manager's
//       loop and the function that starts it have to be there.
//   (h) On the three other tag sets, where custody does not exist, any custody
//       code or data linked beyond what the route's 503 answer needs: the
//       exact sets recorded in this file.
//
// For both states, whatever the switch says:
//   (d) Any package that enters the gateway's dependency graph only through a
//       custody package.
//   (e) Any import of a custody package in any non-test Go file of the main
//       module (including under testdata and dot- or underscore-prefixed
//       directories, skipping only nested modules with their own go.mod)
//       outside the five custody packages and cmd/enclave/sealed_custody*.go,
//       as well as any dot or blank import of a custody package outside the
//       five (checked independent of build tags in sealed_custody_test.go).
//
// What these guards do not claim:
//   - They do not prove that no future change of source can add work while the
//     switch is off. A change that copies custody logic into another package,
//     or reaches it through assembly, go:linkname, or C, is not seen by these
//     checks.
//   - The source import walk covers non-test Go files inside the main module
//     without following directory symlinks; nested modules (subdirectories with
//     their own go.mod) and external modules are outside that walk.
//   - They inspect gateway binaries and a package list built by the test in the
//     test's own Go environment, not the stripped image the release ships.
//   - The "off" build differs from this tree in the literals of these switches
//     only. It says nothing about a tree in which more than them was changed to
//     turn custody off.
//   - A change to the custody wiring files is still reviewed as code like any
//     other change.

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
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	sealedCustodyModulePath  = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go"
	enclaveMainPkgImportPath = sealedCustodyModulePath + "/cmd/enclave"
)

var sealedCustodyPackagePaths = []string{
	sealedCustodyModulePath + "/internal/custody",
	sealedCustodyModulePath + "/internal/custody/cstoken",
	sealedCustodyModulePath + "/internal/custody/manager",
	sealedCustodyModulePath + "/internal/custody/gcsdrop",
	sealedCustodyModulePath + "/internal/custody/trustfetch",
}

var allowedCITagSets = []string{
	"cloud_aws,llm_bedrock",
	"cloud_aws,llm_multi",
	"cloud_azure,llm_multi",
	"cloud_gcp,llm_vertex",
	"cloud_gcp,llm_multi",
}

var offForbiddenMainSymbols = []string{
	"main.startSealedCustody",
	"main.startSealedCustodyWithMode",
	"main.maybeServeSealingKey",
	"main.serveSealingKey",
	"main.sealedCustodyManager",
	"main.maybeServeSealingProof",
	"main.buildSealingProof",
	"main.sealingProofNonce",
	"main.isSealingProofTarget",
	"main.sealingProofActive",
	"main.startSealingDrain",
	"main.runSealingDrain",
	"main.readSealingDrain",
	"main.sealedStorageKeys",
	"main.sealedCustodyHeldError",
	"main.(*sealedCustodyHeldKeyring)",
}

// sealedCustodyGatewayBuilds are the two builds of the gateway that the symbol
// tests inspect: one with normal compilation, and one with inlining switched
// off for cmd/enclave only (-gcflags=<cmd/enclave>=-l), so that calls from
// package main into custody code remain visible in the symbol table.
var sealedCustodyGatewayBuilds = []struct {
	name      string
	extraArgs []string
	// mainCallsVisible: no call that package main makes was inlined, so a
	// custody function that package main calls is in the symbol table.
	mainCallsVisible bool
}{
	{name: "default"},
	{name: "main_noinline", extraArgs: []string{"-gcflags=" + enclaveMainPkgImportPath + "=-l"}, mainCallsVisible: true},
}

// On a GCP build with the switch at "dark", these have to be linked: the
// function of package main that builds and starts the manager, and the
// manager's loop.
var darkRequiredSymbolsOnGCP = []string{
	sealedCustodyModulePath + "/internal/batch.(*Service).ConfigureHeldStorage",
	sealedCustodyModulePath + "/internal/batch.(*heldMarks).run",
	sealedCustodyModulePath + "/internal/batch.(*heldJobSearch).run",
	sealedCustodyModulePath + "/internal/batch.(*heldMarkerSearch).run",
	"main.startSealedCustodyWithMode",
	"main.runSealingDrain",
	"main.readSealingDrain",
	sealedCustodyModulePath + "/internal/custody/manager.(*Manager).PossessionAnswer",
	sealedCustodyModulePath + "/internal/custody/manager.(*Manager).Run",
}

// TestSealedCustodyBuiltBinarySymbols builds the gateway binary of this tree,
// whose switch is "dark", twice for the CI build tag set this test binary was
// compiled with (never executing either), and inspects both binaries with
// `go tool nm`. See the head of this file for what it catches.
func TestSealedCustodyBuiltBinarySymbols(t *testing.T) {
	if sealedCustodyMode != "dark" {
		t.Fatalf("sealedCustodyMode = %q, want \"dark\"; revisit this test when changing the compiled switch", sealedCustodyMode)
	}

	tagSet := requireCITagSet(t)
	gcp := strings.HasPrefix(tagSet, "cloud_gcp,")
	goBin := findGoToolBinary(t)
	moduleRoot := resolveEnclaveModuleRoot(t)

	// The symbols of each build, for the sealed create's check below: these
	// builds are the ones for the position sealedCreateMode has in this tree.
	built := map[string][]nmSymbol{}
	for _, b := range sealedCustodyGatewayBuilds {
		t.Run(b.name, func(t *testing.T) {
			symbols := builtGatewaySymbols(t, goBin, moduleRoot, tagSet, b.name, b.extraArgs)
			built[b.name] = symbols
			requireStorageCustodySymbols(t, symbols, !gcp)
			requireSealedCreateSymbols(t, symbols, sealedCreateMode == "off")
			requireSealedServedSymbols(t, symbols)
			report := analyzeBuiltGatewaySymbols(symbols, darkCustodyDataSymbolsOutsideGCP)
			if report.totalSymbols == 0 || !report.sawMainMain {
				t.Fatalf("go tool nm output (%s) did not look like a gateway binary (parsed %d symbols, saw main.main=%v)",
					b.name, report.totalSymbols, report.sawMainMain)
			}
			for _, sym := range report.custodyInits {
				t.Errorf("built gateway (%s, tags=%s) contains custody initialization symbol %q", b.name, tagSet, sym)
			}
			if gcp {
				present := make(map[string]bool, len(symbols))
				for _, sym := range symbols {
					if sym.typ == "T" || sym.typ == "t" {
						present[sym.name] = true
					}
				}
				for _, name := range darkRequiredSymbolsOnGCP {
					if !present[name] {
						t.Errorf("built gateway (%s, tags=%s) with sealedCustodyMode=%q does not contain %q: custody is not linked",
							b.name, tagSet, sealedCustodyMode, name)
					}
				}
				return
			}
			// Outside GCP no custody exists. The route still answers, with a
			// 503, and what of the custody packages that answer needs is all
			// that may be linked.
			// With inlining off for package main the method it calls is
			// there under its own name. With inlining on the compiler may put
			// the method's few instructions into its caller, and then no
			// custody code symbol is left at all.
			for _, sym := range report.custodyCodeSyms {
				if !slices.Contains(darkCustodyCodeSymbolsOutsideGCP, sym) {
					t.Errorf("built gateway (%s, tags=%s) with sealedCustodyMode=%q links custody code symbol %q; only these may be linked:\n%s",
						b.name, tagSet, sealedCustodyMode, sym, strings.Join(darkCustodyCodeSymbolsOutsideGCP, "\n"))
				}
			}
			if b.mainCallsVisible && !slices.Equal(report.custodyCodeSyms, darkCustodyCodeSymbolsOutsideGCP) {
				t.Errorf("built gateway (%s, tags=%s) with sealedCustodyMode=%q links these custody code symbols:\n%s\nwant exactly (update darkCustodyCodeSymbolsOutsideGCP if intentional):\n%s",
					b.name, tagSet, sealedCustodyMode, strings.Join(report.custodyCodeSyms, "\n"), strings.Join(darkCustodyCodeSymbolsOutsideGCP, "\n"))
			}
			for _, sym := range report.unexpectedDataSyms {
				t.Errorf("built gateway (%s, tags=%s) with sealedCustodyMode=%q contains unexpected custody data symbol %q",
					b.name, tagSet, sealedCustodyMode, sym)
			}
			for _, sym := range report.missingDataSyms {
				t.Errorf("built gateway (%s, tags=%s) with sealedCustodyMode=%q is missing expected custody data symbol %q (update darkCustodyDataSymbolsOutsideGCP if intentional)",
					b.name, tagSet, sealedCustodyMode, sym)
			}
		})
	}
	t.Run("sealed create", func(t *testing.T) {
		requireSealedCreateRecognized(t, goBin, moduleRoot, tagSet, built)
	})
}

// What a build without custody (any tag set that is not a GCP one) links of
// the custody packages while the switch is "dark": the two methods the route
// calls, one to ask for the published answer and one to ask where the
// instance stands when there is none (it loads atomics and nothing else).
// There is never a manager in such a build, so neither is ever called: the
// route's answer is always the 503, with the state no_manager.
var (
	darkCustodyCodeSymbolsOutsideGCP = []string{
		"T " + sealedCustodyModulePath + "/internal/custody/manager.(*Manager).SealingKey",
		"T " + sealedCustodyModulePath + "/internal/custody/manager.(*Manager).Status",
	}
	darkCustodyDataSymbolsOutsideGCP []string
)

// builtGatewaySymbols builds the gateway of the module at moduleRoot for
// tagSet, never executing it, and returns the symbols `go tool nm` lists.
func builtGatewaySymbols(
	t *testing.T,
	goBin string,
	moduleRoot string,
	tagSet string,
	buildName string,
	extraBuildArgs []string,
) []nmSymbol {
	t.Helper()

	outBin := filepath.Join(t.TempDir(), "enclave-symbol-check-"+buildName)

	buildArgs := make([]string, 0, 5+len(extraBuildArgs))
	buildArgs = append(buildArgs, "build", "-tags", tagSet)
	buildArgs = append(buildArgs, extraBuildArgs...)
	buildArgs = append(buildArgs, "-o", outBin, "./cmd/enclave")

	buildCtx, buildCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer buildCancel()
	buildCmd := exec.CommandContext(buildCtx, goBin, buildArgs...) // #nosec G204 -- test invokes local go toolchain with pinned tag set and temp output path
	buildCmd.Dir = moduleRoot
	buildCmd.Env = os.Environ()
	buildOut, err := buildCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %s failed: %v\nlast build output lines:\n%s",
			strings.Join(buildArgs, " "), err, lastOutputLines(string(buildOut), 40))
	}

	nmCtx, nmCancel := context.WithTimeout(context.Background(), time.Minute)
	defer nmCancel()
	nmCmd := exec.CommandContext(nmCtx, goBin, "tool", "nm", outBin) // #nosec G204 -- test inspects the built binary with go tool nm without executing it
	nmCmd.Dir = moduleRoot
	nmCmd.Env = os.Environ()
	var nmStdout, nmStderr bytes.Buffer
	nmCmd.Stdout = &nmStdout
	nmCmd.Stderr = &nmStderr
	if err := nmCmd.Run(); err != nil {
		t.Fatalf("go tool nm (%s) failed: %v\nlast stderr lines:\n%s",
			buildName, err, lastOutputLines(nmStderr.String(), 40))
	}

	var symbols []nmSymbol
	scanner := bufio.NewScanner(&nmStdout)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		sym, ok := parseGoToolNMSymbol(scanner.Text())
		if !ok {
			continue
		}
		symbols = append(symbols, sym)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan go tool nm output (%s): %v", buildName, err)
	}
	return symbols
}

// requireOffGatewaySymbols is the check of a gateway that was built with the
// switch at "off": no custody initialization, no custody code, none of the
// functions of package main that exist for custody, and exactly the expected
// custody data symbols.
func requireOffGatewaySymbols(t *testing.T, symbols []nmSymbol, tagSet, buildName string, expectedDataSyms []string) {
	t.Helper()

	report := analyzeBuiltGatewaySymbols(symbols, expectedDataSyms)
	if report.totalSymbols == 0 || !report.sawMainMain {
		t.Fatalf("go tool nm output (%s) did not look like a gateway binary (parsed %d symbols, saw main.main=%v)",
			buildName, report.totalSymbols, report.sawMainMain)
	}

	for _, sym := range report.custodyInits {
		t.Errorf("built gateway (%s, tags=%s) contains custody initialization symbol %q", buildName, tagSet, sym)
	}

	for _, sym := range report.offMainFound {
		t.Errorf("built gateway (%s, tags=%s) with the switch at \"off\" contains symbol %q (linker should have dropped it)",
			buildName, tagSet, sym)
	}

	if len(report.custodyCodeSyms) > 0 {
		const maxShown = 10
		shown := report.custodyCodeSyms
		if len(shown) > maxShown {
			shown = shown[:maxShown]
		}
		t.Errorf("built gateway (%s, tags=%s) with the switch at \"off\" contains %d custody code symbol(s) (showing %d):\n%s",
			buildName, tagSet, len(report.custodyCodeSyms), len(shown), strings.Join(shown, "\n"))
	}

	for _, sym := range report.unexpectedDataSyms {
		t.Errorf("built gateway (%s, tags=%s) with the switch at \"off\" contains unexpected custody data symbol %q",
			buildName, tagSet, sym)
	}

	for _, sym := range report.missingDataSyms {
		t.Errorf("built gateway (%s, tags=%s) with the switch at \"off\" is missing expected custody data symbol %q (update expectedCustodyDataSymbolsForTagSet if intentional)",
			buildName, tagSet, sym)
	}
}

type builtGatewaySymbolReport struct {
	totalSymbols       int
	sawMainMain        bool
	custodyInits       []string
	custodyCodeSyms    []string
	unexpectedDataSyms []string
	missingDataSyms    []string
	offMainFound       []string
}

func analyzeBuiltGatewaySymbols(symbols []nmSymbol, expectedDataSyms []string) builtGatewaySymbolReport {
	expectedSet := make(map[string]bool, len(expectedDataSyms))
	for _, name := range expectedDataSyms {
		expectedSet[name] = true
	}
	seenExpected := make(map[string]bool, len(expectedDataSyms))

	report := builtGatewaySymbolReport{
		totalSymbols: len(symbols),
	}

	for _, sym := range symbols {
		if sym.name == "main.main" {
			report.sawMainMain = true
		}
		for _, pkg := range sealedCustodyPackagePaths {
			if isCustodyInitSymbol(sym.name, pkg) {
				report.custodyInits = append(report.custodyInits, sym.name)
			}
			if strings.HasPrefix(sym.name, pkg+".") {
				entry := sym.typ + " " + sym.name
				if sym.typ == "T" || sym.typ == "t" {
					report.custodyCodeSyms = append(report.custodyCodeSyms, entry)
				} else if expectedSet[sym.name] {
					seenExpected[sym.name] = true
				} else {
					report.unexpectedDataSyms = append(report.unexpectedDataSyms, entry)
				}
			}
		}
		for _, forbidden := range offForbiddenMainSymbols {
			if sym.name == forbidden || strings.HasPrefix(sym.name, forbidden+".") {
				report.offMainFound = append(report.offMainFound, sym.name)
			}
		}
	}

	for _, name := range expectedDataSyms {
		if !seenExpected[name] {
			report.missingDataSyms = append(report.missingDataSyms, name)
		}
	}

	sort.Strings(report.custodyInits)
	sort.Strings(report.custodyCodeSyms)
	sort.Strings(report.unexpectedDataSyms)
	sort.Strings(report.missingDataSyms)
	sort.Strings(report.offMainFound)

	return report
}

// expectedCustodyDataSymbolsForTagSet returns the exact set of non-code custody
// symbol names expected in a gateway binary built with tagSet while
// sealedCustodyMode is "off" (both default and main-noinline builds). On
// non-GCP builds no custody data symbol is linked; on GCP builds only the two
// static type-assertion tables of internal/custody remain (emitted as type D
// on Mach-O and d on Linux ELF).
func expectedCustodyDataSymbolsForTagSet(tagSet string) ([]string, error) {
	switch tagSet {
	case "cloud_aws,llm_bedrock", "cloud_aws,llm_multi", "cloud_azure,llm_multi":
		return nil, nil
	case "cloud_gcp,llm_vertex", "cloud_gcp,llm_multi":
		return []string{
			sealedCustodyModulePath + "/internal/custody..typeAssert.2",
			sealedCustodyModulePath + "/internal/custody..typeAssert.3",
		}, nil
	default:
		return nil, fmt.Errorf("unexpected CI tag set %q", tagSet)
	}
}

// TestSealedCustodyImportClosure checks that the five custody packages add no
// package to the gateway's import closure for the CI build tag set this test
// binary was compiled with. A custody package may import only packages that
// ./cmd/enclave already links without custody.
func TestSealedCustodyImportClosure(t *testing.T) {
	tagSet := requireCITagSet(t)
	goBin := findGoToolBinary(t)
	moduleRoot := resolveEnclaveModuleRoot(t)

	listCtx, listCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer listCancel()
	listCmd := exec.CommandContext(listCtx, goBin, "list", "-deps", "-tags", tagSet, "-json", "./cmd/enclave") // #nosec G204 -- test invokes local go toolchain with pinned tag set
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
		t.Fatalf("go list -deps -tags %s -json ./cmd/enclave failed: %v\nlast output lines:\n%s",
			tagSet, err, lastOutputLines(errOut, 40))
	}

	importsByPkg, err := decodeGoListImports(&stdout)
	if err != nil {
		t.Fatalf("decode go list -json output: %v", err)
	}
	if _, ok := importsByPkg[enclaveMainPkgImportPath]; !ok {
		t.Fatalf("go list -deps output missing root package %q (parsed %d packages)", enclaveMainPkgImportPath, len(importsByPkg))
	}

	extras := findCustodyOnlyImports(enclaveMainPkgImportPath, importsByPkg, sealedCustodyPackagePaths)
	for _, extra := range extras {
		t.Errorf("custody adds package %q to gateway import closure under tags=%s (imported by %s; paths: %s)",
			extra.pkg, tagSet, strings.Join(extra.custodyImporters, ", "), strings.Join(extra.chains, "; "))
	}
}

func requireCITagSet(t *testing.T) string {
	t.Helper()
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("runtime/debug.ReadBuildInfo returned ok=false; cannot determine build tags")
	}
	tagSet, err := resolveCITagSetFromBuildInfo(info)
	if err != nil {
		t.Fatal(err)
	}
	return tagSet
}

func resolveCITagSetFromBuildInfo(info *debug.BuildInfo) (string, error) {
	if info == nil {
		return "", errors.New("build info is nil; cannot determine -tags setting")
	}
	var rawTags string
	found := false
	for _, s := range info.Settings {
		if s.Key == "-tags" {
			rawTags = s.Value
			found = true
			break
		}
	}
	if !found || strings.TrimSpace(rawTags) == "" {
		return "", fmt.Errorf("test binary was built without -tags; must be built with exactly one of the five CI tag sets: %s",
			strings.Join(allowedCITagSets, ", "))
	}

	gotTags := splitBuildTags(rawTags)
	sort.Strings(gotTags)

	for _, allowed := range allowedCITagSets {
		wantTags := splitBuildTags(allowed)
		sort.Strings(wantTags)
		if slices.Equal(gotTags, wantTags) {
			return allowed, nil
		}
	}

	return "", fmt.Errorf("test binary was built with -tags=%q; must be built with exactly one of the five CI tag sets: %s",
		rawTags, strings.Join(allowedCITagSets, ", "))
}

func splitBuildTags(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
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

func TestSealedCustodyResolveCITagSet(t *testing.T) {
	validCases := []struct {
		name     string
		raw      string
		wantTags string
	}{
		{"aws_bedrock", "cloud_aws,llm_bedrock", "cloud_aws,llm_bedrock"},
		{"aws_multi", "cloud_aws,llm_multi", "cloud_aws,llm_multi"},
		{"azure_multi", "cloud_azure,llm_multi", "cloud_azure,llm_multi"},
		{"gcp_vertex", "cloud_gcp,llm_vertex", "cloud_gcp,llm_vertex"},
		{"gcp_multi", "cloud_gcp,llm_multi", "cloud_gcp,llm_multi"},
		{"reordered", "llm_multi,cloud_gcp", "cloud_gcp,llm_multi"},
		{"space_separated", "cloud_aws llm_multi", "cloud_aws,llm_multi"},
	}
	for _, tc := range validCases {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			info := &debug.BuildInfo{
				Settings: []debug.BuildSetting{{Key: "-tags", Value: tc.raw}},
			}
			got, err := resolveCITagSetFromBuildInfo(info)
			if err != nil {
				t.Fatalf("resolveCITagSetFromBuildInfo(%q) error = %v", tc.raw, err)
			}
			if got != tc.wantTags {
				t.Fatalf("resolveCITagSetFromBuildInfo(%q) = %q, want %q", tc.raw, got, tc.wantTags)
			}
		})
	}

	invalidCases := []struct {
		name string
		info *debug.BuildInfo
	}{
		{"nil_info", nil},
		{"no_tags_setting", &debug.BuildInfo{}},
		{"empty_tags", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "-tags", Value: ""}}}},
		{"single_tag", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "-tags", Value: "cloud_gcp"}}}},
		{"extra_tag", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "-tags", Value: "cloud_gcp,llm_multi,pq_required"}}}},
		{"duplicate_tag", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "-tags", Value: "cloud_gcp,cloud_gcp,llm_multi"}}}},
		{"unknown_pair", &debug.BuildInfo{Settings: []debug.BuildSetting{{Key: "-tags", Value: "cloud_azure,llm_bedrock"}}}},
	}
	for _, tc := range invalidCases {
		t.Run("refuse/"+tc.name, func(t *testing.T) {
			got, err := resolveCITagSetFromBuildInfo(tc.info)
			if err == nil {
				t.Fatalf("resolveCITagSetFromBuildInfo succeeded with %q, want error", got)
			}
		})
	}
}

func TestSealedCustodyAnalyzeBuiltGatewaySymbols(t *testing.T) {
	const (
		typeAssert2 = sealedCustodyModulePath + "/internal/custody..typeAssert.2"
		typeAssert3 = sealedCustodyModulePath + "/internal/custody..typeAssert.3"
	)
	gcpExpected := []string{typeAssert2, typeAssert3}

	t.Run("clean_gcp_darwin_D", func(t *testing.T) {
		r := analyzeBuiltGatewaySymbols([]nmSymbol{
			{typ: "T", name: "main.main"},
			{typ: "D", name: typeAssert2},
			{typ: "D", name: typeAssert3},
		}, gcpExpected)
		if !r.sawMainMain || len(r.custodyInits) != 0 || len(r.custodyCodeSyms) != 0 ||
			len(r.unexpectedDataSyms) != 0 || len(r.missingDataSyms) != 0 || len(r.offMainFound) != 0 {
			t.Fatalf("unexpected findings: %+v", r)
		}
	})

	t.Run("clean_gcp_linux_d", func(t *testing.T) {
		r := analyzeBuiltGatewaySymbols([]nmSymbol{
			{typ: "T", name: "main.main"},
			{typ: "d", name: typeAssert2},
			{typ: "d", name: typeAssert3},
		}, gcpExpected)
		if !r.sawMainMain || len(r.unexpectedDataSyms) != 0 || len(r.missingDataSyms) != 0 {
			t.Fatalf("unexpected findings: %+v", r)
		}
	})

	t.Run("clean_non_gcp_empty", func(t *testing.T) {
		r := analyzeBuiltGatewaySymbols([]nmSymbol{
			{typ: "T", name: "main.main"},
		}, nil)
		if !r.sawMainMain || len(r.unexpectedDataSyms) != 0 || len(r.missingDataSyms) != 0 {
			t.Fatalf("unexpected findings: %+v", r)
		}
	})

	t.Run("refuse_unexpected_custody_data_symbol", func(t *testing.T) {
		r := analyzeBuiltGatewaySymbols([]nmSymbol{
			{typ: "T", name: "main.main"},
			{typ: "D", name: typeAssert2},
			{typ: "D", name: typeAssert3},
			{typ: "D", name: sealedCustodyModulePath + "/internal/custody.errSeedEncoding"},
		}, gcpExpected)
		if len(r.unexpectedDataSyms) != 1 || !strings.Contains(r.unexpectedDataSyms[0], "errSeedEncoding") {
			t.Fatalf("unexpectedDataSyms = %v, want errSeedEncoding", r.unexpectedDataSyms)
		}
	})

	t.Run("refuse_missing_expected_custody_data_symbol", func(t *testing.T) {
		r := analyzeBuiltGatewaySymbols([]nmSymbol{
			{typ: "T", name: "main.main"},
			{typ: "D", name: typeAssert2},
		}, gcpExpected)
		if !slices.Equal(r.missingDataSyms, []string{typeAssert3}) {
			t.Fatalf("missingDataSyms = %v, want [%s]", r.missingDataSyms, typeAssert3)
		}
	})

	t.Run("refuse_custody_code_and_init_and_main_symbols", func(t *testing.T) {
		r := analyzeBuiltGatewaySymbols([]nmSymbol{
			{typ: "T", name: "main.main"},
			{typ: "T", name: "main.startSealedCustody"},
			{typ: "T", name: sealedCustodyModulePath + "/internal/custody.EpochID.String"},
			{typ: "t", name: sealedCustodyModulePath + "/internal/custody.helper"},
			{typ: "D", name: sealedCustodyModulePath + "/internal/custody/cstoken..inittask"},
		}, nil)
		if len(r.offMainFound) != 1 {
			t.Errorf("offMainFound = %v, want 1", r.offMainFound)
		}
		if len(r.custodyCodeSyms) != 2 {
			t.Errorf("custodyCodeSyms = %v, want 2", r.custodyCodeSyms)
		}
		if len(r.custodyInits) != 1 {
			t.Errorf("custodyInits = %v, want 1", r.custodyInits)
		}
		if len(r.unexpectedDataSyms) != 1 {
			t.Errorf("unexpectedDataSyms = %v, want 1", r.unexpectedDataSyms)
		}
	})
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
