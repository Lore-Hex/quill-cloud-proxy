package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// Rows are the projection of "Allowed together" in the first launch design
// (and the rollout plan's storage rows with create off) onto the switches
// that exist. Add a column to the rows, domains and current values as
// delete and media arrive; do not add separate pair rules.
var sealedSwitchRows = [][]string{
	{"off", "off", "off"},
	{"dark", "off", "off"},
	{"dark", "off", "test"},
	{"dark", "off", "accept"},
	{"dark", "shadow", "off"},
	{"dark", "held", "off"},
}

func allowedSealedSwitches(values []string) bool {
	for _, row := range sealedSwitchRows {
		if slices.Equal(values, row) {
			return true
		}
	}
	return false
}

func TestSealedStorageSwitchCombinations(t *testing.T) {
	current := []string{sealedCustodyMode, sealedStorageMode, sealedCreateMode}
	if !allowedSealedSwitches(current) {
		t.Fatalf("switches %v are not listed in Allowed together", current)
	}
	domains := [][]string{{"off", "dark"}, {"off", "shadow", "held"}, {"off", "test", "accept"}}
	total := 1
	for _, domain := range domains {
		total *= len(domain)
	}
	accepted, refused := 0, 0
	var visit func([]string)
	visit = func(values []string) {
		if len(values) != len(domains) {
			for _, value := range domains[len(values)] {
				visit(append(slices.Clone(values), value))
			}
			return
		}
		if allowedSealedSwitches(values) {
			accepted++
		} else {
			refused++
		}
		for column := range values {
			bad := slices.Clone(values)
			for _, unknown := range []string{"", "unknown", "closed", strings.ToUpper(values[column])} {
				bad[column] = unknown
				if allowedSealedSwitches(bad) {
					t.Errorf("unlisted values accepted: %v", bad)
				}
			}
		}
	}
	visit(nil)
	if accepted != len(sealedSwitchRows) || refused != total-len(sealedSwitchRows) {
		t.Fatalf("accepted %d, refused %d; want %d, %d", accepted, refused, len(sealedSwitchRows), total-len(sealedSwitchRows))
	}
	for _, storage := range []string{"shadow", "held"} {
		withoutCustody := slices.Clone(current)
		withoutCustody[0], withoutCustody[1] = "off", storage
		if allowedSealedSwitches(withoutCustody) {
			t.Errorf("custody off with storage %s", storage)
		}
	}
	if allowedSealedSwitches(nil) || allowedSealedSwitches(current[:2]) || allowedSealedSwitches(append(slices.Clone(current), "off")) {
		t.Fatal("wrong column count accepted")
	}
}

// The modes that construct a keyring are tested per build: in GCP builds in
// sealed_custody_held_gcp_test.go, elsewhere in sealed_storage_other_test.go.
func TestSealedStorageConstruction(t *testing.T) {
	for _, mode := range []string{"off", "shadow", "held", "", "closed", "DARK", "unknown"} {
		if keys := sealedStorageKeys(mode, nil); keys != nil {
			t.Errorf("mode %q constructs %T", mode, keys)
		}
		if keys := sealedStorageKeys(mode, &manager.Manager{}); keys != nil {
			t.Errorf("mode %q constructs %T with a manager", mode, keys)
		}
		if n := testing.AllocsPerRun(100, func() { _ = sealedStorageKeys(mode, nil) }); n != 0 {
			t.Errorf("mode %q allocates %g", mode, n)
		}
	}
}

func TestSealedStorageSourceSeam(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "sealed_storage_config.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	constants := 0
	for _, decl := range parsed.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			t.Fatal("storage config must contain only its compiled constant")
		}
		for _, spec := range gen.Specs {
			value := spec.(*ast.ValueSpec)
			if len(value.Names) != 1 || value.Names[0].Name != "sealedStorageMode" || len(value.Values) != 1 {
				t.Fatal("storage constant changed")
			}
			literal, ok := value.Values[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING || literal.Value != `"off"` {
				t.Fatal("storage switch must ship off")
			}
			constants++
		}
	}
	if constants != 1 {
		t.Fatal("storage constant missing")
	}
	// The switch is named at its declaration and in one place more: the
	// configuration of the batch service, which takes it as its Mode.
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "sealedStorageMode", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "configureSealedStorage"},
		{name: "sealedStorageMode", file: "cmd/enclave/sealed_storage_config.go", function: "package level"},
	}, "sealedStorageMode")
	requireStorageModeHandedOver(t)
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "sealedStorageKeys", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "sealedStorageKeys"},
		{name: "sealedStorageKeys", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "configureSealedStorage"},
		{name: "sealedStorageKeys", file: "cmd/enclave/sealed_custody_held_other.go", function: "sealedStorageKeys"},
	}, "sealedStorageKeys")

}

// requireStorageModeHandedOver pins how the switch reaches the batch service:
// configureSealedStorage builds exactly one batch.HeldRuntime, whose Mode is
// the constant sealedStorageMode by its name, never a literal or another
// value.
func requireStorageModeHandedOver(t *testing.T) {
	t.Helper()
	parsed, err := parser.ParseFile(token.NewFileSet(), "sealed_custody_held_gcp.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	runtimes, modes := 0, 0
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			literal, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			selector, ok := literal.Type.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "HeldRuntime" {
				return true
			}
			runtimes++
			if fn.Name.Name != "configureSealedStorage" {
				t.Errorf("%s builds a batch.HeldRuntime", fn.Name.Name)
			}
			for _, element := range literal.Elts {
				pair, ok := element.(*ast.KeyValueExpr)
				if !ok {
					t.Error("batch.HeldRuntime is built without field names")
					continue
				}
				if key, ok := pair.Key.(*ast.Ident); ok && key.Name == "Mode" {
					modes++
					if value, ok := pair.Value.(*ast.Ident); !ok || value.Name != "sealedStorageMode" {
						t.Error("the held runtime's Mode is not sealedStorageMode")
					}
				}
			}
			return true
		})
	}
	if runtimes != 1 || modes != 1 {
		t.Fatalf("batch.HeldRuntime built %d times with Mode %d times, want once each", runtimes, modes)
	}
}

func storageOffSymbol(name string) bool {
	return strings.Contains(name, "main.(*sealedCustodyHeldKeyring)") ||
		strings.Contains(name, "main.sealedStorageKeys") ||
		strings.Contains(name, "main.sealedCustodyHeldError") ||
		strings.Contains(name, "/internal/batch.(*Service).ConfigureHeldStorage")
}

func requireStorageCustodySymbols(t *testing.T, symbols []nmSymbol, custodyOff bool) {
	t.Helper()
	if sealedStorageMode != "off" {
		t.Fatal("revisit storage symbol guard when moving the switch")
	}
	for _, symbol := range symbols {
		if custodyOff && storageOffSymbol(symbol.name) {
			t.Errorf("custody off links %s", symbol.name)
		}
	}
}

func sealedCreateOffSymbol(name string) bool {
	return strings.Contains(name, "main.serveSealedCreate") ||
		strings.Contains(name, "internal/batch.(*Service).CreateSealed")
}

func requireSealedCreateSymbols(t *testing.T, symbols []nmSymbol, absent bool) {
	t.Helper()
	if !absent {
		return
	}
	for _, symbol := range symbols {
		if sealedCreateOffSymbol(symbol.name) {
			t.Errorf("sealed create off links %s", symbol.name)
		}
	}
}

func TestSealedCreateOffSymbolGuard(t *testing.T) {
	for _, name := range []string{
		"main.serveSealedCreate",
		sealedCustodyModulePath + "/internal/batch.(*Service).CreateSealed",
	} {
		if !sealedCreateOffSymbol(name) {
			t.Errorf("symbol not recognized: %s", name)
		}
	}
	if sealedCreateOffSymbol("main.maybeServeBatchRoute") {
		t.Fatal("create off guard must allow batch route")
	}
}

func TestSealedCreateSourceSeam(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "sealed_create_config.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Decls) != 1 {
		t.Fatalf("sealed_create_config.go has %d declarations, want 1", len(parsed.Decls))
	}
	decl, ok := parsed.Decls[0].(*ast.GenDecl)
	if !ok || decl.Tok != token.CONST || len(decl.Specs) != 1 {
		t.Fatal("sealed_create_config.go must contain exactly one const declaration")
	}
	spec, ok := decl.Specs[0].(*ast.ValueSpec)
	if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "sealedCreateMode" || spec.Type != nil || len(spec.Values) != 1 {
		t.Fatal("sealed_create_config.go must declare untyped const sealedCreateMode with one value")
	}
	lit, ok := spec.Values[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING || lit.Value != `"off"` {
		t.Fatalf("sealedCreateMode value = %v, want literal \"off\"", spec.Values[0])
	}
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "sealedCreateMode", file: "cmd/enclave/batch.go", function: "maybeServeBatchRoute"},
		{name: "sealedCreateMode", file: "cmd/enclave/batch.go", function: "maybeServeBatchRoute"},
		{name: "sealedCreateMode", file: "cmd/enclave/sealed_create_config.go", function: "package level"},
	}, "sealedCreateMode")
}

// The code that opens sealed requests is reached from the sealed create alone
// (step 3 design, "Tests for step 3").
func TestSealedCreateOpeningChainPinned(t *testing.T) {
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "CreateSealed", file: "cmd/enclave/batch.go", function: "serveSealedCreate"},
		{name: "CreateSealed", file: "internal/batch/storage_create_sealed.go", function: "CreateSealed"},
		{name: "OpenCreate", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "OpenCreate"},
		{name: "OpenCreate", file: "internal/batch/held_sealed.go", function: "openCreate"},
		{name: "OpenCreate", file: "internal/batch/held_sealed.go", function: "package level"},
		{name: "OpenRequests", file: "internal/batch/sealedfmt/suites.go", function: "OpenRequests"},
		{name: "OpenRequests", file: "internal/batch/storage_create_sealed.go", function: "createSealed"},
		{name: "openCreate", file: "internal/batch/held_sealed.go", function: "openCreate"},
		{name: "openCreate", file: "internal/batch/storage_create_sealed.go", function: "createSealed"},
		{name: "serveSealedCreate", file: "cmd/enclave/batch.go", function: "maybeServeBatchRoute"},
		{name: "serveSealedCreate", file: "cmd/enclave/batch.go", function: "serveSealedCreate"},
	}, "serveSealedCreate", "CreateSealed", "OpenRequests", "openCreate", "OpenCreate")
}

// A sealed create refuses a model that fans out only if the service was
// handed the rule: a service without one refuses none. main hands it once,
// by name, and nothing else names the option or the rule.
func TestSealedCreateFanOutRuleHandedOver(t *testing.T) {
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "SealedFanOutModel", file: "cmd/enclave/main.go", function: "main"},
		{name: "SealedFanOutModel", file: "internal/batch/service.go", function: "New"},
		{name: "SealedFanOutModel", file: "internal/batch/service.go", function: "package level"},
		{name: "sealedFanOutModel", file: "cmd/enclave/batch.go", function: "sealedFanOutModel"},
		{name: "sealedFanOutModel", file: "cmd/enclave/main.go", function: "main"},
	}, "SealedFanOutModel", "sealedFanOutModel")
}

func TestSealedStorageOffSymbolGuard(t *testing.T) {
	for _, name := range []string{
		"main.(*sealedCustodyHeldKeyring).Has", "main.(*sealedCustodyHeldKeyring).WrapDEK",
		"main.sealedStorageKeys", "main.sealedCustodyHeldError",
		sealedCustodyModulePath + "/internal/batch.(*Service).ConfigureHeldStorage",
	} {
		if !storageOffSymbol(name) {
			t.Errorf("symbol not recognized: %s", name)
		}
	}
	if storageOffSymbol("main.startSealedCustodyWithMode") {
		t.Fatal("storage off must allow dark custody")
	}
}

func TestSealedStorageConfiguredBeforeWorkersAndListener(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var configured, started, listener token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); ok {
			switch id.Name {
			case "configureSealedStorage":
				configured = call.Pos()
			case "newRawListener":
				listener = call.Pos()
			}
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Start" {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "batchGateway" {
				if started != 0 {
					t.Error("multiple batch starts")
				}
				started = call.Pos()
			}
		}
		return true
	})
	if configured == 0 || started <= configured || listener <= started {
		t.Fatal("held storage must be configured before workers and listener")
	}
}
