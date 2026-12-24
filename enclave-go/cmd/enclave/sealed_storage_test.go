package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

// Rows are the projection of "Allowed together" in the first launch design
// (and the rollout plan's storage rows with create off) onto the switches
// that exist: custody, storage, the sealed create, and the sealed create with
// a pool block, which is never wider than the one before it
// (docs/design/sealed-pool-orders.md, "The switch"). Add a column to the
// rows, domains and current values as media arrives (the first launch has no
// delete switch); do not add separate pair rules.
var sealedSwitchRows = [][]string{
	{"off", "off", "off", "off"},
	{"dark", "off", "off", "off"},
	{"dark", "off", "test", "off"},
	{"dark", "off", "test", "test"},
	{"dark", "off", "accept", "off"},
	{"dark", "off", "accept", "test"},
	{"dark", "off", "accept", "accept"},
	{"dark", "shadow", "off", "off"},
	{"dark", "held", "off", "off"},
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
	current := []string{sealedCustodyMode, sealedStorageMode, sealedCreateMode, sealedPoolCreateMode}
	if !allowedSealedSwitches(current) {
		t.Fatalf("switches %v are not listed in Allowed together", current)
	}
	domains := [][]string{{"off", "dark"}, {"off", "shadow", "held"}, {"off", "test", "accept"}, {"off", "test", "accept"}}
	for _, row := range sealedSwitchRows {
		if slices.Index(domains[3], row[3]) > slices.Index(domains[2], row[2]) {
			t.Errorf("row %v takes more sealed creates with a pool block than sealed creates", row)
		}
	}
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

// sealedCreateOnlySymbols are what only the sealed create links into the
// gateway when the sealed GET call is absent: the create route and answers,
// its entry under "test" and the test workspace, the opening of its
// requests, its checks, its lookup and its writer, the signers of its
// refusals and rejections, the fan-out rule, the sealed key interface with
// the methods only the create calls, what of sealedfmt and of custody only
// the create reaches, and what the compiler makes for these alone. Keep
// this whole list for the control build without the GET call. In the real
// gateway the only overlap permitted with GET is the exact set checked
// below. What workers use to run and finish a sealed job is linked whatever
// the create switch says, an epoch's signature among it, and is not here.
// An entry matches every symbol whose name holds it. One ending in "."
// stands for every method of its type.
var sealedCreateOnlySymbols = []string{
	"main.serveSealedCreate",
	"main.writeSealedAnswer",
	"main.sendSealedAnswer",
	"main.sealedAnswerBytes",
	"main.(*sealedAnswerBuffer).",
	"go:itab.*main.sealedAnswerBuffer,",
	"main.sealedFanOutModel",
	"main.isSealedTestWorkspace",
	"main.hashSealedTestWorkspace",
	"main.(*sealedCustodyHeldKeyring).EpochOfKey",
	"main.(*sealedCustodyHeldKeyring).OpenCreate",
	"go:itab.*main.sealedCustodyHeldKeyring," + sealedCustodyModulePath + "/internal/batch.SealedKeyring",
	sealedCustodyModulePath + "/internal/batch.HasSealBlock",
	sealedCustodyModulePath + "/internal/batch.(*Service).CreateSealed",
	sealedCustodyModulePath + "/internal/batch.(*Service).CreateUnderTest",
	sealedCustodyModulePath + "/internal/batch.SealedAnswer.",
	sealedCustodyModulePath + "/internal/batch.(*Service).createSealed",
	sealedCustodyModulePath + "/internal/batch.(*Service).writeSealedCreate",
	sealedCustodyModulePath + "/internal/batch.(*Service).confirmSealedCreate",
	sealedCustodyModulePath + "/internal/batch.(*Service).sealedRefusalAnswer",
	sealedCustodyModulePath + "/internal/batch.(*Service).sealedRejectedAnswer",
	sealedCustodyModulePath + "/internal/batch.(*Service).sealedRefusedLine",
	sealedCustodyModulePath + "/internal/batch.(*heldProtector).sealSealedManifest",
	sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).epochOfKey",
	sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).mayUse",
	sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).openCreate",
	sealedCustodyModulePath + "/internal/batch.(*permittedOpener).",
	"go:itab.*" + sealedCustodyModulePath + "/internal/batch.permittedOpener,",
	sealedCustodyModulePath + "/internal/batch.(*sealedRefusalLines).",
	sealedCustodyModulePath + "/internal/batch.decodeSealedItem",
	sealedCustodyModulePath + "/internal/batch.sealedInputStands",
	sealedCustodyModulePath + "/internal/batch.sealedInputBound",
	sealedCustodyModulePath + "/internal/batch.sealedInputPassesAt",
	sealedCustodyModulePath + "/internal/batch.sealedRequestInvalidError",
	sealedCustodyModulePath + "/internal/batch.sealedRejectedIndex",
	// A create with a pool block: what its header and its plaintext say of
	// the order, the bounds of its sums, the manifest and the job that are
	// written, and the first pass over the job.
	sealedCustodyModulePath + "/internal/batch.(*Service).takesSealedPool",
	sealedCustodyModulePath + "/internal/batch.(*Service).sealedPoolOfCreate",
	sealedCustodyModulePath + "/internal/batch.(*Service).fromSealedTestWorkspace",
	sealedCustodyModulePath + "/internal/batch.(*Service).startSealedPoolJob",
	sealedCustodyModulePath + "/internal/batch.parseSealedPoolBlock",
	sealedCustodyModulePath + "/internal/batch.sealedPoolHeaderTerms",
	sealedCustodyModulePath + "/internal/batch.sealedPoolInputBound",
	sealedCustodyModulePath + "/internal/batch.sealedPoolSumPassesAt",
	sealedCustodyModulePath + "/internal/batch.sealedPoolManifest",
	sealedCustodyModulePath + "/internal/batch.sealedPoolUnavailableError",
	sealedCustodyModulePath + "/internal/batch.newSealedPoolJob",
	sealedCustodyModulePath + "/internal/batch.newSealedRecord",
	sealedCustodyModulePath + "/internal/batch.marshalSealedInput",
	// The create's lookup of what is stored under its id, and its answers.
	sealedCustodyModulePath + "/internal/batch.(*Service).loadSealedJob",
	sealedCustodyModulePath + "/internal/batch.(*heldProtector).openSealedManifest",
	sealedCustodyModulePath + "/internal/batch.sealedJobManifest",
	sealedCustodyModulePath + "/internal/batch.sealedJobMatchesCreate",
	sealedCustodyModulePath + "/internal/batch.(*Service).loadSealedPoolJob",
	sealedCustodyModulePath + "/internal/batch.sealedKindMatchesCreate",
	sealedCustodyModulePath + "/internal/batch.sealedPoolSummaryBatch",
	// A repeated create verifies a finished job's summary before issuing
	// a receipt. GET parses the summary and leaves verification to the client.
	sealedCustodyModulePath + "/internal/batch.(*Service).checkedCreateSummary",
	sealedCustodyModulePath + "/internal/batch.(*Service).recheckCreateSummary",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.VerifySummary",
	sealedCustodyModulePath + "/internal/batch.sealedFormError",
	sealedCustodyModulePath + "/internal/batch.sealedIDConflictError",
	sealedCustodyModulePath + "/internal/batch.sealedKeyUnknownError",
	sealedCustodyModulePath + "/internal/batch.sealedStorageAPIError",
	sealedCustodyModulePath + "/internal/batch.sealedTooLargeError",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.OpenRequests",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseCreate",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseSealBlock",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseSealedRequest",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Create.Header",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.NewBatch",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.PoolTermsFromCreate",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SignRefusal",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SealDetail",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.RefusalAnswer",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.RejectedAnswer",
	// The reading of a create, its header and batch id, and the refusal and
	// detail the create writes, with what of sealedfmt only these reach.
	sealedCustodyModulePath + "/internal/batch/sealedfmt.CheckResultKey",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.HeaderHash",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseHeader",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Header.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Header.Kind",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Header.valid",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SealBlock.valid",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.PoolTerms.block",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.PoolTerms.valid",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ItemAAD",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Manifest.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.RefusalMessage",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Refusal.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseRefusal",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Detail.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.DetailInfo",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.DetailSignatureInput",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.EncodeDetailPlaintext",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseDetail",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.(*RequestError).",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.(*openValue).",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.appendEscaped",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.appendUnquoted",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.batchIDInput",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.batchIDOf",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.checkNoDuplicates",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.createMembers",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.decodeText",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.eachValue",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.escapedLen",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.hex4",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.isPoolTermName",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.isWhiteSpace",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.jsonStringEnd",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.jsonValueEnd",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.nameText",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.objectMembers",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.orderedMembers",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.poolTermsOfCheckedCreate",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.skipWhiteSpace",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.splitCanonical",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.startsWith",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validHex",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validRefusalReason",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validRule",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validSuite",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.wrap",
	// What of custody only the create reaches: the epoch of a sealing key,
	// and the opening of a create's requests.
	sealedCustodyModulePath + "/internal/custody.(*Keyring).EpochOfKey",
	sealedCustodyModulePath + "/internal/custody.(*Keyring).NewRecipient",
	sealedCustodyModulePath + "/internal/custody.(*Recipient).Open",
	// What the compiler makes for the create alone: the method value of
	// crypto/hpke that custody's recipient keeps, the error interface of a
	// request's error and the array its Unwrap returns, and the equality of
	// sealedfmt's types that only the create uses.
	"crypto/hpke.(*Recipient).Open-fm",
	"go:itab.*" + sealedCustodyModulePath + "/internal/batch/sealedfmt.RequestError,error",
	"type:.eq.[2]error",
	"type:.eq." + sealedCustodyModulePath + "/internal/batch/sealedfmt.PoolTerms",
	"type:.eq." + sealedCustodyModulePath + "/internal/batch/sealedfmt.RequestError",
	"type:.eq." + sealedCustodyModulePath + "/internal/batch/sealedfmt.Usage",
	"type:.eq." + sealedCustodyModulePath + "/internal/batch/sealedfmt.nameAt",
}

// sealedCreateOnlySymbolsOutsideGCP are what, besides sealedCreateOnlySymbols,
// only the create links on the tag sets without custody: the acts of the
// permitted storage keys, and the reading of a permission's end that they
// hand out. On GCP storage links them with the create off; elsewhere storage
// has no held keys, and only the create reaches them. The table of
// permissions itself, its ends and the errors of a keyring are not among
// them: the workers' signer asks them on every tag set.
var sealedCreateOnlySymbolsOutsideGCP = []string{
	sealedCustodyModulePath + "/internal/batch.(*permittedKeys).MAC",
	sealedCustodyModulePath + "/internal/batch.(*permittedKeys).UnwrapDEK",
	sealedCustodyModulePath + "/internal/batch.(*permittedKeys).WrapDEK",
	sealedCustodyModulePath + "/internal/batch.(*permittedKeys).permit",
	sealedCustodyModulePath + "/internal/batch.HeldUntil.lasts-fm",
}

// GET derives the batch ID and header hash from the two read headers.
// NewBatch only reconstructs these identifiers. No request opener, signer,
// key operation or writer is shared. Match complete nm names.
const sealedFormatPrefix = sealedCustodyModulePath + "/internal/batch/sealedfmt."

var sealedReadSharedSymbols = []string{
	sealedFormatPrefix + "Header.Encode",
	sealedFormatPrefix + "Header.valid",
	sealedFormatPrefix + "HeaderHash",
	sealedFormatPrefix + "NewBatch",
	sealedFormatPrefix + "ParseHeader",
	sealedFormatPrefix + "PoolTerms.block",
	sealedFormatPrefix + "PoolTerms.valid",
	sealedFormatPrefix + "batchIDInput",
	sealedFormatPrefix + "batchIDOf",
	sealedFormatPrefix + "splitCanonical",
	sealedFormatPrefix + "validHex",
	sealedFormatPrefix + "validSuite",
	"type:.eq." + sealedFormatPrefix + "PoolTerms",
}

func sealedCreateSymbolWithoutRead(name string) bool {
	return slices.ContainsFunc(sealedCreateOnlySymbols, func(symbol string) bool {
		return strings.Contains(name, symbol)
	})
}

// sealedServedSymbols are what serves a sealed managed job in every
// gateway, whatever the create switch says
// (docs/design/sealed-batches-first-launch.md): the batch route's read with
// the two sealed headers, and the sealed run that a worker's pass takes a
// sealed job to. Every build has to link them.
var sealedServedSymbols = []string{
	"main.serveSealedRead",
	sealedCustodyModulePath + "/internal/batch.(*Service).ReadSealed",
	sealedCustodyModulePath + "/internal/batch.(*Service).loadSealedRead",
	sealedCustodyModulePath + "/internal/batch.(*Service).processAndFinishSealed",
}

func requireSealedServedSymbols(t *testing.T, symbols []nmSymbol) {
	t.Helper()
	present := map[string]bool{}
	for _, symbol := range symbols {
		if symbol.typ == "T" || symbol.typ == "t" {
			present[symbol.name] = true
		}
	}
	for _, name := range sealedServedSymbols {
		if !present[name] {
			t.Errorf("the gateway does not link %s", name)
		}
	}
}

func sealedCreateOffSymbol(name string) bool {
	return sealedCreateSymbolWithoutRead(name) && !slices.Contains(sealedReadSharedSymbols, name)
}

// sealedCreateOffSymbolOn is sealedCreateOffSymbol for a build of tagSet.
func sealedCreateOffSymbolOn(tagSet, name string) bool {
	if sealedCreateOffSymbol(name) {
		return true
	}
	return !strings.HasPrefix(tagSet, "cloud_gcp,") && slices.ContainsFunc(sealedCreateOnlySymbolsOutsideGCP, func(symbol string) bool {
		return strings.Contains(name, symbol)
	})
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

// sealedCreateOverlay prepares what makes the go command build this tree with
// the create switch at mode instead of where this tree has it: the one
// literal changed (switchOverlay).
func sealedCreateOverlay(t *testing.T, mode string) string {
	t.Helper()
	const at = `const sealedCreateMode = "%s"`
	return switchOverlay(t, "sealed_create_config.go", fmt.Sprintf(at, sealedCreateMode), fmt.Sprintf(at, mode))
}

// otherSealedCreateMode is the position of the create switch that this tree
// is compared with: "off" where the create is on, at "test" as at "accept",
// which link the same, and "accept" where it is off. The two sides are told
// apart by sealedCreateSides.
func otherSealedCreateMode() string {
	if sealedCreateMode == "off" {
		return "accept"
	}
	return "off"
}

// sealedCreateSides orders a build of this tree and the same build with the
// create switch at otherSealedCreateMode: the one with the create off first.
func sealedCreateSides(tree, other []nmSymbol) (off, on []nmSymbol) {
	if sealedCreateMode == "off" {
		return tree, other
	}
	return other, tree
}

// sealedCreateAllNoInline is a build in which no call of any package is
// inlined (-gcflags=all=-l), so that every function the create calls, in any
// package, is in the symbol table under its own name.
var sealedCreateAllNoInline = gatewayBuild{name: "all_noinline", extraArgs: []string{"-gcflags=all=-l"}}

// gatewayBuild is one way of building the gateway: its name, and what it
// adds to the go command's arguments.
type gatewayBuild struct {
	name      string
	extraArgs []string
}

// Compare all four combinations without inlining. The gateway links GET with
// the create off (read) and on (both). Remove just the GET call in two
// controls, leaving the header branch and its return intact. Every shared
// symbol must disappear with both paths absent and be linked by each path
// independently. Neither control contributes names to the real build delta.
// overlay is that of the builds with the create switch at
// otherSealedCreateMode.
func requireSealedReadSharing(t *testing.T, goBin, moduleRoot, tagSet, overlay string, read, both []nmSymbol) map[string]bool {
	t.Helper()
	withoutRead := switchOverlay(t, "batch.go",
		"serveSealedRead(ctx, conn, bearer, sealedRead, id)", "/* omit the sealed GET call */")
	control := func(name, overlay string) []nmSymbol {
		args := append([]string{"-overlay", overlay}, sealedCreateAllNoInline.extraArgs...)
		return builtGatewaySymbols(t, goBin, moduleRoot, tagSet, name, args)
	}
	neither, create := sealedCreateSides(
		control("without_read", withoutRead),
		control("create_"+otherSealedCreateMode()+"_without_read", joinedOverlay(t, overlay, withoutRead)),
	)
	for _, symbol := range neither {
		if sealedCreateSymbolWithoutRead(symbol.name) || sealedCreateOffSymbolOn(tagSet, symbol.name) {
			t.Errorf("with both paths absent the gateway (tags=%s) links %s", tagSet, symbol.name)
		}
	}
	shared := make(map[string]bool)
	for _, build := range []struct {
		name         string
		symbols      []nmSymbol
		read, create bool
	}{
		{"neither", neither, false, false},
		{"read", read, true, false},
		{"create", create, false, true},
		{"both", both, true, true},
	} {
		text := make(map[string]bool)
		for _, symbol := range build.symbols {
			if symbol.typ == "T" || symbol.typ == "t" {
				text[symbol.name] = true
			}
		}
		check := func(name string, want bool) {
			if text[name] != want {
				t.Errorf("%s (tags=%s) links %s: %v, want %v", build.name, tagSet, name, text[name], want)
			}
		}
		check("main.main", true)
		check("main.serveSealedRead", build.read)
		check(sealedCustodyModulePath+"/internal/batch.(*Service).ReadSealed", build.read)
		check(sealedFormatPrefix+"BatchFromReadHeaders", build.read)
		check("main.serveSealedCreate", build.create)
		check(sealedFormatPrefix+"OpenRequests", build.create)
		check(sealedCustodyModulePath+"/internal/batch.(*Service).checkedCreateSummary", build.create)
		check(sealedCustodyModulePath+"/internal/batch.(*Service).recheckCreateSummary", build.create)
		check(sealedFormatPrefix+"VerifySummary", build.create)
		for _, name := range sealedReadSharedSymbols {
			check(name, build.read || build.create)
			if build.create && !build.read && text[name] {
				shared[name] = true
			}
		}
	}
	return shared
}

// requireSealedCreateRecognized makes what the create links and the lists
// above omit a failure. Each of the builds of sealedCustodyGatewayBuilds,
// and sealedCreateAllNoInline, is made of this tree and of this tree with
// the create switch moved, so that one of the two has the create off and the
// other has it on (sealedCreateSides). tree holds the symbols of the builds
// of this tree the caller has already made; a build it does not hold, as
// when this check runs alone, is made here. No symbol of a build with the
// create off may be recognized as the create's, and every symbol that a
// build with it on links and no build with it off does has to be. A build
// with the create off still links what serves the jobs there are. Every
// exclusive entry must match that delta where it applies (the GCP list on
// GCP and the additional list outside GCP). The exact shared entries instead
// have to match the independent builds of each path in
// requireSealedReadSharing.
func requireSealedCreateRecognized(t *testing.T, goBin, moduleRoot, tagSet string, tree map[string][]nmSymbol) {
	t.Helper()
	overlay := sealedCreateOverlay(t, otherSealedCreateMode())
	builds := []gatewayBuild{sealedCreateAllNoInline}
	for _, b := range sealedCustodyGatewayBuilds {
		builds = append(builds, gatewayBuild{name: b.name, extraArgs: b.extraArgs})
	}
	offNames, onNames := map[string]bool{}, map[string]bool{}
	var shared map[string]bool
	for _, b := range builds {
		mine, made := tree[b.name]
		if made {
			t.Logf("the %s build of this tree: the one made before this check", b.name)
		} else {
			t.Logf("the %s build of this tree: made for this check", b.name)
			mine = builtGatewaySymbols(t, goBin, moduleRoot, tagSet, b.name, b.extraArgs)
		}
		args := append([]string{"-overlay", overlay}, b.extraArgs...)
		off, on := sealedCreateSides(mine, builtGatewaySymbols(t, goBin, moduleRoot, tagSet, "create_"+otherSealedCreateMode()+"_"+b.name, args))
		requireSealedServedSymbols(t, off)
		for _, symbol := range off {
			offNames[symbol.name] = true
			if sealedCreateOffSymbolOn(tagSet, symbol.name) {
				t.Errorf("with the create off the gateway (%s, tags=%s) links %s", b.name, tagSet, symbol.name)
			}
		}
		for _, symbol := range on {
			onNames[symbol.name] = true
		}
		if b.name == sealedCreateAllNoInline.name {
			shared = requireSealedReadSharing(t, goBin, moduleRoot, tagSet, overlay, off, on)
		}
	}
	var added []string
	for name := range onNames {
		if !offNames[name] {
			added = append(added, name)
		}
	}
	slices.Sort(added)
	if len(added) == 0 {
		t.Fatalf("with the create on the gateway (tags=%s) links nothing that it does not link with the create off", tagSet)
	}
	for _, name := range added {
		if !sealedCreateOffSymbolOn(tagSet, name) {
			t.Errorf("with the create on the gateway (tags=%s) links %s, which no build with the create off links: add it to sealedCreateOnlySymbols, or, if storage links it on GCP, to sealedCreateOnlySymbolsOutsideGCP", tagSet, name)
		}
	}
	entries, list := sealedCreateOnlySymbols, "sealedCreateOnlySymbols"
	if !strings.HasPrefix(tagSet, "cloud_gcp,") {
		entries, list = sealedCreateOnlySymbolsOutsideGCP, "sealedCreateOnlySymbolsOutsideGCP"
	}
	for _, entry := range entries {
		// Only a full symbol linked by the independent create control and
		// the real GET can account for an entry outside the active delta.
		// Prefixes still need an exclusive match.
		if shared[entry] && offNames[entry] && onNames[entry] {
			continue
		}
		if !slices.ContainsFunc(added, func(name string) bool { return strings.Contains(name, entry) }) {
			t.Errorf("%s matches nothing that only the create links (tags=%s): take it off %s", entry, tagSet, list)
		}
	}
}

func TestSealedCreateReadSharing(t *testing.T) {
	seen := make(map[string]bool)
	for _, name := range sealedReadSharedSymbols {
		if seen[name] || !sealedCreateSymbolWithoutRead(name) || sealedCreateOffSymbol(name) {
			t.Errorf("unexpected shared symbol %s", name)
		}
		seen[name] = true
		// Reclassifying a function does not reclassify its closures,
		// wrappers, or other symbols containing the same text.
		for _, other := range []string{name + ".func1", name + "-fm", "other." + name} {
			if !sealedCreateOffSymbol(other) {
				t.Errorf("shared name also allowed %s", other)
			}
		}
	}
	if len(seen) != 13 {
		t.Fatalf("got %d shared symbols, want 13", len(seen))
	}
}

func TestSealedCreateOffSymbolGuard(t *testing.T) {
	for _, name := range []string{
		"main.serveSealedCreate",
		"main.writeSealedAnswer",
		"main.sealedFanOutModel",
		"main.isSealedTestWorkspace",
		"main.hashSealedTestWorkspace",
		"main.(*sealedCustodyHeldKeyring).OpenCreate",
		"main.(*sealedCustodyHeldKeyring).OpenCreate.func1",
		"go:itab.*main.sealedCustodyHeldKeyring," + sealedCustodyModulePath + "/internal/batch.SealedKeyring",
		sealedCustodyModulePath + "/internal/batch.HasSealBlock",
		sealedCustodyModulePath + "/internal/batch.(*Service).CreateSealed",
		sealedCustodyModulePath + "/internal/batch.(*Service).CreateUnderTest",
		sealedCustodyModulePath + "/internal/batch.(*Service).createSealedValidated",
		sealedCustodyModulePath + "/internal/batch.(*Service).createSealed.func1",
		sealedCustodyModulePath + "/internal/batch.(*Service).writeSealedCreate",
		sealedCustodyModulePath + "/internal/batch.(*Service).confirmSealedCreate",
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedRefusalAnswer.(*permittedSealedSigner).forEpoch.func1",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).epochOfKey",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).mayUse",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).openCreate",
		sealedCustodyModulePath + "/internal/batch.(*permittedOpener).Open",
		"go:itab.*" + sealedCustodyModulePath + "/internal/batch.permittedOpener," + sealedCustodyModulePath + "/internal/batch/sealedfmt.Opener",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.OpenRequests",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SignRefusal",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SealDetail",
		sealedCustodyModulePath + "/internal/batch.(*Service).loadSealedJob",
		sealedCustodyModulePath + "/internal/batch.(*Service).checkedCreateSummary",
		sealedCustodyModulePath + "/internal/batch.(*Service).recheckCreateSummary",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.VerifySummary",
		sealedCustodyModulePath + "/internal/batch.(*heldProtector).openSealedManifest",
		sealedCustodyModulePath + "/internal/batch.sealedJobMatchesCreate",
		sealedCustodyModulePath + "/internal/batch.sealedFormError",
		sealedCustodyModulePath + "/internal/batch.sealedIDConflictError",
		sealedCustodyModulePath + "/internal/batch.sealedKeyUnknownError",
		sealedCustodyModulePath + "/internal/batch.sealedStorageAPIError",
		sealedCustodyModulePath + "/internal/batch.sealedTooLargeError",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.CheckResultKey",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.EncodeDetailPlaintext",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.Manifest.Encode",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseCreate.func1",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).EpochOfKey",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).EpochOfKey.deferwrap1",
		"type:.eq." + sealedCustodyModulePath + "/internal/batch/sealedfmt.Usage",
		"type:.eq." + sealedCustodyModulePath + "/internal/batch/sealedfmt.nameAt",
	} {
		if !sealedCreateOffSymbol(name) {
			t.Errorf("symbol not recognized: %s", name)
		}
	}
	// What storage, reads and custody share with the create stays allowed,
	// and so does the epoch's signature: finishing signs a job's summary
	// whatever the create switch says, since turning the create off does not
	// stop the workers (docs/design/sealed-batches-first-launch.md, "How far
	// back").
	for _, name := range []string{
		"main.(*sealedCustodyHeldKeyring).Sign",
		"main.(*sealedCustodyHeldKeyring).ResultSigningPublicKey",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).Sign",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).ResultSigningPublicKey",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SummarySignatureInput",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.ReceiptMessage",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.(*canonical).hash",
		// The signer is handed over wherever custody runs, apart from the
		// create's keys, so that workers sign with the create off.
		"go:itab.*main.sealedCustodyHeldKeyring," + sealedCustodyModulePath + "/internal/batch.SealedSigner",
		// The one permitted signer, which asks the permission at each
		// signature, is what workers sign through.
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedSigner).forEpoch",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedSigner).forEpoch.func1",
		// A read of a running sealed job answers with the job's status and a
		// receipt signed for the answer, as the create's answer is made.
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedAcceptedAnswer",
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedAcceptedAnswer.(*permittedSealedSigner).forEpoch.func1",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SignReceipt",
		// A read with the two sealed headers takes the batch id and the
		// header hash from them.
		sealedCustodyModulePath + "/internal/batch/sealedfmt.NewBatch",
		// It asks the permission again before the head and the body of the
		// answer to a running job, and looks for the summary once more before
		// it answers a job as lost.
		"main.writeSealedRunningRead",
		sealedCustodyModulePath + "/internal/batch.(*SealedRead).CheckRead",
		sealedCustodyModulePath + "/internal/batch.(*SealedRead).Writer",
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedReadStopped",
		// A worker finishes a job from its active record and its summary.
		sealedCustodyModulePath + "/internal/batch.sealedFinishedRecord",
		"main.maybeServeBatchRoute",
		"main.configureSealedStorage",
		"main.(*sealedCustodyHeldKeyring).Has",
		"main.(*sealedCustodyHeldKeyring).WrapDEK",
		"go:itab.*main.sealedCustodyHeldKeyring," + sealedCustodyModulePath + "/internal/batch.HeldKeyring",
		sealedCustodyModulePath + "/internal/batch.(*Service).requestEpochs",
		sealedCustodyModulePath + "/internal/batch.(*heldProtector).openStoredManifest",
		sealedCustodyModulePath + "/internal/batch.(*heldProtector).sealManifest",
		"type:.eq." + sealedCustodyModulePath + "/internal/batch.permittedSealedKeys",
		sealedCustodyModulePath + "/internal/batch/format3.Manifest.Encode",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseManifest",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseSummary",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.Manifest.valid",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.(*reader).base64",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).Has",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).WrapDEK",
		"crypto/hpke.NewRecipient",
	} {
		if sealedCreateOffSymbol(name) {
			t.Errorf("create off guard must allow %s", name)
		}
	}
	// What only the create reaches where storage has no held keys is the
	// create's on those tag sets alone.
	for _, name := range []string{
		sealedCustodyModulePath + "/internal/batch.(*permittedKeys).MAC",
		sealedCustodyModulePath + "/internal/batch.(*permittedKeys).UnwrapDEK",
		sealedCustodyModulePath + "/internal/batch.(*permittedKeys).WrapDEK",
		sealedCustodyModulePath + "/internal/batch.(*permittedKeys).permit",
		sealedCustodyModulePath + "/internal/batch.HeldUntil.lasts-fm",
	} {
		for _, tagSet := range allowedCITagSets {
			if gcp := strings.HasPrefix(tagSet, "cloud_gcp,"); sealedCreateOffSymbolOn(tagSet, name) == gcp {
				t.Errorf("on %s the create off guard recognizes %s: %v, want %v", tagSet, name, gcp, !gcp)
			}
		}
	}
	for _, tagSet := range allowedCITagSets {
		for _, name := range []string{
			// The workers' signer asks the permission on every tag set.
			sealedCustodyModulePath + "/internal/batch.(*permittedKeys).MayUse",
			sealedCustodyModulePath + "/internal/batch.(*permittedKeys).until",
			sealedCustodyModulePath + "/internal/batch.(*heldPermissions).until",
			sealedCustodyModulePath + "/internal/batch.(*heldPermissions).until.deferwrap1",
			sealedCustodyModulePath + "/internal/batch.HeldUntil.lasts",
			sealedCustodyModulePath + "/internal/batch.containsEpoch",
			sealedCustodyModulePath + "/internal/batch.keyringError",
			sealedCustodyModulePath + "/internal/batch.(*heldPermissions).acknowledged",
			sealedCustodyModulePath + "/internal/batch.(*heldPermissions).sending",
			"type:.eq." + sealedCustodyModulePath + "/internal/batch.permittedKeys",
		} {
			if sealedCreateOffSymbolOn(tagSet, name) {
				t.Errorf("on %s the create off guard must allow %s", tagSet, name)
			}
		}
		if !sealedCreateOffSymbolOn(tagSet, sealedCustodyModulePath+"/internal/batch.(*Service).CreateSealed") {
			t.Errorf("on %s the create off guard does not recognize the create", tagSet)
		}
	}
}

// Every name the guard looks for is declared, so that a rename cannot leave
// it looking for a symbol no build would have.
func TestSealedCreateOffSymbolsAreDeclared(t *testing.T) {
	root := resolveEnclaveModuleRoot(t)
	declared := map[string]bool{}
	for prefix, dir := range map[string]string{
		"main.": "cmd/enclave",
		sealedCustodyModulePath + "/internal/batch.":           "internal/batch",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.": "internal/batch/sealedfmt",
		sealedCustodyModulePath + "/internal/custody.":         "internal/custody",
	} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, dir, entry.Name()), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range parsed.Decls {
				switch decl := decl.(type) {
				case *ast.FuncDecl:
					name := decl.Name.Name
					if decl.Recv != nil && len(decl.Recv.List) == 1 {
						switch receiver := decl.Recv.List[0].Type.(type) {
						case *ast.StarExpr:
							if id, ok := receiver.X.(*ast.Ident); ok {
								name = "(*" + id.Name + ")." + name
							}
						case *ast.Ident:
							name = receiver.Name + "." + name
						}
					}
					declared[prefix+name] = true
				case *ast.GenDecl:
					for _, spec := range decl.Specs {
						if spec, ok := spec.(*ast.TypeSpec); ok {
							declared[prefix+spec.Name.Name] = true
						}
					}
				}
			}
		}
	}
	for _, symbol := range slices.Concat(sealedCreateOnlySymbols, sealedCreateOnlySymbolsOutsideGCP, sealedReadSharedSymbols) {
		var names []string
		switch {
		case strings.HasPrefix(symbol, "go:itab.*"):
			for _, name := range strings.Split(strings.TrimPrefix(symbol, "go:itab.*"), ",") {
				if name != "" {
					names = append(names, name)
				}
			}
		case strings.HasPrefix(symbol, "type:.eq."):
			names = append(names, strings.TrimPrefix(symbol, "type:.eq."))
		case strings.HasSuffix(symbol, "."):
			methods := 0
			for name := range declared {
				if strings.HasPrefix(name, symbol) {
					methods++
				}
			}
			if methods == 0 {
				t.Errorf("no method declared for %s", symbol)
			}
		default:
			// A method value ("-fm") is the compiler's, made of the method.
			names = append(names, strings.TrimSuffix(symbol, "-fm"))
		}
		for _, name := range names {
			// What the language, the standard library or the compiler
			// declares (the error interface, an array of errors, a method
			// value of crypto/hpke) is not in this module's source; the
			// builds of requireSealedCreateRecognized keep those entries
			// current.
			if !strings.HasPrefix(name, "main.") && !strings.HasPrefix(name, sealedCustodyModulePath+"/") {
				continue
			}
			if !declared[name] {
				t.Errorf("%s is not declared", name)
			}
		}
	}
}

func TestSealedCreateSourceSeam(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "sealed_create_config.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	constants := []struct{ name, value string }{
		{"sealedCreateMode", `"accept"`},
		{"sealedPoolCreateMode", `"accept"`},
	}
	if len(parsed.Decls) != len(constants) {
		t.Fatalf("sealed_create_config.go has %d declarations, want %d", len(parsed.Decls), len(constants))
	}
	for i, want := range constants {
		decl, ok := parsed.Decls[i].(*ast.GenDecl)
		if !ok || decl.Tok != token.CONST || len(decl.Specs) != 1 {
			t.Fatalf("declaration %d of sealed_create_config.go must be one const", i)
		}
		spec, ok := decl.Specs[0].(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != want.name || spec.Type != nil || len(spec.Values) != 1 {
			t.Fatalf("declaration %d of sealed_create_config.go must be untyped const %s with one value", i, want.name)
		}
		lit, ok := spec.Values[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING || lit.Value != want.value {
			t.Fatalf("%s value = %v, want literal %s", want.name, spec.Values[0], want.value)
		}
	}
	// The switch also decides whether the fan-out rule and the sealed keys
	// are handed to the service at all: with the create off, neither is
	// linked.
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "sealedCreateMode", file: "cmd/enclave/batch.go", function: "maybeServeBatchRoute"},
		{name: "sealedCreateMode", file: "cmd/enclave/batch.go", function: "maybeServeBatchRoute"},
		{name: "sealedCreateMode", file: "cmd/enclave/main.go", function: "main"},
		{name: "sealedCreateMode", file: "cmd/enclave/sealed_create_config.go", function: "package level"},
		{name: "sealedCreateMode", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "configureSealedStorage"},
	}, "sealedCreateMode")
}

// The code that opens sealed requests is reached from the sealed create alone
// (step 3 design, "Tests for step 3"), and so are its writer, its
// confirmation and the writing of its answers.
func TestSealedCreateOpeningChainPinned(t *testing.T) {
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "CreateSealed", file: "internal/batch/storage_create_sealed.go", function: "CreateSealed"},
		{name: "CreateSealedAnswer", file: "cmd/enclave/batch.go", function: "serveSealedCreate"},
		{name: "CreateUnderTest", file: "cmd/enclave/batch.go", function: "serveSealedCreate"},
		{name: "CreateUnderTest", file: "internal/batch/storage_create_sealed.go", function: "CreateUnderTest"},
		{name: "CreateSealedAnswer", file: "internal/batch/storage_create_sealed.go", function: "CreateSealed"},
		{name: "CreateSealedAnswer", file: "internal/batch/storage_create_sealed.go", function: "CreateSealedAnswer"},
		{name: "confirmSealedCreate", file: "internal/batch/storage_create_sealed.go", function: "confirmSealedCreate"},
		{name: "confirmSealedCreate", file: "internal/batch/storage_create_sealed.go", function: "writeSealedCreate"},
		{name: "createSealed", file: "internal/batch/storage_create_sealed.go", function: "createSealed"},
		{name: "createSealed", file: "internal/batch/storage_create_sealed.go", function: "createSealedValidated"},
		{name: "createSealedValidated", file: "internal/batch/storage_create_sealed.go", function: "CreateSealedAnswer"},
		{name: "createSealedValidated", file: "internal/batch/storage_create_sealed.go", function: "CreateUnderTest"},
		{name: "createSealedValidated", file: "internal/batch/storage_create_sealed.go", function: "createSealedValidated"},
		{name: "createSealedPermitted", file: "internal/batch/storage_create_sealed.go", function: "createSealed"},
		{name: "createSealedPermitted", file: "internal/batch/storage_create_sealed.go", function: "createSealedPermitted"},
		{name: "sendSealedAnswer", file: "cmd/enclave/batch.go", function: "sendSealedAnswer"},
		{name: "sendSealedAnswer", file: "cmd/enclave/batch.go", function: "writeSealedAnswer"},
		// The sealed create's answer is written under "test" and "accept".
		{name: "writeSealedAnswer", file: "cmd/enclave/batch.go", function: "serveSealedCreate"},
		{name: "writeSealedAnswer", file: "cmd/enclave/batch.go", function: "serveSealedCreate"},
		{name: "writeSealedAnswer", file: "cmd/enclave/batch.go", function: "writeSealedAnswer"},
		{name: "writeSealedCreate", file: "internal/batch/storage_create_sealed.go", function: "createSealedPermitted"},
		{name: "writeSealedCreate", file: "internal/batch/storage_create_sealed.go", function: "writeSealedCreate"},
		{name: "OpenCreate", file: "cmd/enclave/sealed_custody_held_gcp.go", function: "OpenCreate"},
		{name: "OpenCreate", file: "internal/batch/held_sealed.go", function: "openCreate"},
		{name: "OpenCreate", file: "internal/batch/held_sealed.go", function: "package level"},
		{name: "OpenRequests", file: "internal/batch/sealedfmt/suites.go", function: "OpenRequests"},
		{name: "OpenRequests", file: "internal/batch/storage_create_sealed.go", function: "createSealedPermitted"},
		{name: "openCreate", file: "internal/batch/held_sealed.go", function: "openCreate"},
		{name: "openCreate", file: "internal/batch/storage_create_sealed.go", function: "createSealedPermitted"},
		{name: "serveSealedCreate", file: "cmd/enclave/batch.go", function: "maybeServeBatchRoute"},
		{name: "serveSealedCreate", file: "cmd/enclave/batch.go", function: "serveSealedCreate"},
	}, "serveSealedCreate", "CreateSealed", "CreateSealedAnswer", "CreateUnderTest", "createSealedValidated", "OpenRequests", "openCreate", "OpenCreate",
		"createSealed", "createSealedPermitted", "writeSealedCreate", "confirmSealedCreate", "writeSealedAnswer",
		"sendSealedAnswer")
}

// main hands the service the sealed create's two rules, each to the option of
// its own name, together and only under the create switch.
func TestSealedCreateRulesHandedOver(t *testing.T) {
	fset := token.NewFileSet()
	source, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	const want = `if sealedCreateMode != "off" {
	batchOptions.SealedFanOutModel = sealedFanOutModel
	batchOptions.SealedTestWorkspace = isSealedTestWorkspace
}`
	var found []string
	ast.Inspect(source, func(node ast.Node) bool {
		if branch, ok := node.(*ast.IfStmt); ok {
			var text bytes.Buffer
			if err := format.Node(&text, fset, branch); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(text.String(), "if sealedCreateMode") {
				found = append(found, text.String())
			}
		}
		return true
	})
	if len(found) != 1 || found[0] != want {
		t.Fatalf("main.go hands the rules over in %q, want once\n%s", found, want)
	}
}

// The service knows the test workspace only by the rule main hands it, once,
// by name: a service without one takes no sealed create under "test".
func TestSealedTestWorkspaceHandedOver(t *testing.T) {
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "SealedTestWorkspace", file: "cmd/enclave/main.go", function: "main"},
		{name: "SealedTestWorkspace", file: "internal/batch/service.go", function: "New"},
		{name: "SealedTestWorkspace", file: "internal/batch/service.go", function: "package level"},
		{name: "isSealedTestWorkspace", file: "cmd/enclave/main.go", function: "main"},
		{name: "isSealedTestWorkspace", file: "cmd/enclave/sealed_test_workspace.go", function: "isSealedTestWorkspace"},
	}, "SealedTestWorkspace", "isSealedTestWorkspace")
}

// A sealed create asks the service's rule whether its model fans out, and a
// service without the rule takes no sealed create. main hands it once, by
// name, and nothing else names the option or the rule.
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
	var made, custody, configured, started, listener token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		if assign, ok := n.(*ast.AssignStmt); ok && len(assign.Rhs) == 1 {
			if call, ok := assign.Rhs[0].(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "New" {
					if id, ok := assign.Lhs[0].(*ast.Ident); ok && id.Name == "batchGateway" {
						made = call.Pos()
					}
				}
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); ok {
			switch id.Name {
			case "startSealedCustody":
				custody = call.Pos()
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
	// Custody's start hands the batch service to the reader of the drain
	// attribute (applySealingDrain).
	if made == 0 || custody <= made {
		t.Fatal("the batch service must be made before custody starts")
	}
}
