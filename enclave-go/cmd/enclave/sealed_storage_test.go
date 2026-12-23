package main

import (
	"encoding/json"
	"go/ast"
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
// that exist. Add a column to the rows, domains and current values as
// media arrives (the first launch has no delete switch); do not add
// separate pair rules.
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

// sealedCreateOnlySymbols are what only the sealed create reaches: its
// route and answers, the opening of its requests, its checks and its writer,
// the signers of its refusals and rejections, the fan-out rule, and the
// sealed key interface with the methods only the create calls. With the
// create off none of them may be linked. What reads and encodes the sealed
// formats, reads a sealed job, or keeps storage keys is shared, and stays
// allowed: a read of a running sealed job answers with a receipt as the
// create does. An entry ending in "." stands for every method of its type.
var sealedCreateOnlySymbols = []string{
	"main.serveSealedCreate",
	"main.writeSealedAnswer",
	"main.sendSealedAnswer",
	"main.sealedAnswerBytes",
	"main.(*sealedAnswerBuffer).",
	"go:itab.*main.sealedAnswerBuffer,",
	"main.sealedFanOutModel",
	"main.(*sealedCustodyHeldKeyring).EpochOfKey",
	"main.(*sealedCustodyHeldKeyring).OpenCreate",
	"go:itab.*main.sealedCustodyHeldKeyring," + sealedCustodyModulePath + "/internal/batch.SealedKeyring",
	sealedCustodyModulePath + "/internal/batch.HasSealBlock",
	sealedCustodyModulePath + "/internal/batch.(*Service).CreateSealed",
	sealedCustodyModulePath + "/internal/batch.SealedAnswer.",
	sealedCustodyModulePath + "/internal/batch.(*Service).createSealed",
	sealedCustodyModulePath + "/internal/batch.(*Service).writeSealedCreate",
	sealedCustodyModulePath + "/internal/batch.(*Service).confirmSealedCreate",
	sealedCustodyModulePath + "/internal/batch.(*Service).sealedFinishedCreate",
	sealedCustodyModulePath + "/internal/batch.(*Service).sealedCreateRecord",
	sealedCustodyModulePath + "/internal/batch.(*Service).sealedCreateSummary",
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
	// The create's lookup of what is stored under its id, and its answers.
	sealedCustodyModulePath + "/internal/batch.(*Service).loadSealedJob",
	sealedCustodyModulePath + "/internal/batch.(*heldProtector).openSealedManifest",
	sealedCustodyModulePath + "/internal/batch.sealedJobMatchesCreate",
	// A repeated create verifies a finished job's summary before issuing
	// a receipt. GET parses the summary and leaves verification to the client.
	sealedCustodyModulePath + "/internal/batch.(*Service).checkedCreateSummary",
	sealedCustodyModulePath + "/internal/batch.(*Service).recheckCreateSummary",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.VerifySummary",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SummarySignatureInput",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SummaryUnsigned",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.verify",
	sealedCustodyModulePath + "/internal/batch.sealedFormError",
	sealedCustodyModulePath + "/internal/batch.sealedIDConflictError",
	sealedCustodyModulePath + "/internal/batch.sealedKeyUnavailableError",
	sealedCustodyModulePath + "/internal/batch.sealedKeyUnknownError",
	sealedCustodyModulePath + "/internal/batch.sealedStorageAPIError",
	sealedCustodyModulePath + "/internal/batch.sealedTooLargeError",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.OpenRequests",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseCreate",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseSealBlock",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseSealedRequest",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Create.Header",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.PoolTermsFromCreate",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SignRefusal",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SealDetail",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.RefusalAnswer",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.RejectedAnswer",
	// The reading of a create, its header and batch id, and the receipt,
	// refusal and detail the create writes, with what of sealedfmt only
	// these reach.
	sealedCustodyModulePath + "/internal/batch/sealedfmt.CheckResultKey",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.HeaderHash",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseHeader",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Header.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Header.valid",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SealBlock.valid",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.PoolTerms.block",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.PoolTerms.valid",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ItemAAD",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Manifest.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ReceiptMessage",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.RefusalMessage",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Refusal.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseRefusal",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SealObject.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.SignFunc.sign",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.Detail.Encode",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.DetailInfo",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.DetailSignatureInput",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.EncodeDetailPlaintext",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseDetail",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.(*RequestError).",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.(*canonical).",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.(*openValue).",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.(*reader).fixedBase64",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.appendBase64",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.appendBoolean",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.appendEscaped",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.appendHex",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.appendInteger",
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
	sealedCustodyModulePath + "/internal/batch/sealedfmt.newCanonical",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.objectMembers",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.orderedMembers",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.poolTermsOfCheckedCreate",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.sealSingle",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.skipWhiteSpace",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.splitCanonical",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.startsWith",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.suite.publicKey",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validBatchID",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validEnc",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validHex",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validRefusalReason",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validRule",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.validSuite",
	sealedCustodyModulePath + "/internal/batch/sealedfmt.wrap",
	// What of custody only the create reaches: the epoch of a sealing key,
	// the opening of a create's requests, and the signing of its answers.
	sealedCustodyModulePath + "/internal/custody.(*Keyring).EpochOfKey",
	sealedCustodyModulePath + "/internal/custody.(*Keyring).NewRecipient",
	sealedCustodyModulePath + "/internal/custody.(*Keyring).ResultSigningPublicKey",
	sealedCustodyModulePath + "/internal/custody.(*Keyring).Sign",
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
// only the create links on the tag sets without custody: the permitted keys,
// the ends the permission table hands out and their reading, and the errors
// of a keyring. On GCP storage links them with the create off; elsewhere
// storage has no held keys, and only the create reaches them.
var sealedCreateOnlySymbolsOutsideGCP = []string{
	sealedCustodyModulePath + "/internal/batch.(*permittedKeys).",
	sealedCustodyModulePath + "/internal/batch.(*heldPermissions).until",
	sealedCustodyModulePath + "/internal/batch.HeldUntil.lasts",
	sealedCustodyModulePath + "/internal/batch.containsEpoch",
	sealedCustodyModulePath + "/internal/batch.keyringError",
}

// GET derives the batch ID and header hash from the two read headers and
// checks the spelling of the stored answers. NewBatch only reconstructs
// these identifiers. No request opener, signer, key operation or writer is
// shared. Match complete nm names, including the five individual canonical
// methods. In particular, (*canonical).hash remains guarded.
const sealedFormatPrefix = sealedCustodyModulePath + "/internal/batch/sealedfmt."

var sealedReadSharedSymbols = []string{
	sealedFormatPrefix + "(*canonical).bytes",
	sealedFormatPrefix + "(*canonical).encoded",
	sealedFormatPrefix + "(*canonical).length",
	sealedFormatPrefix + "(*canonical).text",
	sealedFormatPrefix + "(*canonical).u64",
	sealedFormatPrefix + "(*reader).fixedBase64",
	sealedFormatPrefix + "Header.Encode",
	sealedFormatPrefix + "Header.valid",
	sealedFormatPrefix + "HeaderHash",
	sealedFormatPrefix + "NewBatch",
	sealedFormatPrefix + "ParseHeader",
	sealedFormatPrefix + "PoolTerms.block",
	sealedFormatPrefix + "PoolTerms.valid",
	sealedFormatPrefix + "appendBase64",
	sealedFormatPrefix + "appendInteger",
	sealedFormatPrefix + "batchIDInput",
	sealedFormatPrefix + "batchIDOf",
	sealedFormatPrefix + "newCanonical",
	sealedFormatPrefix + "splitCanonical",
	sealedFormatPrefix + "validBatchID",
	sealedFormatPrefix + "validEnc",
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

const (
	sealedCreateSwitchFile   = "sealed_create_config.go"
	sealedCreateSwitchOff    = `const sealedCreateMode = "off"`
	sealedCreateSwitchAccept = `const sealedCreateMode = "accept"`
)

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

// The go command takes one overlay. Combine the two single-file overlays
// for the control that links the create without the sealed GET call.
func sealedCreateWithoutReadOverlay(t *testing.T, accept, withoutRead string) string {
	t.Helper()
	replacements := make(map[string]string)
	for _, file := range []string{accept, withoutRead} {
		data, err := os.ReadFile(file) // #nosec G304 -- created by switchOverlay in t.TempDir
		if err != nil {
			t.Fatal(err)
		}
		var overlay struct{ Replace map[string]string }
		if err := json.Unmarshal(data, &overlay); err != nil {
			t.Fatal(err)
		}
		if len(overlay.Replace) != 1 {
			t.Fatalf("expected a single-file overlay in %s", file)
		}
		for original, replacement := range overlay.Replace {
			if _, exists := replacements[original]; exists {
				t.Fatalf("conflicting overlays for %s", original)
			}
			replacements[original] = replacement
		}
	}
	data, err := json.Marshal(map[string]map[string]string{"Replace": replacements})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "create-without-read.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Compare all four combinations without inlining. The real gateway and
// its accept build already link GET. Remove just the GET call in two
// controls, leaving the header branch and its return intact. Every shared
// symbol must disappear with both paths absent and be linked by each path
// independently. Neither control contributes names to the real build delta.
func requireSealedReadSharing(t *testing.T, goBin, moduleRoot, tagSet, accept string, read, both []nmSymbol) map[string]bool {
	t.Helper()
	withoutRead := switchOverlay(t, "batch.go",
		"serveSealedRead(ctx, conn, bearer, sealedRead, id)", "/* omit the sealed GET call */")
	control := func(name, overlay string) []nmSymbol {
		args := append([]string{"-overlay", overlay}, sealedCreateAllNoInline.extraArgs...)
		return builtGatewaySymbols(t, goBin, moduleRoot, tagSet, name, args)
	}
	neither := control("without_read", withoutRead)
	create := control("create_without_read", sealedCreateWithoutReadOverlay(t, accept, withoutRead))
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
// and sealedCreateAllNoInline, is made of this tree, whose create switch is
// "off", and of this tree with that switch at "accept" (the one literal
// changed, through an overlay). off holds the symbols of the builds of this
// tree the caller has already made; a build it does not hold, as when this
// check runs alone, is made here. No symbol of a build with the create off
// may be recognized as the create's, and every symbol that a build with it
// at "accept" links and no build with it off does has to be. Every exclusive
// entry must match that delta where it applies (the GCP list on GCP and the
// additional list outside GCP). The exact shared entries instead have to
// match the independent builds of each path in requireSealedReadSharing.
func requireSealedCreateRecognized(t *testing.T, goBin, moduleRoot, tagSet string, off map[string][]nmSymbol) {
	t.Helper()
	if sealedCreateMode != "off" {
		t.Fatalf("sealedCreateMode = %q, want \"off\": this tree's builds are the builds with the create off; revisit this check when moving the switch", sealedCreateMode)
	}
	accept := switchOverlay(t, sealedCreateSwitchFile, sealedCreateSwitchOff, sealedCreateSwitchAccept)
	builds := []gatewayBuild{sealedCreateAllNoInline}
	for _, b := range sealedCustodyGatewayBuilds {
		builds = append(builds, gatewayBuild{name: b.name, extraArgs: b.extraArgs})
	}
	offNames, acceptNames := map[string]bool{}, map[string]bool{}
	var shared map[string]bool
	for _, b := range builds {
		symbols, made := off[b.name]
		if made {
			t.Logf("the %s build of this tree: the one made before this check", b.name)
		} else {
			t.Logf("the %s build of this tree: made for this check", b.name)
			symbols = builtGatewaySymbols(t, goBin, moduleRoot, tagSet, b.name, b.extraArgs)
		}
		for _, symbol := range symbols {
			offNames[symbol.name] = true
			if sealedCreateOffSymbolOn(tagSet, symbol.name) {
				t.Errorf("with the create off the gateway (%s, tags=%s) links %s", b.name, tagSet, symbol.name)
			}
		}
		args := append([]string{"-overlay", accept}, b.extraArgs...)
		accepted := builtGatewaySymbols(t, goBin, moduleRoot, tagSet, "create_accept_"+b.name, args)
		for _, symbol := range accepted {
			acceptNames[symbol.name] = true
		}
		if b.name == sealedCreateAllNoInline.name {
			shared = requireSealedReadSharing(t, goBin, moduleRoot, tagSet, accept, symbols, accepted)
		}
	}
	var added []string
	for name := range acceptNames {
		if !offNames[name] {
			added = append(added, name)
		}
	}
	slices.Sort(added)
	if len(added) == 0 {
		t.Fatalf("with the create at \"accept\" the gateway (tags=%s) links nothing that it does not link with the create off", tagSet)
	}
	for _, name := range added {
		if !sealedCreateOffSymbolOn(tagSet, name) {
			t.Errorf("with the create at \"accept\" the gateway (tags=%s) links %s, which no build with the create off links: add it to sealedCreateOnlySymbols, or, if storage links it on GCP, to sealedCreateOnlySymbolsOutsideGCP", tagSet, name)
		}
	}
	entries, list := sealedCreateOnlySymbols, "sealedCreateOnlySymbols"
	if !strings.HasPrefix(tagSet, "cloud_gcp,") {
		entries, list = sealedCreateOnlySymbolsOutsideGCP, "sealedCreateOnlySymbolsOutsideGCP"
	}
	for _, entry := range entries {
		// Only a full symbol linked by the independent create control and
		// the real GET can account for an entry outside the active delta.
		// Prefixes, including (*canonical)., still need an exclusive match.
		if shared[entry] && offNames[entry] && acceptNames[entry] {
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
	if len(seen) != 24 {
		t.Fatalf("got %d shared symbols, want 24", len(seen))
	}
}

func TestSealedCreateOffSymbolGuard(t *testing.T) {
	for _, name := range []string{
		"main.serveSealedCreate",
		"main.writeSealedAnswer",
		"main.sealedFanOutModel",
		"main.(*sealedCustodyHeldKeyring).OpenCreate",
		"main.(*sealedCustodyHeldKeyring).OpenCreate.func1",
		"main.(*sealedCustodyHeldKeyring).ResultSigningPublicKey",
		"main.(*sealedCustodyHeldKeyring).ResultSigningKey",
		"go:itab.*main.sealedCustodyHeldKeyring," + sealedCustodyModulePath + "/internal/batch.SealedKeyring",
		sealedCustodyModulePath + "/internal/batch.HasSealBlock",
		sealedCustodyModulePath + "/internal/batch.(*Service).CreateSealed",
		sealedCustodyModulePath + "/internal/batch.(*Service).createSealed.func1",
		sealedCustodyModulePath + "/internal/batch.(*Service).writeSealedCreate",
		sealedCustodyModulePath + "/internal/batch.(*Service).confirmSealedCreate",
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedFinishedCreate",
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedCreateRecord",
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedCreateSummary.func1",
		sealedCustodyModulePath + "/internal/batch.(*Service).sealedRefusalAnswer.(*permittedSealedSigner).forEpoch.func1",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).epochOfKey",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).mayUse",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).openCreate",
		sealedCustodyModulePath + "/internal/batch.(*permittedSealedKeys).resultSigningPublicKey",
		sealedCustodyModulePath + "/internal/batch.(*permittedOpener).Open",
		"go:itab.*" + sealedCustodyModulePath + "/internal/batch.permittedOpener," + sealedCustodyModulePath + "/internal/batch/sealedfmt.Opener",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.OpenRequests",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SignRefusal",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SealDetail",
		sealedCustodyModulePath + "/internal/batch.(*Service).loadSealedJob",
		sealedCustodyModulePath + "/internal/batch.(*Service).checkedCreateSummary",
		sealedCustodyModulePath + "/internal/batch.(*Service).recheckCreateSummary",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.VerifySummary",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SummarySignatureInput",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.SummaryUnsigned",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.verify",
		sealedCustodyModulePath + "/internal/batch.(*heldProtector).openSealedManifest",
		sealedCustodyModulePath + "/internal/batch.sealedJobMatchesCreate",
		sealedCustodyModulePath + "/internal/batch.sealedFormError",
		sealedCustodyModulePath + "/internal/batch.sealedIDConflictError",
		sealedCustodyModulePath + "/internal/batch.sealedKeyUnavailableError",
		sealedCustodyModulePath + "/internal/batch.sealedKeyUnknownError",
		sealedCustodyModulePath + "/internal/batch.sealedStorageAPIError",
		sealedCustodyModulePath + "/internal/batch.sealedTooLargeError",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.CheckResultKey",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.(*canonical).hash",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.(*canonical).anotherMethod",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.suite.publicKey",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.EncodeDetailPlaintext",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.Manifest.Encode",
		sealedCustodyModulePath + "/internal/batch/sealedfmt.ParseCreate.func1",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).EpochOfKey",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).EpochOfKey.deferwrap1",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).ResultSigningPublicKey",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).ResultSigningPublicKey.deferwrap1",
		sealedCustodyModulePath + "/internal/custody.(*Keyring).Sign",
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
		sealedCustodyModulePath + "/internal/batch.(*permittedKeys).MayUse",
		sealedCustodyModulePath + "/internal/batch.(*permittedKeys).WrapDEK",
		sealedCustodyModulePath + "/internal/batch.(*heldPermissions).until",
		sealedCustodyModulePath + "/internal/batch.(*heldPermissions).until.deferwrap1",
		sealedCustodyModulePath + "/internal/batch.HeldUntil.lasts",
		sealedCustodyModulePath + "/internal/batch.HeldUntil.lasts-fm",
		sealedCustodyModulePath + "/internal/batch.containsEpoch",
		sealedCustodyModulePath + "/internal/batch.keyringError",
	} {
		for _, tagSet := range allowedCITagSets {
			if gcp := strings.HasPrefix(tagSet, "cloud_gcp,"); sealedCreateOffSymbolOn(tagSet, name) == gcp {
				t.Errorf("on %s the create off guard recognizes %s: %v, want %v", tagSet, name, gcp, !gcp)
			}
		}
	}
	for _, tagSet := range allowedCITagSets {
		for _, name := range []string{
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
			names = append(names, symbol)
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
		{name: "CreateSealedAnswer", file: "internal/batch/storage_create_sealed.go", function: "CreateSealed"},
		{name: "CreateSealedAnswer", file: "internal/batch/storage_create_sealed.go", function: "CreateSealedAnswer"},
		{name: "confirmSealedCreate", file: "internal/batch/storage_create_sealed.go", function: "confirmSealedCreate"},
		{name: "confirmSealedCreate", file: "internal/batch/storage_create_sealed.go", function: "writeSealedCreate"},
		{name: "createSealed", file: "internal/batch/storage_create_sealed.go", function: "CreateSealedAnswer"},
		{name: "createSealed", file: "internal/batch/storage_create_sealed.go", function: "createSealed"},
		{name: "createSealedPermitted", file: "internal/batch/storage_create_sealed.go", function: "createSealed"},
		{name: "createSealedPermitted", file: "internal/batch/storage_create_sealed.go", function: "createSealedPermitted"},
		{name: "sendSealedAnswer", file: "cmd/enclave/batch.go", function: "sendSealedAnswer"},
		{name: "sendSealedAnswer", file: "cmd/enclave/batch.go", function: "writeSealedAnswer"},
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
	}, "serveSealedCreate", "CreateSealed", "CreateSealedAnswer", "OpenRequests", "openCreate", "OpenCreate",
		"createSealed", "createSealedPermitted", "writeSealedCreate", "confirmSealedCreate", "writeSealedAnswer",
		"sendSealedAnswer")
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
