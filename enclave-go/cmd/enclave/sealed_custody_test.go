package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// The requests that the off test and the dark test put on the wire: three
// hostname tiers, and three credential states.
var (
	sealedCustodyWireHosts = []struct {
		name string
		host string
	}{
		{"api", "api.trustedrouter.com"},
		{"confidential", "api.confidential.trustedrouter.com"},
		{"trusted", "api.trusted.trustedrouter.com"},
	}
	sealedCustodyWireBearers = []struct {
		name   string
		header string
	}{
		{"no_bearer", ""},
		{"valid_bearer", "Authorization: Bearer test-valid-bearer\r\n"},
		{"invalid_bearer", "Authorization: Bearer wrong-bearer\r\n"},
	}
	sealedCustodyOffWireMethods = []string{"GET", "HEAD", "POST", "OPTIONS"}
)

// sealedCustodyOffIsOffSubtests is how many subtests TestSealedCustodyOffIsOff
// has: one for each host, method and credential state, and the one about
// startSealedCustody. TestSealedCustodyOffBuild requires that many to have
// passed where the switch is "off".
var sealedCustodyOffIsOffSubtests = len(sealedCustodyWireHosts)*len(sealedCustodyOffWireMethods)*len(sealedCustodyWireBearers) + 1

// sealedCustodyWireRegistry is a registry that knows the one bearer the
// "valid_bearer" state sends.
func sealedCustodyWireRegistry() *auth.Registry {
	validBearerSum := sha256.Sum256([]byte("test-valid-bearer"))
	return auth.New([]types.DeviceConfig{{KeyHash: hex.EncodeToString(validBearerSum[:]), DeviceID: "dev-test"}})
}

// sealedCustodyWireBytes serves one request through serveOne, with a local
// registry and no control-plane client, and returns every byte written to the
// connection.
func sealedCustodyWireBytes(t *testing.T, reg *auth.Registry, host, method, path, authHeader string) []byte {
	t.Helper()
	body := ""
	headers := "Host: " + host + "\r\n" + authHeader
	if method == "POST" {
		body = "{}"
		headers += fmt.Sprintf("Content-Length: %d\r\n", len(body))
	}
	raw := fmt.Sprintf("%s %s HTTP/1.1\r\n%s\r\n%s", method, path, headers, body)
	conn := newScriptedConn(raw, nil)
	serveOne(context.Background(), conn, reg, nil, nil, nil, nil, nil)
	out := bytes.Clone(conn.writes.Bytes())
	if len(out) == 0 {
		t.Fatalf("empty response for %s %s %s", host, method, path)
	}
	return out
}

// sealedCustodyNormalizeWire replaces only the exact named header lines whose
// values vary between any two identical requests (Date, Request-Id,
// X-Request-Id), leaving the status line, all other headers, header order,
// line endings, and body bytes untouched.
func sealedCustodyNormalizeWire(raw []byte) []byte {
	sep := []byte("\r\n\r\n")
	head, body, found := bytes.Cut(raw, sep)
	if !found {
		return raw
	}
	lines := bytes.Split(head, []byte("\r\n"))
	for i := 1; i < len(lines); i++ {
		colon := bytes.IndexByte(lines[i], ':')
		if colon <= 0 {
			continue
		}
		name := strings.ToLower(string(lines[i][:colon]))
		switch name {
		case "date", "request-id", "x-request-id":
			lines[i] = append(bytes.Clone(lines[i][:colon]), []byte(": <normalized>")...)
		}
	}
	out := bytes.Join(lines, []byte("\r\n"))
	out = append(out, sep...)
	out = append(out, body...)
	return out
}

// Test 1: Off is off.
//
// The compiled switch of this tree is "dark", so as this tree is built this
// test has nothing to run on and skips. TestSealedCustodyOffBuild builds it
// with the switch at "off" and runs it, and fails unless it ran then, with
// every one of its subtests, and passed.
//
// What this test covers: with sealedCustodyMode == "off", across all three
// hostname tiers (api, confidential, trusted), four methods (GET, HEAD, POST,
// OPTIONS), and three credential states (absent, valid, invalid bearer token),
// the complete raw bytes written to the connection for /sealing-key equal the
// complete raw bytes written for /sealing-key-unknown-route after replacing
// only the named per-request varying header fields (Date, Request-Id,
// X-Request-Id); and startSealedCustody returns nil without logging or
// starting a goroutine.
//
// What this test does not cover: it exercises serveOne with a local
// auth.Registry and no control-plane client (trGateway == nil), without TLS
// listener startup or live upstream providers. Absence of package-init work
// and dead-code removal of the main.go call sites are checked by the source
// tests below and the built-binary symbol test.
func TestSealedCustodyOffIsOff(t *testing.T) {
	if sealedCustodyMode != "off" {
		t.Skipf("sealedCustodyMode = %q: the off state is tested in a build of this tree whose switch reads \"off\" (TestSealedCustodyOffBuild)", sealedCustodyMode)
	}

	// TestSealedCustodyOffBuild reads this line: the off state is served
	// under the race detector exactly when that test is run under it.
	t.Log(sealedCustodyRaceLine(sealedCustodyRaceBuild))

	prevMgr := sealedCustodyManager
	sealedCustodyManager = nil
	t.Cleanup(func() { sealedCustodyManager = prevMgr })

	reg := sealedCustodyWireRegistry()
	runRequestWireBytes := func(host, method, path, authHeader string) []byte {
		return sealedCustodyWireBytes(t, reg, host, method, path, authHeader)
	}
	normalizePerRequestWireFields := sealedCustodyNormalizeWire

	for _, h := range sealedCustodyWireHosts {
		for _, method := range sealedCustodyOffWireMethods {
			for _, b := range sealedCustodyWireBearers {
				name := fmt.Sprintf("%s/%s/%s", h.name, method, b.name)
				t.Run(name, func(t *testing.T) {
					for _, proofPath := range []string{"/sealing-key", "/sealing-key/proof?nonce=" + strings.Repeat("a", 64)} {
						gotWire := normalizePerRequestWireFields(runRequestWireBytes(h.host, method, proofPath, b.header))
						wantWire := normalizePerRequestWireFields(runRequestWireBytes(h.host, method, "/sealing-key-unknown-route", b.header))
						if !bytes.Equal(gotWire, wantWire) {
							t.Fatalf("wire response mismatch for %s:\n got %q\nwant %q", name, gotWire, wantWire)
						}
					}

				})
			}
		}
	}

	t.Run("startSealedCustody returns nil without starting goroutines or logging", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		logged := false
		before := runtime.NumGoroutine()
		mgr := startSealedCustody(ctx, func(string, ...any) { logged = true })
		after := runtime.NumGoroutine()
		if mgr != nil {
			t.Fatalf("startSealedCustody returned %v, want nil", mgr)
		}
		if logged {
			t.Fatal("startSealedCustody logged under off mode")
		}
		if after > before {
			t.Fatalf("goroutine count increased from %d to %d", before, after)
		}
	})
}

// Test 1b: Dark on the wire.
//
// What this test covers: with sealedCustodyMode == "dark" and no manager,
// which is the state of a GCP instance whose manager has no attested answer
// yet and of every instance of a build without custody, across the three
// hostname tiers and the three credential states: GET /sealing-key answers 503
// "sealing key not ready" with Retry-After: 30 and the public CORS header, in
// the same bytes whatever the credentials; OPTIONS /sealing-key is answered
// exactly as OPTIONS /attestation is on that host; and HEAD and POST are
// answered exactly as an unknown route is.
//
// What this test does not cover: the answer of a manager that holds an epoch
// (TestSealedCustodyDarkBehaviour, through the route's own function), TLS, and
// anything of the manager itself.
func TestSealedCustodyDarkOnTheWire(t *testing.T) {
	if sealedCustodyMode != "dark" {
		t.Fatalf("sealedCustodyMode = %q, want \"dark\"", sealedCustodyMode)
	}

	prevMgr := sealedCustodyManager
	sealedCustodyManager = nil
	t.Cleanup(func() { sealedCustodyManager = prevMgr })

	reg := sealedCustodyWireRegistry()
	wire := func(host, method, path, authHeader string) []byte {
		return sealedCustodyNormalizeWire(sealedCustodyWireBytes(t, reg, host, method, path, authHeader))
	}

	for _, h := range sealedCustodyWireHosts {
		// The 503 writes its two extra headers from a map, so their order on
		// the wire varies from one answer to the next: the answers of the
		// three credential states are compared as status, header set and
		// body, not byte for byte.
		var first string
		for _, b := range sealedCustodyWireBearers {
			t.Run(h.name+"/GET/"+b.name, func(t *testing.T) {
				raw := sealedCustodyWireBytes(t, reg, h.host, "GET", "/sealing-key", b.header)
				resp, body := readRawHTTPResponse(t, raw)
				if resp.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503; response %q", resp.StatusCode, raw)
				}
				if got := resp.Header.Get("Retry-After"); got != "30" {
					t.Errorf("Retry-After = %q, want 30", got)
				}
				if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
					t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
				}
				var answer struct {
					Error struct {
						Status  int    `json:"status"`
						Message string `json:"message"`
					} `json:"error"`
				}
				if err := json.Unmarshal(body, &answer); err != nil || answer.Error.Status != 503 || answer.Error.Message != "sealing key not ready" {
					t.Errorf("body = %s (%v)", body, err)
				}
				// The route is anonymous: the credentials change nothing.
				for _, perRequest := range []string{"Date", "Request-Id", "X-Request-Id"} {
					resp.Header.Del(perRequest)
				}
				headers := make([]string, 0, len(resp.Header))
				for name, values := range resp.Header {
					headers = append(headers, name+": "+strings.Join(values, ","))
				}
				sort.Strings(headers)
				answered := fmt.Sprintf("%d\n%s\n%s", resp.StatusCode, strings.Join(headers, "\n"), body)
				if first == "" {
					first = answered
				} else if answered != first {
					t.Errorf("the answer depends on the credentials:\n got %q\nwant %q", answered, first)
				}
			})
			t.Run(h.name+"/OPTIONS/"+b.name, func(t *testing.T) {
				got := wire(h.host, "OPTIONS", "/sealing-key", b.header)
				want := wire(h.host, "OPTIONS", "/attestation", b.header)
				if !bytes.Equal(got, want) {
					t.Fatalf("OPTIONS /sealing-key is not answered as OPTIONS /attestation is:\n got %q\nwant %q", got, want)
				}
			})
			for _, method := range []string{"HEAD", "POST"} {
				t.Run(h.name+"/"+method+"/"+b.name, func(t *testing.T) {
					got := wire(h.host, method, "/sealing-key", b.header)
					want := wire(h.host, method, "/sealing-key-unknown-route", b.header)
					if !bytes.Equal(got, want) {
						t.Fatalf("%s /sealing-key is not answered as an unknown route is:\n got %q\nwant %q", method, got, want)
					}
				})
			}
		}
	}

	// On the public hostname the preflight is the public routes' own, not a
	// refusal that happens to be the same for both paths.
	resp, _ := readRawHTTPResponse(t, sealedCustodyWireBytes(t, reg, "api.trustedrouter.com", "OPTIONS", "/sealing-key", ""))
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" ||
		resp.Header.Get("Access-Control-Allow-Methods") != "GET, OPTIONS" {
		t.Errorf("OPTIONS /sealing-key on the public hostname: status %d, headers %v", resp.StatusCode, resp.Header)
	}
}

// Test 2: Source tests pinning sealedCustodyMode, startSealedCustody call site,
// absence of custody/sealing env vars, and single construction site of manager
// and gcsdrop.
func TestSealedCustodySwitchAndWiringSourcePins(t *testing.T) {
	t.Run("sealedCustodyMode is one untyped string constant literal dark", func(t *testing.T) {
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, "sealed_custody_config.go", nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if len(parsed.Decls) != 1 {
			t.Fatalf("sealed_custody_config.go has %d declarations, want 1", len(parsed.Decls))
		}
		decl, ok := parsed.Decls[0].(*ast.GenDecl)
		if !ok || decl.Tok != token.CONST || len(decl.Specs) != 1 {
			t.Fatal("sealed_custody_config.go must contain exactly one const declaration")
		}
		spec, ok := decl.Specs[0].(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "sealedCustodyMode" || spec.Type != nil || len(spec.Values) != 1 {
			t.Fatal("sealed_custody_config.go must declare untyped const sealedCustodyMode with one value")
		}
		lit, ok := spec.Values[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING || lit.Value != `"dark"` {
			t.Fatalf("sealedCustodyMode value = %v, want literal \"dark\"", spec.Values[0])
		}
	})

	t.Run("sealedCustodyMode referenced only at pinned sites", func(t *testing.T) {
		want := []auctionGrantReference{
			{name: "sealedCustodyMode", file: "cmd/enclave/catalog.go", function: "isPublicCORSRoute"},
			{name: "sealedCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflight"},
			{name: "sealedCustodyMode", file: "cmd/enclave/confidential_host.go", function: "validatePrivacyHostRequest"},
			{name: "sealedCustodyMode", file: "cmd/enclave/main.go", function: "main"},
			{name: "sealedCustodyMode", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "sealedCustodyMode", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "sealedCustodyMode", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "sealedCustodyMode", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "sealedCustodyMode", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "sealedCustodyMode", file: "cmd/enclave/sealed_custody_config.go", function: "package level"},
			{name: "sealedCustodyMode", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustody"},
		}
		requireAuctionGrantReferences(t, want, "sealedCustodyMode")

		// Pin that each helper call site passes sealedCustodyMode by identifier.
		checkCallArg := func(fileName, funcName, calleeName string, argIndex int) {
			t.Helper()
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, fileName, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			matches := 0
			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name.Name != funcName {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					ident, ok := call.Fun.(*ast.Ident)
					if !ok || ident.Name != calleeName {
						return true
					}
					matches++
					if len(call.Args) <= argIndex {
						t.Errorf("%s.%s calls %s with too few arguments", fileName, funcName, calleeName)
						return true
					}
					arg, ok := call.Args[argIndex].(*ast.Ident)
					if !ok || arg.Name != "sealedCustodyMode" {
						t.Errorf("%s.%s passes %T instead of sealedCustodyMode to %s", fileName, funcName, call.Args[argIndex], calleeName)
					}
					return true
				})
			}
			if matches != 1 {
				t.Fatalf("%s.%s calls %s %d times, want 1", fileName, funcName, calleeName, matches)
			}
		}
		checkCallArg("main.go", "serveOneRequest", "maybeServeSealingKey", 0)
		checkCallArg("main.go", "serveOneRequest", "maybeServeSealingProof", 0)
		checkCallArg("confidential_host.go", "validatePrivacyHostRequest", "validatePrivacyHostRequestWithCustodyMode", 5)
		checkCallArg("catalog.go", "isPublicCORSRoute", "isPublicCORSRouteWithCustodyMode", 1)
		checkCallArg("catalog.go", "maybeServePublicPreflight", "maybeServePublicPreflightWithCustodyMode", 3)
		checkCallArg("sealed_custody_gcp.go", "startSealedCustody", "startSealedCustodyWithMode", 1)

		// Pin that startSealedCustody passes nil for hooks and that
		// sealedCustodyStartHooks is never constructed in non-test code.
		requireAuctionGrantReferences(t, []auctionGrantReference{
			{name: "sealedCustodyStartHooks", file: "cmd/enclave/sealed_custody_gcp.go", function: "package level"},
			{name: "sealedCustodyStartHooks", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
		}, "sealedCustodyStartHooks")

		// Pin that the mode-parameterized helpers have no other non-test callers
		// anywhere in the module.
		requireAuctionGrantReferences(t, []auctionGrantReference{
			{name: "isPublicCORSRouteWithCustodyMode", file: "cmd/enclave/catalog.go", function: "isPublicCORSRoute"},
			{name: "isPublicCORSRouteWithCustodyMode", file: "cmd/enclave/catalog.go", function: "isPublicCORSRouteWithCustodyMode"},
			{name: "isPublicCORSRouteWithCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflightWithCustodyMode"},
			{name: "maybeServePublicPreflightWithCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflight"},
			{name: "maybeServePublicPreflightWithCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflightWithCustodyMode"},
			{name: "maybeServeSealingKey", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "maybeServeSealingProof", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "maybeServeSealingProof", file: "cmd/enclave/sealed_custody_proof.go", function: "maybeServeSealingProof"},
			{name: "maybeServeSealingKey", file: "cmd/enclave/sealed_custody.go", function: "maybeServeSealingKey"},
			{name: "startSealedCustodyWithMode", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustody"},
			{name: "startSealedCustodyWithMode", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
			{name: "validatePrivacyHostRequestWithCustodyMode", file: "cmd/enclave/confidential_host.go", function: "validatePrivacyHostRequest"},
			{name: "validatePrivacyHostRequestWithCustodyMode", file: "cmd/enclave/confidential_host.go", function: "validatePrivacyHostRequestWithCustodyMode"},
		},
			"isPublicCORSRouteWithCustodyMode",
			"maybeServePublicPreflightWithCustodyMode",
			"maybeServeSealingKey",
			"maybeServeSealingProof",
			"startSealedCustodyWithMode",
			"validatePrivacyHostRequestWithCustodyMode",
		)
	})

	t.Run("both main.go call sites are guarded by if sealedCustodyMode == dark", func(t *testing.T) {
		isDarkModeCond := func(expr ast.Expr) bool {
			bin, ok := expr.(*ast.BinaryExpr)
			if !ok || bin.Op != token.EQL {
				return false
			}
			id, ok := bin.X.(*ast.Ident)
			if !ok || id.Name != "sealedCustodyMode" {
				return false
			}
			lit, ok := bin.Y.(*ast.BasicLit)
			return ok && lit.Kind == token.STRING && lit.Value == `"dark"`
		}

		fset := token.NewFileSet()
		mainFile, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}

		checkGuardedCall := func(funcName, calleeName string, statements int) {
			t.Helper()
			var stack []ast.Node
			guarded := 0
			unguarded := 0
			for _, decl := range mainFile.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || fn.Name.Name != funcName {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if n == nil {
						stack = stack[:len(stack)-1]
						return true
					}
					stack = append(stack, n)
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					id, ok := call.Fun.(*ast.Ident)
					if !ok || id.Name != calleeName {
						return true
					}
					inExactGuard := false
					for i := len(stack) - 2; i >= 0; i-- {
						ifStmt, ok := stack[i].(*ast.IfStmt)
						if !ok {
							continue
						}
						if ifStmt.Init == nil && ifStmt.Else == nil && isDarkModeCond(ifStmt.Cond) &&
							len(ifStmt.Body.List) == statements && i+1 < len(stack) && stack[i+1] == ifStmt.Body {
							inExactGuard = true
							break
						}
					}
					if inExactGuard {
						guarded++
					} else {
						unguarded++
					}
					return true
				})
			}
			if guarded != 1 || unguarded != 0 {
				t.Fatalf("main.go.%s calls to %s: guarded=%d unguarded=%d, want 1/0 inside if sealedCustodyMode == \"dark\"",
					funcName, calleeName, guarded, unguarded)
			}
		}
		// Startup also configures the storage tasks before workers start.
		checkGuardedCall("main", "startSealedCustody", 2)
		checkGuardedCall("main", "configureSealedStorage", 2)
		checkGuardedCall("serveOneRequest", "maybeServeSealingKey", 1)
		checkGuardedCall("serveOneRequest", "maybeServeSealingProof", 1)
	})

	t.Run("startSealedCustody called once in main after batch block and before listener", func(t *testing.T) {
		var calls []string
		forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
			for _, decl := range parsed.Decls {
				fnName := "package level"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					fnName = fn.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "startSealedCustody" {
						calls = append(calls, relative+" ("+fnName+")")
					}
					return true
				})
			}
		})
		want := []string{"cmd/enclave/main.go (main)"}
		if !slices.Equal(calls, want) {
			t.Fatalf("calls to startSealedCustody = %v, want %v", calls, want)
		}

		// Verify ordering in main(): after productionBatchConfig and before
		// newRawListener (listener creation) and serveWithShadowV2Startup.
		fset := token.NewFileSet()
		mainFile, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		var batchPos, custodyPos, listenerPos, servePos token.Pos
		for _, decl := range mainFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "main" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok {
					switch id.Name {
					case "productionBatchConfig":
						batchPos = call.Pos()
					case "startSealedCustody":
						custodyPos = call.Pos()
					case "newRawListener":
						listenerPos = call.Pos()
					case "serveWithShadowV2Startup":
						servePos = call.Pos()
					}
				}
				return true
			})
		}
		if !batchPos.IsValid() || !custodyPos.IsValid() || !listenerPos.IsValid() || !servePos.IsValid() {
			t.Fatalf("missing positions in main: batch=%v custody=%v listener=%v serve=%v",
				batchPos, custodyPos, listenerPos, servePos)
		}
		if !(batchPos < custodyPos && custodyPos < listenerPos && listenerPos < servePos) {
			t.Fatalf("call order in main wrong: batch=%d custody=%d listener=%d serve=%d",
				fset.Position(batchPos).Line, fset.Position(custodyPos).Line,
				fset.Position(listenerPos).Line, fset.Position(servePos).Line)
		}
	})

	t.Run("plain manager pointer assigned once in main before listener and atomic snapshots on route", func(t *testing.T) {
		// Pin every non-test reference to sealedCustodyManager across the module.
		requireAuctionGrantReferences(t, []auctionGrantReference{
			{name: "sealedCustodyManager", file: "cmd/enclave/main.go", function: "main"},
			{name: "sealedCustodyManager", file: "cmd/enclave/main.go", function: "main"},
			{name: "sealedCustodyManager", file: "cmd/enclave/sealed_custody.go", function: "package level"},
			{name: "sealedCustodyManager", file: "cmd/enclave/sealed_custody.go", function: "serveSealingKey"},
			{name: "sealedCustodyManager", file: "cmd/enclave/sealed_custody_proof.go", function: "maybeServeSealingProof"},
		}, "sealedCustodyManager")

		// Verify sealedCustodyManager is assigned only once in main() before
		// newRawListener() and never written or addressed anywhere else.
		var writes []string
		forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
			for _, decl := range parsed.Decls {
				fnName := "package level"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					fnName = fn.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch v := n.(type) {
					case *ast.AssignStmt:
						for _, lhs := range v.Lhs {
							if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Name == "sealedCustodyManager" {
								writes = append(writes, relative+" ("+fnName+")")
							}
						}
					case *ast.UnaryExpr:
						if v.Op == token.AND {
							if id, ok := ast.Unparen(v.X).(*ast.Ident); ok && id.Name == "sealedCustodyManager" {
								writes = append(writes, "addr:"+relative+" ("+fnName+")")
							}
						}
					}
					return true
				})
			}
		})
		if !slices.Equal(writes, []string{"cmd/enclave/main.go (main)"}) {
			t.Fatalf("writes to sealedCustodyManager = %v, want [cmd/enclave/main.go (main)]", writes)
		}

		// Verify the assignment in main() is before newRawListener().
		fset := token.NewFileSet()
		mainFile, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		var assignPos, listenerPos token.Pos
		for _, decl := range mainFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || fn.Name.Name != "main" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.AssignStmt:
					for _, lhs := range v.Lhs {
						if id, ok := ast.Unparen(lhs).(*ast.Ident); ok && id.Name == "sealedCustodyManager" {
							assignPos = v.Pos()
						}
					}
				case *ast.CallExpr:
					if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "newRawListener" {
						listenerPos = v.Pos()
					}
				}
				return true
			})
		}
		if !assignPos.IsValid() || !listenerPos.IsValid() || !(assignPos < listenerPos) {
			t.Fatalf("sealedCustodyManager assign line=%d must precede newRawListener line=%d",
				fset.Position(assignPos).Line, fset.Position(listenerPos).Line)
		}

		// Verify sealed_custody.go declares sealedCustodyManager as plain
		// *manager.Manager, does not import sync/atomic, makes no atomic calls,
		// and makes exactly one method call on the manager (SealingKey).
		routeFset := token.NewFileSet()
		routeFile, err := parser.ParseFile(routeFset, "sealed_custody.go", nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range routeFile.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "sync/atomic" {
				t.Fatal("sealed_custody.go must not import sync/atomic")
			}
		}
		foundPlainDecl := false
		for _, decl := range routeFile.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "sealedCustodyManager" {
					continue
				}
				star, ok := vs.Type.(*ast.StarExpr)
				if !ok {
					t.Fatalf("sealedCustodyManager type = %T, want *manager.Manager", vs.Type)
				}
				sel, ok := star.X.(*ast.SelectorExpr)
				if !ok {
					t.Fatalf("sealedCustodyManager elem = %T, want manager.Manager", star.X)
				}
				pkg, ok := sel.X.(*ast.Ident)
				if !ok || pkg.Name != "manager" || sel.Sel.Name != "Manager" {
					t.Fatalf("sealedCustodyManager type = *%v.%s, want *manager.Manager", sel.X, sel.Sel.Name)
				}
				foundPlainDecl = true
			}
		}
		if !foundPlainDecl {
			t.Fatal("plain var sealedCustodyManager *manager.Manager declaration not found in sealed_custody.go")
		}

		var managerCalls []string
		for _, decl := range routeFile.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			mgrAliases := map[string]bool{"sealedCustodyManager": true}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.AssignStmt:
					for i, rhs := range v.Rhs {
						if id, ok := ast.Unparen(rhs).(*ast.Ident); ok && mgrAliases[id.Name] && i < len(v.Lhs) {
							if lhsID, ok := v.Lhs[i].(*ast.Ident); ok {
								mgrAliases[lhsID.Name] = true
							}
						}
					}
				case *ast.CallExpr:
					if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
						if xID, ok := ast.Unparen(sel.X).(*ast.Ident); ok {
							if xID.Name == "atomic" {
								t.Errorf("sealed_custody.go.%s calls atomic.%s", fn.Name.Name, sel.Sel.Name)
							}
							if mgrAliases[xID.Name] {
								managerCalls = append(managerCalls, fn.Name.Name+":"+sel.Sel.Name)
							}
						}
					}
				}
				return true
			})
		}
		if !slices.Equal(managerCalls, []string{"serveSealingKey:SealingKey", "serveSealingKey:Status", "serveSealingKey:SealingKey"}) {
			t.Fatalf("manager method calls in sealed_custody.go = %v, want [serveSealingKey:SealingKey serveSealingKey:Status serveSealingKey:SealingKey]", managerCalls)
		}
	})

	t.Run("no cmd/enclave file reads CUSTODY or SEALING environment variables", func(t *testing.T) {
		entries, err := os.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			ast.Inspect(parsed, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				isEnvLookup := false
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					isEnvLookup = fn.Name == "getenv"
				case *ast.SelectorExpr:
					if pkg, ok := fn.X.(*ast.Ident); ok && pkg.Name == "os" && (fn.Sel.Name == "Getenv" || fn.Sel.Name == "LookupEnv") {
						isEnvLookup = true
					}
				}
				if !isEnvLookup {
					return true
				}
				if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					envName, _ := strconv.Unquote(lit.Value)
					upper := strings.ToUpper(envName)
					if strings.Contains(upper, "CUSTODY") || strings.Contains(upper, "SEALING") {
						t.Errorf("%s reads forbidden environment variable %q", name, envName)
					}
				}
				return true
			})
		}
	})

	t.Run("manager and gcsdrop constructed only inside startSealedCustody", func(t *testing.T) {
		var managerSites, gcsdropSites []string
		forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
			if strings.HasPrefix(relative, "internal/custody/manager/") || strings.HasPrefix(relative, "internal/custody/gcsdrop/") {
				return
			}
			managerAliases := map[string]bool{}
			gcsdropAliases := map[string]bool{}
			for _, imp := range parsed.Imports {
				p, _ := strconv.Unquote(imp.Path.Value)
				alias := ""
				if imp.Name != nil {
					alias = imp.Name.Name
				} else {
					parts := strings.Split(p, "/")
					alias = parts[len(parts)-1]
				}
				if p == "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager" {
					managerAliases[alias] = true
				}
				if p == "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop" {
					gcsdropAliases[alias] = true
				}
			}
			for _, decl := range parsed.Decls {
				fnName := "package level"
				if fn, ok := decl.(*ast.FuncDecl); ok {
					fnName = fn.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch v := n.(type) {
					case *ast.CallExpr:
						if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
							if pkg, ok := sel.X.(*ast.Ident); ok && sel.Sel.Name == "New" {
								if managerAliases[pkg.Name] {
									managerSites = append(managerSites, relative+" ("+fnName+")")
								}
								if gcsdropAliases[pkg.Name] {
									gcsdropSites = append(gcsdropSites, relative+" ("+fnName+")")
								}
							}
						}
						if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "new" && len(v.Args) == 1 {
							if sel, ok := v.Args[0].(*ast.SelectorExpr); ok {
								if pkg, ok := sel.X.(*ast.Ident); ok {
									if managerAliases[pkg.Name] && sel.Sel.Name == "Manager" {
										managerSites = append(managerSites, relative+" ("+fnName+")")
									}
									if gcsdropAliases[pkg.Name] && sel.Sel.Name == "Store" {
										gcsdropSites = append(gcsdropSites, relative+" ("+fnName+")")
									}
								}
							}
						}
					case *ast.CompositeLit:
						if sel, ok := v.Type.(*ast.SelectorExpr); ok {
							if pkg, ok := sel.X.(*ast.Ident); ok {
								if managerAliases[pkg.Name] && sel.Sel.Name == "Manager" {
									managerSites = append(managerSites, relative+" ("+fnName+")")
								}
								if gcsdropAliases[pkg.Name] && sel.Sel.Name == "Store" {
									gcsdropSites = append(gcsdropSites, relative+" ("+fnName+")")
								}
							}
						}
					}
					return true
				})
			}
		})
		sort.Strings(managerSites)
		sort.Strings(gcsdropSites)
		want := []string{"cmd/enclave/sealed_custody_gcp.go (startSealedCustodyWithMode)"}
		if !slices.Equal(managerSites, want) {
			t.Fatalf("manager construction sites = %v, want %v", managerSites, want)
		}
		if !slices.Equal(gcsdropSites, want) {
			t.Fatalf("gcsdrop construction sites = %v, want %v", gcsdropSites, want)
		}
	})

	t.Run("custody packages have no init functions and only static package-level vars", func(t *testing.T) {
		custodyPackages := []string{
			"internal/custody",
			"internal/custody/cstoken",
			"internal/custody/manager",
			"internal/custody/gcsdrop",
			"internal/custody/trustfetch",
		}
		const moduleRoot = "../.."
		for _, relPkg := range custodyPackages {
			dir := filepath.Join(moduleRoot, filepath.FromSlash(relPkg))
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("read %s: %v", relPkg, err)
			}
			fset := token.NewFileSet()
			var files []*ast.File
			for _, entry := range entries {
				name := entry.Name()
				if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
					continue
				}
				fullPath := filepath.Join(dir, name)
				parsed, err := parser.ParseFile(fset, fullPath, nil, parser.SkipObjectResolution)
				if err != nil {
					t.Fatalf("parse %s: %v", fullPath, err)
				}
				files = append(files, parsed)
			}
			if len(files) == 0 {
				t.Fatalf("custody package %s had 0 non-test Go files", relPkg)
			}
			for _, v := range checkCustodyPackageFiles(fset, files) {
				t.Errorf("%s at %s", v.desc, v.pos)
			}
		}
	})

	t.Run("custody packages are imported only by the five custody packages and cmd/enclave/sealed_custody*.go", func(t *testing.T) {
		moduleRoot := resolveEnclaveModuleRoot(t)
		filesScanned, violations, err := checkModuleCustodyImports(moduleRoot)
		if err != nil {
			t.Fatalf("checkModuleCustodyImports: %v", err)
		}
		if filesScanned < 100 {
			t.Fatalf("scanned only %d non-test Go files under %s, expected main module", filesScanned, moduleRoot)
		}
		for _, v := range violations {
			t.Errorf("%s (%s): %s %q", v.relPath, v.pos, v.reason, v.pkgPath)
		}
	})

	t.Run("cmd/enclave/sealed_custody*.go package-level var and custody identifier pin", func(t *testing.T) {
		entries, err := os.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		var wiringFiles []*ast.File
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			if !strings.HasPrefix(name, "sealed_custody") {
				continue
			}
			parsed, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			wiringFiles = append(wiringFiles, parsed)
		}
		if len(wiringFiles) == 0 {
			t.Fatal("found 0 non-test sealed_custody*.go files in cmd/enclave")
		}
		for _, v := range checkSealedCustodyWiringFiles(fset, wiringFiles) {
			t.Errorf("%s at %s", v.desc, v.pos)
		}
	})
}

var custodyPackageDirs = map[string]bool{
	"internal/custody":            true,
	"internal/custody/cstoken":    true,
	"internal/custody/manager":    true,
	"internal/custody/gcsdrop":    true,
	"internal/custody/trustfetch": true,
}

type custodyImportViolation struct {
	relPath string
	pos     token.Position
	pkgPath string
	reason  string
}

// checkModuleCustodyImports walks every non-test Go file of the main module
// rooted at moduleRoot, independent of build tags, descending into every
// subdirectory (including testdata and dot- or underscore-prefixed
// directories) and skipping only subdirectories that have their own go.mod
// (nested modules). A file may import one of the five custody packages only if
// it lies directly in one of those five package directories or is
// cmd/enclave/sealed_custody*.go. Dot and blank imports of a custody package
// are refused everywhere outside the five.
func checkModuleCustodyImports(moduleRoot string) (int, []custodyImportViolation, error) {
	if _, err := os.Stat(filepath.Join(moduleRoot, "go.mod")); err != nil {
		return 0, nil, fmt.Errorf("expected go.mod at module root %s: %w", moduleRoot, err)
	}
	fset := token.NewFileSet()
	filesScanned := 0
	var violations []custodyImportViolation

	err := filepath.WalkDir(moduleRoot, func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if filePath != moduleRoot {
				info, statErr := os.Stat(filepath.Join(filePath, "go.mod"))
				if statErr == nil && !info.IsDir() {
					return filepath.SkipDir
				}
				if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
					return statErr
				}
			}
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(moduleRoot, filePath)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)

		parsed, err := parser.ParseFile(fset, filePath, nil, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", relSlash, err)
		}
		filesScanned++

		dir := path.Dir(relSlash)
		base := path.Base(relSlash)
		if custodyPackageDirs[dir] {
			return nil
		}
		isWiringFile := dir == "cmd/enclave" && strings.HasPrefix(base, "sealed_custody")

		for _, imp := range parsed.Imports {
			pkgPath, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return fmt.Errorf("unquote import in %s: %w", relSlash, err)
			}
			if !custodyImportPaths[pkgPath] {
				continue
			}
			pos := fset.Position(imp.Pos())
			if imp.Name != nil && imp.Name.Name == "." {
				violations = append(violations, custodyImportViolation{
					relPath: relSlash,
					pos:     pos,
					pkgPath: pkgPath,
					reason:  "forbidden dot import of custody package",
				})
			} else if imp.Name != nil && imp.Name.Name == "_" {
				violations = append(violations, custodyImportViolation{
					relPath: relSlash,
					pos:     pos,
					pkgPath: pkgPath,
					reason:  "forbidden blank import of custody package",
				})
			}
			if !isWiringFile {
				violations = append(violations, custodyImportViolation{
					relPath: relSlash,
					pos:     pos,
					pkgPath: pkgPath,
					reason:  "disallowed importer of custody package (only the five custody packages and cmd/enclave/sealed_custody*.go may import custody packages)",
				})
			}
		}
		return nil
	})
	if err != nil {
		return filesScanned, nil, err
	}
	sort.Slice(violations, func(i, j int) bool {
		if violations[i].relPath != violations[j].relPath {
			return violations[i].relPath < violations[j].relPath
		}
		if violations[i].pos.Line != violations[j].pos.Line {
			return violations[i].pos.Line < violations[j].pos.Line
		}
		if violations[i].pkgPath != violations[j].pkgPath {
			return violations[i].pkgPath < violations[j].pkgPath
		}
		return violations[i].reason < violations[j].reason
	})
	return filesScanned, violations, nil
}

var custodyImportPaths = map[string]bool{
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody":            true,
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken":    true,
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager":    true,
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop":    true,
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/trustfetch": true,
}

var defaultCustodyPkgNames = map[string]bool{
	"custody":    true,
	"cstoken":    true,
	"manager":    true,
	"gcsdrop":    true,
	"trustfetch": true,
}

// checkSealedCustodyWiringFiles verifies two rules across the non-test
// cmd/enclave/sealed_custody*.go files:
//  1. Only sealedCustodyManager, sealedCustodyStartError and the atomic
//     sealingProofActive counter may be package variables, without initializers.
//     There is no func init.
//  2. No identifier of custody, cstoken, manager, gcsdrop, or trustfetch (or
//     any alias importing them) is used outside a function body, except in type
//     positions of declarations (a variable's or field's type, a type
//     declaration, or a function's signature).
func checkSealedCustodyWiringFiles(fset *token.FileSet, files []*ast.File) []custodyInitViolation {
	var violations []custodyInitViolation
	for _, parsed := range files {
		explicitCustody := map[string]bool{}
		explicitOther := map[string]bool{}
		for _, imp := range parsed.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if custodyImportPaths[p] {
				if imp.Name != nil {
					switch imp.Name.Name {
					case ".":
						violations = append(violations, custodyInitViolation{
							pos:  fset.Position(imp.Pos()),
							desc: "forbidden dot import of custody package " + p,
						})
					case "_":
						violations = append(violations, custodyInitViolation{
							pos:  fset.Position(imp.Pos()),
							desc: "forbidden blank import of custody package " + p,
						})
					default:
						explicitCustody[imp.Name.Name] = true
					}
				} else {
					parts := strings.Split(p, "/")
					explicitCustody[parts[len(parts)-1]] = true
				}
				continue
			}
			localName := ""
			if imp.Name != nil {
				localName = imp.Name.Name
			} else {
				parts := strings.Split(p, "/")
				localName = parts[len(parts)-1]
			}
			if localName != "" && localName != "." && localName != "_" {
				explicitOther[localName] = true
			}
		}

		custodyIdents := map[string]bool{}
		for name := range defaultCustodyPkgNames {
			if !explicitOther[name] {
				custodyIdents[name] = true
			}
		}
		for name := range explicitCustody {
			custodyIdents[name] = true
		}

		for _, decl := range parsed.Decls {
			switch d := decl.(type) {
			case *ast.BadDecl:
				violations = append(violations, custodyInitViolation{
					pos:  fset.Position(d.Pos()),
					desc: "unparseable declaration",
				})
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name == "init" {
					violations = append(violations, custodyInitViolation{
						pos:  fset.Position(d.Pos()),
						desc: "forbidden func init in sealed_custody wiring file",
					})
				}
				checkWiringFieldList(fset, d.Recv, custodyIdents, &violations)
				checkWiringTypeExpr(fset, d.Type, custodyIdents, &violations)
			case *ast.GenDecl:
				switch d.Tok {
				case token.IMPORT:
					// Checked above.
				case token.VAR:
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, id := range vs.Names {
							if id.Name == "sealedCustodyStartError" {
								typ, ok := vs.Type.(*ast.Ident)
								if !ok || typ.Name != "string" {
									violations = append(violations, custodyInitViolation{pos: fset.Position(id.Pos()), desc: "sealedCustodyStartError must be a plain string"})
								}
							} else if id.Name == "sealingProofActive" {
								typ, ok := vs.Type.(*ast.SelectorExpr)
								valid := false
								if ok {
									pkg, isIdent := typ.X.(*ast.Ident)
									if isIdent && pkg.Name == "atomic" && typ.Sel.Name == "Int32" {
										for _, imp := range parsed.Imports {
											if imp.Name == nil && imp.Path.Value == `"sync/atomic"` {
												valid = true
											}
										}
									}
								}
								if !valid {
									violations = append(violations, custodyInitViolation{pos: fset.Position(id.Pos()), desc: "sealingProofActive must be atomic.Int32"})
								}
							} else if id.Name != "sealedCustodyManager" {
								violations = append(violations, custodyInitViolation{
									pos:  fset.Position(id.Pos()),
									desc: fmt.Sprintf("disallowed package-level var %q (only sealedCustodyManager, sealedCustodyStartError and sealingProofActive are allowed)", id.Name),
								})
							}
						}
						if vs.Type != nil {
							checkWiringTypeExpr(fset, vs.Type, custodyIdents, &violations)
						}
						for _, val := range vs.Values {
							violations = append(violations, custodyInitViolation{
								pos:  fset.Position(val.Pos()),
								desc: "package-level var in sealed_custody wiring file must not have an initializer",
							})
							checkWiringNonTypeExpr(fset, val, custodyIdents, &violations)
						}
					}
				case token.CONST:
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						if vs.Type != nil {
							checkWiringTypeExpr(fset, vs.Type, custodyIdents, &violations)
						}
						for _, val := range vs.Values {
							checkWiringNonTypeExpr(fset, val, custodyIdents, &violations)
						}
					}
				case token.TYPE:
					for _, spec := range d.Specs {
						ts, ok := spec.(*ast.TypeSpec)
						if !ok {
							continue
						}
						checkWiringFieldList(fset, ts.TypeParams, custodyIdents, &violations)
						checkWiringTypeExpr(fset, ts.Type, custodyIdents, &violations)
					}
				}
			}
		}
	}
	return violations
}

func checkWiringFieldList(fset *token.FileSet, list *ast.FieldList, custodyIdents map[string]bool, violations *[]custodyInitViolation) {
	if list == nil {
		return
	}
	for _, field := range list.List {
		checkWiringTypeExpr(fset, field.Type, custodyIdents, violations)
	}
}

func checkWiringTypeExpr(fset *token.FileSet, expr ast.Expr, custodyIdents map[string]bool, violations *[]custodyInitViolation) {
	if expr == nil {
		return
	}
	switch v := expr.(type) {
	case *ast.Ident:
		return
	case *ast.SelectorExpr:
		if _, ok := ast.Unparen(v.X).(*ast.Ident); ok {
			return
		}
		checkWiringNonTypeExpr(fset, v, custodyIdents, violations)
	case *ast.StarExpr:
		checkWiringTypeExpr(fset, v.X, custodyIdents, violations)
	case *ast.ParenExpr:
		checkWiringTypeExpr(fset, v.X, custodyIdents, violations)
	case *ast.Ellipsis:
		checkWiringTypeExpr(fset, v.Elt, custodyIdents, violations)
	case *ast.ArrayType:
		if v.Len != nil {
			if _, isEllipsis := v.Len.(*ast.Ellipsis); !isEllipsis {
				checkWiringNonTypeExpr(fset, v.Len, custodyIdents, violations)
			}
		}
		checkWiringTypeExpr(fset, v.Elt, custodyIdents, violations)
	case *ast.MapType:
		checkWiringTypeExpr(fset, v.Key, custodyIdents, violations)
		checkWiringTypeExpr(fset, v.Value, custodyIdents, violations)
	case *ast.ChanType:
		checkWiringTypeExpr(fset, v.Value, custodyIdents, violations)
	case *ast.FuncType:
		checkWiringFieldList(fset, v.TypeParams, custodyIdents, violations)
		checkWiringFieldList(fset, v.Params, custodyIdents, violations)
		checkWiringFieldList(fset, v.Results, custodyIdents, violations)
	case *ast.StructType:
		checkWiringFieldList(fset, v.Fields, custodyIdents, violations)
	case *ast.InterfaceType:
		checkWiringFieldList(fset, v.Methods, custodyIdents, violations)
	case *ast.IndexExpr:
		checkWiringTypeExpr(fset, v.X, custodyIdents, violations)
		checkWiringTypeExpr(fset, v.Index, custodyIdents, violations)
	case *ast.IndexListExpr:
		checkWiringTypeExpr(fset, v.X, custodyIdents, violations)
		for _, idx := range v.Indices {
			checkWiringTypeExpr(fset, idx, custodyIdents, violations)
		}
	case *ast.UnaryExpr:
		if v.Op == token.TILDE {
			checkWiringTypeExpr(fset, v.X, custodyIdents, violations)
			return
		}
		checkWiringNonTypeExpr(fset, v, custodyIdents, violations)
	case *ast.BinaryExpr:
		if v.Op == token.OR {
			checkWiringTypeExpr(fset, v.X, custodyIdents, violations)
			checkWiringTypeExpr(fset, v.Y, custodyIdents, violations)
			return
		}
		checkWiringNonTypeExpr(fset, v, custodyIdents, violations)
	default:
		checkWiringNonTypeExpr(fset, expr, custodyIdents, violations)
	}
}

func checkWiringNonTypeExpr(fset *token.FileSet, expr ast.Expr, custodyIdents map[string]bool, violations *[]custodyInitViolation) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := ast.Unparen(sel.X).(*ast.Ident); ok && custodyIdents[id.Name] {
			*violations = append(*violations, custodyInitViolation{
				pos:  fset.Position(sel.Pos()),
				desc: fmt.Sprintf("custody package identifier %q used outside a function body", id.Name),
			})
			return false
		}
		return true
	})
}

type custodyStaticScope struct {
	consts          map[string]bool
	nonConsts       map[string]bool
	hasStdErrorsPkg bool
}

type custodyInitViolation struct {
	pos  token.Position
	desc string
}

func checkCustodyPackageFiles(fset *token.FileSet, files []*ast.File) []custodyInitViolation {
	consts := map[string]bool{}
	nonConsts := map[string]bool{}
	for _, parsed := range files {
		for _, decl := range parsed.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name != "_" {
					nonConsts[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if id.Name == "_" {
								continue
							}
							if d.Tok == token.CONST {
								consts[id.Name] = true
							} else if d.Tok == token.VAR {
								nonConsts[id.Name] = true
							}
						}
					case *ast.TypeSpec:
						if s.Name.Name != "_" {
							nonConsts[s.Name.Name] = true
						}
					}
				}
			}
		}
	}
	for name := range nonConsts {
		delete(consts, name)
	}

	var violations []custodyInitViolation
	for _, parsed := range files {
		hasStdErrorsPkg := false
		otherErrorsBinding := false
		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			localName := ""
			if imp.Name != nil {
				localName = imp.Name.Name
			} else {
				parts := strings.Split(path, "/")
				localName = parts[len(parts)-1]
			}
			if localName == "errors" {
				if path == "errors" {
					hasStdErrorsPkg = true
				} else {
					otherErrorsBinding = true
				}
			}
		}
		if otherErrorsBinding || nonConsts["errors"] || consts["errors"] {
			hasStdErrorsPkg = false
		}
		scope := custodyStaticScope{
			consts:          consts,
			nonConsts:       nonConsts,
			hasStdErrorsPkg: hasStdErrorsPkg,
		}
		for _, decl := range parsed.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name == "init" {
					violations = append(violations, custodyInitViolation{
						pos:  fset.Position(d.Pos()),
						desc: "forbidden func init",
					})
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, val := range vs.Values {
						if !isAllowedCustodyStaticValue(val, scope) {
							desc := "disallowed package-level var initializer"
							if isBlankNilPtrInterfaceCheckShape(vs, i, val) {
								desc = "disallowed package-level var initializer: move compile-time interface checks to a _test.go file"
							}
							violations = append(violations, custodyInitViolation{
								pos:  fset.Position(val.Pos()),
								desc: desc,
							})
						}
					}
				}
			}
		}
	}
	return violations
}

// isBlankNilPtrInterfaceCheckShape reports whether a refused package-level var
// initializer has the syntactic form `var _ I = (*T)(nil)`. It is used only to
// produce a clearer message saying where interface checks belong; it never
// allows any initializer.
func isBlankNilPtrInterfaceCheckShape(vs *ast.ValueSpec, idx int, expr ast.Expr) bool {
	if len(vs.Names) != 1 || idx != 0 || vs.Names[0].Name != "_" || vs.Type == nil {
		return false
	}
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return false
	}
	nilID, ok := call.Args[0].(*ast.Ident)
	if !ok || nilID.Name != "nil" {
		return false
	}
	paren, ok := call.Fun.(*ast.ParenExpr)
	if !ok {
		return false
	}
	_, ok = paren.X.(*ast.StarExpr)
	return ok
}

func isAllowedCustodyStaticValue(expr ast.Expr, scope custodyStaticScope) bool {
	switch v := expr.(type) {
	case *ast.ParenExpr:
		return isAllowedCustodyStaticValue(v.X, scope)
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		if v.Name == "nil" && !scope.nonConsts["nil"] {
			return true
		}
		return isAllowedCustodyConstantIdent(v.Name, scope)
	case *ast.UnaryExpr, *ast.BinaryExpr:
		return isAllowedCustodyConstantExpr(v, scope)
	case *ast.CallExpr:
		// Only standard errors.New(<string literal>) with one argument.
		if !scope.hasStdErrorsPkg || len(v.Args) != 1 || v.Ellipsis.IsValid() {
			return false
		}
		sel, ok := v.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "New" {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || pkg.Name != "errors" {
			return false
		}
		lit, ok := v.Args[0].(*ast.BasicLit)
		return ok && lit.Kind == token.STRING
	case *ast.CompositeLit:
		// Only composite literals whose type is written out in place as a
		// fixed-size array ([N]T or [...]T) or an anonymous struct, with every
		// element itself allowed. Named types (ident or selector), maps,
		// slices, pointers, functions, channels, interfaces, and elided-type
		// literals are refused without resolving named types.
		switch typ := v.Type.(type) {
		case *ast.ArrayType:
			if typ.Len == nil {
				return false
			}
			if _, isEllipsis := typ.Len.(*ast.Ellipsis); !isEllipsis && !isAllowedCustodyConstantExpr(typ.Len, scope) {
				return false
			}
			return areAllowedCustodyCompositeElts(v.Elts, false, scope)
		case *ast.StructType:
			return areAllowedCustodyCompositeElts(v.Elts, true, scope)
		default:
			return false
		}
	default:
		return false
	}
}

func areAllowedCustodyCompositeElts(elts []ast.Expr, isStruct bool, scope custodyStaticScope) bool {
	for _, elt := range elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if isStruct {
				if _, ok := kv.Key.(*ast.Ident); !ok {
					return false
				}
			} else if !isAllowedCustodyConstantExpr(kv.Key, scope) {
				return false
			}
			if !isAllowedCustodyStaticValue(kv.Value, scope) {
				return false
			}
			continue
		}
		if !isAllowedCustodyStaticValue(elt, scope) {
			return false
		}
	}
	return true
}

func isAllowedCustodyConstantIdent(name string, scope custodyStaticScope) bool {
	if scope.nonConsts[name] {
		return false
	}
	switch name {
	case "true", "false", "iota":
		return true
	}
	return scope.consts[name]
}

func isAllowedCustodyConstantExpr(expr ast.Expr, scope custodyStaticScope) bool {
	switch v := expr.(type) {
	case *ast.ParenExpr:
		return isAllowedCustodyConstantExpr(v.X, scope)
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		return isAllowedCustodyConstantIdent(v.Name, scope)
	case *ast.UnaryExpr:
		switch v.Op {
		case token.ADD, token.SUB, token.NOT, token.XOR:
			return isAllowedCustodyConstantExpr(v.X, scope)
		default:
			return false
		}
	case *ast.BinaryExpr:
		switch v.Op {
		case token.ADD, token.SUB, token.MUL, token.QUO, token.REM,
			token.AND, token.OR, token.XOR, token.SHL, token.SHR, token.AND_NOT,
			token.LAND, token.LOR,
			token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
			return isAllowedCustodyConstantExpr(v.X, scope) && isAllowedCustodyConstantExpr(v.Y, scope)
		default:
			return false
		}
	default:
		return false
	}
}

// Test 3: Dark behaviour tested with mode = "dark" and a real manager.Manager
// placed in sealedCustodyManager (never run in parallel).
func TestSealedCustodyDarkBehaviour(t *testing.T) {
	prevMgr := sealedCustodyManager
	sealedCustodyManager = nil
	t.Cleanup(func() { sealedCustodyManager = prevMgr })

	t.Run("503 before manager exists and non-GET methods are not this route", func(t *testing.T) {
		sealedCustodyManager = nil
		var buf bytes.Buffer
		handled, keep := maybeServeSealingKey("dark", &buf, "GET", "/sealing-key", true, nil)
		if !handled || keep {
			t.Fatalf("handled=%v keep=%v, want true/false", handled, keep)
		}
		resp, body := readRawHTTPResponse(t, buf.Bytes())
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
		if got := resp.Header.Get("Retry-After"); got != "30" {
			t.Fatalf("Retry-After = %q, want 30", got)
		}
		if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("Access-Control-Allow-Origin = %q, want *", got)
		}
		if got := resp.Header.Get("Content-Type"); got != "application/json" {
			t.Fatalf("Content-Type = %q, want application/json", got)
		}
		var errPayload struct {
			Error struct {
				Status  int    `json:"status"`
				Message string `json:"message"`
				Source  string `json:"source"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &errPayload); err != nil {
			t.Fatalf("unmarshal 503 body: %v (%s)", err, body)
		}
		if errPayload.Error.Status != 503 || errPayload.Error.Message != "sealing key not ready" {
			t.Fatalf("503 body = %s", body)
		}

		for _, method := range []string{"POST", "HEAD", "PUT", "DELETE", "OPTIONS"} {
			var other bytes.Buffer
			handled, _ := maybeServeSealingKey("dark", &other, method, "/sealing-key", true, nil)
			if handled || other.Len() != 0 {
				t.Errorf("method %s was handled=%v wrote=%d bytes, want false/0", method, handled, other.Len())
			}
		}

		// Only the exact value "dark" enables the route; any other value behaves as "off".
		for _, mode := range []string{"off", "", "on", "shadow", "DARK"} {
			var other bytes.Buffer
			handled, _ := maybeServeSealingKey(mode, &other, "GET", "/sealing-key", true, nil)
			if handled || other.Len() != 0 {
				t.Errorf("mode %q was handled=%v wrote=%d bytes, want false/0", mode, handled, other.Len())
			}
		}
	})

	t.Run("503 before epoch then 200 with exact manager bytes after attested document", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			selfDigest := "sha256:" + strings.Repeat("a", 64)
			now := time.Now().UTC()
			listDoc, err := json.Marshal(map[string]any{
				"schema":        "tr.custody-accepted/1",
				"plane":         "gcp",
				"issued_at":     now.Unix() - 60,
				"expires_at":    now.Unix() + 14*24*3600,
				"image_digests": []string{selfDigest},
			})
			if err != nil {
				t.Fatal(err)
			}
			listBundle := []byte("signed-bundle")

			mgr, err := manager.New(manager.Options{
				Store: &inMemDropStore{},
				Mint: func(_ context.Context, audience string, binding [32]byte) ([]byte, error) {
					return []byte("tok." + audience + "." + fmt.Sprintf("%x", binding[:4])), nil
				},
				SelfClaims: func([]byte) (string, string, string, error) {
					return selfDigest, "us-central1-a", "vm-1", nil
				},
				Tokens: staticCustodyTokenVerifier{digest: selfDigest},
				Lists:  staticCustodyListVerifier{integrated: now.Add(-60 * time.Second)},
				FetchLists: func(context.Context) ([]manager.ListPair, error) {
					return []manager.ListPair{{Document: listDoc, Bundle: listBundle}}, nil
				},
				Now:  time.Now,
				Rand: rand.Reader,
				Logf: func(string, ...any) {},
			})
			if err != nil {
				t.Fatalf("manager.New: %v", err)
			}

			sealedCustodyManager = mgr
			defer func() { sealedCustodyManager = nil }()

			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.Run(ctx)
			}()
			defer func() {
				cancel()
				<-done
			}()
			synctest.Wait()

			// Before any epoch exists: 503 with Retry-After: 30.
			var beforeBuf bytes.Buffer
			handled, keep := maybeServeSealingKey("dark", &beforeBuf, "GET", "/sealing-key", true, nil)
			if !handled || keep {
				t.Fatalf("before epoch: handled=%v keep=%v, want true/false", handled, keep)
			}
			beforeResp, _ := readRawHTTPResponse(t, beforeBuf.Bytes())
			if beforeResp.StatusCode != http.StatusServiceUnavailable || beforeResp.Header.Get("Retry-After") != "30" {
				t.Fatalf("before epoch: status=%d Retry-After=%q", beforeResp.StatusCode, beforeResp.Header.Get("Retry-After"))
			}

			// Create an epoch and advance virtual clock past one document check interval.
			if _, err := mgr.Keyring().Create(); err != nil {
				t.Fatalf("Keyring.Create: %v", err)
			}
			time.Sleep(20 * time.Second)
			synctest.Wait()

			wantBody, ok := mgr.SealingKey()
			if !ok || len(wantBody) == 0 {
				t.Fatal("manager did not publish a sealing key answer")
			}

			var afterBuf bytes.Buffer
			keepAliveSet := false
			handled, keep = maybeServeSealingKey("dark", &afterBuf, "GET", "/sealing-key", true, func(v bool) {
				keepAliveSet = v
			})
			if !handled || !keep || !keepAliveSet {
				t.Fatalf("after epoch: handled=%v keep=%v keepAliveSet=%v", handled, keep, keepAliveSet)
			}
			afterResp, afterBody := readRawHTTPResponse(t, afterBuf.Bytes())
			if afterResp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", afterResp.StatusCode)
			}
			for _, header := range []string{sealingKeyStateHeader, sealingKeyErrorHeader} {
				if afterResp.Header.Get(header) != "" {
					t.Errorf("200 must not send %s", header)
				}
			}
			if got := afterResp.Header.Get("Content-Type"); got != "application/json" {
				t.Fatalf("Content-Type = %q, want application/json", got)
			}
			if got := afterResp.Header.Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if got := afterResp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
				t.Fatalf("Access-Control-Allow-Origin = %q, want *", got)
			}
			if string(afterBody) != wantBody {
				t.Fatalf("body mismatch:\n got %s\nwant %s", afterBody, wantBody)
			}
		})
	})

	t.Run("hostname tiers and CORS preflight under dark vs off", func(t *testing.T) {
		confCtx := trustedrouter.WithConfidentialOnly(context.Background())
		trustedCtx := trustedrouter.WithTrustedOnly(context.Background())

		// Allowed on confidential and trusted tiers under dark for GET only.
		if err := validatePrivacyHostRequestWithCustodyMode(confCtx, "GET", "/sealing-key", nil, nil, "dark"); err != nil {
			t.Fatalf("confidential GET /sealing-key under dark: %v", err)
		}
		if err := validatePrivacyHostRequestWithCustodyMode(trustedCtx, "GET", "/sealing-key", nil, nil, "dark"); err != nil {
			t.Fatalf("trusted GET /sealing-key under dark: %v", err)
		}
		// Refused for POST and HEAD even under dark.
		for _, method := range []string{"POST", "HEAD"} {
			if err := validatePrivacyHostRequestWithCustodyMode(confCtx, method, "/sealing-key", []byte(`{}`), nil, "dark"); err == nil {
				t.Fatalf("confidential %s /sealing-key accepted under dark", method)
			}
			if err := validatePrivacyHostRequestWithCustodyMode(trustedCtx, method, "/sealing-key", []byte(`{}`), nil, "dark"); err == nil {
				t.Fatalf("trusted %s /sealing-key accepted under dark", method)
			}
		}
		// Refused for GET under off and any mode other than "dark".
		for _, mode := range []string{"off", "", "on", "shadow", "DARK"} {
			if err := validatePrivacyHostRequestWithCustodyMode(confCtx, "GET", "/sealing-key", nil, nil, mode); err == nil {
				t.Fatalf("confidential GET /sealing-key accepted under mode %q", mode)
			}
			if err := validatePrivacyHostRequestWithCustodyMode(trustedCtx, "GET", "/sealing-key", nil, nil, mode); err == nil {
				t.Fatalf("trusted GET /sealing-key accepted under mode %q", mode)
			}
		}

		// Public CORS route + OPTIONS preflight under dark vs off and other modes.
		if !isPublicCORSRouteWithCustodyMode("/sealing-key", "dark") {
			t.Fatal("isPublicCORSRouteWithCustodyMode(/sealing-key, dark) = false, want true")
		}
		for _, mode := range []string{"off", "", "on", "shadow", "DARK"} {
			if isPublicCORSRouteWithCustodyMode("/sealing-key", mode) {
				t.Fatalf("isPublicCORSRouteWithCustodyMode(/sealing-key, %q) = true, want false", mode)
			}
			var preflight bytes.Buffer
			if maybeServePublicPreflightWithCustodyMode(&preflight, "OPTIONS", "/sealing-key", mode) || preflight.Len() != 0 {
				t.Fatalf("OPTIONS /sealing-key handled under mode %q: %q", mode, preflight.String())
			}
		}
		var preflightDark bytes.Buffer
		if !maybeServePublicPreflightWithCustodyMode(&preflightDark, "OPTIONS", "/sealing-key", "dark") {
			t.Fatal("OPTIONS /sealing-key not handled under dark")
		}
		resp, _ := readRawHTTPResponse(t, preflightDark.Bytes())
		if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("OPTIONS /sealing-key dark: status=%d CORS=%q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
		}
	})
}

// Minimal fakes for driving a real manager.Manager in TestSealedCustodyDarkBehaviour.
type inMemDropStore struct {
	mu   sync.Mutex
	objs map[string][]byte
	gen  int64
}

func (s *inMemDropStore) List(_ context.Context, _, _ string, _ int) ([]manager.ObjectInfo, error) {
	return nil, nil
}

func (s *inMemDropStore) Read(_ context.Context, _ string, _ int64, _ int64) ([]byte, error) {
	return nil, os.ErrNotExist
}

func (s *inMemDropStore) Create(_ context.Context, name string, data []byte) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.objs == nil {
		s.objs = map[string][]byte{}
	}
	if _, exists := s.objs[name]; exists {
		return 0, manager.ErrExists
	}
	s.gen++
	s.objs[name] = bytes.Clone(data)
	return s.gen, nil
}

func (s *inMemDropStore) Delete(_ context.Context, name string, _ int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.objs, name)
	return nil
}

type staticCustodyTokenVerifier struct {
	digest string
}

func (v staticCustodyTokenVerifier) VerifyToken(_ context.Context, _ []byte, _ string) (custody.PeerEvidence, error) {
	now := time.Now().UTC()
	return custody.PeerEvidence{
		ImageDigest: v.digest,
		IssuedAt:    now,
		ExpiresAt:   now.Add(time.Hour),
		Zone:        "us-central1-a",
		InstanceID:  "vm-1",
	}, nil
}

type staticCustodyListVerifier struct {
	integrated time.Time
}

func (v staticCustodyListVerifier) VerifyCustodyList(_ context.Context, _, _ []byte) (time.Time, error) {
	return v.integrated, nil
}
