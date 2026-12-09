package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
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

// Test 1: Off is off.
// With sealedCustodyMode == "off", every hostname tier, HTTP method, and
// credential combination answers /sealing-key identically to an undefined path,
// and startSealedCustody returns nil without constructing anything or starting
// any goroutine.
func TestSealedCustodyOffIsOff(t *testing.T) {
	if sealedCustodyMode != "off" {
		t.Fatalf("sealedCustodyMode = %q, want \"off\"", sealedCustodyMode)
	}

	prevMgr := sealedCustodyManager.Swap(nil)
	t.Cleanup(func() { sealedCustodyManager.Store(prevMgr) })

	validBearerSum := sha256.Sum256([]byte("test-valid-bearer"))
	reg := auth.New([]types.DeviceConfig{{KeyHash: hex.EncodeToString(validBearerSum[:]), DeviceID: "dev-test"}})
	hosts := []struct {
		name string
		host string
	}{
		{"api", "api.trustedrouter.com"},
		{"confidential", "api.confidential.trustedrouter.com"},
		{"trusted", "api.trusted.trustedrouter.com"},
	}
	methods := []string{"GET", "HEAD", "POST", "OPTIONS"}
	bearers := []struct {
		name   string
		header string
	}{
		{"no_bearer", ""},
		{"valid_bearer", "Authorization: Bearer test-valid-bearer\r\n"},
		{"invalid_bearer", "Authorization: Bearer wrong-bearer\r\n"},
	}

	runRequest := func(host, method, path, authHeader string) (*http.Response, []byte) {
		body := ""
		headers := "Host: " + host + "\r\n" + authHeader
		if method == "POST" {
			body = "{}"
			headers += fmt.Sprintf("Content-Length: %d\r\n", len(body))
		}
		raw := fmt.Sprintf("%s %s HTTP/1.1\r\n%s\r\n%s", method, path, headers, body)
		conn := newScriptedConn(raw, nil)
		serveOne(context.Background(), conn, reg, nil, nil, nil, nil, nil)
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(conn.writes.Bytes())), &http.Request{Method: method})
		if err != nil {
			t.Fatalf("parse response for %s %s %s: %v\nraw=%q", host, method, path, err, conn.writes.String())
		}
		respBody, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("read response body: %v", err)
		}
		return resp, respBody
	}

	normalizeHeaders := func(h http.Header) http.Header {
		out := h.Clone()
		out.Del("Date")
		out.Del("Request-Id")
		out.Del("X-Request-Id")
		return out
	}

	for _, h := range hosts {
		for _, method := range methods {
			for _, b := range bearers {
				name := fmt.Sprintf("%s/%s/%s", h.name, method, b.name)
				t.Run(name, func(t *testing.T) {
					gotResp, gotBody := runRequest(h.host, method, "/sealing-key", b.header)
					wantResp, wantBody := runRequest(h.host, method, "/sealing-key-unknown-route", b.header)

					if gotResp.StatusCode != wantResp.StatusCode || gotResp.Status != wantResp.Status {
						t.Fatalf("status = %d (%q), want %d (%q)", gotResp.StatusCode, gotResp.Status, wantResp.StatusCode, wantResp.Status)
					}
					gotHdr := normalizeHeaders(gotResp.Header)
					wantHdr := normalizeHeaders(wantResp.Header)
					if len(gotHdr) != len(wantHdr) {
						t.Fatalf("headers = %v, want %v", gotHdr, wantHdr)
					}
					for k, wantVals := range wantHdr {
						if !slices.Equal(gotHdr[k], wantVals) {
							t.Fatalf("header %s = %v, want %v", k, gotHdr[k], wantVals)
						}
					}
					if !bytes.Equal(gotBody, wantBody) {
						t.Fatalf("body = %q, want %q", gotBody, wantBody)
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

// Test 2: Source tests pinning sealedCustodyMode, startSealedCustody call site,
// absence of custody/sealing env vars, and single construction site of manager
// and gcsdrop.
func TestSealedCustodySwitchAndWiringSourcePins(t *testing.T) {
	t.Run("sealedCustodyMode is one untyped string constant literal off", func(t *testing.T) {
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
		if !ok || lit.Kind != token.STRING || lit.Value != `"off"` {
			t.Fatalf("sealedCustodyMode value = %v, want literal \"off\"", spec.Values[0])
		}
	})

	t.Run("sealedCustodyMode referenced only at pinned sites", func(t *testing.T) {
		want := []auctionGrantReference{
			{name: "sealedCustodyMode", file: "cmd/enclave/catalog.go", function: "isPublicCORSRoute"},
			{name: "sealedCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflight"},
			{name: "sealedCustodyMode", file: "cmd/enclave/confidential_host.go", function: "validatePrivacyHostRequest"},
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
		checkCallArg("confidential_host.go", "validatePrivacyHostRequest", "validatePrivacyHostRequestWithCustodyMode", 5)
		checkCallArg("catalog.go", "isPublicCORSRoute", "isPublicCORSRouteWithCustodyMode", 1)
		checkCallArg("catalog.go", "maybeServePublicPreflight", "maybeServePublicPreflightWithCustodyMode", 3)

		// Pin that the mode-parameterized helpers have no other non-test callers
		// anywhere in the module.
		requireAuctionGrantReferences(t, []auctionGrantReference{
			{name: "isPublicCORSRouteWithCustodyMode", file: "cmd/enclave/catalog.go", function: "isPublicCORSRoute"},
			{name: "isPublicCORSRouteWithCustodyMode", file: "cmd/enclave/catalog.go", function: "isPublicCORSRouteWithCustodyMode"},
			{name: "isPublicCORSRouteWithCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflightWithCustodyMode"},
			{name: "maybeServePublicPreflightWithCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflight"},
			{name: "maybeServePublicPreflightWithCustodyMode", file: "cmd/enclave/catalog.go", function: "maybeServePublicPreflightWithCustodyMode"},
			{name: "maybeServeSealingKey", file: "cmd/enclave/main.go", function: "serveOneRequest"},
			{name: "maybeServeSealingKey", file: "cmd/enclave/sealed_custody.go", function: "maybeServeSealingKey"},
			{name: "validatePrivacyHostRequestWithCustodyMode", file: "cmd/enclave/confidential_host.go", function: "validatePrivacyHostRequest"},
			{name: "validatePrivacyHostRequestWithCustodyMode", file: "cmd/enclave/confidential_host.go", function: "validatePrivacyHostRequestWithCustodyMode"},
		},
			"isPublicCORSRouteWithCustodyMode",
			"maybeServePublicPreflightWithCustodyMode",
			"maybeServeSealingKey",
			"validatePrivacyHostRequestWithCustodyMode",
		)
	})

	t.Run("startSealedCustody called once in main after batch block and before serving", func(t *testing.T) {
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
		// serveWithShadowV2Startup.
		fset := token.NewFileSet()
		mainFile, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		var batchPos, custodyPos, servePos token.Pos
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
					case "serveWithShadowV2Startup":
						servePos = call.Pos()
					}
				}
				return true
			})
		}
		if !batchPos.IsValid() || !custodyPos.IsValid() || !servePos.IsValid() {
			t.Fatalf("missing positions in main: batch=%v custody=%v serve=%v", batchPos, custodyPos, servePos)
		}
		if !(batchPos < custodyPos && custodyPos < servePos) {
			t.Fatalf("call order in main wrong: batch=%d custody=%d serve=%d",
				fset.Position(batchPos).Line, fset.Position(custodyPos).Line, fset.Position(servePos).Line)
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
		want := []string{"cmd/enclave/sealed_custody_gcp.go (startSealedCustody)"}
		if !slices.Equal(managerSites, want) {
			t.Fatalf("manager construction sites = %v, want %v", managerSites, want)
		}
		if !slices.Equal(gcsdropSites, want) {
			t.Fatalf("gcsdrop construction sites = %v, want %v", gcsdropSites, want)
		}
	})
}

// Test 3: Dark behaviour tested with mode = "dark" and a real manager.Manager
// placed in sealedCustodyManager.
func TestSealedCustodyDarkBehaviour(t *testing.T) {
	prevMgr := sealedCustodyManager.Swap(nil)
	t.Cleanup(func() { sealedCustodyManager.Store(prevMgr) })

	t.Run("503 before manager exists and non-GET methods are not this route", func(t *testing.T) {
		sealedCustodyManager.Store(nil)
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

			sealedCustodyManager.Store(mgr)
			defer sealedCustodyManager.Store(nil)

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
		// Refused for GET under off.
		if err := validatePrivacyHostRequestWithCustodyMode(confCtx, "GET", "/sealing-key", nil, nil, "off"); err == nil {
			t.Fatal("confidential GET /sealing-key accepted under off")
		}
		if err := validatePrivacyHostRequestWithCustodyMode(trustedCtx, "GET", "/sealing-key", nil, nil, "off"); err == nil {
			t.Fatal("trusted GET /sealing-key accepted under off")
		}

		// Public CORS route + OPTIONS preflight under dark vs off.
		if !isPublicCORSRouteWithCustodyMode("/sealing-key", "dark") {
			t.Fatal("isPublicCORSRouteWithCustodyMode(/sealing-key, dark) = false, want true")
		}
		if isPublicCORSRouteWithCustodyMode("/sealing-key", "off") {
			t.Fatal("isPublicCORSRouteWithCustodyMode(/sealing-key, off) = true, want false")
		}
		var preflightOff bytes.Buffer
		if maybeServePublicPreflightWithCustodyMode(&preflightOff, "OPTIONS", "/sealing-key", "off") || preflightOff.Len() != 0 {
			t.Fatalf("OPTIONS /sealing-key handled under off: %q", preflightOff.String())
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
