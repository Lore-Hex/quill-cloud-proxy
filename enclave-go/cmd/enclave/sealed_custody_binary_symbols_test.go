//go:build cloud_gcp && llm_multi

package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSealedCustodyBuiltBinarySymbols builds the production GCP/multi gateway
// binary (without ever executing it) and inspects its linked symbol table with
// `go tool nm`.
//
// This is the check of the real property: that none of the five custody
// packages contributes start-up initialization work to the built gateway, and
// that with sealedCustodyMode at "off" the linker drops the custody wiring
// symbols in main. The source rule beside it exists to give a precise source
// position early.
func TestSealedCustodyBuiltBinarySymbols(t *testing.T) {
	goBin := findGoToolBinary(t)

	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve module root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(moduleRoot, "go.mod")); err != nil {
		t.Fatalf("expected enclave-go go.mod at %s: %v", moduleRoot, err)
	}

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

	const modulePath = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go"
	custodyPackages := []string{
		modulePath + "/internal/custody",
		modulePath + "/internal/custody/cstoken",
		modulePath + "/internal/custody/manager",
		modulePath + "/internal/custody/gcsdrop",
		modulePath + "/internal/custody/trustfetch",
	}
	offForbiddenMainSymbols := []string{
		"main.startSealedCustody",
		"main.startSealedCustodyWithMode",
		"main.maybeServeSealingKey",
		"main.serveSealingKey",
		"main.sealedCustodyManager",
	}

	var (
		symbols      []string
		sawMainMain  bool
		custodyInits []string
		offMainFound []string
	)

	scanner := bufio.NewScanner(&nmStdout)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	for scanner.Scan() {
		sym, ok := parseGoToolNMSymbol(scanner.Text())
		if !ok {
			continue
		}
		symbols = append(symbols, sym)
		if sym == "main.main" {
			sawMainMain = true
		}
		for _, pkg := range custodyPackages {
			if isCustodyInitSymbol(sym, pkg) {
				custodyInits = append(custodyInits, sym)
			}
		}
		for _, forbidden := range offForbiddenMainSymbols {
			if sym == forbidden || strings.HasPrefix(sym, forbidden+".") {
				offMainFound = append(offMainFound, sym)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan go tool nm output: %v", err)
	}
	if len(symbols) == 0 || !sawMainMain {
		t.Fatalf("go tool nm output did not look like a gateway binary (parsed %d symbols, saw main.main=%v)", len(symbols), sawMainMain)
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

// parseGoToolNMSymbol extracts the symbol name from one line of `go tool nm`
// output, handling both addressed lines ("<hex> <type> <name>") and undefined
// lines ("         U <name>"), including symbol names containing spaces.
func parseGoToolNMSymbol(line string) (string, bool) {
	line = strings.TrimRight(line, "\r\n")
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" {
		return "", false
	}
	idx := strings.IndexAny(trimmed, " \t")
	if idx < 0 {
		return "", false
	}
	first := trimmed[:idx]
	rest := strings.TrimLeft(trimmed[idx:], " \t")
	if rest == "" {
		return "", false
	}
	if first == "U" {
		return rest, true
	}
	idx2 := strings.IndexAny(rest, " \t")
	if idx2 < 0 {
		return "", false
	}
	sym := strings.TrimLeft(rest[idx2:], " \t")
	if sym == "" {
		return "", false
	}
	return sym, true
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
