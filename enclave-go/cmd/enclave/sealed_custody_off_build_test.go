// The "off" state of sealed-batch key custody, checked in a build of this tree
// whose switch reads "off". The head of sealed_custody_binary_symbols_test.go
// says why and what.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	sealedCustodySwitchFile = "sealed_custody_config.go"
	sealedCustodySwitchDark = `const sealedCustodyMode = "dark"`
	sealedCustodySwitchOff  = `const sealedCustodyMode = "off"`
)

// sealedCustodyOffOverlay prepares what makes the go command build this tree
// with the switch at "off": a copy of the switch's file, in a temporary
// directory, in which the literal is changed from "dark" to "off" and nothing
// else, and an overlay file (the go command's -overlay flag) that puts that
// copy in the place of the tree's own file. Custody is "off" only with every
// other switch at "off" (sealedSwitchRows), so where this tree has the create
// on, the file of that switch is replaced in the same way. It returns the
// overlay file's path. Nothing in the tree is written.
func sealedCustodyOffOverlay(t *testing.T) string {
	t.Helper()
	off := switchOverlay(t, sealedCustodySwitchFile, sealedCustodySwitchDark, sealedCustodySwitchOff)
	if sealedCreateMode == "off" {
		return off
	}
	return joinedOverlay(t, off, sealedCreateOverlay(t, "off"))
}

// joinedOverlay is one overlay file for the replacements of several, since
// the go command takes one. Each replaces one file, and no two the same.
func joinedOverlay(t *testing.T, overlays ...string) string {
	t.Helper()
	replacements := make(map[string]string)
	for _, file := range overlays {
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
	path := filepath.Join(t.TempDir(), "joined.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// switchOverlay prepares what makes the go command build this tree with one
// switch changed: a copy of the switch's file, in cmd/enclave, in a temporary
// directory, in which the declaration from is changed to to and nothing else,
// and an overlay file that puts that copy in the place of the tree's own
// file. It returns the overlay file's path. Nothing in the tree is written.
func switchOverlay(t *testing.T, file, from, to string) string {
	t.Helper()

	moduleRoot := resolveEnclaveModuleRoot(t)
	config := filepath.Join(moduleRoot, "cmd", "enclave", file)
	source, err := os.ReadFile(config) // #nosec G304 -- a source file of this module
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(source, []byte(from)) != 1 || bytes.Contains(source, []byte(to)) {
		t.Fatalf("%s does not hold %s exactly once", file, from)
	}
	changed := bytes.Replace(source, []byte(from), []byte(to), 1)

	dir := t.TempDir()
	changedConfig := filepath.Join(dir, file)
	if err := os.WriteFile(changedConfig, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := json.Marshal(map[string]map[string]string{"Replace": {config: changedConfig}})
	if err != nil {
		t.Fatal(err)
	}
	overlayFile := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayFile, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	return overlayFile
}

// TestSealedCustodyOffBuild checks what a gateway with the switch at "off" is:
// this tree, built with the file of the switch replaced by a copy whose
// literal reads "off", and the create switch at "off" with it
// (sealedCustodyOffOverlay). It builds that gateway twice for the CI build tag set
// this test binary was compiled with (never executing either) and inspects
// both binaries with `go tool nm`; and it runs TestSealedCustodyOffIsOff built
// the same way, where that test has the "off" switch it is about. When this
// test binary was built with the race detector, so is that one: the off
// state's requests are served under the detector exactly when this package's
// tests are.
func TestSealedCustodyOffBuild(t *testing.T) {
	if sealedCustodyMode != "dark" {
		t.Fatalf("sealedCustodyMode = %q, want \"dark\": with the switch at \"off\" this tree is checked as it is, not with a file replaced", sealedCustodyMode)
	}

	tagSet := requireCITagSet(t)
	expectedDataSyms, err := expectedCustodyDataSymbolsForTagSet(tagSet)
	if err != nil {
		t.Fatal(err)
	}
	goBin := findGoToolBinary(t)
	moduleRoot := resolveEnclaveModuleRoot(t)
	overlay := sealedCustodyOffOverlay(t)

	for _, b := range sealedCustodyGatewayBuilds {
		t.Run("built gateway/"+b.name, func(t *testing.T) {
			args := append([]string{"-overlay", overlay}, b.extraArgs...)
			symbols := builtGatewaySymbols(t, goBin, moduleRoot, tagSet, b.name, args)
			requireStorageCustodySymbols(t, symbols, true)
			requireSealedCreateSymbols(t, symbols, true)
			requireOffGatewaySymbols(t, symbols, tagSet, b.name, expectedDataSyms)
		})
	}

	t.Run("the route is an unknown route", func(t *testing.T) {
		const name = "TestSealedCustodyOffIsOff"
		args := []string{"test", "-overlay", overlay, "-vet=off", "-count=1", "-tags", tagSet, "-run", "^" + name + "$", "-v"}
		if sealedCustodyRaceBuild {
			args = append(args, "-race")
		}
		args = append(args, "./cmd/enclave")
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, goBin, args...) // #nosec G204 -- test invokes the local go toolchain on its own module with a pinned tag set
		cmd.Dir = moduleRoot
		cmd.Env = os.Environ()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go %s failed: %v\nlast output lines:\n%s",
				strings.Join(args, " "), err, lastOutputLines(string(out), 60))
		}

		// The run has to have run the test, with every one of its subtests,
		// and none of it may have been skipped: a test that skipped would
		// have passed too.
		passed, subtestsPassed, sameDetector := 0, 0, 0
		detector := sealedCustodyRaceLine(sealedCustodyRaceBuild)
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasSuffix(line, ": "+detector):
				sameDetector++
			case strings.HasPrefix(line, "--- PASS: "+name+" ("):
				passed++
			case strings.HasPrefix(line, "--- PASS: "+name+"/"):
				subtestsPassed++
			case strings.HasPrefix(line, "--- SKIP: "), strings.HasPrefix(line, "--- FAIL: "):
				t.Errorf("with the switch at \"off\": %s", line)
			}
		}
		if passed != 1 || subtestsPassed != sealedCustodyOffIsOffSubtests {
			t.Fatalf("with the switch at \"off\" %s passed %d time(s) with %d subtest(s), want 1 with %d\nlast output lines:\n%s",
				name, passed, subtestsPassed, sealedCustodyOffIsOffSubtests, lastOutputLines(string(out), 60))
		}
		// The off test says how it was built, and that has to be how this
		// test was built.
		if sameDetector != 1 {
			t.Fatalf("with the switch at \"off\" %s did not say %q exactly once (%d times)\nlast output lines:\n%s",
				name, detector, sameDetector, lastOutputLines(string(out), 60))
		}
	})
}

// sealedCustodyRaceLine is the line in which TestSealedCustodyOffIsOff says
// whether it runs under the race detector.
func sealedCustodyRaceLine(race bool) string {
	if race {
		return "the off test runs with the race detector"
	}
	return "the off test runs without the race detector"
}
