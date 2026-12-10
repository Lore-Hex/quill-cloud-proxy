//go:build cloud_gcp

package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

// This is the sole exception to the no-defer/no-literal rule. It executes on
// the constructor's own stack before return, and only records a recovered panic.
const sealingKeyRecovery = `defer func() {
 if recover() != nil {
  sealedCustodyStartError = "start_panic"
  logf("custody.error op=start_panic")
  mgr = nil
 }
}()`

func sealingKeySourceText(node ast.Node) string {
	var buf bytes.Buffer
	if err := format.Node(&buf, token.NewFileSet(), node); err != nil {
		return ""
	}
	return buf.String()
}

func sealingKeyConstructorHistoryErrors(file *ast.File) []string {
	var problems []string
	counts := map[string]int{"": 0, "config": 0, "token_source": 0, "drop_store": 0, "new_manager": 0, "start_panic": 0}
	expected, err := parser.ParseFile(token.NewFileSet(), "recovery.go", "package main; func f() {"+sealingKeyRecovery+"}", 0)
	if err != nil {
		return []string{err.Error()}
	}
	recoveryText := sealingKeySourceText(expected.Decls[0].(*ast.FuncDecl).Body.List[0])
	var path []ast.Node
	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			path = path[:len(path)-1]
			return true
		}
		path = append(path, node)
		assign, ok := node.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range assign.Lhs {
			id, ok := lhs.(*ast.Ident)
			if !ok || id.Name != "sealedCustodyStartError" {
				continue
			}
			value := "<nonliteral>"
			if len(assign.Rhs) == len(assign.Lhs) {
				if lit, ok := assign.Rhs[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					value, _ = strconv.Unquote(lit.Value)
				}
			}
			if _, ok := counts[value]; !ok {
				problems = append(problems, "unexpected constructor history literal: "+value)
			}
			counts[value]++
			var fn *ast.FuncDecl
			var deferred *ast.DeferStmt
			literals, defers, goroutines := 0, 0, 0
			for _, ancestor := range path {
				switch n := ancestor.(type) {
				case *ast.FuncDecl:
					fn = n
				case *ast.GoStmt:
					goroutines++
				case *ast.FuncLit:
					literals++
				case *ast.DeferStmt:
					defers++
					deferred = n
				}
			}
			if fn == nil || fn.Name.Name != "startSealedCustodyWithMode" {
				problems = append(problems, "history assignment outside constructor")
				continue
			}
			if value == "start_panic" {
				topLevel := false
				for _, stmt := range fn.Body.List {
					if stmt == deferred {
						topLevel = true
					}
				}
				if goroutines != 0 || literals != 1 || defers != 1 || !topLevel || sealingKeySourceText(deferred) != recoveryText {
					problems = append(problems, "constructor recovery must be the exact synchronous deferred recovery")
				}
			} else if goroutines != 0 || literals != 0 || defers != 0 {
				problems = append(problems, "delayed constructor history assignment: "+value)
			}
		}
		return true
	})
	for value, count := range counts {
		if count != 1 {
			problems = append(problems, fmt.Sprintf("constructor history %q count = %d, want 1", value, count))
		}
	}
	return problems
}

func TestSealingKeyStartupExecutionFixtures(t *testing.T) {
	source, err := os.ReadFile("sealed_custody_gcp.go")
	if err != nil {
		t.Fatal(err)
	}
	const write = `sealedCustodyStartError = "config"`
	// Match the complete recovery, including its existing formatting.
	recoveryFile, err := parser.ParseFile(token.NewFileSet(), "sealed_custody_gcp.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	var recovery string
	ast.Inspect(recoveryFile, func(n ast.Node) bool {
		if d, ok := n.(*ast.DeferStmt); ok {
			recovery = string(source[int(d.Pos())-1 : int(d.End())-1])
		}
		return true
	})
	for _, tc := range []struct{ name, old, replacement, want string }{
		{"synchronous_control", write, write, ""},
		{"S15_async_assignment", write, "go func() { " + write + " }()", "delayed constructor history assignment"},
		{"saved_literal", write, "later := func() { " + write + " }; _ = later", "delayed constructor history assignment"},
		{"deferred_assignment", write, "defer func() { " + write + " }()", "delayed constructor history assignment"},
		{"async_recovery", recovery, strings.Replace(recovery, "defer", "go", 1), "exact synchronous deferred recovery"},
		{"saved_recovery", recovery, "later := " + strings.TrimSuffix(strings.TrimPrefix(recovery, "defer "), "()") + "; _ = later", "exact synchronous deferred recovery"},
		{"unconditional_recovery", "if recover() != nil {", "if true {", "exact synchronous deferred recovery"},
		{"nested_async_recovery", `sealedCustodyStartError = "start_panic"`, `go func() { sealedCustodyStartError = "start_panic" }()`, "exact synchronous deferred recovery"},
		{"duplicate_assignment", write, write + "; " + write, `constructor history "config" count = 2`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.old == "" || strings.Count(string(source), tc.old) != 1 {
				t.Fatal("fixture anchor is not unique")
			}
			changed := strings.Replace(string(source), tc.old, tc.replacement, 1)
			file, err := parser.ParseFile(token.NewFileSet(), "sealed_custody_gcp.go", changed, 0)
			if err != nil {
				t.Fatal(err)
			}
			problems := sealingKeyConstructorHistoryErrors(file)
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("control rejected: %v", problems)
				}
			} else if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, problems)
			}
			t.Logf("guard result: %v", problems)
		})
	}
}
