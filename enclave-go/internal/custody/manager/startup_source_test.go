package manager

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func synchronousDiagnosticPath(path []ast.Node) bool {
	for _, node := range path {
		switch node.(type) {
		case *ast.GoStmt, *ast.DeferStmt, *ast.FuncLit:
			return false
		}
	}
	return true
}

// The label must be a top-level boundary, not a label inside a closure or loop.
func startupBoundary(fn *ast.FuncDecl) token.Pos {
	if fn != nil && fn.Body != nil {
		for _, stmt := range fn.Body.List {
			if label, ok := stmt.(*ast.LabeledStmt); ok && label.Label.Name == "started" {
				return label.Pos()
			}
		}
	}
	return token.NoPos
}

// Together with diagnosticCallErrors, this pins the complete set of writes,
// the sole synchronous startup invocation, and the label separating startup
// from goroutine launch. No post-label branch may jump back into startup.
func diagnosticStartupShapeErrors(files map[string]*ast.File) []string {
	var problems []string
	counts := map[string]int{}
	attempts, launches := 0, 0
	for name, file := range files {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			boundary := startupBoundary(fn)
			if fn.Name.Name == "Run" && !boundary.IsValid() {
				problems = append(problems, "Run missing top-level started boundary")
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.SelectorExpr:
					if n.Sel.Name == "runStartAttempt" {
						attempts++
					}
					// Moving the supervisor ahead of the boundary invalidates the phase
					// proof even when the writer itself remains before the label.
					if fn.Name.Name == "Run" && n.Sel.Name == "runLoop" {
						launches++
						if n.Pos() < boundary {
							problems = append(problems, "loop launch before started boundary")
						}
					}
				case *ast.GoStmt:
					if fn.Name.Name == "runStartAttempt" {
						problems = append(problems, "goroutine in startup attempt")
					}
					if fn.Name.Name == "Run" && n.Pos() < boundary {
						problems = append(problems, "goroutine before started boundary")
					}
				case *ast.BranchStmt:
					if fn.Name.Name == "Run" && n.Tok == token.GOTO && n.Pos() > boundary {
						problems = append(problems, "post-start goto may re-enter startup")
					}
				case *ast.CallExpr:
					if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "recordStartError" && len(n.Args) == 1 {
						if lit, ok := n.Args[0].(*ast.BasicLit); ok {
							counts[lit.Value]++
						}
					}
				}
				return true
			})
			// The implementation of the history entry point must also be synchronous;
			// guarding just its callers would allow the store itself to be delayed.
			if fn.Name.Name == "recordStartError" {
				ast.Inspect(fn.Body, func(node ast.Node) bool {
					switch node.(type) {
					case *ast.GoStmt, *ast.DeferStmt, *ast.FuncLit:
						problems = append(problems, name+": delayed history implementation")
					}
					return true
				})
			}
		}
	}
	if attempts != 1 {
		problems = append(problems, fmt.Sprintf("runStartAttempt references = %d, want 1", attempts))
	}
	if launches != 1 {
		problems = append(problems, fmt.Sprintf("runLoop references in Run = %d, want 1", launches))
	}
	for _, op := range []string{"start_panic", "new_identity", "mint_peer", "self_claims", "new_list_state", "new_keyring", "new_handoff", "verify_self_token"} {
		if counts[`"`+op+`"`] != 1 {
			problems = append(problems, fmt.Sprintf("history site %s count = %d, want 1", op, counts[`"`+op+`"`]))
		}
	}
	return problems
}

func TestSourceStartupExecutionFixtures(t *testing.T) {
	source, err := os.ReadFile("manager.go")
	if err != nil {
		t.Fatal(err)
	}
	const write = `m.counts.recordStartError("start_panic")`
	const attempt = `outcome := m.runStartAttempt(ctx)`
	fixtures := []struct{ name, old, replacement, want string }{
		{"S03_after_loop_join", write, "", "forbidden recordStartError"},
		{"S04_go_statement", write, "go " + write, "forbidden recordStartError"},
		{"S04_goroutine_literal", write, "go func() { " + write + " }()", "forbidden recordStartError"},
		{"S04_saved_literal", write, "later := func() { " + write + " }; _ = later", "forbidden recordStartError"},
		{"deferred_call", write, "defer " + write, "forbidden recordStartError"},
		{"deferred_literal", write, "defer func() { " + write + " }()", "forbidden recordStartError"},
		{"S23_shutdown_released_writer", write, "go func() { <-ctx.Done(); " + write + " }()", "forbidden recordStartError"},
		{"S05_supervisor_reentry", "defer m.wg.Done()", "defer m.wg.Done(); m.runStartAttempt(ctx)", "forbidden runStartAttempt"},
		{"async_start_attempt", attempt, "outcome := startDone; go m.runStartAttempt(ctx)", "forbidden runStartAttempt"},
		{"deferred_start_attempt", attempt, "outcome := startDone; defer m.runStartAttempt(ctx)", "forbidden runStartAttempt"},
		{"literal_start_attempt", attempt, "outcome := func() startOutcome { return m.runStartAttempt(ctx) }()", "forbidden runStartAttempt"},
		{"aliased_start_attempt", attempt, "start := m.runStartAttempt; outcome := start(ctx)", "forbidden runStartAttempt"},
		{"method_expression_start_attempt", attempt, "outcome := (*Manager).runStartAttempt(m, ctx)", "forbidden runStartAttempt"},
		{"post_start_attempt", "m.wg.Wait()", "m.wg.Wait(); m.runStartAttempt(ctx)", "forbidden runStartAttempt"},
		{"duplicate_start_attempt", attempt, attempt + "; m.runStartAttempt(ctx)", "runStartAttempt references = 2"},
		{"duplicate_history_site", write, write + "; " + write, "history site start_panic count = 2"},
		{"missing_history_site", write, "", "history site start_panic count = 0"},
		{"early_loop_launch", "var backoff time.Duration", "go m.runLoop(ctx, \"tokens\", m.tokensLoop); var backoff time.Duration", "loop launch before started boundary"},
		{"attempt_launches_loop", "now := custody.NonDecreasing(m.opts.Now)", "go m.runLoop(ctx, \"tokens\", m.tokensLoop); now := custody.NonDecreasing(m.opts.Now)", "goroutine in startup attempt"},
		{"missing_boundary", "started:", "renamed:", "missing top-level started boundary"},
		{"startup_reentry", "m.wg.Wait()", "m.wg.Wait(); goto started", "post-start goto"},
	}
	check := func(t *testing.T, src string) []string {
		t.Helper()
		file, err := parser.ParseFile(token.NewFileSet(), "manager.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]*ast.File{"manager.go": file}
		return append(diagnosticCallErrors(files), diagnosticStartupShapeErrors(files)...)
	}
	if problems := check(t, string(source)); len(problems) != 0 {
		t.Fatalf("unchanged source rejected: %v", problems)
	}
	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(string(source), tc.old) != 1 {
				t.Fatal("fixture anchor is not unique")
			}
			changed := strings.Replace(string(source), tc.old, tc.replacement, 1)
			if tc.name == "S03_after_loop_join" {
				changed = strings.Replace(changed, "m.wg.Wait()", "m.wg.Wait(); "+write, 1)
			}
			problems := check(t, changed)
			if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, problems)
			}
			t.Logf("rejected: %s", tc.want)
		})
	}
	// Each of the other seven writes must have the same synchronous ancestry.
	for _, op := range []string{"new_identity", "mint_peer", "self_claims", "new_list_state", "new_keyring", "new_handoff", "verify_self_token"} {
		t.Run("attempt_writer_"+op, func(t *testing.T) {
			write := `m.counts.recordStartError("` + op + `")`
			changed := strings.Replace(string(source), write, "go func() { "+write+" }()", 1)
			if problems := check(t, changed); !strings.Contains(strings.Join(problems, "\n"), "forbidden recordStartError") {
				t.Fatalf("delayed %s accepted: %v", op, problems)
			}
		})
	}
}

func TestSourceHistoryImplementationFixtures(t *testing.T) {
	source, err := os.ReadFile("logging.go")
	if err != nil {
		t.Fatal(err)
	}
	const store = "c.lastOpError.Store(op)"
	for _, tc := range []struct{ name, replacement string }{
		{"go_store", "go " + store},
		{"deferred_store", "defer " + store},
		{"saved_store", "later := func() { " + store + " }; _ = later"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(string(source), store) != 1 {
				t.Fatal("fixture anchor is not unique")
			}
			files := packageSource(t)
			changed := strings.Replace(string(source), store, tc.replacement, 1)
			file, err := parser.ParseFile(token.NewFileSet(), "logging.go", changed, 0)
			if err != nil {
				t.Fatal(err)
			}
			files["logging.go"] = file
			if problems := diagnosticStartupShapeErrors(files); !strings.Contains(strings.Join(problems, "\n"), "delayed history implementation") {
				t.Fatalf("delayed store accepted: %v", problems)
			}
		})
	}
}
