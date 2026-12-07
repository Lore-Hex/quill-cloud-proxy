package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// auctionOptionsGateNotes lists every way in which a file departs from the
// one permitted shape for turning pool batches on: the pool options are
// built in one place, as the only statement under `if auctionGrantsEnabled`
// with nothing else in the condition and no else branch, into a variable
// declared without a value, and that variable, untouched anywhere else, is
// what the batch service's Auction option is given.
func auctionOptionsGateNotes(file *ast.File) []string {
	var notes []string
	isOptionsType := func(expr ast.Expr) bool {
		selector, ok := expr.(*ast.SelectorExpr)
		return ok && selector.Sel.Name == "AuctionOptions"
	}
	permitted := map[ast.Node]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		statement, ok := node.(*ast.IfStmt)
		if !ok || statement.Init != nil || statement.Else != nil || len(statement.Body.List) != 1 {
			return true
		}
		if condition, ok := statement.Cond.(*ast.Ident); !ok || condition.Name != "auctionGrantsEnabled" {
			return true
		}
		assignment, ok := statement.Body.List[0].(*ast.AssignStmt)
		if !ok || assignment.Tok != token.ASSIGN || len(assignment.Lhs) != 1 || len(assignment.Rhs) != 1 {
			return true
		}
		if target, ok := assignment.Lhs[0].(*ast.Ident); !ok || target.Name != "auctionOptions" {
			return true
		}
		address, ok := assignment.Rhs[0].(*ast.UnaryExpr)
		if !ok || address.Op != token.AND {
			return true
		}
		literal, ok := address.X.(*ast.CompositeLit)
		if !ok || !isOptionsType(literal.Type) {
			return true
		}
		permitted[assignment], permitted[literal] = true, true
		return true
	})

	typeNames, names, literals, declarations, assignments, uses := 0, 0, 0, 0, 0, 0
	ast.Inspect(file, func(node ast.Node) bool {
		switch typed := node.(type) {
		case *ast.SelectorExpr:
			if typed.Sel.Name == "AuctionOptions" {
				typeNames++
			}
		case *ast.Ident:
			if typed.Name == "auctionOptions" {
				names++
			}
		case *ast.CompositeLit:
			if isOptionsType(typed.Type) {
				literals++
				if !permitted[typed] {
					notes = append(notes, "pool options built outside the switch")
				}
			}
		case *ast.AssignStmt:
			for _, target := range typed.Lhs {
				if name, ok := target.(*ast.Ident); ok && name.Name == "auctionOptions" {
					assignments++
					if !permitted[typed] {
						notes = append(notes, "auctionOptions assigned outside the switch")
					}
				}
			}
		case *ast.ValueSpec:
			for _, name := range typed.Names {
				if name.Name == "auctionOptions" {
					declarations++
					if len(typed.Values) != 0 {
						notes = append(notes, "auctionOptions declared with a value")
					}
				}
			}
		case *ast.KeyValueExpr:
			if key, ok := typed.Key.(*ast.Ident); ok && key.Name == "Auction" {
				uses++
				if value, ok := typed.Value.(*ast.Ident); !ok || value.Name != "auctionOptions" {
					notes = append(notes, "Auction is given something other than auctionOptions")
				}
			}
		}
		return true
	})
	for _, count := range []struct {
		what      string
		got, want int
	}{
		{"pool options literals", literals, 1},
		{"declarations of auctionOptions", declarations, 1},
		{"assignments to auctionOptions", assignments, 1},
		{"Auction options given", uses, 1},
		// Its declaration, the one assignment and the one use.
		{"mentions of auctionOptions", names, 3},
		// The variable's type and the one literal's type.
		{"mentions of the AuctionOptions type", typeNames, 2},
	} {
		if count.got != count.want {
			notes = append(notes, fmt.Sprintf("%d %s, want %d", count.got, count.what, count.want))
		}
	}
	return notes
}

// Pool batches are accepted only when the compiled switch is on: main builds
// the batch service's pool options under that switch and nowhere else. With
// the switch off the options stay nil, and the service answers a `pool`
// block as it answers any unknown field.
func TestAuctionPoolOptionsAreBuiltOnlyUnderTheSwitch(t *testing.T) {
	source, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	if notes := auctionOptionsGateNotes(source); len(notes) != 0 {
		t.Fatalf("main.go departs from the one permitted shape: %v", notes)
	}
}

// The scanner above sees each way of getting the shape wrong, and passes the
// shape itself.
func TestAuctionPoolOptionsGateScannerSeesEachDeparture(t *testing.T) {
	const (
		declaration = "var auctionOptions *batchapi.AuctionOptions\n"
		gate        = "if auctionGrantsEnabled {\n\tauctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n}\n"
		use         = "_ = batchapi.Options{Auction: auctionOptions}\n"
	)
	for _, tc := range []struct {
		name string
		body string
		bad  bool
	}{
		{"the shape itself", declaration + gate + use, false},
		{"the condition negated", declaration + "if !auctionGrantsEnabled {\n\tauctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n}\n" + use, true},
		{"the condition widened", declaration + "if auctionGrantsEnabled || other {\n\tauctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n}\n" + use, true},
		{"another condition", declaration + "if other {\n\tauctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n}\n" + use, true},
		{"an else branch", declaration + "if auctionGrantsEnabled {\n\tauctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n} else {\n\tother()\n}\n" + use, true},
		{"an initialiser in the condition", declaration + "if auctionGrantsEnabled := true; auctionGrantsEnabled {\n\tauctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n}\n" + use, true},
		{"no switch at all", declaration + "auctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n" + use, true},
		{"declared with a value", "var auctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n" + use, true},
		{"defined with a value", "auctionOptions := &batchapi.AuctionOptions{Orders: gateway}\n" + use, true},
		{"a second assignment", declaration + gate + "auctionOptions = fallback\n" + use, true},
		{"a second statement under the switch", declaration + "if auctionGrantsEnabled {\n\tauctionOptions = &batchapi.AuctionOptions{Orders: gateway}\n\tother()\n}\n" + use, true},
		{"built in place", declaration + gate + "_ = batchapi.Options{Auction: &batchapi.AuctionOptions{Orders: gateway}}\n", true},
		{"another value given", declaration + gate + "_ = batchapi.Options{Auction: fallback}\n", true},
		{"given twice", declaration + gate + use + use, true},
		{"its address taken", declaration + gate + "fill(&auctionOptions)\n" + use, true},
		{"made with new", declaration + gate + "other(new(batchapi.AuctionOptions))\n" + use, true},
		{"a field set afterwards", declaration + gate + "auctionOptions.Orders = gateway\n" + use, true},
		{"never given", declaration + gate, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := "package main\n\nfunc main() {\n" + tc.body + "}\n"
			parsed, err := parser.ParseFile(token.NewFileSet(), "snippet.go", source, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("the snippet does not parse: %v\n%s", err, source)
			}
			notes := auctionOptionsGateNotes(parsed)
			if tc.bad && len(notes) == 0 {
				t.Fatalf("the scanner passed a departure:\n%s", source)
			}
			if !tc.bad && len(notes) != 0 {
				t.Fatalf("the scanner refused the permitted shape: %v", notes)
			}
		})
	}
}
