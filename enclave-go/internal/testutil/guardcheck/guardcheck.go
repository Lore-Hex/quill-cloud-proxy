// Package guardcheck finds the goroutines and timers in which a panic would end the
// process, for the tests of the packages that start some.
package guardcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
)

// Unguarded returns the places in the Go files of a folder, its tests aside, where a
// function starts a goroutine or a timer that does not defer panicguard.Catch before
// anything that can panic, by the name of the function with its type.
func Unguarded(folder string) (map[string][]string, error) {
	names, err := filepath.Glob(filepath.Join(folder, "*.go"))
	if err != nil {
		return nil, err
	}
	starts := map[string][]string{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			return nil, err
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(function, func(node ast.Node) bool {
				if work := started(node); work != nil && !catches(work) {
					starts[named(function)] = append(starts[named(function)], set.Position(node.Pos()).String())
				}
				return true
			})
		}
	}
	return starts, nil
}

// named is the name of a function, with the type that it belongs to.
func named(function *ast.FuncDecl) string {
	if function.Recv == nil {
		return function.Name.Name
	}
	of := function.Recv.List[0].Type
	if pointer, ok := of.(*ast.StarExpr); ok {
		of = pointer.X
	}
	if generic, ok := of.(*ast.IndexExpr); ok {
		of = generic.X
	}
	if name, ok := of.(*ast.Ident); ok {
		return name.Name + "." + function.Name.Name
	}
	return function.Name.Name
}

// started is what a go statement or a timer of node runs, and nil for another node.
func started(node ast.Node) ast.Expr {
	switch node := node.(type) {
	case *ast.GoStmt:
		return node.Call.Fun
	case *ast.CallExpr:
		if function, ok := node.Fun.(*ast.SelectorExpr); ok && function.Sel.Name == "AfterFunc" {
			return node.Args[len(node.Args)-1]
		}
	}
	return nil
}

func catches(work ast.Expr) bool {
	literal, ok := work.(*ast.FuncLit)
	if !ok {
		return false
	}
	for _, statement := range literal.Body.List {
		if deferred, ok := statement.(*ast.DeferStmt); ok && isCatch(deferred.Call) {
			return cannotPanic(statement)
		}
		if !cannotPanic(statement) {
			return false
		}
	}
	return false
}

func isCatch(call *ast.CallExpr) bool {
	function, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || function.Sel.Name != "Catch" {
		return false
	}
	from, ok := function.X.(*ast.Ident)
	return ok && from.Name == "panicguard"
}

// cannotPanic is whether a statement may come before the guard: a defer, a variable, a
// name for a function, or the taking of a lock, without a call for its values. A panic in
// anything else goes past the guard.
func cannotPanic(statement ast.Stmt) bool {
	switch statement := statement.(type) {
	case *ast.DeferStmt:
		return !calls(statement.Call.Fun) && !calls(exprs(statement.Call.Args)...)
	case *ast.DeclStmt:
		return !calls(statement.Decl)
	case *ast.AssignStmt:
		for _, value := range statement.Rhs {
			if _, ok := value.(*ast.FuncLit); !ok {
				return false
			}
		}
		return true
	case *ast.ExprStmt:
		call, ok := statement.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		function, ok := call.Fun.(*ast.SelectorExpr)
		return ok && function.Sel.Name == "Lock" && len(call.Args) == 0 && !calls(function.X)
	}
	return false
}

func exprs(list []ast.Expr) []ast.Node {
	nodes := make([]ast.Node, len(list))
	for i, expression := range list {
		nodes[i] = expression
	}
	return nodes
}

// calls is whether one of these calls something at once, not in a function that it holds.
func calls(nodes ...ast.Node) bool {
	found := false
	for _, node := range nodes {
		ast.Inspect(node, func(node ast.Node) bool {
			switch node.(type) {
			case *ast.FuncLit:
				return false
			case *ast.CallExpr:
				found = true
			}
			return true
		})
	}
	return found
}
