// Package guardcheck finds the goroutines, timers and dialers in which a panic would end
// the process, for the tests of the packages that have some.
package guardcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
)

// Unguarded returns the places in the Go files of a folder, its tests aside, where a
// function starts a goroutine, a timer or a shared call that does not defer
// panicguard.Catch before anything that can panic, and where it gives a transport or a
// resolver a dialer without panicguard.Dial. A check of a handshake needs a transport with
// such a TLS dialer in the same function. They come by the name of the function with its
// type, or of the variable.
func Unguarded(folder string) (map[string][]string, error) {
	names, err := filepath.Glob(filepath.Join(folder, "*.go"))
	if err != nil {
		return nil, err
	}
	starts := map[string][]string{}
	set := token.NewFileSet()
	look := func(name string, part ast.Node) {
		var checks []string
		dialsTLS := false
		ast.Inspect(part, func(node ast.Node) bool {
			if work := started(node); work != nil && !catches(work) {
				starts[name] = append(starts[name], set.Position(node.Pos()).String())
			}
			for _, dialer := range dialers(node) {
				place := set.Position(dialer.value.Pos()).String()
				switch guarded := isGuarded(dialer.value); {
				case checksHandshakes[dialer.field]:
					checks = append(checks, place)
				case !guarded:
					starts[name] = append(starts[name], place)
				case dialer.field == "DialTLSContext":
					dialsTLS = true
				}
			}
			return true
		})
		if !dialsTLS {
			starts[name] = append(starts[name], checks...)
		}
		if len(starts[name]) == 0 {
			delete(starts, name)
		}
	}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(set, name, nil, 0)
		if err != nil {
			return nil, err
		}
		for _, declaration := range file.Decls {
			switch declaration := declaration.(type) {
			case *ast.FuncDecl:
				look(named(declaration), declaration)
			case *ast.GenDecl:
				for _, spec := range declaration.Specs {
					if value, ok := spec.(*ast.ValueSpec); ok {
						look(value.Names[0].Name, value)
					}
				}
			}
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

// started is what a go statement, a timer or a shared call of node runs, and nil for
// another node.
func started(node ast.Node) ast.Expr {
	switch node := node.(type) {
	case *ast.GoStmt:
		return node.Call.Fun
	case *ast.CallExpr:
		if function, ok := node.Fun.(*ast.SelectorExpr); ok && (function.Sel.Name == "AfterFunc" || function.Sel.Name == "DoChan") {
			return node.Args[len(node.Args)-1]
		}
	}
	return nil
}

// dialer is what a field of a transport, a resolver or a TLS configuration is set to.
type dialer struct {
	field string
	value ast.Expr
}

// dialers are what node sets to open connections with, or to check their handshakes.
// net/http and net call it on goroutines of their own.
func dialers(node ast.Node) (values []dialer) {
	switch node := node.(type) {
	case *ast.KeyValueExpr:
		if key, ok := node.Key.(*ast.Ident); ok && (opensConnections[key.Name] || checksHandshakes[key.Name]) {
			values = append(values, dialer{key.Name, node.Value})
		}
	case *ast.AssignStmt:
		for i, left := range node.Lhs {
			if field, ok := left.(*ast.SelectorExpr); ok && (opensConnections[field.Sel.Name] || checksHandshakes[field.Sel.Name]) {
				value := left // one of several results of a call, which are not looked at
				if len(node.Lhs) == len(node.Rhs) {
					value = node.Rhs[i]
				}
				values = append(values, dialer{field.Sel.Name, value})
			}
		}
	}
	return values
}

var (
	opensConnections = map[string]bool{"Dial": true, "DialContext": true, "DialTLS": true, "DialTLSContext": true}
	checksHandshakes = map[string]bool{"VerifyConnection": true, "VerifyPeerCertificate": true}
)

// isGuarded is whether a dialer comes from panicguard.Dial, or from an
// upstreamcert.Registry, which uses that.
func isGuarded(dialer ast.Expr) bool {
	call, ok := dialer.(*ast.CallExpr)
	if !ok {
		return false
	}
	function, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	from, ok := function.X.(*ast.Ident)
	return ok && (from.Name == "panicguard" && function.Sel.Name == "Dial" || isRegistry(from) && function.Sel.Name == "DialTLSContext")
}

// isRegistry is whether name was declared in its file as a new upstreamcert.Registry.
func isRegistry(name *ast.Ident) (found bool) {
	if name.Obj == nil {
		return false
	}
	declared, ok := name.Obj.Decl.(*ast.AssignStmt)
	if !ok || len(declared.Lhs) != 1 {
		return false
	}
	ast.Inspect(declared.Rhs[0], func(node ast.Node) bool {
		if kind, ok := node.(*ast.SelectorExpr); ok && kind.Sel.Name == "Registry" {
			from, ok := kind.X.(*ast.Ident)
			found = found || ok && from.Name == "upstreamcert"
		}
		return true
	})
	return found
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
