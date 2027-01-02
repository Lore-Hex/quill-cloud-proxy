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
// resolver a dialer without panicguard.Dial. A check of a handshake needs a configuration
// that only connections of an upstreamcert.Registry use, in the same function. And a TLS
// connection that a function makes itself leaves the one below it open after a panic, and
// has no time limit: upstreamcert.Handshake has both. They come by the name of the function
// with its type, or of the variable.
func Unguarded(folder string) (map[string][]string, error) {
	names, err := filepath.Glob(filepath.Join(folder, "*.go"))
	if err != nil {
		return nil, err
	}
	starts := map[string][]string{}
	set := token.NewFileSet()
	look := func(name string, part ast.Node) {
		report := func(at ast.Node) { starts[name] = append(starts[name], set.Position(at.Pos()).String()) }
		tls := configurations{registries: registries(part), of: map[*ast.CompositeLit]string{}, guarded: map[string]bool{}, loose: map[string]bool{}}
		ast.Inspect(part, func(node ast.Node) bool {
			if work := started(node); work != nil && !catches(work) {
				report(node)
			}
			for _, name := range []string{"Client", "Dial", "DialWithDialer", "Dialer"} {
				if isNamed(node, "tls", name) {
					report(node)
				}
			}
			for _, set := range settings(node) {
				if opensConnections[set.field] && !isNamedCall(set.value, "panicguard", "Dial") && !tls.fromRegistry(set.value) {
					report(set.value)
				}
			}
			tls.see(node)
			return true
		})
		for _, check := range tls.checks {
			if check.of == "" || !tls.guarded[check.of] || tls.loose[check.of] {
				report(check.value)
			}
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

var (
	opensConnections = map[string]bool{"Dial": true, "DialContext": true, "DialTLS": true, "DialTLSContext": true}
	checksHandshakes = map[string]bool{"VerifyConnection": true, "VerifyPeerCertificate": true}
)

// setting is what a field is set to, in a literal or later. net/http and net call dialers,
// and the checks of a handshake, on goroutines of their own.
type setting struct {
	field string
	value ast.Expr
	of    string // the name whose field it is, when it is set later
}

func settings(node ast.Node) (found []setting) {
	switch node := node.(type) {
	case *ast.CompositeLit:
		for _, element := range node.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				if key, ok := pair.Key.(*ast.Ident); ok {
					found = append(found, setting{key.Name, pair.Value, ""})
				}
			}
		}
	case *ast.AssignStmt:
		for i, left := range node.Lhs {
			if field, ok := left.(*ast.SelectorExpr); ok {
				value := left // one of several results of a call, which are not looked at
				if len(node.Lhs) == len(node.Rhs) {
					value = node.Rhs[i]
				}
				found = append(found, setting{field.Sel.Name, value, nameOf(field.X)})
			}
		}
	}
	return found
}

// configurations are the TLS configurations that a function makes, by their names: the checks
// in them, and which of them the dialer of a Registry takes, or a transport without such a
// dialer. A name that means two things in a function counts as both.
type configurations struct {
	registries     map[string]bool
	of             map[*ast.CompositeLit]string
	checks         []setting
	guarded, loose map[string]bool
}

func (c *configurations) see(node ast.Node) {
	switch node := node.(type) {
	case *ast.AssignStmt:
		for i, value := range node.Rhs {
			if literal := literal(value); literal != nil && len(node.Lhs) == len(node.Rhs) {
				c.of[literal] = nameOf(node.Lhs[i])
			}
		}
	case *ast.CallExpr:
		if c.fromRegistry(node) && len(node.Args) > 1 {
			c.guarded[nameOf(node.Args[1])] = true
		}
	}
	var configuration ast.Expr
	dials := false
	for _, set := range settings(node) {
		if of, ok := node.(*ast.CompositeLit); ok {
			set.of = c.of[of]
		}
		switch {
		case checksHandshakes[set.field]:
			c.checks = append(c.checks, set)
		case set.field == "TLSClientConfig":
			configuration = set.value
		case set.field == "DialTLSContext":
			dials = c.fromRegistry(set.value)
		}
	}
	if configuration != nil && !dials {
		c.loose[nameOf(configuration)] = true
	}
}

// fromRegistry is whether dialer is the DialTLSContext of a new upstreamcert.Registry,
// which guards itself.
func (c *configurations) fromRegistry(dialer ast.Expr) bool {
	call, ok := dialer.(*ast.CallExpr)
	if !ok {
		return false
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	return ok && method.Sel.Name == "DialTLSContext" && c.registries[nameOf(method.X)]
}

// registries are the names in a function that only ever stand for a new
// upstreamcert.Registry.
func registries(part ast.Node) map[string]bool {
	found := map[string]bool{}
	ast.Inspect(part, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.AssignStmt:
			for i, left := range node.Lhs {
				if name := nameOf(left); name != "" {
					before, known := found[name]
					found[name] = len(node.Lhs) == len(node.Rhs) && makesRegistry(node.Rhs[i]) && (before || !known)
				}
			}
		case *ast.Field:
			for _, name := range node.Names {
				found[name.Name] = false
			}
		case *ast.ValueSpec:
			for _, name := range node.Names {
				found[name.Name] = false
			}
		}
		return true
	})
	return found
}

func makesRegistry(value ast.Expr) bool {
	if call, ok := value.(*ast.CallExpr); ok {
		return nameOf(call.Fun) == "new" && isNamed(call.Args[0], "upstreamcert", "Registry")
	}
	made := literal(value)
	return made != nil && isNamed(made.Type, "upstreamcert", "Registry")
}

// nameOf is the name that an expression consists of, and "" for anything else.
func nameOf(expression ast.Expr) string {
	if name, ok := expression.(*ast.Ident); ok {
		return name.Name
	}
	return ""
}

// literal is the literal in T{...} and in &T{...}, and nil for anything else.
func literal(expression ast.Expr) *ast.CompositeLit {
	if pointer, ok := expression.(*ast.UnaryExpr); ok && pointer.Op == token.AND {
		expression = pointer.X
	}
	literal, _ := expression.(*ast.CompositeLit)
	return literal
}

// isNamed is whether node is from.name.
func isNamed(node ast.Node, from, name string) bool {
	selector, ok := node.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != name {
		return false
	}
	of, ok := selector.X.(*ast.Ident)
	return ok && of.Name == from
}

func isNamedCall(expression ast.Expr, from, name string) bool {
	call, ok := expression.(*ast.CallExpr)
	return ok && isNamed(call.Fun, from, name)
}

func catches(work ast.Expr) bool {
	literal, ok := work.(*ast.FuncLit)
	if !ok {
		return false
	}
	for _, statement := range literal.Body.List {
		if deferred, ok := statement.(*ast.DeferStmt); ok && isNamed(deferred.Call.Fun, "panicguard", "Catch") {
			return cannotPanic(statement)
		}
		if !cannotPanic(statement) {
			return false
		}
	}
	return false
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
