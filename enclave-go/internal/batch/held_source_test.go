package batch

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The format 3 half of this package lives in the files named held_*.go. This
// test reads the package's source and pins what those files refer to:
//
//   - of this package's declarations made outside the held files, only the
//     ones on the list below. The check follows names: every name a held
//     file uses, then every name the declaration of a listed name uses in
//     turn (for a type, its methods too), until nothing new is reached. What
//     is reached has to be the list, exactly;
//   - no method of a type declared in a held file is declared outside them.
//     A method belongs to the type its receiver has when the package is
//     checked, whatever alias the receiver is written with;
//   - of other packages, only the ones on the second list, and of a package
//     on the third list only the members it names.
//
// What the test does not see: what is handed to the held code from outside.
// The keys behind heldKeys, a function that reads the store, a value behind
// an interface that a held file declares: those are the caller's, and the
// caller decides what they do. That no format 3 object leads to the cloud
// key service is shown by tests of the service with a key service that
// counts its calls; this test keeps the held files from holding a reference
// to it.

// heldAllowedOutside is every declaration of this package outside the held
// files that a held file may refer to, and why it leads nowhere.
var heldAllowedOutside = map[string]string{
	"artifactPrefix":        "a constant: where the artifacts of managed jobs are stored",
	"auctionArtifactPrefix": "a constant: where the artifacts of Pool jobs are stored",
	"activePrefix":          "a constant: where the active records of managed jobs are stored",
	"auctionActivePrefix":   "a constant: where the active records of Pool jobs are stored",
	"runningClockFailed":    "a constant: what the running clock answers when it cannot be read, a time no reading reaches",
	"ObjectStore":           "the store's interface: named objects read, written, deleted and listed; whoever makes the store decides what is behind it",
	"StoredObject":          "a value of the store's interface: a name, bytes and a generation",
	"ObjectMeta":            "a value of the store's interface: a name, a generation and a time",
	"PutCondition":          "a value of the store's interface: the generation a write is conditional on",
	"ErrNotFound":           "the store's error value for an object that is not there",
	"ErrPrecondition":       "the store's error value for a write whose condition did not hold",
}

const (
	heldFormat3Path   = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	heldSealedfmtPath = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	heldSendcheckPath = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	heldPanicsPath    = "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// heldAllowedImports is every package a held file may import.
var heldAllowedImports = map[string]bool{
	"bytes": true, "context": true, "crypto/hmac": true, "crypto/rand": true, "crypto/sha256": true, "encoding/json": true,
	"errors": true, "fmt": true, "io": true, "strings": true, "sync": true, "time": true,
	heldFormat3Path: true,
	// sealedfmt is a package of formats only, which a test of its own
	// keeps from naming the cloud key service or the batch service.
	heldSealedfmtPath: true,
	// sendcheck carries a caller's check in a context and asks it. A key
	// act that the protector makes for a caller asks that check, which the
	// caller made; sendcheck itself imports nothing of this module. Of it
	// the held files use Check alone (heldAllowedMembers).
	heldSendcheckPath: true,
	// panicguard keeps a panic of one round from ending the process. It imports
	// nothing of this module, and TestThePanicGuardIsOfTheStandardLibrary keeps it so.
	// Of it the held files use Step, Try and Catch alone (heldAllowedMembers).
	heldPanicsPath: true,
}

// heldAllowedMembers is, for a package of which the held files may use some
// members only, every member they may use, and why.
var heldAllowedMembers = map[string]map[string]string{
	heldSendcheckPath: {
		"Check": "asks the check that the caller's context carries, which the caller made; it sends nothing and sets nothing",
	},
	heldPanicsPath: {
		"Step":  "runs the function it is given; of a panic it writes to the log where it was, and not what its value says",
		"Try":   "the same, with an error of a fixed text for the panic",
		"Catch": "the same for the function that defers it",
	},
}

// todaysProtector is what the held files must never reach: today's
// protector and its key service, by the names they are declared under.
var todaysProtector = []string{"KMS", "Protector", "EnvelopeProtector"}

// receiverOwner returns the type a method belongs to: the named type of its
// receiver as the type check has it. An alias, a chain of aliases or an
// alias of a pointer in the receiver's place names that type all the same,
// so the method is counted for the type and not for the alias.
func receiverOwner(info *types.Info, decl *ast.FuncDecl) types.Object {
	function, ok := info.Defs[decl.Name].(*types.Func)
	if !ok {
		return nil
	}
	signature, ok := function.Type().(*types.Signature)
	if !ok || signature.Recv() == nil {
		return nil
	}
	receiver := types.Unalias(signature.Recv().Type())
	if pointer, ok := receiver.(*types.Pointer); ok {
		receiver = types.Unalias(pointer.Elem())
	}
	named, ok := receiver.(*types.Named)
	if !ok {
		return nil
	}
	return named.Origin().Obj()
}

func isHeldFile(name string) bool {
	return strings.HasPrefix(name, "held_") && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
}

// emptyImporter gives every import an empty package. The check needs the
// names of this package only: what a held file takes from another package is
// bounded by the list of imports.
type emptyImporter struct{ packages map[string]*types.Package }

func (i emptyImporter) Import(importPath string) (*types.Package, error) {
	if pkg := i.packages[importPath]; pkg != nil {
		return pkg, nil
	}
	pkg := types.NewPackage(importPath, path.Base(importPath))
	pkg.MarkComplete()
	i.packages[importPath] = pkg
	return pkg, nil
}

// heldSourceReport is what one run of the check found.
type heldSourceReport struct {
	// reached: the declarations outside the held files that the held files
	// reach, by name, sorted.
	reached []string
	// problems: everything else that is not as it has to be.
	problems []string
	// heldFiles: how many held files were read.
	heldFiles int
	// declared: the package-level names of the package.
	declared map[string]bool
	// declaredIn: the file each reached name is declared in.
	declaredIn map[string]string
}

func (r heldSourceReport) reaches(name string) bool {
	for _, reached := range r.reached {
		if reached == name {
			return true
		}
	}
	return false
}

// checkHeldSource reads every file of the package that is not a test, and
// the extra files given (name to source), and reports what the held files
// among them reach.
func checkHeldSource(t *testing.T, extra map[string]string) heldSourceReport {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	fileName := map[*ast.File]string{}
	add := func(name string, source any) {
		file, err := parser.ParseFile(fset, name, source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, file)
		fileName[file] = name
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		add(name, nil)
	}
	extraNames := make([]string, 0, len(extra))
	for name := range extra {
		extraNames = append(extraNames, name)
	}
	sort.Strings(extraNames)
	for _, name := range extraNames {
		add(name, extra[name])
	}

	info := &types.Info{
		Defs:  map[*ast.Ident]types.Object{},
		Uses:  map[*ast.Ident]types.Object{},
		Types: map[ast.Expr]types.TypeAndValue{},
	}
	config := types.Config{
		Importer: emptyImporter{packages: map[string]*types.Package{}},
		// Every name taken from another package is an error here, since the
		// imports are empty. Most names of this package resolve all the
		// same. One that does not is a problem of its own (see walk): the
		// check never passes over a name it could not resolve.
		Error:                    func(error) {},
		DisableUnusedImportCheck: true,
	}
	pkg, _ := config.Check("batch", fset, files, info)
	if pkg == nil {
		t.Fatal("the package could not be read")
	}

	report := heldSourceReport{declared: map[string]bool{}, declaredIn: map[string]string{}}
	for _, name := range pkg.Scope().Names() {
		report.declared[name] = true
	}
	fileOf := func(pos token.Pos) string { return fset.Position(pos).Filename }
	// outside: an object declared at the package's top level in a file that
	// is not a held file.
	outside := func(object types.Object) bool {
		return object != nil && object.Pkg() == pkg && object.Parent() == pkg.Scope() && !isHeldFile(fileOf(object.Pos()))
	}
	invalid := func(expr ast.Expr) bool {
		known, ok := info.Types[expr]
		if !ok || known.Type == nil {
			return true
		}
		basic, isBasic := known.Type.(*types.Basic)
		return isBasic && basic.Kind() == types.Invalid
	}

	// Where every package-level object is declared, and the methods of every
	// type.
	declarations := map[types.Object][]ast.Node{}
	methods := map[types.Object][]*ast.FuncDecl{}
	for _, file := range files {
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Recv == nil {
					if object := info.Defs[decl.Name]; object != nil {
						declarations[object] = append(declarations[object], decl)
					}
					continue
				}
				owner := receiverOwner(info, decl)
				if owner == nil {
					report.problems = append(report.problems, "the receiver of method "+decl.Name.Name+" in "+fileName[file]+" could not be resolved")
					continue
				}
				methods[owner] = append(methods[owner], decl)
				if isHeldFile(fileOf(owner.Pos())) && !isHeldFile(fileName[file]) {
					report.problems = append(report.problems,
						"method "+decl.Name.Name+" of "+owner.Name()+", a type of the held files, is declared in "+fileName[file])
				}
			case *ast.GenDecl:
				var lastValues *ast.ValueSpec
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						if object := info.Defs[spec.Name]; object != nil {
							declarations[object] = append(declarations[object], spec)
						}
					case *ast.ValueSpec:
						if len(spec.Values) > 0 || spec.Type != nil {
							lastValues = spec
						}
						for _, name := range spec.Names {
							object := info.Defs[name]
							if object == nil {
								continue
							}
							declarations[object] = append(declarations[object], spec)
							// A constant without a value repeats the one
							// before it.
							if len(spec.Values) == 0 && lastValues != nil && lastValues != spec {
								declarations[object] = append(declarations[object], lastValues)
							}
						}
					}
				}
			}
		}
	}

	reached := map[types.Object]bool{}
	var queue []types.Object
	// walk looks at every identifier under node. One that names a
	// declaration outside the held files is reached. One that the check
	// cannot resolve is a problem, unless it is a member of something from
	// another package.
	walk := func(node ast.Node, where string) {
		skip := map[*ast.Ident]bool{}
		ast.Inspect(node, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if _, resolved := info.Uses[n.Sel]; resolved {
					return true
				}
				// A member that did not resolve: of a package (its imports
				// are empty here) or of a value whose type comes from one.
				// Of a package with a list of members, only those.
				if ident, ok := n.X.(*ast.Ident); ok {
					if imported, isPackage := info.Uses[ident].(*types.PkgName); isPackage {
						skip[n.Sel] = true
						importPath := imported.Imported().Path()
						if members, listed := heldAllowedMembers[importPath]; listed {
							if _, allowed := members[n.Sel.Name]; !allowed {
								report.problems = append(report.problems,
									where+" uses "+path.Base(importPath)+"."+n.Sel.Name+", which is not on the list of what the held files use of "+importPath)
							}
						}
						return true
					}
				}
				if invalid(n.X) {
					skip[n.Sel] = true
				}
			case *ast.CompositeLit:
				// The keys of a literal whose type comes from another
				// package do not resolve either.
				if invalid(n) {
					for _, element := range n.Elts {
						if pair, ok := element.(*ast.KeyValueExpr); ok {
							if key, ok := pair.Key.(*ast.Ident); ok {
								if _, resolved := info.Uses[key]; !resolved {
									skip[key] = true
								}
							}
						}
					}
				}
			case *ast.Ident:
				if n.Name == "_" || skip[n] {
					return true
				}
				if object, used := info.Uses[n]; used {
					if outside(object) && !reached[object] {
						reached[object] = true
						queue = append(queue, object)
					}
					return true
				}
				if _, defined := info.Defs[n]; !defined {
					report.problems = append(report.problems, "the check cannot tell what "+n.Name+" names in "+where)
				}
			}
			return true
		})
	}

	for _, file := range files {
		if !isHeldFile(fileName[file]) {
			continue
		}
		report.heldFiles++
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if !heldAllowedImports[importPath] {
				report.problems = append(report.problems, fileName[file]+" imports "+importPath)
			}
		}
		for _, decl := range file.Decls {
			if gen, ok := decl.(*ast.GenDecl); ok && gen.Tok == token.IMPORT {
				continue
			}
			walk(decl, fileName[file])
		}
	}
	for len(queue) > 0 {
		object := queue[0]
		queue = queue[1:]
		where := "the declaration of " + object.Name()
		nodes := declarations[object]
		if len(nodes) == 0 {
			report.problems = append(report.problems, where+" was not found")
		}
		for _, node := range nodes {
			walk(node, where)
		}
		if _, isType := object.(*types.TypeName); isType {
			for _, method := range methods[object] {
				walk(method, "method "+method.Name.Name+" of "+object.Name())
			}
		}
	}
	for object := range reached {
		report.reached = append(report.reached, object.Name())
		report.declaredIn[object.Name()] = fileOf(object.Pos())
	}
	sort.Strings(report.reached)
	sort.Strings(report.problems)
	return report
}

func TestHeldSourceRefersOnlyToWhatIsOnItsList(t *testing.T) {
	report := checkHeldSource(t, nil)
	if report.heldFiles < 2 {
		t.Fatalf("only %d held_*.go files were found", report.heldFiles)
	}
	for _, problem := range report.problems {
		t.Error(problem)
	}
	var allowed []string
	for name := range heldAllowedOutside {
		allowed = append(allowed, name)
	}
	sort.Strings(allowed)
	if strings.Join(report.reached, " ") != strings.Join(allowed, " ") {
		t.Errorf("the held files reach, outside themselves, %v; the list is %v", report.reached, allowed)
	}
	// The check's own list has to name things that exist, or it pins
	// nothing: today's protector is declared in this package, under these
	// names, in crypto.go, and nothing reached is declared in that file.
	for _, name := range todaysProtector {
		if !report.declared[name] {
			t.Errorf("%s is not a name of this package any more", name)
		}
		if report.reaches(name) {
			t.Errorf("the held files reach %s", name)
		}
	}
	for name, file := range report.declaredIn {
		if file == "crypto.go" {
			t.Errorf("the held files reach %s, which is declared in crypto.go", name)
		}
	}
}

func TestHeldSourceCheckSeesEachWayOut(t *testing.T) {
	// The check is run on the package with one more file each time. A file
	// that keeps to the rules changes nothing. A file that leaves them is
	// seen, by each way out there is.
	clean := checkHeldSource(t, nil)
	reachesTodaysProtector := func(report heldSourceReport) bool {
		for _, name := range todaysProtector {
			if report.reaches(name) {
				return true
			}
		}
		return false
	}
	mentions := func(report heldSourceReport, word string) bool {
		for _, problem := range report.problems {
			if strings.Contains(problem, word) {
				return true
			}
		}
		return false
	}

	within := checkHeldSource(t, map[string]string{"held_fixture.go": `package batch

import (
	"context"
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

type heldFixtureReader interface {
	Read(ctx context.Context, name string) ([]byte, error)
}

func heldFixtureWithin(ctx context.Context, p *heldProtector, job *heldJob, reader heldFixtureReader) ([]byte, error) {
	if err := sendcheck.Check(ctx); err != nil {
		return nil, err
	}
	stored, err := reader.Read(ctx, artifactPrefix+job.batchID)
	if err != nil {
		return nil, errors.Join(err, errHeldArtifact)
	}
	artifact := format3.Artifact{Epoch: job.epoch}
	_ = artifact.Nonce
	return p.open(ctx, job, manifestObjectName(job.batchID), stored)
}
`})
	if len(within.problems) != 0 || strings.Join(within.reached, " ") != strings.Join(clean.reached, " ") {
		t.Errorf("a file that keeps to the rules: problems %v, reached %v", within.problems, within.reached)
	}
	if within.heldFiles != clean.heldFiles+1 {
		t.Errorf("the extra file was not read as a held file: %d files, %d without it", within.heldFiles, clean.heldFiles)
	}

	waysOut := map[string]struct {
		file, source string
		seen         func(heldSourceReport) bool
	}{
		"a function that is given the service and takes its reader of today's artifacts": {
			"held_fixture.go", `package batch

func heldFixtureService(s *Service, job *heldJob) any {
	return s.openItemResult
}
`, func(r heldSourceReport) bool { return r.reaches("Service") && reachesTodaysProtector(r) }},
		"a method on the service, declared in a held file": {
			"held_fixture.go", `package batch

func (s *Service) heldFixtureMethod() {}
`, func(r heldSourceReport) bool { return r.reaches("Service") && reachesTodaysProtector(r) }},
		"today's protector by name": {
			"held_fixture.go", `package batch

var heldFixtureProtector Protector
`, func(r heldSourceReport) bool { return r.reaches("Protector") }},
		"today's key service by name": {
			"held_fixture.go", `package batch

type heldFixtureKeys struct{ kms KMS }
`, func(r heldSourceReport) bool { return r.reaches("KMS") }},
		"a function outside that leads to the protector": {
			"held_fixture.go", `package batch

var heldFixtureMake = New
`, func(r heldSourceReport) bool { return r.reaches("New") && reachesTodaysProtector(r) }},
		"a name outside as a key of a map": {
			"held_fixture.go", `package batch

var heldFixtureMap = map[any]int{defaultBatchDEKCacheTTL: 1}
`, func(r heldSourceReport) bool { return r.reaches("defaultBatchDEKCacheTTL") }},
		"a name the check cannot resolve": {
			"held_fixture.go", `package batch

import "context"

func heldFixtureUnresolved(ctx context.Context) any {
	return ctx.Value(1).(*Service)
}
`, func(r heldSourceReport) bool { return r.reaches("Service") || mentions(r, "Service") }},
		"a package that is not on the list": {
			"held_fixture.go", `package batch

import "net/http"

var heldFixtureClient = http.DefaultClient
`, func(r heldSourceReport) bool { return mentions(r, "imports net/http") }},
		"a member of the send check other than Check": {
			"held_fixture.go", `package batch

import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"

var _ = sendcheck.Do
`, func(r heldSourceReport) bool { return mentions(r, "uses sendcheck.Do") }},
		"a member of the send check other than Check, under another name": {
			"held_fixture.go", `package batch

import (
	"context"

	checks "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func heldFixtureWith(ctx context.Context) context.Context {
	return checks.With(ctx, func() error { return nil })
}
`, func(r heldSourceReport) bool { return mentions(r, "uses sendcheck.With") }},
		"a method of a held type, declared outside the held files": {
			"other_fixture.go", `package batch

func (j *heldJob) fixtureElsewhere() {}
`, func(r heldSourceReport) bool { return mentions(r, "fixtureElsewhere") }},
		// The second review's case: the method is written on an alias of the
		// held type, in another file. It is the held type's method all the
		// same, a held file can call it on a job without naming anything
		// outside, and its body leads to the service.
		"a method of a held type, declared elsewhere on an alias of it": {
			"other_fixture.go", `package batch

type fixtureAlias = heldJob

func (j *fixtureAlias) fixtureElsewhere() any { return New }
`, func(r heldSourceReport) bool { return mentions(r, "method fixtureElsewhere of heldJob") }},
		"a method of a held type, declared elsewhere on an alias of an alias": {
			"other_fixture.go", `package batch

type fixtureAliasOne = heldJob

type fixtureAliasTwo = fixtureAliasOne

func (j fixtureAliasTwo) fixtureElsewhere() any { return New }
`, func(r heldSourceReport) bool { return mentions(r, "method fixtureElsewhere of heldJob") }},
		"a method of a held type, declared elsewhere on an alias of its pointer": {
			"other_fixture.go", `package batch

type fixtureAliasPointer = *heldJob

func (j fixtureAliasPointer) fixtureElsewhere() any { return New }
`, func(r heldSourceReport) bool { return mentions(r, "method fixtureElsewhere of heldJob") }},
	}
	for label, way := range waysOut {
		report := checkHeldSource(t, map[string]string{way.file: way.source})
		if !way.seen(report) {
			t.Errorf("%s was not seen: reached %v, problems %v", label, report.reached, report.problems)
		}
		if len(report.problems) == 0 && strings.Join(report.reached, " ") == strings.Join(clean.reached, " ") {
			t.Errorf("%s: the check found nothing", label)
		}
	}
}
