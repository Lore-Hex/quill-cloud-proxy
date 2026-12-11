package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealedCustodyStaticInitRule(t *testing.T) {
	cases := []struct {
		name           string
		src            string
		wantOK         bool
		wantLine       int
		wantDescSubstr string
	}{
		// Allowed forms.
		{
			name: "allow/basic_literals",
			src: `package p
var (
	a = 1
	b = 3.14
	c = 'x'
	d = "hello"
)
`,
			wantOK: true,
		},
		{
			name: "allow/predeclared_nil_true_false_iota",
			src: `package p
var (
	p *int = nil
	t      = true
	f      = false
	i      = iota
)
`,
			wantOK: true,
		},
		{
			name: "allow/declared_constant_ident",
			src: `package p
const answer = 42
var v = answer
`,
			wantOK: true,
		},
		{
			name: "allow/unary_and_binary_constant_expressions",
			src: `package p
const base = 8
var (
	a = -1
	b = +2
	c = !true
	d = ^0
	e = 1 + 2
	f = (1 + 2) * 3
	g = "a" + "b"
	h = 1 << 4
	i = base + 1
	j = true && !false
)
`,
			wantOK: true,
		},
		{
			name: "allow/errors_new_string_literal",
			src: `package p
import "errors"
var errExample = errors.New("example error")
`,
			wantOK: true,
		},
		{
			name: "allow/fixed_size_array_literal",
			src: `package p
var hosts = [2]string{"a.example", "b.example"}
`,
			wantOK: true,
		},
		{
			name: "allow/inferred_fixed_size_array_literal",
			src: `package p
var hosts = [...]string{"a.example", "b.example"}
`,
			wantOK: true,
		},
		{
			name: "allow/fixed_size_array_literal_with_constant_keys",
			src: `package p
const idx = 2
var nums = [3]int{0: 10, idx: 30}
`,
			wantOK: true,
		},
		{
			name: "allow/anonymous_struct_literal",
			src: `package p
const flag = true
var (
	empty = struct{}{}
	pos   = struct{ a int; b string }{1, "x"}
	keyed = struct{ a int; b bool; p *int }{a: -1, b: flag, p: nil}
)
`,
			wantOK: true,
		},
		{
			name: "allow/nested_explicit_array_and_anonymous_struct",
			src: `package p
var cfg = struct {
	hosts [2]string
	inner struct{ n int }
}{
	hosts: [2]string{"a.example", "b.example"},
	inner: struct{ n int }{n: 1 + 2},
}
`,
			wantOK: true,
		},
		{
			name: "allow/zero_value_var_without_initializer",
			src: `package p
var m map[string]int
`,
			wantOK: true,
		},

		// Refused composite literal forms.
		{
			name: "refuse/named_map_string_to_int_composite_literal",
			src: `package p
type namedMap map[string]int
var m = namedMap{"a": 1}
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/named_struct_composite_literal",
			src: `package p
type namedStruct struct{ a int }
var s = namedStruct{a: 1}
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/named_slice_composite_literal",
			src: `package p
type namedSlice []int
var s = namedSlice{1, 2}
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/named_array_composite_literal",
			src: `package p
type namedArr [2]int
var a = namedArr{1, 2}
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/selector_named_type_composite_literal",
			src: `package p
var m = other.NamedMap{"a": 1}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/generic_named_type_composite_literal",
			src: `package p
var m = namedGeneric[string, int]{"a": 1}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/map_composite_literal",
			src: `package p
var m = map[string]int{"a": 1}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/slice_composite_literal",
			src: `package p
var s = []string{"a", "b"}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/elided_nested_composite_literal_in_array",
			src: `package p
var a = [1]map[string]int{{"a": 1}}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/elided_nested_composite_literal_in_struct",
			src: `package p
var s = struct{ m map[string]int }{m: {"a": 1}}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/disallowed_element_inside_anonymous_struct",
			src: `package p
var s = struct{ m map[string]int }{m: map[string]int{"a": 1}}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/disallowed_element_inside_fixed_array",
			src: `package p
var a = [1][]byte{[]byte("x")}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/var_key_inside_fixed_array",
			src: `package p
var k = 0
var a = [2]int{k: 1}
`,
			wantOK:   false,
			wantLine: 3,
		},

		// Refused address-of, allocation, call, and function literal forms.
		{
			name: "refuse/address_of_anonymous_struct_literal",
			src: `package p
var p = &struct{ a int }{a: 1}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/address_of_named_composite_literal",
			src: `package p
type t struct{ a int }
var p = &t{a: 1}
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/new_call",
			src: `package p
var p = new(int)
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/make_map_call",
			src: `package p
var m = make(map[string]int)
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/make_slice_call",
			src: `package p
var s = make([]byte, 4)
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/make_chan_call",
			src: `package p
var ch = make(chan int, 1)
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/arbitrary_function_call",
			src: `package p
func helper() int { return 1 }
var v = helper()
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/other_package_call",
			src: `package p
import "fmt"
var errX = fmt.Errorf("x")
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/errors_new_with_const_ident",
			src: `package p
import "errors"
const msg = "x"
var errX = errors.New(msg)
`,
			wantOK:   false,
			wantLine: 4,
		},
		{
			name: "refuse/errors_new_with_concat_expression",
			src: `package p
import "errors"
var errX = errors.New("a" + "b")
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/errors_new_with_two_args",
			src: `package p
import "errors"
var errX = errors.New("a", "b")
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/errors_new_with_non_stdlib_errors_import",
			src: `package p
import errors "example.com/other"
var errX = errors.New("x")
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/slice_conversion_call",
			src: `package p
var b = []byte("abc")
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/interface_conversion_call",
			src: `package p
var x = interface{}(1)
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/function_literal",
			src: `package p
var fn = func() {}
`,
			wantOK:   false,
			wantLine: 2,
		},

		// Refused non-constant unary and binary expressions.
		{
			name: "refuse/unary_neg_of_var",
			src: `package p
var a = 1
var b = -a
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/unary_not_of_var",
			src: `package p
var flag = true
var b = !flag
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/unary_address_of_var",
			src: `package p
var a = 1
var p = &a
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/unary_chan_receive",
			src: `package p
var ch chan int
var v = <-ch
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/pointer_dereference",
			src: `package p
var p *int
var v = *p
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/binary_add_with_var",
			src: `package p
var a = 1
var b = a + 1
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/binary_add_with_call",
			src: `package p
func helper() int { return 1 }
var b = 1 + helper()
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/binary_compare_with_var",
			src: `package p
var a = 1
var b = a == 1
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/binary_string_concat_with_var",
			src: `package p
var s = "b"
var b = "a" + s
`,
			wantOK:   false,
			wantLine: 3,
		},

		// Refused identifier references and other declarations.
		{
			name: "refuse/ident_referencing_var",
			src: `package p
var a = 1
var b = a
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/ident_referencing_function",
			src: `package p
func helper() {}
var fn = helper
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/unknown_ident",
			src: `package p
var b = unknownName
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/selector_expr_value",
			src: `package p
var b = other.Var
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/non_blank_nil_ptr_check",
			src: `package p
type iface interface{}
type impl struct{}
var x iface = (*impl)(nil)
`,
			wantOK:   false,
			wantLine: 4,
		},
		{
			name: "refuse/compile_time_nil_ptr_interface_check",
			src: `package p
type iface interface{}
type impl struct{}
var _ iface = (*impl)(nil)
`,
			wantOK:         false,
			wantLine:       4,
			wantDescSubstr: "_test.go",
		},
		{
			name: "refuse/qualified_compile_time_nil_ptr_interface_check",
			src: `package p
var _ other.Iface = (*other.Impl)(nil)
`,
			wantOK:         false,
			wantLine:       2,
			wantDescSubstr: "_test.go",
		},
		{
			name: "refuse/blank_local_function_pointer_call",
			src: `package p
var fnPtr *func(any) int
var _ int = (*fnPtr)(nil)
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/blank_qualified_function_pointer_call",
			src: `package p
import "example.com/other"
var _ int = (*other.FnPtr)(nil)
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/blank_dot_imported_function_pointer_call",
			src: `package p
import . "example.com/other"
var _ int = (*FnPtr)(nil)
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/google_key_source_in_package_var",
			src: `package p
import (
	"net/http"
	"time"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)
var googleKeys = cstoken.NewGoogleKeys(&http.Client{Timeout: 10 * time.Second})
`,
			wantOK:   false,
			wantLine: 7,
		},
		{
			name: "refuse/func_init",
			src: `package p
func init() {}
`,
			wantOK:   false,
			wantLine: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, "case.go", tc.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse snippet: %v", err)
			}
			violations := checkCustodyPackageFiles(fset, []*ast.File{parsed})
			if tc.wantOK {
				if len(violations) != 0 {
					t.Fatalf("got %d violations %v, want 0", len(violations), violations)
				}
				return
			}
			if len(violations) == 0 {
				t.Fatalf("expected violation at line %d, got none", tc.wantLine)
			}
			for _, v := range violations {
				if !v.pos.IsValid() || v.pos.Filename != "case.go" || v.pos.Line != tc.wantLine {
					t.Errorf("violation %q has pos %v, want case.go:%d", v.desc, v.pos, tc.wantLine)
				}
				if tc.wantDescSubstr != "" && !strings.Contains(v.desc, tc.wantDescSubstr) {
					t.Errorf("violation %q does not contain %q", v.desc, tc.wantDescSubstr)
				}
			}
		})
	}

	t.Run("refuse/composite_literal_non_array_non_struct_ast_types", func(t *testing.T) {
		scope := custodyStaticScope{}
		disallowedTypes := []struct {
			name string
			typ  ast.Expr
		}{
			{"ident", &ast.Ident{Name: "namedMap"}},
			{"selector", &ast.SelectorExpr{X: &ast.Ident{Name: "pkg"}, Sel: &ast.Ident{Name: "Named"}}},
			{"map", &ast.MapType{Key: &ast.Ident{Name: "string"}, Value: &ast.Ident{Name: "int"}}},
			{"slice", &ast.ArrayType{Elt: &ast.Ident{Name: "int"}}},
			{"pointer", &ast.StarExpr{X: &ast.Ident{Name: "int"}}},
			{"func", &ast.FuncType{Params: &ast.FieldList{}}},
			{"chan", &ast.ChanType{Dir: ast.SEND | ast.RECV, Value: &ast.Ident{Name: "int"}}},
			{"interface", &ast.InterfaceType{Methods: &ast.FieldList{}}},
			{"elided_nil_type", nil},
		}
		for _, tc := range disallowedTypes {
			t.Run(tc.name, func(t *testing.T) {
				lit := &ast.CompositeLit{Type: tc.typ}
				if isAllowedCustodyStaticValue(lit, scope) {
					t.Fatalf("isAllowedCustodyStaticValue accepted composite literal with type %s", tc.name)
				}
			})
		}
	})

	t.Run("package_scope_across_multiple_files", func(t *testing.T) {
		fset := token.NewFileSet()
		f1, err := parser.ParseFile(fset, "defs.go", "package p\nconst k = 7\nvar other = 9\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		f2, err := parser.ParseFile(fset, "uses.go", "package p\nvar okVar = k + 1\nvar badVar = other\n", parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		violations := checkCustodyPackageFiles(fset, []*ast.File{f1, f2})
		if len(violations) != 1 {
			t.Fatalf("got %d violations %v, want 1", len(violations), violations)
		}
		if !violations[0].pos.IsValid() || violations[0].pos.Filename != "uses.go" || violations[0].pos.Line != 3 {
			t.Fatalf("violation pos = %v, want uses.go:3", violations[0].pos)
		}
	})
}

func TestSealedCustodyWiringSourcePinRule(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantOK   bool
		wantLine int
	}{
		{name: "allow/proof_counter", src: "package main\nimport \"sync/atomic\"\nvar sealingProofActive atomic.Int32\n", wantOK: true},
		{name: "refuse/proof_counter_type", src: "package main\nvar sealingProofActive int32\n", wantLine: 2},
		{name: "refuse/proof_counter_initializer", src: "package main\nimport \"sync/atomic\"\nvar sealingProofActive = atomic.Int32{}\n", wantLine: 3},
		{
			name: "allow/uninitialized_sealedCustodyManager_and_type_positions",
			src: `package main

import (
	"context"
	"net/http"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/trustfetch"
)

const sealedCustodyMode = "off"

var sealedCustodyManager *manager.Manager

type hooks struct {
	newStore func(bucket string, tok gcsdrop.TokenSource) (manager.Store, error)
	verifier *cstoken.Verifier
}

type fetcher interface {
	FetchAll(ctx context.Context) ([]trustfetch.Result, error)
}

func start(ctx context.Context) (*manager.Manager, custody.PeerEvidence) {
	_ = cstoken.NewGoogleKeys(&http.Client{Timeout: 10 * time.Second})
	return nil, custody.PeerEvidence{}
}
`,
			wantOK: true,
		},
		{
			name: "refuse/google_key_source_in_package_var",
			src: `package main

import (
	"net/http"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)

var googleKeys = cstoken.NewGoogleKeys(&http.Client{Timeout: 10 * time.Second})
`,
			wantOK:   false,
			wantLine: 10,
		},
		{
			name: "refuse/aliased_google_key_source_in_package_var",
			src: `package main

import (
	"net/http"
	"time"

	cs "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)

var googleKeys = cs.NewGoogleKeys(&http.Client{Timeout: 10 * time.Second})
`,
			wantOK:   false,
			wantLine: 10,
		},
		{
			name: "allow/uninitialized_start_error",
			src: `package main
var sealedCustodyStartError string
`,
			wantOK: true,
		},
		{
			name: "refuse/initialized_start_error",
			src: `package main
var sealedCustodyStartError string = "config"
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/non_string_start_error",
			src: `package main
var sealedCustodyStartError interface{}
`,
			wantOK:   false,
			wantLine: 2,
		},
		{
			name: "refuse/initialized_sealedCustodyManager",
			src: `package main

import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"

var sealedCustodyManager *manager.Manager = nil
`,
			wantOK:   false,
			wantLine: 5,
		},
		{
			name: "refuse/extra_uninitialized_package_var",
			src: `package main

var extraState int
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/blank_interface_check_var",
			src: `package main

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

var _ manager.Store = (*gcsdrop.Store)(nil)
`,
			wantOK:   false,
			wantLine: 8,
		},
		{
			name: "refuse/func_init",
			src: `package main

func init() {}
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/custody_ident_in_const_value",
			src: `package main

import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"

const aud = custody.AudiencePeer
`,
			wantOK:   false,
			wantLine: 5,
		},
		{
			name: "refuse/custody_ident_in_array_length_expression",
			src: `package main

import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"

type bad [len(custody.AudiencePeer)]byte
`,
			wantOK:   false,
			wantLine: 5,
		},
		{
			name: "refuse/dot_import_of_custody_package",
			src: `package main

import . "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
`,
			wantOK:   false,
			wantLine: 3,
		},
		{
			name: "refuse/blank_import_of_custody_package",
			src: `package main

import _ "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/trustfetch"
`,
			wantOK:   false,
			wantLine: 3,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			parsed, err := parser.ParseFile(fset, "sealed_custody_case.go", tc.src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse snippet: %v", err)
			}
			violations := checkSealedCustodyWiringFiles(fset, []*ast.File{parsed})
			if tc.wantOK {
				if len(violations) != 0 {
					t.Fatalf("got %d violations %v, want 0", len(violations), violations)
				}
				return
			}
			if len(violations) == 0 {
				t.Fatalf("expected violation at line %d, got none", tc.wantLine)
			}
			for _, v := range violations {
				if !v.pos.IsValid() || v.pos.Filename != "sealed_custody_case.go" || v.pos.Line != tc.wantLine {
					t.Errorf("violation %q has pos %v, want sealed_custody_case.go:%d", v.desc, v.pos, tc.wantLine)
				}
			}
		})
	}
}

func TestSealedCustodyModuleImportRule(t *testing.T) {
	writeTree := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/test\n\ngo 1.26\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for rel, content := range files {
			full := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}

	t.Run("allows five custody packages, wiring files, tests, non-Go fixtures, and nested modules", func(t *testing.T) {
		root := writeTree(t, map[string]string{
			"internal/custody/core.go": `package custody`,
			"internal/custody/manager/mgr.go": `package manager
import _ "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
`,
			"cmd/enclave/sealed_custody.go": `package main
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
`,
			"cmd/enclave/sealed_custody_gcp.go": `//go:build cloud_gcp
package main
import cs "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
`,
			"internal/byokcache/cache_test.go": `package byokcache
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
`,
			"internal/byokcache/testdata/sample.json": `{"ok":true}`,
			"internal/byokcache/.hidden/note.txt":     "not a Go file\n",
			"sidecar/go.mod":                          "module example.com/test/sidecar\n\ngo 1.26\n",
			"sidecar/main.go": `package main
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
`,
		})
		scanned, violations, err := checkModuleCustodyImports(root)
		if err != nil {
			t.Fatalf("checkModuleCustodyImports: %v", err)
		}
		if scanned != 4 {
			t.Fatalf("scanned = %d, want 4", scanned)
		}
		if len(violations) != 0 {
			t.Fatalf("got violations %+v, want none", violations)
		}
	})

	refuseCases := []struct {
		name           string
		files          map[string]string
		wantRelPath    string
		wantReasonPart string
	}{
		{
			name: "other_package_untagged",
			files: map[string]string{
				"internal/byokcache/extra.go": `package byokcache
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
`,
			},
			wantRelPath:    "internal/byokcache/extra.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "other_package_vertex_tagged",
			files: map[string]string{
				"internal/byokcache/vertex_only.go": `//go:build cloud_gcp && llm_vertex
package byokcache
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
`,
			},
			wantRelPath:    "internal/byokcache/vertex_only.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "testdata_fixture",
			files: map[string]string{
				"internal/byokcache/testdata/fixture.go": `package fixture
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
`,
			},
			wantRelPath:    "internal/byokcache/testdata/fixture.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "testdata_helper_imported_by_other_package",
			files: map[string]string{
				"internal/byokcache/testdata/helper/helper.go": `package helper
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"

func Label() string {
	var id custody.EpochID
	return id.String()
}
`,
				"internal/byokcache/use_testdata_helper.go": `package byokcache
import "example.com/test/internal/byokcache/testdata/helper"

var cachedLabel string

func init() {
	cachedLabel = helper.Label()
}
`,
			},
			wantRelPath:    "internal/byokcache/testdata/helper/helper.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "dot_dir_helper_imported_by_other_package",
			files: map[string]string{
				"internal/byokcache/.helper/helper.go": `package helper
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"

func Label() string {
	var id custody.EpochID
	return id.String()
}
`,
				"internal/byokcache/use_dot_helper.go": `package byokcache
import "example.com/test/internal/byokcache/.helper"

var cachedLabel string

func init() {
	cachedLabel = helper.Label()
}
`,
			},
			wantRelPath:    "internal/byokcache/.helper/helper.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "underscore_dir_helper",
			files: map[string]string{
				"internal/byokcache/_helper/helper.go": `package helper
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
`,
			},
			wantRelPath:    "internal/byokcache/_helper/helper.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "non_wiring_file_in_cmd_enclave",
			files: map[string]string{
				"cmd/enclave/other.go": `package main
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
`,
			},
			wantRelPath:    "cmd/enclave/other.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "extra_subpackage_under_internal_custody",
			files: map[string]string{
				"internal/custody/extra/helper.go": `package extra
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
`,
			},
			wantRelPath:    "internal/custody/extra/helper.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "subdir_named_sealed_custody",
			files: map[string]string{
				"cmd/enclave/sealed_custody/extra.go": `package sealed_custody
import "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
`,
			},
			wantRelPath:    "cmd/enclave/sealed_custody/extra.go",
			wantReasonPart: "disallowed importer",
		},
		{
			name: "dot_import_in_wiring_file",
			files: map[string]string{
				"cmd/enclave/sealed_custody_dot.go": `package main
import . "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
`,
			},
			wantRelPath:    "cmd/enclave/sealed_custody_dot.go",
			wantReasonPart: "dot import",
		},
		{
			name: "blank_import_in_wiring_file",
			files: map[string]string{
				"cmd/enclave/sealed_custody_blank.go": `package main
import _ "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/trustfetch"
`,
			},
			wantRelPath:    "cmd/enclave/sealed_custody_blank.go",
			wantReasonPart: "blank import",
		},
	}

	for _, tc := range refuseCases {
		t.Run("refuse/"+tc.name, func(t *testing.T) {
			root := writeTree(t, tc.files)
			_, violations, err := checkModuleCustodyImports(root)
			if err != nil {
				t.Fatalf("checkModuleCustodyImports: %v", err)
			}
			if len(violations) == 0 {
				t.Fatalf("expected violation for %s, got none", tc.wantRelPath)
			}
			matched := false
			for _, v := range violations {
				if v.relPath == tc.wantRelPath && strings.Contains(v.reason, tc.wantReasonPart) {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("violations = %+v, want relPath %q with reason containing %q", violations, tc.wantRelPath, tc.wantReasonPart)
			}
		})
	}

	t.Run("refuse/unparseable_go_file_in_testdata", func(t *testing.T) {
		root := writeTree(t, map[string]string{
			"internal/byokcache/testdata/broken.go": "not valid go source\n",
		})
		_, _, err := checkModuleCustodyImports(root)
		if err == nil {
			t.Fatal("expected parse error for broken testdata Go file, got nil")
		}
		if !strings.Contains(err.Error(), "internal/byokcache/testdata/broken.go") {
			t.Fatalf("error = %v, want path internal/byokcache/testdata/broken.go", err)
		}
	})
}
