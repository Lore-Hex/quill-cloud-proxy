package custody

import (
	"context"
	"go/ast"
	"testing"
	"time"
)

func TestListProgressAtCommit(t *testing.T) {
	clock := newFakeClock()
	// Reuse a real verified pair from the hand-off test fleet.
	d := newDuo(t)
	s, err := NewListState(d.requester.digest, d.fleet.signer, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if s.HasAccepted() {
		t.Fatal("new state reports acceptance")
	}
	verified, err := s.verifyList(context.Background(), d.document, d.bundle)
	if err != nil {
		t.Fatal(err)
	}
	s.lockCustody()
	verdict, err := s.commitListLocked(verified, clock.Unix())
	s.unlockCustody()
	if err != nil || !verdict.adopted {
		t.Fatalf("commit = %+v, %v", verdict, err)
	}
	s.now = func() time.Time { panic("progress read clock") }
	s.lockCustody()
	defer s.unlockCustody()
	if !s.HasAccepted() {
		t.Fatal("commit did not record acceptance")
	}
	if allocations := testing.AllocsPerRun(100, func() { s.HasAccepted() }); allocations != 0 {
		t.Fatalf("progress allocated %v times", allocations)
	}
}

func TestSourceListProgressAccessor(t *testing.T) {
	found, stores := false, 0
	for _, file := range packageSource(t) {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if functionName(fn) == "ListState.HasAccepted" {
				found = true
				if len(fn.Body.List) != 1 {
					t.Fatal("HasAccepted must only return its atomic load")
				}
				ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 {
					t.Fatal("HasAccepted must return one load")
				}
				call, ok := ret.Results[0].(*ast.CallExpr)
				if !ok || len(call.Args) != 0 {
					t.Fatal("HasAccepted must call Load without arguments")
				}
				method, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || method.Sel.Name != "Load" {
					t.Fatal("HasAccepted must load its atomic")
				}
				field, ok := method.X.(*ast.SelectorExpr)
				if !ok || field.Sel.Name != "accepted" {
					t.Fatal("HasAccepted must load accepted")
				}
				receiver, ok := field.X.(*ast.Ident)
				if !ok || receiver.Name != "s" {
					t.Fatal("HasAccepted must load s.accepted")
				}
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				if field, ok := node.(*ast.SelectorExpr); ok && field.Sel.Name == "accepted" {
					switch functionName(fn) {
					case "ListState.HasAccepted":
					case "ListState.commitListLocked":
						stores++
					default:
						t.Errorf("unexpected accepted reference in %s", functionName(fn))
					}
				}
				return true
			})
		}
	}
	if !found || stores != 1 {
		t.Fatalf("accessor=%v, commit references=%d", found, stores)
	}
}
