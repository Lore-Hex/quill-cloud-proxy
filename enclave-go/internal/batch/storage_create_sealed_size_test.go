//go:build !race

package batch

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The input's limit is answered from the create's clear part, before any
// request is opened. Were it answered after, the requests of these tests
// would open to an input of some hundreds of megabytes held in memory, which
// the race detector would multiply several times over; they run without it.

// A create whose input could be stored over the input limit is refused
// before anything is opened, although the create itself is well under its
// own limit. The model is written into every request body that has none,
// and each '<' of it is stored as `\u003c`, six bytes: requests of a few
// bytes each could open to an input over the limit. The bound is reckoned
// from the count, the model and the sealed lengths alone, so the answer is
// given in the clear, and the keyring is asked nothing: no key is looked up,
// no request is opened, nothing is read or written.
func TestSealedCreateInputOverLimitRefused(t *testing.T) {
	model := strings.Repeat("<", format3.MaxModelBytes)
	perRequest := len(`{"custom_id":"00000","body":{"model":""}},`) + 6*len(model)
	n := maxBatchPlaintextBytes/perRequest + 1
	if n > sealedfmt.MaxRequests {
		t.Fatalf("%d requests needed, over the limit of %d", n, sealedfmt.MaxRequests)
	}
	requests := make([][]byte, n)
	for i := range requests {
		requests[i] = fmt.Appendf(nil, `{"custom_id":"%05d","body":{}}`, i)
	}
	f := newSealedFixture(t)
	body, _, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", model, nil, nil, requests, nil)
	if len(body) > sealedfmt.MaxCreateBytes/2 {
		t.Fatalf("create of %d bytes, want one well under the create limit", len(body))
	}
	clearStoreActivity(f.store)
	f.clearLogs()

	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	if apiErr == nil || apiErr.Status != http.StatusRequestEntityTooLarge || apiErr.Code != "batch_too_large" {
		t.Fatalf("CreateSealed = (%d, %d bytes, %#v), want 413 batch_too_large", status, len(answer), apiErr)
	}
	if len(f.store.puts) != 0 || len(f.store.deletes) != 0 {
		t.Fatalf("refused create wrote or deleted: puts=%v deletes=%v", f.store.puts, f.store.deletes)
	}
	if lines := f.logLines(); len(lines) != 1 || lines[0] != "batch.sealed_refused stage=clear" {
		t.Fatalf("logs = %v, want [batch.sealed_refused stage=clear]", lines)
	}
	if lookups, contexts, opened, signatures := f.sealed.counts(); lookups != 0 || contexts != 0 || opened != 0 || signatures != 0 {
		t.Fatalf("keyring asked before the clear refusal: lookups=%d contexts=%d requests=%d signatures=%d", lookups, contexts, opened, signatures)
	}
	if len(f.store.gets) != 0 {
		t.Fatalf("refused create read %v", f.store.gets)
	}
}

// Two creates whose clear parts are the same (the count, the model and the
// length of every sealed request) get the same answer, whatever their
// requests hold. The two differ in one byte of the first request's body, an
// 'x' in the one and a '<' in the other: the first's input would be stored
// at exactly the limit, and the second's, with the '<' as `\u003c`, five
// bytes over it.
func TestSealedCreateSizeAnswerDoesNotDependOnContent(t *testing.T) {
	model := strings.Repeat("<", format3.MaxModelBytes)
	owner := trustedrouter.LookupHash("owner")
	storedLength := func(item string) int {
		t.Helper()
		stored, ok := sealedInputAsStored(owner, model, [][]byte{[]byte(item)})
		if !ok {
			t.Fatalf("the create does not take %.40q", item)
		}
		wrapper, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: []Request{}})
		if err != nil {
			t.Fatal(err)
		}
		return len(stored) - len(wrapper)
	}
	wrapper, err := json.Marshal(encryptedPayload{APIKeyLookupHash: owner, Requests: []Request{}})
	if err != nil {
		t.Fatal(err)
	}
	// Each request but the first is stored in the same length; the first
	// adds its member "x" to it, of filler bytes.
	other := storedLength(`{"custom_id":"00001","body":{}}`)
	firstBare := storedLength(`{"custom_id":"00000","body":{"x":""}}`)
	n := (maxBatchPlaintextBytes - len(wrapper) - firstBare) / (other + 1)
	filler := maxBatchPlaintextBytes - len(wrapper) - firstBare - n*(other+1)
	if n+1 > sealedfmt.MaxRequests || filler < 1 {
		t.Fatalf("%d requests with a filler of %d bytes", n+1, filler)
	}
	firstOf := func(last string) string {
		return `{"custom_id":"00000","body":{"x":"` + strings.Repeat("x", filler-1) + last + `"}}`
	}
	if got := len(wrapper) + storedLength(firstOf("x")) + n*(other+1); got != maxBatchPlaintextBytes {
		t.Fatalf("the input with an 'x' would be stored in %d bytes, want exactly the limit %d", got, maxBatchPlaintextBytes)
	}
	if got := len(wrapper) + storedLength(firstOf("<")) + n*(other+1); got != maxBatchPlaintextBytes+5 {
		t.Fatalf("the input with a '<' would be stored in %d bytes, want the limit and 5", got)
	}

	answer := func(last string) (int, *APIError, []int) {
		requests := make([][]byte, n+1)
		requests[0] = []byte(firstOf(last))
		for i := 1; i <= n; i++ {
			requests[i] = fmt.Appendf(nil, `{"custom_id":"%05d","body":{}}`, i)
		}
		f := newSealedFixture(t)
		body, _, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", model, nil, nil, requests, nil)
		create, err := sealedfmt.ParseCreate(body)
		if err != nil {
			t.Fatal(err)
		}
		lengths := make([]int, len(create.Requests))
		for i, sealed := range create.Requests {
			lengths[i] = len(sealed)
		}
		status, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
		return status, apiErr, lengths
	}
	statusX, errX, lengthsX := answer("x")
	statusLT, errLT, lengthsLT := answer("<")
	if fmt.Sprint(lengthsX) != fmt.Sprint(lengthsLT) {
		t.Fatal("the two creates' sealed requests differ in length")
	}
	if (errX == nil) != (errLT == nil) || statusX != statusLT {
		t.Fatalf("answers differ: (%d, %#v) for the 'x', (%d, %#v) for the '<'", statusX, errX, statusLT, errLT)
	}
	if errX != nil && (errX.Status != errLT.Status || errX.Code != errLT.Code || errX.Message != errLT.Message || errX.Param != errLT.Param || errX.Type != errLT.Type) {
		t.Fatalf("answers differ: %#v for the 'x', %#v for the '<'", errX, errLT)
	}
}
