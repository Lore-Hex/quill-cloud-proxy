//go:build !race

package batch

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// A create whose input would be stored over the input limit is refused,
// although the create itself is well under its own limit. The model is
// written into every request body that has none, and each '<' of it is
// stored as `\u003c`, six bytes: requests of a few bytes each, sealed, open to
// an input of some hundreds of megabytes, and none of it is written. The test
// holds such an input in memory, which the race detector would multiply
// several times over; it runs without it.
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
}
