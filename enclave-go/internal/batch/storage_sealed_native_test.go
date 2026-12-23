package batch

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// TestStorageNativeWrappersRefuseSealedOperations: with the native doubles, a
// sealed operation's context reaches neither Submit nor any method of the
// native authorizer, while an unsealed operation reaches them as before.
func TestStorageNativeWrappersRefuseSealedOperations(t *testing.T) {
	f := newSchema2StorageFixture(t, false, true)

	makeCtx := func(sealed bool) context.Context {
		op := &storageOperation{
			job: &heldJob{
				batchID: heldTestID,
				schema:  sealedfmt.RecordSchema,
				epoch:   heldTestEpoch,
				sealed:  sealed,
			},
			protector: f.writer,
		}
		return storageContext(t.Context(), op)
	}

	sealedCtx := makeCtx(true)
	unsealedCtx := makeCtx(false)

	authDouble := &fakeNativeAuthorizer{provider: "openai"}
	provDouble := &fakeNativeProvider{name: "openai"}
	wrappedAuth := storageNativeAuthorizer{authDouble}
	wrappedProv := storageNativeProvider{provDouble}

	handle, _ := json.Marshal(map[string]int{"index": 0})
	sampleAuth := NativeAuthorization{Handle: handle}
	sampleUsage := NativeUsage{InputTokens: 10, OutputTokens: 5}
	sampleReqs := []NativeProviderRequest{{CustomID: "one", Body: []byte(`{}`)}}

	if _, err := wrappedAuth.Authorize(sealedCtx, "owner", "/v1/chat/completions", []byte(`{}`), "tr-native-batch:x:0"); !errors.Is(err, errSealedNativeForbidden) {
		t.Fatalf("sealed Authorize err = %v, want %v", err, errSealedNativeForbidden)
	}
	if _, err := wrappedAuth.Settle(sealedCtx, sampleAuth, sampleUsage); !errors.Is(err, errSealedNativeForbidden) {
		t.Fatalf("sealed Settle err = %v, want %v", err, errSealedNativeForbidden)
	}
	if _, err := wrappedAuth.Refund(sealedCtx, sampleAuth, 502, "provider_error", time.Second); !errors.Is(err, errSealedNativeForbidden) {
		t.Fatalf("sealed Refund err = %v, want %v", err, errSealedNativeForbidden)
	}
	if _, err := wrappedProv.Submit(sealedCtx, "token-1", "/v1/chat/completions", "test/model", sampleReqs, false); !errors.Is(err, errSealedNativeForbidden) {
		t.Fatalf("sealed Submit err = %v, want %v", err, errSealedNativeForbidden)
	}

	if len(authDouble.authorized) != 0 || len(authDouble.settleCalls) != 0 || len(authDouble.refundCalls) != 0 {
		t.Fatalf("sealed operation reached native authorizer: auth=%v settle=%v refund=%v",
			authDouble.authorized, authDouble.settleCalls, authDouble.refundCalls)
	}
	if provDouble.submitCalls != 0 {
		t.Fatalf("sealed operation reached native provider Submit: calls=%d", provDouble.submitCalls)
	}

	// Control: an unsealed operation reaches both wrappers as before.
	gotAuth, err := wrappedAuth.Authorize(unsealedCtx, "owner", "/v1/chat/completions", []byte(`{}`), "tr-native-batch:x:0")
	if err != nil {
		t.Fatalf("unsealed Authorize: %v", err)
	}
	if _, err := wrappedAuth.Settle(unsealedCtx, gotAuth, sampleUsage); err != nil {
		t.Fatalf("unsealed Settle: %v", err)
	}
	if _, err := wrappedAuth.Refund(unsealedCtx, gotAuth, 502, "provider_error", time.Second); err != nil {
		t.Fatalf("unsealed Refund: %v", err)
	}
	if _, err := wrappedProv.Submit(unsealedCtx, "token-1", "/v1/chat/completions", "test/model", sampleReqs, false); err != nil {
		t.Fatalf("unsealed Submit: %v", err)
	}

	if len(authDouble.authorized) != 1 || len(authDouble.settleCalls) != 1 || len(authDouble.refundCalls) != 1 {
		t.Fatalf("unsealed operation did not reach native authorizer: auth=%v settle=%v refund=%v",
			authDouble.authorized, authDouble.settleCalls, authDouble.refundCalls)
	}
	if provDouble.submitCalls != 1 {
		t.Fatalf("unsealed Submit calls = %d, want 1", provDouble.submitCalls)
	}
}

type recordingKeyExecutor struct {
	gotKey      string
	gotBatchID  string
	gotIndex    int64
	gotSealedOK bool
}

func (e *recordingKeyExecutor) Execute(ctx context.Context, _, _ string, _ []byte, idempotencyKey string) (int, string, []byte, error) {
	e.gotKey = idempotencyKey
	e.gotBatchID, e.gotIndex, e.gotSealedOK = trustedrouter.SealedItem(ctx)
	return 200, "req_1", []byte(`{"id":"req_1"}`), nil
}

// TestBatchWorkerItemIdempotencyKeyFormat pins the worker's item idempotency
// key format (`tr-batch:<batch id>:<index>`) so a change to it is caught as a
// change to the first-launch design.
func TestBatchWorkerItemIdempotencyKeyFormat(t *testing.T) {
	exec := &recordingKeyExecutor{}
	service, err := New(Options{
		Store:        newFakeTimedStore(),
		Protector:    noCloudProtector{t},
		Keys:         allowKeys{"owner": true},
		Executor:     exec,
		WorkerID:     "key-format-test",
		PollInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("batch.New: %v", err)
	}

	ctx := sealedItemContext(t.Context(), nil, "batch_x", 3)
	status, _, _, _, err := service.invokeOnce(ctx, job{Batch: Batch{ID: "batch_x", Endpoint: "/v1/chat/completions"}}, "owner-hash", 3, []byte(`{}`))
	if err != nil {
		t.Fatalf("invokeOnce: %v", err)
	}
	if status != 200 {
		t.Fatalf("status = %d, want 200", status)
	}
	if exec.gotKey != "tr-batch:batch_x:3" {
		t.Fatalf("idempotency key = %q, want %q", exec.gotKey, "tr-batch:batch_x:3")
	}
	if !exec.gotSealedOK || exec.gotBatchID != "batch_x" || exec.gotIndex != 3 {
		t.Fatalf("SealedItem = (%q, %d, %v), want (batch_x, 3, true)", exec.gotBatchID, exec.gotIndex, exec.gotSealedOK)
	}
}
