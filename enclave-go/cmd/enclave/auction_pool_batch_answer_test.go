package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
)

func preparedBatchAnswer(t *testing.T, prepared *batchapi.PreparedBatch) []byte {
	t.Helper()
	var wire bytes.Buffer
	if err := writePreparedBatch(context.Background(), &wire, prepared); err != nil {
		t.Fatalf("writePreparedBatch: %v", err)
	}
	response, err := http.ReadResponse(bufio.NewReader(&wire), nil)
	if err != nil {
		t.Fatalf("the answer is not an HTTP response: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("answer = %d, read error %v", response.StatusCode, err)
	}
	return body
}

// A finished pool batch's answer names its pool parameters and its order
// after everything an ordinary batch's answer holds, and an ordinary batch's
// answer has no such member: it is written as before.
func TestPreparedBatchAnswerCarriesThePoolBlockOnlyForAPoolBatch(t *testing.T) {
	finalized := int64(1700000100)
	batch := batchapi.Batch{
		ID:               "batch_0123456789abcdef0123456789abcdef",
		Object:           "batch",
		Endpoint:         "/v1/chat/completions",
		Model:            "test/model",
		CompletionWindow: "24h",
		Status:           "completed",
		CreatedAt:        1700000000,
		FinalizedAt:      &finalized,
	}
	const ordinaryWant = `{"id":"batch_0123456789abcdef0123456789abcdef","object":"batch","endpoint":"/v1/chat/completions","model":"test/model",` +
		`"completion_window":"24h","status":"completed","created_at":1700000000,"finalized_at":1700000100,` +
		`"request_counts":{"total":0,"completed":0,"failed":0},"usage":null,"results":[],"error":null}`
	ordinary := preparedBatchAnswer(t, &batchapi.PreparedBatch{Batch: batch})
	if string(ordinary) != ordinaryWant {
		t.Fatalf("an ordinary batch's answer changed:\n got %s\nwant %s", ordinary, ordinaryWant)
	}

	pooled := batch
	pooled.ID = "batch_pool_0123456789abcdef0123456789abcdef"
	pooled.Model = "professional"
	pooled.Pool = &batchapi.PoolInfo{
		MaxPrice:     "85%",
		FinishWithin: "4h",
		OnDeadline:   "spot",
		MinPrivacy:   "confidential",
		OrderID:      "pool_0123456789abcdef0123456789abcdef",
	}
	answer := preparedBatchAnswer(t, &batchapi.PreparedBatch{Batch: pooled})
	const poolWant = `,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_0123456789abcdef0123456789abcdef"}}`
	if !bytes.HasSuffix(answer, []byte(poolWant)) {
		t.Fatalf("a pool batch's answer does not end with its pool block:\n got %s\nwant the ending %s", answer, poolWant)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(answer, &decoded); err != nil {
		t.Fatalf("a pool batch's answer is not one JSON object: %v\n%s", err, answer)
	}
	if _, present := decoded["pool"]; !present || len(decoded) != 13 {
		t.Fatalf("a pool batch's answer has %d members, want the ordinary twelve and pool: %s", len(decoded), answer)
	}
}
