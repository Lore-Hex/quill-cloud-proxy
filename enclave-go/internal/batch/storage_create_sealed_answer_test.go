package batch

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

// A repeat reports stored state outside its signed receipt. The first
// create's 202 still stands if permission ends before the handoff.
func TestRepeatedSealedCreateNeedsPermissionAtHandoff(t *testing.T) {
	f := newSealedFixture(t)
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	first := f.service.CreateSealedAnswer(t.Context(), "owner", body)
	if first.Err != nil || first.Status != http.StatusAccepted || first.Unheld != nil {
		t.Fatalf("first status = %d, err = %#v, unheld = %#v, want a signed 202", first.Status, first.Err, first.Unheld)
	}
	repeat := f.service.CreateSealedAnswer(t.Context(), "owner", body)
	if repeat.Err != nil || repeat.Status != http.StatusOK || !repeat.Held() {
		t.Fatalf("repeated status = %d, err = %#v, want a live 200", repeat.Status, repeat.Err)
	}
	var stored Batch
	if err := json.Unmarshal(repeat.Body, &stored); err != nil || stored.ID != batchInfo.ID || stored.Status != StatusValidating {
		t.Fatalf("repeated body = %q, want the stored job and its status", repeat.Body)
	}

	// The gateway waits for the connection's keep-alive setting between
	// preparing the answer and asking Held just before the write.
	f.clocks.advanceRunning(heldPermissionFor)
	if held := repeat.Held(); held || !isKeyUnavailable(0, repeat.Unheld) {
		t.Errorf("repeat after the wait: Held = %v, Unheld = %#v, want false and the key's answer", held, repeat.Unheld)
	}
	if !first.Held() {
		t.Error("the signed 202 did not stand after the wait")
	}
}

func TestSealedCreateAnswerNeedsTheRecordsEpochAtHandoff(t *testing.T) {
	for _, tc := range []struct {
		name    string
		damaged bool
		confirm bool
		status  int
		code    string
	}{
		{name: "stored job", status: http.StatusInternalServerError, code: "batch_state_invalid"},
		{name: "damaged manifest", damaged: true, status: http.StatusInternalServerError, code: "batch_state_invalid"},
		{name: "unconfirmed write", confirm: true, status: http.StatusServiceUnavailable, code: "batch_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			staggerPermissions(f, heldOtherEpoch, heldTestEpoch)
			if tc.confirm {
				f.store.beforePut = func(name string) error {
					if name == activeJobName(batchInfo.ID) {
						storeRecordUnderOtherEpoch(t, f, batchInfo)
						return errors.New("store: timeout")
					}
					return nil
				}
			} else {
				storeRecordUnderOtherEpoch(t, f, batchInfo)
				if tc.damaged {
					putUnseen(f.store, manifestObjectName(batchInfo.ID), []byte("not a manifest"))
				}
			}
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err == nil || answer.Err.Status != tc.status || answer.Err.Code != tc.code || !isKeyUnavailable(0, answer.Unheld) {
				t.Fatalf("answer = %#v with both permissions lasting, want %d %s", answer, tc.status, tc.code)
			}

			permissions := f.service.storage.marks.permissions
			running := permissions.clocks.Running
			reads := 0
			permissions.clocks.Running = func() time.Duration {
				reads++
				return running()
			}
			if held := answer.Held(); !held || reads != 1 {
				t.Fatalf("Held = %v, running clock read %d times, want one decision for both epochs", held, reads)
			}
			f.clocks.advance(25 * time.Minute)
			if permissions.has(heldOtherEpoch) || !permissions.has(heldTestEpoch) {
				t.Fatal("only the record's permission should have ended")
			}
			if answer.Held() {
				t.Error("the answer stood after the record's permission ended")
			}
		})
	}
}
