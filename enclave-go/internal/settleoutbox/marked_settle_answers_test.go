package settleoutbox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func TestMarkedSettleOlderWireSweeperClassify(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "trustedrouter", "testdata", "marked_settle_answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var answers []struct {
		Row    string          `json:"row"`
		Mode   string          `json:"mode"`
		Name   string          `json:"name"`
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(raw, &answers); err != nil {
		t.Fatal(err)
	}

	type verdictExpect struct {
		outcome Outcome
		reason  string
	}
	want := map[string]verdictExpect{
		"finished_this_body_won/settled":      {OutcomeSettled, "settled"},
		"decided_otherwise/refunded":          {OutcomeSettled, "settled"},
		"decided_otherwise/released":          {OutcomeSettled, "settled"},
		"decided_otherwise/reaped_snapshot":   {OutcomeSettled, "settled"},
		"decided_otherwise/another_body_won":  {OutcomeSettled, "settled"},
		"no_durable_decision_yet/unavailable": {OutcomeRetry, "server_error"},
		"pending_never_given/accepted":        {OutcomeSettled, "settled"},
	}

	check := func(t *testing.T, status int, body json.RawMessage, exp verdictExpect) {
		t.Helper()
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(body)
		}))
		defer server.Close()
		client := trustedrouter.New(server.URL, "internal", server.Client())
		// Empty authorization_id keeps PostFrozenTerminal to one attempt (no retry loop).
		_, callErr := client.PostFrozenTerminal(t.Context(), trustedrouter.FrozenTerminal{
			Path: "/internal/gateway/settle",
			Body: []byte(`{}`),
		})
		server.Close()
		if got := calls.Load(); got != 1 {
			t.Fatalf("requests = %d, want 1", got)
		}
		got := classify(callErr)
		if got.outcome != exp.outcome || got.reason != exp.reason || got.senderRefused {
			t.Fatalf("classify = %+v, want outcome=%q reason=%q senderRefused=false", got, exp.outcome, exp.reason)
		}
	}

	seen := map[string]bool{}
	var conflictStatus int
	var conflictBody json.RawMessage
	for _, answer := range answers {
		if answer.Row == "decided_otherwise" && answer.Mode == "async_v1" && answer.Name == "conflict" {
			conflictStatus, conflictBody = answer.Status, answer.Body
		}
		if answer.Mode != "older_wire" {
			continue
		}
		key := answer.Row + "/" + answer.Name
		exp, ok := want[key]
		if !ok {
			t.Fatalf("older_wire entry %s has no expectation", key)
		}
		seen[key] = true
		t.Run(key, func(t *testing.T) {
			check(t, answer.Status, answer.Body, exp)
		})
	}
	for key := range want {
		if !seen[key] {
			t.Fatalf("expected older_wire entry %s missing from file", key)
		}
	}
	if conflictStatus != http.StatusConflict {
		t.Fatalf("missing 409 conflict entry in fixture")
	}
	t.Run("conflict_409_filed_dead", func(t *testing.T) {
		check(t, conflictStatus, conflictBody, verdictExpect{OutcomeDead, "retired_settlement_kind"})
	})
}
