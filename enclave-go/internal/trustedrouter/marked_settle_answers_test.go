package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
)

type markedSettleKey struct {
	row, mode, name string
}

func (k markedSettleKey) String() string {
	return k.row + "/" + k.mode + "/" + k.name
}

type markedSettleAnswer struct {
	Row        string          `json:"row"`
	Mode       string          `json:"mode"`
	Name       string          `json:"name"`
	Status     int             `json:"status"`
	Body       json.RawMessage `json:"body"`
	NeverGiven bool            `json:"never_given"`
}

type markedSettleExpect struct {
	status             int
	neverGiven         bool
	final              bool
	pending            bool
	settled            bool
	alreadySettled     bool
	outcome            string
	cost               int
	costKnown          bool
	retry              bool
	reason             string
	hard               bool
	retryable          bool
	syncRequiredReason string
	// whole is every field of a plain final answer.
	whole SettleResult
}

func loadMarkedSettleAnswers(t *testing.T) ([]markedSettleAnswer, map[markedSettleKey]markedSettleAnswer) {
	t.Helper()
	raw, err := os.ReadFile("testdata/marked_settle_answers.json")
	if err != nil {
		t.Fatal(err)
	}
	var answers []markedSettleAnswer
	if err := json.Unmarshal(raw, &answers); err != nil {
		t.Fatal(err)
	}
	byKey := make(map[markedSettleKey]markedSettleAnswer, len(answers))
	for _, answer := range answers {
		key := markedSettleKey{answer.Row, answer.Mode, answer.Name}
		if _, dup := byKey[key]; dup {
			t.Fatalf("duplicate golden entry %s", key)
		}
		byKey[key] = answer
	}
	return answers, byKey
}

func newSingleAnswerServer(t *testing.T, answer markedSettleAnswer, wantMode string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != settlePath {
			t.Errorf("got %s %s, want POST %s", r.Method, r.URL.Path, settlePath)
		}
		if got := r.Header.Get(asyncSettlementHeader); got != wantMode {
			t.Errorf("%s header = %q, want %q", asyncSettlementHeader, got, wantMode)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(answer.Status)
		_, _ = w.Write(answer.Body)
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func TestMarkedSettleGoldenAnswersClassify(t *testing.T) {
	answers, byKey := loadMarkedSettleAnswers(t)

	// authorize_v1.json (builder=false), matching scripts/generate_marked_settle_answers.py.
	auth := fixtureAuthorization(t, false)
	bindFixture(t, auth)
	asyncReq, err := buildAsyncSettlement(auth.async, fixtureUsage())
	if err != nil {
		t.Fatal(err)
	}
	asyncRaw, err := json.Marshal(asyncReq)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := billingv1.CanonicalHash(asyncReq.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	charge := asyncReq.Terminal.ChargeMicro
	legacyRaw, err := buildSettleBody(t.Context(), auth, fixtureUsage())
	if err != nil {
		t.Fatal(err)
	}

	thisBody := SettleResult{GenerationID: "gen-c7a73498dd8a5d59a705f482070c9e56", CostMicrodollars: 2, CostMicrodollarsKnown: true,
		Cost: 0.000002, InputTokens: 1, OutputTokens: 1, UsageType: "Credits", Model: "openai/billing-v1", Provider: "openai",
		Settled: true, FinalizationOutcome: "settled", Disposition: "finalized"}
	nothingCharged := SettleResult{CostMicrodollarsKnown: true, AlreadySettled: true, FinalizationOutcome: "refunded",
		Disposition: "already_finalized"}
	reaped := SettleResult{GenerationID: "gen-c7a73498dd8a5d59a705f482070c9e56", CostMicrodollars: 1, CostMicrodollarsKnown: true,
		Cost: 0.000001, InputTokens: 1, UsageType: "Credits", Model: "openai/billing-v1", Provider: "openai",
		Settled: true, AlreadySettled: true, FinalizationOutcome: "reaped_snapshot", Disposition: "reaped_snapshot"}
	anotherBody := SettleResult{GenerationID: "gen-c7a73498dd8a5d59a705f482070c9e56", CostMicrodollars: 5, CostMicrodollarsKnown: true,
		Cost: 0.000005, InputTokens: 3, OutputTokens: 2, UsageType: "Credits", Model: "openai/billing-v1", Provider: "openai",
		Settled: true, AlreadySettled: true, FinalizationOutcome: "settled", Disposition: "already_finalized"}

	// Expectations taken directly from docs/design/fast-admission-terminals.md section 4.2.
	want := map[markedSettleKey]markedSettleExpect{
		{"finished_this_body_won", "async_v1", "settled_duplicate"}: {
			status: 200, final: true, settled: true, alreadySettled: true, outcome: "settled", cost: 2, costKnown: true,
		},
		{"finished_this_body_won", "sync", "settled"}: {
			status: 200, final: true, whole: thisBody,
		},
		{"finished_this_body_won", "older_wire", "settled"}: {
			status: 200, final: true, whole: thisBody,
		},
		{"decided_otherwise", "async_v1", "conflict"}: {
			status: 409, final: false, retry: false, reason: "conflict",
		},
		{"decided_otherwise", "sync", "refunded"}: {
			status: 200, final: true, whole: nothingCharged,
		},
		{"decided_otherwise", "sync", "released"}: {
			status: 200, final: true, whole: nothingCharged,
		},
		{"decided_otherwise", "sync", "reaped_snapshot"}: {
			status: 200, final: true, whole: reaped,
		},
		{"decided_otherwise", "sync", "another_body_won"}: {
			status: 200, final: true, whole: anotherBody,
		},
		{"decided_otherwise", "older_wire", "refunded"}: {
			status: 200, final: true, whole: nothingCharged,
		},
		{"decided_otherwise", "older_wire", "released"}: {
			status: 200, final: true, whole: nothingCharged,
		},
		{"decided_otherwise", "older_wire", "reaped_snapshot"}: {
			status: 200, final: true, whole: reaped,
		},
		{"decided_otherwise", "older_wire", "another_body_won"}: {
			status: 200, final: true, whole: anotherBody,
		},
		{"no_durable_decision_yet", "async_v1", "sync_required"}: {
			status: 200, final: false, retry: false, reason: "sync_required", syncRequiredReason: "admission_stale",
		},
		{"no_durable_decision_yet", "sync", "unavailable"}: {
			status: 503, final: false, hard: true,
		},
		{"no_durable_decision_yet", "older_wire", "unavailable"}: {
			status: 503, final: false, retryable: true,
		},
		{"ticket_refused_epoch_or_region", "async_v1", "unauthorized"}: {
			status: 401, final: false, retry: true, reason: "unknown",
		},
		{"ticket_refused_signature_or_binding", "async_v1", "unauthorized"}: {
			status: 401, final: false, retry: true, reason: "unknown",
		},
		{"ticket_refused_signature_or_binding", "sync", "unauthorized"}: {
			status: 401, final: false, hard: false,
		},
		{"pending_never_given", "async_v1", "accepted"}: {
			status: 202, neverGiven: true, final: true, pending: true, cost: 2, costKnown: true,
		},
		{"pending_never_given", "sync", "accepted"}: {
			status: 202, neverGiven: true, final: false, hard: false,
		},
		{"pending_never_given", "older_wire", "accepted"}: {
			status: 202, neverGiven: true, final: true,
		},
	}

	seen := make(map[markedSettleKey]bool, len(answers))
	for _, answer := range answers {
		key := markedSettleKey{answer.Row, answer.Mode, answer.Name}
		exp, ok := want[key]
		if !ok {
			t.Fatalf("golden entry %s has no expectation", key)
		}
		seen[key] = true
		t.Run(key.String(), func(t *testing.T) {
			if answer.Status != exp.status {
				t.Fatalf("status = %d, want %d", answer.Status, exp.status)
			}
			if answer.NeverGiven != exp.neverGiven {
				t.Fatalf("never_given = %t, want %t", answer.NeverGiven, exp.neverGiven)
			}
			switch answer.Mode {
			case "async_v1":
				server, calls := newSingleAnswerServer(t, answer, "async-v1")
				c := New(server.URL, "internal", server.Client())
				ctx := context.WithValue(t.Context(), asyncModeKey{}, "async-v1")
				result, retry, reason := c.asyncSettlementAttempt(ctx, 0, asyncRaw, hash, charge, auth)
				if got := calls.Load(); got != 1 {
					t.Fatalf("requests = %d, want 1", got)
				}
				if exp.final {
					if result == nil || retry || reason != "" {
						t.Fatalf("got result=%+v retry=%t reason=%q, want final", result, retry, reason)
					}
					if exp.pending {
						p := result.TrustedRouterSettlement
						if p == nil || p.V != 1 || p.SettlementID != auth.AuthorizationID+".settle" ||
							p.SettlementStatus != "pending" || int(p.CostMicrodollars) != exp.cost ||
							p.StatusURL != auth.SettlementStatusURL || p.PollAfterMS != 1000 {
							t.Fatalf("pending = %+v", p)
						}
						if result.Settled || result.AlreadySettled || !result.HasCost() || result.CostMicrodollars != exp.cost {
							t.Fatalf("result = %+v", result)
						}
					} else {
						if result.TrustedRouterSettlement != nil || result.Settled != exp.settled ||
							result.AlreadySettled != exp.alreadySettled || result.FinalizationOutcome != exp.outcome ||
							result.HasCost() != exp.costKnown || result.CostMicrodollars != exp.cost {
							t.Fatalf("result = %+v, want %+v", result, exp)
						}
					}
				} else {
					if result != nil || retry != exp.retry || reason != exp.reason {
						t.Fatalf("got result=%+v retry=%t reason=%q, want nil retry=%t reason=%q",
							result, retry, reason, exp.retry, exp.reason)
					}
					if exp.syncRequiredReason != "" {
						var body struct {
							Data struct {
								Reason string `json:"reason"`
							} `json:"data"`
						}
						if err := json.Unmarshal(answer.Body, &body); err != nil {
							t.Fatal(err)
						}
						if got := asyncReason(body.Data.Reason); got != exp.syncRequiredReason {
							t.Fatalf("asyncReason(%q) = %q, want %q", body.Data.Reason, got, exp.syncRequiredReason)
						}
					}
				}
			case "sync":
				server, calls := newSingleAnswerServer(t, answer, "sync")
				c := New(server.URL, "internal", server.Client())
				ctx := context.WithValue(t.Context(), asyncModeKey{}, "sync")
				result, hard, err := c.snapshotSyncAttempt(ctx, 0, asyncRaw, hash, charge, auth)
				if got := calls.Load(); got != 1 {
					t.Fatalf("requests = %d, want 1", got)
				}
				if exp.final {
					if err != nil || hard || result == nil {
						t.Fatalf("got result=%+v hard=%t err=%v, want final", result, hard, err)
					}
					if *result != exp.whole {
						t.Fatalf("result = %+v, want %+v", *result, exp.whole)
					}
				} else if result != nil || err == nil || hard != exp.hard {
					t.Fatalf("got result=%+v hard=%t err=%v, want nil hard=%t err!=nil", result, hard, err, exp.hard)
				}
			case "older_wire":
				server, calls := newSingleAnswerServer(t, answer, "")
				c := New(server.URL, "internal", server.Client())
				var decoded struct {
					Data SettleResult `json:"data"`
				}
				_, err := c.postJSONBytesWithBootAuthAtEndpoint(t.Context(), settlePath, legacyRaw, &decoded, 0, "")
				if got := calls.Load(); got != 1 {
					t.Fatalf("requests = %d, want 1", got)
				}
				if exp.final {
					if err != nil {
						t.Fatalf("err = %v, want nil", err)
					}
					if decoded.Data != exp.whole {
						t.Fatalf("result = %+v, want %+v", decoded.Data, exp.whole)
					}
				} else {
					if err == nil {
						t.Fatal("err = nil, want error")
					}
					var controlErr *ControlPlaneError
					if !errors.As(err, &controlErr) || controlErr.StatusCode != answer.Status {
						t.Fatalf("err = %v, want ControlPlaneError status %d", err, answer.Status)
					}
					if got := retryableSettlementError(err); got != exp.retryable {
						t.Fatalf("retryableSettlementError = %t, want %t", got, exp.retryable)
					}
				}
			default:
				t.Fatalf("unknown mode %q", answer.Mode)
			}
		})
	}
	for key := range want {
		if !seen[key] {
			t.Fatalf("expected golden entry %s missing from file", key)
		}
	}

	otherHash := strings.Repeat("0", 64)
	if otherHash == hash {
		t.Fatal("otherHash collided with fixture hash")
	}

	t.Run("duplicate_wrong_hash_rejected", func(t *testing.T) {
		dup := byKey[markedSettleKey{"finished_this_body_won", "async_v1", "settled_duplicate"}]
		server, _ := newSingleAnswerServer(t, dup, "async-v1")
		c := New(server.URL, "internal", server.Client())
		ctx := context.WithValue(t.Context(), asyncModeKey{}, "async-v1")
		if result, retry, reason := c.asyncSettlementAttempt(ctx, 0, asyncRaw, otherHash, charge, auth); result != nil || !retry || reason != "unknown" {
			t.Fatalf("asyncSettlementAttempt = (%+v, %t, %q), want (nil, true, unknown)", result, retry, reason)
		}
		syncServer, _ := newSingleAnswerServer(t, dup, "sync")
		sc := New(syncServer.URL, "internal", syncServer.Client())
		sctx := context.WithValue(t.Context(), asyncModeKey{}, "sync")
		if result, hard, err := sc.snapshotSyncAttempt(sctx, 0, asyncRaw, otherHash, charge, auth); result != nil || hard || err == nil {
			t.Fatalf("snapshotSyncAttempt = (%+v, %t, %v), want soft error", result, hard, err)
		}
	})

	t.Run("pending_202_wrong_hash_rejected", func(t *testing.T) {
		pending := byKey[markedSettleKey{"pending_never_given", "async_v1", "accepted"}]
		server, _ := newSingleAnswerServer(t, pending, "async-v1")
		c := New(server.URL, "internal", server.Client())
		ctx := context.WithValue(t.Context(), asyncModeKey{}, "async-v1")
		if result, retry, reason := c.asyncSettlementAttempt(ctx, 0, asyncRaw, otherHash, charge, auth); result != nil || !retry || reason != "unknown" {
			t.Fatalf("asyncSettlementAttempt = (%+v, %t, %q), want (nil, true, unknown)", result, retry, reason)
		}
	})

	t.Run("plain_settle_rejected_on_async_v1", func(t *testing.T) {
		plain := byKey[markedSettleKey{"finished_this_body_won", "sync", "settled"}]
		server, _ := newSingleAnswerServer(t, plain, "async-v1")
		c := New(server.URL, "internal", server.Client())
		ctx := context.WithValue(t.Context(), asyncModeKey{}, "async-v1")
		if result, retry, reason := c.asyncSettlementAttempt(ctx, 0, asyncRaw, hash, charge, auth); result != nil || !retry || reason != "unknown" {
			t.Fatalf("asyncSettlementAttempt = (%+v, %t, %q), want (nil, true, unknown)", result, retry, reason)
		}
	})
}

func TestMarkedSettleWholeSettleFlows(t *testing.T) {
	_, byKey := loadMarkedSettleAnswers(t)

	t.Run("conflict_then_sync_decided", func(t *testing.T) {
		sequence := []markedSettleAnswer{
			byKey[markedSettleKey{"decided_otherwise", "async_v1", "conflict"}],
			byKey[markedSettleKey{"decided_otherwise", "sync", "another_body_won"}],
		}
		var mu sync.Mutex
		var modes []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			idx := len(modes)
			modes = append(modes, r.Header.Get(asyncSettlementHeader))
			mu.Unlock()
			if idx >= len(sequence) {
				t.Errorf("unexpected post %d", idx+1)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(sequence[idx].Status)
			_, _ = w.Write(sequence[idx].Body)
		}))
		defer server.Close()

		auth := fixtureAuthorization(t, false)
		c := bindFixture(t, auth)
		c.baseURLs = []string{server.URL}
		c.httpc = server.Client()
		auth.pinControlPlaneEndpoint(0)

		result, err := c.Settle(t.Context(), auth, fixtureUsage())
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(modes, []string{"async-v1", "sync"}) {
			t.Fatalf("modes = %v, want [async-v1 sync]", modes)
		}
		if result == nil || !result.Settled || !result.AlreadySettled ||
			result.FinalizationOutcome != "settled" || !result.HasCost() ||
			result.CostMicrodollars != 5 || result.TrustedRouterSettlement != nil {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("sync_required_then_503_then_older_wire", func(t *testing.T) {
		// Run in a synctest bubble with an in-memory round tripper so snapshot
		// sync's retry backoffs advance on virtual time with no real wait.
		synctest.Test(t, func(t *testing.T) {
			unavailable := byKey[markedSettleKey{"no_durable_decision_yet", "sync", "unavailable"}]
			sequence := []markedSettleAnswer{
				byKey[markedSettleKey{"no_durable_decision_yet", "async_v1", "sync_required"}],
				unavailable,
				unavailable,
				unavailable,
				byKey[markedSettleKey{"finished_this_body_won", "older_wire", "settled"}],
			}
			var mu sync.Mutex
			var modes []string
			var bodies []map[string]any
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read body: %v", err)
				}
				var decoded map[string]any
				if err := json.Unmarshal(raw, &decoded); err != nil {
					t.Errorf("unmarshal body: %v", err)
				}
				mu.Lock()
				idx := len(modes)
				modes = append(modes, r.Header.Get(asyncSettlementHeader))
				bodies = append(bodies, decoded)
				mu.Unlock()
				if idx >= len(sequence) {
					t.Errorf("unexpected post %d", idx+1)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(sequence[idx].Status)
				_, _ = w.Write(sequence[idx].Body)
			})

			auth := fixtureAuthorization(t, false)
			c := bindFixture(t, auth)
			c.baseURLs = []string{"http://control-plane.invalid"}
			c.httpc = &http.Client{Transport: asyncRoundTripper(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, r)
				return rec.Result(), nil
			})}
			auth.pinControlPlaneEndpoint(0)

			result, err := c.Settle(t.Context(), auth, fixtureUsage())
			if err != nil {
				t.Fatal(err)
			}
			wantModes := []string{"async-v1", "sync", "sync", "sync", ""}
			if !reflect.DeepEqual(modes, wantModes) {
				t.Fatalf("modes = %v, want %v", modes, wantModes)
			}
			for i := 0; i < 4; i++ {
				if _, hasTicket := bodies[i]["settlement_ticket"]; !hasTicket {
					t.Fatalf("post %d missing settlement_ticket", i+1)
				}
			}
			if _, hasTicket := bodies[4]["settlement_ticket"]; hasTicket {
				t.Fatal("final older-wire post carried settlement_ticket")
			}
			if result == nil || !result.Settled || result.AlreadySettled ||
				result.FinalizationOutcome != "settled" || !result.HasCost() ||
				result.CostMicrodollars != 2 || result.TrustedRouterSettlement != nil {
				t.Fatalf("result = %+v", result)
			}
		})
	})
}
