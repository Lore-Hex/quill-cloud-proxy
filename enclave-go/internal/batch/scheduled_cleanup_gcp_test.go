//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// The signed admission and protected bytes come from the real record helpers.
// This fixture supplies synthetic terminal facts independently of the store.
type cleanupFixture struct {
	*recordingScheduledStore
	f                         *scheduledSignedFixture
	evidence                  scheduledCleanupEvidence
	current                   func() error
	snapshot                  func() (scheduledCleanupEvidence, error)
	beforeDelete, afterDelete func() error
	admission, intent         string
}

func newCleanupFixture(t *testing.T) *cleanupFixture {
	t.Helper()
	f := newScheduledSignedFixture(t)
	e := scheduledCleanupEvidence{
		Identity: f.identity, Run: f.run, Committed: f.committed,
		Manifest: f.job.manifestHash, RecordDigest: f.pin.Digest,
		TerminalGeneration: 11, SummaryGeneration: 10,
		Terminal: [32]byte{2}, Summary: [32]byte{3}, Settlement: [32]byte{4},
	}
	c := &cleanupFixture{recordingScheduledStore: f.store, f: f, evidence: e,
		current:   testScheduledCurrentOK,
		admission: scheduledRecordName(f.job.batchID), intent: scheduledCleanupName(f.job.batchID)}
	c.snapshot = func() (scheduledCleanupEvidence, error) { return c.evidence, nil }
	return c
}

func (c *cleanupFixture) Delete(_ context.Context, name string, generation int64) error {
	c.deletes = append(c.deletes, name)
	if name != c.admission || generation != c.f.committed {
		return errors.New("unexpected deletion")
	}
	if c.beforeDelete != nil {
		if err := c.beforeDelete(); err != nil {
			return err
		}
	}
	if c.objects[name].Generation != generation {
		return ErrPrecondition
	}
	delete(c.objects, name)
	if c.afterDelete != nil {
		return c.afterDelete()
	}
	return nil
}

func (c *cleanupFixture) attempt(ctx context.Context, pin *loadrun.JobPin) ([32]byte, error) {
	// Start with an empty protector cache on every attempt.
	protector := &heldProtector{keys: c.f.reader.keys}
	return cleanupScheduledAdmission(ctx, c, protector, c.f.job, c.evidence, pin, c.current, c.snapshot)
}

func (c *cleanupFixture) refuse(t *testing.T, pin *loadrun.JobPin) {
	t.Helper()
	if got, err := c.attempt(testScheduledContext(t), pin); err == nil || got != ([32]byte{}) {
		t.Fatal("uncertain completion yielded a result")
	}
}

func (c *cleanupFixture) finish(t *testing.T, pin *loadrun.JobPin) [32]byte {
	t.Helper()
	got, err := c.attempt(testScheduledContext(t), pin)
	if err != nil || got == ([32]byte{}) {
		t.Fatal("cleanup failed", err)
	}
	return got
}

func TestScheduledCleanupDigest(t *testing.T) {
	c := newCleanupFixture(t)
	e := c.evidence
	e.Run.WorkDeadline = 1700086400
	e.RecordDigest = [32]byte{1}
	got, err := e.digest(c.f.job)
	// Independently encoded version one, including a historical deadline.
	if err != nil || hex.EncodeToString(got[:]) != "cd7d15f75fd4a58ed9749854074f52abdf0354afab9a8268ce3fbabc223d9781" {
		t.Fatal("unstable intent digest", err)
	}
}

func TestScheduledCleanupLostDelete(t *testing.T) {
	c := newCleanupFixture(t)
	c.afterDelete = func() error { return errors.New("lost reply") }
	c.refuse(t, &c.f.pin)
	if len(c.puts) != 1 || c.puts[0].name != c.intent || c.puts[0].condition.Generation != 0 ||
		len(c.deletes) != 1 || c.objects[c.admission].Generation != 0 {
		t.Fatal("did not commit a conditional deletion after one intent")
	}
	stored := c.objects[c.intent]
	got := c.finish(t, nil)
	plain, err := c.f.reader.open(testScheduledContext(t), c.f.job, c.intent, stored.Data)
	defer clear(plain)
	if err != nil || !bytes.Equal(plain, got[:]) || bytes.Contains(stored.Data, got[:]) || bytes.Contains(stored.Data, c.f.pin.Digest[:]) {
		t.Fatal("unexpected cleanup artifact")
	}
	if c.finish(t, &c.f.pin) != got || c.finish(t, nil) != got || len(c.puts) != 1 || len(c.deletes) != 1 || len(c.lists) != 0 {
		t.Fatal("replay changed the intent or repeated the deletion")
	}
}

func TestScheduledCleanupInterruptedBeforeDelete(t *testing.T) {
	for _, fail := range []string{"intent-reply", "delete-reply", "readback", "conflict"} {
		t.Run(fail, func(t *testing.T) {
			c := newCleanupFixture(t)
			switch fail {
			case "intent-reply", "readback", "conflict":
				c.onPut = func(_ context.Context, name string, data []byte, cond PutCondition) (StoredObject, error, bool) {
					if name != c.intent || cond.Generation != 0 {
						t.Fatal("unexpected intent condition")
					}
					c.storeDirect(name, data, 21)
					switch fail {
					case "intent-reply":
						return StoredObject{}, errors.New("lost reply"), true
					case "conflict":
						return StoredObject{}, ErrPrecondition, true
					default:
						return StoredObject{Name: name, Generation: 22}, nil, true
					}
				}
			case "delete-reply":
				c.beforeDelete = func() error { return errors.New("uncommitted") }
			}
			c.refuse(t, &c.f.pin)
			if c.objects[c.admission].Generation != c.f.committed || c.objects[c.intent].Generation <= 0 {
				t.Fatal("unexpected durable state")
			}
			n := len(c.deletes)
			if fail != "delete-reply" && n != 0 {
				t.Fatal("deleted before intent confirmation")
			}
			c.onPut = nil
			c.beforeDelete = nil
			c.refuse(t, nil)
			if len(c.deletes) != n {
				t.Fatal("cold reader deleted a live admission")
			}
			got := c.finish(t, &c.f.pin)
			if c.finish(t, nil) != got || len(c.puts) != 1 || len(c.deletes) != n+1 {
				t.Fatal("unexpected retry")
			}
		})
	}
}

func TestScheduledCleanupNoFirstWrite(t *testing.T) {
	for _, tc := range []string{"missing", "gone-during-seal", "unavailable", "wrong-generation", "altered-frame", "wrong-pin", "wrong-format", "unconfirmed", "no-pin", "uncertain-intent", "revoked", "changed-job"} {
		t.Run(tc, func(t *testing.T) {
			c := newCleanupFixture(t)
			pin := &c.f.pin
			switch tc {
			case "missing":
				delete(c.objects, c.admission)
			case "gone-during-seal":
				c.f.reader.keys.(*fakeHeldKeys).onWrap = func() { delete(c.objects, c.admission) }
			case "unavailable":
				c.onGet = func(context.Context, string) (StoredObject, error, bool) {
					return StoredObject{}, errors.New("unavailable"), true
				}
			case "wrong-generation":
				c.storeDirect(c.admission, c.f.protected, c.f.committed+1)
			case "altered-frame":
				other, err := c.f.reader.seal(c.f.job, c.admission, []byte("other"))
				if err != nil {
					t.Fatal(err)
				}
				c.storeDirect(c.admission, other, c.f.committed)
			case "wrong-pin":
				pin.Digest[0] ^= 1
			case "wrong-format":
				pin.Format = loadrun.RecordedOrdinary
			case "unconfirmed":
				c.snapshot = func() (scheduledCleanupEvidence, error) { return c.evidence, errors.New("unavailable") }
			case "no-pin":
				pin = nil
			case "uncertain-intent":
				c.onGet = func(_ context.Context, n string) (StoredObject, error, bool) {
					return StoredObject{Generation: 1}, ErrNotFound, n == c.intent
				}
			case "revoked":
				c.f.reader.keys.(*fakeHeldKeys).onUnwrap = func() { c.evidence.Settlement[0]++ }
			case "changed-job":
				c.f.reader.keys.(*fakeHeldKeys).onUnwrap = func() { c.f.job.seal.ResultKey[0]++ }
			}
			c.refuse(t, pin)
			if len(c.puts)+len(c.deletes) != 0 {
				t.Fatal("wrote without verified admission and evidence")
			}
		})
	}
}

// A valid alternate schedule or run must not turn the same signed pin into
// a cleanup intent for work other than the work recorded in the frame.
func TestScheduledCleanupOriginalAssignment(t *testing.T) {
	for name, change := range map[string]func(*scheduledCleanupEvidence){
		"run-generation": func(e *scheduledCleanupEvidence) { e.Run.Generation++ },
		"workspace":      func(e *scheduledCleanupEvidence) { e.Run.WorkspaceID = "other" },
		"deadline":       func(e *scheduledCleanupEvidence) { e.Run.WorkDeadline++ },
		"schedule":       func(e *scheduledCleanupEvidence) { e.Identity.Shape.MaxTokens++ },
		"slot":           func(e *scheduledCleanupEvidence) { e.Identity.Shape.Job = "s9" },
	} {
		t.Run(name, func(t *testing.T) {
			c := newCleanupFixture(t)
			change(&c.evidence)
			if !c.evidence.Identity.ValidManagedSchedule(c.evidence.Run) {
				t.Fatal("alternate assignment should be well-formed")
			}
			c.refuse(t, &c.f.pin)
			if len(c.puts) != 0 || len(c.deletes) != 0 || c.objects[c.admission].Generation != c.f.committed {
				t.Fatal("changed assignment modified the store")
			}
		})
	}
}

func TestScheduledCleanupColdObservation(t *testing.T) {
	for _, tc := range []string{"missing", "generation", "altered", "oversize", "wrong-name", "wrong-body", "trailing", "replaced", "reappeared", "ambiguous", "empty-data", "revoked", "changed-summary"} {
		t.Run(tc, func(t *testing.T) {
			c := newCleanupFixture(t)
			digest := c.finish(t, &c.f.pin)
			marker := c.objects[c.intent]
			switch tc {
			case "missing":
				delete(c.objects, c.intent)
			case "altered":
				marker.Data[0] ^= 1
			case "oversize":
				c.storeDirect(c.intent, make([]byte, 513), marker.Generation)
			case "wrong-name", "wrong-body", "trailing":
				name, plain := c.intent, digest[:]
				switch tc {
				case "wrong-name":
					name = c.admission
				case "wrong-body":
					plain[0] ^= 1
				default:
					plain = append(plain, 0)
				}
				data, err := c.f.reader.seal(c.f.job, name, plain)
				if err != nil {
					t.Fatal(err)
				}
				c.storeDirect(c.intent, data, marker.Generation)
			case "replaced":
				c.storeDirect(c.admission, c.f.protected, c.f.committed+1)
			default:
				missing := 0
				c.onGet = func(_ context.Context, name string) (StoredObject, error, bool) {
					if name == c.admission {
						missing++
						if missing == 2 {
							switch tc {
							case "generation":
								c.storeDirect(c.intent, marker.Data, marker.Generation+1)
							case "reappeared":
								c.storeDirect(c.admission, c.f.protected, c.f.committed+1)
							case "ambiguous":
								return StoredObject{}, fmt.Errorf("uncertain: %w", ErrNotFound), true
							case "empty-data":
								return StoredObject{Data: []byte{}}, ErrNotFound, true
							case "changed-summary":
								c.evidence.Summary[0]++
							}
						}
					}
					return StoredObject{}, nil, false
				}
				if tc == "revoked" {
					c.current = func() error {
						if missing >= 2 {
							return context.Canceled
						}
						return nil
					}
				}
			}
			c.refuse(t, nil)
			if len(c.puts) != 1 || len(c.deletes) != 1 {
				t.Fatal("cold retry changed storage")
			}
		})
	}
}

func TestScheduledCleanupReplacement(t *testing.T) {
	c := newCleanupFixture(t)
	c.beforeDelete = func() error {
		c.storeDirect(c.admission, c.f.protected, c.f.committed+1)
		return nil
	}
	c.refuse(t, &c.f.pin)
	c.refuse(t, &c.f.pin)
	c.refuse(t, nil)
	if len(c.deletes) != 1 || c.objects[c.admission].Generation != c.f.committed+1 {
		t.Fatal("removed the wrong generation")
	}
}

func TestScheduledCleanupChecks(t *testing.T) {
	for _, test := range []string{"plain", "canceled", "handoff", "terminal", "seal", "readback", "confirm", "lease-after-delete"} {
		t.Run(test, func(t *testing.T) {
			c := newCleanupFixture(t)
			ctx, cancel := context.WithCancel(testScheduledContext(t))
			defer cancel()
			switch test {
			case "plain":
				ctx = t.Context()
			case "canceled":
				cancel()
			case "handoff":
				ctx = sendcheck.With(ctx, func() error { return context.Canceled })
			case "terminal":
				c.snapshot = func() (scheduledCleanupEvidence, error) { cancel(); return c.evidence, nil }
			case "seal":
				c.f.reader.keys.(*fakeHeldKeys).onWrap = cancel
			case "readback", "confirm":
				n := 0
				c.onGet = func(_ context.Context, name string) (StoredObject, error, bool) {
					if name == c.intent {
						n++
						if (n == 2 && test == "readback") || (n == 3 && test == "confirm") {
							cancel()
						}
					}
					return StoredObject{}, nil, false
				}
			case "lease-after-delete":
				c.afterDelete = func() error { cancel(); return nil }
			}
			got, err := c.attempt(ctx, &c.f.pin)
			if err == nil || got != ([32]byte{}) {
				t.Fatal("lost permission appeared successful")
			}
			switch test {
			case "lease-after-delete":
				if len(c.deletes) != 1 {
					t.Fatal("deletion not exercised")
				}
			case "readback", "confirm":
				if len(c.puts) != 1 || len(c.deletes) != 0 {
					t.Fatal("incorrect intent boundary")
				}
			default:
				if len(c.puts)+len(c.deletes) != 0 {
					t.Fatal("mutation without permission")
				}
			}
		})
	}
}

func TestScheduledCleanupBoundEvidence(t *testing.T) {
	for name, change := range map[string]func(*scheduledCleanupEvidence){
		"owner":           func(e *scheduledCleanupEvidence) { e.Run.OwnerHash = "" },
		"batch":           func(e *scheduledCleanupEvidence) { e.Identity.BatchID = "" },
		"shape":           func(e *scheduledCleanupEvidence) { e.Identity.Shape.Job = "other" },
		"marker-overflow": func(e *scheduledCleanupEvidence) { e.Identity.Shape.TextBytes = 64 },
		"generation":      func(e *scheduledCleanupEvidence) { e.Committed = 0 },
		"deadline":        func(e *scheduledCleanupEvidence) { e.Run.WorkDeadline = 253402300800 },
		"manifest":        func(e *scheduledCleanupEvidence) { e.Manifest = [32]byte{} },
		"settlement":      func(e *scheduledCleanupEvidence) { e.Settlement = [32]byte{} },
		"run":             func(e *scheduledCleanupEvidence) { e.Run.Generation = 0 },
		"terminal":        func(e *scheduledCleanupEvidence) { e.TerminalGeneration = 0 },
		"summary":         func(e *scheduledCleanupEvidence) { e.SummaryGeneration = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			c := newCleanupFixture(t)
			change(&c.evidence)
			c.refuse(t, &c.f.pin)
			if len(c.gets)+len(c.puts)+len(c.deletes) != 0 {
				t.Fatal("I/O for invalid evidence")
			}
		})
	}
	t.Run("quantity-product", func(t *testing.T) {
		c := newCleanupFixture(t)
		c.f.job.manifest.Count = 11
		c.evidence.Identity.Quantity = 11
		c.evidence.Identity.Shape.TextBytes = 1 << 20
		c.refuse(t, &c.f.pin)
		if len(c.gets) != 0 {
			t.Fatal("oversize schedule read storage")
		}
	})
	for name, change := range map[string]func(*scheduledCleanupEvidence){
		"terminal-content":     func(e *scheduledCleanupEvidence) { e.Terminal[0]++ },
		"summary-content":      func(e *scheduledCleanupEvidence) { e.Summary[0]++ },
		"settlement-content":   func(e *scheduledCleanupEvidence) { e.Settlement[0]++ },
		"record":               func(e *scheduledCleanupEvidence) { e.RecordDigest[0]++ },
		"run-id":               func(e *scheduledCleanupEvidence) { e.Run.Generation++ },
		"run-end":              func(e *scheduledCleanupEvidence) { e.Run.WorkDeadline++ },
		"admission-generation": func(e *scheduledCleanupEvidence) { e.Committed++ },
		"terminal-generation":  func(e *scheduledCleanupEvidence) { e.TerminalGeneration++ },
		"summary-generation":   func(e *scheduledCleanupEvidence) { e.SummaryGeneration++ },
		"schedule":             func(e *scheduledCleanupEvidence) { e.Identity.Shape.MaxTokens++ },
	} {
		t.Run(name, func(t *testing.T) {
			c := newCleanupFixture(t)
			c.finish(t, &c.f.pin)
			change(&c.evidence)
			c.refuse(t, nil)
			if len(c.puts) != 1 || len(c.deletes) != 1 {
				t.Fatal("changed evidence led to a write")
			}
		})
	}
}
