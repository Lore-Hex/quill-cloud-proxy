package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func createPutAnswer(t *testing.T, status int) error {
	t.Helper()
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Query().Get("ifGenerationMatch") != "0" {
			t.Fatal("write was not create-only")
		}
		return jsonResponse(status, "no metadata"), nil
	})}
	gcs := NewGCSStoreForTest("bucket", client, fixedAccessToken("test"))
	_, err := gcs.Put(t.Context(), "record", nil, PutCondition{Generation: 0})
	if err == nil {
		t.Fatalf("unexpected success for %d", status)
	}
	return err
}

// The fake store records the attempted names, including a write that did
// not land, and the generations that each successful write received.
func TestHeldCreateBeforeRecord(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, tc := range []struct {
			name        string
			puts, known int
		}{
			{"manifest seal", 0, 0},
			{"manifest write", 1, 0},
			{"manifest answer lost", 1, 0},
			{"input seal", 1, 1},
			{"input write", 2, 1},
			{"input answer lost", 2, 1},
			{"record MAC", 2, 2},
			{"record refused", 3, 2},
			{"record throttled", 3, 2},
		} {
			t.Run(shadowTestKindName(pool)+"/"+tc.name, func(t *testing.T) {
				f := newHeldCreator(t)
				base := f.timed.next
				failed := errors.New("failed")
				switch tc.name {
				case "manifest seal":
					f.keys.wrapErr = failed
				case "input seal":
					f.keys.afterOp = func() { f.keys.wrapErr = failed }
				case "record MAC":
					f.keys.macErr = failed
				case "manifest answer lost", "input answer lost":
					f.timed.afterPut = func(string) error {
						if len(f.timed.puts) == tc.puts {
							return failed
						}
						return nil
					}
				default:
					f.timed.beforePut = func(string) error {
						if len(f.timed.puts) != tc.puts {
							return nil
						}
						switch tc.name {
						case "record refused":
							return createPutAnswer(t, 403)
						case "record throttled":
							return createPutAnswer(t, 429)
						}
						return failed
					}
				}
				b, e := f.service.Create(t.Context(), "sk-tr-owner", createBody(pool))
				if b != nil || e == nil || e.Status != 503 || e.Code != "batch_unavailable" || strings.Contains(e.Message, "batch_") {
					t.Fatalf("batch %v, error %#v", b, e)
				}
				if len(f.timed.puts) != tc.puts || f.orders.totalCalls() != 0 || len(f.service.wake) != 0 {
					t.Fatalf("puts %v, book %d, wake %d", f.timed.puts, f.orders.totalCalls(), len(f.service.wake))
				}
				var want []string
				for i := tc.known; i > 0; i-- {
					want = append(want, fmt.Sprintf("%s@%d", f.timed.puts[i-1], base+int64(i)))
				}
				if !slices.Equal(f.timed.deletes, want) {
					t.Fatalf("cleanup %v, want %v", f.timed.deletes, want)
				}
			})
		}
	}
}

// firstRecordStore controls when the first active write lands and what
// the creator can see when it looks for it.
type firstRecordStore struct {
	*fakeTimedStore
	write func(context.Context, string, []byte) error
}

func (s firstRecordStore) Put(ctx context.Context, name string, data []byte, c PutCondition) (StoredObject, error) {
	if _, ok := recordBatchID(name); ok && c.Generation == 0 {
		return StoredObject{}, s.write(ctx, name, data)
	}
	return s.fakeTimedStore.Put(ctx, name, data, c)
}

func TestHeldCreateRecordOutcome(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, tc := range []struct {
			name    string
			status  int
			confirm bool
		}{
			{"missing", 503, false}, {"lands later", 503, false},
			{"conflict", 409, false}, {"precondition", 412, false}, {"bad metadata", 200, false},
			{"as sent", 503, true}, {"as sent on conflict", 412, true},
			{"joined refusal", 403, true}, {"joined throttling", 429, true},
			{"wrapped refusal", 403, false}, {"wrapped throttling", 429, false},
			{"later state", 503, true}, {"finished", 503, true}, {"active unreadable and finished", 503, true},
			{"bad MAC", 503, false}, {"active copied to finished", 503, false},
			{"different manifest", 503, false}, {"wrong copies", 503, false}, {"old format", 503, false},
		} {
			t.Run(shadowTestKindName(pool)+"/"+tc.name, func(t *testing.T) {
				f := newHeldCreator(t)
				var id string
				var late func()
				write := func(ctx context.Context, name string, data []byte) error {
					h := storageFrom(ctx).job
					id = h.batchID
					if name != activeName(id) {
						t.Fatal("wrong record name")
					}
					answer := createPutAnswer(t, tc.status)
					switch tc.name {
					case "missing", "conflict", "precondition", "bad metadata":
						return answer
					case "lands later":
						late = func() { f.put(t, name, data) }
						return answer
					case "wrapped refusal", "wrapped throttling":
						late = func() { f.put(t, name, data) }
						return fmt.Errorf("uncertain write: %w", answer)
					case "joined refusal", "joined throttling":
						answer = errors.Join(answer, errors.New("uncertain write"))
					case "as sent", "as sent on conflict":
						// The exact envelope itself is evidence of this write.
						f.keys.macErr = errors.New("MAC unavailable on read")
					case "active copied to finished":
						name = finishedName(id)
					case "bad MAC":
						env, _ := format3.ParseEnvelope(data)
						env.MAC[0] ^= 1
						data, _ = env.Encode()
					case "old format":
						env, _ := format3.ParseEnvelope(data)
						data = env.Record
					default:
						env, _ := format3.ParseEnvelope(data)
						var record map[string]any
						if err := json.Unmarshal(env.Record, &record); err != nil {
							t.Fatal(err)
						}
						record["lease_owner"] = "worker"
						switch tc.name {
						case "finished", "active unreadable and finished":
							name = finishedName(id)
							record["status"] = StatusCompleted
							if tc.name == "active unreadable and finished" {
								f.timed.beforeGet = func(_ context.Context, n string) error {
									if n == activeName(id) {
										return errors.New("read failed")
									}
									return nil
								}
							}
						case "wrong copies":
							record["model"] = "another"
						case "different manifest":
							other := h.manifest
							other.CreatedAt++
							other.DeadlineBound++
							record["created_at"] = other.CreatedAt
							record["expires_at"] = other.DeadlineBound
							manifest, next, err := f.service.storage.protector.sealManifest(other, shadowManifestName(id))
							if err != nil {
								t.Fatal(err)
							}
							f.put(t, shadowManifestName(id), manifest)
							h = next
						}
						plain, err := json.Marshal(record)
						if err != nil {
							t.Fatal(err)
						}
						data, err = f.service.storage.protector.sealRecord(h, name, plain)
						if err != nil {
							t.Fatal(err)
						}
					}
					f.put(t, name, data)
					return answer
				}
				f.service.store = firstRecordStore{f.timed, write}
				b, e := f.service.Create(t.Context(), "sk-tr-owner", createBody(pool))
				if id == "" {
					t.Fatal("no attempt")
				}
				if tc.confirm && !pool {
					if b == nil || b.ID != id || e != nil || len(f.service.wake) != 1 {
						t.Fatalf("unconfirmed %v %#v", b, e)
					}
				} else if b != nil || e == nil || e.Status != 503 || !strings.Contains(e.Message, id) || len(f.service.wake) != 0 {
					t.Fatalf("unexpected outcome %v %#v", b, e)
				}
				if len(f.timed.deletes) != 0 || f.orders.totalCalls() != 0 {
					t.Fatalf("cleanup %v, book calls %d", f.timed.deletes, f.orders.totalCalls())
				}
				if late != nil {
					f.service.store = f.timed
					late()
					if pool {
						sweepHeldCreate(t, f, id)
					} else {
						f.run(t, &Batch{ID: id}, false)
					}
				}
			})
		}
	}
}

// The registering record may land after a 503 without any orders/register
// call. A fresh worker can still read, claim and settle it by generation.
func sweepHeldCreate(t *testing.T, f *shadowFixture, id string) {
	t.Helper()
	g := createInstance(t, f.timed, StorageModeOff, "sweeper")
	g.clock.Advance(defaultAuctionSweepGrace + time.Second)
	g.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return nil, &trustedrouter.ControlPlaneError{StatusCode: 404, Type: auctionOrderNotFoundType}
	}
	runAuctionTickAndWait(t.Context(), g.service)
	if _, ok := g.timed.object(activeName(id)); ok {
		t.Fatal("sweep left registering record")
	}
	if _, ok := g.timed.object(inputName(id)); ok {
		t.Fatal("sweep left input")
	}
	if len(g.orders.registerReqs) != 0 || len(g.orders.cancelReqs) != 1 || len(g.orders.statusReqs) != 1 ||
		g.orders.cancelReqs[0].OrderID != auctionOrderIDForBatch(id) || g.orders.statusReqs[0].OrderID != auctionOrderIDForBatch(id) {
		t.Fatalf("wrong sweep for %s", id)
	}
}

func TestHeldCreateRegistration(t *testing.T) {
	for _, tc := range []string{"at bound", "too late", "rejected", "leased before rejection", "unanswered", "seal window ends", "write unconfirmed", "write answer lost", "record replaced"} {
		t.Run(tc, func(t *testing.T) {
			f := newHeldCreator(t)
			var id string
			var gen int64
			f.orders.registerFn = func(ctx context.Context, r trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				id = r.BatchID
				if r.OrderID != auctionOrderIDForBatch(id) || r.APIKeyLookupHash != trustedrouter.LookupHash("sk-tr-owner") || r.LifetimeSeconds != 4*3600 || len(r.Requests) != 2 {
					t.Fatal("wrong request")
				}
				if storageFrom(ctx) == nil || storageFrom(ctx).clear == nil || storageCheck(ctx) != nil {
					t.Fatal("registration sent without clearance")
				}
				stored, err := f.timed.Get(ctx, activeName(id))
				if err != nil {
					t.Fatal(err)
				}
				gen = stored.Generation
				j, err := f.service.loadAuctionJob(ctx, stored, "")
				if err != nil || j.storage == nil || j.State != auctionStateRegistering || j.OrderID != r.OrderID {
					t.Fatal("registration before a verified registering record")
				}
				m, _ := f.manifestOf(t, id)
				expires := time.Unix(m.DeadlineBound, 0).UTC()
				switch tc {
				case "too late":
					expires = expires.Add(time.Nanosecond)
				case "rejected", "leased before rejection":
					if tc == "leased before rejection" {
						f.put(t, activeName(id), stored.Data)
					}
					return &trustedrouter.AuctionOrderRegisterResult{OrderID: r.OrderID, Status: "rejected"}, nil
				case "unanswered":
					return nil, errors.New("no answer")
				case "seal window ends":
					f.keys.change(heldTestEpoch, func(e *HeldEpoch) { e.SealNotAfter = f.clock.Now().Unix() })
				case "write unconfirmed":
					f.timed.beforePut = func(string) error { return errors.New("no answer") }
				case "write answer lost", "record replaced":
					f.timed.afterPut = func(name string) error {
						f.timed.afterPut = nil
						if tc == "record replaced" {
							env, _ := format3.ParseEnvelope(f.object(t, name))
							f.put(t, name, bytes.Clone(env.Record))
						}
						return errors.New("no answer")
					}
				}
				return &trustedrouter.AuctionOrderRegisterResult{OrderID: r.OrderID, Status: "new", WorkspaceID: "buyer", ExpiresAt: expires.Format(time.RFC3339Nano)}, nil
			}
			b, e := f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if id == "" || len(f.orders.registerReqs) != 1 {
				t.Fatal("no unique registration")
			}
			switch tc {
			case "leased before rejection":
				if b != nil || e == nil || e.Status != 402 || len(f.jobObjects(id)) != 3 ||
					!slices.Equal(f.timed.deletes, []string{fmt.Sprintf("%s@%d", activeName(id), gen)}) {
					t.Fatal("cleanup reached the artifacts after the record changed")
				}
			case "rejected":
				if b != nil || e == nil || e.Status != 402 || len(f.jobObjects(id)) != 0 {
					t.Fatalf("rejection %#v, objects %v", e, f.jobObjects(id))
				}
				want := []string{fmt.Sprintf("%s@%d", activeName(id), gen), fmt.Sprintf("%s@%d", inputName(id), gen-1), fmt.Sprintf("%s@%d", shadowManifestName(id), gen-2)}
				if !slices.Equal(f.timed.deletes, want) {
					t.Fatalf("cleanup %v", f.timed.deletes)
				}
			case "too late", "unanswered", "write unconfirmed", "record replaced":
				if b != nil || e == nil || e.Status != 503 || e.Code != "pool_unavailable" || len(f.orders.cancelReqs) != 1 || f.orders.cancelReqs[0].OrderID != auctionOrderIDForBatch(id) || len(f.timed.deletes) != 0 {
					t.Fatalf("registration %#v, cancel count %d, deletes %v", e, len(f.orders.cancelReqs), f.timed.deletes)
				}
				if tc == "write unconfirmed" || tc == "record replaced" {
					if !strings.Contains(e.Message, id) {
						t.Fatal("missing id")
					}
					if tc == "record replaced" {
						if _, ok := format3.ParseEnvelope(f.object(t, activeName(id))); ok {
							t.Fatal("replacement rewritten")
						}
					}
				} else if len(f.timed.puts) != 3 {
					t.Fatal("rewritten after unknown registration")
				}
			default:
				if b == nil || e != nil || len(f.orders.cancelReqs) != 0 {
					t.Fatalf("registration %#v", e)
				}
				stored, _ := f.timed.Get(t.Context(), activeName(id))
				j, err := f.service.loadAuctionJob(t.Context(), stored, "")
				if err != nil || j.storage == nil || j.State != auctionStateRegistered || j.ExpiresAt != j.storage.job.manifest.DeadlineBound {
					t.Fatal("registration did not verify")
				}
			}
		})
	}
}

// A permission can end in the MAC operation itself. No record is attempted
// on its return and cleanup may not alter an object without permission.
func TestHeldCreatePermissionEndsAtMAC(t *testing.T) {
	for _, pool := range []bool{false, true} {
		f := newHeldCreator(t)
		f.keys.onMAC = func() {
			f.keys.afterOp = func() { f.clocks.advanceRunning(heldPermissionFor) }
		}
		b, e := f.service.Create(t.Context(), "sk-tr-owner", createBody(pool))
		if b != nil || e == nil || e.Status != 503 || len(f.timed.puts) != 2 || len(f.timed.deletes) != 0 || f.orders.totalCalls() != 0 {
			t.Fatalf("after permission ended: %v, %#v, writes %v, deletes %v", b, e, f.timed.puts, f.timed.deletes)
		}
	}
}

func TestHeldCreateRegistrationClearance(t *testing.T) {
	for _, cause := range []string{"read failed", "look too old", "permission ended"} {
		t.Run(cause, func(t *testing.T) {
			f := newHeldCreator(t)
			f.timed.beforeGet = func(_ context.Context, name string) error {
				id, ok := recordBatchID(f.timed.puts[2])
				if !ok || name != lostMarkerName(id) {
					t.Fatalf("unexpected look at %s", name)
				}
				switch cause {
				case "read failed":
					return errors.New("read failed")
				case "look too old":
					f.clocks.advanceRunning(heldClearFor + time.Second)
				case "permission ended":
					f.clocks.advanceRunning(heldPermissionFor)
				}
				return nil
			}
			b, e := f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if b != nil || e == nil || e.Status != 503 || len(f.timed.puts) != 3 || len(f.timed.deletes) != 0 || f.orders.totalCalls() != 0 {
				t.Fatalf("registration without clearance: %v, %#v, writes %v, book %d", b, e, f.timed.puts, f.orders.totalCalls())
			}
			id, ok := recordBatchID(f.timed.puts[2])
			if !ok || !strings.Contains(e.Message, id) {
				t.Fatal("missing batch id")
			}
		})
	}
}

type wrongNameGetStore struct {
	*fakeTimedStore
	corrupt func(name string) (string, bool)
}

func (s *wrongNameGetStore) Get(ctx context.Context, name string) (StoredObject, error) {
	stored, err := s.fakeTimedStore.Get(ctx, name)
	if err == nil && s.corrupt != nil {
		if wrong, ok := s.corrupt(name); ok {
			stored.Name = wrong
		}
	}
	return stored, err
}

func clearManifestCache(f *shadowFixture) {
	p := f.service.storage.protector
	p.mu.Lock()
	p.manifests = nil
	p.mu.Unlock()
}

type lostRegisterHarness struct {
	f                *shadowFixture
	id               string
	landedGen        int64
	registeringBytes []byte
	confirming       bool
	waits            []time.Duration
}

func newLostRegisterHarness(t *testing.T, held bool, afterLand func(h *lostRegisterHarness, putName string)) *lostRegisterHarness {
	t.Helper()
	var f *shadowFixture
	if held {
		f = newHeldCreator(t)
	} else {
		f = newShadowFixture(t, StorageModeOff)
	}
	h := &lostRegisterHarness{f: f}
	f.service.auctionSleep = func(ctx context.Context, d time.Duration) error {
		h.waits = append(h.waits, d)
		return ctx.Err()
	}
	f.orders.registerFn = func(ctx context.Context, r trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		h.id = r.BatchID
		h.registeringBytes = bytes.Clone(f.object(t, activeName(h.id)))
		f.timed.afterPut = func(putName string) error {
			if putName != activeName(h.id) {
				return nil
			}
			f.timed.afterPut = nil
			if obj, ok := f.timed.object(putName); ok {
				h.landedGen = obj.generation
			}
			if afterLand != nil {
				afterLand(h, putName)
			}
			h.confirming = true
			return errors.New("no answer")
		}
		expires := f.clock.Now().Add(4 * time.Hour).UTC()
		if held {
			m, _ := f.manifestOf(t, h.id)
			expires = time.Unix(m.DeadlineBound, 0).UTC()
		}
		return &trustedrouter.AuctionOrderRegisterResult{
			OrderID:          r.OrderID,
			Status:           "new",
			WorkspaceID:      "buyer",
			HoldMicrodollars: 50000,
			ExpiresAt:        expires.Format(time.RFC3339Nano),
		}, nil
	}
	f.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		h.confirming = false
		return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}
	return h
}

func assertRefused503(t *testing.T, b *Batch, apiErr *APIError, id string) {
	t.Helper()
	if b != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" || !strings.Contains(apiErr.Message, id) {
		t.Fatalf("Create = (%v, %#v), want 503 pool_unavailable naming %s", b, apiErr, id)
	}
}

func assertAbandonedUnanswered(t *testing.T, f *shadowFixture, id string, activeGen int64) {
	t.Helper()
	if len(f.orders.cancelReqs) != 1 || f.orders.cancelReqs[0].OrderID != auctionOrderIDForBatch(id) {
		t.Fatalf("cancels = %v, want 1 cancel for %s", f.orders.cancelReqs, id)
	}
	wantDeletes := []string{fmt.Sprintf("%s@%d", activeName(id), activeGen+1)}
	if !slices.Equal(f.timed.deletes, wantDeletes) {
		t.Fatalf("deletes = %v, want %v", f.timed.deletes, wantDeletes)
	}
	if _, ok := f.timed.object(activeName(id)); ok {
		t.Fatal("active record stayed after abandon")
	}
	if _, ok := f.timed.object(inputName(id)); !ok {
		t.Fatal("input object removed by abandon")
	}
	if f.service.createHeld {
		if _, ok := f.timed.object(auctionManifestObjectName(id)); !ok {
			t.Fatal("manifest removed by abandon")
		}
	}
	termStored, err := f.timed.Get(t.Context(), finishedName(id))
	if err != nil {
		t.Fatalf("terminal copy missing: %v", err)
	}
	termJob, err := f.service.loadAuctionJob(t.Context(), termStored, "")
	if err != nil {
		t.Fatalf("terminal copy failed to load: %v", err)
	}
	errMap, _ := termJob.Error.(map[string]any)
	if termJob.ID != id || termJob.Status != StatusExpired || termJob.FinalizedAt == nil || errMap["code"] != auctionAbandonReasonCreateUnanswered {
		t.Fatalf("terminal job = %#v, want expired with %s", termJob, auctionAbandonReasonCreateUnanswered)
	}
	if f.service.createHeld && termJob.storage == nil {
		t.Fatal("held terminal copy lost format3 envelope")
	}
}

func assertLoggedInvalidCheck(t *testing.T, f *shadowFixture, check int) {
	t.Helper()
	wantCheck := fmt.Sprintf("check=%d", check)
	for _, line := range f.logLines() {
		if strings.Contains(line, "batch.custody_invalid") && strings.Contains(line, wantCheck) {
			return
		}
	}
	t.Fatalf("logs %v missing batch.custody_invalid %s", f.logLines(), wantCheck)
}

func TestHeldCreateRegistrationConfirmSecondaryIORetryAndContext(t *testing.T) {
	for _, target := range []string{"manifest", "marker"} {
		for _, failCount := range []int{1, auctionWriteRepeats} {
			t.Run(fmt.Sprintf("%s_fail_%d", target, failCount), func(t *testing.T) {
				h := newLostRegisterHarness(t, true, func(h *lostRegisterHarness, _ string) {
					if target == "manifest" {
						clearManifestCache(h.f)
					}
				})

				var activeGets, manifestGets, markerGets int
				var attemptCtxs []context.Context
				var currentCtx context.Context
				h.f.timed.beforeGet = func(ctx context.Context, getName string) error {
					if !h.confirming {
						return nil
					}
					deadline, hasDeadline := ctx.Deadline()
					if !hasDeadline {
						t.Errorf("%s: missing deadline on confirmation read", getName)
					} else if remaining := time.Until(deadline); remaining <= 0 || remaining > auctionWriteRepeatLimit+time.Second {
						t.Errorf("%s: unexpected deadline remaining %v", getName, remaining)
					}
					if ctx.Err() != nil {
						t.Errorf("%s: confirmation read received cancelled context: %v", getName, ctx.Err())
					}
					switch getName {
					case activeName(h.id):
						if currentCtx != nil && currentCtx.Err() == nil {
							t.Errorf("previous attempt context was not cancelled before attempt %d", activeGets+1)
						}
						activeGets++
						currentCtx = ctx
						attemptCtxs = append(attemptCtxs, ctx)
					case auctionManifestObjectName(h.id):
						if ctx != currentCtx {
							t.Errorf("manifest fetch did not share attempt read context")
						}
						manifestGets++
						if target == "manifest" && manifestGets <= failCount {
							return errors.New("transient manifest fetch error")
						}
					case lostMarkerName(h.id):
						if ctx != currentCtx {
							t.Errorf("marker fetch did not share attempt read context")
						}
						markerGets++
						if target == "marker" && markerGets <= failCount {
							return errors.New("transient marker fetch error")
						}
					}
					return nil
				}

				b, apiErr := h.f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
				for i, actx := range attemptCtxs {
					if actx.Err() == nil {
						t.Errorf("attempt %d read context was not promptly cancelled", i+1)
					}
				}
				if failCount < auctionWriteRepeats {
					if b == nil || apiErr != nil || b.ID != h.id {
						t.Fatalf("Create = (%v, %#v), want confirmed batch %s", b, apiErr, h.id)
					}
					if len(h.f.orders.cancelReqs) != 0 || len(h.f.timed.deletes) != 0 {
						t.Fatalf("cancels=%d deletes=%v, want none", len(h.f.orders.cancelReqs), h.f.timed.deletes)
					}
					wantAttempts := failCount + 1
					if activeGets != wantAttempts || (target == "manifest" && manifestGets != wantAttempts) || (target == "marker" && markerGets != wantAttempts) {
						t.Fatalf("gets active=%d manifest=%d marker=%d, want %d", activeGets, manifestGets, markerGets, wantAttempts)
					}
					wantWaits := slices.Repeat([]time.Duration{auctionWriteRepeatPause}, 1+failCount)
					if !slices.Equal(h.waits, wantWaits) {
						t.Fatalf("waits=%v, want %v", h.waits, wantWaits)
					}
					if obj, ok := h.f.timed.object(activeName(h.id)); !ok || obj.generation != h.landedGen {
						t.Fatalf("stored generation = %d, want %d", obj.generation, h.landedGen)
					}
					return
				}

				// Exhausting all auctionWriteRepeats attempts cancels once; once the transient
				// error clears, abandonUnansweredAuctionJob expires the valid landed job and
				// conditionally removes the active record at the expired rewrite generation.
				assertRefused503(t, b, apiErr, h.id)
				if activeGets != auctionWriteRepeats || (target == "manifest" && manifestGets != auctionWriteRepeats) || (target == "marker" && markerGets != auctionWriteRepeats) {
					t.Fatalf("gets active=%d manifest=%d marker=%d, want %d", activeGets, manifestGets, markerGets, auctionWriteRepeats)
				}
				wantWaits := slices.Repeat([]time.Duration{auctionWriteRepeatPause}, auctionWriteRepeats)
				if !slices.Equal(h.waits, wantWaits) {
					t.Fatalf("waits=%v, want %v", h.waits, wantWaits)
				}
				assertAbandonedUnanswered(t, h.f, h.id, h.landedGen)
			})
		}
	}

	// Verify secondary I/O shares the single 5s attempt deadline with no timeout extension
	// and is promptly cancelled upon completion, using synctest virtual time (no real sleeps).
	for _, target := range []string{"manifest", "marker"} {
		t.Run(target+"_shared_deadline_no_extension", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newLostRegisterHarness(t, true, func(h *lostRegisterHarness, _ string) {
					if target == "manifest" {
						clearManifestCache(h.f)
					}
				})

				const activeDelay = 2 * time.Second
				var activeGets, secondaryGets int
				var attempt1Start time.Time
				var secondaryWaited, attempt1Total time.Duration
				var attempt1Err error
				var attempt2Ctx context.Context
				h.f.timed.beforeGet = func(ctx context.Context, getName string) error {
					if !h.confirming {
						return nil
					}
					switch getName {
					case activeName(h.id):
						activeGets++
						if activeGets == 1 {
							attempt1Start = time.Now()
							timer := time.NewTimer(activeDelay)
							defer timer.Stop()
							select {
							case <-timer.C:
							case <-ctx.Done():
								return ctx.Err()
							}
						} else {
							attempt2Ctx = ctx
						}
					case auctionManifestObjectName(h.id), lostMarkerName(h.id):
						if (target == "manifest") != (getName == auctionManifestObjectName(h.id)) {
							return nil
						}
						secondaryGets++
						if secondaryGets == 1 {
							began := time.Now()
							<-ctx.Done()
							secondaryWaited = time.Since(began)
							attempt1Total = time.Since(attempt1Start)
							attempt1Err = ctx.Err()
							return ctx.Err()
						}
						if ctx != attempt2Ctx {
							t.Errorf("attempt 2 %s fetch did not share read context", target)
						}
					}
					return nil
				}

				b, apiErr := h.f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
				if b == nil || apiErr != nil || b.ID != h.id {
					t.Fatalf("Create = (%v, %#v), want confirmed batch %s", b, apiErr, h.id)
				}
				if activeGets != 2 || secondaryGets != 2 || !errors.Is(attempt1Err, context.DeadlineExceeded) {
					t.Fatalf("activeGets=%d secondaryGets=%d attempt1Err=%v", activeGets, secondaryGets, attempt1Err)
				}
				wantSecondaryWait := auctionWriteRepeatLimit - activeDelay
				if secondaryWaited != wantSecondaryWait || attempt1Total != auctionWriteRepeatLimit {
					t.Fatalf("secondaryWaited=%v attempt1Total=%v, want %v / %v", secondaryWaited, attempt1Total, wantSecondaryWait, auctionWriteRepeatLimit)
				}
				if attempt2Ctx == nil || !errors.Is(attempt2Ctx.Err(), context.Canceled) {
					t.Fatalf("attempt 2 context err = %v, want Canceled immediately after return", attempt2Ctx.Err())
				}
			})
		})
	}
}

func TestHeldCreateRegistrationConfirmImmediateRefusal(t *testing.T) {
	type postOutcome int
	const (
		outcomeCanceledNoDelete postOutcome = iota
		outcomeRevokedNoSideEffects
		outcomeCanceledAbandoned
	)
	cases := []struct {
		name         string
		outcome      postOutcome
		invalidCheck int
	}{
		{"wrong held job different manifest", outcomeCanceledNoDelete, 0},
		{"wrong held job different epoch", outcomeCanceledNoDelete, 0},
		{"wrong held job format2 replacement", outcomeCanceledNoDelete, 0},
		{"invalid MAC", outcomeCanceledNoDelete, 3},
		{"invalid record data", outcomeCanceledNoDelete, 4},
		{"missing manifest", outcomeCanceledNoDelete, 0},
		{"corrupt manifest", outcomeCanceledNoDelete, 2},
		{"missing marker clearance marker present", outcomeRevokedNoSideEffects, 0},
		{"missing marker clearance unreadable marker", outcomeCanceledNoDelete, 0},
		{"missing marker clearance look too old", outcomeRevokedNoSideEffects, 0},
		{"uncertain identity permission lost", outcomeRevokedNoSideEffects, 0},
		{"uncertain identity key op failed", outcomeCanceledNoDelete, 0},
		{"still registering at new generation", outcomeCanceledNoDelete, 0},
		{"wrong stored name empty", outcomeCanceledAbandoned, 0},
		{"wrong stored name mismatched", outcomeCanceledAbandoned, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var replacedBytes []byte
			h := newLostRegisterHarness(t, true, func(h *lostRegisterHarness, putName string) {
				f, id := h.f, h.id
				m, hash := f.manifestOf(t, id)
				switch tc.name {
				case "wrong held job different manifest":
					other := m
					other.CreatedAt++
					other.DeadlineBound++
					_, otherJob, err := f.service.storage.protector.sealManifest(other, auctionManifestObjectName(id))
					if err != nil {
						t.Fatal(err)
					}
					env, _ := format3.ParseEnvelope(f.object(t, putName))
					otherAJ, err := decodeAuctionJob(env.Record)
					if err != nil {
						t.Fatal(err)
					}
					otherAJ.CreatedAt = other.CreatedAt
					plain, err := json.Marshal(otherAJ)
					if err != nil {
						t.Fatal(err)
					}
					data, err := f.service.storage.protector.sealRecord(otherJob, putName, plain)
					if err != nil {
						t.Fatal(err)
					}
					replacedBytes = data
					f.put(t, putName, data)
				case "wrong held job different epoch":
					other := m
					other.Epoch = heldOtherEpoch
					foreign := &heldProtector{keys: newFakeHeldKeys(heldOtherEpoch)}
					_, otherJob, err := foreign.sealManifest(other, auctionManifestObjectName(id))
					if err != nil {
						t.Fatal(err)
					}
					env, _ := format3.ParseEnvelope(f.object(t, putName))
					data, err := foreign.sealRecord(otherJob, putName, env.Record)
					if err != nil {
						t.Fatal(err)
					}
					replacedBytes = data
					f.put(t, putName, data)
				case "wrong held job format2 replacement":
					env, _ := format3.ParseEnvelope(f.object(t, putName))
					replacedBytes = bytes.Clone(env.Record)
					f.put(t, putName, replacedBytes)
				case "invalid MAC":
					env, _ := format3.ParseEnvelope(f.object(t, putName))
					env.MAC[0] ^= 1
					data, err := env.Encode()
					if err != nil {
						t.Fatal(err)
					}
					f.put(t, putName, data)
				case "invalid record data":
					job := &heldJob{batchID: id, schema: format3.RecordSchema, epoch: m.Epoch, manifest: m, manifestHash: hash, owner: m.Owner}
					data, err := f.service.storage.protector.sealRecord(job, putName, []byte(`{"id":"`+id+`"}`))
					if err != nil {
						t.Fatal(err)
					}
					f.put(t, putName, data)
				case "missing manifest":
					clearManifestCache(f)
					storedManifest, err := f.timed.Get(t.Context(), auctionManifestObjectName(id))
					if err != nil {
						t.Fatal(err)
					}
					if err := f.timed.Delete(t.Context(), storedManifest.Name, storedManifest.Generation); err != nil {
						t.Fatal(err)
					}
					f.timed.deletes = nil
				case "corrupt manifest":
					clearManifestCache(f)
					raw := bytes.Clone(f.object(t, auctionManifestObjectName(id)))
					raw[len(raw)-2] ^= 1
					f.put(t, auctionManifestObjectName(id), raw)
				case "missing marker clearance marker present":
					markerBytes, err := (format3.Marker{
						BatchID: id, Epoch: m.Epoch, Owner: m.Owner,
						Phase: format3.PhaseMarked, At: f.clock.Now().Unix(),
					}).Encode()
					if err != nil {
						t.Fatal(err)
					}
					f.put(t, lostMarkerName(id), markerBytes)
				case "missing marker clearance unreadable marker":
					f.put(t, lostMarkerName(id), []byte(`{not-a-marker`))
				case "still registering at new generation":
					f.put(t, putName, h.registeringBytes)
				}
			})
			if tc.name == "wrong stored name empty" || tc.name == "wrong stored name mismatched" {
				wrong := ""
				if tc.name == "wrong stored name mismatched" {
					wrong = auctionTerminalJobName("batch_pool_ffffffffffffffffffffffffffffffff")
				}
				h.f.service.store = &wrongNameGetStore{
					fakeTimedStore: h.f.timed,
					corrupt: func(name string) (string, bool) {
						return wrong, h.confirming && name == activeName(h.id)
					},
				}
			}

			var confirmActiveGets int
			var confirmCtx context.Context
			h.f.timed.beforeGet = func(ctx context.Context, getName string) error {
				if !h.confirming {
					return nil
				}
				switch getName {
				case activeName(h.id):
					confirmActiveGets++
					confirmCtx = ctx
					if tc.name == "uncertain identity permission lost" {
						h.f.clocks.advanceRunning(heldPermissionFor)
					} else if tc.name == "uncertain identity key op failed" {
						h.f.keys.macErr = errors.New("mac failed")
					}
				case lostMarkerName(h.id):
					if tc.name == "missing marker clearance look too old" {
						h.f.clocks.advanceRunning(heldClearFor + time.Second)
					}
				}
				return nil
			}

			b, apiErr := h.f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			h.confirming = false
			assertRefused503(t, b, apiErr, h.id)
			if confirmActiveGets != 1 || len(h.waits) != 1 {
				t.Fatalf("confirmActiveGets=%d waits=%v, want immediate refusal on 1 attempt", confirmActiveGets, h.waits)
			}
			if confirmCtx == nil || confirmCtx.Err() == nil {
				t.Fatal("confirmation context was not promptly cancelled")
			}
			if tc.invalidCheck > 0 {
				assertLoggedInvalidCheck(t, h.f, tc.invalidCheck)
			}

			switch tc.outcome {
			case outcomeCanceledAbandoned:
				assertAbandonedUnanswered(t, h.f, h.id, h.landedGen)
			case outcomeRevokedNoSideEffects:
				// Held clearance/permission was revoked before cancelOrder ran:
				// storageOrders refuses the cancel send, so abandonment does not run.
				if len(h.f.orders.cancelReqs) != 0 || len(h.f.timed.deletes) != 0 {
					t.Fatalf("revoked send had side effects: cancels=%d deletes=%v", len(h.f.orders.cancelReqs), h.f.timed.deletes)
				}
				if obj, ok := h.f.timed.object(activeName(h.id)); !ok || obj.generation != h.landedGen {
					t.Fatalf("active record changed after revoked send: ok=%v gen=%d want %d", ok, obj.generation, h.landedGen)
				}
				if _, ok := h.f.timed.object(finishedName(h.id)); ok {
					t.Fatal("terminal copy written after revoked send")
				}
			case outcomeCanceledNoDelete:
				if len(h.f.orders.cancelReqs) != 1 || h.f.orders.cancelReqs[0].OrderID != auctionOrderIDForBatch(h.id) || len(h.f.timed.deletes) != 0 {
					t.Fatalf("cancels=%d deletes=%v, want 1 cancel and no deletes", len(h.f.orders.cancelReqs), h.f.timed.deletes)
				}
				if _, ok := h.f.timed.object(finishedName(h.id)); ok {
					t.Fatal("unexpected terminal copy")
				}
				if len(replacedBytes) > 0 && !bytes.Equal(h.f.object(t, activeName(h.id)), replacedBytes) {
					t.Fatal("wrong held job replacement was modified")
				}
			}
		})
	}
}

func TestFormat2CreateRegistrationConfirmPreserved(t *testing.T) {
	t.Run("transient read error then confirmed active and terminal", func(t *testing.T) {
		for _, movedTerminal := range []bool{false, true} {
			name := "active"
			if movedTerminal {
				name = "terminal"
			}
			t.Run(name, func(t *testing.T) {
				var wantGen int64
				h := newLostRegisterHarness(t, false, func(h *lostRegisterHarness, putName string) {
					wantGen = h.landedGen
					if movedTerminal {
						obj, _ := h.f.timed.object(putName)
						h.f.put(t, finishedName(h.id), obj.data)
						if err := h.f.timed.Delete(t.Context(), putName, obj.generation); err != nil {
							t.Fatal(err)
						}
						h.f.timed.deletes = nil
						termObj, _ := h.f.timed.object(finishedName(h.id))
						wantGen = termObj.generation
					}
				})

				var getAttempts int
				var ctxs []context.Context
				h.f.timed.beforeGet = func(ctx context.Context, getName string) error {
					if !h.confirming {
						return nil
					}
					if _, ok := ctx.Deadline(); !ok {
						t.Errorf("%s: missing deadline", getName)
					}
					if getName == activeName(h.id) {
						getAttempts++
						ctxs = append(ctxs, ctx)
						if getAttempts == 1 {
							return errors.New("transient store error")
						}
					}
					return nil
				}

				b, apiErr := h.f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
				if b == nil || apiErr != nil || b.ID != h.id {
					t.Fatalf("Create = (%v, %#v), want confirmed batch %s", b, apiErr, h.id)
				}
				if len(h.f.orders.cancelReqs) != 0 || len(h.f.timed.deletes) != 0 || getAttempts != 2 {
					t.Fatalf("cancels=%d deletes=%v getAttempts=%d", len(h.f.orders.cancelReqs), h.f.timed.deletes, getAttempts)
				}
				if !slices.Equal(h.waits, []time.Duration{auctionWriteRepeatPause, auctionWriteRepeatPause}) {
					t.Fatalf("waits=%v", h.waits)
				}
				for i, c := range ctxs {
					if c.Err() == nil {
						t.Errorf("attempt %d context was not cancelled", i+1)
					}
				}
				target := activeName(h.id)
				if movedTerminal {
					target = finishedName(h.id)
				}
				if obj, ok := h.f.timed.object(target); !ok || obj.generation != wantGen {
					t.Fatalf("stored generation = %d, want %d", obj.generation, wantGen)
				}
			})
		}
	})

	t.Run("permanent mismatch refused immediately", func(t *testing.T) {
		for _, tc := range []string{"invalid json", "still registering", "format3 envelope replacement"} {
			t.Run(tc, func(t *testing.T) {
				var replacedGen int64
				h := newLostRegisterHarness(t, false, func(h *lostRegisterHarness, putName string) {
					switch tc {
					case "invalid json":
						h.f.put(t, putName, []byte(`{bad`))
					case "still registering":
						h.f.put(t, putName, h.registeringBytes)
					case "format3 envelope replacement":
						aj, err := decodeAuctionJob(h.f.object(t, putName))
						if err != nil {
							t.Fatal(err)
						}
						m := shadowPoolManifest(aj)
						m.Epoch = heldTestEpoch
						manifestBytes, held, err := h.f.service.storage.protector.sealManifest(m, auctionManifestObjectName(h.id))
						if err != nil {
							t.Fatal(err)
						}
						h.f.put(t, auctionManifestObjectName(h.id), manifestBytes)
						env, err := h.f.service.storage.protector.sealRecord(held, putName, h.f.object(t, putName))
						if err != nil {
							t.Fatal(err)
						}
						h.f.put(t, putName, env)
						obj, _ := h.f.timed.object(putName)
						replacedGen = obj.generation
					}
				})

				var confirmGets int
				h.f.timed.beforeGet = func(_ context.Context, getName string) error {
					if h.confirming && getName == activeName(h.id) {
						confirmGets++
					}
					return nil
				}

				b, apiErr := h.f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
				assertRefused503(t, b, apiErr, h.id)
				if confirmGets != 1 || len(h.waits) != 1 {
					t.Fatalf("confirmGets=%d waits=%v, want immediate refusal on 1 attempt", confirmGets, h.waits)
				}
				switch tc {
				case "invalid json":
					assertLoggedInvalidCheck(t, h.f, 1)
					if len(h.f.orders.cancelReqs) != 1 || len(h.f.timed.deletes) != 0 {
						t.Fatalf("cancels=%d deletes=%v", len(h.f.orders.cancelReqs), h.f.timed.deletes)
					}
				case "still registering":
					if len(h.f.orders.cancelReqs) != 1 || len(h.f.timed.deletes) != 0 {
						t.Fatalf("cancels=%d deletes=%v", len(h.f.orders.cancelReqs), h.f.timed.deletes)
					}
				case "format3 envelope replacement":
					assertAbandonedUnanswered(t, h.f, h.id, replacedGen)
				}
			})
		}
	})

	t.Run("wrong nonempty stored name refused immediately", func(t *testing.T) {
		h := newLostRegisterHarness(t, false, nil)
		h.f.service.store = &wrongNameGetStore{
			fakeTimedStore: h.f.timed,
			corrupt: func(name string) (string, bool) {
				return auctionTerminalJobName("batch_pool_ffffffffffffffffffffffffffffffff"), h.confirming && name == activeName(h.id)
			},
		}
		var confirmGets int
		var confirmCtx context.Context
		h.f.timed.beforeGet = func(ctx context.Context, getName string) error {
			if h.confirming && getName == activeName(h.id) {
				confirmGets++
				confirmCtx = ctx
			}
			return nil
		}

		b, apiErr := h.f.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
		assertRefused503(t, b, apiErr, h.id)
		if confirmGets != 1 || len(h.waits) != 1 {
			t.Fatalf("confirmGets=%d waits=%v, want immediate refusal on 1 attempt", confirmGets, h.waits)
		}
		if confirmCtx == nil || confirmCtx.Err() == nil {
			t.Fatal("confirmation context was not promptly cancelled")
		}
		assertAbandonedUnanswered(t, h.f, h.id, h.landedGen)
	})
}
