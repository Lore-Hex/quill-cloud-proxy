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
