package manager

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func brokenDiagnosticSignature(t *testing.T, object []byte) []byte {
	t.Helper()
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(object, &wire); err != nil {
		t.Fatal(err)
	}
	wire["sig"], _ = json.Marshal(make([]byte, 64))
	result, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestStatusErrorsAfterStart(t *testing.T) {
	for _, audience := range []string{custody.AudiencePeer, custody.AudienceSealingKey} {
		t.Run(audience, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m, store, _ := schedulingManager(t, time.Now)
				m.counts.recordStartError("verify_self_token")
				store.failCreateReq = true
				if ok, _ := m.publishRequest(context.Background(), &m.reqOutState, false); ok {
					t.Fatal("write succeeded")
				}
				state, _ := m.Status()
				requireStatus(t, m, state, "verify_self_token")
				op := "mint_peer"
				if audience == custody.AudienceSealingKey {
					op = "mint_document"
					if _, err := m.Keyring().Create(); err != nil {
						t.Fatal(err)
					}
				} else {
					m.tokensState.peerNextDue = time.Now()
				}
				mint := m.opts.Mint
				m.opts.Mint = func(ctx context.Context, aud string, binding [32]byte) ([]byte, error) {
					if aud == audience {
						return nil, errors.New("local mint failed")
					}
					return mint(ctx, aud, binding)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer func() { cancel(); synctest.Wait() }()
				go m.tokensLoop(ctx)
				synctest.Wait()
				state, _ = m.Status()
				requireStatus(t, m, state, "verify_self_token")
				snap := m.counts.drain()
				if snap.opErrors[op] != 1 || snap.opErrors["create_request"] != 1 {
					t.Fatalf("counts: %v", snap.opErrors)
				}
				cancel()
				synctest.Wait()
			})
		})
	}
}

func TestStatusListFailuresCounted(t *testing.T) {
	for _, acceptance := range []string{"none", "fetch", "peer", "during_fetch", "same_fetch"} {
		for _, result := range []string{"fetch_failed", "too_large", "malformed", "signature_invalid", "issued_ahead_of_log", "list_not_yet_valid", "list_expired", "self_not_listed"} {
			if acceptance == "same_fetch" && result == "fetch_failed" {
				continue
			}
			t.Run(acceptance+"/"+result, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
					digest := testDigest("list-phase")
					now := time.Now().Unix()
					good := lists.publish(digest)
					peer := diagnosticPeer(t, newMemStore(), launcher, lists, "list-peer", digest)
					peer.fetchAndOfferLists(context.Background())
					request, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
					if err != nil {
						t.Fatal(err)
					}
					m := diagnosticPeer(t, store, launcher, lists, "list-holder", digest)
					adoptPeer := func() {
						store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
						m.pollIncomingRequests(context.Background())
						if !m.lists.HasAccepted() {
							t.Fatal("peer list not accepted")
						}
					}
					if acceptance == "fetch" {
						m.fetchAndOfferLists(context.Background())
					}
					if acceptance == "peer" {
						adoptPeer()
					}
					seedDiagnosticHistory(m)
					pair := good
					switch result {
					case "too_large":
						pair.Document = make([]byte, 16385)
					case "malformed":
						pair.Bundle = nil
					case "signature_invalid":
						pair.Bundle = []byte("bad")
					case "issued_ahead_of_log":
						pair.Bundle = lists.sign(pair.Document, now-301)
					case "list_not_yet_valid":
						pair = lists.buildPair(now+301, digest)
					case "list_expired":
						pair = lists.buildPair(now-testListLifetime, digest)
					case "self_not_listed":
						pair = lists.buildPair(now+1, testDigest("other"))
					}
					m.opts.FetchLists = func(context.Context) ([]ListPair, error) {
						if acceptance == "during_fetch" {
							adoptPeer()
						}
						if result == "fetch_failed" {
							return nil, errors.New("fetch failed")
						}
						if acceptance == "same_fetch" {
							return []ListPair{good, pair}, nil
						}
						return []ListPair{pair}, nil
					}
					m.fetchAndOfferLists(context.Background())
					state := "no_request"
					if acceptance == "none" {
						state = "no_list"
					}
					requireStatus(t, m, state, "mint_peer")
					snap := m.counts.drain()
					if result == "fetch_failed" && snap.opErrors["fetch_lists"] != 1 {
						t.Fatal("fetch not counted")
					}
					// Once a list exists, an otherwise-valid self omission is an adoption.
					if result != "fetch_failed" && !(result == "self_not_listed" && acceptance != "none") {
						if snap.listRefusals[result] != 1 {
							t.Fatalf("refusal counts: %v", snap.listRefusals)
						}
					}
				})
			})
		}
	}
}

func TestStatusRequestCannotRefreshBeforeFirstList(t *testing.T) {
	for _, valid := range []bool{false, true} {
		t.Run(map[bool]string{false: "broken", true: "valid"}[valid], func(t *testing.T) {
			launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
			peerDigest := testDigest("only-peer")
			lists.publish(peerDigest)
			peer := diagnosticPeer(t, newMemStore(), launcher, lists, "only-peer", peerDigest)
			peer.fetchAndOfferLists(context.Background())
			request, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
			if err != nil {
				t.Fatal(err)
			}
			if !valid {
				request = brokenDiagnosticSignature(t, request)
			}
			m := diagnosticPeer(t, store, launcher, lists, "unlisted-holder", testDigest("unlisted-holder"))
			seedDiagnosticHistory(m)
			before := lists.fetchCount
			store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
			m.pollIncomingRequests(context.Background())
			if lists.fetchCount != before || m.lists.HasAccepted() {
				t.Fatal("request fetched or accepted a list before membership")
			}
			requireStatus(t, m, "no_list", "mint_peer")
		})
	}
}

// R01: valid replays exhaust the shared fetch budget before the scheduled pass.
func TestStatusReplayScheduledBudget(t *testing.T) {
	for _, refusal := range []bool{false, true} {
		for _, valid := range []bool{false, true} {
			t.Run(map[bool]string{false: "fetch_error", true: "refusal"}[refusal]+"/"+map[bool]string{false: "broken", true: "valid"}[valid], func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
					hd, pd := testDigest("budget-holder"), testDigest("budget-peer")
					now := time.Now().Unix()
					lists.publishAt(now-60, hd, pd)
					peer := diagnosticPeer(t, newMemStore(), launcher, lists, "budget-peer", pd)
					peer.fetchAndOfferLists(context.Background())
					request, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
					if err != nil {
						t.Fatal(err)
					}
					if !valid {
						request = brokenDiagnosticSignature(t, request)
					}
					current := lists.publishAt(now, hd)
					m := diagnosticPeer(t, store, launcher, lists, "budget-holder", hd)
					m.fetchAndOfferLists(context.Background())
					seedDiagnosticHistory(m)
					if refusal {
						current.Bundle = nil
						lists.setPairs(current)
					} else {
						lists.failFetch = true
					}
					time.Sleep(110 * time.Second)
					store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
					m.pollIncomingRequests(context.Background())
					time.Sleep(5 * time.Second)
					store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
					m.pollIncomingRequests(context.Background())
					time.Sleep(5 * time.Second)
					before := lists.fetchCount
					m.fetchAndOfferLists(context.Background())
					wantFetch := 1
					if valid {
						wantFetch = 0
					}
					if lists.fetchCount-before != wantFetch {
						t.Fatal("replay did not exercise scheduled budget")
					}
					requireStatus(t, m, "no_request", "mint_peer")
				})
			})
		}
	}
}

// R02: adopting a replay's list changes creation/request gates at the same state.
func TestStatusReplayListAdoption(t *testing.T) {
	for _, creation := range []bool{false, true} {
		for _, valid := range []bool{false, true} {
			t.Run(map[bool]string{false: "request", true: "creation"}[creation]+"/"+map[bool]string{false: "broken", true: "valid"}[valid], func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
					hd, pd := testDigest("adopt-holder"), testDigest("adopt-peer")
					now := time.Now().Unix()
					issued := now - testListLifetime + 2
					if creation {
						issued = now - 60
					}
					if creation {
						// The holder's own list names its image alone, so that
						// nothing but the list a replay brings can stop it
						// from making an epoch.
						lists.publishAt(issued, hd)
					} else {
						lists.publishAt(issued, hd, pd)
					}
					m := diagnosticPeer(t, store, launcher, lists, "adopt-holder", hd)
					m.fetchAndOfferLists(context.Background())
					if ok, _ := m.publishRequest(context.Background(), &m.reqOutState, false); !ok {
						t.Fatal("initial request failed")
					}
					if creation {
						lists.publishAt(now, pd)
					} else {
						lists.publishAt(now, hd, pd)
					}
					peer := diagnosticPeer(t, newMemStore(), launcher, lists, "adopt-peer", pd)
					peer.fetchAndOfferLists(context.Background())
					request, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
					if err != nil {
						t.Fatal(err)
					}
					if !valid {
						request = brokenDiagnosticSignature(t, request)
					}
					if creation {
						// The trust hosts serve nothing from here on. The
						// holder's list does not name the peer's image, and a
						// fetch it makes for that reason must not bring the
						// newer list: only the replayed request can.
						lists.setPairs()
					}
					time.Sleep(3 * time.Second)
					store.plant(lockCreateObject, []byte("planted lock"), time.Now(), 0)
					seedDiagnosticHistory(m)
					store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
					m.pollIncomingRequests(context.Background())
					op := "create_request"
					if creation {
						op = "create_epoch"
						if m.tryCreateEpoch(context.Background(), &m.reqOutState) {
							t.Fatal("epoch created")
						}
					} else {
						store.failCreateReq = true
						if ok, _ := m.publishRequest(context.Background(), &m.reqOutState, false); ok {
							t.Fatal("request written")
						}
					}
					requireStatus(t, m, "no_epoch", "mint_peer")
					want := 0
					if valid {
						want = 1
					}
					if got := m.counts.drain().opErrors[op]; got != want {
						t.Fatalf("%s count=%d want=%d", op, got, want)
					}
				})
			})
		}
	}
}

// R03: a valid response changes document content while a malformed mint is in flight.
func TestStatusReplayResponseDuringMint(t *testing.T) {
	for _, valid := range []bool{false, true} {
		t.Run(map[bool]string{false: "broken", true: "valid"}[valid], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
				digest := testDigest("import")
				lists.publish(digest)
				m := diagnosticPeer(t, store, launcher, lists, "import-holder", digest)
				m.tokensState.docRepeated = true // the repeat that does not count was used before
				donor := diagnosticPeer(t, store, launcher, lists, "import-donor", digest)
				m.fetchAndOfferLists(context.Background())
				donor.fetchAndOfferLists(context.Background())
				if _, err := m.Keyring().Create(); err != nil {
					t.Fatal(err)
				}
				if _, err := donor.Keyring().Create(); err != nil {
					t.Fatal(err)
				}
				if ok, _ := m.publishRequest(context.Background(), &m.reqOutState, false); !ok {
					t.Fatal("request failed")
				}
				donor.pollIncomingRequests(context.Background())
				// The captured response is replayed unchanged except for the control signature.
				responses, err := store.List(context.Background(), prefixResponses, "", 64)
				if err != nil || len(responses) != 1 {
					t.Fatalf("responses=%v err=%v", responses, err)
				}
				info := responses[0]
				object := store.objects[info.Name]
				if !valid {
					object.data = brokenDiagnosticSignature(t, object.data)
				}
				store.plant(info.Name, object.data, time.Now(), 0)
				seedDiagnosticHistory(m)
				gate := make(chan struct{})
				m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
					select {
					case <-gate:
						return []byte("malformed token"), nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer func() { cancel(); synctest.Wait() }()
				go m.tokensLoop(ctx)
				synctest.Wait()
				requireStatus(t, m, "no_document", "mint_peer")
				m.pollResponses(context.Background(), m.reqOutState.active[0])
				wantEpochs := 1
				if valid {
					wantEpochs = 2
				}
				if got := len(m.Keyring().Records()); got != wantEpochs {
					t.Fatalf("epochs=%d want=%d", got, wantEpochs)
				}
				close(gate)
				synctest.Wait()
				requireStatus(t, m, "no_document", "mint_peer")
				want := 1
				if valid {
					want = 0
				}
				if got := m.counts.drain().opErrors["sealing_key_envelope"]; got != want {
					t.Fatalf("envelope count=%d want=%d", got, want)
				}
				cancel()
				synctest.Wait()
			})
		})
	}
}

// Acceptance while Offer is verifying changes progress, but the failed
// verification only contributes to the summary counter.
func TestStatusListAcceptedDuringOffer(t *testing.T) {
	m, _, lists := schedulingManager(t, time.Now)
	good := lists.buildPair(time.Now().Unix(), m.selfDigest)
	var state *custody.ListState
	var err error
	state, err = custody.NewListState(m.selfDigest, stubListVerifier{fn: func(ctx context.Context, doc, bundle []byte) (time.Time, error) {
		if string(bundle) == "refused" {
			if adopted, err := state.Offer(ctx, good.Document, good.Bundle); !adopted || err != nil {
				t.Fatalf("adoption: %v", err)
			}
			return time.Time{}, errors.New("verification failed after acceptance")
		}
		return lists.VerifyCustodyList(ctx, doc, bundle)
	}}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	m.lists = state
	seedDiagnosticHistory(m)
	m.opts.FetchLists = func(context.Context) ([]ListPair, error) {
		return []ListPair{{Document: good.Document, Bundle: []byte("refused")}}, nil
	}
	m.fetchAndOfferLists(context.Background())
	requireStatus(t, m, "no_request", "mint_peer")
	if m.counts.drain().listRefusals[custody.ReasonSignatureInvalid] != 1 {
		t.Fatal("offer refusal not counted")
	}
}

// The previous list history distinguished these same-state replays through
// contention for the real serialized verifier. Only private counts differ now.
func TestStatusReplayVerifierContention(t *testing.T) {
	for _, valid := range []bool{false, true} {
		t.Run(map[bool]string{false: "broken", true: "valid"}[valid], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
				peerDigest := testDigest("contention-peer")
				now := time.Now().Unix()
				peerList := lists.publishAt(now, peerDigest)
				peer := diagnosticPeer(t, newMemStore(), launcher, lists, "contention-peer", peerDigest)
				peer.fetchAndOfferLists(context.Background())
				request, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
				if err != nil {
					t.Fatal(err)
				}
				if !valid {
					request = brokenDiagnosticSignature(t, request)
				}
				lists.publishAt(now+1, peerDigest) // Neither list names the holder.
				m := diagnosticPeer(t, store, launcher, lists, "contention-holder", testDigest("contention-holder"))
				seedDiagnosticHistory(m)
				entered := make(chan struct{}, 1)
				m.wrappedLists.inner = stubListVerifier{fn: func(ctx context.Context, doc, bundle []byte) (time.Time, error) {
					if string(doc) == string(peerList.Document) {
						entered <- struct{}{}
						<-ctx.Done() // Occupy the lane for the full verification budget.
						return time.Time{}, ctx.Err()
					}
					select {
					case <-time.After(2 * time.Second):
						return lists.VerifyCustodyList(ctx, doc, bundle)
					case <-ctx.Done():
						return time.Time{}, ctx.Err()
					}
				}}
				beforeFetch := lists.fetchCount
				store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
				go m.pollIncomingRequests(context.Background())
				synctest.Wait()
				if (len(entered) == 1) != valid {
					t.Fatal("only a valid replay should enter list verification")
				}
				time.Sleep(time.Second)
				m.fetchAndOfferLists(context.Background())
				synctest.Wait()
				if lists.fetchCount-beforeFetch != 1 || m.lists.HasAccepted() {
					t.Fatal("expected only the scheduled fetch and no accepted list")
				}
				requireStatus(t, m, "no_list", "mint_peer")
				want := custody.ReasonSelfNotListed
				if valid {
					want = custody.ReasonSignatureInvalid
				}
				snap := m.counts.drain()
				if len(snap.listRefusals) != 1 || snap.listRefusals[want] != 1 {
					t.Fatalf("scheduled refusal counts = %v, want %s=1", snap.listRefusals, want)
				}
			})
		})
	}
}
