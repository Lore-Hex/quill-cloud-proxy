package manager

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func diagnosticPeer(t *testing.T, store Store, launcher *testLauncher, lists *testListPublisher, name, digest string) *Manager {
	t.Helper()
	m, err := New(Options{
		Store: store, Mint: launcher.mintFor(digest, "us-central1-a", name),
		SelfClaims: launcher.SelfClaims, Tokens: launcher, Lists: lists,
		FetchLists: lists.FetchLists, Now: time.Now, Rand: newTestRand(name), Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.runStartAttempt(context.Background()) != startDone {
		t.Fatal("startup failed")
	}
	return m
}

// Seed start history so a later event cannot silently clear the error header.
func seedDiagnosticHistory(m *Manager) {
	m.counts.recordStartError("mint_peer")
}

type failResponseStore struct {
	Store
	attempts int
}

func (s *failResponseStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	if strings.HasPrefix(name, prefixResponses) {
		s.attempts++
		return 0, errors.New("response write denied")
	}
	return s.Store.Create(ctx, name, data)
}

func TestStatusReplayedRequestFailedAnswerWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
		digest := testDigest("isolation")
		lists.publish(digest)
		failing := &failResponseStore{Store: store}
		holder := diagnosticPeer(t, failing, launcher, lists, "holder", digest)
		requester := diagnosticPeer(t, store, launcher, lists, "requester", digest)
		holder.fetchAndOfferLists(context.Background())
		requester.fetchAndOfferLists(context.Background())
		if _, err := holder.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		// Sample the held epoch exactly as the token loop does, without minting.
		holder.hasEpoch.Store(true)
		request, id, err := requester.handoff.BuildRequest(requester.getPeerToken())
		if err != nil {
			t.Fatal(err)
		}
		seedDiagnosticHistory(holder)
		// Replay captured signed bytes into the drop; no signing key is needed.
		store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
		holder.pollIncomingRequests(context.Background())
		if failing.attempts != 1 {
			t.Fatalf("answer write attempts = %d, want 1", failing.attempts)
		}
		requireStatus(t, holder, "no_document", "mint_peer")
		if got := holder.counts.drain().opErrors["create_response"]; got != 1 {
			t.Fatalf("private create_response count = %d", got)
		}
	})
}

func TestStatusRequestRefreshIsolation(t *testing.T) {
	for _, outcome := range []string{"fetch_error", "empty", "accepted", "identical", "too_large", "malformed", "signature_invalid", "issued_ahead_of_log", "list_not_yet_valid", "list_expired", "list_stale", "list_conflict"} {
		for _, valid := range []bool{false, true} {
			name := outcome + "/invalid_signature"
			if valid {
				name = outcome + "/valid_signature"
			}
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
					holderDigest, peerDigest := testDigest("refresh-holder"), testDigest("refresh-peer")
					now := time.Now().Unix()
					older := lists.publishAt(now-60, holderDigest, peerDigest)
					peer := diagnosticPeer(t, newMemStore(), launcher, lists, "refresh-peer", peerDigest)
					peer.fetchAndOfferLists(context.Background())
					request, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
					if err != nil {
						t.Fatal(err)
					}
					current := lists.publishAt(now, holderDigest)
					holder := diagnosticPeer(t, store, launcher, lists, "refresh-holder", holderDigest)
					holder.fetchAndOfferLists(context.Background())
					pair := current
					switch outcome {
					case "fetch_error":
						lists.failFetch = true
					case "empty":
						lists.setPairs()
					case "accepted":
						pair = lists.buildPair(now+1, holderDigest, peerDigest)
					case "too_large":
						pair.Document = make([]byte, 16385)
					case "malformed":
						pair.Bundle = nil
					case "signature_invalid":
						pair.Bundle = []byte("bad signature")
					case "issued_ahead_of_log":
						pair.Bundle = lists.sign(pair.Document, now-301)
					case "list_not_yet_valid":
						pair = lists.buildPair(now+301, holderDigest)
					case "list_expired":
						pair = lists.buildPair(now-testListLifetime, holderDigest)
					case "list_stale":
						pair = older
					case "list_conflict":
						pair = lists.buildPair(now, holderDigest, peerDigest)
					}
					if outcome != "empty" {
						lists.setPairs(pair)
					}
					seedDiagnosticHistory(holder)
					if !valid {
						var wire map[string]json.RawMessage
						if err := json.Unmarshal(request, &wire); err != nil {
							t.Fatal(err)
						}
						sig, _ := json.Marshal(make([]byte, 64))
						wire["sig"] = sig
						request, err = json.Marshal(wire)
						if err != nil {
							t.Fatal(err)
						}
					}
					beforeFetch := lists.fetchCount
					store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
					holder.pollIncomingRequests(context.Background())
					wantFetch := 0
					if valid {
						wantFetch = 1
					}
					if got := lists.fetchCount - beforeFetch; got != wantFetch {
						t.Fatalf("refresh fetches = %d, want %d", got, wantFetch)
					}
					requireStatus(t, holder, "no_request", "mint_peer")
					snap := holder.counts.drain()
					if valid {
						switch outcome {
						case "fetch_error":
							if snap.opErrors["fetch_lists"] != 1 {
								t.Fatal("fetch error not counted")
							}
						case "empty", "accepted", "identical":
						default:
							want := 1
							if snap.listRefusals[outcome] != want {
								t.Fatalf("%s private count = %d, want %d", outcome, snap.listRefusals[outcome], want)
							}
						}
					}
				})
			})
		}
	}
}

func TestStatusFirstListFromPeerRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		launcher, lists, store := newTestLauncher(), newTestListPublisher(), newMemStore()
		digest := testDigest("first-list")
		lists.publish(digest)
		peer := diagnosticPeer(t, newMemStore(), launcher, lists, "first-peer", digest)
		peer.fetchAndOfferLists(context.Background())
		request, id, err := peer.handoff.BuildRequest(peer.getPeerToken())
		if err != nil {
			t.Fatal(err)
		}
		holder := diagnosticPeer(t, store, launcher, lists, "first-holder", digest)
		requireStatus(t, holder, "no_list", "")
		store.plant(prefixRequests+id.String()+".json", request, time.Now(), 0)
		holder.pollIncomingRequests(context.Background()) // adopts, then ErrNothingNew
		requireStatus(t, holder, "no_request", "")
		holder.fetchAndOfferLists(context.Background()) // identical: adopted=false
		requireStatus(t, holder, "no_request", "")
		if ok, _ := holder.publishRequest(context.Background(), &holder.reqOutState, false); !ok {
			t.Fatal("own request failed")
		}
		requireStatus(t, holder, "no_epoch", "")
	})
}

func TestStatusFirstListFromOnDemandFetch(t *testing.T) {
	m, _, lists := schedulingManager(t, time.Now)
	// Use a fresh started manager with the same signed-list publisher.
	peer := diagnosticPeer(t, newMemStore(), newTestLauncher(), lists, "first-refresh", m.selfDigest)
	peer.refreshListOnDemand(context.Background())
	requireStatus(t, peer, "no_request", "")
}

func TestStatusEveryCreationRefusalRecorded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _, _ := schedulingManager(t, time.Now)
		logs := &testLog{}
		m.opts.Logf = logs.Logf
		m.SetDraining(true)
		m.counts.recordStartError("mint_peer")
		for attempt := 0; attempt < 2; attempt++ {
			if m.tryCreateEpoch(context.Background(), &m.reqOutState) {
				t.Fatal("created while draining")
			}
			if state, op := m.Status(); state != "no_request" || op != "mint_peer" {
				t.Errorf("Status = (%q, %q), want (no_request, mint_peer)", state, op)
			}
			if attempt == 0 {
				m.counts.recordStartError("mint_peer")
				time.Sleep(time.Second)
			}
		}
		if got := m.counts.drain().opErrors["create_epoch"]; got != 2 {
			t.Fatalf("create_epoch count = %d, want 2", got)
		}
		if got := logs.countPrefix("custody.error op=create_epoch"); got != 1 {
			t.Fatalf("immediate log lines = %d, want 1", got)
		}
	})
}

// Both fetch paths count refusals without changing start error history.
func TestStatusSelfNotListedCountedForEachFetch(t *testing.T) {
	launcher, lists := newTestLauncher(), newTestListPublisher()
	m := diagnosticPeer(t, newMemStore(), launcher, lists, "unlisted", testDigest("unlisted"))
	lists.publishAt(time.Now().Unix(), testDigest("other"))
	seedDiagnosticHistory(m)
	m.refreshListOnDemand(context.Background())
	requireStatus(t, m, "no_list", "mint_peer")
	m.fetchAndOfferLists(context.Background())
	requireStatus(t, m, "no_list", "mint_peer")
	if got := m.counts.drain().listRefusals[custody.ReasonSelfNotListed]; got != 2 {
		t.Fatalf("refusals counted = %d, want 2 (one for each fetch)", got)
	}
}

func TestStatusScheduledListDependentRefusalsPrivate(t *testing.T) {
	for _, reason := range []string{custody.ReasonListStale, custody.ReasonListConflict} {
		t.Run(reason, func(t *testing.T) {
			launcher, lists := newTestLauncher(), newTestListPublisher()
			digest := testDigest("floor")
			m := diagnosticPeer(t, newMemStore(), launcher, lists, "floor", digest)
			now := time.Now().Unix()
			pair := lists.buildPair(now, digest)
			if adopted, err := m.lists.Offer(context.Background(), pair.Document, pair.Bundle); !adopted || err != nil {
				t.Fatal(err)
			}
			switch reason {
			case custody.ReasonListStale:
				lists.publishAt(now-1, digest)
			case custody.ReasonListConflict:
				lists.publishAt(now, digest, testDigest("other"))
			}
			seedDiagnosticHistory(m)
			state, _ := m.Status()
			m.fetchAndOfferLists(context.Background())
			requireStatus(t, m, state, "mint_peer")
			if m.counts.drain().listRefusals[reason] != 1 {
				t.Fatal("dependent refusal not counted")
			}
		})
	}
}

func TestStatusCountOnlyOperationsPreserveHistory(t *testing.T) {
	for _, op := range []string{"read_request", "decode_request_id", "answer_request", "create_response", "read_response", "accept_response", "loop_panic", "run_panic", "fetch_lists", "offer_list"} {
		t.Run(op, func(t *testing.T) {
			c := newSummaryCounters()
			c.recordStartError("mint_peer")
			c.countOpError(op)
			if got := c.lastOpError.Load(); got != "mint_peer" {
				t.Fatalf("history = %v", got)
			}
			if c.drain().opErrors[op] != 1 {
				t.Fatal("private operation not counted")
			}
		})
	}
}
