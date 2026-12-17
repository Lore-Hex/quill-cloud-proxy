//go:build custodysoak

package manager

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// These scenarios exercise Manager.Run and the real core with dependency
// faults, not the GCP gateway. All waits, including injected I/O, are inside
// synctest. Hooks are armed at quiescent points or protected by a mutex.
// No assertion chooses a lock winner, map order, or same-instant timer order.
// 2m list + 1m mint backoff + 45s cold request + 2m watch +
// 1m observation = 6m45s, rounded up to the next whole inspection minute.
const faultRecovery = 7 * time.Minute

func faultHeld(n *nineNode, id string) bool {
	return slices.Contains(epochIDSet(n.node.mgr.Keyring()), id)
}
func faultInventory(f *nineFleet) []string {
	ids := []string{}
	for _, n := range f.live {
		for _, id := range epochIDSet(n.node.mgr.Keyring()) {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return ids
}
func faultSurvival(f *nineFleet, ids []string) {
	f.t.Helper()
	checked := slices.Clone(ids)
	// Preserve epochs made during the fault too, not only the warm fleet's
	// inventory. A nil inventory denotes an explicitly allowed cold/loss phase.
	if ids != nil {
		for _, e := range f.epochs {
			if !slices.Contains(checked, e.id) {
				checked = append(checked, e.id)
			}
		}
	}
	for _, id := range checked {
		if !slices.ContainsFunc(f.live, func(n *nineNode) bool { return faultHeld(n, id) }) {
			f.t.Fatalf("FINDING epoch %s lost with a surviving delivery path", id)
		}
	}
}
func faultConverged(f *nineFleet, ids []string) {
	f.t.Helper()
	for _, n := range f.live {
		for _, id := range ids {
			if !faultHeld(n, id) {
				f.t.Errorf("FINDING recovery bound exceeded: %s lacks %s; a listed live holder and healthy drop must hand on", n.node.name, id)
			}
		}
	}
}
func faultAdvance(f *nineFleet, d time.Duration, ids []string) {
	for until := time.Now().Add(d); time.Now().Before(until); {
		time.Sleep(min(time.Minute, time.Until(until)))
		synctest.Wait()
		f.checkWork()
		faultSurvival(f, ids)
	}
}
func faultWarm(f *nineFleet) []string {
	f.faultWork = true
	faultAdvance(f, 60*time.Minute, nil)
	ids := faultInventory(f)
	for _, e := range f.epochs {
		if !slices.Contains(ids, e.id) {
			f.t.Fatalf("epoch %s disappeared during warm-up", e.id)
		}
	}
	if len(ids) == 0 {
		f.t.Fatal("cold fleet made no epoch")
	}
	faultConverged(f, ids)
	return ids
}
func faultStop(f *nineFleet, nodes []*nineNode) {
	for _, n := range nodes {
		n.node.cancel()
	}
	for _, n := range nodes {
		n.node.stop()
		n.stopped = true
	}
	f.live = slices.DeleteFunc(f.live, func(n *nineNode) bool { return slices.Contains(nodes, n) })
	synctest.Wait()
}
func faultStart(f *nineFleet, regions ...int) []*nineNode {
	var nodes []*nineNode
	for _, region := range regions {
		n := f.startNode(region)
		nodes = append(nodes, n)
		f.live = append(f.live, n)
	}
	synctest.Wait()
	return nodes
}

// Build a protocol peer without starting extra loops. Its older, honestly
// signed list includes the forbidden digest, so refusal cannot be attributed
// to a malformed message, missing token or absent initial self-admission.
func faultPeer(t *testing.T, p *testListPublisher, l *testLauncher, digest string, pair ListPair) (*custody.Handoff, *custody.Keyring, *custody.ListState, []byte) {
	t.Helper()
	identity, err := custody.NewIdentity(newTestRand("probe-" + digest))
	if err != nil {
		t.Fatal(err)
	}
	lists, err := custody.NewListState(digest, p, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = lists.Offer(context.Background(), pair.Document, pair.Bundle); err != nil {
		t.Fatal(err)
	}
	kr, err := custody.NewKeyring(custody.KeyringOptions{Now: time.Now, Rand: newTestRand("probe-epoch-" + digest), SelfDigest: digest, SelfZone: "us-central1-a", Lists: lists})
	if err != nil {
		t.Fatal(err)
	}
	h, err := custody.NewHandoff(custody.HandoffOptions{Identity: identity, Keyring: kr, Lists: lists, Tokens: l, Now: time.Now, Rand: newTestRand("probe-request-" + digest)})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := l.mintFor(digest, "us-central1-a", "probe")(context.Background(), custody.AudiencePeer, identity.Binding())
	if err != nil {
		t.Fatal(err)
	}
	return h, kr, lists, tok
}

// While the list names more than one image no instance makes an epoch: a
// release that has not ended holds the epochs it began with and no other.
func faultNoneMade(f *nineFleet, ids []string) {
	f.t.Helper()
	for _, id := range faultInventory(f) {
		if !slices.Contains(ids, id) {
			f.t.Fatalf("epoch %s was made under a list that names more than one image", id)
		}
	}
}
func faultAuthorization(f *nineFleet) {
	f.t.Helper()
	donor := f.live[0].node.mgr
	allowed := f.live[0].node.digest
	rogue := testDigest("never-in-fleet-list")
	// An instance makes an epoch only under a list that names its image
	// alone. The peer makes its epoch under such a list, older still, and
	// then accepts the one that names both.
	alone := f.lists.buildPair(f.start.Add(-2*time.Second).Unix(), rogue)
	old := f.lists.buildPair(f.start.Add(-time.Second).Unix(), allowed, rogue)
	clean := newTestLauncher()
	h, kr, peerLists, tok := faultPeer(f.t, f.lists, clean, rogue, alone)
	if _, err := kr.Create(); err != nil {
		f.t.Fatal(err)
	}
	if adopted, err := peerLists.Offer(context.Background(), old.Document, old.Bundle); err != nil || !adopted {
		f.t.Fatalf("peer did not accept the list that names both: adopted=%v error=%v", adopted, err)
	}
	req, _, err := h.BuildRequest(tok)
	if err != nil {
		f.t.Fatal(err)
	}
	if b, _, err := donor.handoff.Answer(context.Background(), req, donor.getPeerToken()); len(b) != 0 || custody.RefusalReason(err) != custody.ReasonDigestNotListed {
		f.t.Fatalf("unauthorized recipient: bytes=%d error=%v", len(b), err)
	}
	list, bundle, err := donor.lists.Accepted()
	if err != nil {
		f.t.Fatal(err)
	}
	// Rebuild the exact current list bytes via its canonical publisher pair.
	current := f.lists.buildPair(list.IssuedAt(), list.Digests()...)
	current.Bundle = bundle
	receiver, rkr, _, rtok := faultPeer(f.t, f.lists, clean, allowed, current)
	req, _, err = receiver.BuildRequest(rtok)
	if err != nil {
		f.t.Fatal(err)
	}
	answer, _, err := h.Answer(context.Background(), req, tok)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err = receiver.Accept(context.Background(), answer); custody.RefusalReason(err) != custody.ReasonDigestNotListed || len(rkr.Records()) != 0 {
		f.t.Fatalf("unauthorized donor accepted: %v", err)
	}
}

func TestCustodyFleetReleaseOverlap(t *testing.T) {
	// Production: substitute, zero unavailable, 600s readiness hold. Cover
	// default MAX_SURGE=3 and the script's autoscaled formula:
	// max(3, zones * max(2, ceil(regionalSize/2))). Four regions allow the
	// actual first / two concurrent / last cohorts. Readiness is independent
	// of custody and immediate here; capacity delay is not claimed.
	for _, shape := range []struct {
		name        string
		size, zones int
		autoscaled  bool
	}{
		{"fixed", 4, 3, false}, {"autoscaled", 6, 3, true},
	} {
		for _, cohorts := range []struct {
			name    string
			regions [][]int
		}{
			{"two_regions", [][]int{{1, 2}}}, {"first_two_last", [][]int{{0}, {1, 2}, {3}}},
		} {
			t.Run(shape.name+"/"+cohorts.name, func(t *testing.T) {
				nineRun(t, func(t *testing.T) {
					var replacementZone string
					regionNames := []string{"us-central1", "us-east1", "europe-west1", "asia-southeast1"}
					f := newNineFleetConfigured(t, shape.size*4, 4, func(f *nineFleet) {
						f.zoneFor = func(region, index int) string {
							if replacementZone != "" {
								return replacementZone
							}
							return fmt.Sprintf("%s-%c", regionNames[region], 'a'+rune((index/4)%shape.zones))
						}
					})
					defer f.stop()
					defer f.summary()
					ids := faultWarm(f)
					f.issue(true)
					surge := 3
					if shape.autoscaled {
						surge = max(surge, shape.zones*max(2, (shape.size+1)/2))
					}
					peakLive := len(f.live)
					baseSize := len(f.live)
					for _, regions := range cohorts.regions {
						oldByRegion := map[int][]*nineNode{}
						for _, region := range regions {
							for _, n := range f.live {
								if strings.HasPrefix(n.node.zone, regionNames[region]+"-") {
									oldByRegion[region] = append(oldByRegion[region], n)
								}
							}
						}
						for first := 0; first < shape.size; first += surge {
							var old []*nineNode
							added := 0
							for _, region := range regions {
								last := min(first+surge, shape.size)
								old = append(old, oldByRegion[region][first:last]...)
								for i := first; i < last; i++ {
									replacementZone = oldByRegion[region][i].node.zone
									faultStart(f, region)
									replacementZone = ""
									added++
								}
							}
							peakLive = max(peakLive, len(f.live))
							if len(f.live)-baseSize != added || added > surge*len(regions) {
								t.Fatal("regional surge exceeded")
							}
							faultAdvance(f, 10*time.Minute, ids)
							faultConverged(f, ids)
							faultStop(f, old)
							faultSurvival(f, ids)
						}
					}
					faultAdvance(f, faultRecovery, ids)
					faultConverged(f, ids)
					faultNoneMade(f, ids)
					faultAuthorization(f)
					t.Logf("scenario=overlap shape=%s cohorts=%v regional_size=%d zones=%d surge_limit=%d peak_live=%d hold=10m recovery_bound=%s preserved=%d", shape.name, cohorts.regions, shape.size, shape.zones, surge, peakLive, faultRecovery, len(ids))
				})
			})
		}
	}
}

func TestCustodyFleetListTransition(t *testing.T) {
	// Production: custody publication is asynchronous to rollout. Each host
	// supplies its own signed pair; old+new precedes final new-only. Admission
	// delay is not shortened and a live old holder is retained until recovery.
	for _, delay := range []time.Duration{0, time.Minute, 5 * time.Minute, 15 * time.Minute} {
		t.Run(fmt.Sprintf("admission_%s", delay), func(t *testing.T) {
			nineRun(t, func(t *testing.T) {
				f := newNineFleet(t)
				defer f.stop()
				defer f.summary()
				ids := faultWarm(f)
				old := slices.Clone(f.live)
				oldPair := f.lists.pairs[0]
				digest := testDigest("transition-new")
				f.digests = append(f.digests, digest)
				if delay == 0 {
					f.lists.publish(f.digests...)
				}
				fresh := faultStart(f, 0, 1, 2)
				faultAdvance(f, delay, ids)
				if delay > 0 {
					for _, n := range fresh {
						if len(epochIDSet(n.node.mgr.Keyring())) != 0 {
							t.Fatal("unlisted new image received or created an epoch")
						}
					}
				}
				pair := f.lists.buildPair(time.Now().Unix(), f.digests...)
				f.lists.mu.Lock()
				f.lists.hostPairs = []ListPair{oldPair, pair}
				f.lists.hostFailed = []bool{false, false}
				f.lists.mu.Unlock()
				faultAdvance(f, faultRecovery, ids)
				faultConverged(f, ids)
				// A newer list from either host wins; a stale first host cannot roll it back.
				for _, n := range f.live {
					list, _, err := n.node.mgr.lists.Accepted()
					if err != nil || !list.Contains(digest) {
						t.Fatal("fresh second host not adopted")
					}
				}
				faultStop(f, old)
				final := f.lists.buildPair(time.Now().Unix(), digest)
				f.lists.mu.Lock()
				f.lists.hostPairs = []ListPair{final, final}
				f.lists.mu.Unlock()
				faultAdvance(f, faultRecovery, ids)
				faultConverged(f, ids)
				faultAuthorization(f)
				t.Logf("scenario=list delay=%s hosts=stale+new final=after_old_stop recovery_bound=%s preserved=%d", delay, faultRecovery, len(ids))
			})
		})
	}
	t.Run("both_hosts_fail", func(t *testing.T) {
		nineRun(t, func(t *testing.T) {
			f := newNineFleet(t)
			defer f.stop()
			defer f.summary()
			ids := faultWarm(f)
			f.lists.mu.Lock()
			f.lists.hostPairs = []ListPair{f.lists.pairs[0], f.lists.pairs[0]}
			f.lists.hostFailed = []bool{true, true}
			f.lists.mu.Unlock()
			f.digests = append(f.digests, testDigest("fetch-outage-new"))
			fresh := faultStart(f, 0, 1, 2)
			faultAdvance(f, 15*time.Minute, ids)
			for _, n := range fresh {
				if len(epochIDSet(n.node.mgr.Keyring())) != 0 {
					t.Fatal("unlisted replacement imported during fetch outage")
				}
			}
			pair := f.lists.buildPair(time.Now().Unix(), f.digests...)
			f.lists.mu.Lock()
			f.lists.hostPairs = []ListPair{pair, pair}
			f.lists.hostFailed = []bool{false, false}
			f.lists.mu.Unlock()
			faultAdvance(f, faultRecovery, ids)
			faultConverged(f, ids)
			faultNoneMade(f, ids)
			faultAuthorization(f)
			t.Logf("scenario=list both_hosts_failed=15m recovery_bound=%s preserved=%d", faultRecovery, len(ids))
		})
	})
	t.Run("admission_after_all_old_deleted", func(t *testing.T) {
		nineRun(t, func(t *testing.T) {
			f := newNineFleet(t)
			defer f.stop()
			defer f.summary()
			ids := faultWarm(f)
			old := slices.Clone(f.live)
			digest := testDigest("admission-after-loss")
			f.digests = append(f.digests, digest)
			fresh := faultStart(f, 0, 1, 2)
			faultAdvance(f, 10*time.Minute, ids)
			for _, n := range fresh {
				if len(epochIDSet(n.node.mgr.Keyring())) != 0 {
					t.Fatal("unlisted image acquired an epoch")
				}
			}
			faultStop(f, old)
			faultAdvance(f, 5*time.Minute, nil)
			f.lists.publish(f.digests...)
			// Once admitted, 2m fetch + 5m cold wait + 2m import + 1m sample. The
			// list still names the image of before, so no epoch is made, however
			// long the instances have waited.
			faultAdvance(f, 10*time.Minute, nil)
			for _, n := range f.live {
				if l, _, err := n.node.mgr.lists.Accepted(); err != nil || !l.Contains(digest) {
					t.Fatalf("late admission not accepted on %s: %v", n.node.name, err)
				}
			}
			if made := faultInventory(f); len(made) != 0 {
				t.Fatalf("epochs %v made under a list that names two images", made)
			}
			// The release's last step names the new image alone. 2m fetch + 45s
			// to the next attempt + 2m import + 1m sample.
			f.lists.publish(digest)
			faultAdvance(f, listFetchInterval+requestIntervalNeedsEpoch+ownRequestWatchDuration+time.Minute, nil)
			for _, id := range ids {
				for _, n := range f.live {
					if faultHeld(n, id) {
						t.Fatal("lost epoch recovered after every old boot died")
					}
				}
			}
			if len(faultInventory(f)) == 0 {
				t.Fatal("fleet did not recover cold after late admission")
			}
			faultConverged(f, faultInventory(f))
			faultAuthorization(f)
			t.Logf("scenario=list admission=15m deletion=10m old_epochs_lost=%d transitional=10m cold_recovery_bound=%s", len(ids), listFetchInterval+requestIntervalNeedsEpoch+ownRequestWatchDuration+time.Minute)
		})
	})

	t.Run("final_before_import", func(t *testing.T) {
		nineRun(t, func(t *testing.T) {
			f := newNineFleet(t)
			defer f.stop()
			defer f.summary()
			ids := faultWarm(f)
			old := slices.Clone(f.live)
			oldDigest := f.digests[0]
			digest := testDigest("final-early-new")
			f.digests = append(f.digests, digest)
			f.lists.publish(digest) // old holders adopt even though no longer listed.
			faultAdvance(f, 3*time.Minute, ids)
			for _, n := range old {
				l, _, err := n.node.mgr.lists.Accepted()
				if err != nil || l.Contains(oldDigest) {
					t.Fatal("old instance did not adopt removing list")
				}
				if _, err := n.node.mgr.Keyring().Create(); custody.RefusalReason(err) != custody.ReasonSelfNotListed {
					t.Fatalf("removed image created: %v", err)
				}
			}
			fresh := faultStart(f, 0, 1, 2)
			// The old holder may export TO a listed image, but that image must refuse
			// the unlisted donor. Show both halves with a real encrypted response.
			req, _, err := fresh[0].node.mgr.handoff.BuildRequest(fresh[0].node.mgr.getPeerToken())
			if err != nil {
				t.Fatal(err)
			}
			b, _, err := old[0].node.mgr.handoff.Answer(context.Background(), req, old[0].node.mgr.getPeerToken())
			if err != nil || len(b) == 0 {
				t.Fatalf("removed holder cannot export to listed recipient: %v", err)
			}
			if _, err = fresh[0].node.mgr.handoff.Accept(context.Background(), b); custody.RefusalReason(err) != custody.ReasonDigestNotListed {
				t.Fatalf("new instance took epoch from removed donor: %v", err)
			}
			faultAdvance(f, 3*time.Minute, ids)
			for _, n := range fresh {
				for _, id := range ids {
					if faultHeld(n, id) {
						t.Fatal("removed donor epoch imported")
					}
				}
			}
			faultStop(f, old)
			// Design's loss case: all permitted delivery paths disappeared before
			// replacement. A still-alive but unlisted donor was not a usable path.
			faultAdvance(f, 7*time.Minute, nil)
			for _, id := range ids {
				for _, n := range f.live {
					if faultHeld(n, id) {
						t.Fatal("old epoch recovered from unlisted donor")
					}
				}
			}
			if len(faultInventory(f)) == 0 {
				t.Fatal("no cold recovery after list-removal loss")
			}
			faultConverged(f, faultInventory(f))
			faultAuthorization(f)
			t.Logf("scenario=list final=before_import removed_old_keeps=true exports_to_listed=true new_rejects_removed=true old_epochs_lost=%d cold_recovery_bound=7m", len(ids))
		})
	})
}

func TestCustodyFleetDropFaults(t *testing.T) {
	// Production: slow GCS, 20s deadlines, committed writes with a lost reply,
	// intermittent read/delete failures, and a polluted prefix. The store is
	// strongly consistent; this does not claim to exercise HTTP/GCS transport.
	nineRun(t, func(t *testing.T) {
		var mu sync.Mutex
		phase := 0
		counts := map[string]int{}
		timedOut, ambiguous := 0, 0
		readFailures, deleteFailures := 0, 0
		requestReads := map[int]int{}
		responseReads := map[string]int{}
		reqPages, answerPages, reqContinuation, answerContinuation := 0, 0, 0, 0
		flooded := false
		f := newNineFleetConfigured(t, 12, 3, func(f *nineFleet) {
			f.configure = func(m *Manager) {
				index := len(f.all)
				previous := m.testLoopPass
				m.testLoopPass = func(loop string) {
					previous(loop)
					if loop == "requests_in" {
						mu.Lock()
						requestReads[index] = 0
						mu.Unlock()
					}
				}
			}
			f.wrapStore = func(base Store, index int) Store {
				return &scriptedStore{Store: base,
					before: func(ctx context.Context, op, name string) error {
						mu.Lock()
						p := phase
						counts[op]++
						call := counts[op]
						if op == "read" {
							if strings.HasPrefix(name, prefixRequests) {
								requestReads[index]++
								if requestReads[index] > requestPollExamineLimit {
									f.t.Errorf("request pass exceeded 20 examined objects")
								}
							}
							if strings.HasPrefix(name, prefixResponses) {
								key := fmt.Sprintf("%d/%s", index, name[:strings.LastIndex(name, "/")+1])
								responseReads[key]++
								if responseReads[key] > responsePollExamineLimit {
									f.t.Errorf("response poll exceeded 8 examined objects")
								}
							}
						}
						mu.Unlock()
						if p == 1 && op == "list" {
							if waitTimer(ctx, storeCallTimeout+time.Second) {
								f.t.Errorf("store call exceeded its 20-second deadline")
								return errors.New("deadline missing")
							}
							mu.Lock()
							timedOut++
							mu.Unlock()
							return ctx.Err()
						}
						if p == 2 {
							if !waitTimer(ctx, 2*time.Second) {
								return ctx.Err()
							}
							if op == "read" && call%7 == 0 || op == "delete" && call%5 == 0 {
								mu.Lock()
								if op == "read" {
									readFailures++
								} else {
									deleteFailures++
								}
								mu.Unlock()
								return errors.New("intermittent drop fault")
							}
						}
						return nil
					},
					afterCreate: func(ctx context.Context, name string, b []byte) error {
						mu.Lock()
						p := phase
						plant := p == 0 && index == 12 && !flooded && strings.HasPrefix(name, prefixRequests)
						if plant {
							flooded = true
						}
						mu.Unlock()
						if plant {
							id := strings.TrimSuffix(strings.TrimPrefix(name, prefixRequests), ".json")
							for i := 0; i < 80; i++ {
								f.drop.plant(fmt.Sprintf("%s%s/!foreign-%03d", prefixResponses, id, i), []byte("not protocol"), time.Now(), 0)
							}
						}
						if p == 2 && strings.HasPrefix(name, prefixRequests) {
							mu.Lock()
							ambiguous++
							mu.Unlock()
							return errors.New("create committed; reply lost")
						}
						return nil
					},
					afterList: func(prefix, after string, limit int, objects []ObjectInfo) {
						mu.Lock()
						defer mu.Unlock()
						if prefix == prefixRequests && limit > requestPollListLimit {
							f.t.Errorf("request listing exceeded 200 names")
						}
						if strings.HasPrefix(prefix, prefixResponses) && prefix != prefixResponses {
							if limit > responsePollListLimit {
								f.t.Errorf("answer listing exceeded 64 names")
							}
							responseReads[fmt.Sprintf("%d/%s", index, prefix)] = 0
						}
						if prefix == prefixRequests && limit == requestPollListLimit {
							if len(objects) == 200 {
								reqPages++
							}
							if after != "" {
								reqContinuation++
							}
						}
						if strings.HasPrefix(prefix, prefixResponses) && prefix != prefixResponses && limit == responsePollListLimit {
							if len(objects) == 64 {
								answerPages++
							}
							if after != "" {
								answerContinuation++
							}
						}
					},
				}
			}
		})
		defer f.stop()
		defer f.summary()
		ids := faultWarm(f)
		for i := 0; i < 240; i++ {
			f.drop.plant(fmt.Sprintf("%s!foreign-%03d", prefixRequests, i), []byte("not protocol"), time.Now(), 0)
		}
		mu.Lock()
		phase = 1
		mu.Unlock()
		f.issue(true)
		faultStart(f, 0, 1, 2)
		faultAdvance(f, 2*time.Minute, ids)
		mu.Lock()
		phase = 2
		mu.Unlock()
		faultAdvance(f, 3*time.Minute, ids)
		mu.Lock()
		phase = 0
		mu.Unlock()
		faultAdvance(f, 10*time.Minute, ids)
		faultConverged(f, ids)
		faultAuthorization(f)
		mu.Lock()
		stats := []int{timedOut, ambiguous, reqPages, answerPages, reqContinuation, answerContinuation, readFailures, deleteFailures}
		mu.Unlock()
		for i, n := range stats {
			if n == 0 {
				t.Errorf("fault/continuation %d not exercised: %v", i, stats)
			}
		}
		// Once the service recovers, 240 foreign requests plus 80 answers fit in
		// four 100-delete sweeps even with only one cleaner. 65m allows their
		// one-hour age, four sweeps and a phase boundary; do not exempt leakage.
		faultAdvance(f, 65*time.Minute, ids)
		// A replacement that cannot import during the outage makes no epoch of
		// its own: the list names two images from the release's start.
		faultNoneMade(f, ids)
		faultConverged(f, faultInventory(f))
		f.drop.mu.Lock()
		for name, obj := range f.drop.objects {
			if time.Since(obj.created) > cleanupMaxAge+5*sweepInterval {
				t.Errorf("cleanup failed after recovery: %s", name)
			}
		}
		f.drop.mu.Unlock()
		t.Logf("scenario=drop timeout=%d ambiguous=%d request_full_pages=%d answer_full_pages=%d request_continuations=%d answer_continuations=%d read_failures=%d delete_failures=%d recovery_bound=10m cleanup_bound=65m", stats[0], stats[1], stats[2], stats[3], stats[4], stats[5], stats[6], stats[7])
	})
}

func TestCustodyFleetAttestationFaults(t *testing.T) {
	// Production: launcher latency and outages while new VMs boot. The HMAC
	// fixture still enforces token time/binding; it does not model Google's
	// JWKS or the public launcher's shared serving queue.
	for _, outage := range []time.Duration{35 * time.Minute, 65 * time.Minute} {
		t.Run(outage.String(), func(t *testing.T) {
			nineRun(t, func(t *testing.T) {
				var launchers []*testLauncher
				unavailable := false
				f := newNineFleetConfigured(t, 12, 3, func(f *nineFleet) {
					f.launcherFor = func(index int) *testLauncher {
						l := newTestLauncher()
						l.mintDelay = time.Duration(1+index%3) * time.Second
						l.failPeerMint = unavailable
						l.failDocMint = unavailable
						launchers = append(launchers, l)
						return l
					}
				})
				defer f.stop()
				defer f.summary()
				ids := faultWarm(f)
				// Begin after a refresh, away from its timer instant. 35m crosses the
				// next 30m refresh; 65m additionally crosses withdrawal and expiry.
				faultAdvance(f, 2*time.Minute, ids)
				unavailable = true
				for _, l := range launchers {
					l.mu.Lock()
					l.failPeerMint = true
					l.failDocMint = true
					l.mu.Unlock()
				}
				f.issue(true)
				f.replace([]int{0, 1, 2})
				withdrawn := 0
				clean := newTestLauncher()
				for elapsed := time.Duration(0); elapsed < outage; elapsed += time.Minute {
					faultAdvance(f, time.Minute, ids)
					for _, n := range f.live {
						body, ok := n.node.mgr.SealingKey()
						if ok {
							env := verifySealingKeyEnvelope(t, clean, []byte(body))
							if time.Since(env.Evidence.IssuedAt) >= docTokenWithdrawAge {
								t.Fatalf("FINDING document still published at token age %s, design withdrawal=55m", time.Since(env.Evidence.IssuedAt))
							}
						} else if n.started.Equal(f.start) {
							withdrawn++
						}
					}
					for _, n := range f.live[:3] {
						if n.node.mgr.Keyring() != nil {
							t.Fatal("replacement booted without a mint during total outage")
						}
					}
				}
				if outage > time.Hour && withdrawn == 0 {
					t.Fatal("65m outage did not observe document withdrawal")
				}
				unavailable = false
				for _, l := range launchers {
					l.mu.Lock()
					l.failPeerMint = false
					l.failDocMint = false
					l.mu.Unlock()
				}
				faultAdvance(f, faultRecovery, ids)
				faultConverged(f, ids)
				for _, n := range f.live {
					body, ok := n.node.mgr.SealingKey()
					if !ok {
						t.Errorf("FINDING attestation recovery: %s has no published document after the derived recovery bound", n.node.name)
						continue
					}
					verifySealingKeyEnvelope(t, newTestLauncher(), []byte(body))
				}
				// Slow verification and then failed verification on every instance;
				// surviving holders retain their epochs and new boots cannot import.
				for _, l := range launchers {
					l.mu.Lock()
					l.verifyDelay = 2 * time.Second
					l.failVerify = true
					l.mu.Unlock()
				}
				// Replacement verifier also fails after startup; mint is available.
				fresh := faultStart(f, 0)
				launchers[len(launchers)-1].mu.Lock()
				launchers[len(launchers)-1].verifyDelay = 2 * time.Second
				launchers[len(launchers)-1].failVerify = true
				launchers[len(launchers)-1].mu.Unlock()
				faultAdvance(f, 3*time.Minute, ids)
				for _, id := range ids {
					if faultHeld(fresh[0], id) {
						t.Fatal("failed peer verification admitted epoch")
					}
				}
				for _, l := range launchers {
					l.mu.Lock()
					l.failVerify = false
					l.mu.Unlock()
				}
				// Verification stays slow while recovery is measured. Twelve contenders
				// serialize per node at 2s, so allow an additional full request cycle.
				faultAdvance(f, faultRecovery+nineSpreadGrace, ids)
				faultConverged(f, ids)
				for _, n := range f.live {
					body, ok := n.node.mgr.SealingKey()
					if !ok {
						t.Errorf("FINDING attestation recovery: %s has no published document after the derived recovery bound", n.node.name)
						continue
					}
					verifySealingKeyEnvelope(t, newTestLauncher(), []byte(body))
				}
				for _, l := range launchers {
					l.mu.Lock()
					if l.maxConcurrentMint > 1 || l.maxConcurrentVerify > 1 {
						t.Errorf("launcher serialization exceeded: mint=%d verify=%d", l.maxConcurrentMint, l.maxConcurrentVerify)
					}
					l.verifyDelay = 0
					l.mu.Unlock()
				}
				faultNoneMade(f, ids)
				faultAuthorization(f)
				t.Logf("scenario=attestation mint_delay=1..3s outage=%s replacement_count=3 withdrawn_samples=%d mint_recovery_bound=%s verify_recovery_bound=%s", outage, withdrawn, faultRecovery, faultRecovery+nineSpreadGrace)
			})
		})
	}
}

func TestCustodyFleetClockOffsets(t *testing.T) {
	// Production measurements are 5--10s; the list/core allowance is 5m
	// (the token verifier separately permits only 60s future iat). Issuer and
	// store clocks stay common; only the enclave's clock is offset. We do not
	// mint issuer tokens at the skewed enclave's time.
	for _, offset := range []time.Duration{5 * time.Second, -10 * time.Second, -5*time.Minute + time.Second, -5*time.Minute - time.Second, 5*time.Minute - time.Second, 5*time.Minute + time.Second} {
		t.Run(offset.String(), func(t *testing.T) {
			nineRun(t, func(t *testing.T) {
				f := newNineFleetConfigured(t, 12, 3, func(f *nineFleet) {
					f.offsetFor = func(index int) time.Duration {
						if index >= 12 {
							return offset
						}
						return 0
					}
					f.launcherFor = func(index int) *testLauncher {
						l := newTestLauncher()
						skew := f.offsetFor(index)
						l.verifyNowFn = func() time.Time { return time.Now().Add(skew) }
						return l
					}

				})
				defer f.stop()
				defer f.summary()
				ids := faultWarm(f)
				f.issue(true)
				fresh := faultStart(f, 0, 1, 2)
				// At -301s a list issued now is one second beyond the five-minute
				// allowance. At -299s it is accepted. Do not judge on a timer boundary.
				for _, n := range fresh {
					_, _, err := n.node.mgr.lists.Accepted()
					if offset < -5*time.Minute && err == nil {
						t.Fatal("outside-skew future list accepted")
					}
					if offset >= -5*time.Minute && err != nil {
						t.Fatalf("inside-skew list refused: %v", err)
					}
				}
				joinIDs := slices.Clone(ids)
				if offset > 0 {
					// An instance makes an epoch only under a list that names its
					// image alone. The replacement is given one, makes its epoch,
					// and then the fleet is given a list that names both images
					// again, as a release back to the old image would. Each is dated
					// a second after the one before: no time passes here.
					creator := fresh[0].node.mgr
					alone := f.lists.buildPair(time.Now().Unix()+1, fresh[0].node.digest)
					if adopted, err := creator.lists.Offer(context.Background(), alone.Document, alone.Bundle); err != nil || !adopted {
						t.Fatalf("list of one image not accepted: adopted=%v error=%v", adopted, err)
					}
					epoch, err := creator.Keyring().Create()
					if err != nil {
						t.Fatal(err)
					}
					both := f.lists.publishAt(time.Now().Unix()+2, f.digests...)
					if adopted, err := creator.lists.Offer(context.Background(), both.Document, both.Bundle); err != nil || !adopted {
						t.Fatalf("list of both images not accepted: adopted=%v error=%v", adopted, err)
					}
					requester := f.live[0].node.mgr
					pair := f.lists.pairs[0]
					if _, err := requester.lists.Offer(context.Background(), pair.Document, pair.Bundle); err != nil {
						t.Fatal(err)
					}
					req, _, err := requester.handoff.BuildRequest(requester.getPeerToken())
					if err != nil {
						t.Fatal(err)
					}
					response, _, err := fresh[0].node.mgr.handoff.Answer(context.Background(), req, fresh[0].node.mgr.getPeerToken())
					if err != nil {
						t.Fatal(err)
					}
					result, err := requester.handoff.Accept(context.Background(), response)
					if err != nil {
						t.Fatal(err)
					}
					if offset > 5*time.Minute {
						if faultHeld(f.live[0], epoch.EpochID.String()) || !slices.ContainsFunc(result.Refused, func(r custody.EpochRefusal) bool {
							return r.EpochID == epoch.EpochID && r.Reason == custody.ReasonEpochNotYetValid
						}) {
							t.Fatal("outside-skew future epoch accepted")
						}
					} else if !faultHeld(f.live[0], epoch.EpochID.String()) {
						t.Fatal("inside-skew epoch refused")
					}
					ids = append(ids, epoch.EpochID.String())
				}

				// A slow clock catches up to list admission after one second, but
				// the verifier's separate 60s token-iat rule can delay imports much
				// longer near -5m. Allow 4m1s to reach the 60s iat window,
				// 2m list fetch, 45s request, 2m watch and 1m sample (<10m).
				bound := 10 * time.Minute
				faultAdvance(f, bound, ids)
				for _, n := range fresh {
					// Once a node has any sealing epoch it uses the steady interval.
					// Only the established epochs have the cold-join deadline.
					for _, id := range joinIDs {
						if !faultHeld(n, id) {
							t.Errorf("FINDING skewed replacement %s lacks %s after 10m join bound", n.node.name, id)
						}
					}
				}
				if offset > 0 {
					faultAdvance(f, nineSpreadGrace, ids)
				}
				faultConverged(f, ids)
				faultNoneMade(f, ids)
				faultAuthorization(f)
				t.Logf("scenario=clock offset=%s list_allowance=5m token_future_allowance=60s recovery_bound=%s injected_epoch_spread_bound=%s preserved=%d", offset, bound, nineSpreadGrace, len(ids))
			})
		})
	}
}

// A barrier in verification of an already-decrypted bundle: cancellation must
// leave the import atomic. The arm is set by the response read; this peer's
// incoming-request loop is blocked, so no other hand-off can consume it.
type faultImportVerifier struct {
	custody.ListVerifier
	mu      sync.Mutex
	armed   bool
	reached chan struct{}
}

func (v *faultImportVerifier) VerifyCustodyList(ctx context.Context, b, bundle []byte) (time.Time, error) {
	v.mu.Lock()
	armed := v.armed
	v.armed = false
	v.mu.Unlock()
	if armed {
		select {
		case v.reached <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return time.Time{}, ctx.Err()
	}
	return v.ListVerifier.VerifyCustodyList(ctx, b, bundle)
}

func TestCustodyFleetInterruptedOperations(t *testing.T) {
	// Production: process termination after an acknowledged write or during
	// import. Cancellation at a named dependency boundary aborts the in-flight
	// operation; no test calls Run again on the dead boot or reuses its keys.
	for _, point := range []string{"request", "answer", "lock", "import"} {
		t.Run(point, func(t *testing.T) {
			nineRun(t, func(t *testing.T) {
				type hit struct {
					index int
					name  string
				}
				reached := make(chan hit, 1)
				var mu sync.Mutex
				armed := point == "lock"
				used := false
				importer := &faultImportVerifier{reached: make(chan struct{}, 1)}
				f := newNineFleetConfigured(t, 12, 3, func(f *nineFleet) {
					importer.ListVerifier = f.lists
					f.wrapStore = func(base Store, index int) Store {
						return &scriptedStore{Store: base,
							before: func(ctx context.Context, op, name string) error {
								if point == "import" && index == 12 && op == "list" && name == prefixRequests {
									<-ctx.Done()
									return ctx.Err()
								}
								return nil
							},
							afterRead: func(ctx context.Context, name string, b []byte) error {
								if point == "import" && index == 12 && strings.HasPrefix(name, prefixResponses) {
									importer.mu.Lock()
									importer.armed = true
									importer.mu.Unlock()
								}
								return nil
							},
							afterCreate: func(ctx context.Context, name string, b []byte) error {
								mu.Lock()
								match := armed && !used && (point == "request" && index == 12 && strings.HasPrefix(name, prefixRequests) || point == "answer" && index < 12 && strings.HasPrefix(name, prefixResponses) || point == "lock" && name == lockCreateObject)
								if match {
									used = true
								}
								mu.Unlock()
								if match {
									reached <- hit{index, name}
									<-ctx.Done()
									return ctx.Err()
								}
								return nil
							},
						}
					}
					f.configure = func(m *Manager) {
						if point == "import" && len(f.all) == 12 {
							m.opts.Lists = importer
						}
					}
				})
				defer f.stop()
				defer f.summary()
				f.faultWork = true
				var ids []string
				if point != "lock" {
					ids = faultWarm(f)
					f.issue(true)
					mu.Lock()
					armed = true
					mu.Unlock()
					faultStart(f, 0)
				}
				var stopped *nineNode
				if point == "import" {
					select {
					case <-importer.reached:
					case <-time.After(ownRequestWatchDuration):
						t.Fatal("import barrier never reached")
					}
					stopped = f.all[12]
					for _, id := range ids {
						if faultHeld(stopped, id) {
							t.Fatal("import committed before bundled-list verification")
						}
					}
				} else {
					select {
					case h := <-reached:
						stopped = f.all[h.index]
						if obj, ok := f.drop.get(h.name); !ok || len(obj.data) == 0 {
							t.Fatal("crash barrier did not leave acknowledged object")
						}
					case <-time.After(coldStartWait + ownRequestWatchDuration):
						t.Fatalf("%s barrier not reached", point)
					}
				}
				faultStop(f, []*nineNode{stopped})
				if point == "lock" {
					if len(faultInventory(f)) != 0 {
						t.Fatal("epoch made before the lock owner's interrupted create completed")
					}
					// Store lock age is 10m; next cold retry <=45s, import watch 2m,
					// plus one sampled minute. The orphan lock must not wedge the fleet.
					faultAdvance(f, createLockMaxAge+requestIntervalNeedsEpoch+ownRequestWatchDuration+time.Minute, nil)
					ids = faultInventory(f)
					if len(ids) == 0 {
						t.Fatal("orphan lock blocked cold recovery")
					}
				} else {
					faultSurvival(f, ids)
					if point == "import" {
						for _, id := range ids {
							if faultHeld(stopped, id) {
								t.Fatal("canceled partial import changed dead keyring")
							}
						}
					}
					faultStart(f, 0)
					faultAdvance(f, faultRecovery, ids)
				}
				faultConverged(f, ids)
				if point != "lock" {
					faultNoneMade(f, ids)
				}
				faultAuthorization(f)
				t.Logf("scenario=interruption point=%s stopped=%s preserved=%d recovery_bound=%s lock_recovery_bound=%s", point, stopped.node.name, len(ids), faultRecovery, createLockMaxAge+requestIntervalNeedsEpoch+ownRequestWatchDuration+time.Minute)
			})
		})
	}
	// A successor can recover ciphertext addressed to its still-live private
	// key after every donor dies. This is deliberately distinct from F02.
	t.Run("answer_survives_all_donors", func(t *testing.T) {
		nineRun(t, func(t *testing.T) {
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			f := newNineFleetConfigured(t, 12, 3, func(f *nineFleet) {
				f.wrapStore = func(base Store, index int) Store {
					return &scriptedStore{Store: base, before: func(ctx context.Context, op, name string) error {
						if index == 12 && op == "read" && strings.HasPrefix(name, prefixResponses) {
							select {
							case entered <- struct{}{}:
							default:
							}
							select {
							case <-release:
								return nil
							case <-ctx.Done():
								return ctx.Err()
							}
						}
						return nil
					}}
				}
			})
			defer f.stop()
			defer f.summary()
			ids := faultWarm(f)
			old := slices.Clone(f.live)
			f.issue(true)
			fresh := faultStart(f, 0)
			select {
			case <-entered:
			case <-time.After(time.Minute):
				t.Fatal("no response read to pause")
			}
			if len(epochIDSet(fresh[0].node.mgr.Keyring())) != 0 {
				t.Fatal("recipient imported before read barrier")
			}
			if f.drop.countPrefix(prefixResponses) == 0 {
				t.Fatal("no answer before last donor stops")
			}
			faultStop(f, old)
			close(release)
			synctest.Wait()
			faultAdvance(f, faultRecovery, nil)
			faultConverged(f, ids)
			faultNoneMade(f, ids)
			faultAuthorization(f)
			t.Logf("scenario=interruption answer_after_last_donor preserved=%d recovery_bound=%s", len(ids), faultRecovery)
		})
	})
}
