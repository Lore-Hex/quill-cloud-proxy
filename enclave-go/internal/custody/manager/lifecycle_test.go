package manager

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestNewRejectsMissingOptions(t *testing.T) {
	store := newMemStore()
	launcher := newTestLauncher()
	lists := newTestListPublisher()
	logs := &testLog{}
	full := func() Options {
		return Options{
			Store:      store,
			Mint:       launcher.mintFor(testDigest("v1"), "us-central1-a", "vm-1"),
			SelfClaims: launcher.SelfClaims,
			Tokens:     launcher,
			Lists:      lists,
			FetchLists: lists.FetchLists,
			Now:        time.Now,
			Rand:       newTestRand("opts"),
			Logf:       logs.Logf,
		}
	}

	cases := []struct {
		name   string
		mutate func(*Options)
	}{
		{"nil Store", func(o *Options) { o.Store = nil }},
		{"nil Mint", func(o *Options) { o.Mint = nil }},
		{"nil SelfClaims", func(o *Options) { o.SelfClaims = nil }},
		{"nil Tokens", func(o *Options) { o.Tokens = nil }},
		{"nil Lists", func(o *Options) { o.Lists = nil }},
		{"nil FetchLists", func(o *Options) { o.FetchLists = nil }},
		{"nil Now", func(o *Options) { o.Now = nil }},
		{"nil Rand", func(o *Options) { o.Rand = nil }},
		{"nil Logf", func(o *Options) { o.Logf = nil }},
	}

	if _, err := New(full()); err != nil {
		t.Fatalf("New(full) failed: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := full()
			tc.mutate(&opts)
			if _, err := New(opts); err == nil {
				t.Fatalf("New(%s) succeeded, want error", tc.name)
			}
		})
	}
}

// gateListRequestsStore wraps a Store and blocks List calls on prefixRequests
// until gate is closed (or ctx ends), letting hand-off tests control the order
// in which listsLoop, requestsOutLoop and requestsInLoop run at startup.
type gateListRequestsStore struct {
	Store
	gate <-chan struct{}
}

func (s gateListRequestsStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ObjectInfo, error) {
	if prefix == prefixRequests && s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.Store.List(ctx, prefix, startAfter, limit)
}

// Test 1a: Hand-off works in the fast order: joiner's listsLoop accepts the
// custody list before requestsInLoop can adopt it from donor's request, so
// joiner publishes its request immediately at t=0, donor answers on its next
// 5s request poll, and joiner imports it on its next 2s response poll (<= 7s).
// SealingKey appears only after a token was minted for its bytes.
func TestHandoffWorksWithinOneMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		// Start donor and let it create an epoch directly after startup.
		donor := startNode(t, context.Background(), store, launcher, lists, "donor", digest, "us-central1-a", nil)
		defer donor.stop()
		synctest.Wait()

		rec, err := donor.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("donor Create: %v", err)
		}

		// Gate joiner's incoming-request listing until joiner's listsLoop has
		// fetched and accepted the custody list, fixing the fast order.
		reqInGate := make(chan struct{})
		listDone := make(chan struct{}, 1)

		// Gate document token minting for the joiner so we can observe that
		// SealingKey stays absent until the document token mint finishes.
		joinerLauncher := newTestLauncher()
		joinerLauncher.secret = launcher.secret // share issuer key so both verify each other
		docGate := make(chan struct{})

		joinerLogs := &testLog{}
		joinerMgr, err := New(Options{
			Store: gateListRequestsStore{Store: store, gate: reqInGate},
			Mint: func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
				if audience == "trustedrouter-sealing-key-v1" {
					select {
					case <-docGate:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return joinerLauncher.mintFor(digest, "us-east1-b", "vm-joiner")(ctx, audience, binding)
			},
			SelfClaims: joinerLauncher.SelfClaims,
			Tokens:     joinerLauncher,
			Lists:      lists,
			FetchLists: func(ctx context.Context) ([]ListPair, error) {
				pairs, err := lists.FetchLists(ctx)
				select {
				case listDone <- struct{}{}:
				default:
				}
				return pairs, err
			},
			Now:  time.Now,
			Rand: newTestRand("joiner"),
			Logf: joinerLogs.Logf,
		})
		if err != nil {
			t.Fatalf("New(joiner): %v", err)
		}
		joinerCtx, joinerCancel := context.WithCancel(context.Background())
		joinerDone := make(chan struct{})
		go func() {
			defer close(joinerDone)
			joinerMgr.Run(joinerCtx)
		}()
		defer func() {
			joinerCancel()
			<-joinerDone
		}()

		// Wait until joiner has fetched and accepted the list, then open requestsInLoop.
		<-listDone
		synctest.Wait()
		close(reqInGate)
		synctest.Wait()

		// Design bound for this order: 5s (donor request poll) + 2s (joiner response poll) = 7s.
		time.Sleep(7 * time.Second)
		synctest.Wait()

		if !joinerMgr.Keyring().Has(rec.EpochID) {
			t.Fatalf("joiner did not receive epoch %s within 7s; logs: %v", rec.EpochID, joinerLogs.snapshot())
		}
		// Document token mint is still gated: SealingKey MUST still be absent.
		if _, ok := joinerMgr.SealingKey(); ok {
			t.Fatal("joiner served SealingKey before its document token mint completed")
		}

		// Unblock document mint; SealingKey must now appear and verify against its binding.
		close(docGate)
		synctest.Wait()

		body, ok := joinerMgr.SealingKey()
		if !ok {
			t.Fatal("joiner SealingKey did not appear after document token minted")
		}
		env := verifySealingKeyEnvelope(t, joinerLauncher, []byte(body))
		_, pending, _ := documentEpochIDs(t, env.Document)
		if !slices.Contains(pending, rec.EpochID.String()) {
			t.Fatalf("expected epoch %s in joiner pending document, got %v", rec.EpochID, pending)
		}
	})
}

// Test 1b: Hand-off in the slower startup order: joiner's requestsOutLoop tries
// BuildRequest before any list is accepted (entering the 45s retry wait), then
// requestsInLoop adopts the custody list from donor's request inside Answer
// (which does not emit a listAcceptedCh wake), and then listsLoop offers the
// same list (adopted=false). Joiner publishes at 45s, donor answers by 50s,
// and joiner imports the epoch by 52s (still within the 1-minute design bound).
func TestHandoffSlowerOrderListAdoptedByIncomingRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		donor := startNode(t, context.Background(), store, launcher, lists, "donor-slow", digest, "us-central1-a", nil)
		defer donor.stop()
		synctest.Wait()

		rec, err := donor.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("donor Create: %v", err)
		}

		fetchGate := make(chan struct{})
		reqInGate := make(chan struct{})
		joinerLauncher := newTestLauncher()
		joinerLauncher.secret = launcher.secret
		joinerLogs := &testLog{}

		joinerMgr, err := New(Options{
			Store:      gateListRequestsStore{Store: store, gate: reqInGate},
			Mint:       joinerLauncher.mintFor(digest, "us-east1-b", "vm-joiner-slow"),
			SelfClaims: joinerLauncher.SelfClaims,
			Tokens:     joinerLauncher,
			Lists:      lists,
			FetchLists: func(ctx context.Context) ([]ListPair, error) {
				select {
				case <-fetchGate:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return lists.FetchLists(ctx)
			},
			Now:  time.Now,
			Rand: newTestRand("joiner-slow"),
			Logf: joinerLogs.Logf,
		})
		if err != nil {
			t.Fatalf("New(joiner-slow): %v", err)
		}
		joinerCtx, joinerCancel := context.WithCancel(context.Background())
		joinerDone := make(chan struct{})
		go func() {
			defer close(joinerDone)
			joinerMgr.Run(joinerCtx)
		}()
		defer func() {
			joinerCancel()
			<-joinerDone
		}()

		// Step 1: With both FetchLists and requestsInLoop gated, requestsOutLoop
		// runs BuildRequest first, sees no_accepted_list, and enters its 45s wait.
		synctest.Wait()

		// Step 2: Unblock requestsInLoop first so it reads donor's request and
		// adopts the custody list inside Handoff.Answer.
		close(reqInGate)
		synctest.Wait()

		// Step 3: Now unblock FetchLists; listsLoop offers the same list (adopted=false).
		close(fetchGate)
		synctest.Wait()

		// At 44s: joiner is still waiting out the 45s cold-request retry interval.
		time.Sleep(44 * time.Second)
		synctest.Wait()
		if joinerMgr.Keyring().Has(rec.EpochID) {
			t.Fatal("joiner received epoch before 45s in slower startup order")
		}

		// Advance 8s more (to 52s = 45s retry + 5s donor poll + 2s response poll <= 60s).
		time.Sleep(8 * time.Second)
		synctest.Wait()
		if !joinerMgr.Keyring().Has(rec.EpochID) {
			t.Fatalf("joiner did not receive epoch %s within 52s in slower order; logs: %v", rec.EpochID, joinerLogs.snapshot())
		}
	})
}

// Test 2: Rolling replacement: four instances in two regions hold an epoch;
// replace every one of them, one after the other with the new one started
// first, as a rollout does; at the end every instance holds the epoch, and no
// second epoch was made.
func TestRollingReplacementPreservesSingleEpoch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		v1 := testDigest("v1")
		v2 := testDigest("v2")
		lists.publish(v1)

		zones := []string{"us-central1-a", "us-central1-b", "us-east1-a", "us-east1-b"}
		nodes := make([]*testNode, 4)
		for i, z := range zones {
			nodes[i] = startNode(t, context.Background(), store, launcher, lists, "v1-"+z, v1, z, nil)
		}
		defer func() {
			for _, n := range nodes {
				if n != nil {
					n.stop()
				}
			}
		}()

		// Let cold start create one epoch and spread it to all 4 instances.
		time.Sleep(6 * time.Minute)
		synctest.Wait()

		wantEpochs := epochIDSet(nodes[0].mgr.Keyring())
		if len(wantEpochs) != 1 {
			t.Fatalf("after initial cold start, node 0 holds %d epochs (%v), want 1", len(wantEpochs), wantEpochs)
		}
		for i, n := range nodes {
			if got := epochIDSet(n.mgr.Keyring()); !slices.Equal(got, wantEpochs) {
				t.Fatalf("node %d holds %v, want %v", i, got, wantEpochs)
			}
		}

		// Publish the transitional list before starting replacements, then
		// replace each instance one by one: start replacement first, let it
		// take the epoch (simulating a rollout window), then stop the old one.
		lists.publish(v1, v2)
		for i, z := range zones {
			replacement := startNode(t, context.Background(), store, launcher, lists, "v2-"+z, v2, z, nil)
			time.Sleep(2 * time.Minute)
			synctest.Wait()

			if got := epochIDSet(replacement.mgr.Keyring()); !slices.Equal(got, wantEpochs) {
				t.Fatalf("replacement %d holds %v before old stopped, want %v", i, got, wantEpochs)
			}
			nodes[i].stop()
			nodes[i] = replacement
		}

		// Publish the final single-image list and let the new fleet run another
		// 6 minutes (past cold-start window) to ensure no second epoch is
		// created and every instance holds the original.
		lists.publish(v2)
		time.Sleep(6 * time.Minute)
		synctest.Wait()

		for i, n := range nodes {
			if got := epochIDSet(n.mgr.Keyring()); !slices.Equal(got, wantEpochs) {
				t.Fatalf("after rollout node %d holds %v, want %v", i, got, wantEpochs)
			}
		}
	})
}

// oldEpochFleet is what a test needs to start an instance beside one that has
// run for more than 12 hours: a clock that can jump, and the stand-ins on it.
type oldEpochFleet struct {
	t        *testing.T
	clock    *virtualClock
	store    *memStore
	launcher *testLauncher
	lists    *testListPublisher
}

func newOldEpochFleet(t *testing.T) *oldEpochFleet {
	f := &oldEpochFleet{t: t, clock: &virtualClock{}, store: newMemStore(), launcher: newTestLauncher(), lists: newTestListPublisher()}
	f.store.nowFn, f.launcher.nowFn, f.lists.nowFn = f.clock.Now, f.clock.Now, f.clock.Now
	return f
}

func (f *oldEpochFleet) start(store Store, name, digest, zone string) *testNode {
	return startNodeWithClock(f.t, context.Background(), store, f.launcher, f.lists, f.clock.Now, name, digest, zone, nil)
}

// document returns the epochs that the instance's published document offers
// for sealing and those it only holds.
func (f *oldEpochFleet) document(n *testNode) (advertised, pending []string, published bool) {
	body, ok := n.mgr.SealingKey()
	if !ok {
		return nil, nil, false
	}
	advertised, pending, _ = documentEpochIDs(f.t, verifySealingKeyEnvelope(f.t, f.launcher, []byte(body)).Document)
	return advertised, pending, true
}

// Test 2b: A new instance beside a running fleet offers the fleet's epoch in
// its first document when that epoch is old. A new epoch would be pending
// there for 30 minutes. This fleet runs in one region, so the answer that
// brings the epoch also shows a holder in every region that is heard.
func TestReplacementOffersAnOldEpochInItsFirstDocument(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newOldEpochFleet(t)
		v1, v2 := testDigest("v1"), testDigest("v2")
		f.lists.publish(v1)
		var fleet []*testNode
		for _, zone := range []string{"us-central1-a", "us-central1-b"} {
			n := f.start(f.store, "v1-"+zone, v1, zone)
			defer n.stop()
			fleet = append(fleet, n)
		}

		// Let the cold start make one epoch, after five minutes, and let it
		// grow 12 hours old. The fleet renews its tokens after the jump.
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		epochs := epochIDSet(fleet[0].mgr.Keyring())
		if len(epochs) != 1 || !slices.Equal(epochIDSet(fleet[1].mgr.Keyring()), epochs) {
			t.Fatalf("the fleet holds %v and %v, want one epoch", epochs, epochIDSet(fleet[1].mgr.Keyring()))
		}
		f.clock.Jump(12 * time.Hour)
		f.lists.publish(v1, v2)
		time.Sleep(time.Minute)

		replacement := f.start(f.store, "v2", v2, "us-east1-b")
		defer replacement.stop()
		for second := 1; ; second++ {
			time.Sleep(time.Second)
			synctest.Wait()
			advertised, pending, published := f.document(replacement)
			if !published {
				if second == 60 {
					t.Fatalf("no document a minute after the start; logs: %v", replacement.logs.snapshot())
				}
				continue
			}
			if !slices.Equal(advertised, epochs) || len(pending) != 0 {
				t.Fatalf("the first document offers %v and holds %v back, want it to offer %v", advertised, pending, epochs)
			}
			return
		}
	})
}

// Test 2c: The offer waits for the next request. Two regions lose all their
// instances and get new ones at the same moment. Each new instance reads the
// other's first request before either holds the epoch. That request lists
// nothing, nobody can answer it yet, and it is judged only once. So neither
// knows of a holder in the other region before that region's next request, one
// steady interval later, and the condition on the regions holds the offer back
// until then. The times hold for this test: its custody list stays the same,
// and no poll is late and no mint fails.
func TestTwoRegionsReplacedAtOnceOfferAnOldEpochAfterTheNextRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newOldEpochFleet(t)
		digest := testDigest("v1")
		f.lists.publish(digest)

		// The one holder that is left reads no request before the gate opens.
		gate := make(chan struct{})
		holder := f.start(gateListRequestsStore{Store: f.store, gate: gate}, "holder", digest, "us-central1-a")
		defer holder.stop()
		synctest.Wait()
		record, err := holder.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("holder Create: %v", err)
		}
		epochs := []string{record.EpochID.String()}
		f.clock.Jump(12 * time.Hour)
		time.Sleep(time.Minute)

		east := f.start(f.store, "east", digest, "us-east1-b")
		defer east.stop()
		europe := f.start(f.store, "europe", digest, "europe-west4-b")
		defer europe.stop()
		// No instance reads its own request, and the holder reads none yet.
		// So if a request of one of the two was read, the other one read it.
		wasRead := func(writer *testNode) bool {
			f.store.mu.Lock()
			defer f.store.mu.Unlock()
			return slices.ContainsFunc(f.store.readCalls, func(read storeReadEvent) bool {
				return writer.mgr.isOwnRequest(read.name)
			})
		}
		for second := 1; ; second++ {
			time.Sleep(time.Second)
			synctest.Wait()
			if wasRead(east) && wasRead(europe) {
				break
			}
			if second == 60 {
				t.Fatal("the new instances have not read each other's request after a minute")
			}
		}

		close(gate)
		opened := time.Now()
		time.Sleep(requestPollInterval + responsePollInterval)
		synctest.Wait()
		for _, n := range []*testNode{east, europe} {
			if advertised, pending, _ := f.document(n); len(advertised) != 0 || !slices.Equal(pending, epochs) {
				t.Fatalf("%s offers %v and holds %v back, want it to hold %v back while the other region has no known holder", n.name, advertised, pending, epochs)
			}
		}
		// The other region's next request, the poll that finds it, and the
		// next look at the document.
		longest := requestIntervalSteady + requestIntervalSteady*requestJitterPercent/100 + requestPollInterval + docCheckInterval
		time.Sleep(longest - time.Since(opened))
		synctest.Wait()
		for _, n := range []*testNode{east, europe} {
			if advertised, _, _ := f.document(n); !slices.Equal(advertised, epochs) {
				t.Fatalf("%s offers %v after %v, want %v", n.name, advertised, longest, epochs)
			}
		}
	})
}

// pairedCreateLockStore holds the first lock attempt until both cold-start
// creators have committed to attempting creation. A broken lock alone does
// not force two creations: one node could otherwise import the other's epoch
// before its same-time cold-start wake is serviced.
type pairedCreateLockStore struct {
	Store
	arrivals atomic.Int32
	ready    chan struct{}
}

func (s *pairedCreateLockStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	if name == lockCreateObject {
		if s.arrivals.Add(1) == 2 {
			close(s.ready)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-s.ready:
		}
	}
	return s.Store.Create(ctx, name, data)
}

// Test 3: Cold start: two instances start together with an empty store; after
// the five minutes exactly one epoch exists when the lock works; with a store
// whose lock creation always succeeds for both, two epochs exist, both spread
// to both instances, and both instances prefer the same one once both advertise.
func TestColdStartSingleEpochAndBrokenLockConvergence(t *testing.T) {
	t.Run("working lock produces one epoch", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			n1 := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer n1.stop()
			n2 := startNode(t, context.Background(), store, launcher, lists, "n2", digest, "us-east1-a", nil)
			defer n2.stop()

			// At 4m59s (1 second before 5m): neither has created an epoch.
			time.Sleep(4*time.Minute + 59*time.Second)
			synctest.Wait()
			if got := len(n1.mgr.Keyring().Public()) + len(n2.mgr.Keyring().Public()); got != 0 {
				t.Fatalf("expected 0 epochs at 4m59s, got %d", got)
			}

			// At 5m00s + hand-off time: exactly one epoch exists and both hold it.
			time.Sleep(1 * time.Minute)
			synctest.Wait()

			e1 := epochIDSet(n1.mgr.Keyring())
			e2 := epochIDSet(n2.mgr.Keyring())
			if len(e1) != 1 || !slices.Equal(e1, e2) {
				t.Fatalf("with working lock: n1=%v n2=%v, want 1 identical epoch", e1, e2)
			}
		})
	})

	t.Run("broken create-only lock produces two epochs and both converge on same preferred", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			store.ignoreLockExist = true
			paired := &pairedCreateLockStore{Store: store, ready: make(chan struct{})}
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			n1 := startNode(t, context.Background(), paired, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer n1.stop()
			n2 := startNode(t, context.Background(), paired, launcher, lists, "n2", digest, "us-east1-a", nil)
			defer n2.stop()

			// Past 5m cold start + spread of both epochs + 30m advertise window + steady requests.
			time.Sleep(50 * time.Minute)
			synctest.Wait()

			e1 := epochIDSet(n1.mgr.Keyring())
			e2 := epochIDSet(n2.mgr.Keyring())
			if len(e1) != 2 || !slices.Equal(e1, e2) {
				t.Fatalf("with broken lock: n1=%v n2=%v, want 2 identical epochs", e1, e2)
			}
			p1, ok1 := n1.mgr.Keyring().Preferred()
			p2, ok2 := n2.mgr.Keyring().Preferred()
			if !ok1 || !ok2 {
				t.Fatalf("both instances must advertise and have a preferred epoch: ok1=%v ok2=%v", ok1, ok2)
			}
			if p1.Record.EpochID != p2.Record.EpochID {
				t.Fatalf("preferred epochs disagree: n1=%s n2=%s", p1.Record.EpochID, p2.Record.EpochID)
			}
		})
	})
}

// Test 4: Everything stops: all instances stop; a new instance finds nobody
// and makes a new epoch after the cold-start rule; the old epoch is gone.
func TestEverythingStopsOldEpochGone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		n1 := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		n2 := startNode(t, context.Background(), store, launcher, lists, "n2", digest, "us-east1-a", nil)

		time.Sleep(6 * time.Minute)
		synctest.Wait()

		oldEpochs := epochIDSet(n1.mgr.Keyring())
		if len(oldEpochs) != 1 {
			t.Fatalf("expected 1 old epoch, got %v", oldEpochs)
		}
		oldID := oldEpochs[0]

		// Stop every instance.
		n1.stop()
		n2.stop()

		// Advance past the 10-minute create lock lifetime so the new instance
		// does not defer to the dead instance's lock.
		time.Sleep(11 * time.Minute)

		// Start a brand-new instance with nobody left alive.
		n3 := startNode(t, context.Background(), store, launcher, lists, "n3", digest, "us-central1-a", nil)
		defer n3.stop()

		// Wait past cold start (5m) and check that a new epoch was created and
		// the old epoch appears nowhere in its published document.
		time.Sleep(6 * time.Minute)
		synctest.Wait()

		newEpochs := epochIDSet(n3.mgr.Keyring())
		if len(newEpochs) != 1 {
			t.Fatalf("expected 1 new epoch on n3, got %v", newEpochs)
		}
		if newEpochs[0] == oldID {
			t.Fatalf("expected a new epoch id, still got old %s", oldID)
		}

		body, ok := n3.mgr.SealingKey()
		if !ok {
			t.Fatal("n3 did not publish SealingKey for new epoch")
		}
		env := verifySealingKeyEnvelope(t, launcher, []byte(body))
		adv, pend, openOnly := documentEpochIDs(t, env.Document)
		all := append(append(adv, pend...), openOnly...)
		if slices.Contains(all, oldID) {
			t.Fatalf("old epoch %s still present in n3 document: %v", oldID, all)
		}
		if !slices.Contains(all, newEpochs[0]) {
			t.Fatalf("new epoch %s missing from n3 document: %v", newEpochs[0], all)
		}
	})
}
