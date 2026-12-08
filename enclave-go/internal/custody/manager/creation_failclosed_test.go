package manager

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// Test 7a: No epoch before 5 minutes AND at least 3 written requests.
func TestCreationRequiresFiveMinutesAndThreeWrittenRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// 1st request written at t=0s; advance 50s so 2nd request is written at t=45s.
		time.Sleep(50 * time.Second)
		synctest.Wait()
		store.mu.Lock()
		if len(store.createCalls) != 2 {
			store.mu.Unlock()
			t.Fatalf("expected 2 written requests at 50s, got %d", len(store.createCalls))
		}
		// Block further request creates so written count stays at 2.
		store.failCreateReq = true
		store.mu.Unlock()

		// Advance 6 more minutes (total > 6m50s, well past 5m), still only 2 written requests.
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if got := len(node.mgr.Keyring().Public()); got != 0 {
			t.Fatalf("created %d epoch(s) with only 2 written requests, want 0", got)
		}

		// Allow the 3rd request to be written: now >= 5m AND >= 3 written -> epoch created.
		store.mu.Lock()
		store.failCreateReq = false
		store.mu.Unlock()
		time.Sleep(1 * time.Minute)
		synctest.Wait()
		if got := len(node.mgr.Keyring().Public()); got != 1 {
			t.Fatalf("expected 1 epoch once 3rd request was written after 5m, got %d", got)
		}
	})
}

// Test 7b: None while another instance's lock is younger than 10 minutes; an
// older lock (or one over 4 KiB) is deleted by generation and taken; lock
// content is never read.
func TestCreationCreateLockAgeAndSize(t *testing.T) {
	t.Run("young lock blocks creation until 10 minutes old then deleted by generation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			// Plant another instance's create lock at t=0.
			lockGen := store.plant(lockCreateObject, []byte(`{"v":1,"boot_id":"00000000000000000000000000000001","created_at":1}`), time.Now(), 0)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer node.stop()

			// At 9m30s: past 5m cold start, but lock is < 10m old -> must NOT create.
			time.Sleep(9*time.Minute + 30*time.Second)
			synctest.Wait()
			if got := len(node.mgr.Keyring().Public()); got != 0 {
				t.Fatalf("created %d epoch while lock was <10m old, want 0", got)
			}
			obj, ok := store.get(lockCreateObject)
			if !ok || obj.generation != lockGen {
				t.Fatalf("young lock was modified or deleted early: ok=%v gen=%d want=%d", ok, obj.generation, lockGen)
			}

			// Past 10m + next cold-start retry window (<= 45s): lock deleted by generation and taken.
			time.Sleep(2 * time.Minute)
			synctest.Wait()
			if got := len(node.mgr.Keyring().Public()); got != 1 {
				t.Fatalf("expected 1 epoch after lock aged past 10m, got %d", got)
			}

			store.mu.Lock()
			lockReads := store.lockReadCount
			dels := append([]ObjectInfo(nil), store.deleteCalls...)
			store.mu.Unlock()
			if lockReads != 0 {
				t.Fatalf("manager read lock content %d times, want 0", lockReads)
			}
			deletedOld := false
			for _, d := range dels {
				if d.Name == lockCreateObject && d.Generation == lockGen {
					deletedOld = true
					break
				}
			}
			if !deletedOld {
				t.Fatalf("old lock generation %d was not deleted by generation; deletes=%+v", lockGen, dels)
			}
			// New lock must remain in place after creation (not removed).
			newObj, ok := store.get(lockCreateObject)
			if !ok || newObj.generation == lockGen {
				t.Fatalf("expected new create lock to remain in store after epoch creation")
			}
		})
	})

	t.Run("oversized lock over 4 KiB is treated as old and never read", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			// Start with a normal young lock so the 5m00s cold-start attempt defers
			// to 5m45s (strictly between the 5m00s and 6m00s cleanup ticks).
			store.plant(lockCreateObject, []byte(`{"v":1,"boot_id":"00000000000000000000000000000001","created_at":1}`), time.Now(), 0)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer node.stop()

			// Advance to 5m10s (after the 5m00s cleanup tick), then plant a brand-new
			// oversized lock (4097 bytes, age 0).
			time.Sleep(5*time.Minute + 10*time.Second)
			synctest.Wait()
			bigGen := store.plant(lockCreateObject, []byte("x"), time.Now(), maxLockObjectBytes+1)

			// Advance 40s to 5m50s (past the 5m45s retry, still before the 6m00s cleanup tick):
			// acquireCreateLock itself must treat the >4 KiB lock as old, delete it by generation,
			// take the lock, and create the epoch.
			time.Sleep(40 * time.Second)
			synctest.Wait()
			if got := len(node.mgr.Keyring().Public()); got != 1 {
				t.Fatalf("expected 1 epoch when lock was over 4 KiB, got %d", got)
			}
			store.mu.Lock()
			lockReads := store.lockReadCount
			dels := append([]ObjectInfo(nil), store.deleteCalls...)
			store.mu.Unlock()
			if lockReads != 0 {
				t.Fatalf("manager read oversized lock %d times, want 0", lockReads)
			}
			deletedBig := false
			for _, d := range dels {
				if d.Name == lockCreateObject && d.Generation == bigGen {
					deletedBig = true
					break
				}
			}
			if !deletedBig {
				t.Fatalf("oversized lock gen %d was not deleted by generation", bigGen)
			}
		})
	})
}

// Test 7c: None without an accepted list that names this image.
func TestCreationRefusedWhenSelfNotInAcceptedList(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		self := testDigest("v1")
		other := testDigest("v2")
		// Initially accept a list that names self and other so requests get published.
		lists.publish(self, other)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", self, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// At t=1m, publish a newer list that prunes self (keeps only other).
		time.Sleep(time.Minute)
		synctest.Wait()
		lists.publish(other)

		// Advance 6 more minutes (list fetched at t=2m, cold start at t=5m):
		// self is NOT in the accepted list -> NO epoch may be created, NO lock taken.
		time.Sleep(6 * time.Minute)
		synctest.Wait()

		if got := len(node.mgr.Keyring().Public()); got != 0 {
			t.Fatalf("created %d epoch(s) while self was pruned from custody list, want 0", got)
		}
		if _, exists := store.get(lockCreateObject); exists {
			t.Fatal("instance pruned from custody list should not have claimed create lock")
		}
		if !node.logs.contains("custody.error op=create_epoch reason=self_not_listed") {
			t.Fatalf("expected self_not_listed refusal log; logs=%v", node.logs.snapshot())
		}
	})
}

// Test 7d: None while draining (both set before Run and set after Run).
func TestCreationRefusedWhileDraining(t *testing.T) {
	t.Run("SetDraining before Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", func(m *Manager) {
				m.SetDraining(true)
			})
			defer node.stop()

			time.Sleep(7 * time.Minute)
			synctest.Wait()
			if got := len(node.mgr.Keyring().Public()); got != 0 {
				t.Fatalf("draining instance created %d epoch(s), want 0", got)
			}
			if _, exists := store.get(lockCreateObject); exists {
				t.Fatal("draining instance should not have claimed create lock")
			}
			if !node.logs.contains("custody.error op=create_epoch reason=draining") {
				t.Fatalf("expected draining refusal log; logs=%v", node.logs.snapshot())
			}

			// Clear draining: epoch is created on next cold-start occasion.
			node.mgr.SetDraining(false)
			time.Sleep(1 * time.Minute)
			synctest.Wait()
			if got := len(node.mgr.Keyring().Public()); got != 1 {
				t.Fatalf("expected 1 epoch after clearing draining, got %d", got)
			}
		})
	})

	t.Run("SetDraining after Run", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()

			node.mgr.SetDraining(true)
			time.Sleep(7 * time.Minute)
			synctest.Wait()
			if got := len(node.mgr.Keyring().Public()); got != 0 {
				t.Fatalf("draining instance created %d epoch(s), want 0", got)
			}
		})
	})
}

// Test 7e: Rotation waits its random time, asks peers first, and makes none if
// a peer already has a fresh epoch; makes one after the 2-minute poll if not.
func TestRotationWaitsRandomTimeAndAsksPeersFirst(t *testing.T) {
	t.Run("makes none when peer has fresh epoch", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vclock := &virtualClock{}
			store := newMemStore()
			store.nowFn = vclock.Now
			launcher := newTestLauncher()
			launcher.nowFn = vclock.Now
			lists := newTestListPublisher()
			lists.nowFn = vclock.Now
			digest := testDigest("v1")
			lists.publish(digest)

			n1 := startNodeWithClock(t, context.Background(), store, launcher, lists, vclock.Now, "n1", digest, "us-central1-a", nil)
			defer n1.stop()
			synctest.Wait()

			// Give n1 epoch E1 at t=0 (seal_not_after = t + 7d; NeedsRotation at t + 6d).
			e1, err := n1.mgr.Keyring().Create()
			if err != nil {
				t.Fatalf("Create E1: %v", err)
			}

			// Fast-forward idle days to 5d23h58m (2m before rotation window),
			// refresh custody list and peer token, and start peer n2 with fresh E2.
			vclock.Jump(5*24*time.Hour + 23*time.Hour + 58*time.Minute)
			lists.publish(digest)
			// Sleep 30s so n1 refreshes its peer token and wakes requests_out cleanly.
			n1.mgr.wakeDoc()
			time.Sleep(30 * time.Second)
			synctest.Wait()

			n2 := startNodeWithClock(t, context.Background(), store, launcher, lists, vclock.Now, "n2", digest, "us-east1-a", nil)
			defer n2.stop()
			synctest.Wait()
			e2, err := n2.mgr.Keyring().Create()
			if err != nil {
				t.Fatalf("n2 Create E2: %v", err)
			}

			// Advance 25m (past 6d + max 10m random delay + 2m poll):
			// n1 should learn E2 from n2 and NOT create a 3rd epoch.
			time.Sleep(25 * time.Minute)
			synctest.Wait()

			got := epochIDSet(n1.mgr.Keyring())
			want := []string{e1.EpochID.String(), e2.EpochID.String()}
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("n1 epochs = %v, want exactly %v (no 3rd epoch)", got, want)
			}
		})
	})

	t.Run("waits random delay then asks for 2 minutes then creates when alone", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vclock := &virtualClock{}
			store := newMemStore()
			store.nowFn = vclock.Now
			launcher := newTestLauncher()
			launcher.nowFn = vclock.Now
			lists := newTestListPublisher()
			lists.nowFn = vclock.Now
			digest := testDigest("v1")
			lists.publish(digest)

			n1 := startNodeWithClock(t, context.Background(), store, launcher, lists, vclock.Now, "n1", digest, "us-central1-a", nil)
			defer n1.stop()
			synctest.Wait()

			e1, err := n1.mgr.Keyring().Create()
			if err != nil {
				t.Fatalf("Create E1: %v", err)
			}

			// Fast-forward to 5d23h58m and let loops settle on the new time (list fetch
			// wakes requestsOutLoop so it schedules exact wakeup at 6d).
			vclock.Jump(5*24*time.Hour + 23*time.Hour + 58*time.Minute)
			lists.publish(digest)
			time.Sleep(1 * time.Minute)
			synctest.Wait()

			// Now at 5d23h59m; advance 1m01s -> 6d00m01s (NeedsRotation just held).
			// Because of the random delay + 2m answer poll, E2 must NOT exist yet.
			time.Sleep(1*time.Minute + time.Second)
			synctest.Wait()
			if got := epochIDSet(n1.mgr.Keyring()); len(got) != 1 || got[0] != e1.EpochID.String() {
				t.Fatalf("rotation created immediately at 6d+1s without waiting delay+poll: %v", got)
			}

			// Advance 13 minutes (covers max 10m random delay + 2m poll + margin):
			// n1 must now have created E2.
			time.Sleep(13 * time.Minute)
			synctest.Wait()
			got := epochIDSet(n1.mgr.Keyring())
			if len(got) != 2 {
				t.Fatalf("expected 2 epochs after rotation completed, got %d (%v)", len(got), got)
			}
			if n1.mgr.Keyring().NeedsRotation() {
				t.Fatal("NeedsRotation still true after rotation created fresh epoch")
			}
		})
	})
}

// Test 8a: Fail closed when list verifier always fails: nothing is published,
// nothing is answered, and no epoch is made.
func TestFailClosedListVerifierAlwaysFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		pair := lists.publish(digest)

		// Build a valid peer request using a separate working list verifier.
		goodLists := newTestListPublisher()
		goodLists.secret = lists.secret
		reqRand := newTestRand("peer")
		reqID, _ := custody.NewIdentity(reqRand)
		reqLS, _ := custody.NewListState(digest, goodLists, time.Now)
		_, _ = reqLS.Offer(context.Background(), pair.Document, pair.Bundle)
		reqKR, _ := custody.NewKeyring(custody.KeyringOptions{
			Now: time.Now, Rand: reqRand, SelfDigest: digest, SelfZone: "us-east1-a", Lists: reqLS,
		})
		reqHO, _ := custody.NewHandoff(custody.HandoffOptions{
			Identity: reqID, Keyring: reqKR, Lists: reqLS, Tokens: launcher, Now: time.Now, Rand: reqRand,
		})
		tok, _ := launcher.mintFor(digest, "us-east1-a", "vm-peer")(context.Background(), custody.AudiencePeer, reqID.Binding())
		reqBytes, id, err := reqHO.BuildRequest(tok)
		if err != nil {
			t.Fatalf("BuildRequest: %v", err)
		}
		store.plant(prefixRequests+id.String()+".json", reqBytes, time.Now(), 0)

		// Now make the node's list verifier always fail.
		lists.failVerify = true
		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()

		time.Sleep(10 * time.Minute)
		synctest.Wait()

		store.mu.Lock()
		creates := append([]string(nil), store.createCalls...)
		store.mu.Unlock()
		if len(creates) != 0 {
			t.Fatalf("node wrote %d objects while list verifier failed: %v", len(creates), creates)
		}
		if got := len(node.mgr.Keyring().Public()); got != 0 {
			t.Fatalf("node created %d epoch(s) while list verifier failed, want 0", got)
		}
		if _, ok := node.mgr.SealingKey(); ok {
			t.Fatal("SealingKey served while list verifier failed")
		}
	})
}

// Test 8b: Fail closed when token verifier always fails: requests may be
// published, no answer is written, and no response is accepted.
func TestFailClosedTokenVerifierAlwaysFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		goodLauncher := newTestLauncher()
		badLauncher := newTestLauncher()
		badLauncher.secret = goodLauncher.secret
		badLauncher.failVerify = true

		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		// Node 1 has a failing token verifier and holds an epoch directly.
		n1 := startNode(t, context.Background(), store, badLauncher, lists, "n1", digest, "us-central1-a", nil)
		defer n1.stop()
		// Node 2 has a working token verifier and holds a DIFFERENT epoch.
		n2 := startNode(t, context.Background(), store, goodLauncher, lists, "n2", digest, "us-east1-a", nil)
		defer n2.stop()
		synctest.Wait()

		e1, err := n1.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("n1 Create: %v", err)
		}
		e2, err := n2.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("n2 Create: %v", err)
		}

		// Trigger requests from both nodes and wait 1 minute.
		n1.mgr.AskPeers()
		n2.mgr.AskPeers()
		time.Sleep(1 * time.Minute)
		synctest.Wait()

		// n1 must NOT have written any response (so n2 does not hold e1).
		if n2.mgr.Keyring().Has(e1.EpochID) {
			t.Fatal("n1 answered n2's request despite failing token verifier")
		}
		// n1 must NOT have accepted n2's response (so n1 does not hold e2).
		if n1.mgr.Keyring().Has(e2.EpochID) {
			t.Fatal("n1 accepted n2's response despite failing token verifier")
		}
		// Verify n1 wrote zero responses to storage.
		n1BootSuffix := "/" + n1.mgr.identity.BootID().String() + ".json"
		store.mu.Lock()
		for _, name := range store.createCalls {
			if strings.HasPrefix(name, prefixResponses) && strings.HasSuffix(name, n1BootSuffix) {
				store.mu.Unlock()
				t.Fatalf("n1 created response %s despite failing token verifier", name)
			}
		}
		store.mu.Unlock()
	})
}

// Test 8c: With a store that always fails, the loops go on, SealingKey still
// works for an epoch already held, and the error line appears once a minute,
// not once per call.
func TestFailClosedStoreAlwaysFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Give node an epoch and confirm SealingKey is served.
		if _, err := node.mgr.Keyring().Create(); err != nil {
			t.Fatalf("Create: %v", err)
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		firstBody, ok := node.mgr.SealingKey()
		if !ok {
			t.Fatal("SealingKey not ready before store failure")
		}
		firstEnv := verifySealingKeyEnvelope(t, launcher, firstBody)

		// Now fail every store call and run for 35 minutes (past 30m doc token refresh).
		store.mu.Lock()
		store.failAll = true
		store.mu.Unlock()

		// Measure error lines over 3 minutes first: requests_in polls every 5s
		// (36 calls in 3m!), yet list_requests error line must appear at most
		// once per minute (3 lines, not 36).
		time.Sleep(3 * time.Minute)
		synctest.Wait()

		listErrLines := 0
		for _, line := range node.logs.snapshot() {
			if strings.HasPrefix(line, "custody.error op=list_requests ") {
				listErrLines++
			}
		}
		if listErrLines < 2 || listErrLines > 4 {
			t.Fatalf("expected ~3 aggregated list_requests error lines in 3 minutes (once/min), got %d; logs=%v",
				listErrLines, node.logs.snapshot())
		}

		// Continue past 30m: SealingKey must still be served AND refreshed with a newer token.
		time.Sleep(32 * time.Minute)
		synctest.Wait()

		laterBody, ok := node.mgr.SealingKey()
		if !ok {
			t.Fatal("SealingKey disappeared while store was failing")
		}
		laterEnv := verifySealingKeyEnvelope(t, launcher, laterBody)
		if !laterEnv.Evidence.IssuedAt.After(firstEnv.Evidence.IssuedAt) {
			t.Fatalf("SealingKey token did not refresh while store failed: first=%v later=%v",
				firstEnv.Evidence.IssuedAt, laterEnv.Evidence.IssuedAt)
		}
	})
}
