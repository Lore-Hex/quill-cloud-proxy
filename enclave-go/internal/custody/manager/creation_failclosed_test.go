package manager

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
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
		firstEnv := verifySealingKeyEnvelope(t, launcher, []byte(firstBody))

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
		laterEnv := verifySealingKeyEnvelope(t, launcher, []byte(laterBody))
		if !laterEnv.Evidence.IssuedAt.After(firstEnv.Evidence.IssuedAt) {
			t.Fatalf("SealingKey token did not refresh while store failed: first=%v later=%v",
				firstEnv.Evidence.IssuedAt, laterEnv.Evidence.IssuedAt)
		}
	})
}

type blockedCall struct {
	op  string
	dur time.Duration
	err error
}

// blockingStore wraps a memStore and can make any subset of List, Read, Create
// and Delete block until their context ends, recording each blocked call's
// observed duration and error.
type blockingStore struct {
	inner *memStore

	mu         sync.Mutex
	hangList   bool
	hangRead   bool
	hangCreate bool
	hangDelete bool
	enteredCh  chan string
	blocked    []blockedCall
}

func (b *blockingStore) blockIf(ctx context.Context, op string, enabled bool) (bool, error) {
	if !enabled {
		return false, nil
	}
	b.mu.Lock()
	entered := b.enteredCh
	b.mu.Unlock()
	if entered != nil {
		select {
		case entered <- op:
		default:
		}
	}
	start := time.Now()
	<-ctx.Done()
	dur := time.Since(start)
	b.mu.Lock()
	b.blocked = append(b.blocked, blockedCall{op: op, dur: dur, err: ctx.Err()})
	b.mu.Unlock()
	return true, ctx.Err()
}

func (b *blockingStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ObjectInfo, error) {
	b.mu.Lock()
	hang := b.hangList
	b.mu.Unlock()
	if blocked, err := b.blockIf(ctx, "list", hang); blocked {
		return nil, err
	}
	return b.inner.List(ctx, prefix, startAfter, limit)
}

func (b *blockingStore) Read(ctx context.Context, name string, generation int64, limit int64) ([]byte, error) {
	b.mu.Lock()
	hang := b.hangRead
	b.mu.Unlock()
	if blocked, err := b.blockIf(ctx, "read", hang); blocked {
		return nil, err
	}
	return b.inner.Read(ctx, name, generation, limit)
}

func (b *blockingStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	b.mu.Lock()
	hang := b.hangCreate
	b.mu.Unlock()
	if blocked, err := b.blockIf(ctx, "create", hang); blocked {
		return 0, err
	}
	return b.inner.Create(ctx, name, data)
}

func (b *blockingStore) Delete(ctx context.Context, name string, generation int64) error {
	b.mu.Lock()
	hang := b.hangDelete
	b.mu.Unlock()
	if blocked, err := b.blockIf(ctx, "delete", hang); blocked {
		return err
	}
	return b.inner.Delete(ctx, name, generation)
}

func (b *blockingStore) blockedCalls(op string) []blockedCall {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []blockedCall
	for _, c := range b.blocked {
		if c.op == op {
			out = append(out, c)
		}
	}
	return out
}

// TestStoreAndFetchTimeoutsDoNotStallLoops verifies that every Store call is
// bounded to 20s and FetchLists to 45s: when List, Read, Create, Delete or
// FetchLists block until their context ends, every loop goes on, the error
// line is counted, and Run returns promptly when the outer context ends.
func TestStoreAndFetchTimeoutsDoNotStallLoops(t *testing.T) {
	t.Run("Store.List hangs until context ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inner := newMemStore()
			bs := &blockingStore{inner: inner, enteredCh: make(chan string, 16)}
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), bs, launcher, lists, "hang-list", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()
			if _, err := node.mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create: %v", err)
			}

			bs.mu.Lock()
			bs.hangList = true
			bs.mu.Unlock()

			// Run 125 seconds: requests_in, requests_out (response poll), and
			// cleanup (starts at 1m, first timeout at 1m20s) each time out at
			// 20s and keep going; summaryLoop flushes at 1m and 2m.
			time.Sleep(125 * time.Second)
			synctest.Wait()

			calls := bs.blockedCalls("list")
			if len(calls) < 3 {
				t.Fatalf("expected >= 3 timed-out List calls in 125s, got %d", len(calls))
			}
			fullTimeouts := 0
			for _, c := range calls {
				if c.dur <= 0 || c.dur > storeCallTimeout {
					t.Fatalf("List timeout duration = %v, want in (0, %v]", c.dur, storeCallTimeout)
				}
				if c.dur == storeCallTimeout {
					fullTimeouts++
				}
			}
			if fullTimeouts < 3 {
				t.Fatalf("expected >= 3 full %v List timeouts, got %d (%+v)", storeCallTimeout, fullTimeouts, calls)
			}
			if !node.logs.contains("custody.error op=list_requests count=") {
				t.Fatalf("expected list_requests error count; logs=%v", node.logs.snapshot())
			}
			if !node.logs.contains("custody.error op=list_responses count=") {
				t.Fatalf("expected list_responses error count; logs=%v", node.logs.snapshot())
			}
			if !node.logs.contains("custody.error op=cleanup_list count=") {
				t.Fatalf("expected cleanup_list error count; logs=%v", node.logs.snapshot())
			}
			if _, ok := node.mgr.SealingKey(); !ok {
				t.Fatal("tokensLoop stalled while Store.List hung")
			}

			// Cancel outer context while a List call is blocked: Run returns promptly.
			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("Run took %v to stop while List was blocked, want 0", time.Since(start))
			}
		})
	})

	t.Run("Store.Read hangs until context ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inner := newMemStore()
			now := time.Now()
			inner.plant(prefixRequests+"peer-1.json", []byte(`{"bad":1}`), now, 0)
			inner.plant(prefixRequests+"peer-2.json", []byte(`{"bad":2}`), now, 0)
			bs := &blockingStore{inner: inner, hangRead: true, enteredCh: make(chan string, 16)}
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), bs, launcher, lists, "hang-read", digest, "us-central1-a", nil)
			defer node.stop()

			// Advance 65 seconds: Read on peer-1 times out at 20s, peer-2 at 40s,
			// next poll starts at 45s and times out at 65s; summaryLoop logs at 60s.
			time.Sleep(65 * time.Second)
			synctest.Wait()

			calls := bs.blockedCalls("read")
			if len(calls) < 2 {
				t.Fatalf("expected >= 2 timed-out Read calls in 65s, got %d", len(calls))
			}
			for _, c := range calls {
				if c.dur != storeCallTimeout {
					t.Fatalf("Read timeout duration = %v, want %v", c.dur, storeCallTimeout)
				}
			}
			if !node.logs.contains("custody.error op=read_request count=") {
				t.Fatalf("expected read_request error count; logs=%v", node.logs.snapshot())
			}

			// Advance 6s so a Read call is actively blocked, then cancel outer ctx.
			time.Sleep(6 * time.Second)
			synctest.Wait()
			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("Run took %v to stop while Read was blocked, want 0", time.Since(start))
			}
		})
	})

	t.Run("Store.Create hangs until context ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inner := newMemStore()
			bs := &blockingStore{inner: inner, hangCreate: true, enteredCh: make(chan string, 16)}
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), bs, launcher, lists, "hang-create", digest, "us-central1-a", nil)
			defer node.stop()

			// At t=0s, publishRequest calls Create -> blocks 20s -> fails at t=20s ->
			// retries after 45s at t=65s -> blocks 20s -> fails at t=85s ->
			// retries at t=130s (mid-block at t=135s).
			time.Sleep(135 * time.Second)
			synctest.Wait()

			calls := bs.blockedCalls("create")
			if len(calls) < 2 {
				t.Fatalf("expected >= 2 timed-out Create calls in 135s, got %d", len(calls))
			}
			for _, c := range calls {
				if c.dur != storeCallTimeout {
					t.Fatalf("Create timeout duration = %v, want %v", c.dur, storeCallTimeout)
				}
			}
			if !node.logs.contains("custody.error op=create_request count=") {
				t.Fatalf("expected create_request error count; logs=%v", node.logs.snapshot())
			}

			// At t=135s the 3rd Create attempt is mid-block: cancel outer ctx.
			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("Run took %v to stop while Create was blocked, want 0", time.Since(start))
			}
		})
	})

	t.Run("Store.Delete hangs until context ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inner := newMemStore()
			old := time.Now().Add(-2 * time.Hour)
			inner.plant(prefixRequests+"stale-1.json", []byte("{}"), old, 0)
			inner.plant(prefixRequests+"stale-2.json", []byte("{}"), old, 0)
			bs := &blockingStore{inner: inner, enteredCh: make(chan string, 16)}
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), bs, launcher, lists, "hang-delete", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()
			if _, err := node.mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create: %v", err)
			}

			bs.mu.Lock()
			bs.hangDelete = true
			bs.mu.Unlock()

			// At 1m cleanup tick: Delete stale-1 (20s) + Delete stale-2 (20s).
			// At 2m: retireOutRequest Delete own request (20s) -> fails at 2m20s,
			// flushed by summaryLoop at 3m; at 3m05s cleanup Delete is mid-block.
			time.Sleep(3*time.Minute + 5*time.Second)
			synctest.Wait()

			calls := bs.blockedCalls("delete")
			if len(calls) < 3 {
				t.Fatalf("expected >= 3 timed-out Delete calls, got %d", len(calls))
			}
			for _, c := range calls {
				if c.dur != storeCallTimeout {
					t.Fatalf("Delete timeout duration = %v, want %v", c.dur, storeCallTimeout)
				}
			}
			if !node.logs.contains("custody.error op=cleanup_delete count=") {
				t.Fatalf("expected cleanup_delete error count; logs=%v", node.logs.snapshot())
			}
			if !node.logs.contains("custody.error op=delete_request count=") {
				t.Fatalf("expected delete_request error count; logs=%v", node.logs.snapshot())
			}

			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("Run took %v to stop while Delete was blocked, want 0", time.Since(start))
			}
		})
	})

	t.Run("FetchLists hangs until context ends", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")

			var (
				mu           sync.Mutex
				fetchCalls   []time.Duration
				fetchStarted = make(chan struct{}, 8)
			)
			hangingFetch := func(ctx context.Context) ([]ListPair, error) {
				select {
				case fetchStarted <- struct{}{}:
				default:
				}
				start := time.Now()
				<-ctx.Done()
				dur := time.Since(start)
				mu.Lock()
				fetchCalls = append(fetchCalls, dur)
				mu.Unlock()
				return nil, ctx.Err()
			}

			logs := &testLog{}
			mgr, err := New(Options{
				Store:      store,
				Mint:       launcher.mintFor(digest, "us-central1-a", "vm-hang-fetch"),
				SelfClaims: launcher.SelfClaims,
				Tokens:     launcher,
				Lists:      lists,
				FetchLists: hangingFetch,
				Now:        time.Now,
				Rand:       newTestRand("hang-fetch"),
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.Run(ctx)
			}()
			defer func() {
				cancel()
				<-done
			}()

			// First FetchLists starts at t=0s, times out at t=45s; listsLoop waits
			// listFetchInterval (2m) and starts the 2nd FetchLists at t=2m45s.
			time.Sleep(3 * time.Minute)
			synctest.Wait()

			mu.Lock()
			gotDurs := append([]time.Duration(nil), fetchCalls...)
			mu.Unlock()
			if len(gotDurs) != 1 || gotDurs[0] != fetchListsTimeout {
				t.Fatalf("completed FetchLists calls = %v, want [45s]", gotDurs)
			}
			if !logs.contains("custody.error op=fetch_lists count=1") {
				t.Fatalf("expected fetch_lists error count; logs=%v", logs.snapshot())
			}
			// Confirm the 2nd call actually started (listsLoop kept going).
			if len(fetchStarted) < 2 {
				t.Fatalf("expected 2nd FetchLists attempt to have started, got %d", len(fetchStarted))
			}

			// Cancel outer ctx while 2nd FetchLists is blocked: Run returns promptly.
			stopStart := time.Now()
			cancel()
			<-done
			if time.Since(stopStart) != 0 {
				t.Fatalf("Run took %v to stop while FetchLists was blocked, want 0", time.Since(stopStart))
			}
		})
	})
}

func findEpochPublic(t *testing.T, kr *custody.Keyring, id custody.EpochID) custody.EpochPublic {
	t.Helper()
	for _, ep := range kr.Public() {
		if ep.Record.EpochID == id {
			return ep
		}
	}
	t.Fatalf("epoch %s not found in keyring", id)
	return custody.EpochPublic{}
}

// TestEpochConflictLoggedAndOriginalKept verifies that when a peer offers a
// different seed under an epoch id this instance already holds through a real
// hand-off response, the manager logs custody.epoch_conflict, keeps its
// original epoch unchanged, and still imports other valid epochs in the bundle.
func TestEpochConflictLoggedAndOriginalKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		pair := lists.publish(digest)

		node := startNode(t, context.Background(), store, launcher, lists, "holder", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()

		// Create E1 on node and record its original derived public keys.
		e1, err := node.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("node Create E1: %v", err)
		}
		origPub := findEpochPublic(t, node.mgr.Keyring(), e1.EpochID)

		// Publish a fresh request from node that includes E1 in its have list.
		beforeReqs := store.namesWithPrefix(prefixRequests)
		node.mgr.AskPeers()
		synctest.Wait()
		var reqName string
		for _, name := range store.namesWithPrefix(prefixRequests) {
			if !slices.Contains(beforeReqs, name) {
				reqName = name
				break
			}
		}
		if reqName == "" {
			t.Fatal("node did not publish request after AskPeers")
		}
		reqObj, _ := store.get(reqName)
		reqID := strings.TrimSuffix(strings.TrimPrefix(reqName, prefixRequests), ".json")

		// Build a second keyring using the core's exported API whose Rand first
		// yields E1's exact EpochID paired with a DIFFERENT 32-byte seed, and
		// then yields a fresh second epoch E2 so Answer has a new epoch to send.
		peerIDRand := newTestRand("conflict-peer-id")
		peerID, err := custody.NewIdentity(peerIDRand)
		if err != nil {
			t.Fatalf("peer NewIdentity: %v", err)
		}
		peerLS, err := custody.NewListState(digest, lists, time.Now)
		if err != nil {
			t.Fatalf("peer NewListState: %v", err)
		}
		if adopted, err := peerLS.Offer(context.Background(), pair.Document, pair.Bundle); err != nil || !adopted {
			t.Fatalf("peer Offer: adopted=%v err=%v", adopted, err)
		}
		conflictPrefix := make([]byte, 0, 16+32)
		conflictPrefix = append(conflictPrefix, e1.EpochID[:]...)
		conflictPrefix = append(conflictPrefix, bytes.Repeat([]byte{0x5A}, 32)...)
		peerKRRand := io.MultiReader(bytes.NewReader(conflictPrefix), newTestRand("conflict-peer-e2"))

		peerKR, err := custody.NewKeyring(custody.KeyringOptions{
			Now: time.Now, Rand: peerKRRand, SelfDigest: digest, SelfZone: "us-east1-a", Lists: peerLS,
		})
		if err != nil {
			t.Fatalf("peer NewKeyring: %v", err)
		}
		conflictE1, err := peerKR.Create()
		if err != nil {
			t.Fatalf("peer Create conflict E1: %v", err)
		}
		if conflictE1.EpochID != e1.EpochID {
			t.Fatalf("peer conflict epoch id = %s, want %s", conflictE1.EpochID, e1.EpochID)
		}
		conflictPub := findEpochPublic(t, peerKR, e1.EpochID)
		if bytes.Equal(origPub.ResultSigningKey, conflictPub.ResultSigningKey) {
			t.Fatal("peer conflicting epoch derived identical key; want different seed")
		}
		peerE2, err := peerKR.Create()
		if err != nil {
			t.Fatalf("peer Create E2: %v", err)
		}

		peerHO, err := custody.NewHandoff(custody.HandoffOptions{
			Identity: peerID, Keyring: peerKR, Lists: peerLS, Tokens: launcher, Now: time.Now, Rand: peerIDRand,
		})
		if err != nil {
			t.Fatalf("peer NewHandoff: %v", err)
		}
		peerTok, err := launcher.mintFor(digest, "us-east1-a", "vm-conflict")(context.Background(), custody.AudiencePeer, peerID.Binding())
		if err != nil {
			t.Fatalf("peer mint: %v", err)
		}
		respBytes, _, err := peerHO.Answer(context.Background(), reqObj.data, peerTok)
		if err != nil {
			t.Fatalf("peer Answer: %v", err)
		}

		store.plant(prefixResponses+reqID+"/"+peerID.BootID().String()+".json", respBytes, time.Now(), 0)

		// Advance past 1-minute summary tick so aggregated custody.epoch_conflict flushes.
		time.Sleep(65 * time.Second)
		synctest.Wait()

		wantLog := fmt.Sprintf("custody.epoch_conflict count=1 samples=%s", e1.EpochID.String())
		if !node.logs.contains(wantLog) {
			t.Fatalf("expected log %q; logs=%v", wantLog, node.logs.snapshot())
		}
		if !node.mgr.Keyring().Has(peerE2.EpochID) {
			t.Fatalf("node did not import non-conflicting epoch %s", peerE2.EpochID)
		}
		afterPub := findEpochPublic(t, node.mgr.Keyring(), e1.EpochID)
		if !bytes.Equal(origPub.ResultSigningKey, afterPub.ResultSigningKey) ||
			!bytes.Equal(origPub.Keys[0].PublicKey, afterPub.Keys[0].PublicKey) {
			t.Fatal("held epoch keys changed after conflicting hand-off response")
		}
	})
}

// TestCapacityLoggedOnMergeAndCreate verifies that custody.capacity is logged
// both when a keyring at capacity refuses incoming epochs during a real
// hand-off merge and when tryCreateEpoch refuses at capacity.
func TestCapacityLoggedOnMergeAndCreate(t *testing.T) {
	t.Run("merge at capacity logs custody.capacity and drops nothing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			pair := lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "full", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()

			// Fill the keyring through exported API until the core refuses with capacity.
			created := 0
			var capErr error
			for {
				if _, err := node.mgr.Keyring().Create(); err != nil {
					capErr = err
					break
				}
				created++
				if created > 512 {
					t.Fatal("keyring accepted more than 512 epochs without refusing capacity")
				}
			}
			if custody.RefusalReason(capErr) != custody.ReasonCapacity {
				t.Fatalf("Create refusal = %q (%v), want %q", custody.RefusalReason(capErr), capErr, custody.ReasonCapacity)
			}
			origEpochs := epochIDSet(node.mgr.Keyring())

			// Publish a request carrying all held epoch ids.
			beforeReqs := store.namesWithPrefix(prefixRequests)
			node.mgr.AskPeers()
			synctest.Wait()
			var reqName string
			for _, name := range store.namesWithPrefix(prefixRequests) {
				if !slices.Contains(beforeReqs, name) {
					reqName = name
					break
				}
			}
			if reqName == "" {
				t.Fatal("full node did not publish request after AskPeers")
			}
			reqObj, _ := store.get(reqName)
			reqID := strings.TrimSuffix(strings.TrimPrefix(reqName, prefixRequests), ".json")

			// Build a peer holding 2 distinct epochs and answer the request.
			peerRand := newTestRand("cap-peer")
			peerID, err := custody.NewIdentity(peerRand)
			if err != nil {
				t.Fatalf("peer NewIdentity: %v", err)
			}
			peerLS, err := custody.NewListState(digest, lists, time.Now)
			if err != nil {
				t.Fatalf("peer NewListState: %v", err)
			}
			if adopted, err := peerLS.Offer(context.Background(), pair.Document, pair.Bundle); err != nil || !adopted {
				t.Fatalf("peer Offer: adopted=%v err=%v", adopted, err)
			}
			peerKR, err := custody.NewKeyring(custody.KeyringOptions{
				Now: time.Now, Rand: peerRand, SelfDigest: digest, SelfZone: "us-east1-a", Lists: peerLS,
			})
			if err != nil {
				t.Fatalf("peer NewKeyring: %v", err)
			}
			pe1, err := peerKR.Create()
			if err != nil {
				t.Fatalf("peer Create 1: %v", err)
			}
			pe2, err := peerKR.Create()
			if err != nil {
				t.Fatalf("peer Create 2: %v", err)
			}
			peerHO, err := custody.NewHandoff(custody.HandoffOptions{
				Identity: peerID, Keyring: peerKR, Lists: peerLS, Tokens: launcher, Now: time.Now, Rand: peerRand,
			})
			if err != nil {
				t.Fatalf("peer NewHandoff: %v", err)
			}
			peerTok, err := launcher.mintFor(digest, "us-east1-a", "vm-cap-peer")(context.Background(), custody.AudiencePeer, peerID.Binding())
			if err != nil {
				t.Fatalf("peer mint: %v", err)
			}
			respBytes, _, err := peerHO.Answer(context.Background(), reqObj.data, peerTok)
			if err != nil {
				t.Fatalf("peer Answer: %v", err)
			}
			store.plant(prefixResponses+reqID+"/"+peerID.BootID().String()+".json", respBytes, time.Now(), 0)

			// Advance past 1-minute summary tick so aggregated custody.capacity flushes.
			time.Sleep(65 * time.Second)
			synctest.Wait()

			wantLog := "custody.capacity op=merge count=2"
			if !node.logs.contains(wantLog) {
				t.Fatalf("expected log %q; logs=%v", wantLog, node.logs.snapshot())
			}
			if node.mgr.Keyring().Has(pe1.EpochID) || node.mgr.Keyring().Has(pe2.EpochID) {
				t.Fatal("keyring at capacity imported peer epochs")
			}
			if got := epochIDSet(node.mgr.Keyring()); !slices.Equal(got, origEpochs) {
				t.Fatalf("held epochs changed at capacity: got %d want %d", len(got), len(origEpochs))
			}
		})
	})

	t.Run("tryCreateEpoch at capacity logs custody.capacity once per 10 minutes", func(t *testing.T) {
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

			node := startNodeWithClock(t, context.Background(), store, launcher, lists, vclock.Now, "full-create", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()

			// Fill keyring to capacity at t=0.
			created := 0
			for {
				if _, err := node.mgr.Keyring().Create(); err != nil {
					if custody.RefusalReason(err) != custody.ReasonCapacity {
						t.Fatalf("unexpected Create error: %v", err)
					}
					break
				}
				created++
			}

			// Jump 7d+1h: every held epoch is past seal_not_after (NeedsEpoch is true)
			// while still far before open_not_after (42d, so none are swept).
			vclock.Jump(7*24*time.Hour + time.Hour)
			lists.publish(digest)

			// Advance 6m: list refreshes at 2m, cold-start publishes >=3 requests
			// and invokes tryCreateEpoch, which hits ReasonCapacity and logs once.
			time.Sleep(6 * time.Minute)
			synctest.Wait()

			if got := node.logs.countPrefix("custody.capacity op=create_epoch"); got != 1 {
				t.Fatalf("custody.capacity op=create_epoch count = %d, want 1; logs=%v", got, node.logs.snapshot())
			}
			if got := len(node.mgr.Keyring().Public()); got != created {
				t.Fatalf("held epoch count = %d, want %d", got, created)
			}
		})
	})
}
