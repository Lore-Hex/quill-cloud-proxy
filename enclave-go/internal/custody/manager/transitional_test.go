package manager

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func countStoreCreates(store *memStore, match func(string) bool) int {
	store.mu.Lock()
	defer store.mu.Unlock()
	n := 0
	for _, name := range store.createCalls {
		if match(name) {
			n++
		}
	}
	return n
}

func countExactLogLine(logs *testLog, want string) int {
	n := 0
	for _, line := range logs.snapshot() {
		if line == want {
			n++
		}
	}
	return n
}

func sumCreateEpochErrorCounts(t *testing.T, logs *testLog) int {
	t.Helper()
	const prefix = "custody.error op=create_epoch count="
	total := 0
	for _, line := range logs.snapshot() {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(line, prefix))
		if err != nil {
			t.Fatalf("parse create_epoch summary count from %q: %v", line, err)
		}
		total += n
	}
	return total
}

func TestColdStartRefusedUnderTransitionalListThenSucceeds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		v1 := testDigest("cold-trans-v1")
		v2 := testDigest("cold-trans-v2")
		lists.publish(v1, v2)

		n := startNode(t, context.Background(), store, launcher, lists, "cold-trans", v1, "us-central1-a", nil)
		defer n.stop()

		// Pass the five-minute cold-start wait and at least three written requests.
		time.Sleep(6 * time.Minute)
		synctest.Wait()

		reqCreates := countStoreCreates(store, func(name string) bool {
			return strings.HasPrefix(name, prefixRequests)
		})
		if reqCreates < coldStartMinRequests {
			t.Fatalf("written requests = %d, want at least %d", reqCreates, coldStartMinRequests)
		}
		lockCreates := countStoreCreates(store, func(name string) bool {
			return name == lockCreateObject
		})
		if lockCreates != 0 {
			t.Fatalf("create lock written %d times under transitional list, want 0", lockCreates)
		}
		if _, exists := store.get(lockCreateObject); exists {
			t.Fatal("create lock object exists under transitional list")
		}
		if got := len(n.mgr.Keyring().Public()); got != 0 {
			t.Fatalf("epochs created under transitional list = %d, want 0", got)
		}
		if !n.logs.contains("custody.error op=create_epoch reason=list_transitional") {
			t.Fatalf("expected list_transitional refusal log, got %v", n.logs.snapshot())
		}

		// Accepting a newer single-image list naming this instance allows cold-start creation.
		lists.publish(v1)
		time.Sleep(4 * time.Minute)
		synctest.Wait()

		lockCreates = countStoreCreates(store, func(name string) bool {
			return name == lockCreateObject
		})
		if lockCreates == 0 {
			t.Fatal("create lock was never claimed after final single-image list")
		}
		if got := len(n.mgr.Keyring().Public()); got != 1 {
			t.Fatalf("epochs after final single-image list = %d, want 1", got)
		}
	})
}

func TestRotationRefusedUnderTransitionalListThenSucceeds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &virtualClock{}
		store := newMemStore()
		store.nowFn = clock.Now
		launcher := newTestLauncher()
		launcher.nowFn = clock.Now
		lists := newTestListPublisher()
		lists.nowFn = clock.Now

		v1 := testDigest("rot-trans-v1")
		v2 := testDigest("rot-trans-v2")
		lists.publish(v1)

		n := startNodeWithClock(t, context.Background(), store, launcher, lists, clock.Now, "rot-trans", v1, "us-central1-a", nil)
		defer n.stop()

		time.Sleep(time.Second)
		synctest.Wait()
		if n.mgr.Keyring() == nil {
			t.Fatal("manager did not start")
		}
		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatalf("seed Create: %v", err)
		}
		if got := len(n.mgr.Keyring().Public()); got != 1 {
			t.Fatalf("seed epochs = %d, want 1", got)
		}

		// Accept a transitional list before rotation becomes due.
		lists.publish(v1, v2)
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		accepted, _, err := n.mgr.lists.Accepted()
		if err != nil {
			t.Fatalf("manager did not adopt transitional list before rotation: %v", err)
		}
		if accepted.NamesOnly(v1) {
			t.Fatalf("manager still holds single-image list before rotation: digests=%v", accepted.Digests())
		}

		// Advance into the final 24 hours of the seal window so rotation is due.
		clock.Jump(6*24*time.Hour + time.Minute)
		time.Sleep(32 * time.Minute)
		synctest.Wait()

		lockCreates := countStoreCreates(store, func(name string) bool {
			return name == lockCreateObject
		})
		if lockCreates != 0 {
			t.Fatalf("create lock written %d times for due rotation under transitional list, want 0", lockCreates)
		}
		if _, exists := store.get(lockCreateObject); exists {
			t.Fatal("create lock object exists for due rotation under transitional list")
		}
		if got := len(n.mgr.Keyring().Public()); got != 1 {
			t.Fatalf("epochs after due rotation under transitional list = %d, want 1", got)
		}
		if !n.logs.contains("custody.error op=create_epoch reason=list_transitional") {
			t.Fatalf("expected list_transitional refusal log during rotation, got %v", n.logs.snapshot())
		}

		// Publish the final single-image list; rotation now claims the lock and creates the next epoch.
		lists.publish(v1)
		time.Sleep(20 * time.Minute)
		synctest.Wait()

		lockCreates = countStoreCreates(store, func(name string) bool {
			return name == lockCreateObject
		})
		if lockCreates == 0 {
			t.Fatal("create lock was never claimed for rotation after final list")
		}
		if got := len(n.mgr.Keyring().Public()); got != 2 {
			t.Fatalf("epochs after rotation under final list = %d, want 2", got)
		}
	})
}

func TestCreateRefusalTransitionalMatchesDrainingReporting(t *testing.T) {
	v1 := testDigest("report-v1")
	v2 := testDigest("report-v2")

	cases := []struct {
		name       string
		digests    []string
		draining   bool
		wantReason string
	}{
		{
			name:       "transitional list",
			digests:    []string{v1, v2},
			draining:   false,
			wantReason: custody.ReasonListTransitional,
		},
		{
			name:       "draining",
			digests:    []string{v1},
			draining:   true,
			wantReason: custody.ReasonDraining,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newMemStore()
				launcher := newTestLauncher()
				lists := newTestListPublisher()
				lists.publish(tc.digests...)

				var beforeRun func(*Manager)
				if tc.draining {
					beforeRun = func(m *Manager) { m.SetDraining(true) }
				}
				n := startNode(t, context.Background(), store, launcher, lists, "report-"+tc.wantReason, v1, "us-central1-a", beforeRun)
				defer n.stop()

				wantLine := "custody.error op=create_epoch reason=" + tc.wantReason

				// First cold-start refusal fires at 5m, then retries every 45s.
				// At 14m30s (9m30s after the first refusal, within the 10m log
				// interval) the immediate line must appear once while the shared
				// create_epoch counter has counted every refused attempt.
				time.Sleep(14*time.Minute + 30*time.Second)
				synctest.Wait()

				if got := countExactLogLine(n.logs, wantLine); got != 1 {
					t.Fatalf("within first %s interval: %q logged %d times, want 1", createRefusalLogInterval, wantLine, got)
				}
				if got := sumCreateEpochErrorCounts(t, n.logs); got < 10 {
					t.Fatalf("summary op=create_epoch count = %d, want at least 10", got)
				}
				if got := countStoreCreates(store, func(name string) bool { return name == lockCreateObject }); got != 0 {
					t.Fatalf("create lock written %d times, want 0", got)
				}

				// Past the 10-minute log interval (16m30s total, 11m30s after
				// the first refusal), exactly one more immediate line is emitted.
				time.Sleep(2 * time.Minute)
				synctest.Wait()

				if got := countExactLogLine(n.logs, wantLine); got != 2 {
					t.Fatalf("after %s interval elapsed: %q logged %d times, want 2", createRefusalLogInterval, wantLine, got)
				}
				if got := countStoreCreates(store, func(name string) bool { return name == lockCreateObject }); got != 0 {
					t.Fatalf("create lock written %d times, want 0", got)
				}
				if got := len(n.mgr.Keyring().Public()); got != 0 {
					t.Fatalf("epochs created = %d, want 0", got)
				}
			})
		})
	}
}
