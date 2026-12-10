//go:build custodysoak

package manager

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

var custodySoakManagers = flag.Int("custodysoak.managers", 12, "number of real-clock custody managers")
var custodySoakDuration = flag.Duration("custodysoak.duration", 12*time.Minute, "duration of each real-clock custody fleet scenario")

// These are healthy-store bounds, with no external AskPeers calls. In one
// minute requests_out has at most 3*ceil(60/2)=90 response-poll wakeups,
// 2 scheduled publications (45s), 3 retirements, 2 cold retries (45s),
// 1 list wake (120s), plus startup/boundary slack: 104. Incoming polling
// (5s) allows 13; lists (120s) and summary (60s) allow 2 each. Tokens allow
// 4 document checks (15s), 2 mint completions, 2 list/epoch wakes and 4
// startup/boundary passes: 12. Cleanup allows 100 deletions, 3 prefix lists,
// 3 retirement wakes and 4 sweep/budget/boundary passes: 110. A stuck 10ms
// floor loop would exceed these by orders of magnitude.
func soakPassBounds() map[string]int {
	return map[string]int{"requests_out": 104, "requests_in": 13, "lists": 2, "tokens": 12, "cleanup": 110, "summary": 2}
}

// With honest responsive storage, a different epoch can take the maximum
// steady request interval (15m + 10%), its 2m answer watch, 30m advertisement
// age, and the 5m document mint budget to appear as preferred everywhere.
// The design promises no finite convergence under partitions. This bound is
// derived for this test's healthy store, not a new production guarantee.
const soakPreferenceGrace = requestIntervalSteady + requestIntervalSteady*requestJitterPercent/100 + ownRequestWatchDuration + 30*time.Minute + docChangeMinInterval

type soakStore struct {
	Store
	mu  sync.Mutex
	ops map[string]int
}

func (s *soakStore) count(kind string) { s.mu.Lock(); s.ops[kind]++; s.mu.Unlock() }
func (s *soakStore) List(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, error) {
	s.count("list")
	return s.Store.List(ctx, prefix, after, limit)
}
func (s *soakStore) Read(ctx context.Context, name string, gen, limit int64) ([]byte, error) {
	s.count("read")
	return s.Store.Read(ctx, name, gen, limit)
}
func (s *soakStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	s.count("create")
	return s.Store.Create(ctx, name, data)
}
func (s *soakStore) Delete(ctx context.Context, name string, gen int64) error {
	s.count("delete")
	return s.Store.Delete(ctx, name, gen)
}
func (s *soakStore) drain() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := s.ops
	s.ops = map[string]int{"list": 0, "read": 0, "create": 0, "delete": 0}
	return result
}

type soakNode struct {
	node        *testNode
	counts      *loopCounts
	store       *soakStore
	started     time.Time
	previous    map[string]int
	stopped     bool
	becameReady bool
}

func TestCustodySoakFleet(t *testing.T)   { t.Parallel(); runCustodySoak(t, false) }
func TestCustodySoakRolling(t *testing.T) { t.Parallel(); runCustodySoak(t, true) }

func runCustodySoak(t *testing.T, rolling bool) {
	if *custodySoakManagers < 4 {
		t.Fatal("custodysoak.managers must be at least 4 so three replacements leave a holder")
	}
	if *custodySoakDuration <= 0 {
		t.Fatal("custodysoak.duration must be positive")
	}
	store := newMemStore()
	launcher := newTestLauncher()
	lists := newTestListPublisher()
	digest := testDigest("soak")
	lists.publish(digest)
	started := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var all, live []*soakNode
	defer func() {
		for _, n := range all {
			n.node.stop()
		}
	}()
	start := func() *soakNode {
		id := len(all)
		counts := newLoopCounts()
		counted := &soakStore{Store: store, ops: map[string]int{"list": 0, "read": 0, "create": 0, "delete": 0}}
		n := &soakNode{counts: counts, store: counted, started: time.Now(), previous: counts.snapshot()}
		n.node = startNode(t, ctx, counted, launcher, lists, fmt.Sprintf("soak-%d", id), digest,
			[]string{"us-central1-a", "us-east1-b", "europe-west1-b"}[id%3],
			func(m *Manager) { m.testLoopPass = counts.add })
		all = append(all, n)
		return n
	}
	for i := 0; i < *custodySoakManagers; i++ {
		live = append(live, start())
	}
	check := time.NewTicker(time.Second)
	defer check.Stop()
	report := time.NewTicker(time.Minute)
	defer report.Stop()
	replace := time.NewTicker(2 * time.Minute)
	defer replace.Stop()
	end := time.NewTimer(*custodySoakDuration)
	defer end.Stop()
	var original custody.EpochID
	var haveOriginal bool
	conflicts := map[string]time.Time{}
	reported := time.Now()

	inspect := func(now time.Time) (int, int, int) {
		holders, ready := 0, 0
		epochs := map[custody.EpochID]bool{}
		preferred := map[string]string{}
		originalHolders := 0
		for _, n := range live {
			if k := n.node.mgr.Keyring(); k != nil {
				records := k.Records()
				if len(records) > 0 {
					holders++
				}
				for _, rec := range records {
					epochs[rec.EpochID] = true
					if !haveOriginal {
						original = rec.EpochID
						haveOriginal = true
					}
					if rec.EpochID == original {
						originalHolders++
					}
				}
			}
			body, ok := n.node.mgr.SealingKey()
			if ok {
				ready++
				n.becameReady = true
				preferred[n.node.name] = soakPreferred(t, body)
			}
			// Initial cold start has five minutes plus two minutes to spread and
			// publish. Replacements after that have two minutes to import and mint.
			readyBy := started.Add(coldStartWait + 2*time.Minute)
			if deadline := n.started.Add(2 * time.Minute); deadline.After(readyBy) {
				readyBy = deadline
			}
			if !now.Before(readyBy) && !ok {
				t.Fatalf("%s is not ready by %v", n.node.name, readyBy.Sub(started))
			}
		}
		if haveOriginal && originalHolders == 0 {
			t.Fatal("the original epoch was lost during replacement")
		}
		current := map[string]bool{}
		for a, pa := range preferred {
			for b, pb := range preferred {
				// Pending documents legitimately have no preferred epoch for 30m.
				if a >= b || pa == pb || pa == "" || pb == "" {
					continue
				}
				pair := a + "/" + b
				current[pair] = true
				since, ok := conflicts[pair]
				if !ok {
					conflicts[pair] = now
					continue
				}
				if now.Sub(since) > soakPreferenceGrace {
					t.Fatalf("preferred epochs disagree for %s beyond %v", pair, soakPreferenceGrace)
				}
			}
		}
		for pair := range conflicts {
			if !current[pair] {
				delete(conflicts, pair)
			}
		}
		return holders, ready, len(epochs)
	}
	reportNow := func(now time.Time) {
		holders, ready, epochs := inspect(now)
		t.Logf("elapsed=%s holders=%d ready_documents=%d epochs=%d live=%d", now.Sub(started).Round(time.Second), holders, ready, epochs, len(live))
		// The ticker can be delivered late on a loaded host; scale by actual
		// elapsed minutes while retaining a single-minute bound in normal runs.
		windows := int(now.Sub(reported) / time.Minute)
		if windows < 1 {
			windows = 1
		}
		for _, n := range all {
			current := n.counts.snapshot()
			delta := map[string]int{}
			for name, count := range current {
				delta[name] = count - n.previous[name]
				if delta[name] > soakPassBounds()[name]*windows {
					t.Errorf("%s loop %s made %d passes, bound %d", n.node.name, name, delta[name], soakPassBounds()[name]*windows)
				}
			}
			t.Logf("manager=%s stopped=%t passes=%v store=%v", n.node.name, n.stopped, delta, n.store.drain())
			n.previous = current
		}
		reported = now
	}
	for {
		select {
		case now := <-check.C:
			inspect(now)
		case now := <-report.C:
			reportNow(now)
		case now := <-replace.C:
			if !rolling {
				continue
			}
			// Do not introduce an untestable generation at the duration boundary.
			if started.Add(*custodySoakDuration).Sub(now) < 2*time.Minute {
				continue
			}
			for i := 0; i < 3; i++ {
				old := live[0]
				live = live[1:]
				if now.Sub(started) >= coldStartWait+2*time.Minute && !old.becameReady {
					t.Fatalf("replacement %s never became ready", old.node.name)
				}
				old.node.stop()
				old.stopped = true
				live = append(live, start())
			}
		case <-end.C:
			reportNow(time.Now())
			if *custodySoakDuration >= coldStartWait+2*time.Minute {
				for _, n := range all {
					// Nodes deliberately stopped before cold start cannot be ready.
					if n.stopped && n.started.Before(started.Add(coldStartWait)) && !n.becameReady {
						continue
					}
					if !n.becameReady {
						t.Errorf("%s never became ready", n.node.name)
					}
				}
			}
			return
		}
	}
}

func soakPreferred(t *testing.T, body string) string {
	t.Helper()
	var envelope struct {
		Document string `json:"document"`
	}
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.Document)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Epochs []struct {
			ID        string `json:"epoch_id"`
			Preferred bool   `json:"preferred"`
		} `json:"epochs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, epoch := range doc.Epochs {
		if epoch.Preferred {
			return epoch.ID
		}
	}
	return ""
}
