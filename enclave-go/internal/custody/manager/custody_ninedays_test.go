//go:build custodysoak

package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

const (
	nineDay       = 24 * time.Hour
	nineFleetSize = 12
	// A first request is immediate. Allow its entire two-minute answer watch
	// for import and the first (unbudgeted) document mint with our instant mint.
	nineJoinGrace = ownRequestWatchDuration
	// Existing holders ask at most 16m30s apart and watch answers for 2m.
	nineSpreadGrace = requestIntervalSteady + requestIntervalSteady*requestJitterPercent/100 + ownRequestWatchDuration
	// A replacement must itself hold an epoch for 30m before advertising it,
	// unless the epoch is 12 hours old.
	// The design permits pending/no sealable offer on one new instance;
	// normal import is within seconds and opening is possible while pending.
	// This is not a promise of sealing readiness in its first few minutes.
	// Its first pending document can delay a changed document by another 5m.
	nineSealGrace = nineJoinGrace + 30*time.Minute + docChangeMinInterval
	// Twelve live and at most twelve retired boots within the one-hour cleanup
	// horizon, three outstanding requests each, at most 23 other responders.
	// This deliberately allows all 24 boots to answer all 72 requests, plus
	// the one create lock. Daily releases never overlap that horizon.
	nineObjectBound = 2*nineFleetSize*maxOwnRequestsOut*(2*nineFleetSize) + 1
)

// These count attempts, including create conflicts and deletes of objects a
// peer already deleted. Incoming: 13 polls * 20 reads/answers; outgoing:
// three watches * 31 polls * 8 reads. Lists also include three retirements,
// three cleanup prefixes and two lock probes. Four own writes allow two
// scheduled requests, one post-create request and one rotation request;
// two more are lock attempts. Deletes share the manager's 100/min budget.
func nineStoreBounds() map[string]int {
	return map[string]int{
		"list":   13 + 3*31 + 3 + 3 + 2,
		"read":   13*20 + 3*31*8,
		"create": 13*20 + 4 + 2,
		"delete": 100,
	}
}

// Serialize mutations only to measure the true high-water mark, including
// objects made and removed between inspections. Storage still uses memStore's
// create-only, generation, size and clock rules.
type nineDrop struct {
	*memStore
	mutation sync.Mutex
	peak     int
}

func (s *nineDrop) Create(ctx context.Context, name string, data []byte) (int64, error) {
	s.mutation.Lock()
	defer s.mutation.Unlock()
	gen, err := s.memStore.Create(ctx, name, data)
	s.mu.Lock()
	s.peak = max(s.peak, len(s.objects))
	s.mu.Unlock()
	return gen, err
}

func (s *nineDrop) Delete(ctx context.Context, name string, gen int64) error {
	s.mutation.Lock()
	defer s.mutation.Unlock()
	return s.memStore.Delete(ctx, name, gen)
}

type nineEpoch struct {
	id              string
	at              time.Time
	record          custody.EpochRecord
	node            string
	rotationRequest time.Time
}

type nineNode struct {
	*soakNode
	lastBody          string
	doc               nineDocument
	tokenExpires      time.Time
	joined, published bool
}

type nineDocument struct {
	CustodyList struct {
		IssuedAt int64 `json:"issued_at"`
	} `json:"custody_list"`
	Epochs []struct {
		ID           string `json:"epoch_id"`
		SealNotAfter int64  `json:"seal_not_after"`
		Preferred    bool   `json:"preferred"`
	} `json:"epochs"`
	OpenOnly []struct {
		ID string `json:"epoch_id"`
	} `json:"open_only"`
}

type nineFleet struct {
	t                            *testing.T
	start                        time.Time
	drop                         *nineDrop
	launcher                     *testLauncher
	lists                        *testListPublisher
	live, all                    []*nineNode
	digests                      []string
	added                        map[string]time.Time
	issued                       time.Time
	releases                     int
	mu                           sync.Mutex
	epochs                       []*nineEpoch
	answers                      int
	advertised                   bool
	longestHold, longestPublish  time.Duration
	peakPass, totalPass, peakOps map[string]int
	peakHeap                     uint64
	regions                      int
	configure                    func(*Manager)
	wrapStore                    func(Store, int) Store
	launcherFor                  func(int) *testLauncher
	offsetFor                    func(int) time.Duration
	zoneFor                      func(int, int) string
	continuity                   bool
	gapReported                  bool
	faultWork                    bool
	lastWork                     time.Time
}

func newNineFleet(t *testing.T) *nineFleet {
	return newNineFleetConfigured(t, nineFleetSize, 3, nil)
}

func newNineFleetConfigured(t *testing.T, size, regions int, configure func(*nineFleet)) *nineFleet {
	f := &nineFleet{
		regions: regions, t: t, start: time.Now(), lastWork: time.Now(), drop: &nineDrop{memStore: newMemStore()},
		launcher: newTestLauncher(), lists: newTestListPublisher(), added: map[string]time.Time{},
		peakPass: map[string]int{}, totalPass: map[string]int{}, peakOps: map[string]int{},
	}
	if configure != nil {
		configure(f)
	}
	f.issue(true)
	for i := 0; i < size; i++ {
		f.live = append(f.live, f.startNode(i%regions))
	}
	synctest.Wait()
	return f
}

// The lists follow the publisher. A release begins with a list that names
// the listed images and its own (issue(true)) and ends with a list that names
// its own alone (finish). A daily re-issue (issue(false)) names what the list
// before it named. While a list names more than one image no instance makes
// an epoch, so every scenario that expects one to be made ends its release.
func (f *nineFleet) issue(addImage bool) {
	if addImage {
		digest := testDigest(fmt.Sprintf("nine-image-%d", len(f.added)))
		f.digests = append(f.digests, digest)
		f.added[digest] = time.Now()
	}
	f.publish()
}

// finish is a release's last step: the list is narrowed to the image the
// release brought.
func (f *nineFleet) finish() {
	f.digests = f.digests[len(f.digests)-1:]
	f.publish()
	f.releases++
}

// Lists are ordered by their second of issue. A scenario may issue two at
// one instant, so the later is dated one second after the earlier, well
// inside the five minutes an instance allows.
func (f *nineFleet) publish() {
	at := time.Now().Unix()
	if !f.issued.IsZero() && at <= f.issued.Unix() {
		at = f.issued.Unix() + 1
	}
	f.lists.publishAt(at, f.digests...)
	f.issued = time.Unix(at, 0)
}

func (f *nineFleet) startNode(zone int) *nineNode {
	counts := newLoopCounts()
	var backend Store = f.drop
	if f.wrapStore != nil {
		backend = f.wrapStore(backend, len(f.all))
	}
	store := &soakStore{Store: backend, ops: map[string]int{}}
	launcher := f.launcher
	if f.launcherFor != nil {
		launcher = f.launcherFor(len(f.all))
	}
	offset := time.Duration(0)
	if f.offsetFor != nil {
		offset = f.offsetFor(len(f.all))
	}
	var rotationRequest time.Time
	name := fmt.Sprintf("nine-%d", len(f.all))
	zoneName := []string{"us-central1-a", "us-east1-b", "europe-west1-b", "asia-southeast1-a"}[zone]
	if f.zoneFor != nil {
		zoneName = f.zoneFor(zone, len(f.all))
	}
	n := &nineNode{soakNode: &soakNode{counts: counts, store: store, started: time.Now(), previous: counts.snapshot()}}
	n.node = startNodeWithClock(f.t, context.Background(), store, launcher, f.lists, func() time.Time { return time.Now().Add(offset) },
		fmt.Sprintf("nine-%d", len(f.all)), f.digests[len(f.digests)-1],
		zoneName, func(m *Manager) {
			m.testLoopPass = func(loop string) {
				counts.add(loop)
				if loop == "requests_out" {
					for _, req := range m.reqOutState.active {
						if req.forRotation {
							obj, ok := f.drop.get(req.name)
							var wire struct {
								ID      custody.RequestID `json:"request_id"`
								Created int64             `json:"created_at"`
							}
							if !ok || json.Unmarshal(obj.data, &wire) != nil || wire.ID != req.id || wire.Created != req.writtenAt.Unix() {
								f.t.Errorf("rotation request missing from drop or does not match watch on %s", name)
							}
							rotationRequest = req.writtenAt
						}
					}
				}
			}
			// Keep only the lifetime facts; millions of routine log/operation
			// records would measure the recorder rather than the manager.
			m.opts.Logf = func(format string, args ...any) {
				f.mu.Lock()
				defer f.mu.Unlock()
				if strings.HasPrefix(format, "custody.epoch_created ") {
					f.epochs = append(f.epochs, &nineEpoch{id: fmt.Sprint(args[0]), at: time.Now(), node: name, rotationRequest: rotationRequest})
				}
				if strings.HasPrefix(format, "custody.response_sent ") {
					f.answers++
				}
			}
			if f.configure != nil {
				f.configure(m)
			}
		})
	f.all = append(f.all, n)
	return n
}

func (f *nineFleet) stop() {
	for _, n := range f.all {
		n.node.stop()
	}
}

// Cancel the entire cohort before starting any successor. In particular, the
// all-at-once scenario must not accidentally hand off from an old boot to a
// successor just because one goroutine happened to run first.
func (f *nineFleet) replace(indices []int) {
	for _, i := range indices {
		f.live[i].node.cancel()
	}
	for _, i := range indices {
		f.live[i].node.stop()
		f.live[i].stopped = true
	}
	for _, i := range indices {
		f.live[i] = f.startNode(i % f.regions)
	}
	synctest.Wait()
}

// Time always advances by sleeping inside the bubble, never by offsetting Now.
// Drain all work at the instant before inspecting it, then make rollout/list
// changes in the test goroutine. Neither assertions nor releases race a timer
// callback at that instant. No assertion chooses which lock contender wins.
func (f *nineFleet) minute() {
	time.Sleep(time.Minute)
	synctest.Wait()
	f.checkWork()
}

func nineLimit(kind string, got, bound int) error {
	if got > bound {
		return fmt.Errorf("%s = %d, bound %d", kind, got, bound)
	}
	return nil
}

func (f *nineFleet) checkWork() {
	f.t.Helper()
	windows := 1
	if !f.lastWork.IsZero() {
		windows = max(1, int((time.Since(f.lastWork)+time.Minute-1)/time.Minute))
	}
	f.lastWork = time.Now()
	bounds := soakPassBounds()
	// Failed peer and document mints each back off at least 5s: allow
	// 24 completion/retry wakes plus the 12 healthy passes in a minute.
	if f.faultWork {
		bounds["tokens"] += 24
	}
	for _, n := range f.all {
		current := n.counts.snapshot()
		for name, count := range current {
			delta := count - n.previous[name]
			f.peakPass[name] = max(f.peakPass[name], delta)
			f.totalPass[name] += delta
			if err := nineLimit(name, delta, bounds[name]*windows); err != nil {
				f.t.Fatalf("%s at %s: %v", n.node.name, time.Since(f.start), err)
			}
		}
		n.previous = current
		for kind, count := range n.store.drain() {
			f.peakOps[kind] = max(f.peakOps[kind], count)
			if err := nineLimit(kind, count, nineStoreBounds()[kind]*windows); err != nil {
				f.t.Fatalf("%s store at %s: %v", n.node.name, time.Since(f.start), err)
			}
		}
	}
	if err := nineLimit("drop objects", f.drop.peak, nineObjectBound); err != nil {
		f.t.Fatal(err)
	}
	f.drop.mu.Lock()
	defer f.drop.mu.Unlock()
	for name, obj := range f.drop.objects {
		// Strictly over one hour becomes eligible on the next minute sweep.
		// A second minute accommodates sweep phases across a replacement.
		if err := nineCheckAge(name, time.Since(obj.created)); err != nil && !f.faultWork {
			f.t.Fatal(err)
		}
	}
	clear(f.drop.listCalls)
	f.drop.listCalls = f.drop.listCalls[:0]
	clear(f.drop.readCalls)
	f.drop.readCalls = f.drop.readCalls[:0]
	clear(f.drop.createCalls)
	f.drop.createCalls = f.drop.createCalls[:0]
	clear(f.drop.deleteCalls)
	f.drop.deleteCalls = f.drop.deleteCalls[:0]
	f.launcher.mu.Lock()
	clear(f.launcher.mints)
	f.launcher.mints = f.launcher.mints[:0]
	f.launcher.mu.Unlock()
	if time.Since(f.start)%time.Hour == 0 {
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		f.peakHeap = max(f.peakHeap, mem.HeapAlloc)
	}
}

type nineView struct {
	name                string
	age                 time.Duration
	held                map[string]bool
	published, sealable bool
	offered             int
	preferred           string
}

// This is also exercised with damaged observations in the sensitivity test.
// Grace is measured from both the boot and the epoch's creation: an old boot
// cannot possess a just-created epoch before its next scheduled request.
func nineCheckView(v nineView, epochs []*nineEpoch, now, coldBase time.Time, advertised bool) error {
	ready := v.age >= nineJoinGrace && now.Sub(coldBase) >= coldStartWait+nineJoinGrace
	if ready && !v.published {
		return fmt.Errorf("publication: %s has no document after join grace", v.name)
	}
	if advertised && v.age >= nineSealGrace && now.Sub(coldBase) >= coldStartWait+nineSealGrace && !v.sealable {
		return fmt.Errorf("sealing gap: %s has no advertised unexpired epoch after %s", v.name, nineSealGrace)
	}
	for _, e := range epochs {
		if now.Unix() >= e.record.OpenNotAfter {
			continue
		}
		if ready && now.Sub(e.at) >= nineSpreadGrace && !v.held[e.id] {
			return fmt.Errorf("possession: %s lacks epoch %s after boot grace %s and spread grace %s", v.name, e.id, nineJoinGrace, nineSpreadGrace)
		}
	}
	return nil
}

func nineCheckSurvival(epochs []*nineEpoch, holders map[string]int, now time.Time) error {
	for _, e := range epochs {
		if now.Unix() < e.record.OpenNotAfter && holders[e.id] == 0 {
			return fmt.Errorf("epoch lost: %s has no live holder", e.id)
		}
	}
	return nil
}

func nineCheckPreference(v nineView, newest *nineEpoch, now time.Time) error {
	if newest != nil && now.Sub(newest.at) >= soakPreferenceGrace && v.age >= nineSealGrace && v.preferred != newest.id {
		return fmt.Errorf("preference: %s prefers %q, want %s within %s of creation (and %s of boot)", v.name, v.preferred, newest.id, soakPreferenceGrace, nineSealGrace)
	}
	return nil
}

// From the first rotation on a client always finds two epochs to seal to: when
// the older one ends, the next one has long been made. The same graces apply as
// to the preference.
func nineCheckOverlap(v nineView, epochs []*nineEpoch, now time.Time) error {
	first := slices.IndexFunc(epochs, func(e *nineEpoch) bool { return !e.rotationRequest.IsZero() })
	if first < 0 || now.Sub(epochs[first].at) < soakPreferenceGrace || v.age < nineSealGrace || v.offered >= 2 {
		return nil
	}
	return fmt.Errorf("overlap: %s offers %d epochs to seal to, want two or more", v.name, v.offered)
}

func (f *nineFleet) inspect(allowLoss bool, coldBase time.Time) []nineView {
	f.t.Helper()
	holders := map[string]int{}
	views := make([]nineView, 0, len(f.live))
	now := time.Now()
	for _, n := range f.live {
		v := nineView{name: n.node.name, age: now.Sub(n.started), held: map[string]bool{}}
		if k := n.node.mgr.Keyring(); k != nil {
			for _, rec := range k.Records() {
				id := rec.EpochID.String()
				v.held[id] = true
				holders[id]++
				for _, e := range f.epochs {
					if e.id == id {
						if e.record.OpenNotAfter != 0 && e.record != rec {
							f.t.Fatal("epoch record changed during hand-off")
						}
						if rec.SealNotAfter-rec.CreatedAt != int64(7*nineDay/time.Second) || rec.OpenNotAfter-rec.SealNotAfter != int64(35*nineDay/time.Second) {
							f.t.Fatal("epoch lifetime differs from seven days sealing plus thirty-five days opening")
						}
						e.record = rec
					}
				}
			}
		}
		body, ok := n.node.mgr.SealingKey()
		v.published = ok
		if ok {
			if body != n.lastBody {
				env := verifySealingKeyEnvelope(f.t, f.launcher, []byte(body))
				n.doc = nineDocument{}
				if err := json.Unmarshal(env.Document, &n.doc); err != nil {
					f.t.Fatal(err)
				}
				n.lastBody, n.tokenExpires = body, env.Evidence.ExpiresAt
				if env.Evidence.ImageDigest != n.node.digest {
					f.t.Fatal("published token names wrong release image")
				}
			}
			if !now.Before(n.tokenExpires) {
				f.t.Fatal("published token expired")
			}
			for _, e := range n.doc.Epochs {
				if now.Unix() < e.SealNotAfter {
					v.sealable = true
					v.offered++
					f.advertised = true
					if e.Preferred {
						v.preferred = e.ID
					}
				}
			}
		}
		list, _, err := n.node.mgr.lists.Accepted()
		if err != nil {
			f.t.Fatalf("%s accepted list: %v", v.name, err)
		}
		if err := nineCheckList(list.IssuedAt(), list.ExpiresAt(), n.doc.CustodyList.IssuedAt, ok, f.issued, now); err != nil {
			f.t.Fatalf("%s: %v", v.name, err)
		}
		views = append(views, v)
	}
	if f.continuity && f.advertised && !slices.ContainsFunc(views, func(v nineView) bool { return v.sealable }) && !f.gapReported {
		f.gapReported = true
		f.t.Errorf("FINDING sealing continuity: at %s no reachable manager offers an epoch; possession and per-boot warm-up do not promise fleet availability", now.Sub(f.start))
	}
	var newest *nineEpoch
	for _, e := range f.epochs {
		if e.record.OpenNotAfter == 0 {
			f.t.Fatalf("created epoch %s vanished before first observation", e.id)
		}
		if now.Unix() < e.record.SealNotAfter && (newest == nil || e.record.CreatedAt > newest.record.CreatedAt || e.record.CreatedAt == newest.record.CreatedAt && e.id < newest.id) {
			newest = e
		}
	}
	for i, v := range views {
		checked := f.epochs
		if allowLoss {
			checked = slices.DeleteFunc(slices.Clone(checked), func(e *nineEpoch) bool { return e.at.Before(coldBase) })
		}
		if err := nineCheckView(v, checked, now, coldBase, f.advertised); err != nil {
			f.t.Fatalf("at %s: %v", now.Sub(f.start), err)
		}
		if !allowLoss {
			if err := nineCheckPreference(v, newest, now); err != nil {
				f.t.Fatalf("at %s: %v", now.Sub(f.start), err)
			}
			if err := nineCheckOverlap(v, f.epochs, now); err != nil {
				f.t.Fatalf("at %s: %v", now.Sub(f.start), err)
			}
		}
		n := f.live[i]
		// A changed document gets its five-minute budget plus one check;
		// replacements also get their complete import/publication allowance.
		for _, e := range checked {
			if ok := v.published && v.age >= nineJoinGrace+docChangeMinInterval+docCheckInterval && now.After(time.Unix(e.record.SealNotAfter, 0).Add(docChangeMinInterval+docCheckInterval)); ok {
				if !slices.ContainsFunc(n.doc.OpenOnly, func(x struct {
					ID string `json:"epoch_id"`
				}) bool {
					return x.ID == e.id
				}) {
					f.t.Fatalf("open_only: %s lacks %s at %s after seal expiry and document allowance", v.name, e.id, now.Sub(f.start))
				}
			}
		}
		complete := len(checked) > 0
		for _, e := range checked {
			if !v.held[e.id] {
				complete = false
			}
		}
		if n.started.After(f.start) && complete && !n.joined {
			n.joined = true
			f.longestHold = max(f.longestHold, v.age)
		}
		if n.started.After(f.start) && v.published && !n.published {
			n.published = true
			f.longestPublish = max(f.longestPublish, v.age)
		}
	}
	if !allowLoss {
		if err := nineCheckSurvival(f.epochs, holders, now); err != nil {
			f.t.Fatal(err)
		}
	}
	return views
}

func (f *nineFleet) summary() {
	var made []string
	for _, e := range f.epochs {
		made = append(made, fmt.Sprintf("%s@%s", e.id, e.at.Sub(f.start)))
		if !e.rotationRequest.IsZero() {
			f.t.Logf("rotation_observed node=%s request=%s creation=%s watch=%s", e.node, e.rotationRequest.Sub(f.start), e.at.Sub(f.start), e.at.Sub(e.rotationRequest))
		}
	}
	f.t.Logf("releases=%d epochs=%d made=%v handoffs_answered=%d longest_replacement_hold=%s longest_replacement_publish=%s peak_objects=%d/%d peak_passes=%v peak_store=%v total_passes=%v hourly_peak_heap_bytes=%d", f.releases, len(f.epochs), made, f.answers, f.longestHold, f.longestPublish, f.drop.peak, nineObjectBound, f.peakPass, f.peakOps, f.totalPass, f.peakHeap)
}

// Measurements surround the bubble. They are reports, never pass/fail inputs.
func nineRun(t *testing.T, scenario func(*testing.T)) {
	start := time.Now()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	defer func() {
		runtime.ReadMemStats(&after)
		var usage syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			t.Logf("process peak RSS unavailable: %v", err)
		}
		// Darwin reports bytes, Linux reports KiB. This is process-wide, so
		// run each measured repetition in its own test-binary invocation.
		rss := usage.Maxrss
		if runtime.GOOS == "linux" {
			rss *= 1024
		}
		t.Logf("real_elapsed=%s heap_end_bytes=%d allocated_bytes=%d process_peak_rss_bytes=%d", time.Since(start), after.HeapAlloc, after.TotalAlloc-before.TotalAlloc, rss)
	}()
	synctest.Test(t, scenario)
}

func TestCustodyNineDays(t *testing.T) {
	nineRun(t, func(t *testing.T) {
		f := newNineFleet(t)
		f.continuity = true
		defer f.stop()
		defer f.summary()
		for minute := 1; minute <= 9*24*60; minute++ {
			f.minute()
			f.inspect(false, f.start)
			// Daily renewal has the design's full fourteen-day lifetime. Thus a
			// fresh list would NOT expire within nine days without renewal; the
			// prompt's contrary premise is recorded in the report, not simulated
			// by shortening the lifetime. Acceptance/publication freshness above
			// ensures this run really exercises daily re-issue.
			if minute%(24*60) == 0 {
				f.issue(false)
				synctest.Wait()
			}
			// Eight releases at day 1..8 + 6h. Keeping rollouts away from the
			// rotations of days three and six gives their global preference
			// deadlines an unchanged fleet. Each ends ten minutes after its last
			// replacement, when its list is narrowed: a rotation needs a list of
			// one image.
			day, within := minute/(24*60), minute%(24*60)
			if day >= 1 && day <= 8 && within >= 6*60 && within <= 6*60+40 && (within-6*60)%10 == 0 {
				step := (within - 6*60) / 10
				if step == 0 {
					f.issue(true)
				}
				if step < 4 {
					f.replace([]int{step * 3, step*3 + 1, step*3 + 2})
				} else {
					f.finish()
				}
			}
		}
		if f.releases != 8 || len(f.added) != 9 || len(f.digests) != 1 {
			t.Fatalf("releases=%d images=%d listed=%d, want 8, 9 and 1", f.releases, len(f.added), len(f.digests))
		}
		if err := nineCheckCreations(f.epochs, f.start, time.Now()); err != nil {
			t.Error(err)
		}
		// Day seven ends sealing, not custody: the old epoch must still be in
		// every keyring and in open_only, all the way through the last release.
		for _, e := range f.epochs {
			if time.Now().Unix() < e.record.SealNotAfter {
				continue
			}
			for _, n := range f.live {
				if !slices.ContainsFunc(n.doc.OpenOnly, func(x struct {
					ID string `json:"epoch_id"`
				}) bool {
					return x.ID == e.id
				}) {
					t.Errorf("%s lacks old epoch %s in open_only", n.node.name, e.id)
				}
			}
		}
	})
}

func TestCustodyReleaseThatIsTooFast(t *testing.T) {
	nineRun(t, func(t *testing.T) {
		f := newNineFleet(t)
		defer f.stop()
		defer f.summary()
		for i := 0; i < 60; i++ {
			f.minute()
			f.inspect(false, f.start)
		}
		old := slices.Clone(f.epochs)
		f.issue(true)
		// A real fresh request/answer, addressed to a boot which will die.
		// The positive control imports the same bytes at the same virtual time:
		// neither the request, token nor list is expired.
		recipient := f.startNode(0)
		synctest.Wait()
		request, requestID, err := recipient.node.mgr.handoff.BuildRequest(recipient.node.mgr.getPeerToken())
		if err != nil {
			t.Fatal(err)
		}
		response, _, err := f.live[0].node.mgr.handoff.Answer(context.Background(), request, f.live[0].node.mgr.getPeerToken())
		if err != nil {
			t.Fatal(err)
		}
		name := prefixResponses + requestID.String() + "/" + f.live[0].node.mgr.identity.BootID().String() + ".json"
		if _, err := f.drop.Create(context.Background(), name, response); err != nil {
			t.Fatal(err)
		}
		if result, err := recipient.node.mgr.handoff.Accept(context.Background(), response); err != nil || len(result.NewEpochs) == 0 {
			t.Fatalf("fresh response positive control: %v, new=%d", err, len(result.NewEpochs))
		}
		if obj, ok := f.drop.get(name); !ok || len(obj.data) == 0 {
			t.Fatal("no residual ciphertext before fleet stop")
		}
		recipient.node.stop()
		recipient.stopped = true
		f.replace([]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
		// The release ends at once, and narrows the list: without that the new
		// fleet would make no epoch at all, however long it waited.
		f.finish()
		coldBase := time.Now()
		// Old request/response ciphertext remains in the same drop. New boots
		// have different identity and hand-off keys and cannot recover it.
		for _, n := range f.live {
			if _, err := n.node.mgr.handoff.Accept(context.Background(), response); custody.RefusalReason(err) != custody.ReasonNotOurs {
				t.Fatalf("fresh boot accepted dead boot's valid ciphertext or refused for wrong reason: %v", err)
			}
			if len(n.node.mgr.Keyring().Records()) != 0 {
				t.Fatal("new boot inherited an old epoch")
			}
		}
		for i := 1; i <= 60; i++ {
			f.minute()
			views := f.inspect(true, coldBase)
			for _, v := range views {
				for _, e := range old {
					if v.held[e.id] {
						t.Fatalf("lost epoch %s recovered without a surviving holder", e.id)
					}
				}
				if time.Since(coldBase) < coldStartWait && len(v.held) != 0 {
					t.Fatal("new fleet made an epoch before five-minute cold wait")
				}
				if i >= 7 && len(v.held) == 0 {
					t.Fatal("new fleet did not start cold within five minutes plus two-minute spread")
				}
			}
		}
		if made := len(f.epochs) - len(old); made < 1 || made > 2 {
			t.Fatalf("new cold-start epochs=%d, want 1..2", made)
		}
		for _, e := range f.epochs[len(old):] {
			if e.at.Before(coldBase.Add(coldStartWait)) {
				t.Fatal("creation log precedes cold-start deadline")
			}
		}
	})
}

func TestCustodyOneRegionAtATime(t *testing.T) {
	nineRun(t, func(t *testing.T) {
		f := newNineFleet(t)
		defer f.stop()
		defer f.summary()
		for i := 0; i < 60; i++ {
			f.minute()
			f.inspect(false, f.start)
		}
		before := len(f.epochs)
		f.issue(true)
		for zone := 0; zone < 3; zone++ {
			f.replace([]int{zone, zone + 3, zone + 6, zone + 9})
			for i := 0; i < 10; i++ {
				f.minute()
				f.inspect(false, f.start)
			}
			for _, n := range f.live {
				if n.started.After(f.start) && (!n.joined || !n.published) {
					t.Fatalf("zone rollout did not import and publish on %s", n.node.name)
				}
			}
		}
		// With the list narrowed every instance may make an epoch again. That
		// none does in the hour after is the hand-off's doing, not the list's.
		f.finish()
		for i := 0; i < 60; i++ {
			f.minute()
			f.inspect(false, f.start)
		}
		if len(f.epochs) != before {
			t.Fatal("region rollout made a new epoch instead of preserving the old one")
		}
	})
}

func nineCheckAge(name string, age time.Duration) error {
	if age > cleanupMaxAge+2*sweepInterval {
		return fmt.Errorf("cleanup retained %s for %s; bound %s", name, age, cleanupMaxAge+2*sweepInterval)
	}
	return nil
}

// Damage one observation at a time, keeping all unrelated observations healthy.
// These are sensitivity checks of the actual assertion functions above, not a
// second model of the manager. The last two cases also exercise actual faults
// in the mint stand-in and real orphan cleanup in the shared drop.
func TestCustodyNineDaysSensitivity(t *testing.T) {
	nineRun(t, func(t *testing.T) {
		f := newNineFleet(t)
		defer f.stop()
		for i := 0; i < 60; i++ {
			f.minute()
			f.inspect(false, f.start)
		}
		v := f.inspect(false, f.start)[0]
		now := time.Now()
		var newest *nineEpoch
		for _, e := range f.epochs {
			if newest == nil || e.record.CreatedAt > newest.record.CreatedAt || e.record.CreatedAt == newest.record.CreatedAt && e.id < newest.id {
				newest = e
			}
		}
		wantFailure := func(t *testing.T, err error, text string) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), text) {
				t.Fatalf("want %q failure, got %v", text, err)
			}
			t.Logf("detected: %v", err)
		}
		check := func(name string, fn func(*testing.T)) {
			t.Logf("sensitivity=%s", name)
			fn(t)
			t.Logf("sensitivity=%s PASS", name)
		}
		check("MissingPublication", func(t *testing.T) {
			broken := v
			broken.published = false
			wantFailure(t, nineCheckView(broken, f.epochs, now, f.start, true), "publication:")
		})
		check("SealingGap", func(t *testing.T) {
			broken := v
			broken.sealable = false
			wantFailure(t, nineCheckView(broken, f.epochs, now, f.start, true), "sealing gap:")
		})
		check("MissingEpoch", func(t *testing.T) {
			broken := v
			broken.held = map[string]bool{}
			wantFailure(t, nineCheckView(broken, f.epochs, now, f.start, true), "possession:")
		})
		check("LostEpoch", func(t *testing.T) {
			wantFailure(t, nineCheckSurvival(f.epochs, map[string]int{}, now), "epoch lost:")
		})
		check("WrongPreference", func(t *testing.T) {
			broken := v
			broken.preferred = ""
			wantFailure(t, nineCheckPreference(broken, newest, now), "preference:")
		})
		check("LoopBudgets", func(t *testing.T) {
			for name, bound := range soakPassBounds() {
				if err := nineLimit(name, bound, bound); err != nil {
					t.Fatal(err)
				}
				wantFailure(t, nineLimit(name, bound+1, bound), name)
			}
		})
		check("StoreBudgets", func(t *testing.T) {
			for name, bound := range nineStoreBounds() {
				if err := nineLimit(name, bound, bound); err != nil {
					t.Fatal(err)
				}
				wantFailure(t, nineLimit(name, bound+1, bound), name)
			}
		})
		check("GrowingDrop", func(t *testing.T) {
			wantFailure(t, nineLimit("drop objects", nineObjectBound+1, nineObjectBound), "drop objects")
			wantFailure(t, nineCheckAge("orphan", cleanupMaxAge+3*sweepInterval), "cleanup retained")
		})
		check("DailyListFreshness", func(t *testing.T) {
			issued := f.issued.Unix()
			expires := issued + int64(14*nineDay/time.Second)
			wantFailure(t, nineCheckList(issued-1, expires-1, issued, true, f.issued, now), "daily re-issue")
			wantFailure(t, nineCheckList(issued, expires, issued-1, true, f.issued, now), "document has stale")
			wantFailure(t, nineCheckList(issued, issued+1, issued, true, f.issued, now), "fourteen days")
		})
		check("OneEpochOffered", func(t *testing.T) {
			rotation := *newest
			rotation.at = now.Add(-soakPreferenceGrace)
			rotation.rotationRequest = rotation.at.Add(-ownRequestWatchDuration)
			broken := v
			broken.age, broken.offered = nineSealGrace, 2
			if err := nineCheckOverlap(broken, []*nineEpoch{newest, &rotation}, now); err != nil {
				t.Fatal(err)
			}
			broken.offered = 1
			wantFailure(t, nineCheckOverlap(broken, []*nineEpoch{newest, &rotation}, now), "overlap:")
		})
		check("CreationOccasions", func(t *testing.T) {
			cold := *f.epochs[0]
			// The epoch that is made in time after another one.
			next := func(before nineEpoch) nineEpoch {
				made := before
				made.rotationRequest = before.at.Add(3 * nineDay)
				made.at = made.rotationRequest.Add(ownRequestWatchDuration)
				made.record.CreatedAt = made.at.Unix()
				made.record.SealNotAfter = made.at.Add(7 * nineDay).Unix()
				return made
			}
			rotation := next(cold)
			second := next(rotation)
			// The first end is before the second rotation is due, the other after.
			end, later := rotation.at.Add(nineDay), second.at.Add(nineDay)
			for _, good := range []error{
				nineCheckCreations([]*nineEpoch{&cold}, f.start, cold.at.Add(nineDay)),
				nineCheckCreations([]*nineEpoch{&cold, &rotation}, f.start, end),
				nineCheckCreations([]*nineEpoch{&cold, &cold, &rotation, &rotation, &second, &second}, f.start, later),
			} {
				if good != nil {
					t.Fatal(good)
				}
			}
			wantFailure(t, nineCheckCreations(nil, f.start, end), "cold=0")
			wantFailure(t, nineCheckCreations([]*nineEpoch{&cold}, f.start, end), "rotation=0")
			wantFailure(t, nineCheckCreations([]*nineEpoch{&cold, &cold, &cold, &rotation}, f.start, end), "cold=3")
			wantFailure(t, nineCheckCreations([]*nineEpoch{&cold, &rotation, &rotation, &rotation}, f.start, end), "rotation=3")
			early := cold
			early.at = f.start.Add(coldStartWait - time.Second)
			wantFailure(t, nineCheckCreations([]*nineEpoch{&early, &rotation}, f.start, end), "before cold-start")
			// The second rotation is held to the same as the first.
			wantFailure(t, nineCheckCreations([]*nineEpoch{&cold, &rotation}, f.start, later), "rotation=0")
			wantFailure(t, nineCheckCreations([]*nineEpoch{&cold, &rotation, &second, &second, &second}, f.start, later), "rotation=3")
			wantFailure(t, nineCheckCreations([]*nineEpoch{&cold, &second}, f.start, later), "unexpected creation")
			for _, c := range []struct {
				before []*nineEpoch
				right  nineEpoch
			}{{[]*nineEpoch{&cold}, rotation}, {[]*nineEpoch{&cold, &rotation}, second}} {
				fails := func(at time.Time, text string) {
					t.Helper()
					wrong := c.right
					wrong.at = at
					wantFailure(t, nineCheckCreations(append(slices.Clone(c.before), &wrong), f.start, later), text)
				}
				fails(c.right.at.Add(-2*nineDay), "rotation request/watch")
				fails(c.right.rotationRequest, "rotation request/watch")
				fails(c.right.rotationRequest.Add(rotationMaxDelay+ownRequestWatchDuration+loopWaitFloor+time.Nanosecond), "unexpected creation")
				fails(c.right.at.Add(time.Hour), "unexpected creation")
			}
		})
		check("MintFailure", func(t *testing.T) {
			f.launcher.mu.Lock()
			f.launcher.failDocMint = true
			f.launcher.mu.Unlock()
			f.issue(true)
			f.replace([]int{0, 1, 2})
			for i := 0; i < 3; i++ {
				f.minute()
			}
			n := f.live[0]
			broken := nineView{name: n.node.name, age: time.Since(n.started), held: map[string]bool{}}
			for _, r := range n.node.mgr.Keyring().Records() {
				broken.held[r.EpochID.String()] = true
			}
			_, broken.published = n.node.mgr.SealingKey()
			if len(broken.held) == 0 {
				t.Fatal("mint fault did not isolate publication: replacement also lacks the epoch")
			}
			wantFailure(t, nineCheckView(broken, f.epochs, time.Now(), f.start, true), "publication:")
			f.launcher.mu.Lock()
			f.launcher.failDocMint = false
			f.launcher.mu.Unlock()
		})
		check("ExpiredList", func(t *testing.T) {
			// Offer an honestly signed fourteen-day list at its expiry boundary.
			// Backdating test data does not advance or offset the fleet's clock.
			pair := f.lists.buildPair(time.Now().Add(-14*nineDay).Unix(), f.digests...)
			state, err := custody.NewListState(f.digests[0], f.lists, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			_, err = state.Offer(context.Background(), pair.Document, pair.Bundle)
			if custody.RefusalReason(err) != custody.ReasonListExpired {
				t.Fatalf("expired list offer: %v", err)
			}
			t.Logf("detected: %v (full fourteen-day lifetime)", err)
		})
		check("OrphanCleanup", func(t *testing.T) {
			name := prefixResponses + "orphan/retired-boot.json"
			f.drop.plant(name, []byte("orphan"), time.Now(), 0)
			for i := 0; i < 62; i++ {
				f.minute()
			}
			if _, exists := f.drop.get(name); exists {
				t.Fatal("real age sweep left the orphan past its bound")
			}
			t.Log("real age sweep removed a response with no live requester")
		})
	})
}

func nineCheckList(issued, expires, documentIssued int64, published bool, latest, now time.Time) error {
	if expires-issued != int64(14*nineDay/time.Second) {
		return fmt.Errorf("list lifetime is not fourteen days")
	}
	if now.Sub(latest) > listFetchInterval && issued != latest.Unix() {
		return fmt.Errorf("did not accept daily re-issue")
	}
	// A document can lag list acceptance by the five-minute mint budget.
	if published && now.Sub(latest) > listFetchInterval+docChangeMinInterval+docCheckInterval && documentIssued != latest.Unix() {
		return fmt.Errorf("document has stale custody list")
	}
	return nil
}

// One cold start, and from then on a rotation whenever the newest epoch comes to
// the rotation margin, until end. An epoch that is made at any other time fails,
// and so does a rotation that is missing.
func nineCheckCreations(epochs []*nineEpoch, start, end time.Time) error {
	var made, rest []*nineEpoch
	for _, e := range epochs {
		if e.at.Sub(start) > coldStartWait+nineJoinGrace {
			rest = append(rest, e)
			continue
		}
		if e.at.Before(start.Add(coldStartWait)) {
			return fmt.Errorf("epoch made before cold-start wait")
		}
		made = append(made, e)
	}
	if cold := len(made); cold < 1 || cold > 2 {
		return fmt.Errorf("creation occasions: cold=%d, want one or at most two with honest storage", cold)
	}
	for {
		var newest int64
		for _, e := range made {
			newest = max(newest, e.record.SealNotAfter)
		}
		due := time.Unix(newest, 0).Add(-rotationMargin)
		last := due.Add(rotationMaxDelay + ownRequestWatchDuration + loopWaitFloor)
		rotation := 0
		for _, e := range rest {
			if e.at.After(last) {
				break
			}
			rotation++
			if e.rotationRequest.Before(due) || e.rotationRequest.After(due.Add(rotationMaxDelay+loopWaitFloor)) || e.at.Sub(e.rotationRequest) < ownRequestWatchDuration {
				return fmt.Errorf("rotation request/watch missing or short: request=%s creation=%s due=%s", e.rotationRequest.Sub(start), e.at.Sub(start), due.Sub(start))
			}
		}
		if rotation == 0 && len(rest) > 0 {
			return fmt.Errorf("unexpected creation at %s: rotation due %s, allow 10m delay + 2m watch + 10ms loop floor", rest[0].at.Sub(start), due.Sub(start))
		}
		if rotation == 0 && !end.After(last) {
			return nil
		}
		if rotation < 1 || rotation > 2 {
			return fmt.Errorf("creation occasions: rotation=%d at %s, want one or at most two with honest storage", rotation, due.Sub(start))
		}
		made, rest = append(made, rest[:rotation]...), rest[rotation:]
	}
}
