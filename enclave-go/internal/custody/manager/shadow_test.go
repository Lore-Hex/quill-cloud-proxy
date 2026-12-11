package manager

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// The tests of shadow fact reporting (shadow.go). They run in a synctest
// bubble, whose clock starts at 2000-01-01T00:00:00Z, an hour mark, and moves
// only when every goroutine of the bubble waits.

// shadowWrite is one create the reporting bucket was asked for.
type shadowWrite struct {
	name     string
	data     []byte
	at       time.Time
	deadline time.Time
}

// shadowBucket is a reporting bucket for tests. A name it already holds is
// refused with ErrExists, as ifGenerationMatch=0 refuses it; answer, when
// set, decides every other write.
type shadowBucket struct {
	mu     sync.Mutex
	writes []shadowWrite
	held   map[string]bool
	answer func(ctx context.Context, name string) error
	// prepare, when set, answers Prepare; prepares counts its calls.
	prepare  func(ctx context.Context) error
	prepares int
}

func newShadowBucket() *shadowBucket { return &shadowBucket{held: map[string]bool{}} }

func (b *shadowBucket) Prepare(ctx context.Context) error {
	b.mu.Lock()
	b.prepares++
	prepare := b.prepare
	b.mu.Unlock()
	if prepare != nil {
		return prepare(ctx)
	}
	return nil
}

func (b *shadowBucket) Create(ctx context.Context, name string, data []byte) (int64, error) {
	deadline, _ := ctx.Deadline()
	b.mu.Lock()
	b.writes = append(b.writes, shadowWrite{name: name, data: bytes.Clone(data), at: time.Now(), deadline: deadline})
	taken, answer := b.held[name], b.answer
	b.mu.Unlock()
	if taken {
		return 0, ErrExists
	}
	if answer != nil {
		if err := answer(ctx, name); err != nil {
			return 0, err
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held[name] = true
	return int64(len(b.writes)), nil
}

func (b *shadowBucket) all() []shadowWrite {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]shadowWrite(nil), b.writes...)
}

// shadowNode starts a manager in the bubble and waits for its startup.
func shadowNode(t *testing.T, beforeRun func(*Manager)) *testNode {
	t.Helper()
	launcher, lists := newTestLauncher(), newTestListPublisher()
	digest := testDigest("shadow-facts")
	lists.publish(digest)
	n := startNode(t, context.Background(), newMemStore(), launcher, lists, "shadow-facts", digest, "us-central1-a", beforeRun)
	synctest.Wait()
	return n
}

// hourName is a periodic snapshot's name.
func hourName(boot custody.BootID, minute int64) string {
	return "trustedrouter-custody/v1/shadow/" + boot.String() + "/hour/" + strconv.FormatInt(minute, 10) + ".json"
}

// verifyWrite reads a written snapshot as the collector does.
func verifyWrite(t *testing.T, w shadowWrite) custody.ShadowSnapshot {
	t.Helper()
	snapshot, err := custody.VerifyShadowSnapshot(w.data)
	if err != nil {
		t.Fatalf("%s: %v", w.name, err)
	}
	if err := custody.CheckShadowSnapshotName(w.name, snapshot); err != nil {
		t.Fatalf("%s: %v", w.name, err)
	}
	return snapshot
}

// The identity is made once for the process: every start attempt that is
// retried, and every refresh of the peer token, mints for the same binding.
func TestShadowIdentityIsPinnedAcrossRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		bindings := map[[32]byte]int{}
		n := shadowNode(t, func(m *Manager) {
			mint := m.opts.Mint
			var failures atomic.Int32
			m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
				if audience == custody.AudiencePeer {
					mu.Lock()
					bindings[binding]++
					mu.Unlock()
					if failures.Add(1) <= 3 {
						return nil, errors.New("mint failed")
					}
				}
				return mint(ctx, audience, binding)
			}
		})
		defer n.stop()
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if n.mgr.Keyring() == nil {
			t.Fatal("custody did not start")
		}
		time.Sleep(31 * time.Minute)
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if len(bindings) != 1 || bindings[n.mgr.identity.Binding()] < 5 {
			t.Fatalf("peer mints for %d bindings: %v", len(bindings), bindings)
		}
		if n.mgr.bootIdentity.Load() != n.mgr.identity {
			t.Fatal("the running identity is not the pinned one")
		}
	})
}

// PinIdentity fixes the identity before Run; Run uses it. A failed draw of
// randomness pins nothing, and the next try does.
func TestShadowPinIdentity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var pinned custody.BootID
		n := shadowNode(t, func(m *Manager) {
			rand := m.opts.Rand
			m.opts.Rand = &startErrorReader{Reader: rand}
			if _, ok := m.PinIdentity(); ok {
				t.Error("an identity was pinned without randomness")
			}
			boot, ok := m.PinIdentity()
			again, okAgain := m.PinIdentity()
			if !ok || !okAgain || again != boot {
				t.Errorf("pinned %s then %s", boot, again)
			}
			pinned = boot
		})
		defer n.stop()
		if n.mgr.Keyring() == nil || n.mgr.identity.BootID() != pinned {
			t.Fatalf("Run uses %s, pinned %s", n.mgr.identity.BootID(), pinned)
		}
	})
}

// countingReader counts reads of the manager's randomness.
type countingReader struct {
	io.Reader
	reads atomic.Int32
}

func (r *countingReader) Read(p []byte) (int, error) {
	r.reads.Add(1)
	return r.Reader.Read(p)
}

// PinnedBootID reads the identity PinIdentity pinned and draws nothing: it is
// false before PinIdentity, after a PinIdentity whose draw failed, and after a
// start attempt has made the identity in its place; after PinIdentity it is
// the boot id Run uses.
func TestShadowPinnedBootID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var counter *countingReader
		n := shadowNode(t, func(m *Manager) {
			counter = &countingReader{Reader: &startErrorReader{Reader: m.opts.Rand}}
			m.opts.Rand = counter
			if _, ok := m.PinnedBootID(); ok || counter.reads.Load() != 0 {
				t.Errorf("before PinIdentity: pinned %v, %d reads", ok, counter.reads.Load())
			}
			if _, ok := m.PinIdentity(); ok {
				t.Error("an identity was pinned without randomness")
			}
			reads := counter.reads.Load()
			if _, ok := m.PinnedBootID(); ok || counter.reads.Load() != reads {
				t.Errorf("after a failed PinIdentity: pinned %v, %d reads", ok, counter.reads.Load()-reads)
			}
		})
		defer n.stop()
		if n.mgr.Keyring() == nil || n.mgr.bootIdentity.Load() == nil {
			t.Fatal("Run made no identity")
		}
		reads := counter.reads.Load()
		if _, ok := n.mgr.PinnedBootID(); ok || counter.reads.Load() != reads {
			t.Fatalf("after Run made the identity: pinned %v, %d reads", ok, counter.reads.Load()-reads)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		var pinned custody.BootID
		var counter *countingReader
		n := shadowNode(t, func(m *Manager) {
			counter = &countingReader{Reader: m.opts.Rand}
			m.opts.Rand = counter
			boot, ok := m.PinIdentity()
			if !ok {
				t.Error("PinIdentity failed")
			}
			pinned = boot
		})
		defer n.stop()
		reads := counter.reads.Load()
		for range 3 {
			if boot, ok := n.mgr.PinnedBootID(); !ok || boot != pinned || boot != n.mgr.identity.BootID() {
				t.Fatalf("PinnedBootID %s, %v; pinned %s; Run uses %s", boot, ok, pinned, n.mgr.identity.BootID())
			}
		}
		if counter.reads.Load() != reads {
			t.Fatalf("PinnedBootID drew %d times", counter.reads.Load()-reads)
		}
	})
}

// A snapshot is signed with the pinned identity and the last verified card.
// A refresh of the peer token keeps the previous card in use until the new
// one is verified; an expired card signs nothing.
func TestShadowSnapshotSignsWithThePinnedCard(t *testing.T) {
	if _, _, err := (&Manager{}).ShadowSnapshot(0, 0); !errors.Is(err, ErrShadowCard) {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		var pinned custody.BootID
		n := shadowNode(t, func(m *Manager) {
			if _, _, err := m.ShadowSnapshot(0, 0); !errors.Is(err, ErrShadowCard) {
				t.Errorf("before startup: %v", err)
			}
			pinned, _ = m.PinIdentity()
		})
		defer n.stop()
		minute := time.Now().Unix() / 60
		name, data, err := n.mgr.ShadowSnapshot(minute, 0x02000fff)
		if err != nil {
			t.Fatal(err)
		}
		snapshot := verifyWrite(t, shadowWrite{name: name, data: data})
		if snapshot.Card.BootID != pinned || snapshot.Binding != n.mgr.identity.Binding() ||
			!bytes.Equal(snapshot.Card.Token, n.mgr.getPeerToken()) || snapshot.SampleMinute != minute || snapshot.Facts != 0x02000fff {
			t.Fatalf("snapshot %+v", snapshot)
		}
		original := n.mgr.card.Load()
		n.mgr.setPeerToken([]byte("refreshed.token.text"))
		if _, data, err := n.mgr.ShadowSnapshot(minute, 0); err != nil || !bytes.Contains(data, original.token) {
			t.Fatalf("during a refresh: %v", err)
		}
		expired := *original
		expired.evidence.ExpiresAt = time.Now()
		n.mgr.card.Store(&expired)
		if _, _, err := n.mgr.ShadowSnapshot(minute, 0); !errors.Is(err, ErrShadowCard) {
			t.Fatalf("an expired card: %v", err)
		}
		n.mgr.card.Store(original)
		if _, _, err := n.mgr.ShadowSnapshot(minute, 1<<26); err == nil {
			t.Fatal("facts with a reserved bit were signed")
		}
		time.Sleep(31 * time.Minute)
		synctest.Wait()
		renewed := n.mgr.card.Load()
		if renewed == nil || bytes.Equal(renewed.token, original.token) {
			t.Fatal("the renewed token is not the card")
		}
		// An open snapshot has a name only on an hour mark: off one, only
		// the closed snapshot can be signed.
		if _, _, err := n.mgr.ShadowSnapshot(time.Now().Unix()/60, 0); err == nil {
			t.Fatal("an open snapshot off the hour was named")
		}
		_, data, err = n.mgr.ShadowSnapshot(time.Now().Unix()/60, 1<<25)
		if err != nil {
			t.Fatal(err)
		}
		after, err := custody.VerifyShadowSnapshot(data)
		if err != nil || after.Card.BootID != pinned || after.Binding != snapshot.Binding || !bytes.Equal(after.Card.Token, renewed.token) {
			t.Fatalf("a refresh changed the card's identity: %v", err)
		}
	})
}

// publisher runs PublishHourly in the bubble until stop is called.
func publisher(n *testNode, facts func() uint32, bucket *shadowBucket) (*ShadowReports, func()) {
	reports := n.mgr.ReportShadowFacts(facts, bucket)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		reports.PublishHourly(ctx)
	}()
	return reports, func() {
		cancel()
		<-done
	}
}

// One write at each UTC hour mark, at the mark's first second, under that
// mark's name and with the facts loaded there: none at startup, none when the
// facts change, each bounded by its own deadline.
func TestShadowReportsOnEachHourMark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := shadowNode(t, nil)
		defer n.stop()
		boot := n.mgr.identity.BootID()
		var facts atomic.Uint32
		facts.Store(0x00000001)
		bucket := newShadowBucket()
		_, stop := publisher(n, facts.Load, bucket)
		time.Sleep(30 * time.Minute)
		facts.Store(0x00001001)
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		stop()
		writes := bucket.all()
		if len(writes) != 3 {
			t.Fatalf("%d writes in three and a half hours", len(writes))
		}
		first := (time.Date(2000, 1, 1, 1, 0, 0, 0, time.UTC).Unix()) / 60
		for i, w := range writes {
			mark := first + int64(i)*60
			if w.name != hourName(boot, mark) || !w.at.Equal(time.Unix(mark*60, 0)) || !w.deadline.Equal(w.at.Add(15*time.Second)) {
				t.Fatalf("write %d: %s at %s, deadline %s", i, w.name, w.at.UTC(), w.deadline.UTC())
			}
			snapshot := verifyWrite(t, w)
			if snapshot.SampleMinute != mark || snapshot.Facts != 0x00001001 {
				t.Fatalf("write %d: minute %d facts %08x", i, snapshot.SampleMinute, snapshot.Facts)
			}
		}
	})
}

// A tick whose clock readings straddle a minute, and a tick that runs late,
// are skipped, and nothing is written for their marks later; the next mark is
// written as usual.
func TestShadowReportsSkipWhatIsNotTheMark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var late atomic.Bool
		n := shadowNode(t, func(m *Manager) {
			m.testLoopWait = func(name string, delay time.Duration) {
				if name == "shadow_reports" && late.CompareAndSwap(true, false) {
					// The goroutine is held past the mark, as a busy machine
					// may hold it: the timer has fired, the tick runs late.
					time.Sleep(delay + 2*time.Minute)
				}
			}
		})
		defer n.stop()
		boot := n.mgr.identity.BootID()
		first := (time.Date(2000, 1, 1, 1, 0, 0, 0, time.UTC).Unix()) / 60
		var loads atomic.Int32
		facts := func() uint32 {
			if loads.Add(1) == 2 {
				// The second mark: the load takes more than a minute.
				time.Sleep(61 * time.Second)
			}
			return 0x00000003
		}
		bucket := newShadowBucket()
		_, stop := publisher(n, facts, bucket)
		// 01:00 is written; 02:00 straddles a minute.
		time.Sleep(2*time.Hour + 30*time.Minute)
		synctest.Wait()
		// 03:00 runs late.
		late.Store(true)
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		stop()
		var names []string
		for _, w := range bucket.all() {
			verifyWrite(t, w)
			names = append(names, w.name)
		}
		// 01:00 and 03:00 are written; 02:00 straddled a minute, and 04:00 ran
		// late: the wait that the late flag holds is the one begun after the
		// 03:00 tick.
		want := []string{hourName(boot, first), hourName(boot, first+2*60)}
		if len(names) != len(want) || names[0] != want[0] || names[1] != want[1] {
			t.Fatalf("written %v, want %v", names, want)
		}
		skipped := n.logs.countPrefix("custody.shadow_report kind=hour outcome=skipped")
		if skipped != 2 {
			t.Fatalf("%d skipped ticks logged", skipped)
		}
	})
}

// A write that fails, a name already taken and an answer that never comes
// are each tried once: never again, never under the same name, and the next
// mark is written under its own.
func TestShadowReportsNeverRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := shadowNode(t, nil)
		defer n.stop()
		boot := n.mgr.identity.BootID()
		first := (time.Date(2000, 1, 1, 1, 0, 0, 0, time.UTC).Unix()) / 60
		bucket := newShadowBucket()
		bucket.held[hourName(boot, first+60)] = true // 02:00 is taken
		bucket.answer = func(ctx context.Context, name string) error {
			switch name {
			case hourName(boot, first): // 01:00 fails
				return errors.New("unavailable")
			case hourName(boot, first+120): // 03:00 never answers
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}
		_, stop := publisher(n, func() uint32 { return 0 }, bucket)
		time.Sleep(4*time.Hour + 30*time.Minute)
		synctest.Wait()
		stop()
		writes := bucket.all()
		if len(writes) != 4 {
			t.Fatalf("%d writes for four marks", len(writes))
		}
		for i, w := range writes {
			if w.name != hourName(boot, first+int64(i)*60) {
				t.Fatalf("write %d: %s", i, w.name)
			}
		}
		// The write that never answered ended at its deadline.
		if !writes[2].deadline.Equal(writes[2].at.Add(15 * time.Second)) {
			t.Fatalf("deadline %s for a write at %s", writes[2].deadline, writes[2].at)
		}
		for outcome, count := range map[string]int{"written": 1, "failed": 2, "conflict": 1} {
			if got := n.logs.countPrefix("custody.shadow_report kind=hour outcome=" + outcome); got != count {
				t.Fatalf("%s logged %d times, want %d", outcome, got, count)
			}
		}
	})
}

// Without a card there is nothing to sign: the tick writes nothing.
func TestShadowReportsWithoutACard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		launcher, lists := newTestLauncher(), newTestListPublisher()
		launcher.mintGate = make(chan struct{}) // custody never starts
		digest := testDigest("shadow-no-card")
		lists.publish(digest)
		n := startNode(t, context.Background(), newMemStore(), launcher, lists, "shadow-no-card", digest, "us-central1-a", nil)
		defer n.stop()
		bucket := newShadowBucket()
		_, stop := publisher(n, func() uint32 { return 0 }, bucket)
		time.Sleep(90 * time.Minute)
		synctest.Wait()
		stop()
		if len(bucket.all()) != 0 || n.logs.countPrefix("custody.shadow_report kind=hour outcome=no_card") != 1 {
			t.Fatalf("writes %d, logs %v", len(bucket.all()), n.logs.snapshot())
		}
	})
}

// closingFacts are facts whose closed bit is set by setClosed, recording the
// order of the steps of a closure.
type closingFacts struct {
	mu     sync.Mutex
	word   uint32
	events []string
}

func (f *closingFacts) event(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, name)
}

func (f *closingFacts) load() uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "load")
	return f.word
}

func (f *closingFacts) setClosed() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "closed")
	f.word |= 1 << 25
}

// The closure: stop joins first, then closed is set, then the closed sample
// is taken at the actual minute, between hour marks, and written once under
// the boot's closed name. A boot that starts and closes between two marks
// writes only that.
func TestShadowReportsCloseBetweenMarks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(5 * time.Minute) // the boot starts at 00:05
		n := shadowNode(t, nil)
		defer n.stop()
		boot := n.mgr.identity.BootID()
		facts := &closingFacts{word: 0x0100f00f}
		bucket := newShadowBucket()
		reports, stopHourly := publisher(n, facts.load, bucket)
		time.Sleep(35 * time.Minute) // the orderly exit begins at 00:40
		synctest.Wait()
		closedAt := time.Now()
		ctx, cancel := context.WithDeadline(context.Background(), closedAt.Add(100*time.Second))
		defer cancel()
		var joinDeadline time.Time
		written := reports.Close(ctx, func(ctx context.Context) bool {
			joinDeadline, _ = ctx.Deadline()
			facts.event("stop")
			return true
		}, facts.setClosed)
		stopHourly()
		if !written {
			t.Fatal("the closed snapshot was not written")
		}
		if !joinDeadline.Equal(closedAt.Add(100*time.Second - 15*time.Second)) {
			t.Fatalf("stop had until %s", joinDeadline)
		}
		writes := bucket.all()
		if len(writes) != 1 || writes[0].name != "trustedrouter-custody/v1/shadow/"+boot.String()+"/closed.json" {
			t.Fatalf("writes %v", writes)
		}
		snapshot := verifyWrite(t, writes[0])
		if snapshot.SampleMinute != closedAt.Unix()/60 || snapshot.SampleMinute%60 == 0 || snapshot.Facts != 0x0300f00f {
			t.Fatalf("minute %d, facts %08x", snapshot.SampleMinute, snapshot.Facts)
		}
		if got := facts.events; len(got) != 3 || got[0] != "stop" || got[1] != "closed" || got[2] != "load" {
			t.Fatalf("closure steps %v", got)
		}
	})
}

// Closure on an hour mark has its own name; a periodic tick of a closed boot
// is skipped.
func TestShadowReportsCloseOnAMark(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := shadowNode(t, nil)
		defer n.stop()
		boot := n.mgr.identity.BootID()
		facts := &closingFacts{word: 0x00000001}
		bucket := newShadowBucket()
		reports, stopHourly := publisher(n, facts.load, bucket)
		time.Sleep(time.Hour + 30*time.Second) // 01:00:30, after the 01:00 write
		synctest.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		if !reports.Close(ctx, func(context.Context) bool { return true }, facts.setClosed) {
			t.Fatal("not written")
		}
		time.Sleep(time.Hour) // the 02:00 tick finds the boot closed
		synctest.Wait()
		stopHourly()
		first := (time.Date(2000, 1, 1, 1, 0, 0, 0, time.UTC).Unix()) / 60
		writes := bucket.all()
		if len(writes) != 2 || writes[0].name != hourName(boot, first) ||
			writes[1].name != "trustedrouter-custody/v1/shadow/"+boot.String()+"/closed.json" {
			t.Fatalf("writes %v", writes)
		}
		if closed := verifyWrite(t, writes[1]); closed.SampleMinute != first || closed.Facts != 0x02000001 {
			t.Fatalf("closed %+v", closed)
		}
		if n.logs.countPrefix("custody.shadow_report kind=hour outcome=skipped") != 1 {
			t.Fatalf("logs %v", n.logs.snapshot())
		}
	})
}

// When stop does not join, closed stays at no and nothing is written. A
// closed sample whose first readings straddle a minute is taken again.
func TestShadowReportsCloseOnlyAfterTheJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := shadowNode(t, nil)
		defer n.stop()
		time.Sleep(10*time.Minute + 59*time.Second)
		facts := &closingFacts{word: 0x00000001}
		bucket := newShadowBucket()
		reports := n.mgr.ReportShadowFacts(facts.load, bucket)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		if reports.Close(ctx, func(ctx context.Context) bool { <-ctx.Done(); return false }, facts.setClosed) {
			t.Fatal("written without a join")
		}
		if len(bucket.all()) != 0 || len(facts.events) != 0 || facts.word&(1<<25) != 0 {
			t.Fatalf("writes %d, steps %v", len(bucket.all()), facts.events)
		}
		if n.logs.countPrefix("custody.shadow_report kind=closed outcome=not_joined") != 1 {
			t.Fatalf("logs %v", n.logs.snapshot())
		}
		// The first readings straddle a minute: the load lasts into the next.
		var loads atomic.Int32
		slow := func() uint32 {
			if loads.Add(1) == 1 {
				now := time.Now()
				time.Sleep(now.Truncate(time.Minute).Add(time.Minute).Sub(now))
			}
			return facts.load()
		}
		reports = n.mgr.ReportShadowFacts(slow, bucket)
		if !reports.Close(ctx, func(context.Context) bool { return true }, facts.setClosed) {
			t.Fatal("not written")
		}
		writes := bucket.all()
		if len(writes) != 1 || verifyWrite(t, writes[0]).SampleMinute != time.Now().Unix()/60 || loads.Load() != 2 {
			t.Fatalf("writes %d, loads %d", len(writes), loads.Load())
		}
	})
}

// The closed write's credential is fetched while the batch work joins: Close
// asks the store to prepare the write as it begins, within one write's
// limit, so stop finds the preparation under way; the write follows the
// join, and Close returns only once the preparation has ended.
func TestShadowReportsClosePreparesWhileTheWorkJoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := shadowNode(t, nil)
		defer n.stop()
		time.Sleep(10 * time.Minute)
		facts := &closingFacts{word: 0x00000001}
		bucket := newShadowBucket()
		begun := make(chan struct{})
		var prepareCtx context.Context
		var prepareDeadline time.Time
		var prepareEnded atomic.Bool
		bucket.prepare = func(ctx context.Context) error {
			prepareCtx = ctx
			prepareDeadline, _ = ctx.Deadline()
			close(begun)
			// A fetch still under way when the write is done.
			<-ctx.Done()
			prepareEnded.Store(true)
			return ctx.Err()
		}
		reports := n.mgr.ReportShadowFacts(facts.load, bucket)
		closedAt := time.Now()
		ctx, cancel := context.WithDeadline(context.Background(), closedAt.Add(100*time.Second))
		defer cancel()
		written := reports.Close(ctx, func(ctx context.Context) bool {
			select {
			case <-begun:
			case <-ctx.Done():
				return false
			}
			time.Sleep(10 * time.Second) // the join
			// The fetch goes on for as long as the join takes.
			return prepareCtx.Err() == nil
		}, facts.setClosed)
		if !written {
			t.Fatal("the closed snapshot was not written")
		}
		if !prepareEnded.Load() {
			t.Fatal("Close returned while the preparation was under way")
		}
		if !prepareDeadline.Equal(closedAt.Add(15 * time.Second)) {
			t.Fatalf("the preparation had until %s", prepareDeadline)
		}
		writes := bucket.all()
		if len(writes) != 1 || !writes[0].at.Equal(closedAt.Add(10*time.Second)) || bucket.prepares != 1 {
			t.Fatalf("writes %v, prepares %d", writes, bucket.prepares)
		}
	})
}

// A panic in the preparation of the closed write ends only the preparation,
// with one fixed log line: the batch work joins, closed is set and the
// closed object is written all the same.
func TestShadowReportsClosePreparationPanicIsRecovered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := shadowNode(t, nil)
		defer n.stop()
		time.Sleep(10 * time.Minute)
		facts := &closingFacts{word: 0x00000001}
		bucket := newShadowBucket()
		bucket.prepare = func(context.Context) error { panic("a defect in the preparation") }
		reports := n.mgr.ReportShadowFacts(facts.load, bucket)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		if !reports.Close(ctx, func(context.Context) bool { return true }, facts.setClosed) {
			t.Fatal("the closed snapshot was not written")
		}
		if writes := bucket.all(); len(writes) != 1 || facts.word&(1<<25) == 0 {
			t.Fatalf("writes %v, facts %08x", writes, facts.word)
		}
		if n.logs.countPrefix("custody.shadow_report kind=closed outcome=prepare_panic") != 1 {
			t.Fatalf("logs %v", n.logs.snapshot())
		}
	})
}

// The reporting log lines are fixed text: a kind and an outcome.
func TestShadowReportLogLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := shadowNode(t, nil)
		defer n.stop()
		bucket := newShadowBucket()
		bucket.answer = func(context.Context, string) error { return errors.New("token ya29.secret in an error") }
		_, stop := publisher(n, func() uint32 { return 0 }, bucket)
		time.Sleep(2*time.Hour + 30*time.Minute)
		synctest.Wait()
		stop()
		pattern := regexp.MustCompile(`^custody\.shadow_report kind=(hour|closed) outcome=(written|conflict|failed|skipped|no_card|not_joined)$`)
		found := 0
		for _, line := range n.logs.snapshot() {
			if len(line) > 22 && line[:22] == "custody.shadow_report " {
				found++
				if !pattern.MatchString(line) {
					t.Fatalf("log line %q", line)
				}
			}
		}
		if found != 2 {
			t.Fatalf("%d report lines", found)
		}
	})
}
