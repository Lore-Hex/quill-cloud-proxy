package batch

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// judgeFixture is an instance that judges: a store, its marks, a keyring
// that holds nothing unless a test says so, and the judge.
type judgeFixture struct {
	*marksFixture
	judge *heldJudge
}

func newJudgeFixture(held ...format3.EpochID) *judgeFixture {
	f := &judgeFixture{marksFixture: newMarksFixture(held...)}
	f.judge = newHeldJudge(f.marks, f.keyring, f.clocks.clocks().Running)
	return f
}

const (
	judgeOtherWorker = "batch_worker_ffffffffffffffff"
	judgeThirdWorker = "batch_worker_1111111111111111"
)

func TestTheNumbersOfTheRuleAndOfTheTasks(t *testing.T) {
	// The design's numbers. The other tests are written in terms of these
	// names, so the names are pinned here.
	for name, pair := range map[string][2]any{
		"an epoch is lost when its newest mark is this old": {heldLostAfter, 2 * time.Hour},
		"a judgement is kept":                               {heldJudgementFor, 5 * time.Minute},
		"judgements kept":                                   {heldJudgementsKept, 1024},
		"releases for one marker are tried for":             {heldReleaseFor, 24 * time.Hour},
		"a run of a task begins every":                      {heldSearchEvery, 5 * time.Minute},
		"a run of a task lasts at most":                     {heldSearchFor, 4 * time.Minute},
		"objects a task remembers":                          {heldSearchRemembered, 10000},
		"new judgements in a run of Looking for jobs":       {heldSearchJudgements, 16},
		"tries of a marker write":                           {heldMarkerWrites, 3},
		"a job's retry line is written once in":             {heldRetryLineEvery, time.Hour},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: %v, want %v", name, pair[0], pair[1])
		}
	}
}

func TestJudgementFollowsTheRuleFromTheStoresTimes(t *testing.T) {
	type mark struct {
		worker string
		age    time.Duration
	}
	cases := []struct {
		name  string
		marks []mark
		want  heldVerdict
	}{
		{"no mark at all", nil, heldUnknown},
		{"one mark a minute old", []mark{{judgeOtherWorker, time.Minute}}, heldSomewhere},
		{"one mark just under two hours old", []mark{{judgeOtherWorker, heldLostAfter - time.Second}}, heldSomewhere},
		{"one mark exactly two hours old", []mark{{judgeOtherWorker, heldLostAfter}}, heldLost},
		{"one mark a day old", []mark{{judgeOtherWorker, 24 * time.Hour}}, heldLost},
		{"old marks and one fresh", []mark{{judgeOtherWorker, 40 * time.Hour}, {judgeThirdWorker, 119 * time.Minute}}, heldSomewhere},
		{"only old marks", []mark{{judgeOtherWorker, 3 * time.Hour}, {judgeThirdWorker, 2*time.Hour + time.Second}}, heldLost},
		{"a mark newer than the clock mark", []mark{{judgeOtherWorker, -10 * time.Second}}, heldSomewhere},
		{"this instance's own mark from an earlier life, old", []mark{{marksTestWorker, 5 * time.Hour}}, heldLost},
	}
	for _, tc := range cases {
		f := newJudgeFixture()
		for _, m := range tc.marks {
			f.store.plant(holderMarkName(heldTestEpoch, m.worker), m.age)
		}
		// Another epoch's marks and the clock marks are not this epoch's.
		f.store.plant(holderMarkName(heldOtherEpoch, judgeOtherWorker), time.Second)
		f.store.plant(clockMarkName(judgeOtherWorker), time.Second)
		// The instance's own clocks are far off: they decide nothing.
		f.clocks.advanceCustody(-1000 * time.Hour)
		f.clocks.advanceRunning(77 * time.Hour)

		got, made := f.judge.verdict(context.Background(), heldTestEpoch)
		if got != tc.want || !made {
			t.Errorf("%s: %v (made %v), want %v", tc.name, got, made, tc.want)
		}
		// The judgement began with the instance's own clock mark, and it read
		// the epoch's marks and no others.
		if len(f.store.puts) != 1 || f.store.puts[0] != clockMarkName(marksTestWorker) {
			t.Errorf("%s: writes %v, want the clock mark alone", tc.name, f.store.puts)
		}
		if fmt.Sprint(f.store.lists) != fmt.Sprint([]string{epochMarksPrefix(heldTestEpoch)}) {
			t.Errorf("%s: listings %v", tc.name, f.store.lists)
		}
		if len(f.store.deletes) != 0 || len(f.store.gets) != 0 {
			t.Errorf("%s: a judgement removed or read an object", tc.name)
		}
	}
}

func TestJudgementConcludesNothingWithoutTheStoresAnswers(t *testing.T) {
	lost := errors.New("store: no answer")
	old := func(f *judgeFixture) { f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour) }
	cases := map[string]func(f *judgeFixture){
		"the clock write is refused": func(f *judgeFixture) {
			f.store.beforePut = func(string) error { return lost }
		},
		"the clock write happens and its answer is lost": func(f *judgeFixture) {
			f.store.afterPut = func(string) error { return lost }
		},
		"the listing fails": func(f *judgeFixture) {
			f.store.beforeList = func(context.Context, string) error { return lost }
		},
		"the listing fails on its second page": func(f *judgeFixture) {
			for i := 0; i < heldMarkListPageSize+3; i++ {
				f.store.plant(holderMarkName(heldTestEpoch, fmt.Sprintf("batch_worker_%016x", i)), 9*time.Hour)
			}
			pages := 0
			f.store.beforeList = func(context.Context, string) error {
				pages++
				if pages == 2 {
					return lost
				}
				return nil
			}
		},
		"more marks than a judgement reads": func(f *judgeFixture) {
			for i := 0; i < heldMarkListPages*heldMarkListPageSize+1; i++ {
				f.store.plant(holderMarkName(heldTestEpoch, fmt.Sprintf("batch_worker_%016x", i)), 9*time.Hour)
			}
		},
	}
	for name, arrange := range cases {
		f := newJudgeFixture()
		old(f)
		arrange(f)
		if got, _ := f.judge.verdict(context.Background(), heldTestEpoch); got != heldNothing {
			t.Errorf("%s: %v, want nothing concluded", name, got)
		}
	}
	// The same store without the fault: the epoch is lost. So each case
	// above differs from a loss by its fault alone.
	f := newJudgeFixture()
	old(f)
	if got, _ := f.judge.verdict(context.Background(), heldTestEpoch); got != heldLost {
		t.Fatalf("the control: %v, want lost", got)
	}
	if heldNothing != 0 || heldVerdict(0).String() != "nothing" {
		t.Error("the zero verdict has to conclude nothing")
	}
}

func TestAnInstanceThatHoldsTheEpochHasNothingToJudge(t *testing.T) {
	// Only old marks are in the store, and the keyring holds the epoch: it is
	// not lost, and the store is not asked.
	f := newJudgeFixture(heldTestEpoch)
	f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
	if got, _ := f.judge.verdict(context.Background(), heldTestEpoch); got != heldSomewhere {
		t.Errorf("an epoch the keyring holds: %v", got)
	}
	if len(f.store.puts)+len(f.store.lists) != 0 {
		t.Error("the store was asked about an epoch the keyring holds")
	}
}

func TestJudgementsAreKeptFiveMinutes(t *testing.T) {
	f := newJudgeFixture()
	f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
	if got, made := f.judge.verdict(context.Background(), heldTestEpoch); got != heldLost || !made {
		t.Fatalf("the first judgement: %v, %v", got, made)
	}
	// A holder comes back. For five minutes the kept judgement is returned
	// and the store is not asked again.
	f.store.plant(holderMarkName(heldTestEpoch, judgeThirdWorker), 0)
	f.store.puts, f.store.lists = nil, nil
	f.clocks.advanceRunning(heldJudgementFor - time.Second)
	if got, made := f.judge.verdict(context.Background(), heldTestEpoch); got != heldLost || made {
		t.Errorf("within five minutes: %v, made %v", got, made)
	}
	if kept, ok := f.judge.keptVerdict(heldTestEpoch); !ok || kept != heldLost {
		t.Errorf("keptVerdict within five minutes: %v, %v", kept, ok)
	}
	if len(f.store.puts)+len(f.store.lists) != 0 {
		t.Error("the store was asked for a judgement that was kept")
	}
	f.clocks.advanceRunning(time.Second)
	if _, ok := f.judge.keptVerdict(heldTestEpoch); ok {
		t.Error("a judgement was kept for five minutes or more")
	}
	if got, made := f.judge.verdict(context.Background(), heldTestEpoch); got != heldSomewhere || !made {
		t.Errorf("after five minutes: %v, made %v", got, made)
	}
	// The five minutes are on the clock that cannot be set: the other clock
	// does not shorten or lengthen them.
	f.clocks.advanceCustody(24 * time.Hour)
	if _, ok := f.judge.keptVerdict(heldTestEpoch); !ok {
		t.Error("the custody clock ended a kept judgement")
	}

}

func TestAPassThatConcludedNothingIsNotKept(t *testing.T) {
	// The listing fails, and the store is well again at once. The pass that
	// concluded nothing is no judgement: nothing is kept, and the next
	// caller, without any time having passed, has a new one made.
	f := newJudgeFixture()
	f.store.beforeList = func(context.Context, string) error { return errors.New("store: listing failed") }
	if got, made := f.judge.verdict(context.Background(), heldTestEpoch); got != heldNothing || !made {
		t.Fatalf("a failed listing: %v, %v", got, made)
	}
	if got, kept := f.judge.keptVerdict(heldTestEpoch); kept {
		t.Errorf("a pass that concluded nothing was kept as %v", got)
	}
	f.store.beforeList = nil
	f.store.puts = nil
	if got, made := f.judge.verdict(context.Background(), heldTestEpoch); got != heldUnknown || !made {
		t.Errorf("the next caller after a pass that concluded nothing: %v, made %v", got, made)
	}
	if len(f.store.puts) != 1 {
		t.Errorf("the store was asked %d times by the next caller, want once", len(f.store.puts))
	}

	// A judgement that is kept stays when a later pass concludes nothing:
	// the one made once more before a marker, here.
	g := newJudgeFixture()
	g.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
	if got, _ := g.judge.verdict(context.Background(), heldTestEpoch); got != heldLost {
		t.Fatalf("the judgement to keep: %v", got)
	}
	g.store.beforeList = func(context.Context, string) error { return errors.New("store: listing failed") }
	if got := g.judge.again(context.Background(), heldTestEpoch); got != heldNothing {
		t.Fatalf("a pass once more with a failed listing: %v", got)
	}
	if got, kept := g.judge.keptVerdict(heldTestEpoch); !kept || got != heldLost {
		t.Errorf("after a pass that concluded nothing the kept judgement is %v, %v; want the earlier one", got, kept)
	}
}

func TestAKeptJudgementIsJudgedByTheTimeItIsRead(t *testing.T) {
	// A caller that has to wait before it can look at what is kept is
	// answered by the clock at the moment it looks, not at the moment it
	// asked: here the judgement runs out while the caller waits.
	for _, ask := range []string{"keptVerdict", "verdict"} {
		f := newJudgeFixture()
		f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
		if got, _ := f.judge.verdict(context.Background(), heldTestEpoch); got != heldLost {
			t.Fatalf("%s: the judgement to keep: %v", ask, got)
		}
		// A holder comes back, so that a new judgement says something else.
		f.store.plant(holderMarkName(heldTestEpoch, judgeThirdWorker), 0)

		// read is closed the first time the asking goroutine reads the
		// clock. A caller that read it before waiting lets the test know at
		// once; one that reads it with the lock held cannot before the lock
		// is free, and the test goes on after a short wait.
		read := make(chan struct{})
		var once sync.Once
		running := f.judge.running
		asking := make(chan struct{})
		f.judge.running = func() time.Duration {
			select {
			case <-asking:
				once.Do(func() { close(read) })
			default:
			}
			return running()
		}

		f.judge.mu.Lock()
		type answer struct {
			verdict heldVerdict
			kept    bool
		}
		answered := make(chan answer, 1)
		close(asking)
		go func() {
			if ask == "keptVerdict" {
				verdict, kept := f.judge.keptVerdict(heldTestEpoch)
				answered <- answer{verdict, kept}
				return
			}
			verdict, made := f.judge.verdict(context.Background(), heldTestEpoch)
			answered <- answer{verdict, !made}
		}()
		select {
		case <-read:
		case <-time.After(200 * time.Millisecond):
		}
		f.clocks.advanceRunning(heldJudgementFor)
		f.judge.mu.Unlock()

		got := <-answered
		if got.kept {
			t.Errorf("%s: a caller that waited past the judgement's end was answered from it: %v", ask, got.verdict)
		}
		if ask == "verdict" && got.verdict != heldSomewhere {
			t.Errorf("%s: the new judgement says %v, want held", ask, got.verdict)
		}
	}
}

func TestAtMost1024JudgementsAreKept(t *testing.T) {
	f := newJudgeFixture()
	epochOf := func(i int) format3.EpochID {
		epoch := heldTestEpoch
		epoch[14], epoch[15] = byte(i>>8), byte(i)
		return epoch
	}
	for i := 0; i < heldJudgementsKept+5; i++ {
		if got, made := f.judge.verdict(context.Background(), epochOf(i)); got != heldUnknown || !made {
			t.Fatalf("epoch %d: %v, %v", i, got, made)
		}
	}
	if len(f.judge.kept) != heldJudgementsKept {
		t.Errorf("%d judgements are kept, want %d", len(f.judge.kept), heldJudgementsKept)
	}
	// The oldest were forgotten and are made again; the newest are kept.
	if _, ok := f.judge.keptVerdict(epochOf(0)); ok {
		t.Error("the oldest judgement was kept past the bound")
	}
	if _, ok := f.judge.keptVerdict(epochOf(heldJudgementsKept + 4)); !ok {
		t.Error("the newest judgement was not kept")
	}
	if _, made := f.judge.verdict(context.Background(), epochOf(0)); !made {
		t.Error("a forgotten judgement was not made again")
	}
}

func TestAJudgementIsMadeOnceAlsoWhenItIsOverAtOnce(t *testing.T) {
	// Many ask at the same moment and the store answers at once, so a
	// judgement can be finished while another asker is between looking for a
	// kept one and looking for one that is being made. It is still made
	// once: the first run of this piece's tests under load showed three.
	for round := 0; round < 300; round++ {
		f := newJudgeFixture()
		f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
		const callers = 16
		var wait sync.WaitGroup
		start := make(chan struct{})
		var made, lost atomic.Int32
		for i := 0; i < callers; i++ {
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				verdict, fresh := f.judge.verdict(context.Background(), heldTestEpoch)
				if fresh {
					made.Add(1)
				}
				if verdict == heldLost {
					lost.Add(1)
				}
			}()
		}
		close(start)
		wait.Wait()
		judgements := 0
		for _, name := range f.store.puts {
			if name == clockMarkName(marksTestWorker) {
				judgements++
			}
		}
		if judgements != 1 || made.Load() != 1 || lost.Load() != callers {
			t.Fatalf("round %d: %d judgements, %d callers who made one, %d of %d verdicts lost", round, judgements, made.Load(), lost.Load(), callers)
		}
	}
}

func TestAJudgementAskedForByManyIsMadeOnce(t *testing.T) {
	f := newJudgeFixture()
	f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
	release := make(chan struct{})
	var listings atomic.Int32
	f.store.beforeList = func(context.Context, string) error {
		listings.Add(1)
		<-release
		return nil
	}

	const callers = 20
	var wait sync.WaitGroup
	var made atomic.Int32
	verdicts := make(chan heldVerdict, callers)
	for i := 0; i < callers; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			verdict, fresh := f.judge.verdict(context.Background(), heldTestEpoch)
			if fresh {
				made.Add(1)
			}
			verdicts <- verdict
		}()
	}
	// One caller goes away while the judgement is being made: it gets
	// nothing, and the judgement goes on for the others.
	gone, cancel := context.WithCancel(context.Background())
	early := make(chan heldVerdict, 1)
	go func() {
		verdict, _ := f.judge.verdict(gone, heldTestEpoch)
		early <- verdict
	}()
	deadline := time.Now().Add(10 * time.Second)
	for listings.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case verdict := <-early:
		if verdict != heldNothing {
			t.Errorf("a caller who went away got %v", verdict)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a caller whose context ended kept waiting")
	}
	close(release)
	wait.Wait()
	close(verdicts)
	for verdict := range verdicts {
		if verdict != heldLost {
			t.Errorf("a caller got %v, want lost", verdict)
		}
	}
	if listings.Load() != 1 || made.Load() > 1 {
		t.Errorf("%d listings and %d callers who made a judgement, want one of each", listings.Load(), made.Load())
	}
}

func TestAJudgementOutlivesTheCallerWhoStartedIt(t *testing.T) {
	f := newJudgeFixture()
	f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	f.store.beforeList = func(ctx context.Context, _ string) error {
		once.Do(func() { close(started) })
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	first, cancel := context.WithCancel(context.Background())
	result := make(chan heldVerdict, 1)
	go func() {
		verdict, made := f.judge.verdict(first, heldTestEpoch)
		if !made {
			t.Error("the caller who started the judgement is not told so")
		}
		result <- verdict
	}()
	<-started
	cancel()
	if verdict := <-result; verdict != heldNothing {
		t.Errorf("the caller who went away got %v", verdict)
	}
	close(release)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if kept, ok := f.judge.keptVerdict(heldTestEpoch); ok {
			if kept != heldLost {
				t.Errorf("the judgement that outlived its caller is %v, want lost", kept)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the judgement ended with the caller who started it")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// listingGate lets a test hold the listings of one epoch's marks and count
// how many are on their way at once.
type listingGate struct {
	mu      sync.Mutex
	open    chan struct{}
	now     int
	most    int
	started chan struct{}
}

func holdListings(f *judgeFixture, epoch format3.EpochID) *listingGate {
	g := &listingGate{open: make(chan struct{}), started: make(chan struct{}, 64)}
	f.store.beforeList = func(_ context.Context, prefix string) error {
		if prefix != epochMarksPrefix(epoch) {
			return nil
		}
		g.mu.Lock()
		g.now++
		g.most = max(g.most, g.now)
		open := g.open
		g.mu.Unlock()
		g.started <- struct{}{}
		<-open
		g.mu.Lock()
		g.now--
		g.mu.Unlock()
		return nil
	}
	return g
}

// let lets the listings that wait go on, and holds the ones that come after.
func (g *listingGate) let() {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.open)
	g.open = make(chan struct{})
}

func TestACallerThatMayStartNothingUsesWhatIsThere(t *testing.T) {
	synctest.Test(t, aCallerThatMayStartNothingUsesWhatIsThere)
}

func aCallerThatMayStartNothingUsesWhatIsThere(t *testing.T) {
	ctx := context.Background()
	f := newJudgeFixture()
	f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)

	// Nothing kept, nothing being made, and the caller may start nothing:
	// nothing is done.
	if got, made, ok := f.judge.verdictIf(ctx, heldTestEpoch, false); ok || made || got != heldNothing || len(f.store.puts) != 0 {
		t.Fatalf("no judgement there and none may be started: %v, made %v, ok %v, %d writes", got, made, ok, len(f.store.puts))
	}
	// A judgement that another caller is making is there for it: it waits
	// for that one and is told that it started nothing.
	gate := holdListings(f, heldTestEpoch)
	first := make(chan heldVerdict, 1)
	go func() {
		got, _ := f.judge.verdict(ctx, heldTestEpoch)
		first <- got
	}()
	<-gate.started
	joined := make(chan [3]any, 2)
	for _, mayStart := range []bool{false, true} {
		go func() {
			got, made, ok := f.judge.verdictIf(ctx, heldTestEpoch, mayStart)
			joined <- [3]any{got, made, ok}
		}()
	}
	// Both have to be waiting for the pass before it is let go. Wait returns
	// when every goroutine stands still: the pass at its listing, and the two
	// callers, which can only be waiting for it. Neither has an answer.
	synctest.Wait()
	if len(joined) != 0 || len(gate.started) != 0 {
		t.Fatalf("while a pass was at its listing: %d callers were answered and %d more passes began, want none", len(joined), len(gate.started))
	}
	gate.let()
	if got := <-first; got != heldLost {
		t.Fatalf("the pass that was being made: %v", got)
	}
	for range 2 {
		if got := <-joined; got != [3]any{heldLost, false, true} {
			t.Errorf("a caller that joined a pass: verdict, made, ok = %v, want lost, false, true", got)
		}
	}
	if gate.most != 1 {
		t.Errorf("%d listings of one epoch were on their way at once, want 1", gate.most)
	}
	// And one that is kept is there for it too.
	f.store.beforeList = nil
	if got, made, ok := f.judge.verdictIf(ctx, heldTestEpoch, false); !ok || made || got != heldLost {
		t.Errorf("a kept judgement for a caller that may start nothing: %v, made %v, ok %v", got, made, ok)
	}
}

func TestThePassOnceMoreWaitsForOneThatIsOnItsWay(t *testing.T) {
	synctest.Test(t, thePassOnceMoreWaitsForOneThatIsOnItsWay)
}

func thePassOnceMoreWaitsForOneThatIsOnItsWay(t *testing.T) {
	// Passes of one epoch are made one at a time, the one that is made once
	// more before a marker included. It does not take the answer of a pass
	// that began before it: it waits for that pass and then makes its own.
	ctx := context.Background()
	f := newJudgeFixture()
	f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
	gate := holdListings(f, heldTestEpoch)

	ordinary := make(chan heldVerdict, 1)
	go func() {
		got, _ := f.judge.verdict(ctx, heldTestEpoch)
		ordinary <- got
	}()
	<-gate.started
	// A holder comes back while the first pass is listing: the first pass
	// may or may not see its mark, the pass once more has to.
	fresh := make(chan heldVerdict, 2)
	for range 2 {
		go func() { fresh <- f.judge.again(ctx, heldTestEpoch) }()
	}
	// Both stand still behind the pass that is on its way (Wait returns when
	// every goroutine does): neither has an answer, and neither has begun a
	// pass.
	synctest.Wait()
	if len(fresh) != 0 || len(gate.started) != 0 {
		t.Fatalf("while a pass was at its listing: %d passes once more were answered and %d began, want none", len(fresh), len(gate.started))
	}
	f.store.plant(holderMarkName(heldTestEpoch, judgeThirdWorker), 0)
	gate.let()
	<-ordinary
	// Each pass once more is a pass of its own, after the one before it.
	// The clock of the test is the bubble's: the ten seconds pass at once
	// when nothing can go on any more.
	for left := 2; left > 0; left-- {
		select {
		case <-gate.started:
		case <-time.After(10 * time.Second):
			t.Fatal("a pass once more made no pass of its own")
		}
		synctest.Wait()
		if len(fresh) != 2-left || len(gate.started) != 0 {
			t.Fatalf("while a pass once more was at its listing: %d were answered and %d more began, want %d and none", len(fresh), len(gate.started), 2-left)
		}
		gate.let()
	}
	for range 2 {
		if got := <-fresh; got != heldSomewhere {
			t.Errorf("a pass once more that began after the holder came back: %v, want held", got)
		}
	}
	clockMarks := 0
	for _, name := range f.store.puts {
		if name == clockMarkName(marksTestWorker) {
			clockMarks++
		}
	}
	if clockMarks != 3 || gate.most != 1 {
		t.Errorf("%d passes with at most %d at once, want 3 passes, one at a time", clockMarks, gate.most)
	}
	// A caller whose context ends while it waits for an earlier pass gets
	// nothing and starts nothing.
	f.store.beforeList = nil
	gate = holdListings(f, heldOtherEpoch)
	go func() { _, _ = f.judge.verdict(ctx, heldOtherEpoch) }()
	<-gate.started
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if got := f.judge.again(ended, heldOtherEpoch); got != heldNothing {
		t.Errorf("a pass once more whose caller had gone: %v", got)
	}
	gate.let()
}

func TestVerdictLooksAtWhatIsKeptAndWhatIsBeingMadeUnderOneLock(t *testing.T) {
	// What is kept and what is being made are looked at under one lock: a
	// pass that ended between two looks under two locks would be found in
	// neither place and be made a second time. A test that runs the code
	// shows that only when a pass ends inside the gap, which would be a few
	// instructions wide: the test of many askers
	// (TestAJudgementIsMadeOnceAlsoWhenItIsOverAtOnce) catches such a
	// change in most runs, and missed it in one. So the shape is pinned
	// from the source as well, where nothing depends on timing: verdictIf
	// begins by taking the lock, and from there to the statement that looks
	// at what is being made, no statement of its own body touches the lock.
	// (The return inside the look at what is kept unlocks and ends the
	// call.)
	file, err := parser.ParseFile(token.NewFileSet(), "held_judgement.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var body []ast.Stmt
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "verdictIf" {
			body = fn.Body.List
		}
	}
	if len(body) == 0 {
		t.Fatal("verdictIf is not in held_judgement.go")
	}
	// onLock names the method that a statement calls on the judge's lock,
	// if the statement is such a call and nothing else.
	onLock := func(stmt ast.Stmt) string {
		expr, ok := stmt.(*ast.ExprStmt)
		if !ok {
			return ""
		}
		call, ok := expr.X.(*ast.CallExpr)
		if !ok {
			return ""
		}
		method, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return ""
		}
		if lock, ok := method.X.(*ast.SelectorExpr); !ok || lock.Sel.Name != "mu" {
			return ""
		}
		return method.Sel.Name
	}
	looksAt := func(stmt ast.Stmt, field string) bool {
		found := false
		ast.Inspect(stmt, func(n ast.Node) bool {
			if index, ok := n.(*ast.IndexExpr); ok {
				if sel, ok := index.X.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
					found = true
				}
			}
			return !found
		})
		return found
	}
	if onLock(body[0]) != "Lock" {
		t.Fatal("verdictIf does not begin by taking the lock")
	}
	kept := false
	for i, stmt := range body[1:] {
		if looksAt(stmt, "making") {
			if !kept {
				t.Fatal("verdictIf looks at what is being made before it looks at what is kept")
			}
			return
		}
		kept = kept || looksAt(stmt, "kept")
		if method := onLock(stmt); method != "" {
			t.Fatalf("statement %d of verdictIf calls %s on the lock before the look at what is being made", i+2, method)
		}
	}
	t.Fatal("verdictIf never looks at what is being made")
}
