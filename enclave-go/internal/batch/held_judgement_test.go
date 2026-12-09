package batch

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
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
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s: %v, want %v", name, pair[0], pair[1])
		}
	}
	if heldNothingFor >= heldJudgementFor || heldNothingFor <= 0 {
		t.Errorf("a pass that concluded nothing is remembered %v, a judgement %v", heldNothingFor, heldJudgementFor)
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

	// A pass that concluded nothing is remembered for 30 seconds only.
	g := newJudgeFixture()
	g.store.beforeList = func(context.Context, string) error { return errors.New("store: listing failed") }
	if got, made := g.judge.verdict(context.Background(), heldTestEpoch); got != heldNothing || !made {
		t.Fatalf("a failed listing: %v, %v", got, made)
	}
	g.store.beforeList = nil
	g.clocks.advanceRunning(heldNothingFor - time.Second)
	if got, made := g.judge.verdict(context.Background(), heldTestEpoch); got != heldNothing || made {
		t.Errorf("within 30 seconds of a pass that concluded nothing: %v, made %v", got, made)
	}
	g.clocks.advanceRunning(time.Second)
	if got, made := g.judge.verdict(context.Background(), heldTestEpoch); got != heldUnknown || !made {
		t.Errorf("after 30 seconds: %v, made %v", got, made)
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
