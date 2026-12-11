package shadowfacts

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// The tests check the word against the design by hand: the bit numbers below
// are written out from Appendix B, not computed the way the code computes
// them.

// appendixCells are the twelve cells in the order of Appendix B: cell i has
// its seen bit at i and its ok bit at 12+i.
var appendixCells = []struct {
	name string
	op   Operation
	kind Kind
}{
	{"create/managed", Create, Managed},
	{"create/Pool", Create, Pool},
	{"read/managed", Read, Managed},
	{"read/Pool", Read, Pool},
	{"claim/managed", Claim, Managed},
	{"claim/Pool", Claim, Pool},
	{"rewrite/managed", Rewrite, Managed},
	{"rewrite/Pool", Rewrite, Pool},
	{"finishing/managed", Finishing, Managed},
	{"finishing/Pool", Finishing, Pool},
	{"recovery/managed", Recovery, Managed},
	{"recovery/Pool", Recovery, Pool},
}

func TestBitsAreTheAppendixBits(t *testing.T) {
	seenAll, okAll := uint32(0), uint32(0)
	for i, c := range appendixCells {
		if got := SeenBit(c.op, c.kind); got != 1<<i {
			t.Errorf("%s: seen bit %#x, want bit %d", c.name, got, i)
		}
		if got := OKBit(c.op, c.kind); got != 1<<(12+i) {
			t.Errorf("%s: ok bit %#x, want bit %d", c.name, got, 12+i)
		}
		seenAll |= SeenBit(c.op, c.kind)
		okAll |= OKBit(c.op, c.kind)
	}
	if seenAll != 0x00000fff || okAll != 0x00fff000 {
		t.Fatalf("seen bits %#x, ok bits %#x", seenAll, okAll)
	}
	if Disqualified != 1<<24 || Closed != 1<<25 || Exported != 0x03ffffff {
		t.Fatalf("disqualified %#x, closed %#x, exported %#x", Disqualified, Closed, Exported)
	}
	if ready != 1<<32 {
		t.Fatalf("ready is bit %#x: it must lie outside the 32 bits of a snapshot", ready)
	}
	// A value outside the enums names no cell.
	for _, c := range []struct {
		op   Operation
		kind Kind
	}{{operations, Managed}, {Create, kinds}, {255, 255}} {
		if SeenBit(c.op, c.kind) != 0 || OKBit(c.op, c.kind) != 0 {
			t.Errorf("%d/%d names a cell", c.op, c.kind)
		}
	}
}

// Each method sets exactly its bits; Ready sets a bit no snapshot carries.
func TestEachMethodSetsItsBits(t *testing.T) {
	for i, c := range appendixCells {
		var f Facts
		f.Seen(c.op, c.kind)
		if got := f.Snapshot(); got != 1<<i {
			t.Errorf("Seen %s: %#08x", c.name, got)
		}
		var g Facts
		g.OK(c.op, c.kind)
		if got := g.Snapshot(); got != 1<<i|1<<(12+i) {
			t.Errorf("OK %s: %#08x", c.name, got)
		}
	}
	var f Facts
	f.Seen(operations, Managed)
	f.OK(Create, kinds)
	if f.word.Load() != 0 {
		t.Fatalf("a value outside the enums set %#x", f.word.Load())
	}
	f.Ready()
	if f.Snapshot() != 0 || f.word.Load() != ready {
		t.Fatalf("ready: snapshot %#08x, word %#x", f.Snapshot(), f.word.Load())
	}
	f.Disqualify()
	if f.Snapshot() != Disqualified {
		t.Fatalf("disqualified: %#08x", f.Snapshot())
	}
	var g Facts
	g.DisqualifyIfReady()
	if g.word.Load() != 0 {
		t.Fatalf("before readiness: %#x", g.word.Load())
	}
}

// C1 and C2: an observation of the kind disqualifies only when it comes
// after readiness. Readiness never clears, and an observation before it is
// never made a failure afterwards.
func TestDisqualifyIfReadyFollowsReadiness(t *testing.T) {
	var f Facts
	for range 3 {
		f.DisqualifyIfReady()
	}
	f.Seen(Create, Managed)
	if f.Snapshot() != SeenBit(Create, Managed) {
		t.Fatalf("before readiness: %#08x", f.Snapshot())
	}
	f.Ready()
	if f.Snapshot() != SeenBit(Create, Managed) {
		t.Fatalf("readiness disqualified the earlier observations: %#08x", f.Snapshot())
	}
	f.DisqualifyIfReady()
	if f.Snapshot() != SeenBit(Create, Managed)|Disqualified {
		t.Fatalf("after readiness: %#08x", f.Snapshot())
	}
	f.Ready()
	f.DisqualifyIfReady()
	if f.Snapshot() != SeenBit(Create, Managed)|Disqualified || f.word.Load()&ready == 0 {
		t.Fatalf("again: %#x", f.word.Load())
	}
}

// recordingWord is a word for the update functions that keeps every value it
// takes and every operation made on it. before, when set, runs once just
// before the next compare-and-swap, as another goroutine would.
type recordingWord struct {
	value   uint64
	history []uint64
	ops     []string
	before  func(*recordingWord)
}

func (w *recordingWord) set(v uint64) {
	w.value = v
	w.history = append(w.history, v)
}

func (w *recordingWord) Load() uint64 {
	w.ops = append(w.ops, "load")
	return w.value
}

func (w *recordingWord) Or(mask uint64) uint64 {
	old := w.value
	w.set(old | mask)
	w.ops = append(w.ops, "or")
	return old
}

func (w *recordingWord) CompareAndSwap(old, next uint64) bool {
	if before := w.before; before != nil {
		w.before = nil
		before(w)
	}
	if w.value != old {
		w.ops = append(w.ops, "cas refused")
		return false
	}
	w.set(next)
	w.ops = append(w.ops, "cas")
	return true
}

// okWithoutSeen returns the ok bits of a word whose seen bits are not there.
func okWithoutSeen(v uint64) uint64 {
	return (v >> cells) & ^v & (1<<cells - 1)
}

// Every value the word takes on the way, not only the last, holds an ok bit
// only with its seen bit.
func TestNoValueHoldsOKWithoutSeen(t *testing.T) {
	starts := []uint64{0, ready, uint64(Disqualified), 0x00000fff, ready | 0x00000555 | 0x00555000}
	for _, start := range starts {
		for _, c := range appendixCells {
			w := &recordingWord{value: start}
			agreed(w, c.op, c.kind)
			if len(w.history) == 0 {
				t.Fatalf("%s: no update", c.name)
			}
			for _, v := range w.history {
				if okWithoutSeen(v) != 0 {
					t.Fatalf("%s from %#x: the word took %#x, an ok bit without its seen bit", c.name, start, v)
				}
			}
			if w.value != start|uint64(SeenBit(c.op, c.kind)|OKBit(c.op, c.kind)) {
				t.Fatalf("%s from %#x: %#x", c.name, start, w.value)
			}
		}
	}
	// Nothing else ever sets an ok bit.
	for _, update := range []func(*recordingWord){
		func(w *recordingWord) { seen(w, Rewrite, Pool) },
		func(w *recordingWord) { setReady(w) },
		func(w *recordingWord) { disqualify(w) },
		func(w *recordingWord) { disqualifyIfReady(w) },
	} {
		w := &recordingWord{value: ready}
		update(w)
		for _, v := range w.history {
			if v>>cells&(1<<cells-1) != 0 {
				t.Fatalf("an ok bit was set by another update: %#x", v)
			}
		}
	}
}

// The compare-and-swap of a readiness-dependent observation orders it: a
// word changed in between, by readiness or by anything else, is read again,
// and every bit in it is kept.
func TestDisqualifyIfReadyRetriesAChangedWord(t *testing.T) {
	cases := []struct {
		name   string
		start  uint64
		change uint64
		want   uint64
	}{
		{"readiness arrives in between", 0, ready, ready | uint64(Disqualified)},
		{"another fact arrives in between", 0, uint64(SeenBit(Claim, Pool)), uint64(SeenBit(Claim, Pool))},
		{"another fact arrives after readiness", ready, uint64(OKBit(Read, Managed) | SeenBit(Read, Managed)),
			ready | uint64(OKBit(Read, Managed)|SeenBit(Read, Managed)|Disqualified)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := &recordingWord{value: tc.start}
			w.before = func(w *recordingWord) { w.set(w.value | tc.change) }
			disqualifyIfReady(w)
			if w.value != tc.want {
				t.Fatalf("word %#x, want %#x", w.value, tc.want)
			}
			want := []string{"load", "cas refused", "load", "cas"}
			if fmt.Sprint(w.ops) != fmt.Sprint(want) {
				t.Fatalf("operations %v, want %v", w.ops, want)
			}
		})
	}
	// With nothing to add the observation is still ordered by a successful
	// compare-and-swap, which leaves the word as it was.
	for _, start := range []uint64{0, uint64(SeenBit(Create, Pool))} {
		w := &recordingWord{value: start}
		disqualifyIfReady(w)
		if fmt.Sprint(w.ops) != "[load cas]" || w.value != start {
			t.Fatalf("from %#x: operations %v, word %#x", start, w.ops, w.value)
		}
	}
}

// Facts only ever grow, whatever the order of the updates.
func TestFactsNeverGoBack(t *testing.T) {
	random := rand.New(rand.NewSource(7)) // #nosec G404 -- a fixed sequence for a test, nothing secret.
	for range 200 {
		var f Facts
		var last uint64
		for range 40 {
			c := appendixCells[random.Intn(len(appendixCells))]
			switch random.Intn(6) {
			case 0:
				f.Seen(c.op, c.kind)
			case 1:
				f.OK(c.op, c.kind)
			case 2:
				f.Ready()
			case 3:
				f.Disqualify()
			default:
				f.DisqualifyIfReady()
			}
			now := f.word.Load()
			if now&last != last {
				t.Fatalf("the word went from %#x to %#x", last, now)
			}
			if snapshot := f.Snapshot(); uint64(snapshot) != now&uint64(Exported) || snapshot&^Exported != 0 {
				t.Fatalf("snapshot %#08x of word %#x", snapshot, now)
			}
			last = now
		}
	}
}

// Under concurrent updates a snapshot never holds an ok bit without its seen
// bit, never goes back, and never carries readiness or a reserved bit.
func TestConcurrentUpdatesAndSnapshots(t *testing.T) {
	const rounds = 2000
	var facts [rounds]Facts
	var current atomic.Int64
	current.Store(-1)
	done := make(chan struct{})
	var problems atomic.Int64
	var readers sync.WaitGroup
	for range 2 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			var last uint32
			lastRound := int64(-1)
			for {
				select {
				case <-done:
					return
				default:
				}
				round := current.Load()
				if round < 0 {
					continue
				}
				snapshot := facts[round].Snapshot()
				if okWithoutSeen(uint64(snapshot)) != 0 || snapshot&^Exported != 0 {
					problems.Add(1)
				}
				if round == lastRound && snapshot&last != last {
					problems.Add(1)
				}
				last, lastRound = snapshot, round
			}
		}()
	}
	var writers sync.WaitGroup
	for round := range rounds {
		current.Store(int64(round))
		f := &facts[round]
		for i := range 3 {
			writers.Add(1)
			go func() {
				defer writers.Done()
				for j, c := range appendixCells {
					switch (i + j) % 3 {
					case 0:
						f.OK(c.op, c.kind)
					case 1:
						f.Seen(c.op, c.kind)
						f.DisqualifyIfReady()
					default:
						f.Ready()
						f.OK(c.op, c.kind)
					}
				}
			}()
		}
		writers.Wait()
		if got := f.Snapshot(); got != 0x01ffffff {
			t.Fatalf("round %d: %#08x", round, got)
		}
	}
	close(done)
	readers.Wait()
	if n := problems.Load(); n != 0 {
		t.Fatalf("%d snapshots broke a rule", n)
	}
}

// Readiness and observations on separate goroutines, each joined before the
// next starts: an observation that happens before readiness stays allowed,
// and one that happens after it disqualifies.
func TestReadinessOrdersObservationsByHappensBefore(t *testing.T) {
	for range 200 {
		var f Facts
		run := func(update func()) {
			done := make(chan struct{})
			go func() { defer close(done); update() }()
			<-done
		}
		run(f.DisqualifyIfReady)
		run(f.Ready)
		if f.Snapshot()&Disqualified != 0 {
			t.Fatal("an observation before readiness disqualified")
		}
		run(f.DisqualifyIfReady)
		if f.Snapshot()&Disqualified == 0 {
			t.Fatal("an observation after readiness did not disqualify")
		}
	}
}

// Readiness and readiness-dependent observations at the same time, on many
// goroutines. An observation that begins after Ready has returned has to
// disqualify. The boot can be disqualified only by an observation that was
// still running when Ready was called: one that returned before cannot be
// ordered after readiness.
func TestReadinessAndObservationsRunConcurrently(t *testing.T) {
	for round := range 400 {
		var f Facts
		var readyCalled, readyReturned, beganAfter, endedAfterCall atomic.Bool
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for range 16 {
					began := readyReturned.Load()
					f.DisqualifyIfReady()
					if began {
						beganAfter.Store(true)
					}
					if readyCalled.Load() {
						endedAfterCall.Store(true)
					}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range round % 9 {
				runtime.Gosched()
			}
			readyCalled.Store(true)
			f.Ready()
			readyReturned.Store(true)
		}()
		close(start)
		wg.Wait()
		disqualified := f.Snapshot()&Disqualified != 0
		if beganAfter.Load() && !disqualified {
			t.Fatalf("round %d: an observation that began after readiness did not disqualify", round)
		}
		if disqualified && !endedAfterCall.Load() {
			t.Fatalf("round %d: disqualified, though every observation ended before readiness was asked for", round)
		}
	}
}

// SetClosed adds the closed bit and nothing else, keeps every fact there is,
// and nothing takes it away.
func TestSetClosed(t *testing.T) {
	var f Facts
	f.OK(Read, Pool)
	f.Ready()
	f.Disqualify()
	before := f.Snapshot()
	f.SetClosed()
	if f.Snapshot() != before|Closed || f.word.Load()&ready == 0 {
		t.Fatalf("closed: %#x", f.word.Load())
	}
	f.SetClosed()
	f.Seen(Claim, Managed)
	if f.Snapshot() != before|Closed|SeenBit(Claim, Managed) {
		t.Fatalf("after closing again: %#08x", f.Snapshot())
	}
	w := &recordingWord{value: ready}
	setClosed(w)
	if len(w.history) != 1 || w.value != ready|uint64(Closed) {
		t.Fatalf("one update: %v, %#x", w.history, w.value)
	}
	if n := testing.AllocsPerRun(100, f.SetClosed); n != 0 {
		t.Fatalf("SetClosed allocates %g", n)
	}
}

func TestUpdatesAllocateNothing(t *testing.T) {
	var f Facts
	for name, update := range map[string]func(){
		"Seen":              func() { f.Seen(Finishing, Pool) },
		"OK":                func() { f.OK(Recovery, Managed) },
		"Ready":             f.Ready,
		"Disqualify":        f.Disqualify,
		"DisqualifyIfReady": f.DisqualifyIfReady,
		"Snapshot":          func() { _ = f.Snapshot() },
	} {
		if n := testing.AllocsPerRun(100, update); n != 0 {
			t.Errorf("%s allocates %g", name, n)
		}
	}
}

// The fixed byte vectors of the snapshot name each bit's fact. The facts set
// here are the facts the vectors name, bit for bit.
func TestBitsAreTheVectorsBits(t *testing.T) {
	data, err := os.ReadFile("../custody/testdata/shadow_facts_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Bits []struct {
			Bit       int    `json:"bit"`
			Fact      string `json:"fact"`
			Operation string `json:"operation"`
			Kind      string `json:"kind"`
		} `json:"bits"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Bits) != 32 {
		t.Fatalf("%d bits in the vectors", len(file.Bits))
	}
	operationNames := map[string]Operation{"create": Create, "read": Read, "claim": Claim, "rewrite": Rewrite, "finishing": Finishing, "recovery": Recovery}
	kindNames := map[string]Kind{"managed": Managed, "pool": Pool}
	for i, bit := range file.Bits {
		if bit.Bit != i {
			t.Fatalf("vector %d names bit %d", i, bit.Bit)
		}
		var f Facts
		var want uint32
		switch bit.Fact {
		case "seen":
			f.Seen(operationNames[bit.Operation], kindNames[bit.Kind])
			want = 1 << i
		case "ok":
			f.OK(operationNames[bit.Operation], kindNames[bit.Kind])
			want = 1<<i | 1<<(i-12)
		case "disqualified":
			f.Disqualify()
			want = 1 << i
			if Disqualified != want {
				t.Fatalf("disqualified is %#x, the vectors' bit %d", Disqualified, i)
			}
		case "closed":
			f.SetClosed()
			want = 1 << i
			if Closed != want {
				t.Fatalf("closed is %#x, the vectors' bit %d", Closed, i)
			}
		case "reserved":
			if Exported&(1<<i) != 0 {
				t.Fatalf("reserved bit %d is exported", i)
			}
			continue
		default:
			t.Fatalf("vector %d: fact %q", i, bit.Fact)
		}
		if got := f.Snapshot(); got != want {
			t.Errorf("bit %d (%s %s/%s): the facts give %#08x, want %#08x", i, bit.Fact, bit.Operation, bit.Kind, got, want)
		}
	}
}
