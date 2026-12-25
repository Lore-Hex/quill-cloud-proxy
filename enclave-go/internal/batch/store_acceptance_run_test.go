//go:build storeacceptance

package batch

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// A whole run (Run), against the fake store: it tells its prefix before it
// writes; it clears the prefix however the checks end, after a panic, after
// an interrupt, after a write that lands late and when nothing reads its
// stderr any more; it keeps to its two budgets on any store; it begins only
// when the test binary's deadline leaves room for both.

// lockedBuffer is a log that the run and the test can share.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// underPrefix returns the fake store's names under the run's prefix.
func underPrefix(fake *acceptanceFake, run *StoreAcceptance) []string {
	var names []string
	for _, name := range fake.names() {
		if strings.HasPrefix(name, run.Prefix()) {
			names = append(names, name)
		}
	}
	return names
}

func TestStoreAcceptanceFits(t *testing.T) {
	now := time.Unix(1800000000, 0)
	if StoreAcceptanceTimeout != StoreAcceptanceChecksFor+StoreAcceptanceClearFor+time.Minute || StoreAcceptanceTimeout <= 10*time.Minute {
		t.Fatalf("a run needs %v, which go test's default -timeout of 10m has to fall short of", StoreAcceptanceTimeout)
	}
	for _, tc := range []struct {
		left time.Duration
		has  bool
		fits bool
	}{
		{0, false, true},
		{StoreAcceptanceTimeout, true, true},
		// -timeout 12m, read a moment after the binary started.
		{StoreAcceptanceTimeout - 300*time.Millisecond, true, true},
		{StoreAcceptanceTimeout - time.Second, true, true},
		{time.Hour, true, true},
		{StoreAcceptanceTimeout - 1001*time.Millisecond, true, false},
		{10 * time.Minute, true, false},
		{0, true, false},
		{-time.Minute, true, false},
	} {
		err := StoreAcceptanceFits(now, now.Add(tc.left), tc.has)
		if (err == nil) != tc.fits {
			t.Errorf("%v left (deadline %v): %v", tc.left, tc.has, err)
		}
		// The -timeout the refusal advises has to fit.
		if err != nil {
			if !strings.Contains(err.Error(), "-timeout "+storeAcceptanceAdvisedTimeout.String()) {
				t.Errorf("the refusal does not advise -timeout %v: %v", storeAcceptanceAdvisedTimeout, err)
			}
			if advised := StoreAcceptanceFits(now, now.Add(storeAcceptanceAdvisedTimeout-time.Second), true); advised != nil {
				t.Errorf("the -timeout the refusal advises is refused too: %v", advised)
			}
		}
	}
}

func TestStoreAcceptanceRunTellsItsPrefixFirstAndLeavesNothing(t *testing.T) {
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	var log lockedBuffer
	var run *StoreAcceptance
	// The two instances of the race rounds write at once: the count is shared.
	var toldFirst atomic.Bool
	var writes atomic.Int64
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if writes.Add(1) == 1 {
			toldFirst.Store(strings.Contains(log.String(), "the run's prefix is "+run.Prefix()+"\n"))
		}
		return condition, nil
	}
	run = NewStoreAcceptance(store, fake.store, fake.clock())
	result := run.Run(t.Context(), &log)
	if !toldFirst.Load() {
		t.Errorf("the run's prefix was not in the log before its first write; the log: %s", log.String())
	}
	if len(result.Checks) != len(acceptancePlan) {
		t.Fatalf("%d results", len(result.Checks))
	}
	for i, check := range result.Checks {
		if check.Name != acceptancePlan[i] || check.Err != nil {
			t.Errorf("%s: %v", check.Name, check.Err)
		}
	}
	if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 || len(result.Notes) != 0 {
		t.Errorf("clearing %v, listing %v, left %q, notes %q", result.Clear, result.Listing, result.Left, result.Notes)
	}
	if left := underPrefix(fake, run); len(left) != 0 {
		t.Errorf("the store holds %q", left)
	}
	if !strings.HasSuffix(log.String(), "nothing is left under "+run.Prefix()+"\n") {
		t.Errorf("the log does not end with what is left: %s", log.String())
	}
}

func TestStoreAcceptanceRunClearsWhenACheckPanics(t *testing.T) {
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	var writes atomic.Int64
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if writes.Add(1) == 2 {
			panic("a check's defect")
		}
		return condition, nil
	}
	run := NewStoreAcceptance(store, nil, fake.clock())
	var log lockedBuffer
	recovered := func() (value any) {
		defer func() { value = recover() }()
		run.Run(t.Context(), &log)
		return nil
	}()
	if recovered != "a check's defect" {
		t.Fatalf("the panic reached the caller as %v", recovered)
	}
	if writes.Load() < 2 || len(underPrefix(fake, run)) != 0 {
		t.Errorf("after %d writes and a panic the store holds %q", writes.Load(), underPrefix(fake, run))
	}
	if !strings.Contains(log.String(), "nothing is left under "+run.Prefix()) {
		t.Errorf("the log: %s", log.String())
	}
}

// signalSelf sends the test process a signal.
func signalSelf(sig os.Signal) error {
	process, err := os.FindProcess(os.Getpid())
	if err != nil {
		return err
	}
	return process.Signal(sig)
}

// signalStore is the fake store whose write number at sends the process a
// signal, as a person at the terminal, a cancelled job or a closed terminal
// does, and then waits for the write's context to end.
type signalStore struct {
	*fakeTimedStore
	sig    os.Signal
	mu     sync.Mutex
	at     int
	writes int
}

func (s *signalStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	s.mu.Lock()
	s.writes++
	now := s.writes == s.at
	s.mu.Unlock()
	if now {
		if err := signalSelf(s.sig); err != nil {
			return TimedObject{}, err
		}
		select {
		case <-ctx.Done():
			if !errors.Is(ctx.Err(), context.Canceled) {
				return TimedObject{}, fmt.Errorf("the write ended with %v, not by the signal", ctx.Err())
			}
			return TimedObject{}, ctx.Err()
		case <-time.After(2 * time.Minute):
			return TimedObject{}, errors.New("the signal did not end the write's context")
		}
	}
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func TestStoreAcceptanceRunClearsWhenSignalled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("these signals cannot be sent to a process here")
	}
	// Each signal the run catches, at the twelfth write (the third check's
	// second), and the same signal once more during the clearing, in the
	// wait for late writes: the signals stay caught until the prefix is
	// cleared. A signal that is not caught ends the test binary.
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			fake := newAcceptanceFake()
			store := &signalStore{fakeTimedStore: fake.store, sig: sig, at: 12}
			clock := fake.clock()
			sleep := clock.Sleep
			var again atomic.Bool
			clock.Sleep = func(ctx context.Context, d time.Duration) error {
				if d == acceptanceCallLimit && again.CompareAndSwap(false, true) {
					if err := signalSelf(sig); err != nil {
						t.Error(err)
					}
					time.Sleep(300 * time.Millisecond)
				}
				return sleep(ctx, d)
			}
			run := NewStoreAcceptance(store, nil, clock)
			var log lockedBuffer
			result := run.Run(t.Context(), &log)
			for i, check := range result.Checks {
				switch {
				case i < 2 && check.Err != nil:
					t.Errorf("%s, before the signal: %v", check.Name, check.Err)
				case i == 2 && !errors.Is(check.Err, context.Canceled):
					t.Errorf("%s, at the signal: %v", check.Name, check.Err)
				case i > 2 && (check.Err == nil || !strings.Contains(check.Err.Error(), "not begun")):
					t.Errorf("%s, after the signal: %v", check.Name, check.Err)
				}
			}
			if !again.Load() {
				t.Error("the clearing did not wait for late writes, so no second signal was sent")
			}
			if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 {
				t.Errorf("clearing %v, listing %v, left %q", result.Clear, result.Listing, result.Left)
			}
			if left := underPrefix(fake, run); len(left) != 0 {
				t.Errorf("after the signals the store holds %q", left)
			}
		})
	}
}

// storeAcceptanceStderrClosed makes the test binary the run that
// TestStoreAcceptanceRunClearsWithItsStderrClosed starts as a process of its
// own.
var storeAcceptanceStderrClosed = flag.Bool("store-acceptance-stderr-closed", false,
	"be the run that TestStoreAcceptanceRunClearsWithItsStderrClosed starts, whose stderr nothing reads")

// stderrClosedStore is the fake store of that run. Its first write waits for
// a line on stdin, which the test sends once nothing reads the run's stderr;
// its plain listings, which only the clearing makes, fail as often as the
// first Clear lists, so the clearing writes that Clear's failure to its log.
type stderrClosedStore struct {
	*fakeTimedStore
	once  sync.Once
	mu    sync.Mutex
	fails int
}

func (s *stderrClosedStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	s.once.Do(func() { _, _ = bufio.NewReader(os.Stdin).ReadString('\n') })
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func (s *stderrClosedStore) List(ctx context.Context, prefix string, limit int, token string) ([]ObjectMeta, string, error) {
	s.mu.Lock()
	fail := s.fails > 0
	if fail {
		s.fails--
	}
	s.mu.Unlock()
	if fail {
		return nil, "", errors.New("the listing failed")
	}
	return s.fakeTimedStore.List(ctx, prefix, limit, token)
}

// stderrWrites is that run's log: the process's stderr, keeping the errors
// of the writes to it.
type stderrWrites struct {
	mu     sync.Mutex
	failed []error
}

func (w *stderrWrites) Write(p []byte) (int, error) {
	n, err := os.Stderr.Write(p)
	if err != nil {
		w.mu.Lock()
		w.failed = append(w.failed, err)
		w.mu.Unlock()
	}
	return n, err
}

func TestStoreAcceptanceRunClearsWithItsStderrClosed(t *testing.T) {
	if *storeAcceptanceStderrClosed {
		runWithStderrClosed(t)
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("there is no SIGPIPE here")
	}
	// A run whose log is the process's stderr, as in cmd/enclave's
	// TestStoreAcceptance, in a process of its own. Once the run has told its
	// prefix, nothing reads that stderr, as when a hangup has ended go test.
	// The clearing writes to it all the same, and has to finish.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	run := "-test.run=^TestStoreAcceptanceRunClearsWithItsStderrClosed$"
	child := exec.CommandContext(ctx, os.Args[0], run, "-store-acceptance-stderr-closed") //nolint:gosec // Relaunch this test binary with fixed arguments.
	var stdout lockedBuffer
	child.Stdout = &stdout
	stderr, err := child.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	told, err := bufio.NewReader(stderr).ReadString('\n')
	if err != nil || !strings.HasPrefix(told, "store acceptance: the run's prefix is ") {
		t.Errorf("the run's first line on stderr: %q, %v", told, err)
	}
	if err := stderr.Close(); err != nil {
		t.Error(err)
	}
	if _, err := io.WriteString(stdin, "nothing reads the run's stderr now\n"); err != nil {
		t.Error(err)
	}
	_ = stdin.Close()
	if err := child.Wait(); err != nil || !strings.Contains(stdout.String(), "the run cleared its prefix with its stderr closed") {
		t.Fatalf("the run ended with %v; it has to clear its prefix and end well. Its output:\n%s", err, stdout.String())
	}
}

// runWithStderrClosed is the run that TestStoreAcceptanceRunClearsWithItsStderrClosed
// starts.
func runWithStderrClosed(t *testing.T) {
	fake := newAcceptanceFake()
	store := &stderrClosedStore{fakeTimedStore: fake.store, fails: acceptanceClearRounds + 1}
	run := NewStoreAcceptance(store, nil, fake.clock())
	log := &stderrWrites{}
	result := run.Run(t.Context(), log)
	for _, check := range result.Checks {
		if check.Err != nil {
			t.Errorf("%s: %v", check.Name, check.Err)
		}
	}
	if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 {
		t.Errorf("clearing %v, listing %v, left %q", result.Clear, result.Listing, result.Left)
	}
	if left := underPrefix(fake, run); len(left) != 0 {
		t.Errorf("the store holds %q", left)
	}
	// The first Clear's failure and the last line went to the closed stderr.
	log.mu.Lock()
	failed := log.failed
	log.mu.Unlock()
	if len(failed) != 2 || !errors.Is(failed[0], syscall.EPIPE) || !errors.Is(failed[1], syscall.EPIPE) {
		t.Errorf("the writes to the closed stderr returned %v; the clearing's two have to fail with EPIPE", failed)
	}
	fmt.Printf("store acceptance: %d writes to stderr failed, and the run cleared its prefix with its stderr closed\n", len(failed))
}

func TestStoreAcceptanceRunClearsWhenARaceWriterPanics(t *testing.T) {
	// The fourteenth write of the mark is the first of the rounds of two
	// writes at once, made from a writer's own goroutine. The panic reaches
	// the caller from the run's goroutine, after the clearing.
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	var markWrites atomic.Int64
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if strings.Contains(name, "/mark-conditions/") && !strings.Contains(name, "/plain/") && markWrites.Add(1) == 14 {
			panic("a defect in a race writer's path")
		}
		return condition, nil
	}
	run := NewStoreAcceptance(store, nil, fake.clock())
	var log lockedBuffer
	recovered := func() (value any) {
		defer func() { value = recover() }()
		run.Run(t.Context(), &log)
		return nil
	}()
	if text, _ := recovered.(string); !strings.Contains(text, "'s write of the mark panicked: a defect in a race writer's path") {
		t.Fatalf("the panic reached the caller as %v; it had to come from a race writer's goroutine", recovered)
	}
	if left := underPrefix(fake, run); len(left) != 0 {
		t.Errorf("after a race writer's panic the store holds %q", left)
	}
	if !strings.Contains(log.String(), "nothing is left under "+run.Prefix()) {
		t.Errorf("the log: %s", log.String())
	}
}

// lateStore is the fake store whose write of one name is not answered (its
// caller stops waiting at its deadline) and lands 20 seconds later.
type lateStore struct {
	*fakeTimedStore
	fake   *acceptanceFake
	suffix string
	landed bool
}

func (s *lateStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	if strings.HasSuffix(name, s.suffix) && !s.landed {
		s.landed = true
		s.fake.later(name, 20*time.Second)
		return TimedObject{}, context.DeadlineExceeded
	}
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func TestStoreAcceptanceRunClearsAWriteThatLandsLate(t *testing.T) {
	fake := newAcceptanceFake()
	late := "listing-behind-a-name/batch_00000000000000000000000000000000.json"
	store := &lateStore{fakeTimedStore: fake.store, fake: fake, suffix: late}
	run := NewStoreAcceptance(store, nil, fake.clock())
	var log lockedBuffer
	result := run.Run(t.Context(), &log)
	if !store.landed || result.Checks[4].Err == nil {
		t.Fatalf("the late write was not made: %v", result.Checks[4].Err)
	}
	if result.Clear != nil || result.Listing != nil || len(result.Left) != 0 {
		t.Errorf("clearing %v, listing %v, left %q", result.Clear, result.Listing, result.Left)
	}
	// Whatever was still to land has landed by now.
	if err := fake.clock().Sleep(t.Context(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if left := underPrefix(fake, run); len(left) != 0 {
		t.Errorf("a write that landed after the run's last listing is left: %q", left)
	}
	removed := false
	for _, removal := range fake.store.deletes {
		removed = removed || strings.HasPrefix(removal, run.Prefix()+late+"@")
	}
	if !removed {
		t.Error("the late write was never removed")
	}
}

// slowStore is the fake store whose every call takes 29 seconds of the
// bubble's time, a second short of a call's limit, and whose writes take the
// bubble's time.
type slowStore struct {
	*fakeTimedStore
}

func (s *slowStore) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(29 * time.Second):
		s.mu.Lock()
		s.now = time.Now()
		s.mu.Unlock()
		return nil
	}
}

func (s *slowStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if err := s.wait(ctx); err != nil {
		return StoredObject{}, err
	}
	return s.fakeTimedStore.Get(ctx, name)
}

func (s *slowStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	if err := s.wait(ctx); err != nil {
		return StoredObject{}, err
	}
	return s.fakeTimedStore.Put(ctx, name, data, condition)
}

func (s *slowStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	if err := s.wait(ctx); err != nil {
		return TimedObject{}, err
	}
	return s.fakeTimedStore.PutTimed(ctx, name, data, condition)
}

func (s *slowStore) Delete(ctx context.Context, name string, generation int64) error {
	if err := s.wait(ctx); err != nil {
		return err
	}
	return s.fakeTimedStore.Delete(ctx, name, generation)
}

func (s *slowStore) List(ctx context.Context, prefix string, limit int, token string) ([]ObjectMeta, string, error) {
	if err := s.wait(ctx); err != nil {
		return nil, "", err
	}
	return s.fakeTimedStore.List(ctx, prefix, limit, token)
}

func (s *slowStore) ListTimed(ctx context.Context, prefix string, limit int, token string) ([]TimedObject, string, error) {
	if err := s.wait(ctx); err != nil {
		return nil, "", err
	}
	return s.fakeTimedStore.ListTimed(ctx, prefix, limit, token)
}

func (s *slowStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if err := s.wait(ctx); err != nil {
		return nil, false, err
	}
	return s.fakeTimedStore.ListAfter(ctx, prefix, after, limit)
}

func TestStoreAcceptanceRunKeepsToItsBudgets(t *testing.T) {
	// A run takes at most its two budgets together, on a store whose calls
	// of one kind never answer and on one whose every call is slow: a test
	// binary whose -timeout StoreAcceptanceFits accepted is not stopped by
	// it part of the way. Time here is the bubble's.
	//
	// The first watch on signals starts the watcher of the process, which
	// has to start outside the bubble.
	_, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	stop()
	budget := StoreAcceptanceChecksFor + StoreAcceptanceClearFor
	stores := map[string]func() TimedStore{"every call slow": func() TimedStore { return &slowStore{newFakeTimedStore()} }}
	for _, call := range []string{"Get", "Put", "PutTimed", "Delete", "List", "ListTimed", "ListAfter"} {
		stores["never answers: "+call] = func() TimedStore { return &hangingStore{fakeTimedStore: newFakeTimedStore(), call: call} }
	}
	for name, newStore := range stores {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := newStore()
				run := NewStoreAcceptance(store, nil, RealStoreAcceptanceClock())
				began := time.Now()
				result := run.Run(context.Background(), io.Discard)
				if took := time.Since(began); took > budget {
					t.Errorf("the run took %v; its budgets are %v together", took, budget)
				}
				if len(result.Checks) != len(acceptancePlan) {
					t.Errorf("%d results", len(result.Checks))
				}
			})
		})
	}
}

func TestStoreAcceptanceRaceRoundsTurnedAwaySayNothing(t *testing.T) {
	// A store that turns away every write of the mark whose condition is not
	// the present generation, before looking at it: the late writer of each
	// round never reaches the condition. Such rounds conclude nothing; the
	// rounds are not a failure, the run notes it, and the acknowledged
	// writes are still checked.
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	run := NewStoreAcceptance(store, nil, fake.clock())
	ctx := t.Context()
	markDir := run.Prefix() + "race/"
	first, second := run.writer("the first instance"), run.writer("the second instance")
	mark := markDir + first.marks.workerID + ".json"
	written, _, err := first.write(ctx, mark)
	if err != nil {
		t.Fatal(err)
	}
	var turnedAway atomic.Int64
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if present, _ := fake.store.object(name); name == mark && condition.Generation != present.generation {
			turnedAway.Add(1)
			return condition, ErrThrottled
		}
		return condition, nil
	}
	if err := run.raceMarks(ctx, markDir, mark, first, second, written); err != nil {
		t.Fatal(err)
	}
	// Each try of the first kind turns away the second instance's write, and
	// each try of the second kind both new instances' create-only writes.
	notes := run.Notes()
	if turnedAway.Load() != acceptanceRaceTries+2*acceptanceOneGenerationTries || len(notes) != 2 ||
		!strings.Contains(notes[0], fmt.Sprintf("0 of %d rounds of two writes at the same moment", acceptanceRaceRounds)) ||
		!strings.Contains(notes[1], fmt.Sprintf("0 of %d rounds of two writes against one generation", acceptanceOneGenerationRounds)) {
		t.Errorf("%d writes turned away; notes %q", turnedAway.Load(), notes)
	}
	if first.last == written.Generation {
		t.Error("the first instance's writes were not made")
	}
}

// laxStore is the fake store whose condition also lets a write through
// against the generation the last write replaced: when two writes against
// one generation arrive together, both are acknowledged.
type laxStore struct {
	*fakeTimedStore
	lax      sync.Mutex
	replaced map[string]int64
}

func (s *laxStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	written, err := s.PutTimed(ctx, name, data, condition)
	if err != nil {
		return StoredObject{}, err
	}
	return StoredObject{Name: name, Data: data, Generation: written.Generation}, nil
}

func (s *laxStore) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	s.lax.Lock()
	defer s.lax.Unlock()
	present, _ := s.object(name)
	if condition.Generation != 0 && condition.Generation == s.replaced[name] {
		condition.Generation = present.generation
	}
	written, err := s.fakeTimedStore.PutTimed(ctx, name, data, condition)
	if err == nil {
		s.replaced[name] = present.generation
	}
	return written, err
}

func TestStoreAcceptanceRoundsFromOneGenerationAcknowledgeOne(t *testing.T) {
	// Two new instances write against one generation at the same moment:
	// exactly one write is acknowledged, every round.
	setUp := func(store TimedStore, fake *acceptanceFake) (*StoreAcceptance, string, string, *acceptanceRace) {
		run := NewStoreAcceptance(store, nil, fake.clock())
		markDir := run.Prefix() + "race/"
		first := run.writer("the first instance")
		mark := markDir + first.marks.workerID + ".json"
		written, _, err := first.write(t.Context(), mark)
		if err != nil {
			t.Fatal(err)
		}
		return run, markDir, mark, &acceptanceRace{acknowledged: map[int64]string{}, last: []TimedObject{written}}
	}
	fake := newAcceptanceFake()
	run, markDir, mark, race := setUp(fake.store, fake)
	if err := run.raceFromOneGeneration(t.Context(), markDir, mark, race); err != nil {
		t.Fatal(err)
	}
	if notes := run.Notes(); len(notes) != 0 || len(race.acknowledged) != acceptanceOneGenerationRounds {
		t.Errorf("%d writes acknowledged in %d rounds (exactly one a round); notes %q", len(race.acknowledged), acceptanceOneGenerationRounds, notes)
	}
	if err := run.raceLeft(t.Context(), markDir, mark, race); err != nil {
		t.Error(err)
	}

	// A store whose condition still lets a write through against the
	// generation that was replaced a moment ago: both writes against one
	// generation are acknowledged, and the rounds have to say so.
	fake = newAcceptanceFake()
	run, markDir, mark, race = setUp(&laxStore{fakeTimedStore: fake.store, replaced: map[string]int64{}}, fake)
	err := run.raceFromOneGeneration(t.Context(), markDir, mark, race)
	if err == nil || !strings.Contains(err.Error(), "2 of the two writes were acknowledged") {
		t.Errorf("rounds against a store that acknowledges both writes against one generation: %v", err)
	}
}

func TestStoreAcceptanceRoundsFromOneGenerationRefuseCreateOnlyWrites(t *testing.T) {
	// A store that lets a create-only write of the mark through while the
	// mark is there: a new instance's first write is acknowledged, and the
	// rounds have to say so.
	fake := newAcceptanceFake()
	store := &alteredStore{fakeTimedStore: fake.store}
	run := NewStoreAcceptance(store, nil, fake.clock())
	markDir := run.Prefix() + "race/"
	first := run.writer("the first instance")
	mark := markDir + first.marks.workerID + ".json"
	written, _, err := first.write(t.Context(), mark)
	if err != nil {
		t.Fatal(err)
	}
	store.condition = func(name string, condition PutCondition) (PutCondition, error) {
		if present, ok := fake.store.object(name); ok && condition.Generation == 0 {
			condition.Generation = present.generation
		}
		return condition, nil
	}
	race := &acceptanceRace{acknowledged: map[int64]string{}, last: []TimedObject{written}}
	err = run.raceFromOneGeneration(t.Context(), markDir, mark, race)
	if err == nil || !strings.Contains(err.Error(), "create-only write was acknowledged") {
		t.Errorf("rounds against a store that lets a create-only write through ended with %v; they have to say so", err)
	}
}

// serialMarkReads keeps the fake's beforeGet hook and the read it precedes
// together. Otherwise the second hook can change the mark before either
// read has seen it. The two writers still race after both reads return.
type serialMarkReads struct {
	TimedStore
	reads sync.Mutex
}

func (s *serialMarkReads) Get(ctx context.Context, name string) (StoredObject, error) {
	s.reads.Lock()
	defer s.reads.Unlock()
	return s.TimedStore.Get(ctx, name)
}

func TestStoreAcceptanceRoundsFromOneGenerationReadOneGeneration(t *testing.T) {
	// A store whose mark changes between the two reads of a round, though no
	// write of the round may change it: the two instances read two
	// generations, and the round fails, whether the write against the older
	// one is refused (412) or answered 409, which the rounds otherwise take
	// for a refusal.
	for _, conflict := range []bool{false, true} {
		t.Run(fmt.Sprintf("the write that lost answered 409: %v", conflict), func(t *testing.T) {
			fake := newAcceptanceFake()
			store := &alteredStore{fakeTimedStore: fake.store}
			run := NewStoreAcceptance(&serialMarkReads{TimedStore: store}, nil, fake.clock())
			markDir := run.Prefix() + "race/"
			first := run.writer("the first instance")
			mark := markDir + first.marks.workerID + ".json"
			written, _, err := first.write(t.Context(), mark)
			if err != nil {
				t.Fatal(err)
			}
			var reads atomic.Int64
			fake.store.beforeGet = func(_ context.Context, name string) error {
				if reads.Add(1) == 2 {
					fake.store.plant(name, 0)
				}
				return nil
			}
			store.condition = func(name string, condition PutCondition) (PutCondition, error) {
				if present, _ := fake.store.object(name); conflict && condition.Generation != 0 && condition.Generation != present.generation {
					return condition, errors.New(`batch gcs put status 409: {"error":{"code":409}}`)
				}
				return condition, nil
			}
			race := &acceptanceRace{acknowledged: map[int64]string{}, last: []TimedObject{written}}
			err = run.raceFromOneGeneration(t.Context(), markDir, mark, race)
			if err == nil || !strings.Contains(err.Error(), "the two instances read generations") {
				t.Errorf("rounds whose instances read two generations ended with %v; they have to fail", err)
			}
		})
	}
}

func TestStoreAcceptanceRaceWriteAnsweredNeitherWayIsCheckedAsFarAsItWent(t *testing.T) {
	// A write of a round that ends at a write the store answered neither way
	// still has to have made the calls the design has it make, up to that
	// one; and the call it ended at has to be that write.
	conflict := errors.New(`batch gcs put status 409: {"error":{"code":409}}`)
	unavailable := errors.New(`batch gcs put status 503: {"error":{"code":503}}`)
	readUnavailable := errors.New(`batch gcs get status 503: {"error":{"code":503}}`)
	failed := func(condition int64, err error) acceptanceStep {
		return acceptanceStep{write: true, condition: condition, outcome: "failed: " + err.Error()}
	}
	for _, tc := range []struct {
		name      string
		steps     []acceptanceStep
		err       error
		undecided bool
		ok        bool
	}{
		{"a create-only write answered 409", []acceptanceStep{failed(0, conflict)}, conflict, true, true},
		{"the one more write answered 503", []acceptanceStep{stepRefused(0), stepRead(7), failed(7, unavailable)}, unavailable, true, true},
		{"the one more write answered 409, where it is not taken as answered neither way",
			[]acceptanceStep{stepRefused(0), stepRead(7), failed(7, conflict)}, conflict, false, false},
		{"a read answered 503", []acceptanceStep{stepRefused(0), {outcome: "failed: " + readUnavailable.Error()}}, readUnavailable, true, false},
		{"a write that began with another condition", []acceptanceStep{failed(5, conflict)}, conflict, true, false},
		{"one more write against what the read did not find", []acceptanceStep{stepRefused(0), stepRead(7), failed(8, conflict)}, conflict, true, false},
		{"a write that returned 409 after its one more write was acknowledged",
			[]acceptanceStep{stepRefused(0), stepRead(7), stepWrote(7, 9)}, conflict, true, false},
		{"a write that returned 409 after its one more write was answered 503",
			[]acceptanceStep{stepRefused(0), stepRead(7), failed(7, unavailable)}, conflict, true, false},
	} {
		err := raceWriteAsDesigned("the instance", 0, acceptanceRaceWrite{steps: tc.steps, err: tc.err}, tc.undecided)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
