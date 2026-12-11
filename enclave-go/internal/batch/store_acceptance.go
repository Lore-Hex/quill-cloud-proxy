//go:build storeacceptance

package batch

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The store's acceptance test (rollout plan, stage 2a: "Before the next
// stage, once"; design, "When an epoch counts as lost", the paragraph on
// what the rule needs from the store). The loss rule, the holder marks and
// the two walks take five things from the store, and each check below takes
// one of them to the store it is given:
//
//   - the time of a write: the time the store recorded for exactly the
//     generation written;
//   - the times in a listing: each entry's generation and that time;
//   - a listing that follows a write sees it;
//   - the conditions of a mark's rewrite: create-only the first time, then
//     conditioned on the generation of the instance's own last write, and
//     when that condition fails, a read of the present generation and one
//     more write against it;
//   - a listing in the order of the names that begins behind a given name.
//
// The checks go through the adapter's own methods and, where the gateway
// has code that uses them, through that code: writeMark for the marks,
// listMarks for a prefix of marks, heldWalk for the walks. They write, read
// and list only under a prefix of their own, which no task of the gateway
// lists, and Clear removes everything under it. Run is a whole run: the
// checks within one budget and, however they end, the clearing within
// another; StoreAcceptanceFits says whether a test binary's deadline leaves
// room for both.
//
// This file is compiled only with the build tag storeacceptance. No image of
// the gateway is built with that tag, and no ordinary test run sets it.

// StoreAcceptancePrefix is the part of the bucket the acceptance test uses.
// Each run takes a prefix of its own below it.
const StoreAcceptancePrefix = "trustedrouter-store-acceptance/v1/"

const (
	// StoreAcceptanceChecksFor bounds the five checks together.
	StoreAcceptanceChecksFor = 8 * time.Minute
	// StoreAcceptanceClearFor bounds what follows them, however they ended:
	// Clear, the wait for a write that may still land, Clear again and the
	// last listing.
	StoreAcceptanceClearFor = 3 * time.Minute
	// StoreAcceptanceTimeout is the least -timeout a test binary needs for one
	// run: both budgets and a minute to spare. A binary that reaches its
	// -timeout stops at once, without Clear, and leaves objects under the
	// run's prefix; StoreAcceptanceFits refuses a run that would not fit.
	StoreAcceptanceTimeout = StoreAcceptanceChecksFor + StoreAcceptanceClearFor + time.Minute
)

const (
	// acceptanceCallLimit bounds every call to the store that a check makes
	// itself. A mark write keeps its own bound, heldMarkWriteLimit, as it
	// does in the gateway, and so do the marks' listings (heldMarkListLimit).
	acceptanceCallLimit = 30 * time.Second
	// acceptanceGap is the time between two writes whose times are compared.
	acceptanceGap = 2 * time.Second
	// acceptanceTimeSlack is how far the difference of two of the store's
	// times may lie outside what the instance's clock measured around the
	// two writes. The store keeps milliseconds.
	acceptanceTimeSlack = time.Second
	// acceptanceClockSlack is how far a write's time may lie before its
	// sending or after its answer by the instance's clock: the difference
	// of the two clocks.
	acceptanceClockSlack = 2 * time.Minute
	// acceptanceSameName is the pause before an object that was just written
	// is written again. Cloud Storage takes about one change of an object a
	// second; quicker ones can be turned away, which would say nothing about
	// the properties checked here.
	acceptanceSameName = 1500 * time.Millisecond
	// acceptanceListPages bounds every listing a check reads to its end.
	acceptanceListPages = 64
	// acceptanceListed is how many objects the listing check writes.
	acceptanceListed = 7
	// acceptanceFollowed is how many objects the follow check writes.
	acceptanceFollowed = 5
	// acceptanceRaceRounds is how many times two instances write the same
	// mark at the same moment; acceptanceRaceTries bounds the rounds tried
	// when the store turns a write away as too quick.
	acceptanceRaceRounds = 8
	acceptanceRaceTries  = 2 * acceptanceRaceRounds
	// acceptanceOneGenerationRounds is how many times two new instances
	// write the mark against one generation at the same moment;
	// acceptanceOneGenerationTries bounds the rounds tried.
	acceptanceOneGenerationRounds = 4
	acceptanceOneGenerationTries  = 2 * acceptanceOneGenerationRounds
	// acceptanceWalkRun is how many objects a run of a walk finishes before
	// it stops in the walk check.
	acceptanceWalkRun = 4
	// acceptanceClearRounds bounds how often Clear lists and removes.
	acceptanceClearRounds = 5
)

// StoreAcceptanceClock is the instance's clock as the checks read it: Now
// for the moments around each call, and Sleep to let time pass.
type StoreAcceptanceClock struct {
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
}

// RealStoreAcceptanceClock is the wall clock, for the real store.
func RealStoreAcceptanceClock() StoreAcceptanceClock {
	return StoreAcceptanceClock{
		Now: time.Now,
		Sleep: func(ctx context.Context, d time.Duration) error {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		},
	}
}

// StoreAcceptanceCheck is one property of the store and the way to check
// it. Each check works under a part of the run's prefix of its own, so a
// check that fails leaves the others as they were.
type StoreAcceptanceCheck struct {
	Name string
	Run  func(ctx context.Context) error
}

// StoreAcceptance is one run of the acceptance test against one store.
type StoreAcceptance struct {
	store TimedStore
	// other is the same store through an adapter of its own, as another
	// instance has it: a listing that follows a write is listed through it.
	other  TimedStore
	prefix string
	clock  StoreAcceptanceClock
	notes  *acceptanceNotes
}

// NewStoreAcceptance begins a run under a new prefix of its own: below
// StoreAcceptancePrefix, the time by the instance's clock and a random
// suffix. other is the same store through an adapter of its own (its own
// client and connections), as another instance would reach it; nil means
// store itself. Every call of the run to either passes a fence that refuses
// any name and any prefix outside the run's.
func NewStoreAcceptance(store, other TimedStore, clock StoreAcceptanceClock) *StoreAcceptance {
	if other == nil {
		other = store
	}
	prefix := StoreAcceptancePrefix + clock.Now().UTC().Format("20060102T150405Z") + "-" + randomID("", 8) + "/"
	return &StoreAcceptance{
		store:  acceptanceFence{store: store, prefix: prefix},
		other:  acceptanceFence{store: other, prefix: prefix},
		prefix: prefix, clock: clock, notes: &acceptanceNotes{},
	}
}

// Prefix is the run's prefix.
func (a *StoreAcceptance) Prefix() string { return a.prefix }

// StoreAcceptanceFits reports whether a run fits before the test binary's
// deadline, as testing.T's Deadline gives it (hasDeadline false: there is
// none): StoreAcceptanceTimeout has to be left, give or take the second that
// may have passed between the binary's start and the test's. A run that does
// not fit must not begin: the binary would stop at its -timeout part of the
// way, without clearing what the run wrote. The refusal advises -timeout
// 15m, which leaves room to spare.
func StoreAcceptanceFits(now, deadline time.Time, hasDeadline bool) error {
	if !hasDeadline {
		return nil
	}
	if left := deadline.Sub(now); left+time.Second < StoreAcceptanceTimeout {
		return fmt.Errorf("the test binary's -timeout leaves %v and a run needs %v: run it alone with -timeout %v "+
			"(go test -run '^TestStoreAcceptance$' -timeout %v, or -test.timeout=%v for a built binary)",
			left.Round(time.Second), StoreAcceptanceTimeout, storeAcceptanceAdvisedTimeout, storeAcceptanceAdvisedTimeout, storeAcceptanceAdvisedTimeout)
	}
	return nil
}

// storeAcceptanceAdvisedTimeout is the -timeout the refusal advises.
const storeAcceptanceAdvisedTimeout = 15 * time.Minute

// StoreAcceptanceResult is what one run found.
type StoreAcceptanceResult struct {
	// Checks are the checks' results, in order. A check that did not begin
	// because the run was stopped has the stop as its error.
	Checks []StoreAcceptanceCheckResult
	// Notes are what the checks could not conclude, as they said it.
	Notes []string
	// Clear is the error of clearing the prefix, Left what the last listing
	// of the prefix found there, and Listing that listing's error.
	Clear   error
	Left    []string
	Listing error
}

// StoreAcceptanceCheckResult is one check's result.
type StoreAcceptanceCheckResult struct {
	Name string
	Err  error
}

// Run runs the five checks within StoreAcceptanceChecksFor, and then,
// however they ended (also when one panics, or when the process is asked to
// stop), clears the run's prefix within StoreAcceptanceClearFor and lists it
// a last time. So a run takes at most the two budgets together.
//
// The run's prefix goes to log before anything is written, and so does each
// note as it is made: log is meant to be the test binary's stderr, which
// keeps them however the binary ends and whatever its flags. An interrupt,
// a termination or a hangup (SIGINT, SIGTERM, SIGHUP: Ctrl-C, a cancelled
// job, a closed terminal or a dropped session) ends the checks, not the
// process, and the three stay caught until the prefix is cleared. SIGQUIT is
// left alone, so that Ctrl-\ still gives its stack dump: go test sends it
// only when a binary outlives its -timeout by a minute, which
// StoreAcceptanceFits rules out.
//
// SIGPIPE is caught for the whole run too. go test can read the binary's
// stderr through a pipe, and a hangup or a termination can end go test while
// the binary goes on: a write to log would then end the binary on the spot,
// part of the way through the clearing. Caught, the signal only makes such a
// write fail. When the run ends, signal.Stop gives SIGPIPE back its default
// (signal.Ignore would serve during the run, but signal.Reset does not undo
// it).
func (a *StoreAcceptance) Run(ctx context.Context, log io.Writer) (result StoreAcceptanceResult) {
	pipes := make(chan os.Signal, 1)
	signal.Notify(pipes, syscall.SIGPIPE)
	defer signal.Stop(pipes)
	if log == nil {
		log = io.Discard
	}
	fmt.Fprintf(log, "store acceptance: the run's prefix is %s\n", a.prefix)
	if a.notes == nil {
		a.notes = &acceptanceNotes{}
	}
	a.notes.mu.Lock()
	a.notes.log = log
	a.notes.mu.Unlock()
	signals, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	defer func() {
		clearCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), StoreAcceptanceClearFor)
		defer cancel()
		result.Clear, result.Left, result.Listing = a.clearAndConfirm(clearCtx, log)
		result.Notes = a.Notes()
		switch {
		case result.Listing != nil:
			fmt.Fprintf(log, "store acceptance: the last listing of %s failed, so what is left there is not known: %v\n", a.prefix, result.Listing)
		case len(result.Left) > 0:
			fmt.Fprintf(log, "store acceptance: %d objects are left under %s\n", len(result.Left), a.prefix)
		default:
			fmt.Fprintf(log, "store acceptance: nothing is left under %s\n", a.prefix)
		}
	}()
	checksCtx, cancel := context.WithTimeout(signals, StoreAcceptanceChecksFor)
	defer cancel()
	for _, check := range a.Checks() {
		if err := checksCtx.Err(); err != nil {
			result.Checks = append(result.Checks, StoreAcceptanceCheckResult{
				Name: check.Name, Err: fmt.Errorf("not begun: the run was stopped: %w", err),
			})
			continue
		}
		result.Checks = append(result.Checks, StoreAcceptanceCheckResult{Name: check.Name, Err: check.Run(checksCtx)})
	}
	return result
}

// Notes are what the checks could not conclude, as they said it.
func (a *StoreAcceptance) Notes() []string {
	if a.notes == nil {
		return nil
	}
	a.notes.mu.Lock()
	defer a.notes.mu.Unlock()
	return append([]string(nil), a.notes.notes...)
}

// acceptanceNotes keeps what the checks could not conclude, and passes it on
// to the run's log as it is said.
type acceptanceNotes struct {
	mu    sync.Mutex
	log   io.Writer
	notes []string
}

func (a *StoreAcceptance) note(format string, args ...any) {
	if a.notes == nil {
		return
	}
	text := fmt.Sprintf(format, args...)
	a.notes.mu.Lock()
	defer a.notes.mu.Unlock()
	a.notes.notes = append(a.notes.notes, text)
	if a.notes.log != nil {
		fmt.Fprintf(a.notes.log, "store acceptance: note: %s\n", text)
	}
}

// as is the run with its calls going to store instead.
func (a *StoreAcceptance) as(store TimedStore) *StoreAcceptance {
	view := *a
	view.store = store
	return &view
}

// Checks are the five checks, in the order of the rollout plan.
func (a *StoreAcceptance) Checks() []StoreAcceptanceCheck {
	return []StoreAcceptanceCheck{
		{Name: "the time of a write", Run: a.checkWriteTime},
		{Name: "the times in a listing", Run: a.checkListingTimes},
		{Name: "a listing that follows a write", Run: a.checkListingFollowsWrite},
		{Name: "the conditions of a mark's rewrite", Run: a.checkMarkConditions},
		{Name: "a listing that begins behind a name", Run: a.checkListingBehindAName},
	}
}

// ownPrefix refuses a run whose prefix is not one of its own below
// StoreAcceptancePrefix: Clear removes everything under the prefix.
func (a *StoreAcceptance) ownPrefix() error {
	rest, ok := strings.CutPrefix(a.prefix, StoreAcceptancePrefix)
	if !ok || len(rest) < 2 || !strings.HasSuffix(rest, "/") || strings.Count(rest, "/") != 1 {
		return fmt.Errorf("store acceptance: %q is not a run's own prefix below %s", a.prefix, StoreAcceptancePrefix)
	}
	return nil
}

// Clear removes everything under the run's prefix. It lists the prefix to
// its end and removes each object at the generation it was listed at, and
// does that again until a listing finds nothing. It goes by the listing, not
// by what the checks remember writing, so it also removes an object whose
// write was never answered. A removal refused because the object was
// written again after the listing is left to the next round, and so is one
// turned away because the object changed less than a second ago: rounds are
// acceptanceSameName apart.
func (a *StoreAcceptance) Clear(ctx context.Context) error {
	if err := a.ownPrefix(); err != nil {
		return err
	}
	var failures []error
	for round := 0; ; round++ {
		objects, err := a.listPlain(ctx, a.prefix)
		switch {
		case err != nil:
			failures = append(failures, err)
		case len(objects) == 0:
			return nil
		}
		if round == acceptanceClearRounds || ctx.Err() != nil {
			break
		}
		for _, object := range objects {
			err := a.remove(ctx, object.Name, object.Generation)
			if err != nil && !errors.Is(err, ErrPrecondition) {
				failures = append(failures, fmt.Errorf("the removal of %s: %w", object.Name, err))
			}
		}
		if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
			failures = append(failures, err)
			break
		}
	}
	failures = append(failures, fmt.Errorf("objects may be left under %s after %d rounds", a.prefix, acceptanceClearRounds))
	return errors.Join(failures...)
}

// clearAndConfirm is what a run does after its checks, within the context's
// time: Clear; then a wait of one call's limit, so that a write the run
// stopped waiting for and that the store still applies has landed; Clear
// again; and the last listing. Clear's error is the second one's; the
// first's goes to log.
func (a *StoreAcceptance) clearAndConfirm(ctx context.Context, log io.Writer) (cleared error, left []string, listing error) {
	if err := a.Clear(ctx); err != nil {
		fmt.Fprintf(log, "store acceptance: the first clearing of %s: %v\n", a.prefix, err)
	}
	if err := a.clock.Sleep(ctx, acceptanceCallLimit); err != nil {
		fmt.Fprintf(log, "store acceptance: the wait for late writes under %s: %v\n", a.prefix, err)
	}
	cleared = a.Clear(ctx)
	left, listing = a.Remaining(ctx)
	return cleared, left, listing
}

// Remaining lists the run's prefix to its end and returns the names there.
// They are the live objects. Nothing live is nothing left only while the
// bucket keeps no noncurrent versions and no soft-deleted objects, as
// tools/provision-gcp-batch-resources.sh sets it up (--no-versioning,
// --clear-soft-delete).
func (a *StoreAcceptance) Remaining(ctx context.Context) ([]string, error) {
	if err := a.ownPrefix(); err != nil {
		return nil, err
	}
	objects, err := a.listPlain(ctx, a.prefix)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(objects))
	for _, object := range objects {
		names = append(names, object.Name)
	}
	return names, nil
}

// The time of a write. The answer to a write carries the generation written
// and the store's time for it, and a listing shows that generation with that
// time. A rewrite's time is its own: it lies behind the first write's by the
// time that passed between the two, as the instance's clock measured it.
func (a *StoreAcceptance) checkWriteTime(ctx context.Context) error {
	if err := a.ownPrefix(); err != nil {
		return err
	}
	dir := a.prefix + "write-time/"
	name := dir + "object.json"
	first, err := a.put(ctx, name, []byte(`{"n":1}`), 0)
	if err != nil {
		return fmt.Errorf("the first write, create-only: %w", err)
	}
	if err := recordedWhileSent(first); err != nil {
		return err
	}
	if err := a.listedAs(ctx, dir, map[string]TimedObject{name: first.TimedObject}, "after the first write"); err != nil {
		return err
	}
	if err := a.readAt(ctx, name, first.Generation); err != nil {
		return err
	}
	if err := a.clock.Sleep(ctx, acceptanceGap); err != nil {
		return err
	}
	second, err := a.put(ctx, name, []byte(`{"n":2}`), first.Generation)
	if err != nil {
		return fmt.Errorf("the rewrite against the first write's generation %d: %w", first.Generation, err)
	}
	if second.Generation == first.Generation {
		return fmt.Errorf("the rewrite was answered with the first write's generation %d", first.Generation)
	}
	if err := recordedWhileSent(second); err != nil {
		return err
	}
	low := second.sent.Sub(first.answered) - acceptanceTimeSlack
	high := second.answered.Sub(first.sent) + acceptanceTimeSlack
	if between := second.Stored.Sub(first.Stored); between < low || between > high {
		return fmt.Errorf("the rewrite (generation %d) has the time %s, %v after the first write's %s; "+
			"by the instance's clock it was sent %v to %v after the first: its time is not that of the generation written",
			second.Generation, acceptanceStamp(second.Stored), between, acceptanceStamp(first.Stored), low+acceptanceTimeSlack, high-acceptanceTimeSlack)
	}
	if err := a.listedAs(ctx, dir, map[string]TimedObject{name: second.TimedObject}, "after the rewrite"); err != nil {
		return err
	}
	return a.readAt(ctx, name, second.Generation)
}

// The times in a listing. Every entry carries its generation and the time of
// that generation, the same as the answers to the writes said, in pages of
// any size and in the marks' own reading of a prefix.
func (a *StoreAcceptance) checkListingTimes(ctx context.Context) error {
	if err := a.ownPrefix(); err != nil {
		return err
	}
	dir := a.prefix + "listing-times/"
	want := map[string]TimedObject{}
	for i := 0; i < acceptanceListed; i++ {
		name := fmt.Sprintf("%sobject-%02d.json", dir, i)
		written, err := a.put(ctx, name, format3.HolderMark(), 0)
		if err != nil {
			return fmt.Errorf("the write of %s: %w", name, err)
		}
		if err := recordedWhileSent(written); err != nil {
			return err
		}
		want[name] = written.TimedObject
	}
	// One is written again, so that a listing also has to show a generation
	// that is not an object's first.
	again := fmt.Sprintf("%sobject-%02d.json", dir, acceptanceListed/2)
	if err := a.clock.Sleep(ctx, acceptanceGap); err != nil {
		return err
	}
	rewritten, err := a.put(ctx, again, format3.HolderMark(), want[again].Generation)
	if err != nil {
		return fmt.Errorf("the rewrite of %s: %w", again, err)
	}
	want[again] = rewritten.TimedObject
	for _, page := range []int{1, 3, heldMarkListPageSize} {
		entries, err := a.listTimed(ctx, dir, page)
		if err != nil {
			return err
		}
		if err := acceptanceSameAs(fmt.Sprintf("a listing in pages of %d", page), entries, want); err != nil {
			return err
		}
	}
	// The marks' own reading of a prefix: pages of 1000 to the end, in at
	// most two minutes.
	entries, ok := a.marks(a.store).listMarks(ctx, dir)
	if !ok {
		return errors.New("the marks' reading of the prefix (listMarks) did not end")
	}
	return acceptanceSameAs("the marks' reading of the prefix (listMarks)", entries, want)
}

// A listing that follows a write sees it: the object after its first write,
// its new generation after a rewrite, and no object after a removal, in the
// timed listing the marks use and in the listing behind a name the walks
// use. The writes go through the run's store and the listings through the
// other adapter, so what is seen is what another instance would see.
func (a *StoreAcceptance) checkListingFollowsWrite(ctx context.Context) error {
	if err := a.ownPrefix(); err != nil {
		return err
	}
	dir := a.prefix + "listing-follows-write/"
	other := a.as(a.other)
	present := map[string]TimedObject{}
	for i := 0; i < acceptanceFollowed; i++ {
		name := fmt.Sprintf("%s%02d.json", dir, i)
		created, err := a.put(ctx, name, []byte(`{"n":1}`), 0)
		if err != nil {
			return fmt.Errorf("the write of %s: %w", name, err)
		}
		present[name] = created.TimedObject
		if err := other.seesAll(ctx, dir, present, "right after the write of "+name); err != nil {
			return err
		}
		if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
			return err
		}
		rewritten, err := a.put(ctx, name, []byte(`{"n":2}`), created.Generation)
		if err != nil {
			return fmt.Errorf("the rewrite of %s: %w", name, err)
		}
		present[name] = rewritten.TimedObject
		if err := other.seesAll(ctx, dir, present, "right after the rewrite of "+name); err != nil {
			return err
		}
	}
	gone := fmt.Sprintf("%s%02d.json", dir, 0)
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	if err := a.remove(ctx, gone, present[gone].Generation); err != nil {
		return fmt.Errorf("the removal of %s: %w", gone, err)
	}
	delete(present, gone)
	return other.seesAll(ctx, dir, present, "right after the removal of "+gone)
}

// The conditions of a mark's rewrite, through the marks' own write
// (writeMark) of two instances that write the same mark. Each instance
// remembers its own last write, as in the gateway. The steps each one sends
// are recorded and compared with what the design says they have to be.
func (a *StoreAcceptance) checkMarkConditions(ctx context.Context) error {
	if err := a.ownPrefix(); err != nil {
		return err
	}
	dir := a.prefix + "mark-conditions/"
	if err := a.checkPlainConditions(ctx, dir+"plain/marker.json"); err != nil {
		return err
	}

	// A mark of the shape the marks have, below the run's prefix.
	var epoch format3.EpochID
	if _, err := rand.Read(epoch[:]); err != nil {
		return err
	}
	markDir := dir + epoch.String() + "/"
	first, second := a.writer("the first instance"), a.writer("the second instance")
	mark := markDir + strings.TrimPrefix(holderMarkName(epoch, first.marks.workerID), epochMarksPrefix(epoch))

	// 1. The first write of a mark is create-only.
	a1, err := a.markStep(ctx, first, mark, nil, stepWrote(0, 0))
	if err != nil {
		return err
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: a1}, "after the first write of the mark"); err != nil {
		return err
	}

	// 2. Another instance's first write meets the mark: the create-only write
	// is refused, it reads the present generation and writes once more
	// against that.
	b1, err := a.markStep(ctx, second, mark, nil, stepRefused(0), stepRead(a1.Generation), stepWrote(a1.Generation, 0))
	if err != nil {
		return err
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: b1}, "after the second instance's write"); err != nil {
		return err
	}

	// 3. The first instance's rewrite is conditioned on its own last write,
	// which is no longer there: refused, a read, one more write.
	a2, err := a.markStep(ctx, first, mark, nil, stepRefused(a1.Generation), stepRead(b1.Generation), stepWrote(b1.Generation, 0))
	if err != nil {
		return err
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: a2}, "after a write against a generation that was gone"); err != nil {
		return err
	}

	// 4. Nobody wrote since: one write, against its own last generation.
	a3, err := a.markStep(ctx, first, mark, nil, stepWrote(a2.Generation, 0))
	if err != nil {
		return err
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: a3}, "after a write against its own last generation"); err != nil {
		return err
	}

	// 5. Another write lands between the read and the one more write: that
	// write is refused as well, and there is no third. The pause after the
	// other write keeps the store from turning the one more write away as
	// too quick instead of refusing it.
	var a4 TimedObject
	var a4Err error
	between := func() {
		a4, a4Err = a.markStep(ctx, first, mark, nil, stepWrote(a3.Generation, 0))
		if a4Err == nil {
			a4Err = a.clock.Sleep(ctx, acceptanceSameName)
		}
	}
	if _, err := a.markStep(ctx, second, mark, between, stepRefused(b1.Generation), stepRead(a3.Generation), stepRefused(a3.Generation)); err != nil {
		return err
	}
	if a4Err != nil {
		return fmt.Errorf("the write that landed between the second instance's read and its one more write: %w", a4Err)
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: a4}, "after a write that lost to another"); err != nil {
		return err
	}

	// 6. The instance whose write lost still has its own last write as the
	// condition of its next.
	b2, err := a.markStep(ctx, second, mark, nil, stepRefused(b1.Generation), stepRead(a4.Generation), stepWrote(a4.Generation, 0))
	if err != nil {
		return err
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: b2}, "after the write of the instance that had lost"); err != nil {
		return err
	}

	// 7. The mark is gone: the write against its own last generation is
	// refused, the read finds nothing, and the one more write is
	// create-only.
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	if err := a.remove(ctx, mark, b2.Generation); err != nil {
		return fmt.Errorf("the removal of the mark at its generation %d: %w", b2.Generation, err)
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{}, "after the removal of the mark"); err != nil {
		return err
	}
	a5, err := a.markStep(ctx, first, mark, nil, stepRefused(a4.Generation), stepReadNothing(), stepWrote(0, 0))
	if err != nil {
		return err
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: a5}, "after the mark was written anew"); err != nil {
		return err
	}

	// 8. Both instances at the same moment.
	if err := a.raceMarks(ctx, markDir, mark, first, second, a5); err != nil {
		return err
	}

	// 9. A mark is removed at the generation it was listed at, as the marks
	// remove old marks; a removal at another generation is refused.
	entries, err := a.listTimed(ctx, markDir, heldMarkListPageSize)
	if err != nil {
		return err
	}
	if len(entries) != 1 || entries[0].Name != mark {
		return fmt.Errorf("the mark's prefix shows %s; only the mark was written there", acceptanceDescribe(entries))
	}
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	if err := a.remove(ctx, mark, a1.Generation); !errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("a removal of the mark at generation %d, which it no longer has, gave %v; it has to be refused", a1.Generation, err)
	}
	if err := a.listedAs(ctx, markDir, map[string]TimedObject{mark: entries[0]}, "after a refused removal"); err != nil {
		return err
	}
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	if err := a.remove(ctx, mark, entries[0].Generation); err != nil {
		return fmt.Errorf("the removal of the mark at its listed generation %d: %w", entries[0].Generation, err)
	}
	return a.listedAs(ctx, markDir, map[string]TimedObject{}, "after the removal at the listed generation")
}

// checkPlainConditions checks the conditions of a write as the markers use
// them, which the marks' write takes for granted: create-only is refused
// where an object is, a write against a generation that is not the present
// one is refused, and one against the present generation is written.
func (a *StoreAcceptance) checkPlainConditions(ctx context.Context, name string) error {
	first, err := a.putPlain(ctx, name, []byte(`{"n":1}`), 0)
	if err != nil {
		return fmt.Errorf("a create-only write where nothing is: %w", err)
	}
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	if _, err := a.putPlain(ctx, name, []byte(`{"n":2}`), 0); !errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("a create-only write where an object is gave %v; it has to be refused", err)
	}
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	if _, err := a.putPlain(ctx, name, []byte(`{"n":2}`), first.Generation+1); !errors.Is(err, ErrPrecondition) {
		return fmt.Errorf("a write against generation %d, which is not the present one (%d), gave %v; it has to be refused",
			first.Generation+1, first.Generation, err)
	}
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	second, err := a.putPlain(ctx, name, []byte(`{"n":2}`), first.Generation)
	if err != nil {
		return fmt.Errorf("a write against the present generation %d: %w", first.Generation, err)
	}
	if second.Generation == first.Generation {
		return fmt.Errorf("a rewrite was answered with the generation it replaced, %d", first.Generation)
	}
	stored, err := a.get(ctx, name)
	if err != nil {
		return fmt.Errorf("a read after the rewrite: %w", err)
	}
	if stored.Generation != second.Generation || string(stored.Data) != `{"n":2}` {
		return fmt.Errorf("a read after the rewrite gave generation %d with %q; the rewrite was generation %d with %q",
			stored.Generation, stored.Data, second.Generation, `{"n":2}`)
	}
	return nil
}

// acceptanceRace is what the rounds of two writes at once have seen: every
// acknowledged generation, by whom, and the writes acknowledged by the latest
// round that acknowledged any (before any: the mark as the step before the
// rounds left it).
type acceptanceRace struct {
	acknowledged map[int64]string
	last         []TimedObject
}

// acknowledge records the acknowledged writes of one round. No two writes
// may be acknowledged as the same generation.
func (r *acceptanceRace) acknowledge(round int, writers []*acceptanceWriter, results []acceptanceRaceWrite) error {
	var won []TimedObject
	for i, result := range results {
		if result.err != nil {
			continue
		}
		if other, ok := r.acknowledged[result.written.Generation]; ok {
			return fmt.Errorf("round %d: %s's write and %s's were both acknowledged as generation %d",
				round, writers[i].name, other, result.written.Generation)
		}
		r.acknowledged[result.written.Generation] = writers[i].name
		won = append(won, result.written)
	}
	if len(won) > 0 {
		r.last = won
	}
	return nil
}

// raceMarks has two instances write the mark at the same moment, round after
// round, in two ways (raceTwoInstances, raceFromOneGeneration), and then
// checks that the mark is left at the generation of a write that the latest
// round with an acknowledged write acknowledged, with that write's time
// (before any such round: latest, the mark as the step before the rounds
// left it).
func (a *StoreAcceptance) raceMarks(ctx context.Context, markDir, mark string, first, second *acceptanceWriter, latest TimedObject) error {
	race := &acceptanceRace{acknowledged: map[int64]string{}, last: []TimedObject{latest}}
	if err := a.raceTwoInstances(ctx, mark, first, second, race); err != nil {
		return err
	}
	if err := a.raceFromOneGeneration(ctx, markDir, mark, race); err != nil {
		return err
	}
	return a.raceLeft(ctx, markDir, mark, race)
}

// raceLeft checks the mark after the rounds.
func (a *StoreAcceptance) raceLeft(ctx context.Context, markDir, mark string, race *acceptanceRace) error {
	entries, err := a.listTimed(ctx, markDir, heldMarkListPageSize)
	if err != nil {
		return err
	}
	if len(entries) == 1 && entries[0].Name == mark {
		for _, written := range race.last {
			if entries[0].Generation == written.Generation && entries[0].Stored.Equal(written.Stored) {
				return nil
			}
		}
	}
	return fmt.Errorf("after the rounds the mark's prefix shows %s; the write acknowledged last was %s",
		acceptanceDescribe(entries), acceptanceDescribe(race.last))
}

// writeTogether has the writers write the mark at the same moment, each from
// a goroutine of its own, and waits for all of them. A writer whose read has
// its answer pauses before its one more write (pause). With meet, it first
// waits until every other writer has read too, or has finished without a
// read: then no one more write is made before every read is answered.
//
// A panic in a writer's goroutine is caught there and, once every writer is
// done, raised again in the caller's goroutine, so that the run's own
// clearing still runs: a panic left in the writer's goroutine would end the
// process at once.
func (a *StoreAcceptance) writeTogether(ctx context.Context, mark string, writers []*acceptanceWriter, pause func(), meet bool) []acceptanceRaceWrite {
	results := make([]acceptanceRaceWrite, len(writers))
	panics := make([]any, len(writers))
	meeting := newAcceptanceMeeting(len(writers))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, writer := range writers {
		hook := pause
		if meet {
			hook = func() {
				meeting.arrive(i)
				meeting.wait(ctx)
				pause()
			}
		}
		writer.recorder.setBetween(hook)
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A writer that ends without a read holds no one up.
			defer meeting.arrive(i)
			defer func() {
				if r := recover(); r != nil {
					panics[i] = fmt.Sprintf("%s's write of the mark panicked: %v\n%s", writer.name, r, debug.Stack())
				}
			}()
			<-start
			written, steps, err := writer.write(ctx, mark)
			results[i] = acceptanceRaceWrite{written: written, steps: steps, err: err}
		}()
	}
	close(start)
	wg.Wait()
	for _, writer := range writers {
		writer.recorder.setBetween(nil)
	}
	for _, p := range panics {
		if p != nil {
			panic(p)
		}
	}
	return results
}

// acceptanceMeeting is where the writers of a round wait for one another:
// each arrives once, when its read is answered or when it is done.
type acceptanceMeeting struct {
	mu      sync.Mutex
	arrived []bool
	left    int
	all     chan struct{}
}

func newAcceptanceMeeting(writers int) *acceptanceMeeting {
	return &acceptanceMeeting{arrived: make([]bool, writers), left: writers, all: make(chan struct{})}
}

func (m *acceptanceMeeting) arrive(writer int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.arrived[writer] {
		return
	}
	m.arrived[writer] = true
	m.left--
	if m.left == 0 {
		close(m.all)
	}
}

func (m *acceptanceMeeting) wait(ctx context.Context) {
	select {
	case <-m.all:
	case <-ctx.Done():
	}
}

// raceTwoInstances has both instances write the mark at the same moment,
// round after round. Each write either is acknowledged or ends refused after
// its one more write; it is conditioned on its instance's own last write and
// its one more write on what its read found.
//
// A writer whose first write is refused pauses after its read, so that its
// one more write does not follow the other's change within a second, which
// the store may turn away as too quick. A round in which the store turns a
// write away all the same says nothing about the conditions and is not
// counted (its acknowledged writes are still checked); every counted round
// acknowledges at least one of the two. If fewer than acceptanceRaceRounds
// rounds can be counted in acceptanceRaceTries, that is noted and is no
// failure: the steps before the rounds have checked each condition.
func (a *StoreAcceptance) raceTwoInstances(ctx context.Context, mark string, first, second *acceptanceWriter, race *acceptanceRace) error {
	rounds, tries := 0, 0
	pause := func() { _ = a.clock.Sleep(ctx, acceptanceSameName) }
	for ; rounds < acceptanceRaceRounds && tries < acceptanceRaceTries; tries++ {
		if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
			return err
		}
		writers := []*acceptanceWriter{first, second}
		before := []int64{first.last, second.last}
		results := a.writeTogether(ctx, mark, writers, pause, false)
		throttled := false
		var checked []acceptanceRaceWrite
		for i, result := range results {
			if errors.Is(result.err, ErrThrottled) {
				throttled = true
				continue
			}
			if err := raceWriteAsDesigned(writers[i].name, before[i], result, false); err != nil {
				return fmt.Errorf("round %d: %w", tries+1, err)
			}
			checked = append(checked, result)
		}
		if err := race.acknowledge(tries+1, writers, results); err != nil {
			return err
		}
		if throttled {
			if err := a.clock.Sleep(ctx, 2*acceptanceGap); err != nil {
				return err
			}
			continue
		}
		won := 0
		for _, result := range checked {
			if result.err == nil {
				won++
			}
		}
		if won == 0 {
			return fmt.Errorf("round %d: neither write was acknowledged: %s; %s", tries+1, results[0], results[1])
		}
		rounds++
	}
	if rounds < acceptanceRaceRounds {
		a.note("the conditions of a mark's rewrite: %d of %d rounds of two writes at the same moment were counted in %d tries "+
			"(the others had a write turned away as too quick); the conditions of each step before them were checked all the same",
			rounds, acceptanceRaceRounds, tries)
	}
	return nil
}

// raceFromOneGeneration has, in each round, two new instances that have not
// written the mark write it at the same moment. Both first writes are
// create-only and refused, both instances read the present generation, and,
// once both reads are answered (and nothing has changed the mark between
// them, so both have to have read the same generation), both write once more
// against that one generation at the same moment: the store has to
// acknowledge exactly one of the two writes and refuse the other, one change
// in the round. A round in which a write is turned away as too quick says
// nothing about that and is not counted. Nor, as a rule, is a round in which
// the store answers a write neither way (acceptanceUndecided); settleUndecided
// says when it is. If fewer than acceptanceOneGenerationRounds rounds can be
// counted in acceptanceOneGenerationTries, that is noted.
func (a *StoreAcceptance) raceFromOneGeneration(ctx context.Context, markDir, mark string, race *acceptanceRace) error {
	rounds, tries := 0, 0
	pause := func() { _ = a.clock.Sleep(ctx, acceptanceSameName) }
	for ; rounds < acceptanceOneGenerationRounds && tries < acceptanceOneGenerationTries; tries++ {
		if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
			return err
		}
		writers := []*acceptanceWriter{
			a.writer(fmt.Sprintf("the first new instance of round %d", tries+1)),
			a.writer(fmt.Sprintf("the second new instance of round %d", tries+1)),
		}
		results := a.writeTogether(ctx, mark, writers, pause, true)
		throttled, undecided := false, false
		for i, result := range results {
			if errors.Is(result.err, ErrThrottled) {
				throttled = true
				continue
			}
			if err := raceWriteAsDesigned(writers[i].name, 0, result, true); err != nil {
				return fmt.Errorf("round %d from one generation: %w", tries+1, err)
			}
			if result.steps[0].outcome == acceptanceWritten {
				return fmt.Errorf("round %d from one generation: %s's create-only write was acknowledged: %s; the mark was there",
					tries+1, writers[i].name, result)
			}
			undecided = undecided || acceptanceUndecided(result.err) != 0
		}
		if err := race.acknowledge(tries+1, writers, results); err != nil {
			return err
		}
		if !throttled && len(results[0].steps) == 3 && len(results[1].steps) == 3 {
			if read := []int64{results[0].steps[1].generation, results[1].steps[1].generation}; read[0] != read[1] {
				return fmt.Errorf("round %d from one generation: the two instances read generations %d and %d, and nothing "+
					"changed the mark between the two reads: %s; %s", tries+1, read[0], read[1], results[0], results[1])
			}
		}
		if undecided {
			counted, err := a.settleUndecided(ctx, markDir, mark, tries+1, writers, results, race)
			if err != nil {
				return err
			}
			if counted {
				rounds++
				continue
			}
		}
		if throttled || undecided {
			if err := a.clock.Sleep(ctx, 2*acceptanceGap); err != nil {
				return err
			}
			continue
		}
		won := 0
		for _, result := range results {
			if result.err == nil {
				won++
			}
		}
		if won != 1 {
			return fmt.Errorf("round %d from one generation: both instances wrote against generation %d at the same moment and "+
				"%d of the two writes were acknowledged; the store has to acknowledge exactly one: %s; %s",
				tries+1, results[0].steps[1].generation, won, results[0], results[1])
		}
		rounds++
	}
	if rounds < acceptanceOneGenerationRounds {
		a.note("the conditions of a mark's rewrite: %d of %d rounds of two writes against one generation at the same moment were "+
			"counted in %d tries (the others had a write turned away as too quick, or answered neither way); the conditions of "+
			"each step before them were checked all the same", rounds, acceptanceOneGenerationRounds, tries)
	}
	return nil
}

// settleUndecided ends a round from one generation in which the store
// answered a write neither way (acceptanceUndecided), and says whether the
// round is counted. It lists the mark, which has to be there. When one write
// of the round was acknowledged, the mark has to show that write, at its
// generation and with its time: every other write of the round was
// conditioned on no generation or on the one that write replaced, so none of
// them may replace it.
//
// The round is counted when, besides, the other write is the one more write
// against the generation both instances read and was answered 409: Cloud
// Storage documents 409 for a change that conflicts with another one made at
// the same moment, and does not make such a change, so that write was
// refused. Any other such round is not counted. A write answered 503 may have
// been made, before the acknowledged one replaced it, so the round cannot
// show that the store refused it; and when no write was acknowledged, the
// mark as listed is what later rounds and raceLeft go by. Either way the
// round is noted.
func (a *StoreAcceptance) settleUndecided(ctx context.Context, markDir, mark string, round int, writers []*acceptanceWriter, results []acceptanceRaceWrite, race *acceptanceRace) (bool, error) {
	entries, err := a.listTimed(ctx, markDir, heldMarkListPageSize)
	if err != nil {
		return false, err
	}
	writes := fmt.Sprintf("%s: %s; %s: %s", writers[0].name, results[0], writers[1].name, results[1])
	if len(entries) != 1 || entries[0].Name != mark {
		return false, fmt.Errorf("round %d from one generation: after the round the mark's prefix shows %s; the mark was there, "+
			"and no write removes it: %s", round, acceptanceDescribe(entries), writes)
	}
	present := entries[0]
	for i, result := range results {
		if result.err != nil {
			continue
		}
		if present.Generation != result.written.Generation || !present.Stored.Equal(result.written.Stored) {
			return false, fmt.Errorf("round %d from one generation: after the round the mark shows %s, but %s's write was "+
				"acknowledged as generation %d with the time %s, and every other write of the round was conditioned on no "+
				"generation or on the one it replaced: %s", round, acceptanceDescribe(entries), writers[i].name,
				result.written.Generation, acceptanceStamp(result.written.Stored), writes)
		}
		if lost := results[1-i]; len(lost.steps) == 3 && acceptanceUndecided(lost.err) == http.StatusConflict {
			a.note("the conditions of a mark's rewrite: in round %d from one generation the write that lost was answered 409 "+
				"(a conflict), not 412; the mark shows the write that won, so the round is counted with the 409 as the "+
				"refusal: %s", round, writes)
			return true, nil
		}
	}
	race.last = []TimedObject{present}
	a.note("the conditions of a mark's rewrite: round %d from one generation is not counted: a write was answered neither way, "+
		"and the mark shows %s: %s", round, acceptanceDescribe(entries), writes)
	return false, nil
}

// acceptanceUndecided is the status of an answer to a write that neither
// acknowledges nor refuses it, and 0 for any other answer or error: 409,
// which Cloud Storage documents for a change that conflicts with another one
// made at the same moment, and 503, with which it may answer a change it has
// made all the same. The adapter passes either on as an error of its own
// with the status in its text.
func acceptanceUndecided(err error) int {
	if err == nil {
		return 0
	}
	for _, status := range []int{http.StatusConflict, http.StatusServiceUnavailable} {
		if strings.HasPrefix(err.Error(), fmt.Sprintf("batch gcs put status %d:", status)) {
			return status
		}
	}
	return 0
}

// raceWriteAsDesigned checks one write of a round against the design: one
// write conditioned on the instance's own last write, acknowledged; or that
// write refused, a read, and one more write against what the read found,
// acknowledged or refused. With undecided, a write that ends at a write the
// store answered neither way (acceptanceUndecided) is checked as far as it
// went.
func raceWriteAsDesigned(who string, before int64, result acceptanceRaceWrite, undecided bool) error {
	steps := result.steps
	undecided = undecided && acceptanceUndecided(result.err) != 0
	if result.err != nil && !errors.Is(result.err, ErrPrecondition) && !undecided {
		return fmt.Errorf("%s's write made %s and ended with: %w", who, result, result.err)
	}
	if len(steps) == 0 || !steps[0].write || steps[0].condition != before {
		return fmt.Errorf("%s's write began with %s; it has to be a write conditioned on its own last write, generation %d",
			who, result, before)
	}
	end := steps[len(steps)-1]
	ok := len(steps) == 1 && (end.outcome == acceptanceWritten || undecided)
	ok = ok || len(steps) == 3 && steps[0].outcome == acceptanceRefused &&
		!steps[1].write && (steps[1].outcome == acceptanceRead || steps[1].outcome == acceptanceNothing) &&
		steps[2].write && steps[2].condition == steps[1].generation &&
		(end.outcome == acceptanceWritten || end.outcome == acceptanceRefused || undecided)
	if !ok {
		return fmt.Errorf("%s's write made %s; it has to be one write, or a refused write, a read and one more write against what the read found", who, result)
	}
	if undecided {
		if end.outcome != "failed: "+result.err.Error() {
			return fmt.Errorf("%s's write returned %v after %s", who, result.err, result)
		}
		return nil
	}
	if (result.err == nil) != (end.outcome == acceptanceWritten) || result.err == nil && result.written.Generation != end.generation {
		return fmt.Errorf("%s's write returned %d, %v after %s", who, result.written.Generation, result.err, result)
	}
	return nil
}

// The order of the names, behind a name. The adapter's listing behind a
// name gives the names after it, in the order Go gives strings (byte by
// byte), in pages of any size, behind a name that is there, one that never
// was and one that was removed. The walks' own code (heldWalk) goes on
// behind the last name a run finished, meets a name written behind its place
// in the same pass and one written before it only in the next pass.
func (a *StoreAcceptance) checkListingBehindAName(ctx context.Context) error {
	if err := a.ownPrefix(); err != nil {
		return err
	}
	dir := a.prefix + "listing-behind-a-name/"
	// The shapes the walks meet (managed and Pool records, markers), and
	// names on which the store's order and Go's have to agree.
	tails := []string{
		"batch_00000000000000000000000000000000.json",
		"batch_0123456789abcdef0123456789abcdef.json",
		"batch_ffffffffffffffffffffffffffffffff.json",
		"batch_pool_00000000000000000000000000000000.json",
		"batch_pool_fedcba9876543210fedcba9876543210.json",
		"0.json", "9.json", "A.json", "Z.json", "a-b.json", "a.b.json", "a.json",
		"a/b.json", "a0.json", "a_b.json", "aa.json", "z.json",
	}
	generations := map[string]int64{}
	// Written in an order that is not the order of the names.
	for i := range tails {
		name := dir + tails[(i*7)%len(tails)]
		written, err := a.put(ctx, name, []byte(`{}`), 0)
		if err != nil {
			return fmt.Errorf("the write of %s: %w", name, err)
		}
		generations[name] = written.Generation
	}
	if len(generations) != len(tails) {
		return fmt.Errorf("the walk check wrote %d of its %d names", len(generations), len(tails))
	}
	names := make([]string, 0, len(generations))
	for name := range generations {
		names = append(names, name)
	}
	sort.Strings(names)
	expect := func(after string) []ObjectMeta {
		var out []ObjectMeta
		for _, name := range names {
			if name > after {
				out = append(out, ObjectMeta{Name: name, Generation: generations[name]})
			}
		}
		return out
	}

	// From the beginning, in pages of any size.
	for _, limit := range []int{1, 2, 3, heldSearchPage} {
		got, err := a.listAfterAll(ctx, dir, "", limit)
		if err != nil {
			return err
		}
		if err := acceptanceSameObjects(fmt.Sprintf("the listing from the beginning, %d at a time", limit), got, expect("")); err != nil {
			return err
		}
	}
	// Behind each name (the walk from the beginning one at a time has
	// already gone on behind each of them a page at a time), and behind
	// names that are not there.
	type behind struct {
		after  string
		limits []int
	}
	var behinds []behind
	for _, name := range names {
		behinds = append(behinds, behind{name, []int{heldSearchPage}})
	}
	for _, tail := range []string{"", "0", "a", "a/", "a0.json0", "batch_", "zz"} {
		behinds = append(behinds, behind{dir + tail, []int{heldSearchPage}})
	}
	for _, tail := range []string{"a-", "batch_pool_"} {
		behinds = append(behinds, behind{dir + tail, []int{1, heldSearchPage}})
	}
	for _, b := range behinds {
		for _, limit := range b.limits {
			got, err := a.listAfterAll(ctx, dir, b.after, limit)
			if err != nil {
				return err
			}
			if err := acceptanceSameObjects(fmt.Sprintf("the listing behind %q, %d at a time", b.after, limit), got, expect(b.after)); err != nil {
				return err
			}
		}
	}
	// Behind a name that was removed. The pause keeps the removal from
	// following the name's write within a second.
	removed := names[len(names)/3]
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return err
	}
	if err := a.remove(ctx, removed, generations[removed]); err != nil {
		return fmt.Errorf("the removal of %s: %w", removed, err)
	}
	delete(generations, removed)
	names = append(names[:len(names)/3], names[len(names)/3+1:]...)
	got, err := a.listAfterAll(ctx, dir, removed, heldSearchPage)
	if err != nil {
		return err
	}
	if err := acceptanceSameObjects(fmt.Sprintf("the listing behind %q, which was removed", removed), got, expect(removed)); err != nil {
		return err
	}

	// The walks' own code, in runs that stop and go on.
	lister := &acceptanceLister{store: a.store}
	for _, page := range []int{1, 2, 3, heldSearchPage} {
		walk := &heldWalk{store: lister, prefixes: []string{dir}, page: page}
		finished, err := a.walkToTheEnd(ctx, walk, lister, acceptanceWalkRun)
		if err != nil {
			return fmt.Errorf("the walk in pages of %d: %w", page, err)
		}
		if fmt.Sprint(finished) != fmt.Sprint(names) {
			return fmt.Errorf("the walk in pages of %d finished %q; the names in their order are %q", page, finished, names)
		}
		// The run after the end begins at the beginning.
		started, _, err := a.walkRun(ctx, walk, lister, 0)
		if err != nil {
			return err
		}
		if started != names[0] {
			return fmt.Errorf("the walk in pages of %d began its next pass with %q, not with the first name %q", page, started, names[0])
		}
	}

	// Writes while a walk is on its way: one behind its place and one before.
	walk := &heldWalk{store: lister, prefixes: []string{dir}, page: 2}
	half := len(names) / 2
	if _, stopped, err := a.walkRun(ctx, walk, lister, half); err != nil || stopped != names[half] || walk.done != names[half-1] {
		return fmt.Errorf("the first run of a walk stopped at %q with %q finished (%v); it was to stop at %q", stopped, walk.done, err, names[half])
	}
	early, late := dir+"0-written-during-the-walk.json", dir+"zz-written-during-the-walk.json"
	for _, name := range []string{early, late} {
		written, err := a.put(ctx, name, []byte(`{}`), 0)
		if err != nil {
			return fmt.Errorf("the write of %s: %w", name, err)
		}
		generations[name] = written.Generation
	}
	if !(early < walk.done && late > walk.done) {
		return fmt.Errorf("the names written during the walk are not before and behind its place %q", walk.done)
	}
	rest, err := a.walkToTheEnd(ctx, walk, lister, 0)
	if err != nil {
		return err
	}
	if want := append(append([]string(nil), names[half:]...), late); fmt.Sprint(rest) != fmt.Sprint(want) {
		return fmt.Errorf("the walk went on with %q after names were written before and behind its place; it had to meet %q", rest, want)
	}
	all := append(append([]string{early}, names...), late)
	next, err := a.walkToTheEnd(ctx, walk, lister, 0)
	if err != nil {
		return err
	}
	if fmt.Sprint(next) != fmt.Sprint(all) {
		return fmt.Errorf("the next pass of the walk met %q; it had to meet %q", next, all)
	}
	return nil
}

// walkToTheEnd runs the walk, run after run, until a run reaches the end of
// the prefix. A run finishes at most perRun objects (no limit if perRun is
// zero) and stops at the next, and the next run has to begin with the object
// the last one stopped at. It returns the objects finished, in order.
func (a *StoreAcceptance) walkToTheEnd(ctx context.Context, walk *heldWalk, lister *acceptanceLister, perRun int) ([]string, error) {
	limit := perRun
	if limit == 0 {
		limit = -1
	}
	var finished []string
	resume := ""
	for runs := 0; runs <= acceptanceListPages; runs++ {
		before := len(finished)
		started, stopped, err := a.walkRunInto(ctx, walk, lister, limit, &finished)
		if err != nil {
			return nil, err
		}
		if resume != "" && started != resume {
			return nil, fmt.Errorf("a run began with %q; the run before it stopped at %q, which it had not finished", started, resume)
		}
		if stopped == "" {
			return finished, nil
		}
		if len(finished) == before {
			return nil, fmt.Errorf("a run finished nothing and stopped at %q", stopped)
		}
		resume = stopped
	}
	return nil, fmt.Errorf("the walk did not reach the end in %d runs", acceptanceListPages)
}

// walkRun is one run of the walk that finishes at most limit objects and
// stops at the next. With limit 0 it is a look at where a run begins: it
// stops at the first object it meets and finishes none.
func (a *StoreAcceptance) walkRun(ctx context.Context, walk *heldWalk, lister *acceptanceLister, limit int) (started, stopped string, err error) {
	var finished []string
	return a.walkRunInto(ctx, walk, lister, limit, &finished)
}

// walkRunInto is one run of the walk. It finishes objects, adding their
// names to finished, until it has finished limit of them (no limit if limit
// is negative), and stops at the next one, which stays unfinished. It
// returns the name of the first object it met and of the one it stopped at
// ("" if it reached the end). A listing that failed during the run is its
// error: the walk itself ends a run quietly when a listing fails.
func (a *StoreAcceptance) walkRunInto(ctx context.Context, walk *heldWalk, lister *acceptanceLister, limit int, finished *[]string) (started, stopped string, err error) {
	lister.failed = nil
	count := 0
	walk.run(ctx, func(_ context.Context, _ string, object ObjectMeta) bool {
		if started == "" {
			started = object.Name
		}
		if limit >= 0 && count == limit {
			stopped = object.Name
			return false
		}
		count++
		*finished = append(*finished, object.Name)
		return true
	})
	if lister.failed != nil {
		return "", "", fmt.Errorf("a listing of the walk failed: %w", lister.failed)
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	return started, stopped, nil
}

// seesAll checks that the timed listing and the listing behind a name both
// show exactly the objects present, each at its last generation, and the
// timed one with that generation's time.
func (a *StoreAcceptance) seesAll(ctx context.Context, dir string, present map[string]TimedObject, when string) error {
	if err := a.listedAs(ctx, dir, present, when); err != nil {
		return err
	}
	got, err := a.listAfterAll(ctx, dir, "", heldSearchPage)
	if err != nil {
		return err
	}
	want := make([]ObjectMeta, 0, len(present))
	for name, object := range present {
		want = append(want, ObjectMeta{Name: name, Generation: object.Generation})
	}
	sort.Slice(want, func(i, j int) bool { return want[i].Name < want[j].Name })
	return acceptanceSameObjects("the listing behind a name "+when, got, want)
}

// listedAs checks that a timed listing of dir shows exactly the objects
// given, each at its generation and with its time.
func (a *StoreAcceptance) listedAs(ctx context.Context, dir string, want map[string]TimedObject, when string) error {
	entries, err := a.listTimed(ctx, dir, heldMarkListPageSize)
	if err != nil {
		return err
	}
	return acceptanceSameAs("the listing "+when, entries, want)
}

// readAt checks that a read of the object gives the generation written last.
func (a *StoreAcceptance) readAt(ctx context.Context, name string, generation int64) error {
	stored, err := a.get(ctx, name)
	if err != nil {
		return fmt.Errorf("a read of %s: %w", name, err)
	}
	if stored.Generation != generation {
		return fmt.Errorf("a read of %s gave generation %d; the last write was %d", name, stored.Generation, generation)
	}
	return nil
}

// acceptanceWrite is the answer to a write, with the instance's clock just
// before it was sent and just after its answer came.
type acceptanceWrite struct {
	TimedObject
	sent, answered time.Time
}

// recordedWhileSent checks a write's time against the instance's clock: the
// store recorded the write between its sending and its answer, give or take
// the difference of the two clocks.
func recordedWhileSent(written acceptanceWrite) error {
	if written.Stored.Before(written.sent.Add(-acceptanceClockSlack)) || written.Stored.After(written.answered.Add(acceptanceClockSlack)) {
		return fmt.Errorf("the write of %s (generation %d) has the time %s, but was sent at %s and answered at %s by the instance's clock: "+
			"its time is not the time of the write (or the clocks differ by more than %v)",
			written.Name, written.Generation, acceptanceStamp(written.Stored), acceptanceStamp(written.sent), acceptanceStamp(written.answered), acceptanceClockSlack)
	}
	return nil
}

// put writes through the timed write the marks use.
func (a *StoreAcceptance) put(ctx context.Context, name string, data []byte, generation int64) (acceptanceWrite, error) {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	sent := a.clock.Now()
	written, err := a.store.PutTimed(ctx, name, data, PutCondition{Generation: generation})
	answered := a.clock.Now()
	if err != nil {
		return acceptanceWrite{}, err
	}
	if written.Name != name || written.Generation <= 0 || written.Stored.IsZero() {
		return acceptanceWrite{}, fmt.Errorf("the answer to the write of %s names %q at generation %d with the time %s",
			name, written.Name, written.Generation, acceptanceStamp(written.Stored))
	}
	return acceptanceWrite{TimedObject: written, sent: sent, answered: answered}, nil
}

// putPlain writes through the plain write the markers use.
func (a *StoreAcceptance) putPlain(ctx context.Context, name string, data []byte, generation int64) (StoredObject, error) {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	written, err := a.store.Put(ctx, name, data, PutCondition{Generation: generation})
	if err == nil && written.Generation <= 0 {
		return StoredObject{}, fmt.Errorf("the answer to the write of %s has no generation", name)
	}
	return written, err
}

func (a *StoreAcceptance) get(ctx context.Context, name string) (StoredObject, error) {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	return a.store.Get(ctx, name)
}

func (a *StoreAcceptance) remove(ctx context.Context, name string, generation int64) error {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	return a.store.Delete(ctx, name, generation)
}

func (a *StoreAcceptance) listAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	return a.store.ListAfter(ctx, prefix, after, limit)
}

// listTimed reads a prefix to its end with the timed listing, in pages of the
// size given. No page holds more than that, every entry is under the prefix,
// and no name comes twice.
func (a *StoreAcceptance) listTimed(ctx context.Context, prefix string, page int) ([]TimedObject, error) {
	var all []TimedObject
	seen := map[string]bool{}
	token := ""
	for pages := 0; pages < acceptanceListPages; pages++ {
		entries, next, err := a.listTimedPage(ctx, prefix, page, token)
		if err != nil {
			return nil, fmt.Errorf("a listing of %s in pages of %d: %w", prefix, page, err)
		}
		if len(entries) > page {
			return nil, fmt.Errorf("a page of the listing of %s holds %d entries; %d were asked for", prefix, len(entries), page)
		}
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name, prefix) || seen[entry.Name] {
				return nil, fmt.Errorf("the listing of %s in pages of %d shows %s outside it or twice", prefix, page, entry.Name)
			}
			seen[entry.Name] = true
			all = append(all, entry)
		}
		if next == "" {
			return all, nil
		}
		if next == token {
			return nil, fmt.Errorf("the listing of %s in pages of %d does not go on", prefix, page)
		}
		token = next
	}
	return nil, fmt.Errorf("the listing of %s in pages of %d did not end within %d pages", prefix, page, acceptanceListPages)
}

func (a *StoreAcceptance) listTimedPage(ctx context.Context, prefix string, page int, token string) ([]TimedObject, string, error) {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	return a.store.ListTimed(ctx, prefix, page, token)
}

// listAfterAll reads a prefix behind a name to its end with the listing the
// walks use, limit names at a time, each listing going on behind the last
// name it was given. Every page holds at most limit names, each under the
// prefix and behind the name before it; a page that says there is more holds
// something.
func (a *StoreAcceptance) listAfterAll(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, error) {
	var all []ObjectMeta
	last := after
	for pages := 0; pages < acceptanceListPages; pages++ {
		page, more, err := a.listAfter(ctx, prefix, last, limit)
		if err != nil {
			return nil, fmt.Errorf("a listing of %s behind %q, %d at a time: %w", prefix, last, limit, err)
		}
		if len(page) > limit {
			return nil, fmt.Errorf("a listing of %s behind %q gave %d names; %d were asked for", prefix, last, len(page), limit)
		}
		for _, object := range page {
			if !strings.HasPrefix(object.Name, prefix) || object.Name <= last {
				return nil, fmt.Errorf("a listing of %s behind %q gave %q, which is not behind it in the order of names", prefix, last, object.Name)
			}
			last = object.Name
			all = append(all, object)
		}
		if !more {
			return all, nil
		}
		if len(page) == 0 {
			return nil, fmt.Errorf("a listing of %s behind %q gave nothing and said there was more", prefix, last)
		}
	}
	return nil, fmt.Errorf("the listing of %s behind %q, %d at a time, did not end within %d pages", prefix, after, limit, acceptanceListPages)
}

// listPlain reads a prefix to its end with the plain listing, which Clear
// and Remaining use: it needs no times, so it works whatever the checks
// found of them.
func (a *StoreAcceptance) listPlain(ctx context.Context, prefix string) ([]ObjectMeta, error) {
	var all []ObjectMeta
	token := ""
	for pages := 0; pages < acceptanceListPages; pages++ {
		objects, next, err := a.listPlainPage(ctx, prefix, token)
		if err != nil {
			return nil, fmt.Errorf("a listing of %s: %w", prefix, err)
		}
		for _, object := range objects {
			if !strings.HasPrefix(object.Name, prefix) {
				return nil, fmt.Errorf("the listing of %s shows %s, which is not under it", prefix, object.Name)
			}
			all = append(all, object)
		}
		if next == "" {
			return all, nil
		}
		token = next
	}
	return nil, fmt.Errorf("the listing of %s did not end within %d pages", prefix, acceptanceListPages)
}

func (a *StoreAcceptance) listPlainPage(ctx context.Context, prefix, token string) ([]ObjectMeta, string, error) {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	return a.store.List(ctx, prefix, heldMarkListPageSize, token)
}

// marks is the marks' code of one instance over the store given: its own
// worker id, its own memory of its writes and its own permissions.
func (a *StoreAcceptance) marks(store TimedStore) *heldMarks {
	began := a.clock.Now()
	clocks := HeldClocks{
		Running: func() time.Duration { return a.clock.Now().Sub(began) },
		Custody: a.clock.Now,
	}
	return newHeldMarks(store, nil, newHeldPermissions(clocks), randomID("batch_worker_", 8), nil)
}

// acceptanceWriter is one instance writing a mark: the marks' write over the
// store, through a recorder of what it sends.
type acceptanceWriter struct {
	name     string
	recorder *acceptanceRecorder
	marks    *heldMarks
	// last is the generation of the instance's own last acknowledged write,
	// as the check follows it: the condition its next write has to have.
	last int64
}

func (a *StoreAcceptance) writer(name string) *acceptanceWriter {
	recorder := &acceptanceRecorder{TimedStore: a.store}
	return &acceptanceWriter{name: name, recorder: recorder, marks: a.marks(recorder)}
}

// write writes the mark once, as a pass of the marks does, and returns the
// answer and the calls the write made.
func (w *acceptanceWriter) write(ctx context.Context, mark string) (TimedObject, []acceptanceStep, error) {
	w.recorder.take()
	written, _, err := w.marks.writeMark(ctx, mark)
	steps := w.recorder.take()
	if err == nil {
		w.last = written.Generation
	}
	return written, steps, err
}

// markStep has the writer write the mark and checks the calls it made
// against the steps expected. A step that expects a write's generation 0
// takes whatever the store answers. between, if given, runs after the
// writer's read has its answer and before that answer reaches the writer.
// Before the write it pauses, so that the store does not turn it away as too
// quick after the last.
func (a *StoreAcceptance) markStep(ctx context.Context, w *acceptanceWriter, mark string, between func(), expected ...acceptanceStep) (TimedObject, error) {
	if err := a.clock.Sleep(ctx, acceptanceSameName); err != nil {
		return TimedObject{}, err
	}
	w.recorder.setBetween(between)
	written, steps, err := w.write(ctx, mark)
	w.recorder.setBetween(nil)
	end := expected[len(expected)-1]
	want := fmt.Sprint(expected)
	if len(steps) == len(expected) && end.outcome == acceptanceWritten {
		filled := append([]acceptanceStep(nil), expected...)
		filled[len(filled)-1].generation = steps[len(steps)-1].generation
		want = fmt.Sprint(filled)
	}
	if fmt.Sprint(steps) != want {
		failure := fmt.Errorf("%s's write of the mark made %v; the design has it make %s", w.name, steps, want)
		if err != nil {
			return TimedObject{}, fmt.Errorf("%w (the write returned: %w)", failure, err)
		}
		return TimedObject{}, failure
	}
	switch {
	case end.outcome == acceptanceWritten && err != nil:
		return TimedObject{}, fmt.Errorf("%s's write of the mark was acknowledged and returned %w", w.name, err)
	case end.outcome == acceptanceRefused && !errors.Is(err, ErrPrecondition):
		return TimedObject{}, fmt.Errorf("%s's write of the mark was refused and returned %v", w.name, err)
	case err == nil && (written.Name != mark || written.Generation != steps[len(steps)-1].generation):
		return TimedObject{}, fmt.Errorf("%s's write of the mark returned %s at generation %d after %v", w.name, written.Name, written.Generation, steps)
	}
	return written, nil
}

// The outcomes of a recorded call.
const (
	acceptanceWritten = "written"
	acceptanceRefused = "refused"
	acceptanceRead    = "read"
	acceptanceNothing = "nothing there"
)

// acceptanceStep is one call of the marks' write to the store.
type acceptanceStep struct {
	write      bool
	condition  int64
	outcome    string
	generation int64
}

func (s acceptanceStep) String() string {
	result := s.outcome
	if s.outcome == acceptanceWritten || s.outcome == acceptanceRead {
		result = fmt.Sprintf("%s generation %d", s.outcome, s.generation)
	}
	if s.write {
		return fmt.Sprintf("write if generation is %d: %s", s.condition, result)
	}
	return "read: " + result
}

func stepWrote(condition, generation int64) acceptanceStep {
	return acceptanceStep{write: true, condition: condition, outcome: acceptanceWritten, generation: generation}
}

func stepRefused(condition int64) acceptanceStep {
	return acceptanceStep{write: true, condition: condition, outcome: acceptanceRefused}
}

func stepRead(generation int64) acceptanceStep {
	return acceptanceStep{outcome: acceptanceRead, generation: generation}
}

func stepReadNothing() acceptanceStep { return acceptanceStep{outcome: acceptanceNothing} }

// acceptanceRecorder passes every call on to the store as it is, and notes
// the writes and reads of the marks' write with what came back.
type acceptanceRecorder struct {
	TimedStore
	mu      sync.Mutex
	steps   []acceptanceStep
	between func()
}

func (r *acceptanceRecorder) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	written, err := r.TimedStore.PutTimed(ctx, name, data, condition)
	step := acceptanceStep{write: true, condition: condition.Generation}
	switch {
	case err == nil:
		step.outcome, step.generation = acceptanceWritten, written.Generation
	case errors.Is(err, ErrPrecondition):
		step.outcome = acceptanceRefused
	default:
		step.outcome = "failed: " + err.Error()
	}
	r.note(step)
	return written, err
}

func (r *acceptanceRecorder) Get(ctx context.Context, name string) (StoredObject, error) {
	stored, err := r.TimedStore.Get(ctx, name)
	step := acceptanceStep{}
	switch {
	case err == nil:
		step.outcome, step.generation = acceptanceRead, stored.Generation
	case errors.Is(err, ErrNotFound):
		step.outcome = acceptanceNothing
	default:
		step.outcome = "failed: " + err.Error()
	}
	r.note(step)
	r.mu.Lock()
	between := r.between
	r.between = nil
	r.mu.Unlock()
	if between != nil {
		between()
	}
	return stored, err
}

func (r *acceptanceRecorder) note(step acceptanceStep) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.steps = append(r.steps, step)
}

func (r *acceptanceRecorder) take() []acceptanceStep {
	r.mu.Lock()
	defer r.mu.Unlock()
	steps := r.steps
	r.steps = nil
	return steps
}

func (r *acceptanceRecorder) setBetween(between func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.between = between
}

// acceptanceRaceWrite is one write of a round of two at the same moment.
type acceptanceRaceWrite struct {
	written TimedObject
	steps   []acceptanceStep
	err     error
}

func (w acceptanceRaceWrite) String() string {
	return fmt.Sprintf("%v (returned %v)", w.steps, w.err)
}

// acceptanceFence is the store as a run has it: any call for a name or a
// prefix outside the run's prefix is refused before it reaches the store.
// The store is a named field and every method is written out, so that a
// method added to TimedStore does not compile until it is fenced too.
type acceptanceFence struct {
	store  TimedStore
	prefix string
}

var _ TimedStore = acceptanceFence{}

func (f acceptanceFence) inside(name string) error {
	if f.prefix == "" || !strings.HasPrefix(name, f.prefix) {
		return fmt.Errorf("store acceptance: %q is outside the run's prefix %q", name, f.prefix)
	}
	return nil
}

func (f acceptanceFence) Get(ctx context.Context, name string) (StoredObject, error) {
	if err := f.inside(name); err != nil {
		return StoredObject{}, err
	}
	return f.store.Get(ctx, name)
}

func (f acceptanceFence) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	if err := f.inside(name); err != nil {
		return StoredObject{}, err
	}
	return f.store.Put(ctx, name, data, condition)
}

func (f acceptanceFence) PutTimed(ctx context.Context, name string, data []byte, condition PutCondition) (TimedObject, error) {
	if err := f.inside(name); err != nil {
		return TimedObject{}, err
	}
	return f.store.PutTimed(ctx, name, data, condition)
}

func (f acceptanceFence) Delete(ctx context.Context, name string, generation int64) error {
	if err := f.inside(name); err != nil {
		return err
	}
	return f.store.Delete(ctx, name, generation)
}

func (f acceptanceFence) List(ctx context.Context, prefix string, limit int, token string) ([]ObjectMeta, string, error) {
	if err := f.inside(prefix); err != nil {
		return nil, "", err
	}
	return f.store.List(ctx, prefix, limit, token)
}

func (f acceptanceFence) ListTimed(ctx context.Context, prefix string, limit int, token string) ([]TimedObject, string, error) {
	if err := f.inside(prefix); err != nil {
		return nil, "", err
	}
	return f.store.ListTimed(ctx, prefix, limit, token)
}

func (f acceptanceFence) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if err := f.inside(prefix); err != nil {
		return nil, false, err
	}
	return f.store.ListAfter(ctx, prefix, after, limit)
}

// acceptanceLister is the store as the walks see it, with a deadline on
// every listing and the last failure kept: a walk ends a run quietly when a
// listing fails, and the check has to know why it ended.
type acceptanceLister struct {
	store  TimedStore
	failed error
}

func (l *acceptanceLister) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, acceptanceCallLimit)
	defer cancel()
	objects, more, err := l.store.ListAfter(ctx, prefix, after, limit)
	if err != nil {
		l.failed = err
	}
	return objects, more, err
}

// sameAs checks a timed listing against what the writes were answered with:
// every object once, each at the generation and with the time of its last
// write, and nothing else.
func acceptanceSameAs(listing string, entries []TimedObject, want map[string]TimedObject) error {
	ok := len(entries) == len(want)
	for _, entry := range entries {
		written, found := want[entry.Name]
		ok = ok && found && entry.Generation == written.Generation && entry.Stored.Equal(written.Stored)
	}
	if ok {
		return nil
	}
	expected := make([]TimedObject, 0, len(want))
	for _, written := range want {
		expected = append(expected, written)
	}
	sort.Slice(expected, func(i, j int) bool { return expected[i].Name < expected[j].Name })
	return fmt.Errorf("%s shows %s; the answers to the writes were %s", listing, acceptanceDescribe(entries), acceptanceDescribe(expected))
}

// sameObjects checks a listing behind a name against the names and
// generations expected, in their order.
func acceptanceSameObjects(listing string, got, want []ObjectMeta) error {
	if fmt.Sprint(got) != fmt.Sprint(want) {
		return fmt.Errorf("%s shows %v; it has to show %v", listing, got, want)
	}
	return nil
}

func acceptanceDescribe(entries []TimedObject) string {
	if len(entries) == 0 {
		return "nothing"
	}
	parts := make([]string, 0, len(entries))
	for _, entry := range entries {
		parts = append(parts, fmt.Sprintf("%s at generation %d with the time %s", entry.Name, entry.Generation, acceptanceStamp(entry.Stored)))
	}
	return strings.Join(parts, "; ")
}

func acceptanceStamp(at time.Time) string { return at.UTC().Format(time.RFC3339Nano) }
