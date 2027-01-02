package batch

import (
	"context"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// When an epoch counts as lost (design, "The rule"). An instance whose
// keyring does not hold an epoch judges it in one pass, with no memory of
// earlier passes, and from the store's times only:
//
//  1. it writes its clock mark and takes that write's time from the store's
//     answer;
//  2. it lists the epoch's holder marks to the end;
//  3. no mark at all: the epoch is unknown, and nothing is concluded;
//  4. a mark less than two hours older than the time of step 1, or newer
//     than it: the epoch is held somewhere;
//  5. otherwise the epoch is lost: marks exist, and for two hours no holder
//     has written one.
//
// A clock write without an answer and a listing that fails or does not end
// conclude nothing.

// heldVerdict is what a judgement says of an epoch.
type heldVerdict int

const (
	// heldNothing: the judgement concluded nothing. The zero value, so that
	// a verdict nobody set concludes nothing either.
	heldNothing heldVerdict = iota
	// heldUnknown: the store shows no mark of the epoch at all. That is not
	// a loss: the id of a forged record has no marks, and neither has an
	// epoch whose marks were removed.
	heldUnknown
	// heldSomewhere: a holder wrote a mark in the last two hours by the
	// store's times, or this instance's own keyring holds the epoch.
	heldSomewhere
	// heldLost: marks exist and none is younger than two hours.
	heldLost
)

func (v heldVerdict) String() string {
	switch v {
	case heldUnknown:
		return "unknown"
	case heldSomewhere:
		return "held"
	case heldLost:
		return "lost"
	default:
		return "nothing"
	}
}

const (
	// heldLostAfter: an epoch is lost when its newest mark is this old or
	// older by the store's times.
	heldLostAfter = 2 * time.Hour
	// heldJudgementFor: a judgement is kept this long.
	heldJudgementFor = 5 * time.Minute
	// heldJudgementsKept: at most this many judgements are kept.
	heldJudgementsKept = 1024
)

// heldJudge makes judgements and keeps each for five minutes, at most 1024
// of them. One that was forgotten is made again. Judgements of one epoch
// that are asked for at the same time are made once.
//
// A pass that concluded nothing is not a judgement and is not kept: the
// callers who waited for it get its answer, and the next caller has a new
// one made.
type heldJudge struct {
	marks   *heldMarks
	keyring HeldKeyring
	// running is the clock the five minutes are counted on: the one that
	// keeps running while the instance is suspended.
	running func() time.Duration

	mu      sync.Mutex
	kept    map[format3.EpochID]heldJudgement
	making  map[format3.EpochID]*heldJudgementInFlight
	counter uint64

	// admit, when set, admits each pass as work of the batch service: a
	// pass is not tied to the caller who started it, so the service's Stop
	// ends it, since nobody waits for its verdict after that, and waits for
	// it to return. It returns the pass's context and the function that
	// ends the work, or false once the service has stopped; then no pass
	// starts.
	admit func(ctx context.Context) (context.Context, func(), bool)
}

type heldJudgement struct {
	verdict heldVerdict
	until   time.Duration
	order   uint64
}

type heldJudgementInFlight struct {
	done    chan struct{}
	verdict heldVerdict
}

func newHeldJudge(marks *heldMarks, keyring HeldKeyring, running func() time.Duration) *heldJudge {
	return &heldJudge{
		marks:   marks,
		keyring: keyring,
		running: running,
		kept:    map[format3.EpochID]heldJudgement{},
		making:  map[format3.EpochID]*heldJudgementInFlight{},
	}
}

// keptVerdict returns the epoch's judgement if one was made in the last
// five minutes.
func (j *heldJudge) keptVerdict(epoch format3.EpochID) (heldVerdict, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	// The clock is read with the lock held: a caller that waited for the
	// lock is answered by the time it has it, not by the time it asked.
	now := j.running()
	judgement, ok := j.kept[epoch]
	if !ok || now >= judgement.until {
		delete(j.kept, epoch)
		return heldNothing, false
	}
	return judgement.verdict, true
}

// verdict returns the epoch's judgement: one made in the last five minutes,
// or a new one. made reports that this call started a new one. A judgement
// that is being made is made once: every caller who asks meanwhile and
// finds none kept waits for it. One that is kept answers first, also while
// another is being made. A judgement that is being made is not tied to the
// caller who started it, so a caller who goes away does not end it for the
// others; a caller whose ctx ends before the judgement is there gets
// heldNothing.
func (j *heldJudge) verdict(ctx context.Context, epoch format3.EpochID) (verdict heldVerdict, made bool) {
	verdict, made, _ = j.verdictIf(ctx, epoch, true)
	return verdict, made
}

// verdictIf is verdict for a caller that may start only so many judgements.
// A judgement that is kept, and one that is being made, is there for every
// caller. A new one is started only if mayStart says so; if none is there
// and none may be started, ok is false and nothing was done. made reports
// that this call started one: that, and nothing else, is what such a caller
// counts. What is kept, what is being made and whether to start are decided
// under one lock.
func (j *heldJudge) verdictIf(ctx context.Context, epoch format3.EpochID, mayStart bool) (verdict heldVerdict, made, ok bool) {
	j.mu.Lock()
	// What is kept and what is being made are looked at under one lock: a
	// judgement that is finished between the two looks would otherwise be
	// found in neither place, and be made a second time. The clock is read
	// with the lock held, as in keptVerdict.
	now := j.running()
	if judgement, kept := j.kept[epoch]; kept {
		if now < judgement.until {
			j.mu.Unlock()
			return judgement.verdict, false, true
		}
		delete(j.kept, epoch)
	}
	flight, waiting := j.making[epoch]
	if !waiting {
		if !mayStart {
			j.mu.Unlock()
			return heldNothing, false, false
		}
		flight = j.startLocked(ctx, epoch)
		if flight == nil {
			// The service has stopped: no pass starts any more.
			j.mu.Unlock()
			return heldNothing, false, false
		}
	}
	j.mu.Unlock()
	select {
	case <-flight.done:
		return flight.verdict, !waiting, true
	case <-ctx.Done():
		return heldNothing, !waiting, true
	}
}

// startLocked starts a pass for the epoch and enters it as the one that is
// being made. There is at most one for an epoch at a time. It is not tied
// to the caller who started it. When admit refuses it, nothing starts and
// startLocked returns nil.
func (j *heldJudge) startLocked(ctx context.Context, epoch format3.EpochID) *heldJudgementInFlight {
	passCtx, leave := context.WithoutCancel(ctx), func() {}
	if j.admit != nil {
		var admitted bool
		if passCtx, leave, admitted = j.admit(passCtx); !admitted {
			return nil
		}
	}
	flight := &heldJudgementInFlight{done: make(chan struct{})}
	j.making[epoch] = flight
	go func() {
		defer leave()
		j.make(passCtx, epoch, flight)
	}()
	return flight
}

// make makes one judgement, keeps it and lets the callers who wait for it
// go on.
func (j *heldJudge) make(ctx context.Context, epoch format3.EpochID, flight *heldJudgementInFlight) {
	verdict := heldNothing
	// Registered first, so that it runs last: the callers go on however this ends.
	defer func() {
		j.mu.Lock()
		defer j.mu.Unlock()
		delete(j.making, epoch)
		flight.verdict = verdict
		close(flight.done)
	}()
	defer panicguard.Catch("held_judgement", "", nil)
	verdict = j.judge(ctx, epoch)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.keepLocked(epoch, verdict)
}

// keepLocked keeps a judgement that was just made, for five minutes, and at
// most 1024 of them. A pass that concluded nothing is no judgement: it is
// not kept, and what was kept before it stays as it was.
func (j *heldJudge) keepLocked(epoch format3.EpochID, verdict heldVerdict) {
	if verdict == heldNothing {
		return
	}
	j.counter++
	j.kept[epoch] = heldJudgement{verdict: verdict, until: j.running() + heldJudgementFor, order: j.counter}
	for len(j.kept) > heldJudgementsKept {
		var oldest format3.EpochID
		var least uint64
		found := false
		for candidate, judgement := range j.kept {
			if !found || judgement.order < least {
				oldest, least, found = candidate, judgement.order, true
			}
		}
		delete(j.kept, oldest)
	}
}

// again judges the epoch once more, now, whatever judgement is kept, and
// keeps the new one if it is one. This is the judgement that comes
// immediately before a marker is written: a marker never rests on a kept
// judgement alone.
//
// It makes a pass of its own, and passes of one epoch are made one at a time
// whoever asks: if one is on its way, this call waits for it to end and then
// starts its own, since a pass that began before this call is not the pass
// "once more". A caller of verdict that asks meanwhile and finds no judgement
// kept waits for this one; one that finds a judgement kept is answered by
// that, as the design lets a judgement be used for five minutes. A caller
// whose ctx ends while it waits gets heldNothing.
func (j *heldJudge) again(ctx context.Context, epoch format3.EpochID) heldVerdict {
	for {
		j.mu.Lock()
		earlier, busy := j.making[epoch]
		if !busy {
			flight := j.startLocked(ctx, epoch)
			j.mu.Unlock()
			if flight == nil {
				return heldNothing
			}
			select {
			case <-flight.done:
				return flight.verdict
			case <-ctx.Done():
				return heldNothing
			}
		}
		j.mu.Unlock()
		select {
		case <-earlier.done:
		case <-ctx.Done():
			return heldNothing
		}
	}
}

// judge is one judgement, from the store's times alone.
func (j *heldJudge) judge(ctx context.Context, epoch format3.EpochID) heldVerdict {
	if j.keyring.Has(epoch) {
		// The rule is for an instance that does not hold the epoch. One
		// that holds it has nothing to judge: the epoch is here.
		return heldSomewhere
	}
	clock, _, err := j.marks.writeMark(ctx, clockMarkName(j.marks.workerID))
	if err != nil {
		return heldNothing
	}
	entries, ok := j.marks.listMarks(ctx, epochMarksPrefix(epoch))
	if !ok {
		return heldNothing
	}
	if len(entries) == 0 {
		return heldUnknown
	}
	for _, entry := range entries {
		if clock.Stored.Sub(entry.Stored) < heldLostAfter {
			return heldSomewhere
		}
	}
	return heldLost
}
