package batch

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The holder marks (design, "When an epoch counts as lost"). Every five
// minutes each instance writes holders/<epoch id>/<its worker id>.json for
// every epoch its keyring holds, and holders/clock/<its worker id>.json in
// any case. A mark has no content that matters and is not authenticated;
// what counts is the time the store records for it. An acknowledged mark
// write is also the only thing that gives the instance a permission to use
// the epoch.
const (
	// heldMarkEvery: a pass begins this long after the last one began.
	heldMarkEvery = 5 * time.Minute
	// heldMarkWriteLimit bounds one mark write, its second try included.
	heldMarkWriteLimit = 45 * time.Second
	// heldMarkWritesAtOnce: this many epochs' marks are written at the same
	// time, so that the time a pass's writes take does not grow with the
	// number of epochs the keyring holds (it can hold 256).
	heldMarkWritesAtOnce = 16
	// heldMarkLookLimit: the look at the others' marks is over this long
	// after its pass began, finished or not, so that the next pass's writes
	// begin on time whatever a listing or a removal does.
	heldMarkLookLimit = 4 * time.Minute
	// heldOtherHolderFresh: at a create, another instance's mark counts as
	// another holder while it is younger than this by the store's times.
	heldOtherHolderFresh = 30 * time.Minute
	// heldMarkRemoveAfter: a mark older than this is removed.
	heldMarkRemoveAfter = 24 * time.Hour
	// heldMarkRemoveAtOnce: at most this many marks are removed in a pass.
	heldMarkRemoveAtOnce = 100
	// heldMarkListPages, heldMarkListPageSize and heldMarkListLimit bound
	// the reading of one prefix of marks.
	heldMarkListPages    = 20
	heldMarkListPageSize = 1000
	heldMarkListLimit    = 2 * time.Minute
)

// heldMarks writes this instance's marks and looks at the others'. Its two
// halves are kept apart: writeAll depends on nothing but the store's
// answers to its own writes, so that slow work elsewhere cannot cost the
// instance its permission; look comes after it and can fail or run long
// without touching what writeAll did.
type heldMarks struct {
	store       TimedStore
	keyring     HeldKeyring
	permissions *heldPermissions
	workerID    string
	logf        func(string, ...any)

	mu sync.Mutex
	// generations holds, by mark name, the generation of this instance's
	// own last acknowledged write. A name that is not in it is written
	// create-only.
	generations map[string]int64
	// others holds, for each held epoch, whether the last look at its marks
	// showed another instance's mark younger than heldOtherHolderFresh.
	others map[format3.EpochID]bool
}

func newHeldMarks(store TimedStore, keyring HeldKeyring, permissions *heldPermissions, workerID string, logf func(string, ...any)) *heldMarks {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &heldMarks{
		store:       store,
		keyring:     keyring,
		permissions: permissions,
		workerID:    workerID,
		logf:        logf,
		generations: map[string]int64{},
		others:      map[format3.EpochID]bool{},
	}
}

// run writes the marks and looks at the others' every five minutes until
// ctx ends.
func (m *heldMarks) run(ctx context.Context) {
	for {
		began := time.Now()
		m.pass(ctx, began.Add(heldMarkLookLimit))
		wait := heldMarkEvery - time.Since(began)
		if wait < time.Second {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// pass is one round: the writes first, and then the look, which has to be
// over by lookUntil. Without an acknowledged clock mark there is no store
// time to judge ages by, and no look.
func (m *heldMarks) pass(ctx context.Context, lookUntil time.Time) {
	held, storeNow, ok := m.writeAll(ctx)
	if !ok {
		m.mu.Lock()
		clear(m.others)
		m.mu.Unlock()
		return
	}
	lookCtx, cancel := context.WithDeadline(ctx, lookUntil)
	defer cancel()
	m.look(lookCtx, held, storeNow)
}

// writeAll writes the mark of every epoch the keyring holds, up to 16 at a
// time and each on its own, and then the clock mark. Each acknowledged
// epoch mark gives the instance a permission for that epoch which lasts 30
// minutes from the moment that write was sent. A write that is not
// acknowledged gives nothing, and takes nothing from another epoch. It
// returns the epochs it wrote for and, when the clock mark was
// acknowledged, the store's time of that write.
func (m *heldMarks) writeAll(ctx context.Context) ([]HeldEpoch, time.Time, bool) {
	held := m.keyring.Held()
	holding := make(map[format3.EpochID]bool, len(held))
	var writes sync.WaitGroup
	slots := make(chan struct{}, heldMarkWritesAtOnce)
	for _, epoch := range held {
		holding[epoch.ID] = true
		slots <- struct{}{}
		writes.Add(1)
		go func(epoch format3.EpochID) {
			defer writes.Done()
			defer func() { <-slots }()
			if _, sent, err := m.writeMark(ctx, holderMarkName(epoch, m.workerID)); err == nil {
				m.permissions.acknowledged(epoch, sent)
			} else {
				m.logf("batch.custody_mark_failed epoch=%s", epoch)
			}
		}(epoch.ID)
	}
	writes.Wait()
	m.permissions.forget(holding)
	m.mu.Lock()
	for epoch := range m.others {
		if !holding[epoch] {
			delete(m.others, epoch)
		}
	}
	m.mu.Unlock()
	clock, _, err := m.writeMark(ctx, clockMarkName(m.workerID))
	if err != nil {
		m.logf("batch.custody_mark_failed epoch=clock")
		return held, time.Time{}, false
	}
	return held, clock.Stored, true
}

// writeMark writes one mark: create-only the first time, and afterwards
// with the generation of this instance's own last write as its condition.
// When the condition fails it reads the present generation and writes once
// more against that. It returns the store's record of the acknowledged
// write and the moment that write was sent.
func (m *heldMarks) writeMark(ctx context.Context, name string) (TimedObject, heldInstant, error) {
	ctx, cancel := context.WithTimeout(ctx, heldMarkWriteLimit)
	defer cancel()
	m.mu.Lock()
	generation := m.generations[name]
	m.mu.Unlock()

	sent := m.permissions.sending()
	written, err := m.store.PutTimed(ctx, name, format3.HolderMark(), PutCondition{Generation: generation})
	if errors.Is(err, ErrPrecondition) {
		present, getErr := m.store.Get(ctx, name)
		switch {
		case getErr == nil:
			generation = present.Generation
		case errors.Is(getErr, ErrNotFound):
			generation = 0
		default:
			return TimedObject{}, heldInstant{}, getErr
		}
		sent = m.permissions.sending()
		written, err = m.store.PutTimed(ctx, name, format3.HolderMark(), PutCondition{Generation: generation})
	}
	if err != nil {
		return TimedObject{}, heldInstant{}, err
	}
	m.mu.Lock()
	m.generations[name] = written.Generation
	m.mu.Unlock()
	return written, sent, nil
}

// look reads the marks of the epochs the instance holds. For each it notes
// whether another instance's mark is younger than 30 minutes by the store's
// times, where the store's present is the time of this pass's own clock
// mark. It then removes marks that are more than a day old, of those epochs
// and clock marks, at most 100 in a pass, each at the generation listed. A
// prefix that cannot be read to its end shows no other holder and has
// nothing removed.
func (m *heldMarks) look(ctx context.Context, held []HeldEpoch, storeNow time.Time) {
	var old []TimedObject
	for _, epoch := range held {
		entries, ok := m.listMarks(ctx, epochMarksPrefix(epoch.ID))
		other := false
		if ok {
			own := holderMarkName(epoch.ID, m.workerID)
			for _, entry := range entries {
				age := storeNow.Sub(entry.Stored)
				if entry.Name != own && age < heldOtherHolderFresh {
					other = true
				}
				if age > heldMarkRemoveAfter {
					old = append(old, entry)
				}
			}
		}
		m.mu.Lock()
		m.others[epoch.ID] = other
		m.mu.Unlock()
	}
	if entries, ok := m.listMarks(ctx, clockMarksPrefix); ok {
		for _, entry := range entries {
			if storeNow.Sub(entry.Stored) > heldMarkRemoveAfter {
				old = append(old, entry)
			}
		}
	}
	if len(old) > heldMarkRemoveAtOnce {
		old = old[:heldMarkRemoveAtOnce]
	}
	for _, entry := range old {
		if err := m.store.Delete(ctx, entry.Name, entry.Generation); err != nil && !errors.Is(err, ErrPrecondition) {
			return
		}
	}
}

// listMarks reads one prefix of marks to its end: at most 20 pages of 1000
// names, in at most two minutes. It reports false when the listing fails or
// does not end within that.
func (m *heldMarks) listMarks(ctx context.Context, prefix string) ([]TimedObject, bool) {
	ctx, cancel := context.WithTimeout(ctx, heldMarkListLimit)
	defer cancel()
	var all []TimedObject
	token := ""
	for page := 0; page < heldMarkListPages; page++ {
		entries, next, err := m.store.ListTimed(ctx, prefix, heldMarkListPageSize, token)
		if err != nil {
			return nil, false
		}
		all = append(all, entries...)
		if next == "" {
			return all, true
		}
		token = next
	}
	return nil, false
}

// otherHolderSeen reports whether the last look at the epoch's marks showed
// another instance's mark younger than 30 minutes by the store's times.
func (m *heldMarks) otherHolderSeen(epoch format3.EpochID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.others[epoch]
}
