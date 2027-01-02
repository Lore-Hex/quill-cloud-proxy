package batch

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// The two tasks that find what has to be given up (design, "Three tasks,
// each on its own"). Looking for jobs walks the two active prefixes; Markers
// walks lost/. Neither waits for the other, for the marks, for the workers'
// scans, for a free worker or for the Pool's state.

const (
	// heldSearchEvery: a run begins this long after the last one began.
	heldSearchEvery = 5 * time.Minute
	// heldSearchFor: a run lasts at most this long.
	heldSearchFor = 4 * time.Minute
	// heldSearchRemembered: each task remembers this many of the objects it
	// met most recently.
	heldSearchRemembered = 10000
	// heldSearchJudgements: a run of Looking for jobs makes at most this
	// many new judgements.
	heldSearchJudgements = 16
	// heldSearchPage: names are listed this many at a time.
	heldSearchPage = 1000
	// heldShadowRemembered: Looking for jobs remembers this many of the
	// shadow jobs whose epoch it found lost.
	heldShadowRemembered = 100000
)

// heldWalk goes through the objects under some prefixes in name order and
// knows where it stands: a run goes on behind the object where the last one
// stopped. A run ends at the end of the last prefix, and the run after it
// begins at the beginning of the first.
//
// What it keeps between runs is the prefix it stands in and the last name of
// that prefix that is finished. Names come in order, so every name up to
// that one is finished. Each listing begins behind that name (ListAfter), so
// a run spends nothing on the names that are finished, however many they
// are, and nothing of the store's paging is kept from one run to the next.
type heldWalk struct {
	store    heldLister
	prefixes []string
	// page is how many names are listed at a time: heldSearchPage when zero.
	page int

	prefix int
	done   string
}

// run visits objects in order until visit returns false, the context ends, a
// listing fails, or the end of the last prefix is reached. An object for
// which visit returns false is not finished: the next run begins with it.
// Nothing follows from a listing that fails: the run ends where it stands.
func (w *heldWalk) run(ctx context.Context, visit func(ctx context.Context, prefix string, object ObjectMeta) bool) {
	size := w.page
	if size <= 0 {
		size = heldSearchPage
	}
	for w.prefix < len(w.prefixes) {
		prefix := w.prefixes[w.prefix]
		for {
			if ctx.Err() != nil {
				return
			}
			page, more, err := w.store.ListAfter(ctx, prefix, w.done, size)
			if err != nil {
				return
			}
			for _, object := range page {
				if object.Name <= w.done {
					// Not behind the last finished name: the listing did not
					// keep to its order. Nothing follows from it.
					return
				}
				if ctx.Err() != nil {
					return
				}
				// An object that this code fails on counts as finished: it is met
				// again on the next round, and the ones behind it get their turn.
				finished := true
				panicguard.Step("held_visit", "", func() { finished = visit(ctx, prefix, object) })
				if !finished {
					return
				}
				w.done = object.Name
			}
			if !more {
				break
			}
			if len(page) == 0 {
				// More to come and nothing given: no way to go on from here
				// in this run.
				return
			}
		}
		w.prefix, w.done = w.prefix+1, ""
	}
	// The end: the next run begins at the beginning.
	w.prefix, w.done = 0, ""
}

// heldLister is what a walk needs of the store.
type heldLister interface {
	ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error)
}

// heldRemembered remembers what was learnt of the objects met most
// recently, each at the generation it was met at.
type heldRemembered[V any] struct {
	limit int
	count uint64
	items map[string]heldRememberedItem[V]
	// queue holds the names in the order they were met. A name met again
	// has an older entry here, which is passed over when its turn comes.
	queue []heldRememberedTurn
}

type heldRememberedItem[V any] struct {
	value      V
	generation int64
	turn       uint64
}

type heldRememberedTurn struct {
	name string
	turn uint64
}

func newHeldRemembered[V any](limit int) *heldRemembered[V] {
	return &heldRemembered[V]{limit: limit, items: map[string]heldRememberedItem[V]{}}
}

// get returns what is remembered of the object at this generation. An object
// remembered at another generation has changed and is not found.
func (r *heldRemembered[V]) get(name string, generation int64) (V, bool) {
	item, ok := r.items[name]
	if !ok || item.generation != generation {
		var none V
		return none, false
	}
	r.put(name, generation, item.value)
	return item.value, true
}

// put remembers the object as met now, and forgets the ones met longest ago
// beyond the limit.
func (r *heldRemembered[V]) put(name string, generation int64, value V) {
	r.count++
	r.items[name] = heldRememberedItem[V]{value: value, generation: generation, turn: r.count}
	r.queue = append(r.queue, heldRememberedTurn{name: name, turn: r.count})
	for len(r.items) > r.limit {
		oldest := r.queue[0]
		r.queue = r.queue[1:]
		if item, ok := r.items[oldest.name]; ok && item.turn == oldest.turn {
			delete(r.items, oldest.name)
		}
	}
	// Entries of names met again pile up in the queue: drop them when they
	// outnumber what is remembered.
	if len(r.queue) > 2*r.limit+16 {
		live := r.queue[:0]
		for _, turn := range r.queue {
			if item, ok := r.items[turn.name]; ok && item.turn == turn.turn {
				live = append(live, turn)
			}
		}
		r.queue = live
	}
}

// heldSeenRecord is what Looking for jobs remembers of a record: its schema
// and epoch (what is not a format 3 envelope has schema 0, which no image
// knows), and whether the job was seen given up with its marker closed,
// after which nothing is left to do for it.
type heldSeenRecord struct {
	schema int64
	epoch  format3.EpochID
	closed bool
	// shadow: the record is of today's format and its side field names
	// epoch, in the schema this image knows: a job created in shadow. It is
	// set only while the storage switch is at shadow.
	shadow bool
}

// heldJobSearch is the task Looking for jobs.
type heldJobSearch struct {
	store   TimedStore
	keyring HeldKeyring
	judge   *heldJudge
	giving  *heldGivingUp

	walk *heldWalk
	seen *heldRemembered[heldSeenRecord]
	// judgements is how many new judgements the present run may still make:
	// the ones it asks for where none is kept, and the one that is made once
	// more before each marker it writes.
	judgements int
	// shadowLost is set when the storage switch is at shadow. It is told the
	// batch id of a job created in shadow whose epoch a judgement called
	// lost, once per job and process: held would have given the job up.
	// Nothing is marked, released or changed for it.
	shadowLost func(batchID string)
	// shadowTold remembers the jobs shadowLost was told of.
	shadowTold *heldRemembered[struct{}]
}

func newHeldJobSearch(store TimedStore, keyring HeldKeyring, judge *heldJudge, giving *heldGivingUp) *heldJobSearch {
	return &heldJobSearch{
		store: store, keyring: keyring, judge: judge, giving: giving,
		walk:       &heldWalk{store: store, prefixes: []string{activePrefix, auctionActivePrefix}},
		seen:       newHeldRemembered[heldSeenRecord](heldSearchRemembered),
		shadowTold: newHeldRemembered[struct{}](heldShadowRemembered),
	}
}

// recordIDOfName returns the batch id in the name of a record under an
// active prefix, if the name is a record's and the id is well formed and of
// that prefix's kind.
func recordIDOfName(prefix, name string) (string, bool) {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, ".json")
	if !ok {
		return "", false
	}
	kind := format3.KindManaged
	if prefix == auctionActivePrefix {
		kind = format3.KindPool
	}
	if !format3.ValidBatchID(kind, id) {
		return "", false
	}
	return id, true
}

// run is one run: at most four minutes, at most 16 new judgements.
func (s *heldJobSearch) run(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, heldSearchFor)
	defer cancel()
	s.judgements = heldSearchJudgements
	s.walk.run(ctx, s.visit)
}

// visit looks at one active record. It returns false when the run has to
// stop at this record: the run's judgements are used up, and this record
// needs one, for its epoch or before its marker.
func (s *heldJobSearch) visit(ctx context.Context, prefix string, object ObjectMeta) bool {
	id, ok := recordIDOfName(prefix, object.Name)
	if !ok {
		return true
	}
	generation := object.Generation
	seen, ok := s.seen.get(object.Name, generation)
	if !ok {
		stored, err := s.store.Get(ctx, object.Name)
		if err != nil {
			// Gone since the listing, or not readable now: it is met again
			// on the next round if it is still there.
			return true
		}
		facts := readRecordFacts(stored.Data)
		seen = heldSeenRecord{schema: facts.schema, epoch: facts.epoch}
		if !facts.envelope && s.shadowLost != nil {
			epoch, shadow, known := s.shadowEpoch(ctx, prefix, id, stored.Data)
			if !known {
				// The job's manifest could not be read: nothing is kept of
				// the record, which is read again on the next round.
				return true
			}
			seen.shadow, seen.epoch = shadow, epoch
		}
		generation = stored.Generation
		s.seen.put(object.Name, generation, seen)
	}
	if seen.shadow {
		return s.visitShadow(ctx, id, object.Name, generation, seen)
	}
	if !knownSchema(seen.schema) || seen.closed || s.keyring.Has(seen.epoch) {
		return true
	}
	// A judgement that is kept or that somebody is making costs the run
	// nothing, also when the run has none of its own left. Only one that
	// this call starts counts, and without one left none is started: the
	// run stops at this record.
	verdict, made, ok := s.judge.verdictIf(ctx, seen.epoch, s.judgements > 0)
	if !ok {
		return false
	}
	if made {
		s.judgements--
	}
	if verdict != heldLost {
		return true
	}
	closed, stop := s.giveUp(ctx, id, object.Name)
	if stop {
		return false
	}
	if closed {
		seen.closed = true
		s.seen.put(object.Name, generation, seen)
	}
	return true
}

// shadowEpoch returns the epoch of a job created in shadow, from its record
// of today's format. A record's field names the epoch. A note that names none
// was written by an instance that could not use the epoch, or had no manifest
// of the job that it could use, which is what happens while an epoch is being
// lost; the epoch is then the one the job's manifest names in its own
// artifact, which is read without a key, one read per record generation. A
// note of a job created without an epoch, a field of another schema or of
// another spelling, and no field at all are not judged. known is false when
// the manifest could not be read.
func (s *heldJobSearch) shadowEpoch(ctx context.Context, prefix, id string, record []byte) (epoch format3.EpochID, shadow, known bool) {
	side := format3.SideOf(record, true)
	switch {
	case side.Kind == format3.SideRecord:
		return side.Epoch, true, true
	case side.Kind != format3.SideNote || side.Note == format3.NoteNoEpoch:
		return format3.EpochID{}, false, true
	}
	name := manifestObjectName(id)
	if prefix == auctionActivePrefix {
		name = auctionManifestObjectName(id)
	}
	stored, err := s.store.Get(ctx, name)
	if errors.Is(err, ErrNotFound) {
		return format3.EpochID{}, false, true
	}
	if err != nil {
		return format3.EpochID{}, false, false
	}
	artifact, err := format3.ParseArtifact(stored.Data)
	if err != nil {
		return format3.EpochID{}, false, true
	}
	return artifact.Epoch, true, true
}

// visitShadow judges the epoch of a job created in shadow, which the keyring
// does not hold, as visit judges a format 3 job's: the judgement costs the run
// what any other does. A job of today's format is never given up: one whose
// epoch is judged lost is told to shadowLost, once per job and process, and
// is then passed over at this generation.
func (s *heldJobSearch) visitShadow(ctx context.Context, id, name string, generation int64, seen heldSeenRecord) bool {
	if seen.closed || s.keyring.Has(seen.epoch) {
		return true
	}
	verdict, made, ok := s.judge.verdictIf(ctx, seen.epoch, s.judgements > 0)
	if !ok {
		return false
	}
	if made {
		s.judgements--
	}
	if verdict != heldLost {
		return true
	}
	if _, told := s.shadowTold.get(id, 0); !told {
		s.shadowTold.put(id, 0, struct{}{})
		s.shadowLost(id)
	}
	seen.closed = true
	s.seen.put(name, generation, seen)
	return true
}

// giveUp takes the steps for an active job whose epoch a judgement called
// lost. closed reports that the job's marker is now known to be closed. The
// record is read again, as it is now: the marker's step judges the epoch
// that this reading names, once more, before it writes. That judgement is a
// new one and counts among the run's: when the run has none left, stop is
// true, nothing was done, and the run has to stop at this record.
func (s *heldJobSearch) giveUp(ctx context.Context, id, name string) (closed, stop bool) {
	look, err := lookForMarker(ctx, s.store, id)
	if err != nil {
		return false, false
	}
	if look.state == markerAbsent {
		stored, err := s.store.Get(ctx, name)
		if err != nil {
			return false, false
		}
		facts := readRecordFacts(stored.Data)
		if !markable(id, facts) {
			return false, false
		}
		if s.judgements == 0 {
			return false, true
		}
		s.judgements--
		look, err = s.giving.markActive(ctx, id, facts)
		if err != nil {
			return false, false
		}
	}
	if look.state == markerMarked {
		taken, err := s.giving.takeUp(ctx, look)
		if err != nil {
			return false, false
		}
		look = taken
	}
	s.giving.remember(id, look)
	return look.state == markerClosed, false
}

// heldMarkerSearch is the task Markers.
type heldMarkerSearch struct {
	store  TimedStore
	giving *heldGivingUp

	walk *heldWalk
	// closed remembers the markers most recently seen closed.
	closed *heldRemembered[struct{}]
}

func newHeldMarkerSearch(store TimedStore, giving *heldGivingUp) *heldMarkerSearch {
	return &heldMarkerSearch{
		store: store, giving: giving,
		walk:   &heldWalk{store: store, prefixes: []string{lostPrefix}},
		closed: newHeldRemembered[struct{}](heldSearchRemembered),
	}
}

// run is one run: at most four minutes.
func (s *heldMarkerSearch) run(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, heldSearchFor)
	defer cancel()
	s.walk.run(ctx, s.visit)
}

// visit looks at one object under lost/. A marker that is not closed is
// taken up. What does not read as a marker authorizes nothing and is left.
func (s *heldMarkerSearch) visit(ctx context.Context, _ string, object ObjectMeta) bool {
	id, ok := batchIDOfMarker(object.Name)
	if !ok {
		return true
	}
	if _, known := s.closed.get(object.Name, object.Generation); known {
		return true
	}
	look, err := lookForMarker(ctx, s.store, id)
	if err != nil {
		return true
	}
	s.giving.remember(id, look)
	if look.state == markerMarked {
		taken, err := s.giving.takeUp(ctx, look)
		if err == nil {
			look = taken
		}
	}
	if look.state == markerClosed {
		s.closed.put(object.Name, look.generation, struct{}{})
	}
	return true
}

// heldRunEvery starts a run, and the next one heldSearchEvery after that one
// began, until ctx ends.
func heldRunEvery(ctx context.Context, run func(context.Context)) {
	for {
		began := time.Now()
		panicguard.Step("held_search", "", func() { run(ctx) })
		wait := heldSearchEvery - time.Since(began)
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
