package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// plantSealed stores one more sealed job, like that of sealedPoolWork, and
// returns the name of its record.
func plantSealed(t *testing.T, w *sealedPoolWork, digit string, change func(*auctionJob)) string {
	t.Helper()
	id, owner, requests := poolIDOf(digit), w.pool.OwnerLookupHash, defaultSealedRunRequests()
	name := auctionActiveJobName(id)
	aj := newSealedPoolJob(id, owner, CreateRequest{
		Endpoint: w.pool.Endpoint, Model: w.pool.Model, Requests: requests,
		pool: &auctionPoolConfig{
			Grade: w.pool.Grade, LimitBPS: w.pool.LimitBPS, LifetimeSeconds: w.pool.LifetimeSeconds,
			OnDeadline: w.pool.OnDeadline, MinPrivacy: w.pool.MinPrivacy, MaxPrice: w.pool.MaxPrice, FinishWithin: w.pool.FinishWithin,
		},
	}, time.Unix(w.pool.CreatedAt, 0))
	if change != nil {
		change(&aj)
	}
	manifest, h := sealSchema2Manifest(t, w.writer, sealedPoolManifest(aj, heldTestEpoch, sealedfmt.ManifestSeal{
		HeaderHash: [sealedfmt.HashSize]byte{0x33}, ResultSuite: sealedfmt.SuiteX25519, ResultKey: w.resultKey.PublicKey().Bytes(),
	}), auctionManifestObjectName(id))
	w.put(t, auctionManifestObjectName(id), manifest)
	bounds := make([]trustedrouter.AuctionRequestBound, len(requests))
	for i, item := range requests {
		bounds[i] = trustedrouter.AuctionRequestBound{int64(len(item.Body)), 16}
	}
	input, err := json.Marshal(auctionEncryptedPayload{APIKeyLookupHash: owner, Requests: requests, Bounds: bounds})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := w.writer.seal(h, auctionInputObjectName(id), input)
	if err != nil {
		t.Fatal(err)
	}
	w.put(t, auctionInputObjectName(id), encrypted)
	record, err := json.Marshal(aj)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := w.writer.sealRecord(h, name, record)
	if err != nil {
		t.Fatal(err)
	}
	w.put(t, name, encoded)
	return name
}

// sealedPoolEndingNow makes a record that of a job that is ending, which is
// due on every gateway.
func sealedPoolEndingNow(aj *auctionJob) {
	aj.Status, aj.Ending = StatusFinalizing, &sealedPoolEnding{Status: StatusExpired, Code: sealedNotRunCode}
}

// silentBook has the book answer nothing, neither the first question of a tick
// nor a registration. A job that is registering then stays so, and is due
// again after half a minute.
func (w *sealedPoolWork) silentBook() {
	silent := errors.New("no answer")
	w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return nil, silent
	}
	w.orders.registerFn = func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		return nil, silent
	}
}

// poolTick is what one tick did.
type poolTick struct {
	// started are the jobs that a worker began to take, and read those whose
	// records the tick read, by their digits and in the order of these.
	started, read string
	// lists is how often the tick listed the stored Pool jobs.
	lists int
	// wait is how long after it the next tick comes.
	wait time.Duration
}

// tick runs one tick of svc. A pass that it starts is held at its first
// write, the claim of its job, until the tick is over: so no worker becomes
// free under way, and nothing that a pass reads counts for the tick.
func (w *sealedPoolWork) tick(t *testing.T, svc *Service) poolTick {
	t.Helper()
	over := make(chan struct{})
	var mu sync.Mutex
	started := map[string]bool{}
	w.hooks.setBeforePut(func(name string) error {
		if digit, ok := poolDigitOf(name); ok {
			mu.Lock()
			started[digit] = true
			mu.Unlock()
			<-over
		}
		return nil
	})
	w.storeCalls()
	seen := poolTick{wait: svc.runAuctionTick(t.Context())}
	reads, lists := w.storeCalls()
	close(over)
	svc.waitAuctionWorkerIdle()
	w.hooks.setBeforePut(nil)
	for _, name := range reads {
		if digit, ok := poolDigitOf(name); ok {
			seen.read += digit
		}
	}
	for _, prefix := range lists {
		if prefix == auctionActivePrefix {
			seen.lists++
		}
	}
	mu.Lock()
	defer mu.Unlock()
	seen.started = strings.Join(slices.Sorted(maps.Keys(started)), "")
	return seen
}

// A tick asks the book before it lists or reads anything in the store. A
// sealed job that is due is then started whatever the book answers: by the
// scan when it does, and by the look when it does not.
func TestSealedPoolJobIsFoundWhateverTheBookAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		silent error
		wait   time.Duration
	}{
		"the book answers":             {wait: 15 * time.Second},
		"the book does not answer":     {silent: errors.New("no answer"), wait: time.Minute},
		"the book is not there":        {silent: &trustedrouter.ControlPlaneError{StatusCode: 404}, wait: time.Minute},
		"the book says the Pool's off": {silent: &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable"}, wait: time.Minute},
		"the book has an error":        {silent: &trustedrouter.ControlPlaneError{StatusCode: 500}, wait: time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			plantOrdinary(t, w, "2", false, sealedPoolRegistered)
			asked := 0
			w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				asked++
				if reads, lists := w.storeCalls(); len(reads)+len(lists) != 0 {
					t.Errorf("before the book was asked: read %q, listed %q", reads, lists)
				}
				return &trustedrouter.AuctionOrdersReadyResult{}, c.silent
			}
			want := poolTick{started: "1", read: "12", lists: 1, wait: c.wait}
			if seen := w.tick(t, w.service); seen != want || asked != 1 {
				t.Fatalf("the tick = %+v, want %+v, the book was asked %d times", seen, want, asked)
			}
		})
	}
}

// A gateway without the Pool's clients looks for the sealed jobs that it can
// end: one that was not registered in time, one that is ending, and any job
// after its hard end and the 45 seconds. It asks the book nothing.
func TestSealedPoolLookWithoutThePoolsClients(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*auctionJob)
		at     func(*sealedPoolWork) int64
		want   string
	}{
		"it can still be registered":      {at: func(w *sealedPoolWork) int64 { return w.registerBefore() - 1 }},
		"it was not registered in time":   {at: (*sealedPoolWork).registerBefore, want: "1"},
		"its order is registered":         {change: sealedPoolRegistered},
		"it is ending":                    {change: sealedPoolEndingNow, want: "1"},
		"in the 45 seconds":               {change: sealedPoolRegistered, at: func(w *sealedPoolWork) int64 { return w.endBound() + 44 }},
		"after the 45 seconds":            {change: sealedPoolRegistered, at: func(w *sealedPoolWork) int64 { return w.endBound() + 45 }, want: "1"},
		"never registered, after its end": {at: func(w *sealedPoolWork) int64 { return w.endBound() + 45 }, want: "1"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, c.change)
			alone := w.workerOn(t, "worker-alone", w.hooks, false)
			if c.at != nil {
				w.waitTo(t, c.at(w))
			}
			if seen := w.tick(t, alone); seen.started != c.want || seen.lists != 1 || seen.wait != time.Minute {
				t.Fatalf("the tick = %+v, want %q started", seen, c.want)
			}
			if n := len(w.orders.registerReqs) + len(w.orders.statusReqs) + len(w.orders.cancelReqs) + len(w.grants.readyReqs); n != 0 {
				t.Errorf("%d calls to the book", n)
			}
		})
	}
}

// Start runs the Pool's worker on such a gateway, and Stop waits for it.
func TestPoolWorkerRunsWithoutThePoolsClients(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolEndingNow)
	alone := w.workerOn(t, "worker-alone", w.hooks, false)
	// Only the loop waits this long, from one tick to the next.
	ticks := make(chan time.Duration)
	alone.auctionSleep = func(ctx context.Context, d time.Duration) error {
		if d < 15*time.Second {
			return ctx.Err()
		}
		select {
		case ticks <- d:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	before := w.generation(w.name)
	ctx, end := context.WithCancel(t.Context())
	defer end()
	alone.Start(ctx)
	select {
	case wait := <-ticks:
		if wait != time.Minute {
			t.Errorf("the next tick comes after %v", wait)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no tick")
	}
	alone.waitAuctionWorkerIdle()
	if w.generation(w.name) == before {
		t.Error("no worker took the job")
	}
	end()
	stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !alone.Stop(stopCtx) {
		t.Fatal("Stop did not join the worker")
	}
}

// With every worker busy a look stops, and the next one goes on from there. So
// jobs that are due again every time do not keep the others from being
// reached. The interval counts as used.
func TestSealedPoolLookGoesOnFromItsPlace(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	for _, digit := range []string{"2", "3", "4", "5"} {
		plantSealed(t, w, digit, nil)
	}
	w.silentBook()
	for look, want := range []string{"12", "34", "5", "12", "34"} {
		if seen := w.tick(t, w.service); seen.started != want || seen.lists != 1 {
			t.Fatalf("look %d = %+v, want %q started", look, seen, want)
		}
		w.wait(t, 45*time.Second)
		if seen := w.tick(t, w.service); seen.started != "" || seen.lists != 0 {
			t.Fatalf("before the interval of look %d was over: %+v", look, seen)
		}
		w.wait(t, 15*time.Second)
	}
}

// A look that finds no free worker does not use up its interval: the next tick
// looks. While the book is silent that tick comes after a minute as before, and
// on a gateway that does nothing but look it comes soon.
func TestSealedPoolLookWaitsForAFreeWorker(t *testing.T) {
	for name, c := range map[string]struct {
		clients bool
		wait    time.Duration
	}{
		"the book is silent":         {clients: true, wait: time.Minute},
		"without the Pool's clients": {wait: 15 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolEndingNow)
			w.silentBook()
			svc := w.workerOn(t, "worker-b", w.hooks, c.clients)
			busy := make(chan struct{})
			for _, id := range []string{"one", "two"} {
				if status := svc.tryStartAuctionBatch(t.Context(), id, func(context.Context) { <-busy }); status != auctionStartStarted {
					t.Fatalf("control: start = %v", status)
				}
			}
			w.storeCalls()
			if wait := svc.runAuctionTick(t.Context()); wait != c.wait {
				t.Errorf("without a free worker the next tick comes after %v, want %v", wait, c.wait)
			}
			if reads, lists := w.storeCalls(); len(reads)+len(lists) != 0 {
				t.Fatalf("without a free worker: read %q, listed %q", reads, lists)
			}
			close(busy)
			svc.waitAuctionWorkerIdle()
			w.wait(t, 15*time.Second)
			if seen := w.tick(t, svc); seen.started != "1" {
				t.Fatalf("with free workers: %+v", seen)
			}
		})
	}
}

// Once in the interval of the scan the jobs are listed, whether the book
// answers or not, also when a listing failed. The look keeps its own time, and
// comes only when the first question of a tick had no answer.
func TestSealedPoolLookKeepsItsInterval(t *testing.T) {
	for name, c := range map[string]struct {
		// book says for each tick, one every 15 seconds, whether the book
		// answers all its questions (a), only the first (f), or none (-).
		book   string
		broken bool
		// want is how often each tick lists the jobs.
		want string
	}{
		"the book is silent":              {book: "---------", want: "100010001"},
		"the book answers":                {book: "aaaaaaaaa", want: "100010001"},
		"it answers only the first":       {book: "fffffffff", want: "100010001"},
		"it falls silent":                 {book: "a--------", want: "110001000"},
		"it answers again":                {book: "--aaaaaaa", want: "101000100"},
		"it is silent, no listing either": {book: "---------", broken: true, want: "100010001"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			if c.broken {
				w.store.beforeList = func(context.Context, string) error { return errors.New("no listing") }
			}
			got := ""
			for tick, answers := range c.book {
				asked := 0
				w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
					asked++
					if answers == '-' || asked > 1 {
						return nil, errors.New("no answer")
					}
					result := &trustedrouter.AuctionOrdersReadyResult{}
					if answers == 'f' {
						// A whole page has another behind it.
						for i := range auctionReadyLimit {
							result.Orders = append(result.Orders, trustedrouter.AuctionReadyOrder{OrderID: fmt.Sprintf("order-%d-%03d", tick, i)})
						}
					}
					return result, nil
				}
				got += fmt.Sprint(w.tick(t, w.service).lists)
				if want := map[rune]int{'a': 1, 'f': 2, '-': 1}[answers]; asked != want {
					t.Fatalf("control: tick %d asked the book %d times, want %d", tick, asked, want)
				}
				w.wait(t, 15*time.Second)
			}
			if got != c.want {
				t.Fatalf("listings of the ticks = %s, want %s", got, c.want)
			}
		})
	}
}

// The look and the scan each keep their own time and place.
func TestSealedPoolLookAndScanKeepTheirPlaces(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	for _, digit := range []string{"2", "3"} {
		plantSealed(t, w, digit, nil)
	}
	w.silentBook()
	state := w.service.auctionWorker
	look, scanned := state.sealedLook, w.serviceClock.now().Add(-time.Second)
	state.lastScan, state.scanPageToken, state.scanAfterName = scanned, "a page", "a name"
	if seen := w.tick(t, w.service); seen.started != "12" {
		t.Fatalf("control: %+v", seen)
	}
	if !state.lastScan.Equal(scanned) || state.scanPageToken != "a page" || state.scanAfterName != "a name" {
		t.Errorf("the look moved the scan to %v %q %q", state.lastScan, state.scanPageToken, state.scanAfterName)
	}
	last, place := look.last, look.walk.done
	if place != auctionActiveJobName(poolIDOf("2")) {
		t.Fatalf("control: the look stands at %q", place)
	}
	state.scanPageToken, state.scanAfterName = "", ""
	if !w.service.runAuctionScan(t.Context()) {
		t.Fatal("control: the scan did not run")
	}
	w.service.waitAuctionWorkerIdle()
	if !look.last.Equal(last) || look.walk.done != place {
		t.Errorf("the scan moved the look to %v %q", look.last, look.walk.done)
	}
}

// A job whose record cannot be read, or not by this gateway, does not hold up
// the jobs behind it, at the first look and at every later one. Nothing is
// remembered of it: the first look after its record is as it was starts it like
// the others.
func TestSealedPoolLookPassesOverWhatItCannotRead(t *testing.T) {
	first, itsManifest := auctionActiveJobName(poolIDOf("0")), auctionManifestObjectName(poolIDOf("0"))
	envelope := func(change func(*format3.Envelope)) func(*testing.T, *sealedPoolWork) {
		return func(t *testing.T, w *sealedPoolWork) {
			t.Helper()
			object, _ := w.store.object(first)
			e, ok := format3.ParseEnvelope(object.data)
			if !ok {
				t.Fatal("control: no envelope")
			}
			change(&e)
			stored, err := e.Encode()
			if err != nil {
				t.Fatal(err)
			}
			w.put(t, first, stored)
		}
	}
	unreadable := func(object string, err error) func(*testing.T, *sealedPoolWork) {
		return func(_ *testing.T, w *sealedPoolWork) {
			w.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name == object {
					return err
				}
				return nil
			})
		}
	}
	for name, c := range map[string]struct {
		spoil func(*testing.T, *sealedPoolWork)
		// lost: nothing makes this job one that can be read again.
		lost bool
	}{
		"the store does not give it": {spoil: unreadable(first, errors.New("no answer"))},
		"gone since the listing":     {spoil: unreadable(first, ErrNotFound)},
		"nor its manifest":           {spoil: unreadable(itsManifest, errors.New("no answer"))},
		"nor whether it is given up": {spoil: unreadable(lostMarkerName(poolIDOf("0")), errors.New("no answer"))},
		"of a newer format":          {spoil: envelope(func(e *format3.Envelope) { e.Schema = unknownSchema })},
		"not as it was written":      {spoil: envelope(func(e *format3.Envelope) { e.MAC[0] ^= 1 })},
		"in an epoch not held here":  {spoil: envelope(func(e *format3.Envelope) { e.Epoch[0] ^= 1 })},
		"no record":                  {spoil: func(t *testing.T, w *sealedPoolWork) { w.put(t, first, []byte("{")) }},
		"no job":                     {spoil: func(t *testing.T, w *sealedPoolWork) { w.put(t, first, []byte("{}")) }},
		"without its manifest": {spoil: func(_ *testing.T, w *sealedPoolWork) {
			w.store.mu.Lock()
			defer w.store.mu.Unlock()
			delete(w.store.objects, itsManifest)
		}},
		"given up": {lost: true, spoil: func(t *testing.T, w *sealedPoolWork) {
			marker := format3.Marker{BatchID: poolIDOf("0"), Epoch: heldTestEpoch, Owner: w.pool.OwnerLookupHash, Phase: format3.PhaseMarked, At: w.custody()}
			data, err := marker.Encode()
			if err != nil {
				t.Fatal(err)
			}
			w.put(t, lostMarkerName(poolIDOf("0")), data)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			plantSealed(t, w, "0", nil)
			w.silentBook()
			record, _ := w.store.object(first)
			manifest, _ := w.store.object(itsManifest)
			c.spoil(t, w)
			for look := range 3 {
				if seen := w.tick(t, w.service); seen.started != "1" {
					t.Fatalf("look %d = %+v", look, seen)
				}
				w.wait(t, time.Minute)
			}
			w.hooks.setBeforeGet(nil)
			w.put(t, first, record.data)
			w.put(t, itsManifest, manifest.data)
			want := "01"
			if c.lost {
				want = "1"
			}
			if seen := w.tick(t, w.service); seen.started != want {
				t.Fatalf("once it is as it was: %+v, want %q started", seen, want)
			}
		})
	}
}

// A look ends at its time limit, with one job dealt with at least, and goes on
// from there at the next tick. That tick comes soon, also while the book is
// silent.
func TestSealedPoolLookStopsAtItsTimeLimit(t *testing.T) {
	for name, c := range map[string]struct {
		list, read time.Duration
		want       []string
	}{
		"within the limit":          {read: time.Second - time.Millisecond, want: []string{"12345"}},
		"over it on the way":        {read: 2 * time.Second, want: []string{"123", "45"}},
		"at the limit":              {read: 2500 * time.Millisecond, want: []string{"12", "34", "5"}},
		"the listing takes it all":  {list: 6 * time.Second, want: []string{"1", "2", "3", "4", "5"}},
		"over it with the last one": {read: 1001 * time.Millisecond, want: []string{"12345"}},
	} {
		for gateway, clients := range map[string]bool{"the book is silent": true, "without the Pool's clients": false} {
			t.Run(name+", "+gateway, func(t *testing.T) {
				w := newSealedPoolWork(t, sealedPoolRegistered)
				for _, digit := range []string{"2", "3", "4"} {
					plantSealed(t, w, digit, sealedPoolRegistered)
				}
				plantSealed(t, w, "5", sealedPoolEndingNow)
				w.silentBook()
				svc := w.workerOn(t, "worker-b", w.hooks, clients)
				w.hooks.setBeforeGet(func(_ context.Context, name string) error {
					if _, ok := poolDigitOf(name); ok {
						w.serviceClock.advance(c.read)
					}
					return nil
				})
				w.store.beforeList = func(context.Context, string) error {
					w.serviceClock.advance(c.list)
					return nil
				}
				for tick, read := range c.want {
					want := poolTick{read: read, lists: 1, wait: 15 * time.Second}
					if tick == len(c.want)-1 {
						want.started, want.wait = "5", time.Minute
					}
					if seen := w.tick(t, svc); seen != want {
						t.Fatalf("tick %d = %+v, want %+v", tick, seen, want)
					}
				}
				// Now its interval is used up.
				if seen := w.tick(t, svc); seen.read != "" || seen.lists != 0 {
					t.Fatalf("after the last job: %+v", seen)
				}
			})
		}
	}
}

// A look does not read the record of a job that a worker of this gateway has in
// hand.
func TestSealedPoolLookLeavesAJobInHand(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	other := plantSealed(t, w, "2", nil)
	w.silentBook()
	inHand := make(chan struct{})
	if status := w.service.tryStartAuctionBatch(t.Context(), w.id, func(context.Context) { <-inHand }); status != auctionStartStarted {
		t.Fatalf("control: start = %v", status)
	}
	w.storeCalls()
	w.service.runAuctionTick(t.Context())
	reads, _ := w.storeCalls()
	close(inHand)
	w.service.waitAuctionWorkerIdle()
	if slices.Contains(reads, w.name) || !slices.Contains(reads, other) {
		t.Fatalf("the look read %q", reads)
	}
}

// A look reads the record of an ordinary job once, however often it is written
// after that, and the record of a sealed one every time. The scan reads all of
// them, whatever a look has read.
func TestSealedPoolLookReadsAnOrdinaryJobOnce(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	plantOrdinary(t, w, "2", false, sealedPoolRegistered)
	plantOrdinary(t, w, "3", true, sealedPoolRegistered)
	w.silentBook()
	for look, want := range []string{"123", "1", "1"} {
		if seen := w.tick(t, w.service); seen.read != want {
			t.Fatalf("look %d = %+v, want %q read", look, seen, want)
		}
		plantOrdinary(t, w, "2", false, sealedPoolRegistered)
		w.wait(t, time.Minute)
	}
	w.grants.readyFn = nil
	if seen := w.tick(t, w.service); seen.read != "123" || seen.lists != 1 {
		t.Fatalf("the scan = %+v", seen)
	}
}

// passesOf makes the ticks of w.service for a time, one every 15 seconds, while
// each pass over a job holds its worker for 50 seconds. It returns at which
// second the workers took which jobs.
func (w *sealedPoolWork) passesOf(t *testing.T, until time.Duration) string {
	t.Helper()
	var mu sync.Mutex
	over, writes := map[string]chan struct{}{}, map[string]bool{}
	isOver := func(digit string) chan struct{} {
		mu.Lock()
		defer mu.Unlock()
		if over[digit] == nil {
			over[digit] = make(chan struct{})
		}
		return over[digit]
	}
	// A pass waits at its first write, the claim of its job.
	w.hooks.setBeforePut(func(name string) error {
		if digit, ok := poolDigitOf(name); ok {
			mu.Lock()
			writes[digit] = true
			mu.Unlock()
			<-isOver(digit)
		}
		return nil
	})
	working := func(digit string) bool { return w.service.auctionWorker.isInFlight(poolIDOf(digit)) }
	until30s := func(what string, came func() bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); !came(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	began := map[string]time.Duration{}
	end := func(digit string) {
		close(isOver(digit))
		until30s("a pass does not end", func() bool { return !working(digit) })
		mu.Lock()
		delete(over, digit)
		delete(writes, digit)
		mu.Unlock()
		delete(began, digit)
	}
	digits := strings.Split("0123456789", "")
	var passes []string
	for at := time.Duration(0); at <= until; at += 15 * time.Second {
		if at > 0 {
			w.wait(t, 15*time.Second)
		}
		for digit, since := range began {
			if at-since >= 50*time.Second {
				end(digit)
			}
		}
		w.service.runAuctionTick(t.Context())
		// A pass that has nothing to do ends without a write.
		until30s("a pass does not begin", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return !slices.ContainsFunc(digits, func(digit string) bool { return working(digit) && !writes[digit] })
		})
		took := ""
		for _, digit := range digits {
			if _, already := began[digit]; !already && working(digit) {
				began[digit] = at
				took += digit
			}
		}
		if took != "" {
			passes = append(passes, fmt.Sprintf("%d:%s", int(at.Seconds()), took))
		}
	}
	for digit := range began {
		end(digit)
	}
	w.hooks.setBeforePut(nil)
	return strings.Join(passes, " ")
}

// Six jobs that the scan finds due, each of which holds one of the two workers
// for so long that both are free again only when the next scan is due, and one
// ready order. After a scan that has given workers to sealed jobs, the order has
// the next free one, and the scan goes on at the tick after that. After a scan
// that has given none to a sealed job, the next scan comes first as before.
func TestPoolScanAndReadyOrdersTakeTurns(t *testing.T) {
	for name, c := range map[string]struct {
		sealed bool
		until  time.Duration
		want   string
	}{
		"sealed jobs":   {sealed: true, until: 195 * time.Second, want: "0:12 60:8 75:3 120:8 135:4 180:8 195:5"},
		"ordinary jobs": {until: 75 * time.Second, want: "0:23 60:45"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, func(aj *auctionJob) {
				if !c.sealed {
					// The scan meets a sealed job then too, which is not due.
					sealedPoolRegistered(aj)
				}
			})
			for _, digit := range []string{"2", "3", "4", "5", "6"} {
				if c.sealed {
					plantSealed(t, w, digit, nil)
				} else {
					plantOrdinary(t, w, digit, false, nil)
				}
			}
			plantOrdinary(t, w, "8", true, sealedPoolRegistered)
			w.silentBook()
			w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{
					{OrderID: auctionOrderIDForBatch(poolIDOf("8")), BatchID: poolIDOf("8")},
				}}, nil
			}
			// The time that an ordinary create has is over by then.
			w.wait(t, 10*time.Minute)
			if passes := w.passesOf(t, c.until); passes != c.want {
				t.Fatalf("the workers took %q, want %q", passes, c.want)
			}
		})
	}
}
