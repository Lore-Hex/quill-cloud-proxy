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

// A sealed job that is due is started before the tick asks the book anything,
// and so whatever the book answers.
func TestSealedPoolLookComesBeforeTheBook(t *testing.T) {
	for name, silent := range map[string]error{
		"the book answers":             nil,
		"the book does not answer":     errors.New("no answer"),
		"the book is not there":        &trustedrouter.ControlPlaneError{StatusCode: 404},
		"the book says the Pool's off": &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable"},
		"the book has an error":        &trustedrouter.ControlPlaneError{StatusCode: 500},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			asked := 0
			w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				if asked++; !w.service.auctionWorker.isInFlight(w.id) {
					t.Error("the book was asked before the job was started")
				}
				return &trustedrouter.AuctionOrdersReadyResult{}, silent
			}
			if seen := w.tick(t, w.service); seen.started != "1" || asked != 1 {
				t.Fatalf("started %q, the book was asked %d times", seen.started, asked)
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
// reached. The interval counts as used: the ticks in between are for other
// work.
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

// A tick that finds no free worker does not use up the look's interval: the
// look comes with the first worker that is free.
func TestSealedPoolLookWaitsForAFreeWorker(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	w.silentBook()
	busy := make(chan struct{})
	for _, id := range []string{"one", "two"} {
		if status := w.service.tryStartAuctionBatch(t.Context(), id, func(context.Context) { <-busy }); status != auctionStartStarted {
			t.Fatalf("control: start = %v", status)
		}
	}
	w.storeCalls()
	w.service.runAuctionTick(t.Context())
	if reads, lists := w.storeCalls(); len(reads)+len(lists) != 0 {
		t.Fatalf("without a free worker: read %q, listed %q", reads, lists)
	}
	close(busy)
	w.service.waitAuctionWorkerIdle()
	w.wait(t, 15*time.Second)
	if seen := w.tick(t, w.service); seen.started != "1" {
		t.Fatalf("with free workers: %+v", seen)
	}
}

// A look comes once in the interval of the scan, with the book's answer and
// without it, also when its listing failed. The scan keeps its own.
func TestSealedPoolLookKeepsItsInterval(t *testing.T) {
	for name, c := range map[string]struct {
		silent, broken bool
		// want is how often each tick lists the jobs, one every 15 seconds.
		want []int
	}{
		"the book is silent":  {silent: true, want: []int{1, 0, 0, 0, 1, 0, 0, 0, 1}},
		"the book answers":    {want: []int{2, 0, 0, 0, 2, 0, 0, 0, 2}},
		"no listing succeeds": {silent: true, broken: true, want: []int{1, 0, 0, 0, 1, 0, 0, 0, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			if c.silent {
				w.silentBook()
			}
			if c.broken {
				w.store.beforeList = func(context.Context, string) error { return errors.New("no listing") }
			}
			var got []int
			for range c.want {
				got = append(got, w.tick(t, w.service).lists)
				w.wait(t, 15*time.Second)
			}
			if !slices.Equal(got, c.want) {
				t.Fatalf("listings of each tick = %v, want %v", got, c.want)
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
// the jobs behind it, at the first look and at every later one. Once it can be
// read it is started like the others.
func TestSealedPoolLookPassesOverWhatItCannotRead(t *testing.T) {
	first := auctionActiveJobName(poolIDOf("0"))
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
	readable := func(w *sealedPoolWork) { w.hooks.setBeforeGet(nil) }
	for name, c := range map[string]struct {
		spoil func(*testing.T, *sealedPoolWork)
		mend  func(*sealedPoolWork)
	}{
		"the store does not give it": {spoil: unreadable(first, errors.New("no answer")), mend: readable},
		"gone since the listing":     {spoil: unreadable(first, ErrNotFound), mend: readable},
		"nor its manifest":           {spoil: unreadable(auctionManifestObjectName(poolIDOf("0")), errors.New("no answer")), mend: readable},
		"nor whether it is given up": {spoil: unreadable(lostMarkerName(poolIDOf("0")), errors.New("no answer")), mend: readable},
		"of a newer format":          {spoil: envelope(func(e *format3.Envelope) { e.Schema = unknownSchema })},
		"not as it was written":      {spoil: envelope(func(e *format3.Envelope) { e.MAC[0] ^= 1 })},
		"in an epoch not held here":  {spoil: envelope(func(e *format3.Envelope) { e.Epoch[0] ^= 1 })},
		"no record":                  {spoil: func(t *testing.T, w *sealedPoolWork) { w.put(t, first, []byte("{")) }},
		"without its manifest": {spoil: func(_ *testing.T, w *sealedPoolWork) {
			w.store.mu.Lock()
			defer w.store.mu.Unlock()
			delete(w.store.objects, auctionManifestObjectName(poolIDOf("0")))
		}},
		"given up": {spoil: func(t *testing.T, w *sealedPoolWork) {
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
			c.spoil(t, w)
			for look := range 3 {
				if seen := w.tick(t, w.service); seen.started != "1" {
					t.Fatalf("look %d = %+v", look, seen)
				}
				w.wait(t, time.Minute)
			}
			if c.mend == nil {
				return
			}
			c.mend(w)
			if seen := w.tick(t, w.service); seen.started != "01" {
				t.Fatalf("once it can be read: %+v", seen)
			}
		})
	}
}

// A look ends at its time limit, with one job dealt with at least, and goes on
// from there at the next tick. A gateway without the Pool's clients, which has
// nothing else to do, makes that tick soon.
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
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			for _, digit := range []string{"2", "3", "4"} {
				plantSealed(t, w, digit, sealedPoolRegistered)
			}
			plantSealed(t, w, "5", sealedPoolEndingNow)
			alone := w.workerOn(t, "worker-alone", w.hooks, false)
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
				if seen := w.tick(t, alone); seen != want {
					t.Fatalf("tick %d = %+v, want %+v", tick, seen, want)
				}
			}
			// Now its interval is used up.
			if seen := w.tick(t, alone); seen.read != "" || seen.lists != 0 {
				t.Fatalf("after the last job: %+v", seen)
			}
		})
	}
}

// What a look reads of ordinary jobs does not count against the time that the
// tick has for the ready orders.
func TestSealedPoolLookTakesNoTimeFromTheReadyOrders(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	w.hooks.setBeforeGet(func(_ context.Context, name string) error {
		if _, ok := poolDigitOf(name); ok {
			w.serviceClock.advance(6 * time.Second)
		}
		return nil
	})
	page := make([]trustedrouter.AuctionReadyOrder, auctionReadyLimit)
	for i := range page {
		page[i].OrderID = fmt.Sprintf("order-%03d", i)
	}
	w.grants.readyFn = func(_ context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		if req.AfterOrderID != "" {
			return &trustedrouter.AuctionOrdersReadyResult{}, nil
		}
		w.serviceClock.advance(5 * time.Second)
		return &trustedrouter.AuctionOrdersReadyResult{Orders: page}, nil
	}
	if seen := w.tick(t, w.service); seen.read != "1" {
		t.Fatalf("control: %+v", seen)
	}
	if n := len(w.grants.readyReqs); n != 2 {
		t.Fatalf("%d pages of ready orders were asked for, want 2", n)
	}
}

// A look does not read the record of a job that a worker of this gateway has in
// hand.
func TestSealedPoolLookLeavesAJobInHand(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	plantSealed(t, w, "2", nil)
	w.silentBook()
	inHand := make(chan struct{})
	if status := w.service.tryStartAuctionBatch(t.Context(), w.id, func(context.Context) { <-inHand }); status != auctionStartStarted {
		t.Fatalf("control: start = %v", status)
	}
	w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		close(inHand)
		return nil, errors.New("no answer")
	}
	if seen := w.tick(t, w.service); seen.read != "2" || seen.started != "2" {
		t.Fatalf("the tick = %+v", seen)
	}
}

// A look does not read an ordinary job either that the scan has read before.
func TestSealedPoolLookLearnsFromTheScan(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	plantOrdinary(t, w, "2", false, sealedPoolRegistered)
	plantOrdinary(t, w, "3", true, sealedPoolRegistered)
	if !w.service.runAuctionScan(t.Context()) {
		t.Fatal("control: the scan did not run")
	}
	w.silentBook()
	if seen := w.tick(t, w.service); seen.read != "1" {
		t.Fatalf("the tick = %+v", seen)
	}
}

// A record that changed after the look has read it is read again by the scan.
func TestPoolScanReadsAChangedRecordAgain(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	name := plantOrdinary(t, w, "2", false, func(aj *auctionJob) {
		sealedPoolRegistered(aj)
		aj.NextAttemptAt = 1
	})
	letGo, _ := w.store.object(name)
	plantOrdinary(t, w, "2", false, sealedPoolRegistered)
	w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		// Another gateway lets the job go meanwhile, with a try to be made now.
		putUnseen(w.store, name, letGo.data)
		return &trustedrouter.AuctionOrdersReadyResult{}, nil
	}
	if seen := w.tick(t, w.service); seen.started != "2" {
		t.Fatalf("the tick = %+v", seen)
	}
}

// The look keeps only so much of what it read, and only until the next look.
func TestSealedPoolLookHandsOverOnlySoMuch(t *testing.T) {
	look := newSealedPoolLook(nil)
	look.begin()
	object := func(name string, size int) (ObjectMeta, StoredObject) {
		return ObjectMeta{Name: name, Generation: 7}, StoredObject{Name: name, Generation: 7, Data: make([]byte, size)}
	}
	first, firstStored := object("first", sealedPoolLookHandsOver-1)
	second, secondStored := object("second", 2)
	third, thirdStored := object("third", 1)
	look.leaveToScan(first.Name, firstStored)
	look.leaveToScan(second.Name, secondStored)
	look.leaveToScan(third.Name, thirdStored)
	if _, ok := look.take(first); !ok {
		t.Error("the first record was not handed over")
	}
	if _, ok := look.take(first); ok {
		t.Error("it was handed over twice")
	}
	if _, ok := look.take(second); ok {
		t.Error("more was kept than there is room for")
	}
	look.begin()
	if _, ok := look.take(third); ok {
		t.Error("the next look kept what the last one read")
	}
	for _, name := range []string{"first", "second", "third"} {
		if sealed, known := look.sealed.get(name, 0); !known || sealed || look.has(name) {
			t.Errorf("%s: known %v, sealed %v", name, known, sealed)
		}
	}
}
