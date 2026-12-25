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

// timeline runs the ticks of svc as the worker's loop does, each as long after
// the last one as that one says, up to a time. takes is how long the store takes
// to read an object. It returns what each tick did, behind the second at which it
// began: whether it asked the book and had an answer (a) or none (-), the digits
// of the jobs whose records it read, and behind a + those of the jobs that a
// worker began to take.
func (w *sealedPoolWork) timeline(t *testing.T, svc *Service, until time.Duration, takes func(name string) time.Duration) string {
	t.Helper()
	var askedAgain time.Time
	w.hooks.setBeforeGet(func(ctx context.Context, name string) error {
		if read := takes(name); read > 0 {
			return readFor(ctx, w.serviceClock, read, askedAgain)
		}
		return nil
	})
	asked, book := "", w.grants.readyFn
	w.grants.readyFn = func(ctx context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		result, err := &trustedrouter.AuctionOrdersReadyResult{}, error(nil)
		if book != nil {
			result, err = book(ctx, req)
		}
		if err != nil {
			asked, askedAgain = asked+"-", w.serviceClock.now().Add(time.Minute)
		} else {
			asked, askedAgain = asked+"a", w.serviceClock.now().Add(15*time.Second)
		}
		return result, err
	}
	defer func() { w.grants.readyFn = book }()
	var ticks []string
	for began := w.serviceClock.now(); ; {
		at := w.serviceClock.now().Sub(began)
		if at > until {
			return strings.Join(ticks, " ")
		}
		asked = ""
		seen := w.tick(t, svc)
		did := asked + seen.read
		if seen.started != "" {
			did += "+" + seen.started
		}
		ticks = append(ticks, fmt.Sprintf("%v:%s", at.Seconds(), did))
		w.wait(t, seen.wait)
	}
}

// recordsTake has the store take this long for the record of each of these jobs,
// and no time for anything else.
func recordsTake(digits string, read time.Duration) func(name string) time.Duration {
	return func(name string) time.Duration {
		if digit, ok := poolDigitOf(name); ok && strings.Contains(digits, digit) {
			return read
		}
		return 0
	}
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
	case <-time.After(2 * time.Minute):
		t.Fatal("no tick")
	}
	alone.waitAuctionWorkerIdle()
	if w.generation(w.name) == before {
		t.Error("no worker took the job")
	}
	end()
	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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
// comes only when the first question of a tick had no answer, or beside a scan
// that could not list the jobs.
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
		"it answers, and no listing":      {book: "aaaaaaaaa", broken: true, want: "200020002"},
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
		"marked as an ordinary one":  {spoil: envelope(func(e *format3.Envelope) { e.Schema = format3.RecordSchema })},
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
// from there 15 seconds later. While the book is silent it does so between two
// questions, in ticks that do not ask the book: that is asked a minute after the
// question that it did not answer, however long the look takes. A read that is
// on its way then is given up. A look that has reached the last job comes again
// when its interval is over.
func TestSealedPoolLookStopsAtItsTimeLimit(t *testing.T) {
	for name, c := range map[string]struct {
		// Each listing takes the time list, and the record of each of the jobs
		// in slow the time read.
		list, read time.Duration
		slow       string
		// What the ticks do while the book is silent, and on a gateway without
		// the Pool's clients.
		silent, alone string
	}{
		"within the limit": {slow: "12345", read: 900 * time.Millisecond,
			silent: "0:-12345+5 60:-1234 120:-1234", alone: "0:12345+5 64.5:1234"},
		"over it with the last one": {slow: "12345", read: 1200 * time.Millisecond,
			silent: "0:-12345+5 60:-1234 120:-1234", alone: "0:12345+5 66:1234"},
		"over it on the way": {slow: "12345", read: 2 * time.Second,
			silent: "0:-123 21:45+5 60:- 120:-123", alone: "0:123 21:45+5 85:123 106:4"},
		"at the limit": {slow: "12345", read: 2500 * time.Millisecond,
			silent: "0:-12 20:34 40:5+5 60:- 120:-12", alone: "0:12 20:34 40:5+5 102.5:12"},
		"the listing takes it all": {list: 6 * time.Second,
			silent: "0:-1 21:2 42:3 60:-4 81:5+5 120:-", alone: "0:1 21:2 42:3 63:4 84:5+5"},
		"longer than the last tick before the book is asked": {slow: "12345", read: 13 * time.Second,
			silent: "0:-1 28:2 56:3 60:-3 88:4 116:5 120:-5+5", alone: "0:1 28:2 56:3 84:4 112:5+5"},
		"the first read is longer than a minute": {slow: "1", read: 100 * time.Second,
			silent: "0:-1 60:-2345+5 120:-1", alone: "0:1 115:2345+5"},
		"the second one is": {slow: "2", read: 100 * time.Second,
			silent: "0:-12 60:-2 120:-345+5", alone: "0:12 115:345+5"},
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
				w.store.beforeList = func(context.Context, string) error {
					w.serviceClock.advance(c.list)
					return nil
				}
				want := c.alone
				if clients {
					want = c.silent
				}
				if did := w.timeline(t, svc, 2*time.Minute, recordsTake(c.slow, c.read)); did != want {
					t.Fatalf("the ticks did %q, want %q", did, want)
				}
			})
		}
	}
}

// Three jobs, of which the third still has to be registered. The book does not say
// what is ready, but it would take the order. The turn of the third job comes four
// seconds before the book is asked again, and one of its reads takes five. The next
// look begins with it and has the time, so the order is registered. When the second
// job cannot be read at all, the next look tries it once more in the same way, and
// the one after that goes on behind it.
func TestSealedPoolLookBeginsAgainWithTheJobThatWasCutOff(t *testing.T) {
	for object, nameOf := range map[string]func(id string) string{
		"the record": auctionActiveJobName, "the manifest": auctionManifestObjectName, "the look for the marker": lostMarkerName,
	} {
		for name, c := range map[string]struct {
			// The first job's record takes 13 seconds, and this object of the
			// other two as long as second and third say.
			second, third time.Duration
			// last is when the last tick begins.
			last time.Duration
			want string
		}{
			"there is time in the next look": {second: 13 * time.Second, third: 5 * time.Second,
				last: time.Minute, want: "0:-1 28:2 56:3 60:-3+3"},
			"it never comes back": {second: time.Hour,
				last: 2 * time.Minute, want: "0:-1 28:2 60:-2 120:-3+3"},
		} {
			t.Run(object+", "+name, func(t *testing.T) {
				w := newSealedPoolWork(t, sealedPoolRegistered)
				plantSealed(t, w, "2", sealedPoolRegistered)
				plantSealed(t, w, "3", nil)
				w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
					return nil, errors.New("no answer")
				}
				// Three questions to the book are left until the order can no longer
				// be registered.
				w.waitTo(t, w.registerBefore()-180)
				reads := map[string]time.Duration{
					auctionActiveJobName(poolIDOf("1")): 13 * time.Second, nameOf(poolIDOf("2")): c.second, nameOf(poolIDOf("3")): c.third,
				}
				takes := func(name string) time.Duration {
					if w.service.auctionWorker.isInFlight(poolIDOf("3")) {
						// What the pass reads itself is not the look's.
						return 0
					}
					return reads[name]
				}
				if did := w.timeline(t, w.service, c.last, takes); did != c.want {
					t.Fatalf("the ticks did %q, want %q", did, c.want)
				}
				if len(w.orders.registerReqs) != 1 || w.orders.registerReqs[0].BatchID != poolIDOf("3") {
					t.Fatalf("registered: %+v", w.orders.registerReqs)
				}
			})
		}
	}
}

// A look is over when the book is asked again. A read without an end is given
// up then, and the look goes on behind that job in the next tick, because it
// had begun with it right after a question.
func TestSealedPoolLookEndsWhenTheBookIsAsked(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	endless := plantOrdinary(t, w, "0", false, sealedPoolRegistered)
	w.silentBook()
	w.hooks.setBeforeGet(func(ctx context.Context, name string) error {
		if name != endless {
			return nil
		}
		if until, limited := ctx.Deadline(); !limited || time.Until(until) > w.service.auction.QuietPollInterval {
			t.Errorf("the read has until %v (%t), want it to end when the book is asked", until, limited)
		}
		select {
		case <-ctx.Done():
			w.serviceClock.advance(w.service.auction.QuietPollInterval)
			return ctx.Err()
		case <-time.After(2 * time.Minute):
			t.Error("the read was not given up")
			return errors.New("no answer")
		}
	})
	// This much time really passes in the first tick.
	w.service.auction.QuietPollInterval = 10 * time.Millisecond
	first := w.tick(t, w.service)
	w.service.auction.QuietPollInterval = time.Minute
	second := w.tick(t, w.service)
	if first.read != "0" || first.started != "" || second.read != "1" || second.started != "1" {
		t.Fatalf("the ticks = %+v and %+v", first, second)
	}
}

// The time that a look has for its reads is not that of the passes that it
// starts: they go on when it is over.
func TestSealedPoolPassGoesOnAfterItsLook(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	w.silentBook()
	w.waitTo(t, w.endBound()+45)
	over := make(chan struct{})
	w.hooks.setBeforePut(func(name string) error {
		if name == w.name {
			<-over
		}
		return nil
	})
	w.service.runAuctionTick(t.Context())
	if !w.service.auctionWorker.isInFlight(w.id) {
		t.Error("control: no pass is on its way")
	}
	close(over)
	w.service.waitAuctionWorkerIdle()
	w.requireFinished(t, sealedPoolEnd{status: StatusExpired, codes: notRun(3)})
}

// While the scan cannot list the stored jobs, the look finds the sealed ones
// that are due. It keeps its own place, so it gets on although each listing
// that fails has the scan begin at the beginning. The book is asked every 15
// seconds as before, and a look that has to go on does so in the next ticks.
// Once the scan has listed the jobs again no look comes any more.
func TestSealedPoolLookStandsInForAScanWithoutAListing(t *testing.T) {
	for name, c := range map[string]struct {
		// ordinary are the jobs whose records take 6 seconds each.
		ordinary string
		// fails says whether the listing of this number, from 1 on, fails.
		// scan tells that it is one of the scan's.
		fails func(n int, scan bool, at time.Duration) bool
		until time.Duration
		// want is what the ticks do. listed has all listings, each with its
		// second: s and l are those of the scan and the look, and a ! says that
		// it failed.
		want, listed string
	}{
		"every other listing fails": {
			ordinary: "0", fails: func(n int, _ bool, _ time.Duration) bool { return n%2 == 0 }, until: 105 * time.Second,
			want:   "0:a0 21:a0 36:a 51:a 66:a 81:a0 102:a1+1",
			listed: "0s 21s! 21l 36l! 81s 102s! 102l",
		},
		"the scan's fail for a time": {
			ordinary: "023", fails: func(_ int, scan bool, at time.Duration) bool { return scan && at < 100*time.Second }, until: 195 * time.Second,
			want:   "0:a0 15:a12+1 30:a3 45:a 60:a 75:a 90:a 105:a 120:a0 141:a2 162:a3 183:a",
			listed: "0s! 0l 15l 30l 60s! 90l 120s 141s 162s",
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			for _, digit := range strings.Split(c.ordinary, "") {
				plantOrdinary(t, w, digit, false, sealedPoolRegistered)
			}
			// The end of the sealed job was 45 seconds ago.
			w.waitTo(t, w.endBound()+45)
			began := w.serviceClock.now()
			since := func() time.Duration { return w.serviceClock.now().Sub(began) }
			var listed []string
			refuse := func(scan bool) error {
				listing := fmt.Sprintf("%v%s", since().Seconds(), map[bool]string{true: "s", false: "l"}[scan])
				if c.fails(len(listed)+1, scan, since()) {
					listed = append(listed, listing+"!")
					return errors.New("no listing")
				}
				listed = append(listed, listing)
				return nil
			}
			svc := w.workerOn(t, "worker-b", &listingStore{finishHookStore: w.hooks, refuse: refuse}, true)
			if did := w.timeline(t, svc, c.until, recordsTake(c.ordinary, 6*time.Second)); did != c.want {
				t.Errorf("the ticks did %q, want %q", did, c.want)
			}
			if listings := strings.Join(listed, " "); listings != c.listed {
				t.Errorf("the listings were %q, want %q", listings, c.listed)
			}
		})
	}
}

// listingStore asks refuse for each listing whether it fails, and tells whether
// it is one of the scan's, which goes page by page.
type listingStore struct {
	*finishHookStore
	refuse func(scan bool) error
}

func (s *listingStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if err := s.refuse(true); err != nil {
		return nil, "", err
	}
	return s.finishHookStore.List(ctx, prefix, limit, pageToken)
}

func (s *listingStore) ListAfter(ctx context.Context, prefix, after string, limit int) ([]ObjectMeta, bool, error) {
	if err := s.refuse(false); err != nil {
		return nil, false, err
	}
	return s.finishHookStore.ListAfter(ctx, prefix, after, limit)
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

// A look reads the record of an ordinary job once, and again when it was
// written since, and the record of a sealed one every time. The scan reads all
// of them, whatever a look has read.
func TestSealedPoolLookReadsAnOrdinaryJobOnce(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	plantOrdinary(t, w, "2", false, sealedPoolRegistered)
	plantOrdinary(t, w, "3", true, sealedPoolRegistered)
	w.silentBook()
	for look, want := range []string{"123", "12", "1", "13", "1"} {
		if seen := w.tick(t, w.service); seen.read != want {
			t.Fatalf("look %d = %+v, want %q read", look, seen, want)
		}
		switch look {
		case 0:
			plantOrdinary(t, w, "2", false, sealedPoolRegistered)
		case 2:
			plantOrdinary(t, w, "3", true, sealedPoolRegistered)
		}
		w.wait(t, time.Minute)
	}
	w.grants.readyFn = nil
	if seen := w.tick(t, w.service); seen.read != "123" || seen.lists != 1 {
		t.Fatalf("the scan = %+v", seen)
	}
}

// passesOf makes the ticks of w.service for a time, each as long after the last
// one as that one says. Each pass over a job holds its worker for the time holds,
// up to the next tick. It returns at which second the workers took which jobs.
func (w *sealedPoolWork) passesOf(t *testing.T, until, holds time.Duration) string {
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
	soon := func(what string, came func() bool) {
		t.Helper()
		for end := time.Now().Add(2 * time.Minute); !came(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	began := map[string]time.Duration{}
	end := func(digit string) {
		close(isOver(digit))
		soon("a pass does not end", func() bool { return !working(digit) })
		mu.Lock()
		delete(over, digit)
		delete(writes, digit)
		mu.Unlock()
		delete(began, digit)
	}
	digits := strings.Split("0123456789", "")
	var passes []string
	for at := time.Duration(0); at <= until; {
		for digit, since := range began {
			if at-since >= holds {
				end(digit)
			}
		}
		wait := w.service.runAuctionTick(t.Context())
		// A pass that has nothing to do ends without a write.
		soon("a pass does not begin", func() bool {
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
		at += wait
		w.wait(t, wait)
	}
	for digit := range began {
		end(digit)
	}
	w.hooks.setBeforePut(nil)
	return strings.Join(passes, " ")
}

// Jobs that the scan finds due, each of which holds one of the two workers for
// so long that both are free again only when the next scan is due, and orders
// that the book lists at every question. After a scan that has given a worker to
// a sealed job, the orders come first, and the scan that is due has the workers
// that they leave, in the same tick. When they leave none, the scan comes first
// at the next one. After a scan that has given no worker to a sealed job, the
// next scan comes first as before, also when there was one that had to wait.
func TestPoolScanAndReadyOrdersTakeTurns(t *testing.T) {
	for name, c := range map[string]struct {
		// The jobs that are due, by the digit of their names, and those whose
		// orders the book lists.
		ordinary, sealed, ready string
		want                    string
	}{
		"sealed jobs":                      {sealed: "123456", ready: "8", want: "0:12 60:38 120:48 180:58"},
		"ordinary jobs":                    {ordinary: "23456", ready: "8", want: "0:23 60:45 120:68 180:23"},
		"sealed jobs behind ordinary ones": {ordinary: "23", sealed: "456", ready: "8", want: "0:23 60:45 120:68 180:8"},
		"an ordinary job behind sealed":    {ordinary: "3", sealed: "12", ready: "8", want: "0:12 60:38 120:8 180:12"},
		"as many orders as workers":        {sealed: "1234", ready: "89", want: "0:12 60:89 120:34 180:89"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, func(aj *auctionJob) {
				if !strings.HasPrefix(c.sealed, "1") {
					// The scan meets a sealed job first then too, which is not due.
					sealedPoolRegistered(aj)
				}
			})
			for _, digit := range strings.Split(strings.TrimPrefix(c.sealed, "1"), "") {
				plantSealed(t, w, digit, nil)
			}
			for _, digit := range strings.Split(c.ordinary, "") {
				plantOrdinary(t, w, digit, false, nil)
			}
			w.silentBook()
			w.grants.readyFn = w.readyOrders(t, c.ready)
			// The time that an ordinary create has is over by then.
			w.wait(t, 10*time.Minute)
			if passes := w.passesOf(t, 195*time.Second, 50*time.Second); passes != c.want {
				t.Fatalf("the workers took %q, want %q", passes, c.want)
			}
		})
	}
}

// readyOrders stores an ordinary job for each of these digits and has the book
// list its order.
func (w *sealedPoolWork) readyOrders(t *testing.T, digits string) func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
	t.Helper()
	var orders []trustedrouter.AuctionReadyOrder
	for _, digit := range strings.Split(digits, "") {
		plantOrdinary(t, w, digit, true, sealedPoolRegistered)
		orders = append(orders, trustedrouter.AuctionReadyOrder{OrderID: auctionOrderIDForBatch(poolIDOf(digit)), BatchID: poolIDOf(digit)})
	}
	return func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{Orders: orders}, nil
	}
}

// The scan that comes after the ready orders reads a record for six seconds. The
// next question to the book comes as long after the ready orders as without it.
func TestPoolScanAfterTheReadyOrdersMovesNoQuestion(t *testing.T) {
	for name, c := range map[string]struct {
		// pages is how many questions of the tick the book answers.
		pages int
		wait  time.Duration
	}{
		"the book answers":                    {pages: 2, wait: 9 * time.Second},
		"it does not answer for the 2nd page": {pages: 1, wait: 54 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			w.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name == w.name {
					w.serviceClock.advance(6 * time.Second)
				}
				return nil
			})
			asked := 0
			w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				if asked++; asked > c.pages {
					return nil, errors.New("no answer")
				}
				result := &trustedrouter.AuctionOrdersReadyResult{}
				if asked == 1 {
					// A whole page has another behind it.
					for i := range auctionReadyLimit {
						result.Orders = append(result.Orders, trustedrouter.AuctionReadyOrder{OrderID: fmt.Sprintf("order-%03d", i)})
					}
				}
				return result, nil
			}
			// As after a scan that has given a worker to a sealed job.
			w.service.auctionWorker.readyFirst = true
			want := poolTick{read: "1", lists: 1, wait: c.wait}
			if seen := w.tick(t, w.service); seen != want || asked != 2 {
				t.Fatalf("the tick = %+v, want %+v, the book was asked %d times", seen, want, asked)
			}
		})
	}
}

// The book answers every second question only. While it does not, the look finds
// the sealed jobs that are due. That takes no turn from the scan: it comes first
// when the book answers, or right after the ready orders when the last scan has
// started a sealed job, and it finds the ordinary jobs that are due. That is so
// whether the book lists an order or none, and also when the look's job still has
// one of the two workers.
func TestPoolScanComesWhenTheBookAnswersNowAndThen(t *testing.T) {
	for name, c := range map[string]struct {
		// first says whether the book answers the first question.
		first bool
		// The jobs that are due, by the digit of their names. Job 8 has nothing
		// due but its order, when the book lists that.
		sealed, ordinary, ready string
		// holds is how long a pass over a job lasts.
		holds time.Duration
		want  string
	}{
		"the look is first": {sealed: "1", ordinary: "23", ready: "8", holds: 50 * time.Second,
			want: "0:1 60:23 135:8 150:1 210:23"},
		"the look is first, no order ready": {sealed: "1", ordinary: "23", holds: 50 * time.Second,
			want: "0:1 60:23 150:1 210:23"},
		"the look's job goes on": {sealed: "1", ordinary: "23", ready: "8", holds: 70 * time.Second,
			want: "0:1 60:2 135:38 210:12"},
		"the look's job goes on, no order ready": {sealed: "1", ordinary: "23", holds: 70 * time.Second,
			want: "0:1 60:2 135:3 150:1 210:2"},
		"the scan is first": {first: true, sealed: "12", ordinary: "3", ready: "8", holds: 50 * time.Second,
			want: "0:12 75:38 150:8 165:1 225:23"},
		"the scan is first, no order ready": {first: true, sealed: "12", ordinary: "3", holds: 50 * time.Second,
			want: "0:12 75:3 150:12 225:3"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			for _, digit := range strings.Split(strings.TrimPrefix(c.sealed, "1"), "") {
				plantSealed(t, w, digit, nil)
			}
			for _, digit := range strings.Split(c.ordinary, "") {
				plantOrdinary(t, w, digit, false, nil)
			}
			plantOrdinary(t, w, "8", true, sealedPoolRegistered)
			w.silentBook()
			silent, ready, answers := w.grants.readyFn, w.readyOrders(t, c.ready), c.first
			w.grants.readyFn = func(ctx context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				defer func() { answers = !answers }()
				if answers {
					return ready(ctx, req)
				}
				return silent(ctx, req)
			}
			w.wait(t, 10*time.Minute)
			if passes := w.passesOf(t, 225*time.Second, c.holds); passes != c.want {
				t.Fatalf("the workers took %q, want %q", passes, c.want)
			}
		})
	}
}

// Only a sealed job that was given a worker has the ready orders come before
// the next scan. This one is due, and while the scan reads its record the last
// free workers get other work.
func TestPoolScanThatStartsNoSealedJobKeepsItsTurn(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	w.silentBook()
	w.grants.readyFn = w.readyOrders(t, "8")
	other := map[string]chan struct{}{"one": make(chan struct{}), "two": make(chan struct{})}
	w.hooks.setBeforeGet(func(_ context.Context, name string) error {
		for id, over := range other {
			if name == w.name {
				w.service.tryStartAuctionBatch(t.Context(), id, func(context.Context) { <-over })
			}
		}
		return nil
	})
	w.service.runAuctionTick(t.Context())
	defer w.service.waitAuctionWorkerIdle()
	defer close(other["two"])
	if w.service.auctionWorker.isInFlight(w.id) || !w.service.auctionWorker.isPoolFull() {
		t.Error("control: the workers do not have other work")
	}
	w.hooks.setBeforeGet(nil)
	w.wait(t, time.Minute)
	// One of the two is free when the next scan is due.
	close(other["one"])
	for w.service.auctionWorker.isInFlight("one") {
		time.Sleep(time.Millisecond)
	}
	took := make(chan string, 1)
	w.hooks.setBeforePut(func(name string) error {
		if digit, ok := poolDigitOf(name); ok {
			select {
			case took <- digit:
			default:
			}
		}
		return nil
	})
	w.service.runAuctionTick(t.Context())
	select {
	case digit := <-took:
		if digit != "1" {
			t.Errorf("the free worker took job %s", digit)
		}
	case <-time.After(2 * time.Minute):
		t.Error("no worker took a job")
	}
}
