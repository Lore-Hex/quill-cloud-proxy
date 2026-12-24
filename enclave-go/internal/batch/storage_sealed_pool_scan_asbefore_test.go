package batch

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// What the look for sealed jobs leaves as it was. The tests of this file use
// nothing of the look, so they also hold for the worker without it.

// poolIDOf is the batch id made of one digit. The names of such jobs are
// listed in the order of the digits. The job of sealedPoolWork is "1".
func poolIDOf(digit string) string { return "batch_pool_" + strings.Repeat(digit, 32) }

// poolDigitOf is the digit of the job whose active record has this name.
func poolDigitOf(name string) (string, bool) {
	id, ok := auctionBatchIDFromActiveObject(name)
	if !ok {
		return "", false
	}
	return id[len(id)-1:], true
}

// plantOrdinary stores an ordinary Pool job beside the sealed one, created at
// the same time: held, with a manifest of its own and its input, or only the
// record in the format that a gateway without held storage writes. It returns
// the name of its record.
func plantOrdinary(t *testing.T, w *sealedPoolWork, digit string, held bool, change func(*auctionJob)) string {
	t.Helper()
	id, owner := poolIDOf(digit), w.pool.OwnerLookupHash
	name, manifestName := auctionActiveJobName(id), auctionManifestObjectName(id)
	aj := newAuctionJob(id, auctionOrderIDForBatch(id), owner, CreateRequest{
		Endpoint: w.pool.Endpoint, Model: w.pool.Model, Requests: defaultSealedRunRequests(),
		pool: &auctionPoolConfig{
			Grade: "efficient", LimitBPS: 5000, LifetimeSeconds: 28 * 86400,
			OnDeadline: auctionOnDeadlineCancel, MinPrivacy: auctionMinPrivacyConfidential, MaxPrice: "50%", FinishWithin: "28d",
		},
	}, time.Unix(w.pool.CreatedAt, 0))
	if change != nil {
		change(&aj)
	}
	record, err := json.Marshal(aj)
	if err != nil {
		t.Fatal(err)
	}
	if !held {
		w.put(t, name, record)
		return name
	}
	manifest, h, err := w.writer.sealManifest(format3.Manifest{
		BatchID: id, Kind: format3.KindPool, Owner: owner, Endpoint: aj.Endpoint, Model: aj.Model,
		Count: int64(aj.RequestCounts.Total), CreatedAt: aj.CreatedAt, Epoch: heldTestEpoch,
		DeadlineBound: aj.CreatedAt + int64(aj.LifetimeSeconds) + 3600,
		Pool: &format3.PoolTerms{
			OrderID: aj.OrderID, Grade: aj.Grade, LimitBPS: int64(aj.LimitBPS), LifetimeSeconds: int64(aj.LifetimeSeconds),
			OnDeadline: aj.OnDeadline, MinPrivacy: aj.MinPrivacy, MaxPrice: aj.MaxPrice, FinishWithin: aj.FinishWithin,
		},
	}, manifestName)
	if err != nil {
		t.Fatal(err)
	}
	w.put(t, manifestName, manifest)
	requests := defaultSealedRunRequests()
	input, err := json.Marshal(auctionEncryptedPayload{
		APIKeyLookupHash: owner, Requests: requests, Bounds: slices.Repeat([]trustedrouter.AuctionRequestBound{{100, 16}}, len(requests)),
	})
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := w.writer.seal(h, auctionInputObjectName(id), input)
	if err != nil {
		t.Fatal(err)
	}
	w.put(t, auctionInputObjectName(id), encrypted)
	encoded, err := w.writer.sealRecord(h, name, record)
	if err != nil {
		t.Fatal(err)
	}
	w.put(t, name, encoded)
	return name
}

// storeCalls takes what was read from the store and listed since it was asked
// last: every name as often as it was read, in order of names, and the
// prefixes in the order of the listings.
func (w *sealedPoolWork) storeCalls() (reads, lists []string) {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	reads, lists = w.store.gets, w.store.lists
	w.store.gets, w.store.lists = nil, nil
	slices.Sort(reads)
	return reads, lists
}

// A tick whose scan is due reads the record of every stored Pool job once, and
// of a held one, which a sealed one is, also the manifest when it does not
// know it yet and the place of its marker. No other tick reads anything.
func TestPoolTickReadsWhatItReadBefore(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolRegistered)
	record := func(digit string) string { return auctionActiveJobName(poolIDOf(digit)) }
	manifest := func(digit string) string { return auctionManifestObjectName(poolIDOf(digit)) }
	marker := func(digit string) string { return lostMarkerName(poolIDOf(digit)) }
	tick := func(after time.Duration, want ...string) {
		t.Helper()
		w.wait(t, after)
		w.storeCalls()
		runAuctionTickAndWait(t.Context(), w.service)
		slices.Sort(want)
		if reads, _ := w.storeCalls(); !slices.Equal(reads, want) {
			t.Fatalf("read %q\nwant %q", reads, want)
		}
	}
	plantOrdinary(t, w, "2", false, sealedPoolRegistered)
	plantOrdinary(t, w, "3", true, sealedPoolRegistered)
	plantOrdinary(t, w, "4", false, sealedPoolRegistered)
	tick(0, record("1"), manifest("1"), marker("1"), record("2"), record("3"), manifest("3"), marker("3"), record("4"))
	tick(15 * time.Second)
	// Jobs that came between two scans.
	plantOrdinary(t, w, "5", false, sealedPoolRegistered)
	plantOrdinary(t, w, "0", true, sealedPoolRegistered)
	known := []string{record("1"), marker("1"), record("2"), record("3"), marker("3"), record("4"), record("5"), record("0"), marker("0")}
	tick(45*time.Second, append([]string{manifest("0")}, known...)...)
	tick(time.Minute, known...)
}

// What a tick does for an ordinary job that is due depends on the book as
// before: with an answer to its first question the job is dealt with, after
// that question, and without one it is left as it is.
func TestPoolTickTreatsAnOrdinaryJobAsBefore(t *testing.T) {
	order := auctionOrderIDForBatch(poolIDOf("2"))
	for name, c := range map[string]struct {
		held   bool
		silent error
		want   []string
		wait   time.Duration
	}{
		"the book answers":           {want: []string{"orders.ready", "orders.cancel:" + order, "orders.status:" + order}, wait: 15 * time.Second},
		"the book answers, held":     {held: true, want: []string{"orders.ready", "orders.cancel:" + order, "orders.status:" + order}, wait: 15 * time.Second},
		"the book does not answer":   {silent: errors.New("no answer"), want: []string{"orders.ready"}, wait: time.Minute},
		"the Pool is off":            {silent: &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable"}, want: []string{"orders.ready"}, wait: time.Minute},
		"the Pool is off, held":      {held: true, silent: &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable"}, want: []string{"orders.ready"}, wait: time.Minute},
		"the book is not there, 404": {silent: &trustedrouter.ControlPlaneError{StatusCode: 404}, want: []string{"orders.ready"}, wait: time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, sealedPoolRegistered)
			// Its create was cut off, and the time that the sweep gives it is over.
			record := plantOrdinary(t, w, "2", c.held, nil)
			w.wait(t, 10*time.Minute)
			var calls []string
			w.orders.timeline, w.grants.timeline = &calls, &calls
			if c.silent != nil {
				w.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
					return nil, c.silent
				}
			}
			before := w.generation(record)
			if wait := runAuctionTickAndWait(t.Context(), w.service); wait != c.wait {
				t.Errorf("the next tick comes after %v, want %v", wait, c.wait)
			}
			if !slices.Equal(calls, c.want) {
				t.Errorf("calls to the book = %q, want %q", calls, c.want)
			}
			if changed := w.generation(record) != before; changed != (c.silent == nil) {
				t.Errorf("the job's record changed: %v", changed)
			}
		})
	}
}

// A gateway without held storage, or one that cannot sign, asks the book first
// and lists the jobs once. Without the Pool's clients it has no worker at all.
func TestPoolWorkerWithoutHeldKeysIsAsBefore(t *testing.T) {
	for name, configure := range map[string]func(*testing.T, *sealedPoolWork, *Service){
		"no held storage": func(*testing.T, *sealedPoolWork, *Service) {},
		"held storage without a signer": func(t *testing.T, w *sealedPoolWork, svc *Service) {
			if err := svc.ConfigureHeldStorage(HeldRuntime{Keys: w.keys, Clocks: w.clocks.clocks()}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			// The sealed job is due, and this gateway cannot work on it.
			w := newSealedPoolWork(t, nil)
			plantOrdinary(t, w, "2", false, sealedPoolRegistered)
			before := w.generation(w.name)
			gateway := func(auction *AuctionOptions) *Service {
				svc, err := New(Options{
					Store: w.hooks, Protector: noCloudProtector{t}, Keys: allowKeys{"owner": true},
					Executor: &fakeOrdinaryExecutor{}, Now: w.serviceClock.now, Auction: auction,
				})
				if err != nil {
					t.Fatal(err)
				}
				configure(t, w, svc)
				return svc
			}

			var calls []string
			w.grants.timeline = &calls
			w.store.beforeList = func(_ context.Context, prefix string) error {
				calls = append(calls, "list "+prefix)
				return nil
			}
			svc := gateway(&AuctionOptions{Orders: w.orders, Grants: w.grants, Executor: w.executor, Route: trustedrouter.ConfidentialAuctionRoute})
			w.storeCalls()
			if wait := runAuctionTickAndWait(t.Context(), svc); wait != 15*time.Second {
				t.Errorf("the next tick comes after %v", wait)
			}
			if want := []string{"orders.ready", "list " + auctionActivePrefix}; !slices.Equal(calls, want) {
				t.Errorf("calls = %q, want %q", calls, want)
			}
			reads, _ := w.storeCalls()
			reads = slices.DeleteFunc(reads, func(name string) bool { return !strings.HasPrefix(name, auctionActivePrefix) })
			if want := []string{w.name, auctionActiveJobName(poolIDOf("2"))}; !slices.Equal(reads, want) {
				t.Errorf("records read = %q, want %q", reads, want)
			}

			calls = nil
			alone := gateway(nil)
			if wait := alone.runAuctionTick(t.Context()); wait != time.Minute || alone.auctionWorker != nil {
				t.Errorf("without the clients: %v, a worker %v", wait, alone.auctionWorker != nil)
			}
			if reads, _ := w.storeCalls(); len(calls)+len(reads) != 0 {
				t.Errorf("without the clients: calls %q, read %q", calls, reads)
			}
			if w.generation(w.name) != before {
				t.Error("the sealed job was written")
			}
		})
	}
}
