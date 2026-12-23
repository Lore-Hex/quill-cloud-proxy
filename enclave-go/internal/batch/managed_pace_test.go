package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type managedWrite struct {
	at        time.Time
	meta      job
	condition PutCondition
	err       error
}

type managedRecordingStore struct {
	now func() time.Time
	ObjectStore
	mu     sync.Mutex
	writes []managedWrite
	answer func(job, int) error
}

func (s *managedRecordingStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	if !strings.HasPrefix(name, activePrefix) || condition.Generation == 0 {
		return s.ObjectStore.Put(ctx, name, data, condition)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var meta job
	if err := json.Unmarshal(data, &meta); err != nil {
		return StoredObject{}, err
	}
	var err error
	if s.answer != nil {
		err = s.answer(meta, len(s.writes))
	}
	s.writes = append(s.writes, managedWrite{s.now(), meta, condition, err})
	if err != nil {
		return StoredObject{}, err
	}
	return s.ObjectStore.Put(ctx, name, data, condition)
}

func (s *managedRecordingStore) recorded() []managedWrite {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]managedWrite(nil), s.writes...)
}

func newManagedPaceService(t *testing.T, count int, execute func(*http.Request) (*http.Response, error)) (*Service, *managedRecordingStore, job, int64) {
	t.Helper()
	var offset atomic.Int64
	now := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	store := &managedRecordingStore{ObjectStore: newMemoryObjectStore(), now: now}
	service := newTestService(t, store, copyProtector{}, &http.Client{Transport: roundTripFunc(execute)}, now, "worker-test")
	service.managedWait = func(ctx context.Context, d time.Duration) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		offset.Add(int64(d))
		return ctx.Err()
	}
	service.concurrency = 8
	service.lease = 9 * time.Second
	requests := make([]map[string]any, count)
	for i := range requests {
		requests[i] = map[string]any{"custom_id": fmt.Sprintf("item-%d", i), "body": map[string]any{"messages": []any{map[string]string{"role": "user", "content": "test"}}}}
	}
	raw, err := json.Marshal(map[string]any{"endpoint": "/v1/chat/completions", "model": "test/model", "requests": requests})
	if err != nil {
		t.Fatal(err)
	}
	created, apiErr := service.Create(t.Context(), "sk-tr-owner", raw)
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	meta, generation, ok, err := service.claim(t.Context(), activeJobName(created.ID))
	if err != nil || !ok {
		t.Fatalf("claim = %t, %v", ok, err)
	}
	return service, store, meta, generation
}

func managedSuccess(*http.Request) (*http.Response, error) {
	time.Sleep(10 * time.Millisecond)
	return jsonResponse(http.StatusOK, `{"choices":[]}`), nil
}

func requireManagedSpacing(t *testing.T, writes []managedWrite) {
	t.Helper()
	for i := 1; i < len(writes); i++ {
		if gap := writes[i].at.Sub(writes[i-1].at); gap < time.Second {
			t.Fatalf("active write gap = %s at attempt %d", gap, i)
		}
		if errors.Is(writes[i-1].err, ErrThrottled) && writes[i].condition != writes[i-1].condition {
			t.Fatal("retry changed generation condition")
		}
	}
}

func requireManagedComplete(t *testing.T, service *Service, meta job, count int) {
	t.Helper()
	result, apiErr := getBatchForTest(t.Context(), service, "sk-tr-owner", meta.ID)
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	if result.Status != StatusCompleted || result.RequestCounts != (RequestCounts{Total: count, Completed: count}) || len(result.Results) != count {
		t.Fatalf("terminal status=%s counts=%+v results=%d", result.Status, result.RequestCounts, len(result.Results))
	}
	seen := make(map[string]bool)
	for _, item := range result.Results {
		seen[item.CustomID] = item.Response != nil
	}
	for i := 0; i < count; i++ {
		if !seen[fmt.Sprintf("item-%d", i)] {
			t.Fatalf("result %d missing", i)
		}
	}
}

func TestManagedPacedCompletionsAndHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, store, meta, generation := newManagedPaceService(t, 80, func(request *http.Request) (*http.Response, error) {
			if strings.HasSuffix(request.Header.Get("Idempotency-Key"), ":0") {
				time.Sleep(4 * time.Second)
			}
			return managedSuccess(request)
		})
		if err := service.process(t.Context(), meta, generation); err != nil {
			t.Fatal(err)
		}
		requireManagedComplete(t, service, meta, 80)
		writes := store.recorded()
		requireManagedSpacing(t, writes)
		heartbeatWritten := false
		for i := 1; i < len(writes); i++ {
			if writes[i].meta.Status == StatusInProgress && writes[i].meta.RequestCounts == writes[i-1].meta.RequestCounts {
				heartbeatWritten = true
			}
		}
		if !heartbeatWritten {
			t.Fatal("heartbeat did not write the active record")
		}
		combined := false
		last := 0
		for _, write := range writes {
			if write.meta.RequestCounts.Completed-last > 1 {
				combined = true
			}
			last = write.meta.RequestCounts.Completed
		}
		if !combined {
			t.Fatal("completions were not combined")
		}
		final := writes[len(writes)-1].meta
		if final.Status != StatusFinalizing || final.RequestCounts != (RequestCounts{Total: 80, Completed: 80}) {
			t.Fatalf("finalizing = %+v", final.Batch)
		}
	})
}

func TestManagedCompletionDuringWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, store, meta, generation := newManagedPaceService(t, 2, managedSuccess)
		service.concurrency = 1
		service.managedWait = auctionSleepDefault
		service.managedRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
		if err := service.process(t.Context(), meta, generation); err != nil {
			t.Fatal(err)
		}
		writes := store.recorded()
		for _, write := range writes {
			if write.meta.RequestCounts.Completed > 0 {
				if write.meta.RequestCounts.Completed != 2 {
					t.Fatalf("next progress counts = %+v", write.meta.RequestCounts)
				}
				break
			}
		}
		last := writes[len(writes)-1].meta
		if last.Status != StatusFinalizing || last.RequestCounts.Completed != 2 {
			t.Fatalf("final counts = %+v", last.RequestCounts)
		}
		requireManagedComplete(t, service, meta, 2)
	})
}

func TestManagedThrottledProgressAndHeartbeat(t *testing.T) {
	for _, heartbeat := range []bool{false, true} {
		t.Run(fmt.Sprintf("heartbeat_%t", heartbeat), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				execute := managedSuccess
				if heartbeat {
					execute = func(*http.Request) (*http.Response, error) {
						time.Sleep(5 * time.Second)
						return jsonResponse(200, `{"choices":[]}`), nil
					}
				}
				service, store, meta, generation := newManagedPaceService(t, 2, execute)
				throttled := false
				store.answer = func(next job, attempt int) error {
					if !throttled && ((heartbeat && attempt > 0 && next.RequestCounts.Completed == 0) || (!heartbeat && next.RequestCounts.Completed > 0)) {
						throttled = true
						return ErrThrottled
					}
					return nil
				}
				if err := service.process(t.Context(), meta, generation); err != nil {
					t.Fatal(err)
				}
				if !throttled {
					t.Fatal("no throttled write")
				}
				requireManagedSpacing(t, store.recorded())
				requireManagedComplete(t, service, meta, 2)
			})
		})
	}
}

func TestManagedWriteErrorsAndRetryBounds(t *testing.T) {
	other := errors.New("storage unavailable")
	for _, tc := range []struct {
		name              string
		answer, errorWant error
		attempts          int
		lease             time.Duration
	}{
		{"precondition", ErrPrecondition, errLeaseLost, 1, time.Minute},
		{"other", other, other, 1, time.Minute},
		{"attempt_limit", ErrThrottled, ErrThrottled, 4, time.Minute},
		{"lease_limit", ErrThrottled, errLeaseLost, 1, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, store, meta, generation := newManagedPaceService(t, 1, managedSuccess)
				meta.LeaseUntil = service.now().Add(tc.lease).Unix()
				lease := &jobLease{service: service, job: meta, generation: generation, managed: true, wroteAt: service.now().Add(-time.Second)}
				store.answer = func(job, int) error { return tc.answer }
				err := lease.update(t.Context(), nil)
				if !errors.Is(err, tc.errorWant) {
					t.Fatalf("error=%v want %v", err, tc.errorWant)
				}
				writes := store.recorded()[1:]
				if len(writes) != tc.attempts {
					t.Fatalf("attempts=%d want %d", len(writes), tc.attempts)
				}
				requireManagedSpacing(t, writes)
				for _, write := range writes {
					if !write.at.Before(time.Unix(meta.LeaseUntil, 0)) {
						t.Fatal("write after lease end")
					}
				}
				if got, _ := lease.snapshot(); got.LeaseUntil != meta.LeaseUntil {
					t.Fatal("failed write renewed local lease")
				}
			})
		})
	}
}

func TestManagedCancelledWait(t *testing.T) {
	for _, retry := range []bool{false, true} {
		t.Run(fmt.Sprintf("retry_%t", retry), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, store, meta, generation := newManagedPaceService(t, 1, managedSuccess)
				lease := &jobLease{service: service, job: meta, generation: generation, managed: true, wroteAt: service.now()}
				if retry {
					lease.wroteAt = lease.wroteAt.Add(-time.Second)
					store.answer = func(job, int) error { return ErrThrottled }
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				service.managedWait = func(ctx context.Context, d time.Duration) error { cancel(); return auctionSleepDefault(ctx, d) }
				start := time.Now()
				if err := lease.update(ctx, nil); !errors.Is(err, context.Canceled) {
					t.Fatalf("error=%v", err)
				}
				if !time.Now().Equal(start) {
					t.Fatal("stopped wait advanced time")
				}
				want := 1
				if retry {
					want++
				}
				if len(store.recorded()) != want {
					t.Fatal("write after stopped wait")
				}
			})
		})
	}
}

func TestManagedReleaseIsPacedAndRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, store, meta, generation := newManagedPaceService(t, 1, managedSuccess)
		lease := &jobLease{service: service, job: meta, generation: generation, managed: true, wroteAt: service.now()}
		store.answer = func(job job, attempt int) error {
			if attempt == 1 {
				return ErrThrottled
			}
			return nil
		}
		if err := lease.releaseAt(t.Context(), 17); err != nil {
			t.Fatal(err)
		}
		writes := store.recorded()
		requireManagedSpacing(t, writes)
		if len(writes) != 3 {
			t.Fatalf("writes=%d", len(writes))
		}
		final, _ := lease.snapshot()
		if final.LeaseOwner != "" || final.LeaseUntil != 0 || final.NextAttemptAt != 17 {
			t.Fatal("release fields not stored")
		}
	})
}

func TestManagedProgressFailureEndsPass(t *testing.T) {
	other := errors.New("storage unavailable")
	for _, answer := range []error{ErrPrecondition, other} {
		t.Run(answer.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service, store, meta, generation := newManagedPaceService(t, 2, managedSuccess)
				store.answer = func(next job, _ int) error {
					if next.RequestCounts.Completed > 0 {
						return answer
					}
					return nil
				}
				want := answer
				if answer == ErrPrecondition {
					want = errLeaseLost
				}
				if err := service.process(t.Context(), meta, generation); !errors.Is(err, want) {
					t.Fatalf("pass error = %v, want %v", err, want)
				}
				if _, err := store.Get(t.Context(), terminalJobName(meta.ID)); !errors.Is(err, ErrNotFound) {
					t.Fatal("failed pass created terminal record")
				}
				failures := 0
				for _, write := range store.recorded() {
					if write.err != nil {
						failures++
					}
				}
				if failures != 1 {
					t.Fatalf("failed attempts = %d, want 1", failures)
				}
			})
		})
	}
}

// A pass that ends after item results are durable but before the combined
// progress write leaves the record's counts behind. The next pass rebuilds
// exact counts from the durable item states and sends no finished item again.
func TestManagedRecoveryAfterUnwrittenProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		sent := map[string]int{}
		execute := func(request *http.Request) (*http.Response, error) {
			mu.Lock()
			sent[request.Header.Get("Idempotency-Key")]++
			mu.Unlock()
			return managedSuccess(request)
		}
		service, store, meta, generation := newManagedPaceService(t, 3, execute)
		failed := false
		store.answer = func(next job, _ int) error {
			if !failed && next.RequestCounts.Completed > 0 {
				failed = true
				return errors.New("storage unavailable")
			}
			return nil
		}
		if err := service.process(t.Context(), meta, generation); err == nil {
			t.Fatal("first pass did not end on the failed progress write")
		}
		stored, err := store.Get(t.Context(), activeJobName(meta.ID))
		if err != nil {
			t.Fatal(err)
		}
		var current job
		if err := json.Unmarshal(stored.Data, &current); err != nil {
			t.Fatal(err)
		}
		if current.RequestCounts.Completed != 0 || current.Status != StatusInProgress {
			t.Fatalf("record after the failed write = %s %+v, want stale in-progress counts", current.Status, current.RequestCounts)
		}
		if err := service.process(t.Context(), current, stored.Generation); err != nil {
			t.Fatal(err)
		}
		requireManagedComplete(t, service, current, 3)
		mu.Lock()
		defer mu.Unlock()
		if len(sent) != 3 {
			t.Fatalf("items sent = %d, want 3", len(sent))
		}
		for key, times := range sent {
			if times != 1 {
				t.Fatalf("item %s sent %d times", key, times)
			}
		}
	})
}

// A heartbeat that comes right after a progress write still waits out the
// gap: every write of the record, heartbeats included, is a second apart.
func TestManagedHeartbeatRightAfterProgressIsPaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, store, meta, generation := newManagedPaceService(t, 2, func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.Header.Get("Idempotency-Key"), ":1") {
				time.Sleep(5 * time.Second)
			}
			return managedSuccess(r)
		})
		progressed := make(chan struct{})
		var once sync.Once
		store.answer = func(next job, _ int) error {
			if next.RequestCounts.Completed == 1 {
				once.Do(func() { close(progressed) })
			}
			return nil
		}
		first := true
		service.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			if first {
				first = false
				select {
				case <-progressed:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			<-ctx.Done()
			return ctx.Err()
		}
		if err := service.process(t.Context(), meta, generation); err != nil {
			t.Fatal(err)
		}
		writes := store.recorded()
		heartbeat := false
		for i := 1; i < len(writes); i++ {
			if writes[i].meta.Status == StatusInProgress && writes[i].meta.RequestCounts == writes[i-1].meta.RequestCounts {
				heartbeat = true
			}
		}
		if !heartbeat {
			t.Fatal("no heartbeat write")
		}
		requireManagedSpacing(t, writes)
	})
}

type slowInputStore struct {
	ObjectStore
	name  string
	delay time.Duration
}

func (s slowInputStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if name == s.name {
		time.Sleep(s.delay)
	}
	return s.ObjectStore.Get(ctx, name)
}

// The paced heartbeat keeps the original heartbeat's schedule
// across the switch. Lease 9 s, so one interval is 3 s; managed work starts
// 2 s into the pass, so the first paced renewal is due 1 s after the switch.
func TestManagedHeartbeatKeepsScheduleAcrossSwitch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service, store, meta, generation := newManagedPaceService(t, 1, func(*http.Request) (*http.Response, error) {
			time.Sleep(10 * time.Second)
			return jsonResponse(http.StatusOK, `{"choices":[]}`), nil
		})
		service.store = slowInputStore{ObjectStore: store, name: meta.InputObject, delay: 2 * time.Second}
		var mu sync.Mutex
		var waits []time.Duration
		service.managedRenewWait = func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			waits = append(waits, d)
			mu.Unlock()
			return auctionSleepDefault(ctx, d)
		}
		if err := service.process(t.Context(), meta, generation); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(waits) == 0 || waits[0] != time.Second {
			t.Fatalf("paced heartbeat waits = %v, want the first to be 1s", waits)
		}
	})
}

func TestManagedHeartbeatInterval(t *testing.T) {
	for _, tc := range []struct{ lease, interval time.Duration }{
		{time.Second, time.Second},
		{3 * time.Minute, time.Minute},
		{1<<63 - 1, (1<<63 - 1) / 3},
	} {
		s := Service{lease: tc.lease}
		if got := s.heartbeatInterval(); got != tc.interval || 2*got <= 0 {
			t.Fatalf("lease %s interval %s", tc.lease, got)
		}
	}
}

func TestManagedProgressDeferral(t *testing.T) {
	const cutoff = 40 * time.Second
	for _, tc := range []struct {
		name        string
		left        time.Duration
		deferCounts bool
	}{
		{"at", cutoff, false},
		{"below", cutoff - 1, false},
		{"above", cutoff + 1, true},
		{"elapsed", cutoff + 1, false},
		{"cancelled", cutoff + 1, false},
		{"later", cutoff + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 2, managedSuccess)
				s.lease = time.Minute
				wall := time.Now()
				s.now = func() time.Time { return wall }
				store.now = s.now
				until := wall.Add(s.lease)
				meta.LeaseUntil = until.Unix()
				s.managedWait = func(ctx context.Context, wait time.Duration) error {
					wall = wall.Add(wait)
					return ctx.Err()
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				lease := s.newJobLease(meta, generation, true)
				store.answer = func(_ job, attempt int) error {
					if attempt == 4 {
						wall = until.Add(-tc.left)
						switch tc.name {
						case "elapsed":
							time.Sleep(20 * time.Second)
						case "cancelled":
							cancel()
						}
					}
					return ErrThrottled
				}
				counts := RequestCounts{Total: 2, Completed: 1}
				err := lease.progress(ctx, func() (RequestCounts, error) { return counts, nil })
				after, gen := lease.snapshot()
				writes := store.recorded()
				if len(writes) != 5 || gen != generation || after.LeaseUntil != meta.LeaseUntil {
					t.Fatalf("attempts=%d generation=%d deadline=%d", len(writes)-1, gen, after.LeaseUntil)
				}
				requireManagedSpacing(t, writes)
				if !tc.deferCounts {
					if err != ErrThrottled || after.RequestCounts != meta.RequestCounts {
						t.Fatalf("unsafe deferral at %s, err=%v counts=%+v", tc.name, err, after.RequestCounts)
					}
					return
				}
				if err != nil || after.RequestCounts != counts || after.Status != StatusInProgress {
					t.Fatalf("deferred counts=%+v status=%s err=%v", after.RequestCounts, after.Status, err)
				}
				store.answer = nil
				if tc.name == "later" {
					// The wall clock lags the elapsed lease.
					time.Sleep(s.lease)
					if err := lease.update(ctx, nil); err != errLeaseLost || len(store.recorded()) != 5 {
						t.Fatalf("heartbeat after elapsed lease, err=%v", err)
					}
					return
				}
				if err := lease.update(ctx, nil); err != nil {
					t.Fatal(err)
				}
				writes = store.recorded()
				requireManagedSpacing(t, writes)
				if len(writes) != 6 || writes[5].meta.RequestCounts != counts || writes[5].condition.Generation != generation || writes[5].meta.Status != StatusInProgress {
					t.Fatal("heartbeat lost pending counts or generation")
				}
			})
		})
	}
}

func TestManagedRequiredWrites(t *testing.T) {
	for _, kind := range []string{"heartbeat", "expiry", "release", "finalizing", "ambiguous", "late_error", "expired_during_collection"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 2, managedSuccess)
				s.lease = time.Minute
				meta.LeaseUntil = s.now().Add(s.lease).Unix()
				lease := s.newJobLease(meta, generation, true)
				other := errors.New("storage unavailable")
				answer := ErrThrottled
				if kind == "ambiguous" {
					answer = errors.Join(ErrThrottled, other)
				}
				store.answer = func(_ job, _ int) error { return answer }
				want, attempts := answer, 4
				var err error
				ctx := t.Context()
				switch kind {
				case "heartbeat":
					err = lease.update(ctx, nil)
				case "expiry":
					err = lease.update(ctx, func(j *job) { j.ExpiryAttempts++ })
				case "release":
					err = lease.releaseAt(ctx, 1)
				default:
					err = lease.progress(ctx, func() (RequestCounts, error) {
						switch kind {
						case "ambiguous":
							attempts = 1
							return RequestCounts{Total: 2, Completed: 1}, nil
						case "late_error":
							want, attempts = other, 0
							return RequestCounts{Total: 2, Completed: 1}, other
						case "expired_during_collection":
							want, attempts = errLeaseLost, 0
							s.now = func() time.Time { return time.Unix(meta.LeaseUntil, 0) }
						}
						return RequestCounts{Total: 2, Completed: 1, Failed: 1}, nil
					})
				}
				after, gen := lease.snapshot()
				if err != want || len(store.recorded())-1 != attempts || gen != generation || after.RequestCounts != meta.RequestCounts || after.Status != meta.Status || after.LeaseUntil != meta.LeaseUntil || after.ExpiryAttempts != meta.ExpiryAttempts {
					t.Fatalf("required write %s, err=%v attempts=%d, status=%s", kind, err, len(store.recorded())-1, after.Status)
				}
			})
		})
	}
}

func TestManagedProgressThroughFinalizing(t *testing.T) {
	for _, kind := range []string{"during_wait", "during_retry", "after_deferral"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 2, func(r *http.Request) (*http.Response, error) {
					if strings.HasSuffix(r.Header.Get("Idempotency-Key"), ":1") {
						switch kind {
						case "during_wait":
							time.Sleep(time.Second / 2)
						case "during_retry":
							time.Sleep(1500 * time.Millisecond)
						case "after_deferral":
							time.Sleep(16 * time.Second)
						}
						return jsonResponse(http.StatusBadRequest, "{}"), nil
					}
					return managedSuccess(r)
				})
				s.lease = time.Minute
				meta.LeaseUntil = s.now().Add(s.lease).Unix()
				s.managedWait = auctionSleepDefault
				failures := map[string]int{"during_wait": 0, "during_retry": 1, "after_deferral": 4}[kind]
				store.answer = func(next job, attempt int) error {
					if attempt <= failures {
						if next.Status != StatusInProgress || next.RequestCounts != (RequestCounts{Total: 2, Completed: 1}) {
							t.Error("progress before all durable checkpoints")
						}
						return ErrThrottled
					}
					return nil
				}
				if err := s.process(t.Context(), meta, generation); err != nil {
					t.Fatal(err)
				}
				writes := store.recorded()
				requireManagedSpacing(t, writes)
				last := writes[len(writes)-1].meta
				want := RequestCounts{Total: 2, Completed: 1, Failed: 1}
				if len(writes) != 2+failures || last.Status != StatusFinalizing || last.RequestCounts != want {
					t.Fatalf("combined finalizing write, attempts=%d status=%s counts=%+v", len(writes)-1, last.Status, last.RequestCounts)
				}
				result, apiErr := getBatchForTest(t.Context(), s, "sk-tr-owner", meta.ID)
				if apiErr != nil || result.Status != StatusCompleted || result.RequestCounts != want || len(result.Results) != 2 {
					t.Fatal("terminal result lost a checkpoint")
				}
			})
		})
	}
}

type managedDeleteStore struct {
	ObjectStore
	remove func(context.Context, string, int64) error
}

func (s managedDeleteStore) Delete(ctx context.Context, name string, generation int64) error {
	return s.remove(ctx, name, generation)
}

func TestManagedFinalDelete(t *testing.T) {
	other := errors.New("storage unavailable")
	mixed := errors.Join(other, ErrThrottled)
	for _, tc := range []struct {
		name         string
		answer, want error
		calls        int
	}{
		{"success", ErrThrottled, nil, 4},
		{"all_throttled", ErrThrottled, ErrThrottled, 4},
		{"other", other, other, 1},
		{"mixed", mixed, mixed, 1},
		{"condition", ErrPrecondition, ErrPrecondition, 1},
		{"recovery", ErrThrottled, ErrThrottled, 1},
		{"lease", ErrThrottled, errLeaseLost, 1},
		{"cancel", ErrThrottled, context.Canceled, 1},
		{"expired", ErrThrottled, errLeaseLost, 1},
		{"elapsed", ErrThrottled, context.DeadlineExceeded, 1},
		{"generation", ErrThrottled, errLeaseLost, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 1, managedSuccess)
				name := activeJobName(meta.ID)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				wall := time.Now()
				s.now = func() time.Time { return wall }
				until := wall.Add(time.Minute)
				switch tc.name {
				case "recovery":
					until = time.Time{}
				case "lease":
					until = wall.Add(time.Second)
				case "generation":
					generation = 0
				}
				var calls, waits int
				s.store = managedDeleteStore{store, func(ctx context.Context, n string, g int64) error {
					if n != name || g != generation || ctx.Err() != nil {
						t.Fatal("changed delete target or cancelled attempt")
					}
					calls++
					if tc.name == "success" && calls == 4 {
						return nil
					}
					return tc.answer
				}}
				s.managedWait = func(ctx context.Context, d time.Duration) error {
					base := time.Second << waits
					if d < base || d >= 2*base {
						t.Fatalf("retry delay %s", d)
					}
					waits++
					wall = wall.Add(d)
					switch tc.name {
					case "cancel":
						cancel()
					case "expired":
						wall = until
					case "elapsed":
						time.Sleep(time.Minute + time.Second)
					}
					return ctx.Err()
				}
				err := s.deleteFinishedActive(ctx, name, generation, until)
				if err != tc.want || calls != tc.calls || (tc.calls == 4 && waits != 3) || (tc.name == "lease" && waits != 0) {
					t.Fatalf("delete err=%v calls=%d waits=%d", err, calls, waits)
				}
			})
		})
	}
}

func TestManagedFinalDeletePreservesSuccessor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, store, meta, generation := newManagedPaceService(t, 1, managedSuccess)
		name := activeJobName(meta.ID)
		var active, replaced int64
		calls := 0
		s.store = managedDeleteStore{store, func(ctx context.Context, n string, g int64) error {
			calls++
			if calls == 1 {
				current, err := store.Get(ctx, name)
				if err != nil || current.Generation == generation {
					t.Fatal("missing final active update")
				}
				active = current.Generation
			}
			if n != name || g != active {
				t.Fatal("changed generation during delete")
			}
			if _, err := store.Get(ctx, terminalJobName(meta.ID)); err != nil {
				t.Fatal("delete before terminal copy")
			}
			if calls == 1 {
				successor, err := store.ObjectStore.Put(ctx, n, []byte("next"), PutCondition{Generation: g})
				if err != nil {
					t.Fatal(err)
				}
				replaced = successor.Generation
				return ErrThrottled
			}
			return store.Delete(ctx, n, g)
		}}
		if err := s.process(t.Context(), meta, generation); err != nil {
			t.Fatal(err)
		}
		got, err := store.Get(t.Context(), name)
		if calls != 2 || err != nil || got.Generation != replaced || string(got.Data) != "next" {
			t.Fatalf("successor after %d calls, generation=%d err=%v", calls, got.Generation, err)
		}
	})
}

func TestStorageManagedDeletePermission(t *testing.T) {
	f := newStorageFixture(t, false)
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok || claimed.storage == nil {
		t.Fatalf("claim %v %v", ok, err)
	}
	calls := 0
	f.service.store = managedDeleteStore{f.store, func(context.Context, string, int64) error {
		calls++
		claimed.storage.rememberError(errHeldNotClear)
		return ErrThrottled
	}}
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	ctx := storageContext(t.Context(), claimed.storage)
	err = f.service.deleteFinishedActive(ctx, f.name, generation, time.Unix(claimed.LeaseUntil, 0))
	if err != errHeldNotClear || calls != 1 {
		t.Fatalf("delete after refusal calls=%d err=%v", calls, err)
	}
}

// A worker whose operation holds no lease, as on a held job of schema 1,
// ends its work as soon as the store refuses a renewal of the record: the
// refusal waits for no lock of the operation, which an act's check holds
// while it asks the permission. The store refuses the renewal while such a
// check holds the lock.
func TestStorageManagedRefusedRenewalWaitsForNoOperationLock(t *testing.T) {
	f := newStorageFixture(t, false)
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok || claimed.storage == nil {
		t.Fatalf("claim %v %v", ok, err)
	}
	lease := f.service.newJobLease(claimed, generation, true)
	op := claimed.storage
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	var locked atomic.Bool
	f.store.beforePut = func(name string) error {
		if name == f.name && locked.CompareAndSwap(false, true) {
			op.mu.Lock()
			return ErrPrecondition
		}
		return nil
	}
	unlock := sync.OnceFunc(func() {
		if locked.Load() {
			op.mu.Unlock()
		}
	})
	done := make(chan error, 1)
	go func() { done <- lease.update(t.Context(), nil) }()
	select {
	case err := <-done:
		unlock()
		if !locked.Load() {
			t.Fatalf("the renewal did not reach the store: %v", err)
		}
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the refused renewal: %v, want the lease lost", err)
		}
	case <-time.After(5 * time.Second):
		unlock()
		<-done
		t.Fatal("the refused renewal waited for the operation's lock")
	}
}

func TestStorageManagedRenewalWhilePaced(t *testing.T) {
	f := newStorageFixture(t, false)
	claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
	if err != nil || !ok || claimed.storage == nil {
		t.Fatalf("claim %v %v", ok, err)
	}
	lease := f.service.newJobLease(claimed, generation, true)
	if lease.storage != claimed.storage || lease.renewedAt.Load() != lease.wroteAt.UnixNano() || !lease.wroteAt.Equal(f.service.now()) {
		t.Fatal("lease setup lost the operation or timing")
	}

	waiting, resume, looked := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var paced, look sync.Once
	f.service.managedWait = func(ctx context.Context, _ time.Duration) error {
		paced.Do(func() { close(waiting); <-resume })
		return ctx.Err()
	}
	f.store.beforeGet = func(_ context.Context, name string) error {
		if name == lostMarkerName(f.id) {
			look.Do(func() { close(looked) })
		}
		return nil
	}
	ticked := false
	f.service.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
		if ticked {
			<-ctx.Done()
		}
		ticked = true
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- lease.update(ctx, nil) }()
	select {
	case <-waiting:
	case err := <-done:
		t.Fatalf("write did not wait, err=%v", err)
	}
	stop := lease.maintain(ctx, cancel)
	select {
	case <-looked:
	case <-time.After(2 * time.Second):
		t.Error("clearance renewal waited for a paced write")
	}
	close(resume)
	if err := <-done; err != nil {
		t.Error(err)
	}
	stop()
	if ctx.Err() != nil {
		t.Error("renewal cancelled the job")
	}
}

func TestManagedCompletionBuffer(t *testing.T) {
	for _, tc := range []struct{ pending, workers, want int }{
		{0, 0, 0}, {8, 2, 8}, {1023, 1, 1023}, {1024, 1, 1024}, {1025, 1, 1024}, {2048, 1025, 1025},
	} {
		if got := managedCompletionCapacity(tc.pending, tc.workers); got != tc.want {
			t.Fatalf("pending %d workers %d capacity %d", tc.pending, tc.workers, got)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		const total = 1030
		s, _, meta, generation := newManagedPaceService(t, total, func(*http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusOK, "{}"), nil
		})
		s.concurrency = 1
		waiting, resume := make(chan struct{}), make(chan struct{})
		var once sync.Once
		delay := s.managedWait
		s.managedWait = func(ctx context.Context, d time.Duration) error {
			once.Do(func() { close(waiting); <-resume })
			return delay(ctx, d)
		}
		done := make(chan error, 1)
		go func() { done <- s.process(t.Context(), meta, generation) }()
		select {
		case <-waiting:
		case err := <-done:
			t.Fatalf("write did not wait, err=%v", err)
		}
		synctest.Wait()
		present, err := s.listItemResultPresence(t.Context(), meta.ID, total)
		close(resume)
		if runErr := <-done; runErr != nil {
			t.Fatal(runErr)
		}
		if err != nil {
			t.Fatal(err)
		}
		// One item held by the writer, 1024 buffered, one durable item
		// held by the worker waiting to send its completion.
		for i, ok := range present {
			if ok != (i < 1026) {
				t.Fatalf("durable checkpoint %d present=%t", i, ok)
			}
		}
		requireManagedComplete(t, s, meta, total)
	})
}

func TestManagedHeartbeatFailureLog(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprintf("shutdown_%t", shutdown), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 1, managedSuccess)
				lease := s.newJobLease(meta, generation, true)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				failure := errors.New("storage unavailable")
				store.answer = func(job, int) error { return failure }
				var lines []string
				s.logf = func(format string, args ...any) {
					if ctx.Err() == nil {
						t.Error("log before cancellation")
					}
					lines = append(lines, fmt.Sprintf(format, args...))
				}
				// Distinguish snapshots taken before and after cancellation.
				stop := lease.maintain(ctx, func() {
					cancel()
					lease.mu.Lock()
					lease.job.ID = "after-cancel"
					lease.mu.Unlock()
				})
				if !shutdown {
					time.Sleep(4 * time.Second)
				}
				stop()
				if shutdown {
					if len(lines) != 0 || ctx.Err() != nil {
						t.Fatal("clean shutdown reported failure")
					}
					return
				}
				want := fmt.Sprintf("batch.lease_renewal_failed id=%q err=%q", "after-cancel", failure.Error())
				if ctx.Err() != context.Canceled || len(lines) != 1 || lines[0] != want {
					t.Fatalf("failure log %q, err=%v", lines, ctx.Err())
				}
			})
		})
	}
}

type managedPutStore struct {
	ObjectStore
	before func(string) error
}

func (s managedPutStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	if err := s.before(name); err != nil {
		return StoredObject{}, err
	}
	return s.ObjectStore.Put(ctx, name, data, condition)
}

func TestManagedErrorDuringLastThrottle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resume := make(chan struct{})
		s, store, meta, generation := newManagedPaceService(t, 2, func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.Header.Get("Idempotency-Key"), ":1") {
				<-resume
			}
			return jsonResponse(http.StatusOK, "{}"), nil
		})
		s.lease = time.Minute
		meta.LeaseUntil = s.now().Add(s.lease).Unix()
		other := errors.New("checkpoint unavailable")
		var failed atomic.Bool
		s.store = managedPutStore{store, func(name string) error {
			if name == itemResultName(meta.ID, 1) {
				failed.Store(true)
				return other
			}
			return nil
		}}
		store.answer = func(_ job, attempt int) error {
			if attempt == 4 {
				close(resume)
				// Let the worker report its error while the last answer is outstanding.
				synctest.Wait()
				if !failed.Load() {
					t.Error("late checkpoint timing")
				}
			}
			return ErrThrottled
		}
		err := s.process(t.Context(), meta, generation)
		if !errors.Is(err, other) || len(store.recorded()) != 5 {
			t.Fatalf("late checkpoint error lost, err=%v attempts=%d", err, len(store.recorded())-1)
		}
		if _, err := store.Get(t.Context(), terminalJobName(meta.ID)); err != ErrNotFound {
			t.Fatal("terminal record after failed checkpoint")
		}
	})
}

func TestManagedElapsedLease(t *testing.T) {
	for _, phase := range []string{"before_progress", "renewed", "switched", "finalizing", "delete"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 2, managedSuccess)
				s.lease = time.Minute
				wall := time.Now()
				var offset atomic.Int64
				s.now = func() time.Time { return wall.Add(time.Duration(offset.Load())) }
				store.now = s.now
				s.managedWait = func(ctx context.Context, d time.Duration) error { offset.Add(int64(d)); return ctx.Err() }
				meta.LeaseUntil = wall.Add(s.lease).Unix()
				ctx := t.Context()
				if phase == "delete" || phase == "finalizing" {
					name := terminalJobName(meta.ID)
					s.store = managedPutStore{store, func(n string) error {
						if n == name && phase == "delete" {
							time.Sleep(s.lease + time.Second)
						}
						return nil
					}}
					store.answer = func(next job, _ int) error {
						if phase == "finalizing" && next.Status == StatusFinalizing {
							time.Sleep(s.lease + time.Second)
						}
						return nil
					}
					s.managedRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
					err := s.process(ctx, meta, generation)
					if err == nil {
						t.Fatal("finished after elapsed lease")
					}
					if _, err := store.Get(ctx, activeJobName(meta.ID)); err != nil {
						t.Fatal("active record removed after elapsed lease")
					}
					_, terminalErr := store.Get(ctx, name)
					if phase == "finalizing" && terminalErr != ErrNotFound || phase == "delete" && terminalErr != nil {
						t.Fatalf("terminal copy at wrong stage, err=%v", terminalErr)
					}
					return
				}
				lease := s.newJobLease(meta, generation, phase != "switched")
				if phase != "before_progress" {
					time.Sleep(10 * time.Second)
					if err := lease.update(ctx, nil); err != nil {
						t.Fatal(err)
					}
					lease.managed = true
					time.Sleep(51 * time.Second)
					writes := len(store.recorded())
					if err := lease.update(ctx, nil); err != nil || len(store.recorded()) != writes+1 {
						t.Fatalf("acknowledgement did not advance elapsed deadline, err=%v", err)
					}
				}
				time.Sleep(20 * time.Second)
				store.answer = func(job, int) error { return ErrThrottled }
				err := lease.progress(ctx, func() (RequestCounts, error) { return RequestCounts{Total: 2, Completed: 1}, nil })
				if err != ErrThrottled {
					t.Fatalf("time before first attempt restored, err=%v", err)
				}
			})
		})
	}
}

// Each delay is elapsed time while the service clock stands still. Reclaim
// the fixture's record with the same worker to exercise the real claim write.
func TestManagedClaimTime(t *testing.T) {
	for _, phase := range []string{"margin", "claim", "expiry", "handoff", "renew", "release"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, _ := newManagedPaceService(t, 2, managedSuccess)
				s.lease = time.Minute
				wall := time.Now()
				if phase == "expiry" {
					wall = time.Unix(meta.ExpiresAt, 0)
					s.nativeAuthorizer = &fakeNativeAuthorizer{}
					s.store = slowInputStore{ObjectStore: store, name: nativeStateName(meta.ID), delay: 40 * time.Second}
				}
				s.now = func() time.Time { return wall }
				store.now = s.now
				s.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
				store.answer = func(_ job, index int) error {
					if index == 1 {
						delay := 21 * time.Second
						if phase == "claim" {
							delay = s.lease
						}
						time.Sleep(delay)
						return nil
					}
					return ErrThrottled
				}
				ctx := t.Context()
				began := time.Now()
				claimed, generation, ok, err := s.claim(ctx, activeJobName(meta.ID))
				if phase == "claim" || phase == "expiry" {
					want := s.lease
					if phase == "expiry" {
						want += time.Second
					}
					if ok || !errors.Is(err, errLeaseLost) || len(store.recorded()) != 2 || time.Since(began) != want {
						t.Fatalf("expired %s continued, ok=%t error=%v writes=%d elapsed=%v", phase, ok, err, len(store.recorded()), time.Since(began))
					}
					return
				}
				if !ok || err != nil || claimed.LeaseUntil != wall.Add(s.lease).Unix() {
					t.Fatalf("delayed claim ok=%t error=%v", ok, err)
				}
				if phase == "handoff" {
					time.Sleep(39 * time.Second)
					s.store = slowInputStore{ObjectStore: store, name: meta.InputObject, delay: time.Second}
					start := time.Now()
					if err := s.process(ctx, claimed, generation); err != errLeaseLost || !time.Now().Equal(start) {
						t.Fatalf("expired handoff reached input, err=%v", err)
					}
					return
				}
				lease := s.newJobLease(claimed, generation, phase == "margin")
				if phase == "margin" {
					err = lease.progress(ctx, func() (RequestCounts, error) {
						return RequestCounts{Total: 2, Completed: 1}, nil
					})
					after, gen := lease.snapshot()
					if err != ErrThrottled || len(store.recorded()) != 6 || gen != generation || after.RequestCounts != claimed.RequestCounts {
						t.Fatalf("claim delay restored margin, err=%v gen=%d counts=%+v", err, gen, after.RequestCounts)
					}
					return
				}
				time.Sleep(39 * time.Second)
				if phase == "renew" {
					err = lease.update(ctx, nil)
				} else {
					err = lease.release(ctx)
				}
				if err != errLeaseLost || len(store.recorded()) != 2 {
					t.Fatalf("expired %s sent active write, err=%v", phase, err)
				}
			})
		})
	}
}

func TestManagedAcknowledgedExpiry(t *testing.T) {
	for _, managed := range []bool{false, true} {
		t.Run(fmt.Sprintf("paced_%t", managed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 2, managedSuccess)
				lease := s.newJobLease(meta, generation, managed)
				s.lease = time.Minute
				start := time.Now()
				wall := start.Add(1250 * time.Millisecond)
				var sample bool
				s.now = func() time.Time {
					if sample {
						sample = false
						time.Sleep(time.Second)
						return wall
					}
					// The wall moves back after the renewal sample.
					return wall.Add(-15 * time.Second)
				}
				s.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
				store.answer = func(job, int) error { time.Sleep(2 * time.Second); return nil }
				if err := lease.update(t.Context(), func(*job) { sample = true }); err != nil {
					t.Fatal(err)
				}
				after, gen, limit := lease.snapshotWithLimit(true)
				stored, err := store.Get(t.Context(), activeJobName(meta.ID))
				if err != nil {
					t.Fatal(err)
				}
				var wire job
				if err := json.Unmarshal(stored.Data, &wire); err != nil {
					t.Fatal(err)
				}
				end := wall.Add(s.lease).Unix()
				want := start.Add(time.Unix(end, 0).Sub(wall))
				if wire.LeaseUntil != end || after.LeaseUntil != end || wire.LeaseOwner != s.workerID ||
					gen != stored.Generation || gen == generation || !limit.Equal(want) || time.Since(start) != 3*time.Second {
					t.Fatalf("different renewal wire=%d local=%d want=%d elapsed=%v want=%v", wire.LeaseUntil, after.LeaseUntil, end, limit.Sub(start), want.Sub(start))
				}
				// The wire carries no process clock. A failed write changes
				// neither the generation nor the acknowledged local state.
				if raw, err := json.Marshal(after); err != nil || string(raw) != string(stored.Data) {
					t.Fatal("acknowledged metadata differed from stored bytes")
				}
				store.answer = func(job, int) error { return ErrPrecondition }
				err = lease.update(t.Context(), func(next *job) { next.ExpiryAttempts++ })
				later, gotGen, gotLimit := lease.snapshotWithLimit(true)
				if err != errLeaseLost || later.ExpiryAttempts != after.ExpiryAttempts || later.LeaseUntil != end ||
					gotGen != gen || !gotLimit.Equal(want) {
					t.Fatalf("unconfirmed renewal changed local state, err=%v", err)
				}
			})
		})
	}
}

func TestManagedClaimBounds(t *testing.T) {
	for _, phase := range []string{"wall", "elapsed", "acknowledged", "cancelled", "cancelled_renewal"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, store, meta, generation := newManagedPaceService(t, 1, managedSuccess)
				wall := time.Now()
				first := true
				s.now = func() time.Time {
					if first {
						first = false
						if phase == "elapsed" {
							time.Sleep(s.lease)
						}
						return wall
					}
					if phase == "wall" {
						return wall.Add(s.lease)
					}
					return wall
				}
				want, writes := errLeaseLost, 1
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if phase == "cancelled" || phase == "cancelled_renewal" {
					cancel()
					want = context.Canceled
				}
				if phase == "acknowledged" {
					writes++
					store.answer = func(job, int) error { wall = wall.Add(s.lease); return nil }
				}
				var ok bool
				var err error
				if phase == "cancelled_renewal" {
					err = s.newJobLease(meta, generation, false).update(ctx, nil)
				} else {
					_, _, ok, err = s.claim(ctx, activeJobName(meta.ID))
				}
				if ok || !errors.Is(err, want) || len(store.recorded()) != writes {
					t.Fatalf("inactive %s accepted, ok=%t err=%v writes=%d", phase, ok, err, len(store.recorded()))
				}
			})
		})
	}
}
