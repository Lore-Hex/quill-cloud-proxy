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
