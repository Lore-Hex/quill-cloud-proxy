package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/settleoutbox"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type timedOutboxStore struct {
	mu        sync.Mutex
	next      int64
	objects   map[string]batch.StoredObject
	stored    map[string]time.Time
	puts      map[string]int
	putOrder  []string
	putCalls  int
	now       func() time.Time
	beforePut func(name string, call int)
	failPut   func(name string, call int) error
}

func newTimedOutboxStore(now func() time.Time) *timedOutboxStore {
	return &timedOutboxStore{
		next:    1,
		objects: map[string]batch.StoredObject{},
		stored:  map[string]time.Time{},
		puts:    map[string]int{},
		now:     now,
	}
}

func (s *timedOutboxStore) Put(_ context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error) {
	s.mu.Lock()
	s.putCalls++
	s.puts[name]++
	call := s.puts[name]
	s.putOrder = append(s.putOrder, name)
	before := s.beforePut
	s.mu.Unlock()
	if before != nil {
		before(name, call)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failPut != nil {
		if err := s.failPut(name, call); err != nil {
			return batch.StoredObject{}, err
		}
	}
	existing, exists := s.objects[name]
	if condition.Generation == 0 && exists {
		return batch.StoredObject{}, batch.ErrPrecondition
	}
	if condition.Generation > 0 && (!exists || existing.Generation != condition.Generation) {
		return batch.StoredObject{}, batch.ErrPrecondition
	}
	object := batch.StoredObject{Name: name, Data: append([]byte(nil), data...), Generation: s.next}
	s.next++
	s.objects[name] = object
	s.stored[name] = s.now()
	return object, nil
}

func (s *timedOutboxStore) Get(_ context.Context, name string) (batch.StoredObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	object, ok := s.objects[name]
	if !ok {
		return batch.StoredObject{}, batch.ErrNotFound
	}
	object.Data = append([]byte(nil), object.Data...)
	return object, nil
}

func (s *timedOutboxStore) Delete(_ context.Context, name string, generation int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, exists := s.objects[name]
	if !exists {
		return nil
	}
	if generation > 0 && existing.Generation != generation {
		return batch.ErrPrecondition
	}
	delete(s.objects, name)
	delete(s.stored, name)
	return nil
}

func (s *timedOutboxStore) List(_ context.Context, prefix string, limit int, pageToken string) ([]batch.ObjectMeta, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if pageToken != "" {
		start := sort.SearchStrings(names, pageToken)
		if start < len(names) && names[start] == pageToken {
			start++
		}
		names = names[start:]
	}
	nextPageToken := ""
	if limit > 0 && len(names) > limit {
		nextPageToken = names[limit-1]
		names = names[:limit]
	}
	out := make([]batch.ObjectMeta, 0, len(names))
	for _, name := range names {
		out = append(out, batch.ObjectMeta{Name: name, Generation: s.objects[name].Generation, Created: s.stored[name]})
	}
	return out, nextPageToken, nil
}

func (s *timedOutboxStore) names(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (s *timedOutboxStore) decodeAll(t *testing.T, prefix string) map[string]settleoutbox.Object {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]settleoutbox.Object{}
	for name, stored := range s.objects {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		object, err := settleoutbox.Decode(stored.Data)
		if err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		out[name] = object
	}
	return out
}

func (s *timedOutboxStore) totalPuts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putCalls
}

func (s *timedOutboxStore) putsForPrefix(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for name, n := range s.puts {
		if strings.HasPrefix(name, prefix) {
			total += n
		}
	}
	return total
}

func (s *timedOutboxStore) order() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.putOrder...)
}

func inMemoryGateway(rt func(*http.Request) (*http.Response, error)) *trustedrouter.Client {
	return trustedrouter.New("https://trustedrouter.com", "internal-test", &http.Client{Transport: roundTripFunc(rt)})
}

func jsonResponse(r *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Request:    r,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func inMemorySettleJob(gateway *trustedrouter.Client, authID string) settlementRetryJob {
	auth := frozenRetryPrivateAuthorization(0, true)
	auth.AuthorizationID = authID
	return settlementRetryJob{
		trGateway:     gateway,
		authorization: auth,
		usage:         frozenRetryPrivateUsage(),
		requestLogID:  frozenRetryRequestLogID,
		cause:         errors.New("fixture 503"),
	}
}

func inflightSnapshot(q *settlementRetryQueue) []settlementRetryJob {
	q.inflightMu.Lock()
	defer q.inflightMu.Unlock()
	var out []settlementRetryJob
	for job := range q.inflight {
		out = append(out, *job)
	}
	return out
}

func TestFirstFailureParksBeforeRetryAndDuringHold(t *testing.T) {
	t.Run("before_first_retry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var routerCalls atomic.Int32
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				routerCalls.Add(1)
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":15}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 3, baseDelay: time.Second, maxDelay: time.Second}
			q.SetOutbox(writer)

			if !q.Enqueue(inMemorySettleJob(gateway, "auth_immediate")) {
				t.Fatal("Enqueue refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if routerCalls.Load() != 0 {
				t.Fatalf("router calls before worker start = %d, want 0", routerCalls.Load())
			}
			pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
			if len(pending) != 1 || store.totalPuts() != 1 {
				t.Fatalf("pending = %d puts = %d, want 1 and 1", len(pending), store.totalPuts())
			}
			for _, obj := range pending {
				if obj.Reason != "first_failure" || obj.Attempts != 1 || obj.AuthorizationID != "auth_immediate" || obj.Kind != settleoutbox.KindSettle {
					t.Fatalf("parked = %+v, want first_failure attempt 1 settle auth_immediate", obj)
				}
			}

			q.Start(ctx)
			if err := q.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if routerCalls.Load() != 1 || store.totalPuts() != 1 || len(store.names(settleoutbox.ObjectPrefix)) != 1 {
				t.Fatalf("after settle: router=%d puts=%d pending=%d, want 1/1/1", routerCalls.Load(), store.totalPuts(), len(store.names(settleoutbox.ObjectPrefix)))
			}
		})
	})

	t.Run("during_23s_hold", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var routerCalls atomic.Int32
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				routerCalls.Add(1)
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":15}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{
				jobs:           make(chan settlementRetryJob, 4),
				maxAttempts:    3,
				baseDelay:      time.Second,
				maxDelay:       time.Second,
				abandonedDelay: abandonedSettleRetryDelay,
			}
			defer q.ReleaseDeferred()
			q.SetOutbox(writer)
			q.Start(ctx)

			job := inMemorySettleJob(gateway, "auth_held")
			job.cause = context.DeadlineExceeded
			if !q.Enqueue(job) {
				t.Fatal("Enqueue refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if q.deferred.Load() != 1 || len(q.jobs) != 0 || routerCalls.Load() != 0 {
				t.Fatalf("during hold: deferred=%d queued=%d router=%d, want 1/0/0", q.deferred.Load(), len(q.jobs), routerCalls.Load())
			}
			pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
			if len(pending) != 1 || store.totalPuts() != 1 {
				t.Fatalf("during hold: pending=%d puts=%d, want 1/1", len(pending), store.totalPuts())
			}
			for _, obj := range pending {
				if obj.Reason != "first_failure" || obj.Attempts != 1 || obj.AuthorizationID != "auth_held" {
					t.Fatalf("parked = %+v, want first_failure attempt 1 auth_held", obj)
				}
			}

			time.Sleep(22 * time.Second)
			synctest.Wait()
			if routerCalls.Load() != 0 {
				t.Fatalf("router calls at 22s = %d, want 0", routerCalls.Load())
			}

			time.Sleep(time.Second)
			synctest.Wait()
			if err := q.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if routerCalls.Load() != 1 || q.deferred.Load() != 0 || store.totalPuts() != 1 || len(store.names(settleoutbox.ObjectPrefix)) != 1 {
				t.Fatalf("after hold: router=%d deferred=%d puts=%d pending=%d, want 1/0/1/1", routerCalls.Load(), q.deferred.Load(), store.totalPuts(), len(store.names(settleoutbox.ObjectPrefix)))
			}
		})
	})

	t.Run("refund_job", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var routerCalls atomic.Int32
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				routerCalls.Add(1)
				return jsonResponse(r, http.StatusOK, `{"data":{"refunded":true}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 2}
			q.SetOutbox(writer)

			job := inMemorySettleJob(gateway, "auth_refund")
			job.kind = "refund"
			job.refundStatus = 502
			job.refundType = "provider_error"
			job.refundElapsed = 0.5
			if !q.Enqueue(job) {
				t.Fatal("Enqueue refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
			if len(pending) != 1 || store.totalPuts() != 1 || routerCalls.Load() != 0 {
				t.Fatalf("pending=%d puts=%d router=%d, want 1/1/0", len(pending), store.totalPuts(), routerCalls.Load())
			}
			for _, obj := range pending {
				if obj.Kind != settleoutbox.KindRefund || obj.Path != "/internal/gateway/refund" || obj.Reason != "first_failure" || obj.Attempts != 1 {
					t.Fatalf("refund object = %+v, want refund first_failure attempt 1", obj)
				}
			}
			q.Start(ctx)
			if err := q.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if routerCalls.Load() != 1 || store.totalPuts() != 1 {
				t.Fatalf("after refund retry: router=%d puts=%d, want 1/1", routerCalls.Load(), store.totalPuts())
			}
		})
	})
}

func TestAllRetriesFailStillParksOnceWithFirstFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"real_error", errors.New("fixture 503")},
		{"after_23s_hold", context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var routerCalls atomic.Int32
				gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
					routerCalls.Add(1)
					return jsonResponse(r, http.StatusServiceUnavailable, `{"error":{"message":"unavailable"}}`), nil
				})
				store := newTimedOutboxStore(time.Now)
				writer := settleoutbox.NewWriter(store, nil, nil)
				writer.Start(ctx)
				q := &settlementRetryQueue{
					jobs:           make(chan settlementRetryJob, 4),
					maxAttempts:    3,
					baseDelay:      500 * time.Millisecond,
					maxDelay:       15 * time.Second,
					abandonedDelay: abandonedSettleRetryDelay,
				}
				defer q.ReleaseDeferred()
				q.SetOutbox(writer)
				q.Start(ctx)

				job := inMemorySettleJob(gateway, "auth_exhaust")
				job.cause = tc.cause
				if !q.Enqueue(job) {
					t.Fatal("Enqueue refused")
				}
				if tc.cause == context.DeadlineExceeded {
					time.Sleep(abandonedSettleRetryDelay)
					synctest.Wait()
				}
				if err := q.WaitForIdle(ctx); err != nil {
					t.Fatal(err)
				}
				if err := writer.Flush(ctx); err != nil {
					t.Fatal(err)
				}
				if routerCalls.Load() != 9 {
					t.Fatalf("router calls = %d, want 9", routerCalls.Load())
				}
				pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
				if len(pending) != 1 || store.totalPuts() != 1 {
					t.Fatalf("pending=%d puts=%d, want 1/1", len(pending), store.totalPuts())
				}
				for _, obj := range pending {
					if obj.Reason != "first_failure" || obj.Attempts != 1 {
						t.Fatalf("object = %+v, want first_failure attempt 1", obj)
					}
				}
			})
		})
	}
}

func TestLostFirstFailureWriteReparksOnTerminalStep(t *testing.T) {
	t.Run("retry_exhausted", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusServiceUnavailable, `{"error":{"message":"unavailable"}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			var fail atomic.Bool
			fail.Store(true)
			store.failPut = func(string, int) error {
				if fail.Load() {
					return errors.New("gcs put status 503")
				}
				return nil
			}
			var lostLogs atomic.Int32
			writer := settleoutbox.NewWriter(store, nil, func(format string, _ ...any) {
				if strings.HasPrefix(format, "settle_outbox.lost") {
					lostLogs.Add(1)
				}
			})
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 2, baseDelay: 500 * time.Millisecond, maxDelay: time.Second}
			q.SetOutbox(writer)

			if !q.Enqueue(inMemorySettleJob(gateway, "auth_lost_exhaust")) {
				t.Fatal("Enqueue refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if store.totalPuts() != 3 || lostLogs.Load() != 1 || len(store.names(settleoutbox.ObjectPrefix)) != 0 {
				t.Fatalf("after lost first write: puts=%d lost=%d pending=%d, want 3/1/0", store.totalPuts(), lostLogs.Load(), len(store.names(settleoutbox.ObjectPrefix)))
			}

			fail.Store(false)
			q.Start(ctx)
			if err := q.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
			if len(pending) != 1 || store.totalPuts() != 4 {
				t.Fatalf("pending=%d puts=%d, want 1/4", len(pending), store.totalPuts())
			}
			for _, obj := range pending {
				if obj.Reason != "retry_exhausted" || obj.Attempts != 2 {
					t.Fatalf("object = %+v, want retry_exhausted attempt 2", obj)
				}
			}
		})
	})

	t.Run("evicted", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			var fail atomic.Bool
			fail.Store(true)
			store.failPut = func(string, int) error {
				if fail.Load() {
					return errors.New("gcs put status 503")
				}
				return nil
			}
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 1), maxAttempts: 3}
			q.SetOutbox(writer)

			if !q.Enqueue(inMemorySettleJob(gateway, "auth_lost_evict_1")) {
				t.Fatal("first Enqueue refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if store.totalPuts() != 3 || len(store.names(settleoutbox.ObjectPrefix)) != 0 {
				t.Fatalf("after lost first write: puts=%d pending=%d, want 3/0", store.totalPuts(), len(store.names(settleoutbox.ObjectPrefix)))
			}

			fail.Store(false)
			if !q.Enqueue(inMemorySettleJob(gateway, "auth_lost_evict_2")) {
				t.Fatal("second Enqueue refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if store.totalPuts() != 5 || len(q.jobs) != 1 {
				t.Fatalf("puts=%d queued=%d, want 5/1", store.totalPuts(), len(q.jobs))
			}
			byAuth := map[string]settleoutbox.Object{}
			for _, obj := range store.decodeAll(t, settleoutbox.ObjectPrefix) {
				byAuth[obj.AuthorizationID] = obj
			}
			if byAuth["auth_lost_evict_1"].Reason != "evicted" || byAuth["auth_lost_evict_1"].Attempts != 1 {
				t.Fatalf("evicted object = %+v, want evicted attempt 1", byAuth["auth_lost_evict_1"])
			}
			if byAuth["auth_lost_evict_2"].Reason != "first_failure" || byAuth["auth_lost_evict_2"].Attempts != 1 {
				t.Fatalf("second object = %+v, want first_failure attempt 1", byAuth["auth_lost_evict_2"])
			}
		})
	})

	t.Run("shutdown", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			var fail atomic.Bool
			fail.Store(true)
			store.failPut = func(string, int) error {
				if fail.Load() {
					return errors.New("gcs put status 503")
				}
				return nil
			}
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 3}
			q.SetOutbox(writer)

			if !q.Enqueue(inMemorySettleJob(gateway, "auth_lost_shutdown")) {
				t.Fatal("Enqueue refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if store.totalPuts() != 3 || len(store.names(settleoutbox.ObjectPrefix)) != 0 {
				t.Fatalf("after lost first write: puts=%d pending=%d, want 3/0", store.totalPuts(), len(store.names(settleoutbox.ObjectPrefix)))
			}

			fail.Store(false)
			expired, stop := context.WithCancel(ctx)
			stop()
			q.Flush(expired)
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
			if len(pending) != 1 || store.totalPuts() != 4 || len(q.jobs) != 0 {
				t.Fatalf("pending=%d puts=%d queued=%d, want 1/4/0", len(pending), store.totalPuts(), len(q.jobs))
			}
			for _, obj := range pending {
				if obj.Reason != "shutdown" || obj.Attempts != 1 {
					t.Fatalf("object = %+v, want shutdown attempt 1", obj)
				}
			}
		})
	})
}

func TestFullWriterQueueReparksOnGiveUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := newTimedOutboxStore(time.Now)
		putEntered := make(chan struct{})
		releasePut := make(chan struct{})
		var releasePutOnce sync.Once
		unblockPut := func() { releasePutOnce.Do(func() { close(releasePut) }) }
		defer unblockPut()
		blockerPrefix := settleoutbox.ObjectPrefix + "settle/auth_blocker/"
		store.beforePut = func(name string, _ int) {
			if strings.HasPrefix(name, blockerPrefix) {
				close(putEntered)
				<-releasePut
			}
		}
		var dropLogs atomic.Int32
		writer := settleoutbox.NewWriter(store, nil, func(format string, _ ...any) {
			if strings.HasPrefix(format, "settle_outbox.drop ") {
				dropLogs.Add(1)
			}
		})
		writer.Start(ctx)

		blocker := settleoutbox.Entry{
			Terminal: trustedrouter.FrozenTerminal{
				Path:    "/internal/gateway/settle",
				Body:    []byte(`{"authorization_id":"auth_blocker"}`),
				BaseURL: "https://trustedrouter.com",
			},
			Reason:   "retry_exhausted",
			Attempts: 1,
		}
		if writer.Offer(blocker) == nil {
			t.Fatal("blocker refused")
		}
		<-putEntered

		// First-failure entries do not count against the 4,096 kept-entry limit;
		// given-up entries (retry_exhausted, shutdown, etc.) do.
		filler := settleoutbox.Entry{
			Terminal: trustedrouter.FrozenTerminal{
				Path:    "/internal/gateway/settle",
				Body:    []byte(`{"authorization_id":"auth_filler"}`),
				BaseURL: "https://trustedrouter.com",
			},
			Reason:   "retry_exhausted",
			Attempts: 1,
		}
		var fillers []*settleoutbox.Parked
		for {
			p := writer.Offer(filler)
			if p == nil {
				break
			}
			fillers = append(fillers, p)
			if len(fillers) > 5000 {
				t.Fatal("writer kept queue did not fill")
			}
		}
		if len(fillers) != 4096 || writer.Pending() != 4097 || dropLogs.Load() != 1 {
			t.Fatalf("filled=%d pending=%d dropLogs=%d, want 4096/4097/1", len(fillers), writer.Pending(), dropLogs.Load())
		}

		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(r, http.StatusBadRequest, `{"error":{"message":"bad"}}`), nil
		})
		q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 1}
		q.SetOutbox(writer)
		q.Start(ctx)

		// While the kept line is full, a first-failure offer is accepted into
		// the uncounted retrying line. When its retry exhausts while kept is
		// still full, Keep drops and removes it once (not twice).
		if !q.Enqueue(inMemorySettleJob(gateway, "auth_dropped_on_keep")) {
			t.Fatal("Enqueue refused")
		}
		if err := q.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if writer.Pending() != 4097 || dropLogs.Load() != 2 {
			t.Fatalf("after dropped Keep: pending=%d dropLogs=%d, want 4097/2", writer.Pending(), dropLogs.Load())
		}

		// A settle parked by Flush at shutdown counts against the 4,096 kept limit.
		inflightEntered := make(chan struct{})
		releaseInflight := make(chan struct{})
		var releaseInflightOnce sync.Once
		unblockInflight := func() { releaseInflightOnce.Do(func() { close(releaseInflight) }) }
		defer unblockInflight()
		inflightGateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			close(inflightEntered)
			<-releaseInflight
			return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
		})
		inflightDone := make(chan struct{})
		go func() {
			defer close(inflightDone)
			_, _ = q.trackInflight(inMemorySettleJob(inflightGateway, "auth_inflight_full"), func() (*trustedrouter.SettleResult, error) {
				return inflightGateway.Settle(ctx, inMemorySettleJob(inflightGateway, "auth_inflight_full").authorization, frozenRetryPrivateUsage())
			})
		}()
		<-inflightEntered
		q.Flush(ctx)
		if writer.Pending() != 4097 || dropLogs.Load() != 3 {
			t.Fatalf("after inflight shutdown drop: pending=%d dropLogs=%d, want 4097/3", writer.Pending(), dropLogs.Load())
		}
		unblockInflight()
		<-inflightDone

		// Another first-failure entry enters the retrying line beside the 4,096 kept ones.
		idleQ := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 2}
		idleQ.SetOutbox(writer)
		if !idleQ.Enqueue(inMemorySettleJob(gateway, "auth_retrying_beside_full")) {
			t.Fatal("idleQ Enqueue refused")
		}
		if writer.Pending() != 4098 {
			t.Fatalf("pending with retrying beside full kept = %d, want 4098", writer.Pending())
		}

		// Clear the 4,096 fillers and verify a job with no Parked handle
		// (as after a refused first-failure offer) is offered and written ahead
		// of the retrying entry.
		for _, p := range fillers {
			p.Settled()
		}
		if writer.Pending() != 2 {
			t.Fatalf("pending after settling fillers = %d, want 2", writer.Pending())
		}
		unparked := inMemorySettleJob(gateway, "auth_after_refusal")
		unparked.attempt = 2
		idleQ.park(unparked, "retry_exhausted")

		unblockPut()
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if store.totalPuts() != 3 {
			t.Fatalf("total puts = %d, want 3", store.totalPuts())
		}
		order := store.order()
		if !strings.HasPrefix(order[0], blockerPrefix) ||
			!strings.HasPrefix(order[1], settleoutbox.ObjectPrefix+"settle/auth_after_refusal/") ||
			!strings.HasPrefix(order[2], settleoutbox.ObjectPrefix+"settle/auth_retrying_beside_full/") {
			t.Fatalf("put order = %v", order)
		}
		decoded := store.decodeAll(t, settleoutbox.ObjectPrefix)
		if obj := decoded[order[1]]; obj.Reason != "retry_exhausted" || obj.Attempts != 2 {
			t.Fatalf("after refusal object = %+v, want retry_exhausted attempt 2", obj)
		}
		if obj := decoded[order[2]]; obj.Reason != "first_failure" || obj.Attempts != 1 {
			t.Fatalf("retrying object = %+v, want first_failure attempt 1", obj)
		}
	})
}

func TestKeepAndWriteFailureOrdering(t *testing.T) {
	for _, trigger := range []string{"retry_exhausted", "evicted", "queue_full"} {
		for _, order := range []string{"while_second_put_pending", "write_fails_first"} {
			t.Run(trigger+"/"+order, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					targetID := "auth_ord_" + trigger + "_" + order
					targetPrefix := settleoutbox.ObjectPrefix + "settle/" + targetID + "/"

					store := newTimedOutboxStore(time.Now)
					put2Entered := make(chan struct{})
					releasePut2 := make(chan struct{})
					var releasePut2Once sync.Once
					unblockPut2 := func() { releasePut2Once.Do(func() { close(releasePut2) }) }
					defer unblockPut2()

					if order == "while_second_put_pending" {
						store.beforePut = func(name string, call int) {
							if strings.HasPrefix(name, targetPrefix) && call == 2 {
								close(put2Entered)
								<-releasePut2
							}
						}
						store.failPut = func(name string, call int) error {
							if strings.HasPrefix(name, targetPrefix) && call < 6 {
								return errors.New("gcs put status 503")
							}
							return nil
						}
					} else {
						store.failPut = func(name string, call int) error {
							if strings.HasPrefix(name, targetPrefix) && call <= 3 {
								return errors.New("gcs put status 503")
							}
							return nil
						}
					}

					var lostLogs atomic.Int32
					writer := settleoutbox.NewWriter(store, nil, func(format string, _ ...any) {
						if strings.HasPrefix(format, "settle_outbox.lost") {
							lostLogs.Add(1)
						}
					})
					writer.Start(ctx)

					routerEntered := make(chan struct{})
					releaseRouter := make(chan struct{})
					var releaseRouterOnce sync.Once
					unblockRouter := func() { releaseRouterOnce.Do(func() { close(releaseRouter) }) }
					defer unblockRouter()
					var blockRouterOnce sync.Once
					gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
						if trigger == "queue_full" {
							blockRouterOnce.Do(func() {
								close(routerEntered)
								<-releaseRouter
							})
						}
						return jsonResponse(r, http.StatusBadRequest, `{"error":{"message":"fail"}}`), nil
					})

					var q *settlementRetryQueue
					switch trigger {
					case "retry_exhausted":
						q = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 2, baseDelay: time.Second, maxDelay: time.Second}
					case "evicted":
						q = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 1), maxAttempts: 3}
					case "queue_full":
						// Unbuffered channel: the first Enqueue hands off to the idle
						// worker; while the worker is inside process, the retry's
						// Enqueue sees no receiver and takes the queue_full path.
						q = &settlementRetryQueue{jobs: make(chan settlementRetryJob), maxAttempts: 2}
						q.SetOutbox(writer)
						q.Start(ctx)
						synctest.Wait()
					}
					q.SetOutbox(writer)

					if !q.Enqueue(inMemorySettleJob(gateway, targetID)) {
						t.Fatal("initial Enqueue refused")
					}
					if trigger == "queue_full" {
						<-routerEntered
					}

					if order == "while_second_put_pending" {
						<-put2Entered
						if got := store.putsForPrefix(targetPrefix); got != 2 {
							t.Fatalf("puts when second try blocked = %d, want 2", got)
						}
					} else {
						if err := writer.Flush(ctx); err != nil {
							t.Fatal(err)
						}
						if got := store.putsForPrefix(targetPrefix); got != 3 || lostLogs.Load() != 1 || len(store.names(targetPrefix)) != 0 {
							t.Fatalf("after first write gave up: puts=%d lost=%d objects=%d, want 3/1/0", got, lostLogs.Load(), len(store.names(targetPrefix)))
						}
					}

					wantReason := trigger
					wantAttempts := 1
					wantTotalPuts := 4
					wantTargetPuts := 4
					wantLost := int32(1)
					if order == "while_second_put_pending" {
						wantReason = "first_failure"
						wantAttempts = 1
						wantTotalPuts = 6
						wantTargetPuts = 6
						wantLost = 0
					}

					switch trigger {
					case "retry_exhausted":
						q.Start(ctx)
						if err := q.WaitForIdle(ctx); err != nil {
							t.Fatal(err)
						}
						if order == "write_fails_first" {
							wantAttempts = 2
						}
					case "evicted":
						if !q.Enqueue(inMemorySettleJob(gateway, "auth_evictor_"+order)) {
							t.Fatal("evictor Enqueue refused")
						}
						wantTotalPuts++
					case "queue_full":
						unblockRouter()
						if err := q.WaitForIdle(ctx); err != nil {
							t.Fatal(err)
						}
						if order == "write_fails_first" {
							wantAttempts = 2
						}
					}

					if order == "while_second_put_pending" {
						if got := store.putsForPrefix(targetPrefix); got != 2 {
							t.Fatalf("puts before releasing second try = %d, want 2", got)
						}
						unblockPut2()
					}
					if err := writer.Flush(ctx); err != nil {
						t.Fatal(err)
					}
					if got := store.putsForPrefix(targetPrefix); got != wantTargetPuts {
						t.Fatalf("target puts = %d, want %d", got, wantTargetPuts)
					}
					if got := store.totalPuts(); got != wantTotalPuts {
						t.Fatalf("total puts = %d, want %d", got, wantTotalPuts)
					}
					if got := lostLogs.Load(); got != wantLost {
						t.Fatalf("lost logs = %d, want %d", got, wantLost)
					}
					objects := store.decodeAll(t, targetPrefix)
					if len(objects) != 1 {
						t.Fatalf("target objects = %d, want 1", len(objects))
					}
					for _, obj := range objects {
						if obj.Reason != wantReason || obj.Attempts != wantAttempts {
							t.Fatalf("target object = %+v, want reason=%q attempts=%d", obj, wantReason, wantAttempts)
						}
					}
				})
			})
		}
	}
}

func TestSettledCopiesRemovedBeforeUnpaidShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := newTimedOutboxStore(time.Now)
		blockerEntered := make(chan struct{})
		releaseBlocker := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(releaseBlocker) }) }
		defer unblock()
		blockerPrefix := settleoutbox.ObjectPrefix + "settle/auth_blocker/"
		store.beforePut = func(name string, _ int) {
			if strings.HasPrefix(name, blockerPrefix) {
				close(blockerEntered)
				<-releaseBlocker
			}
		}
		writer := settleoutbox.NewWriter(store, nil, nil)
		writer.Start(ctx)

		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":10}}`), nil
		})
		q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 64), maxAttempts: 2}
		q.SetOutbox(writer)

		blocker := inMemorySettleJob(gateway, "auth_blocker")
		if writer.Offer(settleoutbox.Entry{Terminal: *compactSettlementRetryJob(blocker).frozen, Reason: "first_failure", Attempts: 1}) == nil {
			t.Fatal("blocker refused")
		}
		<-blockerEntered

		for i := range 50 {
			if !q.Enqueue(inMemorySettleJob(gateway, fmt.Sprintf("auth_paid_%02d", i))) {
				t.Fatalf("Enqueue paid %d refused", i)
			}
		}
		if writer.Pending() != 51 {
			t.Fatalf("pending before retries = %d, want 51", writer.Pending())
		}

		qCtx, cancelQ := context.WithCancel(ctx)
		q.Start(qCtx)
		if err := q.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if writer.Pending() != 1 {
			t.Fatalf("pending after 50 settled retries = %d, want 1", writer.Pending())
		}
		cancelQ()
		synctest.Wait()

		if !q.Enqueue(inMemorySettleJob(gateway, "auth_unpaid")) {
			t.Fatal("Enqueue unpaid refused")
		}
		expired, stopExpired := context.WithCancel(ctx)
		stopExpired()
		q.Flush(expired)

		unblock()
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if store.totalPuts() != 2 {
			t.Fatalf("total puts = %d, want 2", store.totalPuts())
		}
		order := store.order()
		if len(order) != 2 ||
			!strings.HasPrefix(order[0], blockerPrefix) ||
			!strings.HasPrefix(order[1], settleoutbox.ObjectPrefix+"settle/auth_unpaid/") {
			t.Fatalf("put order = %v, want blocker then auth_unpaid", order)
		}
	})
}

func TestKeptJobMovesAheadOfStillRetryingJobs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := newTimedOutboxStore(time.Now)
		blockerEntered := make(chan struct{})
		releaseBlocker := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(releaseBlocker) }) }
		defer unblock()
		blockerPrefix := settleoutbox.ObjectPrefix + "settle/auth_blocker/"
		store.beforePut = func(name string, _ int) {
			if strings.HasPrefix(name, blockerPrefix) {
				close(blockerEntered)
				<-releaseBlocker
			}
		}
		writer := settleoutbox.NewWriter(store, nil, nil)
		writer.Start(ctx)
		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
		})

		blocker := compactSettlementRetryJob(inMemorySettleJob(gateway, "auth_blocker"))
		writer.Offer(settleoutbox.Entry{Terminal: *blocker.frozen, Reason: "first_failure", Attempts: 1})
		<-blockerEntered

		q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 2}
		q.SetOutbox(writer)
		q.Enqueue(inMemorySettleJob(gateway, "auth_retry_1"))
		q.Enqueue(inMemorySettleJob(gateway, "auth_retry_2"))

		evictQ := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 1), maxAttempts: 2}
		evictQ.SetOutbox(writer)
		evictQ.Enqueue(inMemorySettleJob(gateway, "auth_kept_evicted"))
		evictQ.Enqueue(inMemorySettleJob(gateway, "auth_retry_3"))

		unblock()
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		if store.totalPuts() != 5 {
			t.Fatalf("total puts = %d, want 5", store.totalPuts())
		}
		want := []string{
			blockerPrefix,
			settleoutbox.ObjectPrefix + "settle/auth_kept_evicted/",
			settleoutbox.ObjectPrefix + "settle/auth_retry_1/",
			settleoutbox.ObjectPrefix + "settle/auth_retry_2/",
			settleoutbox.ObjectPrefix + "settle/auth_retry_3/",
		}
		order := store.order()
		for i, prefix := range want {
			if !strings.HasPrefix(order[i], prefix) {
				t.Fatalf("put order[%d] = %s, want prefix %s (all: %v)", i, order[i], prefix, order)
			}
		}
	})
}

func TestSettledCalledOnAllRetryAnswers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		kind     string
		response string
		empty    bool
	}{
		{
			name:     "success",
			response: `{"data":{"settled":true,"cost_microdollars":10}}`,
		},
		{
			name:     "settle_lost_disposition",
			response: `{"data":{"disposition":"reaped_snapshot"}}`,
		},
		{
			name:     "refund_lost_disposition",
			kind:     "refund",
			response: `{"data":{"disposition":"reaped_snapshot"}}`,
		},
		{
			name:  "nothing_to_send",
			empty: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				store := newTimedOutboxStore(time.Now)
				blockerEntered := make(chan struct{})
				releaseBlocker := make(chan struct{})
				var releaseOnce sync.Once
				unblock := func() { releaseOnce.Do(func() { close(releaseBlocker) }) }
				defer unblock()
				blockerPrefix := settleoutbox.ObjectPrefix + "settle/auth_blocker/"
				store.beforePut = func(name string, _ int) {
					if strings.HasPrefix(name, blockerPrefix) {
						close(blockerEntered)
						<-releaseBlocker
					}
				}
				writer := settleoutbox.NewWriter(store, nil, nil)
				writer.Start(ctx)
				gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
					return jsonResponse(r, http.StatusOK, tc.response), nil
				})
				blocker := compactSettlementRetryJob(inMemorySettleJob(gateway, "auth_blocker"))
				writer.Offer(settleoutbox.Entry{Terminal: *blocker.frozen, Reason: "first_failure", Attempts: 1})
				<-blockerEntered

				q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 2}
				q.SetOutbox(writer)
				if tc.empty {
					dummy := compactSettlementRetryJob(inMemorySettleJob(gateway, "auth_empty"))
					parked := writer.Offer(settleoutbox.Entry{Terminal: *dummy.frozen, Reason: "first_failure", Attempts: 1})
					if writer.Pending() != 2 {
						t.Fatalf("pending before process = %d, want 2", writer.Pending())
					}
					q.process(ctx, settlementRetryJob{attempt: 1, frozenSet: true, frozen: nil, parked: parked})
				} else {
					job := inMemorySettleJob(gateway, "auth_ans_"+tc.name)
					job.kind = tc.kind
					if !q.Enqueue(job) {
						t.Fatal("Enqueue refused")
					}
					if writer.Pending() != 2 {
						t.Fatalf("pending before retry = %d, want 2", writer.Pending())
					}
					q.Start(ctx)
					if err := q.WaitForIdle(ctx); err != nil {
						t.Fatal(err)
					}
				}
				if writer.Pending() != 1 {
					t.Fatalf("pending after %s = %d, want 1", tc.name, writer.Pending())
				}
				unblock()
				if err := writer.Flush(ctx); err != nil {
					t.Fatal(err)
				}
				if store.totalPuts() != 1 {
					t.Fatalf("total puts = %d, want 1", store.totalPuts())
				}
			})
		})
	}
}

func TestDisabledQueueParksOnceWithQueueDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			t.Error("disabled queue must not call router")
			return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
		})
		store := newTimedOutboxStore(time.Now)
		writer := settleoutbox.NewWriter(store, nil, nil)
		writer.Start(ctx)
		q := &settlementRetryQueue{}
		q.SetOutbox(writer)

		if q.Enqueue(inMemorySettleJob(gateway, "auth_disabled")) {
			t.Fatal("disabled queue accepted a job")
		}
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
		if len(pending) != 1 || store.totalPuts() != 1 {
			t.Fatalf("pending=%d puts=%d, want 1/1", len(pending), store.totalPuts())
		}
		for _, obj := range pending {
			if obj.Reason != "queue_disabled" || obj.Attempts != 1 || obj.AuthorizationID != "auth_disabled" {
				t.Fatalf("object = %+v, want queue_disabled attempt 1 auth_disabled", obj)
			}
		}
	})
}

func TestNoBucketBehavesAsToday(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var calls atomic.Int32
		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			n := calls.Add(1)
			if n == 1 {
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":5}}`), nil
			}
			return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":7}}`), nil
		})
		q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 2, baseDelay: 500 * time.Millisecond, maxDelay: time.Second, abandonedDelay: abandonedSettleRetryDelay}
		defer q.ReleaseDeferred()
		q.Start(ctx)
		original := settlementRetries
		settlementRetries = q
		defer func() { settlementRetries = original }()

		if _, err := settleAndBroadcast(ctx, gateway, frozenRetryPrivateAuthorization(0, true), nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "ok"); err != nil {
			t.Fatal(err)
		}
		if got := len(inflightSnapshot(q)); got != 0 {
			t.Fatalf("inflight without outbox = %d, want 0", got)
		}

		held := inMemorySettleJob(gateway, "auth_nobucket_held")
		held.cause = context.DeadlineExceeded
		if !q.Enqueue(held) {
			t.Fatal("Enqueue refused")
		}
		if q.deferred.Load() != 1 || calls.Load() != 1 {
			t.Fatalf("deferred=%d calls=%d, want 1/1", q.deferred.Load(), calls.Load())
		}
		time.Sleep(abandonedSettleRetryDelay)
		synctest.Wait()
		if err := q.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 2 || q.deferred.Load() != 0 {
			t.Fatalf("calls=%d deferred=%d, want 2/0", calls.Load(), q.deferred.Load())
		}
		q.Flush(ctx)
		var nilQueue *settlementRetryQueue
		nilQueue.Flush(ctx)

		// Eviction still drops the oldest when full and keeps the newest.
		full := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 1), maxAttempts: 1}
		if !full.Enqueue(inMemorySettleJob(gateway, "auth_old")) || !full.Enqueue(inMemorySettleJob(gateway, "auth_new")) {
			t.Fatal("full queue Enqueue refused")
		}
		if got := (<-full.jobs).authorization.AuthorizationID; got != "auth_new" {
			t.Fatalf("kept = %q, want auth_new", got)
		}
	})
}

func TestASettleThatPanicsIsNoLongerUnderWay(t *testing.T) {
	q := &settlementRetryQueue{}
	q.SetOutbox(settleoutbox.NewWriter(newTimedOutboxStore(time.Now), nil, nil))
	gateway := inMemoryGateway(func(*http.Request) (*http.Response, error) { return nil, errors.New("no router") })
	underWay := -1
	func() {
		defer func() {
			if got := recover(); got != "settle" {
				t.Fatalf("recovered %v, want settle", got)
			}
		}()
		_, _ = q.trackInflight(inMemorySettleJob(gateway, "auth_panic"), func() (*trustedrouter.SettleResult, error) {
			underWay = len(inflightSnapshot(q))
			panic("settle")
		})
	}()
	if left := len(inflightSnapshot(q)); underWay != 1 || left != 0 {
		t.Fatalf("under way during = %d, after = %d, want 1, 0", underWay, left)
	}
}

func TestShutdownFlushParksInflightSettles(t *testing.T) {
	t.Run("settle_and_broadcast_idle_queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clientCtx := &types.ClientContext{V: 1, Source: "tr", Attempt: intPtrMainTest(2)}
			reqCtx := trustedrouter.WithRequestLogID(ctx, frozenRetryRequestLogID)
			reqCtx = trustedrouter.WithClientContext(reqCtx, clientCtx)

			settleEntered := make(chan struct{})
			releaseSettle := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseSettle) }) }
			defer release()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				close(settleEntered)
				<-releaseSettle
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":10}}`), nil
			})

			// Park the same job through the retry queue to get its exact canonical name and bytes.
			refStore := newTimedOutboxStore(time.Now)
			refWriter := settleoutbox.NewWriter(refStore, nil, nil)
			refWriter.Start(ctx)
			refQ := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 1}
			refQ.SetOutbox(refWriter)
			refJob := inMemorySettleJob(gateway, "auth_inflight_idle")
			refJob.clientContext = clientCtx
			if !refQ.Enqueue(refJob) {
				t.Fatal("ref Enqueue refused")
			}
			if err := refWriter.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			refNames := refStore.names(settleoutbox.ObjectPrefix)
			if len(refNames) != 1 {
				t.Fatalf("ref pending = %v, want 1", refNames)
			}
			wantName := refNames[0]
			wantBody := refStore.decodeAll(t, settleoutbox.ObjectPrefix)[wantName].Body

			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 1}
			q.SetOutbox(writer)
			q.Start(ctx)
			original := settlementRetries
			settlementRetries = q
			defer func() { settlementRetries = original }()

			auth := frozenRetryPrivateAuthorization(0, true)
			auth.AuthorizationID = "auth_inflight_idle"
			usage := frozenRetryPrivateUsage()
			done := make(chan error, 1)
			go func() {
				_, err := settleAndBroadcast(reqCtx, gateway, auth, nil, usage, &types.OpenAIChatRequest{}, nil, "out")
				done <- err
			}()
			<-settleEntered
			tracked := inflightSnapshot(q)
			if len(tracked) != 1 {
				t.Fatalf("inflight = %d, want 1", len(tracked))
			}
			if tracked[0].frozenSet {
				t.Fatal("in-flight settle was frozen before Flush")
			}

			q.Flush(ctx)
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			names := store.names(settleoutbox.ObjectPrefix)
			if len(names) != 1 || names[0] != wantName {
				t.Fatalf("parked names = %v, want [%s]", names, wantName)
			}
			obj := store.decodeAll(t, settleoutbox.ObjectPrefix)[wantName]
			if obj.Reason != "shutdown" || obj.Attempts != 1 || obj.Path != "/internal/gateway/settle" || obj.BaseURL != "https://trustedrouter.com" {
				t.Fatalf("object = %+v, want shutdown attempt 1 settle at https://trustedrouter.com", obj)
			}
			wantLiteralBody := `{"actual_input_tokens":120,"actual_output_tokens":34,"app":"attested-gateway","authorization_id":"auth_inflight_idle","client":{"attempt":2,"source":"tr","v":1},"elapsed_seconds":1.25,"finish_reason":"stop","gateway_request_id":"rlog_0123456789abcdef0123456789abcdef","request_id":"chatcmpl_frozen","route_type":"chat.completions","selected_endpoint":"openai/gpt-4o-mini@openai/prepaid","selected_model":"openai/gpt-4o-mini","service_tier":"default","status":"success","streamed":false,"usage_estimated":false}`
			if string(obj.Body) != wantLiteralBody || !bytes.Equal(obj.Body, wantBody) {
				t.Fatalf("parked body differs:\n got %s\nwant %s", obj.Body, wantLiteralBody)
			}
			for _, private := range []string{"user-private", "session-private", "trace-value-private", "metadata-value-private", "referer-private", "category-private", "byok-private"} {
				if bytes.Contains(obj.Body, []byte(private)) {
					t.Fatalf("parked body carries uncompacted %q: %s", private, obj.Body)
				}
			}

			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got := len(inflightSnapshot(q)); got != 0 {
				t.Fatalf("inflight after return = %d, want 0", got)
			}
		})
	})

	t.Run("settle_and_broadcast_busy_queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			settleEntered := make(chan struct{})
			releaseSettle := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseSettle) }) }
			defer release()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				close(settleEntered)
				<-releaseSettle
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			// Never started: WaitForIdle fails immediately on the expired context.
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 1}
			q.SetOutbox(writer)
			original := settlementRetries
			settlementRetries = q
			defer func() { settlementRetries = original }()

			if !q.Enqueue(inMemorySettleJob(gateway, "auth_queued")) {
				t.Fatal("Enqueue refused")
			}
			auth := frozenRetryPrivateAuthorization(0, true)
			auth.AuthorizationID = "auth_inflight_busy"
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = settleAndBroadcast(ctx, gateway, auth, nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "out")
			}()
			<-settleEntered

			expired, stop := context.WithCancel(ctx)
			stop()
			q.Flush(expired)
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			byAuth := map[string]settleoutbox.Object{}
			for _, obj := range store.decodeAll(t, settleoutbox.ObjectPrefix) {
				byAuth[obj.AuthorizationID] = obj
			}
			if len(byAuth) != 2 || len(q.jobs) != 0 {
				t.Fatalf("parked=%d queued=%d, want 2/0", len(byAuth), len(q.jobs))
			}
			if byAuth["auth_queued"].Reason != "first_failure" {
				t.Fatalf("queued object = %+v, want first_failure", byAuth["auth_queued"])
			}
			if byAuth["auth_inflight_busy"].Reason != "shutdown" || byAuth["auth_inflight_busy"].Attempts != 1 {
				t.Fatalf("inflight object = %+v, want shutdown attempt 1", byAuth["auth_inflight_busy"])
			}

			release()
			<-done
			if got := len(inflightSnapshot(q)); got != 0 {
				t.Fatalf("inflight after return = %d, want 0", got)
			}
		})
	})

	t.Run("a_settle_that_ends_while_the_queue_is_awaited_is_not_parked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entered := make(chan struct{})
			release := make(chan struct{})
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				close(entered)
				<-release
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			// Never started, so its job is still there when the flush's time is up.
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 1}
			q.SetOutbox(writer)
			if !q.Enqueue(inMemorySettleJob(gateway, "auth_queued")) {
				t.Fatal("Enqueue refused")
			}
			job := inMemorySettleJob(gateway, "auth_ends_in_time")
			settled := make(chan error, 1)
			go func() {
				_, err := q.trackInflight(job, func() (*trustedrouter.SettleResult, error) {
					return gateway.Settle(ctx, job.authorization, job.usage)
				})
				settled <- err
			}()
			<-entered
			flushCtx, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			flushed := make(chan struct{})
			go func() {
				defer close(flushed)
				q.Flush(flushCtx)
			}()
			synctest.Wait()
			close(release)
			if err := <-settled; err != nil {
				t.Fatal(err)
			}
			<-flushed
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			var parked []string
			for _, object := range store.decodeAll(t, settleoutbox.ObjectPrefix) {
				parked = append(parked, object.AuthorizationID)
			}
			if len(parked) != 1 || parked[0] != "auth_queued" {
				t.Fatalf("parked %v, want auth_queued alone", parked)
			}
		})
	})

	t.Run("disabled_queue", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			settleEntered := make(chan struct{})
			releaseSettle := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseSettle) }) }
			defer release()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				close(settleEntered)
				<-releaseSettle
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{}
			q.SetOutbox(writer)
			original := settlementRetries
			settlementRetries = q
			defer func() { settlementRetries = original }()

			auth := frozenRetryPrivateAuthorization(0, true)
			auth.AuthorizationID = "auth_inflight_disabled"
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = settleAndBroadcast(ctx, gateway, auth, nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "out")
			}()
			<-settleEntered

			q.Flush(ctx)
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
			if len(pending) != 1 {
				t.Fatalf("pending = %d, want 1", len(pending))
			}
			for _, obj := range pending {
				if obj.AuthorizationID != "auth_inflight_disabled" || obj.Reason != "shutdown" || obj.Attempts != 1 {
					t.Fatalf("object = %+v, want auth_inflight_disabled shutdown attempt 1", obj)
				}
			}

			release()
			<-done
			if got := len(inflightSnapshot(q)); got != 0 {
				t.Fatalf("inflight after return = %d, want 0", got)
			}
		})
	})

	t.Run("polyphemus", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			settleEntered := make(chan struct{})
			releaseSettle := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseSettle) }) }
			defer release()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/v1/models", "/models":
					return jsonResponse(r, http.StatusOK, selectionTestCatalog), nil
				case "/internal/gateway/authorize":
					return jsonResponse(r, http.StatusOK, `{"data":{"authorization_id":"auth_selector","workspace_id":"ws-private","api_key_hash":"key-private","model":"trustedrouter/polyphemus-1.0","endpoint_id":"selector","provider":"telluvian","usage_type":"Credits","limit_usage_type":"Credits","estimated_cost_microdollars":1}}`), nil
				case "/internal/gateway/settle":
					close(settleEntered)
					<-releaseSettle
					return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":1,"generation_id":"gen_sel"}}`), nil
				default:
					return nil, errors.New("unexpected path: " + r.URL.Path)
				}
			})
			selector := selectionStub(func(context.Context, string, llm.SelectionControls, string) (*llm.ModelSelection, error) {
				return &llm.ModelSelection{Model: "gemini-3.8-flash"}, nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 1}
			q.SetOutbox(writer)
			q.Start(ctx)
			original := settlementRetries
			settlementRetries = q
			defer func() { settlementRetries = original }()

			req := selectionTestRequest()
			req.User = "user-private"
			req.SessionID = "session-private"
			req.Metadata = map[string]any{"secret": "metadata-private"}
			done := make(chan error, 1)
			go func() {
				_, err := preparePolyphemus(ctx, req, gateway, selector, "test-bearer", frozenRetryRequestLogID)
				done <- err
			}()
			<-settleEntered

			q.Flush(ctx)
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
			if len(pending) != 1 {
				t.Fatalf("pending = %d, want 1", len(pending))
			}
			for _, obj := range pending {
				if obj.AuthorizationID != "auth_selector" || obj.Reason != "shutdown" || obj.Attempts != 1 || obj.Path != "/internal/gateway/settle" {
					t.Fatalf("object = %+v, want auth_selector shutdown attempt 1 settle", obj)
				}
				if !strings.Contains(string(obj.Body), `"gateway_request_id":"`+frozenRetryRequestLogID+`"`) || !strings.Contains(string(obj.Body), `"route_type":"responses.polyphemus.select"`) {
					t.Fatalf("body = %s", obj.Body)
				}
				for _, private := range []string{"user-private", "session-private", "metadata-private", "ws-private"} {
					if bytes.Contains(obj.Body, []byte(private)) {
						t.Fatalf("polyphemus body carries uncompacted %q: %s", private, obj.Body)
					}
				}
			}

			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got := len(inflightSnapshot(q)); got != 0 {
				t.Fatalf("inflight after return = %d, want 0", got)
			}
		})
	})

	t.Run("returned_before_flush", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":10}}`), nil
			})
			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 1}
			q.SetOutbox(writer)
			q.Start(ctx)
			original := settlementRetries
			settlementRetries = q
			defer func() { settlementRetries = original }()

			if _, err := settleAndBroadcast(ctx, gateway, frozenRetryPrivateAuthorization(0, true), nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "ok"); err != nil {
				t.Fatal(err)
			}
			if got := len(inflightSnapshot(q)); got != 0 {
				t.Fatalf("inflight after return = %d, want 0", got)
			}
			q.Flush(ctx)
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if store.totalPuts() != 0 || len(store.names(settleoutbox.ObjectPrefix)) != 0 {
				t.Fatalf("puts=%d pending=%d, want 0/0", store.totalPuts(), len(store.names(settleoutbox.ObjectPrefix)))
			}
		})
	})

	t.Run("auction_granted_is_not_tracked_or_parked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				t.Errorf("unexpected control-plane call for granted item: %s", r.URL.Path)
				return nil, errors.New("forbidden")
			})
			gateway.ConfigureAuctionGrants(true)
			grant := validAuctionGrant(false)
			grantCtx, run, err := trustedrouter.WithAuctionGrant(ctx, grant)
			if err != nil {
				t.Fatalf("WithAuctionGrant: %v", err)
			}
			grantCtx = trustedrouter.WithRequestPrivacy(grantCtx, grant.Model, nil, &types.ProviderRouting{
				MinPrivacy: "confidential",
				Only:       []string{grant.Provider},
			})
			auth, err := gateway.AuthorizeWithRoute(grantCtx, batchInternalBearer, &types.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
			if err != nil || !auth.AuctionGranted() {
				t.Fatalf("AuthorizeWithRoute = (%+v, %v), want auction-granted auth", auth, err)
			}

			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.Start(ctx)
			q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 1}
			q.SetOutbox(writer)
			q.Start(ctx)
			original := settlementRetries
			settlementRetries = q
			defer func() { settlementRetries = original }()

			entered := make(chan struct{})
			release := make(chan struct{})
			var enteredOnce atomic.Bool
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			timer := requesttiming.New(time.Now(), func() time.Time {
				if enteredOnce.CompareAndSwap(false, true) {
					close(entered)
					<-release
				}
				return time.Now()
			})
			settleCtx := requesttiming.WithTimer(grantCtx, timer)
			done := make(chan error, 1)
			go func() {
				_, settleErr := settleAndBroadcast(settleCtx, gateway, auth, nil, trustedrouter.Usage{
					InputTokens:      3,
					OutputTokens:     4,
					RouteType:        "chat.completions",
					SelectedModel:    auth.Model,
					SelectedEndpoint: auth.EndpointID,
				}, &types.OpenAIChatRequest{}, nil, "ok")
				done <- settleErr
			}()
			<-entered
			if got := len(inflightSnapshot(q)); got != 0 {
				t.Fatalf("inflight during granted Settle = %d, want 0", got)
			}
			q.Flush(ctx)
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if store.totalPuts() != 0 || len(store.names(settleoutbox.ObjectPrefix)) != 0 {
				t.Fatalf("granted item parked: puts=%d names=%v", store.totalPuts(), store.names(settleoutbox.ObjectPrefix))
			}
			unblock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if !run.Outcome().Settled {
				t.Fatal("granted run was not recorded as settled locally")
			}
		})
	})

	t.Run("returns_during_flush", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reqCtx := trustedrouter.WithRequestLogID(ctx, frozenRetryRequestLogID)
		const workers = 64
		entered := make(chan struct{}, workers+2)
		release := make(chan struct{})
		releaseBlocked := make(chan struct{})
		var releaseBlockedOnce sync.Once
		unblock := func() { releaseBlockedOnce.Do(func() { close(releaseBlocked) }) }
		defer unblock()
		var settled [workers]atomic.Bool
		var errSeen atomic.Int32
		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			var body struct {
				AuthorizationID string `json:"authorization_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				return nil, err
			}
			switch body.AuthorizationID {
			case "auth_race_blocked":
				entered <- struct{}{}
				<-releaseBlocked
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			case "auth_race_err":
				if errSeen.Add(1) == 1 {
					entered <- struct{}{}
					<-release
				}
				return jsonResponse(r, http.StatusBadRequest, `{"error":{"message":"rejected"}}`), nil
			default:
				entered <- struct{}{}
				<-release
				var idx int
				if _, err := fmt.Sscanf(body.AuthorizationID, "auth_race_%d", &idx); err == nil && idx >= 0 && idx < workers {
					settled[idx].Store(true)
				}
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			}
		})
		store := newTimedOutboxStore(time.Now)
		writer := settleoutbox.NewWriter(store, nil, nil)
		writer.Start(ctx)
		q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 1}
		q.SetOutbox(writer)
		q.Start(ctx)
		original := settlementRetries
		settlementRetries = q
		defer func() { settlementRetries = original }()

		wantName := func(authID string) string {
			job := compactSettlementRetryJob(inMemorySettleJob(gateway, authID))
			return settleoutbox.ObjectName(settleoutbox.KindSettle, authID, job.frozen.Body)
		}

		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				auth := frozenRetryPrivateAuthorization(0, true)
				auth.AuthorizationID = fmt.Sprintf("auth_race_%d", i)
				_, _ = settleAndBroadcast(reqCtx, gateway, auth, nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "ok")
				// Touch auth after return so -race proves Flush cannot read it concurrently.
				auth.Model = "after-return"
			}()
		}

		var errReturned atomic.Bool
		wg.Add(1)
		go func() {
			defer wg.Done()
			auth := frozenRetryPrivateAuthorization(0, true)
			auth.AuthorizationID = "auth_race_err"
			usage := frozenRetryPrivateUsage()
			_, err := settleAndBroadcast(reqCtx, gateway, auth, nil, usage, &types.OpenAIChatRequest{}, nil, "ok")
			if err != nil {
				errReturned.Store(true)
				q.Enqueue(settlementRetryJob{
					cause:         err,
					trGateway:     gateway,
					authorization: auth,
					usage:         usage,
					requestLogID:  frozenRetryRequestLogID,
				})
			}
		}()

		blockedDone := make(chan struct{})
		go func() {
			defer close(blockedDone)
			auth := frozenRetryPrivateAuthorization(0, true)
			auth.AuthorizationID = "auth_race_blocked"
			_, _ = settleAndBroadcast(reqCtx, gateway, auth, nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "ok")
		}()

		for range workers + 2 {
			<-entered
		}

		flushDone := make(chan struct{})
		go func() {
			defer close(flushDone)
			q.Flush(ctx)
		}()
		close(release)
		<-flushDone
		wg.Wait()
		if !errReturned.Load() {
			t.Fatal("failing caller did not receive an error")
		}
		if err := q.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
		blockedName := wantName("auth_race_blocked")
		blockedObj, ok := pending[blockedName]
		if !ok || blockedObj.Reason != "shutdown" || blockedObj.Attempts != 1 {
			t.Fatalf("blocked object %s = (%+v, %t), want present shutdown attempt 1", blockedName, blockedObj, ok)
		}
		errName := wantName("auth_race_err")
		errObj, ok := pending[errName]
		if !ok || (errObj.Reason != "shutdown" && errObj.Reason != "first_failure") || errObj.Attempts != 1 {
			t.Fatalf("error object %s = (%+v, %t), want present shutdown or first_failure attempt 1", errName, errObj, ok)
		}
		allowed := map[string]bool{blockedName: true, errName: true}
		for i := range workers {
			name := wantName(fmt.Sprintf("auth_race_%d", i))
			allowed[name] = true
			obj, parked := pending[name]
			if parked && (obj.Reason != "shutdown" || obj.Attempts != 1) {
				t.Fatalf("parked object %s = %+v, want shutdown attempt 1", name, obj)
			}
			if !settled[i].Load() && !parked {
				t.Fatalf("%s (%s) was neither settled nor parked", fmt.Sprintf("auth_race_%d", i), name)
			}
		}
		for name := range pending {
			if !allowed[name] {
				t.Fatalf("unexpected parked object %s", name)
			}
		}

		unblock()
		<-blockedDone
		if got := len(inflightSnapshot(q)); got != 0 {
			t.Fatalf("inflight after return = %d, want 0", got)
		}
	})
}

type stallingBody struct {
	ctx context.Context
}

func (b stallingBody) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b stallingBody) Close() error { return nil }

func signedAsyncAuthorizeFixture(t *testing.T, rawFixture []byte, key ed25519.PrivateKey, now time.Time) string {
	t.Helper()
	var f struct {
		Claims   map[string]any `json:"claims"`
		Response struct {
			Data map[string]any `json:"data"`
		} `json:"response"`
	}
	if err := json.Unmarshal(rawFixture, &f); err != nil {
		t.Fatal(err)
	}
	f.Claims["streamed"], f.Claims["route_type"] = true, "chat.completions"
	f.Claims["iat"], f.Claims["exp"] = now.Unix()-1, now.Unix()+299
	claims, err := json.Marshal(f.Claims)
	if err != nil {
		t.Fatal(err)
	}
	signed := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"test","typ":"tr-async-settle-v1"}`)) + "." + base64.RawURLEncoding.EncodeToString(claims)
	f.Response.Data["settlement_ticket"] = signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(signed)))
	for k, v := range map[string]any{
		"credit_reservation_id": "res-v1",
		"workspace_id":          "ws-v1",
		"api_key_hash":          "key-v1",
		"invocation_nonce":      "nonce-v1",
		"usage_type":            "Credits",
		"model":                 "openai/billing-v1",
		"provider":              "openai",
		"endpoint_id":           "openai/billing-v1@openai/prepaid",
	} {
		f.Response.Data[k] = v
	}
	encoded, err := json.Marshal(f.Response)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestSettleBudgetExhaustedRecoversThroughParkedCopy(t *testing.T) {
	rawFixture, err := os.ReadFile("../../internal/trustedrouter/testdata/async_settlement/authorize_v1_builder.json")
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	signer := outboxTestSigner(t)

	for _, tc := range []struct {
		name              string
		stallThirdBody    bool
		wantSyncCalls     int
		wantExpiredLegacy int
	}{
		{
			name:              "sync_held_until_budget_spent",
			stallThirdBody:    false,
			wantSyncCalls:     1,
			wantExpiredLegacy: 0,
		},
		{
			name:              "third_sync_body_stalls_until_budget_spent",
			stallThirdBody:    true,
			wantSyncCalls:     3,
			wantExpiredLegacy: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("QUILL_USAGE_HEARTBEAT", "off")
			t.Setenv("QUILL_TERMINATE_AT_CAP", "off")
			t.Setenv("QUILL_SETTLE_BEFORE_TERMINAL_MS", "60000")
			t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", "on")
			t.Setenv("TR_ASYNC_SETTLE_SHADOW", "off")
			t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", `{"test":"router-fixture~`+base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))+`"}`)

			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				authBody := signedAsyncAuthorizeFixture(t, rawFixture, key, time.Now())

				var mu sync.Mutex
				syncCalls := 0
				legacyRouterPosts := 0
				expiredLegacyAttempts := 0
				gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
					if err := r.Context().Err(); err != nil {
						// Matches net/http.Transport, which stops before sending when ctx is already done.
						if r.URL.Path == "/internal/gateway/settle" && r.Header.Get("X-TR-Settlement-Mode") == "" {
							mu.Lock()
							expiredLegacyAttempts++
							mu.Unlock()
						}
						return nil, err
					}
					switch {
					case r.URL.Path == "/internal/gateway/authorize":
						return jsonResponse(r, http.StatusOK, authBody), nil
					case r.URL.Path != "/internal/gateway/settle":
						return nil, errors.New("unexpected path: " + r.URL.Path)
					case r.Header.Get("X-TR-Settlement-Mode") == "async-v1":
						return jsonResponse(r, http.StatusOK, `{"data":{"acceptance":{"status":"sync_required"},"reason":"admission_stale"}}`), nil
					case r.Header.Get("X-TR-Settlement-Mode") == "sync":
						mu.Lock()
						syncCalls++
						call := syncCalls
						mu.Unlock()
						if tc.stallThirdBody {
							if call < 3 {
								return jsonResponse(r, http.StatusServiceUnavailable, `{"error":{"message":"unavailable"}}`), nil
							}
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     make(http.Header),
								Request:    r,
								Body:       stallingBody{ctx: r.Context()},
							}, nil
						}
						<-r.Context().Done()
						return nil, r.Context().Err()
					default:
						mu.Lock()
						legacyRouterPosts++
						mu.Unlock()
						return jsonResponse(r, http.StatusServiceUnavailable, `{"error":{"message":"unavailable"}}`), nil
					}
				})
				gateway.ConfigureStageDBoot(signer)

				req := &types.OpenAIChatRequest{
					Model:          "openai/billing-v1",
					Stream:         true,
					IdempotencyKey: "budget-exhausted",
					StreamOptions:  &types.ChatStreamOptions{IncludeUsage: true},
				}

				// First check Client.Settle directly for DeadlineExceeded and no older-wire post.
				directAuth, err := gateway.AuthorizeWithRoute(ctx, "key", req, "chat.completions")
				if err != nil {
					t.Fatal(err)
				}
				if !gateway.AsyncSettlementNegotiated(directAuth) {
					t.Fatal("async settlement was not negotiated")
				}
				started := time.Now()
				_, settleErr := gateway.Settle(ctx, directAuth, trustedrouter.Usage{
					InputTokens:      1,
					OutputTokens:     1,
					RouteType:        "chat.completions",
					Streamed:         true,
					SelectedEndpoint: directAuth.EndpointID,
					SelectedModel:    directAuth.Model,
					FinishReason:     "stop",
				})
				elapsed := time.Since(started)
				if !errors.Is(settleErr, context.DeadlineExceeded) {
					t.Fatalf("Client.Settle err = %v, want context.DeadlineExceeded", settleErr)
				}
				if elapsed != 28*time.Second {
					t.Fatalf("Client.Settle elapsed = %s, want 28s", elapsed)
				}
				mu.Lock()
				gotSync, gotLegacy, gotExpired := syncCalls, legacyRouterPosts, expiredLegacyAttempts
				syncCalls, legacyRouterPosts, expiredLegacyAttempts = 0, 0, 0
				mu.Unlock()
				if gotSync != tc.wantSyncCalls || gotLegacy != 0 || gotExpired != tc.wantExpiredLegacy {
					t.Fatalf("direct Settle: sync=%d legacy=%d expiredLegacy=%d, want %d/0/%d", gotSync, gotLegacy, gotExpired, tc.wantSyncCalls, tc.wantExpiredLegacy)
				}

				// Now drive settleAndBroadcast's caller (serveStreaming) with the real queue, Writer and Sweeper.
				store := newTimedOutboxStore(time.Now)
				writer := settleoutbox.NewWriter(store, gateway.RegisteredBootSigner(), nil)
				writer.Start(ctx)
				q := &settlementRetryQueue{
					jobs:           make(chan settlementRetryJob, 4),
					maxAttempts:    2,
					baseDelay:      500 * time.Millisecond,
					maxDelay:       time.Second,
					abandonedDelay: abandonedSettleRetryDelay,
				}
				defer q.ReleaseDeferred()
				q.SetOutbox(writer)
				q.Start(ctx)
				original := settlementRetries
				settlementRetries = q
				defer func() { settlementRetries = original }()

				streamAuth, err := gateway.AuthorizeWithRoute(ctx, "key", req, "chat.completions")
				if err != nil {
					t.Fatal(err)
				}
				provider := &asyncCleanupProvider{release: make(chan struct{}), stopped: make(chan struct{})}
				close(provider.release)
				reqCtx := trustedrouter.WithRequestLogID(ctx, frozenRetryRequestLogID)
				var out asyncOutput
				serveStreaming(reqCtx, &out, provider, req, &types.AnthropicMessagesRequest{},
					[]llm.InvokeOptions{{Model: streamAuth.Model, Provider: streamAuth.Provider, EndpointID: streamAuth.EndpointID}},
					gateway, streamAuth, nil, time.Now(), nil, "chat.completions", frozenRetryRequestLogID, streamAuth.Model)
				if !strings.Contains(out.String(), "data: [DONE]") {
					t.Fatalf("stream did not finish: %s", out.String())
				}

				if err := writer.Flush(ctx); err != nil {
					t.Fatal(err)
				}
				mu.Lock()
				gotSync, gotLegacy, gotExpired = syncCalls, legacyRouterPosts, expiredLegacyAttempts
				mu.Unlock()
				if gotSync != tc.wantSyncCalls || gotLegacy != 0 || gotExpired != tc.wantExpiredLegacy {
					t.Fatalf("serveStreaming: sync=%d legacy=%d expiredLegacy=%d, want %d/0/%d", gotSync, gotLegacy, gotExpired, tc.wantSyncCalls, tc.wantExpiredLegacy)
				}
				if q.deferred.Load() != 1 || len(q.jobs) != 0 {
					t.Fatalf("deferred=%d queued=%d, want 1/0", q.deferred.Load(), len(q.jobs))
				}
				pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
				if len(pending) != 1 || store.totalPuts() != 1 {
					t.Fatalf("pending=%d puts=%d, want 1/1", len(pending), store.totalPuts())
				}
				var parkedName string
				var parkedObj settleoutbox.Object
				for name, obj := range pending {
					parkedName, parkedObj = name, obj
				}
				if parkedObj.Reason != "first_failure" || parkedObj.Attempts != 1 || parkedObj.AuthorizationID != "auth-v1" || parkedObj.Path != "/internal/gateway/settle" {
					t.Fatalf("parked object = %+v", parkedObj)
				}
				if !strings.Contains(string(parkedObj.Body), `"authorization_id":"auth-v1"`) ||
					strings.Contains(string(parkedObj.Body), "settlement_ticket") ||
					strings.Contains(string(parkedObj.Body), "billing_snapshot") {
					t.Fatalf("parked body is not the older-wire settle: %s", parkedObj.Body)
				}

				var replayMu sync.Mutex
				var replayedBodies []string
				var replayedModes []string
				var replayedBootAuth []string
				replayGateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
					raw, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					replayMu.Lock()
					replayedBodies = append(replayedBodies, string(raw))
					replayedModes = append(replayedModes, r.Header.Get("X-TR-Settlement-Mode"))
					replayedBootAuth = append(replayedBootAuth, r.Header.Get(spendlease.BootAuthHeader))
					replayMu.Unlock()
					return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":0}}`), nil
				})
				sweeper := settleoutbox.NewSweeper(store, replayGateway, nil)

				early, err := sweeper.Sweep(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if early != (settleoutbox.Report{Listed: 1, Skipped: 1}) {
					t.Fatalf("early sweep = %+v, want Listed=1 Skipped=1", early)
				}

				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if err := q.WaitForIdle(ctx); err != nil {
					t.Fatal(err)
				}
				if err := writer.Flush(ctx); err != nil {
					t.Fatal(err)
				}
				if store.totalPuts() != 1 {
					t.Fatalf("puts after queue retries = %d, want 1", store.totalPuts())
				}

				report, err := sweeper.Sweep(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if report != (settleoutbox.Report{Listed: 1, Claimed: 1, Settled: 1}) {
					t.Fatalf("sweep at 2m = %+v, want Listed=1 Claimed=1 Settled=1", report)
				}
				replayMu.Lock()
				defer replayMu.Unlock()
				if len(replayedBodies) != 1 {
					t.Fatalf("replays = %d, want 1", len(replayedBodies))
				}
				if replayedBodies[0] != string(parkedObj.Body) {
					t.Fatalf("replayed body differs:\n got %s\nwant %s", replayedBodies[0], parkedObj.Body)
				}
				if replayedModes[0] != "" {
					t.Fatalf("replay sent X-TR-Settlement-Mode = %q, want empty", replayedModes[0])
				}
				if replayedBootAuth[0] == "" {
					t.Fatal("replay missing X-TR-Boot-Auth")
				}
				rest := strings.TrimPrefix(parkedName, settleoutbox.ObjectPrefix)
				if len(store.names(settleoutbox.ObjectPrefix)) != 0 {
					t.Fatalf("pending = %v, want empty", store.names(settleoutbox.ObjectPrefix))
				}
				if doneNames := store.names(settleoutbox.DonePrefix); len(doneNames) != 1 || doneNames[0] != settleoutbox.DonePrefix+rest {
					t.Fatalf("done = %v, want [%s]", doneNames, settleoutbox.DonePrefix+rest)
				}
			})
		})
	}
}
