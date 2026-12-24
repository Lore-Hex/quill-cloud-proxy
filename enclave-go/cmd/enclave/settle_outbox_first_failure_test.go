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
	"slices"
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
	mu       sync.Mutex
	next     int64
	objects  map[string]batch.StoredObject
	stored   map[string]time.Time
	puts     map[string]int
	putCalls int
	now      func() time.Time
	failPut  func(name string, call int) error
	// stallPut has a Put wait until its context ends.
	stallPut func(name string, call int) bool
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

func (s *timedOutboxStore) Put(ctx context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error) {
	s.mu.Lock()
	s.putCalls++
	s.puts[name]++
	call := s.puts[name]
	s.mu.Unlock()
	if s.stallPut != nil && s.stallPut(name, call) {
		<-ctx.Done()
	}
	if err := ctx.Err(); err != nil {
		return batch.StoredObject{}, err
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

func inMemoryGateway(rt func(*http.Request) (*http.Response, error)) *trustedrouter.Client {
	return trustedrouter.New("https://trustedrouter.com", "internal-test", &http.Client{Transport: roundTripFunc(rt)})
}

// inMemoryRouter is inMemoryGateway for a test whose requests are sent again.
func inMemoryRouter(t testing.TB, rt func(*http.Request) (*http.Response, error)) *trustedrouter.Client {
	return trustedrouter.New("https://trustedrouter.com", "internal-test", routerPaths(t, &http.Client{Transport: roundTripFunc(rt)}))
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

const outboxPrefix = "trustedrouter-settle-outbox/v1/"

// authOfObject is the authorization in trustedrouter-settle-outbox/v1/pending/settle/<id>/<digest>.json.
func authOfObject(name string) string { return strings.Split(name, "/")[4] }

// A settle or refund that fails is copied to the bucket before its first retry,
// and while it is held for an original that may still be running. The copy goes
// when the retry has its answer.
func TestAFirstFailureIsCopiedUntilItsRetryIsAnswered(t *testing.T) {
	for _, tc := range []struct {
		name, kind, path, answer string
		cause                    error
		held                     time.Duration
	}{
		{"settle", "settle", "/internal/gateway/settle", `{"data":{"settled":true,"cost_microdollars":15}}`, errors.New("fixture 503"), 0},
		{"held settle", "settle", "/internal/gateway/settle", `{"data":{"settled":true,"cost_microdollars":15}}`, context.DeadlineExceeded, 23 * time.Second},
		{"refund", "refund", "/internal/gateway/refund", `{"data":{"refunded":true}}`, errors.New("fixture 503"), 0},
		{"settle that another settlement beat", "settle", "/internal/gateway/settle", `{"data":{"disposition":"reaped_snapshot"}}`, errors.New("fixture 503"), 0},
		{"refund that a settlement beat", "refund", "/internal/gateway/refund", `{"data":{"disposition":"reaped_snapshot"}}`, errors.New("fixture 503"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var routerCalls atomic.Int32
				gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
					routerCalls.Add(1)
					return jsonResponse(r, http.StatusOK, tc.answer), nil
				})
				store := newTimedOutboxStore(time.Now)
				writer := settleoutbox.NewWriter(store, nil, nil)
				writer.CopyTo(store)
				writer.Start(ctx)
				q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 4), maxAttempts: 3, abandonedDelay: abandonedSettleRetryDelay}
				defer q.ReleaseDeferred()
				q.SetOutbox(writer)
				job := inMemorySettleJob(gateway, "auth_first")
				job.cause = tc.cause
				if tc.kind == "refund" {
					job.kind, job.refundStatus, job.refundType, job.refundElapsed = "refund", 502, "provider_error", 0.5
				}
				if !q.Enqueue(job) {
					t.Fatal("Enqueue refused")
				}
				synctest.Wait()
				copies := store.decodeAll(t, settleoutbox.CopyPrefix)
				if len(copies) != 1 || len(store.names(outboxPrefix)) != 1 || routerCalls.Load() != 0 {
					t.Fatalf("before the retry: %d router calls and %q, want none and one copy", routerCalls.Load(), store.names(outboxPrefix))
				}
				for _, object := range copies {
					if object.Reason != "first_failure" || object.Attempts != 1 || object.AuthorizationID != "auth_first" || object.Kind != tc.kind || object.Path != tc.path {
						t.Errorf("copy = %+v", object)
					}
				}

				q.Start(ctx)
				if tc.held > 0 {
					time.Sleep(tc.held - time.Nanosecond)
					synctest.Wait()
					if routerCalls.Load() != 0 || len(store.names(settleoutbox.CopyPrefix)) != 1 {
						t.Fatalf("while held: %d router calls and %q, want none and the copy", routerCalls.Load(), store.names(outboxPrefix))
					}
					time.Sleep(time.Nanosecond)
				}
				synctest.Wait()
				if left := store.names(outboxPrefix); routerCalls.Load() != 1 || len(left) != 0 || store.totalPuts() != 1 {
					t.Errorf("after the answer: %d router calls, %d puts and %q, want 1, 1 and nothing", routerCalls.Load(), store.totalPuts(), left)
				}
			})
		})
	}
}

// Each way the queue lets go of a job parks it at once, wherever its copy is,
// and the copy goes.
func TestLettingGoOfAJobParksItWhateverItsCopyDoes(t *testing.T) {
	for _, tc := range []struct {
		reason   string
		attempts int
	}{{"retry_exhausted", 2}, {"evicted", 1}, {"queue_full", 2}, {"shutdown", 1}} {
		for _, copying := range []string{"written", "being written", "failed"} {
			t.Run(tc.reason+"/"+copying, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					store := newTimedOutboxStore(time.Now)
					isCopy := func(name string) bool { return strings.HasPrefix(name, settleoutbox.CopyPrefix) }
					store.stallPut = func(name string, _ int) bool { return copying == "being written" && isCopy(name) }
					store.failPut = func(name string, _ int) error {
						if copying == "failed" && isCopy(name) {
							return errors.New("gcs put status 503")
						}
						return nil
					}
					writer := settleoutbox.NewWriter(store, nil, nil)
					writer.CopyTo(store)
					writer.Start(ctx)
					refuse := make(chan struct{})
					gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
						<-refuse
						return jsonResponse(r, http.StatusBadRequest, `{"error":{"message":"fail"}}`), nil
					})
					q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 1), maxAttempts: 2}
					if tc.reason == "queue_full" {
						// With no room at all, a job goes straight to the idle worker,
						// and its second try finds the worker busy with itself.
						q.jobs = make(chan settlementRetryJob)
					}
					q.SetOutbox(writer)
					if tc.reason == "retry_exhausted" || tc.reason == "queue_full" {
						q.Start(ctx)
						synctest.Wait()
					}
					if !q.Enqueue(inMemorySettleJob(gateway, "target")) {
						t.Fatal("Enqueue refused")
					}
					if copying == "failed" {
						time.Sleep(2 * time.Second)
					}
					synctest.Wait()
					if got := len(store.names(settleoutbox.CopyPrefix)); (got == 1) != (copying == "written") || store.putsForPrefix(settleoutbox.CopyPrefix) == 0 {
						t.Fatalf("%d copies after %d puts", got, store.putsForPrefix(settleoutbox.CopyPrefix))
					}
					began := time.Now()
					close(refuse)
					switch tc.reason {
					case "retry_exhausted", "queue_full":
						if err := q.WaitForIdle(ctx); err != nil {
							t.Fatal(err)
						}
					case "evicted":
						if !q.Enqueue(inMemorySettleJob(gateway, "evictor")) {
							t.Fatal("Enqueue refused")
						}
					case "shutdown":
						expired, stop := context.WithCancel(ctx)
						stop()
						q.Flush(expired)
					}
					if err := writer.Flush(ctx); err != nil || time.Since(began) != 0 {
						t.Errorf("Flush = %v after %s, want nil at once", err, time.Since(began))
					}
					pending := store.decodeAll(t, settleoutbox.ObjectPrefix)
					for _, object := range pending {
						if object.AuthorizationID != "target" || object.Reason != tc.reason || object.Attempts != tc.attempts {
							t.Errorf("parked %+v", object)
						}
					}
					if puts := store.putsForPrefix(settleoutbox.ObjectPrefix); len(pending) != 1 || puts != 1 {
						t.Errorf("parked %d objects with %d puts, want 1 and 1", len(pending), puts)
					}
					time.Sleep(time.Minute)
					synctest.Wait()
					for _, name := range store.names(settleoutbox.CopyPrefix) {
						if authOfObject(name) == "target" {
							t.Errorf("a minute later there is still %s", name)
						}
					}
				})
			})
		}
	}
}

// entryClient is the entries' client: each write takes 200 ms, or what took
// says for its id, and is noted.
type entryClient struct {
	*timedOutboxStore
	note func(string)
	took map[string]time.Duration
}

func (c entryClient) Put(ctx context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error) {
	id := authOfObject(name)
	c.note("put " + id)
	took, ok := c.took[id]
	if !ok {
		took = 200 * time.Millisecond
	}
	time.Sleep(took)
	if err := ctx.Err(); err != nil {
		return batch.StoredObject{}, err
	}
	object, err := c.timedOutboxStore.Put(ctx, name, data, condition)
	c.note(fmt.Sprintf("stored %s %t", id, err == nil))
	return object, err
}

// Copies add to what an entry does and change nothing of it: what the entries'
// client and the router are asked, and when, is the same without any, whatever
// becomes of them. A copy that spared an entry its write would also take away
// the time the write gives a job that is still on its way to the router, and the
// token it fetches for the next. A request-path settle still under way at
// shutdown, which main does not park, is parked after every entry main parks.
func TestCopiesChangeNothingForEntries(t *testing.T) {
	type gatewayUnderTest struct {
		q   *settlementRetryQueue
		job func(id string) settlementRetryJob
		// underWay starts a request-path settle of id, answered after answer,
		// or never when it is 0.
		underWay func(id string, answer time.Duration)
		shutDown func() // as main does, with the time that it gives each flush
	}
	for _, scenario := range []struct {
		name string
		run  func(g gatewayUnderTest)
		want []string
		took map[string]time.Duration // writes that do not take 200 ms
	}{
		{"shutdown with a last retry to come", func(g gatewayUnderTest) {
			g.q.Enqueue(g.job("a"))
			time.Sleep(time.Millisecond)
			g.q.Enqueue(g.job("b")) // waits behind a
			time.Sleep(899 * time.Millisecond)
			g.shutDown()
		}, []string{
			"0s router a", "3.9s put b", "4s router a", "4.1s stored b true", "4.1s put a", "4.3s stored a true", "4.3s exit",
		}, nil},
		{"shutdown with a request under way", func(g gatewayUnderTest) {
			g.q.Enqueue(g.job("a"))
			time.Sleep(time.Millisecond)
			g.q.Enqueue(g.job("b"))
			time.Sleep(499 * time.Millisecond)
			g.underWay("i", 0)
			time.Sleep(400 * time.Millisecond)
			g.shutDown()
		}, []string{
			"0s router a", "500ms router i", "3.9s put b", "4s router a", "4.1s stored b true", "4.1s put a",
			"4.3s stored a true", "4.3s put i", "4.5s stored i true", "4.5s exit",
		}, nil},
		{"shutdown with a request answered during it", func(g gatewayUnderTest) {
			g.q.Enqueue(g.job("a"))
			time.Sleep(time.Millisecond)
			g.q.Enqueue(g.job("b"))
			time.Sleep(499 * time.Millisecond)
			g.underWay("i", 3*time.Second)
			time.Sleep(400 * time.Millisecond)
			g.shutDown()
		}, []string{
			"0s router a", "500ms router i", "3.5s answer i", "3.9s put b", "4s router a", "4.1s stored b true",
			"4.1s put a", "4.3s stored a true", "4.3s exit",
		}, nil},
		// The entries main writes take four of the outbox's five seconds, and the
		// request under way would need two more: it has only what is left.
		{"shutdown whose entries take most of its time", func(g gatewayUnderTest) {
			g.q.Enqueue(g.job("a"))
			time.Sleep(time.Millisecond)
			g.q.Enqueue(g.job("b"))
			time.Sleep(499 * time.Millisecond)
			g.underWay("i", 0)
			time.Sleep(400 * time.Millisecond)
			g.shutDown()
		}, []string{
			"0s router a", "500ms router i", "3.9s put b", "4s router a", "7.8s stored b true", "7.8s put a",
			"8s stored a true", "8s put i", "8.9s exit",
		}, map[string]time.Duration{"b": 3900 * time.Millisecond, "i": 2 * time.Second}},
		{"two jobs given up one after the other", func(g gatewayUnderTest) {
			g.q.Enqueue(g.job("a"))
			time.Sleep(6 * time.Second)
			g.q.Enqueue(g.job("b"))
			time.Sleep(6 * time.Second)
			g.shutDown()
		}, []string{
			"0s router a", "4s router a", "4s put a", "4.2s stored a true",
			"6s router b", "10s router b", "10s put b", "10.2s stored b true", "12s exit",
		}, nil},
		{"a full queue, then shutdown", func(g gatewayUnderTest) {
			for _, id := range []string{"a", "b", "c", "d"} {
				g.q.Enqueue(g.job(id))
				time.Sleep(time.Millisecond)
			}
			g.shutDown()
		}, []string{
			"0s router a", "3ms put b", "203ms stored b true", // b made room for d
			"3.004s put c", "3.204s stored c true", "3.204s put d", "3.404s stored d true", "3.404s exit",
		}, nil},
	} {
		run := func(t *testing.T, copying string) []string {
			var events []string
			synctest.Test(t, func(t *testing.T) {
				ctx, exit := context.WithCancel(t.Context())
				defer exit()
				began := time.Now()
				var mu sync.Mutex
				exited := false
				answers := map[string]time.Duration{} // of the requests under way
				note := func(event string) {
					mu.Lock()
					defer mu.Unlock()
					if !exited {
						events = append(events, time.Since(began).String()+" "+event)
					}
				}
				bucket := newTimedOutboxStore(time.Now)
				writer := settleoutbox.NewWriter(entryClient{bucket, note, scenario.took}, nil, nil)
				if copying != "" {
					copies := newTimedOutboxStore(time.Now)
					copies.stallPut = func(string, int) bool { return copying == "stalled" }
					copies.failPut = func(string, int) error {
						if copying == "failed" {
							return errors.New("gcs put status 503")
						}
						return nil
					}
					writer.CopyTo(copies)
					defer func() {
						if copies.totalPuts() == 0 {
							t.Error("no copy was tried")
						}
					}()
				}
				writer.Start(ctx)
				gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
					var body struct {
						ID string `json:"authorization_id"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						return nil, err
					}
					note("router " + body.ID)
					mu.Lock()
					answer, underWay := answers[body.ID]
					mu.Unlock()
					if underWay {
						if answer == 0 {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						time.Sleep(answer)
						note("answer " + body.ID)
						return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
					}
					return jsonResponse(r, http.StatusBadRequest, `{"error":{"message":"fail"}}`), nil
				})
				q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 2, baseDelay: 4 * time.Second, maxDelay: 4 * time.Second}
				q.SetOutbox(writer)
				q.Start(ctx)
				job := func(id string) settlementRetryJob { return inMemorySettleJob(gateway, id) }
				scenario.run(gatewayUnderTest{q: q, job: job, underWay: func(id string, answer time.Duration) {
					mu.Lock()
					answers[id] = answer
					mu.Unlock()
					request := job(id)
					go q.trackInflight(request, func() (*trustedrouter.SettleResult, error) {
						return gateway.Settle(ctx, request.authorization, request.usage)
					})
				}, shutDown: func() {
					flushSettlements(q, writer, 3*time.Second, 5*time.Second)
					note("exit")
					mu.Lock()
					exited = true
					mu.Unlock()
				}})
				// What is still being written when the gateway exits ends, unnoted,
				// before the bubble does.
				exit()
				time.Sleep(time.Minute)
			})
			return events
		}
		t.Run(scenario.name, func(t *testing.T) {
			for _, copying := range []string{"", "written", "stalled", "failed"} {
				if got := run(t, copying); !slices.Equal(got, scenario.want) {
					t.Errorf("copies %q:\n got %q\nwant %q", copying, got, scenario.want)
				}
			}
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
		writer.CopyTo(store)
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
		var q *settlementRetryQueue
		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			n := calls.Add(1)
			if n == 1 {
				if got := len(inflightSnapshot(q)); got != 0 {
					t.Errorf("in flight during a settle without an outbox = %d, want 0", got)
				}
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":5}}`), nil
			}
			return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":7}}`), nil
		})
		q = &settlementRetryQueue{jobs: make(chan settlementRetryJob, 2), maxAttempts: 2, baseDelay: 500 * time.Millisecond, maxDelay: time.Second, abandonedDelay: abandonedSettleRetryDelay}
		defer q.ReleaseDeferred()
		q.Start(ctx)
		original := settlementRetries
		settlementRetries = q
		defer func() { settlementRetries = original }()

		if _, err := settleAndBroadcast(ctx, gateway, frozenRetryPrivateAuthorization(0, true), nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "ok"); err != nil {
			t.Fatal(err)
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
			gateway := inMemoryRouter(t, func(r *http.Request) (*http.Response, error) {
				close(settleEntered)
				<-releaseSettle
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true,"cost_microdollars":10}}`), nil
			})

			// The name and bytes that the retry queue would give the same job.
			refJob := inMemorySettleJob(gateway, "auth_inflight_idle")
			refJob.clientContext = clientCtx
			wantBody := compactSettlementRetryJob(refJob).frozen.Body
			wantName := settleoutbox.ObjectName(settleoutbox.KindSettle, "auth_inflight_idle", wantBody)

			store := newTimedOutboxStore(time.Now)
			writer := settleoutbox.NewWriter(store, nil, nil)
			writer.CopyTo(store)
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

			flushSettlements(q, writer, time.Minute, time.Minute)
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
			writer.CopyTo(store)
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
			synctest.Wait() // its copy is in the bucket
			auth := frozenRetryPrivateAuthorization(0, true)
			auth.AuthorizationID = "auth_inflight_busy"
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = settleAndBroadcast(ctx, gateway, auth, nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "out")
			}()
			<-settleEntered

			flushSettlements(q, writer, 0, time.Minute) // the retry flush's time is up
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
			if byAuth["auth_queued"].Reason != "shutdown" {
				t.Fatalf("queued object = %+v, want shutdown", byAuth["auth_queued"])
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
			writer.CopyTo(store)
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
			flushed := make(chan struct{})
			go func() {
				defer close(flushed)
				flushSettlements(q, writer, 3*time.Second, time.Minute)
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
			writer.CopyTo(store)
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

			flushSettlements(q, writer, time.Minute, time.Minute)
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
			// What each call carries of the caller's idempotency key, same-root.
			sent := make(chan string, 2)
			gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPost {
					var body struct {
						IdempotencyKey string `json:"idempotency_key"`
						RequestID      string `json:"request_id"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						return nil, err
					}
					sent <- r.URL.Path + " " + body.IdempotencyKey + body.RequestID
				}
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
			writer.CopyTo(store)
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

			flushSettlements(q, writer, time.Minute, time.Minute)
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
				// The request id is the digest of the caller's idempotency key, same-root.
				if !strings.Contains(string(obj.Body), `"request_id":"32de7d5e7593fa4f8e752523816f44850e4c2298cb7289645fc2a3d906130ac1"`) {
					t.Fatalf("body = %s", obj.Body)
				}
				for _, private := range []string{"same-root", "user-private", "session-private", "metadata-private", "ws-private"} {
					if bytes.Contains(obj.Body, []byte(private)) {
						t.Fatalf("polyphemus body carries uncompacted %q: %s", private, obj.Body)
					}
				}
			}

			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			const digest = "32de7d5e7593fa4f8e752523816f44850e4c2298cb7289645fc2a3d906130ac1" // of same-root
			for _, want := range []string{"/internal/gateway/authorize polyphemus-select:" + digest, "/internal/gateway/settle " + digest} {
				if got := <-sent; got != want {
					t.Errorf("sent %q, want %q", got, want)
				}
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
			writer.CopyTo(store)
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
			flushSettlements(q, writer, time.Minute, time.Minute)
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
			writer.CopyTo(store)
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
			flushSettlements(q, writer, time.Minute, time.Minute)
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
		const workers, failing = 64, 8
		entered := make(chan struct{}, workers+failing+1)
		release := make(chan struct{})
		releaseBlocked := make(chan struct{})
		var releaseBlockedOnce sync.Once
		unblock := func() { releaseBlockedOnce.Do(func() { close(releaseBlocked) }) }
		defer unblock()
		var settled [workers]atomic.Bool
		var errSeen [failing]atomic.Bool
		gateway := inMemoryGateway(func(r *http.Request) (*http.Response, error) {
			var body struct {
				AuthorizationID string `json:"authorization_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				return nil, err
			}
			var idx int
			switch {
			case body.AuthorizationID == "auth_race_blocked":
				entered <- struct{}{}
				<-releaseBlocked
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			case strings.HasPrefix(body.AuthorizationID, "auth_race_err_"):
				if _, err := fmt.Sscanf(body.AuthorizationID, "auth_race_err_%d", &idx); err != nil {
					return nil, err
				}
				if errSeen[idx].CompareAndSwap(false, true) {
					entered <- struct{}{}
					<-release
				}
				return jsonResponse(r, http.StatusBadRequest, `{"error":{"message":"rejected"}}`), nil
			default:
				entered <- struct{}{}
				<-release
				if _, err := fmt.Sscanf(body.AuthorizationID, "auth_race_%d", &idx); err == nil && idx >= 0 && idx < workers {
					settled[idx].Store(true)
				}
				return jsonResponse(r, http.StatusOK, `{"data":{"settled":true}}`), nil
			}
		})
		store := newTimedOutboxStore(time.Now)
		writer := settleoutbox.NewWriter(store, nil, nil)
		writer.CopyTo(store)
		writer.Start(ctx)
		q := &settlementRetryQueue{jobs: make(chan settlementRetryJob, failing), maxAttempts: 1}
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

		var errReturned atomic.Int32
		for i := range failing {
			wg.Add(1)
			go func() {
				defer wg.Done()
				auth := frozenRetryPrivateAuthorization(0, true)
				auth.AuthorizationID = fmt.Sprintf("auth_race_err_%d", i)
				usage := frozenRetryPrivateUsage()
				_, err := settleAndBroadcast(reqCtx, gateway, auth, nil, usage, &types.OpenAIChatRequest{}, nil, "ok")
				if err != nil {
					errReturned.Add(1)
					q.Enqueue(settlementRetryJob{
						cause:         err,
						trGateway:     gateway,
						authorization: auth,
						usage:         usage,
						requestLogID:  frozenRetryRequestLogID,
					})
				}
			}()
		}

		blockedDone := make(chan struct{})
		go func() {
			defer close(blockedDone)
			auth := frozenRetryPrivateAuthorization(0, true)
			auth.AuthorizationID = "auth_race_blocked"
			_, _ = settleAndBroadcast(reqCtx, gateway, auth, nil, frozenRetryPrivateUsage(), &types.OpenAIChatRequest{}, nil, "ok")
		}()

		for range workers + failing + 1 {
			<-entered
		}

		flushDone := make(chan struct{})
		go func() {
			defer close(flushDone)
			flushSettlements(q, writer, time.Minute, time.Minute)
		}()
		close(release)
		<-flushDone
		wg.Wait()
		if got := errReturned.Load(); got != failing {
			t.Fatalf("%d failing callers received an error, want %d", got, failing)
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
		allowed := map[string]bool{blockedName: true}
		for i := range failing {
			errName := wantName(fmt.Sprintf("auth_race_err_%d", i))
			allowed[errName] = true
			errObj, ok := pending[errName]
			// Parked in flight, or when its one retry was refused: whichever came first.
			if !ok || !slices.Contains([]string{"shutdown", "retry_exhausted"}, errObj.Reason) || errObj.Attempts != 1 {
				t.Fatalf("error object %s = (%+v, %t), want it there after 1 attempt", errName, errObj, ok)
			}
		}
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

// A settle runs out of its time at the gateway, which dies while it holds the
// retry. Another gateway's sweeper finds the copy two minutes later.
func TestASettleOutOfTimeIsSavedWhenItsGatewayDies(t *testing.T) {
	rawFixture, err := os.ReadFile("../../internal/trustedrouter/testdata/async_settlement/authorize_v1_builder.json")
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	signer := outboxTestSigner(t)

	for _, tc := range []struct {
		name           string
		stallThirdBody bool
		wantSyncCalls  int
		// wantOlder is when each post on the older wire is asked of the transport,
		// after the settle began: not before the budget is spent.
		wantOlder []time.Duration
	}{
		{
			name:           "sync_held_until_budget_spent",
			stallThirdBody: false,
			wantSyncCalls:  1,
		},
		{
			name:           "third_sync_body_stalls_until_budget_spent",
			stallThirdBody: true,
			wantSyncCalls:  3,
			wantOlder:      []time.Duration{28 * time.Second},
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
				var began time.Time // of the settle, which tries async-v1 first
				var older []time.Duration
				gateway := inMemoryRouter(t, func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/internal/gateway/settle" && r.Header.Get("X-TR-Settlement-Mode") == "" {
						mu.Lock()
						older = append(older, time.Since(began))
						mu.Unlock()
						// The budget ends at this instant, and its context with it or just
						// after. Nothing is sent once it has.
						<-r.Context().Done()
					}
					if err := r.Context().Err(); err != nil {
						return nil, err // as net/http.Transport does
					}
					switch {
					case r.URL.Path == "/internal/gateway/authorize":
						return jsonResponse(r, http.StatusOK, authBody), nil
					case r.URL.Path != "/internal/gateway/settle":
						return nil, errors.New("unexpected path: " + r.URL.Path)
					case r.Header.Get("X-TR-Settlement-Mode") == "async-v1":
						mu.Lock()
						began = time.Now()
						mu.Unlock()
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
						return nil, errors.New("unexpected settlement mode: " + r.Header.Get("X-TR-Settlement-Mode"))
					}
				})
				gateway.ConfigureStageDBoot(signer)

				req := &types.OpenAIChatRequest{
					Model:          "openai/billing-v1",
					Stream:         true,
					IdempotencyKey: "budget-exhausted",
					StreamOptions:  &types.ChatStreamOptions{IncludeUsage: true},
				}

				// First check Client.Settle directly for DeadlineExceeded and the older wire.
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
				gotSync, gotOlder := syncCalls, older
				syncCalls, older = 0, nil
				mu.Unlock()
				if gotSync != tc.wantSyncCalls || !slices.Equal(gotOlder, tc.wantOlder) {
					t.Fatalf("direct Settle: sync=%d older wire at %v, want %d and %v", gotSync, gotOlder, tc.wantSyncCalls, tc.wantOlder)
				}

				// Now drive settleAndBroadcast's caller (serveStreaming) with the real queue, Writer and Sweeper.
				store := newTimedOutboxStore(time.Now)
				writer := settleoutbox.NewWriter(store, gateway.RegisteredBootSigner(), nil)
				writer.CopyTo(store)
				alive, die := context.WithCancel(ctx)
				defer die()
				writer.Start(alive)
				q := &settlementRetryQueue{
					jobs:           make(chan settlementRetryJob, 4),
					maxAttempts:    2,
					baseDelay:      500 * time.Millisecond,
					maxDelay:       time.Second,
					abandonedDelay: abandonedSettleRetryDelay,
				}
				defer q.ReleaseDeferred()
				q.SetOutbox(writer)
				q.Start(alive)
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

				synctest.Wait()
				mu.Lock()
				gotSync, gotOlder = syncCalls, older
				mu.Unlock()
				if gotSync != tc.wantSyncCalls || !slices.Equal(gotOlder, tc.wantOlder) {
					t.Fatalf("serveStreaming: sync=%d older wire at %v, want %d and %v", gotSync, gotOlder, tc.wantSyncCalls, tc.wantOlder)
				}
				if q.deferred.Load() != 1 || len(q.jobs) != 0 {
					t.Fatalf("deferred=%d queued=%d, want 1/0", q.deferred.Load(), len(q.jobs))
				}
				copies := store.decodeAll(t, settleoutbox.CopyPrefix)
				if len(copies) != 1 || store.totalPuts() != 1 {
					t.Fatalf("copies=%d puts=%d, want 1/1", len(copies), store.totalPuts())
				}
				var parkedName string
				var parkedObj settleoutbox.Object
				for name, obj := range copies {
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
				sweeper := settleoutbox.NewCopySweeper(store, replayGateway, nil)

				early, err := sweeper.Sweep(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if early != (settleoutbox.Report{Listed: 1, Skipped: 1}) {
					t.Fatalf("early sweep = %+v, want Listed=1 Skipped=1", early)
				}

				die()
				time.Sleep(2 * time.Minute)
				synctest.Wait()
				if store.totalPuts() != 1 {
					t.Fatalf("puts of a gateway that died = %d, want 1", store.totalPuts())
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
				done := settleoutbox.DonePrefix + strings.TrimPrefix(parkedName, settleoutbox.CopyPrefix)
				if names := store.names(outboxPrefix); !slices.Equal(names, []string{done}) {
					t.Fatalf("bucket has %v, want %s alone", names, done)
				}
			})
		})
	}
}
