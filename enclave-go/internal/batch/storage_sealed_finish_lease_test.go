package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The tests of the one rule of a worker's acts: a worker that no longer
// holds the job signs, writes and deletes nothing of it, and a worker whose
// rewrite of the record was refused has lost the job. The operation's check
// decides, at each act's dispatch boundary (docs/design/sealed-batches.md,
// "A holder stops itself"): the store's send check when the request is
// given its connection, after the adapter's wait for its token, and the
// signer's right before the keyring is asked, after the epoch's permission
// has looked the epoch up.

// leasePast is a step of the service clock past a worker's two-minute lease.
const leasePast = 2*time.Minute + time.Second

// storeFront is the fixture's store as the gateway's Cloud Storage adapter
// (GCSStore) reaches it: an in-memory HTTP transport that answers the
// adapter's requests from the store as Cloud Storage's JSON API answers
// them, and keeps every request that reached it. A request reaches it only
// once the adapter's send check let it go, and not once its context has
// ended, as a transport sends nothing then; a request that reached it is
// answered, whatever its sender does in the meantime.
type storeFront struct {
	store *finishHookStore

	mu       sync.Mutex
	requests []string
	// answer, when set, runs at each request that reached the store, before
	// the store answers it, and may wait: a status other than 0 is the
	// answer, and the store is not asked.
	answer func(ctx context.Context, request string) int
	// closing, when set, runs when the adapter closes the body of an answer,
	// with the request and the answer's status, and may wait, as closing an
	// answer that was not read can.
	closing func(request string, status int)
}

const storeFrontBucket = "sealed-front"

// newFrontWorker is a worker of the fixture that reaches the fixture's store
// through the adapter and a front, with a hook in the adapter's wait for
// its access token.
func (f *sealedFinishFixture) newFrontWorker(t *testing.T, workerID string) (*Service, *storeFront, *frontTokens) {
	t.Helper()
	front := &storeFront{store: f.hooks}
	tokens := &frontTokens{}
	store := NewGCSStoreForTest(storeFrontBucket, &http.Client{Transport: front}, tokens)
	return f.newWorkerOn(t, workerID, store, f.keys), front, tokens
}

func (s *storeFront) setAnswer(answer func(ctx context.Context, request string) int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answer
}

func (s *storeFront) setClosing(closing func(request string, status int)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closing = closing
}

// count is how many requests have reached the store, and sent returns those
// from the nth on.
func (s *storeFront) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func (s *storeFront) sent(n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests[min(n, len(s.requests)):])
}

func (s *storeFront) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		read, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		body = read
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	request, serve := s.route(req, body)
	s.mu.Lock()
	s.requests = append(s.requests, request)
	answer := s.answer
	s.mu.Unlock()
	var resp *http.Response
	if answer != nil {
		if status := answer(req.Context(), request); status != 0 {
			resp = frontAnswer(req, status, fmt.Sprintf(`{"error":{"code":%d}}`, status), nil)
		}
	}
	if resp == nil {
		resp = serve(context.WithoutCancel(req.Context()))
	}
	resp.Body = &frontBody{ReadCloser: resp.Body, front: s, request: request, status: resp.StatusCode}
	return resp, nil
}

// frontBody is the body of an answer of the front, whose closing runs the
// front's closing hook first.
type frontBody struct {
	io.ReadCloser
	front   *storeFront
	request string
	status  int
}

func (b *frontBody) Close() error {
	b.front.mu.Lock()
	closing := b.front.closing
	b.front.mu.Unlock()
	if closing != nil {
		closing(b.request, b.status)
	}
	return b.ReadCloser.Close()
}

// route names a request "write", "read", "delete" or "list" with its
// object's name or its prefix, and returns how the store answers it.
func (s *storeFront) route(req *http.Request, body []byte) (string, func(context.Context) *http.Response) {
	query := req.URL.Query()
	objects := "/storage/v1/b/" + storeFrontBucket + "/o"
	failed := func(err error) *http.Response {
		switch {
		case errors.Is(err, ErrNotFound):
			return frontAnswer(req, http.StatusNotFound, `{"error":{"code":404}}`, nil)
		case errors.Is(err, ErrPrecondition):
			return frontAnswer(req, http.StatusPreconditionFailed, `{"error":{"code":412}}`, nil)
		}
		return frontAnswer(req, http.StatusServiceUnavailable, `{"error":{"code":503}}`, nil)
	}
	switch {
	case req.Method == http.MethodPost && req.URL.Path == "/upload/storage/v1/b/"+storeFrontBucket+"/o":
		name := query.Get("name")
		generation, _ := strconv.ParseInt(query.Get("ifGenerationMatch"), 10, 64)
		return "write " + name, func(ctx context.Context) *http.Response {
			written, err := s.store.PutTimed(ctx, name, body, PutCondition{Generation: generation})
			if err != nil {
				return failed(err)
			}
			meta, _ := json.Marshal(map[string]string{
				"name":        name,
				"generation":  strconv.FormatInt(written.Generation, 10),
				"timeCreated": written.Stored.UTC().Format(time.RFC3339Nano),
			})
			return frontAnswer(req, http.StatusOK, string(meta), nil)
		}
	case req.Method == http.MethodGet && req.URL.Path == objects:
		prefix := query.Get("prefix")
		limit, _ := strconv.Atoi(query.Get("maxResults"))
		return "list " + prefix, func(ctx context.Context) *http.Response {
			type item struct {
				Name        string `json:"name"`
				Generation  string `json:"generation"`
				TimeCreated string `json:"timeCreated,omitempty"`
			}
			var page struct {
				Items         []item `json:"items"`
				NextPageToken string `json:"nextPageToken,omitempty"`
			}
			if after := query.Get("startOffset"); after != "" {
				listed, more, err := s.store.ListAfter(ctx, prefix, after, limit)
				if err != nil {
					return failed(err)
				}
				for _, object := range listed {
					page.Items = append(page.Items, item{Name: object.Name, Generation: strconv.FormatInt(object.Generation, 10)})
				}
				if more {
					page.NextPageToken = "more"
				}
			} else {
				listed, next, err := s.store.ListTimed(ctx, prefix, limit, query.Get("pageToken"))
				if err != nil {
					return failed(err)
				}
				for _, object := range listed {
					page.Items = append(page.Items, item{
						Name:        object.Name,
						Generation:  strconv.FormatInt(object.Generation, 10),
						TimeCreated: object.Stored.UTC().Format(time.RFC3339Nano),
					})
				}
				page.NextPageToken = next
			}
			encoded, _ := json.Marshal(page)
			return frontAnswer(req, http.StatusOK, string(encoded), nil)
		}
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, objects+"/"):
		name := strings.TrimPrefix(req.URL.Path, objects+"/")
		return "read " + name, func(ctx context.Context) *http.Response {
			stored, err := s.store.Get(ctx, name)
			if err != nil {
				return failed(err)
			}
			header := http.Header{"X-Goog-Generation": {strconv.FormatInt(stored.Generation, 10)}}
			return frontAnswer(req, http.StatusOK, string(stored.Data), header)
		}
	case req.Method == http.MethodDelete && strings.HasPrefix(req.URL.Path, objects+"/"):
		name := strings.TrimPrefix(req.URL.Path, objects+"/")
		generation, _ := strconv.ParseInt(query.Get("ifGenerationMatch"), 10, 64)
		return "delete " + name, func(ctx context.Context) *http.Response {
			if err := s.store.Delete(ctx, name, generation); err != nil {
				return failed(err)
			}
			return frontAnswer(req, http.StatusNoContent, "", nil)
		}
	}
	return req.Method + " " + req.URL.Path, func(context.Context) *http.Response {
		return frontAnswer(req, http.StatusBadRequest, `{"error":{"code":400}}`, nil)
	}
}

func frontAnswer(req *http.Request, status int, body string, header http.Header) *http.Response {
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: req}
}

// frontTokens is the adapter's source of access tokens. A token that has to
// be fetched first is a wait between a worker's checks before a request and
// the request's send; before runs in that wait.
type frontTokens struct {
	mu     sync.Mutex
	before func()
}

func (s *frontTokens) Token(context.Context) (string, error) {
	s.mu.Lock()
	before := s.before
	s.mu.Unlock()
	if before != nil {
		before()
	}
	return "front", nil
}

func (s *frontTokens) set(before func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.before = before
}

// onStack reports whether a function whose name contains part is on the
// caller's stack, inlined or not.
func onStack(part string) bool {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		frame, more := frames.Next()
		if strings.Contains(frame.Function, part) {
			return true
		}
		if !more {
			return false
		}
	}
}

// inTheWritesTokenWait reports whether the adapter waits for the token of a
// write (GCSStore.put).
func inTheWritesTokenWait() bool { return onStack(".(*GCSStore).put") }

// A worker gives its lease back only while it holds the job: the release is
// written under the work's lease, with its bounds, the work's cancellation
// and any refusal already recorded, and its send check asks all of it but
// the hard end after the adapter's wait for the token. The job has an item
// without an answer a second before its hard end, so the worker defers it
// and gives its lease back; the worker reaches the store through the
// adapter and a front that keeps the requests sent.
func TestSealedFinishReleasesOnlyUnderTheLease(t *testing.T) {
	// crossing is what the release's wait for the record's write gap, which
	// crosses the hard end, found there: how many requests had reached the
	// store, and the record. It is written and read by the worker's turn
	// alone.
	type crossing struct {
		crossed bool
		sent    int
		record  []byte
		at      int64
	}
	// deferring is the job a second before its hard end, and a worker on
	// the front whose heartbeat waits until it is stopped.
	deferring := func(t *testing.T) (*sealedFinishFixture, *Service, *storeFront, *frontTokens) {
		t.Helper()
		f := newSealedFinishFixture(t, 2)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()-1)
		w, front, tokens := f.newFrontWorker(t, "batch_worker_sealed_2")
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			<-ctx.Done()
			return ctx.Err()
		}
		return f, w, front, tokens
	}
	crossTheHardEnd := func(t *testing.T, f *sealedFinishFixture, w *Service, front *storeFront) *crossing {
		t.Helper()
		c := &crossing{}
		w.managedWait = func(ctx context.Context, d time.Duration) error {
			f.clocks.advance(d)
			f.serviceClock.advance(d)
			f.store.advance(d)
			if f.now() >= f.end() && !c.crossed {
				c.crossed = true
				c.sent = front.count()
				c.record, c.at = f.data(t, f.name)
			}
			return ctx.Err()
		}
		return c
	}
	requireRecord := func(t *testing.T, f *sealedFinishFixture, record []byte, at int64) {
		t.Helper()
		if data, now := f.data(t, f.name); now != at || !bytes.Equal(data, record) {
			t.Fatalf("the release was written at %d over the record at %d", now, at)
		}
	}

	t.Run("the service clock passes the lease while the release waits for its token", func(t *testing.T) {
		f, w, front, tokens := deferring(t)
		c := crossTheHardEnd(t, f, w, front)
		var stepped atomic.Bool
		tokens.set(func() {
			if c.crossed && inTheWritesTokenWait() && stepped.CompareAndSwap(false, true) {
				f.serviceClock.advance(leasePast)
			}
		})
		err := f.work(t, w)
		tokens.set(nil)
		if !stepped.Load() {
			t.Fatal("the release did not wait for its token after the hard end")
		}
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		if sent := front.sent(c.sent); len(sent) != 0 {
			t.Fatalf("sent once the lease was past: %q", sent)
		}
		requireRecord(t, f, c.record, c.at)
	})

	t.Run("the heartbeat has ended the work before the release", func(t *testing.T) {
		f, w, front, _ := deferring(t)
		wake := make(chan struct{}, 1)
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-wake:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		// The listing that shows the item without an answer waits: the
		// heartbeat's renewal fails, without a write of the record, and the
		// heartbeat ends the work. Then the listing is answered.
		var listed, renewing atomic.Bool
		var mark atomic.Int64
		var record []byte
		var at int64
		front.setAnswer(func(ctx context.Context, request string) int {
			switch {
			case request == "list "+sealedAnswerPrefix(f.id) && listed.CompareAndSwap(false, true):
				record, at = f.data(t, f.name)
				renewing.Store(true)
				wake <- struct{}{}
				select {
				case <-ctx.Done():
					if !errors.Is(ctx.Err(), context.Canceled) {
						t.Errorf("the work ended with %v, want it cancelled by the heartbeat", ctx.Err())
					}
				case <-time.After(2 * time.Minute):
					t.Error("the heartbeat did not end the work")
				}
				mark.Store(int64(front.count()))
			case request == "write "+f.name && renewing.CompareAndSwap(true, false):
				return http.StatusServiceUnavailable
			}
			return 0
		})
		err := f.work(t, w)
		front.setAnswer(nil)
		if !listed.Load() {
			t.Fatal("the worker did not list the answers")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the worker: %v, want the work ended", err)
		}
		if sent := front.sent(int(mark.Load())); len(sent) != 0 {
			t.Fatalf("sent once the work had ended: %q", sent)
		}
		requireRecord(t, f, record, at)
		if lines := f.linesWith("batch.lease_renewal_failed "); len(lines) != 1 {
			t.Fatalf("lease renewal lines %q", lines)
		}
	})

	t.Run("the store refused the renewal, and the heartbeat is stopped before it ends the work", func(t *testing.T) {
		f, w, front, _ := deferring(t)
		wake := make(chan struct{}, 1)
		// heartbeat is the heartbeat's own context, written and read on the
		// heartbeat's goroutine alone.
		var heartbeat context.Context
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			heartbeat = ctx
			select {
			case <-wake:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		// The heartbeat waits in its read of the service clock right after
		// the store refused its write, until it is stopped: it never ends
		// the work. A request that reaches the store in that time ends the
		// wait as well (sent), so that a worker that sends then is seen to,
		// and does not wait for the record's lock behind the heartbeat.
		refused := make(chan struct{})
		sent := make(chan struct{})
		var sentOnce sync.Once
		var renewing, paused atomic.Bool
		w.now = func() time.Time {
			if renewing.Load() && onStack(".(*jobLease).writeManaged") && paused.CompareAndSwap(false, true) {
				close(refused)
				select {
				case <-heartbeat.Done():
				case <-sent:
				}
			}
			return f.serviceClock.now()
		}
		// Another write of the record lands while the listing that shows the
		// item without an answer waits, and the heartbeat's renewal is
		// refused; then the listing is answered.
		var listed atomic.Bool
		var mark atomic.Int64
		var record []byte
		var at int64
		front.setAnswer(func(_ context.Context, request string) int {
			if paused.Load() {
				sentOnce.Do(func() { close(sent) })
			}
			switch {
			case request == "list "+sealedAnswerPrefix(f.id) && listed.CompareAndSwap(false, true):
				data, _ := f.data(t, f.name)
				at = putUnseen(f.store, f.name, data)
				record = data
				wake <- struct{}{}
				select {
				case <-refused:
				case <-time.After(2 * time.Minute):
					t.Error("the heartbeat's renewal was not refused")
				}
				mark.Store(int64(front.count()))
			case request == "write "+f.name && listed.Load():
				renewing.Store(true)
			}
			return 0
		})
		err := f.work(t, w)
		front.setAnswer(nil)
		if !paused.Load() {
			t.Fatal("the heartbeat's renewal was not refused")
		}
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		if sent := front.sent(int(mark.Load())); len(sent) != 0 {
			t.Fatalf("sent once the renewal was refused: %q", sent)
		}
		requireRecord(t, f, record, at)
	})

	t.Run("a release that crosses the hard end under a live lease is sent", func(t *testing.T) {
		f, w, front, _ := deferring(t)
		c := crossTheHardEnd(t, f, w, front)
		if err := f.work(t, w); err != nil {
			t.Fatalf("the worker: %v", err)
		}
		if !c.crossed {
			t.Fatal("the release did not cross the hard end")
		}
		if sent := front.sent(c.sent); !slices.Equal(sent, []string{"write " + f.name}) {
			t.Fatalf("sent after the hard end %q, want the release alone", sent)
		}
		record := f.record(t)
		if record.LeaseOwner != "" || record.LeaseUntil != 0 || record.NextAttemptAt != f.end()+sealedFinishGraceSeconds {
			t.Fatalf("the lease was not given back until 45 seconds after the hard end: %+v", record)
		}
	})
}

// A claim installs no lease that is already past: the job's operation holds
// the lease that the claim proposes for the claim's write, whose send check
// refuses after the adapter's wait for the token once that lease is past,
// and nothing of the proposed lease remains after a write that was refused
// or failed. The job is one that a first worker marked expired and left,
// its lease run out; a second worker comes to it through the adapter and a
// front that keeps the requests sent.
func TestSealedFinishClaimsOnlyALiveLease(t *testing.T) {
	markedAndLeft := func(t *testing.T) (*sealedFinishFixture, *Service, *storeFront, *frontTokens) {
		t.Helper()
		f := newSealedFinishFixture(t, 3)
		f.storeAnswer(t, f.service, 0)
		f.passTo(t, f.end()+sealedFinishGraceSeconds)
		var once atomic.Bool
		f.hooks.setBeforePut(func(name string) error {
			if name == f.answerAt[1] && once.CompareAndSwap(false, true) {
				return errFinishStop
			}
			return nil
		})
		if err := f.work(t, f.service); !errors.Is(err, errFinishStop) {
			t.Fatalf("the first worker: %v", err)
		}
		f.hooks.clearHooks()
		if f.record(t).Status != StatusExpired {
			t.Fatal("the record was not marked expired")
		}
		second, front, tokens := f.newFrontWorker(t, "batch_worker_sealed_2")
		second.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			<-ctx.Done()
			return ctx.Err()
		}
		f.passTo(t, f.now()+int64(leasePast/time.Second), second)
		return f, second, front, tokens
	}
	// requireNoLease checks that the claim left the record as it was and
	// that its operation holds no lease.
	requireNoLease := func(t *testing.T, f *sealedFinishFixture, op *storageOperation, record []byte, at int64) {
		t.Helper()
		if data, now := f.data(t, f.name); now != at || !bytes.Equal(data, record) {
			t.Fatalf("the claim was written at %d over the record at %d", now, at)
		}
		op.mu.Lock()
		lease := op.lease.Load()
		op.mu.Unlock()
		if lease != nil {
			t.Fatal("the operation still holds the proposed lease")
		}
	}

	t.Run("the service clock passes the proposed lease while the claim waits for its token", func(t *testing.T) {
		f, second, front, tokens := markedAndLeft(t)
		record, at := f.data(t, f.name)
		var stepped atomic.Bool
		var mark atomic.Int64
		tokens.set(func() {
			if inTheWritesTokenWait() && stepped.CompareAndSwap(false, true) {
				f.serviceClock.advance(leasePast)
				mark.Store(int64(front.count()))
			}
		})
		_, op, _, claimed, err := f.claim(t, second)
		tokens.set(nil)
		if !stepped.Load() {
			t.Fatal("the claim did not wait for its token")
		}
		if claimed || !errors.Is(err, errLeaseLost) {
			t.Fatalf("the claim: %v %v, want the lease lost", claimed, err)
		}
		if sent := front.sent(int(mark.Load())); len(sent) != 0 {
			t.Fatalf("sent once the proposed lease was past: %q", sent)
		}
		requireNoLease(t, f, op, record, at)
	})

	for _, c := range []struct {
		name   string
		status int
		left   bool
	}{
		{"the store refuses the claim's write", http.StatusPreconditionFailed, true},
		{"the claim's write fails", http.StatusServiceUnavailable, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, second, front, _ := markedAndLeft(t)
			record, at := f.data(t, f.name)
			var answered atomic.Bool
			front.setAnswer(func(_ context.Context, request string) int {
				if request == "write "+f.name && answered.CompareAndSwap(false, true) {
					return c.status
				}
				return 0
			})
			_, op, _, claimed, err := f.claim(t, second)
			front.setAnswer(nil)
			if !answered.Load() {
				t.Fatal("the claim was not written")
			}
			if claimed || (err == nil) != c.left {
				t.Fatalf("the claim: %v %v", claimed, err)
			}
			requireNoLease(t, f, op, record, at)
		})
	}
}

// lookupHookKeyring is the fixture's held keyring with a hook at each lookup
// of an epoch (Has): the lookup of the epoch's permission, which every act
// with the held keys makes first, and which can wait.
type lookupHookKeyring struct {
	*fakeKeyring
	mu     sync.Mutex
	lookup func()
}

func (k *lookupHookKeyring) Has(epoch format3.EpochID) bool {
	k.mu.Lock()
	hook := k.lookup
	k.mu.Unlock()
	if hook != nil {
		hook()
	}
	return k.fakeKeyring.Has(epoch)
}

func (k *lookupHookKeyring) setLookup(hook func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lookup = hook
}

// The epoch signs nothing for a worker that no longer holds the job: the
// signer asks the epoch's permission, whose lookup can wait, then the
// operation's check, and only then does the keyring sign. The service clock
// passes the lease inside the signer's own lookup of the permission (not
// the lookup inside the operation's check, which asks the lease after it),
// for the signature of an item's answer, and of the summary.
func TestSealedSignsNothingOnceTheLeaseIsPast(t *testing.T) {
	cases := []struct {
		name string
		// signing is the function that asks for the signature.
		signing string
		// before readies the job for the worker.
		before func(t *testing.T, f *sealedFinishFixture, w *Service)
		// unwritten are the objects that the signature was for.
		unwritten func(f *sealedFinishFixture) []string
	}{
		{
			"an item's answer", ".(*Service).sealSealedAnswer",
			func(*testing.T, *sealedFinishFixture, *Service) {},
			func(f *sealedFinishFixture) []string { return f.answerAt },
		},
		{
			"the summary", ".(*Service).makeSealedSummary",
			func(t *testing.T, f *sealedFinishFixture, w *Service) { f.runItems(t, w) },
			func(f *sealedFinishFixture) []string { return []string{f.summaryAt, terminalJobName(f.id)} },
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			keys := &lookupHookKeyring{fakeKeyring: f.keys}
			w := f.newWorkerOn(t, "batch_worker_sealed_2", f.hooks, keys)
			c.before(t, f, w)
			clearStoreActivity(f.store)
			f.clearLogs()
			var marked markSends
			var once atomic.Bool
			keys.setLookup(func() {
				if onStack(".(*permittedSealedSigner).until") && !onStack(".(*storageOperation).check") && onStack(c.signing) && once.CompareAndSwap(false, true) {
					marked.take(f)
					f.serviceClock.advance(leasePast)
				}
			})
			err := f.work(t, w)
			keys.setLookup(nil)
			if !errors.Is(err, errLeaseLost) {
				t.Fatalf("the worker: %v, want the lease lost", err)
			}
			f.requireNothingSentSince(t, marked.get(t))
			for _, name := range c.unwritten(f) {
				if f.has(name) {
					t.Fatalf("%s was written", name)
				}
			}
			if lines := f.linesWith("batch.final "); len(lines) != 0 {
				t.Fatalf("batch.final lines %q", lines)
			}
		})
	}
}

// A worker whose rewrite of the record the store refused has lost the job
// at that moment: its operation records the loss before anything else is
// done, so that the summary that would be written in the time before the
// heartbeat ends the work is not, and the worker writes no batch.final. The
// heartbeat waits in its read of the service clock right after the store
// refused its write, until it is stopped or a write or a deletion reaches
// the store.
func TestSealedFinishWritesNoSummaryOnceItsRenewalIsRefused(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	w := f.newWorker(t, "batch_worker_sealed_2")
	f.runItems(t, w)
	wake := make(chan struct{}, 1)
	// heartbeat is the heartbeat's own context, written and read on the
	// heartbeat's goroutine alone.
	var heartbeat context.Context
	w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
		heartbeat = ctx
		select {
		case <-wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// A write or a deletion that reaches the store while the heartbeat
	// waits ends the wait (sent), so that a worker that sends then is seen
	// to, and does not wait for the record's lock behind the heartbeat.
	refused := make(chan struct{})
	sent := make(chan struct{})
	var sentOnce sync.Once
	var armed, renewing, paused atomic.Bool
	w.now = func() time.Time {
		if renewing.Load() && onStack(".(*jobLease).writeManaged") && paused.CompareAndSwap(false, true) {
			close(refused)
			select {
			case <-heartbeat.Done():
			case <-sent:
			}
		}
		return f.serviceClock.now()
	}
	f.hooks.setBeforePut(func(name string) error {
		if paused.Load() {
			sentOnce.Do(func() { close(sent) })
		}
		if name == f.name && armed.Load() {
			renewing.Store(true)
		}
		return nil
	})
	f.hooks.setBeforeDelete(func(string) error {
		if paused.Load() {
			sentOnce.Do(func() { close(sent) })
		}
		return nil
	})
	clearStoreActivity(f.store)
	f.clearLogs()
	// Once the summary is signed, another write of the record lands and the
	// heartbeat's renewal is refused; the summary's write comes after that,
	// while the heartbeat waits.
	var marked markSends
	var landed int64
	var once atomic.Bool
	f.signs.setAfterSign(func(message []byte) {
		if !bytes.HasPrefix(message, []byte("trustedrouter-sealed-v1/batch-final\x00")) || !once.CompareAndSwap(false, true) {
			return
		}
		data, _ := f.data(t, f.name)
		landed = putUnseen(f.store, f.name, data)
		armed.Store(true)
		wake <- struct{}{}
		select {
		case <-refused:
		case <-time.After(2 * time.Minute):
			t.Error("the heartbeat's renewal was not refused")
		}
		marked.take(f)
	})
	err := f.work(t, w)
	f.signs.setAfterSign(nil)
	f.hooks.clearHooks()
	if !paused.Load() {
		t.Fatal("the heartbeat's renewal was not refused")
	}
	if !errors.Is(err, errLeaseLost) {
		t.Fatalf("the worker: %v, want the lease lost", err)
	}
	f.requireNothingSentSince(t, marked.get(t))
	if f.has(f.summaryAt) || f.has(terminalJobName(f.id)) {
		t.Fatal("the summary or the finished record was written")
	}
	if _, at := f.data(t, f.name); at != landed {
		t.Fatal("the record was written after the other write")
	}
	if lines := f.linesWith("batch.final "); len(lines) != 0 {
		t.Fatalf("batch.final lines %q", lines)
	}
}

// A worker that still holds its lease finishes the job from the summary of
// it that landed just before the worker's own write of the summary: another
// finisher's, signed by the epoch, with other times than the worker's.
// Steps 3 to 5 carry that summary's times, the summary stays as it landed,
// and the worker does not say that the job ended.
func TestSealedFinishGoesOnFromASummaryThatLandedFirst(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	f.runItems(t, f.service)
	theirsAt := f.now()
	want := sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: theirsAt, endedAt: theirsAt,
	}
	theirs := mustSummary(t, f.summaryOf(want), f.sign)
	// The worker finishes ten seconds later than the other finisher did.
	f.passTo(t, f.now()+10)
	clearStoreActivity(f.store)
	f.clearLogs()
	var landed atomic.Int64
	f.hooks.setBeforePut(func(name string) error {
		if name == f.summaryAt && landed.Load() == 0 {
			landed.Store(putUnseen(f.store, f.summaryAt, theirs))
		}
		return nil
	})
	if err := f.work(t, f.service); err != nil {
		t.Fatalf("the worker: %v", err)
	}
	f.hooks.clearHooks()
	if landed.Load() == 0 {
		t.Fatal("the worker did not write its summary")
	}
	if stored, at := f.data(t, f.summaryAt); at != landed.Load() || !bytes.Equal(stored, theirs) {
		t.Fatalf("the summary that landed first was replaced: at %d, want %d", at, landed.Load())
	}
	f.requireFinished(t, want)
	if lines := f.linesWith("batch.final "); len(lines) != 0 {
		t.Fatalf("batch.final lines %q", lines)
	}
}
