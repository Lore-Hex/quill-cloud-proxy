package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// sealedReadHeadersOf are the two headers of a read of batch, as a client
// sends them.
func sealedReadHeadersOf(batch sealedfmt.Batch) SealedReadHeaders {
	header, enc := batch.ReadHeaders()
	return SealedReadHeaders{Header: header, Enc: enc, Sent: true}
}

// newCreateOffWorker is a service on the fixture's store that runs custody
// with the sealed create off: its held runtime has the signer, and none of
// the create's keys.
func (f *sealedFinishFixture) newCreateOffWorker(t *testing.T, workerID string) *Service {
	t.Helper()
	w := f.newWorkerConfigured(t, workerID, func(runtime *HeldRuntime) { runtime.Sealed = nil })
	if w.storage.sealed != nil || w.storage.signer == nil {
		t.Fatal("the worker has the create's keys, or no signer")
	}
	return w
}

// readSealedRunning reads a job that is still running with the two headers,
// and returns the answer's body.
func readSealedRunning(t *testing.T, svc *Service, bearer string, headers SealedReadHeaders, id string) []byte {
	t.Helper()
	read, apiErr := svc.ReadSealed(t.Context(), bearer, headers, id)
	if apiErr != nil {
		t.Fatalf("the read of a running job: %+v", apiErr)
	}
	defer read.Release()
	if read.Finished != nil || read.Running == nil {
		t.Fatalf("the read of a running job is %+v", read)
	}
	return slices.Clone(read.Running)
}

// readSealedFinished reads a finished job with the two headers, and returns
// the whole answer as the gateway writes it.
func readSealedFinished(t *testing.T, svc *Service, bearer string, headers SealedReadHeaders, id string) []byte {
	t.Helper()
	read, apiErr := svc.ReadSealed(t.Context(), bearer, headers, id)
	if apiErr != nil {
		t.Fatalf("the read of a finished job: %+v", apiErr)
	}
	defer read.Release()
	if read.Finished == nil || read.Running != nil {
		t.Fatalf("the read of a finished job is %+v", read)
	}
	whole, err := readSealedWhole(t, read.Finished)
	if err != nil {
		t.Fatalf("the finished read: %v", err)
	}
	return whole
}

// requireRunningAnswer checks the answer to a read of a job that is still
// running: the status and counts of its record, no results and no error, and
// the seal, whose receipt the client's check accepts.
func (f *sealedFinishFixture) requireRunningAnswer(t *testing.T, body []byte, record job) {
	t.Helper()
	if _, err := sealedfmt.CheckHandedOn(body, f.batch, f.sealed.signingPublicKey()); err != nil {
		t.Fatalf("the client's check refuses the answer: %v\n%s", err, body)
	}
	var got Batch
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != f.id || got.Status != record.Status || got.RequestCounts != record.RequestCounts ||
		got.Endpoint != f.batch.Header.Endpoint || got.Model != f.batch.Header.Model {
		t.Fatalf("the answer is %s, the record says %s %+v", body, record.Status, record.RequestCounts)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		t.Fatal(err)
	}
	if string(members["results"]) != "null" || string(members["error"]) != "null" || string(members["sealed"]) != "true" {
		t.Fatalf("the answer is %s", body)
	}
}

// requireOwnerWithHeadersOnly checks the reads of the job that are not its
// owner's with the two headers: the owner's read without them ends at check
// six with 400 sealed_header_required, and nothing of the job's results is
// listed or read for it; another caller's read, with or without the headers,
// is the 404 of an unknown batch, and with them nothing is read.
func (f *sealedFinishFixture) requireOwnerWithHeadersOnly(t *testing.T, svc *Service, headers SealedReadHeaders) {
	t.Helper()
	clearStoreActivity(f.store)
	prepared, apiErr := svc.PrepareGet(t.Context(), "owner", f.id)
	if prepared != nil {
		t.Fatal("a read without the headers was prepared")
	}
	wantAPIError(t, "the owner's read without the headers", apiErr, http.StatusBadRequest, "sealed_header_required")
	for _, name := range storeGets(f.store) {
		if strings.Contains(name, "/items/") || strings.Contains(name, "/answers/") || name == f.summaryAt {
			t.Fatalf("the read without the headers read %s", name)
		}
	}
	if lists := storeLists(f.store); len(lists) != 0 {
		t.Fatalf("the read without the headers listed %q", lists)
	}
	unknown := unknownBatchAPIError()
	if _, apiErr := svc.PrepareGet(t.Context(), "other", f.id); apiErr == nil || *apiErr != *unknown {
		t.Fatalf("another caller's read without the headers: %+v", apiErr)
	}
	clearStoreActivity(f.store)
	if read, apiErr := svc.ReadSealed(t.Context(), "other", headers, f.id); read != nil || apiErr == nil || *apiErr != *unknown {
		t.Fatalf("another caller's read with the headers: %+v", apiErr)
	}
	if gets := storeGets(f.store); len(gets) != 0 {
		t.Fatalf("another caller's read with the headers read %q", gets)
	}
}

// requireNoTodaysResultsOrNativeWork checks that nothing of a job's results
// of today's format and nothing of the provider-native path was read,
// listed, written or deleted since the store's activity was last cleared.
func requireNoTodaysResultsOrNativeWork(t *testing.T, store *fakeTimedStore) {
	t.Helper()
	store.mu.Lock()
	var names []string
	for _, touched := range [][]string{store.gets, store.lists, store.puts, store.deletes} {
		names = append(names, touched...)
	}
	store.mu.Unlock()
	for _, name := range names {
		if strings.Contains(name, "/items/") || strings.Contains(name, "/native/") {
			t.Fatalf("the store was asked for %s", name)
		}
	}
}

// requireSealedRunOnly checks the executor's calls: every item ran once,
// each through the sealed run, under this job's id and its own index.
func (f *sealedFinishFixture) requireSealedRunOnly(t *testing.T) {
	t.Helper()
	calls := f.executor.snapshotCalls()
	ran := map[int64]int{}
	for _, call := range calls {
		if !call.sealedOK || call.sealedBatchID != f.id {
			t.Fatalf("an item ran outside the sealed run: %+v", call)
		}
		ran[call.sealedIndex]++
	}
	if len(calls) != int(f.batch.Header.Count) || len(ran) != len(calls) {
		t.Fatalf("the items ran %v times", ran)
	}
}

func TestServesHeldJob(t *testing.T) {
	seal := &sealedfmt.ManifestSeal{ResultSuite: sealedfmt.SuiteX25519, ResultKey: bytes.Repeat([]byte{7}, 32)}
	managed := format3.Manifest{Kind: format3.KindManaged}
	pool := format3.Manifest{Kind: format3.KindPool}
	cases := []struct {
		name string
		job  heldJob
		want bool
	}{
		{"schema 1, managed", heldJob{schema: format3.RecordSchema, manifest: managed}, true},
		{"schema 1, Pool", heldJob{schema: format3.RecordSchema, manifest: pool}, true},
		{"schema 2, sealed managed with its seal", heldJob{schema: sealedfmt.RecordSchema, sealed: true, seal: seal, manifest: managed}, true},
		{"schema 2, sealed managed without a seal", heldJob{schema: sealedfmt.RecordSchema, sealed: true, manifest: managed}, false},
		{"schema 2, unsealed managed", heldJob{schema: sealedfmt.RecordSchema, manifest: managed}, false},
		{"schema 2, unsealed managed with a seal", heldJob{schema: sealedfmt.RecordSchema, seal: seal, manifest: managed}, false},
		{"schema 2, sealed Pool with a seal", heldJob{schema: sealedfmt.RecordSchema, sealed: true, seal: seal, manifest: pool}, false},
		{"schema 2, unsealed Pool", heldJob{schema: sealedfmt.RecordSchema, manifest: pool}, false},
		{"another schema, sealed managed with its seal", heldJob{schema: unknownSchema, sealed: true, seal: seal, manifest: managed}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := servesHeldJob(&tc.job); got != tc.want {
				t.Fatalf("servesHeldJob = %v, want %v", got, tc.want)
			}
		})
	}
}

// A sealed managed job made while the create was on is worked and read by
// a service whose create is off. Before a worker takes it, and while it
// runs, a read with the two headers answers its status and counts, no
// results, and its seal with a receipt signed for the answer. The worker's
// own loop claims it and the sealed run finishes it, without the
// provider-native path and without today's execution of items; then the
// read serves the stored summary and every answer, which the client's
// checks accept. Only the owner reads it, and only with the headers.
func TestSealedJobIsWorkedAndReadWithTheCreateOff(t *testing.T) {
	t.Run("before a worker takes it", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		headers := sealedReadHeadersOf(f.batch)
		signed := f.signatures()
		clearStoreActivity(f.store)
		body := readSealedRunning(t, w, "owner", headers, f.id)
		if f.signatures() != signed+1 {
			t.Fatalf("the answer took %d signatures", f.signatures()-signed)
		}
		requireNoTodaysResultsOrNativeWork(t, f.store)
		if lists := storeLists(f.store); len(lists) != 0 {
			t.Fatalf("the read listed %q", lists)
		}
		if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
			t.Fatalf("the read wrote %q and deleted %q", puts, deletes)
		}
		f.requireRunningAnswer(t, body, f.record(t))
		f.requireOwnerWithHeadersOnly(t, w, headers)
	})

	t.Run("while it runs", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		headers := sealedReadHeadersOf(f.batch)
		f.runItems(t, w)
		record := f.record(t)
		if record.Status == StatusValidating || record.RequestCounts.Completed != 3 {
			t.Fatalf("the run left the record at %s %+v", record.Status, record.RequestCounts)
		}
		clearStoreActivity(f.store)
		f.requireRunningAnswer(t, readSealedRunning(t, w, "owner", headers, f.id), record)
		requireNoTodaysResultsOrNativeWork(t, f.store)
		for _, name := range storeGets(f.store) {
			if strings.Contains(name, "/answers/") || strings.Contains(name, "/states/") {
				t.Fatalf("the read of a running job read %s", name)
			}
		}
		f.requireOwnerWithHeadersOnly(t, w, headers)
	})

	t.Run("finished by the worker's loop", func(t *testing.T) {
		f := newSealedFinishFixture(t, 3)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		headers := sealedReadHeadersOf(f.batch)
		clearStoreActivity(f.store)
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		requireNoTodaysResultsOrNativeWork(t, f.store)
		f.requireSealedRunOnly(t)
		for _, prefix := range []string{"batch.sealed_run_failed ", "batch.process_failed ", "batch.claim_failed "} {
			if lines := f.linesWith(prefix); len(lines) != 0 {
				t.Fatalf("the worker wrote %q", lines)
			}
		}
		now := f.now()
		f.requireFinished(t, sealedFinishWant{
			status: sealedfmt.StatusCompleted, completed: 3,
			usage:       sealedfmt.Usage{PromptTokens: 30, CompletionTokens: 15, CostMicrodollars: 4500},
			finalizedAt: now, endedAt: now,
		})
		f.requireOneFinalLine(t, sealedfmt.StatusCompleted, 3, 0)

		clearStoreActivity(f.store)
		whole := readSealedFinished(t, w, "owner", headers, f.id)
		summary, answers, err := sealedfmt.ReadResponseParts(whole)
		if stored, _ := f.data(t, f.summaryAt); err != nil || !bytes.Equal(summary, stored) {
			t.Fatalf("the read's summary is not the stored one: %v", err)
		}
		opened, err := sealedfmt.CheckFinished(summary, answers, f.batch, heldTestEpoch, f.resultKey, f.sealed.signingPublicKey())
		if err != nil || len(opened) != 3 {
			t.Fatalf("the client's checks refuse the finished job: %v", err)
		}
		// The summary, then each answer once: nothing else is read, and
		// nothing is listed.
		if gets, want := storeGets(f.store), append([]string{f.summaryAt}, f.answerAt...); !slices.Equal(gets, want) {
			t.Fatalf("the read got %q, want %q", gets, want)
		}
		if lists := storeLists(f.store); len(lists) != 0 {
			t.Fatalf("the read listed %q", lists)
		}
		f.requireOwnerWithHeadersOnly(t, w, headers)
	})
}

// A worker's pass takes a sealed managed job to the sealed run before
// anything else: the job is finished, no item runs outside the sealed run,
// and neither the provider-native path (whose fakes fail the test when
// called) nor its state is asked for.
func TestProcessTakesASealedJobToTheSealedRun(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
	claimed, generation, ok, err := w.claim(t.Context(), f.name)
	if err != nil || !ok || !sealedManagedJob(claimed) {
		t.Fatalf("the claim: %v %v", ok, err)
	}
	clearStoreActivity(f.store)
	if err := w.process(t.Context(), claimed, generation); err != nil {
		t.Fatalf("process: %v", err)
	}
	requireNoTodaysResultsOrNativeWork(t, f.store)
	f.requireSealedRunOnly(t)
	now := f.now()
	f.requireFinished(t, sealedFinishWant{
		status: sealedfmt.StatusCompleted, completed: 2,
		usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
		finalizedAt: now, endedAt: now,
	})
}

// The sealed run holds its own lease and heartbeat on the record, so the
// worker's pass that takes a job to it starts neither: while an item runs,
// nothing of the pass writes the record, as a heartbeat of its own would at
// its first tick. The run's own heartbeat waits here until the item has
// run, and today's heartbeat would tick every third of the lease, so the
// item runs past that tick. The test runs in a bubble of testing/synctest,
// whose clock moves only when every goroutine in it waits: the tick comes
// within the item and the item ends within the lease, however loaded the
// machine is.
func TestProcessStartsNoLeaseBesideTheSealedRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSealedFinishFixture(t, 1)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		w.lease = 6 * time.Second
		ran := make(chan struct{})
		w.managedRenewWait = func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ran:
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
				return nil
			}
		}
		claimed, generation, ok, err := w.claim(t.Context(), f.name)
		if err != nil || !ok || !sealedManagedJob(claimed) {
			t.Fatalf("the claim: %v %v", ok, err)
		}
		var running atomic.Bool
		var writes atomic.Int64
		ranOnce := sync.OnceFunc(func() { close(ran) })
		f.hooks.setBeforePut(func(name string) error {
			if name == f.name && running.Load() {
				writes.Add(1)
			}
			return nil
		})
		var took time.Duration
		f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
			running.Store(true)
			began := time.Now()
			select {
			case <-time.After(w.heartbeatInterval() + time.Second):
			case <-ctx.Done():
			}
			took = time.Since(began)
			running.Store(false)
			ranOnce()
			return http.StatusOK, "req-" + key, []byte(`{"id":"cmpl","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
		}
		err = w.process(t.Context(), claimed, generation)
		f.hooks.clearHooks()
		if took <= w.heartbeatInterval() {
			t.Fatalf("the item ran %s, not past a tick of today's heartbeat", took)
		}
		if n := writes.Load(); n != 0 {
			t.Fatalf("the record was written %d times while the item ran", n)
		}
		if err != nil {
			t.Fatalf("process: %v", err)
		}
		if calls := f.executor.snapshotCalls(); len(calls) != 1 {
			t.Fatalf("%d calls, want the one item", len(calls))
		}
	})
}

// What a worker's pass returns for a sealed job whose run failed is written
// out by the worker's loop with the fixed text of a sealed job, which names
// the class of its cause: the run wrote its reason by the same word, and no
// line carries the run's own error. The error stays reachable with
// errors.Is.
func TestSealedRunFailureIsWrittenOutByAFixedText(t *testing.T) {
	const words = "the text of the store's own error"
	errStore := errors.New(words)
	failAnswers := func(name string) error {
		if strings.Contains(name, "/answers/") {
			return errStore
		}
		return nil
	}

	f := newSealedFinishFixture(t, 2)
	w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
	f.hooks.setBeforePut(failAnswers)
	if err := w.runAvailable(t.Context()); err != nil {
		t.Fatalf("the worker's loop: %v", err)
	}
	want := fmt.Sprintf("batch.process_failed id=%q err=%q", f.id, "batch: the sealed job stopped: storage")
	if lines := f.linesWith("batch.process_failed "); len(lines) != 1 || lines[0] != want {
		t.Fatalf("process_failed lines %q, want one %q", lines, want)
	}
	if lines := f.linesWith("batch.sealed_run_failed "); len(lines) != 1 || !strings.HasSuffix(lines[0], " reason=storage") {
		t.Fatalf("sealed_run_failed lines %q", lines)
	}
	for _, line := range f.logLines() {
		if strings.Contains(line, words) {
			t.Fatalf("a line carries the run's error: %q", line)
		}
	}

	g := newSealedFinishFixture(t, 2)
	v := g.newCreateOffWorker(t, "batch_worker_sealed_off")
	claimed, generation, ok, err := v.claim(t.Context(), g.name)
	if err != nil || !ok {
		t.Fatalf("the claim: %v %v", ok, err)
	}
	g.hooks.setBeforePut(failAnswers)
	err = v.process(t.Context(), claimed, generation)
	if err == nil || err.Error() != "batch: the sealed job stopped: storage" || !errors.Is(err, errStore) {
		t.Fatalf("process = %v", err)
	}
}

// A job whose epoch is lost is given up for its owner by a read with the two
// headers: 410 sealing_key_lost, and the marker is written. A job that has
// its summary and a lost marker as well is served whole to a read with the
// headers, since the summary is looked for first; a read without them is
// 410 sealing_key_lost, since the marker is looked for first.
func TestSealedReadOfAJobGivenUp(t *testing.T) {
	t.Run("running, its epoch lost", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		headers := sealedReadHeadersOf(f.batch)
		f.keys.setUsable(heldTestEpoch, false)
		f.store.advance(3 * time.Hour)
		f.clocks.advanceRunning(3 * time.Hour)

		read, apiErr := w.ReadSealed(t.Context(), "owner", headers, f.id)
		if read != nil {
			t.Fatal("a read was made")
		}
		wantAPIError(t, "the read with the headers", apiErr, http.StatusGone, "sealing_key_lost")
		look, err := lookForMarker(t.Context(), f.store, f.id)
		if err != nil || !look.givenUp() || look.marker.Owner != trustedrouter.LookupHash("owner") {
			t.Fatalf("the marker: %+v %v", look, err)
		}
		_, apiErr = w.ReadSealed(t.Context(), "owner", headers, f.id)
		wantAPIError(t, "the next read with the headers", apiErr, http.StatusGone, "sealing_key_lost")
		_, apiErr = w.PrepareGet(t.Context(), "owner", f.id)
		wantAPIError(t, "the read without the headers", apiErr, http.StatusGone, "sealing_key_lost")
		_, apiErr = w.ReadSealed(t.Context(), "other", headers, f.id)
		wantAPIError(t, "another caller's read", apiErr, http.StatusNotFound, "not_found")
		_, apiErr = w.PrepareGet(t.Context(), "other", f.id)
		wantAPIError(t, "another caller's read without the headers", apiErr, http.StatusNotFound, "not_found")
	})

	t.Run("running, with a lost marker and its epoch usable", func(t *testing.T) {
		// The marker is looked for before the record: a job that was given
		// up is answered so, also by an instance that could open its record.
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		headers := sealedReadHeadersOf(f.batch)
		putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
		clearStoreActivity(f.store)
		read, apiErr := w.ReadSealed(t.Context(), "owner", headers, f.id)
		if read != nil {
			t.Fatal("a read was made")
		}
		wantAPIError(t, "the read with the headers", apiErr, http.StatusGone, "sealing_key_lost")
		for _, name := range storeGets(f.store) {
			if name == f.name || name == terminalJobName(f.id) {
				t.Fatalf("the read got the record %s", name)
			}
		}
	})

	t.Run("a lost marker that names another owner", func(t *testing.T) {
		// The marker's owner is checked as a record's is: a marker of
		// anyone but the caller is the unknown batch's 404, and nothing
		// else is read.
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		marker := format3.Marker{BatchID: f.id, Epoch: heldTestEpoch, Owner: trustedrouter.LookupHash("other"), Phase: format3.PhaseMarked, At: f.now()}
		data, err := marker.Encode()
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, lostMarkerName(f.id), data)
		clearStoreActivity(f.store)
		read, apiErr := w.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
		if read != nil {
			t.Fatal("a read was made")
		}
		if apiErr == nil || *apiErr != *unknownBatchAPIError() {
			t.Fatalf("the read with the headers = %+v", apiErr)
		}
		for _, name := range storeGets(f.store) {
			if name == f.name || name == terminalJobName(f.id) {
				t.Fatalf("the read got the record %s", name)
			}
		}
	})

	t.Run("finished, with a lost marker", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		headers := sealedReadHeadersOf(f.batch)
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
		f.clocks.advanceRunning(heldReadLookFor + time.Nanosecond)

		whole := readSealedFinished(t, w, "owner", headers, f.id)
		summary, answers, err := sealedfmt.ReadResponseParts(whole)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sealedfmt.CheckFinished(summary, answers, f.batch, heldTestEpoch, f.resultKey, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("the client's checks refuse the finished job: %v", err)
		}
		_, apiErr := w.PrepareGet(t.Context(), "owner", f.id)
		wantAPIError(t, "the read without the headers", apiErr, http.StatusGone, "sealing_key_lost")
		_, apiErr = w.PrepareGet(t.Context(), "other", f.id)
		wantAPIError(t, "another caller's read without the headers", apiErr, http.StatusNotFound, "not_found")
		_, apiErr = w.ReadSealed(t.Context(), "other", headers, f.id)
		wantAPIError(t, "another caller's read", apiErr, http.StatusNotFound, "not_found")
	})
}

// A finished job is served for 28 days from its summary's ended_at: at the
// last second of them it is served, and from the first second after them it
// is 410 batch_expired, to its owner only.
func TestSealedReadServes28DaysFromTheEnd(t *testing.T) {
	f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
	job := plantFinishedSealedJob(t, f, 2)
	end := time.Unix(job.endedAt, 0).Add(28 * 24 * time.Hour)

	f.clocks.advanceCustody(end.Add(-time.Second).Sub(f.clocks.clocks().Custody()))
	read, apiErr := f.service.ReadSealed(t.Context(), "owner", job.readHeaders(), job.batch.ID)
	if apiErr != nil || read == nil || read.Finished == nil {
		t.Fatalf("the last second: %+v", apiErr)
	}
	read.Release()

	f.clocks.advanceCustody(time.Second)
	read, apiErr = f.service.ReadSealed(t.Context(), "owner", job.readHeaders(), job.batch.ID)
	if read != nil {
		t.Fatal("a read was made after the 28 days")
	}
	wantAPIError(t, "the first second after", apiErr, http.StatusGone, "batch_expired")
	_, apiErr = f.service.ReadSealed(t.Context(), "other", job.readHeaders(), job.batch.ID)
	wantAPIError(t, "another caller after", apiErr, http.StatusNotFound, "not_found")
}

// The headers are judged before anything is read: one of them alone, one
// given twice, the headers of another job, of either kind, and a caller who
// is not the owner they name are each the 404 of an unknown batch, and the
// store is not asked for anything.
func TestSealedReadJudgesTheHeadersBeforeAnyRead(t *testing.T) {
	f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
	job := plantFinishedSealedJob(t, f, 1)
	other := plantFinishedSealedJob(t, f, 1)
	good := job.readHeaders()
	otherHeaders := other.readHeaders()
	terms := &sealedfmt.PoolTerms{
		MaxPrice:     "150%",
		FinishWithin: "2d",
		OnDeadline:   sealedfmt.DefaultOnDeadline,
		MinPrivacy:   sealedfmt.DefaultMinPrivacy,
	}
	_, poolBatch, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "openai/gpt-4o-mini",
		[]byte(`{"max_price":"150%","finish_within":"2d"}`), terms, defaultSealedRequests(), nil)
	if poolBatch.Header.Pool == nil {
		t.Fatal("the header has no pool")
	}
	unknown := unknownBatchAPIError()

	// The caller is authenticated first, as for every read.
	clearStoreActivity(f.store)
	read, apiErr := f.service.ReadSealed(t.Context(), "a key nobody holds", good, job.batch.ID)
	if read != nil {
		t.Fatal("a read was made")
	}
	wantAPIError(t, "an unknown key", apiErr, http.StatusUnauthorized, "invalid_api_key")
	if gets, lists := storeGets(f.store), storeLists(f.store); len(gets) != 0 || len(lists) != 0 {
		t.Fatalf("the store was read: %q %q", gets, lists)
	}

	cases := map[string]struct {
		bearer  string
		headers SealedReadHeaders
		id      string
	}{
		"the header alone":      {"owner", SealedReadHeaders{Header: good.Header, Sent: true}, job.batch.ID},
		"the enc alone":         {"owner", SealedReadHeaders{Enc: good.Enc, Sent: true}, job.batch.ID},
		"a header given twice":  {"owner", SealedReadHeaders{Header: good.Header, Enc: good.Enc, Sent: true, Repeated: true}, job.batch.ID},
		"neither, given twice":  {"owner", SealedReadHeaders{Repeated: true}, job.batch.ID},
		"another job's headers": {"owner", otherHeaders, job.batch.ID},
		"another job's enc":     {"owner", SealedReadHeaders{Header: good.Header, Enc: otherHeaders.Enc, Sent: true}, job.batch.ID},
		"another caller":        {"other", good, job.batch.ID},

		"a Pool job's headers, another caller":       {"other", sealedReadHeadersOf(poolBatch), poolBatch.ID},
		"a Pool job's headers for a managed job":     {"owner", sealedReadHeadersOf(poolBatch), job.batch.ID},
		"a managed job's headers for a Pool job":     {"owner", good, poolBatch.ID},
		"a Pool job's header with another job's enc": {"owner", SealedReadHeaders{Header: sealedReadHeadersOf(poolBatch).Header, Enc: good.Enc, Sent: true}, poolBatch.ID},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			clearStoreActivity(f.store)
			read, apiErr := f.service.ReadSealed(t.Context(), c.bearer, c.headers, c.id)
			if read != nil {
				t.Fatal("a read was made")
			}
			if apiErr == nil || *apiErr != *unknown {
				t.Fatalf("the answer %+v is not that of an unknown batch", apiErr)
			}
			if gets, lists := storeGets(f.store), storeLists(f.store); len(gets) != 0 || len(lists) != 0 {
				t.Fatalf("the store was read: %q %q", gets, lists)
			}
		})
	}
}

// A finished record means a summary, which finishing writes before it: a
// read that found no summary and then the finished record looks for the
// summary once more and serves the job from it. A finished record without
// a summary is a failure of storage, and nothing of the job is served.
func TestSealedReadOfAFinishedRecordLooksForTheSummaryAgain(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
	headers := sealedReadHeadersOf(f.batch)
	if err := w.runAvailable(t.Context()); err != nil {
		t.Fatalf("the worker's loop: %v", err)
	}
	if !f.has(terminalJobName(f.id)) || f.has(f.name) {
		t.Fatal("the job is not finished")
	}

	looks := 0
	f.hooks.setBeforeGet(func(_ context.Context, name string) error {
		if name != f.summaryAt {
			return nil
		}
		looks++
		if looks == 1 {
			return ErrNotFound
		}
		return nil
	})
	clearStoreActivity(f.store)
	whole := readSealedFinished(t, w, "owner", headers, f.id)
	f.hooks.clearHooks()
	if looks != 2 {
		t.Fatalf("the summary was looked for %d times", looks)
	}
	if gets := storeGets(f.store); !slices.Contains(gets, terminalJobName(f.id)) {
		t.Fatalf("the read got %q", gets)
	}
	summary, answers, err := sealedfmt.ReadResponseParts(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealedfmt.CheckFinished(summary, answers, f.batch, heldTestEpoch, f.resultKey, f.sealed.signingPublicKey()); err != nil {
		t.Fatalf("the client's checks refuse the finished job: %v", err)
	}

	f.store.mu.Lock()
	delete(f.store.objects, f.summaryAt)
	f.store.mu.Unlock()
	clearStoreActivity(f.store)
	read, apiErr := w.ReadSealed(t.Context(), "owner", headers, f.id)
	if read != nil {
		t.Fatal("a read was made of a finished job without its summary")
	}
	wantAPIError(t, "a finished record without a summary", apiErr, http.StatusServiceUnavailable, "batch_unavailable")
	for _, name := range storeGets(f.store) {
		if strings.Contains(name, "/answers/") || strings.Contains(name, "/items/") {
			t.Fatalf("the read got %s", name)
		}
	}
	if lists := storeLists(f.store); len(lists) != 0 {
		t.Fatalf("the read listed %q", lists)
	}
}

// plantRecordUnder stores under the id of batchInfo a manifest and an active
// record that the fixture's protector seals: a sealed managed job as the
// create stores one when change is nil, or another record.
func plantRecordUnder(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch, change func(*sealedfmt.Manifest)) {
	t.Helper()
	m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
	if change != nil {
		change(&m)
	}
	manifest, h := sealManifestFor(t, f, m)
	putUnseen(f.store, manifestObjectName(m.BatchID), manifest)
	putUnseen(f.store, activeJobName(m.BatchID), sealedJobRecord(t, f, h, m, activeJobName(m.BatchID), nil))
}

// The sixth check of a read with the headers: the record under the id they
// hash to is a sealed managed job of schema 2 whose manifest names the hash
// of the header that the caller sent. Once the caller is known to be its
// owner, any other record under that id that this image serves (a sealed
// job whose manifest names another header, a record of schema 1 or of
// today's format) answers 500 batch_state_invalid with the
// batch.custody_invalid line of check 6. A record of schema 2 that is not a
// sealed managed job is the one exception: it is reserved for a later image
// and passed over before check 6, as everywhere else, with 503
// batch_format_newer and no line. Another caller gets the 404 of an unknown
// batch.
func TestSealedReadMakesTheSixthCheck(t *testing.T) {
	invalidLine := func(id, epoch string) string {
		return fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=6", id, epoch)
	}

	t.Run("the record names the header", func(t *testing.T) {
		f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
		_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		plantRecordUnder(t, f, batchInfo, nil)
		body := readSealedRunning(t, f.service, "owner", sealedReadHeadersOf(batchInfo), batchInfo.ID)
		if _, err := sealedfmt.CheckHandedOn(body, batchInfo, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("the client's check refuses the answer: %v", err)
		}
		if lines := f.logLines(); len(lines) != 0 {
			t.Fatalf("lines %q", lines)
		}
	})

	t.Run("the record names another header", func(t *testing.T) {
		f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
		_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		plantRecordUnder(t, f, batchInfo, func(m *sealedfmt.Manifest) {
			seal := *m.Seal
			seal.HeaderHash[0] ^= 1
			m.Seal = &seal
		})
		clearStoreActivity(f.store)
		read, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(batchInfo), batchInfo.ID)
		if read != nil {
			t.Fatal("a read was made")
		}
		wantAPIError(t, "a record that names another header", apiErr, http.StatusInternalServerError, "batch_state_invalid")
		if lines := f.logLines(); len(lines) != 1 || lines[0] != invalidLine(batchInfo.ID, heldTestEpoch.String()) {
			t.Fatalf("lines %q", lines)
		}
		requireNoTodaysResultsOrNativeWork(t, f.store)
		if puts := f.store.puts; len(puts) != 0 {
			t.Fatalf("the read wrote %q", puts)
		}
	})

	t.Run("an unsealed record of schema 2", func(t *testing.T) {
		// A job of schema 2 that this image does not serve is passed over
		// for its owner as everywhere else, 503 batch_format_newer, once
		// the owner is known: it is kept for a later image, and is no failed
		// check.
		f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
		_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
		m.Sealed, m.Seal = false, nil
		manifest, h := sealSchema2Manifest(t, f.service.storage.protector, m, manifestObjectName(m.BatchID))
		putUnseen(f.store, manifestObjectName(m.BatchID), manifest)
		putUnseen(f.store, activeJobName(m.BatchID), sealedJobRecord(t, f, h, m, activeJobName(m.BatchID), func(j *job) { j.Sealed = false }))
		// A worker passes it over: nothing of it is written or removed, and
		// no check is reported failed.
		f.clearLogs()
		clearStoreActivity(f.store)
		if err := f.service.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's pass: %v", err)
		}
		f.store.mu.Lock()
		puts, deletes := slices.Clone(f.store.puts), slices.Clone(f.store.deletes)
		f.store.mu.Unlock()
		if len(puts) != 0 || len(deletes) != 0 {
			t.Fatalf("the worker wrote %q and removed %q", puts, deletes)
		}
		for _, line := range f.logLines() {
			if strings.Contains(line, "batch.custody_invalid") {
				t.Fatalf("the worker reported %q", line)
			}
		}
		prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", batchInfo.ID)
		if prepared != nil {
			t.Fatal("a read without the headers was prepared")
		}
		wantAPIError(t, "the read without the headers", apiErr, http.StatusServiceUnavailable, "batch_format_newer")
		f.clearLogs()
		clearStoreActivity(f.store)
		read, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(batchInfo), batchInfo.ID)
		if read != nil {
			t.Fatal("a read was made")
		}
		wantAPIError(t, "the read with the headers", apiErr, http.StatusServiceUnavailable, "batch_format_newer")
		if lines := f.logLines(); len(lines) != 0 {
			t.Fatalf("lines %q", lines)
		}
		requireNoTodaysResultsOrNativeWork(t, f.store)
		if puts := f.store.puts; len(puts) != 0 {
			t.Fatalf("the read wrote %q", puts)
		}
	})

	t.Run("a record of another owner that names another header", func(t *testing.T) {
		// The owner's check comes before the sixth: a record that is not the
		// caller's is the 404 of an unknown batch, whatever else it is.
		f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
		_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		plantRecordUnder(t, f, batchInfo, func(m *sealedfmt.Manifest) {
			m.Owner = trustedrouter.LookupHash("other")
			seal := *m.Seal
			seal.HeaderHash[0] ^= 1
			m.Seal = &seal
		})
		_, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(batchInfo), batchInfo.ID)
		if apiErr == nil || *apiErr != *unknownBatchAPIError() {
			t.Fatalf("a record of another owner: %+v", apiErr)
		}
		if lines := f.logLines(); len(lines) != 0 {
			t.Fatalf("lines %q", lines)
		}
	})

	t.Run("a record of schema 1", func(t *testing.T) {
		f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
		_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
		manifest, h, err := f.service.storage.protector.sealManifest(m.Common(), manifestObjectName(batchInfo.ID))
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, manifestObjectName(batchInfo.ID), manifest)
		record := sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), func(j *job) { j.Sealed, j.EndBound = false, nil })
		putUnseen(f.store, activeJobName(batchInfo.ID), record)
		prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", batchInfo.ID)
		if apiErr != nil {
			t.Fatalf("the record does not stand: %+v", apiErr)
		}
		prepared.Release()
		f.clearLogs()
		_, apiErr = f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(batchInfo), batchInfo.ID)
		wantAPIError(t, "a record of schema 1", apiErr, http.StatusInternalServerError, "batch_state_invalid")
		if lines := f.logLines(); len(lines) != 1 || lines[0] != invalidLine(batchInfo.ID, heldTestEpoch.String()) {
			t.Fatalf("lines %q", lines)
		}
	})

	for _, owner := range []string{"owner", "other"} {
		t.Run("a record of today's format whose owner is "+owner, func(t *testing.T) {
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
			_, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			j := newJob(batchInfo.ID, trustedrouter.LookupHash(owner), CreateRequest{Endpoint: batchInfo.Header.Endpoint, Model: batchInfo.Header.Model,
				Requests: []Request{{CustomID: "a"}, {CustomID: "b"}, {CustomID: "c"}}}, f.clocks.clocks().Custody())
			record, err := json.Marshal(j)
			if err != nil {
				t.Fatal(err)
			}
			putUnseen(f.store, activeJobName(batchInfo.ID), record)
			_, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(batchInfo), batchInfo.ID)
			if owner != "owner" {
				if apiErr == nil || *apiErr != *unknownBatchAPIError() {
					t.Fatalf("a record of another owner: %+v", apiErr)
				}
				if lines := f.logLines(); len(lines) != 0 {
					t.Fatalf("lines %q", lines)
				}
				return
			}
			wantAPIError(t, "a record of today's format", apiErr, http.StatusInternalServerError, "batch_state_invalid")
			if lines := f.logLines(); len(lines) != 1 || lines[0] != invalidLine(batchInfo.ID, invalidFieldUnavailable) {
				t.Fatalf("lines %q", lines)
			}
		})
	}
}

// failingSealedSigner refuses every signature.
type failingSealedSigner struct{}

func (failingSealedSigner) ResultSigningPublicKey(format3.EpochID, HeldUntil) ([]byte, error) {
	return nil, ErrHeldEpochNotHeld
}

func (failingSealedSigner) Sign(format3.EpochID, HeldUntil, []byte) ([]byte, error) {
	return nil, ErrHeldEpochNotHeld
}

// The answer to a read of a running job is signed for that answer: an
// instance without the signer, or whose signer refuses, answers 503
// sealing_key_unavailable and nothing else.
func TestSealedReadOfARunningJobNeedsTheSigner(t *testing.T) {
	for name, signer := range map[string]SealedSigner{"no signer": nil, "a signer that refuses": failingSealedSigner{}} {
		t.Run(name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			w := f.newWorkerConfigured(t, "batch_worker_sealed_off", func(runtime *HeldRuntime) {
				runtime.Sealed = nil
				runtime.Signer = signer
			})
			clearStoreActivity(f.store)
			read, apiErr := w.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
			if read != nil {
				t.Fatal("a read was made")
			}
			wantAPIError(t, name, apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
			if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
				t.Fatalf("the read wrote %q and deleted %q", puts, deletes)
			}
		})
	}
}

// A read with the headers is work of the service until it is released, as
// a prepared read is: Stop waits for it, a new read is refused meanwhile,
// and the read's answers end once it is released. A read that ends in an
// error answer keeps nothing.
func TestStopWaitsForASealedReadWithTheCreateOff(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
	headers := sealedReadHeadersOf(f.batch)

	// A read of the running job, then errors: nothing is kept after them.
	readSealedRunning(t, w, "owner", headers, f.id)
	if _, apiErr := w.ReadSealed(t.Context(), "other", headers, f.id); apiErr == nil {
		t.Fatal("another caller's read was answered")
	}
	if _, apiErr := w.ReadSealed(t.Context(), "owner", SealedReadHeaders{Repeated: true}, f.id); apiErr == nil {
		t.Fatal("a read with a header given twice was answered")
	}
	if err := w.runAvailable(t.Context()); err != nil {
		t.Fatalf("the worker's loop: %v", err)
	}

	read, apiErr := w.ReadSealed(t.Context(), "owner", headers, f.id)
	if apiErr != nil || read.Finished == nil {
		t.Fatalf("the read: %+v", apiErr)
	}
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if w.Stop(short) {
		t.Fatal("Stop joined while a sealed read was not released")
	}
	if _, apiErr := w.ReadSealed(t.Context(), "owner", headers, f.id); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("a new read while Stop waits: %+v", apiErr)
	}
	read.Release()
	read.Release()
	if _, _, err := read.Finished.Next(t.Context()); !errors.Is(err, errReadReleased) {
		t.Fatalf("an answer after the read was released: %v", err)
	}
	done, cancelDone := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancelDone()
	if !w.Stop(done) {
		t.Fatal("Stop did not join after the read was released")
	}
}

// A worker without the signer runs nothing of a sealed job, since no answer
// of it could be signed. Its claim takes the job and writes its lease, as
// any claim does; after that claim, its pass runs nothing and writes and
// deletes nothing, and the run is refused also where processSealed starts
// it. A finishing after the hard end is refused too, and there the claim's
// write of its lease is the one write.
func TestSealedJobIsNotRunWithoutTheSigner(t *testing.T) {
	signerless := func(t *testing.T, f *sealedFinishFixture) *Service {
		return f.newWorkerConfigured(t, "batch_worker_sealed_off", func(runtime *HeldRuntime) {
			runtime.Sealed = nil
			runtime.Signer = nil
		})
	}
	t.Run("the worker's pass", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := signerless(t, f)
		claimed, generation, ok, err := w.claim(t.Context(), f.name)
		if err != nil || !ok {
			t.Fatalf("the claim: %v %v", ok, err)
		}
		clearStoreActivity(f.store)
		if err := w.process(t.Context(), claimed, generation); !errors.Is(err, errSealedConflict) {
			t.Fatalf("process = %v, want the run refused", err)
		}
		if err := w.processSealed(t.Context(), claimed, claimed.storage, generation); !errors.Is(err, errSealedConflict) {
			t.Fatalf("processSealed = %v, want the run refused", err)
		}
		if calls := f.executor.snapshotCalls(); len(calls) != 0 {
			t.Fatalf("%d items ran", len(calls))
		}
		if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
			t.Fatalf("the pass wrote %q and deleted %q", puts, deletes)
		}
	})
	t.Run("a finishing after the hard end", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := signerless(t, f)
		f.passTo(t, f.end()+5*24*3600, w)
		clearStoreActivity(f.store)
		signatures := f.signatures()
		if _, _, _, err := w.claim(t.Context(), f.name); !errors.Is(err, errSealedConflict) {
			t.Fatalf("the claim = %v, want the finishing refused", err)
		}
		if puts, _, deletes := f.writes(); !slices.Equal(puts, []string{f.name}) || len(deletes) != 0 {
			t.Fatalf("the claim wrote %q and deleted %q", puts, deletes)
		}
		if f.signatures() != signatures || f.has(f.summaryAt) {
			t.Fatal("a summary was signed or written")
		}
	})
}

// The answer to a read of a running job carries a receipt that holds only
// while the instance may use the job's epoch, so the read asks for the
// permission again immediately before the head of the answer is written
// (CheckRead) and before each write of its body (Writer). A permission that
// ends once the receipt is signed refuses the answer before its head, 503
// sealing_key_unavailable with Retry-After 5, and nothing of the body is
// written; one that ends between the head and the body stops the body
// before any of it is written.
func TestSealedReadOfARunningJobAsksThePermissionBeforeItIsSent(t *testing.T) {
	readRunning := func(t *testing.T, f *sealedFinishFixture, w *Service) *SealedRead {
		t.Helper()
		read, apiErr := w.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
		if apiErr != nil || read == nil || read.Running == nil {
			t.Fatalf("the read of a running job: %+v %+v", read, apiErr)
		}
		t.Cleanup(read.Release)
		return read
	}

	t.Run("the permission stands", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		read := readRunning(t, f, w)
		if apiErr := read.CheckRead(); apiErr != nil {
			t.Fatalf("the check before the head: %+v", apiErr)
		}
		var sent bytes.Buffer
		if n, err := read.Writer(&sent).Write(read.Running); err != nil || n != len(read.Running) {
			t.Fatalf("the body: %d %v", n, err)
		}
		f.requireRunningAnswer(t, sent.Bytes(), f.record(t))
	})

	t.Run("the permission ends once the receipt is signed", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		var once sync.Once
		f.signs.setAfterSign(func([]byte) { once.Do(func() { f.clocks.advanceRunning(30 * time.Minute) }) })
		read := readRunning(t, f, w)
		f.signs.setAfterSign(nil)
		if _, err := sealedfmt.CheckHandedOn(read.Running, f.batch, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("the answer's receipt: %v", err)
		}
		if w.storage.protector.usable(heldTestEpoch) == nil {
			t.Fatal("the permission did not end")
		}
		apiErr := read.CheckRead()
		wantAPIError(t, "the check before the head", apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
		if apiErr.RetryAfter != 5 {
			t.Fatalf("Retry-After %d, want 5", apiErr.RetryAfter)
		}
		var sent bytes.Buffer
		if n, err := read.Writer(&sent).Write(read.Running); err == nil || n != 0 || sent.Len() != 0 {
			t.Fatalf("the body was written: %d %v", n, err)
		}
	})

	t.Run("the permission ends between the head and the body", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		read := readRunning(t, f, w)
		if apiErr := read.CheckRead(); apiErr != nil {
			t.Fatalf("the check before the head: %+v", apiErr)
		}
		f.clocks.advanceRunning(30 * time.Minute)
		var sent bytes.Buffer
		n, err := read.Writer(&sent).Write(read.Running)
		if err == nil || n != 0 || sent.Len() != 0 {
			t.Fatalf("the body was written: %d %v", n, err)
		}
		if !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("the body stopped with %v", err)
		}
	})
}

// The checks of a read's answer fail closed: a running job's answer that
// does not carry the operation it was read under is refused before its head
// and nothing of its body is written. A finished read is not asked: its
// answers need no epoch.
func TestSealedReadWithoutItsOperationIsRefused(t *testing.T) {
	running := &SealedRead{Running: []byte(`{"id":"batch_0"}`)}
	apiErr := running.CheckRead()
	wantAPIError(t, "the check before the head", apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
	if apiErr.RetryAfter != 5 {
		t.Fatalf("Retry-After %d, want 5", apiErr.RetryAfter)
	}
	var sent bytes.Buffer
	n, err := running.Writer(&sent).Write(running.Running)
	if err == nil || n != 0 || sent.Len() != 0 {
		t.Fatalf("the body was written: %d %v %q", n, err, sent.String())
	}
	if !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("the body stopped with %v", err)
	}

	finished := &SealedRead{Finished: &SealedFinishedRead{}}
	if apiErr := finished.CheckRead(); apiErr != nil {
		t.Fatalf("a finished read was refused: %+v", apiErr)
	}
	if w := finished.Writer(&sent); w != io.Writer(&sent) {
		t.Fatalf("a finished read is written through %T", w)
	}
}

// A job whose summary exists is finished, whatever else is stored, and a
// holder can finish a job while another instance gives it up. So a read
// with the two headers that finds the job given up, by its lost marker or
// while it opens the active record, looks for the summary once more before
// it answers 410 sealing_key_lost: a summary written after its first look is
// served as a finished job, and a look that fails is 503 batch_unavailable.
// A read without the headers still answers by the marker first.
func TestSealedReadLooksForTheSummaryAgainBeforeALostJob(t *testing.T) {
	// finishToSummary has another worker finish the job up to its summary,
	// and stop before the finished record is written.
	finishToSummary := func(t *testing.T, f *sealedFinishFixture, holder *Service) error {
		f.hooks.setBeforePut(func(name string) error {
			if name == terminalJobName(f.id) {
				return errFinishStop
			}
			return nil
		})
		defer f.hooks.setBeforePut(nil)
		if err := f.work(t, holder); !errors.Is(err, errFinishStop) {
			return fmt.Errorf("the holder did not stop before the finished record: %v", err)
		}
		if !f.has(f.summaryAt) || !f.has(f.name) || f.has(terminalJobName(f.id)) {
			return errors.New("the holder did not stop after the summary")
		}
		return nil
	}
	requireServed := func(t *testing.T, f *sealedFinishFixture, read *SealedRead) {
		t.Helper()
		if read == nil || read.Finished == nil || read.Running != nil {
			t.Fatalf("the read is %+v", read)
		}
		whole, err := readSealedWhole(t, read.Finished)
		read.Release()
		if err != nil {
			t.Fatalf("the finished read: %v", err)
		}
		summary, answers, err := sealedfmt.ReadResponseParts(whole)
		if stored, _ := f.data(t, f.summaryAt); err != nil || !bytes.Equal(summary, stored) {
			t.Fatalf("the read's summary is not the stored one: %v", err)
		}
		opened, err := sealedfmt.CheckFinished(summary, answers, f.batch, heldTestEpoch, f.resultKey, f.sealed.signingPublicKey())
		if err != nil || len(opened) != int(f.batch.Header.Count) {
			t.Fatalf("the client's checks refuse the finished job: %v", err)
		}
	}

	t.Run("a marker that lands after the summary was looked for", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		reader := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		holder := f.newWorker(t, "batch_worker_sealed_2")
		var once atomic.Bool
		var raced error
		f.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if name != lostMarkerName(f.id) || !once.CompareAndSwap(false, true) {
				return nil
			}
			raced = finishToSummary(t, f, holder)
			putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
			return nil
		})
		read, apiErr := reader.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
		f.hooks.clearHooks()
		if raced != nil || !once.Load() {
			t.Fatalf("the holder's finish while the marker was looked for: %v %v", once.Load(), raced)
		}
		if apiErr != nil {
			t.Fatalf("the read: %+v", apiErr)
		}
		requireServed(t, f, read)
		_, apiErr = reader.PrepareGet(t.Context(), "owner", f.id)
		wantAPIError(t, "the read without the headers", apiErr, http.StatusGone, "sealing_key_lost")
	})

	for _, made := range []bool{true, false} {
		name := "a marker made while the active record is opened"
		if !made {
			name = "a marker found while the active record is opened"
		}
		t.Run(name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			reader := f.newCreateOffWorker(t, "batch_worker_sealed_off")
			holder := f.newWorker(t, "batch_worker_sealed_2")
			var once atomic.Bool
			var raced error
			f.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name != f.name || !once.CompareAndSwap(false, true) {
					return nil
				}
				raced = finishToSummary(t, f, holder)
				// The reader stops here for hours, and no instance holds the
				// epoch any more: opening the record judges it lost.
				f.keys.setUsable(heldTestEpoch, false)
				f.store.advance(3 * time.Hour)
				f.clocks.advanceRunning(3 * time.Hour)
				if !made {
					putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
				}
				return nil
			})
			read, apiErr := reader.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
			f.hooks.clearHooks()
			if raced != nil || !once.Load() {
				t.Fatalf("the holder's finish while the record was read: %v %v", once.Load(), raced)
			}
			if apiErr != nil {
				t.Fatalf("the read: %+v", apiErr)
			}
			if look, err := lookForMarker(t.Context(), f.store, f.id); err != nil || !look.givenUp() {
				t.Fatalf("the marker: %+v %v", look, err)
			}
			requireServed(t, f, read)
		})
	}

	for _, fails := range []bool{false, true} {
		name := "no summary at the second look"
		if fails {
			name = "the second look fails"
		}
		t.Run(name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			reader := f.newCreateOffWorker(t, "batch_worker_sealed_off")
			putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
			var looks atomic.Int64
			f.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name == f.summaryAt && looks.Add(1) == 2 && fails {
					return errors.New("the store did not answer")
				}
				return nil
			})
			read, apiErr := reader.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
			f.hooks.clearHooks()
			if read != nil {
				t.Fatal("a read was made")
			}
			if looks.Load() != 2 {
				t.Fatalf("the summary was looked for %d times", looks.Load())
			}
			if fails {
				wantAPIError(t, "a second look that fails", apiErr, http.StatusServiceUnavailable, "batch_unavailable")
			} else {
				wantAPIError(t, "a job given up without a summary", apiErr, http.StatusGone, "sealing_key_lost")
			}
		})
	}
}

// Once a job is known to be sealed, no line of a worker's paths carries the
// text of an error, since a store's error can carry the body of the store's
// answer. The claim's two sealed branches (the expired decision and the
// finish of a job found marked), the claim's own write of the lease and a
// failed renewal of the run's lease write the fixed text of a sealed job,
// which names only a class; the store's error stays the cause, for
// errors.Is. So do the reads of a claim from the moment the record it read
// says that the job is sealed: the read of its manifest, before anything of
// the job is verified, the look for the job's lost marker, once its record
// and its manifest are, and a read later in the claim.
func TestSealedWorkerLinesCarryNoErrorText(t *testing.T) {
	const words = "words-of-the-stores-answer"
	storeErr := gcsStatusError("put", &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(words))})
	if !strings.Contains(storeErr.Error(), words) {
		t.Fatalf("the store's error %q does not carry its answer", storeErr)
	}
	const fixed = "batch: the sealed job stopped: storage"
	requireNoWords := func(t *testing.T, f *sealedFinishFixture) {
		t.Helper()
		for _, line := range f.logLines() {
			if strings.Contains(line, words) {
				t.Fatalf("a line carries the store's answer: %q", line)
			}
		}
	}
	turn := int64((2*time.Minute + time.Second) / time.Second)

	t.Run("the claim's two sealed branches", func(t *testing.T) {
		f := newSealedFinishFixture(t, 1)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		f.passTo(t, f.end()+sealedFinishGraceSeconds, w)
		f.hooks.setBeforePut(func(name string) error {
			if strings.Contains(name, "/answers/") {
				return storeErr
			}
			return nil
		})
		want := fmt.Sprintf("batch.claim_failed object=%q err=%q", f.name, fixed)
		// The first turn decides that the job expired, writes the mark, and
		// stops at the error answer.
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		if record := f.record(t); record.Status != StatusExpired {
			t.Fatalf("the record is at %s", record.Status)
		}
		if lines := f.linesWith("batch.claim_failed "); len(lines) != 1 || lines[0] != want {
			t.Fatalf("claim_failed lines %q, want one %q", lines, want)
		}
		// The next turn finds the job marked expired, finishes it from there,
		// and stops at the same answer.
		f.passTo(t, f.now()+turn, w)
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		if lines := f.linesWith("batch.claim_failed "); len(lines) != 2 || lines[1] != want {
			t.Fatalf("claim_failed lines %q, want two %q", lines, want)
		}
		f.passTo(t, f.now()+turn, w)
		_, _, _, err := w.claim(t.Context(), f.name)
		f.hooks.clearHooks()
		if err == nil || err.Error() != fixed || !errors.Is(err, storeErr) {
			t.Fatalf("the claim = %v", err)
		}
		requireNoWords(t, f)
	})

	t.Run("the claim's write of the lease", func(t *testing.T) {
		f := newSealedFinishFixture(t, 1)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		f.hooks.setBeforePut(func(name string) error {
			if name == f.name {
				return storeErr
			}
			return nil
		})
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		f.hooks.clearHooks()
		want := fmt.Sprintf("batch.claim_failed object=%q err=%q", f.name, fixed)
		if lines := f.linesWith("batch.claim_failed "); len(lines) != 1 || lines[0] != want {
			t.Fatalf("claim_failed lines %q, want one %q", lines, want)
		}
		requireNoWords(t, f)
	})

	t.Run("a failed renewal of the run's lease", func(t *testing.T) {
		f := newSealedFinishFixture(t, 1)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		started := make(chan struct{})
		start := sync.OnceFunc(func() { close(started) })
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-started:
				return nil
			}
		}
		var running atomic.Bool
		f.hooks.setBeforePut(func(name string) error {
			if name == f.name && running.Load() {
				return storeErr
			}
			return nil
		})
		f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
			running.Store(true)
			start()
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Second):
			}
			running.Store(false)
			return 0, "", nil, ctx.Err()
		}
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		f.hooks.clearHooks()
		want := fmt.Sprintf("batch.lease_renewal_failed id=%q err=%q", f.id, fixed)
		if lines := f.linesWith("batch.lease_renewal_failed "); len(lines) != 1 || lines[0] != want {
			t.Fatalf("lease_renewal_failed lines %q, want one %q", lines, want)
		}
		requireNoWords(t, f)
	})

	// A read that fails carries the store's answer as a write's error does.
	readErr := gcsStatusError("get", &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(words))})
	if !strings.Contains(readErr.Error(), words) {
		t.Fatalf("the store's error %q does not carry its answer", readErr)
	}
	for _, c := range []struct {
		name string
		// ready readies the job for the worker and returns which of the
		// worker's reads fail.
		ready func(t *testing.T, f *sealedFinishFixture, w *Service) func(name string) bool
	}{
		{"the claim's look for the lost marker", func(t *testing.T, f *sealedFinishFixture, w *Service) func(string) bool {
			return func(name string) bool { return name == lostMarkerName(f.id) }
		}},
		{"the claim's read of the manifest", func(t *testing.T, f *sealedFinishFixture, w *Service) func(string) bool {
			return func(name string) bool { return name == f.manifestName }
		}},
		{"a read later in the claim", func(t *testing.T, f *sealedFinishFixture, w *Service) func(string) bool {
			// Past the job's deadline the claim writes its lease and
			// finishes the job as an expiry does; the reads after that
			// write fail.
			f.passTo(t, f.end()+sealedFinishGraceSeconds, w)
			var leased atomic.Bool
			f.hooks.setAfterPut(func(name string) error {
				if name == f.name {
					leased.Store(true)
				}
				return nil
			})
			return func(name string) bool {
				return leased.Load() && name != f.name && name != f.manifestName && name != lostMarkerName(f.id)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 1)
			w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
			failing := c.ready(t, f, w)
			var failed atomic.Pointer[string]
			f.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if failing(name) {
					failed.CompareAndSwap(nil, &name)
					return readErr
				}
				return nil
			})
			if err := w.runAvailable(t.Context()); err != nil {
				t.Fatalf("the worker's loop: %v", err)
			}
			if failed.Load() == nil {
				t.Fatal("no read failed")
			}
			t.Logf("the read that failed: %s", *failed.Load())
			want := fmt.Sprintf("batch.claim_failed object=%q err=%q", f.name, fixed)
			if lines := f.linesWith("batch.claim_failed "); len(lines) != 1 || lines[0] != want {
				t.Fatalf("claim_failed lines %q, want one %q", lines, want)
			}
			_, _, _, err := w.claim(t.Context(), f.name)
			f.hooks.clearHooks()
			if err == nil || err.Error() != fixed || !errors.Is(err, readErr) {
				t.Fatalf("the claim = %v", err)
			}
			requireNoWords(t, f)
		})
	}
}

// stopAfterTheExpiredMark has the fixture's own worker take its one-item
// job 45 seconds past the hard end: the worker decides that the job
// expired, writes the mark into the active record, and stops at its first
// error answer. The job is left with the mark, no answer and no summary,
// and with the worker's lease, which its claim wrote and which runs for
// two minutes more on the service clock.
func (f *sealedFinishFixture) stopAfterTheExpiredMark(t *testing.T) {
	t.Helper()
	f.passTo(t, f.end()+sealedFinishGraceSeconds)
	var once atomic.Bool
	f.hooks.setBeforePut(func(name string) error {
		if name == f.answerAt[0] && once.CompareAndSwap(false, true) {
			return errFinishStop
		}
		return nil
	})
	err := f.work(t, f.service)
	f.hooks.clearHooks()
	if !errors.Is(err, errFinishStop) {
		t.Fatalf("the worker did not stop at its first error answer: %v", err)
	}
	if record := f.record(t); record.Status != StatusExpired {
		t.Fatalf("the record is at %s", record.Status)
	}
	if f.has(f.answerAt[0]) || f.has(f.summaryAt) || f.has(terminalJobName(f.id)) {
		t.Fatal("the worker went on past its first error answer")
	}
}

// The expired mark that the finisher writes into the active record before
// its error answers does not finish the job: until the summary exists, a
// read with the two headers shows the job as finalizing, with no
// finalized_at, and a receipt that the client's check accepts.
func TestSealedReadShowsTheExpiredMarkAsFinalizing(t *testing.T) {
	f := newSealedFinishFixture(t, 1)
	f.stopAfterTheExpiredMark(t)
	record := f.record(t)
	reader := f.newCreateOffWorker(t, "batch_worker_sealed_off")
	body := readSealedRunning(t, reader, "owner", sealedReadHeadersOf(f.batch), f.id)
	if _, err := sealedfmt.CheckHandedOn(body, f.batch, f.sealed.signingPublicKey()); err != nil {
		t.Fatalf("the client's check refuses the answer: %v", err)
	}
	var got Batch
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFinalizing || string(members["finalized_at"]) != "null" || got.RequestCounts != record.RequestCounts {
		t.Fatalf("the answer is %s", body)
	}
}

// The record path of a read with the two headers asks for the permission
// when it binds the read, apart from what opening the record asked before:
// a permission that ends once the record's MAC is checked refuses the read
// with the 503 sealing_key_unavailable of storage, Retry-After 30, before
// anything is signed, on a finished record as on an active one. The path
// that finds the summary needs no key: a finished job is served whatever the
// permission says, also when only the look after the refusal finds its
// summary.
func TestSealedReadBindsTheRecordPathToThePermission(t *testing.T) {
	endAtTheRecordMAC := func(f *sealedFinishFixture) {
		var once atomic.Bool
		f.keys.onMAC = func() {
			if once.CompareAndSwap(false, true) {
				f.clocks.advanceRunning(30 * time.Minute)
			}
		}
	}

	t.Run("a finished record", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		if !f.has(terminalJobName(f.id)) || f.has(f.name) {
			t.Fatal("the job is not finished")
		}
		// hidden is how many looks for the summary find none.
		for _, hidden := range []int64{2, 1} {
			var looks atomic.Int64
			f.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name == f.summaryAt && looks.Add(1) <= hidden {
					return ErrNotFound
				}
				return nil
			})
			endAtTheRecordMAC(f)
			signed := f.signatures()
			read, apiErr := w.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
			f.keys.onMAC = nil
			f.hooks.clearHooks()
			if looks.Load() != 2 || f.signatures() != signed {
				t.Fatalf("%d looks for the summary, %d signatures", looks.Load(), f.signatures()-signed)
			}
			if hidden == 1 {
				if apiErr != nil || read == nil || read.Finished == nil {
					t.Fatalf("the look after the refusal found the summary: %+v", apiErr)
				}
				if body, err := readSealedWhole(t, read.Finished); err != nil || len(body) == 0 {
					t.Fatalf("the finished read: %v", err)
				}
				read.Release()
				continue
			}
			if read != nil {
				t.Fatal("a read was made")
			}
			wantAPIError(t, "the permission ended at the record", apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
			if apiErr.RetryAfter != 30 {
				t.Fatalf("Retry-After %d", apiErr.RetryAfter)
			}
			// The permission is written again for the next read.
			w.storage.marks.writeAll(t.Context())
		}
	})

	t.Run("an active record", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		endAtTheRecordMAC(f)
		signed := f.signatures()
		read, apiErr := w.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(f.batch), f.id)
		f.keys.onMAC = nil
		if read != nil {
			t.Fatal("a read was made")
		}
		wantAPIError(t, "the permission ended at the record", apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
		if apiErr.RetryAfter != 30 || f.signatures() != signed {
			t.Fatalf("Retry-After %d, %d signatures", apiErr.RetryAfter, f.signatures()-signed)
		}
	})

	t.Run("the summary found first", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
		if err := w.runAvailable(t.Context()); err != nil {
			t.Fatalf("the worker's loop: %v", err)
		}
		f.clocks.advanceRunning(30 * time.Minute)
		f.keys.setUsable(heldTestEpoch, false)
		if w.storage.protector.usable(heldTestEpoch) == nil {
			t.Fatal("the epoch is still usable")
		}
		whole := readSealedFinished(t, w, "owner", sealedReadHeadersOf(f.batch), f.id)
		summary, answers, err := sealedfmt.ReadResponseParts(whole)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sealedfmt.CheckFinished(summary, answers, f.batch, heldTestEpoch, f.resultKey, f.sealed.signingPublicKey()); err != nil {
			t.Fatalf("the client's checks refuse the finished job: %v", err)
		}
	})
}

// The deadline can pass between the claim and the worker's pass: the claim
// took the job a second before it, and the pass begins at it. The pass
// still takes the job to the sealed run, which stops at once, runs no item
// and writes its reason by its fixed word; what the pass returns is written
// out by the fixed text of a sealed job, with the deadline as its cause.
func TestProcessTakesASealedJobAtItsDeadlineToTheSealedRun(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
	// The claim reads the deadline on the service clock, which reads ahead
	// of the custody clock that passTo is given.
	f.passTo(t, f.deadline()-1-int64(sealedServiceAhead/time.Second), w)
	claimed, generation, ok, err := w.claim(t.Context(), f.name)
	if err != nil || !ok || !sealedManagedJob(claimed) || claimed.Status != StatusInProgress {
		t.Fatalf("the claim a second before the deadline: %v %v %s", ok, err, claimed.Status)
	}
	f.passTo(t, f.now()+1, w)
	f.clearLogs()
	err = w.process(t.Context(), claimed, generation)
	if err == nil || err.Error() != "batch: the sealed job stopped: storage" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("process = %v", err)
	}
	want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=storage", f.id)
	if lines := f.linesWith("batch.sealed_run_failed "); len(lines) != 1 || lines[0] != want {
		t.Fatalf("sealed_run_failed lines %q, want one %q", lines, want)
	}
	if calls := f.executor.snapshotCalls(); len(calls) != 0 {
		t.Fatalf("%d items ran", len(calls))
	}
}
