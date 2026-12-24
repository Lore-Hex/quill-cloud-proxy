package batch

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The reads of a sealed Pool job (docs/design/sealed-pool-orders.md,
// "Reading"): in every state before its end, and after it from the summary and
// exactly the answers that the summary names.

// finishedSealedPoolJob is a sealed Pool job whose summary and answers are
// stored as finishing leaves them.
type finishedSealedPoolJob struct {
	batch     sealedfmt.Batch
	resultKey hpke.PrivateKey
	summary   []byte
	endedAt   int64
	// runs, names and returned are, for each item, the run whose answer
	// counts, that answer's name and the answer as a read returns it.
	runs     []string
	names    []string
	returned [][]byte
}

// plantFinishedSealedPoolJob stores the signed summary of a job of the bearer
// "owner" with this list of answers, and the answers that the list names. The
// job was finished half an hour after its hard end, so that its two times
// differ.
func plantFinishedSealedPoolJob(t *testing.T, f *sealedFixture, count int, kept []sealedfmt.Kept, status string) finishedSealedPoolJob {
	t.Helper()
	requests := make([][]byte, count)
	for i := range requests {
		requests[i] = []byte(`{"custom_id":"item","body":{"messages":[]}}`)
	}
	_, batchInfo, resultKey := makePoolSealedCreate(t, f.sealed, "/v1/chat/completions", sealedPoolTestModel, sealedPoolTestBlock, requests)
	now := f.clocks.clocks().Custody().Unix()
	j := finishedSealedPoolJob{
		batch: batchInfo, resultKey: resultKey, endedAt: now - 3600,
		runs: make([]string, count), names: make([]string, count), returned: make([][]byte, count),
	}
	for _, entry := range kept {
		ranges, err := sealedfmt.ParseKeptItems(entry.Items)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range ranges {
			for index := r.First; index <= r.Last && index < int64(count); index++ {
				j.runs[index] = entry.Run
				j.names[index], j.returned[index] = j.putAnswer(t, f, index, entry.Run)
			}
		}
	}
	summary, err := sealedfmt.MakeSummary(sealedfmt.Summary{
		BatchID: batchInfo.ID, HeaderHash: batchInfo.HeaderHash, Epoch: heldTestEpoch,
		Status: status, Count: int64(count), Completed: int64(count),
		CreatedAt: now - 7200, FinalizedAt: now - 1800, EndedAt: j.endedAt, Kept: kept,
	}, f.signSealed)
	if err != nil {
		t.Fatal(err)
	}
	j.summary = summary
	putUnseen(f.store, summaryNameOf(t, batchInfo.ID), summary)
	clearStoreActivity(f.store)
	return j
}

func (f *sealedFixture) signSealed(message []byte) ([]byte, error) {
	return f.sealed.Sign(heldTestEpoch, lastingUntil, message)
}

// answer is the signed answer of item index by run, as it is stored and as a
// read returns it. The state beside it is a well-formed artifact that a read
// never opens.
func (j finishedSealedPoolJob) answer(t *testing.T, f *sealedFixture, index int64, run string) (stored, returned []byte) {
	t.Helper()
	h := j.batch.Header
	plain := fmt.Appendf(nil, `{"item":%d,"run":%q}`, index, run)
	answer, err := sealedfmt.SealAnswer(h.ResultSuite, h.ResultKey, j.batch.ID, j.batch.HeaderHash, index, h.Count, run, plain, f.signSealed)
	if err != nil {
		t.Fatal(err)
	}
	if stored, err = answer.EncodeStored(format3.Artifact{Epoch: heldTestEpoch, Ciphertext: make([]byte, format3.TagSize+8)}); err != nil {
		t.Fatal(err)
	}
	if returned, err = sealedfmt.ReturnedAnswer(stored); err != nil {
		t.Fatal(err)
	}
	return stored, returned
}

// putAnswer stores that answer, and returns its name and its returned form.
func (j finishedSealedPoolJob) putAnswer(t *testing.T, f *sealedFixture, index int64, run string) (string, []byte) {
	t.Helper()
	stored, returned := j.answer(t, f, index, run)
	name, err := sealedfmt.AnswerName(j.batch.ID, index, run)
	if err != nil {
		t.Fatal(err)
	}
	putUnseen(f.store, name, stored)
	return name, returned
}

// requireVerified makes the client's checks of a finished read's whole body,
// and looks at every answer.
func (j finishedSealedPoolJob) requireVerified(t *testing.T, f *sealedFixture, whole []byte) {
	t.Helper()
	summary, answers, err := sealedfmt.ReadResponseParts(whole)
	if err != nil || !bytes.Equal(summary, j.summary) {
		t.Fatalf("a client reads %s: %v", whole, err)
	}
	opened, err := sealedfmt.CheckFinished(summary, answers, j.batch, heldTestEpoch, j.resultKey, f.sealed.signingPublicKey())
	if err != nil || len(opened) != len(j.runs) {
		t.Fatalf("the client's checks: %d answers, %v", len(opened), err)
	}
	for i, answer := range opened {
		if want := fmt.Sprintf(`{"item":%d,"run":%q}`, i, j.runs[i]); answer.Index != int64(i) || answer.Run != j.runs[i] || string(answer.Plaintext) != want {
			t.Fatalf("answer %d = item %d of run %s, %s", i, answer.Index, answer.Run, answer.Plaintext)
		}
	}
}

// threeRuns is a list of answers of three runs for five items, whose order is
// not that of the items.
func threeRuns() []sealedfmt.Kept {
	return []sealedfmt.Kept{{Run: "12-1", Items: "0,3"}, {Run: "7-2", Items: "1-2"}, {Run: "12-3", Items: "4"}}
}

// A finished job is read as its summary and, in the order of the items, the
// answers that the summary names, exactly as they are stored. An answer of
// another run is never fetched, though it stands beside them, and nothing is
// listed.
func TestSealedPoolFinishedReadServesTheListedAnswers(t *testing.T) {
	for _, status := range []string{sealedfmt.StatusCompleted, sealedfmt.StatusExpired, sealedfmt.StatusFailed} {
		t.Run(status, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedPoolJob(t, f, 5, threeRuns(), status)
			id := job.batch.ID
			for index, run := range map[int64]string{0: "7-2", 1: "12-1", 2: "1-1", 3: "12-3", 4: "12-1"} {
				job.putAnswer(t, f, index, run)
			}
			clearStoreActivity(f.store)

			whole := readSealedFinished(t, f.service, "owner", sealedReadHeadersOf(job.batch), id)
			if head := `{"id":"` + id + `","status":"` + status + `","sealed":true,"final":{`; !bytes.HasPrefix(whole, []byte(head)) {
				t.Fatalf("the read is %s\nwant %s...", whole, head)
			}
			want, err := sealedfmt.ReadResponse(id, status, job.summary, job.returned)
			if err != nil || !bytes.Equal(whole, want) {
				t.Fatalf("the read is\n%s\nwant\n%s, %v", whole, want, err)
			}
			job.requireVerified(t, f, whole)
			gets := append([]string{summaryNameOf(t, id)}, job.names...)
			if got := storeGets(f.store); !slices.Equal(got, gets) || len(storeLists(f.store))+len(f.store.puts)+len(f.store.deletes) != 0 {
				t.Fatalf("the read got %q and listed %q, want %q alone", got, storeLists(f.store), gets)
			}
			if want := "trustedrouter-batches/v1/auction/artifacts/" + id + "/"; !strings.HasPrefix(job.names[0], want) {
				t.Fatalf("an answer's name is %s, want one under %s", job.names[0], want)
			}
		})
	}
}

// Before the first byte is sent, the summary's list is checked: it has to name
// one answer for every item that the header counts, and no other. Nothing of
// the job is sent otherwise, and none of its answers is fetched.
func TestSealedPoolFinishedReadChecksTheListFirst(t *testing.T) {
	for name, kept := range map[string][]sealedfmt.Kept{
		"the first item is missing":            {{Run: "5-1", Items: "1-2"}},
		"an item in the middle is missing":     {{Run: "5-1", Items: "0,2"}},
		"the last item is missing":             {{Run: "5-1", Items: "0"}, {Run: "9-1", Items: "1"}},
		"an item twice":                        {{Run: "5-1", Items: "0-2"}, {Run: "9-1", Items: "1"}},
		"an item that there is not":            {{Run: "5-1", Items: "0-3"}},
		"an item that there is not, by itself": {{Run: "5-1", Items: "0-2"}, {Run: "9-1", Items: "9"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedPoolJob(t, f, 3, kept, sealedfmt.StatusCompleted)
			read, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(job.batch), job.batch.ID)
			if read != nil {
				t.Fatal("a read was made")
			}
			wantAPIError(t, name, apiErr, http.StatusServiceUnavailable, "batch_unavailable")
			if gets := storeGets(f.store); !slices.Equal(gets, []string{summaryNameOf(t, job.batch.ID)}) {
				t.Fatalf("the read got %q", gets)
			}
		})
	}
}

// What the list has to cover is the header's count, not the summary's own. A
// summary that counts other items than the header, with a list that is right
// for that count, is not served either.
func TestSealedPoolFinishedReadCountsTheHeadersItems(t *testing.T) {
	for count, items := range map[int64]string{2: "0-1", 4: "0-3"} {
		f := newSealedFixture(t)
		job := plantFinishedSealedPoolJob(t, f, 3, []sealedfmt.Kept{{Run: "5-1", Items: "0-2"}}, sealedfmt.StatusCompleted)
		summary, err := sealedfmt.ParseSummary(job.summary)
		if err != nil {
			t.Fatal(err)
		}
		summary.Count, summary.Completed, summary.Kept = count, count, []sealedfmt.Kept{{Run: "5-1", Items: items}}
		other, err := sealedfmt.MakeSummary(summary, f.signSealed)
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, summaryNameOf(t, job.batch.ID), other)
		read, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(job.batch), job.batch.ID)
		if read != nil {
			t.Fatalf("a read was made of a summary that counts %d of 3 items", count)
		}
		wantAPIError(t, fmt.Sprintf("a summary that counts %d of 3 items", count), apiErr, http.StatusServiceUnavailable, "batch_unavailable")
		if gets := storeGets(f.store); !slices.Equal(gets, []string{summaryNameOf(t, job.batch.ID)}) {
			t.Fatalf("the read got %q", gets)
		}
	}
}

// An answer that is missing or is not the one that the summary names for its
// item ends the read where it stands: the answers before it were handed on,
// nothing after it is fetched, and the response is never closed as a whole one.
func TestSealedPoolFinishedReadStopsAtAnAnswerItCannotHandOn(t *testing.T) {
	kept := []sealedfmt.Kept{{Run: "5-1", Items: "0,2"}, {Run: "9-1", Items: "1"}}
	set := func(f *sealedFixture, name string, data []byte) {
		f.store.mu.Lock()
		defer f.store.mu.Unlock()
		if data == nil {
			delete(f.store.objects, name)
			return
		}
		object := f.store.objects[name]
		object.data = data
		f.store.objects[name] = object
	}
	storedAnswer := func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob, index int64, run string) []byte {
		stored, _ := job.answer(t, f, index, run)
		return stored
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob)
		want   error
	}{
		"it is missing": {func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob) {
			set(f, job.names[1], nil)
		}, errSealedAnswer},
		"it is missing, and another run's stands": {func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob) {
			set(f, job.names[1], nil)
			job.putAnswer(t, f, 1, "5-1")
		}, errSealedAnswer},
		"another run's answer of the item": {func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob) {
			set(f, job.names[1], storedAnswer(t, f, job, 1, "5-1"))
		}, errSealedAnswer},
		"the run's answer of another item": {func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob) {
			set(f, job.names[1], storedAnswer(t, f, job, 2, "9-1"))
		}, errSealedAnswer},
		"an answer without a run": {func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob) {
			parsed, state, err := sealedfmt.ParseStoredAnswer(storedAnswer(t, f, job, 1, "9-1"))
			if err != nil {
				t.Fatal(err)
			}
			parsed.Run = ""
			data, err := parsed.EncodeStored(state)
			if err != nil {
				t.Fatal(err)
			}
			set(f, job.names[1], data)
		}, errSealedAnswer},
		"it is not as it is stored": {func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob) {
			set(f, job.names[1], job.returned[1])
		}, errSealedAnswer},
		"the store fails": {func(t *testing.T, f *sealedFixture, job finishedSealedPoolJob) {
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == job.names[1] {
					return errStoreDown
				}
				return nil
			}
		}, errStoreDown},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedPoolJob(t, f, 3, kept, sealedfmt.StatusCompleted)
			tc.change(t, f, job)
			clearStoreActivity(f.store)
			read, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(job.batch), job.batch.ID)
			if apiErr != nil || read == nil || read.Finished == nil {
				t.Fatalf("the read was not prepared: %+v", apiErr)
			}
			defer read.Release()
			if first, ok, err := read.Finished.Next(t.Context()); err != nil || !ok || !bytes.Equal(first, job.returned[0]) {
				t.Fatalf("the first answer: %v %v", ok, err)
			}
			if second, ok, err := read.Finished.Next(t.Context()); !errors.Is(err, tc.want) || ok || second != nil {
				t.Fatalf("the second answer: %s %v %v, want %v", second, ok, err, tc.want)
			}
			want := []string{summaryNameOf(t, job.batch.ID), job.names[0], job.names[1]}
			if gets := storeGets(f.store); !slices.Equal(gets, want) {
				t.Fatalf("the read got %q, want %q", gets, want)
			}
		})
	}
}

// A finished Pool job is served until 25 days after its summary's ended_at,
// strictly, on a gateway that has its epoch and on one that has not, with the
// Pool's clients and without: from then on its owner is told that it expired,
// and everybody else that there is no such batch. A managed job that ended at
// the same time keeps its 28 days.
func TestSealedPoolReadServes25Days(t *testing.T) {
	const day = 24 * time.Hour
	for _, gateway := range []string{"with the epoch and the Pool", "without the create's keys", "without the epoch", "without custody"} {
		t.Run(gateway, func(t *testing.T) {
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: gateway == "without the create's keys", noHeld: gateway == "without custody"})
			if gateway == "with the epoch and the Pool" {
				withThePool(t, f, "accept")
			}
			job := plantFinishedSealedPoolJob(t, f, 5, threeRuns(), sealedfmt.StatusCompleted)
			managed := plantFinishedSealedJob(t, f, 2)
			if managed.endedAt != job.endedAt {
				t.Fatal("the two jobs did not end together")
			}
			if gateway == "without the epoch" {
				f.keys.setUsable(heldTestEpoch, false)
				f.clocks.advanceRunning(heldPermissionFor + time.Hour)
			}
			ended := time.Unix(job.endedAt, 0)
			setClock := func(at time.Time) {
				if gateway == "without custody" {
					f.service.now = func() time.Time { return at }
					return
				}
				f.clocks.advanceCustody(at.Sub(f.clocks.clocks().Custody()))
			}
			headers := sealedReadHeadersOf(job.batch)
			serves := func(what string) {
				t.Helper()
				job.requireVerified(t, f, readSealedFinished(t, f.service, "owner", headers, job.batch.ID))
				if _, apiErr := f.service.ReadSealed(t.Context(), "other", headers, job.batch.ID); apiErr == nil || *apiErr != *unknownBatchAPIError() {
					t.Fatalf("%s: another caller's read = %+v", what, apiErr)
				}
			}
			expired := func(what string) {
				t.Helper()
				clearStoreActivity(f.store)
				read, apiErr := f.service.ReadSealed(t.Context(), "owner", headers, job.batch.ID)
				if read != nil {
					t.Fatalf("%s: a read was made", what)
				}
				wantAPIError(t, what, apiErr, http.StatusGone, "batch_expired")
				if gets := storeGets(f.store); !slices.Equal(gets, []string{summaryNameOf(t, job.batch.ID)}) {
					t.Fatalf("%s: the read got %q", what, gets)
				}
				if _, apiErr := f.service.ReadSealed(t.Context(), "other", headers, job.batch.ID); apiErr == nil || *apiErr != *unknownBatchAPIError() {
					t.Fatalf("%s: another caller's read = %+v", what, apiErr)
				}
			}
			serves("half an hour after the job was finished")
			setClock(ended.Add(25*day - time.Second))
			serves("one second before")

			// The time is looked at when a read is let in: one that was goes on.
			late, apiErr := f.service.ReadSealed(t.Context(), "owner", headers, job.batch.ID)
			if apiErr != nil {
				t.Fatalf("one second before: %+v", apiErr)
			}
			setClock(ended.Add(25 * day))
			expired("at 25 days")
			whole, err := readSealedWhole(t, late.Finished)
			late.Release()
			if err != nil {
				t.Fatalf("a read that was let in before: %v", err)
			}
			job.requireVerified(t, f, whole)
			setClock(ended.Add(25*day + time.Second))
			expired("one second after")
			// The job was finished half an hour after its hard end, and is not
			// served longer for it.
			setClock(ended.Add(25*day + 30*time.Minute))
			expired("25 days after it was finished")

			readSealedFinished(t, f.service, "owner", managed.readHeaders(), managed.batch.ID)
			setClock(ended.Add(28*day - time.Second))
			readSealedFinished(t, f.service, "owner", managed.readHeaders(), managed.batch.ID)
			setClock(ended.Add(28 * day))
			_, apiErr = f.service.ReadSealed(t.Context(), "owner", managed.readHeaders(), managed.batch.ID)
			wantAPIError(t, "a managed job at 28 days", apiErr, http.StatusGone, "batch_expired")
		})
	}
}

// Before its end a sealed Pool job is read with the two headers as its record
// shows it, in every state: an ordinary Pool job's batch object, without
// results, and with a receipt that is signed for this answer. It is what a
// repeated create is answered. Without the headers the owner is told to send
// them, and any other caller that there is no such batch.
func TestSealedPoolReadBeforeTheEnd(t *testing.T) {
	for _, tc := range sealedPoolStates() {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "accept")
			body, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			id := batchInfo.ID
			if answer := f.service.CreateSealedAnswer(t.Context(), "owner", body); answer.Err != nil || answer.Status != http.StatusAccepted {
				t.Fatalf("answer = %d %s", answer.Status, errorJSON(t, answer.Err))
			}
			aj := loadStoredSealedPoolJob(t, f.sealedFixture, id)
			if tc.change != nil {
				tc.change(&aj)
			}
			name := auctionActiveJobName(id)
			if tc.finished {
				f.store.mu.Lock()
				delete(f.store.objects, name)
				f.store.mu.Unlock()
				name = auctionTerminalJobName(id)
			}
			putSealedPoolRecord(t, f.sealedFixture, aj.storage.job, name, aj)
			headers := sealedReadHeadersOf(batchInfo)

			_, apiErr := f.service.PrepareGet(t.Context(), "owner", id)
			wantAPIError(t, "the owner's read without the headers", apiErr, http.StatusBadRequest, "sealed_header_required")
			for _, c := range []struct {
				what string
				read func() *APIError
			}{
				{"without the headers", func() *APIError { _, apiErr := f.service.PrepareGet(t.Context(), "other", id); return apiErr }},
				{"with them", func() *APIError { _, apiErr := f.service.ReadSealed(t.Context(), "other", headers, id); return apiErr }},
			} {
				if apiErr := c.read(); apiErr == nil || *apiErr != *unknownBatchAPIError() {
					t.Fatalf("another caller's read %s = %+v", c.what, apiErr)
				}
			}
			clearStoreActivity(f.store)
			f.clearLogs()
			if tc.finished {
				// A finished record means a summary. Without one nothing is served.
				_, apiErr := f.service.ReadSealed(t.Context(), "owner", headers, id)
				wantAPIError(t, "a finished record without a summary", apiErr, http.StatusServiceUnavailable, "batch_unavailable")
				return
			}

			read := readSealedRunning(t, f.service, "owner", headers, id)
			shown, _ := answeredBatch(t, f.sealedFixture, read, batchInfo)
			if shown.Status != tc.status || shown.RequestCounts != tc.counts || shown.FinalizedAt != nil || shown.Results != nil || shown.Error != nil ||
				shown.CompletionWindow != "2h" || shown.Pool == nil || shown.Pool.OrderID != strings.TrimPrefix(id, "batch_") {
				t.Fatalf("the read is %s", read)
			}
			wantGets := []string{summaryNameOf(t, id), auctionActiveJobName(id), auctionManifestObjectName(id)}
			for _, name := range storeGets(f.store) {
				if !slices.Contains(wantGets, name) && !strings.Contains(name, "/lost/") {
					t.Fatalf("the read got %q", storeGets(f.store))
				}
			}
			if len(storeLists(f.store))+len(f.store.puts)+len(f.store.deletes) != 0 || len(f.logLines()) != 0 {
				t.Fatalf("the read listed %q, wrote %q, and logged %q", storeLists(f.store), f.store.puts, f.logLines())
			}
			again := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if again.Err != nil || !bytes.Equal(again.Body, read) {
				t.Fatalf("a repeated create is answered %s\nand a read %s", again.Body, read)
			}

			// The Pool's clients are not needed for it, nor the create's switch.
			f.service.auction, f.service.auctionWorker, f.service.sealedPoolCreate = nil, nil, "off"
			if without := readSealedRunning(t, f.service, "owner", headers, id); !bytes.Equal(without, read) {
				t.Fatalf("without the Pool the read is %s", without)
			}
			f.requireNoPoolCall(t)
		})
	}
}

// The answer of a read before the end carries a receipt, so it is sent only
// while the gateway may use the job's epoch, as a managed job's. One that has
// not the create's keys reads the job as well.
func TestSealedPoolReadBeforeTheEndNeedsThePermission(t *testing.T) {
	f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
	_, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
	aj := sealedPoolJobOf(t, batchInfo, f.clocks.clocks().Custody().Unix())
	h := putSealedPoolManifest(t, f, batchInfo, aj, nil)
	putSealedPoolRecord(t, f, h, auctionActiveJobName(aj.ID), aj)
	read, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(batchInfo), aj.ID)
	if apiErr != nil || read == nil || read.Running == nil {
		t.Fatalf("the read of a running job: %+v", apiErr)
	}
	defer read.Release()
	answeredBatch(t, f, read.Running, batchInfo)
	var sent bytes.Buffer
	if apiErr := read.CheckRead(); apiErr != nil {
		t.Fatalf("while the permission stands: %+v", apiErr)
	}
	if n, err := read.Writer(&sent).Write(read.Running); err != nil || n != len(read.Running) {
		t.Fatalf("while the permission stands: %d %v", n, err)
	}
	f.clocks.advanceRunning(heldPermissionFor)
	wantAPIError(t, "once the permission ended", read.CheckRead(), http.StatusServiceUnavailable, "sealing_key_unavailable")
	sent.Reset()
	if n, err := read.Writer(&sent).Write(read.Running); err == nil || n != 0 || sent.Len() != 0 {
		t.Fatalf("once the permission ended: %d %v", n, err)
	}
}

// The two answers that say that a job is gone are for its owner, with both
// headers: 410 sealing_key_lost for one that was given up without a summary,
// and 410 batch_expired for one whose summary's time is over. A summary answers
// before a marker does.
func TestSealedPoolReadOfAJobThatIsGone(t *testing.T) {
	for _, tc := range []struct {
		name            string
		marker, summary bool
		after           time.Duration
		want            string
	}{
		{"given up", true, false, 0, "sealing_key_lost"},
		{"finished, and a marker beside it", true, true, 0, ""},
		{"the time is over", false, true, 25 * 24 * time.Hour, "batch_expired"},
		{"the time is over, and a marker beside it", true, true, 25 * 24 * time.Hour, "batch_expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedPoolCreateFixture(t, "off")
			job := plantFinishedSealedPoolJob(t, f.sealedFixture, 5, threeRuns(), sealedfmt.StatusExpired)
			id, headers := job.batch.ID, sealedReadHeadersOf(job.batch)
			if !tc.summary {
				f.store.mu.Lock()
				delete(f.store.objects, summaryNameOf(t, id))
				f.store.mu.Unlock()
			}
			if tc.marker {
				putLostMarker(t, f.sealedFixture, id)
			}
			f.clocks.advanceCustody(tc.after)
			if tc.want == "" {
				job.requireVerified(t, f.sealedFixture, readSealedFinished(t, f.service, "owner", headers, id))
			} else {
				read, apiErr := f.service.ReadSealed(t.Context(), "owner", headers, id)
				if read != nil {
					t.Fatal("a read was made")
				}
				wantAPIError(t, tc.name, apiErr, http.StatusGone, tc.want)
			}
			for name, headers := range map[string]SealedReadHeaders{
				"both":           headers,
				"the header one": {Header: headers.Header, Sent: true},
				"the enc one":    {Enc: headers.Enc, Sent: true},
			} {
				for _, bearer := range []string{"owner", "other"} {
					if name == "both" && bearer == "owner" {
						continue
					}
					if _, apiErr := f.service.ReadSealed(t.Context(), bearer, headers, id); apiErr == nil || *apiErr != *unknownBatchAPIError() {
						t.Fatalf("%s with %s header = %+v, want the answer about an unknown batch", bearer, name, apiErr)
					}
				}
			}
		})
	}
}

// A read that found no summary and then the job's finished record, or its
// marker, looks for the summary once more: another gateway may have finished
// the job meanwhile.
func TestSealedPoolReadLooksForTheSummaryAgain(t *testing.T) {
	for _, state := range []string{"a finished record", "a marker"} {
		t.Run(state, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedPoolJob(t, f, 2, []sealedfmt.Kept{{Run: "5-1", Items: "0-1"}}, sealedfmt.StatusFailed)
			id := job.batch.ID
			if state == "a marker" {
				putLostMarker(t, f, id)
			} else {
				aj := sealedPoolJobOf(t, job.batch, f.clocks.clocks().Custody().Unix()-7200)
				h := putSealedPoolManifest(t, f, job.batch, aj, nil)
				at := aj.CreatedAt + 3600
				aj.Status, aj.FinalizedAt, aj.Usage = StatusFailed, &at, &Usage{}
				putSealedPoolRecord(t, f, h, auctionTerminalJobName(id), aj)
			}
			looks := 0
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == summaryNameOf(t, id) {
					if looks++; looks == 1 {
						return ErrNotFound
					}
				}
				return nil
			}
			job.requireVerified(t, f, readSealedFinished(t, f.service, "owner", sealedReadHeadersOf(job.batch), id))
			if looks != 2 {
				t.Fatalf("the summary was looked for %d times", looks)
			}
		})
	}
}

// The record that a read with the headers of a Pool job finds is judged as a
// managed job's is: it has to say what its manifest says (check 4), and only a
// sealed Pool job of the first version whose manifest names the hash of the
// header that was sent is answered (check 6). A sealed Pool job of a later
// version is kept for a later release.
func TestSealedPoolReadChecksTheRecord(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(*auctionJob)
		manifest func(*sealedfmt.Manifest)
		form     string // of the record: schema 2 when empty
		status   int
		code     string
		check    int    // that failed, when one did
		epoch    string // in its line
	}{
		{name: "the job itself", status: http.StatusOK},
		{name: "another price than its manifest's", manifest: func(m *sealedfmt.Manifest) { m.Pool.MaxPrice, m.Pool.LimitBPS = "86%", 8600 },
			status: http.StatusInternalServerError, code: "batch_state_invalid", check: 4, epoch: heldTestEpoch.String()},
		{name: "another header", manifest: func(m *sealedfmt.Manifest) { m.Seal.HeaderHash[0] ^= 1 },
			status: http.StatusInternalServerError, code: "batch_state_invalid", check: 6, epoch: heldTestEpoch.String()},
		{name: "terms of a later version", form: "later", change: func(aj *auctionJob) { aj.OnDeadline, aj.Pool.OnDeadline = auctionOnDeadlineSpot, auctionOnDeadlineSpot },
			status: http.StatusServiceUnavailable, code: "batch_format_newer"},
		{name: "not sealed, of schema 2", form: "unsealed", status: http.StatusServiceUnavailable, code: "batch_format_newer"},
		{name: "schema 1", form: "schema 1", status: http.StatusInternalServerError, code: "batch_state_invalid", check: 6, epoch: heldTestEpoch.String()},
		{name: "today's format", form: "today", status: http.StatusInternalServerError, code: "batch_state_invalid", check: 6, epoch: invalidFieldUnavailable},
		{name: "another owner's, of another header", change: func(aj *auctionJob) { aj.OwnerLookupHash = trustedrouter.LookupHash("other") },
			manifest: func(m *sealedfmt.Manifest) { m.Seal.HeaderHash[0] ^= 1 }, status: http.StatusNotFound, code: "not_found"},
		{name: "another owner's, in today's format", form: "today", change: func(aj *auctionJob) { aj.OwnerLookupHash = trustedrouter.LookupHash("other") },
			status: http.StatusNotFound, code: "not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{noSealed: true})
			_, batchInfo, _ := makeDefaultPoolSealedCreate(t, f.sealed)
			id := batchInfo.ID
			aj := sealedPoolJobOf(t, batchInfo, f.clocks.clocks().Custody().Unix())
			if tc.change != nil {
				tc.change(&aj)
			}
			p, name := f.service.storage.protector, auctionActiveJobName(id)
			switch tc.form {
			case "":
				putSealedPoolRecord(t, f, putSealedPoolManifest(t, f, batchInfo, aj, tc.manifest), name, aj)
			case "unsealed", "later":
				// This gateway writes neither, so the manifest is made here.
				m := sealedPoolManifest(aj, heldTestEpoch, sealOfCreate(batchInfo))
				if tc.form == "unsealed" {
					aj.Sealed, m.Sealed, m.Seal = false, false, nil
				}
				stored, h := sealSchema2Manifest(t, p, m, auctionManifestObjectName(id))
				putUnseen(f.store, auctionManifestObjectName(id), stored)
				putSealedPoolRecord(t, f, h, name, aj)
			case "schema 1":
				aj.Sealed, aj.EndBound = false, nil
				stored, h, err := p.sealManifest(sealedPoolManifest(aj, heldTestEpoch, sealOfCreate(batchInfo)).Common(), auctionManifestObjectName(id))
				if err != nil {
					t.Fatal(err)
				}
				putUnseen(f.store, auctionManifestObjectName(id), stored)
				putSealedPoolRecord(t, f, h, name, aj)
			default:
				aj.Sealed, aj.EndBound = false, nil
				putUnseen(f.store, name, []byte(mustJSON(t, aj)))
			}
			clearStoreActivity(f.store)
			read, apiErr := f.service.ReadSealed(t.Context(), "owner", sealedReadHeadersOf(batchInfo), id)
			if tc.status == http.StatusOK {
				if apiErr != nil || read == nil || read.Running == nil {
					t.Fatalf("the read of the job: %+v", apiErr)
				}
				read.Release()
			} else {
				if read != nil {
					t.Fatal("a read was made")
				}
				wantAPIError(t, tc.name, apiErr, tc.status, tc.code)
			}
			var want []string
			if tc.check != 0 {
				want = []string{fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=%d", id, tc.epoch, tc.check)}
			}
			if got := f.logLines(); !slices.Equal(got, want) {
				t.Fatalf("lines %q, want %q", got, want)
			}
			if len(f.store.puts)+len(f.store.deletes)+len(storeLists(f.store)) != 0 {
				t.Fatalf("the read wrote %q, removed %q and listed %q", f.store.puts, f.store.deletes, storeLists(f.store))
			}
		})
	}
}

// What a sealed Pool job's record shows is the ordinary Pool job's batch
// object, but that a job without a summary is not finished, whatever its
// active record says, and that a finished record shows the status it has.
func TestSealedPoolBatchOfARecord(t *testing.T) {
	at := int64(1800000000)
	for _, tc := range []struct {
		name     string
		state    string
		status   string
		finished bool
		want     string
	}{
		{"registering", auctionStateRegistering, StatusValidating, false, StatusValidating},
		{"in progress", auctionStateRegistered, StatusInProgress, false, StatusInProgress},
		{"an active record that says expired", auctionStateRegistered, StatusExpired, false, StatusFinalizing},
		{"an active record that says completed", auctionStateRegistered, StatusCompleted, false, StatusFinalizing},
		{"finished", auctionStateRegistered, StatusCompleted, true, StatusCompleted},
		{"finished and never registered", auctionStateRegistering, StatusFailed, true, StatusFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "batch_pool_" + strings.Repeat("2", 32)
			aj := auctionJob{State: tc.state, OrderID: "pool_" + strings.Repeat("2", 32), MaxPrice: "85%", FinishWithin: "2h", OnDeadline: "cancel", MinPrivacy: "confidential"}
			aj.ID, aj.Status, aj.CompletionWindow = id, tc.status, "2h"
			name := auctionActiveJobName(id)
			if tc.finished {
				name = auctionTerminalJobName(id)
			}
			if aj.terminal() {
				aj.FinalizedAt = &at
			}
			b := sealedPoolBatch(name, aj)
			if b.Status != tc.want || (b.FinalizedAt != nil) != tc.finished || b.CompletionWindow != "2h" {
				t.Fatalf("shown as %s, finalized %v, want %s", b.Status, b.FinalizedAt, tc.want)
			}
			pool, err := json.Marshal(b.Pool)
			if want := `{"max_price":"85%","finish_within":"2h","on_deadline":"cancel","min_privacy":"confidential","order_id":"` + aj.OrderID + `"}`; err != nil || string(pool) != want {
				t.Fatalf("pool = %s, %v", pool, err)
			}
		})
	}
}
