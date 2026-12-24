package batch

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// finishedSealedJob is a sealed managed job whose summary and answers are
// stored as finishing leaves them: the create's batch, the stored summary,
// and the answers as stored and as returned, by index.
type finishedSealedJob struct {
	batch     sealedfmt.Batch
	resultKey hpke.PrivateKey
	summary   []byte
	endedAt   int64
	stored    [][]byte
	returned  [][]byte
}

// plantFinishedSealedJob stores the summary and one answer for each of count
// items of a sealed job made by the bearer "owner", signed by the fixture's
// epoch. The state beside each answer is a well-formed artifact that the read
// never opens.
func plantFinishedSealedJob(t *testing.T, f *sealedFixture, count int) finishedSealedJob {
	t.Helper()
	return plantFinishedSealedJobWith(t, f, count, sealedfmt.StatusCompleted)
}

// plantFinishedSealedJobWith is plantFinishedSealedJob with the summary's
// status given.
func plantFinishedSealedJobWith(t *testing.T, f *sealedFixture, count int, status string) finishedSealedJob {
	t.Helper()
	requests := make([][]byte, count)
	for i := range requests {
		requests[i] = []byte(`{"custom_id":"item","body":{"messages":[{"role":"user","content":"hi"}]}}`)
	}
	_, batchInfo, resultKey := makeDefaultSealedCreate(t, f.sealed, requests)
	sign := func(message []byte) ([]byte, error) { return f.sealed.Sign(heldTestEpoch, lastingUntil, message) }
	job := finishedSealedJob{batch: batchInfo, resultKey: resultKey}
	state := format3.Artifact{Epoch: heldTestEpoch, Ciphertext: make([]byte, format3.TagSize+8)}
	for i := range int64(count) {
		answer, err := sealedfmt.SealAnswer(sealedfmt.SuiteX25519, resultKey.PublicKey().Bytes(), batchInfo.ID,
			batchInfo.HeaderHash, i, int64(count), "", []byte(`{"answer":"ok"}`), sign)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := answer.EncodeStored(state)
		if err != nil {
			t.Fatal(err)
		}
		returned, err := sealedfmt.ReturnedAnswer(stored)
		if err != nil {
			t.Fatal(err)
		}
		name, err := sealedfmt.AnswerName(batchInfo.ID, i, "")
		if err != nil {
			t.Fatal(err)
		}
		putUnseen(f.store, name, stored)
		job.stored = append(job.stored, stored)
		job.returned = append(job.returned, returned)
	}
	now := f.clocks.clocks().Custody().Unix()
	job.endedAt = now - 3600
	summary, err := sealedfmt.MakeSummary(sealedfmt.Summary{
		BatchID: batchInfo.ID, HeaderHash: batchInfo.HeaderHash, Epoch: heldTestEpoch,
		Status: status, Count: int64(count), Completed: int64(count),
		CreatedAt: now - 7200, FinalizedAt: now - 1800, EndedAt: job.endedAt,
	}, sign)
	if err != nil {
		t.Fatal(err)
	}
	name, err := sealedfmt.SummaryName(batchInfo.ID)
	if err != nil {
		t.Fatal(err)
	}
	putUnseen(f.store, name, summary)
	job.summary = summary
	clearStoreActivity(f.store)
	return job
}

// readHeaders are the two headers of a read of the job, as a client sends
// them.
func (j finishedSealedJob) readHeaders() SealedReadHeaders {
	header, enc := j.batch.ReadHeaders()
	return SealedReadHeaders{Header: header, Enc: enc, Sent: true}
}

// prepareSealedRead is the finished read of the job id alone: the two headers
// are judged, and then the summary is looked for, without the lost marker and
// the record that ReadSealed goes on to when there is no summary.
func (s *Service) prepareSealedRead(ctx context.Context, owner string, headers SealedReadHeaders, id string) (*SealedFinishedRead, *APIError) {
	batch, apiErr := sealedReadBatch(owner, headers, id)
	if apiErr != nil {
		return nil, apiErr
	}
	return s.readSealedSummary(ctx, batch)
}

// readSealedWhole reads the whole answer of a finished read: its opening, each
// answer, and the close, joined as the gateway writes them.
func readSealedWhole(t *testing.T, read *SealedFinishedRead) ([]byte, error) {
	t.Helper()
	out := slices.Clone(read.Opening())
	for first := true; ; first = false {
		answer, ok, err := read.Next(t.Context())
		if err != nil {
			return out, err
		}
		if !ok {
			break
		}
		if !first {
			out = append(out, sealedfmt.ReadResponseSeparator)
		}
		out = append(out, answer...)
	}
	return append(out, sealedfmt.ReadResponseClose()...), nil
}

func storeGets(store *fakeTimedStore) []string {
	store.mu.Lock()
	defer store.mu.Unlock()
	return slices.Clone(store.gets)
}

func summaryNameOf(t *testing.T, id string) string {
	t.Helper()
	name, err := sealedfmt.SummaryName(id)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func answerNameOf(t *testing.T, id string, index int64) string {
	t.Helper()
	name, err := sealedfmt.AnswerName(id, index, "")
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func wantAPIError(t *testing.T, what string, got *APIError, status int, code string) {
	t.Helper()
	if got == nil || got.Status != status || got.Code != code {
		t.Fatalf("%s: %+v, want %d %s", what, got, status, code)
	}
}

// A finished sealed job is read as the summary as stored and every answer as
// returned, by index, and the client reads exactly the bytes ReadResponse
// makes of them. Nothing is read but the summary and the answers, each once.
func TestSealedFinishedReadServesStoredBytes(t *testing.T) {
	f := newSealedFixture(t)
	job := plantFinishedSealedJob(t, f, 3)
	owner := trustedrouter.LookupHash("owner")

	read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), job.batch.ID)
	if apiErr != nil || read == nil {
		t.Fatalf("a read of a finished job: %v %v", read, apiErr)
	}
	whole, err := readSealedWhole(t, read)
	if err != nil {
		t.Fatal(err)
	}
	want, err := sealedfmt.ReadResponse(job.batch.ID, sealedfmt.StatusCompleted, job.summary, job.returned)
	if err != nil {
		t.Fatal(err)
	}
	if string(whole) != string(want) {
		t.Fatalf("the read is\n%s\nwant\n%s", whole, want)
	}
	summary, answers, err := sealedfmt.ReadResponseParts(whole)
	if err != nil || string(summary) != string(job.summary) || len(answers) != 3 {
		t.Fatalf("a client reads %d answers, the summary as stored %v: %v", len(answers), string(summary) == string(job.summary), err)
	}
	wantGets := []string{summaryNameOf(t, job.batch.ID)}
	for i := range int64(3) {
		wantGets = append(wantGets, answerNameOf(t, job.batch.ID, i))
	}
	if gets := storeGets(f.store); !slices.Equal(gets, wantGets) {
		t.Fatalf("the read got %q, want %q", gets, wantGets)
	}
	if _, more, err := read.Next(t.Context()); more || err != nil {
		t.Fatalf("a read past its end: %v %v", more, err)
	}
}

// The opening of a read names the status that the job's summary gives, for
// every status a finished job can have.
func TestSealedFinishedReadCarriesTheSummarysStatus(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")
	for _, status := range []string{sealedfmt.StatusCompleted, sealedfmt.StatusExpired, sealedfmt.StatusCancelled, sealedfmt.StatusFailed} {
		t.Run(status, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedJobWith(t, f, 2, status)
			read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), job.batch.ID)
			if apiErr != nil || read == nil {
				t.Fatalf("a read of a finished job: %v %v", read, apiErr)
			}
			whole, err := readSealedWhole(t, read)
			if err != nil {
				t.Fatal(err)
			}
			want, err := sealedfmt.ReadResponse(job.batch.ID, status, job.summary, job.returned)
			if err != nil {
				t.Fatal(err)
			}
			if string(whole) != string(want) {
				t.Fatalf("the read is\n%s\nwant\n%s", whole, want)
			}
		})
	}
}

// The headers are judged before anything is read. A read whose headers are
// not both there once, do not read, do not hash to the id asked for or do not
// name the caller is the 404 of an unknown batch, with no store read.
func TestSealedFinishedReadJudgesHeadersFirst(t *testing.T) {
	f := newSealedFixture(t)
	job := plantFinishedSealedJob(t, f, 1)
	other := plantFinishedSealedJob(t, f, 1)
	owner := trustedrouter.LookupHash("owner")
	good := job.readHeaders()
	otherHeaders := other.readHeaders()
	// Today's read of a batch that does not exist, from a service that holds
	// no batch at all: every case below must give exactly this answer.
	_, unknown := newSealedFixture(t).service.prepareGet(t.Context(), "owner", job.batch.ID)
	if unknown == nil || unknown.Status != 404 || unknown.Code != "not_found" {
		t.Fatalf("today's read of an unknown batch = %+v", unknown)
	}

	cases := map[string]struct {
		owner   string
		headers SealedReadHeaders
		id      string
	}{
		"a header given twice":        {owner, SealedReadHeaders{Header: good.Header, Enc: good.Enc, Sent: true, Repeated: true}, job.batch.ID},
		"no header":                   {owner, SealedReadHeaders{Enc: good.Enc, Sent: true}, job.batch.ID},
		"no enc":                      {owner, SealedReadHeaders{Header: good.Header, Sent: true}, job.batch.ID},
		"neither":                     {owner, SealedReadHeaders{}, job.batch.ID},
		"a header not in base64":      {owner, SealedReadHeaders{Header: good.Header + "!", Enc: good.Enc, Sent: true}, job.batch.ID},
		"an enc not in base64":        {owner, SealedReadHeaders{Header: good.Header, Enc: "*" + good.Enc, Sent: true}, job.batch.ID},
		"headers over 8 KiB together": {owner, SealedReadHeaders{Header: good.Header, Enc: good.Enc + strings.Repeat("A", sealedfmt.MaxReadHeadersBytes), Sent: true}, job.batch.ID},
		"another job's headers":       {owner, otherHeaders, job.batch.ID},
		"another job's enc":           {owner, SealedReadHeaders{Header: good.Header, Enc: otherHeaders.Enc, Sent: true}, job.batch.ID},
		"another caller":              {trustedrouter.LookupHash("other"), good, job.batch.ID},
		"no caller":                   {"", good, job.batch.ID},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			clearStoreActivity(f.store)
			read, apiErr := f.service.prepareSealedRead(t.Context(), c.owner, c.headers, c.id)
			if read != nil {
				t.Fatal("a read was prepared")
			}
			wantAPIError(t, name, apiErr, 404, "not_found")
			if *apiErr != *unknown {
				t.Fatalf("the answer %+v is not that of an unknown batch", apiErr)
			}
			if gets := storeGets(f.store); len(gets) != 0 {
				t.Fatalf("the store was read: %q", gets)
			}
		})
	}
}

// A header with Pool terms is a Pool job's, and is judged as a managed job's
// is: what is looked for then has that job's name.
func TestSealedFinishedReadTakesAPoolHeader(t *testing.T) {
	f := newSealedFixture(t)
	terms := &sealedfmt.PoolTerms{
		MaxPrice:     "150%",
		FinishWithin: "2d",
		OnDeadline:   sealedfmt.DefaultOnDeadline,
		MinPrivacy:   sealedfmt.DefaultMinPrivacy,
	}
	_, batchInfo, _ := makeSealedCreate(t, f.sealed, "/v1/chat/completions", "openai/gpt-4o-mini",
		[]byte(`{"max_price":"150%","finish_within":"2d"}`), terms, defaultSealedRequests(), nil)
	if batchInfo.Header.Pool == nil {
		t.Fatal("the header has no pool")
	}
	header, enc := batchInfo.ReadHeaders()
	clearStoreActivity(f.store)
	read, apiErr := f.service.prepareSealedRead(t.Context(), trustedrouter.LookupHash("owner"),
		SealedReadHeaders{Header: header, Enc: enc, Sent: true}, batchInfo.ID)
	if read != nil || apiErr != nil {
		t.Fatalf("a Pool job without a summary: %v %+v", read, apiErr)
	}
	if gets := storeGets(f.store); !slices.Equal(gets, []string{summaryNameOf(t, batchInfo.ID)}) {
		t.Fatalf("the read got %q", gets)
	}
}

// A job without a summary is not this branch's: the caller goes on with the
// lost marker and the record. A store that fails is not a job without one.
func TestSealedFinishedReadWithoutSummary(t *testing.T) {
	f := newSealedFixture(t)
	job := plantFinishedSealedJob(t, f, 2)
	owner := trustedrouter.LookupHash("owner")
	summaryName := summaryNameOf(t, job.batch.ID)
	f.store.mu.Lock()
	delete(f.store.objects, summaryName)
	f.store.mu.Unlock()

	read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), job.batch.ID)
	if read != nil || apiErr != nil {
		t.Fatalf("a job without a summary: %v %+v", read, apiErr)
	}
	if gets := storeGets(f.store); !slices.Equal(gets, []string{summaryName}) {
		t.Fatalf("the read got %q", gets)
	}

	f.store.beforeGet = func(_ context.Context, name string) error {
		if name == summaryName {
			return errors.New("store unavailable")
		}
		return nil
	}
	read, apiErr = f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), job.batch.ID)
	if read != nil {
		t.Fatal("a read was prepared")
	}
	wantAPIError(t, "a store that fails", apiErr, 503, "batch_unavailable")
}

// The bytes match the requested job and index in both cases. Only the name
// returned by the store is wrong.
func TestSealedFinishedReadRefusesAnotherObjectName(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")
	for _, kind := range []string{"summary", "answer"} {
		t.Run(kind, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedJob(t, f, 2)
			id := job.batch.ID
			summary := summaryNameOf(t, id)
			requested, data := summary, job.summary
			if kind == "answer" {
				requested, data = answerNameOf(t, id, 0), job.stored[0]
			}
			other := requested + ".other"
			putUnseen(f.store, other, data)
			f.service.store = &misnamingStore{fakeTimedStore: f.store, on: true, from: other, to: requested}

			read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), id)
			wantGets := []string{other}
			if kind == "summary" {
				if read != nil {
					t.Fatal("a summary under a different name prepared a read")
				}
				wantAPIError(t, kind, apiErr, 503, "batch_unavailable")
			} else {
				if read == nil || apiErr != nil {
					t.Fatalf("could not prepare the read: %v", apiErr)
				}
				if answer, ok, err := read.Next(t.Context()); answer != nil || ok || !errors.Is(err, errSealedAnswer) {
					t.Fatal("an answer under a different name was not refused")
				}
				wantGets = []string{summary, other}
			}
			if gets := storeGets(f.store); !slices.Equal(gets, wantGets) {
				t.Fatalf("store reads = %q, want %q", gets, wantGets)
			}
		})
	}
}

// A summary that does not read is not handed on.
func TestSealedFinishedReadRefusesASummaryThatDoesNotRead(t *testing.T) {
	f := newSealedFixture(t)
	job := plantFinishedSealedJob(t, f, 1)
	owner := trustedrouter.LookupHash("owner")
	summaryName := summaryNameOf(t, job.batch.ID)
	for name, data := range map[string][]byte{
		"empty":            {},
		"another spelling": append([]byte(" "), job.summary...),
		"cut":              job.summary[:len(job.summary)-1],
	} {
		t.Run(name, func(t *testing.T) {
			f.store.mu.Lock()
			object := f.store.objects[summaryName]
			object.data = data
			f.store.objects[summaryName] = object
			f.store.mu.Unlock()
			read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), job.batch.ID)
			if read != nil {
				t.Fatal("a read was prepared")
			}
			wantAPIError(t, name, apiErr, 503, "batch_unavailable")
		})
	}
}

// With custody the service clock stays fixed while the custody clock passes
// the end of the read window.
func TestSealedFinishedReadExpiresAfter28Days(t *testing.T) {
	f := newSealedFixture(t)
	now := f.clocks.clocks().Custody()
	f.service.now = func() time.Time { return now }
	checkSealedReadWindow(t, f, func(at time.Time) {
		f.clocks.advanceCustody(at.Sub(f.clocks.clocks().Custody()))
	})
}

// A gateway without custody can serve the same complete, verifiable result.
func TestSealedFinishedReadWithoutCustodyUsesTheServiceClock(t *testing.T) {
	f := newSealedFixtureConfigured(t, sealedFixtureConfig{noHeld: true})
	checkSealedReadWindow(t, f, func(at time.Time) {
		f.service.now = func() time.Time { return at }
	})
}

func checkSealedReadWindow(t *testing.T, f *sealedFixture, setClock func(time.Time)) {
	t.Helper()
	job := plantFinishedSealedJob(t, f, 2)
	owner := trustedrouter.LookupHash("owner")
	id := job.batch.ID
	end := time.Unix(job.endedAt, 0).Add(28 * 24 * time.Hour)
	signingKey := f.sealed.signingPublicKey()
	summaryName := summaryNameOf(t, id)
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{"one second before", -time.Second},
		{"immediately before", -time.Nanosecond},
		{"at expiry", 0},
		{"immediately after", time.Nanosecond},
		{"one second after", time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setClock(end.Add(tc.offset))
			clearStoreActivity(f.store)
			wantGets := []string{summaryName}
			read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), id)
			if tc.offset < 0 {
				if read == nil || apiErr != nil {
					t.Fatalf("read before expiry: %+v", apiErr)
				}
				body, err := readSealedWhole(t, read)
				if err != nil {
					t.Fatal(err)
				}
				summary, answers, err := sealedfmt.ReadResponseParts(body)
				if err != nil || !bytes.Equal(summary, job.summary) {
					t.Fatal("missing or changed summary")
				}
				opened, err := sealedfmt.CheckFinished(summary, answers, job.batch, heldTestEpoch, job.resultKey, signingKey)
				if err != nil || len(opened) != len(job.returned) {
					t.Fatalf("client verification: %d answers, %v", len(opened), err)
				}
				for i, answer := range opened {
					if answer.Index != int64(i) || string(answer.Plaintext) != `{"answer":"ok"}` {
						t.Fatalf("unexpected answer at index %d", i)
					}
					wantGets = append(wantGets, answerNameOf(t, id, int64(i)))
				}
			} else {
				if read != nil {
					t.Fatal("a read was prepared after the window closed")
				}
				wantAPIError(t, tc.name, apiErr, 410, "batch_expired")
				// Another caller learns nothing, even after the window closes.
				other, otherErr := f.service.prepareSealedRead(t.Context(), trustedrouter.LookupHash("other"), job.readHeaders(), id)
				if other != nil {
					t.Fatal("a read was prepared for another caller")
				}
				wantAPIError(t, "another caller", otherErr, 404, "not_found")
			}
			f.store.mu.Lock()
			defer f.store.mu.Unlock()
			if !slices.Equal(f.store.gets, wantGets) || len(f.store.lists)+len(f.store.puts)+len(f.store.deletes) != 0 {
				t.Fatalf("unexpected store activity, got reads %q, want only %q", f.store.gets, wantGets)
			}
		})
	}
}

// An answer that is missing or cannot be handed on ends the read at its
// index: the answers before it were read, and the read never ends as if it
// were whole.
func TestSealedFinishedReadStopsAtAnAnswerItCannotHandOn(t *testing.T) {
	owner := trustedrouter.LookupHash("owner")
	type change func(t *testing.T, f *sealedFixture, job finishedSealedJob, name string)
	set := func(data func(job finishedSealedJob) []byte) change {
		return func(t *testing.T, f *sealedFixture, job finishedSealedJob, name string) {
			f.store.mu.Lock()
			defer f.store.mu.Unlock()
			object := f.store.objects[name]
			object.data = data(job)
			f.store.objects[name] = object
		}
	}
	cases := map[string]struct {
		change  change
		wantErr error
	}{
		"missing": {func(t *testing.T, f *sealedFixture, job finishedSealedJob, name string) {
			f.store.mu.Lock()
			defer f.store.mu.Unlock()
			delete(f.store.objects, name)
		}, errSealedAnswer},
		"another spelling":    {set(func(job finishedSealedJob) []byte { return append(slices.Clone(job.stored[1]), ' ') }), errSealedAnswer},
		"as returned":         {set(func(job finishedSealedJob) []byte { return job.returned[1] }), errSealedAnswer},
		"another index's":     {set(func(job finishedSealedJob) []byte { return job.stored[0] }), errSealedAnswer},
		"the next index's":    {set(func(job finishedSealedJob) []byte { return job.stored[2] }), errSealedAnswer},
		"empty":               {set(func(finishedSealedJob) []byte { return nil }), errSealedAnswer},
		"a store that fails":  {nil, errStoreDown},
		"a run's answer here": {nil, errSealedAnswer},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedJob(t, f, 3)
			answerName := answerNameOf(t, job.batch.ID, 1)
			switch name {
			case "a store that fails":
				f.store.beforeGet = func(_ context.Context, got string) error {
					if got == answerName {
						return errStoreDown
					}
					return nil
				}
			case "a run's answer here":
				set(func(job finishedSealedJob) []byte { return runAnswerAt(t, f, job, 1) })(t, f, job, answerName)
			default:
				c.change(t, f, job, answerName)
			}
			read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), job.batch.ID)
			if apiErr != nil || read == nil {
				t.Fatalf("the read was not prepared: %+v", apiErr)
			}
			first, ok, err := read.Next(t.Context())
			if err != nil || !ok || string(first) != string(job.returned[0]) {
				t.Fatalf("the first answer: %v %v", ok, err)
			}
			if _, ok, err := read.Next(t.Context()); !errors.Is(err, c.wantErr) || ok {
				t.Fatalf("the second answer: %v %v, want %v", ok, err, c.wantErr)
			}
			// The read stops at the answer it cannot hand on: it read the
			// summary and the two answers once each, and nothing after.
			want := []string{summaryNameOf(t, job.batch.ID), answerNameOf(t, job.batch.ID, 0), answerName}
			if gets := storeGets(f.store); !slices.Equal(gets, want) {
				t.Fatalf("the read read %q, want %q", gets, want)
			}
		})
	}
}

var errStoreDown = errors.New("store unavailable")

// runAnswerAt is a stored answer of item index under the name of a run, in
// the form of a Pool job's answer: it reads, but is not a managed job's.
func runAnswerAt(t *testing.T, f *sealedFixture, job finishedSealedJob, index int64) []byte {
	t.Helper()
	parsed, state, err := sealedfmt.ParseStoredAnswer(job.stored[index])
	if err != nil {
		t.Fatal(err)
	}
	parsed.Run = "1-1"
	stored, err := parsed.EncodeStored(state)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sealedfmt.ParseStoredAnswer(stored); err != nil {
		t.Fatalf("a run's answer does not read: %v", err)
	}
	return stored
}

// The read is bounded by the header's count, which is bound to the id, and
// not by anything stored: an answer past the count is never read, and a
// summary that names another count (its signature no longer verifies, which
// the client finds) is handed on as it is stored while the read still reads
// exactly the header's answers. Nothing is listed.
func TestSealedFinishedReadIsBoundedByTheHeadersCount(t *testing.T) {
	for _, summaryCount := range []int64{2, 1, 3} {
		t.Run(fmt.Sprintf("a summary of %d", summaryCount), func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedJob(t, f, 2)
			owner := trustedrouter.LookupHash("owner")
			extra := answerNameOf(t, job.batch.ID, 2)
			putUnseen(f.store, extra, job.stored[1])
			summaryName := summaryNameOf(t, job.batch.ID)
			stored := job.summary
			if summaryCount != 2 {
				s, err := sealedfmt.ParseSummary(job.summary)
				if err != nil {
					t.Fatal(err)
				}
				s.Count, s.Completed = summaryCount, summaryCount
				if stored, err = s.Encode(); err != nil {
					t.Fatal(err)
				}
				putUnseen(f.store, summaryName, stored)
			}
			clearStoreActivity(f.store)

			read, apiErr := f.service.prepareSealedRead(t.Context(), owner, job.readHeaders(), job.batch.ID)
			if apiErr != nil || read == nil {
				t.Fatalf("the read was not prepared: %+v", apiErr)
			}
			whole, err := readSealedWhole(t, read)
			if err != nil {
				t.Fatal(err)
			}
			final, answers, err := sealedfmt.ReadResponseParts(whole)
			if err != nil || len(answers) != 2 {
				t.Fatalf("%d answers read: %v", len(answers), err)
			}
			if !bytes.Equal(final, stored) {
				t.Fatalf("the summary handed on is not the one stored:\n%s\n%s", final, stored)
			}
			for i, answer := range answers {
				if !bytes.Equal(answer, job.returned[i]) {
					t.Fatalf("answer %d is not the stored answer's returned form", i)
				}
			}
			want := []string{summaryName, answerNameOf(t, job.batch.ID, 0), answerNameOf(t, job.batch.ID, 1)}
			if gets := storeGets(f.store); !slices.Equal(gets, want) {
				t.Fatalf("the read read %q, want %q", gets, want)
			}
			if lists := storeLists(f.store); len(lists) != 0 {
				t.Fatalf("the read listed %q", lists)
			}
		})
	}
}

func storeLists(store *fakeTimedStore) []string {
	store.mu.Lock()
	defer store.mu.Unlock()
	return slices.Clone(store.lists)
}
