package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// A create sent again after its job finished is answered as for a job that
// exists: 200, the batch as its finished record says, with a receipt signed
// for the answer. The final summary is looked for before the lost marker, so
// a job that has both is not answered as given up. Nothing is written, and
// nothing but the receipt is signed.
func TestSealedCreateSentAgainAfterTheJobFinished(t *testing.T) {
	for _, marked := range []bool{false, true} {
		t.Run(fmt.Sprintf("with a lost marker %v", marked), func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
			if err := w.runAvailable(t.Context()); err != nil {
				t.Fatalf("the worker's loop: %v", err)
			}
			if !f.has(f.summaryAt) || !f.has(terminalJobName(f.id)) {
				t.Fatal("the job is not finished")
			}
			if marked {
				putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
			}
			clearStoreActivity(f.store)
			signed := f.signatures()
			status, body, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
			if apiErr != nil || status != http.StatusOK {
				t.Fatalf("the create sent again: %d %+v", status, apiErr)
			}
			if _, err := sealedfmt.CheckHandedOn(body, f.batch, f.sealed.signingPublicKey()); err != nil {
				t.Fatalf("the client's check refuses the answer: %v", err)
			}
			var got Batch
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatal(err)
			}
			if got.ID != f.id || got.Status != StatusCompleted || got.RequestCounts != (RequestCounts{Total: 2, Completed: 2}) {
				t.Fatalf("the answer is %s", body)
			}
			if f.signatures() != signed+1 {
				t.Fatalf("the answer took %d signatures", f.signatures()-signed)
			}
			if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
				t.Fatalf("the create wrote %q and deleted %q", puts, deletes)
			}
			if gets := storeGets(f.store); !slices.Contains(gets, f.summaryAt) || slices.Contains(gets, lostMarkerName(f.id)) {
				t.Fatalf("the create read %q", gets)
			}
		})
	}
}

// A job whose final summary is stored is never refused and never made
// again: not after its epoch's seal window closed, and not when no record
// of it is left. A summary without a record is answered from the summary,
// once it checks against the job, with the answer that the finished record
// gave, also beside a lost marker. Nothing is written, and nothing is signed
// but the receipt: the summary is checked with the epoch's public key.
func TestSealedCreateNeverRefusesAJobWithASummary(t *testing.T) {
	for _, closed := range []bool{false, true} {
		t.Run(fmt.Sprintf("seal window closed %v", closed), func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			w := f.newCreateOffWorker(t, "batch_worker_sealed_off")
			if err := w.runAvailable(t.Context()); err != nil {
				t.Fatalf("the worker's loop: %v", err)
			}
			if closed {
				f.passTo(t, f.sealed.epoch.SealNotAfter+sealedCreateGraceSeconds, w)
			}
			status, finished, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
			if apiErr != nil || status != http.StatusOK {
				t.Fatalf("the create sent again: %d %+v", status, apiErr)
			}
			if _, err := sealedfmt.CheckHandedOn(finished, f.batch, f.sealed.signingPublicKey()); err != nil {
				t.Fatalf("the client's check refuses the answer: %v", err)
			}

			f.store.mu.Lock()
			delete(f.store.objects, terminalJobName(f.id))
			f.store.mu.Unlock()
			for _, marked := range []bool{false, true} {
				if marked {
					putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
				}
				clearStoreActivity(f.store)
				signed := f.signatures()
				status, body, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
				if apiErr != nil || status != http.StatusOK || !bytes.Equal(body, finished) {
					t.Fatalf("a summary without a record, lost marker %v: %d %+v %s\nwant %s", marked, status, apiErr, body, finished)
				}
				if f.signatures() != signed+1 {
					t.Fatalf("lost marker %v: %d signatures", marked, f.signatures()-signed)
				}
				if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
					t.Fatalf("lost marker %v: the create wrote %q and deleted %q", marked, puts, deletes)
				}
			}
		})
	}
}

// requireFinishedAnswer checks the answer to a create sent again for a
// finished job against its summary: the summary's status, finalized_at,
// counts and usage, the create's created_at, no results and no error, and a
// receipt that the client's check accepts.
func (f *sealedFinishFixture) requireFinishedAnswer(t *testing.T, body []byte, summary sealedfmt.Summary) {
	t.Helper()
	if _, err := sealedfmt.CheckHandedOn(body, f.batch, f.sealed.signingPublicKey()); err != nil {
		t.Fatalf("the client's check refuses the answer: %v\n%s", err, body)
	}
	var got Batch
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	counts := RequestCounts{Total: int(summary.Count), Completed: int(summary.Completed), Failed: int(summary.Failed)}
	usage := Usage{
		PromptTokens:     int(summary.Usage.PromptTokens),
		CompletionTokens: int(summary.Usage.CompletionTokens),
		TotalTokens:      int(summary.Usage.PromptTokens + summary.Usage.CompletionTokens),
		Cost:             float64(summary.Usage.CostMicrodollars) / 1_000_000,
		IsBYOK:           summary.Usage.IsBYOK,
	}
	if got.ID != f.id || got.Status != summary.Status || got.FinalizedAt == nil || *got.FinalizedAt != summary.FinalizedAt ||
		got.CreatedAt != f.created.CreatedAt || got.RequestCounts != counts || got.Usage == nil || *got.Usage != usage ||
		got.Results != nil || got.Error != nil {
		t.Fatalf("the answer is %s\nthe summary says %+v", body, summary)
	}
}

// A create sent again for a job whose summary is stored is answered with the
// batch as it is now, finished (S step 4): from the job's finished record
// when it is there, and otherwise from the summary once it checks against
// the job as a worker checks a stored summary, with the active record, or
// with the header where no record is left. The answer is the same bytes
// throughout, for a completed job and for an expired one alike: the
// summary's status, finalized_at, counts and usage, and a receipt that the
// client's check accepts. Nothing is written, and nothing is signed but the
// receipt.
func TestSealedCreateSentAgainAnswersTheFinishedJob(t *testing.T) {
	turn := int64((2*time.Minute + time.Second) / time.Second)
	stops := []struct {
		name string
		// at is the object whose write (put) or deletion fails; nil for no
		// stop.
		at  func(f *sealedFinishFixture) string
		put bool
	}{
		{"before the finished record is written", func(f *sealedFinishFixture) string { return terminalJobName(f.id) }, true},
		{"before the active record is deleted", func(f *sealedFinishFixture) string { return f.name }, false},
		{"after the cleanup", nil, false},
	}
	for _, late := range []bool{false, true} {
		for _, stop := range stops {
			t.Run(fmt.Sprintf("expired %v, %s", late, stop.name), func(t *testing.T) {
				f := newSealedFinishFixture(t, 2)
				status := sealedfmt.StatusCompleted
				if late {
					f.storeAnswer(t, f.service, 0)
					f.passTo(t, f.end()+sealedFinishGraceSeconds)
					status = sealedfmt.StatusExpired
				}
				if stop.at != nil {
					name := stop.at(f)
					var once atomic.Bool
					fail := func(n string) error {
						if n == name && once.CompareAndSwap(false, true) {
							return errFinishStop
						}
						return nil
					}
					if stop.put {
						f.hooks.setBeforePut(fail)
					} else {
						f.hooks.setBeforeDelete(fail)
					}
				}
				err := f.work(t, f.service)
				f.hooks.clearHooks()
				if (stop.at == nil && err != nil) || (stop.at != nil && !errors.Is(err, errFinishStop)) {
					t.Fatalf("the worker: %v", err)
				}
				if !f.has(f.summaryAt) || f.has(terminalJobName(f.id)) == stop.put || f.has(f.name) != (stop.at != nil) {
					t.Fatal("the worker did not stop where it was asked to")
				}
				stored, _ := f.data(t, f.summaryAt)
				summary, err := sealedfmt.ParseSummary(stored)
				if err != nil || summary.Status != status {
					t.Fatalf("the summary: %+v %v", summary, err)
				}

				answer := func(t *testing.T, what string) []byte {
					t.Helper()
					clearStoreActivity(f.store)
					signed := f.signatures()
					code, body, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
					if apiErr != nil || code != http.StatusOK {
						t.Fatalf("%s: %d %+v", what, code, apiErr)
					}
					if f.signatures() != signed+1 {
						t.Fatalf("%s: %d signatures, want the receipt's", what, f.signatures()-signed)
					}
					if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
						t.Fatalf("%s: the create wrote %q and deleted %q", what, puts, deletes)
					}
					f.requireFinishedAnswer(t, body, summary)
					return body
				}
				first := answer(t, "where the worker stopped")
				if f.has(f.name) {
					next := f.newWorker(t, "batch_worker_sealed_2")
					f.passTo(t, f.now()+turn, next)
					if err := f.work(t, next); err != nil {
						t.Fatalf("the next worker: %v", err)
					}
				}
				if !bytes.Equal(answer(t, "once the job is finished"), first) {
					t.Fatal("the answer changed once the job was finished")
				}
				f.store.mu.Lock()
				delete(f.store.objects, terminalJobName(f.id))
				f.store.mu.Unlock()
				if !bytes.Equal(answer(t, "from the summary alone"), first) {
					t.Fatal("the summary alone is answered otherwise")
				}
			})
		}
	}
}

// A summary that does not check against the job is never answered from: a
// create sent again gets 500 batch_state_invalid, beside the active record
// as with no record at all: one that names another job, header, count or
// epoch, one whose signature is not the epoch's over what it says, and bytes
// that are no summary. Nothing is written, and nothing is signed.
func TestSealedCreateSentAgainRefusesASummaryThatDoesNotCheck(t *testing.T) {
	signed := func(change func(*sealedfmt.Summary)) func(*testing.T, *sealedFinishFixture, sealedfmt.Summary) []byte {
		return func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte {
			change(&s)
			return mustSummary(t, s, f.sign)
		}
	}
	cases := []struct {
		name string
		make func(*testing.T, *sealedFinishFixture, sealedfmt.Summary) []byte
	}{
		{"another batch", signed(func(s *sealedfmt.Summary) { s.BatchID = heldTestID })},
		{"another header", signed(func(s *sealedfmt.Summary) { s.HeaderHash[0] ^= 1 })},
		{"another count", signed(func(s *sealedfmt.Summary) { s.Count++ })},
		{"another epoch", signed(func(s *sealedfmt.Summary) { s.Epoch[0] ^= 1 })},
		{"a signature over other counts", func(t *testing.T, f *sealedFinishFixture, s sealedfmt.Summary) []byte {
			parsed, err := sealedfmt.ParseSummary(mustSummary(t, s, f.sign))
			if err != nil {
				t.Fatal(err)
			}
			parsed.Completed, parsed.Failed = parsed.Completed-1, parsed.Failed+1
			data, err := parsed.Encode()
			if err != nil {
				t.Fatal(err)
			}
			return data
		}},
		{"bytes that do not read as a summary", func(*testing.T, *sealedFinishFixture, sealedfmt.Summary) []byte {
			return []byte(`{"batch_id":"batch_0"}`)
		}},
	}
	for _, c := range cases {
		for _, active := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, active record %v", c.name, active), func(t *testing.T) {
				f := newSealedFinishFixture(t, 2)
				f.runItems(t, f.service)
				if !active {
					f.store.mu.Lock()
					delete(f.store.objects, f.name)
					f.store.mu.Unlock()
				}
				now := f.now()
				summary := f.summaryOf(sealedFinishWant{
					status: sealedfmt.StatusCompleted, completed: 2,
					usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
					finalizedAt: now, endedAt: now,
				})
				putUnseen(f.store, f.summaryAt, c.make(t, f, summary))
				clearStoreActivity(f.store)
				before := f.signatures()
				status, body, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
				if status != 0 || body != nil {
					t.Fatalf("the create: %d %s", status, body)
				}
				wantAPIError(t, "a summary that does not check", apiErr, http.StatusInternalServerError, "batch_state_invalid")
				if f.signatures() != before {
					t.Fatalf("%d signatures, want none", f.signatures()-before)
				}
				if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
					t.Fatalf("the create wrote %q and deleted %q", puts, deletes)
				}
			})
		}
	}
}

// A create sent again for a job given up gets 410 sealing_key_lost only when
// the job's summary is not there at a look made after its lost marker was
// found, since a holder can finish a job while another instance gives it
// up. Here the create's first look finds no summary; while it looks for
// the marker another worker writes the job's summary and stops before the
// finished record, and the marker lands. The create answers the finished
// job from the summary, with nothing written and nothing signed but the
// receipt.
func TestSealedCreateLooksForTheSummaryAgainBeforeALostJob(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	holder := f.newWorker(t, "batch_worker_sealed_2")
	var once atomic.Bool
	var raced error
	signed := 0
	f.hooks.setBeforeGet(func(_ context.Context, name string) error {
		if name != lostMarkerName(f.id) || !once.CompareAndSwap(false, true) {
			return nil
		}
		f.hooks.setBeforePut(func(n string) error {
			if n == terminalJobName(f.id) {
				return errFinishStop
			}
			return nil
		})
		if err := f.work(t, holder); !errors.Is(err, errFinishStop) {
			raced = fmt.Errorf("the holder did not stop before the finished record: %v", err)
		}
		f.hooks.setBeforePut(nil)
		putUnseen(f.store, lostMarkerName(f.id), f.markerFor(t))
		clearStoreActivity(f.store)
		signed = f.signatures()
		return nil
	})
	status, body, apiErr := f.service.CreateSealed(t.Context(), "owner", f.body)
	f.hooks.clearHooks()
	if raced != nil || !once.Load() {
		t.Fatalf("the holder's finish while the marker was looked for: %v %v", once.Load(), raced)
	}
	if apiErr != nil || status != http.StatusOK {
		t.Fatalf("the create sent again: %d %+v", status, apiErr)
	}
	if f.signatures() != signed+1 {
		t.Fatalf("%d signatures", f.signatures()-signed)
	}
	if puts, _, deletes := f.writes(); len(puts) != 0 || len(deletes) != 0 {
		t.Fatalf("the create wrote %q and deleted %q", puts, deletes)
	}
	stored, _ := f.data(t, f.summaryAt)
	summary, err := sealedfmt.ParseSummary(stored)
	if err != nil {
		t.Fatal(err)
	}
	f.requireFinishedAnswer(t, body, summary)
}

// The second look for the summary is made as the first is. With no summary
// at either look the job is 410 sealing_key_lost, whether the keyring is
// ready or not; a summary found then is a finished job, answered from the
// summary once it checks; a second look that fails is 503 batch_unavailable.
// While the keyring is not ready, a summary found and a failed look get the
// keyring's own answer.
func TestSealedCreateSecondLookForTheSummary(t *testing.T) {
	for _, ready := range []bool{true, false} {
		for _, second := range []string{"absent", "found", "failed"} {
			t.Run(fmt.Sprintf("keyring ready %v, second look %s", ready, second), func(t *testing.T) {
				f := newSealedFixtureConfigured(t, sealedFixtureConfig{notReady: !ready})
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				putLostMarker(t, f, batchInfo.ID)
				summaryName := summaryNameOf(t, batchInfo.ID)
				looks := 0
				f.store.beforeGet = func(_ context.Context, name string) error {
					switch {
					case name == lostMarkerName(batchInfo.ID) && second == "found":
						plantSummaryOf(t, f, batchInfo)
					case name == summaryName:
						looks++
						if looks == 2 && second == "failed" {
							return errors.New("store unavailable")
						}
					}
					return nil
				}
				clearStoreActivity(f.store)
				status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
				f.store.beforeGet = nil
				if looks != 2 {
					t.Fatalf("the summary was looked for %d times", looks)
				}
				switch {
				case second == "absent":
					wantAPIError(t, "no summary at either look", apiErr, http.StatusGone, "sealing_key_lost")
				case !ready:
					wantAPIError(t, "a keyring not ready", apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
				case second == "failed":
					wantAPIError(t, "a second look that fails", apiErr, http.StatusServiceUnavailable, "batch_unavailable")
				default:
					if apiErr != nil || status != http.StatusOK {
						t.Fatalf("a summary at the second look: %d %+v", status, apiErr)
					}
					if _, err := sealedfmt.CheckHandedOn(answer, batchInfo, f.sealed.signingPublicKey()); err != nil {
						t.Fatalf("the client's check refuses the answer: %v", err)
					}
				}
				if puts := f.store.puts; len(puts) != 0 {
					t.Fatalf("the create wrote %q", puts)
				}
			})
		}
	}
}

// plantSummaryOf stores a final summary of the job of batchInfo, signed by
// the fixture's epoch.
func plantSummaryOf(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) {
	t.Helper()
	now := f.clocks.clocks().Custody().Unix()
	summary, err := sealedfmt.MakeSummary(sealedfmt.Summary{
		BatchID: batchInfo.ID, HeaderHash: batchInfo.HeaderHash, Epoch: heldTestEpoch,
		Status: sealedfmt.StatusCompleted, Count: batchInfo.Header.Count, Completed: batchInfo.Header.Count,
		CreatedAt: now - 7200, FinalizedAt: now - 1800, EndedAt: now - 3600,
	}, func(message []byte) ([]byte, error) { return f.sealed.Sign(heldTestEpoch, lastingUntil, message) })
	if err != nil {
		t.Fatal(err)
	}
	putUnseen(f.store, summaryNameOf(t, batchInfo.ID), summary)
}

// The summary is looked for before the keyring is asked, as the lost marker
// is. With a keyring that is not ready, a job whose summary is stored gets
// the keyring's answer, also when its lost marker is there: it is not
// answered as given up. Without a summary the lost marker is answered first.
func TestSealedCreateWithASummaryIsNotGivenUpBeforeTheKeyringIsReady(t *testing.T) {
	f := newSealedFixtureConfigured(t, sealedFixtureConfig{notReady: true})
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	putLostMarker(t, f, batchInfo.ID)
	_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	wantAPIError(t, "a lost marker without a summary", apiErr, http.StatusGone, "sealing_key_lost")

	plantSummaryOf(t, f, batchInfo)
	clearStoreActivity(f.store)
	_, _, apiErr = f.service.CreateSealed(t.Context(), "owner", body)
	wantAPIError(t, "a lost marker and a summary", apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
	if puts := f.store.puts; len(puts) != 0 {
		t.Fatalf("the create wrote %q", puts)
	}
}

// A look for the summary that fails is a failure of storage, as a look for
// the marker that fails is, and nothing is looked for after it: nothing is
// written or signed. A keyring that is not ready gives its own answer.
func TestSealedCreateWhoseSummaryLookFails(t *testing.T) {
	for _, ready := range []bool{true, false} {
		t.Run(fmt.Sprintf("keyring ready %v", ready), func(t *testing.T) {
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{notReady: !ready})
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			summaryName := summaryNameOf(t, batchInfo.ID)
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == summaryName {
					return errors.New("store unavailable")
				}
				return nil
			}
			clearStoreActivity(f.store)
			_, _, _, before := f.sealed.counts()
			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if status != 0 || answer != nil {
				t.Fatalf("the create: %d %s", status, answer)
			}
			if ready {
				wantAPIError(t, "a failed look", apiErr, http.StatusServiceUnavailable, "batch_unavailable")
			} else {
				wantAPIError(t, "a failed look with a keyring not ready", apiErr, http.StatusServiceUnavailable, "sealing_key_unavailable")
			}
			if gets := storeGets(f.store); !slices.Equal(gets, []string{summaryName}) {
				t.Fatalf("the create read %q", gets)
			}
			if puts := f.store.puts; len(puts) != 0 {
				t.Fatalf("the create wrote %q", puts)
			}
			if _, _, _, after := f.sealed.counts(); after != before {
				t.Fatalf("the create signed %d times", after-before)
			}
		})
	}
}
