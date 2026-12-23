package batch

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

func TestSealedReadAuthenticatesBeforeStorage(t *testing.T) {
	f := newSealedFixture(t)
	job := plantFinishedSealedJob(t, f, 2)
	headers := job.readHeaders()
	for _, tc := range []struct {
		name, bearer string
		headers      SealedReadHeaders
		status       int
		code         string
	}{
		{"bad bearer", "missing", headers, 401, "invalid_api_key"},
		{"authenticate before headers", "missing", SealedReadHeaders{}, 401, "invalid_api_key"},
		{"different caller", "other", headers, 404, "not_found"},
		{"missing pair", "owner", SealedReadHeaders{}, 404, "not_found"},
		{"absent fields", "owner", SealedReadHeaders{Header: headers.Header, Enc: headers.Enc}, 404, "not_found"},
		{"repeated field", "owner", SealedReadHeaders{Header: headers.Header, Enc: headers.Enc, Sent: true, Repeated: true}, 404, "not_found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read, err := f.service.ReadSealed(t.Context(), tc.bearer, tc.headers, job.batch.ID)
			if read != nil {
				t.Fatal("unexpected read")
			}
			wantAPIError(t, tc.name, err, tc.status, tc.code)
			if len(storeGets(f.store))+len(storeLists(f.store)) != 0 {
				t.Fatal("read storage before checking caller and headers")
			}
		})
	}
	done, cancel := context.WithCancel(t.Context())
	cancel()
	if !f.service.Stop(done) {
		t.Fatal("an error retained work")
	}
}

func TestSealedReadChecksSummaryBeforeLoss(t *testing.T) {
	for _, tc := range []string{"finished", "finished during lookup", "lost", "failed recheck", "expired during lookup"} {
		t.Run(tc, func(t *testing.T) {
			f := newSealedFixtureConfigured(t, sealedFixtureConfig{noHeld: true})
			job := plantFinishedSealedJob(t, f, 2)
			id := job.batch.ID
			summary := summaryNameOf(t, id)
			marker := lostMarkerName(id)
			putLostMarker(t, f, id)
			if tc != "finished" {
				delete(f.store.objects, summary)
			}
			looked := false
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == marker {
					looked = true
					switch tc {
					case "finished during lookup", "expired during lookup":
						putUnseen(f.store, summary, job.summary)
					}
					if tc == "expired during lookup" {
						at := time.Unix(job.endedAt, 0).Add(28 * 24 * time.Hour)
						f.service.now = func() time.Time { return at }
					}
				}
				if looked && name == summary && tc == "failed recheck" {
					return errStoreDown
				}
				return nil
			}
			read, apiErr := f.service.ReadSealed(t.Context(), "owner", job.readHeaders(), id)
			want := []string{summary}
			if tc != "finished" {
				want = append(want, marker, summary)
			}
			switch tc {
			case "finished", "finished during lookup":
				if apiErr != nil || read == nil {
					t.Fatalf("owner read failed: %v", apiErr)
				}
				defer read.Release()
				body, err := readSealedWhole(t, read.Finished)
				expect, encodeErr := sealedfmt.ReadResponse(id, sealedfmt.StatusCompleted, job.summary, job.returned)
				if err != nil || encodeErr != nil || !bytes.Equal(body, expect) {
					t.Fatal("summary did not yield the complete result")
				}
				want = append(want, answerNameOf(t, id, 0), answerNameOf(t, id, 1))
			case "lost":
				wantAPIError(t, tc, apiErr, 410, "sealing_key_lost")
			case "failed recheck":
				wantAPIError(t, tc, apiErr, 503, "batch_unavailable")
			case "expired during lookup":
				wantAPIError(t, tc, apiErr, 410, "batch_expired")
			}
			if apiErr != nil && read != nil {
				t.Fatal("a failed read returned a stream")
			}
			if gets := storeGets(f.store); !slices.Equal(gets, want) || len(storeLists(f.store)) != 0 {
				t.Fatalf("got %q, want only %q", gets, want)
			}
		})
	}
}

// A read of a job that is still running is answered from its record alone,
// with one receipt signed for the answer.
func TestSealedReadAnswersARunningJobFromItsRecord(t *testing.T) {
	f := newSealedFixture(t)
	_, info, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	m := sealedCreateManifest(info, f.clocks.clocks().Custody().Unix())
	manifest, held := sealManifestFor(t, f, m)
	name := activeJobName(info.ID)
	putUnseen(f.store, manifestObjectName(info.ID), manifest)
	putUnseen(f.store, name, sealedJobRecord(t, f, held, m, name, nil))
	clearStoreActivity(f.store)
	header, enc := info.ReadHeaders()
	read, apiErr := f.service.ReadSealed(t.Context(), "owner", SealedReadHeaders{Header: header, Enc: enc, Sent: true}, info.ID)
	if apiErr != nil || read == nil || read.Finished != nil {
		t.Fatalf("running job: %+v", apiErr)
	}
	defer read.Release()
	if _, err := sealedfmt.CheckHandedOn(read.Running, info, f.sealed.signingPublicKey()); err != nil {
		t.Fatalf("the client's check refuses the answer: %v", err)
	}
	if len(f.store.puts)+len(f.store.deletes)+len(f.store.lists) != 0 || f.sealed.signatures != 1 {
		t.Fatal("an unfinished read wrote or listed, or did not sign once")
	}
}

func TestStopWaitsForASealedRead(t *testing.T) {
	f := newSealedFixture(t)
	job := plantFinishedSealedJob(t, f, 2)
	get := func() (*SealedRead, *APIError) {
		return f.service.ReadSealed(t.Context(), "owner", job.readHeaders(), job.batch.ID)
	}
	read, apiErr := get()
	if apiErr != nil || read == nil {
		t.Fatalf("owner read: %v", apiErr)
	}
	done, cancel := context.WithCancel(t.Context())
	cancel()
	if f.service.Stop(done) {
		t.Fatal("stop returned with a stream outstanding")
	}
	if next, apiErr := get(); next != nil || apiErr == nil || apiErr.Status != 503 {
		t.Fatal("accepted a new read while stopping")
	}
	if _, ok, err := read.Finished.Next(t.Context()); !ok || err != nil {
		t.Fatal("the admitted read could not continue")
	}
	read.Release()
	read.Release()
	if _, ok, err := read.Finished.Next(t.Context()); ok || !errors.Is(err, errReadReleased) {
		t.Fatal("the released stream could continue")
	}
	if !f.service.Stop(done) {
		t.Fatal("release did not let stop complete")
	}
}

// The first look can miss a summary that is already present by the time
// the reader discovers both record names are empty.
func TestSealedReadRechecksAfterRecordRemoval(t *testing.T) {
	for _, tc := range []string{"finished", "expired", "failed recheck", "unknown"} {
		t.Run(tc, func(t *testing.T) {
			f := newSealedFixture(t)
			job := plantFinishedSealedJob(t, f, 2)
			id := job.batch.ID
			summary, active := summaryNameOf(t, id), activeJobName(id)
			delete(f.store.objects, summary)
			if tc == "unknown" {
				for i := range job.returned {
					delete(f.store.objects, answerNameOf(t, id, int64(i)))
				}
			} else {
				m := sealedCreateManifest(job.batch, job.endedAt-3600)
				_, held := sealManifestFor(t, f, m)
				putUnseen(f.store, active, sealedJobRecord(t, f, held, m, active, nil))
			}
			published := false
			f.store.beforeGet = func(_ context.Context, name string) error {
				if name == active && tc != "unknown" {
					putUnseen(f.store, summary, job.summary)
					f.store.mu.Lock()
					delete(f.store.objects, active)
					f.store.mu.Unlock()
					published = true
					if tc == "expired" {
						end := time.Unix(job.endedAt, 0).Add(28 * 24 * time.Hour)
						f.clocks.advanceCustody(end.Sub(f.clocks.clocks().Custody()))
					}
				}
				if name == summary && published && tc == "failed recheck" {
					return errStoreDown
				}
				return nil
			}

			read, apiErr := f.service.ReadSealed(t.Context(), "owner", job.readHeaders(), id)
			want := []string{summary, lostMarkerName(id), active, terminalJobName(id), summary}
			switch tc {
			case "finished":
				if read == nil || apiErr != nil {
					t.Fatalf("owner read failed: %v", apiErr)
				}
				defer read.Release()
				body, err := readSealedWhole(t, read.Finished)
				full, encodeErr := sealedfmt.ReadResponse(id, sealedfmt.StatusCompleted, job.summary, job.returned)
				if err != nil || encodeErr != nil || !bytes.Equal(body, full) {
					t.Fatal("the new summary did not yield the whole result")
				}
				want = append(want, answerNameOf(t, id, 0), answerNameOf(t, id, 1))
			case "expired":
				wantAPIError(t, tc, apiErr, 410, "batch_expired")
			case "failed recheck":
				wantAPIError(t, tc, apiErr, 503, "batch_unavailable")
			case "unknown":
				wantAPIError(t, tc, apiErr, 404, "not_found")
			}
			if apiErr != nil && read != nil {
				t.Fatal("a failed read returned a stream")
			}
			if gets := storeGets(f.store); !slices.Equal(gets, want) || len(storeLists(f.store)) != 0 {
				t.Fatalf("got %q, want only %q", gets, want)
			}
		})
	}
}

type ambiguousSummaryStore struct {
	*fakeTimedStore
	reply StoredObject
	err   error
}

func (s *ambiguousSummaryStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if _, err := s.fakeTimedStore.Get(ctx, name); err != nil {
		return StoredObject{}, err
	}
	return s.reply, s.err
}

func TestSealedReadRefusesAmbiguousSummaryAbsence(t *testing.T) {
	f := newSealedFixture(t)
	job := plantFinishedSealedJob(t, f, 1)
	summary := summaryNameOf(t, job.batch.ID)
	for _, tc := range []struct {
		name  string
		reply StoredObject
		err   error
	}{
		{"data", StoredObject{Data: job.summary}, ErrNotFound},
		{"empty data", StoredObject{Data: []byte{}}, ErrNotFound},
		{"name", StoredObject{Name: summary}, ErrNotFound},
		{"generation", StoredObject{Generation: 1}, ErrNotFound},
		{"joined", StoredObject{}, errors.Join(ErrNotFound, errStoreDown)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearStoreActivity(f.store)
			f.service.store = &ambiguousSummaryStore{fakeTimedStore: f.store, reply: tc.reply, err: tc.err}
			read, apiErr := f.service.ReadSealed(t.Context(), "owner", job.readHeaders(), job.batch.ID)
			if read != nil {
				t.Fatal("ambiguous absence returned a stream")
			}
			wantAPIError(t, tc.name, apiErr, 503, "batch_unavailable")
			if gets := storeGets(f.store); !slices.Equal(gets, []string{summary}) {
				t.Fatalf("read beyond the ambiguous summary: %q", gets)
			}
		})
	}
}
