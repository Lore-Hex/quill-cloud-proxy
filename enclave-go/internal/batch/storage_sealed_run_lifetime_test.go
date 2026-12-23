package batch

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The two clocks agree. The first item starts one second before the
// managed deadline and finishes one second after it. Its answer and
// progress must be saved even though the next item can no longer start.
func TestSealedRunCheckpointsAcrossTheManagedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:2], 1)
		moveCustodyTo(t, f, nil, time.Unix(f.managed.ExpiresAt, 0).Add(-time.Second))
		j, op, gen := f.claimForRun(t, f.service)
		f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
			if end, ok := ctx.Deadline(); !ok || time.Until(end) != 50*time.Minute {
				t.Errorf("time left for the item = %v, want 50 minutes", time.Until(end))
			}
			time.Sleep(2 * time.Second)
			f.clocks.advance(2 * time.Second)
			f.store.advance(2 * time.Second)
			return http.StatusOK, "", []byte(`{"ok":true}`), ctx.Err()
		}
		err := f.service.processSealed(t.Context(), j, op, gen)
		if !errors.Is(err, errSealedTooLateToStart) || len(f.executor.snapshotCalls()) != 1 {
			t.Fatalf("processSealed = %v, want only the second item refused", err)
		}
		state, repair, err := f.service.loadOneSealedItemState(t.Context(), op, f.id, 0)
		if err != nil || !state.finished || state.failed || repair != nil {
			t.Fatalf("first item = %+v (%v), want a successful answer and its separate state", state, err)
		}
		record, _, _ := f.openWorkerOp(t, f.service)
		if record.RequestCounts != (RequestCounts{Total: 2, Completed: 1}) {
			t.Fatalf("progress = %+v, want one completion", record.RequestCounts)
		}
	})
}

func TestSealedRunKeepsTheCallersEarlierDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
		moveCustodyTo(t, f, nil, time.Unix(f.managed.ExpiresAt, 0).Add(-time.Second))
		j, op, gen := f.claimForRun(t, f.service)
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		want, _ := ctx.Deadline()
		f.executor.fn = func(item context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
			if got, ok := item.Deadline(); !ok || !got.Equal(want) {
				t.Errorf("item deadline = %v, want the caller's %v", got, want)
			}
			<-item.Done()
			return 0, "", nil, item.Err()
		}
		if err := f.service.processSealed(ctx, j, op, gen); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("processSealed = %v, want the caller's deadline", err)
		}
		if len(f.executor.snapshotCalls()) != 1 || ctx.Err() == nil {
			t.Fatal("the item did not run until the caller's deadline")
		}
		name, err := sealedfmt.AnswerName(f.id, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, object := range []string{name, itemStateName(f.id, 0)} {
			if _, ok := f.store.object(object); ok {
				t.Errorf("wrote %s after cancellation", object)
			}
		}
	})
}

// The first answer needs repair. A second, damaged answer takes a whole
// heartbeat interval to read, and its diagnostic takes another. Only the
// first renewal may write, and it must carry the original progress.
func TestSealedRecoveryRenewsOnlyTheClaimUntilItSeesDamage(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check int
	}{
		{"wrong header", 3},
		{"wrong index", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newSealedRunFixtureWith(t, defaultSealedRunRequests(), 1)
				j, op, gen := f.claimForRun(t, f.service)
				var second string
				for index := range 2 {
					place := answerPlace{index: int64(index), count: op.job.manifest.Count, header: op.job.seal.HeaderHash}
					name, err := sealedfmt.AnswerName(f.id, int64(index), "")
					if err != nil {
						t.Fatal(err)
					}
					if index == 1 {
						second = name
						if tc.check == 3 {
							place.header[0] ^= 1
						} else {
							place.index = 0
						}
					}
					stored, _ := storedAnswerSignedFor(t, f, op, index, place)
					f.putRaw(t, name, stored)
				}
				finishRead, finishLog := make(chan struct{}), make(chan struct{})
				f.store.beforeGet = func(_ context.Context, name string) error {
					if name == second {
						<-finishRead
					}
					return nil
				}
				var atLog error
				f.service.logf = func(format string, args ...any) {
					if strings.HasPrefix(format, "batch.custody_invalid ") {
						atLog = op.stoppedError()
						<-finishLog
					}
					f.logf(format, args...)
				}
				before := len(f.store.puts)
				done := make(chan error, 1)
				go func() { done <- f.service.processSealed(t.Context(), j, op, gen) }()
				heartbeat := func() {
					synctest.Wait()
					d := f.service.heartbeatInterval()
					f.clocks.advance(d)
					f.store.advance(d)
					time.Sleep(d)
					synctest.Wait()
				}
				heartbeat()
				close(finishRead)
				heartbeat()
				close(finishLog)
				err := <-done

				for _, got := range []error{atLog, err} {
					var failed *heldCheckError
					if !errors.As(got, &failed) || failed.check != tc.check {
						t.Fatalf("stop at log = %v, processSealed = %v, want check %d for both", atLog, err, tc.check)
					}
				}
				if puts := f.store.puts[before:]; !slices.Equal(puts, []string{f.name}) {
					t.Fatalf("writes = %q, want one renewal during the read", puts)
				}
				record, _, _ := f.openWorkerOp(t, f.service)
				if record.Status != j.Status || record.RequestCounts != j.RequestCounts ||
					record.LeaseOwner != j.LeaseOwner || record.LeaseUntil <= j.LeaseUntil {
					t.Fatalf("expected only a lease extension, got status %s, counts %+v, lease until %d",
						record.Status, record.RequestCounts, record.LeaseUntil)
				}
				if calls := f.executor.snapshotCalls(); len(calls) != 0 {
					t.Fatalf("executor calls = %d, want none during recovery", len(calls))
				}
			})
		})
	}
}
