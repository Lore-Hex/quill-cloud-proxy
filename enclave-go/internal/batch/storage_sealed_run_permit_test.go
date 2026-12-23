package batch

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// Put the run one second before either the job's end or the permission's.
// In the latter case the job has many hours left. In both, clearance is new.
func runBeforeEnd(t *testing.T, nearHardEnd bool) (*sealedRunFixture, *storageOperation) {
	t.Helper()
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	if nearHardEnd {
		moveCustodyTo(t, f, op, time.Unix(op.job.endBound, 0).Add(-time.Second))
	} else {
		f.clocks.advance(heldPermissionFor - time.Second)
		if err := op.clear.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)
	return f, op
}

func TestSealedRunSignerAfterWait(t *testing.T) {
	for _, wait := range []string{"permission lookup", "inside Sign"} {
		for _, tc := range []struct {
			name        string
			nearHardEnd bool
			advance     func(*fakeClocks, time.Duration)
			want        error
		}{
			{"lasting", true, nil, nil},
			{"hard end on custody", true, (*fakeClocks).advanceCustody, errHardEnd},
			{"hard end on running", true, (*fakeClocks).advanceRunning, errHardEnd},
			{"permission on custody", false, (*fakeClocks).advanceCustody, errHeldKeyUnavailable},
			{"permission on running", false, (*fakeClocks).advanceRunning, errHeldKeyUnavailable},
		} {
			t.Run(wait+"/"+tc.name, func(t *testing.T) {
				f, op := runBeforeEnd(t, tc.nearHardEnd)
				keys := f.service.storage.signer
				entered, resume := make(chan struct{}), make(chan struct{})
				if wait == "permission lookup" {
					slow := &slowCheckKeyring{HeldKeyring: keys.keys.keyring}
					slow.arm(func() { close(entered); <-resume })
					keys.keys.keyring = slow
				} else {
					keys.signer = &pausingSigner{SealedSigner: keys.signer, entered: entered, resume: resume}
				}
				_, _, _, before := f.sealed.counts()
				msg := []byte("answer")
				var sig []byte
				result := make(chan error, 1)
				go func() {
					var err error
					sig, err = f.service.sealedSigner(op)(msg)
					result <- err
				}()
				select {
				case <-entered:
				case err := <-result:
					t.Fatalf("signer returned before the wait: %v", err)
				}
				if tc.advance != nil {
					tc.advance(f.clocks, time.Second)
				}
				close(resume)
				err := <-result
				_, _, _, after := f.sealed.counts()
				if !errors.Is(err, tc.want) || !errors.Is(op.stoppedError(), tc.want) {
					t.Fatalf("signer = %v, operation = %v, want %v", err, op.stoppedError(), tc.want)
				}
				if tc.want == nil {
					if after != before+1 || !ed25519.Verify(f.sealed.signingPublicKey(), msg, sig) {
						t.Fatal("live signer did not make one valid signature")
					}
				} else if sig != nil || after != before {
					t.Fatal("the keyring signed after the end")
				}
			})
		}
	}
}

// What ends a worker's right to a signature while the signature waits counts,
// whether it has a time or not, and whichever wait it is: the operation's own,
// before its decision, or the keyring's, after it. Nothing is signed, and the
// operation is stopped by what ended it. With nothing ended, a renewal of the
// lease or the marker of another job in the wait included, the signature is
// made.
func TestSealedRunSignerAfterALossInItsWait(t *testing.T) {
	type loss struct {
		f    *sealedRunFixture
		op   *storageOperation
		stop context.CancelFunc
		now  int64
	}
	for _, wait := range []string{"permission lookup", "inside Sign"} {
		for _, tc := range []struct {
			name string
			lose func(loss)
			want error
		}{
			{"nothing", func(loss) {}, nil},
			{"a renewal", func(l loss) { l.op.renewLease(l.now+7200, time.Now().Add(2*time.Hour)) }, nil},
			{"a refused renewal", func(l loss) { l.op.publishLoss() }, errLeaseLost},
			{"the end of the work", func(l loss) { l.stop() }, context.Canceled},
			{"a shortened lease", func(l loss) { l.op.shortenLease(l.now, time.Time{}) }, errLeaseLost},
			{"another act's refusal", func(l loss) { l.op.stop(errStorageLost) }, errStorageLost},
			{"the end of the clearance", func(l loss) { l.f.clocks.advanceRunning(heldClearFor) }, errHeldNotClear},
			{"the job's marker, seen by a search", func(l loss) {
				l.op.clear.looks.remember(l.f.id, heldMarkerLook{state: markerMarked})
			}, errHeldNotClear},
			{"the job's marker, seen by a read's look", func(l loss) {
				marker := format3.Marker{BatchID: l.f.id, Epoch: heldTestEpoch, Owner: heldTestOwner, Phase: format3.PhaseMarked, At: l.now}
				if _, _, err := writeMarker(context.Background(), l.f.store, marker); err != nil {
					t.Error(err)
				}
				l.f.clocks.advanceRunning(time.Second)
				if look, err := l.op.clear.looks.startingLook(context.Background(), l.f.id); err != nil || !look.givenUp() {
					t.Errorf("the read's look = %+v, %v, want the marker", look, err)
				}
			}, errHeldNotClear},
			{"no marker at the marker's name, found by a renewal", func(l loss) {
				l.f.clocks.advanceRunning(heldClearFor / 2)
				if _, err := l.f.store.Put(context.Background(), lostMarkerName(l.f.id), []byte(`{"other":true}`), PutCondition{}); err != nil {
					t.Error(err)
				}
				if err := l.op.renew(context.Background()); !errors.Is(err, errHeldNotClear) {
					t.Errorf("the renewal = %v, want errHeldNotClear", err)
				}
			}, errHeldNotClear},
			{"a renewal's look that began while the clock could not be read", func(l loss) {
				working := l.f.clocks.clocks().Running()
				l.f.clocks.setRunning(runningClockFailed)
				err := l.op.renew(context.Background())
				l.f.clocks.setRunning(working)
				if !errors.Is(err, errHeldNotClear) {
					t.Errorf("the renewal = %v, want errHeldNotClear", err)
				}
			}, errHeldNotClear},
			{"another job's marker", func(l loss) {
				l.op.clear.looks.remember(managedID(7), heldMarkerLook{state: markerMarked})
			}, nil},
		} {
			t.Run(wait+"/"+tc.name, func(t *testing.T) {
				f := newSealedRunFixture(t)
				_, op, _ := f.openWorkerOp(t, f.service)
				op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)
				work, stop := context.WithCancel(t.Context())
				defer stop()
				now := f.service.now().Unix()
				op.holdLease(work, f.service.now, now+3600, time.Now().Add(time.Hour))
				keys := f.service.storage.signer
				entered, resume := make(chan struct{}), make(chan struct{})
				if wait == "permission lookup" {
					slow := &slowCheckKeyring{HeldKeyring: keys.keys.keyring}
					slow.arm(func() { close(entered); <-resume })
					keys.keys.keyring = slow
				} else {
					keys.signer = &pausingSigner{SealedSigner: keys.signer, entered: entered, resume: resume}
				}
				_, _, _, before := f.sealed.counts()
				message := []byte("answer")
				var sig []byte
				result := make(chan error, 1)
				go func() {
					var err error
					sig, err = f.service.sealedSigner(op)(message)
					result <- err
				}()
				select {
				case <-entered:
				case err := <-result:
					t.Fatalf("signer returned before the wait: %v", err)
				}
				tc.lose(loss{f: f, op: op, stop: stop, now: now})
				close(resume)
				err := <-result
				_, _, _, after := f.sealed.counts()
				if !errors.Is(err, tc.want) || !errors.Is(op.stoppedError(), tc.want) {
					t.Fatalf("signer = %v, operation = %v, want %v", err, op.stoppedError(), tc.want)
				}
				if tc.want == nil {
					if after != before+1 || !ed25519.Verify(f.sealed.signingPublicKey(), message, sig) {
						t.Fatal("a signer that lost nothing did not make one valid signature")
					}
				} else if sig != nil || after != before {
					t.Fatalf("signatures made = %d, want none", after-before)
				}
			})
		}
	}
}

// A lease that is no longer held at all, as after a refused claim, ends the
// right to a signature that was decided under it.
func TestSealedSignatureDoesNotOutliveADroppedLease(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)
	op.holdLease(t.Context(), f.service.now, f.service.now().Unix()+3600, time.Now().Add(time.Hour))
	keys := f.service.storage.sealed.keys
	until, ok := keys.until(op.job.epoch)
	if !ok {
		t.Fatal("no permission")
	}
	until, err := op.decideSignature(until)
	if err != nil || !until.lasts() {
		t.Fatalf("decideSignature: %v, lasts %v", err, until.lasts())
	}
	op.dropLease()
	if until.lasts() {
		t.Fatal("the signature may still be made once the lease was dropped")
	}
}

// The lease in force is the one that a signature is judged by. What replaces
// it while the keyring's last question reads the clocks for the lease as it
// was counts, whatever the old one says at the time that is read: with the
// old lease past, a renewal that ends later keeps the job, and with the old
// lease still good, one that ends earlier loses it. Here the lease ends an
// hour from the start, and the clock is read at a time (at, in seconds from
// the start) once the replacement has come.
func TestSealedSignatureIsJudgedByTheLeaseInForce(t *testing.T) {
	elapsed := func(after time.Duration) time.Time { return time.Now().Add(after) }
	for _, tc := range []struct {
		name  string
		at    int64
		come  func(op *storageOperation, now int64)
		lasts bool
		lost  bool
	}{
		{"not replaced, and past", 3601, func(*storageOperation, int64) {}, false, true},
		{"not replaced", 3599, func(*storageOperation, int64) {}, true, false},
		{"renewed", 3601, func(op *storageOperation, now int64) { op.renewLease(now+7200, elapsed(2*time.Hour)) }, true, false},
		{"renewed to an end that is past", 3601, func(op *storageOperation, now int64) { op.renewLease(now+3600, elapsed(2*time.Hour)) }, false, true},
		{"shortened", 61, func(op *storageOperation, now int64) { op.shortenLease(now+120, elapsed(time.Hour)) }, true, false},
		{"shortened to an end that is past", 61, func(op *storageOperation, now int64) { op.shortenLease(now+60, elapsed(time.Hour)) }, false, true},
		{"shortened to an end that is past on the elapsed clock", 61, func(op *storageOperation, now int64) { op.shortenLease(now+3600, elapsed(-time.Second)) }, false, true},
		{"dropped", 61, func(op *storageOperation, _ int64) { op.dropLease() }, false, false},
		{"dropped, and past", 3601, func(op *storageOperation, _ int64) { op.dropLease() }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixture(t)
			_, op, _ := f.openWorkerOp(t, f.service)
			op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)
			start := f.service.now().Unix()
			at, come := start, func() {}
			clock := func() time.Time {
				first := come
				come = func() {}
				first()
				return time.Unix(at, 0)
			}
			op.holdLease(t.Context(), clock, start+3600, time.Now().Add(time.Hour))
			permission, ok := f.service.storage.sealed.keys.until(op.job.epoch)
			if !ok {
				t.Fatal("no permission")
			}
			until, err := op.decideSignature(permission)
			if err != nil || !until.lasts() {
				t.Fatalf("decideSignature: %v, lasts %v", err, until.lasts())
			}
			come = func() {
				tc.come(op, start)
				at = start + tc.at
			}
			if got := until.lasts(); got != tc.lasts {
				t.Errorf("the signature may be made: %v, want %v", got, tc.lasts)
			}
			if got := op.leaseLost.Load(); got != tc.lost {
				t.Errorf("the job is lost: %v, want %v", got, tc.lost)
			}
			// A loss stays, also once the clock stepped back, and it is the
			// refusal that the operation reports from then on.
			at = start
			if err := op.checkLease(); errors.Is(err, errLeaseLost) != tc.lost {
				t.Errorf("the lease after it: %v, lost %v", err, tc.lost)
			}
			if first := op.stoppedError(); errors.Is(first, errLeaseLost) != tc.lost {
				t.Errorf("the operation's refusal after it: %v, lost %v", first, tc.lost)
			}
		})
	}
}

// The operation's part of a signature's decision is its own. It refuses with
// the reason it has, and it carries the end of the clearance it was given,
// both while the job runs and before the job's hard end is set.
func TestSealedSignatureIsDecidedByTheOperation(t *testing.T) {
	for _, running := range []bool{true, false} {
		t.Run(fmt.Sprintf("running=%v", running), func(t *testing.T) {
			f := newSealedRunFixture(t)
			_, op, _ := f.openWorkerOp(t, f.service)
			if running {
				op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)
			}
			permission, ok := f.service.storage.sealed.keys.until(op.job.epoch)
			if !ok {
				t.Fatal("no permission")
			}
			until, err := op.decideSignature(permission)
			if err != nil || !until.lasts() {
				t.Fatalf("decideSignature: %v, lasts %v", err, until.lasts())
			}
			f.clocks.advanceRunning(heldClearFor)
			if !permission.lasts() || until.lasts() {
				t.Fatalf("after the clearance: permission lasts %v, signature lasts %v", permission.lasts(), until.lasts())
			}
			op.stop(errStorageLost)
			if _, err := op.decideSignature(permission); !errors.Is(err, errStorageLost) {
				t.Fatalf("decideSignature after a refusal: %v, want %v", err, errStorageLost)
			}
		})
	}
}

// What ends the clearance while the operation is still at its own check,
// after the clearance was read, is not lost between that check and the
// keyring's last question.
func TestSealedSignatureLearnsWhatEndsTheClearanceDuringItsCheck(t *testing.T) {
	for _, tc := range []struct {
		name string
		come func(*testing.T, *sealedRunFixture, *storageOperation)
		want bool
	}{
		{"nothing", func(*testing.T, *sealedRunFixture, *storageOperation) {}, true},
		{"the job's marker", func(_ *testing.T, f *sealedRunFixture, op *storageOperation) {
			op.clear.looks.remember(f.id, heldMarkerLook{state: markerMarked})
		}, false},
		{"a look that takes it back", func(t *testing.T, f *sealedRunFixture, op *storageOperation) {
			putObject(t, f.store, lostMarkerName(f.id), []byte(`{"other":true}`))
			if err := op.clear.look(context.Background()); !errors.Is(err, errHeldNotClear) {
				t.Errorf("the look = %v, want errHeldNotClear", err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixture(t)
			_, op, _ := f.openWorkerOp(t, f.service)
			op.setHardEnd(op.job.endBound, f.clocks.clocks().Custody)
			// The lease is asked last in the operation's check, so its clock
			// is read once the clearance has been.
			came := false
			now := func() time.Time {
				if !came {
					came = true
					tc.come(t, f, op)
				}
				return f.service.now()
			}
			op.holdLease(t.Context(), now, f.service.now().Unix()+3600, time.Now().Add(time.Hour))
			permission, ok := f.service.storage.sealed.keys.until(op.job.epoch)
			if !ok {
				t.Fatal("no permission")
			}
			until, err := op.decideSignature(permission)
			if err != nil || !came {
				t.Fatalf("decideSignature: %v, came %v", err, came)
			}
			if got := until.lasts(); got != tc.want {
				t.Fatalf("the signature may be made: %v, want %v", got, tc.want)
			}
		})
	}
}

// Advance one clock inside the clearance lookup of the connection's final
// check. Both a store write and a provider attempt must stop at that end.
func TestSealedRunSendAfterClearanceWait(t *testing.T) {
	for _, route := range []string{"store", "provider"} {
		for _, tc := range []struct {
			name        string
			nearHardEnd bool
			advance     func(*fakeClocks, time.Duration)
			want        error
		}{
			{"lasting", false, nil, nil},
			{"permission on custody", false, (*fakeClocks).advanceCustody, errHeldKeyUnavailable},
			{"permission on running", false, (*fakeClocks).advanceRunning, errHeldKeyUnavailable},
			{"hard end on custody", true, (*fakeClocks).advanceCustody, errHardEnd},
			{"hard end on running", true, (*fakeClocks).advanceRunning, errHardEnd},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				f, op := runBeforeEnd(t, tc.nearHardEnd)
				var connected, checked atomic.Bool
				running := op.clear.looks.running
				op.clear.looks.running = func() time.Duration {
					if connected.Load() && checked.CompareAndSwap(false, true) && tc.advance != nil {
						tc.advance(f.clocks, time.Second)
					}
					return running()
				}
				ctx := httptrace.WithClientTrace(storageContext(t.Context(), op), &httptrace.ClientTrace{
					GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
				})
				received := make(chan bool, 1)
				client := &http.Client{Transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
					local, peer := net.Pipe()
					go func() {
						defer peer.Close()
						req, err := http.ReadRequest(bufio.NewReader(peer))
						received <- err == nil
						if err != nil {
							return
						}
						_, _ = io.Copy(io.Discard, req.Body)
						_ = req.Body.Close()
						_, _ = io.WriteString(peer, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"+`{"generation":"1"}`)
					}()
					return local, nil
				}}}
				var err error
				if route == "store" {
					store := NewGCSStoreForTest("bucket", client, fixedAccessToken("token"))
					_, err = store.Put(ctx, "answer", []byte("sealed"), PutCondition{})
				} else {
					req, makeErr := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.invalid/", nil)
					if makeErr != nil {
						t.Fatal(makeErr)
					}
					var res *http.Response
					res, err = sendcheck.Do(client, req)
					if res != nil {
						_ = res.Body.Close()
					}
				}
				if !checked.Load() {
					t.Fatalf("no clearance lookup after connection acquisition: %v", err)
				}
				if got := <-received; got != (tc.want == nil) || !errors.Is(err, tc.want) || !errors.Is(op.stoppedError(), tc.want) {
					t.Fatalf("peer received = %v, send = %v, operation = %v, want %v", got, err, op.stoppedError(), tc.want)
				}
			})
		}
	}
}

// The caller's check has passed when the handoff starts waiting for the
// operation. The worker must still be allowed when that wait ends. A
// start-margin refusal alone leaves the operation open for earlier items.
func TestSealedRunItemHandoffAfterWait(t *testing.T) {
	for _, tc := range []struct {
		name    string
		advance time.Duration
		want    error
	}{
		{"permission ends", time.Second, errHeldKeyUnavailable},
		{"marker remembered", 0, errHeldNotClear},
		{"at the managed deadline", time.Second, nil},
		{"past the managed deadline", time.Second + time.Nanosecond, errSealedTooLateToStart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, op := runBeforeEnd(t, false)
			if tc.want == nil || tc.want == errSealedTooLateToStart {
				moveCustodyTo(t, f, op, time.Unix(op.job.endBound, 0).Add(-time.Hour-time.Second))
			}
			parent := sealedItemContext(t.Context(), op, f.id, 0)
			holding := make(chan struct{})
			ctx := sendcheck.With(parent, func() error {
				if err := sendcheck.Check(parent); err != nil {
					return err
				}
				op.mu.Lock()
				close(holding)
				return nil
			})
			result := make(chan error, 1)
			go func() {
				_, _, _, err := f.service.executor.Execute(ctx, "owner", "/v1/chat/completions", nil, "item")
				result <- err
			}()
			select {
			case <-holding:
			case err := <-result:
				t.Fatalf("handoff returned before the caller's check finished: %v", err)
			}
			if tc.want == errHeldNotClear {
				op.clear.looks.remember(f.id, heldMarkerLook{state: markerMarked})
			}
			f.clocks.advanceCustody(tc.advance)
			op.mu.Unlock()
			err := <-result
			wantCalls := 0
			if tc.want == nil {
				wantCalls = 1
			}
			if calls := len(f.executor.snapshotCalls()); !errors.Is(err, tc.want) || calls != wantCalls {
				t.Fatalf("handoff = %v with %d calls, want %v with %d", err, calls, tc.want, wantCalls)
			}
			wantStop := tc.want
			if wantStop == errSealedTooLateToStart {
				wantStop = nil
			}
			if err := op.check(); !errors.Is(err, wantStop) {
				t.Fatalf("next operation check = %v, want %v", err, wantStop)
			}
		})
	}
}
