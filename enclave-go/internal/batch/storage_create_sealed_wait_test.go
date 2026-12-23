package batch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// sealedCreateAnswer is what CreateSealed returned.
type sealedCreateAnswer struct {
	status int
	body   []byte
	apiErr *APIError
}

func (a sealedCreateAnswer) String() string {
	return fmt.Sprintf("(%d, %q, %#v)", a.status, a.body, a.apiErr)
}

// sealedCreateAnswered runs the create in a goroutine of its own and returns
// the channel its answer comes on.
func sealedCreateAnswered(ctx context.Context, f *sealedFixture, body []byte) <-chan sealedCreateAnswer {
	answered := make(chan sealedCreateAnswer, 1)
	go func() {
		status, answer, apiErr := f.service.CreateSealed(ctx, "owner", body)
		answered <- sealedCreateAnswer{status: status, body: answer, apiErr: apiErr}
	}()
	return answered
}

// permissionAsker names the function that asked for the epoch's
// permission: the first caller on the question's stack that is neither the
// keyring nor one of the permission's own functions.
func permissionAsker() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for {
		frame, more := frames.Next()
		name := frame.Function[strings.LastIndex(frame.Function, "/")+1:]
		switch {
		case name == "batch.permissionAsker",
			strings.HasPrefix(name, "batch.(*lockingKeyring)."),
			name == "batch.(*permittedKeys).MayUse",
			name == "batch.(*permittedKeys).until",
			name == "batch.(*permittedKeys).permit",
			name == "batch.(*permittedSealedKeys).mayUse":
		default:
			return name
		}
		if !more {
			return ""
		}
	}
}

// lockingKeyring is the keyring that the create's questions for its
// epoch's permission ask beside the permission table. The nth question
// whose asker asks picks takes the table's lock right before the table is
// asked, and closes holding: that question then waits for the lock until
// the test lets it go.
type lockingKeyring struct {
	HeldKeyring
	permissions *heldPermissions
	asks        func(asker string) bool
	nth         int
	holding     chan struct{}

	mu   sync.Mutex
	seen int
}

func (k *lockingKeyring) Has(epoch format3.EpochID) bool {
	held := k.HeldKeyring.Has(epoch)
	if k.asks(permissionAsker()) {
		k.mu.Lock()
		k.seen++
		here := k.seen == k.nth
		k.mu.Unlock()
		if here {
			k.permissions.mu.Lock()
			close(k.holding)
		}
	}
	return held
}

// readOnceHolding has the permission table's custody clock close the
// channel it returns at its first reading once holding is closed. A
// question that reads the clocks before it waits for the table's lock lets
// the test know at once; one that reads them with the permission's end in
// hand cannot before the lock is free, and the test goes on after a short
// wait.
func readOnceHolding(permissions *heldPermissions, holding <-chan struct{}) <-chan struct{} {
	read := make(chan struct{})
	var once sync.Once
	custody := permissions.clocks.Custody
	permissions.clocks.Custody = func() time.Time {
		now := custody()
		select {
		case <-holding:
			once.Do(func() { close(read) })
		default:
		}
		return now
	}
	return read
}

// A question for the epoch's permission that has to wait for the
// permission table is answered by the time it has the table, not by the
// time it was asked. Here the question right before one of the create's
// acts waits for the table while the permission ends on both clocks: the
// signature of the receipt, the opening of the create's recipient, the
// opening of its first request, and the way out of an answer that is not
// signed, for a manifest under the id that does not open. None of these
// acts is made once the permission has ended, and the answer is the key's.
// When the permission lasts through the same wait, the answer is the one
// the create gives without it.
func TestSealedCreateQuestionThatWaitsForThePermissionIsAnsweredAfterTheWait(t *testing.T) {
	accepted := func(a sealedCreateAnswer) bool { return a.apiErr == nil && a.status == http.StatusAccepted }
	cases := []struct {
		name    string
		asks    func(asker string) bool
		nth     int
		prepare func(f *sealedFixture, batchInfo sealedfmt.Batch)
		lasting func(a sealedCreateAnswer) bool
	}{
		{
			name:    "the signature of the receipt",
			asks:    func(asker string) bool { return strings.HasSuffix(asker, ".(*permittedSealedSigner).until") },
			nth:     1,
			lasting: accepted,
		},
		{
			name:    "the opening of the create's recipient",
			asks:    func(asker string) bool { return strings.HasSuffix(asker, ".(*permittedSealedKeys).openCreate") },
			nth:     1,
			lasting: accepted,
		},
		{
			name:    "the opening of the first request",
			asks:    func(asker string) bool { return strings.HasSuffix(asker, ".(*permittedOpener).Open") },
			nth:     1,
			lasting: accepted,
		},
		{
			// The create asks before it acts under the permission; the
			// answer that is not signed asks again when it is sent, which
			// for CreateSealed is as it returns.
			name: "the way out of an answer that is not signed",
			asks: func(asker string) bool { return strings.HasSuffix(asker, ".SealedAnswer.Held") },
			nth:  1,
			prepare: func(f *sealedFixture, batchInfo sealedfmt.Batch) {
				putUnseen(f.store, manifestObjectName(batchInfo.ID), []byte("not a manifest"))
			},
			lasting: func(a sealedCreateAnswer) bool {
				return a.apiErr != nil && a.apiErr.Status == http.StatusInternalServerError && a.apiErr.Code == "batch_state_invalid"
			},
		},
	}
	for _, tc := range cases {
		for _, ends := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, the permission ends in the wait: %v", tc.name, ends), func(t *testing.T) {
				f := newSealedFixture(t)
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				if tc.prepare != nil {
					tc.prepare(f, batchInfo)
				}
				permissions := f.service.storage.marks.permissions
				holding := make(chan struct{})
				keys := f.service.storage.sealed.keys
				locking := &lockingKeyring{HeldKeyring: keys.keyring, permissions: permissions, asks: tc.asks, nth: tc.nth, holding: holding}
				keys.keyring = locking
				f.service.storage.signer.keys.keyring = locking
				read := readOnceHolding(permissions, holding)

				answered := sealedCreateAnswered(t.Context(), f, body)
				select {
				case <-holding:
				case got := <-answered:
					t.Fatalf("CreateSealed = %v before the question waited", got)
				}
				select {
				case <-read:
				case <-time.After(200 * time.Millisecond):
				}
				if ends {
					f.clocks.advance(heldPermissionFor)
				}
				_, contexts, requests, signatures := f.sealed.counts()
				permissions.mu.Unlock()
				got := <-answered

				if !ends {
					if !tc.lasting(got) {
						t.Fatalf("CreateSealed = %v with the permission lasting through the wait", got)
					}
					return
				}
				if !isKeyUnavailable(got.status, got.apiErr) {
					t.Fatalf("CreateSealed = %v, want 503 sealing_key_unavailable retry=5", got)
				}
				_, contextsAfter, requestsAfter, signaturesAfter := f.sealed.counts()
				if contextsAfter != contexts || requestsAfter != requests || signaturesAfter != signatures {
					t.Fatalf("once the permission had ended the keyring opened %d contexts and %d requests and signed %d times, want none of these",
						contextsAfter-contexts, requestsAfter-requests, signaturesAfter-signatures)
				}
			})
		}
	}
}

// The transport makes its last check once a request has its connection,
// after the caller's own hook for that moment. A hook that waits, here for
// the permission table while the epoch's permission ends, comes before that
// check, and the check is answered after the wait: the store reads no
// request once the permission has ended, and the answer is the key's. When
// the permission lasts through the same wait, the request is read.
func TestSealedCreateSendsNothingAfterAWaitBeforeTheConnectionsCheck(t *testing.T) {
	for _, ends := range []bool{true, false} {
		t.Run(fmt.Sprintf("the permission ends in the wait: %v", ends), func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			permissions := f.service.storage.marks.permissions
			holding := make(chan struct{})
			read := readOnceHolding(permissions, holding)

			// The store's end of each connection reads one request and
			// answers it with "not found".
			var mu sync.Mutex
			ended := false
			var received, afterEnd []string
			var peers sync.WaitGroup
			transport := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				near, far := net.Pipe()
				peers.Add(1)
				go func() {
					defer peers.Done()
					defer far.Close()
					request, err := http.ReadRequest(bufio.NewReader(far))
					if err != nil {
						return
					}
					_, _ = io.Copy(io.Discard, request.Body)
					mu.Lock()
					received = append(received, request.Method+" "+request.URL.EscapedPath())
					if ended {
						afterEnd = append(afterEnd, request.Method+" "+request.URL.EscapedPath())
					}
					mu.Unlock()
					_, _ = io.WriteString(far, "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
				}()
				return near, nil
			}}
			f.service.store = NewGCSStoreForTest("bucket", &http.Client{Transport: transport}, fixedAccessToken("token"))
			// The first connection reads the summary before permission
			// is asked. Pause the first permitted connection as before.
			var connections atomic.Int32
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
				if connections.Add(1) == 2 {
					permissions.mu.Lock()
					close(holding)
				}
			}})

			answered := sealedCreateAnswered(ctx, f, body)
			select {
			case <-holding:
			case got := <-answered:
				t.Fatalf("CreateSealed = %v before a request had its connection", got)
			}
			select {
			case <-read:
			case <-time.After(200 * time.Millisecond):
			}
			if ends {
				f.clocks.advance(heldPermissionFor)
			}
			mu.Lock()
			ended = ends
			mu.Unlock()
			permissions.mu.Unlock()
			got := <-answered
			peers.Wait()

			mu.Lock()
			defer mu.Unlock()
			summaryRead := "GET /storage/v1/b/bucket/o/" + url.PathEscape(summaryNameOf(t, batchInfo.ID))
			if len(received) == 0 || received[0] != summaryRead {
				t.Fatalf("want the summary first, got %v", received)
			}
			if !ends {
				activeRead := "GET /storage/v1/b/bucket/o/" + url.PathEscape(activeJobName(batchInfo.ID))
				if len(received) < 2 || received[1] != activeRead {
					t.Fatalf("with permission, want the active name immediately after the summary, got %v", received)
				}
				return
			}
			if len(received) != 1 {
				t.Fatalf("permission ended, want only the first summary read, got %v", received)
			}
			if len(afterEnd) != 0 {
				t.Fatalf("the store read %v after the permission ended", afterEnd)
			}
			if !isKeyUnavailable(got.status, got.apiErr) {
				t.Fatalf("CreateSealed = %v, want 503 sealing_key_unavailable retry=5", got)
			}
		})
	}
}

// The create's line for the part under the permission is written before
// the way out asks for the permission. A logger that is slow, here one
// during whose write the permission ends, comes before that question: the
// answer is then the key's, which says nothing of the job, and the line
// keeps the stage at which the answer was found, once. While the
// permission lasts, the answers stand: a write that could not be confirmed
// names the batch, and a damaged record is stored state that is not valid.
func TestSealedCreateLineComesBeforeTheWayOutsQuestion(t *testing.T) {
	errLost := errors.New("connection reset by peer")
	cases := []struct {
		name    string
		prepare func(f *sealedFixture, id string)
		stage   string
		lasting func(id string, a sealedCreateAnswer) bool
	}{
		{
			name: "a record write whose answer is lost and whose record is not found",
			prepare: func(f *sealedFixture, id string) {
				f.store.beforePut = func(name string) error {
					if name == activeJobName(id) {
						return errLost
					}
					return nil
				}
			},
			stage: "storage",
			lasting: func(id string, a sealedCreateAnswer) bool {
				return a.apiErr != nil && a.apiErr.Status == http.StatusServiceUnavailable && a.apiErr.Code == "batch_unavailable" &&
					a.apiErr.Message == "could not confirm creation of batch "+id
			},
		},
		{
			name:    "a damaged record",
			prepare: func(f *sealedFixture, id string) { putUnseen(f.store, activeJobName(id), []byte("{")) },
			stage:   "stored",
			lasting: func(_ string, a sealedCreateAnswer) bool {
				return a.apiErr != nil && a.apiErr.Status == http.StatusInternalServerError && a.apiErr.Code == "batch_state_invalid"
			},
		},
	}
	for _, tc := range cases {
		for _, ends := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, the permission ends in the line: %v", tc.name, ends), func(t *testing.T) {
				f := newSealedFixture(t)
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				tc.prepare(f, batchInfo.ID)
				if ends {
					f.service.logf = func(format string, args ...any) {
						f.logf(format, args...)
						if strings.HasPrefix(format, "batch.sealed_refused ") {
							f.clocks.advance(heldPermissionFor)
						}
					}
				}
				status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
				got := sealedCreateAnswer{status: status, body: answer, apiErr: apiErr}
				if lines := sealedRefusedLines(f); !slices.Equal(lines, []string{"batch.sealed_refused stage=" + tc.stage}) {
					t.Fatalf("refusal lines = %v, want the %s stage once", lines, tc.stage)
				}
				if !ends {
					if !tc.lasting(batchInfo.ID, got) {
						t.Fatalf("CreateSealed = %v with the permission lasting", got)
					}
					return
				}
				if !isKeyUnavailable(status, apiErr) {
					t.Fatalf("CreateSealed = %v, want 503 sealing_key_unavailable retry=5", got)
				}
				if len(answer) != 0 || strings.Contains(apiErr.Message, batchInfo.ID) {
					t.Fatalf("CreateSealed = %v names the batch", got)
				}
			})
		}
	}
}

// Under the create, what is stored under its id is opened for the create:
// each key act made for it asks the permission of the epoch the create
// names, beside the permission of the epoch the stored objects name. Here
// the instance has a permission for the create's epoch from minute 0 and
// one for another epoch from minute 5, and a job is stored under the id.
// The create's permission ends while the job's manifest is read: after that
// nothing is unwrapped and no MAC is made, though the other epoch's
// permission lasts five minutes more, and the answer is the key's. A job
// under the create's own epoch is answered so too. While the create's
// permission lasts, the job under the other epoch is opened, and answered
// as not the create's.
func TestSealedCreateOpensNothingOnceItsOwnEpochsPermissionHasEnded(t *testing.T) {
	cases := []struct {
		name  string
		epoch format3.EpochID
		ends  bool
	}{
		{"a job under another epoch", heldOtherEpoch, true},
		{"a job under the create's epoch", heldTestEpoch, true},
		{"a job under another epoch, the create's permission lasting", heldOtherEpoch, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			permissions := f.service.storage.marks.permissions
			f.clocks.advance(5 * time.Minute)
			f.keys.setUsable(heldOtherEpoch, true)
			permissions.acknowledged(heldLasting(heldOtherEpoch), permissions.sending())

			m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
			m.Epoch = tc.epoch
			manifestBytes, h := sealManifestFor(t, f, m)
			putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
			putUnseen(f.store, activeJobName(batchInfo.ID), sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), nil))
			forgetOpenedManifests(f)
			clearStoreActivity(f.store)

			_, _, unwraps, macs := f.keys.counts()
			ended := false
			if tc.ends {
				f.store.beforeGet = func(_ context.Context, name string) error {
					if name == manifestObjectName(batchInfo.ID) && !ended {
						// Minute 30: the create's permission ends, and the
						// other epoch's lasts.
						ended = true
						f.clocks.advance(heldPermissionFor - 5*time.Minute)
						_, _, unwraps, macs = f.keys.counts()
					}
					return nil
				}
			}
			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			got := sealedCreateAnswer{status: status, body: answer, apiErr: apiErr}
			_, _, unwrapsAfter, macsAfter := f.keys.counts()
			if !tc.ends {
				if apiErr == nil || apiErr.Status != http.StatusInternalServerError || apiErr.Code != "batch_state_invalid" {
					t.Fatalf("CreateSealed = %v, want 500 batch_state_invalid", got)
				}
				if unwrapsAfter == unwraps || macsAfter == macs {
					t.Fatalf("the job was not opened: %d unwraps and %d MACs", unwrapsAfter-unwraps, macsAfter-macs)
				}
				return
			}
			if !ended {
				t.Fatalf("the job's manifest was not read: the store was asked %v", f.store.gets)
			}
			if permissions.has(heldTestEpoch) || !permissions.has(heldOtherEpoch) {
				t.Fatal("at minute 30 the create's permission has to have ended and the other epoch's to last")
			}
			if unwrapsAfter != unwraps || macsAfter != macs {
				t.Fatalf("once the create's permission had ended: %d unwraps and %d MACs, want none", unwrapsAfter-unwraps, macsAfter-macs)
			}
			if !isKeyUnavailable(status, apiErr) {
				t.Fatalf("CreateSealed = %v, want 503 sealing_key_unavailable retry=5", got)
			}
		})
	}
}

// What is at a job's marker name and does not read as a marker is stored
// state that is not valid, whatever the age of the look that found it: an
// owner's read of a managed job and of a Pool job, and a sealed create,
// answer 500 batch_state_invalid and read no record, on a running clock that
// cannot be read as on one that works. Only a look that found nothing there
// is held to the age a read can trust.
func TestWhatDoesNotReadAsAMarkerIsInvalidWhateverTheLooksAge(t *testing.T) {
	for _, kind := range []string{"a managed read", "a Pool read", "a sealed create"} {
		for _, clockFails := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, the running clock fails: %v", kind, clockFails), func(t *testing.T) {
				var (
					store    *fakeTimedStore
					clocks   *fakeClocks
					id, name string
					answer   func() *APIError
				)
				if kind == "a sealed create" {
					f := newSealedFixture(t)
					body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
					store, clocks, id, name = f.store, f.clocks, batchInfo.ID, activeJobName(batchInfo.ID)
					answer = func() *APIError {
						_, _, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
						return apiErr
					}
				} else {
					f := newStorageFixture(t, kind == "a Pool read")
					store, clocks, id, name = f.store, f.clocks, f.id, f.name
					answer = func() *APIError {
						prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
						if prepared != nil {
							prepared.Release()
						}
						return apiErr
					}
				}
				putUnseen(store, lostMarkerName(id), []byte("{"))
				clearStoreActivity(store)

				working := clocks.clocks().Running()
				if clockFails {
					clocks.setRunning(runningClockFailed)
				}
				apiErr := answer()
				clocks.setRunning(working)
				if apiErr == nil || apiErr.Status != http.StatusInternalServerError || apiErr.Code != "batch_state_invalid" {
					t.Fatalf("answer = %#v, want 500 batch_state_invalid", apiErr)
				}
				if gets := slices.Clone(store.gets); slices.Contains(gets, name) || !slices.Contains(gets, lostMarkerName(id)) {
					t.Fatalf("the store was asked %v, want the marker read and no record read", gets)
				}
			})
		}
	}
}
