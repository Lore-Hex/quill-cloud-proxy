package batch

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// permissionEnd says when, in the request at which it ends, the epoch's
// permission ends.
type permissionEnd int

const (
	// endBeforeSend: as the request is about to be sent, as in a wait for
	// the store's token.
	endBeforeSend permissionEnd = iota
	// endOnTheWay: while the request is on its way; the store answers it
	// as it would have.
	endOnTheWay
	// endWithAnError: while the request is on its way; the store answers
	// a read with an error, and a write, made, with an error as for a lost
	// answer.
	endWithAnError
)

func (e permissionEnd) String() string {
	return [...]string{"before the send", "on the way", "on the way, with an error"}[e]
}

// storeRequest is one request the create asked of the store: its method
// and object name, and whether it was sent. One whose send check refused
// it was not.
type storeRequest struct {
	method, name string
	sent         bool
}

func (r storeRequest) String() string {
	if r.sent {
		return r.method + " " + r.name
	}
	return r.method + " " + r.name + " (refused)"
}

// endingStore is the fixture's store behind a check like the one its
// transport makes: each request asks the send check its context carries,
// as it is sent, and one the check refuses is not sent. At the request
// that endsAt picks, the epoch's permission ends, as end says. The store
// notes every request asked, and every request sent after the end.
type endingStore struct {
	*fakeTimedStore
	f      *sealedFixture
	endsAt func(asked []storeRequest, method, name string) bool
	end    permissionEnd

	mu       sync.Mutex
	asked    []storeRequest
	ended    bool
	afterEnd []string
}

// endPermission ends the epoch's permission: its running time is over.
func (s *endingStore) endPermission() {
	s.f.clocks.advanceRunning(heldPermissionFor)
	s.mu.Lock()
	s.ended = true
	s.mu.Unlock()
}

// send is the asking of one request: it reports whether the permission
// ends while the request is on its way, or the check's refusal.
func (s *endingStore) send(ctx context.Context, method, name string) (bool, error) {
	s.mu.Lock()
	here := !s.ended && s.endsAt != nil && s.endsAt(s.asked, method, name)
	s.asked = append(s.asked, storeRequest{method: method, name: name})
	at := len(s.asked) - 1
	s.mu.Unlock()
	if here && s.end == endBeforeSend {
		s.endPermission()
	}
	if err := sendcheck.Check(ctx); err != nil {
		return false, err
	}
	s.mu.Lock()
	s.asked[at].sent = true
	if s.ended {
		s.afterEnd = append(s.afterEnd, method+" "+name)
	}
	s.mu.Unlock()
	return here && s.end != endBeforeSend, nil
}

func (s *endingStore) Get(ctx context.Context, name string) (StoredObject, error) {
	endsOnTheWay, err := s.send(ctx, "GET", name)
	if err != nil {
		return StoredObject{}, err
	}
	object, err := s.fakeTimedStore.Get(ctx, name)
	if endsOnTheWay {
		s.endPermission()
		if s.end == endWithAnError {
			return StoredObject{}, errors.New("store: read failed")
		}
	}
	return object, err
}

func (s *endingStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	endsOnTheWay, err := s.send(ctx, "PUT", name)
	if err != nil {
		return StoredObject{}, err
	}
	object, err := s.fakeTimedStore.Put(ctx, name, data, condition)
	if endsOnTheWay {
		s.endPermission()
		if s.end == endWithAnError && err == nil {
			return StoredObject{}, errors.New("store: connection reset")
		}
	}
	return object, err
}

func (s *endingStore) Delete(ctx context.Context, name string, generation int64) error {
	if _, err := s.send(ctx, "DELETE", name); err != nil {
		return err
	}
	return s.fakeTimedStore.Delete(ctx, name, generation)
}

func (s *endingStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if _, err := s.send(ctx, "LIST", prefix); err != nil {
		return nil, "", err
	}
	return s.fakeTimedStore.List(ctx, prefix, limit, pageToken)
}

func (s *endingStore) requests() []storeRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

// nth picks the nth request (1 is the first) of this method and name.
func nth(n int, method, name string) func([]storeRequest, string, string) bool {
	return func(asked []storeRequest, m, o string) bool {
		if m != method || o != name {
			return false
		}
		seen := 0
		for _, r := range asked {
			if r.method == method && r.name == name {
				seen++
			}
		}
		return seen == n-1
	}
}

// sealedCreateShape is what the store holds, or comes to hold, as a sealed
// create is sent: the create's way through the store.
type sealedCreateShape struct {
	name string
	// set prepares the fixture's store for the create of batchInfo, sent
	// as body.
	set func(t *testing.T, f *sealedFixture, body []byte, batchInfo sealedfmt.Batch)
	// answer is the create's answer while the permission lasts.
	answer int
}

// forgetOpenedManifests empties the instance's memory of opened manifests,
// as it is on an instance that has not opened the job, or once the job's
// manifest is no longer kept.
func forgetOpenedManifests(f *sealedFixture) {
	p := f.service.storage.protector
	p.mu.Lock()
	defer p.mu.Unlock()
	p.manifests = nil
}

func sealedCreateShapes() []sealedCreateShape {
	return []sealedCreateShape{
		{name: "nothing is stored", answer: http.StatusAccepted},
		{
			name: "the job is stored",
			set: func(t *testing.T, f *sealedFixture, body []byte, _ sealedfmt.Batch) {
				if status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body); apiErr != nil || status != http.StatusAccepted {
					t.Fatalf("first CreateSealed = (%d, %q, %#v)", status, answer, apiErr)
				}
			},
			answer: http.StatusOK,
		},
		{
			name: "the job is stored, and its manifest is not kept",
			set: func(t *testing.T, f *sealedFixture, body []byte, _ sealedfmt.Batch) {
				if status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body); apiErr != nil || status != http.StatusAccepted {
					t.Fatalf("first CreateSealed = (%d, %q, %#v)", status, answer, apiErr)
				}
				forgetOpenedManifests(f)
			},
			answer: http.StatusOK,
		},
		{
			name: "a manifest of the job is stored",
			set: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch) {
				data, _ := sealManifestFor(t, f, sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix()))
				putUnseen(f.store, manifestObjectName(batchInfo.ID), data)
			},
			answer: http.StatusAccepted,
		},
		{
			name: "the manifest write meets another writer's",
			set: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch) {
				data, _ := sealManifestFor(t, f, sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix()))
				f.store.beforePut = func(name string) error {
					if name == manifestObjectName(batchInfo.ID) {
						f.store.beforePut = nil
						putUnseen(f.store, name, data)
					}
					return nil
				}
			},
			answer: http.StatusAccepted,
		},
		{
			name: "the input write meets another writer's that does not stand",
			set: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch) {
				f.store.beforePut = func(name string) error {
					if name == inputObjectName(batchInfo.ID) {
						f.store.beforePut = nil
						putUnseen(f.store, name, []byte("not an input"))
					}
					return nil
				}
			},
			answer: http.StatusServiceUnavailable,
		},
		{
			name: "the record write's answer is lost",
			set: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch) {
				f.store.afterPut = func(name string) error {
					if name == activeJobName(batchInfo.ID) {
						return errors.New("store: connection reset")
					}
					return nil
				}
			},
			answer: http.StatusOK,
		},
		{
			name: "the record write's answer is lost, and the manifest is no longer kept",
			set: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch) {
				f.store.afterPut = func(name string) error {
					if name == activeJobName(batchInfo.ID) {
						forgetOpenedManifests(f)
						return errors.New("store: connection reset")
					}
					return nil
				}
			},
			answer: http.StatusOK,
		},
		{
			name: "the record write's outcome is not known",
			set: func(t *testing.T, f *sealedFixture, _ []byte, batchInfo sealedfmt.Batch) {
				f.store.beforePut = func(name string) error {
					if name == activeJobName(batchInfo.ID) {
						return errors.New("store: timeout")
					}
					return nil
				}
			},
			answer: http.StatusServiceUnavailable,
		},
	}
}

// requestPicker picks, for the create of a batch, the request at which the
// permission ends: of the requests asked so far, and the method and name of
// the one being asked.
type requestPicker func(batchInfo sealedfmt.Batch) func(asked []storeRequest, method, name string) bool

// sendSealedCreate sends the create of a new fixture in the shape, over an
// ending store that ends the permission where pick says.
func sendSealedCreate(t *testing.T, shape sealedCreateShape, pick requestPicker, end permissionEnd) (*sealedFixture, *endingStore, sealedfmt.Batch, int, []byte, *APIError) {
	t.Helper()
	f := newSealedFixture(t)
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	if shape.set != nil {
		shape.set(t, f, body, batchInfo)
	}
	store := &endingStore{fakeTimedStore: f.store, f: f, end: end}
	if pick != nil {
		store.endsAt = pick(batchInfo)
	}
	f.service.store = store
	f.clearLogs()
	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	return f, store, batchInfo, status, answer, apiErr
}

// sealedRefusedLines are the create's refusal lines among the fixture's
// log lines, in their order.
func sealedRefusedLines(f *sealedFixture) []string {
	var lines []string
	for _, line := range f.logLines() {
		if strings.HasPrefix(line, "batch.sealed_refused ") {
			lines = append(lines, line)
		}
	}
	return lines
}

// isKeyUnavailable reports whether an answer is the one for a key that is
// not usable: 503 sealing_key_unavailable, to be asked again in 5 seconds.
func isKeyUnavailable(status int, apiErr *APIError) bool {
	return status == 0 && apiErr != nil && apiErr.Status == http.StatusServiceUnavailable &&
		apiErr.Code == "sealing_key_unavailable" && apiErr.RetryAfter == 5
}

// Once the epoch's permission was given, every store request the sealed
// create makes carries the permission's check, and the store asks it as the
// request is sent. Whichever request of the create the permission ends at,
// in whatever shape the store is, and whether it ends before the request is
// sent, while it is on its way, or while it is on its way and the store
// answers with an error, no request is sent after the end, and the create's
// answer is the one for a key that is not usable: it says nothing of the
// job. While the permission lasts, each shape has its own answer.
func TestSealedCreateSendsNothingOnceThePermissionHasEnded(t *testing.T) {
	for _, shape := range sealedCreateShapes() {
		t.Run(shape.name, func(t *testing.T) {
			_, store, info, status, answer, apiErr := sendSealedCreate(t, shape, nil, endBeforeSend)
			if status != shape.answer && (apiErr == nil || apiErr.Status != shape.answer) {
				t.Fatalf("while permitted, CreateSealed = (%d, %q, %#v), want %d", status, answer, apiErr, shape.answer)
			}
			permitted := store.requests()
			// The first summary look precedes the permission, like the
			// marker read on the fixture's store. Every request from
			// the active name onward must carry the send check.
			if len(permitted) < 2 || permitted[0] != (storeRequest{"GET", summaryNameOf(t, info.ID), true}) ||
				permitted[1] != (storeRequest{"GET", activeJobName(info.ID), true}) {
				t.Fatalf("want summary then active record, got %v", permitted)
			}
			t.Logf("the create's requests while permitted: %v", permitted)
			for _, r := range permitted {
				if !r.sent {
					t.Fatalf("while permitted, a request was refused: %v", permitted)
				}
			}
			for k := 2; k <= len(permitted); k++ {
				for _, end := range []permissionEnd{endBeforeSend, endOnTheWay, endWithAnError} {
					at := func(sealedfmt.Batch) func([]storeRequest, string, string) bool {
						return func(asked []storeRequest, _, _ string) bool { return len(asked) == k-1 }
					}
					_, store, _, status, answer, apiErr := sendSealedCreate(t, shape, at, end)
					if !store.ended {
						t.Fatalf("request %d (%s), ending %v: the permission did not end; requests %v", k, permitted[k-1], end, store.requests())
					}
					if len(store.afterEnd) != 0 {
						t.Errorf("request %d (%s), ending %v: sent after the permission ended: %v", k, permitted[k-1], end, store.afterEnd)
					}
					if !isKeyUnavailable(status, apiErr) {
						t.Errorf("request %d (%s), ending %v: CreateSealed = (%d, %q, %#v), want 503 sealing_key_unavailable retry=5", k, permitted[k-1], end, status, answer, apiErr)
					}
				}
			}
		})
	}
}

// The ends of the permission that matter most, each on its own, with what
// the create asked of the store and logged.
func TestSealedCreateSaysNothingOfTheJobOnceThePermissionHasEnded(t *testing.T) {
	shape := func(name string) sealedCreateShape {
		for _, s := range sealedCreateShapes() {
			if s.name == name {
				return s
			}
		}
		t.Fatalf("no shape %q", name)
		return sealedCreateShape{}
	}
	for _, tc := range []struct {
		name  string
		shape string
		// endsAt picks the request at which the permission ends.
		endsAt requestPicker
		end    permissionEnd
		// check looks at what the create asked of the store.
		check func(t *testing.T, batchInfo sealedfmt.Batch, asked []storeRequest)
	}{
		{
			name:  "in the record write, whose answer is a connection error",
			shape: "nothing is stored",
			endsAt: func(b sealedfmt.Batch) func([]storeRequest, string, string) bool {
				return nth(1, "PUT", activeJobName(b.ID))
			},
			end: endWithAnError,
			check: func(t *testing.T, b sealedfmt.Batch, asked []storeRequest) {
				// The confirmation asks for the active name, is refused, and
				// does not go on to the finished name.
				last := asked[len(asked)-1]
				if last.method != "GET" || last.name != activeJobName(b.ID) || last.sent ||
					asked[len(asked)-2].name != activeJobName(b.ID) {
					t.Fatalf("requests %v, want the record write and then one refused read of it", asked)
				}
			},
		},
		{
			name:  "at the first read of the confirmation",
			shape: "the record write's answer is lost",
			endsAt: func(b sealedfmt.Batch) func([]storeRequest, string, string) bool {
				return nth(2, "GET", activeJobName(b.ID))
			},
			end: endOnTheWay,
			check: func(t *testing.T, b sealedfmt.Batch, asked []storeRequest) {
				// The record read was sent while permitted. Opening the
				// record asks the permission before anything else, and the
				// confirmation ends there, before the finished name.
				written := slices.IndexFunc(asked, func(r storeRequest) bool { return r.method == "PUT" && r.name == activeJobName(b.ID) })
				want := []storeRequest{
					{method: "GET", name: activeJobName(b.ID), sent: true},
				}
				if written < 0 || !slices.Equal(asked[written+1:], want) {
					t.Fatalf("requests %v, want after the record write %v", asked, want)
				}
			},
		},
		{
			name:  "in a manifest write that meets another writer's",
			shape: "the manifest write meets another writer's",
			endsAt: func(b sealedfmt.Batch) func([]storeRequest, string, string) bool {
				return nth(1, "PUT", manifestObjectName(b.ID))
			},
			end: endOnTheWay,
			check: func(t *testing.T, b sealedfmt.Batch, asked []storeRequest) {
				last := asked[len(asked)-1]
				if last.method != "GET" || last.name != manifestObjectName(b.ID) || last.sent {
					t.Fatalf("requests %v, want the manifest read after the write refused", asked)
				}
			},
		},
		{
			name:  "with a store error, in the read of a manifest to take up",
			shape: "nothing is stored",
			endsAt: func(b sealedfmt.Batch) func([]storeRequest, string, string) bool {
				return nth(1, "GET", manifestObjectName(b.ID))
			},
			end: endWithAnError,
		},
		{
			name:  "with a store error, in the read of the input",
			shape: "nothing is stored",
			endsAt: func(b sealedfmt.Batch) func([]storeRequest, string, string) bool {
				return nth(1, "GET", inputObjectName(b.ID))
			},
			end: endWithAnError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, store, made, status, answer, apiErr := sendSealedCreate(t, shape(tc.shape), tc.endsAt, tc.end)
			if !store.ended {
				t.Fatalf("the permission did not end; requests %v", store.requests())
			}
			if len(store.afterEnd) != 0 {
				t.Fatalf("sent after the permission ended: %v", store.afterEnd)
			}
			if !isKeyUnavailable(status, apiErr) {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 503 sealing_key_unavailable retry=5", status, answer, apiErr)
			}
			// The line keeps the stage at which the answer was found, a
			// storage error in each of these, and it is the only one: the
			// way out answers with the key without writing another.
			if lines := sealedRefusedLines(f); !slices.Equal(lines, []string{"batch.sealed_refused stage=storage"}) {
				t.Fatalf("refusal lines = %v, want the storage stage alone", lines)
			}
			if tc.check != nil {
				tc.check(t, made, store.requests())
			}
		})
	}

	// While permission lasts, an unconfirmed write names the batch
	// after checking both records and the summary.
	f, store, batchInfo, status, answer, apiErr := sendSealedCreate(t, shape("the record write's outcome is not known"), nil, endBeforeSend)
	if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "batch_unavailable" ||
		apiErr.Message != "could not confirm creation of batch "+batchInfo.ID || apiErr.RetryAfter != 0 {
		t.Fatalf("CreateSealed = (%d, %q, %#v), want 503 batch_unavailable naming the batch", status, answer, apiErr)
	}
	asked := store.requests()
	want := []storeRequest{
		{method: "GET", name: activeJobName(batchInfo.ID), sent: true},
		{method: "GET", name: terminalJobName(batchInfo.ID), sent: true},
		{method: "GET", name: summaryNameOf(t, batchInfo.ID), sent: true},
	}
	if len(asked) < len(want) || !slices.Equal(asked[len(asked)-len(want):], want) {
		t.Fatalf("requests %v, want confirmation reads %v", asked, want)
	}
	if lines := f.logLines(); !slices.Contains(lines, "batch.sealed_refused stage=storage") {
		t.Fatalf("logs = %v, want the storage stage", lines)
	}
}

// tokenWaitEnding is a token source that ends the epoch's permission while
// the store waits for its token, at its nth call.
type tokenWaitEnding struct {
	mu    sync.Mutex
	n     int
	calls int
	end   func()
}

func (s *tokenWaitEnding) Token(context.Context) (string, error) {
	s.mu.Lock()
	s.calls++
	here := s.calls == s.n
	s.mu.Unlock()
	if here {
		s.end()
	}
	return "token", nil
}

// The store sends a request after it has its token, and the wait for the
// token can outlast the permission. The permission's check is asked at the
// send, after the wait: no request reaches the store's transport once the
// permission has ended in the wait, whether it is the read of the active
// name, of the finished name or of a manifest to take up. The marker read
// stays on the store it was made on: it comes before the permission.
func TestSealedCreateSendsNothingAfterAPermissionThatEndedInATokenWait(t *testing.T) {
	// The first token is for the summary look before the permission.
	for n, read := range []string{"the active name", "the finished name", "the summary again", "a manifest to take up"} {
		t.Run(read, func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			var mu sync.Mutex
			ended := false
			var sent, afterEnd []string
			tokens := &tokenWaitEnding{n: n + 2, end: func() {
				f.clocks.advanceRunning(heldPermissionFor)
				mu.Lock()
				ended = true
				mu.Unlock()
			}}
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				mu.Lock()
				defer mu.Unlock()
				sent = append(sent, request.Method+" "+request.URL.EscapedPath())
				if ended {
					afterEnd = append(afterEnd, request.Method+" "+request.URL.EscapedPath())
				}
				return jsonResponse(http.StatusNotFound, `{}`), nil
			})
			f.service.store = NewGCSStoreForTest("bucket", &http.Client{Transport: transport}, tokens)
			clearStoreActivity(f.store)

			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			mu.Lock()
			defer mu.Unlock()
			if !ended || len(sent) != n+1 || !strings.Contains(sent[0], "final") {
				t.Fatalf("the permission ended: %v, after %d requests sent: %v", ended, len(sent), sent)
			}
			if len(afterEnd) != 0 {
				t.Fatalf("sent after the permission ended in the token wait: %v", afterEnd)
			}
			if !isKeyUnavailable(status, apiErr) {
				t.Fatalf("CreateSealed = (%d, %q, %#v), want 503 sealing_key_unavailable retry=5", status, answer, apiErr)
			}
			if !slices.Equal(f.store.gets, []string{lostMarkerName(batchInfo.ID)}) {
				t.Fatalf("the fixture's store was asked %v, want the marker read alone", f.store.gets)
			}
			for _, request := range sent {
				if strings.Contains(request, "lost") {
					t.Fatalf("the marker read went to the transport: %v", sent)
				}
			}
		})
	}
}
