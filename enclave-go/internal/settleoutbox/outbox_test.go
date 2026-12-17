package settleoutbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A body JSON re-encoding would change: HTML-escapable characters, spaces
// after separators, a key order json.Marshal would not produce, and non-ASCII.
const awkwardBody = `{"request_id": "chat<1>&2", "authorization_id":"auth_outbox_1", "z":1,"a":"é", "actual_output_tokens":3}`

func settleTerminal(body string) trustedrouter.FrozenTerminal {
	return trustedrouter.FrozenTerminal{Path: "/internal/gateway/settle", Body: []byte(body), BaseURL: "https://trustedrouter.com"}
}

type memoryStore struct {
	mu        sync.Mutex
	objects   map[string][]byte
	puts      []string
	beforePut func(name string, call int)
	fail      func(name string, attempt int) error
	calls     map[string]int
}

func newMemoryStore() *memoryStore {
	return &memoryStore{objects: map[string][]byte{}, calls: map[string]int{}}
}

func (s *memoryStore) Put(_ context.Context, name string, data []byte, condition batch.PutCondition) (batch.StoredObject, error) {
	s.mu.Lock()
	s.calls[name]++
	call := s.calls[name]
	before := s.beforePut
	s.mu.Unlock()
	if before != nil {
		before(name, call)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		if err := s.fail(name, call); err != nil {
			return batch.StoredObject{}, err
		}
	}
	if condition.Generation != 0 {
		return batch.StoredObject{}, errors.New("outbox must create, not overwrite")
	}
	if _, exists := s.objects[name]; exists {
		return batch.StoredObject{}, batch.ErrPrecondition
	}
	s.objects[name] = append([]byte(nil), data...)
	s.puts = append(s.puts, name)
	return batch.StoredObject{Name: name, Data: data, Generation: int64(len(s.puts))}, nil
}

func (s *memoryStore) callsFor(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[name]
}

func (s *memoryStore) object(name string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.objects[name]
	return data, ok
}

func (s *memoryStore) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.puts...)
}

func testSigner(t *testing.T) *receipt.Signer {
	t.Helper()
	signer, err := receipt.NewSignerFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestEncodeKeepsExactBytesAndSignsReplay(t *testing.T) {
	t.Parallel()
	signer := testSigner(t)
	at := time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC)
	entry := Entry{Terminal: settleTerminal(awkwardBody), Reason: "retry_exhausted", Attempts: 6}

	name, data, err := Encode(entry, signer, at)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, ObjectPrefix+"settle/auth_outbox_1/") || !strings.HasSuffix(name, ".json") {
		t.Fatalf("name = %q", name)
	}
	object, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(object.Body, []byte(awkwardBody)) {
		t.Fatalf("body changed:\n got %s\nwant %s", object.Body, awkwardBody)
	}
	if got := object.Terminal(); got.Path != entry.Terminal.Path || got.BaseURL != "https://trustedrouter.com" || !bytes.Equal(got.Body, entry.Terminal.Body) {
		t.Fatalf("terminal = %+v", got)
	}
	if object.Kind != KindSettle || object.AuthorizationID != "auth_outbox_1" || object.Reason != "retry_exhausted" || object.Attempts != 6 || object.Version != Version {
		t.Fatalf("object = %+v", object)
	}
	if object.WrittenAt != "2026-10-24T12:00:00Z" {
		t.Fatalf("written_at = %q", object.WrittenAt)
	}
	// The body on the wire is base64, never re-encoded JSON.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["body"]) != `"`+base64.StdEncoding.EncodeToString([]byte(awkwardBody))+`"` {
		t.Fatalf("body field = %s", raw["body"])
	}
	for _, forbidden := range []string{"chat<1>", "actual_output_tokens"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("object carries the body in clear: %s", data)
		}
	}

	// The boot auth is exactly what the sweeper will send, verifiable with
	// the writing boot's public key over POST, the path and the body.
	if object.BootKID != signer.Kid() || !strings.HasPrefix(object.BootAuth, "kid="+signer.Kid()+",sig=") {
		t.Fatalf("boot auth = %q kid = %q", object.BootAuth, object.BootKID)
	}
	signature, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(object.BootAuth, "kid="+signer.Kid()+",sig="))
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(signer.JWK().X)
	if err != nil {
		t.Fatal(err)
	}
	digest := spendlease.AuthorizeDigest(http.MethodPost, object.Path, object.Body)
	if !ed25519.Verify(ed25519.PublicKey(publicKey), digest[:], signature) {
		t.Fatal("boot auth does not verify over POST, path and the frozen body")
	}
	wrong := spendlease.AuthorizeDigest(http.MethodPost, object.Path, []byte(awkwardBody+" "))
	if ed25519.Verify(ed25519.PublicKey(publicKey), wrong[:], signature) {
		t.Fatal("boot auth verifies over a different body")
	}
}

func TestEncodeWithoutSignerLeavesBootAuthEmpty(t *testing.T) {
	t.Parallel()
	_, data, err := Encode(Entry{Terminal: settleTerminal(awkwardBody), Reason: "queue_full"}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	object, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if object.BootAuth != "" || object.BootKID != "" {
		t.Fatalf("boot auth = %q kid = %q", object.BootAuth, object.BootKID)
	}
}

func TestEncodeKeepsAFrozenBootAuth(t *testing.T) {
	t.Parallel()
	terminal := settleTerminal(awkwardBody)
	terminal.BootAuth = "kid=original,sig=abc"
	_, data, err := Encode(Entry{Terminal: terminal}, testSigner(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	object, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if object.BootAuth != "kid=original,sig=abc" || object.BootKID != "" {
		t.Fatalf("boot auth = %q kid = %q", object.BootAuth, object.BootKID)
	}
}

func TestEncodeRefusesWhatIsNotATerminal(t *testing.T) {
	t.Parallel()
	for _, terminal := range []trustedrouter.FrozenTerminal{
		{Path: "/internal/gateway/heartbeat", Body: []byte(`{}`)},
		{Path: "/internal/gateway/settle"},
	} {
		if _, _, err := Encode(Entry{Terminal: terminal}, nil, time.Now()); err == nil {
			t.Fatalf("Encode(%+v) succeeded", terminal)
		}
	}
}

func TestObjectNameIsAFunctionOfKindAuthorizationAndBytes(t *testing.T) {
	t.Parallel()
	body := []byte(`{"authorization_id":"auth_1","actual_output_tokens":3}`)
	same := ObjectName(KindSettle, "auth_1", body)
	if same != ObjectName(KindSettle, "auth_1", append([]byte(nil), body...)) {
		t.Fatal("same bytes name different objects")
	}
	if same == ObjectName(KindSettle, "auth_1", []byte(`{"authorization_id":"auth_1","actual_output_tokens":4}`)) {
		t.Fatal("a corrected body names the same object")
	}
	if same == ObjectName(KindRefund, "auth_1", body) {
		t.Fatal("a refund for the same authorization names the settle's object")
	}
	if !strings.HasPrefix(same, ObjectPrefix+"settle/auth_1/") {
		t.Fatalf("name = %q", same)
	}
	for _, id := range []string{"", "a/b", "a b", "a?b", strings.Repeat("x", 129)} {
		if name := ObjectName(KindSettle, id, body); !strings.HasPrefix(name, ObjectPrefix+"settle/unnamed/") {
			t.Fatalf("ObjectName(%q) = %q", id, name)
		}
	}
}

func TestDecodeRefusesTamperedObjects(t *testing.T) {
	t.Parallel()
	_, data, err := Encode(Entry{Terminal: settleTerminal(awkwardBody)}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(){
		"version": func() { fields["version"] = 2 },
		"body": func() {
			fields["body"] = base64.StdEncoding.EncodeToString([]byte(`{"authorization_id":"auth_outbox_1"}`))
		},
		"path": func() { fields["path"] = "/internal/gateway/heartbeat" },
	} {
		original := fields[name]
		mutate()
		tampered, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(tampered); err == nil {
			t.Fatalf("Decode accepted a tampered %s", name)
		}
		fields[name] = original
	}
	if _, err := Decode(data); err != nil {
		t.Fatalf("Decode(untampered) = %v", err)
	}
}

func TestWriteCreatesOnceAndTreatsAnExistingObjectAsDurable(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	writer := NewWriter(store, nil, nil)
	entry := Entry{Terminal: settleTerminal(awkwardBody), Reason: "retry_exhausted", Attempts: 6}

	first, err := writer.Write(t.Context(), entry)
	if err != nil || first.AlreadyDurable {
		t.Fatalf("first Write = %+v, %v", first, err)
	}
	second, err := writer.Write(t.Context(), entry)
	if err != nil || !second.AlreadyDurable || second.Name != first.Name {
		t.Fatalf("second Write = %+v, %v", second, err)
	}
	if names := store.names(); len(names) != 1 || names[0] != first.Name {
		t.Fatalf("puts = %v", names)
	}
	data, _ := store.object(first.Name)
	object, err := Decode(data)
	if err != nil || !bytes.Equal(object.Body, []byte(awkwardBody)) {
		t.Fatalf("stored object = %+v, %v", object, err)
	}
}

func TestWriteReportsOtherStoreErrors(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	store.fail = func(string, int) error { return errors.New("gcs put status 503") }
	_, err := NewWriter(store, nil, nil).Write(t.Context(), Entry{Terminal: settleTerminal(awkwardBody)})
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("Write = %v", err)
	}
}

func TestQueuedWritesRetryTransientErrorsThenLand(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	store.fail = func(_ string, attempt int) error {
		if attempt < 3 {
			return errors.New("gcs put status 503")
		}
		return nil
	}
	var logs []string
	var logMu sync.Mutex
	writer := NewWriter(store, testSigner(t), func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logs = append(logs, strings.SplitN(format, " ", 2)[0])
	})
	writer.retryDelay = time.Millisecond
	writer.Start(t.Context())
	if writer.Offer(Entry{Terminal: settleTerminal(awkwardBody), Reason: "shutdown", Attempts: 2}) == nil {
		t.Fatal("Offer refused")
	}
	flushCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := writer.Flush(flushCtx); err != nil {
		t.Fatal(err)
	}
	if names := store.names(); len(names) != 1 {
		t.Fatalf("puts = %v", names)
	}
	logMu.Lock()
	defer logMu.Unlock()
	if want := []string{"settle_outbox.write_failed", "settle_outbox.write_failed", "settle_outbox.written"}; strings.Join(logs, ",") != strings.Join(want, ",") {
		t.Fatalf("logs = %v", logs)
	}
}

func TestQueuedWriteGivesUpAfterThreeAttempts(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	store.fail = func(string, int) error { return errors.New("gcs put status 503") }
	var lost int
	var logMu sync.Mutex
	writer := NewWriter(store, nil, func(format string, _ ...any) {
		if strings.HasPrefix(format, "settle_outbox.lost") {
			logMu.Lock()
			lost++
			logMu.Unlock()
		}
	})
	writer.retryDelay = time.Millisecond
	writer.Start(t.Context())
	parked := writer.Offer(Entry{Terminal: settleTerminal(awkwardBody)})
	if parked == nil {
		t.Fatal("Offer refused")
	}
	flushCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := writer.Flush(flushCtx); err != nil {
		t.Fatal(err)
	}
	if parked.Keep() {
		t.Fatal("Keep = true after giving up, want false")
	}
	logMu.Lock()
	defer logMu.Unlock()
	if lost != 1 || store.callsFor(ObjectName(KindSettle, "auth_outbox_1", []byte(awkwardBody))) != writeAttempts {
		t.Fatalf("lost = %d calls = %v", lost, store.calls)
	}
}

func TestQueuedWriteSetsLostFlagWhenGivingUp(t *testing.T) {
	t.Run("lost_after_three_failures", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store := newMemoryStore()
			store.fail = func(string, int) error { return errors.New("gcs put status 503") }
			writer := NewWriter(store, nil, nil)
			writer.Start(ctx)
			parked := writer.Offer(Entry{Terminal: settleTerminal(awkwardBody), Reason: ReasonFirstFailure, Attempts: 1})
			if parked == nil {
				t.Fatal("Offer refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if parked.Keep() {
				t.Fatal("Keep = true after all write attempts failed, want false")
			}
			if got := store.callsFor(ObjectName(KindSettle, "auth_outbox_1", []byte(awkwardBody))); got != 3 {
				t.Fatalf("put calls = %d, want 3", got)
			}
		})
	})
	t.Run("lost_when_the_writer_ends_between_two_tries", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store := newMemoryStore()
			store.fail = func(string, int) error { return errors.New("gcs put status 503") }
			writer := NewWriter(store, nil, nil)
			writer.Start(ctx)
			parked := writer.Offer(Entry{Terminal: settleTerminal(awkwardBody), Reason: ReasonFirstFailure, Attempts: 1})
			if parked == nil {
				t.Fatal("Offer refused")
			}
			synctest.Wait()
			if got := store.callsFor(ObjectName(KindSettle, "auth_outbox_1", []byte(awkwardBody))); got != 1 || writer.Pending() != 1 {
				t.Fatalf("before the second try: put calls = %d, pending = %d, want 1, 1", got, writer.Pending())
			}
			cancel()
			synctest.Wait()
			if parked.Keep() {
				t.Fatal("Keep = true after the writer ended, want false")
			}
		})
	})
	t.Run("not_lost_on_success_or_existing", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store := newMemoryStore()
			store.fail = func(_ string, attempt int) error {
				if attempt == 1 {
					return errors.New("gcs put status 503")
				}
				return nil
			}
			writer := NewWriter(store, nil, nil)
			writer.Start(ctx)
			first := writer.Offer(Entry{Terminal: settleTerminal(awkwardBody), Reason: ReasonFirstFailure, Attempts: 1})
			if first == nil {
				t.Fatal("first Offer refused")
			}
			second := writer.Offer(Entry{Terminal: settleTerminal(awkwardBody), Reason: ReasonFirstFailure, Attempts: 1})
			if second == nil {
				t.Fatal("second Offer refused")
			}
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if !first.Keep() || !second.Keep() {
				t.Fatalf("Keep = (%t, %t), want (true, true)", first.Keep(), second.Keep())
			}
		})
	})
}

func TestOfferDropsWhenTheQueueIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		writer := NewWriter(newMemoryStore(), nil, nil)
		writer.limit = 1
		// Not started: the first kept entry fills the limit, the second is refused.
		if writer.Offer(Entry{Terminal: settleTerminal(awkwardBody)}) == nil {
			t.Fatal("first Offer refused")
		}
		if writer.Offer(Entry{Terminal: settleTerminal(awkwardBody)}) != nil {
			t.Fatal("second Offer accepted by a full queue")
		}
		if writer.Pending() != 1 || writer.dropped != 1 {
			t.Fatalf("pending = %d dropped = %d", writer.Pending(), writer.dropped)
		}
		flushCtx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := writer.Flush(flushCtx); err == nil {
			t.Fatal("Flush reported an unwritten entry as flushed")
		}
	})
}

func TestNilWriterIsInert(t *testing.T) {
	t.Parallel()
	var writer *Writer
	writer.Start(t.Context())
	if writer.Offer(Entry{Terminal: settleTerminal(awkwardBody)}) != nil {
		t.Fatal("nil writer accepted an entry")
	}
	var parked *Parked
	parked.Settled()
	if parked.Keep() {
		t.Fatal("nil Parked reported kept")
	}
	if err := writer.Flush(t.Context()); err != nil || writer.Pending() != 0 {
		t.Fatalf("Flush = %v pending = %d", err, writer.Pending())
	}
	if _, err := writer.Write(t.Context(), Entry{Terminal: settleTerminal(awkwardBody)}); err == nil {
		t.Fatal("nil writer wrote")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return fn(request) }

type fixedToken string

func (token fixedToken) Token(context.Context) (string, error) { return string(token), nil }

// The real GCS client: a create-only upload of the encoded object, and a
// 412 read as already durable.
func TestWriteThroughGCSStoreIsCreateOnly(t *testing.T) {
	t.Parallel()
	var requests []*http.Request
	var bodies [][]byte
	var mu sync.Mutex
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(request.Body)
		mu.Lock()
		requests = append(requests, request)
		bodies = append(bodies, raw)
		n := len(requests)
		mu.Unlock()
		if n == 2 {
			return &http.Response{StatusCode: http.StatusPreconditionFailed, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"generation":"7"}`))}, nil
	})}
	store := batch.NewGCSStoreForTest("outbox-bucket", client, fixedToken("federated-token"))
	writer := NewWriter(store, nil, nil)
	entry := Entry{Terminal: settleTerminal(awkwardBody), Reason: "retry_exhausted"}

	first, err := writer.Write(t.Context(), entry)
	if err != nil || first.AlreadyDurable {
		t.Fatalf("first Write = %+v, %v", first, err)
	}
	second, err := writer.Write(t.Context(), entry)
	if err != nil || !second.AlreadyDurable {
		t.Fatalf("second Write = %+v, %v", second, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 2 {
		t.Fatalf("requests = %d", len(requests))
	}
	for _, request := range requests {
		if request.Method != http.MethodPost || request.URL.Host != "storage.googleapis.com" ||
			!strings.HasPrefix(request.URL.Path, "/upload/storage/v1/b/outbox-bucket/o") ||
			request.URL.Query().Get("ifGenerationMatch") != "0" || request.URL.Query().Get("name") != first.Name ||
			request.Header.Get("Authorization") != "Bearer federated-token" {
			t.Fatalf("request = %s %s %v", request.Method, request.URL, request.Header)
		}
	}
	object, err := Decode(bodies[0])
	if err != nil || !bytes.Equal(object.Body, []byte(awkwardBody)) {
		t.Fatalf("uploaded object = %+v, %v", object, err)
	}
}

func authEntry(id, reason string) (Entry, string) {
	body := fmt.Sprintf(`{"authorization_id":%q,"actual_output_tokens":1}`, id)
	return Entry{Terminal: settleTerminal(body), Reason: reason, Attempts: 1}, ObjectName(KindSettle, id, []byte(body))
}

func TestKeepWhileWritingGetsOneExtraRound(t *testing.T) {
	for _, tc := range []struct {
		name      string
		reason    string
		succeedAt int
		wantCalls int
		wantKept  bool
		wantLost  int32
	}{
		{
			name:      "succeeds_on_last_try_of_second_round",
			reason:    ReasonFirstFailure,
			succeedAt: 6,
			wantCalls: 6,
			wantKept:  true,
			wantLost:  0,
		},
		{
			name:      "fails_both_rounds_gives_up_after_six",
			reason:    ReasonFirstFailure,
			succeedAt: 0,
			wantCalls: 6,
			wantKept:  false,
			wantLost:  1,
		},
		{
			name:      "already_kept_entry_gets_only_one_round",
			reason:    "retry_exhausted",
			succeedAt: 0,
			wantCalls: 3,
			wantKept:  false,
			wantLost:  1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				entry, name := authEntry("auth_extra", tc.reason)
				put2Entered := make(chan struct{})
				releasePut2 := make(chan struct{})
				var releaseOnce sync.Once
				defer releaseOnce.Do(func() { close(releasePut2) })
				store := newMemoryStore()
				var parked *Parked
				store.beforePut = func(gotName string, call int) {
					if gotName != name {
						return
					}
					if call == 2 {
						close(put2Entered)
						<-releasePut2
					}
					// Asking again in the second round does not buy a third.
					if call == 5 && !parked.Keep() {
						t.Error("Keep returned false in the second round")
					}
				}
				store.fail = func(_ string, attempt int) error {
					if tc.succeedAt > 0 && attempt >= tc.succeedAt {
						return nil
					}
					return errors.New("gcs put status 503")
				}
				var lost atomic.Int32
				writer := NewWriter(store, nil, func(format string, _ ...any) {
					if strings.HasPrefix(format, "settle_outbox.lost") {
						lost.Add(1)
					}
				})
				parked = writer.Offer(entry)
				if parked == nil {
					t.Fatal("Offer refused")
				}
				writer.Start(ctx)
				<-put2Entered
				if !parked.Keep() || !parked.Keep() {
					t.Fatal("Keep returned false while second try was pending")
				}
				releaseOnce.Do(func() { close(releasePut2) })
				if err := writer.Flush(ctx); err != nil {
					t.Fatal(err)
				}
				if got := store.callsFor(name); got != tc.wantCalls {
					t.Fatalf("put calls = %d, want %d", got, tc.wantCalls)
				}
				if got := parked.Keep(); got != tc.wantKept {
					t.Fatalf("Keep after flush = %t, want %t", got, tc.wantKept)
				}
				if got := lost.Load(); got != tc.wantLost {
					t.Fatalf("lost logs = %d, want %d", got, tc.wantLost)
				}
				if tc.wantKept {
					raw, ok := store.object(name)
					if !ok {
						t.Fatal("expected object missing")
					}
					obj, err := Decode(raw)
					if err != nil || obj.Reason != tc.reason {
						t.Fatalf("stored object = %+v, %v", obj, err)
					}
				}
			})
		})
	}
}

func TestSettledRemovesFromLineAndStopsRetry(t *testing.T) {
	t.Run("removed_while_in_line", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			blocker, blockerName := authEntry("auth_blocker", ReasonFirstFailure)
			f1, _ := authEntry("auth_f1", ReasonFirstFailure)
			f2, f2Name := authEntry("auth_f2", ReasonFirstFailure)
			k1, _ := authEntry("auth_k1", "retry_exhausted")
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			store := newMemoryStore()
			store.beforePut = func(name string, _ int) {
				if name == blockerName {
					close(entered)
					<-release
				}
			}
			var logMu sync.Mutex
			var events []string
			writer := NewWriter(store, nil, func(format string, _ ...any) {
				logMu.Lock()
				events = append(events, strings.SplitN(format, " ", 2)[0])
				logMu.Unlock()
			})
			writer.Start(ctx)
			if writer.Offer(blocker) == nil {
				t.Fatal("blocker refused")
			}
			<-entered
			p1 := writer.Offer(f1)
			if writer.Offer(f2) == nil {
				t.Fatal("f2 refused")
			}
			pk := writer.Offer(k1)
			if writer.Pending() != 4 {
				t.Fatalf("pending = %d, want 4", writer.Pending())
			}
			p1.Settled()
			p1.Settled()
			if writer.Pending() != 3 {
				t.Fatalf("pending after f1.Settled = %d, want 3", writer.Pending())
			}
			pk.Settled()
			if writer.Pending() != 2 {
				t.Fatalf("pending after k1.Settled = %d, want 2", writer.Pending())
			}
			releaseOnce.Do(func() { close(release) })
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if got := store.names(); len(got) != 2 || got[0] != blockerName || got[1] != f2Name {
				t.Fatalf("written = %v, want [%s %s]", got, blockerName, f2Name)
			}
			logMu.Lock()
			defer logMu.Unlock()
			if strings.Join(events, ",") != "settle_outbox.written,settle_outbox.written" {
				t.Fatalf("events = %v, want two settle_outbox.written lines", events)
			}
		})
	})

	t.Run("in_flight_try_finishes_and_does_not_retry_on_failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entry, name := authEntry("auth_inflight_fail", ReasonFirstFailure)
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			store := newMemoryStore()
			store.beforePut = func(string, int) {
				close(entered)
				<-release
			}
			store.fail = func(string, int) error { return errors.New("gcs put status 503") }
			var failed, lost atomic.Int32
			writer := NewWriter(store, nil, func(format string, _ ...any) {
				if strings.HasPrefix(format, "settle_outbox.write_failed") {
					failed.Add(1)
				}
				if strings.HasPrefix(format, "settle_outbox.lost") {
					lost.Add(1)
				}
			})
			writer.Start(ctx)
			parked := writer.Offer(entry)
			<-entered
			parked.Settled()
			flushErr := make(chan error, 1)
			go func() { flushErr <- writer.Flush(ctx) }()
			synctest.Wait()
			select {
			case err := <-flushErr:
				t.Fatalf("Flush returned while in-flight try was running: %v", err)
			default:
			}
			releaseOnce.Do(func() { close(release) })
			if err := <-flushErr; err != nil {
				t.Fatal(err)
			}
			if got := store.callsFor(name); got != 1 || failed.Load() != 1 || lost.Load() != 0 || parked.Keep() {
				t.Fatalf("calls=%d failed=%d lost=%d keep=%t, want 1/1/0/false", got, failed.Load(), lost.Load(), parked.Keep())
			}
		})
	})

	t.Run("in_flight_try_finishes_and_succeeds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entry, name := authEntry("auth_inflight_ok", ReasonFirstFailure)
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			store := newMemoryStore()
			store.beforePut = func(string, int) {
				close(entered)
				<-release
			}
			writer := NewWriter(store, nil, nil)
			writer.Start(ctx)
			parked := writer.Offer(entry)
			<-entered
			parked.Settled()
			releaseOnce.Do(func() { close(release) })
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if got := store.callsFor(name); got != 1 || !parked.Keep() {
				t.Fatalf("calls=%d keep=%t, want 1/true", got, parked.Keep())
			}
		})
	})

	t.Run("settled_between_retries_stops_immediately", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entry, name := authEntry("auth_between", ReasonFirstFailure)
			store := newMemoryStore()
			store.fail = func(string, int) error { return errors.New("gcs put status 503") }
			var lost atomic.Int32
			writer := NewWriter(store, nil, func(format string, _ ...any) {
				if strings.HasPrefix(format, "settle_outbox.lost") {
					lost.Add(1)
				}
			})
			writer.Start(ctx)
			parked := writer.Offer(entry)
			synctest.Wait()
			if got := store.callsFor(name); got != 1 {
				t.Fatalf("calls before Settled = %d, want 1", got)
			}
			before := time.Now()
			parked.Settled()
			if err := writer.Flush(ctx); err != nil {
				t.Fatal(err)
			}
			if elapsed := time.Since(before); elapsed != 0 {
				t.Fatalf("Flush waited %s after Settled, want 0", elapsed)
			}
			if got := store.callsFor(name); got != 1 || lost.Load() != 0 {
				t.Fatalf("calls=%d lost=%d, want 1/0", got, lost.Load())
			}
		})
	})
}

func TestKeptEntryMovesAheadOfRetryingEntries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		blocker, blockerName := authEntry("auth_blocker", ReasonFirstFailure)
		r1, r1Name := authEntry("auth_r1", ReasonFirstFailure)
		r2, r2Name := authEntry("auth_r2", ReasonFirstFailure)
		r3, r3Name := authEntry("auth_r3", ReasonFirstFailure)
		k1, k1Name := authEntry("auth_k1", "retry_exhausted")
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		defer releaseOnce.Do(func() { close(release) })
		store := newMemoryStore()
		store.beforePut = func(name string, _ int) {
			if name == blockerName {
				close(entered)
				<-release
			}
		}
		writer := NewWriter(store, nil, nil)
		writer.Start(ctx)
		if writer.Offer(blocker) == nil {
			t.Fatal("blocker refused")
		}
		<-entered
		writer.Offer(r1)
		p2 := writer.Offer(r2)
		p3 := writer.Offer(r3)
		if !p3.Keep() {
			t.Fatal("p3.Keep returned false")
		}
		if writer.Offer(k1) == nil {
			t.Fatal("k1 refused")
		}
		if !p2.Keep() {
			t.Fatal("p2.Keep returned false")
		}
		releaseOnce.Do(func() { close(release) })
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		want := []string{blockerName, r3Name, k1Name, r2Name, r1Name}
		if got := store.names(); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("write order:\n got %v\nwant %v", got, want)
		}
		for _, name := range []string{r3Name, r2Name} {
			raw, _ := store.object(name)
			obj, err := Decode(raw)
			if err != nil || obj.Reason != ReasonFirstFailure {
				t.Fatalf("%s reason = %q err = %v, want %q", name, obj.Reason, err, ReasonFirstFailure)
			}
		}
	})
}

func TestQueueLimitCountsOnlyKeptEntries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := newMemoryStore()
		var dropLogs atomic.Int32
		writer := NewWriter(store, nil, func(format string, _ ...any) {
			if strings.HasPrefix(format, "settle_outbox.drop ") {
				dropLogs.Add(1)
			}
		})
		if writer.limit != 4096 {
			t.Fatalf("default limit = %d, want 4096", writer.limit)
		}
		writer.limit = 3

		first := make([]*Parked, 6)
		firstNames := make([]string, 6)
		for i := range 5 {
			entry, name := authEntry(fmt.Sprintf("auth_f%d", i), ReasonFirstFailure)
			firstNames[i] = name
			first[i] = writer.Offer(entry)
			if first[i] == nil {
				t.Fatalf("first-failure %d refused", i)
			}
		}
		if writer.Pending() != 5 || writer.dropped != 0 {
			t.Fatalf("pending=%d dropped=%d, want 5/0", writer.Pending(), writer.dropped)
		}

		reasons := []string{"retry_exhausted", "shutdown", "queue_disabled"}
		kept := make([]*Parked, 3)
		keptNames := make([]string, 3)
		for i, reason := range reasons {
			entry, name := authEntry(fmt.Sprintf("auth_k%d", i), reason)
			keptNames[i] = name
			kept[i] = writer.Offer(entry)
			if kept[i] == nil {
				t.Fatalf("kept %d (%s) refused alongside first-failure entries", i, reason)
			}
		}
		k3, _ := authEntry("auth_k3", "shutdown")
		if writer.Offer(k3) != nil {
			t.Fatal("fourth kept entry accepted past limit 3")
		}
		if writer.Pending() != 8 || writer.dropped != 1 || dropLogs.Load() != 1 {
			t.Fatalf("pending=%d dropped=%d dropLogs=%d, want 8/1/1", writer.Pending(), writer.dropped, dropLogs.Load())
		}

		f5, f5Name := authEntry("auth_f5", ReasonFirstFailure)
		firstNames[5] = f5Name
		if writer.Offer(f5) == nil {
			t.Fatal("first-failure entry refused while kept line was full")
		}
		if writer.Pending() != 9 || writer.dropped != 1 {
			t.Fatalf("pending=%d dropped=%d, want 9/1", writer.Pending(), writer.dropped)
		}

		// Refused for a full line, it has left the writer. The caller offers it
		// again, and that is where the drop is counted, once.
		if first[0].Keep() || first[0].Keep() {
			t.Fatal("f0.Keep = true on a full kept line, want false")
		}
		if writer.Pending() != 8 || writer.dropped != 1 || dropLogs.Load() != 1 {
			t.Fatalf("after f0.Keep: pending=%d dropped=%d dropLogs=%d, want 8/1/1", writer.Pending(), writer.dropped, dropLogs.Load())
		}
		again, _ := authEntry("auth_f0", "retry_exhausted")
		if writer.Offer(again) != nil || writer.Pending() != 8 || writer.dropped != 2 || dropLogs.Load() != 2 {
			t.Fatalf("f0 offered again: pending=%d dropped=%d dropLogs=%d, want it refused and 8/2/2", writer.Pending(), writer.dropped, dropLogs.Load())
		}

		kept[0].Settled()
		if !first[1].Keep() {
			t.Fatal("f1.Keep failed after a kept slot was freed")
		}
		if writer.Pending() != 7 || writer.dropped != 2 {
			t.Fatalf("pending=%d dropped=%d, want 7/2", writer.Pending(), writer.dropped)
		}

		writer.Start(ctx)
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		want := []string{keptNames[1], keptNames[2], firstNames[1], firstNames[2], firstNames[3], firstNames[4], firstNames[5]}
		if got := store.names(); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("written:\n got %v\nwant %v", got, want)
		}
	})
}

func TestAnIdleWriterWakesForAnEntry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := newMemoryStore()
		writer := NewWriter(store, nil, nil)
		writer.Start(ctx)
		for i, reason := range []string{ReasonFirstFailure, "shutdown"} {
			synctest.Wait() // the writer waits for its first entry, then for another
			entry, name := authEntry(fmt.Sprintf("auth_idle_%d", i), reason)
			if writer.Offer(entry) == nil {
				t.Fatalf("%s refused", reason)
			}
			synctest.Wait()
			if _, ok := store.object(name); !ok || writer.Pending() != 0 {
				t.Fatalf("%s: written %v, pending %d; want true, 0", reason, ok, writer.Pending())
			}
		}
	})
}

func TestFlushWaitsForEntryBeingWritten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		entry, _ := authEntry("auth_writing", "shutdown")
		entered := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		defer releaseOnce.Do(func() { close(release) })
		store := newMemoryStore()
		store.beforePut = func(string, int) {
			close(entered)
			<-release
		}
		writer := NewWriter(store, nil, nil)
		writer.Start(ctx)
		if writer.Offer(entry) == nil {
			t.Fatal("Offer refused")
		}
		<-entered
		if writer.Pending() != 1 {
			t.Fatalf("pending while writing = %d, want 1", writer.Pending())
		}
		expired, stopExpired := context.WithCancel(ctx)
		stopExpired()
		if err := writer.Flush(expired); err == nil || !strings.Contains(err.Error(), "1 entries still pending") {
			t.Fatalf("expired Flush = %v, want 1 entries still pending", err)
		}
		flushErr := make(chan error, 1)
		go func() { flushErr <- writer.Flush(ctx) }()
		synctest.Wait()
		select {
		case err := <-flushErr:
			t.Fatalf("Flush returned while entry was being written: %v", err)
		default:
		}
		releaseOnce.Do(func() { close(release) })
		if err := <-flushErr; err != nil {
			t.Fatal(err)
		}
		if writer.Pending() != 0 || len(store.names()) != 1 {
			t.Fatalf("pending=%d written=%d, want 0/1", writer.Pending(), len(store.names()))
		}
	})
}
