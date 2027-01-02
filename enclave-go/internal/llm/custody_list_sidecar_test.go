package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

const (
	// The answer the sidecar gives for the document "a". The sidecar's own
	// test pins an answer of the same shape, byte for byte.
	custodyListTestAnswer = `{"document_sha256":"ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb","integrated_time":1796750530,"policy":"custody-list-gcp-v1"}` + "\n"
	// The request for the document "a" and the bundle "b". The sidecar's own
	// test decodes this literal.
	custodyListTestRequest = `{"document":"YQ==","bundle":"Yg=="}`
)

// fakeCustodySidecar stands in for the attestation sidecar on a Unix socket
// inside this test process.
type fakeCustodySidecar struct {
	connections atomic.Int32
	requests    atomic.Int32

	mu          sync.Mutex
	method      string
	path        string
	contentType string
	body        string
}

type countingListener struct {
	net.Listener
	accepted *atomic.Int32
}

func (l countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// startFakeCustodySidecar serves handler as the sidecar and records this test
// process as the sidecar the gateway started, which is the process that
// answers on the socket.
func startFakeCustodySidecar(t *testing.T, handler http.HandlerFunc) *fakeCustodySidecar {
	t.Helper()
	fake := &fakeCustodySidecar{}
	dir, err := os.MkdirTemp("", "custody")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	listener, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: 2 * time.Minute, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.requests.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return // the check gave up before its request was all here
		}
		fake.mu.Lock()
		fake.method, fake.path, fake.contentType, fake.body = r.Method, r.URL.Path, r.Header.Get("Content-Type"), string(body)
		fake.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body)) // for a handler that reads it too
		handler(w, r)
	})}
	go func() { _ = server.Serve(countingListener{Listener: listener, accepted: &fake.connections}) }()
	t.Cleanup(func() { _ = server.Close() })

	previousSocket := tinfoilSidecarSocket
	tinfoilSidecarSocket = listener.Addr().String()
	t.Cleanup(func() { tinfoilSidecarSocket = previousSocket })
	recordSidecarPID(t, os.Getpid())
	return fake
}

// recordSidecarPID sets the process id the gateway would have recorded when it
// started its sidecar. Where the platform cannot name the peer of a socket, a
// stand-in reports this test process, which is the true peer in these tests.
func recordSidecarPID(t *testing.T, pid int) {
	t.Helper()
	previous := int(expectedSidecarPID.Load())
	SetExpectedSidecarPID(pid)
	t.Cleanup(func() { SetExpectedSidecarPID(previous) })
	if runtime.GOOS != "linux" {
		previousLookup := custodyListPeerPID
		custodyListPeerPID = func(net.Conn) (int, error) { return os.Getpid(), nil }
		t.Cleanup(func() { custodyListPeerPID = previousLookup })
	}
}

// requireNoCustodyListTime checks that a refusal handed back no time a caller
// could use by mistake.
func requireNoCustodyListTime(t *testing.T, integrated time.Time) {
	t.Helper()
	if !integrated.IsZero() {
		t.Fatalf("a refusal came with the time %v", integrated)
	}
}

func answerWith(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func TestVerifyCustodyListWithSidecarAcceptsAVerifiedAnswer(t *testing.T) {
	fake := startFakeCustodySidecar(t, answerWith(http.StatusOK, custodyListTestAnswer))
	integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
	if err != nil {
		t.Fatalf("a verified answer for the document was refused: %v", err)
	}
	if !integrated.Equal(time.Unix(1796750530, 0)) || integrated.Location() != time.UTC {
		t.Fatalf("integrated time = %v, want the answer's 1796750530 in UTC", integrated)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.method != http.MethodPost || fake.path != "/verify-custody-list" || fake.contentType != "application/json" {
		t.Fatalf("request = %s %s (%s)", fake.method, fake.path, fake.contentType)
	}
	if fake.body != custodyListTestRequest {
		t.Fatalf("request body = %s, want %s", fake.body, custodyListTestRequest)
	}
	if fake.requests.Load() != 1 {
		t.Fatalf("%d requests, want 1", fake.requests.Load())
	}
}

func TestVerifyCustodyListWithSidecarSendsNothingWithoutARecordedSidecar(t *testing.T) {
	fake := startFakeCustodySidecar(t, answerWith(http.StatusOK, custodyListTestAnswer))
	// A valid answer is waiting on the socket, from a process nobody recorded.
	SetExpectedSidecarPID(0)
	integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
	if err == nil {
		t.Fatal("an answer was accepted although this process recorded no sidecar")
	}
	requireNoCustodyListTime(t, integrated)
	if !strings.Contains(err.Error(), "recorded no attestation sidecar") {
		t.Fatalf("refused for another reason: %v", err)
	}
	if fake.connections.Load() != 0 || fake.requests.Load() != 0 {
		t.Fatalf("%d connections and %d requests were made, want none", fake.connections.Load(), fake.requests.Load())
	}
}

func TestVerifyCustodyListWithSidecarAcceptsOnlyTheRecordedProcess(t *testing.T) {
	t.Run("another process answers", func(t *testing.T) {
		fake := startFakeCustodySidecar(t, answerWith(http.StatusOK, custodyListTestAnswer))
		// The recorded sidecar is some other process than the one on the socket.
		SetExpectedSidecarPID(os.Getpid() + 1)
		integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
		if !errors.Is(err, errSidecarPIDMismatch) {
			t.Fatalf("err = %v, want the process id mismatch", err)
		}
		requireNoCustodyListTime(t, integrated)
		if fake.requests.Load() != 0 {
			t.Fatalf("%d requests reached a process that is not the recorded sidecar", fake.requests.Load())
		}
	})
	t.Run("the answering process cannot be named", func(t *testing.T) {
		fake := startFakeCustodySidecar(t, answerWith(http.StatusOK, custodyListTestAnswer))
		previous := custodyListPeerPID
		custodyListPeerPID = func(net.Conn) (int, error) { return 0, errors.New("peer credentials unavailable") }
		t.Cleanup(func() { custodyListPeerPID = previous })
		integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
		if err == nil || !strings.Contains(err.Error(), "cannot tell which process answers") {
			t.Fatalf("err = %v, want a refusal because the peer cannot be named", err)
		}
		requireNoCustodyListTime(t, integrated)
		if fake.requests.Load() != 0 {
			t.Fatalf("%d requests were sent to a process that could not be named", fake.requests.Load())
		}
	})
	t.Run("the look at the answering process panics", func(t *testing.T) {
		fake := startFakeCustodySidecar(t, answerWith(http.StatusOK, custodyListTestAnswer))
		previous := custodyListPeerPID
		var opened net.Conn
		custodyListPeerPID = func(conn net.Conn) (int, error) { opened = conn; panic("a defect") }
		t.Cleanup(func() { custodyListPeerPID = previous })
		integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
		if !errors.Is(err, panicguard.ErrInternal) {
			t.Fatalf("err = %v, want that of the panic", err)
		}
		requireNoCustodyListTime(t, integrated)
		if _, err := opened.Write([]byte("a")); !errors.Is(err, net.ErrClosed) || fake.requests.Load() != 0 {
			t.Fatalf("the connection is still open (%v), with %d requests", err, fake.requests.Load())
		}
	})
	if runtime.GOOS != "linux" {
		// On this platform the real lookup cannot name any peer, so without
		// a stand-in the check refuses even the true sidecar.
		t.Run("this platform has no peer credentials", func(t *testing.T) {
			fake := startFakeCustodySidecar(t, answerWith(http.StatusOK, custodyListTestAnswer))
			previous := custodyListPeerPID
			custodyListPeerPID = peerPID
			t.Cleanup(func() { custodyListPeerPID = previous })
			_, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
			if err == nil || !strings.Contains(err.Error(), "cannot tell which process answers") {
				t.Fatalf("err = %v, want a refusal because the peer cannot be named", err)
			}
			if fake.requests.Load() != 0 {
				t.Fatalf("%d requests were sent", fake.requests.Load())
			}
		})
	}
}

func TestVerifyCustodyListWithSidecarTreatsEveryOtherStatusAsRefusal(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{name: "refused signature", status: http.StatusForbidden, body: "custody list signature is not verified: verifying: no match\n", want: "(HTTP 403): custody list signature is not verified: verifying: no match"},
		{name: "malformed request", status: http.StatusBadRequest, body: "invalid custody list request: unknown field\n", want: "(HTTP 400): invalid custody list request: unknown field"},
		{name: "request too large", status: http.StatusRequestEntityTooLarge, body: "custody list request is too large\n", want: "(HTTP 413)"},
		{name: "unknown route on an older sidecar", status: http.StatusNotFound, body: "404 page not found\n", want: "(HTTP 404)"},
		{name: "sidecar failure", status: http.StatusInternalServerError, body: custodyListTestAnswer, want: "(HTTP 500)"},
		{name: "sidecar unavailable", status: http.StatusServiceUnavailable, body: custodyListTestAnswer, want: "(HTTP 503)"},
		{name: "created", status: http.StatusCreated, body: custodyListTestAnswer, want: "(HTTP 201)"},
		{name: "accepted", status: http.StatusAccepted, body: custodyListTestAnswer, want: "(HTTP 202)"},
		{name: "non-authoritative", status: http.StatusNonAuthoritativeInfo, body: custodyListTestAnswer, want: "(HTTP 203)"},
		{name: "partial content", status: http.StatusPartialContent, body: custodyListTestAnswer, want: "(HTTP 206)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fake := startFakeCustodySidecar(t, answerWith(test.status, test.body))
			integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
			if err == nil {
				t.Fatalf("HTTP %d was taken as a verified answer", test.status)
			}
			requireNoCustodyListTime(t, integrated)
			if !strings.Contains(err.Error(), "custody list: sidecar refused") || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want a refusal with %q", err, test.want)
			}
			if fake.requests.Load() != 1 {
				t.Fatalf("%d requests, want 1", fake.requests.Load())
			}
		})
	}

	t.Run("redirect to a verified answer", func(t *testing.T) {
		fake := startFakeCustodySidecar(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				_, _ = io.WriteString(w, custodyListTestAnswer)
				return
			}
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		})
		integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
		if err == nil || !strings.Contains(err.Error(), "(HTTP 307)") {
			t.Fatalf("err = %v, want the redirect itself refused", err)
		}
		requireNoCustodyListTime(t, integrated)
		if fake.requests.Load() != 1 {
			t.Fatalf("%d requests, want only the first", fake.requests.Load())
		}
	})
}

func TestVerifyCustodyListWithSidecarChecksTheAnswer(t *testing.T) {
	const (
		hashOfA = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
		hashOfB = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d"
	)
	answer := func(hash, integratedTime, policy string) string {
		return `{"document_sha256":"` + hash + `","integrated_time":` + integratedTime + `,"policy":"` + policy + `"}`
	}
	valid := answer(hashOfA, "1796750530", "custody-list-gcp-v1")
	if valid+"\n" != custodyListTestAnswer {
		t.Fatal("the test's own valid answer drifted from the pinned literal")
	}
	padded := valid + strings.Repeat(" ", custodyListSidecarAnswerBytes-len(valid))

	// Every body below is the valid answer with one thing wrong.
	for _, test := range []struct {
		name string
		body string
		want string
	}{
		{name: "policy of another check", body: answer(hashOfA, "1796750530", "some-other-check-v1"), want: "unexpected verification policy"},
		{name: "later policy version", body: answer(hashOfA, "1796750530", "custody-list-gcp-v2"), want: "unexpected verification policy"},
		{name: "policy with a suffix", body: answer(hashOfA, "1796750530", "custody-list-gcp-v1 "), want: "unexpected verification policy"},
		{name: "empty policy", body: answer(hashOfA, "1796750530", ""), want: "unexpected verification policy"},
		{name: "hash of another document", body: answer(hashOfB, "1796750530", "custody-list-gcp-v1"), want: "other bytes than the document"},
		{name: "hash in upper case", body: answer(strings.ToUpper(hashOfA), "1796750530", "custody-list-gcp-v1"), want: "other bytes than the document"},
		{name: "hash cut short", body: answer(hashOfA[:63], "1796750530", "custody-list-gcp-v1"), want: "other bytes than the document"},
		{name: "hash with a suffix", body: answer(hashOfA+"00", "1796750530", "custody-list-gcp-v1"), want: "other bytes than the document"},
		{name: "empty hash", body: answer("", "1796750530", "custody-list-gcp-v1"), want: "other bytes than the document"},
		{name: "time zero", body: answer(hashOfA, "0", "custody-list-gcp-v1"), want: "without a transparency log time"},
		{name: "negative time", body: answer(hashOfA, "-1796750530", "custody-list-gcp-v1"), want: "without a transparency log time"},
		{name: "time with a fraction", body: answer(hashOfA, "1796750530.5", "custody-list-gcp-v1"), want: "whole number of seconds"},
		{name: "time with an exponent", body: answer(hashOfA, "1796750530e0", "custody-list-gcp-v1"), want: "whole number of seconds"},
		{name: "time beyond 64 bits", body: answer(hashOfA, "17967505300000000000", "custody-list-gcp-v1"), want: "whole number of seconds"},
		{name: "time as a string", body: answer(hashOfA, `"1796750530"`, "custody-list-gcp-v1"), want: "time is not a number"},
		{name: "time is null", body: answer(hashOfA, "null", "custody-list-gcp-v1"), want: "time is not a number"},
		{name: "hash is a number", body: `{"document_sha256":1,"integrated_time":1796750530,"policy":"custody-list-gcp-v1"}`, want: "field is not a string"},
		{name: "policy is a list", body: `{"document_sha256":"` + hashOfA + `","integrated_time":1796750530,"policy":["custody-list-gcp-v1"]}`, want: "field is not a string"},
		{name: "no time", body: `{"document_sha256":"` + hashOfA + `","policy":"custody-list-gcp-v1"}`, want: "missing field"},
		{name: "no policy", body: `{"document_sha256":"` + hashOfA + `","integrated_time":1796750530}`, want: "missing field"},
		{name: "no hash", body: `{"integrated_time":1796750530,"policy":"custody-list-gcp-v1"}`, want: "missing field"},
		{name: "unknown field", body: strings.TrimSuffix(valid, "}") + `,"verified":true}`, want: "unknown field"},
		{name: "field name in another case", body: strings.Replace(valid, `"policy"`, `"Policy"`, 1), want: "unknown field"},
		{name: "policy twice", body: `{"policy":"some-other-check-v1",` + strings.TrimPrefix(valid, "{"), want: "duplicate field"},
		{name: "hash twice", body: `{"document_sha256":"` + hashOfB + `",` + strings.TrimPrefix(valid, "{"), want: "duplicate field"},
		{name: "time twice", body: `{"integrated_time":0,` + strings.TrimPrefix(valid, "{"), want: "duplicate field"},
		{name: "second object after the first", body: valid + `{}`, want: "data after the JSON object"},
		{name: "text after the object", body: valid + "verified", want: "data after the JSON object"},
		{name: "list around the object", body: "[" + valid + "]", want: "not a JSON object"},
		{name: "empty answer", body: "", want: "not a JSON object"},
		{name: "null", body: "null", want: "not a JSON object"},
		{name: "object not closed", body: strings.TrimSuffix(valid, "}"), want: "malformed JSON"},
		{name: "one byte over the size limit", body: padded + " ", want: "too large"},
	} {
		t.Run(test.name, func(t *testing.T) {
			startFakeCustodySidecar(t, answerWith(http.StatusOK, test.body))
			integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
			if err == nil {
				t.Fatalf("accepted the answer %s", test.body)
			}
			requireNoCustodyListTime(t, integrated)
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("err = %v, want a refusal with %q", err, test.want)
			}
		})
	}

	// The same answer is right for the document "a" only.
	t.Run("answer for another document", func(t *testing.T) {
		startFakeCustodySidecar(t, answerWith(http.StatusOK, valid))
		_, err := VerifyCustodyListWithSidecar(context.Background(), []byte("b"), []byte("b"))
		if err == nil || !strings.Contains(err.Error(), "other bytes than the document") {
			t.Fatalf("err = %v, want a refusal because the hash is not the document's", err)
		}
	})

	// The size limit itself is accepted, and so is JSON whitespace.
	if len(padded) != custodyListSidecarAnswerBytes {
		t.Fatalf("padded answer has %d bytes", len(padded))
	}
	startFakeCustodySidecar(t, answerWith(http.StatusOK, padded))
	if _, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b")); err != nil {
		t.Fatalf("an answer of exactly the size limit was refused: %v", err)
	}
}

func TestVerifyCustodyListWithSidecarKeepsRefusalTextShortAndPrintable(t *testing.T) {
	reason := "refused\nforged line\r\x00\x1b[31m caf\xc3\xa9 " + strings.Repeat("x", 3*custodyListSidecarRefusalBytes)
	startFakeCustodySidecar(t, answerWith(http.StatusForbidden, reason))
	_, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
	if err == nil {
		t.Fatal("a refusal was accepted")
	}
	const prefix = "custody list: sidecar refused (HTTP 403): refused?forged line???[31m caf?? xxx"
	text := err.Error()
	if !strings.HasPrefix(text, prefix) {
		t.Fatalf("err = %.120q", text)
	}
	if len(text) != len("custody list: sidecar refused (HTTP 403): ")+custodyListSidecarRefusalBytes {
		t.Fatalf("refusal text has %d bytes", len(text))
	}
	for _, character := range []byte(text) {
		if character < 0x20 || character > 0x7e {
			t.Fatalf("refusal text holds the byte %#x", character)
		}
	}
}

// The whole check, the connection included, ends exactly at its limit, on the
// clock of a synctest bubble. That clock stands still while anyone waits for a
// socket, so the check is held where it asks who answered, before that.
func TestVerifyCustodyListWithSidecarStopsAtItsTimeLimit(t *testing.T) {
	startFakeCustodySidecar(t, answerWith(http.StatusOK, custodyListTestAnswer))
	previous := custodyListPeerPID
	t.Cleanup(func() { custodyListPeerPID = previous })
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		custodyListPeerPID = func(net.Conn) (int, error) {
			<-release
			return 0, errors.New("the check is over")
		}
		defer close(release)
		started := time.Now()
		integrated, err := VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want the time limit", err)
		}
		requireNoCustodyListTime(t, integrated)
		if took := time.Since(started); took != 30*time.Second {
			t.Fatalf("the check took %s, want 30s", took)
		}
	})
}

// The limit also ends a check whose sidecar took the request, or began its
// answer, and then went quiet. On a slow machine the limit may run out before
// the check gets that far, which says nothing about it; then it has twice as long.
func TestVerifyCustodyListWithSidecarDoesNotWaitForAQuietSidecar(t *testing.T) {
	previous := custodyListSidecarLimit
	t.Cleanup(func() { custodyListSidecarLimit = previous })
	for name, begins := range map[string]bool{"before its answer": false, "inside its answer": true} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			var asked sync.Map // the documents the sidecar was asked about: one for each try
			startFakeCustodySidecar(t, func(w http.ResponseWriter, r *http.Request) {
				var request custodyListSidecarRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				asked.Store(string(request.Document), true)
				if begins {
					_, _ = io.WriteString(w, custodyListTestAnswer[:20])
					w.(http.Flusher).Flush()
				}
				select {
				case <-release:
				case <-r.Context().Done():
				}
			})
			t.Cleanup(func() { close(release) })
			for custodyListSidecarLimit = 100 * time.Millisecond; ; custodyListSidecarLimit *= 2 {
				if custodyListSidecarLimit > 2*time.Minute {
					t.Fatal("the check never got as far as the sidecar")
				}
				document := "tried for " + custodyListSidecarLimit.String()
				done := make(chan error, 1)
				go func() {
					_, err := VerifyCustodyListWithSidecar(context.Background(), []byte(document), []byte("b"))
					done <- err
				}()
				var err error
				select {
				case err = <-done:
				case <-time.After(custodyListSidecarLimit + 2*time.Minute):
					t.Fatal("the check goes on without an end")
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("err = %v, want the time limit", err)
				}
				inAnswer := strings.HasPrefix(err.Error(), "custody list: read sidecar answer: ")
				if _, taken := asked.Load(document); taken && inAnswer == begins {
					return
				}
			}
		})
	}
}

func TestVerifyCustodyListWithSidecarFailsWhenNoSidecarListens(t *testing.T) {
	dir, err := os.MkdirTemp("", "custody")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	previousSocket := tinfoilSidecarSocket
	tinfoilSidecarSocket = filepath.Join(dir, "nobody-listens")
	t.Cleanup(func() { tinfoilSidecarSocket = previousSocket })
	recordSidecarPID(t, os.Getpid())

	_, err = VerifyCustodyListWithSidecar(context.Background(), []byte("a"), []byte("b"))
	if err == nil || !strings.Contains(err.Error(), "attestation sidecar unavailable") {
		t.Fatalf("err = %v, want the sidecar reported unavailable", err)
	}
}

// The gateway and the sidecar are separate modules that share no code, so the
// names on the wire are pinned on both sides.
func TestCustodyListSidecarWireNamesMatchTheSidecar(t *testing.T) {
	sidecar, err := os.ReadFile("../../sidecar/custody_list.go")
	if err != nil {
		t.Fatal(err)
	}
	sidecarMain, err := os.ReadFile("../../sidecar/main.go")
	if err != nil {
		t.Fatal(err)
	}
	client, err := os.ReadFile("custody_list_sidecar.go")
	if err != nil {
		t.Fatal(err)
	}
	if custodyListSidecarPolicy != "custody-list-gcp-v1" {
		t.Fatalf("policy = %q", custodyListSidecarPolicy)
	}
	for _, text := range []string{
		`custodyListPolicy = "` + custodyListSidecarPolicy + `"`,
		"`json:\"document_sha256\"`",
		"`json:\"integrated_time\"`",
		"`json:\"policy\"`",
		`"document": &document`,
		`"bundle": &bundle`,
	} {
		if !strings.Contains(string(sidecar), text) {
			t.Errorf("the sidecar source no longer holds %s", text)
		}
	}
	if !strings.Contains(string(sidecarMain), `mux.HandleFunc("/verify-custody-list", `) {
		t.Error("the sidecar no longer serves /verify-custody-list")
	}
	for _, text := range []string{
		`"http://attest-sidecar/verify-custody-list"`,
		"`json:\"document\"`",
		"`json:\"bundle\"`",
		`case "document_sha256", "policy":`,
		`case "integrated_time":`,
	} {
		if !strings.Contains(string(client), text) {
			t.Errorf("the client source no longer holds %s", text)
		}
	}
}

func TestPinnedSidecarHTTPClientRequiresRecordedSidecarAndChecksPID(t *testing.T) {
	previous := int(expectedSidecarPID.Load())
	t.Cleanup(func() { SetExpectedSidecarPID(previous) })

	SetExpectedSidecarPID(0)
	if client, err := PinnedSidecarHTTPClient(); err == nil || client != nil {
		t.Fatalf("PinnedSidecarHTTPClient() without PID = (%v, %v), want error", client, err)
	}

	fake := startFakeCustodySidecar(t, answerWith(http.StatusOK, `{"ok":true}`))
	client, err := PinnedSidecarHTTPClient()
	if err != nil {
		t.Fatalf("PinnedSidecarHTTPClient() failed: %v", err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://attest-sidecar/privatemode-release", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET through pinned sidecar client failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || fake.requests.Load() != 1 {
		t.Fatalf("status=%d requests=%d", resp.StatusCode, fake.requests.Load())
	}

	// Redirects must not be followed.
	if err := client.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want http.ErrUseLastResponse", err)
	}
}
