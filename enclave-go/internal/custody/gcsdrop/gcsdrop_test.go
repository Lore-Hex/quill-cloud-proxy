package gcsdrop

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

var _ manager.Store = (*Store)(nil)

const (
	testBucket = "quill-cloud-proxy-batch-artifacts"
	testToken  = "ya29.test-secret-access-token-do-not-log"
)

type staticTokenSource struct {
	token string
	err   error
	calls atomic.Int32
}

func (s *staticTokenSource) Token(ctx context.Context) (string, error) {
	s.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.err != nil {
		return "", s.err
	}
	return s.token, nil
}

type recordedRequest struct {
	method      string
	host        string
	escapedPath string
	query       url.Values
	rawQuery    string
	auth        string
	contentType string
	body        []byte
}

// fakeGCS is a local TLS server standing in for storage.googleapis.com.
// The client it hands out dials the loopback TLS server for every host while
// keeping the real https://storage.googleapis.com URL intact in the request.
type fakeGCS struct {
	server *httptest.Server

	mu       sync.Mutex
	requests []recordedRequest
	handler  http.HandlerFunc
}

func newFakeGCS(t *testing.T, handler http.HandlerFunc) *fakeGCS {
	t.Helper()
	fake := &fakeGCS{handler: handler}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec := recordedRequest{
			method:      r.Method,
			host:        r.Host,
			escapedPath: r.URL.EscapedPath(),
			query:       r.URL.Query(),
			rawQuery:    r.URL.RawQuery,
			auth:        r.Header.Get("Authorization"),
			contentType: r.Header.Get("Content-Type"),
			body:        body,
		}
		fake.mu.Lock()
		fake.requests = append(fake.requests, rec)
		h := fake.handler
		fake.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(fake.server.Close)
	return fake
}

// assertErrHidesToken verifies that a failing Store call returned a non-nil
// error whose text never contains token. Every failing case in this package
// calls it.
func assertErrHidesToken(t *testing.T, err error, token string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if token != "" && strings.Contains(err.Error(), token) {
		t.Fatalf("error text leaked bearer token: %q", err.Error())
	}
}

// attachLoopbackServer points the production transport built by New(..., nil)
// at srv without altering DisableKeepAlives, ForceAttemptHTTP2, TLSNextProto,
// TLSClientConfig.NextProtos, Proxy, timeouts, or CheckRedirect.
func attachLoopbackServer(t *testing.T, store *Store, srv *httptest.Server) *http.Transport {
	t.Helper()
	tr, ok := store.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", store.client.Transport)
	}
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	addr := srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	tr.TLSClientConfig.RootCAs = roots
	tr.TLSClientConfig.ServerName = "example.com"
	return tr
}

func (f *fakeGCS) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeGCS) last(t *testing.T) recordedRequest {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		t.Fatal("expected at least one HTTP request, got 0")
	}
	return f.requests[len(f.requests)-1]
}

func newTestStore(t *testing.T, fake *fakeGCS, ts TokenSource) *Store {
	t.Helper()
	if ts == nil {
		ts = &staticTokenSource{token: testToken}
	}
	store, err := New(testBucket, ts, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	attachLoopbackServer(t, store, fake.server)
	return store
}

func TestNewValidation(t *testing.T) {
	ts := &staticTokenSource{token: testToken}
	for _, badBucket := range []string{
		"",
		"bad/bucket",
		"bad..bucket",
		"BADBUCKET",
		"bad bucket",
		"bad?bucket",
		"bad\nbucket",
		strings.Repeat("a", maxBucketBytes+1),
	} {
		_, err := New(badBucket, ts, nil)
		assertErrHidesToken(t, err, testToken)
	}
	_, err := New(testBucket, nil, nil)
	assertErrHidesToken(t, err, testToken)
	store, err := New(testBucket, ts, nil)
	if err != nil {
		t.Fatalf("New with nil httpc: %v", err)
	}
	if store.timeout != 15*time.Second {
		t.Fatalf("default timeout = %s, want 15s", store.timeout)
	}
}

func TestListExactRequestAndPagination(t *testing.T) {
	const prefix = "trustedrouter-custody/v1/requests/"
	created1 := "2026-12-01T10:00:00.123456Z"
	created2 := "2026-12-01T10:01:00Z"

	t.Run("without startAfter", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, fmt.Sprintf(
				`{"items":[{"name":%q,"size":"128","generation":"10","timeCreated":%q},{"name":%q,"size":"0","generation":"11","timeCreated":%q}],"nextPageToken":"tok"}`,
				prefix+"a.json", created1, prefix+"b.json", created2,
			))
		})
		store := newTestStore(t, fake, nil)
		got, err := store.List(context.Background(), prefix, "", 200)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if fake.count() != 1 {
			t.Fatalf("request count = %d, want 1", fake.count())
		}
		req := fake.last(t)
		if req.method != http.MethodGet {
			t.Errorf("method = %q, want GET", req.method)
		}
		if req.host != allowedAPIHost {
			t.Errorf("host = %q, want %q", req.host, allowedAPIHost)
		}
		if req.escapedPath != "/storage/v1/b/"+testBucket+"/o" {
			t.Errorf("path = %q", req.escapedPath)
		}
		if req.auth != "Bearer "+testToken {
			t.Errorf("Authorization = %q", req.auth)
		}
		if req.query.Get("prefix") != prefix {
			t.Errorf("prefix = %q", req.query.Get("prefix"))
		}
		if req.query.Has("startOffset") {
			t.Errorf("unexpected startOffset = %q", req.query.Get("startOffset"))
		}
		if req.query.Get("maxResults") != "200" {
			t.Errorf("maxResults = %q, want 200", req.query.Get("maxResults"))
		}
		if req.query.Get("fields") != listFields {
			t.Errorf("fields = %q, want %q", req.query.Get("fields"), listFields)
		}
		if len(got) != 2 {
			t.Fatalf("len(got) = %d, want 2", len(got))
		}
		if got[0].Name != prefix+"a.json" || got[0].Size != 128 || got[0].Generation != 10 {
			t.Errorf("got[0] = %+v", got[0])
		}
		wantTime1, _ := time.Parse(time.RFC3339Nano, created1)
		if !got[0].Created.Equal(wantTime1) {
			t.Errorf("got[0].Created = %v, want %v", got[0].Created, wantTime1)
		}
		if got[1].Name != prefix+"b.json" || got[1].Size != 0 || got[1].Generation != 11 {
			t.Errorf("got[1] = %+v", got[1])
		}
	})

	t.Run("with startAfter drops exact match and asks for limit+1", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, fmt.Sprintf(
				`{"items":[{"name":%q,"size":"10","generation":"1","timeCreated":%q},{"name":%q,"size":"20","generation":"2","timeCreated":%q},{"name":%q,"size":"30","generation":"3","timeCreated":%q}]}`,
				prefix+"a.json", created1, prefix+"b.json", created1, prefix+"c.json", created2,
			))
		})
		store := newTestStore(t, fake, nil)
		got, err := store.List(context.Background(), prefix, prefix+"a.json", 2)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		req := fake.last(t)
		if req.query.Get("startOffset") != prefix+"a.json" {
			t.Errorf("startOffset = %q", req.query.Get("startOffset"))
		}
		if req.query.Get("maxResults") != "3" {
			t.Errorf("maxResults = %q, want 3", req.query.Get("maxResults"))
		}
		if len(got) != 2 || got[0].Name != prefix+"b.json" || got[1].Name != prefix+"c.json" {
			t.Fatalf("got = %+v, want [b.json c.json]", got)
		}
	})

	t.Run("with startAfter absent still caps at limit", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, fmt.Sprintf(
				`{"items":[{"name":%q,"size":"10","generation":"1","timeCreated":%q},{"name":%q,"size":"20","generation":"2","timeCreated":%q},{"name":%q,"size":"30","generation":"3","timeCreated":%q}]}`,
				prefix+"b.json", created1, prefix+"c.json", created1, prefix+"d.json", created2,
			))
		})
		store := newTestStore(t, fake, nil)
		got, err := store.List(context.Background(), prefix, prefix+"a.json", 2)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(got) != 2 || got[0].Name != prefix+"b.json" || got[1].Name != prefix+"c.json" {
			t.Fatalf("got = %+v, want [b.json c.json]", got)
		}
	})

	t.Run("empty listing object", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{}`)
		})
		store := newTestStore(t, fake, nil)
		got, err := store.List(context.Background(), prefix, "", 10)
		if err != nil {
			t.Fatalf("List empty: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("len(got) = %d, want 0", len(got))
		}
	})
}

func TestReadExactRequestAndGenerationPin(t *testing.T) {
	const name = "trustedrouter-custody/v1/requests/req1.json"
	payload := []byte(`{"hello":"world"}`)
	fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Goog-Generation", "42")
		_, _ = w.Write(payload)
	})
	store := newTestStore(t, fake, nil)
	got, err := store.Read(context.Background(), name, 42, int64(len(payload)))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("body = %q, want %q", got, payload)
	}
	req := fake.last(t)
	if req.method != http.MethodGet {
		t.Errorf("method = %q, want GET", req.method)
	}
	if req.host != allowedAPIHost {
		t.Errorf("host = %q", req.host)
	}
	wantPath := "/storage/v1/b/" + testBucket + "/o/" + url.PathEscape(name)
	if req.escapedPath != wantPath {
		t.Errorf("escapedPath = %q, want %q", req.escapedPath, wantPath)
	}
	if req.query.Get("alt") != "media" || req.query.Get("generation") != "42" {
		t.Errorf("query = %q", req.rawQuery)
	}
	if req.auth != "Bearer "+testToken {
		t.Errorf("Authorization = %q", req.auth)
	}
}

func TestReadRefusals(t *testing.T) {
	const name = "trustedrouter-custody/v1/requests/req1.json"

	t.Run("non-positive generation refuses before request", func(t *testing.T) {
		fake := newFakeGCS(t, nil)
		store := newTestStore(t, fake, nil)
		for _, gen := range []int64{0, -1, -999} {
			_, err := store.Read(context.Background(), name, gen, 1024)
			assertErrHidesToken(t, err, testToken)
		}
		if fake.count() != 0 {
			t.Fatalf("sent %d requests, want 0", fake.count())
		}
	})

	t.Run("negative or excessive limit refuses before request", func(t *testing.T) {
		fake := newFakeGCS(t, nil)
		store := newTestStore(t, fake, nil)
		for _, limit := range []int64{-1, maxReadLimit + 1} {
			_, err := store.Read(context.Background(), name, 1, limit)
			assertErrHidesToken(t, err, testToken)
		}
		if fake.count() != 0 {
			t.Fatalf("sent %d requests, want 0", fake.count())
		}
	})

	t.Run("object one byte over limit is refused", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("0123456789X"))
		})
		store := newTestStore(t, fake, nil)
		_, err := store.Read(context.Background(), name, 7, 10)
		assertErrHidesToken(t, err, testToken)
	})

	t.Run("X-Goog-Generation mismatch is refused", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Goog-Generation", "99")
			_, _ = w.Write([]byte("ok"))
		})
		store := newTestStore(t, fake, nil)
		_, err := store.Read(context.Background(), name, 7, 10)
		assertErrHidesToken(t, err, testToken)
	})

	t.Run("non-200 status error hides token and body", func(t *testing.T) {
		secretBody := "SENSITIVE_STORAGE_ERROR_BODY_DO_NOT_ECHO"
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, secretBody, http.StatusForbidden)
		})
		store := newTestStore(t, fake, nil)
		_, err := store.Read(context.Background(), name, 7, 1024)
		assertErrHidesToken(t, err, testToken)
		msg := err.Error()
		if !strings.Contains(msg, "read") || !strings.Contains(msg, "403") {
			t.Errorf("error %q should name operation and status", msg)
		}
		if strings.Contains(msg, secretBody) {
			t.Errorf("error leaked body: %q", msg)
		}
	})
}

func TestCreateExactRequestAndStatuses(t *testing.T) {
	const name = "trustedrouter-custody/v1/locks/create.json"
	data := []byte(`{"v":1,"boot_id":"00112233445566778899aabbccddeeff"}`)

	t.Run("200 creates and returns generation", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"kind":"storage#object","name":"trustedrouter-custody/v1/locks/create.json","generation":"777"}`)
		})
		store := newTestStore(t, fake, nil)
		gen, err := store.Create(context.Background(), name, data)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if gen != 777 {
			t.Fatalf("generation = %d, want 777", gen)
		}
		req := fake.last(t)
		if req.method != http.MethodPost {
			t.Errorf("method = %q, want POST", req.method)
		}
		if req.host != allowedAPIHost {
			t.Errorf("host = %q", req.host)
		}
		if req.escapedPath != "/upload/storage/v1/b/"+testBucket+"/o" {
			t.Errorf("path = %q", req.escapedPath)
		}
		if req.query.Get("uploadType") != "media" || req.query.Get("name") != name || req.query.Get("ifGenerationMatch") != "0" {
			t.Errorf("query = %q", req.rawQuery)
		}
		if req.auth != "Bearer "+testToken {
			t.Errorf("Authorization = %q", req.auth)
		}
		if req.contentType != "application/octet-stream" {
			t.Errorf("Content-Type = %q", req.contentType)
		}
		if !bytes.Equal(req.body, data) {
			t.Errorf("body = %q, want %q", req.body, data)
		}
	})

	t.Run("412 returns manager.ErrExists", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "precondition failed", http.StatusPreconditionFailed)
		})
		store := newTestStore(t, fake, nil)
		_, err := store.Create(context.Background(), name, data)
		assertErrHidesToken(t, err, testToken)
		if !errors.Is(err, manager.ErrExists) {
			t.Fatalf("err = %v, want manager.ErrExists", err)
		}
	})

	t.Run("500 hides token and data and does not retry", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "INTERNAL_SECRET_DETAIL", http.StatusInternalServerError)
		})
		store := newTestStore(t, fake, nil)
		_, err := store.Create(context.Background(), name, []byte("OBJECT_CONTENT_SECRET"))
		assertErrHidesToken(t, err, testToken)
		if fake.count() != 1 {
			t.Fatalf("request count = %d, want 1 (no retries)", fake.count())
		}
		msg := err.Error()
		if !strings.Contains(msg, "create") || !strings.Contains(msg, "500") {
			t.Errorf("error %q should name op and status", msg)
		}
		if strings.Contains(msg, "INTERNAL_SECRET_DETAIL") || strings.Contains(msg, "OBJECT_CONTENT_SECRET") {
			t.Errorf("error leaked sensitive content: %q", msg)
		}
	})

	t.Run("bad create metadata refused", func(t *testing.T) {
		for _, body := range []string{
			`{}`,
			`{"generation":"0"}`,
			`{"generation":"-5"}`,
			`{"generation":"abc"}`,
			`{"generation":123}`,
			`{"generation":"1","generation":"2"}`,
			`{"generation":"1"} trailing`,
			strings.Repeat(" ", maxCreateAnswerBytes+1),
		} {
			fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, body)
			})
			store := newTestStore(t, fake, nil)
			_, err := store.Create(context.Background(), name, data)
			assertErrHidesToken(t, err, testToken)
		}
	})
}

func TestDeleteExactRequestAndStatuses(t *testing.T) {
	const name = "trustedrouter-custody/v1/requests/req1.json"

	t.Run("204 succeeds and pins generation", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
		store := newTestStore(t, fake, nil)
		if err := store.Delete(context.Background(), name, 99); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		req := fake.last(t)
		if req.method != http.MethodDelete {
			t.Errorf("method = %q, want DELETE", req.method)
		}
		if req.host != allowedAPIHost {
			t.Errorf("host = %q", req.host)
		}
		wantPath := "/storage/v1/b/" + testBucket + "/o/" + url.PathEscape(name)
		if req.escapedPath != wantPath {
			t.Errorf("path = %q, want %q", req.escapedPath, wantPath)
		}
		if req.query.Get("ifGenerationMatch") != "99" {
			t.Errorf("query = %q", req.rawQuery)
		}
		if req.auth != "Bearer "+testToken {
			t.Errorf("Authorization = %q", req.auth)
		}
	})

	t.Run("404 is success", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		store := newTestStore(t, fake, nil)
		if err := store.Delete(context.Background(), name, 99); err != nil {
			t.Fatalf("Delete 404 = %v, want nil", err)
		}
	})

	t.Run("412 says object changed", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "SECRET_BODY", http.StatusPreconditionFailed)
		})
		store := newTestStore(t, fake, nil)
		err := store.Delete(context.Background(), name, 99)
		assertErrHidesToken(t, err, testToken)
		msg := err.Error()
		if !strings.Contains(msg, "delete") || !strings.Contains(msg, "412") || !strings.Contains(strings.ToLower(msg), "changed") {
			t.Errorf("error = %q, want delete, 412, and object changed", msg)
		}
		if strings.Contains(msg, "SECRET_BODY") {
			t.Errorf("error leaked sensitive content: %q", msg)
		}
	})

	t.Run("non-positive generation refuses before request", func(t *testing.T) {
		fake := newFakeGCS(t, nil)
		store := newTestStore(t, fake, nil)
		for _, gen := range []int64{0, -1} {
			err := store.Delete(context.Background(), name, gen)
			assertErrHidesToken(t, err, testToken)
		}
		if fake.count() != 0 {
			t.Fatalf("sent %d requests, want 0", fake.count())
		}
	})
}

func TestPrefixRuleRefusesForbiddenNamesWithoutRequest(t *testing.T) {
	forbiddenNames := []struct {
		label string
		name  string
	}{
		{"empty", ""},
		{"batch artifact prefix", "batches/job-123/manifest.json"},
		{"almost prefix missing slash", "trustedrouter-custody/v1"},
		{"wrong version prefix", "trustedrouter-custody/v2/requests/a.json"},
		{"leading slash", "/trustedrouter-custody/v1/requests/a.json"},
		{"dot-dot traversal", "trustedrouter-custody/v1/requests/../../batches/x"},
		{"dot-dot inside segment", "trustedrouter-custody/v1/requests/a..b.json"},
		{"double slash", "trustedrouter-custody/v1//requests/a.json"},
		{"NUL control char", "trustedrouter-custody/v1/requests/a\x00.json"},
		{"LF control char", "trustedrouter-custody/v1/requests/a\n.json"},
		{"CR control char", "trustedrouter-custody/v1/requests/a\r.json"},
		{"DEL control char", "trustedrouter-custody/v1/requests/a\x7f.json"},
		{"C1 control char", "trustedrouter-custody/v1/requests/a\u0085.json"},
		{"invalid UTF-8", "trustedrouter-custody/v1/requests/\xff.json"},
		{"over 512 bytes", "trustedrouter-custody/v1/requests/" + strings.Repeat("a", maxNameBytes)},
	}

	fake := newFakeGCS(t, nil)
	ts := &staticTokenSource{token: testToken}
	store := newTestStore(t, fake, ts)

	for _, tc := range forbiddenNames {
		t.Run(tc.label, func(t *testing.T) {
			_, err := store.List(context.Background(), tc.name, "", 10)
			assertErrHidesToken(t, err, testToken)
			if tc.name != "" {
				_, err = store.List(context.Background(), "trustedrouter-custody/v1/requests/", tc.name, 10)
				assertErrHidesToken(t, err, testToken)
			}
			_, err = store.Read(context.Background(), tc.name, 1, 100)
			assertErrHidesToken(t, err, testToken)
			_, err = store.Create(context.Background(), tc.name, []byte("x"))
			assertErrHidesToken(t, err, testToken)
			err = store.Delete(context.Background(), tc.name, 1)
			assertErrHidesToken(t, err, testToken)
		})
	}

	// Bare prefix is valid for List, but not as an object name for Read/Create/Delete.
	_, err := store.Read(context.Background(), requiredPrefix, 1, 100)
	assertErrHidesToken(t, err, testToken)
	_, err = store.Create(context.Background(), requiredPrefix, []byte("x"))
	assertErrHidesToken(t, err, testToken)
	err = store.Delete(context.Background(), requiredPrefix, 1)
	assertErrHidesToken(t, err, testToken)

	if fake.count() != 0 {
		t.Fatalf("forbidden names sent %d HTTP requests, want 0", fake.count())
	}
	if ts.calls.Load() != 0 {
		t.Fatalf("forbidden names called Token %d times, want 0", ts.calls.Load())
	}

	// Exact 512 bytes is allowed.
	exact512 := requiredPrefix + strings.Repeat("x", maxNameBytes-len(requiredPrefix))
	if err := validateObjectName(exact512); err != nil {
		t.Fatalf("512-byte name refused: %v", err)
	}
}

func TestListLimitBoundsRefusedBeforeRequest(t *testing.T) {
	fake := newFakeGCS(t, nil)
	store := newTestStore(t, fake, nil)
	for _, limit := range []int{-10, 0, 1001, 5000} {
		_, err := store.List(context.Background(), "trustedrouter-custody/v1/requests/", "", limit)
		assertErrHidesToken(t, err, testToken)
	}
	if fake.count() != 0 {
		t.Fatalf("sent %d requests, want 0", fake.count())
	}
}

func TestListBodySizeLimit(t *testing.T) {
	const prefix = "trustedrouter-custody/v1/requests/"

	t.Run("exact 2 MiB succeeds", func(t *testing.T) {
		body := make([]byte, maxListBodyBytes)
		copy(body, `{"items":[]}`)
		for i := len(`{"items":[]}`); i < len(body); i++ {
			body[i] = ' '
		}
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		})
		store := newTestStore(t, fake, nil)
		got, err := store.List(context.Background(), prefix, "", 10)
		if err != nil {
			t.Fatalf("exact 2 MiB List failed: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("len = %d, want 0", len(got))
		}
	})

	t.Run("2 MiB plus one byte refused", func(t *testing.T) {
		body := make([]byte, maxListBodyBytes+1)
		copy(body, `{"items":[]}`)
		for i := len(`{"items":[]}`); i < len(body); i++ {
			body[i] = ' '
		}
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body)
		})
		store := newTestStore(t, fake, nil)
		_, err := store.List(context.Background(), prefix, "", 10)
		assertErrHidesToken(t, err, testToken)
	})
}

func TestListOneBadEntryFailsWholeListing(t *testing.T) {
	const prefix = "trustedrouter-custody/v1/requests/"
	good := fmt.Sprintf(`{"name":%q,"size":"12","generation":"1","timeCreated":"2026-12-01T00:00:00Z"}`, prefix+"a-good.json")

	cases := []struct {
		label string
		body  string
	}{
		{"entry outside requested prefix", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/z-locks/create.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"entry outside custody prefix", `{"items":[{"name":"batches/secret.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"},` + good + `]}`},
		{"entry with dot-dot", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z/../other","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"entry with double slash", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z//bad.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"entry with control char", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad\u0007.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"negative size", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"-1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"non-numeric size", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"12x","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"plus-signed size", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"+12","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"zero generation", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"12","generation":"0","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"negative generation", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"12","generation":"-2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"non-numeric generation", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"12","generation":"two","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"bad RFC 3339 timestamp", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"12","generation":"2","timeCreated":"2026-12-01 00:00:00"}]}`},
		{"missing timeCreated", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"12","generation":"2"}]}`},
		{"unknown item field", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/z-bad.json","size":"12","generation":"2","timeCreated":"2026-12-01T00:00:00Z","extra":"x"}]}`},
		{"unknown top-level field", `{"items":[` + good + `],"extra":"x"}`},
		{"duplicate key in item", `{"items":[{"name":"trustedrouter-custody/v1/requests/a.json","size":"1","size":"2","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"trailing JSON data", `{"items":[` + good + `]}{}`},
		{"out of order names", `{"items":[{"name":"trustedrouter-custody/v1/requests/b.json","size":"12","generation":"1","timeCreated":"2026-12-01T00:00:00Z"},{"name":"trustedrouter-custody/v1/requests/a.json","size":"12","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"duplicate names", `{"items":[` + good + `,` + good + `]}`},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			})
			store := newTestStore(t, fake, nil)
			items, err := store.List(context.Background(), prefix, "", 10)
			assertErrHidesToken(t, err, testToken)
			if items != nil {
				t.Fatalf("List returned partial items %+v alongside error %v", items, err)
			}
		})
	}

	t.Run("out of order beyond limit fails whole listing", func(t *testing.T) {
		body := `{"items":[` +
			fmt.Sprintf(`{"name":%q,"size":"10","generation":"1","timeCreated":"2026-12-01T00:00:00Z"},`, prefix+"a.json") +
			fmt.Sprintf(`{"name":%q,"size":"20","generation":"2","timeCreated":"2026-12-01T00:00:00Z"},`, prefix+"c.json") +
			fmt.Sprintf(`{"name":%q,"size":"30","generation":"3","timeCreated":"2026-12-01T00:00:00Z"}`, prefix+"b.json") +
			`]}`
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
		store := newTestStore(t, fake, nil)
		items, err := store.List(context.Background(), prefix, "", 1)
		assertErrHidesToken(t, err, testToken)
		if items != nil {
			t.Fatalf("List returned partial items %+v alongside error %v", items, err)
		}
	})

	t.Run("duplicate name beyond limit fails whole listing", func(t *testing.T) {
		body := `{"items":[` +
			fmt.Sprintf(`{"name":%q,"size":"10","generation":"1","timeCreated":"2026-12-01T00:00:00Z"},`, prefix+"a.json") +
			fmt.Sprintf(`{"name":%q,"size":"20","generation":"2","timeCreated":"2026-12-01T00:00:00Z"},`, prefix+"b.json") +
			fmt.Sprintf(`{"name":%q,"size":"30","generation":"3","timeCreated":"2026-12-01T00:00:00Z"}`, prefix+"b.json") +
			`]}`
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
		store := newTestStore(t, fake, nil)
		items, err := store.List(context.Background(), prefix, "", 1)
		assertErrHidesToken(t, err, testToken)
		if items != nil {
			t.Fatalf("List returned partial items %+v alongside error %v", items, err)
		}
	})

	t.Run("duplicate startAfter entry fails whole listing", func(t *testing.T) {
		body := `{"items":[` +
			fmt.Sprintf(`{"name":%q,"size":"10","generation":"1","timeCreated":"2026-12-01T00:00:00Z"},`, prefix+"a.json") +
			fmt.Sprintf(`{"name":%q,"size":"20","generation":"2","timeCreated":"2026-12-01T00:00:00Z"},`, prefix+"a.json") +
			fmt.Sprintf(`{"name":%q,"size":"30","generation":"3","timeCreated":"2026-12-01T00:00:00Z"}`, prefix+"b.json") +
			`]}`
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
		store := newTestStore(t, fake, nil)
		items, err := store.List(context.Background(), prefix, prefix+"a.json", 10)
		assertErrHidesToken(t, err, testToken)
		if items != nil {
			t.Fatalf("List returned partial items %+v alongside error %v", items, err)
		}
	})

	t.Run("entry precedes startAfter fails whole listing", func(t *testing.T) {
		body := `{"items":[` +
			fmt.Sprintf(`{"name":%q,"size":"10","generation":"1","timeCreated":"2026-12-01T00:00:00Z"},`, prefix+"a.json") +
			fmt.Sprintf(`{"name":%q,"size":"20","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}`, prefix+"c.json") +
			`]}`
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
		store := newTestStore(t, fake, nil)
		items, err := store.List(context.Background(), prefix, prefix+"b.json", 10)
		assertErrHidesToken(t, err, testToken)
		if items != nil {
			t.Fatalf("List returned partial items %+v alongside error %v", items, err)
		}
	})
}

func TestRedirectsRefused(t *testing.T) {
	var targetHits atomic.Int32
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", redirectTarget.URL+"/other-target")
				w.WriteHeader(code)
			})
			store := newTestStore(t, fake, nil)

			_, err := store.List(context.Background(), "trustedrouter-custody/v1/requests/", "", 5)
			assertErrHidesToken(t, err, testToken)
			if !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("List redirect %d: err = %v", code, err)
			}
			_, err = store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
			assertErrHidesToken(t, err, testToken)
			if !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("Read redirect %d: err = %v", code, err)
			}
			_, err = store.Create(context.Background(), "trustedrouter-custody/v1/requests/a.json", []byte("x"))
			assertErrHidesToken(t, err, testToken)
			if !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("Create redirect %d: err = %v", code, err)
			}
			err = store.Delete(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1)
			assertErrHidesToken(t, err, testToken)
			if !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("Delete redirect %d: err = %v", code, err)
			}
		})
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times, want 0", targetHits.Load())
	}
}

// silentStore takes a request and never answers it.
type silentStore struct{}

func (silentStore) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestPerRequestTimeLimit(t *testing.T) {
	synctest.Test(t, testPerRequestTimeLimit)
}

func testPerRequestTimeLimit(t *testing.T) {
	store, err := New(testBucket, &staticTokenSource{token: testToken}, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.client.Transport = silentStore{}
	store.timeout = 80 * time.Millisecond

	start := time.Now()
	_, err = store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
	elapsed := time.Since(start)
	assertErrHidesToken(t, err, testToken)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed != store.timeout {
		t.Fatalf("elapsed = %s, want the limit of %s", elapsed, store.timeout)
	}
}

func TestCallerContextCancellation(t *testing.T) {
	fake := newFakeGCS(t, nil)
	ts := &staticTokenSource{token: testToken}
	store := newTestStore(t, fake, ts)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := store.List(ctx, "trustedrouter-custody/v1/requests/", "", 5)
	assertErrHidesToken(t, err, testToken)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("List with cancelled ctx = %v, want context.Canceled", err)
	}
	if fake.count() != 0 {
		t.Fatalf("sent %d requests with cancelled ctx, want 0", fake.count())
	}
}

func TestTokenSourceFailureAndInvalidToken(t *testing.T) {
	t.Run("token source error prevents request and hides detail", func(t *testing.T) {
		fake := newFakeGCS(t, nil)
		ts := &staticTokenSource{err: errors.New("token-source-internal-secret")}
		store := newTestStore(t, fake, ts)

		_, err := store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
		assertErrHidesToken(t, err, testToken)
		if fake.count() != 0 {
			t.Fatalf("sent %d requests when token source failed, want 0", fake.count())
		}
		if !strings.Contains(err.Error(), "read") {
			t.Errorf("error %q should name operation", err.Error())
		}
		if strings.Contains(err.Error(), "token-source-internal-secret") {
			t.Errorf("error %q echoed internal token source error", err.Error())
		}
	})

	t.Run("empty or CRLF token refused before request", func(t *testing.T) {
		for _, badTok := range []string{"", "tok\r\nX-Extra: 1", "tok\nnext"} {
			fake := newFakeGCS(t, nil)
			ts := &staticTokenSource{token: badTok}
			store := newTestStore(t, fake, ts)
			_, err := store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
			assertErrHidesToken(t, err, badTok)
			if fake.count() != 0 {
				t.Fatalf("sent %d requests for bad token, want 0", fake.count())
			}
		}
	})
}

func TestAllowedAPIURLHostPinning(t *testing.T) {
	allowed := []string{
		"https://storage.googleapis.com/storage/v1/b/bucket/o",
		"https://storage.googleapis.com/upload/storage/v1/b/bucket/o",
	}
	for _, raw := range allowed {
		u, err := url.Parse(raw)
		if err != nil || !allowedAPIURL(u) {
			t.Errorf("allowedAPIURL(%q) = false, want true", raw)
		}
	}

	disallowed := []string{
		"http://storage.googleapis.com/storage/v1/b/bucket/o",
		"https://storage.googleapis.com:443/storage/v1/b/bucket/o",
		"https://storage.googleapis.com:8443/storage/v1/b/bucket/o",
		"https://user@storage.googleapis.com/storage/v1/b/bucket/o",
		"https://other.storage.googleapis.com/storage/v1/b/bucket/o",
		"https://storage.googleapis.com.example.com/storage/v1/b/bucket/o",
		"https://example.com/storage/v1/b/bucket/o",
	}
	fake := newFakeGCS(t, nil)
	ts := &staticTokenSource{token: testToken}
	store := newTestStore(t, fake, ts)

	for _, raw := range disallowed {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if allowedAPIURL(u) {
			t.Errorf("allowedAPIURL(%q) = true, want false", raw)
		}
		_, err = store.do(context.Background(), "test", http.MethodGet, raw, "", nil)
		assertErrHidesToken(t, err, testToken)
	}
	if fake.count() != 0 || ts.calls.Load() != 0 {
		t.Fatalf("disallowed URLs caused requests=%d tokenCalls=%d, want 0/0", fake.count(), ts.calls.Load())
	}
}

// blockingMutexTokenSource models ConfidentialSpaceTokenSource: it takes a
// plain mutex before inspecting ctx, so a second caller that enters without
// the Store's gate would block behind the first caller past its own deadline.
type blockingMutexTokenSource struct {
	mu      chan struct{} // one slot: a mutex on which a synctest bubble's clock goes on
	entered chan struct{}
	release chan struct{}
	token   string
	calls   atomic.Int32
}

func (b *blockingMutexTokenSource) Token(ctx context.Context) (string, error) {
	b.mu <- struct{}{}
	defer func() { <-b.mu }()
	if b.calls.Add(1) == 1 {
		close(b.entered)
		select {
		case <-b.release:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return b.token, nil
}

// okStore answers every request at once and counts them.
type okStore struct{ requests atomic.Int32 }

func (s *okStore) RoundTrip(r *http.Request) (*http.Response, error) {
	s.requests.Add(1)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, ContentLength: 2,
		Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
}

func TestTokenGateRespectsContextWhileAnotherCallMints(t *testing.T) {
	synctest.Test(t, testTokenGateRespectsContextWhileAnotherCallMints)
}

func testTokenGateRespectsContextWhileAnotherCallMints(t *testing.T) {
	const name = "trustedrouter-custody/v1/requests/a.json"
	ts := &blockingMutexTokenSource{
		mu:      make(chan struct{}, 1),
		entered: make(chan struct{}),
		release: make(chan struct{}),
		token:   testToken,
	}
	store, err := New(testBucket, ts, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent := &okStore{}
	store.client.Transport = sent
	store.timeout = time.Hour // so it is not what ends the calls that wait
	started := time.Now()

	firstDone := make(chan error, 1)
	var firstBody []byte
	go func() {
		var err error
		firstBody, err = store.Read(context.Background(), name, 1, 100)
		firstDone <- err
	}()

	// Wait until the first call is inside Token() holding both the gate and mutex.
	<-ts.entered

	// A second call ends exactly at its own deadline, with
	// context.DeadlineExceeded and without an HTTP request.
	const short = 50 * time.Millisecond
	shortCtx, shortCancel := context.WithTimeout(context.Background(), short)
	defer shortCancel()
	_, err = store.Read(shortCtx, name, 1, 100)
	assertErrHidesToken(t, err, testToken)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second call err = %v, want context.DeadlineExceeded", err)
	}
	if took := time.Since(started); took != short {
		t.Fatalf("second call took %s, want its deadline of %s", took, short)
	}

	// A third call, cancelled while it waits, leaves at once.
	cancelCtx, cancel := context.WithCancel(context.Background())
	thirdDone := make(chan error, 1)
	go func() {
		_, err := store.Read(cancelCtx, name, 1, 100)
		thirdDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-thirdDone:
		t.Fatalf("third call returned %v before anyone cancelled it", err)
	default:
	}
	cancelled := time.Now()
	cancel()
	err = <-thirdDone
	assertErrHidesToken(t, err, testToken)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("third call err = %v, want context.Canceled", err)
	}
	if took := time.Since(cancelled); took != 0 {
		t.Fatalf("third call returned %s after its cancellation, want at once", took)
	}
	if n := sent.requests.Load(); n != 0 {
		t.Fatalf("the calls that gave up sent %d HTTP requests, want 0", n)
	}

	// Release the first call; it must still complete normally.
	released := time.Now()
	close(ts.release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first call failed after release: %v", err)
	}
	if took := time.Since(released); took != 0 {
		t.Fatalf("first call returned %s after its release, want at once", took)
	}
	if string(firstBody) != "ok" {
		t.Fatalf("first call body = %q, want ok", firstBody)
	}
	if n := sent.requests.Load(); n != 1 {
		t.Fatalf("total HTTP requests = %d, want 1", n)
	}
}

func TestBodyReadErrorsHideBearerToken(t *testing.T) {
	malformedChunkedHandler := func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("response writer does not support Hijacker")
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		auth := r.Header.Get("Authorization")
		// A malformed chunked trailer line without ':' makes net/textproto
		// include the line verbatim in the body read error.
		rawResp := "HTTP/1.1 200 OK\r\n" +
			"Transfer-Encoding: chunked\r\n" +
			"Connection: close\r\n\r\n" +
			"2\r\n{}\r\n" +
			"0\r\n" +
			"malformed-trailer-" + auth + "\r\n\r\n"
		_, _ = rw.WriteString(rawResp)
		_ = rw.Flush()
	}

	t.Run("List malformed trailer hides bearer token", func(t *testing.T) {
		fake := newFakeGCS(t, malformedChunkedHandler)
		store := newTestStore(t, fake, nil)
		_, err := store.List(context.Background(), "trustedrouter-custody/v1/requests/", "", 10)
		assertErrHidesToken(t, err, testToken)
		if !strings.Contains(err.Error(), "list") {
			t.Errorf("error %q should name list operation", err.Error())
		}
		if strings.Contains(err.Error(), "Bearer") || strings.Contains(err.Error(), "malformed-trailer") {
			t.Errorf("error %q echoed remote trailer text", err.Error())
		}
	})

	t.Run("Read malformed trailer hides bearer token", func(t *testing.T) {
		fake := newFakeGCS(t, malformedChunkedHandler)
		store := newTestStore(t, fake, nil)
		_, err := store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
		assertErrHidesToken(t, err, testToken)
		if !strings.Contains(err.Error(), "read") {
			t.Errorf("error %q should name read operation", err.Error())
		}
		if strings.Contains(err.Error(), "Bearer") || strings.Contains(err.Error(), "malformed-trailer") {
			t.Errorf("error %q echoed remote trailer text", err.Error())
		}
	})

	t.Run("Create malformed trailer hides bearer token", func(t *testing.T) {
		fake := newFakeGCS(t, malformedChunkedHandler)
		store := newTestStore(t, fake, nil)
		_, err := store.Create(context.Background(), "trustedrouter-custody/v1/requests/a.json", []byte("payload"))
		assertErrHidesToken(t, err, testToken)
		if !strings.Contains(err.Error(), "create") {
			t.Errorf("error %q should name create operation", err.Error())
		}
		if strings.Contains(err.Error(), "Bearer") || strings.Contains(err.Error(), "malformed-trailer") {
			t.Errorf("error %q echoed remote trailer text", err.Error())
		}
	})

	t.Run("body read deadline preserves context.DeadlineExceeded and hides token", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Wait only for the test to finish, not for r.Context().Done().
			// Returning when the client closes TLS at the deadline lets the
			// server write the final chunk before the socket closes.
			<-release
		})
		store := newTestStore(t, fake, nil)
		store.timeout = 80 * time.Millisecond
		_, err := store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 1024)
		assertErrHidesToken(t, err, testToken)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestProductionTransportSettingsAndNoRetry(t *testing.T) {
	ts := &staticTokenSource{token: testToken}
	store, err := New(testBucket, ts, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tr, ok := store.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", store.client.Transport)
	}
	if !tr.DisableKeepAlives {
		t.Fatal("production transport must disable keep-alives")
	}
	if tr.ForceAttemptHTTP2 {
		t.Fatal("production transport must not attempt HTTP/2")
	}
	if tr.TLSNextProto == nil || len(tr.TLSNextProto) != 0 {
		t.Fatalf("production transport TLSNextProto = %v, want non-nil empty map", tr.TLSNextProto)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("production transport TLSClientConfig = %+v, want MinVersion TLS 1.2", tr.TLSClientConfig)
	}
	if !slices.Equal(tr.TLSClientConfig.NextProtos, []string{"http/1.1"}) {
		t.Fatalf("TLSClientConfig.NextProtos = %v, want [http/1.1]", tr.TLSClientConfig.NextProtos)
	}
	if tr.Proxy != nil {
		t.Fatal("production transport must not read proxy from environment")
	}
	if tr.TLSHandshakeTimeout != defaultRequestTimeout || tr.ResponseHeaderTimeout != defaultRequestTimeout {
		t.Fatalf("timeouts = tls:%s hdr:%s, want %s", tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout, defaultRequestTimeout)
	}
	if tr.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("MaxResponseHeaderBytes = %d, want %d", tr.MaxResponseHeaderBytes, 64<<10)
	}

	t.Run("two calls use two connections with one HTTP/1.1 request each even on an HTTP/2 server", func(t *testing.T) {
		var mu sync.Mutex
		var newConns int
		var protos []string
		reqPerConn := map[string]int{}

		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			protos = append(protos, r.Proto)
			reqPerConn[r.RemoteAddr]++
			mu.Unlock()
			_, _ = io.WriteString(w, "ok")
		}))
		srv.EnableHTTP2 = true
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				mu.Lock()
				newConns++
				mu.Unlock()
			}
		}
		srv.StartTLS()
		defer srv.Close()

		prodStore, err := New(testBucket, &staticTokenSource{token: testToken}, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		attachLoopbackServer(t, prodStore, srv)

		for i := 0; i < 2; i++ {
			got, err := prodStore.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
			if err != nil {
				t.Fatalf("Read %d: %v", i, err)
			}
			if string(got) != "ok" {
				t.Fatalf("Read %d body = %q, want ok", i, got)
			}
		}

		mu.Lock()
		defer mu.Unlock()
		if newConns != 2 {
			t.Fatalf("new connections = %d, want 2", newConns)
		}
		if len(reqPerConn) != 2 {
			t.Fatalf("distinct remote addrs = %d (%v), want 2", len(reqPerConn), reqPerConn)
		}
		for addr, count := range reqPerConn {
			if count != 1 {
				t.Errorf("connection %s handled %d requests, want 1", addr, count)
			}
		}
		if !slices.Equal(protos, []string{"HTTP/1.1", "HTTP/1.1"}) {
			t.Fatalf("negotiated protocols = %v, want [HTTP/1.1 HTTP/1.1]", protos)
		}
	})

	t.Run("closing connection before response headers fails after exactly one attempt", func(t *testing.T) {
		var reqCount atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := reqCount.Add(1)
			if n == 1 {
				_, _ = io.WriteString(w, "first-ok")
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("response writer does not support Hijacker")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Errorf("hijack: %v", err)
				return
			}
			_ = conn.Close()
		}))
		defer srv.Close()

		prodStore, err := New(testBucket, &staticTokenSource{token: testToken}, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		attachLoopbackServer(t, prodStore, srv)

		got, err := prodStore.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
		if err != nil || string(got) != "first-ok" {
			t.Fatalf("first Read = %q, %v; want first-ok, nil", got, err)
		}
		_, err = prodStore.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
		assertErrHidesToken(t, err, testToken)
		if gotCount := reqCount.Load(); gotCount != 2 {
			t.Fatalf("server saw %d HTTP requests for 2 Read calls, want 2 (no retry on closed connection)", gotCount)
		}
	})
}
