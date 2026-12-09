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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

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

func (f *fakeGCS) client() *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	addr := f.server.Listener.Addr().String()
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
	}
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
	store, err := New(testBucket, ts, fake.client())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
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
		if _, err := New(badBucket, ts, nil); err == nil {
			t.Errorf("New(%q) succeeded, want error", badBucket)
		}
	}
	if _, err := New(testBucket, nil, nil); err == nil {
		t.Fatal("New with nil token source succeeded, want error")
	}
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
				`{"items":[{"name":%q,"size":"128","generation":"10","timeCreated":%q},{"name":%q,"size":"0","generation":"0","timeCreated":%q}],"nextPageToken":"tok"}`,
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
		if got[1].Name != prefix+"b.json" || got[1].Size != 0 || got[1].Generation != 0 {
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
			if _, err := store.Read(context.Background(), name, gen, 1024); err == nil {
				t.Errorf("Read(gen=%d) succeeded, want error", gen)
			}
		}
		if fake.count() != 0 {
			t.Fatalf("sent %d requests, want 0", fake.count())
		}
	})

	t.Run("negative or excessive limit refuses before request", func(t *testing.T) {
		fake := newFakeGCS(t, nil)
		store := newTestStore(t, fake, nil)
		for _, limit := range []int64{-1, maxReadLimit + 1} {
			if _, err := store.Read(context.Background(), name, 1, limit); err == nil {
				t.Fatalf("Read(limit=%d) succeeded, want error", limit)
			}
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
		if _, err := store.Read(context.Background(), name, 7, 10); err == nil {
			t.Fatal("Read over limit succeeded, want error")
		}
	})

	t.Run("X-Goog-Generation mismatch is refused", func(t *testing.T) {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Goog-Generation", "99")
			_, _ = w.Write([]byte("ok"))
		})
		store := newTestStore(t, fake, nil)
		if _, err := store.Read(context.Background(), name, 7, 10); err == nil {
			t.Fatal("Read with mismatched X-Goog-Generation succeeded, want error")
		}
	})

	t.Run("non-200 status error hides token and body", func(t *testing.T) {
		secretBody := "SENSITIVE_STORAGE_ERROR_BODY_DO_NOT_ECHO"
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, secretBody, http.StatusForbidden)
		})
		store := newTestStore(t, fake, nil)
		_, err := store.Read(context.Background(), name, 7, 1024)
		if err == nil {
			t.Fatal("Read 403 succeeded, want error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "read") || !strings.Contains(msg, "403") {
			t.Errorf("error %q should name operation and status", msg)
		}
		if strings.Contains(msg, testToken) || strings.Contains(msg, secretBody) {
			t.Errorf("error leaked token or body: %q", msg)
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
		if err == nil {
			t.Fatal("Create 500 succeeded, want error")
		}
		if fake.count() != 1 {
			t.Fatalf("request count = %d, want 1 (no retries)", fake.count())
		}
		msg := err.Error()
		if !strings.Contains(msg, "create") || !strings.Contains(msg, "500") {
			t.Errorf("error %q should name op and status", msg)
		}
		if strings.Contains(msg, testToken) || strings.Contains(msg, "INTERNAL_SECRET_DETAIL") || strings.Contains(msg, "OBJECT_CONTENT_SECRET") {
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
			if _, err := store.Create(context.Background(), name, data); err == nil {
				t.Errorf("Create with metadata %q succeeded, want error", body[:min(len(body), 40)])
			}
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
		if err == nil {
			t.Fatal("Delete 412 succeeded, want error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "delete") || !strings.Contains(msg, "412") || !strings.Contains(strings.ToLower(msg), "changed") {
			t.Errorf("error = %q, want delete, 412, and object changed", msg)
		}
		if strings.Contains(msg, testToken) || strings.Contains(msg, "SECRET_BODY") {
			t.Errorf("error leaked sensitive content: %q", msg)
		}
	})

	t.Run("non-positive generation refuses before request", func(t *testing.T) {
		fake := newFakeGCS(t, nil)
		store := newTestStore(t, fake, nil)
		for _, gen := range []int64{0, -1} {
			if err := store.Delete(context.Background(), name, gen); err == nil {
				t.Errorf("Delete(gen=%d) succeeded, want error", gen)
			}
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
			if _, err := store.List(context.Background(), tc.name, "", 10); err == nil {
				t.Errorf("List(%q) succeeded, want error", tc.name)
			}
			if tc.name != "" {
				if _, err := store.List(context.Background(), "trustedrouter-custody/v1/requests/", tc.name, 10); err == nil {
					t.Errorf("List(startAfter=%q) succeeded, want error", tc.name)
				}
			}
			if _, err := store.Read(context.Background(), tc.name, 1, 100); err == nil {
				t.Errorf("Read(%q) succeeded, want error", tc.name)
			}
			if _, err := store.Create(context.Background(), tc.name, []byte("x")); err == nil {
				t.Errorf("Create(%q) succeeded, want error", tc.name)
			}
			if err := store.Delete(context.Background(), tc.name, 1); err == nil {
				t.Errorf("Delete(%q) succeeded, want error", tc.name)
			}
		})
	}

	// Bare prefix is valid for List, but not as an object name for Read/Create/Delete.
	if _, err := store.Read(context.Background(), requiredPrefix, 1, 100); err == nil {
		t.Error("Read(bare prefix) succeeded, want error")
	}
	if _, err := store.Create(context.Background(), requiredPrefix, []byte("x")); err == nil {
		t.Error("Create(bare prefix) succeeded, want error")
	}
	if err := store.Delete(context.Background(), requiredPrefix, 1); err == nil {
		t.Error("Delete(bare prefix) succeeded, want error")
	}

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
		if _, err := store.List(context.Background(), "trustedrouter-custody/v1/requests/", "", limit); err == nil {
			t.Errorf("List(limit=%d) succeeded, want error", limit)
		}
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
		if _, err := store.List(context.Background(), prefix, "", 10); err == nil {
			t.Fatal("List over 2 MiB succeeded, want error")
		}
	})
}

func TestListOneBadEntryFailsWholeListing(t *testing.T) {
	const prefix = "trustedrouter-custody/v1/requests/"
	good := fmt.Sprintf(`{"name":%q,"size":"12","generation":"1","timeCreated":"2026-12-01T00:00:00Z"}`, prefix+"good.json")

	cases := []struct {
		label string
		body  string
	}{
		{"entry outside requested prefix", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/locks/create.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"entry outside custody prefix", `{"items":[` + good + `,{"name":"batches/secret.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"entry with dot-dot", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/../other","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"entry with double slash", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests//bad.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"entry with control char", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad\u0007.json","size":"1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"negative size", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"-1","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"non-numeric size", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"12x","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"plus-signed size", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"+12","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"negative generation", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"12","generation":"-2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"non-numeric generation", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"12","generation":"two","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"bad RFC 3339 timestamp", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"12","generation":"2","timeCreated":"2026-12-01 00:00:00"}]}`},
		{"missing timeCreated", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"12","generation":"2"}]}`},
		{"unknown item field", `{"items":[` + good + `,{"name":"trustedrouter-custody/v1/requests/bad.json","size":"12","generation":"2","timeCreated":"2026-12-01T00:00:00Z","extra":"x"}]}`},
		{"unknown top-level field", `{"items":[` + good + `],"extra":"x"}`},
		{"duplicate key in item", `{"items":[{"name":"trustedrouter-custody/v1/requests/a.json","size":"1","size":"2","generation":"2","timeCreated":"2026-12-01T00:00:00Z"}]}`},
		{"trailing JSON data", `{"items":[` + good + `]}{}`},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			})
			store := newTestStore(t, fake, nil)
			items, err := store.List(context.Background(), prefix, "", 10)
			if err == nil {
				t.Fatalf("List accepted bad listing (%s): got %+v", tc.label, items)
			}
			if items != nil {
				t.Fatalf("List returned partial items %+v alongside error %v", items, err)
			}
		})
	}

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
		if err == nil {
			t.Fatalf("List accepted entry preceding startAfter: got %+v", items)
		}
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

			if _, err := store.List(context.Background(), "trustedrouter-custody/v1/requests/", "", 5); err == nil || !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("List redirect %d: err = %v", code, err)
			}
			if _, err := store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100); err == nil || !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("Read redirect %d: err = %v", code, err)
			}
			if _, err := store.Create(context.Background(), "trustedrouter-custody/v1/requests/a.json", []byte("x")); err == nil || !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("Create redirect %d: err = %v", code, err)
			}
			if err := store.Delete(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1); err == nil || !strings.Contains(err.Error(), strconv.Itoa(code)) {
				t.Errorf("Delete redirect %d: err = %v", code, err)
			}
		})
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target was hit %d times, want 0", targetHits.Load())
	}
}

func TestPerRequestTimeLimit(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	fake := newFakeGCS(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	store := newTestStore(t, fake, nil)
	store.timeout = 80 * time.Millisecond

	start := time.Now()
	_, err := store.Read(context.Background(), "trustedrouter-custody/v1/requests/a.json", 1, 100)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("elapsed = %s, want prompt timeout", elapsed)
	}
}

func TestCallerContextCancellation(t *testing.T) {
	fake := newFakeGCS(t, nil)
	ts := &staticTokenSource{token: testToken}
	store := newTestStore(t, fake, ts)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := store.List(ctx, "trustedrouter-custody/v1/requests/", "", 5); !errors.Is(err, context.Canceled) {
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
		if err == nil {
			t.Fatal("Read succeeded when token source failed")
		}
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
			if err == nil {
				t.Errorf("Read accepted bad token %q", badTok)
			}
			if fake.count() != 0 {
				t.Fatalf("sent %d requests for bad token, want 0", fake.count())
			}
			if badTok != "" && strings.Contains(err.Error(), badTok) {
				t.Errorf("error leaked token: %q", err.Error())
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
		if _, err := store.do(context.Background(), "test", http.MethodGet, raw, "", nil); err == nil {
			t.Errorf("do(%q) succeeded, want error", raw)
		}
	}
	if fake.count() != 0 || ts.calls.Load() != 0 {
		t.Fatalf("disallowed URLs caused requests=%d tokenCalls=%d, want 0/0", fake.count(), ts.calls.Load())
	}
}
