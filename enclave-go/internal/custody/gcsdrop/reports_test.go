package gcsdrop

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

var _ manager.ShadowReportStore = (*Reports)(nil)

var testBoot = custody.BootID{0x1b, 0x31, 0xe8, 0xdc, 0xff, 0x90, 0x0f, 0x0d, 0xcc, 0x16, 0xc6, 0xf6, 0x3f, 0x83, 0xfa, 0x84}

func newTestReports(t *testing.T, fake *fakeGCS) *Reports {
	t.Helper()
	reports, err := NewReports(testBoot, &staticTokenSource{token: testToken})
	if err != nil {
		t.Fatal(err)
	}
	attachLoopbackServer(t, reports.store, fake.server)
	return reports
}

func TestReportBucketIsCompiled(t *testing.T) {
	if ReportBucket == "quill-cloud-proxy-shadow-facts-v1" {
		t.Fatalf("reporting bucket must not be %q", ReportBucket)
	}
	if ReportBucket != "quill-cloud-proxy-shadow-facts-v2" {
		t.Fatalf("reporting bucket %q, want %q", ReportBucket, "quill-cloud-proxy-shadow-facts-v2")
	}
	if ReportBucket == testBucket || !validBucketName(ReportBucket) {
		t.Fatal("the reporting bucket must be its own, well-formed bucket")
	}
	if _, err := NewReports(testBoot, nil); err == nil {
		t.Fatal("a reporting client without a token source")
	}
}

// The client can create, and prepare a create, and do nothing else: no list,
// read, replacement or delete is reachable through it.
func TestReportsOnlyCreate(t *testing.T) {
	typ := reflect.TypeFor[*Reports]()
	var methods []string
	for i := range typ.NumMethod() {
		methods = append(methods, typ.Method(i).Name)
	}
	if !slices.Equal(methods, []string{"Create", "Prepare"}) {
		t.Fatalf("methods %v", methods)
	}
	fields := reflect.TypeFor[Reports]()
	for i := range fields.NumField() {
		if fields.Field(i).IsExported() {
			t.Fatalf("exported field %s", fields.Field(i).Name)
		}
	}
}

func TestReportsCreateExactRequest(t *testing.T) {
	snapshot := []byte(`{"v":1,"sample_minute":30000000}`)
	for _, name := range []string{
		"trustedrouter-custody/v1/shadow/1b31e8dcff900f0dcc16c6f63f83fa84/hour/30000000.json",
		"trustedrouter-custody/v1/shadow/1b31e8dcff900f0dcc16c6f63f83fa84/hour/0.json",
		"trustedrouter-custody/v1/shadow/1b31e8dcff900f0dcc16c6f63f83fa84/closed.json",
	} {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"generation":"42"}`)
		})
		reports := newTestReports(t, fake)
		generation, err := reports.Create(context.Background(), name, snapshot)
		if err != nil || generation != 42 {
			t.Fatalf("%s: %d, %v", name, generation, err)
		}
		req := fake.last(t)
		if req.method != http.MethodPost || req.host != allowedAPIHost ||
			req.escapedPath != "/upload/storage/v1/b/"+ReportBucket+"/o" {
			t.Fatalf("%s: %s %s%s", name, req.method, req.host, req.escapedPath)
		}
		if req.query.Get("uploadType") != "media" || req.query.Get("name") != name || req.query.Get("ifGenerationMatch") != "0" || len(req.query) != 3 {
			t.Fatalf("%s: query %q", name, req.rawQuery)
		}
		if req.auth != "Bearer "+testToken || !bytes.Equal(req.body, snapshot) {
			t.Fatalf("%s: auth %q body %q", name, req.auth, req.body)
		}
	}
}

// Prepare fetches one credential through the client's gate and sends
// nothing to the bucket; a credential that cannot be had is an error that
// carries no text of the token source.
func TestReportsPrepareSendsNothing(t *testing.T) {
	fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"generation":"1"}`)
	})
	tokens := &staticTokenSource{token: testToken}
	reports, err := NewReports(testBoot, tokens)
	if err != nil {
		t.Fatal(err)
	}
	attachLoopbackServer(t, reports.store, fake.server)
	if err := reports.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tokens.calls.Load() != 1 || fake.count() != 0 {
		t.Fatalf("%d credentials fetched, %d requests", tokens.calls.Load(), fake.count())
	}
	failing, err := NewReports(testBoot, &staticTokenSource{err: errors.New("source failed with " + testToken)})
	if err != nil {
		t.Fatal(err)
	}
	err = failing.Prepare(context.Background())
	if err == nil {
		t.Fatal("a credential that cannot be had")
	}
	assertErrHidesToken(t, err, testToken)
	if strings.Contains(err.Error(), "source failed") {
		t.Fatalf("the error carries the token source's text: %v", err)
	}
}

// A taken name and every other failed answer end the call: one request, no
// retry, and the bearer token never in the error.
func TestReportsNeverRetry(t *testing.T) {
	const name = "trustedrouter-custody/v1/shadow/1b31e8dcff900f0dcc16c6f63f83fa84/hour/30000060.json"
	for _, status := range []int{http.StatusPreconditionFailed, http.StatusInternalServerError, http.StatusForbidden, http.StatusTooManyRequests} {
		fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "refused", status)
		})
		reports := newTestReports(t, fake)
		_, err := reports.Create(context.Background(), name, []byte("snapshot"))
		assertErrHidesToken(t, err, testToken)
		if fake.count() != 1 {
			t.Fatalf("status %d: %d requests", status, fake.count())
		}
		if (status == http.StatusPreconditionFailed) != errors.Is(err, manager.ErrExists) {
			t.Fatalf("status %d: %v", status, err)
		}
	}
}

// An answer that does not come ends the call at the request's limit, 15
// seconds. The clock is the test bubble's and the connection is in memory, so
// the limit passes at once and the call must end exactly on it.
func TestReportsBoundEachWrite(t *testing.T) {
	if defaultRequestTimeout != 15*time.Second {
		t.Fatalf("the request limit is %s", defaultRequestTimeout)
	}
	synctest.Test(t, func(t *testing.T) {
		received := make(chan struct{})
		release := make(chan struct{})
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			close(received)
			// Wait only for the test to finish, not for r.Context().Done().
			// Returning when the client closes TLS at the limit lets the
			// server send a complete empty 200 before the connection closes.
			<-release
		}))
		_ = server.Listener.Close()
		listener := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
		server.Listener = listener
		server.StartTLS()
		defer server.Close()
		defer close(release)

		reports, err := NewReports(testBoot, &staticTokenSource{token: testToken})
		if err != nil {
			t.Fatal(err)
		}
		transport := attachLoopbackServer(t, reports.store, server)
		transport.DialContext = listener.dial
		// The transport's own limit on response headers is also 15 seconds.
		// Without it, only the request's limit can end the call.
		transport.ResponseHeaderTimeout = 0

		started := time.Now()
		_, err = reports.Create(context.Background(), "trustedrouter-custody/v1/shadow/1b31e8dcff900f0dcc16c6f63f83fa84/closed.json", []byte("snapshot"))
		if elapsed := time.Since(started); !errors.Is(err, context.DeadlineExceeded) || elapsed != defaultRequestTimeout {
			t.Fatalf("err %v after %s", err, elapsed)
		}
		select {
		case <-received:
		default:
			t.Fatal("the call ended before the server had the request")
		}
	})
}

// pipeListener is a listener whose connections are in memory: a read that
// waits on one lets a test bubble's clock advance, as a socket's does not.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *pipeListener) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
}

// Only this boot's own snapshot names in Appendix B's form are created; every
// other name, and data of a size no snapshot has, is refused before a request.
func TestReportsRefuseEverythingElse(t *testing.T) {
	fake := newFakeGCS(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"generation":"1"}`)
	})
	reports := newTestReports(t, fake)
	own := "trustedrouter-custody/v1/shadow/1b31e8dcff900f0dcc16c6f63f83fa84/"
	for _, name := range []string{
		"trustedrouter-custody/v1/shadow/00112233445566778899aabbccddeeff/hour/30000000.json",
		"trustedrouter-custody/v1/shadow/00112233445566778899aabbccddeeff/closed.json",
		"trustedrouter-custody/v1/shadow/1B31E8DCFF900F0DCC16C6F63F83FA84/closed.json",
		own + "hour/30000001.json",
		own + "hour/030000000.json",
		own + "hour/00.json",
		own + "hour/9007199254741020.json",
		own + "hour/90071992547409920.json",
		own + "hour/-60.json",
		own + "hour/+60.json",
		own + "hour/60",
		own + "hour/.json",
		own + "hour/60.json/",
		own + "hours/60.json",
		own + "hour/x/60.json",
		own + "closed.json.json",
		own + "closed",
		own + "Closed.json",
		own,
		own + "/closed.json",
		"/" + own + "closed.json",
		"trustedrouter-custody/v1/requests/x.json",
		"trustedrouter-custody/v1/locks/create.json",
		"trustedrouter-batches/v1/active/batch_00112233445566778899aabbccddeeff.json",
		"",
	} {
		if _, err := reports.Create(context.Background(), name, []byte("snapshot")); err == nil {
			t.Errorf("%q was created", name)
		}
	}
	for _, size := range []int{0, maxReportBytes + 1} {
		if _, err := reports.Create(context.Background(), own+"closed.json", bytes.Repeat([]byte("a"), size)); err == nil {
			t.Errorf("a snapshot of %d bytes was created", size)
		}
	}
	if fake.count() != 0 {
		t.Fatalf("%d requests for refused names", fake.count())
	}
	if _, err := reports.Create(context.Background(), own+"hour/"+strings.Repeat("0", 1)+".json", []byte("snapshot")); err != nil {
		t.Fatalf("minute 0: %v", err)
	}
	if _, err := reports.Create(context.Background(), own+"hour/9007199254740960.json", []byte("snapshot")); err != nil {
		t.Fatalf("the last hour mark: %v", err)
	}
}
