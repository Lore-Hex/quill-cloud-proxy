package gcsdrop

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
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

// An answer that does not come ends the call at the request's limit.
func TestReportsBoundEachWrite(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	fake := newFakeGCS(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	reports := newTestReports(t, fake)
	reports.store.timeout = 100 * time.Millisecond
	started := time.Now()
	_, err := reports.Create(context.Background(), "trustedrouter-custody/v1/shadow/1b31e8dcff900f0dcc16c6f63f83fa84/closed.json", []byte("snapshot"))
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 10*time.Second {
		t.Fatalf("err %v after %s", err, time.Since(started))
	}
	if defaultRequestTimeout != 15*time.Second {
		t.Fatalf("the request limit is %s", defaultRequestTimeout)
	}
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
