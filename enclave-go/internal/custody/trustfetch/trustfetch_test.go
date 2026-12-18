package trustfetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

type seenRequest struct {
	method string
	path   string
	header http.Header
	body   int
}

// trustHost is a loopback HTTPS server standing in for one trust host.
type trustHost struct {
	name string

	mu   sync.Mutex
	seen []seenRequest
}

func (h *trustHost) requests() []seenRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]seenRequest(nil), h.seen...)
}

func (h *trustHost) paths() []string {
	var paths []string
	for _, request := range h.requests() {
		paths = append(paths, request.method+" "+request.path)
	}
	return paths
}

func startTrustHost(t *testing.T, serve http.HandlerFunc) (*trustHost, *httptest.Server) {
	t.Helper()
	host := &trustHost{}
	// A handler that never answers waits for its request to end. The server
	// cannot close before its handlers have returned, and whether it notices
	// in time that the client went away is not for a test to depend on: the
	// requests of this host end when the test does, before the server closes.
	ending, end := context.WithCancel(context.Background())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		host.mu.Lock()
		host.seen = append(host.seen, seenRequest{method: r.Method, path: r.URL.Path, header: r.Header.Clone(), body: len(body)})
		host.mu.Unlock()
		request, stop := context.WithCancel(r.Context())
		defer stop()
		defer context.AfterFunc(ending, stop)()
		serve(w, r.WithContext(request))
	}))
	t.Cleanup(func() {
		end()
		server.Close()
	})
	host.name = server.Listener.Addr().String()
	return host, server
}

// testFetcher builds a Fetcher on the production transport settings, trusting
// only the certificate of the loopback servers.
func testFetcher(t *testing.T, limit time.Duration, servers []*httptest.Server, hosts ...string) *Fetcher {
	t.Helper()
	transport := newTransport()
	pool := x509.NewCertPool()
	for _, server := range servers {
		pool.AddCert(server.Certificate())
	}
	transport.TLSClientConfig.RootCAs = pool
	t.Cleanup(transport.CloseIdleConnections)
	return newFetcher(hosts, transport, limit)
}

// testContext ends well after any time limit a test sets, so that a request
// which ignores its limit fails the test instead of holding it up.
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// files serves a document and a bundle at the custody list's two paths.
func files(document, bundle string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case documentPath:
			_, _ = io.WriteString(w, document)
		case bundlePath:
			_, _ = io.WriteString(w, bundle)
		default:
			http.NotFound(w, r)
		}
	}
}

// at serves answer for one path and the files of a sound host for the other.
func at(path string, answer http.HandlerFunc, document, bundle string) http.HandlerFunc {
	sound := files(document, bundle)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			answer(w, r)
			return
		}
		sound(w, r)
	}
}

func status(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

func TestFetchReturnsTheFirstHostsPair(t *testing.T) {
	first, firstServer := startTrustHost(t, files("document one", "bundle one"))
	second, secondServer := startTrustHost(t, files("document two", "bundle two"))
	fetcher := testFetcher(t, requestLimit, []*httptest.Server{firstServer, secondServer}, first.name, second.name)

	result, err := fetcher.Fetch(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	if string(result.Document) != "document one" || string(result.Bundle) != "bundle one" || result.Host != first.name {
		t.Fatalf("result = %q %q from %s", result.Document, result.Bundle, result.Host)
	}
	if got := first.paths(); !reflect.DeepEqual(got, []string{"GET " + documentPath, "GET " + bundlePath}) {
		t.Fatalf("first host saw %v", got)
	}
	if got := second.paths(); len(got) != 0 {
		t.Fatalf("second host was asked although the first served both files: %v", got)
	}
	for _, request := range first.requests() {
		if request.body != 0 {
			t.Fatalf("%s carried a body of %d bytes", request.path, request.body)
		}
		for _, name := range []string{"Accept-Encoding", "Cookie", "Authorization"} {
			if values := request.header.Values(name); len(values) != 0 {
				t.Fatalf("%s carried the header %s: %v", request.path, name, values)
			}
		}
	}
}

func TestFetchFallsBackToTheSecondHostForTheWholePair(t *testing.T) {
	const document, bundle = "document one", "bundle one"
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	hang := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	redirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/moved", http.StatusFound)
	}
	moved := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/moved" {
				_, _ = io.WriteString(w, "moved content")
				return
			}
			next(w, r)
		}
	}

	// The answer announces more bytes than it sends, and the connection ends.
	cutShort := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, "only the start")
	}

	// In every case the first host fails at exactly one file and would serve
	// the other one soundly.
	for _, test := range []struct {
		name  string
		serve http.HandlerFunc
		limit time.Duration
		// soundFileFirst: the first host serves its document soundly before
		// its bundle fails to answer, so the document has to arrive inside
		// the limit when that host is asked alone, too.
		soundFileFirst bool
		want           string
	}{
		{name: "document not found", serve: at(documentPath, status(http.StatusNotFound, document), document, bundle), want: "document: HTTP status 404"},
		{name: "bundle not found", serve: at(bundlePath, status(http.StatusNotFound, bundle), document, bundle), want: "bundle: HTTP status 404"},
		{name: "bundle server failure", serve: at(bundlePath, status(http.StatusInternalServerError, bundle), document, bundle), want: "bundle: HTTP status 500"},
		{name: "document redirected", serve: moved(at(documentPath, redirect, document, bundle)), want: "document: HTTP status 302"},
		{name: "bundle redirected", serve: moved(at(bundlePath, redirect, document, bundle)), want: "bundle: HTTP status 302"},
		{name: "document over its size limit", serve: files(strings.Repeat("d", maxDocumentBytes+1), bundle), want: "document: larger than 16384 bytes"},
		{name: "bundle over its size limit", serve: files(document, strings.Repeat("b", maxBundleBytes+1)), want: "bundle: larger than 65536 bytes"},
		{name: "document cut short", serve: at(documentPath, cutShort, document, bundle), want: "document: unexpected EOF"},
		{name: "bundle cut short", serve: at(bundlePath, cutShort, document, bundle), want: "bundle: unexpected EOF"},
		{name: "empty document", serve: files("", bundle), want: "document: empty"},
		{name: "empty bundle", serve: files(document, ""), want: "bundle: empty"},
		// A host that never answers is only found out by the time limit, so
		// these two cases run in real time. The limit is three seconds, not
		// the shortest that works on an idle machine: everything that has to
		// answer inside it (the second host, and the first host's sound file)
		// then still does so on a busy CI runner under the race detector.
		{name: "document never answered", serve: at(documentPath, hang, document, bundle), limit: 3 * time.Second, want: "document: "},
		{name: "bundle never answered", serve: at(bundlePath, hang, document, bundle), limit: 3 * time.Second, soundFileFirst: true, want: "bundle: "},
	} {
		t.Run(test.name, func(t *testing.T) {
			first, firstServer := startTrustHost(t, test.serve)
			second, secondServer := startTrustHost(t, files("document two", "bundle two"))
			limit := test.limit
			if limit == 0 {
				limit = requestLimit
			}
			fetcher := testFetcher(t, limit, []*httptest.Server{firstServer, secondServer}, first.name, second.name)
			result, err := fetcher.Fetch(testContext(t))
			if err != nil {
				t.Fatalf("the second host serves both files, but: %v", err)
			}
			if string(result.Document) != "document two" || string(result.Bundle) != "bundle two" || result.Host != second.name {
				t.Fatalf("result = %.40q %.40q from %s, want the second host's own pair", result.Document, result.Bundle, result.Host)
			}
			for _, request := range first.requests() {
				if request.path == "/moved" {
					t.Fatal("a redirect was followed")
				}
			}

			// The same first host alone: the failure is reported, with the
			// host and the step. Where nothing has to answer in time, a host
			// that never answers gets a short limit. Where its document must
			// arrive before its bundle hangs, it keeps the case's own limit.
			if test.limit != 0 && !test.soundFileFirst {
				limit = 100 * time.Millisecond
			}
			alone := testFetcher(t, limit, []*httptest.Server{firstServer}, first.name)
			result, err = alone.Fetch(testContext(t))
			if err == nil {
				t.Fatalf("the failing host alone returned %.40q %.40q", result.Document, result.Bundle)
			}
			if !strings.Contains(err.Error(), first.name+": "+test.want) {
				t.Fatalf("err = %v, want the host and %q", err, test.want)
			}
			if result.Document != nil || result.Bundle != nil || result.Host != "" {
				t.Fatalf("a failed fetch returned %+v", result)
			}
		})
	}
}

func TestFetchSkipsAHostThatIsDownOrDoesNotSpeakTLS(t *testing.T) {
	second, secondServer := startTrustHost(t, files("document two", "bundle two"))

	down := httptest.NewTLSServer(files("document one", "bundle one"))
	downName := down.Listener.Addr().String()
	down.Close()

	plain := httptest.NewServer(files("document one", "bundle one"))
	t.Cleanup(plain.Close)
	plainName := plain.Listener.Addr().String()

	for name, first := range map[string]string{"host down": downName, "host without TLS": plainName} {
		t.Run(name, func(t *testing.T) {
			fetcher := testFetcher(t, requestLimit, []*httptest.Server{secondServer}, first, second.name)
			result, err := fetcher.Fetch(testContext(t))
			if err != nil {
				t.Fatal(err)
			}
			if string(result.Document) != "document two" || string(result.Bundle) != "bundle two" || result.Host != second.name {
				t.Fatalf("result = %q %q from %s", result.Document, result.Bundle, result.Host)
			}
			alone := testFetcher(t, requestLimit, []*httptest.Server{secondServer}, first)
			if result, err := alone.Fetch(testContext(t)); err == nil {
				t.Fatalf("a host that is %s served %q", name, result.Document)
			} else if !strings.Contains(err.Error(), first+": document: ") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestFetchRefusesACertificateItDoesNotTrust(t *testing.T) {
	host, _ := startTrustHost(t, files("document one", "bundle one"))
	// The production transport as it is: the loopback server's certificate is
	// not in the system's roots.
	transport := newTransport()
	t.Cleanup(transport.CloseIdleConnections)
	result, err := newFetcher([]string{host.name}, transport, requestLimit).Fetch(testContext(t))
	if err == nil {
		t.Fatalf("fetched %q from a host with an untrusted certificate", result.Document)
	}
	if len(host.requests()) != 0 {
		t.Fatal("a request was sent over a connection whose certificate is not trusted")
	}
}

func TestFetchNeverPairsFilesFromDifferentHosts(t *testing.T) {
	// The first host has only the document, the second only the bundle.
	first, firstServer := startTrustHost(t, at(bundlePath, status(http.StatusNotFound, ""), "document one", ""))
	second, secondServer := startTrustHost(t, at(documentPath, status(http.StatusNotFound, ""), "", "bundle two"))
	fetcher := testFetcher(t, requestLimit, []*httptest.Server{firstServer, secondServer}, first.name, second.name)

	result, err := fetcher.Fetch(testContext(t))
	if err == nil {
		t.Fatalf("a pair was put together from two hosts: %q %q from %s", result.Document, result.Bundle, result.Host)
	}
	if result.Document != nil || result.Bundle != nil || result.Host != "" {
		t.Fatalf("a failed fetch returned %+v", result)
	}
	want := "trustfetch: no host served the custody list and its bundle: " +
		first.name + ": bundle: HTTP status 404; " + second.name + ": document: HTTP status 404"
	if err.Error() != want {
		t.Fatalf("err = %q, want %q", err, want)
	}
	if got := second.paths(); !reflect.DeepEqual(got, []string{"GET " + documentPath}) {
		t.Fatalf("second host saw %v, want only the request for its document", got)
	}
}

func TestFetchAllReturnsEveryHostsPairInHostOrder(t *testing.T) {
	first, firstServer := startTrustHost(t, files("document one", "bundle one"))
	second, secondServer := startTrustHost(t, files("document two", "bundle two"))
	servers := []*httptest.Server{firstServer, secondServer}

	for _, order := range [][]*trustHost{{first, second}, {second, first}} {
		fetcher := testFetcher(t, requestLimit, servers, order[0].name, order[1].name)
		pairs, failures, err := fetcher.FetchAll(testContext(t))
		if err != nil || len(failures) != 0 {
			t.Fatalf("failures = %v, err = %v", failures, err)
		}
		if len(pairs) != 2 {
			t.Fatalf("%d pairs, want one for each host", len(pairs))
		}
		for index, host := range order {
			want := "one"
			if host == second {
				want = "two"
			}
			pair := pairs[index]
			if pair.Host != host.name || string(pair.Document) != "document "+want || string(pair.Bundle) != "bundle "+want {
				t.Fatalf("pair %d = %q %q from %s, want the pair of host %s", index, pair.Document, pair.Bundle, pair.Host, host.name)
			}
		}
	}
	// Two runs, and in each every host was asked for its two files, the first
	// host's answer notwithstanding.
	for _, host := range []*trustHost{first, second} {
		want := []string{"GET " + documentPath, "GET " + bundlePath, "GET " + documentPath, "GET " + bundlePath}
		if got := host.paths(); !reflect.DeepEqual(got, want) {
			t.Fatalf("host %s saw %v", host.name, got)
		}
	}
}

func TestFetchAllLeavesOutAHostThatFailsAndReportsIt(t *testing.T) {
	sound, soundServer := startTrustHost(t, files("sound document", "sound bundle"))
	for _, test := range []struct {
		name  string
		serve http.HandlerFunc
		want  string
	}{
		{name: "no document", serve: at(documentPath, status(http.StatusNotFound, ""), "", "other bundle"), want: "document: HTTP status 404"},
		{name: "no bundle", serve: at(bundlePath, status(http.StatusInternalServerError, ""), "other document", ""), want: "bundle: HTTP status 500"},
		{name: "bundle over its size limit", serve: files("other document", strings.Repeat("b", maxBundleBytes+1)), want: "bundle: larger than 65536 bytes"},
	} {
		for _, failingFirst := range []bool{true, false} {
			name := test.name + ", failing host last"
			if failingFirst {
				name = test.name + ", failing host first"
			}
			t.Run(name, func(t *testing.T) {
				failing, failingServer := startTrustHost(t, test.serve)
				hosts := []string{sound.name, failing.name}
				if failingFirst {
					hosts = []string{failing.name, sound.name}
				}
				fetcher := testFetcher(t, requestLimit, []*httptest.Server{soundServer, failingServer}, hosts...)
				pairs, failures, err := fetcher.FetchAll(testContext(t))
				if err != nil {
					t.Fatalf("one host served both files, but: %v", err)
				}
				if len(pairs) != 1 || pairs[0].Host != sound.name || string(pairs[0].Document) != "sound document" || string(pairs[0].Bundle) != "sound bundle" {
					t.Fatalf("pairs = %+v, want only the sound host's own pair", pairs)
				}
				if len(failures) != 1 || failures[0].Error() != failing.name+": "+test.want {
					t.Fatalf("failures = %v, want the failing host and %q", failures, test.want)
				}
			})
		}
	}
}

func TestFetchAllNeverPairsFilesFromDifferentHosts(t *testing.T) {
	// The first host has only the document, the second only the bundle.
	first, firstServer := startTrustHost(t, at(bundlePath, status(http.StatusNotFound, ""), "document one", ""))
	second, secondServer := startTrustHost(t, at(documentPath, status(http.StatusNotFound, ""), "", "bundle two"))
	fetcher := testFetcher(t, requestLimit, []*httptest.Server{firstServer, secondServer}, first.name, second.name)

	pairs, failures, err := fetcher.FetchAll(testContext(t))
	if len(pairs) != 0 {
		t.Fatalf("a pair was put together from two hosts: %+v", pairs)
	}
	want := "trustfetch: no host served the custody list and its bundle: " +
		first.name + ": bundle: HTTP status 404; " + second.name + ": document: HTTP status 404"
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if len(failures) != 2 || failures[0].Error() != first.name+": bundle: HTTP status 404" || failures[1].Error() != second.name+": document: HTTP status 404" {
		t.Fatalf("failures = %v", failures)
	}
	var joined hostFailures
	if !errors.As(err, &joined) || len(joined) != 2 {
		t.Fatalf("err holds %d host failures, want the same 2", len(joined))
	}
}

func TestFetchAllWithACallerThatHasStoppedAndWithoutHosts(t *testing.T) {
	first, firstServer := startTrustHost(t, files("document one", "bundle one"))
	second, secondServer := startTrustHost(t, files("document two", "bundle two"))
	fetcher := testFetcher(t, requestLimit, []*httptest.Server{firstServer, secondServer}, first.name, second.name)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	pairs, failures, err := fetcher.FetchAll(ctx)
	if !errors.Is(err, context.Canceled) || len(pairs) != 0 || len(failures) != 2 {
		t.Fatalf("pairs = %+v, failures = %v, err = %v; want one failure per host and the caller's cancellation", pairs, failures, err)
	}
	if len(first.requests())+len(second.requests()) != 0 {
		t.Fatal("a host was asked after the caller had stopped")
	}

	pairs, failures, err = newFetcher(nil, newTransport(), requestLimit).FetchAll(testContext(t))
	if !errors.Is(err, errNoHosts) || pairs != nil || failures != nil {
		t.Fatalf("pairs = %+v, failures = %v, err = %v", pairs, failures, err)
	}
}

func TestFetchSizeLimits(t *testing.T) {
	if maxDocumentBytes != 16*1024 || maxBundleBytes != 64*1024 {
		t.Fatalf("limits are %d and %d bytes", maxDocumentBytes, maxBundleBytes)
	}
	// Written in pieces, so that no Content-Length announces the size.
	inPieces := func(size int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			piece := bytes.Repeat([]byte("p"), 1024)
			for written := 0; written < size; written += len(piece) {
				if size-written < len(piece) {
					piece = piece[:size-written]
				}
				_, _ = w.Write(piece)
				if flusher, ok := w.(http.Flusher); ok {
					flusher.Flush()
				}
			}
		}
	}
	for _, test := range []struct {
		name     string
		serve    http.HandlerFunc
		document int
		bundle   int
		want     string
	}{
		{name: "both at their limits", serve: files(strings.Repeat("d", maxDocumentBytes), strings.Repeat("b", maxBundleBytes)), document: maxDocumentBytes, bundle: maxBundleBytes},
		{name: "document one byte over", serve: files(strings.Repeat("d", maxDocumentBytes+1), "bundle"), want: "document: larger than 16384 bytes"},
		{name: "bundle one byte over", serve: files("document", strings.Repeat("b", maxBundleBytes+1)), want: "bundle: larger than 65536 bytes"},
		{name: "document far over, sent in pieces", serve: at(documentPath, inPieces(4*maxDocumentBytes), "", "bundle"), want: "document: larger than 16384 bytes"},
		{name: "bundle far over, sent in pieces", serve: at(bundlePath, inPieces(4*maxBundleBytes), "document", ""), want: "bundle: larger than 65536 bytes"},
		{name: "document at its limit, sent in pieces", serve: at(documentPath, inPieces(maxDocumentBytes), "", "bundle"), document: maxDocumentBytes, bundle: len("bundle")},
	} {
		t.Run(test.name, func(t *testing.T) {
			host, server := startTrustHost(t, test.serve)
			result, err := testFetcher(t, requestLimit, []*httptest.Server{server}, host.name).Fetch(testContext(t))
			if test.want != "" {
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("err = %v, want %q (result sizes %d and %d)", err, test.want, len(result.Document), len(result.Bundle))
				}
				return
			}
			if err != nil || len(result.Document) != test.document || len(result.Bundle) != test.bundle {
				t.Fatalf("sizes = %d and %d, %v", len(result.Document), len(result.Bundle), err)
			}
		})
	}
}

func TestFetchRequiresStatus200ForBothFiles(t *testing.T) {
	for _, code := range []int{
		http.StatusCreated, http.StatusAccepted, http.StatusNonAuthoritativeInfo, http.StatusNoContent, http.StatusPartialContent,
		http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusNotModified,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect,
		http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable,
	} {
		for _, test := range []struct{ step, path string }{{"document", documentPath}, {"bundle", bundlePath}} {
			t.Run(http.StatusText(code)+" for the "+test.step, func(t *testing.T) {
				answer := func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Location", "/moved")
					w.WriteHeader(code)
					_, _ = io.WriteString(w, "a body that would pass for the file")
				}
				host, server := startTrustHost(t, at(test.path, answer, "document", "bundle"))
				result, err := testFetcher(t, requestLimit, []*httptest.Server{server}, host.name).Fetch(testContext(t))
				want := host.name + ": " + test.step + ": HTTP status " + http.StatusText(code)
				if err == nil {
					t.Fatalf("status %d was accepted: %q %q", code, result.Document, result.Bundle)
				}
				if !strings.Contains(err.Error(), host.name+": "+test.step+": HTTP status ") || strings.Contains(err.Error(), "a body") {
					t.Fatalf("err = %v, want something like %q", err, want)
				}
				for _, request := range host.requests() {
					if request.path == "/moved" {
						t.Fatal("a redirect was followed")
					}
				}
			})
		}
	}
}

func TestFetchErrorsNameHostAndStepAndNeverTheBody(t *testing.T) {
	const marker = "BODY-TEXT-THAT-MUST-NOT-BE-REPEATED"
	first, firstServer := startTrustHost(t, status(http.StatusForbidden, marker))
	second, secondServer := startTrustHost(t, files(marker+strings.Repeat("x", maxDocumentBytes), marker))
	fetcher := testFetcher(t, requestLimit, []*httptest.Server{firstServer, secondServer}, first.name, second.name)

	result, err := fetcher.Fetch(testContext(t))
	if err == nil {
		t.Fatalf("fetched %q", result.Document)
	}
	want := "trustfetch: no host served the custody list and its bundle: " +
		first.name + ": document: HTTP status 403; " + second.name + ": document: larger than 16384 bytes"
	if err.Error() != want {
		t.Fatalf("err = %q, want %q", err, want)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatal("the error repeats a response body")
	}
	var failures hostFailures
	if !errors.As(err, &failures) || len(failures) != 2 {
		t.Fatalf("err holds %d host failures, want 2", len(failures))
	}
}

// stalledTransport never answers, or begins an answer whose body never ends,
// until the request's own context does.
type stalledTransport struct {
	begins bool
	urls   []string
}

func (s *stalledTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	s.urls = append(s.urls, request.URL.String())
	stalled := stalledBody{request.Context()}
	if !s.begins {
		_, err := stalled.Read(nil)
		return nil, err
	}
	return &http.Response{StatusCode: http.StatusOK, Request: request,
		Body: io.NopCloser(io.MultiReader(strings.NewReader("part of it"), stalled))}, nil
}

type stalledBody struct{ ctx context.Context }

func (s stalledBody) Read([]byte) (int, error) {
	<-s.ctx.Done()
	return 0, s.ctx.Err()
}

// One request per host runs into the limit, and the bundle is never asked for.
func TestFetchStopsEachRequestAtItsTimeLimit(t *testing.T) {
	for name, begins := range map[string]bool{"no answer": false, "an answer without an end": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				transport := &stalledTransport{begins: begins}
				fetcher := newFetcher([]string{"one.test", "two.test"}, transport, requestLimit)
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				started := time.Now()
				result, err := fetcher.Fetch(ctx)
				if !errors.Is(err, context.DeadlineExceeded) || result.Document != nil {
					t.Fatalf("result = %+v, err = %v, want the time limit", result, err)
				}
				if elapsed := time.Since(started); elapsed != 20*time.Second {
					t.Errorf("two requests with a limit of 10s each took %s", elapsed)
				}
				if want := []string{"https://one.test" + documentPath, "https://two.test" + documentPath}; !slices.Equal(transport.urls, want) {
					t.Errorf("asked for %q, want %q", transport.urls, want)
				}
				if !strings.Contains(err.Error(), "one.test: document: ") || !strings.Contains(err.Error(), "two.test: document: ") {
					t.Errorf("err = %v", err)
				}
			})
		})
	}
}

func TestFetchStopsWhenItsCallerDoes(t *testing.T) {
	first, firstServer := startTrustHost(t, files("document one", "bundle one"))
	second, secondServer := startTrustHost(t, files("document two", "bundle two"))
	fetcher := testFetcher(t, requestLimit, []*httptest.Server{firstServer, secondServer}, first.name, second.name)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := fetcher.Fetch(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v (result %q), want the caller's cancellation", err, result.Document)
	}
	if got := second.paths(); len(got) != 0 {
		t.Fatalf("the second host was asked after the caller had stopped: %v", got)
	}
}

func TestFetchReportsAHostNameItCannotUse(t *testing.T) {
	result, err := newFetcher([]string{"not a host"}, newTransport(), requestLimit).Fetch(testContext(t))
	if err == nil || !strings.Contains(err.Error(), "not a host: document: the request could not be built") {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
}

func TestFetcherWithoutHostsFails(t *testing.T) {
	result, err := newFetcher(nil, newTransport(), requestLimit).Fetch(testContext(t))
	if !errors.Is(err, errNoHosts) || result.Document != nil || result.Bundle != nil {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
}

type recordedCall struct {
	method string
	url    string
	header http.Header
}

// recordingTransport answers every request itself, so that the production
// Fetcher can be run without the network.
type recordingTransport struct {
	mu    sync.Mutex
	calls []recordedCall
	fail  map[string]bool
}

func (r *recordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.calls = append(r.calls, recordedCall{method: request.Method, url: request.URL.String(), header: request.Header.Clone()})
	fail := r.fail[request.URL.Host]
	r.mu.Unlock()
	if fail {
		return nil, errors.New("host unreachable in this test")
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("from " + request.URL.String())),
		Request:    request,
	}, nil
}

func TestNewUsesTheCompiledHostsPathsAndLimits(t *testing.T) {
	fetcher := New()
	if !reflect.DeepEqual(fetcher.hosts, []string{"trust.trustedrouter.com", "trust.quill.lorehex.co"}) {
		t.Fatalf("hosts = %v", fetcher.hosts)
	}
	if fetcher.limit != 10*time.Second || requestLimit != 10*time.Second {
		t.Fatalf("time limit = %s", fetcher.limit)
	}
	if documentPath != "/gcp/custody-accepted.json" || bundlePath != "/gcp/custody-accepted.json.bundle" {
		t.Fatalf("paths = %s %s", documentPath, bundlePath)
	}
	if fetcher.client.CheckRedirect == nil || fetcher.client.Jar != nil || fetcher.client.Timeout != 0 {
		t.Fatal("the client follows redirects, keeps cookies or has a second time limit")
	}
	transport, ok := fetcher.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T", fetcher.client.Transport)
	}
	if transport == http.DefaultTransport {
		t.Fatal("the fetcher shares the process-wide transport")
	}
	if transport.Proxy != nil {
		t.Fatal("the transport would take a proxy from somewhere")
	}
	if !transport.DisableCompression {
		t.Fatal("the transport asks for compressed answers")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 || transport.TLSClientConfig.RootCAs != nil {
		t.Fatal("the transport does not verify certificates against the system roots with TLS 1.2 or later")
	}

	// The requests the production Fetcher makes, without the network.
	for _, test := range []struct {
		name string
		fail map[string]bool
		host string
		want []string
	}{
		{
			name: "first host answers",
			host: "trust.trustedrouter.com",
			want: []string{
				"GET https://trust.trustedrouter.com/gcp/custody-accepted.json",
				"GET https://trust.trustedrouter.com/gcp/custody-accepted.json.bundle",
			},
		},
		{
			name: "first host fails",
			fail: map[string]bool{"trust.trustedrouter.com": true},
			host: "trust.quill.lorehex.co",
			want: []string{
				"GET https://trust.trustedrouter.com/gcp/custody-accepted.json",
				"GET https://trust.quill.lorehex.co/gcp/custody-accepted.json",
				"GET https://trust.quill.lorehex.co/gcp/custody-accepted.json.bundle",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := &recordingTransport{fail: test.fail}
			production := New()
			production.client.Transport = recorder
			result, err := production.Fetch(testContext(t))
			if err != nil {
				t.Fatal(err)
			}
			wantDocument := "from https://" + test.host + "/gcp/custody-accepted.json"
			if result.Host != test.host || string(result.Document) != wantDocument || string(result.Bundle) != wantDocument+".bundle" {
				t.Fatalf("result = %q %q from %s", result.Document, result.Bundle, result.Host)
			}
			var got []string
			for _, call := range recorder.calls {
				got = append(got, call.method+" "+call.url)
				if len(call.header) != 0 {
					t.Fatalf("%s carried headers: %v", call.url, call.header)
				}
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("requests = %v, want %v", got, test.want)
			}
		})
	}
}

func TestFetchAllAsksBothProductionHosts(t *testing.T) {
	recorder := &recordingTransport{}
	production := New()
	production.client.Transport = recorder
	pairs, failures, err := production.FetchAll(context.Background())
	if err != nil || len(failures) != 0 || len(pairs) != 2 {
		t.Fatalf("pairs = %+v, failures = %v, err = %v", pairs, failures, err)
	}
	if pairs[0].Host != "trust.trustedrouter.com" || pairs[1].Host != "trust.quill.lorehex.co" {
		t.Fatalf("hosts = %s, %s", pairs[0].Host, pairs[1].Host)
	}
	for _, pair := range pairs {
		wantDocument := "from https://" + pair.Host + "/gcp/custody-accepted.json"
		if string(pair.Document) != wantDocument || string(pair.Bundle) != wantDocument+".bundle" {
			t.Fatalf("pair of %s = %q %q", pair.Host, pair.Document, pair.Bundle)
		}
	}
	var got []string
	for _, call := range recorder.calls {
		got = append(got, call.method+" "+call.url)
	}
	want := []string{
		"GET https://trust.trustedrouter.com/gcp/custody-accepted.json",
		"GET https://trust.trustedrouter.com/gcp/custody-accepted.json.bundle",
		"GET https://trust.quill.lorehex.co/gcp/custody-accepted.json",
		"GET https://trust.quill.lorehex.co/gcp/custody-accepted.json.bundle",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestFailureTextIsOneShortPrintableLine(t *testing.T) {
	if got := printable("dial\nforged line\r\x00\x1b caf\xc3\xa9 \x7f"); got != "dial?forged line??? caf?? ?" {
		t.Fatalf("printable = %q", got)
	}
	if got := printable(strings.Repeat("a", maxFailureBytes+1)); got != strings.Repeat("a", maxFailureBytes) {
		t.Fatalf("a long text was cut to %d bytes", len(got))
	}
	failure := &stepFailure{host: "host", step: "document", reason: "reason", cause: context.DeadlineExceeded}
	if failure.Error() != "host: document: reason" || !errors.Is(failure, context.DeadlineExceeded) {
		t.Fatalf("failure = %v", failure)
	}
}
