package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// sealedRouteJob is a finished sealed job stored as finishing leaves it:
// its summary and one answer for every index, signed under an epoch, with
// what its client holds to read and check it.
type sealedRouteJob struct {
	batch     sealedfmt.Batch
	headers   batchapi.SealedReadHeaders
	epoch     format3.EpochID
	summary   []byte
	returned  [][]byte
	resultKey hpke.PrivateKey
	signing   ed25519.PublicKey
}

// plantSealedRouteJob stores a finished sealed job of count items, made by
// the bearer owner, in store.
func plantSealedRouteJob(t *testing.T, store *routeBatchStore, owner string, count int) sealedRouteJob {
	t.Helper()
	sealingKey, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sealingPublic := sealingKey.PublicKey().Bytes()
	keyID := sha256.Sum256(append([]byte(sealedfmt.SuiteX25519), sealingPublic...))
	resultKey, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signingPublic, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := sealedfmt.Header{
		Suite:       sealedfmt.SuiteX25519,
		KeyID:       hex.EncodeToString(keyID[:16]),
		Endpoint:    "/v1/chat/completions",
		Model:       "test-model",
		Count:       int64(count),
		Owner:       trustedrouter.LookupHash(owner),
		ResultSuite: sealedfmt.SuiteX25519,
		ResultKey:   resultKey.PublicKey().Bytes(),
	}
	copy(header.SealID[:], "0123456789abcdef")
	headerBytes, err := header.Encode()
	if err != nil {
		t.Fatal(err)
	}
	requests := make([][]byte, count)
	for i := range requests {
		requests[i] = fmt.Appendf(nil, `{"custom_id":"item-%d","body":{"messages":[{"role":"user","content":"item %d"}]}}`, i, i)
	}
	enc, _, err := sealedfmt.SealCreate(header, sealingPublic, requests)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := sealedfmt.NewBatch(headerBytes, enc)
	if err != nil {
		t.Fatal(err)
	}
	job := sealedRouteJob{batch: batch, resultKey: resultKey, signing: signingPublic}
	copy(job.epoch[:], "route-read-epoch")
	sign := func(message []byte) ([]byte, error) { return ed25519.Sign(signingKey, message), nil }
	put := func(name string, data []byte) {
		if _, err := store.Put(t.Context(), name, data, batchapi.PutCondition{}); err != nil {
			t.Fatal(err)
		}
	}
	state := format3.Artifact{Epoch: job.epoch, Ciphertext: make([]byte, format3.TagSize+8)}
	for i := range int64(count) {
		answer, err := sealedfmt.SealAnswer(sealedfmt.SuiteX25519, resultKey.PublicKey().Bytes(), batch.ID,
			batch.HeaderHash, i, int64(count), "", fmt.Appendf(nil, `{"custom_id":"item-%d"}`, i), sign)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := answer.EncodeStored(state)
		if err != nil {
			t.Fatal(err)
		}
		returned, err := sealedfmt.ReturnedAnswer(stored)
		if err != nil {
			t.Fatal(err)
		}
		name, err := sealedfmt.AnswerName(batch.ID, i, "")
		if err != nil {
			t.Fatal(err)
		}
		put(name, stored)
		job.returned = append(job.returned, returned)
	}
	now := time.Now().Unix()
	job.summary, err = sealedfmt.MakeSummary(sealedfmt.Summary{
		BatchID: batch.ID, HeaderHash: batch.HeaderHash, Epoch: job.epoch,
		Status: sealedfmt.StatusCompleted, Count: int64(count), Completed: int64(count),
		CreatedAt: now - 7200, FinalizedAt: now - 1800, EndedAt: now - 3600,
	}, sign)
	if err != nil {
		t.Fatal(err)
	}
	name, err := sealedfmt.SummaryName(batch.ID)
	if err != nil {
		t.Fatal(err)
	}
	put(name, job.summary)
	value, encValue := batch.ReadHeaders()
	job.headers = batchapi.SealedReadHeaders{Header: value, Enc: encValue, Sent: true}
	return job
}

// countingRouteStore is the route tests' store, which keeps the names of
// the objects that were asked for.
type countingRouteStore struct {
	*routeBatchStore
	mu                    sync.Mutex
	gets                  []string
	misnamed, unavailable string
}

func (s *countingRouteStore) Get(ctx context.Context, name string) (batchapi.StoredObject, error) {
	s.mu.Lock()
	s.gets = append(s.gets, name)
	s.mu.Unlock()
	if name == s.unavailable {
		return batchapi.StoredObject{}, errors.New("store unavailable")
	}
	obj, err := s.routeBatchStore.Get(ctx, name)
	if name == s.misnamed && err == nil {
		obj.Name += ".other"
	}
	return obj, err
}

// taken returns the names asked for since it was last called, and forgets
// them.
func (s *countingRouteStore) taken() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	gets := s.gets
	s.gets = nil
	return gets
}

// serveRouteBatches has the batch route serve the jobs of store.
func serveRouteBatches(t *testing.T, store batchapi.ObjectStore) *batchapi.Service {
	t.Helper()
	previous := batchGateway
	t.Cleanup(func() { batchGateway = previous })
	service, err := batchapi.New(batchapi.Options{
		Store:        store,
		Protector:    routeBatchProtector{},
		Keys:         routeBatchKeys{},
		Executor:     routeBatchExecutor{},
		WorkerID:     "route-test",
		PollInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	batchGateway = service
	return service
}

// A GET of the batch route that carries the two sealed headers is the read
// of a sealed job, whatever the create switch says: the route writes the
// finished answers of a finished job, which the client's checks accept. A
// read whose headers do not stand is the batch route's 404 before anything
// is read, also under the id of an ordinary job that its owner reads
// without them, and a read without them is today's read.
func TestMaybeServeBatchRouteServesASealedRead(t *testing.T) {
	store, counted := newRouteBatchStore(), &countingRouteStore{}
	counted.routeBatchStore = store
	service := serveRouteBatches(t, counted)
	job := plantSealedRouteJob(t, store, "owner-key", 3)
	path := "/api/beta/batches/" + job.batch.ID

	var wire bytes.Buffer
	if !maybeServeBatchRoute(t.Context(), &wire, http.MethodGet, path, nil, "owner-key", job.headers) {
		t.Fatal("the batch route did not serve the read")
	}
	response, err := http.ReadResponse(bufio.NewReader(&wire), nil)
	if err != nil {
		t.Fatalf("the answer is not an HTTP response: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || len(response.TransferEncoding) != 1 || response.TransferEncoding[0] != "chunked" {
		t.Fatalf("answer = %d %v", response.StatusCode, response.TransferEncoding)
	}
	want, err := sealedfmt.ReadResponse(job.batch.ID, sealedfmt.StatusCompleted, job.summary, job.returned)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, want) {
		t.Fatalf("body = %s\nwant %s", body, want)
	}
	summary, answers, err := sealedfmt.ReadResponseParts(body)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := sealedfmt.CheckFinished(summary, answers, job.batch, job.epoch, job.resultKey, job.signing)
	if err != nil || len(opened) != 3 {
		t.Fatalf("the client's checks refuse the read: %v", err)
	}

	ordinary, apiErr := service.Create(t.Context(), "owner-key",
		[]byte(`{"endpoint":"/v1/chat/completions","model":"test-model","requests":[{"custom_id":"one","body":{"messages":[{"role":"user","content":"hello"}]}}]}`))
	if apiErr != nil {
		t.Fatalf("the ordinary job's create: %+v", apiErr)
	}
	ordinaryPath := "/api/beta/batches/" + ordinary.ID
	answerAt := func(t *testing.T, at string, headers batchapi.SealedReadHeaders) (int, string) {
		t.Helper()
		var wire bytes.Buffer
		if !maybeServeBatchRoute(t.Context(), &wire, http.MethodGet, at, nil, "owner-key", headers) {
			t.Fatal("the batch route did not serve the read")
		}
		var decoded struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		raw := batchHTTPBody(t, wire.String())
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("the answer %q: %v", raw, err)
		}
		status, err := statusOfBatchResponse(wire.String())
		if err != nil {
			t.Fatal(err)
		}
		return status, decoded.Error.Code
	}
	answer := func(t *testing.T, headers batchapi.SealedReadHeaders) (int, string) {
		t.Helper()
		return answerAt(t, path, headers)
	}
	t.Run("the ordinary job without the headers", func(t *testing.T) {
		var wire bytes.Buffer
		if !maybeServeBatchRoute(t.Context(), &wire, http.MethodGet, ordinaryPath, nil, "owner-key", batchapi.SealedReadHeaders{}) {
			t.Fatal("the batch route did not serve the read")
		}
		var fetched batchapi.Batch
		if err := json.Unmarshal(batchHTTPBody(t, wire.String()), &fetched); err != nil {
			t.Fatalf("the answer %q: %v", wire.String(), err)
		}
		if status, err := statusOfBatchResponse(wire.String()); err != nil || status != http.StatusOK || fetched.ID != ordinary.ID {
			t.Fatalf("answer = %d %v %+v", status, err, fetched)
		}
	})
	for name, headers := range map[string]batchapi.SealedReadHeaders{
		"the header given twice": {Header: job.headers.Header, Enc: job.headers.Enc, Sent: true, Repeated: true},
		"the enc alone":          {Enc: job.headers.Enc, Sent: true},
		"the header alone":       {Header: job.headers.Header, Sent: true},
		"both empty":             {Sent: true},
	} {
		t.Run(name, func(t *testing.T) {
			for _, at := range []string{path, ordinaryPath} {
				counted.taken()
				if status, code := answerAt(t, at, headers); status != http.StatusNotFound || code != "not_found" {
					t.Fatalf("%s: answer = %d %s", at, status, code)
				}
				if gets := counted.taken(); len(gets) != 0 {
					t.Fatalf("%s: the read got %q", at, gets)
				}
			}
		})
	}
	t.Run("the headers of another job under the ordinary job's id", func(t *testing.T) {
		counted.taken()
		if status, code := answerAt(t, ordinaryPath, job.headers); status != http.StatusNotFound || code != "not_found" {
			t.Fatalf("answer = %d %s", status, code)
		}
		if gets := counted.taken(); len(gets) != 0 {
			t.Fatalf("the read got %q", gets)
		}
	})
	other := plantSealedRouteJob(t, store, "another-key", 1)
	t.Run("headers that name another owner", func(t *testing.T) {
		var wire bytes.Buffer
		if !maybeServeBatchRoute(t.Context(), &wire, http.MethodGet, "/api/beta/batches/"+other.batch.ID, nil, "owner-key", other.headers) {
			t.Fatal("the batch route did not serve the read")
		}
		if status, err := statusOfBatchResponse(wire.String()); err != nil || status != http.StatusNotFound {
			t.Fatalf("answer = %d %v", status, err)
		}
	})
	t.Run("without the headers", func(t *testing.T) {
		// Today's read: there is no record of the job, which is the 404 of
		// an unknown batch.
		if status, code := answer(t, batchapi.SealedReadHeaders{}); status != http.StatusNotFound || code != "not_found" {
			t.Fatalf("answer = %d %s", status, code)
		}
	})
}

// statusOfBatchResponse is the status code of an HTTP answer as written.
func statusOfBatchResponse(response string) (int, error) {
	parsed, err := http.ReadResponse(bufio.NewReader(strings.NewReader(response)), nil)
	if err != nil {
		return 0, err
	}
	_ = parsed.Body.Close()
	return parsed.StatusCode, nil
}

// A read with the sealed headers is work of the batch service until it is
// released, as a prepared read is, and the route is the one caller of
// ReadSealed. A refused read is released by the service, which returns no
// read with its error. For any other the route defers the release right
// after the error's branch, so that it runs once the answer is written.
func TestSealedReadsAreReleased(t *testing.T) {
	var calls []string
	forEachAuctionSourceFile(t, func(relative string, parsed *ast.File) {
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "ReadSealed" {
						calls = append(calls, relative+" ("+fn.Name.Name+")")
					}
				}
				return true
			})
		}
	})
	if len(calls) != 1 || calls[0] != "cmd/enclave/batch.go (serveSealedRead)" {
		t.Fatalf("ReadSealed is called in %v", calls)
	}
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "batch.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	source := func(node ast.Node) string {
		var text strings.Builder
		if err := printer.Fprint(&text, fset, node); err != nil {
			t.Fatal(err)
		}
		return text.String()
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "serveSealedRead" {
			continue
		}
		statements := fn.Body.List
		if len(statements) < 3 || source(statements[0]) != "read, apiErr := batchGateway.ReadSealed(ctx, bearer, headers, id)" ||
			!strings.HasPrefix(source(statements[1]), "if apiErr != nil {") || source(statements[2]) != "defer read.Release()" {
			t.Fatal("the route does not defer the release of the sealed read right after the branch of its error")
		}
		return
	}
	t.Fatal("serveSealedRead is not declared")
}

// The values of the two sealed headers go from the request reader to the
// batch route and nowhere else: in serveOneRequest they are named twice,
// where the reader returns them and as the batch route's last argument.
func TestSealedReadHeadersGoOnlyToTheBatchRoute(t *testing.T) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "main.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var serve *ast.FuncDecl
	for _, decl := range parsed.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "serveOneRequest" {
			serve = fn
		}
	}
	if serve == nil {
		t.Fatal("serveOneRequest is not declared")
	}
	uses := 0
	read, routed := false, false
	ast.Inspect(serve.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if n.Name == "sealedRead" {
				uses++
			}
		case *ast.AssignStmt:
			if len(n.Rhs) == 1 {
				if call, ok := n.Rhs[0].(*ast.CallExpr); ok {
					if fun, ok := call.Fun.(*ast.Ident); ok && fun.Name == "readRequestWithSealedRead" &&
						len(n.Lhs) == 8 && n.Lhs[5].(*ast.Ident).Name == "sealedRead" {
						read = true
					}
				}
			}
		case *ast.CallExpr:
			if fun, ok := n.Fun.(*ast.Ident); ok && fun.Name == "maybeServeBatchRoute" {
				if last, ok := n.Args[len(n.Args)-1].(*ast.Ident); ok && last.Name == "sealedRead" {
					routed = true
				}
			}
		}
		return true
	})
	if !read || !routed || uses != 2 {
		t.Fatalf("serveOneRequest: read from the reader %v, handed to the batch route %v, named %d times", read, routed, uses)
	}
}

// sealedReadConn is a connection that keeps what is written to it and
// whether it may carry another response.
type sealedReadConn struct {
	bytes.Buffer
	disabled    bool
	beforeWrite func([]byte)
}

func (c *sealedReadConn) Write(p []byte) (int, error) {
	if c.beforeWrite != nil {
		c.beforeWrite(p)
	}
	return c.Buffer.Write(p)
}

func (c *sealedReadConn) ResponseKeepAlive() bool { return !c.disabled }
func (c *sealedReadConn) DisableResponseReuse()   { c.disabled = true }

// A partial query selects the same whole-result reader. A stream that
// fails after the head is cut short and its connection cannot be reused.
func TestSealedReadRouteBoundaries(t *testing.T) {
	previous := batchGateway
	t.Cleanup(func() { batchGateway = previous })
	for _, tc := range []string{"complete", "wrong summary name", "expired", "wrong answer name", "store error", "missing answer"} {
		t.Run(tc, func(t *testing.T) {
			store := &countingRouteStore{routeBatchStore: newRouteBatchStore()}
			job := plantSealedRouteJob(t, store.routeBatchStore, "owner-key", 3)
			summary, err := sealedfmt.SummaryName(job.batch.ID)
			if err != nil {
				t.Fatal(err)
			}
			var answers []string
			for i := range job.returned {
				name, err := sealedfmt.AnswerName(job.batch.ID, int64(i), "")
				if err != nil {
					t.Fatal(err)
				}
				answers = append(answers, name)
			}
			final, err := sealedfmt.ParseSummary(job.summary)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(final.EndedAt, 0).Add(28 * 24 * time.Hour).Add(-time.Nanosecond)
			switch tc {
			case "expired":
				now = now.Add(time.Nanosecond)
			case "wrong summary name":
				store.misnamed = summary
			case "wrong answer name":
				store.misnamed = answers[1]
			case "store error":
				store.unavailable = answers[1]
			case "missing answer":
				if err := store.Delete(t.Context(), answers[1], 0); err != nil {
					t.Fatal(err)
				}
			}
			service, err := batchapi.New(batchapi.Options{
				Store: store, Protector: routeBatchProtector{}, Keys: routeBatchKeys{},
				Executor: routeBatchExecutor{}, Now: func() time.Time { return now },
			})
			if err != nil {
				t.Fatal(err)
			}
			batchGateway = service
			raw := "GET /api/beta/batches/" + job.batch.ID + "?partial=1 HTTP/1.1\r\n" +
				"Authorization: Bearer owner-key\r\nTR-Sealed-Header: " + job.headers.Header +
				"\r\nTR-Sealed-Enc: " + job.headers.Enc + "\r\n\r\n"
			method, target, bearer, _, _, headers, body, err := readRequestWithSealedRead(bufio.NewReader(strings.NewReader(raw)), nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			path, _, err := parseRequestTarget(target)
			if err != nil {
				t.Fatal(err)
			}
			stopped, cancel := context.WithCancel(t.Context())
			cancel()
			var conn sealedReadConn
			checked := false
			if tc == "complete" {
				conn.beforeWrite = func(p []byte) {
					if bytes.Equal(p, []byte("0\r\n\r\n")) {
						checked = true
						if service.Stop(stopped) {
							t.Fatal("the service stopped before the final chunk was written")
						}
					}
				}
			}
			if !maybeServeBatchRoute(t.Context(), &conn, method, path, body, bearer, headers) {
				t.Fatal("the read did not reach the batch route")
			}
			if !service.Stop(stopped) {
				t.Fatal("the service kept the read after the handler returned")
			}
			resp, err := http.ReadResponse(bufio.NewReader(&conn.Buffer), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			want := []string{summary}
			switch tc {
			case "wrong summary name", "expired":
				code, status := "batch_unavailable", http.StatusServiceUnavailable
				if tc == "expired" {
					code, status = "batch_expired", http.StatusGone
				}
				var failure struct{ Error struct{ Code string } }
				if err != nil || resp.StatusCode != status || json.Unmarshal(data, &failure) != nil || failure.Error.Code != code {
					t.Fatalf("unexpected response to summary: %d, %v", resp.StatusCode, err)
				}
			case "complete":
				want = append(want, answers...)
				full, buildErr := sealedfmt.ReadResponse(job.batch.ID, final.Status, job.summary, job.returned)
				if buildErr != nil || err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(data, full) || !checked {
					t.Fatal("the owner did not receive a complete result under admission")
				}
			default:
				want = append(want, answers[:2]...)
				if resp.StatusCode != http.StatusOK || !errors.Is(err, io.ErrUnexpectedEOF) || !conn.disabled ||
					!bytes.Contains(data, job.returned[0]) || bytes.Contains(data, job.returned[1]) || json.Valid(data) {
					t.Fatal("the interrupted stream was not cut at the second answer")
				}
			}
			if got := store.taken(); !slices.Equal(got, want) {
				t.Fatalf("store read %q, want %q", got, want)
			}
		})
	}
}
