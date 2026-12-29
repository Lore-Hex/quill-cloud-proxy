package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The read of a sealed job carries TR-Sealed-Header and TR-Sealed-Enc. The
// request reader hands them apart from everything else it reads, trimmed
// like every other field, under any case of their names, and says whether
// either was sent and whether either was sent twice. The rest of what it
// reads is what it reads without them.
func TestReadRequestKeepsTheSealedReadHeadersApart(t *testing.T) {
	const head = "GET /v1/batches/batch_0123456789abcdef0123456789abcdef HTTP/1.1\r\n" +
		"Host: api.example\r\n" +
		"Authorization: Bearer tr-test-read\r\n" +
		"X-Session-Id: session-one\r\n" +
		"HTTP-Referer: https://app.example/\r\n" +
		"X-Title: Reader\r\n"
	const tail = "Content-Length: 0\r\n\r\n"
	read := func(t *testing.T, raw string) (string, string, string, string, requestAttributionHeaders, batchapi.SealedReadHeaders, []byte) {
		t.Helper()
		method, path, bearer, key, attribution, sealedRead, body, err := readRequestWithSealedRead(bufio.NewReader(strings.NewReader(raw)), nil, nil, nil)
		if err != nil {
			t.Fatalf("readRequestWithSealedRead: %v", err)
		}
		return method, path, bearer, key, attribution, sealedRead, body
	}
	method, path, bearer, key, attribution, none, body := read(t, head+tail)
	if none != (batchapi.SealedReadHeaders{}) || key != "" {
		t.Fatalf("a request without the headers reads %+v and the key %q", none, key)
	}
	// An idempotency key of the request's own, beside the two headers: the
	// request read with it and without them is what both readers must read.
	const keyField = "Idempotency-Key: key-one\r\n"
	_, _, _, keyOne, keyAttribution, keyNone, _ := read(t, head+keyField+tail)
	if keyOne != "key-one" || keyNone != (batchapi.SealedReadHeaders{}) {
		t.Fatalf("a request with its own key reads the key %q and %+v", keyOne, keyNone)
	}
	cases := []struct {
		name   string
		fields string
		want   batchapi.SealedReadHeaders
	}{
		{"both", "TR-Sealed-Header: aGVhZGVy\r\nTR-Sealed-Enc: ZW5j\r\n",
			batchapi.SealedReadHeaders{Header: "aGVhZGVy", Enc: "ZW5j", Sent: true}},
		{"both, in lower case, with space around", "tr-sealed-header: \t aGVhZGVy \t\r\ntr-sealed-enc:ZW5j  \r\n",
			batchapi.SealedReadHeaders{Header: "aGVhZGVy", Enc: "ZW5j", Sent: true}},
		{"in another order and case", "Tr-Sealed-Enc: ZW5j\r\nTR-SEALED-HEADER: aGVhZGVy\r\n",
			batchapi.SealedReadHeaders{Header: "aGVhZGVy", Enc: "ZW5j", Sent: true}},
		{"the header alone", "TR-Sealed-Header: aGVhZGVy\r\n",
			batchapi.SealedReadHeaders{Header: "aGVhZGVy", Sent: true}},
		{"the enc alone", "TR-Sealed-Enc: ZW5j\r\n",
			batchapi.SealedReadHeaders{Enc: "ZW5j", Sent: true}},
		{"both empty", "TR-Sealed-Header:\r\nTR-Sealed-Enc:  \r\n",
			batchapi.SealedReadHeaders{Sent: true}},
		{"the header twice", "TR-Sealed-Header: aGVhZGVy\r\nTR-Sealed-Enc: ZW5j\r\ntr-sealed-header: b3RoZXI\r\n",
			batchapi.SealedReadHeaders{Header: "b3RoZXI", Enc: "ZW5j", Sent: true, Repeated: true}},
		{"the enc twice", "TR-Sealed-Enc: ZW5j\r\nTR-Sealed-Header: aGVhZGVy\r\nTR-Sealed-Enc: ZW5j\r\n",
			batchapi.SealedReadHeaders{Header: "aGVhZGVy", Enc: "ZW5j", Sent: true, Repeated: true}},
		{"the header twice, then the enc", "TR-Sealed-Header: aGVhZGVy\r\nTR-Sealed-Header: b3RoZXI\r\nTR-Sealed-Enc: ZW5j\r\n",
			batchapi.SealedReadHeaders{Header: "b3RoZXI", Enc: "ZW5j", Sent: true, Repeated: true}},
		{"the enc twice, then the header", "TR-Sealed-Enc: ZW5j\r\nTR-Sealed-Enc: b3RoZXI\r\nTR-Sealed-Header: aGVhZGVy\r\n",
			batchapi.SealedReadHeaders{Header: "aGVhZGVy", Enc: "b3RoZXI", Sent: true, Repeated: true}},
		{"the header twice, once empty", "TR-Sealed-Header:\r\nTR-Sealed-Header: aGVhZGVy\r\n",
			batchapi.SealedReadHeaders{Header: "aGVhZGVy", Sent: true, Repeated: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The two headers among the others, before them and after them,
			// and before and after an idempotency key of the request's own.
			for _, r := range []struct {
				raw, key    string
				attribution requestAttributionHeaders
			}{
				{head + tc.fields + tail, key, attribution},
				{strings.Replace(head, "Host:", tc.fields+"Host:", 1) + tail, key, attribution},
				{head + keyField + tc.fields + tail, keyOne, keyAttribution},
				{head + tc.fields + keyField + tail, keyOne, keyAttribution},
			} {
				raw := r.raw
				gotMethod, gotPath, gotBearer, gotKey, gotAttribution, got, gotBody := read(t, raw)
				if got != tc.want {
					t.Fatalf("sealed read = %+v, want %+v\n%s", got, tc.want, raw)
				}
				if gotKey != r.key {
					t.Fatalf("the idempotency key with the headers = %q, want %q\n%s", gotKey, r.key, raw)
				}
				if gotMethod != method || gotPath != path || gotBearer != bearer || !bytes.Equal(gotBody, body) {
					t.Fatalf("the request reads otherwise with the headers: %q %q %q %q", gotMethod, gotPath, gotBearer, gotBody)
				}
				if !reflect.DeepEqual(gotAttribution, r.attribution) {
					t.Fatalf("attribution with the headers = %#v, want %#v", gotAttribution, r.attribution)
				}
				// The reader every other route uses reads the same request
				// as it reads it without the headers.
				m, p, b, k, a, bb, err := readRequest(bufio.NewReader(strings.NewReader(raw)))
				if err != nil || m != method || p != path || b != bearer || k != r.key || !reflect.DeepEqual(a, r.attribution) || !bytes.Equal(bb, body) {
					t.Fatalf("readRequest with the headers = %q %q %q %q %#v %q %v", m, p, b, k, a, bb, err)
				}
			}
		})
	}
}

func TestReadRequestDropsSealedHeadersOnError(t *testing.T) {
	const start = "GET /v1/batches/example HTTP/1.1\r\nHost: api.example\r\n" +
		"TR-Sealed-Header: aGVhZGVy\r\nTR-Sealed-Enc: ZW5j\r\n"
	for _, tc := range []struct {
		name, tail string
		want       error
	}{
		{"second host", "Host: other.example\r\n\r\n", errMalformedRequestHeaders},
		{"ambiguous framing", "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n", errAmbiguousRequestFraming},
		{"short body", "Content-Length: 2\r\n\r\na", io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			br := bufio.NewReader(strings.NewReader(start + tc.tail))
			_, _, _, _, _, headers, _, err := readRequestWithSealedRead(br, nil, nil, nil)
			if !errors.Is(err, tc.want) || headers != (batchapi.SealedReadHeaders{}) {
				t.Fatalf("read error = %v, want %v with no sealed headers", err, tc.want)
			}
		})
	}
}

type sealedReadKey struct{}

// fakeSealedAnswers hands the opening and then its answers, and fails at
// the call failAt (counted from 1) when failAt is not zero.
type fakeSealedAnswers struct {
	opening []byte
	answers [][]byte
	failAt  int
	calls   int
}

var errFakeAnswer = errors.New("fake answer error")

func (f *fakeSealedAnswers) Opening() []byte { return f.opening }

func (f *fakeSealedAnswers) Next(ctx context.Context) ([]byte, bool, error) {
	f.calls++
	if ctx.Value(sealedReadKey{}) != "read" {
		return nil, false, errors.New("the read's context was not handed on")
	}
	if f.failAt != 0 && f.calls == f.failAt {
		return nil, false, errFakeAnswer
	}
	if f.calls > len(f.answers) {
		return nil, false, nil
	}
	return f.answers[f.calls-1], true, nil
}

// The answer to a read of a finished sealed job is 200, chunked, and is the
// opening, the answers separated by commas, and the close. An error on the
// way cuts the body: neither the close nor the end of the chunks is written,
// so a client cannot take the answers it got for all of them.
func TestWriteSealedFinishedReadStreamsTheAnswers(t *testing.T) {
	ctx := context.WithValue(context.Background(), sealedReadKey{}, "read")
	opening := []byte(`{"id":"batch_x","answers":[`)
	answers := [][]byte{[]byte(`{"i":0}`), []byte(`{"i":1}`), []byte(`{"i":2}`)}
	closing := string(sealedfmt.ReadResponseClose())
	if closing != "]}" || sealedfmt.ReadResponseSeparator != ',' {
		t.Fatalf("the read's close %q and separator %q", closing, sealedfmt.ReadResponseSeparator)
	}
	whole := map[string]struct {
		answers [][]byte
		want    string
	}{
		"three answers": {answers, `{"id":"batch_x","answers":[{"i":0},{"i":1},{"i":2}]}`},
		"one answer":    {answers[:1], `{"id":"batch_x","answers":[{"i":0}]}`},
		"no answer":     {nil, `{"id":"batch_x","answers":[]}`},
	}
	for name, tc := range whole {
		t.Run(name, func(t *testing.T) {
			source := &fakeSealedAnswers{opening: opening, answers: tc.answers}
			var wire reviewKeepAliveBuffer
			if err := writeSealedFinishedRead(ctx, &wire, source); err != nil {
				t.Fatalf("writeSealedFinishedRead = %v", err)
			}
			if wire.disabled {
				t.Fatal("a whole answer left its connection unfit for another request")
			}
			if source.calls != len(tc.answers)+1 {
				t.Fatalf("Next was called %d times, want %d", source.calls, len(tc.answers)+1)
			}
			if !bytes.HasSuffix(wire.Bytes(), []byte("\r\n0\r\n\r\n")) {
				t.Fatalf("the chunked body does not end: %q", wire.Bytes())
			}
			response, err := http.ReadResponse(bufio.NewReader(&wire.Buffer), nil)
			if err != nil {
				t.Fatalf("the answer is not an HTTP response: %v", err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatalf("reading the body: %v", err)
			}
			if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" ||
				len(response.TransferEncoding) != 1 || response.TransferEncoding[0] != "chunked" {
				t.Fatalf("answer = %d %q %v", response.StatusCode, response.Header.Get("Content-Type"), response.TransferEncoding)
			}
			if string(body) != tc.want {
				t.Fatalf("body = %s, want %s", body, tc.want)
			}
		})
	}
	cut := map[string]struct {
		failAt int
		sent   string
	}{
		"before the first answer":  {1, `{"id":"batch_x","answers":[`},
		"after the first answer":   {2, `{"id":"batch_x","answers":[{"i":0}`},
		"before the last answer":   {3, `{"id":"batch_x","answers":[{"i":0},{"i":1}`},
		"where the close would be": {4, `{"id":"batch_x","answers":[{"i":0},{"i":1},{"i":2}`},
	}
	for name, tc := range cut {
		t.Run("cut "+name, func(t *testing.T) {
			source := &fakeSealedAnswers{opening: opening, answers: answers, failAt: tc.failAt}
			var wire reviewKeepAliveBuffer
			if err := writeSealedFinishedRead(ctx, &wire, source); !errors.Is(err, errFakeAnswer) {
				t.Fatalf("writeSealedFinishedRead = %v, want the answer's error", err)
			}
			// The connection carries no other answer after a cut one.
			if !wire.disabled {
				t.Fatal("a cut answer left its connection open for another request")
			}
			if source.calls != tc.failAt {
				t.Fatalf("Next was called %d times after its error, want %d", source.calls, tc.failAt)
			}
			if bytes.HasSuffix(wire.Bytes(), []byte("0\r\n\r\n")) {
				t.Fatalf("a cut body ends its chunks: %q", wire.Bytes())
			}
			response, err := http.ReadResponse(bufio.NewReader(&wire.Buffer), nil)
			if err != nil {
				t.Fatalf("the head is not an HTTP response: %v", err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("reading a cut body = %v, want an unexpected end", err)
			}
			if string(body) != tc.sent {
				t.Fatalf("a cut body = %s, want %s", body, tc.sent)
			}
		})
	}
}

// failingWriteConn is a connection whose write number failAt (counted from
// 1) fails, as does every write after it. count is every write asked of it.
type failingWriteConn struct {
	*scriptedConn
	count, failAt int
}

var errWireDown = errors.New("the connection failed")

func (c *failingWriteConn) Write(p []byte) (int, error) {
	c.count++
	if c.count >= c.failAt {
		return 0, errWireDown
	}
	return c.scriptedConn.Write(p)
}

// A write that fails anywhere in the answer, the head, the opening, an
// answer, a separator, the close or the chunked end, ends the answer there:
// the error is returned, nothing more is written, and the connection is not
// used for another request.
func TestSealedFinishedReadStopsAtAFailedWrite(t *testing.T) {
	ctx := context.WithValue(t.Context(), sealedReadKey{}, "read")
	opening := []byte(`{"id":"batch_x","answers":[`)
	answers := [][]byte{[]byte(`{"i":0}`), []byte(`{"i":1}`)}
	whole := &failingWriteConn{scriptedConn: newScriptedConn("", nil), failAt: 1 << 30}
	stats := &responseStatsConn{Conn: whole}
	stats.SetResponseKeepAlive(true)
	if err := writeSealedFinishedRead(ctx, stats, &fakeSealedAnswers{opening: opening, answers: answers}); err != nil {
		t.Fatalf("a whole answer: %v", err)
	}
	if !stats.ResponseReusable() {
		t.Fatal("a whole answer left its connection unfit for another request")
	}
	// The head, then the opening, two answers, their separator and the close
	// as chunks, and the chunked end: at least seven writes.
	if whole.count < 7 {
		t.Fatalf("a whole answer took %d writes", whole.count)
	}
	for failAt := 1; failAt <= whole.count; failAt++ {
		t.Run(fmt.Sprintf("write %d of %d fails", failAt, whole.count), func(t *testing.T) {
			conn := &failingWriteConn{scriptedConn: newScriptedConn("", nil), failAt: failAt}
			stats := &responseStatsConn{Conn: conn}
			stats.SetResponseKeepAlive(true)
			err := writeSealedFinishedRead(ctx, stats, &fakeSealedAnswers{opening: opening, answers: answers})
			if !errors.Is(err, errWireDown) {
				t.Fatalf("writeSealedFinishedRead = %v, want the connection's error", err)
			}
			if conn.count != failAt {
				t.Fatalf("%d writes were asked after the one that failed", conn.count-failAt)
			}
			if stats.ResponseReusable() {
				t.Fatal("the connection is kept for another request after a failed write")
			}
		})
	}
}
