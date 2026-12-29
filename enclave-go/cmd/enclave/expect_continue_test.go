package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
)

const interimContinue = "HTTP/1.1 100 Continue\r\n\r\n"

// A client that sends "Expect: 100-continue" holds its body back until it is
// told to go on. curl does so for a large body, for a second; others wait
// without end, and got silence from the gateway.
func TestAClientThatWaitsForContinueIsAnswered(t *testing.T) {
	onTestClock(testAClientThatWaitsForContinueIsAnswered)(t)
}

func testAClientThatWaitsForContinueIsAnswered(t *testing.T) {
	t.Setenv("QUILL_KEEPALIVE", "on")
	server, client := net.Pipe()
	defer client.Close()
	served := make(chan struct{})
	go func() {
		defer close(served)
		serveOne(t.Context(), server, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, nil, nil)
	}()
	if err := client.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(client)
	// Twice: the interim answer must not cost the connection its reuse.
	for request := range 2 {
		if _, err := io.WriteString(client, "GET /health HTTP/1.1\r\nHost: test\r\nExpect: 100-continue\r\nContent-Length: 6\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		interim := make([]byte, len(interimContinue))
		if _, err := io.ReadFull(reader, interim); err != nil || string(interim) != interimContinue {
			t.Fatalf("request %d: got %q (%v) before the body, want %q", request, interim, err, interimContinue)
		}
		if _, err := io.WriteString(client, "abcdef"); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || response.Header.Get("X-Request-Id") == "" {
			t.Fatalf("request %d: final answer %d %v", request, response.StatusCode, response.Header)
		}
	}
	_ = client.Close()
	<-served
}

// chunkConn returns one scripted chunk a read, so the reader holds none of the
// body when it has read the headers alone.
type chunkConn struct {
	*scriptedConn
	chunks   []string
	writeErr error
}

func (c *chunkConn) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	if c.chunks[0] = c.chunks[0][n:]; c.chunks[0] == "" {
		c.chunks = c.chunks[1:]
	}
	return n, nil
}

func (c *chunkConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.scriptedConn.Write(p)
}

func TestContinueIsSentOnlyWhenTheClientWaitsForIt(t *testing.T) {
	const expect = "Expect: 100-continue\r\n"
	for _, tc := range []struct {
		name, version, headers string
		chunks                 []string
		interim                bool
		status                 int
	}{
		{"waits", "1.1", expect + "Content-Length: 6\r\n", []string{"", "abcdef"}, true, 200},
		{"any case, among others", "1.1", "EXPECT: other, 100-Continue \r\nContent-Length: 6\r\n", []string{"", "abcdef"}, true, 200},
		{"body already here", "1.1", expect + "Content-Length: 6\r\n", []string{"abcdef"}, false, 200},
		{"body partly here", "1.1", expect + "Content-Length: 6\r\n", []string{"abc", "def"}, false, 200},
		{"did not ask", "1.1", "Content-Length: 6\r\n", []string{"", "abcdef"}, false, 200},
		{"another expectation", "1.1", "Expect: 100-continued\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, false, 200},
		{"no body", "1.1", expect, nil, false, 200},
		{"empty body", "1.1", expect + "Content-Length: 0\r\n", nil, false, 200},
		{"HTTP/1.0", "1.0", expect + "Content-Length: 6\r\n", []string{"", "abcdef"}, false, 200},
		// A request refused for its headers is not asked for a body.
		{"too large", "1.1", expect + fmt.Sprintf("Content-Length: %d\r\n", maxRequestBodyBytes+1), nil, false, 413},
		{"chunked", "1.1", expect + "Transfer-Encoding: chunked\r\n", nil, false, 400},
		{"two framings", "1.1", expect + "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n", nil, false, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			head := "GET /health HTTP/" + tc.version + "\r\nConnection: close\r\n" + tc.headers + "\r\n"
			conn := &chunkConn{scriptedConn: newScriptedConn("", nil), chunks: []string{head}}
			if len(tc.chunks) > 0 {
				conn.chunks = append([]string{head + tc.chunks[0]}, tc.chunks[1:]...)
			}
			logs := captureStderr(t, func() {
				serveOne(t.Context(), conn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, nil, nil)
			})
			final, interim := bytes.CutPrefix(conn.writes.Bytes(), []byte(interimContinue))
			if interim != tc.interim {
				t.Fatalf("interim answer %v, want %v: %q", interim, tc.interim, conn.writes.Bytes())
			}
			response, body := readRawHTTPResponse(t, final)
			if response.StatusCode != tc.status || strings.Contains(string(body), "100 Continue") {
				t.Fatalf("final answer %d %q, want %d", response.StatusCode, body, tc.status)
			}
			// The log counts the final answer, not the interim one.
			end := parseAuditEventForRequest(t, logs, "enclave.request_end", response.Header.Get("x-request-id"))
			if end["status"] != strconv.Itoa(tc.status) || end["response_bytes"] != strconv.Itoa(len(final)) {
				t.Fatalf("logged %v, want status %d and %d bytes", end, tc.status, len(final))
			}
		})
	}
}

// A client that cannot be told to go on is not waited for.
func TestAFailedContinueEndsTheRequest(t *testing.T) {
	gone := errors.New("connection reset")
	const head = "POST / HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 6\r\n\r\n"
	conn := &chunkConn{scriptedConn: newScriptedConn("", nil), chunks: []string{head, "abcdef"}, writeErr: gone}
	stats := &responseStatsConn{Conn: conn}
	_, _, _, _, _, _, body, err := readRequestWithSealedRead(bufio.NewReader(conn), nil, stats.WriteContinue, nil)
	if !errors.Is(err, gone) || body != nil || len(conn.chunks) != 1 {
		t.Fatalf("read %q with error %v and %d chunks left, want the write's error and the body unread", body, err, len(conn.chunks))
	}
}
