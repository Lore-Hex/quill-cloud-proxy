package main

import (
	"bufio"
	"bytes"
	"context"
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
	t.Setenv("QUILL_KEEPALIVE_IDLE_TIMEOUT", "")
	t.Setenv("QUILL_KEEPALIVE_MAX_REQUESTS", "")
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
		asked := time.Now()
		interim := make([]byte, len(interimContinue))
		if _, err := io.ReadFull(reader, interim); err != nil || string(interim) != interimContinue {
			t.Fatalf("request %d: got %q (%v) before the body, want %q", request, interim, err, interimContinue)
		}
		if waited := time.Since(asked); waited != 0 {
			t.Fatalf("request %d: the client waited %s to be told to go on", request, waited)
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
		{"after a quoted comma", "1.1", "Expect: note=\"a\\\",b\", 100-continue\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, true, 200},
		{"inside a quoted value", "1.1", "Expect: note=\"a,100-continue,b\"\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, false, 200},
		{"no HTTP white space", "1.1", "Expect: \u00a0100-continue\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, false, 200},
		{"tab", "1.1", "Expect: other,\t100-continue\t\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, true, 200},
		{"second field", "1.1", "Expect: other\r\nExpect: 100-continue\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, true, 200},
		{"quote across fields", "1.1", "Expect: note=\"a\r\nExpect: b\", 100-continue\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, true, 200},
		{"unfinished quote", "1.1", "Expect: note=\"a,100-continue\\\r\nContent-Length: 6\r\n", []string{"", "abcdef"}, false, 200},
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
			head := "GET /health HTTP/" + tc.version + "\r\nHost: test\r\nConnection: close\r\n" + tc.headers + "\r\n"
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

// deadlineConn records the write deadlines a request sets, and runs onWrite
// while its first write is under way.
type deadlineConn struct {
	*chunkConn
	onWrite   func()
	refuse    error
	writes    int
	deadlines []time.Time
	closed    bool
}

func (c *deadlineConn) SetWriteDeadline(deadline time.Time) error {
	c.deadlines = append(c.deadlines, deadline)
	return c.refuse
}

func (c *deadlineConn) Write(p []byte) (int, error) {
	if c.writes++; c.writes == 1 && c.onWrite != nil {
		c.onWrite()
	}
	return c.chunkConn.Write(p)
}

func (c *deadlineConn) Close() error {
	c.closed = true
	return nil
}

const waitingRequest = "GET /health HTTP/1.1\r\nHost: test\r\nExpect: 100-continue\r\nContent-Length: 6\r\n\r\n"

func newWaitingConn() *deadlineConn {
	return &deadlineConn{chunkConn: &chunkConn{
		scriptedConn: newScriptedConn("", nil), chunks: []string{waitingRequest, "abcdef"},
	}}
}

// A client that cannot be told to go on is neither waited for nor answered.
func TestAFailedContinueEndsTheConnection(t *testing.T) {
	conn := newWaitingConn()
	conn.writeErr = errors.New("connection reset")
	serveOne(t.Context(), conn, auth.New(nil), &panicStreamingLLM{t: t}, nil, nil, nil, nil)
	if conn.writes != 1 || len(conn.chunks) != 1 || !conn.closed {
		t.Fatalf("%d writes, %d chunks left, closed %v; want one write, the body unread, the connection closed",
			conn.writes, len(conn.chunks), conn.closed)
	}
	// The log gets no status for it: nothing was answered. (Read from the
	// connection, since other connections write to the same log.)
	conn = newWaitingConn()
	conn.writeErr = errors.New("connection reset")
	stats := &responseStatsConn{Conn: conn}
	stats.BeginRequest("request")
	err := stats.WriteContinue(t.Context())
	if status, sent := stats.Snapshot(); !errors.Is(err, errContinueNotSent) || !errors.Is(err, conn.writeErr) || status != 0 || sent != 0 {
		t.Fatalf("error %v, status %d, %d bytes; want the write's error and no answer recorded", err, status, sent)
	}
}

// Without a deadline the interim write could wait for the client for ever.
func TestAContinueIsNotWrittenWithoutADeadline(t *testing.T) {
	conn := newWaitingConn()
	conn.refuse = errors.New("no deadline")
	stats := &responseStatsConn{Conn: conn}
	if err := stats.WriteContinue(t.Context()); !errors.Is(err, errContinueNotSent) || !errors.Is(err, conn.refuse) || conn.writes != 0 {
		t.Fatalf("error %v after %d writes, want the deadline's error and no write", err, conn.writes)
	}
}

// Shutdown closes the connection of a client that has not sent its body, under
// a write deadline of its own. The interim answer must not lift it.
func TestAContinueLeavesShutdownsDeadlineAlone(t *testing.T) {
	stop, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	conn := newWaitingConn()
	drain := &connectionDrain{shutdown: stop, active: make(map[*drainConnection]bool)}
	tracked := &drainConnection{owner: drain, conn: conn}
	drain.active[tracked] = false
	ctx := context.WithValue(t.Context(), drainConnectionKey{}, tracked)
	stats := &responseStatsConn{Conn: conn}

	// Control: without a shutdown the deadline is set and lifted again.
	if err := stats.WriteContinue(ctx); err != nil || len(conn.deadlines) != 2 || conn.deadlines[0].IsZero() || !conn.deadlines[1].IsZero() {
		t.Fatalf("error %v, deadlines %v", err, conn.deadlines)
	}
	// Shutdown begins while the interim answer is written.
	conn.writes, conn.deadlines = 0, nil
	conn.onWrite = func() {
		shutdown()
		drain.closeConnections(false)
	}
	if err := stats.WriteContinue(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(conn.deadlines); !conn.closed || n != 2 || conn.deadlines[n-1].IsZero() {
		t.Fatalf("closed %v with deadlines %v, want shutdown's to be the last", conn.closed, conn.deadlines)
	}
	// After that nobody is told to go on.
	conn.deadlines = nil
	if err := stats.WriteContinue(ctx); !errors.Is(err, errContinueNotSent) || conn.writes != 1 || len(conn.deadlines) != 0 {
		t.Fatalf("error %v after %d writes and deadlines %v", err, conn.writes, conn.deadlines)
	}
}
