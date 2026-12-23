package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
)

// runningPartsConn is a connection that keeps, in order, each look at its
// state (the keep-alive that a head names, or the end of its reuse) and
// each write.
type runningPartsConn struct {
	events   *[]string
	disabled bool
}

func (c *runningPartsConn) ResponseKeepAlive() bool {
	*c.events = append(*c.events, "state")
	return !c.disabled
}

func (c *runningPartsConn) DisableResponseReuse() {
	*c.events = append(*c.events, "state")
	c.disabled = true
}

func (c *runningPartsConn) Write(p []byte) (int, error) {
	*c.events = append(*c.events, "write")
	return len(p), nil
}

// runningPartsAnswer is the answer to a read of a running job whose checks
// let it through and are kept in the same order as the connection's events.
type runningPartsAnswer struct{ events *[]string }

func (a runningPartsAnswer) CheckRead() *batchapi.APIError {
	*a.events = append(*a.events, "check")
	return nil
}

func (a runningPartsAnswer) Writer(w io.Writer) io.Writer { return runningPartsWriter{a: a, w: w} }

type runningPartsWriter struct {
	a runningPartsAnswer
	w io.Writer
}

func (w runningPartsWriter) Write(p []byte) (int, error) {
	*w.a.events = append(*w.a.events, "check")
	return w.w.Write(p)
}

// The read's check is the last thing that the gateway's code does before
// the call that hands each part of a running answer to the connection: the
// head, with the connection's state that it names, is made before its
// check, and the body's check comes immediately before the body's write.
func TestSealedRunningReadChecksLastBeforeEachPart(t *testing.T) {
	var events []string
	writeSealedRunningRead(&runningPartsConn{events: &events}, runningPartsAnswer{events: &events}, []byte(`{"status":"in_progress"}`))
	if want := []string{"state", "check", "write", "check", "write"}; !slices.Equal(events, want) {
		t.Fatalf("events %q, want %q", events, want)
	}
}

// writeRecordingConn is the connection under the gateway's response wrapper
// (responseStatsConn), where serveOne puts it: it keeps, in order, each
// write deadline set on it and each write that reached it. A response's
// writes use nothing else of it.
type writeRecordingConn struct {
	net.Conn
	events []writeEvent
}

// writeEvent is a write deadline set on the connection (deadline, at) or a
// write that reached it (data).
type writeEvent struct {
	deadline bool
	at       time.Time
	data     []byte
}

func (c *writeRecordingConn) SetWriteDeadline(at time.Time) error {
	c.events = append(c.events, writeEvent{deadline: true, at: at})
	return nil
}

func (c *writeRecordingConn) Write(p []byte) (int, error) {
	c.events = append(c.events, writeEvent{data: bytes.Clone(p)})
	return len(p), nil
}

// handedOver returns the bytes that reached the connection and the number
// of writes that brought them, and fails the test for a write that reached
// the connection with no write deadline set on it since the write before.
func (c *writeRecordingConn) handedOver(t *testing.T) ([]byte, int) {
	t.Helper()
	var wire []byte
	writes := 0
	armed := false
	for _, event := range c.events {
		if event.deadline {
			armed = !event.at.IsZero()
			continue
		}
		if !armed {
			t.Fatalf("write %d reached the connection without a write deadline: %q", writes, event.data)
		}
		armed = false
		wire = append(wire, event.data...)
		writes++
	}
	return wire, writes
}

// Every part of the answer to a read of a running job reaches the
// connection through the gateway's response wrapper, as serveOne and
// serveOneRequest set it up for a request (its id, keep-alive on): each part
// is handed over by one call of the wrapper's Write, which sets a write
// deadline before the part reaches the connection, and nothing of the
// answer reaches the connection any other way, as the wrapper counted every
// byte that did. The refusal before the head is a whole 503 after which the
// connection may carry another response; a refusal at the body leaves the
// head alone on the connection, which then carries no other response.
func TestSealedRunningReadReachesTheConnectionThroughItsWrapper(t *testing.T) {
	const requestID = "req_sealed_running_read"
	body := []byte(`{"id":"batch_running","status":"in_progress"}`)
	serve := func(answer sealedRunningAnswer) (*responseStatsConn, *writeRecordingConn) {
		under := &writeRecordingConn{}
		stats := &responseStatsConn{Conn: under}
		stats.BeginRequest(requestID)
		stats.SetResponseKeepAlive(true)
		writeSealedRunningRead(stats, answer, body)
		return stats, under
	}
	requireCounted := func(t *testing.T, stats *responseStatsConn, wire []byte, status int) {
		t.Helper()
		if gotStatus, counted := stats.Snapshot(); gotStatus != status || counted != len(wire) {
			t.Fatalf("the wrapper counted status %d and %d bytes, want %d and the %d that reached the connection", gotStatus, counted, status, len(wire))
		}
	}

	t.Run("the checks stand", func(t *testing.T) {
		stats, under := serve(&sealedRunningFake{})
		wire, writes := under.handedOver(t)
		if writes != 2 {
			t.Fatalf("%d writes reached the connection, want the head's and the body's", writes)
		}
		response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(wire)), nil)
		if err != nil {
			t.Fatalf("what reached the connection is not an HTTP response: %v", err)
		}
		got, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK || response.ContentLength != int64(len(body)) || !bytes.Equal(got, body) {
			t.Fatalf("answer = %d %d %q %v", response.StatusCode, response.ContentLength, got, err)
		}
		if response.Header.Get("X-Request-Id") != requestID || response.Header.Get("Connection") != "keep-alive" {
			t.Fatalf("the head names request %q and connection %q", response.Header.Get("X-Request-Id"), response.Header.Get("Connection"))
		}
		requireCounted(t, stats, wire, http.StatusOK)
		if !stats.ResponseReusable() {
			t.Fatal("the connection may not carry another response")
		}
	})

	t.Run("refused before the head", func(t *testing.T) {
		stats, under := serve(&sealedRunningFake{refuseHead: true})
		wire, _ := under.handedOver(t)
		response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(wire)), nil)
		if err != nil {
			t.Fatalf("what reached the connection is not an HTTP response: %v", err)
		}
		var decoded struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.NewDecoder(response.Body).Decode(&decoded); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "5" || decoded.Error.Code != "sealing_key_unavailable" {
			t.Fatalf("answer = %d %q %q", response.StatusCode, response.Header.Get("Retry-After"), decoded.Error.Code)
		}
		if bytes.Contains(wire, body) {
			t.Fatal("the body was written")
		}
		requireCounted(t, stats, wire, http.StatusServiceUnavailable)
		if !stats.ResponseReusable() {
			t.Fatal("the connection may not carry another response after a whole refusal")
		}
	})

	t.Run("refused at the body", func(t *testing.T) {
		stats, under := serve(&sealedRunningFake{refuseBody: true})
		wire, writes := under.handedOver(t)
		written := string(wire)
		if writes != 1 || !strings.HasPrefix(written, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(written, "\r\n\r\n") || strings.Contains(written, "in_progress") {
			t.Fatalf("%d writes reached the connection: %q", writes, written)
		}
		requireCounted(t, stats, wire, http.StatusOK)
		if stats.ResponseReusable() {
			t.Fatal("the connection may carry another response")
		}
	})
}
