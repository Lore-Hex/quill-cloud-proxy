package main

import (
	"errors"
	"net"
	"testing"
	"time"
)

type deadlineRefusingConn struct {
	*scriptedConn
	err error
}

func (c *deadlineRefusingConn) SetWriteDeadline(at time.Time) error {
	if at.IsZero() {
		return nil
	}
	return c.err
}

func TestResponseWriteNeedsDeadlineBeforeSending(t *testing.T) {
	underlying := &deadlineRefusingConn{newScriptedConn("", nil), errors.New("deadline refused")}
	conn := &responseStatsConn{Conn: underlying}
	conn.SetResponseKeepAlive(true)
	wire := []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	if n, err := conn.Write(wire); n != 0 || !errors.Is(err, underlying.err) {
		t.Fatalf("write without a deadline returned (%d, %v)", n, err)
	}
	if underlying.writes.Len() != 0 || conn.ResponseKeepAlive() || conn.ResponseReusable() {
		t.Fatal("deadline failure sent bytes or left the connection reusable")
	}
	if status, n := conn.Snapshot(); status != 0 || n != 0 {
		t.Fatalf("unsent message recorded as status %d and %d bytes", status, n)
	}
	underlying.err = nil
	if n, err := conn.Write(wire); err != nil || n != len(wire) || underlying.writes.String() != string(wire) {
		t.Fatalf("write with a deadline returned (%d, %v)", n, err)
	}
}

func TestResponseWriteTimesOutWhenClientStopsReading(t *testing.T) {
	onTestClock(testResponseWriteTimesOutWhenClientStopsReading)(t)
}

func testResponseWriteTimesOutWhenClientStopsReading(t *testing.T) {
	oldTimeout := responseWriteTimeout
	responseWriteTimeout = 50 * time.Millisecond
	t.Cleanup(func() { responseWriteTimeout = oldTimeout })

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := &responseStatsConn{Conn: server}

	started := time.Now()
	if _, err := conn.Write([]byte("blocked response")); err == nil {
		t.Fatal("stalled write unexpectedly succeeded")
	}
	if elapsed := time.Since(started); elapsed != responseWriteTimeout {
		t.Fatalf("stalled write returned after %s, want %s", elapsed, responseWriteTimeout)
	}
}
