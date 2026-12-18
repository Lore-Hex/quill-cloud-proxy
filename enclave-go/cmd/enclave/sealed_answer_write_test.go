package main

import (
	"bytes"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
)

// sealedAnswerConn is a connection that records, in order, the write
// deadlines set on it and the writes made to it.
type sealedAnswerConn struct {
	*scriptedConn
	mu     sync.Mutex
	events []string
}

func newSealedAnswerConn() *sealedAnswerConn {
	return &sealedAnswerConn{scriptedConn: newScriptedConn("", nil)}
}

func (c *sealedAnswerConn) record(event string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, event)
}

func (c *sealedAnswerConn) recorded() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.events...)
}

func (c *sealedAnswerConn) SetWriteDeadline(deadline time.Time) error {
	if deadline.IsZero() {
		c.record("deadline cleared")
	} else {
		c.record("deadline set")
	}
	return nil
}

func (c *sealedAnswerConn) Write(p []byte) (int, error) {
	c.record("write")
	return c.scriptedConn.Write(p)
}

// keepAliveBuffer is a writer whose connection is kept alive.
type keepAliveBuffer struct{ bytes.Buffer }

func (b *keepAliveBuffer) ResponseKeepAlive() bool { return true }
func (b *keepAliveBuffer) DisableResponseReuse()   {}

// The sealed create hands its whole answer to the gateway's connection
// wrapper in one call, and the wrapper hands it to the connection in one
// write, with the write deadline set before it and cleared after it. The
// bytes are those of the answer on a connection that is kept alive.
func TestSealedCreateAnswerIsOneWriteUnderTheWritersDeadline(t *testing.T) {
	previous := batchGateway
	batchGateway = testBatchGateway(t)
	t.Cleanup(func() { batchGateway = previous })
	body := []byte(`{"seal":{}}`)

	conn := newSealedAnswerConn()
	stats := &responseStatsConn{Conn: conn, keepAlive: true}
	if !serveSealedCreate(t.Context(), stats, "accept", "owner-key", body) {
		t.Fatal("serveSealedCreate returned false for accept with seal")
	}
	if got, want := conn.recorded(), []string{"deadline set", "write", "deadline cleared"}; !reflect.DeepEqual(got, want) {
		t.Errorf("the connection saw %q, want %q", got, want)
	}

	answer := batchGateway.CreateSealedAnswer(t.Context(), "owner-key", body)
	if answer.Err == nil || answer.Err.Status != http.StatusBadRequest {
		t.Fatalf("answer %#v, want a 400", answer)
	}
	var want keepAliveBuffer
	writeBatchError(&want, answer.Err)
	if got := conn.writes.Bytes(); !bytes.Equal(got, want.Bytes()) {
		t.Errorf("the connection got %q, want %q", got, want.Bytes())
	}
	if !bytes.Contains(conn.writes.Bytes(), []byte("\r\nConnection: keep-alive\r\n")) {
		t.Errorf("the answer %q does not keep the connection alive", conn.writes.Bytes())
	}
}

// The question for the permission of an answer that is not signed is asked
// after the connection's keep-alive was read, which waits for the
// wrapper's lock, and before the write deadline is set: once it is
// answered, the bytes it picks go to the connection with nothing of the
// gateway's own waited for in between. Asked when the permission has
// ended, the answer in its place is sent instead.
func TestSealedAnswerAsksForItsPermissionRightBeforeItsWrite(t *testing.T) {
	stateErr := &batchapi.APIError{Status: http.StatusConflict, Message: "the stored job is not valid", Type: "invalid_request_error", Code: "batch_state_invalid"}
	keyErr := &batchapi.APIError{Status: http.StatusServiceUnavailable, Message: "sealing_key_unavailable", Type: "server_error", Code: "sealing_key_unavailable", RetryAfter: 5}
	for _, held := range []bool{true, false} {
		conn := newSealedAnswerConn()
		stats := &responseStatsConn{Conn: conn, keepAlive: true}
		stats.mu.Lock()
		asked := make(chan struct{})
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			sendSealedAnswer(stats, batchapi.SealedAnswer{Err: stateErr, Unheld: keyErr}, func() bool {
				close(asked)
				conn.record("permission asked")
				return held
			})
		}()
		select {
		case <-asked:
			stats.mu.Unlock()
			<-sent
			t.Fatal("the permission was asked while the connection's keep-alive was still to be read")
		case <-time.After(100 * time.Millisecond):
		}
		stats.mu.Unlock()
		<-sent
		if got, want := conn.recorded(), []string{"permission asked", "deadline set", "write", "deadline cleared"}; !reflect.DeepEqual(got, want) {
			t.Errorf("held=%v: the connection saw %q, want %q", held, got, want)
		}
		var want keepAliveBuffer
		if held {
			writeBatchError(&want, stateErr)
		} else {
			writeBatchError(&want, keyErr)
		}
		if got := conn.writes.Bytes(); !bytes.Equal(got, want.Bytes()) {
			t.Errorf("held=%v: the connection got %q, want %q", held, got, want.Bytes())
		}
	}
}
