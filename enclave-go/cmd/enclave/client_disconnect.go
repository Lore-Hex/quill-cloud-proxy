package main

import (
	"context"
	"io"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// clientConnected reports whether the client at the other end of a connection
// has not closed it, without taking any bytes from it. An error means that it
// cannot tell. Tests replace it.
var clientConnected = peerConnected

// clientDisconnect returns a channel that is closed once the client has closed
// the connection. It is nil if nothing can tell. A caller whose answer is not
// streamed writes nothing until the end, so this is the only way to stop work
// that nobody waits for. A pipelined next request stays where it is.
func clientDisconnect(ctx context.Context, conn io.Writer) <-chan struct{} {
	if _, err := clientConnected(conn); err != nil {
		return nil
	}
	disconnected := make(chan struct{})
	go func() {
		// Without an answer to the question the client counts as there.
		defer panicguard.Catch("client_disconnect", "", nil)
		ticker := time.NewTicker(clientCheckEvery)
		defer ticker.Stop()
		for {
			connected, err := clientConnected(conn)
			if err != nil {
				return
			}
			if !connected {
				close(disconnected)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return disconnected
}

func cancelOnClientDisconnect(
	ctx context.Context,
	cancel context.CancelFunc,
	conn io.Writer,
) *atomic.Bool {
	closed := &atomic.Bool{}
	disconnected := clientDisconnect(ctx, conn)
	if disconnected == nil {
		return closed
	}
	go func() {
		select {
		case <-disconnected:
			closed.Store(true)
			cancel()
		case <-ctx.Done():
		}
	}()
	return closed
}
