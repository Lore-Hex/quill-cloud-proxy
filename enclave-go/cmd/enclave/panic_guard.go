package main

import (
	"io"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

// answerPanic tells the client that its request failed inside the gateway, in the
// words of the route it asked. An answer that has begun cannot be taken back: the
// connection closes before its end, which every client reads as a failure.
func answerPanic(conn io.Writer, route string) {
	disableResponseReuse(conn)
	if stats, ok := conn.(*responseStatsConn); ok {
		if status, _ := stats.Snapshot(); status != 0 {
			return
		}
	}
	if route == "/v1/messages" {
		writeAnthropicError(conn, 500, panicguard.ErrInternal.Error())
		return
	}
	writeOpenAIError(conn, 500, panicguard.ErrInternal.Error(), "server_error", "internal_error", "")
}
