package main

import (
	"io"
	"reflect"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// An answer that ends in its middle is not a whole one for the client of
// /v1/responses: not when its handler returns without a word on why, and not when
// the reason is an io.EOF, which ends any other stream well.
func TestAnUnfinishedRunEndsItsResponsesStream(t *testing.T) {
	for _, tt := range []struct {
		name  string
		end   func(orchestrationStream)
		fault map[string]any
	}{
		{"closed", func(orchestrationStream) {}, map[string]any{"status": 502.0, "code": "upstream_error", "message": "model request failed", "source": "router"}},
		{"failed", func(stream orchestrationStream) { failOrchestration(stream, io.EOF, false) }, map[string]any{"status": 502.0, "code": nil, "message": "provider error", "param": nil, "source": "provider", "type": "provider_error"}},
	} {
		t.Run(tt.name, onTestClock(func(t *testing.T) {
			conn := newScriptedConn("", nil)
			if err := writeResponseHead(conn, 200, "text/event-stream"); err != nil {
				t.Fatal(err)
			}
			req := &types.OpenAIChatRequest{Model: "trustedrouter/synth", Response: &types.ResponseRequestMeta{}}
			stream := newOrchestrationStream(t.Context(), conn, req, newOrchestrationID(req))
			if err := writeFusionStreamDelta(stream, "chatcmpl-1", req.Model, 0, map[string]any{"content": "It is"}, ""); err != nil {
				t.Fatal(err)
			}
			tt.end(stream)
			if err := stream.Close(); err != nil {
				t.Fatal(err)
			}
			reply := readResponses(t, conn.writes.String())
			if got, want := reply.kinds(), "created in_progress output_item.added content_part.added output_text.delta failed"; got != want {
				t.Fatalf("the stream is %s, want %s", got, want)
			}
			if !reflect.DeepEqual(reply.fault, tt.fault) {
				t.Fatalf("the error is %v, want %v", reply.fault, tt.fault)
			}
		}))
	}
}
