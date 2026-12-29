package main

import (
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// The relay of /v1/responses gets the answer of a run, its sources and its usage. It
// gets nothing of the progress, which can have whole answers in one line.
func TestTheRelayGetsNoProgressOfARun(t *testing.T) {
	chat, chatW := io.Pipe()
	stream := &responsesOrchestrationStream{chat: chatW}
	req := &types.OpenAIChatRequest{Response: &types.ResponseRequestMeta{}}
	step := map[string]any{"event": "worker.done", "detail": map[string]any{"visible_answer": "a draft"}}
	written := make(chan error, 1)
	go func() {
		defer chatW.Close()
		for _, write := range []func() error{
			func() error { return writeFusionStreamEvent(stream, "resp_1", "model", 0, step) },
			func() error { return writeAdvisorStreamEvent(stream, "resp_1", "model", 0, step) },
			func() error { return writeSubagentStreamEvent(stream, "resp_1", "model", 0, step) },
			func() error {
				return writeFusionStreamAnswer(stream, req, "resp_1", "model", 0, adapter.StreamResult{Text: "the answer", Citations: []string{"https://one.example/"}})
			},
			func() error {
				return writeFusionStreamUsage(stream, "resp_1", "model", 0, fusionCallResult{InputTokens: 3, OutputTokens: 4}, 7)
			},
		} {
			if err := write(); err != nil {
				written <- err
				return
			}
		}
		written <- nil
	}()
	got, err := io.ReadAll(chat)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "draft") || strings.Contains(string(got), "worker.done") {
		t.Errorf("the relay gets the progress: %s", got)
	}
	for _, part := range []string{`"content":"the answer"`, `"citations":["https://one.example/"]`, `"completion_tokens":4`} {
		if !strings.Contains(string(got), part) {
			t.Errorf("the relay does not get %s: %s", part, got)
		}
	}
	if cost := stream.usage["cost_microdollars"]; cost != 7.0 {
		t.Errorf("the cost is %v", cost)
	}
}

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
		{"failed", func(stream orchestrationStream) {
			failOrchestration(stream, &fusionRefundedProviderError{err: io.EOF}, false)
		}, map[string]any{"status": 502.0, "code": nil, "message": "provider error", "param": nil, "source": "provider", "type": "provider_error"}},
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
