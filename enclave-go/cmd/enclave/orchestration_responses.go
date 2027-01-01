package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// The models that make an answer of several model calls (synth, selector,
// map-reduce, advisor) write it in the format of chat completions. If it is for
// POST /v1/responses, it goes from there the way of a provider's chat stream:
// through the chat relay to the Responses encoder. So a client gets the events,
// or the object, that it gets from any other model.

// answersResponses reports whether req came in on /v1/responses. Only that route
// gives a request its Response part. (The web search of a chat does so, too, but
// no such request gets to these models.)
func answersResponses(req *types.OpenAIChatRequest) bool { return req.Response != nil }

// newOrchestrationID is the ID of the answer to req, and the root of the
// idempotency keys of its calls.
func newOrchestrationID(req *types.OpenAIChatRequest) string {
	if answersResponses(req) {
		return newResponseID()
	}
	return newRequestID()
}

// writeOrchestrationBody writes an answer that is not streamed, in the format of
// its route.
func writeOrchestrationBody(
	w io.Writer,
	req *types.OpenAIChatRequest,
	requestID string,
	model string,
	result adapter.StreamResult,
	reasoning string,
	inputTokens int,
	outputTokens int,
	usage *adapter.StreamUsage,
	created int64,
) error {
	if !answersResponses(req) {
		return adapter.WriteChatCompletionResponse(w, requestID, model, result.Text, reasoning, result.ToolCalls, inputTokens, outputTokens, usage, created, result.FinishReason)
	}
	if len(result.ToolCalls) == 0 {
		// As for one model, except that an answer without the JSON that was asked
		// for goes out as it is: its calls are paid.
		if normalized, err := adapter.NormalizeResponsesStructuredOutput(result.Text, responseTextConfig(req)); err == nil {
			result.Text = normalized
		}
	}
	req.Response.OutputAnnotations = responsesAnnotationsFromProviderProvenance(result)
	return adapter.WriteResponsesResponse(w, requestID, model, result.Text, result.ToolCalls, result.FinishReason, inputTokens, outputTokens, usage, created, responseTextConfig(req), req.Response)
}

// writeOrchestrationSources tells a stream of /v1/responses which pages the model
// that answers has cited. The encoder finds the places in the text. A chat of these
// models does not say so.
func writeOrchestrationSources(w io.Writer, req *types.OpenAIChatRequest, result adapter.StreamResult) error {
	if !answersResponses(req) || len(result.Citations)+len(result.SearchResults) == 0 {
		return nil
	}
	chunk, err := json.Marshal(map[string]any{"choices": []any{}, "citations": result.Citations, "search_results": result.SearchResults})
	if err != nil {
		return err
	}
	_, err = w.Write([]byte("data: " + string(chunk) + "\n\n"))
	return err
}

// orchestrationStream takes the chat stream of an answer. Complete ends a whole
// one, and Close whatever is still open.
type orchestrationStream interface {
	io.WriteCloser
	Complete() error
}

// newOrchestrationStream begins the body of a stream after its response head.
func newOrchestrationStream(ctx context.Context, conn io.Writer, req *types.OpenAIChatRequest, requestID string) orchestrationStream {
	client := newChunkedWriter(conn)
	if !answersResponses(req) {
		return client
	}
	s := &responsesOrchestrationStream{client: client, id: requestID, model: req.Model, encoded: make(chan struct{})}
	// The end of ctx is not the end of the stream: the holds of a run whose time is up
	// are given back first. Close always stops the comments.
	s.out, s.stopComments = startSSEKeepalive(context.WithoutCancel(ctx), client, sseKeepaliveEvery, func(error) {})
	chat, chatW := io.Pipe()
	events, eventsW := io.Pipe()
	s.chat = chatW
	go func() {
		defer chat.Close() // nobody may wait for a reader that has ended
		defer panicguard.Catch("orchestration_relay", requestID, func(err error) { _ = eventsW.CloseWithError(err) })
		_ = eventsW.CloseWithError(llm.RelayOwnChatStream(chat, eventsW))
	}()
	control := &adapter.StreamControl{
		ExposeResponsesUsage: true,
		BeforeTerminal: func(terminal adapter.StreamTerminal) error {
			s.stopComments() // none may follow the last event
			maps.Copy(terminal.UsageFields, s.usage)
			return terminal.Emit()
		},
	}
	// The encoder writes to meta, and the calls of the answer read req.
	meta, text := *req.Response, responseTextConfig(req)
	go func() {
		defer close(s.encoded)
		defer events.Close()
		defer panicguard.Catch("orchestration_encoder", requestID, func(err error) { s.err = err })
		// The first event, whatever it is, tells the client that its answer has
		// begun. The first word may take minutes.
		begin := strings.NewReader("event: ping\ndata: {}\n\n")
		// It needs no estimate of the input: the usage always comes, at the end.
		_, s.err = adapter.TransformResponsesStreamControlled(io.MultiReader(begin, events), s.out, s.id, s.model, 0, text, &meta, nil, control)
	}()
	return s
}

// responsesOrchestrationStream makes a stream of /v1/responses of a chat stream.
type responsesOrchestrationStream struct {
	client       *chunkedWriter
	out          io.Writer // client, with a comment every 15 seconds
	stopComments func()
	id, model    string

	chat  *io.PipeWriter // to the relay
	usage map[string]any // what the chat stream says about it besides the tokens

	encoded chan struct{} // closed once the encoder has ended
	err     error         // then: why the client lacks the last event
}

// Write hands the chat stream to the relay, but not the progress of the run, which
// can have whole answers in one line. The JSON of a frame comes in one write. What it
// says about the usage besides the tokens is kept: the encoder has names of its own
// for those.
func (s *responsesOrchestrationStream) Write(p []byte) (int, error) {
	var chunk struct {
		Usage    map[string]any  `json:"usage"`
		Progress json.RawMessage `json:"trustedrouter"`
	}
	if json.Unmarshal(bytes.TrimPrefix(p, []byte("data: ")), &chunk) == nil {
		if chunk.Usage != nil {
			for _, tokens := range []string{"prompt_tokens", "completion_tokens", "total_tokens", "prompt_tokens_details", "completion_tokens_details"} {
				delete(chunk.Usage, tokens)
			}
			s.usage = chunk.Usage
		} else if chunk.Progress != nil {
			return len(p), nil
		}
	}
	return s.chat.Write(p)
}

func (s *responsesOrchestrationStream) Complete() error {
	_ = s.chat.Close()
	<-s.encoded
	if s.err != nil {
		return s.err // Close tells the client, if there is one
	}
	return s.client.Complete()
}

func (s *responsesOrchestrationStream) Close() error {
	s.fail(errors.New("orchestration: stream closed before its end"), true)
	return s.client.Close()
}

// fail ends the stream with response.failed, unless it has its last event.
func (s *responsesOrchestrationStream) fail(err error, hide bool) {
	// Not err itself: the encoder would take an io.EOF for the end of the answer.
	_ = s.chat.CloseWithError(io.ErrUnexpectedEOF)
	<-s.encoded
	s.stopComments()
	if s.err != nil && writeResponseFailed(s.out, s.id, s.model, orchestrationFailureBody(err, hide)) == nil {
		_ = s.client.Complete()
	}
}

// failOrchestration ends a stream of /v1/responses with the failure of its run.
// It reports false for a chat, which has events of its own for that.
func failOrchestration(stream orchestrationStream, err error, hide bool) bool {
	responses, ok := stream.(*responsesOrchestrationStream)
	if ok {
		responses.fail(err, hide)
	}
	return ok
}

// orchestrationFailureBody is the error of a response.failed. The failure of a
// provider reads as it does for one model. The router's own errors and those of the
// control plane read as they do without streaming: it is no fault of a provider
// that a workspace has no credits. hide is for the presets that hide their models.
func orchestrationFailureBody(err error, hide bool) map[string]any {
	status, message := statusFromControlPlaneError(err), messageFromControlPlaneError(err, "fusion failed")
	var routerErr *adapter.AdapterError
	if hide {
		status, message = hiddenPresetFailure(err)
	} else if asAdapterErr(err, &routerErr) {
		status, message = routerErr.Status, routerErr.Message
	} else if providerFailed(err) {
		_, body := providerErrorBody(err, nil)
		return body
	}
	code := publicErrorCode(status, message)
	if replay, repeated := idempotencyReplayError(err); repeated && !hide {
		code, message = "idempotency_replay", messageFromControlPlaneError(err, replay.Message)
	}
	return map[string]any{"status": status, "message": message, "source": "router", "code": code}
}
