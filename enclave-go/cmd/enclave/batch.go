package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

var batchGateway *batchapi.Service

const batchRoute = "/api/beta/batches"

type batchRuntimeConfig struct {
	Bucket      string
	KMSKey      string
	WIFProvider string
}

// maybeServeBatchRoute serves the batch routes. sealedRead holds the values
// of TR-Sealed-Header and TR-Sealed-Enc: the batch route is the one route
// that is handed them.
func maybeServeBatchRoute(
	ctx context.Context,
	conn io.Writer,
	method string,
	routePath string,
	body []byte,
	bearer string,
	sealedRead batchapi.SealedReadHeaders,
) bool {
	const base = batchRoute
	if routePath != base && !strings.HasPrefix(routePath, base+"/") {
		return false
	}
	if batchGateway == nil {
		writeBatchError(conn, &batchapi.APIError{
			Status:  503,
			Message: "batch service is temporarily unavailable",
			Type:    "server_error",
			Code:    "batch_unavailable",
		})
		return true
	}
	if routePath == base {
		if method != http.MethodPost {
			writeBatchError(conn, &batchapi.APIError{Status: 404, Message: "route not found", Type: "invalid_request_error", Code: "not_found"})
			return true
		}
		if sealedCreateMode != "off" {
			if serveSealedCreate(ctx, conn, sealedCreateMode, bearer, body) {
				return true
			}
		}
		created, apiErr := batchGateway.Create(ctx, bearer, body)
		writeCreatedBatch(conn, created, apiErr)
		return true
	}
	if method != http.MethodGet || strings.Contains(strings.TrimPrefix(routePath, base+"/"), "/") {
		writeBatchError(conn, &batchapi.APIError{Status: 404, Message: "route not found", Type: "invalid_request_error", Code: "not_found"})
		return true
	}
	id := strings.TrimPrefix(routePath, base+"/")
	// Either header selects only the sealed read path, even an empty or
	// repeated field. Turning off creates leaves finished results readable.
	if sealedRead != (batchapi.SealedReadHeaders{}) {
		func() {
			// Not left to the request's guard, which would have the control plane told of
			// the panic, and so of the read.
			defer panicguard.Catch("sealed_read", "", func(error) { answerPanic(conn, batchRoute) })
			serveSealedRead(ctx, conn, bearer, sealedRead, id)
		}()
		return true
	}
	result, apiErr := batchGateway.PrepareGet(ctx, bearer, id)
	if apiErr != nil {
		writeBatchError(conn, apiErr)
		return true
	}
	// The read is work of the batch service until it is released: an
	// orderly exit lets it finish, and waits for it.
	defer result.Release()
	if apiErr := result.CheckRead(); apiErr != nil {
		writeBatchError(conn, apiErr)
		return true
	}
	if !result.ResultSet {
		writeBatchJSON(result.Writer(conn), http.StatusOK, &result.Batch)
		return true
	}
	// Result objects can contain tens of thousands of large provider bodies.
	// Stream one decrypted checkpoint at a time so response size does not become
	// enclave memory usage. An interrupted object read leaves an incomplete
	// chunked response, which makes clients retry instead of accepting partial
	// results as a completed batch.
	_ = writePreparedBatch(ctx, conn, result)
	return true
}

func writePreparedBatch(ctx context.Context, w io.Writer, prepared *batchapi.PreparedBatch) error {
	w = prepared.Writer(w)
	batch := prepared.Batch
	prefix, err := json.Marshal(struct {
		ID               string                 `json:"id"`
		Object           string                 `json:"object"`
		Endpoint         string                 `json:"endpoint"`
		Model            string                 `json:"model"`
		CompletionWindow string                 `json:"completion_window"`
		Status           string                 `json:"status"`
		CreatedAt        int64                  `json:"created_at"`
		FinalizedAt      *int64                 `json:"finalized_at"`
		RequestCounts    batchapi.RequestCounts `json:"request_counts"`
		Usage            *batchapi.Usage        `json:"usage"`
	}{
		ID:               batch.ID,
		Object:           batch.Object,
		Endpoint:         batch.Endpoint,
		Model:            batch.Model,
		CompletionWindow: batch.CompletionWindow,
		Status:           batch.Status,
		CreatedAt:        batch.CreatedAt,
		FinalizedAt:      batch.FinalizedAt,
		RequestCounts:    batch.RequestCounts,
		Usage:            batch.Usage,
	})
	if err != nil {
		return err
	}
	errorJSON, err := json.Marshal(batch.Error)
	if err != nil {
		return err
	}
	var poolSuffix []byte
	if batch.Pool != nil {
		poolJSON, err := json.Marshal(batch.Pool)
		if err != nil {
			return err
		}
		poolSuffix = append([]byte(`,"pool":`), poolJSON...)
	}
	if len(prefix) == 0 || prefix[len(prefix)-1] != '}' {
		return errors.New("batch response prefix is invalid")
	}
	if err := writeResponseHead(w, http.StatusOK, "application/json"); err != nil {
		return err
	}
	chunked := newChunkedWriter(w)
	defer chunked.Abort()
	if _, err := chunked.Write(append(prefix[:len(prefix)-1], []byte(`,"results":[`)...)); err != nil {
		return err
	}
	first := true
	for {
		result, ok, err := prepared.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		encoded, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if !first {
			if _, err := chunked.Write([]byte(",")); err != nil {
				clear(encoded)
				return err
			}
		}
		first = false
		if _, err := chunked.Write(encoded); err != nil {
			clear(encoded)
			return err
		}
		clear(encoded)
	}
	trailer := append([]byte(`],"error":`), errorJSON...)
	trailer = append(trailer, poolSuffix...)
	trailer = append(trailer, '}')
	if _, err := chunked.Write(trailer); err != nil {
		return err
	}
	return chunked.Complete()
}

// serveSealedRead answers a read that carries either of the two sealed
// headers: the finished answers of a finished sealed job, or the status of a
// running one. The read is work of the batch service until it is released,
// as a prepared read is: an orderly exit lets it finish, and waits for it.
func serveSealedRead(ctx context.Context, conn io.Writer, bearer string, headers batchapi.SealedReadHeaders, id string) {
	read, apiErr := batchGateway.ReadSealed(ctx, bearer, headers, id)
	if apiErr != nil {
		writeBatchError(conn, apiErr)
		return
	}
	defer read.Release()
	if read.Finished != nil {
		// After the head is sent, a failed stream ends the connection.
		if err := writeSealedFinishedRead(ctx, conn, read.Finished); err != nil {
			disableResponseReuse(conn)
		}
		return
	}
	writeSealedRunningRead(conn, read, read.Running)
}

// sealedRunningAnswer is what writeSealedRunningRead asks before it writes:
// *batchapi.SealedRead.
type sealedRunningAnswer interface {
	CheckRead() *batchapi.APIError
	Writer(io.Writer) io.Writer
}

var _ sealedRunningAnswer = (*batchapi.SealedRead)(nil)

// writeSealedRunningRead writes the answer to a read of a running sealed job:
// 200 with body, the job's status and counts and a receipt signed for this
// answer. The receipt holds only while the instance may use the job's epoch,
// so the permission is asked again immediately before the head
// (read.CheckRead) and before the body (read.Writer), as a prepared read is
// asked before each part. Each check is the last thing done before the call
// that hands its part to the connection (conn.Write): the head, with the
// connection's state that it names, is made before its check, and Writer
// checks immediately before it writes. What happens below that call (the
// connection's own lock, its write deadline and its socket) waits only on
// other writes to the same connection, each bounded by its write deadline.
// Refused before the head, the answer is the refusal, 503
// sealing_key_unavailable. Refused after it, the body is not written and the
// connection carries no other response: the client reads a body cut short
// of its Content-Length, and never takes the head for an answer.
func writeSealedRunningRead(conn io.Writer, read sealedRunningAnswer, body []byte) {
	head := jsonHead(conn, http.StatusOK, len(body))
	if apiErr := read.CheckRead(); apiErr != nil {
		writeBatchError(conn, apiErr)
		return
	}
	_, err := conn.Write(head)
	if err == nil {
		_, err = read.Writer(conn).Write(body)
	}
	if err != nil {
		disableResponseReuse(conn)
	}
}

// sealedFinishedAnswers is what writeSealedFinishedRead writes from:
// *batchapi.SealedFinishedRead.
type sealedFinishedAnswers interface {
	Opening() []byte
	Next(context.Context) ([]byte, bool, error)
}

var _ sealedFinishedAnswers = (*batchapi.SealedFinishedRead)(nil)

// writeSealedFinishedRead writes the answer to a read of a finished sealed
// job: 200 with a chunked body that is the read's opening, its answers one at
// a time separated by sealedfmt.ReadResponseSeparator, and
// sealedfmt.ReadResponseClose. An error after the head ends the body with
// neither the close nor the chunked end, as writePreparedBatch ends one: a
// client cannot parse it, so it cannot take part of the answers for all of
// them.
func writeSealedFinishedRead(ctx context.Context, w io.Writer, read sealedFinishedAnswers) error {
	if err := writeResponseHead(w, http.StatusOK, "application/json"); err != nil {
		return err
	}
	chunked := newChunkedWriter(w)
	defer chunked.Abort()
	if _, err := chunked.Write(read.Opening()); err != nil {
		return err
	}
	separator := []byte{sealedfmt.ReadResponseSeparator}
	for first := true; ; first = false {
		answer, ok, err := read.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		if !first {
			if _, err := chunked.Write(separator); err != nil {
				return err
			}
		}
		if _, err := chunked.Write(answer); err != nil {
			return err
		}
	}
	if _, err := chunked.Write(sealedfmt.ReadResponseClose()); err != nil {
		return err
	}
	return chunked.Complete()
}

func writeBatchJSON(w io.Writer, status int, value any) {
	body, err := json.Marshal(value)
	if err != nil {
		writeBatchError(w, &batchapi.APIError{Status: 500, Message: "batch encoding error", Type: "server_error", Code: "internal_error"})
		return
	}
	writeJSONResponse(w, status, body)
}

func writeBatchError(w io.Writer, apiErr *batchapi.APIError) {
	if apiErr == nil {
		apiErr = &batchapi.APIError{Status: 500, Message: "batch error", Type: "server_error", Code: "internal_error"}
	}
	if apiErr.RetryAfter > 0 {
		writeOpenAIErrorWithHeaders(w, apiErr.Status, apiErr.Message, apiErr.Type, apiErr.Code, apiErr.Param, map[string]string{"Retry-After": strconv.Itoa(apiErr.RetryAfter)})
		return
	}
	writeOpenAIError(w, apiErr.Status, apiErr.Message, apiErr.Type, apiErr.Code, apiErr.Param)
}

// writeCreatedBatch writes the answer of today's create.
func writeCreatedBatch(conn io.Writer, created *batchapi.Batch, apiErr *batchapi.APIError) {
	if apiErr != nil {
		writeBatchError(conn, apiErr)
		return
	}
	writeBatchJSON(conn, http.StatusAccepted, created)
}

// serveSealedCreate answers a create with a seal block as the create
// switch's mode says, and reports whether it answered. Under "accept" the
// sealed create answers every caller. Under "test" it answers the test
// workspace, and today's create answers everyone else, as with the switch at
// "off"; the service decides which with the create's one key validation. A
// body without a seal block, and any other mode, is left to the route:
// nothing is written, and the service is not asked.
func serveSealedCreate(ctx context.Context, conn io.Writer, mode, bearer string, body []byte) bool {
	if (mode != "test" && mode != "accept") || !batchapi.HasSealBlock(body) {
		return false
	}
	if mode == "accept" {
		writeSealedAnswer(conn, batchGateway.CreateSealedAnswer(ctx, bearer, body))
		return true
	}
	answer := batchGateway.CreateUnderTest(ctx, bearer, body)
	if answer.Sealed != nil {
		writeSealedAnswer(conn, *answer.Sealed)
		return true
	}
	writeCreatedBatch(conn, answer.Batch, answer.Err)
	return true
}

// writeSealedAnswer hands the create's answer to the connection, asking for
// its permission as sendSealedAnswer says.
func writeSealedAnswer(conn io.Writer, answer batchapi.SealedAnswer) {
	sendSealedAnswer(conn, answer, answer.Held)
}

// sendSealedAnswer hands the create's answer to conn in one call. The
// sending of the answer is that call. The bytes of the answer, and of the
// answer to send in its place when its permission has ended, are made
// first, after the connection's keep-alive was read; held, the question
// for the answer's permission, is asked after that, and the bytes it picks
// are handed to conn at once. So nothing the gateway waits for comes
// between the answer's last decision and its sending. The connection
// waits for any earlier write to finish before it sets this write's I/O
// deadline. The deadline does not cover that wait.
func sendSealedAnswer(conn io.Writer, answer batchapi.SealedAnswer, held func() bool) {
	keepAlive := responseKeepAlive(conn)
	wire := sealedAnswerBytes(keepAlive, answer.Status, answer.Body, answer.Err)
	if answer.Unheld != nil {
		instead := sealedAnswerBytes(keepAlive, 0, nil, answer.Unheld)
		if !held() {
			wire = instead
		}
	}
	_, _ = conn.Write(wire)
}

// sealedAnswerBytes is the create's answer as the gateway's writers put it
// on a connection whose keep-alive is keepAlive: the same bytes, collected
// in memory.
func sealedAnswerBytes(keepAlive bool, status int, body []byte, apiErr *batchapi.APIError) []byte {
	answer := &sealedAnswerBuffer{keepAlive: keepAlive}
	if apiErr != nil {
		writeBatchError(answer, apiErr)
	} else {
		writeJSONResponse(answer, status, body)
	}
	return answer.Bytes()
}

// sealedAnswerBuffer collects the bytes of an answer and tells the writers
// the keep-alive of the connection the answer is for, as the connection
// would. The writers of the create's answers ask for the keep-alive only.
type sealedAnswerBuffer struct {
	bytes.Buffer
	keepAlive bool
}

func (b *sealedAnswerBuffer) ResponseKeepAlive() bool { return b.keepAlive }

func (b *sealedAnswerBuffer) DisableResponseReuse() { b.keepAlive = false }

// sealedFanOutModel reports a model that main.go hands to a route which fans
// out to several requests of its own. It reads the model as the request path
// does, after the alias rewrite, so that every spelling main.go sends there
// is refused.
func sealedFanOutModel(model string) bool {
	model = types.CanonicalRouterModelID(strings.TrimSpace(model))
	return isOrchestrationModel(model) || isGenericAdvisorPrimitive(model)
}
