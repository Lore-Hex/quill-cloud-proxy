package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const batchInternalMaxResponseBytes = 64 * 1024 * 1024

// The value is deliberately not a usable API key. Authorization for this
// in-memory request comes only from the unforgeable Go context below.
const batchInternalBearer = "trustedrouter-batch-internal"

type batchExecutionContextKey struct{}

func isBatchExecutionContext(ctx context.Context) bool {
	value, _ := ctx.Value(batchExecutionContextKey{}).(bool)
	return value
}

// batchEnclaveExecutor feeds a batch item through the ordinary enclave request
// handler over an in-memory connection. This deliberately reuses the exact
// authorization, provider fallback, settlement, refund, and idempotency path
// without putting a raw API key or prompt onto DNS or a regional network hop.
type batchEnclaveExecutor struct {
	registry   *auth.Registry
	backend    llm.Client
	deviceBlob []byte
	gateway    *trustedrouter.Client
	byok       *byokcache.Cache
}

func (e *batchEnclaveExecutor) Execute(
	ctx context.Context,
	apiKeyLookupHash string,
	endpoint string,
	body []byte,
	idempotencyKey string,
) (int, string, []byte, error) {
	return e.execute(ctx, apiKeyLookupHash, endpoint, body, idempotencyKey)
}

// ExecuteGranted runs one auction-granted batch item through serveOne on the
// grant's pinned provider with zero per-item control-plane calls and returns
// the HTTP response together with the recorded execution outcome. It enforces
// the confidential privacy floor unless the grant is Open.
//
// An item of a sealed batch runs the same way when ctx carries its mark
// (trustedrouter.WithSealedItem), under a grant of its own batch's order alone.
// The outcome then says what it says for an ordinary item, so the batch worker
// reads both by the same rules.
func (e *batchEnclaveExecutor) ExecuteGranted(
	ctx context.Context,
	apiKeyLookupHash string,
	endpoint string,
	body []byte,
	idempotencyKey string,
	grant trustedrouter.AuctionGrant,
) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
	switch endpoint {
	case "/v1/chat/completions", "/v1/responses", "/v1/messages":
	default:
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, fmt.Errorf("pool grant: unsupported endpoint %q", endpoint)
	}
	// A request without an idempotency key may be answered from the memory
	// of recent billing refusals that such requests share. A granted item's
	// answer comes from running its grant and from nowhere else.
	if strings.TrimSpace(idempotencyKey) == "" {
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, fmt.Errorf("pool grant: an idempotency key is required")
	}
	ctx, run, err := trustedrouter.WithAuctionGrant(ctx, grant)
	if err != nil {
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, err
	}
	validated := run.Grant()
	rewrittenBody, err := replaceTopLevelModel(body, validated.Model)
	if err != nil {
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, err
	}
	routing := &types.ProviderRouting{
		Only: []string{validated.Provider},
	}
	if !validated.Open {
		routing.MinPrivacy = "confidential"
	}
	ctx = trustedrouter.WithRequestPrivacy(ctx, validated.Model, nil, routing)
	status, requestID, responseBody, err := e.execute(ctx, apiKeyLookupHash, endpoint, rewrittenBody, idempotencyKey)
	outcome := run.Outcome()
	var tooLarge *batchapi.ResponseTooLargeError
	if errors.As(err, &tooLarge) {
		// Nothing was billed for the item, so what its answer used is known
		// from the run alone.
		prompt, output := outcome.Tokens()
		tooLarge.Usage = batchapi.Usage{PromptTokens: prompt, CompletionTokens: output, TotalTokens: prompt + output}
	}
	return status, requestID, responseBody, outcome, err
}

func replaceTopLevelModel(body []byte, model string) ([]byte, error) {
	var raw map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(body))
	// The decoder's own error can quote the body, so it is not passed on.
	if err := decoder.Decode(&raw); err != nil || raw == nil {
		return nil, fmt.Errorf("pool grant: request body must be a JSON object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("pool grant: request body must be a single JSON object")
	}
	encodedModel, err := json.Marshal(model)
	if err != nil {
		return nil, err
	}
	raw["model"] = encodedModel
	return json.Marshal(raw)
}

func (e *batchEnclaveExecutor) execute(
	ctx context.Context,
	apiKeyLookupHash string,
	endpoint string,
	body []byte,
	idempotencyKey string,
) (int, string, []byte, error) {
	ctx = context.WithValue(ctx, batchExecutionContextKey{}, true)
	ctx, err := trustedrouter.WithAPIKeyLookupHash(ctx, apiKeyLookupHash)
	if err != nil {
		return 0, "", nil, err
	}
	serverConn, clientConn := net.Pipe()
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		defer panicguard.Catch("batch_item", "", nil)
		serveOne(ctx, serverConn, e.registry, e.backend, nil, e.deviceBlob, e.gateway, e.byok)
	}()
	defer func() {
		_ = clientConn.Close()
		<-serverDone
	}()

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://batch.enclave"+endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, "", nil, err
	}
	request.Host = "batch.enclave"
	request.Close = true
	request.Header.Set("Authorization", "Bearer "+batchInternalBearer)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", idempotencyKey)
	request.Header.Set("X-OpenRouter-Title", "TrustedRouter Batch")

	writeDone := make(chan error, 1)
	go func() { writeDone <- request.Write(clientConn) }()
	response, err := http.ReadResponse(bufio.NewReader(clientConn), request)
	if err != nil {
		_ = clientConn.Close()
		if writeErr := <-writeDone; writeErr != nil && ctx.Err() == nil {
			return 0, "", nil, fmt.Errorf("batch internal request: %w", writeErr)
		}
		return 0, "", nil, fmt.Errorf("batch internal response: %w", err)
	}
	if writeErr := <-writeDone; writeErr != nil {
		_ = response.Body.Close()
		return 0, "", nil, fmt.Errorf("batch internal request: %w", writeErr)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, batchInternalMaxResponseBytes+1))
	if err != nil {
		return 0, "", nil, fmt.Errorf("batch internal response body: %w", err)
	}
	if len(responseBody) > batchInternalMaxResponseBytes {
		clear(responseBody)
		// The request was settled before its response was written. The
		// handler is let end first, so a settlement made under a sealed
		// item's mark is read whole; the error carries what it charged.
		_ = clientConn.Close()
		<-serverDone
		usage, _ := batchapi.SealedItemSettledUsage(ctx, batchapi.Usage{})
		return 0, "", nil, &batchapi.ResponseTooLargeError{Usage: usage}
	}
	return response.StatusCode, response.Header.Get("X-Request-ID"), responseBody, nil
}
