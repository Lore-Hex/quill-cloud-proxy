package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

var (
	errRequestIDTooLarge = errors.New("manager: request exceeds size limit")
	errRequestIDInvalid  = errors.New("manager: request id could not be decoded")
)

// timeoutStore wraps a Store so every call runs in its own context bounded by
// storeCallTimeout.
type timeoutStore struct {
	inner Store
}

func (s timeoutStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ObjectInfo, error) {
	callCtx, cancel := context.WithTimeout(ctx, storeCallTimeout)
	defer cancel()
	return s.inner.List(callCtx, prefix, startAfter, limit)
}

func (s timeoutStore) Read(ctx context.Context, name string, generation int64, limit int64) ([]byte, error) {
	callCtx, cancel := context.WithTimeout(ctx, storeCallTimeout)
	defer cancel()
	return s.inner.Read(callCtx, name, generation, limit)
}

func (s timeoutStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	callCtx, cancel := context.WithTimeout(ctx, storeCallTimeout)
	defer cancel()
	return s.inner.Create(callCtx, name, data)
}

func (s timeoutStore) Delete(ctx context.Context, name string, generation int64) error {
	callCtx, cancel := context.WithTimeout(ctx, storeCallTimeout)
	defer cancel()
	return s.inner.Delete(callCtx, name, generation)
}

// serializedTokens wraps a TokenVerifier so that at most one verification runs
// at a time across the manager. Waiters leave promptly when ctx ends.
type serializedTokens struct {
	sem   chan struct{}
	inner custody.TokenVerifier
}

func newSerializedTokens(inner custody.TokenVerifier) *serializedTokens {
	return &serializedTokens{
		sem:   make(chan struct{}, maxConcurrentVerifications),
		inner: inner,
	}
}

func (s *serializedTokens) VerifyToken(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error) {
	if err := ctx.Err(); err != nil {
		return custody.PeerEvidence{}, err
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return custody.PeerEvidence{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return custody.PeerEvidence{}, err
	}
	return s.inner.VerifyToken(ctx, token, audience)
}

// serializedLists wraps a ListVerifier so that at most one verification runs
// at a time across the manager. Waiters leave promptly when ctx ends.
type serializedLists struct {
	sem   chan struct{}
	inner custody.ListVerifier
}

func newSerializedLists(inner custody.ListVerifier) *serializedLists {
	return &serializedLists{
		sem:   make(chan struct{}, maxConcurrentVerifications),
		inner: inner,
	}
}

func (s *serializedLists) VerifyCustodyList(ctx context.Context, listDocument, listBundle []byte) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return time.Time{}, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	return s.inner.VerifyCustodyList(ctx, listDocument, listBundle)
}

// lockedReader serializes reads from Options.Rand so concurrent goroutines
// never race on a caller-supplied io.Reader.
type lockedReader struct {
	mu    sync.Mutex
	inner io.Reader
}

func (r *lockedReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.inner.Read(p)
}

// waitTimer waits for duration d or until ctx ends. It returns true if the
// timer fired while ctx was still active.
func waitTimer(ctx context.Context, d time.Duration) bool {
	if err := ctx.Err(); err != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

// nextBackoff advances a mint retry backoff: 5s doubling up to 1m.
func nextBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return mintBackoffInitial
	}
	doubled := current * 2
	if doubled > mintBackoffMax {
		return mintBackoffMax
	}
	return doubled
}

// acceptedRequestEnvelope is the strict top-level shape of a hand-off request
// used solely to extract request_id from bytes that Handoff.Answer already
// verified.
type acceptedRequestEnvelope struct {
	V         json.RawMessage   `json:"v"`
	RequestID custody.RequestID `json:"request_id"`
	CreatedAt json.RawMessage   `json:"created_at"`
	Card      json.RawMessage   `json:"card"`
	Have      json.RawMessage   `json:"have"`
	List      json.RawMessage   `json:"list"`
	Sig       json.RawMessage   `json:"sig"`
}

// decodeRequestID extracts request_id from a hand-off request that
// Handoff.Answer just accepted. It enforces the request size limit before
// parsing and rejects unknown fields, duplicate top-level keys and trailing
// data.
func decodeRequestID(requestBytes []byte) (custody.RequestID, error) {
	if int64(len(requestBytes)) > maxRequestObjectBytes {
		return custody.RequestID{}, errRequestIDTooLarge
	}
	// First pass: check no duplicate top-level keys and no trailing data.
	tokDec := json.NewDecoder(bytes.NewReader(requestBytes))
	first, err := tokDec.Token()
	if err != nil || first != json.Delim('{') {
		return custody.RequestID{}, errRequestIDInvalid
	}
	seenKeys := make(map[string]struct{}, 7)
	hasReqID := false
	for tokDec.More() {
		kTok, err := tokDec.Token()
		if err != nil {
			return custody.RequestID{}, errRequestIDInvalid
		}
		key, ok := kTok.(string)
		if !ok {
			return custody.RequestID{}, errRequestIDInvalid
		}
		if _, dup := seenKeys[key]; dup {
			return custody.RequestID{}, errRequestIDInvalid
		}
		seenKeys[key] = struct{}{}
		if key == "request_id" {
			hasReqID = true
		}
		var skip json.RawMessage
		if err := tokDec.Decode(&skip); err != nil {
			return custody.RequestID{}, errRequestIDInvalid
		}
	}
	end, err := tokDec.Token()
	if err != nil || end != json.Delim('}') {
		return custody.RequestID{}, errRequestIDInvalid
	}
	if _, err := tokDec.Token(); err != io.EOF {
		return custody.RequestID{}, errRequestIDInvalid
	}
	if !hasReqID {
		return custody.RequestID{}, errRequestIDInvalid
	}

	// Second pass: decode with DisallowUnknownFields.
	dec := json.NewDecoder(bytes.NewReader(requestBytes))
	dec.DisallowUnknownFields()
	var env acceptedRequestEnvelope
	if err := dec.Decode(&env); err != nil {
		return custody.RequestID{}, errRequestIDInvalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return custody.RequestID{}, errRequestIDInvalid
	}
	return env.RequestID, nil
}
