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
	errRequestIDTooLarge  = errors.New("manager: request exceeds size limit")
	errRequestIDInvalid   = errors.New("manager: request id could not be decoded")
	errResponseIDTooLarge = errors.New("manager: response exceeds size limit")
	errResponseIDInvalid  = errors.New("manager: response request id could not be decoded")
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
// at a time across the manager, each attempt (wait plus inner call) bounded by
// verifyAttemptTimeout. Waiters leave promptly when ctx ends.
//
// If the attempt's context has ended by the time the inner verifier returns
// success, VerifyToken refuses that success and returns the context's error
// with a zero value instead. This does not promise that nothing is committed
// after a context ends: the core's commit that follows a returned result is
// not tied to the context.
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

// VerifyToken runs at most one token verification at a time within
// verifyAttemptTimeout. A successful inner result is refused when the attempt's
// context had ended by the time the verifier returned; any inner error is
// returned unchanged.
func (s *serializedTokens) VerifyToken(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error) {
	if err := ctx.Err(); err != nil {
		return custody.PeerEvidence{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, verifyAttemptTimeout)
	defer cancel()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-callCtx.Done():
		return custody.PeerEvidence{}, callCtx.Err()
	}
	if err := callCtx.Err(); err != nil {
		return custody.PeerEvidence{}, err
	}
	ev, err := s.inner.VerifyToken(callCtx, token, audience)
	if err != nil {
		return custody.PeerEvidence{}, err
	}
	if err := callCtx.Err(); err != nil {
		return custody.PeerEvidence{}, err
	}
	return ev, nil
}

// serializedLists wraps a ListVerifier so that at most one verification runs
// at a time across the manager, each attempt (wait plus inner call) bounded by
// verifyAttemptTimeout. Waiters leave promptly when ctx ends.
//
// If the attempt's context has ended by the time the inner verifier returns
// success, VerifyCustodyList refuses that success and returns the context's
// error with a zero value instead. This does not promise that nothing is
// committed after a context ends: the core's commit that follows a returned
// result is not tied to the context.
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

// VerifyCustodyList runs at most one list verification at a time within
// verifyAttemptTimeout. A successful inner result is refused when the attempt's
// context had ended by the time the verifier returned; any inner error is
// returned unchanged.
func (s *serializedLists) VerifyCustodyList(ctx context.Context, listDocument, listBundle []byte) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	callCtx, cancel := context.WithTimeout(ctx, verifyAttemptTimeout)
	defer cancel()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-callCtx.Done():
		return time.Time{}, callCtx.Err()
	}
	if err := callCtx.Err(); err != nil {
		return time.Time{}, err
	}
	integratedAt, err := s.inner.VerifyCustodyList(callCtx, listDocument, listBundle)
	if err != nil {
		return time.Time{}, err
	}
	if err := callCtx.Err(); err != nil {
		return time.Time{}, err
	}
	return integratedAt, nil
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

// steadySafeClock wraps Options.Now with a shared non-decreasing wall-clock
// ceiling. Manager loops call now (where panics propagate to runLoop recovery),
// while the custody core receives coreNow so a clock panic inside a core
// critical section that does not defer its custody unlock cannot permanently
// deadlock the custody mutex.
type steadySafeClock struct {
	mu      sync.Mutex
	base    func() time.Time
	latest  time.Time
	onPanic func()
}

func newSteadySafeClock(base func() time.Time, onPanic func()) *steadySafeClock {
	return &steadySafeClock{base: base, onPanic: onPanic}
}

func (c *steadySafeClock) now() time.Time {
	t := c.base().Round(0)
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.After(c.latest) {
		c.latest = t
	}
	return c.latest
}

func (c *steadySafeClock) coreNow() (out time.Time) {
	defer func() {
		if recover() != nil {
			if c.onPanic != nil {
				c.onPanic()
			}
			c.mu.Lock()
			out = c.latest
			c.mu.Unlock()
		}
	}()
	return c.now()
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

// responseRequestIDEnvelope is the strict top-level shape of a hand-off
// response used to verify request_id before passing bytes to Handoff.Accept.
type responseRequestIDEnvelope struct {
	V          json.RawMessage   `json:"v"`
	RequestID  custody.RequestID `json:"request_id"`
	CreatedAt  json.RawMessage   `json:"created_at"`
	Card       json.RawMessage   `json:"card"`
	Enc        json.RawMessage   `json:"enc"`
	Ciphertext json.RawMessage   `json:"ciphertext"`
	Sig        json.RawMessage   `json:"sig"`
}

func checkStrictTopLevelObject(raw []byte, requiredKey string, keyHint int, errInvalid error) error {
	tokDec := json.NewDecoder(bytes.NewReader(raw))
	first, err := tokDec.Token()
	if err != nil || first != json.Delim('{') {
		return errInvalid
	}
	seenKeys := make(map[string]struct{}, keyHint)
	hasRequired := false
	for tokDec.More() {
		kTok, err := tokDec.Token()
		if err != nil {
			return errInvalid
		}
		key, ok := kTok.(string)
		if !ok {
			return errInvalid
		}
		if _, dup := seenKeys[key]; dup {
			return errInvalid
		}
		seenKeys[key] = struct{}{}
		if key == requiredKey {
			hasRequired = true
		}
		var skip json.RawMessage
		if err := tokDec.Decode(&skip); err != nil {
			return errInvalid
		}
	}
	end, err := tokDec.Token()
	if err != nil || end != json.Delim('}') {
		return errInvalid
	}
	if _, err := tokDec.Token(); err != io.EOF {
		return errInvalid
	}
	if !hasRequired {
		return errInvalid
	}
	return nil
}

// decodeRequestID extracts request_id from a hand-off request that
// Handoff.Answer just accepted. It enforces the request size limit before
// parsing and rejects unknown fields, duplicate top-level keys and trailing
// data.
func decodeRequestID(requestBytes []byte) (custody.RequestID, error) {
	if int64(len(requestBytes)) > maxRequestObjectBytes {
		return custody.RequestID{}, errRequestIDTooLarge
	}
	if err := checkStrictTopLevelObject(requestBytes, "request_id", 7, errRequestIDInvalid); err != nil {
		return custody.RequestID{}, err
	}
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

// decodeResponseRequestID extracts request_id from a hand-off response before
// passing it to Handoff.Accept. It enforces the response size limit before
// parsing and rejects unknown fields, duplicate top-level keys and trailing
// data.
func decodeResponseRequestID(responseBytes []byte) (custody.RequestID, error) {
	if int64(len(responseBytes)) > maxResponseObjectBytes {
		return custody.RequestID{}, errResponseIDTooLarge
	}
	if err := checkStrictTopLevelObject(responseBytes, "request_id", 7, errResponseIDInvalid); err != nil {
		return custody.RequestID{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(responseBytes))
	dec.DisallowUnknownFields()
	var env responseRequestIDEnvelope
	if err := dec.Decode(&env); err != nil {
		return custody.RequestID{}, errResponseIDInvalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return custody.RequestID{}, errResponseIDInvalid
	}
	return env.RequestID, nil
}
