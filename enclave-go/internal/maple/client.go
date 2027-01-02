// Package maple supervises the measured Transport V2 helper. It never falls
// back to bearer-only HTTPS or trusts a caller-supplied backend or measurement.
package maple

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
)

const (
	Model                    = "deepseek-v4-1-flash-1017-uncensored"
	Flash1214Model           = "deepseek-v4-1-flash-1214"
	Flash1214UncensoredModel = "deepseek-v4-1-flash-1214-uncensored"
	ErgoModel                = "ergo"
	InklingUncensoredModel   = "inkling-2-small-uncensored"
	requestLimit             = 16 * 1024 * 1024
	responseLimit            = 64 * 1024 * 1024
	lineLimit                = 1024 * 1024
	concurrency              = 32
	childUID                 = 65200
	sharedUID                = childUID + concurrency
)

var slots = make(chan uint32, concurrency)

// ManagedModel accepts only native IDs with a model-specific encrypted path.
func ManagedModel(id string) bool {
	return id == Model || id == Flash1214Model || id == Flash1214UncensoredModel ||
		id == ErgoModel || id == InklingUncensoredModel
}

// Start's failures before the helper answers. Each is a fixed string with no
// request, credential or provider text. StartFailure recognises exactly these
// and StartFailureClass gives each a fixed log label (errorClass in
// cmd/enclave).
var (
	ErrCapacityExhausted    = errors.New("maple: encrypted adapter capacity exhausted")
	ErrAdapterUnavailable   = errors.New("maple: encrypted adapter unavailable")
	ErrInvalidAdapterStatus = errors.New("maple: invalid encrypted adapter status")
	// The helper's front-enclave attestation was refused: an invalid Nitro
	// document, or a PCR0 neither pinned nor found in Maple's signed history,
	// which includes the history being unreachable.
	ErrAttestationRejected     = errors.New("maple: front enclave attestation rejected")
	ErrRequestFailed           = errors.New("maple: encrypted request failed before a response")
	ErrResponseStartTimeout    = errors.New("maple: encrypted response did not start in time")
	ErrAdapterSetupFailed      = errors.New("maple: encrypted adapter setup failed")
	ErrAdapterInputRejected    = errors.New("maple: encrypted adapter rejected its input")
	ErrUpstreamErrorUnreadable = errors.New("maple: upstream error response unreadable")
)

var startFailures = []struct {
	err   error
	class string
}{
	{ErrCapacityExhausted, "maple_capacity_exhausted"},
	{ErrAdapterUnavailable, "maple_adapter_unavailable"},
	{ErrInvalidAdapterStatus, "maple_no_adapter_status"},
	{ErrAttestationRejected, "maple_attestation_rejected"},
	{ErrRequestFailed, "maple_request_failed"},
	{ErrResponseStartTimeout, "maple_response_start_timeout"},
	{ErrAdapterSetupFailed, "maple_adapter_setup_failed"},
	{ErrAdapterInputRejected, "maple_adapter_input_rejected"},
	{ErrUpstreamErrorUnreadable, "maple_upstream_error_unreadable"},
	{ErrTunnelUnused, "maple_tunnel_unused"},
}

// adapterFailures maps the reason in the helper's `{"error":"<reason>"}` line
// (maple-transport writes one when it fails before any status line) to a fixed
// error. An unknown reason is an invalid status: helper text never leaves here.
// The keys must equal maple-transport's PRE_STATUS_REASONS (a test checks).
var adapterFailures = map[string]error{
	"attestation_rejected":         ErrAttestationRejected,
	"encrypted_request_failed":     ErrRequestFailed,
	"response_start_timeout":       ErrResponseStartTimeout,
	"request_timeout":              ErrResponseStartTimeout,
	"client_initialization_failed": ErrAdapterSetupFailed,
	"invalid_policy":               ErrAdapterSetupFailed,
	"request_construction_failed":  ErrAdapterSetupFailed,
	"invalid_send_budget":          ErrAdapterSetupFailed,
	"request_read_failed":          ErrAdapterInputRejected,
	"request_too_large":            ErrAdapterInputRejected,
	"invalid_request":              ErrAdapterInputRejected,
	"invalid_request_fields":       ErrAdapterInputRejected,
	"invalid_credential":           ErrAdapterInputRejected,
	"invalid_cache_root":           ErrAdapterInputRejected,
	"missing_body":                 ErrAdapterInputRejected,
	"invalid_body":                 ErrAdapterInputRejected,
	"unsupported_request":          ErrAdapterInputRejected,
	"encode_failed":                ErrAdapterInputRejected,
	// Maple answered with an error status, and its error body could not be
	// read within bounds before the helper would have relayed that status.
	"error_body_timeout":    ErrUpstreamErrorUnreadable,
	"encrypted_body_failed": ErrUpstreamErrorUnreadable,
	"error_body_too_large":  ErrUpstreamErrorUnreadable,
}

// errorCodes are the Maple error codes an error status line may carry: the
// `error.code` values OpenSecret uses to say why it refused a request. They
// must equal maple-transport's ERROR_CODES (a test checks).
var errorCodes = map[string]bool{
	"usage_limit_reached":            true,
	"free_tier_token_limit_exceeded": true,
	"model_not_available_on_plan":    true,
	"internal_account_required":      true,
	"rate_limit_exceeded":            true,
	"unsupported_value":              true,
	"context_length_exceeded":        true,
}

// ErrorCode returns code when it is one of Maple's known error codes, and ""
// otherwise, so only a fixed vocabulary leaves this package.
func ErrorCode(code string) string {
	if errorCodes[code] {
		return code
	}
	return ""
}

// StartFailure returns the fixed start failure err is, or wraps, and nil for
// anything else. Callers get the package's own value, never err itself, so no
// text added around it can travel further.
func StartFailure(err error) error {
	for _, known := range startFailures {
		if errors.Is(err, known.err) {
			return known.err
		}
	}
	return nil
}

// StartFailureClass is StartFailure's fixed log label, or "".
func StartFailureClass(err error) string {
	for _, known := range startFailures {
		if errors.Is(err, known.err) {
			return known.class
		}
	}
	return ""
}

// startBudget bounds attestation plus encrypted response headers.
var startBudget = 125 * time.Second

// requestBudget is how long a request may take in all, unless its answer may
// take longer (streamhttp.WithAnswerLimit).
const requestBudget = 10 * time.Minute

func init() {
	for i := range uint32(concurrency) {
		slots <- childUID + i
	}
	for range sharedRequests {
		sharedSlots <- sharedUID
	}
}

type process struct {
	stdout io.ReadCloser
	wait   func() error
}

type processStarter func(context.Context, []byte, uint32) (process, error)

// Start accepts a server-authorized opaque workspace scope, never a request
// field. Empty scopes get fresh roots and cannot share a provider prompt cache.
// The caller must close the body, including on cancellation or translation error.
//
// Requests share one helper and its session with Maple (sharedAdapter). One
// whose ctx carries a check (internal/sendcheck) has a helper and a session of
// its own: the check is asked before everything that the helper sends until
// Maple's answer begins (sendGuard), and its refusal is returned as it is.
func Start(ctx context.Context, key, scope string, body []byte) (int, io.ReadCloser, error) {
	if sendcheck.Present(ctx) {
		return start(ctx, key, scope, body, startProcess)
	}
	return shared.start(ctx, key, scope, body, startProcess)
}

// OpensOwnSession reports whether Start always opens a session with Maple for a
// request with ctx alone: if it carries a check.
func OpensOwnSession(ctx context.Context) bool { return sendcheck.Present(ctx) }

type ownSessionTurnKey struct{}

// WithOwnSessionTurn has Start call turn before it opens a session for a request
// alone that was to share one: when there is no shared helper and none can be
// started. If turn returns an error, so does Start, and no session is opened.
func WithOwnSessionTurn(ctx context.Context, turn func() error) context.Context {
	return context.WithValue(ctx, ownSessionTurnKey{}, turn)
}

// OwnSessionTurn calls the turn that ctx carries, if any.
func OwnSessionTurn(ctx context.Context) error {
	if turn, _ := ctx.Value(ownSessionTurnKey{}).(func() error); turn != nil {
		return turn()
	}
	return nil
}

func start(ctx context.Context, key, scope string, body []byte, launch processStarter) (int, io.ReadCloser, error) {
	return startIn(slots, ctx, key, scope, body, launch)
}

func startIn(slots chan uint32, ctx context.Context, key, scope string, body []byte, launch processStarter) (int, io.ReadCloser, error) {
	input, err := encodeInput(key, scope, body)
	if err != nil {
		return 0, nil, err
	}
	defer clear(input)
	var uid uint32
	select {
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case uid = <-slots:
	default:
		return 0, nil, ErrCapacityExhausted
	}
	ctx, cancel := context.WithTimeout(ctx, streamhttp.Total(ctx, requestBudget))
	// Until there is a helper to wait for, only the slot has to be given back.
	wait := sync.OnceValue(func() error { slots <- uid; return nil })
	relayed := false // the relay has the rest to do
	defer func() {
		if !relayed {
			cancel()
			_ = wait()
		}
	}()
	ctx, guard := withSendGuard(ctx, cancel)
	if err := sendcheck.Check(ctx); err != nil {
		return 0, nil, err
	}
	p, err := launch(ctx, input, uid)
	if err != nil {
		if refusal := guard.answer(false); refusal != nil {
			return 0, nil, refusal
		}
		return 0, nil, ErrAdapterUnavailable
	}
	var once sync.Once
	var waitErr error
	wait = func() error {
		once.Do(func() {
			// Whatever the wait does, the slot is free after it.
			defer func() { slots <- uid }()
			defer func() { _ = p.stdout.Close() }()
			defer cancel()
			waitErr = panicguard.ErrInternal // what a wait that does not return leaves
			waitErr = p.wait()
		})
		return waitErr
	}
	// Start-time budget includes attestation and encrypted response headers.
	var startTimedOut atomic.Bool
	startTimer := time.AfterFunc(startBudget, func() {
		startTimedOut.Store(true)
		cancel()
	})
	reader := bufio.NewReaderSize(p.stdout, lineLimit)
	statusLine, err := reader.ReadSlice('\n')
	startTimer.Stop()
	var header struct {
		Status int    `json:"status"`
		Error  string `json:"error"`
		Code   string `json:"code"`
	}
	parsed := err == nil && len(statusLine) <= 64 && json.Unmarshal(statusLine, &header) == nil
	begun := parsed && (header.Status == 200 || header.Status >= 400 && header.Status <= 599)
	if err := guard.answer(begun); err != nil {
		return 0, nil, err
	}
	if !begun {
		if failure, known := adapterFailures[header.Error]; parsed && header.Status == 0 && known {
			return 0, nil, failure
		}
		if startTimedOut.Load() {
			return 0, nil, ErrResponseStartTimeout
		}
		return 0, nil, ErrInvalidAdapterStatus
	}
	if header.Status != 200 {
		if err := finishProcess(reader, wait); err != nil {
			return 0, nil, err
		}
		// The body of an error status is Maple's error code when the helper
		// relayed one this package knows, and empty otherwise.
		return header.Status, io.NopCloser(strings.NewReader(ErrorCode(header.Code))), nil
	}
	r, w := io.Pipe()
	done := make(chan struct{})
	relayed = true
	go func() {
		defer close(done)
		var err error
		defer func() { _ = w.CloseWithError(err) }()
		defer panicguard.Catch("maple_relay", "", func(failure error) { err = failure })
		defer func() {
			cancel()
			_ = wait()
		}()
		err = relay(reader, w, wait)
	}()
	return 200, &responseBody{PipeReader: r, cancel: cancel, done: done}, nil
}

func encodeInput(key, scope string, body []byte) ([]byte, error) {
	if strings.TrimSpace(key) == "" || len(key) > 8192 || len(body) > requestLimit {
		return nil, errors.New("maple: invalid managed request")
	}
	var request map[string]json.RawMessage
	if json.Unmarshal(body, &request) != nil {
		return nil, errors.New("maple: invalid request body")
	}
	var model string
	var stream bool
	if json.Unmarshal(request["model"], &model) != nil || !ManagedModel(model) ||
		json.Unmarshal(request["stream"], &stream) != nil || !stream {
		return nil, errors.New("maple: model or transport is not release-pinned")
	}
	var root [32]byte
	if scope = strings.TrimSpace(scope); scope != "" {
		domain := "maple-cache-v1\x00"
		switch model {
		case Flash1214Model:
			domain = "maple-deepseek-v4-1-flash-1214-cache-v1\x00"
		case Flash1214UncensoredModel:
			domain = "maple-deepseek-v4-1-flash-1214-uncensored-cache-v1\x00"
		case ErgoModel:
			domain = "maple-ergo-cache-v1\x00"
		case InklingUncensoredModel:
			domain = "maple-inkling-2-small-uncensored-cache-v1\x00"
		}
		root = sha256.Sum256([]byte(domain + scope))
	} else if _, err := rand.Read(root[:]); err != nil {
		return nil, errors.New("maple: cannot isolate prompt cache")
	}
	defer clear(root[:])
	encoded, err := json.Marshal(struct {
		Key  string          `json:"api_key"`
		Root string          `json:"cache_root"`
		Body json.RawMessage `json:"body"`
	}{key, base64.StdEncoding.EncodeToString(root[:]), body})
	if err != nil || len(encoded) > requestLimit {
		clear(encoded)
		return nil, errors.New("maple: request exceeds adapter limit")
	}
	return encoded, nil
}

type responseBody struct {
	*io.PipeReader
	cancel context.CancelFunc
	done   <-chan struct{}
}

func (b *responseBody) Close() error {
	b.cancel()
	err := b.PipeReader.Close()
	<-b.done
	return err
}

// The Rust helper only emits DONE after authenticated encrypted EOF. Hold it
// again until successful helper exit so a crash cannot become a successful bill.
func relay(reader *bufio.Reader, out io.Writer, wait func() error) error {
	total := 0
	for {
		line, err := reader.ReadSlice('\n')
		total += len(line)
		if err != nil || total > responseLimit || len(line) > lineLimit {
			return errors.New("maple: encrypted stream incomplete or exceeds limit")
		}
		if bytes.Equal(line, []byte("data: [DONE]\n")) {
			if err := finishProcess(reader, wait); err != nil {
				return err
			}
			_, err := io.WriteString(out, "data: [DONE]\n\n")
			return err
		}
		if _, err := out.Write(line); err != nil {
			return errors.New("maple: consumer closed")
		}
	}
}

func finishProcess(reader io.Reader, wait func() error) error {
	tail, err := io.ReadAll(io.LimitReader(reader, 65))
	if err != nil || len(tail) > 64 || len(bytes.TrimSpace(tail)) != 0 {
		return errors.New("maple: unexpected adapter response tail")
	}
	if wait() != nil {
		return errors.New("maple: encrypted adapter failed")
	}
	return nil
}
