package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowobserve"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

type providerInvocationContextKey struct{}

var errEmptyUpstreamResponse = errors.New("empty upstream response")

type providerInvocation struct {
	reader        *io.PipeReader
	selectedRoute *selectedRouteTracker
	done          chan struct{}
	cancel        context.CancelFunc
	joinOnce      sync.Once
}

func startProviderInvocation(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	invokeOptions []llm.InvokeOptions,
	trEnabled bool,
	authorization *trustedrouter.Authorization,
	requestLogID string,
) *providerInvocation {
	providerCtx, cancel := answerContext(ctx)
	pr, pw := io.Pipe()
	selectedRoute := newSelectedRouteTracker()
	done := make(chan struct{})
	providerReq := *req
	go func() {
		defer close(done)
		invokeProviderStream(providerCtx, br, &providerReq, anthropicReq, pw, invokeOptions, trEnabled, authorization, selectedRoute, requestLogID, true, true)
	}()
	return &providerInvocation{reader: pr, selectedRoute: selectedRoute, done: done, cancel: cancel}
}

func (i *providerInvocation) abort(err error) {
	if i == nil {
		return
	}
	i.cancel()
	_ = i.reader.CloseWithError(err)
}

// join waits for the provider's final timing/shadow updates, logging, and pipe
// close, which can follow the final response frame. On success this can delay
// handler return and connection reuse, but not delivery of the response.
// Call abort before join to interrupt context-aware reads and blocked writes.
func (i *providerInvocation) join() {
	if i == nil {
		return
	}
	i.joinOnce.Do(func() {
		// A Client can ignore cancellation (including in an upstream read), so cap
		// cleanup rather than hanging the handler forever on a broken provider.
		// The cap applies once per invocation, including repeated cleanup calls.
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-i.done:
		case <-timer.C:
		}
	})
}

func withProviderInvocation(ctx context.Context, invocation *providerInvocation) context.Context {
	if invocation == nil {
		return ctx
	}
	return context.WithValue(ctx, providerInvocationContextKey{}, invocation)
}

func providerInvocationFromContext(ctx context.Context) *providerInvocation {
	if ctx == nil {
		return nil
	}
	invocation, _ := ctx.Value(providerInvocationContextKey{}).(*providerInvocation)
	return invocation
}

// mapleSessions paces the tries at Maple that open a session of their own, and
// mapleRequests those that share this gateway's session.
var mapleSessions, mapleRequests = maple.NewPace(), maple.NewSharedPace()

func maplePace(ctx context.Context) *maple.Pace {
	if maple.OpensOwnSession(ctx) {
		return mapleSessions
	}
	return mapleRequests
}

// ownMapleSession is the turn of a try that was to share a session and has to
// open one. It is in its time by then, so it does not wait. Maple's front turns
// away what is too much, and then this gateway's shared session with it.
func ownMapleSession(ctx context.Context) error {
	if isBatchExecutionContext(ctx) {
		return mapleSessions.Try(ctx)
	}
	return mapleSessions.TryAny()
}

// admitCandidate asks a candidate's circuit for an attempt. An item of a batch
// needs its turn at Maple first. If it has none right now it goes on
// (maple.ErrCapacityExhausted) to another provider of the same model. If none
// can take it now it waits here: before it takes up the circuit, whose one probe
// it would hold, and before the provider's time begins. If ctx ends first, the
// error is ctx's.
func admitCandidate(ctx context.Context, option llm.InvokeOptions, later []llm.InvokeOptions, tenant string) (*providerCircuitTicket, time.Duration, bool, error) {
	if option.Provider == "maple" && isBatchExecutionContext(ctx) {
		// This refusal is final. The circuit may admit an attempt a moment later,
		// but the item would have no turn for it.
		if wait, blocked := providerCircuits.Blocked(option, tenant); blocked {
			return nil, wait, false, nil
		}
		turn := maplePace(ctx).Wait
		if sameModelElsewhere(option, later, tenant) {
			turn = maplePace(ctx).Try
		}
		if err := turn(ctx); err != nil {
			return nil, 0, false, err
		}
	}
	ticket, wait, admitted := providerCircuits.Admit(option, tenant)
	return ticket, wait, admitted, nil
}

// sameModelElsewhere reports whether the candidates that come right after this
// one have its model at other providers, one of which can take an attempt now.
// It does not look beyond a candidate with another model or at the same provider,
// which would come first.
func sameModelElsewhere(option llm.InvokeOptions, later []llm.InvokeOptions, tenant string) bool {
	for _, next := range later {
		if next.Model != option.Model || next.Provider == option.Provider {
			return false
		}
		if _, blocked := providerCircuits.Blocked(next, tenant); !blocked {
			return true
		}
	}
	return false
}

func invokeProviderStream(
	ctx context.Context,
	br llm.Client,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	pw *io.PipeWriter,
	invokeOptions []llm.InvokeOptions,
	trEnabled bool,
	authorization *trustedrouter.Authorization,
	selectedRoute *selectedRouteTracker,
	requestLogID string,
	useLongLastCandidateBudget bool,
	allowTransientRetries bool,
) {
	options := invokeOptions
	if len(options) == 0 {
		options = []llm.InvokeOptions{{Model: req.Model}}
	}
	overallStart := time.Now()
	phases := requesttiming.FromContext(ctx)
	requestID := authorizationRequestID(authorization)
	var lastErr error
	finishFailure := func(err error) {
		selectedRoute.SetFailure(err)
		_ = pw.CloseWithError(err)
	}
	// Every caller runs this in a goroutine of its own and waits for the pipe.
	var held *providerCircuitTicket
	defer panicguard.Catch("provider", requestLogID, func(err error) {
		providerCircuits.Release(held) // a defect here says nothing about the provider
		finishFailure(err)
	})
	// Check the original requested ID before the candidate loop rewrites it.
	for _, o := range options {
		if trustedrouter.LocalEndpoint(req.Model) != "" || trustedrouter.LocalRoute(o.Model, o.UpstreamModel, o.EndpointID) {
			if req.Model != o.Model || len(options) != 1 || len(req.Models) != 0 ||
				!trustedrouter.LocalIdentity(o.Provider, o.Model, o.UpstreamModel, o.EndpointID, o.UsageType) || o.ProviderAPIKey != "" {
				finishFailure(&adapter.AdapterError{Status: 400, Context: "model", Message: "Local inference requires a single exact Credits route"})
				return
			}
			allowTransientRetries = false
		}
	}
	if req.Response != nil && req.Response.NativeCustom != nil {
		// Intersect with the already authorized candidates; never synthesize
		// an OpenAI route or put an unsupported provider on the wire.
		eligible := make([]llm.InvokeOptions, 0, len(options))
		for _, o := range options {
			model := strings.TrimPrefix(o.Model, "openai/")
			if o.Provider == "openai" && o.ProviderAPIKey == "" && strings.EqualFold(o.UsageType, "Credits") &&
				types.NativeCustomModel(o.Model) && model == strings.TrimPrefix(req.Model, "openai/") &&
				(o.UpstreamModel == "" || strings.TrimPrefix(o.UpstreamModel, "openai/") == model) {
				eligible = append(eligible, o)
			}
		}
		if len(eligible) == 0 {
			finishFailure(&adapter.AdapterError{Status: 400, Context: "tools", Message: "no authorized route supports native custom tools"})
			return
		}
		options = eligible
	}
	var winningProvider, winningModel, winningEndpoint string
	var winningBytes int
	var winningTTFBms, winningTotalMs int64
	attempted := 0
	circuitWait := time.Duration(-1)
	tenant := providerCircuitTenant(authorization)
	for i, option := range options {
		if err := ctx.Err(); err != nil {
			finishFailure(err)
			return
		}
		if option.Model == "" {
			option.Model = req.Model
		}
		// A candidate whose circuit refuses is skipped without calling the
		// provider; the next candidate takes over as if this one failed fast.
		// So is Maple, for an item of a batch that goes on without a turn there.
		circuitTicket, wait, admitted, turnErr := admitCandidate(ctx, option, options[i+1:], tenant)
		held = circuitTicket
		if errors.Is(turnErr, maple.ErrCapacityExhausted) {
			selectedRoute.RecordCircuitSkip(option, turnErr)
			continue
		}
		if turnErr != nil {
			finishFailure(turnErr)
			return
		}
		if !admitted {
			providerCircuits.skips.Add(1)
			if circuitWait < 0 || wait < circuitWait {
				circuitWait = wait
			}
			selectedRoute.RecordCircuitSkip(option, &providerCircuitOpenError{retryAfter: wait})
			fmt.Fprintf(os.Stderr,
				"enclave.provider_circuit_skip request_log_id=%q request_id=%q attempt=%d/%d model=%q provider=%q endpoint=%q\n",
				requestLogID, requestID, i+1, len(options), option.Model, option.Provider, option.EndpointID,
			)
			continue
		}
		attempted++
		selectedRoute.RecordCandidateAttempt(option)
		req.Model = option.Model
		if err := adapter.RejectUnsupportedN(req); err != nil {
			providerCircuits.Release(circuitTicket)
			lastErr = withInvokeAttemptError(err, option)
			fmt.Fprintf(os.Stderr,
				"enclave.invoke_complete request_log_id=%q request_id=%q outcome=fail attempts=%d fallbacks=%d total_ms=%d last_err=%q\n",
				requestLogID, requestID, i+1, i, time.Since(overallStart).Milliseconds(), errorClass(err),
			)
			finishFailure(lastErr)
			return
		}
		// The TTFB budget exists to fall over to the next candidate fast; the LAST
		// candidate has nothing to fall over to, so give it a longer budget for slow
		// reasoning first bytes. Candidates behind open circuits are not "next".
		isLast := !laterCandidateAllowed(options[i+1:], req.Model, tenant)
		budget := firstByteBudget
		if isLast && useLongLastCandidateBudget {
			budget = finalCandidateFirstByteBudget
		}

		var err error
		var candidateWriter *routeSelectingWriter
		var attemptDuration time.Duration
		var ttfbMs int64
		var ttfbExpired bool
		var failedAt time.Time // when the last request failed, not when the wait after it ended
		// How the last request ended that was not held back, for the provider's
		// circuit: err, unless the check refused a later one. sentWriter is nil as
		// long as there was none.
		var sentErr error
		var sentWriter *routeSelectingWriter
		var sentExpired bool
		candidateDeadline := time.Now().Add(budget)
		for tryN := 0; ; tryN++ {
			attemptBudget := budget
			if tryN > 0 {
				// Backoff and earlier failures share the same pre-acceptance
				// budget. Never renew a five-minute wait after a slow 5xx.
				attemptBudget = time.Until(candidateDeadline)
				if attemptBudget <= 0 {
					break
				}
			}
			// Every try at Maple counts. An item of a batch had its turn for the
			// first one. All others do not wait.
			if option.Provider == "maple" && (tryN > 0 || !isBatchExecutionContext(ctx)) {
				maplePace(ctx).Count()
			}
			// A failed attested candidate must not lend its verification tier to a
			// later plain-TLS fallback that actually serves the response.
			ctx = llm.WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
			attemptCtx, cancelAttempt := context.WithCancel(ctx)
			var noTurn atomic.Bool
			if option.Provider == "maple" {
				attemptCtx = maple.WithOwnSessionTurn(attemptCtx, func() error {
					err := ownMapleSession(ctx)
					noTurn.Store(err != nil)
					return err
				})
			}
			var ttfbFired atomic.Bool
			ttfbTimer := time.AfterFunc(attemptBudget, func() {
				ttfbFired.Store(true)
				cancelAttempt()
			})
			attemptStart := time.Now()
			var ttfb time.Duration
			var ttfbCaptured bool
			candidateWriter = &routeSelectingWriter{
				w:         pw,
				streaming: req.Stream,
				tracker:   selectedRoute,
				option:    option,
				phases:    phases,
				onFirstByte: func() {
					ttfb = time.Since(attemptStart)
					ttfbCaptured = true
					ttfbTimer.Stop()
				},
				// The provider's 2xx head frees a half-open probe slot at
				// once, so a probe never holds its circuit for a whole
				// generation; only content (or completion) counts as the
				// success that closes the circuit. An accepted attempt that
				// errors before content is neither success nor failure.
				onHead:    func() { providerCircuits.ReleaseProbe(circuitTicket) },
				onContent: func() { providerCircuits.Succeed(circuitTicket) },
			}
			if x := shadowobserve.FromContext(ctx); x != nil {
				model := option.UpstreamModel
				if model == "" {
					model = option.Model
				}
				x.ProviderStart(shadowobserve.Route{Endpoint: option.EndpointID, Provider: option.Provider, Model: model}, i == 0 && tryN == 0)
				candidateWriter.shadow = x
				candidateWriter.content = &shadowobserve.ContentStream{}
			}
			candidateWriter.invocation = phases.InvokeStart()
			redactedCtx, redactError := upstreamerror.WithCredentialRedaction(attemptCtx, option.ProviderAPIKey)
			// A granted request notes whether this invocation asked the
			// network for a connection, so that a refusal the adapter made
			// before sending anything is not held against the provider.
			// An item of a sealed batch is sent only while the batch worker's
			// check on its context allows it, and notes when that check
			// refused a send, or allowed it when the time was over: an
			// adapter may have marked the provider as asked before it sent
			// anything, and may reword the error.
			// Other requests get exactly the context they had.
			var connections *upstreamtrace.Watch
			var sends *sendcheck.Watch
			invokeCtx := redactedCtx
			if authorization.AuctionGranted() {
				invokeCtx, connections = upstreamtrace.WithConnectionWatch(redactedCtx)
			}
			if authorization.ForSealedItem() {
				invokeCtx, sends = sendcheck.WithWatch(invokeCtx)
			}
			err = redactError(br.InvokeStreaming(invokeCtx, req, anthropicReq, candidateWriter, option))
			// Kept back here: Maple was not asked, whatever the adapter noted.
			withheld := (sends.HeldBack() || noTurn.Load()) && candidateWriter.BytesWritten() == 0
			if authorization.AuctionGranted() {
				// ctx and not attemptCtx: the wait for the first output ends
				// attemptCtx alone, and a provider that sent nothing in that
				// time has failed. Only the end of the invocation as a whole
				// is a cancellation. Whether the gateway's own end refused a
				// write is read from the writer, since an adapter may reword
				// the error it got.
				cancelled, refused := ctx.Err() != nil, candidateWriter.WriteRefused()
				counted, attempt := auctionProviderAttempt(err, candidateWriter.BytesWritten(), cancelled, refused, connections.Asked())
				// A request that the gateway kept back is no attempt on the
				// provider, as a refusal of the adapter's own is none.
				if counted && !withheld {
					authorization.RecordAuctionProviderAttempt(attempt)
				}
			}
			failedAt = time.Now()
			phases.InvokeComplete(candidateWriter.invocation)
			if candidateWriter.shadow != nil {
				candidateWriter.shadow.ProviderEnd(err == nil)
			}
			if err == nil && candidateWriter.BytesWritten() == 0 {
				// A write attempt selects the route (and lets the caller commit the
				// response head) before the underlying writer reports its byte count.
				// Preserve that commitment separately while converting a zero-byte
				// clean completion into a retryable upstream failure.
				err = errEmptyUpstreamResponse
			}
			attemptDuration = time.Since(attemptStart)
			ttfbTimer.Stop()
			cancelAttempt()
			ttfbExpired = ttfbFired.Load() && err != nil
			adapterErr := err
			if ttfbExpired {
				err = fmt.Errorf("llm/upstream: time-to-first-byte exceeded %s: %w", budget, err)
			}
			if !withheld {
				sentErr, sentWriter, sentExpired = err, candidateWriter, ttfbExpired
				if sends.HeldBackLater() {
					// The error is that of an earlier request in this call. If the
					// time has ended, it ended with the check for the next one.
					sentErr, sentExpired = adapterErr, false
				}
			}

			ttfbMs = int64(-1)
			if ttfbCaptured {
				ttfbMs = ttfb.Milliseconds()
			}
			outcome := "ok"
			errStr := ""
			upstreamStr := ""
			if err != nil {
				outcome = "fail"
				errStr = errorClass(err)
				// The provider's status and allowlisted code/param symbols
				// (upstreamerror.Diagnostic): never its message or body.
				upstreamStr = upstreamerror.Diagnostic(err)
			}
			fmt.Fprintf(os.Stderr,
				"enclave.invoke_attempt request_log_id=%q request_id=%q attempt=%d/%d try=%d model=%q provider=%q endpoint=%q outcome=%s ttfb_ms=%d total_ms=%d bytes=%d err=%q upstream=%q\n",
				requestLogID,
				requestID,
				i+1, len(options), tryN,
				option.Model, option.Provider, option.EndpointID,
				outcome,
				ttfbMs,
				attemptDuration.Milliseconds(),
				candidateWriter.BytesWritten(),
				errStr,
				upstreamStr,
			)
			// Retry the same provider on a transient pre-output failure only when
			// explicitly allowed. Orchestration calls disable this so 429/5xx moves
			// immediately to the next route/model instead of waiting on same-provider
			// backoff.
			if err == nil || candidateWriter.ResponseCommitted() || !allowTransientRetries || !isLast || !useLongLastCandidateBudget ||
				tryN >= maxTransientUpstreamRetries || !isTransientUpstreamError(err) {
				break
			}
			// A tripped circuit (open, or half-open and probing) gets one try:
			// a failed probe must reopen it after one round trip, not after
			// the same-provider backoff schedule.
			if providerCircuits.Tripped(circuitTicket) && providerDownFailure(err, false) {
				break
			}
			backoff := transientUpstreamBackoff(tryN)
			needed := time.Duration(0)
			quotaWait := waitsForQuotaMinute(ctx, authorization, option.Provider, err)
			if quotaWait {
				// A probe that waited would keep every other request away from
				// a provider that has just answered.
				if providerCircuits.Tripped(circuitTicket) {
					break
				}
				// Another provider may be available again since the first wait.
				if laterCandidateAllowed(options[i+1:], req.Model, tenant) {
					break
				}
				backoff, needed = quotaMinuteWait(time.Now()), providerQuotaMinAttempt
			}
			if time.Until(candidateDeadline) <= backoff+needed {
				break
			}
			retryStart := phases.Now()
			retryErr := sleepBeforeTransientRetry(ctx, backoff)
			phases.RetryWaitDone(retryStart)
			if retryErr != nil {
				// Use the same failure/logging/billing path as an invocation that
				// returns context cancellation, without starting another attempt.
				err = retryErr
				if !withheld {
					sentErr = err
				}
				break
			}
			if quotaWait {
				if gone := answerWatchFrom(ctx).clientLeft(); gone != nil {
					err = gone
					break
				}
				// The provider may have gone down for others in the meantime.
				if providerCircuits.Tripped(circuitTicket) {
					break
				}
			}
		}
		if sentWriter == nil {
			// The gateway kept every request back. That says nothing about the
			// provider, whatever the error looks like: a refusal may read like a
			// timeout, and the time for a first output may have ended while the
			// check was asked.
			providerCircuits.Release(circuitTicket)
		} else {
			recordProviderCircuitOutcome(ctx, circuitTicket, option, sentErr, sentWriter,
				sentExpired && isLast && useLongLastCandidateBudget, requestLogID)
		}

		if err == nil {
			if candidateWriter.BytesWritten() == 0 {
				selectedRoute.Select(option)
			}
			winningProvider, winningModel, winningEndpoint = option.Provider, option.Model, option.EndpointID
			winningBytes = candidateWriter.BytesWritten()
			winningTTFBms = ttfbMs
			winningTotalMs = attemptDuration.Milliseconds()
			fmt.Fprintf(os.Stderr,
				"enclave.invoke_complete request_log_id=%q request_id=%q outcome=ok provider_used=%q model=%q endpoint=%q attempts=%d fallbacks=%d ttfb_ms=%d upstream_ms=%d total_ms=%d bytes=%d\n",
				requestLogID,
				requestID,
				winningProvider, winningModel, winningEndpoint,
				i+1, i,
				winningTTFBms,
				winningTotalMs,
				time.Since(overallStart).Milliseconds(),
				winningBytes,
			)
			_ = pw.Close()
			return
		}
		attemptErr := withInvokeAttemptErrorAt(err, option, failedAt)
		lastErr = preferredProviderError(lastErr, attemptErr)
		if gone, _ := answerGone(err); gone != nil {
			lastErr = attemptErr // no earlier provider's error ended the request
		}
		if !trEnabled || candidateWriter.ResponseCommitted() || !laterCandidateAllowed(options[i+1:], req.Model, tenant) || !retryableInvokeError(err) {
			fmt.Fprintf(os.Stderr,
				"enclave.invoke_complete request_log_id=%q request_id=%q outcome=fail attempts=%d fallbacks=%d total_ms=%d last_err=%q\n",
				requestLogID, requestID, i+1, i, time.Since(overallStart).Milliseconds(), errorClass(err),
			)
			// Once accepted, a failure belongs to the selected stream, not an earlier route.
			if candidateWriter.ResponseCommitted() {
				lastErr = attemptErr
			}
			finishFailure(lastErr)
			return
		}
		selectedRoute.RecordFallbackFailure(option, err)
	}
	if lastErr != nil {
		fmt.Fprintf(os.Stderr,
			"enclave.invoke_complete request_log_id=%q request_id=%q outcome=fail attempts=%d fallbacks=%d total_ms=%d last_err=%q\n",
			requestLogID, requestID, len(options), len(options)-1, time.Since(overallStart).Milliseconds(), errorClass(lastErr),
		)
		finishFailure(lastErr)
		return
	}
	if attempted == 0 {
		// Every candidate was behind an open circuit: no provider was called.
		circuitErr := &providerCircuitOpenError{retryAfter: max(circuitWait, 0), spent: polyphemusSelectionCharged(ctx)}
		fmt.Fprintf(os.Stderr,
			"enclave.invoke_complete request_log_id=%q request_id=%q outcome=fail attempts=0 fallbacks=0 total_ms=%d last_err=%q\n",
			requestLogID, requestID, time.Since(overallStart).Milliseconds(), errorClass(circuitErr),
		)
		finishFailure(circuitErr)
		return
	}
	selectedRoute.SignalReadyWithoutSelection()
	_ = pw.Close()
}

// Prefer the first parsed client error (4xx except 408/429); otherwise retain the last error.
func preferredProviderError(previous, current error) error {
	informative := func(err error) bool {
		d := upstreamerror.Parse(err)
		return d.Status >= 400 && d.Status < 500 && d.Status != 408 && d.Status != 429 && d.Parsed
	}
	if informative(previous) {
		return previous
	}
	return current
}

type invokeAttemptError struct {
	err    error
	option llm.InvokeOptions
	at     time.Time // when the attempt failed
}

func (e *invokeAttemptError) Error() string {
	if e == nil || e.err == nil {
		return ""
	}
	return e.err.Error()
}

func (e *invokeAttemptError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func withInvokeAttemptError(err error, option llm.InvokeOptions) error {
	return withInvokeAttemptErrorAt(err, option, time.Now())
}

func withInvokeAttemptErrorAt(err error, option llm.InvokeOptions, at time.Time) error {
	if err == nil {
		return nil
	}
	var existing *invokeAttemptError
	if errors.As(err, &existing) {
		return err
	}
	return &invokeAttemptError{err: err, option: option, at: at}
}

func invokeAttemptOption(err error) (llm.InvokeOptions, bool) {
	var attemptErr *invokeAttemptError
	if errors.As(err, &attemptErr) && attemptErr != nil {
		return attemptErr.option, true
	}
	return llm.InvokeOptions{}, false
}

func authorizationRequestID(authorization *trustedrouter.Authorization) string {
	if authorization == nil {
		return "anon"
	}
	if id := authorization.AuthorizationID; id != "" {
		return id
	}
	return "anon"
}

func errorClass(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "time-to-first-byte exceeded"):
		return "ttfb_exceeded"
	case strings.Contains(msg, "context canceled"):
		return "ctx_canceled"
	}
	// Maple's fixed start failures travel behind a generic message (llm/maple),
	// so they are recognised by value, not text. After the checks above: a
	// first-byte timeout or cancellation that cut a Maple start short is that,
	// not a helper fault.
	if class := maple.StartFailureClass(err); class != "" {
		return class
	}
	var setup *upstreamcert.SetupError
	var timeout net.Error
	if errors.As(err, &setup) && errors.As(setup.Err, &timeout) && timeout.Timeout() {
		switch setup.Phase {
		case "dial":
			return "connect_dial_timeout"
		case "tls":
			return "connect_tls_timeout"
		}
	}
	switch {
	case strings.Contains(msg, "context deadline exceeded"):
		return "ctx_deadline"
	case strings.Contains(strings.ToLower(msg), "http 5"):
		return "upstream_5xx"
	case strings.Contains(strings.ToLower(msg), "http 429"), strings.Contains(strings.ToLower(msg), "rate limit"):
		return "rate_limited"
	case strings.Contains(strings.ToLower(msg), "http 4"):
		return "upstream_4xx"
	}
	// Anything else used to be logged as the first 80 characters of the
	// message. An error's text is whatever its author put there -- a vendor's
	// rejection quoting the prompt, a decoder quoting the literal it choked on
	// -- and this enclave does not write prompts to a log. So the fallback is a
	// fixed word for the transport conditions worth telling apart, and
	// otherwise the error's Go TYPES, which say where it came from and hold
	// nothing anyone typed.
	lower := strings.ToLower(msg)
	for _, known := range transportErrorClasses {
		if strings.Contains(lower, known.marker) {
			return known.class
		}
	}
	return "other:" + errorTypeChain(err)
}

// transportErrorClasses maps a marker in an error's text to the FIXED word
// logged for it. What is logged is always a string from this table, never text
// from the error, so matching on a marker is safe whatever else the message
// holds. Ordered: the first match wins. The gateway's own conditions come
// first and keep the exact values they have always been logged under, because
// alerts and a test match on them.
var transportErrorClasses = []struct{ marker, class string }{
	{"empty upstream response", "empty upstream response"},
	{"provider circuit open", "provider_circuit_open"},
	{"first-byte budget exceeded", "user_model_first_byte_timeout"},
	{"thinking budget exceeded", "thinking_budget_exceeded"},
	{"attestation verification required", "attestation_required"},
	// Maple failures that are not one of internal/maple's labelled start
	// failures (errorClass checks those first). Neither label is in
	// providerCircuitTransportFailures, as before they had one.
	{"llm/maple: encrypted request verification failed", "maple_start_failed"},
	{"llm/maple: encrypted response incomplete or invalid", "maple_response_invalid"},
	// io.ErrClosedPipe: the gateway stopped reading this provider stream,
	// usually because the client side failed first. Not a provider failure.
	{"read/write on closed pipe", "downstream_closed"},
	{"cert fingerprint mismatch", "cert_fingerprint_mismatch"},
	{"peer pid mismatch", "sidecar_pid_mismatch"},
	{"unexpected eof", "unexpected_eof"},
	{"connection reset", "conn_reset"},
	{"connection refused", "conn_refused"},
	{"broken pipe", "broken_pipe"},
	{"i/o timeout", "io_timeout"},
	{"no such host", "dns_no_such_host"},
	{"certificate", "tls_certificate"},
	{"handshake", "tls_handshake"},
	{"goaway", "http2_goaway"},
	{"stream error", "http2_stream_error"},
	{"eof", "eof"},
}

// errorTypeChain names the Go type at each level of err's Unwrap chain, e.g.
// "*url.Error>*net.OpError>*os.SyscallError". Types only, at most four deep.
func errorTypeChain(err error) string {
	var names []string
	for depth := 0; err != nil && depth < 4; depth++ {
		switch err.(type) {
		case *settlementAttemptedError, *fusionRefundedProviderError, *hiddenUpstreamError:
			// Billing and visibility markers, not part of what failed.
		default:
			names = append(names, fmt.Sprintf("%T", err))
		}
		err = errors.Unwrap(err)
	}
	return strings.Join(names, ">")
}

type selectedRouteTracker struct {
	failure  error
	mu       sync.Mutex
	once     sync.Once
	ready    chan struct{}
	model    string
	endpoint string
	provider string
	attempts int
	selected bool
	routes   []routeAttempt
	failures []string
	// skipped counts candidates routed around because their provider
	// circuit refused, without an attempt.
	skipped int
}

type routeAttempt struct {
	model    string
	endpoint string
	provider string
}

func newSelectedRouteTracker() *selectedRouteTracker {
	return &selectedRouteTracker{ready: make(chan struct{})}
}

func (t *selectedRouteTracker) Select(option llm.InvokeOptions) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.selected = true
	if t.model == "" && option.Model != "" {
		t.model = option.Model
	}
	if t.endpoint == "" && option.EndpointID != "" {
		t.endpoint = option.EndpointID
	}
	if t.provider == "" && option.Provider != "" {
		t.provider = option.Provider
	}
	t.mu.Unlock()
	t.once.Do(func() {
		close(t.ready)
	})
}

func (t *selectedRouteTracker) Failure() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.failure
}

func (t *selectedRouteTracker) SetFailure(err error) {
	t.mu.Lock()
	t.failure = err
	t.mu.Unlock()
	t.SignalReadyWithoutSelection()
}

// Serialize the success head with a provider failure already available before it.
func (t *selectedRouteTracker) WriteStreamHead(w io.Writer) (error, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failure != nil {
		return t.failure, nil
	}
	return nil, writeResponseHead(w, 200, "text/event-stream")
}

func (t *selectedRouteTracker) HasSelection() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.selected
}

func (t *selectedRouteTracker) SignalReadyWithoutSelection() {
	if t == nil {
		return
	}
	t.once.Do(func() {
		close(t.ready)
	})
}

func (t *selectedRouteTracker) RecordCandidateAttempt(option llm.InvokeOptions) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.attempts++
	t.routes = append(t.routes, routeAttempt{
		model:    option.Model,
		endpoint: option.EndpointID,
		provider: option.Provider,
	})
	t.mu.Unlock()
}

func (t *selectedRouteTracker) AttemptedRoutes() []routeAttempt {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]routeAttempt(nil), t.routes...)
}

// Only pre-output failures that advance to another candidate are recorded.
// The class contains no provider response text, prompt, output or credential.
func (t *selectedRouteTracker) RecordFallbackFailure(option llm.InvokeOptions, err error) {
	if t == nil || err == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.failures) < 8 {
		class := errorClass(err)
		if diagnostic := upstreamerror.Diagnostic(err); diagnostic != "" {
			class += ";" + diagnostic
		}
		t.failures = append(t.failures, option.Provider+"|"+option.EndpointID+"|"+class)
	}
}

// RecordCircuitSkip records a candidate skipped because its provider circuit
// refused, or because an item of a batch went on without a turn there. It is
// listed with the fallback failures, so settlement analytics see what was routed
// around.
func (t *selectedRouteTracker) RecordCircuitSkip(option llm.InvokeOptions, err error) {
	if t == nil {
		return
	}
	t.RecordFallbackFailure(option, err)
	t.mu.Lock()
	t.skipped++
	t.mu.Unlock()
}

// RoutedAround is what settlement reports as route_fallbacks: the candidates
// routed around before the one that served, attempted (FallbackCount) or
// skipped by an open circuit. FallbackCount stays attempts only.
func (t *selectedRouteTracker) RoutedAround() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	skipped := t.skipped
	t.mu.Unlock()
	return t.FallbackCount() + skipped
}

func (t *selectedRouteTracker) Failures() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.failures...)
}

func (t *selectedRouteTracker) Ready() <-chan struct{} {
	if t == nil {
		ready := make(chan struct{})
		close(ready)
		return ready
	}
	return t.ready
}

func (t *selectedRouteTracker) Model(fallback string, authorization *trustedrouter.Authorization) string {
	if t != nil {
		t.mu.Lock()
		model := t.model
		t.mu.Unlock()
		if model != "" {
			return model
		}
	}
	if fallback != "" {
		return fallback
	}
	if authorization != nil {
		return authorization.Model
	}
	return ""
}

func (t *selectedRouteTracker) Endpoint(fallback string, authorization *trustedrouter.Authorization) string {
	if t != nil {
		t.mu.Lock()
		endpoint := t.endpoint
		t.mu.Unlock()
		if endpoint != "" {
			return endpoint
		}
	}
	if fallback != "" {
		return fallback
	}
	if authorization != nil {
		return authorization.EndpointID
	}
	return ""
}

func (t *selectedRouteTracker) Provider(fallback string, authorization *trustedrouter.Authorization) string {
	if t != nil {
		t.mu.Lock()
		provider := t.provider
		t.mu.Unlock()
		if provider != "" {
			return provider
		}
	}
	if fallback != "" {
		return fallback
	}
	if authorization != nil {
		return authorization.Provider
	}
	return ""
}

func (t *selectedRouteTracker) AttemptCount() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.attempts
}

func (t *selectedRouteTracker) FallbackCount() int {
	attempts := t.AttemptCount()
	if attempts <= 1 {
		return 0
	}
	return attempts - 1
}

var firstByteBudget = func() time.Duration {
	return parseFirstByteBudget(os.Getenv("QUILL_FIRST_BYTE_TIMEOUT_SECONDS"))
}()

func parseFirstByteBudget(raw string) time.Duration {
	if raw == "" {
		return 20 * time.Second
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return 20 * time.Second
}

// finalCandidateFirstByteBudget is the time-to-first-byte budget for the LAST/only
// candidate, shared by its pre-acceptance attempts and retry backoffs. The standard
// 20s budget exists to fall over to another candidate fast;
// on the last candidate there is NOTHING to fall over to, so this is not a
// fallover trigger but a HANG DETECTOR — it should sit on a "the upstream is
// genuinely dead" timescale (minutes), not a "switch providers" one (seconds).
//
// The enclave is a raw-TLS server whose request ctx is context.Background() (no
// deadline, no client-disconnect cancellation), so this budget is the only bound
// on how long we wait for the first byte. gpt-5.x / o-series reasoning models
// reason SILENTLY before emitting anything: observed production first-byte times
// for openai/gpt-5.5 are 60-87s on success, and under concurrent load one run
// took >120s and got cancelled -> user-facing 502. The previous 120s cap was
// still inside the legitimate-reasoning band. 300s clears the worst observed
// first byte (~87s) by >3x while still catching a truly hung upstream. Tunable
// via QUILL_FINAL_FIRST_BYTE_TIMEOUT_SECONDS.
var finalCandidateFirstByteBudget = func() time.Duration {
	if n, err := strconv.Atoi(os.Getenv("QUILL_FINAL_FIRST_BYTE_TIMEOUT_SECONDS")); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return 300 * time.Second
}()

// maxTransientUpstreamRetries bounds same-candidate retries on transient pre-output
// errors (rate limit / 5xx / dropped connection). Retrying is only ever done before
// the first output byte, so it never duplicates output or double-bills.
const maxTransientUpstreamRetries = 2

var sleepBeforeTransientRetry = func(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

func transientUpstreamBackoff(tryN int) time.Duration {
	switch {
	case tryN <= 0:
		return 1 * time.Second
	case tryN == 1:
		return 2 * time.Second
	default:
		return 4 * time.Second
	}
}

// isTransientUpstreamError reports whether a pre-output failure is worth retrying
// on the SAME provider (rate limit, 5xx, dropped connection). 4xx (malformed),
// client cancellation, and ttfb timeouts are not retried here. Neither is what the
// client sent wrong, whatever its text: a broken picture ends in an "unexpected EOF"
// each time that it is read.
func isTransientUpstreamError(err error) bool {
	if isClientInputError(err) {
		return false
	}
	if errors.Is(err, errEmptyUpstreamResponse) {
		return true
	}
	switch errorClass(err) {
	case "upstream_5xx", "rate_limited":
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "unexpected eof") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection refused")
}

type routeSelectingWriter struct {
	streaming   bool
	shadow      *shadowobserve.Execution
	content     *shadowobserve.ContentStream
	w           io.Writer
	tracker     *selectedRouteTracker
	option      llm.InvokeOptions
	bytes       int
	refused     bool
	committed   bool
	opened      bool
	onFirstByte func()
	onHead      func()
	onContent   func()
	headOnce    sync.Once
	contentOnce sync.Once
	phases      *requesttiming.Timer
	invocation  *requesttiming.Invocation
	firstByte   sync.Once
}

// head runs onHead once, when the provider answers with a 2xx head.
func (w *routeSelectingWriter) head() {
	if w.onHead != nil {
		w.headOnce.Do(w.onHead)
	}
}

// produced runs onContent once, at the first output byte.
func (w *routeSelectingWriter) produced() {
	w.head()
	if w.onContent != nil {
		w.contentOnce.Do(w.onContent)
	}
}

func (w *routeSelectingWriter) selectRoute() {
	// Acceptance ends the fallback budget. streamhttp independently bounds
	// silence before and between raw body bytes for the selected provider.
	w.phases.FirstByte(w.invocation)
	w.committed = true
	if w.onFirstByte != nil {
		w.firstByte.Do(w.onFirstByte)
	}
	w.tracker.Select(w.option)
}

func (w *routeSelectingWriter) UpstreamOpened() bool {
	w.opened = true
	w.head()
	if w.streaming {
		w.selectRoute()
	}
	return w.streaming
}

// UpstreamAnswered records a 2xx head from a client that buffers the whole
// body (upstreamerror.Answered). It never commits the response.
func (w *routeSelectingWriter) UpstreamAnswered() {
	w.opened = true
	w.head()
}

// Accepted reports whether the provider answered this attempt: a 2xx head
// (providers signal it through upstreamerror.Open) or any output.
func (w *routeSelectingWriter) Accepted() bool {
	return w != nil && (w.opened || w.committed || w.bytes > 0)
}

func (w *routeSelectingWriter) Write(p []byte) (int, error) {
	if w.shadow != nil && w.content.Feed(p) {
		w.shadow.Content(false)
	}
	if len(p) > 0 {
		w.selectRoute()
		w.produced()
	}
	n, err := w.w.Write(p)
	w.bytes += n
	if err != nil {
		w.refused = true
	}
	return n, err
}

func (w *routeSelectingWriter) ResponseCommitted() bool {
	return w != nil && w.committed
}

func (w *routeSelectingWriter) BytesWritten() int {
	if w == nil {
		return 0
	}
	return w.bytes
}

// WriteRefused reports whether the gateway's own end of the stream refused
// a write of the provider's output: the reader had been closed.
func (w *routeSelectingWriter) WriteRefused() bool {
	return w != nil && w.refused
}

// retryableInvokeError reports whether a failed provider attempt should fall
// over to the next authorized candidate. invokeProviderStream consults it ONLY
// before upstream acceptance (or the first write for buffered calls), so fallback never
// duplicates output or double-bills (a rejected attempt streams nothing and
// bills nothing).
//
// We fail over on ANY pre-output error, INCLUDING 4xx. In a large multi-
// provider catalog the dominant failure mode is "this provider doesn't serve
// this model on our account" — surfaced inconsistently as 400 "invalid model",
// 404 "model not found", or 401/403 (key/account not entitled) — and another
// authorized candidate very often DOES serve it. Declining to fail over on 4xx
// (the prior behavior) returned a user-facing 502 whenever the top-ranked
// provider merely lacked the model. The only cost of retrying a genuinely
// malformed request is that it's tried across candidates before returning its
// error — rare, and 4xx responses are cheap. (Output already streamed, client
// cancellation, and TTFB-budget cancellation are handled by the caller's
// response-commitment / context checks, not here.)
func retryableInvokeError(err error) bool {
	var aerr *adapter.AdapterError
	if asAdapterErr(err, &aerr) {
		return false
	}
	if isClientInputError(err) {
		return false
	}
	return err != nil
}

func writeStreamingProviderError(w io.Writer, routeType, requestID, model string, err error, hideDetails bool) error {
	return writeStreamingProviderErrorWithSettlement(w, routeType, requestID, model, err, hideDetails, nil)
}

// A known settlement/refund outcome belongs before the failure sentinel too.
// The caller supplies it only for a negotiated authorization.
func writeStreamingProviderErrorWithSettlement(w io.Writer, routeType, requestID, model string, err error, hideDetails bool, settlement *trustedrouter.SettleResult) error {
	return writeStreamingProviderErrorAs(w, routeType, requestID, model, err, &trustedrouter.Authorization{HidePublicMetadata: hideDetails}, settlement)
}

// streamErrorVisibility is the authorization a stream's terminal error is
// written under. An ordinary request keeps the bare visibility flag it has
// always had here. A granted item's error is written under its own
// authorization, so a provider the grant hides stays hidden in a stream too.
func streamErrorVisibility(authorization *trustedrouter.Authorization) *trustedrouter.Authorization {
	if authorization.AuctionGranted() {
		return authorization
	}
	return &trustedrouter.Authorization{HidePublicMetadata: hidesUpstreamIdentity(authorization)}
}

// writeStreamingProviderErrorAs writes a stream's terminal error with the
// visibility of the given authorization.
func writeStreamingProviderErrorAs(w io.Writer, routeType, requestID, model string, err error, visibility *trustedrouter.Authorization, settlement *trustedrouter.SettleResult) error {
	if settlement != nil && (routeType == "responses" || routeType == "chat.completions") {
		metadata := map[string]any{}
		if settlement.HasCost() {
			usage := map[string]any{}
			annotateUsageCost(usage, settlement)
			metadata["usage"] = usage
		}
		if settlement.TrustedRouterSettlement != nil {
			metadata["trusted_router_settlement"] = settlement.TrustedRouterSettlement
		}
		if len(metadata) > 0 {
			prefix := ""
			if routeType == "responses" {
				metadata["type"] = "trusted_router.settlement"
				prefix = "event: trusted_router.settlement\n"
			} else {
				metadata["id"], metadata["object"], metadata["model"], metadata["choices"], metadata["created"] = requestID, "chat.completion.chunk", model, []any{}, time.Now().Unix()
			}
			encoded, marshalErr := json.Marshal(metadata)
			if marshalErr != nil {
				return marshalErr
			}
			if _, writeErr := fmt.Fprintf(w, "%sdata: %s\n\n", prefix, encoded); writeErr != nil {
				return writeErr
			}
		}
	}
	_, errBody := providerErrorBody(err, visibility)
	if routeType == "messages" {
		if errBody["type"] == "provider_error" {
			errBody["type"] = "api_error"
		}
		encoded, marshalErr := json.Marshal(map[string]any{"type": "error", "error": errBody})
		if marshalErr != nil {
			return marshalErr
		}
		_, writeErr := fmt.Fprintf(w, "event: error\ndata: %s\n\n", encoded)
		return writeErr
	}
	if routeType == "responses" {
		return writeResponseFailed(w, requestID, model, errBody)
	}
	payload := map[string]any{
		"id": requestID, "object": "chat.completion.chunk", "model": model, "created": time.Now().Unix(),
		"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "error"}},
		"error":   errBody,
	}
	encoded, marshalErr := json.Marshal(payload)
	if marshalErr != nil {
		return marshalErr
	}
	if _, writeErr := fmt.Fprintf(w, "data: %s\n\n", encoded); writeErr != nil {
		return writeErr
	}
	_, writeErr := io.WriteString(w, "data: [DONE]\n\n")
	return writeErr
}

// writeResponseFailed ends a stream of /v1/responses that has no answer.
func writeResponseFailed(w io.Writer, responseID, model string, errBody map[string]any) error {
	payload := map[string]any{
		"type": "response.failed",
		"response": map[string]any{
			"id":         responseID,
			"object":     "response",
			"created_at": time.Now().Unix(),
			"model":      model,
			"status":     "failed",
			"error":      errBody,
		},
	}
	encoded, marshalErr := json.Marshal(payload)
	if marshalErr != nil {
		return marshalErr
	}
	if _, writeErr := fmt.Fprintf(w, "event: response.failed\ndata: %s\n\n", encoded); writeErr != nil {
		return writeErr
	}
	_, writeErr := io.WriteString(w, "data: [DONE]\n\n")
	return writeErr
}

func asAdapterErr(err error, target **adapter.AdapterError) bool {
	for cur := err; cur != nil; {
		if e, ok := cur.(*adapter.AdapterError); ok {
			*target = e
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := cur.(unwrapper)
		if !ok {
			break
		}
		cur = u.Unwrap()
	}
	return false
}
