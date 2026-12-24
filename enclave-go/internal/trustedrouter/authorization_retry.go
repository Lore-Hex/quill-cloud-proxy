package trustedrouter

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	defaultAuthorizeAttempts  = 3
	defaultAuthorizeBaseDelay = 500 * time.Millisecond
	defaultAuthorizeMaxDelay  = 4 * time.Second
	// A control-plane transaction has a 20-second wall-clock budget. Bound
	// the complete retry loop below the old 30-second per-attempt HTTP timeout
	// so retries cannot amplify one contention event into a minute-long stall.
	defaultAuthorizeBudget = spendlease.ReserveBudget
)

type retryPolicy struct {
	attempts    int
	baseDelay   time.Duration
	maxDelay    time.Duration
	totalBudget time.Duration
	sleep       func(context.Context, time.Duration) error
	retryable   func(error) bool
}

type authorizationInvocationContextKey struct{}

type authorizationInvocation struct {
	once    sync.Once
	nonce   string
	err     error
	mu      sync.Mutex
	claimed map[string]struct{}
	plans   map[string]*SpendLeaseAdmissionPlan
}

// WithAuthorizationInvocation marks a context as one public invocation. The
// nonce itself is generated lazily at the authorize decode seam, is sent to
// the control plane only, and is shared by every authorization made for that
// invocation. An item of a sealed job has another (sealedItemNonce).
func WithAuthorizationInvocation(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, authorizationInvocationContextKey{}, &authorizationInvocation{})
}

func explicitAuthorizationInvocation(ctx context.Context) *authorizationInvocation {
	if ctx != nil {
		invocation, _ := ctx.Value(authorizationInvocationContextKey{}).(*authorizationInvocation)
		return invocation
	}
	return nil
}

func authorizationInvocationFromContext(ctx context.Context) *authorizationInvocation {
	if invocation := explicitAuthorizationInvocation(ctx); invocation != nil {
		return invocation
	}
	return &authorizationInvocation{}
}

func (i *authorizationInvocation) invocationNonce() (string, error) {
	i.once.Do(func() {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			i.err = fmt.Errorf("trustedrouter: generate invocation nonce: %w", err)
			return
		}
		i.nonce = hex.EncodeToString(random[:])
	})
	return i.nonce, i.err
}

func (i *authorizationInvocation) claimPlan(idempotencyKey string, plan *SpendLeaseAdmissionPlan) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if registered := i.plans[idempotencyKey]; registered != plan {
		return false
	}
	if i.claimed == nil {
		i.claimed = make(map[string]struct{})
	}
	if _, exists := i.claimed[idempotencyKey]; exists {
		return false
	}
	i.claimed[idempotencyKey] = struct{}{}
	return true
}

func defaultAuthorizeRetryPolicy() retryPolicy {
	return retryPolicy{
		attempts:    defaultAuthorizeAttempts,
		baseDelay:   defaultAuthorizeBaseDelay,
		maxDelay:    defaultAuthorizeMaxDelay,
		totalBudget: defaultAuthorizeBudget,
		sleep:       sleepContext,
	}
}

// idempotencyKeySourceGateway is the authorize body's idempotency_key_source
// (quill-router GatewayAuthorizeRequest, E4 R1) for a key this enclave
// minted. The enclave asserts only what it knows: a key it was handed (the
// caller's Idempotency-Key, or an internal derivation such as a fusion
// sub-request) carries no mark and the router classifies it as legacy,
// today's treatment. The router excludes the field from its idempotency
// fingerprint, so marking a key never changes a replay.
const idempotencyKeySourceGateway = "gateway"

// authorizationIdempotencyKey returns the candidate the caller supplied, or a
// freshly minted key (minted=true) when the candidate is empty.
func authorizationIdempotencyKey(candidate string) (key string, minted bool, err error) {
	if candidate = strings.TrimSpace(candidate); candidate != "" {
		return candidate, false, nil
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", false, fmt.Errorf("trustedrouter: generate authorization idempotency key: %w", err)
	}
	return "tr-gateway-" + hex.EncodeToString(random[:]), true, nil
}

// gatewayMintedIdempotencyKey is whether key, now in use for req, was minted
// by this enclave: either just now, or earlier by Stage C, which writes its
// minted key back onto the request before it can fall back to the ordinary
// authorize (req.MintedIdempotencyKey, read only while it still equals key).
func gatewayMintedIdempotencyKey(req *qtypes.OpenAIChatRequest, key string, minted bool) bool {
	return minted || (req != nil && key != "" && req.MintedIdempotencyKey == key)
}

// markIdempotencyKeySource adds idempotency_key_source=gateway to an
// authorize body whose key this enclave minted, and nothing otherwise.
func markIdempotencyKeySource(body map[string]any, minted bool) {
	if minted {
		body["idempotency_key_source"] = idempotencyKeySourceGateway
	}
}

func (c *Client) postJSONWithRetry(
	ctx context.Context,
	path string,
	payload any,
	out any,
	policy retryPolicy,
) error {
	_, err := c.postJSONWithRetryAtEndpoint(ctx, path, payload, out, policy)
	return err
}

func (c *Client) postJSONWithRetryAtEndpoint(
	ctx context.Context,
	path string,
	payload any,
	out any,
	policy retryPolicy,
) (int, error) {
	return c.postJSONWithRetryFromEndpoint(ctx, path, payload, out, policy, -1)
}

func (c *Client) postJSONWithRetryFromEndpoint(
	ctx context.Context,
	path string,
	payload any,
	out any,
	policy retryPolicy,
	pinnedEndpoint int,
) (int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return pinnedEndpoint, err
	}
	return c.postJSONBytesWithRetryFromEndpoint(ctx, path, body, out, policy, pinnedEndpoint, "")
}

func (c *Client) postJSONBytesWithRetryAtEndpoint(
	ctx context.Context,
	path string,
	body []byte,
	out any,
	policy retryPolicy,
	bootAuthHeader string,
) (int, error) {
	return c.postJSONBytesWithRetryFromEndpoint(ctx, path, body, out, policy, -1, bootAuthHeader)
}

func (c *Client) postJSONBytesWithRetryFromEndpoint(
	ctx context.Context,
	path string,
	body []byte,
	out any,
	policy retryPolicy,
	pinnedEndpoint int,
	bootAuthHeader string,
) (int, error) {
	retryCtx := ctx
	cancel := func() {}
	if policy.totalBudget > 0 {
		retryCtx, cancel = context.WithTimeout(ctx, policy.totalBudget)
	}
	defer cancel()

	policy = normalizeRetryPolicy(policy)
	shouldRetry := policy.retryable
	if shouldRetry == nil {
		shouldRetry = retryableAuthorizationError
	}
	var lastRetryableErr error
	// body is reused verbatim for every attempt. A retry goes around the fast
	// path's nodes, signed for the path that it is sent to.
	for attempt := 1; attempt <= policy.attempts; attempt++ {
		attemptCtx, completeShadowAttempt := c.beginShadowAttempt(retryCtx, path)
		attemptBootAuth := bootAuthHeader
		if attempt > 1 {
			attemptCtx, attemptBootAuth = c.aroundNodes(attemptCtx, path, body, bootAuthHeader)
		}
		selectedEndpoint, err := c.postJSONBytesWithBootAuthAtEndpoint(
			attemptCtx, path, body, out, pinnedEndpoint, attemptBootAuth,
		)
		if completeShadowAttempt != nil {
			completeShadowAttempt(err, err != nil && shouldRetry(err))
		}
		if selectedEndpoint >= 0 {
			pinnedEndpoint = selectedEndpoint
		}
		if err == nil {
			return pinnedEndpoint, nil
		}
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil && lastRetryableErr != nil {
			return pinnedEndpoint, lastRetryableErr
		}
		if attempt == policy.attempts || !shouldRetry(err) {
			return pinnedEndpoint, err
		}
		lastRetryableErr = err

		delay := authorizationRetryDelay(attempt, policy, retryAfterDuration(err))
		status := 0
		var controlErr *ControlPlaneError
		if errors.As(err, &controlErr) {
			status = controlErr.StatusCode
		}
		fmt.Fprintf(os.Stderr,
			"enclave.control_plane_retry path=%q status=%d attempt=%d next_attempt=%d delay_ms=%d\n",
			path,
			status,
			attempt,
			attempt+1,
			delay.Milliseconds(),
		)
		if err := policy.sleep(retryCtx, delay); err != nil {
			if ctx.Err() != nil {
				return pinnedEndpoint, ctx.Err()
			}
			return pinnedEndpoint, lastRetryableErr
		}
	}
	return pinnedEndpoint, fmt.Errorf("trustedrouter: retry loop exhausted")
}

func normalizeRetryPolicy(policy retryPolicy) retryPolicy {
	if policy.attempts < 1 {
		policy.attempts = 1
	}
	policy.baseDelay = max(policy.baseDelay, 0)
	policy.maxDelay = max(policy.maxDelay, 0)
	if policy.maxDelay > 0 {
		policy.baseDelay = min(policy.baseDelay, policy.maxDelay)
	}
	if policy.sleep == nil {
		policy.sleep = sleepContext
	}
	return policy
}

func retryableAuthorizationError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var controlErr *ControlPlaneError
	if !errors.As(err, &controlErr) {
		return false
	}
	switch controlErr.StatusCode {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		// An unstructured 500 is ambiguous, just like the other retryable 5xx.
		// Replays keep the exact body/idempotency key and the first authority.
		return true
	default:
		return false
	}
}

func retryAfterDuration(err error) time.Duration {
	var controlErr *ControlPlaneError
	if !errors.As(err, &controlErr) || controlErr.RetryAfter == "" {
		return 0
	}
	seconds, parseErr := strconv.ParseInt(controlErr.RetryAfter, 10, 32)
	if parseErr != nil || seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func authorizationRetryDelay(failedAttempt int, policy retryPolicy, retryAfter time.Duration) time.Duration {
	failedAttempt = max(failedAttempt, 1)
	if policy.maxDelay <= 0 {
		return 0
	}
	floor := min(retryAfter, policy.maxDelay)
	ceiling := max(policy.baseDelay, floor)
	for attempt := 1; attempt < failedAttempt && ceiling < policy.maxDelay; attempt++ {
		if ceiling > policy.maxDelay/2 {
			ceiling = policy.maxDelay
			break
		}
		ceiling *= 2
	}
	ceiling = min(ceiling, policy.maxDelay)
	if ceiling <= floor {
		return floor
	}
	return floor + fullJitter(ceiling-floor)
}

func fullJitter(ceiling time.Duration) time.Duration {
	if ceiling <= 0 {
		return 0
	}
	random, err := rand.Int(rand.Reader, big.NewInt(int64(ceiling)+1))
	if err != nil {
		return ceiling / 2
	}
	return time.Duration(random.Int64())
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
