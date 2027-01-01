//go:build cloud_gcp

// Package attestation: GCP Confidential Space variant.
//
// Confidential Space exposes an attestation-token issuer at the
// container-side address `http://localhost/v1/token` (a privileged Unix
// socket inside the container; not the metadata server). It returns a
// Google-signed OIDC JWT whose claims include:
//
//	image_digest         OCI digest of the workload image — analogue of PCR0
//	image_reference      "us-central1-docker.pkg.dev/.../enclave:latest" or
//	                     whatever tag/digest was set on the VM
//	image_signatures     cosign signatures attached to the image (if any)
//	submods.confidential_space.support_attributes  whether the launcher
//	                     is in a supported config
//	nonces[]             caller-supplied freshness tokens
//
// We bind the workload's TLS leaf and live TLS session into the JWT by putting
// the leaf fingerprint and RFC 9266 tls-exporter channel binding in the
// Confidential Space nonce list, alongside the device-key blob hash, optional
// receipt-key fingerprint, and caller-supplied freshness nonce. Server-derived
// commitments precede the caller-controlled slot, with one exception: a
// receipt-key request ends with the labelled receipt-key entry (see
// receiptKeyNoncePrefix), after that slot. Clients verify the JWT
// against Google's public keys, check `image_digest` matches the published
// digest, and check the live TLS cert's SHA-256 and SAME-session exporter
// appear in `nonces[]`.
// Nothing binds a relay's separate client-facing TLS session to the enclave's
// exporter value, closing G6 while keeping the leaf binding as defense in depth.
// Same binding chain as the AWS COSE document, with JWT signatures instead of
// COSE_Sign1.
//
// We hand-roll the HTTP call (no Google SDK) for the same reason as
// elsewhere — keeps the binary small and the auditable surface tight.
package attestation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// teeserverSocket is the Unix socket the Confidential Space launcher
// exposes inside the workload container for on-demand attestation
// tokens. URL goes through `http://teeserver/...` — the host portion
// is ignored since the http.Client below uses a custom DialContext
// that always dials the Unix socket.
//
// Earlier draft used `http://localhost/v1/token` which gave a connect
// refused because there's nothing on TCP localhost:80; CSP exposes the
// launcher API only via this Unix socket.
const teeserverSocketPath = "/run/container_launcher/teeserver.sock"
const attestationTokenURL = "http://teeserver/v1/token" // #nosec G101 -- URL, not a secret.
// Kind names the receipt wire format of documents minted by this backend.
const Kind = "gcp-cs-jwt"

// receiptKeyNoncePrefix labels the Confidential Space eat_nonce entry that
// carries the gateway's own receipt-key commitment ("rkv1" + lowercase hex(C)).
// On GCP both receipt-key tokens and live GET /attestation?nonce=... tokens
// share the same "quill-cloud" audience and eat_nonce list, so plain hex
// membership cannot distinguish a gateway-placed receipt key from a caller's
// nonce. Every other entry buildTokenRequest produces — including the caller
// nonce, which is hex-encoded here — consists solely of lowercase hex digits
// ([0-9a-f]), and 'r', 'k', and 'v' are not hex digits, so no caller-supplied
// value can ever equal or begin with this prefix.
const receiptKeyNoncePrefix = "rkv1"

var requestToken = requestTokenFromLauncher
var launcherTokens = newPublicTokenQueue(4, launcherQueueWait, 30*time.Second)

// afterYieldForTest, if non-nil, runs in mint right after lending the active
// slot to a waiting custody mint and before waiting for its return. It is nil
// in production and exists only so a test can hold the lender in that gap
// deterministically.
var afterYieldForTest func()

// afterAdmissionForTest can pause a custody-enabled public caller before its
// registration, to exercise custody starts/finishes in that interval.
var afterAdmissionForTest func()

// publicStepForTest exposes scheduling boundaries without context callbacks.
// It is nil in production. Only the "reading" hook runs under mu; tests use
// that hook to hold the indivisible reading/admission step. "reserved" runs
// before locking and "refused" runs on reservation exhaustion, without mu.
var publicStepForTest func(string, []byte)

// launcherQueueWait bounds how long a caller waits for the launcher while
// another token is being minted. Google's issuer occasionally takes 8 to 15 s
// in some regions; with a 5 s wait, every caller queued behind one such mint
// answered 503 even though that mint succeeded. 15 s lets a waiter ride out
// most of that tail. It is a best-effort improvement, not a guarantee: the
// caller's own mint still follows, and consecutive slow mints can exhaust it.
// Callers bound their total time with their own deadline, which both the wait
// and the mint honor (public /attestation: attestationResponseBudget).
const launcherQueueWait = 15 * time.Second

// The launcher serializes issuance and can finish after a caller times out.
// Bound both waiting callers and queue time; never retry or share nonce-bound tokens.
//
// Asking begins at the epoch reading under mu, atomically with admission;
// a caller held up before that step has not been seen by the queue. From
// asking until its own mint starts, an admitted public caller waits through
// at most one custody mint (peer, document, or drop credential), including one
// already running at that reading. Before either taking a free slot or borrowing
// one, custody waits until all public callers charged for an earlier custody
// mint have started or left. Before taking mu, an enabled arrival tries one
// of five reservations without waiting; if none is available it refuses at once
// with the queue-full result. A reservation is returned after the mutex is
// released, on either result. This can refuse an arrival while a place is free:
// while holders of reservations are on their way to the free places, and also
// while reservations of earlier arrivals that were themselves refused have not
// been returned yet. A burst that starts with no reservation outstanding and
// sees no departure admits as many as it would have without reservations; only
// which of the simultaneous arrivals get the places can differ. How long a
// holder that the scheduler pauses keeps its reservation is not bounded.
// The five admission places and time limits stay unchanged. With custody off,
// mint bypasses all fairness bookkeeping. There is no custody service-time
// guarantee under continuing public traffic: its context can expire. The manager
// retries with back-off and withdraws a document it cannot refresh.
type tokenQueue struct {
	admitted    chan struct{}
	active      chan struct{}
	waitTimeout time.Duration
	mintTimeout time.Duration
	// internal is held by the one custody mint that is waiting or running.
	internal chan struct{}
	// yield is how a caller of mint that has just obtained the active slot
	// gives it to a waiting custody mint. It sends the channel on which it
	// then waits to be given the slot back, together with its wait context's
	// done channel so endInternal knows whether the lender is still waiting.
	yield chan slotLoan

	// Enabled once at startup, before serving; never disabled. Publishing the
	// flag after initialization makes concurrent reads safe.
	custodyEnabled atomic.Bool
	enableOnce     sync.Once
	// Even between custody mints, odd while one is running.
	custodyEpoch atomic.Uint64

	// At most cap(admitted) reservation holders, cap(admitted) admitted public
	// callers and the single custody caller can hold or wait for mu (11 total).
	// A caller transitioning from reserved to admitted counts only once. Critical
	// sections touch at most cap(admitted) entries; no logging, issuer calls,
	// context methods, hand-backs or other waits run under it.
	mu             sync.Mutex
	reservations   chan struct{}        // bounds arrivals before reading/admission; enabled only
	public         map[*publicWait]bool // true if this caller has waited through custody
	publicMinting  int                  // admitted public callers that have left the waiting registry
	custodyRunning bool
	changed        chan struct{}
}

type publicWait struct{ waiting bool }

// EnableCustodyMints is called by custody startup before starting its manager
// and before the gateway serves requests. The flag is only ever set: disabling
// it would let new public callers escape accounting for in-flight custody.
func EnableCustodyMints() { launcherTokens.enableCustody() }

func (q *tokenQueue) enableCustody() {
	q.enableOnce.Do(func() {
		q.reservations = make(chan struct{}, cap(q.admitted))
		q.public = make(map[*publicWait]bool, cap(q.admitted))
		q.changed = make(chan struct{}, 1)
		q.custodyEnabled.Store(true)
	})
}

func (q *tokenQueue) arrivePublic(epoch uint64) *publicWait {
	w := &publicWait{waiting: true}
	q.mu.Lock()
	defer q.mu.Unlock()
	// The epoch is read atomically with admission. A mint running then, or starting
	// before registration (even if it finishes too), charges this caller.
	// waitPublic also waits for admitted-but-unregistered callers, so a second
	// custody mint cannot pass them in that gap.
	q.public[w] = epoch&1 != 0 || epoch != q.custodyEpoch.Load()
	q.notifyPublic()
	return w
}

// There is only one custody waiter. A buffered wakeup coalesces changes and
// costs O(1), without closing/reallocating a channel for each public caller.
func (q *tokenQueue) notifyPublic() {
	select {
	case q.changed <- struct{}{}:
	default:
	}
}

func (q *tokenQueue) leavePublic(w *publicWait) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if w.waiting {
		w.waiting = false
		delete(q.public, w)
		q.publicMinting++
		q.notifyPublic()
	}
}

func (q *tokenQueue) finishPublic(w *publicWait) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if w.waiting {
		delete(q.public, w)
	} else {
		q.publicMinting--
	}
	// Release admission with removal, so the registry never exceeds the
	// number of places and waitPublic can distinguish pending registration.
	<-q.admitted
	q.notifyPublic()
}

// internal is held throughout this wait and acquisition, so no other custody
// mint can charge a caller between this check and taking/borrowing the slot.
// A later arrival reads an even epoch until this mint's marking pass, and
// can only be charged for this mint. No recheck while holding active is needed:
// waiting there for pending registration could strand the caller needing it.
func (q *tokenQueue) waitPublic(ctx context.Context) error {
	for {
		q.mu.Lock()
		// An admitted caller may not have registered yet. Already minting
		// public callers need no charge, but still hold an admission place.
		blocked := len(q.public)+q.publicMinting < len(q.admitted)
		for _, waited := range q.public { // at most cap(admitted), normally five
			blocked = blocked || waited
		}
		q.mu.Unlock()
		if !blocked {
			return nil
		}
		select {
		case <-q.changed:
		case <-ctx.Done():
			return errors.Join(ErrIssuerUnavailable, ctx.Err())
		}
	}
}

// slotLoan is what a caller of mint sends on yield when it lends the active
// slot to a waiting custody mint.
type slotLoan struct {
	// back is an unbuffered channel on which endInternal hands the slot straight
	// back to the lender.
	back chan struct{}
	// done is the lender's wait context Done channel; it closes when the
	// lender's wait ends.
	done <-chan struct{}
}

// newTokenQueue constructs a queue with both lanes enabled. The process-wide
// queue starts public-only; startup explicitly enables its custody lane.
func newTokenQueue(waiters int, waitTimeout, mintTimeout time.Duration) *tokenQueue {
	q := newPublicTokenQueue(waiters, waitTimeout, mintTimeout)
	q.enableCustody()
	return q
}

func newPublicTokenQueue(waiters int, waitTimeout, mintTimeout time.Duration) *tokenQueue {
	return &tokenQueue{
		admitted:    make(chan struct{}, waiters+1),
		active:      make(chan struct{}, 1),
		waitTimeout: waitTimeout,
		mintTimeout: mintTimeout,
		internal:    make(chan struct{}, 1),
		yield:       make(chan slotLoan),
	}
}

func (q *tokenQueue) mint(ctx context.Context, body []byte) ([]byte, error) {
	return q.mintWith(ctx, body, nil)
}

// mintWith is mint with the launcher call chosen by the caller (nil: the token
// endpoint). Raw TDX evidence uses it so that every public launcher call shares
// the same admission places, single active slot and time limits.
func (q *tokenQueue) mintWith(ctx context.Context, body []byte, request func(context.Context, []byte) ([]byte, error)) ([]byte, error) {
	if request == nil {
		request = requestToken
	}
	started := time.Now()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	custody := q.custodyEnabled.Load()
	var epoch uint64
	if custody {
		select {
		case q.reservations <- struct{}{}:
		default:
			if publicStepForTest != nil {
				publicStepForTest("refused", body)
			}
			log.Printf("attestation.gcp_issuer outcome=queue_full")
			return nil, fmt.Errorf("%w: queue full", ErrIssuerUnavailable)
		}
		if publicStepForTest != nil {
			publicStepForTest("reserved", body)
		}
		q.mu.Lock()
		epoch = q.custodyEpoch.Load()
		if publicStepForTest != nil {
			publicStepForTest("reading", body)
		}
	}
	select {
	case q.admitted <- struct{}{}:
	default:
		if custody {
			q.mu.Unlock()
			<-q.reservations
		}
		log.Printf("attestation.gcp_issuer outcome=queue_full")
		return nil, fmt.Errorf("%w: queue full", ErrIssuerUnavailable)
	}
	if custody {
		q.mu.Unlock()
		<-q.reservations
	}
	if !custody {
		defer func() {
			<-q.admitted
			// A boot-time ordinary credential call may overlap activation.
			// Custody treats it as pending until it leaves. Wake that waiter.
			if q.custodyEnabled.Load() {
				q.notifyPublic()
			}
		}()
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, q.waitTimeout)
	defer cancelWait()
	var waiter *publicWait
	if custody {
		if afterAdmissionForTest != nil {
			afterAdmissionForTest()
		}
		waiter = q.arrivePublic(epoch)
		defer q.finishPublic(waiter)
		if publicStepForTest != nil {
			publicStepForTest("registered", body)
		}
	}
	select {
	case q.active <- struct{}{}:
	case <-waitCtx.Done():
		log.Printf("attestation.gcp_issuer outcome=queue_timeout queue_ms=%d", time.Since(started).Milliseconds())
		return nil, errors.Join(ErrIssuerUnavailable, waitCtx.Err())
	}
	if custody && publicStepForTest != nil {
		publicStepForTest("acquired", body)
	}
	// An eligible custody mint waiting when this caller obtains the slot goes
	// first. waitPublic keeps an ineligible mint from receiving a loan. The
	// caller lends it the slot once and waits, inside the same wait limit, to
	// be given the slot back; once returned, the slot is never lent again. If the
	// limit runs out first it answers as it would behind any slow
	// mint, and endInternal sees waitCtx.Done() closed and releases active.
	// With no custody mint waiting, the caller keeps the slot directly.
	loan := slotLoan{back: make(chan struct{}), done: waitCtx.Done()}
	select {
	case q.yield <- loan:
		if afterYieldForTest != nil {
			afterYieldForTest()
		}
		select {
		case <-loan.back:
		case <-waitCtx.Done():
			log.Printf("attestation.gcp_issuer outcome=queue_timeout queue_ms=%d", time.Since(started).Milliseconds())
			return nil, errors.Join(ErrIssuerUnavailable, waitCtx.Err())
		}
	default:
	}
	defer func() { <-q.active }()
	// Cancellation and an available slot can become ready simultaneously.
	// Parent Done can close before cancellation propagates to waitCtx.
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	if err := waitCtx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	cancelWait()
	queueMS := time.Since(started).Milliseconds()
	mintCtx, cancelMint := context.WithTimeout(ctx, q.mintTimeout)
	defer cancelMint()
	if err := mintCtx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	if custody {
		q.leavePublic(waiter)
		if publicStepForTest != nil {
			publicStepForTest("left", body)
		}
	}
	issuerStarted := time.Now()
	token, err := request(mintCtx, body)
	if err == nil {
		err = mintCtx.Err()
	}
	if err != nil {
		outcome := "issuer_error"
		if errors.Is(err, context.DeadlineExceeded) {
			outcome = "issuer_timeout"
		}
		if errors.Is(err, context.Canceled) {
			outcome = "canceled"
		}
		log.Printf("attestation.gcp_issuer outcome=%s queue_ms=%d issuer_ms=%d", outcome, queueMS, time.Since(issuerStarted).Milliseconds())
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	log.Printf("attestation.gcp_issuer outcome=ok queue_ms=%d issuer_ms=%d", queueMS, time.Since(issuerStarted).Milliseconds())
	return token, nil
}

// mintInternal is the way in for all custody tokens. It takes no public
// admission place. At most one custody call waits or runs; another is refused
// with ErrBoundTokenBusy. Its wait is bounded by ctx and the fairness rule
// above applies before both direct acquisition and a loan from a public caller.
//
// The mint itself has the same time limit as in mint. Its log lines have the
// same shape, with lane=internal at the end; they carry no audience, nonce or
// token either.
func (q *tokenQueue) mintInternal(ctx context.Context, body []byte) ([]byte, error) {
	if !q.custodyEnabled.Load() {
		return nil, errors.New("attestation/gcp: custody mint before startup enabled it")
	}
	started := time.Now()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case q.internal <- struct{}{}:
		defer func() { <-q.internal }()
	default:
		log.Printf("attestation.gcp_issuer outcome=busy lane=internal")
		return nil, ErrBoundTokenBusy
	}
	if err := q.waitPublic(ctx); err != nil {
		return nil, err
	}
	var loan slotLoan // non-zero when a caller of mint gave up the slot for this mint
	select {
	case q.active <- struct{}{}:
	case loan = <-q.yield:
	case <-ctx.Done():
		log.Printf("attestation.gcp_issuer outcome=queue_timeout queue_ms=%d lane=internal", time.Since(started).Milliseconds())
		return nil, errors.Join(ErrIssuerUnavailable, ctx.Err())
	}
	defer q.endInternal(loan)
	// Cancellation and the slot can become ready simultaneously.
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	queueMS := time.Since(started).Milliseconds()
	mintCtx, cancelMint := context.WithTimeout(ctx, q.mintTimeout)
	defer cancelMint()
	if err := mintCtx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	q.mu.Lock()
	q.custodyRunning = true
	q.custodyEpoch.Add(1)
	for waiter := range q.public {
		q.public[waiter] = true
	}
	q.mu.Unlock()
	defer func() {
		q.mu.Lock()
		q.custodyRunning = false
		q.custodyEpoch.Add(1)
		q.mu.Unlock()
	}()
	issuerStarted := time.Now()
	token, err := requestToken(mintCtx, body)
	if err == nil {
		err = mintCtx.Err()
	}
	if err != nil {
		outcome := "issuer_error"
		if errors.Is(err, context.DeadlineExceeded) {
			outcome = "issuer_timeout"
		}
		if errors.Is(err, context.Canceled) {
			outcome = "canceled"
		}
		log.Printf("attestation.gcp_issuer outcome=%s queue_ms=%d issuer_ms=%d lane=internal", outcome, queueMS, time.Since(issuerStarted).Milliseconds())
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	log.Printf("attestation.gcp_issuer outcome=ok queue_ms=%d issuer_ms=%d lane=internal", queueMS, time.Since(issuerStarted).Milliseconds())
	return token, nil
}

// endInternal gives up the active slot after a custody mint. Because it is
// deferred after releasing internal, internal stays held until the hand-back is
// settled. When a caller of mint lent the slot, endInternal waits until either
// the lender takes the slot straight back (keeping its place ahead of the other
// public waiters) or the lender's wait has ended (loan.done is closed); only in
// the second case is active released for whoever is next. Because loan.back is
// unbuffered and both sides select on the same done channel, exactly one
// outcome occurs.
func (q *tokenQueue) endInternal(loan slotLoan) {
	if loan.back != nil {
		select {
		case loan.back <- struct{}{}:
			return
		case <-loan.done:
		}
	}
	<-q.active
}

// Get returns the raw JWT bytes for the cmd/enclave handler to forward
// as Content-Type: application/jwt. Signature matches the AWS variant
// so cmd/enclave/main.go can call it under either build tag.
//
// nonce is optional client freshness. deviceBlob is hashed in to prove
// the device-key list bound at boot (parallels AWS UserData[:32]).
func Get(leafDER []byte, deviceBlob []byte, nonce []byte, channelBinding []byte, receiptKeyFP []byte) ([]byte, error) {
	return GetContext(context.Background(), leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP)
}

func GetContext(ctx context.Context, leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
	reqBody, err := buildTokenRequest(leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP)
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: marshal: %w", err)
	}
	return launcherTokens.mint(ctx, body)
}

// MintOIDCToken asks the Confidential Space launcher for a fresh attestation
// token suitable for workload-identity federation. The WIP provider, not this
// client, enforces the production-image and image-digest policy.
func MintOIDCToken(ctx context.Context, audience string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(audience) == "" {
		return nil, fmt.Errorf("attestation/gcp: audience is required")
	}
	body, err := json.Marshal(tokenRequest{Audience: audience, TokenType: "OIDC"})
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: marshal workload identity token: %w", err)
	}
	return launcherTokens.mint(ctx, body)
}

// MintCustodyOIDCToken mints the drop's workload-identity credential through
// the same custody admission and fairness budget as peer and document tokens.
func MintCustodyOIDCToken(ctx context.Context, audience string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(audience) == "" {
		return nil, fmt.Errorf("attestation/gcp: audience is required")
	}
	body, err := json.Marshal(tokenRequest{Audience: audience, TokenType: "OIDC"})
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: marshal workload identity token: %w", err)
	}
	return launcherTokens.mintInternal(ctx, body)
}

// The audiences of the tokens that key custody mints for itself. Nothing an
// outside caller sends ends up in a token with one of them: the public
// /attestation route mints for "quill-cloud" only (buildTokenRequest), and
// MintBoundToken takes its one nonce from this binary's own computation.
const (
	audienceSealing = "trustedrouter-sealing-key-v1"
	audiencePeer    = "trustedrouter-custody-peer-v1"
)

// boundMintLimit bounds a MintBoundToken call whose context has no deadline:
// waiting for public callers may consume this entire budget.
const boundMintLimit = 90 * time.Second

// MintBoundToken asks the launcher for a token with one of the custody
// audiences and exactly one nonce: the lowercase hex of binding.
//
// It accepts the two custody audiences and refuses every other string before
// the launcher is asked anything. The request goes through the launcher
// queue's internal lane (see tokenQueue.mintInternal): one such mint at a
// time, ErrBoundTokenBusy for a second concurrent call, and ahead of the
// public callers only when none has already waited through custody.
// A context without a deadline is given one of 90 seconds; a caller that
// needs less sets its own.
func MintBoundToken(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
	if audience != audienceSealing && audience != audiencePeer {
		return nil, errors.New("attestation/gcp: not a custody audience")
	}
	if _, bounded := ctx.Deadline(); !bounded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, boundMintLimit)
		defer cancel()
	}
	body, err := json.Marshal(tokenRequest{
		Audience:  audience,
		TokenType: "OIDC",
		Nonces:    []string{hex.EncodeToString(binding[:])},
	})
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: marshal bound token request: %w", err)
	}
	return launcherTokens.mintInternal(ctx, body)
}

func buildTokenRequest(leafDER []byte, deviceBlob []byte, nonce []byte, channelBinding []byte, receiptKeyFP []byte) (tokenRequest, error) {
	if receiptKeyFP != nil && len(receiptKeyFP) != sha256.Size {
		return tokenRequest{}, fmt.Errorf("attestation/gcp: receipt key fingerprint must be %d bytes", sha256.Size)
	}
	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)

	reqBody := tokenRequest{
		Audience:  "quill-cloud",
		TokenType: "OIDC",
		Nonces: []string{
			hex.EncodeToString(leafFP[:]),
			hex.EncodeToString(deviceHash[:]),
		},
	}
	if len(channelBinding) > 0 {
		reqBody.Nonces = append(reqBody.Nonces, hex.EncodeToString(channelBinding))
	}
	var receiptKeyHex string
	if receiptKeyFP != nil {
		receiptKeyHex = hex.EncodeToString(receiptKeyFP)
		reqBody.Nonces = append(reqBody.Nonces, receiptKeyHex)
	}
	if len(nonce) > 0 {
		reqBody.Nonces = append(reqBody.Nonces, hex.EncodeToString(nonce))
	}
	if receiptKeyFP != nil {
		reqBody.Nonces = append(reqBody.Nonces, receiptKeyNoncePrefix+receiptKeyHex)
	}
	return reqBody, nil
}

var launcherHTTP = &http.Client{
	Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", teeserverSocketPath)
		},
		MaxConnsPerHost: 1,
		MaxIdleConns:    1,
		IdleConnTimeout: 90 * time.Second,
	},
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
}

const maxTokenBytes = 64 << 10

func requestTokenFromLauncher(ctx context.Context, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", attestationTokenURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := launcherHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("attestation/gcp: token http %d", resp.StatusCode)
	}
	jwt, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenBytes+1))
	if err != nil {
		return nil, err
	}
	if len(jwt) == 0 || len(jwt) > maxTokenBytes {
		return nil, errors.New("attestation/gcp: invalid token size")
	}
	return jwt, nil
}

// tokenRequest is the body shape the CSP attestation server accepts.
// (Documented in https://cloud.google.com/confidential-computing/
//
//	confidential-space/docs/connect-external-resources#attestation-tokens.)
type tokenRequest struct {
	Audience  string   `json:"audience"`
	TokenType string   `json:"token_type"`       // "OIDC" | "PKI" | "AWS_PRINCIPALTAGS" | "AZURE_TOKEN_EXCHANGE"
	Nonces    []string `json:"nonces,omitempty"` // lowercase hex, except the last entry of a receipt-key request ("rkv1" + hex); we pack TLS-fp and device-blob-hash here
}
