package manager

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// ListPair is a fetched custody list document paired with its Sigstore bundle.
type ListPair struct {
	Document []byte
	Bundle   []byte
}

// Options configures a Manager. Every field is required.
//
// Store, Mint, Tokens, Lists and FetchLists must return promptly when their
// context ends. SelfClaims, Now, Rand and Logf have no context and must be
// quick local calls that do not block on network I/O.
type Options struct {
	// Store is the untrusted drop store. Every method must return promptly
	// when its context ends.
	Store Store
	// Mint requests an attestation token for audience and binding. It must
	// return promptly when ctx ends.
	Mint func(ctx context.Context, audience string, binding [32]byte) ([]byte, error)
	// SelfClaims extracts this instance's own digest, zone and instance id from
	// a token it just minted. It must be a quick local call.
	SelfClaims func(token []byte) (digest, zone, instanceID string, err error)
	// Tokens verifies peer attestation tokens. VerifyToken must return promptly
	// when its context ends.
	Tokens custody.TokenVerifier
	// Lists verifies custody list signatures. VerifyCustodyList must return
	// promptly when its context ends.
	Lists custody.ListVerifier
	// FetchLists fetches signed custody list pairs. It must return promptly
	// when ctx ends.
	FetchLists func(ctx context.Context) ([]ListPair, error)
	// Now returns the current platform time. It must be a quick local call and
	// must not panic. If it does panic, the panic propagates to the caller: no
	// clock or custody lock stays held, and the step that needed the reading
	// (an authorization, an export, a commit, or a publication) does not happen
	// and never proceeds on an old reading. Steps that completed before the
	// panic stay completed (for example, a custody list adopted earlier in the
	// same call). The manager's own loops are supervised and restarted after a
	// panic, whereas a caller that invokes the keyring returned by Keyring()
	// directly receives the panic itself.
	Now func() time.Time
	// Rand supplies randomness (crypto/rand.Reader in production). Read must be
	// a quick local call.
	Rand io.Reader
	// Logf records one structured custody log line. It must be a quick local
	// call.
	Logf func(format string, args ...any)
}

type publishedAnswer struct {
	body string
}

type startOutcome int

const (
	startDone startOutcome = iota
	startCanceled
	startRetry
	startPanicked
)

// Manager drives the custody core with background goroutines, timers, the drop
// storage protocol, token and list schedules, and the published /sealing-key
// answer.
type Manager struct {
	opts  Options
	store Store

	started atomic.Bool
	wg      sync.WaitGroup

	// Request-path state: SealingKey does one atomic pointer load; AskPeers
	// sets an atomic flag and sends a non-blocking wake.
	// tokensLoop publishes and withdraws; Run also clears on exit.
	published  atomic.Pointer[publishedAnswer]
	askPeers   atomic.Bool
	askPeersCh chan struct{}

	// requestsOutLoop remembers a successful request write.
	requestWritten atomic.Bool
	// tokensLoop records whether its latest document snapshot holds an epoch.
	hasEpoch atomic.Bool

	// Draining state remembered before startup and applied once keyring exists.
	// When bootHold is configured, drainMu also guards bootHold.context so
	// context updates serialize cleanly with startup publication.
	drainMu    sync.Mutex
	drainKnown bool
	draining   bool
	bootHold   *managerBootHold
	keyringRef *custody.Keyring
	// Run publishes the keyring only after startup completes.
	keyring atomic.Pointer[custody.Keyring]

	// Core objects created during Run startup.
	now            func() time.Time
	rand           *lockedReader
	wrappedTokens  *serializedTokens
	wrappedLists   *serializedLists
	identity       *custody.Identity
	selfDigest     string
	selfZone       string
	selfInstanceID string
	lists          *custody.ListState
	handoff        *custody.Handoff

	// bootIdentity is the identity of this process, pinned once: by
	// PinIdentity before Run, or else by the first start attempt that can
	// make one. A retried start and a refreshed peer token keep it, so the
	// boot id and the card's keys never change while the process lives.
	bootIdentity atomic.Pointer[custody.Identity]
	// pinnedBeforeRun is that identity once PinIdentity has pinned it; a
	// start attempt that makes the identity leaves it unset.
	pinnedBeforeRun atomic.Pointer[custody.Identity]

	// Current peer token, updated only by startup and tokensLoop.
	peerTokenMu sync.RWMutex
	peerToken   []byte
	proofToken  atomic.Pointer[proofToken]
	// card is the last peer token whose verified evidence was kept for this
	// identity: the card a shadow fact snapshot is signed with. It is
	// replaced when a newer token is verified and never cleared, so a token
	// refresh leaves the previous card in use until it expires.
	card            atomic.Pointer[proofToken]
	proofVerifyOnce sync.Once
	proofVerifyWake chan struct{}

	// Rate limiter for FetchLists (scheduled + RefreshList combined).
	listFetchMu    sync.Mutex
	listFetchTimes []time.Time

	// Names of this instance's own published request objects so requestsInLoop
	// skips them without reading from the store. Bounded to maxOwnRequestNames
	// and pruned by age (ownRequestMemory).
	ownReqMu sync.RWMutex
	ownReqs  map[string]time.Time

	// Bounded retirement deletion queue and manager-wide 100/minute deletion
	// rate limiter shared by cleanupLoop and stale create-lock deletion.
	deleteMu       sync.Mutex
	pendingDeletes []pendingDelete
	deleteTimes    []time.Time
	deleteWakeCh   chan struct{}

	// Wake channels between loops (buffered cap 1, non-blocking sends).
	docWakeCh      chan struct{}
	listAcceptedCh chan struct{}

	// Aggregated rate-limited logging counters.
	counts *summaryCounters

	frozenStartError atomic.Value // string, installed once with CompareAndSwap(nil, ...).

	// Constructor seams let package tests exercise otherwise unreachable failures.
	newKeyring          func(custody.KeyringOptions) (*custody.Keyring, error)
	newProtectedKeyring func(custody.KeyringOptions, custody.BootHoldOptions) (*custody.Keyring, error)
	newHandoff          func(custody.HandoffOptions) (*custody.Handoff, error)

	// Per-loop persistent state (retained across panic restarts; each owned by
	// its single loop goroutine).
	tokensState  tokensLoopState
	reqOutState  requestsOutState
	reqInState   requestsInState
	cleanupState cleanupLoopState

	// testMintExitGate, when non-nil in package tests, holds the mint worker
	// between sending its result and closing its done channel.
	testMintExitGate chan struct{}

	// Test observers are installed before Run and never changed while it runs.
	// They follow the same package-private convention as testMintExitGate.
	testLoopPass func(string)
	testLoopWait func(string, time.Duration)
}

// New validates options and returns a new Manager without starting any
// goroutine or performing I/O.
func New(options Options) (*Manager, error) {
	return newManager(options)
}

func newManager(options Options) (*Manager, error) {
	if options.Store == nil {
		return nil, errors.New("manager: Store is required")
	}
	if options.Mint == nil {
		return nil, errors.New("manager: Mint is required")
	}
	if options.SelfClaims == nil {
		return nil, errors.New("manager: SelfClaims is required")
	}
	if options.Tokens == nil {
		return nil, errors.New("manager: Tokens is required")
	}
	if options.Lists == nil {
		return nil, errors.New("manager: Lists is required")
	}
	if options.FetchLists == nil {
		return nil, errors.New("manager: FetchLists is required")
	}
	if options.Now == nil {
		return nil, errors.New("manager: Now is required")
	}
	if options.Rand == nil {
		return nil, errors.New("manager: Rand is required")
	}
	if options.Logf == nil {
		return nil, errors.New("manager: Logf is required")
	}
	return &Manager{
		opts:           options,
		store:          timeoutStore{inner: options.Store},
		askPeersCh:     make(chan struct{}, 1),
		deleteWakeCh:   make(chan struct{}, 1),
		docWakeCh:      make(chan struct{}, 1),
		listAcceptedCh: make(chan struct{}, 1),
		ownReqs:        map[string]time.Time{},
		counts:         newSummaryCounters(),
		reqInState:     newRequestsInState(),
		newKeyring:     custody.NewKeyring,
		newHandoff:     custody.NewHandoff,
	}, nil
}

// SealingKey returns the published /sealing-key JSON envelope, or false when
// no attested answer is ready. Its document content was compared once against
// the keyring and accepted list at the moment the result was installed; the
// content may change afterwards and is then replaced within the launcher
// budget. SealingKey is safe for the request path and performs one atomic
// pointer load with no lock and no copy.
func (m *Manager) SealingKey() (string, bool) {
	p := m.published.Load()
	if p == nil {
		return "", false
	}
	return p.body, true
}

// Status returns only atomic snapshots and compiled names. List and request
// progress survive loop restarts. The token loop clears publication on exit,
// but retains its last epoch observation during restart and shutdown: a held
// epoch then reports no_document. After Run stops these observations stay
// frozen, rather than claiming to track expiry without a running token loop.
func (m *Manager) Status() (state, lastError string) {
	if frozen, ok := m.frozenStartError.Load().(string); ok {
		lastError = frozen
	} else {
		lastError, _ = m.counts.lastOpError.Load().(string)
		// Load live history BEFORE rechecking the snapshot: a post-freeze live
		// write cannot escape, because the later load must see the snapshot.
		// A nil snapshot linearizes this observation before the freeze.
		if frozen, ok := m.frozenStartError.Load().(string); ok {
			lastError = frozen
		}
	}
	switch {
	case m.published.Load() != nil:
		state = "ready"
	case m.keyring.Load() == nil:
		state = "starting"
	case m.hasEpoch.Load():
		state = "no_document"
	case !m.lists.HasAccepted():
		state = "no_list"
	case !m.requestWritten.Load():
		state = "no_request"
	default:
		state = "no_epoch"
	}
	return
}

func (m *Manager) freezeStartError() {
	lastError, _ := m.counts.lastOpError.Load().(string)
	m.frozenStartError.CompareAndSwap(nil, lastError)
}

// AskPeers requests an out-of-band peer hand-off request soon (subject to the
// 30-second minimum interval and 3-active-request limit). It never blocks.
func (m *Manager) AskPeers() {
	m.askPeers.Store(true)
	select {
	case m.askPeersCh <- struct{}{}:
	default:
	}
}

// SetDraining sets or clears the drain state, passing it to the keyring once
// started and remembering it beforehand.
func (m *Manager) SetDraining(draining bool) {
	m.drainMu.Lock()
	defer m.drainMu.Unlock()
	m.drainKnown = true
	m.draining = draining
	if m.keyringRef != nil {
		m.keyringRef.SetDraining(draining)
	}
}

// Keyring returns the custody keyring, or nil until Run has initialized it.
func (m *Manager) Keyring() *custody.Keyring {
	return m.keyring.Load()
}

// Run initializes the instance identity, peer token, custody core and starts
// all manager loops. It blocks until ctx ends and every goroutine it started
// has returned, including any active mint worker (Run returns only after the
// worker's done channel has closed). When ctx ends, the published /sealing-key
// answer is cleared; a Mint that ignores cancellation holds Run (and the
// cleared, no longer refreshed answer) until Mint returns. No panic may escape
// Run.
func (m *Manager) Run(ctx context.Context) {
	if !m.started.CompareAndSwap(false, true) {
		return
	}
	defer m.published.Store(nil)
	defer func() {
		if recover() != nil {
			m.published.Store(nil)
			m.counts.countOpError("run_panic")
			m.logf("custody.error op=run_panic")
		}
	}()
	if ctx.Err() != nil {
		return
	}

	var backoff time.Duration
	for {
		if ctx.Err() != nil {
			return
		}
		outcome := m.runStartAttempt(ctx)
		switch outcome {
		case startDone:
			goto started
		case startCanceled:
			return
		case startPanicked:
			m.published.Store(nil)
			m.counts.recordStartError("start_panic")
			m.logf("custody.error op=start_panic")
			backoff = nextBackoff(backoff)
			if !m.waitLoop(ctx, "startup", backoff) {
				return
			}
		case startRetry:
			backoff = nextBackoff(backoff)
			if !m.waitLoop(ctx, "startup", backoff) {
				return
			}
		}
	}

started:
	m.freezeStartError()
	if ctx.Err() != nil {
		return
	}

	// 7. Log startup and launch all loops.
	m.logf("custody.started boot_id=%s digest=%s zone=%s", m.identity.BootID().String(), m.selfDigest, m.selfZone)

	loops := []struct {
		name string
		fn   func(context.Context)
	}{
		{name: "tokens", fn: m.tokensLoop},
		{name: "lists", fn: m.listsLoop},
		{name: "requests_out", fn: m.requestsOutLoop},
		{name: "requests_in", fn: m.requestsInLoop},
		{name: "cleanup", fn: m.cleanupLoop},
		{name: "summary", fn: m.summaryLoop},
	}
	m.wg.Add(len(loops))
	for _, loop := range loops {
		go m.runLoop(ctx, loop.name, loop.fn)
	}
	m.wg.Wait()
}

// runStartAttempt executes steps 1-6 of startup under panic recovery. Nothing
// is published to m.keyring until warm-up verification completes so that
// restarting from step 1 on a failure or panic loses nothing.
func (m *Manager) runStartAttempt(ctx context.Context) (outcome startOutcome) {
	defer func() {
		if recover() != nil {
			outcome = startPanicked
		}
	}()

	now := custody.NonDecreasing(m.opts.Now)
	randReader := &lockedReader{inner: m.opts.Rand}
	wrappedTokens := newSerializedTokens(m.opts.Tokens)
	wrappedLists := newSerializedLists(m.opts.Lists)

	// 1. Instance identity: the one pinned for the process, made and pinned
	// now if no attempt has made it yet.
	identity, err := m.pinnedIdentity(randReader)
	if err != nil {
		m.counts.recordStartError("new_identity")
		m.logf("custody.error op=new_identity")
		return startRetry
	}
	if ctx.Err() != nil {
		return startCanceled
	}

	// 2. Mint the first peer token.
	mintStart := now()
	peerToken, err := func() ([]byte, error) {
		mintCtx, cancel := context.WithTimeout(ctx, mintAttemptTimeout)
		defer cancel()
		return m.opts.Mint(mintCtx, custody.AudiencePeer, identity.Binding())
	}()
	if ctx.Err() != nil {
		return startCanceled
	}
	if err != nil {
		m.counts.recordStartError("mint_peer")
		m.logf("custody.error op=mint_peer")
		return startRetry
	}

	// 3. Extract own image digest, zone and instance id, and verify own peer
	// token once to warm the issuer key cache. In protected mode, verified
	// current self claims must match before constructing or publishing the
	// keyring.
	digest, zone, instanceID, err := m.opts.SelfClaims(peerToken)
	if ctx.Err() != nil {
		return startCanceled
	}
	var (
		peerEvidence custody.PeerEvidence
		verifyErr    error
	)
	if err == nil {
		peerEvidence, verifyErr = wrappedTokens.VerifyToken(ctx, peerToken, custody.AudiencePeer)
		if verifyErr != nil {
			if ctx.Err() != nil {
				return startCanceled
			}
			m.counts.recordStartError("verify_self_token")
			m.logf("custody.error op=verify_self_token")
			if m.bootHold != nil {
				return startRetry
			}
		}
		if ctx.Err() != nil {
			return startCanceled
		}
		if m.bootHold != nil && !verifiedSelfClaimsMatch(peerEvidence, identity, digest, zone, instanceID, now()) {
			err = errSelfClaimsMismatch
		}
	}
	if err != nil {
		m.counts.recordStartError("self_claims")
		m.logf("custody.error op=self_claims")
		return startRetry
	}

	// 4 & 5. Construct ListState, Keyring and Handoff with one non-decreasing clock.
	lists, err := custody.NewListState(digest, wrappedLists, now)
	if err != nil {
		m.counts.recordStartError("new_list_state")
		m.logf("custody.error op=new_list_state")
		return startRetry
	}

	keyring, initialCtx, err := m.buildStartKeyring(now, randReader, lists, identity, digest, zone, instanceID)
	if err != nil {
		m.counts.recordStartError("new_keyring")
		m.logf("custody.error op=new_keyring")
		return startRetry
	}

	handoff, err := m.newHandoff(custody.HandoffOptions{
		Identity:    identity,
		Keyring:     keyring,
		Lists:       lists,
		Tokens:      wrappedTokens,
		Now:         now,
		Rand:        randReader,
		RefreshList: m.refreshListOnDemand,
	})
	if err != nil {
		m.counts.recordStartError("new_handoff")
		m.logf("custody.error op=new_handoff")
		return startRetry
	}

	if m.bootHold != nil && !verifiedSelfClaimsMatch(peerEvidence, identity, digest, zone, instanceID, now()) {
		m.counts.countOpError("self_claims")
		m.logf("custody.error op=self_claims")
		return startRetry
	}

	m.now = now
	m.rand = randReader
	m.wrappedTokens = wrappedTokens
	m.wrappedLists = wrappedLists
	m.identity = identity
	m.selfDigest = digest
	m.selfZone = zone
	if m.bootHold != nil {
		m.selfInstanceID = instanceID
	}
	m.lists = lists
	m.handoff = handoff
	m.setPeerToken(peerToken)
	if verifyErr == nil {
		m.rememberProofToken(peerToken, peerEvidence)
	}
	m.tokensState.peerNextDue = mintStart.Add(peerTokenRefreshInterval)

	// Apply any draining state, context update or revocation recorded before
	// startup and publish the keyring.
	if err := m.publishStartKeyring(keyring, initialCtx); err != nil {
		m.counts.countOpError("new_keyring")
		m.logf("custody.error op=new_keyring")
		return startRetry
	}

	return startDone
}

// pinnedIdentity returns the identity of this process, making and pinning it
// the first time.
func (m *Manager) pinnedIdentity(random io.Reader) (*custody.Identity, error) {
	if identity := m.bootIdentity.Load(); identity != nil {
		return identity, nil
	}
	made, err := custody.NewIdentity(random)
	if err != nil {
		return nil, err
	}
	if !m.bootIdentity.CompareAndSwap(nil, made) {
		return m.bootIdentity.Load(), nil
	}
	return made, nil
}

// PinIdentity makes this process's identity before Run, so that its boot id
// and the keys of its card are fixed before any batch work of the process,
// and returns the boot id. It reports false when the randomness source
// failed; Run then makes the identity at its first start attempt. It
// performs no I/O.
func (m *Manager) PinIdentity() (custody.BootID, bool) {
	identity, err := m.pinnedIdentity(&lockedReader{inner: m.opts.Rand})
	if err != nil {
		return custody.BootID{}, false
	}
	m.pinnedBeforeRun.Store(identity)
	return identity.BootID(), true
}

// PinnedBootID returns the boot id of the identity PinIdentity pinned,
// without drawing any randomness. It reports false when PinIdentity has not
// pinned one, because it was not called or its draw failed, even if a start
// attempt has made the identity since: a boot whose identity was not pinned
// before Run reports no shadow facts.
func (m *Manager) PinnedBootID() (custody.BootID, bool) {
	identity := m.pinnedBeforeRun.Load()
	if identity == nil {
		return custody.BootID{}, false
	}
	return identity.BootID(), true
}

func (m *Manager) runLoop(ctx context.Context, name string, fn func(context.Context)) {
	defer m.wg.Done()
	if name == "tokens" {
		defer func() {
			m.published.Store(nil)
			m.tokensState.docWithdrawAt = time.Time{}
			m.tokensState.stopWorker()
		}()
	}
	for {
		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			fn(ctx)
		}()
		if !panicked || ctx.Err() != nil {
			return
		}
		m.counts.countOpError("loop_panic")
		m.logf("custody.error op=loop_panic loop=%s", name)
		if !m.waitLoop(ctx, "supervisor", panicRestartDelay) {
			return
		}
	}
}

func (m *Manager) logf(format string, args ...any) {
	defer func() {
		_ = recover()
	}()
	m.opts.Logf(format, args...)
}

func (m *Manager) getPeerToken() []byte {
	m.peerTokenMu.RLock()
	peerToken := bytes.Clone(m.peerToken)
	m.peerTokenMu.RUnlock()
	return peerToken
}

func (m *Manager) setPeerToken(peerToken []byte) {
	cloned := bytes.Clone(peerToken)
	m.peerTokenMu.Lock()
	m.proofToken.Store(nil)
	m.peerToken = cloned
	m.peerTokenMu.Unlock()
}

func (m *Manager) wakeDoc() {
	select {
	case m.docWakeCh <- struct{}{}:
	default:
	}
}

func (m *Manager) wakeListAccepted() {
	select {
	case m.listAcceptedCh <- struct{}{}:
	default:
	}
}

func (m *Manager) pruneOwnRequestsLocked(olderThan time.Time) {
	for name, at := range m.ownReqs {
		if !at.After(olderThan) {
			delete(m.ownReqs, name)
		}
	}
}

func (m *Manager) evictOldestOwnRequestLocked() {
	var oldestName string
	var oldestAt time.Time
	first := true
	for name, at := range m.ownReqs {
		if first || at.Before(oldestAt) || (at.Equal(oldestAt) && name < oldestName) {
			oldestName, oldestAt, first = name, at, false
		}
	}
	if !first {
		delete(m.ownReqs, oldestName)
	}
}

func (m *Manager) recordOwnRequest(name string, at time.Time) {
	cutoff := at.Add(-ownRequestMemory)
	m.ownReqMu.Lock()
	m.pruneOwnRequestsLocked(cutoff)
	if _, exists := m.ownReqs[name]; !exists {
		for len(m.ownReqs) >= maxOwnRequestNames {
			m.evictOldestOwnRequestLocked()
		}
	}
	m.ownReqs[name] = at
	m.ownReqMu.Unlock()
}

func (m *Manager) removeOwnRequest(name string) {
	m.ownReqMu.Lock()
	delete(m.ownReqs, name)
	m.ownReqMu.Unlock()
}

func (m *Manager) isOwnRequest(name string) bool {
	m.ownReqMu.RLock()
	_, ok := m.ownReqs[name]
	m.ownReqMu.RUnlock()
	return ok
}

func (m *Manager) pruneOwnRequests(olderThan time.Time) {
	m.ownReqMu.Lock()
	m.pruneOwnRequestsLocked(olderThan)
	for len(m.ownReqs) > maxOwnRequestNames {
		m.evictOldestOwnRequestLocked()
	}
	m.ownReqMu.Unlock()
}

// randInt64 returns a uniform integer in [0, n) using m.rand.
func (m *Manager) randInt64(n int64) int64 {
	if n <= 1 {
		return 0
	}
	un := uint64(n)
	limit := ^uint64(0) - (^uint64(0) % un)
	var buf [8]byte
	for {
		if _, err := io.ReadFull(m.rand, buf[:]); err != nil {
			return n / 2
		}
		v := binary.BigEndian.Uint64(buf[:])
		if v < limit {
			return int64(v % un) //nolint:gosec // v % un is strictly less than un = uint64(n) <= math.MaxInt64.
		}
	}
}
