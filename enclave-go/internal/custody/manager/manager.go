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
type Options struct {
	Store      Store
	Mint       func(ctx context.Context, audience string, binding [32]byte) ([]byte, error)
	SelfClaims func(token []byte) (digest, zone, instanceID string, err error)
	Tokens     custody.TokenVerifier
	Lists      custody.ListVerifier
	FetchLists func(ctx context.Context) ([]ListPair, error)
	Now        func() time.Time
	Rand       io.Reader
	Logf       func(format string, args ...any)
}

type publishedAnswer struct {
	body []byte
}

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
	published  atomic.Pointer[publishedAnswer]
	askPeers   atomic.Bool
	askPeersCh chan struct{}

	// Draining state remembered before startup and applied once keyring exists.
	drainMu    sync.Mutex
	draining   bool
	keyringRef *custody.Keyring
	keyring    atomic.Pointer[custody.Keyring]

	// Core objects created during Run startup.
	now           func() time.Time
	rand          *lockedReader
	wrappedTokens *serializedTokens
	wrappedLists  *serializedLists
	identity      *custody.Identity
	selfDigest    string
	selfZone      string
	lists         *custody.ListState
	handoff       *custody.Handoff

	// Current peer token, updated only by startup and tokensLoop.
	peerTokenMu sync.RWMutex
	peerToken   []byte

	// Rate limiter for FetchLists (scheduled + RefreshList combined).
	listFetchMu    sync.Mutex
	listFetchTimes []time.Time

	// Names of this instance's own published request objects so requestsInLoop
	// skips them without reading from the store.
	ownReqMu sync.RWMutex
	ownReqs  map[string]time.Time

	// Wake channels between loops (buffered cap 1, non-blocking sends).
	docWakeCh      chan struct{}
	listAcceptedCh chan struct{}

	// Aggregated rate-limited logging counters.
	counts *summaryCounters

	// Per-loop persistent state (retained across panic restarts; each owned by
	// its single loop goroutine).
	tokensState  tokensLoopState
	reqOutState  requestsOutState
	reqInState   requestsInState
	cleanupState cleanupLoopState
}

// New validates options and returns a new Manager without starting any
// goroutine or performing I/O.
func New(options Options) (*Manager, error) {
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
		docWakeCh:      make(chan struct{}, 1),
		listAcceptedCh: make(chan struct{}, 1),
		ownReqs:        map[string]time.Time{},
		counts:         newSummaryCounters(),
		reqInState:     newRequestsInState(),
	}, nil
}

// SealingKey returns the current /sealing-key JSON envelope bytes, or false
// when no attested answer is ready. It is safe for the request path and
// performs one atomic pointer load.
func (m *Manager) SealingKey() ([]byte, bool) {
	p := m.published.Load()
	if p == nil {
		return nil, false
	}
	return p.body, true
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
// has returned.
func (m *Manager) Run(ctx context.Context) {
	if !m.started.CompareAndSwap(false, true) {
		return
	}
	if ctx.Err() != nil {
		return
	}

	m.now = custody.NonDecreasing(m.opts.Now)
	m.rand = &lockedReader{inner: m.opts.Rand}
	m.wrappedTokens = newSerializedTokens(m.opts.Tokens)
	m.wrappedLists = newSerializedLists(m.opts.Lists)

	// 1. Instance identity.
	identity, err := custody.NewIdentity(m.rand)
	if err != nil {
		m.logf("custody.error op=new_identity")
		return
	}
	m.identity = identity

	// 2 & 3. Mint the first peer token and extract own claims; retry with
	// Launcher backoff (5s doubling to 1m) until both succeed or ctx ends.
	var (
		peerToken []byte
		mintStart time.Time
		digest    string
		zone      string
		lists     *custody.ListState
		backoff   time.Duration
	)
	for {
		if ctx.Err() != nil {
			return
		}
		mintStart = m.now()
		mintCtx, cancel := context.WithTimeout(ctx, mintAttemptTimeout)
		peerToken, err = m.opts.Mint(mintCtx, custody.AudiencePeer, identity.Binding())
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			m.logf("custody.error op=mint_peer")
			backoff = nextBackoff(backoff)
			if !waitTimer(ctx, backoff) {
				return
			}
			continue
		}

		digest, zone, _, err = m.opts.SelfClaims(peerToken)
		if err != nil {
			m.logf("custody.error op=self_claims")
			backoff = nextBackoff(backoff)
			if !waitTimer(ctx, backoff) {
				return
			}
			continue
		}

		// 4 & 5a. Construct ListState with the single non-decreasing clock.
		lists, err = custody.NewListState(digest, m.wrappedLists, m.now)
		if err != nil {
			m.logf("custody.error op=new_list_state")
			backoff = nextBackoff(backoff)
			if !waitTimer(ctx, backoff) {
				return
			}
			continue
		}
		break
	}

	// 5b. Construct Keyring and Handoff using the same clock and list state.
	keyring, err := custody.NewKeyring(custody.KeyringOptions{
		Now:        m.now,
		Rand:       m.rand,
		SelfDigest: digest,
		SelfZone:   zone,
		Lists:      lists,
	})
	if err != nil {
		m.logf("custody.error op=new_keyring")
		return
	}

	m.selfDigest = digest
	m.selfZone = zone
	m.lists = lists
	m.setPeerToken(peerToken)
	m.tokensState.peerNextDue = mintStart.Add(peerTokenRefreshInterval)

	handoff, err := custody.NewHandoff(custody.HandoffOptions{
		Identity:    identity,
		Keyring:     keyring,
		Lists:       lists,
		Tokens:      m.wrappedTokens,
		Now:         m.now,
		Rand:        m.rand,
		RefreshList: m.refreshListOnDemand,
	})
	if err != nil {
		m.logf("custody.error op=new_handoff")
		return
	}
	m.handoff = handoff

	// Apply any draining state set before startup and publish the keyring.
	m.drainMu.Lock()
	keyring.SetDraining(m.draining)
	m.keyringRef = keyring
	m.keyring.Store(keyring)
	m.drainMu.Unlock()

	// 6. Verify own peer token once to warm the issuer key cache.
	if _, err := m.wrappedTokens.VerifyToken(ctx, peerToken, custody.AudiencePeer); err != nil {
		if ctx.Err() != nil {
			return
		}
		m.logf("custody.error op=verify_self_token")
	}
	if ctx.Err() != nil {
		return
	}

	// 7. Log startup and launch all loops.
	m.logf("custody.started boot_id=%s digest=%s zone=%s", identity.BootID().String(), digest, zone)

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

func (m *Manager) runLoop(ctx context.Context, name string, fn func(context.Context)) {
	defer m.wg.Done()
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
		m.logf("custody.error op=loop_panic loop=%s", name)
		if !waitTimer(ctx, panicRestartDelay) {
			return
		}
	}
}

func (m *Manager) logf(format string, args ...any) {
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

func (m *Manager) recordOwnRequest(name string, at time.Time) {
	m.ownReqMu.Lock()
	m.ownReqs[name] = at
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
	for name, at := range m.ownReqs {
		if at.Before(olderThan) {
			delete(m.ownReqs, name)
		}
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
			return int64(v % un)
		}
	}
}
