package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// pendingMintResult holds a mint worker's result from the moment it is taken
// off resCh until it has been applied completely, surviving loop panic
// restarts.
type pendingMintResult struct {
	active *activeMint
	res    mintResult
	endAt  time.Time
	logged bool
}

// tokensLoopState is owned exclusively by tokensLoop.
type tokensLoopState struct {
	peerNextDue    time.Time
	peerBackoff    time.Duration
	docIssuedAt    time.Time
	docWithdrawAt  time.Time
	docLastMintEnd time.Time
	docLastContent []byte
	docRetryAfter  time.Time
	docBackoff     time.Duration
	docCheckDue    time.Time
	// docRepeated: the one dropped document mint that does not use up the
	// five-minute budget has happened. A restart of the loop keeps it.
	docRepeated bool

	// Lasting mint attempt state across tokensLoop panic restarts.
	// No second worker may start while either field is non-nil.
	inFlight      *activeMint
	pendingResult *pendingMintResult
}

// stopWorker cancels any running mint worker and waits for its done channel to
// close. It is called only when Run's context has ended.
func (s *tokensLoopState) stopWorker() {
	if s.inFlight != nil {
		active := s.inFlight
		active.cancel()
		<-active.done
		s.inFlight = nil
	}
	if s.pendingResult != nil {
		active := s.pendingResult.active
		<-active.done
		s.pendingResult = nil
	}
}

type mintKind int

const (
	mintNone mintKind = iota
	mintPeer
	mintDoc
)

// mintResult is the single value reported by a mint worker. It carries no
// timestamps: the worker never reads the clock.
type mintResult struct {
	token    []byte
	err      error
	panicked bool
}

// activeMint holds the token loop's metadata and completion signals for the
// single mint worker currently in flight.
type activeMint struct {
	kind          mintKind
	start         time.Time
	documentBytes []byte
	contentKey    []byte
	cancel        context.CancelFunc
	resCh         chan mintResult
	done          chan struct{}
}

// runMintWorker makes exactly one call into Options.Mint, with no clock reads,
// no logging, and no outside calls in its recovery path. It sends one result
// into the size-one resCh and closes done as its final action.
func runMintWorker(
	mintFn func(context.Context, string, [32]byte) ([]byte, error),
	mintCtx context.Context,
	cancel context.CancelFunc,
	audience string,
	binding [32]byte,
	resCh chan<- mintResult,
	done chan<- struct{},
	exitGate <-chan struct{},
) {
	defer close(done)
	if exitGate != nil {
		defer func() { <-exitGate }()
	}
	defer cancel()
	var res mintResult
	defer func() {
		if recover() != nil {
			res = mintResult{panicked: true}
		}
		resCh <- res
	}()
	tok, err := mintFn(mintCtx, audience, binding)
	res = mintResult{token: tok, err: err}
}

// documentContentKey returns a deterministic representation of the sealing-key
// document with its as_of member removed, for detecting content changes.
func documentContentKey(documentBytes []byte) ([]byte, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(documentBytes, &members); err != nil {
		return nil, err
	}
	delete(members, "as_of")
	return json.Marshal(members)
}

// documentLatestOpenNotAfter derives the latest open_not_after deadline from
// the retained sealing-key document bytes across all three epoch lists
// (epochs, pending, and open_only). It returns the zero time when the document
// names no epoch with a positive open_not_after.
func documentLatestOpenNotAfter(documentBytes []byte) (time.Time, error) {
	type epochDeadline struct {
		OpenNotAfter int64 `json:"open_not_after"`
	}
	var doc struct {
		Epochs   []epochDeadline `json:"epochs"`
		Pending  []epochDeadline `json:"pending"`
		OpenOnly []epochDeadline `json:"open_only"`
	}
	if err := json.Unmarshal(documentBytes, &doc); err != nil {
		return time.Time{}, err
	}
	var latest int64
	for _, list := range [3][]epochDeadline{doc.Epochs, doc.Pending, doc.OpenOnly} {
		for _, ep := range list {
			if ep.OpenNotAfter > latest {
				latest = ep.OpenNotAfter
			}
		}
	}
	if latest <= 0 {
		return time.Time{}, nil
	}
	return time.Unix(latest, 0), nil
}

// nextEpochDeadline returns the earliest future seal_not_after or
// open_not_after timestamp among epochs held by the keyring.
func (m *Manager) nextEpochDeadline(now time.Time) time.Time {
	var earliest time.Time
	for _, record := range m.keyringRef.Records() {
		for _, ts := range [2]int64{record.SealNotAfter, record.OpenNotAfter} {
			if ts <= 0 {
				continue
			}
			t := time.Unix(ts, 0)
			if t.After(now) && (earliest.IsZero() || t.Before(earliest)) {
				earliest = t
			}
		}
	}
	return earliest
}

func (m *Manager) tokensLoop(ctx context.Context) {
	s := &m.tokensState
	defer func() {
		// Clear any published answer first on every loop exit (panic or
		// context end) using a plain store that cannot fail, so no stale
		// answer remains published during a restart pause.
		m.published.Store(nil)
		s.docWithdrawAt = time.Time{}
		// Only the end of Run's context cancels and joins an active worker;
		// on a panic while ctx is still live, the worker keeps running so
		// the restarted loop adopts it.
		if ctx.Err() != nil {
			s.stopWorker()
		}
	}()

	startMint := func(mintStart time.Time, kind mintKind, audience string, binding [32]byte, docBytes, contentKey []byte) {
		// Perform every fallible setup step before storing s.inFlight.
		mintCtx, cancel := context.WithTimeout(ctx, mintAttemptTimeout)
		resCh := make(chan mintResult, 1)
		done := make(chan struct{})
		active := &activeMint{
			kind:          kind,
			start:         mintStart,
			documentBytes: docBytes,
			contentKey:    contentKey,
			cancel:        cancel,
			resCh:         resCh,
			done:          done,
		}
		mintFn := m.opts.Mint
		exitGate := m.testMintExitGate

		// Store s.inFlight and start the worker adjacent with nothing between
		// them that can panic.
		s.inFlight = active
		go runMintWorker(mintFn, mintCtx, cancel, audience, binding, resCh, done, exitGate)
	}

	takeMintResult := func(res mintResult) {
		active := s.inFlight
		// Store the result in lasting state before calling anything that can
		// block, fail or panic, so a panic during application never loses it.
		s.pendingResult = &pendingMintResult{active: active, res: res}
		s.inFlight = nil
	}

	applyPendingResult := func() {
		pending := s.pendingResult
		if pending == nil {
			return
		}
		// Wait for the worker's done channel before any fallible work
		// (including reading the clock). Re-waiting on a closed channel is
		// harmless if a restart re-applies this result.
		<-pending.active.done

		if ctx.Err() != nil {
			s.pendingResult = nil
			return
		}

		// Record the first clock reading obtained while applying this result
		// so a re-apply after a later panic is idempotent.
		if pending.endAt.IsZero() {
			pending.endAt = m.now()
		}
		mintEnd := pending.endAt
		active := pending.active
		res := pending.res

		switch active.kind {
		case mintPeer:
			if res.panicked {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("mint_panic")
					m.logf("custody.error op=mint_panic")
					s.peerBackoff = nextBackoff(s.peerBackoff)
					s.peerNextDue = mintEnd.Add(s.peerBackoff)
				}
				s.pendingResult = nil
				return
			}
			if res.err != nil {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("mint_peer")
					s.peerBackoff = nextBackoff(s.peerBackoff)
					s.peerNextDue = mintEnd.Add(s.peerBackoff)
				}
				s.pendingResult = nil
				return
			}
			m.setPeerToken(res.token)
			s.peerBackoff = 0
			s.peerNextDue = active.start.Add(peerTokenRefreshInterval)
			s.pendingResult = nil
			m.wakeProofVerification(ctx)

		case mintDoc:
			if res.panicked {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("mint_panic")
					m.logf("custody.error op=mint_panic")
					s.docBackoff = nextBackoff(s.docBackoff)
					s.docRetryAfter = mintEnd.Add(s.docBackoff)
				}
				s.pendingResult = nil
				return
			}
			if res.err != nil {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("mint_document")
					s.docBackoff = nextBackoff(s.docBackoff)
					s.docRetryAfter = mintEnd.Add(s.docBackoff)
				}
				s.pendingResult = nil
				return
			}

			// Every document mint that Mint completed without error counts
			// against the five-minute launcher budget and resets failed-mint
			// backoff, whether its result is installed or dropped. Only the
			// first content mismatch between two valid snapshots before the
			// first publication does not count, see below. A result with
			// nothing left to publish is no such mismatch.
			s.docLastMintEnd = mintEnd
			s.docBackoff = 0
			s.docRetryAfter = time.Time{}

			// Compare the keyring and accepted list once at installation time;
			// content may change afterwards and is then replaced within the
			// launcher budget.
			freshDocBytes, freshErr := custody.BuildDocument(m.keyringRef, m.lists)
			m.observeDocument(freshErr)
			if errors.Is(freshErr, custody.ErrNothingToPublish) {
				m.published.Store(nil)
				s.docWithdrawAt = time.Time{}
				s.docLastContent = nil
				s.pendingResult = nil
				return
			}
			if freshErr != nil {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("build_document")
				}
				s.pendingResult = nil
				return
			}
			freshContentKey, keyErr := documentContentKey(freshDocBytes)
			if keyErr != nil {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("document_content")
				}
				s.pendingResult = nil
				return
			}
			if !bytes.Equal(freshContentKey, active.contentKey) {
				// Content changed while mint was in flight: drop without
				// installing. docLastMintEnd was already recorded above, so
				// the next document mint waits out the five-minute budget.
				// Once per start, before anything was published, it does not:
				// what a new instance hears from the others often changes its
				// first document while that is minted, and it would have none
				// for five minutes.
				if s.docIssuedAt.IsZero() && !s.docRepeated {
					s.docRepeated = true
					s.docLastMintEnd = time.Time{}
				}
				s.pendingResult = nil
				return
			}
			// Derive the document's last-epoch deadline from the retained
			// document bytes (no extra clock read or keyring lock) so
			// installation is decided at one clock reading below.
			latestOpenNotAfter, deadlineErr := documentLatestOpenNotAfter(active.documentBytes)
			if deadlineErr != nil {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("document_content")
				}
				m.published.Store(nil)
				s.docWithdrawAt = time.Time{}
				s.docLastContent = nil
				s.pendingResult = nil
				return
			}
			// Compute the answer's fixed withdrawal time once from the
			// token's issue time (+ 55m) and the retained document's latest
			// open_not_after, then decide installation at one clock reading.
			// If the document names no live epoch or the withdrawal time is
			// not strictly after installNow, clear publication and drop the
			// result; docLastMintEnd was already recorded above.
			withdrawAt := active.start.Add(docTokenWithdrawAge)
			if !latestOpenNotAfter.IsZero() && latestOpenNotAfter.Before(withdrawAt) {
				withdrawAt = latestOpenNotAfter
			}
			installNow := m.now()
			if latestOpenNotAfter.IsZero() || !withdrawAt.After(installNow) {
				m.published.Store(nil)
				s.docWithdrawAt = time.Time{}
				s.docLastContent = nil
				s.pendingResult = nil
				return
			}

			envelopeBytes, envErr := custody.SealingKeyEnvelope(active.documentBytes, res.token)
			if envErr != nil {
				if !pending.logged {
					pending.logged = true
					m.counts.countOpError("sealing_key_envelope")
				}
				s.pendingResult = nil
				return
			}
			if ctx.Err() != nil {
				s.pendingResult = nil
				return
			}
			m.published.Store(&publishedAnswer{body: string(envelopeBytes)})
			s.docIssuedAt = active.start
			s.docWithdrawAt = withdrawAt
			s.docLastContent = active.contentKey
			s.pendingResult = nil
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}
		if s.pendingResult != nil {
			applyPendingResult()
			if ctx.Err() != nil {
				return
			}
		}
		if s.inFlight != nil {
			select {
			case res := <-s.inFlight.resCh:
				takeMintResult(res)
				applyPendingResult()
				if ctx.Err() != nil {
					return
				}
			default:
			}
		}

		m.loopPass("tokens")
		now := m.now()

		// Withdraw any published answer once its stored withdrawal time (the
		// earlier of token issue + 55m and the document's latest
		// open_not_after) is reached, using only this pass's top-of-loop
		// reading and without consulting the keyring, even while waiting out
		// the five-minute budget or while a mint is in flight.
		if m.published.Load() != nil && (s.docWithdrawAt.IsZero() || !now.Before(s.docWithdrawAt)) {
			m.published.Store(nil)
			s.docWithdrawAt = time.Time{}
		}

		// Rebuild the document snapshot so "nothing to publish" from the core
		// also clears the pointer at once as an independent reason to clear,
		// even while waiting out the five-minute budget or while a mint is in
		// flight. An empty keyring preserves failed-mint backoff and its retry
		// deadline; only a completed non-error Mint resets them.
		documentBytes, docErr := custody.BuildDocumentAt(m.keyringRef, m.lists, now)
		m.observeDocument(docErr)
		if errors.Is(docErr, custody.ErrNothingToPublish) {
			m.published.Store(nil)
			s.docWithdrawAt = time.Time{}
			s.docLastContent = nil
		}

		var nextWake time.Time
		addWake := func(t time.Time) {
			if t.IsZero() {
				return
			}
			if nextWake.IsZero() || t.Before(nextWake) {
				nextWake = t
			}
		}

		if s.inFlight == nil && s.pendingResult == nil {
			// Peer token goes first when both are due.
			if !s.peerNextDue.IsZero() && !now.Before(s.peerNextDue) {
				binding := m.identity.Binding()
				startMint(now, mintPeer, custody.AudiencePeer, binding, nil, nil)
			} else {
				addWake(s.peerNextDue)

				switch {
				case errors.Is(docErr, custody.ErrNothingToPublish):
					s.docCheckDue = now.Add(docCheckInterval)
					addWake(s.docCheckDue)

				case docErr != nil:
					m.counts.countOpError("build_document")
					s.docCheckDue = now.Add(docCheckInterval)
					addWake(s.docCheckDue)

				default:
					contentKey, keyErr := documentContentKey(documentBytes)
					if keyErr != nil {
						m.counts.countOpError("document_content")
						s.docCheckDue = now.Add(docCheckInterval)
						addWake(s.docCheckDue)
						break
					}

					nothingPublished := m.published.Load() == nil || s.docIssuedAt.IsZero()
					contentChanged := !bytes.Equal(contentKey, s.docLastContent)
					refreshDue := !s.docIssuedAt.IsZero() && !now.Before(s.docIssuedAt.Add(docTokenRefreshInterval))
					wantMint := nothingPublished || contentChanged || refreshDue

					var minBudgetAt time.Time
					if !s.docLastMintEnd.IsZero() {
						minBudgetAt = s.docLastMintEnd.Add(docChangeMinInterval)
					}
					budgetReady := minBudgetAt.IsZero() || !now.Before(minBudgetAt)
					backoffReady := s.docRetryAfter.IsZero() || !now.Before(s.docRetryAfter)

					if wantMint && budgetReady && backoffReady {
						binding, bindErr := custody.DocumentBinding(documentBytes)
						if bindErr != nil {
							m.counts.countOpError("document_binding")
							s.docBackoff = nextBackoff(s.docBackoff)
							s.docRetryAfter = now.Add(s.docBackoff)
							s.docCheckDue = now.Add(docCheckInterval)
							break
						}
						startMint(now, mintDoc, custody.AudienceSealingKey, binding, documentBytes, contentKey)
						break
					}

					s.docCheckDue = now.Add(docCheckInterval)
					addWake(s.docCheckDue)
					if wantMint {
						var readyAt time.Time
						if !budgetReady {
							readyAt = minBudgetAt
						}
						if !backoffReady && (readyAt.IsZero() || s.docRetryAfter.After(readyAt)) {
							readyAt = s.docRetryAfter
						}
						addWake(readyAt)
					} else if !s.docIssuedAt.IsZero() {
						refreshAt := s.docIssuedAt.Add(docTokenRefreshInterval)
						if !minBudgetAt.IsZero() && minBudgetAt.After(refreshAt) {
							refreshAt = minBudgetAt
						}
						addWake(refreshAt)
					}
				}
			}
		} else {
			s.docCheckDue = now.Add(docCheckInterval)
			addWake(s.docCheckDue)
		}

		if m.published.Load() != nil && !s.docWithdrawAt.IsZero() {
			addWake(s.docWithdrawAt)
		}
		addWake(m.nextEpochDeadline(now))

		// Every pass has a future check even while starting a mint or when
		// binding fails. An overdue deadline still yields to a timer.
		addWake(now.Add(docCheckInterval))
		// Decisions and mint metadata belong to the pass sample. Only withdrawal
		// and conversion of the chosen wake use this fresh reading: local work
		// or descheduling must not leave an expired answer installed or add an
		// old remainder after a deadline has already passed.
		waitNow := m.now()
		if m.published.Load() != nil && (s.docWithdrawAt.IsZero() || !waitNow.Before(s.docWithdrawAt)) {
			m.published.Store(nil)
			s.docWithdrawAt = time.Time{}
		}
		timer := m.loopTimer("tokens", nextWake.Sub(waitNow))
		if s.inFlight != nil {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case res := <-s.inFlight.resCh:
				timer.Stop()
				takeMintResult(res)
			case <-m.docWakeCh:
				timer.Stop()
			case <-timer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-m.docWakeCh:
				timer.Stop()
			case <-timer.C:
			}
		}
	}
}

// observeDocument uses only the result of the snapshot already built by the
// token loop. Other errors leave the last known epoch fact unchanged.
func (m *Manager) observeDocument(err error) {
	if err == nil {
		m.hasEpoch.Store(true)
	} else if errors.Is(err, custody.ErrNothingToPublish) {
		m.hasEpoch.Store(false)
	}
}
