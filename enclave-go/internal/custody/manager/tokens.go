package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// tokensLoopState is owned exclusively by tokensLoop.
type tokensLoopState struct {
	peerNextDue    time.Time
	peerBackoff    time.Duration
	docIssuedAt    time.Time
	docLastMintEnd time.Time
	docLastContent []byte
	docRetryAfter  time.Time
	docBackoff     time.Duration
	docCheckDue    time.Time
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

// nextEpochDeadline returns the earliest future seal_not_after or
// open_not_after timestamp among epochs held by the keyring.
func (m *Manager) nextEpochDeadline(now time.Time) time.Time {
	var earliest time.Time
	for _, ep := range m.keyringRef.Public() {
		for _, ts := range [2]int64{ep.Record.SealNotAfter, ep.Record.OpenNotAfter} {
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
	var (
		inFlight *activeMint
		lastDone <-chan struct{}
	)
	defer func() {
		if ctx.Err() != nil {
			m.published.Store(nil)
		}
		if inFlight != nil {
			inFlight.cancel()
			<-inFlight.done
			inFlight = nil
		}
		if lastDone != nil {
			<-lastDone
			lastDone = nil
		}
	}()

	startMint := func(kind mintKind, audience string, binding [32]byte, docBytes, contentKey []byte) {
		// Perform every fallible setup step before marking a mint in flight.
		mintStart := m.now()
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

		// Mark in-flight and start the worker adjacent with nothing between
		// them that can panic.
		inFlight = active
		go runMintWorker(mintFn, mintCtx, cancel, audience, binding, resCh, done, exitGate)
	}

	handleMintResult := func(active *activeMint, res mintResult) {
		// Clear the in-flight mark first, before any other call, and wait for
		// the worker's done channel so the worker has exited before any
		// fallible work (including reading the clock).
		inFlight = nil
		lastDone = active.done
		<-active.done
		lastDone = nil

		if ctx.Err() != nil {
			return
		}
		mintEnd := m.now()

		switch active.kind {
		case mintPeer:
			if res.panicked {
				m.logf("custody.error op=mint_panic")
				s.peerBackoff = nextBackoff(s.peerBackoff)
				s.peerNextDue = mintEnd.Add(s.peerBackoff)
				return
			}
			if res.err != nil {
				m.counts.addOpError("mint_peer")
				s.peerBackoff = nextBackoff(s.peerBackoff)
				s.peerNextDue = mintEnd.Add(s.peerBackoff)
				return
			}
			m.setPeerToken(res.token)
			s.peerBackoff = 0
			s.peerNextDue = active.start.Add(peerTokenRefreshInterval)

		case mintDoc:
			if res.panicked {
				m.logf("custody.error op=mint_panic")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = mintEnd.Add(s.docBackoff)
				return
			}
			if res.err != nil {
				m.counts.addOpError("mint_document")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = mintEnd.Add(s.docBackoff)
				return
			}

			// Every document mint that Mint completed without error counts
			// against the five-minute launcher budget, whether its result is
			// installed or dropped.
			s.docLastMintEnd = mintEnd

			// Compare the keyring and accepted list once at installation time;
			// content may change afterwards and is then replaced within the
			// launcher budget.
			freshDocBytes, freshErr := custody.BuildDocument(m.keyringRef, m.lists)
			if errors.Is(freshErr, custody.ErrNothingToPublish) {
				m.published.Store(nil)
				s.docLastContent = nil
				s.docBackoff = 0
				s.docRetryAfter = time.Time{}
				return
			}
			if freshErr != nil {
				m.counts.addOpError("build_document")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = mintEnd.Add(s.docBackoff)
				return
			}
			freshContentKey, keyErr := documentContentKey(freshDocBytes)
			if keyErr != nil {
				m.counts.addOpError("document_content")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = mintEnd.Add(s.docBackoff)
				return
			}
			if !bytes.Equal(freshContentKey, active.contentKey) {
				// Content changed while mint was in flight: drop without
				// installing. docLastMintEnd was already recorded above, so
				// the next document mint waits out the five-minute budget.
				s.docBackoff = 0
				s.docRetryAfter = time.Time{}
				return
			}
			if mintEnd.Sub(active.start) >= docTokenWithdrawAge {
				s.docBackoff = 0
				s.docRetryAfter = time.Time{}
				return
			}

			envelopeBytes, envErr := custody.SealingKeyEnvelope(active.documentBytes, res.token)
			if envErr != nil {
				m.counts.addOpError("sealing_key_envelope")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = mintEnd.Add(s.docBackoff)
				return
			}
			if ctx.Err() != nil {
				return
			}
			m.published.Store(&publishedAnswer{body: string(envelopeBytes)})
			s.docIssuedAt = active.start
			s.docLastContent = active.contentKey
			s.docBackoff = 0
			s.docRetryAfter = time.Time{}
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}
		if inFlight != nil {
			select {
			case res := <-inFlight.resCh:
				handleMintResult(inFlight, res)
				if ctx.Err() != nil {
					return
				}
			default:
			}
		}

		now := m.now()

		// Withdraw any published answer whose token is 55 minutes old or older,
		// even while waiting out the five-minute budget or while a mint is in flight.
		if m.published.Load() != nil && !s.docIssuedAt.IsZero() && now.Sub(s.docIssuedAt) >= docTokenWithdrawAge {
			m.published.Store(nil)
		}

		// Rebuild the document snapshot so expiry of the last epoch clears the
		// pointer at once, even while waiting out the five-minute budget or
		// while a mint is in flight.
		documentBytes, docErr := custody.BuildDocument(m.keyringRef, m.lists)
		if errors.Is(docErr, custody.ErrNothingToPublish) {
			m.published.Store(nil)
			s.docLastContent = nil
			s.docBackoff = 0
			s.docRetryAfter = time.Time{}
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

		if inFlight == nil {
			// Peer token goes first when both are due.
			if !s.peerNextDue.IsZero() && !now.Before(s.peerNextDue) {
				binding := m.identity.Binding()
				startMint(mintPeer, custody.AudiencePeer, binding, nil, nil)
				continue
			}
			addWake(s.peerNextDue)

			switch {
			case errors.Is(docErr, custody.ErrNothingToPublish):
				s.docCheckDue = now.Add(docCheckInterval)
				addWake(s.docCheckDue)

			case docErr != nil:
				m.counts.addOpError("build_document")
				s.docCheckDue = now.Add(docCheckInterval)
				addWake(s.docCheckDue)

			default:
				contentKey, keyErr := documentContentKey(documentBytes)
				if keyErr != nil {
					m.counts.addOpError("document_content")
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
						m.counts.addOpError("document_binding")
						s.docBackoff = nextBackoff(s.docBackoff)
						s.docRetryAfter = m.now().Add(s.docBackoff)
						s.docCheckDue = m.now().Add(docCheckInterval)
						continue
					}
					startMint(mintDoc, custody.AudienceSealingKey, binding, documentBytes, contentKey)
					continue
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
		} else {
			s.docCheckDue = now.Add(docCheckInterval)
			addWake(s.docCheckDue)
		}

		if m.published.Load() != nil && !s.docIssuedAt.IsZero() {
			addWake(s.docIssuedAt.Add(docTokenWithdrawAge))
		}
		addWake(m.nextEpochDeadline(now))

		delay := nextWake.Sub(m.now())
		if delay <= 0 {
			continue
		}
		timer := time.NewTimer(delay)
		if inFlight != nil {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case res := <-inFlight.resCh:
				timer.Stop()
				handleMintResult(inFlight, res)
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
