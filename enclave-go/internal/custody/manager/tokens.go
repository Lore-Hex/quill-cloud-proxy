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
	docMintDropped bool
}

type mintKind int

const (
	mintNone mintKind = iota
	mintPeer
	mintDoc
)

type mintResult struct {
	kind          mintKind
	mintStart     time.Time
	mintEnd       time.Time
	token         []byte
	documentBytes []byte
	contentKey    []byte
	err           error
	panicked      bool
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
	mintDoneCh := make(chan mintResult, 1)
	var (
		mintInFlight bool
		mintCancel   context.CancelFunc
	)
	defer func() {
		if mintCancel != nil {
			mintCancel()
		}
		if mintInFlight {
			<-mintDoneCh
		}
	}()

	startMint := func(kind mintKind, audience string, binding [32]byte, docBytes, contentKey []byte) {
		mintInFlight = true
		mintStart := m.now()
		mintCtx, cancel := context.WithTimeout(ctx, mintAttemptTimeout)
		mintCancel = cancel
		go func() {
			defer cancel()
			res := mintResult{
				kind:          kind,
				mintStart:     mintStart,
				documentBytes: docBytes,
				contentKey:    contentKey,
			}
			defer func() {
				if recover() != nil {
					res.panicked = true
					res.mintEnd = m.now()
					mintDoneCh <- res
				}
			}()
			tok, err := m.opts.Mint(mintCtx, audience, binding)
			res.token = tok
			res.err = err
			res.mintEnd = m.now()
			mintDoneCh <- res
		}()
	}

	handleMintResult := func(res mintResult) {
		mintInFlight = false
		mintCancel = nil
		if ctx.Err() != nil {
			return
		}
		switch res.kind {
		case mintPeer:
			if res.panicked {
				m.logf("custody.error op=mint_panic")
				s.peerBackoff = nextBackoff(s.peerBackoff)
				s.peerNextDue = m.now().Add(s.peerBackoff)
				return
			}
			if res.err != nil {
				m.counts.addOpError("mint_peer")
				s.peerBackoff = nextBackoff(s.peerBackoff)
				s.peerNextDue = m.now().Add(s.peerBackoff)
				return
			}
			m.setPeerToken(res.token)
			s.peerBackoff = 0
			s.peerNextDue = res.mintStart.Add(peerTokenRefreshInterval)

		case mintDoc:
			if res.panicked {
				m.logf("custody.error op=mint_panic")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = m.now().Add(s.docBackoff)
				return
			}
			if res.err != nil {
				m.counts.addOpError("mint_document")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = m.now().Add(s.docBackoff)
				return
			}

			// Re-check current keyring/document before installing the minted answer.
			freshDocBytes, freshErr := custody.BuildDocument(m.keyringRef, m.lists)
			if errors.Is(freshErr, custody.ErrNothingToPublish) {
				m.published.Store(nil)
				s.docLastContent = nil
				s.docBackoff = 0
				s.docRetryAfter = time.Time{}
				s.docMintDropped = false
				return
			}
			if freshErr != nil {
				m.counts.addOpError("build_document")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = m.now().Add(s.docBackoff)
				return
			}
			freshContentKey, keyErr := documentContentKey(freshDocBytes)
			if keyErr != nil {
				m.counts.addOpError("document_content")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = m.now().Add(s.docBackoff)
				return
			}
			if !bytes.Equal(freshContentKey, res.contentKey) {
				// Content changed while mint was in flight: drop without
				// installing and mint again at once (5-minute cooldown does
				// not apply to a result that was never served).
				s.docBackoff = 0
				s.docRetryAfter = time.Time{}
				s.docMintDropped = true
				return
			}
			if m.now().Sub(res.mintStart) >= docTokenWithdrawAge {
				s.docBackoff = 0
				s.docRetryAfter = time.Time{}
				s.docMintDropped = true
				return
			}

			envelopeBytes, envErr := custody.SealingKeyEnvelope(res.documentBytes, res.token)
			if envErr != nil {
				m.counts.addOpError("sealing_key_envelope")
				s.docBackoff = nextBackoff(s.docBackoff)
				s.docRetryAfter = m.now().Add(s.docBackoff)
				return
			}
			if ctx.Err() != nil {
				return
			}
			m.published.Store(&publishedAnswer{body: string(envelopeBytes)})
			s.docIssuedAt = res.mintStart
			s.docLastMintEnd = res.mintEnd
			s.docLastContent = res.contentKey
			s.docBackoff = 0
			s.docRetryAfter = time.Time{}
			s.docMintDropped = false
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}
		if mintInFlight {
			select {
			case res := <-mintDoneCh:
				handleMintResult(res)
				if ctx.Err() != nil {
					return
				}
			default:
			}
		}

		now := m.now()

		// Withdraw any published answer whose token is 55 minutes old or older,
		// even while a mint is in flight.
		if m.published.Load() != nil && !s.docIssuedAt.IsZero() && now.Sub(s.docIssuedAt) >= docTokenWithdrawAge {
			m.published.Store(nil)
		}

		// Evaluate current document so expiry of the last epoch clears the
		// pointer immediately, even while a mint is in flight.
		documentBytes, docErr := custody.BuildDocument(m.keyringRef, m.lists)
		if errors.Is(docErr, custody.ErrNothingToPublish) {
			m.published.Store(nil)
			s.docLastContent = nil
			s.docBackoff = 0
			s.docRetryAfter = time.Time{}
			s.docMintDropped = false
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

		if !mintInFlight {
			// Peer token goes first when both are due.
			if !s.peerNextDue.IsZero() && !now.Before(s.peerNextDue) {
				startMint(mintPeer, custody.AudiencePeer, m.identity.Binding(), nil, nil)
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

				neverMinted := s.docIssuedAt.IsZero()
				refreshDue := !neverMinted && !now.Before(s.docIssuedAt.Add(docTokenRefreshInterval))
				changed := !bytes.Equal(contentKey, s.docLastContent)
				changeDue := changed && (s.docLastMintEnd.IsZero() || !now.Before(s.docLastMintEnd.Add(docChangeMinInterval)))
				needMint := neverMinted || refreshDue || changeDue || s.docMintDropped
				backoffReady := s.docRetryAfter.IsZero() || !now.Before(s.docRetryAfter)

				if needMint && backoffReady {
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
				if needMint && !backoffReady {
					addWake(s.docRetryAfter)
				} else {
					if !neverMinted && !refreshDue {
						addWake(s.docIssuedAt.Add(docTokenRefreshInterval))
					}
					if changed && !changeDue && !s.docLastMintEnd.IsZero() {
						addWake(s.docLastMintEnd.Add(docChangeMinInterval))
					}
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
		if mintInFlight {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case res := <-mintDoneCh:
				timer.Stop()
				handleMintResult(res)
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
