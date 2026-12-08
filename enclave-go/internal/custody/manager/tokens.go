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

func (m *Manager) tokensLoop(ctx context.Context) {
	s := &m.tokensState
	for {
		if ctx.Err() != nil {
			return
		}
		now := m.now()

		// Withdraw any published answer whose token is 55 minutes old or older.
		if m.published.Load() != nil && !s.docIssuedAt.IsZero() && now.Sub(s.docIssuedAt) >= docTokenWithdrawAge {
			m.published.Store(nil)
		}

		// Peer token goes first when both are due.
		if !s.peerNextDue.IsZero() && !now.Before(s.peerNextDue) {
			mintStart := m.now()
			mintCtx, cancel := context.WithTimeout(ctx, mintAttemptTimeout)
			peerToken, err := m.opts.Mint(mintCtx, custody.AudiencePeer, m.identity.Binding())
			cancel()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				m.counts.addOpError("mint_peer")
				s.peerBackoff = nextBackoff(s.peerBackoff)
				s.peerNextDue = m.now().Add(s.peerBackoff)
			} else {
				m.setPeerToken(peerToken)
				s.peerBackoff = 0
				s.peerNextDue = mintStart.Add(peerTokenRefreshInterval)
			}
			continue
		}

		// Build and evaluate the sealing-key document.
		nextWake := s.peerNextDue
		addWake := func(t time.Time) {
			if t.IsZero() {
				return
			}
			if nextWake.IsZero() || t.Before(nextWake) {
				nextWake = t
			}
		}

		documentBytes, docErr := custody.BuildDocument(m.keyringRef, m.lists)
		switch {
		case errors.Is(docErr, custody.ErrNothingToPublish):
			m.published.Store(nil)
			s.docLastContent = nil
			s.docBackoff = 0
			s.docRetryAfter = time.Time{}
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
			needMint := neverMinted || refreshDue || changeDue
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
				mintStart := m.now()
				mintCtx, cancel := context.WithTimeout(ctx, mintAttemptTimeout)
				docToken, mintErr := m.opts.Mint(mintCtx, custody.AudienceSealingKey, binding)
				cancel()
				if ctx.Err() != nil {
					return
				}
				if mintErr != nil {
					m.counts.addOpError("mint_document")
					s.docBackoff = nextBackoff(s.docBackoff)
					s.docRetryAfter = m.now().Add(s.docBackoff)
				} else {
					envelopeBytes, envErr := custody.SealingKeyEnvelope(documentBytes, docToken)
					if envErr != nil {
						m.counts.addOpError("sealing_key_envelope")
						s.docBackoff = nextBackoff(s.docBackoff)
						s.docRetryAfter = m.now().Add(s.docBackoff)
					} else {
						m.published.Store(&publishedAnswer{body: envelopeBytes})
						s.docIssuedAt = mintStart
						s.docLastMintEnd = m.now()
						s.docLastContent = contentKey
						s.docBackoff = 0
						s.docRetryAfter = time.Time{}
					}
				}
				s.docCheckDue = m.now().Add(docCheckInterval)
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

		if m.published.Load() != nil && !s.docIssuedAt.IsZero() {
			addWake(s.docIssuedAt.Add(docTokenWithdrawAge))
		}

		delay := nextWake.Sub(m.now())
		if delay < 0 {
			delay = 0
		}
		if delay == 0 {
			continue
		}
		timer := time.NewTimer(delay)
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
