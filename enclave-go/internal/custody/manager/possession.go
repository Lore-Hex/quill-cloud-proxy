package manager

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// ErrPossessionStarting means startup has not supplied both core objects.
var ErrPossessionStarting = errors.New("manager: possession needs an identity and a keyring")

// ErrPossessionToken means the current hand-off token lacks usable evidence.
var ErrPossessionToken = errors.New("manager: possession needs a valid current peer token")

type proofToken struct {
	token    []byte
	evidence custody.PeerEvidence
}

// wakeProofVerification starts one worker for Run's lifetime, with at most one
// pending wake. Renewals coalesce: the worker always reads the current token.
// The token loop never waits for verification or handles its failures.
func (m *Manager) wakeProofVerification(ctx context.Context) {
	m.proofVerifyOnce.Do(func() {
		m.proofVerifyWake = make(chan struct{}, 1)
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-m.proofVerifyWake:
					if ctx.Err() != nil {
						return
					}
					m.verifyProofToken(ctx)
				}
			}
		}()
	})
	select {
	case m.proofVerifyWake <- struct{}{}:
	default:
	}
}

// verifyProofToken contains each attempt's panic without entering any document
// cleanup. serializedTokens bounds the lane wait and verification together to
// 30 seconds, using Run's context; Run also joins this worker on shutdown.
func (m *Manager) verifyProofToken(ctx context.Context) {
	defer func() { _ = recover() }()
	token := m.getPeerToken()
	evidence, err := m.wrappedTokens.VerifyToken(ctx, token, custody.AudiencePeer)
	if err == nil && ctx.Err() == nil {
		m.rememberProofToken(token, evidence)
	}
}

// rememberProofToken retains only verified evidence for the current hand-off
// token. Verification runs in the background, never in PossessionAnswer.
func (m *Manager) rememberProofToken(token []byte, evidence custody.PeerEvidence) {
	if evidence.Nonce != m.identity.Binding() || evidence.ImageDigest != m.selfDigest {
		return
	}
	if m.bootHold != nil && (evidence.Zone != m.selfZone || evidence.InstanceID != m.selfInstanceID) {
		return
	}
	m.peerTokenMu.Lock()
	defer m.peerTokenMu.Unlock()
	if bytes.Equal(token, m.peerToken) {
		verified := &proofToken{bytes.Clone(token), evidence}
		m.proofToken.Store(verified)
		m.card.Store(verified)
	}
}

// tokenValid reports whether a verified token may be shown now, as a
// possession answer's is: it has not expired, was not issued in the future
// beyond a minute's skew, and is at most two hours old.
func (m *Manager) tokenValid(token *proofToken) bool {
	if token == nil {
		return false
	}
	now := m.now()
	return now.Before(token.evidence.ExpiresAt) &&
		!token.evidence.IssuedAt.After(now.Add(time.Minute)) &&
		!now.After(token.evidence.IssuedAt.Add(2*time.Hour))
}

// PossessionAnswer signs a fresh nonce with this instance's identity and every
// held epoch. It performs no I/O and does not wait for a manager loop or token
// verification. It uses only the keyring's bounded local proof operation.
func (m *Manager) PossessionAnswer(nonce [32]byte) ([]byte, error) {
	ring := m.keyring.Load() // Publishes identity and clock as well as the ring.
	if ring == nil || m.identity == nil {
		return nil, ErrPossessionStarting
	}
	token := m.proofToken.Load()
	valid := func() bool {
		return token != nil && m.proofToken.Load() == token && m.tokenValid(token)
	}
	if !valid() {
		return nil, ErrPossessionToken
	}
	answer, err := custody.BuildPossessionAnswer(m.identity, ring, nonce, token.token)
	if err != nil {
		return nil, err
	}
	if !valid() {
		return nil, ErrPossessionToken
	}
	return answer, nil
}
