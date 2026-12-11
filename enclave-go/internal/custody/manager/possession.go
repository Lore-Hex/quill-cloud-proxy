package manager

import (
	"bytes"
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

// rememberProofToken retains only verified evidence for the current hand-off
// token. Verification runs in the background, never in PossessionAnswer.
func (m *Manager) rememberProofToken(token []byte, evidence custody.PeerEvidence) {
	if evidence.Nonce != m.identity.Binding() || evidence.ImageDigest != m.selfDigest {
		return
	}
	m.peerTokenMu.Lock()
	defer m.peerTokenMu.Unlock()
	if bytes.Equal(token, m.peerToken) {
		m.proofToken.Store(&proofToken{bytes.Clone(token), evidence})
	}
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
		if token == nil || m.proofToken.Load() != token {
			return false
		}
		now := m.now()
		return now.Before(token.evidence.ExpiresAt) &&
			!token.evidence.IssuedAt.After(now.Add(time.Minute)) &&
			!now.After(token.evidence.IssuedAt.Add(2*time.Hour))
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
