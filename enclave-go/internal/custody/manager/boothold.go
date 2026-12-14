package manager

import (
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

var (
	// ErrBootHoldNotConfigured is returned when a boot-hold control call is
	// invoked on a Manager constructed without boot hold.
	ErrBootHoldNotConfigured = errors.New("manager: manager was not constructed with boot hold")

	// ErrBootHoldStarting is returned when a boot-hold challenge or permit
	// call is invoked before startup has published the protected keyring.
	ErrBootHoldStarting = errors.New("manager: boot hold keyring is not initialized yet")

	errSelfClaimsMismatch = errors.New("manager: verified self claims do not match")
	errProtectedKeyring   = errors.New("manager: protected boot hold keyring is required")
)

// BootHoldConfig configures the protected per-replacement boot-hold interlock
// for NewWithBootHold. Both Authority and Context are required.
type BootHoldConfig struct {
	// Authority is the pinned, externally supplied independent Ed25519 public
	// key that verifies boot-hold clearance permits.
	Authority custody.BootHoldAuthority
	// Context is the initial trusted immutable release context.
	Context custody.BootHoldContext
}

type managerBootHold struct {
	authority custody.BootHoldAuthority
	// context and revokedGen are guarded by Manager.drainMu.
	context    custody.BootHoldContext
	revokedGen int64
}

// NewWithBootHold validates options and bootHold and returns a Manager that
// constructs a protected boot-hold keyring only after verified current self
// claims match the current peer token, image digest, zone, instance id and
// pinned boot id. It never falls back to an unprotected keyring.
func NewWithBootHold(options Options, bootHold BootHoldConfig) (*Manager, error) {
	if !bootHold.Authority.Valid() {
		return nil, errors.New("manager: boot hold Authority is required")
	}
	if !bootHold.Context.Valid() {
		return nil, errors.New("manager: boot hold Context is required")
	}
	m, err := newManager(options)
	if err != nil {
		return nil, err
	}
	m.bootHold = &managerBootHold{
		authority: bootHold.Authority,
		context:   bootHold.Context,
	}
	m.newKeyring = nil
	m.newProtectedKeyring = custody.NewKeyringWithBootHold
	return m, nil
}

// IssueBootHoldChallenge draws a fresh locally generated single-use random
// 32-byte challenge from the protected keyring. It performs no I/O and does
// not wait for manager loops.
func (m *Manager) IssueBootHoldChallenge() (custody.BootHoldChallenge, error) {
	if m.bootHold == nil {
		return custody.BootHoldChallenge{}, ErrBootHoldNotConfigured
	}
	ring := m.keyring.Load()
	if ring == nil {
		return custody.BootHoldChallenge{}, ErrBootHoldStarting
	}
	return ring.IssueBootHoldChallenge()
}

// ApplyBootHoldPermit verifies a signed boot-hold clearance permit against the
// pinned authority and current protected keyring state. On acceptance, it
// wakes document publication so newly advertisable epochs can be offered.
func (m *Manager) ApplyBootHoldPermit(permit []byte) (custody.BootHoldPermit, error) {
	if m.bootHold == nil {
		return custody.BootHoldPermit{}, ErrBootHoldNotConfigured
	}
	ring := m.keyring.Load()
	if ring == nil {
		return custody.BootHoldPermit{}, ErrBootHoldStarting
	}
	applied, err := ring.ApplyBootHoldPermit(permit)
	if err != nil {
		return custody.BootHoldPermit{}, err
	}
	m.wakeDoc()
	return applied, nil
}

// UpdateBootHoldContext advances the trusted immutable release context to
// next, immediately returning any started protected keyring to hold and
// invalidating any previous grant or pending challenge. Context regression is
// refused before and after startup.
func (m *Manager) UpdateBootHoldContext(next custody.BootHoldContext) error {
	if m.bootHold == nil {
		return ErrBootHoldNotConfigured
	}
	if !next.Valid() {
		return errors.New("manager: boot hold context is invalid")
	}
	m.drainMu.Lock()
	defer m.drainMu.Unlock()
	if m.keyringRef != nil {
		if err := m.keyringRef.UpdateBootHoldContext(next); err != nil {
			return err
		}
	} else if err := custody.CheckBootHoldContextAdvance(m.bootHold.context, next); err != nil {
		return err
	}
	m.bootHold.context = next
	return nil
}

// RevokeBootHold immediately consumes any active boot-hold clearance grant and
// pending challenge, returning the protected keyring to hold and preventing
// further clearance until UpdateBootHoldContext installs a strictly higher
// generation (including when called before or during startup).
func (m *Manager) RevokeBootHold() error {
	if m.bootHold == nil {
		return ErrBootHoldNotConfigured
	}
	m.drainMu.Lock()
	defer m.drainMu.Unlock()
	if gen := m.bootHold.context.Generation(); gen > m.bootHold.revokedGen {
		m.bootHold.revokedGen = gen
	}
	if m.keyringRef != nil {
		return m.keyringRef.RevokeBootHold()
	}
	return nil
}

// currentBootHoldContext reads the current trusted boot-hold context under
// drainMu with panic-safe unlocking.
func (m *Manager) currentBootHoldContext() custody.BootHoldContext {
	m.drainMu.Lock()
	defer m.drainMu.Unlock()
	return m.bootHold.context
}

// buildStartKeyring constructs either a legacy keyring or a protected
// boot-hold keyring using the current trusted release context. In protected
// mode, it never falls back to an unprotected keyring and leaves SteadyNow nil
// so the keyring tracks steady elapsed time via time.Now independently of
// Options.Now.
func (m *Manager) buildStartKeyring(
	now func() time.Time,
	randReader *lockedReader,
	lists *custody.ListState,
	identity *custody.Identity,
	digest, zone, instanceID string,
) (*custody.Keyring, custody.BootHoldContext, error) {
	opts := custody.KeyringOptions{
		Now:        now,
		Rand:       randReader,
		SelfDigest: digest,
		SelfZone:   zone,
		Lists:      lists,
	}
	if m.bootHold == nil {
		kr, err := m.newKeyring(opts)
		return kr, custody.BootHoldContext{}, err
	}
	if m.newProtectedKeyring == nil {
		return nil, custody.BootHoldContext{}, errProtectedKeyring
	}
	initialCtx := m.currentBootHoldContext()
	kr, err := m.newProtectedKeyring(opts, custody.BootHoldOptions{
		Authority:      m.bootHold.authority,
		Context:        initialCtx,
		SelfInstanceID: instanceID,
		BootID:         identity.BootID(),
	})
	if err != nil {
		return nil, custody.BootHoldContext{}, err
	}
	if kr == nil || !kr.HasBootHold() {
		return nil, custody.BootHoldContext{}, errProtectedKeyring
	}
	return kr, initialCtx, nil
}

// publishStartKeyring atomically applies any draining state, context advance
// or explicit revocation recorded before or during startup and publishes
// keyring under drainMu with panic-safe unlocking.
func (m *Manager) publishStartKeyring(
	keyring *custody.Keyring,
	initialCtx custody.BootHoldContext,
) error {
	m.drainMu.Lock()
	defer m.drainMu.Unlock()
	if m.bootHold != nil {
		if keyring == nil || !keyring.HasBootHold() {
			return errProtectedKeyring
		}
		if m.bootHold.context.Generation() > initialCtx.Generation() {
			if err := keyring.UpdateBootHoldContext(m.bootHold.context); err != nil {
				return err
			}
		}
		if m.bootHold.revokedGen >= m.bootHold.context.Generation() {
			if err := keyring.RevokeBootHold(); err != nil {
				return err
			}
		}
	}
	if m.drainKnown {
		keyring.SetDraining(m.draining)
	}
	m.keyringRef = keyring
	m.keyring.Store(keyring)
	return nil
}

// BootHoldContext returns the current trusted release context and true for a
// protected manager, or the zero value and false for an unprotected manager.
func (m *Manager) BootHoldContext() (custody.BootHoldContext, bool) {
	if m.bootHold == nil {
		return custody.BootHoldContext{}, false
	}
	m.drainMu.Lock()
	defer m.drainMu.Unlock()
	return m.bootHold.context, true
}

// verifiedSelfClaimsMatch checks that verified peer-token evidence is current
// at now and matches the local SelfClaims values and pinned identity binding
// and boot id.
func verifiedSelfClaimsMatch(
	ev custody.PeerEvidence,
	identity *custody.Identity,
	digest, zone, instanceID string,
	now time.Time,
) bool {
	if identity == nil || identity.BootID() == (custody.BootID{}) {
		return false
	}
	if ev.Nonce != identity.Binding() {
		return false
	}
	if digest == "" || zone == "" || instanceID == "" {
		return false
	}
	if ev.ImageDigest != digest || ev.Zone != zone || ev.InstanceID != instanceID {
		return false
	}
	return now.Before(ev.ExpiresAt) &&
		!ev.IssuedAt.After(now.Add(time.Minute)) &&
		!now.After(ev.IssuedAt.Add(2*time.Hour))
}
