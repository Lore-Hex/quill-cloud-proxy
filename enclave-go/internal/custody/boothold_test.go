package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type bootHoldFixture struct {
	fleet      *testFleet
	steady     *fakeClock
	priv       ed25519.PrivateKey
	authority  BootHoldAuthority
	ctx        BootHoldContext
	donor      *testInstance
	protected  *testInstance
	instanceID string
}

func testAuthorityKey(t *testing.T, seedByte byte) (ed25519.PrivateKey, BootHoldAuthority) {
	t.Helper()
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	auth, err := NewBootHoldAuthority(pub)
	if err != nil {
		t.Fatalf("NewBootHoldAuthority: %v", err)
	}
	return priv, auth
}

func testContext(t *testing.T, gen int64, resByte, priorByte byte) BootHoldContext {
	t.Helper()
	var res, prior [sha256.Size]byte
	for i := range res {
		res[i] = resByte
		prior[i] = priorByte
	}
	ctx, err := NewBootHoldContext(gen, res, prior)
	if err != nil {
		t.Fatalf("NewBootHoldContext: %v", err)
	}
	return ctx
}

func newBootHoldFixture(t *testing.T) *bootHoldFixture {
	t.Helper()
	fleet := newTestFleet(t)
	steady := newFakeClock()
	priv, auth := testAuthorityKey(t, 0x31)
	ctx := testContext(t, 1, 0x11, 0x22)
	doc, bundle := fleet.publish(testDigest("a"))
	donor := fleet.startWith("donor", testDigest("a"), "europe-west4-b", doc, bundle)

	fleet.started++
	randSrc := newTestRand("protected-instance")
	identity, err := NewIdentity(randSrc)
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	lists, err := NewListState(testDigest("a"), fleet.signer, fleet.clock.Now)
	if err != nil {
		t.Fatalf("NewListState: %v", err)
	}
	if adopted, err := lists.Offer(context.Background(), doc, bundle); err != nil || !adopted {
		t.Fatalf("Offer: adopted=%v err=%v", adopted, err)
	}
	instanceID := "1000000000000000001"
	keyring, err := NewKeyringWithBootHold(
		KeyringOptions{
			Now:        fleet.clock.Now,
			Rand:       randSrc,
			SelfDigest: testDigest("a"),
			SelfZone:   "us-central1-a",
			Lists:      lists,
		},
		BootHoldOptions{
			Authority:      auth,
			Context:        ctx,
			SelfInstanceID: instanceID,
			BootID:         identity.BootID(),
			SteadyNow:      steady.Now,
		},
	)
	if err != nil {
		t.Fatalf("NewKeyringWithBootHold: %v", err)
	}
	handoff, err := NewHandoff(HandoffOptions{
		Identity: identity,
		Keyring:  keyring,
		Lists:    lists,
		Tokens:   fleet.launcher,
		Now:      fleet.clock.Now,
		Rand:     randSrc,
	})
	if err != nil {
		t.Fatalf("NewHandoff: %v", err)
	}
	protected := &testInstance{
		fleet:    fleet,
		name:     "protected",
		digest:   testDigest("a"),
		zone:     "us-central1-a",
		identity: identity,
		lists:    lists,
		keyring:  keyring,
		handoff:  handoff,
	}
	return &bootHoldFixture{
		fleet:      fleet,
		steady:     steady,
		priv:       priv,
		authority:  auth,
		ctx:        ctx,
		donor:      donor,
		protected:  protected,
		instanceID: instanceID,
	}
}

func (f *bootHoldFixture) advanceBoth(d time.Duration) {
	f.fleet.clock.Advance(d)
	f.steady.Advance(d)
}

func (f *bootHoldFixture) signPermit(t *testing.T, permit BootHoldPermit, priv ed25519.PrivateKey) []byte {
	t.Helper()
	input, err := BootHoldPermitSigningInput(permit)
	if err != nil {
		t.Fatalf("BootHoldPermitSigningInput: %v", err)
	}
	sig := ed25519.Sign(priv, input)
	wire, err := EncodeBootHoldPermit(permit, sig)
	if err != nil {
		t.Fatalf("EncodeBootHoldPermit: %v", err)
	}
	return wire
}

func (f *bootHoldFixture) permitFor(ch BootHoldChallenge, required []EpochID, notBefore, expiresAt int64) BootHoldPermit {
	ctx, ok := f.protected.keyring.BootHoldContext()
	if !ok {
		panic("protected keyring missing context")
	}
	sorted := slices.Clone(required)
	slices.SortFunc(sorted, compareIDs)
	return BootHoldPermit{
		Generation:         ctx.Generation(),
		ReservationDigest:  ctx.ReservationDigest(),
		PriorActionsDigest: ctx.PriorActionsDigest(),
		InstanceID:         f.instanceID,
		Zone:               f.protected.zone,
		ImageDigest:        f.protected.digest,
		BootID:             f.protected.identity.BootID(),
		Challenge:          ch.Nonce,
		RequiredEpochs:     sorted,
		NotBefore:          notBefore,
		ExpiresAt:          expiresAt,
	}
}

func TestBootHoldLabelIsDistinct(t *testing.T) {
	labels := []string{
		labelEpoch, labelKeyID, labelPeerCard, labelHandoffRequest, labelHandoffResponse,
		labelHandoffResponseSig, labelDocument, labelPossession, labelPossessionAnswer,
		labelShadowFacts,
		deriveX25519, deriveXWing, deriveDEKWrap, deriveResultSign, deriveRecordMAC, derivePossession,
	}
	if slices.Contains(labels, labelBootHoldPermit) {
		t.Fatal("boot hold permit label collides with an existing label")
	}
	if slices.Contains(labels, labelBootHoldChallenge) {
		t.Fatal("boot hold challenge label collides with an existing label")
	}
	if labelBootHoldPermit == labelBootHoldChallenge {
		t.Fatal("boot hold permit and challenge labels collide")
	}
	if LabelBootHoldPermit != "trustedrouter-sealed-v1/boot-hold-permit" {
		t.Fatalf("unexpected permit label %q", LabelBootHoldPermit)
	}
	if LabelBootHoldChallenge != "trustedrouter-sealed-v1/boot-hold-challenge" {
		t.Fatalf("unexpected challenge label %q", LabelBootHoldChallenge)
	}
	if MaxBootHoldPermitWindow != 120*time.Second {
		t.Fatalf("unexpected max window %v", MaxBootHoldPermitWindow)
	}
}

func TestBootHoldAuthorityAndContextImmutabilityAndValidation(t *testing.T) {
	priv, _ := testAuthorityKey(t, 0x41)
	pub := bytes.Clone(priv.Public().(ed25519.PublicKey))
	wantPub := bytes.Clone(pub)

	auth, err := NewBootHoldAuthority(pub)
	if err != nil || !auth.Valid() {
		t.Fatalf("NewBootHoldAuthority: %v", err)
	}
	// Mutating the caller's slice does not mutate the pinned authority.
	pub[0] ^= 0xff
	if !bytes.Equal(auth.PublicKey(), wantPub) {
		t.Fatal("authority aliased caller input slice")
	}
	// Mutating the returned copy does not mutate the pinned authority.
	returned := auth.PublicKey()
	returned[1] ^= 0xff
	if !bytes.Equal(auth.PublicKey(), wantPub) {
		t.Fatal("authority exposed internal key slice")
	}

	// Reject wrong lengths (including 64-byte private keys) and all-zero keys.
	for name, bad := range map[string]ed25519.PublicKey{
		"nil":         nil,
		"short":       make(ed25519.PublicKey, ed25519.PublicKeySize-1),
		"long":        make(ed25519.PublicKey, ed25519.PublicKeySize+1),
		"private key": ed25519.PublicKey(priv),
		"all zero":    make(ed25519.PublicKey, ed25519.PublicKeySize),
	} {
		if _, err := NewBootHoldAuthority(bad); err == nil {
			t.Errorf("%s: accepted invalid authority key", name)
		}
	}
	if (BootHoldAuthority{}).Valid() || (BootHoldAuthority{}).PublicKey() != nil {
		t.Fatal("zero BootHoldAuthority reported valid")
	}

	// Context validation and regression prevention.
	var nz [sha256.Size]byte
	nz[0] = 1
	if _, err := NewBootHoldContext(0, nz, nz); err == nil {
		t.Error("accepted generation 0")
	}
	if _, err := NewBootHoldContext(-1, nz, nz); err == nil {
		t.Error("accepted negative generation")
	}
	if _, err := NewBootHoldContext(maxInteger+1, nz, nz); err == nil {
		t.Error("accepted generation over maxInteger")
	}
	if _, err := NewBootHoldContext(1, [sha256.Size]byte{}, nz); err == nil {
		t.Error("accepted zero reservation digest")
	}
	if _, err := NewBootHoldContext(1, nz, [sha256.Size]byte{}); err == nil {
		t.Error("accepted zero prior actions digest")
	}
	if (BootHoldContext{}).Valid() {
		t.Fatal("zero BootHoldContext reported valid")
	}

	c1 := testContext(t, 5, 0x11, 0x22)
	c2 := testContext(t, 6, 0x33, 0x44)
	if err := CheckBootHoldContextAdvance(c1, c2); err != nil {
		t.Fatalf("CheckBootHoldContextAdvance(5->6): %v", err)
	}
	for name, next := range map[string]BootHoldContext{
		"same generation":  testContext(t, 5, 0x55, 0x66),
		"older generation": testContext(t, 4, 0x55, 0x66),
	} {
		err := CheckBootHoldContextAdvance(c1, next)
		if !errors.Is(err, ErrBootHoldContextRegression) || RefusalReason(err) != ReasonBootHoldContextMismatch {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestNewKeyringWithBootHoldValidationAndLegacyIsolation(t *testing.T) {
	fleet := newTestFleet(t)
	lists, err := NewListState(testDigest("a"), fleet.signer, fleet.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, auth := testAuthorityKey(t, 0x32)
	ctx := testContext(t, 1, 0x10, 0x20)
	bootID := BootID{0: 0x01, 15: 0x02}

	baseOpts := KeyringOptions{
		Now:        fleet.clock.Now,
		Rand:       newTestRand("bh-opt"),
		SelfDigest: testDigest("a"),
		SelfZone:   "us-central1-a",
		Lists:      lists,
	}
	baseHold := BootHoldOptions{
		Authority:      auth,
		Context:        ctx,
		SelfInstanceID: "18446744073709551615",
		BootID:         bootID,
	}
	if _, err := NewKeyringWithBootHold(baseOpts, baseHold); err != nil {
		t.Fatalf("valid NewKeyringWithBootHold (max uint64) failed: %v", err)
	}
	minIDHold := baseHold
	minIDHold.SelfInstanceID = "1"
	if _, err := NewKeyringWithBootHold(baseOpts, minIDHold); err != nil {
		t.Fatalf("valid NewKeyringWithBootHold (id 1) failed: %v", err)
	}

	badCases := map[string]func(*KeyringOptions, *BootHoldOptions){
		"nil clock":         func(o *KeyringOptions, _ *BootHoldOptions) { o.Now = nil },
		"nil rand":          func(o *KeyringOptions, _ *BootHoldOptions) { o.Rand = nil },
		"nil lists":         func(o *KeyringOptions, _ *BootHoldOptions) { o.Lists = nil },
		"wrong digest":      func(o *KeyringOptions, _ *BootHoldOptions) { o.SelfDigest = testDigest("b") },
		"empty zone":        func(o *KeyringOptions, _ *BootHoldOptions) { o.SelfZone = "" },
		"invalid zone":      func(o *KeyringOptions, _ *BootHoldOptions) { o.SelfZone = "us-central1" },
		"unset authority":   func(_ *KeyringOptions, h *BootHoldOptions) { h.Authority = BootHoldAuthority{} },
		"unset context":     func(_ *KeyringOptions, h *BootHoldOptions) { h.Context = BootHoldContext{} },
		"empty instance":    func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "" },
		"zero instance":     func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "0" },
		"leading zero id":   func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "01" },
		"plus sign id":      func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "+1" },
		"minus sign id":     func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "-1" },
		"non-numeric id":    func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "vm-1" },
		"bad space id":      func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "123 456" },
		"uint64 overflow":   func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "18446744073709551616" },
		"all nines 20":      func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "99999999999999999999" },
		"zero boot id":      func(_ *KeyringOptions, h *BootHoldOptions) { h.BootID = BootID{} },
		"too long instance": func(_ *KeyringOptions, h *BootHoldOptions) { h.SelfInstanceID = "184467440737095516150" },
	}
	for name, mutate := range badCases {
		opts := baseOpts
		hold := baseHold
		mutate(&opts, &hold)
		if kr, err := NewKeyringWithBootHold(opts, hold); err == nil || kr != nil {
			t.Errorf("%s: unexpectedly succeeded", name)
		}
	}

	// Legacy keyring remains completely unaffected and refuses boot-hold calls.
	legacy, err := NewKeyring(baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.HasBootHold() || legacy.Draining() {
		t.Fatal("legacy keyring should not have boot hold or start draining")
	}
	if _, ok := legacy.BootHoldContext(); ok {
		t.Fatal("legacy keyring reported a boot hold context")
	}
	if _, err := legacy.IssueBootHoldChallenge(); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy IssueBootHoldChallenge: %v", err)
	}
	if _, err := legacy.ApplyBootHoldPermit(nil); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy ApplyBootHoldPermit: %v", err)
	}
	if err := legacy.UpdateBootHoldContext(testContext(t, 2, 0x11, 0x22)); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy UpdateBootHoldContext: %v", err)
	}
	if err := legacy.RevokeBootHold(); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy RevokeBootHold: %v", err)
	}
}

func TestBootHoldInitialHoldUnknownDrainAndContinuedService(t *testing.T) {
	f := newBootHoldFixture(t)
	kr := f.protected.keyring

	// Held from construction, even before any SetDraining call.
	if !kr.HasBootHold() || !kr.Draining() {
		t.Fatal("protected keyring must report effective drain from construction")
	}
	if _, err := kr.Create(); RefusalReason(err) != ReasonBootHold {
		t.Fatalf("Create while initially held: err = %v, want boot_hold", err)
	}
	if _, err := kr.IssueBootHoldChallenge(); RefusalReason(err) != ReasonDraining {
		t.Fatalf("IssueBootHoldChallenge before first drain read: err = %v, want draining", err)
	}

	// Signed possession proof truthfully reports draining=1 while held.
	nonce := [32]byte{0x0a}
	answer, err := BuildPossessionAnswer(f.protected.identity, kr, nonce, f.protected.token())
	if err != nil {
		t.Fatalf("BuildPossessionAnswer: %v", err)
	}
	wire := checkPossessionAnswer(t, answer, nonce, nil)
	if wire.Draining != 1 || len(wire.Proofs) != 0 {
		t.Fatalf("initial proof: draining=%d proofs=%d, want 1 and 0", wire.Draining, len(wire.Proofs))
	}

	// Donor creates an epoch; protected instance imports it while held.
	e1 := f.donor.mustCreate()
	res := f.protected.take(f.donor)
	if !slices.Equal(res.NewEpochs, ids(e1.EpochID)) {
		t.Fatalf("import while held: %+v", res)
	}

	// Protected instance can hand off held epochs to another peer while held.
	doc, bundle, err := f.donor.lists.Accepted()
	if err != nil {
		t.Fatal(err)
	}
	peer := f.fleet.startWith("peer", testDigest("a"), "asia-northeast1-c", doc.Document(), bundle)
	peerRes := peer.take(f.protected)
	if !slices.Equal(peerRes.NewEpochs, ids(e1.EpochID)) {
		t.Fatalf("hand-off answer while held: %+v", peerRes)
	}

	// After 31 minutes (past the 30-minute spread and heard-region windows),
	// the imported epoch stays pending because first advertisement is held.
	f.advanceBoth(31 * minute)
	if len(kr.Sealable()) != 0 {
		t.Fatal("epoch started advertising while under boot hold")
	}
	if _, ok := kr.Preferred(); ok {
		t.Fatal("pending epoch became preferred while under boot hold")
	}

	// Serving, wrapping, signing, MAC, possession proof and document build continue.
	pub := kr.Public()
	if len(pub) != 1 || pub[0].Advertised {
		t.Fatalf("Public while held: %+v", pub)
	}
	dek := bytes.Repeat([]byte{0x55}, dekSize)
	wrapped, err := kr.WrapDEK(e1.EpochID, lastingPermit, dek, []byte("aad"))
	if err != nil {
		t.Fatalf("WrapDEK while held: %v", err)
	}
	opened, err := kr.UnwrapDEK(e1.EpochID, lastingPermit, wrapped, []byte("aad"))
	if err != nil || !bytes.Equal(opened, dek) {
		t.Fatalf("UnwrapDEK while held: %v", err)
	}
	if _, err := kr.Sign(e1.EpochID, lastingPermit, []byte("msg")); err != nil {
		t.Fatalf("Sign while held: %v", err)
	}
	if _, err := kr.MAC(e1.EpochID, lastingPermit, []byte("msg")); err != nil {
		t.Fatalf("MAC while held: %v", err)
	}
	if _, err := kr.ProvePossession(e1.EpochID, nonce, f.protected.identity.BootID(), f.fleet.clock.Unix()); err != nil {
		t.Fatalf("ProvePossession while held: %v", err)
	}
	if _, err := BuildDocument(kr, f.protected.lists); err != nil {
		t.Fatalf("BuildDocument while held: %v", err)
	}
	answer, err = BuildPossessionAnswer(f.protected.identity, kr, nonce, f.protected.token())
	if err != nil {
		t.Fatalf("BuildPossessionAnswer with epoch while held: %v", err)
	}
	wire = checkPossessionAnswer(t, answer, nonce, map[EpochID][]byte{e1.EpochID: pub[0].PossessionKey})
	if wire.Draining != 1 || len(wire.Proofs) != 1 || wire.Proofs[0].EpochID != e1.EpochID {
		t.Fatalf("proof while held: draining=%d proofs=%d", wire.Draining, len(wire.Proofs))
	}

	// Expiry continues unchanged while held.
	f.fleet.clock.Set(e1.OpenNotAfter)
	f.steady.Set(e1.OpenNotAfter)
	if kr.Has(e1.EpochID) {
		t.Fatal("expired epoch still reported held")
	}
	if destroyed := kr.Sweep(); !slices.Equal(destroyed, ids(e1.EpochID)) {
		t.Fatalf("Sweep while held destroyed %v, want %v", destroyed, ids(e1.EpochID))
	}
}

func TestBootHoldPositiveClearancePossessionNonceReuseAndRotation(t *testing.T) {
	f := newBootHoldFixture(t)
	kr := f.protected.keyring

	// Import an epoch from donor and wait out the 30-minute spread period while held.
	e1 := f.donor.mustCreate()
	f.protected.take(f.donor)
	f.advanceBoth(30 * minute)

	// First operator drain read clears operator drain, but boot hold stays active.
	kr.SetDraining(false)
	if !kr.Draining() {
		t.Fatal("clearing operator drain alone must not clear boot hold")
	}
	if len(kr.Sealable()) != 0 {
		t.Fatal("epoch advertised before boot hold permit")
	}

	// Issue challenge and reuse its exact 32-byte nonce in BuildPossessionAnswer.
	ch, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatalf("IssueBootHoldChallenge: %v", err)
	}
	if ch.Generation != 1 || ch.BootID != f.protected.identity.BootID() {
		t.Fatalf("unexpected challenge metadata: %+v", ch)
	}
	pub := kr.Public()
	proofAnswer, err := BuildPossessionAnswer(f.protected.identity, kr, ch.Nonce, f.protected.token())
	if err != nil {
		t.Fatalf("BuildPossessionAnswer with challenge nonce: %v", err)
	}
	wire := checkPossessionAnswer(t, proofAnswer, ch.Nonce, map[EpochID][]byte{e1.EpochID: pub[0].PossessionKey})
	if wire.Draining != 1 || len(wire.Proofs) != 1 || wire.Proofs[0].EpochID != e1.EpochID {
		t.Fatalf("pre-clearance proof: draining=%d proofs=%d", wire.Draining, len(wire.Proofs))
	}

	// Apply a valid 120-second permit signed by the pinned authority.
	now := f.fleet.clock.Unix()
	permitBytes := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), now, now+maxBootHoldPermitSeconds), f.priv)
	if _, err := kr.ApplyBootHoldPermit(permitBytes); err != nil {
		t.Fatalf("ApplyBootHoldPermit: %v", err)
	}
	if kr.Draining() {
		t.Fatal("Draining reported true during active valid clearance")
	}

	// Signed possession proof now truthfully reports draining=0.
	proofAfter, err := BuildPossessionAnswer(f.protected.identity, kr, [32]byte{0xbb}, f.protected.token())
	if err != nil {
		t.Fatal(err)
	}
	wireAfter := checkPossessionAnswer(t, proofAfter, [32]byte{0xbb}, map[EpochID][]byte{e1.EpochID: pub[0].PossessionKey})
	if wireAfter.Draining != 0 {
		t.Fatalf("cleared proof reported draining=%d, want 0", wireAfter.Draining)
	}

	// First advertisement commits and epoch creation succeeds during the lease.
	if got := kr.Sealable(); len(got) != 1 || got[0].Record.EpochID != e1.EpochID {
		t.Fatalf("Sealable after clearance: %+v", got)
	}
	e2, err := kr.Create()
	if err != nil {
		t.Fatalf("Create during clearance: %v", err)
	}

	// Once the 120-second lease expires, hold returns: e1 stays advertised,
	// e2 stays pending, and Create is refused.
	f.advanceBoth(120 * time.Second)
	if !kr.Draining() {
		t.Fatal("hold did not return at lease expiry")
	}
	if _, err := kr.Create(); RefusalReason(err) != ReasonBootHold {
		t.Fatalf("Create after lease expiry: %v", err)
	}
	f.advanceBoth(30 * minute)
	if got := kr.Sealable(); len(got) != 1 || got[0].Record.EpochID != e1.EpochID {
		t.Fatalf("already-advertised e1 must stay advertised while e2 stays pending: %+v", got)
	}

	// Revalidation handles rotation without restarting the process.
	ch2, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatalf("second IssueBootHoldChallenge: %v", err)
	}
	now = f.fleet.clock.Unix()
	permit2 := f.signPermit(t, f.permitFor(ch2, ids(e1.EpochID, e2.EpochID), now, now+60), f.priv)
	if _, err := kr.ApplyBootHoldPermit(permit2); err != nil {
		t.Fatalf("revalidation ApplyBootHoldPermit: %v", err)
	}
	if got := kr.Sealable(); len(got) != 2 {
		t.Fatalf("e2 did not advertise after revalidation: %d sealable", len(got))
	}
	if _, err := kr.Create(); err != nil {
		t.Fatalf("rotation Create after revalidation: %v", err)
	}
}

func TestBootHoldRefusals(t *testing.T) {
	t.Run("no cold-start clearance from empty set", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		kr.SetDraining(false)
		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		now := f.fleet.clock.Unix()
		// Empty required_epochs is rejected at signing-input and wire parse level.
		emptyPermit := f.permitFor(ch, nil, now, now+60)
		if _, err := BootHoldPermitSigningInput(emptyPermit); err == nil {
			t.Fatal("empty required_epochs produced signing input")
		}
		// Craft a signed wire JSON with empty required_epochs directly.
		rawInput, err := bootHoldPermitInput(emptyPermit)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(f.priv, rawInput)
		badJSON := `{"v":1,"generation":1,"reservation_sha256":"` + strings.Repeat("11", 32) +
			`","prior_actions_sha256":"` + strings.Repeat("22", 32) +
			`","instance_id":"` + f.instanceID + `","zone":"` + f.protected.zone +
			`","image_digest":"` + f.protected.digest + `","boot_id":"` + f.protected.identity.BootID().String() +
			`","challenge":"` + hex.EncodeToString(ch.Nonce[:]) + `","required_epochs":[],"not_before":` +
			`1800000000,"expires_at":1800000060,"sig":"` + base64.StdEncoding.EncodeToString(sig) + `"}`
		if _, err := kr.ApplyBootHoldPermit([]byte(badJSON)); RefusalReason(err) != ReasonMalformed {
			t.Fatalf("empty required_epochs: err = %v, want malformed", err)
		}
		// Nonempty required_epochs naming an unheld epoch is also refused.
		unheld := f.signPermit(t, f.permitFor(ch, ids(EpochID{0x99}), now, now+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(unheld); RefusalReason(err) != ReasonBootHoldMissingEpoch {
			t.Fatalf("unheld epoch: err = %v, want boot_hold_missing_epoch", err)
		}
		if !kr.Draining() {
			t.Fatal("empty keyring was cleared")
		}
	})

	t.Run("binding, signer, challenge, replay and time window refusals", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		kr.SetDraining(false)

		otherPriv, _ := testAuthorityKey(t, 0x99)
		now := f.fleet.clock.Unix()

		// Without a pending challenge, a signed permit is refused.
		noChallenge := f.signPermit(t, f.permitFor(BootHoldChallenge{Nonce: [32]byte{1}}, ids(e1.EpochID), now, now+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(noChallenge); RefusalReason(err) != ReasonBootHoldChallengeInvalid {
			t.Fatalf("no pending challenge: %v", err)
		}

		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		base := f.permitFor(ch, ids(e1.EpochID), now, now+60)

		cases := []struct {
			name   string
			priv   ed25519.PrivateKey
			mutate func(*BootHoldPermit)
			reason string
		}{
			{"wrong signer", otherPriv, func(*BootHoldPermit) {}, ReasonSignatureInvalid},
			{"wrong generation", f.priv, func(p *BootHoldPermit) { p.Generation = 2 }, ReasonBootHoldContextMismatch},
			{"wrong reservation", f.priv, func(p *BootHoldPermit) { p.ReservationDigest[0] ^= 1 }, ReasonBootHoldContextMismatch},
			{"wrong prior actions", f.priv, func(p *BootHoldPermit) { p.PriorActionsDigest[0] ^= 1 }, ReasonBootHoldContextMismatch},
			{"wrong instance", f.priv, func(p *BootHoldPermit) { p.InstanceID = "1000000000000000002" }, ReasonBootHoldIdentityMismatch},
			{"wrong zone", f.priv, func(p *BootHoldPermit) { p.Zone = "europe-west4-b" }, ReasonBootHoldIdentityMismatch},
			{"wrong digest", f.priv, func(p *BootHoldPermit) { p.ImageDigest = testDigest("other") }, ReasonBootHoldIdentityMismatch},
			{"wrong boot id", f.priv, func(p *BootHoldPermit) { p.BootID[0] ^= 1 }, ReasonBootHoldIdentityMismatch},
			{"wrong challenge", f.priv, func(p *BootHoldPermit) { p.Challenge[0] ^= 1 }, ReasonBootHoldChallengeInvalid},
		}
		for _, tc := range cases {
			p := base
			tc.mutate(&p)
			wire := f.signPermit(t, p, tc.priv)
			if _, err := kr.ApplyBootHoldPermit(wire); RefusalReason(err) != tc.reason {
				t.Errorf("%s: err = %v, want %s", tc.name, err, tc.reason)
			}
		}

		// Oversized permit is refused before parsing.
		if _, err := kr.ApplyBootHoldPermit(bytes.Repeat([]byte("a"), maxBootHoldPermitBytes+1)); RefusalReason(err) != ReasonTooLarge {
			t.Fatalf("oversized permit: %v", err)
		}

		// Non-canonical JSON spelling (whitespace) is refused.
		goodWire := f.signPermit(t, base, f.priv)
		if _, err := kr.ApplyBootHoldPermit(append(bytes.Clone(goodWire), '\n')); RefusalReason(err) != ReasonMalformed {
			t.Fatalf("trailing newline: %v", err)
		}
		if _, err := kr.ApplyBootHoldPermit(bytes.Replace(goodWire, []byte(`"v":1`), []byte(`"v": 1`), 1)); RefusalReason(err) != ReasonMalformed {
			t.Fatalf("whitespace in JSON: %v", err)
		}

		// Window > 120 seconds is refused (both by encoder and wire verifier).
		wide := base
		wide.ExpiresAt = wide.NotBefore + maxBootHoldPermitSeconds + 1
		if _, err := BootHoldPermitSigningInput(wide); err == nil {
			t.Fatal("121s window accepted by BootHoldPermitSigningInput")
		}
		wideWire := bytes.Replace(goodWire, []byte(`"expires_at":1800000060`), []byte(`"expires_at":1800000121`), 1)
		if _, err := VerifyBootHoldPermit(f.authority, wideWire); RefusalReason(err) != ReasonMalformed {
			t.Fatalf("121s wire window: %v", err)
		}

		// Duplicate and unsorted required_epochs are refused on the wire.
		epHex := e1.EpochID.String()
		dupWire := bytes.Replace(goodWire,
			[]byte(`"required_epochs":["`+epHex+`"]`),
			[]byte(`"required_epochs":["`+epHex+`","`+epHex+`"]`), 1)
		if _, err := VerifyBootHoldPermit(f.authority, dupWire); RefusalReason(err) != ReasonMalformed {
			t.Fatalf("duplicate required_epochs: %v", err)
		}
		unsortedWire := bytes.Replace(goodWire,
			[]byte(`"required_epochs":["`+epHex+`"]`),
			[]byte(`"required_epochs":["ffffffffffffffffffffffffffffffff","00000000000000000000000000000001"]`), 1)
		if _, err := VerifyBootHoldPermit(f.authority, unsortedWire); RefusalReason(err) != ReasonMalformed {
			t.Fatalf("unsorted required_epochs: %v", err)
		}

		// Future not_before is refused and consumes the matched challenge.
		future := base
		future.NotBefore = now + 1
		future.ExpiresAt = now + 61
		if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, future, f.priv)); RefusalReason(err) != ReasonBootHoldNotYetValid {
			t.Fatalf("future not_before: %v", err)
		}

		// Renewing a challenge invalidates the prior challenge.
		chOld, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		chNew, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		oldPermit := f.signPermit(t, f.permitFor(chOld, ids(e1.EpochID), now, now+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(oldPermit); RefusalReason(err) != ReasonBootHoldChallengeInvalid {
			t.Fatalf("renewed challenge accepted old challenge: %v", err)
		}

		// Apply valid permit for chNew, then verify replay is refused.
		newPermit := f.signPermit(t, f.permitFor(chNew, ids(e1.EpochID), now, now+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(newPermit); err != nil {
			t.Fatalf("valid permit for chNew: %v", err)
		}
		if _, err := kr.ApplyBootHoldPermit(newPermit); RefusalReason(err) != ReasonBootHoldChallengeInvalid {
			t.Fatalf("replayed permit accepted: %v", err)
		}

		// Invalid replacement permit cannot extend an active lease.
		f.advanceBoth(30 * time.Second)
		chBad, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		badReplacement := f.signPermit(t, f.permitFor(chBad, ids(e1.EpochID), f.fleet.clock.Unix(), f.fleet.clock.Unix()+120), otherPriv)
		if _, err := kr.ApplyBootHoldPermit(badReplacement); RefusalReason(err) != ReasonSignatureInvalid {
			t.Fatalf("bad replacement: %v", err)
		}
		// Original 60s lease still expires 30s later (not extended).
		f.advanceBoth(30 * time.Second)
		if !kr.Draining() {
			t.Fatal("invalid replacement extended the lease")
		}

		// Challenge expires after 120s on wall or steady clock.
		chExp, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		f.steady.Advance(120 * time.Second)
		expChPermit := f.signPermit(t, f.permitFor(chExp, ids(e1.EpochID), f.fleet.clock.Unix(), f.fleet.clock.Unix()+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(expChPermit); RefusalReason(err) != ReasonBootHoldChallengeInvalid {
			t.Fatalf("steady-expired challenge accepted: %v", err)
		}
	})

	t.Run("required epoch expiring mid-lease immediately re-engages hold", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		kr.SetDraining(false)

		// Refresh list so Create would otherwise be allowed near e1.OpenNotAfter.
		f.fleet.clock.Set(e1.OpenNotAfter - 30)
		f.steady.Set(e1.OpenNotAfter - 30)
		doc, bundle := f.fleet.publish(testDigest("a"))
		f.protected.mustAccept(doc, bundle)

		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		now := f.fleet.clock.Unix()
		// Lease is valid for 120s, but e1 expires in 30s.
		permit := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), now, now+120), f.priv)
		if _, err := kr.ApplyBootHoldPermit(permit); err != nil {
			t.Fatal(err)
		}
		f.advanceBoth(29 * time.Second)
		if kr.Draining() {
			t.Fatal("held 1s before required epoch expiry")
		}
		f.advanceBoth(time.Second)
		if !kr.Draining() {
			t.Fatal("still cleared after required epoch expired")
		}
		if _, err := kr.Create(); RefusalReason(err) != ReasonBootHold {
			t.Fatalf("Create after required epoch expired: %v", err)
		}
	})

	t.Run("max epochs permit fits size limit and verifies", func(t *testing.T) {
		priv, auth := testAuthorityKey(t, 0x77)
		ctx := testContext(t, maxInteger, 0xab, 0xcd)
		epochs := make([]EpochID, maxEpochs)
		var seq uint16 = 1
		for i := range epochs {
			binary.BigEndian.PutUint16(epochs[i][:2], seq)
			seq++
		}
		permit := BootHoldPermit{
			Generation:         ctx.Generation(),
			ReservationDigest:  ctx.ReservationDigest(),
			PriorActionsDigest: ctx.PriorActionsDigest(),
			InstanceID:         "18446744073709551615",
			Zone:               strings.Repeat("a", maxZoneLength-2) + "-z",
			ImageDigest:        testDigest("max"),
			BootID:             BootID{0: 1, 15: 2},
			Challenge:          [32]byte{0: 3, 31: 4},
			RequiredEpochs:     epochs,
			NotBefore:          testStart,
			ExpiresAt:          testStart + maxBootHoldPermitSeconds,
		}
		input, err := BootHoldPermitSigningInput(permit)
		if err != nil {
			t.Fatalf("BootHoldPermitSigningInput: %v", err)
		}
		wire, err := EncodeBootHoldPermit(permit, ed25519.Sign(priv, input))
		if err != nil {
			t.Fatalf("EncodeBootHoldPermit: %v", err)
		}
		if len(wire) > maxBootHoldPermitBytes {
			t.Fatalf("max-size permit is %d bytes, over %d", len(wire), maxBootHoldPermitBytes)
		}
		got, err := VerifyBootHoldPermit(auth, wire)
		if err != nil || len(got.RequiredEpochs) != maxEpochs {
			t.Fatalf("VerifyBootHoldPermit: err=%v len=%d", err, len(got.RequiredEpochs))
		}
	})
}

func TestBootHoldDualClockExpiryRollbackAndCommitPointGate(t *testing.T) {
	t.Run("steady clock expires lease even when wall clock is frozen", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		kr.SetDraining(false)

		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		// Permit [T, T+120] applied at T+50 leaves only 70s of steady budget.
		notBefore := f.fleet.clock.Unix()
		f.advanceBoth(50 * time.Second)
		permit := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), notBefore, notBefore+120), f.priv)
		if _, err := kr.ApplyBootHoldPermit(permit); err != nil {
			t.Fatalf("ApplyBootHoldPermit: %v", err)
		}

		// Freeze wall clock; advance only steady clock.
		f.steady.Advance(69 * time.Second)
		if kr.Draining() {
			t.Fatal("expired 1s before steady budget ended")
		}
		f.steady.Advance(time.Second)
		if !kr.Draining() {
			t.Fatal("lease survived past steady elapsed bound with frozen wall clock")
		}
		if _, err := kr.Create(); RefusalReason(err) != ReasonBootHold {
			t.Fatalf("Create after steady expiry: %v", err)
		}
	})

	t.Run("wall clock rollback never resurrects expired lease", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		f.advanceBoth(30 * minute)
		kr.SetDraining(false)

		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		start := f.fleet.clock.Unix()
		permit := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), start, start+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(permit); err != nil {
			t.Fatal(err)
		}

		// Expire on wall clock, then roll both underlying clocks backwards.
		f.fleet.clock.Set(start + 60)
		if !kr.Draining() {
			t.Fatal("did not expire at expires_at")
		}
		f.fleet.clock.Set(start + 10)
		f.steady.Set(start + 10)

		if !kr.Draining() {
			t.Fatal("wall clock rollback resurrected lease in Draining")
		}
		if _, err := kr.Create(); RefusalReason(err) != ReasonBootHold {
			t.Fatalf("wall clock rollback allowed Create: %v", err)
		}
		// Even BuildDocumentAt with an earlier timestamp cannot advertise.
		if _, err := BuildDocumentAt(kr, f.protected.lists, time.Unix(start+10, 0)); err != nil {
			t.Fatalf("BuildDocumentAt: %v", err)
		}
		if len(kr.Sealable()) != 0 {
			t.Fatal("wall clock rollback allowed first advertisement")
		}
		answer, err := BuildPossessionAnswer(f.protected.identity, kr, [32]byte{0x44}, f.protected.token())
		if err != nil {
			t.Fatal(err)
		}
		wire := checkPossessionAnswer(t, answer, [32]byte{0x44}, map[EpochID][]byte{e1.EpochID: kr.Public()[0].PossessionKey})
		if wire.Draining != 1 {
			t.Fatalf("proof after rollback reported draining=%d, want 1", wire.Draining)
		}
	})

	t.Run("commit-point gate catches expiry during Create", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		kr.SetDraining(false)

		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		start := f.fleet.clock.Unix()
		permit := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), start, start+30), f.priv)
		if _, err := kr.ApplyBootHoldPermit(permit); err != nil {
			t.Fatal(err)
		}

		// Advance clock past expiry while Create draws randomness before locking.
		kr.rand = &onReadRand{
			source: newTestRand("commit-race"),
			before: func() { f.advanceBoth(30 * time.Second) },
		}
		if _, err := kr.Create(); RefusalReason(err) != ReasonBootHold {
			t.Fatalf("Create expiring in flight: err = %v, want boot_hold", err)
		}
		if got := f.protected.epochIDs(); !slices.Equal(got, ids(e1.EpochID)) {
			t.Fatalf("keyring mutated after commit-point refusal: %v", got)
		}
	})
}

func TestBootHoldOperatorDrainVetoRevocationAndContextRefresh(t *testing.T) {
	f := newBootHoldFixture(t)
	kr := f.protected.keyring
	e1 := f.donor.mustCreate()
	f.protected.take(f.donor)
	kr.SetDraining(false)

	// Issue challenge, clear, verify repeated SetDraining(false) does not disrupt.
	ch, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	now := f.fleet.clock.Unix()
	permit := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), now, now+120), f.priv)
	if _, err := kr.ApplyBootHoldPermit(permit); err != nil {
		t.Fatal(err)
	}
	kr.SetDraining(false)
	if kr.Draining() {
		t.Fatal("idempotent SetDraining(false) disrupted active lease")
	}

	// Issue a new challenge, then set operator drain: both active lease and
	// pending challenge are immediately consumed.
	chBeforeDrain, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	permitBeforeDrain := f.signPermit(t, f.permitFor(chBeforeDrain, ids(e1.EpochID), now, now+120), f.priv)
	kr.SetDraining(true)
	if !kr.Draining() {
		t.Fatal("operator drain did not take effect")
	}
	if _, err := kr.Create(); RefusalReason(err) != ReasonDraining {
		t.Fatalf("Create under operator drain: %v", err)
	}
	// Withdrawing operator drain must NOT restore the old lease or challenge.
	kr.SetDraining(false)
	if !kr.Draining() {
		t.Fatal("old lease survived operator drain withdrawal")
	}
	if _, err := kr.ApplyBootHoldPermit(permitBeforeDrain); RefusalReason(err) != ReasonBootHoldChallengeInvalid {
		t.Fatalf("challenge from before operator drain cleared after withdrawal: %v", err)
	}

	// Fresh challenge + permit clears again under the SAME generation after
	// operator drain withdrawal; explicit RevokeBootHold immediately consumes
	// both active grant and pending challenge and blocks further clearance
	// until a strictly higher trusted generation is installed.
	ch2, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch2, ids(e1.EpochID), now, now+120), f.priv)); err != nil {
		t.Fatal(err)
	}
	chPending, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.RevokeBootHold(); err != nil {
		t.Fatal(err)
	}
	if !kr.Draining() {
		t.Fatal("RevokeBootHold did not return to hold")
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(chPending, ids(e1.EpochID), now, now+120), f.priv)); RefusalReason(err) != ReasonBootHoldRevoked {
		t.Fatalf("RevokeBootHold did not block pending permit on revoked gen: %v", err)
	}
	if _, err := kr.IssueBootHoldChallenge(); RefusalReason(err) != ReasonBootHoldRevoked {
		t.Fatalf("RevokeBootHold did not block new challenge on revoked gen: %v", err)
	}
	// Withdrawing operator drain does NOT clear an explicit revocation.
	kr.SetDraining(false)
	if _, err := kr.IssueBootHoldChallenge(); RefusalReason(err) != ReasonBootHoldRevoked {
		t.Fatalf("SetDraining(false) cleared explicit revocation: %v", err)
	}

	// Same-generation context update is refused and leaves revocation active.
	if err := kr.UpdateBootHoldContext(testContext(t, 1, 0x33, 0x44)); !errors.Is(err, ErrBootHoldContextRegression) {
		t.Fatalf("same-generation refresh: %v", err)
	}
	if _, err := kr.IssueBootHoldChallenge(); RefusalReason(err) != ReasonBootHoldRevoked {
		t.Fatalf("refused context update cleared revocation: %v", err)
	}

	// Advancing to a strictly higher generation lifts the prior-generation
	// revocation while staying in hold until cleared with a fresh gen-2 permit.
	nextCtx := testContext(t, 2, 0x33, 0x44)
	if err := kr.UpdateBootHoldContext(nextCtx); err != nil {
		t.Fatalf("UpdateBootHoldContext(gen 2): %v", err)
	}
	if !kr.Draining() {
		t.Fatal("context refresh did not remain in hold")
	}
	ch4, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if ch4.Generation != 2 {
		t.Fatalf("challenge generation = %d, want 2", ch4.Generation)
	}
	// Permit signed for gen 1 with ch4 is refused; permit for gen 2 succeeds.
	oldGenPermit := f.permitFor(ch4, ids(e1.EpochID), now, now+120)
	oldGenPermit.Generation = 1
	oldGenPermit.ReservationDigest = f.ctx.ReservationDigest()
	oldGenPermit.PriorActionsDigest = f.ctx.PriorActionsDigest()
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, oldGenPermit, f.priv)); RefusalReason(err) != ReasonBootHoldContextMismatch {
		t.Fatalf("old context permit: %v", err)
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch4, ids(e1.EpochID), now, now+120), f.priv)); err != nil {
		t.Fatalf("new context permit: %v", err)
	}
	if kr.Draining() {
		t.Fatal("new context permit did not clear hold")
	}
	// Advancing context while cleared immediately returns to hold.
	if err := kr.UpdateBootHoldContext(testContext(t, 3, 0x55, 0x66)); err != nil {
		t.Fatalf("UpdateBootHoldContext(gen 3): %v", err)
	}
	if !kr.Draining() {
		t.Fatal("context advance from cleared state did not return to hold")
	}
}

func TestBootHoldConcurrency(t *testing.T) {
	f := newBootHoldFixture(t)
	kr := f.protected.keyring
	e1 := f.donor.mustCreate()
	f.protected.take(f.donor)
	kr.SetDraining(false)

	var wg sync.WaitGroup
	wg.Add(5)
	go func() {
		defer wg.Done()
		for range 40 {
			ch, err := kr.IssueBootHoldChallenge()
			if err != nil {
				continue
			}
			now := f.fleet.clock.Unix()
			permit := f.permitFor(ch, ids(e1.EpochID), now, now+60)
			input, err := BootHoldPermitSigningInput(permit)
			if err != nil {
				t.Errorf("BootHoldPermitSigningInput: %v", err)
				continue
			}
			wire, err := EncodeBootHoldPermit(permit, ed25519.Sign(f.priv, input))
			if err != nil {
				t.Errorf("EncodeBootHoldPermit: %v", err)
				continue
			}
			_, _ = kr.ApplyBootHoldPermit(wire)
		}
	}()
	go func() {
		defer wg.Done()
		for range 40 {
			_, _ = kr.Create()
			_ = kr.Public()
			_ = kr.Draining()
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 40 {
			var nonce [32]byte
			nonce[0] = byte(i)
			_, _ = BuildPossessionAnswer(f.protected.identity, kr, nonce, f.protected.token())
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 20 {
			kr.SetDraining(i%2 == 0)
			_ = kr.RevokeBootHold()
			kr.SetDraining(false)
		}
	}()
	nextContexts := make([]BootHoldContext, 10)
	for i := range nextContexts {
		nextContexts[i] = testContext(t, int64(i+2), byte(0x10+i), byte(0x20+i))
	}
	go func() {
		defer wg.Done()
		for _, next := range nextContexts {
			_ = kr.UpdateBootHoldContext(next)
			_ = kr.Sweep()
		}
	}()
	wg.Wait()
}

// TestBootHoldPermitInteropVector pins the exact Go/Python wire format and
// domain-separated canonical Ed25519 signature input from fixed synthetic data.
//
// Wire JSON object (one canonical spelling, no whitespace, exact field order,
// max 16 KiB):
//
//	{"v":1,"generation":<1..2^53>,"reservation_sha256":"<64 hex>",
//	 "prior_actions_sha256":"<64 hex>","instance_id":"<id>","zone":"<zone>",
//	 "image_digest":"sha256:<64 hex>","boot_id":"<32 hex>",
//	 "challenge":"<64 hex>","required_epochs":["<32 hex>",...],
//	 "not_before":<unix>,"expires_at":<unix>,"sig":"<base64(64 bytes)>"}
//
// Canonical Ed25519 signing input (Appendix A framing):
//
//	ASCII("trustedrouter-sealed-v1/boot-hold-permit") || 0x00 ||
//	F(u64be(v)) || F(u64be(generation)) ||
//	F(reservation_sha256[32]) || F(prior_actions_sha256[32]) ||
//	F(ASCII(instance_id)) || F(ASCII(zone)) || F(ASCII(image_digest)) ||
//	F(boot_id[16]) || F(challenge[32]) ||
//	u32be(len(required_epochs)) || F(epoch_0[16]) || ... ||
//	F(u64be(not_before)) || F(u64be(expires_at))
//
// where F(x) = u32be(len(x)) || x.
func TestBootHoldPermitInteropVector(t *testing.T) {
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	auth, err := NewBootHoldAuthority(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}

	var resDigest, priorDigest [sha256.Size]byte
	for i := range sha256.Size {
		resDigest[i] = 0x11
		priorDigest[i] = 0x22
	}
	var bootID BootID
	for i := range bootID {
		bootID[i] = byte(0x30 + i)
	}
	var challenge [possessionNonceSize]byte
	for i := range challenge {
		challenge[i] = byte(0x40 + i)
	}
	var ep1, ep2 EpochID
	for i := range ep1 {
		ep1[i] = 0x01
		ep2[i] = 0x02
	}
	const (
		instanceID  = "18446744073709551615"
		zone        = "us-central1-a"
		imageDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		notBefore   = int64(1800000000) // 0x000000006b49d200
		expiresAt   = int64(1800000120) // 0x000000006b49d278
	)

	permit := BootHoldPermit{
		Generation:         7,
		ReservationDigest:  resDigest,
		PriorActionsDigest: priorDigest,
		InstanceID:         instanceID,
		Zone:               zone,
		ImageDigest:        imageDigest,
		BootID:             bootID,
		Challenge:          challenge,
		RequiredEpochs:     []EpochID{ep1, ep2},
		NotBefore:          notBefore,
		ExpiresAt:          expiresAt,
	}

	// Build expected canonical input byte-for-byte directly from the wire spec:
	// label, 0x00, v=1, generation=7, reservation, prior_actions, instance_id,
	// zone, image_digest, boot_id, challenge, required_epochs[2], not_before,
	// expires_at.
	var wantCanonical []byte
	wantCanonical = append(wantCanonical, "trustedrouter-sealed-v1/boot-hold-permit"...)
	wantCanonical = append(wantCanonical, 0x00)
	wantCanonical = append(wantCanonical, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1)
	wantCanonical = append(wantCanonical, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 7)
	wantCanonical = append(wantCanonical, 0, 0, 0, 32)
	wantCanonical = append(wantCanonical, bytes.Repeat([]byte{0x11}, 32)...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 32)
	wantCanonical = append(wantCanonical, bytes.Repeat([]byte{0x22}, 32)...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 20)
	wantCanonical = append(wantCanonical, instanceID...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 13)
	wantCanonical = append(wantCanonical, zone...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 71)
	wantCanonical = append(wantCanonical, imageDigest...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 16)
	wantCanonical = append(wantCanonical, bootID[:]...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 32)
	wantCanonical = append(wantCanonical, challenge[:]...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 2)
	wantCanonical = append(wantCanonical, 0, 0, 0, 16)
	wantCanonical = append(wantCanonical, ep1[:]...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 16)
	wantCanonical = append(wantCanonical, ep2[:]...)
	wantCanonical = append(wantCanonical, 0, 0, 0, 8, 0, 0, 0, 0, 0x6b, 0x49, 0xd2, 0x00)
	wantCanonical = append(wantCanonical, 0, 0, 0, 8, 0, 0, 0, 0, 0x6b, 0x49, 0xd2, 0x78)

	gotCanonical, err := BootHoldPermitSigningInput(permit)
	if err != nil {
		t.Fatalf("BootHoldPermitSigningInput: %v", err)
	}
	if !bytes.Equal(gotCanonical, wantCanonical) {
		t.Fatalf("canonical bytes mismatch\n got %x\nwant %x", gotCanonical, wantCanonical)
	}

	sig := ed25519.Sign(priv, wantCanonical)
	wantWire := `{"v":1,"generation":7,"reservation_sha256":"` + hex.EncodeToString(resDigest[:]) +
		`","prior_actions_sha256":"` + hex.EncodeToString(priorDigest[:]) +
		`","instance_id":"18446744073709551615","zone":"us-central1-a","image_digest":"` + imageDigest +
		`","boot_id":"303132333435363738393a3b3c3d3e3f","challenge":"` + hex.EncodeToString(challenge[:]) +
		`","required_epochs":["01010101010101010101010101010101","02020202020202020202020202020202"]` +
		`,"not_before":1800000000,"expires_at":1800000120,"sig":"` + base64.StdEncoding.EncodeToString(sig) + `"}`

	gotWire, err := EncodeBootHoldPermit(permit, sig)
	if err != nil {
		t.Fatalf("EncodeBootHoldPermit: %v", err)
	}
	if string(gotWire) != wantWire {
		t.Fatalf("wire JSON mismatch\n got %s\nwant %s", gotWire, wantWire)
	}

	verified, err := VerifyBootHoldPermit(auth, []byte(wantWire))
	if err != nil {
		t.Fatalf("VerifyBootHoldPermit: %v", err)
	}
	if verified.Generation != permit.Generation ||
		verified.ReservationDigest != permit.ReservationDigest ||
		verified.PriorActionsDigest != permit.PriorActionsDigest ||
		verified.InstanceID != permit.InstanceID ||
		verified.Zone != permit.Zone ||
		verified.ImageDigest != permit.ImageDigest ||
		verified.BootID != permit.BootID ||
		verified.Challenge != permit.Challenge ||
		!slices.Equal(verified.RequiredEpochs, permit.RequiredEpochs) ||
		verified.NotBefore != permit.NotBefore ||
		verified.ExpiresAt != permit.ExpiresAt {
		t.Fatalf("verified permit mismatch: %+v", verified)
	}

	// Mutating any single signed field invalidates the Ed25519 signature.
	mutations := map[string]func(*BootHoldPermit){
		"generation":    func(p *BootHoldPermit) { p.Generation = 8 },
		"reservation":   func(p *BootHoldPermit) { p.ReservationDigest[31] ^= 1 },
		"prior_actions": func(p *BootHoldPermit) { p.PriorActionsDigest[31] ^= 1 },
		"instance_id":   func(p *BootHoldPermit) { p.InstanceID = "18446744073709551614" },
		"zone":          func(p *BootHoldPermit) { p.Zone = "us-central1-b" },
		"image_digest":  func(p *BootHoldPermit) { p.ImageDigest = testDigest("other") },
		"boot_id":       func(p *BootHoldPermit) { p.BootID[15] ^= 1 },
		"challenge":     func(p *BootHoldPermit) { p.Challenge[31] ^= 1 },
		"epochs":        func(p *BootHoldPermit) { p.RequiredEpochs = []EpochID{ep1} },
		"not_before":    func(p *BootHoldPermit) { p.NotBefore++ },
		"expires_at":    func(p *BootHoldPermit) { p.ExpiresAt-- },
	}
	for name, mutate := range mutations {
		changed := permit
		changed.RequiredEpochs = slices.Clone(permit.RequiredEpochs)
		mutate(&changed)
		badWire, err := EncodeBootHoldPermit(changed, sig)
		if err != nil {
			t.Fatalf("%s: EncodeBootHoldPermit: %v", name, err)
		}
		if _, err := VerifyBootHoldPermit(auth, badWire); RefusalReason(err) != ReasonSignatureInvalid {
			t.Errorf("%s: err = %v, want signature_invalid", name, err)
		}
	}
}

type repeatingReader struct {
	b byte
}

func (r repeatingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func TestBootHoldChallengeWindowFrozenWallAndUniqueNonce(t *testing.T) {
	t.Run("permit window must stay within challenge window with exact boundaries", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		kr.SetDraining(false)

		// NotBefore before challenge issue is refused.
		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		beforeIssue := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), ch.IssuedAt-1, ch.IssuedAt+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(beforeIssue); RefusalReason(err) != ReasonBootHoldWindow {
			t.Fatalf("NotBefore before issue: err = %v, want boot_hold_window", err)
		}

		// ExpiresAt past challenge exclusive bound is refused.
		ch, err = kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		pastBound := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), ch.IssuedAt+1, ch.ExpiresAt+1), f.priv)
		if _, err := kr.ApplyBootHoldPermit(pastBound); RefusalReason(err) != ReasonBootHoldWindow {
			t.Fatalf("ExpiresAt past challenge bound: err = %v, want boot_hold_window", err)
		}

		// Exact boundaries [ch.IssuedAt, ch.ExpiresAt] are accepted.
		ch, err = kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		exact := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), ch.IssuedAt, ch.ExpiresAt), f.priv)
		if _, err := kr.ApplyBootHoldPermit(exact); err != nil {
			t.Fatalf("exact challenge boundary permit refused: %v", err)
		}
		if kr.Draining() {
			t.Fatal("exact boundary permit did not clear hold")
		}
		f.advanceBoth(119 * time.Second)
		if kr.Draining() {
			t.Fatal("exact boundary permit expired 1s early")
		}
		f.advanceBoth(time.Second)
		if !kr.Draining() {
			t.Fatal("exact boundary permit did not expire at exclusive bound")
		}
	})

	t.Run("frozen wall delayed response caps steady expiry from issue and refuses spent budget", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		kr.SetDraining(false)

		// Issue challenge at T; permit is [T, T+60]. Wall clock freezes at T while
		// receipt is delayed 45s on steady clock: only 15s of steady budget remain.
		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		f.steady.Advance(45 * time.Second)
		permit := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(permit); err != nil {
			t.Fatalf("delayed permit with remaining budget refused: %v", err)
		}
		f.steady.Advance(14 * time.Second)
		if kr.Draining() {
			t.Fatal("capped steady lease expired 1s early")
		}
		f.steady.Advance(time.Second)
		if !kr.Draining() {
			t.Fatal("capped steady lease survived past challenge-issue budget")
		}
		if _, err := kr.Create(); RefusalReason(err) != ReasonBootHold {
			t.Fatalf("Create after capped steady expiry: %v", err)
		}

		// Issue another challenge at frozen wall T; permit is [T, T+60]. Delay
		// receipt by the full 60s on steady clock: budget is spent at apply.
		ch2, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		f.steady.Advance(60 * time.Second)
		spent := f.signPermit(t, f.permitFor(ch2, ids(e1.EpochID), ch2.IssuedAt, ch2.IssuedAt+60), f.priv)
		if _, err := kr.ApplyBootHoldPermit(spent); RefusalReason(err) != ReasonBootHoldExpired {
			t.Fatalf("delayed permit with spent budget: err = %v, want boot_hold_expired", err)
		}
		if !kr.Draining() {
			t.Fatal("spent delayed permit cleared hold")
		}
	})

	t.Run("nil SteadyNow defaults to time.Now rather than optional wall clock", func(t *testing.T) {
		fleet := newTestFleet(t)
		doc, bundle := fleet.publish(testDigest("a"))
		lists, err := NewListState(testDigest("a"), fleet.signer, fleet.clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lists.Offer(context.Background(), doc, bundle); err != nil {
			t.Fatal(err)
		}
		_, auth := testAuthorityKey(t, 0x62)
		frozenWall := func() time.Time { return time.Unix(testStart, 0) }
		kr, err := NewKeyringWithBootHold(
			KeyringOptions{
				Now:        frozenWall,
				Rand:       newTestRand("steady-fallback"),
				SelfDigest: testDigest("a"),
				SelfZone:   "us-central1-a",
				Lists:      lists,
			},
			BootHoldOptions{
				Authority:      auth,
				Context:        testContext(t, 1, 0x11, 0x22),
				SelfInstanceID: "1000000000000000099",
				BootID:         BootID{0: 0x05, 15: 0x06},
			},
		)
		if err != nil {
			t.Fatalf("NewKeyringWithBootHold: %v", err)
		}
		first := kr.bootHold.readSteady()
		time.Sleep(15 * time.Millisecond)
		second := kr.bootHold.readSteady()
		if second <= first {
			t.Fatalf("SteadyNow fallback did not advance via time.Now while wall clock stayed frozen: %v -> %v", first, second)
		}
	})

	t.Run("rejects all-zero random and guarantees unique challenges with repeated entropy", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		kr.SetDraining(false)

		kr.rand = repeatingReader{b: 0x00}
		if _, err := kr.IssueBootHoldChallenge(); !errors.Is(err, errBootHoldZeroRandom) {
			t.Fatalf("zero random: err = %v, want errBootHoldZeroRandom", err)
		}

		// Even with repeating non-zero entropy, every challenge across
		// replacement, drain/undrain, and revocation+context advance is unique.
		kr.rand = repeatingReader{b: 0x5a}
		seen := map[[possessionNonceSize]byte]bool{}
		record := func(label string) {
			t.Helper()
			ch, err := kr.IssueBootHoldChallenge()
			if err != nil {
				t.Fatalf("%s: IssueBootHoldChallenge: %v", label, err)
			}
			if isZeroHash32(ch.Nonce) {
				t.Fatalf("%s: derived zero challenge nonce", label)
			}
			if seen[ch.Nonce] {
				t.Fatalf("%s: repeated challenge nonce", label)
			}
			seen[ch.Nonce] = true
		}

		record("first")
		record("replaced")
		kr.SetDraining(true)
		kr.SetDraining(false)
		record("after drain")
		if err := kr.RevokeBootHold(); err != nil {
			t.Fatal(err)
		}
		if err := kr.UpdateBootHoldContext(testContext(t, 2, 0x33, 0x44)); err != nil {
			t.Fatal(err)
		}
		record("after revoke and context advance")
	})
}

func TestBootHoldExactLiveEpochsAtApplyAndCreationAfterClearance(t *testing.T) {
	f := newBootHoldFixture(t)
	kr := f.protected.keyring
	e1 := f.donor.mustCreate()
	e2 := f.donor.mustCreate()
	f.protected.take(f.donor)
	kr.SetDraining(false)

	// Omitting a live held epoch at apply is refused with boot_hold_epoch_mismatch.
	ch, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	omitLive := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)
	if _, err := kr.ApplyBootHoldPermit(omitLive); RefusalReason(err) != ReasonBootHoldEpochMismatch {
		t.Fatalf("omitted live epoch: err = %v, want boot_hold_epoch_mismatch", err)
	}

	// Naming an extra unheld epoch is refused with boot_hold_missing_epoch.
	ch, err = kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	extraUnheld := f.signPermit(t, f.permitFor(ch, ids(e1.EpochID, e2.EpochID, EpochID{0xee}), ch.IssuedAt, ch.IssuedAt+60), f.priv)
	if _, err := kr.ApplyBootHoldPermit(extraUnheld); RefusalReason(err) != ReasonBootHoldMissingEpoch {
		t.Fatalf("extra unheld epoch: err = %v, want boot_hold_missing_epoch", err)
	}

	// Exact match of all live held epochs {e1, e2} clears hold.
	ch, err = kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch, ids(e1.EpochID, e2.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)); err != nil {
		t.Fatalf("exact live epochs refused: %v", err)
	}

	// Newly created epochs after clearance are allowed while signed epochs remain live.
	e3, err := kr.Create()
	if err != nil {
		t.Fatalf("first Create after clearance: %v", err)
	}
	if kr.Draining() {
		t.Fatal("newly created epoch invalidated active clearance")
	}
	e4, err := kr.Create()
	if err != nil {
		t.Fatalf("second Create after clearance: %v", err)
	}

	// After lease expiry, revalidation must name all live epochs {e1, e2, e3, e4}.
	f.advanceBoth(60 * time.Second)
	ch, err = kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch, ids(e1.EpochID, e2.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)); RefusalReason(err) != ReasonBootHoldEpochMismatch {
		t.Fatalf("revalidation omitting newly created epochs: err = %v, want boot_hold_epoch_mismatch", err)
	}
	ch, err = kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch, ids(e1.EpochID, e2.EpochID, e3.EpochID, e4.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)); err != nil {
		t.Fatalf("revalidation with all four live epochs refused: %v", err)
	}
	if kr.Draining() {
		t.Fatal("revalidation with all four live epochs did not clear hold")
	}
}

func TestBootHoldExpiredUnsweptEpochOmittedAtApply(t *testing.T) {
	f := newBootHoldFixture(t)
	kr := f.protected.keyring
	e1 := f.donor.mustCreate()
	f.protected.take(f.donor)
	kr.SetDraining(false)

	// Advance 1 day and refresh list so a second epoch e2 outlives e1.
	f.advanceBoth(24 * time.Hour)
	doc, bundle := f.fleet.publish(testDigest("a"))
	f.donor.mustAccept(doc, bundle)
	f.protected.mustAccept(doc, bundle)
	e2 := f.donor.mustCreate()
	f.protected.take(f.donor)

	// Jump to e1.OpenNotAfter without calling Sweep: e1 is expired-unswept, e2 is live.
	f.fleet.clock.Set(e1.OpenNotAfter)
	f.steady.Set(e1.OpenNotAfter)

	// Listing expired unswept e1 is refused as missing.
	ch, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch, ids(e1.EpochID, e2.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)); RefusalReason(err) != ReasonBootHoldMissingEpoch {
		t.Fatalf("listing expired unswept epoch: err = %v, want boot_hold_missing_epoch", err)
	}

	// Listing only live e2 (omitting expired unswept e1) succeeds.
	ch, err = kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch, ids(e2.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)); err != nil {
		t.Fatalf("exact live set omitting expired unswept epoch refused: %v", err)
	}
	if kr.Draining() {
		t.Fatal("exact live set did not clear hold")
	}
}

func TestBootHoldProtectedPublicAtAndCreateCommitRevalidation(t *testing.T) {
	t.Run("protected publicAt and BuildDocumentAt use fresh effectiveNow", func(t *testing.T) {
		f := newBootHoldFixture(t)
		kr := f.protected.keyring
		e1 := f.donor.mustCreate()
		f.protected.take(f.donor)
		kr.SetDraining(false)

		// Create e2 two days later so e2 outlives e1.
		f.advanceBoth(48 * time.Hour)
		doc, bundle := f.fleet.publish(testDigest("a"))
		f.donor.mustAccept(doc, bundle)
		f.protected.mustAccept(doc, bundle)
		e2 := f.donor.mustCreate()
		f.protected.take(f.donor)

		// Advance to e1.SealNotAfter (e1 still pending, past seal window) and clear hold.
		f.fleet.clock.Set(e1.SealNotAfter)
		f.steady.Set(e1.SealNotAfter)
		ch, err := kr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kr.ApplyBootHoldPermit(f.signPermit(t, f.permitFor(ch, ids(e1.EpochID, e2.EpochID), ch.IssuedAt, ch.IssuedAt+60), f.priv)); err != nil {
			t.Fatal(err)
		}

		// Call BuildDocumentAt with a stale past timestamp inside e1's seal window.
		// Protected publicAt must use fresh effectiveNow (e1.SealNotAfter), so e1
		// must NOT be advertised and must appear in open_only with as_of == e1.SealNotAfter.
		docBytes, err := BuildDocumentAt(kr, f.protected.lists, time.Unix(e1.SealNotAfter-60, 0))
		if err != nil {
			t.Fatalf("BuildDocumentAt: %v", err)
		}
		var docWire documentWire
		if err := json.Unmarshal(docBytes, &docWire); err != nil {
			t.Fatal(err)
		}
		if docWire.AsOf != e1.SealNotAfter {
			t.Fatalf("as_of = %d, want fresh effectiveNow %d", docWire.AsOf, e1.SealNotAfter)
		}
		if len(docWire.OpenOnly) != 1 || docWire.OpenOnly[0].EpochID != e1.EpochID {
			t.Fatalf("open_only = %+v, want [%s]", docWire.OpenOnly, e1.EpochID)
		}
		for _, ep := range docWire.Epochs {
			if ep.EpochID == e1.EpochID {
				t.Fatal("stale past timestamp advertised e1 past seal_not_after")
			}
		}

		// Now advance to e1.OpenNotAfter without sweeping and pass a stale timestamp
		// where e1 would have been live: e1 must be omitted from the document.
		f.fleet.clock.Set(e1.OpenNotAfter)
		f.steady.Set(e1.OpenNotAfter)
		docBytes, err = BuildDocumentAt(kr, f.protected.lists, time.Unix(e1.OpenNotAfter-60, 0))
		if err != nil {
			t.Fatalf("BuildDocumentAt at OpenNotAfter: %v", err)
		}
		var docWire2 documentWire
		if err := json.Unmarshal(docBytes, &docWire2); err != nil {
			t.Fatal(err)
		}
		if docWire2.AsOf != e1.OpenNotAfter {
			t.Fatalf("as_of = %d, want fresh effectiveNow %d", docWire2.AsOf, e1.OpenNotAfter)
		}
		for _, ep := range docWire2.OpenOnly {
			if ep.EpochID == e1.EpochID {
				t.Fatal("stale past timestamp included expired e1 in open_only")
			}
		}
		for _, ep := range docWire2.Pending {
			if ep.EpochID == e1.EpochID {
				t.Fatal("stale past timestamp included expired e1 in pending")
			}
		}
		for _, ep := range docWire2.Epochs {
			if ep.EpochID == e1.EpochID {
				t.Fatal("stale past timestamp included expired e1 in epochs")
			}
		}
		if len(docWire2.OpenOnly) != 1 || docWire2.OpenOnly[0].EpochID != e2.EpochID {
			t.Fatalf("expected only live e2 in open_only, got %+v", docWire2.OpenOnly)
		}
	})

	t.Run("protected Create commit revalidates list and record window with commitNow", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			jumpTo     func(listExpiresAt, createdAt int64) int64
			wantReason string
		}{
			{
				name: "list expires during Create preparation",
				jumpTo: func(listExpiresAt, _ int64) int64 {
					return listExpiresAt
				},
				wantReason: ReasonListExpired,
			},
			{
				name: "record seal window expires during Create preparation",
				jumpTo: func(_, createdAt int64) int64 {
					return createdAt + sealWindowSeconds
				},
				wantReason: ReasonEpochExpired,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fleet := newTestFleet(t)
				steady := newFakeClock()
				priv, auth := testAuthorityKey(t, 0x65)
				ctx := testContext(t, 1, 0x11, 0x22)
				doc, bundle := fleet.publish(testDigest("a"))
				donor := fleet.startWith("donor", testDigest("a"), "europe-west4-b", doc, bundle)
				e1 := donor.mustCreate()

				var (
					stepMu    sync.Mutex
					armJump   bool
					jumpCount int
					jumpUnix  int64
				)
				stepNow := func() time.Time {
					stepMu.Lock()
					defer stepMu.Unlock()
					if armJump {
						jumpCount++
						if jumpCount >= 2 {
							fleet.clock.Set(jumpUnix)
						}
					}
					return fleet.clock.Now()
				}

				randSrc := newTestRand("commit-reval-" + tc.name)
				identity, err := NewIdentity(randSrc)
				if err != nil {
					t.Fatal(err)
				}
				lists, err := NewListState(testDigest("a"), fleet.signer, stepNow)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := lists.Offer(context.Background(), doc, bundle); err != nil {
					t.Fatal(err)
				}
				kr, err := NewKeyringWithBootHold(
					KeyringOptions{
						Now:        stepNow,
						Rand:       randSrc,
						SelfDigest: testDigest("a"),
						SelfZone:   "us-central1-a",
						Lists:      lists,
					},
					BootHoldOptions{
						Authority:      auth,
						Context:        ctx,
						SelfInstanceID: "1000000000000000007",
						BootID:         identity.BootID(),
						SteadyNow:      steady.Now,
					},
				)
				if err != nil {
					t.Fatal(err)
				}
				handoff, err := NewHandoff(HandoffOptions{
					Identity: identity,
					Keyring:  kr,
					Lists:    lists,
					Tokens:   fleet.launcher,
					Now:      stepNow,
					Rand:     randSrc,
				})
				if err != nil {
					t.Fatal(err)
				}
				prot := &testInstance{
					fleet:    fleet,
					name:     "prot",
					digest:   testDigest("a"),
					zone:     "us-central1-a",
					identity: identity,
					lists:    lists,
					keyring:  kr,
					handoff:  handoff,
				}
				prot.take(donor)
				kr.SetDraining(false)

				accepted, _, err := lists.Accepted()
				if err != nil {
					t.Fatal(err)
				}
				if tc.wantReason == ReasonListExpired {
					fleet.clock.Set(accepted.ExpiresAt() - 1)
					steady.Set(accepted.ExpiresAt() - 1)
				}

				ch, err := kr.IssueBootHoldChallenge()
				if err != nil {
					t.Fatal(err)
				}
				permit := BootHoldPermit{
					Generation:         1,
					ReservationDigest:  ctx.ReservationDigest(),
					PriorActionsDigest: ctx.PriorActionsDigest(),
					InstanceID:         "1000000000000000007",
					Zone:               "us-central1-a",
					ImageDigest:        testDigest("a"),
					BootID:             identity.BootID(),
					Challenge:          ch.Nonce,
					RequiredEpochs:     ids(e1.EpochID),
					NotBefore:          ch.IssuedAt,
					ExpiresAt:          ch.IssuedAt + 120,
				}
				input, err := BootHoldPermitSigningInput(permit)
				if err != nil {
					t.Fatal(err)
				}
				wire, err := EncodeBootHoldPermit(permit, ed25519.Sign(priv, input))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := kr.ApplyBootHoldPermit(wire); err != nil {
					t.Fatalf("ApplyBootHoldPermit: %v", err)
				}

				stepMu.Lock()
				jumpUnix = tc.jumpTo(accepted.ExpiresAt(), fleet.clock.Unix())
				jumpCount = 0
				armJump = true
				stepMu.Unlock()

				_, createErr := kr.Create()

				stepMu.Lock()
				armJump = false
				stepMu.Unlock()

				if RefusalReason(createErr) != tc.wantReason {
					t.Fatalf("Create commit revalidation: err = %v, want %s", createErr, tc.wantReason)
				}
				if got := prot.epochIDs(); !slices.Equal(got, ids(e1.EpochID)) {
					t.Fatalf("refused Create mutated keyring: %v", got)
				}
				// Signed possession proof truthfully reflects only e1 and effective drain.
				nonce := [32]byte{0x77}
				answer, err := BuildPossessionAnswer(identity, kr, nonce, prot.token())
				if err != nil {
					t.Fatalf("BuildPossessionAnswer: %v", err)
				}
				keys := map[EpochID][]byte{e1.EpochID: kr.Public()[0].PossessionKey}
				proofWire := checkPossessionAnswer(t, answer, nonce, keys)
				if len(proofWire.Proofs) != 1 || proofWire.Proofs[0].EpochID != e1.EpochID {
					t.Fatalf("proof epochs = %+v, want only %s", proofWire.Proofs, e1.EpochID)
				}
				wantDraining := int64(0)
				if kr.Draining() {
					wantDraining = 1
				}
				if proofWire.Draining != wantDraining {
					t.Fatalf("proof draining = %d, want %d", proofWire.Draining, wantDraining)
				}
			})
		}
	})
}

func TestBootHoldPossessionAnswerRequiresPinnedBootID(t *testing.T) {
	f := newBootHoldFixture(t)
	kr := f.protected.keyring
	e1 := f.donor.mustCreate()
	f.protected.take(f.donor)

	otherIdentity, err := NewIdentity(newTestRand("other-boot-identity"))
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if otherIdentity.BootID() == f.protected.identity.BootID() {
		t.Fatal("distinct identity collided on boot id")
	}

	nonce := [32]byte{0x5c}
	// Protected BuildPossessionAnswer refuses a distinct boot identity without signing.
	badAnswer, err := BuildPossessionAnswer(otherIdentity, kr, nonce, f.protected.token())
	if RefusalReason(err) != ReasonBootHoldIdentityMismatch {
		t.Fatalf("mismatched boot BuildPossessionAnswer: err = %v, want %s", err, ReasonBootHoldIdentityMismatch)
	}
	if len(badAnswer) != 0 {
		t.Fatalf("mismatched boot BuildPossessionAnswer returned %d signed bytes", len(badAnswer))
	}
	// Direct possessionProofs check also refuses with no proofs.
	_, _, badProofs, err := kr.possessionProofs(nonce, otherIdentity.BootID())
	if RefusalReason(err) != ReasonBootHoldIdentityMismatch || len(badProofs) != 0 {
		t.Fatalf("mismatched boot possessionProofs: proofs=%d err=%v", len(badProofs), err)
	}

	// Matching pinned boot identity succeeds and verifies cleanly.
	answer, err := BuildPossessionAnswer(f.protected.identity, kr, nonce, f.protected.token())
	if err != nil {
		t.Fatalf("matching boot BuildPossessionAnswer: %v", err)
	}
	keys := map[EpochID][]byte{e1.EpochID: kr.Public()[0].PossessionKey}
	wire := checkPossessionAnswer(t, answer, nonce, keys)
	if wire.Card.BootID != f.protected.identity.BootID() || wire.Draining != 1 ||
		len(wire.Proofs) != 1 || wire.Proofs[0].EpochID != e1.EpochID {
		t.Fatalf("matching boot proof: boot=%s draining=%d proofs=%+v", wire.Card.BootID, wire.Draining, wire.Proofs)
	}

	// Legacy keyring remains unaffected and accepts any identity.
	legacyAnswer, err := BuildPossessionAnswer(otherIdentity, f.donor.keyring, nonce, f.donor.token())
	if err != nil {
		t.Fatalf("legacy BuildPossessionAnswer with distinct identity: %v", err)
	}
	legacyKeys := map[EpochID][]byte{e1.EpochID: f.donor.keyring.Public()[0].PossessionKey}
	legacyWire := checkPossessionAnswer(t, legacyAnswer, nonce, legacyKeys)
	if legacyWire.Card.BootID != otherIdentity.BootID() || len(legacyWire.Proofs) != 1 {
		t.Fatalf("legacy proof mismatch: boot=%s proofs=%d", legacyWire.Card.BootID, len(legacyWire.Proofs))
	}
}

func TestBootHoldCreateCommitRefusesTransitionalList(t *testing.T) {
	fleet := newTestFleet(t)
	steady := newFakeClock()
	priv, auth := testAuthorityKey(t, 0x66)
	ctx := testContext(t, 1, 0x11, 0x22)
	singleDoc, singleBundle := fleet.publish(testDigest("a"))
	transDoc, _ := fleet.publishAt(fleet.clock.Unix()+1, testDigest("a"), testDigest("b"))
	transList, err := ParseCustodyList(transDoc)
	if err != nil {
		t.Fatalf("ParseCustodyList: %v", err)
	}
	donor := fleet.startWith("donor", testDigest("a"), "europe-west4-b", singleDoc, singleBundle)
	e1 := donor.mustCreate()

	var (
		stepMu    sync.Mutex
		armSwap   bool
		stepCount int
		lists     *ListState
	)
	stepNow := func() time.Time {
		stepMu.Lock()
		shouldSwap := false
		if armSwap {
			stepCount++
			if stepCount == 2 {
				shouldSwap = true
			}
		}
		stepMu.Unlock()
		if shouldSwap {
			// The calling goroutine already holds lists.mu inside Keyring.Create.
			lists.list = transList
		}
		return fleet.clock.Now()
	}

	randSrc := newTestRand("commit-reval-transitional")
	identity, err := NewIdentity(randSrc)
	if err != nil {
		t.Fatal(err)
	}
	lists, err = NewListState(testDigest("a"), fleet.signer, stepNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lists.Offer(context.Background(), singleDoc, singleBundle); err != nil {
		t.Fatal(err)
	}
	kr, err := NewKeyringWithBootHold(
		KeyringOptions{
			Now:        stepNow,
			Rand:       randSrc,
			SelfDigest: testDigest("a"),
			SelfZone:   "us-central1-a",
			Lists:      lists,
		},
		BootHoldOptions{
			Authority:      auth,
			Context:        ctx,
			SelfInstanceID: "1000000000000000008",
			BootID:         identity.BootID(),
			SteadyNow:      steady.Now,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	handoff, err := NewHandoff(HandoffOptions{
		Identity: identity,
		Keyring:  kr,
		Lists:    lists,
		Tokens:   fleet.launcher,
		Now:      stepNow,
		Rand:     randSrc,
	})
	if err != nil {
		t.Fatal(err)
	}
	prot := &testInstance{
		fleet:    fleet,
		name:     "prot",
		digest:   testDigest("a"),
		zone:     "us-central1-a",
		identity: identity,
		lists:    lists,
		keyring:  kr,
		handoff:  handoff,
	}
	prot.take(donor)
	kr.SetDraining(false)

	ch, err := kr.IssueBootHoldChallenge()
	if err != nil {
		t.Fatal(err)
	}
	permit := BootHoldPermit{
		Generation:         1,
		ReservationDigest:  ctx.ReservationDigest(),
		PriorActionsDigest: ctx.PriorActionsDigest(),
		InstanceID:         "1000000000000000008",
		Zone:               "us-central1-a",
		ImageDigest:        testDigest("a"),
		BootID:             identity.BootID(),
		Challenge:          ch.Nonce,
		RequiredEpochs:     ids(e1.EpochID),
		NotBefore:          ch.IssuedAt,
		ExpiresAt:          ch.IssuedAt + 120,
	}
	input, err := BootHoldPermitSigningInput(permit)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := EncodeBootHoldPermit(permit, ed25519.Sign(priv, input))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.ApplyBootHoldPermit(wire); err != nil {
		t.Fatalf("ApplyBootHoldPermit: %v", err)
	}

	stepMu.Lock()
	stepCount = 0
	armSwap = true
	stepMu.Unlock()

	_, createErr := kr.Create()

	stepMu.Lock()
	armSwap = false
	gotSteps := stepCount
	stepMu.Unlock()

	if gotSteps != 2 {
		t.Fatalf("clock read %d times during Create, want 2", gotSteps)
	}
	if RefusalReason(createErr) != ReasonListTransitional {
		t.Fatalf("Create commit revalidation under transitional list: err = %v, want %s", createErr, ReasonListTransitional)
	}
	if got := prot.epochIDs(); !slices.Equal(got, ids(e1.EpochID)) {
		t.Fatalf("refused Create mutated keyring: %v", got)
	}
}
