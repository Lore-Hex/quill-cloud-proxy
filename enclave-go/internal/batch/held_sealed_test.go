package batch

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// fakeSealedKeyring is a SealedKeyring built on real X25519 and Ed25519 keys
// for tests of permittedSealedKeys and of the sealed create.
type fakeSealedKeyring struct {
	mu    sync.Mutex
	epoch HeldEpoch
	// suite is the sealing key's. A test can give the epoch an X-Wing key.
	suite          string
	sealingKey     hpke.PrivateKey
	keyID          string
	signingKey     ed25519.PrivateKey
	notHeld        bool
	windowClosed   bool
	lookups        int
	openedContexts int
	openedRequests int
	signatures     int

	// resultKey, when set, is what ResultSigningPublicKey gives for the held
	// epoch in place of its public key.
	resultKey []byte

	// afterOpenCreate, when set, runs when OpenCreate has made its answer,
	// before any request of the context is opened.
	afterOpenCreate func()
}

func newFakeSealedKeyring(t *testing.T, now int64) *fakeSealedKeyring {
	t.Helper()
	sealingKey, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := sealingKey.PublicKey().Bytes()
	sum := sha256.Sum256(append([]byte(sealedfmt.SuiteX25519), pub...))
	keyID := hex.EncodeToString(sum[:16])

	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSealedKeyring{
		epoch: HeldEpoch{
			ID:           heldTestEpoch,
			CreatedAt:    now,
			SealNotAfter: now + 7*24*3600,
			OpenNotAfter: now + 42*24*3600,
		},
		suite:      sealedfmt.SuiteX25519,
		sealingKey: sealingKey,
		keyID:      keyID,
		signingKey: signingKey,
	}
}

func (k *fakeSealedKeyring) sealingPublicKey() []byte {
	return k.sealingKey.PublicKey().Bytes()
}

func (k *fakeSealedKeyring) sealingKeyID() string {
	return k.keyID
}

func (k *fakeSealedKeyring) signingPublicKey() ed25519.PublicKey {
	return k.signingKey.Public().(ed25519.PublicKey)
}

func (k *fakeSealedKeyring) setNotHeld(notHeld bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.notHeld = notHeld
}

func (k *fakeSealedKeyring) setWindowClosed(closed bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.windowClosed = closed
}

// forgetSealingKey makes the keyring answer from now on that the epoch has
// no sealing key with the id it had, as a keyring that no longer has the key
// answers.
func (k *fakeSealedKeyring) forgetSealingKey() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keyID = ""
}

func (k *fakeSealedKeyring) setEpoch(change func(*HeldEpoch)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	change(&k.epoch)
}

func (k *fakeSealedKeyring) counts() (lookups, contexts, requests, signatures int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.lookups, k.openedContexts, k.openedRequests, k.signatures
}

func (k *fakeSealedKeyring) EpochOfKey(suite, keyID string) (HeldEpoch, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lookups++
	if k.notHeld || suite != k.suite || keyID != k.keyID {
		return HeldEpoch{}, false
	}
	epoch := k.epoch
	epoch.Advertised = false
	epoch.Preferred = false
	return epoch, true
}

// The fake judges the HeldUntil of each act with its lock held, when it looks
// at whether it holds the epoch.
func (k *fakeSealedKeyring) OpenCreate(epoch format3.EpochID, until HeldUntil, keyID string, enc, header []byte) (func(until HeldUntil, aad, ciphertext []byte) ([]byte, error), error) {
	if hook := k.afterOpenCreate; hook != nil {
		defer hook()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.notHeld || epoch != k.epoch.ID || !until.lasts() {
		return nil, ErrHeldEpochNotHeld
	}
	if keyID != k.keyID {
		return nil, ErrSealedKeyUnknown
	}
	if k.windowClosed {
		return nil, ErrSealedWindowClosed
	}
	recipient, err := sealedfmt.NewCreateRecipient(k.suite, k.sealingKey, enc, header)
	if err != nil {
		return nil, ErrSealedEncapsulation
	}
	k.openedContexts++
	return func(until HeldUntil, aad, ciphertext []byte) ([]byte, error) {
		k.mu.Lock()
		notHeld := k.notHeld || epoch != k.epoch.ID || !until.lasts()
		k.openedRequests++
		k.mu.Unlock()
		if notHeld {
			return nil, ErrHeldEpochNotHeld
		}
		return recipient.Open(aad, ciphertext)
	}, nil
}

func (k *fakeSealedKeyring) ResultSigningPublicKey(epoch format3.EpochID, until HeldUntil) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.notHeld || epoch != k.epoch.ID || !until.lasts() {
		return nil, ErrHeldEpochNotHeld
	}
	if k.resultKey != nil {
		return bytes.Clone(k.resultKey), nil
	}
	return k.signingPublicKey(), nil
}

func (k *fakeSealedKeyring) Sign(epoch format3.EpochID, until HeldUntil, message []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.notHeld || epoch != k.epoch.ID || !until.lasts() {
		return nil, ErrHeldEpochNotHeld
	}
	k.signatures++
	return ed25519.Sign(k.signingKey, message), nil
}

// sealedFixture is a service configured with held storage and a real-keyed
// fakeSealedKeyring, with its marks written once so the epoch may be used.
type sealedFixture struct {
	service *Service
	store   *fakeTimedStore
	clocks  *fakeClocks
	keys    *fakeKeyring
	sealed  *fakeSealedKeyring
	asks    atomic.Int64
	logMu   sync.Mutex
	logs    []string
}

type sealedFixtureConfig struct {
	// fanOut is the rule for models that fan out. Without one the fixture
	// has a rule that names none; noFanOutRule leaves it out of the service.
	fanOut       func(string) bool
	noFanOutRule bool

	noHeld   bool
	noSealed bool
	notReady bool
	// ready, when set, is the storage's readiness, for a test that changes
	// it.
	ready func() bool
}

// noModelFansOut is the rule of a service whose models all run on one
// provider's route.
func noModelFansOut(string) bool { return false }

func newSealedFixture(t *testing.T) *sealedFixture {
	t.Helper()
	return newSealedFixtureConfigured(t, sealedFixtureConfig{})
}

func newSealedFixtureConfigured(t *testing.T, cfg sealedFixtureConfig) *sealedFixture {
	t.Helper()
	clocks := newFakeClocks()
	f := &sealedFixture{
		store:  newFakeTimedStore(),
		clocks: clocks,
		keys:   newFakeKeyring(heldTestEpoch),
		sealed: newFakeSealedKeyring(t, clocks.clocks().Custody().Unix()),
	}
	// Both keyrings tell the epoch's end as its record has it.
	f.keys.setOpenNotAfter(heldTestEpoch, f.sealed.epoch.OpenNotAfter)
	if cfg.fanOut == nil && !cfg.noFanOutRule {
		cfg.fanOut = noModelFansOut
	}
	var err error
	f.service, err = New(Options{
		Store:             f.store,
		Protector:         noCloudProtector{t},
		Keys:              allowKeys{"owner": true, "other": true},
		Executor:          &fakeOrdinaryExecutor{},
		Now:               f.clocks.clocks().Custody,
		Logf:              f.logf,
		SealedFanOutModel: cfg.fanOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.noHeld {
		return f
	}
	rt := HeldRuntime{
		Mode:     StorageModeOff,
		Keys:     f.keys,
		Sealed:   f.sealed,
		Signer:   f.sealed,
		Clocks:   f.clocks.clocks(),
		AskPeers: func() { f.asks.Add(1) },
	}
	if cfg.noSealed {
		rt.Sealed = nil
	}
	if cfg.notReady {
		rt.Ready = func() bool { return false }
	}
	if cfg.ready != nil {
		rt.Ready = cfg.ready
	}
	err = f.service.ConfigureHeldStorage(rt)
	if err != nil {
		t.Fatal(err)
	}
	f.service.storage.marks.writeAll(t.Context())
	return f
}

func (f *sealedFixture) clearLogs() {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	f.logs = nil
}

func (f *sealedFixture) logf(format string, args ...any) {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
}

func (f *sealedFixture) logLines() []string {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	return append([]string(nil), f.logs...)
}

func testSealedHeader(t *testing.T, keyID string, count int64) sealedfmt.Header {
	t.Helper()
	resultKey, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h := sealedfmt.Header{
		Suite:       sealedfmt.SuiteX25519,
		KeyID:       keyID,
		Endpoint:    "/v1/chat/completions",
		Model:       "openai/gpt-4o-mini",
		Count:       count,
		Owner:       trustedrouter.LookupHash("owner"),
		ResultSuite: sealedfmt.SuiteX25519,
		ResultKey:   resultKey.PublicKey().Bytes(),
	}
	copy(h.SealID[:], "0123456789abcdef")
	return h
}

func TestPermittedSealedKeysAskAtEachAct(t *testing.T) {
	f := newMarksFixture(heldTestEpoch)
	fake := newFakeSealedKeyring(t, f.clocks.clocks().Custody().Unix())
	sealed := &permittedSealedKeys{
		keyring: fake,
		keys:    &permittedKeys{keyring: f.keyring, permissions: f.permissions},
	}
	signs := &permittedSealedSigner{
		signer: fake,
		keys:   &permittedKeys{keyring: f.keyring, permissions: f.permissions},
	}

	requests := [][]byte{
		[]byte(`{"custom_id":"req-0","body":{"messages":[{"role":"user","content":"zero"}]}}`),
		[]byte(`{"custom_id":"req-1","body":{"messages":[{"role":"user","content":"one"}]}}`),
	}
	header := testSealedHeader(t, fake.sealingKeyID(), int64(len(requests)))
	headerBytes, err := header.Encode()
	if err != nil {
		t.Fatal(err)
	}
	enc, ciphertexts, err := sealedfmt.SealCreate(header, fake.sealingPublicKey(), requests)
	if err != nil {
		t.Fatal(err)
	}
	aad0, err := sealedfmt.ItemAAD(0)
	if err != nil {
		t.Fatal(err)
	}
	aad1, err := sealedfmt.ItemAAD(1)
	if err != nil {
		t.Fatal(err)
	}

	// Without a permission, openCreate and signer refuse without reaching the
	// keyring, while epochOfKey works without a permission.
	if sealed.mayUse(heldTestEpoch) {
		t.Fatal("mayUse true without a permission")
	}
	if got, ok := sealed.epochOfKey(sealedfmt.SuiteX25519, fake.sealingKeyID()); !ok || got.ID != heldTestEpoch {
		t.Fatalf("epochOfKey without permission = %+v, %v; want %s, true", got, ok, heldTestEpoch)
	}
	if _, err := sealed.openCreate(heldTestEpoch, fake.sealingKeyID(), enc, headerBytes); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("openCreate without permission = %v, want errHeldKeyUnavailable", err)
	}
	if key, err := signs.resultSigningPublicKey(heldTestEpoch); key != nil || !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("resultSigningPublicKey without permission = %v, want errHeldKeyUnavailable", err)
	}
	signer := signs.forEpoch(heldTestEpoch)
	if _, err := signer([]byte("msg")); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("signer without permission = %v, want errHeldKeyUnavailable", err)
	}
	if lookups, contexts, opened, sigs := fake.counts(); lookups != 1 || contexts != 0 || opened != 0 || sigs != 0 {
		t.Fatalf("counts without permission = (%d, %d, %d, %d), want (1, 0, 0, 0)", lookups, contexts, opened, sigs)
	}

	// With a permission, openCreate, Open and signer reach the keyring.
	f.marks.writeAll(t.Context())
	if !sealed.mayUse(heldTestEpoch) {
		t.Fatal("mayUse false with a permission")
	}
	if key, err := signs.resultSigningPublicKey(heldTestEpoch); err != nil || !bytes.Equal(key, fake.signingPublicKey()) {
		t.Fatalf("wrong result signing public key with permission, err = %v", err)
	}
	opener, err := sealed.openCreate(heldTestEpoch, fake.sealingKeyID(), enc, headerBytes)
	if err != nil {
		t.Fatalf("openCreate with permission: %v", err)
	}
	got0, err := opener.Open(aad0, ciphertexts[0])
	if err != nil || !bytes.Equal(got0, requests[0]) {
		t.Fatalf("Open 0 = %q, %v", got0, err)
	}
	sig, err := signer([]byte("msg"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("Sign with permission = len %d, %v", len(sig), err)
	}
	if _, contexts, opened, sigs := fake.counts(); contexts != 1 || opened != 1 || sigs != 1 {
		t.Fatalf("counts with permission = (%d, %d, %d), want (1, 1, 1)", contexts, opened, sigs)
	}

	// Permission ends after the context was opened: the next Open and next
	// signature are refused without touching the keyring.
	f.clocks.advance(heldPermissionFor)
	if key, err := signs.resultSigningPublicKey(heldTestEpoch); key != nil || !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("resultSigningPublicKey after permission ended = %v, want errHeldKeyUnavailable", err)
	}
	if _, err := opener.Open(aad1, ciphertexts[1]); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("Open after permission ended = %v, want errHeldKeyUnavailable", err)
	}
	if _, err := signer([]byte("msg")); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("Sign after permission ended = %v, want errHeldKeyUnavailable", err)
	}
	if _, err := sealed.openCreate(heldTestEpoch, fake.sealingKeyID(), enc, headerBytes); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("openCreate after permission ended = %v, want errHeldKeyUnavailable", err)
	}
	if _, contexts, opened, sigs := fake.counts(); contexts != 1 || opened != 1 || sigs != 1 {
		t.Fatalf("counts moved after permission ended = (%d, %d, %d), want (1, 1, 1)", contexts, opened, sigs)
	}
	if got, ok := sealed.epochOfKey(sealedfmt.SuiteX25519, fake.sealingKeyID()); !ok || got.ID != heldTestEpoch {
		t.Fatalf("epochOfKey after permission ended = %+v, %v", got, ok)
	}

	// Restore permission: ErrHeldEpochNotHeld from the keyring becomes
	// errHeldKeyUnavailable across openCreate, Open and Sign.
	f.marks.writeAll(t.Context())
	fake.setNotHeld(true)
	if _, err := sealed.openCreate(heldTestEpoch, fake.sealingKeyID(), enc, headerBytes); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("openCreate not held = %v, want errHeldKeyUnavailable", err)
	}
	if _, err := opener.Open(aad1, ciphertexts[1]); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("Open not held = %v, want errHeldKeyUnavailable", err)
	}
	if _, err := signer([]byte("msg")); !errors.Is(err, errHeldKeyUnavailable) {
		t.Fatalf("Sign not held = %v, want errHeldKeyUnavailable", err)
	}
	fake.setNotHeld(false)

	// The three exported errors pass through unchanged.
	cases := []struct {
		name    string
		prepare func()
		cleanup func()
		keyID   string
		enc     []byte
		want    error
	}{
		{
			name:  "unknown key id",
			keyID: "00000000000000000000000000000000",
			enc:   enc,
			want:  ErrSealedKeyUnknown,
		},
		{
			name:    "window closed",
			prepare: func() { fake.setWindowClosed(true) },
			cleanup: func() { fake.setWindowClosed(false) },
			keyID:   fake.sealingKeyID(),
			enc:     enc,
			want:    ErrSealedWindowClosed,
		},
		{
			name:  "invalid encapsulation",
			keyID: fake.sealingKeyID(),
			enc:   enc[:len(enc)-1],
			want:  ErrSealedEncapsulation,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.prepare != nil {
				tc.prepare()
			}
			if tc.cleanup != nil {
				defer tc.cleanup()
			}
			_, err := sealed.openCreate(heldTestEpoch, tc.keyID, tc.enc, headerBytes)
			if !errors.Is(err, tc.want) || errors.Is(err, errHeldKeyUnavailable) {
				t.Fatalf("openCreate = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPermittedSealedKeysRoundTrip(t *testing.T) {
	f := newSealedFixture(t)
	if f.service.storage == nil || f.service.storage.sealed == nil {
		t.Fatal("sealed fixture has no sealed keys")
	}

	requests := [][]byte{
		[]byte(`{"custom_id":"first","body":{"messages":[{"role":"user","content":"alpha"}]}}`),
		[]byte(`{"custom_id":"second","body":{"messages":[{"role":"user","content":"beta"}]}}`),
	}
	header := testSealedHeader(t, f.sealed.sealingKeyID(), int64(len(requests)))
	headerBytes, err := header.Encode()
	if err != nil {
		t.Fatal(err)
	}
	enc, ciphertexts, err := sealedfmt.SealCreate(header, f.sealed.sealingPublicKey(), requests)
	if err != nil {
		t.Fatal(err)
	}
	batchInfo, err := sealedfmt.NewBatch(headerBytes, enc)
	if err != nil {
		t.Fatal(err)
	}

	epoch, ok := f.service.storage.sealed.epochOfKey(header.Suite, header.KeyID)
	if !ok || epoch.ID != heldTestEpoch {
		t.Fatalf("epochOfKey = %+v, %v; want %s, true", epoch, ok, heldTestEpoch)
	}
	opener, err := f.service.storage.sealed.openCreate(epoch.ID, header.KeyID, enc, headerBytes)
	if err != nil {
		t.Fatalf("openCreate: %v", err)
	}
	opened, err := sealedfmt.OpenRequests(opener, ciphertexts)
	if err != nil {
		t.Fatalf("OpenRequests: %v", err)
	}
	if len(opened) != len(requests) {
		t.Fatalf("opened %d requests, want %d", len(opened), len(requests))
	}
	for i := range requests {
		if !bytes.Equal(opened[i], requests[i]) {
			t.Errorf("request %d = %q, want %q", i, opened[i], requests[i])
		}
	}

	receipt, err := sealedfmt.SignReceipt(f.service.storage.signer.forEpoch(epoch.ID), batchInfo.ID, batchInfo.HeaderHash)
	if err != nil {
		t.Fatalf("SignReceipt: %v", err)
	}
	sealBytes, err := sealedfmt.SealObject{
		Epoch:      epoch.ID,
		HeaderHash: batchInfo.HeaderHash,
		Receipt:    receipt,
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	checked, err := sealedfmt.CheckSealObject(sealBytes, batchInfo, f.sealed.signingPublicKey())
	if err != nil {
		t.Fatalf("CheckSealObject: %v", err)
	}
	if checked != receipt {
		t.Fatal("checked receipt differs from signed receipt")
	}
}
