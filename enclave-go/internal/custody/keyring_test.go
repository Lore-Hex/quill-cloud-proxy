package custody

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"
)

// lastingPermit is a caller's permit that holds through every test: its
// custody end lies after every clock of the tests, and its running clock
// stands still before its end. A test of the permit itself makes its own.
var lastingPermit = Permit{
	CustodyEnd: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
	Running:    func() time.Duration { return 0 },
	RunningEnd: 1,
}

// soloInstance is one instance with an accepted list that names it.
func soloInstance(t *testing.T) (*testFleet, *testInstance) {
	t.Helper()
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("a"))
	return fleet, fleet.startWith("a", testDigest("a"), "us-central1-a", document, bundle)
}

// handleFor makes an incoming epoch from a record and seed bytes.
func handleFor(t *testing.T, record EpochRecord, seed []byte) epochHandle {
	t.Helper()
	imported, err := importSeed(seed)
	if err != nil {
		t.Fatalf("importSeed: %v", err)
	}
	return epochHandle{record: record, seed: imported}
}

// recordAt is a well-formed record made at the given time.
func recordAt(createdAt int64, idByte byte) EpochRecord {
	record := fixedRecord()
	record.EpochID = EpochID{0: idByte, 15: idByte}
	record.CreatedAt = createdAt
	record.SealNotAfter = createdAt + sealWindowSeconds
	record.OpenNotAfter = createdAt + sealWindowSeconds + openWindowSeconds
	return record
}

func seedBytes(b byte) []byte { return bytes.Repeat([]byte{b}, seedSize) }

func TestNewKeyringNeedsItsOptions(t *testing.T) {
	fleet := newTestFleet(t)
	lists, err := NewListState(testDigest("a"), fleet.signer, fleet.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	good := KeyringOptions{Now: fleet.clock.Now, Rand: newTestRand("k"), SelfDigest: testDigest("a"), Lists: lists}
	if _, err := NewKeyring(good); err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	cases := map[string]func(*KeyringOptions){
		"no clock":             func(o *KeyringOptions) { o.Now = nil },
		"no randomness":        func(o *KeyringOptions) { o.Rand = nil },
		"no list state":        func(o *KeyringOptions) { o.Lists = nil },
		"no digest":            func(o *KeyringOptions) { o.SelfDigest = "" },
		"an ill-formed digest": func(o *KeyringOptions) { o.SelfDigest = "sha256:abc" },
		"another digest":       func(o *KeyringOptions) { o.SelfDigest = testDigest("b") },
	}
	for name, change := range cases {
		options := good
		change(&options)
		if _, err := NewKeyring(options); err == nil {
			t.Errorf("%s: a keyring was made", name)
		}
	}
}

func TestCreateMakesAnEpochWithTheCompiledLifetimes(t *testing.T) {
	fleet, a := soloInstance(t)
	list, _, err := a.lists.Accepted()
	if err != nil {
		t.Fatal(err)
	}
	record := a.mustCreate()
	now := fleet.clock.Unix()
	want := EpochRecord{
		Version:             1,
		EpochID:             record.EpochID,
		CreatedAt:           now,
		SealNotAfter:        now + 7*24*3600,
		OpenNotAfter:        now + 42*24*3600,
		Rule:                "release-list-v1",
		GenesisDigest:       testDigest("a"),
		GenesisListIssuedAt: list.IssuedAt(),
	}
	if record != want {
		t.Fatalf("record\n got %+v\nwant %+v", record, want)
	}
	if record.EpochID == (EpochID{}) {
		t.Fatalf("the epoch id was not drawn from the randomness source")
	}
	if !a.keyring.Has(record.EpochID) || a.keyring.NeedsEpoch() {
		t.Fatalf("the keyring does not hold the epoch it made")
	}
	public := a.keyring.Public()
	if len(public) != 1 || public[0].Record != record || public[0].Advertised || public[0].Preferred {
		t.Fatalf("a new epoch must be held and pending: %+v", public)
	}
	if len(public[0].Keys) != 2 || public[0].Keys[0].Suite != SuiteX25519 || public[0].Keys[1].Suite != SuiteXWing {
		t.Fatalf("keys: %+v", public[0].Keys)
	}

	// A second epoch has another id and another seed.
	second := a.mustCreate()
	if second.EpochID == record.EpochID {
		t.Fatalf("two epochs share an id")
	}
	if a.keyring.epochs[record.EpochID].seed.equal(a.keyring.epochs[second.EpochID].seed) {
		t.Fatalf("two epochs share a seed")
	}
}

func TestCreateNeedsAnAcceptedUnexpiredListThatNamesThisInstance(t *testing.T) {
	fleet := newTestFleet(t)
	a := fleet.start("a", testDigest("a"), "us-central1-a")

	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("without a list: err = %v, want no_accepted_list", err)
	}

	document, bundle := fleet.publish(testDigest("a"))
	a.mustAccept(document, bundle)
	first := a.mustCreate()

	// A newer list drops this instance's image. It keeps its epoch and makes
	// no new one.
	fleet.clock.Advance(hour)
	document, bundle = fleet.publish(testDigest("b"))
	a.mustAccept(document, bundle)
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonSelfNotListed {
		t.Fatalf("dropped from the list: err = %v, want self_not_listed", err)
	}
	if !a.keyring.Has(first.EpochID) || len(a.keyring.Public()) != 1 {
		t.Fatalf("the instance must keep the epoch it holds")
	}

	// A list that names it again lets it make one; once that list has
	// expired it authorizes nothing.
	fleet.clock.Advance(hour)
	document, bundle = fleet.publish(testDigest("a"))
	a.mustAccept(document, bundle)
	a.mustCreate()
	fleet.clock.Advance(14*day - time.Second)
	a.mustCreate()
	fleet.clock.Advance(time.Second)
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonListExpired {
		t.Fatalf("with an expired list: err = %v, want list_expired", err)
	}
	if len(a.keyring.Public()) != 3 {
		t.Fatalf("a refused Create must change nothing")
	}
}

func TestCreateRefusesAtCapacityAndNeverDrops(t *testing.T) {
	_, a := soloInstance(t)
	var made []EpochID
	for range maxEpochs {
		made = append(made, a.mustCreate().EpochID)
	}
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonCapacity {
		t.Fatalf("at capacity: err = %v, want capacity", err)
	}
	if len(a.keyring.Public()) != maxEpochs {
		t.Fatalf("the keyring holds %d epochs, want %d", len(a.keyring.Public()), maxEpochs)
	}
	for _, id := range made {
		if !a.keyring.Has(id) {
			t.Fatalf("epoch %s was dropped to make room", id)
		}
	}

	// Import is refused at capacity too, one epoch at a time, and again
	// nothing held is dropped.
	incoming := handleFor(t, recordAt(testStart, 0xee), seedBytes(1))
	outcome := a.keyring.merge([]epochHandle{incoming}, "", a.keyring.now().Unix())
	if len(outcome.added) != 0 || len(outcome.refused) != 1 || outcome.refused[0].Reason != ReasonCapacity || outcome.total != maxEpochs {
		t.Fatalf("import at capacity: %+v", outcome)
	}
	for _, id := range made {
		if !a.keyring.Has(id) {
			t.Fatalf("epoch %s was dropped by an import", id)
		}
	}
}

func TestCreateRefusesARecordNoOtherInstanceWouldImport(t *testing.T) {
	// A platform clock at the start of 1970 would give a created_at of zero.
	// No instance imports such a record, so none is made.
	clock := &fakeClock{t: time.Unix(0, 0)}
	signer := newTestSigner()
	lists, err := NewListState(testDigest("a"), signer, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	document := listDocument(1, 1000, testDigest("a"))
	if adopted, err := lists.Offer(t.Context(), document, signer.sign(gcpWorkflow, document, 1)); !adopted || err != nil {
		t.Fatalf("setup: adopted=%v err=%v", adopted, err)
	}
	keyring, err := NewKeyring(KeyringOptions{Now: clock.Now, Rand: newTestRand("1970"), SelfDigest: testDigest("a"), Lists: lists})
	if err != nil {
		t.Fatal(err)
	}
	if record, err := keyring.Create(); err == nil {
		t.Fatalf("an epoch was made with created_at %d", record.CreatedAt)
	}
	if len(keyring.epochs) != 0 {
		t.Fatalf("a refused Create left an epoch behind")
	}
	clock.Set(1)
	if _, err := keyring.Create(); err != nil {
		t.Fatalf("Create one second later: %v", err)
	}
}

// repeatingRand gives the same bytes to every reader.
type repeatingRand struct{}

func (repeatingRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i)
	}
	return len(p), nil
}

func TestCreateRefusesAnEpochIDItAlreadyHolds(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("a"))
	lists, err := NewListState(testDigest("a"), fleet.signer, fleet.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lists.Offer(t.Context(), document, bundle); err != nil {
		t.Fatal(err)
	}
	keyring, err := NewKeyring(KeyringOptions{Now: fleet.clock.Now, Rand: repeatingRand{}, SelfDigest: testDigest("a"), Lists: lists})
	if err != nil {
		t.Fatal(err)
	}
	first, err := keyring.Create()
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	seedBefore := keyring.epochs[first.EpochID].seed
	if _, err := keyring.Create(); err == nil {
		t.Fatalf("a second epoch with the same id was made")
	}
	if len(keyring.epochs) != 1 || keyring.epochs[first.EpochID].seed.box() != seedBefore.box() {
		t.Fatalf("the held epoch was replaced")
	}

	if _, err := (&Keyring{now: fleet.clock.Now, self: testDigest("a"), lists: lists, rand: failingRand{}, epochs: map[EpochID]*heldEpoch{}}).Create(); err == nil {
		t.Fatalf("an epoch was made without randomness")
	}
}

// sealTo seals one message to a public key the way a client would.
func sealTo(t *testing.T, kem hpke.KEM, publicKey, info, aad, plaintext []byte) (enc, ciphertext []byte) {
	t.Helper()
	key, err := kem.NewPublicKey(publicKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatalf("NewSender: %v", err)
	}
	ciphertext, err = sender.Seal(aad, plaintext)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return enc, ciphertext
}

func TestKeyOperationsWork(t *testing.T) {
	_, a := soloInstance(t)
	record := a.mustCreate()
	other := a.mustCreate()
	id := record.EpochID
	public := a.keyring.Public()
	var epoch EpochPublic
	for _, candidate := range public {
		if candidate.Record.EpochID == id {
			epoch = candidate
		}
	}

	// Wrap and unwrap.
	dek := bytes.Repeat([]byte{7}, dekSize)
	aad := []byte("batch 1")
	wrapped, err := a.keyring.WrapDEK(id, lastingPermit, dek, aad)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	if len(wrapped) != wrapNonceSize+dekSize+wrapTagSize {
		t.Fatalf("a wrapped key is %d bytes", len(wrapped))
	}
	again, err := a.keyring.WrapDEK(id, lastingPermit, dek, aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wrapped[:wrapNonceSize], again[:wrapNonceSize]) {
		t.Fatalf("two wraps used the same nonce")
	}
	opened, err := a.keyring.UnwrapDEK(id, lastingPermit, wrapped, aad)
	if err != nil || !bytes.Equal(opened, dek) {
		t.Fatalf("UnwrapDEK = %x, %v", opened, err)
	}
	if _, err := a.keyring.UnwrapDEK(id, lastingPermit, wrapped, []byte("batch 2")); err == nil {
		t.Fatalf("a wrapped key opened under other additional data")
	}
	if _, err := a.keyring.UnwrapDEK(other.EpochID, lastingPermit, wrapped, aad); err == nil {
		t.Fatalf("a wrapped key opened under another epoch")
	}
	changed := bytes.Clone(wrapped)
	changed[len(changed)-1] ^= 1
	if _, err := a.keyring.UnwrapDEK(id, lastingPermit, changed, aad); err == nil {
		t.Fatalf("a changed wrapped key opened")
	}
	for _, n := range []int{0, dekSize - 1, dekSize + 1} {
		if _, err := a.keyring.WrapDEK(id, lastingPermit, make([]byte, n), aad); err == nil {
			t.Errorf("a data key of %d bytes was wrapped", n)
		}
	}
	// A wrapped key of another length is refused even when it is a genuine
	// ciphertext under the epoch's key.
	held := a.keyring.epochs[id]
	nonce := make([]byte, wrapNonceSize)
	short := held.keys.secret().wrap.Seal(nonce, nonce, make([]byte, dekSize-1), aad)
	if _, err := a.keyring.UnwrapDEK(id, lastingPermit, short, aad); err == nil {
		t.Fatalf("a wrapped key of %d bytes was opened", len(short))
	}
	long := held.keys.secret().wrap.Seal(nonce, nonce, make([]byte, dekSize+1), aad)
	if _, err := a.keyring.UnwrapDEK(id, lastingPermit, long, aad); err == nil {
		t.Fatalf("a wrapped key of %d bytes was opened", len(long))
	}

	// Sign, MAC, possession.
	message := []byte("message")
	signature, err := a.keyring.Sign(id, lastingPermit, message)
	if err != nil || !ed25519.Verify(epoch.ResultSigningKey, message, signature) {
		t.Fatalf("Sign: %v", err)
	}
	if ed25519.Verify(epoch.PossessionKey, message, signature) {
		t.Fatalf("the result key and the possession key are one key")
	}
	mac, err := a.keyring.MAC(id, lastingPermit, message)
	if err != nil {
		t.Fatalf("MAC: %v", err)
	}
	expected := hmac.New(sha256.New, held.keys.secret().recordMAC)
	expected.Write(message)
	if !hmac.Equal(mac, expected.Sum(nil)) {
		t.Fatalf("MAC is not HMAC-SHA-256 under the record key")
	}
	nonce32 := [32]byte{1, 2, 3}
	boot := a.identity.BootID()
	proof, err := a.keyring.ProvePossession(id, nonce32, boot, 1234)
	if err != nil {
		t.Fatalf("ProvePossession: %v", err)
	}
	signed, err := possessionMessage(nonce32, boot, id, 1234)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(epoch.PossessionKey, signed, proof) {
		t.Fatalf("the possession proof does not verify over the possession message")
	}
	if ed25519.Verify(epoch.ResultSigningKey, signed, proof) {
		t.Fatalf("the possession proof verifies under the result key")
	}
	if _, err := a.keyring.ProvePossession(id, nonce32, boot, -1); !errors.Is(err, errCanonicalNegative) {
		t.Fatalf("a negative time: err = %v", err)
	}

	// An unknown epoch.
	unknown := EpochID{0xff}
	if _, err := a.keyring.WrapDEK(unknown, lastingPermit, dek, aad); !errors.Is(err, ErrEpochNotHeld) {
		t.Errorf("WrapDEK for an unknown epoch: %v", err)
	}
	if _, err := a.keyring.UnwrapDEK(unknown, lastingPermit, wrapped, aad); !errors.Is(err, ErrEpochNotHeld) {
		t.Errorf("UnwrapDEK for an unknown epoch: %v", err)
	}
	if _, err := a.keyring.Sign(unknown, lastingPermit, message); !errors.Is(err, ErrEpochNotHeld) {
		t.Errorf("Sign for an unknown epoch: %v", err)
	}
	if _, err := a.keyring.MAC(unknown, lastingPermit, message); !errors.Is(err, ErrEpochNotHeld) {
		t.Errorf("MAC for an unknown epoch: %v", err)
	}
	if _, err := a.keyring.ProvePossession(unknown, nonce32, boot, 1); !errors.Is(err, ErrEpochNotHeld) {
		t.Errorf("ProvePossession for an unknown epoch: %v", err)
	}
	if a.keyring.Has(unknown) {
		t.Errorf("Has reports an unknown epoch")
	}
}

func TestRecipientOpensWhatWasSealedToEitherKey(t *testing.T) {
	_, a := soloInstance(t)
	record := a.mustCreate()
	epoch := a.keyring.Public()[0]
	info := []byte("header")
	for i, kem := range []hpke.KEM{hpke.DHKEM(ecdh.X25519()), hpke.MLKEM768X25519()} {
		key := epoch.Keys[i]
		enc, sender := func() ([]byte, *hpke.Sender) {
			public, err := kem.NewPublicKey(key.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			enc, sender, err := hpke.NewSender(public, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
			if err != nil {
				t.Fatal(err)
			}
			return enc, sender
		}()
		first, _ := sender.Seal([]byte("0"), []byte("item 0"))
		second, _ := sender.Seal([]byte("1"), []byte("item 1"))

		// The epoch is still pending here; a peer may have advertised it.
		if found, ok := a.keyring.EpochOfKey(key.Suite, key.KeyID); !ok || found.EpochID != record.EpochID {
			t.Fatalf("%s: epoch %s (found %v), want %s", key.Suite, found.EpochID, ok, record.EpochID)
		}
		recipient, err := a.keyring.NewRecipient(record.EpochID, key.KeyID, lastingPermit, enc, info)
		if err != nil {
			t.Fatalf("%s: NewRecipient: %v", key.Suite, err)
		}
		if _, err := recipient.Open(lastingPermit, []byte("1"), second); err == nil {
			t.Fatalf("%s: the second item opened first", key.Suite)
		}
		if got, err := recipient.Open(lastingPermit, []byte("0"), first); err != nil || string(got) != "item 0" {
			t.Fatalf("%s: Open = %q, %v", key.Suite, got, err)
		}
		if got, err := recipient.Open(lastingPermit, []byte("1"), second); err != nil || string(got) != "item 1" {
			t.Fatalf("%s: Open = %q, %v", key.Suite, got, err)
		}

		if _, err := a.keyring.NewRecipient(record.EpochID, key.KeyID, lastingPermit, enc, []byte("other header")); err != nil {
			t.Fatalf("%s: a context with other info must be made; it opens nothing: %v", key.Suite, err)
		}
		wrongInfo, _ := a.keyring.NewRecipient(record.EpochID, key.KeyID, lastingPermit, enc, []byte("other header"))
		if _, err := wrongInfo.Open(lastingPermit, []byte("0"), first); err == nil {
			t.Fatalf("%s: an item opened under other info", key.Suite)
		}
		if _, err := a.keyring.NewRecipient(record.EpochID, key.KeyID, lastingPermit, enc[:len(enc)-1], info); err == nil {
			t.Fatalf("%s: a short encapsulation was accepted", key.Suite)
		}
	}
	if _, err := a.keyring.NewRecipient(record.EpochID, "00000000000000000000000000000000", lastingPermit, nil, info); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("an unknown key id: err = %v, want ErrUnknownKeyID", err)
	}
}

func TestNewRecipientStopsTwoMinutesAfterTheSealWindow(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	key := a.keyring.Public()[0].Keys[0]
	enc, ciphertext := sealTo(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, nil, nil, []byte("item"))

	enc2, ciphertext2 := sealTo(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, nil, nil, []byte("item"))

	fleet.clock.Set(record.SealNotAfter + recipientGraceSeconds - 1)
	recipient, err := a.keyring.NewRecipient(record.EpochID, key.KeyID, lastingPermit, enc, nil)
	if err != nil {
		t.Fatalf("one second before the grace ends: %v", err)
	}
	late, err := a.keyring.NewRecipient(record.EpochID, key.KeyID, lastingPermit, enc2, nil)
	if err != nil {
		t.Fatal(err)
	}
	fleet.clock.Set(record.SealNotAfter + recipientGraceSeconds)
	if _, err := a.keyring.NewRecipient(record.EpochID, key.KeyID, lastingPermit, enc, nil); !errors.Is(err, ErrSealWindowClosed) {
		t.Fatalf("at the end of the grace: err = %v, want ErrSealWindowClosed", err)
	}
	// A context opened in time keeps working until open_not_after, and
	// checks that deadline itself on every use.
	fleet.clock.Set(record.OpenNotAfter - 1)
	if got, err := recipient.Open(lastingPermit, nil, ciphertext); err != nil || string(got) != "item" {
		t.Fatalf("Open one second before open_not_after = %q, %v", got, err)
	}
	fleet.clock.Set(record.OpenNotAfter)
	if _, err := late.Open(lastingPermit, nil, ciphertext2); !errors.Is(err, ErrEpochNotHeld) {
		t.Fatalf("Open at open_not_after: err = %v, want ErrEpochNotHeld", err)
	}
}

// Every operation refuses at the deadline second, with no sweep having run.
func TestEveryOperationRefusesAtTheDeadlineWithoutASweep(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	id := record.EpochID
	key := a.keyring.Public()[0].Keys[0]
	dek := make([]byte, dekSize)
	wrapped, err := a.keyring.WrapDEK(id, lastingPermit, dek, nil)
	if err != nil {
		t.Fatal(err)
	}
	enc, ciphertext := sealTo(t, hpke.DHKEM(ecdh.X25519()), key.PublicKey, nil, nil, []byte("item"))
	recipient, err := a.keyring.NewRecipient(id, key.KeyID, lastingPermit, enc, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A list that is still valid at the epoch's deadline.
	fleet.clock.Set(record.OpenNotAfter - 3600)
	document, bundle := fleet.publish(testDigest("a"))
	a.mustAccept(document, bundle)

	operations := map[string]func() error{
		"WrapDEK":   func() error { _, err := a.keyring.WrapDEK(id, lastingPermit, dek, nil); return err },
		"UnwrapDEK": func() error { _, err := a.keyring.UnwrapDEK(id, lastingPermit, wrapped, nil); return err },
		"Sign":      func() error { _, err := a.keyring.Sign(id, lastingPermit, []byte("m")); return err },
		"MAC":       func() error { _, err := a.keyring.MAC(id, lastingPermit, []byte("m")); return err },
		"ProvePossession": func() error {
			_, err := a.keyring.ProvePossession(id, [32]byte{}, BootID{}, 1)
			return err
		},
	}

	fleet.clock.Set(record.OpenNotAfter - 1)
	for name, operation := range operations {
		if err := operation(); err != nil {
			t.Errorf("%s one second before open_not_after: %v", name, err)
		}
	}
	if !a.keyring.Has(id) || len(a.keyring.Public()) != 1 || len(a.keyring.exportable(fleet.clock.Unix())) != 1 || len(a.keyring.heldIDs(fleet.clock.Unix())) != 1 {
		t.Fatalf("the epoch must be held one second before open_not_after")
	}
	if _, _, proofs, err := a.keyring.possessionProofs([32]byte{}, BootID{}); err != nil || len(proofs) != 1 {
		t.Fatalf("possessionProofs one second before open_not_after: %d, %v", len(proofs), err)
	}

	fleet.clock.Set(record.OpenNotAfter)
	for name, operation := range operations {
		if err := operation(); !errors.Is(err, ErrEpochNotHeld) {
			t.Errorf("%s at open_not_after: err = %v, want ErrEpochNotHeld", name, err)
		}
	}
	if _, err := recipient.Open(lastingPermit, nil, ciphertext); !errors.Is(err, ErrEpochNotHeld) {
		t.Errorf("Recipient.Open at open_not_after: err = %v, want ErrEpochNotHeld", err)
	}
	if _, err := a.keyring.NewRecipient(id, key.KeyID, lastingPermit, enc, nil); !errors.Is(err, ErrEpochNotHeld) {
		t.Errorf("NewRecipient at open_not_after: err = %v, want ErrEpochNotHeld", err)
	}
	if a.keyring.Has(id) {
		t.Errorf("Has at open_not_after")
	}
	if got := a.keyring.Public(); len(got) != 0 {
		t.Errorf("Public at open_not_after lists %d epochs", len(got))
	}
	if got := a.keyring.exportable(fleet.clock.Unix()); len(got) != 0 {
		t.Errorf("export at open_not_after offers %d epochs", len(got))
	}
	if got := a.keyring.heldIDs(fleet.clock.Unix()); len(got) != 0 {
		t.Errorf("a request at open_not_after would list %d epochs", len(got))
	}
	if _, _, proofs, _ := a.keyring.possessionProofs([32]byte{}, BootID{}); len(proofs) != 0 {
		t.Errorf("a possession answer at open_not_after proves %d epochs", len(proofs))
	}
	// No sweep has run: the refusals above came from the deadline itself.
	a.keyring.mu.RLock()
	stillThere := len(a.keyring.epochs) == 1 && len(a.keyring.swept) == 0
	a.keyring.mu.RUnlock()
	if !stillThere {
		t.Fatalf("something swept the keyring during this test")
	}
}

func TestSweepDestroysAtTheBoundarySecond(t *testing.T) {
	fleet, a := soloInstance(t)
	first := a.mustCreate()
	fleet.clock.Advance(time.Second)
	second := a.mustCreate()
	firstHeld, secondHeld := a.keyring.epochs[first.EpochID], a.keyring.epochs[second.EpochID]
	firstSeed := firstHeld.seed
	firstSecrets := firstHeld.keys.secret()
	firstSignKey, firstPossessionKey, firstMACKey := firstSecrets.resultSign, firstSecrets.possession, firstSecrets.recordMAC

	fleet.clock.Set(first.OpenNotAfter - 1)
	if destroyed := a.keyring.Sweep(); len(destroyed) != 0 {
		t.Fatalf("a sweep one second early destroyed %v", destroyed)
	}
	fleet.clock.Set(first.OpenNotAfter)
	destroyed := a.keyring.Sweep()
	if !slices.Equal(destroyed, []EpochID{first.EpochID}) {
		t.Fatalf("a sweep at the first deadline destroyed %v", destroyed)
	}
	if _, err := firstSeed.extract(nil); !errors.Is(err, errSeedGone) {
		t.Fatalf("the swept seed still derives")
	}
	if firstSeed.box().material != [seedSize]byte{} {
		t.Fatalf("the swept seed was not zeroed")
	}
	for name, key := range map[string][]byte{"result-sign": firstSignKey, "possession": firstPossessionKey, "record-mac": firstMACKey} {
		if len(key) == 0 || !bytes.Equal(key, make([]byte, len(key))) {
			t.Fatalf("the swept epoch's %s key was not zeroed", name)
		}
	}
	if firstSecrets.x25519 != nil || firstSecrets.xwing != nil || firstSecrets.wrap != nil ||
		firstSecrets.resultSign != nil || firstSecrets.possession != nil || firstSecrets.recordMAC != nil {
		t.Fatalf("the swept epoch's derived keys were not dropped")
	}
	if !a.keyring.Has(second.EpochID) || secondHeld.keys.secret().wrap == nil {
		t.Fatalf("the sweep touched an epoch one second from its deadline")
	}
	if again := a.keyring.Sweep(); len(again) != 0 {
		t.Fatalf("a second sweep reported %v again", again)
	}
	fleet.clock.Advance(time.Second)
	if destroyed := a.keyring.Sweep(); !slices.Equal(destroyed, []EpochID{second.EpochID}) {
		t.Fatalf("a sweep at the second deadline destroyed %v", destroyed)
	}
}

func TestNeedsEpochAndNeedsRotation(t *testing.T) {
	fleet, a := soloInstance(t)
	if !a.keyring.NeedsEpoch() || !a.keyring.NeedsRotation() {
		t.Fatalf("an empty keyring needs an epoch")
	}
	record := a.mustCreate()
	if a.keyring.NeedsEpoch() || a.keyring.NeedsRotation() {
		t.Fatalf("a keyring with a new epoch needs nothing")
	}
	fleet.clock.Set(record.SealNotAfter - rotationMarginSeconds - 1)
	if a.keyring.NeedsRotation() {
		t.Fatalf("rotation is due with more than 4 days of seal window left")
	}
	fleet.clock.Set(record.SealNotAfter - rotationMarginSeconds)
	if !a.keyring.NeedsRotation() || a.keyring.NeedsEpoch() {
		t.Fatalf("rotation must be due with exactly 4 days left, and an epoch is still held")
	}
	fleet.clock.Set(record.SealNotAfter - 1)
	if a.keyring.NeedsEpoch() {
		t.Fatalf("an epoch is needed one second before the seal window ends")
	}
	fleet.clock.Set(record.SealNotAfter)
	if !a.keyring.NeedsEpoch() {
		t.Fatalf("no epoch is needed although none is inside its seal window")
	}
}

// An epoch can be sealed to for 7 days, and the next one is due after 3. Kept
// to for two months, that gives clients two or three epochs to seal to at any
// time from the second one on, the newest of them with more than 4 days left,
// and an instance never holds more than 14.
func TestClientsAlwaysHaveTwoEpochsToSealTo(t *testing.T) {
	const days = 24 * 60 * 60
	fleet, a := soloInstance(t)
	made := []EpochRecord{a.mustCreate()}
	most := 0
	for at := int64(testStart + 60*60); at <= testStart+60*days; at += 60 * 60 {
		fleet.clock.Set(at)
		if due := (at-testStart)%(3*days) == 0; a.keyring.NeedsRotation() != due {
			t.Fatalf("%d hours after the first epoch the next one is due: %t, want %t", (at-testStart)/3600, !due, due)
		} else if due {
			a.mustAccept(fleet.publish(testDigest("a"))) // A list is good for 14 days.
			made = append(made, a.mustCreate())
		}
		a.keyring.Sweep()
		most = max(most, len(a.epochIDs()))

		var sealable int
		var longest int64
		for _, record := range a.keyring.Records() {
			if at < record.SealNotAfter {
				sealable++
				longest = max(longest, record.SealNotAfter-at)
			}
		}
		if len(made) > 1 && (sealable < 2 || sealable > 3) {
			t.Fatalf("%d hours after the first epoch clients have %d epochs to seal to, want 2 or 3", (at-testStart)/3600, sealable)
		}
		if longest <= 4*days {
			t.Fatalf("%d hours after the first epoch the newest one has %d hours of seal window left, want more than 96", (at-testStart)/3600, longest/3600)
		}
	}
	if len(made) != 21 || most != 14 {
		t.Fatalf("made %d epochs in 60 days and held at most %d, want 21 and 14", len(made), most)
	}
}

func TestMergeIsAUnion(t *testing.T) {
	_, a := soloInstance(t)
	own := a.mustCreate()
	one := handleFor(t, recordAt(testStart-10, 0x01), seedBytes(1))
	two := handleFor(t, recordAt(testStart-20, 0x02), seedBytes(2))

	outcome := a.keyring.merge([]epochHandle{one, two}, "", a.keyring.now().Unix())
	if !slices.Equal(outcome.added, []EpochID{two.record.EpochID, one.record.EpochID}) {
		t.Fatalf("added %v, want the older epoch first", outcome.added)
	}
	if outcome.total != 3 || len(outcome.refused) != 0 || len(outcome.skipped) != 0 {
		t.Fatalf("outcome %+v", outcome)
	}
	for _, id := range []EpochID{own.EpochID, one.record.EpochID, two.record.EpochID} {
		if !a.keyring.Has(id) {
			t.Fatalf("epoch %s is missing after the merge", id)
		}
	}
	// The imported epoch has the keys its seed and record give.
	want, err := deriveEpochKeys(handleFor(t, one.record, seedBytes(1)).seed, one.record)
	if err != nil {
		t.Fatal(err)
	}
	if got := fingerprints(t, a.keyring.epochs[one.record.EpochID].keys); got["x25519"] != fingerprints(t, want)["x25519"] {
		t.Fatalf("the imported epoch has other keys than its seed and record give")
	}

	// The same epochs again change nothing.
	again := a.keyring.merge([]epochHandle{
		handleFor(t, one.record, seedBytes(1)),
		handleFor(t, two.record, seedBytes(2)),
	}, "", a.keyring.now().Unix())
	if len(again.added) != 0 || len(again.refused) != 0 || again.total != 3 {
		t.Fatalf("merging held epochs again: %+v", again)
	}
}

func TestMergeRefusesAConflictingEpochAndKeepsTheHeldOne(t *testing.T) {
	_, a := soloInstance(t)
	held := handleFor(t, recordAt(testStart-10, 0x01), seedBytes(1))
	if outcome := a.keyring.merge([]epochHandle{held}, "", a.keyring.now().Unix()); len(outcome.added) != 1 {
		t.Fatalf("setup: %+v", outcome)
	}
	before := fingerprints(t, a.keyring.epochs[held.record.EpochID].keys)

	otherSeed := seedBytes(1)
	otherSeed[31] ^= 1
	changes := map[string]epochHandle{
		"another seed": handleFor(t, held.record, otherSeed),
	}
	fields := map[string]func(*EpochRecord){
		"another created_at":             func(r *EpochRecord) { r.CreatedAt-- },
		"another seal_not_after":         func(r *EpochRecord) { r.SealNotAfter-- },
		"another open_not_after":         func(r *EpochRecord) { r.OpenNotAfter++ },
		"another genesis_digest":         func(r *EpochRecord) { r.GenesisDigest = testDigest("x") },
		"another genesis_list_issued_at": func(r *EpochRecord) { r.GenesisListIssuedAt++ },
	}
	for name, change := range fields {
		record := held.record
		change(&record)
		changes[name] = handleFor(t, record, seedBytes(1))
	}
	for name, incoming := range changes {
		outcome := a.keyring.merge([]epochHandle{incoming}, "us-east1", a.keyring.now().Unix())
		if len(outcome.added) != 0 || len(outcome.refused) != 1 || outcome.refused[0].Reason != ReasonEpochConflict || outcome.refused[0].EpochID != held.record.EpochID {
			t.Fatalf("%s: outcome %+v, want one epoch_conflict", name, outcome)
		}
		stored := a.keyring.epochs[held.record.EpochID]
		if stored.record != held.record || fingerprints(t, stored.keys)["x25519"] != before["x25519"] {
			t.Fatalf("%s: the held epoch changed", name)
		}
		if len(stored.regions) != 0 {
			t.Fatalf("%s: a conflicting epoch counted as evidence that its sender holds the held one", name)
		}
	}
}

func TestMergeSkipsAnUnknownRuleAndRefusesExpiredAndFutureEpochs(t *testing.T) {
	fleet, a := soloInstance(t)
	now := fleet.clock.Unix()

	unknownRule := recordAt(now-10, 0x01)
	unknownRule.Rule = "release-list-v2"
	expired := recordAt(now-sealWindowSeconds-openWindowSeconds, 0x02) // open_not_after is now
	lastSecond := recordAt(now-sealWindowSeconds-openWindowSeconds+1, 0x03)
	future := recordAt(now+clockSkewSeconds+1, 0x04)
	almostFuture := recordAt(now+clockSkewSeconds, 0x05)
	good := recordAt(now-10, 0x06)

	outcome := a.keyring.merge([]epochHandle{
		handleFor(t, unknownRule, seedBytes(1)),
		handleFor(t, expired, seedBytes(2)),
		handleFor(t, lastSecond, seedBytes(3)),
		handleFor(t, future, seedBytes(4)),
		handleFor(t, almostFuture, seedBytes(5)),
		handleFor(t, good, seedBytes(6)),
	}, "", now)
	if !slices.Equal(outcome.skipped, []EpochID{unknownRule.EpochID}) {
		t.Fatalf("skipped %v, want the epoch under an unknown rule", outcome.skipped)
	}
	wantRefused := []EpochRefusal{
		{EpochID: expired.EpochID, Reason: ReasonEpochExpired},
		{EpochID: future.EpochID, Reason: ReasonEpochNotYetValid},
	}
	if !slices.Equal(outcome.refused, wantRefused) {
		t.Fatalf("refused %+v, want %+v", outcome.refused, wantRefused)
	}
	if !slices.Equal(outcome.added, []EpochID{lastSecond.EpochID, good.EpochID, almostFuture.EpochID}) {
		t.Fatalf("added %v", outcome.added)
	}
	for _, id := range []EpochID{unknownRule.EpochID, expired.EpochID, future.EpochID} {
		if a.keyring.Has(id) {
			t.Fatalf("epoch %s was imported", id)
		}
	}
}

func TestMergeImportsWhatFitsInOrderAndRefusesTheRest(t *testing.T) {
	_, a := soloInstance(t)
	for range maxEpochs - 2 {
		a.mustCreate()
	}
	// Four new epochs, given out of order; two fit.
	var incoming []epochHandle
	for _, n := range []byte{4, 2, 3, 1} {
		incoming = append(incoming, handleFor(t, recordAt(testStart-100+int64(n), n), seedBytes(n)))
	}
	// Two of them share a created_at: the lower id goes first.
	incoming[1].record.CreatedAt = incoming[3].record.CreatedAt
	incoming[1].record.SealNotAfter = incoming[3].record.SealNotAfter
	incoming[1].record.OpenNotAfter = incoming[3].record.OpenNotAfter

	outcome := a.keyring.merge(incoming, "", a.keyring.now().Unix())
	if !slices.Equal(outcome.added, []EpochID{{0: 1, 15: 1}, {0: 2, 15: 2}}) {
		t.Fatalf("added %v, want the two oldest in created_at and then id order", outcome.added)
	}
	wantRefused := []EpochRefusal{
		{EpochID: EpochID{0: 3, 15: 3}, Reason: ReasonCapacity},
		{EpochID: EpochID{0: 4, 15: 4}, Reason: ReasonCapacity},
	}
	if !slices.Equal(outcome.refused, wantRefused) || outcome.total != maxEpochs {
		t.Fatalf("refused %+v total %d", outcome.refused, outcome.total)
	}
	// An epoch already held is still merged at capacity: it takes no room.
	held := handleFor(t, recordAt(testStart-99, 1), seedBytes(1))
	if again := a.keyring.merge([]epochHandle{held}, "", a.keyring.now().Unix()); len(again.refused) != 0 {
		t.Fatalf("a held epoch was refused at capacity: %+v", again)
	}
}

func TestMergeRefusesAnEpochWhoseKeysCannotBeDerived(t *testing.T) {
	_, a := soloInstance(t)
	gone := handleFor(t, recordAt(testStart-10, 0x01), seedBytes(1))
	gone.seed.destroy()
	outcome := a.keyring.merge([]epochHandle{gone}, "", a.keyring.now().Unix())
	if len(outcome.added) != 0 || len(outcome.refused) != 1 || outcome.refused[0].Reason != ReasonEpochUnusable {
		t.Fatalf("outcome %+v, want one epoch_unusable", outcome)
	}
	if a.keyring.Has(gone.record.EpochID) || len(a.keyring.epochs) != 0 {
		t.Fatalf("an epoch without keys was imported")
	}
}

func TestMergeSweepsFirst(t *testing.T) {
	fleet, a := soloInstance(t)
	old := a.mustCreate()
	fleet.clock.Set(old.OpenNotAfter)
	fresh := handleFor(t, recordAt(fleet.clock.Unix()-10, 0x01), seedBytes(1))
	outcome := a.keyring.merge([]epochHandle{fresh}, "", fleet.clock.Unix())
	if outcome.total != 1 || !a.keyring.Has(fresh.record.EpochID) {
		t.Fatalf("outcome %+v", outcome)
	}
	if destroyed := a.keyring.Sweep(); !slices.Equal(destroyed, []EpochID{old.EpochID}) {
		t.Fatalf("the epoch destroyed by the merge was not reported: %v", destroyed)
	}
}

func TestCreateTransitionalListAndPrecedence(t *testing.T) {
	self := testDigest("a")
	other := testDigest("b")
	third := testDigest("c")

	cases := []struct {
		name       string
		digests    []string
		wantReason string
		wantEpochs int
	}{
		{
			name:       "single image naming this instance",
			digests:    []string{self},
			wantReason: "",
			wantEpochs: 1,
		},
		{
			name:       "transitional list naming this instance and another",
			digests:    []string{self, other},
			wantReason: ReasonListTransitional,
			wantEpochs: 0,
		},
		{
			name:       "single image naming another instance",
			digests:    []string{other},
			wantReason: ReasonSelfNotListed,
			wantEpochs: 0,
		},
		{
			name:       "several images none naming this instance",
			digests:    []string{other, third},
			wantReason: ReasonSelfNotListed,
			wantEpochs: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fleet := newTestFleet(t)
			initial, initialBundle := fleet.publish(self)
			a := fleet.startWith("a", self, "us-central1-a", initial, initialBundle)

			fleet.clock.Advance(minute)
			document, bundle := fleet.publish(tc.digests...)
			a.mustAccept(document, bundle)

			record, err := a.keyring.Create()
			if tc.wantReason == "" {
				if err != nil {
					t.Fatalf("Create: unexpected error %v", err)
				}
				if !a.keyring.Has(record.EpochID) {
					t.Fatalf("keyring does not hold created epoch %s", record.EpochID)
				}
			} else if RefusalReason(err) != tc.wantReason {
				t.Fatalf("Create: err = %v, want %s", err, tc.wantReason)
			}
			if got := len(a.keyring.Public()); got != tc.wantEpochs {
				t.Fatalf("keyring holds %d epochs, want %d", got, tc.wantEpochs)
			}
		})
	}
}

func TestCreateSequenceAcrossTransitionalList(t *testing.T) {
	fleet := newTestFleet(t)
	self := testDigest("a")
	other := testDigest("b")

	singleDoc, singleBundle := fleet.publish(self)
	a := fleet.startWith("a", self, "us-central1-a", singleDoc, singleBundle)

	first, err := a.keyring.Create()
	if err != nil {
		t.Fatalf("Create under single-image list: %v", err)
	}
	if !slices.Equal(a.epochIDs(), ids(first.EpochID)) {
		t.Fatalf("epochs after first Create = %v, want [%s]", a.epochIDs(), first.EpochID)
	}

	// Accepting a transitional list naming a second image refuses Create and
	// leaves the keyring unchanged.
	fleet.clock.Advance(minute)
	transDoc, transBundle := fleet.publish(self, other)
	a.mustAccept(transDoc, transBundle)
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonListTransitional {
		t.Fatalf("Create under transitional list: err = %v, want %s", err, ReasonListTransitional)
	}
	if !slices.Equal(a.epochIDs(), ids(first.EpochID)) {
		t.Fatalf("epochs after refused Create = %v, want [%s]", a.epochIDs(), first.EpochID)
	}

	// Accepting a newer single-image list naming only this instance allows
	// Create again.
	fleet.clock.Advance(minute)
	finalDoc, finalBundle := fleet.publish(self)
	a.mustAccept(finalDoc, finalBundle)
	second, err := a.keyring.Create()
	if err != nil {
		t.Fatalf("Create under final single-image list: %v", err)
	}
	if !a.keyring.Has(first.EpochID) || !a.keyring.Has(second.EpochID) || len(a.keyring.Public()) != 2 {
		t.Fatalf("epochs after final Create = %v, want %s and %s", a.epochIDs(), first.EpochID, second.EpochID)
	}
}
