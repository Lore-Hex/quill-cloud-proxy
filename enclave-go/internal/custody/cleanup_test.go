package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"io"
	"testing"
	"time"
)

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func TestSealBundleClearsPlaintext(t *testing.T) {
	id, err := NewIdentity(newTestRand("seal cleanup"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(id.kemPub)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("custody-test-info")

	t.Run("on success", func(t *testing.T) {
		plaintext := bytes.Repeat([]byte{0x5a}, 128)
		want := bytes.Clone(plaintext)
		enc, ciphertext, err := sealBundle(pub, info, plaintext)
		if err != nil {
			t.Fatalf("sealBundle: %v", err)
		}
		if !allZero(plaintext) {
			t.Fatalf("sealBundle left non-zero bytes in plaintext after success")
		}
		recipient, err := hpke.NewRecipient(enc, id.secret().kemKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
		if err != nil {
			t.Fatalf("NewRecipient: %v", err)
		}
		opened, err := recipient.Open(nil, ciphertext)
		if err != nil || !bytes.Equal(opened, want) {
			t.Fatalf("opened plaintext does not match: err=%v", err)
		}
	})

	t.Run("on failure", func(t *testing.T) {
		plaintext := bytes.Repeat([]byte{0xa5}, 128)
		if _, _, err := sealBundle(nil, info, plaintext); err == nil {
			t.Fatalf("sealBundle succeeded with a nil key")
		}
		if !allZero(plaintext) {
			t.Fatalf("sealBundle left non-zero bytes in plaintext after failure")
		}
	})
}

func TestOpenBundleClearsPlaintext(t *testing.T) {
	id, err := NewIdentity(newTestRand("open cleanup"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(id.kemPub)
	if err != nil {
		t.Fatal(err)
	}
	info := []byte("custody-test-info")
	secret := bytes.Repeat([]byte{0x3c}, 128)

	seal := func(t *testing.T) (enc, ciphertext []byte) {
		t.Helper()
		enc, ct, err := sealBundle(pub, info, bytes.Clone(secret))
		if err != nil {
			t.Fatalf("sealBundle: %v", err)
		}
		return enc, ct
	}

	t.Run("when callback returns nil", func(t *testing.T) {
		enc, ciphertext := seal(t)
		var seen []byte
		err := openBundle(id.secret().kemKey, enc, info, ciphertext, func(plaintext []byte) error {
			seen = plaintext
			if !bytes.Equal(plaintext, secret) {
				t.Fatalf("callback did not receive the expected plaintext")
			}
			return nil
		})
		if err != nil {
			t.Fatalf("openBundle: %v", err)
		}
		if len(seen) != len(secret) || !allZero(seen) {
			t.Fatalf("openBundle left non-zero bytes in plaintext after callback returned nil")
		}
	})

	t.Run("when callback returns an error", func(t *testing.T) {
		enc, ciphertext := seal(t)
		sentinel := errors.New("callback refused")
		var seen []byte
		err := openBundle(id.secret().kemKey, enc, info, ciphertext, func(plaintext []byte) error {
			seen = plaintext
			if !bytes.Equal(plaintext, secret) {
				t.Fatalf("callback did not receive the expected plaintext")
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("openBundle err = %v, want sentinel", err)
		}
		if len(seen) != len(secret) || !allZero(seen) {
			t.Fatalf("openBundle left non-zero bytes in plaintext after callback returned an error")
		}
	})
}

func TestMalformedBase64SeedClearsPartialDecode(t *testing.T) {
	// Pin the standard decoder behavior involved in the malformed-seed path:
	// ten valid quartets produce 30 decoded bytes before the trailing bad
	// characters fail.
	text := []byte("QUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJD!!!!")
	decodedLen := base64.StdEncoding.DecodedLen(len(text))
	raw := make([]byte, decodedLen)
	n, err := base64.StdEncoding.Strict().Decode(raw, text)
	if err == nil || n != 30 || !bytes.Equal(raw[:n], bytes.Repeat([]byte("ABC"), 10)) {
		t.Fatalf("unexpected base64 decoder behavior: n=%d err=%v", n, err)
	}
	clear(raw)

	buf := bytes.Repeat([]byte{0xff}, decodedLen+8)
	parsed := b64(buf[:0])
	quoted := append(append([]byte{'"'}, text...), '"')
	if err := parsed.UnmarshalJSON(quoted); !errors.Is(err, errBase64) || parsed != nil {
		t.Fatalf("UnmarshalJSON = %v (parsed=%v), want errBase64 and nil", err, parsed)
	}
	if !allZero(buf[:decodedLen]) {
		t.Fatalf("failed base64 decode left non-zero bytes behind: %x", buf[:decodedLen])
	}
}

func TestDecodeBundleClearsSeedsOnSuccessAndRefusal(t *testing.T) {
	fleet := newTestFleet(t)
	doc, bundle := fleet.publish(testDigest("h"), testDigest("r"))
	now := fleet.clock.Unix()
	e1 := testEpoch{record: recordAt(now-20, 0x01), seed: seedBytes(0x11)}
	e2 := testEpoch{record: recordAt(now-10, 0x02), seed: seedBytes(0x22)}

	t.Run("valid bundle", func(t *testing.T) {
		text := bundleText(t, []testEpoch{e1, e2}, doc, bundle)
		var wire bundleWire
		incoming, err := decodeBundle(text, &wire)
		if err != nil {
			t.Fatalf("decodeBundle: %v", err)
		}
		defer incoming.discard()
		if len(wire.Epochs) != 2 {
			t.Fatalf("decoded %d epochs, want 2", len(wire.Epochs))
		}
		for i := range wire.Epochs {
			if len(wire.Epochs[i].Seed) != seedSize || !allZero(wire.Epochs[i].Seed) {
				t.Fatalf("epoch %d seed buffer was not cleared after decode", i)
			}
		}
	})

	refusalCases := map[string][]byte{
		"wrong version": replaceOnce(t, bundleText(t, []testEpoch{e1}, doc, bundle), `"v":1`, `"v":2`),
		"missing list":  bundleText(t, []testEpoch{e1}, nil, bundle),
		"bad second record": func() []byte {
			bad := e2
			bad.record.Version = 2
			return bundleText(t, []testEpoch{e1, bad}, doc, bundle)
		}(),
		"duplicate epoch id": func() []byte {
			dup := e2
			dup.record.EpochID = e1.record.EpochID
			return bundleText(t, []testEpoch{e1, dup}, doc, bundle)
		}(),
		"short second seed": func() []byte {
			short := e2
			short.seed = bytes.Repeat([]byte{0x33}, seedSize-1)
			return bundleText(t, []testEpoch{e1, short}, doc, bundle)
		}(),
	}
	for name, text := range refusalCases {
		t.Run(name, func(t *testing.T) {
			var wire bundleWire
			if _, err := decodeBundle(text, &wire); err == nil {
				t.Fatalf("%s: decodeBundle succeeded", name)
			}
			if len(wire.Epochs) == 0 {
				t.Fatalf("%s: expected decoded epoch slots in wire", name)
			}
			for i := range wire.Epochs {
				if !allZero(wire.Epochs[i].Seed) {
					t.Fatalf("%s: epoch %d seed buffer was not cleared on refusal", name, i)
				}
			}
		})
	}

	t.Run("partial base64 seed decode in second epoch", func(t *testing.T) {
		base := bundleText(t, []testEpoch{e1, e2}, doc, bundle)
		e2Encoded := base64.StdEncoding.EncodeToString(e2.seed)
		partial := "QUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJDQUJD!!!!"
		broken := replaceOnce(t, base, `"`+e2Encoded+`"`, `"`+partial+`"`)

		buf0 := make([]byte, 64)
		buf1 := bytes.Repeat([]byte{0xff}, 64)
		wire := bundleWire{
			Epochs: []bundleEpochWire{
				{Seed: b64(buf0[:0])},
				{Seed: b64(buf1[:0])},
			},
		}
		if _, err := decodeBundle(broken, &wire); !errors.Is(err, errBase64) {
			t.Fatalf("decodeBundle err = %v, want errBase64", err)
		}
		if !allZero(buf0) {
			t.Fatalf("first epoch seed buffer was not cleared when second epoch failed base64 decode")
		}
		if !allZero(buf1[:base64.StdEncoding.DecodedLen(len(partial))]) {
			t.Fatalf("second epoch partial base64 decode buffer was not cleared")
		}
	})
}

// captureRand retains the exact destination slice passed to each Read call.
// Because newSeed passes box.material[:] directly to io.ReadFull, the 32-byte
// slice recorded for a Create call aliases the seedBox's backing array.
type captureRand struct {
	t      *testing.T
	source io.Reader
	reads  [][]byte
}

func (r *captureRand) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	if err == nil && n == len(p) && allZero(p) {
		r.t.Fatalf("randomness source produced all-zero bytes")
	}
	r.reads = append(r.reads, p)
	return n, err
}

func (r *captureRand) lastSeedSlice() []byte {
	r.t.Helper()
	if len(r.reads) < 2 {
		r.t.Fatalf("expected at least 2 reads (id and seed), got %d", len(r.reads))
	}
	idBuf := r.reads[len(r.reads)-2]
	seedBuf := r.reads[len(r.reads)-1]
	if len(idBuf) != idSize || len(seedBuf) != seedSize {
		r.t.Fatalf("unexpected read sizes %d and %d, want %d and %d", len(idBuf), len(seedBuf), idSize, seedSize)
	}
	return seedBuf
}

func TestRefusedCreateDestroysDrawnSeed(t *testing.T) {
	t.Run("positive control: kept seed is non-zero until swept", func(t *testing.T) {
		fleet, a := soloInstance(t)
		captured := &captureRand{t: t, source: newTestRand("create-seed-control")}
		a.keyring.rand = captured

		rec, err := a.keyring.Create()
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		seedBuf := captured.lastSeedSlice()
		if allZero(seedBuf) {
			t.Fatalf("captured seed slice was unexpectedly zero for a kept epoch")
		}
		fleet.clock.Set(rec.OpenNotAfter)
		a.keyring.Sweep()
		if !allZero(seedBuf) {
			t.Fatalf("captured seed slice did not alias the epoch's seedBox")
		}
	})

	t.Run("no accepted list", func(t *testing.T) {
		fleet := newTestFleet(t)
		a := fleet.start("a", testDigest("a"), "us-central1-a")
		captured := &captureRand{t: t, source: newTestRand("refused-no-list")}
		a.keyring.rand = captured

		if _, err := a.keyring.Create(); RefusalReason(err) != ReasonNoAcceptedList {
			t.Fatalf("Create err = %v, want no_accepted_list", err)
		}
		if !allZero(captured.lastSeedSlice()) {
			t.Fatalf("seed drawn by Create was not destroyed on no_accepted_list")
		}
	})

	t.Run("expired list", func(t *testing.T) {
		fleet, a := soloInstance(t)
		fleet.clock.Set(a.lists.latest().ExpiresAt())
		captured := &captureRand{t: t, source: newTestRand("refused-expired-list")}
		a.keyring.rand = captured

		if _, err := a.keyring.Create(); RefusalReason(err) != ReasonListExpired {
			t.Fatalf("Create err = %v, want list_expired", err)
		}
		if !allZero(captured.lastSeedSlice()) {
			t.Fatalf("seed drawn by Create was not destroyed on list_expired")
		}
	})

	t.Run("self not listed", func(t *testing.T) {
		fleet, a := soloInstance(t)
		l2Doc, l2Bundle := fleet.publishAt(testStart+1, testDigest("other"))
		a.mustAccept(l2Doc, l2Bundle)
		captured := &captureRand{t: t, source: newTestRand("refused-self-not-listed")}
		a.keyring.rand = captured

		if _, err := a.keyring.Create(); RefusalReason(err) != ReasonSelfNotListed {
			t.Fatalf("Create err = %v, want self_not_listed", err)
		}
		if !allZero(captured.lastSeedSlice()) {
			t.Fatalf("seed drawn by Create was not destroyed on self_not_listed")
		}
	})

	t.Run("draining", func(t *testing.T) {
		_, a := soloInstance(t)
		a.keyring.SetDraining(true)
		captured := &captureRand{t: t, source: newTestRand("refused-draining")}
		a.keyring.rand = captured

		if _, err := a.keyring.Create(); RefusalReason(err) != ReasonDraining {
			t.Fatalf("Create err = %v, want draining", err)
		}
		if !allZero(captured.lastSeedSlice()) {
			t.Fatalf("seed drawn by Create was not destroyed on draining")
		}
	})

	t.Run("capacity", func(t *testing.T) {
		_, a := soloInstance(t)
		for range maxEpochs {
			a.mustCreate()
		}
		captured := &captureRand{t: t, source: newTestRand("refused-capacity")}
		a.keyring.rand = captured

		if _, err := a.keyring.Create(); RefusalReason(err) != ReasonCapacity {
			t.Fatalf("Create err = %v, want capacity", err)
		}
		if !allZero(captured.lastSeedSlice()) {
			t.Fatalf("seed drawn by Create was not destroyed on capacity")
		}
	})

	t.Run("invalid record", func(t *testing.T) {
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
		captured := &captureRand{t: t, source: newTestRand("refused-invalid-record")}
		keyring, err := NewKeyring(KeyringOptions{Now: clock.Now, Rand: captured, SelfDigest: testDigest("a"), Lists: lists})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keyring.Create(); err == nil {
			t.Fatalf("Create succeeded with created_at=0")
		}
		if !allZero(captured.lastSeedSlice()) {
			t.Fatalf("seed drawn by Create was not destroyed on invalid record")
		}
	})

	t.Run("epoch id already in use", func(t *testing.T) {
		_, a := soloInstance(t)
		captured := &captureRand{t: t, source: repeatingRand{}}
		a.keyring.rand = captured

		if _, err := a.keyring.Create(); err != nil {
			t.Fatalf("first Create: %v", err)
		}
		firstSeed := captured.lastSeedSlice()
		if _, err := a.keyring.Create(); err == nil {
			t.Fatalf("second Create with duplicate id succeeded")
		}
		secondSeed := captured.lastSeedSlice()
		if !allZero(secondSeed) {
			t.Fatalf("seed drawn by Create was not destroyed when epoch id was taken")
		}
		if allZero(firstSeed) {
			t.Fatalf("existing epoch's seed was cleared by a colliding Create")
		}
	})
}

type partialReadStep struct {
	fill byte
	n    int
	err  error
}

// scriptedPartialRand replays fixed Read outcomes and retains the exact
// destination slice passed to each Read call so the caller can check whether
// partial writes were cleared after a failure.
type scriptedPartialRand struct {
	steps []partialReadStep
	reads [][]byte
}

func (r *scriptedPartialRand) Read(p []byte) (int, error) {
	r.reads = append(r.reads, p)
	idx := len(r.reads) - 1
	if idx >= len(r.steps) {
		return 0, io.ErrUnexpectedEOF
	}
	step := r.steps[idx]
	n := min(step.n, len(p))
	for i := range n {
		p[i] = step.fill
	}
	return n, step.err
}

func TestPartialSeedReadClearsDestination(t *testing.T) {
	t.Run("short seed read after id", func(t *testing.T) {
		_, a := soloInstance(t)
		source := &scriptedPartialRand{
			steps: []partialReadStep{
				{fill: 0x23, n: idSize, err: nil},
				{fill: 0x71, n: seedSize - 1, err: io.ErrUnexpectedEOF},
			},
		}
		a.keyring.rand = source

		if _, err := a.keyring.Create(); err == nil {
			t.Fatalf("Create succeeded after a partial seed read")
		}
		if len(source.reads) != 2 || len(source.reads[1]) != seedSize {
			t.Fatalf("unexpected reads: count=%d", len(source.reads))
		}
		if len(a.keyring.epochs) != 0 {
			t.Fatalf("failed Create inserted %d epochs, want 0", len(a.keyring.epochs))
		}
		if !allZero(source.reads[1]) {
			t.Fatalf("partial seed read left non-zero bytes in seed destination")
		}
	})

	t.Run("two-chunk partial seed read", func(t *testing.T) {
		_, a := soloInstance(t)
		source := &scriptedPartialRand{
			steps: []partialReadStep{
				{fill: 0x23, n: idSize, err: nil},
				{fill: 0x71, n: seedSize / 2, err: nil},
				{fill: 0x72, n: seedSize/2 - 1, err: io.ErrUnexpectedEOF},
			},
		}
		a.keyring.rand = source

		if _, err := a.keyring.Create(); err == nil {
			t.Fatalf("Create succeeded after a two-chunk partial seed read")
		}
		if len(source.reads) != 3 || len(source.reads[1]) != seedSize {
			t.Fatalf("unexpected reads: count=%d", len(source.reads))
		}
		if len(a.keyring.epochs) != 0 {
			t.Fatalf("failed Create inserted %d epochs, want 0", len(a.keyring.epochs))
		}
		if !allZero(source.reads[1]) {
			t.Fatalf("two-chunk partial seed read left non-zero bytes in seed destination")
		}
	})
}

func TestPartialIdentityReadClearsBuffer(t *testing.T) {
	const total = idSize + ed25519.SeedSize + seedSize

	t.Run("single partial read", func(t *testing.T) {
		source := &scriptedPartialRand{
			steps: []partialReadStep{
				{fill: 0x5c, n: total - 1, err: io.ErrUnexpectedEOF},
			},
		}
		if _, err := NewIdentity(source); err == nil {
			t.Fatalf("NewIdentity succeeded after a partial randomness read")
		}
		if len(source.reads) != 1 || len(source.reads[0]) != total {
			t.Fatalf("unexpected reads: count=%d", len(source.reads))
		}
		if !allZero(source.reads[0]) {
			t.Fatalf("partial identity read left non-zero bytes in draw buffer")
		}
	})

	t.Run("two-chunk partial read", func(t *testing.T) {
		source := &scriptedPartialRand{
			steps: []partialReadStep{
				{fill: 0x5c, n: total / 2, err: nil},
				{fill: 0x5d, n: total/2 - 1, err: io.ErrUnexpectedEOF},
			},
		}
		if _, err := NewIdentity(source); err == nil {
			t.Fatalf("NewIdentity succeeded after a two-chunk partial randomness read")
		}
		if len(source.reads) != 2 || len(source.reads[0]) != total {
			t.Fatalf("unexpected reads: count=%d", len(source.reads))
		}
		if !allZero(source.reads[0]) {
			t.Fatalf("two-chunk partial identity read left non-zero bytes in draw buffer")
		}
	})
}
