package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

// testdata/vectors.json holds fixed vectors for every structure of the
// design's Appendix A and for every derived key and key id, from fixed
// inputs, so that an implementation in another language can check itself.
// The test recomputes all of them. To write the file again after a deliberate
// change of a format:
//
//	go test ./internal/custody -run TestVectors -update-vectors
var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/vectors.json")

const vectorsPath = "testdata/vectors.json"

type vectorFile struct {
	Note       string           `json:"note"`
	Epoch      epochVector      `json:"epoch"`
	Card       cardVector       `json:"card"`
	Request    requestVector    `json:"request"`
	Response   responseVector   `json:"response"`
	Document   documentVector   `json:"document"`
	Possession possessionVector `json:"possession"`
}

// epochVector: a seed and a record in, the salt and every derived key out.
type epochVector struct {
	SeedHex            string      `json:"seed_hex"`
	Record             EpochRecord `json:"record"`
	RecordCanonicalHex string      `json:"record_canonical_hex"`
	SaltHex            string      `json:"salt_hex"`
	PRKHex             string      `json:"prk_hex"`
	// The six 32-byte outputs of HKDF-Expand, one per label.
	ExpandHPKEX25519Hex string `json:"expand_hpke_x25519_hex"`
	ExpandHPKEXWingHex  string `json:"expand_hpke_xwing_hex"`
	ExpandDEKWrapHex    string `json:"expand_dek_wrap_hex"`
	ExpandResultSignHex string `json:"expand_result_sign_hex"`
	ExpandRecordMACHex  string `json:"expand_record_mac_hex"`
	ExpandPossessionHex string `json:"expand_possession_hex"`
	// Public halves and key ids.
	X25519PublicHex       string `json:"x25519_public_hex"`
	X25519KidCanonicalHex string `json:"x25519_kid_canonical_hex"`
	X25519Kid             string `json:"x25519_kid"`
	XWingPublicB64        string `json:"xwing_public_b64"`
	XWingKid              string `json:"xwing_kid"`
	ResultSignPublicHex   string `json:"result_sign_public_hex"`
	PossessionPublicHex   string `json:"possession_public_hex"`
	// Known answers of the keys that have no public half, and of signing.
	MessageHex         string `json:"message_hex"`
	ResultSignatureHex string `json:"result_signature_hex"`
	RecordMACHex       string `json:"record_mac_hex"`
	WrapDEKHex         string `json:"wrap_dek_hex"`
	WrapAADHex         string `json:"wrap_aad_hex"`
	WrapNonceHex       string `json:"wrap_nonce_hex"`
	WrappedHex         string `json:"wrapped_hex"`
}

// cardVector: a peer card's public parts in, its binding out.
type cardVector struct {
	BootID        BootID `json:"boot_id"`
	SignPublicHex string `json:"sign_public_hex"`
	KEMPublicB64  string `json:"kem_public_b64"`
	CanonicalHex  string `json:"canonical_hex"`
	BindingHex    string `json:"binding_hex"`
}

// requestVector: a request's parts in, the request hash out. The card is
// the card vector's, with the attestation text given here.
type requestVector struct {
	RequestID       RequestID `json:"request_id"`
	CreatedAt       int64     `json:"created_at"`
	AttestationText string    `json:"attestation_text"`
	Have            []EpochID `json:"have"`
	ListDocumentB64 string    `json:"list_document_b64"`
	ListBundleB64   string    `json:"list_bundle_b64"`
	CanonicalHex    string    `json:"canonical_hex"`
	HashHex         string    `json:"hash_hex"`
	// The same request with an empty have list.
	EmptyHaveHashHex string `json:"empty_have_hash_hex"`
	// The identity key's signature over the 32-byte hash.
	SignatureHex string `json:"signature_hex"`
}

// responseVector: the info and the signature input of a response to the
// request vector by the card vector's instance.
type responseVector struct {
	CreatedAt         int64  `json:"created_at"`
	EncHex            string `json:"enc_hex"`
	CiphertextHex     string `json:"ciphertext_hex"`
	InfoHex           string `json:"info_hex"`
	SignatureInputHex string `json:"signature_input_hex"`
	SignatureHex      string `json:"signature_hex"`
}

// documentVector: exact document bytes in, the binding out.
type documentVector struct {
	DocumentB64 string `json:"document_b64"`
	BindingHex  string `json:"binding_hex"`
}

// possessionVector: the per-epoch message and the answer's signed bytes, for
// the epoch vector's epoch and the card vector's instance. The answer is
// given for both drain states.
type possessionVector struct {
	NonceHex     string                   `json:"nonce_hex"`
	Time         int64                    `json:"time"`
	MessageHex   string                   `json:"message_hex"`
	SignatureHex string                   `json:"signature_hex"`
	Answers      []possessionAnswerVector `json:"answers"`
}

// possessionAnswerVector: what the identity key signs in an answer with the
// one proof above, and its signature.
type possessionAnswerVector struct {
	Draining     int64  `json:"draining"`
	InputHex     string `json:"input_hex"`
	SignatureHex string `json:"signature_hex"`
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// vectorIdentity is the fixed instance of the vectors.
func vectorIdentity(t *testing.T) *Identity {
	t.Helper()
	identity, err := NewIdentity(newTestRand("vector identity"))
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

// vectorDocument is the document of a fixed instance that holds an epoch
// past its seal window, an advertised one and a pending one.
func vectorDocumentRing(t *testing.T) (*Keyring, *ListState) {
	t.Helper()
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("vector image"))
	lists, err := NewListState(testDigest("vector image"), fleet.signer, fleet.clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lists.Offer(t.Context(), document, bundle); err != nil {
		t.Fatal(err)
	}
	keyring, err := NewKeyring(KeyringOptions{
		Now: fleet.clock.Now, Rand: newTestRand("vector keyring"), SelfDigest: testDigest("vector image"),
		SelfZone: "us-central1-a", Lists: lists,
	})
	if err != nil {
		t.Fatal(err)
	}
	old, err := keyring.Create()
	if err != nil {
		t.Fatal(err)
	}
	fleet.clock.Set(old.SealNotAfter)
	if _, err := keyring.Create(); err != nil {
		t.Fatal(err)
	}
	fleet.clock.Advance(30 * minute)
	if _, err := keyring.Create(); err != nil {
		t.Fatal(err)
	}
	return keyring, lists
}

func vectorDocument(t *testing.T) []byte {
	keyring, lists := vectorDocumentRing(t)
	out, err := BuildDocument(keyring, lists)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func buildVectors(t *testing.T) vectorFile {
	t.Helper()
	must := func(b []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	out := vectorFile{
		Note: "Fixed vectors for step 1 of sealed batches (docs/design/sealed-batches.md, Appendix A). " +
			"Every value is derived from the fixed inputs in this file; none is used anywhere outside tests. " +
			"Hex is lowercase; b64 is standard base64 with padding.",
	}

	// Epoch.
	record := fixedRecord()
	seed := fixedSeed(t)
	canonicalRecord := must(epochRecordBytes(record))
	salt := sha256.Sum256(canonicalRecord)
	prk := must(seed.extract(salt[:]))
	keys, err := deriveEpochKeys(seed, record)
	if err != nil {
		t.Fatal(err)
	}
	secrets := keys.secret()
	message := []byte("sealed batches test message")
	mac := hmac.New(sha256.New, secrets.recordMAC)
	mac.Write(message)
	dek := bytes.Repeat([]byte{0x42}, dekSize)
	aad := []byte("batch-1")
	nonce := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	out.Epoch = epochVector{
		SeedHex:               hexOf(fixedSeedBytes()),
		Record:                record,
		RecordCanonicalHex:    hexOf(canonicalRecord),
		SaltHex:               hexOf(salt[:]),
		PRKHex:                hexOf(prk),
		ExpandHPKEX25519Hex:   hexOf(must(expand(prk, deriveX25519))),
		ExpandHPKEXWingHex:    hexOf(must(expand(prk, deriveXWing))),
		ExpandDEKWrapHex:      hexOf(must(expand(prk, deriveDEKWrap))),
		ExpandResultSignHex:   hexOf(must(expand(prk, deriveResultSign))),
		ExpandRecordMACHex:    hexOf(must(expand(prk, deriveRecordMAC))),
		ExpandPossessionHex:   hexOf(must(expand(prk, derivePossession))),
		X25519PublicHex:       hexOf(keys.x25519Public),
		X25519KidCanonicalHex: hexOf(must(keyIDBytes(SuiteX25519, keys.x25519Public))),
		X25519Kid:             keys.x25519ID,
		XWingPublicB64:        base64.StdEncoding.EncodeToString(keys.xwingPublic),
		XWingKid:              keys.xwingID,
		ResultSignPublicHex:   hexOf(keys.resultPublic),
		PossessionPublicHex:   hexOf(keys.possessionPublic),
		MessageHex:            hexOf(message),
		ResultSignatureHex:    hexOf(ed25519.Sign(secrets.resultSign, message)),
		RecordMACHex:          hexOf(mac.Sum(nil)),
		WrapDEKHex:            hexOf(dek),
		WrapAADHex:            hexOf(aad),
		WrapNonceHex:          hexOf(nonce),
		WrappedHex:            hexOf(secrets.wrap.Seal(bytes.Clone(nonce), nonce, dek, aad)),
	}

	// Card.
	identity := vectorIdentity(t)
	binding := identity.Binding()
	out.Card = cardVector{
		BootID:        identity.BootID(),
		SignPublicHex: hexOf(identity.signPub),
		KEMPublicB64:  base64.StdEncoding.EncodeToString(identity.kemPub),
		CanonicalHex:  hexOf(must(cardBindingBytes(identity.BootID(), identity.signPub, identity.kemPub))),
		BindingHex:    hexOf(binding[:]),
	}

	// Request.
	attestation := "aGVhZGVy.cGF5bG9hZA.c2lnbmF0dXJl"
	card := identity.Card([]byte(attestation))
	requestID := RequestID{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}
	have := []EpochID{{0: 0x01, 15: 0x01}, record.EpochID}
	listDocument := listDocument(testStart-3600, testStart-3600+listLifetime, testDigest("genesis"), testDigest("vector image"))
	listBundle := []byte("vector list bundle")
	hash, err := requestHash(requestID, testStart, card, have, listDocument, listBundle)
	if err != nil {
		t.Fatal(err)
	}
	emptyHash, err := requestHash(requestID, testStart, card, nil, listDocument, listBundle)
	if err != nil {
		t.Fatal(err)
	}
	out.Request = requestVector{
		RequestID:        requestID,
		CreatedAt:        testStart,
		AttestationText:  attestation,
		Have:             have,
		ListDocumentB64:  base64.StdEncoding.EncodeToString(listDocument),
		ListBundleB64:    base64.StdEncoding.EncodeToString(listBundle),
		CanonicalHex:     hexOf(must(requestHashBytes(requestID, testStart, card, have, listDocument, listBundle))),
		HashHex:          hexOf(hash[:]),
		EmptyHaveHashHex: hexOf(emptyHash[:]),
		SignatureHex:     hexOf(ed25519.Sign(identity.secret().signKey, hash[:])),
	}

	// Response.
	enc := []byte{0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7}
	ciphertext := []byte{0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9}
	signatureInput := must(responseSignatureInput(hash, testStart+5, enc, ciphertext))
	out.Response = responseVector{
		CreatedAt:         testStart + 5,
		EncHex:            hexOf(enc),
		CiphertextHex:     hexOf(ciphertext),
		InfoHex:           hexOf(must(responseInfo(hash, binding))),
		SignatureInputHex: hexOf(signatureInput),
		SignatureHex:      hexOf(ed25519.Sign(identity.secret().signKey, signatureInput)),
	}

	// Document.
	document := vectorDocument(t)
	documentBinding, err := DocumentBinding(document)
	if err != nil {
		t.Fatal(err)
	}
	out.Document = documentVector{
		DocumentB64: base64.StdEncoding.EncodeToString(document),
		BindingHex:  hexOf(documentBinding[:]),
	}

	// Possession.
	var possessionNonce [32]byte
	for i := range possessionNonce {
		possessionNonce[i] = byte(0x80 + i)
	}
	at := testStart + 60
	possession := must(possessionMessage(possessionNonce, identity.BootID(), record.EpochID, at))
	proof := ed25519.Sign(secrets.possession, possession)
	out.Possession = possessionVector{
		NonceHex:     hexOf(possessionNonce[:]),
		Time:         at,
		MessageHex:   hexOf(possession),
		SignatureHex: hexOf(proof),
	}
	for flag, draining := range []bool{false, true} {
		answerInput := must(possessionAnswerInput(possessionNonce, identity.BootID(), at, draining, []possessionProof{{epoch: record.EpochID, signature: proof}}))
		out.Possession.Answers = append(out.Possession.Answers, possessionAnswerVector{
			Draining:     int64(flag),
			InputHex:     hexOf(answerInput),
			SignatureHex: hexOf(ed25519.Sign(identity.secret().signKey, answerInput)),
		})
	}
	return out
}

func TestVectors(t *testing.T) {
	computed := buildVectors(t)
	encoded, err := json.MarshalIndent(computed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if *updateVectors {
		if err := os.WriteFile(vectorsPath, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", vectorsPath)
	}
	stored, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read the vectors: %v", err)
	}
	if !bytes.Equal(stored, encoded) {
		var file vectorFile
		decoder := json.NewDecoder(bytes.NewReader(stored))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&file); err != nil {
			t.Fatalf("the stored vectors do not parse: %v", err)
		}
		storedAgain, _ := json.Marshal(file)
		computedAgain, _ := json.Marshal(computed)
		t.Fatalf("the code no longer gives the stored vectors; a byte format or a derivation changed.\nstored:   %.400s\ncomputed: %.400s", storedAgain, computedAgain)
	}
}

// The vectors are what the design's appendix says, put together here by
// hand and without the package's own encoder.
func TestVectorsMatchTheAppendixByHand(t *testing.T) {
	stored, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read the vectors: %v", err)
	}
	var file vectorFile
	if err := json.Unmarshal(stored, &file); err != nil {
		t.Fatal(err)
	}
	field := func(out, b []byte) []byte {
		out = binary.BigEndian.AppendUint32(out, uint32(len(b))) // #nosec G115 -- fixed test inputs of a few KiB.
		return append(out, b...)
	}
	u64 := func(out []byte, v int64) []byte {
		out = binary.BigEndian.AppendUint32(out, 8)
		return binary.BigEndian.AppendUint64(out, uint64(v)) // #nosec G115 -- fixed positive test inputs.
	}
	start := func(label string) []byte { return append([]byte(label), 0) }
	check := func(name string, built []byte, storedHex string) {
		t.Helper()
		if hexOf(built) != storedHex {
			t.Errorf("%s: built by hand\n  %x\nstored\n  %s", name, built, storedHex)
		}
	}
	sum := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

	// Epoch record: version u64, epoch_id id16, created_at u64,
	// seal_not_after u64, open_not_after u64, rule text, genesis_digest
	// text, genesis_list_issued_at u64.
	record := file.Epoch.Record
	epoch := start("trustedrouter-sealed-v1/epoch")
	epoch = u64(epoch, int64(record.Version))
	epoch = field(epoch, record.EpochID[:])
	epoch = u64(epoch, record.CreatedAt)
	epoch = u64(epoch, record.SealNotAfter)
	epoch = u64(epoch, record.OpenNotAfter)
	epoch = field(epoch, []byte(record.Rule))
	epoch = field(epoch, []byte(record.GenesisDigest))
	epoch = u64(epoch, record.GenesisListIssuedAt)
	check("epoch record", epoch, file.Epoch.RecordCanonicalHex)
	check("salt", sum(epoch), file.Epoch.SaltHex)

	// HKDF by hand: Extract is HMAC(salt, seed); one block of Expand is
	// HMAC(prk, label || 0x01).
	hmacOf := func(key, data []byte) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write(data)
		return mac.Sum(nil)
	}
	prk := hmacOf(sum(epoch), mustHex(t, file.Epoch.SeedHex))
	check("prk", prk, file.Epoch.PRKHex)
	for label, storedHex := range map[string]string{
		"trustedrouter-sealed-v1/epoch/hpke-x25519": file.Epoch.ExpandHPKEX25519Hex,
		"trustedrouter-sealed-v1/epoch/hpke-xwing":  file.Epoch.ExpandHPKEXWingHex,
		"trustedrouter-sealed-v1/epoch/dek-wrap":    file.Epoch.ExpandDEKWrapHex,
		"trustedrouter-sealed-v1/epoch/result-sign": file.Epoch.ExpandResultSignHex,
		"trustedrouter-sealed-v1/epoch/record-mac":  file.Epoch.ExpandRecordMACHex,
		"trustedrouter-sealed-v1/epoch/possession":  file.Epoch.ExpandPossessionHex,
	} {
		check(label, hmacOf(prk, append([]byte(label), 0x01)), storedHex)
	}
	// The Ed25519 keys are NewKeyFromSeed of their derived bytes.
	check("result-sign public", ed25519.NewKeyFromSeed(mustHex(t, file.Epoch.ExpandResultSignHex)).Public().(ed25519.PublicKey), file.Epoch.ResultSignPublicHex)
	check("possession public", ed25519.NewKeyFromSeed(mustHex(t, file.Epoch.ExpandPossessionHex)).Public().(ed25519.PublicKey), file.Epoch.PossessionPublicHex)
	check("record MAC", hmacOf(mustHex(t, file.Epoch.ExpandRecordMACHex), mustHex(t, file.Epoch.MessageHex)), file.Epoch.RecordMACHex)
	if !ed25519.Verify(mustHex(t, file.Epoch.ResultSignPublicHex), mustHex(t, file.Epoch.MessageHex), mustHex(t, file.Epoch.ResultSignatureHex)) {
		t.Errorf("the result signature does not verify")
	}

	// Key id: suite text, public key bytes; the first 16 bytes of the
	// SHA-256.
	x25519Public := mustHex(t, file.Epoch.X25519PublicHex)
	kid := field(field(start("trustedrouter-sealed-v1/key-id"), []byte("x25519-hkdf-sha256-aes-256-gcm")), x25519Public)
	check("x25519 key id structure", kid, file.Epoch.X25519KidCanonicalHex)
	check("x25519 key id", sum(kid)[:16], file.Epoch.X25519Kid)
	xwingPublic, err := base64.StdEncoding.DecodeString(file.Epoch.XWingPublicB64)
	if err != nil {
		t.Fatal(err)
	}
	check("xwing key id", sum(field(field(start("trustedrouter-sealed-v1/key-id"), []byte("xwing-hkdf-sha256-aes-256-gcm")), xwingPublic))[:16], file.Epoch.XWingKid)

	// Card binding: boot_id id16, sign_pub bytes, kem_pub bytes.
	signPublic := mustHex(t, file.Card.SignPublicHex)
	kemPublic, err := base64.StdEncoding.DecodeString(file.Card.KEMPublicB64)
	if err != nil {
		t.Fatal(err)
	}
	card := field(field(field(start("trustedrouter-sealed-v1/peer-card"), file.Card.BootID[:]), signPublic), kemPublic)
	check("card", card, file.Card.CanonicalHex)
	check("card binding", sum(card), file.Card.BindingHex)

	// Request hash: request_id id16, created_at u64, boot_id id16, sign_pub
	// bytes, kem_pub bytes, token text, have as a list of id16, the SHA-256
	// of the list document as a hash, the SHA-256 of the list bundle as a
	// hash.
	listDocument, _ := base64.StdEncoding.DecodeString(file.Request.ListDocumentB64)
	listBundle, _ := base64.StdEncoding.DecodeString(file.Request.ListBundleB64)
	request := func(have []EpochID) []byte {
		out := field(start("trustedrouter-sealed-v1/handoff-request"), file.Request.RequestID[:])
		out = u64(out, file.Request.CreatedAt)
		out = field(out, file.Card.BootID[:])
		out = field(out, signPublic)
		out = field(out, kemPublic)
		out = field(out, []byte(file.Request.AttestationText))
		out = binary.BigEndian.AppendUint32(out, uint32(len(have))) // #nosec G115 -- two ids.
		for _, id := range have {
			out = field(out, id[:])
		}
		out = field(out, sum(listDocument))
		return field(out, sum(listBundle))
	}
	check("request", request(file.Request.Have), file.Request.CanonicalHex)
	check("request hash", sum(request(file.Request.Have)), file.Request.HashHex)
	check("request hash with an empty have", sum(request(nil)), file.Request.EmptyHaveHashHex)
	requestHash := mustHex(t, file.Request.HashHex)
	if !ed25519.Verify(signPublic, requestHash, mustHex(t, file.Request.SignatureHex)) {
		t.Errorf("the request signature does not verify over the 32-byte hash")
	}

	// Response info: the request hash, the responder's card binding.
	check("response info", field(field(start("trustedrouter-sealed-v1/handoff-response"), requestHash), sum(card)), file.Response.InfoHex)
	// Response signature input: the request hash, created_at u64, enc
	// bytes, ciphertext bytes.
	signed := field(start("trustedrouter-sealed-v1/handoff-response-sig"), requestHash)
	signed = u64(signed, file.Response.CreatedAt)
	signed = field(signed, mustHex(t, file.Response.EncHex))
	signed = field(signed, mustHex(t, file.Response.CiphertextHex))
	check("response signature input", signed, file.Response.SignatureInputHex)
	if !ed25519.Verify(signPublic, signed, mustHex(t, file.Response.SignatureHex)) {
		t.Errorf("the response signature does not verify")
	}

	// Document binding: the exact document bytes.
	document, err := base64.StdEncoding.DecodeString(file.Document.DocumentB64)
	if err != nil {
		t.Fatal(err)
	}
	check("document binding", sum(field(start("trustedrouter-sealed-v1/sealing-key-document"), document)), file.Document.BindingHex)

	// Possession message: the nonce as 32 raw bytes, boot_id id16, epoch_id
	// id16, time u64.
	nonce := mustHex(t, file.Possession.NonceHex)
	possession := field(field(field(start("trustedrouter-sealed-v1/possession"), nonce), file.Card.BootID[:]), record.EpochID[:])
	possession = u64(possession, file.Possession.Time)
	check("possession message", possession, file.Possession.MessageHex)
	proof := mustHex(t, file.Possession.SignatureHex)
	if !ed25519.Verify(mustHex(t, file.Epoch.PossessionPublicHex), possession, proof) {
		t.Errorf("the possession signature does not verify")
	}
	// Possession answer: the nonce, boot_id id16, time u64, draining u64 (0
	// or 1), then a list whose elements are each the epoch id followed by
	// its signature.
	if len(file.Possession.Answers) != 2 || file.Possession.Answers[0].Draining != 0 || file.Possession.Answers[1].Draining != 1 {
		t.Fatalf("the vectors must hold one answer for each drain state, 0 then 1")
	}
	for _, vector := range file.Possession.Answers {
		answer := field(field(start("trustedrouter-sealed-v1/possession-answer"), nonce), file.Card.BootID[:])
		answer = u64(answer, file.Possession.Time)
		answer = u64(answer, vector.Draining)
		answer = binary.BigEndian.AppendUint32(answer, 1)
		answer = field(answer, append(bytes.Clone(record.EpochID[:]), proof...))
		check("possession answer", answer, vector.InputHex)
		if !ed25519.Verify(signPublic, answer, mustHex(t, vector.SignatureHex)) {
			t.Errorf("the possession answer's signature for draining %d does not verify", vector.Draining)
		}
	}
}
