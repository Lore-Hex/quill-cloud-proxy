package custody

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// readDocument is what a reader of the document sees. It is the standard
// decoder on purpose: readers of the document ignore fields they do not know.
type readDocument struct {
	V           int   `json:"v"`
	AsOf        int64 `json:"as_of"`
	CustodyList struct {
		IssuedAt int64  `json:"issued_at"`
		SHA256   string `json:"sha256"`
	} `json:"custody_list"`
	Epochs []struct {
		EpochID             string `json:"epoch_id"`
		CreatedAt           int64  `json:"created_at"`
		SealNotAfter        int64  `json:"seal_not_after"`
		OpenNotAfter        int64  `json:"open_not_after"`
		Rule                string `json:"rule"`
		GenesisDigest       string `json:"genesis_digest"`
		GenesisListIssuedAt int64  `json:"genesis_list_issued_at"`
		Keys                []struct {
			KeyID     string `json:"key_id"`
			Suite     string `json:"suite"`
			PublicKey []byte `json:"public_key"`
		} `json:"keys"`
		ResultSigningKey readSigner `json:"result_signing_key"`
		PossessionKey    readSigner `json:"possession_key"`
		Preferred        bool       `json:"preferred"`
	} `json:"epochs"`
	Pending  []readCompact `json:"pending"`
	OpenOnly []readCompact `json:"open_only"`
}

type readSigner struct {
	Alg       string `json:"alg"`
	PublicKey []byte `json:"public_key"`
}

type readCompact struct {
	EpochID       string     `json:"epoch_id"`
	OpenNotAfter  int64      `json:"open_not_after"`
	PossessionKey readSigner `json:"possession_key"`
}

// keyOrder returns the keys of the JSON object at the start of data, in
// order.
func keyOrder(t *testing.T, data []byte) []string {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		t.Fatalf("keyOrder: not an object")
	}
	var keys []string
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, token.(string))
		var skip json.RawMessage
		if err := decoder.Decode(&skip); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

func TestBuildDocument(t *testing.T) {
	fleet, a := soloInstance(t)
	// One epoch past its seal window, one advertised, one pending.
	old := a.mustCreate()
	fleet.clock.Set(old.SealNotAfter)
	advertised := a.mustCreate()
	fleet.clock.Advance(30 * minute)
	pending := a.mustCreate()
	list, _, err := a.lists.Accepted()
	if err != nil {
		t.Fatal(err)
	}

	document, err := BuildDocument(a.keyring, a.lists)
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	var read readDocument
	if err := json.Unmarshal(document, &read); err != nil {
		t.Fatalf("the document does not parse: %v", err)
	}
	sum := list.SHA256()
	if read.V != 1 || read.AsOf != fleet.clock.Unix() || read.CustodyList.IssuedAt != list.IssuedAt() || read.CustodyList.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("document head: %+v", read)
	}
	if len(read.Epochs) != 1 || len(read.Pending) != 1 || len(read.OpenOnly) != 1 {
		t.Fatalf("epochs %d, pending %d, open_only %d; want one each", len(read.Epochs), len(read.Pending), len(read.OpenOnly))
	}

	public := map[EpochID]EpochPublic{}
	for _, epoch := range a.keyring.Public() {
		public[epoch.Record.EpochID] = epoch
	}
	full := read.Epochs[0]
	want := public[advertised.EpochID]
	if full.EpochID != advertised.EpochID.String() || full.CreatedAt != advertised.CreatedAt || full.SealNotAfter != advertised.SealNotAfter ||
		full.OpenNotAfter != advertised.OpenNotAfter || full.Rule != RuleReleaseListV1 || full.GenesisDigest != testDigest("a") ||
		full.GenesisListIssuedAt != advertised.GenesisListIssuedAt || !full.Preferred {
		t.Fatalf("the advertised epoch: %+v", full)
	}
	if len(full.Keys) != 2 ||
		full.Keys[0].Suite != SuiteX25519 || full.Keys[0].KeyID != want.Keys[0].KeyID || !bytes.Equal(full.Keys[0].PublicKey, want.Keys[0].PublicKey) ||
		full.Keys[1].Suite != SuiteXWing || full.Keys[1].KeyID != want.Keys[1].KeyID || !bytes.Equal(full.Keys[1].PublicKey, want.Keys[1].PublicKey) {
		t.Fatalf("the advertised epoch's keys do not match the keyring")
	}
	if len(full.Keys[0].PublicKey) != 32 || len(full.Keys[1].PublicKey) != 1216 {
		t.Fatalf("public key sizes %d and %d", len(full.Keys[0].PublicKey), len(full.Keys[1].PublicKey))
	}
	if full.ResultSigningKey.Alg != "Ed25519" || !bytes.Equal(full.ResultSigningKey.PublicKey, want.ResultSigningKey) ||
		full.PossessionKey.Alg != "Ed25519" || !bytes.Equal(full.PossessionKey.PublicKey, want.PossessionKey) {
		t.Fatalf("the advertised epoch's signing keys do not match the keyring")
	}
	if got := read.Pending[0]; got.EpochID != pending.EpochID.String() || got.OpenNotAfter != pending.OpenNotAfter ||
		got.PossessionKey.Alg != "Ed25519" || !bytes.Equal(got.PossessionKey.PublicKey, public[pending.EpochID].PossessionKey) {
		t.Fatalf("the pending epoch: %+v", got)
	}
	if got := read.OpenOnly[0]; got.EpochID != old.EpochID.String() || got.OpenNotAfter != old.OpenNotAfter ||
		!bytes.Equal(got.PossessionKey.PublicKey, public[old.EpochID].PossessionKey) {
		t.Fatalf("the open-only epoch: %+v", got)
	}

	// Nothing private is in it, and a pending epoch's sealing keys are not
	// offered.
	for _, held := range a.keyring.epochs {
		assertNoLeak(t, "the document", string(document), bytes.Clone(held.seed.box().material[:]), bytes.Clone(held.keys.secret().recordMAC))
	}
	for _, key := range public[pending.EpochID].Keys {
		if strings.Contains(string(document), key.KeyID) {
			t.Fatalf("the document offers a sealing key of a pending epoch")
		}
	}

	// Field names and order are the design's.
	if got, want := keyOrder(t, document), []string{"v", "as_of", "custody_list", "epochs", "pending", "open_only"}; !slices.Equal(got, want) {
		t.Fatalf("document keys %v, want %v", got, want)
	}
	var raw struct {
		CustodyList json.RawMessage   `json:"custody_list"`
		Epochs      []json.RawMessage `json:"epochs"`
		Pending     []json.RawMessage `json:"pending"`
	}
	if err := json.Unmarshal(document, &raw); err != nil {
		t.Fatal(err)
	}
	if got, want := keyOrder(t, raw.CustodyList), []string{"issued_at", "sha256"}; !slices.Equal(got, want) {
		t.Fatalf("custody_list keys %v, want %v", got, want)
	}
	wantEpochKeys := []string{"epoch_id", "created_at", "seal_not_after", "open_not_after", "rule", "genesis_digest",
		"genesis_list_issued_at", "keys", "result_signing_key", "possession_key", "preferred"}
	if got := keyOrder(t, raw.Epochs[0]); !slices.Equal(got, wantEpochKeys) {
		t.Fatalf("epoch keys %v, want %v", got, wantEpochKeys)
	}
	if got, want := keyOrder(t, raw.Pending[0]), []string{"epoch_id", "open_not_after", "possession_key"}; !slices.Equal(got, want) {
		t.Fatalf("pending keys %v, want %v", got, want)
	}

	// The same state gives the same bytes.
	again, err := BuildDocument(a.keyring, a.lists)
	if err != nil || !bytes.Equal(again, document) {
		t.Fatalf("two documents of one state differ")
	}
}

func TestBuildDocumentSortsAndMarksOnePreferred(t *testing.T) {
	fleet, a := soloInstance(t)
	var made []EpochRecord
	for range 3 {
		made = append(made, a.mustCreate())
		made = append(made, a.mustCreate())
		fleet.clock.Advance(minute)
	}
	fleet.clock.Advance(30 * minute)
	document, err := BuildDocument(a.keyring, a.lists)
	if err != nil {
		t.Fatal(err)
	}
	var read readDocument
	if err := json.Unmarshal(document, &read); err != nil {
		t.Fatal(err)
	}
	if len(read.Epochs) != len(made) {
		t.Fatalf("%d epochs in the document, want %d", len(read.Epochs), len(made))
	}
	slices.SortFunc(made, compareRecords)
	preferred := 0
	for i, epoch := range read.Epochs {
		if epoch.EpochID != made[i].EpochID.String() {
			t.Fatalf("epochs are not sorted by created_at and then id")
		}
		if epoch.Preferred {
			preferred++
			// The newest, and of the two made in that second the lower id.
			if epoch.EpochID != made[len(made)-2].EpochID.String() {
				t.Fatalf("the preferred epoch is %s, want %s", epoch.EpochID, made[len(made)-2].EpochID)
			}
		}
	}
	if preferred != 1 {
		t.Fatalf("%d epochs are marked preferred", preferred)
	}
	if id, ok := preferredID(a); !ok || id != made[len(made)-2].EpochID {
		t.Fatalf("Preferred disagrees with the document")
	}
}

func TestBuildDocumentWritesEmptyArrays(t *testing.T) {
	_, a := soloInstance(t)
	a.mustCreate()
	document, err := BuildDocument(a.keyring, a.lists)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(document, []byte(`"epochs":[],"pending":[{`)) || !bytes.HasSuffix(document, []byte(`"open_only":[]}`)) {
		t.Fatalf("an empty array is not written as []: %s", document)
	}
}

func TestBuildDocumentNeedsSomethingToPublish(t *testing.T) {
	fleet, a := soloInstance(t)
	if document, err := BuildDocument(a.keyring, a.lists); document != nil || !errors.Is(err, ErrNothingToPublish) {
		t.Fatalf("without an epoch: err = %v, want ErrNothingToPublish", err)
	}
	record := a.mustCreate()
	if _, err := BuildDocument(a.keyring, a.lists); err != nil {
		t.Fatalf("with an epoch: %v", err)
	}
	if _, err := BuildDocument(nil, a.lists); err == nil {
		t.Errorf("a document was built without a keyring")
	}
	if _, err := BuildDocument(a.keyring, nil); err == nil {
		t.Errorf("a document was built without a list state")
	}
	// Another instance's list state, with an accepted list of its own, is
	// not this keyring's.
	list, bundle, err := a.lists.Accepted()
	if err != nil {
		t.Fatal(err)
	}
	listed := fleet.startWith("listed", testDigest("a"), "us-central1-a", list.Document(), bundle)
	if _, err := BuildDocument(a.keyring, listed.lists); err == nil {
		t.Errorf("a document was built from a keyring and another instance's list state")
	}
	other := fleet.start("other", testDigest("a"), "us-central1-a")
	// An epoch with no accepted list behind it cannot come about through
	// Create or a hand-off; if it did, there is still nothing to publish.
	holdDirectly(t, other, recordAt(fleet.clock.Unix(), 0x01), seedBytes(1))
	if document, err := BuildDocument(other.keyring, other.lists); document != nil || !errors.Is(err, ErrNothingToPublish) {
		t.Fatalf("without a list: err = %v, want ErrNothingToPublish", err)
	}
	// At the epoch's deadline there is nothing to publish again.
	fleet.clock.Set(record.OpenNotAfter)
	if document, err := BuildDocument(a.keyring, a.lists); document != nil || !errors.Is(err, ErrNothingToPublish) {
		t.Fatalf("at open_not_after: err = %v, want ErrNothingToPublish", err)
	}
}

func TestBuildDocumentNamesAnExpiredListTruthfully(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	list, _, err := a.lists.Accepted()
	if err != nil {
		t.Fatal(err)
	}
	fleet.clock.Set(list.ExpiresAt() + 1)
	if _, _, err := a.lists.Accepted(); RefusalReason(err) != ReasonListExpired {
		t.Fatalf("setup: the list should have expired")
	}
	document, err := BuildDocument(a.keyring, a.lists)
	if err != nil {
		t.Fatalf("BuildDocument with an expired list: %v", err)
	}
	var read readDocument
	if err := json.Unmarshal(document, &read); err != nil {
		t.Fatal(err)
	}
	if read.CustodyList.IssuedAt != list.IssuedAt() || len(read.OpenOnly) != 1 || read.OpenOnly[0].EpochID != record.EpochID.String() {
		t.Fatalf("the document with an expired list: %+v", read)
	}
}

func TestBuildDocumentUsesAClockThatDoesNotGoBack(t *testing.T) {
	fleet, a := soloInstance(t)
	record := a.mustCreate()
	fleet.clock.Set(record.SealNotAfter)
	if !a.keyring.NeedsEpoch() {
		t.Fatalf("setup: the seal window should have ended")
	}
	// The platform clock steps back into the seal window.
	fleet.clock.Set(record.CreatedAt + 3600)
	document, err := BuildDocument(a.keyring, a.lists)
	if err != nil {
		t.Fatal(err)
	}
	var read readDocument
	if err := json.Unmarshal(document, &read); err != nil {
		t.Fatal(err)
	}
	if read.AsOf != record.SealNotAfter || len(read.Epochs) != 0 || len(read.Pending) != 0 || len(read.OpenOnly) != 1 {
		t.Fatalf("after the clock stepped back the document is as of %d with %d sealable epochs", read.AsOf, len(read.Epochs)+len(read.Pending))
	}
}

func TestDocumentBinding(t *testing.T) {
	_, a := soloInstance(t)
	a.mustCreate()
	document, err := BuildDocument(a.keyring, a.lists)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := DocumentBinding(document)
	if err != nil {
		t.Fatalf("DocumentBinding: %v", err)
	}
	// SHA-256 over the label, a zero byte, the length and the exact bytes.
	manual := []byte("trustedrouter-sealed-v1/sealing-key-document\x00")
	manual = binary.BigEndian.AppendUint32(manual, uint32(len(document))) // #nosec G115 -- a test document of a few KiB.
	manual = append(manual, document...)
	if binding != sha256.Sum256(manual) {
		t.Fatalf("the binding is not the SHA-256 of the canonical structure")
	}
	// A changed, added or removed byte anywhere changes it.
	for i := range document {
		changed := bytes.Clone(document)
		changed[i] ^= 0x01
		other, err := DocumentBinding(changed)
		if err != nil || other == binding {
			t.Fatalf("changing byte %d left the binding unchanged", i)
		}
	}
	for _, changed := range [][]byte{append(bytes.Clone(document), ' '), document[:len(document)-1], append([]byte(" "), document...)} {
		if other, err := DocumentBinding(changed); err != nil || other == binding {
			t.Fatalf("a document of another length has the same binding")
		}
	}

	if _, err := DocumentBinding(nil); err == nil {
		t.Errorf("an empty document has a binding")
	}
	if _, err := DocumentBinding(make([]byte, maxDocumentBytes+1)); err == nil {
		t.Errorf("a document over 1 MiB has a binding")
	}
	if _, err := DocumentBinding(make([]byte, maxDocumentBytes)); err != nil {
		t.Errorf("a document of exactly 1 MiB has no binding: %v", err)
	}
}

func TestSealingKeyEnvelope(t *testing.T) {
	fleet, a := soloInstance(t)
	a.mustCreate()
	document, err := BuildDocument(a.keyring, a.lists)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := DocumentBinding(document)
	if err != nil {
		t.Fatal(err)
	}
	token := fleet.launcher.mint(AudienceSealingKey, a.digest, a.zone, "vm-a", binding)
	envelope, err := SealingKeyEnvelope(document, token)
	if err != nil {
		t.Fatalf("SealingKeyEnvelope: %v", err)
	}
	want := `{"document":"` + base64.StdEncoding.EncodeToString(document) + `","att":"` + string(token) + `","att_kind":"gcp-cs-jwt"}`
	if string(envelope) != want {
		t.Fatalf("envelope\n got %s\nwant %s", envelope, want)
	}
	// What a client does with it: the token's single nonce is the binding of
	// the document bytes it received.
	var read struct {
		Document []byte `json:"document"`
		Att      string `json:"att"`
		AttKind  string `json:"att_kind"`
	}
	if err := json.Unmarshal(envelope, &read); err != nil {
		t.Fatal(err)
	}
	evidence, err := fleet.launcher.VerifyToken(t.Context(), []byte(read.Att), AudienceSealingKey)
	if err != nil {
		t.Fatal(err)
	}
	received, err := DocumentBinding(read.Document)
	if err != nil || evidence.Nonce != received {
		t.Fatalf("the token is not bound to the document in the envelope")
	}
	// A token for the peer audience is not a token for this one.
	if _, err := fleet.launcher.VerifyToken(t.Context(), a.token(), AudienceSealingKey); err == nil {
		t.Fatalf("a peer token verified for the sealing-key audience")
	}

	// There is no document without its token, and no token without a
	// document.
	for name, bad := range map[string][]byte{
		"no token":               nil,
		"an empty token":         {},
		"a token with a quote":   []byte(`a"b`),
		"a token with a space":   []byte("a b"),
		"a token over its limit": bytes.Repeat([]byte("a"), maxTokenBytes+1),
	} {
		if out, err := SealingKeyEnvelope(document, bad); out != nil || !errors.Is(err, errTokenText) {
			t.Errorf("%s: an envelope was made: %v", name, err)
		}
	}
	if out, err := SealingKeyEnvelope(nil, token); out != nil || err == nil {
		t.Errorf("an envelope was made without a document")
	}
	if out, err := SealingKeyEnvelope(make([]byte, maxDocumentBytes+1), token); out != nil || err == nil {
		t.Errorf("an envelope was made with a document over 1 MiB")
	}
	if _, err := SealingKeyEnvelope(make([]byte, maxDocumentBytes), token); err != nil {
		t.Errorf("an envelope with a document of exactly 1 MiB: %v", err)
	}
}
