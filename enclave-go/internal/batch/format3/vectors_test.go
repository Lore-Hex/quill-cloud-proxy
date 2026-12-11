package format3

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

// testdata/vectors.json holds fixed vectors for every structure and every
// stored object of the design's Appendix B, from fixed inputs, so that an
// implementation in another language can check itself. The file's first
// version was written by such an implementation, made from the appendix
// alone; this test recomputes all of it. To write the file again after a
// deliberate change of a format:
//
//	go test ./internal/batch/format3 -run TestVectors -update-vectors
var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/vectors.json")

const vectorsPath = "testdata/vectors.json"

type vectorInputs struct {
	Epoch          string `json:"epoch"`
	ManagedBatchID string `json:"managed_batch_id"`
	PoolBatchID    string `json:"pool_batch_id"`
	Owner          string `json:"owner"`
	ContentDEKHex  string `json:"content_dek_hex"`
	NonceHex       string `json:"nonce_hex"`
	WrappedDEKHex  string `json:"wrapped_dek_hex"`
	MACKeyHex      string `json:"mac_key_hex"`
	Plaintext      string `json:"plaintext"`
	ArtifactName   string `json:"artifact_name"`
	RecordName     string `json:"record_name"`
	Record         string `json:"record"`
}

type vectorFile struct {
	Note   string       `json:"note"`
	Inputs vectorInputs `json:"inputs"`
	// The two manifests and their hashes. The managed one is the manifest
	// that the other vectors are beside.
	ManifestManaged       string `json:"manifest_managed"`
	ManifestManagedSHA256 string `json:"manifest_managed_sha256"`
	ManifestPool          string `json:"manifest_pool"`
	ManifestPoolSHA256    string `json:"manifest_pool_sha256"`
	// A Pool order whose finish time was asked for as "instant".
	ManifestPoolInstant       string `json:"manifest_pool_instant"`
	ManifestPoolInstantSHA256 string `json:"manifest_pool_instant_sha256"`
	// The additional data of the two wraps and of the artifact's encryption.
	ManifestKeyAADHex string `json:"manifest_key_aad_hex"`
	ContentKeyAADHex  string `json:"content_key_aad_hex"`
	ArtifactAADHex    string `json:"artifact_aad_hex"`
	// The artifact: the plaintext under the content key and the nonce, and
	// the stored object. The wrapped key is a stand-in: the wrap itself is
	// step 1's operation and has its vector there.
	CiphertextHex string `json:"ciphertext_hex"`
	Artifact      string `json:"artifact"`
	// The record envelope: the MAC's input, the MAC under the test key
	// (HMAC-SHA-256), and the stored object.
	RecordMACInputHex string `json:"record_mac_input_hex"`
	RecordMACHex      string `json:"record_mac_hex"`
	Envelope          string `json:"envelope"`
	// The side MAC of shadow over the same record, name and manifest.
	RecordSideMACInputHex string `json:"record_side_mac_input_hex"`
	RecordSideMACHex      string `json:"record_side_mac_hex"`
	// The side fields of shadow: an artifact's (the epoch's wrap of the
	// data key), the record stored with its field as its last field (that
	// MAC), and a note.
	ArtifactSide   string `json:"artifact_side"`
	RecordWithSide string `json:"record_with_side"`
	NoteNotUsable  string `json:"note_not_usable"`
	// A marker in each phase, and a holder mark.
	MarkerMarked string `json:"marker_marked"`
	MarkerClosed string `json:"marker_closed"`
	HolderMark   string `json:"holder_mark"`
}

const vectorsNote = "Fixed vectors for the byte formats of sealed batches step 2 (design, Appendix B). " +
	"Every value is derived from the inputs in this file; hex is lower case."

func fixedVectorInputs() vectorInputs {
	nonce := testNonce()
	wrapped := testWrapped()
	return vectorInputs{
		Epoch:          testEpoch.String(),
		ManagedBatchID: testManagedID,
		PoolBatchID:    testPoolID,
		Owner:          testOwner,
		ContentDEKHex:  hex.EncodeToString(testDEK()),
		NonceHex:       hex.EncodeToString(nonce[:]),
		WrappedDEKHex:  hex.EncodeToString(wrapped[:]),
		MACKeyHex:      hex.EncodeToString(sequence(0x10, 32)),
		Plaintext:      testPlaintext,
		ArtifactName:   testArtifactName,
		RecordName:     testRecordName,
		Record:         testRecord,
	}
}

func unhex(t *testing.T, text string, size int) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != size {
		t.Fatalf("a vector input is not %d bytes of hex: %q", size, text)
	}
	return raw
}

// computeVectors derives every vector from the inputs with this package's
// functions.
func computeVectors(t *testing.T, in vectorInputs) vectorFile {
	t.Helper()
	epoch, ok := ParseEpochID(in.Epoch)
	if !ok {
		t.Fatalf("the epoch input is not an epoch id: %q", in.Epoch)
	}
	dek := unhex(t, in.ContentDEKHex, DEKSize)
	macKey := unhex(t, in.MACKeyHex, 32)
	var nonce [NonceSize]byte
	copy(nonce[:], unhex(t, in.NonceHex, NonceSize))
	var wrapped [WrappedDEKSize]byte
	copy(wrapped[:], unhex(t, in.WrappedDEKHex, WrappedDEKSize))

	managed := managedManifest()
	managed.BatchID, managed.Owner, managed.Epoch = in.ManagedBatchID, in.Owner, epoch
	pool := poolManifest()
	pool.BatchID, pool.Owner, pool.Epoch = in.PoolBatchID, in.Owner, epoch
	instant := instantManifest()
	instant.BatchID, instant.Owner, instant.Epoch = in.PoolBatchID, in.Owner, epoch
	managedText := mustBytes(t)(managed.Encode())
	poolText := mustBytes(t)(pool.Encode())
	instantText := mustBytes(t)(instant.Encode())
	managedHash := ManifestHash(managedText)
	poolHash := ManifestHash(poolText)
	instantHash := ManifestHash(instantText)

	manifestKeyAAD := mustBytes(t)(ManifestKeyAAD(in.ManagedBatchID))
	contentKeyAAD := mustBytes(t)(ContentKeyAAD(in.ManagedBatchID, in.Owner, managedHash))
	artifactAAD := mustBytes(t)(ArtifactAAD(in.ManagedBatchID, in.ArtifactName))
	ciphertext := mustBytes(t)(EncryptContent(dek, nonce, in.ManagedBatchID, in.ArtifactName, []byte(in.Plaintext)))
	artifact := mustBytes(t)(Artifact{Epoch: epoch, WrappedDEK: wrapped, Nonce: nonce, Ciphertext: ciphertext}.Encode())

	envelope := Envelope{Schema: RecordSchema, Epoch: epoch, Manifest: managedHash, Record: []byte(in.Record)}
	macInput := mustBytes(t)(envelope.MACInput(in.RecordName))
	mac := hmac.New(sha256.New, macKey)
	mac.Write(macInput)
	copy(envelope.MAC[:], mac.Sum(nil))
	envelopeText := mustBytes(t)(envelope.Encode())

	sideInput := mustBytes(t)(RecordSideMACInput(in.RecordName, RecordSchema, epoch, managedHash, []byte(in.Record)))
	sideMAC := hmac.New(sha256.New, macKey)
	sideMAC.Write(sideInput)
	var sideSum [MACSize]byte
	copy(sideSum[:], sideMAC.Sum(nil))
	recordSide := mustBytes(t)(RecordSideField(epoch, RecordSchema, managedHash, sideSum))
	recordWithSide := mustBytes(t)(WithSide([]byte(in.Record), recordSide))

	marked := markedMarker()
	marked.BatchID, marked.Owner, marked.Epoch = in.ManagedBatchID, in.Owner, epoch
	closed := closedMarker()
	closed.BatchID, closed.Owner, closed.Epoch = in.PoolBatchID, in.Owner, epoch

	return vectorFile{
		Note:                      vectorsNote,
		Inputs:                    in,
		ManifestManaged:           string(managedText),
		ManifestManagedSHA256:     hex.EncodeToString(managedHash[:]),
		ManifestPool:              string(poolText),
		ManifestPoolSHA256:        hex.EncodeToString(poolHash[:]),
		ManifestPoolInstant:       string(instantText),
		ManifestPoolInstantSHA256: hex.EncodeToString(instantHash[:]),
		ManifestKeyAADHex:         hex.EncodeToString(manifestKeyAAD),
		ContentKeyAADHex:          hex.EncodeToString(contentKeyAAD),
		ArtifactAADHex:            hex.EncodeToString(artifactAAD),
		CiphertextHex:             hex.EncodeToString(ciphertext),
		Artifact:                  string(artifact),
		RecordMACInputHex:         hex.EncodeToString(macInput),
		RecordMACHex:              hex.EncodeToString(envelope.MAC[:]),
		Envelope:                  string(envelopeText),
		RecordSideMACInputHex:     hex.EncodeToString(sideInput),
		RecordSideMACHex:          hex.EncodeToString(sideSum[:]),
		ArtifactSide:              string(ArtifactSideField(epoch, wrapped)),
		RecordWithSide:            string(recordWithSide),
		NoteNotUsable:             string(mustBytes(t)(NoteSideField(NoteNotUsable))),
		MarkerMarked:              string(mustBytes(t)(marked.Encode())),
		MarkerClosed:              string(mustBytes(t)(closed.Encode())),
		HolderMark:                string(HolderMark()),
	}
}

func encodeVectors(t *testing.T, v vectorFile) []byte {
	t.Helper()
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(v); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestVectors(t *testing.T) {
	if *updateVectors {
		if err := os.WriteFile(vectorsPath, encodeVectors(t, computeVectors(t, fixedVectorInputs())), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stored, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	decoder := json.NewDecoder(bytes.NewReader(stored))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		t.Fatalf("%s: %v", vectorsPath, err)
	}
	if file.Inputs != fixedVectorInputs() {
		t.Errorf("the inputs in %s are not the fixed inputs of this test", vectorsPath)
	}

	// Everything in the file follows from its own inputs.
	computed := computeVectors(t, file.Inputs)
	if computed != file {
		got := encodeVectors(t, computed)
		t.Errorf("the vectors computed from the file's inputs are not the file's:\n%s", got)
	}
	// And the file is exactly what this test would write, byte for byte.
	if want := encodeVectors(t, computed); !bytes.Equal(stored, want) {
		t.Errorf("%s is not in the form this test writes", vectorsPath)
	}

	// Each stored object in the file reads back as what it was made from.
	epoch, _ := ParseEpochID(file.Inputs.Epoch)
	artifact, err := ParseArtifact([]byte(file.Artifact))
	if err != nil {
		t.Fatalf("the artifact vector: %v", err)
	}
	if artifact.Epoch != epoch || hex.EncodeToString(artifact.WrappedDEK[:]) != file.Inputs.WrappedDEKHex ||
		hex.EncodeToString(artifact.Nonce[:]) != file.Inputs.NonceHex ||
		hex.EncodeToString(artifact.Ciphertext) != file.CiphertextHex {
		t.Error("the artifact vector does not read back as its parts")
	}
	plaintext, err := DecryptContent(unhex(t, file.Inputs.ContentDEKHex, DEKSize), artifact.Nonce,
		file.Inputs.ManagedBatchID, file.Inputs.ArtifactName, artifact.Ciphertext)
	if err != nil || string(plaintext) != file.Inputs.Plaintext {
		t.Errorf("the artifact vector opens as %q, %v", plaintext, err)
	}

	envelope, ok := ParseEnvelope([]byte(file.Envelope))
	if !ok {
		t.Fatal("the envelope vector is not an envelope")
	}
	if envelope.Schema != RecordSchema || envelope.Epoch != epoch || string(envelope.Record) != file.Inputs.Record ||
		hex.EncodeToString(envelope.Manifest[:]) != file.ManifestManagedSHA256 ||
		hex.EncodeToString(envelope.MAC[:]) != file.RecordMACHex {
		t.Error("the envelope vector does not read back as its parts")
	}
	macInput := mustBytes(t)(envelope.MACInput(file.Inputs.RecordName))
	mac := hmac.New(sha256.New, unhex(t, file.Inputs.MACKeyHex, 32))
	mac.Write(macInput)
	if !hmac.Equal(mac.Sum(nil), envelope.MAC[:]) {
		t.Error("the envelope vector's MAC does not verify under the test key and its own name")
	}

	// The side fields read back as what they were made from, and the
	// record's side MAC verifies over the stored bytes without the field.
	without, side := CutSide([]byte(file.RecordWithSide), true)
	if side.Kind != SideRecord || side.Epoch != epoch || side.Schema != RecordSchema ||
		hex.EncodeToString(side.Manifest[:]) != file.ManifestManagedSHA256 ||
		hex.EncodeToString(side.MAC[:]) != file.RecordSideMACHex || string(without) != file.Inputs.Record {
		t.Errorf("the record's side vector reads back as %+v", side)
	}
	sideInput := mustBytes(t)(RecordSideMACInput(file.Inputs.RecordName, side.Schema, side.Epoch, side.Manifest, without))
	sideMAC := hmac.New(sha256.New, unhex(t, file.Inputs.MACKeyHex, 32))
	sideMAC.Write(sideInput)
	if !hmac.Equal(sideMAC.Sum(nil), side.MAC[:]) {
		t.Error("the record's side MAC does not verify over the stored bytes without the field")
	}
	artifactObject := mustBytes(t)(WithSide([]byte(file.Inputs.Record), []byte(file.ArtifactSide)))
	if _, side := CutSide(artifactObject, false); side.Kind != SideArtifact || side.Epoch != epoch ||
		hex.EncodeToString(side.WrappedDEK[:]) != file.Inputs.WrappedDEKHex {
		t.Errorf("the artifact's side vector reads back as %+v", side)
	}
	noteObject := mustBytes(t)(WithSide([]byte(file.Inputs.Record), []byte(file.NoteNotUsable)))
	if _, side := CutSide(noteObject, true); side.Kind != SideNote || side.Note != NoteNotUsable {
		t.Errorf("the note vector reads back as %+v", side)
	}

	for name, text := range map[string]string{"managed": file.ManifestManaged, "pool": file.ManifestPool} {
		manifest, err := ParseManifest([]byte(text))
		if err != nil {
			t.Fatalf("the %s manifest vector: %v", name, err)
		}
		if manifest.Kind != name || manifest.Owner != file.Inputs.Owner || manifest.Epoch != epoch {
			t.Errorf("the %s manifest vector reads back as %+v", name, manifest)
		}
	}
	instant, err := ParseManifest([]byte(file.ManifestPoolInstant))
	if err != nil {
		t.Fatalf("the instant manifest vector: %v", err)
	}
	if terms := instant.Pool; terms == nil || !terms.Instant || terms.FinishWithin != "60s" || terms.LifetimeSeconds != 60 {
		t.Errorf("the instant manifest vector reads back as %+v", instant.Pool)
	}
	for name, text := range map[string]string{PhaseMarked: file.MarkerMarked, PhaseClosed: file.MarkerClosed} {
		marker, err := ParseMarker([]byte(text))
		if err != nil {
			t.Fatalf("the %s marker vector: %v", name, err)
		}
		if marker.Phase != name || marker.Owner != file.Inputs.Owner || marker.Epoch != epoch {
			t.Errorf("the %s marker vector reads back as %+v", name, marker)
		}
	}

	// The texts written out in the other tests are these vectors.
	if file.ManifestManaged != managedManifestText || file.ManifestPool != poolManifestText ||
		file.ManifestPoolInstant != instantManifestText ||
		file.MarkerMarked != markedMarkerText || file.MarkerClosed != closedMarkerText {
		t.Error("the manifests and markers written out in the tests are not those of the vectors")
	}
}
