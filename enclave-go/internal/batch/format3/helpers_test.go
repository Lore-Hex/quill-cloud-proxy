package format3

import (
	"bytes"
	"testing"
)

// Fixed values that the tests share. They are the inputs of
// testdata/vectors.json.
const (
	testManagedID    = "batch_00112233445566778899aabbccddeeff"
	testPoolID       = "batch_pool_ffeeddccbbaa99887766554433221100"
	testOwner        = "5f6466209de59eb7cd7a4b56b6eee8aa7e9104c88a797d6a0d9710dcccb397de"
	testOtherOwner   = "00000000000000000000000000000000000000000000000000000000000000ff"
	testArtifactName = "trustedrouter-batches/v1/artifacts/" + testManagedID + "/items/00000001.enc"
	testRecordName   = "trustedrouter-batches/v1/active/" + testManagedID + ".json"
	testRecord       = `{"id":"` + testManagedID + `","status":"validating"}`
	testPlaintext    = `{"result":"ok"}`
)

var testEpoch = EpochID{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}

// sequence returns n bytes counting up from first.
func sequence(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

func testDEK() []byte { return sequence(0x40, DEKSize) }

func testNonce() [NonceSize]byte {
	var nonce [NonceSize]byte
	copy(nonce[:], sequence(0xa0, NonceSize))
	return nonce
}

func testWrapped() [WrappedDEKSize]byte {
	var wrapped [WrappedDEKSize]byte
	copy(wrapped[:], sequence(0xc0, WrappedDEKSize))
	return wrapped
}

func managedManifest() Manifest {
	return Manifest{
		BatchID:       testManagedID,
		Kind:          KindManaged,
		Owner:         testOwner,
		Endpoint:      "/v1/chat/completions",
		Model:         "openai/gpt-4o-mini",
		Count:         2,
		CreatedAt:     1800000000,
		DeadlineBound: 1800086400,
		Epoch:         testEpoch,
	}
}

func poolManifest() Manifest {
	return Manifest{
		BatchID:       testPoolID,
		Kind:          KindPool,
		Owner:         testOwner,
		Endpoint:      "/v1/responses",
		Model:         "trustedrouter/efficient",
		Count:         3,
		CreatedAt:     1800000000,
		DeadlineBound: 1800608400,
		Epoch:         testEpoch,
		Pool: &PoolTerms{
			OrderID:         "pool_ffeeddccbbaa99887766554433221100",
			Grade:           "efficient",
			LimitBPS:        2500,
			LifetimeSeconds: 604800,
			OnDeadline:      "spot",
			MinPrivacy:      "confidential",
			MaxPrice:        "25%",
			FinishWithin:    "7d",
		},
	}
}

// instantManifest is the manifest of a Pool order whose finish time was
// asked for as "instant": it is stored as 60 seconds with instant true, as
// the order's record has it.
func instantManifest() Manifest {
	m := poolManifest()
	m.Pool.LifetimeSeconds = 60
	m.Pool.FinishWithin = "60s"
	m.Pool.Instant = true
	m.DeadlineBound = m.CreatedAt + 60 + poolDeadlineMarginSeconds
	return m
}

func testArtifact(t *testing.T) Artifact {
	t.Helper()
	ciphertext, err := EncryptContent(testDEK(), testNonce(), testManagedID, testArtifactName, []byte(testPlaintext))
	if err != nil {
		t.Fatal(err)
	}
	return Artifact{Epoch: testEpoch, WrappedDEK: testWrapped(), Nonce: testNonce(), Ciphertext: ciphertext}
}

func testEnvelope(t *testing.T) Envelope {
	t.Helper()
	manifest, err := managedManifest().Encode()
	if err != nil {
		t.Fatal(err)
	}
	var mac [MACSize]byte
	copy(mac[:], sequence(0x80, MACSize))
	return Envelope{
		Schema:   RecordSchema,
		Epoch:    testEpoch,
		Manifest: ManifestHash(manifest),
		Record:   []byte(testRecord),
		MAC:      mac,
	}
}

func markedMarker() Marker {
	return Marker{BatchID: testManagedID, Epoch: testEpoch, Owner: testOwner, Phase: PhaseMarked, At: 1800000100}
}

func closedMarker() Marker {
	return Marker{
		BatchID: testPoolID, Epoch: testEpoch, Owner: testOwner,
		Phase: PhaseClosed, At: 1800000200, Released: ReleasedPart,
	}
}

// backslashU starts a JSON escape. It is put together here so that no test
// file holds such an escape itself.
const backslashU = "\\" + "u"

// mustBytes(t)(x.Encode()) is the bytes, or the end of the test.
func mustBytes(t *testing.T) func([]byte, error) []byte {
	return func(encoded []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
}

// swap returns s with exactly one occurrence of old replaced by new. A test
// that builds a wrong spelling this way fails if the text it meant to change
// is not there, or is there twice.
func swap(t *testing.T, s []byte, old, replacement string) []byte {
	t.Helper()
	if n := bytes.Count(s, []byte(old)); n != 1 {
		t.Fatalf("%q occurs %d times, want once", old, n)
	}
	return bytes.Replace(s, []byte(old), []byte(replacement), 1)
}
