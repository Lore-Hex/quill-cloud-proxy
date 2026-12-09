package format3

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// byHand builds a canonical structure the long way, straight from the
// appendix's definition and without the package's builder: the label, one
// zero byte, then each field behind its four-byte big-endian length.
func byHand(label string, fields ...[]byte) []byte {
	out := append([]byte(label), 0x00)
	for _, field := range fields {
		n := len(field)
		out = append(out, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		out = append(out, field...)
	}
	return out
}

// eightBytes is an integer as a u64 field's content.
func eightBytes(v uint64) []byte {
	return []byte{byte(v >> 56), byte(v >> 48), byte(v >> 40), byte(v >> 32), byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func TestCanonicalStructuresFollowTheAppendix(t *testing.T) {
	manifestHash := sha256.Sum256([]byte("a manifest"))
	record := []byte(testRecord)
	recordHash := sha256.Sum256(record)

	cases := []struct {
		name string
		got  func() ([]byte, error)
		want []byte
	}{
		{
			"the wrap of a manifest's data key",
			func() ([]byte, error) { return ManifestKeyAAD(testManagedID) },
			byHand("trustedrouter-sealed-v1/batch-manifest-key", []byte(testManagedID)),
		},
		{
			"the wrap of a content data key",
			func() ([]byte, error) { return ContentKeyAAD(testManagedID, testOwner, manifestHash) },
			byHand("trustedrouter-sealed-v1/batch-key", []byte(testManagedID), []byte(testOwner), manifestHash[:]),
		},
		{
			"an artifact's encryption",
			func() ([]byte, error) { return ArtifactAAD(testManagedID, testArtifactName) },
			byHand("trustedrouter-sealed-v1/batch-artifact", []byte(testManagedID), []byte(testArtifactName)),
		},
		{
			"the record MAC",
			func() ([]byte, error) { return RecordMACInput(testRecordName, 1, testEpoch, manifestHash, record) },
			byHand("trustedrouter-sealed-v1/batch-record",
				[]byte(testRecordName), eightBytes(3), eightBytes(1), testEpoch[:], manifestHash[:], record),
		},
		{
			"the side MAC",
			func() ([]byte, error) { return RecordSideMACInput(testRecordName, 1, testEpoch, manifestHash, record) },
			byHand("trustedrouter-sealed-v1/batch-record-side",
				[]byte(testRecordName), eightBytes(1), testEpoch[:], manifestHash[:], recordHash[:]),
		},
	}
	seen := map[string]string{}
	for _, tc := range cases {
		got, err := tc.got()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(got, tc.want) {
			t.Errorf("%s:\n got %x\nwant %x", tc.name, got, tc.want)
		}
		label := string(got[:bytes.IndexByte(got, 0)])
		if other, dup := seen[label]; dup {
			t.Errorf("%s and %s share the label %q", tc.name, other, label)
		}
		seen[label] = tc.name
	}
}

// One structure written out in full, so that the bytes are in the test and
// not only computed by it.
func TestManifestKeyAADLiteral(t *testing.T) {
	const want = "" +
		"7472757374656472 6f757465722d7365 616c65642d76312f 62617463682d6d61 6e69666573742d6b 6579" + // the label
		"00" + // its end
		"00000026" + // 38 bytes follow
		"62617463685f3030 3131323233333434 3535363637373838 3939616162626363 646465656666" // the batch id
	got, err := ManifestKeyAAD(testManagedID)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != strings.ReplaceAll(want, " ", "") {
		t.Errorf("got %x", got)
	}
}

func TestCanonicalFieldsDoNotRunTogether(t *testing.T) {
	// The same bytes split differently between two neighbouring fields give
	// different structures: each field carries its own length.
	var hash [HashSize]byte
	a, err := RecordMACInput("name/a", 1, testEpoch, hash, []byte("bc"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := RecordMACInput("name/ab", 1, testEpoch, hash, []byte("c"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two different records under two different names have one MAC input")
	}
}

func TestCanonicalInputsChangeTheBytes(t *testing.T) {
	hashA := sha256.Sum256([]byte("a"))
	hashB := sha256.Sum256([]byte("b"))
	otherEpoch := testEpoch
	otherEpoch[15] ^= 1
	otherName := strings.Replace(testRecordName, "/active/", "/jobs/", 1)

	base, err := RecordMACInput(testRecordName, 1, testEpoch, hashA, []byte(testRecord))
	if err != nil {
		t.Fatal(err)
	}
	variants := map[string]func() ([]byte, error){
		"another name":   func() ([]byte, error) { return RecordMACInput(otherName, 1, testEpoch, hashA, []byte(testRecord)) },
		"another schema": func() ([]byte, error) { return RecordMACInput(testRecordName, 2, testEpoch, hashA, []byte(testRecord)) },
		"another epoch": func() ([]byte, error) {
			return RecordMACInput(testRecordName, 1, otherEpoch, hashA, []byte(testRecord))
		},
		"another manifest": func() ([]byte, error) { return RecordMACInput(testRecordName, 1, testEpoch, hashB, []byte(testRecord)) },
		"another record": func() ([]byte, error) {
			return RecordMACInput(testRecordName, 1, testEpoch, hashA, []byte(testRecord+" "))
		},
		"the side structure": func() ([]byte, error) {
			return RecordSideMACInput(testRecordName, 1, testEpoch, hashA, []byte(testRecord))
		},
	}
	for name, build := range variants {
		got, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(got, base) {
			t.Errorf("%s gives the same MAC input", name)
		}
	}

	keyBase, err := ContentKeyAAD(testManagedID, testOwner, hashA)
	if err != nil {
		t.Fatal(err)
	}
	keyVariants := map[string]func() ([]byte, error){
		"another batch":    func() ([]byte, error) { return ContentKeyAAD(testPoolID, testOwner, hashA) },
		"another owner":    func() ([]byte, error) { return ContentKeyAAD(testManagedID, testOtherOwner, hashA) },
		"another manifest": func() ([]byte, error) { return ContentKeyAAD(testManagedID, testOwner, hashB) },
		"the manifest key": func() ([]byte, error) { return ManifestKeyAAD(testManagedID) },
	}
	for name, build := range keyVariants {
		got, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(got, keyBase) {
			t.Errorf("%s gives the same additional data for a content key's wrap", name)
		}
	}
}

func TestCanonicalRefusesValuesWithoutAForm(t *testing.T) {
	var hash [HashSize]byte
	badIDs := []string{
		"",
		"batch_",
		"batch_00112233445566778899aabbccddeef", // one digit short
		"batch_00112233445566778899aabbccddeeff0", // one digit long
		"batch_00112233445566778899AABBCCDDEEFF",  // upper case
		"batch_0011223344556677889\x00aabbccddeeff",
		"Batch_00112233445566778899aabbccddeeff",
		"batch_pool_ffeeddccbbaa9988776655443322110",
		"batch_pool_FFEEDDCCBBAA99887766554433221100",
		"pool_ffeeddccbbaa99887766554433221100",
		"batch_00112233445566778899aabbccddeef\u00e9",
	}
	for _, id := range badIDs {
		if _, err := ManifestKeyAAD(id); !errors.Is(err, ErrValue) {
			t.Errorf("ManifestKeyAAD(%q) = %v, want ErrValue", id, err)
		}
		if _, err := ContentKeyAAD(id, testOwner, hash); !errors.Is(err, ErrValue) {
			t.Errorf("ContentKeyAAD(%q) = %v, want ErrValue", id, err)
		}
		if _, err := ArtifactAAD(id, testArtifactName); !errors.Is(err, ErrValue) {
			t.Errorf("ArtifactAAD(%q) = %v, want ErrValue", id, err)
		}
	}
	for _, id := range []string{testManagedID, testPoolID} {
		if _, err := ManifestKeyAAD(id); err != nil {
			t.Errorf("ManifestKeyAAD(%q) = %v", id, err)
		}
	}

	badOwners := []string{
		"",
		testOwner[:63],
		testOwner + "0",
		strings.ToUpper(testOwner),
		"g" + testOwner[1:],
	}
	for _, owner := range badOwners {
		if _, err := ContentKeyAAD(testManagedID, owner, hash); !errors.Is(err, ErrValue) {
			t.Errorf("ContentKeyAAD(owner %q) = %v, want ErrValue", owner, err)
		}
	}

	badNames := []string{
		"",
		strings.Repeat("n", maxNameBytes+1),
		"name\x00",
		"name\n",
		"name\x7f",
		`name"`,
		`name\`,
		"name\u00e9",
	}
	for _, name := range badNames {
		if _, err := ArtifactAAD(testManagedID, name); !errors.Is(err, ErrValue) {
			t.Errorf("ArtifactAAD(name %q) = %v, want ErrValue", name, err)
		}
		if _, err := RecordMACInput(name, 1, testEpoch, hash, []byte("r")); !errors.Is(err, ErrValue) {
			t.Errorf("RecordMACInput(name %q) = %v, want ErrValue", name, err)
		}
		if _, err := RecordSideMACInput(name, 1, testEpoch, hash, []byte("r")); !errors.Is(err, ErrValue) {
			t.Errorf("RecordSideMACInput(name %q) = %v, want ErrValue", name, err)
		}
	}
	if _, err := ArtifactAAD(testManagedID, strings.Repeat("n", maxNameBytes)); err != nil {
		t.Errorf("a name of exactly %d bytes: %v", maxNameBytes, err)
	}

	for _, schema := range []int64{-1, maxInteger + 1} {
		if _, err := RecordMACInput(testRecordName, schema, testEpoch, hash, []byte("r")); !errors.Is(err, ErrValue) {
			t.Errorf("RecordMACInput(schema %d) = %v, want ErrValue", schema, err)
		}
		if _, err := RecordSideMACInput(testRecordName, schema, testEpoch, hash, []byte("r")); !errors.Is(err, ErrValue) {
			t.Errorf("RecordSideMACInput(schema %d) = %v, want ErrValue", schema, err)
		}
	}
	for _, schema := range []int64{0, 1, maxInteger} {
		if _, err := RecordMACInput(testRecordName, schema, testEpoch, hash, []byte("r")); err != nil {
			t.Errorf("RecordMACInput(schema %d) = %v", schema, err)
		}
	}
}

func TestCanonicalBuilderKeepsItsFirstError(t *testing.T) {
	if _, err := newCanonical("label", 0).text("caf\u00e9").u64(-1).encoded(); !errors.Is(err, errCanonicalText) {
		t.Errorf("text that is not ASCII: %v", err)
	}
	if _, err := newCanonical("label", 0).u64(-1).text("caf\u00e9").encoded(); !errors.Is(err, errCanonicalNegative) {
		t.Errorf("a negative integer: %v", err)
	}
	c := newCanonical("label", 0)
	c.length(-1)
	if _, err := c.encoded(); !errors.Is(err, errCanonicalLength) {
		t.Errorf("a length that does not fit: %v", err)
	}
	got, err := newCanonical("label", 0).text("").bytes(nil).encoded()
	if err != nil {
		t.Fatal(err)
	}
	if want := byHand("label", nil, nil); !bytes.Equal(got, want) {
		t.Errorf("empty fields: got %x, want %x", got, want)
	}
}

func TestBatchIDsAndOwners(t *testing.T) {
	if !ValidBatchID(KindManaged, testManagedID) || !ValidBatchID(KindPool, testPoolID) {
		t.Fatal("the two test ids are not of their kinds")
	}
	if ValidBatchID(KindPool, testManagedID) || ValidBatchID(KindManaged, testPoolID) {
		t.Error("an id is of both kinds")
	}
	if ValidBatchID("", testManagedID) || ValidBatchID("other", testManagedID) {
		t.Error("an id is of a kind that does not exist")
	}
	if kind, ok := KindOfBatchID(testManagedID); !ok || kind != KindManaged {
		t.Errorf("KindOfBatchID(managed) = %q, %v", kind, ok)
	}
	if kind, ok := KindOfBatchID(testPoolID); !ok || kind != KindPool {
		t.Errorf("KindOfBatchID(pool) = %q, %v", kind, ok)
	}
	if _, ok := KindOfBatchID("batch_xyz"); ok {
		t.Error("KindOfBatchID accepted an id of no kind")
	}
	if !ValidOwner(testOwner) || ValidOwner(strings.ToUpper(testOwner)) || ValidOwner(testOwner[1:]) {
		t.Error("ValidOwner")
	}

	id, ok := ParseEpochID("000102030405060708090a0b0c0d0e0f")
	if !ok || id != testEpoch || id.String() != "000102030405060708090a0b0c0d0e0f" {
		t.Errorf("ParseEpochID: %v %v", id, ok)
	}
	for _, text := range []string{
		"", "000102030405060708090a0b0c0d0e", "000102030405060708090a0b0c0d0e0f00",
		"000102030405060708090A0B0C0D0E0F", "000102030405060708090a0b0c0d0e0g", " 00102030405060708090a0b0c0d0e0f",
	} {
		if _, ok := ParseEpochID(text); ok {
			t.Errorf("ParseEpochID(%q) accepted", text)
		}
	}
}
