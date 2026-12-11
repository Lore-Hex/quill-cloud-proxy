package format3

import (
	"bytes"
	"errors"
	"testing"
)

// The side fields of shadow: each written in one spelling as an object's
// last field, read back from the stored bytes, and the bytes "without the
// field" exactly the object as it was before the field was added.

const sideTestObject = `{"v":0}`

func testSideMAC() [MACSize]byte {
	var mac [MACSize]byte
	copy(mac[:], sequence(0x80, MACSize))
	return mac
}

func testSideHash() [HashSize]byte {
	var hash [HashSize]byte
	copy(hash[:], sequence(0x20, HashSize))
	return hash
}

func TestSideFieldsAreWrittenInOneSpellingAsTheLastField(t *testing.T) {
	record := mustBytes(t)(RecordSideField(testEpoch, RecordSchema, testSideHash(), testSideMAC()))
	note := mustBytes(t)(NoteSideField(NoteNotUsable))
	artifact := ArtifactSideField(testEpoch, testWrapped())
	want := map[string]string{
		string(record): `{"epoch":"000102030405060708090a0b0c0d0e0f","schema":1,` +
			`"manifest":"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",` +
			`"mac":"gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8="}`,
		string(note): `{"none":"not_usable"}`,
		string(artifact): `{"epoch":"000102030405060708090a0b0c0d0e0f",` +
			`"wrapped_dek":"wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7"}`,
	}
	for got, spelled := range want {
		if got != spelled {
			t.Errorf("field\n got %s\nwant %s", got, spelled)
		}
	}
	stored := mustBytes(t)(WithSide([]byte(testRecord), record))
	if string(stored) != testRecord[:len(testRecord)-1]+`,"side":`+string(record)+`}` {
		t.Fatalf("stored %s", stored)
	}
	if !bytes.HasPrefix(stored, []byte(testRecord[:len(testRecord)-1])) || stored[len(stored)-1] != '}' {
		t.Fatal("the object is not a prefix of the stored bytes")
	}
}

func TestCutSideReadsEachKindAndGivesTheBytesWithoutIt(t *testing.T) {
	record := mustBytes(t)(RecordSideField(testEpoch, RecordSchema, testSideHash(), testSideMAC()))
	cases := []struct {
		name   string
		field  []byte
		record bool
		want   Side
	}{
		{"a record field", record, true, Side{Kind: SideRecord, Epoch: testEpoch, Schema: RecordSchema, Manifest: testSideHash(), MAC: testSideMAC()}},
		{"an artifact field", ArtifactSideField(testEpoch, testWrapped()), false, Side{Kind: SideArtifact, Epoch: testEpoch, WrappedDEK: testWrapped()}},
		{"a note in a record", mustBytes(t)(NoteSideField(NoteNoEpoch)), true, Side{Kind: SideNote, Note: NoteNoEpoch}},
		{"a note in an artifact", mustBytes(t)(NoteSideField(NoteNoManifest)), false, Side{Kind: SideNote, Note: NoteNoManifest}},
		{"a record field of another schema", []byte(`{"epoch":"000102030405060708090a0b0c0d0e0f","schema":2,"anything":["else"]}`), true, Side{Kind: SideOtherSchema, Epoch: testEpoch, Schema: 2}},
	}
	for _, tc := range cases {
		stored := mustBytes(t)(WithSide([]byte(testRecord), tc.field))
		without, side := CutSide(stored, tc.record)
		if side != tc.want {
			t.Errorf("%s: read %+v, want %+v", tc.name, side, tc.want)
		}
		if only := SideOf(stored, tc.record); only != side {
			t.Errorf("%s: SideOf read %+v, CutSide %+v", tc.name, only, side)
		}
		if string(without) != testRecord {
			t.Errorf("%s: without the field %q, want %q", tc.name, without, testRecord)
		}
		without[0] = 'x'
		if stored[0] != '{' {
			t.Errorf("%s: the bytes without the field share memory with the stored ones", tc.name)
		}
	}
	if without, side := CutSide([]byte(testRecord), true); side.Kind != SideAbsent || string(without) != testRecord {
		t.Errorf("an object without a field: %+v", side)
	}
}

func TestCutSideRefusesWhatItsWritersDoNotWrite(t *testing.T) {
	record := string(mustBytes(t)(RecordSideField(testEpoch, RecordSchema, testSideHash(), testSideMAC())))
	artifact := string(ArtifactSideField(testEpoch, testWrapped()))
	base := testRecord[:len(testRecord)-1]
	change := func(s, old, replacement string) string { return string(swap(t, []byte(s), old, replacement)) }
	cases := map[string]struct {
		stored string
		record bool
	}{
		"a record field in an artifact":     {base + `,"side":` + record + `}`, false},
		"an artifact field in a record":     {base + `,"side":` + artifact + `}`, true},
		"a field inside another field":      {`{"error":{"x":1,"side":{"none":"no_epoch"}},"z":1}`, true},
		"a field inside the last field":     {`{"error":{"x":1,"side":{"none":"no_epoch"}}}`, true},
		"a note with another reason":        {base + `,"side":{"none":"lost"}}`, true},
		"a note with white space":           {base + `,"side":{"none": "no_epoch"}}`, true},
		"a field with a field more":         {base + `,"side":` + record[:len(record)-1] + `,"x":1}}`, true},
		"an epoch in upper case":            {base + `,"side":` + change(artifact, "0a0b0c0d0e0f", "0A0B0C0D0E0F") + `}`, false},
		"a short MAC":                       {base + `,"side":` + change(record, `np8="`, `nA=="`) + `}`, true},
		"nothing after the key":             {base + `,"side":}`, true},
		"a field without the closing brace": {base + `,"side":` + artifact, false},
		"bytes after the closing brace":     {base + `,"side":` + artifact + `} `, false},
		"a schema with a leading zero":      {base + `,"side":` + change(record, `"schema":1`, `"schema":01`) + `}`, true},
	}
	for name, tc := range cases {
		without, side := CutSide([]byte(tc.stored), tc.record)
		if side.Kind != SideUnreadable || SideOf([]byte(tc.stored), tc.record).Kind != SideUnreadable {
			t.Errorf("%s: read as %+v", name, side)
		}
		if string(without) != tc.stored {
			t.Errorf("%s: cut to %q", name, without)
		}
	}
}

func TestSideWritersRefuseWhatHasNoForm(t *testing.T) {
	if _, err := NoteSideField("lost"); !errors.Is(err, ErrValue) {
		t.Errorf("a note with another reason: %v", err)
	}
	if _, err := RecordSideField(testEpoch, -1, testSideHash(), testSideMAC()); !errors.Is(err, ErrValue) {
		t.Errorf("a negative schema: %v", err)
	}
	field := mustBytes(t)(NoteSideField(NoteNoEpoch))
	for _, object := range []string{"", "{}", "{", `{"a":1`, `["a"]`, `x"a":1}`} {
		if _, err := WithSide([]byte(object), field); !errors.Is(err, ErrValue) {
			t.Errorf("a field added to %q: %v", object, err)
		}
	}
}

// sideSpelled are the side fields for the property that whatever bytes a
// reader accepts are the bytes its writer writes for what it read. A record
// field of another schema is not read beyond its schema, so it counts as not
// accepted here.
func sideSpelled(t *testing.T) []spelled {
	t.Helper()
	again := func(record bool) func([]byte) ([]byte, bool, error) {
		return func(data []byte) ([]byte, bool, error) {
			without, side := CutSide(data, record)
			var field []byte
			var err error
			switch side.Kind {
			case SideNote:
				field, err = NoteSideField(side.Note)
			case SideArtifact:
				field = ArtifactSideField(side.Epoch, side.WrappedDEK)
			case SideRecord:
				field, err = RecordSideField(side.Epoch, side.Schema, side.Manifest, side.MAC)
			default:
				return nil, false, nil
			}
			if err != nil {
				return nil, true, err
			}
			out := append(bytes.Clone(without[:len(without)-1]), sideKey...)
			out = append(out, field...)
			return append(out, '}'), true, nil
		}
	}
	record := mustBytes(t)(RecordSideField(testEpoch, RecordSchema, testSideHash(), testSideMAC()))
	return []spelled{
		{"a record's side field", mustBytes(t)(WithSide([]byte(sideTestObject), record)), again(true)},
		{"an artifact's side field", mustBytes(t)(WithSide([]byte(sideTestObject), ArtifactSideField(testEpoch, testWrapped()))), again(false)},
		{"a note", mustBytes(t)(WithSide([]byte(sideTestObject), mustBytes(t)(NoteSideField(NoteNoManifest)))), again(true)},
	}
}
