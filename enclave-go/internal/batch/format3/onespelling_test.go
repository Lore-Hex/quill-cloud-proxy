package format3

import (
	"bytes"
	"math/rand"
	"testing"
)

// The package's first rule as a property of each reader: whatever bytes a
// reader accepts are the bytes the writer writes for what the reader
// returned. So no object has two spellings that are both read, and a reader
// cannot be made to return a value whose stored form differs from the bytes
// it was handed.
//
// Each object's stored form is changed in every position to every byte value,
// has every byte value put in at every position, and has every byte taken
// out; then longer random changes are made. Most results are refused. Those
// that are accepted (another digit in a number, another character in a text,
// another base64 character) must come back out as they went in.

type spelled struct {
	name string
	good []byte
	// again parses data and, if the reader accepts it, writes the result
	// back out.
	again func(data []byte) (rewritten []byte, accepted bool, err error)
}

func spelledObjects(t *testing.T) []spelled {
	t.Helper()
	artifact := func(data []byte) ([]byte, bool, error) {
		parsed, err := ParseArtifact(data)
		if err != nil {
			return nil, false, nil
		}
		out, err := parsed.Encode()
		return out, true, err
	}
	envelope := func(data []byte) ([]byte, bool, error) {
		parsed, ok := ParseEnvelope(data)
		if !ok {
			return nil, false, nil
		}
		out, err := parsed.Encode()
		return out, true, err
	}
	manifest := func(data []byte) ([]byte, bool, error) {
		parsed, err := ParseManifest(data)
		if err != nil {
			return nil, false, nil
		}
		out, err := parsed.Encode()
		return out, true, err
	}
	marker := func(data []byte) ([]byte, bool, error) {
		parsed, err := ParseMarker(data)
		if err != nil {
			return nil, false, nil
		}
		out, err := parsed.Encode()
		return out, true, err
	}
	return append([]spelled{
		{"an artifact", mustBytes(t)(testArtifact(t).Encode()), artifact},
		{"a record envelope", mustBytes(t)(testEnvelope(t).Encode()), envelope},
		{"a managed manifest", []byte(managedManifestText), manifest},
		{"a Pool manifest", []byte(poolManifestText), manifest},
		{"a marked marker", []byte(markedMarkerText), marker},
		{"a closed marker", []byte(closedMarkerText), marker},
	}, sideSpelled(t)...)
}

func TestWhatAReaderAcceptsIsWhatTheWriterWrites(t *testing.T) {
	for _, object := range spelledObjects(t) {
		accepted, tried := 0, 0
		check := func(changed []byte, what string, position int) {
			tried++
			rewritten, ok, err := object.again(changed)
			if !ok {
				return
			}
			accepted++
			if err != nil {
				t.Errorf("%s, %s at %d: read, and then could not be written: %v", object.name, what, position, err)
				return
			}
			if !bytes.Equal(rewritten, changed) {
				t.Errorf("%s, %s at %d: read as something that is written differently:\n read %q\nwrote %q",
					object.name, what, position, changed, rewritten)
			}
		}

		check(object.good, "unchanged", 0)
		if accepted != 1 {
			t.Fatalf("%s: the unchanged object is refused", object.name)
		}
		for position := 0; position <= len(object.good); position++ {
			for value := 0; value < 256; value++ {
				if position < len(object.good) && object.good[position] != byte(value) {
					changed := bytes.Clone(object.good)
					changed[position] = byte(value)
					check(changed, "a changed byte", position)
				}
				inserted := make([]byte, 0, len(object.good)+1)
				inserted = append(inserted, object.good[:position]...)
				inserted = append(inserted, byte(value))
				inserted = append(inserted, object.good[position:]...)
				check(inserted, "an added byte", position)
			}
			if position < len(object.good) {
				removed := make([]byte, 0, len(object.good)-1)
				removed = append(removed, object.good[:position]...)
				removed = append(removed, object.good[position+1:]...)
				check(removed, "a removed byte", position)
			}
		}
		single := accepted

		// Longer changes, from a fixed seed: a run of bytes replaced, doubled
		// or moved elsewhere.
		random := rand.New(rand.NewSource(20261209)) // #nosec G404 -- a fixed sequence for a test, nothing secret.
		for round := 0; round < 20000; round++ {
			changed := bytes.Clone(object.good)
			start := random.Intn(len(changed))
			length := 1 + random.Intn(min(24, len(changed)-start))
			run := bytes.Clone(changed[start : start+length])
			switch random.Intn(4) {
			case 0: // replaced by random bytes
				for i := range run {
					changed[start+i] = byte(random.Intn(256))
				}
			case 1: // doubled
				changed = append(changed[:start+length], append(run, changed[start+length:]...)...)
			case 2: // moved elsewhere
				rest := append(bytes.Clone(changed[:start]), changed[start+length:]...)
				to := random.Intn(len(rest) + 1)
				changed = append(rest[:to:to], append(run, rest[to:]...)...)
			case 3: // replaced by a run from elsewhere in the object
				from := random.Intn(len(object.good) - length + 1)
				copy(changed[start:], object.good[from:from+length])
			}
			if bytes.Equal(changed, object.good) {
				continue
			}
			check(changed, "a longer change", start)
		}

		// The numbers show that the test tried both sides: a reader that
		// refused everything, or took everything, would not pass.
		if single < 2 {
			t.Errorf("%s: no single-byte change was accepted, so nothing was shown about accepted ones", object.name)
		}
		if accepted*4 > tried {
			t.Errorf("%s: %d of %d changes were accepted", object.name, accepted, tried)
		}
		t.Logf("%s: %d bytes, %d changes tried, %d accepted (%d of them single-byte)", object.name, len(object.good), tried, accepted, single)
	}
}
