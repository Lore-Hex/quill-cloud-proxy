package format3

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const (
	markedMarkerText = `{"v":1,"batch_id":"batch_00112233445566778899aabbccddeeff","epoch":"000102030405060708090a0b0c0d0e0f",` +
		`"owner":"5f6466209de59eb7cd7a4b56b6eee8aa7e9104c88a797d6a0d9710dcccb397de","phase":"marked","at":1800000100}`
	closedMarkerText = `{"v":1,"batch_id":"batch_pool_ffeeddccbbaa99887766554433221100","epoch":"000102030405060708090a0b0c0d0e0f",` +
		`"owner":"5f6466209de59eb7cd7a4b56b6eee8aa7e9104c88a797d6a0d9710dcccb397de","phase":"closed","at":1800000200,"released":"part"}`
)

func TestMarkerBytes(t *testing.T) {
	for name, tc := range map[string]struct {
		marker Marker
		want   string
	}{
		"marked": {markedMarker(), markedMarkerText},
		"closed": {closedMarker(), closedMarkerText},
	} {
		got := mustBytes(t)(tc.marker.Encode())
		if string(got) != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
		parsed, err := ParseMarker([]byte(tc.want))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if parsed != tc.marker {
			t.Errorf("%s: parsed %+v, want %+v", name, parsed, tc.marker)
		}
	}
	for _, released := range []string{ReleasedAll, ReleasedPart, ReleasedNone} {
		m := closedMarker()
		m.Released = released
		parsed, err := ParseMarker(mustBytes(t)(m.Encode()))
		if err != nil || parsed != m {
			t.Errorf("released %q: %+v, %v", released, parsed, err)
		}
	}
}

func TestMarkerRefusesEveryValueWithoutAForm(t *testing.T) {
	changes := map[string]func(*Marker){
		"no batch id":                    func(m *Marker) { m.BatchID = "" },
		"a batch id in upper case":       func(m *Marker) { m.BatchID = strings.ToUpper(m.BatchID) },
		"a batch id one digit short":     func(m *Marker) { m.BatchID = m.BatchID[:len(m.BatchID)-1] },
		"no owner":                       func(m *Marker) { m.Owner = "" },
		"an owner in upper case":         func(m *Marker) { m.Owner = strings.ToUpper(m.Owner) },
		"an owner one digit long":        func(m *Marker) { m.Owner += "0" },
		"no phase":                       func(m *Marker) { m.Phase = "" },
		"a phase that does not exist":    func(m *Marker) { m.Phase = "opened" },
		"a time of zero":                 func(m *Marker) { m.At = 0 },
		"a negative time":                func(m *Marker) { m.At = -1 },
		"a time over 2^53":               func(m *Marker) { m.At = maxInteger + 1 },
		"released on a marked marker":    func(m *Marker) { m.Phase = PhaseMarked; m.Released = ReleasedAll },
		"closed without saying released": func(m *Marker) { m.Phase = PhaseClosed; m.Released = "" },
		"a released that does not exist": func(m *Marker) { m.Phase = PhaseClosed; m.Released = "some" },
	}
	for name, change := range changes {
		for _, base := range []Marker{markedMarker(), closedMarker()} {
			m := base
			change(&m)
			if m == base {
				continue // the change is this base's own state
			}
			if _, err := m.Encode(); !errors.Is(err, ErrValue) {
				t.Errorf("%s (from %s): Encode = %v, want ErrValue", name, base.Phase, err)
			}
			if _, err := ParseMarker(spellMarkerWithoutChecks(m)); err == nil {
				t.Errorf("%s (from %s): ParseMarker accepted it", name, base.Phase)
			}
		}
	}
}

// spellMarkerWithoutChecks writes a marker as Encode does, for any values.
func spellMarkerWithoutChecks(m Marker) []byte {
	var b bytes.Buffer
	b.WriteString(`{"v":1,"batch_id":"` + m.BatchID + `","epoch":"` + m.Epoch.String() + `","owner":"` + m.Owner)
	b.WriteString(`","phase":"` + m.Phase + `","at":`)
	b.Write(appendInteger(nil, m.At))
	if m.Released != "" {
		b.WriteString(`,"released":"` + m.Released + `"`)
	}
	b.WriteString(`}`)
	return b.Bytes()
}

func TestMarkerHasOneSpelling(t *testing.T) {
	for _, m := range []Marker{markedMarker(), closedMarker()} {
		if want := mustBytes(t)(m.Encode()); !bytes.Equal(spellMarkerWithoutChecks(m), want) {
			t.Fatalf("the test's writer and Encode disagree:\n%s\n%s", spellMarkerWithoutChecks(m), want)
		}
	}
	marked := []byte(markedMarkerText)
	closed := []byte(closedMarkerText)
	wrong := map[string][]byte{
		"empty":                        nil,
		"an empty object":              []byte("{}"),
		"a holder mark":                HolderMark(),
		"version 2":                    swap(t, marked, `{"v":1,`, `{"v":2,`),
		"no version":                   swap(t, marked, `{"v":1,`, `{`),
		"epoch before batch_id":        swap(t, marked, `"batch_id":"batch_00112233445566778899aabbccddeeff","epoch":"000102030405060708090a0b0c0d0e0f"`, `"epoch":"000102030405060708090a0b0c0d0e0f","batch_id":"batch_00112233445566778899aabbccddeeff"`),
		"the owner twice":              swap(t, marked, `"phase":`, `"owner":"`+testOtherOwner+`","phase":`),
		"a field more":                 swap(t, marked, `"at":1800000100}`, `"at":1800000100,"note":"x"}`),
		"a field in front":             swap(t, marked, `{"v":1,`, `{"x":1,"v":1,`),
		"no owner":                     swap(t, marked, `"owner":"`+testOwner+`",`, ``),
		"no time":                      swap(t, marked, `,"at":1800000100`, ``),
		"a time with a leading zero":   swap(t, marked, `"at":1800000100`, `"at":01800000100`),
		"a time as text":               swap(t, marked, `"at":1800000100`, `"at":"1800000100"`),
		"a time with a fraction":       swap(t, marked, `"at":1800000100`, `"at":1800000100.0`),
		"an epoch in upper case":       swap(t, marked, `0a0b0c0d0e0f`, `0A0B0C0D0E0F`),
		"a space after a colon":        swap(t, marked, `"at":1800000100`, `"at": 1800000100`),
		"a space in front":             append([]byte(" "), marked...),
		"a line break at the end":      append(bytes.Clone(marked), '\n'),
		"a second marker after it":     append(bytes.Clone(marked), marked...),
		"an escaped key":               swap(t, marked, `"phase":`, `"`+backslashU+`0070hase":`),
		"an escape in the phase":       swap(t, marked, `"marked"`, `"`+backslashU+`006darked"`),
		"marked with released":         swap(t, marked, `"at":1800000100}`, `"at":1800000100,"released":"all"}`),
		"closed without released":      swap(t, closed, `,"released":"part"`, ``),
		"released as null":             swap(t, closed, `"released":"part"`, `"released":null`),
		"released twice":               swap(t, closed, `,"released":"part"`, `,"released":"part","released":"part"`),
		"released before the time":     swap(t, closed, `"at":1800000200,"released":"part"`, `"released":"part","at":1800000200`),
		"a field after released":       swap(t, closed, `"released":"part"}`, `"released":"part","x":1}`),
		"a released of another length": swap(t, closed, `"released":"part"`, `"released":"partly"`),
	}
	for name, input := range wrong {
		if bytes.Equal(input, marked) || bytes.Equal(input, closed) {
			t.Fatalf("%s: the case does not change the marker", name)
		}
		if m, err := ParseMarker(input); err == nil {
			t.Errorf("%s: accepted as %+v", name, m)
		}
	}
}

func TestMarkerSizeIsCheckedFirst(t *testing.T) {
	if MaxMarkerBytes != 4<<10 {
		t.Fatalf("MaxMarkerBytes is %d, want 4 KiB", MaxMarkerBytes)
	}
	over := bytes.Repeat([]byte{'x'}, MaxMarkerBytes+1)
	if _, err := ParseMarker(over); !errors.Is(err, ErrTooLarge) {
		t.Errorf("bytes over the limit: %v", err)
	}
	if _, err := ParseMarker(over[:MaxMarkerBytes]); !errors.Is(err, ErrSpelling) {
		t.Errorf("bytes of exactly the limit that are no marker: %v", err)
	}
	// The largest marker this code can write is far inside the limit.
	largest := closedMarker()
	largest.At = maxInteger
	largest.Released = ReleasedPart
	if stored := mustBytes(t)(largest.Encode()); len(stored) > MaxMarkerBytes/8 {
		t.Errorf("the largest marker is %d bytes", len(stored))
	}
}

func TestHolderMark(t *testing.T) {
	mark := HolderMark()
	if string(mark) != `{"v":1}` {
		t.Errorf("a holder mark is %q", mark)
	}
	if len(mark) > MaxMarkBytes || MaxMarkBytes != 64 {
		t.Errorf("a holder mark of %d bytes against a limit of %d", len(mark), MaxMarkBytes)
	}
	// Each call gives its own bytes: a caller cannot change the next one's.
	mark[0] = 'x'
	if string(HolderMark()) != `{"v":1}` {
		t.Error("HolderMark hands out shared bytes")
	}
}
