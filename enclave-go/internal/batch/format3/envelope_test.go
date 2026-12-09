package format3

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestEnvelopeRoundTrip(t *testing.T) {
	envelope := testEnvelope(t)
	stored := mustBytes(t)(envelope.Encode())
	parsed, ok := ParseEnvelope(stored)
	if !ok {
		t.Fatal("what Encode wrote is not an envelope")
	}
	if !reflect.DeepEqual(parsed, envelope) {
		t.Fatalf("parsed %+v, wrote %+v", parsed, envelope)
	}
	clear(stored)
	if string(parsed.Record) != testRecord {
		t.Error("the parsed record shares memory with the stored bytes")
	}

	// The record is kept byte for byte, whatever it holds.
	for _, record := range [][]byte{
		[]byte("x"),
		[]byte(" {\"id\" : \"spaced\"}\n"),
		{0x00, 0xff, '"', '\\', '\n'},
		bytes.Repeat([]byte(testRecord), 2000),
	} {
		envelope.Record = record
		parsed, ok := ParseEnvelope(mustBytes(t)(envelope.Encode()))
		if !ok || !bytes.Equal(parsed.Record, record) {
			t.Errorf("a record of %d bytes did not come back as it was", len(record))
		}
	}

	// A schema this code does not know is still an envelope: its reader has
	// to see the number to pass the job over.
	for _, schema := range []int64{0, 2, 17, maxInteger} {
		envelope.Schema = schema
		parsed, ok := ParseEnvelope(mustBytes(t)(envelope.Encode()))
		if !ok || parsed.Schema != schema {
			t.Errorf("schema %d: parsed %d, %v", schema, parsed.Schema, ok)
		}
	}
}

func TestOnlyTheOneSpellingIsAnEnvelope(t *testing.T) {
	envelope := testEnvelope(t)
	envelope.Record = []byte(testRecord + "\n") // a length whose base64 ends in padding
	stored := mustBytes(t)(envelope.Encode())
	text := string(stored)
	const (
		epochHex = "000102030405060708090a0b0c0d0e0f"
		macB64   = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8="
	)
	manifestHex := strings.Split(strings.Split(text, `"manifest":"`)[1], `"`)[0]
	recordB64 := strings.Split(strings.Split(text, `"record":"`)[1], `"`)[0]
	if want := `{"format":3,"schema":1,"epoch":"` + epochHex + `","manifest":"` + manifestHex +
		`","record":"` + recordB64 + `","mac":"` + macB64 + `"}`; text != want {
		t.Fatalf("the stored envelope does not have the layout this test expects:\n%s\n%s", text, want)
	}
	if len(manifestHex) != 64 || strings.TrimRight(recordB64, "=") == recordB64 {
		t.Fatalf("the test's values changed: manifest %q, record %q", manifestHex, recordB64)
	}

	// Today's records, as the batch service writes them: not envelopes, so
	// they go to today's decoder.
	todayManaged := `{"id":"` + testManagedID + `","object":"batch","endpoint":"/v1/chat/completions","model":"m",` +
		`"completion_window":"24h","status":"validating","created_at":1800000000,"finalized_at":null,` +
		`"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,` +
		`"owner_lookup_hash":"` + testOwner + `","input_object":"x","expires_at":1800086400}`
	notEnvelopes := map[string]string{
		"empty":                               "",
		"a JSON null":                         "null",
		"an empty object":                     "{}",
		"today's record":                      todayManaged,
		"today's record with a format field":  `{"format":3,` + todayManaged[1:],
		"today's record with envelope fields": `{"format":3,"schema":1,"epoch":"` + epochHex + `",` + todayManaged[1:],
		"today's record with a side field":    todayManaged[:len(todayManaged)-1] + `,"side":{"epoch":"` + epochHex + `","schema":1,"manifest":"` + manifestHex + `","mac":"` + macB64 + `"}}`,
		"an envelope with one field more":     text[:len(text)-1] + `,"side":{}}`,
		"an envelope with a field in front":   `{"id":"` + testManagedID + `",` + text[1:],
		"an envelope with a field inside":     strings.Replace(text, `,"epoch":"`, `,"kms_key":"k","epoch":"`, 1),
		"format 2":                            strings.Replace(text, `"format":3`, `"format":2`, 1),
		"format 4":                            strings.Replace(text, `"format":3`, `"format":4`, 1),
		"format as text":                      strings.Replace(text, `"format":3`, `"format":"3"`, 1),
		"no format":                           strings.Replace(text, `"format":3,`, ``, 1),
		"schema before format":                strings.Replace(text, `"format":3,"schema":1`, `"schema":1,"format":3`, 1),
		"mac before record":                   `{"format":3,"schema":1,"epoch":"` + epochHex + `","manifest":"` + manifestHex + `","mac":"` + macB64 + `","record":"` + recordB64 + `"}`,
		"the record twice":                    strings.Replace(text, `,"mac":"`, `,"record":"`+recordB64+`","mac":"`, 1),
		"the mac twice":                       text[:len(text)-1] + `,"mac":"` + macB64 + `"}`,
		"no schema":                           strings.Replace(text, `"schema":1,`, ``, 1),
		"no epoch":                            strings.Replace(text, `"epoch":"`+epochHex+`",`, ``, 1),
		"no manifest":                         strings.Replace(text, `"manifest":"`+manifestHex+`",`, ``, 1),
		"no record":                           strings.Replace(text, `"record":"`+recordB64+`",`, ``, 1),
		"no mac":                              strings.Replace(text, `,"mac":"`+macB64+`"`, ``, 1),
		"a schema with a leading zero":        strings.Replace(text, `"schema":1`, `"schema":01`, 1),
		"a negative schema":                   strings.Replace(text, `"schema":1`, `"schema":-1`, 1),
		"a schema with a fraction":            strings.Replace(text, `"schema":1`, `"schema":1.0`, 1),
		"a schema with an exponent":           strings.Replace(text, `"schema":1`, `"schema":1e0`, 1),
		"a schema as text":                    strings.Replace(text, `"schema":1`, `"schema":"1"`, 1),
		"a schema over 2^53":                  strings.Replace(text, `"schema":1`, `"schema":9007199254740993`, 1),
		"an empty schema":                     strings.Replace(text, `"schema":1`, `"schema":`, 1),
		"a space after a colon":               strings.Replace(text, `"schema":1`, `"schema": 1`, 1),
		"a space after a comma":               strings.Replace(text, `3,"schema"`, `3, "schema"`, 1),
		"a space in front":                    " " + text,
		"a line break at the end":             text + "\n",
		"a second envelope after it":          text + text,
		"an escaped key":                      strings.Replace(text, `"record"`, `"`+backslashU+`0072ecord"`, 1),
		"a key in upper case":                 strings.Replace(text, `"record"`, `"Record"`, 1),
		"the epoch in upper case":             strings.Replace(text, "0a0b0c0d0e0f", "0A0B0C0D0E0F", 1),
		"an epoch one digit short":            strings.Replace(text, epochHex, epochHex[1:], 1),
		"a manifest hash in upper case":       strings.Replace(text, manifestHex, strings.ToUpper(manifestHex), 1),
		"a manifest hash one digit short":     strings.Replace(text, manifestHex, manifestHex[1:], 1),
		"a manifest hash one digit long":      strings.Replace(text, manifestHex, manifestHex+"0", 1),
		"an empty record":                     strings.Replace(text, `"record":"`+recordB64, `"record":"`, 1),
		"a record without padding":            strings.Replace(text, recordB64, strings.TrimRight(recordB64, "="), 1),
		"a record with a line break":          strings.Replace(text, recordB64, recordB64[:4]+"\n"+recordB64[4:], 1),
		"a record with four line breaks":      strings.Replace(text, recordB64, recordB64[:4]+"\n\n\n\n"+recordB64[4:], 1),
		"a record in URL base64":              strings.Replace(text, recordB64, "-_"+recordB64[2:], 1),
		"a record as an object":               strings.Replace(text, `"record":"`+recordB64+`"`, `"record":`+testRecord, 1),
		"a mac of 31 bytes":                   strings.Replace(text, macB64, "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydng==", 1),
		"a mac of 33 bytes":                   strings.Replace(text, macB64, "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp+g", 1),
		"a mac with padding bits set":         strings.Replace(text, macB64, macB64[:42]+"9=", 1),
		"a mac in URL base64":                 strings.Replace(text, macB64, strings.Replace(macB64, "5", "_", 1), 1),
		"no closing brace":                    text[:len(text)-1],
	}
	for name, input := range notEnvelopes {
		if input == text {
			t.Fatalf("%s: the case does not change the envelope", name)
		}
		if parsed, ok := ParseEnvelope([]byte(input)); ok {
			t.Errorf("%s: read as an envelope with schema %d", name, parsed.Schema)
		}
	}
}

func TestEnvelopeSizeAndValues(t *testing.T) {
	envelope := testEnvelope(t)
	stored := mustBytes(t)(envelope.Encode())

	if _, ok := parseEnvelope(stored, len(stored)); !ok {
		t.Error("an envelope of exactly the limit is not read")
	}
	if _, ok := parseEnvelope(stored, len(stored)-1); ok {
		t.Error("an envelope one byte over the limit is read")
	}
	if _, err := envelope.encode(len(stored)); err != nil {
		t.Errorf("writing an envelope of exactly the limit: %v", err)
	}
	if _, err := envelope.encode(len(stored) - 1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("writing an envelope one byte over the limit: %v", err)
	}
	if _, err := envelope.encode(len(envelope.Record) - 1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("writing a record that alone is over the limit: %v", err)
	}

	for name, change := range map[string]func(*Envelope){
		"no record":         func(e *Envelope) { e.Record = nil },
		"an empty record":   func(e *Envelope) { e.Record = []byte{} },
		"a negative schema": func(e *Envelope) { e.Schema = -1 },
		"a schema over 2^53": func(e *Envelope) {
			e.Schema = maxInteger + 1
		},
	} {
		e := testEnvelope(t)
		change(&e)
		if _, err := e.Encode(); !errors.Is(err, ErrValue) {
			t.Errorf("writing %s: %v", name, err)
		}
	}
}

func TestEnvelopeMACInputCoversTheNameAndEveryField(t *testing.T) {
	envelope := testEnvelope(t)
	base, err := envelope.MACInput(testRecordName)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := RecordMACInput(testRecordName, envelope.Schema, envelope.Epoch, envelope.Manifest, envelope.Record)
	if err != nil || !bytes.Equal(base, direct) {
		t.Fatalf("MACInput is not the record structure of the appendix: %v", err)
	}

	finished := strings.Replace(testRecordName, "/active/", "/jobs/", 1)
	otherBatch := strings.Replace(testRecordName, "ccddeeff", "ccddeefe", 1)
	changes := map[string]func(*Envelope) string{
		"the finished name":    func(*Envelope) string { return finished },
		"another batch's name": func(*Envelope) string { return otherBatch },
		"another schema":       func(e *Envelope) string { e.Schema++; return testRecordName },
		"another epoch":        func(e *Envelope) string { e.Epoch[0] ^= 1; return testRecordName },
		"another manifest":     func(e *Envelope) string { e.Manifest[31] ^= 1; return testRecordName },
		"one more record byte": func(e *Envelope) string { e.Record = append(bytes.Clone(e.Record), ' '); return testRecordName },
		"one changed record bit": func(e *Envelope) string {
			e.Record = bytes.Clone(e.Record)
			e.Record[0] ^= 1
			return testRecordName
		},
	}
	for name, change := range changes {
		e := testEnvelope(t)
		got, err := e.MACInput(change(&e))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(got, base) {
			t.Errorf("%s leaves the MAC input as it was", name)
		}
	}
	// The MAC itself is not part of its own input.
	e := testEnvelope(t)
	e.MAC[0] ^= 1
	if got, err := e.MACInput(testRecordName); err != nil || !bytes.Equal(got, base) {
		t.Errorf("the MAC changes its own input: %v", err)
	}
}
