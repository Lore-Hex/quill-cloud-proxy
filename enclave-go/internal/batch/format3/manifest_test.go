package format3

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The two manifests of the tests, written out. These are the bytes the design
// describes: the fields in order, no white space.
const (
	managedManifestText = `{"v":1,"batch_id":"batch_00112233445566778899aabbccddeeff","kind":"managed","sealed":false,` +
		`"owner":"5f6466209de59eb7cd7a4b56b6eee8aa7e9104c88a797d6a0d9710dcccb397de",` +
		`"endpoint":"/v1/chat/completions","model":"openai/gpt-4o-mini","count":2,` +
		`"created_at":1800000000,"deadline_bound":1800086400,"epoch":"000102030405060708090a0b0c0d0e0f"}`
	poolManifestText = `{"v":1,"batch_id":"batch_pool_ffeeddccbbaa99887766554433221100","kind":"pool","sealed":false,` +
		`"owner":"5f6466209de59eb7cd7a4b56b6eee8aa7e9104c88a797d6a0d9710dcccb397de",` +
		`"endpoint":"/v1/responses","model":"trustedrouter/efficient","count":3,` +
		`"created_at":1800000000,"deadline_bound":1800608400,"epoch":"000102030405060708090a0b0c0d0e0f",` +
		`"pool":{"order_id":"pool_ffeeddccbbaa99887766554433221100","grade":"efficient","limit_bps":2500,` +
		`"lifetime_seconds":604800,"on_deadline":"spot","min_privacy":"confidential","max_price":"25%","finish_within":"7d","instant":false}}`
	instantManifestText = `{"v":1,"batch_id":"batch_pool_ffeeddccbbaa99887766554433221100","kind":"pool","sealed":false,` +
		`"owner":"5f6466209de59eb7cd7a4b56b6eee8aa7e9104c88a797d6a0d9710dcccb397de",` +
		`"endpoint":"/v1/responses","model":"trustedrouter/efficient","count":3,` +
		`"created_at":1800000000,"deadline_bound":1800003660,"epoch":"000102030405060708090a0b0c0d0e0f",` +
		`"pool":{"order_id":"pool_ffeeddccbbaa99887766554433221100","grade":"efficient","limit_bps":2500,` +
		`"lifetime_seconds":60,"on_deadline":"spot","min_privacy":"confidential","max_price":"25%","finish_within":"60s","instant":true}}`
)

func TestManifestBytes(t *testing.T) {
	for name, tc := range map[string]struct {
		manifest Manifest
		want     string
	}{
		"managed": {managedManifest(), managedManifestText},
		"pool":    {poolManifest(), poolManifestText},
		"instant": {instantManifest(), instantManifestText},
	} {
		got := mustBytes(t)(tc.manifest.Encode())
		if string(got) != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
		parsed, err := ParseManifest([]byte(tc.want))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(parsed, tc.manifest) {
			t.Errorf("%s: parsed %+v, want %+v", name, parsed, tc.manifest)
		}
		if ManifestHash(got) != sha256.Sum256([]byte(tc.want)) {
			t.Errorf("%s: the manifest hash is not the SHA-256 of the plaintext", name)
		}
	}
}

// Each case changes one thing about a manifest that can be stored. Encode
// refuses the result, and ParseManifest refuses the bytes that an encoder
// without the check would have written for it.
func TestManifestRefusesEveryValueWithoutAForm(t *testing.T) {
	type change struct {
		name string
		do   func(*Manifest)
	}
	longText := func(n int) string { return strings.Repeat("m", n) }
	both := []change{
		{"no batch id", func(m *Manifest) { m.BatchID = "" }},
		{"a batch id in upper case", func(m *Manifest) { m.BatchID = strings.ToUpper(m.BatchID) }},
		{"no kind", func(m *Manifest) { m.Kind = "" }},
		{"a kind that does not exist", func(m *Manifest) { m.Kind = "native" }},
		{"no owner", func(m *Manifest) { m.Owner = "" }},
		{"an owner one digit short", func(m *Manifest) { m.Owner = m.Owner[1:] }},
		{"an owner in upper case", func(m *Manifest) { m.Owner = strings.ToUpper(m.Owner) }},
		{"an owner that is not hex", func(m *Manifest) { m.Owner = "z" + m.Owner[1:] }},
		{"no endpoint", func(m *Manifest) { m.Endpoint = "" }},
		{"an endpoint of 257 bytes", func(m *Manifest) { m.Endpoint = longText(MaxEndpointBytes + 1) }},
		{"an endpoint with a quotation mark", func(m *Manifest) { m.Endpoint = `/v1/"x` }},
		{"no model", func(m *Manifest) { m.Model = "" }},
		{"a model of 1025 bytes", func(m *Manifest) { m.Model = longText(MaxModelBytes + 1) }},
		{"a model with a quotation mark", func(m *Manifest) { m.Model = `a"b` }},
		{"a model with a backslash", func(m *Manifest) { m.Model = `a\b` }},
		{"a model with a line break", func(m *Manifest) { m.Model = "a\nb" }},
		{"a model with a tab", func(m *Manifest) { m.Model = "a\tb" }},
		{"a model with a zero byte", func(m *Manifest) { m.Model = "a\x00b" }},
		{"a model with DEL", func(m *Manifest) { m.Model = "a\x7fb" }},
		{"a model that is not ASCII", func(m *Manifest) { m.Model = "caf\u00e9" }},
		{"a model that is not UTF-8", func(m *Manifest) { m.Model = "a\xffb" }},
		{"a count of zero", func(m *Manifest) { m.Count = 0 }},
		{"a negative count", func(m *Manifest) { m.Count = -1 }},
		{"a count over 2^53", func(m *Manifest) { m.Count = maxInteger + 1 }},
		{"a create time of zero", func(m *Manifest) { m.CreatedAt = 0; m.DeadlineBound -= 1800000000 }},
		{"a negative create time", func(m *Manifest) { m.CreatedAt = -1 }},
		{"a deadline bound one second late", func(m *Manifest) { m.DeadlineBound++ }},
		{"a deadline bound one second early", func(m *Manifest) { m.DeadlineBound-- }},
		{"a deadline bound before the create", func(m *Manifest) { m.DeadlineBound = m.CreatedAt - 1 }},
		{"a deadline bound over 2^53", func(m *Manifest) { m.CreatedAt = maxInteger; m.DeadlineBound = maxInteger + 1 }},
	}
	managedOnly := []change{
		{"a Pool job's id", func(m *Manifest) { m.BatchID = testPoolID }},
		{"terms on a managed job", func(m *Manifest) { m.Pool = poolManifest().Pool }},
		{"the kind pool without terms", func(m *Manifest) { m.Kind = KindPool; m.BatchID = testPoolID }},
	}
	poolOnly := []change{
		{"a managed job's id", func(m *Manifest) { m.BatchID = testManagedID }},
		{"no terms", func(m *Manifest) { m.Pool = nil }},
		{"the kind managed with terms", func(m *Manifest) {
			m.Kind = KindManaged
			m.BatchID = testManagedID
			m.DeadlineBound = m.CreatedAt + managedDeadlineSeconds
		}},
		{"no order id", func(m *Manifest) { m.Pool.OrderID = "" }},
		{"an order id of 129 bytes", func(m *Manifest) { m.Pool.OrderID = longText(maxTermBytes + 1) }},
		{"no grade", func(m *Manifest) { m.Pool.Grade = "" }},
		{"a grade with a quotation mark", func(m *Manifest) { m.Pool.Grade = `a"` }},
		{"a negative price limit", func(m *Manifest) { m.Pool.LimitBPS = -1 }},
		{"a price limit over 2^53", func(m *Manifest) { m.Pool.LimitBPS = maxInteger + 1 }},
		{"a lifetime of zero", func(m *Manifest) {
			m.Pool.LifetimeSeconds = 0
			m.DeadlineBound = m.CreatedAt + poolDeadlineMarginSeconds
		}},
		{"a negative lifetime", func(m *Manifest) { m.Pool.LifetimeSeconds = -1 }},
		{"a lifetime the bound does not follow", func(m *Manifest) { m.Pool.LifetimeSeconds++ }},
		{"no rule for the deadline", func(m *Manifest) { m.Pool.OnDeadline = "" }},
		{"a rule for the deadline with a backslash", func(m *Manifest) { m.Pool.OnDeadline = `spot\` }},
		{"no least privacy", func(m *Manifest) { m.Pool.MinPrivacy = "" }},
		{"no highest price", func(m *Manifest) { m.Pool.MaxPrice = "" }},
		{"a highest price of 129 bytes", func(m *Manifest) { m.Pool.MaxPrice = strings.Repeat("0", maxTermBytes) + "%" }},
		{"no finish time", func(m *Manifest) { m.Pool.FinishWithin = "" }},
		{"a finish time that is not ASCII", func(m *Manifest) { m.Pool.FinishWithin = "7\u00a0d" }},
	}

	run := func(kind string, base func() Manifest, changes []change) {
		for _, c := range changes {
			m := base()
			if m.Pool != nil {
				terms := *m.Pool
				m.Pool = &terms
			}
			c.do(&m)
			if _, err := m.Encode(); !errors.Is(err, ErrValue) {
				t.Errorf("%s, %s: Encode = %v, want ErrValue", kind, c.name, err)
			}
			if _, err := ParseManifest(spellWithoutChecks(m)); err == nil {
				t.Errorf("%s, %s: ParseManifest accepted it", kind, c.name)
			}
		}
	}
	run("managed", managedManifest, both)
	run("managed", managedManifest, managedOnly)
	run("pool", poolManifest, both)
	run("pool", poolManifest, poolOnly)

	// The limits themselves are inside.
	atLimit := managedManifest()
	atLimit.Endpoint = longText(MaxEndpointBytes)
	atLimit.Model = longText(MaxModelBytes)
	atLimit.Count = maxInteger
	roundTrip(t, atLimit)
	poolAtLimit := poolManifest()
	poolAtLimit.Pool.OrderID = longText(maxTermBytes)
	poolAtLimit.Pool.MaxPrice = longText(maxTermBytes)
	poolAtLimit.Pool.LimitBPS = 0
	roundTrip(t, poolAtLimit)
	// An order that asked for "instant".
	roundTrip(t, instantManifest())
	// Every character a text may hold.
	var all []byte
	for c := 0; c < 256; c++ {
		if textByte(byte(c)) {
			all = append(all, byte(c))
		}
	}
	if len(all) != 93 {
		t.Fatalf("%d characters may appear in a text, want 93", len(all))
	}
	withAll := managedManifest()
	withAll.Model = string(all)
	roundTrip(t, withAll)
}

func roundTrip(t *testing.T, m Manifest) {
	t.Helper()
	plaintext, err := m.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	parsed, err := ParseManifest(plaintext)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if !reflect.DeepEqual(parsed, m) {
		t.Fatalf("parsed %+v, wrote %+v", parsed, m)
	}
}

// spellWithoutChecks writes a manifest as Encode does, for any values
// whatever. It is the test's own writer, kept apart from the package's.
func spellWithoutChecks(m Manifest) []byte {
	var b bytes.Buffer
	b.WriteString(`{"v":1,"batch_id":"` + m.BatchID + `","kind":"` + m.Kind + `","sealed":false,"owner":"` + m.Owner)
	b.WriteString(`","endpoint":"` + m.Endpoint + `","model":"` + m.Model + `","count":`)
	b.Write(appendInteger(nil, m.Count))
	b.WriteString(`,"created_at":`)
	b.Write(appendInteger(nil, m.CreatedAt))
	b.WriteString(`,"deadline_bound":`)
	b.Write(appendInteger(nil, m.DeadlineBound))
	b.WriteString(`,"epoch":"` + m.Epoch.String() + `"`)
	if p := m.Pool; p != nil {
		b.WriteString(`,"pool":{"order_id":"` + p.OrderID + `","grade":"` + p.Grade + `","limit_bps":`)
		b.Write(appendInteger(nil, p.LimitBPS))
		b.WriteString(`,"lifetime_seconds":`)
		b.Write(appendInteger(nil, p.LifetimeSeconds))
		b.WriteString(`,"on_deadline":"` + p.OnDeadline + `","min_privacy":"` + p.MinPrivacy)
		b.WriteString(`","max_price":"` + p.MaxPrice + `","finish_within":"` + p.FinishWithin + `","instant":`)
		b.Write(appendBoolean(nil, p.Instant))
		b.WriteString(`}`)
	}
	b.WriteString(`}`)
	return b.Bytes()
}

func TestSpellWithoutChecksIsEncodeForAValidManifest(t *testing.T) {
	// The helper above shows something only if it writes what Encode writes.
	for _, m := range []Manifest{managedManifest(), poolManifest()} {
		if want := mustBytes(t)(m.Encode()); !bytes.Equal(spellWithoutChecks(m), want) {
			t.Fatalf("the test's writer and Encode disagree:\n%s\n%s", spellWithoutChecks(m), want)
		}
	}
}

func TestManifestHasOneSpelling(t *testing.T) {
	managed := []byte(managedManifestText)
	pool := []byte(poolManifestText)
	const epochField = `"epoch":"000102030405060708090a0b0c0d0e0f"`

	wrong := map[string][]byte{
		"empty":                             nil,
		"a JSON null":                       []byte("null"),
		"an empty object":                   []byte("{}"),
		"sealed true":                       swap(t, managed, `"sealed":false`, `"sealed":true`),
		"sealed as text":                    swap(t, managed, `"sealed":false`, `"sealed":"false"`),
		"sealed as null":                    swap(t, managed, `"sealed":false`, `"sealed":null`),
		"no sealed field":                   swap(t, managed, `"sealed":false,`, ``),
		"version 2":                         swap(t, managed, `{"v":1,`, `{"v":2,`),
		"version as text":                   swap(t, managed, `{"v":1,`, `{"v":"1",`),
		"no version":                        swap(t, managed, `{"v":1,`, `{`),
		"kind before batch_id":              swap(t, managed, `"batch_id":"batch_00112233445566778899aabbccddeeff","kind":"managed"`, `"kind":"managed","batch_id":"batch_00112233445566778899aabbccddeeff"`),
		"epoch before deadline_bound":       swap(t, managed, `"deadline_bound":1800086400,`+epochField, epochField+`,"deadline_bound":1800086400`),
		"the model twice":                   swap(t, managed, `"model":"openai/gpt-4o-mini",`, `"model":"openai/gpt-4o-mini","model":"openai/gpt-4o-mini",`),
		"the model twice, differing":        swap(t, managed, `"model":"openai/gpt-4o-mini",`, `"model":"other","model":"openai/gpt-4o-mini",`),
		"the owner twice":                   swap(t, managed, `"endpoint":`, `"owner":"`+testOtherOwner+`","endpoint":`),
		"a field this code does not know":   swap(t, managed, `"count":2,`, `"count":2,"note":"x",`),
		"a field of the cloud key":          swap(t, managed, epochField+`}`, epochField+`,"kms_key":"k"}`),
		"a field after the epoch":           swap(t, managed, epochField+`}`, epochField+`,"x":1}`),
		"no count":                          swap(t, managed, `"count":2,`, ``),
		"no epoch":                          swap(t, managed, `,`+epochField, ``),
		"a space after a colon":             swap(t, managed, `"count":2`, `"count": 2`),
		"a space after a comma":             swap(t, managed, `,"count"`, `, "count"`),
		"a space before the last brace":     swap(t, managed, epochField+`}`, epochField+` }`),
		"a space in front":                  append([]byte(" "), managed...),
		"a line break at the end":           append(bytes.Clone(managed), '\n'),
		"a second object after it":          append(bytes.Clone(managed), managed...),
		"a byte order mark":                 append([]byte("\xef\xbb\xbf"), managed...),
		"a key in upper case":               swap(t, managed, `"model":`, `"Model":`),
		"an escaped key":                    swap(t, managed, `"model":`, `"`+backslashU+`006dodel":`),
		"an escape in the model":            swap(t, managed, `"openai/gpt-4o-mini"`, `"openai`+backslashU+`002fgpt-4o-mini"`),
		"an escaped solidus in the model":   swap(t, managed, `"openai/gpt-4o-mini"`, `"openai\/gpt-4o-mini"`),
		"an escaped quotation mark":         swap(t, managed, `"openai/gpt-4o-mini"`, `"openai\"gpt-4o-mini"`),
		"a raw line break in the model":     swap(t, managed, `"openai/gpt-4o-mini"`, "\"openai\ngpt-4o-mini\""),
		"a model that is not ASCII":         swap(t, managed, `"openai/gpt-4o-mini"`, "\"openai/gpt-4o-min\u00ef\""),
		"a model as a number":               swap(t, managed, `"openai/gpt-4o-mini"`, `7`),
		"a model as null":                   swap(t, managed, `"openai/gpt-4o-mini"`, `null`),
		"a count with a leading zero":       swap(t, managed, `"count":2,`, `"count":02,`),
		"a count with a sign":               swap(t, managed, `"count":2,`, `"count":+2,`),
		"a negative count":                  swap(t, managed, `"count":2,`, `"count":-2,`),
		"a count with a fraction":           swap(t, managed, `"count":2,`, `"count":2.0,`),
		"a count with an exponent":          swap(t, managed, `"count":2,`, `"count":2e0,`),
		"a count as text":                   swap(t, managed, `"count":2,`, `"count":"2",`),
		"a count over 2^53":                 swap(t, managed, `"count":2,`, `"count":9007199254740993,`),
		"a count of seventeen digits":       swap(t, managed, `"count":2,`, `"count":10000000000000000,`),
		"an epoch in upper case":            swap(t, managed, `0a0b0c0d0e0f"}`, `0A0B0C0D0E0F"}`),
		"an epoch one digit short":          swap(t, managed, `0a0b0c0d0e0f"}`, `0a0b0c0d0e0"}`),
		"terms on a managed job":            swap(t, managed, epochField+`}`, epochField+`,"pool":{"order_id":"o","grade":"g","limit_bps":1,"lifetime_seconds":82800,"on_deadline":"spot","min_privacy":"open","max_price":"1%","finish_within":"23h","instant":false}}`),
		"a Pool job without terms":          pool[:bytes.Index(pool, []byte(`,"pool":`))+0],
		"a Pool job with empty terms":       append(bytes.Clone(pool[:bytes.Index(pool, []byte(`,"pool":`))]), []byte(`,"pool":{}}`)...),
		"terms as null":                     append(bytes.Clone(pool[:bytes.Index(pool, []byte(`,"pool":`))]), []byte(`,"pool":null}`)...),
		"terms without the grade":           swap(t, pool, `"grade":"efficient",`, ``),
		"terms with one field more":         swap(t, pool, `"instant":false}}`, `"instant":false,"x":1}}`),
		"terms without instant":             swap(t, pool, `,"instant":false}}`, `}}`),
		"instant as a number":               swap(t, pool, `"instant":false}}`, `"instant":0}}`),
		"instant as text":                   swap(t, pool, `"instant":false}}`, `"instant":"false"}}`),
		"instant as null":                   swap(t, pool, `"instant":false}}`, `"instant":null}}`),
		"instant in upper case":             swap(t, pool, `"instant":false}}`, `"instant":False}}`),
		"instant with something after it":   swap(t, pool, `"instant":false}}`, `"instant":falsely}}`),
		"instant twice":                     swap(t, pool, `"instant":false}}`, `"instant":false,"instant":false}}`),
		"instant before the finish time":    swap(t, pool, `"finish_within":"7d","instant":false`, `"instant":false,"finish_within":"7d"`),
		"terms in another order":            swap(t, pool, `"max_price":"25%","finish_within":"7d"`, `"finish_within":"7d","max_price":"25%"`),
		"terms with the grade twice":        swap(t, pool, `"grade":"efficient",`, `"grade":"efficient","grade":"efficient",`),
		"terms closed once":                 pool[:len(pool)-1],
		"terms closed three times":          append(bytes.Clone(pool), '}'),
		"a field after the terms":           swap(t, pool, `"instant":false}}`, `"instant":false},"x":1}`),
		"a price limit with a leading zero": swap(t, pool, `"limit_bps":2500`, `"limit_bps":02500`),
	}
	wrong["a Pool job without terms"] = append(bytes.Clone(wrong["a Pool job without terms"]), '}')
	for name, input := range wrong {
		if bytes.Equal(input, managed) || bytes.Equal(input, pool) {
			t.Fatalf("%s: the case does not change the manifest", name)
		}
		if m, err := ParseManifest(input); err == nil {
			t.Errorf("%s: accepted as %+v", name, m)
		}
	}
}

func TestManifestSizeIsCheckedFirst(t *testing.T) {
	if MaxManifestBytes != 16<<10 {
		t.Fatalf("MaxManifestBytes is %d, want 16 KiB", MaxManifestBytes)
	}
	// Over the limit is the answer whatever the bytes are.
	over := bytes.Repeat([]byte{'x'}, MaxManifestBytes+1)
	if _, err := ParseManifest(over); !errors.Is(err, ErrTooLarge) {
		t.Errorf("bytes over the limit: %v", err)
	}
	if _, err := ParseManifest(over[:MaxManifestBytes]); !errors.Is(err, ErrSpelling) {
		t.Errorf("bytes of exactly the limit that are no manifest: %v", err)
	}
	// A valid manifest padded past the limit is over the limit too.
	padded := append([]byte(managedManifestText), bytes.Repeat([]byte{' '}, MaxManifestBytes)...)
	if _, err := ParseManifest(padded); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a manifest with white space past the limit: %v", err)
	}
	// The largest manifest this code can write is far inside the limit.
	largest := poolManifest()
	largest.Endpoint = strings.Repeat("e", MaxEndpointBytes)
	largest.Model = strings.Repeat("m", MaxModelBytes)
	largest.Count, largest.CreatedAt = maxInteger, maxInteger-largest.Pool.LifetimeSeconds-poolDeadlineMarginSeconds
	largest.DeadlineBound = maxInteger
	terms := strings.Repeat("t", maxTermBytes)
	largest.Pool.OrderID, largest.Pool.Grade, largest.Pool.OnDeadline = terms, terms, terms
	largest.Pool.MinPrivacy, largest.Pool.MaxPrice, largest.Pool.FinishWithin = terms, terms, terms
	largest.Pool.LimitBPS = maxInteger
	plaintext := mustBytes(t)(largest.Encode())
	if len(plaintext) > MaxManifestBytes/4 {
		t.Errorf("the largest manifest is %d bytes", len(plaintext))
	}
	roundTrip(t, largest)
}
