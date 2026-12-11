package custody

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testdata/shadow_facts_vectors.json holds fixed vectors for the shadow fact
// snapshot of Appendix B: the facts word bit by bit, the signature input,
// signed snapshots, every spelling the reader refuses, the objects' names,
// the sample minutes and a collector's bounds. They are made here from fixed
// seeds; tools/test_shadow_facts.py checks a second implementation against
// them. Every expected outcome below is written by hand, and the vectors are
// only written when the code gives that outcome. To write the file again after
// a deliberate change of the format:
//
//	go test ./internal/custody -run TestShadowFactsVectors -update-vectors
const shadowVectorsPath = "testdata/shadow_facts_vectors.json"

type shadowVectorFile struct {
	Note          string                     `json:"note"`
	Label         string                     `json:"label"`
	Limits        shadowVectorLimits         `json:"limits"`
	Identities    []shadowVectorIdentity     `json:"identities"`
	Tokens        []shadowVectorToken        `json:"tokens"`
	Bits          []shadowVectorBit          `json:"bits"`
	Snapshots     []shadowVectorSnapshot     `json:"snapshots"`
	Changes       []shadowVectorChange       `json:"changes"`
	Names         []shadowVectorName         `json:"names"`
	HourSamples   []shadowVectorHourSample   `json:"hour_samples"`
	ClosedSamples []shadowVectorClosedSample `json:"closed_samples"`
	Bounds        []shadowVectorBounds       `json:"bounds"`
	Freshness     []shadowVectorFreshness    `json:"freshness"`
	Mutations     shadowVectorMutations      `json:"mutations"`
}

type shadowVectorLimits struct {
	SnapshotBytes int   `json:"snapshot_bytes"`
	TokenBytes    int   `json:"token_bytes"`
	MaxInteger    int64 `json:"max_integer"`
}

// shadowVectorIdentity is a boot's card and the seed of its identity key.
type shadowVectorIdentity struct {
	Name        string `json:"name"`
	SignSeedHex string `json:"sign_seed_hex"`
	BootID      BootID `json:"boot_id"`
	SignPubHex  string `json:"sign_pub_hex"`
	KEMPubB64   string `json:"kem_pub_b64"`
	BindingHex  string `json:"binding_hex"`
}

// shadowVectorToken is a card's token text: Text, or Fill repeated Count
// times.
type shadowVectorToken struct {
	Name      string `json:"name"`
	Text      string `json:"text,omitempty"`
	Fill      string `json:"fill,omitempty"`
	Count     int    `json:"count,omitempty"`
	SHA256Hex string `json:"sha256_hex"`
}

// shadowVectorBit names the fact of one bit of the word.
type shadowVectorBit struct {
	Bit       int    `json:"bit"`
	Fact      string `json:"fact"`
	Operation string `json:"operation,omitempty"`
	Kind      string `json:"kind,omitempty"`
}

// shadowVectorSnapshot is a snapshot signed with an identity's key over a
// token, a minute and facts. Outcome says whether the reader accepts it;
// one it refuses is refused at Stage, though its signature is right. Text is
// the snapshot itself, given for some; SHA256Hex pins every one.
type shadowVectorSnapshot struct {
	Case              string `json:"case"`
	Identity          string `json:"identity"`
	Token             string `json:"token"`
	SampleMinute      int64  `json:"sample_minute"`
	Facts             string `json:"facts"`
	SignatureInputHex string `json:"signature_input_hex"`
	SignatureHex      string `json:"signature_hex"`
	Length            int    `json:"length"`
	SHA256Hex         string `json:"sha256_hex"`
	Text              string `json:"text,omitempty"`
	Outcome           string `json:"outcome"`
	Stage             string `json:"stage,omitempty"`
	Name              string `json:"name,omitempty"`
}

// shadowVectorChange is the first snapshot with edits made in order, each at
// a byte offset of the bytes as the edits before it left them: Remove bytes
// taken out, then the bytes of InsertHex and Fill repeated FillCount times
// put in. The reader refuses the result at Stage: size (before parsing),
// parse, or verify (the signature).
type shadowVectorChange struct {
	Case      string             `json:"case"`
	Edits     []shadowVectorEdit `json:"edits"`
	Length    int                `json:"length"`
	SHA256Hex string             `json:"sha256_hex"`
	Stage     string             `json:"stage"`
}

type shadowVectorEdit struct {
	At        int    `json:"at"`
	Remove    int    `json:"remove"`
	InsertHex string `json:"insert_hex,omitempty"`
	Fill      string `json:"fill,omitempty"`
	FillCount int    `json:"fill_count,omitempty"`
}

// shadowVectorName is a name and the signed fields it is checked against:
// Built is the name made from them, empty when they have none.
type shadowVectorName struct {
	Case         string `json:"case"`
	Name         string `json:"name"`
	BootID       BootID `json:"boot_id"`
	SampleMinute int64  `json:"sample_minute"`
	Facts        string `json:"facts"`
	Built        string `json:"built"`
	Accepted     bool   `json:"accepted"`
}

// shadowVectorHourSample is a periodic tick for the mark: the clock read
// before and after the one load, which returns Facts.
type shadowVectorHourSample struct {
	Case        string `json:"case"`
	Mark        int64  `json:"mark"`
	BeforeUnix  int64  `json:"before_unix"`
	BeforeNanos int64  `json:"before_nanos"`
	AfterUnix   int64  `json:"after_unix"`
	AfterNanos  int64  `json:"after_nanos"`
	Facts       string `json:"facts"`
	Taken       bool   `json:"taken"`
}

type shadowVectorClosedSample struct {
	Case         string `json:"case"`
	BeforeUnix   int64  `json:"before_unix"`
	BeforeNanos  int64  `json:"before_nanos"`
	AfterUnix    int64  `json:"after_unix"`
	AfterNanos   int64  `json:"after_nanos"`
	Facts        string `json:"facts"`
	Taken        bool   `json:"taken"`
	SampleMinute int64  `json:"sample_minute"`
}

// shadowVectorBounds is where a collector places a sample of the minute, in
// Unix seconds, both included; Valid is false for a minute out of range.
type shadowVectorBounds struct {
	SampleMinute int64 `json:"sample_minute"`
	Valid        bool  `json:"valid"`
	EarliestUnix int64 `json:"earliest_unix"`
	LatestUnix   int64 `json:"latest_unix"`
}

// shadowVectorMutations is a differential of the two readers over many
// changes of the first snapshot (shadowMutations), each read without its
// signature check: how many there are, how many are read, and the SHA-256 of
// their outcomes in order, one byte each, "1" read and "0" refused.
type shadowVectorMutations struct {
	BytesHex       string `json:"bytes_hex"`
	KEMPubStride   int    `json:"kem_pub_stride"`
	Count          int    `json:"count"`
	Read           int    `json:"read"`
	OutcomesSHA256 string `json:"outcomes_sha256"`
}

type shadowVectorFreshness struct {
	Case         string `json:"case"`
	SampleMinute int64  `json:"sample_minute"`
	ReceiptUnix  int64  `json:"receipt_unix"`
	ReceiptNanos int64  `json:"receipt_nanos"`
	Fresh        bool   `json:"fresh"`
}

// The fixed inputs of the vectors.
const (
	shadowVectorMinute       int64  = 30_000_000 // 2027-01-15T08:00Z, an hour mark
	shadowVectorFacts        uint32 = 0x0105afff // every seen, four ok, disqualified
	shadowVectorAttestation1        = "aGVhZGVy.cGF5bG9hZA.c2lnbmF0dXJl"
	shadowVectorAttestation2        = "aGVhZGVy.cGF5bG9hZA.YW5vdGhlciBzaWduYXR1cmU"
)

// shadowStage is where the reader refused a snapshot: "" when it did not.
func shadowStage(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errTooLarge):
		return "size"
	case errors.Is(err, errShadowSignature):
		return "verify"
	default:
		return "parse"
	}
}

func shadowFactsHex(facts uint32) string {
	return fmt.Sprintf("%08x", facts)
}

// signShadowForVector signs a snapshot over any facts and minute, as the
// writer would sign valid ones. BuildShadowSnapshot refuses invalid facts;
// the vectors carry them correctly signed, so that a reader is seen to
// refuse them for the facts alone.
func signShadowForVector(t *testing.T, identity *Identity, token []byte, minute int64, facts uint32) (input, signature, snapshot []byte) {
	t.Helper()
	input, err := shadowFactsInput(identity.binding, token, minute, facts)
	if err != nil {
		t.Fatal(err)
	}
	signature = ed25519.Sign(identity.secret().signKey, input)
	snapshot, err = json.Marshal(shadowSnapshotWire{
		V: shadowSnapshotVersion, SampleMinute: minute, Facts: shadowFactsWord(facts),
		Card: wireCard(identity.Card(token)), Sig: signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	return input, signature, snapshot
}

// shadowMutationBytes and shadowMutationStride make the changes of
// shadowMutations.
var shadowMutationBytes = []byte{' ', '\n', '0', '9', 'a', 'A', '"', '\\', '+', '='}

const shadowMutationStride = 41

// shadowMutations hands each change of a snapshot to visit, in this order:
// for every byte, the byte replaced by each of shadowMutationBytes and then
// by itself plus one (modulo 256), each followed by the snapshot with that
// byte put before it, a byte equal to the one in place skipped; then the
// byte removed. Inside the base64 of the hand-off key only every
// shadowMutationStride-th offset is changed: the rest is more of the same,
// and each read of a key costs its expansion.
func shadowMutations(base []byte, visit func([]byte)) {
	kemPub := bytes.Index(base, []byte(`"kem_pub":"`)) + len(`"kem_pub":"`)
	kemEnd := kemPub + bytes.IndexByte(base[kemPub:], '"')
	for i := range base {
		if i > kemPub && i < kemEnd && i%shadowMutationStride != 0 {
			continue
		}
		for _, b := range append(bytes.Clone(shadowMutationBytes), base[i]+1) {
			if b == base[i] {
				continue
			}
			replaced := bytes.Clone(base)
			replaced[i] = b
			visit(replaced)
			visit(slices.Insert(bytes.Clone(base), i, b))
		}
		visit(slices.Delete(bytes.Clone(base), i, i+1))
	}
}

// shadowEditor makes a change of a snapshot and records its edits.
type shadowEditor struct {
	t     *testing.T
	buf   []byte
	edits []shadowVectorEdit
}

func newShadowEditor(t *testing.T, base []byte) *shadowEditor {
	return &shadowEditor{t: t, buf: bytes.Clone(base)}
}

func (e *shadowEditor) at(at, remove int, insert []byte, fill string, count int) *shadowEditor {
	e.t.Helper()
	if at < 0 || remove < 0 || at+remove > len(e.buf) || len(fill) > 1 {
		e.t.Fatalf("edit at %d removing %d of %d bytes", at, remove, len(e.buf))
	}
	next := append([]byte{}, e.buf[:at]...)
	next = append(next, insert...)
	next = append(next, bytes.Repeat([]byte(fill), count)...)
	e.buf = append(next, e.buf[at+remove:]...)
	edit := shadowVectorEdit{At: at, Remove: remove, InsertHex: hex.EncodeToString(insert)}
	if count > 0 {
		edit.Fill, edit.FillCount = fill, count
	}
	e.edits = append(e.edits, edit)
	return e
}

// replace changes the one occurrence of old, recording only the bytes that
// differ.
func (e *shadowEditor) replace(old, replacement string) *shadowEditor {
	e.t.Helper()
	if n := bytes.Count(e.buf, []byte(old)); n != 1 {
		e.t.Fatalf("%q occurs %d times", old, n)
	}
	prefix := 0
	for prefix < len(old) && prefix < len(replacement) && old[prefix] == replacement[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(old)-prefix && suffix < len(replacement)-prefix && old[len(old)-1-suffix] == replacement[len(replacement)-1-suffix] {
		suffix++
	}
	at := bytes.Index(e.buf, []byte(old)) + prefix
	return e.at(at, len(old)-prefix-suffix, []byte(replacement[prefix:len(replacement)-suffix]), "", 0)
}

// fill replaces the one occurrence of old with one character repeated.
func (e *shadowEditor) fill(old, character string, count int) *shadowEditor {
	e.t.Helper()
	if n := bytes.Count(e.buf, []byte(old)); n != 1 {
		e.t.Fatalf("%q occurs %d times", old, n)
	}
	return e.at(bytes.Index(e.buf, []byte(old)), len(old), nil, character, count)
}

func buildShadowVectors(t *testing.T) shadowVectorFile {
	t.Helper()
	identityA := vectorIdentity(t)
	identityB, err := NewIdentity(newTestRand("shadow facts identity b"))
	if err != nil {
		t.Fatal(err)
	}
	identities := map[string]*Identity{"a": identityA, "b": identityB}
	long := strings.Repeat("A", maxTokenBytes)
	tokens := map[string]string{"t1": shadowVectorAttestation1, "t2": shadowVectorAttestation2, "long": long}

	out := shadowVectorFile{
		Note: "Fixed vectors of the shadow fact snapshot (docs/design/sealed-batches.md, \"What shadow reports\" and Appendix B). " +
			"Made by enclave-go/internal/custody/shadowfacts_vectors_test.go from fixed seeds; checked against a second implementation by tools/test_shadow_facts.py. " +
			"The seeds are of test identities only. Hex is lower case; base64 is standard with padding; a time is Unix seconds and nanoseconds. " +
			"A change is the first snapshot with its edits made in order, each at a byte offset of the bytes as the edits before it left them: " +
			"remove bytes taken out, then insert_hex and fill repeated fill_count times put in.",
		Label:  labelShadowFacts,
		Limits: shadowVectorLimits{SnapshotBytes: maxShadowSnapshotBytes, TokenBytes: maxTokenBytes, MaxInteger: maxInteger},
	}
	for _, name := range []string{"a", "b"} {
		identity := identities[name]
		binding := identity.Binding()
		out.Identities = append(out.Identities, shadowVectorIdentity{
			Name: name, SignSeedHex: hexOf(identity.secret().signKey.Seed()), BootID: identity.BootID(),
			SignPubHex: hexOf(identity.signPub), KEMPubB64: base64.StdEncoding.EncodeToString(identity.kemPub),
			BindingHex: hexOf(binding[:]),
		})
	}
	for _, name := range []string{"t1", "t2", "long"} {
		sum := sha256.Sum256([]byte(tokens[name]))
		token := shadowVectorToken{Name: name, SHA256Hex: hexOf(sum[:])}
		if name == "long" {
			token.Fill, token.Count = "A", len(long)
		} else {
			token.Text = tokens[name]
		}
		out.Tokens = append(out.Tokens, token)
	}

	// The bits, named by hand from Appendix B.
	cells := []string{"create/managed", "create/pool", "read/managed", "read/pool", "claim/managed", "claim/pool",
		"rewrite/managed", "rewrite/pool", "finishing/managed", "finishing/pool", "recovery/managed", "recovery/pool"}
	for bit := range 32 {
		vector := shadowVectorBit{Bit: bit}
		switch {
		case bit < 12:
			vector.Fact = "seen"
			vector.Operation, vector.Kind, _ = strings.Cut(cells[bit], "/")
		case bit < 24:
			vector.Fact = "ok"
			vector.Operation, vector.Kind, _ = strings.Cut(cells[bit-12], "/")
		case bit == 24:
			vector.Fact = "disqualified"
		case bit == 25:
			vector.Fact = "closed"
		default:
			vector.Fact = "reserved"
		}
		out.Bits = append(out.Bits, vector)
	}

	// Signed snapshots. Each outcome and stage is written by hand.
	type snapshotCase struct {
		name, identity, token string
		minute                int64
		facts                 uint32
		accepted              bool
		text                  bool
	}
	hourName := func(minute int64) string {
		return shadowObjectPrefix + identityA.BootID().String() + "/hour/" + strconv.FormatInt(minute, 10) + ".json"
	}
	closedName := shadowObjectPrefix + identityA.BootID().String() + "/closed.json"
	cases := []snapshotCase{
		{"a periodic snapshot", "a", "t1", shadowVectorMinute, shadowVectorFacts, true, true},
		{"a closed snapshot between hour marks", "a", "t1", shadowVectorMinute + 17, shadowVectorFacts | shadowFactsClosed, true, true},
		{"a closed snapshot on an hour mark", "a", "t1", shadowVectorMinute + 60, 0x02000fff, true, false},
		{"the same facts with another token", "a", "t2", shadowVectorMinute, shadowVectorFacts, true, false},
		{"the same facts from another boot", "b", "t1", shadowVectorMinute, shadowVectorFacts, true, false},
		{"a token of exactly 64 KiB", "a", "long", shadowVectorMinute, shadowVectorFacts, true, false},
		{"nothing yet", "a", "t1", shadowVectorMinute, 0, true, false},
		{"every fact but closed", "a", "t1", shadowVectorMinute, 0x01ffffff, true, false},
		{"every fact", "a", "t1", shadowVectorMinute + 1, 0x03ffffff, true, false},
		{"the first minute", "a", "t1", 0, 0, true, false},
		{"the last minute, closed", "a", "t1", maxInteger, shadowFactsClosed, true, false},
		{"every ok without one seen bit", "a", "t1", shadowVectorMinute, 0x00fff7ff, false, false},
	}
	for bit := range 32 {
		valid := bit < 12 || bit == 24 || bit == 25
		cases = append(cases, snapshotCase{fmt.Sprintf("bit %d alone", bit), "a", "t1", shadowVectorMinute, 1 << bit, valid, false})
		if bit >= 12 && bit < 24 {
			cases = append(cases, snapshotCase{fmt.Sprintf("bit %d with its seen bit", bit), "a", "t1", shadowVectorMinute, 1<<bit | 1<<(bit-12), true, false})
		}
	}
	for _, c := range cases {
		identity := identities[c.identity]
		input, signature, snapshot := signShadowForVector(t, identity, []byte(tokens[c.token]), c.minute, c.facts)
		vector := shadowVectorSnapshot{
			Case: c.name, Identity: c.identity, Token: c.token, SampleMinute: c.minute, Facts: shadowFactsHex(c.facts),
			SignatureInputHex: hexOf(input), SignatureHex: hexOf(signature), Length: len(snapshot),
		}
		sum := sha256.Sum256(snapshot)
		vector.SHA256Hex = hexOf(sum[:])
		if c.text {
			vector.Text = string(snapshot)
		}
		verified, err := VerifyShadowSnapshot(snapshot)
		built, buildErr := BuildShadowSnapshot(identity, []byte(tokens[c.token]), c.minute, c.facts)
		if c.accepted {
			if err != nil || buildErr != nil || !bytes.Equal(built, snapshot) {
				t.Fatalf("%s: verify %v, build %v", c.name, err, buildErr)
			}
			if verified.SampleMinute != c.minute || verified.Facts != c.facts || verified.Binding != identity.Binding() ||
				verified.Card.BootID != identity.BootID() || string(verified.Card.Token) != tokens[c.token] {
				t.Fatalf("%s: verified %+v", c.name, verified)
			}
			vector.Outcome = "accepted"
			vector.Name, err = ShadowSnapshotName(verified.Card.BootID, verified.SampleMinute, verified.Facts)
			if err != nil {
				t.Fatalf("%s: name: %v", c.name, err)
			}
			if c.identity == "a" {
				want := closedName
				if c.facts&shadowFactsClosed == 0 {
					want = hourName(c.minute)
				}
				if vector.Name != want {
					t.Fatalf("%s: name %s, want %s", c.name, vector.Name, want)
				}
			}
		} else {
			if shadowStage(err) != "parse" || !errors.Is(err, errShadowFacts) || buildErr == nil {
				t.Fatalf("%s: verify %v, build %v", c.name, err, buildErr)
			}
			vector.Outcome, vector.Stage = "refused", "parse"
		}
		out.Snapshots = append(out.Snapshots, vector)
	}

	// Changes of the first snapshot, each refused at the stage written here.
	_, _, base := signShadowForVector(t, identityA, []byte(shadowVectorAttestation1), shadowVectorMinute, shadowVectorFacts)
	text := string(base)
	signPub := base64.StdEncoding.EncodeToString(identityA.signPub)
	kemPub := base64.StdEncoding.EncodeToString(identityA.kemPub)
	sig := text[strings.Index(text, `"sig":"`)+len(`"sig":"`) : len(text)-2]
	boot := identityA.BootID().String()
	cardStart := strings.Index(text, `"card":`)
	sigStart := strings.Index(text, `,"sig":`)
	tokenAt := strings.Index(text, shadowVectorAttestation1)
	flipLowBit := func(s string, at int) string {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		return s[:at] + string(alphabet[strings.IndexByte(alphabet, s[at])|1]) + s[at+1:]
	}
	notXWing := bytes.Clone(identityA.kemPub)
	notXWing[0], notXWing[1], notXWing[2] = 0xff, 0xff, 0xff
	// Another X-Wing public key: one byte of its X25519 part changed.
	otherKEM := bytes.Clone(identityA.kemPub)
	otherKEM[1200] ^= 0x01
	escaped := func(c byte) string { return fmt.Sprintf(`\u%04x`, c) }
	otherSig := "B" + sig[1:]
	if sig[0] == 'B' {
		otherSig = "C" + sig[1:]
	}
	type changeCase struct {
		name  string
		edit  func(e *shadowEditor)
		stage string
	}
	changes := []changeCase{
		// Size, before anything is parsed.
		{"one byte over the outer limit", func(e *shadowEditor) {
			e.fill(shadowVectorAttestation1, "A", maxShadowSnapshotBytes+1-len(base)+len(shadowVectorAttestation1))
		}, "size"},
		{"far over the outer limit", func(e *shadowEditor) { e.at(len(base), 0, nil, " ", 2*maxShadowSnapshotBytes) }, "size"},
		{"exactly the outer limit, with a token over its own", func(e *shadowEditor) {
			e.fill(shadowVectorAttestation1, "A", maxShadowSnapshotBytes-len(base)+len(shadowVectorAttestation1))
		}, "parse"},
		// The token's own limits and alphabet.
		{"a token one byte over 64 KiB", func(e *shadowEditor) { e.fill(shadowVectorAttestation1, "A", maxTokenBytes+1) }, "parse"},
		{"an empty token", func(e *shadowEditor) { e.replace(`"token":"`+shadowVectorAttestation1+`"`, `"token":""`) }, "parse"},
		{"a token with a character outside its alphabet", func(e *shadowEditor) { e.at(tokenAt+3, 0, []byte("+"), "", 0) }, "parse"},
		{"a token with a character that is not ASCII", func(e *shadowEditor) { e.at(tokenAt+3, 0, []byte{0xc3, 0xa9}, "", 0) }, "parse"},
		{"a token with a byte that is not UTF-8", func(e *shadowEditor) { e.at(tokenAt+3, 0, []byte{0xff}, "", 0) }, "parse"},
		{"a token with an escape", func(e *shadowEditor) { e.at(tokenAt, 1, []byte(escaped(shadowVectorAttestation1[0])), "", 0) }, "parse"},
		{"a token that is not a string", func(e *shadowEditor) { e.replace(`"`+shadowVectorAttestation1+`"`, `true`) }, "parse"},
		// Missing, extra, duplicate and reordered fields.
		{"no facts", func(e *shadowEditor) { e.replace(`"facts":"0105afff",`, ``) }, "parse"},
		{"no sig", func(e *shadowEditor) { e.at(sigStart, len(text)-1-sigStart, nil, "", 0) }, "parse"},
		{"a card without its token", func(e *shadowEditor) { e.replace(`,"token":"`+shadowVectorAttestation1+`"`, ``) }, "parse"},
		{"an extra field at the end", func(e *shadowEditor) { e.at(len(base)-1, 0, []byte(`,"x":1`), "", 0) }, "parse"},
		{"an extra field in the card", func(e *shadowEditor) { e.at(sigStart-1, 0, []byte(`,"x":1`), "", 0) }, "parse"},
		{"a duplicate field", func(e *shadowEditor) { e.at(1, 0, []byte(`"v":1,`), "", 0) }, "parse"},
		{"a duplicate card field", func(e *shadowEditor) {
			e.replace(`{"boot_id":"`+boot+`"`, `{"boot_id":"`+boot+`","boot_id":"`+boot+`"`)
		}, "parse"},
		{"sample_minute after facts", func(e *shadowEditor) {
			e.replace(`"sample_minute":30000000,"facts":"0105afff"`, `"facts":"0105afff","sample_minute":30000000`)
		}, "parse"},
		{"sign_pub before boot_id", func(e *shadowEditor) {
			e.replace(`"boot_id":"`+boot+`","sign_pub":"`+signPub+`"`, `"sign_pub":"`+signPub+`","boot_id":"`+boot+`"`)
		}, "parse"},
		{"sig before card", func(e *shadowEditor) {
			e.at(cardStart, 0, []byte(`"sig":"`+sig+`",`), "", 0)
			e.at(sigStart+len(sig)+len(`"sig":"",`), len(sig)+len(`,"sig":""`), nil, "", 0)
		}, "parse"},
		// White space.
		{"a space before the object", func(e *shadowEditor) { e.at(0, 0, []byte(" "), "", 0) }, "parse"},
		{"a space after the opening brace", func(e *shadowEditor) { e.at(1, 0, []byte(" "), "", 0) }, "parse"},
		{"a space after a colon", func(e *shadowEditor) { e.replace(`"v":1`, `"v": 1`) }, "parse"},
		{"a space after a comma", func(e *shadowEditor) { e.replace(`1,"sample_minute"`, `1, "sample_minute"`) }, "parse"},
		{"a tab in the card", func(e *shadowEditor) { e.replace(`{"boot_id"`, "{\t\"boot_id\"") }, "parse"},
		{"a line break at the end", func(e *shadowEditor) { e.at(len(base), 0, []byte("\n"), "", 0) }, "parse"},
		// Escapes.
		{"an escape in a key", func(e *shadowEditor) { e.replace(`"v":1`, `"`+escaped('v')+`":1`) }, "parse"},
		{"an escape in the facts", func(e *shadowEditor) { e.replace(`"0105afff"`, `"0105af`+escaped('f')+`f"`) }, "parse"},
		{"an escape in the boot id", func(e *shadowEditor) { e.replace(`"`+boot+`"`, `"`+escaped(boot[0])+boot[1:]+`"`) }, "parse"},
		{"an escape in the signature", func(e *shadowEditor) { e.replace(`"`+sig+`"`, `"`+escaped(sig[0])+sig[1:]+`"`) }, "parse"},
		// Numbers.
		{"v with a leading zero", func(e *shadowEditor) { e.replace(`"v":1`, `"v":01`) }, "parse"},
		{"v as a fraction", func(e *shadowEditor) { e.replace(`"v":1`, `"v":1.0`) }, "parse"},
		{"v with an exponent", func(e *shadowEditor) { e.replace(`"v":1`, `"v":1e0`) }, "parse"},
		{"v with a plus sign", func(e *shadowEditor) { e.replace(`"v":1`, `"v":+1`) }, "parse"},
		{"v as a string", func(e *shadowEditor) { e.replace(`"v":1`, `"v":"1"`) }, "parse"},
		{"v of 2", func(e *shadowEditor) { e.replace(`"v":1`, `"v":2`) }, "parse"},
		{"v of null", func(e *shadowEditor) { e.replace(`"v":1`, `"v":null`) }, "parse"},
		{"sample_minute with a leading zero", func(e *shadowEditor) { e.replace(`:30000000,`, `:030000000,`) }, "parse"},
		{"sample_minute below zero", func(e *shadowEditor) { e.replace(`:30000000,`, `:-30000000,`) }, "parse"},
		{"sample_minute of minus zero", func(e *shadowEditor) { e.replace(`:30000000,`, `:-0,`) }, "parse"},
		{"sample_minute as a fraction", func(e *shadowEditor) { e.replace(`:30000000,`, `:30000000.0,`) }, "parse"},
		{"sample_minute of 2^53+1", func(e *shadowEditor) { e.replace(`:30000000,`, `:9007199254740993,`) }, "parse"},
		{"sample_minute of 2^64", func(e *shadowEditor) { e.replace(`:30000000,`, `:18446744073709551616,`) }, "parse"},
		// Hex.
		{"the facts in upper case", func(e *shadowEditor) { e.replace(`"0105afff"`, `"0105AFFF"`) }, "parse"},
		{"the facts with seven digits", func(e *shadowEditor) { e.replace(`"0105afff"`, `"105afff"`) }, "parse"},
		{"the facts with nine digits", func(e *shadowEditor) { e.replace(`"0105afff"`, `"00105afff"`) }, "parse"},
		{"the facts as a number", func(e *shadowEditor) { e.replace(`"0105afff"`, `17149951`) }, "parse"},
		{"the boot id in upper case", func(e *shadowEditor) { e.replace(`"`+boot+`"`, `"`+strings.ToUpper(boot)+`"`) }, "parse"},
		{"the boot id one digit short", func(e *shadowEditor) { e.replace(`"`+boot+`"`, `"`+boot[1:]+`"`) }, "parse"},
		// Base64.
		{"sign_pub without its padding", func(e *shadowEditor) { e.replace(`"`+signPub+`"`, `"`+strings.TrimRight(signPub, "=")+`"`) }, "parse"},
		{"sign_pub with a padding bit set", func(e *shadowEditor) { e.replace(`"`+signPub+`"`, `"`+flipLowBit(signPub, len(signPub)-2)+`"`) }, "parse"},
		{"sign_pub of 31 bytes", func(e *shadowEditor) {
			e.replace(`"`+signPub+`"`, `"`+base64.StdEncoding.EncodeToString(identityA.signPub[:31])+`"`)
		}, "parse"},
		{"kem_pub of one byte less", func(e *shadowEditor) {
			e.replace(`"`+kemPub+`"`, `"`+base64.StdEncoding.EncodeToString(identityA.kemPub[:len(identityA.kemPub)-1])+`"`)
		}, "parse"},
		{"kem_pub that is not an X-Wing public key", func(e *shadowEditor) {
			e.replace(`"`+kemPub+`"`, `"`+base64.StdEncoding.EncodeToString(notXWing)+`"`)
		}, "parse"},
		{"sig without its padding", func(e *shadowEditor) { e.replace(`"`+sig+`"`, `"`+strings.TrimRight(sig, "=")+`"`) }, "parse"},
		{"sig with a padding bit set", func(e *shadowEditor) { e.replace(`"`+sig+`"`, `"`+flipLowBit(sig, len(sig)-3)+`"`) }, "parse"},
		{"sig of 63 bytes", func(e *shadowEditor) {
			raw, _ := base64.StdEncoding.DecodeString(sig)
			e.replace(`"`+sig+`"`, `"`+base64.StdEncoding.EncodeToString(raw[:63])+`"`)
		}, "parse"},
		{"sig in the URL alphabet", func(e *shadowEditor) {
			raw, _ := base64.StdEncoding.DecodeString(sig)
			e.replace(`"`+sig+`"`, `"`+base64.URLEncoding.EncodeToString(raw)+`"`)
		}, "parse"},
		// Trailing bytes and other shapes.
		{"a byte after the object", func(e *shadowEditor) { e.at(len(base), 0, []byte("x"), "", 0) }, "parse"},
		{"a second object after the first", func(e *shadowEditor) { e.at(len(base), 0, []byte("{}"), "", 0) }, "parse"},
		{"an array", func(e *shadowEditor) { e.at(0, len(base), []byte("[]"), "", 0) }, "parse"},
		{"nothing", func(e *shadowEditor) { e.at(0, len(base), nil, "", 0) }, "parse"},
		// Well spelled and changed after signing.
		{"a changed token", func(e *shadowEditor) { e.replace(shadowVectorAttestation1, shadowVectorAttestation2) }, "verify"},
		{"a changed boot id", func(e *shadowEditor) { e.replace(`"`+boot+`"`, `"`+hexOf(identityB.bootID[:])+`"`) }, "verify"},
		{"a changed identity key", func(e *shadowEditor) {
			e.replace(`"`+signPub+`"`, `"`+base64.StdEncoding.EncodeToString(identityB.signPub)+`"`)
		}, "verify"},
		{"a changed hand-off key", func(e *shadowEditor) {
			e.replace(`"`+kemPub+`"`, `"`+base64.StdEncoding.EncodeToString(otherKEM)+`"`)
		}, "verify"},
		{"a changed minute", func(e *shadowEditor) { e.replace(`:30000000,`, `:30000060,`) }, "verify"},
		{"changed facts", func(e *shadowEditor) { e.replace(`"0105afff"`, `"0005afff"`) }, "verify"},
		{"a changed signature", func(e *shadowEditor) { e.replace(`"`+sig+`"`, `"`+otherSig+`"`) }, "verify"},
	}
	for _, c := range changes {
		e := newShadowEditor(t, base)
		c.edit(e)
		_, err := VerifyShadowSnapshot(e.buf)
		if got := shadowStage(err); got != c.stage {
			t.Fatalf("%s: refused at %q (%v), want %q", c.name, got, err, c.stage)
		}
		sum := sha256.Sum256(e.buf)
		out.Changes = append(out.Changes, shadowVectorChange{Case: c.name, Edits: e.edits, Length: len(e.buf), SHA256Hex: hexOf(sum[:]), Stage: c.stage})
	}

	// Names, each checked against the signed fields beside it.
	open, closed := shadowVectorFacts, shadowVectorFacts|shadowFactsClosed
	prefix := shadowObjectPrefix + boot
	type nameCase struct {
		name, candidate string
		boot            BootID
		minute          int64
		facts           uint32
		accepted        bool
	}
	names := []nameCase{
		{"a periodic snapshot's name", prefix + "/hour/30000000.json", identityA.bootID, shadowVectorMinute, open, true},
		{"the closed snapshot's name, between hour marks", prefix + "/closed.json", identityA.bootID, shadowVectorMinute + 17, closed, true},
		{"the closed snapshot's name, on an hour mark", prefix + "/closed.json", identityA.bootID, shadowVectorMinute, closed, true},
		{"the first minute", prefix + "/hour/0.json", identityA.bootID, 0, 0, true},
		{"another boot's name", shadowObjectPrefix + identityB.bootID.String() + "/hour/30000000.json", identityA.bootID, shadowVectorMinute, open, false},
		{"another minute", prefix + "/hour/30000060.json", identityA.bootID, shadowVectorMinute, open, false},
		{"the minute with a leading zero", prefix + "/hour/030000000.json", identityA.bootID, shadowVectorMinute, open, false},
		{"the minute zero with a leading zero", prefix + "/hour/00.json", identityA.bootID, 0, 0, false},
		{"the boot id in upper case", shadowObjectPrefix + strings.ToUpper(boot) + "/hour/30000000.json", identityA.bootID, shadowVectorMinute, open, false},
		{"the closed name of an open snapshot", prefix + "/closed.json", identityA.bootID, shadowVectorMinute, open, false},
		{"a periodic name of a closed snapshot on an hour mark", prefix + "/hour/30000000.json", identityA.bootID, shadowVectorMinute, closed, false},
		{"an open snapshot between hour marks", prefix + "/hour/30000017.json", identityA.bootID, shadowVectorMinute + 17, open, false},
		{"without .json", prefix + "/hour/30000000", identityA.bootID, shadowVectorMinute, open, false},
		{"with a slash at the end", prefix + "/hour/30000000.json/", identityA.bootID, shadowVectorMinute, open, false},
		{"with a slash at the start", "/" + prefix + "/hour/30000000.json", identityA.bootID, shadowVectorMinute, open, false},
		{"another version", "trustedrouter-custody/v2/shadow/" + boot + "/hour/30000000.json", identityA.bootID, shadowVectorMinute, open, false},
		{"hours for hour", prefix + "/hours/30000000.json", identityA.bootID, shadowVectorMinute, open, false},
		{"a folder more", prefix + "/hour/x/30000000.json", identityA.bootID, shadowVectorMinute, open, false},
		{"facts with a reserved bit", prefix + "/hour/30000000.json", identityA.bootID, shadowVectorMinute, open | 1<<26, false},
		{"a minute past the range", prefix + "/closed.json", identityA.bootID, maxInteger + 1, closed, false},
	}
	for _, c := range names {
		built, buildErr := ShadowSnapshotName(c.boot, c.minute, c.facts)
		if buildErr != nil {
			built = ""
		}
		err := CheckShadowSnapshotName(c.candidate, ShadowSnapshot{SampleMinute: c.minute, Facts: c.facts, Card: PeerCard{BootID: c.boot}})
		if (err == nil) != c.accepted || (c.accepted && built != c.candidate) {
			t.Fatalf("%s: built %q, check %v", c.name, built, err)
		}
		out.Names = append(out.Names, shadowVectorName{Case: c.name, Name: c.candidate, BootID: c.boot, SampleMinute: c.minute,
			Facts: shadowFactsHex(c.facts), Built: built, Accepted: c.accepted})
	}

	// Ticks of the hour mark whose first minute is shadowVectorMinute, which
	// starts at testStart.
	type tick struct {
		name          string
		mark          int64
		before, after time.Time
		facts         uint32
		taken         bool
		closedMinute  int64
	}
	at := func(seconds, nanos int64) time.Time { return time.Unix(seconds, nanos) }
	hourTicks := []tick{
		{name: "both readings in the mark's minute", mark: shadowVectorMinute, before: at(testStart, 0), after: at(testStart+59, 999_999_999), facts: open, taken: true},
		{name: "the second reading in the next minute", mark: shadowVectorMinute, before: at(testStart+59, 999_999_999), after: at(testStart+60, 0), facts: open},
		{name: "both readings in the next minute", mark: shadowVectorMinute, before: at(testStart+60, 0), after: at(testStart+60, 1), facts: open},
		{name: "both readings an hour late", mark: shadowVectorMinute, before: at(testStart+3600, 0), after: at(testStart+3600, 0), facts: open},
		{name: "the first reading in the minute before", mark: shadowVectorMinute, before: at(testStart-1, 999_999_999), after: at(testStart, 0), facts: open},
		{name: "a mark that is not on the hour", mark: shadowVectorMinute + 1, before: at(testStart+60, 0), after: at(testStart+60, 0), facts: open},
		{name: "the facts of a closed boot", mark: shadowVectorMinute, before: at(testStart, 0), after: at(testStart, 0), facts: closed},
		{name: "facts with a reserved bit", mark: shadowVectorMinute, before: at(testStart, 0), after: at(testStart, 0), facts: open | 1<<31},
		{name: "facts with an ok bit without its seen bit", mark: shadowVectorMinute, before: at(testStart, 0), after: at(testStart, 0), facts: 1 << 12},
		{name: "the first mark", mark: 0, before: at(0, 0), after: at(59, 0), facts: 0, taken: true},
		{name: "a reading before 1970", mark: 0, before: at(-1, 999_999_999), after: at(0, 0), facts: 0},
	}
	for _, c := range hourTicks {
		facts, taken := ShadowHourSample(shadowTestClock(c.before, c.after), c.mark, func() uint32 { return c.facts })
		if taken != c.taken || (taken && facts != c.facts) {
			t.Fatalf("%s: taken %v with %08x", c.name, taken, facts)
		}
		out.HourSamples = append(out.HourSamples, shadowVectorHourSample{Case: c.name, Mark: c.mark,
			BeforeUnix: c.before.Unix(), BeforeNanos: int64(c.before.Nanosecond()), AfterUnix: c.after.Unix(), AfterNanos: int64(c.after.Nanosecond()),
			Facts: shadowFactsHex(c.facts), Taken: c.taken})
	}
	closedTicks := []tick{
		{name: "both readings in one minute between hour marks", before: at(testStart+17*60, 500_000_000), after: at(testStart+17*60+59, 999_999_999), facts: closed, taken: true, closedMinute: shadowVectorMinute + 17},
		{name: "both readings in the minute of an hour mark", before: at(testStart+3600, 0), after: at(testStart+3600, 0), facts: closed, taken: true, closedMinute: shadowVectorMinute + 60},
		{name: "the readings in two minutes", before: at(testStart+17*60+59, 999_999_999), after: at(testStart+18*60, 0), facts: closed},
		{name: "facts without closed", before: at(testStart, 0), after: at(testStart, 0), facts: open},
		{name: "closed facts with a reserved bit", before: at(testStart, 0), after: at(testStart, 0), facts: closed | 1<<27},
		{name: "a reading before 1970", before: at(-60, 0), after: at(-60, 0), facts: closed},
	}
	for _, c := range closedTicks {
		minute, facts, taken := ShadowClosedSample(shadowTestClock(c.before, c.after), func() uint32 { return c.facts })
		if taken != c.taken || (taken && (facts != c.facts || minute != c.closedMinute)) {
			t.Fatalf("%s: taken %v at %d with %08x", c.name, taken, minute, facts)
		}
		out.ClosedSamples = append(out.ClosedSamples, shadowVectorClosedSample{Case: c.name,
			BeforeUnix: c.before.Unix(), BeforeNanos: int64(c.before.Nanosecond()), AfterUnix: c.after.Unix(), AfterNanos: int64(c.after.Nanosecond()),
			Facts: shadowFactsHex(c.facts), Taken: c.taken, SampleMinute: c.closedMinute})
	}

	// Bounds: [minute start - 300 s, next minute start + 300 s].
	for _, minute := range []int64{shadowVectorMinute, shadowVectorMinute + 60, shadowVectorMinute + 17, 0, maxInteger, -1, maxInteger + 1} {
		earliest, latest, ok := ShadowSampleBounds(minute)
		valid := minute >= 0 && minute <= 1<<53
		if ok != valid || (valid && (earliest != minute*60-300 || latest != minute*60+60+300)) {
			t.Fatalf("minute %d: bounds %d, %d, %v", minute, earliest, latest, ok)
		}
		out.Bounds = append(out.Bounds, shadowVectorBounds{SampleMinute: minute, Valid: ok, EarliestUnix: earliest, LatestUnix: latest})
	}

	// Freshness of an open snapshot of shadowVectorMinute, which starts at
	// testStart: from 66 minutes behind receipt to five minutes ahead.
	freshness := []struct {
		name    string
		minute  int64
		receipt time.Time
		fresh   bool
	}{
		{"received at the minute's start", shadowVectorMinute, at(testStart, 0), true},
		{"received 66 minutes after", shadowVectorMinute, at(testStart+66*60, 0), true},
		{"received 66 minutes and a nanosecond after", shadowVectorMinute, at(testStart+66*60, 1), false},
		{"received five minutes before", shadowVectorMinute, at(testStart-300, 0), true},
		{"received five minutes and a nanosecond before", shadowVectorMinute, at(testStart-301, 999_999_999), false},
		{"received a day after", shadowVectorMinute, at(testStart+86400, 0), false},
		{"a minute past the range", maxInteger + 1, at(testStart, 0), false},
	}
	for _, c := range freshness {
		if got := ShadowSnapshotFresh(c.minute, c.receipt); got != c.fresh {
			t.Fatalf("%s: fresh %v", c.name, got)
		}
		out.Freshness = append(out.Freshness, shadowVectorFreshness{Case: c.name, SampleMinute: c.minute,
			ReceiptUnix: c.receipt.Unix(), ReceiptNanos: int64(c.receipt.Nanosecond()), Fresh: c.fresh})
	}

	// The differential over many changes of the first snapshot.
	outcomes := sha256.New()
	out.Mutations = shadowVectorMutations{BytesHex: hexOf(shadowMutationBytes), KEMPubStride: shadowMutationStride}
	shadowMutations(base, func(changed []byte) {
		out.Mutations.Count++
		if _, _, err := parseShadowSnapshot(changed); err != nil {
			outcomes.Write([]byte("0"))
			return
		}
		out.Mutations.Read++
		outcomes.Write([]byte("1"))
	})
	out.Mutations.OutcomesSHA256 = hexOf(outcomes.Sum(nil))
	return out
}

// shadowTestClock returns the readings in turn; a third reading fails the
// test that asks for it.
func shadowTestClock(readings ...time.Time) func() time.Time {
	next := 0
	return func() time.Time {
		if next >= len(readings) {
			panic("the clock was read more often than twice")
		}
		next++
		return readings[next-1]
	}
}

func TestShadowFactsVectors(t *testing.T) {
	computed := buildShadowVectors(t)
	encoded, err := json.MarshalIndent(computed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, '\n')
	if *updateVectors {
		if err := os.WriteFile(shadowVectorsPath, encoded, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", shadowVectorsPath)
	}
	stored, err := os.ReadFile(shadowVectorsPath)
	if err != nil {
		t.Fatalf("read the vectors: %v", err)
	}
	if !bytes.Equal(stored, encoded) {
		t.Fatal("the code no longer gives the stored shadow fact vectors; a byte format or a rule changed")
	}
}

// The first snapshot's signature input and spelling are what Appendix B
// says, put together here by hand from the stored vectors.
func TestShadowFactsVectorsMatchTheAppendixByHand(t *testing.T) {
	stored, err := os.ReadFile(shadowVectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var file shadowVectorFile
	if err := json.Unmarshal(stored, &file); err != nil {
		t.Fatal(err)
	}
	identity, vector := file.Identities[0], file.Snapshots[0]
	if identity.Name != "a" || vector.Identity != "a" || vector.Token != "t1" || file.Tokens[0].Name != "t1" {
		t.Fatal("the first snapshot is not identity a's with token t1")
	}
	field := func(out, b []byte) []byte {
		out = binary.BigEndian.AppendUint32(out, uint32(len(b))) // #nosec G115 -- fixed test inputs.
		return append(out, b...)
	}
	u64 := func(out []byte, v int64) []byte {
		return field(out, binary.BigEndian.AppendUint64(nil, uint64(v))) // #nosec G115 -- fixed positive test inputs.
	}
	sum := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	signPub := mustHex(t, identity.SignPubHex)
	kemPub, err := base64.StdEncoding.DecodeString(identity.KEMPubB64)
	if err != nil {
		t.Fatal(err)
	}
	card := field(field(field(append([]byte("trustedrouter-sealed-v1/peer-card"), 0), identity.BootID[:]), signPub), kemPub)
	if hexOf(sum(card)) != identity.BindingHex {
		t.Fatal("card binding")
	}
	token := []byte(file.Tokens[0].Text)
	facts := mustHex(t, vector.Facts)
	input := append([]byte("trustedrouter-sealed-v1/shadow-facts"), 0)
	input = u64(input, 1)
	input = field(input, sum(card))
	input = field(input, sum(token))
	input = u64(input, vector.SampleMinute)
	input = field(input, facts)
	if hexOf(input) != vector.SignatureInputHex {
		t.Fatalf("signature input by hand\n  %x\nstored\n  %s", input, vector.SignatureInputHex)
	}
	signature := mustHex(t, vector.SignatureHex)
	if !ed25519.Verify(signPub, input, signature) {
		t.Fatal("the signature does not verify over the input by hand")
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(mustHex(t, identity.SignSeedHex)).Public().(ed25519.PublicKey), signPub) {
		t.Fatal("the seed is not the identity key's")
	}
	text := `{"v":1,"sample_minute":` + strconv.FormatInt(vector.SampleMinute, 10) + `,"facts":"` + vector.Facts + `","card":{"boot_id":"` +
		identity.BootID.String() + `","sign_pub":"` + base64.StdEncoding.EncodeToString(signPub) + `","kem_pub":"` + identity.KEMPubB64 +
		`","token":"` + string(token) + `"},"sig":"` + base64.StdEncoding.EncodeToString(signature) + `"}`
	if text != vector.Text || len(text) != vector.Length || hexOf(sum([]byte(text))) != vector.SHA256Hex {
		t.Fatalf("the snapshot by hand\n  %s\nstored\n  %s", text, vector.Text)
	}
	// The facts of the first snapshot: every seen bit, ok for create/Pool,
	// read/Pool, claim/managed and rewrite/managed, and disqualified.
	if vector.Facts != "0105afff" {
		t.Fatalf("facts %s", vector.Facts)
	}
}
