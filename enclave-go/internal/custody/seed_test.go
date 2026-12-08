package custody

import (
	"bytes"
	"encoding"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// leakForms returns the spellings under which the bytes of a secret would
// show up if something printed or encoded them.
func leakForms(secret []byte) []string {
	decimal := make([]string, len(secret))
	for i, b := range secret {
		decimal[i] = fmt.Sprintf("%d", b)
	}
	return []string{
		hex.EncodeToString(secret),
		strings.ToUpper(hex.EncodeToString(secret)),
		base64.StdEncoding.EncodeToString(secret),
		base64.RawURLEncoding.EncodeToString(secret),
		strings.Join(decimal, " "),
		strings.Join(decimal, ", "),
		strings.Join(decimal, ","),
		string(secret),
		fmt.Sprintf("%x", secret[:8]),
		strings.Join(decimal[:8], " "),
	}
}

func assertNoLeak(t *testing.T, what, output string, secrets ...[]byte) {
	t.Helper()
	for _, secret := range secrets {
		for _, form := range leakForms(secret) {
			if strings.Contains(output, form) {
				t.Fatalf("%s shows secret bytes: %q", what, output)
			}
		}
	}
}

var printVerbs = []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%q", "%d", "%o", "%b", "%c", "%U", "%p", "%T", "%e", "%10v", "%-10s"}

func TestSeedCannotBePrinted(t *testing.T) {
	secret := fixedSeedBytes()
	seed := fixedSeed(t)
	type exported struct{ Seed Seed }
	type unexported struct{ seed Seed }
	values := map[string]any{
		"a seed":                  seed,
		"a pointer to a seed":     &seed,
		"an exported field":       exported{seed},
		"an unexported field":     unexported{seed},
		"a pointer to a struct":   &unexported{seed},
		"a slice of seeds":        []Seed{seed},
		"a map of seeds":          map[string]Seed{"k": seed},
		"an array of seeds":       [1]Seed{seed},
		"an interface in a slice": []any{seed},
		"the box":                 seed.box(),
		"the way to the box":      seed.box,
		"a handle":                epochHandle{record: fixedRecord(), seed: seed},
		"a pointer to a handle":   &epochHandle{record: fixedRecord(), seed: seed},
	}
	for name, value := range values {
		for _, verb := range printVerbs {
			if verb == "%T" {
				continue
			}
			assertNoLeak(t, name+" with "+verb, fmt.Sprintf(verb, value), secret)
		}
		assertNoLeak(t, name+" with Sprint", fmt.Sprint(value), secret)
		assertNoLeak(t, name+" with Sprintln", fmt.Sprintln(value), secret)
	}
	// A seed printed on its own is exactly the placeholder, under every verb
	// that fmt lets a value answer for itself: %T names the type and %p an
	// address without asking.
	for _, verb := range printVerbs {
		if verb == "%T" || verb == "%p" {
			continue
		}
		if got := fmt.Sprintf(verb, seed); got != seedPlaceholder {
			t.Errorf("Sprintf(%q, seed) = %q, want the placeholder", verb, got)
		}
	}
	if seed.String() != seedPlaceholder || seed.GoString() != seedPlaceholder {
		t.Fatalf("String and GoString must be the placeholder")
	}
	for _, verb := range printVerbs {
		if verb == "%T" || verb == "%p" {
			continue
		}
		if got := fmt.Sprintf(verb, seed.box()); got != seedPlaceholder {
			t.Errorf("Sprintf(%q, the box) = %q, want the placeholder", verb, got)
		}
	}
	if err := fmt.Errorf("wrapped: %v", seed); strings.Contains(err.Error(), hex.EncodeToString(secret[:4])) || !strings.Contains(err.Error(), seedPlaceholder) {
		t.Fatalf("an error made with a seed: %q", err)
	}
}

func TestSeedCannotBeEncoded(t *testing.T) {
	secret := fixedSeedBytes()
	seed := fixedSeed(t)

	if out, err := json.Marshal(seed); !errors.Is(err, errSeedEncoding) {
		t.Fatalf("json.Marshal(seed) = %q, %v; want the encoding error", out, err)
	}
	if out, err := json.Marshal(&seed); !errors.Is(err, errSeedEncoding) {
		t.Fatalf("json.Marshal(&seed) = %q, %v; want the encoding error", out, err)
	}
	type exported struct{ Seed Seed }
	if out, err := json.Marshal(exported{seed}); !errors.Is(err, errSeedEncoding) {
		t.Fatalf("json.Marshal of a struct with a seed = %q, %v; want the encoding error", out, err)
	}
	if out, err := json.Marshal(map[string]Seed{"k": seed}); !errors.Is(err, errSeedEncoding) {
		t.Fatalf("json.Marshal of a map of seeds = %q, %v; want the encoding error", out, err)
	}
	// An unexported field is skipped by the encoder; nothing of it shows.
	type unexported struct {
		Name string
		seed Seed
	}
	out, err := json.Marshal(unexported{Name: "n", seed: seed})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	assertNoLeak(t, "JSON of a struct with an unexported seed", string(out), secret)

	if _, ok := any(seed).(json.Marshaler); !ok {
		t.Fatalf("a seed must refuse JSON encoding itself, not leave it to a default")
	}
	text, ok := any(seed).(encoding.TextMarshaler)
	if !ok {
		t.Fatalf("a seed must refuse text encoding itself, not leave it to a default")
	}
	if out, err := text.MarshalText(); !errors.Is(err, errSeedEncoding) || out != nil {
		t.Fatalf("MarshalText = %q, %v; want the encoding error", out, err)
	}
	binary, ok := any(seed).(encoding.BinaryMarshaler)
	if !ok {
		t.Fatalf("a seed must refuse binary encoding itself")
	}
	if out, err := binary.MarshalBinary(); !errors.Is(err, errSeedEncoding) || out != nil {
		t.Fatalf("MarshalBinary = %q, %v; want the encoding error", out, err)
	}
	var buffer bytes.Buffer
	if err := gob.NewEncoder(&buffer).Encode(exported{seed}); err == nil {
		t.Fatalf("gob encoded a seed")
	}
	assertNoLeak(t, "gob output", buffer.String(), secret)
}

func TestSeedCannotBeLogged(t *testing.T) {
	secret := fixedSeedBytes()
	seed := fixedSeed(t)
	type exported struct{ Seed Seed }
	type unexported struct{ seed Seed }

	var text, structured bytes.Buffer
	for _, logger := range []*slog.Logger{
		slog.New(slog.NewTextHandler(&text, nil)),
		slog.New(slog.NewJSONHandler(&structured, nil)),
	} {
		logger.Info("seed", "seed", seed)
		logger.Info("pointer", "seed", &seed)
		logger.Info("any", slog.Any("seed", seed))
		logger.Info("group", slog.Group("g", slog.Any("seed", seed)))
		logger.Info("exported", "holder", exported{seed})
		logger.Info("unexported", "holder", unexported{seed})
		logger.Info("formatted", "text", fmt.Sprintf("%v", seed))
		logger.With("seed", seed).Info("with")
	}
	assertNoLeak(t, "text log", text.String(), secret)
	assertNoLeak(t, "JSON log", structured.String(), secret)
	if !strings.Contains(text.String(), "seed="+seedPlaceholder) {
		t.Fatalf("the text log must show the placeholder for a seed:\n%s", text.String())
	}
	if !strings.Contains(structured.String(), `"seed":"`+seedPlaceholder+`"`) {
		t.Fatalf("the JSON log must show the placeholder for a seed:\n%s", structured.String())
	}
}

func TestSeedHandleRules(t *testing.T) {
	if _, err := importSeed(make([]byte, seedSize-1)); !errors.Is(err, errSeedSize) {
		t.Fatalf("a 31-byte seed: err = %v, want errSeedSize", err)
	}
	if _, err := importSeed(make([]byte, seedSize+1)); !errors.Is(err, errSeedSize) {
		t.Fatalf("a 33-byte seed: err = %v, want errSeedSize", err)
	}
	if _, err := newSeed(failingRand{}); err == nil {
		t.Fatalf("a seed was made without randomness")
	}

	a, b := fixedSeed(t), fixedSeed(t)
	if !a.equal(b) || !b.equal(a) || !a.equal(a) {
		t.Fatalf("equal seeds must compare equal")
	}
	other := fixedSeedBytes()
	other[31] ^= 0x80
	c, err := importSeed(other)
	if err != nil {
		t.Fatal(err)
	}
	if a.equal(c) || c.equal(a) {
		t.Fatalf("seeds that differ in one bit compared equal")
	}
	if (Seed{}).equal(a) || a.equal(Seed{}) || (Seed{}).equal(Seed{}) {
		t.Fatalf("an empty handle equals nothing")
	}

	// Destroying one copy of a handle destroys them all.
	copyOfA := a
	prk, err := a.extract([]byte("salt"))
	if err != nil || len(prk) != 32 {
		t.Fatalf("extract: %x, %v", prk, err)
	}
	a.destroy()
	if _, err := copyOfA.extract([]byte("salt")); !errors.Is(err, errSeedGone) {
		t.Fatalf("a destroyed seed still derives: err = %v", err)
	}
	if copyOfA.equal(b) || b.equal(copyOfA) || copyOfA.equal(copyOfA) {
		t.Fatalf("a destroyed seed equals nothing, itself included")
	}
	// Not even a seed of zero bytes, which is what its memory now holds.
	zero, err := importSeed(make([]byte, seedSize))
	if err != nil {
		t.Fatal(err)
	}
	if copyOfA.equal(zero) || zero.equal(copyOfA) {
		t.Fatalf("a destroyed seed equals a seed of zero bytes")
	}
	if copyOfA.box().material != [seedSize]byte{} {
		t.Fatalf("destroy must zero the bytes")
	}
	if _, err := (Seed{}).extract(nil); !errors.Is(err, errSeedGone) {
		t.Fatalf("an empty handle derives: err = %v", err)
	}
	(Seed{}).destroy()

	if _, err := deriveEpochKeys(copyOfA, fixedRecord()); !errors.Is(err, errSeedGone) {
		t.Fatalf("keys were derived from a destroyed seed: err = %v", err)
	}
	if _, err := encodeBundle([]epochHandle{{record: fixedRecord(), seed: copyOfA}}, []byte("d"), []byte("b")); !errors.Is(err, errSeedGone) {
		t.Fatalf("a destroyed seed was serialized: err = %v", err)
	}
	if _, err := encodeBundle([]epochHandle{{record: fixedRecord()}}, []byte("d"), []byte("b")); !errors.Is(err, errSeedGone) {
		t.Fatalf("an empty handle was serialized: err = %v", err)
	}
}

// Nothing else that holds secrets prints them either: not on its own, not as
// a field of something else, not by value and not through a pointer.
func TestSecretHoldersCannotBePrinted(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("a"))
	instance := fleet.startWith("a", testDigest("a"), "us-central1-a", document, bundle)
	record := instance.mustCreate()
	held := instance.keyring.epochs[record.EpochID]
	epochSecret, identitySecret := held.keys.secret(), instance.identity.secret()

	secrets := [][]byte{
		bytes.Clone(held.seed.box().material[:]),
		bytes.Clone(epochSecret.resultSign.Seed()),
		bytes.Clone(epochSecret.possession.Seed()),
		bytes.Clone(epochSecret.recordMAC),
		bytes.Clone(identitySecret.signKey.Seed()),
	}
	for _, key := range []interface{ Bytes() ([]byte, error) }{epochSecret.x25519, epochSecret.xwing, identitySecret.kemKey} {
		private, err := key.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, private)
	}

	type holder struct {
		keyring       *Keyring
		epoch         *heldEpoch
		keys          *epochKeys
		identity      *Identity
		handoff       *Handoff
		epochValue    heldEpoch
		keysValue     epochKeys
		identityValue Identity
		seed          Seed
		handle        epochHandle
	}
	all := holder{
		keyring:       instance.keyring,
		epoch:         held,
		keys:          held.keys,
		identity:      instance.identity,
		handoff:       instance.handoff,
		epochValue:    *held,
		keysValue:     *held.keys,
		identityValue: *instance.identity,
		seed:          held.seed,
		handle:        epochHandle{record: held.record, seed: held.seed},
	}
	values := map[string]any{
		"the keyring":            instance.keyring,
		"a held epoch":           held,
		"a held epoch, by value": *held,
		"derived keys":           held.keys,
		"derived keys, by value": *held.keys,
		"the identity":           instance.identity,
		"the identity, by value": *instance.identity,
		"the hand-off":           instance.handoff,
		"the list state":         instance.lists,
		"a struct of them":       all,
		"a pointer to that":      &all,
		"a slice of them":        []any{instance.keyring, held, held.keys, instance.identity, instance.handoff, all},
		"the instance":           instance,
	}
	var text, structured bytes.Buffer
	for name, value := range values {
		for _, verb := range printVerbs {
			assertNoLeak(t, name+" with "+verb, fmt.Sprintf(verb, value), secrets...)
		}
		slog.New(slog.NewTextHandler(&text, nil)).Info("value", "value", value)
		slog.New(slog.NewJSONHandler(&structured, nil)).Info("value", "value", value)
		if out, err := json.Marshal(value); err == nil {
			assertNoLeak(t, "JSON of "+name, string(out), secrets...)
		}
	}
	assertNoLeak(t, "text log", text.String(), secrets...)
	assertNoLeak(t, "JSON log", structured.String(), secrets...)
}
