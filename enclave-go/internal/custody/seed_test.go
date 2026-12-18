package custody

import (
	"bytes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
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
	if _, ok := any(seed).(slog.LogValuer); ok {
		t.Fatalf("Seed must not implement slog.LogValuer (custody must not import log/slog)")
	}
	type exported struct{ Seed Seed }
	type unexported struct{ seed Seed }

	textErr := `"!ERROR:` + errSeedEncoding.Error() + `"`
	jsonValErr := `"!ERROR:json: error calling MarshalJSON for type custody.Seed: ` + errSeedEncoding.Error() + `"`
	jsonPtrErr := `"!ERROR:json: error calling MarshalJSON for type *custody.Seed: ` + errSeedEncoding.Error() + `"`

	cases := []struct {
		name     string
		log      func(*slog.Logger)
		wantText string
		wantJSON string
	}{
		{
			name:     "bare value",
			log:      func(l *slog.Logger) { l.Info("bare", "seed", seed) },
			wantText: "seed=" + textErr,
			wantJSON: `"seed":` + jsonValErr,
		},
		{
			name:     "pointer",
			log:      func(l *slog.Logger) { l.Info("pointer", "seed", &seed) },
			wantText: "seed=" + textErr,
			wantJSON: `"seed":` + jsonPtrErr,
		},
		{
			name:     "slog.Any",
			log:      func(l *slog.Logger) { l.Info("any", slog.Any("seed", seed)) },
			wantText: "seed=" + textErr,
			wantJSON: `"seed":` + jsonValErr,
		},
		{
			name:     "group",
			log:      func(l *slog.Logger) { l.Info("group", slog.Group("g", slog.Any("seed", seed))) },
			wantText: "g.seed=" + textErr,
			wantJSON: `"g":{"seed":` + jsonValErr + `}`,
		},
		{
			name:     "group pointer",
			log:      func(l *slog.Logger) { l.Info("group_ptr", slog.Group("g", slog.Any("seed", &seed))) },
			wantText: "g.seed=" + textErr,
			wantJSON: `"g":{"seed":` + jsonPtrErr + `}`,
		},
		{
			name:     "with",
			log:      func(l *slog.Logger) { l.With("seed", seed).Info("with") },
			wantText: "seed=" + textErr,
			wantJSON: `"seed":` + jsonValErr,
		},
		{
			name:     "struct with exported field",
			log:      func(l *slog.Logger) { l.Info("exported", "holder", exported{seed}) },
			wantText: `holder={Seed:` + seedPlaceholder + `}`,
			wantJSON: `"holder":` + jsonValErr,
		},
		{
			name:     "pointer to struct with exported field",
			log:      func(l *slog.Logger) { l.Info("exported_ptr", "holder", &exported{seed}) },
			wantText: `holder=&{Seed:` + seedPlaceholder + `}`,
			wantJSON: `"holder":` + jsonValErr,
		},
		{
			name:     "struct with unexported field",
			log:      func(l *slog.Logger) { l.Info("unexported", "holder", unexported{seed}) },
			wantText: `holder={seed:{box:0x`,
			wantJSON: `"holder":{}`,
		},
		{
			name:     "pointer to struct with unexported field",
			log:      func(l *slog.Logger) { l.Info("unexported_ptr", "holder", &unexported{seed}) },
			wantText: `holder=&{seed:{box:0x`,
			wantJSON: `"holder":{}`,
		},
		{
			name:     "slice",
			log:      func(l *slog.Logger) { l.Info("slice", "seeds", []Seed{seed}) },
			wantText: `seeds=[` + seedPlaceholder + `]`,
			wantJSON: `"seeds":` + jsonValErr,
		},
		{
			name:     "slice of pointers",
			log:      func(l *slog.Logger) { l.Info("slice_ptr", "seeds", []*Seed{&seed}) },
			wantText: `seeds=[` + seedPlaceholder + `]`,
			wantJSON: `"seeds":` + jsonPtrErr,
		},
		{
			name:     "map",
			log:      func(l *slog.Logger) { l.Info("map", "seeds", map[string]Seed{"k": seed}) },
			wantText: `seeds=map[k:` + seedPlaceholder + `]`,
			wantJSON: `"seeds":` + jsonValErr,
		},
		{
			name:     "map of pointers",
			log:      func(l *slog.Logger) { l.Info("map_ptr", "seeds", map[string]*Seed{"k": &seed}) },
			wantText: `seeds=map[k:` + seedPlaceholder + `]`,
			wantJSON: `"seeds":` + jsonPtrErr,
		},
		{
			name:     "formatted",
			log:      func(l *slog.Logger) { l.Info("formatted", "text", fmt.Sprintf("%v", seed)) },
			wantText: `text=` + seedPlaceholder,
			wantJSON: `"text":"` + seedPlaceholder + `"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var text, structured bytes.Buffer
			tc.log(slog.New(slog.NewTextHandler(&text, nil)))
			tc.log(slog.New(slog.NewJSONHandler(&structured, nil)))

			assertNoLeak(t, tc.name+" text log", text.String(), secret)
			assertNoLeak(t, tc.name+" JSON log", structured.String(), secret)

			if !strings.Contains(text.String(), tc.wantText) {
				t.Errorf("text log = %q, want substring %q", text.String(), tc.wantText)
			}
			if !strings.Contains(structured.String(), tc.wantJSON) {
				t.Errorf("JSON log = %q, want substring %q", structured.String(), tc.wantJSON)
			}
		})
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

	// An open recipient context, for a message sealed to the epoch's
	// X-Wing key.
	sealingEpoch := instance.keyring.Public()[0]
	sealingKey := sealingEpoch.Keys[1]
	enc, _ := sealTo(t, hpke.MLKEM768X25519(), sealingKey.PublicKey, []byte("info"), []byte("aad"), []byte("message"))
	recipient, err := instance.keyring.NewRecipient(sealingEpoch.Record.EpochID, sealingKey.KeyID, lastingPermit, enc, []byte("info"))
	if err != nil {
		t.Fatal(err)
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
		"an open recipient":      recipient,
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

// secretTypes are the types that hold secret key material: this package's
// own, and the library's private keys and contexts.
func secretTypes() []reflect.Type {
	return []reflect.Type{
		reflect.TypeFor[seedBox](),
		reflect.TypeFor[epochSecrets](),
		reflect.TypeFor[identitySecrets](),
		reflect.TypeFor[ed25519.PrivateKey](),
		reflect.TypeFor[hpke.PrivateKey](),
		reflect.TypeFor[hpke.Recipient](),
		reflect.TypeFor[hpke.Sender](),
		reflect.TypeFor[cipher.AEAD](),
		reflect.TypeFor[cipher.Block](),
	}
}

// reachesSecret walks a type the way a printer or an encoder walks a value:
// through pointers, slices, arrays, maps and the fields of structs, exported
// or not. It returns the path to the first secret type it meets, or "". It
// does not go through a function value, which nothing can walk, nor into an
// interface, whose content only the running program knows.
func reachesSecret(t reflect.Type, path string, seen map[reflect.Type]bool) string {
	if seen[t] {
		return ""
	}
	seen[t] = true
	for _, secret := range secretTypes() {
		if t == secret {
			return path + " is a " + t.String()
		}
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array:
		return reachesSecret(t.Elem(), path, seen)
	case reflect.Map:
		if found := reachesSecret(t.Key(), path+"[key]", seen); found != "" {
			return found
		}
		return reachesSecret(t.Elem(), path+"[]", seen)
	case reflect.Struct:
		for i := range t.NumField() {
			field := t.Field(i)
			if found := reachesSecret(field.Type, path+"."+field.Name, seen); found != "" {
				return found
			}
		}
	}
	return ""
}

// Nothing that holds a secret holds it in a field that can be walked. Seed
// bytes, private keys and open contexts are reached through function values
// only, so no printer and no encoder that is handed a keyring, an identity,
// a hand-off or a recipient can come to them, whatever verb or format it
// uses. (The bundle's wire struct is no holder: it exists while one bundle
// is decoded, and is cleared.)
func TestNoSecretIsReachableByWalkingFields(t *testing.T) {
	holders := []reflect.Type{
		reflect.TypeFor[Keyring](), reflect.TypeFor[heldEpoch](), reflect.TypeFor[epochKeys](), reflect.TypeFor[epochHandle](),
		reflect.TypeFor[Seed](), reflect.TypeFor[Identity](), reflect.TypeFor[Handoff](), reflect.TypeFor[Recipient](),
		reflect.TypeFor[ListState](), reflect.TypeFor[CustodyList](), reflect.TypeFor[incomingBundle](),
		reflect.TypeFor[incomingRequest](), reflect.TypeFor[incomingResponse](),
		reflect.TypeFor[EpochPublic](), reflect.TypeFor[MergeResult](), reflect.TypeFor[PeerCard](), reflect.TypeFor[PeerEvidence](),
	}
	for _, holder := range holders {
		if found := reachesSecret(holder, holder.Name(), map[reflect.Type]bool{}); found != "" {
			t.Errorf("a secret can be reached by walking fields: %s", found)
		}
	}

	// The walk does find a secret where there is one.
	for name, withSecret := range map[string]reflect.Type{
		"a library context behind a pointer": reflect.TypeFor[struct{ inner *hpke.Recipient }](),
		"a private key in a field":           reflect.TypeFor[struct{ key ed25519.PrivateKey }](),
		"a cipher in a slice":                reflect.TypeFor[struct{ ciphers []cipher.AEAD }](),
		"seed state in a map":                reflect.TypeFor[map[string]*seedBox](),
		"epoch secrets in an array":          reflect.TypeFor[[2]*epochSecrets](),
		"identity secrets, nested": reflect.TypeFor[struct {
			inner struct{ secrets identitySecrets }
		}](),
	} {
		if reachesSecret(withSecret, "value", map[reflect.Type]bool{}) == "" {
			t.Errorf("%s: the walk found no secret", name)
		}
	}
	// And what each function value gives is a secret: the function is all
	// that stands between a holder and its secret.
	for name, behind := range map[string]reflect.StructField{
		"Seed.box":         mustField(t, reflect.TypeFor[Seed](), "box"),
		"epochKeys.secret": mustField(t, reflect.TypeFor[epochKeys](), "secret"),
		"Identity.secret":  mustField(t, reflect.TypeFor[Identity](), "secret"),
	} {
		if behind.Type.Kind() != reflect.Func || behind.Type.NumOut() != 1 {
			t.Fatalf("%s is not a function with one result", name)
		}
		if reachesSecret(behind.Type.Out(0), name+"()", map[reflect.Type]bool{}) == "" {
			t.Errorf("%s: what the function gives holds no secret; the list of secret types is out of date", name)
		}
	}
}

func mustField(t *testing.T, holder reflect.Type, name string) reflect.StructField {
	t.Helper()
	field, ok := holder.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %s", holder.Name(), name)
	}
	return field
}
