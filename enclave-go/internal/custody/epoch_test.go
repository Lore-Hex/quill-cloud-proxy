package custody

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// fixedSeedBytes and fixedRecord are the fixed inputs of the derivation
// tests and vectors.
func fixedSeedBytes() []byte {
	seed := make([]byte, seedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	return seed
}

func fixedSeed(t *testing.T) Seed {
	t.Helper()
	seed, err := importSeed(fixedSeedBytes())
	if err != nil {
		t.Fatalf("importSeed: %v", err)
	}
	return seed
}

func fixedRecord() EpochRecord {
	var id EpochID
	for i := range id {
		id[i] = byte(0x10 + i)
	}
	return EpochRecord{
		Version:             1,
		EpochID:             id,
		CreatedAt:           testStart,
		SealNotAfter:        testStart + sealWindowSeconds,
		OpenNotAfter:        testStart + sealWindowSeconds + openWindowSeconds,
		Rule:                RuleReleaseListV1,
		GenesisDigest:       testDigest("genesis"),
		GenesisListIssuedAt: testStart - 3600,
	}
}

// fingerprints names every key of an epoch by something that changes when
// the key does.
func fingerprints(t *testing.T, keys *epochKeys) map[string]string {
	t.Helper()
	mac := hmac.New(sha256.New, keys.secret().recordMAC)
	mac.Write([]byte("probe"))
	wrapped := keys.secret().wrap.Seal(nil, make([]byte, wrapNonceSize), []byte("probe"), nil)
	return map[string]string{
		"x25519":      hex.EncodeToString(keys.x25519Public),
		"x25519 id":   keys.x25519ID,
		"xwing":       hex.EncodeToString(keys.xwingPublic),
		"xwing id":    keys.xwingID,
		"dek-wrap":    hex.EncodeToString(wrapped),
		"result-sign": hex.EncodeToString(keys.resultPublic),
		"record-mac":  hex.EncodeToString(mac.Sum(nil)),
		"possession":  hex.EncodeToString(keys.possessionPublic),
	}
}

func TestRecordValidation(t *testing.T) {
	if err := fixedRecord().validate(); err != nil {
		t.Fatalf("the fixed record was refused: %v", err)
	}
	cases := []struct {
		name   string
		change func(*EpochRecord)
		want   string
	}{
		{"version 0", func(r *EpochRecord) { r.Version = 0 }, "unknown version"},
		{"version 2", func(r *EpochRecord) { r.Version = 2 }, "unknown version"},
		{"created_at zero", func(r *EpochRecord) { r.CreatedAt, r.SealNotAfter, r.OpenNotAfter = 0, 100, 200 }, "created_at is not positive"},
		{"created_at negative", func(r *EpochRecord) { r.CreatedAt, r.SealNotAfter, r.OpenNotAfter = -5, 100, 200 }, "created_at is not positive"},
		{"seal_not_after equals created_at", func(r *EpochRecord) { r.SealNotAfter = r.CreatedAt }, "seal_not_after is not after created_at"},
		{"seal_not_after before created_at", func(r *EpochRecord) { r.SealNotAfter = r.CreatedAt - 1 }, "seal_not_after is not after created_at"},
		{"open_not_after equals seal_not_after", func(r *EpochRecord) { r.OpenNotAfter = r.SealNotAfter }, "open_not_after is not after seal_not_after"},
		{"open_not_after before seal_not_after", func(r *EpochRecord) { r.OpenNotAfter = r.SealNotAfter - 1 }, "open_not_after is not after seal_not_after"},
		{"open_not_after over 2^53", func(r *EpochRecord) {
			r.CreatedAt, r.SealNotAfter, r.OpenNotAfter = maxInteger-100, maxInteger-50, maxInteger+1
		}, "open_not_after is out of range"},
		{"lifetime one second over 60 days", func(r *EpochRecord) { r.OpenNotAfter = r.CreatedAt + maxEpochLifetimeSeconds + 1 }, "lifetime is over 60 days"},
		{"empty rule", func(r *EpochRecord) { r.Rule = "" }, "rule id is ill-formed"},
		{"rule too long", func(r *EpochRecord) { r.Rule = strings.Repeat("a", maxRuleLength+1) }, "rule id is ill-formed"},
		{"rule in upper case", func(r *EpochRecord) { r.Rule = "Release-list-v1" }, "rule id is ill-formed"},
		{"rule with a space", func(r *EpochRecord) { r.Rule = "release list" }, "rule id is ill-formed"},
		{"rule starting with a hyphen", func(r *EpochRecord) { r.Rule = "-release" }, "rule id is ill-formed"},
		{"genesis digest without prefix", func(r *EpochRecord) { r.GenesisDigest = r.GenesisDigest[7:] }, "genesis_digest is ill-formed"},
		{"genesis digest in upper case", func(r *EpochRecord) { r.GenesisDigest = "sha256:" + strings.ToUpper(r.GenesisDigest[7:]) }, "genesis_digest is ill-formed"},
		{"genesis_list_issued_at zero", func(r *EpochRecord) { r.GenesisListIssuedAt = 0 }, "genesis_list_issued_at is not positive"},
		{"genesis_list_issued_at over 2^53", func(r *EpochRecord) { r.GenesisListIssuedAt = maxInteger + 1 }, "genesis_list_issued_at is out of range"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := fixedRecord()
			tc.change(&record)
			err := record.validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate: err = %v, want one about %q", err, tc.want)
			}
		})
	}
	edge := fixedRecord()
	edge.OpenNotAfter = edge.CreatedAt + maxEpochLifetimeSeconds
	if err := edge.validate(); err != nil {
		t.Fatalf("a lifetime of exactly 60 days was refused: %v", err)
	}
	edge.Rule = strings.Repeat("a", maxRuleLength)
	if err := edge.validate(); err != nil {
		t.Fatalf("a rule id at its length limit was refused: %v", err)
	}
	edge.Rule = "a.b_c-9"
	if err := edge.validate(); err != nil {
		t.Fatalf("a rule id with every allowed character was refused: %v", err)
	}
}

func TestDerivationIsStable(t *testing.T) {
	first, err := deriveEpochKeys(fixedSeed(t), fixedRecord())
	if err != nil {
		t.Fatalf("deriveEpochKeys: %v", err)
	}
	second, err := deriveEpochKeys(fixedSeed(t), fixedRecord())
	if err != nil {
		t.Fatalf("deriveEpochKeys: %v", err)
	}
	a, b := fingerprints(t, first), fingerprints(t, second)
	for name := range a {
		if a[name] != b[name] {
			t.Errorf("%s differs between two derivations from the same seed and record", name)
		}
	}
	if len(first.x25519Public) != 32 || len(first.xwingPublic) != 1216 {
		t.Fatalf("public key sizes: x25519 %d, xwing %d", len(first.x25519Public), len(first.xwingPublic))
	}
	if len(first.x25519ID) != 32 || first.x25519ID == first.xwingID {
		t.Fatalf("key ids: %q, %q", first.x25519ID, first.xwingID)
	}
}

// A key's lifetime and origin are bound to the key: every field of the
// record is in the salt, so changing any one changes every key.
func TestAChangedRecordFieldChangesEveryKey(t *testing.T) {
	base, err := deriveEpochKeys(fixedSeed(t), fixedRecord())
	if err != nil {
		t.Fatalf("deriveEpochKeys: %v", err)
	}
	want := fingerprints(t, base)
	changes := map[string]func(*EpochRecord){
		"version":                func(r *EpochRecord) { r.Version = 2 },
		"epoch_id":               func(r *EpochRecord) { r.EpochID[15] ^= 1 },
		"created_at":             func(r *EpochRecord) { r.CreatedAt++ },
		"seal_not_after":         func(r *EpochRecord) { r.SealNotAfter++ },
		"open_not_after":         func(r *EpochRecord) { r.OpenNotAfter++ },
		"rule":                   func(r *EpochRecord) { r.Rule = "release-list-v2" },
		"genesis_digest":         func(r *EpochRecord) { r.GenesisDigest = testDigest("another") },
		"genesis_list_issued_at": func(r *EpochRecord) { r.GenesisListIssuedAt++ },
	}
	if len(changes) != 8 {
		t.Fatalf("the record has eight fields; %d are covered", len(changes))
	}
	for field, change := range changes {
		record := fixedRecord()
		change(&record)
		keys, err := deriveEpochKeys(fixedSeed(t), record)
		if err != nil {
			t.Fatalf("%s: deriveEpochKeys: %v", field, err)
		}
		got := fingerprints(t, keys)
		for name := range want {
			if got[name] == want[name] {
				t.Errorf("changing %s left %s unchanged", field, name)
			}
		}
	}

	otherSeed := fixedSeedBytes()
	otherSeed[0] ^= 1
	seed, err := importSeed(otherSeed)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := deriveEpochKeys(seed, fixedRecord())
	if err != nil {
		t.Fatal(err)
	}
	got := fingerprints(t, keys)
	for name := range want {
		if got[name] == want[name] {
			t.Errorf("changing the seed left %s unchanged", name)
		}
	}
}

// The six derived keys of one epoch are six different keys.
func TestDerivedKeysDiffer(t *testing.T) {
	prk, err := fixedSeed(t).extract([]byte("salt"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{}
	for _, label := range []string{deriveX25519, deriveXWing, deriveDEKWrap, deriveResultSign, deriveRecordMAC, derivePossession} {
		sub, err := expand(prk, label)
		if err != nil {
			t.Fatal(err)
		}
		if len(sub) != 32 {
			t.Fatalf("%s: %d bytes", label, len(sub))
		}
		if other, dup := seen[string(sub)]; dup {
			t.Fatalf("%s and %s derive the same bytes", label, other)
		}
		seen[string(sub)] = label
	}
}

func TestKeyPairDerivationNeedsThirtyTwoBytes(t *testing.T) {
	for _, kem := range []hpke.KEM{hpke.DHKEM(ecdh.X25519()), hpke.MLKEM768X25519()} {
		for _, n := range []int{0, 31, 33} {
			if _, err := deriveKEMKey(kem, make([]byte, n)); err == nil {
				t.Errorf("KEM %#x: %d bytes of input were accepted", kem.ID(), n)
			}
		}
		if _, err := deriveKEMKey(kem, make([]byte, 32)); err != nil {
			t.Errorf("KEM %#x: 32 bytes of input were refused: %v", kem.ID(), err)
		}
	}
}

// Key pairs come from DeriveKeyPair on the derived bytes, not from loading
// those bytes as a private key.
func TestKeyPairsAreDerivedNotLoaded(t *testing.T) {
	record := fixedRecord()
	keys, err := deriveEpochKeys(fixedSeed(t), record)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := epochSalt(record)
	if err != nil {
		t.Fatal(err)
	}
	prk, err := fixedSeed(t).extract(salt[:])
	if err != nil {
		t.Fatal(err)
	}
	sub, err := expand(prk, deriveX25519)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := hpke.DHKEM(ecdh.X25519()).NewPrivateKey(sub)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(loaded.PublicKey().Bytes()) == hex.EncodeToString(keys.x25519Public) {
		t.Fatalf("the X25519 key is the derived bytes loaded as a private key")
	}
	derived, err := hpke.DHKEM(ecdh.X25519()).DeriveKeyPair(sub)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(derived.PublicKey().Bytes()) != hex.EncodeToString(keys.x25519Public) {
		t.Fatalf("the X25519 key is not DeriveKeyPair of the derived bytes")
	}
}
