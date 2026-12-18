package batch

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// fakeHeldKeys is a held key for tests: per epoch a wrapping key and a record
// key, a switch for "may use now", and a count of every call. It keeps to
// what heldKeys asks of an implementation: each key operation looks at the
// switch itself, at the moment it is made, and refuses with
// errHeldKeyUnavailable; an unwrap that was made and did not open returns
// another error.
type fakeHeldKeys struct {
	mu      sync.Mutex
	epochs  map[format3.EpochID]bool // held; true = may use now
	counter uint64
	asked   int
	wraps   int
	unwraps int
	macs    int
	// used counts the key operations that used a key: those that passed
	// the switch and the act's own end.
	used int
	// onAsk, when set, runs after every MayUse, when its answer is made.
	onAsk func()
	// onWrap, onUnwrap and onMAC, when set, run at the start of every such
	// operation, before it looks at the switch.
	onWrap, onUnwrap, onMAC func()
	// afterOp, when set, runs when a key operation has made its answer.
	afterOp func()
	// wrapErr and macErr, when set, are what a wrap or a MAC of a usable
	// epoch returns: the operation itself fails.
	wrapErr, macErr error
	// short, when set, makes the answers of usable operations one byte
	// shorter than the interface promises.
	short bool
}

// errFakeNotUsable is what the fake's key operations return for an epoch
// that is not usable at that moment.
var errFakeNotUsable = fmt.Errorf("fake: not usable at this moment: %w", errHeldKeyUnavailable)

func (k *fakeHeldKeys) hook(hook func()) {
	if hook != nil {
		hook()
	}
}

func newFakeHeldKeys(epochs ...format3.EpochID) *fakeHeldKeys {
	keys := &fakeHeldKeys{epochs: map[format3.EpochID]bool{}}
	for _, epoch := range epochs {
		keys.epochs[epoch] = true
	}
	return keys
}

func (k *fakeHeldKeys) setUsable(epoch format3.EpochID, usable bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.epochs[epoch] = usable
}

func (k *fakeHeldKeys) counts() (asked, wraps, unwraps, macs int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.asked, k.wraps, k.unwraps, k.macs
}

// usedKeys is how many key operations used a key.
func (k *fakeHeldKeys) usedKeys() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.used
}

// usableLocked is the switch for the epoch and every other one given.
func (k *fakeHeldKeys) usableLocked(epoch format3.EpochID, also []format3.EpochID) bool {
	if !k.epochs[epoch] {
		return false
	}
	for _, other := range also {
		if !k.epochs[other] {
			return false
		}
	}
	return true
}

func (k *fakeHeldKeys) MayUse(epoch format3.EpochID, also ...format3.EpochID) bool {
	defer k.hook(k.onAsk)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.asked++
	return k.usableLocked(epoch, also)
}

// permit decides nothing when it is taken: the function it returns is the
// question, asked of the switch as MayUse asks it, when it is called.
func (k *fakeHeldKeys) permit(epoch format3.EpochID, also ...format3.EpochID) (func() bool, bool) {
	return func() bool { return k.MayUse(epoch, also...) }, true
}

func fakeEpochKey(epoch format3.EpochID, purpose string) []byte {
	sum := sha256.Sum256(append([]byte(purpose), epoch[:]...))
	return sum[:]
}

func fakeWrapAEAD(epoch format3.EpochID) cipher.AEAD {
	block, err := aes.NewCipher(fakeEpochKey(epoch, "wrap"))
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func (k *fakeHeldKeys) WrapDEK(epoch format3.EpochID, dek, aad []byte) ([]byte, error) {
	return k.wrapWithin(epoch, nil, dek, aad)
}

// wrapWithin, unwrapWithin and macWithin are the key operations of an act
// whose epochs are the one given and also, and whose own end, when lasts is
// set, is asked as well, at the moment the switch is looked at: with the
// fake's lock held and after onWrap, onUnwrap or onMAC.
func (k *fakeHeldKeys) wrapWithin(epoch format3.EpochID, lasts func() bool, dek, aad []byte) ([]byte, error) {
	k.hook(k.onWrap)
	defer k.hook(k.afterOp)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.wraps++
	if !k.epochs[epoch] || (lasts != nil && !lasts()) {
		return nil, errFakeNotUsable
	}
	k.used++
	if k.wrapErr != nil {
		return nil, k.wrapErr
	}
	k.counter++
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], k.counter)
	wrapped := fakeWrapAEAD(epoch).Seal(nonce, nonce, dek, aad)
	if k.short {
		wrapped = wrapped[:len(wrapped)-1]
	}
	return wrapped, nil
}

func (k *fakeHeldKeys) UnwrapDEK(epoch format3.EpochID, wrapped, aad []byte, also ...format3.EpochID) ([]byte, error) {
	return k.unwrapWithin(epoch, also, nil, wrapped, aad)
}

func (k *fakeHeldKeys) unwrapWithin(epoch format3.EpochID, also []format3.EpochID, lasts func() bool, wrapped, aad []byte) ([]byte, error) {
	k.hook(k.onUnwrap)
	defer k.hook(k.afterOp)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.unwraps++
	if !k.usableLocked(epoch, also) || (lasts != nil && !lasts()) {
		return nil, errFakeNotUsable
	}
	k.used++
	if len(wrapped) != format3.WrappedDEKSize {
		return nil, errors.New("fake: wrong size")
	}
	dek, err := fakeWrapAEAD(epoch).Open(nil, wrapped[:12], wrapped[12:], aad)
	if err == nil && k.short {
		dek = dek[:len(dek)-1]
	}
	return dek, err
}

func (k *fakeHeldKeys) MAC(epoch format3.EpochID, message []byte, also ...format3.EpochID) ([]byte, error) {
	return k.macWithin(epoch, also, nil, message)
}

func (k *fakeHeldKeys) macWithin(epoch format3.EpochID, also []format3.EpochID, lasts func() bool, message []byte) ([]byte, error) {
	k.hook(k.onMAC)
	defer k.hook(k.afterOp)
	k.mu.Lock()
	defer k.mu.Unlock()
	k.macs++
	if !k.usableLocked(epoch, also) || (lasts != nil && !lasts()) {
		return nil, errFakeNotUsable
	}
	k.used++
	if k.macErr != nil {
		return nil, k.macErr
	}
	mac := hmac.New(sha256.New, fakeEpochKey(epoch, "mac"))
	mac.Write(message)
	sum := mac.Sum(nil)
	if k.short {
		sum = sum[:len(sum)-1]
	}
	return sum, nil
}

var (
	heldTestEpoch  = format3.EpochID{0xe1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	heldOtherEpoch = format3.EpochID{0xe2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
)

const (
	heldTestID     = "batch_00112233445566778899aabbccddeeff"
	heldOtherID    = "batch_ffeeddccbbaa99887766554433221100"
	heldTestOwner  = "5f6466209de59eb7cd7a4b56b6eee8aa7e9104c88a797d6a0d9710dcccb397de"
	heldOtherOwner = "00000000000000000000000000000000000000000000000000000000000000ff"
)

func heldTestManifest(id string, epoch format3.EpochID) format3.Manifest {
	return format3.Manifest{
		BatchID:       id,
		Kind:          format3.KindManaged,
		Owner:         heldTestOwner,
		Endpoint:      "/v1/chat/completions",
		Model:         "openai/gpt-4o-mini",
		Count:         2,
		CreatedAt:     1800000000,
		DeadlineBound: 1800086400,
		Epoch:         epoch,
	}
}

// heldFixture is one created job: its protector, its stored manifest and
// active record, and its context.
type heldFixture struct {
	keys      *fakeHeldKeys
	protector *heldProtector
	job       *heldJob
	manifest  []byte
	record    []byte
	stored    []byte // the active record's envelope
}

func newHeldFixture(t *testing.T) *heldFixture {
	t.Helper()
	keys := newFakeHeldKeys(heldTestEpoch, heldOtherEpoch)
	protector := &heldProtector{keys: keys}
	manifest, job, err := protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestObjectName(heldTestID))
	if err != nil {
		t.Fatal(err)
	}
	record := []byte(`{"id":"` + heldTestID + `","status":"validating"}`)
	stored, err := protector.sealRecord(job, activeJobName(heldTestID), record)
	if err != nil {
		t.Fatal(err)
	}
	return &heldFixture{keys: keys, protector: protector, job: job, manifest: manifest, record: record, stored: stored}
}

// fresh returns a protector over the same keys with nothing kept in memory,
// as another instance or a restarted one has.
func (f *heldFixture) fresh() *heldProtector {
	return &heldProtector{keys: f.keys}
}

func fetchBytes(data []byte, calls *int) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) {
		if calls != nil {
			*calls++
		}
		return data, nil
	}
}

func TestHeldJobRoundTrip(t *testing.T) {
	f := newHeldFixture(t)
	if f.job.batchID != heldTestID || f.job.epoch != heldTestEpoch || f.job.owner != heldTestOwner {
		t.Fatalf("the context of a new job: %+v", f.job)
	}
	plaintext := mustEncodeManifest(t, f.job.manifest)
	if f.job.manifestHash != format3.ManifestHash(plaintext) {
		t.Error("the context's manifest hash is not the hash of the manifest's plaintext")
	}
	if bytes.Contains(f.manifest, []byte(heldTestOwner)) || bytes.Contains(f.manifest, []byte("gpt-4o-mini")) {
		t.Error("the stored manifest shows its content")
	}

	// Another instance opens the job from what is stored.
	other := f.fresh()
	fetches := 0
	job, record, err := other.openJob(context.Background(), heldTestID, activeJobName(heldTestID), manifestObjectName(heldTestID),
		f.stored, fetchBytes(f.manifest, &fetches))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(job, f.job) {
		t.Errorf("opened %+v, created %+v", job, f.job)
	}
	if !bytes.Equal(record, f.record) || fetches != 1 {
		t.Errorf("record %q after %d fetches", record, fetches)
	}

	// Content written by one instance opens in the other, under its own name.
	name := itemResultName(heldTestID, 1)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("an answer")) {
		t.Error("the stored artifact shows its content")
	}
	artifact, err := format3.ParseArtifact(sealed)
	if err != nil || artifact.Epoch != heldTestEpoch {
		t.Fatalf("the stored object is not a format 3 artifact of the job's epoch: %v", err)
	}
	opened, err := other.open(context.Background(), job, name, sealed)
	if err != nil || string(opened) != "an answer" {
		t.Fatalf("opened %q, %v", opened, err)
	}
}

func mustEncodeManifest(t *testing.T, manifest format3.Manifest) []byte {
	t.Helper()
	plaintext, err := manifest.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}

func TestOpenJobTakesTheRecordsPath(t *testing.T) {
	f := newHeldFixture(t)
	activeName := activeJobName(heldTestID)
	manifestName := manifestObjectName(heldTestID)
	envelope, ok := format3.ParseEnvelope(f.stored)
	if !ok {
		t.Fatal("the fixture's record is not an envelope")
	}
	newer := envelope
	newer.Schema = unknownSchema
	newerStored, err := newer.Encode()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		stored  []byte
		usable  bool
		want    error
		fetches int
		// touched says whether the held key may be asked anything at all.
		touched bool
	}{
		{"today's record", f.record, true, errNotFormat3, 0, false},
		{"today's record with a format field", []byte(`{"format":3,` + string(f.record[1:])), true, errNotFormat3, 0, false},
		{"an envelope with one field more", append(bytes.Clone(f.stored[:len(f.stored)-1]), []byte(`,"x":1}`)...), true, errNotFormat3, 0, false},
		{"nothing", nil, true, errNotFormat3, 0, false},
		{"a schema this image does not know", newerStored, true, errFormatNewer, 0, false},
		{"a schema this image does not know, epoch not usable", newerStored, false, errFormatNewer, 0, false},
		{"an epoch the instance may not use now", f.stored, false, errHeldKeyUnavailable, 0, true},
	}
	for _, tc := range cases {
		f.keys.setUsable(heldTestEpoch, tc.usable)
		protector := f.fresh()
		askedBefore, wrapsBefore, unwrapsBefore, macsBefore := f.keys.counts()
		fetches := 0
		job, record, err := protector.openJob(context.Background(), heldTestID, activeName, manifestName, tc.stored, fetchBytes(f.manifest, &fetches))
		if !errors.Is(err, tc.want) || job != nil || record != nil {
			t.Errorf("%s: got %v, %v, %q; want %v", tc.name, job, err, record, tc.want)
		}
		if fetches != tc.fetches {
			t.Errorf("%s: the manifest was fetched %d times", tc.name, fetches)
		}
		asked, wraps, unwraps, macs := f.keys.counts()
		if wraps != wrapsBefore || unwraps != unwrapsBefore || macs != macsBefore {
			t.Errorf("%s: a key was used", tc.name)
		}
		if !tc.touched && asked != askedBefore {
			t.Errorf("%s: the held key was asked", tc.name)
		}
	}
	f.keys.setUsable(heldTestEpoch, true)
}

func TestOpenJobCheckTwoTheManifest(t *testing.T) {
	f := newHeldFixture(t)
	activeName := activeJobName(heldTestID)
	manifestName := manifestObjectName(heldTestID)
	base := heldTestManifest(heldTestID, heldTestEpoch)

	sealManifestAs := func(manifest format3.Manifest, name string) []byte {
		t.Helper()
		stored, _, err := f.fresh().sealManifest(manifest, name)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	otherOwner := base
	otherOwner.Owner = heldOtherOwner
	otherModel := base
	otherModel.Model = "another/model"
	otherEpoch := base
	otherEpoch.Epoch = heldOtherEpoch
	otherJob := heldTestManifest(heldOtherID, heldTestEpoch)

	contentInItsPlace, err := f.protector.seal(f.job, manifestName, mustEncodeManifest(t, base))
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(f.manifest)
	changed[len(changed)-8] ^= 1
	storageError := errors.New("storage: unavailable")

	failing := map[string][]byte{
		"a manifest with another owner":                 sealManifestAs(otherOwner, manifestName),
		"a manifest with another model":                 sealManifestAs(otherModel, manifestName),
		"another job's manifest":                        sealManifestAs(otherJob, manifestObjectName(heldOtherID)),
		"another job's manifest, written for this name": sealManifestAs(otherJob, manifestName),
		"this job's manifest written for another name":  sealManifestAs(base, manifestObjectName(heldOtherID)),
		"this job's manifest under another epoch":       sealManifestAs(otherEpoch, manifestName),
		"the same manifest under a content key":         contentInItsPlace,
		"a changed byte":                                changed,
		"today's artifact":                              []byte(`{"version":2,"kms_key":"k","wrapped_dek":"AA==","nonce":"AA==","ciphertext":"AA=="}`),
		"not an artifact":                               []byte(`{}`),
		"nothing":                                       nil,
	}
	for name, manifest := range failing {
		job, record, err := f.fresh().openJob(context.Background(), heldTestID, activeName, manifestName, f.stored, fetchBytes(manifest, nil))
		var failed *heldCheckError
		if !errors.As(err, &failed) || failed.check != 2 || job != nil || record != nil {
			t.Errorf("%s: got %v, %v; want check 2 to fail", name, job, err)
		}
	}

	// A storage error is a storage error, not a failed check.
	_, _, err = f.fresh().openJob(context.Background(), heldTestID, activeName, manifestName, f.stored,
		func(context.Context) ([]byte, error) { return nil, storageError })
	if !errors.Is(err, storageError) {
		t.Errorf("a storage error came back as %v", err)
	}
	// The true manifest still opens.
	if _, _, err := f.fresh().openJob(context.Background(), heldTestID, activeName, manifestName, f.stored, fetchBytes(f.manifest, nil)); err != nil {
		t.Errorf("the job's own manifest: %v", err)
	}
	// Asked for under another batch id, the same stored objects do not open.
	_, _, err = f.fresh().openJob(context.Background(), heldOtherID, activeName, manifestName, f.stored, fetchBytes(f.manifest, nil))
	var failed *heldCheckError
	if !errors.As(err, &failed) || failed.check != 2 {
		t.Errorf("another batch id: %v", err)
	}
}

func TestOpenJobCheckThreeTheMAC(t *testing.T) {
	f := newHeldFixture(t)
	activeName := activeJobName(heldTestID)
	manifestName := manifestObjectName(heldTestID)
	envelope, _ := format3.ParseEnvelope(f.stored)

	reencode := func(change func(*format3.Envelope)) []byte {
		t.Helper()
		changed := envelope
		changed.Record = bytes.Clone(envelope.Record)
		change(&changed)
		stored, err := changed.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	cases := map[string]struct {
		name   string
		stored []byte
	}{
		"the active record under the finished name": {terminalJobName(heldTestID), f.stored},
		"the record under another batch's name":     {activeJobName(heldOtherID), f.stored},
		"one changed byte of the record":            {activeName, reencode(func(e *format3.Envelope) { e.Record[8] ^= 1 })},
		"one more byte of the record":               {activeName, reencode(func(e *format3.Envelope) { e.Record = append(e.Record, ' ') })},
		"one changed bit of the MAC":                {activeName, reencode(func(e *format3.Envelope) { e.MAC[0] ^= 1 })},
		"a MAC of zeros":                            {activeName, reencode(func(e *format3.Envelope) { e.MAC = [format3.MACSize]byte{} })},
	}
	for label, tc := range cases {
		job, record, err := f.fresh().openJob(context.Background(), heldTestID, tc.name, manifestName, tc.stored, fetchBytes(f.manifest, nil))
		var failed *heldCheckError
		if !errors.As(err, &failed) || failed.check != 3 || job != nil || record != nil {
			t.Errorf("%s: got %v, %v; want check 3 to fail", label, job, err)
		}
	}

	// A record that names another manifest hash, or another epoch, fails at
	// the manifest already.
	for label, stored := range map[string][]byte{
		"another manifest hash": reencode(func(e *format3.Envelope) { e.Manifest[0] ^= 1 }),
		"another epoch":         reencode(func(e *format3.Envelope) { e.Epoch = heldOtherEpoch }),
	} {
		_, _, err := f.fresh().openJob(context.Background(), heldTestID, activeName, manifestName, stored, fetchBytes(f.manifest, nil))
		var failed *heldCheckError
		if !errors.As(err, &failed) || failed.check != 2 {
			t.Errorf("%s: got %v; want check 2 to fail", label, err)
		}
	}

	// A record made for the finished name verifies there and only there.
	finished, err := f.protector.sealRecord(f.job, terminalJobName(heldTestID), f.record)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(finished, f.stored) {
		t.Error("the finished record's envelope is the active one's")
	}
	if _, _, err := f.fresh().openJob(context.Background(), heldTestID, terminalJobName(heldTestID), manifestName, finished, fetchBytes(f.manifest, nil)); err != nil {
		t.Errorf("the finished record under its own name: %v", err)
	}
	if _, _, err := f.fresh().openJob(context.Background(), heldTestID, activeName, manifestName, finished, fetchBytes(f.manifest, nil)); err == nil {
		t.Error("the finished record verified under the active name")
	}
}

func TestHeldContentOpensForThisJobThisOwnerAndThisNameOnly(t *testing.T) {
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 7)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}

	// The context of a job with another manifest (same id, same epoch, same
	// owner): its content keys are other keys.
	otherManifest := heldTestManifest(heldTestID, heldTestEpoch)
	otherManifest.Model = "another/model"
	_, besideOther, err := f.fresh().sealManifest(otherManifest, manifestObjectName(heldTestID))
	if err != nil {
		t.Fatal(err)
	}
	// The context of a caller who is not the owner.
	stranger, isOwner := f.job.forCaller(heldOtherOwner)
	if isOwner {
		t.Fatal("a caller with another key hash counts as the owner")
	}
	owner, isOwner := f.job.forCaller(heldTestOwner)
	if !isOwner || !reflect.DeepEqual(owner, f.job) {
		t.Fatalf("the owner's own read context: %+v, %v", owner, isOwner)
	}
	otherEpochJob := *f.job
	otherEpochJob.epoch = heldOtherEpoch
	otherBatch := *f.job
	otherBatch.batchID = heldOtherID

	// Each is tried on the protector that sealed, which has the key in
	// memory for the owner, and on one that has nothing in memory.
	for _, kept := range []bool{true, false} {
		protector := f.protector
		if !kept {
			protector = f.fresh()
		}
		refused := map[string]func() ([]byte, error){
			"beside another manifest":       func() ([]byte, error) { return protector.open(context.Background(), besideOther, name, sealed) },
			"for a caller who is not owner": func() ([]byte, error) { return protector.open(context.Background(), stranger, name, sealed) },
			"under another epoch":           func() ([]byte, error) { return protector.open(context.Background(), &otherEpochJob, name, sealed) },
			"under another batch id":        func() ([]byte, error) { return protector.open(context.Background(), &otherBatch, name, sealed) },
			"under another item's name": func() ([]byte, error) {
				return protector.open(context.Background(), f.job, itemResultName(heldTestID, 8), sealed)
			},
			"under the state's name": func() ([]byte, error) {
				return protector.open(context.Background(), f.job, itemStateName(heldTestID, 7), sealed)
			},
			"the manifest as content": func() ([]byte, error) {
				return protector.open(context.Background(), f.job, manifestObjectName(heldTestID), f.manifest)
			},
			"today's artifact": func() ([]byte, error) {
				return protector.open(context.Background(), f.job, name, []byte(`{"version":2,"kms_key":"k","wrapped_dek":"AA==","nonce":"AA==","ciphertext":"AA=="}`))
			},
			"a format 3 artifact with a cloud key field": func() ([]byte, error) {
				return protector.open(context.Background(), f.job, name, append(bytes.Clone(sealed[:len(sealed)-1]), []byte(`,"kms_key":"k"}`)...))
			},
			"a changed byte": func() ([]byte, error) {
				changed := bytes.Clone(sealed)
				changed[len(changed)-8] ^= 1
				return protector.open(context.Background(), f.job, name, changed)
			},
		}
		for label, open := range refused {
			if plaintext, err := open(); !errors.Is(err, errHeldArtifact) || plaintext != nil {
				t.Errorf("%s (key in memory: %v): got %q, %v", label, kept, plaintext, err)
			}
		}
		if plaintext, err := protector.open(context.Background(), owner, name, sealed); err != nil || string(plaintext) != "an answer" {
			t.Errorf("the owner's read (key in memory: %v): %q, %v", kept, plaintext, err)
		}
	}
}

func TestHeldProtectorAsksBeforeEveryUseOfAKeyInMemory(t *testing.T) {
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 1)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.protector.open(context.Background(), f.job, name, sealed); err != nil {
		t.Fatal(err)
	}
	// Everything is in memory now: the content key and the manifest. Take the
	// permission away: nothing is opened, sealed or verified from memory.
	f.keys.setUsable(heldTestEpoch, false)
	_, wrapsBefore, unwrapsBefore, macsBefore := f.keys.counts()
	manifestName := manifestObjectName(heldTestID)
	acts := map[string]func() error{
		"open content": func() error { _, err := f.protector.open(context.Background(), f.job, name, sealed); return err },
		"seal content": func() error { _, err := f.protector.seal(f.job, name, []byte("x")); return err },
		"seal a record": func() error {
			_, err := f.protector.sealRecord(f.job, activeJobName(heldTestID), f.record)
			return err
		},
		"open the job": func() error {
			_, _, err := f.protector.openJob(context.Background(), heldTestID, activeJobName(heldTestID), manifestName, f.stored, fetchBytes(f.manifest, nil))
			return err
		},
		"the manifest in memory": func() error {
			_, err := f.protector.manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetchBytes(f.manifest, nil))
			return err
		},
		"a new manifest": func() error {
			_, _, err := f.protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
			return err
		},
	}
	for label, act := range acts {
		if err := act(); !errors.Is(err, errHeldKeyUnavailable) {
			t.Errorf("%s without the permission: %v", label, err)
		}
	}
	if _, wraps, unwraps, macs := f.keys.counts(); wraps != wrapsBefore || unwraps != unwrapsBefore || macs != macsBefore {
		t.Error("a key was used without the permission")
	}
	// With the permission back, the same acts work again.
	f.keys.setUsable(heldTestEpoch, true)
	for label, act := range acts {
		if err := act(); err != nil {
			t.Errorf("%s with the permission back: %v", label, err)
		}
	}
}

func TestHeldProtectorAsksAgainAfterAPause(t *testing.T) {
	// The permission is there when an open begins and gone when the stored
	// manifest has been read: no key is used after that, and the answer is
	// "not usable now". The same for the record's MAC taken alone.
	f := newHeldFixture(t)
	protector := f.fresh()
	fetch := func(context.Context) ([]byte, error) {
		f.keys.setUsable(heldTestEpoch, false)
		return f.manifest, nil
	}
	_, wrapsBefore, unwrapsBefore, macsBefore := f.keys.counts()
	_, _, err := protector.openJob(context.Background(), heldTestID, activeJobName(heldTestID), manifestObjectName(heldTestID), f.stored, fetch)
	if !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("the permission went while the manifest was read: %v", err)
	}
	envelope, _ := format3.ParseEnvelope(f.stored)
	if err := protector.checkRecordMAC(context.Background(), activeJobName(heldTestID), envelope); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("the record's MAC without the permission: %v", err)
	}
	if _, wraps, unwraps, macs := f.keys.counts(); wraps != wrapsBefore || unwraps != unwrapsBefore || macs != macsBefore {
		t.Error("a key was used after the permission was gone")
	}
	f.keys.setUsable(heldTestEpoch, true)
	if err := protector.checkRecordMAC(context.Background(), activeJobName(heldTestID), envelope); err != nil {
		t.Errorf("the record's MAC with the permission: %v", err)
	}
}

// wrongManifest stores, as a manifest of the batch id asked for and under
// the given epoch, a plaintext that a correct writer would never have put
// there. Only a holder of the epoch can make such an object; the reader
// checks what the manifest says all the same.
func wrongManifest(t *testing.T, keys *fakeHeldKeys, epoch format3.EpochID, askedID, name string, plaintext []byte) ([]byte, [format3.HashSize]byte) {
	t.Helper()
	dek := bytes.Repeat([]byte{0x5a}, format3.DEKSize)
	aad, err := format3.ManifestKeyAAD(askedID)
	if err != nil {
		t.Fatal(err)
	}
	wrappedBytes, err := keys.WrapDEK(epoch, dek, aad)
	if err != nil {
		t.Fatal(err)
	}
	var wrapped [format3.WrappedDEKSize]byte
	copy(wrapped[:], wrappedBytes)
	var nonce [format3.NonceSize]byte
	ciphertext, err := format3.EncryptContent(dek, nonce, askedID, name, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := format3.Artifact{Epoch: epoch, WrappedDEK: wrapped, Nonce: nonce, Ciphertext: ciphertext}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return stored, format3.ManifestHash(plaintext)
}

func TestManifestIsCheckedForWhatItSays(t *testing.T) {
	// A manifest that opens under the epoch and has the hash the record
	// names still has to name the batch id asked for and that epoch, and its
	// artifact has to name the epoch too.
	f := newHeldFixture(t)
	name := manifestObjectName(heldTestID)
	fetchOf := func(stored []byte) func(context.Context) ([]byte, error) { return fetchBytes(stored, nil) }

	good := mustEncodeManifest(t, heldTestManifest(heldTestID, heldTestEpoch))
	stored, hash := wrongManifest(t, f.keys, heldTestEpoch, heldTestID, name, good)
	if _, err := f.fresh().manifestFor(context.Background(), heldTestID, name, heldTestEpoch, hash, fetchOf(stored)); err != nil {
		t.Fatalf("the helper's own good manifest does not open: %v", err)
	}

	cases := map[string][]byte{
		"it names another batch id": mustEncodeManifest(t, heldTestManifest(heldOtherID, heldTestEpoch)),
		"it names another epoch":    mustEncodeManifest(t, heldTestManifest(heldTestID, heldOtherEpoch)),
		"it is not a manifest":      []byte(`{"v":1}`),
		"it has a space at the end": append(bytes.Clone(good), ' '),
	}
	for label, plaintext := range cases {
		stored, hash := wrongManifest(t, f.keys, heldTestEpoch, heldTestID, name, plaintext)
		_, err := f.fresh().manifestFor(context.Background(), heldTestID, name, heldTestEpoch, hash, fetchOf(stored))
		var failed *heldCheckError
		if !errors.As(err, &failed) || failed.check != 2 {
			t.Errorf("%s: %v", label, err)
		}
	}

	// The same good manifest in an artifact that names another epoch: the
	// field is refused although everything under it opens.
	artifact, err := format3.ParseArtifact(stored)
	if err != nil {
		t.Fatal(err)
	}
	artifact.Epoch = heldOtherEpoch
	renamed, err := artifact.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.fresh().manifestFor(context.Background(), heldTestID, name, heldTestEpoch, hash, fetchOf(renamed))
	var failed *heldCheckError
	if !errors.As(err, &failed) || failed.check != 2 {
		t.Errorf("a manifest artifact that names another epoch: %v", err)
	}
}

func TestHeldContentArtifactHasToNameTheJobsEpoch(t *testing.T) {
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 3)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := format3.ParseArtifact(sealed)
	if err != nil {
		t.Fatal(err)
	}
	artifact.Epoch = heldOtherEpoch
	renamed, err := artifact.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// Under the job's context the artifact names the wrong epoch.
	for _, protector := range []*heldProtector{f.protector, f.fresh()} {
		if _, err := protector.open(context.Background(), f.job, name, renamed); !errors.Is(err, errHeldArtifact) {
			t.Errorf("an artifact that names another epoch: %v", err)
		}
	}
	// Under a context of that other epoch the artifact's field fits, and its
	// key is not found in memory under the job's epoch: the other epoch's
	// key does not unwrap it.
	otherEpochJob := *f.job
	otherEpochJob.epoch = heldOtherEpoch
	if _, err := f.protector.open(context.Background(), &otherEpochJob, name, renamed); !errors.Is(err, errHeldArtifact) {
		t.Errorf("a key kept under one epoch was found under another: %v", err)
	}
	if plaintext, err := f.protector.open(context.Background(), f.job, name, sealed); err != nil || string(plaintext) != "an answer" {
		t.Errorf("the artifact as it was stored: %q, %v", plaintext, err)
	}
}

func TestHeldProtectorLosesThePermissionInTheMiddleOfAnOpen(t *testing.T) {
	// The permission goes while the held key is unwrapping: the answer is
	// "not usable now", not "the object does not open".
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 1)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	protector := f.fresh()
	f.keys.onUnwrap = func() { f.keys.setUsable(heldTestEpoch, false) }
	if _, err := protector.open(context.Background(), f.job, name, sealed); !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("content: %v", err)
	}
	f.keys.setUsable(heldTestEpoch, true)
	_, err = protector.manifestFor(context.Background(), heldTestID, manifestObjectName(heldTestID), heldTestEpoch, f.job.manifestHash, fetchBytes(f.manifest, nil))
	if !errors.Is(err, errHeldKeyUnavailable) {
		t.Errorf("the manifest: %v", err)
	}
	f.keys.onUnwrap = nil
	f.keys.setUsable(heldTestEpoch, true)
}

func TestHeldContentKeysAreKeptAnHourAndBounded(t *testing.T) {
	keys := newFakeHeldKeys(heldTestEpoch)
	now := time.Unix(1800000000, 0)
	protector := &heldProtector{keys: keys, now: func() time.Time { return now }, cacheEntries: 3}
	_, job, err := protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestObjectName(heldTestID))
	if err != nil {
		t.Fatal(err)
	}
	_, wraps0, _, _ := keys.counts() // the manifest's own key

	// Many objects in one hour: one content key, wrapped once.
	var sealed [][]byte
	for i := 0; i < 50; i++ {
		stored, err := protector.seal(job, itemResultName(heldTestID, i), []byte(fmt.Sprintf("answer %d", i)))
		if err != nil {
			t.Fatal(err)
		}
		sealed = append(sealed, stored)
		now = now.Add(time.Minute)
	}
	if _, wraps, _, _ := keys.counts(); wraps != wraps0+1 {
		t.Errorf("50 objects in 50 minutes used %d content keys, want 1", wraps-wraps0)
	}
	first, _ := format3.ParseArtifact(sealed[0])
	last, _ := format3.ParseArtifact(sealed[49])
	if first.WrappedDEK != last.WrappedDEK {
		t.Error("objects of one hour carry different wrapped keys")
	}
	if first.Nonce == last.Nonce {
		t.Error("two objects under one key share a nonce")
	}
	// They open from memory: the held key unwraps nothing.
	for i, stored := range sealed {
		if plaintext, err := protector.open(context.Background(), job, itemResultName(heldTestID, i), stored); err != nil || string(plaintext) != fmt.Sprintf("answer %d", i) {
			t.Fatalf("object %d: %q, %v", i, plaintext, err)
		}
	}
	if _, _, unwraps, _ := keys.counts(); unwraps != 0 {
		t.Errorf("%d unwraps for keys that were in memory", unwraps)
	}

	// After the hour a new key is made, and the old one is gone from memory
	// and zeroed there.
	var kept []*heldDEKEntry
	for _, entry := range protector.deks {
		kept = append(kept, entry)
	}
	if len(kept) != 1 {
		t.Fatalf("%d keys in memory, want 1", len(kept))
	}
	keptBytes := kept[0].dek
	now = now.Add(11 * time.Minute) // 61 minutes after the key was made
	later, err := protector.seal(job, itemResultName(heldTestID, 50), []byte("later"))
	if err != nil {
		t.Fatal(err)
	}
	laterArtifact, _ := format3.ParseArtifact(later)
	if laterArtifact.WrappedDEK == first.WrappedDEK {
		t.Error("a content key was used for more than an hour")
	}
	if !bytes.Equal(keptBytes, make([]byte, format3.DEKSize)) {
		t.Error("an expired key was not zeroed in memory")
	}
	// The old objects still open: the held key unwraps their key again.
	if _, err := protector.open(context.Background(), job, itemResultName(heldTestID, 0), sealed[0]); err != nil {
		t.Fatal(err)
	}
	if _, _, unwraps, _ := keys.counts(); unwraps != 1 {
		t.Errorf("%d unwraps after the key expired from memory, want 1", unwraps)
	}

	// The bound: with room for three, a fourth key pushes the least recently
	// used one out, zeroed.
	other := heldTestManifest(heldTestID, heldTestEpoch)
	for i := 0; i < 4; i++ {
		other.Model = fmt.Sprintf("model-%d", i)
		_, another, err := protector.sealManifest(other, manifestObjectName(heldTestID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protector.seal(another, itemResultName(heldTestID, 0), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if len(protector.deks) != 3 {
		t.Errorf("%d keys in memory with room for 3", len(protector.deks))
	}
	if len(protector.sealing) > len(protector.deks) {
		t.Errorf("%d sealing keys are named and only %d keys are kept", len(protector.sealing), len(protector.deks))
	}
	for seal, name := range protector.sealing {
		if protector.deks[name] == nil || seal.epoch != name.epoch || seal.aad != name.aad {
			t.Error("a sealing key is named that is not kept")
		}
	}
}

func TestHeldManifestsInMemory(t *testing.T) {
	f := newHeldFixture(t)
	activeName := activeJobName(heldTestID)
	manifestName := manifestObjectName(heldTestID)
	protector := f.fresh()
	fetches := 0
	fetch := fetchBytes(f.manifest, &fetches)
	for i := 0; i < 3; i++ {
		if _, _, err := protector.openJob(context.Background(), heldTestID, activeName, manifestName, f.stored, fetch); err != nil {
			t.Fatal(err)
		}
	}
	if fetches != 1 {
		t.Errorf("the manifest was fetched %d times for three opens, want 1", fetches)
	}

	// A record that names another hash does not find the kept manifest: the
	// stored one is read, and it does not have that hash.
	envelope, _ := format3.ParseEnvelope(f.stored)
	envelope.Manifest[0] ^= 1
	otherHash, err := envelope.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = protector.openJob(context.Background(), heldTestID, activeName, manifestName, otherHash, fetch)
	var failed *heldCheckError
	if !errors.As(err, &failed) || failed.check != 2 || fetches != 2 {
		t.Errorf("another hash: %v after %d fetches", err, fetches)
	}
	// Nor does a lookup under another batch id or another epoch.
	for label, name := range map[string]heldManifestName{
		"another batch id": {batchID: heldOtherID, epoch: heldTestEpoch, hash: f.job.manifestHash},
		"another epoch":    {batchID: heldTestID, epoch: heldOtherEpoch, hash: f.job.manifestHash},
	} {
		if _, ok, err := protector.keptManifest(name); ok || err != nil {
			t.Errorf("a kept manifest was found under %s: %v", label, err)
		}
	}

	// What comes out of memory is the caller's own copy.
	pool := format3.Manifest{
		BatchID: "batch_pool_ffeeddccbbaa99887766554433221100", Kind: format3.KindPool, Owner: heldTestOwner,
		Endpoint: "/v1/responses", Model: "trustedrouter/efficient", Count: 3,
		CreatedAt: 1800000000, DeadlineBound: 1800608400, Epoch: heldTestEpoch,
		Pool: &format3.PoolTerms{
			OrderID: "pool_ffeeddccbbaa99887766554433221100", Grade: "efficient", LimitBPS: 2500,
			LifetimeSeconds: 604800, OnDeadline: "spot", MinPrivacy: "confidential", MaxPrice: "25%", FinishWithin: "7d",
		},
	}
	_, poolJob, err := protector.sealManifest(pool, auctionManifestObjectName(pool.BatchID))
	if err != nil {
		t.Fatal(err)
	}
	poolJob.manifest.Pool.MinPrivacy = "open"
	pool.Pool.MinPrivacy = "open"
	name := heldManifestName{batchID: pool.BatchID, epoch: heldTestEpoch, hash: poolJob.manifestHash}
	first, ok, err := protector.keptManifest(name)
	if err != nil || !ok || first.Pool.MinPrivacy != "confidential" {
		t.Fatalf("the kept manifest changed with the caller's copy: %+v, %v", first.Pool, err)
	}
	first.Pool.MinPrivacy = "open"
	if second, _, _ := protector.keptManifest(name); second.Pool.MinPrivacy != "confidential" {
		t.Error("the kept manifest changed with what a lookup returned")
	}

	// The bound.
	bounded := &heldProtector{keys: f.keys}
	const manifestsKept uint32 = heldManifestCacheEntries + 10
	for i := uint32(0); i < manifestsKept; i++ {
		job := &heldJob{batchID: heldTestID, epoch: heldTestEpoch}
		binary.BigEndian.PutUint32(job.manifestHash[:], i)
		bounded.keepManifest(job)
	}
	if len(bounded.manifests) != heldManifestCacheEntries {
		t.Errorf("%d manifests in memory, want %d", len(bounded.manifests), heldManifestCacheEntries)
	}
	var oldest, newest heldManifestName
	oldest = heldManifestName{batchID: heldTestID, epoch: heldTestEpoch}
	newest = oldest
	binary.BigEndian.PutUint32(newest.hash[:], manifestsKept-1)
	if _, ok, err := bounded.keptManifest(oldest); ok || err != nil {
		t.Errorf("the least recently used manifest was kept past the bound: %v", err)
	}
	if _, ok, err := bounded.keptManifest(newest); !ok || err != nil {
		t.Errorf("the newest manifest was not kept: %v", err)
	}
}

func TestHeldProtectorWithManyGoroutines(t *testing.T) {
	// Seals and opens of one job from many goroutines at once, with a cache
	// too small for them: every object opens, and the race detector sees the
	// rest.
	keys := newFakeHeldKeys(heldTestEpoch)
	protector := &heldProtector{keys: keys, cacheEntries: 2}
	_, job, err := protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestObjectName(heldTestID))
	if err != nil {
		t.Fatal(err)
	}
	stranger, _ := job.forCaller(heldOtherOwner)
	var wait sync.WaitGroup
	failures := make(chan string, 64)
	for worker := 0; worker < 8; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			for i := 0; i < 50; i++ {
				name := itemResultName(heldTestID, worker*1000+i)
				content := []byte(fmt.Sprintf("answer %d of %d", i, worker))
				sealed, err := protector.seal(job, name, content)
				if err != nil {
					failures <- "seal: " + err.Error()
					return
				}
				opened, err := protector.open(context.Background(), job, name, sealed)
				if err != nil || !bytes.Equal(opened, content) {
					failures <- fmt.Sprintf("open: %q, %v", opened, err)
					return
				}
				if _, err := protector.open(context.Background(), stranger, name, sealed); !errors.Is(err, errHeldArtifact) {
					failures <- fmt.Sprintf("a stranger's open: %v", err)
					return
				}
			}
		}(worker)
	}
	wait.Wait()
	close(failures)
	for failure := range failures {
		t.Error(failure)
	}
}

func TestHeldErrorsCarryNothingFromStoredObjects(t *testing.T) {
	for check := 1; check <= 5; check++ {
		text := (&heldCheckError{check: check}).Error()
		if !strings.HasPrefix(text, "batch: ") || strings.ContainsAny(text, "{}\"") {
			t.Errorf("check %d: %q", check, text)
		}
	}
}
