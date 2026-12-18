package batch

import (
	"context"
	"crypto/rand"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The permission is asked for at the moment of each act and never carried
// over a wait. These tests make the protector wait where it can wait (for its
// own lock, for the store, for the source of randomness, for the held key),
// take the permission away meanwhile, and check that nothing is done with a
// key afterwards.

// warmFixture is a job whose content key, sealing key and manifest are all
// in the protector's memory, with one stored object under name.
func warmFixture(t *testing.T) (f *heldFixture, name string, sealed []byte) {
	t.Helper()
	f = newHeldFixture(t)
	name = itemResultName(heldTestID, 1)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.protector.open(context.Background(), f.job, name, sealed); err != nil {
		t.Fatal(err)
	}
	return f, name, sealed
}

func TestHeldProtectorAsksAgainAfterWaitingForItsLock(t *testing.T) {
	// An act begins with the permission, then waits for the lock of the
	// protector's memory while the permission runs out. Everything the act
	// needs is in memory. It takes nothing from there: no key, no manifest.
	f, name, sealed := warmFixture(t)
	manifestName := manifestObjectName(heldTestID)
	fetched := 0
	fetch := fetchBytes(f.manifest, &fetched)
	var opened []byte
	acts := map[string]func() error{
		"open content with a kept key": func() error {
			var err error
			opened, err = f.protector.open(context.Background(), f.job, name, sealed)
			return err
		},
		"seal content with the kept key": func() error {
			_, err := f.protector.seal(f.job, name, []byte("x"))
			return err
		},
		"the kept manifest": func() error {
			_, err := f.protector.manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetch)
			return err
		},
		"open the job": func() error {
			_, _, err := f.protector.openJob(context.Background(), heldTestID, activeJobName(heldTestID), manifestName, f.stored, fetch)
			return err
		},
	}
	for label, act := range acts {
		// Without the wait the act works, from memory alone.
		_, wrapsBefore, unwrapsBefore, _ := f.keys.counts()
		if err := act(); err != nil || fetched != 0 {
			t.Fatalf("%s, undisturbed: %v after %d fetches", label, err, fetched)
		}
		if _, wraps, unwraps, _ := f.keys.counts(); wraps != wrapsBefore || unwraps != unwrapsBefore {
			t.Fatalf("%s, undisturbed, did not work from memory", label)
		}

		opened = nil
		asked := make(chan struct{}, 64)
		f.keys.onAsk = func() {
			select {
			case asked <- struct{}{}:
			default:
			}
		}
		_, wrapsBefore, unwrapsBefore, macsBefore := f.keys.counts()
		f.protector.mu.Lock()
		done := make(chan error, 1)
		go func() { done <- act() }()
		// The act has asked and was told yes. It waits for the lock now, or
		// is about to. The permission runs out before it gets the lock.
		select {
		case <-asked:
		case <-time.After(2 * time.Second):
			// The act went for the lock without a question. Then what
			// follows would be a test of something else: the lock is
			// given up, the act is let finish, and the case has failed.
			f.protector.mu.Unlock()
			<-done
			f.keys.onAsk = nil
			t.Errorf("%s went for the lock without asking first", label)
			continue
		}
		f.keys.setUsable(heldTestEpoch, false)
		f.protector.mu.Unlock()
		err := <-done
		f.keys.onAsk = nil
		if !errors.Is(err, errHeldKeyUnavailable) {
			t.Errorf("%s after waiting for the lock without the permission: %v", label, err)
		}
		if opened != nil {
			t.Errorf("%s: content came back without the permission", label)
		}
		if _, wraps, unwraps, macs := f.keys.counts(); wraps != wrapsBefore || unwraps != unwrapsBefore || macs != macsBefore {
			t.Errorf("%s: a key operation was made without the permission", label)
		}
		if fetched != 0 {
			t.Errorf("%s: the store was read without the permission", label)
		}
		f.keys.setUsable(heldTestEpoch, true)
	}
}

// switchingReader is a source of randomness that takes the permission away
// while it is being read, from its nth read on.
type switchingReader struct {
	keys  *fakeHeldKeys
	from  int
	reads int
}

func (r *switchingReader) Read(p []byte) (int, error) {
	r.reads++
	if r.reads >= r.from {
		r.keys.setUsable(heldTestEpoch, false)
	}
	return rand.Read(p)
}

func TestHeldProtectorAsksAgainAfterTheSourceOfRandomness(t *testing.T) {
	// The permission runs out while a nonce is being read. Nothing is
	// encrypted after that, with a kept key or with a new one.
	f, name, _ := warmFixture(t)
	manifestName := manifestObjectName(heldTestID)
	other := heldTestManifest(heldTestID, heldTestEpoch)
	other.Model = "another/model"
	_, coldJob, err := f.protector.sealManifest(other, manifestName)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		label string
		// from: the read from which the permission is gone. A kept key
		// needs one read, the nonce; a new key or a manifest two, the key
		// and the nonce.
		from      int
		act       func() ([]byte, error)
		wantWraps int
	}{
		{"seal content with the kept key", 1, func() ([]byte, error) { return f.protector.seal(f.job, name, []byte("x")) }, 0},
		{"seal content with a new key", 2, func() ([]byte, error) { return f.protector.seal(coldJob, name, []byte("x")) }, 1},
		{"seal a manifest", 2, func() ([]byte, error) {
			stored, _, err := f.protector.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
			return stored, err
		}, 1},
	}
	for _, tc := range cases {
		reader := &switchingReader{keys: f.keys, from: tc.from}
		f.protector.rand = reader
		_, wrapsBefore, _, _ := f.keys.counts()
		stored, err := tc.act()
		f.protector.rand = nil
		if !errors.Is(err, errHeldKeyUnavailable) || stored != nil {
			t.Errorf("%s, the permission gone while the nonce was read: %d bytes, %v", tc.label, len(stored), err)
		}
		if reader.reads != tc.from {
			t.Errorf("%s: %d reads of randomness, want %d", tc.label, reader.reads, tc.from)
		}
		if _, wraps, _, _ := f.keys.counts(); wraps-wrapsBefore != tc.wantWraps {
			t.Errorf("%s: %d wraps, want %d", tc.label, wraps-wrapsBefore, tc.wantWraps)
		}
		f.keys.setUsable(heldTestEpoch, true)
		if stored, err := tc.act(); err != nil || stored == nil {
			t.Errorf("%s with the permission: %v", tc.label, err)
		}
	}
}

func TestHeldProtectorAsksAgainBeforeItDecrypts(t *testing.T) {
	// The held key unwraps a key, and the permission runs out right after.
	// The key is not used: nothing is decrypted with it.
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 1)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	manifestName := manifestObjectName(heldTestID)
	for label, act := range map[string]func(p *heldProtector) (any, error){
		"content": func(p *heldProtector) (any, error) {
			plaintext, err := p.open(context.Background(), f.job, name, sealed)
			if plaintext == nil {
				return nil, err
			}
			return plaintext, err
		},
		"the manifest": func(p *heldProtector) (any, error) {
			manifest, err := p.manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetchBytes(f.manifest, nil))
			if reflect.DeepEqual(manifest, format3.Manifest{}) {
				return nil, err
			}
			return manifest, err
		},
	} {
		protector := f.fresh()
		_, _, unwrapsBefore, _ := f.keys.counts()
		f.keys.afterOp = func() { f.keys.setUsable(heldTestEpoch, false) }
		got, err := act(protector)
		f.keys.afterOp = nil
		if !errors.Is(err, errHeldKeyUnavailable) || got != nil {
			t.Errorf("%s, the permission gone right after the unwrap: %v, %v", label, got, err)
		}
		if _, _, unwraps, _ := f.keys.counts(); unwraps != unwrapsBefore+1 {
			t.Errorf("%s: %d unwraps, want one", label, unwraps-unwrapsBefore)
		}
		f.keys.setUsable(heldTestEpoch, true)
		if got, err := act(protector); err != nil || got == nil {
			t.Errorf("%s with the permission: %v", label, err)
		}
	}
}

func TestWhatTheHeldKeySaidStandsWhateverComesAfter(t *testing.T) {
	// The first review's second case. The held key refuses an operation
	// because the permission has run out, and a mark write renews the
	// permission before the caller looks at the error. The answer is "not
	// usable now" all the same: never that a stored object does not open,
	// and never that a check failed.
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 1)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	manifestName := manifestObjectName(heldTestID)
	envelope, _ := format3.ParseEnvelope(f.stored)
	gone := func() { f.keys.setUsable(heldTestEpoch, false) }
	back := func() { f.keys.setUsable(heldTestEpoch, true) }

	other := heldTestManifest(heldTestID, heldTestEpoch)
	other.Model = "another/model"
	_, coldJob, err := f.protector.sealManifest(other, manifestName)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]func(p *heldProtector) error{
		"an unwrap for content": func(p *heldProtector) error { _, err := p.open(context.Background(), f.job, name, sealed); return err },
		"an unwrap for the manifest": func(p *heldProtector) error {
			_, err := p.manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetchBytes(f.manifest, nil))
			return err
		},
		"an unwrap for a job": func(p *heldProtector) error {
			_, _, err := p.openJob(context.Background(), heldTestID, activeJobName(heldTestID), manifestName, f.stored, fetchBytes(f.manifest, nil))
			return err
		},
		"a MAC that is checked": func(p *heldProtector) error {
			return p.checkRecordMAC(context.Background(), activeJobName(heldTestID), envelope)
		},
		"a MAC that is made": func(p *heldProtector) error {
			_, err := p.sealRecord(f.job, activeJobName(heldTestID), f.record)
			return err
		},
		"a wrap for content": func(p *heldProtector) error { _, err := p.seal(coldJob, name, []byte("x")); return err },
		"a wrap for a manifest": func(p *heldProtector) error {
			_, _, err := p.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
			return err
		},
	}
	for label, act := range refused {
		f.keys.onWrap, f.keys.onUnwrap, f.keys.onMAC, f.keys.afterOp = gone, gone, gone, back
		err := act(f.fresh())
		f.keys.onWrap, f.keys.onUnwrap, f.keys.onMAC, f.keys.afterOp = nil, nil, nil, nil
		if !errors.Is(err, errHeldKeyUnavailable) {
			t.Errorf("%s, refused and the permission back at once: %v", label, err)
		}
		var failed *heldCheckError
		if errors.As(err, &failed) || errors.Is(err, errHeldArtifact) || errors.Is(err, errHeldKeyOperation) {
			t.Errorf("%s, refused: %v says more than \"not usable now\"", label, err)
		}
		if !f.keys.MayUse(heldTestEpoch) {
			t.Fatalf("%s: the fixture did not give the permission back", label)
		}
	}

	// The other way round. The operation was made, with the permission, and
	// what is stored does not open; the permission runs out right after. What
	// the operation found stands: the object does not open, and the check
	// has failed.
	damaged := append([]byte(nil), f.manifest...)
	artifact, err := format3.ParseArtifact(damaged)
	if err != nil {
		t.Fatal(err)
	}
	artifact.WrappedDEK[20] ^= 1
	damaged, err = artifact.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f.keys.afterOp = gone
	_, err = f.fresh().manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetchBytes(damaged, nil))
	var failed *heldCheckError
	if !errors.As(err, &failed) || failed.check != 2 {
		t.Errorf("a manifest whose key does not unwrap, the permission gone right after: %v", err)
	}
	back()
	content, err := format3.ParseArtifact(sealed)
	if err != nil {
		t.Fatal(err)
	}
	content.WrappedDEK[20] ^= 1
	damagedContent, err := content.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.fresh().open(context.Background(), f.job, name, damagedContent); !errors.Is(err, errHeldArtifact) {
		t.Errorf("content whose key does not unwrap, the permission gone right after: %v", err)
	}
	f.keys.afterOp = nil
	back()
}

func TestAHeldKeyOperationThatFailsIsNotACheckThatFailed(t *testing.T) {
	// A wrap or a MAC that fails for a reason of its own, and an answer of
	// the wrong size, say nothing about the job: not "not usable now", not
	// that a stored object does not open, not that a check failed.
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 1)
	sealed, err := f.protector.seal(f.job, name, []byte("an answer"))
	if err != nil {
		t.Fatal(err)
	}
	manifestName := manifestObjectName(heldTestID)
	envelope, _ := format3.ParseEnvelope(f.stored)
	other := heldTestManifest(heldTestID, heldTestEpoch)
	other.Model = "another/model"
	_, coldJob, err := f.protector.sealManifest(other, manifestName)
	if err != nil {
		t.Fatal(err)
	}

	acts := map[string]func(p *heldProtector) error{
		"a wrap for content": func(p *heldProtector) error { _, err := p.seal(coldJob, name, []byte("x")); return err },
		"a wrap for a manifest": func(p *heldProtector) error {
			_, _, err := p.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
			return err
		},
		"a MAC that is made": func(p *heldProtector) error {
			_, err := p.sealRecord(f.job, activeJobName(heldTestID), f.record)
			return err
		},
		"a MAC that is checked": func(p *heldProtector) error {
			return p.checkRecordMAC(context.Background(), activeJobName(heldTestID), envelope)
		},
		"an unwrap for content": func(p *heldProtector) error { _, err := p.open(context.Background(), f.job, name, sealed); return err },
		"an unwrap for the manifest": func(p *heldProtector) error {
			_, err := p.manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetchBytes(f.manifest, nil))
			return err
		},
	}
	onlyOperation := func(label, how string, err error) {
		t.Helper()
		var failed *heldCheckError
		if !errors.Is(err, errHeldKeyOperation) || errors.Is(err, errHeldKeyUnavailable) || errors.Is(err, errHeldArtifact) || errors.As(err, &failed) {
			t.Errorf("%s, %s: %v", label, how, err)
		}
	}
	for label, act := range acts {
		// An answer one byte short of what the interface promises.
		f.keys.short = true
		err := act(f.fresh())
		f.keys.short = false
		onlyOperation(label, "an answer of the wrong size", err)
		if err := act(f.fresh()); err != nil {
			t.Errorf("%s with a held key that keeps to its interface: %v", label, err)
		}
	}
	broken := errors.New("fake: no randomness")
	f.keys.wrapErr, f.keys.macErr = broken, broken
	for _, label := range []string{"a wrap for content", "a wrap for a manifest", "a MAC that is made", "a MAC that is checked"} {
		err := acts[label](f.fresh())
		onlyOperation(label, "the operation itself failed", err)
		if errors.Is(err, broken) {
			t.Errorf("%s: the held key's own error is passed on: %v", label, err)
		}
	}
	f.keys.wrapErr, f.keys.macErr = nil, nil
}

func TestAJobsContextSharesNothing(t *testing.T) {
	// The first review's third case. The context of a job holds the manifest
	// that was sealed and hashed. Nothing that anyone else holds can change
	// it: not the manifest the job was created from, not a context made from
	// it for a caller, not what an open returned before.
	keys := newFakeHeldKeys(heldTestEpoch)
	protector := &heldProtector{keys: keys}
	terms := func() *format3.PoolTerms {
		return &format3.PoolTerms{
			OrderID: "pool_ffeeddccbbaa99887766554433221100", Grade: "efficient", LimitBPS: 2500,
			LifetimeSeconds: 604800, OnDeadline: "spot", MinPrivacy: "confidential", MaxPrice: "25%", FinishWithin: "7d",
		}
	}
	const poolID = "batch_pool_ffeeddccbbaa99887766554433221100"
	given := format3.Manifest{
		BatchID: poolID, Kind: format3.KindPool, Owner: heldTestOwner,
		Endpoint: "/v1/responses", Model: "trustedrouter/efficient", Count: 3,
		CreatedAt: 1800000000, DeadlineBound: 1800608400, Epoch: heldTestEpoch, Pool: terms(),
	}
	want := given
	want.Pool = terms()
	manifestName := auctionManifestObjectName(poolID)
	stored, job, err := protector.sealManifest(given, manifestName)
	if err != nil {
		t.Fatal(err)
	}
	unchanged := func(when string) {
		t.Helper()
		if !reflect.DeepEqual(job.manifest, want) {
			t.Errorf("%s, the job's manifest is %+v with the terms %+v", when, job.manifest, job.manifest.Pool)
		}
		if job.manifestHash != format3.ManifestHash(mustEncodeManifest(t, job.manifest)) {
			t.Errorf("%s, the job's manifest no longer has the job's manifest hash", when)
		}
	}
	unchanged("as created")

	// The manifest the job was created from.
	given.Pool.MinPrivacy = "open"
	given.Model = "another/model"
	unchanged("after the creator changed its own manifest")

	// A context for a caller, owner or not.
	for _, caller := range []string{heldTestOwner, heldOtherOwner} {
		read, _ := job.forCaller(caller)
		if read.manifest.Pool == job.manifest.Pool {
			t.Error("a caller's context shares the job's Pool terms")
		}
		read.manifest.Pool.MinPrivacy = "open"
		read.manifest.Pool.LimitBPS = 1
		read.manifest.Model = "another/model"
		unchanged("after a caller's context was changed")
		// And the other way: the caller's context keeps what it was given.
		again, _ := job.forCaller(caller)
		job.manifest.Pool.OnDeadline = "cancel"
		if again.manifest.Pool.OnDeadline != "spot" {
			t.Error("a caller's context changed with the job's")
		}
		job.manifest.Pool.OnDeadline = "spot"
	}

	// What an open returns, from the store and from memory.
	record := []byte(`{"id":"` + poolID + `"}`)
	envelope, err := protector.sealRecord(job, auctionActiveJobName(poolID), record)
	if err != nil {
		t.Fatal(err)
	}
	for _, opener := range []*heldProtector{{keys: keys}, protector} {
		for i := 0; i < 2; i++ {
			opened, _, err := opener.openJob(context.Background(), poolID, auctionActiveJobName(poolID), manifestName, envelope, fetchBytes(stored, nil))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(opened.manifest, want) {
				t.Errorf("an opened job's manifest: %+v with the terms %+v", opened.manifest, opened.manifest.Pool)
			}
			opened.manifest.Pool.MinPrivacy = "open"
			unchanged("after an opened context was changed")
		}
	}
}

func TestHeldContentKeysAreKeptAsTodaysAre(t *testing.T) {
	// The format 3 code has its own two numbers and refers to nothing of
	// today's protector. They are the same numbers.
	if heldDEKCacheTTL != defaultBatchDEKCacheTTL || heldDEKCacheEntries != defaultBatchDEKCacheEntries {
		t.Errorf("content keys are kept %v and %d at most; today's are kept %v and %d",
			heldDEKCacheTTL, heldDEKCacheEntries, defaultBatchDEKCacheTTL, defaultBatchDEKCacheEntries)
	}
	protector := &heldProtector{}
	if protector.ttl() != heldDEKCacheTTL || protector.entries() != heldDEKCacheEntries {
		t.Errorf("a protector with nothing set keeps keys %v and %d at most", protector.ttl(), protector.entries())
	}
}

func TestHeldProtectorAsksAtEachPoint(t *testing.T) {
	// Where each act asks when the answer is yes every time: on entry; with
	// the lock of its memory held, before anything is taken from there;
	// after the store has answered; and before something is encrypted or
	// decrypted. The held key's own operations ask for themselves, at the
	// moment they are made, and are not counted here.
	//
	// "held" is a question asked while the protector's lock is held, "free"
	// one asked without it. The question before a kept key or a kept
	// manifest is taken has to be a "held" one: asked before the lock was
	// waited for, it would be an answer from before the wait.
	f, name, sealed := warmFixture(t)
	manifestName := manifestObjectName(heldTestID)
	activeName := activeJobName(heldTestID)
	envelope, _ := format3.ParseEnvelope(f.stored)
	aad, err := format3.ContentKeyAAD(f.job.batchID, f.job.owner, f.job.manifestHash)
	if err != nil {
		t.Fatal(err)
	}
	artifact, err := format3.ParseArtifact(sealed)
	if err != nil {
		t.Fatal(err)
	}
	manifestKept := heldManifestName{batchID: heldTestID, epoch: heldTestEpoch, hash: f.job.manifestHash}
	cases := []struct {
		label string
		warm  bool
		want  string
		act   func(p *heldProtector) error
	}{
		{"open content, its key in memory", true, "free held free", func(p *heldProtector) error { _, err := p.open(context.Background(), f.job, name, sealed); return err }},
		{"open content, nothing in memory", false, "free held free", func(p *heldProtector) error { _, err := p.open(context.Background(), f.job, name, sealed); return err }},
		{"seal content, the key in memory", true, "free held free", func(p *heldProtector) error { _, err := p.seal(f.job, name, []byte("x")); return err }},
		{"seal content, a new key", false, "free held free", func(p *heldProtector) error { _, err := p.seal(f.job, name, []byte("x")); return err }},
		{"seal a record", true, "free", func(p *heldProtector) error { _, err := p.sealRecord(f.job, activeName, f.record); return err }},
		{"check a record's MAC", true, "free", func(p *heldProtector) error { return p.checkRecordMAC(context.Background(), activeName, envelope) }},
		{"the manifest, in memory", true, "free held", func(p *heldProtector) error {
			_, err := p.manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetchBytes(f.manifest, nil))
			return err
		}},
		{"the manifest, from the store", false, "free held free free", func(p *heldProtector) error {
			_, err := p.manifestFor(context.Background(), heldTestID, manifestName, heldTestEpoch, f.job.manifestHash, fetchBytes(f.manifest, nil))
			return err
		}},
		{"a new manifest", false, "free free", func(p *heldProtector) error {
			_, _, err := p.sealManifest(heldTestManifest(heldTestID, heldTestEpoch), manifestName)
			return err
		}},
		{"open a job, its manifest in memory", true, "free held free", func(p *heldProtector) error {
			_, _, err := p.openJob(context.Background(), heldTestID, activeName, manifestName, f.stored, fetchBytes(f.manifest, nil))
			return err
		}},
		{"open a job, nothing in memory", false, "free held free free free", func(p *heldProtector) error {
			_, _, err := p.openJob(context.Background(), heldTestID, activeName, manifestName, f.stored, fetchBytes(f.manifest, nil))
			return err
		}},
		// The three places where something is taken from memory, each alone.
		{"take a kept key for opening", true, "held", func(p *heldProtector) error {
			dek, err := p.openingKey(context.Background(), heldTestEpoch, aad, artifact.WrappedDEK)
			clear(dek)
			return err
		}},
		{"take the kept key for sealing", true, "held", func(p *heldProtector) error {
			dek, _, err := p.sealingKey(heldTestEpoch, aad)
			clear(dek)
			return err
		}},
		{"take a kept manifest", true, "held", func(p *heldProtector) error {
			_, ok, err := p.keptManifest(manifestKept)
			if err == nil && !ok {
				return errors.New("the manifest is not in memory")
			}
			return err
		}},
	}
	for _, tc := range cases {
		protector := f.protector
		if !tc.warm {
			protector = f.fresh()
		}
		var where []string
		f.keys.onAsk = func() {
			if protector.mu.TryLock() {
				protector.mu.Unlock()
				where = append(where, "free")
				return
			}
			where = append(where, "held")
		}
		_, wrapsBefore, unwrapsBefore, _ := f.keys.counts()
		err := tc.act(protector)
		f.keys.onAsk = nil
		if err != nil {
			t.Errorf("%s: %v", tc.label, err)
		}
		if got := strings.Join(where, " "); got != tc.want {
			t.Errorf("%s asked %q, want %q", tc.label, got, tc.want)
		}
		if _, wraps, unwraps, _ := f.keys.counts(); tc.warm && (wraps != wrapsBefore || unwraps != unwrapsBefore) {
			t.Errorf("%s did not work from memory", tc.label)
		}
	}
}

func TestWithoutThePermissionNothingIsJudged(t *testing.T) {
	// An instance that may not use the epoch says so and nothing else. It
	// does not look at what it was given: a damaged object is not called
	// damaged, a failed check is not found, and a request that could not
	// have been carried out is not refused for that.
	f := newHeldFixture(t)
	name := itemResultName(heldTestID, 1)
	manifestName := manifestObjectName(heldTestID)
	envelope, _ := format3.ParseEnvelope(f.stored)
	wrongMAC := envelope
	wrongMAC.MAC[0] ^= 1
	noForm := *f.job
	noForm.batchID = "not a batch id"
	invalid := heldTestManifest(heldTestID, heldTestEpoch)
	invalid.Count = -1
	fetched := 0

	f.keys.setUsable(heldTestEpoch, false)
	acts := map[string]func() error{
		"open what is not an artifact": func() error {
			_, err := f.protector.open(context.Background(), f.job, name, []byte("not an artifact"))
			return err
		},
		"open today's artifact": func() error {
			_, err := f.protector.open(context.Background(), f.job, name, []byte(`{"version":2,"kms_key":"k","wrapped_dek":"AA==","nonce":"AA==","ciphertext":"AA=="}`))
			return err
		},
		"open a job whose manifest is damaged": func() error {
			// On a protector with nothing in memory: the stored manifest is
			// what counts.
			_, _, err := f.fresh().openJob(context.Background(), heldTestID, activeJobName(heldTestID), manifestName, f.stored, fetchBytes([]byte("{}"), &fetched))
			return err
		},
		"check a MAC that is wrong": func() error {
			return f.protector.checkRecordMAC(context.Background(), activeJobName(heldTestID), wrongMAC)
		},
		"check a MAC under a name of no form":   func() error { return f.protector.checkRecordMAC(context.Background(), "", envelope) },
		"seal a record under a name of no form": func() error { _, err := f.protector.sealRecord(f.job, "", f.record); return err },
		"seal content for a job of no form":     func() error { _, err := f.protector.seal(&noForm, name, []byte("x")); return err },
		"seal a manifest that is not valid": func() error {
			_, _, err := f.protector.sealManifest(invalid, manifestName)
			return err
		},
	}
	for label, act := range acts {
		if err := act(); !errors.Is(err, errHeldKeyUnavailable) {
			t.Errorf("%s without the permission: %v", label, err)
		}
	}
	if fetched != 0 {
		t.Errorf("the store was read %d times without the permission", fetched)
	}
	// With the permission each of them is refused for what it is.
	f.keys.setUsable(heldTestEpoch, true)
	for label, act := range acts {
		if err := act(); err == nil || errors.Is(err, errHeldKeyUnavailable) {
			t.Errorf("%s with the permission: %v", label, err)
		}
	}
}
