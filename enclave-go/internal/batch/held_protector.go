package batch

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

const (
	// heldManifestCacheEntries: at most this many opened manifests are kept
	// in memory.
	heldManifestCacheEntries = 4096
)

// heldProtector writes and opens the objects of format 3 jobs: the manifest,
// every other artifact, and the record envelope.
//
// Two kinds of data key, never mixed. A manifest has a data key of its own,
// made for that one write and never kept. Every other object is under
// content keys, which are kept in memory as today's are (an hour, at most
// 256): the key in use for sealing, and keys that were unwrapped. A kept key
// is found only under all of the epoch, the wrap's additional data (the
// batch id, the owner's key hash and the manifest's hash) and the SHA-256 of
// its wrapped bytes, so a key unwrapped for one caller is never found for
// another, and never beside another manifest.
//
// Every operation first asks whether the instance may use the epoch now,
// also when everything it needs is already in memory.
type heldProtector struct {
	keys heldKeys
	// rand is the randomness source for data keys and nonces: crypto/rand
	// when nil.
	rand io.Reader
	// now is the clock of the caches' lifetimes: time.Now when nil.
	now func() time.Time
	// cacheTTL and cacheEntries bound the kept content keys: an hour and 256
	// when zero, as for today's protector.
	cacheTTL     time.Duration
	cacheEntries int

	randMu sync.Mutex

	mu        sync.Mutex
	clock     uint64
	deks      map[heldDEKName]*heldDEKEntry
	sealing   map[heldSealName]heldDEKName
	manifests map[heldManifestName]*heldManifestEntry
}

// heldDEKName is everything a kept content key is found under.
type heldDEKName struct {
	epoch format3.EpochID
	// aad is the additional data of the key's wrap.
	aad string
	// wrapped is the SHA-256 of the wrapped key.
	wrapped [sha256.Size]byte
}

// heldSealName names the content key in use for sealing: one per epoch and
// additional data, which is one per job and owner.
type heldSealName struct {
	epoch format3.EpochID
	aad   string
}

type heldDEKEntry struct {
	dek       []byte
	wrapped   [format3.WrappedDEKSize]byte
	expiresAt time.Time
	lastUsed  uint64
}

// heldManifestName is everything a kept manifest is found under: a record
// that names another hash does not find it.
type heldManifestName struct {
	batchID string
	epoch   format3.EpochID
	hash    [format3.HashSize]byte
}

type heldManifestEntry struct {
	manifest format3.Manifest
	lastUsed uint64
}

// sealManifest encrypts a job's manifest as the object stored under name,
// under a data key of its own. It returns the stored bytes and the context
// of the new job, whose content keys are the owner's.
func (p *heldProtector) sealManifest(manifest format3.Manifest, name string) ([]byte, *heldJob, error) {
	if !p.keys.MayUse(manifest.Epoch) {
		return nil, nil, errHeldKeyUnavailable
	}
	plaintext, err := manifest.Encode()
	if err != nil {
		return nil, nil, err
	}
	aad, err := format3.ManifestKeyAAD(manifest.BatchID)
	if err != nil {
		return nil, nil, err
	}
	dek := make([]byte, format3.DEKSize)
	defer clear(dek)
	if err := p.readRandom(dek); err != nil {
		return nil, nil, fmt.Errorf("batch manifest key: %w", err)
	}
	stored, err := p.sealUnder(manifest.Epoch, dek, aad, manifest.BatchID, name, plaintext)
	if err != nil {
		return nil, nil, err
	}
	job := &heldJob{
		batchID:      manifest.BatchID,
		epoch:        manifest.Epoch,
		manifest:     manifest,
		manifestHash: format3.ManifestHash(plaintext),
		owner:        manifest.Owner,
	}
	p.keepManifest(job)
	return stored, job, nil
}

// sealUnder wraps a new data key under the epoch and encrypts plaintext with
// it as the object stored under name.
func (p *heldProtector) sealUnder(epoch format3.EpochID, dek, aad []byte, batchID, name string, plaintext []byte) ([]byte, error) {
	wrapped, err := p.wrap(epoch, dek, aad)
	if err != nil {
		return nil, err
	}
	return p.encrypt(epoch, dek, wrapped, batchID, name, plaintext)
}

// wrap asks the held key to wrap a data key and checks the answer's size.
func (p *heldProtector) wrap(epoch format3.EpochID, dek, aad []byte) ([format3.WrappedDEKSize]byte, error) {
	var wrapped [format3.WrappedDEKSize]byte
	out, err := p.keys.WrapDEK(epoch, dek, aad)
	if err != nil {
		return wrapped, errHeldKeyUnavailable
	}
	if len(out) != len(wrapped) {
		return wrapped, errors.New("batch: the held key returned a wrapped data key of the wrong size")
	}
	copy(wrapped[:], out)
	return wrapped, nil
}

// encrypt writes one artifact under a data key whose wrap is already made.
func (p *heldProtector) encrypt(epoch format3.EpochID, dek []byte, wrapped [format3.WrappedDEKSize]byte, batchID, name string, plaintext []byte) ([]byte, error) {
	var nonce [format3.NonceSize]byte
	if err := p.readRandom(nonce[:]); err != nil {
		return nil, fmt.Errorf("batch artifact nonce: %w", err)
	}
	ciphertext, err := format3.EncryptContent(dek, nonce, batchID, name, plaintext)
	if err != nil {
		return nil, err
	}
	return format3.Artifact{Epoch: epoch, WrappedDEK: wrapped, Nonce: nonce, Ciphertext: ciphertext}.Encode()
}

// manifestFor returns the manifest of the job that a format 3 record names:
// the batch id that was asked for, the envelope's epoch and the envelope's
// manifest hash. This is check 2. A kept manifest is used only if it was
// kept under all three. Otherwise fetch reads the stored manifest (its error
// is returned as it is: a storage error is not a failed check), and the
// manifest counts only if it opens under the epoch, its plaintext has that
// hash, and it names that batch id and that epoch, as its own artifact does.
func (p *heldProtector) manifestFor(
	ctx context.Context,
	batchID, name string,
	epoch format3.EpochID,
	hash [format3.HashSize]byte,
	fetch func(context.Context) ([]byte, error),
) (format3.Manifest, error) {
	if !p.keys.MayUse(epoch) {
		return format3.Manifest{}, errHeldKeyUnavailable
	}
	if manifest, ok := p.keptManifest(heldManifestName{batchID: batchID, epoch: epoch, hash: hash}); ok {
		return manifest, nil
	}
	stored, err := fetch(ctx)
	if err != nil {
		return format3.Manifest{}, err
	}
	if !p.keys.MayUse(epoch) {
		return format3.Manifest{}, errHeldKeyUnavailable
	}
	failed := &heldCheckError{check: 2}
	artifact, err := format3.ParseArtifact(stored)
	if err != nil || artifact.Epoch != epoch {
		return format3.Manifest{}, failed
	}
	aad, err := format3.ManifestKeyAAD(batchID)
	if err != nil {
		return format3.Manifest{}, failed
	}
	dek, err := p.keys.UnwrapDEK(epoch, artifact.WrappedDEK[:], aad)
	if err != nil {
		if !p.keys.MayUse(epoch) {
			return format3.Manifest{}, errHeldKeyUnavailable
		}
		return format3.Manifest{}, failed
	}
	defer clear(dek)
	plaintext, err := format3.DecryptContent(dek, artifact.Nonce, batchID, name, artifact.Ciphertext)
	if err != nil || format3.ManifestHash(plaintext) != hash {
		return format3.Manifest{}, failed
	}
	manifest, err := format3.ParseManifest(plaintext)
	if err != nil || manifest.BatchID != batchID || manifest.Epoch != epoch {
		return format3.Manifest{}, failed
	}
	p.keepManifest(&heldJob{batchID: batchID, epoch: epoch, manifest: manifest, manifestHash: hash})
	return manifest, nil
}

// openJob opens a job from its stored record, read under name, for the batch
// id that was asked for. It decides which path the record takes and runs
// checks 2 and 3 (check 1 is that the record is an envelope at all):
//
//   - errNotFormat3: not a format 3 envelope; today's decoder is next;
//   - errFormatNewer: an envelope whose schema this image does not know;
//   - errHeldKeyUnavailable: the instance may not use the epoch now;
//   - a storage error from fetchManifest, as it is;
//   - *heldCheckError for a failed check.
//
// On success it returns the job's context, whose content keys are the
// manifest's owner's, and the record's JSON exactly as it was stored. The
// record's own content is not looked at here: comparing it with the manifest
// is check 4, the caller's.
func (p *heldProtector) openJob(
	ctx context.Context,
	batchID, name, manifestName string,
	stored []byte,
	fetchManifest func(context.Context) ([]byte, error),
) (*heldJob, []byte, error) {
	envelope, ok := format3.ParseEnvelope(stored)
	if !ok {
		return nil, nil, errNotFormat3
	}
	if envelope.Schema != format3.RecordSchema {
		return nil, nil, errFormatNewer
	}
	// manifestFor asks first whether the instance may use the epoch now,
	// before it looks in memory or reads anything.
	manifest, err := p.manifestFor(ctx, batchID, manifestName, envelope.Epoch, envelope.Manifest, fetchManifest)
	if err != nil {
		return nil, nil, err
	}
	if err := p.checkRecordMAC(name, envelope); err != nil {
		return nil, nil, err
	}
	job := &heldJob{
		batchID:      batchID,
		epoch:        envelope.Epoch,
		manifest:     manifest,
		manifestHash: envelope.Manifest,
		owner:        manifest.Owner,
	}
	return job, envelope.Record, nil
}

// checkRecordMAC is check 3: the envelope's MAC is the epoch's over the name
// the record was read under and every other field of the envelope.
func (p *heldProtector) checkRecordMAC(name string, envelope format3.Envelope) error {
	if !p.keys.MayUse(envelope.Epoch) {
		return errHeldKeyUnavailable
	}
	input, err := envelope.MACInput(name)
	if err != nil {
		return &heldCheckError{check: 3}
	}
	mac, err := p.keys.MAC(envelope.Epoch, input)
	if err != nil {
		return errHeldKeyUnavailable
	}
	if !hmac.Equal(mac, envelope.MAC[:]) {
		return &heldCheckError{check: 3}
	}
	return nil
}

// sealRecord wraps a job's record JSON in an envelope for the object stored
// under name, with the MAC for exactly that name. A record moved to another
// name needs a new envelope.
func (p *heldProtector) sealRecord(job *heldJob, name string, record []byte) ([]byte, error) {
	if !p.keys.MayUse(job.epoch) {
		return nil, errHeldKeyUnavailable
	}
	envelope := format3.Envelope{
		Schema:   format3.RecordSchema,
		Epoch:    job.epoch,
		Manifest: job.manifestHash,
		Record:   record,
	}
	input, err := envelope.MACInput(name)
	if err != nil {
		return nil, err
	}
	mac, err := p.keys.MAC(job.epoch, input)
	if err != nil {
		return nil, errHeldKeyUnavailable
	}
	if len(mac) != len(envelope.MAC) {
		return nil, errors.New("batch: the held key returned a MAC of the wrong size")
	}
	copy(envelope.MAC[:], mac)
	return envelope.Encode()
}

// seal encrypts one object of a job, stored under name, under one of the
// job's content keys.
func (p *heldProtector) seal(job *heldJob, name string, plaintext []byte) ([]byte, error) {
	if !p.keys.MayUse(job.epoch) {
		return nil, errHeldKeyUnavailable
	}
	aad, err := format3.ContentKeyAAD(job.batchID, job.owner, job.manifestHash)
	if err != nil {
		return nil, err
	}
	dek, wrapped, err := p.sealingKey(job.epoch, aad)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return p.encrypt(job.epoch, dek, wrapped, job.batchID, name, plaintext)
}

// open decrypts one object of a job that was read under name. The object has
// to be a format 3 artifact of the job's epoch, its data key has to unwrap
// under the job's batch id, the context's owner and the job's manifest, and
// its content has to open under the batch id and that name. An artifact in
// an older version, or with a field of the cloud key, is not a format 3
// artifact and is refused here: nothing hands it to another reader.
func (p *heldProtector) open(job *heldJob, name string, stored []byte) ([]byte, error) {
	if !p.keys.MayUse(job.epoch) {
		return nil, errHeldKeyUnavailable
	}
	artifact, err := format3.ParseArtifact(stored)
	if err != nil || artifact.Epoch != job.epoch {
		return nil, errHeldArtifact
	}
	aad, err := format3.ContentKeyAAD(job.batchID, job.owner, job.manifestHash)
	if err != nil {
		return nil, errHeldArtifact
	}
	dek, err := p.openingKey(job.epoch, aad, artifact.WrappedDEK)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	plaintext, err := format3.DecryptContent(dek, artifact.Nonce, job.batchID, name, artifact.Ciphertext)
	if err != nil {
		return nil, errHeldArtifact
	}
	return plaintext, nil
}

// sealingKey returns a copy of the content key in use for sealing under the
// epoch and the additional data, and its wrap. It makes and wraps a new one
// when none is kept or the kept one has reached its hour.
func (p *heldProtector) sealingKey(epoch format3.EpochID, aad []byte) ([]byte, [format3.WrappedDEKSize]byte, error) {
	seal := heldSealName{epoch: epoch, aad: string(aad)}
	p.mu.Lock()
	p.pruneLocked(p.timeNow())
	if name, ok := p.sealing[seal]; ok {
		if entry := p.deks[name]; entry != nil {
			p.touchLocked(&entry.lastUsed)
			dek, wrapped := cloneBytes(entry.dek), entry.wrapped
			p.mu.Unlock()
			return dek, wrapped, nil
		}
	}
	p.mu.Unlock()

	dek := make([]byte, format3.DEKSize)
	if err := p.readRandom(dek); err != nil {
		return nil, [format3.WrappedDEKSize]byte{}, fmt.Errorf("batch content key: %w", err)
	}
	wrapped, err := p.wrap(epoch, dek, aad)
	if err != nil {
		clear(dek)
		return nil, wrapped, err
	}
	name := p.keep(epoch, aad, wrapped, dek)
	p.mu.Lock()
	if p.deks[name] != nil {
		p.sealing[seal] = name
	}
	p.mu.Unlock()
	return dek, wrapped, nil
}

// openingKey returns a copy of the content key that the wrapped bytes hold.
// A kept key is found only under the same epoch, the same additional data and
// the same wrapped bytes. Otherwise the held key unwraps it, which fails for
// another batch, another owner or another manifest.
func (p *heldProtector) openingKey(epoch format3.EpochID, aad []byte, wrapped [format3.WrappedDEKSize]byte) ([]byte, error) {
	name := heldDEKName{epoch: epoch, aad: string(aad), wrapped: sha256.Sum256(wrapped[:])}
	p.mu.Lock()
	p.pruneLocked(p.timeNow())
	if entry := p.deks[name]; entry != nil {
		p.touchLocked(&entry.lastUsed)
		dek := cloneBytes(entry.dek)
		p.mu.Unlock()
		return dek, nil
	}
	p.mu.Unlock()

	dek, err := p.keys.UnwrapDEK(epoch, wrapped[:], aad)
	if err != nil {
		if !p.keys.MayUse(epoch) {
			return nil, errHeldKeyUnavailable
		}
		return nil, errHeldArtifact
	}
	if len(dek) != format3.DEKSize {
		clear(dek)
		return nil, errHeldArtifact
	}
	p.keep(epoch, aad, wrapped, dek)
	return dek, nil
}

// keep puts a content key into the cache under everything it is found by,
// and returns that name. The cache holds its own copy.
func (p *heldProtector) keep(epoch format3.EpochID, aad []byte, wrapped [format3.WrappedDEKSize]byte, dek []byte) heldDEKName {
	name := heldDEKName{epoch: epoch, aad: string(aad), wrapped: sha256.Sum256(wrapped[:])}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.timeNow()
	p.pruneLocked(now)
	if p.deks == nil {
		p.deks = make(map[heldDEKName]*heldDEKEntry)
		p.sealing = make(map[heldSealName]heldDEKName)
	}
	if old := p.deks[name]; old != nil {
		clear(old.dek)
	}
	entry := &heldDEKEntry{dek: cloneBytes(dek), wrapped: wrapped, expiresAt: now.Add(p.ttl())}
	p.touchLocked(&entry.lastUsed)
	p.deks[name] = entry
	for len(p.deks) > p.entries() {
		var oldest heldDEKName
		var found bool
		var least uint64
		for candidate, kept := range p.deks {
			if candidate == name {
				continue
			}
			if !found || kept.lastUsed < least {
				oldest, least, found = candidate, kept.lastUsed, true
			}
		}
		if !found {
			break
		}
		p.dropLocked(oldest)
	}
	return name
}

// pruneLocked drops every kept content key that has reached its lifetime.
func (p *heldProtector) pruneLocked(now time.Time) {
	for name, entry := range p.deks {
		if !now.Before(entry.expiresAt) {
			p.dropLocked(name)
		}
	}
}

// dropLocked zeroes and forgets one kept content key.
func (p *heldProtector) dropLocked(name heldDEKName) {
	entry := p.deks[name]
	if entry == nil {
		return
	}
	clear(entry.dek)
	delete(p.deks, name)
	seal := heldSealName{epoch: name.epoch, aad: name.aad}
	if p.sealing[seal] == name {
		delete(p.sealing, seal)
	}
}

// keepManifest remembers an opened manifest under its batch id, its epoch
// and its hash.
func (p *heldProtector) keepManifest(job *heldJob) {
	name := heldManifestName{batchID: job.batchID, epoch: job.epoch, hash: job.manifestHash}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.manifests == nil {
		p.manifests = make(map[heldManifestName]*heldManifestEntry)
	}
	entry := &heldManifestEntry{manifest: copyManifest(job.manifest)}
	p.touchLocked(&entry.lastUsed)
	p.manifests[name] = entry
	for len(p.manifests) > heldManifestCacheEntries {
		var oldest heldManifestName
		var found bool
		var least uint64
		for candidate, kept := range p.manifests {
			if candidate == name {
				continue
			}
			if !found || kept.lastUsed < least {
				oldest, least, found = candidate, kept.lastUsed, true
			}
		}
		if !found {
			break
		}
		delete(p.manifests, oldest)
	}
}

// keptManifest finds a remembered manifest.
func (p *heldProtector) keptManifest(name heldManifestName) (format3.Manifest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry := p.manifests[name]
	if entry == nil {
		return format3.Manifest{}, false
	}
	p.touchLocked(&entry.lastUsed)
	return copyManifest(entry.manifest), true
}

// copyManifest returns a manifest that shares nothing with the one given.
func copyManifest(manifest format3.Manifest) format3.Manifest {
	if manifest.Pool != nil {
		terms := *manifest.Pool
		manifest.Pool = &terms
	}
	return manifest
}

func (p *heldProtector) touchLocked(lastUsed *uint64) {
	p.clock++
	*lastUsed = p.clock
}

func (p *heldProtector) readRandom(destination []byte) error {
	p.randMu.Lock()
	defer p.randMu.Unlock()
	source := p.rand
	if source == nil {
		source = rand.Reader
	}
	_, err := io.ReadFull(source, destination)
	return err
}

func (p *heldProtector) timeNow() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *heldProtector) ttl() time.Duration {
	if p.cacheTTL > 0 {
		return p.cacheTTL
	}
	return defaultBatchDEKCacheTTL
}

func (p *heldProtector) entries() int {
	if p.cacheEntries > 0 {
		return p.cacheEntries
	}
	return defaultBatchDEKCacheEntries
}
