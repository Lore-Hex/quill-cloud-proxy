package batch

import (
	"bytes"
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
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

const (
	// heldManifestCacheEntries: at most this many opened manifests are kept
	// in memory.
	heldManifestCacheEntries = 4096
	// heldDEKCacheTTL and heldDEKCacheEntries bound the kept content keys:
	// the same hour and the same 256 as for today's protector, which a test
	// pins.
	heldDEKCacheTTL     = time.Hour
	heldDEKCacheEntries = 256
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
// The permission is asked for at the moment of each act and never carried
// over a wait (design, "A holder stops itself"). Every operation asks first,
// also when everything it needs is already in memory. It asks again after
// whatever it may have waited for: after the wait for the cache's lock, with
// the lock held, immediately before a kept key or a kept manifest is taken;
// after the store has answered; after the source of randomness has, before
// anything is encrypted; and before anything is decrypted. The held key asks
// for itself at each of its own operations. An answer from before a wait
// counts for nothing.
//
// An act made for a caller whose context is for an epoch (heldFor) decides
// for both epochs at once: the one of what it opens and the caller's. The
// caller's own check comes first, with whatever it waits for, and the
// decision last. Under the cache's lock nothing is waited for but the lock
// itself: the ends of the permissions are taken before it (permit), and
// only the clocks are read with it held. The lock is never held while the
// keyring, the permission table or the caller's check is asked.
type heldProtector struct {
	keys heldKeys
	// rand is the randomness source for data keys and nonces: crypto/rand
	// when nil.
	rand io.Reader
	// now is the clock of the caches' lifetimes: time.Now when nil.
	now func() time.Time
	// cacheTTL and cacheEntries bound the kept content keys: an hour and 256
	// when zero.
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

// heldOpenedManifest is a manifest opened under a known schema: its schema,
// the fields shared with step 2's manifest, and for schema 2 the manifest's
// sealed flag, hard end and seal.
type heldOpenedManifest struct {
	schema   int64
	manifest format3.Manifest
	sealed   bool
	endBound int64
	seal     *sealedfmt.ManifestSeal
}

type heldManifestEntry struct {
	opened   heldOpenedManifest
	lastUsed uint64
}

// sealManifest encrypts a job's manifest as the object stored under name,
// under a data key of its own. It returns the stored bytes and the context
// of the new job, whose content keys are the owner's.
func (p *heldProtector) sealManifest(manifest format3.Manifest, name string) ([]byte, *heldJob, error) {
	// The job's context keeps a copy of its own, taken before anything else:
	// what the caller does with its manifest afterwards changes nothing of
	// what was sealed and hashed here.
	manifest = copyManifest(manifest)
	if err := p.usable(manifest.Epoch); err != nil {
		return nil, nil, err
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
		schema:       format3.RecordSchema,
		epoch:        manifest.Epoch,
		manifest:     manifest,
		manifestHash: format3.ManifestHash(plaintext),
		owner:        manifest.Owner,
	}
	p.keepManifest(job)
	return stored, job, nil
}

// sealSealedManifest encrypts a sealed job's schema 2 manifest as the object
// stored under name, under a data key of its own. It refuses any manifest
// that is not the manifest of a sealed job of a kind that this image serves
// (sealedJobManifest) with errSealedManifest.
func (p *heldProtector) sealSealedManifest(manifest sealedfmt.Manifest, name string) ([]byte, *heldJob, error) {
	if !sealedJobManifest(manifest) {
		return nil, nil, errSealedManifest
	}
	// Take an independent copy of the seal and of the Pool terms before
	// anything else: what the caller does with its manifest afterwards
	// changes nothing sealed or kept here.
	manifest.Seal = copyManifestSeal(manifest.Seal)
	if manifest.Pool != nil {
		terms := *manifest.Pool
		manifest.Pool = &terms
	}
	if err := p.usable(manifest.Epoch); err != nil {
		return nil, nil, err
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
		schema:       sealedfmt.RecordSchema,
		epoch:        manifest.Epoch,
		manifest:     manifest.Common(),
		manifestHash: format3.ManifestHash(plaintext),
		sealed:       manifest.Sealed,
		endBound:     manifest.EndBound,
		seal:         manifest.Seal,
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

// usable returns errHeldKeyUnavailable unless the instance may use the epoch,
// and each of the other epochs given, at this moment: one decision for all
// of them.
func (p *heldProtector) usable(epoch format3.EpochID, also ...format3.EpochID) error {
	if !p.keys.MayUse(epoch, also...) {
		return errHeldKeyUnavailable
	}
	return nil
}

// heldForKey is the key of the epoch a context's acts are made for.
type heldForKey struct{}

// heldFor returns a context whose acts are made for a job or a create under
// the epoch: every act of the protector made with it decides for that epoch
// together with the epoch of what it opens, in one decision. A context made
// with heldFor again is for the epoch given last, as the check it carries
// is the one set last.
func heldFor(ctx context.Context, epoch format3.EpochID) context.Context {
	return context.WithValue(ctx, heldForKey{}, epoch)
}

// heldCallers returns the epoch the context's acts are made for, if any.
func heldCallers(ctx context.Context) []format3.EpochID {
	return heldCallersOf(ctx.Value(heldForKey{}))
}

// heldCallersOf returns the epoch a context's value under heldForKey names.
func heldCallersOf(value any) []format3.EpochID {
	if epoch, ok := value.(format3.EpochID); ok {
		return []format3.EpochID{epoch}
	}
	return nil
}

// usableFor is usable for a key act made for a caller: it asks the check that
// the caller's context carries, if it carries one, and returns that check's
// refusal as it is; and then, last, after whatever that check waited for, it
// decides once for the epoch of what the act opens and the epoch the
// context is for. Under the sealed create the context is for the epoch the
// create names, so nothing is opened for a create once that permission has
// ended, whatever epoch the stored objects name, and nothing once the
// permission of the epoch the stored objects name has ended either.
func (p *heldProtector) usableFor(ctx context.Context, epoch format3.EpochID) error {
	if err := sendcheck.Check(ctx); err != nil {
		return err
	}
	return p.usable(epoch, heldCallers(ctx)...)
}

// permitFor takes the decision of an act made for a caller that waits for
// the cache's lock: it asks the caller's check first, as usableFor does,
// and takes the ends of the permissions of the epoch and of the caller's
// epoch. The act calls the function it returns with the lock held, right
// before it takes anything.
func (p *heldProtector) permitFor(ctx context.Context, epoch format3.EpochID) (func() bool, error) {
	if err := sendcheck.Check(ctx); err != nil {
		return nil, err
	}
	lasts, ok := p.keys.permit(epoch, heldCallers(ctx)...)
	if !ok {
		return nil, errHeldKeyUnavailable
	}
	return lasts, nil
}

// keyOperationError says what the error of a wrap or of a MAC means. The
// held key said itself whether the instance might use the epoch at that
// moment; nothing is asked afterwards to find out.
func keyOperationError(err error) error {
	if errors.Is(err, errHeldKeyUnavailable) {
		return errHeldKeyUnavailable
	}
	return errHeldKeyOperation
}

// wrap asks the held key to wrap a data key and checks the answer's size.
func (p *heldProtector) wrap(epoch format3.EpochID, dek, aad []byte) ([format3.WrappedDEKSize]byte, error) {
	var wrapped [format3.WrappedDEKSize]byte
	out, err := p.keys.WrapDEK(epoch, dek, aad)
	if err != nil {
		return wrapped, keyOperationError(err)
	}
	if len(out) != len(wrapped) {
		return wrapped, errHeldKeyOperation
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
	// The source of randomness may have been waited for, and so may whatever
	// came before: asked here, immediately before the key is used.
	if err := p.usable(epoch); err != nil {
		return nil, err
	}
	ciphertext, err := format3.EncryptContent(dek, nonce, batchID, name, plaintext)
	if err != nil {
		return nil, err
	}
	return format3.Artifact{Epoch: epoch, WrappedDEK: wrapped, Nonce: nonce, Ciphertext: ciphertext}.Encode()
}

// errHeldContent: an artifact's content does not open under its data key, its
// batch id and its name.
var errHeldContent = errors.New("batch: the content does not open under its key")

// decrypt opens an artifact's content under its data key, for the caller of
// ctx. It asks first: the key was unwrapped, or taken from the cache, before
// whatever came between. The decision is usableFor's last one, for the
// artifact's epoch and the caller's together, and nothing is waited for
// between it and the decryption. Its error is a refusal of usableFor, as it
// is, or errHeldContent.
func (p *heldProtector) decrypt(ctx context.Context, epoch format3.EpochID, dek []byte, artifact format3.Artifact, batchID, name string) ([]byte, error) {
	if err := p.usableFor(ctx, epoch); err != nil {
		return nil, err
	}
	plaintext, err := format3.DecryptContent(dek, artifact.Nonce, batchID, name, artifact.Ciphertext)
	if err != nil {
		return nil, errHeldContent
	}
	return plaintext, nil
}

// openStoredManifest opens the stored bytes of a manifest, read under name,
// for a batch id and an epoch, and returns the manifest's plaintext. The
// artifact has to name the epoch, its key has to unwrap under the epoch for
// that batch id, and its content has to open under that key, batch id and
// name: anything else fails check 2. Its callers ask usableFor right before
// they call it, with nothing waited for in between: the key is unwrapped on
// that answer, and the held key asks for itself. It answers
// errHeldKeyUnavailable when the instance may not use the epoch at that
// moment, which the held key says itself, the refusal of the check that ctx
// carries when that refuses at the decryption, and errHeldKeyOperation when
// the held key returned something that is no key. What the plaintext says
// is the caller's to compare.
func (p *heldProtector) openStoredManifest(ctx context.Context, batchID, name string, epoch format3.EpochID, stored []byte) ([]byte, error) {
	failed := &heldCheckError{check: 2}
	artifact, err := format3.ParseArtifact(stored)
	if err != nil || artifact.Epoch != epoch {
		return nil, failed
	}
	aad, err := format3.ManifestKeyAAD(batchID)
	if err != nil {
		return nil, failed
	}
	dek, err := p.keys.UnwrapDEK(epoch, artifact.WrappedDEK[:], aad, heldCallers(ctx)...)
	if err != nil {
		// The held key says itself whether it refused because the instance
		// might not use the epoch, or the caller's, at that moment. Anything
		// else: the wrapped bytes are not this manifest's key.
		if errors.Is(err, errHeldKeyUnavailable) {
			return nil, errHeldKeyUnavailable
		}
		return nil, failed
	}
	defer clear(dek)
	if len(dek) != format3.DEKSize {
		return nil, errHeldKeyOperation
	}
	plaintext, err := p.decrypt(ctx, epoch, dek, artifact, batchID, name)
	if errors.Is(err, errHeldContent) {
		return nil, failed
	}
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// manifestFor returns the schema 1 manifest of the job that a format 3
// record or shadow side field names. It is a thin wrapper around
// manifestForSchema for schema 1.
func (p *heldProtector) manifestFor(
	ctx context.Context,
	batchID, name string,
	epoch format3.EpochID,
	hash [format3.HashSize]byte,
	fetch func(context.Context) ([]byte, error),
) (format3.Manifest, error) {
	opened, err := p.manifestForSchema(ctx, batchID, name, format3.RecordSchema, epoch, hash, fetch)
	if err != nil {
		return format3.Manifest{}, err
	}
	return opened.manifest, nil
}

// manifestForSchema returns the manifest of the job that a format 3 record
// names, opened as the given schema: the batch id that was asked for, the
// envelope's schema, epoch and manifest hash. This is check 2. A kept
// manifest is used only if it was kept under the batch id, epoch and hash
// and opened as the same schema; a kept manifest of another schema fails
// check 2 without reading the store again. Otherwise fetch reads the stored
// manifest (its error is returned as it is: a storage error is not a failed
// check), and the manifest counts only if it opens under the epoch, its
// plaintext has that hash, it parses as that schema's manifest version, and
// it names that batch id and that epoch, as its own artifact does.
func (p *heldProtector) manifestForSchema(
	ctx context.Context,
	batchID, name string,
	schema int64,
	epoch format3.EpochID,
	hash [format3.HashSize]byte,
	fetch func(context.Context) ([]byte, error),
) (heldOpenedManifest, error) {
	if err := p.usableFor(ctx, epoch); err != nil {
		return heldOpenedManifest{}, err
	}
	failed := &heldCheckError{check: 2}
	kept, ok, err := p.keptManifestFor(ctx, heldManifestName{batchID: batchID, epoch: epoch, hash: hash})
	if err != nil {
		return heldOpenedManifest{}, err
	}
	if ok {
		if kept.schema != schema {
			return heldOpenedManifest{}, failed
		}
		return kept, nil
	}
	stored, err := fetch(ctx)
	if err != nil {
		return heldOpenedManifest{}, err
	}
	// The store was waited for.
	if err := p.usableFor(ctx, epoch); err != nil {
		return heldOpenedManifest{}, err
	}
	plaintext, err := p.openStoredManifest(ctx, batchID, name, epoch, stored)
	if err != nil {
		return heldOpenedManifest{}, err
	}
	if format3.ManifestHash(plaintext) != hash {
		return heldOpenedManifest{}, failed
	}
	var opened heldOpenedManifest
	switch schema {
	case format3.RecordSchema:
		manifest, err := format3.ParseManifest(plaintext)
		if err != nil || manifest.BatchID != batchID || manifest.Epoch != epoch {
			return heldOpenedManifest{}, failed
		}
		opened = heldOpenedManifest{schema: schema, manifest: manifest}
	case sealedfmt.RecordSchema:
		manifest, err := sealedfmt.ParseManifest(plaintext)
		if err != nil || manifest.BatchID != batchID || manifest.Epoch != epoch {
			return heldOpenedManifest{}, failed
		}
		opened = heldOpenedManifest{
			schema:   schema,
			manifest: manifest.Common(),
			sealed:   manifest.Sealed,
			endBound: manifest.EndBound,
			seal:     copyManifestSeal(manifest.Seal),
		}
	default:
		return heldOpenedManifest{}, failed
	}
	p.keepManifest(&heldJob{
		batchID:      batchID,
		schema:       opened.schema,
		epoch:        epoch,
		manifest:     opened.manifest,
		manifestHash: hash,
		sealed:       opened.sealed,
		endBound:     opened.endBound,
		seal:         opened.seal,
	})
	return opened, nil
}

// openSealedManifest opens a stored schema 2 manifest of a sealed job
// without a record to name its hash, for the caller of ctx. It checks the
// epoch, the artifact, the manifest's batch id and epoch, and that it is the
// manifest of a sealed job of a kind that this image serves
// (sealedJobManifest), keeps it in memory and returns the job's context.
func (p *heldProtector) openSealedManifest(ctx context.Context, batchID, name string, epoch format3.EpochID, stored []byte) (*heldJob, error) {
	// Asked before the stored bytes are looked at: an instance that may not
	// use the epoch says nothing about what is stored under it.
	if err := p.usableFor(ctx, epoch); err != nil {
		return nil, err
	}
	plaintext, err := p.openStoredManifest(ctx, batchID, name, epoch, stored)
	if err != nil {
		return nil, err
	}
	// A manifest that parses is sealed exactly when it has a seal, and has
	// Pool terms exactly when it is a Pool job's.
	manifest, err := sealedfmt.ParseManifest(plaintext)
	if err != nil || manifest.BatchID != batchID || manifest.Epoch != epoch ||
		!sealedJobManifest(manifest) {
		return nil, &heldCheckError{check: 2}
	}
	common := manifest.Common()
	job := &heldJob{
		batchID:      batchID,
		schema:       sealedfmt.RecordSchema,
		epoch:        epoch,
		manifest:     common,
		manifestHash: format3.ManifestHash(plaintext),
		sealed:       manifest.Sealed,
		endBound:     manifest.EndBound,
		seal:         copyManifestSeal(manifest.Seal),
		owner:        common.Owner,
	}
	p.keepManifest(job)
	return job, nil
}

// openJob opens a job from its stored record, read under name, for the batch
// id that was asked for. It decides which path the record takes and runs
// checks 2 and 3 (check 1 is that the record is an envelope at all):
//
//   - errNotFormat3: not a format 3 envelope; today's decoder is next;
//   - errFormatNewer: an envelope whose schema this image does not know;
//   - errHeldKeyUnavailable: the instance may not use the epoch now;
//   - a storage error from fetchManifest, as it is;
//   - *heldCheckError for a failed check;
//   - errHeldKeyOperation: an operation with the held key failed for a
//     reason of its own, which says nothing about the job.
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
	if !knownSchema(envelope.Schema) {
		return nil, nil, errFormatNewer
	}
	// manifestForSchema asks first whether the instance may use the epoch
	// now, before it looks in memory or reads anything.
	opened, err := p.manifestForSchema(ctx, batchID, manifestName, envelope.Schema, envelope.Epoch, envelope.Manifest, fetchManifest)
	if err != nil {
		return nil, nil, err
	}
	if err := p.checkRecordMAC(ctx, name, envelope); err != nil {
		return nil, nil, err
	}
	job := &heldJob{
		batchID:      batchID,
		schema:       opened.schema,
		epoch:        envelope.Epoch,
		manifest:     opened.manifest,
		manifestHash: envelope.Manifest,
		sealed:       opened.sealed,
		endBound:     opened.endBound,
		seal:         opened.seal,
		owner:        opened.manifest.Owner,
	}
	return job, envelope.Record, nil
}

// checkRecordMAC is check 3: the envelope's MAC is the epoch's over the name
// the record was read under and every other field of the envelope. It is
// made for the caller of ctx.
func (p *heldProtector) checkRecordMAC(ctx context.Context, name string, envelope format3.Envelope) error {
	if err := p.usableFor(ctx, envelope.Epoch); err != nil {
		return err
	}
	input, err := envelope.MACInput(name)
	if err != nil {
		return &heldCheckError{check: 3}
	}
	mac, err := p.keys.MAC(envelope.Epoch, input, heldCallers(ctx)...)
	if err != nil {
		return keyOperationError(err)
	}
	if len(mac) != len(envelope.MAC) {
		// Not a MAC at all: the record is not judged by it.
		return errHeldKeyOperation
	}
	if !hmac.Equal(mac, envelope.MAC[:]) {
		return &heldCheckError{check: 3}
	}
	return nil
}

// sealRecord wraps a job's record JSON in an envelope for the object stored
// under name, with the job's schema and the MAC for exactly that name. A
// record moved to another name needs a new envelope. A context whose schema
// is not known is refused so no code path writes a schema of its own choice
// or a zero.
func (p *heldProtector) sealRecord(job *heldJob, name string, record []byte) ([]byte, error) {
	if err := p.usable(job.epoch); err != nil {
		return nil, err
	}
	if !knownSchema(job.schema) {
		return nil, errHeldKeyOperation
	}
	envelope := format3.Envelope{
		Schema:   job.schema,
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
		return nil, keyOperationError(err)
	}
	if len(mac) != len(envelope.MAC) {
		return nil, errHeldKeyOperation
	}
	copy(envelope.MAC[:], mac)
	return envelope.Encode()
}

// seal encrypts one object of a job, stored under name, under one of the
// job's content keys.
func (p *heldProtector) seal(job *heldJob, name string, plaintext []byte) ([]byte, error) {
	if err := p.usable(job.epoch); err != nil {
		return nil, err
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
// artifact and is refused here: nothing hands it to another reader. It is
// made for the caller of ctx.
func (p *heldProtector) open(ctx context.Context, job *heldJob, name string, stored []byte) ([]byte, error) {
	if err := p.usableFor(ctx, job.epoch); err != nil {
		return nil, err
	}
	artifact, err := format3.ParseArtifact(stored)
	if err != nil || artifact.Epoch != job.epoch {
		return nil, errHeldArtifact
	}
	aad, err := format3.ContentKeyAAD(job.batchID, job.owner, job.manifestHash)
	if err != nil {
		return nil, errHeldArtifact
	}
	dek, err := p.openingKey(ctx, job.epoch, aad, artifact.WrappedDEK)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	plaintext, err := p.decrypt(ctx, job.epoch, dek, artifact, job.batchID, name)
	if errors.Is(err, errHeldContent) {
		return nil, errHeldArtifact
	}
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

// sealingKey returns a copy of the content key in use for sealing under the
// epoch and the additional data, and its wrap. It makes and wraps a new one
// when none is kept or the kept one has reached its hour.
func (p *heldProtector) sealingKey(epoch format3.EpochID, aad []byte) ([]byte, [format3.WrappedDEKSize]byte, error) {
	seal := heldSealName{epoch: epoch, aad: string(aad)}
	lasts, ok := p.keys.permit(epoch)
	if !ok {
		return nil, [format3.WrappedDEKSize]byte{}, errHeldKeyUnavailable
	}
	p.mu.Lock()
	// Decided with the lock held, and after the clock that prunes the cache
	// was read, since a call to that clock may wait: however
	// long this call waited, the answer is the one of the moment a kept key
	// is taken.
	now := p.timeNow()
	if !lasts() {
		p.mu.Unlock()
		return nil, [format3.WrappedDEKSize]byte{}, errHeldKeyUnavailable
	}
	p.pruneLocked(now)
	if name, ok := p.sealing[seal]; ok {
		if entry := p.deks[name]; entry != nil {
			p.touchLocked(&entry.lastUsed)
			dek, wrapped := bytes.Clone(entry.dek), entry.wrapped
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

// openingKey returns a copy of the content key that the wrapped bytes hold,
// for the caller of ctx. A kept key is found only under the same epoch, the
// same additional data and the same wrapped bytes. Otherwise the held key
// unwraps it, which fails for another batch, another owner or another
// manifest.
func (p *heldProtector) openingKey(ctx context.Context, epoch format3.EpochID, aad []byte, wrapped [format3.WrappedDEKSize]byte) ([]byte, error) {
	name := heldDEKName{epoch: epoch, aad: string(aad), wrapped: sha256.Sum256(wrapped[:])}
	lasts, err := p.permitFor(ctx, epoch)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	// Decided with the lock held, and after the clock that prunes the cache
	// was read, since a call to that clock may wait: however
	// long this call waited, the answer is the one of the moment a kept key
	// is taken. A key that is not kept is unwrapped as soon as the lock is
	// let go, and the held key decides for the epoch and the caller's
	// itself at that moment.
	now := p.timeNow()
	if !lasts() {
		p.mu.Unlock()
		return nil, errHeldKeyUnavailable
	}
	p.pruneLocked(now)
	if entry := p.deks[name]; entry != nil {
		p.touchLocked(&entry.lastUsed)
		dek := bytes.Clone(entry.dek)
		p.mu.Unlock()
		return dek, nil
	}
	p.mu.Unlock()

	dek, err := p.keys.UnwrapDEK(epoch, wrapped[:], aad, heldCallers(ctx)...)
	if err != nil {
		// The held key says itself whether it refused because the instance
		// might not use the epoch, or the caller's, at that moment. Anything
		// else: the wrapped bytes are not a key of this job for this owner.
		if errors.Is(err, errHeldKeyUnavailable) {
			return nil, errHeldKeyUnavailable
		}
		return nil, errHeldArtifact
	}
	if len(dek) != format3.DEKSize {
		clear(dek)
		return nil, errHeldKeyOperation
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
	entry := &heldDEKEntry{dek: bytes.Clone(dek), wrapped: wrapped, expiresAt: now.Add(p.ttl())}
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
// and its hash, together with the schema it was opened as.
func (p *heldProtector) keepManifest(job *heldJob) {
	name := heldManifestName{batchID: job.batchID, epoch: job.epoch, hash: job.manifestHash}
	// A context that names no schema was not opened from a record and was
	// not made with a new manifest, which names its own: shadow builds one
	// when it opens again a manifest that it stored (shadow_fields.go), and
	// that manifest is step 2's.
	schema := job.schema
	if schema == 0 {
		schema = format3.RecordSchema
	}
	opened := copyOpenedManifest(heldOpenedManifest{
		schema:   schema,
		manifest: job.manifest,
		sealed:   job.sealed,
		endBound: job.endBound,
		seal:     job.seal,
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.manifests == nil {
		p.manifests = make(map[heldManifestName]*heldManifestEntry)
	}
	entry := &heldManifestEntry{opened: opened}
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

// keptManifest finds a remembered manifest's common fields.
func (p *heldProtector) keptManifest(name heldManifestName) (format3.Manifest, bool, error) {
	opened, ok, err := p.keptManifestFor(context.Background(), name)
	if err != nil || !ok {
		return format3.Manifest{}, false, err
	}
	return opened.manifest, true, nil
}

// keptManifestFor finds a remembered manifest with its schema and schema 2
// fields, for the caller of ctx. It decides with the lock held, before it
// looks, for the manifest's epoch and the caller's: however long the call
// waited for the lock, nothing is taken from memory, and nothing is read
// from the store afterwards, on an answer from before the wait.
func (p *heldProtector) keptManifestFor(ctx context.Context, name heldManifestName) (heldOpenedManifest, bool, error) {
	lasts, err := p.permitFor(ctx, name.epoch)
	if err != nil {
		return heldOpenedManifest{}, false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !lasts() {
		return heldOpenedManifest{}, false, errHeldKeyUnavailable
	}
	entry := p.manifests[name]
	if entry == nil {
		return heldOpenedManifest{}, false, nil
	}
	p.touchLocked(&entry.lastUsed)
	return copyOpenedManifest(entry.opened), true, nil
}

// copyOpenedManifest returns an opened manifest that shares nothing with the
// one given.
func copyOpenedManifest(opened heldOpenedManifest) heldOpenedManifest {
	opened.manifest = copyManifest(opened.manifest)
	opened.seal = copyManifestSeal(opened.seal)
	return opened
}

// copyManifestSeal returns a manifest seal that shares nothing with the one
// given, including the result key's bytes.
func copyManifestSeal(seal *sealedfmt.ManifestSeal) *sealedfmt.ManifestSeal {
	if seal == nil {
		return nil
	}
	copied := *seal
	copied.ResultKey = bytes.Clone(copied.ResultKey)
	return &copied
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
	return heldDEKCacheTTL
}

func (p *heldProtector) entries() int {
	if p.cacheEntries > 0 {
		return p.cacheEntries
	}
	return heldDEKCacheEntries
}
