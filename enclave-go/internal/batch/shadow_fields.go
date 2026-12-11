package batch

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

const (
	// shadowStoreLimit bounds each storage call that shadow makes of its
	// own: the manifest's write at a create and its reads beside a record.
	// A call that takes longer counts for nothing, and today's work goes on.
	shadowStoreLimit = 5 * time.Second

	// shadowOpenMarginSeconds: a new job's epoch has to stay open at least
	// this long after the job's deadline bound (design, "Choosing the
	// epoch").
	shadowOpenMarginSeconds int64 = 7 * 24 * 60 * 60

	// shadowPoolDeadlineMarginSeconds: a Pool job's deadline bound is its
	// create time plus the lifetime asked for plus one hour.
	shadowPoolDeadlineMarginSeconds int64 = 60 * 60
)

// shadowNoOutcome stands for "nothing to count": an operation of the held key
// failed for a reason of its own, which says nothing about the job.
const shadowNoOutcome = shadowOutcomes

// shadowManagedManifest is the manifest of a new managed job, as format 3
// has it, without its epoch.
func shadowManagedManifest(j job) format3.Manifest {
	return format3.Manifest{
		BatchID: j.ID, Kind: format3.KindManaged, Owner: j.OwnerLookupHash,
		Endpoint: j.Endpoint, Model: j.Model, Count: int64(j.RequestCounts.Total),
		CreatedAt: j.CreatedAt, DeadlineBound: j.ExpiresAt,
	}
}

// shadowPoolManifest is the manifest of a new Pool job, as format 3 has it,
// without its epoch: the order's terms in the form its record keeps them.
func shadowPoolManifest(j auctionJob) format3.Manifest {
	return format3.Manifest{
		BatchID: j.ID, Kind: format3.KindPool, Owner: j.OwnerLookupHash,
		Endpoint: j.Endpoint, Model: j.Model, Count: int64(j.RequestCounts.Total),
		CreatedAt:     j.CreatedAt,
		DeadlineBound: j.CreatedAt + int64(j.LifetimeSeconds) + shadowPoolDeadlineMarginSeconds,
		Pool: &format3.PoolTerms{
			OrderID: j.OrderID, Grade: j.Grade, LimitBPS: int64(j.LimitBPS),
			LifetimeSeconds: int64(j.LifetimeSeconds), OnDeadline: j.OnDeadline,
			MinPrivacy: j.MinPrivacy, MaxPrice: j.MaxPrice, FinishWithin: j.FinishWithin,
			Instant: j.Instant,
		},
	}
}

// shadowCreate begins a create in shadow (design, "Shadow", 1 and 2): it
// counts the create, picks the job's epoch as held would, and writes the
// manifest, before anything else of the job is written. It returns the new
// job's side, which the create's writes carry: a real context, or a note
// when there is no usable epoch or the manifest could not be written. The
// create goes on as today's either way. With the switch off it does nothing.
func (s *Service) shadowCreate(ctx context.Context, manifest format3.Manifest) *shadowJob {
	r := s.shadow
	if r == nil {
		return nil
	}
	kind := shadowKindOf(manifest.BatchID)
	r.observe(ShadowCreate, kind, ShadowCreated)
	job := &shadowJob{batchID: manifest.BatchID, kind: kind}
	epoch, ok := s.shadowEpoch(kind, manifest.DeadlineBound)
	if !ok {
		r.observe(ShadowCreate, kind, ShadowNoEpochAtCreate)
		job.note = format3.NoteNoEpoch
		return job
	}
	job.epoch, job.hasEpoch = epoch, true
	manifest.Epoch = epoch
	name := shadowManifestName(manifest.BatchID)
	stored, held, err := s.storage.protector.sealManifest(manifest, name)
	if err == nil {
		writeCtx, cancel := context.WithTimeout(ctx, shadowStoreLimit)
		_, err = s.store.Put(writeCtx, name, stored, PutCondition{Generation: 0})
		cancel()
	}
	if err != nil {
		r.observe(ShadowCreate, kind, ShadowNoManifestAtCreate)
		job.note = format3.NoteNoManifest
		return job
	}
	job.held = held
	return job
}

// shadowEpoch picks a new job's epoch as held would (design, "Choosing the
// epoch"). An epoch is usable when the instance may use it now, it is inside
// its seal window, its open_not_after is at least seven days after the job's
// deadline bound, and the instance advertises it or its last look at the
// epoch's marks showed another holder's mark under 30 minutes old. The
// preferred epoch is taken if it is usable, otherwise the newest usable one
// (by created_at, then the lowest id). A create reports ShadowReady as soon
// as it finds the first epoch usable for it, before it looks at the next
// one, before the epoch is returned and before the manifest is written.
func (s *Service) shadowEpoch(kind ShadowKind, deadlineBound int64) (format3.EpochID, bool) {
	r := s.storage
	if r == nil || s.heldKeyring == nil || !r.ready() {
		return format3.EpochID{}, false
	}
	now := r.custody().Unix()
	var best HeldEpoch
	found := false
	for _, epoch := range s.heldKeyring.Held() {
		if !r.protector.keys.MayUse(epoch.ID) || now >= epoch.SealNotAfter ||
			deadlineBound > epoch.OpenNotAfter-shadowOpenMarginSeconds ||
			(!epoch.Advertised && !r.marks.otherHolderSeen(epoch.ID)) {
			continue
		}
		if !found {
			// The first epoch usable for this create: the boot is ready from
			// this moment, whichever epoch the create takes in the end.
			s.shadow.observe(ShadowCreate, kind, ShadowReady)
		}
		if epoch.Preferred {
			best, found = epoch, true
			break
		}
		if !found || epoch.CreatedAt > best.CreatedAt ||
			(epoch.CreatedAt == best.CreatedAt && bytes.Compare(epoch.ID[:], best.ID[:]) < 0) {
			best, found = epoch, true
		}
	}
	return best.ID, found
}

// shadowUnusable says why the instance may not use the epoch now: its keyring
// holds it and it has no permission (self_stopped), or its keyring does not
// hold it (not_usable: held would have answered with a retry).
func (s *Service) shadowUnusable(epoch format3.EpochID) ShadowOutcome {
	if s.heldKeyring != nil && s.heldKeyring.Has(epoch) {
		return ShadowSelfStopped
	}
	return ShadowNoneNotUsable
}

// shadowUsable reports whether the instance may use the epoch now, and if
// not, why.
func (s *Service) shadowUsable(epoch format3.EpochID) (ShadowOutcome, bool) {
	if s.storage != nil && s.storage.protector.keys.MayUse(epoch) {
		return ShadowOK, true
	}
	return s.shadowUnusable(epoch), false
}

// shadowNoteOutcome is the count of a note's reason.
func shadowNoteOutcome(reason string) ShadowOutcome {
	switch reason {
	case format3.NoteNoEpoch:
		return ShadowNoneNoEpoch
	case format3.NoteNoManifest:
		return ShadowNoneNoManifest
	default:
		return ShadowNoneNotUsable
	}
}

// shadowNote returns the note that an object of the job gets from this
// instance when the instance cannot make the object's field, and counts it
// (side_none, by its reason). The reason is not_usable only when the job has
// an epoch that the instance may not use at this moment: held would have
// answered with a retry. When the keyring holds the epoch and the instance
// has no permission for it, self_stopped is counted as well. Otherwise the
// reason is the job's own: no_epoch for a job created without an epoch, and
// no_manifest for every other one. That includes a job whose manifest could
// not be read now, and a field that could not be made because the held key
// failed for a reason of its own: held answers both with today's errors,
// which are not what not_usable says.
//
// Making the note enters the operation's shadow check as making a field
// does: ShadowEntered comes first, so that a write which can only carry a
// note marks its cell seen.
func (s *Service) shadowNote(job *shadowJob, op ShadowOperation) []byte {
	s.shadow.observe(op, job.kind, ShadowEntered)
	reason := job.note
	if reason == "" {
		reason = format3.NoteNoManifest
	}
	if reason != format3.NoteNoEpoch && job.hasEpoch {
		if why, ok := s.shadowUsable(job.epoch); !ok {
			if why == ShadowSelfStopped {
				s.shadow.observe(op, job.kind, ShadowSelfStopped)
			}
			reason = format3.NoteNotUsable
		}
	}
	s.shadow.observe(op, job.kind, shadowNoteOutcome(reason))
	field, _ := format3.NoteSideField(reason)
	return field
}

// shadowArtifactField returns the side field of an artifact of the job about
// to be stored, given the data key it is encrypted under, which the cloud key
// service wraps for it as today (design, "Shadow", 3): the same key wrapped
// under the job's epoch with format 3's binding, or a note. A real field is
// checked as a reader checks it, by the epoch's unwrap, before it is
// returned.
func (s *Service) shadowArtifactField(job *shadowJob, op ShadowOperation, dek []byte) []byte {
	held := job.held
	if held == nil {
		return s.shadowNote(job, op)
	}
	if _, ok := s.shadowUsable(held.epoch); !ok {
		return s.shadowNote(job, op)
	}
	aad, err := format3.ContentKeyAAD(held.batchID, held.owner, held.manifestHash)
	if err != nil {
		return s.shadowNote(job, op)
	}
	wrapped, err := s.storage.protector.wrap(held.epoch, dek, aad)
	if err != nil {
		// The epoch was not usable at the wrap's own moment, or the held
		// key failed for a reason of its own: shadowNote asks again and
		// tells the two apart.
		return s.shadowNote(job, op)
	}
	s.shadow.observe(op, job.kind, ShadowEntered)
	s.shadowCount(op, job.kind, s.shadowArtifactWrap(held, wrapped[:], dek))
	return format3.ArtifactSideField(held.epoch, wrapped)
}

// shadowCount counts an outcome, if there is one.
func (s *Service) shadowCount(op ShadowOperation, kind ShadowKind, outcome ShadowOutcome) {
	if outcome != shadowNoOutcome {
		s.shadow.observe(op, kind, outcome)
	}
}

// shadowArtifactWrap is the check of an artifact's side wrap: under the
// job's epoch and format 3's binding (the batch id, the context's owner and
// the manifest's hash) it unwraps to the data key the cloud key service gave.
func (s *Service) shadowArtifactWrap(held *heldJob, wrapped, dek []byte) ShadowOutcome {
	aad, err := format3.ContentKeyAAD(held.batchID, held.owner, held.manifestHash)
	if err != nil {
		return ShadowFailed
	}
	got, err := s.storage.protector.keys.UnwrapDEK(held.epoch, wrapped, aad)
	if err != nil {
		if errors.Is(err, errHeldKeyUnavailable) {
			return s.shadowUnusable(held.epoch)
		}
		return ShadowFailed
	}
	defer clear(got)
	if len(got) != len(dek) || subtle.ConstantTimeCompare(got, dek) != 1 {
		return ShadowFailed
	}
	return ShadowOK
}

// shadowCheckArtifact checks what an artifact of the job carries beside it,
// once the artifact has opened under the data key the cloud key service
// gave. A field of an epoch that the instance has no verified context for
// cannot be checked, and no check is begun for it: its job's record check
// counted why.
func (s *Service) shadowCheckArtifact(job *shadowJob, op ShadowOperation, stored, dek []byte) {
	side := format3.SideOf(stored, false)
	if side.Kind == format3.SideUnreadable && !shadowTopLevelSide(stored) {
		side.Kind = format3.SideAbsent
	}
	var outcome ShadowOutcome
	switch side.Kind {
	case format3.SideAbsent:
		outcome = ShadowMissing
	case format3.SideNote:
		outcome = shadowNoteOutcome(side.Note)
	case format3.SideArtifact:
		switch {
		case job.held != nil && side.Epoch == job.held.epoch:
			if why, ok := s.shadowUsable(side.Epoch); !ok {
				outcome = why
			} else {
				outcome = s.shadowArtifactWrap(job.held, side.WrappedDEK[:], dek)
			}
		case job.held != nil, job.note == format3.NoteNoEpoch, job.hasEpoch && side.Epoch != job.epoch:
			// Another epoch than the job's, or an epoch for a job created
			// without one.
			outcome = ShadowFailed
		default:
			return
		}
	default:
		outcome = ShadowFailed
	}
	s.shadow.observe(op, job.kind, ShadowEntered)
	s.shadow.observe(op, job.kind, outcome)
}

// shadowRecord returns the bytes of a record of the job to store under name
// (design, "Shadow", 4): the record as it is given, without a side field it
// may carry, followed by a field made anew for this name, or a note. Since
// the field is the record's last, the bytes "without the field" are the
// record as given, and nothing is encoded again. A real field is checked as a
// reader checks it before the bytes are returned; at a create the record is
// also compared with the manifest. A record that cannot carry a field is
// returned as it is given.
func (s *Service) shadowRecord(job *shadowJob, op ShadowOperation, name string, data []byte) []byte {
	record, _ := format3.CutSide(data, true)
	if made := s.shadowRecordReal(job, op, name, record); made != nil {
		return made
	}
	stored, err := format3.WithSide(record, s.shadowNote(job, op))
	if err != nil {
		return data
	}
	return stored
}

// shadowRecordReal returns the record's bytes with a real field for the name,
// checked, or nil when the job has no verified context or the field cannot
// be made now.
func (s *Service) shadowRecordReal(job *shadowJob, op ShadowOperation, name string, record []byte) []byte {
	held := job.held
	if held == nil {
		return nil
	}
	if _, ok := s.shadowUsable(held.epoch); !ok {
		return nil
	}
	field := s.shadowRecordMACField(held, name, record)
	if field == nil {
		return nil
	}
	stored, err := format3.WithSide(record, field)
	if err != nil {
		return nil
	}
	s.shadow.observe(op, job.kind, ShadowEntered)
	without, side := format3.CutSide(stored, true)
	outcome := s.shadowRecordMAC(held, name, without, side)
	if outcome == ShadowOK && op == ShadowCreate && !shadowRecordAgrees(record, held.manifest) {
		outcome = ShadowFailed
	}
	s.shadowCount(op, job.kind, outcome)
	return stored
}

// shadowRecordMACField makes a record's real side field for the name: the
// epoch's MAC over the name, the schema, the epoch, the manifest hash and the
// record's bytes. It returns nil when the MAC cannot be made.
func (s *Service) shadowRecordMACField(held *heldJob, name string, record []byte) []byte {
	input, err := format3.RecordSideMACInput(name, format3.RecordSchema, held.epoch, held.manifestHash, record)
	if err != nil {
		return nil
	}
	mac, err := s.storage.protector.keys.MAC(held.epoch, input)
	var sum [format3.MACSize]byte
	if err != nil || len(mac) != len(sum) {
		return nil
	}
	copy(sum[:], mac)
	field, err := format3.RecordSideField(held.epoch, format3.RecordSchema, held.manifestHash, sum)
	if err != nil {
		return nil
	}
	return field
}

// shadowRecordMAC checks a record's real side field against a verified
// context: it names the context's epoch and manifest, and its MAC is the
// epoch's over the object's name, the schema, the epoch, the manifest hash
// and the record's stored bytes without the field.
func (s *Service) shadowRecordMAC(held *heldJob, name string, without []byte, side format3.Side) ShadowOutcome {
	if side.Kind != format3.SideRecord || side.Epoch != held.epoch || side.Manifest != held.manifestHash {
		return ShadowFailed
	}
	input, err := format3.RecordSideMACInput(name, side.Schema, side.Epoch, side.Manifest, without)
	if err != nil {
		return ShadowFailed
	}
	mac, err := s.storage.protector.keys.MAC(side.Epoch, input)
	if err != nil {
		if errors.Is(err, errHeldKeyUnavailable) {
			return s.shadowUnusable(side.Epoch)
		}
		return shadowNoOutcome
	}
	if !hmac.Equal(mac, side.MAC[:]) {
		return ShadowFailed
	}
	return ShadowOK
}

// shadowTopLevelSide reports whether a JSON object holds a "side" key at its
// top level. It is asked only when the bytes hold a `,"side":` that is not
// followed by a readable field and the closing brace: either a field in
// another spelling, or those bytes are inside another field's value.
func shadowTopLevelSide(stored []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(stored, &top) != nil {
		return false
	}
	_, ok := top["side"]
	return ok
}

// shadowManifestState is what a look for a job's manifest found.
type shadowManifestState int

const (
	shadowManifestFound shadowManifestState = iota
	shadowManifestAbsent
	// shadowManifestUnknown: the read failed; nothing is known.
	shadowManifestUnknown
)

// shadowStoredManifest reads a job's manifest. The store's "not there" is
// remembered: a job without a manifest never gets one.
func (s *Service) shadowStoredManifest(ctx context.Context, batchID string) ([]byte, shadowManifestState) {
	if s.shadow.absent.has(batchID) {
		return nil, shadowManifestAbsent
	}
	readCtx, cancel := context.WithTimeout(ctx, shadowStoreLimit)
	defer cancel()
	object, err := s.store.Get(readCtx, shadowManifestName(batchID))
	switch {
	case err == nil:
		return object.Data, shadowManifestFound
	case errors.Is(err, ErrNotFound):
		s.shadow.absent.add(batchID)
		return nil, shadowManifestAbsent
	default:
		return nil, shadowManifestUnknown
	}
}

// shadowLoad makes the checks beside a record of today's format that a read
// or a worker loaded (design, "Shadow"), and returns the job's side for the
// operation. A record with neither a side field nor a manifest is of a job
// created before shadow: it is passed over before any check, nothing is
// counted, and nil is returned, so that no writer adds a field or a note to
// that job. agrees compares the decoded record with a manifest, as check 4
// does. caller is the hash of the reader's API key on a read, and empty in a
// worker.
func (s *Service) shadowLoad(ctx context.Context, op ShadowOperation, stored StoredObject, caller string, agrees func(format3.Manifest) bool) *shadowJob {
	if s.shadow == nil || s.storage == nil {
		return nil
	}
	id, ok := recordBatchID(stored.Name)
	if !ok {
		return nil
	}
	kind := shadowKindOf(id)
	without, side := format3.CutSide(stored.Data, true)
	if side.Kind == format3.SideUnreadable && !shadowTopLevelSide(stored.Data) {
		side.Kind = format3.SideAbsent
	}
	// A job whose manifest is not there or could not be read now has no
	// context on this instance; its writes get no_manifest (shadowNote).
	noManifest := &shadowJob{batchID: id, kind: kind, note: format3.NoteNoManifest}
	switch side.Kind {
	case format3.SideAbsent:
		manifest, state := s.shadowStoredManifest(ctx, id)
		if state != shadowManifestFound {
			return nil
		}
		s.shadow.observe(op, kind, ShadowEntered)
		s.shadow.observe(op, kind, ShadowMissing)
		return s.shadowFromManifest(id, kind, manifest, caller, agrees)
	case format3.SideUnreadable:
		s.shadow.observe(op, kind, ShadowEntered)
		s.shadow.observe(op, kind, ShadowFailed)
		if manifest, state := s.shadowStoredManifest(ctx, id); state == shadowManifestFound {
			return s.shadowFromManifest(id, kind, manifest, caller, agrees)
		}
		return noManifest
	case format3.SideNote:
		s.shadow.observe(op, kind, ShadowEntered)
		s.shadow.observe(op, kind, shadowNoteOutcome(side.Note))
		if side.Note == format3.NoteNoEpoch {
			return &shadowJob{batchID: id, kind: kind, note: side.Note}
		}
		// The instance that wrote this record could not use the job's epoch,
		// or had no manifest of the job that it could use (its read failed,
		// say). The manifest names the epoch; one that this instance can
		// open gives the job its context back. One that is not there is
		// remembered as such, so a job whose manifest was never written
		// costs one read.
		if manifest, state := s.shadowStoredManifest(ctx, id); state == shadowManifestFound {
			return s.shadowFromManifest(id, kind, manifest, caller, agrees)
		}
		return noManifest
	case format3.SideOtherSchema:
		// Not checked, and no field of that schema can be made here: the
		// job's writes get no_manifest, or not_usable while its epoch is not
		// usable, never a field of the schema this image knows.
		s.shadow.observe(op, kind, ShadowEntered)
		s.shadow.observe(op, kind, ShadowUnknownSchema)
		return &shadowJob{batchID: id, kind: kind, note: format3.NoteNoManifest, epoch: side.Epoch, hasEpoch: true}
	default:
		return s.shadowCheckRecord(ctx, op, id, kind, stored.Name, without, side, caller, agrees)
	}
}

// shadowCheckRecord checks a record's real side field (design, "Shadow": the
// manifest opens and agrees with the record, the MAC verifies) and returns
// the job's side. The context is the manifest's whenever it opened under the
// record's epoch with the record's manifest hash and names this job, whether
// or not the MAC or the comparison agreed: a writer's new field is made from
// the manifest, never from the record.
func (s *Service) shadowCheckRecord(ctx context.Context, op ShadowOperation, id string, kind ShadowKind, name string, without []byte, side format3.Side, caller string, agrees func(format3.Manifest) bool) *shadowJob {
	s.shadow.observe(op, kind, ShadowEntered)
	// Without a verified manifest the job's writes get no_manifest, or
	// not_usable while its epoch is not usable (shadowNote).
	unverified := &shadowJob{batchID: id, kind: kind, note: format3.NoteNoManifest, epoch: side.Epoch, hasEpoch: true}
	if why, ok := s.shadowUsable(side.Epoch); !ok {
		s.shadow.observe(op, kind, why)
		return unverified
	}
	p := s.storage.protector
	manifestName := shadowManifestName(id)
	var absent bool
	manifest, err := p.manifestFor(ctx, id, manifestName, side.Epoch, side.Manifest, func(ctx context.Context) ([]byte, error) {
		readCtx, cancel := context.WithTimeout(ctx, shadowStoreLimit)
		defer cancel()
		object, err := s.store.Get(readCtx, manifestName)
		absent = errors.Is(err, ErrNotFound)
		return object.Data, err
	})
	var check *heldCheckError
	switch {
	case err == nil:
	case errors.Is(err, errHeldKeyUnavailable):
		s.shadow.observe(op, kind, s.shadowUnusable(side.Epoch))
		return unverified
	case errors.As(err, &check), absent:
		// The manifest the field names does not open under its epoch, does
		// not have that hash or does not name this job, or is not there.
		s.shadow.observe(op, kind, ShadowFailed)
		return unverified
	default:
		// A storage error, the read's own time limit, or a failure of the
		// held key of its own: as in held, a storage error and not a result
		// of the check, which ends without one.
		return unverified
	}
	held := &heldJob{batchID: id, epoch: side.Epoch, manifest: manifest, manifestHash: side.Manifest, owner: manifest.Owner}
	outcome := s.shadowRecordMAC(held, name, without, side)
	if outcome == ShadowOK && !agrees(manifest) {
		outcome = ShadowFailed
	}
	s.shadowCount(op, kind, outcome)
	if caller != "" {
		held, _ = held.forCaller(caller)
	}
	return &shadowJob{batchID: id, kind: kind, epoch: side.Epoch, hasEpoch: true, held: held}
}

// shadowFromManifest makes a job's side from its stored manifest alone, for a
// record that names no usable field: the manifest is opened under the epoch
// its own artifact names, and has to name this batch id and that epoch, and
// agree with the record. It counts nothing: the record's own check did.
func (s *Service) shadowFromManifest(id string, kind ShadowKind, stored []byte, caller string, agrees func(format3.Manifest) bool) *shadowJob {
	artifact, err := format3.ParseArtifact(stored)
	if err != nil {
		return &shadowJob{batchID: id, kind: kind, note: format3.NoteNoManifest}
	}
	epoch := artifact.Epoch
	// Whatever keeps the manifest from opening here, the epoch not usable
	// now included, the job's writes get no_manifest, or not_usable while
	// its epoch is not usable (shadowNote).
	noManifest := &shadowJob{batchID: id, kind: kind, note: format3.NoteNoManifest, epoch: epoch, hasEpoch: true}
	p := s.storage.protector
	aad, err := format3.ManifestKeyAAD(id)
	if err != nil {
		return noManifest
	}
	dek, err := p.keys.UnwrapDEK(epoch, artifact.WrappedDEK[:], aad)
	if err != nil {
		return noManifest
	}
	defer clear(dek)
	if len(dek) != format3.DEKSize {
		return noManifest
	}
	plaintext, err := p.decrypt(epoch, dek, artifact, id, shadowManifestName(id))
	if err != nil {
		return noManifest
	}
	manifest, err := format3.ParseManifest(plaintext)
	if err != nil || manifest.BatchID != id || manifest.Epoch != epoch || !agrees(manifest) {
		return noManifest
	}
	held := &heldJob{batchID: id, epoch: epoch, manifest: manifest, manifestHash: format3.ManifestHash(plaintext), owner: manifest.Owner}
	p.keepManifest(held)
	if caller != "" {
		held, _ = held.forCaller(caller)
	}
	return &shadowJob{batchID: id, kind: kind, epoch: epoch, hasEpoch: true, held: held}
}

// shadowLoadOperation is the operation of a record's load: a read when a
// caller's key hash is given, the claim of a worker otherwise (which
// shadowWorkerOperation may make a recovery once the record is decoded).
func shadowLoadOperation(caller string) ShadowOperation {
	if caller != "" {
		return ShadowRead
	}
	return ShadowClaim
}

// shadowWorkerOperation is the operation of a worker's load and claim of a
// record with this lease: the recovery after a stop when another worker's
// lease on the job ran out without being let go (that worker stopped during
// the job), a claim otherwise.
func (s *Service) shadowWorkerOperation(leaseOwner string, leaseUntil int64) ShadowOperation {
	if s.shadow == nil {
		return ShadowClaim
	}
	if leaseOwner != "" && leaseOwner != s.workerID && leaseUntil <= s.now().Unix() {
		return ShadowRecovery
	}
	return ShadowClaim
}
