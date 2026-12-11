package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// HeldRuntime is supplied before Start. The clocks and peer request belong to
// the same custody instance as Keys. No storage-mode switch selects a reader.
type HeldRuntime struct {
	Keys     HeldKeyring
	Clocks   HeldClocks
	AskPeers func()
	Ready    func() bool
}

type storageRuntime struct {
	protector *heldProtector
	marks     *heldMarks
	judge     *heldJudge
	giving    *heldGivingUp
	jobs      *heldJobSearch
	markers   *heldMarkerSearch
	ask       func()
	running   func() time.Duration
	ready     func() bool
	mu        sync.Mutex
	nextAsk   time.Duration
}

// ConfigureHeldStorage constructs the three independent tasks. It performs no
// I/O and must be called before Start and before the listener exists.
func (s *Service) ConfigureHeldStorage(config HeldRuntime) error {
	if config.Keys == nil {
		return nil
	}
	if config.Ready == nil {
		config.Ready = func() bool { return true }
	}
	store, ok := s.store.(TimedStore)
	if !ok || config.Clocks.Running == nil || config.Clocks.Custody == nil {
		return errors.New("batch: held storage needs store times and both clocks")
	}
	permissions := newHeldPermissions(config.Clocks)
	marks := newHeldMarks(store, config.Keys, permissions, s.workerID, s.storageTaskLog)
	judge := newHeldJudge(marks, config.Keys, config.Clocks.Running)
	giving := newHeldGivingUp(store, judge, storageReleaser{s}, config.Clocks.Custody, config.Clocks.Running, s.storageTaskLog)
	s.heldKeyring = config.Keys
	s.storage = &storageRuntime{
		protector: &heldProtector{keys: &permittedKeys{keyring: config.Keys, permissions: permissions}, now: config.Clocks.Custody},
		marks:     marks, judge: judge, giving: giving,
		jobs:    newHeldJobSearch(store, config.Keys, judge, giving),
		markers: newHeldMarkerSearch(store, giving), ask: config.AskPeers, running: config.Clocks.Running, ready: config.Ready,
	}
	s.invalid = &heldRetryLines{running: config.Clocks.Running, last: map[string]time.Duration{}}
	s.looks = newHeldLooks(s.store, config.Clocks.Running)
	giving.looks = s.looks
	s.executor = storageExecutor{s.executor}
	if s.auction != nil {
		s.auction.Orders = storageOrders{s.auction.Orders}
		s.auction.Grants = storageGrants{s.auction.Grants}
	}
	if s.nativeAuthorizer != nil {
		s.nativeAuthorizer = storageNativeAuthorizer{s.nativeAuthorizer}
	}
	for name, provider := range s.nativeProviders {
		s.nativeProviders[name] = storageNativeProvider{provider}
	}
	return nil
}

// Loss helpers supply only validated marker fields and fixed reason categories.
func (s *Service) storageTaskLog(format string, args ...any) {
	switch {
	case strings.HasPrefix(format, "batch.key_lost "):
		s.logf(format, args...)
	case strings.HasPrefix(format, "batch.key_lost_retry "):
		s.logf(format, args...)
	case strings.HasPrefix(format, "batch.custody_mark_failed "):
		s.logf("batch.custody_mark_failed")
	}
}

type storageReleaser struct{ service *Service }

func (r storageReleaser) CancelPoolOrder(ctx context.Context, orderID, owner string) error {
	if r.service.auction == nil {
		return errors.New("batch: pool unavailable")
	}
	_, err := r.service.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{OrderID: orderID, APIKeyLookupHash: owner})
	return err
}
func (r storageReleaser) ReleaseNative(ctx context.Context, id string) (bool, bool, error) {
	_, err := r.service.store.Get(ctx, nativeStateName(id))
	if errors.Is(err, ErrNotFound) {
		return false, true, nil
	}
	if err != nil {
		return false, false, err
	}
	released := false
	var failures []error
	// Recovery is independent of the current submission allowlist and keys.
	for _, name := range []string{"openai", "parasail"} {
		provider := r.service.nativeProviders[name]
		if provider == nil {
			failures = append(failures, errors.New("batch: native release adapter unavailable"))
			continue
		}
		job, err := provider.Recover(ctx, nativeSubmissionToken(id))
		if errors.Is(err, ErrNativeNotFound) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if err = provider.Cancel(ctx, job); err != nil {
			failures = append(failures, err)
			continue
		}
		released = true
		if err = provider.Cleanup(ctx, job); err != nil {
			failures = append(failures, err)
		}
	}
	return released, len(failures) == 0, errors.Join(failures...)
}

// storageOperation retains the single verified context through all helpers.
// A read has no worker clearance: an already started read may finish.
type storageOperation struct {
	mu        sync.Mutex
	stopped   error
	job       *heldJob
	protector *heldProtector
	clear     *heldClearance
}
type storageContextKey struct{}

func storageContext(ctx context.Context, op *storageOperation) context.Context {
	if op == nil {
		return ctx
	}
	ctx = context.WithValue(ctx, storageContextKey{}, op)
	return sendcheck.OnRefusal(sendcheck.With(ctx, op.check), func(err error) { op.rememberError(err) })
}
func storageFrom(ctx context.Context) *storageOperation {
	op, _ := ctx.Value(storageContextKey{}).(*storageOperation)
	return op
}

// Once an attempt is refused, later recovery cannot turn that refusal into
// a stored item failure. A new claim or read creates a fresh operation.
func (o *storageOperation) check() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopped != nil {
		return o.stopped
	}
	o.stopped = o.protector.usable(o.job.epoch)
	if o.stopped == nil && o.clear != nil {
		o.stopped = o.clear.maySend()
	}
	return o.stopped
}
func (o *storageOperation) rememberError(err error) error {
	if errors.Is(err, errHeldKeyUnavailable) || errors.Is(err, errHeldNotClear) || errors.Is(err, sendcheck.ErrHelperUnavailable) {
		o.mu.Lock()
		if o.stopped == nil {
			o.stopped = err
		}
		o.mu.Unlock()
	}
	return err
}
func (o *storageOperation) renew(ctx context.Context) error {
	if o == nil {
		return nil
	}
	if o.clear != nil {
		if err := o.clear.look(ctx); err != nil {
			return err
		}
	}
	return o.check()
}

var errStorageInvalid = errors.New("batch: invalid stored state")
var errStorageOwner = errors.New("batch: owner does not match")
var errStorageLost = errors.New("batch: sealing key lost")

func markerError(look heldMarkerLook, caller string) error {
	if look.state == markerUnreadable {
		return errStorageInvalid
	}
	if look.givenUp() {
		if caller != "" && caller != look.marker.Owner {
			return errStorageOwner
		}
		return errStorageLost
	}
	return nil
}
func (s *Service) readMarker(ctx context.Context, id, caller string) error {
	look, err := s.looks.forRead(ctx, id)
	if err != nil {
		return err
	}
	return markerError(look, caller)
}

func recordBatchID(name string) (string, bool) {
	for _, prefix := range []string{activePrefix, terminalPrefix, auctionActivePrefix, auctionTerminalPrefix} {
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		id, ok := strings.CutSuffix(rest, ".json")
		kind := format3.KindManaged
		if prefix == auctionActivePrefix || prefix == auctionTerminalPrefix {
			kind = format3.KindPool
		}
		if ok && format3.ValidBatchID(kind, id) {
			return id, true
		}
	}
	return "", false
}

func (s *Service) openRecord(ctx context.Context, stored StoredObject, caller string) (*storageOperation, []byte, error) {
	envelope, ok := format3.ParseEnvelope(stored.Data)
	if !ok {
		return nil, stored.Data, nil
	}
	if envelope.Schema != format3.RecordSchema {
		return nil, nil, errFormatNewer
	}
	id, ok := recordBatchID(stored.Name)
	if !ok {
		return nil, nil, errStorageInvalid
	}
	if s.storage == nil || !s.storage.ready() {
		return nil, nil, errHeldKeyUnavailable
	}
	p := s.storage.protector
	manifestName := manifestObjectName(id)
	if validAuctionBatchID(id) {
		manifestName = auctionManifestObjectName(id)
	}
	h, data, err := p.openJob(ctx, id, stored.Name, manifestName, stored.Data, func(ctx context.Context) ([]byte, error) {
		object, err := s.store.Get(ctx, manifestName)
		return object.Data, err
	})
	if errors.Is(err, errHeldKeyUnavailable) {
		s.requestMissingEpoch(envelope.Epoch)
		if !s.heldKeyring.Has(envelope.Epoch) && caller != "" {
			verdict, _ := s.storage.judge.verdict(ctx, envelope.Epoch)
			facts := readRecordFacts(stored.Data)
			if verdict == heldLost && markable(id, facts) {
				var look heldMarkerLook
				var markErr error
				if strings.HasPrefix(stored.Name, terminalPrefix) || strings.HasPrefix(stored.Name, auctionTerminalPrefix) {
					if facts.owner != caller {
						return nil, nil, errStorageOwner
					}
					look, markErr = s.storage.giving.markFinished(ctx, id, envelope.Epoch, caller)
				} else {
					look, markErr = s.storage.giving.markActive(ctx, id, facts)
				}
				if markErr != nil {
					return nil, nil, markErr
				}
				if look.givenUp() {
					_, _ = s.looks.look(ctx, id)
					return nil, nil, markerError(look, caller)
				}
			}
		}
	}
	if err != nil {
		var check *heldCheckError
		if errors.As(err, &check) {
			s.logInvalid(stored.Name, envelope.Epoch.String(), check.check)
		}
		return nil, nil, err
	}
	return &storageOperation{job: h, protector: p}, data, nil
}
func (s *Service) requestMissingEpoch(epoch format3.EpochID) {
	if s.heldKeyring.Has(epoch) || s.storage.ask == nil {
		return
	}
	r := s.storage
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.running()
	if now < r.nextAsk {
		return
	}
	r.nextAsk = now + 30*time.Second
	r.ask()
}
func sameManifest(b Batch, owner string, deadline int64, m format3.Manifest) bool {
	return b.ID == m.BatchID && owner == m.Owner && b.Endpoint == m.Endpoint && b.Model == m.Model &&
		int64(b.RequestCounts.Total) == m.Count && b.CreatedAt == m.CreatedAt && deadline <= m.DeadlineBound
}
func (s *Service) loadJob(ctx context.Context, stored StoredObject, caller string) (job, error) {
	op, data, err := s.openRecord(ctx, stored, caller)
	if err != nil {
		return job{}, err
	}
	j, err := decodeJob(data)
	if err != nil {
		check := 4
		if op == nil {
			check = 1
		}
		return j, s.invalidRecord(stored.Name, op, check)
	}
	if op == nil {
		return j, nil
	}
	m := op.job.manifest
	if !matchesManaged(j, m) {
		return job{}, s.invalidRecord(stored.Name, op, 4)
	}
	if err := s.bindOperation(ctx, op, caller); err != nil {
		return job{}, err
	}
	j.storage = op
	return j, nil
}
func (s *Service) loadAuctionJob(ctx context.Context, stored StoredObject, caller string) (auctionJob, error) {
	op, data, err := s.openRecord(ctx, stored, caller)
	if err != nil {
		return auctionJob{}, err
	}
	j, err := decodeAuctionJob(data)
	if err != nil {
		check := 4
		if op == nil {
			check = 1
		}
		return j, s.invalidRecord(stored.Name, op, check)
	}
	if op == nil {
		return j, nil
	}
	m := op.job.manifest
	if !matchesPool(j, m) {
		return auctionJob{}, s.invalidRecord(stored.Name, op, 4)
	}
	if err := s.bindOperation(ctx, op, caller); err != nil {
		return auctionJob{}, err
	}
	j.storage = op
	return j, nil
}
func (s *Service) bindOperation(ctx context.Context, op *storageOperation, caller string) error {
	if caller != "" {
		read, owner := op.job.forCaller(caller)
		if !owner {
			return errStorageOwner
		}
		op.job = read
	} else {
		op.clear = s.looks.clearance(op.job.batchID)
		if err := op.clear.look(ctx); err != nil {
			return err
		}
	}
	return op.check()
}

// invalidRecord answers a record that failed a check. A record without an
// operation took the format 2 path, so it has no epoch to name.
func (s *Service) invalidRecord(name string, op *storageOperation, check int) error {
	epoch := invalidFieldUnavailable
	if op != nil {
		epoch = op.job.epoch.String()
	}
	s.logInvalid(name, epoch, check)
	if op != nil {
		return &heldCheckError{check: check}
	}
	return errStorageInvalid
}

// invalidFieldUnavailable stands in a batch.custody_invalid line for a field
// that cannot be read: no batch id has this form.
const invalidFieldUnavailable = "unavailable"

// logInvalid writes batch.custody_invalid for a failed check (design, "Limits,
// answers and log lines": the batch id, the epoch and the check's number, at
// most one line per job an hour). The id is written only as validated from the
// record's object name and the epoch only as parsed from the envelope or the
// opened manifest; nothing from the record's content, no key and no error text
// is written.
func (s *Service) logInvalid(name, epoch string, check int) {
	id, ok := recordBatchID(name)
	key := id
	if !ok {
		id, key = invalidFieldUnavailable, name
	}
	if s.invalid.allow(key) {
		s.logf("batch.custody_invalid level=error id=%q epoch=%s check=%d", id, epoch, check)
	}
}
func storageAPIError(err error) *APIError {
	status, code := 500, "batch_state_invalid"
	switch {
	case errors.Is(err, errHeldKeyUnavailable), errors.Is(err, errHeldNotClear), errors.Is(err, errHeldLookTooOld):
		status, code = 503, "sealing_key_unavailable"
	case errors.Is(err, sendcheck.ErrHelperUnavailable):
		status, code = 503, "batch_route_unavailable"
	case errors.Is(err, errFormatNewer):
		status, code = 503, "batch_format_newer"
	case errors.Is(err, errStorageOwner):
		return &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	case errors.Is(err, errStorageLost):
		status, code = 410, "sealing_key_lost"
	default:
		var check *heldCheckError
		if !errors.As(err, &check) && !errors.Is(err, errStorageInvalid) && !errors.Is(err, errHeldArtifact) {
			return internalAPIError("batch storage unavailable")
		}
	}
	e := &APIError{Status: status, Code: code, Type: "server_error", Message: code}
	if status == 503 {
		e.RetryAfter = 30
	}
	return e
}

func (s *Service) openArtifact(ctx context.Context, id, kind, name string, data []byte) ([]byte, error) {
	if op := storageFrom(ctx); op != nil {
		if op.job.batchID != id {
			return nil, errStorageInvalid
		}
		if err := op.check(); err != nil {
			return nil, err
		}
		plaintext, err := op.protector.open(op.job, name, data)
		return plaintext, op.rememberError(err)
	}
	return s.protector.Open(ctx, id, kind, data)
}
func (s *Service) sealArtifact(ctx context.Context, id, kind, name string, data []byte) ([]byte, error) {
	if op := storageFrom(ctx); op != nil {
		if op.job.batchID != id {
			return nil, errStorageInvalid
		}
		if err := op.check(); err != nil {
			return nil, err
		}
		stored, err := op.protector.seal(op.job, name, data)
		return stored, op.rememberError(err)
	}
	return s.protector.Seal(ctx, id, kind, data)
}
func (s *Service) putObject(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	op := storageFrom(ctx)
	if op != nil {
		if id, record := recordBatchID(name); record {
			if id != op.job.batchID {
				return StoredObject{}, errStorageInvalid
			}
			if envelope, ok := format3.ParseEnvelope(data); ok {
				data = envelope.Record
			}

			if !validRecordFor(op, data) {
				return StoredObject{}, &heldCheckError{check: 4}
			}
			var err error
			data, err = op.protector.sealRecord(op.job, name, data)
			if err != nil {
				return StoredObject{}, op.rememberError(err)
			}
		}
		if err := op.check(); err != nil {
			return StoredObject{}, err
		}
	}
	return s.store.Put(ctx, name, data, condition)
}
func (s *Service) deleteObject(ctx context.Context, name string, generation int64) error {
	if op := storageFrom(ctx); op != nil {
		if err := op.check(); err != nil {
			return err
		}
	}
	return s.store.Delete(ctx, name, generation)
}

// finishStoredRecord verifies an existing finished record before preserving it.
// A different or invalid record is replaced only at the generation just read.
func (s *Service) finishStoredRecord(ctx context.Context, name string, data []byte) error {
	_, err := s.putObject(ctx, name, data, PutCondition{Generation: 0})
	if !errors.Is(err, ErrPrecondition) {
		return err
	}
	op := storageFrom(ctx)
	if op == nil {
		return nil
	}
	existing, err := s.store.Get(ctx, name)
	if err != nil {
		return err
	}
	h, plain, verifyErr := s.openRecord(ctx, existing, "")
	if verifyErr != nil {
		var check *heldCheckError
		if !errors.As(verifyErr, &check) && !errors.Is(verifyErr, errStorageInvalid) {
			return verifyErr
		}
	}
	if envelope, ok := format3.ParseEnvelope(data); ok {
		data = envelope.Record
	}
	if verifyErr == nil && h != nil && h.job.manifestHash == op.job.manifestHash && h.job.epoch == op.job.epoch {
		var a, b any
		if decodeExactJSON(plain, &a) == nil && decodeExactJSON(data, &b) == nil && reflect.DeepEqual(a, b) {
			return op.check()
		}
	}
	_, err = s.putObject(ctx, name, data, PutCondition{Generation: existing.Generation})
	return err
}

func storageCheck(ctx context.Context) error { return sendcheck.Check(ctx) }

func (s *Service) recordWriteMatches(ctx context.Context, stored StoredObject, data []byte) bool {
	op := storageFrom(ctx)
	if op == nil {
		return bytes.Equal(stored.Data, data)
	}
	h, plain, err := s.openRecord(ctx, stored, "")
	return err == nil && h != nil && h.job.epoch == op.job.epoch && h.job.manifestHash == op.job.manifestHash && bytes.Equal(plain, data)
}

// RunningClock is the suspend-aware clock used by held storage.
func RunningClock() time.Duration { return runningClock() }

func (r *storageRuntime) searchJobs(ctx context.Context) {
	if r.ready() {
		r.jobs.run(ctx)
	}
}
func (r *storageRuntime) searchMarkers(ctx context.Context) {
	if r.ready() {
		r.markers.run(ctx)
	}
}

func matchesManaged(j job, m format3.Manifest) bool {
	return m.Kind == format3.KindManaged && sameManifest(j.Batch, j.OwnerLookupHash, j.ExpiresAt, m) && j.ExpiresAt == m.DeadlineBound
}
func matchesPool(j auctionJob, m format3.Manifest) bool {
	terms := format3.PoolTerms{OrderID: j.OrderID, Grade: j.Grade, LimitBPS: int64(j.LimitBPS), LifetimeSeconds: int64(j.LifetimeSeconds), OnDeadline: j.OnDeadline, MinPrivacy: j.MinPrivacy, MaxPrice: j.MaxPrice, FinishWithin: j.FinishWithin, Instant: j.Instant}
	return m.Kind == format3.KindPool && sameManifest(j.Batch, j.OwnerLookupHash, j.ExpiresAt, m) && m.Pool != nil && *m.Pool == terms
}
func validRecordFor(op *storageOperation, data []byte) bool {
	if op.job.manifest.Kind == format3.KindPool {
		j, err := decodeAuctionJob(data)
		return err == nil && matchesPool(j, op.job.manifest)
	}
	j, err := decodeJob(data)
	return err == nil && matchesManaged(j, op.job.manifest)
}

func decodeExactJSON(data []byte, out *any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(out)
}
