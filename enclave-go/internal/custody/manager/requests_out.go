package manager

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

type outRequest struct {
	id            custody.RequestID
	name          string
	generation    int64
	writtenAt     time.Time
	nextPollAt    time.Time
	expiresAt     time.Time
	cursor        string
	seenResponses map[seenKey]struct{}
	listedAnswers map[seenKey]struct{}
	forRotation   bool
}

type rotationPhase int

const (
	rotIdle rotationPhase = iota
	rotWaiting
	rotPolling
)

type requestsOutState struct {
	createRefusalAt       map[string]time.Time // immediate log throttle, owned by this loop
	active                []*outRequest
	firstRequestWrittenAt time.Time
	requestsWrittenCount  int
	lastPublishedAt       time.Time
	lastPublishFailedAt   time.Time
	steadyInterval        time.Duration
	lastAskPeersPublish   time.Time
	wantPostCreateRequest bool
	nextColdCreateAt      time.Time
	rotPhase              rotationPhase
	rotAskAt              time.Time
	rotReqID              custody.RequestID
}

type createLockWire struct {
	V         int    `json:"v"`
	BootID    string `json:"boot_id"`
	CreatedAt int64  `json:"created_at"`
}

func (m *Manager) randomSteadyInterval() time.Duration {
	jitter := requestIntervalSteady * requestJitterPercent / 100
	minD := requestIntervalSteady - jitter
	spanMs := int64((2 * jitter) / time.Millisecond)
	return minD + time.Duration(m.randInt64(spanMs+1))*time.Millisecond
}

func (m *Manager) randomRotationDelay() time.Duration {
	maxMs := int64(rotationMaxDelay / time.Millisecond)
	return time.Duration(m.randInt64(maxMs+1)) * time.Millisecond
}

func (m *Manager) requestsOutLoop(ctx context.Context) {
	s := &m.reqOutState
	for {
		if ctx.Err() != nil {
			return
		}
		m.loopPass("requests_out")
		now := m.now()
		m.pruneOwnRequests(now.Add(-ownRequestMemory))

		// 1. Poll active requests and retire those whose 2-minute watch has ended.
		if len(s.active) > 0 {
			remaining := s.active[:0]
			for _, req := range s.active {
				if ctx.Err() != nil {
					return
				}
				if !now.Before(req.expiresAt) {
					m.retireOutRequest(ctx, req)
					if ctx.Err() != nil {
						return
					}
					if req.forRotation && s.rotPhase == rotPolling && s.rotReqID == req.id {
						s.rotPhase = rotIdle
						s.rotReqID = custody.RequestID{}
						if !m.nextRotationWakeAt().After(now) {
							m.tryCreateEpoch(ctx, s)
						}
					}
					continue
				}
				if !now.Before(req.nextPollAt) {
					m.pollResponses(ctx, req)
					if ctx.Err() != nil {
						return
					}
					nextPoll := now.Add(responsePollInterval)
					if nextPoll.After(req.expiresAt) {
						nextPoll = req.expiresAt
					}
					req.nextPollAt = nextPoll
				}
				remaining = append(remaining, req)
			}
			s.active = remaining
		}
		if ctx.Err() != nil {
			return
		}

		// 2. Cold start and rotation epoch creation.
		needsEpoch := m.needsEpochAt(now)
		needsRotation := !m.nextRotationWakeAt().After(now)
		if needsEpoch {
			s.rotPhase = rotIdle
			s.rotReqID = custody.RequestID{}
			if !s.firstRequestWrittenAt.IsZero() && s.requestsWrittenCount >= coldStartMinRequests {
				eligibleAt := s.firstRequestWrittenAt.Add(coldStartWait)
				if !now.Before(eligibleAt) && (s.nextColdCreateAt.IsZero() || !now.Before(s.nextColdCreateAt)) {
					if m.tryCreateEpoch(ctx, s) {
						s.nextColdCreateAt = time.Time{}
					} else if ctx.Err() != nil {
						return
					} else {
						s.nextColdCreateAt = now.Add(requestIntervalNeedsEpoch)
					}
				}
			}
		} else {
			s.nextColdCreateAt = time.Time{}
			if !needsRotation {
				s.rotPhase = rotIdle
				s.rotReqID = custody.RequestID{}
			} else {
				switch s.rotPhase {
				case rotIdle:
					s.rotPhase = rotWaiting
					s.rotAskAt = now.Add(m.randomRotationDelay())
				case rotWaiting:
					if !now.Before(s.rotAskAt) && len(s.active) < maxOwnRequestsOut {
						ok, reqID := m.publishRequest(ctx, s, true)
						if ctx.Err() != nil {
							return
						}
						if ok {
							s.rotPhase = rotPolling
							s.rotReqID = reqID
						} else {
							s.rotAskAt = now.Add(requestIntervalNeedsEpoch)
						}
					}
				}
			}
		}
		if ctx.Err() != nil {
			return
		}

		// 3. Publish outgoing requests within the max-3-active budget.
		if len(s.active) < maxOwnRequestsOut {
			needsEpoch = m.needsEpochAt(now)
			published := false

			if s.wantPostCreateRequest && m.canAttemptPublish(s, now) {
				if ok, _ := m.publishRequest(ctx, s, false); ok {
					s.wantPostCreateRequest = false
					published = true
				} else if ctx.Err() != nil {
					return
				}
			}

			if !published && len(s.active) < maxOwnRequestsOut && m.askPeers.Load() {
				cooldownOK := s.lastAskPeersPublish.IsZero() || !now.Before(s.lastAskPeersPublish.Add(askPeersMinInterval))
				if cooldownOK && m.canAttemptPublish(s, now) {
					m.askPeers.Store(false)
					if ok, _ := m.publishRequest(ctx, s, false); ok {
						s.lastAskPeersPublish = s.lastPublishedAt
						published = true
					} else if ctx.Err() != nil {
						return
					}
				}
			}

			if !published && len(s.active) < maxOwnRequestsOut && m.canAttemptPublish(s, now) {
				nextSched := m.nextScheduledPublishAt(s, needsEpoch, now)
				if !now.Before(nextSched) {
					_, _ = m.publishRequest(ctx, s, false)
					if ctx.Err() != nil {
						return
					}
				}
			}
		}

		// 4. Compute earliest next wakeup and sleep.
		needsEpoch = m.needsEpochAt(now)
		var nextWake time.Time
		addWake := func(t time.Time) {
			if t.IsZero() {
				return
			}
			if nextWake.IsZero() || t.Before(nextWake) {
				nextWake = t
			}
		}

		for _, req := range s.active {
			addWake(req.nextPollAt)
			addWake(req.expiresAt)
		}

		if len(s.active) < maxOwnRequestsOut {
			retryFloor := time.Time{}
			if !s.lastPublishFailedAt.IsZero() {
				retryFloor = s.lastPublishFailedAt.Add(requestIntervalNeedsEpoch)
			}
			clampFloor := func(t time.Time) time.Time {
				if !retryFloor.IsZero() && t.Before(retryFloor) {
					return retryFloor
				}
				return t
			}

			addWake(clampFloor(m.nextScheduledPublishAt(s, needsEpoch, now)))
			if s.wantPostCreateRequest {
				addWake(clampFloor(now))
			}
			if m.askPeers.Load() {
				askAt := now
				if !s.lastAskPeersPublish.IsZero() {
					askAt = s.lastAskPeersPublish.Add(askPeersMinInterval)
				}
				addWake(clampFloor(askAt))
			}
			if s.rotPhase == rotWaiting {
				addWake(s.rotAskAt)
			}
		}

		if needsEpoch && !s.firstRequestWrittenAt.IsZero() && s.requestsWrittenCount >= coldStartMinRequests {
			coldAt := s.firstRequestWrittenAt.Add(coldStartWait)
			if !s.nextColdCreateAt.IsZero() && s.nextColdCreateAt.After(coldAt) {
				coldAt = s.nextColdCreateAt
			}
			addWake(coldAt)
		}
		if !needsEpoch && s.rotPhase == rotIdle {
			if rotDue := m.nextRotationWakeAt(); rotDue.After(now) {
				addWake(rotDue)
			}
		}

		if nextWake.IsZero() {
			nextWake = now.Add(requestIntervalNeedsEpoch)
		}
		// Keep the pass-relative wait as pacing after work. Store calls can add
		// 20s each (a lock attempt up to four calls), even making the first
		// response poll later than publication+2s. That delays discovery only:
		// watches and authorization check fresh operation time, and publication
		// failures/cooldowns use completion time. Unlike token withdrawal there
		// is no expired public answer to remove here.
		timer := m.loopTimer("requests_out", nextWake.Sub(now))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-m.askPeersCh:
			timer.Stop()
		case <-m.listAcceptedCh:
			timer.Stop()
			s.lastPublishFailedAt = time.Time{}
		case <-timer.C:
		}
	}
}

func (m *Manager) nextRotationWakeAt() time.Time {
	var maxSeal int64
	for _, record := range m.keyringRef.Records() {
		if record.SealNotAfter > maxSeal {
			maxSeal = record.SealNotAfter
		}
	}
	if maxSeal == 0 {
		return time.Time{}
	}
	return time.Unix(maxSeal, 0).Add(-rotationMargin)
}

func (m *Manager) canAttemptPublish(s *requestsOutState, now time.Time) bool {
	if s.lastPublishFailedAt.IsZero() {
		return true
	}
	return !now.Before(s.lastPublishFailedAt.Add(requestIntervalNeedsEpoch))
}

func (m *Manager) nextScheduledPublishAt(s *requestsOutState, needsEpoch bool, now time.Time) time.Time {
	if s.lastPublishedAt.IsZero() {
		return now
	}
	if needsEpoch {
		return s.lastPublishedAt.Add(requestIntervalNeedsEpoch)
	}
	if s.steadyInterval == 0 {
		s.steadyInterval = m.randomSteadyInterval()
	}
	return s.lastPublishedAt.Add(s.steadyInterval)
}

func (m *Manager) publishRequest(ctx context.Context, s *requestsOutState, forRotation bool) (bool, custody.RequestID) {
	if ctx.Err() != nil {
		return false, custody.RequestID{}
	}
	if len(s.active) >= maxOwnRequestsOut {
		return false, custody.RequestID{}
	}
	peerToken := m.getPeerToken()
	if len(peerToken) == 0 {
		return false, custody.RequestID{}
	}

	requestBytes, id, err := m.handoff.BuildRequest(peerToken)
	if err != nil {
		// An instance without an accepted unexpired list publishes nothing.
		s.lastPublishFailedAt = m.now()
		return false, custody.RequestID{}
	}
	if ctx.Err() != nil {
		return false, custody.RequestID{}
	}

	name := prefixRequests + id.String() + ".json"
	writtenAt := m.now()
	m.recordOwnRequest(name, writtenAt)
	createdOK := false
	defer func() {
		if !createdOK {
			m.removeOwnRequest(name)
		}
	}()

	gen, createErr := m.store.Create(ctx, name, requestBytes)
	if createErr == nil {
		m.requestWritten.Store(true)
	}
	if ctx.Err() != nil {
		return false, custody.RequestID{}
	}
	if createErr != nil {
		m.counts.countOpError("create_request")
		s.lastPublishFailedAt = m.now()
		return false, custody.RequestID{}
	}
	createdOK = true

	writtenAt = m.now()
	m.recordOwnRequest(name, writtenAt)
	if s.firstRequestWrittenAt.IsZero() {
		s.firstRequestWrittenAt = writtenAt
	}
	s.requestsWrittenCount++
	s.lastPublishedAt = writtenAt
	s.lastPublishFailedAt = time.Time{}
	s.steadyInterval = m.randomSteadyInterval()
	m.counts.addRequestPublished()

	req := &outRequest{
		id:            id,
		name:          name,
		generation:    gen,
		writtenAt:     writtenAt,
		nextPollAt:    writtenAt.Add(responsePollInterval),
		expiresAt:     writtenAt.Add(ownRequestWatchDuration),
		seenResponses: map[seenKey]struct{}{},
		listedAnswers: map[seenKey]struct{}{},
		forRotation:   forRotation,
	}
	s.active = append(s.active, req)
	return true, id
}

func (m *Manager) pollResponses(ctx context.Context, req *outRequest) {
	// The watch is an operation deadline, not a scheduling decision. Earlier
	// polls in this pass may have blocked, so bound this poll from a fresh
	// reading rather than extending the watch by time already spent on I/O.
	now := m.now()
	if ctx.Err() != nil || !now.Before(req.expiresAt) {
		return
	}
	watchCtx, cancel := context.WithTimeout(ctx, req.expiresAt.Sub(now))
	defer cancel()
	prefix := prefixResponses + req.id.String() + "/"
	objects, err := m.store.List(watchCtx, prefix, req.cursor, responsePollListLimit)
	if watchCtx.Err() != nil || !m.now().Before(req.expiresAt) {
		return
	}
	if err != nil {
		m.counts.countOpError("list_responses")
		return
	}
	if len(objects) == 0 {
		req.cursor = ""
		return
	}

	for _, obj := range objects {
		key := seenKey{name: obj.Name, generation: obj.Generation}
		if len(req.listedAnswers) < maxListedAnswersPerRequest {
			req.listedAnswers[key] = struct{}{}
		}
	}

	examined := 0
	lastExaminedIndex := -1
	for i, obj := range objects {
		if watchCtx.Err() != nil || !m.now().Before(req.expiresAt) {
			return
		}
		if examined >= responsePollExamineLimit {
			break
		}
		key := seenKey{name: obj.Name, generation: obj.Generation}
		if _, seen := req.seenResponses[key]; seen {
			continue
		}
		if obj.Size > maxResponseObjectBytes {
			req.seenResponses[key] = struct{}{}
			continue
		}

		responseBytes, readErr := m.store.Read(watchCtx, obj.Name, obj.Generation, maxResponseObjectBytes)
		if watchCtx.Err() != nil || !m.now().Before(req.expiresAt) {
			return
		}
		examined++
		lastExaminedIndex = i
		if readErr != nil {
			m.counts.countOpError("read_response")
			continue
		}
		req.seenResponses[key] = struct{}{}

		// Strictly decode inner request_id and require it to match the active
		// request whose prefix is being polled before passing to Accept.
		respReqID, decErr := decodeResponseRequestID(responseBytes)
		if decErr != nil || respReqID != req.id {
			m.counts.addHandoffRefusal(refusalWrongRequest)
			continue
		}

		res, acceptErr := m.handoff.Accept(watchCtx, responseBytes)
		if watchCtx.Err() != nil {
			return
		}
		if acceptErr != nil {
			if reason := custody.RefusalReason(acceptErr); reason != "" {
				m.counts.addHandoffRefusal(reason)
			} else {
				m.counts.countOpError("accept_response")
			}
			continue
		}

		if len(res.NewEpochs) > 0 || res.ListAdopted {
			m.logf("custody.merged digest=%s zone=%s new_epochs=%d total=%d list_adopted=%t",
				res.From.ImageDigest, res.From.Zone, len(res.NewEpochs), res.Total, res.ListAdopted)
			m.wakeDoc()
		}

		capRefusals := 0
		for _, ref := range res.Refused {
			switch ref.Reason {
			case custody.ReasonEpochConflict:
				m.counts.addEpochConflict(ref.EpochID.String())
			case custody.ReasonCapacity:
				capRefusals++
			default:
				m.counts.addHandoffRefusal(ref.Reason)
			}
		}
		if capRefusals > 0 {
			m.counts.addMergeCapacity(capRefusals)
		}
	}

	if watchCtx.Err() != nil {
		return
	}
	if examined >= responsePollExamineLimit && lastExaminedIndex >= 0 {
		if lastExaminedIndex == len(objects)-1 && len(objects) < responsePollListLimit {
			req.cursor = ""
		} else {
			req.cursor = objects[lastExaminedIndex].Name
		}
		return
	}
	if len(objects) < responsePollListLimit {
		req.cursor = ""
	} else {
		req.cursor = objects[len(objects)-1].Name
	}
}

func (m *Manager) retireOutRequest(ctx context.Context, req *outRequest) {
	if ctx.Err() != nil {
		return
	}
	n := 1 + len(req.listedAnswers)
	if n > retireMaxDeletes {
		n = retireMaxDeletes
	}
	items := make([]pendingDelete, 0, n)
	items = append(items, pendingDelete{
		name:       req.name,
		generation: req.generation,
		op:         "delete_request",
	})
	for ans := range req.listedAnswers {
		if len(items) >= retireMaxDeletes {
			break
		}
		items = append(items, pendingDelete{
			name:       ans.name,
			generation: ans.generation,
			op:         "delete_response",
		})
	}
	m.enqueueDeletes(items)
	cutoff := m.now().Add(-handoffForgetAge)
	m.handoff.Forget(cutoff)
	m.pruneOwnRequests(cutoff)
}

// shouldLogCreateRefusal reports whether a Keyring.Create refusal for reason
// may be logged at now (at most once per reason per 10 minutes).
// Only requestsOutLoop accesses this state, including across its restarts.
func (s *requestsOutState) shouldLogCreateRefusal(reason string, now time.Time) bool {
	if s.createRefusalAt == nil {
		s.createRefusalAt = map[string]time.Time{}
	}
	if last, ok := s.createRefusalAt[reason]; ok && now.Sub(last) < createRefusalLogInterval {
		return false
	}
	s.createRefusalAt[reason] = now
	return true
}

func (m *Manager) logCreateRefusal(reason string) {
	if reason == "" {
		reason = "failed"
	}
	if reason != custody.ReasonCapacity {
		m.counts.countOpError("create_epoch")
	}
	if !m.reqOutState.shouldLogCreateRefusal(reason, m.now()) {
		return
	}
	if reason == custody.ReasonCapacity {
		m.logf("custody.capacity op=create_epoch")
		return
	}
	m.logf("custody.error op=create_epoch reason=%s", reason)
}

// tryCreateEpoch acquires the create lock and creates a new epoch. It returns
// true if a new epoch was created.
func (m *Manager) tryCreateEpoch(ctx context.Context, s *requestsOutState) bool {
	if ctx.Err() != nil {
		return false
	}

	// Pre-check list and drain state before claiming the shared create lock, so
	// an instance that cannot create does not block healthy peers for 10 minutes.
	list, _, listErr := m.lists.Accepted()
	if listErr != nil {
		m.logCreateRefusal(custody.RefusalReason(listErr))
		return false
	}
	if !list.Contains(m.selfDigest) {
		m.logCreateRefusal(custody.ReasonSelfNotListed)
		return false
	}
	if !list.NamesOnly(m.selfDigest) {
		m.logCreateRefusal(custody.ReasonListTransitional)
		return false
	}
	if m.keyringRef.Draining() {
		m.logCreateRefusal(custody.ReasonDraining)
		return false
	}

	if !m.acquireCreateLock(ctx) {
		return false
	}
	if ctx.Err() != nil {
		return false
	}

	rec, err := m.keyringRef.Create()
	if err != nil {
		m.logCreateRefusal(custody.RefusalReason(err))
		return false
	}
	m.logf("custody.epoch_created epoch_id=%s seal_not_after=%d", rec.EpochID.String(), rec.SealNotAfter)
	s.wantPostCreateRequest = true
	m.wakeDoc()
	return true
}

func (m *Manager) acquireCreateLock(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	makeLockBody := func() ([]byte, error) {
		return json.Marshal(createLockWire{
			V:         1,
			BootID:    m.identity.BootID().String(),
			CreatedAt: m.now().Unix(),
		})
	}

	lockBytes, err := makeLockBody()
	if err != nil {
		m.counts.countOpError("encode_lock")
		return false
	}
	_, err = m.store.Create(ctx, lockCreateObject, lockBytes)
	if ctx.Err() != nil {
		return false
	}
	if err == nil {
		return true
	}
	if !errors.Is(err, ErrExists) {
		m.counts.countOpError("create_lock")
		return false
	}

	// Lock exists: inspect its store metadata via List (never Read its content).
	objs, listErr := m.store.List(ctx, lockCreateObject, "", 1)
	if ctx.Err() != nil {
		return false
	}
	if listErr != nil {
		m.counts.countOpError("list_locks")
		return false
	}

	var found *ObjectInfo
	for i := range objs {
		if objs[i].Name == lockCreateObject {
			found = &objs[i]
			break
		}
	}
	if found != nil {
		now := m.now()
		isOld := found.Size > maxLockObjectBytes || now.Sub(found.Created) >= createLockMaxAge
		if !isOld {
			return false
		}
		if ctx.Err() != nil || !m.allowDelete() {
			return false
		}
		delErr := m.store.Delete(ctx, found.Name, found.Generation)
		if ctx.Err() != nil {
			return false
		}
		if delErr != nil {
			m.counts.countOpError("delete_lock")
			return false
		}
	}

	if ctx.Err() != nil {
		return false
	}
	lockBytes, err = makeLockBody()
	if err != nil {
		m.counts.countOpError("encode_lock")
		return false
	}
	_, err = m.store.Create(ctx, lockCreateObject, lockBytes)
	if ctx.Err() != nil {
		return false
	}
	if err == nil {
		return true
	}
	if !errors.Is(err, ErrExists) {
		m.counts.countOpError("create_lock")
	}
	return false
}

func (m *Manager) needsEpochAt(now time.Time) bool {
	for _, record := range m.keyringRef.Records() {
		if now.Unix() < record.SealNotAfter {
			return false
		}
	}
	return true
}
