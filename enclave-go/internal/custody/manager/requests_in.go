package manager

import (
	"container/list"
	"context"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

type seenKey struct {
	name       string
	generation int64
}

type seenEntry struct {
	key    seenKey
	seenAt time.Time
}

// seenCache remembers up to maxSeenRequests examined (name, generation) pairs
// for seenRequestMemory (10 minutes), evicting the oldest entries first when
// full.
type seenCache struct {
	order *list.List
	index map[seenKey]*list.Element
}

func newSeenCache() *seenCache {
	return &seenCache{
		order: list.New(),
		index: map[seenKey]*list.Element{},
	}
}

func (c *seenCache) prune(now time.Time) {
	for {
		front := c.order.Front()
		if front == nil {
			return
		}
		entry := front.Value.(seenEntry)
		if now.Sub(entry.seenAt) < seenRequestMemory {
			return
		}
		c.order.Remove(front)
		delete(c.index, entry.key)
	}
}

func (c *seenCache) has(key seenKey, now time.Time) bool {
	c.prune(now)
	_, ok := c.index[key]
	return ok
}

func (c *seenCache) add(key seenKey, now time.Time) {
	c.prune(now)
	if elem, ok := c.index[key]; ok {
		elem.Value = seenEntry{key: key, seenAt: now}
		c.order.MoveToBack(elem)
		return
	}
	for len(c.index) >= maxSeenRequests {
		front := c.order.Front()
		if front == nil {
			break
		}
		entry := front.Value.(seenEntry)
		c.order.Remove(front)
		delete(c.index, entry.key)
	}
	elem := c.order.PushBack(seenEntry{key: key, seenAt: now})
	c.index[key] = elem
}

type requestsInState struct {
	cursor string
	seen   *seenCache
}

func newRequestsInState() requestsInState {
	return requestsInState{
		seen: newSeenCache(),
	}
}

func (m *Manager) requestsInLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		m.loopPass("requests_in")
		m.pollIncomingRequests(ctx)
		// Wait five seconds after the entire poll, including slow I/O/verifications.
		// The pass sample only ages the seen cache; core checks use fresh time.
		if !m.waitLoop(ctx, "requests_in", requestPollInterval) {
			return
		}
	}
}

func (m *Manager) pollIncomingRequests(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	peerToken := m.getPeerToken()
	if len(peerToken) == 0 {
		return
	}

	now := m.now()
	s := &m.reqInState
	objects, err := m.store.List(ctx, prefixRequests, s.cursor, requestPollListLimit)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		m.counts.countOpError("list_requests")
		return
	}
	if len(objects) == 0 {
		s.cursor = ""
		return
	}

	examined := 0
	stoppedIndex := -1
	for i, obj := range objects {
		if ctx.Err() != nil {
			return
		}
		if examined >= requestPollExamineLimit {
			break
		}
		if m.isOwnRequest(obj.Name) {
			continue
		}
		key := seenKey{name: obj.Name, generation: obj.Generation}
		if s.seen.has(key, now) {
			continue
		}
		if obj.Size > maxRequestObjectBytes {
			continue
		}

		requestBytes, readErr := m.store.Read(ctx, obj.Name, obj.Generation, maxRequestObjectBytes)
		if ctx.Err() != nil {
			return
		}
		examined++
		stoppedIndex = i
		if readErr != nil {
			m.counts.countOpError("read_request")
			continue
		}
		s.seen.add(key, now)

		// Re-read the freshest peer token before answering.
		peerToken = m.getPeerToken()
		if len(peerToken) == 0 {
			return
		}
		responseBytes, to, ansErr := m.handoff.Answer(ctx, requestBytes, peerToken)
		if ctx.Err() != nil {
			return
		}
		if ansErr != nil {
			if errors.Is(ansErr, custody.ErrNothingNew) {
				continue
			}
			if reason := custody.RefusalReason(ansErr); reason != "" {
				m.counts.addHandoffRefusal(reason)
			} else {
				m.counts.countOpError("answer_request")
			}
			continue
		}

		// Decode request_id from inside the request bytes that Answer accepted,
		// never from the object's name in storage.
		reqID, decErr := decodeRequestID(requestBytes)
		if decErr != nil {
			m.counts.countOpError("decode_request_id")
			continue
		}
		if ctx.Err() != nil {
			return
		}
		respName := prefixResponses + reqID.String() + "/" + m.identity.BootID().String() + ".json"
		_, createErr := m.store.Create(ctx, respName, responseBytes)
		if ctx.Err() != nil {
			return
		}
		if createErr != nil {
			if errors.Is(createErr, ErrExists) {
				continue
			}
			m.counts.countOpError("create_response")
			continue
		}
		m.logf("custody.response_sent digest=%s zone=%s request_id=%s", to.ImageDigest, to.Zone, reqID.String())
	}

	if ctx.Err() != nil {
		return
	}

	// Advance cursor past the last name examined (or end of full page),
	// wrapping to the start once a poll reaches the end of the prefix.
	if examined >= requestPollExamineLimit && stoppedIndex >= 0 {
		if stoppedIndex == len(objects)-1 && len(objects) < requestPollListLimit {
			s.cursor = ""
		} else {
			s.cursor = objects[stoppedIndex].Name
		}
		return
	}
	if len(objects) < requestPollListLimit {
		s.cursor = ""
	} else {
		s.cursor = objects[len(objects)-1].Name
	}
}
