package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"
)

// requestWire is a hand-off request:
//
//	{"v":1,"request_id":"<32 hex>","created_at":<unix>,
//	 "card":{"boot_id":"..","sign_pub":"..","kem_pub":"..","token":".."},
//	 "have":["<epoch id>", ...],
//	 "list":{"document":"..","bundle":".."},"sig":".."}
type requestWire struct {
	V         int64     `json:"v"`
	RequestID RequestID `json:"request_id"`
	CreatedAt int64     `json:"created_at"`
	Card      cardWire  `json:"card"`
	Have      []EpochID `json:"have"`
	List      listWire  `json:"list"`
	Sig       b64       `json:"sig"`
}

// responseWire is a hand-off response:
//
//	{"v":1,"request_id":"..","created_at":<unix>,"card":{...},
//	 "enc":"..","ciphertext":"..","sig":".."}
type responseWire struct {
	V          int64     `json:"v"`
	RequestID  RequestID `json:"request_id"`
	CreatedAt  int64     `json:"created_at"`
	Card       cardWire  `json:"card"`
	Enc        b64       `json:"enc"`
	Ciphertext b64       `json:"ciphertext"`
	Sig        b64       `json:"sig"`
}

// HandoffOptions configures a Handoff. Every field but RefreshList is
// required.
type HandoffOptions struct {
	Identity *Identity
	Keyring  *Keyring
	// Lists must be the list state the keyring was made with.
	Lists  *ListState
	Tokens TokenVerifier
	// Now is the platform clock. The hand-off reads it through the custody
	// clock of Lists, which never goes back.
	Now func() time.Time
	// Rand is the randomness source for request ids: crypto/rand.Reader in
	// production.
	Rand io.Reader
	// RefreshList, if set, is called at most once per Answer, when the
	// requester's image digest is not in the accepted list. It fetches the
	// current list and offers it to Lists. How often a fetch may run is the
	// caller's to limit.
	RefreshList func(context.Context)
}

// Handoff builds and checks the messages by which a seed passes from one
// enclave to another. It moves no bytes itself: the caller carries requests
// and responses through the drop. A Handoff is made by NewHandoff and is
// safe for concurrent use.
type Handoff struct {
	identity *Identity
	keyring  *Keyring
	lists    *ListState
	tokens   TokenVerifier
	now      func() time.Time
	refresh  func(context.Context)
	// rules looks a recipient rule up by id. It is always ruleByID, the
	// compiled set; a source test pins that nothing else is ever assigned.
	rules func(id string) (RecipientRule, bool)

	mu          sync.Mutex
	rand        io.Reader
	outstanding map[RequestID]outstandingRequest
	answered    map[RequestID]answeredRequest
}

// outstandingRequest is a request this instance published. Its hash is
// computed once, from the exact values that were written into the request,
// and stored. A response is checked against this stored hash and never
// against a request built again: a token minted since, or a list accepted
// since, would give another hash.
type outstandingRequest struct {
	hash        [sha256.Size]byte
	publishedAt time.Time
}

// answeredRequest is a request id this holder has answered or is answering.
type answeredRequest struct {
	done       bool
	answeredAt time.Time
	// freshUntil is the last second at which the request still passes the
	// freshness rule. The id is remembered at least that long.
	freshUntil int64
}

// MergeResult reports what accepting a response did.
type MergeResult struct {
	// From is the verified evidence of the instance that sent the bundle.
	From PeerEvidence
	// NewEpochs are the epochs imported, in created_at and then id order.
	NewEpochs []EpochID
	// Skipped are epochs bound to a rule this build does not implement.
	Skipped []EpochID
	// Refused are epochs that were not imported, each with its reason. The
	// caller logs an epoch_conflict as custody.epoch_conflict and capacity
	// refusals as one custody.capacity line.
	Refused []EpochRefusal
	// Total is the number of epochs held after the merge.
	Total int
	// ListAdopted reports whether the bundle's custody list became the
	// accepted one.
	ListAdopted bool
}

// NewHandoff returns a Handoff for one instance.
func NewHandoff(options HandoffOptions) (*Handoff, error) {
	if options.Identity == nil || options.Keyring == nil || options.Lists == nil ||
		options.Tokens == nil || options.Now == nil || options.Rand == nil {
		return nil, errors.New("custody: hand-off needs an identity, a keyring, a list state, a token verifier, a clock and a randomness source")
	}
	if options.Keyring.lists != options.Lists {
		return nil, errors.New("custody: hand-off and keyring must share one list state")
	}
	return &Handoff{
		identity:    options.Identity,
		keyring:     options.Keyring,
		lists:       options.Lists,
		tokens:      options.Tokens,
		now:         options.Lists.clock.over(options.Now),
		refresh:     options.RefreshList,
		rules:       ruleByID,
		rand:        options.Rand,
		outstanding: map[RequestID]outstandingRequest{},
		answered:    map[RequestID]answeredRequest{},
	}, nil
}

// BuildRequest builds a hand-off request: this instance's card, the id of
// every unexpired epoch it holds, and its accepted custody list. It signs
// the request and remembers its hash for Accept. ownToken is the instance's
// current peer token. An instance without an accepted, unexpired list
// publishes nothing: the error is then a *Refusal with no_accepted_list or
// list_expired.
func (h *Handoff) BuildRequest(ownToken []byte) (message []byte, id RequestID, err error) {
	// Take the clock reading, accepted list and held epoch ids in one step
	// under the custody lock. Lock order: custody lock first, then the
	// keyring's lock (inside heldIDs).
	var (
		now        time.Time
		list       *CustodyList
		listBundle []byte
		have       []EpochID
	)
	if err := func() error {
		h.lists.lockCustody()
		defer h.lists.unlockCustody()
		now = h.now()
		var acceptErr error
		list, listBundle, acceptErr = h.lists.acceptedWithBundleLocked(now.Unix())
		if acceptErr != nil {
			return acceptErr
		}
		have = h.keyring.heldIDs(now.Unix())
		return nil
	}(); err != nil {
		return nil, RequestID{}, err
	}

	err = func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		_, readErr := io.ReadFull(h.rand, id[:])
		return readErr
	}()
	if err != nil {
		return nil, RequestID{}, fmt.Errorf("custody: read request id randomness: %w", err)
	}

	card := h.identity.Card(ownToken)
	hash, err := requestHash(id, now.Unix(), card, have, list.document, listBundle)
	if err != nil {
		return nil, RequestID{}, err
	}
	message, err = json.Marshal(requestWire{
		V:         1,
		RequestID: id,
		CreatedAt: now.Unix(),
		Card:      wireCard(card),
		Have:      have,
		List:      listWire{Document: list.document, Bundle: listBundle},
		Sig:       ed25519.Sign(h.identity.secret().signKey, hash[:]),
	})
	if err != nil {
		return nil, RequestID{}, fmt.Errorf("custody: encode the request: %w", err)
	}
	if len(message) > maxRequestBytes {
		return nil, RequestID{}, errors.New("custody: the request would be over its size limit")
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	h.rememberLocked(id, outstandingRequest{hash: hash, publishedAt: now})
	return message, id, nil
}

// rememberLocked records a published request. Requests older than
// requestMemory are dropped first; if the table is still full, the oldest
// goes.
func (h *Handoff) rememberLocked(id RequestID, request outstandingRequest) {
	for known, old := range h.outstanding {
		if request.publishedAt.Sub(old.publishedAt) > requestMemory {
			delete(h.outstanding, known)
		}
	}
	for len(h.outstanding) >= maxOutstandingRequests {
		var oldest RequestID
		var oldestAt time.Time
		first := true
		for known, old := range h.outstanding {
			if first || old.publishedAt.Before(oldestAt) {
				oldest, oldestAt, first = known, old.publishedAt, false
			}
		}
		delete(h.outstanding, oldest)
	}
	h.outstanding[id] = request
}

// incomingRequest is a decoded request whose form has been checked.
type incomingRequest struct {
	id           RequestID
	createdAt    int64
	card         PeerCard
	kemPublic    hpke.PublicKey
	have         []EpochID
	listDocument []byte
	listBundle   []byte
	sig          []byte
	hash         [sha256.Size]byte
}

// decodeRequest parses a request strictly and checks the form of its fields.
func decodeRequest(message []byte) (*incomingRequest, error) {
	var wire requestWire
	if err := decodeStrict(message, maxRequestBytes, &wire); err != nil {
		return nil, err
	}
	if wire.V != 1 {
		return nil, errors.New("custody: request: unknown version")
	}
	card, kemPublic, err := wire.Card.card()
	if err != nil {
		return nil, err
	}
	if len(wire.Have) > maxEpochs {
		return nil, errors.New("custody: request: have names more than 256 epochs")
	}
	for i := 1; i < len(wire.Have); i++ {
		if bytes.Compare(wire.Have[i-1][:], wire.Have[i][:]) >= 0 {
			return nil, errors.New("custody: request: have is not ascending and unique")
		}
	}
	if len(wire.List.Document) == 0 || len(wire.List.Bundle) == 0 {
		return nil, errors.New("custody: request: no custody list or no list bundle")
	}
	if len(wire.Sig) != ed25519.SignatureSize {
		return nil, errors.New("custody: request: the signature is not 64 bytes")
	}
	hash, err := requestHash(wire.RequestID, wire.CreatedAt, card, wire.Have, wire.List.Document, wire.List.Bundle)
	if err != nil {
		return nil, err
	}
	return &incomingRequest{
		id:           wire.RequestID,
		createdAt:    wire.CreatedAt,
		card:         card,
		kemPublic:    kemPublic,
		have:         wire.Have,
		listDocument: wire.List.Document,
		listBundle:   wire.List.Bundle,
		sig:          wire.Sig,
		hash:         hash,
	}, nil
}

// Answer is the holder's side of a hand-off. It checks a request in the
// design's order and, only if every check passes and there is something to
// hand over, returns a response whose ciphertext only the requester's
// hand-off key opens. ownToken is this holder's current peer token.
//
//  1. The request is at most 256 KiB, parses strictly, is not this
//     instance's own, and its id has not been answered by this holder.
//  2. Its created_at is within ten minutes of this clock.
//  3. The card's token verifies for the peer audience and its nonce equals
//     the binding computed from the card.
//  4. The signature verifies under the card's identity key.
//  5. The request's list is offered for acceptance. If it does not verify
//     or is not accepted, that alone refuses nothing.
//  6. This holder has an accepted, unexpired list and the requester's image
//     digest is in it. If the digest is not, the list is fetched once more.
//  7. For each epoch, this build implements the epoch's rule and the rule
//     allows the recipient. Other epochs stay behind.
//
// A request that passes 1 to 6 is evidence that its sender, in the region
// its token names, holds the epochs in have; that is recorded whatever
// happens next. The holder then answers only if it may hand over an epoch
// that is not in have.
//
// The error is a *Refusal when a check fails, and ErrNothingNew when every
// check passed and there is nothing to hand over. In both cases the holder
// writes nothing. to is the requester's evidence once step 3 has passed.
func (h *Handoff) Answer(ctx context.Context, request, ownToken []byte) (response []byte, to PeerEvidence, err error) {
	var none PeerEvidence

	// 1.
	req, err := decodeRequest(request)
	if errors.Is(err, errTooLarge) {
		return nil, none, refuse(ReasonTooLarge)
	}
	if err != nil {
		return nil, none, refuseOwn(ReasonMalformed, err)
	}
	if req.card.BootID == h.identity.bootID {
		return nil, none, refuse(ReasonOwnRequest)
	}
	now := h.now()
	if err := h.reserve(req.id, now); err != nil {
		return nil, none, err
	}
	answered := false
	defer func() {
		if !answered {
			h.release(req.id)
		}
	}()

	// 2.
	if age := now.Unix() - req.createdAt; age > requestFreshnessSeconds || age < -requestFreshnessSeconds {
		return nil, none, refuse(ReasonStale)
	}

	// 3.
	evidence, err := h.tokens.VerifyToken(ctx, req.card.Token, AudiencePeer)
	if err != nil {
		return nil, none, refuseForeign(ReasonTokenInvalid, err)
	}
	if err := checkEvidence(evidence, now); err != nil {
		return nil, none, refuseOwn(ReasonTokenInvalid, err)
	}
	binding, err := cardBinding(req.card.BootID, req.card.SignPub, req.card.KEMPub)
	if err != nil {
		return nil, none, refuseOwn(ReasonMalformed, err)
	}
	if subtle.ConstantTimeCompare(evidence.Nonce[:], binding[:]) != 1 {
		return nil, none, refuse(ReasonBindingMismatch)
	}

	// 4.
	if !ed25519.Verify(req.card.SignPub, req.hash[:], req.sig) {
		return nil, evidence, refuse(ReasonSignatureInvalid)
	}

	// 5. The outcome of the offer decides nothing here: step 6 reads this
	// holder's own accepted list.
	_, _ = h.lists.Offer(ctx, req.listDocument, req.listBundle)

	// 6 and 7: one step under the custody lock at one reading of the clock.
	// If the requester's digest is not named and the one refresh has not
	// been used yet, leave the lock, call RefreshList, and repeat the whole
	// step once.
	var (
		plaintext  []byte
		info       []byte
		exportTime time.Time
	)
	for refreshed := false; ; refreshed = true {
		// Lock order: custody lock first, then the keyring's lock (inside
		// heardRequest and exportable).
		needRefresh, stepErr := func() (bool, error) {
			h.lists.lockCustody()
			defer h.lists.unlockCustody()
			exportTime = h.now()
			exportNow := exportTime.Unix()
			list, listBundle, err := h.lists.acceptedWithBundleLocked(exportNow)
			if err != nil {
				return false, err
			}
			if !list.Contains(evidence.ImageDigest) {
				if !refreshed && h.refresh != nil {
					return true, nil
				}
				return false, refuse(ReasonDigestNotListed)
			}

			// The request has passed 1 to 6: its sender's region was heard from,
			// and holds what the request lists.
			h.keyring.heardRequest(regionOf(evidence.Zone), req.have, exportNow)

			// 7.
			var outgoing []epochHandle
			unknown, denied, news := 0, 0, 0
			for _, epoch := range h.keyring.exportable(exportNow) {
				rule, implemented := h.rules(epoch.record.Rule)
				if !implemented {
					unknown++
					continue
				}
				if rule.Allow(evidence, list) != nil {
					denied++
					continue
				}
				outgoing = append(outgoing, epoch)
				if _, has := slices.BinarySearchFunc(req.have, epoch.record.EpochID, compareIDs); !has {
					news++
				}
			}
			if len(outgoing) == 0 && denied > 0 {
				return false, refuse(ReasonRuleDenied)
			}
			if len(outgoing) == 0 && unknown > 0 {
				return false, refuse(ReasonRuleUnknown)
			}
			if news == 0 {
				return false, ErrNothingNew
			}
			info, err = responseInfo(req.hash, h.identity.binding)
			if err != nil {
				return false, refuseOwn(ReasonSealFailed, err)
			}
			plaintext, err = encodeBundle(outgoing, list.document, listBundle)
			if err != nil {
				return false, refuseOwn(ReasonSealFailed, err)
			}
			return false, nil
		}()
		if needRefresh {
			h.refresh(ctx)
			continue
		}
		if stepErr != nil {
			return nil, evidence, stepErr
		}
		break
	}

	// Every check has passed. Seal the bundle to the requester's hand-off
	// key outside the custody lock, bound to this request and this responder
	// through info, with empty additional data. sealBundle clears plaintext
	// before it returns.
	enc, ciphertext, err := sealBundle(req.kemPublic, info, plaintext)
	if err != nil {
		return nil, evidence, refuse(ReasonSealFailed)
	}
	signed, err := responseSignatureInput(req.hash, exportTime.Unix(), enc, ciphertext)
	if err != nil {
		return nil, evidence, refuseOwn(ReasonSealFailed, err)
	}
	response, err = json.Marshal(responseWire{
		V:          1,
		RequestID:  req.id,
		CreatedAt:  exportTime.Unix(),
		Card:       wireCard(h.identity.Card(ownToken)),
		Enc:        enc,
		Ciphertext: ciphertext,
		Sig:        ed25519.Sign(h.identity.secret().signKey, signed),
	})
	if err != nil {
		return nil, evidence, fmt.Errorf("custody: encode the response: %w", err)
	}
	if len(response) > maxResponseBytes {
		return nil, evidence, errors.New("custody: the response would be over its size limit")
	}

	answered = true
	h.mu.Lock()
	h.answered[req.id] = answeredRequest{done: true, answeredAt: exportTime, freshUntil: req.createdAt + requestFreshnessSeconds}
	h.mu.Unlock()
	return response, evidence, nil
}

// sealBundle seals plaintext to recipientKey with info and empty additional
// data, and clears plaintext before it returns, on success and on every
// failure.
func sealBundle(recipientKey hpke.PublicKey, info, plaintext []byte) (enc, ciphertext []byte, err error) {
	defer clear(plaintext)
	if recipientKey == nil {
		return nil, nil, errors.New("custody: missing recipient hand-off key")
	}
	enc, sender, err := hpke.NewSender(recipientKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, err
	}
	ciphertext, err = sender.Seal(nil, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return enc, ciphertext, nil
}

// openBundle opens ciphertext under recipientKey with enc, info and empty
// additional data, hands the plaintext to use, and clears the plaintext
// before it returns, whatever use returned.
func openBundle(recipientKey hpke.PrivateKey, enc, info, ciphertext []byte, use func(plaintext []byte) error) error {
	if recipientKey == nil {
		return refuse(ReasonOpenFailed)
	}
	recipient, err := hpke.NewRecipient(enc, recipientKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return refuse(ReasonOpenFailed)
	}
	plaintext, err := recipient.Open(nil, ciphertext)
	if err != nil {
		return refuse(ReasonOpenFailed)
	}
	defer clear(plaintext)
	return use(plaintext)
}

// compareIDs orders epoch ids by their bytes, which is the order of their
// hex.
func compareIDs(a, b EpochID) int {
	return bytes.Compare(a[:], b[:])
}

// reserve marks a request id as being answered. It refuses an id this
// holder has answered or is answering (replayed), and any id while the
// table of remembered ids is full (busy).
func (h *Handoff) reserve(id RequestID, now time.Time) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for known, entry := range h.answered {
		if entry.done && now.Unix() > entry.freshUntil {
			delete(h.answered, known)
		}
	}
	if _, seen := h.answered[id]; seen {
		return refuse(ReasonReplayed)
	}
	if len(h.answered) >= maxAnsweredRequests {
		return refuse(ReasonBusy)
	}
	h.answered[id] = answeredRequest{}
	return nil
}

// release forgets a reservation whose request was not answered, so that the
// same request can be answered later, for instance once a newer list names
// its sender or this holder has a new epoch for it.
func (h *Handoff) release(id RequestID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if entry, ok := h.answered[id]; ok && !entry.done {
		delete(h.answered, id)
	}
}

// incomingResponse is a decoded response whose form has been checked.
type incomingResponse struct {
	id         RequestID
	createdAt  int64
	card       PeerCard
	enc        []byte
	ciphertext []byte
	sig        []byte
}

// decodeResponse parses a response strictly and checks the form of its
// fields.
func decodeResponse(message []byte) (*incomingResponse, error) {
	var wire responseWire
	if err := decodeStrict(message, maxResponseBytes, &wire); err != nil {
		return nil, err
	}
	if wire.V != 1 {
		return nil, errors.New("custody: response: unknown version")
	}
	card, _, err := wire.Card.card()
	if err != nil {
		return nil, err
	}
	if len(wire.Sig) != ed25519.SignatureSize {
		return nil, errors.New("custody: response: the signature is not 64 bytes")
	}
	return &incomingResponse{
		id:         wire.RequestID,
		createdAt:  wire.CreatedAt,
		card:       card,
		enc:        wire.Enc,
		ciphertext: wire.Ciphertext,
		sig:        wire.Sig,
	}, nil
}

// Accept is the requester's side of a hand-off. It is one step that either
// completes or changes nothing, checked in the design's order:
//
//  1. The response is at most 1 MiB, parses strictly, and names a request
//     this instance published in the last ten minutes. Everything below is
//     checked against the hash of that request as it was stored when the
//     request was built.
//  2. The responder's token verifies for the peer audience and its nonce
//     equals the binding computed from the responder's card.
//  3. This instance has an accepted, unexpired list and the responder's
//     image digest is in it.
//  4. The signature verifies under the responder's identity key.
//  5. The ciphertext opens under this instance's hand-off key with the info
//     of that request and that responder.
//  6. The bundle parses strictly and its list verifies. A list newer than
//     this instance's must be accepted under the acceptance rules; one with
//     the same issued_at must have the same bytes; an older one is ignored.
//  7. Only now are the epochs merged.
//
// Nothing of the plaintext is read before step 5 has passed. A refusal is a
// *Refusal and merges nothing. After a merge, this instance's list is never
// older than the list the sender exported under.
func (h *Handoff) Accept(ctx context.Context, response []byte) (MergeResult, error) {
	var none MergeResult

	// 1.
	resp, err := decodeResponse(response)
	if errors.Is(err, errTooLarge) {
		return none, refuse(ReasonTooLarge)
	}
	if err != nil {
		return none, refuseOwn(ReasonMalformed, err)
	}
	now := h.now()
	h.mu.Lock()
	published, ours := h.outstanding[resp.id]
	h.mu.Unlock()
	if !ours {
		return none, refuse(ReasonNotOurs)
	}
	if now.Sub(published.publishedAt) > requestMemory {
		return none, refuse(ReasonStale)
	}

	// 2.
	evidence, err := h.tokens.VerifyToken(ctx, resp.card.Token, AudiencePeer)
	if err != nil {
		return none, refuseForeign(ReasonTokenInvalid, err)
	}
	if err := checkEvidence(evidence, now); err != nil {
		return none, refuseOwn(ReasonTokenInvalid, err)
	}
	binding, err := cardBinding(resp.card.BootID, resp.card.SignPub, resp.card.KEMPub)
	if err != nil {
		return none, refuseOwn(ReasonMalformed, err)
	}
	if subtle.ConstantTimeCompare(evidence.Nonce[:], binding[:]) != 1 {
		return none, refuse(ReasonBindingMismatch)
	}

	// 3.
	list, _, err := h.lists.Accepted()
	if err != nil {
		return none, err
	}
	if !list.Contains(evidence.ImageDigest) {
		return none, refuse(ReasonDigestNotListed)
	}

	// 4.
	signed, err := responseSignatureInput(published.hash, resp.createdAt, resp.enc, resp.ciphertext)
	if err != nil {
		return none, refuseOwn(ReasonMalformed, err)
	}
	if !ed25519.Verify(resp.card.SignPub, signed, resp.sig) {
		return none, refuse(ReasonSignatureInvalid)
	}

	// 5. Open the ciphertext and decode the bundle strictly; openBundle
	// clears the plaintext before it returns.
	info, err := responseInfo(published.hash, binding)
	if err != nil {
		return none, refuseOwn(ReasonMalformed, err)
	}
	var incoming *incomingBundle
	if err := openBundle(h.identity.secret().kemKey, resp.enc, info, resp.ciphertext, func(plaintext []byte) error {
		var wire bundleWire
		var decodeErr error
		incoming, decodeErr = decodeBundle(plaintext, &wire)
		if decodeErr != nil {
			return refuseOwn(ReasonBundleMalformed, decodeErr)
		}
		return nil
	}); err != nil {
		return none, err
	}
	var imported map[EpochID]struct{}
	defer func() {
		for _, epoch := range incoming.epochs {
			if _, kept := imported[epoch.record.EpochID]; !kept {
				epoch.seed.destroy()
			}
		}
	}()

	// 6. Verify and parse the bundled list outside the custody lock.
	verified, listErr := h.lists.verifyList(ctx, incoming.listDocument, incoming.listBundle)
	if listErr != nil {
		return none, refuseForeign(ReasonListUnverified, listErr)
	}

	// Commit in one step under the custody lock at one reading of the clock:
	// re-check the sender against the accepted list, judge and adopt the
	// bundled list if newer, and merge the epochs. If the list check or
	// adoption refuses, nothing changes.
	// Lock order: custody lock first, then the keyring's lock (inside merge).
	var (
		verdict listVerdict
		outcome importOutcome
	)
	if err := func() error {
		h.lists.lockCustody()
		defer h.lists.unlockCustody()
		commitNow := h.now().Unix()
		current, err := h.lists.acceptedLocked(commitNow)
		if err != nil {
			return err
		}
		if !current.Contains(evidence.ImageDigest) {
			return refuse(ReasonDigestNotListed)
		}
		var commitListErr error
		verdict, commitListErr = h.lists.commitListLocked(verified, commitNow)
		switch verdict.relation {
		case listOlder, listSame:
			// This instance keeps its own list.
		case listConflicting:
			return refuse(ReasonListConflict)
		case listFirst, listNewer:
			if !verdict.adopted {
				return refuseForeign(ReasonListNotAdopted, commitListErr)
			}
		}

		// 7. The sender holds every epoch of its bundle: its region is recorded
		// for each one this instance holds afterwards.
		outcome = h.keyring.merge(incoming.epochs, regionOf(evidence.Zone), commitNow)
		return nil
	}(); err != nil {
		return none, err
	}

	imported = make(map[EpochID]struct{}, len(outcome.added))
	for _, id := range outcome.added {
		imported[id] = struct{}{}
	}
	return MergeResult{
		From:        evidence,
		NewEpochs:   outcome.added,
		Skipped:     outcome.skipped,
		Refused:     outcome.refused,
		Total:       outcome.total,
		ListAdopted: verdict.adopted,
	}, nil
}

// Forget drops what the hand-off remembers from before olderThan: requests
// this instance published, and request ids this holder answered. An answered
// id is kept for as long as its request could still pass the freshness rule,
// whatever olderThan says.
func (h *Handoff) Forget(olderThan time.Time) {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, request := range h.outstanding {
		if request.publishedAt.Before(olderThan) {
			delete(h.outstanding, id)
		}
	}
	for id, entry := range h.answered {
		if entry.done && entry.answeredAt.Before(olderThan) && now.Unix() > entry.freshUntil {
			delete(h.answered, id)
		}
	}
}
