package custody

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func (d *duo) answer(request []byte) ([]byte, PeerEvidence, error) {
	return d.holder.handoff.Answer(context.Background(), request, d.holder.token())
}

// refusedAnswer checks that the holder refuses a request with one reason,
// writes nothing and learns nothing from it.
func (d *duo) refusedAnswer(t *testing.T, name string, request []byte, reason string) {
	t.Helper()
	before := takeSnapshot(d.holder)
	response, _, err := d.answer(request)
	if response != nil || RefusalReason(err) != reason {
		t.Fatalf("%s: response=%v err=%v, want a refusal with %s", name, response != nil, err, reason)
	}
	if after := takeSnapshot(d.holder); !after.equal(before) {
		t.Fatalf("%s: a refused request changed the holder: %+v, was %+v", name, after, before)
	}
}

func TestHandoffPassesAnEpochFromHolderToRequester(t *testing.T) {
	d := newDuo(t)
	request, id := d.requester.mustRequest()
	response, to, err := d.answer(request)
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	if to.ImageDigest != d.requester.digest || to.Zone != d.requester.zone || to.InstanceID != "vm-r" || to.Nonce != d.requester.identity.Binding() {
		t.Fatalf("the requester's evidence: %+v", to)
	}
	var wire responseWire
	if err := decodeStrict(response, maxResponseBytes, &wire); err != nil {
		t.Fatalf("the response does not parse strictly: %v", err)
	}
	if wire.V != 1 || wire.RequestID != id || wire.CreatedAt != d.fleet.clock.Unix() || wire.Card.BootID != d.holder.identity.BootID() {
		t.Fatalf("response fields: %+v", wire)
	}
	// Nothing of the seed is readable in the response.
	seed := d.holder.keyring.epochs[d.epoch.EpochID].seed.box().material[:]
	assertNoLeak(t, "the response", string(response), bytes.Clone(seed))
	assertNoLeak(t, "the ciphertext", string(wire.Ciphertext), bytes.Clone(seed))

	result := d.requester.mustMerge(response)
	if !slices.Equal(result.NewEpochs, ids(d.epoch.EpochID)) || result.Total != 1 || result.ListAdopted ||
		len(result.Refused) != 0 || len(result.Skipped) != 0 || result.From.ImageDigest != d.holder.digest {
		t.Fatalf("merge result: %+v", result)
	}
	// Both now hold the same epoch with the same keys.
	theirs, ours := d.holder.keyring.epochs[d.epoch.EpochID], d.requester.keyring.epochs[d.epoch.EpochID]
	if ours == nil || ours.record != theirs.record || !ours.seed.equal(theirs.seed) {
		t.Fatalf("the requester does not hold the holder's epoch")
	}
	a, b := fingerprints(t, theirs.keys), fingerprints(t, ours.keys)
	for name := range a {
		if a[name] != b[name] {
			t.Fatalf("the requester derived another %s key", name)
		}
	}
	wrapped, err := d.holder.keyring.WrapDEK(d.epoch.EpochID, lastingPermit, make([]byte, dekSize), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.requester.keyring.UnwrapDEK(d.epoch.EpochID, lastingPermit, wrapped, []byte("aad")); err != nil {
		t.Fatalf("the requester cannot open what the holder wrapped: %v", err)
	}
}

func TestAnswerSizeLimit(t *testing.T) {
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	atLimit := append(bytes.Clone(request), bytes.Repeat([]byte(" "), maxRequestBytes-len(request))...)
	d.refusedAnswer(t, "one byte over 256 KiB", append(bytes.Clone(atLimit), ' '), ReasonTooLarge)
	if _, _, err := d.answer(atLimit); err != nil {
		t.Fatalf("a request of exactly 256 KiB was refused: %v", err)
	}
}

func TestAnswerRefusesAMalformedRequest(t *testing.T) {
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	other, _ := d.requester.mustRequest()
	var otherWire requestWire
	if err := json.Unmarshal(other, &otherWire); err != nil {
		t.Fatal(err)
	}
	have := func(list ...EpochID) func(*requestWire) {
		return func(w *requestWire) { w.Have = list }
	}
	tooMany := make([]EpochID, maxEpochs+1)
	for i := range tooMany {
		tooMany[i] = EpochID{byte(i >> 8), byte(i)}
	}
	reworked := map[string]func(*requestWire){
		"version 2":                func(w *requestWire) { w.V = 2 },
		"version 0":                func(w *requestWire) { w.V = 0 },
		"an identity key of 31":    func(w *requestWire) { w.Card.SignPub = w.Card.SignPub[:31] },
		"a hand-off key too short": func(w *requestWire) { w.Card.KEMPub = w.Card.KEMPub[:len(w.Card.KEMPub)-1] },
		"an X25519 hand-off key":   func(w *requestWire) { w.Card.KEMPub = w.Card.KEMPub[len(w.Card.KEMPub)-32:] },
		"no list document":         func(w *requestWire) { w.List.Document = nil },
		"no list bundle":           func(w *requestWire) { w.List.Bundle = nil },
		"have out of order":        have(EpochID{2}, EpochID{1}),
		"have with a repeat":       have(EpochID{1}, EpochID{1}),
		"have with 257 ids":        have(tooMany...),
	}
	// A card whose keys have the wrong form is refused for its form, also
	// when nothing else is wrong with the request: the token is bound to
	// exactly that card and the request is signed over it. These come first:
	// they break this one rule only.
	attested := func(signPub, kemPub []byte) []byte {
		t.Helper()
		binding, err := cardBinding(d.requester.identity.BootID(), signPub, kemPub)
		if err != nil {
			t.Fatal(err)
		}
		return reworkRequest(t, d.requester, request, true, func(w *requestWire) {
			w.Card.SignPub, w.Card.KEMPub = b64(signPub), b64(kemPub)
			w.Card.Token = d.fleet.launcher.mint(AudiencePeer, d.requester.digest, d.requester.zone, "vm-r", binding)
		})
	}
	ownSign, ownKEM := d.requester.identity.signPub, d.requester.identity.kemPub
	d.refusedAnswer(t, "an attested identity key of 31 bytes", attested(ownSign[:31], ownKEM), ReasonMalformed)
	d.refusedAnswer(t, "an attested hand-off key that is too short", attested(ownSign, ownKEM[:len(ownKEM)-1]), ReasonMalformed)

	for name, change := range reworked {
		d.refusedAnswer(t, name, reworkRequest(t, d.requester, request, true, change), ReasonMalformed)
	}
	d.refusedAnswer(t, "a signature of 63 bytes", reworkRequest(t, d.requester, request, false, func(w *requestWire) { w.Sig = w.Sig[:63] }), ReasonMalformed)
	d.refusedAnswer(t, "a signature of 65 bytes", reworkRequest(t, d.requester, request, false, func(w *requestWire) { w.Sig = append(w.Sig, 0) }), ReasonMalformed)

	// A full have list is well-formed.
	full := reworkRequest(t, d.requester, request, true, have(tooMany[:maxEpochs]...))
	if _, _, err := d.answer(full); err != nil {
		t.Fatalf("a request with 256 ids in have was refused: %v", err)
	}

	text := map[string][]byte{
		"not JSON":             []byte("{"),
		"empty":                nil,
		"an unknown field":     replaceOnce(t, other, `{"v":1,`, `{"v":1,"extra":1,`),
		"a duplicate key":      replaceOnce(t, other, `{"v":1,`, `{"v":1,"v":1,`),
		"a key in upper case":  replaceOnce(t, other, `"have":`, `"Have":`),
		"data after it":        append(bytes.Clone(other), '1'),
		"a token with a space": replaceOnce(t, other, `"token":"`, `"token":" `),
		"an id in upper case":  replaceOnce(t, other, otherWire.RequestID.String(), strings.ToUpper(otherWire.RequestID.String())),
		"no v":                 replaceOnce(t, other, `{"v":1,`, `{`),
		"no have":              replaceOnce(t, other, `"have":[],`, ``),
		"have as null":         replaceOnce(t, other, `"have":[]`, `"have":null`),
		"have with a short id": replaceOnce(t, other, `"have":[]`, `"have":["00"]`),
		"have with an upper id": replaceOnce(t, other, `"have":[]`,
			`"have":["`+strings.ToUpper(d.epoch.EpochID.String())+`"]`),
		"no card": func() []byte {
			start, end := bytes.Index(other, []byte(`"card":{`)), bytes.Index(other, []byte(`"have":`))
			return append(bytes.Clone(other[:start]), other[end:]...)
		}(),
		"no token": cutBetween(t, other, `,"token":"`, `"}`),
		"no list": func() []byte {
			return append(bytes.Clone(other[:bytes.Index(other, []byte(`"list":{`))]), other[bytes.Index(other, []byte(`"sig":`)):]...)
		}(),
		"no signature":  func() []byte { return append(bytes.Clone(other[:bytes.Index(other, []byte(`,"sig":`))]), '}') }(),
		"no request id": replaceOnce(t, other, `"request_id":"`+otherWire.RequestID.String()+`",`, ``),
		"no created_at": replaceOnce(t, other, `"created_at":`+jsonNumber(otherWire.CreatedAt)+`,`, ``),
	}
	for name, message := range text {
		d.refusedAnswer(t, name, message, ReasonMalformed)
	}
	// The untouched request is still answered: none of the refusals above
	// used up its id.
	if _, _, err := d.answer(other); err != nil {
		t.Fatalf("the well-formed request was refused: %v", err)
	}
}

// changedToken changes one character of a token to another character a
// token may hold.
func changedToken(token []byte) []byte {
	changed := bytes.Clone(token)
	middle := len(changed) / 2
	if changed[middle] == 'A' {
		changed[middle] = 'B'
	} else {
		changed[middle] = 'A'
	}
	return changed
}

func jsonNumber(n int64) string {
	out, _ := json.Marshal(n)
	return string(out)
}

// cutBetween removes what lies between the start of from and the start of the
// next to after it.
func cutBetween(t *testing.T, message []byte, from, to string) []byte {
	t.Helper()
	start := bytes.Index(message, []byte(from))
	if start < 0 {
		t.Fatalf("cutBetween: %q not found", from)
	}
	end := bytes.Index(message[start+len(from):], []byte(to))
	if end < 0 {
		t.Fatalf("cutBetween: %q not found", to)
	}
	return append(bytes.Clone(message[:start]), message[start+len(from)+end:]...)
}

func TestAnswerRefusesItsOwnRequest(t *testing.T) {
	d := newDuo(t)
	request, _ := d.holder.mustRequest()
	d.refusedAnswer(t, "the holder's own request", request, ReasonOwnRequest)
}

func TestAnswerRefusesARequestItHasAnswered(t *testing.T) {
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	if _, _, err := d.answer(request); err != nil {
		t.Fatalf("Answer: %v", err)
	}
	d.refusedAnswer(t, "the same request again", request, ReasonReplayed)

	// The id is remembered for as long as the request could pass the
	// freshness rule, whatever Forget is told.
	d.fleet.clock.Advance(10 * minute)
	d.holder.handoff.Forget(d.fleet.clock.Now().Add(time.Hour))
	d.refusedAnswer(t, "the same request at the end of its freshness", request, ReasonReplayed)
	d.fleet.clock.Advance(time.Second)
	d.holder.handoff.Forget(d.fleet.clock.Now().Add(time.Hour))
	d.refusedAnswer(t, "the same request once it is stale", request, ReasonStale)
	d.holder.handoff.mu.Lock()
	remembered := len(d.holder.handoff.answered)
	d.holder.handoff.mu.Unlock()
	if remembered != 0 {
		t.Fatalf("%d answered ids are remembered after they went stale", remembered)
	}
}

func TestARefusedRequestCanBeAnsweredLater(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("h"))
	holder := fleet.startWith("h", testDigest("h"), "us-central1-a", document, bundle)
	holder.mustCreate()
	// The requester runs under a list the holder cannot accept yet: the
	// check is unavailable at the holder for a moment.
	fleet.clock.Advance(minute)
	newer, newerBundle := fleet.publish(testDigest("h"), testDigest("r"))
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", newer, newerBundle)
	request, _ := requester.mustRequest()

	fleet.signer.setDown(true)
	if _, _, err := holder.handoff.Answer(context.Background(), request, holder.token()); RefusalReason(err) != ReasonDigestNotListed {
		t.Fatalf("with the requester's list unverifiable: err = %v, want digest_not_listed", err)
	}
	fleet.signer.setDown(false)
	if _, _, err := holder.handoff.Answer(context.Background(), request, holder.token()); err != nil {
		t.Fatalf("the same request once its list verifies: %v", err)
	}
}

func TestAnswerRemembersABoundedNumberOfRequests(t *testing.T) {
	d := newDuo(t)
	now := d.fleet.clock.Now()
	d.holder.handoff.mu.Lock()
	for i := range maxAnsweredRequests {
		id := RequestID{byte(i >> 8), byte(i), 0xff}
		d.holder.handoff.answered[id] = answeredRequest{done: true, answeredAt: now, freshUntil: now.Unix() + requestFreshnessSeconds}
	}
	d.holder.handoff.mu.Unlock()
	request, _ := d.requester.mustRequest()
	d.refusedAnswer(t, "with 4096 ids remembered", request, ReasonBusy)

	// Once those requests are stale, their ids are forgotten and there is
	// room again.
	d.fleet.clock.Advance(10*minute + time.Second)
	fresh, _ := d.requester.mustRequest()
	if _, _, err := d.answer(fresh); err != nil {
		t.Fatalf("Answer after the remembered ids went stale: %v", err)
	}
	d.holder.handoff.mu.Lock()
	remembered := len(d.holder.handoff.answered)
	d.holder.handoff.mu.Unlock()
	if remembered != 1 {
		t.Fatalf("%d ids are remembered, want 1", remembered)
	}
}

func TestAnswerRefusesAStaleRequest(t *testing.T) {
	d := newDuo(t)
	now := d.fleet.clock.Unix()
	at := func(createdAt int64) []byte {
		request, _ := d.requester.mustRequest()
		return reworkRequest(t, d.requester, request, true, func(w *requestWire) { w.CreatedAt = createdAt })
	}
	d.refusedAnswer(t, "made 10 minutes and a second ago", at(now-requestFreshnessSeconds-1), ReasonStale)
	d.refusedAnswer(t, "made 10 minutes and a second ahead", at(now+requestFreshnessSeconds+1), ReasonStale)
	for _, createdAt := range []int64{now - requestFreshnessSeconds, now + requestFreshnessSeconds} {
		if _, _, err := d.answer(at(createdAt)); err != nil {
			t.Fatalf("a request made %d s from now was refused: %v", createdAt-now, err)
		}
	}
}

func TestAnswerRefusesATokenThatDoesNotVerify(t *testing.T) {
	d := newDuo(t)
	binding := d.requester.identity.Binding()
	launcher := d.fleet.launcher
	withToken := func(token []byte) []byte {
		request, _, err := d.requester.handoff.BuildRequest(token)
		if err != nil {
			t.Fatalf("BuildRequest: %v", err)
		}
		return request
	}
	changed := changedToken(d.requester.token())
	otherLauncher := &testLauncher{clock: d.fleet.clock, secret: []byte("another launcher")}
	old := launcher.mint(AudiencePeer, d.requester.digest, d.requester.zone, "vm-r", binding)

	cases := map[string][]byte{
		"a token for the sealing-key audience": launcher.mint(AudienceSealingKey, d.requester.digest, d.requester.zone, "vm-r", binding),
		"a token for the public audience":      launcher.mint("quill-cloud", d.requester.digest, d.requester.zone, "vm-r", binding),
		"a token with a changed byte":          changed,
		"a token from another issuer":          otherLauncher.mint(AudiencePeer, d.requester.digest, d.requester.zone, "vm-r", binding),
		"text that is no token":                []byte("not.a.token"),
	}
	for name, token := range cases {
		d.refusedAnswer(t, name, withToken(token), ReasonTokenInvalid)
	}
	d.fleet.clock.Advance(hour)
	d.refusedAnswer(t, "an expired token", withToken(old), ReasonTokenInvalid)
	if _, _, err := d.answer(withToken(d.requester.token())); err != nil {
		t.Fatalf("a request with a good token was refused: %v", err)
	}
}

// withTokens swaps the holder's token verifier.
func (d *duo) withTokens(tokens TokenVerifier) {
	d.holder.handoff.tokens = tokens
}

func TestAnswerChecksTheEvidenceItIsGiven(t *testing.T) {
	d := newDuo(t)
	good, err := d.fleet.launcher.VerifyToken(context.Background(), d.requester.token(), AudiencePeer)
	if err != nil {
		t.Fatal(err)
	}
	request := func() []byte { r, _ := d.requester.mustRequest(); return r }

	// A verifier that reports an error is believed, whatever else it
	// returns.
	d.withTokens(stubTokens{evidence: good, err: errors.New("stub: refused")})
	d.refusedAnswer(t, "a verifier error with usable evidence", request(), ReasonTokenInvalid)

	illFormed := good
	illFormed.ImageDigest = "sha256:abc"
	d.withTokens(stubTokens{evidence: illFormed})
	d.refusedAnswer(t, "evidence with an ill-formed digest", request(), ReasonTokenInvalid)

	expired := good
	expired.ExpiresAt = d.fleet.clock.Now()
	d.withTokens(stubTokens{evidence: expired})
	d.refusedAnswer(t, "evidence that has expired", request(), ReasonTokenInvalid)

	lastSecond := good
	lastSecond.ExpiresAt = d.fleet.clock.Now().Add(time.Second)
	d.withTokens(stubTokens{evidence: lastSecond})
	if _, _, err := d.answer(request()); err != nil {
		t.Fatalf("evidence that expires in a second was refused: %v", err)
	}

	// The verifier's own words stay out of the refusal's text.
	d.withTokens(stubTokens{evidence: good, err: errors.New("stub: the text of a verifier")})
	_, _, err = d.answer(request())
	if err == nil || err.Error() != "custody: refused: token_invalid" {
		t.Fatalf("the refusal's text is %q", err)
	}
}

func TestAnswerRefusesACardTheTokenIsNotBoundTo(t *testing.T) {
	d := newDuo(t)
	third := d.fleet.startWith("third", testDigest("r"), "asia-northeast1-c", d.document, d.bundle)
	request := func() []byte { r, _ := d.requester.mustRequest(); return r }

	cases := map[string]func(*requestWire){
		// The seed would be sealed to another instance's hand-off key.
		"another hand-off key": func(w *requestWire) { w.Card.KEMPub = third.identity.kemPub },
		"another identity key": func(w *requestWire) { w.Card.SignPub = b64(third.identity.signPub) },
		"another boot id":      func(w *requestWire) { w.Card.BootID = third.identity.BootID() },
		// A valid token of a listed image, minted for another card.
		"another instance's token": func(w *requestWire) { w.Card.Token = third.token() },
	}
	for name, change := range cases {
		// Signed again by the party that changed it, with its own key where
		// it changed the identity key: only the binding is left to refuse it.
		signer := d.requester
		if name == "another identity key" {
			signer = third
		}
		d.refusedAnswer(t, name, reworkRequest(t, signer, request(), true, change), ReasonBindingMismatch)
	}

	// A party outside any enclave makes keys of its own and borrows the
	// token of a listed instance, which anyone who can read the drop has.
	// Everything about its request is in order but the token's binding.
	outsider, err := NewIdentity(newTestRand("outsider"))
	if err != nil {
		t.Fatal(err)
	}
	borrowed := reworkRequest(t, &testInstance{identity: outsider}, request(), true, func(w *requestWire) {
		w.Card = wireCard(outsider.Card(d.requester.token()))
	})
	d.refusedAnswer(t, "keys of its own with a borrowed token", borrowed, ReasonBindingMismatch)
}

func TestAnswerRefusesARequestWhoseSignatureDoesNotCoverIt(t *testing.T) {
	d := newDuo(t)
	d.fleet.clock.Advance(minute)
	otherList, otherBundle := d.fleet.publish(testDigest("h"), testDigest("r"), testDigest("x"))
	request := func() []byte { r, _ := d.requester.mustRequest(); return r }

	cases := map[string]func(*requestWire){
		"a changed signature":  func(w *requestWire) { w.Sig[0] ^= 1 },
		"a changed request id": func(w *requestWire) { w.RequestID[0] ^= 1 },
		"a changed created_at": func(w *requestWire) { w.CreatedAt++ },
		// have is a signed statement of what the requester holds.
		"an id added to have":   func(w *requestWire) { w.Have = ids(d.epoch.EpochID) },
		"another id in have":    func(w *requestWire) { w.Have = ids(EpochID{9}) },
		"a changed list":        func(w *requestWire) { w.List.Document, w.List.Bundle = otherList, otherBundle },
		"a changed list bundle": func(w *requestWire) { w.List.Bundle = append(bytes.Clone(w.List.Bundle), ' ') },
	}
	for name, change := range cases {
		d.refusedAnswer(t, name, reworkRequest(t, d.requester, request(), false, change), ReasonSignatureInvalid)
	}
	// A request signed with another key than the card names.
	third := d.fleet.startWith("third", testDigest("r"), "asia-northeast1-c", d.document, d.bundle)
	d.refusedAnswer(t, "signed with another key", reworkRequest(t, third, request(), true, func(*requestWire) {}), ReasonSignatureInvalid)
	// Removing an id from have breaks the signature too.
	result := d.requester.take(d.holder)
	if len(result.NewEpochs) != 1 {
		t.Fatalf("setup: %+v", result)
	}
	d.refusedAnswer(t, "an id removed from have", reworkRequest(t, d.requester, request(), false, func(w *requestWire) { w.Have = []EpochID{} }), ReasonSignatureInvalid)
}

func TestAnswerOffersTheRequestsListAndDecidesByItsOwn(t *testing.T) {
	// A holder learns the list that names a new image from that image's own
	// request.
	fleet := newTestFleet(t)
	first, firstBundle := fleet.publish(testDigest("h"))
	holder := fleet.startWith("h", testDigest("h"), "us-central1-a", first, firstBundle)
	epoch := holder.mustCreate()
	fleet.clock.Advance(minute)
	second, secondBundle := fleet.publish(testDigest("h"), testDigest("r"))
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", second, secondBundle)

	result := requester.take(holder)
	if !slices.Equal(result.NewEpochs, ids(epoch.EpochID)) {
		t.Fatalf("merge result: %+v", result)
	}
	if list, _, _ := holder.lists.Accepted(); !bytes.Equal(list.Document(), second) {
		t.Fatalf("the holder did not accept the list its requester carried")
	}
	if holder.refreshes != 0 {
		t.Fatalf("the list was fetched once more although the request carried it")
	}

	// A request whose list the holder does not accept is still answered when
	// the holder's own list names the requester.
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	unsigned := reworkRequest(t, d.requester, request, true, func(w *requestWire) {
		w.List.Bundle = d.fleet.signer.sign("aws", w.List.Document, d.fleet.clock.Unix())
	})
	if _, _, err := d.answer(unsigned); err != nil {
		t.Fatalf("a request with a list that does not verify, from a listed image: %v", err)
	}
}

func TestAnswerNeedsAnAcceptedUnexpiredList(t *testing.T) {
	// A holder that has accepted no list, asked by an image whose list does
	// not name the holder.
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("r"))
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", document, bundle)
	holder := fleet.start("h", testDigest("h"), "us-central1-a")
	request, _ := requester.mustRequest()
	if _, _, err := holder.handoff.Answer(context.Background(), request, holder.token()); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("a holder without a list: err = %v, want no_accepted_list", err)
	}

	// A holder whose accepted list has expired hands out nothing, although
	// the requester's older list is still valid and names both.
	fleet = newTestFleet(t)
	now := fleet.clock.Unix()
	holderOnly, holderOnlyBundle := fleet.publishAt(now-20, testDigest("h"))
	older := listDocument(now-10, now-10+maxListLifetimeSeconds, testDigest("h"), testDigest("r"))
	olderBundle := fleet.signer.sign(gcpWorkflow, older, now-10)
	short := listDocument(now, now+3600, testDigest("h"), testDigest("r"))
	shortBundle := fleet.signer.sign(gcpWorkflow, short, now)
	holder = fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
	holder.mustCreate()
	holder.mustAccept(short, shortBundle)
	requester = fleet.startWith("r", testDigest("r"), "europe-west4-b", older, olderBundle)

	fleet.clock.Set(now + 3599)
	request, _ = requester.mustRequest()
	if _, _, err := holder.handoff.Answer(context.Background(), request, holder.token()); err != nil {
		t.Fatalf("one second before the holder's list expires: %v", err)
	}
	fleet.clock.Set(now + 3600)
	request, _ = requester.mustRequest()
	before := takeSnapshot(holder)
	response, _, err := holder.handoff.Answer(context.Background(), request, holder.token())
	if response != nil || RefusalReason(err) != ReasonListExpired {
		t.Fatalf("with an expired list: err = %v, want list_expired", err)
	}
	if after := takeSnapshot(holder); !after.equal(before) {
		t.Fatalf("a refused request changed the holder")
	}
	if len(holder.epochIDs()) != 1 {
		t.Fatalf("the holder must keep its epochs while its list is expired")
	}
}

func TestAnswerRefusesADigestThatIsNotInItsAcceptedList(t *testing.T) {
	t.Run("not listed anywhere", func(t *testing.T) {
		fleet := newTestFleet(t)
		document, bundle := fleet.publish(testDigest("h"))
		holder := fleet.startWith("h", testDigest("h"), "us-central1-a", document, bundle)
		holder.mustCreate()
		// The requester has a list of its own making: signed by another
		// workflow, naming it.
		requester := fleet.start("r", testDigest("r"), "europe-west4-b")
		own := listDocument(fleet.clock.Unix(), fleet.clock.Unix()+listLifetime, testDigest("h"), testDigest("r"))
		requester.lists.list, _ = ParseCustodyList(own)
		requester.lists.bundle = fleet.signer.sign("aws", own, fleet.clock.Unix())
		request, _ := requester.mustRequest()

		before := takeSnapshot(holder)
		response, to, err := holder.handoff.Answer(context.Background(), request, holder.token())
		if response != nil || RefusalReason(err) != ReasonDigestNotListed {
			t.Fatalf("err = %v, want digest_not_listed", err)
		}
		if to.ImageDigest != testDigest("r") {
			t.Fatalf("the refused requester's evidence should be returned for the log: %+v", to)
		}
		if after := takeSnapshot(holder); !after.equal(before) {
			t.Fatalf("a refused request changed the holder: its region must not count as heard")
		}
		if holder.refreshes != 1 {
			t.Fatalf("the list was fetched %d times more, want once", holder.refreshes)
		}
	})

	t.Run("only in an older list", func(t *testing.T) {
		fleet := newTestFleet(t)
		older, olderBundle := fleet.publish(testDigest("h"), testDigest("r"))
		requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", older, olderBundle)
		fleet.clock.Advance(minute)
		newer, newerBundle := fleet.publish(testDigest("h"))
		holder := fleet.startWith("h", testDigest("h"), "us-central1-a", newer, newerBundle)
		holder.mustCreate()
		request, _ := requester.mustRequest()
		if _, _, err := holder.handoff.Answer(context.Background(), request, holder.token()); RefusalReason(err) != ReasonDigestNotListed {
			t.Fatalf("err = %v, want digest_not_listed", err)
		}
		if list, _, _ := holder.lists.Accepted(); !bytes.Equal(list.Document(), newer) {
			t.Fatalf("the holder went back to the older list")
		}
	})

	t.Run("only in a list that cannot be accepted", func(t *testing.T) {
		for name, make := range map[string]func(fleet *testFleet) (document, bundle []byte){
			"dated ahead of the clock": func(fleet *testFleet) ([]byte, []byte) {
				// Still 301 seconds ahead when the holder sees it, two
				// seconds from now.
				return fleet.publishAt(fleet.clock.Unix()+2+clockSkewSeconds+1, testDigest("h"), testDigest("r"))
			},
			"dated ahead of its log time": func(fleet *testFleet) ([]byte, []byte) {
				document := listDocument(fleet.clock.Unix()+1, fleet.clock.Unix()+listLifetime, testDigest("h"), testDigest("r"))
				return document, fleet.signer.sign(gcpWorkflow, document, fleet.clock.Unix()-clockSkewSeconds)
			},
			"expired": func(fleet *testFleet) ([]byte, []byte) {
				document := listDocument(fleet.clock.Unix()+1, fleet.clock.Unix()+2, testDigest("h"), testDigest("r"))
				return document, fleet.signer.sign(gcpWorkflow, document, fleet.clock.Unix()+1)
			},
		} {
			fleet := newTestFleet(t)
			document, bundle := fleet.publish(testDigest("h"))
			holder := fleet.startWith("h", testDigest("h"), "us-central1-a", document, bundle)
			holder.mustCreate()
			requester := fleet.start("r", testDigest("r"), "europe-west4-b")
			unacceptable, unacceptableBundle := make(fleet)
			requester.lists.list, _ = ParseCustodyList(unacceptable)
			requester.lists.bundle = unacceptableBundle
			request, _, err := requester.handoff.BuildRequest(requester.token())
			if err != nil {
				t.Fatalf("%s: BuildRequest: %v", name, err)
			}
			fleet.clock.Advance(2 * time.Second)
			if _, _, err := holder.handoff.Answer(context.Background(), request, holder.token()); RefusalReason(err) != ReasonDigestNotListed {
				t.Fatalf("%s: err = %v, want digest_not_listed", name, err)
			}
			if list, _, _ := holder.lists.Accepted(); !bytes.Equal(list.Document(), document) {
				t.Fatalf("%s: the holder accepted the list", name)
			}
		}
	})
}

func TestAnswerFetchesTheListOnceMoreForAnUnknownDigest(t *testing.T) {
	fleet := newTestFleet(t)
	holderOnly, holderOnlyBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("h"))
	document, bundle := fleet.publish(testDigest("h"), testDigest("r"))
	holder := fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
	holder.mustCreate()
	holder.mustAccept(document, bundle)
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", document, bundle)
	// A known digest needs no fetch.
	requester.take(holder)
	if holder.refreshes != 0 {
		t.Fatalf("the list was fetched for a digest the holder knows")
	}

	// A new image appears whose own list the holder cannot check right now;
	// the fetch brings the list that names it.
	fleet.clock.Advance(minute)
	newer, newerBundle := fleet.publish(testDigest("h"), testDigest("r"), testDigest("n"))
	fresh := fleet.start("n", testDigest("n"), "asia-northeast1-c")
	fresh.lists.list, _ = ParseCustodyList(newer)
	fresh.lists.bundle = []byte("a bundle the holder cannot check")
	holder.refresh = func() { holder.mustAccept(newer, newerBundle) }
	request, _ := fresh.mustRequest()
	if _, _, err := holder.handoff.Answer(context.Background(), request, holder.token()); err != nil {
		t.Fatalf("Answer after the fetch: %v", err)
	}
	if holder.refreshes != 1 {
		t.Fatalf("the list was fetched %d times, want once", holder.refreshes)
	}

	// Without a fetch function the holder just refuses.
	bare, err := NewHandoff(HandoffOptions{
		Identity: holder.identity, Keyring: holder.keyring, Lists: holder.lists,
		Tokens: fleet.launcher, Now: fleet.clock.Now, Rand: newTestRand("bare"),
	})
	if err != nil {
		t.Fatal(err)
	}
	unknown := fleet.start("u", testDigest("u"), "asia-northeast1-c")
	unknown.lists.list, _ = ParseCustodyList(newer)
	unknown.lists.bundle = newerBundle
	request, _ = unknown.mustRequest()
	if _, _, err := bare.Answer(context.Background(), request, holder.token()); RefusalReason(err) != ReasonDigestNotListed {
		t.Fatalf("an unknown digest and no fetch function: err = %v, want digest_not_listed", err)
	}
}

// denyAll is a recipient rule that allows nobody.
type denyAll struct{}

func (denyAll) ID() string                             { return "test-deny" }
func (denyAll) Allow(PeerEvidence, *CustodyList) error { return errors.New("denied") }

// holdDirectly puts an epoch under any rule into a keyring.
func holdDirectly(t *testing.T, i *testInstance, record EpochRecord, seed []byte) {
	t.Helper()
	handle := handleFor(t, record, seed)
	keys, err := deriveEpochKeys(handle.seed, record)
	if err != nil {
		t.Fatal(err)
	}
	i.keyring.mu.Lock()
	i.keyring.epochs[record.EpochID] = &heldEpoch{record: record, seed: handle.seed, keys: keys, heldSince: record.CreatedAt, regions: map[string]struct{}{}}
	i.keyring.mu.Unlock()
}

func TestAnswerExportsAnEpochOnlyUnderItsRule(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("h"), testDigest("r"))
	holder := fleet.startWith("h", testDigest("h"), "us-central1-a", document, bundle)
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", document, bundle)
	answer := func() ([]byte, error) {
		request, _ := requester.mustRequest()
		response, _, err := holder.handoff.Answer(context.Background(), request, holder.token())
		return response, err
	}

	// An epoch bound to a rule this build does not implement stays behind.
	unknownRule := recordAt(fleet.clock.Unix(), 0x01)
	unknownRule.Rule = "release-list-v2"
	holdDirectly(t, holder, unknownRule, seedBytes(1))
	if response, err := answer(); response != nil || RefusalReason(err) != ReasonRuleUnknown {
		t.Fatalf("only an epoch under an unknown rule: err = %v, want rule_unknown", err)
	}

	// An epoch whose rule denies the recipient stays behind.
	denied := recordAt(fleet.clock.Unix(), 0x02)
	denied.Rule = "test-deny"
	holdDirectly(t, holder, denied, seedBytes(2))
	holder.handoff.rules = func(id string) (RecipientRule, bool) {
		if id == "test-deny" {
			return denyAll{}, true
		}
		return ruleByID(id)
	}
	if response, err := answer(); response != nil || RefusalReason(err) != ReasonRuleDenied {
		t.Fatalf("an epoch whose rule denies: err = %v, want rule_denied", err)
	}

	// With an epoch that may go out, the response carries that one alone.
	fleet.clock.Advance(time.Second)
	holderOnly, holderOnlyBundle := fleet.publish(testDigest("h"))
	holder.mustAccept(holderOnly, holderOnlyBundle)
	allowed := holder.mustCreate()
	fleet.clock.Advance(time.Second)
	bothDoc, bothBundle := fleet.publish(testDigest("h"), testDigest("r"))
	holder.mustAccept(bothDoc, bothBundle)
	response, err := answer()
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	result := requester.mustMerge(response)
	if !slices.Equal(result.NewEpochs, ids(allowed.EpochID)) || len(result.Skipped) != 0 || result.Total != 1 {
		t.Fatalf("the response carried more than the epoch that may go out: %+v", result)
	}
	if requester.keyring.Has(unknownRule.EpochID) || requester.keyring.Has(denied.EpochID) {
		t.Fatalf("an epoch left the holder outside its rule")
	}
}

func TestReleaseListRule(t *testing.T) {
	rule, ok := ruleByID(RuleReleaseListV1)
	if !ok || rule.ID() != RuleReleaseListV1 {
		t.Fatalf("release-list-v1 is not implemented")
	}
	for _, id := range []string{"", "release-list-v2", "RELEASE-LIST-V1", "test-deny"} {
		if _, ok := ruleByID(id); ok {
			t.Errorf("rule %q is implemented", id)
		}
	}
	list, err := ParseCustodyList(listDocument(1000, 2000, testDigest("a")))
	if err != nil {
		t.Fatal(err)
	}
	if err := rule.Allow(PeerEvidence{ImageDigest: testDigest("a")}, list); err != nil {
		t.Fatalf("a listed digest was denied: %v", err)
	}
	if err := rule.Allow(PeerEvidence{ImageDigest: testDigest("b")}, list); RefusalReason(err) != ReasonDigestNotListed {
		t.Fatalf("an unlisted digest: err = %v, want digest_not_listed", err)
	}
	if err := rule.Allow(PeerEvidence{ImageDigest: testDigest("a")}, nil); RefusalReason(err) != ReasonDigestNotListed {
		t.Fatalf("no list: err = %v, want digest_not_listed", err)
	}
}

func TestAnswerWritesNothingWhenThereIsNothingNew(t *testing.T) {
	d := newDuo(t)
	d.requester.take(d.holder)

	// The requester lists the holder's only epoch.
	request, _ := d.requester.mustRequest()
	response, to, err := d.answer(request)
	if response != nil || !errors.Is(err, ErrNothingNew) || RefusalReason(err) != "" {
		t.Fatalf("response=%v err=%v, want ErrNothingNew and no refusal", response != nil, err)
	}
	if to.ImageDigest != d.requester.digest {
		t.Fatalf("the requester's evidence was not returned: %+v", to)
	}
	// What the request says is recorded all the same.
	if _, known := d.holder.keyring.epochs[d.epoch.EpochID].regions["europe-west4"]; !known {
		t.Fatalf("the holder did not record that the requester's region holds the epoch")
	}
	if _, heard := d.holder.keyring.heard["europe-west4"]; !heard {
		t.Fatalf("the holder did not record that it heard from the requester's region")
	}
	// Its id was not used up: with a new epoch at the holder the same
	// request is answered.
	d.fleet.clock.Advance(time.Second)
	holderOnly, holderOnlyBundle := d.fleet.publish(testDigest("h"))
	d.holder.mustAccept(holderOnly, holderOnlyBundle)
	second := d.holder.mustCreate()
	d.fleet.clock.Advance(time.Second)
	bothDoc, bothBundle := d.fleet.publish(testDigest("h"), testDigest("r"))
	d.holder.mustAccept(bothDoc, bothBundle)
	response, _, err = d.answer(request)
	if err != nil {
		t.Fatalf("the same request once the holder has a new epoch: %v", err)
	}
	// The response carries every epoch the holder has, also the one the
	// requester listed.
	result := d.requester.mustMerge(response)
	if !slices.Equal(result.NewEpochs, ids(second.EpochID)) || result.Total != 2 {
		t.Fatalf("merge result: %+v", result)
	}

	// An instance that holds nothing has nothing new for anyone.
	empty := d.fleet.startWith("empty", testDigest("h"), "asia-northeast1-c", d.document, d.bundle)
	request, _ = d.requester.mustRequest()
	if response, _, err := empty.handoff.Answer(context.Background(), request, empty.token()); response != nil || !errors.Is(err, ErrNothingNew) {
		t.Fatalf("an instance without epochs: err = %v, want ErrNothingNew", err)
	}
	if _, heard := empty.keyring.heard["europe-west4"]; !heard {
		t.Fatalf("an instance without epochs did not record that it heard from the requester's region")
	}
}

func TestAnswerRefusesAHandoffKeyItCannotSealTo(t *testing.T) {
	d := newDuo(t)
	// A hand-off key whose X25519 half is the point of order one: it parses
	// as a key, and nothing can be sealed to it.
	weak := bytes.Clone(d.requester.identity.kemPub)
	clear(weak[len(weak)-32:])
	if _, err := hpke.MLKEM768X25519().NewPublicKey(weak); err != nil {
		t.Fatalf("setup: the key must parse: %v", err)
	}
	binding, err := cardBinding(d.requester.identity.BootID(), d.requester.identity.signPub, weak)
	if err != nil {
		t.Fatal(err)
	}
	request, _ := d.requester.mustRequest()
	request = reworkRequest(t, d.requester, request, true, func(w *requestWire) {
		w.Card.KEMPub = weak
		w.Card.Token = d.fleet.launcher.mint(AudiencePeer, d.requester.digest, d.requester.zone, "vm-r", binding)
	})
	response, _, err := d.answer(request)
	if response != nil || RefusalReason(err) != ReasonSealFailed {
		t.Fatalf("err = %v, want seal_failed", err)
	}
}

func TestAnswerNeedsItsOwnToken(t *testing.T) {
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	for _, token := range [][]byte{nil, []byte("a b"), bytes.Repeat([]byte("a"), maxTokenBytes+1)} {
		if response, _, err := d.holder.handoff.Answer(context.Background(), request, token); response != nil || !errors.Is(err, errTokenText) {
			t.Fatalf("own token of %d bytes: err = %v, want errTokenText", len(token), err)
		}
	}
	if _, _, err := d.answer(request); err != nil {
		t.Fatalf("the request was used up by a call without a token: %v", err)
	}
}

// Every single changed byte of a request is refused, and the holder writes
// nothing and learns nothing from it.
func TestAnswerRefusesARequestWithAChangedByteAnywhere(t *testing.T) {
	d := newDuo(t)
	d.requester.take(d.holder)
	d.fleet.clock.Advance(time.Second)
	holderOnly, holderOnlyBundle := d.fleet.publish(testDigest("h"))
	d.holder.mustAccept(holderOnly, holderOnlyBundle)
	d.holder.mustCreate()
	d.fleet.clock.Advance(time.Second)
	bothDoc, bothBundle := d.fleet.publish(testDigest("h"), testDigest("r"))
	d.holder.mustAccept(bothDoc, bothBundle)
	request, _ := d.requester.mustRequest()
	before := takeSnapshot(d.holder)
	token := d.holder.token()
	for i := range request {
		for _, mask := range []byte{0x01, 0x80} {
			changed := bytes.Clone(request)
			changed[i] ^= mask
			response, _, err := d.holder.handoff.Answer(context.Background(), changed, token)
			if response != nil || RefusalReason(err) == "" {
				t.Fatalf("byte %d changed by %#x (%q -> %q): response=%v err=%v, want a refusal",
					i, mask, request[i], changed[i], response != nil, err)
			}
		}
	}
	if after := takeSnapshot(d.holder); !after.equal(before) {
		t.Fatalf("refused requests changed the holder: %+v, was %+v", after, before)
	}
	// The request itself is still good.
	if _, _, err := d.answer(request); err != nil {
		t.Fatalf("the unchanged request: %v", err)
	}
}

func TestBuildRequest(t *testing.T) {
	d := newDuo(t)
	message, id, err := d.holder.handoff.BuildRequest(d.holder.token())
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	var wire requestWire
	if err := decodeStrict(message, maxRequestBytes, &wire); err != nil {
		t.Fatalf("the request does not parse strictly: %v", err)
	}
	if wire.V != 1 || wire.RequestID != id || wire.CreatedAt != d.fleet.clock.Unix() ||
		wire.Card.BootID != d.holder.identity.BootID() || !slices.Equal(wire.Have, ids(d.epoch.EpochID)) ||
		!bytes.Equal(wire.List.Document, d.document) || !bytes.Equal(wire.List.Bundle, d.bundle) {
		t.Fatalf("request fields: %+v", wire)
	}
	if !strings.HasPrefix(string(message), `{"v":1,"request_id":"`+id.String()+`","created_at":`) ||
		!strings.Contains(string(message), `"card":{"boot_id":"`) || !strings.Contains(string(message), `"have":["`+d.epoch.EpochID.String()+`"],"list":{"document":"`) {
		t.Fatalf("the request's fields are not in the design's order: %s", message[:120])
	}
	// The signature is the identity key's, over the request hash.
	hash, err := requestHash(id, wire.CreatedAt, d.holder.identity.Card(wire.Card.Token), wire.Have, d.document, d.bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(d.holder.identity.signPub, hash[:], wire.Sig) {
		t.Fatalf("the request's signature does not verify over the request hash")
	}
	if stored := d.holder.handoff.outstanding[id]; stored.hash != hash {
		t.Fatalf("the stored hash is not the hash of the request that was written")
	}

	// have lists every unexpired epoch in ascending order.
	d.fleet.clock.Advance(time.Second)
	holderOnly, holderOnlyBundle := d.fleet.publish(testDigest("h"))
	d.holder.mustAccept(holderOnly, holderOnlyBundle)
	for range 5 {
		d.holder.mustCreate()
	}
	message, first, err := d.holder.handoff.BuildRequest(d.holder.token())
	if err != nil {
		t.Fatalf("BuildRequest with six epochs: %v", err)
	}
	if err := decodeStrict(message, maxRequestBytes, &wire); err != nil {
		t.Fatal(err)
	}
	if len(wire.Have) != 6 || !slices.IsSortedFunc(wire.Have, compareIDs) {
		t.Fatalf("have: %v", wire.Have)
	}

	// Two requests have different ids, also when they are made in the same
	// second: the clock does not move between these two.
	_, second, err := d.holder.handoff.BuildRequest(d.holder.token())
	if err != nil {
		t.Fatalf("a second BuildRequest in the same second: %v", err)
	}
	if second == first || second == id || first == id {
		t.Fatalf("two requests share an id")
	}
	for _, token := range [][]byte{nil, []byte("a b"), bytes.Repeat([]byte("a"), maxTokenBytes+1)} {
		if _, _, err := d.holder.handoff.BuildRequest(token); !errors.Is(err, errTokenText) {
			t.Fatalf("a request was built with a token of %d bytes: %v", len(token), err)
		}
	}
}

func TestAnInstanceWithoutAValidListPublishesNothing(t *testing.T) {
	fleet := newTestFleet(t)
	a := fleet.start("a", testDigest("a"), "us-central1-a")
	if message, _, err := a.handoff.BuildRequest(a.token()); message != nil || RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("without a list: err = %v, want no_accepted_list", err)
	}
	now := fleet.clock.Unix()
	document := listDocument(now, now+3600, testDigest("a"))
	a.mustAccept(document, fleet.signer.sign(gcpWorkflow, document, now))
	fleet.clock.Set(now + 3599)
	if _, _, err := a.handoff.BuildRequest(a.token()); err != nil {
		t.Fatalf("one second before the list expires: %v", err)
	}
	fleet.clock.Set(now + 3600)
	if message, _, err := a.handoff.BuildRequest(a.token()); message != nil || RefusalReason(err) != ReasonListExpired {
		t.Fatalf("with an expired list: err = %v, want list_expired", err)
	}
}

func TestBuildRequestNeedsRandomness(t *testing.T) {
	d := newDuo(t)
	handoff, err := NewHandoff(HandoffOptions{
		Identity: d.holder.identity, Keyring: d.holder.keyring, Lists: d.holder.lists,
		Tokens: d.fleet.launcher, Now: d.fleet.clock.Now, Rand: failingRand{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if message, _, err := handoff.BuildRequest(d.holder.token()); message != nil || err == nil {
		t.Fatalf("a request was built without randomness")
	}
}

func TestNewHandoffNeedsItsOptions(t *testing.T) {
	fleet := newTestFleet(t)
	a := fleet.start("a", testDigest("a"), "us-central1-a")
	b := fleet.start("b", testDigest("a"), "us-central1-a")
	good := HandoffOptions{Identity: a.identity, Keyring: a.keyring, Lists: a.lists, Tokens: fleet.launcher, Now: fleet.clock.Now, Rand: newTestRand("h")}
	if _, err := NewHandoff(good); err != nil {
		t.Fatalf("NewHandoff: %v", err)
	}
	cases := map[string]func(*HandoffOptions){
		"no identity":          func(o *HandoffOptions) { o.Identity = nil },
		"no keyring":           func(o *HandoffOptions) { o.Keyring = nil },
		"no list state":        func(o *HandoffOptions) { o.Lists = nil },
		"no token verifier":    func(o *HandoffOptions) { o.Tokens = nil },
		"no clock":             func(o *HandoffOptions) { o.Now = nil },
		"no randomness":        func(o *HandoffOptions) { o.Rand = nil },
		"another list state":   func(o *HandoffOptions) { o.Lists = b.lists },
		"another's list state": func(o *HandoffOptions) { o.Keyring = b.keyring },
	}
	for name, change := range cases {
		options := good
		change(&options)
		if _, err := NewHandoff(options); err == nil {
			t.Errorf("%s: a hand-off was made", name)
		}
	}
}
