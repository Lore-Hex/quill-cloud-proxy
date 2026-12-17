package custody

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// exchange has the requester build a request and the holder answer it.
func (d *duo) exchange(t *testing.T) (id RequestID, response []byte) {
	t.Helper()
	request, id := d.requester.mustRequest()
	return id, d.holder.mustAnswer(request)
}

func (d *duo) accept(response []byte) (MergeResult, error) {
	return d.requester.handoff.Accept(context.Background(), response)
}

// refusedAccept checks that the requester refuses a response with one
// reason and that nothing at all changed: no epoch merged, no list adopted,
// nothing learned.
func (d *duo) refusedAccept(t *testing.T, name string, response []byte, reason string) {
	t.Helper()
	before := takeSnapshot(d.requester)
	result, err := d.accept(response)
	if RefusalReason(err) != reason {
		t.Fatalf("%s: err = %v, want a refusal with %s", name, err, reason)
	}
	if len(result.NewEpochs) != 0 || result.Total != 0 || result.ListAdopted {
		t.Fatalf("%s: a refused response reports a merge: %+v", name, result)
	}
	if after := takeSnapshot(d.requester); !after.equal(before) {
		t.Fatalf("%s: a refused response changed the requester: %+v, was %+v", name, after, before)
	}
}

func TestAcceptSizeLimit(t *testing.T) {
	d := newDuo(t)
	_, response := d.exchange(t)
	atLimit := append(bytes.Clone(response), bytes.Repeat([]byte(" "), maxResponseBytes-len(response))...)
	d.refusedAccept(t, "one byte over 1 MiB", append(bytes.Clone(atLimit), ' '), ReasonTooLarge)
	if _, err := d.accept(atLimit); err != nil {
		t.Fatalf("a response of exactly 1 MiB was refused: %v", err)
	}
}

func TestAcceptRefusesAMalformedResponse(t *testing.T) {
	d := newDuo(t)
	id, response := d.exchange(t)
	reworked := map[string]func(*responseWire){
		"version 2":                func(w *responseWire) { w.V = 2 },
		"an identity key of 31":    func(w *responseWire) { w.Card.SignPub = w.Card.SignPub[:31] },
		"a hand-off key too short": func(w *responseWire) { w.Card.KEMPub = w.Card.KEMPub[:100] },
	}
	// A card whose keys have the wrong form is refused for its form, also
	// when nothing else is wrong with the response: the token is bound to
	// exactly that card, and the bundle is sealed for it and signed by the
	// holder. These come first: they break this one rule only.
	attested := func(signPub, kemPub []byte) []byte {
		t.Helper()
		binding, err := cardBinding(d.holder.identity.BootID(), signPub, kemPub)
		if err != nil {
			t.Fatal(err)
		}
		card := PeerCard{
			BootID: d.holder.identity.BootID(), SignPub: signPub, KEMPub: kemPub,
			Token: d.fleet.launcher.mint(AudiencePeer, d.holder.digest, d.holder.zone, "vm-h", binding),
		}
		return sendBundleWithCard(t, d.holder.identity, card, d.requester, id, bundleText(t, nil, d.document, d.bundle))
	}
	ownSign, ownKEM := d.holder.identity.signPub, d.holder.identity.kemPub
	d.refusedAccept(t, "an attested identity key of 31 bytes", attested(ownSign[:31], ownKEM), ReasonMalformed)
	d.refusedAccept(t, "an attested hand-off key that is too short", attested(ownSign, ownKEM[:100]), ReasonMalformed)

	for name, change := range reworked {
		d.refusedAccept(t, name, reworkResponse(t, d.holder, d.requester, response, true, change), ReasonMalformed)
	}
	d.refusedAccept(t, "a signature of 63 bytes", reworkResponse(t, d.holder, d.requester, response, false, func(w *responseWire) { w.Sig = w.Sig[:63] }), ReasonMalformed)

	text := map[string][]byte{
		"not JSON":            []byte(`{"v":1`),
		"empty":               nil,
		"an unknown field":    replaceOnce(t, response, `{"v":1,`, `{"v":1,"extra":1,`),
		"a duplicate key":     replaceOnce(t, response, `{"v":1,`, `{"v":1,"v":1,`),
		"a key in upper case": replaceOnce(t, response, `"enc":`, `"Enc":`),
		"data after it":       append(bytes.Clone(response), '{', '}'),
		"an id in upper case": replaceOnce(t, response, id.String(), strings.ToUpper(id.String())),
		"no v":                replaceOnce(t, response, `{"v":1,`, `{`),
		"no request id":       replaceOnce(t, response, `"request_id":"`+id.String()+`",`, ``),
		"no enc":              cutBetween(t, response, `"enc":"`, `"ciphertext":`),
		"no ciphertext":       cutBetween(t, response, `"ciphertext":"`, `"sig":`),
		"no signature":        append(bytes.Clone(response[:bytes.Index(response, []byte(`,"sig":`))]), '}'),
		"no card": func() []byte {
			start, end := bytes.Index(response, []byte(`"card":{`)), bytes.Index(response, []byte(`"enc":`))
			return append(bytes.Clone(response[:start]), response[end:]...)
		}(),
		"enc as null": replaceOnce(t, response, `"enc":"`, `"enc":null,"x":"`),
	}
	for name, message := range text {
		d.refusedAccept(t, name, message, ReasonMalformed)
	}
	if _, err := d.accept(response); err != nil {
		t.Fatalf("the well-formed response was refused: %v", err)
	}
}

func TestAcceptRefusesAResponseToAnotherRequest(t *testing.T) {
	d := newDuo(t)
	_, response := d.exchange(t)
	secondRequest, secondID := d.requester.mustRequest()

	// Another instance cannot use it.
	third := d.fleet.startWith("third", testDigest("r"), "asia-northeast1-c", d.document, d.bundle)
	third.mustRequest()
	if _, err := third.handoff.Accept(context.Background(), response); RefusalReason(err) != ReasonNotOurs {
		t.Fatalf("a response to another instance's request: err = %v, want not_ours", err)
	}
	if len(third.epochIDs()) != 0 {
		t.Fatalf("an instance merged a response that was not for it")
	}

	// A request id nobody published.
	d.refusedAccept(t, "an unknown request id",
		reworkResponse(t, d.holder, d.requester, response, false, func(w *responseWire) { w.RequestID = RequestID{0xee} }), ReasonNotOurs)

	// Moved to another request of the same requester: the signature is over
	// the first request's hash.
	moved := reworkResponse(t, d.holder, d.requester, response, false, func(w *responseWire) { w.RequestID = secondID })
	d.refusedAccept(t, "moved to another of its requests", moved, ReasonSignatureInvalid)
	// And signed again by the responder for that other request: the
	// ciphertext was sealed for the first one and does not open.
	resigned := reworkResponse(t, d.holder, d.requester, response, true, func(w *responseWire) { w.RequestID = secondID })
	d.refusedAccept(t, "moved and signed again", resigned, ReasonOpenFailed)

	// Each response is accepted for its own request.
	if _, err := d.accept(response); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if _, _, err := d.answer(secondRequest); err != nil {
		t.Fatalf("Answer: %v", err)
	}
}

func TestAcceptRefusesAResponseThatComesTooLate(t *testing.T) {
	d := newDuo(t)
	_, first := d.exchange(t)
	d.fleet.clock.Advance(5 * minute)
	_, second := d.exchange(t)
	d.fleet.clock.Advance(5 * minute)
	// The first request was published exactly ten minutes ago.
	if _, err := d.accept(first); err != nil {
		t.Fatalf("a response ten minutes after its request: %v", err)
	}
	d.fleet.clock.Advance(5*minute + time.Second)
	d.refusedAccept(t, "ten minutes and a second after its request", second, ReasonStale)
}

func TestForgetDropsPublishedRequests(t *testing.T) {
	d := newDuo(t)
	_, first := d.exchange(t)
	d.fleet.clock.Advance(minute)
	cutoff := d.fleet.clock.Now()
	_, second := d.exchange(t)

	d.requester.handoff.Forget(cutoff)
	d.refusedAccept(t, "a request forgotten", first, ReasonNotOurs)
	if _, err := d.accept(second); err != nil {
		t.Fatalf("a request published at the cutoff was forgotten: %v", err)
	}

	// Publishing drops requests older than ten minutes by itself, and keeps
	// a bounded number.
	d.fleet.clock.Advance(10*minute + time.Second)
	d.requester.mustRequest()
	if got := len(d.requester.handoff.outstanding); got != 1 {
		t.Fatalf("%d requests are remembered, want 1", got)
	}
	for range maxOutstandingRequests + 5 {
		d.requester.mustRequest()
	}
	if got := len(d.requester.handoff.outstanding); got != maxOutstandingRequests {
		t.Fatalf("%d requests are remembered, want %d", got, maxOutstandingRequests)
	}
}

func TestAcceptRefusesAnUnattestedSender(t *testing.T) {
	d := newDuo(t)
	launcher := d.fleet.launcher
	binding := d.holder.identity.Binding()
	otherLauncher := &testLauncher{clock: d.fleet.clock, secret: []byte("another launcher")}
	old := d.holder.token()
	tokens := map[string][]byte{
		"a token for the sealing-key audience": launcher.mint(AudienceSealingKey, d.holder.digest, d.holder.zone, "vm-h", binding),
		"a token with a changed character":     changedToken(d.holder.token()),
		"a token from another issuer":          otherLauncher.mint(AudiencePeer, d.holder.digest, d.holder.zone, "vm-h", binding),
		"text that is no token":                []byte("no.token.here"),
	}
	for name, token := range tokens {
		request, _ := d.requester.mustRequest()
		response, _, err := d.holder.handoff.Answer(context.Background(), request, token)
		if err != nil {
			t.Fatalf("%s: Answer: %v", name, err)
		}
		d.refusedAccept(t, name, response, ReasonTokenInvalid)
	}
	d.fleet.clock.Advance(hour)
	request, _ := d.requester.mustRequest()
	response, _, err := d.holder.handoff.Answer(context.Background(), request, old)
	if err != nil {
		t.Fatal(err)
	}
	d.refusedAccept(t, "an expired token", response, ReasonTokenInvalid)

	// Evidence no correct verifier returns is refused too.
	_, good := d.exchange(t)
	evidence, err := launcher.VerifyToken(context.Background(), d.holder.token(), AudiencePeer)
	if err != nil {
		t.Fatal(err)
	}
	d.requester.handoff.tokens = stubTokens{evidence: evidence, err: errors.New("stub: refused")}
	d.refusedAccept(t, "a verifier error with usable evidence", good, ReasonTokenInvalid)
	illFormed := evidence
	illFormed.ImageDigest = strings.ToUpper(evidence.ImageDigest)
	d.requester.handoff.tokens = stubTokens{evidence: illFormed}
	d.refusedAccept(t, "evidence with an ill-formed digest", good, ReasonTokenInvalid)
	expired := evidence
	expired.ExpiresAt = d.fleet.clock.Now()
	d.requester.handoff.tokens = stubTokens{evidence: expired}
	d.refusedAccept(t, "evidence that has expired", good, ReasonTokenInvalid)
	d.requester.handoff.tokens = launcher
	if _, err := d.accept(good); err != nil {
		t.Fatalf("the good response was refused: %v", err)
	}
}

func TestAcceptRefusesAResponderCardTheTokenIsNotBoundTo(t *testing.T) {
	d := newDuo(t)
	third := d.fleet.startWith("third", testDigest("h"), "asia-northeast1-c", d.document, d.bundle)

	// A party outside any enclave makes keys of its own, borrows the token
	// of a listed holder from the drop, and sends seeds of its choosing. Its
	// response is signed, and sealed with the info of its own card; only the
	// token's binding stands between those seeds and the keyring. This case
	// comes first: it breaks this one rule only.
	outsider, err := NewIdentity(newTestRand("outsider"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := d.exchange(t)
	chosen := testEpoch{record: recordAt(d.fleet.clock.Unix()-10, 0x66), seed: seedBytes(0x66)}
	planted := sendBundleAs(t, outsider, d.holder.token(), d.requester, id, bundleText(t, []testEpoch{chosen}, d.document, d.bundle))
	d.refusedAccept(t, "keys of its own with a borrowed token", planted, ReasonBindingMismatch)

	// A holder's response with one part of its card changed. (Such a
	// response would not open either: its info names the card it was sealed
	// under.)
	_, response := d.exchange(t)
	cases := map[string]func(*responseWire){
		"another hand-off key":     func(w *responseWire) { w.Card.KEMPub = third.identity.kemPub },
		"another identity key":     func(w *responseWire) { w.Card.SignPub = b64(third.identity.signPub) },
		"another boot id":          func(w *responseWire) { w.Card.BootID = third.identity.BootID() },
		"another instance's token": func(w *responseWire) { w.Card.Token = third.token() },
	}
	for name, change := range cases {
		signer := d.holder
		if name == "another identity key" {
			signer = third
		}
		d.refusedAccept(t, name, reworkResponse(t, signer, d.requester, response, true, change), ReasonBindingMismatch)
	}

	// The same response from the holder itself is taken: the first case is
	// about the binding and nothing else.
	id, _ = d.exchange(t)
	if _, err := d.accept(sendBundle(t, d.holder, d.requester, id, bundleText(t, []testEpoch{chosen}, d.document, d.bundle))); err != nil {
		t.Fatalf("the same bundle from the attested holder: %v", err)
	}
}

func TestAcceptNeedsAnAcceptedUnexpiredList(t *testing.T) {
	// The requester's list expires between its request and the response.
	fleet := newTestFleet(t)
	now := fleet.clock.Unix()
	holderOnly, holderOnlyBundle := fleet.publishAt(now-20, testDigest("h"))
	long, longBundle := fleet.publishAt(now-10, testDigest("h"), testDigest("r"))
	short := listDocument(now, now+60, testDigest("h"), testDigest("r"))
	shortBundle := fleet.signer.sign(gcpWorkflow, short, now)
	holder := fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
	holder.mustCreate()
	holder.mustAccept(long, longBundle)
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", short, shortBundle)
	d := &duo{fleet: fleet, holder: holder, requester: requester}

	request, _ := requester.mustRequest()
	early := holder.mustAnswer(request)
	fleet.clock.Set(now + 59)
	if _, err := d.accept(early); err != nil {
		t.Fatalf("one second before the requester's list expires: %v", err)
	}
	// Start over without the epoch, to see that nothing is merged.
	fleet2 := newTestFleet(t)
	holder2 := fleet2.startWith("h", testDigest("h"), "us-central1-a", holderOnly, fleet2.signer.sign(gcpWorkflow, holderOnly, now-20))
	holder2.mustCreate()
	holder2.mustAccept(long, fleet2.signer.sign(gcpWorkflow, long, now-10))
	requester2 := fleet2.startWith("r", testDigest("r"), "europe-west4-b", short, fleet2.signer.sign(gcpWorkflow, short, now))
	d2 := &duo{fleet: fleet2, holder: holder2, requester: requester2}
	request, _ = requester2.mustRequest()
	late := holder2.mustAnswer(request)
	fleet2.clock.Set(now + 60)
	d2.refusedAccept(t, "with the requester's list expired", late, ReasonListExpired)

	// An instance that has accepted no list accepts no response.
	bare := fleet2.start("bare", testDigest("r"), "europe-west4-b")
	bare.handoff.outstanding = requester2.handoff.outstanding
	if _, err := bare.handoff.Accept(context.Background(), late); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("without an accepted list: err = %v, want no_accepted_list", err)
	}
	if len(bare.epochIDs()) != 0 {
		t.Fatalf("an instance without a list merged a response")
	}
}

func TestAcceptRefusesAnUnlistedSender(t *testing.T) {
	fleet := newTestFleet(t)
	own, ownBundle := fleet.publish(testDigest("r"))
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", own, ownBundle)
	fleet.clock.Advance(minute)
	// The holder runs under a newer list that names both; the requester has
	// not seen it and its own list does not name the holder's image.
	holderOnly, holderOnlyBundle := fleet.publishAt(fleet.clock.Unix()-1, testDigest("h"))
	newer, newerBundle := fleet.publish(testDigest("h"), testDigest("r"))
	holder := fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
	holder.mustCreate()
	holder.mustAccept(newer, newerBundle)
	d := &duo{fleet: fleet, holder: holder, requester: requester}

	_, response := d.exchange(t)
	d.refusedAccept(t, "a responder the requester's list does not name", response, ReasonDigestNotListed)
	if list, _, _ := requester.lists.Accepted(); !bytes.Equal(list.Document(), own) {
		t.Fatalf("the requester took a list from a sender it refused")
	}
}

func TestAcceptRefusesAResponseWhoseSignatureDoesNotCoverIt(t *testing.T) {
	d := newDuo(t)
	third := d.fleet.startWith("third", testDigest("h"), "asia-northeast1-c", d.document, d.bundle)
	_, response := d.exchange(t)
	cases := map[string]func(*responseWire){
		"a changed signature":      func(w *responseWire) { w.Sig[63] ^= 0x80 },
		"a changed created_at":     func(w *responseWire) { w.CreatedAt++ },
		"a changed encapsulation":  func(w *responseWire) { w.Enc[0] ^= 1 },
		"a changed ciphertext":     func(w *responseWire) { w.Ciphertext[len(w.Ciphertext)-1] ^= 1 },
		"a truncated ciphertext":   func(w *responseWire) { w.Ciphertext = w.Ciphertext[:len(w.Ciphertext)-1] },
		"an empty ciphertext":      func(w *responseWire) { w.Ciphertext = nil },
		"another's ciphertext":     func(w *responseWire) { w.Ciphertext = append(bytes.Clone(w.Ciphertext), 0) },
		"an encapsulation removed": func(w *responseWire) { w.Enc = nil },
	}
	for name, change := range cases {
		d.refusedAccept(t, name, reworkResponse(t, d.holder, d.requester, response, false, change), ReasonSignatureInvalid)
	}
	// Signed by another listed, attested instance than the card names.
	d.refusedAccept(t, "signed with another key",
		reworkResponse(t, third, d.requester, response, true, func(*responseWire) {}), ReasonSignatureInvalid)
}

func TestAcceptRefusesACiphertextThatDoesNotOpen(t *testing.T) {
	d := newDuo(t)
	third := d.fleet.startWith("third", testDigest("r"), "asia-northeast1-c", d.document, d.bundle)
	id, response := d.exchange(t)
	// Each of these is signed by the listed, attested responder itself, so
	// only the ciphertext can refuse it.
	cases := map[string]func(*responseWire){
		"a changed ciphertext":      func(w *responseWire) { w.Ciphertext[0] ^= 1 },
		"a changed encapsulation":   func(w *responseWire) { w.Enc[len(w.Enc)-1] ^= 1 },
		"a truncated encapsulation": func(w *responseWire) { w.Enc = w.Enc[:len(w.Enc)-1] },
		"a truncated ciphertext":    func(w *responseWire) { w.Ciphertext = w.Ciphertext[:8] },
	}
	for name, change := range cases {
		d.refusedAccept(t, name, reworkResponse(t, d.holder, d.requester, response, true, change), ReasonOpenFailed)
	}

	// Sealed to another instance's hand-off key.
	third.handoff.outstanding[id] = d.requester.handoff.outstanding[id]
	plaintext := bundleText(t, nil, d.document, d.bundle)
	d.refusedAccept(t, "sealed to another key", sendBundle(t, d.holder, third, id, plaintext), ReasonOpenFailed)

	// Sealed with the info of another responder: the holder's ciphertext
	// under a third instance's card and signature.
	asThird := reworkResponse(t, third, d.requester, response, true, func(w *responseWire) {
		w.Card = wireCard(third.identity.Card(third.token()))
	})
	d.refusedAccept(t, "under another responder's card", asThird, ReasonOpenFailed)
}

func TestAcceptRefusesAMalformedBundleAndMergesNothing(t *testing.T) {
	d := newDuo(t)
	// A newer, valid list, so that a list taken from a refused bundle would
	// show.
	d.fleet.clock.Advance(minute)
	newer, newerBundle := d.fleet.publish(testDigest("h"), testDigest("r"))
	now := d.fleet.clock.Unix()
	good := testEpoch{record: recordAt(now-10, 0x01), seed: seedBytes(1)}
	with := func(change func(*EpochRecord)) testEpoch {
		epoch := testEpoch{record: recordAt(now-10, 0x02), seed: seedBytes(2)}
		change(&epoch.record)
		return epoch
	}
	tooMany := make([]testEpoch, maxEpochs+1)
	for i := range tooMany {
		tooMany[i] = testEpoch{record: recordAt(now-10, 0), seed: seedBytes(byte(i))}
		tooMany[i].record.EpochID = EpochID{byte(i >> 8), byte(i), 1}
	}
	valid := bundleText(t, []testEpoch{good}, newer, newerBundle)

	bundles := map[string][]byte{
		"not JSON":                  []byte("not a bundle"),
		"empty":                     {},
		"version 2":                 replaceOnce(t, valid, `{"v":1,`, `{"v":2,`),
		"an unknown field":          replaceOnce(t, valid, `{"v":1,`, `{"v":1,"extra":true,`),
		"a duplicate key":           replaceOnce(t, valid, `"seed":"`, `"seed":"AQ==","seed":"`),
		"data after it":             append(bytes.Clone(valid), ' ', '1'),
		"no list":                   append(bytes.Clone(valid[:bytes.Index(valid, []byte(`,"list":`))]), '}'),
		"no list document":          bundleText(t, []testEpoch{good}, nil, newerBundle),
		"no list bundle":            bundleText(t, []testEpoch{good}, newer, nil),
		"a seed of 31 bytes":        bundleText(t, []testEpoch{good, {record: recordAt(now-10, 0x02), seed: seedBytes(2)[:31]}}, newer, newerBundle),
		"a seed of 33 bytes":        bundleText(t, []testEpoch{good, {record: recordAt(now-10, 0x02), seed: append(seedBytes(2), 0)}}, newer, newerBundle),
		"no seed":                   bundleText(t, []testEpoch{good, {record: recordAt(now-10, 0x02)}}, newer, newerBundle),
		"an epoch id twice":         bundleText(t, []testEpoch{good, good}, newer, newerBundle),
		"257 epochs":                bundleText(t, tooMany, newer, newerBundle),
		"a record of version 2":     bundleText(t, []testEpoch{good, with(func(r *EpochRecord) { r.Version = 2 })}, newer, newerBundle),
		"a record out of order":     bundleText(t, []testEpoch{good, with(func(r *EpochRecord) { r.SealNotAfter = r.CreatedAt })}, newer, newerBundle),
		"a record that never opens": bundleText(t, []testEpoch{good, with(func(r *EpochRecord) { r.OpenNotAfter = r.SealNotAfter })}, newer, newerBundle),
		"a record that lives 61 days": bundleText(t, []testEpoch{good, with(func(r *EpochRecord) {
			r.OpenNotAfter = r.CreatedAt + 61*24*3600
		})}, newer, newerBundle),
		"a record with an ill-formed rule":   bundleText(t, []testEpoch{good, with(func(r *EpochRecord) { r.Rule = "Rule One" })}, newer, newerBundle),
		"a record with an ill-formed digest": bundleText(t, []testEpoch{good, with(func(r *EpochRecord) { r.GenesisDigest = "sha256:00" })}, newer, newerBundle),
		"a record without a list issue time": bundleText(t, []testEpoch{good, with(func(r *EpochRecord) { r.GenesisListIssuedAt = 0 })}, newer, newerBundle),
		"a record with a ninth field":        replaceOnce(t, valid, `"genesis_list_issued_at":`, `"holder_digests":[],"genesis_list_issued_at":`),
		"a record without its rule":          replaceOnce(t, valid, `"rule":"release-list-v1",`, ``),
	}
	for name, plaintext := range bundles {
		id, _ := d.exchange(t)
		d.refusedAccept(t, name, sendBundle(t, d.holder, d.requester, id, plaintext), ReasonBundleMalformed)
	}

	// At the bound, and well-formed, the bundle is taken.
	id, _ := d.exchange(t)
	result, err := d.accept(sendBundle(t, d.holder, d.requester, id, bundleText(t, tooMany[:maxEpochs], newer, newerBundle)))
	if err != nil || len(result.NewEpochs) != maxEpochs || !result.ListAdopted {
		t.Fatalf("a bundle of 256 epochs: %d new, adopted=%v, err=%v", len(result.NewEpochs), result.ListAdopted, err)
	}
}

func TestAcceptChecksTheBundlesListBeforeItMergesAnything(t *testing.T) {
	newD := func(t *testing.T) (*duo, int64, testEpoch) {
		d := newDuo(t)
		d.fleet.clock.Advance(minute)
		now := d.fleet.clock.Unix()
		return d, now, testEpoch{record: recordAt(now-10, 0x01), seed: seedBytes(1)}
	}
	send := func(t *testing.T, d *duo, epoch testEpoch, document, bundle []byte) []byte {
		id, _ := d.exchange(t)
		return sendBundle(t, d.holder, d.requester, id, bundleText(t, []testEpoch{epoch}, document, bundle))
	}
	both := []string{testDigest("h"), testDigest("r")}

	t.Run("a list that does not verify", func(t *testing.T) {
		d, now, epoch := newD(t)
		newer, _ := d.fleet.publish(both...)
		d.refusedAccept(t, "signed by another workflow", send(t, d, epoch, newer, d.fleet.signer.sign("aws", newer, now)), ReasonListUnverified)
		d.refusedAccept(t, "another bundle format", send(t, d, epoch, newer, []byte("{}")), ReasonListUnverified)
		// The requester's own accepted list, with a bundle that does not
		// verify: the bundled list is checked always.
		d.refusedAccept(t, "its own list with a bad bundle", send(t, d, epoch, d.document, []byte("no bundle")), ReasonListUnverified)
		d.fleet.signer.setDown(true)
		d.refusedAccept(t, "with the check unavailable", send(t, d, epoch, d.document, d.bundle), ReasonListUnverified)
		d.fleet.signer.setDown(false)
	})

	t.Run("a signed list that does not parse", func(t *testing.T) {
		d, now, epoch := newD(t)
		junk := []byte(`{"schema":"tr.custody-accepted/1"}`)
		d.refusedAccept(t, "signed bytes that are no list", send(t, d, epoch, junk, d.fleet.signer.sign(gcpWorkflow, junk, now)), ReasonListUnverified)
		big := append(listDocument(now, now+listLifetime, both...), bytes.Repeat([]byte(" "), maxListDocumentBytes)...)
		d.refusedAccept(t, "a list over its size limit", send(t, d, epoch, big, d.fleet.signer.sign(gcpWorkflow, big, now)), ReasonListUnverified)
	})

	t.Run("a newer list that cannot be accepted", func(t *testing.T) {
		d, now, epoch := newD(t)
		future, futureBundle := d.fleet.publishAt(now+clockSkewSeconds+1, both...)
		d.refusedAccept(t, "dated ahead of the clock", send(t, d, epoch, future, futureBundle), ReasonListNotAdopted)
		ahead := listDocument(now, now+listLifetime, both...)
		d.refusedAccept(t, "dated ahead of its log time", send(t, d, epoch, ahead, d.fleet.signer.sign(gcpWorkflow, ahead, now-clockSkewSeconds-1)), ReasonListNotAdopted)
		expired := listDocument(now-1, now, both...)
		d.refusedAccept(t, "expired", send(t, d, epoch, expired, d.fleet.signer.sign(gcpWorkflow, expired, now-1)), ReasonListNotAdopted)
	})

	t.Run("a list that differs at the same issue time", func(t *testing.T) {
		d, _, epoch := newD(t)
		own, _, err := d.requester.lists.Accepted()
		if err != nil {
			t.Fatal(err)
		}
		twin, twinBundle := d.fleet.publishAt(own.IssuedAt(), testDigest("h"), testDigest("r"), testDigest("x"))
		d.refusedAccept(t, "same issue time, other bytes", send(t, d, epoch, twin, twinBundle), ReasonListConflict)
	})

	t.Run("an older list is ignored", func(t *testing.T) {
		d, now, epoch := newD(t)
		newer, newerBundle := d.fleet.publish(both...)
		d.requester.mustAccept(newer, newerBundle)
		result, err := d.accept(send(t, d, epoch, d.document, d.bundle))
		if err != nil || len(result.NewEpochs) != 1 || result.ListAdopted {
			t.Fatalf("a bundle with an older list: %+v, %v", result, err)
		}
		if list, _, _ := d.requester.lists.Accepted(); list.IssuedAt() != now {
			t.Fatalf("the requester went back to the older list")
		}
		// Also an older list that has expired: the requester keeps its own.
		old := listDocument(now-100, now-50, both...)
		epoch2 := testEpoch{record: recordAt(now-10, 0x02), seed: seedBytes(2)}
		result, err = d.accept(send(t, d, epoch2, old, d.fleet.signer.sign(gcpWorkflow, old, now-100)))
		if err != nil || len(result.NewEpochs) != 1 || result.ListAdopted {
			t.Fatalf("a bundle with an older, expired list: %+v, %v", result, err)
		}
	})

	t.Run("a newer list is accepted first", func(t *testing.T) {
		d, now, epoch := newD(t)
		newer, newerBundle := d.fleet.publish(testDigest("r"), testDigest("n"))
		result, err := d.accept(send(t, d, epoch, newer, newerBundle))
		if err != nil || len(result.NewEpochs) != 1 || !result.ListAdopted {
			t.Fatalf("a bundle with a newer list: %+v, %v", result, err)
		}
		list, _, _ := d.requester.lists.Accepted()
		if list.IssuedAt() != now || !list.Contains(testDigest("n")) {
			t.Fatalf("after the merge the requester's list is older than the sender's")
		}
	})

	t.Run("the same list changes nothing", func(t *testing.T) {
		d, _, epoch := newD(t)
		result, err := d.accept(send(t, d, epoch, d.document, d.bundle))
		if err != nil || len(result.NewEpochs) != 1 || result.ListAdopted {
			t.Fatalf("a bundle with the requester's own list: %+v, %v", result, err)
		}
	})

	t.Run("the requester's list expires while the bundle is checked", func(t *testing.T) {
		fleet := newTestFleet(t)
		now := fleet.clock.Unix()
		holderOnly, holderOnlyBundle := fleet.publishAt(now-1, testDigest("h"))
		short := listDocument(now, now+60, both...)
		shortBundle := fleet.signer.sign(gcpWorkflow, short, now)
		holder := fleet.startWith("h", testDigest("h"), "us-central1-a", holderOnly, holderOnlyBundle)
		holder.mustCreate()
		holder.mustAccept(short, shortBundle)
		requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", short, shortBundle)
		d := &duo{fleet: fleet, holder: holder, requester: requester, document: short, bundle: shortBundle}
		_, response := d.exchange(t)
		fleet.clock.Set(now + 59)
		// The check of the bundled list takes two seconds.
		fleet.signer.during = func() { fleet.clock.Set(now + 61) }
		d.refusedAccept(t, "the list expired during the check", response, ReasonListExpired)
		fleet.signer.during = nil
	})
}

func TestAcceptMergesEachEpochOnItsOwn(t *testing.T) {
	d := newDuo(t)
	now := d.fleet.clock.Unix()
	held := testEpoch{record: recordAt(now-10, 0x01), seed: seedBytes(1)}
	id, _ := d.exchange(t)
	if _, err := d.accept(sendBundle(t, d.holder, d.requester, id, bundleText(t, []testEpoch{held}, d.document, d.bundle))); err != nil {
		t.Fatalf("setup: %v", err)
	}
	before := fingerprints(t, d.requester.keyring.epochs[held.record.EpochID].keys)

	conflicting := testEpoch{record: held.record, seed: seedBytes(9)}
	unknownRule := testEpoch{record: recordAt(now-10, 0x02), seed: seedBytes(2)}
	unknownRule.record.Rule = "release-list-v2"
	expired := testEpoch{record: recordAt(now-sealWindowSeconds-openWindowSeconds, 0x03), seed: seedBytes(3)}
	future := testEpoch{record: recordAt(now+clockSkewSeconds+1, 0x04), seed: seedBytes(4)}
	fresh := testEpoch{record: recordAt(now-5, 0x05), seed: seedBytes(5)}

	id, _ = d.exchange(t)
	result, err := d.accept(sendBundle(t, d.holder, d.requester, id,
		bundleText(t, []testEpoch{conflicting, unknownRule, expired, future, fresh}, d.document, d.bundle)))
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if !slices.Equal(result.NewEpochs, ids(fresh.record.EpochID)) || result.Total != 2 {
		t.Fatalf("new epochs %v total %d", result.NewEpochs, result.Total)
	}
	if !slices.Equal(result.Skipped, ids(unknownRule.record.EpochID)) {
		t.Fatalf("skipped %v", result.Skipped)
	}
	wantRefused := []EpochRefusal{
		{EpochID: expired.record.EpochID, Reason: ReasonEpochExpired},
		{EpochID: held.record.EpochID, Reason: ReasonEpochConflict},
		{EpochID: future.record.EpochID, Reason: ReasonEpochNotYetValid},
	}
	if !slices.Equal(result.Refused, wantRefused) {
		t.Fatalf("refused %+v, want %+v", result.Refused, wantRefused)
	}
	// The held epoch is the one that was there.
	if fingerprints(t, d.requester.keyring.epochs[held.record.EpochID].keys)["x25519"] != before["x25519"] {
		t.Fatalf("a conflicting epoch replaced the held one")
	}
	// The same response again: there is nothing new in it.
	id, _ = d.exchange(t)
	result, err = d.accept(sendBundle(t, d.holder, d.requester, id, bundleText(t, []testEpoch{held, fresh}, d.document, d.bundle)))
	if err != nil || len(result.NewEpochs) != 0 || len(result.Refused) != 0 || result.Total != 2 {
		t.Fatalf("merging held epochs again: %+v, %v", result, err)
	}
}

// Accept checks a response against the request as it was stored when it was
// built, whatever has changed since.
func TestAcceptUsesTheRequestAsItWasStored(t *testing.T) {
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	storedBefore := copyRequests(d.requester.handoff.outstanding)

	// Since then: time passed, the token was minted again, a newer list was
	// accepted, and the requester came to hold an epoch.
	d.fleet.clock.Advance(5 * minute)
	newer, newerBundle := d.fleet.publish(testDigest("h"), testDigest("r"))
	d.requester.mustAccept(newer, newerBundle)
	other := testEpoch{record: recordAt(d.fleet.clock.Unix()-10, 0x07), seed: seedBytes(7)}
	if outcome := d.requester.keyring.merge([]epochHandle{handleFor(t, other.record, other.seed)}, "", d.fleet.clock.Unix()); len(outcome.added) != 1 {
		t.Fatalf("setup: %+v", outcome)
	}
	rebuilt, _ := d.requester.mustRequest()
	if bytes.Equal(rebuilt, request) {
		t.Fatalf("setup: a request built now should differ")
	}

	response, _, err := d.answer(request)
	if err != nil {
		t.Fatalf("Answer: %v", err)
	}
	result, err := d.accept(response)
	if err != nil || !slices.Equal(result.NewEpochs, ids(d.epoch.EpochID)) {
		t.Fatalf("a response to the stored request: %+v, %v", result, err)
	}
	for id, stored := range storedBefore {
		if d.requester.handoff.outstanding[id] != stored {
			t.Fatalf("the stored request changed")
		}
	}
}

func copyRequests(in map[RequestID]outstandingRequest) map[RequestID]outstandingRequest {
	out := make(map[RequestID]outstandingRequest, len(in))
	for id, request := range in {
		out[id] = request
	}
	return out
}

// Every single changed byte of a response is refused, and nothing is merged.
func TestAcceptRefusesAResponseWithAChangedByteAnywhere(t *testing.T) {
	d := newDuo(t)
	d.fleet.clock.Advance(minute)
	newer, newerBundle := d.fleet.publish(testDigest("h"), testDigest("r"))
	d.holder.mustAccept(newer, newerBundle)
	_, response := d.exchange(t)
	before := takeSnapshot(d.requester)
	for i := range response {
		for _, mask := range []byte{0x01, 0x80} {
			changed := bytes.Clone(response)
			changed[i] ^= mask
			result, err := d.accept(changed)
			if RefusalReason(err) == "" || len(result.NewEpochs) != 0 || result.ListAdopted {
				t.Fatalf("byte %d changed by %#x (%q -> %q): result=%+v err=%v, want a refusal",
					i, mask, response[i], changed[i], result, err)
			}
		}
	}
	if after := takeSnapshot(d.requester); !after.equal(before) {
		t.Fatalf("refused responses changed the requester: %+v, was %+v", after, before)
	}
	result, err := d.accept(response)
	if err != nil || len(result.NewEpochs) != 1 || !result.ListAdopted {
		t.Fatalf("the unchanged response: %+v, %v", result, err)
	}
}
