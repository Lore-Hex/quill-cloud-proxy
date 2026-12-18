package custody

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pauseWindow is how long an interleaving test waits to confirm that a
// second custody call is blocked while the first holds the custody lock.
const pauseWindow = 20 * time.Millisecond

// pauseOnce returns a clock wrapper that pauses the first time its trigger
// condition holds, signalling entered and waiting for resume to close.
func pauseOnce(clock *fakeClock, trigger func(call int) bool) (fn func() time.Time, entered <-chan struct{}, resume chan struct{}) {
	ent := make(chan struct{})
	res := make(chan struct{})
	var calls atomic.Int64
	var once atomic.Bool
	return func() time.Time {
		n := int(calls.Add(1))
		if trigger(n) && once.CompareAndSwap(false, true) {
			close(ent)
			<-res
		}
		return clock.Now()
	}, ent, res
}

// TestAnswerDoesNotExportEpochMadeUnderNewerListThatDropsRequester checks
// that Answer judges the requester and takes the epochs it hands over in one
// step. A concurrent Offer that drops the requester and Create of a new
// epoch under that newer list cannot squeeze in between:
//   - Outcome 1 (Answer first): Answer exports only the epoch from before
//     the newer list, under the older list; Offer and Create run afterwards.
//   - Outcome 2 (Offer+Create first): Answer refuses the requester as not
//     listed and exports nothing.
func TestAnswerDoesNotExportEpochMadeUnderNewerListThatDropsRequester(t *testing.T) {
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	token := d.holder.token()

	entered, resume := make(chan struct{}), make(chan struct{})
	var handoffCalls atomic.Int64
	var once atomic.Bool
	pause := func() {
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-resume
		}
	}
	// On the fixed code Answer's second handoff clock read is inside the
	// custody lock; hooking keyring.now as well catches an unlocked export
	// that reads the keyring clock separately.
	d.holder.handoff.now = d.holder.lists.clock.over(func() time.Time {
		if handoffCalls.Add(1) == 2 {
			pause()
		}
		return d.fleet.clock.Now()
	})
	d.holder.keyring.now = d.holder.lists.clock.over(func() time.Time {
		pause()
		return d.fleet.clock.Now()
	})

	type answerResult struct {
		response []byte
		err      error
	}
	answerDone := make(chan answerResult, 1)
	go func() {
		resp, _, err := d.holder.handoff.Answer(t.Context(), request, token)
		answerDone <- answerResult{resp, err}
	}()
	<-entered

	document, bundle := d.fleet.publishAt(testStart+1, d.holder.digest)
	createDone := make(chan EpochRecord, 1)
	go func() {
		d.holder.mustAccept(document, bundle)
		createDone <- d.holder.mustCreate()
	}()

	var fresh EpochRecord
	finishedDuringPause := false
	select {
	case fresh = <-createDone:
		finishedDuringPause = true
	case <-time.After(pauseWindow):
	}
	close(resume)

	answer := <-answerDone
	if !finishedDuringPause {
		fresh = <-createDone
	}
	if finishedDuringPause {
		t.Errorf("Offer and Create completed while Answer held the export step")
	}
	if answer.err != nil {
		if RefusalReason(answer.err) != ReasonDigestNotListed {
			t.Fatalf("Answer err = %v, want nil or digest_not_listed", answer.err)
		}
		return
	}
	imported, err := d.requester.handoff.Accept(t.Context(), answer.response)
	if err != nil {
		t.Fatal(err)
	}
	if d.requester.keyring.Has(fresh.EpochID) {
		t.Fatalf("dropped requester imported an epoch made under the newer list: genesis list=%d, requester list=%d, holder list=%d, merged=%d",
			fresh.GenesisListIssuedAt, d.requester.lists.latest().IssuedAt(), d.holder.lists.latest().IssuedAt(), len(imported.NewEpochs))
	}
}

// TestAnswerDoesNotSplitListReadFromExport catches an Answer that reads the
// accepted list outside the custody lock and takes the exportable epochs in
// a later step: an intervening Offer(L2) + Create(E2) must not slip between
// reading L1 and reading the keyring.
func TestAnswerDoesNotSplitListReadFromExport(t *testing.T) {
	d := newDuo(t)
	request, _ := d.requester.mustRequest()
	token := d.holder.token()

	// Offer in step 5 calls lists.now once. If Answer also calls
	// lists.Accepted() outside the custody lock, that triggers a second
	// lists.now read; starting Offer(L2)+Create(E2) while that read is held
	// lets them slip in right after Accepted() releases the lock.
	var listCalls atomic.Int64
	document, bundle := d.fleet.publishAt(testStart+1, d.holder.digest)
	var fresh atomic.Pointer[EpochRecord]
	createDone := make(chan struct{})
	var launched atomic.Bool
	d.holder.lists.now = d.holder.lists.clock.over(func() time.Time {
		if listCalls.Add(1) == 2 && launched.CompareAndSwap(false, true) {
			entered := make(chan struct{})
			go func() {
				defer close(createDone)
				close(entered)
				d.holder.mustAccept(document, bundle)
				rec := d.holder.mustCreate()
				fresh.Store(&rec)
			}()
			<-entered
			time.Sleep(pauseWindow)
		}
		return d.fleet.clock.Now()
	})

	resp, _, err := d.holder.handoff.Answer(t.Context(), request, token)
	if launched.Load() {
		<-createDone
		t.Errorf("Answer called lists.now a second time (list read split from export)")
	}
	if err != nil {
		return
	}
	if _, err := d.requester.handoff.Accept(t.Context(), resp); err != nil {
		t.Fatal(err)
	}
	if rec := fresh.Load(); rec != nil && d.requester.keyring.Has(rec.EpochID) {
		t.Fatalf("dropped requester imported epoch made after split list read")
	}
}

// TestAcceptDoesNotMergeWhenListExpiresBeforeCommit checks that the list
// expiry check and the epoch merge happen at one reading of the clock:
// nothing is merged at or after the accepted list's expiry.
func TestAcceptDoesNotMergeWhenListExpiresBeforeCommit(t *testing.T) {
	t.Run("list expires at commit", func(t *testing.T) {
		d := newDuo(t)
		short := listDocument(testStart+1, testStart+60, d.holder.digest, d.requester.digest)
		bundle := d.fleet.signer.sign(gcpWorkflow, short, testStart+1)
		d.holder.mustAccept(short, bundle)
		d.requester.mustAccept(short, bundle)
		_, response := d.exchange(t)

		d.fleet.clock.Set(testStart + 59)
		var handoffCalls atomic.Int64
		expire := func() time.Time {
			d.fleet.clock.Set(testStart + 60)
			return d.fleet.clock.Now()
		}
		d.requester.handoff.now = d.requester.lists.clock.over(func() time.Time {
			if handoffCalls.Add(1) == 2 {
				return expire()
			}
			return d.fleet.clock.Now()
		})
		d.requester.keyring.now = d.requester.lists.clock.over(expire)

		result, err := d.requester.handoff.Accept(t.Context(), response)
		if err == nil && len(result.NewEpochs) > 0 {
			t.Fatalf("seed merged at accepted-list expiry: epochs=%d", len(result.NewEpochs))
		}
		if RefusalReason(err) != ReasonListExpired {
			t.Fatalf("err = %v, want list_expired", err)
		}
		if d.requester.keyring.Has(d.epoch.EpochID) {
			t.Fatalf("requester holds epoch after list_expired refusal")
		}
	})

	t.Run("list check and merge share one clock reading", func(t *testing.T) {
		d := newDuo(t)
		short := listDocument(testStart+1, testStart+60, d.holder.digest, d.requester.digest)
		bundle := d.fleet.signer.sign(gcpWorkflow, short, testStart+1)
		d.holder.mustAccept(short, bundle)
		d.requester.mustAccept(short, bundle)
		_, response := d.exchange(t)

		d.fleet.clock.Set(testStart + 59)
		var handoffCalls atomic.Int64
		// First two handoff.now readings (step 1 and commit step) see 59.
		// Any third handoff.now reading or any keyring.now reading during
		// Accept advances the clock to expiry (60), which catches judging
		// the list at an earlier clock reading than the merge.
		d.requester.handoff.now = d.requester.lists.clock.over(func() time.Time {
			if handoffCalls.Add(1) >= 3 {
				d.fleet.clock.Set(testStart + 60)
			}
			return d.fleet.clock.Now()
		})
		d.requester.keyring.now = d.requester.lists.clock.over(func() time.Time {
			d.fleet.clock.Set(testStart + 60)
			return d.fleet.clock.Now()
		})

		result, err := d.requester.handoff.Accept(t.Context(), response)
		if err == nil && len(result.NewEpochs) > 0 {
			d.requester.keyring.mu.RLock()
			heldSince := d.requester.keyring.epochs[d.epoch.EpochID].heldSince
			d.requester.keyring.mu.RUnlock()
			if heldSince >= testStart+60 {
				t.Fatalf("merge ran at %d (at or past list expiry %d) after list was judged earlier", heldSince, testStart+60)
			}
		}
	})
}

// TestAcceptDoesNotImportFromSenderDroppedBeforeCommit checks that Accept
// re-checks the sender against the accepted list inside the commit step
// together with adopting the bundled list and merging:
//   - Outcome 1 (Accept first): Accept commits under L1 and imports the
//     epoch; Offer(L2) runs next, and any BuildRequest after Offer(L2)
//     lists the imported epoch in have.
//   - Outcome 2 (Offer first): Offer(L2) drops the sender, and Accept
//     refuses with digest_not_listed and imports nothing.
func TestAcceptDoesNotImportFromSenderDroppedBeforeCommit(t *testing.T) {
	t.Run("concurrent Offer while Accept holds commit step", func(t *testing.T) {
		d := newDuo(t)
		_, response := d.exchange(t)

		entered, resume := make(chan struct{}), make(chan struct{})
		var handoffCalls atomic.Int64
		var once atomic.Bool
		pause := func() {
			if once.CompareAndSwap(false, true) {
				close(entered)
				<-resume
			}
		}
		d.requester.handoff.now = d.requester.lists.clock.over(func() time.Time {
			if handoffCalls.Add(1) == 2 {
				pause()
			}
			return d.fleet.clock.Now()
		})
		d.requester.keyring.now = d.requester.lists.clock.over(func() time.Time {
			pause()
			return d.fleet.clock.Now()
		})

		type acceptResult struct {
			merged MergeResult
			err    error
		}
		acceptDone := make(chan acceptResult, 1)
		go func() {
			merged, err := d.requester.handoff.Accept(t.Context(), response)
			acceptDone <- acceptResult{merged, err}
		}()
		<-entered

		document, bundle := d.fleet.publishAt(testStart+1, d.requester.digest)
		offerDone := make(chan []byte, 1)
		go func() {
			d.requester.mustAccept(document, bundle)
			req, _ := d.requester.mustRequest()
			offerDone <- req
		}()

		var observedReq []byte
		finishedDuringPause := false
		select {
		case observedReq = <-offerDone:
			finishedDuringPause = true
		case <-time.After(pauseWindow):
		}
		close(resume)

		accepted := <-acceptDone
		if !finishedDuringPause {
			observedReq = <-offerDone
		}
		if finishedDuringPause {
			t.Errorf("Offer and BuildRequest completed while Accept held the commit step")
		}
		observed, err := decodeRequest(observedReq)
		if err != nil {
			t.Fatal(err)
		}
		list, err := ParseCustodyList(observed.listDocument)
		if err != nil || list.Contains(d.holder.digest) {
			t.Fatalf("newer list without sender was not observed")
		}
		if len(observed.have) == 0 && accepted.err == nil && len(accepted.merged.NewEpochs) > 0 {
			t.Fatalf("imported from dropped sender after publishing newer list without that sender and empty have: epochs=%d", len(accepted.merged.NewEpochs))
		}
	})

	t.Run("sender dropped during list verification before commit", func(t *testing.T) {
		d := newDuo(t)
		_, response := d.exchange(t)

		// Accept L2 (dropping the holder) while the bundled list's
		// signature is being verified outside the custody lock.
		document, bundle := d.fleet.publishAt(testStart+1, d.requester.digest)
		var dropped atomic.Bool
		d.fleet.signer.during = func() {
			if dropped.CompareAndSwap(false, true) {
				d.requester.mustAccept(document, bundle)
			}
		}
		defer func() { d.fleet.signer.during = nil }()

		merged, err := d.requester.handoff.Accept(t.Context(), response)
		if RefusalReason(err) != ReasonDigestNotListed {
			t.Fatalf("Accept after sender was dropped during verification: merged=%+v err=%v, want digest_not_listed", merged, err)
		}
		if len(merged.NewEpochs) != 0 || d.requester.keyring.Has(d.epoch.EpochID) {
			t.Fatalf("epoch was imported from dropped sender")
		}
	})
}

// Pairwise interleaving tests for every pair of
// {Offer, Create, Answer, Accept, BuildRequest, BuildDocument}
// where the order matters. Each test holds one operation inside its custody
// step, starts the other in its own goroutine, verifies the second waits
// until the first releases, and asserts the outcome matches one of the two
// allowed serial orders.

// TestInterleaveOfferAndCreate checks Offer vs Create.
// Allowed outcomes:
//  1. Create first: epoch is made with GenesisListIssuedAt == L1, then Offer
//     adopts L2 (which drops self).
//  2. Offer first: L2 is adopted, then Create is refused with self_not_listed.
func TestInterleaveOfferAndCreate(t *testing.T) {
	t.Run("Create paused while Offer drops self", func(t *testing.T) {
		fleet, a := soloInstance(t)
		l1IssuedAt := a.lists.latest().IssuedAt()

		fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 1 })
		a.keyring.now = a.lists.clock.over(fn)

		type createRes struct {
			rec EpochRecord
			err error
		}
		createDone := make(chan createRes, 1)
		go func() {
			rec, err := a.keyring.Create()
			createDone <- createRes{rec, err}
		}()
		<-entered

		l2Doc, l2Bundle := fleet.publishAt(testStart+1, testDigest("other"))
		offerDone := make(chan error, 1)
		go func() {
			_, err := a.lists.Offer(t.Context(), l2Doc, l2Bundle)
			offerDone <- err
		}()

		finishedDuringPause := false
		var offerErr error
		select {
		case offerErr = <-offerDone:
			finishedDuringPause = true
		case <-time.After(pauseWindow):
		}
		close(resume)

		created := <-createDone
		if !finishedDuringPause {
			offerErr = <-offerDone
		}
		if finishedDuringPause {
			t.Fatalf("Offer completed while Create held the custody lock: Create did not serialize list check and epoch insertion")
		}
		if offerErr != nil {
			t.Fatalf("Offer: %v", offerErr)
		}
		if created.err != nil || created.rec.GenesisListIssuedAt != l1IssuedAt {
			t.Fatalf("Create: rec=%+v err=%v, want genesis_list_issued_at=%d", created.rec, created.err, l1IssuedAt)
		}
	})

	t.Run("Offer paused while Create waits", func(t *testing.T) {
		fleet, a := soloInstance(t)
		l2Doc, l2Bundle := fleet.publishAt(testStart+1, testDigest("other"))

		fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 1 })
		a.lists.now = a.lists.clock.over(fn)

		offerDone := make(chan error, 1)
		go func() {
			_, err := a.lists.Offer(t.Context(), l2Doc, l2Bundle)
			offerDone <- err
		}()
		<-entered

		createDone := make(chan error, 1)
		go func() {
			_, err := a.keyring.Create()
			createDone <- err
		}()

		select {
		case err := <-createDone:
			close(resume)
			<-offerDone
			t.Fatalf("Create finished while Offer held the custody lock: err=%v", err)
		case <-time.After(pauseWindow):
		}
		close(resume)
		if err := <-offerDone; err != nil {
			t.Fatalf("Offer: %v", err)
		}
		if err := <-createDone; RefusalReason(err) != ReasonSelfNotListed {
			t.Fatalf("Create after Offer dropped self: err=%v, want self_not_listed", err)
		}
	})
}

// TestInterleaveOfferAndBuildRequest checks Offer vs BuildRequest.
// Allowed outcomes:
//  1. BuildRequest first: request carries L1, then Offer adopts L2.
//  2. Offer first: L2 is adopted, then BuildRequest carries L2.
func TestInterleaveOfferAndBuildRequest(t *testing.T) {
	fleet, a := soloInstance(t)
	l1IssuedAt := a.lists.latest().IssuedAt()
	l2Doc, l2Bundle := fleet.publishAt(testStart+1, a.digest)

	fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 1 })
	a.handoff.now = a.lists.clock.over(fn)

	reqDone := make(chan []byte, 1)
	go func() {
		msg, _ := a.mustRequest()
		reqDone <- msg
	}()
	<-entered

	offerDone := make(chan error, 1)
	go func() {
		_, err := a.lists.Offer(t.Context(), l2Doc, l2Bundle)
		offerDone <- err
	}()

	select {
	case err := <-offerDone:
		close(resume)
		<-reqDone
		t.Fatalf("Offer finished while BuildRequest held the custody lock: err=%v", err)
	case <-time.After(pauseWindow):
	}
	close(resume)

	msg := <-reqDone
	if err := <-offerDone; err != nil {
		t.Fatalf("Offer: %v", err)
	}
	req, err := decodeRequest(msg)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseCustodyList(req.listDocument)
	if err != nil || list.IssuedAt() != l1IssuedAt {
		t.Fatalf("BuildRequest list issued_at = %d (%v), want %d", list.IssuedAt(), err, l1IssuedAt)
	}
}

// TestInterleaveOfferAndBuildDocument checks Offer vs BuildDocument.
// Allowed outcomes:
//  1. BuildDocument first: document names L1, then Offer adopts L2.
//  2. Offer first: L2 is adopted, then document names L2.
func TestInterleaveOfferAndBuildDocument(t *testing.T) {
	fleet, a := soloInstance(t)
	a.mustCreate()
	l1IssuedAt := a.lists.latest().IssuedAt()
	l2Doc, l2Bundle := fleet.publishAt(testStart+1, a.digest)

	fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 1 })
	a.keyring.now = a.lists.clock.over(fn)

	docDone := make(chan []byte, 1)
	go func() {
		doc, err := BuildDocument(a.keyring, a.lists)
		if err != nil {
			t.Errorf("BuildDocument: %v", err)
		}
		docDone <- doc
	}()
	<-entered

	offerDone := make(chan error, 1)
	go func() {
		_, err := a.lists.Offer(t.Context(), l2Doc, l2Bundle)
		offerDone <- err
	}()

	select {
	case err := <-offerDone:
		close(resume)
		<-docDone
		t.Fatalf("Offer finished while BuildDocument held the custody lock: err=%v", err)
	case <-time.After(pauseWindow):
	}
	close(resume)

	rawDoc := <-docDone
	if err := <-offerDone; err != nil {
		t.Fatalf("Offer: %v", err)
	}
	var read readDocument
	if err := json.Unmarshal(rawDoc, &read); err != nil {
		t.Fatal(err)
	}
	if read.CustodyList.IssuedAt != l1IssuedAt {
		t.Fatalf("BuildDocument custody_list.issued_at = %d, want %d", read.CustodyList.IssuedAt, l1IssuedAt)
	}
}

// TestInterleaveCreateAndAnswer checks Create vs Answer.
// Allowed outcomes:
//  1. Answer first: response carries only E1, then Create adds E2.
//  2. Create first: E2 is created, then Answer carries both E1 and E2.
func TestInterleaveCreateAndAnswer(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("a"))
	holder := fleet.startWith("h", testDigest("a"), "us-central1-a", document, bundle)
	requester := fleet.startWith("r", testDigest("a"), "europe-west4-b", document, bundle)
	epoch := holder.mustCreate()
	request, _ := requester.mustRequest()
	token := holder.token()

	fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 2 })
	holder.handoff.now = holder.lists.clock.over(fn)

	respDone := make(chan []byte, 1)
	go func() {
		resp, _, err := holder.handoff.Answer(t.Context(), request, token)
		if err != nil {
			t.Errorf("Answer: %v", err)
		}
		respDone <- resp
	}()
	<-entered

	createDone := make(chan EpochRecord, 1)
	go func() {
		createDone <- holder.mustCreate()
	}()

	select {
	case <-createDone:
		close(resume)
		<-respDone
		t.Fatalf("Create finished while Answer held the custody lock")
	case <-time.After(pauseWindow):
	}
	close(resume)

	resp := <-respDone
	second := <-createDone
	merged := requester.mustMerge(resp)
	if len(merged.NewEpochs) != 1 || merged.NewEpochs[0] != epoch.EpochID {
		t.Fatalf("Answer exported %v, want only E1 (%s)", merged.NewEpochs, epoch.EpochID)
	}
	if requester.keyring.Has(second.EpochID) {
		t.Fatalf("Answer included E2 created after Answer held the lock")
	}
}

// TestInterleaveCreateAndAccept checks Create vs Accept.
// Allowed outcomes:
//  1. Accept first: Accept adopts L2 (dropping self) and merges donor's
//     epoch; Create then refuses with self_not_listed.
//  2. Create first: Create makes an epoch under L1; Accept then adopts L2
//     and merges donor's epoch.
func TestInterleaveCreateAndAccept(t *testing.T) {
	d := newDuo(t)
	// Donor has L2 which drops requester's digest; requester still has L1
	// naming both, so requester accepts donor's response and adopts L2.
	l2Doc, l2Bundle := d.fleet.publishAt(testStart+1, d.holder.digest)
	d.holder.mustAccept(l2Doc, l2Bundle)
	request, _ := d.requester.mustRequest()
	// Build a valid bundle carrying L2 and donor's epoch.
	var reqWire requestWire
	if err := decodeStrict(request, maxRequestBytes, &reqWire); err != nil {
		t.Fatal(err)
	}
	eDonor := testEpoch{record: recordAt(testStart, 0x42), seed: seedBytes(0x42)}
	response := sendBundle(t, d.holder, d.requester, reqWire.RequestID, bundleText(t, []testEpoch{eDonor}, l2Doc, l2Bundle))

	fn, entered, resume := pauseOnce(d.fleet.clock, func(n int) bool { return n == 2 })
	d.requester.handoff.now = d.requester.lists.clock.over(fn)

	acceptDone := make(chan error, 1)
	go func() {
		_, err := d.requester.handoff.Accept(t.Context(), response)
		acceptDone <- err
	}()
	<-entered

	createDone := make(chan error, 1)
	go func() {
		_, err := d.requester.keyring.Create()
		createDone <- err
	}()

	select {
	case err := <-createDone:
		close(resume)
		<-acceptDone
		t.Fatalf("Create finished while Accept held the custody lock: err=%v", err)
	case <-time.After(pauseWindow):
	}
	close(resume)

	if err := <-acceptDone; err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if err := <-createDone; RefusalReason(err) != ReasonSelfNotListed {
		t.Fatalf("Create after Accept adopted L2 without self: err=%v, want self_not_listed", err)
	}
}

// TestInterleaveCreateAndBuildRequest checks Create vs BuildRequest.
// Allowed outcomes:
//  1. Create first: epoch is added, then BuildRequest lists it in have.
//  2. BuildRequest first: have does not list the epoch, then Create adds it.
func TestInterleaveCreateAndBuildRequest(t *testing.T) {
	fleet, a := soloInstance(t)

	fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 1 })
	a.keyring.now = a.lists.clock.over(fn)

	createDone := make(chan EpochRecord, 1)
	go func() {
		createDone <- a.mustCreate()
	}()
	<-entered

	reqDone := make(chan []byte, 1)
	go func() {
		msg, _ := a.mustRequest()
		reqDone <- msg
	}()

	select {
	case <-reqDone:
		close(resume)
		<-createDone
		t.Fatalf("BuildRequest finished while Create held the custody lock")
	case <-time.After(pauseWindow):
	}
	close(resume)

	rec := <-createDone
	msg := <-reqDone
	req, err := decodeRequest(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(req.have) != 1 || req.have[0] != rec.EpochID {
		t.Fatalf("BuildRequest after Create: have=%v, want [%s]", req.have, rec.EpochID)
	}
}

// TestInterleaveCreateAndBuildDocument checks Create vs BuildDocument.
// Allowed outcomes:
//  1. Create first: epoch is added, then BuildDocument includes it.
//  2. BuildDocument first: document has only earlier epochs, then Create adds it.
func TestInterleaveCreateAndBuildDocument(t *testing.T) {
	fleet, a := soloInstance(t)
	first := a.mustCreate()

	fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 1 })
	a.keyring.now = a.lists.clock.over(fn)

	createDone := make(chan EpochRecord, 1)
	go func() {
		createDone <- a.mustCreate()
	}()
	<-entered

	docDone := make(chan []byte, 1)
	go func() {
		doc, err := BuildDocument(a.keyring, a.lists)
		if err != nil {
			t.Errorf("BuildDocument: %v", err)
		}
		docDone <- doc
	}()

	select {
	case <-docDone:
		close(resume)
		<-createDone
		t.Fatalf("BuildDocument finished while Create held the custody lock")
	case <-time.After(pauseWindow):
	}
	close(resume)

	second := <-createDone
	rawDoc := <-docDone
	var read readDocument
	if err := json.Unmarshal(rawDoc, &read); err != nil {
		t.Fatal(err)
	}
	if len(read.Pending) != 2 {
		t.Fatalf("BuildDocument after Create has %d pending epochs, want 2 (%s and %s)", len(read.Pending), first.EpochID, second.EpochID)
	}
}

// TestInterleaveAnswerAndAccept checks Answer vs Accept on the same instance.
// Allowed outcomes:
//  1. Answer first: Answer exports only E1 under L1 to peer C (never E2),
//     then Accept adopts L2 (dropping C) and merges E2.
//  2. Accept first: Accept adopts L2 and merges E2, then Answer refuses C
//     with digest_not_listed.
func TestInterleaveAnswerAndAccept(t *testing.T) {
	fleet := newTestFleet(t)
	bOnlyDoc, bOnlyBundle := fleet.publishAt(testStart-1, testDigest("b"))
	l1Doc, l1Bundle := fleet.publish(testDigest("a"), testDigest("b"), testDigest("c"))
	a := fleet.startWith("a", testDigest("a"), "us-central1-a", l1Doc, l1Bundle)
	b := fleet.startWith("b", testDigest("b"), "europe-west4-b", bOnlyDoc, bOnlyBundle)
	e1 := b.mustCreate()
	b.mustAccept(l1Doc, l1Bundle)
	c := fleet.startWith("c", testDigest("c"), "asia-northeast1-c", l1Doc, l1Bundle)

	// A creates E2 under its own single-image list, then adopts L2 (dropping C)
	// and prepares a response to B.
	aOnlyDoc, aOnlyBundle := fleet.publishAt(testStart+1, testDigest("a"))
	a.mustAccept(aOnlyDoc, aOnlyBundle)
	e2 := a.mustCreate()
	l2Doc, l2Bundle := fleet.publishAt(testStart+2, testDigest("a"), testDigest("b"))
	a.mustAccept(l2Doc, l2Bundle)
	reqFromB, _ := b.mustRequest()
	respFromA := a.mustAnswer(reqFromB)

	reqFromC, _ := c.mustRequest()
	bToken := b.token()

	// Pause B's Answer inside its custody lock, then launch B's Accept.
	fn, entered, resume := pauseOnce(fleet.clock, func(n int) bool { return n == 2 })
	b.handoff.now = b.lists.clock.over(fn)

	type ansRes struct {
		resp []byte
		err  error
	}
	ansDone := make(chan ansRes, 1)
	go func() {
		resp, _, err := b.handoff.Answer(t.Context(), reqFromC, bToken)
		ansDone <- ansRes{resp, err}
	}()
	<-entered

	accDone := make(chan error, 1)
	go func() {
		_, err := b.handoff.Accept(t.Context(), respFromA)
		accDone <- err
	}()

	select {
	case err := <-accDone:
		close(resume)
		<-ansDone
		t.Fatalf("Accept finished while Answer held the custody lock: err=%v", err)
	case <-time.After(pauseWindow):
	}
	close(resume)

	ans := <-ansDone
	if err := <-accDone; err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if ans.err != nil {
		t.Fatalf("Answer: %v", ans.err)
	}
	merged := c.mustMerge(ans.resp)
	if len(merged.NewEpochs) != 1 || merged.NewEpochs[0] != e1.EpochID || c.keyring.Has(e2.EpochID) {
		t.Fatalf("C imported %v (has E2=%v), want only E1 (%s)", merged.NewEpochs, c.keyring.Has(e2.EpochID), e1.EpochID)
	}
}

// TestInterleaveAnswerAndBuildDocument checks Answer vs BuildDocument.
// Allowed outcomes:
//  1. Answer first: Answer records the requester's region as heard before
//     BuildDocument checks spread, so the epoch stays pending.
//  2. BuildDocument first: BuildDocument sees no other heard region and
//     advertises the epoch, then Answer records the requester's region.
func TestInterleaveAnswerAndBuildDocument(t *testing.T) {
	d := newDuo(t)
	d.fleet.clock.Advance(30 * minute)
	request, _ := d.requester.mustRequest()
	token := d.holder.token()

	fn, entered, resume := pauseOnce(d.fleet.clock, func(n int) bool { return n == 2 })
	d.holder.handoff.now = d.holder.lists.clock.over(fn)

	ansDone := make(chan error, 1)
	go func() {
		_, _, err := d.holder.handoff.Answer(t.Context(), request, token)
		ansDone <- err
	}()
	<-entered

	docDone := make(chan []byte, 1)
	go func() {
		doc, err := BuildDocument(d.holder.keyring, d.holder.lists)
		if err != nil {
			t.Errorf("BuildDocument: %v", err)
		}
		docDone <- doc
	}()

	select {
	case <-docDone:
		close(resume)
		<-ansDone
		t.Fatalf("BuildDocument finished while Answer held the custody lock")
	case <-time.After(pauseWindow):
	}
	close(resume)

	if err := <-ansDone; err != nil {
		t.Fatalf("Answer: %v", err)
	}
	rawDoc := <-docDone
	var read readDocument
	if err := json.Unmarshal(rawDoc, &read); err != nil {
		t.Fatal(err)
	}
	// Answer ran first and recorded europe-west4 without d.epoch, so
	// BuildDocument must keep d.epoch pending.
	if len(read.Epochs) != 0 || len(read.Pending) != 1 {
		t.Fatalf("BuildDocument after Answer heard a new region: advertised=%d pending=%d, want 0 and 1", len(read.Epochs), len(read.Pending))
	}
}

// TestInterleaveAcceptAndBuildRequest checks Accept vs BuildRequest.
// Allowed outcomes:
//  1. BuildRequest first: request carries L1 and empty have.
//  2. Accept first: request carries L2 and have listing the imported epoch.
//
// A request must never carry L2 together with an empty have, nor L1 with
// the imported epoch.
func TestInterleaveAcceptAndBuildRequest(t *testing.T) {
	d := newDuo(t)
	l2Doc, l2Bundle := d.fleet.publishAt(testStart+1, d.holder.digest, d.requester.digest)
	d.holder.mustAccept(l2Doc, l2Bundle)
	_, response := d.exchange(t)

	fn, entered, resume := pauseOnce(d.fleet.clock, func(n int) bool { return n == 2 })
	d.requester.handoff.now = d.requester.lists.clock.over(fn)

	accDone := make(chan error, 1)
	go func() {
		_, err := d.requester.handoff.Accept(t.Context(), response)
		accDone <- err
	}()
	<-entered

	reqDone := make(chan []byte, 1)
	go func() {
		msg, _ := d.requester.mustRequest()
		reqDone <- msg
	}()

	select {
	case <-reqDone:
		close(resume)
		<-accDone
		t.Fatalf("BuildRequest finished while Accept held the custody lock")
	case <-time.After(pauseWindow):
	}
	close(resume)

	if err := <-accDone; err != nil {
		t.Fatalf("Accept: %v", err)
	}
	req, err := decodeRequest(<-reqDone)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ParseCustodyList(req.listDocument)
	if err != nil {
		t.Fatal(err)
	}
	if list.IssuedAt() != testStart+1 || len(req.have) != 1 || req.have[0] != d.epoch.EpochID {
		t.Fatalf("BuildRequest after Accept: list=%d have=%v, want list=%d and [%s]", list.IssuedAt(), req.have, testStart+1, d.epoch.EpochID)
	}
}

// TestInterleaveAcceptAndBuildDocument checks Accept vs BuildDocument.
// Allowed outcomes:
//  1. BuildDocument first: document names L1 and lists only E1.
//  2. Accept first: document names L2 and lists both E1 and E2.
//
// A document must never name L2 together with only E1, nor L1 with E2.
func TestInterleaveAcceptAndBuildDocument(t *testing.T) {
	fleet := newTestFleet(t)
	hOnlyDoc, hOnlyBundle := fleet.publishAt(testStart-2, testDigest("h"))
	rOnlyDoc, rOnlyBundle := fleet.publishAt(testStart-1, testDigest("r"))
	l1Doc, l1Bundle := fleet.publish(testDigest("h"), testDigest("r"))
	holder := fleet.startWith("h", testDigest("h"), "us-central1-a", hOnlyDoc, hOnlyBundle)
	epoch := holder.mustCreate()
	holder.mustAccept(l1Doc, l1Bundle)
	requester := fleet.startWith("r", testDigest("r"), "europe-west4-b", rOnlyDoc, rOnlyBundle)
	e1 := requester.mustCreate()
	requester.mustAccept(l1Doc, l1Bundle)
	d := &duo{fleet: fleet, holder: holder, requester: requester, epoch: epoch, document: l1Doc, bundle: l1Bundle}
	l2Doc, l2Bundle := d.fleet.publishAt(testStart+1, d.holder.digest, d.requester.digest)
	d.holder.mustAccept(l2Doc, l2Bundle)
	_, response := d.exchange(t)

	fn, entered, resume := pauseOnce(d.fleet.clock, func(n int) bool { return n == 2 })
	d.requester.handoff.now = d.requester.lists.clock.over(fn)

	accDone := make(chan error, 1)
	go func() {
		_, err := d.requester.handoff.Accept(t.Context(), response)
		accDone <- err
	}()
	<-entered

	docDone := make(chan []byte, 1)
	go func() {
		doc, err := BuildDocument(d.requester.keyring, d.requester.lists)
		if err != nil {
			t.Errorf("BuildDocument: %v", err)
		}
		docDone <- doc
	}()

	select {
	case <-docDone:
		close(resume)
		<-accDone
		t.Fatalf("BuildDocument finished while Accept held the custody lock")
	case <-time.After(pauseWindow):
	}
	close(resume)

	if err := <-accDone; err != nil {
		t.Fatalf("Accept: %v", err)
	}
	var read readDocument
	if err := json.Unmarshal(<-docDone, &read); err != nil {
		t.Fatal(err)
	}
	if read.CustodyList.IssuedAt != testStart+1 || len(read.Pending) != 2 {
		t.Fatalf("BuildDocument after Accept: list=%d pending=%d, want list=%d and 2 epochs (%s, %s)",
			read.CustodyList.IssuedAt, len(read.Pending), testStart+1, e1.EpochID, d.epoch.EpochID)
	}
}

// TestConcurrentSixOperationsPreserveInvariants runs Offer, Create, Answer,
// Accept, BuildRequest and BuildDocument from many goroutines for several
// thousand operations under -race with a time limit, and verifies:
//   - no epoch is held by an instance whose accepted list, at the moment it
//     imported that epoch, did not name the donor;
//   - every held epoch's genesis_list_issued_at is at most the holder's
//     accepted list's issue time;
//   - no call is stuck (every goroutine finishes within the time limit).
func TestConcurrentSixOperationsPreserveInvariants(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	clock := newFakeClock()
	launcher := newTestLauncher(clock)
	signer := newTestSigner()

	imgA, imgB, imgC := testDigest("stress-a"), testDigest("stress-b"), testDigest("stress-c")
	makeList := func(issuedAt int64, digests ...string) ([]byte, []byte) {
		doc := listDocument(issuedAt, issuedAt+listLifetime, digests...)
		return doc, signer.sign(gcpWorkflow, doc, issuedAt)
	}
	// Lists shrink monotonically: L1 names A,B,C; L2 drops C; L3 drops B.
	l1Doc, l1Bundle := makeList(testStart, imgA, imgB, imgC)
	l2Doc, l2Bundle := makeList(testStart+1, imgA, imgB)
	l3Doc, l3Bundle := makeList(testStart+2, imgA)

	type node struct {
		name     string
		digest   string
		zone     string
		identity *Identity
		lists    *ListState
		keyring  *Keyring
		handoff  *Handoff
		token    []byte
	}
	startNode := func(name, digest, zone string) *node {
		rnd := newTestRand("stress-" + name)
		id, err := NewIdentity(rnd)
		if err != nil {
			t.Fatal(err)
		}
		lists, err := NewListState(digest, signer, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		seedDoc, seedBundle := makeList(testStart-1, digest)
		if adopted, err := lists.Offer(ctx, seedDoc, seedBundle); err != nil || !adopted {
			t.Fatalf("%s: Offer seed list: adopted=%v err=%v", name, adopted, err)
		}
		kr, err := NewKeyring(KeyringOptions{Now: clock.Now, Rand: rnd, SelfDigest: digest, SelfZone: zone, Lists: lists})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := kr.Create(); err != nil {
			t.Fatalf("%s: seed Create: %v", name, err)
		}
		if adopted, err := lists.Offer(ctx, l1Doc, l1Bundle); err != nil || !adopted {
			t.Fatalf("%s: Offer L1: adopted=%v err=%v", name, adopted, err)
		}
		ho, err := NewHandoff(HandoffOptions{
			Identity: id, Keyring: kr, Lists: lists, Tokens: launcher, Now: clock.Now, Rand: rnd,
		})
		if err != nil {
			t.Fatal(err)
		}
		tok := launcher.mint(AudiencePeer, digest, zone, "vm-"+name, id.Binding())
		return &node{name: name, digest: digest, zone: zone, identity: id, lists: lists, keyring: kr, handoff: ho, token: tok}
	}

	a := startNode("a", imgA, "us-central1-a")
	b := startNode("b", imgB, "europe-west4-b")
	c := startNode("c", imgC, "asia-northeast1-c")
	nodes := []*node{a, b, c}

	// Shared mailboxes of recent requests and responses so goroutines can
	// exchange messages concurrently.
	type reqMsg struct {
		from *node
		raw  []byte
	}
	type respMsg struct {
		to   *node
		from *node
		raw  []byte
	}
	var reqMu sync.Mutex
	var reqs []reqMsg
	var respMu sync.Mutex
	var resps []respMsg

	// Track whether a node had already been observed at a list dropping a
	// donor before an Accept call even began.
	var cDroppedOnA, cDroppedOnB, bDroppedOnA atomic.Bool

	var errMu sync.Mutex
	var firstErr error
	recordErr := func(format string, args ...any) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = fmt.Errorf(format, args...)
		}
		errMu.Unlock()
	}

	const roundsPerWorker = 200
	var wg sync.WaitGroup

	// offered[i] is set when node i's Offer worker has ended, and with it
	// the node's list is L3. madeBy[i] counts the epochs node i made while
	// the workers ran.
	var offered [3]atomic.Bool
	var madeBy [3]atomic.Int32

	// 3 goroutines running BuildRequest across all nodes.
	for _, n := range nodes {
		wg.Add(1)
		go func(n *node) {
			defer wg.Done()
			for range roundsPerWorker {
				msg, _, err := n.handoff.BuildRequest(n.token)
				if err != nil {
					recordErr("%s BuildRequest: %v", n.name, err)
					return
				}
				reqMu.Lock()
				if len(reqs) >= 64 {
					reqs = reqs[1:]
				}
				reqs = append(reqs, reqMsg{from: n, raw: msg})
				reqMu.Unlock()
			}
		}(n)
	}

	// 3 goroutines running BuildDocument across all nodes.
	for _, n := range nodes {
		wg.Add(1)
		go func(n *node) {
			defer wg.Done()
			for range roundsPerWorker {
				raw, err := BuildDocument(n.keyring, n.lists)
				if err != nil {
					if errors.Is(err, ErrNothingToPublish) {
						continue
					}
					recordErr("%s BuildDocument: %v", n.name, err)
					return
				}
				var read readDocument
				if err := json.Unmarshal(raw, &read); err != nil {
					recordErr("%s unmarshal document: %v", n.name, err)
					return
				}
				for _, ep := range read.Epochs {
					if ep.GenesisListIssuedAt > read.CustodyList.IssuedAt {
						recordErr("%s document shows epoch genesis_list_issued_at=%d > custody_list.issued_at=%d",
							n.name, ep.GenesisListIssuedAt, read.CustodyList.IssuedAt)
						return
					}
				}
			}
		}(n)
	}

	// 3 goroutines running Create across all nodes (small cap per node so
	// bundles stay compact while exercising Create heavily against Offer).
	// An epoch is made only under a list that names the maker's image
	// alone, and of the three lists that is L3, for a. So each worker goes
	// on for as long as its node's lists are still advancing, and makes one
	// attempt more: a's creations then run against the other five
	// operations, and b and c make nothing at all.
	for idx, n := range nodes {
		wg.Add(1)
		go func(idx int, n *node) {
			defer wg.Done()
			made := 0
			for i := 0; ctx.Err() == nil; i++ {
				last := i >= roundsPerWorker && offered[idx].Load()
				if !last && made >= 12 && (i%25 != 0 || made >= 20) {
					if i >= roundsPerWorker {
						runtime.Gosched()
					}
					continue
				}
				rec, err := n.keyring.Create()
				switch reason := RefusalReason(err); {
				case err == nil:
					made++
					madeBy[idx].Add(1)
					if latest := n.lists.latest(); rec.GenesisListIssuedAt > latest.IssuedAt() {
						recordErr("%s Create made epoch with genesis_list_issued_at=%d > latest=%d",
							n.name, rec.GenesisListIssuedAt, latest.IssuedAt())
						return
					}
					if n != a || rec.GenesisListIssuedAt != testStart+2 {
						recordErr("%s Create made an epoch under list %d: only a may, under L3",
							n.name, rec.GenesisListIssuedAt)
						return
					}
				case reason != ReasonSelfNotListed && reason != ReasonListTransitional && reason != ReasonCapacity:
					recordErr("%s Create unexpected err: %v", n.name, err)
					return
				}
				if last {
					return
				}
				if i >= roundsPerWorker {
					runtime.Gosched()
				}
			}
		}(idx, n)
	}

	// 3 goroutines running Offer across all nodes, advancing lists partway
	// through the run so L1, L2 and L3 overlap with hand-offs and Create.
	for idx, n := range nodes {
		wg.Add(1)
		go func(idx int, n *node) {
			defer wg.Done()
			defer offered[idx].Store(true)
			for i := range roundsPerWorker {
				var doc, bundle []byte
				switch {
				case i < roundsPerWorker/3:
					doc, bundle = l1Doc, l1Bundle
				case i < 2*roundsPerWorker/3:
					doc, bundle = l2Doc, l2Bundle
				default:
					doc, bundle = l3Doc, l3Bundle
				}
				if _, err := n.lists.Offer(ctx, doc, bundle); err != nil && RefusalReason(err) != ReasonListStale {
					recordErr("%s Offer: %v", n.name, err)
					return
				}
				if latest := n.lists.latest(); latest != nil {
					if n == a && !latest.Contains(imgC) {
						cDroppedOnA.Store(true)
					}
					if n == b && !latest.Contains(imgC) {
						cDroppedOnB.Store(true)
					}
					if n == a && !latest.Contains(imgB) {
						bDroppedOnA.Store(true)
					}
				}
			}
		}(idx, n)
	}

	// 3 goroutines running Answer across all nodes.
	for _, n := range nodes {
		wg.Add(1)
		go func(n *node) {
			defer wg.Done()
			for i := range roundsPerWorker {
				reqMu.Lock()
				var chosen reqMsg
				if len(reqs) > 0 {
					chosen = reqs[i%len(reqs)]
				}
				reqMu.Unlock()
				if chosen.raw == nil {
					continue
				}
				resp, _, err := n.handoff.Answer(ctx, chosen.raw, n.token)
				if err != nil {
					continue
				}
				respMu.Lock()
				if len(resps) >= 64 {
					resps = resps[1:]
				}
				resps = append(resps, respMsg{to: chosen.from, from: n, raw: resp})
				respMu.Unlock()
			}
		}(n)
	}

	// 3 goroutines running Accept across all nodes.
	for _, n := range nodes {
		wg.Add(1)
		go func(n *node) {
			defer wg.Done()
			for i := range roundsPerWorker {
				respMu.Lock()
				var chosen respMsg
				for k := len(resps) - 1; k >= 0; k-- {
					if resps[k].to == n {
						chosen = resps[k]
						break
					}
				}
				respMu.Unlock()
				if chosen.raw == nil {
					if i%10 == 0 {
						time.Sleep(time.Millisecond)
					}
					continue
				}
				// Check whether the donor had already been dropped on n
				// BEFORE Accept even started.
				donorDroppedBefore := false
				if latest := n.lists.latest(); latest != nil && !latest.Contains(chosen.from.digest) {
					donorDroppedBefore = true
				}
				if n == a && chosen.from == c && cDroppedOnA.Load() {
					donorDroppedBefore = true
				}
				if n == b && chosen.from == c && cDroppedOnB.Load() {
					donorDroppedBefore = true
				}
				if n == a && chosen.from == b && bDroppedOnA.Load() {
					donorDroppedBefore = true
				}
				merged, err := n.handoff.Accept(ctx, chosen.raw)
				if err != nil {
					continue
				}
				if donorDroppedBefore && len(merged.NewEpochs) > 0 {
					recordErr("%s imported %d epochs from %s after %s was already dropped",
						n.name, len(merged.NewEpochs), chosen.from.name, chosen.from.name)
					return
				}
			}
		}(n)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("concurrent operations did not finish within the time limit")
	}

	if firstErr != nil {
		t.Fatal(firstErr)
	}
	// The create workers ran against the other five: a made epochs under L3.
	// That b and c made none is checked where an epoch is made.
	if madeBy[0].Load() == 0 {
		t.Fatal("a made no epoch under the list that names its image alone")
	}
	t.Logf("epochs made while the workers ran: a=%d b=%d c=%d", madeBy[0].Load(), madeBy[1].Load(), madeBy[2].Load())

	// A second boot of image a, for what the three nodes above cannot show
	// once L3 is accepted. L3 names image a alone, so an epoch that a made
	// while the workers ran could go to no other instance. Here both boots
	// make epochs under L3, one at a time, and each new epoch must reach
	// the other boot while the other five operations run on all four nodes.
	// b and c ask, answer and try to make epochs throughout: nobody answers
	// them, nothing is taken in from them, and they make nothing.
	a2 := startNode("a2", imgA, "us-east4-c")
	if adopted, err := a2.lists.Offer(ctx, l3Doc, l3Bundle); err != nil || !adopted {
		t.Fatalf("a2: Offer L3: adopted=%v err=%v", adopted, err)
	}
	nodes = append(nodes, a2)
	for _, n := range nodes {
		if latest := n.lists.latest(); latest == nil || latest.IssuedAt() != testStart+2 {
			t.Fatalf("%s has not accepted L3 before the second boot's phase", n.name)
		}
	}
	bootsCtx, bootsCancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer bootsCancel()
	const (
		perBoot = 8
		// A boot of image a asks b and c this many times each. Each such
		// answer is one more request that b or c remembers, and the clock
		// of this test does not move, so the number is kept small.
		asksOfDropped = 10
	)
	var (
		others, makers sync.WaitGroup
		stop           = make(chan struct{})
		offers         = make([]atomic.Int64, len(nodes))
		documents      = make([]atomic.Int64, len(nodes))
		asks           = make([]atomic.Int64, len(nodes))
		handed         atomic.Int64
	)
	failed := func() bool {
		errMu.Lock()
		defer errMu.Unlock()
		return firstErr != nil
	}
	running := func() bool {
		select {
		case <-stop:
			return false
		default:
			return bootsCtx.Err() == nil
		}
	}
	// until waits for a condition that the workers bring about. It gives up
	// when a worker has reported an error or the time limit has passed.
	until := func(cond func() bool) bool {
		for !cond() {
			if bootsCtx.Err() != nil || failed() {
				return false
			}
			time.Sleep(200 * time.Microsecond)
		}
		return true
	}
	// passed says whether every worker of every node has finished a round
	// since the counts in since were read.
	counts := func() [][3]int64 {
		out := make([][3]int64, len(nodes))
		for i := range nodes {
			out[i] = [3]int64{offers[i].Load(), documents[i].Load(), asks[i].Load()}
		}
		return out
	}
	passed := func(since [][3]int64) bool {
		for i, now := range counts() {
			for k := range now {
				if now[k] <= since[i][k] {
					return false
				}
			}
		}
		return true
	}
	otherBoot := func(n *node) *node {
		if n == a {
			return a2
		}
		return a
	}

	for idx, n := range nodes {
		// Offer: the three lists again and again. None is newer than L3.
		others.Add(1)
		go func(idx int, n *node) {
			defer others.Done()
			lists := [][2][]byte{{l1Doc, l1Bundle}, {l2Doc, l2Bundle}, {l3Doc, l3Bundle}}
			for i := 0; running(); i++ {
				adopted, err := n.lists.Offer(bootsCtx, lists[i%len(lists)][0], lists[i%len(lists)][1])
				if bootsCtx.Err() != nil {
					return
				}
				if adopted || (err != nil && RefusalReason(err) != ReasonListStale) {
					recordErr("%s Offer beside the second boot: adopted=%v err=%v", n.name, adopted, err)
					return
				}
				offers[idx].Add(1)
				runtime.Gosched()
			}
		}(idx, n)

		// BuildDocument.
		others.Add(1)
		go func(idx int, n *node) {
			defer others.Done()
			for running() {
				raw, err := BuildDocument(n.keyring, n.lists)
				if err != nil && !errors.Is(err, ErrNothingToPublish) {
					recordErr("%s BuildDocument beside the second boot: %v", n.name, err)
					return
				}
				if err == nil {
					var read readDocument
					if err := json.Unmarshal(raw, &read); err != nil {
						recordErr("%s unmarshal document beside the second boot: %v", n.name, err)
						return
					}
					for _, ep := range read.Epochs {
						if ep.GenesisListIssuedAt > read.CustodyList.IssuedAt {
							recordErr("%s document shows epoch genesis_list_issued_at=%d > custody_list.issued_at=%d",
								n.name, ep.GenesisListIssuedAt, read.CustodyList.IssuedAt)
							return
						}
					}
				}
				documents[idx].Add(1)
				runtime.Gosched()
			}
		}(idx, n)

		// BuildRequest, another node's Answer, and Accept. A boot of image a
		// asks the other boot, and b and c a few times. b and c ask every
		// other node in turn, and try to make an epoch.
		others.Add(1)
		go func(idx int, n *node) {
			defer others.Done()
			for i := 0; running(); i++ {
				runtime.Gosched()
				var p *node
				switch {
				case n.digest != imgA:
					p = nodes[(idx+1+i%(len(nodes)-1))%len(nodes)]
				case i < 4*asksOfDropped:
					p = []*node{otherBoot(n), b, otherBoot(n), c}[i%4]
				default:
					p = otherBoot(n)
				}
				msg, _, err := n.handoff.BuildRequest(n.token)
				if err != nil {
					recordErr("%s BuildRequest beside the second boot: %v", n.name, err)
					return
				}
				resp, _, err := p.handoff.Answer(bootsCtx, msg, p.token)
				if bootsCtx.Err() != nil {
					return
				}
				if n.digest != imgA {
					if RefusalReason(err) != ReasonDigestNotListed {
						recordErr("%s asked %s under L3, which does not name its image: err=%v, want digest_not_listed", n.name, p.name, err)
						return
					}
					if _, err := n.keyring.Create(); RefusalReason(err) != ReasonSelfNotListed {
						recordErr("%s Create under L3, which does not name its image: err=%v, want self_not_listed", n.name, err)
						return
					}
					asks[idx].Add(1)
					continue
				}
				if errors.Is(err, ErrNothingNew) {
					asks[idx].Add(1)
					continue
				}
				if err != nil {
					recordErr("%s did not answer %s under L3: %v", p.name, n.name, err)
					return
				}
				merged, err := n.handoff.Accept(bootsCtx, resp)
				if bootsCtx.Err() != nil {
					return
				}
				if p.digest != imgA {
					if RefusalReason(err) != ReasonDigestNotListed || len(merged.NewEpochs) != 0 {
						recordErr("%s took the response of %s under L3, which does not name its image: new=%d err=%v",
							n.name, p.name, len(merged.NewEpochs), err)
						return
					}
					asks[idx].Add(1)
					continue
				}
				if err != nil {
					recordErr("%s did not accept the response of %s under L3: %v", n.name, p.name, err)
					return
				}
				handed.Add(int64(len(merged.NewEpochs)))
				asks[idx].Add(1)
			}
		}(idx, n)
	}

	// The other five operations are running on every node before the first
	// epoch is made, and they stop only after the last one has been handed
	// over.
	var (
		started   bool
		made      [2]atomic.Int32
		bootsDone = make(chan struct{})
	)
	go func() {
		defer close(bootsDone)
		started = until(func() bool { return passed(make([][3]int64, len(nodes))) })
		if started {
			for k, n := range []*node{a, a2} {
				makers.Add(1)
				go func(k int, n *node) {
					defer makers.Done()
					for range perBoot {
						rec, err := n.keyring.Create()
						if err != nil || rec.GenesisListIssuedAt != testStart+2 {
							recordErr("%s Create under L3, which names its image alone: list=%d err=%v", n.name, rec.GenesisListIssuedAt, err)
							return
						}
						// Read once the epoch is stored: a round counted from
						// here on ends after the epoch was made.
						since := counts()
						// The other boot takes the new epoch, and every worker
						// of every node finishes a round that was not over when
						// the epoch was made.
						other := otherBoot(n)
						if !until(func() bool {
							return slices.Contains(other.keyring.heldIDs(clock.Now().Unix()), rec.EpochID) && passed(since)
						}) {
							recordErr("%s made epoch %s under L3 and %s did not take it while the other operations ran", n.name, rec.EpochID, other.name)
							return
						}
						made[k].Add(1)
					}
				}(k, n)
			}
			makers.Wait()
		}
		close(stop)
		others.Wait()
	}()
	// A worker that never returns shows as this time limit, not as the
	// package's. When the limit passes the workers stop by themselves and
	// report what they were waiting for: that report is given a moment.
	select {
	case <-bootsDone:
	case <-bootsCtx.Done():
		select {
		case <-bootsDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("the second boot's phase did not finish within the time limit")
		}
	}
	if !started {
		recordErr("the other five operations did not all run beside the second boot")
	}
	if firstErr != nil {
		t.Fatal(firstErr)
	}
	// Every epoch made here went from one boot to the other through Accept.
	if made[0].Load() != perBoot || made[1].Load() != perBoot || handed.Load() < 2*perBoot {
		t.Fatalf("beside the second boot: a made %d, a2 made %d, %d epochs were handed over; want %d, %d and at least %d",
			made[0].Load(), made[1].Load(), handed.Load(), perBoot, perBoot, 2*perBoot)
	}
	t.Logf("beside the second boot: %d epochs handed over; rounds of offers, documents and requests on a: %v", handed.Load(), counts()[0])

	// Final invariant checks on every node:
	//  1. Every held epoch's genesis_list_issued_at <= holder's accepted list's issued_at.
	//  2. No node holds an epoch created under a list that did not name that node
	//     (since lists only shrink from L1 -> L2 -> L3, C can never hold an epoch
	//     with genesis_list_issued_at >= L2, and B can never hold one >= L3).
	for _, n := range nodes {
		accepted := n.lists.latest()
		if accepted == nil {
			t.Fatalf("%s has no accepted list", n.name)
		}
		for _, ep := range n.keyring.Public() {
			if ep.Record.GenesisListIssuedAt > accepted.IssuedAt() {
				t.Fatalf("%s holds epoch %s with genesis_list_issued_at=%d > accepted list issued_at=%d",
					n.name, ep.Record.EpochID, ep.Record.GenesisListIssuedAt, accepted.IssuedAt())
			}
			if n == c && ep.Record.GenesisListIssuedAt >= testStart+1 {
				t.Fatalf("node c (dropped in L2) holds epoch %s created under list %d",
					ep.Record.EpochID, ep.Record.GenesisListIssuedAt)
			}
			if n == b && ep.Record.GenesisListIssuedAt >= testStart+2 {
				t.Fatalf("node b (dropped in L3) holds epoch %s created under list %d",
					ep.Record.EpochID, ep.Record.GenesisListIssuedAt)
			}
		}
	}
}

// TestCreateAndWrapDEKFinishWhenRandReadsAcceptedList checks that a
// randomness source may call Lists.Accepted() before answering while WrapDEK
// and Create run at the same time: both must finish. If Create read
// randomness while holding the custody lock, WrapDEK would block on the
// custody lock inside rand.Read while Create waited for randMu under the
// custody lock.
func TestCreateAndWrapDEKFinishWhenRandReadsAcceptedList(t *testing.T) {
	_, a := soloInstance(t)
	record := a.mustCreate()

	entered, consult := make(chan struct{}), make(chan struct{})
	var readOnce atomic.Bool
	a.keyring.rand = &onReadRand{
		source: newTestRand("create-wrap-rand-callback"),
		before: func() {
			if readOnce.CompareAndSwap(false, true) {
				close(entered)
				<-consult
				_, _, _ = a.lists.Accepted()
			}
		},
	}

	createClock := make(chan struct{})
	var clockOnce atomic.Bool
	a.keyring.now = a.lists.clock.over(func() time.Time {
		if clockOnce.CompareAndSwap(false, true) {
			close(createClock)
		}
		return time.Unix(testStart, 0)
	})

	wrapDone := make(chan error, 1)
	go func() {
		_, err := a.keyring.WrapDEK(record.EpochID, lastingPermit, bytes.Repeat([]byte{1}, dekSize), nil)
		wrapDone <- err
	}()
	<-entered

	createDone := make(chan error, 1)
	go func() {
		_, err := a.keyring.Create()
		createDone <- err
	}()

	// If Create held the custody lock across the random draw, createClock
	// would close immediately while WrapDEK still holds randMu, lining up the
	// lock cycle. With randomness drawn before the custody lock, Create waits
	// for randMu first so createClock does not close until consult does.
	select {
	case <-createClock:
	case <-time.After(pauseWindow):
	}
	close(consult)

	deadline := time.After(2 * time.Second)
	for range 2 {
		select {
		case err := <-createDone:
			createDone = nil
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
		case err := <-wrapDone:
			wrapDone = nil
			if err != nil {
				t.Fatalf("WrapDEK: %v", err)
			}
		case <-deadline:
			stack := make([]byte, 1<<18)
			n := runtime.Stack(stack, true)
			t.Fatalf("Create and WrapDEK did not finish (lock cycle between custody lock and randMu)\n%s", stack[:n])
		}
	}
}

// unlockedCustodyRand verifies on every read that the instance's custody
// lock is not held.
type unlockedCustodyRand struct {
	t      *testing.T
	name   string
	lists  *ListState
	source io.Reader
	reads  atomic.Int64
}

func (r *unlockedCustodyRand) Read(p []byte) (int, error) {
	if !r.lists.mu.TryLock() {
		r.t.Errorf("%s: randomness source was read while the custody lock was held", r.name)
	} else {
		r.lists.mu.Unlock()
	}
	r.reads.Add(1)
	return r.source.Read(p)
}

// TestRandNeverReadUnderCustodyLock wires a checking randomness source into
// every instance of a several-instance run covering Offer, Create,
// BuildRequest, Answer, Accept, BuildDocument, WrapDEK and NewRecipient, and
// fails if any path reads randomness while holding the custody lock.
func TestRandNeverReadUnderCustodyLock(t *testing.T) {
	fleet := newTestFleet(t)

	type checkedNode struct {
		name     string
		digest   string
		zone     string
		lists    *ListState
		identity *Identity
		keyring  *Keyring
		handoff  *Handoff
		rand     *unlockedCustodyRand
		refresh  func()
	}
	startChecked := func(name, digest, zone string) *checkedNode {
		t.Helper()
		lists, err := NewListState(digest, fleet.signer, fleet.clock.Now)
		if err != nil {
			t.Fatalf("%s NewListState: %v", name, err)
		}
		rnd := &unlockedCustodyRand{
			t:      t,
			name:   name,
			lists:  lists,
			source: newTestRand("unlocked-custody-" + name),
		}
		id, err := NewIdentity(rnd)
		if err != nil {
			t.Fatalf("%s NewIdentity: %v", name, err)
		}
		kr, err := NewKeyring(KeyringOptions{
			Now: fleet.clock.Now, Rand: rnd, SelfDigest: digest, SelfZone: zone, Lists: lists,
		})
		if err != nil {
			t.Fatalf("%s NewKeyring: %v", name, err)
		}
		node := &checkedNode{name: name, digest: digest, zone: zone, lists: lists, identity: id, keyring: kr, rand: rnd}
		ho, err := NewHandoff(HandoffOptions{
			Identity: id,
			Keyring:  kr,
			Lists:    lists,
			Tokens:   fleet.launcher,
			Now:      fleet.clock.Now,
			Rand:     rnd,
			RefreshList: func(context.Context) {
				if node.refresh != nil {
					node.refresh()
				}
			},
		})
		if err != nil {
			t.Fatalf("%s NewHandoff: %v", name, err)
		}
		node.handoff = ho
		return node
	}
	tokenOf := func(n *checkedNode) []byte {
		return fleet.launcher.mint(AudiencePeer, n.digest, n.zone, "vm-"+n.name, n.identity.Binding())
	}

	a := startChecked("a", testDigest("nr-a"), "us-central1-a")
	b := startChecked("b", testDigest("nr-b"), "europe-west4-b")
	c := startChecked("c", testDigest("nr-c"), "asia-northeast1-c")
	nodes := []*checkedNode{a, b, c}

	// Refused Create before any list is accepted.
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonNoAcceptedList {
		t.Fatalf("Create without list: err=%v, want no_accepted_list", err)
	}

	// L0 names A, B and C; L1 drops C; L2 adds C back.
	// A and B first seed one epoch each under their own single-image lists,
	// then accept L1 while C starts on L0, so C's request carries an older
	// list that A cannot adopt and A must call RefreshList to fetch L2.
	aOnlyDoc, aOnlyBundle := fleet.publishAt(testStart-3, a.digest)
	bOnlyDoc, bOnlyBundle := fleet.publishAt(testStart-2, b.digest)
	l0Doc, l0Bundle := fleet.publishAt(testStart-1, a.digest, b.digest, c.digest)
	l1Doc, l1Bundle := fleet.publish(a.digest, b.digest)
	l2Doc, l2Bundle := fleet.publishAt(testStart+1, a.digest, b.digest, c.digest)
	if adopted, err := a.lists.Offer(t.Context(), aOnlyDoc, aOnlyBundle); err != nil || !adopted {
		t.Fatalf("a Offer single-image list: adopted=%v err=%v", adopted, err)
	}
	eA, err := a.keyring.Create()
	if err != nil {
		t.Fatalf("a Create: %v", err)
	}
	if adopted, err := b.lists.Offer(t.Context(), bOnlyDoc, bOnlyBundle); err != nil || !adopted {
		t.Fatalf("b Offer single-image list: adopted=%v err=%v", adopted, err)
	}
	if _, err := b.keyring.Create(); err != nil {
		t.Fatalf("b Create: %v", err)
	}
	for _, n := range []*checkedNode{a, b} {
		if adopted, err := n.lists.Offer(t.Context(), l1Doc, l1Bundle); err != nil || !adopted {
			t.Fatalf("%s Offer L1: adopted=%v err=%v", n.name, adopted, err)
		}
	}
	if adopted, err := c.lists.Offer(t.Context(), l0Doc, l0Bundle); err != nil || !adopted {
		t.Fatalf("c Offer L0: adopted=%v err=%v", adopted, err)
	}

	// BuildRequest, Answer and Accept between A and B.
	reqB, _, err := b.handoff.BuildRequest(tokenOf(b))
	if err != nil {
		t.Fatalf("b BuildRequest: %v", err)
	}
	respAB, _, err := a.handoff.Answer(t.Context(), reqB, tokenOf(a))
	if err != nil {
		t.Fatalf("a Answer b: %v", err)
	}
	if _, err := b.handoff.Accept(t.Context(), respAB); err != nil {
		t.Fatalf("b Accept from a: %v", err)
	}

	// C's request carries L0 (stale for A, which holds L1 without C), so A
	// cannot adopt the request's list and must call RefreshList to obtain L2
	// before answering. C then adopts L2 and imports A's epoch.
	var aRefreshes atomic.Int64
	a.refresh = func() {
		aRefreshes.Add(1)
		if adopted, err := a.lists.Offer(t.Context(), l2Doc, l2Bundle); err != nil || !adopted {
			t.Errorf("a refresh Offer L2: adopted=%v err=%v", adopted, err)
		}
	}
	reqC, _, err := c.handoff.BuildRequest(tokenOf(c))
	if err != nil {
		t.Fatalf("c BuildRequest: %v", err)
	}
	respAC, _, err := a.handoff.Answer(t.Context(), reqC, tokenOf(a))
	if err != nil {
		t.Fatalf("a Answer c: %v", err)
	}
	if got := aRefreshes.Load(); got != 1 {
		t.Fatalf("a RefreshList ran %d times, want 1", got)
	}
	if _, err := c.handoff.Accept(t.Context(), respAC); err != nil {
		t.Fatalf("c Accept from a: %v", err)
	}

	// Exchange back from B to A so every node holds both epochs and learns
	// about the other regions.
	reqA, _, err := a.handoff.BuildRequest(tokenOf(a))
	if err != nil {
		t.Fatalf("a BuildRequest: %v", err)
	}
	respBA, _, err := b.handoff.Answer(t.Context(), reqA, tokenOf(b))
	if err != nil {
		t.Fatalf("b Answer a: %v", err)
	}
	if _, err := a.handoff.Accept(t.Context(), respBA); err != nil {
		t.Fatalf("a Accept from b: %v", err)
	}

	// Advance clock so epochs can advertise, then BuildDocument, WrapDEK,
	// UnwrapDEK, NewRecipient and Recipient.Open on every instance.
	fleet.clock.Advance(30 * minute)
	dek := bytes.Repeat([]byte{0x42}, dekSize)
	aad := []byte("checked-aad")
	info := []byte("checked-info")
	secret := []byte("sealed payload")
	for _, n := range nodes {
		if _, err := BuildDocument(n.keyring, n.lists); err != nil {
			t.Fatalf("%s BuildDocument: %v", n.name, err)
		}
		wrapped, err := n.keyring.WrapDEK(eA.EpochID, lastingPermit, dek, aad)
		if err != nil {
			t.Fatalf("%s WrapDEK: %v", n.name, err)
		}
		openedDEK, err := n.keyring.UnwrapDEK(eA.EpochID, lastingPermit, wrapped, aad)
		if err != nil || !bytes.Equal(openedDEK, dek) {
			t.Fatalf("%s UnwrapDEK: err=%v", n.name, err)
		}

		// Exercise NewRecipient and Recipient.Open for both sealing suites.
		var ep EpochPublic
		for _, candidate := range n.keyring.Public() {
			if candidate.Record.EpochID == eA.EpochID {
				ep = candidate
				break
			}
		}
		for _, key := range ep.Keys {
			var kem hpke.KEM
			switch key.Suite {
			case SuiteX25519:
				kem = hpke.DHKEM(ecdh.X25519())
			case SuiteXWing:
				kem = hpke.MLKEM768X25519()
			default:
				t.Fatalf("unexpected suite %q", key.Suite)
			}
			enc, ct := sealTo(t, kem, key.PublicKey, info, aad, secret)
			if found, ok := n.keyring.EpochOfKey(key.Suite, key.KeyID); !ok || found.EpochID != eA.EpochID {
				t.Fatalf("%s EpochOfKey(%s): epoch=%s found=%v", n.name, key.Suite, found.EpochID, ok)
			}
			rec, err := n.keyring.NewRecipient(eA.EpochID, key.KeyID, lastingPermit, enc, info)
			if err != nil {
				t.Fatalf("%s NewRecipient(%s): epoch=%s err=%v", n.name, key.Suite, eA.EpochID, err)
			}
			plain, err := rec.Open(lastingPermit, aad, ct)
			if err != nil || !bytes.Equal(plain, secret) {
				t.Fatalf("%s Recipient.Open(%s): err=%v", n.name, key.Suite, err)
			}
		}
	}

	// Refused Create paths (list_transitional, draining, self_not_listed,
	// list_expired).
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonListTransitional {
		t.Fatalf("a Create under a list of several images: err=%v, want list_transitional", err)
	}
	aSingleDoc, aSingleBundle := fleet.publishAt(fleet.clock.Unix(), a.digest)
	if adopted, err := a.lists.Offer(t.Context(), aSingleDoc, aSingleBundle); err != nil || !adopted {
		t.Fatalf("a Offer single-image list: adopted=%v err=%v", adopted, err)
	}
	a.keyring.SetDraining(true)
	if _, err := a.keyring.Create(); RefusalReason(err) != ReasonDraining {
		t.Fatalf("a Create while draining: err=%v, want draining", err)
	}
	l3Doc, l3Bundle := fleet.publishAt(fleet.clock.Unix()+1, a.digest, b.digest)
	if adopted, err := c.lists.Offer(t.Context(), l3Doc, l3Bundle); err != nil || !adopted {
		t.Fatalf("c Offer L3: adopted=%v err=%v", adopted, err)
	}
	if _, err := c.keyring.Create(); RefusalReason(err) != ReasonSelfNotListed {
		t.Fatalf("c Create after drop: err=%v, want self_not_listed", err)
	}
	fleet.clock.Advance(15 * day)
	if _, err := b.keyring.Create(); RefusalReason(err) != ReasonListExpired {
		t.Fatalf("b Create after expiry: err=%v, want list_expired", err)
	}

	for _, n := range nodes {
		if n.rand.reads.Load() == 0 {
			t.Fatalf("%s: checking randomness source was never read", n.name)
		}
	}
}
