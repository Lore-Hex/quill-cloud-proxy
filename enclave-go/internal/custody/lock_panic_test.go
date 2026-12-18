package custody

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"
)

// panicAtReadClock wraps a fakeClock and panics on a chosen k-th call to Now
// while armed. When disarmed it returns the underlying clock normally.
type panicAtReadClock struct {
	base    *fakeClock
	mu      sync.Mutex
	armed   bool
	target  int
	reads   int
	tripped bool
}

func newPanicAtReadClock(base *fakeClock) *panicAtReadClock {
	return &panicAtReadClock{base: base}
}

func (c *panicAtReadClock) Now() time.Time {
	c.mu.Lock()
	c.reads++
	shouldPanic := c.armed && c.reads == c.target
	if shouldPanic {
		c.tripped = true
	}
	c.mu.Unlock()
	if shouldPanic {
		panic("clock fault")
	}
	return c.base.Now()
}

func (c *panicAtReadClock) resetAndArm(k int) {
	c.mu.Lock()
	c.reads = 0
	c.target = k
	c.armed = k > 0
	c.tripped = false
	c.mu.Unlock()
}

func (c *panicAtReadClock) disarm() (reads int, tripped bool) {
	c.mu.Lock()
	reads, tripped = c.reads, c.tripped
	c.armed = false
	c.target = 0
	c.mu.Unlock()
	return reads, tripped
}

// startWithClock builds a testInstance on fleet whose ListState, Keyring and
// Handoff all read the supplied now function.
func startWithClock(t *testing.T, fleet *testFleet, name, digest, zone string, now func() time.Time) *testInstance {
	t.Helper()
	fleet.started++
	instance := &testInstance{fleet: fleet, name: name, digest: digest, zone: zone}
	random := newTestRand(fmt.Sprintf("clock-instance %d %s", fleet.started, name))
	var err error
	if instance.identity, err = NewIdentity(random); err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if instance.lists, err = NewListState(digest, fleet.signer, now); err != nil {
		t.Fatalf("NewListState: %v", err)
	}
	instance.keyring, err = NewKeyring(KeyringOptions{
		Now: now, Rand: random, SelfDigest: digest, SelfZone: zone, Lists: instance.lists,
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	instance.handoff, err = NewHandoff(HandoffOptions{
		Identity: instance.identity,
		Keyring:  instance.keyring,
		Lists:    instance.lists,
		Tokens:   fleet.launcher,
		Now:      now,
		Rand:     random,
		RefreshList: func(context.Context) {
			instance.refreshes++
			if instance.refresh != nil {
				instance.refresh()
			}
		},
	})
	if err != nil {
		t.Fatalf("NewHandoff: %v", err)
	}
	fleet.instances = append(fleet.instances, instance)
	return instance
}

// runBounded runs fn in a goroutine with a short time limit so a mutex left
// held after a panic fails the test promptly instead of hanging. It reports
// whether fn panicked.
func runBounded(t *testing.T, label string, fn func()) (panicked bool) {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		var p bool
		defer func() {
			if recover() != nil {
				p = true
			}
			done <- p
		}()
		fn()
	}()
	select {
	case p := <-done:
		return p
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not complete within 2s (lock left held)", label)
		return false
	}
}

func boundedSnapshot(t *testing.T, label string, inst *testInstance) snapshot {
	t.Helper()
	var snap snapshot
	if runBounded(t, label, func() {
		snap = takeSnapshot(inst)
	}) {
		t.Fatalf("%s panicked", label)
	}
	return snap
}

func TestClockPanicReleasesLocksAndHasNoEffect(t *testing.T) {
	t.Run("BuildDocument", func(t *testing.T) {
		setup := func(t *testing.T) (*testInstance, *panicAtReadClock) {
			t.Helper()
			fleet := newTestFleet(t)
			doc, bun := fleet.publish(testDigest("h"))
			clk := newPanicAtReadClock(fleet.clock)
			inst := startWithClock(t, fleet, "doc-holder", testDigest("h"), "us-central1-a", clk.Now)
			inst.mustAccept(doc, bun)
			inst.mustCreate()
			return inst, clk
		}

		// Measure read count on a baseline call.
		inst, clk := setup(t)
		clk.resetAndArm(0)
		if _, err := BuildDocument(inst.keyring, inst.lists); err != nil {
			t.Fatalf("baseline BuildDocument: %v", err)
		}
		totalReads, _ := clk.disarm()
		if totalReads == 0 {
			t.Fatal("baseline BuildDocument made 0 clock reads")
		}

		for k := 1; k <= totalReads; k++ {
			inst, clk := setup(t)
			before := takeSnapshot(inst)
			clk.resetAndArm(k)
			var out []byte
			var callErr error
			panicked := runBounded(t, fmt.Sprintf("BuildDocument panic k=%d", k), func() {
				out, callErr = BuildDocument(inst.keyring, inst.lists)
			})
			_, tripped := clk.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if out != nil {
				t.Fatalf("k=%d: panicking BuildDocument returned non-nil document", k)
			}
			if after := boundedSnapshot(t, fmt.Sprintf("BuildDocument snapshot k=%d", k), inst); !before.equal(after) {
				t.Fatalf("k=%d: state changed across panicking BuildDocument: before=%+v after=%+v", k, before, after)
			}

			var retryDoc []byte
			var retryErr error
			if retryPanicked := runBounded(t, fmt.Sprintf("BuildDocument retry k=%d", k), func() {
				retryDoc, retryErr = BuildDocument(inst.keyring, inst.lists)
			}); retryPanicked || retryErr != nil || len(retryDoc) == 0 {
				t.Fatalf("k=%d: retry BuildDocument failed: panicked=%v err=%v len=%d", k, retryPanicked, retryErr, len(retryDoc))
			}
		}
	})

	t.Run("BuildRequest", func(t *testing.T) {
		setup := func(t *testing.T) (*testInstance, *panicAtReadClock, []byte) {
			t.Helper()
			fleet := newTestFleet(t)
			doc, bun := fleet.publish(testDigest("r"))
			clk := newPanicAtReadClock(fleet.clock)
			inst := startWithClock(t, fleet, "req-builder", testDigest("r"), "europe-west4-b", clk.Now)
			inst.mustAccept(doc, bun)
			inst.mustCreate()
			return inst, clk, inst.token()
		}

		inst, clk, tok := setup(t)
		clk.resetAndArm(0)
		if _, _, err := inst.handoff.BuildRequest(tok); err != nil {
			t.Fatalf("baseline BuildRequest: %v", err)
		}
		totalReads, _ := clk.disarm()
		if totalReads == 0 {
			t.Fatal("baseline BuildRequest made 0 clock reads")
		}

		for k := 1; k <= totalReads; k++ {
			inst, clk, tok := setup(t)
			before := takeSnapshot(inst)
			clk.resetAndArm(k)
			var msg []byte
			var callErr error
			panicked := runBounded(t, fmt.Sprintf("BuildRequest panic k=%d", k), func() {
				msg, _, callErr = inst.handoff.BuildRequest(tok)
			})
			_, tripped := clk.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if msg != nil {
				t.Fatalf("k=%d: panicking BuildRequest returned non-nil message", k)
			}
			inst.handoff.mu.Lock()
			outstanding := len(inst.handoff.outstanding)
			inst.handoff.mu.Unlock()
			if outstanding != 0 {
				t.Fatalf("k=%d: panicking BuildRequest remembered %d outstanding request(s)", k, outstanding)
			}
			if after := boundedSnapshot(t, fmt.Sprintf("BuildRequest snapshot k=%d", k), inst); !before.equal(after) {
				t.Fatalf("k=%d: state changed across panicking BuildRequest: before=%+v after=%+v", k, before, after)
			}

			var retryMsg []byte
			var retryErr error
			if retryPanicked := runBounded(t, fmt.Sprintf("BuildRequest retry k=%d", k), func() {
				retryMsg, _, retryErr = inst.handoff.BuildRequest(tok)
			}); retryPanicked || retryErr != nil || len(retryMsg) == 0 {
				t.Fatalf("k=%d: retry BuildRequest failed: panicked=%v err=%v len=%d", k, retryPanicked, retryErr, len(retryMsg))
			}
		}
	})

	t.Run("Answer", func(t *testing.T) {
		setup := func(t *testing.T) (holder, requester *testInstance, clk *panicAtReadClock, reqBytes, holderTok []byte) {
			t.Helper()
			fleet := newTestFleet(t)
			// The holder makes its epoch under a list of its own image
			// alone, and only then accepts the list that names both.
			only, onlyBun := fleet.publishAt(fleet.clock.Unix()-1, testDigest("h"))
			doc, bun := fleet.publish(testDigest("h"), testDigest("r"))
			clk = newPanicAtReadClock(fleet.clock)
			holder = startWithClock(t, fleet, "ans-holder", testDigest("h"), "us-central1-a", clk.Now)
			holder.mustAccept(only, onlyBun)
			holder.mustCreate()
			holder.mustAccept(doc, bun)
			requester = fleet.startWith("ans-requester", testDigest("r"), "europe-west4-b", doc, bun)
			reqBytes, _ = requester.mustRequest()
			holderTok = holder.token()
			return holder, requester, clk, reqBytes, holderTok
		}

		holder, _, clk, reqBytes, holderTok := setup(t)
		clk.resetAndArm(0)
		if _, _, err := holder.handoff.Answer(context.Background(), reqBytes, holderTok); err != nil {
			t.Fatalf("baseline Answer: %v", err)
		}
		totalReads, _ := clk.disarm()
		if totalReads == 0 {
			t.Fatal("baseline Answer made 0 clock reads")
		}

		for k := 1; k <= totalReads; k++ {
			holder, _, clk, reqBytes, holderTok := setup(t)
			before := takeSnapshot(holder)
			clk.resetAndArm(k)
			var resp []byte
			var callErr error
			panicked := runBounded(t, fmt.Sprintf("Answer panic k=%d", k), func() {
				resp, _, callErr = holder.handoff.Answer(context.Background(), reqBytes, holderTok)
			})
			_, tripped := clk.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if resp != nil {
				t.Fatalf("k=%d: panicking Answer returned non-nil response", k)
			}
			if after := boundedSnapshot(t, fmt.Sprintf("Answer snapshot k=%d", k), holder); !before.equal(after) {
				t.Fatalf("k=%d: state changed across panicking Answer: before=%+v after=%+v", k, before, after)
			}

			var retryResp []byte
			var retryErr error
			if retryPanicked := runBounded(t, fmt.Sprintf("Answer retry k=%d", k), func() {
				retryResp, _, retryErr = holder.handoff.Answer(context.Background(), reqBytes, holderTok)
			}); retryPanicked || retryErr != nil || len(retryResp) == 0 {
				t.Fatalf("k=%d: retry Answer failed: panicked=%v err=%v len=%d", k, retryPanicked, retryErr, len(retryResp))
			}
		}
	})

	t.Run("AnswerAfterRefresh", func(t *testing.T) {
		setup := func(t *testing.T) (holder *testInstance, clk *panicAtReadClock, reqBytes, holderTok []byte) {
			t.Helper()
			fleet := newTestFleet(t)
			doc1, bun1 := fleet.publish(testDigest("h"))
			clk = newPanicAtReadClock(fleet.clock)
			holder = startWithClock(t, fleet, "ans-ref-holder", testDigest("h"), "us-central1-a", clk.Now)
			holder.mustAccept(doc1, bun1)
			holder.mustCreate()

			fleet.clock.Advance(time.Minute)
			doc2, bun2 := fleet.publish(testDigest("h"), testDigest("r"))
			requester := fleet.startWith("ans-ref-requester", testDigest("r"), "europe-west4-b", doc2, bun2)
			// Build request with doc1 so step 5 does not adopt doc2; refresh supplies doc2.
			reqBytes, _ = requester.mustRequest()
			// Replace request's list with doc1 so holder must use RefreshList.
			reqBytes = reworkRequest(t, requester, reqBytes, true, func(w *requestWire) {
				w.List = listWire{Document: doc1, Bundle: bun1}
			})
			holder.refresh = func() {
				_, _ = holder.lists.Offer(context.Background(), doc2, bun2)
			}
			holderTok = holder.token()
			return holder, clk, reqBytes, holderTok
		}

		holder, clk, reqBytes, holderTok := setup(t)
		clk.resetAndArm(0)
		if _, _, err := holder.handoff.Answer(context.Background(), reqBytes, holderTok); err != nil {
			t.Fatalf("baseline AnswerAfterRefresh: %v", err)
		}
		totalReads, _ := clk.disarm()
		if totalReads < 4 {
			t.Fatalf("baseline AnswerAfterRefresh made %d clock reads, want >= 4", totalReads)
		}

		for k := 1; k <= totalReads; k++ {
			holder, clk, reqBytes, holderTok := setup(t)
			clk.resetAndArm(k)
			var resp []byte
			var callErr error
			panicked := runBounded(t, fmt.Sprintf("AnswerAfterRefresh panic k=%d", k), func() {
				resp, _, callErr = holder.handoff.Answer(context.Background(), reqBytes, holderTok)
			})
			_, tripped := clk.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if resp != nil {
				t.Fatalf("k=%d: panicking AnswerAfterRefresh returned non-nil response", k)
			}
			holder.handoff.mu.Lock()
			answered := len(holder.handoff.answered)
			holder.handoff.mu.Unlock()
			if answered != 0 {
				t.Fatalf("k=%d: panicking AnswerAfterRefresh left %d answered entries", k, answered)
			}

			var retryResp []byte
			var retryErr error
			if retryPanicked := runBounded(t, fmt.Sprintf("AnswerAfterRefresh retry k=%d", k), func() {
				retryResp, _, retryErr = holder.handoff.Answer(context.Background(), reqBytes, holderTok)
			}); retryPanicked || retryErr != nil || len(retryResp) == 0 {
				t.Fatalf("k=%d: retry AnswerAfterRefresh failed: panicked=%v err=%v len=%d", k, retryPanicked, retryErr, len(retryResp))
			}
		}
	})

	t.Run("Accept", func(t *testing.T) {
		setup := func(t *testing.T) (requester *testInstance, clk *panicAtReadClock, respBytes []byte, newerIssuedAt int64, epochID EpochID) {
			t.Helper()
			fleet := newTestFleet(t)
			// As above: the epoch is made before the list names both.
			only, onlyBun := fleet.publishAt(fleet.clock.Unix()-1, testDigest("h"))
			doc1, bun1 := fleet.publish(testDigest("h"), testDigest("r"))
			clk = newPanicAtReadClock(fleet.clock)
			holder := fleet.startWith("acc-holder", testDigest("h"), "us-central1-a", only, onlyBun)
			rec := holder.mustCreate()
			holder.mustAccept(doc1, bun1)
			requester = startWithClock(t, fleet, "acc-requester", testDigest("r"), "europe-west4-b", clk.Now)
			requester.mustAccept(doc1, bun1)
			reqBytes, _ := requester.mustRequest()
			// Give the holder a newer list so Accept would adopt it on commit.
			fleet.clock.Advance(time.Minute)
			doc2, bun2 := fleet.publish(testDigest("h"), testDigest("r"))
			holder.mustAccept(doc2, bun2)
			newerIssuedAt = fleet.clock.Unix()
			respBytes = holder.mustAnswer(reqBytes)
			return requester, clk, respBytes, newerIssuedAt, rec.EpochID
		}

		requester, clk, respBytes, _, _ := setup(t)
		clk.resetAndArm(0)
		if _, err := requester.handoff.Accept(context.Background(), respBytes); err != nil {
			t.Fatalf("baseline Accept: %v", err)
		}
		totalReads, _ := clk.disarm()
		if totalReads == 0 {
			t.Fatal("baseline Accept made 0 clock reads")
		}

		for k := 1; k <= totalReads; k++ {
			requester, clk, respBytes, newerIssuedAt, epochID := setup(t)
			before := takeSnapshot(requester)
			clk.resetAndArm(k)
			var res MergeResult
			var callErr error
			panicked := runBounded(t, fmt.Sprintf("Accept panic k=%d", k), func() {
				res, callErr = requester.handoff.Accept(context.Background(), respBytes)
			})
			_, tripped := clk.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if len(res.NewEpochs) != 0 || res.ListAdopted {
				t.Fatalf("k=%d: panicking Accept reported changes: %+v", k, res)
			}
			if after := boundedSnapshot(t, fmt.Sprintf("Accept snapshot k=%d", k), requester); !before.equal(after) {
				t.Fatalf("k=%d: state changed across panicking Accept: before=%+v after=%+v", k, before, after)
			}
			if requester.keyring.Has(epochID) {
				t.Fatalf("k=%d: panicking Accept imported epoch %s", k, epochID)
			}
			var latestAfter *CustodyList
			if runBounded(t, fmt.Sprintf("Accept latest k=%d", k), func() {
				latestAfter = requester.lists.latest()
			}) {
				t.Fatalf("k=%d: latest() panicked", k)
			}
			if latestAfter.IssuedAt() == newerIssuedAt {
				t.Fatalf("k=%d: panicking Accept adopted newer list", k)
			}

			var retryRes MergeResult
			var retryErr error
			if retryPanicked := runBounded(t, fmt.Sprintf("Accept retry k=%d", k), func() {
				retryRes, retryErr = requester.handoff.Accept(context.Background(), respBytes)
			}); retryPanicked || retryErr != nil || len(retryRes.NewEpochs) != 1 || !retryRes.ListAdopted {
				t.Fatalf("k=%d: retry Accept failed: panicked=%v err=%v res=%+v", k, retryPanicked, retryErr, retryRes)
			}
		}
	})

	t.Run("Keyring.Create", func(t *testing.T) {
		setup := func(t *testing.T) (*testInstance, *panicAtReadClock) {
			t.Helper()
			fleet := newTestFleet(t)
			doc, bun := fleet.publish(testDigest("c"))
			clk := newPanicAtReadClock(fleet.clock)
			inst := startWithClock(t, fleet, "creator", testDigest("c"), "us-central1-a", clk.Now)
			inst.mustAccept(doc, bun)
			return inst, clk
		}

		inst, clk := setup(t)
		clk.resetAndArm(0)
		if _, err := inst.keyring.Create(); err != nil {
			t.Fatalf("baseline Create: %v", err)
		}
		totalReads, _ := clk.disarm()
		if totalReads == 0 {
			t.Fatal("baseline Create made 0 clock reads")
		}

		for k := 1; k <= totalReads; k++ {
			inst, clk := setup(t)
			before := takeSnapshot(inst)
			clk.resetAndArm(k)
			var rec EpochRecord
			var callErr error
			panicked := runBounded(t, fmt.Sprintf("Create panic k=%d", k), func() {
				rec, callErr = inst.keyring.Create()
			})
			_, tripped := clk.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if rec != (EpochRecord{}) {
				t.Fatalf("k=%d: panicking Create returned record %+v", k, rec)
			}
			if after := boundedSnapshot(t, fmt.Sprintf("Create snapshot k=%d", k), inst); !before.equal(after) {
				t.Fatalf("k=%d: state changed across panicking Create: before=%+v after=%+v", k, before, after)
			}

			var retryRec EpochRecord
			var retryErr error
			if retryPanicked := runBounded(t, fmt.Sprintf("Create retry k=%d", k), func() {
				retryRec, retryErr = inst.keyring.Create()
			}); retryPanicked || retryErr != nil || retryRec.Version != epochVersion {
				t.Fatalf("k=%d: retry Create failed: panicked=%v err=%v rec=%+v", k, retryPanicked, retryErr, retryRec)
			}
		}
	})

	t.Run("ListState.Offer", func(t *testing.T) {
		setup := func(t *testing.T) (*testInstance, *panicAtReadClock, []byte, []byte) {
			t.Helper()
			fleet := newTestFleet(t)
			doc, bun := fleet.publish(testDigest("o"))
			clk := newPanicAtReadClock(fleet.clock)
			inst := startWithClock(t, fleet, "offer-target", testDigest("o"), "us-central1-a", clk.Now)
			return inst, clk, doc, bun
		}

		inst, clk, doc, bun := setup(t)
		clk.resetAndArm(0)
		if adopted, err := inst.lists.Offer(context.Background(), doc, bun); err != nil || !adopted {
			t.Fatalf("baseline Offer: adopted=%v err=%v", adopted, err)
		}
		totalReads, _ := clk.disarm()
		if totalReads == 0 {
			t.Fatal("baseline Offer made 0 clock reads")
		}

		for k := 1; k <= totalReads; k++ {
			inst, clk, doc, bun := setup(t)
			clk.resetAndArm(k)
			var adopted bool
			var callErr error
			panicked := runBounded(t, fmt.Sprintf("Offer panic k=%d", k), func() {
				adopted, callErr = inst.lists.Offer(context.Background(), doc, bun)
			})
			_, tripped := clk.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			var latestAfter *CustodyList
			if runBounded(t, fmt.Sprintf("Offer latest k=%d", k), func() {
				latestAfter = inst.lists.latest()
			}) {
				t.Fatalf("k=%d: latest() panicked", k)
			}
			if adopted || latestAfter != nil {
				t.Fatalf("k=%d: panicking Offer adopted list: adopted=%v latest=%v", k, adopted, latestAfter)
			}

			var retryAdopted bool
			var retryErr error
			if retryPanicked := runBounded(t, fmt.Sprintf("Offer retry k=%d", k), func() {
				retryAdopted, retryErr = inst.lists.Offer(context.Background(), doc, bun)
			}); retryPanicked || retryErr != nil || !retryAdopted {
				t.Fatalf("k=%d: retry Offer failed: panicked=%v err=%v adopted=%v", k, retryPanicked, retryErr, retryAdopted)
			}
		}
	})
}

// chunkedReader caps each Read call at step bytes so io.ReadFull exercises
// multiple Read calls on the underlying random source.
type chunkedReader struct {
	base io.Reader
	step int
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if len(p) > r.step {
		p = p[:r.step]
	}
	return r.base.Read(p)
}

// panicAtReadRand wraps an io.Reader and panics on a chosen k-th call to Read
// while armed. When disarmed it delegates to base normally.
type panicAtReadRand struct {
	base    io.Reader
	mu      sync.Mutex
	armed   bool
	target  int
	reads   int
	tripped bool
}

func newPanicAtReadRand(base io.Reader) *panicAtReadRand {
	return &panicAtReadRand{base: base}
}

func (r *panicAtReadRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	r.reads++
	shouldPanic := r.armed && r.reads == r.target
	if shouldPanic {
		r.tripped = true
	}
	r.mu.Unlock()
	if shouldPanic {
		panic("random source fault")
	}
	return r.base.Read(p)
}

func (r *panicAtReadRand) resetAndArm(k int) {
	r.mu.Lock()
	r.reads = 0
	r.target = k
	r.armed = k > 0
	r.tripped = false
	r.mu.Unlock()
}

func (r *panicAtReadRand) disarm() (reads int, tripped bool) {
	r.mu.Lock()
	reads, tripped = r.reads, r.tripped
	r.armed = false
	r.target = 0
	r.mu.Unlock()
	return reads, tripped
}

func startWithRand(t *testing.T, fleet *testFleet, name, digest, zone string, randSource io.Reader) *testInstance {
	t.Helper()
	fleet.started++
	instance := &testInstance{fleet: fleet, name: name, digest: digest, zone: zone}
	idRand := newTestRand(fmt.Sprintf("rand-id %d %s", fleet.started, name))
	var err error
	if instance.identity, err = NewIdentity(idRand); err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if instance.lists, err = NewListState(digest, fleet.signer, fleet.clock.Now); err != nil {
		t.Fatalf("NewListState: %v", err)
	}
	instance.keyring, err = NewKeyring(KeyringOptions{
		Now: fleet.clock.Now, Rand: randSource, SelfDigest: digest, SelfZone: zone, Lists: instance.lists,
	})
	if err != nil {
		t.Fatalf("NewKeyring: %v", err)
	}
	instance.handoff, err = NewHandoff(HandoffOptions{
		Identity: instance.identity,
		Keyring:  instance.keyring,
		Lists:    instance.lists,
		Tokens:   fleet.launcher,
		Now:      fleet.clock.Now,
		Rand:     randSource,
		RefreshList: func(context.Context) {
			instance.refreshes++
			if instance.refresh != nil {
				instance.refresh()
			}
		},
	})
	if err != nil {
		t.Fatalf("NewHandoff: %v", err)
	}
	fleet.instances = append(fleet.instances, instance)
	return instance
}

func TestRandPanicReleasesLocksAndHasNoEffect(t *testing.T) {
	t.Run("BuildRequest", func(t *testing.T) {
		setup := func(t *testing.T) (*testInstance, *panicAtReadRand, []byte) {
			t.Helper()
			fleet := newTestFleet(t)
			doc, bun := fleet.publish(testDigest("r"))
			src := newPanicAtReadRand(&chunkedReader{base: newTestRand("build-req-rand"), step: 4})
			inst := startWithRand(t, fleet, "req-rand-builder", testDigest("r"), "europe-west4-b", src)
			inst.mustAccept(doc, bun)
			inst.mustCreate()
			return inst, src, inst.token()
		}

		// Measure read count on a baseline call.
		inst, src, tok := setup(t)
		src.resetAndArm(0)
		if _, _, err := inst.handoff.BuildRequest(tok); err != nil {
			t.Fatalf("baseline BuildRequest: %v", err)
		}
		totalReads, _ := src.disarm()
		if totalReads < 2 {
			t.Fatalf("baseline BuildRequest made %d random reads, want >= 2", totalReads)
		}

		for k := 1; k <= totalReads; k++ {
			inst, src, tok := setup(t)
			before := takeSnapshot(inst)
			src.resetAndArm(k)
			var (
				msg     []byte
				reqID   RequestID
				callErr error
			)
			panicked := runBounded(t, fmt.Sprintf("BuildRequest rand panic k=%d", k), func() {
				msg, reqID, callErr = inst.handoff.BuildRequest(tok)
			})
			_, tripped := src.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if msg != nil || reqID != (RequestID{}) {
				t.Fatalf("k=%d: panicking BuildRequest returned msg=%v id=%s", k, msg != nil, reqID)
			}
			var outstanding int
			if runBounded(t, fmt.Sprintf("BuildRequest lock check k=%d", k), func() {
				inst.handoff.mu.Lock()
				outstanding = len(inst.handoff.outstanding)
				inst.handoff.mu.Unlock()
			}) {
				t.Fatalf("k=%d: lock check panicked", k)
			}
			if outstanding != 0 {
				t.Fatalf("k=%d: panicking BuildRequest remembered %d outstanding request(s)", k, outstanding)
			}
			if after := boundedSnapshot(t, fmt.Sprintf("BuildRequest snapshot k=%d", k), inst); !before.equal(after) {
				t.Fatalf("k=%d: state changed across panicking BuildRequest: before=%+v after=%+v", k, before, after)
			}

			var (
				retryMsg []byte
				retryID  RequestID
				retryErr error
			)
			if retryPanicked := runBounded(t, fmt.Sprintf("BuildRequest rand retry k=%d", k), func() {
				retryMsg, retryID, retryErr = inst.handoff.BuildRequest(tok)
			}); retryPanicked || retryErr != nil || len(retryMsg) == 0 || retryID == (RequestID{}) {
				t.Fatalf("k=%d: retry BuildRequest failed: panicked=%v err=%v len=%d id=%s",
					k, retryPanicked, retryErr, len(retryMsg), retryID)
			}
		}
	})

	t.Run("WrapDEK", func(t *testing.T) {
		dek := bytes.Repeat([]byte{0x5a}, dekSize)
		aad := []byte("job-record-aad")

		setup := func(t *testing.T) (*testInstance, *panicAtReadRand, EpochRecord) {
			t.Helper()
			fleet := newTestFleet(t)
			doc, bun := fleet.publish(testDigest("w"))
			src := newPanicAtReadRand(&chunkedReader{base: newTestRand("wrap-dek-rand"), step: 4})
			inst := startWithRand(t, fleet, "dek-wrapper", testDigest("w"), "us-central1-a", src)
			inst.mustAccept(doc, bun)
			rec := inst.mustCreate()
			return inst, src, rec
		}

		// Measure read count on a baseline call.
		inst, src, rec := setup(t)
		src.resetAndArm(0)
		if _, err := inst.keyring.WrapDEK(rec.EpochID, lastingPermit, dek, aad); err != nil {
			t.Fatalf("baseline WrapDEK: %v", err)
		}
		totalReads, _ := src.disarm()
		if totalReads < 2 {
			t.Fatalf("baseline WrapDEK made %d random reads, want >= 2", totalReads)
		}

		for k := 1; k <= totalReads; k++ {
			inst, src, rec := setup(t)
			before := takeSnapshot(inst)
			src.resetAndArm(k)
			var (
				wrapped []byte
				callErr error
			)
			panicked := runBounded(t, fmt.Sprintf("WrapDEK rand panic k=%d", k), func() {
				wrapped, callErr = inst.keyring.WrapDEK(rec.EpochID, lastingPermit, dek, aad)
			})
			_, tripped := src.disarm()
			if !panicked || !tripped {
				t.Fatalf("k=%d: panicked=%v tripped=%v (err=%v), want panic", k, panicked, tripped, callErr)
			}
			if wrapped != nil {
				t.Fatalf("k=%d: panicking WrapDEK returned non-nil ciphertext", k)
			}
			if after := boundedSnapshot(t, fmt.Sprintf("WrapDEK snapshot k=%d", k), inst); !before.equal(after) {
				t.Fatalf("k=%d: state changed across panicking WrapDEK: before=%+v after=%+v", k, before, after)
			}

			var (
				retryWrapped []byte
				retryErr     error
			)
			if retryPanicked := runBounded(t, fmt.Sprintf("WrapDEK rand retry k=%d", k), func() {
				retryWrapped, retryErr = inst.keyring.WrapDEK(rec.EpochID, lastingPermit, dek, aad)
			}); retryPanicked || retryErr != nil || len(retryWrapped) == 0 {
				t.Fatalf("k=%d: retry WrapDEK failed: panicked=%v err=%v len=%d",
					k, retryPanicked, retryErr, len(retryWrapped))
			}
			unwrapped, err := inst.keyring.UnwrapDEK(rec.EpochID, lastingPermit, retryWrapped, aad)
			if err != nil {
				t.Fatalf("k=%d: UnwrapDEK after retry: %v", k, err)
			}
			if !bytes.Equal(unwrapped, dek) {
				t.Fatalf("k=%d: UnwrapDEK mismatch after retry", k)
			}
		}
	})
}
