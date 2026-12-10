//go:build cloud_gcp

package attestation

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Existing context boundaries suffice for entry and post-handback pauses.
type publicIntervalContext struct {
	context.Context
	calls int
	at    int
	pause func()
}

func (c *publicIntervalContext) Err() error {
	c.calls++
	if c.calls == c.at {
		c.pause()
	}
	return c.Context.Err()
}

// Reproduce the review's C1 / odd reading / C2 eligibility / admission
// sequence. With mu held, C1's end and C2's eligibility must follow admission.
// The unlocked branch demonstrates the actual old C1,C2,P failure without
// hanging while trying to force an interleaving the fix makes impossible.
func TestArrivalReadingAndAdmissionAreAtomic(t *testing.T) {
	quietLog(t)
	q := newTokenQueue(4, time.Minute, time.Minute)
	reading, resumeReading := make(chan struct{}), make(chan struct{})
	admitted, register := make(chan struct{}), make(chan struct{})
	c1Started, finishC1 := make(chan struct{}), make(chan struct{})
	c2Acquired, startC2 := make(chan struct{}), make(chan struct{})
	registered := make(chan struct{})
	oldStep, oldAdmission := publicStepForTest, afterAdmissionForTest
	publicStepForTest = func(step string, _ []byte) {
		switch step {
		case "reading":
			close(reading)
			<-resumeReading
		case "registered":
			close(registered)
		}
	}
	afterAdmissionForTest = func() { close(admitted); <-register }
	defer func() { publicStepForTest, afterAdmissionForTest = oldStep, oldAdmission }()
	var mu sync.Mutex
	var order []string
	useLauncher(t, q, func(_ context.Context, body []byte) ([]byte, error) {
		name := string(body)
		mu.Lock()
		order = append(order, name)
		mu.Unlock()
		if name == "C1" {
			close(c1Started)
			<-finishC1
		}
		return body, nil
	})
	first, public, second := make(chan error, 1), make(chan error, 1), make(chan error, 1)
	go func() { _, err := q.mintInternal(t.Context(), []byte("C1")); first <- err }()
	<-c1Started
	go func() { _, err := q.mint(t.Context(), []byte("P")); public <- err }()
	<-reading
	locked := !q.mu.TryLock()
	if !locked {
		q.mu.Unlock()
	}
	close(finishC1)
	startSecond := func() {
		go func() {
			ctx := &publicIntervalContext{Context: t.Context(), at: 2, pause: func() { close(c2Acquired); <-startC2 }}
			_, err := q.mintInternal(ctx, []byte("C2"))
			second <- err
		}()
	}
	if !locked {
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		startSecond()
		<-c2Acquired
	}
	close(resumeReading)
	<-admitted
	if locked {
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		startSecond()
		waitFor(t, "C2's internal permit", func() bool { return len(q.internal) == 1 })
	}
	close(register)
	<-registered
	if locked {
		if err := <-public; err != nil {
			t.Fatal(err)
		}
		<-c2Acquired
	} else {
		q.mu.Lock()
		for _, charged := range q.public {
			if !charged {
				t.Error("P did not retain C1's charge")
			}
		}
		q.mu.Unlock()
	}
	close(startC2)
	if err := <-second; err != nil {
		t.Fatal(err)
	}
	if !locked {
		if err := <-public; err != nil {
			t.Fatal(err)
		}
	}
	if !locked {
		t.Error("arrival reading did not hold the eligibility mutex")
	}
	if !slices.Equal(order, []string{"C1", "P", "C2"}) {
		t.Errorf("caller waited through two custody mints: %v", order)
	}
	idle(t, q)
}

// Repeat the original 120 orders x four completion policies with a third
// public caller held at each audited interval. Prefixes create running custody
// or loans when needed. Keep the pause until progress needs its release.
// For the indivisible reading/admission step, release before waiting on mu.
func TestCustodyBudgetAcrossPausedCallerIntervals(t *testing.T) {
	quietLog(t)
	stages := []string{"entry", "reading", "admitted", "registered", "waiting", "acquired", "lending", "returned", "left"}
	var visit func([]string, []string)
	visit = func(order, rest []string) {
		if len(rest) != 0 {
			for i, name := range rest {
				visit(append(slices.Clone(order), name), append(slices.Clone(rest[:i]), rest[i+1:]...))
			}
			return
		}
		for policy := range 4 {
			for _, stage := range stages {
				t.Run(fmt.Sprintf("%v/%d/%s", order, policy, stage), func(t *testing.T) {
					inBubble(t, func(t *testing.T) { runPausedCallerSchedule(t, order, policy, stage) })
				})
			}
		}
	}
	visit(nil, []string{"P1", "P2", "peer", "document", "drop"})
}

func runPausedCallerSchedule(t *testing.T, order []string, policy int, stage string) {
	q := productionQueue()
	paused, resume := make(chan struct{}), make(chan struct{})
	released := false
	releaseProbe := func() {
		if !released {
			close(resume)
			released = true
		}
	}
	defer releaseProbe()
	var pauseOnce atomic.Bool
	pause := func() {
		if pauseOnce.CompareAndSwap(false, true) {
			close(paused)
			<-resume
		}
	}
	// Other goroutines may be runnable at the reading pause: Wait cannot run
	// while mu is held. Protect the oracle independently throughout.
	var observation sync.Mutex
	waiting := map[string]int{}
	chargedEpoch := map[string]uint64{}
	running := ""
	var starts []string
	outstanding := false
	completed := 0
	releaseMint := make(chan struct{}, 1)
	done := make(chan error, 7)
	setLauncher(q, func(ctx context.Context, body []byte) ([]byte, error) {
		var req tokenRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		name := req.Audience
		observation.Lock()
		if running != "" {
			t.Errorf("overlap: %s and %s", running, name)
		}
		running = name
		starts = append(starts, name)
		if name[0] == 'P' {
			if waiting[name] > 1 {
				t.Errorf("%s waited through %d custody mints", name, waiting[name])
			}
			delete(waiting, name)
		} else {
			for p := range waiting {
				if chargedEpoch[p] != q.custodyEpoch.Load() {
					waiting[p]++
					chargedEpoch[p] = q.custodyEpoch.Load()
				}
			}
		}
		observation.Unlock()
		select {
		case <-releaseMint:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		observation.Lock()
		running = ""
		observation.Unlock()
		return body, nil
	})
	oldStep, oldAdmission, oldYield := publicStepForTest, afterAdmissionForTest, afterYieldForTest
	defer func() { publicStepForTest, afterAdmissionForTest, afterYieldForTest = oldStep, oldAdmission, oldYield }()
	publicStepForTest = func(step string, body []byte) {
		// Count from the actual reading, not goroutine creation. The epoch is
		// checked independently of the registry's charge bookkeeping.
		if step == "reading" {
			var req tokenRequest
			if err := json.Unmarshal(body, &req); err != nil {
				panic(err)
			}
			observation.Lock()
			waiting[req.Audience] = 0
			if q.custodyEpoch.Load()&1 != 0 {
				waiting[req.Audience] = 1
				chargedEpoch[req.Audience] = q.custodyEpoch.Load()
			}
			observation.Unlock()
			if q.mu.TryLock() {
				q.mu.Unlock()
				t.Error("reading outside eligibility mutex")
			}
		}
		if string(body) == `{"audience":"P0"}` && step == stage {
			pause()
		}
	}
	// P0 reaches these hooks before the other public callers are launched.
	if stage == "admitted" {
		afterAdmissionForTest = pause
	}
	if stage == "lending" {
		afterYieldForTest = pause
	}
	launch := func(name string) {
		public := name[0] == 'P'
		if !public {
			observation.Lock()
			outstanding = true
			observation.Unlock()
		}
		go func() {
			var err error
			switch name {
			case "peer":
				_, err = MintBoundToken(t.Context(), wantPeerAudience, testBinding(1))
			case "document":
				_, err = MintBoundToken(t.Context(), wantSealingAudience, testBinding(2))
			case "drop":
				_, err = MintCustodyOIDCToken(t.Context(), "drop")
			case "P0":
				ctx := context.Context(t.Context())
				if stage == "entry" || stage == "returned" {
					at := 1
					if stage == "returned" {
						at = 2
					}
					ctx = &publicIntervalContext{Context: ctx, at: at, pause: pause}
				}
				_, err = q.mint(ctx, []byte(`{"audience":"P0"}`))
			case "C0":
				_, err = MintCustodyOIDCToken(t.Context(), "C0")
			default:
				_, err = MintOIDCToken(t.Context(), name)
			}
			observation.Lock()
			if !public {
				outstanding = false
			}
			completed++
			observation.Unlock()
			done <- err
		}()
	}
	snapshot := func() (string, bool, int) {
		observation.Lock()
		defer observation.Unlock()
		return running, outstanding, completed
	}
	finish := func() {
		current, _, _ := snapshot()
		if current == "" {
			t.Fatal("no mint to finish")
		}
		releaseMint <- struct{}{}
		synctest.Wait()
	}
	count := 6
	switch stage {
	case "reading", "admitted", "registered", "waiting":
		launch("C0")
		count++
		synctest.Wait()
	case "lending", "returned":
		q.active <- struct{}{} // P0 acquires first and lends to C0
	}
	launch("P0")
	if stage == "reading" {
		<-paused
	} else {
		synctest.Wait()
	}
	if stage == "lending" || stage == "returned" {
		launch("C0")
		count++
		synctest.Wait()
		<-q.active
		synctest.Wait()
		if stage == "returned" {
			finish()
		}
	}
	if stage == "waiting" {
		if len(q.public) != 1 || len(q.active) != 1 {
			t.Fatal("probe did not wait for active")
		}
	} else {
		select {
		case <-paused:
		default:
			t.Fatal("probe did not reach interval")
		}
	}
	// Pin the interval itself, not just the hook's name. In particular the
	// returned pause must follow hand-back, and left must precede the issuer.
	if stage == "reading" {
		if len(q.admitted) != 0 || q.custodyEpoch.Load() != 1 {
			t.Fatal("reading pause did not precede admission during C0")
		}
	} else {
		q.mu.Lock()
		places, entries, minting := len(q.admitted), len(q.public), q.publicMinting
		charged := false
		for _, value := range q.public {
			charged = value
		}
		q.mu.Unlock()
		wantPlaces, wantEntries, wantMinting := 1, 1, 0
		wantActive, wantInternal, wantEpoch := 1, 0, uint64(0)
		wantCharged := false
		switch stage {
		case "entry":
			wantPlaces, wantEntries, wantActive = 0, 0, 0
		case "admitted":
			wantEntries, wantInternal, wantEpoch = 0, 1, 1
		case "registered", "waiting", "lending":
			wantInternal, wantEpoch, wantCharged = 1, 1, true
		case "returned":
			wantEpoch, wantCharged = 2, true
		case "left":
			wantEntries, wantMinting = 0, 1
		}
		if places != wantPlaces || entries != wantEntries || minting != wantMinting ||
			len(q.active) != wantActive || len(q.internal) != wantInternal ||
			q.custodyEpoch.Load() != wantEpoch || charged != wantCharged {
			t.Fatalf("wrong %s interval: admitted=%d registered=%d minting=%d active=%d internal=%d epoch=%d charged=%t",
				stage, places, entries, minting, len(q.active), len(q.internal), q.custodyEpoch.Load(), charged)
		}
	}
	startAt := 0
	if stage == "reading" {
		releaseMint <- struct{}{}
		// Let the first public event contend on mu while C0 tries to end.
		// Custody events remain serialized behind C0 as in the base schedules.
		if order[0][0] == 'P' {
			launch(order[0])
			startAt = 1
		}
		releaseProbe()
		synctest.Wait()
		if startAt == 1 && (policy == 1 || policy == 3) {
			finish()
		}
	}
	advance := func() {
		current, _, _ := snapshot()
		if current != "" {
			finish()
			return
		}
		if !released {
			releaseProbe()
			synctest.Wait()
			return
		}
		t.Fatal("no progress after releasing probe")
	}
	for _, name := range order[startAt:] {
		public := name[0] == 'P'
		if !public {
			for {
				_, busy, _ := snapshot()
				if !busy {
					break
				}
				advance()
			}
		}
		launch(name)
		synctest.Wait()
		if policy == 3 || policy == 1 && public || policy == 2 && !public {
			current, _, _ := snapshot()
			if current == "" {
				advance()
				current, _, _ = snapshot()
			}
			if current != "" {
				finish()
			}
		}
	}
	for {
		_, _, n := snapshot()
		if n == count {
			break
		}
		advance()
	}
	releaseProbe()
	for range count {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if len(starts) != count || len(waiting) != 0 {
		t.Fatalf("starts=%v waiting=%v", starts, waiting)
	}
	var got, want []string
	for _, name := range starts {
		if name == "P1" || name == "P2" {
			got = append(got, name)
		}
	}
	for _, name := range order {
		if name[0] == 'P' {
			want = append(want, name)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("public order=%v want=%v", got, want)
	}
	idle(t, q)
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.public) != 0 || q.publicMinting != 0 || q.custodyRunning || q.custodyEpoch.Load()&1 != 0 {
		t.Fatal("fairness state leaked")
	}
}
