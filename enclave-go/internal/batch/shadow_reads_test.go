package batch

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// What shadow reads of its own cannot change an outcome. A manifest read that
// fails, or that never comes back, leaves a read, a claim and a recovery as
// they are with the switch off: each is answered and worked to the same end,
// and none waits longer than shadowStoreLimit for such a read. The job's
// writes then carry no_manifest, never not_usable: held answers a storage
// error with today's storage error, not with the retry of an epoch it may not
// use. The tests run in a synctest bubble, so the waits are measured on the
// bubble's clock and take no real time.

// manifestReads makes every read of a manifest fail, or wait for the read's
// context to end, and keeps how long each one waited.
type manifestReads struct {
	hang bool

	mu     sync.Mutex
	waited []time.Duration
}

func (m *manifestReads) read(ctx context.Context, name string) error {
	if !strings.HasSuffix(name, "/manifest.enc") {
		return nil
	}
	began := time.Now()
	err := errors.New("the store did not answer")
	if m.hang {
		<-ctx.Done()
		err = ctx.Err()
	}
	m.mu.Lock()
	m.waited = append(m.waited, time.Since(began))
	m.mu.Unlock()
	return err
}

func (m *manifestReads) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.waited)
}

// shadowOutcomeOf is what a read answers, without the job's ids.
func shadowOutcomeOf(t *testing.T, b *Batch) string {
	t.Helper()
	type result struct {
		CustomID string
		Status   int
		Body     any
		Error    any
	}
	view := struct {
		Status        string
		RequestCounts RequestCounts
		Usage         *Usage
		Results       []result
	}{Status: b.Status, RequestCounts: b.RequestCounts, Usage: b.Usage}
	for _, r := range b.Results {
		one := result{CustomID: r.CustomID, Error: r.Error}
		if r.Response != nil {
			one.Status, one.Body = r.Response.StatusCode, r.Response.Body
		}
		view.Results = append(view.Results, one)
	}
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// shadowReadsRun is one run of the sequence: a new job is read, claimed by an
// instance that then stops, and taken up and finished by another one, each
// instance with its own empty memory.
type shadowReadsRun struct {
	first, final string
	// Each operation's time on the bubble's clock.
	read, claim, recovery time.Duration
	// The reads of the job's manifest in each operation.
	readReads, claimReads, recoveryReads int
	claimer, recoverer                   *shadowFixture
	id                                   string
	claimedRecord                        []byte
}

func runShadowReads(t *testing.T, mode string, pool bool, reads *manifestReads) shadowReadsRun {
	t.Helper()
	var run shadowReadsRun
	f := newShadowFixture(t, mode)
	created := f.create(t, pool)
	run.id = created.ID
	f.timed.mu.Lock()
	f.timed.beforeGet = reads.read
	f.timed.mu.Unlock()

	g := f.another(t, mode, "shadow-worker-2")
	run.claimer = g
	before, began := reads.count(), time.Now()
	run.first = shadowOutcomeOf(t, g.read(t, run.id))
	run.read, run.readReads = time.Since(began), reads.count()-before

	before, began = reads.count(), time.Now()
	if pool {
		stored, err := f.timed.Get(t.Context(), auctionActiveJobName(run.id))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := g.service.loadAuctionJob(t.Context(), stored, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := g.service.claimAuctionJob(t.Context(), stored, aj); err != nil || !ok {
			t.Fatalf("claim %v %v", ok, err)
		}
	} else if _, _, ok, err := g.service.claim(t.Context(), activeJobName(run.id)); err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	run.claim, run.claimReads = time.Since(began), reads.count()-before
	run.claimedRecord = f.object(t, activeName(run.id))

	// The claimer stops; its lease runs out and another instance takes the
	// job up.
	f.clock.Advance(3 * time.Minute)
	h := f.another(t, mode, "shadow-worker-3")
	run.recoverer = h
	before, began = reads.count(), time.Now()
	if pool {
		h.runPool(t, created)
	} else if err := h.service.runAvailable(t.Context()); err != nil {
		t.Fatal(err)
	}
	run.recovery, run.recoveryReads = time.Since(began), reads.count()-before
	run.final = shadowOutcomeOf(t, h.read(t, run.id))
	return run
}

func TestShadowStorageReadsChangeNoOutcome(t *testing.T) {
	// The bound itself: a read of shadow's own waits at most five seconds.
	if shadowStoreLimit != 5*time.Second {
		t.Fatalf("shadow's storage calls are bounded at %v", shadowStoreLimit)
	}
	for _, hang := range []bool{false, true} {
		for _, pool := range []bool{false, true} {
			name := "a failing manifest read/" + shadowTestKindName(pool)
			if hang {
				name = "a manifest read that never answers/" + shadowTestKindName(pool)
			}
			t.Run(name, func(t *testing.T) {
				var off, shadow shadowReadsRun
				offReads, shadowReads := &manifestReads{hang: hang}, &manifestReads{hang: hang}
				synctest.Test(t, func(t *testing.T) { off = runShadowReads(t, StorageModeOff, pool, offReads) })
				synctest.Test(t, func(t *testing.T) {
					shadow = runShadowReads(t, StorageModeShadow, pool, shadowReads)
					kind := shadowTestKind(pool)

					// Answered and worked as with the switch off.
					if shadow.first != off.first || shadow.final != off.final {
						t.Fatalf("outcomes differ from off:\n first %s\n   off %s\n final %s\n   off %s", shadow.first, off.first, shadow.final, off.final)
					}
					if !strings.Contains(off.final, `"Status":"completed"`) {
						t.Fatalf("the job did not finish: %s", off.final)
					}

					// Every operation looked for the manifest, and no look
					// waited longer than its limit: each operation took the
					// limit once per look that did not answer.
					if shadow.readReads != 1 || shadow.claimReads != 1 || shadow.recoveryReads == 0 {
						t.Fatalf("manifest reads: read %d, claim %d, recovery %d", shadow.readReads, shadow.claimReads, shadow.recoveryReads)
					}
					wait := time.Duration(0)
					if hang {
						wait = shadowStoreLimit
					}
					shadowReads.mu.Lock()
					for _, waited := range shadowReads.waited {
						if waited != wait {
							t.Errorf("a manifest read waited %v, want %v", waited, wait)
						}
					}
					shadowReads.mu.Unlock()
					t.Logf("read %v, claim %v, recovery %v with %d manifest reads, each waiting %v", shadow.read, shadow.claim, shadow.recovery, shadow.recoveryReads, wait)
					if shadow.read != wait || shadow.claim != wait || shadow.recovery > time.Duration(shadow.recoveryReads)*wait {
						t.Fatalf("read took %v, claim %v, recovery %v for %d reads; want %v a read", shadow.read, shadow.claim, shadow.recovery, shadow.recoveryReads, wait)
					}

					// The writes carry no_manifest, and nothing was counted
					// that held would not have answered: no failed check, no
					// not_usable, no agreed check from a manifest never read.
					if got := note(t, shadow.claimedRecord, true); got != format3.NoteNoManifest {
						t.Fatalf("the claim wrote %q", got)
					}
					if got := note(t, shadow.recoverer.object(t, finishedName(shadow.id)), true); got != format3.NoteNoManifest {
						t.Fatalf("the finished record carries %q", got)
					}
					for _, worker := range []*shadowFixture{shadow.claimer, shadow.recoverer} {
						for _, outcome := range []ShadowOutcome{ShadowNoneNotUsable, ShadowSelfStopped, ShadowFailed, ShadowMissing, ShadowOK} {
							if n := worker.total(outcome); n != 0 {
								t.Errorf("outcome %d counted %d times", outcome, n)
							}
						}
					}
					if shadow.claimer.count(ShadowNoneNoManifest, ShadowClaim, kind) != 1 || shadow.recoverer.total(ShadowNoneNoManifest) < 2 {
						t.Fatalf("no_manifest written: claim %d, recovery %d", shadow.claimer.count(ShadowNoneNoManifest, ShadowClaim, kind), shadow.recoverer.total(ShadowNoneNoManifest))
					}
				})
				// With the switch off nothing looks for a manifest.
				if offReads.count() != 0 || off.read != 0 || off.claim != 0 || off.recovery != 0 {
					t.Fatalf("off read the manifest %d times", offReads.count())
				}
			})
		}
	}
}

// Once the manifest can be read again, a job whose writes carried
// no_manifest gets its real fields back.
func TestShadowFieldsComeBackAfterAFailedManifestRead(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			reads := &manifestReads{}
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			f.timed.mu.Lock()
			f.timed.beforeGet = reads.read
			f.timed.mu.Unlock()
			g := f.another(t, StorageModeShadow, "shadow-worker-2")
			if pool {
				stored, _ := f.timed.Get(t.Context(), auctionActiveJobName(created.ID))
				aj, err := g.service.loadAuctionJob(t.Context(), stored, "")
				if err != nil {
					t.Fatal(err)
				}
				if _, ok, err := g.service.claimAuctionJob(t.Context(), stored, aj); err != nil || !ok {
					t.Fatalf("claim %v %v", ok, err)
				}
			} else if _, _, ok, err := g.service.claim(t.Context(), activeJobName(created.ID)); err != nil || !ok {
				t.Fatalf("claim %v %v", ok, err)
			}
			if got := note(t, f.object(t, activeName(created.ID)), true); got != format3.NoteNoManifest {
				t.Fatalf("the claim wrote %q", got)
			}
			f.timed.mu.Lock()
			f.timed.beforeGet = nil
			f.timed.mu.Unlock()
			f.clock.Advance(3 * time.Minute)
			h := f.another(t, StorageModeShadow, "shadow-worker-3")
			h.run(t, created, pool)
			f.recordField(t, finishedName(created.ID))
			if h.total(ShadowFailed)+h.total(ShadowNoneNotUsable) != 0 || h.total(ShadowNoneNoManifest) == 0 {
				t.Fatalf("failed %d, not_usable %d, no_manifest met %d", h.total(ShadowFailed), h.total(ShadowNoneNotUsable), h.total(ShadowNoneNoManifest))
			}
		})
	}
}

// The held key failing for a reason of its own while a field is made, its
// wrap or its MAC, says nothing about the epoch: the object gets no_manifest,
// as after a failed read, and never not_usable.
func TestShadowHeldKeyFailureOfItsOwnWritesNoManifest(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			kind := shadowTestKind(pool)
			keys := f.keys.fakeHeldKeys
			keys.mu.Lock()
			keys.wrapErr = errors.New("no randomness")
			keys.macErr = errors.New("no randomness")
			keys.mu.Unlock()
			f.run(t, created, pool)
			if got := note(t, f.object(t, finishedName(created.ID)), true); got != format3.NoteNoManifest {
				t.Fatalf("the finished record carries %q", got)
			}
			for _, name := range f.artifacts(created.ID) {
				if name == inputName(created.ID) {
					continue
				}
				if got := note(t, f.object(t, name), false); got != format3.NoteNoManifest {
					t.Fatalf("%s carries %q", name, got)
				}
			}
			if f.total(ShadowNoneNotUsable)+f.total(ShadowSelfStopped)+f.total(ShadowFailed) != 0 || f.count(ShadowNoneNoManifest, ShadowFinishing, kind) == 0 {
				t.Fatalf("not_usable %d, self_stopped %d, failed %d, no_manifest at finishing %d", f.total(ShadowNoneNotUsable),
					f.total(ShadowSelfStopped), f.total(ShadowFailed), f.count(ShadowNoneNoManifest, ShadowFinishing, kind))
			}
		})
	}
}
