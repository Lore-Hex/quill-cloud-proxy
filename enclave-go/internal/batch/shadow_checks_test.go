package batch

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// shadowZero reports the outcomes that have to stay zero when every check
// agrees, and what each was counted.
func (f *shadowFixture) shadowZero(t *testing.T) {
	t.Helper()
	for _, outcome := range []ShadowOutcome{ShadowFailed, ShadowMissing, ShadowNoneNoEpoch, ShadowNoneNoManifest, ShadowNoneNotUsable, ShadowSelfStopped, ShadowUnknownSchema, ShadowNoEpochAtCreate, ShadowNoManifestAtCreate, ShadowWouldGiveUp} {
		if n := f.total(outcome); n != 0 {
			t.Errorf("outcome %d counted %d times", outcome, n)
		}
	}
}

func TestShadowWorkCarriesAndChecksTheFieldsToTheFinishedRecord(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			id, kind := created.ID, shadowTestKind(pool)
			// The instance that works on the job is another one, with its own
			// empty memory: what it checks it reads from the store.
			g := f.another(t, StorageModeShadow, "shadow-worker-2")
			g.run(t, created, pool)

			_, hash := f.manifestOf(t, id)
			artifacts := f.artifacts(id)
			if len(artifacts) < 5 {
				t.Fatalf("artifacts %v", artifacts)
			}
			for _, name := range artifacts {
				if side := f.artifactField(t, id, name, hash); side.Epoch != heldTestEpoch {
					t.Fatalf("%s: epoch %s", name, side.Epoch)
				}
			}
			if _, err := f.timed.Get(t.Context(), activeName(id)); !errors.Is(err, ErrNotFound) {
				t.Fatal("the active record stayed")
			}
			side, without := f.recordField(t, finishedName(id))
			if side.Manifest != hash || side.Epoch != heldTestEpoch {
				t.Fatalf("finished field %+v", side)
			}
			// The field is the finished name's: under the active name the
			// same bytes have another MAC.
			input, _ := format3.RecordSideMACInput(activeName(id), side.Schema, side.Epoch, side.Manifest, without)
			if mac, _ := f.keys.MAC(side.Epoch, lastingUntil, input); bytes.Equal(mac, side.MAC[:]) {
				t.Fatal("the finished record carries a field of its active name")
			}

			for _, op := range []ShadowOperation{ShadowClaim, ShadowRewrite, ShadowFinishing} {
				if g.count(ShadowOK, op, kind) == 0 {
					t.Errorf("operation %d: no check agreed", op)
				}
			}
			g.shadowZero(t)
			if got := g.read(t, id); got.Status != StatusCompleted || len(got.Results) != 2 {
				t.Fatalf("read %s with %d results", got.Status, len(got.Results))
			}
			// The read checked the record and each result it opened.
			if g.count(ShadowOK, ShadowRead, kind) < 3 {
				t.Fatalf("read checks agreed %d times", g.count(ShadowOK, ShadowRead, kind))
			}
			g.shadowZero(t)
		})
	}
}

func TestShadowRecoveryAfterAStop(t *testing.T) {
	t.Run("managed, a lease that ran out", func(t *testing.T) {
		f := newShadowFixture(t, StorageModeShadow)
		created := f.create(t, false)
		// This instance takes the job and stops before it works on it.
		if _, _, ok, err := f.service.claim(t.Context(), activeJobName(created.ID)); err != nil || !ok {
			t.Fatalf("claim %v %v", ok, err)
		}
		f.clock.Advance(3 * time.Minute)
		g := f.another(t, StorageModeShadow, "shadow-worker-2")
		g.run(t, created, false)
		if g.count(ShadowOK, ShadowRecovery, ShadowManaged) < 2 {
			t.Fatalf("recovery checks agreed %d times, want the load and the claim", g.count(ShadowOK, ShadowRecovery, ShadowManaged))
		}
		f.recordField(t, terminalJobName(created.ID))
		g.shadowZero(t)
	})
	t.Run("pool, a lease that ran out", func(t *testing.T) {
		f := newShadowFixture(t, StorageModeShadow)
		created := f.create(t, true)
		stored, err := f.timed.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := f.service.loadAuctionJob(t.Context(), stored, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := f.service.claimAuctionJob(t.Context(), stored, aj); err != nil || !ok {
			t.Fatalf("claim %v %v", ok, err)
		}
		f.clock.Advance(3 * time.Minute)
		g := f.another(t, StorageModeShadow, "shadow-worker-2")
		g.run(t, created, true)
		if g.count(ShadowOK, ShadowRecovery, ShadowPool) < 2 {
			t.Fatalf("recovery checks agreed %d times", g.count(ShadowOK, ShadowRecovery, ShadowPool))
		}
		f.recordField(t, auctionTerminalJobName(created.ID))
		g.shadowZero(t)
	})
	t.Run("pool, a stop between the two writes of finishing", func(t *testing.T) {
		f := newShadowFixture(t, StorageModeShadow)
		created := f.create(t, true)
		id := created.ID
		f.timed.beforePut = func(name string) error {
			if name == auctionTerminalJobName(id) {
				return errors.New("stopped")
			}
			return nil
		}
		f.runPool(t, created)
		f.timed.beforePut = nil
		active, _ := f.recordField(t, auctionActiveJobName(id))
		if aj, err := decodeAuctionJob(f.object(t, auctionActiveJobName(id))); err != nil || !aj.terminal() {
			t.Fatalf("the active record is not finished: %v", err)
		}
		g := f.another(t, StorageModeShadow, "shadow-worker-2")
		runAuctionTickAndWait(t.Context(), g.service)
		if _, err := f.timed.Get(t.Context(), auctionActiveJobName(id)); !errors.Is(err, ErrNotFound) {
			t.Fatal("the active record stayed")
		}
		// The copy under the finished name has a field made for that name.
		finished, without := f.recordField(t, auctionTerminalJobName(id))
		if finished.MAC == active.MAC {
			t.Fatal("the finished copy kept the active record's field")
		}
		if aj, err := decodeAuctionJob(without); err != nil || !aj.terminal() {
			t.Fatalf("the finished copy: %v", err)
		}
		if g.count(ShadowOK, ShadowRecovery, ShadowPool) == 0 {
			t.Fatal("the recovery's check was not counted")
		}
		g.shadowZero(t)
	})
}

// A job created before shadow, or by an image at off, has no field and no
// manifest. An instance in shadow passes it over before any check, counts
// nothing for it, and adds no field or note to anything of it: its rewrites,
// its results, its finished record, a Pool job's copy to its finished name.
func TestShadowPassesOverJobsFromBeforeShadow(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, stop := range []bool{false, true} {
			if stop && !pool {
				continue
			}
			name := shadowTestKindName(pool)
			if stop {
				name += ", copied to its finished name by a recovery"
			}
			t.Run(name, func(t *testing.T) {
				f := newShadowFixture(t, StorageModeOff)
				created := f.create(t, pool)
				id := created.ID
				g := f.another(t, StorageModeShadow, "shadow-worker-2")
				if stop {
					g.timed.beforePut = func(name string) error {
						if name == auctionTerminalJobName(id) {
							return errors.New("stopped")
						}
						return nil
					}
					g.runPool(t, created)
					g.timed.beforePut = nil
					// A third instance's scan finds the finished job under its
					// active name and copies it to its finished name.
					h := f.another(t, StorageModeShadow, "shadow-worker-3")
					runAuctionTickAndWait(t.Context(), h.service)
					if seen := h.seen.observations(); len(seen) != 0 {
						t.Fatalf("the recovery observed %v", seen)
					}
					if got := g.read(t, id); got.Status != StatusCompleted {
						t.Fatalf("status %s", got.Status)
					}
				} else {
					g.run(t, created, pool)
				}
				g.read(t, id)
				for _, object := range f.jobObjects(id) {
					if bytes.Contains(f.object(t, object), []byte(`"side"`)) || strings.HasSuffix(object, "/manifest.enc") {
						t.Fatalf("%s: something was added beside a job from before shadow", object)
					}
				}
				if !strings.Contains(strings.Join(f.jobObjects(id), " "), finishedName(id)) {
					t.Fatal("the job did not finish")
				}
				if seen := g.seen.observations(); len(seen) != 0 {
					t.Fatalf("observed %v", seen)
				}
				for outcome := range shadowOutcomes {
					if n := g.total(outcome); n != 0 {
						t.Fatalf("outcome %d counted %d times", outcome, n)
					}
				}
				if _, wraps, unwraps, macs := f.keys.counts(); wraps+unwraps+macs != 0 {
					t.Fatalf("the held key was used %d times", wraps+unwraps+macs)
				}
				// Looking for the manifest cost each instance in shadow one
				// read, once.
				reads, instances := 0, 1
				if stop {
					instances = 2
				}
				f.timed.mu.Lock()
				for _, object := range f.timed.gets {
					if object == shadowManifestName(id) {
						reads++
					}
				}
				f.timed.mu.Unlock()
				if reads != instances {
					t.Fatalf("the manifest was looked for %d times by %d instances", reads, instances)
				}
			})
		}
	}
}

func TestShadowChecksCountWhatTheyFindAndChangeNothing(t *testing.T) {
	type tamper func(t *testing.T, f *shadowFixture, id string)
	changeRecord := func(old, replacement string) tamper {
		return func(t *testing.T, f *shadowFixture, id string) {
			f.put(t, activeName(id), swapBytes(t, f.object(t, activeName(id)), old, replacement))
		}
	}
	cases := []struct {
		name    string
		tamper  tamper
		outcome ShadowOutcome
		// after is the note or field the next write of the record by a
		// worker carries: "" for a real field.
		after string
	}{
		{"a changed record", changeRecord(`"error":null`, `"error":"changed"`), ShadowFailed, ""},
		{"a field that names another manifest", func(t *testing.T, f *shadowFixture, id string) {
			stored := f.object(t, activeName(id))
			_, side := format3.CutSide(stored, true)
			other := side.Manifest
			other[0] ^= 0xff
			f.put(t, activeName(id), swapBytes(t, stored, hex.EncodeToString(side.Manifest[:]), hex.EncodeToString(other[:])))
		}, ShadowFailed, format3.NoteNoManifest},
		// Not checked, and never turned into a disqualifying not_usable: the
		// writes carry no_manifest while the epoch is usable.
		{"a field of another schema", changeRecord(`"schema":1,`, `"schema":2,`), ShadowUnknownSchema, format3.NoteNoManifest},
		{"an unreadable field", changeRecord(`"schema":1,`, `"schema":1,"x":1,`), ShadowFailed, ""},
		{"a missing field", func(t *testing.T, f *shadowFixture, id string) {
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			f.put(t, activeName(id), without)
		}, ShadowMissing, ""},
		{"a note", func(t *testing.T, f *shadowFixture, id string) {
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			field, _ := format3.NoteSideField(format3.NoteNotUsable)
			stored, _ := format3.WithSide(without, field)
			f.put(t, activeName(id), stored)
		}, ShadowNoneNotUsable, ""},
		{"another job's manifest", func(t *testing.T, f *shadowFixture, id string) {
			other := f.create(t, validAuctionBatchID(id))
			f.put(t, shadowManifestName(id), f.object(t, shadowManifestName(other.ID)))
		}, ShadowFailed, format3.NoteNoManifest},
		{"no manifest", func(t *testing.T, f *shadowFixture, id string) {
			stored, _ := f.timed.Get(t.Context(), shadowManifestName(id))
			_ = f.timed.Delete(t.Context(), stored.Name, stored.Generation)
		}, ShadowFailed, format3.NoteNoManifest},
		{"a record that disagrees with its manifest", func(t *testing.T, f *shadowFixture, id string) {
			// A record of another owner, its field made anew over it: the
			// MAC verifies, the comparison with the manifest does not.
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			var record map[string]any
			decoder := json.NewDecoder(bytes.NewReader(without))
			decoder.UseNumber()
			if err := decoder.Decode(&record); err != nil {
				t.Fatal(err)
			}
			if validAuctionBatchID(id) {
				created, _ := record["created_at"].(json.Number).Int64()
				record["created_at"] = created - 1
			} else {
				record["model"] = "other/model"
			}
			changed, _ := json.Marshal(record)
			f.put(t, activeName(id), f.service.shadowRecord(f.createdSide(t, id), ShadowCreate, activeName(id), changed))
		}, ShadowFailed, ""},
	}
	for _, tc := range cases {
		for _, pool := range []bool{false, true} {
			t.Run(tc.name+"/"+shadowTestKindName(pool), func(t *testing.T) {
				f := newShadowFixture(t, StorageModeShadow)
				created := f.create(t, pool)
				id, kind := created.ID, shadowTestKind(pool)
				tc.tamper(t, f, id)
				before := f.object(t, activeName(id))

				// A read by another instance counts what it finds, and is
				// answered as today.
				g := f.another(t, StorageModeShadow, "shadow-worker-2")
				got := g.read(t, id)
				if got.ID != id || got.RequestCounts.Total != 2 {
					t.Fatalf("read %+v", got)
				}
				if g.count(tc.outcome, ShadowRead, kind) != 1 {
					t.Fatalf("read counted %d", g.count(tc.outcome, ShadowRead, kind))
				}
				if !bytes.Equal(before, f.object(t, activeName(id))) {
					t.Fatal("a read changed the record")
				}
				if tc.outcome != ShadowOK && g.count(ShadowOK, ShadowRead, kind) != 0 {
					t.Fatal("a check that found something also agreed")
				}

				// The job is worked on as today, and the first write of its
				// record carries what this instance can make.
				g.run(t, created, pool)
				stored := f.object(t, finishedName(id))
				_, side := format3.CutSide(stored, true)
				switch tc.after {
				case "":
					if side.Kind != format3.SideRecord {
						t.Fatalf("the finished record carries %+v", side)
					}
					f.recordField(t, finishedName(id))
				default:
					if side.Kind != format3.SideNote || side.Note != tc.after {
						t.Fatalf("the finished record carries %+v, want the note %s", side, tc.after)
					}
				}
			})
		}
	}
}

// createdSide is the side the job's create made, as an instance that opened
// its manifest has it.
func (f *shadowFixture) createdSide(t *testing.T, id string) *shadowJob {
	t.Helper()
	manifest, hash := f.manifestOf(t, id)
	held := &heldJob{batchID: id, epoch: manifest.Epoch, manifest: manifest, manifestHash: hash, owner: manifest.Owner}
	return &shadowJob{batchID: id, kind: shadowKindOf(id), epoch: manifest.Epoch, hasEpoch: true, held: held}
}

func swapBytes(t *testing.T, data []byte, old, replacement string) []byte {
	t.Helper()
	if n := bytes.Count(data, []byte(old)); n != 1 {
		t.Fatalf("%q occurs %d times", old, n)
	}
	return bytes.Replace(data, []byte(old), []byte(replacement), 1)
}

func TestShadowWithoutTheEpochOrItsPermission(t *testing.T) {
	cases := []struct {
		name    string
		change  func(g *shadowFixture)
		outcome ShadowOutcome
	}{
		{"its keyring does not hold the epoch", func(g *shadowFixture) { g.keys.setUsable(heldTestEpoch, false) }, ShadowNoneNotUsable},
		{"its permission has run out", func(g *shadowFixture) { g.clocks.advanceRunning(heldPermissionFor) }, ShadowSelfStopped},
	}
	for _, tc := range cases {
		for _, pool := range []bool{false, true} {
			t.Run(tc.name+"/"+shadowTestKindName(pool), func(t *testing.T) {
				f := newShadowFixture(t, StorageModeShadow)
				created := f.create(t, pool)
				id, kind := created.ID, shadowTestKind(pool)
				// Another instance, which may not use the epoch: its own
				// keyring and clocks.
				keys := newShadowKeyring(f.clock.Now(), heldTestEpoch)
				g := newShadowInstance(t, StorageModeShadow, "shadow-worker-2", f.timed, f.kms, keys, nil)
				g.clock = f.clock
				g.service.now = f.clock.Now
				tc.change(g)
				g.read(t, id)
				if g.count(tc.outcome, ShadowRead, kind) != 1 || g.total(ShadowOK) != 0 {
					t.Fatalf("read: counted %d, side_ok %d", g.count(tc.outcome, ShadowRead, kind), g.total(ShadowOK))
				}
				// It works on the job as today and writes notes: held would
				// have answered with a retry, or stopped itself.
				g.run(t, created, pool)
				if got := note(t, f.object(t, finishedName(id)), true); got != format3.NoteNotUsable {
					t.Fatalf("finished record note %q", got)
				}
				if tc.outcome == ShadowSelfStopped && g.total(ShadowSelfStopped) < 2 {
					t.Fatal("the writes without a permission were not counted as self_stopped")
				}
				if g.total(ShadowNoneNotUsable) == 0 || g.total(ShadowFailed)+g.total(ShadowMissing) != 0 {
					t.Fatalf("not_usable %d, failed %d, missing %d", g.total(ShadowNoneNotUsable), g.total(ShadowFailed), g.total(ShadowMissing))
				}
				// An instance that may use the epoch meets the notes.
				f.read(t, id)
				if f.count(ShadowNoneNotUsable, ShadowRead, kind) == 0 {
					t.Fatal("the note of the finished record was not met")
				}

				// A second job, which the instance takes and then stops. A
				// holder that takes it up meets the note, gets the job's
				// context from its manifest, and writes real fields again:
				// every artifact and the finished record check.
				second := f.create(t, pool)
				shadowTestClaim(t, g, second)
				if got := note(t, f.object(t, activeName(second.ID)), true); got != format3.NoteNotUsable {
					t.Fatalf("the claim wrote %q", got)
				}
				f.clock.Advance(3 * time.Minute)
				h := f.another(t, StorageModeShadow, "shadow-worker-3")
				h.run(t, second, pool)
				if h.count(ShadowNoneNotUsable, ShadowRecovery, kind) == 0 {
					t.Fatal("the holder did not meet the note")
				}
				_, hash := f.manifestOf(t, second.ID)
				for _, artifact := range f.artifacts(second.ID) {
					f.artifactField(t, second.ID, artifact, hash)
				}
				f.recordField(t, finishedName(second.ID))
				if h.total(ShadowFailed)+h.total(ShadowMissing)+h.total(ShadowNoneNoManifest) != 0 || h.count(ShadowOK, ShadowFinishing, kind) == 0 {
					t.Fatalf("failed %d, missing %d, no_manifest %d, finishing agreed %d", h.total(ShadowFailed), h.total(ShadowMissing), h.total(ShadowNoneNoManifest), h.count(ShadowOK, ShadowFinishing, kind))
				}
			})
		}
	}
}

func TestShadowMissingFieldIsToldFromANoteAndTheFieldComesBack(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			id, kind := created.ID, shadowTestKind(pool)
			// An image without this code rewrote the record and dropped the
			// field.
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			f.put(t, activeName(id), without)
			g := f.another(t, StorageModeShadow, "shadow-worker-2")
			g.run(t, created, pool)
			if g.total(ShadowMissing) == 0 || g.total(ShadowNoneNoEpoch)+g.total(ShadowNoneNoManifest)+g.total(ShadowNoneNotUsable) != 0 {
				t.Fatalf("missing %d", g.total(ShadowMissing))
			}
			if g.count(ShadowMissing, ShadowClaim, kind)+g.count(ShadowMissing, ShadowRecovery, kind) == 0 {
				t.Fatal("the worker's load did not count the missing field")
			}
			f.recordField(t, finishedName(id))
			if g.total(ShadowFailed) != 0 {
				t.Fatalf("failed %d", g.total(ShadowFailed))
			}
		})
	}
}

// A record's side MAC is over the bytes stored, so it checks in an instance
// that would encode the same record differently: nothing is encoded again.
func TestShadowRecordFieldChecksOverTheStoredBytes(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			id, kind := created.ID, shadowTestKind(pool)
			without, _ := format3.CutSide(f.object(t, activeName(id)), true)
			// The same record with its keys in another order and white space,
			// as another encoder might write it, with a field made over it.
			var record map[string]json.RawMessage
			if err := json.Unmarshal(without, &record); err != nil {
				t.Fatal(err)
			}
			keys := make([]string, 0, len(record))
			for key := range record {
				keys = append(keys, key)
			}
			var other bytes.Buffer
			other.WriteString("{ ")
			for i := len(keys) - 1; i >= 0; i-- {
				if i != len(keys)-1 {
					other.WriteString(", ")
				}
				encodedKey, _ := json.Marshal(keys[i])
				other.Write(encodedKey)
				other.WriteString(": ")
				other.Write(record[keys[i]])
			}
			other.WriteString(" }")
			if bytes.Equal(other.Bytes(), without) {
				t.Fatal("the record was not spelled differently")
			}
			f.put(t, activeName(id), f.service.shadowRecord(f.createdSide(t, id), ShadowRewrite, activeName(id), other.Bytes()))
			f.recordField(t, activeName(id))
			g := f.another(t, StorageModeShadow, "shadow-worker-2")
			g.read(t, id)
			if g.count(ShadowOK, ShadowRead, kind) == 0 || g.total(ShadowFailed) != 0 {
				t.Fatalf("side_ok %d, failed %d", g.count(ShadowOK, ShadowRead, kind), g.total(ShadowFailed))
			}
		})
	}
}

func TestShadowReadByAnotherCallerLooksAtNothing(t *testing.T) {
	f := newShadowFixture(t, StorageModeShadow)
	created := f.create(t, false)
	g := f.another(t, StorageModeShadow, "shadow-worker-2")
	if _, apiErr := getBatchForTest(t.Context(), g.service, "sk-tr-other", created.ID); apiErr == nil || apiErr.Status != 404 {
		t.Fatalf("read by another caller: %#v", apiErr)
	}
	if seen := g.seen.observations(); len(seen) != 0 {
		t.Fatalf("observed %v", seen)
	}
}

// Looking for jobs judges the epoch of a shadow job that its keyring does not
// hold, and counts each job whose epoch is lost once, as held would have
// given it up. Nothing is given up: no marker, no change.
func TestShadowWouldGiveUpOncePerJob(t *testing.T) {
	// The record as its create wrote it names the epoch. Rewritten by an
	// instance that could not use the epoch, which is what happens while an
	// epoch is being lost, or by one that could not read the manifest, it
	// carries a note that names none: the job's manifest does.
	rewrites := []struct {
		name string
		note string
		// rewrite is the claim of the job by another instance.
		rewrite func(t *testing.T, f *shadowFixture, created *Batch)
	}{
		{"as created", "", func(*testing.T, *shadowFixture, *Batch) {}},
		{"after a rewrite by an instance without the epoch", format3.NoteNotUsable, func(t *testing.T, f *shadowFixture, created *Batch) {
			r := newShadowInstance(t, StorageModeShadow, "shadow-worker-nonholder", f.timed, f.kms, newShadowKeyring(f.clock.Now(), heldOtherEpoch), nil)
			shadowTestClaim(t, r, created)
		}},
		{"after a rewrite by an instance that could not read the manifest", format3.NoteNoManifest, func(t *testing.T, f *shadowFixture, created *Batch) {
			reads := &manifestReads{}
			f.timed.mu.Lock()
			f.timed.beforeGet = reads.read
			f.timed.mu.Unlock()
			shadowTestClaim(t, f.another(t, StorageModeShadow, "shadow-worker-noread"), created)
			f.timed.mu.Lock()
			f.timed.beforeGet = nil
			f.timed.mu.Unlock()
		}},
	}
	for _, rewrite := range rewrites {
		for _, pool := range []bool{false, true} {
			t.Run(rewrite.name+"/"+shadowTestKindName(pool), func(t *testing.T) {
				f := newShadowFixture(t, StorageModeShadow)
				created := f.create(t, pool)
				id, kind := created.ID, shadowTestKind(pool)
				rewrite.rewrite(t, f, created)
				if rewrite.note != "" {
					if got := note(t, f.object(t, activeName(id)), true); got != rewrite.note {
						t.Fatalf("the rewrite wrote %q", got)
					}
				}
				// The epoch's only marks are three hours old: no holder is
				// left.
				f.timed.plant(holderMarkName(heldTestEpoch, "batch_worker_gone"), 3*time.Hour)
				for _, worker := range []string{"shadow-worker-1", "shadow-worker-noread"} {
					_ = f.timed.Delete(t.Context(), holderMarkName(heldTestEpoch, worker), 0)
				}
				before := f.object(t, activeName(id))
				for _, mode := range []string{StorageModeOff, StorageModeShadow} {
					g := newShadowInstance(t, mode, "shadow-worker-"+mode, f.timed, f.kms, newShadowKeyring(f.clock.Now(), heldOtherEpoch), nil)
					f.timed.mu.Lock()
					listed := len(f.timed.lists)
					f.timed.mu.Unlock()
					for range 3 {
						g.service.storage.jobs.run(t.Context())
						g.clocks.advanceRunning(heldJudgementFor)
					}
					judged := false
					f.timed.mu.Lock()
					for _, prefix := range f.timed.lists[listed:] {
						judged = judged || prefix == epochMarksPrefix(heldTestEpoch)
					}
					f.timed.mu.Unlock()
					if mode == StorageModeOff {
						if judged || g.service.shadow != nil {
							t.Fatal("with the switch off a shadow job's epoch was judged")
						}
						continue
					}
					if !judged || g.count(ShadowWouldGiveUp, ShadowSearch, kind) != 1 || g.total(ShadowWouldGiveUp) != 1 {
						t.Fatalf("judged %v, would_give_up %d", judged, g.total(ShadowWouldGiveUp))
					}
				}
				if _, err := f.timed.Get(t.Context(), lostMarkerName(id)); !errors.Is(err, ErrNotFound) {
					t.Fatal("a shadow job was given up")
				}
				if !bytes.Equal(before, f.object(t, activeName(id))) {
					t.Fatal("the record changed")
				}
			})
		}
	}
}

// shadowTestClaim lets the instance take the job, and stop.
func shadowTestClaim(t *testing.T, g *shadowFixture, created *Batch) {
	t.Helper()
	if !validAuctionBatchID(created.ID) {
		if _, _, ok, err := g.service.claim(t.Context(), activeJobName(created.ID)); err != nil || !ok {
			t.Fatalf("claim %v %v", ok, err)
		}
		return
	}
	stored, err := g.timed.Get(t.Context(), auctionActiveJobName(created.ID))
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
}

// Every write of a shadow job's record by a lease carries a field, through
// the managed pace and a throttled retry too.
func TestShadowEveryRecordWriteCarriesAField(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newShadowFixture(t, StorageModeShadow)
			created := f.create(t, pool)
			id := created.ID
			var writes, bare, activeWrites int
			throttled := false
			f.timed.beforePut = func(name string) error {
				// The second write of a managed record, the first paced one
				// after the claim, is throttled once and made again.
				if !pool && name == activeJobName(id) {
					activeWrites++
					if activeWrites == 2 {
						throttled = true
						return ErrThrottled
					}
				}
				return nil
			}
			f.timed.afterPut = func(name string) error {
				if name != activeName(id) && name != finishedName(id) {
					return nil
				}
				writes++
				object, _ := f.timed.object(name)
				if _, side := format3.CutSide(object.data, true); side.Kind != format3.SideRecord {
					bare++
				}
				return nil
			}
			f.run(t, created, pool)
			if writes < 3 || bare != 0 || pool == throttled {
				t.Fatalf("%d record writes, %d without a field, throttled %v", writes, bare, throttled)
			}
		})
	}
}

// The facts piece is told the operation and the kind of each observation as
// fixed values: a create, the read, the claim and the finishing of each kind
// are all seen.
func TestShadowObservationsNameTheirCell(t *testing.T) {
	for _, pool := range []bool{false, true} {
		f := newShadowFixture(t, StorageModeShadow)
		created := f.create(t, pool)
		f.run(t, created, pool)
		kind := shadowTestKind(pool)
		cells := map[ShadowOperation]bool{}
		for _, o := range f.seen.observations() {
			if o.Kind != kind {
				t.Fatalf("observation of another kind: %v", o)
			}
			if o.Outcome == ShadowOK {
				cells[o.Operation] = true
			}
		}
		for _, op := range []ShadowOperation{ShadowCreate, ShadowRead, ShadowClaim, ShadowRewrite, ShadowFinishing} {
			if !cells[op] {
				t.Errorf("%s: no agreed check of operation %d", shadowTestKindName(pool), op)
			}
		}
	}
}

// The counts are logged once a minute, and only the counts.
func TestShadowCountsAreLoggedOnceAMinute(t *testing.T) {
	r := newShadowRuntime(nil)
	r.observe(ShadowCreate, ShadowManaged, ShadowCreated)
	lines := make(chan string, 4)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.logCounts(ctx, 10*time.Millisecond, func(format string, args ...any) {
			if format != "%s" || len(args) != 1 {
				t.Errorf("format %q", format)
			}
			lines <- args[0].(string)
		})
	}()
	select {
	case line := <-lines:
		if !strings.HasPrefix(line, "batch.custody created=1 ") {
			t.Errorf("line %s", line)
		}
	case <-time.After(time.Minute):
		t.Error("no line")
	}
	cancel()
	<-done
	if shadowCountsEvery != time.Minute {
		t.Fatalf("the counts are logged every %s", shadowCountsEvery)
	}
}

// The checks beside each artifact a worker opens: the epoch's wrap gives the
// cloud's data key, or the artifact's field is missing or does not check. The
// job runs as today either way.
func TestShadowArtifactChecks(t *testing.T) {
	cases := map[string]struct {
		change  func(t *testing.T, f *shadowFixture, id string, stored []byte) []byte
		outcome ShadowOutcome
	}{
		"a wrap of another key": {func(t *testing.T, f *shadowFixture, id string, stored []byte) []byte {
			without, side := format3.CutSide(stored, false)
			_, hash := f.manifestOf(t, id)
			aad, _ := format3.ContentKeyAAD(id, trustedrouter.LookupHash("sk-tr-owner"), hash)
			wrapped, err := f.keys.WrapDEK(side.Epoch, lastingUntil, bytes.Repeat([]byte{7}, format3.DEKSize), aad)
			if err != nil {
				t.Fatal(err)
			}
			var other [format3.WrappedDEKSize]byte
			copy(other[:], wrapped)
			changed, _ := format3.WithSide(without, format3.ArtifactSideField(side.Epoch, other))
			return changed
		}, ShadowFailed},
		"no field": {func(t *testing.T, _ *shadowFixture, _ string, stored []byte) []byte {
			without, _ := format3.CutSide(stored, false)
			return without
		}, ShadowMissing},
		"a note": {func(t *testing.T, _ *shadowFixture, _ string, stored []byte) []byte {
			without, _ := format3.CutSide(stored, false)
			field, _ := format3.NoteSideField(format3.NoteNoManifest)
			changed, _ := format3.WithSide(without, field)
			return changed
		}, ShadowNoneNoManifest},
	}
	for name, tc := range cases {
		for _, pool := range []bool{false, true} {
			t.Run(name+"/"+shadowTestKindName(pool), func(t *testing.T) {
				f := newShadowFixture(t, StorageModeShadow)
				created := f.create(t, pool)
				id, kind := created.ID, shadowTestKind(pool)
				f.put(t, inputName(id), tc.change(t, f, id, f.object(t, inputName(id))))
				g := f.another(t, StorageModeShadow, "shadow-worker-2")
				g.run(t, created, pool)
				if g.count(tc.outcome, ShadowClaim, kind) != 1 {
					t.Fatalf("the input's check counted %d", g.count(tc.outcome, ShadowClaim, kind))
				}
				// The results the worker wrote check.
				_, hash := f.manifestOf(t, id)
				for _, artifact := range f.artifacts(id) {
					if artifact != inputName(id) {
						f.artifactField(t, id, artifact, hash)
					}
				}
			})
		}
	}
}

// A format 3 job is worked on, finished and read through the held key alone
// by an instance in shadow: shadow is only ever beside a job of today's
// format, and the cloud protector is never reached.
func TestShadowNeverTouchesAFormat3Job(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f := newStorageFixture(t, pool)
			f.service.shadow = newShadowRuntime(nil)
			f.service.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
			if pool {
				shadowFormat3Pool(t, f)
			} else {
				claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
				if err != nil || !ok {
					t.Fatalf("claim %v %v", ok, err)
				}
				if claimed.side != nil {
					t.Fatal("a format 3 job was given a side")
				}
				if err = f.service.process(t.Context(), claimed, generation); err != nil {
					t.Fatal(err)
				}
				prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
				if apiErr != nil || prepared.side != nil || prepared.storage == nil {
					t.Fatalf("read %v", apiErr)
				}
				if _, ok, err := prepared.Next(t.Context()); err != nil || !ok {
					t.Fatalf("result %v %v", ok, err)
				}
			}
			f.store.mu.Lock()
			for name, object := range f.store.objects {
				if strings.Contains(name, f.id) && bytes.Contains(object.data, []byte(`"side"`)) {
					t.Errorf("%s carries a side field", name)
				}
			}
			f.store.mu.Unlock()
			for outcome := range shadowOutcomes {
				for op := range shadowOperations {
					for kind := range shadowKinds {
						if f.service.shadow.counts[outcome][op][kind].Load() != 0 {
							t.Fatalf("a format 3 job was counted: %d %d %d", outcome, op, kind)
						}
					}
				}
			}
		})
	}
}

// shadowFormat3Pool claims a format 3 Pool job, rewrites its record, writes
// and opens its artifacts, reads it, and finishes it by the scan's recovery,
// all on a service in shadow.
func shadowFormat3Pool(t *testing.T, f *storageFixture) {
	t.Helper()
	stored, err := f.store.Get(t.Context(), f.name)
	if err != nil {
		t.Fatal(err)
	}
	aj, err := f.service.loadAuctionJob(t.Context(), stored, "")
	if err != nil || aj.side != nil || aj.storage == nil {
		t.Fatalf("load: side %v, %v", aj.side, err)
	}
	lease, ok, err := f.service.claimAuctionJob(t.Context(), stored, aj)
	if err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	ctx := storageContext(t.Context(), aj.storage)
	if err = lease.update(ctx, nil); err != nil {
		t.Fatal(err)
	}
	input, err := f.store.Get(t.Context(), auctionInputObjectName(f.id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.openArtifact(ctx, f.id, "input", input.Name, input.Data); err != nil {
		t.Fatal(err)
	}
	name := auctionItemResultName(f.id, 0, "run")
	sealed, err := f.service.sealArtifact(ctx, f.id, itemResultKind(0), name, []byte("result"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := f.service.openArtifact(ctx, f.id, itemResultKind(0), name, sealed); err != nil || string(plain) != "result" {
		t.Fatalf("open %q %v", plain, err)
	}
	if err = lease.releaseAt(ctx, 0); err != nil {
		t.Fatal(err)
	}
	prepared, apiErr := f.service.PrepareGet(t.Context(), "owner", f.id)
	if apiErr != nil || prepared.side != nil || prepared.storage == nil {
		t.Fatalf("read %v", apiErr)
	}
	// A finished job found under its active name is moved by the scan.
	f.pool.Status = StatusCompleted
	f.pool.State = auctionStateRegistered
	f.pool.WorkspaceID = "fixture"
	record, _ := json.Marshal(f.pool)
	f.writeRecord(t, record)
	active, _ := f.store.Get(t.Context(), f.name)
	if !f.service.scanAuctionObject(t.Context(), ObjectMeta{Name: f.name, Generation: active.Generation}) {
		t.Fatal("scan stopped")
	}
	f.service.waitAuctionWorkerIdle()
	finished, err := f.store.Get(t.Context(), auctionTerminalJobName(f.id))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := format3.ParseEnvelope(finished.Data); !ok {
		t.Fatal("the finished record is not a format 3 envelope")
	}
}
