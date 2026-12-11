package batch

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func TestStorageOwnerResponsesAreIdentical(t *testing.T) {
	for _, pool := range []bool{false, true} {
		f := newStorageFixture(t, pool)
		absentID := strings.ReplaceAll(f.id, "1", "2")
		_, absent := f.service.PrepareGet(t.Context(), "other", absentID)
		_, record := f.service.PrepareGet(t.Context(), "other", f.id)
		marker := format3.Marker{BatchID: f.id, Epoch: heldTestEpoch, Owner: trustedrouter.LookupHash("owner"), Phase: format3.PhaseClosed, At: f.clocks.clocks().Custody().Unix(), Released: format3.ReleasedAll}
		b, err := marker.Encode()
		if err != nil {
			t.Fatal(err)
		}
		f.put(t, lostMarkerName(f.id), b)
		f.clocks.advanceRunning(heldReadLookFor + time.Nanosecond)
		_, marked := f.service.PrepareGet(t.Context(), "other", f.id)
		if absent == nil || absent.Status != 404 || !reflect.DeepEqual(absent, record) || !reflect.DeepEqual(absent, marked) {
			t.Fatalf("pool=%t absent=%+v record=%+v marker=%+v", pool, absent, record, marked)
		}
	}
}

func TestStorageConfiguredLossDiagnostics(t *testing.T) {
	for _, pool := range []bool{false, true} {
		f := newStorageFixture(t, pool)
		var lines []string
		f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
		old := f.name
		f.name = terminalJobName(f.id)
		if pool {
			f.name = auctionTerminalJobName(f.id)
		}
		f.writeRecord(t, f.record)
		o, _ := f.store.Get(t.Context(), old)
		if err := f.store.Delete(t.Context(), old, o.Generation); err != nil {
			t.Fatal(err)
		}
		f.keys.setUsable(heldTestEpoch, false)
		expectStorageCode(t, f.service, f.id, "owner", "sealing_key_unavailable")
		f.store.advance(2 * time.Hour)
		f.clocks.advanceRunning(2 * time.Hour)
		expectStorageCode(t, f.service, f.id, "owner", "sealing_key_lost")
		kind := format3.KindManaged
		if pool {
			kind = format3.KindPool
		}
		want := fmt.Sprintf("batch.key_lost level=error id=%q epoch=%s kind=%q released=%q how=%q unsettled=%q", f.id, heldTestEpoch.String(), kind, format3.ReleasedAll, heldClosedFinished, heldUnsettled(kind, heldClosedFinished))
		if len(lines) != 1 || lines[0] != want {
			t.Fatalf("loss lines: %q", lines)
		}
		if strings.Contains(lines[0], trustedrouter.LookupHash("owner")) || strings.Contains(lines[0], "hello") {
			t.Fatal("private field in loss line")
		}
	}
}

func TestStorageConfiguredRetryDiagnostics(t *testing.T) {
	f := newStorageFixture(t, true)
	var lines []string
	f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	// No Pool adapter can complete the release. The service must forward only
	// the fixed reason, never the collaborator's error string or owner field.
	f.service.auction = nil
	marker := format3.Marker{BatchID: f.id, Epoch: heldTestEpoch, Owner: trustedrouter.LookupHash("owner"), Phase: format3.PhaseMarked, At: f.clocks.clocks().Custody().Unix()}
	b, err := marker.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, lostMarkerName(f.id), b)
	look, err := lookForMarker(t.Context(), f.store, f.id)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.service.storage.giving.takeUp(t.Context(), look)
	_, _ = f.service.storage.giving.takeUp(t.Context(), look)
	want := fmt.Sprintf("batch.key_lost_retry level=warn id=%q epoch=%s kind=%q reason=%q", f.id, heldTestEpoch.String(), format3.KindPool, heldRetryFailed)
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("retry lines: %q", lines)
	}
}

// A failed check writes one batch.custody_invalid line naming the batch, the
// epoch and the check, through the configured service's logger, and nothing
// from the record. A record that took the format 2 path names no epoch.
func TestStorageConfiguredInvalidDiagnostics(t *testing.T) {
	for _, pool := range []bool{false, true} {
		cases := []struct {
			check  int
			epoch  string
			change func(*testing.T, *storageFixture)
		}{
			{1, invalidFieldUnavailable, func(t *testing.T, f *storageFixture) {
				o, _ := f.store.Get(t.Context(), f.name)
				f.put(t, f.name, append(o.Data[:len(o.Data)-1], []byte(`,"extra":1}`)...))
			}},
			{2, heldTestEpoch.String(), func(t *testing.T, f *storageFixture) { f.put(t, f.manifestName, []byte(`{}`)) }},
			{3, heldTestEpoch.String(), func(t *testing.T, f *storageFixture) {
				o, _ := f.store.Get(t.Context(), f.name)
				e, _ := format3.ParseEnvelope(o.Data)
				e.MAC[0] ^= 1
				b, _ := e.Encode()
				f.put(t, f.name, b)
			}},
			{4, heldTestEpoch.String(), func(t *testing.T, f *storageFixture) {
				var record map[string]any
				_ = json.Unmarshal(f.record, &record)
				record["owner_lookup_hash"] = trustedrouter.LookupHash("other")
				b, _ := json.Marshal(record)
				f.writeRecord(t, b)
			}},
		}
		for _, tc := range cases {
			t.Run(fmt.Sprintf("pool=%t/check=%d", pool, tc.check), func(t *testing.T) {
				f := newStorageFixture(t, pool)
				var lines []string
				f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
				tc.change(t, f)
				want := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=%d", f.id, tc.epoch, tc.check)
				expectStorageCode(t, f.service, f.id, "owner", "batch_state_invalid")
				if _, err := f.load(t); err == nil {
					t.Fatal("worker accepted refused record")
				}
				// One line per job an hour, across reads and workers.
				if len(lines) != 1 || lines[0] != want {
					t.Fatalf("invalid lines: %q, want %q", lines, want)
				}
				if strings.Contains(lines[0], trustedrouter.LookupHash("owner")) || strings.Contains(lines[0], trustedrouter.LookupHash("other")) || strings.Contains(lines[0], "hello") {
					t.Fatal("private field in invalid line")
				}
				// An hour later, with the instance's marks renewed, the
				// same failure is written again.
				f.clocks.advanceRunning(heldRetryLineEvery)
				f.service.storage.marks.writeAll(t.Context())
				if _, err := f.load(t); err == nil {
					t.Fatal("worker accepted refused record")
				}
				if len(lines) != 2 || lines[1] != want {
					t.Fatalf("invalid lines after an hour: %q", lines)
				}
			})
		}
	}
}

// The hourly limit is per job: the job's active and finished records failing
// the same check write one line between them.
func TestStorageInvalidLineOncePerJob(t *testing.T) {
	f := newStorageFixture(t, false)
	var lines []string
	f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	finished := terminalJobName(f.id)
	encoded, err := f.writer.sealRecord(f.held, finished, f.record)
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, finished, encoded)
	f.put(t, f.manifestName, []byte(`{}`))
	for _, name := range []string{f.name, finished} {
		stored, err := f.store.Get(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.loadJob(t.Context(), stored, ""); err == nil {
			t.Fatal("worker accepted refused record")
		}
	}
	want := fmt.Sprintf("batch.custody_invalid level=error id=%q epoch=%s check=2", f.id, heldTestEpoch.String())
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("invalid lines: %q", lines)
	}
}

// A damaged record under a name that holds no valid batch id is named
// unavailable: the line never repeats an object name it did not validate.
func TestStorageInvalidLineNamesOnlyValidIDs(t *testing.T) {
	f := newStorageFixture(t, false)
	var lines []string
	f.service.logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	stored := StoredObject{Name: activeJobName("not-a-batch-id"), Data: []byte(`{`), Generation: 1}
	if _, err := f.service.loadJob(t.Context(), stored, ""); err == nil {
		t.Fatal("damaged record accepted")
	}
	want := `batch.custody_invalid level=error id="unavailable" epoch=unavailable check=1`
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("invalid lines: %q", lines)
	}
}
