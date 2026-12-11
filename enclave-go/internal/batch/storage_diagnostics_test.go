package batch

import (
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
