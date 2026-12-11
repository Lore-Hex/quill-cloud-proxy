package sealedfmt

import (
	"strings"
	"testing"
)

// deletion-marker.json: markers by the owner and by age, one with an owner of
// 64 zeros, and markers that do not count.

type markerFile struct {
	Set     string `json:"set"`
	About   string `json:"about"`
	Markers []struct {
		Name    string `json:"name"`
		JSON    string `json:"json"`
		BatchID string `json:"batch_id"`
		Owner   string `json:"owner"`
		By      string `json:"by"`
		At      int64  `json:"at"`
	} `json:"markers"`
	MarkersThatDoNotCount []struct {
		Variant string `json:"variant"`
		Name    string `json:"name"`
		JSON    string `json:"json"`
		Expect  string `json:"expect"`
	} `json:"markers_that_do_not_count"`
}

func TestDeletionMarkerVectors(t *testing.T) {
	var file markerFile
	loadVector(t, "deletion-marker.json", &file)
	if file.Set != "deletion marker" || len(file.Markers) == 0 || len(file.MarkersThatDoNotCount) == 0 {
		t.Fatalf("deletion-marker.json: set %q", file.Set)
	}
	zero := false
	for _, v := range file.Markers {
		m := DeletionMarker{BatchID: v.BatchID, Owner: v.Owner, By: v.By, At: v.At}
		mustEqual(t, "marker", must[[]byte](t)(m.Encode()), []byte(v.JSON))
		if name := must[string](t)(DeletionMarkerName(v.BatchID)); name != v.Name {
			t.Errorf("marker name %s, want %s", name, v.Name)
		}
		got, ok := DeletionMarkerCounts(v.Name, []byte(v.JSON))
		if !ok || got != m {
			t.Errorf("the marker of %s does not count, or reads as %+v", v.BatchID, got)
		}
		zero = zero || v.Owner == ZeroOwner
	}
	if !zero {
		t.Error("no marker with an owner of 64 zeros")
	}
	for _, v := range file.MarkersThatDoNotCount {
		if v.Expect != "does_not_count" {
			t.Fatalf("%s: expect %q", v.Variant, v.Expect)
		}
		if _, ok := DeletionMarkerCounts(v.Name, []byte(v.JSON)); ok {
			t.Errorf("%s: the marker counts", v.Variant)
		}
		// What refuses it: the name, or the marker itself.
		_, err := ParseDeletionMarker([]byte(v.JSON))
		named := err == nil && strings.HasPrefix(v.Name, "deleted/")
		if named {
			m := must[DeletionMarker](t)(ParseDeletionMarker([]byte(v.JSON)))
			if want := must[string](t)(DeletionMarkerName(m.BatchID)); want == v.Name {
				t.Errorf("%s: a marker under its own name is refused", v.Variant)
			}
		}
	}
}
