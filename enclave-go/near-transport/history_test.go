package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	near "github.com/nearai/inference-sdk/go"
)

// The dedicated worker's compose-manager history as attested on 2026-12-24.
func reviewedActions(t *testing.T) []near.ComposeManagerAction {
	t.Helper()
	raw, err := os.ReadFile("testdata/glm-actions-2026-12-24.json")
	if err != nil {
		t.Fatal(err)
	}
	var actions []near.ComposeManagerAction
	if err := json.Unmarshal(raw, &actions); err != nil || len(actions) != 115 {
		t.Fatalf("fixture: %v, %d actions", err, len(actions))
	}
	return actions
}

func historyDigest(t *testing.T, actions []near.ComposeManagerAction) string {
	t.Helper()
	data, err := json.Marshal(actions)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// A model of compose-manager's report pruning (prune_actions): keep entries
// inside seven days, the last compose_manager_started, and for each deployed
// file the compose_up that deployed it plus later compose_up/compose_down
// entries for that file. anchors maps each file to that compose_up's index.
func pruned(actions []near.ComposeManagerAction, cutoff time.Time, anchors map[string]int) []near.ComposeManagerAction {
	started := -1
	for i, a := range actions {
		if a["action"] == "compose_manager_started" {
			started = i
		}
	}
	var kept []near.ComposeManagerAction
	for i, a := range actions {
		at, err := time.Parse(time.RFC3339Nano, a["timestamp"].(string))
		keep := i == started || err != nil || !at.Before(cutoff)
		for file, anchor := range anchors {
			keep = keep || i == anchor || (i > anchor && a["file"] == file && (a["action"] == "compose_up" || a["action"] == "compose_down"))
		}
		if keep {
			kept = append(kept, a)
		}
	}
	return kept
}

func TestReviewedHistoryAgesOut(t *testing.T) {
	actions := reviewedActions(t)
	if got := historyDigest(t, actions); got != histories[0] {
		t.Fatalf("reviewed history digest %s, want %s", got, histories[0])
	}
	// The deployed record of the GLM file is commit 5a6e910a, and its anchor the
	// last compose_up of that commit (index 112, as prune_actions searches).
	want := []string{}
	anchors := map[string]int{
		"prod/GLM-5.3-Flash-SGL-TP4.yaml":        0,
		"prod/rotate-compose-manager-token.yaml": 90,
		"prod/util-renew-certificate.yaml":       93,
		"prod/glm-5.3-flash-vllm-pd2x2.yaml":     112,
	}
	for _, a := range actions {
		at, _ := time.Parse(time.RFC3339Nano, a["timestamp"].(string))
		for _, cutoff := range []time.Time{at, at.Add(time.Nanosecond)} {
			digest := historyDigest(t, pruned(actions, cutoff, anchors))
			if !slices.Contains(want, digest) {
				want = append(want, digest)
			}
		}
	}
	slices.Sort(want)
	got := slices.Sorted(slices.Values(histories))
	if !slices.Equal(got, want) {
		t.Fatalf("aged-out histories differ:\ngot  %q\nwant %q", got, want)
	}
}

func TestUnreviewedHistoryRefused(t *testing.T) {
	actions := reviewedActions(t)
	manager := func(actions []near.ComposeManagerAction) near.MeasuredDeployment {
		var d near.MeasuredDeployment
		d.RuntimeMeasurements.ComposeHash = worker
		d.ComposeManager = &near.VerifiedComposeManagerAttestation{TCBStatus: "UpToDate", Actions: actions}
		return d
	}
	if dedicated(t.Context(), model, manager(actions)) != nil {
		t.Fatal("reviewed history refused")
	}
	next := near.ComposeManagerAction{"action": "compose_up", "timestamp": "2026-12-24T12:00:00+00:00", "tag": "v0.0.749",
		"commit": "b79a959588d118d9e8b7408b06543f12d8ab5ae5", "file": "prod/glm-5.3-flash-vllm-pd2x2.yaml",
		"file_sha256": "46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145", "services": []string{"model-vllm-glm53-a-decode0"}}
	for _, bad := range [][]near.ComposeManagerAction{
		append(slices.Clone(actions), next),            // a new action needs review
		slices.Delete(slices.Clone(actions), 112, 113), // the deployed compose_up never ages out
		slices.Delete(slices.Clone(actions), 0, 1),     // nor an older anchored entry
		slices.Delete(slices.Clone(actions), 100, 101), // nor out of timestamp order
		actions[:114], // truncation
		append(slices.Clone(actions[:105]), actions[106:]...), // a gap
	} {
		if dedicated(t.Context(), model, manager(bad)) == nil {
			t.Fatal("unreviewed history accepted")
		}
	}
	other := manager(actions)
	other.RuntimeMeasurements.ComposeHash = "13c4fa81a54fa5744f004aa82ee8ce299deb45f0fdc25dac138db2f741930905"
	if dedicated(t.Context(), model, other) == nil {
		t.Fatal("shared compose accepted")
	}
}

// The dedicated host runs one proxy, and so offers one attested key, per
// engine pair: one or two workers pass, and only when each passes every check.
func TestEveryOfferedWorkerIsChecked(t *testing.T) {
	gw := near.VerifiedAttestation{SPKIFingerprint: "spki", TCBStatus: "UpToDate"}
	gw.Deployment.RuntimeMeasurements.ComposeHash = gateway
	good := func() near.VerifiedAttestation {
		w := near.VerifiedAttestation{ModelName: model, TCBStatus: "UpToDate"}
		w.Report.KeyMode = "ephemeral"
		w.Deployment.RuntimeMeasurements.ComposeHash = worker
		w.Deployment.ComposeManager = &near.VerifiedComposeManagerAttestation{TCBStatus: "UpToDate", Actions: reviewedActions(t)}
		w.BootMeasurements = reviewedBoot(t)
		return w
	}
	bad := map[string]func(*near.VerifiedAttestation){
		"model":   func(w *near.VerifiedAttestation) { w.ModelName = "z-ai/other" },
		"key":     func(w *near.VerifiedAttestation) { w.Report.KeyMode = "static" },
		"tcb":     func(w *near.VerifiedAttestation) { w.TCBStatus = "OutOfDate" },
		"boot":    func(w *near.VerifiedAttestation) { w.BootMeasurements.RTMR2 = make([]byte, 48) },
		"compose": func(w *near.VerifiedAttestation) { w.Deployment.RuntimeMeasurements.ComposeHash = "13c4fa81" },
		"history": func(w *near.VerifiedAttestation) {
			w.Deployment.ComposeManager.Actions = w.Deployment.ComposeManager.Actions[:114]
		},
	}
	asked := 0
	catalog := verifyCatalog(near.GoldenMeasurementsVerifierFunc(func(context.Context, near.VerifiedAttestation, []near.VerifiedAttestation) (*near.GoldenMeasurementsResult, error) {
		asked++
		return &near.GoldenMeasurementsResult{}, nil
	}))
	for count, pass := range []bool{false, true, true, false} {
		workers := []near.VerifiedAttestation{}
		for range count {
			workers = append(workers, good())
		}
		asked = 0
		if _, err := catalog.Verify(t.Context(), gw, workers); (err == nil) != pass || (asked == 1) != pass {
			t.Fatalf("%d workers: err=%v catalog asked %d times", count, err, asked)
		}
	}
	for name, spoil := range bad {
		for position := range 2 {
			workers := []near.VerifiedAttestation{good(), good()}
			spoil(&workers[position])
			asked = 0
			if _, err := catalog.Verify(t.Context(), gw, workers); err == nil || asked != 0 {
				t.Fatalf("worker %d with a bad %s accepted", position, name)
			}
		}
	}
}

func reviewedBoot(t *testing.T) near.TDXBootMeasurements {
	t.Helper()
	register := func(value string) []byte {
		raw, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return near.TDXBootMeasurements{
		MRTD:  register("e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae"),
		RTMR0: register("bc122d143ab768565ba5c3774ff5f03a63c89a4df7c1f5ea38d3bd173409d14f8cbdcc36d40e703cccb996a9d9687590"),
		RTMR1: register("786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec"),
		RTMR2: register("41800152afda682372d33b484e357002e2b179f64b7882e0f0529ad2373ad93898a3b4d3ffb9a433f406b986d4f4f291"),
	}
}
