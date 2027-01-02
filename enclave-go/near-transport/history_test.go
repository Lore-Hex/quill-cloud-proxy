package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	near "github.com/nearai/inference-sdk/go"
)

func reviewDay() time.Time { return time.Date(2027, 1, 2, 17, 0, 0, 0, time.UTC) }

// The dedicated worker's compose-manager report as attested on that day.
func attestedActions(t *testing.T, day string, count int) []near.ComposeManagerAction {
	t.Helper()
	raw, err := os.ReadFile("testdata/glm-actions-" + day + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var actions []near.ComposeManagerAction
	if err := json.Unmarshal(raw, &actions); err != nil || len(actions) != count {
		t.Fatalf("fixture: %v, %d actions", err, len(actions))
	}
	return actions
}

func reviewedActions(t *testing.T) []near.ComposeManagerAction {
	return attestedActions(t, "2027-01-02", 99)
}

func reviewedDeployment(actions []near.ComposeManagerAction) near.MeasuredDeployment {
	var d near.MeasuredDeployment
	d.RuntimeMeasurements.ComposeHash = worker
	d.RuntimeMeasurements.InstanceID = instance
	d.ComposeManager = &near.VerifiedComposeManagerAttestation{TCBStatus: "UpToDate", Actions: actions}
	return d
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

// A model of the running compose-manager's report pruning (prune_actions at
// commit 77abaec8, the source of its attested image): keep entries inside
// seven days, the last compose_manager_started, and for the file of each
// deployed record an anchor plus later compose_up/compose_down entries for that
// file. The anchor is the last compose_up with the record's commit and file
// digest (those it has), else the last one of the file, whatever its services or
// outcome.
// anchors maps each file to that index.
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
	if got := historyDigest(t, withoutReviewedStages(actions)); got != histories[0] {
		t.Fatalf("reviewed history digest %s, want %s", got, histories[0])
	}
	// Assumed: the report does not carry the manager's deployed records, which
	// decide these.
	want := []string{}
	anchors := map[string]int{
		"prod/GLM-5.3-Flash-SGL-TP4.yaml":        0,
		"prod/rotate-compose-manager-token.yaml": 90,
		"prod/util-renew-certificate.yaml":       93,
	}
	// The ups of 12-23 have aged out, so the pair file's anchor is an up of 12-28.
	// Both name the same commit and file, and the later one is the anchor.
	anchors["prod/glm-5.3-flash-vllm-pd2x2.yaml"] = 97
	for _, a := range actions {
		at, _ := time.Parse(time.RFC3339Nano, a["timestamp"].(string))
		for _, cutoff := range []time.Time{at, at.Add(time.Nanosecond)} {
			state := pruned(actions, cutoff, anchors)
			if digest := historyDigest(t, withoutReviewedStages(state)); !slices.Contains(want, digest) {
				want = append(want, digest)
			}
			if err := dedicated(reviewDay)(t.Context(), model, reviewedDeployment(state)); err != nil {
				t.Errorf("from %s: a state of %d actions refused, digest %s of %d", cutoff.AddDate(0, 0, 7), len(state), historyDigest(t, withoutReviewedStages(state)), len(withoutReviewedStages(state)))
			}
			// A stage repeated since the review is still there when older entries have gone.
			if err := dedicated(reviewDay)(t.Context(), model, reviewedDeployment(append(slices.Clone(state), repeatedStage()))); err != nil {
				t.Errorf("a state of %d actions and a repeated stage refused", len(state))
			}
		}
	}
	// An entry exactly seven days old is still reported.
	staged := slices.IndexFunc(actions, func(a near.ComposeManagerAction) bool { return a["action"] == "compose_stage" })
	at, _ := time.Parse(time.RFC3339Nano, actions[staged]["timestamp"].(string))
	if kept, dropped := len(pruned(actions, at, anchors)), len(pruned(actions, at.Add(time.Nanosecond), anchors)); kept != dropped+1 {
		t.Fatalf("%d entries at the boundary, %d after it", kept, dropped)
	}
	slices.Sort(want)
	got := slices.Sorted(slices.Values(histories))
	if !slices.Equal(got, want) {
		t.Fatalf("aged-out histories differ:\ngot  %q\nwant %q", got, want)
	}
}

// The entry NEAR added on 12-25: the stage of 12-23 19:43Z once more.
func repeatedStage() near.ComposeManagerAction {
	return near.ComposeManagerAction{"action": "compose_stage", "timestamp": "2026-12-25T04:25:45.797319495+00:00", "tag": "v0.0.756",
		"commit": "5a6e910af719473f4d2b3170defe9dd81fa1c6f7", "file": "prod/glm-5.3-flash-vllm-pd2x2.yaml",
		"file_sha256": "0baa338087f3b6b0c17fc015c756cdd6f38b66b721f67ca916121a52efb3a23c",
		"services":    []string{"sidecar-glm53-netns-b", "model-vllm-glm53-b-prefill0", "model-vllm-glm53-b-decode0", "pd-router-glm53-b", "proxy-glm53-b", "model-proxy-registrar-b"}}
}

// Staging a reviewed file only downloads images that the review covers, so it may
// be repeated. Any other new entry, however similar, needs review.
func TestOnlyAReviewedStageMayBeRepeated(t *testing.T) {
	actions, earlier := reviewedActions(t), attestedActions(t, "2026-12-28", 117)
	repeat := repeatedStage()
	repeat["timestamp"] = earlier[112]["timestamp"]
	if historyDigest(t, []near.ComposeManagerAction{repeat}) != historyDigest(t, earlier[112:113]) || historyDigest(t, []near.ComposeManagerAction{repeatedStage()}) != historyDigest(t, earlier[113:114]) {
		t.Fatalf("not a repeat of the stage before it: %v", earlier[112:114])
	}
	if want := []string{
		"41e6a743c1632eedd51f509f64cd35d84079bf77468f5662bb7fff5d80548869",
		"46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145",
		"0baa338087f3b6b0c17fc015c756cdd6f38b66b721f67ca916121a52efb3a23c",
	}; !slices.Equal(stageable, want) {
		t.Fatalf("stages of other files are let through: %q", stageable)
	}
	// Whatever the filter leaves is every other entry, in the order attested,
	// wherever the repeated stages stand.
	mixed, others := []near.ComposeManagerAction{}, []near.ComposeManagerAction{}
	for i, a := range actions {
		if a["action"] != "compose_stage" {
			others = append(others, a)
		}
		if mixed = append(mixed, a); i%7 == 0 {
			mixed = append(mixed, repeatedStage())
		}
	}
	asAttested := historyDigest(t, mixed)
	if len(others) != 98 || historyDigest(t, withoutReviewedStages(mixed)) != historyDigest(t, others) {
		t.Fatalf("%d other entries, not what the filter leaves", len(others))
	}
	if historyDigest(t, mixed) != asAttested {
		t.Fatal("the filter changed the report it was given")
	}
	accepts := func(change func(near.ComposeManagerAction)) bool {
		stage := repeatedStage()
		change(stage)
		return dedicated(reviewDay)(t.Context(), model, reviewedDeployment(append(slices.Clone(actions), stage))) == nil
	}
	for _, digest := range stageable {
		if !accepts(func(a near.ComposeManagerAction) { a["file_sha256"] = digest }) {
			t.Fatalf("stage of the reviewed file %s refused", digest[:8])
		}
	}
	for name, change := range map[string]func(near.ComposeManagerAction){
		"up":               func(a near.ComposeManagerAction) { a["action"] = "compose_up" },
		"down":             func(a near.ComposeManagerAction) { a["action"] = "compose_down" },
		"restart":          func(a near.ComposeManagerAction) { a["action"] = "docker_restart" },
		"no action":        func(a near.ComposeManagerAction) { delete(a, "action") },
		"other contents":   func(a near.ComposeManagerAction) { a["file_sha256"] = strings.Repeat("0b", 32) },
		"short digest":     func(a near.ComposeManagerAction) { a["file_sha256"] = "0baa3380" },
		"no digest":        func(a near.ComposeManagerAction) { delete(a, "file_sha256") },
		"digest is a list": func(a near.ComposeManagerAction) { a["file_sha256"] = []string{stageable[2]} },
		"other file":       func(a near.ComposeManagerAction) { a["file"] = "prod/util-renew-certificate.yaml" },
		"no file":          func(a near.ComposeManagerAction) { delete(a, "file") },
	} {
		if accepts(change) {
			t.Errorf("%s accepted", name)
		}
	}
	// The report itself is left as it was for the checks after this one.
	manager := reviewedDeployment(append(slices.Clone(actions), repeatedStage()))
	if err := dedicated(reviewDay)(t.Context(), model, manager); err != nil || len(manager.ComposeManager.Actions) != 100 || historyDigest(t, manager.ComposeManager.Actions[:99]) != attestedDigest {
		t.Fatalf("report changed: %v, %d actions", err, len(manager.ComposeManager.Actions))
	}
}

func TestUnreviewedHistoryRefused(t *testing.T) {
	actions := reviewedActions(t)
	accepts := func(d near.MeasuredDeployment) bool {
		return dedicated(reviewDay)(t.Context(), model, d) == nil
	}
	if !accepts(reviewedDeployment(actions)) {
		t.Fatal("reviewed history refused")
	}
	if dedicated(reviewDay)(t.Context(), "z-ai/other", reviewedDeployment(actions)) == nil {
		t.Fatal("another model accepted")
	}
	next := near.ComposeManagerAction{"action": "compose_up", "timestamp": "2027-01-02T17:00:00+00:00", "tag": "v0.0.749",
		"commit": "b79a959588d118d9e8b7408b06543f12d8ab5ae5", "file": "prod/glm-5.3-flash-vllm-pd2x2.yaml",
		"file_sha256": "46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145", "services": []string{"model-vllm-glm53-a-decode0"}}
	for _, bad := range [][]near.ComposeManagerAction{
		append(slices.Clone(actions), next),          // a new action needs review
		slices.Delete(slices.Clone(actions), 97, 98), // pair A's restart is retained in every listed state
		slices.Delete(slices.Clone(actions), 0, 1),   // nor an older anchored entry
		slices.Delete(slices.Clone(actions), 96, 97), // nor out of timestamp order
		actions[:95], // truncation: the report before the restart
		append(slices.Clone(actions[:50]), actions[51:]...), // a gap
	} {
		if accepts(reviewedDeployment(bad)) {
			t.Fatal("unreviewed history accepted")
		}
	}
	other := reviewedDeployment(actions)
	other.RuntimeMeasurements.ComposeHash = "13c4fa81a54fa5744f004aa82ee8ce299deb45f0fdc25dac138db2f741930905"
	if accepts(other) {
		t.Fatal("shared compose accepted")
	}
	for _, id := range []string{"", instance[:12], strings.Repeat("78ca", 10)} {
		other = reviewedDeployment(actions)
		other.RuntimeMeasurements.InstanceID = id
		if accepts(other) {
			t.Fatalf("another machine accepted: %q", id)
		}
	}
}

func goodGateway() near.VerifiedAttestation {
	gw := near.VerifiedAttestation{SPKIFingerprint: "spki", TCBStatus: "UpToDate"}
	gw.Deployment.RuntimeMeasurements.ComposeHash = gateway
	return gw
}

func goodWorker(t *testing.T) near.VerifiedAttestation {
	w := near.VerifiedAttestation{ModelName: model, TCBStatus: "UpToDate"}
	w.Report.KeyMode = "ephemeral"
	w.Deployment = reviewedDeployment(reviewedActions(t))
	w.BootMeasurements = reviewedBoot(t)
	return w
}

// Once more than seven days have elapsed, an unanchored entry made since our
// last read could have aged out. Nothing is accepted from shortly before that.
func TestReviewExpires(t *testing.T) {
	for at, pass := range map[time.Time]bool{
		reviewedUntil.Add(-time.Second): true, reviewedUntil: false, reviewedUntil.AddDate(1, 0, 0): false,
	} {
		policy := options("synthetic", nil, func() time.Time { return at }).DeploymentPolicy
		if (policy(t.Context(), model, reviewedDeployment(reviewedActions(t))) == nil) != pass {
			t.Fatalf("at %s: want accepted=%v", at, pass)
		}
		asked := false
		catalog := options("synthetic", near.GoldenMeasurementsVerifierFunc(func(context.Context, near.VerifiedAttestation, []near.VerifiedAttestation) (*near.GoldenMeasurementsResult, error) {
			asked = true
			return &near.GoldenMeasurementsResult{}, nil
		}), func() time.Time { return at }).GoldenMeasurements
		_, err := catalog.Verify(t.Context(), goodGateway(), []near.VerifiedAttestation{goodWorker(t)})
		if (err == nil) != pass || asked != pass {
			t.Fatalf("catalog at %s: want accepted=%v, asked=%v", at, pass, asked)
		}
	}
	captured := time.Date(2027, 1, 2, 16, 14, 0, 0, time.UTC) // Last live read.
	if margin := captured.Add(7 * 24 * time.Hour).Sub(reviewedUntil); margin < 30*time.Minute {
		t.Fatalf("the review ends %s before an entry made since can age out", margin)
	}
}

// The digest the January 2 quote binds.
const attestedDigest = "f7f2168523766b4d0ced8fbeb0e472283958ddc8f8b020b6a381ad507b59a5d4"

// The report of January 2 is that of December 28 without the entries of 12-23
// and 12-25, which had aged out, plus one stage of a reviewed file. The two
// reports are less than seven days apart, so together they show the last recorded
// compose_up of each pair's engines.
func TestReviewsOverlap(t *testing.T) {
	before, after := attestedActions(t, "2026-12-28", 117), reviewedActions(t)
	if got := historyDigest(t, before); got != "a0fa388fa5fa9cf458a755878fdd1cb221f3b2be914da7fd7633b004485a6503" {
		t.Fatalf("attested digest of December 28: %s", got)
	}
	if got := historyDigest(t, after); got != attestedDigest {
		t.Fatalf("attested digest of January 2: %s", got)
	}
	kept := slices.DeleteFunc(slices.Clone(before), func(a near.ComposeManagerAction) bool {
		return a["timestamp"].(string) >= "2026-12-23" && a["timestamp"].(string) < "2026-12-26"
	})
	if len(kept) != 98 || historyDigest(t, kept) != historyDigest(t, after[:98]) {
		t.Fatalf("%d entries kept from December 28", len(kept))
	}
	if left := withoutReviewedStages(after[98:]); len(left) != 0 {
		t.Fatalf("new entries other than a reviewed stage: %v", left)
	}
	ups := func(a near.ComposeManagerAction, service string) bool {
		services, _ := a["services"].([]string)
		return a["action"] == "compose_up" && slices.Contains(services, service)
	}
	for service, want := range map[string]string{
		"model-vllm-glm53-a-prefill0": "46d1111c", "model-vllm-glm53-a-decode0": "46d1111c",
		"model-vllm-glm53-b-prefill0": "0baa3380", "model-vllm-glm53-b-decode0": "0baa3380",
	} {
		file := ""
		for _, a := range append(slices.Clone(before), after[98:]...) {
			if ups(a, service) {
				file = a["file_sha256"].(string)
			}
		}
		if file[:min(8, len(file))] != want {
			t.Fatalf("%s: last compose_up of %q, want %s", service, file, want)
		}
	}
}

// The dedicated host runs one proxy, and so offers one attested key, per
// engine pair: one or two workers reach the signed catalog, and only when each
// of them passes every check. The catalog sees all of them and can refuse.
func TestEveryOfferedWorkerIsChecked(t *testing.T) {
	gw := goodGateway()
	bad := map[string]func(*near.VerifiedAttestation){
		"model":   func(w *near.VerifiedAttestation) { w.ModelName = "z-ai/other" },
		"key":     func(w *near.VerifiedAttestation) { w.Report.KeyMode = "static" },
		"tcb":     func(w *near.VerifiedAttestation) { w.TCBStatus = "OutOfDate" },
		"manager": func(w *near.VerifiedAttestation) { w.Deployment.ComposeManager.TCBStatus = "OutOfDate" },
		"mrtd":    func(w *near.VerifiedAttestation) { w.BootMeasurements.MRTD = make([]byte, 48) },
		"rtmr0":   func(w *near.VerifiedAttestation) { w.BootMeasurements.RTMR0 = make([]byte, 48) },
		"rtmr1":   func(w *near.VerifiedAttestation) { w.BootMeasurements.RTMR1 = make([]byte, 48) },
		"rtmr2":   func(w *near.VerifiedAttestation) { w.BootMeasurements.RTMR2 = make([]byte, 48) },
		"machine": func(w *near.VerifiedAttestation) {
			w.Deployment.RuntimeMeasurements.InstanceID = strings.Repeat("78ca", 10)
		},
		"compose": func(w *near.VerifiedAttestation) { w.Deployment.RuntimeMeasurements.ComposeHash = "13c4fa81" },
		"history": func(w *near.VerifiedAttestation) {
			w.Deployment.ComposeManager.Actions = w.Deployment.ComposeManager.Actions[:95]
		},
	}
	var seen []string
	var answer error
	catalog := verifyCatalog(near.GoldenMeasurementsVerifierFunc(func(_ context.Context, _ near.VerifiedAttestation, workers []near.VerifiedAttestation) (*near.GoldenMeasurementsResult, error) {
		for _, w := range workers {
			seen = append(seen, w.InstanceID)
		}
		return &near.GoldenMeasurementsResult{}, answer
	}), reviewDay)
	for count, pass := range []bool{false, true, true, false} {
		workers, names := []near.VerifiedAttestation{}, []string{}
		for i := range count {
			w := goodWorker(t)
			w.InstanceID = string(rune('a' + i))
			workers, names = append(workers, w), append(names, w.InstanceID)
		}
		if !pass {
			names = nil
		}
		seen, answer = nil, nil
		if _, err := catalog.Verify(t.Context(), gw, workers); (err == nil) != pass || !slices.Equal(seen, names) {
			t.Fatalf("%d workers: err=%v catalog saw %q", count, err, seen)
		}
		seen, answer = nil, refused
		if _, err := catalog.Verify(t.Context(), gw, workers); err == nil {
			t.Fatalf("%d workers accepted against the catalog", count)
		}
	}
	answer = nil
	for name, spoil := range bad {
		for position := range 2 {
			workers := []near.VerifiedAttestation{goodWorker(t), goodWorker(t)}
			spoil(&workers[position])
			seen = nil
			if _, err := catalog.Verify(t.Context(), gw, workers); err == nil || seen != nil {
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
