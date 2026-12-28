package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"time"

	near "github.com/nearai/inference-sdk/go"
)

// Only the dedicated GLM pool qualifies. In particular, a valid TDX quote
// from the shared small-models service is not approval to route to it.
const (
	model    = "z-ai/glm-5.3-flash"
	endpoint = "https://cloud-api.near.ai/v1/chat/completions"
	gateway  = "38d1e260b4dde4952181d87634cda510ea5fffe0e682a1aa5f005373f9f59692"
	worker   = "d7871cce53c04f1ceae14ec277e2c33b83d275ce0ee8158bac3362113d67f19b"
	// The machine whose history was reviewed, from its measured boot events.
	instance = "19aea1693533dc2d529db03e3f725f20bde8d66d"
	// The reviewed compose file runs two pairs, each behind its own proxy.
	maxWorkers = 2
)

// The compose manager's report drops entries after seven days unless they
// anchor what is deployed. An unanchored entry made after our last read of the
// report (2026-12-28 10:59Z) could disappear once it is more than seven days
// old, so the review ends before that.
var reviewedUntil = time.Date(2027, 1, 4, 10, 15, 0, 0, time.UTC)

// SHA-256 of Go json.Marshal of the dedicated worker's verified action
// report without its reviewed stages (withoutReviewedStages): as reviewed on
// 2026-12-28 (docs/near-ai-policy-review-2026-12-28.md), and each state that
// report is expected to age into, oldest entry first; history_test.go derives
// the list. A report containing any other additional action is outside the
// reviewed digests.
var histories = []string{
	"b6d041cee515cebe329b66eb82ee5b47842f1dfc65ca708503367cfae812e93e", // 107 actions, as reviewed
	"b8c90af6314fdeb6333e91753f382b6190d1d2568a79109720f024cd9efa9b90", // 106 actions, from 12-30T05:45Z
	"8f3602c78e91f2ce577af314cf778982ef283fb6118cb3e279f6ef7904a57abb", // 105 actions, from 12-30T05:50Z
	"7d026cb0a4675846f769240887bff07cd7ef9933a49d858ac4f2be08c023ec70", // 104 actions, from 12-30T05:58Z
	"121c866a37e9484eea399b7953c85986e0a8a1c1946c538e47df4963c02b6d01", // 103 actions, from 12-30T06:00Z
	"4ad8ef1aa57a5c055dae45d09b6c946a40da9c0d18e0fa868a778639775f0e2b", // 102 actions, from 12-30T06:00Z
	"7212318ae5d4456bf610d4fdb6f86bcb3eb45bad2399a19292caa06df721cedf", // 101 actions, from 12-30T06:04Z
	"43f37848f49ced136150914dfa8b37c4f607de3812d0861a8a9fb25007996700", // 100 actions, from 12-30T18:26Z
	"c316f93eb908154db6bdfab25ca0f2f4ed2970aa35eb648c2aed7290b2b060c6", // 99 actions, from 12-30T18:32Z
	"fc97424cdc2dd194006ef4977d4bfcac57d7c2ebea1983d78a3745f1eaf99b11", // 98 actions, from 12-30T18:42Z
	"629651362895df99c7e06ddb69d46b2464c61a43d1349bc1a3e262529bf78fd8", // 97 actions, from 01-04T05:42Z
	"638d1b4bb0f90cb522b7068968427ba1fb8e2da44cf6d9aa4b1689129c7cbe13", // 96 actions, from 01-04T05:48Z
}

var refused = errors.New("unverified NEAR deployment")

// The pair file's three reviewed versions. None has a build section and each pins
// every image by digest, so a compose_stage of one pulls only those images and
// starts nothing: compose-manager stops before the up. NEAR repeats such stages (four
// of the ten reviewed on 12-24, and again on 12-25), which changes nothing we
// check, so they are left out of the history before it is compared.
const pairFile = "prod/glm-5.3-flash-vllm-pd2x2.yaml"

var stageable = []string{
	"41e6a743c1632eedd51f509f64cd35d84079bf77468f5662bb7fff5d80548869", // commit 49954878
	"46d1111caae772f042f7a4dd21690c93d736b8d866547ca2f22e056a2b266145", // commit b79a9595
	"0baa338087f3b6b0c17fc015c756cdd6f38b66b721f67ca916121a52efb3a23c", // commit 5a6e910a
}

func withoutReviewedStages(actions []near.ComposeManagerAction) []near.ComposeManagerAction {
	return slices.DeleteFunc(slices.Clone(actions), func(a near.ComposeManagerAction) bool {
		digest, _ := a["file_sha256"].(string)
		return a["action"] == "compose_stage" && a["file"] == pairFile && slices.Contains(stageable, digest)
	})
}

func dedicated(now func() time.Time) func(context.Context, string, near.MeasuredDeployment) error {
	return func(_ context.Context, name string, deployment near.MeasuredDeployment) error {
		manager, measured := deployment.ComposeManager, deployment.RuntimeMeasurements
		if name != model || measured.ComposeHash != worker || measured.InstanceID != instance || manager == nil || manager.TCBStatus != "UpToDate" || !now().Before(reviewedUntil) {
			return refused
		}
		// The SDK has already authenticated the manager and the actions it
		// reports. Bind that report to the reviewed one, not just the last tag.
		data, err := json.Marshal(withoutReviewedStages(manager.Actions))
		digest := sha256.Sum256(data)
		if err != nil || !slices.Contains(histories, hex.EncodeToString(digest[:])) {
			return refused
		}
		return nil
	}
}

func validBoot(b near.TDXBootMeasurements) bool {
	return hex.EncodeToString(b.MRTD) == "e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae" &&
		hex.EncodeToString(b.RTMR0) == "bc122d143ab768565ba5c3774ff5f03a63c89a4df7c1f5ea38d3bd173409d14f8cbdcc36d40e703cccb996a9d9687590" &&
		hex.EncodeToString(b.RTMR1) == "786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec" &&
		hex.EncodeToString(b.RTMR2) == "41800152afda682372d33b484e357002e2b179f64b7882e0f0529ad2373ad93898a3b4d3ffb9a433f406b986d4f4f291"
}

func verifyCatalog(catalog near.GoldenMeasurementsVerifier, now func() time.Time) near.GoldenMeasurementsVerifier {
	return near.GoldenMeasurementsVerifierFunc(func(ctx context.Context, gw near.VerifiedAttestation, workers []near.VerifiedAttestation) (*near.GoldenMeasurementsResult, error) {
		// Since 2026-12-23 the dedicated host runs one inference proxy, and so
		// one attested ephemeral key, per prefill/decode pair. The SDK has
		// already dropped every worker that failed its own checks or the
		// deployment policy, and encrypts to one of those listed here. All of
		// them must pass; none may come from another deployment.
		if gw.SPKIFingerprint == "" || gw.TCBStatus != "UpToDate" || gw.Deployment.RuntimeMeasurements.ComposeHash != gateway || len(workers) == 0 || len(workers) > maxWorkers {
			return nil, refused
		}
		for _, w := range workers {
			if w.ModelName != model || w.Report.KeyMode != "ephemeral" || w.TCBStatus != "UpToDate" || !validBoot(w.BootMeasurements) || dedicated(now)(ctx, model, w.Deployment) != nil {
				return nil, refused
			}
		}
		return catalog.Verify(ctx, gw, workers)
	})
}

func options(key string, catalog near.GoldenMeasurementsVerifier, now func() time.Time) near.InferenceOptions {
	ttl := 2 * time.Minute
	policy := near.AttestationPolicy{AcceptedTCBStatuses: []string{"UpToDate"}}
	return near.InferenceOptions{
		ClientOptions: near.ClientOptions{APIKey: key},
		MaxRetries:    0, SigningAlgo: near.Ed25519, E2EE: true, E2EEVersion: near.E2EEVersion4, ModelKeyMode: "ephemeral",
		AttestationTTL: &ttl, GoldenMeasurements: verifyCatalog(catalog, now),
		GatewayVerification: near.VerificationOptions{Policy: policy, DeploymentVerifier: func(_ context.Context, d near.MeasuredDeployment) error {
			if d.RuntimeMeasurements.ComposeHash != gateway {
				return refused
			}
			return nil
		}},
		ModelVerification: near.VerificationOptions{
			Policy: near.AttestationPolicy{AcceptedTCBStatuses: []string{"UpToDate"}, RequireGPUEvidence: true},
			GPU:    near.GPUVerifiers{NVIDIA: nvidiaVerifier(http.DefaultTransport, now)},
		},
		DeploymentPolicy: dedicated(now),
	}
}
