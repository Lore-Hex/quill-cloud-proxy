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
// report (2026-12-24 19:35Z) could disappear once it is more than seven days
// old, so the review ends before that.
var reviewedUntil = time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)

// SHA-256 of Go json.Marshal of the dedicated worker's verified action
// report without its reviewed stages (withoutReviewedStages): as reviewed on
// 2026-12-24 (docs/near-ai-policy-review-2026-12-24.md), and each state that
// report is expected to age into, oldest entry first; history_test.go derives
// the list. A report containing any other additional action is outside the
// reviewed digests.
var histories = []string{
	"d3b38fdc38c94d17b10f5dd5274de0796fbb52f6eff064cb44c7cd350c7f653c", // 105 actions, as reviewed
	"82a6457a9eb42919fcd554937b0b590614ba2875acd83fc48de5760b45c295ee", // 104 actions, from 12-25T19:40Z
	"ad85e4589aaf16feecb45ca17dcdee518a618c46b724a44f4c12338bf2673c34", // 103 actions, from 12-30T05:45Z
	"b08f191a5c21c257d4599f770ec2153ba98ececcbb32b4b32a536530862ebf15", // 102 actions, from 12-30T05:50Z
	"439af5767092a8cbeb5e11a920c8796873f1a945c1c716403b51f979794deb39", // 101 actions, from 12-30T05:58Z
	"41e814588914c77134428d8b7e03ef4546fce5b89840827ba7479aa8647a8011", // 100 actions, from 12-30T06:00Z
	"fc51d5e81b3cfa0ecf2a6a186692e54562a89033738c9bdcd4ebf14183a32299", // 99 actions, from 12-30T06:00Z
	"9ce975b91fb20f6e81c7b79898ae1f8f644b8b424ed0aaf07b10460c982e9a60", // 98 actions, from 12-30T06:04Z
	"dda0a34ab0350b93d67b6f406566c8b7c03f7039924519200d1925f1e466efe7", // 97 actions, from 12-30T18:26Z
	"ffb25732461df8f482f9c1888a6ff6bc41ccbb623f30a603b16e80396be9e964", // 96 actions, from 12-30T18:32Z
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
