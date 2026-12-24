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
	gateway  = "a01a501d51f8f4873c6498fe1bf895d545af7146d4dbff3c4d8ef10b4920b790"
	worker   = "d7871cce53c04f1ceae14ec277e2c33b83d275ce0ee8158bac3362113d67f19b"
	// The machine whose history was reviewed, from its measured boot events.
	instance = "19aea1693533dc2d529db03e3f725f20bde8d66d"
	// The reviewed compose file runs two pairs, each behind its own proxy.
	maxWorkers = 2
)

// The compose manager's report drops entries after seven days unless they
// anchor what is deployed. A failed deployment or a container restart after our
// last read of the report (2026-12-24 19:35Z) could therefore be hidden again
// seven days later, so the review ends before that.
var reviewedUntil = time.Date(2026, 12, 31, 19, 0, 0, 0, time.UTC)

// SHA-256 of Go json.Marshal of the dedicated worker's verified action
// report, reviewed on 2026-12-24 (115 actions, ending with the staged
// v0.0.756; docs/near-ai-policy-review-2026-12-24.md), and of each state that
// report is expected to age into, oldest entry first; history_test.go derives
// the list. A report containing an additional action is outside the reviewed
// digests.
var histories = []string{
	"bbe6047e68e18b5d8559db2fd0d16d92583edec8c84c4306d6d303bd94340040", // 115 actions, as reviewed
	"04079f67c0cba90c2010435c3c0086a8d3f66b82bfbb7d9f7cb1113bd747cd4c", // 114 actions, from 12-25T19:37Z
	"b9f8d3622694d6b0edc658e8b3bc2eaa5df91f492107aa20e676cc645b5c4f89", // 113 actions, from 12-25T19:40Z
	"1d2650d33f4771c565b51f0f3fa930bde5b33f04f2ad75521d9cb6e7cea934e7", // 112 actions, from 12-30T05:41Z
	"c0456982371bc94b52c6034598c62fcf4ca103a2348d3062d8215b53b40fb820", // 111 actions, from 12-30T05:43Z
	"64fe9550860df721e2f5a2d9c15e7eca0e902d2388632e7acbc95b17390e627e", // 110 actions, from 12-30T05:45Z
	"71c731eba02f9588fca00610e9be9fc7bae3e04cbab952024a8d97e9c848eec6", // 109 actions, from 12-30T05:50Z
	"7d26b450a53eaed0d207d120d23fc7762462edbe2e33f3209fd1df0da431a5cc", // 108 actions, from 12-30T05:58Z
	"51dd57d83f11bfec6a49059a3ed0b490d56f027a2bd6ad5a51b47c681897707c", // 107 actions, from 12-30T06:00Z
	"f6e66472a695f291ea70111adee052a72c46f8ed28e4c494d647ab986daca36e", // 106 actions, from 12-30T06:00Z
	"32401eb5e37171eb98f79121aae7ed8fa155f773f110cbaf9952ef974fab2624", // 105 actions, from 12-30T06:00Z
	"ecb42f3780c955eaf6226f789966fbca2d67a3dea644e60305eeaac0bb936314", // 104 actions, from 12-30T06:04Z
	"460c11b8c1b44dfacce2d3b36a25bd8a4bad616b3660807990df9a3ae30d7cea", // 103 actions, from 12-30T06:59Z
	"2be14be6631ff5c286a5458f8f219ff6acf473ea2df403836e6f53d5837203a5", // 102 actions, from 12-30T07:01Z
	"a97be452b9b703a913181d40ade61d22adc57469f5271b24bb16e758853ad21f", // 101 actions, from 12-30T18:23Z
	"96cfb15a79eebad2bc9f87caa50e21d2cbe9e52f2022345954117ffa2bed32b0", // 100 actions, from 12-30T18:26Z
	"94c4815954dfd876fd7fc924e275cedd4052c22341a5e9cae3386593313dab07", // 99 actions, from 12-30T18:26Z
	"7a78dbc1a4d8aacf245c373a4c7f9413a7253369fd6318233dfac5e2a60195fd", // 98 actions, from 12-30T18:32Z
	"83a26585b66fe85b767b5e19a6414bb9ab50eb178c5dd3cb5c4c3534278fa9fb", // 97 actions, from 12-30T19:40Z
	"ffb25732461df8f482f9c1888a6ff6bc41ccbb623f30a603b16e80396be9e964", // 96 actions, from 12-30T19:43Z
}

var refused = errors.New("unverified NEAR deployment")

func dedicated(now func() time.Time) func(context.Context, string, near.MeasuredDeployment) error {
	return func(_ context.Context, name string, deployment near.MeasuredDeployment) error {
		manager, measured := deployment.ComposeManager, deployment.RuntimeMeasurements
		if name != model || measured.ComposeHash != worker || measured.InstanceID != instance || manager == nil || manager.TCBStatus != "UpToDate" || !now().Before(reviewedUntil) {
			return refused
		}
		// The SDK has already authenticated the manager and the actions it
		// reports. Bind that report to the reviewed one, not just the last tag.
		data, err := json.Marshal(manager.Actions)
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
