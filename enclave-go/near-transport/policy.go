package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	near "github.com/nearai/inference-sdk/go"
)

// Only the dedicated GLM pool qualifies. In particular, a valid TDX quote
// from the shared small-models service is not approval to route to it.
const (
	model    = "z-ai/glm-5.3-flash"
	endpoint = "https://cloud-api.near.ai/v1/chat/completions"
	gateway  = "38f2b5bb0a6d02b3639073dd833913122dc43fc30afcb874c23ad60db7c895c1"
	worker   = "d7871cce53c04f1ceae14ec277e2c33b83d275ce0ee8158bac3362113d67f19b"
	history  = "048bf84eabc5d75bd829b33f36c6a48de68092d2ff4e9f7bdea5f1aff4ae28ef"
)

var refused = errors.New("unverified NEAR deployment")

func dedicated(_ context.Context, name string, deployment near.MeasuredDeployment) error {
	manager := deployment.ComposeManager
	if name != model || deployment.RuntimeMeasurements.ComposeHash != worker || manager == nil || manager.TCBStatus != "UpToDate" {
		return refused
	}
	// The SDK has already authenticated the manager and its complete action
	// history. Bind that history to the reviewed deployment, not just the last tag.
	data, err := json.Marshal(manager.Actions)
	digest := sha256.Sum256(data)
	if err != nil || hex.EncodeToString(digest[:]) != history {
		return refused
	}
	return nil
}

func validBoot(b near.TDXBootMeasurements) bool {
	return hex.EncodeToString(b.MRTD) == "e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae" &&
		hex.EncodeToString(b.RTMR0) == "bc122d143ab768565ba5c3774ff5f03a63c89a4df7c1f5ea38d3bd173409d14f8cbdcc36d40e703cccb996a9d9687590" &&
		hex.EncodeToString(b.RTMR1) == "786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec" &&
		hex.EncodeToString(b.RTMR2) == "41800152afda682372d33b484e357002e2b179f64b7882e0f0529ad2373ad93898a3b4d3ffb9a433f406b986d4f4f291"
}

func verifyCatalog(catalog near.GoldenMeasurementsVerifier) near.GoldenMeasurementsVerifier {
	return near.GoldenMeasurementsVerifierFunc(func(ctx context.Context, gw near.VerifiedAttestation, workers []near.VerifiedAttestation) (*near.GoldenMeasurementsResult, error) {
		if gw.SPKIFingerprint == "" || gw.TCBStatus != "UpToDate" || gw.Deployment.RuntimeMeasurements.ComposeHash != gateway || len(workers) != 1 {
			return nil, refused
		}
		w := workers[0]
		if w.ModelName != model || w.Report.KeyMode != "ephemeral" || w.TCBStatus != "UpToDate" || !validBoot(w.BootMeasurements) || dedicated(ctx, model, w.Deployment) != nil {
			return nil, refused
		}
		return catalog.Verify(ctx, gw, workers)
	})
}

func options(key string, catalog near.GoldenMeasurementsVerifier) near.InferenceOptions {
	ttl := 2 * time.Minute
	policy := near.AttestationPolicy{AcceptedTCBStatuses: []string{"UpToDate"}}
	return near.InferenceOptions{
		ClientOptions: near.ClientOptions{APIKey: key},
		MaxRetries:    0, SigningAlgo: near.Ed25519, E2EE: true, E2EEVersion: near.E2EEVersion4, ModelKeyMode: "ephemeral",
		AttestationTTL: &ttl, GoldenMeasurements: verifyCatalog(catalog),
		GatewayVerification: near.VerificationOptions{Policy: policy, DeploymentVerifier: func(_ context.Context, d near.MeasuredDeployment) error {
			if d.RuntimeMeasurements.ComposeHash != gateway {
				return refused
			}
			return nil
		}},
		ModelVerification: near.VerificationOptions{
			Policy: near.AttestationPolicy{AcceptedTCBStatuses: []string{"UpToDate"}, RequireGPUEvidence: true},
			GPU:    near.GPUVerifiers{NVIDIA: nvidiaVerifier(http.DefaultTransport, time.Now)},
		},
		DeploymentPolicy: dedicated,
	}
}
