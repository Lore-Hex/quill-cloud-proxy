package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestChutesStapleExportsOnlyVerifiedFields(t *testing.T) {
	raw := []byte(`{"certificate":"abc","signature":"def","attested_body":"signed","gpu_evidence":"unverified","authorization":"private","quote":"unverified"}`)
	e := chutesEvidenceEnvelope{Instance: "instance", Nonce: "challenge", E2EPubkey: "publickey", Evidence: raw}
	b := chutesStaple(e)
	if strings.Contains(b, "private") || strings.Contains(b, "unverified") {
		t.Fatal("leaked unsigned fields")
	}
	var env chutesEvidenceEnvelope
	if json.Unmarshal([]byte(b), &env) != nil || env.Instance != "instance" || env.Nonce != "challenge" || env.E2EPubkey != "publickey" || !strings.Contains(string(env.Evidence), `"attested_body":"signed"`) {
		t.Fatal("missing signed evidence or key binding")
	}
	e.Instance = strings.Repeat("a", maxStapleBytes)
	if chutesStaple(chutesEvidenceEnvelope{Evidence: []byte("{}")}) != "" || chutesStaple(e) != "" {
		t.Fatal("published incomplete or oversized bundle")
	}
}

func TestChutesWorkloadStaple(t *testing.T) {
	e := chutesEvidenceEnvelope{ChuteID: "id", ConfigID: "cfg", Version: "version", GPUCount: 1, ImageDigest: "digest", Instance: "instance", Nonce: "challenge", E2EPubkey: "publickey",
		Evidence: []byte(`{"certificate":"abc","signature":"sig","attested_body":"body","workload":{"chute_id":"id","config_id":"cfg","image_digest":"digest","private":"private"},"gpu_evidence_raw":"gpu","nvswitch_evidence_raw":"[]","invocation_nonce":"private","gpu_evidence":"private"}`)}
	b := chutesStaple(e)
	var got chutesEvidenceEnvelope
	if json.Unmarshal([]byte(b), &got) != nil || got.ChuteID != "id" || got.ConfigID != "cfg" || got.Version != "version" || got.GPUCount != 1 || got.ImageDigest != "digest" || strings.Contains(b, "private") ||
		!strings.Contains(b, `"workload":`) || !strings.Contains(b, `"gpu_evidence_raw":"gpu"`) || !strings.Contains(b, `"nvswitch_evidence_raw":"[]"`) {
		t.Fatal("workload staple missing verification inputs or exporting unchecked fields")
	}
}
