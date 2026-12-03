package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestChutesStapleExportsOnlyVerifiedFields(t *testing.T) {
	raw := []byte(`{"certificate":"abc","signature":"def","attested_body":"signed","gpu_evidence":"unverified","authorization":"private","quote":"unverified"}`)
	b := chutesStaple(raw, "instance", "challenge", "publickey")
	if strings.Contains(b, "private") || strings.Contains(b, "unverified") {
		t.Fatal("leaked unsigned fields")
	}
	var env chutesEvidenceEnvelope
	if json.Unmarshal([]byte(b), &env) != nil || env.Instance != "instance" || env.Nonce != "challenge" || env.E2EPubkey != "publickey" || !strings.Contains(string(env.Evidence), `"attested_body":"signed"`) {
		t.Fatal("missing signed evidence or key binding")
	}
	if chutesStaple([]byte("{}"), "i", "n", "k") != "" || chutesStaple(raw, strings.Repeat("a", maxStapleBytes), "n", "k") != "" {
		t.Fatal("published incomplete or oversized bundle")
	}
}
