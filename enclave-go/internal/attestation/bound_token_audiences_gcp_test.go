//go:build cloud_gcp

package attestation

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// TestMintBoundTokenAudiencesMatchCustody pins that custody.AudiencePeer and
// custody.AudienceSealingKey are exactly the two audiences MintBoundToken
// accepts, and that every other audience is refused before reaching the
// launcher.
func TestMintBoundTokenAudiencesMatchCustody(t *testing.T) {
	if audiencePeer != custody.AudiencePeer {
		t.Fatalf("audiencePeer = %q, custody.AudiencePeer = %q", audiencePeer, custody.AudiencePeer)
	}
	if audienceSealing != custody.AudienceSealingKey {
		t.Fatalf("audienceSealing = %q, custody.AudienceSealingKey = %q", audienceSealing, custody.AudienceSealingKey)
	}

	var seenAudiences []string
	queue := newTokenQueue(4, time.Second, time.Second)
	useLauncher(t, queue, func(_ context.Context, body []byte) ([]byte, error) {
		var req tokenRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		seenAudiences = append(seenAudiences, req.Audience)
		return []byte("header.payload.sig"), nil
	})

	var binding [32]byte
	binding[0] = 0x42

	for _, aud := range []string{custody.AudiencePeer, custody.AudienceSealingKey} {
		tok, err := MintBoundToken(context.Background(), aud, binding)
		if err != nil {
			t.Fatalf("MintBoundToken(%q) failed: %v", aud, err)
		}
		if len(tok) == 0 {
			t.Fatalf("MintBoundToken(%q) returned empty token", aud)
		}
	}
	if len(seenAudiences) != 2 || seenAudiences[0] != custody.AudiencePeer || seenAudiences[1] != custody.AudienceSealingKey {
		t.Fatalf("launcher saw audiences %v, want [%q %q]", seenAudiences, custody.AudiencePeer, custody.AudienceSealingKey)
	}

	for _, bad := range []string{
		"",
		"quill-cloud",
		custody.AudiencePeer + "-extra",
		custody.AudienceSealingKey + "-extra",
		"TRUSTEDROUTER-CUSTODY-PEER-V1",
		"TRUSTEDROUTER-SEALING-KEY-V1",
	} {
		if _, err := MintBoundToken(context.Background(), bad, binding); err == nil {
			t.Errorf("MintBoundToken(%q) succeeded, want refusal", bad)
		}
	}
	if len(seenAudiences) != 2 {
		t.Fatalf("refused audiences reached launcher: saw %v", seenAudiences)
	}
}
