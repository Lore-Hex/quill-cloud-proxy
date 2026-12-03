package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerifyStapleRejectsMissingChangedOrMismatchedEvidence(t *testing.T) {
	const doc = `{"evidence":{"attested_body":"absent-proof"}}`
	hash := sha256.Sum256([]byte(doc))
	digest := base64.RawURLEncoding.EncodeToString(hash[:])
	body := base64.RawURLEncoding.EncodeToString([]byte(doc))
	for _, tc := range []struct{ policy, hash, body string }{
		{"", digest, body}, {chutesVerificationPolicy, "", body}, {chutesVerificationPolicy, digest, body + "A"},
		{chutesVerificationPolicy, digest, body}, {"tinfoil-snp-dual-source-v1", digest, body},
		{chutesVerificationPolicy, digest, strings.Repeat("A", 2<<20)},
	} {
		if verifyStaple(context.Background(), tc.policy, tc.hash, strings.NewReader(tc.body)) == nil {
			t.Fatal("invalid staple verified")
		}
	}
}
