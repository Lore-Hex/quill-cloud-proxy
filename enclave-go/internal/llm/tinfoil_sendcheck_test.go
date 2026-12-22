package llm

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestTinfoilEmbeddingChecksAfterVerification(t *testing.T) {
	for _, rotation := range []bool{false, true} {
		for _, reason := range []string{"permission", "clearance"} {
			name := "fresh/" + reason
			if rotation {
				name = "rotation/" + reason
			}
			t.Run(name, func(t *testing.T) {
				proof := validTestSidecarPayload()
				ended := false
				refused := errors.New(reason + " ended during verification")
				calls, checks, refreshes := 0, 0, 0
				rt := &attestedRoundTripper{
					expected: proof.FP, policy: proof.Policy, expiresAt: proof.ExpiresAt, verifiedAt: proof.VerifiedAt, codeDigest: proof.CodeDigest,
					transport: byokRoundTripFunc(func(*http.Request) (*http.Response, error) {
						calls++
						return nil, errCertFingerprintMismatch
					}),
					check: func(context.Context) (*sidecarPayload, error) {
						if !rotation {
							ended = true
						}
						return proof, nil
					},
					resolve: func(context.Context) (*sidecarPayload, error) {
						refreshes++
						ended = true
						return proof, nil
					},
				}
				ctx := sendcheck.With(t.Context(), func() error {
					checks++
					if ended {
						return refused
					}
					return nil
				})
				client := &openAICompatibleClient{
					provider: "tinfoil", apiKey: "fixture", baseURL: "https://inference.tinfoil.sh/v1",
					httpcGetter: func() (*http.Client, error) { return &http.Client{Transport: rt}, nil },
				}
				_, err := client.InvokeEmbedding(ctx, &qtypes.EmbeddingRequest{Model: "fixture", Input: "fixture"})
				if !errors.Is(err, refused) {
					t.Fatalf("result: %v", err)
				}
				want := 0
				if rotation {
					want = 1
				}
				if calls != want || refreshes != want || checks != want+1 {
					t.Fatalf("calls=%d refreshes=%d checks=%d", calls, refreshes, checks)
				}
			})
		}
	}
}
