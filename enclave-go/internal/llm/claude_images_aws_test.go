//go:build cloud_aws && llm_multi

package llm

import (
	"errors"
	"testing"
)

// An enclave of this build has no network of its own. It refuses a picture's
// address, and does not hand it to the provider in the picture's place.
func TestAWSRefusesAPicturesAddress(t *testing.T) {
	_, body := claudeRequest(t, `[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://pictures.example/red.png"}}]}]`)
	_, err := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
	var refused interface{ ClientInputMessage() string }
	if !errors.As(err, &refused) || refused.ClientInputMessage() != "invalid image input" {
		t.Fatalf("err = %v", err)
	}
}
