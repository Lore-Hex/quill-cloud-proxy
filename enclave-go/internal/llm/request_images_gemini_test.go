//go:build llm_multi

package llm

import (
	"context"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestTheImagesOfAGeminiRequestAreLimitedTogether(t *testing.T) {
	limitsImagesTogether(t, func(ctx context.Context, messages []qtypes.AnthropicMessage) error {
		req := &qtypes.OpenAIChatRequest{}
		for _, message := range messages {
			req.Messages = append(req.Messages, qtypes.OpenAIChatMessage{Role: message.Role, Content: message.Content})
		}
		_, err := vertexGeminiPayload(ctx, req, &qtypes.AnthropicMessagesRequest{}, "gemini-test")
		return err
	})
}
