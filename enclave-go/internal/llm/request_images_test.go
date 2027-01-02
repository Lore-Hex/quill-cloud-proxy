package llm

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// limitsImagesTogether checks what makes an upstream request of the messages it
// is given, which hold one image each.
func limitsImagesTogether(t *testing.T, build func(context.Context, []qtypes.AnthropicMessage) error) {
	t.Helper()
	address := "data:image/png;base64," + base64.StdEncoding.EncodeToString(interlacedPNG(8, 8))
	_, sent, err := LoadNormalizedImage(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	message := qtypes.AnthropicMessage{Role: "user", Content: []any{
		map[string]any{"type": "image_url", "image_url": map[string]any{"url": address}},
	}}
	messages := []qtypes.AnthropicMessage{message, message}
	before := MaxRequestImageBytes
	t.Cleanup(func() { MaxRequestImageBytes = before })

	MaxRequestImageBytes = 2 * len(sent)
	ctx := t.Context()
	for range 2 { // a second try starts at nothing again
		if err := build(ctx, messages); err != nil {
			t.Fatal(err)
		}
	}
	MaxRequestImageBytes--
	var refusal interface{ ClientInputMessage() string }
	if err := build(ctx, messages); !errors.As(err, &refusal) || !strings.Contains(refusal.ClientInputMessage(), "too large together") {
		t.Fatalf("got %v", err)
	}
}

func TestTheImagesOfARequestMayHold100MiB(t *testing.T) {
	for size, good := range map[int]bool{104_857_600: true, 104_857_601: false} {
		if err := countImage(CountingImages(t.Context()), size); (err == nil) != good {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
}

func TestAnImageAloneIsLimitedToo(t *testing.T) {
	address := "data:image/png;base64," + base64.StdEncoding.EncodeToString(interlacedPNG(8, 8))
	_, sent, err := LoadNormalizedImage(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	before := MaxRequestImageBytes
	t.Cleanup(func() { MaxRequestImageBytes = before })
	MaxRequestImageBytes = len(sent)
	for range 2 { // they are not counted together
		if _, _, err := LoadNormalizedImage(t.Context(), address); err != nil {
			t.Fatal(err)
		}
	}
	MaxRequestImageBytes--
	if _, _, err := LoadNormalizedImage(t.Context(), address); !errors.Is(err, errImagesTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestTheImagesOfARequestAreLimitedTogether(t *testing.T) {
	t.Run("chat completions", func(t *testing.T) {
		limitsImagesTogether(t, func(ctx context.Context, messages []qtypes.AnthropicMessage) error {
			_, err := openAICompatibleMessagesWithFetchedImages(ctx, &qtypes.AnthropicMessagesRequest{Messages: messages})
			return err
		})
	})
	t.Run("messages", func(t *testing.T) {
		limitsImagesTogether(t, func(ctx context.Context, messages []qtypes.AnthropicMessage) error {
			_, err := anthropicMessagesWithFetchedImages(ctx, &qtypes.AnthropicMessagesRequest{Messages: messages})
			return err
		})
	})
}
