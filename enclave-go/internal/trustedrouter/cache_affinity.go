package trustedrouter

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// This secret never leaves the enclave. A lookup hash known to the control
// plane must not be enough to guess low-entropy opening prompts offline.
var cacheAffinitySecret = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil
	}
	return key
}()

// Only an opaque tenant-keyed digest crosses the enclave boundary. No opening
// prompt, cache key or extra copy of a session identifier enters durable state.
func cacheAffinity(lookupHash string, req *qtypes.OpenAIChatRequest, routeType string) (string, bool) {
	if req == nil || lookupHash == "" || len(cacheAffinitySecret) == 0 || (routeType != "chat.completions" && routeType != "responses" && routeType != "messages") {
		return "", false
	}
	if req.Provider != nil && len(req.Provider.Order) > 0 {
		return "", false
	}
	mac := hmac.New(sha256.New, cacheAffinitySecret)
	encoder := json.NewEncoder(mac)
	_ = encoder.Encode("trustedrouter/cache-affinity/v1")
	_ = encoder.Encode(lookupHash)
	explicit := req.SessionID != ""
	if explicit {
		_ = encoder.Encode("session")
		_ = encoder.Encode(req.SessionID)
	} else if req.PromptCacheKey != "" {
		_ = encoder.Encode("cache-key")
		_ = encoder.Encode(req.PromptCacheKey)
	} else {
		_ = encoder.Encode("opening-messages")
		found := false
		for _, message := range req.Messages {
			// Implicit affinity is text-only. An explicit session works for
			// multimodal chat without hashing image bytes or downloading media.
			// Agent harnesses usually send content as a list of text parts
			// (often to attach cache_control); those hash their texts, in
			// order, under a separate marker so a string and a part list
			// never share a key.
			_ = encoder.Encode(message.Role)
			if text, ok := message.Content.(string); ok {
				if len(text) > cacheAffinityTextLimit {
					return "", false
				}
				_ = encoder.Encode(text)
			} else if texts, ok := contentTextParts(message.Content); ok {
				_ = encoder.Encode("text-parts")
				_ = encoder.Encode(texts)
			} else {
				return "", false
			}
			if message.Role != "system" && message.Role != "developer" {
				found = true
				break
			}
		}
		if !found {
			return "", false
		}
	}
	return hex.EncodeToString(mac.Sum(nil)), explicit
}

const (
	cacheAffinityTextLimit = 64 * 1024
	// cacheAffinityPartLimit bounds the part count, so a list of empty text
	// parts cannot make the HMAC encode an unbounded slice.
	cacheAffinityPartLimit = 256
)

// contentTextParts returns the texts of a content-part list made only of text
// parts, within the same size bound as string content. Any image, file, audio
// or unknown part disables implicit affinity rather than hashing media.
func contentTextParts(content any) ([]string, bool) {
	var texts []string
	total := 0
	add := func(kind, text string) bool {
		if kind != "text" || len(texts) >= cacheAffinityPartLimit || total+len(text) > cacheAffinityTextLimit {
			return false
		}
		total += len(text)
		texts = append(texts, text)
		return true
	}
	switch parts := content.(type) {
	case []qtypes.ChatContentPart:
		for _, part := range parts {
			if part.ImageURL != nil || !add(part.Type, part.Text) {
				return nil, false
			}
		}
	case []any:
		for _, raw := range parts {
			part, ok := raw.(map[string]any)
			if !ok {
				return nil, false
			}
			kind, _ := part["type"].(string)
			text, ok := part["text"].(string)
			if !ok || part["image_url"] != nil || !add(kind, text) {
				return nil, false
			}
		}
	default:
		return nil, false
	}
	return texts, len(texts) > 0
}
