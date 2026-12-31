package types

import (
	"maps"
	"strings"
)

func ContentEmpty(content any) bool {
	return strings.TrimSpace(ContentText(content)) == "" && ContentImageCount(content) == 0
}

func ContentText(content any) string {
	switch value := content.(type) {
	case string:
		return value
	case []ChatContentPart:
		parts := make([]string, 0, len(value))
		for _, part := range value {
			if isTextPart(part.Type) && strings.TrimSpace(part.Text) != "" {
				parts = append(parts, part.Text)
			}
		}
		return strings.Join(parts, "\n")
	case []any:
		parts := make([]string, 0, len(value))
		for _, item := range value {
			if m, ok := item.(map[string]any); ok && isTextPart(stringValue(m["type"])) {
				if text := stringValue(m["text"]); strings.TrimSpace(text) != "" {
					parts = append(parts, text)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func ContentImageCount(content any) int {
	switch value := content.(type) {
	case []ChatContentPart:
		count := 0
		for _, part := range value {
			if part.Type == "image_url" && part.ImageURL != nil && strings.TrimSpace(part.ImageURL.URL) != "" {
				count++
			}
		}
		return count
	case []any:
		count := 0
		for _, item := range value {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch kind := stringValue(m["type"]); {
			case IsImagePart(kind):
				count++
			case kind == "tool_result":
				// An Anthropic tool result may hold pictures itself: a file that
				// was read, a screenshot that was taken.
				count += ContentImageCount(m["content"])
			}
		}
		return count
	default:
		return 0
	}
}

func RequestInputModalities(req *OpenAIChatRequest) []string {
	if req == nil {
		return nil
	}
	hasImage := false
	for _, message := range req.Messages {
		if ContentImageCount(message.Content) > 0 {
			hasImage = true
			break
		}
	}
	if hasImage {
		return []string{"text", "image"}
	}
	return nil
}

func ContentTokenEstimate(content any) int {
	textTokens := len(ContentText(content)) / 4
	if textTokens < 0 {
		textTokens = 0
	}
	imageTokens := 0
	switch value := content.(type) {
	case []ChatContentPart:
		for _, part := range value {
			if part.Type == "image_url" && part.ImageURL != nil {
				imageTokens += imageTokenEstimate(part.ImageURL.Detail)
			}
		}
	case []any:
		imageTokens = blockImageTokens(value)
	}
	total := textTokens + imageTokens
	if total < 1 {
		return 1
	}
	return total
}

// blockImageTokens estimates the pictures among blocks and in the tool results
// among them, and the notes in those that stand for pictures taken out.
func blockImageTokens(blocks []any) int {
	tokens := 0
	for _, item := range blocks {
		m, _ := item.(map[string]any)
		switch kind := strings.TrimSpace(stringValue(m["type"])); {
		case kind == "image":
			// Anthropic's block has no detail to ask for, and one that is sent
			// with it goes to no provider.
			tokens += imageTokenEstimate("")
		case kind == "tool_result":
			inside, _ := m["content"].([]any)
			tokens += blockImageTokens(inside) + removedImages(inside)*len(RemovedImage)/4
		case IsImagePart(kind):
			tokens += imageTokenEstimate(imageDetail(m))
		}
	}
	return tokens
}

func imageTokenEstimate(detail string) int {
	switch strings.ToLower(strings.TrimSpace(detail)) {
	case "low":
		return 85
	case "high", "original":
		return 1700
	default:
		return 1024
	}
}

func imageDetail(m map[string]any) string {
	if detail := stringValue(m["detail"]); detail != "" {
		return detail
	}
	imageURL, ok := m["image_url"].(map[string]any)
	if ok {
		return stringValue(imageURL["detail"])
	}
	return ""
}

func isTextPart(partType string) bool {
	switch strings.TrimSpace(partType) {
	case "", "text", "input_text":
		return true
	default:
		return false
	}
}

// RemovedImage stands where WithoutToolResultImages took a picture out.
const RemovedImage = "[An image was here. This model does not accept images.]"

// removedImages counts them in the content of a tool result.
func removedImages(blocks []any) int {
	count := 0
	for _, item := range blocks {
		if m, _ := item.(map[string]any); m["text"] == RemovedImage {
			count++
		}
	}
	return count
}

// WithoutToolResultImages is content with a line of text in the place of every
// picture in a message of tool results, inside a result or beside it, and
// whether there was one. Other content is returned as it is.
func WithoutToolResultImages(content any) (any, bool) {
	blocks, _ := content.([]any)
	results := false
	for _, item := range blocks {
		m, _ := item.(map[string]any)
		results = results || stringValue(m["type"]) == "tool_result"
	}
	if !results {
		return content, false
	}
	return withoutImages(blocks)
}

func withoutImages(blocks []any) ([]any, bool) {
	out, found := make([]any, len(blocks)), false
	for i, item := range blocks {
		out[i] = item
		m, _ := item.(map[string]any)
		if IsImagePart(stringValue(m["type"])) {
			out[i], found = map[string]any{"type": "text", "text": RemovedImage}, true
			continue
		}
		inside, _ := m["content"].([]any)
		if stringValue(m["type"]) != "tool_result" || inside == nil {
			continue
		}
		if content, had := withoutImages(inside); had {
			result := maps.Clone(m)
			result["content"] = content
			out[i], found = result, true
		}
	}
	return out, found
}

// IsImagePart knows a picture in each of the three request formats: Chat
// Completions' image_url, Responses' input_image and Anthropic's image.
func IsImagePart(partType string) bool {
	switch strings.TrimSpace(partType) {
	case "image_url", "input_image", "image":
		return true
	default:
		return false
	}
}

func stringValue(value any) string {
	out, _ := value.(string)
	return out
}
