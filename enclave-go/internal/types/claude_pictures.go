package types

import (
	"maps"
	"slices"
)

// The pictures of a /v1/messages request (NativeContent): Anthropic's image
// blocks, in a message or in a tool result there, such as a file that was read
// or a screenshot that was taken. A Chat Completions request is not read this way.

// RemovedImage stands where WithoutToolResultImages took a picture out.
const RemovedImage = "[An image was here. This model does not accept images.]"

// IsClaudePicture knows an image block, and a picture in the two other
// formats, which a request may hold as well. An image block's type is read to
// the letter, as by all who look for one in a request that must have none.
func IsClaudePicture(blockType string) bool {
	return blockType == "image" || isImagePart(blockType)
}

// ClaudeImageCount counts the pictures of a message, also those in tool results.
func ClaudeImageCount(content any) int {
	blocks, _ := content.([]any)
	count := 0
	for _, item := range blocks {
		m, _ := item.(map[string]any)
		switch kind := stringValue(m["type"]); {
		case IsClaudePicture(kind):
			count++
		case kind == "tool_result":
			count += ClaudeImageCount(m["content"])
		}
	}
	return count
}

// ClaudeTokenEstimate is ContentTokenEstimate of a message, with the pictures
// in its tool results, and the notes in those that stand for pictures taken out.
func ClaudeTokenEstimate(content any) int {
	blocks, _ := content.([]any)
	return max(len(ContentText(content))/4+claudeImageTokens(blocks), 1)
}

func claudeImageTokens(blocks []any) int {
	tokens := 0
	for _, item := range blocks {
		m, _ := item.(map[string]any)
		switch kind := stringValue(m["type"]); {
		case kind == "image":
			// Anthropic's block has no detail to ask for, and one that is sent
			// with it goes to no provider.
			tokens += imageTokenEstimate("")
		case kind == "tool_result":
			// Nor has a picture here, whatever its form (resultWithChatPictures).
			inside, _ := m["content"].([]any)
			tokens += ClaudeImageCount(inside)*imageTokenEstimate("") + removedImages(inside)*len(RemovedImage)/4
		case isImagePart(kind):
			tokens += imageTokenEstimate(imageDetail(m))
		}
	}
	return tokens
}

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

// HoldsBlocksAlone reports whether the content of a tool result is made as
// Anthropic has it: blocks, and no other tool result among them. Where it isn't,
// part of it would be lost without a word.
func HoldsBlocksAlone(blocks []any) bool {
	return !slices.ContainsFunc(blocks, func(item any) bool {
		block, ok := item.(map[string]any)
		return !ok || stringValue(block["type"]) == "tool_result"
	})
}

// WithoutToolResultImages is content with a line of text in the place of every
// picture in the user's message of tool results, inside a result or beside it,
// and whether there was one. Other content is returned as it is: also a result
// that doesn't hold blocks alone, and a message where no picture may stand, which
// is one of the assistant's or one with a tool call.
func WithoutToolResultImages(role string, content any) (any, bool) {
	blocks, _ := content.([]any)
	results := false
	for _, item := range blocks {
		m, _ := item.(map[string]any)
		switch stringValue(m["type"]) {
		case "tool_result":
			results = true
		case "tool_use":
			return content, false
		}
	}
	if !results || role != "user" {
		return content, false
	}
	return withoutImages(blocks)
}

func withoutImages(blocks []any) ([]any, bool) {
	out, found := make([]any, len(blocks)), false
	for i, item := range blocks {
		out[i] = item
		m, _ := item.(map[string]any)
		if IsClaudePicture(stringValue(m["type"])) {
			out[i], found = map[string]any{"type": "text", "text": RemovedImage}, true
			continue
		}
		inside, _ := m["content"].([]any)
		if stringValue(m["type"]) != "tool_result" || inside == nil || !HoldsBlocksAlone(inside) {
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
