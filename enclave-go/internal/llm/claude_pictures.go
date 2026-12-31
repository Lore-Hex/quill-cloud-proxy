package llm

import (
	"fmt"
	"maps"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// claudeHistory is the history of a /v1/messages request for a provider of
// another format: without what only Claude reads, and with every picture where
// that format has a place for it. It fetches nothing, so what it refuses is
// refused before any picture is fetched. The messages passed in are not changed.
func claudeHistory(messages []qtypes.AnthropicMessage) ([]qtypes.AnthropicMessage, error) {
	out := make([]qtypes.AnthropicMessage, 0, len(messages))
	for _, message := range messages {
		content, emptied := withoutProviderHistory(message.Content)
		if emptied {
			continue
		}
		if message.Role == "assistant" && qtypes.ClaudeImageCount(content) > 0 {
			return nil, &contentInputError{message: "an assistant message must not contain an image"}
		}
		content, err := withChatPictures(content)
		if err != nil {
			return nil, err
		}
		out = append(out, qtypes.AnthropicMessage{Role: message.Role, Content: content})
	}
	return toolPicturesLast(out), nil
}

// withChatPictures is content with Anthropic's image blocks, also those in tool
// results, in the form of Chat Completions.
func withChatPictures(content any) (any, error) {
	blocks, ok := content.([]any)
	if !ok {
		return content, nil
	}
	out := make([]any, len(blocks))
	for i, item := range blocks {
		out[i] = item
		block, _ := item.(map[string]any)
		switch stringValue(block["type"]) {
		case "image":
			address, err := claudePictureURL(block["source"])
			if err != nil {
				return nil, err
			}
			out[i] = map[string]any{"type": "image_url", "image_url": map[string]any{"url": address}}
		case "tool_result":
			inside, err := withChatPictures(block["content"])
			if err != nil {
				return nil, err
			}
			result := maps.Clone(block)
			result["content"] = inside
			out[i] = result
		}
	}
	return out, nil
}

// claudePictureURL is the URL that the other formats name a picture by, from the
// source of an image block: its own data or its address. No other provider can
// read a file of Anthropic's Files API. An enclave that has no network of its
// own reads no address either: it would have to tell the router of it.
func claudePictureURL(source any) (string, error) {
	m, _ := source.(map[string]any)
	switch stringValue(m["type"]) {
	case "base64":
		if data := stringValue(m["data"]); strings.TrimSpace(data) != "" {
			return "data:" + stringValue(m["media_type"]) + ";base64," + data, nil
		}
	case "url":
		address := strings.TrimSpace(stringValue(m["url"]))
		if address != "" && !fetchesClaudePictures && !strings.HasPrefix(address, "data:") {
			return "", &contentInputError{message: "image source must be base64 data here; this gateway fetches no image by its url"}
		}
		if address != "" {
			return address, nil
		}
	}
	return "", &contentInputError{message: "image source must be base64 data or a url"}
}

// toolPicturesLast moves the pictures of tool results into a user message
// behind them, because a tool message holds text alone. It comes after the last
// result of their turn, also when each result is a message of its own: nothing
// may stand between the answers to parallel calls. A result says by number
// which pictures are its own. It doesn't name its call's ID, which can hold
// another provider's signature.
func toolPicturesLast(messages []qtypes.AnthropicMessage) []qtypes.AnthropicMessage {
	out := make([]qtypes.AnthropicMessage, 0, len(messages))
	var behind []any
	flush := func() {
		if len(behind) > 0 {
			out = append(out, qtypes.AnthropicMessage{Role: "user", Content: behind})
			behind = nil
		}
	}
	number := 0
	for _, message := range messages {
		blocks, _ := anthropicContentBlocks(message.Content)
		var results, rest []any
		pictures := len(behind) > 0
		for _, block := range blocks {
			kind := stringValue(block["type"])
			if kind != "tool_result" {
				// The note that stands for a picture goes where the picture would.
				if picture := qtypes.IsClaudePicture(kind) || block["text"] == qtypes.RemovedImage; picture || kind == "text" {
					pictures = pictures || picture
					rest = append(rest, block)
				}
				continue
			}
			inside, _ := anthropicContentBlocks(block["content"])
			var text strings.Builder
			text.WriteString(anthropicToolResultText(block["content"]))
			for _, part := range inside {
				if !qtypes.IsClaudePicture(stringValue(part["type"])) {
					continue
				}
				number++
				pictures = true
				if text.Len() > 0 {
					text.WriteString("\n")
				}
				fmt.Fprintf(&text, "Image %d is in the next user message.", number)
				rest = append(rest, map[string]any{"type": "text", "text": fmt.Sprintf("Image %d:", number)}, part)
			}
			result := maps.Clone(block)
			result["content"] = text.String()
			results = append(results, result)
		}
		if len(results) == 0 {
			flush()
		}
		if len(results) == 0 || !pictures {
			out = append(out, message)
			continue
		}
		out = append(out, qtypes.AnthropicMessage{Role: message.Role, Content: results})
		behind = append(behind, rest...)
	}
	flush()
	return out
}
