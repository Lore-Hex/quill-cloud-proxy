package llm

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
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

// withChatPictures is content with every picture, also those in tool results, in
// the form of Chat Completions.
func withChatPictures(content any) (any, error) {
	blocks, ok := content.([]any)
	if !ok {
		return content, nil
	}
	out := make([]any, len(blocks))
	for i, item := range blocks {
		out[i] = item
		block, _ := item.(map[string]any)
		var err error
		switch kind := stringValue(block["type"]); {
		case qtypes.IsClaudePicture(kind):
			out[i], err = chatPicture(block)
		case kind == "tool_result" && qtypes.ClaudeImageCount([]any{block}) > 0:
			result := maps.Clone(block)
			result["content"], err = resultWithChatPictures(block["content"])
			out[i] = result
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// resultWithChatPictures is withChatPictures of a tool result that has some. A
// picture is taken from no other place there than among its blocks.
func resultWithChatPictures(content any) (any, error) {
	blocks, _ := content.([]any)
	for _, item := range blocks {
		if block, ok := item.(map[string]any); !ok || stringValue(block["type"]) == "tool_result" {
			return nil, &contentInputError{message: "a tool result with an image must hold content blocks alone, and no other tool result"}
		}
	}
	return withChatPictures(content)
}

// chatPicture is a picture's block in the form of Chat Completions. One that has
// that form stays as it is.
func chatPicture(block map[string]any) (map[string]any, error) {
	if strings.TrimSpace(stringValue(block["type"])) != "image" {
		address, _ := imageURLAndDetail(block)
		return block, checkPictureURL(address)
	}
	address := claudePictureURL(block["source"])
	return map[string]any{"type": "image_url", "image_url": map[string]any{"url": address}}, checkPictureURL(address)
}

// claudePictureURL is the URL that the other formats name a picture by, from the
// source of an image block: its own data or its address. No other provider can
// read a file of Anthropic's Files API.
func claudePictureURL(source any) string {
	m, _ := source.(map[string]any)
	switch stringValue(m["type"]) {
	case "base64":
		if data := stringValue(m["data"]); strings.TrimSpace(data) != "" {
			return "data:" + stringValue(m["media_type"]) + ";base64," + data
		}
	case "url":
		return stringValue(m["url"])
	}
	return ""
}

// checkPictureURL refuses what loadImageBytes would, as far as that can be told
// without the picture, so that none is fetched for a request that is refused.
// It also refuses every address where the enclave has no network of its own,
// which would have to tell the router of it.
func checkPictureURL(address string) error {
	address = strings.TrimSpace(address)
	if address == "" {
		return &contentInputError{message: "image source must be base64 data or a url"}
	}
	if strings.HasPrefix(address, "data:") {
		mediaType, _, err := imageBytesFromDataURL(address)
		if err != nil {
			return markImageInputError(err)
		}
		switch contentTypeMedia(mediaType) {
		case "image/jpeg", "image/jpg", "image/png", "image/gif", "image/webp":
			return nil
		}
		return markImageInputError(errors.New("llm/image: unsupported image media type"))
	}
	if !fetchesClaudePictures {
		return &contentInputError{message: "image source must be base64 data here; this gateway fetches no image by its url"}
	}
	if u, err := url.Parse(address); err != nil || u.Scheme != "https" && u.Scheme != "http" {
		return markImageInputError(errors.New("llm/image: unsupported image URL"))
	}
	return nil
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
				// A note that stands for a picture holds the rest back as that would.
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
					pictures = pictures || part["text"] == qtypes.RemovedImage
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
