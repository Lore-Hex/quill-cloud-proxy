package llm

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// claudeHistory is the history of a /v1/messages request for a provider of
// another format: without what only Claude reads, and with every picture where
// that format has a place for it. The messages passed in are not changed.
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
	if blocks, _ := content.([]any); !qtypes.HoldsBlocksAlone(blocks) {
		return nil, &contentInputError{message: "a tool result with an image must hold content blocks alone, and no other tool result"}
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

// checkPictureURL refuses a picture that is not there, and every address where the
// enclave has no network of its own, which would have to tell the router of it.
// All else about a picture is seen when it is read.
func checkPictureURL(address string) error {
	switch address = strings.TrimSpace(address); {
	case address == "":
		return &contentInputError{message: "image source must be base64 data or a url"}
	case !fetchesClaudePictures && !strings.HasPrefix(address, "data:"):
		return &contentInputError{message: "image source must be base64 data here; this gateway fetches no image by its url"}
	}
	return nil
}

type rehearsalKey struct{}

// rehearse converts a history once without fetching anything, if some picture in
// it would be fetched, so that none is for a request that is refused: an address
// may be good for one use, and its host learns of it. history is claudeHistory's.
func rehearse(ctx context.Context, history []qtypes.AnthropicMessage, convert func(context.Context) error) error {
	if rehearsing(ctx) || !slices.ContainsFunc(history, namesAddress) {
		return nil
	}
	return convert(context.WithValue(ctx, rehearsalKey{}, true))
}

func rehearsing(ctx context.Context) bool { return ctx.Value(rehearsalKey{}) != nil }

func namesAddress(message qtypes.AnthropicMessage) bool {
	blocks, _ := anthropicContentBlocks(message.Content)
	return slices.ContainsFunc(blocks, func(block map[string]any) bool {
		address, _ := imageURLAndDetail(block)
		return qtypes.IsClaudePicture(stringValue(block["type"])) && !strings.HasPrefix(strings.TrimSpace(address), "data:")
	})
}

// onePixel is a PNG that stands for a picture which is not fetched yet.
const onePixel = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="

// rehearsedImage is what stands for the picture at u, unless it is plain that no
// picture can be fetched from there.
func rehearsedImage(u *url.URL) (string, []byte, error) {
	ip, err := netip.ParseAddr(u.Hostname())
	_, badPort := strconv.ParseUint(cmp.Or(u.Port(), "443"), 10, 16)
	if u.Hostname() == "" || badPort != nil || err == nil && !allowedPublicIP(ip) {
		return "", nil, markImageInputError(errors.New("llm/image: no public host in the image URL"))
	}
	return imageBytesFromDataURL("data:image/png;base64," + onePixel)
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
