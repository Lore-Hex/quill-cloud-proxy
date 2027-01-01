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
		if qtypes.ClaudeImageCount(content) > 0 {
			if message.Role == "assistant" {
				return nil, &contentInputError{message: "an assistant message must not contain an image"}
			}
			if blocks, _ := anthropicContentBlocks(content); slices.ContainsFunc(blocks, func(block map[string]any) bool {
				return stringValue(block["type"]) == "tool_use"
			}) { // read as a message of tools, which would lose the picture
				return nil, &contentInputError{message: "a user message with an image must not contain a tool call"}
			}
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
// picture is taken from no other place there than among its blocks, and asks for no
// detail: not every provider reads that, and the estimate is made before one is
// chosen.
func resultWithChatPictures(content any) (any, error) {
	if blocks, _ := content.([]any); !qtypes.HoldsBlocksAlone(blocks) {
		return nil, &contentInputError{message: "a tool result with an image must hold content blocks alone, and no other tool result"}
	}
	content, err := withChatPictures(content)
	blocks, _ := content.([]any)
	for i, item := range blocks { // which are withChatPictures' own
		if block, _ := item.(map[string]any); qtypes.IsClaudePicture(stringValue(block["type"])) {
			address, _ := imageURLAndDetail(block)
			plain := maps.Clone(block)
			plain["image_url"] = map[string]any{"url": address}
			delete(plain, "detail")
			blocks[i] = plain
		}
	}
	return content, err
}

// chatPicture is a picture's block in the form of Chat Completions. One that has
// that form stays as it is.
func chatPicture(block map[string]any) (map[string]any, error) {
	if stringValue(block["type"]) != "image" {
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

// rehearsalKey holds what loadImageBytes sets once it was asked for a picture that
// has to be fetched, and gave one that stands for it.
type rehearsalKey struct{}

// fetchedLast runs prepare, which makes all of what a provider is sent, and lets
// it fetch the pictures of a /v1/messages request only when it is known to refuse
// nothing about the rest: an address may be good for one use, and its host learns
// of it. If no picture has to be fetched, prepare runs once.
//
// Such a request alone may hold a GIF, as an agent's history does, unless its
// model draws: it would draw from a first frame as if that were the whole.
func fetchedLast(ctx context.Context, body *qtypes.AnthropicMessagesRequest, modelID string, prepare func(context.Context) error) error {
	if body == nil || !body.NativeContent {
		return prepare(ctx)
	}
	ctx = context.WithValue(ctx, gifKey{}, !vertexGeminiImageModel(modelID))
	met := false
	if err := prepare(context.WithValue(ctx, rehearsalKey{}, &met)); err != nil || !met {
		return err
	}
	return prepare(ctx)
}

// gifKey holds whether a picture may be a GIF.
type gifKey struct{}

func takesGIFs(ctx context.Context) bool {
	gifs, _ := ctx.Value(gifKey{}).(bool)
	return gifs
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

// hasPicture reports whether a message has a picture, or a note where one was,
// which holds the rest of its turn back as the picture would.
func hasPicture(content any) bool {
	blocks, _ := anthropicContentBlocks(content)
	return slices.ContainsFunc(blocks, func(block map[string]any) bool {
		kind := stringValue(block["type"])
		return qtypes.IsClaudePicture(kind) || block["text"] == qtypes.RemovedImage || kind == "tool_result" && hasPicture(block["content"])
	})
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
		if len(behind) == 0 && !hasPicture(message.Content) {
			out = append(out, message)
			continue
		}
		blocks, _ := anthropicContentBlocks(message.Content)
		var results, rest []any
		for _, block := range blocks {
			kind := stringValue(block["type"])
			if kind != "tool_result" {
				blank := strings.TrimSpace(stringValue(block["text"])) == ""
				if qtypes.IsClaudePicture(kind) || kind == "text" && !blank {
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
			out = append(out, message)
			continue
		}
		out = append(out, qtypes.AnthropicMessage{Role: message.Role, Content: results})
		behind = append(behind, rest...)
	}
	flush()
	return out
}
