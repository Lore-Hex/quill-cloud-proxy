package llm

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	geminiSignatureDelimiter       = qtypes.VertexSignatureMarker
	geminiStudioSignatureDelimiter = qtypes.AIStudioSignatureMarker
)

// geminiSkipSignature is the value Google documents for a function call that
// has no signature, such as one that another model made. It replaced
// base64("skip"): Gemini 3.1 still takes any base64, but 3.5 Flash-Lite, 3.7
// Flash and 3.8 Flash answer 400 "Invalid thought signature" to anything that is
// neither a real signature nor this (checked live 2026-12-29).
const geminiSkipSignature = "skip_thought_signature_validator"

// geminiCallSignature is the signature to send, to the host that delimiter names,
// with the call at position in its message. Google signs only the first of several
// parallel calls and checks only that one, so a later call without a signature
// goes back without one.
func geminiCallSignature(id, delimiter string, position int) string {
	_, signature, _ := strings.Cut(id, delimiter)
	if signature == "" && position == 0 {
		return geminiSkipSignature
	}
	return signature
}

func plainToolID(id string) string { return qtypes.PlainToolID(id) }

func shortToolHash(value string, size int) string { return qtypes.ShortToolHash(value, size) }

// geminiUnsignedCallID names a call that came without an ID or a signature, such
// as the second of two parallel calls and all of Gemini 2.5's. turn is anything
// that only this response has. Without it these calls would have the same ID in
// every turn, and Anthropic refuses a conversation that repeats an ID.
func geminiUnsignedCallID(index int, turn string) string {
	if turn == "" {
		return fmt.Sprintf("call_%d", index)
	}
	return fmt.Sprintf("call_%d_%s", index, shortToolHash(turn, 4))
}

// readsGeminiToolIDs reports whether the route reads signatures out of tool call
// IDs. Vertex also hosts Claude, which does not.
func readsGeminiToolIDs(provider string, req *qtypes.OpenAIChatRequest, upstreamModel string) bool {
	switch provider {
	case "gemini", "google-ai-studio":
		return true
	case "google-vertex":
		return req != nil && !strings.HasPrefix(directModelID(provider, req.Model, upstreamModel), "claude-")
	}
	return false
}

// forRoute returns the request with tool call IDs that the route can read. Every
// dispatcher that picks a provider calls it.
func forRoute(
	req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, option InvokeOptions,
) (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	if readsGeminiToolIDs(normalizeDirectProvider(option.Provider), req, option.UpstreamModel) {
		return req, body
	}
	return withPlainToolIDs(req, body)
}

// withPlainToolIDs prepares a conversation that Gemini took part in for another
// model. OpenAI refuses tool call IDs over 64 characters, and Anthropic refuses
// characters such as ":". The caller's request is never changed.
func withPlainToolIDs(
	req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest,
) (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	if req != nil {
		messages, changed := plainChatToolIDs(req.Messages)
		response, responseChanged := plainCustomToolIDs(req.Response)
		if changed || responseChanged {
			clone := *req
			clone.Messages, clone.Response = messages, response
			req = &clone
		}
	}
	if body != nil {
		if messages, changed := plainBlockToolIDs(body.Messages); changed {
			clone := *body
			clone.Messages = messages
			body = &clone
		}
	}
	return req, body
}

// PlainChatToolIDs returns the conversation as models other than Gemini get it,
// for code that measures it or sends it on itself.
func PlainChatToolIDs(messages []qtypes.OpenAIChatMessage) []qtypes.OpenAIChatMessage {
	plain, _ := plainChatToolIDs(messages)
	return plain
}

func plainChatToolIDs(messages []qtypes.OpenAIChatMessage) ([]qtypes.OpenAIChatMessage, bool) {
	changed := false
	edit := func(i int) *qtypes.OpenAIChatMessage {
		if !changed {
			messages, changed = slices.Clone(messages), true
		}
		return &messages[i]
	}
	for i := range messages {
		if id := plainToolID(messages[i].ToolCallID); id != messages[i].ToolCallID {
			edit(i).ToolCallID = id
		}
		copied := false
		for j, call := range messages[i].ToolCalls {
			id := plainToolID(call.ID)
			if id == call.ID {
				continue
			}
			message := edit(i)
			if !copied {
				message.ToolCalls, copied = slices.Clone(message.ToolCalls), true
			}
			message.ToolCalls[j].ID = id
		}
		// A Messages request keeps its tool blocks in the content.
		if content, contentChanged := plainContentToolIDs(messages[i].Content); contentChanged {
			edit(i).Content = content
		}
	}
	return messages, changed
}

func plainBlockToolIDs(messages []qtypes.AnthropicMessage) ([]qtypes.AnthropicMessage, bool) {
	changed := false
	for i := range messages {
		content, contentChanged := plainContentToolIDs(messages[i].Content)
		if !contentChanged {
			continue
		}
		if !changed {
			messages, changed = slices.Clone(messages), true
		}
		messages[i].Content = content
	}
	return messages, changed
}

func plainContentToolIDs(content any) (any, bool) {
	changed := false
	switch blocks := content.(type) {
	case []map[string]any:
		for i, block := range blocks {
			if plain, ok := plainBlockToolID(block); ok {
				if !changed {
					blocks, changed = slices.Clone(blocks), true
				}
				blocks[i] = plain
			}
		}
		return blocks, changed
	case []any:
		for i, item := range blocks {
			block, _ := item.(map[string]any)
			if plain, ok := plainBlockToolID(block); ok {
				if !changed {
					blocks, changed = slices.Clone(blocks), true
				}
				blocks[i] = plain
			}
		}
		return blocks, changed
	}
	return content, false
}

func plainBlockToolID(block map[string]any) (map[string]any, bool) {
	var field string
	switch block["type"] {
	case "tool_use":
		field = "id"
	case "tool_result":
		field = "tool_use_id"
	default:
		return nil, false
	}
	id, _ := block[field].(string)
	plain := plainToolID(id)
	if plain == id {
		return nil, false
	}
	block = maps.Clone(block)
	block[field] = plain
	return block, true
}

// plainCustomToolIDs keeps the lists that tell a custom tool's calls and results
// from a function's in step with the messages.
func plainCustomToolIDs(meta *qtypes.ResponseRequestMeta) (*qtypes.ResponseRequestMeta, bool) {
	if meta == nil || meta.NativeCustom == nil {
		return meta, false
	}
	calls, callsChanged := plainToolIDSet(meta.NativeCustom.CallIDs)
	outputs, outputsChanged := plainToolIDSet(meta.NativeCustom.OutputIDs)
	if !callsChanged && !outputsChanged {
		return meta, false
	}
	clone, custom := *meta, *meta.NativeCustom
	custom.CallIDs, custom.OutputIDs = calls, outputs
	clone.NativeCustom = &custom
	return &clone, true
}

func plainToolIDSet(ids map[string]bool) (map[string]bool, bool) {
	changed := false
	plain := make(map[string]bool, len(ids))
	for id, set := range ids {
		short := plainToolID(id)
		changed = changed || short != id
		plain[short] = set
	}
	if !changed {
		return ids, false
	}
	return plain, true
}

// studioToolCalls moves signatures from tool call IDs to the field that AI
// Studio's OpenAI-compatible API reads. The messages passed in are not changed.
func studioToolCalls(modelID string, messages []chatMessage) []chatMessage {
	out := slices.Clone(messages)
	ids := studioToolIDs{sent: map[string]string{}, used: map[string]bool{}}
	for i := range out {
		out[i].ToolCallID = ids.plain(out[i].ToolCallID)
		if len(out[i].ToolCalls) == 0 {
			continue
		}
		calls := make([]map[string]any, len(out[i].ToolCalls))
		for j, call := range out[i].ToolCalls {
			id := stringValue(call["id"])
			signature := geminiCallSignature(id, geminiStudioSignatureDelimiter, j)
			if signature == geminiSkipSignature && !geminiRequiresSignature(modelID) {
				signature = ""
			}
			calls[j] = maps.Clone(call)
			calls[j]["id"] = ids.plain(id)
			if signature != "" {
				calls[j]["extra_content"] = map[string]any{"google": map[string]any{"thought_signature": signature}}
			}
		}
		out[i].ToolCalls = calls
	}
	return out
}

// studioToolIDs gives AI Studio its own IDs back, and a short one in place of any
// other signed ID. Two IDs that differ only in their signature stay different.
type studioToolIDs struct {
	sent map[string]string // the client's ID -> the one sent
	used map[string]bool
}

func (s studioToolIDs) plain(id string) string {
	if plain, ok := s.sent[id]; ok || id == "" {
		return plain
	}
	plain, signature, _ := strings.Cut(id, geminiStudioSignatureDelimiter)
	if signature == "" {
		plain = plainToolID(id)
	}
	if s.used[plain] {
		plain = "call_" + shortToolHash(id, 12)
	}
	s.sent[id], s.used[plain] = plain, true
	return plain
}

// geminiRequiresSignature is true for Gemini 3 and later, and for names without
// a version. Older Gemini models and Gemma work without signatures.
func geminiRequiresSignature(modelID string) bool {
	id := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(modelID)), "google/")
	return strings.HasPrefix(id, "gemini-") && !strings.HasPrefix(id, "gemini-1.") && !strings.HasPrefix(id, "gemini-2.")
}

// studioToolIndexes numbers the tool calls of one AI Studio stream. AI Studio
// sends parallel calls one after another, each complete, and all with index 0.
type studioToolIndexes struct {
	ids    []string
	latest map[int]int // AI Studio's index -> ours, for the last call it named
}

// resolve returns our index for a piece of a call. finished is the call that a new
// one with the same index replaces, or -1: nothing more can come for that one.
func (s *studioToolIndexes) resolve(index int, id, name string) (at, finished int) {
	previous, ok := s.latest[index]
	if id != "" {
		if at := slices.Index(s.ids, id); at >= 0 {
			return at, -1
		}
	} else if ok && name == "" {
		return previous, -1 // More of a call that has started.
	}
	if !ok {
		previous = -1
	}
	if s.latest == nil {
		s.latest = map[int]int{}
	}
	s.latest[index] = len(s.ids)
	s.ids = append(s.ids, id)
	return s.latest[index], previous
}

func studioSignature(extraContent json.RawMessage) string {
	var extra struct {
		Google struct {
			ThoughtSignature string `json:"thought_signature"`
		} `json:"google"`
	}
	if len(extraContent) == 0 || json.Unmarshal(extraContent, &extra) != nil {
		return ""
	}
	return extra.Google.ThoughtSignature
}

func vertexGeminiImageModel(modelID string) bool {
	modelID = strings.ToLower(modelID)
	return strings.Contains(modelID, "image") || strings.TrimPrefix(modelID, "google/") == "gemini-nano-banana-3"
}
