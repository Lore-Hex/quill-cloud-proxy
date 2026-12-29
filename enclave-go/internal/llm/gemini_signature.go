package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Gemini 3 signs the first function call of a response, and answers 400 to a
// later request whose history lacks a signature. OpenAI and Anthropic clients
// have no field that is sure to come back, so the signature travels inside the
// tool call ID, after a marker naming the Google host that issued it: Vertex and
// AI Studio do not promise to accept each other's. ":" is not a base64
// character, so neither marker can occur in a signature.
const (
	geminiSignatureDelimiter       = "::gts::"
	geminiStudioSignatureDelimiter = "::gas::"
)

// geminiSkipSignature is the value Google documents for a function call that
// has no signature, such as one that another model made. It replaced
// base64("skip"): Gemini 3.1 still takes any base64, but 3.5 Flash-Lite, 3.7
// Flash and 3.8 Flash answer 400 "Invalid thought signature" to anything that is
// neither a real signature nor this (checked live 2026-12-29).
const geminiSkipSignature = "skip_thought_signature_validator"

func geminiSplitToolID(id string) (cleanID string, signature string) {
	cleanID, signature, _ = splitSignedToolID(id)
	return cleanID, signature
}

// splitSignedToolID returns the ID without its marker and signature. Only one of
// the two signatures can be set: the one for the host that issued it.
func splitSignedToolID(id string) (cleanID, vertex, studio string) {
	if clean, signature, ok := strings.Cut(id, geminiSignatureDelimiter); ok {
		return clean, signature, ""
	}
	if clean, signature, ok := strings.Cut(id, geminiStudioSignatureDelimiter); ok {
		return clean, "", signature
	}
	return id, "", ""
}

// geminiCallSignature is the signature to send with the call at position in its
// message. Google signs only the first of several parallel calls and checks only
// that one, so a later call without a signature goes back without one.
func geminiCallSignature(signature string, position int) string {
	if signature == "" && position == 0 {
		return geminiSkipSignature
	}
	return signature
}

// plainToolID replaces an ID that carries a signature with a short one. The
// others stay as they are. A hash of the whole ID keeps a call and its result
// paired, and two turns apart even though Vertex calls are numbered from 1 in
// every response.
func plainToolID(id string) string {
	if !strings.Contains(id, geminiSignatureDelimiter) && !strings.Contains(id, geminiStudioSignatureDelimiter) {
		return id
	}
	return "call_" + shortToolHash(id, 12)
}

func shortToolHash(value string, size int) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:size])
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
	for i := range out {
		out[i].ToolCallID = studioToolID(out[i].ToolCallID)
		if len(out[i].ToolCalls) == 0 {
			continue
		}
		calls := make([]map[string]any, len(out[i].ToolCalls))
		for j, call := range out[i].ToolCalls {
			id := stringValue(call["id"])
			_, _, signature := splitSignedToolID(id)
			if geminiRequiresSignature(modelID) {
				signature = geminiCallSignature(signature, j)
			}
			calls[j] = maps.Clone(call)
			calls[j]["id"] = studioToolID(id)
			if signature != "" {
				calls[j]["extra_content"] = map[string]any{"google": map[string]any{"thought_signature": signature}}
			}
		}
		out[i].ToolCalls = calls
	}
	return out
}

// studioToolID gives AI Studio its own IDs back, and a short one for any other
// signed ID.
func studioToolID(id string) string {
	if clean, _, signature := splitSignedToolID(id); signature != "" {
		return clean
	}
	return plainToolID(id)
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

func (s *studioToolIndexes) resolve(index int, id, name string) int {
	if id != "" {
		if at := slices.Index(s.ids, id); at >= 0 {
			return at
		}
	} else if at, ok := s.latest[index]; ok && name == "" {
		return at // More of a call that has started.
	}
	if s.latest == nil {
		s.latest = map[int]int{}
	}
	s.latest[index] = len(s.ids)
	s.ids = append(s.ids, id)
	return s.latest[index]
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
