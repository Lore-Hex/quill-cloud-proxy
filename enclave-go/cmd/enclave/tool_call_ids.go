package main

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/toolcallid"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Routes that hide what serves them (private-proxy models and custom models)
// must not hand the client the provider's tool-call IDs: toolu_bdrk_...,
// toolu_vrtx_..., call_..., or a nine-character Mistral ID each name a
// provider. With a keyring configured and wrapping on, such a reply carries
// gateway IDs instead (see internal/toolcallid), and every request, on any
// route, has the provider IDs restored before anything reads its history.
//
// Rollout is two-phase, because a conversation can move between replicas and
// clouds: first every replica gets the keyring (unwrapping only, which changes
// nothing while no wrapped ID exists), then QUILL_TOOL_CALL_ID_WRAP=on turns
// wrapping on. Without a keyring, both halves are off and replies are unchanged.
type toolCallIDSettings struct {
	keys *toolcallid.Keyring
	wrap bool
}

var toolCallIDs atomic.Pointer[toolCallIDSettings]

// configureToolCallIDs installs the keyring from bootstrap. A malformed
// keyring turns the feature off rather than failing the boot; the log names
// why, never the key.
func configureToolCallIDs(spec, wrapFlag string) {
	wrap := strings.TrimSpace(wrapFlag) == "on"
	spec = strings.TrimSpace(spec)
	if spec == "" {
		toolCallIDs.Store(nil)
		if wrap {
			fmt.Fprintln(os.Stderr, "enclave.tool_call_ids_off reason=no_keyring")
		}
		return
	}
	keys, err := toolcallid.ParseKeyring(spec)
	if err != nil {
		toolCallIDs.Store(nil)
		fmt.Fprintf(os.Stderr, "enclave.tool_call_ids_off reason=invalid_keyring err=%q\n", err.Error())
		return
	}
	toolCallIDs.Store(&toolCallIDSettings{keys: keys, wrap: wrap})
	fmt.Fprintf(os.Stderr, "enclave.tool_call_ids_on unwrap=true wrap=%t\n", wrap)
}

// hidesToolCallIDs reports routes whose replies must not show the provider's
// tool-call IDs: private-proxy models (HidePublicMetadata) and custom models.
func hidesToolCallIDs(authorization *trustedrouter.Authorization) bool {
	return authorization != nil && (authorization.HidePublicMetadata || authorization.CustomModel != nil)
}

// toolCallIDWrapper returns the rewrite for a reply's tool-call IDs, or nil
// when this reply shows them as the provider sent them.
func toolCallIDWrapper(authorization *trustedrouter.Authorization) func(prefix, id string) string {
	settings := toolCallIDs.Load()
	if settings == nil || !settings.wrap || !hidesToolCallIDs(authorization) {
		return nil
	}
	return settings.keys.Wrap
}

// wrapToolCalls returns a copy of calls with both IDs replaced, for a JSON
// writer. idPrefix is the shape of the field the writer prints as the ID
// (toolu_ for Messages, call_ for chat, fc_ for a Responses item), and the
// call ID always takes call_. Writers fall back from one ID to the other, so
// a call missing either gets both. The caller's slice, which settlement may
// still read, is unchanged.
func wrapToolCalls(calls []types.ToolCall, wrap func(prefix, id string) string, idPrefix string) []types.ToolCall {
	if wrap == nil || len(calls) == 0 {
		return calls
	}
	out := append([]types.ToolCall(nil), calls...)
	for i := range out {
		id, callID := out[i].ID, out[i].CallID
		if id == "" {
			id = callID
		}
		if callID == "" {
			callID = id
		}
		if id != "" {
			out[i].ID = wrap(idPrefix, id)
			out[i].CallID = wrap(toolcallid.CallPrefix, callID)
		}
	}
	return out
}

// unwrapChatToolCallIDs restores provider IDs in a chat or Responses request
// (assistant tool_calls ids, role=tool tool_call_ids and the native custom-tool
// ID sets) before authorization, estimates or dispatch read it. It replaces
// req.Messages instead of editing it, so the client's copy, which content
// broadcast reports, keeps the IDs the client sent.
func unwrapChatToolCallIDs(req *types.OpenAIChatRequest) {
	settings := toolCallIDs.Load()
	if settings == nil || req == nil {
		return
	}
	keys := settings.keys
	var messages []types.OpenAIChatMessage
	for i := range req.Messages {
		message := req.Messages[i]
		changed := false
		if id, ok := keys.Unwrap(message.ToolCallID); ok {
			message.ToolCallID, changed = id, true
		}
		var calls []types.OpenAIToolCall
		for j := range message.ToolCalls {
			if id, ok := keys.Unwrap(message.ToolCalls[j].ID); ok {
				if calls == nil {
					calls = append([]types.OpenAIToolCall(nil), message.ToolCalls...)
				}
				calls[j].ID = id
			}
		}
		if calls != nil {
			message.ToolCalls, changed = calls, true
		}
		if !changed {
			continue
		}
		if messages == nil {
			messages = append([]types.OpenAIChatMessage(nil), req.Messages...)
		}
		messages[i] = message
	}
	if messages != nil {
		req.Messages = messages
	}
	if req.Response != nil && req.Response.NativeCustom != nil {
		custom := *req.Response.NativeCustom
		custom.CallIDs = unwrapIDSet(keys, custom.CallIDs)
		custom.OutputIDs = unwrapIDSet(keys, custom.OutputIDs)
		req.Response.NativeCustom = &custom
	}
}

func unwrapIDSet(keys *toolcallid.Keyring, ids map[string]bool) map[string]bool {
	if ids == nil {
		return nil
	}
	out := make(map[string]bool, len(ids))
	for id, present := range ids {
		upstream, _ := keys.Unwrap(id)
		out[upstream] = present
	}
	return out
}

// unwrapMessagesToolCallIDs restores provider IDs in a native Messages history
// (tool_use ids and tool_result tool_use_ids). It returns a new slice and
// copies every message and block it changes; the input is unchanged.
func unwrapMessagesToolCallIDs(messages []types.AnthropicMessage) []types.AnthropicMessage {
	settings := toolCallIDs.Load()
	if settings == nil {
		return messages
	}
	keys := settings.keys
	var out []types.AnthropicMessage
	for i, message := range messages {
		blocks, ok := message.Content.([]any)
		if !ok {
			continue
		}
		var restored []any
		for j, raw := range blocks {
			block, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			field := ""
			switch block["type"] {
			case "tool_use":
				field = "id"
			case "tool_result":
				field = "tool_use_id"
			default:
				continue
			}
			value, _ := block[field].(string)
			upstream, wrapped := keys.Unwrap(value)
			if !wrapped {
				continue
			}
			if restored == nil {
				restored = append([]any(nil), blocks...)
			}
			copied := make(map[string]any, len(block))
			for key, v := range block {
				copied[key] = v
			}
			copied[field] = upstream
			restored[j] = copied
		}
		if restored == nil {
			continue
		}
		if out == nil {
			out = append([]types.AnthropicMessage(nil), messages...)
		}
		out[i] = types.AnthropicMessage{Role: message.Role, Content: restored}
	}
	if out == nil {
		return messages
	}
	return out
}
