package main

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
)

// These are inert declarations and conversation history, not a request
// to run a tool. Keep the three API dialects separate from hosted tools.
var pqFunctionName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func pqName(v any) bool {
	s, ok := v.(string)
	return ok && pqFunctionName.MatchString(s) && s != adapter.TrustedRouterWebSearchFunction
}

func pqKeys(m map[string]any, allowed ...string) bool {
	for k := range m {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return m != nil
}

func pqText(v any) bool             { _, ok := v.(string); return ok }
func pqID(v any) bool               { s, ok := v.(string); return ok && s != "" }
func pqObject(v any) map[string]any { m, _ := v.(map[string]any); return m }

// Reference resolution must not turn an otherwise inert declaration into a
// request to fetch a schema. Local fragment references need no network I/O.
func pqInlineSchema(v any, depth int) bool {
	if depth > 64 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			switch k {
			case "$ref", "$dynamicRef", "$recursiveRef", "$id", "$schema":
				ref, ok := child.(string)
				if !ok || !strings.HasPrefix(ref, "#") {
					return false
				}
			}
			if !pqInlineSchema(child, depth+1) {
				return false
			}
		}
	case []any:
		for _, item := range x {
			if !pqInlineSchema(item, depth+1) {
				return false
			}
		}
	}
	return true
}

func pqClientTools(path string, tools []map[string]any, choice any) bool {
	names := make(map[string]bool, len(tools))
	for _, t := range tools {
		fn, schema := t, "parameters"
		switch path {
		case "/v1/messages":
			if !pqKeys(t, "name", "description", "input_schema", "type", "strict") || (t["type"] != nil && t["type"] != "custom") {
				return false
			}
			schema = "input_schema"
		case "/v1/responses":
			if !pqKeys(t, "type", "name", "description", "parameters", "strict") || t["type"] != "function" {
				return false
			}
		default:
			fn = pqObject(t["function"])
			if !pqKeys(t, "type", "function") || t["type"] != "function" || !pqKeys(fn, "name", "description", "parameters", "strict") {
				return false
			}
		}
		if !pqName(fn["name"]) {
			return false
		}
		name := fn["name"].(string)
		if names[name] {
			return false
		}
		names[name] = true
		if v, exists := fn["description"]; exists && !pqText(v) {
			return false
		}
		if v, exists := fn["strict"]; exists {
			if _, ok := v.(bool); !ok {
				return false
			}
		}
		if v, exists := fn[schema]; exists || path == "/v1/messages" {
			if pqObject(v) == nil || !pqInlineSchema(v, 0) {
				return false
			}
		}
	}
	if choice == nil {
		return true
	}
	if s, ok := choice.(string); ok {
		return path != "/v1/messages" && (s == "none" || s == "auto" || s == "required")
	}
	m := pqObject(choice)
	declared := func(v any) bool { s, ok := v.(string); return ok && names[s] }
	switch path {
	case "/v1/messages":
		switch m["type"] {
		case "auto", "none", "any":
			return pqKeys(m, "type")
		case "tool":
			return pqKeys(m, "type", "name") && declared(m["name"])
		}
	case "/v1/responses":
		return pqKeys(m, "type", "name") && m["type"] == "function" && declared(m["name"])
	default:
		fn := pqObject(m["function"])
		return pqKeys(m, "type", "function") && m["type"] == "function" && pqKeys(fn, "name") && declared(fn["name"])
	}
	return false
}

func pqClientMessage(path string, m map[string]any) bool {
	role, _ := m["role"].(string)
	content := m["content"]
	if path == "/v1/messages" {
		if !pqKeys(m, "role", "content") {
			return false
		}
		if pqText(content) {
			return role == "user" || role == "assistant" || role == "system" || role == "developer"
		}
		blocks, ok := content.([]any)
		if !ok || len(blocks) == 0 {
			return false
		}
		for _, b := range blocks {
			v := pqObject(b)
			switch v["type"] {
			case "text":
				if (role != "user" && role != "assistant") || !pqKeys(v, "type", "text") || !pqText(v["text"]) {
					return false
				}
			case "tool_use":
				if role != "assistant" || !pqKeys(v, "type", "id", "name", "input") || !pqID(v["id"]) || !pqName(v["name"]) || pqObject(v["input"]) == nil {
					return false
				}
			case "tool_result":
				if role != "user" || !pqKeys(v, "type", "tool_use_id", "content", "is_error") || !pqID(v["tool_use_id"]) || !pqText(v["content"]) {
					return false
				}
				if e, exists := v["is_error"]; exists {
					if _, ok := e.(bool); !ok {
						return false
					}
				}
			default:
				return false
			}
		}
		return true
	}
	if role == "tool" {
		return pqKeys(m, "role", "content", "tool_call_id") && pqID(m["tool_call_id"]) && pqText(content)
	}
	if calls, exists := m["tool_calls"]; exists {
		list, ok := calls.([]any)
		if role != "assistant" || !pqKeys(m, "role", "content", "tool_calls") || (content != nil && !pqText(content)) || !ok || len(list) == 0 {
			return false
		}
		for _, v := range list {
			call := pqObject(v)
			fn := pqObject(call["function"])
			if !pqKeys(call, "type", "id", "function") || call["type"] != "function" || !pqID(call["id"]) || !pqKeys(fn, "name", "arguments") || !pqName(fn["name"]) || !pqText(fn["arguments"]) {
				return false
			}
		}
		return true
	}
	return pqKeys(m, "role", "content") && pqText(content) && (role == "system" || role == "user" || role == "assistant" || role == "developer")
}

func pqResponsesInput(v any) bool {
	if pqText(v) {
		return true
	}
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return false
	}
	for _, item := range list {
		m := pqObject(item)
		switch m["type"] {
		case "function_call":
			if !pqKeys(m, "type", "id", "status", "name", "call_id", "arguments") || !pqName(m["name"]) || !pqID(m["call_id"]) || !pqText(m["arguments"]) {
				return false
			}
			if id, ok := m["id"]; ok && !pqID(id) {
				return false
			}
			if status, ok := m["status"]; ok && status != "completed" {
				return false
			}
		case "function_call_output":
			if !pqKeys(m, "type", "call_id", "output") || !pqID(m["call_id"]) || !pqText(m["output"]) {
				return false
			}
		case nil, "message":
			if !pqKeys(m, "type", "role", "content") || !pqText(m["content"]) {
				return false
			}
			switch m["role"] {
			case "system", "user", "assistant", "developer":
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}
