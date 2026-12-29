package adapter

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const TrustedRouterWebSearchFunction = "_trustedrouter_web_search"

func RejectUnsupportedResponsesFields(raw map[string]json.RawMessage) error {
	return validateResponsesFields(raw, supportedResponsesCreateFields)
}

func RejectUnsupportedResponsesInputTokenFields(raw map[string]json.RawMessage) error {
	return validateResponsesFields(raw, supportedResponsesInputTokenFields)
}

var supportedResponsesCreateFields = map[string]struct{}{
	"deidentify":             {},
	"background":             {},
	"cache_control":          {},
	"client_metadata":        {},
	"conversation":           {},
	"debug":                  {},
	"frequency_penalty":      {},
	"image_config":           {},
	"include":                {},
	"input":                  {},
	"instructions":           {},
	"max_output_tokens":      {},
	"max_tokens":             {},
	"max_tool_calls":         {},
	"metadata":               {},
	"modalities":             {},
	"model":                  {},
	"models":                 {},
	"n":                      {},
	"parallel_tool_calls":    {},
	"plugins":                {},
	"polyphemus":             {},
	"presence_penalty":       {},
	"previous_response_id":   {},
	"prompt":                 {},
	"prompt_cache_key":       {},
	"prompt_cache_options":   {},
	"prompt_cache_retention": {},
	"provider":               {},
	"reasoning":              {},
	"route":                  {},
	"safety_identifier":      {},
	"service_tier":           {},
	"session_id":             {},
	"store":                  {},
	"stop_server_tools_when": {},
	"stream":                 {},
	"stream_options":         {},
	"temperature":            {},
	"tags":                   {},
	"text":                   {},
	"tool_choice":            {},
	"tools":                  {},
	"top_k":                  {},
	"top_logprobs":           {},
	"top_p":                  {},
	"trace":                  {},
	"truncation":             {},
	"user":                   {},
	"usage":                  {},
}

var unsupportedResponsesCreateFields = map[string]struct{}{
	"cache_control": {}, "debug": {}, "image_config": {}, "route": {},
	"stop_server_tools_when": {},
}

var supportedResponsesInputTokenFields = map[string]struct{}{
	"conversation":           {},
	"input":                  {},
	"instructions":           {},
	"model":                  {},
	"models":                 {},
	"parallel_tool_calls":    {},
	"previous_response_id":   {},
	"prompt":                 {},
	"prompt_cache_key":       {},
	"prompt_cache_retention": {},
	"reasoning":              {},
	"text":                   {},
	"tool_choice":            {},
	"tools":                  {},
	"truncation":             {},
}

func validateResponsesFields(raw map[string]json.RawMessage, allowed map[string]struct{}) error {
	// `polyphemus` is judged by PRESENCE, not presentNonNull: `null` and `{}` must not
	// slip past an endpoint that does not accept it and then decode into options.
	for key := range raw {
		// encoding/json matches keys case-insensitively; a variant would be a second,
		// unvalidated spelling of the same field.
		if key != "polyphemus" && strings.EqualFold(key, "polyphemus") {
			return unknownRequestParameter(key)
		}
	}
	if value, ok := raw["polyphemus"]; ok {
		if _, accepted := allowed["polyphemus"]; !accepted {
			return unknownRequestParameter("polyphemus")
		}
		if err := validatePolyphemusFields(value); err != nil {
			return err
		}
	}
	for key, value := range raw {
		if _, ok := allowed[key]; !ok && presentNonNull(value) {
			return unknownRequestParameter(key)
		}
		if _, unsupported := unsupportedResponsesCreateFields[key]; unsupported && presentNonNull(value) {
			return unsupportedRequestParameter(key)
		}
	}
	for _, field := range []string{"conversation", "previous_response_id", "prompt"} {
		if value, ok := raw[field]; ok && presentNonNull(value) {
			return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: field}
		}
	}
	if boolField(raw, "store") {
		return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "store=true"}
	}
	if boolField(raw, "background") {
		return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "background=true"}
	}
	if err := rejectPromptCacheRetention(raw["prompt_cache_retention"]); err != nil {
		return err
	}
	// Codex sends client_metadata: identifiers for its vendor's own backend.
	// They change nothing here, so only the shape is checked. The request
	// type has no field for it, so no provider, log or report receives it.
	if value, ok := raw["client_metadata"]; ok && !isJSONNull(value) {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(value, &fields); err != nil {
			return &AdapterError{Status: 400, Message: "client_metadata must be an object", Context: "client_metadata"}
		}
	}
	if value, ok := raw["reasoning"]; ok {
		if err := validateReasoningConfig(value); err != nil {
			return err
		}
	}
	if value, ok := raw["plugins"]; ok {
		if err := rejectResponsesWebPlugin(value); err != nil {
			return err
		}
		if err := validateChatPlugins(value); err != nil {
			return err
		}
	}
	if value, ok := raw["provider"]; ok {
		if err := validateProviderRouting(value); err != nil {
			return err
		}
	}
	if value, ok := raw["include"]; ok {
		if err := validateResponsesInclude(value); err != nil {
			return err
		}
	}
	if value, ok := raw["modalities"]; ok {
		if err := validateTextModalities(value); err != nil {
			return err
		}
	}
	if value, ok := raw["input"]; ok {
		if err := validateResponsesInput(value); err != nil {
			return err
		}
	}
	if value, ok := raw["text"]; ok {
		if err := validateTextConfig(value); err != nil {
			return err
		}
	}
	if value, ok := raw["tools"]; ok {
		if err := validateResponsesTools(value); err != nil {
			return err
		}
	}
	if value, ok := raw["max_tool_calls"]; ok && presentNonNull(value) {
		if err := validateResponsesMaxToolCalls(value, raw["tools"]); err != nil {
			return err
		}
	}
	if value, ok := raw["tool_choice"]; ok {
		if err := validateResponsesToolChoice(value); err != nil {
			return err
		}
	}
	if value, ok := raw["top_logprobs"]; ok && presentNonNull(value) {
		return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "top_logprobs"}
	}
	if value, ok := raw["truncation"]; ok {
		if err := validateTruncation(value); err != nil {
			return err
		}
	}
	if value, ok := raw["stream_options"]; ok {
		var options map[string]any
		if err := json.Unmarshal(value, &options); err != nil && presentNonNull(value) {
			return &AdapterError{Status: 400, Message: "stream_options must be an object", Context: "stream_options"}
		}
	}
	_, err := validateLegacyUsage(raw["usage"])
	return err
}

func rejectResponsesWebPlugin(value json.RawMessage) error {
	if !presentNonNull(value) {
		return nil
	}
	var plugins []map[string]json.RawMessage
	if err := json.Unmarshal(value, &plugins); err != nil {
		return nil // validateChatPlugins returns the stable shape error.
	}
	for _, plugin := range plugins {
		if pluginDisabled(plugin) {
			continue
		}
		var id string
		_ = json.Unmarshal(plugin["id"], &id)
		if strings.EqualFold(strings.TrimSpace(id), "web") {
			return unsupportedRequestParameter("plugins.web")
		}
	}
	return nil
}

func ResponsesToChat(req *types.OpenAIResponsesRequest) (*types.OpenAIChatRequest, error) {
	if err := validatePolyphemusOptions(req); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.Model) == "" {
		return nil, &AdapterError{Status: 400, Message: "model is required", Context: "model"}
	}
	responseFormat, err := chatResponseFormatFromResponsesText(req.Text)
	if err != nil {
		return nil, err
	}
	nativeCustom, err := nativeCustomRequest(req)
	if err != nil {
		return nil, err
	}
	tools, namespaces, err := chatToolsFromResponsesTools(req.Tools)
	if err != nil {
		return nil, err
	}
	toolChoice, err := ChatToolChoiceFromResponses(req.ToolChoice)
	if err != nil {
		return nil, err
	}
	toolChoice, err = namespacedToolChoice(req.ToolChoice, toolChoice, namespaces)
	if err != nil {
		return nil, err
	}
	if len(req.Tools) > 0 && len(tools) == 0 && toolChoice != nil {
		// Tool search alone, or empty namespaces, leave no function to call:
		// a forced call cannot be made, and providers refuse a tool_choice
		// with no tools.
		if toolChoiceForcesCall(toolChoice) {
			return nil, &AdapterError{Status: 400, Message: "tool_choice requires a callable function tool", Context: "tool_choice"}
		}
		toolChoice = nil
	}
	webSearch, err := ResponsesWebSearchConfig(req.Tools, req.MaxToolCalls, req.Include)
	if err != nil {
		return nil, err
	}
	messages := make([]types.OpenAIChatMessage, 0, 4)
	if strings.TrimSpace(req.Instructions) != "" {
		messages = append(messages, types.OpenAIChatMessage{
			Role:    "system",
			Content: req.Instructions,
		})
	}
	// tool_choice above can only name a declared function. Replayed history
	// may also call functions the tools no longer declare.
	names := newResponseFunctionNames(tools, namespaces, req.Input)
	inputMessages, err := responseInputMessages(req.Input, names)
	if err != nil {
		return nil, err
	}
	messages = append(messages, inputMessages...)
	if len(messages) == 0 {
		return nil, &AdapterError{Status: 400, Message: "input must contain text", Context: "input"}
	}
	maxTokens := req.MaxOutputTokens
	if maxTokens == nil {
		maxTokens = req.MaxTokens
	}
	chat := &types.OpenAIChatRequest{
		Deidentify:          req.Deidentify,
		Model:               req.Model,
		Models:              req.Models,
		Messages:            messages,
		Stream:              req.Stream,
		Temperature:         req.Temperature,
		TopP:                req.TopP,
		TopK:                req.TopK,
		FrequencyPenalty:    req.FrequencyPenalty,
		PresencePenalty:     req.PresencePenalty,
		MaxTokens:           maxTokens,
		N:                   req.N,
		Provider:            req.Provider,
		Plugins:             req.Plugins,
		PromptCacheKey:      req.PromptCacheKey,
		PromptCacheOptions:  req.PromptCacheOptions,
		Metadata:            req.Metadata,
		Trace:               req.Trace,
		User:                req.User,
		CallerSafetyDigest:  req.CallerSafetyDigest,
		SessionID:           req.SessionID,
		Polyphemus:          req.Polyphemus,
		Tags:                types.CloneRequestTags(req.Tags),
		ResponseFormat:      responseFormat,
		Tools:               tools,
		ToolChoice:          toolChoice,
		ParallelTools:       req.ParallelToolCalls,
		Reasoning:           req.Reasoning,
		ServiceTier:         req.ServiceTier,
		RequestedParameters: responsesRequestedParameters(req, responseFormat, tools),
		Response: &types.ResponseRequestMeta{
			NativeCustom:         nativeCustom,
			Include:              req.Include,
			Modalities:           req.Modalities,
			ParallelToolCalls:    req.ParallelToolCalls,
			PromptCacheKey:       req.PromptCacheKey,
			ServiceTier:          req.ServiceTier,
			StreamOptions:        req.StreamOptions,
			Text:                 req.Text,
			InputModalities:      types.RequestInputModalities(&types.OpenAIChatRequest{Messages: messages}),
			ToolChoice:           req.ToolChoice,
			Tools:                req.Tools,
			TopLogprobs:          req.TopLogprobs,
			Truncation:           req.Truncation,
			MaxOutputTokens:      req.MaxOutputTokens,
			MaxToolCalls:         req.MaxToolCalls,
			PromptCacheRetention: req.PromptCacheRetention,
			Reasoning:            req.Reasoning,
			Store:                false,
			WebSearch:            webSearch,
			FunctionNamespaces:   names.namespaces,
		},
	}
	reasoning, _ := req.Reasoning.(map[string]any)
	exclude, _ := reasoning["exclude"].(bool)
	ConfigureReasoningVisibility(chat, exclude)
	return chat, nil
}

func responsesRequestedParameters(
	req *types.OpenAIResponsesRequest,
	responseFormat map[string]any,
	tools []any,
) []string {
	requested := make(map[string]struct{})
	if req.Temperature != nil {
		requested["temperature"] = struct{}{}
	}
	if req.TopP != nil {
		requested["top_p"] = struct{}{}
	}
	if req.TopK != nil {
		requested["top_k"] = struct{}{}
	}
	if req.FrequencyPenalty != nil {
		requested["frequency_penalty"] = struct{}{}
	}
	if req.PresencePenalty != nil {
		requested["presence_penalty"] = struct{}{}
	}
	if req.MaxOutputTokens != nil || req.MaxTokens != nil {
		requested["max_tokens"] = struct{}{}
	}
	if req.Reasoning != nil {
		encoded, _ := json.Marshal(req.Reasoning)
		if !reasoningVisibilityOnly(encoded) {
			requested["reasoning"] = struct{}{}
		}
	}
	if len(responseFormat) > 0 {
		requested["response_format"] = struct{}{}
	}
	if len(tools) > 0 {
		requested["tools"] = struct{}{}
	}
	if req.ToolChoice != nil {
		requested["tool_choice"] = struct{}{}
	}
	if req.ParallelToolCalls != nil {
		requested["parallel_tool_calls"] = struct{}{}
	}
	if strings.TrimSpace(req.PromptCacheKey) != "" {
		requested["prompt_cache_key"] = struct{}{}
	}
	parameters := make([]string, 0, len(requested))
	for parameter := range requested {
		parameters = append(parameters, parameter)
	}
	sort.Strings(parameters)
	return parameters
}

// namespacedToolChoice sends a tool_choice naming a namespaced function under
// the name that function was sent with.
func namespacedToolChoice(choice, converted any, namespaces map[string]types.ResponseNamespacedFunction) (any, error) {
	m, _ := choice.(map[string]any)
	namespace := strings.TrimSpace(stringValue(m["namespace"]))
	out, _ := converted.(map[string]any)
	fn, _ := out["function"].(map[string]any)
	if namespace == "" || fn == nil {
		return converted, nil
	}
	sent := sentFunctionName(namespaces, namespace, strings.TrimSpace(stringValue(fn["name"])))
	if sent == "" {
		return nil, &AdapterError{Status: 400, Message: "tool_choice names a function no namespace declares", Context: "tool_choice.namespace"}
	}
	return map[string]any{"type": "function", "function": map[string]any{"name": sent}}, nil
}

func toolChoiceForcesCall(choice any) bool {
	if text, ok := choice.(string); ok {
		return text == "required"
	}
	return choice != nil
}

// sentFunctionName is the provider-facing name of a declared namespaced
// function, or "" if the request declares none such.
func sentFunctionName(namespaces map[string]types.ResponseNamespacedFunction, namespace, name string) string {
	for sent, declared := range namespaces {
		if declared.Namespace == namespace && declared.Name == name {
			return sent
		}
	}
	return ""
}

// responseFunctionNames holds the provider-facing function names of one
// Responses request, so a replayed call can be given one of its own.
type responseFunctionNames struct {
	// namespaces maps a provider-facing name to the namespaced function it
	// stands for: one the tools declare, or one only replayed calls name.
	namespaces map[string]types.ResponseNamespacedFunction
	// sentAs is namespaces inverted.
	sentAs map[types.ResponseNamespacedFunction]string
	// taken holds every other provider-facing name in the request: the
	// functions sent as tools and the calls replayed without a namespace.
	taken map[string]struct{}
}

func newResponseFunctionNames(tools []any, namespaces map[string]types.ResponseNamespacedFunction, input any) *responseFunctionNames {
	names := &responseFunctionNames{
		namespaces: namespaces,
		sentAs:     make(map[types.ResponseNamespacedFunction]string, len(namespaces)),
		taken:      map[string]struct{}{},
	}
	for sent, declared := range namespaces {
		names.sentAs[declared] = sent
	}
	for _, tool := range tools {
		if m, ok := tool.(map[string]any); ok {
			names.taken[chatToolName(m)] = struct{}{}
		}
	}
	items, _ := input.([]any)
	if item, ok := input.(map[string]any); ok {
		items = []any{item}
	}
	for _, item := range items {
		m, _ := item.(map[string]any)
		itemType := stringValue(m["type"])
		if itemType == "custom_tool_call" || (itemType == "function_call" && strings.TrimSpace(stringValue(m["namespace"])) == "") {
			names.taken[strings.TrimSpace(stringValue(m["name"]))] = struct{}{}
		}
	}
	return names
}

// sent is the provider-facing name of a replayed call to a namespaced
// function. A function the tools declare keeps the name it was sent under.
// Any other is history: the tool list changed between turns, or the call was
// made through another backend. It is sent as namespace__name, the name a
// collision gives a declared function, and never under a name the request
// already uses. So the model cannot take it for a declared function, a call
// to a declared function is still answered as declared, and a call to this
// one is answered with the namespace and name the caller replayed.
func (n *responseFunctionNames) sent(namespace, name string) string {
	function := types.ResponseNamespacedFunction{Namespace: namespace, Name: name}
	if sent, ok := n.sentAs[function]; ok {
		return sent
	}
	inUse := func(candidate string) bool {
		_, taken := n.taken[candidate]
		_, namespaced := n.namespaces[candidate]
		return taken || namespaced
	}
	sent := namespace + "__" + name
	if !providerFunctionName.MatchString(sent) || inUse(sent) {
		// Not a name providers accept (a character outside [A-Za-z0-9_-], or
		// over 64), or one already in use. Keep a readable prefix and tell
		// this function apart by a digest of its exact namespace and name.
		prefix := notProviderFunctionNameCharacter.ReplaceAllString(sent, "_")
		prefix = prefix[:min(len(prefix), 55)]
		for attempt := 0; ; attempt++ {
			digest := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s", attempt, namespace, name)))
			sent = prefix + "_" + hex.EncodeToString(digest[:4])
			if !inUse(sent) {
				break
			}
		}
	}
	if n.namespaces == nil {
		n.namespaces = map[string]types.ResponseNamespacedFunction{}
	}
	n.namespaces[sent] = function
	n.sentAs[function] = sent
	return sent
}

func responseInputMessages(input any, names *responseFunctionNames) ([]types.OpenAIChatMessage, error) {
	if names == nil {
		names = newResponseFunctionNames(nil, nil, input)
	}
	switch value := input.(type) {
	case string:
		if strings.TrimSpace(value) == "" {
			return nil, &AdapterError{Status: 400, Message: "input must contain text", Context: "input"}
		}
		return []types.OpenAIChatMessage{{Role: "user", Content: value}}, nil
	case []any:
		out := make([]types.OpenAIChatMessage, 0, len(value))
		for index, item := range value {
			message, drop, err := responseInputMessage(item, index, names)
			if err != nil {
				return nil, err
			}
			if drop {
				continue
			}
			if m, ok := item.(map[string]any); ok && (m["type"] == "function_call" || m["type"] == "custom_tool_call") && len(out) > 0 && out[len(out)-1].Role == "assistant" {
				// Calls belong to the preceding assistant turn; later text still
				// starts a separate message so input order is preserved.
				out[len(out)-1].ToolCalls = append(out[len(out)-1].ToolCalls, message.ToolCalls...)
			} else {
				out = append(out, message)
			}
		}
		if len(value) > 0 && len(out) == 0 {
			return nil, &AdapterError{Status: 400, Message: "input must contain text", Context: "input"}
		}
		return out, nil
	case map[string]any:
		message, drop, err := responseInputMessage(value, 0, names)
		if err != nil {
			return nil, err
		}
		if drop {
			return nil, &AdapterError{Status: 400, Message: "input must contain text", Context: "input"}
		}
		return []types.OpenAIChatMessage{message}, nil
	default:
		return nil, &AdapterError{Status: 400, Message: "input must be text or text messages", Context: "input"}
	}
}

// responseInputMessage explicitly marks replay-only items for dropping.
func responseInputMessage(item any, index int, names *responseFunctionNames) (message types.OpenAIChatMessage, drop bool, err error) {
	if text, ok := item.(string); ok {
		return types.OpenAIChatMessage{Role: "user", Content: text}, false, nil
	}
	m, ok := item.(map[string]any)
	if !ok {
		return types.OpenAIChatMessage{}, false, &AdapterError{
			Status:  400,
			Message: "input item must be text or object",
			Context: fmt.Sprintf("input[%d]", index),
		}
	}
	switch itemType := stringValue(m["type"]); itemType {
	case "reasoning":
		// Reasoning is provider-internal state and cannot be re-fed to another
		// provider. The conversation itself is carried by the message items.
		return types.OpenAIChatMessage{}, true, nil
	case "web_search_call":
		// Hosted search records are internal state; their results are already
		// carried by the following message.
		return types.OpenAIChatMessage{}, true, nil
	case "tool_search_call", "tool_search_output":
		// Hosted tool search only loaded functions, and every function is
		// sent here, so its records carry nothing to replay. A client-run
		// search's output is the caller's tool list, which needs the round
		// trip this adapter does not offer.
		if execution := stringValue(m["execution"]); execution != "" && execution != "server" {
			return types.OpenAIChatMessage{}, false, &AdapterError{
				Status: 501, Message: "not_supported_in_alpha", Context: fmt.Sprintf("input[%d].%s", index, itemType),
			}
		}
		return types.OpenAIChatMessage{}, true, nil
	case "function_call":
		message, err := responseFunctionCallMessage(m, index)
		if err != nil {
			return message, false, err
		}
		// A replayed call to a namespaced function names it as declared, or
		// as history when the tools no longer declare it.
		if namespace := strings.TrimSpace(stringValue(m["namespace"])); namespace != "" {
			call := &message.ToolCalls[0].Function
			call.Name = names.sent(namespace, call.Name)
		}
		return message, false, nil
	case "custom_tool_call":
		message, err := responseCustomToolCallMessage(m, index)
		return message, false, err
	case "function_call_output", "custom_tool_call_output":
		message, err := responseToolCallOutputMessage(m, index, itemType)
		return message, false, err
	case "item_reference", "local_shell_call", "local_shell_call_output",
		"computer_call", "computer_call_output", "file_search_call", "image_generation_call",
		"code_interpreter_call", "mcp_call", "mcp_list_tools", "mcp_approval_request",
		"mcp_approval_response", "shell_call", "shell_call_output", "apply_patch_call", "apply_patch_call_output":
		return types.OpenAIChatMessage{}, false, &AdapterError{
			Status: 501, Message: "not_supported_in_alpha", Context: fmt.Sprintf("input[%d].%s", index, itemType),
		}
	}
	role := stringValue(m["role"])
	if role == "" {
		role = "user"
	}
	if role == "developer" {
		role = "system"
	}
	if role != "system" && role != "user" && role != "assistant" {
		return types.OpenAIChatMessage{}, false, &AdapterError{Status: 400, Message: "unsupported input role", Context: fmt.Sprintf("input[%d].role", index)}
	}
	content, err := responseContent(m)
	if err != nil {
		if rejected, ok := err.(*AdapterError); ok && rejected.Context == "" {
			rejected.Context = fmt.Sprintf("input[%d].content", index)
		}
		return types.OpenAIChatMessage{}, false, err
	}
	if types.ContentEmpty(content) {
		// A well-formed message with no text and no image carries nothing to
		// send, whatever its role: a replayed empty assistant turn, a blank
		// system or developer prompt, a user turn submitted empty. Chat
		// completions skips such messages and blank instructions are skipped
		// above, so drop the item here too. Refusing it failed every later
		// turn of a conversation that had one in its history. A request left
		// with nothing to send is still a 400.
		if responseEmptyTextParts(m["content"]) {
			return types.OpenAIChatMessage{}, true, nil
		}
		return types.OpenAIChatMessage{}, false, &AdapterError{Status: 400, Message: "input item must contain text or image", Context: fmt.Sprintf("input[%d].content", index)}
	}
	return types.OpenAIChatMessage{Role: role, Content: content}, false, nil
}

// responseEmptyTextParts recognizes a message whose content is empty: a blank
// string, no parts, or only text parts that are blank. A part that is not a
// text object, or a text part without a text string, is malformed, not empty.
func responseEmptyTextParts(content any) bool {
	if text, ok := content.(string); ok {
		return strings.TrimSpace(text) == ""
	}
	parts, ok := content.([]any)
	if !ok {
		return false
	}
	for _, item := range parts {
		part, ok := item.(map[string]any)
		if !ok {
			return false
		}
		switch stringValue(part["type"]) {
		case "", "text", "input_text", "output_text":
			if text, ok := part["text"].(string); !ok || strings.TrimSpace(text) != "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func responseFunctionCallMessage(m map[string]any, index int) (types.OpenAIChatMessage, error) {
	callID := strings.TrimSpace(stringValue(m["call_id"]))
	if callID == "" {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: "function_call call_id is required", Context: fmt.Sprintf("input[%d].call_id", index),
		}
	}
	name := strings.TrimSpace(stringValue(m["name"]))
	if name == "" {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: "function_call name is required", Context: fmt.Sprintf("input[%d].name", index),
		}
	}
	arguments, ok := m["arguments"].(string)
	if !ok && m["arguments"] != nil {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: "function_call arguments must be a JSON string", Context: fmt.Sprintf("input[%d].arguments", index),
		}
	}
	if strings.TrimSpace(arguments) == "" {
		arguments = "{}"
	}
	if !json.Valid([]byte(arguments)) {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: "function_call arguments must contain valid JSON", Context: fmt.Sprintf("input[%d].arguments", index),
		}
	}
	return types.OpenAIChatMessage{
		Role:    "assistant",
		Content: "",
		ToolCalls: []types.OpenAIToolCall{{
			ID:   callID,
			Type: "function",
			Function: types.OpenAIToolFunction{
				Name:      name,
				Arguments: arguments,
			},
		}},
	}, nil
}

func responseCustomToolCallMessage(m map[string]any, index int) (types.OpenAIChatMessage, error) {
	callID := strings.TrimSpace(stringValue(m["call_id"]))
	if callID == "" {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: "custom_tool_call call_id is required", Context: fmt.Sprintf("input[%d].call_id", index),
		}
	}
	name := strings.TrimSpace(stringValue(m["name"]))
	if name == "" {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: "custom_tool_call name is required", Context: fmt.Sprintf("input[%d].name", index),
		}
	}
	// Match chat completions' custom tool history: wrap input without turning
	// strings into JSON or stringifying other JSON values. Missing input is null.
	arguments, _ := json.Marshal(map[string]any{"input": m["input"]}) // Decoded JSON values always marshal.
	return types.OpenAIChatMessage{
		Role:    "assistant",
		Content: "",
		ToolCalls: []types.OpenAIToolCall{{
			ID:   callID,
			Type: "function",
			Function: types.OpenAIToolFunction{
				Name:      name,
				Arguments: string(arguments),
			},
		}},
	}, nil
}

func responseToolCallOutputMessage(m map[string]any, index int, itemType string) (types.OpenAIChatMessage, error) {
	callID := strings.TrimSpace(stringValue(m["call_id"]))
	if callID == "" {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: itemType + " call_id is required", Context: fmt.Sprintf("input[%d].call_id", index),
		}
	}
	outputValue, ok := m["output"]
	if !ok {
		return types.OpenAIChatMessage{}, &AdapterError{
			Status: 400, Message: itemType + " output is required", Context: fmt.Sprintf("input[%d].output", index),
		}
	}
	output, err := responseToolCallOutput(outputValue, index, itemType)
	if err != nil {
		return types.OpenAIChatMessage{}, err
	}
	return types.OpenAIChatMessage{Role: "tool", Content: output, ToolCallID: callID}, nil
}

func responseToolCallOutput(value any, index int, itemType string) (any, error) {
	switch output := value.(type) {
	case nil:
		return "", nil
	case string:
		return output, nil
	case []any:
		content, err := responseContent(map[string]any{"content": output})
		if err != nil {
			return nil, err
		}
		return content, nil
	default:
		return nil, &AdapterError{
			Status: 400, Message: itemType + " output must be text or content parts", Context: fmt.Sprintf("input[%d].output", index),
		}
	}
}

func responseContent(m map[string]any) (any, error) {
	if text := stringValue(m["text"]); text != "" {
		return text, nil
	}
	switch content := m["content"].(type) {
	case string:
		return content, nil
	case []any:
		parts := make([]types.ChatContentPart, 0, len(content))
		onlyText := true
		for _, item := range content {
			part, ok := item.(map[string]any)
			if !ok {
				return "", &AdapterError{Status: 400, Message: "content part must be text object"}
			}
			partType := stringValue(part["type"])
			switch partType {
			case "", "text", "input_text", "output_text":
				if text := stringValue(part["text"]); text != "" {
					parts = append(parts, types.ChatContentPart{Type: "text", Text: text})
				}
			case "refusal":
				if text := stringValue(part["refusal"]); text != "" {
					parts = append(parts, types.ChatContentPart{Type: "text", Text: text})
				}
			case "input_image", "image_url":
				imagePart, err := imageContentPart(part)
				if err != nil {
					return "", err
				}
				parts = append(parts, imagePart)
				onlyText = false
			case "input_file", "file", "input_audio", "audio", "input_video", "video":
				return "", &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: partType}
			default:
				return "", &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "content"}
			}
		}
		if onlyText {
			textParts := make([]string, 0, len(parts))
			for _, part := range parts {
				if part.Text != "" {
					textParts = append(textParts, part.Text)
				}
			}
			return strings.Join(textParts, "\n"), nil
		}
		return parts, nil
	default:
		return "", &AdapterError{Status: 400, Message: "input item must contain text or image"}
	}
}

func imageContentPart(part map[string]any) (types.ChatContentPart, error) {
	if fileID := stringValue(part["file_id"]); fileID != "" {
		return types.ChatContentPart{}, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "input_image.file_id"}
	}
	imageURL, detail := imageURLAndDetail(part)
	if strings.TrimSpace(imageURL) == "" {
		return types.ChatContentPart{}, &AdapterError{Status: 400, Message: "input_image.image_url is required", Context: "input_image.image_url"}
	}
	detail, err := normalizeImageDetail(detail)
	if err != nil {
		return types.ChatContentPart{}, err
	}
	return types.ChatContentPart{
		Type: "image_url",
		ImageURL: &types.ChatImageURL{
			URL:    imageURL,
			Detail: detail,
		},
	}, nil
}

func imageURLAndDetail(part map[string]any) (string, string) {
	detail := stringValue(part["detail"])
	switch value := part["image_url"].(type) {
	case string:
		return value, detail
	case map[string]any:
		if detail == "" {
			detail = stringValue(value["detail"])
		}
		return stringValue(value["url"]), detail
	default:
		return "", detail
	}
}

func normalizeImageDetail(detail string) (string, error) {
	detail = strings.ToLower(strings.TrimSpace(detail))
	if detail == "" {
		return "auto", nil
	}
	switch detail {
	case "auto", "low", "high", "original":
		return detail, nil
	default:
		return "", &AdapterError{Status: 400, Message: "invalid image detail", Context: "input_image.detail"}
	}
}

func CollectAnthropicText(r io.Reader) (StreamResult, error) {
	return CollectAnthropicTextWithObserver(r, nil)
}

func CollectAnthropicTextWithObserver(r io.Reader, observer StreamObserver) (StreamResult, error) {
	return collectAnthropicText(r, observer, false, false, nil)
}

// CollectAnthropicTextRetainingUsage is CollectAnthropicTextWithObserver for a
// caller that bills interrupted generations: on a transport error it returns the
// usage the provider already reported (with no text), so metered work can be
// settled. Other callers (e.g. native decide) deliberately refund on that error.
func CollectAnthropicTextRetainingUsage(r io.Reader, observer StreamObserver) (StreamResult, error) {
	return collectAnthropicText(r, observer, false, true, nil)
}

// CollectAnthropicTextStrict is for transactional media routes: a clean EOF
// without message_stop is a failed generation, never a billable partial image.
func CollectAnthropicTextStrict(r io.Reader) (StreamResult, error) {
	return collectAnthropicText(r, nil, true, false, nil)
}

func collectAnthropicText(r io.Reader, observer StreamObserver, requireTerminal, retainUsageOnError bool, message *hostedMessageBuilder) (StreamResult, error) {
	finishReason := "stop"
	var captured strings.Builder
	var usage *StreamUsage
	var citations []string
	var searchResults []types.ProviderSearchResult
	var decision map[string]any
	toolCallsByIndex := map[int]*types.ToolCall{}
	var toolOrder []int
	thinkingByIndex := map[int]*ThinkingBlock{}
	var thinkingOrder []int
	sawUpstreamBytes := false
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), MaxSSEBlockBytes)
	scanner.Split(SplitDoubleNewline)
	for scanner.Scan() {
		sawUpstreamBytes = true
		eventName, dataJSON := parseSSEBlock(scanner.Bytes())
		if dataJSON == nil {
			continue
		}
		message.read(eventName, dataJSON)
		switch eventName {
		case "content_block_stop":
			if call := toolCallsByIndex[getInt(dataJSON, "index")]; call != nil {
				call.Incomplete, _ = dataJSON["tr_custom_incomplete"].(bool)
			}
		case "message_start":
			mergeMessageStartUsage(&usage, getMap(dataJSON, "message"))
		case "content_block_start":
			block := getMap(dataJSON, "content_block")
			if block != nil && getString(block, "type") == "tool_use" {
				index := getInt(dataJSON, "index")
				if _, ok := toolCallsByIndex[index]; !ok {
					toolOrder = append(toolOrder, index)
				}
				id := getString(block, "id")
				toolCallsByIndex[index] = &types.ToolCall{
					ID:     id,
					CallID: id,
					Name:   getString(block, "name"),
				}
			} else if block != nil && getString(block, "type") == "thinking" {
				index := getInt(dataJSON, "index")
				if _, ok := thinkingByIndex[index]; !ok {
					thinkingOrder = append(thinkingOrder, index)
				}
				thinkingByIndex[index] = &ThinkingBlock{
					Text:      getString(block, "thinking"),
					Signature: getString(block, "signature"),
				}
			}
		case "content_block_delta":
			delta := getMap(dataJSON, "delta")
			if delta != nil && getString(delta, "type") == "text_delta" {
				text := getString(delta, "text")
				captured.WriteString(text)
				if observer != nil && text != "" {
					observer(StreamDelta{Type: "text_delta", Index: getInt(dataJSON, "index"), Text: text})
				}
			} else if delta != nil && getString(delta, "type") == "input_json_delta" {
				index := getInt(dataJSON, "index")
				call := toolCallsByIndex[index]
				if call != nil {
					partial := getString(delta, "partial_json")
					call.Arguments += partial
					if observer != nil && partial != "" {
						observer(StreamDelta{Type: "input_json_delta", Index: index, Text: partial})
					}
				}
			} else if delta != nil && getString(delta, "type") == "thinking_delta" {
				index := getInt(dataJSON, "index")
				text := getString(delta, "thinking")
				if tb := thinkingByIndex[index]; tb != nil {
					tb.Text += text
				}
				if observer != nil && text != "" {
					observer(StreamDelta{Type: "thinking_delta", Index: index, Text: text})
				}
			} else if delta != nil && getString(delta, "type") == "signature_delta" {
				index := getInt(dataJSON, "index")
				signature := getString(delta, "signature")
				if tb := thinkingByIndex[index]; tb != nil {
					tb.Signature += signature
				}
				if observer != nil && signature != "" {
					observer(StreamDelta{Type: "signature_delta", Index: index, Signature: signature})
				}
			}
		case "message_delta":
			if delta := getMap(dataJSON, "delta"); delta != nil {
				if reason := getString(delta, "stop_reason"); reason != "" {
					finishReason = mapStopReason(reason)
				}
			}
			mergeUsage(&usage, getMap(dataJSON, "usage"))
			citations, searchResults = providerProvenanceFromInternalEvent(dataJSON, citations, searchResults)
			if value := getMap(dataJSON, "trustedrouter_decision"); value != nil {
				decision = value
			}
		case "message_stop":
			return StreamResult{Text: captured.String(), FinishReason: finishReason, ToolCalls: orderedToolCalls(toolCallsByIndex, toolOrder), Thinking: orderedThinking(thinkingByIndex, thinkingOrder), Usage: usage, Citations: citations, SearchResults: searchResults, Decision: decision}, nil
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		if retainUsageOnError {
			// Metered usage for partial billing, never an interrupted answer.
			return StreamResult{Usage: usage}, err
		}
		return StreamResult{}, err
	}
	if !sawUpstreamBytes {
		return StreamResult{}, errEmptyUpstreamResponse
	}
	if requireTerminal {
		return StreamResult{}, fmt.Errorf("adapter: truncated SSE before message_stop")
	}
	return StreamResult{Text: captured.String(), FinishReason: finishReason, ToolCalls: orderedToolCalls(toolCallsByIndex, toolOrder), Thinking: orderedThinking(thinkingByIndex, thinkingOrder), Usage: usage, Citations: citations, SearchResults: searchResults, Decision: decision}, nil
}

func WriteResponsesResponse(
	w io.Writer,
	responseID string,
	model string,
	text string,
	toolCalls []types.ToolCall,
	finishReason string,
	inputTokens int,
	outputTokens int,
	usage *StreamUsage,
	created int64,
	textConfig map[string]any,
	meta *types.ResponseRequestMeta,
) error {
	cachedTokens, cacheCreationTokens, reasoningTokens := 0, 0, 0
	inputExcludesCache := false
	if usage != nil {
		cachedTokens = usage.CacheReadInputTokens
		cacheCreationTokens = usage.CacheCreationInputTokens
		reasoningTokens = usage.ReasoningTokens
		inputExcludesCache = usage.InputExcludesCache
		if meta != nil && usage.ServiceTier != "" {
			meta.ActualServiceTier = usage.ServiceTier
		}
	}
	// Fold Anthropic's cache tokens back into the prompt total so input_tokens is
	// the FULL prompt with input_tokens_details.cached_tokens as a subset — the
	// same accounting chatCompletionUsage applies. Without this a full cache hit
	// (real input_tokens:0 from realOrEstimatedTokens) would report input_tokens:0
	// with a positive cached_tokens and a total that excludes the prompt.
	promptTokens := FullPromptTokens(inputTokens, cachedTokens, cacheCreationTokens, inputExcludesCache)
	payload := responsesObject(responseID, model, text, toolCalls, promptTokens, outputTokens, cachedTokens, reasoningTokens, created, "completed", textConfig, meta)
	markResponsesIncomplete(payload, finishReason, meta)
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

func WriteResponsesInputTokens(w io.Writer, inputTokens int) error {
	payload := map[string]any{
		"object":       "response.input_tokens",
		"input_tokens": inputTokens,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

func NormalizeResponsesStructuredOutput(text string, textConfig map[string]any) (string, error) {
	formatType := responsesTextFormatType(textConfig)
	if formatType != "json_object" && formatType != "json_schema" {
		return text, nil
	}
	normalized, ok := normalizeJSONString(strings.TrimSpace(text), formatType)
	if ok {
		return normalized, nil
	}
	extracted, ok := extractFirstJSONValue(text, formatType)
	if ok {
		return extracted, nil
	}
	return "", &AdapterError{Status: 502, Message: "provider did not return valid JSON", Context: "text.format"}
}

func TransformResponsesStream(
	r io.Reader,
	w io.Writer,
	responseID string,
	model string,
	inputTokens int,
	textConfig map[string]any,
	meta *types.ResponseRequestMeta,
) (StreamResult, error) {
	return TransformResponsesStreamWithFinishHook(r, w, responseID, model, inputTokens, textConfig, meta, nil)
}

func TransformResponsesStreamWithFinishHook(
	r io.Reader,
	w io.Writer,
	responseID string,
	model string,
	inputTokens int,
	textConfig map[string]any,
	meta *types.ResponseRequestMeta,
	finishHook StreamFinishHook,
) (StreamResult, error) {
	return TransformResponsesStreamControlled(r, w, responseID, model, inputTokens, textConfig, meta, finishHook, nil)
}

func TransformResponsesStreamControlled(
	r io.Reader,
	w io.Writer,
	responseID string,
	model string,
	inputTokens int,
	textConfig map[string]any,
	meta *types.ResponseRequestMeta,
	finishHook StreamFinishHook,
	control *StreamControl,
) (StreamResult, error) {
	created := time.Now().Unix()
	messageID := "msg_" + strings.TrimPrefix(responseID, "resp_")
	finishReason := "stop"
	var captured strings.Builder
	var reasoningCaptured strings.Builder
	toolCallsByIndex := map[int]*types.ToolCall{}
	var toolOrder []int
	toolOutputIndexes := map[int]int{}
	toolDone := map[int]bool{}
	thinkingByIndex := map[int]*ThinkingBlock{}
	var thinkingOrder []int
	var usage *StreamUsage
	var citations []string
	var searchResults []types.ProviderSearchResult
	seq := 0
	startResponse := func() error {
		if err := writeResponseEventSeq(w, &seq, "response.created", map[string]any{
			"type":     "response.created",
			"response": responsesObject(responseID, model, "", nil, inputTokens, 0, 0, 0, created, "in_progress", textConfig, meta),
		}); err != nil {
			return err
		}
		return writeResponseEventSeq(w, &seq, "response.in_progress", map[string]any{
			"type":     "response.in_progress",
			"response": responsesObject(responseID, model, "", nil, inputTokens, 0, 0, 0, created, "in_progress", textConfig, meta),
		})
	}
	sawUpstreamBytes := false
	nextOutputIndex := 0
	messageOutputIndex := 0
	messageStarted := false
	reasoningID := "rs_" + strings.TrimPrefix(responseID, "resp_")
	reasoningOutputIndex := 0
	reasoningStarted := false
	startMessage := func() error {
		if messageStarted {
			return nil
		}
		messageOutputIndex = nextOutputIndex
		nextOutputIndex++
		messageStarted = true
		if err := writeResponseEventSeq(w, &seq, "response.output_item.added", map[string]any{
			"type":         "response.output_item.added",
			"output_index": messageOutputIndex,
			"item": map[string]any{
				"id":      messageID,
				"type":    "message",
				"status":  "in_progress",
				"role":    "assistant",
				"content": []any{},
			},
		}); err != nil {
			return err
		}
		return writeResponseEventSeq(w, &seq, "response.content_part.added", map[string]any{
			"type":          "response.content_part.added",
			"item_id":       messageID,
			"output_index":  messageOutputIndex,
			"content_index": 0,
			"part":          map[string]any{"type": "output_text", "text": "", "annotations": []any{}},
		})
	}
	startReasoning := func() error {
		if control != nil && control.ExcludeReasoning {
			return nil
		}
		if reasoningStarted {
			return nil
		}
		reasoningOutputIndex = nextOutputIndex
		nextOutputIndex++
		reasoningStarted = true
		if err := writeResponseEventSeq(w, &seq, "response.output_item.added", map[string]any{
			"type":         "response.output_item.added",
			"response_id":  responseID,
			"output_index": reasoningOutputIndex,
			"item": map[string]any{
				"id":      reasoningID,
				"type":    "reasoning",
				"status":  "in_progress",
				"summary": []any{},
			},
		}); err != nil {
			return err
		}
		return writeResponseEventSeq(w, &seq, "response.content_part.added", map[string]any{
			"type":          "response.content_part.added",
			"item_id":       reasoningID,
			"output_index":  reasoningOutputIndex,
			"content_index": 0,
			"part":          map[string]any{"type": "reasoning_text", "text": ""},
		})
	}
	finishReasoning := func() error {
		if !reasoningStarted {
			return nil
		}
		text := reasoningCaptured.String()
		if err := writeResponseEventSeq(w, &seq, "response.reasoning_text.done", map[string]any{
			"type":          "response.reasoning_text.done",
			"item_id":       reasoningID,
			"output_index":  reasoningOutputIndex,
			"content_index": 0,
			"text":          text,
		}); err != nil {
			return err
		}
		if err := writeResponseEventSeq(w, &seq, "response.content_part.done", map[string]any{
			"type":          "response.content_part.done",
			"item_id":       reasoningID,
			"output_index":  reasoningOutputIndex,
			"content_index": 0,
			"part":          map[string]any{"type": "reasoning_text", "text": text},
		}); err != nil {
			return err
		}
		return writeResponseEventSeq(w, &seq, "response.output_item.done", map[string]any{
			"type":         "response.output_item.done",
			"response_id":  responseID,
			"output_index": reasoningOutputIndex,
			"item": map[string]any{
				"id":      reasoningID,
				"type":    "reasoning",
				"status":  "completed",
				"summary": []map[string]any{{"type": "reasoning_text", "text": text}},
			},
		})
	}
	emitSemantic := func(delta StreamDelta, emit func(string) error) error {
		slices := []string{delta.Text}
		if control != nil {
			slices = SemanticSlices(delta.Text)
		}
		for _, slice := range slices {
			delta.Text = slice
			if control != nil && control.BeforeSlice != nil {
				if err := control.BeforeSlice(delta); err != nil {
					return err
				}
			}
			if err := emit(slice); err != nil {
				return err
			}
			if control != nil && control.AfterSlice != nil {
				if err := control.AfterSlice(delta); err != nil {
					return err
				}
			}
		}
		return nil
	}

	controlledFinish := func(termination *ControlledTermination) (StreamResult, error) {
		var usageFields map[string]any
		if control != nil && control.ExposeResponsesUsage {
			usageFields = map[string]any{}
		}
		toolCalls := orderedToolCalls(toolCallsByIndex, toolOrder)
		result := StreamResult{
			Text: captured.String(), FinishReason: termination.FinishReason,
			ToolCalls: toolCalls, Thinking: orderedThinking(thinkingByIndex, thinkingOrder), Usage: usage,
			Citations: citations, SearchResults: searchResults,
		}
		emit := func() error {
			items := make([]map[string]any, nextOutputIndex)
			annotations := responseOutputAnnotations(meta)
			toolBlockAtOutput := make(map[int]int, len(toolOrder))
			for _, blockIndex := range toolOrder {
				toolBlockAtOutput[toolOutputIndexes[blockIndex]] = blockIndex
			}
			for outputIndex := 0; outputIndex < nextOutputIndex; outputIndex++ {
				if reasoningStarted && outputIndex == reasoningOutputIndex {
					text := reasoningCaptured.String()
					if err := writeResponseEventSeq(w, &seq, "response.reasoning_text.done", map[string]any{
						"type": "response.reasoning_text.done", "item_id": reasoningID,
						"output_index": outputIndex, "content_index": 0, "text": text,
					}); err != nil {
						return err
					}
					if err := writeResponseEventSeq(w, &seq, "response.content_part.done", map[string]any{
						"type": "response.content_part.done", "item_id": reasoningID,
						"output_index": outputIndex, "content_index": 0,
						"part": map[string]any{"type": "reasoning_text", "text": text},
					}); err != nil {
						return err
					}
					item := map[string]any{"id": reasoningID, "type": "reasoning", "status": "incomplete", "summary": []map[string]any{{"type": "reasoning_text", "text": text}}}
					items[outputIndex] = item
					if err := writeResponseEventSeq(w, &seq, "response.output_item.done", map[string]any{
						"type": "response.output_item.done", "response_id": responseID, "output_index": outputIndex, "item": item,
					}); err != nil {
						return err
					}
					continue
				}
				if messageStarted && outputIndex == messageOutputIndex {
					text := captured.String()
					if err := writeResponseEventSeq(w, &seq, "response.output_text.done", map[string]any{
						"type": "response.output_text.done", "item_id": messageID,
						"output_index": outputIndex, "content_index": 0, "text": text,
					}); err != nil {
						return err
					}
					part := map[string]any{"type": "output_text", "text": text, "annotations": annotations}
					if err := writeResponseEventSeq(w, &seq, "response.content_part.done", map[string]any{
						"type": "response.content_part.done", "item_id": messageID,
						"output_index": outputIndex, "content_index": 0, "part": part,
					}); err != nil {
						return err
					}
					item := map[string]any{"id": messageID, "type": "message", "status": "incomplete", "role": "assistant", "content": []map[string]any{part}}
					items[outputIndex] = item
					if err := writeResponseEventSeq(w, &seq, "response.output_item.done", map[string]any{
						"type": "response.output_item.done", "output_index": outputIndex, "item": item,
					}); err != nil {
						return err
					}
					continue
				}
				blockIndex, ok := toolBlockAtOutput[outputIndex]
				if !ok {
					continue
				}
				call := toolCallsByIndex[blockIndex]
				if call == nil {
					continue
				}
				item := responseFunctionCallItem(responseID, outputIndex, *call, meta)
				if !toolDone[blockIndex] {
					item["status"] = "incomplete"
					_, field, events := responseToolWire(call.Name, meta)
					if err := writeResponseEventSeq(w, &seq, events+"done", map[string]any{
						"type":    events + "done",
						"item_id": types.PlainToolID(call.ID), "output_index": outputIndex, "name": item["name"], field: call.Arguments,
					}); err != nil {
						return err
					}
					if err := writeResponseEventSeq(w, &seq, "response.output_item.done", map[string]any{
						"type": "response.output_item.done", "response_id": responseID,
						"output_index": outputIndex, "item": item,
					}); err != nil {
						return err
					}
				}
				items[outputIndex] = item
			}
			compactItems := make([]map[string]any, 0, len(items))
			for _, item := range items {
				if item != nil {
					compactItems = append(compactItems, item)
				}
			}
			response := responsesObject(responseID, model, "", nil, inputTokens, 0, 0, 0, created, "incomplete", textConfig, meta)
			response["output"] = compactItems
			response["incomplete_details"] = map[string]any{"reason": map[bool]string{true: "max_output_tokens", false: "server_error"}[termination.TRFinishReason == "cap_reached"]}
			response["tr_finish_reason"] = termination.TRFinishReason
			if err := writeSettlementMetadata(w, control, result, nil, true); err != nil {
				return err
			}
			// Not before: an asynchronous settlement fills the fields in just now.
			if len(usageFields) > 0 {
				response["usage"] = usageFields
			}
			if err := writeResponseEventSeq(w, &seq, "response.incomplete", map[string]any{"type": "response.incomplete", "response": response}); err != nil {
				return err
			}
			if finishHook != nil {
				if err := finishHook(created); err != nil {
					return err
				}
			}
			_, err := w.Write([]byte("data: [DONE]\n\n"))
			return err
		}
		terminal := StreamTerminal{Result: result, UsageFields: usageFields, Created: created, FinishReason: termination.FinishReason, TRFinishReason: termination.TRFinishReason, Emit: emit}
		if control != nil && control.BeforeTerminal != nil {
			return result, control.BeforeTerminal(terminal)
		}
		return result, emit()
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), MaxSSEBlockBytes)
	scanner.Split(SplitDoubleNewline)
	for scanner.Scan() {
		if control != nil && control.Termination != nil {
			if termination := control.Termination(); termination != nil {
				return controlledFinish(termination)
			}
		}
		if !sawUpstreamBytes {
			sawUpstreamBytes = true
			// Do not commit Responses SSE output until the provider has produced
			// data; an empty EOF must remain retryable upstream of this adapter.
			if err := startResponse(); err != nil {
				return StreamResult{}, err
			}
		}
		eventName, dataJSON := parseSSEBlock(scanner.Bytes())
		if dataJSON == nil {
			continue
		}
		switch eventName {
		case "message_start":
			if control != nil {
				mergeMessageStartUsage(&usage, getMap(dataJSON, "message"))
				if control.ObserveUsage != nil {
					control.ObserveUsage(usage)
				}
			}
		case "content_block_start":
			block := getMap(dataJSON, "content_block")
			if block == nil {
				continue
			}
			if getString(block, "type") == "thinking" {
				blockIndex := getInt(dataJSON, "index")
				if _, ok := thinkingByIndex[blockIndex]; !ok {
					thinkingOrder = append(thinkingOrder, blockIndex)
				}
				thinkingByIndex[blockIndex] = &ThinkingBlock{
					Text:      getString(block, "thinking"),
					Signature: getString(block, "signature"),
				}
				if err := startReasoning(); err != nil {
					return StreamResult{}, err
				}
				continue
			}
			if getString(block, "type") != "tool_use" {
				continue
			}
			blockIndex := getInt(dataJSON, "index")
			if _, ok := toolCallsByIndex[blockIndex]; !ok {
				toolOrder = append(toolOrder, blockIndex)
			}
			id := getString(block, "id")
			callID := id
			if control != nil && control.ToolCallID != nil {
				callID = control.ToolCallID(id)
			}
			call := &types.ToolCall{
				ID:     id,
				CallID: callID,
				Name:   getString(block, "name"),
			}
			toolCallsByIndex[blockIndex] = call
			outputIndex := nextOutputIndex
			nextOutputIndex++
			toolOutputIndexes[blockIndex] = outputIndex
			name, namespace := ResponseFunctionCallName(call.Name, meta)
			kind, field, _ := responseToolWire(call.Name, meta)
			item := map[string]any{
				// Every delta repeats this ID. Only call_id has to come back,
				// so only that one carries a Gemini signature.
				"id":      types.PlainToolID(call.ID),
				"type":    kind,
				"status":  "in_progress",
				"call_id": call.CallID,
				"name":    name,
				field:     "",
			}
			if namespace != "" {
				item["namespace"] = namespace
			}
			if err := writeResponseEventSeq(w, &seq, "response.output_item.added", map[string]any{
				"type":         "response.output_item.added",
				"response_id":  responseID,
				"output_index": outputIndex,
				"item":         item,
			}); err != nil {
				return StreamResult{}, err
			}
		case "content_block_delta":
			delta := getMap(dataJSON, "delta")
			if delta == nil {
				continue
			}
			switch getString(delta, "type") {
			case "text_delta":
				text := textStreamDelta(dataJSON, delta)
				if text.Text == "" {
					continue
				}
				if err := emitSemantic(text, func(slice string) error {
					if err := startMessage(); err != nil {
						return err
					}
					captured.WriteString(slice)
					return writeResponseEventSeq(w, &seq, "response.output_text.delta", map[string]any{
						"type": "response.output_text.delta", "item_id": messageID,
						"output_index": messageOutputIndex, "content_index": 0, "delta": slice,
					})
				}); err != nil {
					var termination *ControlledTermination
					if errors.As(err, &termination) {
						return controlledFinish(termination)
					}
					return StreamResult{}, err
				}
			case "thinking_delta":
				deltaText := getString(delta, "thinking")
				if deltaText == "" {
					continue
				}
				blockIndex, sent := getInt(dataJSON, "index"), 0
				err := emitSemantic(StreamDelta{Type: "thinking_delta", Index: blockIndex, Text: deltaText}, func(slice string) error {
					if err := startReasoning(); err != nil {
						return err
					}
					sent += len(slice)
					reasoningCaptured.WriteString(slice)
					if control != nil && control.ExcludeReasoning {
						return nil
					}
					return writeResponseEventSeq(w, &seq, "response.reasoning_text.delta", map[string]any{
						"type": "response.reasoning_text.delta", "item_id": reasoningID,
						"output_index": reasoningOutputIndex, "content_index": 0, "delta": slice,
					})
				})
				if tb := thinkingByIndex[blockIndex]; tb != nil {
					tb.Text += deltaText[:sent] // at once: a long delta has many slices
				}
				if err != nil {
					var termination *ControlledTermination
					if errors.As(err, &termination) {
						return controlledFinish(termination)
					}
					return StreamResult{}, err
				}
			case "signature_delta":
				blockIndex := getInt(dataJSON, "index")
				if tb := thinkingByIndex[blockIndex]; tb != nil {
					tb.Signature += getString(delta, "signature")
				}
			case "input_json_delta":
				blockIndex := getInt(dataJSON, "index")
				call := toolCallsByIndex[blockIndex]
				if call == nil {
					continue
				}
				deltaText := getString(delta, "partial_json")
				_, _, events := responseToolWire(call.Name, meta)
				itemID, sent := types.PlainToolID(call.ID), 0
				err := emitSemantic(StreamDelta{Type: "input_json_delta", Index: blockIndex, Text: deltaText}, func(slice string) error {
					sent += len(slice)
					return writeResponseEventSeq(w, &seq, events+"delta", map[string]any{
						"type": events + "delta", "response_id": responseID,
						"item_id": itemID, "output_index": toolOutputIndexes[blockIndex], "delta": slice,
					})
				})
				call.Arguments += deltaText[:sent] // at once: a long delta has many slices
				if err != nil {
					var termination *ControlledTermination
					if errors.As(err, &termination) {
						return controlledFinish(termination)
					}
					return StreamResult{}, err
				}
			}
		case "content_block_stop":
			blockIndex := getInt(dataJSON, "index")
			call := toolCallsByIndex[blockIndex]
			if call == nil || toolDone[blockIndex] {
				continue
			}
			toolDone[blockIndex] = true
			call.Incomplete, _ = dataJSON["tr_custom_incomplete"].(bool)
			outputIndex := toolOutputIndexes[blockIndex]
			_, field, events := responseToolWire(call.Name, meta)
			done := map[string]any{
				"type":         events + "done",
				"response_id":  responseID,
				"item_id":      types.PlainToolID(call.ID),
				"output_index": outputIndex,
				field:          call.Arguments,
			}
			if control != nil && field == "arguments" {
				done["name"], _ = ResponseFunctionCallName(call.Name, meta)
			}
			if !call.Incomplete {
				if err := writeResponseEventSeq(w, &seq, events+"done", done); err != nil {
					return StreamResult{}, err
				}
			}
			if err := writeResponseEventSeq(w, &seq, "response.output_item.done", map[string]any{
				"type":         "response.output_item.done",
				"response_id":  responseID,
				"output_index": outputIndex,
				"item":         responseFunctionCallItem(responseID, outputIndex, *call, meta),
			}); err != nil {
				return StreamResult{}, err
			}
		case "message_delta":
			if delta := getMap(dataJSON, "delta"); delta != nil {
				if reason := getString(delta, "stop_reason"); reason != "" {
					finishReason = mapStopReason(reason)
				}
			}
			mergeUsage(&usage, getMap(dataJSON, "usage"))
			if control != nil && control.ObserveUsage != nil {
				control.ObserveUsage(usage)
			}
			citations, searchResults = providerProvenanceFromInternalEvent(dataJSON, citations, searchResults)
			if meta != nil && usage != nil && usage.ServiceTier != "" {
				meta.ActualServiceTier = control.publicServiceTier(usage.ServiceTier)
			}
		case "message_stop":
			applyResponsesProviderProvenance(meta, captured.String(), citations, searchResults)
			toolCalls := orderedToolCalls(toolCallsByIndex, toolOrder)
			if err := finishReasoning(); err != nil {
				return StreamResult{}, err
			}
			if !messageStarted && len(toolCalls) == 0 {
				if err := startMessage(); err != nil {
					return StreamResult{}, err
				}
			}
			result, err := finishResponsesStream(w, &seq, responseID, messageID, model, captured.String(), toolCalls, orderedThinking(thinkingByIndex, thinkingOrder), usage, inputTokens, created, finishReason, textConfig, meta, messageStarted, messageOutputIndex, finishHook, control)
			result.Citations, result.SearchResults = citations, searchResults
			return result, err
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		if control != nil && control.Termination != nil {
			if termination := control.Termination(); termination != nil {
				return controlledFinish(termination)
			}
		}
		return StreamResult{}, err
	}
	if control != nil && control.Termination != nil {
		if termination := control.Termination(); termination != nil {
			return controlledFinish(termination)
		}
	}
	if !sawUpstreamBytes {
		return StreamResult{}, errEmptyUpstreamResponse
	}
	toolCalls := orderedToolCalls(toolCallsByIndex, toolOrder)
	if err := finishReasoning(); err != nil {
		return StreamResult{}, err
	}
	if !messageStarted && len(toolCalls) == 0 {
		if err := startMessage(); err != nil {
			return StreamResult{}, err
		}
	}
	applyResponsesProviderProvenance(meta, captured.String(), citations, searchResults)
	result, err := finishResponsesStream(w, &seq, responseID, messageID, model, captured.String(), toolCalls, orderedThinking(thinkingByIndex, thinkingOrder), usage, inputTokens, created, finishReason, textConfig, meta, messageStarted, messageOutputIndex, nil, control)
	result.Citations, result.SearchResults = citations, searchResults
	return result, err
}

func applyResponsesProviderProvenance(
	meta *types.ResponseRequestMeta,
	text string,
	citations []string,
	searchResults []types.ProviderSearchResult,
) {
	if meta == nil {
		return
	}
	chatAnnotations := ChatCitationAnnotations(text, citations, searchResults)
	annotations := make([]map[string]any, 0, len(chatAnnotations))
	for _, annotation := range chatAnnotations {
		citation, _ := annotation["url_citation"].(map[string]any)
		if citation == nil {
			continue
		}
		item := map[string]any{"type": "url_citation"}
		for _, key := range []string{"url", "title", "start_index", "end_index"} {
			if value, ok := citation[key]; ok {
				item[key] = value
			}
		}
		annotations = append(annotations, item)
	}
	meta.OutputAnnotations = annotations
}

func finishResponsesStream(
	w io.Writer,
	seq *int,
	responseID string,
	messageID string,
	model string,
	text string,
	toolCalls []types.ToolCall,
	thinking []ThinkingBlock,
	usage *StreamUsage,
	inputTokens int,
	created int64,
	finishReason string,
	textConfig map[string]any,
	meta *types.ResponseRequestMeta,
	messageStarted bool,
	messageOutputIndex int,
	finishHook StreamFinishHook,
	control *StreamControl,
) (StreamResult, error) {
	outputTokens := estimateTextTokens(ResponsesOutputForUsage(StreamResult{Text: text, ToolCalls: toolCalls}))
	cachedTokens := 0
	reasoningTokens := 0
	if usage != nil {
		if usage.InputTokens > 0 {
			inputTokens = FullPromptTokens(
				usage.InputTokens,
				usage.CacheReadInputTokens,
				usage.CacheCreationInputTokens,
				usage.InputExcludesCache,
			)
		}
		if usage.OutputTokens > 0 {
			outputTokens = usage.OutputTokens
		}
		cachedTokens = usage.CacheReadInputTokens
		reasoningTokens = usage.ReasoningTokens
	}
	events := []struct {
		name string
		body map[string]any
	}{}
	if messageStarted {
		annotations := responseOutputAnnotations(meta)
		events = append(events, []struct {
			name string
			body map[string]any
		}{
			{"response.output_text.done", map[string]any{
				"type":          "response.output_text.done",
				"item_id":       messageID,
				"output_index":  messageOutputIndex,
				"content_index": 0,
				"text":          text,
			}},
			{"response.content_part.done", map[string]any{
				"type":          "response.content_part.done",
				"item_id":       messageID,
				"output_index":  messageOutputIndex,
				"content_index": 0,
				"part":          map[string]any{"type": "output_text", "text": text, "annotations": annotations},
			}},
			{"response.output_item.done", map[string]any{
				"type":         "response.output_item.done",
				"output_index": messageOutputIndex,
				"item": map[string]any{
					"id":      messageID,
					"type":    "message",
					"status":  "completed",
					"role":    "assistant",
					"content": []map[string]any{{"type": "output_text", "text": text, "annotations": annotations}},
				},
			}},
		}...)
	}
	terminalName := "response.completed"
	terminalResponse := responsesObject(responseID, model, text, toolCalls, inputTokens, outputTokens, cachedTokens, reasoningTokens, created, "completed", textConfig, meta)
	if markResponsesIncomplete(terminalResponse, finishReason, meta) {
		terminalName = "response.incomplete"
		if messageStarted {
			events[len(events)-1].body["item"].(map[string]any)["status"] = "incomplete"
		}
	}
	events = append(events, struct {
		name string
		body map[string]any
	}{terminalName, map[string]any{
		"type":     terminalName,
		"response": terminalResponse,
	}})
	result := StreamResult{Text: text, FinishReason: finishReason, ToolCalls: toolCalls, Thinking: thinking, Usage: usage}
	// Output-part/item closing events are not the terminal sentinel. Preserve
	// their established order, then let Stage D own only response.completed
	// and [DONE].
	for _, event := range events[:len(events)-1] {
		if err := writeResponseEventSeq(w, seq, event.name, event.body); err != nil {
			return StreamResult{}, err
		}
	}
	terminalEvent := events[len(events)-1]
	var usageFields map[string]any
	if control != nil && control.ExposeResponsesUsage {
		response, _ := terminalEvent.body["response"].(map[string]any)
		usageFields, _ = response["usage"].(map[string]any)
	}
	emit := func() error {
		if err := writeSettlementMetadata(w, control, result, nil, true); err != nil {
			return err
		}

		if err := writeResponseEventSeq(w, seq, terminalEvent.name, terminalEvent.body); err != nil {
			return err
		}
		if finishHook != nil {
			if err := finishHook(created); err != nil {
				return err
			}
		}
		_, err := w.Write([]byte("data: [DONE]\n\n"))
		return err
	}
	if control != nil && control.BeforeTerminal != nil {
		return result, control.BeforeTerminal(StreamTerminal{Result: result, UsageFields: usageFields, Created: created, FinishReason: finishReason, Emit: emit})
	}
	return result, emit()
}

// markResponsesIncomplete reports a max-token stop the way OpenAI does:
// status "incomplete" with reason max_output_tokens, keeping the partial output
// and usage. Reporting it as completed hides that the answer was cut off (or,
// for a reasoning model that spent the whole budget thinking, never started).
func markResponsesIncomplete(response map[string]any, finishReason string, meta *types.ResponseRequestMeta) bool {
	reason := "max_output_tokens"
	if finishReason == "content_filter" && meta != nil && meta.NativeCustom != nil {
		reason = "content_filter"
	} else if finishReason != "length" {
		return false
	}
	response["status"] = "incomplete"
	response["incomplete_details"] = map[string]any{"reason": reason}
	response["completed_at"] = nil
	if output, ok := response["output"].([]map[string]any); ok {
		for _, item := range output {
			if item["type"] == "message" {
				item["status"] = "incomplete"
			}
		}
	}
	return true
}

func responseOutputAnnotations(meta *types.ResponseRequestMeta) []map[string]any {
	if meta == nil || len(meta.OutputAnnotations) == 0 {
		return []map[string]any{}
	}
	return meta.OutputAnnotations
}

func responsesObject(
	responseID, model, text string,
	toolCalls []types.ToolCall,
	inputTokens, outputTokens int,
	cachedTokens, reasoningTokens int,
	created int64,
	status string,
	textConfig map[string]any,
	meta *types.ResponseRequestMeta,
) map[string]any {
	messageID := "msg_" + strings.TrimPrefix(responseID, "resp_")
	output := []map[string]any{}
	usage := any(nil)
	completedAt := any(nil)
	if status == "completed" {
		if meta != nil {
			for _, call := range meta.WebSearchCalls {
				output = append(output, responseWebSearchCallItem(call, meta.WebSearch != nil && meta.WebSearch.IncludeSources))
			}
		}
		if text != "" || len(toolCalls) == 0 {
			annotations := []map[string]any{}
			if meta != nil && len(meta.OutputAnnotations) > 0 {
				annotations = meta.OutputAnnotations
			}
			output = append(output, map[string]any{
				"id":     messageID,
				"type":   "message",
				"status": "completed",
				"role":   "assistant",
				"content": []map[string]any{{
					"type":        "output_text",
					"text":        text,
					"annotations": annotations,
				}},
			})
		}
		for index, call := range toolCalls {
			output = append(output, responseFunctionCallItem(responseID, index, call, meta))
		}
		completedAt = created
		usage = map[string]any{
			"input_tokens": inputTokens,
			"input_tokens_details": map[string]any{
				"cached_tokens": cachedTokens,
			},
			"output_tokens": outputTokens,
			"output_tokens_details": map[string]any{
				"reasoning_tokens": reasoningTokens,
			},
			"total_tokens": inputTokens + outputTokens,
		}
	}
	payload := map[string]any{
		"id":                   responseID,
		"object":               "response",
		"created_at":           created,
		"completed_at":         completedAt,
		"status":               status,
		"error":                nil,
		"incomplete_details":   nil,
		"instructions":         nil,
		"max_output_tokens":    nil,
		"model":                model,
		"output":               output,
		"parallel_tool_calls":  responseParallelToolCalls(meta),
		"previous_response_id": nil,
		"reasoning": map[string]any{
			"effort":  nil,
			"summary": nil,
		},
		"store":       false,
		"temperature": 1,
		"text":        responseTextConfig(textConfig),
		"tool_choice": responseToolChoice(meta),
		"tools":       responseTools(meta),
		"top_p":       1,
		"truncation":  "disabled",
		"usage":       usage,
	}
	if meta != nil {
		serviceTier := strings.TrimSpace(meta.ActualServiceTier)
		if serviceTier == "" {
			serviceTier = strings.TrimSpace(meta.ServiceTier)
		}
		if serviceTier != "" {
			payload["service_tier"] = serviceTier
		}
	}
	if status == "completed" && meta != nil && len(meta.OpenRouterMetadata) > 0 {
		payload["openrouter_metadata"] = meta.OpenRouterMetadata
	}
	return payload
}

func responseWebSearchCallItem(call types.ResponseWebSearchCall, includeSources bool) map[string]any {
	action := map[string]any{
		"type":  "search",
		"query": call.Query,
	}
	if includeSources {
		sources := make([]map[string]any, 0, len(call.Sources))
		for _, source := range call.Sources {
			sources = append(sources, map[string]any{
				"type":  "url",
				"url":   source.URL,
				"title": source.Title,
			})
		}
		action["sources"] = sources
	}
	return map[string]any{
		"id":     call.ID,
		"type":   "web_search_call",
		"status": "completed",
		"action": action,
	}
}

// BuildResponsesObject exposes the canonical response shaper to enclave-owned
// hosted tools without duplicating the Responses compatibility envelope.
func BuildResponsesObject(
	responseID, model, text string,
	toolCalls []types.ToolCall,
	inputTokens, outputTokens int,
	cachedTokens, reasoningTokens int,
	created int64,
	status string,
	textConfig map[string]any,
	meta *types.ResponseRequestMeta,
) map[string]any {
	return responsesObject(responseID, model, text, toolCalls, inputTokens, outputTokens, cachedTokens, reasoningTokens, created, status, textConfig, meta)
}

// WriteResponsesEvent writes one OpenAI Responses SSE event with a monotonic
// sequence number. The payload must not contain prompt or search-result text
// except for explicit client-facing output deltas.
func WriteResponsesEvent(w io.Writer, sequence *int, event string, payload map[string]any) error {
	return writeResponseEventSeq(w, sequence, event, payload)
}

// ResponseWebSearchCallItem returns the public OpenAI-compatible item used by
// both buffered and streaming Responses output.
func ResponseWebSearchCallItem(call types.ResponseWebSearchCall, includeSources bool) map[string]any {
	return responseWebSearchCallItem(call, includeSources)
}

func responseFunctionCallItem(responseID string, index int, call types.ToolCall, meta *types.ResponseRequestMeta) map[string]any {
	id := call.ID
	if id == "" {
		id = fmt.Sprintf("fc_%s_%d", strings.TrimPrefix(responseID, "resp_"), index)
	}
	callID := call.CallID
	if callID == "" {
		callID = id
	}
	kind, field, _ := responseToolWire(call.Name, meta)
	item := map[string]any{
		"id":      types.PlainToolID(id),
		"type":    kind,
		"status":  "completed",
		"call_id": callID,
		field:     call.Arguments,
	}
	name, namespace := ResponseFunctionCallName(call.Name, meta)
	item["name"] = name
	if kind == "custom_tool_call" && call.Incomplete {
		item["status"] = "incomplete"
	}
	if namespace != "" {
		item["namespace"] = namespace
	}
	return item
}

func responseParallelToolCalls(meta *types.ResponseRequestMeta) bool {
	if meta != nil && meta.ParallelToolCalls != nil {
		return *meta.ParallelToolCalls
	}
	return true
}

func responseToolChoice(meta *types.ResponseRequestMeta) any {
	if meta != nil && meta.ToolChoice != nil {
		return meta.ToolChoice
	}
	return "auto"
}

func responseTools(meta *types.ResponseRequestMeta) []any {
	if meta == nil || len(meta.Tools) == 0 {
		return []any{}
	}
	return meta.Tools
}

func ResponsesOutputForUsage(result StreamResult) string {
	if len(result.ToolCalls) == 0 {
		return result.Text
	}
	var b strings.Builder
	if result.Text != "" {
		b.WriteString(result.Text)
	}
	for _, call := range result.ToolCalls {
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(call.Name)
		b.WriteByte(' ')
		b.WriteString(call.Arguments)
	}
	return b.String()
}

func orderedToolCalls(byIndex map[int]*types.ToolCall, order []int) []types.ToolCall {
	if len(byIndex) == 0 {
		return nil
	}
	out := make([]types.ToolCall, 0, len(byIndex))
	for _, index := range order {
		if call := byIndex[index]; call != nil {
			out = append(out, *call)
		}
	}
	return out
}

func orderedThinking(byIndex map[int]*ThinkingBlock, order []int) []ThinkingBlock {
	if len(byIndex) == 0 {
		return nil
	}
	out := make([]ThinkingBlock, 0, len(byIndex))
	for _, index := range order {
		if tb := byIndex[index]; tb != nil {
			out = append(out, *tb)
		}
	}
	return out
}

func writeResponseEvent(w io.Writer, eventName string, payload map[string]any) error {
	return writeResponseEventSeq(w, nil, eventName, payload)
}

func writeResponseEventSeq(w io.Writer, seq *int, eventName string, payload map[string]any) error {
	if seq != nil {
		(*seq)++
		payload["sequence_number"] = *seq
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "event: %s\n", eventName); err != nil {
		return err
	}
	if _, err := w.Write([]byte("data: ")); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	_, err = w.Write([]byte("\n\n"))
	return err
}

func estimateTextTokens(text string) int {
	if text == "" {
		return 1
	}
	tokens := len(text) / 4
	if tokens < 1 {
		return 1
	}
	return tokens
}

func stringValue(value any) string {
	out, _ := value.(string)
	return out
}

func responsesTextFormatType(textConfig map[string]any) string {
	if len(textConfig) == 0 {
		return ""
	}
	format, ok := textConfig["format"].(map[string]any)
	if !ok {
		return ""
	}
	return strings.TrimSpace(stringValue(format["type"]))
}

func normalizeJSONString(candidate string, formatType string) (string, bool) {
	if candidate == "" {
		return "", false
	}
	var decoded any
	decoder := json.NewDecoder(strings.NewReader(candidate))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return "", false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", false
	}
	if formatType == "json_object" {
		if _, ok := decoded.(map[string]any); !ok {
			return "", false
		}
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		return "", false
	}
	return string(encoded), true
}

func extractFirstJSONValue(text string, formatType string) (string, bool) {
	for i, ch := range text {
		if ch != '{' && ch != '[' {
			continue
		}
		decoder := json.NewDecoder(strings.NewReader(text[i:]))
		decoder.UseNumber()
		var decoded any
		if err := decoder.Decode(&decoded); err != nil {
			continue
		}
		if formatType == "json_object" {
			if _, ok := decoded.(map[string]any); !ok {
				continue
			}
		}
		encoded, err := json.Marshal(decoded)
		if err != nil {
			continue
		}
		return string(encoded), true
	}
	return "", false
}

func presentNonNull(value json.RawMessage) bool {
	if len(value) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(string(value))
	return trimmed != "" && trimmed != "null" && trimmed != "[]" && trimmed != "{}"
}

func boolField(raw map[string]json.RawMessage, key string) bool {
	value, ok := raw[key]
	if !ok {
		return false
	}
	var out bool
	return json.Unmarshal(value, &out) == nil && out
}

func containsAny(value json.RawMessage) bool {
	if !presentNonNull(value) {
		return false
	}
	var items []any
	if err := json.Unmarshal(value, &items); err == nil {
		return len(items) > 0
	}
	var obj map[string]any
	if err := json.Unmarshal(value, &obj); err == nil {
		return len(obj) > 0
	}
	return true
}

func validateTextModalities(value json.RawMessage) error {
	var modalities []string
	if err := json.Unmarshal(value, &modalities); err != nil && presentNonNull(value) {
		return &AdapterError{Status: 400, Message: "modalities must be an array", Context: "modalities"}
	}
	for _, modality := range modalities {
		if modality != "text" {
			return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "modalities"}
		}
	}
	return nil
}

func validateTextConfig(value json.RawMessage) error {
	if !presentNonNull(value) {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal(value, &parsed); err != nil {
		return &AdapterError{Status: 400, Message: "text must be an object", Context: "text"}
	}
	_, err := chatResponseFormatFromResponsesText(parsed)
	return err
}

func validateReasoningConfig(value json.RawMessage) error {
	trimmed := strings.TrimSpace(string(value))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var parsed map[string]any
	if err := json.Unmarshal(value, &parsed); err != nil {
		return &AdapterError{Status: 400, Message: "reasoning must be an object", Context: "reasoning"}
	}
	_, err := validateReasoningVisibility(map[string]json.RawMessage{"reasoning": value})
	return err
}

func chatResponseFormatFromResponsesText(textConfig map[string]any) (map[string]any, error) {
	if len(textConfig) == 0 {
		return nil, nil
	}
	format, ok := textConfig["format"].(map[string]any)
	if !ok || len(format) == 0 {
		return nil, nil
	}
	formatType := strings.TrimSpace(stringValue(format["type"]))
	switch formatType {
	case "", "text":
		return nil, nil
	case "json_object":
		return map[string]any{"type": "json_object"}, nil
	case "json_schema":
		if nested, ok := format["json_schema"].(map[string]any); ok && len(nested) > 0 {
			return map[string]any{"type": "json_schema", "json_schema": nested}, nil
		}
		schema, ok := format["schema"].(map[string]any)
		if !ok || len(schema) == 0 {
			return nil, &AdapterError{Status: 400, Message: "json_schema format requires schema", Context: "text.format.schema"}
		}
		jsonSchema := map[string]any{"schema": schema}
		if name := stringValue(format["name"]); name != "" {
			jsonSchema["name"] = name
		} else {
			jsonSchema["name"] = "response"
		}
		if description := stringValue(format["description"]); description != "" {
			jsonSchema["description"] = description
		}
		if strict, ok := format["strict"].(bool); ok {
			jsonSchema["strict"] = strict
		}
		return map[string]any{"type": "json_schema", "json_schema": jsonSchema}, nil
	default:
		return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "text.format"}
	}
}

func validateResponsesTools(value json.RawMessage) error {
	if !presentNonNull(value) {
		return nil
	}
	var tools []any
	if err := json.Unmarshal(value, &tools); err != nil {
		return &AdapterError{Status: 400, Message: "tools must be an array", Context: "tools"}
	}
	_, err := ChatToolsFromResponsesTools(tools)
	return err
}

func validateResponsesInclude(value json.RawMessage) error {
	if !presentNonNull(value) {
		return nil
	}
	var includes []string
	if err := json.Unmarshal(value, &includes); err != nil {
		return &AdapterError{Status: 400, Message: "include must be an array of strings", Context: "include"}
	}
	for _, include := range includes {
		switch include {
		case "web_search_call.action.sources":
		case "reasoning.encrypted_content":
			// Stateless clients (store=false) ask for encrypted reasoning so
			// they can replay it. This adapter has no reasoning state to
			// encrypt and drops replayed reasoning items, so the request is
			// answered with no encrypted_content, as when no reasoning ran.
		default:
			return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "include"}
		}
	}
	return nil
}

func validateResponsesMaxToolCalls(value, tools json.RawMessage) error {
	var maxCalls int
	if err := json.Unmarshal(value, &maxCalls); err != nil || maxCalls < 1 {
		return &AdapterError{Status: 400, Message: "max_tool_calls must be a positive integer", Context: "max_tool_calls"}
	}
	if maxCalls > 3 {
		return &AdapterError{Status: 400, Message: "max_tool_calls cannot exceed 3", Context: "max_tool_calls"}
	}
	var parsed []any
	if err := json.Unmarshal(tools, &parsed); err != nil || !containsWebSearchTool(parsed) {
		return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "max_tool_calls"}
	}
	return nil
}

func validateResponsesToolChoice(value json.RawMessage) error {
	if !presentNonNull(value) {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(value, &parsed); err != nil {
		return &AdapterError{Status: 400, Message: "invalid tool_choice", Context: "tool_choice"}
	}
	_, err := ChatToolChoiceFromResponses(parsed)
	return err
}

func ChatToolsFromResponsesTools(tools []any) ([]any, error) {
	out, _, err := chatToolsFromResponsesTools(tools)
	return out, err
}

// namespacedChatTool is one function of a namespace tool, normalized, before
// its provider-facing name is chosen.
type namespacedChatTool struct {
	tool                       map[string]any
	namespace, name            string
	toolIndex, namespacedIndex int
}

// chatToolsFromResponsesTools converts Responses tools to chat tools and
// returns, for each namespaced function, the provider-facing name it was
// sent under and the namespace and name it was declared with. A namespaced
// function keeps its own name unless another function (top-level or in any
// namespace) shares it; then it is sent as namespace__name, so calls to it
// can be told apart and answered with the name the caller declared.
func chatToolsFromResponsesTools(tools []any) ([]any, map[string]types.ResponseNamespacedFunction, error) {
	if len(tools) == 0 {
		return nil, nil, nil
	}
	// Each entry is a converted top-level tool or a namespace's functions.
	type entry struct {
		tool       map[string]any
		namespaced []namespacedChatTool
	}
	entries := make([]entry, 0, len(tools))
	nameCount := map[string]int{}
	for index, tool := range tools {
		m, _ := tool.(map[string]any)
		switch stringValue(m["type"]) {
		case "namespace":
			inner, err := responsesNamespaceFunctionTools(m, index)
			if err != nil {
				return nil, nil, err
			}
			for _, fn := range inner {
				nameCount[fn.name]++
			}
			entries = append(entries, entry{namespaced: inner})
			continue
		case "tool_search":
			// Hosted tool search loads deferred functions on the model's
			// request. Every function here, deferred or not, is already sent
			// to the provider, so there is nothing left for it to load.
			// Client-executed search needs a tool_search_call round trip.
			execution, present := m["execution"]
			if present && execution != nil {
				text, ok := execution.(string)
				if !ok {
					return nil, nil, &AdapterError{Status: 400, Message: "tool_search execution must be a string", Context: fmt.Sprintf("tools[%d].execution", index)}
				}
				if text != "server" {
					return nil, nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: fmt.Sprintf("tools[%d].execution", index)}
				}
			}
			continue
		}
		normalized, err := chatToolFromResponsesTool(tool)
		if err != nil {
			if adapterErr, ok := err.(*AdapterError); ok && adapterErr.Context == "tools.type" {
				adapterErr.Context = fmt.Sprintf("tools[%d].type", index)
			}
			return nil, nil, err
		}
		nameCount[chatToolName(normalized)]++
		entries = append(entries, entry{tool: normalized})
	}
	out := make([]any, 0, len(entries))
	var namespaces map[string]types.ResponseNamespacedFunction
	for _, e := range entries {
		if e.tool != nil {
			out = append(out, e.tool)
			continue
		}
		for _, fn := range e.namespaced {
			sent := fn.name
			if nameCount[fn.name] > 1 {
				sent = fn.namespace + "__" + fn.name
				_, taken := namespaces[sent]
				if !providerFunctionName.MatchString(sent) || nameCount[sent] > 0 || taken {
					return nil, nil, &AdapterError{
						Status: 400, Message: "namespaced function name is not unique and cannot be qualified by its namespace",
						Context: fmt.Sprintf("tools[%d].tools[%d].name", fn.toolIndex, fn.namespacedIndex),
					}
				}
			}
			fn.tool["function"].(map[string]any)["name"] = sent
			if namespaces == nil {
				namespaces = map[string]types.ResponseNamespacedFunction{}
			}
			namespaces[sent] = types.ResponseNamespacedFunction{Namespace: fn.namespace, Name: fn.name}
			out = append(out, fn.tool)
		}
	}
	return out, namespaces, nil
}

// providerFunctionName is the function name every chat provider accepts.
var providerFunctionName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

var notProviderFunctionNameCharacter = regexp.MustCompile(`[^A-Za-z0-9_-]`)

func chatToolName(tool map[string]any) string {
	fn, _ := tool["function"].(map[string]any)
	return stringValue(fn["name"])
}

// responsesNamespaceFunctionTools flattens a namespace tool into its
// functions. A namespace holds only function tools; defer_loading is dropped
// with the rest of tool search, since every function is sent. The
// namespace's description, which the provider never sees as a group, leads
// each of its functions' descriptions.
func responsesNamespaceFunctionTools(m map[string]any, index int) ([]namespacedChatTool, error) {
	namespace := strings.TrimSpace(stringValue(m["name"]))
	if namespace == "" {
		return nil, &AdapterError{Status: 400, Message: "namespace name is required", Context: fmt.Sprintf("tools[%d].name", index)}
	}
	namespaceDescription := strings.TrimSpace(stringValue(m["description"]))
	inner, ok := m["tools"].([]any)
	if !ok {
		return nil, &AdapterError{Status: 400, Message: "namespace tools must be an array", Context: fmt.Sprintf("tools[%d].tools", index)}
	}
	out := make([]namespacedChatTool, 0, len(inner))
	for innerIndex, tool := range inner {
		fn, ok := tool.(map[string]any)
		if !ok || stringValue(fn["type"]) != "function" {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: fmt.Sprintf("tools[%d].tools[%d].type", index, innerIndex)}
		}
		normalized, err := chatToolFromResponsesTool(fn)
		if err != nil {
			return nil, err
		}
		function := normalized["function"].(map[string]any)
		if namespaceDescription != "" {
			description := "Part of the " + namespace + " tools: " + namespaceDescription
			if own := stringValue(function["description"]); own != "" {
				description += "\n\n" + own
			}
			function["description"] = description
		}
		out = append(out, namespacedChatTool{
			tool: normalized, namespace: namespace, name: stringValue(function["name"]),
			toolIndex: index, namespacedIndex: innerIndex,
		})
	}
	return out, nil
}

// ResponseFunctionCallName is the name and namespace a function call is
// answered with: the declared ones for a namespaced function, otherwise the
// name the provider called.
func ResponseFunctionCallName(called string, meta *types.ResponseRequestMeta) (name, namespace string) {
	if meta != nil {
		if declared, ok := meta.FunctionNamespaces[called]; ok {
			return declared.Name, declared.Namespace
		}
	}
	return called, ""
}

func ResponsesWebSearchConfig(tools []any, maxToolCalls *int, includes []string) (*types.ResponseWebSearchConfig, error) {
	var config *types.ResponseWebSearchConfig
	for _, tool := range tools {
		m, ok := tool.(map[string]any)
		if !ok {
			continue
		}
		toolType := stringValue(m["type"])
		if toolType != "web_search" && toolType != "web_search_preview" {
			continue
		}
		if config != nil {
			return nil, &AdapterError{Status: 400, Message: "only one web_search tool is allowed", Context: "tools"}
		}
		parsed, err := parseResponsesWebSearchTool(m)
		if err != nil {
			return nil, err
		}
		config = parsed
	}
	if config == nil {
		return nil, nil
	}
	config.MaxCalls = 3
	if maxToolCalls != nil {
		if *maxToolCalls < 1 || *maxToolCalls > 3 {
			return nil, &AdapterError{Status: 400, Message: "max_tool_calls must be between 1 and 3", Context: "max_tool_calls"}
		}
		config.MaxCalls = *maxToolCalls
	}
	for _, include := range includes {
		if include == "web_search_call.action.sources" {
			config.IncludeSources = true
		}
	}
	return config, nil
}

func containsWebSearchTool(tools []any) bool {
	for _, tool := range tools {
		m, ok := tool.(map[string]any)
		if !ok {
			continue
		}
		switch stringValue(m["type"]) {
		case "web_search", "web_search_preview":
			return true
		}
	}
	return false
}

func parseResponsesWebSearchTool(tool map[string]any) (*types.ResponseWebSearchConfig, error) {
	toolType := stringValue(tool["type"])
	allowed := map[string]struct{}{
		"type": {}, "engine": {}, "search_context_size": {}, "filters": {}, "user_location": {},
		"external_web_access": {}, "return_token_budget": {}, "search_content_types": {}, "image_settings": {},
	}
	for key, value := range tool {
		if _, ok := allowed[key]; !ok && value != nil {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools." + key}
		}
	}
	config := &types.ResponseWebSearchConfig{
		ToolType: toolType, RouteType: "responses.web_search", Engine: "exa",
		Mode: "auto", SearchContextSize: "medium", MaxResults: 5,
	}
	if engine, present := tool["engine"]; present && engine != nil {
		parsed, err := parseExaWebSearchParameters(map[string]any{"engine": engine}, "tools")
		if err != nil {
			return nil, err
		}
		config.Engine = parsed.Engine
	}
	if size := strings.TrimSpace(stringValue(tool["search_context_size"])); size != "" {
		switch size {
		case "low", "medium", "high":
			config.SearchContextSize = size
		default:
			return nil, &AdapterError{Status: 400, Message: "invalid web search context size", Context: "tools.search_context_size"}
		}
	}
	if external, present := tool["external_web_access"]; present && external != nil {
		allowed, ok := external.(bool)
		if !ok {
			return nil, &AdapterError{Status: 400, Message: "external_web_access must be a boolean", Context: "tools.external_web_access"}
		}
		if !allowed {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.external_web_access"}
		}
	}
	if rawBudget, present := tool["return_token_budget"]; present && rawBudget != nil {
		budget, ok := rawBudget.(string)
		if !ok {
			return nil, &AdapterError{Status: 400, Message: "return_token_budget must be a string", Context: "tools.return_token_budget"}
		}
		if strings.TrimSpace(budget) != "default" {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.return_token_budget"}
		}
	}
	if rawContentTypes, present := tool["search_content_types"]; present && rawContentTypes != nil {
		contentTypes, ok := anyStringSlice(rawContentTypes)
		if !ok {
			return nil, &AdapterError{Status: 400, Message: "search_content_types must be an array of strings", Context: "tools.search_content_types"}
		}
		for _, contentType := range contentTypes {
			if contentType != "text" {
				return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.search_content_types"}
			}
		}
	}
	if tool["image_settings"] != nil {
		return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.image_settings"}
	}
	if rawFilters, present := tool["filters"]; present && rawFilters != nil {
		filters, ok := rawFilters.(map[string]any)
		if !ok {
			return nil, &AdapterError{Status: 400, Message: "web search filters must be an object", Context: "tools.filters"}
		}
		if toolType == "web_search_preview" && len(filters) > 0 {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.filters"}
		}
		for key := range filters {
			if key != "allowed_domains" && key != "blocked_domains" {
				return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.filters." + key}
			}
		}
		var err error
		config.AllowedDomains, err = validatedDomains(filters["allowed_domains"])
		if err != nil {
			return nil, err
		}
		config.BlockedDomains, err = validatedDomains(filters["blocked_domains"])
		if err != nil {
			return nil, err
		}
	}
	if rawLocation, present := tool["user_location"]; present && rawLocation != nil {
		location, ok := rawLocation.(map[string]any)
		if !ok {
			return nil, &AdapterError{Status: 400, Message: "web search user_location must be an object", Context: "tools.user_location"}
		}
		for key := range location {
			switch key {
			case "type", "country", "city", "region", "timezone":
			default:
				return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.user_location." + key}
			}
		}
		if kind := strings.TrimSpace(stringValue(location["type"])); kind != "" && kind != "approximate" {
			return nil, &AdapterError{Status: 400, Message: "invalid web search user location", Context: "tools.user_location.type"}
		}
		config.UserCountry = strings.ToUpper(strings.TrimSpace(stringValue(location["country"])))
		if config.UserCountry != "" && len(config.UserCountry) != 2 {
			return nil, &AdapterError{Status: 400, Message: "country must be a two-letter ISO code", Context: "tools.user_location.country"}
		}
		config.UserCity = truncateString(stringValue(location["city"]), 256)
		config.UserRegion = truncateString(stringValue(location["region"]), 256)
		config.UserTimezone = truncateString(stringValue(location["timezone"]), 128)
	}
	return validateSearchDomains(config)
}

func validatedDomains(value any) ([]string, error) {
	values, ok := anyStringSlice(value)
	if !ok && value != nil {
		return nil, &AdapterError{Status: 400, Message: "web search domains must be strings", Context: "tools.filters"}
	}
	if len(values) > 100 {
		return nil, &AdapterError{Status: 400, Message: "web search domain filter cannot exceed 100 entries", Context: "tools.filters"}
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		domain := strings.ToLower(strings.TrimSpace(value))
		if domain == "" || strings.Contains(domain, "://") || strings.ContainsAny(domain, "/?#") || len(domain) > 253 {
			return nil, &AdapterError{Status: 400, Message: "invalid web search domain", Context: "tools.filters"}
		}
		out = append(out, domain)
	}
	return out, nil
}

func anyStringSlice(value any) ([]string, bool) {
	switch values := value.(type) {
	case nil:
		return nil, true
	case []string:
		return append([]string(nil), values...), true
	case []any:
		out := make([]string, 0, len(values))
		for _, raw := range values {
			text, ok := raw.(string)
			if !ok {
				return nil, false
			}
			out = append(out, text)
		}
		return out, true
	default:
		return nil, false
	}
}

func truncateString(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	return strings.ToValidUTF8(value[:max], "") // no part of a character at the end
}

func chatToolFromResponsesTool(tool any) (map[string]any, error) {
	m, ok := tool.(map[string]any)
	if !ok {
		return nil, &AdapterError{Status: 400, Message: "tool must be an object", Context: "tools"}
	}
	switch stringValue(m["type"]) {
	case "custom":
		if err := validateCustomTool(m); err != nil {
			return nil, err
		}
		// Internal chat projection only. Only the exact native declaration
		// may leave the gateway; dispatch refuses all non-native candidates.
		return normalizeChatFunctionTool(map[string]any{"name": m["name"], "description": m["description"]})
	case "web_search", "web_search_preview":
		if _, err := parseResponsesWebSearchTool(m); err != nil {
			return nil, err
		}
		return trustedRouterWebSearchFunctionTool(m), nil
	case "function":
	default:
		return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tools.type"}
	}
	if fn, ok := m["function"].(map[string]any); ok {
		return normalizeChatFunctionTool(fn)
	}
	fn := map[string]any{}
	for _, key := range []string{"name", "description", "parameters", "strict"} {
		if value, ok := m[key]; ok {
			fn[key] = value
		}
	}
	return normalizeChatFunctionTool(fn)
}

func trustedRouterWebSearchFunctionTool(tool map[string]any) map[string]any {
	description := "Search the live web when current or sourced information is needed. Use a concise standalone search query."
	if location, ok := tool["user_location"].(map[string]any); ok {
		parts := []string{}
		for _, key := range []string{"city", "region", "country", "timezone"} {
			if value := strings.TrimSpace(stringValue(location[key])); value != "" {
				parts = append(parts, value)
			}
		}
		if len(parts) > 0 {
			description += " Approximate user location: " + strings.Join(parts, ", ") + "."
		}
	}
	return map[string]any{
		"type": "function",
		"function": map[string]any{
			"name":        TrustedRouterWebSearchFunction,
			"description": description,
			"strict":      true,
			"parameters": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "A standalone web search query."},
				},
				"required": []string{"query"},
			},
		},
	}
}

func normalizeChatFunctionTool(fn map[string]any) (map[string]any, error) {
	name := strings.TrimSpace(stringValue(fn["name"]))
	if name == "" {
		return nil, &AdapterError{Status: 400, Message: "function tool name is required", Context: "tools.function.name"}
	}
	if name == TrustedRouterWebSearchFunction {
		return nil, &AdapterError{Status: 501, Message: "reserved function name", Context: "tools.function.name"}
	}
	normalized := map[string]any{"name": name}
	if description := stringValue(fn["description"]); description != "" {
		normalized["description"] = description
	}
	if parameters, ok := fn["parameters"].(map[string]any); ok && len(parameters) > 0 {
		normalized["parameters"] = parameters
	} else {
		normalized["parameters"] = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	if strict, ok := fn["strict"].(bool); ok {
		normalized["strict"] = strict
	}
	return map[string]any{"type": "function", "function": normalized}, nil
}

func ChatToolChoiceFromResponses(choice any) (any, error) {
	switch value := choice.(type) {
	case nil:
		return nil, nil
	case string:
		switch value {
		case "", "auto", "none", "required":
			return value, nil
		default:
			return nil, &AdapterError{Status: 400, Message: "invalid tool_choice", Context: "tool_choice"}
		}
	case map[string]any:
		choiceType := stringValue(value["type"])
		if choiceType == "custom" {
			if name := stringValue(value["name"]); len(value) == 2 && providerFunctionName.MatchString(name) {
				return map[string]any{"type": "function", "function": map[string]any{"name": name}}, nil
			}
			return nil, customError("tool_choice", "invalid custom tool_choice")
		}
		if choiceType == "web_search" || choiceType == "web_search_preview" {
			return map[string]any{
				"type":     "function",
				"function": map[string]any{"name": TrustedRouterWebSearchFunction},
			}, nil
		}
		if choiceType != "function" {
			return nil, &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "tool_choice"}
		}
		name := stringValue(value["name"])
		if name == "" {
			if fn, ok := value["function"].(map[string]any); ok {
				name = stringValue(fn["name"])
			}
		}
		if strings.TrimSpace(name) == "" {
			return nil, &AdapterError{Status: 400, Message: "function tool_choice name is required", Context: "tool_choice.name"}
		}
		return map[string]any{
			"type":     "function",
			"function": map[string]any{"name": name},
		}, nil
	default:
		return nil, &AdapterError{Status: 400, Message: "invalid tool_choice", Context: "tool_choice"}
	}
}

func responseTextConfig(textConfig map[string]any) map[string]any {
	if len(textConfig) == 0 {
		return map[string]any{"format": map[string]any{"type": "text"}}
	}
	if _, ok := textConfig["format"]; ok {
		return textConfig
	}
	return map[string]any{"format": map[string]any{"type": "text"}}
}

func validateTruncation(value json.RawMessage) error {
	if !presentNonNull(value) {
		return nil
	}
	var truncation string
	if err := json.Unmarshal(value, &truncation); err != nil {
		return &AdapterError{Status: 400, Message: "truncation must be a string", Context: "truncation"}
	}
	if truncation == "" || truncation == "disabled" {
		return nil
	}
	return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "truncation"}
}

func validateResponsesInput(raw json.RawMessage) error {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	return validateResponsesInputValue(parsed)
}

func validateResponsesInputValue(value any) error {
	switch v := value.(type) {
	case map[string]any:
		t := stringValue(v["type"])
		switch {
		case strings.Contains(t, "file"):
			return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "file"}
		case strings.Contains(t, "audio"):
			return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "audio"}
		case strings.Contains(t, "video"):
			return &AdapterError{Status: 501, Message: "not_supported_in_alpha", Context: "video"}
		}
		for _, child := range v {
			if err := validateResponsesInputValue(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := validateResponsesInputValue(child); err != nil {
				return err
			}
		}
	}
	return nil
}

// PolyphemusModel is the only model that reads the `polyphemus` request object.
const PolyphemusModel = "trustedrouter/polyphemus-1.0"

// validatePolyphemusFields checks the raw JSON before struct decoding, which would
// drop unknown keys, turn `null` into "omitted", and report a wrong type as a
// generic "invalid JSON". Every rejection names its field.
func validatePolyphemusFields(value json.RawMessage) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(value, &raw); err != nil || raw == nil {
		return &AdapterError{Status: 400, Message: "polyphemus must be an object", Context: "polyphemus"}
	}
	for key, field := range raw {
		switch key {
		case "x_perf":
			var text string
			var number float64
			if isJSONNull(field) || (json.Unmarshal(field, &text) != nil && (!isJSONNumber(field) || json.Unmarshal(field, &number) != nil)) {
				return &AdapterError{Status: 400, Message: "polyphemus.x_perf must be a number from 0.1 to 1 or a model id", Context: "polyphemus.x_perf"}
			}
		case "model_zoo":
			var text string
			if isJSONNull(field) || json.Unmarshal(field, &text) != nil {
				return &AdapterError{Status: 400, Message: "polyphemus.model_zoo must be comma-separated model patterns", Context: "polyphemus.model_zoo"}
			}
		default:
			return unknownRequestParameter("polyphemus." + key)
		}
	}
	return nil
}

func isJSONNull(value json.RawMessage) bool {
	return strings.TrimSpace(string(value)) == "null"
}

func isJSONNumber(value json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(value))
	return trimmed != "" && (trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9'))
}

func validatePolyphemusOptions(req *types.OpenAIResponsesRequest) error {
	if req.Polyphemus == nil {
		return nil
	}
	if req.Model != PolyphemusModel {
		return &AdapterError{Status: 400, Message: "polyphemus options apply only to model " + PolyphemusModel, Context: "polyphemus"}
	}
	options := *req.Polyphemus
	if options.XPerf == nil {
		options.XPerf = types.MaxPolyphemusXPerf // any valid value; only model_zoo is checked here
	}
	switch field := options.Validate(); field {
	case "":
		return nil
	case "x_perf":
		return &AdapterError{Status: 400, Message: "polyphemus.x_perf must be a number from 0.1 to 1 or a model id", Context: "polyphemus.x_perf"}
	default:
		return &AdapterError{Status: 400, Message: "polyphemus.model_zoo must be comma-separated model patterns", Context: "polyphemus." + field}
	}
}

// PolyphemusOptionsFromRaw builds the options from the same raw map that
// validateResponsesFields checked, so validation and use cannot disagree about
// duplicate keys, key case or null. The struct field is never JSON-decoded.
func PolyphemusOptionsFromRaw(raw map[string]json.RawMessage) (*types.PolyphemusOptions, error) {
	value, ok := raw["polyphemus"]
	if !ok {
		return nil, nil
	}
	if err := validatePolyphemusFields(value); err != nil {
		return nil, err
	}
	var members map[string]json.RawMessage
	_ = json.Unmarshal(value, &members)
	options := &types.PolyphemusOptions{}
	if field, ok := members["x_perf"]; ok {
		var text string
		if json.Unmarshal(field, &text) == nil {
			options.XPerf = text
		} else {
			var number float64
			_ = json.Unmarshal(field, &number)
			options.XPerf = number
		}
	}
	if field, ok := members["model_zoo"]; ok {
		_ = json.Unmarshal(field, &options.ModelZoo)
	}
	return options, nil
}
