//go:build llm_multi

package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// vertexGeminiClient serves TrustedRouter google-vertex traffic through
// Vertex AI, so usage bills to normal GCP billing/credits instead of the
// separate AI Studio Gemini API prepay balance. BYOK Gemini requests are still
// intercepted by invokeBYOKStreaming before this client runs.
type vertexGeminiClient struct {
	auth *gcpClient
}

func newVertexGemini(_ *qtypes.BootstrapData) *vertexGeminiClient {
	projectID := os.Getenv("QUILL_GCP_PROJECT_ID")
	region := os.Getenv("QUILL_GEMINI_VERTEX_REGION")
	if region == "" {
		region = "global"
	}
	return &vertexGeminiClient{
		auth: &gcpClient{
			projectID: projectID,
			region:    region,
			httpc:     defaultHTTPClient(),
		},
	}
}

func (c *vertexGeminiClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	if handled, err := invokeBYOKStreaming(ctx, req, body, out, firstOptions(options)); handled {
		return err
	}
	token, err := c.auth.fetchToken(ctx)
	if err != nil {
		return err
	}
	option := firstOptions(options)
	modelID := directModelID("google-vertex", req.Model, option.UpstreamModel)
	payload, err := vertexGeminiPayload(ctx, req, body, modelID)
	if err != nil {
		return err
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("llm/vertex-gemini: marshal body: %w", err)
	}
	url := fmt.Sprintf(
		"https://%s/v1/projects/%s/locations/%s/publishers/google/models/%s:streamGenerateContent?alt=sse",
		c.auth.vertexHost(), c.auth.projectID, c.auth.region, modelID,
	)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	httpReq.Header.Set("User-Agent", "TrustedRouter/1.0")

	resp, err := streamhttp.Do(c.auth.httpc, httpReq)
	if err != nil {
		return fmt.Errorf("llm/vertex-gemini: invoke: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if readErr != nil {
			return fmt.Errorf("llm/vertex-gemini: read error body: %w", readErr)
		}
		return &upstreamHTTPError{status: resp.StatusCode, body: string(errBody)}
	}
	upstreamerror.Open(out)
	// Requests opting into fragments require a terminal event: never turn a
	// truncated argument stream into a successful tool call.
	return translateGeminiStreamToAnthropicMode(resp.Body, out, vertexStreamsToolArgs(payload))
}

// BuildGeminiRequestShape exposes the production native projection for
// authorization-versus-wire checks at the orchestration boundary.
func BuildGeminiRequestShape(ctx context.Context, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, modelID string) (map[string]any, error) {
	return vertexGeminiPayload(ctx, req, body, modelID)
}

func vertexGeminiPayload(
	ctx context.Context, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, modelID string,
) (map[string]any, error) {
	id := strings.TrimPrefix(strings.ToLower(modelID), "google/")
	streamArgs := req.Stream && strings.HasPrefix(id, "gemini-") && geminiVersionAtLeast(id, 3, 0) &&
		!strings.HasPrefix(id, "gemini-3.1-flash-lite") && !vertexGeminiImageModel(id) && !req.ImageGeneration
	return geminiPayload(ctx, req, body, modelID, streamArgs)
}

func vertexStreamsToolArgs(payload map[string]any) bool {
	config, _ := payload["toolConfig"].(map[string]any)
	calling, _ := config["functionCallingConfig"].(map[string]any)
	return calling["streamFunctionCallArguments"] == true
}

func geminiPayload(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	modelID string,
	streamArgs bool,
) (map[string]any, error) {
	if body != nil && body.NativeContent {
		// The Messages shim retains Anthropic client tool blocks. Reuse the
		// client-tool projection while keeping Gemini's image handling intact.
		copy := *req
		copy.Messages = make([]qtypes.OpenAIChatMessage, 0, len(req.Messages))
		for _, message := range req.Messages {
			converted, ok := openAICompatibleToolMessages(qtypes.AnthropicMessage{Role: message.Role, Content: message.Content})
			if !ok {
				copy.Messages = append(copy.Messages, message)
				continue
			}
			for _, chat := range converted {
				projected := qtypes.OpenAIChatMessage{Role: chat.Role, Content: chat.Content, ToolCallID: chat.ToolCallID}
				for _, call := range chat.ToolCalls {
					function, ok := call["function"].(map[string]any)
					if !ok {
						continue
					}
					projected.ToolCalls = append(projected.ToolCalls, qtypes.OpenAIToolCall{
						ID: stringValue(call["id"]), Type: "function",
						Function: qtypes.OpenAIToolFunction{Name: stringValue(function["name"]), Arguments: stringValue(function["arguments"])},
					})
				}
				copy.Messages = append(copy.Messages, projected)
			}
		}
		req = &copy
	}
	contents := make([]map[string]any, 0, len(req.Messages))
	systemParts := make([]map[string]any, 0, 1)
	toolNameByID := map[string]string{}
	for _, message := range req.Messages {
		var emptied bool
		message.Content, emptied = withoutProviderHistory(message.Content)
		if emptied && len(message.ToolCalls) == 0 {
			continue
		}
		role := strings.TrimSpace(strings.ToLower(message.Role))
		switch role {
		case "system", "developer":
			parts, err := vertexGeminiParts(ctx, message.Content)
			if err != nil {
				return nil, err
			}
			systemParts = append(systemParts, parts...)
		case "tool", "function":
			// OpenAI tool result -> Gemini functionResponse part. Gemini needs
			// the function NAME; OpenAI tool messages only carry tool_call_id, so
			// correlate it from the assistant tool_calls seen earlier.
			cleanID, _ := geminiSplitToolID(message.ToolCallID)
			name := toolNameByID[cleanID]
			if name == "" {
				name = strings.TrimSpace(message.Name)
			}
			if name == "" {
				name = "tool"
			}
			frPart := map[string]any{
				"functionResponse": map[string]any{
					"name":     name,
					"response": map[string]any{"result": qtypes.ContentText(message.Content)},
				},
			}
			// Gemini requires the N functionResponses answering a parallel-call
			// turn (N functionCalls in one model content) to be GROUPED in ONE
			// user content — else "number of function response parts [must] equal
			// the number of function call parts" (400). Merge consecutive tool
			// results into the previous functionResponse content.
			if n := len(contents); n > 0 && isGeminiFunctionResponseContent(contents[n-1]) {
				contents[n-1]["parts"] = append(contents[n-1]["parts"].([]map[string]any), frPart)
			} else {
				contents = append(contents, map[string]any{
					"role":  "user",
					"parts": []map[string]any{frPart},
				})
			}
		case "assistant", "model":
			// Any text plus assistant tool_calls -> Gemini functionCall parts.
			parts := make([]map[string]any, 0, 1+len(message.ToolCalls))
			if text := qtypes.ContentText(message.Content); strings.TrimSpace(text) != "" {
				parts = append(parts, map[string]any{"text": text})
			}
			for _, call := range message.ToolCalls {
				cleanID, signature := geminiSplitToolID(call.ID)
				toolNameByID[cleanID] = call.Function.Name
				part := map[string]any{
					"functionCall": map[string]any{
						"name": call.Function.Name,
						"args": geminiToolArgs(call.Function.Arguments),
					},
				}
				// Gemini 3.x rejects a history functionCall with no thought_signature.
				// Echo the real one when we captured it (solo Gemini round-trip); else
				// attach a valid-base64 placeholder so cross-model histories (Fusion
				// panels replaying another model's tool calls) are accepted.
				if signature == "" {
					signature = geminiPlaceholderSignature
				}
				part["thoughtSignature"] = signature
				parts = append(parts, part)
			}
			if len(parts) == 0 {
				parts = append(parts, map[string]any{"text": ""})
			}
			contents = append(contents, map[string]any{"role": "model", "parts": parts})
		default:
			parts, err := vertexGeminiParts(ctx, message.Content)
			if err != nil {
				return nil, err
			}
			contents = append(contents, map[string]any{"role": "user", "parts": parts})
		}
	}
	if len(contents) == 0 {
		contents = append(contents, map[string]any{"role": "user", "parts": []map[string]any{{"text": ""}}})
	}
	payload := map[string]any{"contents": contents}
	if len(systemParts) > 0 {
		payload["systemInstruction"] = map[string]any{"parts": systemParts}
	}

	generationConfig := map[string]any{}
	if body != nil && body.MaxTokens > 0 {
		generationConfig["maxOutputTokens"] = body.MaxTokens
	}
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		generationConfig["maxOutputTokens"] = *req.MaxTokens
	}
	// Gemini 3.6+ fixes sampling and upcoming models reject custom values;
	// see applyGeminiParameterContract.
	fixedSampling := geminiDropsSamplingParameters(modelID)
	if req.Temperature != nil && !fixedSampling {
		generationConfig["temperature"] = *req.Temperature
	}
	if req.TopP != nil && !fixedSampling {
		generationConfig["topP"] = *req.TopP
	}
	if stops := req.StopSequences(); len(stops) > 0 {
		generationConfig["stopSequences"] = stops
	} else if body != nil && len(body.StopSequences) > 0 {
		generationConfig["stopSequences"] = append([]string(nil), body.StopSequences...)
	}
	if req.FrequencyPenalty != nil {
		generationConfig["frequencyPenalty"] = *req.FrequencyPenalty
	}
	if req.PresencePenalty != nil {
		generationConfig["presencePenalty"] = *req.PresencePenalty
	}
	if req.Seed != nil {
		generationConfig["seed"] = *req.Seed
	}
	if body != nil && body.TopK != nil && !fixedSampling {
		generationConfig["topK"] = *body.TopK
	}
	if req.ImageGeneration {
		// The normalized image route promises an image-only result. Gemini's
		// current GenerateContent contract configures that through responseFormat
		// (not the older preview-only imageConfig spelling).
		if req.InternalOutputTokenLimit <= 0 {
			delete(generationConfig, "maxOutputTokens")
		}
		generationConfig["responseModalities"] = []string{"IMAGE"}
		generationConfig["candidateCount"] = 1
		image := map[string]any{
			"imageSize":   geminiImageSize(req.ImageResolution),
			"aspectRatio": geminiImageAspectRatio(req.ImageAspectRatio),
			"mimeType":    "IMAGE_JPEG",
		}
		generationConfig["responseFormat"] = map[string]any{"image": image}
	} else if vertexGeminiImageModel(modelID) {
		// Gemini counts generated image data against maxOutputTokens. Common
		// chat SDK defaults such as 128 or 1024 can therefore return HTTP 200
		// with an empty image. Let the image model choose its native output
		// budget for ordinary calls. Funded inner calls must retain their
		// explicit total even when the selected model can emit images.
		if req.InternalOutputTokenLimit <= 0 {
			delete(generationConfig, "maxOutputTokens")
		}
		generationConfig["responseModalities"] = []string{"TEXT", "IMAGE"}
		generationConfig["candidateCount"] = 1
	}
	if thinkingConfig := vertexGeminiThinkingConfig(modelID, req); thinkingConfig != nil {
		generationConfig["thinkingConfig"] = thinkingConfig
	}
	applyVertexGeminiResponseFormat(generationConfig, req.ResponseFormat)
	if len(generationConfig) > 0 {
		payload["generationConfig"] = generationConfig
	}
	if toolDecls := geminiToolsFromChat(req.Tools); len(toolDecls) > 0 {
		payload["tools"] = []map[string]any{{"functionDeclarations": toolDecls}}
		toolConfig := geminiToolConfig(req.ToolChoice)
		if streamArgs {
			if toolConfig == nil {
				toolConfig = map[string]any{"functionCallingConfig": map[string]any{}}
			}
			calling := toolConfig["functionCallingConfig"].(map[string]any)
			if calling["mode"] != "NONE" {
				calling["streamFunctionCallArguments"] = true
			}
		}
		if toolConfig != nil {
			payload["toolConfig"] = toolConfig
		}
	}
	return payload, nil
}

func geminiImageSize(size string) string {
	switch size {
	case "512":
		return "IMAGE_SIZE_FIVE_TWELVE"
	case "2K":
		return "IMAGE_SIZE_TWO_K"
	case "4K":
		return "IMAGE_SIZE_FOUR_K"
	default:
		return "IMAGE_SIZE_ONE_K"
	}
}

func geminiImageAspectRatio(aspectRatio string) string {
	return map[string]string{
		"1:1": "ASPECT_RATIO_ONE_BY_ONE", "1:4": "ASPECT_RATIO_ONE_BY_FOUR",
		"1:8": "ASPECT_RATIO_ONE_BY_EIGHT", "2:3": "ASPECT_RATIO_TWO_BY_THREE",
		"3:2": "ASPECT_RATIO_THREE_BY_TWO", "3:4": "ASPECT_RATIO_THREE_BY_FOUR",
		"4:1": "ASPECT_RATIO_FOUR_BY_ONE", "4:3": "ASPECT_RATIO_FOUR_BY_THREE",
		"4:5": "ASPECT_RATIO_FOUR_BY_FIVE", "5:4": "ASPECT_RATIO_FIVE_BY_FOUR",
		"8:1": "ASPECT_RATIO_EIGHT_BY_ONE", "9:16": "ASPECT_RATIO_NINE_BY_SIXTEEN",
		"16:9": "ASPECT_RATIO_SIXTEEN_BY_NINE", "21:9": "ASPECT_RATIO_TWENTY_ONE_BY_NINE",
	}[aspectRatio]
}

// geminiToolsFromChat converts OpenAI-style function tools into Gemini
// functionDeclarations. Non-function tool types are skipped.
func geminiToolsFromChat(tools []any) []map[string]any {
	out := make([]map[string]any, 0, len(tools))
	for _, tool := range tools {
		m, ok := tool.(map[string]any)
		if !ok || stringValue(m["type"]) != "function" {
			continue
		}
		fn, ok := m["function"].(map[string]any)
		if !ok {
			continue
		}
		name := strings.TrimSpace(stringValue(fn["name"]))
		if name == "" {
			continue
		}
		decl := map[string]any{"name": name}
		if desc := stringValue(fn["description"]); desc != "" {
			decl["description"] = desc
		}
		if params, ok := fn["parameters"].(map[string]any); ok && len(params) > 0 {
			decl["parameters"] = sanitizeGeminiSchema(params)
		}
		out = append(out, decl)
	}
	return out
}

// geminiToolConfig maps an OpenAI tool_choice string to Gemini's
// functionCallingConfig mode. Returns nil for unrecognized / absent choices
// (Gemini defaults to AUTO).
func geminiToolConfig(toolChoice any) map[string]any {
	choice, ok := toolChoice.(string)
	if !ok {
		return nil
	}
	mode := ""
	switch strings.ToLower(strings.TrimSpace(choice)) {
	case "none":
		mode = "NONE"
	case "required", "any":
		mode = "ANY"
	case "auto":
		mode = "AUTO"
	}
	if mode == "" {
		return nil
	}
	return map[string]any{"functionCallingConfig": map[string]any{"mode": mode}}
}

// geminiToolArgs parses an OpenAI tool_call arguments JSON string into the
// object Gemini's functionCall.args expects.
func geminiToolArgs(arguments string) map[string]any {
	arguments = strings.TrimSpace(arguments)
	if arguments == "" {
		return map[string]any{}
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(arguments), &parsed); err != nil || parsed == nil {
		return map[string]any{}
	}
	return parsed
}

func vertexGeminiParts(ctx context.Context, content any) ([]map[string]any, error) {
	if blocks, ok := content.([]map[string]any); ok {
		items := make([]any, len(blocks))
		for i, block := range blocks {
			items[i] = block
		}
		content = items
	}
	switch value := content.(type) {
	case nil:
		return []map[string]any{{"text": ""}}, nil
	case string:
		return []map[string]any{{"text": value}}, nil
	case []qtypes.ChatContentPart:
		return vertexGeminiTypedParts(ctx, value)
	case []any:
		parts := make([]qtypes.ChatContentPart, 0, len(value))
		for _, item := range value {
			part, err := chatPartFromAny(item)
			if err != nil {
				return nil, err
			}
			parts = append(parts, part)
		}
		return vertexGeminiTypedParts(ctx, parts)
	default:
		return []map[string]any{{"text": fmt.Sprint(value)}}, nil
	}
}

func vertexGeminiTypedParts(ctx context.Context, parts []qtypes.ChatContentPart) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(parts))
	for _, part := range parts {
		switch part.Type {
		case "", "text", "input_text":
			if part.Text != "" {
				out = append(out, map[string]any{"text": part.Text})
			}
		case "image_url", "input_image":
			if part.ImageURL == nil || strings.TrimSpace(part.ImageURL.URL) == "" {
				return nil, fmt.Errorf("llm/vertex-gemini: image_url is required")
			}
			inline, err := vertexGeminiInlineData(ctx, part.ImageURL.URL)
			if err != nil {
				return nil, err
			}
			out = append(out, map[string]any{"inlineData": inline})
		default:
			return nil, &contentInputError{kind: part.Type}
		}
	}
	if len(out) == 0 {
		out = append(out, map[string]any{"text": ""})
	}
	return out, nil
}

func vertexGeminiInlineData(ctx context.Context, rawURL string) (map[string]any, error) {
	mediaType, data, err := loadImageBytes(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	normalizedType, normalizedData, err := normalizeImageBytes(mediaType, data)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"mimeType": normalizedType,
		"data":     base64.StdEncoding.EncodeToString(normalizedData),
	}, nil
}

func vertexGeminiImageModel(modelID string) bool {
	modelID = strings.ToLower(modelID)
	return strings.Contains(modelID, "image") || strings.TrimPrefix(modelID, "google/") == "gemini-nano-banana-3"
}

func vertexGeminiThinkingConfig(modelID string, req *qtypes.OpenAIChatRequest) (config map[string]any) {
	// Preserve model-specific effort/level mapping, but constrain numeric
	// budgets (including dynamic thinking) to a funded inner total.
	defer func() {
		if req != nil && req.InternalOutputTokenLimit > 0 {
			if budget, ok := config["thinkingBudget"].(int); ok && (budget < 0 || budget >= req.InternalOutputTokenLimit) {
				config["thinkingBudget"] = req.InternalOutputTokenLimit - 1
			}
		}
	}()
	modelID = strings.ToLower(modelID)
	is25 := strings.HasPrefix(modelID, "gemini-2.5")
	// Explicit numeric thinking budget (OpenRouter-style `reasoning.max_tokens`),
	// exposing Gemini's native thinkingBudget so a caller can request full
	// reasoning instead of the cost-conscious default. -1 = dynamic (the model
	// thinks as much as it needs, up to its max); 0 = off; N = a token budget.
	// Gemini 2.5 takes a token budget; Gemini 3+ takes a level, so map there.
	if budget, ok := vertexGeminiThinkingBudget(req); ok && !vertexGeminiImageModel(modelID) {
		if is25 {
			return map[string]any{"thinkingBudget": budget}
		}
		if budget == 0 {
			return map[string]any{"thinkingLevel": "low"}
		}
		return map[string]any{"thinkingLevel": "high"}
	}
	if effort := vertexGeminiReasoningEffort(req); effort != "" && !vertexGeminiImageModel(modelID) {
		if is25 {
			// Match Google's documented OpenAI compatibility mapping.
			budgets := map[string]int{"none": 0, "off": 0, "disabled": 0, "disable": 0,
				"minimal": 1024, "low": 1024, "medium": 8192, "high": 24576}
			if budget, ok := budgets[effort]; ok {
				return map[string]any{"thinkingBudget": budget}
			}
		}
		switch effort {
		case "none", "off", "disable", "disabled":
			return map[string]any{"thinkingLevel": "low"}
		case "minimal":
			if strings.Contains(modelID, "pro") || geminiVersionAtLeast(modelID, 3, 7) {
				return map[string]any{"thinkingLevel": "low"}
			}
			return map[string]any{"thinkingLevel": "minimal"}
		case "low", "medium", "high":
			return map[string]any{"thinkingLevel": effort}
		}
	}
	if !strings.Contains(modelID, "flash") || vertexGeminiImageModel(modelID) {
		return nil
	}
	if is25 {
		return map[string]any{"thinkingBudget": 0}
	}
	return map[string]any{"thinkingLevel": geminiFlashDefaultThinkingLevel(modelID)}
}

// vertexGeminiThinkingBudget reads an explicit thinking-token budget from the
// request's `reasoning` object: OpenRouter-style `reasoning.max_tokens`, or the
// aliases `thinking_budget` / `budget_tokens`. Returns (budget, true) when one
// is set. This is the path to Gemini's native thinkingBudget; -1 requests
// dynamic (full) thinking, which is what reproduces the labs' thinking-mode scores.
func vertexGeminiThinkingBudget(req *qtypes.OpenAIChatRequest) (int, bool) {
	if req == nil {
		return 0, false
	}
	reasoning, ok := req.Reasoning.(map[string]any)
	if !ok {
		return 0, false
	}
	for _, key := range []string{"max_tokens", "thinking_budget", "budget_tokens"} {
		if raw, present := reasoning[key]; present {
			if n, ok := vertexGeminiToInt(raw); ok {
				return n, true
			}
		}
	}
	return 0, false
}

func vertexGeminiReasoningEffort(req *qtypes.OpenAIChatRequest) string {
	if req == nil {
		return ""
	}
	if effort := strings.TrimSpace(strings.ToLower(req.ReasoningEffort)); effort != "" {
		return effort
	}
	reasoning, ok := req.Reasoning.(map[string]any)
	if !ok {
		return ""
	}
	effort, _ := reasoning["effort"].(string)
	return strings.TrimSpace(strings.ToLower(effort))
}

func applyVertexGeminiResponseFormat(config map[string]any, responseFormat map[string]any) {
	if len(responseFormat) == 0 {
		return
	}
	formatType, _ := responseFormat["type"].(string)
	switch formatType {
	case "json_object":
		config["responseMimeType"] = "application/json"
	case "json_schema":
		schemaBlock, _ := responseFormat["json_schema"].(map[string]any)
		schema, _ := schemaBlock["schema"].(map[string]any)
		if schema != nil {
			config["responseMimeType"] = "application/json"
			config["responseSchema"] = sanitizeGeminiSchema(schema)
		}
	}
}

func sanitizeGeminiSchema(schema map[string]any) map[string]any {
	allowed := map[string]struct{}{
		"type":             {},
		"properties":       {},
		"items":            {},
		"required":         {},
		"enum":             {},
		"description":      {},
		"nullable":         {},
		"minimum":          {},
		"maximum":          {},
		"minLength":        {},
		"maxLength":        {},
		"minItems":         {},
		"maxItems":         {},
		"propertyOrdering": {},
	}
	out := make(map[string]any, len(schema))
	for key, value := range schema {
		if _, ok := allowed[key]; !ok {
			continue
		}
		switch key {
		case "properties":
			props, ok := value.(map[string]any)
			if !ok {
				continue
			}
			clean := make(map[string]any, len(props))
			for name, rawProp := range props {
				if prop, ok := rawProp.(map[string]any); ok {
					clean[name] = sanitizeGeminiSchema(prop)
				}
			}
			out[key] = clean
		case "items":
			if item, ok := value.(map[string]any); ok {
				out[key] = sanitizeGeminiSchema(item)
			}
		default:
			out[key] = value
		}
	}
	return out
}

func translateGeminiStreamToAnthropic(r io.Reader, w io.Writer) error {
	return translateGeminiStreamToAnthropicMode(r, w, false)
}

func translateGeminiStreamToAnthropicMode(r io.Reader, w io.Writer, strict bool) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 64<<20)

	stopReason := "end_turn"
	var usage *openAIStreamUsage
	tools := geminiToolStream{index: 1} // index 0 is reserved for text
	sawTool := false
	sawTerminal := false
	var errorTail string
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			if line == "" {
				errorTail = ""
			}
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		if err := upstreamerror.CheckLine(payload, &errorTail); err != nil {
			return err
		}
		delta, calls, reason, chunkUsage, err := geminiChunkDelta(payload)
		if err != nil {
			if strict || tools.args != nil {
				return fmt.Errorf("llm/vertex-gemini-stream: malformed event: %w", err)
			}
			continue
		}
		if chunkUsage != nil {
			usage = chunkUsage
		}
		if delta != "" {
			if err := writeAnthropicTextDelta(w, delta); err != nil {
				return err
			}
		}
		for _, call := range calls {
			sawTool = true
			if err := tools.write(w, call); err != nil {
				return err
			}
		}
		if reason != "" {
			if tools.args != nil {
				return fmt.Errorf("llm/vertex-gemini-stream: incomplete function call at finish reason")
			}
			sawTerminal = true
			stopReason = mapGeminiFinishReason(reason)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("llm/vertex-gemini-stream: scan: %w", err)
	}
	if strict && !sawTerminal {
		return fmt.Errorf("llm/vertex-gemini-stream: truncated before terminal finish reason")
	}
	if tools.args != nil {
		return fmt.Errorf("llm/vertex-gemini-stream: incomplete function call at EOF")
	}
	// Gemini reports finishReason STOP even when it emitted a functionCall;
	// surface tool_use so the client/agentic loop sees the tool calls.
	if sawTool {
		stopReason = "tool_use"
	}
	return writeAnthropicStop(w, stopReason, usage, nil, nil, nil)
}

// geminiSignatureDelimiter stashes a Gemini-3 functionCall thought_signature
// inside the OpenAI tool_call id — the only field that survives the
// Gemini->Anthropic->OpenAI->(client)->Anthropic->Gemini round-trip. Gemini 3
// requires the signature echoed back on every functionCall in history (a 400
// otherwise), but OpenAI tool_calls have no field for it. ":" never appears in
// base64, so this delimiter cannot collide with a real signature.
const geminiSignatureDelimiter = "::gts::"

// geminiPlaceholderSignature is a valid-base64 sentinel attached to functionCall
// parts in history that carry NO real Gemini thought_signature. Gemini 3.x hard-
// rejects a functionCall in history with no thought_signature (400 "Function call
// is missing a thought_signature"), which broke the Fusion panel: it replays the
// caller's multi-turn tool history (run_shell calls synthesized by a DIFFERENT
// model / the fuser) to each Gemini panelist, so those calls never had a Gemini
// signature to echo. The field is TYPE_BYTES and Gemini validates only that it is
// syntactically base64 — it does NOT cryptographically verify the bytes on replay.
// Verified live against gemini-3.1-pro-preview and gemini-3.5-flash: no signature
// -> 400; non-base64 -> 400; ANY valid base64 ("skip", "AAAA") -> accepted and the
// model answers normally. Real signatures (solo Gemini path, encoded via
// geminiSignatureDelimiter in the tool id) always take precedence over this.
const geminiPlaceholderSignature = "c2tpcA==" // base64("skip")

func geminiSplitToolID(id string) (cleanID string, signature string) {
	if idx := strings.Index(id, geminiSignatureDelimiter); idx != -1 {
		return id[:idx], id[idx+len(geminiSignatureDelimiter):]
	}
	return id, ""
}

// isGeminiFunctionResponseContent reports whether a content is a user turn whose
// parts are all functionResponses (so the next tool result can be merged in).
func isGeminiFunctionResponseContent(content map[string]any) bool {
	if content["role"] != "user" {
		return false
	}
	parts, ok := content["parts"].([]map[string]any)
	if !ok || len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		if _, has := part["functionResponse"]; !has {
			return false
		}
	}
	return true
}

type geminiFunctionCall struct {
	Name         string
	Args         map[string]any
	PartialArgs  []geminiPartialArg
	WillContinue bool
	Signature    string `json:"-"`
}

func geminiChunkDelta(payload string) (string, []geminiFunctionCall, string, *openAIStreamUsage, error) {
	var chunk struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text             string
					Thought          bool
					ThoughtSignature string
					FunctionCall     *geminiFunctionCall
					Inline           *geminiInlineData `json:"inlineData"`
					InlineSnake      *geminiInlineData `json:"inline_data"`
				} `json:"parts"`
			} `json:"content"`
			FinishReason string `json:"finishReason"`
		} `json:"candidates"`
		// usageMetadata rides the final chunk. candidatesTokenCount
		// EXCLUDES thoughts; Vertex bills thoughts as output, so the
		// relayed output count is candidates+thoughts.
		UsageMetadata *struct {
			PromptTokenCount        int `json:"promptTokenCount"`
			CandidatesTokenCount    int `json:"candidatesTokenCount"`
			ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
			CachedContentTokenCount int `json:"cachedContentTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
		return "", nil, "", nil, err
	}
	var usage *openAIStreamUsage
	if meta := chunk.UsageMetadata; meta != nil && (meta.PromptTokenCount > 0 || meta.CandidatesTokenCount > 0) {
		usage = &openAIStreamUsage{
			PromptTokens:     meta.PromptTokenCount,
			CompletionTokens: meta.CandidatesTokenCount + meta.ThoughtsTokenCount,
			TotalTokens:      meta.PromptTokenCount + meta.CandidatesTokenCount + meta.ThoughtsTokenCount,
		}
		if meta.ThoughtsTokenCount > 0 {
			usage.CompletionTokensDetails = &openAIStreamUsageDetails{ReasoningTokens: meta.ThoughtsTokenCount}
		}
		if meta.CachedContentTokenCount > 0 {
			usage.PromptTokensDetails = &openAIPromptTokenDetails{CachedTokens: meta.CachedContentTokenCount}
		}
	}
	if len(chunk.Candidates) == 0 {
		return "", nil, "", usage, nil
	}
	var text strings.Builder
	var calls []geminiFunctionCall
	for _, part := range chunk.Candidates[0].Content.Parts {
		if part.Thought {
			continue
		}
		text.WriteString(part.Text)
		inline := part.Inline
		if inline == nil {
			inline = part.InlineSnake
		}
		if dataURL := inline.dataURL(); dataURL != "" {
			if text.Len() > 0 {
				text.WriteString("\n")
			}
			text.WriteString(dataURL)
		}
		if fc := part.FunctionCall; fc != nil {
			fc.Signature = part.ThoughtSignature
			calls = append(calls, *fc)
		}
	}
	return text.String(), calls, chunk.Candidates[0].FinishReason, usage, nil
}

type geminiInlineData struct {
	MimeType  string
	MimeSnake string `json:"mime_type"`
	Data      string
}

func (inline *geminiInlineData) dataURL() string {
	if inline == nil || inline.Data == "" {
		return ""
	}
	mimeType := inline.MimeType
	if mimeType == "" {
		mimeType = inline.MimeSnake
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	return "data:" + mimeType + ";base64," + inline.Data
}

func mapGeminiFinishReason(reason string) string {
	normalized := strings.ToUpper(strings.TrimSpace(reason))
	switch normalized {
	case "MAX_TOKENS", "RECITATION", "IMAGE_RECITATION":
		return "max_tokens"
	case "SAFETY", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "IMAGE_SAFETY", "IMAGE_PROHIBITED_CONTENT":
		return qtypes.SyntheticStopReasonContentFilter
	case "STOP":
		return "end_turn"
	default:
		if strings.HasPrefix(normalized, "IMAGE_") {
			if strings.Contains(normalized, "RECITATION") {
				return "max_tokens"
			}
			if strings.Contains(normalized, "SAFETY") ||
				strings.Contains(normalized, "BLOCKLIST") ||
				strings.Contains(normalized, "PROHIBITED_CONTENT") ||
				strings.Contains(normalized, "SPII") {
				return qtypes.SyntheticStopReasonContentFilter
			}
		}
		return "end_turn"
	}
}
