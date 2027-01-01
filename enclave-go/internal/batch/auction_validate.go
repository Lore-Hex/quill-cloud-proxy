package batch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	minAuctionLimitBPS            = 1
	maxAuctionLimitBPS            = 1_000_000
	minAuctionLifetimeSeconds     = 60
	maxAuctionLifetimeSeconds     = 28 * 24 * 60 * 60 // 2,419,200 seconds (28 days)
	auctionFinishWithinInstant    = "instant"
	auctionInstantFinishWithin    = "60s"
	auctionInstantLifetimeSeconds = minAuctionLifetimeSeconds

	auctionGradePrefix = "trustedrouter/"

	auctionOnDeadlineSpot   = "spot"
	auctionOnDeadlineCancel = "cancel"

	auctionMinPrivacyConfidential = "confidential"
	auctionMinPrivacyOpen         = "open"

	defaultAuctionMaxOutputTokens int64 = 4096
)

type auctionPoolConfig struct {
	Grade           string
	MaxPrice        string
	LimitBPS        int
	FinishWithin    string
	LifetimeSeconds int
	Instant         bool
	OnDeadline      string
	MinPrivacy      string
}

var auctionForbiddenTopLevelKeys = []string{
	"provider",
	"models",
	"plugins",
	"web_search_options",
	"audio",
	"deidentify",
	"previous_response_id",
	"conversation",
	"prompt",
	// Binding a caller's safety identifier takes a call to the control
	// plane, which a granted request never makes: the stored request could
	// not be run.
	"safety_identifier",
	// Routing is the grant's, and at the deadline the grade's.
	"route",
	"allow_fallbacks",
}

// auctionOpenForbiddenTopLevelKeys are refused as well in a batch whose
// min_privacy is "open". They ask a model to think, and on a Claude model a
// thinking budget raises the output limit the provider is sent above the one
// the request registered. On a spot run that extra output is charged too. Only
// an "open" batch can reach a Claude model, through an open grant or a spot
// run: confidential batches stay on the compiled confidential routes, which
// name none.
var auctionOpenForbiddenTopLevelKeys = []string{
	"reasoning",
	"reasoning_effort",
	"thinking",
	"enable_thinking",
	"chat_template_kwargs",
	"output_config",
}

var allAuctionOutputCapFields = []string{
	"max_tokens",
	"max_completion_tokens",
	"max_output_tokens",
}

// AuctionOutputCapFields returns the output token cap fields honoured by the
// enclave request handler for endpoint. The returned slice is a fresh copy.
func AuctionOutputCapFields(endpoint string) []string {
	switch endpoint {
	case "/v1/chat/completions":
		return []string{"max_tokens", "max_completion_tokens", "max_output_tokens"}
	case "/v1/responses":
		return []string{"max_tokens", "max_output_tokens"}
	case "/v1/messages":
		return []string{"max_tokens"}
	default:
		return nil
	}
}

// AuctionDefaultOutputCapField returns the output token cap field name that
// Pool batch validation writes the default 4096 cap under when none is set.
func AuctionDefaultOutputCapField(endpoint string) string {
	switch endpoint {
	case "/v1/responses":
		return "max_output_tokens"
	case "/v1/chat/completions", "/v1/messages":
		return "max_tokens"
	default:
		return ""
	}
}

var auctionForbiddenMediaTypes = []string{
	"image_url",
	"input_image",
	"image",
	"input_audio",
	"audio",
	"input_file",
	"file",
	"document",
	"video_url",
	"input_video",
	"video",
}

var auctionForbiddenMediaKeys = []string{
	"image_url",
	"input_audio",
	"file_id",
	"file_url",
	"file_data",
	"video_url",
	"audio_url",
}

var auctionTextOnlySkippedTopLevelKeys = map[string]struct{}{
	"tools":           {},
	"response_format": {},
	"text":            {},
	"metadata":        {},
}

func validAuctionEndpoint(endpoint string) bool {
	switch endpoint {
	case "/v1/chat/completions", "/v1/responses", "/v1/messages":
		return true
	default:
		return false
	}
}

func validAuctionGrade(grade string) bool {
	switch grade {
	case "advanced", "professional", "efficient":
		return true
	default:
		return false
	}
}

func parseAuctionGrade(model string) (string, bool) {
	bare := strings.TrimPrefix(model, auctionGradePrefix)
	if !validAuctionGrade(bare) {
		return "", false
	}
	if model != bare && model != auctionGradePrefix+bare {
		return "", false
	}
	return bare, true
}

func validateAuctionBatchHeader(endpoint, model string) (string, *APIError) {
	if !validAuctionEndpoint(endpoint) {
		return "", badRequest(
			"pool batches support only /v1/chat/completions, /v1/responses, and /v1/messages",
			"endpoint",
			"unsupported_endpoint",
		)
	}
	grade, ok := parseAuctionGrade(model)
	if !ok {
		return "", badRequest(
			"pool batch model must be advanced, professional, or efficient (with optional trustedrouter/ prefix)",
			"model",
			"bad_request",
		)
	}
	return grade, nil
}

// parseAuctionPoolBlock reads and checks the pool object of an ordinary create.
func parseAuctionPoolBlock(raw json.RawMessage) (*auctionPoolConfig, *APIError) {
	return readAuctionPoolBlock(raw, auctionPoolPairRule)
}

// auctionPoolPairRule is the one check of two members of a pool object
// together.
//
// Pool Instant needs the work now, so what its solo match leaves falls back
// to spot, under the same order and grant checks as any Pool batch's
// deadline. With "cancel", a missed solo match would end without running
// and charge nothing, so a buyer could learn the book's prices for free. The
// control plane refuses the pair too (422 pool_rule_refused); refusing it here
// answers before anything is stored.
func auctionPoolPairRule(cfg *auctionPoolConfig) *APIError {
	if cfg.Instant && cfg.OnDeadline != auctionOnDeadlineSpot {
		return badRequest(
			`pool.on_deadline must be "spot" when pool.finish_within is "instant": what an Instant batch does not match falls back to spot`,
			"pool.on_deadline",
			"bad_request",
		)
	}
	return nil
}

// readAuctionPoolBlock reads a pool object and checks the form of the object
// and of each of its members. pairRule is asked where an ordinary create asks
// it, between on_deadline and min_privacy. A sealed create gives none: it
// checks every member's form first, and then refuses values that an ordinary
// create takes (docs/design/sealed-pool-orders.md, "What is taken").
func readAuctionPoolBlock(raw json.RawMessage, pairRule func(*auctionPoolConfig) *APIError) (*auctionPoolConfig, *APIError) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, badRequest("pool must be a JSON object", "pool", "bad_request")
	}

	var cfg auctionPoolConfig
	seen := map[string]bool{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, badRequest("invalid pool object", "pool", "bad_request")
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, badRequest("invalid pool object", "pool", "bad_request")
		}
		if seen[key] {
			return nil, badRequest(fmt.Sprintf("duplicate pool field %q", key), "pool."+key, "bad_request")
		}
		seen[key] = true
		switch key {
		case "max_price":
			val, ok := decodeStrictJSONString(dec)
			if !ok {
				return nil, badRequest("pool.max_price must be a string", "pool.max_price", "bad_request")
			}
			cfg.MaxPrice = val
		case "finish_within":
			val, ok := decodeStrictJSONString(dec)
			if !ok {
				return nil, badRequest("pool.finish_within must be a string", "pool.finish_within", "bad_request")
			}
			cfg.FinishWithin = val
		case "on_deadline":
			val, ok := decodeStrictJSONString(dec)
			if !ok {
				return nil, badRequest("pool.on_deadline must be a string", "pool.on_deadline", "bad_request")
			}
			cfg.OnDeadline = val
		case "min_privacy":
			val, ok := decodeStrictJSONString(dec)
			if !ok {
				return nil, badRequest("pool.min_privacy must be a string", "pool.min_privacy", "bad_request")
			}
			cfg.MinPrivacy = val
		default:
			return nil, badRequest(fmt.Sprintf("unknown pool field %q", key), "pool."+key, "bad_request")
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, badRequest("invalid pool object", "pool", "bad_request")
	}
	if err := ensureEOF(dec); err != nil {
		return nil, badRequest("invalid pool object", "pool", "bad_request")
	}

	if !seen["max_price"] {
		return nil, badRequest("pool.max_price is required", "pool.max_price", "bad_request")
	}
	if !seen["finish_within"] {
		return nil, badRequest("pool.finish_within is required", "pool.finish_within", "bad_request")
	}
	limitBPS, apiErr := parseAuctionMaxPrice(cfg.MaxPrice)
	if apiErr != nil {
		return nil, apiErr
	}
	cfg.LimitBPS = limitBPS

	lifetimeSeconds, instant, apiErr := parseAuctionPoolFinishWithin(cfg.FinishWithin)
	if apiErr != nil {
		return nil, apiErr
	}
	cfg.LifetimeSeconds = lifetimeSeconds
	cfg.Instant = instant

	if !seen["on_deadline"] {
		cfg.OnDeadline = auctionOnDeadlineSpot
	} else {
		onDeadline, apiErr := parseAuctionOnDeadline(cfg.OnDeadline)
		if apiErr != nil {
			return nil, apiErr
		}
		cfg.OnDeadline = onDeadline
	}
	if pairRule != nil {
		if apiErr := pairRule(&cfg); apiErr != nil {
			return nil, apiErr
		}
	}
	if !seen["min_privacy"] {
		cfg.MinPrivacy = auctionMinPrivacyConfidential
	} else {
		minPrivacy, apiErr := parseAuctionMinPrivacy(cfg.MinPrivacy)
		if apiErr != nil {
			return nil, apiErr
		}
		cfg.MinPrivacy = minPrivacy
	}
	return &cfg, nil
}

// parseAuctionMaxPrice converts a percentage string with at most two decimal
// places (e.g. "85%", "112.5%", "0.01%") to integer basis points without
// floating point.
func parseAuctionMaxPrice(raw string) (int, *APIError) {
	if !strings.HasSuffix(raw, "%") {
		return 0, badRequest("pool.max_price must be a percentage string ending in %", "pool.max_price", "bad_request")
	}
	num := raw[:len(raw)-1]
	if num == "" {
		return 0, badRequest("pool.max_price must contain digits before %", "pool.max_price", "bad_request")
	}

	whole := num
	frac := ""
	if dot := strings.IndexByte(num, '.'); dot >= 0 {
		whole = num[:dot]
		frac = num[dot+1:]
		if whole == "" || frac == "" || len(frac) > 2 || strings.IndexByte(frac, '.') >= 0 {
			return 0, badRequest("pool.max_price must be digits with at most two decimals followed by %", "pool.max_price", "bad_request")
		}
	}

	const maxWhole = maxAuctionLimitBPS / 100
	wholeVal := 0
	exceedsMax := false
	for i := 0; i < len(whole); i++ {
		ch := whole[i]
		if ch < '0' || ch > '9' {
			return 0, badRequest("pool.max_price must be digits with at most two decimals followed by %", "pool.max_price", "bad_request")
		}
		if wholeVal > maxWhole {
			exceedsMax = true
			continue
		}
		wholeVal = wholeVal*10 + int(ch-'0')
		if wholeVal > maxWhole {
			exceedsMax = true
		}
	}

	fracVal := 0
	for i := 0; i < len(frac); i++ {
		ch := frac[i]
		if ch < '0' || ch > '9' {
			return 0, badRequest("pool.max_price must be digits with at most two decimals followed by %", "pool.max_price", "bad_request")
		}
		fracVal = fracVal*10 + int(ch-'0')
	}
	if len(frac) == 1 {
		fracVal *= 10
	}

	if exceedsMax {
		return 0, badRequest("pool.max_price must be between 0.01% and 10000%", "pool.max_price", "bad_request")
	}
	bps := wholeVal*100 + fracVal
	if bps < minAuctionLimitBPS || bps > maxAuctionLimitBPS {
		return 0, badRequest("pool.max_price must be between 0.01% and 10000%", "pool.max_price", "bad_request")
	}
	return bps, nil
}

// parseAuctionPoolFinishWithin parses the exact word "instant" (lifetime 60s)
// or a duration via parseAuctionFinishWithin.
func parseAuctionPoolFinishWithin(raw string) (int, bool, *APIError) {
	if raw == auctionFinishWithinInstant {
		return auctionInstantLifetimeSeconds, true, nil
	}
	seconds, apiErr := parseAuctionFinishWithin(raw)
	return seconds, false, apiErr
}

// parseAuctionFinishWithin parses a positive whole number followed by s, m, h,
// or d into seconds in [60, 2419200].
func parseAuctionFinishWithin(raw string) (int, *APIError) {
	if len(raw) < 2 {
		return 0, badRequest("pool.finish_within must be \"instant\" or a positive integer followed by s, m, h, or d", "pool.finish_within", "bad_request")
	}
	var unitSeconds int
	switch raw[len(raw)-1] {
	case 's':
		unitSeconds = 1
	case 'm':
		unitSeconds = 60
	case 'h':
		unitSeconds = 3600
	case 'd':
		unitSeconds = 86400
	default:
		return 0, badRequest("pool.finish_within must be \"instant\" or end in s, m, h, or d", "pool.finish_within", "bad_request")
	}

	digits := raw[:len(raw)-1]
	maxUnits := maxAuctionLifetimeSeconds / unitSeconds
	n := 0
	exceedsMax := false
	for i := 0; i < len(digits); i++ {
		ch := digits[i]
		if ch < '0' || ch > '9' {
			return 0, badRequest("pool.finish_within must be \"instant\" or a positive integer followed by s, m, h, or d", "pool.finish_within", "bad_request")
		}
		if n > maxUnits {
			exceedsMax = true
			continue
		}
		n = n*10 + int(ch-'0')
		if n > maxUnits {
			exceedsMax = true
		}
	}

	if exceedsMax {
		return 0, badRequest("pool.finish_within must be \"instant\" or at most 28 days", "pool.finish_within", "bad_request")
	}
	if n == 0 {
		return 0, badRequest("pool.finish_within must be \"instant\" or a positive duration of at least 60 seconds", "pool.finish_within", "bad_request")
	}
	seconds := n * unitSeconds
	if seconds < minAuctionLifetimeSeconds {
		return 0, badRequest("pool.finish_within must be \"instant\" or at least 60 seconds", "pool.finish_within", "bad_request")
	}
	if seconds > maxAuctionLifetimeSeconds {
		return 0, badRequest("pool.finish_within must be \"instant\" or at most 28 days", "pool.finish_within", "bad_request")
	}
	return seconds, nil
}

func parseAuctionOnDeadline(raw string) (string, *APIError) {
	switch raw {
	case auctionOnDeadlineSpot, auctionOnDeadlineCancel:
		return raw, nil
	default:
		return "", badRequest("pool.on_deadline must be spot or cancel", "pool.on_deadline", "bad_request")
	}
}

func parseAuctionMinPrivacy(raw string) (string, *APIError) {
	switch raw {
	case auctionMinPrivacyConfidential, auctionMinPrivacyOpen:
		return raw, nil
	default:
		return "", badRequest("pool.min_privacy must be confidential or open", "pool.min_privacy", "bad_request")
	}
}

func decodeStrictJSONString(dec *json.Decoder) (string, bool) {
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return "", false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false
	}
	return value, true
}

func parseStrictJSONInt64(raw json.RawMessage) (int64, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return 0, false
	}
	num, ok := tok.(json.Number)
	if !ok {
		return 0, false
	}
	if ensureEOF(dec) != nil {
		return 0, false
	}
	val, err := strconv.ParseInt(num.String(), 10, 64)
	if err != nil {
		return 0, false
	}
	return val, true
}

func wrapAuctionRequestError(index int, customID string, err *APIError) *APIError {
	err.Param = fmt.Sprintf("requests[%d].body%s", index, err.Param)
	err.Message = fmt.Sprintf("request %d (%q): %s", index, customID, err.Message)
	return err
}

// validateAuctionRequest validates one normalized request body against the
// Pool batch rules, inserts the default output token cap if none was provided,
// and returns the final stored body bytes and its registered token bound.
func validateAuctionRequest(
	endpoint string,
	minPrivacy string,
	index int,
	customID string,
	normalized json.RawMessage,
) (json.RawMessage, trustedrouter.AuctionRequestBound, *APIError) {
	var body map[string]json.RawMessage
	if err := json.Unmarshal(normalized, &body); err != nil || body == nil {
		return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(
			index, customID, badRequest("body must be a JSON object", "", "bad_request"),
		)
	}
	if apiErr := validateAuctionTopLevelKeys(body); apiErr != nil {
		return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(index, customID, apiErr)
	}
	if apiErr := rejectAuctionForbiddenKeys(minPrivacy, body); apiErr != nil {
		return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(index, customID, apiErr)
	}
	if apiErr := validateAuctionGenerationParams(body); apiErr != nil {
		return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(index, customID, apiErr)
	}
	if apiErr := validateAuctionTools(endpoint, body); apiErr != nil {
		return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(index, customID, apiErr)
	}
	if apiErr := validateAuctionTextOnly(normalized); apiErr != nil {
		return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(index, customID, apiErr)
	}
	capVal, wroteDefault, apiErr := applyAuctionOutputCap(endpoint, body)
	if apiErr != nil {
		return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(index, customID, apiErr)
	}
	finalBody := normalized
	if wroteDefault {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, trustedrouter.AuctionRequestBound{}, wrapAuctionRequestError(
				index, customID, badRequest("invalid request body", "", "bad_request"),
			)
		}
		finalBody = encoded
	}
	return finalBody, auctionRequestBound(finalBody, capVal), nil
}

func validAuctionTopLevelKey(key string) bool {
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		ch := key[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' {
			continue
		}
		return false
	}
	return true
}

func validateAuctionTopLevelKeys(body map[string]json.RawMessage) *APIError {
	keys := make([]string, 0, len(body))
	for key := range body {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !validAuctionTopLevelKey(key) {
			param := ""
			if key != "" {
				param = "." + key
			}
			return badRequest(
				fmt.Sprintf("parameter %q is not supported in pool batches", key),
				param,
				"unsupported_parameter",
			)
		}
	}
	return nil
}

func rejectAuctionForbiddenKeys(minPrivacy string, body map[string]json.RawMessage) *APIError {
	for _, key := range auctionForbiddenTopLevelKeys {
		if _, exists := body[key]; exists {
			return badRequest(
				fmt.Sprintf("%s is not supported in pool batches", key),
				"."+key,
				"unsupported_parameter",
			)
		}
	}
	// Every batch that is not confidential, so that a value added later is
	// refused until it is looked at.
	if minPrivacy == auctionMinPrivacyConfidential {
		return nil
	}
	for _, key := range auctionOpenForbiddenTopLevelKeys {
		if _, exists := body[key]; exists {
			return badRequest(
				fmt.Sprintf("%s is not supported in pool batches with min_privacy %q", key, minPrivacy),
				"."+key,
				"unsupported_parameter",
			)
		}
	}
	return nil
}

func validateAuctionGenerationParams(body map[string]json.RawMessage) *APIError {
	if rawN, exists := body["n"]; exists {
		n, ok := parseStrictJSONInt64(rawN)
		if !ok || n != 1 {
			return badRequest("n must be 1 in pool batches", ".n", "unsupported_parameter")
		}
	}
	// A stored or background response outlives the one call a grant pays
	// for. Client libraries send false; anything else is refused.
	for _, key := range []string{"store", "background"} {
		if raw, exists := body[key]; exists && string(bytes.TrimSpace(raw)) != "false" {
			return badRequest(fmt.Sprintf("%s must be false in pool batches", key), "."+key, "unsupported_parameter")
		}
	}
	if rawMods, exists := body["modalities"]; exists {
		trimmed := bytes.TrimSpace(rawMods)
		var mods []string
		if len(trimmed) == 0 || trimmed[0] != '[' || json.Unmarshal(trimmed, &mods) != nil || len(mods) != 1 || mods[0] != "text" {
			return badRequest("modalities must be [\"text\"] in pool batches", ".modalities", "unsupported_parameter")
		}
	}
	return nil
}

func validateAuctionTools(endpoint string, body map[string]json.RawMessage) *APIError {
	rawTools, exists := body["tools"]
	if !exists {
		return nil
	}
	trimmed := bytes.TrimSpace(rawTools)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return badRequest("tools must be an array", ".tools", "unsupported_parameter")
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(trimmed, &tools); err != nil {
		return badRequest("tools must be an array", ".tools", "unsupported_parameter")
	}
	for i, rawTool := range tools {
		if apiErr := validateAuctionToolObject(endpoint, i, rawTool); apiErr != nil {
			return apiErr
		}
	}
	return nil
}

func validateAuctionToolObject(endpoint string, toolIndex int, rawTool json.RawMessage) *APIError {
	param := fmt.Sprintf(".tools[%d]", toolIndex)
	dec := json.NewDecoder(bytes.NewReader(rawTool))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return badRequest("each tool must be a JSON object", param, "unsupported_parameter")
	}
	sawType := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return badRequest("invalid tool definition", param, "unsupported_parameter")
		}
		key, ok := keyTok.(string)
		if !ok {
			return badRequest("invalid tool definition", param, "unsupported_parameter")
		}
		if !strings.EqualFold(key, "type") {
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return badRequest("invalid tool definition", param, "unsupported_parameter")
			}
			continue
		}
		sawType = true
		toolType, ok := decodeStrictJSONString(dec)
		if !ok {
			return badRequest("tool type must be a string", param+".type", "unsupported_parameter")
		}
		if !allowedAuctionToolType(endpoint, toolType) {
			return badRequest(
				fmt.Sprintf("tool type %q is not supported in pool batches", toolType),
				param+".type",
				"unsupported_parameter",
			)
		}
	}
	if _, err := dec.Token(); err != nil {
		return badRequest("invalid tool definition", param, "unsupported_parameter")
	}
	if err := ensureEOF(dec); err != nil {
		return badRequest("invalid tool definition", param, "unsupported_parameter")
	}
	if !sawType && endpoint != "/v1/messages" {
		return badRequest("tool type must be \"function\" in pool batches", param+".type", "unsupported_parameter")
	}
	return nil
}

func allowedAuctionToolType(endpoint, toolType string) bool {
	if toolType == "function" {
		return true
	}
	return endpoint == "/v1/messages" && toolType == "custom"
}

func matchesAnyFold(value string, list []string) bool {
	for _, candidate := range list {
		if strings.EqualFold(value, candidate) {
			return true
		}
	}
	return false
}

func validateAuctionTextOnly(raw json.RawMessage) *APIError {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return badRequest("invalid request body", "", "bad_request")
	}
	if apiErr := validateAuctionTextOnlyObject(dec, true); apiErr != nil {
		return apiErr
	}
	if err := ensureEOF(dec); err != nil {
		return badRequest("invalid request body", "", "bad_request")
	}
	return nil
}

func validateAuctionTextOnlyValue(dec *json.Decoder) *APIError {
	tok, err := dec.Token()
	if err != nil {
		return badRequest("invalid request body", "", "bad_request")
	}
	return validateAuctionTextOnlyToken(dec, tok)
}

func validateAuctionTextOnlyObject(dec *json.Decoder, topLevel bool) *APIError {
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return badRequest("invalid request body", "", "bad_request")
		}
		key, ok := keyTok.(string)
		if !ok {
			return badRequest("invalid request body", "", "bad_request")
		}
		if topLevel {
			if _, skip := auctionTextOnlySkippedTopLevelKeys[key]; skip {
				var discard json.RawMessage
				if err := dec.Decode(&discard); err != nil {
					return badRequest("invalid request body", "", "bad_request")
				}
				continue
			}
		}
		if matchesAnyFold(key, auctionForbiddenMediaKeys) {
			return badRequest(
				fmt.Sprintf("pool batches support text-only inputs; %q is not allowed", key),
				"",
				"unsupported_parameter",
			)
		}
		valTok, err := dec.Token()
		if err != nil {
			return badRequest("invalid request body", "", "bad_request")
		}
		if strings.EqualFold(key, "type") {
			if typeVal, ok := valTok.(string); ok && matchesAnyFold(strings.TrimSpace(typeVal), auctionForbiddenMediaTypes) {
				return badRequest(
					fmt.Sprintf("pool batches support text-only inputs; content type %q is not allowed", typeVal),
					"",
					"unsupported_parameter",
				)
			}
		}
		if apiErr := validateAuctionTextOnlyToken(dec, valTok); apiErr != nil {
			return apiErr
		}
	}
	if _, err := dec.Token(); err != nil {
		return badRequest("invalid request body", "", "bad_request")
	}
	return nil
}

func validateAuctionTextOnlyToken(dec *json.Decoder, tok json.Token) *APIError {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return validateAuctionTextOnlyObject(dec, false)
	case '[':
		for dec.More() {
			if apiErr := validateAuctionTextOnlyValue(dec); apiErr != nil {
				return apiErr
			}
		}
		if _, err := dec.Token(); err != nil {
			return badRequest("invalid request body", "", "bad_request")
		}
	}
	return nil
}

func applyAuctionOutputCap(endpoint string, body map[string]json.RawMessage) (int64, bool, *APIError) {
	accepted := AuctionOutputCapFields(endpoint)
	acceptedSet := make(map[string]struct{}, len(accepted))
	for _, field := range accepted {
		acceptedSet[field] = struct{}{}
	}
	for _, field := range allAuctionOutputCapFields {
		if _, ok := acceptedSet[field]; ok {
			continue
		}
		if _, exists := body[field]; exists {
			return 0, false, badRequest(
				fmt.Sprintf("%s is not supported on %s in pool batches", field, endpoint),
				"."+field,
				"unsupported_parameter",
			)
		}
	}
	var (
		hasCap   bool
		capValue int64
	)
	for _, field := range accepted {
		rawCap, exists := body[field]
		if !exists {
			continue
		}
		value, ok := parseStrictJSONInt64(rawCap)
		if !ok || value < 1 {
			return 0, false, badRequest(
				fmt.Sprintf("%s must be a positive integer", field),
				"."+field,
				"bad_request",
			)
		}
		if hasCap && value != capValue {
			return 0, false, badRequest(
				"output token cap fields must be equal when more than one is set",
				"."+field,
				"bad_request",
			)
		}
		hasCap = true
		capValue = value
	}
	if !hasCap {
		capValue = defaultAuctionMaxOutputTokens
		body[AuctionDefaultOutputCapField(endpoint)] = json.RawMessage(strconv.FormatInt(capValue, 10))
		return capValue, true, nil
	}
	return capValue, false, nil
}

func auctionRequestBound(storedBody []byte, maxOutputTokens int64) trustedrouter.AuctionRequestBound {
	return trustedrouter.AuctionRequestBound{int64(len(storedBody)), maxOutputTokens}
}
