// Package gcsdrop implements manager.Store over the Cloud Storage JSON API
// using plain net/http.
//
// Custody shares the batch bucket with batch artifacts, so every operation
// refuses any object name or prefix outside trustedrouter-custody/v1/ before
// any request leaves the process. Requests carry the caller's context, have a
// per-request 15-second limit, follow no redirects, send the bearer token only
// to the compiled Cloud Storage API host, and never retry.
package gcsdrop

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

const (
	// requiredPrefix is the only keyspace in the bucket that custody may touch.
	requiredPrefix = "trustedrouter-custody/v1/"

	// maxNameBytes bounds every object name and listing prefix.
	maxNameBytes = 512

	// maxBucketBytes bounds the bucket name.
	maxBucketBytes = 256

	// allowedAPIHost is the only host to which bearer tokens are ever sent.
	allowedAPIHost = "storage.googleapis.com"
	gcsAPIBase     = "https://" + allowedAPIHost + "/storage/v1"
	gcsUploadBase  = "https://" + allowedAPIHost + "/upload/storage/v1"

	// listFields is the exact partial-response selector requested on List.
	listFields = "items(name,size,generation,timeCreated),nextPageToken"

	minListLimit = 1
	maxListLimit = 1000

	// maxListBodyBytes caps the JSON body of a List response.
	maxListBodyBytes = 2 << 20

	// maxCreateAnswerBytes caps the JSON metadata response of a Create upload.
	maxCreateAnswerBytes = 64 << 10

	// maxReadLimit bounds the caller-supplied Read limit to prevent overflow.
	maxReadLimit int64 = 64 << 20

	// defaultRequestTimeout bounds every single HTTP call, including token
	// acquisition and reading the response body.
	defaultRequestTimeout = 15 * time.Second

	// maxJSONDepth bounds nesting when decoding Cloud Storage JSON responses.
	maxJSONDepth = 16
)

// TokenSource supplies OAuth2 access tokens for Cloud Storage requests.
// internal/batch.AccessTokenSource and confidential-space token sources
// satisfy this interface.
type TokenSource interface {
	Token(context.Context) (string, error)
}

// Store implements manager.Store against the Cloud Storage JSON API.
type Store struct {
	bucket  string
	tokens  TokenSource
	client  *http.Client
	timeout time.Duration // defaultRequestTimeout; tests in this package may shorten it
}

var _ manager.Store = (*Store)(nil)

// New returns a Cloud Storage drop store for bucket. httpc may be nil; when
// non-nil, only its Transport is reused so that redirects are always refused.
func New(bucket string, tokens TokenSource, httpc *http.Client) (*Store, error) {
	if !validBucketName(bucket) {
		return nil, errors.New("gcsdrop: invalid bucket name")
	}
	if tokens == nil {
		return nil, errors.New("gcsdrop: token source is required")
	}
	var transport http.RoundTripper
	if httpc != nil {
		transport = httpc.Transport
	}
	if transport == nil {
		transport = newTransport()
	}
	return &Store{
		bucket: bucket,
		tokens: tokens,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		timeout: defaultRequestTimeout,
	}, nil
}

func newTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: defaultRequestTimeout}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    defaultRequestTimeout,
		ResponseHeaderTimeout:  defaultRequestTimeout,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
	}
}

func (s *Store) requestTimeout() time.Duration {
	if s.timeout > 0 {
		return s.timeout
	}
	return defaultRequestTimeout
}

// List returns up to limit objects whose names start with prefix and sort
// strictly after startAfter. It makes at most one HTTP request and fails the
// whole listing if any returned entry is ill-formed or outside prefix.
func (s *Store) List(ctx context.Context, prefix, startAfter string, limit int) ([]manager.ObjectInfo, error) {
	if err := validateDropName(prefix); err != nil {
		return nil, fmt.Errorf("gcsdrop: list: %w", err)
	}
	if startAfter != "" {
		if err := validateDropName(startAfter); err != nil {
			return nil, fmt.Errorf("gcsdrop: list: startAfter: %w", err)
		}
	}
	if limit < minListLimit || limit > maxListLimit {
		return nil, fmt.Errorf("gcsdrop: list: limit %d out of range [%d, %d]", limit, minListLimit, maxListLimit)
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.requestTimeout())
	defer cancel()

	ask := limit
	values := url.Values{
		"prefix": {prefix},
		"fields": {listFields},
	}
	if startAfter != "" {
		// startOffset in Cloud Storage is inclusive: ask for one more entry
		// and drop an entry equal to startAfter.
		ask = limit + 1
		values.Set("startOffset", startAfter)
	}
	values.Set("maxResults", strconv.Itoa(ask))

	reqURL := fmt.Sprintf("%s/b/%s/o?%s", gcsAPIBase, url.PathEscape(s.bucket), values.Encode())
	resp, err := s.do(reqCtx, "list", http.MethodGet, reqURL, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("list", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxListBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("gcsdrop: list: read body: %w", err)
	}
	if len(raw) > maxListBodyBytes {
		return nil, errors.New("gcsdrop: list: response exceeds size limit")
	}
	return parseListResponse(raw, prefix, startAfter, limit)
}

// Read fetches the exact generation of name, reading at most limit bytes and
// failing if the object is longer.
func (s *Store) Read(ctx context.Context, name string, generation int64, limit int64) ([]byte, error) {
	if err := validateObjectName(name); err != nil {
		return nil, fmt.Errorf("gcsdrop: read: %w", err)
	}
	if generation <= 0 {
		return nil, errors.New("gcsdrop: read: generation must be positive")
	}
	if limit < 0 || limit > maxReadLimit {
		return nil, errors.New("gcsdrop: read: invalid size limit")
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.requestTimeout())
	defer cancel()

	values := url.Values{
		"alt":        {"media"},
		"generation": {strconv.FormatInt(generation, 10)},
	}
	reqURL := fmt.Sprintf("%s/b/%s/o/%s?%s", gcsAPIBase, url.PathEscape(s.bucket), url.PathEscape(name), values.Encode())
	resp, err := s.do(reqCtx, "read", http.MethodGet, reqURL, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, statusError("read", resp.StatusCode)
	}
	if hdr := resp.Header.Get("X-Goog-Generation"); hdr != "" && hdr != strconv.FormatInt(generation, 10) {
		return nil, errors.New("gcsdrop: read: response generation mismatch")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("gcsdrop: read: read body: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, errors.New("gcsdrop: read: object exceeds size limit")
	}
	return data, nil
}

// Create uploads a new object with ifGenerationMatch=0. HTTP 412 returns
// manager.ErrExists.
func (s *Store) Create(ctx context.Context, name string, data []byte) (int64, error) {
	if err := validateObjectName(name); err != nil {
		return 0, fmt.Errorf("gcsdrop: create: %w", err)
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.requestTimeout())
	defer cancel()

	values := url.Values{
		"uploadType":        {"media"},
		"name":              {name},
		"ifGenerationMatch": {"0"},
	}
	reqURL := fmt.Sprintf("%s/b/%s/o?%s", gcsUploadBase, url.PathEscape(s.bucket), values.Encode())
	resp, err := s.do(reqCtx, "create", http.MethodPost, reqURL, "application/octet-stream", data)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusPreconditionFailed {
		return 0, manager.ErrExists
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return 0, statusError("create", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCreateAnswerBytes+1))
	if err != nil {
		return 0, fmt.Errorf("gcsdrop: create: read metadata: %w", err)
	}
	if len(raw) > maxCreateAnswerBytes {
		return 0, errors.New("gcsdrop: create: metadata exceeds size limit")
	}
	gen, err := parseCreateGeneration(raw)
	if err != nil {
		return 0, fmt.Errorf("gcsdrop: create: %w", err)
	}
	return gen, nil
}

// Delete removes exactly the given generation of name. HTTP 404 is success;
// HTTP 412 returns an error stating that the object changed.
func (s *Store) Delete(ctx context.Context, name string, generation int64) error {
	if err := validateObjectName(name); err != nil {
		return fmt.Errorf("gcsdrop: delete: %w", err)
	}
	if generation <= 0 {
		return errors.New("gcsdrop: delete: generation must be positive")
	}

	reqCtx, cancel := context.WithTimeout(ctx, s.requestTimeout())
	defer cancel()

	values := url.Values{
		"ifGenerationMatch": {strconv.FormatInt(generation, 10)},
	}
	reqURL := fmt.Sprintf("%s/b/%s/o/%s?%s", gcsAPIBase, url.PathEscape(s.bucket), url.PathEscape(name), values.Encode())
	resp, err := s.do(reqCtx, "delete", http.MethodDelete, reqURL, "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK, http.StatusNotFound:
		return nil
	case http.StatusPreconditionFailed:
		return fmt.Errorf("gcsdrop: delete: HTTP status %d: object changed", resp.StatusCode)
	default:
		return statusError("delete", resp.StatusCode)
	}
}

func (s *Store) do(ctx context.Context, op, method, rawURL, contentType string, body []byte) (*http.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("gcsdrop: %s: %w", op, err)
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || !allowedAPIURL(parsed) {
		return nil, fmt.Errorf("gcsdrop: %s: disallowed target URL", op)
	}
	token, err := s.tokens.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcsdrop: %s: token source failed", op)
	}
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return nil, fmt.Errorf("gcsdrop: %s: invalid access token", op)
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("gcsdrop: %s: build request failed", op)
	}
	if !allowedAPIURL(req.URL) {
		return nil, fmt.Errorf("gcsdrop: %s: disallowed target URL", op)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("gcsdrop: %s: %w", op, ctxErr)
		}
		return nil, fmt.Errorf("gcsdrop: %s: request failed", op)
	}
	return resp, nil
}

// allowedAPIURL reports whether u is an https URL for the compiled Cloud
// Storage API host, without userinfo or explicit port.
func allowedAPIURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	return u.Scheme == "https" && u.User == nil && u.Host == allowedAPIHost
}

func statusError(op string, code int) error {
	return fmt.Errorf("gcsdrop: %s: HTTP status %d", op, code)
}

// validBucketName reports whether bucket is a well-formed Cloud Storage bucket
// name safe for use as a single URL path segment.
func validBucketName(bucket string) bool {
	if len(bucket) == 0 || len(bucket) > maxBucketBytes || !utf8.ValidString(bucket) {
		return false
	}
	if strings.Contains(bucket, "..") {
		return false
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// validateDropName enforces the custody drop keyspace rule on every prefix and
// object name: must start with trustedrouter-custody/v1/, contain no "..", no
// "//", no control characters, be valid UTF-8, and be at most 512 bytes.
func validateDropName(name string) error {
	if len(name) > maxNameBytes {
		return errors.New("name exceeds maximum length")
	}
	if !utf8.ValidString(name) {
		return errors.New("name is not valid UTF-8")
	}
	if !strings.HasPrefix(name, requiredPrefix) {
		return errors.New("name is outside custody prefix")
	}
	if strings.Contains(name, "..") {
		return errors.New("name contains disallowed segment")
	}
	if strings.Contains(name, "//") {
		return errors.New("name contains empty path segment")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return errors.New("name contains control character")
		}
	}
	return nil
}

// validateObjectName enforces validateDropName and also refuses the bare
// prefix itself (which is not an object).
func validateObjectName(name string) error {
	if err := validateDropName(name); err != nil {
		return err
	}
	if len(name) <= len(requiredPrefix) {
		return errors.New("object name is empty under custody prefix")
	}
	return nil
}

func parseListResponse(raw []byte, prefix, startAfter string, limit int) ([]manager.ObjectInfo, error) {
	root, err := decodeStrictObject(raw)
	if err != nil {
		return nil, fmt.Errorf("gcsdrop: list: %w", err)
	}
	for key := range root {
		if key != "items" && key != "nextPageToken" {
			return nil, errors.New("gcsdrop: list: unknown field in listing")
		}
	}
	if nextToken, present := root["nextPageToken"]; present {
		if _, ok := nextToken.(string); !ok {
			return nil, errors.New("gcsdrop: list: nextPageToken is not a string")
		}
	}
	rawItems, hasItems := root["items"]
	if !hasItems {
		return nil, nil
	}
	items, ok := rawItems.([]any)
	if !ok {
		return nil, errors.New("gcsdrop: list: items is not a list")
	}

	out := make([]manager.ObjectInfo, 0, min(len(items), limit))
	for _, entry := range items {
		obj, ok := entry.(map[string]any)
		if !ok {
			return nil, errors.New("gcsdrop: list: item is not an object")
		}
		if len(obj) != 4 {
			return nil, errors.New("gcsdrop: list: item has unexpected fields")
		}
		name, ok := obj["name"].(string)
		if !ok {
			return nil, errors.New("gcsdrop: list: item name is not a string")
		}
		sizeText, ok := obj["size"].(string)
		if !ok {
			return nil, errors.New("gcsdrop: list: item size is not a string")
		}
		genText, ok := obj["generation"].(string)
		if !ok {
			return nil, errors.New("gcsdrop: list: item generation is not a string")
		}
		createdText, ok := obj["timeCreated"].(string)
		if !ok {
			return nil, errors.New("gcsdrop: list: item timeCreated is not a string")
		}

		if err := validateObjectName(name); err != nil {
			return nil, fmt.Errorf("gcsdrop: list: item %w", err)
		}
		if !strings.HasPrefix(name, prefix) {
			return nil, errors.New("gcsdrop: list: item name outside requested prefix")
		}
		size, ok := parseNonNegativeInt64(sizeText)
		if !ok {
			return nil, errors.New("gcsdrop: list: item size is not a non-negative whole number")
		}
		generation, ok := parseNonNegativeInt64(genText)
		if !ok {
			return nil, errors.New("gcsdrop: list: item generation is not a non-negative whole number")
		}
		created, err := time.Parse(time.RFC3339Nano, createdText)
		if err != nil {
			return nil, errors.New("gcsdrop: list: item timeCreated is not RFC 3339")
		}

		if startAfter != "" {
			if name == startAfter {
				continue
			}
			if name < startAfter {
				return nil, errors.New("gcsdrop: list: item precedes startAfter")
			}
		}
		if len(out) < limit {
			out = append(out, manager.ObjectInfo{
				Name:       name,
				Size:       size,
				Generation: generation,
				Created:    created.UTC(),
			})
		}
	}
	return out, nil
}

func parseCreateGeneration(raw []byte) (int64, error) {
	root, err := decodeStrictObject(raw)
	if err != nil {
		return 0, err
	}
	genText, ok := root["generation"].(string)
	if !ok {
		return 0, errors.New("missing or non-string generation")
	}
	gen, ok := parseNonNegativeInt64(genText)
	if !ok || gen <= 0 {
		return 0, errors.New("generation is not a positive whole number")
	}
	return gen, nil
}

// parseNonNegativeInt64 parses a non-empty ASCII decimal whole number >= 0.
func parseNonNegativeInt64(s string) (int64, bool) {
	if len(s) == 0 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// decodeStrictObject decodes one UTF-8 JSON object with no duplicate keys at
// any depth, bounded nesting, and no trailing data.
func decodeStrictObject(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("response is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	val, err := decodeJSONValue(dec, 0)
	if err != nil {
		return nil, errors.New("malformed JSON response")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("response is not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after JSON object")
	}
	return obj, nil
}

func decodeJSONValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	if depth >= maxJSONDepth {
		return nil, errors.New("JSON nesting too deep")
	}
	switch delim {
	case '{':
		obj := map[string]any{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("non-string key")
			}
			if _, dup := obj[key]; dup {
				return nil, errors.New("duplicate key")
			}
			val, err := decodeJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		list := []any{}
		for dec.More() {
			val, err := decodeJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return list, nil
	default:
		return nil, errors.New("unexpected delimiter")
	}
}
