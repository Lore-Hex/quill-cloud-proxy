package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/privatemode"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowobserve"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

var getAttestation = attestation.GetContext
var getRawSNP = attestation.GetRawSNP
var getRawTDX = attestation.GetRawTDX

const rawEvidenceNotEnabledMessage = "raw hardware evidence is not enabled on this gateway"

const (
	maxHTTPHeaderLineBytes = 16*1024 - 1
	maxHTTPHeaderBytes     = 64 << 10
	maxHTTPHeaderCount     = 100
	// A bufio.Reader may read beyond the current request body. Preserve legal
	// pipelining, but bound how much already-read data can cross a response
	// boundary before the next request is parsed.
	maxHTTPBufferedCarryoverBytes = 8 << 10
)

var errHeadersTooLarge = errors.New("request headers too large")
var errInvalidInferenceReceipt = errors.New("invalid x-inference-receipt header")
var errAmbiguousRequestFraming = errors.New("ambiguous request framing")
var errUnsupportedRequestTransferEncoding = errors.New("request transfer-encoding is not supported")
var errMalformedRequestHeaders = errors.New("malformed request headers")
var errMalformedRequestLine = errors.New("malformed request line")

var inferenceReceiptNoncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,88}$`)

type responseStatsConn struct {
	shadow        *shadowobserve.Execution
	shadowContent *shadowobserve.ContentStream
	// Set only for a synchronous inference request; the callback enforces bypass.
	billingDenial func(error)
	net.Conn
	writeMu       sync.Mutex
	mu            sync.Mutex
	status        int
	responseBytes int
	requestID     string
	browserCORS   bool
	keepAlive     bool
	reusable      bool
	// lastWrite is when this request may not write any more, if it is set.
	lastWrite time.Time
	// Set and consumed synchronously by the connection's serving goroutine.
	drainCatalogOnClose bool
	// ignoredParameters is the header-safe list a lenient request dropped. It
	// is injected into the first response head, like the request ID.
	ignoredParameters string
	// charged tells whether the request has been charged for something by now.
	charged func() bool
}

func (c *responseStatsConn) deliverBy(end time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastWrite = end
}

func (c *responseStatsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if responseWriteTimeout > 0 {
		deadline := time.Now().Add(responseWriteTimeout)
		c.mu.Lock()
		if !c.lastWrite.IsZero() && c.lastWrite.Before(deadline) {
			deadline = c.lastWrite
		}
		c.mu.Unlock()
		if err := c.Conn.SetWriteDeadline(deadline); err != nil {
			c.DisableResponseReuse()
			return 0, err
		}
		defer func() {
			_ = c.Conn.SetWriteDeadline(time.Time{})
		}()
	}
	wireBytes := p
	injectedHeaderBytes := 0
	c.mu.Lock()
	if c.status == 0 {
		requestID := c.requestID
		browserCORS := c.browserCORS
		ignoredParameters := c.ignoredParameters
		// The injection opportunity exists only on the first write. Clearing the
		// ID here keeps a partial or non-HTTP first write from being modified later.
		c.requestID = ""
		c.browserCORS = false
		c.ignoredParameters = ""
		if statusLineEnd := bytes.Index(p, []byte("\r\n")); (requestID != "" || browserCORS || ignoredParameters != "") && bytes.HasPrefix(p, []byte("HTTP/")) && statusLineEnd >= 0 {
			statusLineEnd += len("\r\n")
			var headers []byte
			if requestID != "" {
				headers = append(headers, "x-request-id: "+requestID+"\r\nrequest-id: "+requestID+"\r\n"...)
			}
			if ignoredParameters != "" {
				headers = append(headers, ignoredParametersHeader+": "+ignoredParameters+"\r\n"...)
			}
			if browserCORS {
				headers = append(headers, bearerCORSResponseHeaders...)
			}
			wireBytes = make([]byte, 0, len(p)+len(headers))
			wireBytes = append(wireBytes, p[:statusLineEnd]...)
			wireBytes = append(wireBytes, headers...)
			wireBytes = append(wireBytes, p[statusLineEnd:]...)
			injectedHeaderBytes = len(headers)
		}
	}
	c.mu.Unlock()

	n, err := c.Conn.Write(wireBytes)
	if err == nil && n != len(wireBytes) {
		err = io.ErrShortWrite
	}
	c.mu.Lock()
	if c.status == 0 {
		c.status = parseHTTPStatus(p)
	}
	c.responseBytes += n
	if c.shadow != nil && c.shadowContent.Feed(wireBytes[:n]) {
		c.shadow.Content(true)
	}
	if err != nil {
		c.keepAlive = false
		c.reusable = false
	}
	c.mu.Unlock()
	if injectedHeaderBytes == 0 {
		return n, err
	}
	if err == nil {
		return len(p), nil
	}
	statusLineBytes := bytes.Index(p, []byte("\r\n")) + len("\r\n")
	callerBytes := n
	if n > statusLineBytes {
		callerBytes = statusLineBytes
		if n > statusLineBytes+injectedHeaderBytes {
			callerBytes += n - statusLineBytes - injectedHeaderBytes
		}
	}
	if callerBytes > len(p) {
		callerBytes = len(p)
	}
	return callerBytes, err
}

// errContinueNotSent ends a request whose client could not be told to send its
// body. The connection is closed without an answer.
var errContinueNotSent = errors.New("client was not told to send its body")

// WriteContinue tells a client that waits for it to send its body (RFC 9110,
// section 10.1.1). It is not the response: the status, the byte count, the
// request ID and the reuse of the connection are left for the response.
func (c *responseStatsConn) WriteContinue(ctx context.Context) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var err error
	open := beforeConnectionCloses(ctx, func() {
		if responseWriteTimeout > 0 {
			err = c.Conn.SetWriteDeadline(time.Now().Add(responseWriteTimeout))
		}
	})
	if !open {
		return errContinueNotSent
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errContinueNotSent, err)
	}
	if _, err = io.WriteString(c.Conn, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
		return fmt.Errorf("%w: %w", errContinueNotSent, err)
	}
	beforeConnectionCloses(ctx, func() { _ = c.Conn.SetWriteDeadline(time.Time{}) })
	return nil
}

// expectsContinue reports whether the Expect field asks for "100 Continue". A
// comma inside a quoted value does not separate expectations.
func expectsContinue(field string) bool {
	start, quoted := 0, false
	for i := 0; i <= len(field); i++ {
		if i == len(field) || (field[i] == ',' && !quoted) {
			if strings.EqualFold(strings.Trim(field[start:i], " \t"), "100-continue") {
				return true
			}
			start = i + 1
			continue
		}
		if field[i] == '"' {
			quoted = !quoted
		} else if field[i] == '\\' && quoted {
			i++
		}
	}
	return false
}

func (c *responseStatsConn) Snapshot() (status int, responseBytes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status, c.responseBytes
}

// ResetSnapshot clears response statistics and any pending request ID.
func (c *responseStatsConn) ResetSnapshot() {
	c.BeginRequest("")
}

func (c *responseStatsConn) BeginRequest(requestID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.billingDenial = nil
	c.shadow = nil
	c.shadowContent = nil
	c.status = 0
	c.responseBytes = 0
	c.requestID = requestID
	c.browserCORS = false
	c.ignoredParameters = ""
	c.charged = nil
	c.keepAlive = false
	c.reusable = false
	c.lastWrite = time.Time{}
}

// SetIgnoredParameters records the parameters a lenient request dropped so the
// response head names them. A nil receiver is a no-op for test writers.
func (c *responseStatsConn) SetIgnoredParameters(dropped []string) {
	if c == nil || len(dropped) == 0 {
		return
	}
	value := ignoredParametersHeaderValue(dropped)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ignoredParameters = value
	// A cached insufficient-credit reply is replayed before parsing, so it
	// could not name the dropped parameters. Such a request is not cached.
	c.billingDenial = nil
}

// SetCharged tells the errors of this request how to know whether another try
// would cost something again.
func (c *responseStatsConn) SetCharged(charged func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.charged = charged
}

func (c *responseStatsConn) SetBrowserCORS(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.browserCORS = enabled
}

func (c *responseStatsConn) SetResponseKeepAlive(keepAlive bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keepAlive = keepAlive
	c.reusable = keepAlive
}

func (c *responseStatsConn) ResponseKeepAlive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keepAlive
}

func (c *responseStatsConn) DisableResponseReuse() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keepAlive = false
	c.reusable = false
}

func (c *responseStatsConn) ResponseReusable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reusable
}

func (c *responseStatsConn) SelectedLeafDER() []byte {
	return enclavetls.SelectedLeafDER(c.Conn)
}

func (c *responseStatsConn) SelectedExporter() ([]byte, error) {
	return enclavetls.SelectedExporter(c.Conn)
}

func (c *responseStatsConn) SelectedServerName() string {
	return enclavetls.SelectedServerName(c.Conn)
}

func parseHTTPStatus(p []byte) int {
	if !bytes.HasPrefix(p, []byte("HTTP/")) {
		return 0
	}
	line := p
	if i := bytes.IndexByte(p, '\n'); i >= 0 {
		line = p[:i]
	}
	fields := strings.Fields(string(line))
	if len(fields) < 2 {
		return 0
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return status
}

func outcomeForStatus(status int) string {
	switch {
	case status >= 200 && status < 400:
		return "ok"
	case status >= 400 && status < 500:
		return "client_error"
	case status >= 500:
		return "server_error"
	default:
		return "no_response"
	}
}

// allowlistKeyInfoStatus maps the control-plane /internal/gateway/key status to
// a client-safe status for the /v1/key relay AND reports whether the
// control-plane body is safe to relay. `relay` is true ONLY for an expected
// status; anything unexpected (a 1xx/3xx, or ANY 5xx — including a raw 502 that
// would otherwise equal the collapsed value) returns (502, false) so the caller
// drops the possibly-internal body (codex). Never infer "expected" by comparing
// the mapped status to the original — 502 maps to 502.
func allowlistKeyInfoStatus(status int) (safe int, relay bool) {
	switch status {
	case 200, 400, 401, 403, 404, 429, 503:
		return status, true
	default:
		return 502, false
	}
}

type streamStatsWriter struct {
	w         io.Writer
	bytes     int
	firstByte time.Time
	// writeErr is the first error writing to the client. A stream that fails
	// here failed on the client's side of the connection, not the provider's.
	writeErr error
}

func newStreamStatsWriter(w io.Writer) *streamStatsWriter {
	return &streamStatsWriter{w: w}
}

func (w *streamStatsWriter) Write(p []byte) (int, error) {
	if len(p) > 0 && w.firstByte.IsZero() {
		w.firstByte = time.Now()
	}
	n, err := w.w.Write(p)
	w.bytes += n
	if err != nil && w.writeErr == nil {
		w.writeErr = err
	}
	return n, err
}

// ping writes a comment, to learn whether the client still takes the stream. It
// is not output, so nothing counts it.
func (w *streamStatsWriter) ping() error {
	_, err := io.WriteString(w.w, ": keepalive\n\n")
	if err != nil && w.writeErr == nil {
		w.writeErr = err
	}
	return err
}

// ClientWriteErr reports the first failed write to the client, if any.
func (w *streamStatsWriter) ClientWriteErr() error {
	return w.writeErr
}

func (w *streamStatsWriter) BytesWritten() int {
	return w.bytes
}

func (w *streamStatsWriter) FirstWriteSeconds(start time.Time) float64 {
	if w.firstByte.IsZero() {
		return 0
	}
	return maxDurationSeconds(w.firstByte.Sub(start), 0.001)
}

func maxDurationSeconds(duration time.Duration, floor float64) float64 {
	seconds := duration.Seconds()
	if seconds < floor {
		return floor
	}
	return seconds
}

type requestAttributionHeaders struct {
	ContentType         string
	IdempotencyPresent  bool
	IdempotencyRepeated bool
	Host                string
	SessionID           string
	HTTPReferer         string
	App                 string
	AppCategories       []string
	OpenRouterMetadata  bool
	// Lenient is the per-request opt-in to drop unknown and unsupported
	// parameters instead of refusing the request.
	Lenient          bool
	ClientContext    clientContextHeaders
	InferenceReceipt string
	UpstreamStaple   bool
	httpVersion      string
	connectionClose  bool
	// acceptEncoding is the combined Accept-Encoding field. Only the public
	// catalog routes read it, to choose a gzip response; it is never
	// forwarded to the control plane or a provider.
	acceptEncoding string
}

// readRequest reads a minimal HTTP/1.1 request: status line + headers + body.
// Attribution headers are retained inside the enclave and sent only to the
// TrustedRouter control plane, never to model providers.
func readRequest(br *bufio.Reader) (method, path, bearer, idempotencyKey string, attribution requestAttributionHeaders, body []byte, err error) {
	return readRequestWithHeadersRead(br, nil)
}

func readRequestWithHeadersRead(
	br *bufio.Reader,
	headersRead func(),
) (method, path, bearer, idempotencyKey string, attribution requestAttributionHeaders, body []byte, err error) {
	return readRequestWithTiming(br, headersRead, nil)
}

func readRequestWithTiming(
	br *bufio.Reader,
	headersRead func(),
	phases *requesttiming.Timer,
) (method, path, bearer, idempotencyKey string, attribution requestAttributionHeaders, body []byte, err error) {
	method, path, bearer, idempotencyKey, attribution, _, body, err = readRequestWithSealedRead(br, headersRead, nil, phases)
	return method, path, bearer, idempotencyKey, attribution, body, err
}

// readRequestWithSealedRead keeps the two sealed read headers separate from
// attribution. No other route, log line or upstream request needs them.
// Return neither header on a malformed or incomplete request.
//
// sendContinue asks a client that sent "Expect: 100-continue" for its body.
// Such a client may wait for that without end. It is called only once the
// headers are accepted, so a request refused for its headers gets the refusal
// alone, and only if none of the body has arrived.
func readRequestWithSealedRead(
	br *bufio.Reader,
	headersRead func(),
	sendContinue func() error,
	phases *requesttiming.Timer,
) (method, path, bearer, idempotencyKey string, attribution requestAttributionHeaders, sealedRead batchapi.SealedReadHeaders, body []byte, err error) {
	statusLineBytes, err := readBoundedHTTPLine(br)
	if err != nil {
		return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, err
	}
	headerBytes := len(statusLineBytes)
	statusLine := strings.TrimSuffix(string(statusLineBytes), "\r\n")
	parts := strings.Split(statusLine, " ")
	if len(parts) != 3 || !validHTTPHeaderFieldName(parts[0]) || !validHTTPRequestTarget(parts[1]) ||
		(parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
		return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errMalformedRequestLine
	}
	method = parts[0]
	path = parts[1]
	attribution.httpVersion = parts[2]

	contentLength := 0
	contentLengthSeen := false
	hostSeen := false
	transferEncodingSeen := false
	var expect strings.Builder
	headerCount := 0
	// The app's public name: the first non-empty of X-NYTE-Title,
	// X-OpenRouter-Title and X-Title, resolved after every field is read so
	// neither header order nor an empty field changes which one wins.
	var nyteTitle, openRouterTitle, legacyTitle string
	sealedHeaderSeen, sealedEncSeen := false, false
	for {
		lineBytes, err := readBoundedHTTPLine(br)
		if err != nil {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, err
		}
		headerBytes += len(lineBytes)
		if headerBytes > maxHTTPHeaderBytes {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errHeadersTooLarge
		}
		line := strings.TrimSuffix(string(lineBytes), "\r\n")
		if line == "" {
			break
		}
		headerCount++
		if headerCount > maxHTTPHeaderCount {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errHeadersTooLarge
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || !validHTTPHeaderFieldName(k) {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errMalformedRequestHeaders
		}
		if !validHTTPHeaderFieldValue(v) {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errMalformedRequestHeaders
		}
		v = strings.Trim(v, " \t")
		switch strings.ToLower(k) {
		case "host":
			if hostSeen {
				return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errMalformedRequestHeaders
			}
			hostSeen = true
			attribution.Host = v
		case "connection":
			for _, token := range strings.Split(v, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "close") {
					attribution.connectionClose = true
				}
			}
		case "accept-encoding":
			// Repeated fields combine as one comma-separated list (RFC 9110
			// section 5.3); the header byte limit above bounds the total.
			if attribution.acceptEncoding != "" {
				attribution.acceptEncoding += ", "
			}
			attribution.acceptEncoding += v
		case "authorization":
			if strings.HasPrefix(v, "Bearer ") {
				bearer = v[len("Bearer "):]
			}
		case "x-api-key":
			if bearer == "" {
				bearer = strings.TrimSpace(v)
			}
		case "tr-sealed-header":
			sealedRead.Repeated = sealedRead.Repeated || sealedHeaderSeen
			sealedHeaderSeen, sealedRead.Sent = true, true
			sealedRead.Header = v
		case "tr-sealed-enc":
			sealedRead.Repeated = sealedRead.Repeated || sealedEncSeen
			sealedEncSeen, sealedRead.Sent = true, true
			sealedRead.Enc = v
		case "idempotency-key":
			attribution.IdempotencyRepeated = attribution.IdempotencyPresent
			attribution.IdempotencyPresent = true
			idempotencyKey = strings.TrimSpace(v)
		case "x-session-id":
			attribution.SessionID = v
		case "http-referer":
			attribution.HTTPReferer = v
		case "x-nyte-title":
			if v != "" {
				nyteTitle = v
			}
		case "x-openrouter-title":
			if v != "" {
				openRouterTitle = v
			}
		case "x-title":
			if v != "" {
				legacyTitle = v
			}
		case lenientRequestHeader:
			attribution.Lenient = lenientHeaderEnabled(v)
		case "x-openrouter-categories":
			attribution.AppCategories = splitAttributionCategories(v)
		case "x-openrouter-metadata", "x-openrouter-experimental-metadata":
			attribution.OpenRouterMetadata = strings.EqualFold(v, "enabled")
		case "x-upstream-attestation":
			attribution.UpstreamStaple = v == "true"
		case "x-inference-receipt":
			// Disabled receipt support is intentionally indistinguishable from
			// the pre-receipt server, including for malformed opt-in values.
			if inferenceReceiptsEnabled() {
				if !inferenceReceiptNoncePattern.MatchString(v) {
					return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errInvalidInferenceReceipt
				}
				attribution.InferenceReceipt = v
			}
		case "user-agent":
			captureBoundedClientHeader(
				&attribution.ClientContext.userAgent,
				&attribution.ClientContext.userAgentSet,
				v,
				maxClientUserAgentBytes,
				&attribution.ClientContext.userAgentTooLong,
			)
		case "x-stainless-lang":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessLang, &attribution.ClientContext.stainlessLangSet, v, &attribution.ClientContext)
		case "x-stainless-runtime":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessRuntime, &attribution.ClientContext.stainlessRuntimeSet, v, &attribution.ClientContext)
		case "x-stainless-runtime-version":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessRuntimeVersion, &attribution.ClientContext.stainlessRuntimeVersionSet, v, &attribution.ClientContext)
		case "x-stainless-os":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessOS, &attribution.ClientContext.stainlessOSSet, v, &attribution.ClientContext)
		case "x-stainless-arch":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessArch, &attribution.ClientContext.stainlessArchSet, v, &attribution.ClientContext)
		case "x-stainless-retry-count":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessRetryCount, &attribution.ClientContext.stainlessRetryCountSet, v, &attribution.ClientContext)
		case "x-stainless-timeout":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessTimeout, &attribution.ClientContext.stainlessTimeoutSet, v, &attribution.ClientContext)
		case "x-stainless-read-timeout":
			captureBoundedStainlessHeader(&attribution.ClientContext.stainlessReadTimeout, &attribution.ClientContext.stainlessReadTimeoutSet, v, &attribution.ClientContext)
		case "x-tr-client":
			captureBoundedClientHeader(
				&attribution.ClientContext.trClient,
				&attribution.ClientContext.trClientSet,
				v,
				maxTRClientHeaderBytes,
				&attribution.ClientContext.trClientTooLong,
			)
		case "content-type":
			if attribution.ContentType != "" {
				return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errAmbiguousRequestFraming
			}
			attribution.ContentType = v
		case "content-length":
			// Multiple Content-Length fields are refused even when their values
			// agree. Accepting duplicates creates parser-differential ambiguity
			// across intermediaries and is unnecessary on this raw HTTP path.
			if contentLengthSeen {
				return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errAmbiguousRequestFraming
			}
			contentLengthSeen = true
			parsed, parseErr := parseHTTPContentLength(v)
			if parseErr != nil || parsed < 0 {
				return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, fmt.Errorf("invalid content-length")
			}
			if parsed > maxRequestBodyBytes {
				return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errBodyTooLarge
			}
			contentLength = parsed
		case "transfer-encoding":
			transferEncodingSeen = true
		case "expect":
			// Repeated fields combine as one comma-separated list; the header
			// byte limit above bounds the total.
			if expect.Len() > 0 {
				expect.WriteString(", ")
			}
			expect.WriteString(v)
		}
	}
	for _, title := range []string{nyteTitle, openRouterTitle, legacyTitle} {
		if title != "" {
			attribution.App = title
			break
		}
	}
	// Never choose between Content-Length and Transfer-Encoding. Different
	// parsers make different choices, which is the classic request-smuggling
	// primitive; reject the connection before reading or reusing any body.
	if contentLengthSeen && transferEncodingSeen {
		return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errAmbiguousRequestFraming
	}
	// This hand-rolled reader supports only fixed-length request bodies. In
	// particular, chunked request bodies are refused instead of guessed at or
	// accidentally reinterpreted as the next request on a reused connection.
	if transferEncodingSeen {
		return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errUnsupportedRequestTransferEncoding
	}
	if headersRead != nil {
		headersRead()
	}
	// HTTP/1.0 has no interim responses. Any other expectation is ignored, as it
	// always was.
	if sendContinue != nil && contentLength > 0 && br.Buffered() == 0 &&
		attribution.httpVersion == "HTTP/1.1" && expectsContinue(expect.String()) {
		if err := sendContinue(); err != nil {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, err
		}
	}
	if contentLength > 0 {
		// Authentication happens after the request has been parsed. Keep the
		// stdlib's MaxBytesReader at this unauthenticated boundary as a second
		// guard behind the Content-Length precheck, including if body framing is
		// extended later.
		requestBody := http.MaxBytesReader(
			nil,
			io.NopCloser(io.LimitReader(br, int64(contentLength))),
			int64(maxRequestBodyBytes),
		)
		defer requestBody.Close()
		body, err = io.ReadAll(requestBody)
		phases.MarkBodyRead(phases.Now())
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, errBodyTooLarge
		}
		if err != nil {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, err
		}
		if len(body) != contentLength {
			return "", "", "", "", attribution, batchapi.SealedReadHeaders{}, nil, io.ErrUnexpectedEOF
		}
	}
	if contentLength == 0 {
		phases.MarkBodyRead(phases.Now())
	}
	return method, path, bearer, idempotencyKey, attribution, sealedRead, body, nil
}

func validHTTPHeaderFieldName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func validHTTPHeaderFieldValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < ' ' && value[i] != '\t' || value[i] == 0x7f {
			return false
		}
	}
	return true
}

func validHTTPRequestTarget(target string) bool {
	if target == "" {
		return false
	}
	for i := 0; i < len(target); i++ {
		if target[i] < '!' || target[i] > '~' {
			return false
		}
	}
	return true
}

func parseHTTPContentLength(value string) (int, error) {
	if value == "" {
		return 0, errAmbiguousRequestFraming
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, errAmbiguousRequestFraming
		}
	}
	return strconv.Atoi(value)
}

func captureBoundedStainlessHeader(destination *string, set *bool, value string, raw *clientContextHeaders) {
	tooLong := 0
	captureBoundedClientHeader(destination, set, value, maxClientStainlessValueBytes, &tooLong)
	raw.stainlessValuesTooLong += tooLong
}

func captureBoundedClientHeader(destination *string, set *bool, value string, maximum int, tooLong *int) {
	if len(value) > maximum {
		(*tooLong)++
		return
	}
	*destination = value
	*set = true
}

func readBoundedHTTPLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(line) > maxHTTPHeaderLineBytes {
		return nil, errHeadersTooLarge
	}
	if err != nil {
		return nil, err
	}
	// Bare LF is not accepted. Allowing multiple line-ending grammars is a
	// parser differential that can turn one intermediary request into two.
	if !bytes.HasSuffix(line, []byte("\r\n")) {
		return nil, errMalformedRequestHeaders
	}
	return line, nil
}

func splitAttributionCategories(value string) []string {
	// Retain one entry beyond the supported maximum so validation can report
	// the error without strings.Split allocating proportional to attacker input.
	categories := make([]string, 0, 3)
	for len(categories) < 3 {
		item, rest, found := strings.Cut(value, ",")
		if category := strings.TrimSpace(item); category != "" {
			categories = append(categories, category)
		}
		if !found {
			break
		}
		value = rest
	}
	return categories
}

func parseRequestTarget(rawPath string) (string, []byte, error) {
	u, err := url.ParseRequestURI(rawPath)
	if err != nil {
		return rawPath, nil, nil
	}
	query := u.Query()
	nonceValues := query["nonce"]
	// G6 single-slot closure: the verifier requires both its fresh nonce and
	// the RFC 9266 exporter, so the caller-controlled channel must remain one
	// nonce slot. Reject duplicates instead of letting Query.Get silently pick
	// one and weakening that premise later.
	if len(nonceValues) > 1 {
		return "", nil, fmt.Errorf("multiple nonce parameters")
	}
	nonceHex := ""
	if len(nonceValues) == 1 {
		nonceHex = nonceValues[0]
	}
	if nonceHex == "" {
		return u.Path, nil, nil
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		return "", nil, fmt.Errorf("invalid attestation nonce")
	}
	if len(nonce) > maxAttestationNonceBytes {
		return "", nil, fmt.Errorf("attestation nonce too large")
	}
	return u.Path, nonce, nil
}

func isUnsupportedResponsesEndpoint(method, routePath string) bool {
	if !strings.HasPrefix(routePath, "/v1/responses/") {
		return false
	}
	if method == "GET" && strings.HasSuffix(routePath, "/input_items") {
		return true
	}
	if method == "POST" && strings.HasSuffix(routePath, "/cancel") {
		return true
	}
	if method == "POST" && routePath == "/v1/responses/compact" {
		return true
	}
	if method == "GET" && strings.Count(strings.TrimPrefix(routePath, "/v1/responses/"), "/") == 0 {
		return true
	}
	if method == "DELETE" && strings.Count(strings.TrimPrefix(routePath, "/v1/responses/"), "/") == 0 {
		return true
	}
	return false
}

// serveAttestation answers GET /attestation with a hardware-signed document
// binding the exact TLS leaf cert and RFC 9266 exporter selected for this
// connection. Clients fetch this before sending prompts; verify the attestation
// chain + measurement, then check the cert and same-session exporter presented
// in their TLS handshake are bound in the document/JWT.
//
// nonce: ?nonce=<hex> in the query string. Optional but recommended —
// a client-supplied freshness token so the doc is provably not a replay.
func serveAttestation(conn io.Writer, leafDER, deviceBlob, nonce, channelBinding []byte) bool {
	return serveAttestationContext(context.Background(), conn, leafDER, deviceBlob, nonce, channelBinding)
}

// attestationResponseBudget bounds one public /attestation answer end to end:
// waiting for the launcher behind another mint plus this caller's own mint.
// The launcher queue alone allows a longer wait and a fresh mint budget, so
// without this bound a caller behind a slow mint could answer after its client
// gave up. At 18 s a client with a 20 s timeout (the synthetic attestation
// probe's) always gets the document or the retryable 503.
var attestationResponseBudget = 18 * time.Second

func serveRequestedAttestation(ctx context.Context, conn io.Writer, target string, leaf, devices, nonce, exporter []byte) bool {
	_, query, _ := strings.Cut(target, "?")
	params, err := url.ParseQuery(query)
	if err != nil {
		disableResponseReuse(conn)
		writePublicError(conn, 400, "invalid attestation query")
		return false
	}
	formats, optIn := params["format"]
	if !optIn {
		return serveAttestationContext(ctx, conn, leaf, devices, nonce, exporter)
	}
	// Each raw format exists on one cloud only, and a request for one never
	// falls back to another format or to the cloud's signed token.
	getRaw, contentType := getRawSNP, "application/vnd.trustedrouter.amd-snp-report"
	switch {
	case len(formats) == 1 && formats[0] == "amd-snp-v1" && attestation.Kind == "azure-maa-jwt":
	case len(formats) == 1 && formats[0] == "intel-tdx-v1" && attestation.Kind == "gcp-cs-jwt":
		getRaw, contentType = getRawTDX, "application/vnd.trustedrouter.intel-tdx-evidence+json"
	default:
		disableResponseReuse(conn)
		writePublicError(conn, 406, "requested hardware evidence format unavailable")
		return false
	}
	if len(nonce) != 32 || bytes.Equal(nonce, exporter) {
		disableResponseReuse(conn)
		writePublicError(conn, 400, "raw attestation requires a fresh 32-byte nonce")
		return false
	}
	if len(leaf) == 0 || len(exporter) != 32 {
		disableResponseReuse(conn)
		writePublicError(conn, 503, "bound TLS session unavailable")
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, attestationResponseBudget)
	defer cancel()
	report, err := getRaw(ctx, leaf, nonce, exporter)
	if err != nil {
		disableResponseReuse(conn)
		if errors.Is(err, attestation.ErrRawEvidenceUnsupported) {
			// Not retryable: this instance's platform does not hand out the
			// evidence (on GCP: launcher too old, experiment off, or not TDX).
			writePublicError(conn, 406, rawEvidenceNotEnabledMessage)
			return false
		}
		writePublicError(conn, 503, "raw attestation unavailable")
		return false
	}
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: %s\r\n\r\n", contentType, len(report), responseConnection(conn))
	_, err = conn.Write(report)
	return err == nil
}

// The document is public (anyone can fetch it) and readable from any web
// origin; see publicCORSOriginHeader. Its errors carry the same header so a
// browser client can read why attestation failed.
func serveAttestationContext(ctx context.Context, conn io.Writer, leafDER, deviceBlob, nonce, channelBinding []byte) bool {
	if leafDER == nil {
		disableResponseReuse(conn)
		writePublicError(conn, 503, "TLS not enabled in this enclave; attestation requires a bound cert")
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, attestationResponseBudget)
	defer cancel()
	doc, err := getAttestation(ctx, leafDER, deviceBlob, nonce, channelBinding, nil)
	if err != nil {
		disableResponseReuse(conn)
		if errors.Is(err, attestation.ErrIssuerUnavailable) {
			writePublicError(conn, 503, "Attestation issuer temporarily unavailable; retry with a fresh nonce")
			return false
		}
		writePublicError(conn, 500, "attestation: "+err.Error())
		return false
	}
	// A certificate for this connection's name and a document bound to it:
	// the health port's readiness answer turns to 200 from here on.
	markAttestationServed()
	fmt.Fprintf(conn,
		"HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\nContent-Length: %d\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nConnection: %s\r\n\r\n",
		len(doc), responseConnection(conn))
	conn.Write(doc)
	return true
}

func writeHealthResponse(w io.Writer, keepAlive bool, processingStartedAt time.Time) {
	body := []byte(`{"status":"ok"}`)
	results, releaseStatus := snapshotPrivatemodeHealth()
	bootstrapEvidence := awsBootstrapEvidence.Load()
	if len(results) > 0 || releaseStatus != nil || bootstrapEvidence != nil {
		if encoded, err := json.Marshal(struct {
			Status    string                       `json:"status"`
			Probes    []llm.PrivatemodeProbeResult `json:"privatemode_probes,omitempty"`
			Release   *privatemode.ReleaseStatus   `json:"privatemode_release,omitempty"`
			Bootstrap *types.AWSBootstrapEvidence  `json:"aws_bootstrap,omitempty"`
		}{Status: "ok", Probes: results, Release: releaseStatus, Bootstrap: bootstrapEvidence}); err == nil {
			body = encoded
		}
	}
	connection := "close"
	if keepAlive {
		connection = "keep-alive"
	}
	processingMilliseconds := float64(time.Since(processingStartedAt).Nanoseconds()) / 1_000_000
	fmt.Fprintf(
		w,
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nCache-Control: no-store\r\nServer-Timing: gateway;dur=%.3f\r\nConnection: %s\r\n\r\n",
		len(body),
		processingMilliseconds,
		connection,
	)
	_, _ = w.Write(body)
}

func writeError(w io.Writer, status int, message string) {
	writeErrorWithSource(w, status, message, "router")
}

func writeProviderError(w io.Writer, status int, message string) {
	writeErrorWithSource(w, status, message, "provider")
}

// shouldRetryHeader tells an SDK whether re-sending is safe, overriding its own
// status heuristics. OpenAI's clients honour exactly this header; ours do too.
//
// It exists because the status code alone cannot answer the only question that
// matters to a retrying client: did a provider already run? A 502 from "could
// not reach the provider" and a 502 from "the generation succeeded and then
// settlement failed" are indistinguishable from the outside, and they call for
// opposite behaviour.
const shouldRetryHeader = "x-should-retry"

// errorHeaders returns the headers of an answer to w. Those of an error say
// x-should-retry: false if the request has been charged for something by now, such
// as the plan of a web search or the choice of a model: another try would cost that
// again. It counts, too, if the settlement failed and will be repeated.
func errorHeaders(w io.Writer, status int, headers map[string]string) map[string]string {
	conn, ok := w.(*responseStatsConn)
	if !ok || status < 400 {
		return headers
	}
	conn.mu.Lock()
	charged := conn.charged
	conn.mu.Unlock()
	if charged == nil || !charged() {
		return headers
	}
	told := map[string]string{shouldRetryHeader: "false"}
	for name, value := range headers {
		if !strings.EqualFold(name, shouldRetryHeader) {
			told[name] = value
		}
	}
	return told
}

// writeSpentError reports a failure that happened AFTER a provider produced —
// and we paid for — a result. Re-sending regenerates it.
//
// The caller is not double-charged: authorization is idempotent per
// Idempotency-Key and settlement is exactly-once per authorization. What is
// lost is real money to the upstream provider, and the caller may receive a
// different answer than the one already generated.
//
// These are usually 500 or 502, and 502 is precisely the status an SDK treats
// as safe to move domains on, so this header is the only thing standing between
// a settlement blip and a second generation.
func writeSpentError(w io.Writer, status int, message string) {
	writeSpentErrorWithSource(w, status, message, "router")
}

// writeSpentProviderError is writeSpentError for failures attributed to the
// upstream provider rather than to us.
func writeSpentProviderError(w io.Writer, status int, message string) {
	writeSpentErrorWithSource(w, status, message, "provider")
}

func writeSpentErrorWithSource(w io.Writer, status int, message, source string) {
	writeErrorWithSourceHeaders(w, status, message, source,
		map[string]string{shouldRetryHeader: "false"})
}

// writeRetryableError reports a failure that happened BEFORE any provider was
// dispatched. Nothing ran and nothing was billed, so re-sending — here or on
// another domain — costs nothing and is the right thing for a client to do.
func writeRetryableError(w io.Writer, status int, message string) {
	writeErrorWithSourceHeaders(w, status, message, "router",
		map[string]string{shouldRetryHeader: "true"})
}

func writeClassifiedOpenAIError(w io.Writer, status int, message string, err error) {
	if isClientInputError(err) {
		writeError(w, status, message)
		return
	}
	writeProviderError(w, status, message)
}

func writeErrorWithSource(w io.Writer, status int, message, source string) {
	writeErrorWithSourceHeaders(w, status, message, source, nil)
}

// writeErrorWithSourceHeaders is writeErrorWithSource plus extra response
// headers (e.g. Retry-After relayed from a control-plane 429 so agents can
// back off until the key's spend window resets).
func writeErrorWithSourceHeaders(w io.Writer, status int, message, source string, extra map[string]string) {
	if source == "" {
		source = "router"
	}
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{"status": status, "message": message, "source": source, "code": publicErrorCode(status, message)},
	})
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: %s\r\n",
		status, statusText(status), len(body), responseConnection(w))
	for name, value := range errorHeaders(w, status, extra) {
		if value != "" {
			fmt.Fprintf(w, "%s: %s\r\n", name, value)
		}
	}
	io.WriteString(w, "\r\n")
	w.Write(body)
}

func publicErrorCode(status int, message string) string {
	// Only closed, content-free reasons are promoted to machine-readable codes.
	switch message {
	case "invalid JSON":
		return "invalid_json"
	case "could not read request":
		return "request_read_failed"
	case rawEvidenceNotEnabledMessage:
		return "raw_evidence_not_enabled"
	}
	switch status {
	case 400:
		return "invalid_request"
	case 401:
		return "unauthorized"
	case 403:
		return "forbidden"
	case 404:
		return "not_found"
	case 413:
		return "request_body_too_large"
	case 429:
		return "rate_limit_exceeded"
	case 431:
		return "request_headers_too_large"
	case 502:
		return "upstream_error"
	case 503:
		return "service_unavailable"
	case 504:
		return "upstream_timeout"
	default:
		return "request_failed"
	}
}

func writeAdapterOpenAIError(w io.Writer, err *adapter.AdapterError) {
	errType := "invalid_request_error"
	code := "bad_request"
	if err.Status == 501 {
		errType = "not_supported_in_alpha"
		code = "not_supported_in_alpha"
	}
	writeOpenAIError(w, err.Status, err.Message, errType, code, err.Context)
}

func writeOpenAIError(w io.Writer, status int, message, errType, code, param string) {
	writeOpenAIErrorFull(w, status, message, errType, code, param, "router", nil)
}

// writeOpenAIErrorWithSource names who produced the failure: "router" for the
// gateway's own decisions, "provider" for a status an upstream returned.
func writeOpenAIErrorWithSource(w io.Writer, status int, message, errType, code, param, source string) {
	writeOpenAIErrorFull(w, status, message, errType, code, param, source, nil)
}

// writeOpenAIErrorWithHeaders is writeOpenAIError plus extra response headers.
func writeOpenAIErrorWithHeaders(w io.Writer, status int, message, errType, code, param string, extra map[string]string) {
	writeOpenAIErrorFull(w, status, message, errType, code, param, "router", extra)
}

// writeOpenAIErrorFull writes the error with its source and any extra headers.
func writeOpenAIErrorFull(w io.Writer, status int, message, errType, code, param, source string, extra map[string]string) {
	if errType == "" {
		errType = "invalid_request_error"
	}
	if code == "" {
		code = errType
	}
	body, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": message,
			"type":    errType,
			"param":   orNilString(param),
			"code":    code,
			"source":  source,
		},
	})
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: %s\r\n",
		status, statusText(status), len(body), responseConnection(w))
	for name, value := range errorHeaders(w, status, extra) {
		if name != "" && value != "" && !strings.ContainsAny(name+value, "\r\n") {
			fmt.Fprintf(w, "%s: %s\r\n", name, value)
		}
	}
	io.WriteString(w, "\r\n")
	w.Write(body)
}

func idempotencyReplayError(err error) (*trustedrouter.ControlPlaneError, bool) {
	var controlErr *trustedrouter.ControlPlaneError
	if !errors.As(err, &controlErr) || controlErr.StatusCode != http.StatusConflict ||
		controlErr.Type != "idempotency_replay" {
		return nil, false
	}
	return controlErr, true
}

func writeGatewayAuthorizationError(w io.Writer, err error) {
	if trustedrouter.IsVideoRoutingUnavailable(err) {
		writeOpenAIError(w, http.StatusServiceUnavailable, messageFromControlPlaneError(err, "video routing unavailable"), "server_error", "video_routing_unavailable", "")
		return
	}
	observeBillingAuthorizationError(w, err, messageFromControlPlaneError(err, "gateway authorization failed"))
	if controlErr, ok := idempotencyReplayError(err); ok {
		writeOpenAIError(
			w, http.StatusConflict, messageFromControlPlaneError(err, controlErr.Message),
			"idempotency_replay", "idempotency_replay", "",
		)
		return
	}
	if message, ok := trustedrouter.SealedItemHasNoRoute(err); ok {
		// The shape of a closed route's refusal on every endpoint
		// (writeSealedRouteUnavailable).
		writeOpenAIError(w, http.StatusBadRequest, message, "invalid_request_error", "sealed_route_unavailable", "")
		return
	}
	writeErrorWithSourceHeaders(
		w,
		statusFromControlPlaneError(err),
		messageFromControlPlaneError(err, "gateway authorization failed"),
		"router",
		retryHeadersFromControlPlaneError(err),
	)
}

func writeAnthropicGatewayAuthorizationError(w io.Writer, err error) {
	observeBillingAuthorizationError(w, err, messageFromControlPlaneError(err, "gateway authorization failed"))
	if controlErr, ok := idempotencyReplayError(err); ok {
		body, _ := json.Marshal(map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "idempotency_replay",
				"code":    "idempotency_replay",
				"message": controlErr.Message,
				"source":  "router",
			},
		})
		writeJSONResponse(w, http.StatusConflict, body)
		return
	}
	if message, ok := trustedrouter.SealedItemHasNoRoute(err); ok {
		// The shape of a closed route's refusal on every endpoint
		// (writeSealedRouteUnavailable).
		writeOpenAIError(w, http.StatusBadRequest, message, "invalid_request_error", "sealed_route_unavailable", "")
		return
	}
	writeAnthropicErrorWithSourceHeaders(
		w,
		statusFromControlPlaneError(err),
		messageFromControlPlaneError(err, "gateway authorization failed"),
		"router",
		retryHeadersFromControlPlaneError(err),
	)
}

func orNilString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func writeJSONResponse(w io.Writer, status int, body []byte) {
	w.Write(jsonHead(w, status, len(body)))
	w.Write(body)
}

// jsonHead is the head of writeJSONResponse's answer of length bytes to w,
// made without writing anything: the connection's state that it names is
// read here.
func jsonHead(w io.Writer, status, length int) []byte {
	return fmt.Appendf(nil, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n",
		status, statusText(status), length, responseConnection(w))
}

func writeJSONResponseWithHeaders(w io.Writer, status int, body []byte, headers map[string]string) {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n",
		status, statusText(status), len(body))
	headers = errorHeaders(w, status, headers)
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := headers[name]
		if name != "" && value != "" && !strings.ContainsAny(name+value, "\r\n") {
			fmt.Fprintf(w, "%s: %s\r\n", name, value)
		}
	}
	fmt.Fprintf(w, "Connection: %s\r\n\r\n", responseConnection(w))
	w.Write(body)
}

func writeResponseHead(w io.Writer, status int, contentType string) error {
	if contentType == "" {
		contentType = "text/event-stream"
	}
	_, err := fmt.Fprintf(w,
		"HTTP/1.1 %d %s\r\nTransfer-Encoding: chunked\r\nContent-Type: %s\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nConnection: %s\r\n\r\n",
		status, statusText(status), contentType, responseConnection(w))
	return err
}

type responseKeepAliveController interface {
	ResponseKeepAlive() bool
	DisableResponseReuse()
}

func responseKeepAlive(w io.Writer) bool {
	controller, ok := w.(responseKeepAliveController)
	return ok && controller.ResponseKeepAlive()
}

func responseConnection(w io.Writer) string {
	if responseKeepAlive(w) {
		return "keep-alive"
	}
	return "close"
}

func disableResponseReuse(w io.Writer) {
	if controller, ok := w.(responseKeepAliveController); ok {
		controller.DisableResponseReuse()
	}
}

func statusText(status int) string {
	switch status {
	case 200:
		return "OK"
	case 202:
		return "Accepted"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 413:
		return "Payload Too Large"
	case 404:
		return "Not Found"
	case 409:
		return "Conflict"
	case 410:
		return "Gone"
	case 429:
		return "Too Many Requests"
	case 501:
		return "Not Implemented"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 500:
		return "Internal Server Error"
	default:
		return "Error"
	}
}

// chunkedWriter wraps a net.Conn writer with HTTP/1.1 chunked transfer-encoding.
type chunkedWriter struct {
	w                    io.Writer
	mu                   sync.Mutex
	requireCleanComplete bool
	complete             bool
	closed               bool
	broken               error // the connection failed before the end of a chunk
}

func newChunkedWriter(w io.Writer) *chunkedWriter {
	return &chunkedWriter{w: w, requireCleanComplete: responseKeepAlive(w)}
}

func (c *chunkedWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	if c.broken != nil {
		return 0, c.broken
	}
	if len(p) == 0 {
		return 0, nil
	}
	if _, c.broken = fmt.Fprintf(c.w, "%x\r\n", len(p)); c.broken != nil {
		return 0, c.broken
	}
	n, err := c.w.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.broken = err
		return n, err
	}
	// The client has all of p. It may hang up as soon as p was the last event of
	// its answer, and then nothing is missing. After any other, it is gone.
	_, c.broken = c.w.Write([]byte("\r\n"))
	if bytes.HasSuffix(p, []byte("data: [DONE]\n\n")) {
		return n, nil
	}
	return n, c.broken
}

func (c *chunkedWriter) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeLocked()
}

func (c *chunkedWriter) closeLocked() error {
	if c.closed {
		return nil
	}
	c.closed = true
	if c.requireCleanComplete && !c.complete {
		// On a persistent response, absence of an explicit clean-completion
		// signal means the stream may be truncated. Suppress the terminal chunk
		// and make the connection non-reusable so clients observe unexpected EOF.
		if controller, ok := c.w.(responseKeepAliveController); ok {
			controller.DisableResponseReuse()
		}
		return nil
	}
	if c.broken != nil {
		disableResponseReuse(c.w)
		return c.broken
	}
	_, err := c.w.Write([]byte("0\r\n\r\n"))
	return err
}

// Complete writes the terminal zero chunk after successful output or an
// explicitly delivered terminal failure event. Never use it for an unframed
// upstream or client-write failure.
func (c *chunkedWriter) Complete() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.complete = true
	err := c.closeLocked()
	if err != nil {
		if controller, ok := c.w.(responseKeepAliveController); ok {
			controller.DisableResponseReuse()
		}
	}
	return err
}

// Abort leaves the chunked message deliberately incomplete and prevents this
// connection from carrying another response.
func (c *chunkedWriter) Abort() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	disableResponseReuse(c.w)
}

// newRequestID returns "chatcmpl-<32 hex>" with no allocations beyond the buffer.
func newRequestID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return "chatcmpl-" + hex.EncodeToString(buf[:])
}

// opaqueRequestID is the request id of the settle authorized under key. A
// request id goes into logs and the settle outbox's bucket, so where key is the
// caller's own idempotency key, or that and the call's stage after a colon, a
// digest takes the caller's key's place. The second attempt of a decision is
// authorized under a key of its own, the caller's and ":decide-retry-2", which
// is also the callerKey of that attempt: the digest is of all of it.
func opaqueRequestID(callerKey, key string) string {
	callerKey = strings.TrimSpace(callerKey)
	rest, found := strings.CutPrefix(key, callerKey)
	if callerKey == "" || !found || (rest != "" && rest[0] != ':') {
		return key
	}
	digest := sha256.Sum256([]byte(callerKey))
	return hex.EncodeToString(digest[:]) + rest
}

func newMessageID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return "msg_" + hex.EncodeToString(buf[:])
}

// upstreamErrorResponse retains the local input-error classification before
// parsing provider failures shared by JSON and streaming responses.
func upstreamErrorResponse(err error) (int, string) {
	var aerr *adapter.AdapterError
	if asAdapterErr(err, &aerr) {
		return aerr.Status, aerr.Message
	}
	if _, ok := providerCircuitOpenFrom(err); ok {
		return http.StatusServiceUnavailable, providerCircuitOpenMessage
	}
	if message, ok := clientInputErrorMessage(err); ok {
		return 400, message
	}
	if prepaidFundingFailure(err) {
		return http.StatusServiceUnavailable, providerFundingUnavailableMessage
	}
	d := upstreamerror.Parse(err)
	return d.Status, d.Message
}

// providerFundingUnavailableMessage replaces a provider's own out-of-funds
// reply on a TrustedRouter-funded route. That account is TrustedRouter's,
// not the caller's: its top-up text and links must never reach a customer.
const providerFundingUnavailableMessage = "The provider for this model is temporarily unavailable. Retry later or choose another model."

// prepaidFundingFailure reports a provider out-of-funds failure on a route
// TrustedRouter pays for. Only a route known to be BYOK (the caller's own
// provider account, whose top-up message is theirs to read) is excluded.
func prepaidFundingFailure(err error) bool {
	if err == nil || isClientInputError(err) || !upstreamerror.FundingExhausted(err) {
		return false
	}
	option, ok := invokeAttemptOption(err)
	return !ok || !strings.EqualFold(strings.TrimSpace(option.UsageType), "BYOK")
}

func providerErrorBody(err error, authorization *trustedrouter.Authorization) (int, map[string]any) {
	d := upstreamerror.Parse(err)
	d.Status, d.Message = upstreamErrorResponse(err)
	source := "provider"
	if isClientInputError(err) {
		source, d.Type = "router", "invalid_request_error"
	}
	// A hidden orchestration step's failure is redacted under any route.
	hiddenStep := errorHidesUpstream(err)
	hidden := (hidesUpstreamIdentity(authorization) || hiddenStep) && !isClientInputError(err)
	// A granted item whose provider is hidden names it under no error at all,
	// a fault in the request's own input included, and neither does such a step.
	unnamed := hiddenStep || authorization.AuctionGranted() && hidesUpstreamIdentity(authorization)
	funding := prepaidFundingFailure(err)
	if hidden {
		d.Message, d.Type, d.Code, d.Param = "upstream provider error", "provider_error", nil, nil
	} else if funding {
		// Status and message are already neutral; drop the provider's own
		// code and parameter along with its raw body.
		d.Type, d.Code, d.Param = "provider_error", nil, nil
	}
	if unnamed {
		// The provider's own error code and parameter name go too.
		d.Code, d.Param = nil, nil
	}
	if !hidden && !unnamed && !funding && d.Status == http.StatusBadGateway && d.Code == nil {
		if opt, ok := invokeAttemptOption(err); ok && opt.Provider == "near-ai" && opt.UsageType == "Credits" &&
			opt.Model == "z-ai/glm-5.3-flash" && opt.UpstreamModel == opt.Model && opt.ProviderAPIKey == "" {
			if code := llm.NearFailureCode(err); code != "" {
				d.Code = code
			}
		}
	}
	body := map[string]any{"message": d.Message, "type": d.Type, "code": d.Code, "param": d.Param, "source": source, "status": d.Status}
	if !hidden && !funding && !unnamed && d.Raw != "" {
		provider := ""
		if option, ok := invokeAttemptOption(err); ok {
			provider = option.Provider
		}
		if provider == "" && authorization != nil {
			provider = authorization.Provider
		}
		body["metadata"] = map[string]any{"provider_name": provider, "raw": d.Raw}
	}
	if requestID := upstreamerror.RequestID(err); requestID != "" && !hidden && !funding && !unnamed {
		// The provider's request ID lets an operator quote the failed call to
		// the provider; it is a bounded plain identifier, never content.
		metadata, _ := body["metadata"].(map[string]any)
		if metadata == nil {
			metadata = map[string]any{}
			body["metadata"] = metadata
		}
		metadata["provider_request_id"] = requestID
	}
	return d.Status, body
}

func writeUpstreamError(w io.Writer, route string, err error, authorization *trustedrouter.Authorization) {
	status, detail := providerErrorBody(err, authorization)
	body := map[string]any{"error": detail}
	if route == "messages" {
		body["type"] = "error"
		if detail["type"] == "provider_error" {
			detail["type"] = anthropicErrorType(status)
		}
	}
	if gone, code := answerGone(err); gone != nil {
		// Neither the provider nor the request is at fault.
		status, detail = gone.Status, map[string]any{"message": gone.Message, "type": "server_error", "code": code, "param": nil, "source": "router", "status": gone.Status}
		if route == "messages" {
			detail["type"] = anthropicErrorType(status)
		}
		body["error"] = detail
	}
	encoded, _ := json.Marshal(body)
	if circuitErr, ok := providerCircuitOpenFrom(err); ok {
		writeJSONResponseWithHeaders(w, status, encoded, providerCircuitRetryHeaders(circuitErr))
		return
	}
	writeJSONResponseWithHeaders(w, status, encoded, quotaRetryHeaders(err, authorization, time.Now()))
}

func publicProviderErrorMessage(
	message string,
	err error,
	authorization *trustedrouter.Authorization,
) string {
	if (hidesUpstreamIdentity(authorization) || errorHidesUpstream(err)) && !isClientInputError(err) {
		return hiddenUpstreamErrorMessage
	}
	return message
}

type clientInputError interface {
	ClientInputMessage() string
}

func isClientInputError(err error) bool {
	_, ok := clientInputErrorMessage(err)
	return ok
}

func clientInputErrorMessage(err error) (string, bool) {
	var marker clientInputError
	if !errors.As(err, &marker) {
		return "", false
	}
	message := strings.TrimSpace(marker.ClientInputMessage())
	return message, message != ""
}

func failureReason(err error) string {
	if _, code := answerGone(err); code != "" {
		return code
	}
	if isClientInputError(err) {
		return "client_error"
	}
	if prepaidFundingFailure(err) {
		// The refund carries the neutral 503 the caller saw; this type is
		// what tells the control plane the provider account is out of funds.
		return "provider_funding"
	}
	return "provider_error"
}

// writeAnthropicError writes the Anthropic-shaped error envelope the
// Messages API uses: {"type":"error","error":{"type":...,"message":...}}.
func writeAnthropicError(w io.Writer, status int, message string) {
	writeAnthropicErrorWithSource(w, status, message, "router")
}

func writeAnthropicProviderError(w io.Writer, status int, message string) {
	writeAnthropicErrorWithSource(w, status, message, "provider")
}

func writeClassifiedAnthropicError(w io.Writer, status int, message string, err error) {
	if isClientInputError(err) {
		writeAnthropicErrorWithSource(w, status, message, "router")
		return
	}
	writeAnthropicProviderError(w, status, message)
}

func writeAnthropicErrorWithSource(w io.Writer, status int, message, source string) {
	writeAnthropicErrorWithSourceHeaders(w, status, message, source, nil)
}

func writeAnthropicErrorWithSourceHeaders(
	w io.Writer, status int, message, source string, extra map[string]string,
) {
	if source == "" {
		source = "router"
	}
	body, _ := json.Marshal(map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    anthropicErrorType(status),
			"message": message,
			"source":  source,
		},
	})
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: %s\r\n",
		status, statusText(status), len(body), responseConnection(w))
	for name, value := range errorHeaders(w, status, extra) {
		if value != "" {
			fmt.Fprintf(w, "%s: %s\r\n", name, value)
		}
	}
	io.WriteString(w, "\r\n")
	w.Write(body)
}

// writeAnthropicStreamError emits the Messages-API streaming error event.
func writeAnthropicStreamError(w io.Writer, message string) error {
	body, err := json.Marshal(map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    "api_error",
			"message": message,
			"source":  "provider",
		},
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: error\ndata: %s\n\n", body)
	return err
}

func anthropicErrorType(status int) string {
	switch status {
	case 400, 413:
		return "invalid_request_error"
	case 401:
		return "authentication_error"
	case 403:
		return "permission_error"
	case 404:
		return "not_found_error"
	case 429:
		return "rate_limit_error"
	case 529, 503:
		return "overloaded_error"
	default:
		return "api_error"
	}
}

func newResponseID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return "resp_" + hex.EncodeToString(buf[:])
}

func newRequestLogID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return "rlog_" + hex.EncodeToString(buf[:])
}
