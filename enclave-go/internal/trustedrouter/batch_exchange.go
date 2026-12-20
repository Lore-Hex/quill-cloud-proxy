package trustedrouter

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

const (
	batchExchangeClassificationPath  = "/internal/gateway/batch-classification"
	batchExchangeDispatchPath        = "/internal/gateway/batch-dispatch"
	batchExchangeDispatchProofHeader = "X-TR-Batch-Dispatch-Proof"
	batchExchangeMaxBodyBytes        = 1536
	batchExchangeMaxProofBytes       = 1024

	batchExchangeBootAuthKidPrefix    = "kid="
	batchExchangeBootAuthSigSeparator = ",sig="
	batchExchangeBootAuthKidChars     = 43
	batchExchangeBootAuthKidBytes     = 32
	batchExchangeBootAuthSigChars     = 86
	batchExchangeBootAuthSigBytes     = 64
	batchExchangeBootAuthTotalLen     = len(batchExchangeBootAuthKidPrefix) +
		batchExchangeBootAuthKidChars +
		len(batchExchangeBootAuthSigSeparator) +
		batchExchangeBootAuthSigChars
)

// BatchExchange sends a single authenticated control-plane POST for an
// allowlisted signed batch endpoint and returns the exact response body bytes
// and single proof header value for caller verification.
func (c *Client) BatchExchange(ctx context.Context, msg loadrun.ClassificationRequest) (loadrun.ClassificationReply, error) {
	if c == nil || c.configurationError != nil || c.httpc == nil || c.httpc.Transport == nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if ctx == nil || auctionGrantRunFromContext(ctx) != nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if deadline, ok := ctx.Deadline(); !ok || deadline.IsZero() {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if ctx.Err() != nil || !sendcheck.Present(ctx) {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if !batchExchangeValidInternalToken(c.internalToken) || len(c.baseURLs) == 0 {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	origin := c.baseURLs[0]
	if !batchExchangeValidOrigin(origin) {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if msg.Method != http.MethodPost {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	proofHeader, ok := batchExchangeProofHeaderForPath(msg.Path)
	if !ok {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if len(msg.Body) == 0 || len(msg.Body) > batchExchangeMaxBodyBytes {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if !batchExchangeValidBootAuth(msg.BootAuth) {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if sendcheck.Check(ctx) != nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+msg.Path, strings.NewReader(msg.Body))
	if err != nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	req.GetBody = nil
	req.Header.Set(internalTokenHeader, c.internalToken)
	req.Header.Set(spendlease.BootAuthHeader, msg.BootAuth)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "identity")

	client := &http.Client{
		Transport: c.httpc.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := sendcheck.Do(client, req)
	var bodyClosed bool
	closeBody := func() error {
		if bodyClosed || resp == nil || resp.Body == nil {
			return nil
		}
		bodyClosed = true
		return resp.Body.Close()
	}
	defer func() { _ = closeBody() }()

	if err != nil || resp == nil || resp.Body == nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if ctx.Err() != nil || sendcheck.Check(ctx) != nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if resp.StatusCode != http.StatusOK {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if batchExchangeResponseCompressed(resp) || batchExchangeResponseHasTrailers(resp) {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	proof, ok := batchExchangeExtractProof(resp.Header, proofHeader)
	if !ok {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if resp.ContentLength < -1 || resp.ContentLength > batchExchangeMaxBodyBytes {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, batchExchangeMaxBodyBytes+1))
	if err != nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if len(body) == 0 || len(body) > batchExchangeMaxBodyBytes {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if batchExchangeResponseHasTrailers(resp) {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if err := closeBody(); err != nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if ctx.Err() != nil || sendcheck.Check(ctx) != nil {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}

	return loadrun.ClassificationReply{
		Status: http.StatusOK,
		Body:   string(body),
		Proofs: []string{proof},
	}, nil
}

func batchExchangeProofHeaderForPath(path string) (string, bool) {
	switch path {
	case batchExchangeClassificationPath:
		return loadrun.ClassificationProofHeader, true
	case batchExchangeDispatchPath:
		return batchExchangeDispatchProofHeader, true
	default:
		return "", false
	}
}

func batchExchangeValidInternalToken(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		b := tok[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func batchExchangeValidOrigin(raw string) bool {
	if raw == "" {
		return false
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return false
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if strings.ContainsAny(u.Host, "/?#@\\%") {
		return false
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return false
	}
	port := u.Port()
	var canonicalHost string
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
		canonicalHost = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		canonicalHost = "[" + host + "]"
	} else {
		canonicalHost = host
	}
	if u.Host != canonicalHost {
		return false
	}
	return raw == "https://"+u.Host
}

func batchExchangeValidBootAuth(v string) bool {
	if len(v) != batchExchangeBootAuthTotalLen {
		return false
	}
	if !strings.HasPrefix(v, batchExchangeBootAuthKidPrefix) {
		return false
	}
	sepStart := len(batchExchangeBootAuthKidPrefix) + batchExchangeBootAuthKidChars
	sigStart := sepStart + len(batchExchangeBootAuthSigSeparator)
	if v[sepStart:sigStart] != batchExchangeBootAuthSigSeparator {
		return false
	}
	kid := v[len(batchExchangeBootAuthKidPrefix):sepStart]
	sig := v[sigStart:]
	return batchExchangeCanonicalRawBase64URL(kid, batchExchangeBootAuthKidChars, batchExchangeBootAuthKidBytes) &&
		batchExchangeCanonicalRawBase64URL(sig, batchExchangeBootAuthSigChars, batchExchangeBootAuthSigBytes)
}

func batchExchangeCanonicalRawBase64URL(s string, wantChars, wantBytes int) bool {
	if len(s) != wantChars {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != wantBytes {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(raw) == s
}

func batchExchangeResponseCompressed(resp *http.Response) bool {
	if resp.Uncompressed {
		return true
	}
	for _, te := range resp.TransferEncoding {
		if !strings.EqualFold(strings.TrimSpace(te), "chunked") {
			return true
		}
	}
	var contentEncodings []string
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Encoding") {
			if len(vals) == 0 {
				return true
			}
			contentEncodings = append(contentEncodings, vals...)
		}
		if strings.EqualFold(k, "Transfer-Encoding") {
			if len(vals) == 0 {
				return true
			}
			for _, raw := range vals {
				for _, part := range strings.Split(raw, ",") {
					if !strings.EqualFold(strings.TrimSpace(part), "chunked") {
						return true
					}
				}
			}
		}
	}
	if len(contentEncodings) > 0 {
		if len(contentEncodings) != 1 || !strings.EqualFold(strings.TrimSpace(contentEncodings[0]), "identity") {
			return true
		}
	}
	return false
}

func batchExchangeResponseHasTrailers(resp *http.Response) bool {
	if len(resp.Trailer) > 0 {
		return true
	}
	for k := range resp.Header {
		if strings.EqualFold(k, "Trailer") {
			return true
		}
	}
	return false
}

func batchExchangeExtractProof(h http.Header, headerName string) (string, bool) {
	var values []string
	for k, vals := range h {
		if strings.EqualFold(k, headerName) {
			values = append(values, vals...)
		}
	}
	if len(values) != 1 {
		return "", false
	}
	proof := values[0]
	if len(proof) == 0 || len(proof) > batchExchangeMaxProofBytes {
		return "", false
	}
	if strings.TrimSpace(proof) != proof {
		return "", false
	}
	for i := 0; i < len(proof); i++ {
		b := proof[i]
		if b == ',' || b == '\r' || b == '\n' || b == 0 {
			return "", false
		}
	}
	return proof, true
}
