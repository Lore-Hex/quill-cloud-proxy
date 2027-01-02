package llm

// Custody list check through the attestation sidecar.
//
// The custody list is the signed list of image digests that may receive the
// sealing key. The gateway uses a copy of it only after the sidecar has
// verified the list's Sigstore bundle over the list's exact bytes. The sidecar
// answers with the SHA-256 of the bytes it verified; this file compares that
// with its own hash, so the sidecar is trusted for the signature and for
// nothing about the content.
//
// The answer counts only when it comes from the sidecar this process started.
// Without a recorded sidecar process id nothing is sent at all.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

const (
	// custodyListSidecarPolicy is the one policy name an answer may carry.
	custodyListSidecarPolicy = "custody-list-gcp-v1"

	// How much of a refusal's text is kept, and how large an answer may be.
	custodyListSidecarRefusalBytes = 2 << 10
	custodyListSidecarAnswerBytes  = 4 << 10
)

// custodyListSidecarLimit bounds one check, the sidecar's own refresh of its
// trusted root included. It is a variable only so that a test can shorten it.
var custodyListSidecarLimit = 30 * time.Second

// custodyListPeerPID reads the process id at the other end of a sidecar
// connection. It is a variable only so that tests on hosts without peer
// credentials can supply one.
var custodyListPeerPID = peerPID

type custodyListSidecarRequest struct {
	Document []byte `json:"document"`
	Bundle   []byte `json:"bundle"`
}

type custodyListSidecarAnswer struct {
	DocumentSHA256 string
	IntegratedTime int64
	Policy         string
}

// VerifyCustodyListWithSidecar succeeds only when the attestation sidecar that
// this process started has verified bundle as the custody list signer's
// Sigstore signature over exactly the bytes of document. It does not read the
// list; the caller parses document itself.
//
// It returns the transparency log's integrated time for that signature, as the
// sidecar took it from the verified signed entry timestamp. An answer without
// a positive time is refused. On any error the time is the zero time.
func VerifyCustodyListWithSidecar(ctx context.Context, document, bundle []byte) (integrated time.Time, err error) {
	sidecarPID := int(expectedSidecarPID.Load())
	if sidecarPID == 0 {
		return time.Time{}, errors.New("custody list: this process recorded no attestation sidecar, so no answer can be tied to one")
	}
	body, err := json.Marshal(custodyListSidecarRequest{Document: document, Bundle: bundle})
	if err != nil {
		return time.Time{}, fmt.Errorf("custody list: encode sidecar request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, custodyListSidecarLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"http://attest-sidecar/verify-custody-list",
		bytes.NewReader(body),
	)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	client, err := custodyListSidecarClient(sidecarPID)
	if err != nil {
		return time.Time{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return time.Time{}, fmt.Errorf("custody list: attestation sidecar unavailable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, custodyListSidecarRefusalBytes))
		return time.Time{}, fmt.Errorf("custody list: sidecar refused (HTTP %d): %s", resp.StatusCode, custodyListPrintable(detail))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, custodyListSidecarAnswerBytes+1))
	if err != nil {
		return time.Time{}, fmt.Errorf("custody list: read sidecar answer: %w", err)
	}
	if len(raw) > custodyListSidecarAnswerBytes {
		return time.Time{}, errors.New("custody list: sidecar answer is too large")
	}
	answer, err := decodeCustodyListSidecarAnswer(raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("custody list: sidecar answer: %w", err)
	}
	if answer.Policy != custodyListSidecarPolicy {
		return time.Time{}, errors.New("custody list: sidecar answered under an unexpected verification policy")
	}
	digest := sha256.Sum256(document)
	if answer.DocumentSHA256 != hex.EncodeToString(digest[:]) {
		return time.Time{}, errors.New("custody list: sidecar verified other bytes than the document")
	}
	if answer.IntegratedTime <= 0 {
		return time.Time{}, errors.New("custody list: sidecar answered without a transparency log time")
	}
	return time.Unix(answer.IntegratedTime, 0).UTC(), nil
}

// PinnedSidecarHTTPClient returns an HTTP client pinned to the attestation
// sidecar process id recorded when this process started it. It refuses
// redirects and fails closed if no sidecar PID was recorded or peer
// credentials cannot be verified.
func PinnedSidecarHTTPClient() (*http.Client, error) {
	sidecarPID := int(expectedSidecarPID.Load())
	if sidecarPID == 0 {
		return nil, errors.New("sidecar: this process recorded no attestation sidecar, so no answer can be tied to one")
	}
	return custodyListSidecarClient(sidecarPID)
}

// custodyListSidecarClient returns the PID-pinned sidecar client with two more
// rules. The peer of the connection must be the process whose id the caller
// read, once: the shared dialer reads the recorded id a second time and lets a
// connection through on a platform that cannot name its peer, and an answer
// that decides which images may hold the key must not arrive through either
// gap. And a redirect is not followed, so that only the sidecar's first answer
// counts.
func custodyListSidecarClient(sidecarPID int) (*http.Client, error) {
	client := chutesSidecarHTTPClient()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.DialContext == nil {
		return nil, errors.New("custody list: the sidecar client has no dialer to pin")
	}
	dial := transport.DialContext
	transport.DialContext = panicguard.Dial(func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		defer panicguard.CloseOnPanic(conn)
		pid, err := custodyListPeerPID(conn)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("custody list: cannot tell which process answers on the sidecar socket: %w", err)
		}
		if pid != sidecarPID {
			_ = conn.Close()
			return nil, fmt.Errorf("%w: got pid=%d expected=%d", errSidecarPIDMismatch, pid, sidecarPID)
		}
		return conn, nil
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return client, nil
}

// custodyListPrintable keeps a refusal's text to one line of printable ASCII.
// The sidecar builds part of that text from the bundle, which an untrusted
// sender wrote.
func custodyListPrintable(detail []byte) string {
	clean := bytes.TrimSpace(detail)
	for index, character := range clean {
		if character < 0x20 || character > 0x7e {
			clean[index] = '?'
		}
	}
	return string(clean)
}

// decodeCustodyListSidecarAnswer reads
// {"document_sha256":"<hex>","integrated_time":<seconds>,"policy":"<name>"}.
// Everything else is refused: another key, a key that appears twice, a missing
// key, a value of another type, a time that is not a whole number, and bytes
// after the object.
func decodeCustodyListSidecarAnswer(raw []byte) (custodyListSidecarAnswer, error) {
	var answer custodyListSidecarAnswer
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return answer, errors.New("not a JSON object")
	}
	seen := make(map[string]bool, 3)
	for decoder.More() {
		token, err := decoder.Token()
		key, isString := token.(string)
		if err != nil || !isString {
			return answer, errors.New("malformed JSON")
		}
		if seen[key] {
			return answer, errors.New("duplicate field")
		}
		seen[key] = true
		value, err := decoder.Token()
		if err != nil {
			return answer, errors.New("malformed JSON")
		}
		switch key {
		case "document_sha256", "policy":
			text, ok := value.(string)
			if !ok {
				return answer, errors.New("field is not a string")
			}
			if key == "policy" {
				answer.Policy = text
			} else {
				answer.DocumentSHA256 = text
			}
		case "integrated_time":
			number, ok := value.(json.Number)
			if !ok {
				return answer, errors.New("time is not a number")
			}
			seconds, parseErr := strconv.ParseInt(number.String(), 10, 64)
			if parseErr != nil {
				return answer, errors.New("time is not a whole number of seconds")
			}
			answer.IntegratedTime = seconds
		default:
			return answer, errors.New("unknown field")
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return answer, errors.New("malformed JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return answer, errors.New("data after the JSON object")
	}
	if len(seen) != 3 {
		return answer, errors.New("missing field")
	}
	return answer, nil
}
