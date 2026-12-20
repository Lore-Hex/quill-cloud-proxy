// Custody list signature check.
//
// The gateway keeps one signed list of the GCP image digests that may receive
// the sealing key: the custody list. Before it trusts a copy of that list it
// sends the list's exact bytes and its Sigstore bundle to
// POST /verify-custody-list here. This file verifies the bundle over those
// bytes and answers with the SHA-256 of the bytes it verified. It does not
// parse or judge the list: the gateway compares the hash with its own and
// reads the list itself.
//
// The signer identity and issuer are compiled in. Nothing from the
// environment, from flags or from the request can change what is accepted.
//
// Trusted root. Signatures are verified against a Sigstore trusted root held
// in memory. It starts as the root compiled into the verifier fork. That root
// is a static, authenticated fallback: it is part of the measured image, but
// it is not evidence that the trust root is current. The current root comes
// from TUF: once at start, then every twelve hours, and once more when a
// verification fails and no fetch was started in the last ten minutes. The
// last case exists because a list signed after a Sigstore key rotation cannot
// verify under a root fetched before it. Every fetch has a time limit, so one
// that hangs cannot keep later ones from starting.
//
// Between refreshes the sidecar keeps in memory the verified TUF metadata
// (root, timestamp, snapshot and targets) that the last successful fetch ended
// with, and hands it to the next fetch. That lets TUF enforce its monotonic
// metadata and root rules so that older signed metadata is refused and changes
// nothing. Because this state lives in memory only, a newly started instance
// begins again from the roots embedded in the image.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	tinfoilclient "github.com/tinfoilsh/tinfoil-go/verifier/client"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

const (
	// custodyListPolicy names what a successful answer means. The gateway
	// refuses an answer that carries any other name.
	custodyListPolicy = "custody-list-gcp-v1"

	// The custody list is signed by its own workflow on the main branch,
	// which signs nothing else. Both values are compared as whole strings,
	// not as patterns.
	custodyListSignerIdentity = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main"
	custodyListSignerIssuer   = "https://token.actions.githubusercontent.com"

	// The list and the bundle as decoded bytes, and the whole request with
	// both as base64 strings. The first two are sized so that a list and its
	// bundle also fit inside a hand-off request.
	custodyListMaxDocumentBytes = 16 << 10
	custodyListMaxBundleBytes   = 64 << 10
	custodyListMaxRequestBytes  = 128 << 10
	custodyListConcurrency      = 2

	// How long one refusal reason may be, in the log and in the answer.
	custodyListMaxReasonBytes = 512

	// The loop fetches the trusted root once per interval. A failed
	// verification may start one more fetch, but not within the pause after
	// the start of the last fetch of either kind, and its request waits for
	// that fetch no longer than the limit.
	custodyListRootRefreshInterval = 12 * time.Hour
	custodyListOnDemandPause       = 10 * time.Minute
	custodyListOnDemandLimit       = 20 * time.Second

	// One fetch may take this long: its context ends then, and with it every
	// request the TUF client makes. A fetch that has still not returned after
	// the grace on top of that is given up.
	custodyListRootFetchLimit = 2 * time.Minute
	custodyListRootFetchGrace = 10 * time.Second
)

type custodyListResponse struct {
	DocumentSHA256 string `json:"document_sha256"`
	IntegratedTime int64  `json:"integrated_time"`
	Policy         string `json:"policy"`
}

type custodyListVerifier struct {
	slots chan struct{}
	*tufRootRefresher
}

// tufRootRefresher holds a Sigstore/GitHub trusted root in memory, starts from
// a compiled fallback, refreshes it through TUF at startup and every 12 hours,
// and supports bounded on-demand refreshes after verification failures with a
// 10-minute pause between refresh attempts.
type tufRootRefresher struct {
	// scope and name format the single-line lifecycle logs, e.g.
	// "custody list" and "Sigstore".
	scope string
	name  string

	// current verifies every request. It starts as the compiled root and is
	// replaced by each successful TUF fetch. It is nil only when the compiled
	// root cannot be read and no fetch has worked yet; every request is
	// refused then.
	current atomic.Pointer[sigstore.Client]

	// fetch, after and now are the TUF fetch, the timer and the clock. Tests
	// replace them, so that they need neither the network nor real time.
	fetch func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error)
	after func(time.Duration) <-chan time.Time
	now   func() time.Time

	mu sync.Mutex
	// lastAttempt is when the last fetch was started, by the loop or on
	// demand. It is zero until the first one.
	lastAttempt time.Time
	// running is closed when the fetch in progress has ended or was given up.
	// It is nil while no fetch is in progress. A fetch starts only when the
	// one before it has ended or was given up, so fetches cannot pile up.
	running chan struct{}
	// tufState is the verified TUF metadata from the last fetch that succeeded,
	// nil until the first successful fetch. It lives in memory only, so a newly
	// started instance begins again from the roots embedded in the image.
	//
	// Invariant: tufState is always the state under which current was fetched;
	// current and tufState only move together, and only forward as TUF judges
	// it. Because a fetch starts only when the one before it has ended or was
	// given up, and a given-up fetch can never store anything, changes to
	// tufState are already one at a time.
	tufState *sigstore.TUFState
}

func newTUFRootRefresher(scope, rootName string, compiledRoot []byte, fetch func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error)) *tufRootRefresher {
	r := &tufRootRefresher{
		scope: scope,
		name:  rootName,
		fetch: fetch,
		after: time.After,
		now:   time.Now,
	}
	client, err := sigstore.NewClientFromJSON(compiledRoot)
	if err != nil {
		log.Printf("%s: compiled %s trusted root is unusable: %s", r.scope, r.name, custodyListOneLine(err.Error()))
		return r
	}
	r.current.Store(client)
	return r
}

func newCustodyListVerifier() *custodyListVerifier {
	return newCustodyListVerifierFrom(tinfoilclient.EmbeddedTrustedRoot(), sigstore.NewClientWithState)
}

func newCustodyListVerifierFrom(compiledRoot []byte, fetch func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error)) *custodyListVerifier {
	return &custodyListVerifier{
		slots:            make(chan struct{}, custodyListConcurrency),
		tufRootRefresher: newTUFRootRefresher("custody list", "Sigstore", compiledRoot, fetch),
	}
}

// refreshLoop fetches the trusted root through TUF at start and then once per
// interval until ctx ends. It runs beside the server; no request waits for it.
func (v *tufRootRefresher) refreshLoop(ctx context.Context) {
	for {
		if ended := v.startRefresh(false); ended != nil {
			select {
			case <-ended:
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-v.after(custodyListRootRefreshInterval):
		}
	}
}

// startRefresh starts one TUF fetch and returns a channel that is closed when
// that fetch has ended, or was given up, and its outcome is in place. It
// starts nothing and returns nil while another fetch is still in progress, and
// for a fetch on demand also when the last fetch was started within the pause.
func (v *tufRootRefresher) startRefresh(onDemand bool) <-chan struct{} {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.running != nil {
		return nil
	}
	now := v.now()
	if onDemand && !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) <= custodyListOnDemandPause {
		return nil
	}
	v.lastAttempt = now
	previous := v.tufState
	ended := make(chan struct{})
	v.running = ended
	go v.runRefresh(ended, previous)
	return ended
}

// runRefresh makes the fetch that startRefresh started and puts its outcome in
// place. Only a fetch that returns both a client and a TUF state changes the
// current root and retained state, together; a failed one keeps both. Either
// way one line is logged.
//
// A fetch cannot hold up later ones for good. Its context ends at the fetch
// limit, and the TUF client sends every request with that context, so a fetch
// that cannot finish returns an error by itself. Should a fetch still not have
// returned after the grace on top of the limit, it is given up here: the
// current root and retained state stay, running is cleared so that a later
// fetch may start, and whatever the given-up fetch returns in the end is
// dropped, never stored. One goroutine stays behind for as long as such a
// fetch is stuck.
func (v *tufRootRefresher) runRefresh(ended chan struct{}, previous *sigstore.TUFState) {
	ctx, cancel := context.WithTimeout(context.Background(), custodyListRootFetchLimit)
	defer cancel()
	returned := make(chan custodyListRootFetch)
	givenUp := make(chan struct{})
	go func() {
		client, state, err := v.fetchRoot(ctx, previous)
		select {
		case returned <- custodyListRootFetch{client: client, state: state, err: err}:
		case <-givenUp:
			log.Printf("%s: a %s trusted root fetch returned after it was given up; its result is dropped", v.scope, v.name)
		}
	}()
	var fetched custodyListRootFetch
	select {
	case fetched = <-returned:
	case <-v.after(custodyListRootFetchLimit + custodyListRootFetchGrace):
		close(givenUp)
		fetched.err = fmt.Errorf("no result after %s, given up", custodyListRootFetchLimit+custodyListRootFetchGrace)
	}
	v.mu.Lock()
	if fetched.err == nil {
		v.current.Store(fetched.client)
		v.tufState = fetched.state
	}
	v.running = nil
	v.mu.Unlock()
	if fetched.err != nil {
		log.Printf("%s: %s trusted root refresh failed, keeping the current root: %s", v.scope, v.name, custodyListOneLine(fetched.err.Error()))
	} else {
		log.Printf("%s: %s trusted root refreshed through TUF", v.scope, v.name)
	}
	close(ended)
}

type custodyListRootFetch struct {
	client *sigstore.Client
	state  *sigstore.TUFState
	err    error
}

func (v *tufRootRefresher) fetchRoot(ctx context.Context, previous *sigstore.TUFState) (client *sigstore.Client, state *sigstore.TUFState, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			client, state, err = nil, nil, fmt.Errorf("panic: %v", recovered)
		}
	}()
	client, state, err = v.fetch(ctx, previous)
	if err == nil && client == nil {
		return nil, nil, errors.New("no client returned")
	}
	if err == nil && state == nil {
		return nil, nil, errors.New("no state returned")
	}
	return client, state, err
}

// refreshOnDemand attempts one bounded on-demand refresh (subject to the
// 10-minute pause) and returns the refreshed client if it differs from prior.
func (v *tufRootRefresher) refreshOnDemand(ctx context.Context, prior *sigstore.Client) *sigstore.Client {
	if ended := v.startRefresh(true); ended != nil {
		select {
		case <-ended:
		case <-v.after(custodyListOnDemandLimit):
			log.Printf("%s: %s trusted root refresh on demand did not finish in %s", v.scope, v.name, custodyListOnDemandLimit)
		case <-ctx.Done():
		}
	}
	if refreshed := v.current.Load(); refreshed != nil && refreshed != prior {
		return refreshed
	}
	return nil
}

// handle serves POST /verify-custody-list. Its only 200 answer is built from
// what verify returns after the signature was verified.
func (v *custodyListVerifier) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	select {
	case v.slots <- struct{}{}:
		defer func() { <-v.slots }()
	case <-r.Context().Done():
		http.Error(w, "verification canceled", http.StatusRequestTimeout)
		return
	}
	// The size limit applies before any parsing: the body is read whole, up
	// to the limit, and only then decoded.
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, custodyListMaxRequestBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "custody list request is too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "unreadable custody list request", http.StatusBadRequest)
		return
	}
	document, bundle, err := decodeCustodyListRequest(raw)
	if errors.Is(err, errCustodyListFieldTooLarge) {
		http.Error(w, "custody list request is too large: "+err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		http.Error(w, "invalid custody list request: "+err.Error(), http.StatusBadRequest)
		return
	}
	verified, err := v.verify(r.Context(), document, bundle)
	if err != nil {
		digest := sha256.Sum256(document)
		log.Printf("custody list verification refused document_sha256=%s reason=%v", hex.EncodeToString(digest[:]), err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(verified)
}

// verify answers for document only when the bundle's signature over it
// verifies. After a refusal it verifies once more, and only under a root
// other than the one that refused: the root of a fetch it starts here if the
// pause allows one, or of a fetch that ended in the meantime. The second
// refusal is final; there is no loop.
func (v *custodyListVerifier) verify(ctx context.Context, document, bundle []byte) (*custodyListResponse, error) {
	client := v.current.Load()
	response, err := verifyCustodyList(client, document, bundle)
	if err == nil {
		return response, nil
	}
	if refreshed := v.refreshOnDemand(ctx, client); refreshed != nil {
		return verifyCustodyList(refreshed, document, bundle)
	}
	return nil, err
}

// verifyCustodyList checks the bundle's signature over document under the
// compiled signer identity and issuer, with client's trusted root. It returns
// an answer only for a verified signature that has a verified transparency
// log time.
func verifyCustodyList(client *sigstore.Client, document, bundle []byte) (*custodyListResponse, error) {
	if client == nil {
		return nil, errors.New("no Sigstore trusted root is loaded")
	}
	logTimes, err := client.VerifyBlob(document, bundle, custodyListSignerIdentity, custodyListSignerIssuer)
	if err != nil {
		return nil, errors.New(custodyListOneLine("custody list signature is not verified: " + err.Error()))
	}
	integrated, err := custodyListIntegratedTime(logTimes)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(document)
	return &custodyListResponse{
		DocumentSHA256: hex.EncodeToString(digest[:]),
		IntegratedTime: integrated.Unix(),
		Policy:         custodyListPolicy,
	}, nil
}

// custodyListIntegratedTime picks the time the answer reports: the earliest
// of the transparency log's verified integrated times. The verifier requires
// one, so an empty list is not expected; it is refused all the same.
func custodyListIntegratedTime(logTimes []time.Time) (time.Time, error) {
	if len(logTimes) == 0 {
		return time.Time{}, errors.New("custody list signature has no verified transparency log time")
	}
	earliest := logTimes[0]
	for _, logTime := range logTimes[1:] {
		if logTime.Before(earliest) {
			earliest = logTime
		}
	}
	if earliest.Unix() <= 0 {
		return time.Time{}, errors.New("custody list signature has an unusable transparency log time")
	}
	return earliest, nil
}

// custodyListOneLine prepares a failure text for the log and for the answer.
// Parts of such a text can come from the bundle, which an untrusted sender
// wrote, so it is cut to a fixed length and kept to one line of printable
// ASCII.
func custodyListOneLine(text string) string {
	if len(text) > custodyListMaxReasonBytes {
		text = text[:custodyListMaxReasonBytes]
	}
	clean := []byte(text)
	for index, character := range clean {
		if character < 0x20 || character > 0x7e {
			clean[index] = '?'
		}
	}
	return string(clean)
}

// errCustodyListFieldTooLarge marks a document or bundle over its size limit.
var errCustodyListFieldTooLarge = errors.New("document or bundle over its size limit")

// decodeCustodyListRequest reads {"document":"<base64>","bundle":"<base64>"}.
// Everything else is refused: another key, a key that appears twice, a missing
// key, a value that is not a string of standard padded base64, a document or
// bundle that decodes to nothing or to more than its limit, and bytes after
// the object. Its errors are fixed texts and never repeat the input.
func decodeCustodyListRequest(raw []byte) ([]byte, []byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, nil, errors.New("not a JSON object")
	}
	var document, bundle []byte
	fields := map[string]*[]byte{"document": &document, "bundle": &bundle}
	limits := map[string]int{"document": custodyListMaxDocumentBytes, "bundle": custodyListMaxBundleBytes}
	seen := make(map[string]bool, len(fields))
	for decoder.More() {
		token, err := decoder.Token()
		key, isString := token.(string)
		if err != nil || !isString {
			return nil, nil, errors.New("malformed JSON")
		}
		field, known := fields[key]
		if !known {
			return nil, nil, errors.New("unknown field")
		}
		if seen[key] {
			return nil, nil, errors.New("duplicate field")
		}
		seen[key] = true
		token, err = decoder.Token()
		value, isString := token.(string)
		if err != nil || !isString {
			return nil, nil, errors.New("field is not a string")
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(value)
		// The decoder skips line breaks. The length comparison refuses them,
		// so that each byte string has exactly one accepted spelling.
		if err != nil || base64.StdEncoding.EncodedLen(len(decoded)) != len(value) {
			return nil, nil, errors.New("field is not standard base64")
		}
		if len(decoded) == 0 {
			return nil, nil, errors.New("field is empty")
		}
		if len(decoded) > limits[key] {
			return nil, nil, errCustodyListFieldTooLarge
		}
		*field = decoded
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, nil, errors.New("malformed JSON")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, nil, errors.New("data after the JSON object")
	}
	if len(seen) != len(fields) {
		return nil, nil, errors.New("missing field")
	}
	return document, bundle, nil
}
