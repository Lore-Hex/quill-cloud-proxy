// Privatemode release manifest verification.
//
// The sidecar periodically fetches the live Privatemode manifest from the
// vendor CDN. Whenever its SHA-256 differs from the last verified release (or
// every 6 hours for the cached digest to pick up a newer tag for identical
// manifest bytes), the sidecar fetches the repository's GitHub attestations
// for that digest and verifies all inline immutable release bundles against
// GitHub's Sigstore trusted root, choosing the highest verified semver tag.
//
// All endpoints, repository identifiers, limits, and intervals are compiled
// constants; nothing from the environment, flags, or request input can change
// what is fetched or accepted.
//
// GitHub's trusted root follows the same lifecycle as the custody list's
// Sigstore root: compiled fallback in the measured image, TUF refresh from
// https://tuf-repo.github.com at startup and every 12 hours with retained
// monotonic TUF state, and bounded on-demand refresh after a verification
// failure with a 10-minute pause.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

const (
	privatemodeManifestURL        = "https://cdn.confidential.cloud/privatemode/v2/manifest.json"
	privatemodeAttestationsPrefix = "https://api.github.com/repos/edgelesssys/privatemode-public/attestations/sha256:"
	privatemodeHTTPUserAgent      = "trustedrouter-attest-sidecar"

	privatemodeManifestMaxBytes     = 64 << 10
	privatemodeAttestationsMaxBytes = 1 << 20
	privatemodeManifestTimeout      = 15 * time.Second
	privatemodeAttestationsTimeout  = 15 * time.Second

	privatemodePollInterval          = 2 * time.Minute
	privatemodeRateLimitDefaultWait  = 15 * time.Minute
	privatemodeRateLimitMaxWait      = 60 * time.Minute
	privatemodeDigestRecheckInterval = 6 * time.Hour

	privatemodeCheckOK                       = "ok"
	privatemodeReasonUnavailable             = "privatemode release unavailable"
	privatemodeReasonDisabled                = "privatemode release disabled"
	privatemodeReasonManifestFetch           = "privatemode manifest fetch failed"
	privatemodeReasonAttestationsFetch       = "privatemode attestations fetch failed"
	privatemodeReasonAttestationsRateLimited = "privatemode attestations rate limited"
	privatemodeReasonVerificationFailed      = "privatemode release verification failed"
)

// privatemodeDigestBackoffWaits defines the per-digest GitHub lookup retry
// schedule for one unchanged unverified manifest digest: 2, 4, 8, 16, 30
// minutes, then 30 minutes thereafter. With additive 0-25% jitter (never
// shortening), one unchanged unverified digest makes at most 5 GitHub API
// requests in [0, 60m) (at 0, 2, 6, 14, 30m; at most 6 including the exact
// 60m boundary at zero jitter) and at most 2 per hour thereafter.
var privatemodeDigestBackoffWaits = [...]time.Duration{
	2 * time.Minute,
	4 * time.Minute,
	8 * time.Minute,
	16 * time.Minute,
	30 * time.Minute,
}

func digestBackoffWait(step int) time.Duration {
	if step < 0 {
		step = 0
	}
	if step >= len(privatemodeDigestBackoffWaits) {
		return privatemodeDigestBackoffWaits[len(privatemodeDigestBackoffWaits)-1]
	}
	return privatemodeDigestBackoffWaits[step]
}

type privatemodeReleaseResponse struct {
	Manifest    string    `json:"manifest"`
	SHA256      string    `json:"sha256"`
	Tag         string    `json:"tag"`
	SignedAt    time.Time `json:"signed_at"`
	LastCheck   string    `json:"last_check"`
	LastCheckAt string    `json:"last_check_at"`
}

type privatemodeReleaseUnavailableResponse struct {
	Error       string `json:"error"`
	LastCheck   string `json:"last_check"`
	LastCheckAt string `json:"last_check_at,omitempty"`
}

type verifiedPrivatemodeRelease struct {
	manifest []byte
	sha256   string
	tag      string
	signedAt time.Time
}

type httpStatusError struct {
	status     int
	retryAfter time.Duration
	rateLimit  bool
}

func (e *httpStatusError) Error() string {
	return "unexpected HTTP status " + strconv.Itoa(e.status)
}

type privatemodeReleaseWatcher struct {
	root *tufRootRefresher

	httpClient *http.Client
	pollAfter  func(time.Duration) <-chan time.Time
	jitter     func(time.Duration) time.Duration
	now        func() time.Time

	mu               sync.RWMutex
	verified         *verifiedPrivatemodeRelease
	lastLookupAt     time.Time
	githubNotBefore  time.Time
	backoffDigest    string
	backoffStep      int
	backoffNotBefore time.Time
	lastReason       string
	lastCheck        string
	lastCheckAt      time.Time
	lastFailedLogKey string
}

func newPrivatemodeReleaseWatcher() *privatemodeReleaseWatcher {
	client := &http.Client{
		Transport: newPrivatemodeReleaseTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return newPrivatemodeReleaseWatcherFrom(
		sigstore.EmbeddedGitHubTrustedRoot(),
		sigstore.NewGitHubClientWithState,
		client,
	)
}

func newPrivatemodeReleaseWatcherFrom(
	compiledRoot []byte,
	tufFetch func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error),
	httpClient *http.Client,
) *privatemodeReleaseWatcher {
	return &privatemodeReleaseWatcher{
		root:       newTUFRootRefresher("privatemode release", "GitHub", compiledRoot, tufFetch),
		httpClient: httpClient,
		pollAfter:  time.After,
		jitter:     cryptoRandDuration,
		now:        time.Now,
		lastReason: privatemodeReasonUnavailable,
		lastCheck:  privatemodeReasonUnavailable,
	}
}

func cryptoRandDuration(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(limit)))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())
}

func (w *privatemodeReleaseWatcher) currentTime() time.Time {
	if w.now != nil {
		return w.now().UTC()
	}
	return time.Now().UTC()
}

func (w *privatemodeReleaseWatcher) markDisabled() {
	w.mu.Lock()
	w.lastReason = privatemodeReasonDisabled
	w.lastCheck = privatemodeReasonDisabled
	w.mu.Unlock()
}

// addJitter adds 0 to 25 percent to base and never shortens it.
func (w *privatemodeReleaseWatcher) addJitter(base time.Duration) time.Duration {
	if base <= 0 || w.jitter == nil {
		return base
	}
	span := base / 4
	if span <= 0 {
		return base
	}
	j := w.jitter(span + 1)
	if j < 0 {
		j = 0
	}
	if j > span {
		j = span
	}
	return base + j
}

// parseRateLimitDelay extracts the longest positive wait requested by
// Retry-After (seconds or HTTP-date) or X-RateLimit-Reset (Unix epoch seconds),
// capped at privatemodeRateLimitMaxWait (60 minutes).
func parseRateLimitDelay(h http.Header, now time.Time) time.Duration {
	var best time.Duration
	if raw := strings.TrimSpace(h.Get("Retry-After")); raw != "" {
		if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
			if secs > 0 {
				if secs >= int64(privatemodeRateLimitMaxWait/time.Second) {
					best = max(best, privatemodeRateLimitMaxWait)
				} else {
					best = max(best, time.Duration(secs)*time.Second)
				}
			}
		} else if parsed, err := http.ParseTime(raw); err == nil {
			if d := parsed.Sub(now); d > 0 {
				best = max(best, d)
			}
		}
	}
	if raw := strings.TrimSpace(h.Get("X-RateLimit-Reset")); raw != "" {
		if unixSec, err := strconv.ParseInt(raw, 10, 64); err == nil && unixSec > 0 {
			if d := time.Unix(unixSec, 0).Sub(now); d > 0 {
				best = max(best, d)
			}
		}
	}
	if best > privatemodeRateLimitMaxWait {
		best = privatemodeRateLimitMaxWait
	}
	return best
}

func (w *privatemodeReleaseWatcher) recordGitHubRateLimit(now time.Time, retryAfter time.Duration) {
	delay := retryAfter
	if delay <= 0 {
		delay = privatemodeRateLimitDefaultWait
	}
	if delay > privatemodeRateLimitMaxWait {
		delay = privatemodeRateLimitMaxWait
	}
	wait := min(w.addJitter(delay), privatemodeRateLimitMaxWait)
	deadline := now.Add(wait)
	w.mu.Lock()
	if deadline.After(w.githubNotBefore) {
		w.githubNotBefore = deadline
	}
	w.mu.Unlock()
}

func (w *privatemodeReleaseWatcher) clearDigestBackoff() {
	w.mu.Lock()
	w.backoffDigest = ""
	w.backoffStep = 0
	w.backoffNotBefore = time.Time{}
	w.mu.Unlock()
}

func (w *privatemodeReleaseWatcher) githubLookupBlocked(sha256Hex string, now time.Time) (rateLimited, backedOff bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.backoffDigest != "" && w.backoffDigest != sha256Hex {
		// Changed digest starts again at 2 minutes on failure, while still
		// honouring the shared GitHub "not before" time below.
		w.backoffDigest = ""
		w.backoffStep = 0
		w.backoffNotBefore = time.Time{}
	}
	if !w.githubNotBefore.IsZero() && now.Before(w.githubNotBefore) {
		return true, false
	}
	if w.backoffDigest == sha256Hex && !w.backoffNotBefore.IsZero() && now.Before(w.backoffNotBefore) {
		return false, true
	}
	return false, false
}

func (w *privatemodeReleaseWatcher) recordDigestFailure(sha256Hex string, now time.Time) {
	w.mu.Lock()
	step := 0
	if w.backoffDigest == sha256Hex {
		step = w.backoffStep
	} else {
		w.backoffDigest = sha256Hex
	}
	base := digestBackoffWait(step)
	nextStep := step + 1
	if nextStep >= len(privatemodeDigestBackoffWaits) {
		nextStep = len(privatemodeDigestBackoffWaits) - 1
	}
	w.backoffStep = nextStep
	w.mu.Unlock()

	wait := w.addJitter(base)
	deadline := now.Add(wait)
	w.mu.Lock()
	if w.backoffDigest == sha256Hex {
		w.backoffNotBefore = deadline
	}
	w.mu.Unlock()
}

// pollLoop polls the vendor CDN manifest at startup and every 2 minutes with
// additive 0-25% jitter (never shortening), so a new release is noticed quickly
// even while GitHub attestation lookups wait on per-digest backoff or the
// shared GitHub rate-limit deadline.
func (w *privatemodeReleaseWatcher) pollLoop(ctx context.Context) {
	for {
		_ = w.pollOnce(ctx)
		wait := w.addJitter(privatemodePollInterval)
		select {
		case <-ctx.Done():
			return
		case <-w.pollAfter(wait):
		}
	}
}

func (w *privatemodeReleaseWatcher) pollOnce(ctx context.Context) error {
	manifestBytes, err := w.fetchManifest(ctx)
	if err != nil {
		w.recordFailure(privatemodeReasonManifestFetch, "")
		return err
	}
	sum := sha256.Sum256(manifestBytes)
	sha256Hex := hex.EncodeToString(sum[:])

	now := w.currentTime()
	current, lastLookupAt, ghNotBefore := w.snapshotForPoll()
	if current != nil && current.sha256 == sha256Hex {
		w.clearDigestBackoff()
		if !lastLookupAt.IsZero() && now.Sub(lastLookupAt) < privatemodeDigestRecheckInterval {
			w.recordSuccessCheck(now)
			return nil
		}
		if !ghNotBefore.IsZero() && now.Before(ghNotBefore) {
			w.recordSuccessCheck(now)
			return nil
		}
		// Periodic 6-hour recheck of the cached digest to discover a newer
		// tag signed for identical manifest bytes. A failure here changes
		// nothing about the verified release or check visibility, while
		// fetchAttestationBundles still records any 403/429 shared deadline.
		w.recordLookupAttempt(sha256Hex, now)
		bundles, err := w.fetchAttestationBundles(ctx, sha256Hex)
		if err != nil || len(bundles) == 0 {
			return nil
		}
		tag, signedAt, err := w.verifyBundles(ctx, manifestBytes, bundles)
		if err != nil {
			return nil
		}
		w.mu.Lock()
		changed := false
		if w.verified != nil && w.verified.sha256 == sha256Hex {
			if compareSemverTags(tag, w.verified.tag) > 0 {
				w.verified = &verifiedPrivatemodeRelease{
					manifest: bytes.Clone(manifestBytes),
					sha256:   sha256Hex,
					tag:      tag,
					signedAt: signedAt.UTC(),
				}
				changed = true
			}
			w.lastLookupAt = now
			w.lastCheck = privatemodeCheckOK
			w.lastCheckAt = now
			w.lastFailedLogKey = ""
		}
		w.mu.Unlock()
		if changed {
			log.Printf("privatemode release: verified tag=%s sha256=%s", tag, sha256Hex)
		}
		return nil
	}

	if rateLimited, backedOff := w.githubLookupBlocked(sha256Hex, now); rateLimited {
		w.recordFailure(privatemodeReasonAttestationsRateLimited, sha256Hex)
		return nil
	} else if backedOff {
		return nil
	}

	bundles, err := w.fetchAttestationBundles(ctx, sha256Hex)
	if err != nil {
		w.recordDigestFailure(sha256Hex, w.currentTime())
		reason := privatemodeReasonAttestationsFetch
		var statusErr *httpStatusError
		if errors.As(err, &statusErr) && statusErr.rateLimit {
			reason = privatemodeReasonAttestationsRateLimited
		}
		w.recordFailure(reason, sha256Hex)
		return err
	}
	if len(bundles) == 0 {
		w.recordDigestFailure(sha256Hex, w.currentTime())
		w.recordFailure(privatemodeReasonVerificationFailed, sha256Hex)
		return errors.New("no inline attestation bundles")
	}

	tag, signedAt, err := w.verifyBundles(ctx, manifestBytes, bundles)
	if err != nil {
		w.recordDigestFailure(sha256Hex, w.currentTime())
		w.recordFailure(privatemodeReasonVerificationFailed, sha256Hex)
		return err
	}

	checkedAt := w.currentTime()
	w.mu.Lock()
	changed := w.verified == nil || w.verified.sha256 != sha256Hex || w.verified.tag != tag
	w.verified = &verifiedPrivatemodeRelease{
		manifest: bytes.Clone(manifestBytes),
		sha256:   sha256Hex,
		tag:      tag,
		signedAt: signedAt.UTC(),
	}
	w.lastLookupAt = checkedAt
	w.backoffDigest = ""
	w.backoffStep = 0
	w.backoffNotBefore = time.Time{}
	w.lastCheck = privatemodeCheckOK
	w.lastCheckAt = checkedAt
	w.lastFailedLogKey = ""
	w.mu.Unlock()

	if changed {
		log.Printf("privatemode release: verified tag=%s sha256=%s", tag, sha256Hex)
	}
	return nil
}

func (w *privatemodeReleaseWatcher) recordLookupAttempt(sha256Hex string, at time.Time) {
	w.mu.Lock()
	if w.verified != nil && w.verified.sha256 == sha256Hex {
		w.lastLookupAt = at
	}
	w.mu.Unlock()
}

func (w *privatemodeReleaseWatcher) recordSuccessCheck(at time.Time) {
	w.mu.Lock()
	w.lastCheck = privatemodeCheckOK
	w.lastCheckAt = at
	w.lastFailedLogKey = ""
	w.mu.Unlock()
}

func (w *privatemodeReleaseWatcher) recordFailure(reason, digest string) {
	now := w.currentTime()
	key := reason + "|" + digest
	w.mu.Lock()
	w.lastReason = reason
	w.lastCheck = reason
	w.lastCheckAt = now
	shouldLog := key != w.lastFailedLogKey
	if shouldLog {
		w.lastFailedLogKey = key
	}
	w.mu.Unlock()

	if shouldLog {
		if digest != "" {
			log.Printf("privatemode release: check failed reason=%s sha256=%s", reason, digest)
		} else {
			log.Printf("privatemode release: check failed reason=%s", reason)
		}
	}
}

func (w *privatemodeReleaseWatcher) snapshot() *verifiedPrivatemodeRelease {
	rel, _, _ := w.snapshotForPoll()
	return rel
}

func (w *privatemodeReleaseWatcher) snapshotForPoll() (*verifiedPrivatemodeRelease, time.Time, time.Time) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.verified == nil {
		return nil, w.lastLookupAt, w.githubNotBefore
	}
	cp := *w.verified
	cp.manifest = bytes.Clone(w.verified.manifest)
	return &cp, w.lastLookupAt, w.githubNotBefore
}

func (w *privatemodeReleaseWatcher) responseSnapshot() (rel *verifiedPrivatemodeRelease, reason, lastCheck, lastCheckAt string) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.verified != nil {
		cp := *w.verified
		cp.manifest = bytes.Clone(w.verified.manifest)
		rel = &cp
	}
	reason = w.lastReason
	if reason == "" {
		reason = privatemodeReasonUnavailable
	}
	lastCheck = w.lastCheck
	if lastCheck == "" {
		lastCheck = reason
	}
	if !w.lastCheckAt.IsZero() {
		lastCheckAt = w.lastCheckAt.UTC().Format(time.RFC3339Nano)
	}
	return rel, reason, lastCheck, lastCheckAt
}

func (w *privatemodeReleaseWatcher) fetchManifest(ctx context.Context) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, privatemodeManifestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, privatemodeManifestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", privatemodeHTTPUserAgent)

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{
			status: resp.StatusCode,
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, privatemodeManifestMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) == 0 || len(body) > privatemodeManifestMaxBytes {
		return nil, errors.New("manifest size out of bounds")
	}
	return body, nil
}

func (w *privatemodeReleaseWatcher) fetchAttestationBundles(ctx context.Context, sha256Hex string) ([][]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, privatemodeAttestationsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, privatemodeAttestationsPrefix+sha256Hex, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", privatemodeHTTPUserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		rateLimit := resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests
		var retryAfter time.Duration
		if rateLimit {
			now := w.currentTime()
			retryAfter = parseRateLimitDelay(resp.Header, now)
			w.recordGitHubRateLimit(now, retryAfter)
		}
		return nil, &httpStatusError{
			status:     resp.StatusCode,
			retryAfter: retryAfter,
			rateLimit:  rateLimit,
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, privatemodeAttestationsMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > privatemodeAttestationsMaxBytes {
		return nil, errors.New("attestations response size out of bounds")
	}
	var payload struct {
		Attestations []struct {
			Bundle json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, errors.New("invalid attestations JSON")
	}
	var bundles [][]byte
	for _, entry := range payload.Attestations {
		trimmed := bytes.TrimSpace(entry.Bundle)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		bundles = append(bundles, bytes.Clone(trimmed))
	}
	return bundles, nil
}

// verifyBundles verifies every inline bundle against the current GitHub
// trusted root and selects the highest verified semver tag. If no bundle
// verifies, it attempts one bounded on-demand TUF refresh (respecting the
// 10-minute pause) and retries once under the refreshed root if it changed.
func (w *privatemodeReleaseWatcher) verifyBundles(ctx context.Context, manifestBytes []byte, bundles [][]byte) (string, time.Time, error) {
	client := w.root.current.Load()
	if tag, signedAt, err := verifyHighestGitHubReleaseBundle(client, manifestBytes, bundles); err == nil {
		return tag, signedAt, nil
	}
	if refreshed := w.root.refreshOnDemand(ctx, client); refreshed != nil {
		return verifyHighestGitHubReleaseBundle(refreshed, manifestBytes, bundles)
	}
	return "", time.Time{}, errors.New("no inline bundle verified")
}

func verifyHighestGitHubReleaseBundle(client *sigstore.Client, manifestBytes []byte, bundles [][]byte) (string, time.Time, error) {
	if client == nil {
		return "", time.Time{}, errors.New("no GitHub trusted root is loaded")
	}
	var (
		bestTag      string
		bestSignedAt time.Time
		found        bool
		lastErr      error
	)
	for _, bundleJSON := range bundles {
		tag, signedAt, err := client.VerifyGitHubRelease(manifestBytes, bundleJSON)
		if err != nil {
			lastErr = err
			continue
		}
		if !found {
			bestTag, bestSignedAt, found = tag, signedAt, true
			continue
		}
		cmp := compareSemverTags(tag, bestTag)
		if cmp > 0 || (cmp == 0 && signedAt.After(bestSignedAt)) {
			bestTag, bestSignedAt = tag, signedAt
		}
	}
	if found {
		return bestTag, bestSignedAt, nil
	}
	if lastErr == nil {
		return "", time.Time{}, errors.New("no inline bundle verified")
	}
	return "", time.Time{}, lastErr
}

func parseSemverTag(tag string) (major, minor, patch uint64, ok bool) {
	if !strings.HasPrefix(tag, "v") {
		return 0, 0, 0, false
	}
	parts := strings.Split(tag[1:], ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.ParseUint(parts[0], 10, 64)
	minV, err2 := strconv.ParseUint(parts[1], 10, 64)
	pat, err3 := strconv.ParseUint(parts[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, minV, pat, true
}

func compareSemverTags(a, b string) int {
	aMaj, aMin, aPat, aOK := parseSemverTag(a)
	bMaj, bMin, bPat, bOK := parseSemverTag(b)
	if !aOK || !bOK {
		return strings.Compare(a, b)
	}
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1
		}
		return 1
	}
	if aMin != bMin {
		if aMin < bMin {
			return -1
		}
		return 1
	}
	if aPat != bPat {
		if aPat < bPat {
			return -1
		}
		return 1
	}
	return 0
}

// handle serves GET /privatemode-release. It ignores all request input and
// returns either the last verified release with check visibility or HTTP 503
// with a fixed reason and check visibility.
func (w *privatemodeReleaseWatcher) handle(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rel, reason, lastCheck, lastCheckAt := w.responseSnapshot()
	rw.Header().Set("Content-Type", "application/json")
	if rel == nil {
		rw.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(rw).Encode(privatemodeReleaseUnavailableResponse{
			Error:       reason,
			LastCheck:   lastCheck,
			LastCheckAt: lastCheckAt,
		})
		return
	}
	_ = json.NewEncoder(rw).Encode(privatemodeReleaseResponse{
		Manifest:    base64.StdEncoding.EncodeToString(rel.manifest),
		SHA256:      rel.sha256,
		Tag:         rel.tag,
		SignedAt:    rel.signedAt,
		LastCheck:   lastCheck,
		LastCheckAt: lastCheckAt,
	})
}
