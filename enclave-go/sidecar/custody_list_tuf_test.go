package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	tinfoilclient "github.com/tinfoilsh/tinfoil-go/verifier/client"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

// memoryTUFTransport serves a TUF repository entirely from memory without
// touching the network.
type memoryTUFTransport struct {
	mu       sync.Mutex
	files    map[string][]byte
	requests int
}

func (m *memoryTUFTransport) setFiles(files map[string][]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files = files
}

func (m *memoryTUFTransport) requestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.requests
}

func (m *memoryTUFTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	m.mu.Lock()
	m.requests++
	body, exists := m.files[req.URL.Path]
	m.mu.Unlock()

	code := http.StatusOK
	if !exists {
		code = http.StatusNotFound
	}
	return &http.Response{
		StatusCode: code,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    req,
	}, nil
}

func installMemoryTUFTransport(t *testing.T, initial map[string][]byte) *memoryTUFTransport {
	t.Helper()
	transport := &memoryTUFTransport{files: initial}
	previous := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: transport}
	t.Cleanup(func() { http.DefaultClient = previous })
	return transport
}

type testTUFRepo struct {
	expiry      time.Time
	keys        map[string]ed25519.PrivateKey
	anchor      *metadata.Metadata[metadata.RootType]
	anchorBytes []byte
}

func newTestTUFRepo(t *testing.T) *testTUFRepo {
	t.Helper()
	expiry := time.Now().Add(time.Hour)
	anchor := metadata.Root(expiry)
	keys := make(map[string]ed25519.PrivateKey, 4)
	for _, role := range []string{metadata.ROOT, metadata.TIMESTAMP, metadata.SNAPSHOT, metadata.TARGETS} {
		_, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[role] = priv
		key, err := metadata.KeyFromPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := anchor.Signed.AddKey(key, role); err != nil {
			t.Fatal(err)
		}
	}
	rootSigner, err := signature.LoadSigner(keys[metadata.ROOT], crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anchor.Sign(rootSigner); err != nil {
		t.Fatal(err)
	}
	anchorBytes, err := anchor.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	return &testTUFRepo{
		expiry:      expiry,
		keys:        keys,
		anchor:      anchor,
		anchorBytes: anchorBytes,
	}
}

func (r *testTUFRepo) snapshot(t *testing.T, version int64, trustedRoot []byte) map[string][]byte {
	t.Helper()
	return r.snapshotWithVersions(t, version, version, version, r.keys[metadata.TIMESTAMP], trustedRoot)
}

func (r *testTUFRepo) snapshotWithVersions(
	t *testing.T,
	timestampVersion, snapshotVersion, targetsVersion int64,
	timestampKey ed25519.PrivateKey,
	trustedRoot []byte,
) map[string][]byte {
	t.Helper()
	target := metadata.Targets(r.expiry)
	target.Signed.Version = targetsVersion
	info, err := metadata.TargetFile().FromBytes("trusted_root.json", trustedRoot, "sha256")
	if err != nil {
		t.Fatal(err)
	}
	target.Signed.Targets["trusted_root.json"] = info

	snap := metadata.Snapshot(r.expiry)
	snap.Signed.Version = snapshotVersion
	snap.Signed.Meta["targets.json"] = metadata.MetaFile(targetsVersion)

	stamp := metadata.Timestamp(r.expiry)
	stamp.Signed.Version = timestampVersion
	stamp.Signed.Meta["snapshot.json"] = metadata.MetaFile(snapshotVersion)

	signRole := func(priv ed25519.PrivateKey, sign func(signature.Signer) error) {
		signer, err := signature.LoadSigner(priv, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		if err := sign(signer); err != nil {
			t.Fatal(err)
		}
	}
	signRole(r.keys[metadata.TARGETS], func(s signature.Signer) error { _, err := target.Sign(s); return err })
	signRole(r.keys[metadata.SNAPSHOT], func(s signature.Signer) error { _, err := snap.Sign(s); return err })
	signRole(timestampKey, func(s signature.Signer) error { _, err := stamp.Sign(s); return err })

	targetsBytes, err := target.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	snapshotBytes, err := snap.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	stampBytes, err := stamp.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(trustedRoot)
	return map[string][]byte{
		"/timestamp.json": stampBytes,
		fmt.Sprintf("/%d.snapshot.json", snapshotVersion): snapshotBytes,
		fmt.Sprintf("/%d.targets.json", targetsVersion):   targetsBytes,
		fmt.Sprintf("/targets/%x.trusted_root.json", sum): trustedRoot,
	}
}

func verifierTUFState(v *custodyListVerifier) *sigstore.TUFState {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.tufState
}

// T1: older signed TUF metadata cannot replace a newer accepted root.
func TestCustodyListTUFRefreshRefusesOlderMetadata(t *testing.T) {
	repo := newTestTUFRepo(t)
	v2 := repo.snapshot(t, 2, tinfoilclient.EmbeddedTrustedRoot())
	v3 := repo.snapshot(t, 3, compiledRootWithout(t, "ctlogs"))
	v4 := repo.snapshot(t, 4, tinfoilclient.EmbeddedTrustedRoot())

	transport := installMemoryTUFTransport(t, v3)
	v := newCustodyListVerifierFrom(tinfoilclient.EmbeddedTrustedRoot(), sigstore.NewClientWithState)
	initialState := sigstore.TUFStateFromRoot(repo.anchorBytes)
	v.tufState = initialState
	blob := realListBlob(t)

	// Install version 3 (trusted root without CT logs): bundle no longer verifies.
	<-v.startRefresh(false)
	if _, err := verifyCustodyList(v.current.Load(), blob.document, blob.bundle); err == nil {
		t.Fatal("version 3 root without CT logs still verified the bundle")
	}
	clientAfterV3 := v.current.Load()
	stateAfterV3 := verifierTUFState(v)
	if stateAfterV3 == nil || stateAfterV3 == initialState {
		t.Fatal("version 3 refresh did not advance retained TUF state")
	}

	// Serve a set with one changed byte in the timestamp (signature invalid):
	// refresh fails and leaves both client and retained state unchanged.
	changedTimestamp := make(map[string][]byte, len(v2))
	for name, data := range v2 {
		changedTimestamp[name] = data
	}
	changedTimestamp["/timestamp.json"] = bytes.Replace(v2["/timestamp.json"], []byte(`"version":2`), []byte(`"version":4`), 1)
	if bytes.Equal(changedTimestamp["/timestamp.json"], v2["/timestamp.json"]) {
		t.Fatal("test did not change the timestamp byte")
	}
	transport.setFiles(changedTimestamp)
	<-v.startRefresh(false)
	if v.current.Load() != clientAfterV3 {
		t.Fatal("metadata with a changed timestamp byte replaced current client")
	}
	if verifierTUFState(v) != stateAfterV3 {
		t.Fatal("metadata with a changed timestamp byte changed retained TUF state")
	}

	// Serve the older signed version 2 set (with compiled trusted root):
	// refresh must fail, client and state stay unchanged, and bundle still fails.
	transport.setFiles(v2)
	<-v.startRefresh(false)
	if v.current.Load() != clientAfterV3 {
		t.Fatal("older signed TUF metadata replaced current client")
	}
	if verifierTUFState(v) != stateAfterV3 {
		t.Fatal("older signed TUF metadata changed retained TUF state")
	}
	if _, err := verifyCustodyList(v.current.Load(), blob.document, blob.bundle); err == nil {
		t.Fatal("older signed TUF metadata restored acceptance of the bundle")
	}

	// Serve signed version 4 set (with compiled trusted root): accepted, bundle
	// verifies again, and retained state advances.
	transport.setFiles(v4)
	<-v.startRefresh(false)
	if v.current.Load() == clientAfterV3 {
		t.Fatal("version 4 refresh did not replace current client")
	}
	if verifierTUFState(v) == stateAfterV3 {
		t.Fatal("version 4 refresh did not advance retained TUF state")
	}
	if _, err := verifyCustodyList(v.current.Load(), blob.document, blob.bundle); err != nil {
		t.Fatalf("version 4 root did not verify the bundle: %v", err)
	}

	// Control: a second verifier starting from the anchor with nothing retained
	// accepts that same version 2 set, proving it is valid and the refusal
	// above came from the retained TUF state.
	transport.setFiles(v2)
	control := newCustodyListVerifierFrom(compiledRootWithout(t, "ctlogs"), sigstore.NewClientWithState)
	control.tufState = sigstore.TUFStateFromRoot(repo.anchorBytes)
	<-control.startRefresh(false)
	if _, err := verifyCustodyList(control.current.Load(), blob.document, blob.bundle); err != nil {
		t.Fatalf("control verifier did not accept valid version 2 set: %v", err)
	}
}

// T2: a rotated TUF root is retained across fetches, so serving the pre-rotation
// repository (no 2.root.json, old timestamp key) is refused.
func TestCustodyListTUFRefreshKeepsRotatedRoot(t *testing.T) {
	repo := newTestTUFRepo(t)
	compiled := tinfoilclient.EmbeddedTrustedRoot()

	// Repository before rotation: version 1 metadata signed by the original
	// timestamp key, no 2.root.json.
	before := repo.snapshotWithVersions(t, 1, 1, 1, repo.keys[metadata.TIMESTAMP], compiled)

	// Build 2.root.json replacing the timestamp key, signed by the root key
	// (valid under both root v1 and root v2).
	_, newTimestampPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	rootV2 := metadata.Root(repo.expiry)
	rootV2.Signed.Version = 2
	for _, role := range []string{metadata.ROOT, metadata.SNAPSHOT, metadata.TARGETS} {
		key, err := metadata.KeyFromPublicKey(repo.keys[role].Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := rootV2.Signed.AddKey(key, role); err != nil {
			t.Fatal(err)
		}
	}
	newTimestampKey, err := metadata.KeyFromPublicKey(newTimestampPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := rootV2.Signed.AddKey(newTimestampKey, metadata.TIMESTAMP); err != nil {
		t.Fatal(err)
	}
	rootSigner, err := signature.LoadSigner(repo.keys[metadata.ROOT], crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rootV2.Sign(rootSigner); err != nil {
		t.Fatal(err)
	}
	rootV2Bytes, err := rootV2.ToBytes(false)
	if err != nil {
		t.Fatal(err)
	}

	// Rotated repository: serves 2.root.json and version 2 timestamp signed by
	// the new timestamp key (pointing to the same snapshot v1 and targets v1).
	rotated := repo.snapshotWithVersions(t, 2, 1, 1, newTimestampPriv, compiled)
	rotated["/2.root.json"] = rootV2Bytes

	transport := installMemoryTUFTransport(t, rotated)
	v := newCustodyListVerifierFrom(compiledRootWithout(t, "ctlogs"), sigstore.NewClientWithState)
	initialState := sigstore.TUFStateFromRoot(repo.anchorBytes)
	v.tufState = initialState

	// First fetch accepts 2.root.json and the metadata signed by the new key.
	<-v.startRefresh(false)
	clientAfterRotation := v.current.Load()
	stateAfterRotation := verifierTUFState(v)
	if stateAfterRotation == nil || stateAfterRotation == initialState {
		t.Fatal("root rotation refresh did not succeed")
	}
	if _, err := verifyCustodyList(clientAfterRotation, realListBlob(t).document, realListBlob(t).bundle); err != nil {
		t.Fatalf("client after root rotation did not verify bundle: %v", err)
	}

	// Serve the repository as it was before rotation: no 2.root.json and
	// metadata signed by the old timestamp key. Because root v2 is kept, this
	// refresh must fail and leave client and state untouched.
	transport.setFiles(before)
	<-v.startRefresh(false)
	if v.current.Load() != clientAfterRotation {
		t.Fatal("pre-rotation repository replaced client after root rotation")
	}
	if verifierTUFState(v) != stateAfterRotation {
		t.Fatal("pre-rotation repository changed retained TUF state after root rotation")
	}

	// Control: a verifier starting from the original anchor still accepts the
	// pre-rotation repository, confirming only the retained root caused refusal.
	control := newCustodyListVerifierFrom(compiledRootWithout(t, "ctlogs"), sigstore.NewClientWithState)
	control.tufState = sigstore.TUFStateFromRoot(repo.anchorBytes)
	<-control.startRefresh(false)
	if verifierTUFState(control) == nil || verifierTUFState(control) == initialState {
		t.Fatal("control verifier did not accept valid pre-rotation repository")
	}
	if _, err := verifyCustodyList(control.current.Load(), realListBlob(t).document, realListBlob(t).bundle); err != nil {
		t.Fatalf("control verifier failed to verify bundle: %v", err)
	}
}

// T3: two consecutive fetches against unchanged metadata both succeed.
func TestCustodyListTUFRefreshAllowsUnchangedMetadata(t *testing.T) {
	repo := newTestTUFRepo(t)
	v2 := repo.snapshot(t, 2, tinfoilclient.EmbeddedTrustedRoot())
	installMemoryTUFTransport(t, v2)

	blob := realListBlob(t)
	client1, state1, err := sigstore.NewClientWithState(context.Background(), sigstore.TUFStateFromRoot(repo.anchorBytes))
	if err != nil || client1 == nil || state1 == nil {
		t.Fatalf("first fetch failed: client=%v state=%v err=%v", client1, state1, err)
	}
	if _, err := verifyCustodyList(client1, blob.document, blob.bundle); err != nil {
		t.Fatalf("first client did not verify bundle: %v", err)
	}

	client2, state2, err := sigstore.NewClientWithState(context.Background(), state1)
	if err != nil || client2 == nil || state2 == nil {
		t.Fatalf("second fetch with unchanged metadata failed: client=%v state=%v err=%v", client2, state2, err)
	}
	if _, err := verifyCustodyList(client2, blob.document, blob.bundle); err != nil {
		t.Fatalf("second client did not verify bundle: %v", err)
	}
}

// T4: each fetch uses a private temporary directory, removes it on both success
// and failure, never writes to HOME, and fails without sending requests when
// TMPDIR does not exist.
func TestCustodyListTUFRefreshPrivateDirectoryAndHomeIsolation(t *testing.T) {
	tmpDir := t.TempDir()
	homeDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)
	t.Setenv("HOME", homeDir)

	repo := newTestTUFRepo(t)
	v2 := repo.snapshot(t, 2, tinfoilclient.EmbeddedTrustedRoot())
	transport := installMemoryTUFTransport(t, v2)

	assertDirEmpty := func(label, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("reading %s: %v", label, err)
		}
		if len(entries) != 0 {
			names := make([]string, 0, len(entries))
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			t.Fatalf("%s is not empty after fetch: %v", label, names)
		}
	}

	// Successful fetch cleans up TMPDIR and never touches HOME.
	client, state, err := sigstore.NewClientWithState(context.Background(), sigstore.TUFStateFromRoot(repo.anchorBytes))
	if err != nil || client == nil || state == nil {
		t.Fatalf("successful fetch failed: client=%v state=%v err=%v", client, state, err)
	}
	assertDirEmpty("TMPDIR after success", tmpDir)
	assertDirEmpty("HOME after success", homeDir)

	// Failed fetch cleans up TMPDIR and never touches HOME.
	transport.setFiles(map[string][]byte{})
	if c, s, err := sigstore.NewClientWithState(context.Background(), state); err == nil || c != nil || s != nil {
		t.Fatalf("expected failed fetch, got client=%v state=%v err=%v", c, s, err)
	}
	assertDirEmpty("TMPDIR after failure", tmpDir)
	assertDirEmpty("HOME after failure", homeDir)

	// Missing TMPDIR fails without sending any HTTP request and keeps current root.
	transport.setFiles(v2)
	t.Setenv("TMPDIR", filepath.Join(tmpDir, "missing-dir"))
	v := newCustodyListVerifierFrom(tinfoilclient.EmbeddedTrustedRoot(), sigstore.NewClientWithState)
	v.tufState = state
	beforeClient := v.current.Load()
	beforeRequests := transport.requestCount()

	<-v.startRefresh(false)
	if transport.requestCount() != beforeRequests {
		t.Fatalf("fetch with missing TMPDIR sent %d requests, want 0", transport.requestCount()-beforeRequests)
	}
	if v.current.Load() != beforeClient {
		t.Fatal("fetch with missing TMPDIR changed current client")
	}
	if verifierTUFState(v) != state {
		t.Fatal("fetch with missing TMPDIR changed retained TUF state")
	}
}

// T5: sidecar verifier passes nil first, hands on returned state after success,
// preserves previous state after failures and given-up fetches, and treats a
// client without state as a failed fetch ("no state returned").
func TestCustodyListVerifierStateTransitions(t *testing.T) {
	client1 := compiledClient(t)
	client2 := sigstoreClient(t, compiledRootWithout(t, "ctlogs"))
	clientLate := sigstoreClient(t, compiledRootWithout(t, "ctlogs"))
	state1 := sigstore.TUFStateFromRoot([]byte("state-1"))
	stateFailed := sigstore.TUFStateFromRoot([]byte("state-failed"))
	state2 := sigstore.TUFStateFromRoot([]byte("state-2"))
	stateLate := sigstore.TUFStateFromRoot([]byte("state-late"))

	var seenMu sync.Mutex
	var seen []*sigstore.TUFState
	record := func(prev *sigstore.TUFState) {
		seenMu.Lock()
		seen = append(seen, prev)
		seenMu.Unlock()
	}

	releaseStuck := make(chan struct{})
	stuckStarted := make(chan struct{})

	h := newCustodyListHarness(
		t,
		tinfoilclient.EmbeddedTrustedRoot(),
		// 1: succeeds with client1, state1 (must receive nil).
		func(_ context.Context, prev *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			record(prev)
			return client1, state1, nil
		},
		// 2: fails (must receive state1).
		func(_ context.Context, prev *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			record(prev)
			return nil, stateFailed, errors.New("fetch error")
		},
		// 3: returns client without state (must receive state1, count as failed).
		func(_ context.Context, prev *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			record(prev)
			return client2, nil, nil
		},
		// 4: blocks until given up, then returns clientLate, stateLate.
		func(_ context.Context, prev *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			record(prev)
			close(stuckStarted)
			<-releaseStuck
			return clientLate, stateLate, nil
		},
		// 5: runs after fetch 4 is given up (must receive state1), returns client2, state2.
		func(_ context.Context, prev *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			record(prev)
			return client2, state2, nil
		},
		// 6: runs after fetch 4 finally returns late (must receive state2).
		func(_ context.Context, prev *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			record(prev)
			return client2, state2, nil
		},
	)

	// Fetch 1: succeeds.
	<-h.verifier.startRefresh(false)
	if h.verifier.current.Load() != client1 || verifierTUFState(h.verifier) != state1 {
		t.Fatal("fetch 1 did not store client1 and state1 together")
	}

	// Fetch 2: fails; client1 and state1 stay.
	<-h.verifier.startRefresh(false)
	if h.verifier.current.Load() != client1 || verifierTUFState(h.verifier) != state1 {
		t.Fatal("failed fetch 2 changed client or state")
	}

	// Fetch 3: client without state counts as failed with "no state returned".
	<-h.verifier.startRefresh(false)
	if h.verifier.current.Load() != client1 || verifierTUFState(h.verifier) != state1 {
		t.Fatal("fetch 3 returning nil state changed client or state")
	}
	if !strings.Contains(h.logs(), "no state returned") {
		t.Fatalf("missing log text %q in logs: %q", "no state returned", h.logs())
	}

	// Fetch 4: given up after limit+grace; client1 and state1 stay.
	ended4 := h.verifier.startRefresh(false)
	<-stuckStarted
	h.awaitTimers(custodyListTestGiveUp, 4)
	for range 4 {
		h.fire(custodyListTestGiveUp)
	}
	<-ended4
	if h.verifier.current.Load() != client1 || verifierTUFState(h.verifier) != state1 {
		t.Fatal("given-up fetch 4 changed client or state")
	}

	// Fetch 5: succeeds with client2 and state2.
	<-h.verifier.startRefresh(false)
	if h.verifier.current.Load() != client2 || verifierTUFState(h.verifier) != state2 {
		t.Fatal("fetch 5 did not store client2 and state2 together")
	}

	// Release given-up fetch 4; its late result must change neither root nor state.
	close(releaseStuck)
	h.awaitLog("returned after it was given up")
	if h.verifier.current.Load() != client2 || verifierTUFState(h.verifier) != state2 {
		t.Fatal("late result of given-up fetch 4 overwrote client or state")
	}

	// Fetch 6: confirms the next fetch receives state2.
	<-h.verifier.startRefresh(false)

	seenMu.Lock()
	defer seenMu.Unlock()
	wantSeen := []*sigstore.TUFState{nil, state1, state1, state1, state1, state2}
	if len(seen) != len(wantSeen) {
		t.Fatalf("recorded %d fetches, want %d", len(seen), len(wantSeen))
	}
	for i, want := range wantSeen {
		if seen[i] != want {
			t.Fatalf("fetch %d received state %p, want %p", i+1, seen[i], want)
		}
	}
}
