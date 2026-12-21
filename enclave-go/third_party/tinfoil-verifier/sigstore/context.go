package sigstore

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/util"
	"github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
)

// maxTUFMetadataBytes bounds each persisted TUF metadata file read back after
// a successful refresh.
const maxTUFMetadataBytes = 8 << 20

// TUFState holds the verified TUF metadata that one fetch ended with: root,
// timestamp, snapshot and targets. It is never modified after construction and
// lives in memory only.
type TUFState struct {
	root      []byte
	timestamp []byte
	snapshot  []byte
	targets   []byte
}

// TUFStateFromRoot builds a starting TUFState holding only a copy of root and
// no other metadata. It exists for a TUF repository whose first root is not
// the one compiled into sigstore-go, which here means: for tests.
func TUFStateFromRoot(rootBytes []byte) *TUFState {
	return &TUFState{
		root: bytes.Clone(rootBytes),
	}
}

// NewClientWithState fetches the Sigstore trusted root through TUF with a
// bound on every HTTP request via ctx and carries TUF metadata from previous
// into the refresh so that TUF enforces monotonic metadata versions and root
// updates.
//
// When previous is nil (no fetch has succeeded yet), the fetch starts from the
// TUF root compiled into sigstore-go with no prior metadata. On success it
// returns the parsed Client together with the new TUFState produced by that
// refresh. On any failure it returns nil, nil, err.
//
// Each call uses a fresh private temporary directory as the TUF client's cache
// path and removes it before returning; the default cache under the user's
// home directory is never read or written.
func NewClientWithState(ctx context.Context, previous *TUFState) (*Client, *TUFState, error) {
	return newClientWithStateForRepo(ctx, "", nil, previous)
}

// NewGitHubClientWithState fetches GitHub's Sigstore trusted root through TUF
// from https://tuf-repo.github.com with a bound on every HTTP request via ctx
// and carries TUF metadata from previous into the refresh so that TUF enforces
// monotonic metadata versions and root updates.
//
// When previous is nil (no fetch has succeeded yet), the fetch starts from the
// compiled GitHub TUF root (tuf-root.json) with no prior metadata. On success
// it returns the parsed Client together with the new TUFState produced by that
// refresh. On any failure it returns nil, nil, err.
func NewGitHubClientWithState(ctx context.Context, previous *TUFState) (*Client, *TUFState, error) {
	return newClientWithStateForRepo(ctx, GitHubTUFRepoURL, embeddedGitHubTUFRoot, previous)
}

func newClientWithStateForRepo(ctx context.Context, repoURL string, defaultRoot []byte, previous *TUFState) (*Client, *TUFState, error) {
	trustRootJSON, nextState, err := fetchTrustRootWithStateForRepo(ctx, repoURL, defaultRoot, previous)
	if err != nil {
		return nil, nil, fmt.Errorf("fetching trust root: %w", err)
	}

	trustRoot, err := root.NewTrustedRootFromJSON(trustRootJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing trust root: %w", err)
	}

	return &Client{
		trustRoot: trustRoot,
	}, nextState, nil
}

// fetchTrustRootWithStateForRepo performs one online TUF refresh using a
// private temporary cache directory, the same single-attempt fetcher and
// process-wide HTTP client (with ctx attached to every request), and returns
// the verified trusted_root.json target bytes together with the resulting TUF
// metadata state.
func fetchTrustRootWithStateForRepo(ctx context.Context, repoURL string, defaultRoot []byte, previous *TUFState) ([]byte, *TUFState, error) {
	cacheDir, err := os.MkdirTemp("", "sigstore-tuf-*")
	if err != nil {
		return nil, nil, fmt.Errorf("creating TUF cache directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(cacheDir) }()

	tufFetcher := fetcher.NewDefaultFetcher()
	tufFetcher.SetHTTPUserAgent(util.ConstructUserAgent())
	tufFetcher.SetHTTPClient(contextHTTPClient{ctx: ctx, client: http.DefaultClient})

	tufOpts := tuf.
		DefaultOptions().
		WithCachePath(cacheDir).
		WithCacheValidity(tuf.NoCache).
		WithFetcher(tufFetcher)
	if repoURL != "" {
		tufOpts = tufOpts.WithRepositoryBaseURL(repoURL)
	}
	if previous != nil {
		tufOpts = tufOpts.WithRoot(bytes.Clone(previous.root))
	} else if len(defaultRoot) > 0 {
		tufOpts = tufOpts.WithRoot(bytes.Clone(defaultRoot))
	}

	metadataDir := filepath.Join(tufOpts.CachePath, tuf.URLToPath(tufOpts.RepositoryBaseURL))
	if err := os.MkdirAll(metadataDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("creating TUF metadata directory: %w", err)
	}
	if previous != nil {
		seedDir, err := os.OpenRoot(metadataDir)
		if err != nil {
			return nil, nil, fmt.Errorf("opening TUF metadata directory: %w", err)
		}
		for _, item := range []struct {
			name string
			data []byte
		}{
			{name: "timestamp.json", data: previous.timestamp},
			{name: "snapshot.json", data: previous.snapshot},
			{name: "targets.json", data: previous.targets},
		} {
			if len(item.data) == 0 {
				continue
			}
			if err := seedDir.WriteFile(item.name, item.data, 0o600); err != nil {
				_ = seedDir.Close()
				return nil, nil, fmt.Errorf("writing TUF %s: %w", item.name, err)
			}
		}
		if err := seedDir.Close(); err != nil {
			return nil, nil, fmt.Errorf("closing TUF metadata directory: %w", err)
		}
	}

	client, err := tuf.New(tufOpts)
	if err != nil {
		return nil, nil, err
	}

	trustRootJSON, err := client.GetTarget("trusted_root.json")
	if err != nil {
		return nil, nil, err
	}

	nextState, err := readTUFState(metadataDir)
	if err != nil {
		return nil, nil, fmt.Errorf("reading TUF state: %w", err)
	}
	return trustRootJSON, nextState, nil
}

func readTUFState(metadataDir string) (*TUFState, error) {
	rootDir, err := os.OpenRoot(metadataDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rootDir.Close() }()

	rootBytes, err := readTUFMetadataFile(rootDir, "root.json")
	if err != nil {
		return nil, err
	}
	timestampBytes, err := readTUFMetadataFile(rootDir, "timestamp.json")
	if err != nil {
		return nil, err
	}
	snapshotBytes, err := readTUFMetadataFile(rootDir, "snapshot.json")
	if err != nil {
		return nil, err
	}
	targetsBytes, err := readTUFMetadataFile(rootDir, "targets.json")
	if err != nil {
		return nil, err
	}
	return &TUFState{
		root:      rootBytes,
		timestamp: timestampBytes,
		snapshot:  snapshotBytes,
		targets:   targetsBytes,
	}, nil
}

func readTUFMetadataFile(dir *os.Root, name string) ([]byte, error) {
	info, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	if info.Size() > maxTUFMetadataBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", name, maxTUFMetadataBytes)
	}
	file, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxTUFMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTUFMetadataBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", name, maxTUFMetadataBytes)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("%s is empty", name)
	}
	return data, nil
}

// contextHTTPClient sends every request with one fixed context.
type contextHTTPClient struct {
	ctx    context.Context
	client *http.Client
}

func (c contextHTTPClient) Do(req *http.Request) (*http.Response, error) {
	return c.client.Do(req.WithContext(c.ctx))
}
