package main

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// workspaceKeys validates every key, and says it is workspace's.
type workspaceKeys struct{ workspace string }

func (workspaceKeys) ValidateKey(context.Context, string, string) error { return nil }

func (keys workspaceKeys) ValidateKeyInfo(context.Context, string, string) (*trustedrouter.KeyIdentity, error) {
	return &trustedrouter.KeyIdentity{WorkspaceID: keys.workspace}, nil
}

// Under "test" a sealed create gives the test workspace the bytes it gives
// under "accept", and everyone else the bytes of today's create, which is
// all that the route asks with the switch at "off". The route of this build
// gives what its switch says.
func TestServeSealedCreateUnderTest(t *testing.T) {
	previous := batchGateway
	t.Cleanup(func() { batchGateway = previous })
	for _, body := range []string{
		`{"seal":{}}`,
		`{"seal":{},"endpoint":"/v1/chat/completions","model":"test/model","requests":[]}`,
		`{"endpoint":"/v1/chat/completions","model":"test/model","seal":{},"requests":[]}`,
		`{"seal":{},"workspace_id":"the test workspace","endpoint":"/v1/chat/completions","model":"test/model","requests":[]}`,
	} {
		for _, workspace := range []string{"the test workspace", "another workspace", ""} {
			for _, stopped := range []bool{false, true} {
				service, err := batchapi.New(batchapi.Options{
					Store: newRouteBatchStore(), Protector: routeBatchProtector{}, Keys: workspaceKeys{workspace},
					Executor: routeBatchExecutor{}, WorkerID: "route-test", PollInterval: time.Hour,
					SealedTestWorkspace: func(id string) bool { return id == "the test workspace" },
				})
				if err != nil {
					t.Fatal(err)
				}
				batchGateway = service
				if stopped && !service.Stop(t.Context()) {
					t.Fatal("Stop did not complete")
				}
				var off, accept, underTest, route bytes.Buffer
				created, apiErr := service.Create(t.Context(), "owner-key", []byte(body))
				writeCreatedBatch(&off, created, apiErr)
				if !serveSealedCreate(t.Context(), &accept, "accept", "owner-key", []byte(body)) ||
					!serveSealedCreate(t.Context(), &underTest, "test", "owner-key", []byte(body)) ||
					!maybeServeBatchRoute(t.Context(), &route, http.MethodPost, "/api/beta/batches", []byte(body), "owner-key", batchapi.SealedReadHeaders{}) {
					t.Fatalf("%s: a create was not answered", body)
				}
				// Under "accept" the workspace decides nothing.
				if form := strings.Contains(accept.String(), "the sealed create is not in its form"); form == stopped {
					t.Errorf("%s from %q (stopped %v), under accept: %q", body, workspace, stopped, accept.String())
				}
				if stopped && accept.String() != off.String() {
					t.Errorf("%s from %q, stopped: %q under accept, and %q as today", body, workspace, accept.String(), off.String())
				}
				want := off.String()
				if workspace == "the test workspace" && !stopped {
					want = accept.String()
					if want == off.String() {
						t.Fatalf("%s: the sealed create answers as today's: %q", body, want)
					}
				}
				if got := underTest.String(); got != want {
					t.Errorf("%s from %q (stopped %v), under test:\n got %q\nwant %q", body, workspace, stopped, got, want)
				}
				byMode := map[string]string{"off": off.String(), "test": want, "accept": accept.String()}
				if got, want := route.String(), byMode[sealedCreateMode]; got != want {
					t.Errorf("%s from %q (stopped %v), by the route at %q:\n got %q\nwant %q", body, workspace, stopped, sealedCreateMode, got, want)
				}
			}
		}
	}
}

func TestSealedTestWorkspaceIsNamedByItsHash(t *testing.T) {
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(sealedTestWorkspaceHash) {
		t.Fatalf("sealedTestWorkspaceHash = %q, want 64 hex digits", sealedTestWorkspaceHash)
	}
	const id = "00000000-0000-4000-8000-000000000000"
	if got, want := hashSealedTestWorkspace(id), "2f713a02f952a706737a727e681b0ae05f0cd6e027b4f0c0c53bcf1130fb0fd2"; got != want {
		t.Fatalf("hashSealedTestWorkspace(%q) = %s, want %s", id, got, want)
	}
	for _, other := range []string{"", id, "the test workspace", sealedTestWorkspaceHash} {
		if isSealedTestWorkspace(other) {
			t.Errorf("%q is taken for the test workspace", other)
		}
	}
}
