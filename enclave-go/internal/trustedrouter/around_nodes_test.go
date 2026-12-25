package trustedrouter

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

// attemptPath is where the attempt of that number goes: the first where the
// balancer sends it, each retry around the fast path's nodes.
func attemptPath(attempt int, path string) string {
	if attempt == 1 {
		return path
	}
	return "/v1" + path
}

// requireAttempt holds the attempt of that number of a request for path to where
// it goes and to this boot's signature for the path it was sent to.
func requireAttempt(t *testing.T, signer *receipt.Signer, r *http.Request, attempt int, path string, body []byte) {
	t.Helper()
	if want := attemptPath(attempt, path); r.URL.Path != want {
		t.Fatalf("attempt %d went to %s, want %s", attempt, r.URL.Path, want)
	}
	requireSignedFor(t, signer, r.Header.Get(spendlease.BootAuthHeader), r.URL.Path, body)
}

func requireSignedFor(t *testing.T, signer *receipt.Signer, header, path string, body []byte) {
	t.Helper()
	want, err := spendlease.SignAuthorize(signer, http.MethodPost, path, body)
	if err != nil {
		t.Fatal(err)
	}
	if header != want.HeaderValue() {
		t.Fatalf("boot auth = %q, want this boot's signature for %s", header, path)
	}
}

// goneNodes answers as the balancer does when the nodes are gone: 503 on the
// paths that it gives to them, and the control plane's answer on every other.
func goneNodes(t *testing.T, sent *[]*http.Request, answer string) *http.Client {
	t.Helper()
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		*sent = append(*sent, r)
		status, body := http.StatusOK, answer
		switch r.URL.Path {
		case "/internal/gateway/authorize", "/internal/gateway/settle", "/internal/gateway/heartbeat":
			status, body = http.StatusServiceUnavailable, "no healthy upstream"
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Request: r, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func sentPaths(sent []*http.Request) []string {
	var paths []string
	for _, r := range sent {
		paths = append(paths, r.URL.Path)
	}
	return paths
}

// A retry never puts this boot's signature in the place of one that it did not
// make for this path and body: the router would then take what it refuses.
func TestASavedTerminalsOtherSignatureStaysWithItsPath(t *testing.T) {
	client, signer := stageDTestClient(t, nil)
	other, err := receipt.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"authorization_id":"auth_once"}`)
	header := func(signer *receipt.Signer, path string, body []byte) string {
		signed, err := spendlease.SignAuthorize(signer, http.MethodPost, path, body)
		if err != nil {
			t.Fatal(err)
		}
		return signed.HeaderValue()
	}
	for name, bootAuth := range map[string]string{
		"another boot": header(other, settlePath, body),
		"another body": header(signer, settlePath, []byte(`{"authorization_id":"auth_two"}`)),
		"another path": header(signer, refundPath, body),
		"damaged":      "kid=" + signer.Kid() + ",sig=AAAA",
	} {
		t.Run(name, func(t *testing.T) {
			var sent []*http.Request
			client.httpc = goneNodes(t, &sent, "")
			_, err := client.PostFrozenTerminal(t.Context(), FrozenTerminal{Path: settlePath, Body: body, BaseURL: client.baseURLs[0], BootAuth: bootAuth})
			if err == nil {
				t.Fatal("the settle was answered on a path that its signature does not cover")
			}
			if got, want := sentPaths(sent), []string{settlePath, settlePath, settlePath}; !reflect.DeepEqual(got, want) {
				t.Fatalf("paths = %v, want %v", got, want)
			}
			for _, r := range sent {
				if r.Header.Get(spendlease.BootAuthHeader) != bootAuth {
					t.Fatal("the signature changed")
				}
			}
		})
	}
}

// This boot's own saved terminal is sent around the nodes, signed for where it
// goes: that is how the outbox clears while they are gone.
func TestThisBootsSavedTerminalGoesAroundTheNodes(t *testing.T) {
	client, signer := stageDTestClient(t, nil)
	body := []byte(`{"authorization_id":"auth_once"}`)
	saved, err := spendlease.SignAuthorize(signer, http.MethodPost, settlePath, body)
	if err != nil {
		t.Fatal(err)
	}
	var sent []*http.Request
	client.httpc = goneNodes(t, &sent, `{"data":{"settled":true}}`)
	terminal := FrozenTerminal{Path: settlePath, Body: body, BaseURL: client.baseURLs[0], BootAuth: saved.HeaderValue()}
	if _, err := client.PostFrozenTerminal(t.Context(), terminal); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 {
		t.Fatalf("paths = %v, want two attempts", sentPaths(sent))
	}
	for i, r := range sent {
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("attempt %d sent %s, want %s", i+1, got, body)
		}
		requireAttempt(t, signer, r, i+1, settlePath, body)
	}
}

func TestAnAsyncSettleGoesAroundTheNodesAfterItsFirstAttempt(t *testing.T) {
	auth := fixtureAuthorization(t, true)
	client := bindFixture(t, auth)
	var sent []*http.Request
	client.baseURLs = []string{"http://127.0.0.1:18080"}
	client.httpc = goneNodes(t, &sent, `{"data":{"settled":true,"cost_microdollars":2}}`)
	auth.pinControlPlaneEndpoint(0)
	result, err := client.Settle(t.Context(), auth, fixtureUsage())
	if err != nil || result == nil || !result.Settled {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	var modes []string
	for _, r := range sent {
		modes = append(modes, r.Header.Get(asyncSettlementHeader))
	}
	around := "/v1" + settlePath
	if want := []string{settlePath, around, around, around}; !reflect.DeepEqual(sentPaths(sent), want) {
		t.Fatalf("paths = %v, want %v", sentPaths(sent), want)
	}
	if want := []string{"async-v1", "async-v1", "async-v1", "sync"}; !reflect.DeepEqual(modes, want) {
		t.Fatalf("modes = %v, want %v", modes, want)
	}
}

// Only the three paths that the balancer can give to the nodes have another
// way. A retry of any other goes where it went.
func TestOnlyTheNodesPathsHaveAnotherWay(t *testing.T) {
	client, _ := stageDTestClient(t, nil)
	for path, want := range map[string]string{
		spendlease.AuthorizePath: "/v1/internal/gateway/authorize",
		settlePath:               "/v1/internal/gateway/settle",
		HeartbeatPath:            "/v1/internal/gateway/heartbeat",
		refundPath:               refundPath,
		spendlease.RegisterPath:  spendlease.RegisterPath,
	} {
		var sent []*http.Request
		client.httpc = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sent = append(sent, r)
			return &http.Response{StatusCode: http.StatusBadGateway, Header: make(http.Header), Request: r, Body: http.NoBody}, nil
		})}
		policy := retryPolicy{attempts: 2, sleep: func(context.Context, time.Duration) error { return nil }}
		if err := client.postJSONWithRetry(t.Context(), path, map[string]string{}, nil, policy); err == nil {
			t.Fatal("a 502 was taken as an answer")
		}
		if got := sentPaths(sent); !reflect.DeepEqual(got, []string{path, want}) {
			t.Fatalf("paths = %v, want %v then %v", got, path, want)
		}
	}
}

// What an attempt's failure says goes into later prompts, so it says the same
// for each attempt: the request's own path, never the way around.
func TestAFailedAttemptNamesTheFirstPath(t *testing.T) {
	signer, err := receipt.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	var sent []string
	client := New("https://trustedrouter.com", "internal", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.URL.Path)
		return nil, io.ErrUnexpectedEOF
	})})
	client.ConfigureStageDBoot(signer)
	for _, path := range []string{spendlease.AuthorizePath, settlePath, HeartbeatPath, "/internal/gateway/refund"} {
		var said []string
		for _, ctx := range []context.Context{t.Context(), aroundNodesContext(t.Context())} {
			_, _, err := client.postToControlPlane(ctx, path, []byte("{}"), 0)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%s: %v", path, err)
			}
			said = append(said, err.Error())
		}
		if said[0] != said[1] || !strings.Contains(said[0], `"https://trustedrouter.com`+path+`"`) {
			t.Fatalf("the attempts at %s failed with %q", path, said)
		}
	}
	want := []string{
		"/internal/gateway/authorize", "/v1/internal/gateway/authorize", "/internal/gateway/settle", "/v1/internal/gateway/settle",
		HeartbeatPath, "/v1" + HeartbeatPath, "/internal/gateway/refund", "/internal/gateway/refund",
	}
	if !reflect.DeepEqual(sent, want) {
		t.Fatalf("sent to %v, want %v", sent, want)
	}
}
