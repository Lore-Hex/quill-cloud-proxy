//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
	"golang.org/x/sync/singleflight"
)

var errClaimEnded = errors.New("the claim has ended")

// sendLog keeps the order of three kinds of events: the questions that the batch
// worker's check was asked, the connections that were made, and the requests
// that the provider received. Making a connection takes time, so an answer from
// before it says nothing about the request that follows. From question refuseAt
// on, counted from 1, the check refuses; 0 is never.
type sendLog struct {
	mu       sync.Mutex
	refuseAt int
	asked    int
	events   []string
}

const (
	eventAllowed   = "allowed"
	eventRefused   = "refused"
	eventConnected = "a connection"
)

func (l *sendLog) check() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked++
	if l.refuseAt > 0 && l.asked >= l.refuseAt {
		l.events = append(l.events, eventRefused)
		return errClaimEnded
	}
	l.events = append(l.events, eventAllowed)
	return nil
}

func (l *sendLog) add(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

// sent is the log without the questions.
func (l *sendLog) sent() (events []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, event := range l.events {
		if event != eventAllowed && event != eventRefused {
			events = append(events, event)
		}
	}
	return events
}

// sealedPoolSendContext is the context that an adapter gets for an item of a
// sealed Pool batch: the item's mark, the grant, the pin and the floor that go
// with it, the batch worker's check, and the two hooks of the provider loop.
func sealedPoolSendContext(t *testing.T, option InvokeOptions, log *sendLog) (context.Context, *upstreamtrace.Watch, *sendcheck.Watch) {
	t.Helper()
	const digits = "0123456789abcdef0123456789abcdef"
	ctx := sendcheck.With(t.Context(), log.check)
	ctx = trustedrouter.WithSealedItem(ctx, "batch_pool_"+digits, 3)
	ctx, _, err := trustedrouter.WithAuctionGrant(ctx, trustedrouter.AuctionGrant{
		GrantID: "grant_1", OrderID: "pool_" + digits, WorkspaceID: "ws_1", Provider: option.Provider,
		Model: option.Model, UpstreamModel: option.UpstreamModel, EndpointID: option.EndpointID,
	})
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	if upstream, ok := trustedrouter.ConfidentialAuctionRoute(option.Provider, option.Model); !ok || upstream != option.UpstreamModel {
		t.Fatalf("control: %s does not run %s for a Pool", option.Provider, option.Model)
	}
	ctx = trustedrouter.WithRequestPrivacy(ctx, option.Model, nil, &qtypes.ProviderRouting{MinPrivacy: "confidential", Only: []string{option.Provider}})
	ctx, connections := upstreamtrace.WithConnectionWatch(ctx)
	ctx, sends := sendcheck.WithWatch(ctx)
	return ctx, connections, sends
}

func sealedPoolSendRequest(model string) (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	return &qtypes.OpenAIChatRequest{Model: model},
		&qtypes.AnthropicMessagesRequest{MaxTokens: 32, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "synthetic"}}}
}

func sealedPoolRoute(provider, model, upstream string) InvokeOptions {
	return InvokeOptions{Provider: provider, Model: model, UpstreamModel: upstream, UsageType: "Credits", EndpointID: model + "@" + provider + "/prepaid"}
}

// dialTo makes a transport connect to server, whatever address is asked for.
func dialTo(server *httptest.Server, log *sendLog) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		log.add(eventConnected)
		return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
}

const sealedPoolChatStream = `data: {"id":"x","model":"%s","choices":[{"delta":{"content":"PONG"},"finish_reason":null}]}

data: {"id":"x","choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}

data: [DONE]

`

// chutesForSealedPool is the chutes client over its own transport: a listing,
// the instances, and for each instance its evidence and then the item. The
// first instance fails, and the item is sent to the second.
func chutesForSealedPool(t *testing.T, option InvokeOptions, log *sendLog) Client {
	const chuteID = "aac09863-35b4-5d9b-9b67-6e6a9d54273a"
	keys := map[string]*mlkem.DecapsulationKey768{}
	var instances []chutesInstance
	for _, id := range []string{"first", "second"} {
		key, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = key
		instances = append(instances, chutesInstance{InstanceID: id, E2EPubkey: base64.StdEncoding.EncodeToString(key.EncapsulationKey().Bytes()), Nonces: []string{id + "-nonce"}})
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch instance := r.Header.Get("X-Instance-Id"); {
		case r.URL.Path == "/v1/models":
			log.add("the listing")
			_, _ = fmt.Fprintf(w, `{"data":[{"id":%q,"chute_id":%q,"confidential_compute":true}]}`, option.UpstreamModel, chuteID)
		case r.URL.Path == "/e2e/instances/"+chuteID:
			log.add("the instances")
			_ = json.NewEncoder(w).Encode(chutesDiscoveryResponse{NonceExpiresIn: 60, Instances: instances})
		case strings.HasSuffix(r.URL.Path, "/evidence"):
			log.add("evidence")
			_, _ = io.WriteString(w, `{}`)
		case r.URL.Path == "/e2e/invoke":
			log.add("the item")
			blob, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read the item: %v", err)
			}
			if instance == "first" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			responsePK, _ := decryptChutesTestRequest(t, blob, keys[instance])["e2e_response_pk"].(string)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, chutesTestEncryptedStream(t, responsePK, `data: {"choices":[{"delta":{"content":"PONG"},"finish_reason":"stop"}]}`))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	client := newChutesE2EE("fixture")
	if _, ok := client.httpc.Transport.(*providerEgressTransport); !ok {
		t.Fatalf("control: the client's transport is a %T", client.httpc.Transport)
	}
	client.httpc = &http.Client{Transport: &providerEgressTransport{base: &upstreamcert.Transport{
		Registry: new(upstreamcert.Registry), Base: &http.Transport{DialTLSContext: dialTo(server, log)},
	}}}
	client.verifyEvidence = func(context.Context, *chutesEvidenceEnvelope) (*chutesVerificationResult, error) {
		now := time.Now()
		return &chutesVerificationResult{VerifiedAt: now, ExpiresAt: now.Add(time.Minute), Policy: "chutes-tdx-nvidia-e2e-v1"}, nil
	}
	return client
}

// tinfoilForSealedPool is the tinfoil client over its attested transport. The
// provider's certificate has changed since the last verification, so the
// provider is verified again and the item is sent once more, over the transport
// of the new one. The two verifications ask the check of the context that they
// are given, as the real ones do
// (TestSealedPoolItemAsksBeforeTinfoilIsVerifiedAgain).
func tinfoilForSealedPool(t *testing.T, option InvokeOptions, log *sendLog) Client {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		log.add("the item")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, sealedPoolChatStream, option.UpstreamModel)
	}))
	t.Cleanup(server.Close)
	proof := validTestSidecarPayload()
	verify := func(event string) func(context.Context) (*sidecarPayload, error) {
		return func(ctx context.Context) (*sidecarPayload, error) {
			if !sendcheck.Present(ctx) {
				t.Errorf("%s is asked for without the item's check", event)
			}
			if err := sendcheck.Check(ctx); err != nil {
				return nil, err
			}
			log.add(event)
			return proof, nil
		}
	}
	transport := &attestedRoundTripper{
		expected: proof.FP, policy: proof.Policy, verifiedAt: proof.VerifiedAt, expiresAt: proof.ExpiresAt, codeDigest: proof.CodeDigest,
		check: verify("the last proof"), resolve: verify("a new proof"),
		transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			log.add(eventConnected)
			return nil, errCertFingerprintMismatch
		}},
		buildTransport: func(fp string, strict bool) http.RoundTripper {
			base := buildPinnedTransport(fp, strict)
			base.DialTLSContext = dialTo(server, log)
			return base
		},
	}
	return &openAICompatibleClient{
		provider: "tinfoil", apiKey: "fixture", baseURL: "https://inference.tinfoil.sh/v1",
		httpcGetter: func() (*http.Client, error) { return &http.Client{Transport: transport}, nil },
	}
}

// confidentialAIForSealedPool is the confidential-ai client over its attested
// transport and a real handshake. It sends an item once.
func confidentialAIForSealedPool(t *testing.T, option InvokeOptions, log *sendLog) Client {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		log.add("the item")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, sealedPoolChatStream, option.UpstreamModel)
	}))
	t.Cleanup(server.Close)
	client := &multiClient{direct: newBootstrapDirectClients(map[string]string{"confidential-ai": "fixture"})}
	transport := client.direct["confidential-ai"].httpc.Transport.(*confAITransport)
	transport.roots.RootCAs = x509.NewCertPool()
	transport.roots.RootCAs.AddCert(server.Certificate())
	transport.roots.ServerName = "example.com"
	transport.cache = &confAICache{verify: func(context.Context, string) ([]byte, error) {
		proof := confAITestProof()
		proof.Leaf = fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw))
		return json.Marshal(proof)
	}}
	transport.dial = dialTo(server, log)
	return client
}

// TestSealedPoolItemAsksBeforeEveryRequestToAProvider: for each transport over
// which a confidential Pool provider is reached from this process, the check
// that the batch worker put on an item's context is asked before everything
// that the provider receives: before what is fetched to verify the provider,
// before the item, and before the item is sent again. It is asked before the
// connection is made, and again when it is there, so that nothing lies between
// that answer and the request. The check is then made to refuse at each of its
// questions in turn: nothing is connected to or received after that, the
// adapter ends in an error, and the Watch of the provider loop says that a send
// was refused. It was held back as well, unless the adapter returns how an
// earlier send of the item ended.
func TestSealedPoolItemAsksBeforeEveryRequestToAProvider(t *testing.T) {
	for _, tc := range []struct {
		option InvokeOptions
		client func(*testing.T, InvokeOptions, *sendLog) Client
		// sent is what the adapter does when nothing is refused: the
		// connections that it makes and the requests that arrive.
		sent []string
	}{
		{sealedPoolRoute("chutes", "deepseek/deepseek-v3.2", "deepseek-ai/DeepSeek-V3.2-TEE"), chutesForSealedPool, []string{
			eventConnected, "the listing", eventConnected, "the instances",
			eventConnected, "evidence", eventConnected, "the item",
			eventConnected, "evidence", eventConnected, "the item",
		}},
		// The first connection is not to the provider that was verified.
		{sealedPoolRoute("tinfoil", "z-ai/glm-5.3", "glm-5-3"), tinfoilForSealedPool, []string{
			"the last proof", eventConnected, "a new proof", eventConnected, "the item",
		}},
		{confAITestRoute(), confidentialAIForSealedPool, []string{eventConnected, "the item"}},
	} {
		t.Run(tc.option.Provider, func(t *testing.T) {
			run := func(t *testing.T, refuseAt int) (*sendLog, *sendcheck.Watch, string, error) {
				t.Helper()
				log := &sendLog{refuseAt: refuseAt}
				client := tc.client(t, tc.option, log)
				ctx, _, sends := sealedPoolSendContext(t, tc.option, log)
				req, body := sealedPoolSendRequest(tc.option.Model)
				var out bytes.Buffer
				err := client.InvokeStreaming(ctx, req, body, &out, tc.option)
				return log, sends, out.String(), err
			}
			allowed, sends, answer, err := run(t, 0)
			if err != nil || !strings.Contains(answer, "PONG") || sends.Refused() {
				t.Fatalf("InvokeStreaming = %v, refused %v, answer %.300q", err, sends.Refused(), answer)
			}
			if got := allowed.sent(); !reflect.DeepEqual(got, tc.sent) {
				t.Fatalf("connected and received: %q, want %q", got, tc.sent)
			}
			for i, event := range allowed.events {
				if event != eventAllowed && (i == 0 || allowed.events[i-1] != eventAllowed) {
					t.Fatalf("%q without a question just before it: %q", event, allowed.events)
				}
			}
			for refuseAt := 1; refuseAt <= allowed.asked; refuseAt++ {
				log, sends, answer, err := run(t, refuseAt)
				if err == nil || answer != "" || !sends.Refused() {
					t.Fatalf("refused at question %d: InvokeStreaming = %v, refused %v, answer %.300q", refuseAt, err, sends.Refused(), answer)
				}
				first := slices.Index(log.events, eventRefused)
				if first < 0 || slices.ContainsFunc(log.events[first:], func(event string) bool { return event != eventRefused }) {
					t.Fatalf("refused at question %d, and something was sent after that: %q", refuseAt, log.events)
				}
				if !reflect.DeepEqual(log.events[:first], allowed.events[:first]) {
					t.Fatalf("refused at question %d: %q, want the way of the allowed item until then, %q", refuseAt, log.events, allowed.events)
				}
				next := allowed.events[first+slices.IndexFunc(allowed.events[first:], func(event string) bool { return event != eventAllowed && event != eventConnected })]
				earlier := slices.Contains(log.events[:first], "the item") && next != "the item"
				if _, failed := HTTPStatusFromError(err); failed != earlier || sends.HeldBack() == earlier {
					t.Fatalf("%q was refused after %q: held back %v, with the error %v", next, log.sent(), sends.HeldBack(), err)
				}
			}
		})
	}
}

// TestSealedPoolItemAsksBeforeTinfoilIsVerifiedAgain: an item's own invocation
// verifies tinfoil again when the last proof has ended or the certificate has
// changed. For that the gateway fetches a document from the provider, and has a
// local process verify it as well. Both requests ask the item's check. It
// refuses here, so nothing is connected to.
func TestSealedPoolItemAsksBeforeTinfoilIsVerifiedAgain(t *testing.T) {
	log := &sendLog{refuseAt: 1}
	ctx, _, sends := sealedPoolSendContext(t, sealedPoolRoute("tinfoil", "z-ai/glm-5.3", "glm-5-3"), log)
	if _, _, err := fetchExpectedTLSPubkeyFPWithPolicy(ctx); !errors.Is(err, errClaimEnded) || !sends.Refused() {
		t.Fatalf("the provider's document: %v, refused %v", err, sends.Refused())
	}
	if _, err := fetchTinfoilProof(ctx, true); !errors.Is(err, errClaimEnded) {
		t.Fatalf("the local process: %v", err)
	}
	if proof, err := resolveExpectedAttestation(ctx); err == nil || proof != nil || !sends.HeldBack() {
		t.Fatalf("both were refused: %v, %v, held back %v", proof, err, sends.HeldBack())
	}
	if want := []string{eventRefused, eventRefused, eventRefused, eventRefused}; !reflect.DeepEqual(log.events, want) {
		t.Fatalf("asked %q, want one refusal for each of the four requests", log.events)
	}
}

// TestTinfoilSaysHowItsDocumentEnded: tinfoil's last proof has ended, so the
// item's own invocation has the provider verified again. It asks the provider
// for a document, and then the local process, whatever became of the document.
// When the provider failed and the check refuses the second request, the client
// returns the failure. It is the provider's, and the Watch of the provider loop
// takes the invocation for that, as it does without a check. When the refusal is
// what the client returns, the invocation was held back.
func TestTinfoilSaysHowItsDocumentEnded(t *testing.T) {
	const limit, document = time.Minute, "the document"
	option, failed := sealedPoolRoute("tinfoil", "z-ai/glm-5.3", "glm-5-3"), errors.New("no document")
	for _, tc := range []struct {
		name     string
		refuseAt int           // question 1 is about the item itself, before 2 and 3 about these requests
		takes    time.Duration // until the provider's document comes, or fails
		failure  error
		sent     []string
		ended    error
		heldBack bool
		later    bool // whether the time, if it has ended, ended with the check
	}{
		{"both are refused", 2, 0, failed, nil, errClaimEnded, true, false},
		{"the document comes", 3, 0, nil, []string{document}, errClaimEnded, true, false},
		{"the document fails", 3, 10 * time.Second, failed, []string{document}, failed, false, true},
		{"the document takes all the time", 3, time.Hour, failed, []string{document}, context.DeadlineExceeded, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log, proof := &sendLog{refuseAt: tc.refuseAt}, validTestSidecarPayload()
				client := &openAICompatibleClient{
					provider: "tinfoil", apiKey: "fixture", baseURL: "https://inference.tinfoil.sh/v1",
					httpcGetter: func() (*http.Client, error) {
						return &http.Client{Transport: &attestedRoundTripper{
							expected: proof.FP, policy: proof.Policy, codeDigest: proof.CodeDigest,
							verifiedAt: proof.VerifiedAt.Add(-time.Minute), expiresAt: proof.VerifiedAt,
							resolve: func(ctx context.Context) (*sidecarPayload, error) {
								return resolveTinfoilAttestation(ctx, func(ctx context.Context) (string, string, error) {
									if err := sendcheck.Check(ctx); err != nil {
										return "", "", err
									}
									log.add(document)
									select {
									case <-time.After(tc.takes):
										return testTinfoilFP, proof.Policy, tc.failure
									case <-ctx.Done():
										return "", "", ctx.Err()
									}
								})
							},
						}}, nil
					},
				}
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				ctx, sends := sendcheck.WithWatch(sendcheck.With(ctx, log.check))
				req, body := sealedPoolSendRequest(option.Model)
				err := client.InvokeStreaming(ctx, req, body, io.Discard, option)
				if err == nil || !strings.Contains(err.Error(), tc.ended.Error()) || log.asked != 3 || !slices.Equal(log.sent(), tc.sent) {
					t.Fatalf("control: InvokeStreaming = %v after %d questions and %q, want %v after 3 and %q", err, log.asked, log.sent(), tc.ended, tc.sent)
				}
				if sends.HeldBack() != tc.heldBack || sends.HeldBackLater() != tc.later {
					t.Errorf("held back %v, later %v, want %v and %v", sends.HeldBack(), sends.HeldBackLater(), tc.heldBack, tc.later)
				}
			})
		})
	}
}

// What the chutes client asks its provider for. Invocations that need one of the
// first three at the same time share the fetch, which the first of them makes on
// its own context.
const (
	chutesListing   = "the listing"
	chutesInstances = "the instances"
	chutesEvidence  = "evidence"
	chutesItem      = "the item"
)

// sharedByChutes has them in the order in which one invocation makes them.
var sharedByChutes = []string{chutesListing, chutesInstances, chutesEvidence}

var chutesTestRoute = sealedPoolRoute("chutes", "deepseek/deepseek-v3.2", "deepseek-ai/DeepSeek-V3.2-TEE")

// chutesInMemory stands in for chutes and is reached without a connection. It
// has one instance and takes each nonce once.
type chutesInMemory struct {
	// before is asked about each request when it is sent. It can hold the
	// request back, fail it, or give the status of its answer.
	before func(ctx context.Context, request string) (status int, err error)
	// nonces are in every list of the instances. Without them each list has
	// nonces of its own.
	nonces []string

	received sendLog // what arrived
	mu       sync.Mutex
	lists    int
	used     map[string]bool
}

func (p *chutesInMemory) client(t *testing.T) *chutesE2EEClient {
	t.Helper()
	const chuteID = "aac09863-35b4-5d9b-9b67-6e6a9d54273a"
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	answer := func(w *httptest.ResponseRecorder, r *http.Request, request string) {
		p.mu.Lock()
		defer p.mu.Unlock()
		switch request {
		case chutesListing:
			_, _ = fmt.Fprintf(w, `{"data":[{"id":%q,"chute_id":%q,"confidential_compute":true}]}`, chutesTestRoute.UpstreamModel, chuteID)
		case chutesInstances:
			p.lists++
			nonces := p.nonces
			if nonces == nil {
				nonces = []string{fmt.Sprintf("%d-1", p.lists), fmt.Sprintf("%d-2", p.lists), fmt.Sprintf("%d-3", p.lists)}
			}
			_ = json.NewEncoder(w).Encode(chutesDiscoveryResponse{NonceExpiresIn: 60, Instances: []chutesInstance{{
				InstanceID: "only", E2EPubkey: base64.StdEncoding.EncodeToString(key.EncapsulationKey().Bytes()), Nonces: nonces,
			}}})
		case chutesEvidence:
			_, _ = io.WriteString(w, `{}`)
		case chutesItem:
			nonce := r.Header.Get("X-E2E-Nonce")
			if nonce == "" || p.used[nonce] {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			p.used[nonce] = true
			blob, _ := io.ReadAll(r.Body)
			responsePK, _ := decryptChutesTestRequest(t, blob, key)["e2e_response_pk"].(string)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, chutesTestEncryptedStream(t, responsePK, `data: {"choices":[{"delta":{"content":"PONG"},"finish_reason":"stop"}]}`))
		}
	}
	p.used = map[string]bool{}
	client := newChutesE2EE("fixture")
	client.httpc = &http.Client{Transport: sendcheck.Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		request := chutesItem
		switch {
		case r.URL.Path == "/v1/models":
			request = chutesListing
		case r.URL.Path == "/e2e/instances/"+chuteID:
			request = chutesInstances
		case strings.HasSuffix(r.URL.Path, "/evidence"):
			request = chutesEvidence
		}
		status := http.StatusOK
		if p.before != nil {
			var err error
			if status, err = p.before(r.Context(), request); err != nil {
				return nil, err
			}
		}
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		p.received.add(request)
		w := httptest.NewRecorder()
		if status == http.StatusOK {
			answer(w, r, request)
		} else {
			w.WriteHeader(status)
		}
		return w.Result(), nil
	})}}
	client.verifyEvidence = func(ctx context.Context, _ *chutesEvidenceEnvelope) (*chutesVerificationResult, error) {
		// The real one has a local process do it, and asks before that.
		if err := sendcheck.Check(ctx); err != nil {
			return nil, err
		}
		return &chutesVerificationResult{VerifiedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute), Policy: "chutes-tdx-nvidia-e2e-v1"}, nil
	}
	return client
}

// invocationEnd is how one invocation of a client ended.
type invocationEnd struct {
	answer        string
	refused       bool
	heldBack      bool
	heldBackLater bool
	err           error
	at            time.Time
}

func (e invocationEnd) answered() bool {
	return e.err == nil && !e.refused && strings.Contains(e.answer, "PONG")
}

// startChutes starts an invocation on ctx, with the Watch of the provider loop.
func startChutes(ctx context.Context, client *chutesE2EEClient) <-chan invocationEnd {
	done := make(chan invocationEnd, 1)
	go func() {
		ctx, sends := sendcheck.WithWatch(ctx)
		req, body := sealedPoolSendRequest(chutesTestRoute.Model)
		var out bytes.Buffer
		err := client.InvokeStreaming(ctx, req, body, &out, chutesTestRoute)
		done <- invocationEnd{out.String(), sends.Refused(), sends.HeldBack(), sends.HeldBackLater(), err, time.Now()}
	}()
	return done
}

// TestChutesSaysHowTheItemEnded: the only instance failed, on the item or when
// it was asked for its evidence, and the check refuses the next request, which
// is for another list. The client returns the failure. It is the provider's, and
// the Watch of the provider loop takes the invocation for that, as it does
// without a check. It also says that something was held back after it, whether
// the check refuses at once or is still asked at the end of the item's time.
func TestChutesSaysHowTheItemEnded(t *testing.T) {
	const limit, almost = 10 * time.Second, 9900 * time.Millisecond
	all := []string{chutesListing, chutesInstances, chutesEvidence, chutesItem}
	for last := 2; last < len(all); last++ {
		for _, takes := range []time.Duration{0, 120 * time.Millisecond} {
			t.Run(fmt.Sprintf("%s/the check takes %v", all[last], takes), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					provider := &chutesInMemory{before: func(_ context.Context, request string) (int, error) {
						if request == all[last] {
							time.Sleep(almost)
							return http.StatusTooManyRequests, nil
						}
						return http.StatusOK, nil
					}}
					ctx, cancel := context.WithTimeout(t.Context(), limit)
					defer cancel()
					start := time.Now()
					end := <-startChutes(sendcheck.With(ctx, func() error {
						if slices.Contains(provider.received.sent(), all[last]) {
							time.Sleep(takes)
							return errClaimEnded
						}
						return nil
					}), provider.client(t))
					if status, _ := HTTPStatusFromError(end.err); status != http.StatusTooManyRequests || end.refused != (takes == 0) || end.heldBack || !end.heldBackLater {
						t.Errorf("ended with %v, refused %v, held back %v, later %v; want the failure of the provider", end.err, end.refused, end.heldBack, end.heldBackLater)
					}
					if got, want := end.at.Sub(start), min(almost+takes, limit); got != want {
						t.Errorf("ended after %v, want %v", got, want)
					}
					if got, want := provider.received.sent(), all[:last+1]; !slices.Equal(got, want) {
						t.Errorf("sent %q, want %q", got, want)
					}
					time.Sleep(takes) // a question that the client left open ends first
				})
			})
		}
	}
}

// TestSealedItemKeepsItsRefusalToItself: when the check on the first
// invocation's context refuses a shared fetch, the provider has not failed and
// the others were not refused. An invocation that waited for the fetch gets its
// answer all the same, or the refusal of its own check, which the Watch of its
// provider loop notes.
func TestSealedItemKeepsItsRefusalToItself(t *testing.T) {
	for fetch, name := range sharedByChutes {
		for _, waiting := range []struct {
			name    string
			check   func() error
			refused bool
		}{
			{name: "an ordinary item"},
			{name: "an item of another portion", check: func() error { return nil }},
			{name: "an item of the same portion", check: func() error { return errClaimEnded }, refused: true},
		} {
			t.Run(name+"/"+waiting.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					provider := &chutesInMemory{}
					client := provider.client(t)

					// The check of the first allows what comes before the fetch, and
					// refuses the fetch once the other invocation waits for it.
					asked, asking, answerNow := 0, make(chan struct{}), make(chan struct{})
					first := startChutes(sendcheck.With(t.Context(), func() error {
						if asked++; asked <= fetch {
							return nil
						}
						if asked == fetch+1 {
							close(asking)
							<-answerNow
						}
						return errClaimEnded
					}), client)
					<-asking
					ctx := t.Context()
					if waiting.check != nil {
						ctx = sendcheck.With(ctx, waiting.check)
					}
					second := startChutes(ctx, client)
					synctest.Wait()
					if got := len(provider.received.sent()); got != fetch || len(second) != 0 {
						t.Fatalf("control: %d requests, want %d, and the second invocation still waiting", got, fetch)
					}
					close(answerNow)

					if got := <-first; !errors.Is(got.err, errClaimEnded) || !got.refused || got.answer != "" {
						t.Errorf("the first = %q, refused %v, %v; want the refusal of its check", got.answer, got.refused, got.err)
					}
					got := <-second
					if waiting.refused {
						if got.err == nil || !got.refused || got.answer != "" {
							t.Errorf("the second = %q, refused %v, %v; want the refusal of its own check", got.answer, got.refused, got.err)
						}
						if sent := provider.received.sent(); len(sent) != fetch {
							t.Errorf("sent %q, want nothing more after both refusals", sent)
						}
					} else if !got.answered() {
						t.Errorf("the second = %q, refused %v, %v; want an answer", got.answer, got.refused, got.err)
					}
				})
			})
		}
	}
}

// TestCanceledInvocationEndsItsFetchAlone: a shared fetch also ends when the
// context of the first invocation is over. Its client has left, its nine
// minutes have passed, or its run was stopped. The provider has not failed then
// either: the first ends with its cancellation, and the one that waited gets
// its answer. When it is the one that waits whose context is over, it does not
// stay for the end of the fetch, which goes on for the first.
func TestCanceledInvocationEndsItsFetchAlone(t *testing.T) {
	for fetch, name := range sharedByChutes {
		for _, over := range []error{context.Canceled, context.DeadlineExceeded} {
			for _, waits := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%v/the one that waits %v", name, over, waits), func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						held, answerNow := make(chan struct{}), make(chan struct{})
						var sent atomic.Int64
						provider := &chutesInMemory{before: func(ctx context.Context, _ string) (int, error) {
							if sent.Add(1) == int64(fetch+1) {
								close(held)
								select {
								case <-ctx.Done():
								case <-answerNow:
								}
							}
							return http.StatusOK, ctx.Err()
						}}
						client := provider.client(t)
						ends, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
						defer cancel()
						ctxs := []context.Context{ends, t.Context()}
						if waits {
							slices.Reverse(ctxs)
						}
						first := startChutes(ctxs[0], client)
						<-held
						second := startChutes(ctxs[1], client)
						synctest.Wait()
						if got := len(provider.received.sent()); got != fetch || len(second) != 0 {
							t.Fatalf("control: %d requests, want %d, and the second invocation still waiting", got, fetch)
						}
						if over == context.Canceled {
							cancel()
						} else {
							time.Sleep(9 * time.Minute)
						}
						synctest.Wait()
						ended, other := first, second
						if waits {
							ended, other = second, first
						}
						if len(ended) != 1 {
							t.Error("the one whose context is over still waits")
						}
						close(answerNow)
						if got := <-ended; !errors.Is(got.err, over) || got.answer != "" {
							t.Errorf("the one whose context is over = %q, %v; want %v", got.answer, got.err, over)
						}
						if got := <-other; !got.answered() {
							t.Errorf("the other = %q, %v; want an answer", got.answer, got.err)
						}
					})
				})
			}
		}
	}
}

// TestChutesItemsDoNotWaitForEachOtherAgain: three items need the same evidence,
// which takes four minutes and three quarters to get, and each has five minutes.
// The third comes late. When the check refuses the first one's proof, the others
// each get the evidence themselves: the second ends when its own five minutes
// are over, and the third still gets its answer.
func TestChutesItemsDoNotWaitForEachOtherAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const limit, takes = 5 * time.Minute, 4*time.Minute + 45*time.Second
		provider := &chutesInMemory{before: func(ctx context.Context, request string) (int, error) {
			if request == chutesEvidence {
				select {
				case <-time.After(takes):
				case <-ctx.Done():
				}
			}
			return http.StatusOK, ctx.Err()
		}}
		client, start := provider.client(t), time.Now()
		item := func(check func() error) <-chan invocationEnd {
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			t.Cleanup(cancel)
			end := startChutes(sendcheck.With(ctx, check), client)
			synctest.Wait()
			return end
		}
		allowed := func() error { return nil }
		first := item(func() error {
			if time.Since(start) >= takes {
				return errClaimEnded
			}
			return nil
		})
		second := item(allowed)
		time.Sleep(takes - 5*time.Second)
		third := item(allowed)

		if got := <-first; !errors.Is(got.err, errClaimEnded) || got.at.Sub(start) != takes {
			t.Errorf("the first ended after %v with %v, want the refusal after %v", got.at.Sub(start), got.err, takes)
		}
		if got := <-second; !errors.Is(got.err, context.DeadlineExceeded) || got.refused || got.at.Sub(start) != limit {
			t.Errorf("the second ended after %v with %v, want the end of its own time after %v", got.at.Sub(start), got.err, limit)
		}
		if got := <-third; !got.answered() || got.at.Sub(start) != 2*takes {
			t.Errorf("the third ended after %v with %q, %v, want an answer after %v", got.at.Sub(start), got.answer, got.err, 2*takes)
		}
	})
}

// TestChutesItemsEndWithTheirOwnTime: two items wait for the same evidence, and
// a third asks for the instances again meanwhile. The check refuses the first
// item when the evidence comes, and the time of the second ends while it gets
// the evidence itself. Neither looks for another instance then, which would make
// it wait for the third one's fetch. That one goes on, and the third gets its
// answer.
func TestChutesItemsEndWithTheirOwnTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const limit, takes, listTakes = 5 * time.Minute, 4*time.Minute + 45*time.Second, 40 * time.Second
		start := time.Now()
		provider := &chutesInMemory{before: func(ctx context.Context, request string) (int, error) {
			var wait time.Duration
			switch {
			case request == chutesEvidence && time.Since(start) < limit:
				wait = takes
			case request == chutesInstances && time.Since(start) > 0:
				wait = listTakes
			}
			select {
			case <-time.After(wait):
			case <-ctx.Done():
			}
			return http.StatusOK, ctx.Err()
		}}
		client := provider.client(t)
		item := func(check func() error) <-chan invocationEnd {
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			t.Cleanup(cancel)
			end := startChutes(sendcheck.With(ctx, check), client)
			synctest.Wait()
			return end
		}
		allowed := func() error { return nil }
		first := item(func() error {
			if time.Since(start) >= takes {
				return errClaimEnded
			}
			return nil
		})
		second := item(allowed)
		time.Sleep(takes - 5*time.Second)
		third := item(allowed)

		if got := <-first; !errors.Is(got.err, errClaimEnded) || got.at.Sub(start) != takes {
			t.Errorf("the first ended after %v with %v, want the refusal after %v", got.at.Sub(start), got.err, takes)
		}
		if got := <-second; !errors.Is(got.err, context.DeadlineExceeded) || got.refused || got.at.Sub(start) != limit {
			t.Errorf("the second ended after %v with %v, want the end of its own time after %v", got.at.Sub(start), got.err, limit)
		}
		if got, want := <-third, takes-5*time.Second+listTakes; !got.answered() || got.at.Sub(start) != want {
			t.Errorf("the third ended after %v with %q, %v, want an answer after %v", got.at.Sub(start), got.answer, got.err, want)
		}
		want := []string{chutesListing, chutesInstances, chutesEvidence, chutesInstances, chutesEvidence, chutesItem}
		if got := provider.received.sent(); !slices.Equal(got, want) {
			t.Errorf("sent %q, want %q", got, want)
		}
	})
}

// TestChutesStopsAtARefusal: when the check has refused something, whatever it
// was, the client asks for nothing more. Another question would be refused as
// well, and it could wait for somebody else's fetch first.
func TestChutesStopsAtARefusal(t *testing.T) {
	// The check is asked for each of these once, and between the evidence and
	// the item for the local process that verifies the evidence.
	questions := []string{chutesListing, chutesInstances, chutesEvidence, "the verification", chutesItem}
	for allowed, name := range questions {
		t.Run(name, func(t *testing.T) {
			provider := &chutesInMemory{}
			var asked atomic.Int64
			got := <-startChutes(sendcheck.With(t.Context(), func() error {
				if asked.Add(1) > int64(allowed) {
					return errClaimEnded
				}
				return nil
			}), provider.client(t))
			if !errors.Is(got.err, errClaimEnded) || !got.refused || !got.heldBack || asked.Load() != int64(allowed)+1 {
				t.Errorf("ended with %v after %d questions, refused %v, held back %v; want the refusal after %d", got.err, asked.Load(), got.refused, got.heldBack, allowed+1)
			}
		})
	}
}

// TestChutesLeavesWhileItsCheckIsAsked: an item's time can end while its check
// is still asked for a fetch that it began. The client does not wait for the
// answer, and nothing is sent when that comes. The provider had no time, and the
// Watch of the provider loop says so at once.
func TestChutesLeavesWhileItsCheckIsAsked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const limit = 5 * time.Minute
		provider := &chutesInMemory{}
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		start, answerNow := time.Now(), make(chan struct{})
		end := startChutes(sendcheck.With(ctx, func() error {
			<-answerNow
			return nil
		}), provider.client(t))
		time.Sleep(limit)
		synctest.Wait()
		if len(end) != 1 {
			t.Error("the client waits for the answer")
		}
		close(answerNow)
		if got := <-end; !errors.Is(got.err, context.DeadlineExceeded) || got.refused || !got.heldBack || got.at.Sub(start) != limit {
			t.Errorf("ended after %v with %v, refused %v, held back %v; want the end of its time, held back", got.at.Sub(start), got.err, got.refused, got.heldBack)
		}
		synctest.Wait()
		if got := provider.received.sent(); len(got) != 0 {
			t.Errorf("sent %q after the item's time", got)
		}
	})
}

// TestChutesFailureIsSharedByAll: a failure of the provider is everyone's, also
// when the first invocation has a check and it allowed the fetch. The one that
// waited gets the same failure and does not ask the provider again.
func TestChutesFailureIsSharedByAll(t *testing.T) {
	for _, tc := range []struct {
		fetch    string
		requests int // an invocation asks for the instances twice in a row
	}{{chutesListing, 1}, {chutesInstances, 2}, {chutesEvidence, 1}} {
		for _, checked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/checked %v", tc.fetch, checked), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					provider := &chutesInMemory{before: func(_ context.Context, request string) (int, error) {
						if request != tc.fetch {
							return http.StatusOK, nil
						}
						time.Sleep(time.Second) // for both to be there
						return http.StatusServiceUnavailable, nil
					}}
					client := provider.client(t)
					ctx := t.Context()
					if checked {
						ctx = sendcheck.With(ctx, func() error { return nil })
					}
					first := startChutes(ctx, client)
					synctest.Wait()
					second := startChutes(t.Context(), client)
					for _, end := range []<-chan invocationEnd{first, second} {
						got := <-end
						if status, _ := HTTPStatusFromError(got.err); status != http.StatusServiceUnavailable || got.refused {
							t.Errorf("an invocation ended with %v, refused %v, want the failure of the provider", got.err, got.refused)
						}
					}
					requests := 0
					for _, request := range provider.received.sent() {
						if request == tc.fetch {
							requests++
						}
					}
					if requests != tc.requests {
						t.Errorf("the provider got %d requests, want %d for both", requests, tc.requests)
					}
				})
			})
		}
	}
}

// TestChutesListThatComesTooLate: chutes gives its nonces a minute, and the
// client leaves five seconds of it. A list that was under way for longer than
// the rest is not used. Its fetch has failed and says why, and the pool that is
// there stays.
func TestChutesListThatComesTooLate(t *testing.T) {
	for _, takes := range []time.Duration{54 * time.Second, 55 * time.Second} {
		t.Run(takes.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client := (&chutesInMemory{before: func(context.Context, string) (int, error) {
					time.Sleep(takes)
					return http.StatusOK, nil
				}}).client(t)
				there := &chutesNoncePool{expiresAt: time.Now().Add(time.Hour)}
				client.noncePools["key"] = there
				err := client.refreshNoncePool(t.Context(), "fixture", "aac09863-35b4-5d9b-9b67-6e6a9d54273a", "key")
				late, stays := err != nil && strings.Contains(err.Error(), "expired when their list came"), client.noncePools["key"] == there
				if want := takes == 55*time.Second; late != want || stays != want || !late && err != nil {
					t.Errorf("refreshNoncePool = %v, the pool that was there stays %v, want %v", err, stays, want)
				}
			})
		})
	}
}

// TestChutesHandsOutANonceOnce: when the first invocation's fetch of the
// instances was refused, those that waited ask for them at the same time. Each
// list replaces the pool, and may have nonces that were handed out from the one
// before. The provider takes a nonce once, so the pool hands it out once. A list
// can be under way for longer than nonces are remembered. It is not used then,
// since its time runs from the question, and the invocation asks again.
func TestChutesHandsOutANonceOnce(t *testing.T) {
	same := []string{"1", "2", "3"}
	for _, tc := range []struct {
		name   string
		nonces []string
		second time.Duration // how long the second list is under way
		lists  int64
	}{
		{name: "each list has its own", second: 2 * time.Second, lists: 2},
		{name: "both lists have the same", nonces: same, second: 2 * time.Second, lists: 2},
		{name: "both lists have the same, and the second is old", nonces: same, second: chutesNonceMemory + 2*time.Second, lists: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var lists atomic.Int64
				provider := &chutesInMemory{nonces: tc.nonces}
				provider.before = func(_ context.Context, request string) (int, error) {
					if request == chutesInstances {
						// The second list is asked for before the first is there, and
						// comes when a nonce of that one has been handed out. A later
						// list has new nonces.
						switch lists.Add(1) {
						case 1:
							time.Sleep(time.Second)
						case 2:
							time.Sleep(tc.second)
						default:
							provider.mu.Lock()
							provider.nonces = nil
							provider.mu.Unlock()
						}
					}
					return http.StatusOK, nil
				}
				client := provider.client(t)
				asked, answerNow := 0, make(chan struct{})
				first := startChutes(sendcheck.With(t.Context(), func() error {
					if asked++; asked == 1 {
						return nil // the listing
					}
					<-answerNow
					return errClaimEnded
				}), client)
				synctest.Wait()
				second, third := startChutes(t.Context(), client), startChutes(t.Context(), client)
				synctest.Wait()
				close(answerNow)
				if got := <-first; !errors.Is(got.err, errClaimEnded) {
					t.Errorf("control: the first ended with %v, want the refusal of its check", got.err)
				}
				for _, end := range []<-chan invocationEnd{second, third} {
					if got := <-end; !got.answered() {
						t.Errorf("an invocation that waited = %q, %v; want an answer", got.answer, got.err)
					}
				}
				if got := lists.Load(); got != tc.lists {
					t.Errorf("the instances were asked for %d times, want %d", got, tc.lists)
				}

				// A nonce is forgotten when no list that has it is used any more.
				time.Sleep(chutesNonceMemory)
				if got := <-startChutes(t.Context(), client); !got.answered() {
					t.Errorf("a later invocation = %q, %v; want an answer", got.answer, got.err)
				}
				if len(client.takenNonces) != 1 {
					t.Errorf("%d nonces are remembered, want the last one", len(client.takenNonces))
				}
			})
		})
	}
}

// TestChutesNonceBelongsToItsInstance: two instances can have a nonce with the
// same text. Each of them hands out its own once, and neither hands it out again
// when it comes back with another pool.
func TestChutesNonceBelongsToItsInstance(t *testing.T) {
	client := newChutesE2EE("fixture")
	for i, key := range []string{"one pool", "another pool"} {
		client.noncePools[key] = &chutesNoncePool{expiresAt: time.Now().Add(time.Minute), instances: []chutesInstance{
			{InstanceID: "first", Nonces: []string{"same"}},
			{InstanceID: "second", Nonces: []string{"same"}},
		}}
		var got []string
		for range 3 {
			if invocation := client.takeCachedInvocation(key, nil); invocation != nil {
				got = append(got, invocation.instanceID+" "+invocation.nonce)
			}
		}
		want := []string{"first same", "second same"}
		if i > 0 {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s handed out %q, want %q", key, got, want)
		}
	}
}

// TestChutesPoolOutlivesOneInvocation: an invocation whose fetch of the
// instances failed throws the pool away before it asks once more. When its own
// check refused the fetch, or its context was over, the pool stays: another
// invocation may have filled it meanwhile.
func TestChutesPoolOutlivesOneInvocation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		check  func(cancel func()) error
		status int
		keeps  bool
	}{
		{name: "refused", check: func(func()) error { return errClaimEnded }, status: http.StatusOK, keeps: true},
		{name: "canceled", check: func(cancel func()) error { cancel(); return nil }, status: http.StatusOK, keeps: true},
		{name: "the provider fails", check: func(func()) error { return nil }, status: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &chutesInMemory{before: func(_ context.Context, request string) (int, error) {
				if request == chutesInstances {
					return tc.status, nil
				}
				return http.StatusOK, nil
			}}
			client := provider.client(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			filled := &chutesNoncePool{expiresAt: time.Now().Add(time.Minute)}
			pool := func(fill bool) (pools []*chutesNoncePool) {
				client.nonceMu.Lock()
				defer client.nonceMu.Unlock()
				if fill {
					client.noncePools[chutesPoolKey("fixture", "aac09863-35b4-5d9b-9b67-6e6a9d54273a")] = filled
				}
				return slices.Collect(maps.Values(client.noncePools))
			}
			asked := 0
			end := <-startChutes(sendcheck.With(ctx, func() error {
				if asked++; asked == 1 {
					return nil // the listing
				}
				if asked == 2 {
					pool(true)
				}
				return tc.check(cancel)
			}), client)
			if end.err == nil || asked < 2 {
				t.Fatalf("control: the invocation ended with %v after %d questions", end.err, asked)
			}
			if got := slices.Contains(pool(false), filled); got != tc.keeps {
				t.Errorf("the pool of the others is still there: %v, want %v", got, tc.keeps)
			}
		})
	}
}

// TestFetchOnceGoesOnWithoutItsCallers: each caller leaves when its own context
// is over, the one that began the fetch too, even if the fetch itself does not
// look at the context. The fetch is made once, and those who are still there get
// what it brings.
func TestFetchOnceGoesOnWithoutItsCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var group singleflight.Group
		start, fetches := time.Now(), 0
		const takes = time.Hour
		type end struct {
			value any
			err   error
			at    time.Duration
		}
		call := func(limit time.Duration) <-chan end {
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			t.Cleanup(cancel)
			done := make(chan end, 1)
			go func() {
				value, err := fetchOnce(ctx, &group, "key", func(context.Context) (any, error) {
					fetches++
					time.Sleep(takes)
					return "fetched", nil
				})
				done <- end{value, err, time.Since(start)}
			}()
			synctest.Wait()
			return done
		}
		began, waited, stayed := call(time.Minute), call(2*time.Minute), call(2*takes)
		for _, tc := range []struct {
			name string
			got  end
			want end
		}{
			{"the one that began it", <-began, end{nil, context.DeadlineExceeded, time.Minute}},
			{"one that waited", <-waited, end{nil, context.DeadlineExceeded, 2 * time.Minute}},
			{"one that is still there", <-stayed, end{"fetched", nil, takes}},
		} {
			if tc.got != tc.want {
				t.Errorf("%s: %+v, want %+v", tc.name, tc.got, tc.want)
			}
		}
		if fetches != 1 {
			t.Errorf("%d fetches, want 1", fetches)
		}
	})
}

// TestFetchOncePanics: the fetch has a goroutine of its own, so a panic in it
// would end the process. It is an error of the fetch, for everyone who waits,
// and the next one fetches again.
func TestFetchOncePanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var group singleflight.Group
		fetches, results := 0, make(chan error, 2)
		call := func() {
			_, err := fetchOnce(t.Context(), &group, "key", func(context.Context) (any, error) {
				fetches++
				time.Sleep(time.Second) // for both to be there
				if fetches == 1 {
					panic("a value of the panic")
				}
				return nil, nil
			})
			results <- err
		}
		go call()
		go call()
		for range 2 {
			if err := <-results; err == nil || strings.Contains(err.Error(), "a value of the panic") {
				t.Errorf("fetchOnce = %v, want an error without the value of the panic", err)
			}
		}
		go call()
		if err := <-results; err != nil || fetches != 2 {
			t.Errorf("after the panic: %v with %d fetches, want a new one", err, fetches)
		}
	})
	before := func(context.Context) (any, error) { return nil, errors.New("there was a fetch") }
	if _, err := fetchOnce(valuePanics{t.Context()}, new(singleflight.Group), "key", before); !panicguard.Is(err) {
		t.Errorf("a panic before the fetch: %v", err)
	}
}

type valuePanics struct{ context.Context }

func (valuePanics) Value(any) any { panic("a value of the panic") }

// TestFetchOnceForACanceledInvocation: when the one that fetches is canceled
// together with one that waits, each ends with its own cancellation, and there
// is no second fetch. When the fetch was refused, that is not the refusal of the
// one that waited, which ends with its own cancellation too.
func TestFetchOnceForACanceledInvocation(t *testing.T) {
	t.Run("both canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			var group singleflight.Group
			fetches, results := 0, make(chan error, 2)
			for range 2 {
				go func() {
					_, err := fetchOnce(ctx, &group, "key", func(ctx context.Context) (any, error) {
						fetches++
						<-ctx.Done()
						return nil, fmt.Errorf("the fetch: %w", ctx.Err())
					})
					results <- err
				}()
			}
			synctest.Wait()
			cancel()
			for range 2 {
				if err := <-results; err != context.Canceled {
					t.Errorf("fetchOnce = %v, want the caller's own cancellation", err)
				}
			}
			if fetches != 1 {
				t.Errorf("%d fetches, want 1", fetches)
			}
		})
	})
	t.Run("refused and canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var group singleflight.Group
			start := func(ctx context.Context) <-chan error {
				done := make(chan error, 1)
				go func() {
					_, err := fetchOnce(ctx, &group, "key", func(ctx context.Context) (any, error) {
						if err := sendcheck.Check(ctx); err != nil {
							return nil, err
						}
						return nil, ctx.Err()
					})
					done <- err
				}()
				return done
			}
			asking, answerNow := make(chan struct{}), make(chan struct{})
			first := start(sendcheck.With(t.Context(), func() error {
				close(asking)
				<-answerNow
				return errClaimEnded
			}))
			<-asking
			ctx, cancel := context.WithCancel(t.Context())
			second := start(ctx)
			synctest.Wait()
			cancel()
			close(answerNow)
			if err := <-first; err != errClaimEnded {
				t.Errorf("the first = %v, want the refusal of its check", err)
			}
			if err := <-second; err != context.Canceled {
				t.Errorf("the second = %v, want its own cancellation", err)
			}
		})
	})
}

// TestConfAIProofOutlivesOneItem: the items for confidential-ai are sent under
// one proof. The end of one of them, by its check or by its context, says
// nothing about the provider: another one that has its connection already is
// still sent. When the provider fails, the proof ends for both, as before.
func TestConfAIProofOutlivesOneItem(t *testing.T) {
	failed := errors.New("connection refused")
	for _, tc := range []struct {
		name string
		// The first item's check refuses from this question on: 2 is asked
		// before its connection, under the proof, and 3 when it is there.
		refuseAt int
		dial     func(cancel func()) error // what else happens to its connection
		ended    error
		keeps    bool
	}{
		{name: "refused before its connection", refuseAt: 2, ended: errClaimEnded, keeps: true},
		{name: "refused when its connection is there", refuseAt: 3, ended: errClaimEnded, keeps: true},
		{name: "canceled", dial: func(cancel func()) error { cancel(); return context.Canceled }, ended: context.Canceled, keeps: true},
		{name: "the provider fails", dial: func(func()) error { return failed }, ended: failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			option, log := confAITestRoute(), &sendLog{}
			client := confidentialAIForSealedPool(t, option, log)
			transport := client.(*multiClient).direct["confidential-ai"].httpc.Transport.(*confAITransport)
			connect, dials := transport.dial, 0
			firstCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				// The second item connects first, and then waits for the first one.
				if dials++; dials == 2 && tc.dial != nil {
					return nil, tc.dial(cancel)
				}
				return connect(ctx, network, address)
			}
			invoke := func(ctx context.Context) invocationEnd {
				ctx, sends := sendcheck.WithWatch(ctx)
				req, body := sealedPoolSendRequest(option.Model)
				var out bytes.Buffer
				err := client.InvokeStreaming(ctx, req, body, &out, option)
				return invocationEnd{answer: out.String(), refused: sends.Refused(), err: err}
			}

			asked, connected, goOn := 0, make(chan struct{}), make(chan struct{})
			second := make(chan invocationEnd, 1)
			go func() {
				second <- invoke(sendcheck.With(t.Context(), func() error {
					if asked++; asked == 3 {
						close(connected)
						<-goOn
					}
					return nil
				}))
			}()
			select {
			case <-connected:
			case got := <-second:
				t.Fatalf("control: the second item ended before it had its connection: %q, %v", got.answer, got.err)
			}
			first := invoke(sendcheck.With(firstCtx, (&sendLog{refuseAt: tc.refuseAt}).check))
			if !errors.Is(first.err, tc.ended) || first.refused != (tc.refuseAt > 0) || first.answer != "" {
				t.Errorf("the first item = %q, refused %v, %v; want %v", first.answer, first.refused, first.err, tc.ended)
			}
			close(goOn)
			got, received := <-second, slices.Contains(log.sent(), "the item")
			if tc.keeps && (!got.answered() || !received) {
				t.Errorf("the second item = %q, %v, sent %v; want its answer", got.answer, got.err, received)
			}
			if !tc.keeps && (!errors.Is(got.err, errConfAI) || received) {
				t.Errorf("the second item = %q, %v, sent %v; want none under a proof that has ended", got.answer, got.err, received)
			}
		})
	}
}

// closingConn calls closing just before it is closed.
type closingConn struct {
	net.Conn
	closing func()
}

func (c closingConn) Close() error {
	c.closing()
	return c.Conn.Close()
}

// TestConfAIOtherCertificateEndsTheProof: a connection shows a certificate that
// is not the one of the proof. That ends the proof, also when the item was
// canceled meanwhile: the next item is sent under a new proof and does not fail
// on the old one first.
func TestConfAIOtherCertificateEndsTheProof(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		t.Run(fmt.Sprintf("canceled %v", canceled), func(t *testing.T) {
			option, log := confAITestRoute(), &sendLog{}
			client := confidentialAIForSealedPool(t, option, log)
			transport := client.(*multiClient).direct["confidential-ai"].httpc.Transport.(*confAITransport)
			verify, verified := transport.cache.verify, 0
			transport.cache.verify = func(ctx context.Context, head string) ([]byte, error) {
				raw, err := verify(ctx, head)
				if err != nil {
					return nil, err
				}
				var proof confAIProof
				if err := json.Unmarshal(raw, &proof); err != nil {
					return nil, err
				}
				proof.Previous = head
				if verified++; verified == 1 {
					proof.Leaf = strings.Repeat("a", 64) // the certificate before this one
				}
				return json.Marshal(proof)
			}
			first, cancel := context.WithCancel(t.Context())
			defer cancel()
			ended := errConfAI
			if connect := transport.dial; canceled {
				ended = context.Canceled
				transport.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, err := connect(ctx, network, address)
					// The connection is closed when its certificate has been read,
					// and before the send is over.
					return closingConn{conn, cancel}, err
				}
			}
			invoke := func(ctx context.Context) invocationEnd {
				ctx, sends := sendcheck.WithWatch(sendcheck.With(ctx, func() error { return nil }))
				req, body := sealedPoolSendRequest(option.Model)
				var out bytes.Buffer
				err := client.InvokeStreaming(ctx, req, body, &out, option)
				return invocationEnd{answer: out.String(), refused: sends.Refused(), err: err}
			}
			if got := invoke(first); !errors.Is(got.err, ended) || got.answer != "" || verified != 1 || !slices.Equal(log.sent(), []string{eventConnected}) {
				t.Fatalf("control: the first item = %q, %v after %d proofs and %q; want %v", got.answer, got.err, verified, log.sent(), ended)
			}
			if got := invoke(t.Context()); !got.answered() || verified != 2 {
				t.Errorf("the second item = %q, %v after %d proofs; want its answer under a new one", got.answer, got.err, verified)
			}
		})
	}
}

// TestSealedPoolItemHeldBackAtMaple: Maple is reached through a separate process,
// and internal/maple asks the check for it, before everything that the process
// sends (TestHelperOfAnItemAsksBeforeEverythingItSends there). The adapter has
// marked the provider as asked by then and rewords the refusal, so only the
// Watch tells it from a failure of the provider. An item that is allowed gets
// Maple's answer.
func TestSealedPoolItemHeldBackAtMaple(t *testing.T) {
	option := sealedPoolRoute("maple", "amazon/ergo", maple.ErgoModel)
	run := func(refuseAt int) (string, *upstreamtrace.Watch, *sendcheck.Watch, error) {
		log := &sendLog{refuseAt: refuseAt}
		ctx, connections, sends := sealedPoolSendContext(t, option, log)
		req, body := sealedPoolSendRequest(option.Model)
		var out bytes.Buffer
		err := invokeMapleWith(ctx, "fixture", req, body, &out, option, func(ctx context.Context, _, _ string, _ []byte) (int, io.ReadCloser, error) {
			for range 3 {
				if err := sendcheck.Check(ctx); err != nil {
					return 0, nil, err
				}
			}
			return http.StatusOK, io.NopCloser(strings.NewReader(fmt.Sprintf(sealedPoolChatStream, option.UpstreamModel))), nil
		})
		return out.String(), connections, sends, err
	}
	if answer, _, sends, err := run(0); err != nil || !strings.Contains(answer, "PONG") || sends.Refused() {
		t.Fatalf("an item that is allowed: %.300q, %v, refused %v", answer, err, sends.Refused())
	}
	for refuseAt := 1; refuseAt <= 3; refuseAt++ {
		answer, connections, sends, err := run(refuseAt)
		if err == nil || answer != "" || !sends.HeldBack() {
			t.Fatalf("refused at question %d: %q, %v, held back %v", refuseAt, answer, err, sends.HeldBack())
		}
		if err.Error() != mapleStartFailedMessage || errors.Is(err, errClaimEnded) || !connections.Asked() {
			t.Fatalf("control: the refusal shows without the Watch: %v, asked %v", err, connections.Asked())
		}
	}
}
