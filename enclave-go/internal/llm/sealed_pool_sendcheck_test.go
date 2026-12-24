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
// was refused.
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
	if proof, err := resolveExpectedAttestation(ctx); err == nil || proof != nil {
		t.Fatalf("a new proof although both were refused: %v, %v", proof, err)
	}
	if want := []string{eventRefused, eventRefused, eventRefused, eventRefused}; !reflect.DeepEqual(log.events, want) {
		t.Fatalf("asked %q, want one refusal for each of the four requests", log.events)
	}
}

// chutesInMemory is the chutes client over a provider with one instance that is
// reached without a connection. received notes what arrives there. before is
// asked for each request when it is sent, and can hold it back or fail it.
func chutesInMemory(t *testing.T, option InvokeOptions, received *sendLog, before func(context.Context) error) *chutesE2EEClient {
	t.Helper()
	const chuteID = "aac09863-35b4-5d9b-9b67-6e6a9d54273a"
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	provider := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/models":
			received.add("the listing")
			_, _ = fmt.Fprintf(w, `{"data":[{"id":%q,"chute_id":%q,"confidential_compute":true}]}`, option.UpstreamModel, chuteID)
		case r.URL.Path == "/e2e/instances/"+chuteID:
			received.add("the instances")
			_ = json.NewEncoder(w).Encode(chutesDiscoveryResponse{NonceExpiresIn: 60, Instances: []chutesInstance{{
				InstanceID: "only", E2EPubkey: base64.StdEncoding.EncodeToString(key.EncapsulationKey().Bytes()), Nonces: []string{"1", "2", "3"},
			}}})
		case strings.HasSuffix(r.URL.Path, "/evidence"):
			received.add("evidence")
			_, _ = io.WriteString(w, `{}`)
		default:
			received.add("the item")
			blob, _ := io.ReadAll(r.Body)
			responsePK, _ := decryptChutesTestRequest(t, blob, key)["e2e_response_pk"].(string)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, chutesTestEncryptedStream(t, responsePK, `data: {"choices":[{"delta":{"content":"PONG"},"finish_reason":"stop"}]}`))
		}
	})
	client := newChutesE2EE("fixture")
	client.httpc = &http.Client{Transport: sendcheck.Transport{Base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if err := before(r.Context()); err != nil {
			return nil, err
		}
		answer := httptest.NewRecorder()
		provider.ServeHTTP(answer, r)
		return answer.Result(), nil
	})}}
	client.verifyEvidence = func(context.Context, *chutesEvidenceEnvelope) (*chutesVerificationResult, error) {
		return &chutesVerificationResult{VerifiedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute), Policy: "chutes-tdx-nvidia-e2e-v1"}, nil
	}
	return client
}

// chutesEnd is how one invocation of the chutes client ended.
type chutesEnd struct {
	answer  string
	refused bool
	err     error
}

// startChutes starts an invocation on ctx, with the Watch of the provider loop.
func startChutes(ctx context.Context, client *chutesE2EEClient, option InvokeOptions) <-chan chutesEnd {
	done := make(chan chutesEnd, 1)
	go func() {
		ctx, sends := sendcheck.WithWatch(ctx)
		req, body := sealedPoolSendRequest(option.Model)
		var out bytes.Buffer
		err := client.InvokeStreaming(ctx, req, body, &out, option)
		done <- chutesEnd{out.String(), sends.Refused(), err}
	}()
	return done
}

// sharedByChutes names the fetches that invocations of the chutes client share
// when they need them at the same time, in the order in which one invocation
// makes them. The first invocation makes the fetch, on its own context.
var sharedByChutes = []string{"the listing", "the instances", "evidence"}

// TestSealedItemKeepsItsRefusalToItself: when the check on the first
// invocation's context refuses a shared fetch, the provider has not failed and
// the others were not refused. An invocation that waited for the fetch gets its
// answer all the same, or the refusal of its own check, which the Watch of its
// provider loop notes.
func TestSealedItemKeepsItsRefusalToItself(t *testing.T) {
	option := sealedPoolRoute("chutes", "deepseek/deepseek-v3.2", "deepseek-ai/DeepSeek-V3.2-TEE")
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
					received := &sendLog{}
					client := chutesInMemory(t, option, received, context.Context.Err)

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
					}), client, option)
					<-asking
					ctx := t.Context()
					if waiting.check != nil {
						ctx = sendcheck.With(ctx, waiting.check)
					}
					second := startChutes(ctx, client, option)
					synctest.Wait()
					if got := len(received.sent()); got != fetch || len(second) != 0 {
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
					} else if got.err != nil || got.refused || !strings.Contains(got.answer, "PONG") {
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
// its answer.
func TestCanceledInvocationEndsItsFetchAlone(t *testing.T) {
	option := sealedPoolRoute("chutes", "deepseek/deepseek-v3.2", "deepseek-ai/DeepSeek-V3.2-TEE")
	for fetch, name := range sharedByChutes {
		for _, over := range []error{context.Canceled, context.DeadlineExceeded} {
			t.Run(name+"/"+over.Error(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					received, held := &sendLog{}, make(chan struct{})
					var sent atomic.Int64
					client := chutesInMemory(t, option, received, func(ctx context.Context) error {
						if sent.Add(1) == int64(fetch+1) {
							close(held)
							<-ctx.Done()
						}
						return ctx.Err()
					})
					ctx, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
					defer cancel()
					first := startChutes(ctx, client, option)
					<-held
					second := startChutes(t.Context(), client, option)
					synctest.Wait()
					if got := len(received.sent()); got != fetch || len(second) != 0 {
						t.Fatalf("control: %d requests, want %d, and the second invocation still waiting", got, fetch)
					}
					if over == context.Canceled {
						cancel()
					} else {
						time.Sleep(9 * time.Minute)
					}
					if got := <-first; !errors.Is(got.err, over) || got.answer != "" {
						t.Errorf("the first = %q, %v; want %v", got.answer, got.err, over)
					}
					if got := <-second; got.err != nil || !strings.Contains(got.answer, "PONG") {
						t.Errorf("the second = %q, %v; want an answer", got.answer, got.err)
					}
				})
			})
		}
	}
}

// TestFetchOnceForACanceledInvocation: nothing changes for an invocation that is
// canceled itself. When the one that fetched is canceled with it, both get the
// very error of the fetch, and there is no second fetch. When the fetch was
// refused, that is still not the refusal of the one that waited, which ends with
// its own cancellation.
func TestFetchOnceForACanceledInvocation(t *testing.T) {
	t.Run("both canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			var group singleflight.Group
			var ended error
			fetches, results := 0, make(chan error, 2)
			for range 2 {
				go func() {
					_, err := fetchOnce(ctx, &group, "key", func(ctx context.Context) (any, error) {
						fetches++
						<-ctx.Done()
						ended = fmt.Errorf("the fetch: %w", ctx.Err())
						return nil, ended
					})
					results <- err
				}()
			}
			synctest.Wait()
			cancel()
			for range 2 {
				if err := <-results; err != ended {
					t.Errorf("fetchOnce = %v, want the error of the fetch itself, %v", err, ended)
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

// TestSealedPoolItemIsNotGivenToAHelperProcess: a provider that is reached
// through a separate process gets no item of a sealed batch, whatever the
// check answers, since that process cannot ask it. The process is not started.
// The maple adapter has marked the provider as asked by then and rewords the
// refusal, so only the Watch tells it from a failure of the provider.
// (internal/privatemode has the same test for its transport.)
func TestSealedPoolItemIsNotGivenToAHelperProcess(t *testing.T) {
	option := sealedPoolRoute("maple", "amazon/ergo", maple.ErgoModel)
	log := &sendLog{}
	ctx, connections, sends := sealedPoolSendContext(t, option, log)
	req, body := sealedPoolSendRequest(option.Model)
	var out bytes.Buffer
	err := invokeMapleWith(ctx, "fixture", req, body, &out, option, maple.Start)
	if err == nil || out.Len() != 0 || !sends.Refused() {
		t.Fatalf("InvokeStreaming = %v, refused %v, answer %q", err, sends.Refused(), out.String())
	}
	if errors.Is(err, sendcheck.ErrHelperUnavailable) || !connections.Asked() {
		t.Fatalf("control: the refusal shows without the Watch: %v, asked %v", err, connections.Asked())
	}
}
