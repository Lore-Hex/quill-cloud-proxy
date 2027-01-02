// quill-enclave runs INSIDE the Nitro Enclave.
//
// At startup it dials the parent via vsock to fetch BootstrapData (device
// list + Bedrock credentials + region + vsock-proxy port). It then listens
// on vsock CID 16 port 8001 for inbound HTTP from the parent's relay,
// validates the bearer, calls Bedrock via the vsock-tunneled HTTPS client,
// and streams OpenAI-format chunks back.
//
// Strict policy: no prompt logging. The AWS build keeps all network behind
// vsock; the GCP/OpenRouter build uses direct egress for ACME and the ZDR
// upstream. The only `fmt.Print*` calls in this binary go to stdout/stderr
// at startup for fatal-error visibility ONLY when running in --debug-mode.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/abuse"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/apihosts"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/bootstrap"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/entropy"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/imagegen"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/privatemode"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/proxyproto"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/requesttiming"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/settleoutbox"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowobserve"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/speech"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/transcription"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/video"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/webfetch"
	"golang.org/x/crypto/acme/autocert"
)

// EnclaveListenPort + newRawListener are provided by listener_aws.go
// (vsock CID-LOCAL) or listener_gcp.go (plain TCP).

// Ten MiB remains generous for prompt and base64 multimodal payloads while
// bounding memory committed before a bearer has been authenticated.
const maxRequestBodyBytes = 10 << 20

// Confidential Space accepts each nonce string up to 74 bytes. Caller nonces
// arrive as raw bytes here but are hex-encoded before launch, so 37 raw bytes
// is the largest value that stays inside CSP's limit (37*2 = 74) and anything
// larger is a client 400 instead of a downstream attestation-launch failure.
const maxAttestationNonceBytes = 37
const maxAttestationsPerConn = 8
const maxHealthRequestsPerConn = 128

var requestReadTimeout = 10 * time.Second

const (
	defaultKeepAliveIdleTimeout = 60 * time.Second
	defaultKeepAliveMaxRequests = 200
)

type keepAliveMode uint8

const (
	keepAliveLegacy keepAliveMode = iota
	keepAliveOff
	keepAliveOn
)

type keepAliveConfig struct {
	mode        keepAliveMode
	idleTimeout time.Duration
	maxRequests int
}

func loadKeepAliveConfig() keepAliveConfig {
	config := keepAliveConfig{
		mode:        keepAliveLegacy,
		idleTimeout: requestReadTimeout,
		maxRequests: defaultKeepAliveMaxRequests,
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("QUILL_KEEPALIVE"))) {
	case "on", "true", "1":
		config.mode = keepAliveOn
		config.idleTimeout = defaultKeepAliveIdleTimeout
	case "off", "false", "0":
		config.mode = keepAliveOff
	}
	if config.mode == keepAliveOn {
		if parsed, err := time.ParseDuration(strings.TrimSpace(os.Getenv("QUILL_KEEPALIVE_IDLE_TIMEOUT"))); err == nil && parsed > 0 {
			config.idleTimeout = parsed
		}
	}
	if parsed, err := strconv.Atoi(strings.TrimSpace(os.Getenv("QUILL_KEEPALIVE_MAX_REQUESTS"))); err == nil && parsed > 0 {
		config.maxRequests = parsed
	}
	return config
}

// requestDeadlineConn gives an idle persistent connection its longer idle
// budget, then switches to the ordinary per-request header deadline as soon as
// the first new byte arrives. If a pipelined request is already buffered, the
// serve loop applies the header deadline directly without waiting for Read.
type requestDeadlineConn struct {
	net.Conn
	mu                    sync.Mutex
	headerTimeout         time.Duration
	waitingForRequestByte bool
	requestTiming         *requesttiming.Timer
}

func (c *requestDeadlineConn) ArmIdle(idleTimeout, headerTimeout time.Duration) {
	c.mu.Lock()
	c.headerTimeout = headerTimeout
	c.waitingForRequestByte = true
	c.mu.Unlock()
	_ = c.Conn.SetReadDeadline(time.Now().Add(idleTimeout))
}

func (c *requestDeadlineConn) ArmHeader(headerTimeout time.Duration) {
	c.mu.Lock()
	c.waitingForRequestByte = false
	c.mu.Unlock()
	_ = c.Conn.SetReadDeadline(time.Now().Add(headerTimeout))
}

// TrackRequestByte observes the existing read without adding an I/O operation
// or changing the idle/header deadline transition. Buffered requests need no hook.
func (c *requestDeadlineConn) TrackRequestByte(timer *requesttiming.Timer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requestTiming = timer
}

func (c *requestDeadlineConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		timer := c.requestTiming
		c.requestTiming = nil
		waiting := c.waitingForRequestByte
		c.waitingForRequestByte = false
		headerTimeout := c.headerTimeout
		c.mu.Unlock()
		timer.RequestFirstByte()
		if waiting {
			_ = c.Conn.SetReadDeadline(time.Now().Add(headerTimeout))
		}
	}
	return n, err
}

// Bound writes to clients that stop reading without limiting provider thinking
// time or total streaming duration. The deadline is renewed for every write.
var responseWriteTimeout = 30 * time.Second

var errBodyTooLarge = errors.New("request body too large")

func main() {
	if task, set := os.LookupEnv("QUILL_GCP_ACME_TASK"); set {
		if err := runGCPCertificateTask(task, os.Getenv("QUILL_API_HOST"), checkGCPCacheCustody, issueGCPLeaf); err != nil {
			fmt.Fprintln(os.Stderr, "acme_task:", err)
			os.Exit(1)
		}
		fmt.Println(task + ": PASS")
		return
	}
	configureRerank()
	if pqtransport.Required && os.Getenv("QUILL_ENCLAVE_TLS") != "true" {
		fmt.Fprintln(os.Stderr, "strict PQ gateway requires enclave TLS termination")
		os.Exit(1)
	}
	if maple.HelperEntrypoint() {
		return
	}
	// The CPU reservation may re-exec. Do it before deriving QUILL_API_HOST:
	// a second launch with that variable set must reject the override.
	llm.ConfigurePeanut()
	if err := configureMeasuredServingProfile(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	speculationMode, modeErr := shadowobserve.ParseMode(os.Getenv("QUILL_SPECULATIVE_PROVIDER_MODE"))
	if modeErr != nil {
		fmt.Fprintln(os.Stderr, modeErr)
		os.Exit(1)
	}
	if privatemode.ProxyEntrypoint() {
		return
	}
	fmt.Fprintf(os.Stderr, "enclave.build revision=%q\n", trustedrouter.BuildRevision)
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()
	settlementContext, stopSettlement := context.WithCancel(context.Background())
	defer stopSettlement()

	// 0. Seed the kernel's CSPRNG from the NSM hardware RNG before any
	// crypto/rand consumer (TLS keypair, request IDs, x509 serials) reads
	// it. Linux's /dev/urandom is starved at boot inside an enclave —
	// without seeding, an early TLS keypair could be generated from
	// dangerously low entropy. NSM-sourced bytes come from the Nitro
	// hypervisor's hardware RNG, distinct from the guest kernel's pool.
	// Skipped outside enclaves (no /dev/nsm); not fatal if seeding fails
	// — the kernel will still hit a real entropy source eventually, but
	// the trust story prefers we shout if it doesn't.
	if err := entropy.Seed(); err != nil {
		fmt.Fprintf(os.Stderr, "entropy.seed_failed: %v (continuing)\n", err)
	}

	// 0b. Fork-exec the attest-sidecar (a separate Go binary built
	// from enclave-go/sidecar/) so its full Sigstore + AMD VCEK
	// verification chain runs in its own process, isolated from the
	// main enclave's symbol table. The sidecar listens on the abstract
	// Unix socket "@tinfoil-attest"; tinfoil_attest.go in the llm
	// package picks it up and dual-sources the expected TLS public-key
	// fingerprint (in-process stdlib parse vs. sidecar's verified
	// value) on every tinfoil request — disagreement = refuse.
	//
	// Why not link the verifier into the main binary directly: the
	// transitive deps (sigstore-go, go-tuf/v2, certificate-transparency,
	// transparency-dev/merkle, mongo-driver, otel, grpc, protobuf)
	// corrupted the main enclave's vsock+TLS request loop on a previous
	// attempt — every request started returning HTTP 400 within minutes
	// of rollout (deploy 25592563258), tripping the canary at 2-min
	// consecutive-down. Sidecar isolation keeps that dep tree out of
	// the main enclave entirely.
	//
	// Sidecar process failure is non-fatal to the enclave because other
	// providers remain usable. Tinfoil itself fails closed: without a fresh
	// full-chain sidecar result AND the independent in-process cross-check,
	// no Tinfoil request bytes are sent.
	maybeStartAttestSidecar()

	// 1. Fetch bootstrap data from parent.
	boot, err := bootstrap.Fetch(ctx)
	if err != nil {
		// Boot fatal: emit to stderr only in debug mode (--debug-mode shows console).
		fmt.Fprintf(os.Stderr, "bootstrap fetch failed: %v\n", err)
		os.Exit(1)
	}
	recordAWSBootstrapEvidence(boot.AWSBootstrap)

	// Only the AWS build may wire a GCP service-account credential. Azure has
	// cloud-local sealed provider secrets and a cloud-local encrypted ACME
	// cache; accepting this credential there would silently reopen a runtime
	// dependency on GCP.
	if err := configureCrossCloudCredentials(boot); err != nil {
		fmt.Fprintf(os.Stderr, "cross-cloud credential configuration failed: %v\n", err)
		os.Exit(1)
	}
	configureFusionPrompts(boot)
	configureAdvisorPrompts(boot)
	configureResponsesWebSearch(boot.ExaAPIKey)
	configureContextSearch(boot.ContextDevAPIKey)
	configureNimblewaySearch(boot.NimblewayAPIKey)
	configureModelSelector(boot.ProviderAPIKeys["telluvian"])

	// 2. Build registries. Capture a canonical hash of the device list
	// so /attestation can include it in the document's UserData — clients
	// learn the exact set of bearer tokens currently authorized, and any
	// silent rotation produces a new attestation.
	registry := auth.New(boot.Devices)
	deviceBlob, _ := json.Marshal(boot.Devices)
	var privatemodeLife *privatemodeLifecycle
	if strings.TrimSpace(boot.ProviderAPIKeys["privatemode"]) != "" {
		var sidecarClient *http.Client
		if privatemodeAutoReleaseEnabled() {
			if client, sidecarErr := llm.PinnedSidecarHTTPClient(); sidecarErr != nil {
				fmt.Fprintln(os.Stderr, "privatemode.auto_release_unavailable reason=no_sidecar")
			} else {
				sidecarClient = client
			}
		} else {
			fmt.Fprintln(os.Stderr, "privatemode.auto_release_disabled reason=env_off")
		}
		privatemodeLife = newPrivatemodeLifecycle(ctx)
		defer privatemodeLife.stop()
		probeRunner := newPrivatemodeProbeRunner(ctx, boot.ProviderAPIKeys["privatemode"])
		go func(pollCtx context.Context) {
			defer close(privatemodeLife.done)
			privatemode.SuperviseWithReleases(privatemodeLife.proxyCtx, privatemode.SuperviseOptions{
				PollContext:   pollCtx,
				SidecarClient: sidecarClient,
				PublishClient: llm.ConfigurePrivatemode,
				PublishRelease: func(status privatemode.ReleaseStatus, switched bool) {
					probeRunner.publishRelease(status, switched, os.Getenv("QUILL_PRIVATEMODE_BOOT_PROBE") != "off")
				},
			})
		}(ctx)
	}
	br := llm.New(boot) // build-tag-gated: AWS Bedrock by default, GCP Vertex with -tags gcp
	imageProviderGateway = imagegen.NewRegistry(imageProviderKeys(boot), llm.NewProviderHTTPClient())
	webFetchProviderGateway = webfetch.New(llm.NewProviderHTTPClient(), boot.DeepSeekAPIKey)
	speechProviderGateway = speech.New(llm.NewProviderHTTPClient(), map[string]string{
		"tencent":    boot.ProviderAPIKeys["tencent"],
		"fish-audio": boot.ProviderAPIKeys["fish-audio"],
		"minimax":    boot.MiniMaxAPIKey,
		"deepinfra":  boot.DeepInfraAPIKey,
		"grok":       boot.GrokAPIKey, "mistral": boot.MistralAPIKey,
		"google-ai-studio": boot.GeminiAPIKey,
		"azure":            boot.AzureAPIKey, "elevenlabs": boot.ProviderAPIKeys["elevenlabs"],
		"tinfoil": boot.TinfoilAPIKey,
	}).WithTinfoilAttestation(llm.TinfoilAttestedHTTPClient).WithArtifactClient(llm.ProviderArtifactHTTPClient)
	fileTranscriber := transcription.New(llm.NewProviderHTTPClient(), map[string]string{
		"together": boot.TogetherAPIKey, "elevenlabs": boot.ProviderAPIKeys["elevenlabs"],
		"fish-audio": boot.ProviderAPIKeys["fish-audio"], "grok": boot.GrokAPIKey,
		"google-ai-studio": boot.GeminiAPIKey, "meta": boot.ProviderAPIKeys["meta"],
		"deepinfra": boot.DeepInfraAPIKey,
		"openai":    boot.OpenAIAPIKey, "mistral": boot.MistralAPIKey, "tinfoil": boot.TinfoilAPIKey,
		"privatemode": boot.ProviderAPIKeys["privatemode"],
	}, llm.TinfoilAttestedHTTPClient).WithPrivatemodeAttestation(llm.PrivatemodeAttestedHTTPClient)
	if vertexVideoProject() == "quill-cloud-proxy" {
		fileTranscriber.WithChirpToken(video.NewMetadataTokenSource(&http.Client{
			Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}))
	}
	transcriptionProviderGateway = fileTranscriber
	trGateway := trustedrouter.NewFromBootstrap(boot)
	trGateway.EnableOpenAISafetyIdentifiers()
	trGateway.ConfigureAuctionGrants(auctionGrantsEnabled)
	if configurationErr := trGateway.ProductionConfigurationError(); configurationErr != nil {
		fmt.Fprintf(os.Stderr, "enclave.control_plane_configuration_rejected err=%q\n", configurationErr.Error())
		os.Exit(1)
	}
	authProtector := abuse.NewProtector(nil, nil)
	trGateway.SetCredentialGuard(authProtector)
	authProtector.StartStats(ctx, os.Stderr, time.Minute)
	startProviderCircuitStats(ctx, os.Stderr, time.Minute)
	if key := boot.ProviderAPIKeys["juice"]; key != "" && !pqtransport.Required {
		var err error
		juiceGateway, err = newProductionJuice(key)
		if err != nil {
			fmt.Fprintln(os.Stderr, "enclave.design_unavailable: check provider configuration and compiled egress policy")
		} else {
			startDesignWorker(ctx, trGateway, juiceGateway)
		}
	}
	videoGateway = newVideoService(videoProviderKeys(boot), trGateway)
	if !pqtransport.Required {
		videoGateway.Start(ctx)
	}
	var byokSecrets *byokcache.Cache
	var batchIdentity *byokcache.ConfidentialSpaceTokenSource // the Batch worker's, if it runs
	if trGateway.Enabled() {
		byokSecrets = newBYOKSecretCache()
		settlementRetries.Start(settlementContext)
		batchConfig, batchEnabled := productionBatchConfig()
		if batchEnabled && !pqtransport.Required {
			kmsHTTP := byokcache.NewVsockKMSClient()
			identity, identityErr := byokcache.NewConfidentialSpaceTokenSource(batchConfig.WIFProvider, kmsHTTP)
			if identityErr != nil {
				fmt.Fprintf(os.Stderr, "batch.service_start_failed err=%q\n", identityErr.Error())
				batchGateway = nil
			} else {
				kms := &byokcache.GoogleKMSUnwrapper{
					HTTPClient:  kmsHTTP,
					TokenSource: identity,
				}
				nativeProviders := nativeBatchProviders(boot)
				// Keep the authorizer available even when native submission is
				// disabled so a restarted worker can refund durable in-flight holds.
				nativeAuthorizer := &batchNativeAuthorizer{gateway: trGateway}
				batchExecutor := &batchEnclaveExecutor{
					registry:   registry,
					backend:    br,
					deviceBlob: deviceBlob,
					gateway:    trGateway,
					byok:       byokSecrets,
				}
				var auctionOptions *batchapi.AuctionOptions
				if auctionGrantsEnabled {
					auctionOptions = &batchapi.AuctionOptions{
						Orders:   trGateway,
						Grants:   trGateway,
						Executor: batchExecutor,
						Route:    trustedrouter.ConfidentialAuctionRoute,
						CanDispatchPrepaid: func(provider string) bool {
							return llm.CanDispatchPrepaid(br, provider)
						},
					}
				}
				batchOptions := batchapi.Options{
					Store:                 batchapi.NewGCSStoreWithTokenSource(batchConfig.Bucket, identity),
					Protector:             &batchapi.EnvelopeProtector{KMS: kms, KeyName: batchConfig.KMSKey},
					Keys:                  trGateway,
					NativeAuthorizer:      nativeAuthorizer,
					NativeProviders:       nativeProviders,
					NativeSubmitProviders: nativeBatchSubmitProviders(nativeBatchSubmitAllowlist),
					Auction:               auctionOptions,
					SealedPoolCreate:      sealedPoolCreateMode,
					Executor:              batchExecutor,
					Logf: func(format string, args ...any) {
						fmt.Fprintf(os.Stderr, format+"\n", args...)
					},
				}
				// The fan-out rule and the test workspace are the sealed
				// create's alone. With the create off the service is handed
				// neither, and neither is linked into the gateway.
				if sealedCreateMode != "off" {
					batchOptions.SealedFanOutModel = sealedFanOutModel
					batchOptions.SealedTestWorkspace = isSealedTestWorkspace
				}
				batchGateway, err = batchapi.New(batchOptions)
				if err != nil {
					fmt.Fprintf(os.Stderr, "batch.service_start_failed err=%q\n", err.Error())
					batchGateway = nil
				} else {
					batchIdentity = identity
					fmt.Fprintf(os.Stderr, "batch.service_started bucket=%q\n", batchConfig.Bucket)
				}
			}
		} else {
			fmt.Fprintln(os.Stderr, "batch.service_disabled")
		}
	}
	if sealedCustodyMode == "dark" {
		sealedCustodyManager = startSealedCustody(ctx, func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		})
		if batchGateway != nil {
			if err := configureSealedStorage(ctx, batchGateway, sealedCustodyManager); err != nil {
				fmt.Fprintln(os.Stderr, "batch.held_storage_unavailable")
			}
		}
	}
	if batchGateway != nil {
		batchGateway.Start(ctx)
	}

	// 3. Listen on vsock/TCP. When QUILL_ENCLAVE_TLS=true, wrap the listener
	// with an enclave-owned cert so TLS is terminated INSIDE the attested
	// binary — i.e. the parent never sees plaintext, and the PCR0-measured
	// code is the first thing to handle the prompt bytes.
	rawListener, err := newRawListener()
	if err != nil {
		fmt.Fprintf(os.Stderr, "raw listener failed: %v\n", err)
		os.Exit(1)
	}
	var listener net.Listener = rawListener

	// tlsServer is non-nil only when TLS is enabled; the /attestation handler
	// uses it to bind the live cert into the NSM-signed document. Empty
	// = /attestation responds 503 (we have no cert to attest).
	var tlsServer *enclavetls.Server

	apiHost := apihosts.WithConfidentialAliases(getenv("QUILL_API_HOST", "api.quillrouter.com"))
	if os.Getenv("QUILL_ENCLAVE_TLS") == "true" {
		mode := getenv("QUILL_TLS_MODE", "self-signed")
		var err error
		// Parsed BEFORE either path: a malformed EAB must stop the process
		// here, with a message naming the variable, rather than surface later
		// as an ACME signature error against a CA whose docs the operator is
		// reading for the first time during an outage.
		eab, eabErr := enclavetls.ExternalAccountBindingFromEnv(
			os.Getenv("QUILL_ACME_EAB_KID"),
			os.Getenv("QUILL_ACME_EAB_HMAC_KEY"),
		)
		if eabErr != nil {
			fmt.Fprintf(os.Stderr, "enclavetls acme eab: %v\n", eabErr)
			os.Exit(1)
		}
		// Fallback CA (task: LE outage must not be a total TLS outage). Same
		// fail-fast rule as the primary EAB: a malformed fallback must stop
		// the process now, not fail registration during the outage it exists
		// for. GTS and ZeroSSL both REQUIRE EAB, so a fallback directory
		// without one is almost certainly a misconfiguration — logged loudly,
		// not fatal, because Buypass-class CAs legitimately run without EAB.
		// Preferred source is the bootstrap secret ("<kid>:<hmac>", resolved
		// via Secret Manager alongside provider keys — never plaintext in
		// instance metadata); the plain env pair remains for dev/tests.
		fallbackKID := os.Getenv("QUILL_ACME_FALLBACK_EAB_KID")
		fallbackHMAC := os.Getenv("QUILL_ACME_FALLBACK_EAB_HMAC_KEY")
		if sealed := strings.TrimSpace(boot.ACMEFallbackEAB); sealed != "" {
			kid, hmac, found := strings.Cut(sealed, ":")
			if !found {
				fmt.Fprintf(os.Stderr,
					"enclavetls acme fallback eab secret: expected \"<kid>:<hmac>\"\n")
				os.Exit(1)
			}
			fallbackKID, fallbackHMAC = kid, hmac
		}
		fallbackEAB, fallbackEABErr := enclavetls.ExternalAccountBindingFromEnv(
			fallbackKID,
			fallbackHMAC,
		)
		if fallbackEABErr != nil {
			fmt.Fprintf(os.Stderr, "enclavetls acme fallback eab: %v\n", fallbackEABErr)
			os.Exit(1)
		}
		var fallbackCAs []enclavetls.DNS01CA
		if fallbackDir := strings.TrimSpace(
			os.Getenv("QUILL_ACME_FALLBACK_DIRECTORY_URL"),
		); fallbackDir != "" {
			if fallbackEAB == nil {
				fmt.Fprintf(os.Stderr,
					"enclavetls.acme_fallback_without_eab directory=%s — GTS/ZeroSSL "+
						"will refuse registration; set QUILL_ACME_FALLBACK_EAB_KID/"+
						"QUILL_ACME_FALLBACK_EAB_HMAC_KEY unless this CA needs none\n",
					fallbackDir)
			}
			fallbackCAs = append(fallbackCAs, enclavetls.DNS01CA{
				DirectoryURL:       fallbackDir,
				EAB:                fallbackEAB,
				AccountKeyCacheKey: enclavetls.AccountKeyCacheKeyForDirectory(fallbackDir),
			})
		}
		var acmeCache autocert.Cache
		if mode == "acme" {
			acmeCache, err = configuredACMECache(ctx, boot)
			if err == nil {
				tlsServer, err = enclavetls.NewACMEWithCache(
					apiHost,
					os.Getenv("QUILL_ACME_EMAIL"),
					os.Getenv("QUILL_ACME_DIRECTORY_URL"),
					acmeCache,
					eab,
				)
			}
		} else {
			tlsServer, err = enclavetls.NewSelfSigned(apiHost)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "enclavetls cert failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "enclavetls.mode=%s host=%s cert_fingerprint=%s\n", mode, apiHost, tlsServer.CurrentFingerprint())
		listener = tlsServer.Wrap(rawListener)

		// DNS-01 defense-in-depth: if a CF token is bootstrapped,
		// run a background renewer that uses Cloudflare DNS-01
		// instead of TLS-ALPN-01. Defends against the cases where
		// LE's TLS-ALPN-01 validation can't reach the enclave (e.g.,
		// sustained GCP-side outage that takes shared-cache
		// validation routing with it). The renewer runs alongside
		// autocert; both write to the same GCS cache, so whichever
		// produces a fresh cert first wins.
		cloudDNSConfigured := strings.TrimSpace(os.Getenv("QUILL_ACME_DNS_GCP_PROJECT")) != "" &&
			strings.TrimSpace(os.Getenv("QUILL_ACME_DNS_MANAGED_ZONE")) != ""
		cloudflareConfigured := strings.TrimSpace(boot.CloudflareAPIToken) != "" &&
			strings.TrimSpace(boot.CloudflareZoneID) != ""
		if mode == "acme" && (cloudDNSConfigured || cloudflareConfigured) && acmeCache != nil {
			enclavetls.SetDNS01Stderr(os.Stderr)
			// QUILL_API_HOST is built as API_HOST followed by EXTRA_API_HOSTS
			// (tools/deploy-azure-aci.sh), so index 0 is the name DNS points at
			// and the rest are shared names this region also serves. Only the
			// latter need DNS-01 to bootstrap, because TLS-ALPN-01 for them
			// lands on whichever region DNS resolves to, never here.
			for i, dnsName := range strings.Split(apiHost, ",") {
				dnsName = strings.TrimSpace(dnsName)
				if dnsName == "" {
					continue
				}
				isSharedName := i > 0
				dnsProvider, challengeRecord := dns01ProviderForHost(dnsName)
				enclavetls.StartDNS01Renewer(ctx, enclavetls.DNS01Config{
					ChallengeRecord: challengeRecord,
					DNSName:         dnsName,
					AllowBootstrap:  isSharedName,
					// Cloud DNS when the zone is configured, Cloudflare
					// otherwise. trustedrouter.com is served by Cloud DNS, so
					// without this the DNS-01 fallback cannot touch the zone
					// that matters and only looks configured.
					Provider:           dnsProvider,
					Email:              os.Getenv("QUILL_ACME_EMAIL"),
					DirectoryURL:       os.Getenv("QUILL_ACME_DIRECTORY_URL"),
					Cache:              acmeCache,
					CloudflareAPIToken: boot.CloudflareAPIToken,
					CloudflareZoneID:   boot.CloudflareZoneID,
					HTTPClient:         enclavetls.NewDNS01HTTPClient(),
					// Same binding as autocert's. Both register accounts, and
					// a CA that requires EAB rejects whichever one omits it —
					// so a renewer without it is a fallback that fails only
					// when it is finally needed.
					ExternalAccountBinding: eab,
					// The CA half of defense-in-depth: when the primary
					// directory fails an order, the renewer tries these in
					// order on the same tick.
					FallbackCAs: fallbackCAs,
				})
				// Log the provider that will actually publish the challenge.
				// This printed the Cloudflare zone unconditionally, so a Cloud
				// DNS deployment logged "zone=" and looked misconfigured while
				// being correct.
				providerName, zone := "cloudflare", boot.CloudflareZoneID
				if p := dnsProvider; p != nil {
					providerName = p.Name()
					zone = strings.TrimSpace(os.Getenv("QUILL_ACME_DNS_MANAGED_ZONE"))
					if cloud, ok := p.(*enclavetls.CloudDNSProvider); ok {
						zone = cloud.ManagedZone
					}
				}
				fmt.Fprintf(os.Stderr,
					"enclavetls.dns01_renewer_started host=%s provider=%s zone=%s\n",
					dnsName, providerName, zone)
			}
		}
	}
	stageDConfig := stageDConfigFromEnv()
	// Before any boot registration starts: every registration path sends it.
	// The outbox is resolved (not started) here so the declaration says
	// exactly whether this boot will park terminals.
	settleOutboxPlan := prepareSettleOutbox(settleOutboxBucket(), settleOutboxStore)
	declareStageDBootCapabilities(trGateway, stageDConfig, settleOutboxPlan.Configured())
	fmt.Fprintf(os.Stderr, "spend_lease.local_admission_flag enabled=%t\n", boot.SpendLeaseLocalAdmission)
	fmt.Fprintf(os.Stderr, "enclave.stage_d_flags usage_heartbeat=%t terminate_at_cap=%t heartbeat_budget_ms=%d settle_before_terminal_ms=%d\n",
		stageDConfig.usageHeartbeat, stageDConfig.terminateAtCap, stageDConfig.heartbeatBudget.Milliseconds(), stageDConfig.settleBeforeTerminal.Milliseconds())
	if err := initializeReceiptSignerWithSpendLease(ctx, tlsServer, deviceBlob, boot.SpendLeaseShadow || boot.SpendLeaseLocalAdmission || stageDConfig.usageHeartbeat || speculationMode == shadowobserve.Shadow, spendLeaseIssuerConfigNonce(boot), apiHost); err != nil {
		fmt.Fprintf(os.Stderr, "receipt signer initialization failed: %v\n", err)
		os.Exit(1)
	}
	if speculationMode != shadowobserve.Shadow {
		initializeSpendLeaseShadow(ctx, trGateway, boot)
	}
	if stageDConfig.usageHeartbeat && (speculationMode == shadowobserve.Shadow || (!boot.SpendLeaseShadow && !boot.SpendLeaseLocalAdmission)) && trGateway != nil && receiptSigner != nil {
		trGateway.ConfigureStageDBoot(receiptSigner)
		trGateway.StartStageDBootRegistration(ctx, receiptSigner, currentSpendLeaseEvidence)
	}

	if speculationMode == shadowobserve.Shadow && trGateway != nil && receiptSigner != nil {
		trGateway.ConfigureShadowBoot(receiptSigner)
		if !stageDConfig.usageHeartbeat {
			trGateway.StartStageDBootRegistration(ctx, receiptSigner, currentSpendLeaseEvidence)
		}
	}
	// After the registration paths above have chosen this boot's key, so
	// parked terminals carry a replay signature the control plane can tie
	// to a registered boot (none when this boot registers nowhere), and
	// before serving starts, so no retry can be lost unparked. A Batch item
	// that failed before this has no copy while it is retried. Off unless
	// QUILL_SETTLE_OUTBOX_BUCKET is set.
	var settleOutbox *settleoutbox.Writer
	if trGateway.Enabled() {
		copies := settleOutboxCopies(settleOutboxBucket(), batchIdentity)
		settleOutbox = startSettleOutbox(settlementContext, settleOutboxPlan, copies, trGateway.RegisteredBootSigner())
		settlementRetries.SetOutbox(settleOutbox)
		// The sweeper replays what any boot in the pool parked, and the one
		// beside it the copies of a boot that died. Off unless
		// QUILL_SETTLE_OUTBOX_SWEEP=on as well; it stops with the retry
		// queue's context and never runs on a request path.
		startSettleOutboxSweeper(settlementContext, settleOutboxPlan, copies, settleOutboxSweepEnabled(), trGateway)
	}
	if err := initializeSpeculation(ctx, trGateway, speculationMode); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	// LB health endpoint. The serving port (:443) terminates TLS inside the
	// enclave, so a GCP load balancer's TCP/SSL health probe to :443 does
	// not give a clean signal against a serving instance (incident 2026-06-17).
	// When QUILL_HEALTH_PORT is set we run a dedicated PLAINTEXT listener on a
	// separate port that returns 200 off the TLS path. It is unauthenticated
	// and exposes NO sensitive data — only liveness — so it is safe to bind in
	// the clear. GCP sets QUILL_HEALTH_PORT=8081 and points the LB health check
	// (and a firewall allow for 35.191.0.0/16,130.211.0.0/22) at it.
	if hp := strings.TrimSpace(os.Getenv("QUILL_HEALTH_PORT")); hp != "" {
		startHealthListener(ctx, hp)
	}

	ctx, stopGrowth, growthErr := startGrowthAttempts(ctx, trGateway)
	if growthErr != nil {
		fmt.Fprintln(os.Stderr, "enclave.growth_source_identity_unavailable")
		os.Exit(1)
	}
	servingErr := serveUntilCanceled(withOnGraceEnd(ctx, privatemodeLife.stop), listener, func(requestContext context.Context, conn net.Conn) {
		serveOne(requestContext, conn, registry, br, tlsServer, deviceBlob, trGateway, byokSecrets)
	})
	stopGrowth()
	err = servingErr
	if trGateway.Enabled() {
		flushSettlements(settlementRetries, settleOutbox, 3*time.Second, 5*time.Second)
	}
	// In shadow, the closure of this boot's facts: begun at the signal, it
	// ends within the drain's own budget.
	awaitSealedShadowClose()
	privatemodeLife.stopAndWait()
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave listener stopped unexpectedly: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "enclave.shutdown_complete")
}

// startHealthListener binds a plaintext HTTP liveness endpoint on the given
// port and serves 200 while accepting work, or 503 during shutdown, and a
// readiness answer on /ready (shutdownHealthHandler). It runs in its own goroutine so it never
// blocks the main serve loop. The endpoint returns no request-derived or
// secret data (no prompt logging, no attestation) — it exists solely so the
// load balancer can health-check the instance without traversing the TLS
// listener on :443.
func startHealthListener(ctx context.Context, port string) {
	hl, err := net.Listen("tcp", net.JoinHostPort("", port)) // #nosec G102 -- liveness-only, no sensitive data.
	if err != nil {
		fmt.Fprintf(os.Stderr, "health listener bind failed port=%s: %v\n", port, err)
		return
	}
	fmt.Fprintf(os.Stderr, "health listener up port=%s\n", port)
	go func() {
		srv := newEnclaveHTTPServer(shutdownHealthHandler(ctx))
		if err := srv.Serve(hl); err != nil {
			fmt.Fprintf(os.Stderr, "health listener stopped port=%s: %v\n", port, err)
		}
	}()
}

func newEnclaveHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		// Do not add WriteTimeout or a blanket ReadTimeout: LLM responses stream
		// for minutes and authenticated request bodies may carry large prompts.
	}
}

func serveOne(
	ctx context.Context,
	conn net.Conn,
	reg *auth.Registry,
	br llm.Client,
	tlsServer *enclavetls.Server,
	deviceBlob []byte,
	trGateway *trustedrouter.Client,
	byokSecrets *byokcache.Cache,
) {
	// Use only a literal IP from the direct socket peer. No trusted hop writes
	// X-Forwarded-For, so the enclave never parses it; non-IP transports such as
	// internal batch pipes cannot accidentally collapse into a shared bucket.
	// The one exception is a GCP connection whose peer is Google's load
	// balancer, which names the caller in a PROXY line: serveOneRequest
	// applies that address once the line has been read, in a limiter
	// namespace apart from direct peers.
	if !isBatchExecutionContext(ctx) {
		ctx = abuse.WithDirectClientIP(ctx, conn.RemoteAddr())
	}
	statsConn := &responseStatsConn{Conn: conn}
	conn = statsConn
	defer conn.Close()

	config := loadKeepAliveConfig()
	deadlineConn := &requestDeadlineConn{Conn: conn}
	requestReader := bufio.NewReaderSize(deadlineConn, maxHTTPHeaderLineBytes+1)
	attestationCount := 0
	healthRequestCount := 0
	requestCount := 0
	var peanut trustedrouter.PeanutConnection
	for {
		if !markConnectionIdle(ctx) {
			break
		}
		armRequestReadDeadline(deadlineConn, requestReader, requestCount, config)
		if !serveOneRequest(peanut.Begin(ctx), conn, statsConn, requestReader, deadlineConn, reg, br, deviceBlob, trGateway, byokSecrets, &attestationCount, &healthRequestCount, &requestCount, config) {
			break
		}
		// Pipelined bytes are legal, but bound the amount carried across a
		// response boundary. Anything larger is refused by closing instead of
		// allowing attacker-controlled buffered state to grow across requests.
		if requestReader.Buffered() > maxHTTPBufferedCarryoverBytes {
			break
		}
	}
	if statsConn.drainCatalogOnClose {
		drainCatalogClose(statsConn.Conn, 30*time.Second)
	}
}

func armRequestReadDeadline(conn *requestDeadlineConn, reader *bufio.Reader, requestCount int, config keepAliveConfig) {
	// Legacy persistent endpoints had one requestReadTimeout budget starting at
	// loop entry. Preserve that exact default. Only the explicitly enabled
	// general keep-alive mode separates a 60s idle wait from the ordinary
	// per-request header budget that starts on the first byte.
	if requestCount == 0 || reader.Buffered() > 0 || config.mode != keepAliveOn {
		conn.ArmHeader(requestReadTimeout)
		return
	}
	conn.ArmIdle(config.idleTimeout, requestReadTimeout)
}

func serveOneRequest(
	ctx context.Context,
	conn net.Conn,
	statsConn *responseStatsConn,
	requestReader *bufio.Reader,
	deadlineConn *requestDeadlineConn,
	reg *auth.Registry,
	br llm.Client,
	deviceBlob []byte,
	trGateway *trustedrouter.Client,
	byokSecrets *byokcache.Cache,
	attestationCount *int,
	healthRequestCount *int,
	requestCount *int,
	keepAliveConfig keepAliveConfig,
) (keepAlive bool) {
	defer markConnectionIdle(ctx)
	requestLogID := newRequestLogID()
	statsConn.BeginRequest(requestLogID)
	ctx = abuse.WithRequestState(ctx, &abuse.RequestState{})
	ctx = trustedrouter.WithRequestLogID(ctx, requestLogID)
	ctx = trustedrouter.WithAuthorizationInvocation(ctx)
	ctx = withRequestCharges(ctx)
	statsConn.SetCharged(func() bool { return requestCharged(ctx) })
	_, _, sealedItem := trustedrouter.SealedItem(ctx)

	requestStartedAt := time.Now()
	phases := requesttiming.FromContext(ctx)
	if phases == nil {
		phases = requesttiming.New(requestStartedAt, nil)
		ctx = requesttiming.WithTimer(ctx, phases)
	}
	if *requestCount > 0 && requestReader.Buffered() == 0 {
		phases.WaitForRequestByte()
		deadlineConn.TrackRequestByte(phases)
		defer deadlineConn.TrackRequestByte(nil)
	}
	requestMethod := "unknown"
	requestRoute := "unknown"
	requestBodyBytes := 0
	requestBearer := ""
	requestIdentity := requestAuditIdentity{attribution: "anonymous"}
	billingSuppressed := false
	billingRemembered := false
	var billingKey trustedrouter.BillingBackoffKey
	acceptLogged := false
	logAccept := func() {
		if !acceptLogged {
			fmt.Fprintf(os.Stderr, "enclave.request_accept request_log_id=%q\n", requestLogID)
			acceptLogged = true
		}
	}
	// For a defect of the end of the request itself, below.
	defer panicguard.Catch("request_end", requestLogID, func(err error) {
		keepAlive = false
		statsConn.DisableResponseReuse()
		if strings.HasPrefix(requestRoute, batchRoute+"/") {
			return // the control plane is not told of a sealed read, which names its batch
		}
		end := requestAuditIdentity{}
		errors.As(err, &end.fault)
		end.resolveFailure(ctx, trGateway, requestBearer, requestRoute, 0)
	})
	defer func() {
		if keepAlive && !statsConn.ResponseReusable() {
			keepAlive = false
		}
		if billingSuppressed {
			return
		}
		logAccept()
		status, responseBytes := statsConn.Snapshot()
		requestIdentity.resolveFailure(ctx, trGateway, requestBearer, requestRoute, status)
		if billingRemembered {
			trGateway.BillingBackoff().SetCredentialID(billingKey, requestLogID, requestIdentity.credentialID)
		}
		elapsed := phases.End()
		if !trustedrouter.HasAuctionGrant(ctx) && !sealedItem {
			recordGrowthAttempt(ctx, "end", requestMethod, requestRoute, requestLogID, requestIdentity, status, elapsed)
		}
		writeRequestEndLog(
			os.Stderr,
			requestLogID,
			requestMethod,
			requestRoute,
			status,
			requestBodyBytes,
			responseBytes,
			elapsed,
			requestIdentity,
			abuse.Outcome(ctx),
			phases.Snapshot(),
		)
	}()
	// Registered after the end of the request above, so that it runs before it: the
	// end then records the 500 that the client got.
	defer panicguard.Catch("request", requestLogID, func(err error) {
		keepAlive = false
		billingSuppressed = false
		errors.As(err, &requestIdentity.fault)
		answerPanic(statsConn, requestRoute)
	})

	method, path, bearer, idempotencyKey, attribution, sealedRead, body, err := readRequestWithSealedRead(
		requestReader,
		func() {
			// Header slowloris protection must not become a blanket request-body
			// timeout: authenticated clients may upload large prompt payloads.
			_ = conn.SetReadDeadline(time.Time{})
		},
		func() error { return statsConn.WriteContinue(ctx) },
		phases,
	)
	processingStartedAt := time.Now()
	// The usage.cache expiry estimate and the end of the answer count from here,
	// before preprocessing.
	ctx = withRequestReceived(ctx, processingStartedAt)
	// A load balancer's PROXY line precedes the first byte of TLS, so the read
	// above has consumed it. From here on, and before any credential check,
	// failed sign-ins count against the caller it named. No request header
	// ever changes that key.
	ctx = withProxyLineCaller(ctx, conn)
	// Also clear after header-read failures so an error response is not coupled
	// to a stale read deadline. Response streaming has no total deadline.
	_ = conn.SetReadDeadline(time.Time{})
	requestMethod = method
	if err != nil {
		if closeWithoutReadErrorResponse(err) {
			return
		}
		if errors.Is(err, errBodyTooLarge) {
			writeError(conn, 413, "request body too large")
			return
		}
		if errors.Is(err, errHeadersTooLarge) {
			writeError(conn, 431, "request headers too large")
			return
		}
		if errors.Is(err, errInvalidInferenceReceipt) {
			writeError(conn, 400, err.Error())
			return
		}
		if errors.Is(err, errAmbiguousRequestFraming) {
			writeOpenAIError(conn, 400, "ambiguous request framing", "invalid_request_error", "ambiguous_request_framing", "")
			return
		}
		if errors.Is(err, errUnsupportedRequestTransferEncoding) {
			writeOpenAIError(conn, 400, "use a Content-Length request body", "invalid_request_error", "unsupported_transfer_encoding", "")
			return
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			writeOpenAIError(conn, 400, "incomplete request body", "invalid_request_error", "incomplete_request_body", "")
			return
		}
		writeError(conn, 400, "could not read request")
		return
	}
	if !beginConnectionRequest(ctx) {
		return
	}
	(*requestCount)++
	requestAllowsPersistence := attribution.httpVersion == "HTTP/1.1" && !attribution.connectionClose
	if keepAliveConfig.mode == keepAliveOn && requestAllowsPersistence && *requestCount < keepAliveConfig.maxRequests {
		keepAlive = true
		statsConn.SetResponseKeepAlive(true)
	}
	requestBodyBytes = len(body)
	receiptRequest := types.InferenceReceiptRequest{}
	if inferenceReceiptsEnabled() && attribution.InferenceReceipt != "" {
		receiptRequest.Requested = true
		if attribution.UpstreamStaple {
			receiptRequest.UpstreamStaple = true
			ctx = llm.WithStapleRequest(ctx)
		}
		receiptRequest.RequestBodySHA256 = sha256.Sum256(body)
		if attribution.InferenceReceipt != "true" {
			receiptRequest.NonceEcho = attribution.InferenceReceipt
		}
	}
	requestBearer = bearer
	requestIdentity.bindBearer(bearer)
	// Parse/attach silently before target validation and the credential guard so
	// even failed-target audit lookups retain their ordinary client context.
	clientContext, droppedClientContext := parseClientContext(attribution.ClientContext)
	if clientContext != nil {
		ctx = trustedrouter.WithClientContext(ctx, clientContext)
	}
	routePath, nonce, err := parseRequestTarget(path)
	// The proof route validates its own exact query and emits an empty 400.
	if sealedCustodyMode == "dark" && method == "GET" && isSealingProofTarget(path) {
		routePath, nonce, err = "/sealing-key/proof", nil, nil
	}
	requestRoute = routePath
	if err != nil {
		writeError(conn, 400, err.Error())
		return
	}
	if route, standard, ok := standardRoute(method, routePath); standard {
		// The route a request is counted under is the one that serves it.
		requestRoute = route
		if !ok {
			writeOpenAIError(conn, 404, "This operation is not available below /v1/standard.", "invalid_request_error", "not_found", "")
			return
		}
		if !trGateway.Enabled() {
			writeOpenAIError(conn, 503, "The standard-only model rule is unavailable.", "server_error", "standard_route_unavailable", "")
			return
		}
		routePath = route
		ctx = trustedrouter.WithStandardOnly(ctx)
	}
	strictProtocol, hybrid := pqSocket(statsConn.Conn)
	strictAlias := strings.HasPrefix(routePath, "/v1/pq/")
	strictRequest := pqtransport.Required || strictProtocol || strictAlias
	if strictRequest {
		if !strictProtocol || !hybrid {
			writeOpenAIError(conn, 400, "strict hybrid TLS connection required", "invalid_request_error", "pq_transport_required", "")
			return false
		}
	}
	if strictRequest && !(method == "GET" && (routePath == "/attestation" || routePath == "/health")) {
		if attribution.IdempotencyPresent && (idempotencyKey == "" || attribution.IdempotencyRepeated) {
			writeOpenAIError(conn, 400, "supply one nonempty Idempotency-Key", "invalid_request_error", "invalid_idempotency_key", "")
			return false
		}
		if strictAlias {
			routePath = "/v1/" + strings.TrimPrefix(routePath, "/v1/pq/")
		}
		factory, ok := br.(pqClientFactory)
		if method != "POST" || !ok || !trGateway.Enabled() {
			writeOpenAIError(conn, 400, "unsupported strict PQ request", "invalid_request_error", "pq_route_unsupported", "")
			return false
		}
		var provider string
		inputPath := routePath
		if requestRoute == pqChatPath {
			inputPath = pqChatPath
		}
		body, provider, err = pqRequestBody(inputPath, body)
		if err != nil {
			writeOpenAIError(conn, 400, err.Error(), "invalid_request_error", "pq_route_unsupported", "")
			return false
		}
		br = factory.StrictPQClient(routePath, provider)
		if br == nil {
			writeOpenAIError(conn, 400, "no strict provider transport", "invalid_request_error", "pq_route_unsupported", "")
			return false
		}
		ctx = context.WithValue(ctx, pqProviderKey{}, provider)
	}
	// Set before credential checks and cached billing denials so browser callers
	// can read failures as well as successful JSON and streaming responses.
	statsConn.SetBrowserCORS(isBearerCORSRoute(routePath))
	// Reuse only identical requests that previously passed validation and reached
	// authorize. The credential guard wins, with ordinary audit logs on rejection.
	sni := enclavetls.SelectedServerName(conn)
	switch {
	case apihosts.Trusted(attribution.Host) || apihosts.Trusted(sni):
		ctx = trustedrouter.WithTrustedOnly(ctx)
	case apihosts.Confidential(attribution.Host) || apihosts.Confidential(sni):
		ctx = trustedrouter.WithConfidentialOnly(ctx)
	}
	confidential := trustedrouter.ConfidentialOnly(ctx)
	var credentialErr error
	credentialChecked := false
	if trGateway.Enabled() && bearer != "" && billingBackoffRoute(method, routePath) &&
		(!confidential || validatePrivacyHostRequest(ctx, method, routePath, body, trGateway) == nil) {
		credentialErr = trGateway.CheckCredential(ctx, bearer)
		credentialChecked = true
		if credentialErr == nil {
			// billingBackoffHeaderGroups documents every extracted validation /
			// authorize input and the transport/random exclusions from this key.
			billingRoute := routePath
			if trustedrouter.StandardOnly(ctx) {
				// The same body can have other candidates, at other prices.
				billingRoute = standardPathPrefix + routePath
			}
			billingKey = trustedrouter.NewBillingBackoffKey(requestIdentity.credentialFingerprint, method, billingRoute, body, billingBackoffHeaderGroups(attribution, confidential)...)
			idempotent := billingBackoffIdempotent(idempotencyKey, body)
			cache := trGateway.BillingBackoff()
			if rejection, hit := cache.Get(billingKey, idempotent, time.Now()); hit {
				billingSuppressed = true
				if shadow := trGateway.Speculation(); shadow != nil {
					trGateway.ObserveShadowSuppressed(rejection.RequestID)
				}
				// Preserve the original response IDs as well as its body and headers.
				statsConn.mu.Lock()
				statsConn.requestID = rejection.RequestID
				statsConn.mu.Unlock()
				writeBillingBackoff(conn, routePath, rejection)
				return
			}
			statsConn.billingDenial = func(err error) {
				billingRemembered = cache.Remember(billingKey, requestIdentity.credentialID, requestLogID, idempotent, err, time.Now())
			}
		}
	}
	if sealedItem {
		if len(droppedClientContext) > 0 {
			fmt.Fprintf(os.Stderr, "enclave.client_context_dropped request_log_id=%q sealed=true\n", requestLogID)
		}
	} else {
		for _, reason := range droppedClientContext {
			fmt.Fprintf(os.Stderr, "enclave.client_context_dropped request_log_id=%q reason=%q\n", requestLogID, reason)
		}
	}
	logAccept()
	phases.Start()
	if !trustedrouter.HasAuctionGrant(ctx) && !sealedItem {
		recordGrowthAttempt(ctx, "start", method, routePath, requestLogID, requestIdentity, 0, 0)
	}
	writeRequestStartLog(
		os.Stderr,
		requestLogID,
		method,
		routePath,
		len(body),
		requestIdentity,
	)
	// Discovery must work before authentication and confidential-origin policy.
	// Return an ordinary error, never a cross-host credential-bearing redirect.
	if retiredModelManagementPath(routePath) {
		writeError(conn, http.StatusGone, retiredModelMessage)
		return
	}
	if message := controlPlaneRouteMessage(routePath); message != "" {
		writeError(conn, http.StatusNotFound, message)
		return
	}
	// A browser's CORS preflight for an anonymous GET route carries no body
	// and no credential. Answer it before the confidential-origin allowlist,
	// which admits these routes for GET only, and before the bearer gate.
	if maybeServePublicPreflight(conn, method, routePath) {
		return
	}
	if maybeServeBearerPreflight(conn, method, routePath) {
		return
	}
	if confidential {
		if err := validatePrivacyHostRequest(ctx, method, routePath, body, trGateway); err != nil {
			writeConfidentialHostError(conn, routePath, err)
			return
		}
	}

	// Public liveness is deliberately computed entirely inside the enclave.
	// It does not authenticate, read storage, call the control plane, mint an
	// attestation token, or touch a provider. Keeping this tiny response alive
	// lets monitors measure a second request on the same TLS connection and
	// separates handshake cost from gateway processing without weakening the
	// prompt path.
	if method == "GET" && routePath == "/health" {
		(*healthRequestCount)++
		keepAlive = keepAliveConfig.mode != keepAliveOff &&
			requestAllowsPersistence &&
			*healthRequestCount < maxHealthRequestsPerConn &&
			(keepAliveConfig.mode != keepAliveOn || *requestCount < keepAliveConfig.maxRequests)
		statsConn.SetResponseKeepAlive(keepAlive)
		writeHealthResponse(conn, keepAlive, processingStartedAt)
		return keepAlive
	}

	// /attestation is anonymous because clients call it BEFORE pinning, so
	// requiring a bearer would defeat the purpose.
	// Trust binding still holds — the doc commits to the live TLS cert,
	// which only this enclave can speak.
	if method == "GET" && routePath == "/attestation" {
		leafDER := enclavetls.SelectedLeafDER(conn)
		exporter, err := statsConn.SelectedExporter()
		if leafDER != nil && (err != nil || len(exporter) == 0) {
			// G6 fail-closed: the RFC 9266 exporter is the mitigation. A TLS
			// attestation without that same-session binding is a genuine but
			// relayable token, so do not emit one.
			writePublicError(conn, 503, "attestation: exporter channel binding unavailable")
			return
		}
		responseKeepAlive := keepAliveConfig.mode != keepAliveOff &&
			requestAllowsPersistence &&
			(keepAliveConfig.mode != keepAliveOn ||
				(*requestCount < keepAliveConfig.maxRequests && *attestationCount+1 < maxAttestationsPerConn))
		keepAlive = responseKeepAlive && *attestationCount+1 < maxAttestationsPerConn
		// Legacy /attestation advertised keep-alive even on its final bounded
		// response and then closed. Preserve that quirk while unset; enabled mode
		// truthfully advertises close at either configured bound.
		statsConn.SetResponseKeepAlive(responseKeepAlive)
		if !serveRequestedAttestation(ctx, conn, path, leafDER, deviceBlob, nonce, exporter) {
			return
		}
		(*attestationCount)++
		// G6 pinning requires the prompt to ride the same TLS session whose
		// exporter was attested. Bound repeated attestations so keep-alive
		// cannot become an unbounded anonymous request loop.
		return keepAlive
	}

	// Receipt key attestation is anonymous and instance-scoped. Unlike the
	// live /attestation flow it binds no TLS exporter and accepts no caller
	// nonce: the cached document certifies the boot-local signing key.
	if method == "GET" && routePath == "/receipt-attestation" {
		if !inferenceReceiptsEnabled() {
			writeError(conn, 404, "route not found")
			return false
		}
		keepAlive = keepAliveConfig.mode != keepAliveOff && requestAllowsPersistence &&
			(keepAliveConfig.mode != keepAliveOn || *requestCount < keepAliveConfig.maxRequests)
		statsConn.SetResponseKeepAlive(keepAlive)
		if !serveReceiptAttestation(conn, path) {
			return false
		}
		return keepAlive
	}
	if method == "GET" && routePath == "/receipt-key" {
		if !inferenceReceiptsEnabled() {
			writeError(conn, 404, "route not found")
			return false
		}
		keepAlive = keepAliveConfig.mode != keepAliveOff && requestAllowsPersistence &&
			(keepAliveConfig.mode != keepAliveOn || *requestCount < keepAliveConfig.maxRequests)
		statsConn.SetResponseKeepAlive(keepAlive)
		if !serveReceiptKey(conn) {
			return false
		}
		return keepAlive
	}
	if sealedCustodyMode == "dark" {
		if handled, keep := maybeServeSealingProof(
			sealedCustodyMode, conn, method, routePath, path,
			keepAliveConfig.mode != keepAliveOff && requestAllowsPersistence &&
				(keepAliveConfig.mode != keepAliveOn || *requestCount < keepAliveConfig.maxRequests),
			statsConn.SetResponseKeepAlive,
		); handled {
			return keep
		}
	}
	if sealedCustodyMode == "dark" {
		if handled, keep := maybeServeSealingKey(
			sealedCustodyMode,
			conn,
			method,
			routePath,
			keepAliveConfig.mode != keepAliveOff && requestAllowsPersistence &&
				(keepAliveConfig.mode != keepAliveOn || *requestCount < keepAliveConfig.maxRequests),
			statsConn.SetResponseKeepAlive,
		); handled {
			return keep
		}
	}

	// Public SDK discovery belongs on the documented API origin. The enclave
	// relays only catalog metadata; prompt-bearing routes remain behind the
	// authentication gate below.
	if maybeServePublicModels(ctx, conn, method, routePath, path, acceptsGzip(attribution.acceptEncoding), trGateway) {
		return
	}

	trEnabled := trGateway != nil && trGateway.Enabled()
	if trEnabled {
		if !credentialChecked {
			credentialErr = trGateway.CheckCredential(ctx, bearer)
		}
		if credentialErr != nil {
			writeErrorWithSourceHeaders(conn, statusFromControlPlaneError(credentialErr), messageFromControlPlaneError(credentialErr, "gateway authorization failed"), "router", retryHeadersFromControlPlaneError(credentialErr))
			return
		}
	}
	if !trEnabled {
		device := reg.Lookup(bearer)
		if device == nil {
			writeError(conn, 401, "Invalid API key")
			return
		}
		_ = device // device_id can be reported via a counter-flush vsock RPC in V1.1
	} else if bearer == "" {
		invalid := &trustedrouter.ControlPlaneError{
			StatusCode: http.StatusUnauthorized,
			Type:       "invalid_api_key",
			Message:    "Invalid API key",
		}
		trGateway.ObserveCredentialResult(ctx, bearer, invalid)
		writeError(conn, 401, "Invalid API key")
		return
	}

	// /api/alpha/decide, and the other paths it answers to.
	if isDecidePath(routePath) {
		if method != "POST" {
			writeError(conn, 404, "route not found")
			return
		}
		serveDecide(ctx, conn, br, body, trGateway, trEnabled, bearer, byokSecrets, idempotencyKey, attribution, requestLogID)
		return
	}

	if rerankEnabled && routePath == "/v1/rerank" {
		if method != "POST" {
			writeError(conn, 404, "route not found")
			return
		}
		serveRerank(ctx, conn, br, body, trGateway, trEnabled, bearer, idempotencyKey, attribution, requestLogID)
		return
	}

	if routePath == "/v1/embeddings" {
		if method != "POST" {
			writeError(conn, 404, "route not found")
			return
		}
		serveEmbeddings(ctx, conn, br, body, trGateway, trEnabled, bearer, byokSecrets, idempotencyKey, attribution, requestLogID)
		return
	}
	if routePath == webfetch.Path {
		if method != "POST" {
			writeError(conn, 405, "method not allowed")
			return
		}
		serveWebFetch(ctx, conn, body, trGateway, bearer, idempotencyKey, attribution, requestLogID)
		return
	}
	if routePath == "/v1/audio/speech" || routePath == "/v1/audio/music" {
		if method != "POST" {
			writeError(conn, 405, "method not allowed")
			return
		}
		var selection struct {
			Model string `json:"model"`
		}
		if json.Unmarshal(body, &selection) != nil || speech.Models[selection.Model].Music() != (routePath == "/v1/audio/music") {
			writeError(conn, 400, "model is not supported on this audio endpoint")
			return
		}
		serveSpeech(ctx, conn, body, trGateway, bearer, idempotencyKey, attribution, requestLogID)
		return
	}
	if routePath == "/v1/audio/transcriptions" {
		if method != "POST" {
			writeError(conn, 405, "method not allowed")
			return
		}
		serveTranscription(ctx, conn, body, trGateway, bearer, idempotencyKey, attribution, requestLogID)
		return
	}

	if routePath == "/v1/images" {
		if method != "POST" {
			writeOpenAIError(conn, 404, "route not found", "invalid_request_error", "not_found", "")
			return
		}
		serveImages(ctx, conn, br, body, trGateway, bearer, byokSecrets, idempotencyKey, attribution, requestLogID)
		return
	}

	if maybeServeBatchRoute(ctx, conn, method, routePath, body, bearer, sealedRead) {
		return
	}

	if maybeServeDesign(ctx, conn, method, routePath, body, trGateway, bearer, idempotencyKey, attribution.IdempotencyRepeated) {
		return
	}
	if maybeServeVideoRoute(ctx, conn, method, routePath, body, trGateway, bearer, idempotencyKey) {
		return
	}

	// Agent budget introspection: GET /v1/key lets a key holder read its own
	// limits / per-window remaining / resets_at through the same attested
	// endpoint it sends inference to. The RAW BEARER NEVER LEAVES THE ENCLAVE:
	// KeyInfo calls the control plane's /internal/gateway/key keyed by the
	// key's lookup hash + the internal gateway token (same contract as
	// authorize). Relayed status is allowlisted so a surprise 1xx/3xx can't
	// confuse an OpenAI-style client.
	if routePath == "/v1/key" {
		if method != "GET" || !trEnabled {
			writeError(conn, 404, "route not found")
			return
		}
		status, keyBody, err := trGateway.KeyInfo(ctx, bearer)
		if err != nil {
			writeErrorWithSourceHeaders(conn, statusFromControlPlaneError(err), messageFromControlPlaneError(err, "control plane unavailable"), "router", retryHeadersFromControlPlaneError(err))
			return
		}
		// Only relay the control-plane body for an EXPECTED status. An
		// unexpected status (including a raw 502) may carry an internal/proxy
		// body a key holder must not see, so drop it (codex).
		if safe, relay := allowlistKeyInfoStatus(status); relay {
			writeJSONResponse(conn, safe, keyBody)
		} else {
			writeError(conn, safe, "control plane unavailable")
		}
		return
	}

	// Native Anthropic Messages API. The internal pipeline is already
	// Anthropic-shaped, so this route passes content through verbatim and
	// relays the provider's native SSE back out — the surface Claude Code
	// and the Anthropic SDKs use via ANTHROPIC_BASE_URL.
	if routePath == "/v1/messages" {
		if method != "POST" {
			writeAnthropicError(conn, 404, "route not found")
			return
		}
		serveMessages(ctx, conn, br, body, trGateway, byokSecrets, bearer, idempotencyKey, requestLogID, attribution)
		return
	}

	var req types.OpenAIChatRequest
	req.IdempotencyKey = idempotencyKey
	routeType := "chat.completions"
	// The body de-identification reads: the request body, or for a lenient
	// request the body without its dropped parameters.
	deidentifyBody := body
	originalInput := any(nil)
	if strings.HasPrefix(routePath, "/v1/conversations") {
		if !validateMetadataRoute(ctx, conn, trGateway, bearer, "conversations") {
			return
		}
		writeOpenAIError(conn, 501, "not_supported_in_alpha", "not_supported_in_alpha", "not_supported_in_alpha", "conversations")
		return
	}
	if routePath == "/v1/responses/input_tokens" {
		if method != "POST" {
			writeOpenAIError(conn, 404, "route not found", "invalid_request_error", "not_found", "")
			return
		}
		if !validateMetadataRoute(ctx, conn, trGateway, bearer, "responses.input_tokens") {
			return
		}
		serveResponsesInputTokens(conn, body)
		return
	}
	if isUnsupportedResponsesEndpoint(method, routePath) {
		if !validateMetadataRoute(ctx, conn, trGateway, bearer, "responses.stub") {
			return
		}
		writeOpenAIError(conn, 501, "not_supported_in_alpha", "not_supported_in_alpha", "not_supported_in_alpha", routePath)
		return
	}
	if routePath == "/v1/responses" {
		if method != "POST" {
			writeOpenAIError(conn, 404, "route not found", "invalid_request_error", "not_found", "")
			return
		}
		routeType = "responses"
		var (
			parsed     parsedResponsesRequest
			parsedBody []byte
			err        error
		)
		if sealedItem {
			closed, refusal := sealedBodyDecision(body, parseResponsesToChat, nil, func(parsed parsedResponsesRequest) *types.OpenAIChatRequest { return parsed.chat }, sealedResponsesProbeContent)
			if closed {
				writeSealedRouteUnavailable(conn)
				return
			}
			err = refusal
		}
		if err == nil {
			parsed, parsedBody, err = parseWithLenience(ctx, os.Stderr, statsConn, trGateway, bearer, routePath, requestLogID, attribution.Lenient, &requestIdentity, body, parseResponsesToChat, nil)
		}
		if err != nil {
			var conversion responsesConversionError
			if errors.As(err, &conversion) {
				err = conversion.err
				var aerr *adapter.AdapterError
				if asAdapterErr(err, &aerr) {
					requestIdentity.recordContractRejectionForContext(ctx, os.Stderr, requestLogID, routePath, aerr.Status, aerr.Context, body)
					writeAdapterOpenAIError(conn, aerr)
					return
				}
				writeOpenAIError(conn, 400, "invalid responses request", "invalid_request_error", "bad_request", "")
				return
			}
			if message, ok := tagValidationMessage(err); ok {
				writeOpenAIError(conn, 400, message, "invalid_request_error", "invalid_tags", "tags")
				return
			}
			var aerr *adapter.AdapterError
			if asAdapterErr(err, &aerr) {
				requestIdentity.recordContractRejectionForContext(ctx, os.Stderr, requestLogID, routePath, aerr.Status, aerr.Context, body)
				writeAdapterOpenAIError(conn, aerr)
				return
			}
			writeOpenAIError(conn, 400, "invalid JSON", "invalid_request_error", "bad_request", "")
			return
		}
		responsesReq, chatReq := parsed.responses, parsed.chat
		// De-identification re-reads the body, so it must read the one that
		// parsed. Ingress provenance (speculation) keeps reading the original.
		deidentifyBody = parsedBody
		req = *chatReq
		req.InferenceReceipt = receiptRequest
		req.NormalizeMaxTokens()
		originalInput = responsesReq.Input
	} else if routePath == "/v1/chat/completions" {
		if method != "POST" {
			writeError(conn, 404, "route not found")
			return
		}
		var (
			chatReq    *types.OpenAIChatRequest
			parsedBody []byte
			err        error
		)
		if sealedItem {
			closed, refusal := sealedBodyDecision(body, parseChatRequest, laterChatParseChecks, func(parsed *types.OpenAIChatRequest) *types.OpenAIChatRequest { return parsed }, sealedChatProbeContent)
			if closed {
				writeSealedRouteUnavailable(conn)
				return
			}
			err = refusal
		}
		if err == nil {
			chatReq, parsedBody, err = parseWithLenience(ctx, os.Stderr, statsConn, trGateway, bearer, routePath, requestLogID, attribution.Lenient, &requestIdentity, body, parseChatRequest, laterChatParseChecks)
		}
		if err != nil {
			if message, ok := tagValidationMessage(err); ok {
				writeOpenAIError(conn, 400, message, "invalid_request_error", "invalid_tags", "tags")
				return
			}
			var aerr *adapter.AdapterError
			if asAdapterErr(err, &aerr) {
				requestIdentity.recordContractRejectionForContext(ctx, os.Stderr, requestLogID, routePath, aerr.Status, aerr.Context, body)
				writeAdapterOpenAIError(conn, aerr)
				return
			}
			writeError(conn, 400, "invalid JSON")
			return
		}
		deidentifyBody = parsedBody
		req = *chatReq
		req.InferenceReceipt = receiptRequest
		req.NormalizeMaxTokens()
		originalInput = req.Messages
	} else {
		writeError(conn, 404, "route not found")
		return
	}
	req.NormalizeRouterModelAliases()
	req.Provider = trustedrouter.SealedItemRouting(ctx, req.Provider)
	// A fallback that the caller has switched off asks for no privacy level: it
	// does not run, and NormalizeFallbackRouting drops it below.
	runs, fallbacks := req.RunnableModels()
	ctx = trustedrouter.WithRequestPrivacy(ctx, runs, fallbacks, req.Provider)
	confidential = trustedrouter.ConfidentialOnly(ctx)
	if trustedrouter.HasProviderPin(ctx) && (!trEnabled || bool(req.Deidentify) || req.Model == polyphemusModel) {
		writeOpenAIError(conn, 400, "Provider pinning is unavailable for this operation.", "invalid_request_error", "provider_pin_unsupported", "provider.only")
		return
	}
	if confidential && (!trEnabled || bool(req.Deidentify) || req.Model == polyphemusModel) {
		writeOpenAIError(conn, 400, trustedrouter.ExplainSealedLevel(ctx, "No verified private path for this operation."), "invalid_request_error", "private_route_unsupported", "")
		return
	}
	callerSafetyDigest := req.CallerSafetyDigest
	req.CallerSafetyDigest = ""
	if req.Deidentify {
		if !deidentifyDirectModels(&req) {
			writeOpenAIError(conn, 400, "deidentify requires a direct model and local function tools", "invalid_request_error", "deidentify_unsupported", "deidentify")
			return
		}
		var privacyErr error
		body, br, privacyErr = prepareDeidentified(ctx, true, deidentifyBody, routeType, br)
		if privacyErr != nil {
			writeDeidentifyError(conn, routeType, privacyErr)
			return
		}
		if routeType == "responses" {
			clean, parseErr := parseResponsesRequest(body)
			if parseErr != nil {
				writeDeidentifyError(conn, routeType, parseErr)
				return
			}
			chat, parseErr := adapter.ResponsesToChat(clean)
			if parseErr != nil {
				writeDeidentifyError(conn, routeType, parseErr)
				return
			}
			req = *chat
			originalInput = clean.Input
		} else {
			clean, parseErr := parseChatRequest(body)
			if parseErr != nil {
				writeDeidentifyError(conn, routeType, parseErr)
				return
			}
			req = *clean
			originalInput = req.Messages
		}
		req.InferenceReceipt = receiptRequest
		req.RampartApplied = true
		req.NormalizeMaxTokens()
		req.NormalizeRouterModelAliases()
	}
	requestedModel := req.Model
	if err := req.NormalizeFallbackRouting(); err != nil {
		writeOpenAIError(conn, 400, err.Error(), "invalid_request_error", "bad_request", "allow_fallbacks")
		return
	}
	req.IdempotencyKey = idempotencyKey
	applyAttributionHeaders(&req, attribution)
	if err := validateOrObserveRequestMetadata(&req, requestLogID); err != nil {
		if message, ok := tagValidationMessage(err); ok {
			writeOpenAIError(conn, 400, message, "invalid_request_error", "invalid_tags", "tags")
			return
		}
		writeOpenAIError(conn, 400, err.Error(), "invalid_request_error", "invalid_request_metadata", "")
		return
	}
	if err := adapter.RejectUnsupportedN(&req); err != nil {
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			writeAdapterOpenAIError(conn, aerr)
			return
		}
		writeError(conn, 400, "invalid request")
		return
	}
	if sealedItem && sealedRouteClosed(&req) {
		writeSealedRouteUnavailable(conn)
		return
	}
	if callerSafetyDigest != "" && !sealedItem {
		if !trEnabled {
			writeOpenAIError(conn, 503, "workspace attribution unavailable", "server_error", "attribution_unavailable", "")
			return
		}
		ctx, err = trGateway.BindCallerSafety(ctx, bearer, routeType, callerSafetyDigest, &req)
		if err != nil {
			if message, ok := tagValidationMessage(err); ok {
				writeOpenAIError(conn, 400, message, "invalid_request_error", "invalid_tags", "tags")
			} else {
				writeGatewayAuthorizationError(conn, err)
			}
			return
		}
	}

	if retiredModelRequest(&req) {
		writeOpenAIError(conn, 410, retiredModelMessage, "invalid_request_error", "model_not_supported", "model")
		return
	}

	if req.Model == polyphemusModel {
		if err := validatePolyphemus(&req, routeType); err != nil {
			writeAdapterOpenAIError(conn, err)
			return
		}
		if trGateway == nil || !trGateway.Enabled() {
			writeError(conn, 503, "Polyphemus requires the TrustedRouter gateway")
			return
		}
		ctx, err = preparePolyphemus(ctx, &req, trGateway, enclaveModelSelector, bearer, requestLogID)
		if err != nil {
			var aerr *adapter.AdapterError
			if asAdapterErr(err, &aerr) {
				writeAdapterOpenAIError(conn, aerr)
			} else {
				writeGatewayAuthorizationError(conn, err)
			}
			return
		}
	}
	if trustedrouter.HasAuctionGrant(ctx) && req.Response != nil && req.Response.WebSearch != nil {
		writeOpenAIError(conn, 400, "web_search is not available for this privacy tier", "invalid_request_error", "bad_request", "tools")
		return
	}
	if routeType == "responses" && maybeServeResponsesWebSearch(
		ctx, conn, &req, br, trGateway, byokSecrets, bearer, requestLogID,
	) {
		return
	}
	if routeType == "chat.completions" && maybeServeChatWebSearch(
		ctx, conn, &req, br, trGateway, byokSecrets, bearer, requestLogID,
	) {
		return
	}

	if handled, err := maybeServeAdvisor(ctx, conn, br, &req, trGateway, byokSecrets, bearer, originalInput, requestLogID); handled {
		if err != nil {
			var aerr *adapter.AdapterError
			if asAdapterErr(err, &aerr) {
				writeError(conn, aerr.Status, aerr.Message)
				return
			}
			writeError(conn, 500, "advisor error")
		}
		return
	}

	if handled, err := maybeServeSubagent(ctx, conn, br, &req, trGateway, byokSecrets, bearer, originalInput, requestLogID); handled {
		if err != nil {
			var aerr *adapter.AdapterError
			if asAdapterErr(err, &aerr) {
				writeError(conn, aerr.Status, aerr.Message)
				return
			}
			writeError(conn, 500, "subagent error")
		}
		return
	}

	if handled, err := maybeServeFusion(ctx, conn, br, &req, trGateway, byokSecrets, bearer, originalInput, requestLogID); handled {
		if err != nil {
			var aerr *adapter.AdapterError
			if asAdapterErr(err, &aerr) {
				writeError(conn, aerr.Status, aerr.Message)
				return
			}
			writeError(conn, 500, "fusion error")
		}
		return
	}

	// Translate before authorizing. Whether the request translates depends only
	// on what the client sent (roles, tools, tool_choice, an empty conversation),
	// never on the route the control plane picks, so a request that cannot be
	// translated is answered here and no credit is ever held for it. This used to
	// be found out after the authorize, and that exit sent no refund: each retry
	// of the same malformed request stranded another hold until expiry.
	//
	// The order of errors changes with it: a request that is both malformed and
	// from a caller the control plane would refuse (unknown key, no credit, over
	// a limit) now gets this 400 instead of the 401, 402 or 429, as a request
	// with invalid JSON or an unknown parameter always has.
	//
	// It covers the plain chat and responses path only. Polyphemus selection and
	// the orchestration handlers above run first, authorize their own calls and
	// translate after: a request like this one costs them an authorize and a
	// refund per call, never a stranded hold.
	if _, err := adapter.ToAnthropic(&req, "claude-opus-4-7"); err != nil {
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			writeError(conn, aerr.Status, aerr.Message)
			return
		}
		writeError(conn, 500, "adapter error")
		return
	}

	var authorization *trustedrouter.Authorization
	var invokeOptions []llm.InvokeOptions
	requestStarted := time.Now()
	ctx, endWatch := limitAnswer(ctx, conn, req.Stream)
	defer endWatch()
	var spendLeasePlan *trustedrouter.SpendLeaseAdmissionPlan
	var spendLeaseReserveRequest *types.OpenAIChatRequest
	var routeMemoryKey string
	var routeDemand providerRouteDemand
	// From here an exit that neither settled nor refunded the hold is refunded
	// on the way out. It reads authorization at exit, so it covers the hold the
	// spend-lease reserve returns as well.
	defer func() {
		refundUnclosedHold(ctx, trGateway, authorization, routeType, requestStarted, req.Metadata)
	}()
	if trEnabled {
		// Before any hold: refuse when every provider this credential and
		// routing policy was last authorized for has an open circuit.
		routeMemoryKey = providerRouteMemoryKey(ctx, bearer, routeType, &req)
		routeDemand = providerRouteDemandFor(&req)
		if providerCircuitFastFail(ctx, conn, routeMemoryKey, routeDemand, routeType, req.Model, requestLogID) {
			return
		}
		if !strictRequest {
			spendLeasePlan, err = trGateway.PrepareSpendLeaseAdmission(ctx, bearer, &req, routeType, requestStarted)
			if err != nil {
				writeGatewayAuthorizationError(conn, err)
				return
			}
		}
		if spendLeasePlan != nil {
			reserveRequest := req
			spendLeaseReserveRequest = &reserveRequest
			authorization = spendLeasePlan.Local
		} else {
			if !strictRequest && !trustedrouter.HasAuctionGrant(ctx) && !sealedItem {
				ctx = predecideSpeculation(ctx, trGateway, bearer, body, attribution.IdempotencyPresent, routeType, confidential, &req, false)
			}
			if !sealedItem {
				if execution := shadowobserve.FromContext(ctx); execution != nil {
					defer execution.Finish()
					statsConn.mu.Lock()
					statsConn.shadow = execution
					statsConn.shadowContent = &shadowobserve.ContentStream{}
					statsConn.mu.Unlock()
				}
			}
			if trustedrouter.LocalEndpoint(req.Model) != "" && len(req.Models) == 0 && req.Stream &&
				routeType == "chat.completions" && !sealedItem && !strictRequest &&
				!attribution.IdempotencyPresent && req.IdempotencyKey == "" && !req.RampartApplied &&
				!req.InferenceReceipt.Requested && !trustedrouter.HasAuctionGrant(ctx) && stageDConfigFromEnv().usageHeartbeat {
				ctx = trGateway.WithLocalOpening(ctx, req.Model, requestStarted, trustedrouter.EstimateInputTokens(&req))
				// Bounded local work can overlap authorization. A cold start
				// needs an idle worker; output stays in the pipe until dispatch.
				if local, ok := br.(interface {
					PreparePeanut(context.Context, *types.OpenAIChatRequest, string) (context.Context, func())
				}); ok && routeMemoryKey != "" {
					var discard func()
					ctx, discard = local.PreparePeanut(ctx, &req, routeMemoryKey)
					defer discard()
				}
			}
			authorization, err = trGateway.AuthorizeWithRoute(ctx, bearer, &req, routeType)
			if err != nil {
				writeGatewayAuthorizationError(conn, err)
				return
			}
			requestIdentity.bindAuthorization(authorization)
		}
		if err := validateAuthorizationRouting(&req, authorization); err != nil {
			if sealedItem {
				fmt.Fprintf(
					os.Stderr,
					"enclave.routing_integrity_failed request_log_id=%q candidate_count=%d sealed=true\n",
					requestLogID,
					len(authorization.RouteCandidates),
				)
			} else {
				fmt.Fprintf(
					os.Stderr,
					"enclave.routing_integrity_failed request_log_id=%q requested_model=%q authorized_model=%q candidate_count=%d err=%q\n",
					requestLogID,
					req.Model,
					authorization.Model,
					len(authorization.RouteCandidates),
					err,
				)
			}
			if spendLeasePlan != nil {
				spendLeasePlan.Cancel()
			} else {
				refundHold(
					ctx, trGateway, authorization, 502, "routing_integrity_error",
					time.Since(requestStarted).Seconds(), req.Metadata,
				)
			}
			writeErrorWithSourceHeaders(
				conn,
				502,
				"routing integrity check failed",
				"router",
				nil,
			)
			return
		}
		req.Models = nil
		invokeOptions, err = invokeOptionsForAuthorization(ctx, byokSecrets, authorization)
		if err != nil {
			if spendLeasePlan != nil {
				spendLeasePlan.Cancel()
			} else {
				refundHold(ctx, trGateway, authorization, 502, "byok_secret_error", time.Since(requestStarted).Seconds(), req.Metadata)
			}
			writeError(conn, 502, "BYOK provider key unavailable")
			return
		}
		providerCircuits.RememberRoutes(routeMemoryKey, routeDemand, invokeOptions, providerCircuitTenant(authorization))
		if len(invokeOptions) > 0 && invokeOptions[0].Model != "" {
			req.Model = invokeOptions[0].Model
		} else {
			req.Model = authorization.Model
		}
	}
	// The same translation passed before the authorize, so this cannot fail on
	// the client's input. It still closes the hold if it ever does.
	anthropicReq, err := adapter.ToAnthropic(&req, "claude-opus-4-7")
	if err != nil {
		status := 500
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			status = aerr.Status
		}
		if spendLeasePlan != nil {
			spendLeasePlan.Cancel()
		} else if trEnabled {
			refundHold(ctx, trGateway, authorization, status, "adapter_error", time.Since(requestStarted).Seconds(), req.Metadata)
		}
		if aerr != nil {
			writeError(conn, aerr.Status, aerr.Message)
			return
		}
		writeError(conn, 500, "adapter error")
		return
	}
	if spendLeasePlan != nil {
		speculative := startProviderInvocation(
			ctx, br, &req, anthropicReq, invokeOptions, true, authorization, requestLogID,
		)
		// Rejections cancel immediately; cleanup must not delay the response,
		// refund, or replacement invocation. Accepted invocations also join in
		// the serving handler; join's once guard shares the same cleanup cap. A
		// handler aborts what it has served, so the abort here is for a panic
		// before one has it: nobody reads from the invocation then.
		defer speculative.join()
		defer speculative.abort(io.ErrClosedPipe)
		reserved, marked, reserveErr := trGateway.ReserveSpendLeaseAdmission(ctx, spendLeasePlan, spendLeaseReserveRequest)
		if reserveErr != nil {
			speculative.abort(reserveErr)
			writeGatewayAuthorizationError(conn, reserveErr)
			return
		}
		if !marked {
			speculative.abort(errors.New("spend-lease admission response was unmarked"))
			authorization = reserved
			req = *spendLeaseReserveRequest
			requestIdentity.bindAuthorization(authorization)
			if err := validateAuthorizationRouting(&req, authorization); err != nil {
				refundHold(ctx, trGateway, authorization, 502, "routing_integrity_error", time.Since(requestStarted).Seconds(), req.Metadata)
				writeErrorWithSourceHeaders(conn, 502, "routing integrity check failed", "router", nil)
				return
			}
			invokeOptions, err = invokeOptionsForAuthorization(ctx, byokSecrets, authorization)
			if err != nil {
				refundHold(ctx, trGateway, authorization, 502, "byok_secret_error", time.Since(requestStarted).Seconds(), req.Metadata)
				writeError(conn, 502, "BYOK provider key unavailable")
				return
			}
			providerCircuits.RememberRoutes(routeMemoryKey, routeDemand, invokeOptions, providerCircuitTenant(authorization))
			if len(invokeOptions) > 0 && invokeOptions[0].Model != "" {
				req.Model = invokeOptions[0].Model
			} else {
				req.Model = authorization.Model
			}
			anthropicReq, err = adapter.ToAnthropic(&req, "claude-opus-4-7")
			if err != nil {
				refundHold(ctx, trGateway, authorization, 400, "adapter_error", time.Since(requestStarted).Seconds(), req.Metadata)
				writeError(conn, 400, "adapter error")
				return
			}
		} else {
			authorization = reserved
			requestIdentity.bindAuthorization(authorization)
			if err := validateAuthorizationRouting(&req, authorization); err != nil {
				speculative.abort(err)
				refundHold(ctx, trGateway, authorization, 502, "routing_integrity_error", time.Since(requestStarted).Seconds(), req.Metadata)
				writeErrorWithSourceHeaders(conn, 502, "routing integrity check failed", "router", nil)
				return
			}
			ctx = withProviderInvocation(ctx, speculative)
		}
		if !sealedItem && req.Tags != nil && authorization.RequestMetadataVersion < 1 {
			if marked {
				speculative.abort(errors.New("request metadata unavailable"))
			}
			refundHold(ctx, trGateway, authorization, 503, "request_metadata_unavailable", time.Since(requestStarted).Seconds(), req.Metadata)
			writeGatewayAuthorizationError(conn, &trustedrouter.ControlPlaneError{
				Path: "/internal/gateway/authorize", StatusCode: 503, Type: "request_metadata_unavailable",
				Message: "request tagging is not available on the active control plane",
			})
			return
		}
		if !sealedItem && authorization.RequestMetadataVersion >= 1 {
			req.Tags = types.NewRequestTags(authorization.Tags)
		}
	}
	if !req.Stream {
		if routeType == "responses" {
			serveResponsesNonStreaming(ctx, conn, br, &req, anthropicReq, invokeOptions, trGateway, authorization, byokSecrets, requestStarted, originalInput, requestLogID, requestedModel)
			return
		}
		serveChatNonStreaming(ctx, conn, br, &req, anthropicReq, invokeOptions, trGateway, authorization, byokSecrets, requestStarted, originalInput, requestLogID, requestedModel)
		return
	}
	serveStreaming(ctx, conn, br, &req, anthropicReq, invokeOptions, trGateway, authorization, byokSecrets, requestStarted, originalInput, routeType, requestLogID, requestedModel)
	return
}

func closeWithoutReadErrorResponse(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, errContinueNotSent) {
		return true
	}
	// A connection from the load balancer that does not begin with a valid
	// PROXY line gets the same answer as one that never sent a request: none.
	if proxyproto.Refused(err) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func getenv(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func parseResponsesRequest(body []byte) (*types.OpenAIResponsesRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	if err := adapter.RejectUnsupportedResponsesFields(raw); err != nil {
		return nil, err
	}
	var req types.OpenAIResponsesRequest
	digest, err := parseCallerSafety(raw["safety_identifier"])
	if err != nil {
		return nil, err
	}
	req.CallerSafetyDigest = digest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	options, err := adapter.PolyphemusOptionsFromRaw(raw)
	if err != nil {
		return nil, err
	}
	req.Polyphemus = options
	return &req, nil
}

// responsesConversionError marks a failure converting a parsed Responses
// request to chat, so the caller keeps its distinct fallback message.
type responsesConversionError struct{ err error }

func (e responsesConversionError) Error() string { return e.err.Error() }
func (e responsesConversionError) Unwrap() error { return e.err }

type parsedResponsesRequest struct {
	responses *types.OpenAIResponsesRequest
	chat      *types.OpenAIChatRequest
}

// parseResponsesToChat parses and converts in one step so lenient mode can
// drop a parameter that either stage refuses.
func parseResponsesToChat(body []byte) (parsedResponsesRequest, error) {
	responsesReq, err := parseResponsesRequest(body)
	if err != nil {
		return parsedResponsesRequest{}, err
	}
	chatReq, err := adapter.ResponsesToChat(responsesReq)
	if err != nil {
		return parsedResponsesRequest{}, responsesConversionError{err: err}
	}
	return parsedResponsesRequest{responses: responsesReq, chat: chatReq}, nil
}

func parseChatRequest(body []byte) (*types.OpenAIChatRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	validation, err := adapter.ValidateChatRequestFields(raw)
	if err != nil {
		return nil, err
	}
	var req types.OpenAIChatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	req.CallerSafetyDigest, err = parseCallerSafety(raw["safety_identifier"])
	if err != nil {
		return nil, err
	}
	if validation.RepetitionPenaltyAlias != nil {
		req.RepetitionPenalty = validation.RepetitionPenaltyAlias
	}
	if validation.ReasoningAlias != nil {
		// The alias is the whole reasoning control. It already holds a
		// reasoning_effort sent beside the switch, or drops one the switch
		// turned off, so the request keeps no second top-level copy. Where a
		// provider is sent the effort is decided when its request is built.
		req.Reasoning = validation.ReasoningAlias
		req.ReasoningEffort = ""
	}
	adapter.NormalizeChatRoles(req.Messages)
	types.RecoverToolCallNames(req.Messages)
	adapter.ConfigureReasoningVisibility(&req, validation.ExcludeReasoning)
	if err := adapter.ConfigureChatWebSearch(&req); err != nil {
		return nil, err
	}
	req.RequestedParameters = validation.RequestedParameters
	if validation.IncludeUsage {
		if req.StreamOptions == nil {
			req.StreamOptions = &types.ChatStreamOptions{}
		}
		req.StreamOptions.IncludeUsage = true
	}
	return &req, nil
}

func applyAttributionHeaders(req *types.OpenAIChatRequest, attribution requestAttributionHeaders) {
	if req == nil {
		return
	}
	if req.SessionID == "" {
		req.SessionID = attribution.SessionID
	}
	req.App = attribution.App
	req.HTTPReferer = attribution.HTTPReferer
	req.AppCategories = append([]string(nil), attribution.AppCategories...)
	req.OpenRouterMetadata = attribution.OpenRouterMetadata
}

func applyUsageAttribution(usage *trustedrouter.Usage, req *types.OpenAIChatRequest) {
	if usage == nil || req == nil {
		return
	}
	usage.App = req.App
	usage.HTTPReferer = req.HTTPReferer
	usage.AppCategories = append([]string(nil), req.AppCategories...)
}

func tagValidationMessage(err error) (string, bool) {
	var tagErr *types.TagValidationError
	if errors.As(err, &tagErr) {
		return tagErr.Error(), true
	}
	return "", false
}

func validateMetadataRoute(
	ctx context.Context,
	conn io.Writer,
	trGateway *trustedrouter.Client,
	bearer string,
	routeType string,
) bool {
	if trGateway == nil || !trGateway.Enabled() {
		return true
	}
	if err := trGateway.ValidateKey(ctx, bearer, routeType); err != nil {
		writeErrorWithSourceHeaders(conn, statusFromControlPlaneError(err), messageFromControlPlaneError(err, "gateway authorization failed"), "router", retryHeadersFromControlPlaneError(err))
		return false
	}
	return true
}

func parseResponsesInputTokensRequest(body []byte) (*types.OpenAIResponsesRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	if err := adapter.RejectUnsupportedResponsesInputTokenFields(raw); err != nil {
		return nil, err
	}
	var req types.OpenAIResponsesRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

func serveResponsesInputTokens(conn io.Writer, body []byte) {
	responsesReq, err := parseResponsesInputTokensRequest(body)
	if err != nil {
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			writeAdapterOpenAIError(conn, aerr)
			return
		}
		writeOpenAIError(conn, 400, "invalid JSON", "invalid_request_error", "bad_request", "")
		return
	}
	chatReq, err := adapter.ResponsesToChat(responsesReq)
	if err != nil {
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			writeAdapterOpenAIError(conn, aerr)
			return
		}
		writeOpenAIError(conn, 400, "invalid responses request", "invalid_request_error", "bad_request", "")
		return
	}
	var out bytes.Buffer
	if err := adapter.WriteResponsesInputTokens(&out, trustedrouter.EstimateInputTokens(chatReq)); err != nil {
		writeOpenAIError(conn, 500, "responses encoding error", "server_error", "internal_error", "")
		return
	}
	writeJSONResponse(conn, 200, out.Bytes())
}

func responseTextConfig(req *types.OpenAIChatRequest) map[string]any {
	if req == nil || req.Response == nil {
		return nil
	}
	return req.Response.Text
}

func serveResponsesNonStreaming(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	invokeOptions []llm.InvokeOptions,
	trGateway *trustedrouter.Client,
	authorization *trustedrouter.Authorization,
	secretCache *byokcache.Cache,
	requestStarted time.Time,
	originalInput any,
	requestLogID string,
	requestedModel string,
) {
	if req.InferenceReceipt.Requested && inferenceReceiptsEnabled() {
		ctx = llm.WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
	}
	requestID := newResponseID()
	invocation := providerInvocationFromContext(ctx)
	if invocation == nil {
		invocation = startProviderInvocation(ctx, br, req, anthropicReq, invokeOptions, trGateway != nil && trGateway.Enabled(), authorization, requestLogID)
	}
	defer invocation.join()
	defer invocation.abort(io.ErrClosedPipe)
	pr, selectedRoute := invocation.reader, invocation.selectedRoute
	result, err := adapter.CollectAnthropicText(pr)
	_ = pr.Close()
	if gone := refundIfGone(ctx, trGateway, authorization, requestStarted, req.Metadata); gone != nil {
		writeUpstreamError(conn, "responses", gone, authorization)
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.responses_collect_failed model=%q err=%v\n", req.Model, errorClass(err))
		// Surface the real upstream status+message instead of an opaque 502.
		status, _ := upstreamErrorResponse(err)
		if trGateway != nil && trGateway.Enabled() {
			refundHold(ctx, trGateway, authorization, status, failureReason(err), time.Since(requestStarted).Seconds(), req.Metadata)
		}
		writeUpstreamError(conn, "responses", err, authorization)
		return
	}
	if len(result.ToolCalls) == 0 {
		if normalized, err := adapter.NormalizeResponsesStructuredOutput(result.Text, responseTextConfig(req)); err != nil {
			var aerr *adapter.AdapterError
			if asAdapterErr(err, &aerr) {
				if _, _, sealed := trustedrouter.SealedItem(ctx); sealed {
					fmt.Fprintf(os.Stderr, "enclave.responses_structured_output_failed sealed=true\n")
				} else {
					fmt.Fprintf(os.Stderr, "enclave.responses_structured_output_failed model=%q context=%q\n", req.Model, aerr.Context)
				}
				if trGateway != nil && trGateway.Enabled() {
					refundHold(ctx, trGateway, authorization, aerr.Status, "provider_structured_output_error", time.Since(requestStarted).Seconds(), req.Metadata)
				}
				writeAdapterOpenAIError(conn, aerr)
				return
			}
			if trGateway != nil && trGateway.Enabled() {
				refundHold(ctx, trGateway, authorization, 502, "provider_structured_output_error", time.Since(requestStarted).Seconds(), req.Metadata)
			}
			writeSpentProviderError(conn, 502, "provider structured output error")
			return
		} else {
			result.Text = normalized
		}
	}
	outputForUsage := adapter.ResponsesOutputForUsage(result)
	inputTokens, outputTokens, usageEstimated := tokensForSettlement(
		result,
		trustedrouter.EstimateInputTokens(req),
		trustedrouter.EstimateOutputTokens(outputForUsage),
		selectedRoute.Model(req.Model, authorization),
		req, authorization, selectedRoute.Endpoint("", authorization),
	)
	selectedModel := selectedRoute.Model(req.Model, authorization)
	selectedEndpoint := selectedRoute.Endpoint("", authorization)
	if selectedModel != "" {
		req.Model = selectedModel
	}
	responseModel := publicResponseModel(requestedModel, req.Model, authorization)
	if polyphemusReceiptFromContext(ctx) != nil {
		responseModel = polyphemusModel
	}
	if req.Response != nil && (len(result.Citations) > 0 || len(result.SearchResults) > 0) {
		req.Response.OutputAnnotations = responsesAnnotationsFromProviderProvenance(result)
	}
	if stamp := polyphemusToolCallStamp(ctx); stamp != nil {
		for i := range result.ToolCalls {
			call := &result.ToolCalls[i]
			if call.CallID == "" {
				call.CallID = call.ID
			}
			call.CallID = stamp(call.CallID)
		}
	}
	var body bytes.Buffer
	if err := adapter.WriteResponsesResponse(&body, requestID, responseModel, result.Text, result.ToolCalls, result.FinishReason, inputTokens, outputTokens, result.Usage, time.Now().Unix(), responseTextConfig(req), req.Response); err != nil {
		// Nothing is delivered and nothing has been settled: close the hold.
		refundHold(ctx, trGateway, authorization, 500, "response_encoding_error", time.Since(requestStarted).Seconds(), req.Metadata)
		writeSpentError(conn, 500, "responses encoding error")
		return
	}
	usage := trustedrouter.Usage{
		RequestID:         requestID,
		InputTokens:       inputTokens,
		OutputTokens:      outputTokens,
		ElapsedSeconds:    maxDurationSeconds(time.Since(requestStarted), 0.001),
		FirstTokenSeconds: 0,
		UsageEstimated:    usageEstimated,
		FinishReason:      result.FinishReason,
		Streamed:          false,
		RouteType:         "responses",
		SelectedModel:     selectedModel,
		SelectedEndpoint:  selectedEndpoint,
		RouteFallbacks:    selectedRoute.RoutedAround(),
		RouteFailures:     selectedRoute.Failures(),
		User:              req.User,
		SessionID:         req.SessionID,
		Trace:             req.Trace,
		Metadata:          req.Metadata,
		ServiceTier:       requestedServiceTierForSettlement(req),
	}
	applyUsageAttribution(&usage, req)
	applyCacheUsage(&usage, result)
	settlement, err := settleForUsageResponse(ctx, trGateway, authorization, secretCache, usage, req, originalInput, outputForUsage, requestLogID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.responses_settle_failed model=%q err=%v\n", req.Model, settleFailureText(ctx, authorization, err))
		writeSpentError(conn, 502, "settlement failed")
		return
	}
	annotatedBody, err := annotateSettledResponseMetadata(body.Bytes(), authorization, settlement, selectedRoute, invokeOptions, result, req.OpenRouterMetadata, cacheRequestFor(ctx, anthropicReq), usage)
	if err == nil {
		annotatedBody, err = annotatePolyphemusResponse(ctx, annotatedBody)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.responses_metadata_failed model=%q err=%v\n", req.Model, err)
		writeSpentError(conn, 500, "responses encoding error")
		return
	}
	generationID := ""
	if settlement != nil {
		generationID = settlement.GenerationID
	}
	writeJSONResponseWithReceipt(ctx, conn, annotatedBody, req, "responses", requestID, generationID, requestedModel, selectedRoute, authorization)
}

func serveChatNonStreaming(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	invokeOptions []llm.InvokeOptions,
	trGateway *trustedrouter.Client,
	authorization *trustedrouter.Authorization,
	secretCache *byokcache.Cache,
	requestStarted time.Time,
	originalInput any,
	requestLogID string,
	requestedModel string,
) {
	if req.InferenceReceipt.Requested && inferenceReceiptsEnabled() {
		ctx = llm.WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
	}
	requestID := newRequestID()
	invocation := providerInvocationFromContext(ctx)
	if invocation == nil {
		invocation = startProviderInvocation(ctx, br, req, anthropicReq, invokeOptions, trGateway != nil && trGateway.Enabled(), authorization, requestLogID)
	}
	defer invocation.join()
	defer invocation.abort(io.ErrClosedPipe)
	pr, selectedRoute := invocation.reader, invocation.selectedRoute
	result, err := adapter.CollectAnthropicText(pr)
	_ = pr.Close()
	if gone := refundIfGone(ctx, trGateway, authorization, requestStarted, req.Metadata); gone != nil {
		writeUpstreamError(conn, "chat.completions", gone, authorization)
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.chat_collect_failed model=%q err=%v\n", req.Model, errorClass(err))
		// Surface the real upstream status+message (e.g. a 400 "max_tokens is too
		// large for this model") instead of an opaque 502, matching the streaming
		// path. upstreamErrorResponse falls back to 502 if it can't classify.
		status, _ := upstreamErrorResponse(err)
		if trGateway != nil && trGateway.Enabled() {
			refundHold(ctx, trGateway, authorization, status, failureReason(err), time.Since(requestStarted).Seconds(), req.Metadata)
		}
		writeUpstreamError(conn, "chat.completions", err, authorization)
		return
	}
	inputTokens, outputTokens, usageEstimated := tokensForSettlement(
		result,
		trustedrouter.EstimateInputTokens(req),
		trustedrouter.EstimateOutputTokens(result.Text),
		selectedRoute.Model(req.Model, authorization),
		req, authorization, selectedRoute.Endpoint("", authorization),
	)
	selectedModel := selectedRoute.Model(req.Model, authorization)
	selectedEndpoint := selectedRoute.Endpoint("", authorization)
	if selectedModel != "" {
		req.Model = selectedModel
	}
	responseModel := publicResponseModel(requestedModel, req.Model, authorization)
	searchResults, decision := result.SearchResults, result.Decision
	if hidesUpstreamIdentity(authorization) {
		// A search result's source is the provider's label, and only one
		// provider sends a routing decision.
		searchResults, decision = adapter.WithoutProviderSource(searchResults), nil
	}
	var body bytes.Buffer
	if err := adapter.WriteChatCompletionResponseWithProviderMetadata(
		&body, requestID, responseModel, result.Text, adapter.VisibleThinking(req, result.Thinking),
		result.ToolCalls, inputTokens, outputTokens, result.Usage, time.Now().Unix(),
		result.FinishReason, result.Citations, searchResults, decision,
	); err != nil {
		// Nothing is delivered and nothing has been settled: close the hold.
		refundHold(ctx, trGateway, authorization, 500, "response_encoding_error", time.Since(requestStarted).Seconds(), req.Metadata)
		writeSpentError(conn, 500, "chat completion encoding error")
		return
	}
	usage := trustedrouter.Usage{
		RequestID:         requestID,
		InputTokens:       inputTokens,
		OutputTokens:      outputTokens,
		ElapsedSeconds:    maxDurationSeconds(time.Since(requestStarted), 0.001),
		FirstTokenSeconds: 0,
		UsageEstimated:    usageEstimated,
		FinishReason:      result.FinishReason,
		Streamed:          false,
		RouteType:         "chat.completions",
		SelectedModel:     selectedModel,
		SelectedEndpoint:  selectedEndpoint,
		RouteFallbacks:    selectedRoute.RoutedAround(),
		RouteFailures:     selectedRoute.Failures(),
		User:              req.User,
		SessionID:         req.SessionID,
		Trace:             req.Trace,
		Metadata:          req.Metadata,
		ServiceTier:       requestedServiceTierForSettlement(req),
	}
	applyUsageAttribution(&usage, req)
	applyCacheUsage(&usage, result)
	settlement, err := settleForUsageResponse(ctx, trGateway, authorization, secretCache, usage, req, originalInput, result.Text, requestLogID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.chat_settle_failed model=%q err=%v\n", req.Model, settleFailureText(ctx, authorization, err))
		writeSpentError(conn, 502, "settlement failed")
		return
	}
	annotatedBody, err := annotateSettledResponseMetadata(body.Bytes(), authorization, settlement, selectedRoute, invokeOptions, result, req.OpenRouterMetadata, cacheRequestFor(ctx, anthropicReq), usage)
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.chat_metadata_failed model=%q err=%v\n", req.Model, err)
		writeSpentError(conn, 500, "chat completion encoding error")
		return
	}
	generationID := ""
	if settlement != nil {
		generationID = settlement.GenerationID
	}
	writeJSONResponseWithReceipt(ctx, conn, annotatedBody, req, "chat.completions", requestID, generationID, requestedModel, selectedRoute, authorization)
}

func responsesAnnotationsFromProviderProvenance(result adapter.StreamResult) []map[string]any {
	chatAnnotations := adapter.ChatCitationAnnotations(result.Text, result.Citations, result.SearchResults)
	out := make([]map[string]any, 0, len(chatAnnotations))
	for _, annotation := range chatAnnotations {
		citation, _ := annotation["url_citation"].(map[string]any)
		if citation == nil {
			continue
		}
		item := map[string]any{"type": "url_citation"}
		for _, key := range []string{"url", "title", "start_index", "end_index"} {
			if value, ok := citation[key]; ok {
				item[key] = value
			}
		}
		out = append(out, item)
	}
	return out
}

func serveStreaming(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	invokeOptions []llm.InvokeOptions,
	trGateway *trustedrouter.Client,
	authorization *trustedrouter.Authorization,
	secretCache *byokcache.Cache,
	requestStarted time.Time,
	originalInput any,
	routeType string,
	requestLogID string,
	requestedModel string,
) {
	stageDConfig := stageDConfigFromEnv()
	stageDEligible := stageDStreamEligible(stageDConfig, authorization, req, routeType)
	receiptState, receiptEnabled := receiptState(req)
	if receiptEnabled {
		ctx = llm.WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
	}
	requestID := newRequestID()
	if routeType == "responses" {
		requestID = newResponseID()
	}
	invocation := providerInvocationFromContext(ctx)
	if invocation == nil {
		invocation = startProviderInvocation(ctx, br, req, anthropicReq, invokeOptions, trGateway != nil && trGateway.Enabled(), authorization, requestLogID)
	}
	cancelProvider := invocation.cancel
	defer invocation.join()
	defer invocation.abort(io.ErrClosedPipe)
	pr := invocation.reader
	selectedRoute := invocation.selectedRoute
	providerDone := invocation.done
	// Acceptance releases the head without waiting for a reasoning token.
	// Legacy providers without an open signal select on their first write.
	select {
	case <-selectedRoute.Ready():
	case <-providerDone:
	}
	refundSelectedStream := func(status int, reason string) *trustedrouter.SettleResult {
		if authorization.PeanutDelivery() {
			// There is no hold on the permit. The payment join below owns
			// cleanup, including a hold committed after a disconnect.
			return nil
		}
		refundAuthorization := authorization
		if authorization != nil {
			selected := *authorization
			selected.Model = selectedRoute.Model(req.Model, authorization)
			selected.EndpointID = selectedRoute.Endpoint("", authorization)
			refundAuthorization = &selected
		}
		return refundFailedStream(ctx, trGateway, refundAuthorization, requestLogID, status, reason, time.Since(requestStarted).Seconds(), req.Metadata)
	}
	failBeforeHead := func(err error) {
		cancelProvider()
		_ = pr.Close()
		status, _ := upstreamErrorResponse(err)
		refundSelectedStream(status, failureReason(err))
		writeUpstreamError(conn, routeType, err, authorization)
	}
	if err := selectedRoute.Failure(); err != nil {
		failBeforeHead(err)
		return
	}
	streamModel := selectedRoute.Model(req.Model, authorization)
	if streamModel != "" {
		req.Model = streamModel
	}
	var stageDController *stageDController
	if stageDEligible && selectedRoute.HasSelection() {
		selectedEndpoint := selectedRoute.Endpoint("", authorization)
		if selectedEndpoint == "" || trGateway == nil {
			cancelProvider()
			err := fmt.Errorf("stage_d: selected endpoint or gateway unavailable")
			_ = pr.CloseWithError(err)
			fmt.Fprintf(os.Stderr, "enclave.stage_d_preheader_refused request_log_id=%q auth_id=%q err=%q\n", requestLogID, authorizationID(authorization), errorClass(err))
			refundSelectedStream(503, "heartbeat_unavailable")
			writeOpenAIError(conn, 503, "usage heartbeat unavailable", "server_error", "heartbeat_unavailable", "")
			return
		}
		stageDController = newStageDController(
			ctx, trGateway, authorization, cancelProvider, func(err error) { _ = pr.CloseWithError(err) }, stageDConfig, requestStarted,
			selectedEndpoint, trustedrouter.EstimateInputTokens(req),
		)
		if err := stageDController.preHeader(); err != nil {
			cancelProvider()
			_ = pr.CloseWithError(err)
			fmt.Fprintf(os.Stderr, "enclave.stage_d_preheader_refused request_log_id=%q auth_id=%q err=%q\n", requestLogID, authorizationID(authorization), errorClass(err))
			refundSelectedStream(503, "heartbeat_unavailable")
			writeOpenAIError(conn, 503, "usage heartbeat unavailable", "server_error", "heartbeat_unavailable", "")
			return
		}
		defer stageDController.stopCadence()
	}
	responseModel := publicResponseModel(requestedModel, req.Model, authorization)
	if polyphemusReceiptFromContext(ctx) != nil {
		responseModel = polyphemusModel
	}
	var routerMetadata map[string]any
	if req.OpenRouterMetadata {
		routerMetadata = openRouterRoutingMetadata(authorization, selectedRoute)
		if routeType == "responses" {
			if req.Response == nil {
				req.Response = &types.ResponseRequestMeta{}
			}
			req.Response.OpenRouterMetadata = routerMetadata
		}
	}
	providerErr, headErr := selectedRoute.WriteStreamHead(conn)
	if providerErr != nil {
		failBeforeHead(providerErr)
		return
	}
	if headErr != nil {
		cancelProvider()
		_ = pr.Close()
		if stageDController != nil {
			stageDController.stopCadence()
		}
		refundSelectedStream(499, "client_write_failed")
		return
	}

	joinPayment := authorization.StartPeanutPayment()
	if joinPayment != nil {
		defer func() {
			refundUnclosedHold(context.WithoutCancel(ctx), trGateway, joinPayment(), routeType, requestStarted, req.Metadata)
		}()
	}

	chunkW := newChunkedWriter(conn)
	defer closeStream(chunkW)
	keepaliveW, stopKeepalive := startSSEKeepalive(ctx, chunkW, sseKeepaliveEvery, func(err error) {
		chunkW.Abort()
		cancelProvider()
		_ = pr.CloseWithError(err)
	})
	defer stopKeepalive()
	statsW := newStreamStatsWriter(keepaliveW)
	streamW := io.Writer(statsW)
	var hashW *receiptHashWriter
	if receiptEnabled {
		domain := "sse-data-v1"
		if routeType == "responses" {
			domain = "sse-events-v1"
		}
		hashW = newReceiptHashWriter(statsW, domain)
		streamW = hashW
	}
	var batchW sseBatchWriteCloser
	if routeType == "chat.completions" && joinPayment == nil {
		batchW = newSSEBatchWriter(streamW)
		streamW = batchW
	}
	var finishHook adapter.StreamFinishHook
	if receiptEnabled {
		finishHook = func(created int64) error {
			if batchW != nil {
				if err := batchW.Flush(); err != nil {
					return err
				}
			}
			digest, eventCount := hashW.Seal()
			if !hashW.Valid() {
				return nil
			}
			domain := "sse-data-v1"
			if routeType == "responses" {
				domain = "sse-events-v1"
			}
			return writeStreamingReceiptEvent(
				ctx, statsW, receiptState, req, routeType, requestID, responseModel, requestedModel,
				selectedRoute, authorization, digest, domain, eventCount, created,
			)
		}
	}

	var result adapter.StreamResult
	var err error
	settledBeforeTerminal := false
	deliveredOutput := false
	settlementContext := ctx
	chargeAuth := authorization
	var paidPeanut *trustedrouter.SettleResult
	var answeredSeconds, answeredFirstTokenSeconds float64 // for an async settle that says them
	settleStream := func(settleCtx context.Context, result adapter.StreamResult) (*trustedrouter.SettleResult, trustedrouter.Usage, error) {
		inputTokens, outputTokens, usageEstimated := tokensForSettlement(
			result, trustedrouter.EstimateInputTokens(req),
			trustedrouter.EstimateOutputTokens(adapter.ResponsesOutputForUsage(result)),
			selectedRoute.Model(req.Model, authorization),
			req, authorization, selectedRoute.Endpoint("", authorization),
		)
		usage := trustedrouter.Usage{
			RequestID: requestID, InputTokens: inputTokens, OutputTokens: outputTokens,
			ElapsedSeconds:    maxDurationSeconds(time.Since(requestStarted), 0.001),
			FirstTokenSeconds: statsW.FirstWriteSeconds(requestStarted),
			AnsweredSeconds:   answeredSeconds, AnsweredFirstTokenSeconds: answeredFirstTokenSeconds,
			UsageEstimated: usageEstimated, FinishReason: result.FinishReason,
			Streamed: true, RouteType: routeType,
			SelectedModel:    selectedRoute.Model(req.Model, authorization),
			SelectedEndpoint: selectedRoute.Endpoint("", authorization),
			RouteFallbacks:   selectedRoute.RoutedAround(),
			RouteFailures:    selectedRoute.Failures(),
			User:             req.User, SessionID: req.SessionID, Trace: req.Trace, Metadata: req.Metadata,
			ServiceTier: requestedServiceTierForSettlement(req),
		}
		applyUsageAttribution(&usage, req)
		applyCacheUsage(&usage, result)
		if joinPayment != nil {
			chargeAuth = joinPayment()
			if !chargeAuth.CoversPeanutUsage(usage) {
				chargeAuth = nil
				fmt.Fprintln(os.Stderr, "enclave.peanut_payment outcome=absorbed")
				return &trustedrouter.SettleResult{CostMicrodollarsKnown: true}, usage, nil
			}
		}
		settlement, settleErr := settleAndBroadcast(settleCtx, trGateway, chargeAuth, secretCache, usage, req, originalInput, adapter.ResponsesOutputForUsage(result))
		if settleErr != nil {
			fmt.Fprintf(os.Stderr, "enclave.stream_settle_failed request_log_id=%q request_id=%q model=%q route_type=%q err=%v\n", requestLogID, requestID, req.Model, routeType, settleFailureText(ctx, chargeAuth, settleErr))
			var reportedCost *int
			if settledBeforeTerminal {
				reportedCost = costForRetry(reportedSettlement(settlement, chargeAuth, usage, settleErr))
			}
			settlementRetries.Enqueue(settlementRetryJob{
				cause:     settleErr,
				trGateway: trGateway, authorization: chargeAuth, usage: usage,
				reportedCost: reportedCost,
				requestLogID: requestLogID, clientContext: trustedrouter.ClientContextFromContext(ctx),
			})
			return nil, usage, settleErr
		}
		if joinPayment != nil && chargeAuth != nil {
			paidPeanut = settlement
		}
		return settlement, usage, nil
	}
	var stageDControl *adapter.StreamControl
	var terminalSettlement *trustedrouter.SettleResult
	var terminalBillingUsage trustedrouter.Usage
	if stageDController != nil {
		stageDControl = &adapter.StreamControl{
			BeforeSlice: stageDController.beforeSlice,
			AfterSlice: func(delta adapter.StreamDelta) error {
				// Stage D meters client-visible bytes. Chat batching can retain an
				// encoded slice after Write returns, so make it visible before
				// advancing the canonical meter or allowing another slice.
				if batchW != nil {
					if err := batchW.Flush(); err != nil {
						return err
					}
				}
				return stageDController.afterSlice(delta)
			},
			ObserveUsage: stageDController.observeUsage,
			Termination:  stageDController.termination,
			BeforeTerminal: func(terminal adapter.StreamTerminal) error {
				// An ambiguous settle may already have charged or queued a retry.
				// Never refund after attempting settlement, even if Emit fails.
				settledBeforeTerminal = true
				stageDController.stopCadence()
				usage := stageDController.terminalUsage(
					terminal, requestID, routeType,
					selectedRoute.Model(req.Model, authorization), req,
					statsW.FirstWriteSeconds(requestStarted),
				)
				usage.AnsweredSeconds, usage.AnsweredFirstTokenSeconds = answeredSeconds, answeredFirstTokenSeconds
				settleCtx, settleCancel := context.WithTimeout(settlementContext, stageDConfig.settleBeforeTerminal)
				settlement, settleErr := settleAndBroadcast(
					settleCtx, trGateway, authorization, secretCache, usage, req,
					originalInput, adapter.ResponsesOutputForUsage(terminal.Result),
				)
				settleCancel()
				if stageDDispositionLost(settlement) {
					logStageDSettleLost(authorization, settlement, "settle")
				}
				if stageDController.heartbeatLostReason == trustedrouter.HeartbeatAlreadyTerminal {
					logStageDSettleLost(authorization, settlement, "heartbeat_already_terminal")
				}
				if settleErr != nil {
					if stageDTimeout(settleErr) {
						// Whatever it finds, the settle goes to its retry below.
						panicguard.Step("disposition_lookup", requestLogID, func() {
							lookupCtx, lookupCancel := context.WithTimeout(settlementContext, stageDConfig.settleBeforeTerminal)
							defer lookupCancel()
							disposition, lookupErr := trGateway.Disposition(lookupCtx, authorization)
							if lookupErr == nil && disposition != nil && disposition.Disposition == trustedrouter.DispositionReapedSnapshot {
								settlement = &trustedrouter.SettleResult{Disposition: disposition.Disposition}
								logStageDSettleLost(authorization, settlement, "disposition_lookup")
							}
						})
					}
					fmt.Fprintf(os.Stderr, "enclave.stream_settle_failed request_log_id=%q request_id=%q model=%q route_type=%q err=%v\n", requestLogID, requestID, req.Model, routeType, settleFailureText(ctx, authorization, settleErr))
					settlementRetries.Enqueue(settlementRetryJob{
						cause:     settleErr,
						trGateway: trGateway, authorization: authorization, usage: usage,
						reportedCost: costForRetry(reportedSettlement(settlement, authorization, usage, settleErr)),
						requestLogID: requestLogID, clientContext: trustedrouter.ClientContextFromContext(ctx),
					})
				}
				settlement = reportedSettlement(settlement, authorization, usage, settleErr)
				terminalSettlement = settlement
				terminalBillingUsage = usage
				if routeType == "responses" {
					annotateStreamUsageCost(terminal.UsageFields, settlement)
					annotateEstimatedTokenUsage(terminal.UsageFields, usage)
					if terminal.TRFinishReason != "" {
						annotateCutUsage(terminal.UsageFields, settlement, usage)
					}
				} else {
					annotateChatTerminalUsage(terminal, settlement, usage)
				}
				return terminal.Emit()
			},
		}
	}
	if stageDControl == nil && (routeType == "responses" || chatIncludeUsage(req)) && trGateway != nil && trGateway.Enabled() {
		stageDControl = &adapter.StreamControl{BeforeTerminal: func(terminal adapter.StreamTerminal) error {
			// Only the final usage waits for settlement; answer/thinking deltas
			// have already streamed. A failed write must not refund a settled call.
			if batchW != nil {
				if err := batchW.Flush(); err != nil {
					return err
				}
			}
			settledBeforeTerminal = true
			settleCtx, cancel := context.WithTimeout(ctx, stageDConfig.settleBeforeTerminal)
			defer cancel()
			settlement, usage, settleErr := settleStream(settleCtx, terminal.Result)
			settlement = reportedSettlement(settlement, chargeAuth, usage, settleErr)
			if routeType == "responses" {
				annotateStreamUsageCost(terminal.UsageFields, settlement)
				annotateEstimatedTokenUsage(terminal.UsageFields, usage)
			} else {
				annotateChatTerminalUsage(terminal, settlement, usage)
				if joinPayment != nil && chargeAuth == nil && terminal.UsageFields != nil {
					// No settlement or retry can follow this waiver.
					terminal.UsageFields["cost_status"] = "final"
				}
			}
			return terminal.Emit()
		}}
	}
	if trGateway.AsyncSettlementNegotiated(authorization) {
		var metadataCreated int64
		var settleStageD func() (*trustedrouter.SettleResult, error)
		// An async settle comes after the terminal event and the provider's end. It
		// says the times that the settle without a ticket takes: before the event
		// that waits for it, and after all before that has gone out.
		timeAnswer := func() {
			if answeredSeconds == 0 {
				answeredSeconds = maxDurationSeconds(time.Since(requestStarted), 0.001)
				answeredFirstTokenSeconds = statsW.FirstWriteSeconds(requestStarted)
			}
		}
		if stageDController != nil {
			// Retain Stage D metering, cap enforcement, winner reconciliation,
			// and retry ownership. Move only its terminal settlement after Emit.
			before := stageDControl.BeforeTerminal
			var saved adapter.StreamTerminal
			stageDControl.BeforeTerminal = func(terminal adapter.StreamTerminal) error {
				stageDController.stopCadence()
				timeAnswer()
				metadataCreated = terminal.Created
				saved = terminal
				return terminal.Emit()
			}
			settleStageD = func() (*trustedrouter.SettleResult, error) {
				saved.Emit = func() error { return nil }
				err := before(saved)
				return terminalSettlement, err
			}
		} else {
			stageDControl = &adapter.StreamControl{BeforeTerminal: func(terminal adapter.StreamTerminal) error {
				metadataCreated = terminal.Created
				if bool(authorization.SettlementActivity) && chatIncludeUsage(req) {
					if batchW != nil {
						if err := batchW.Flush(); err != nil {
							return err
						}
					}
					timeAnswer()
				}
				return terminal.Emit()
			}}
		}
		stageDControl.AfterTerminal = func(final adapter.StreamResult) (map[string]any, error) {
			// Deliver the terminal provider frame before waiting for provider cleanup or
			// durable acceptance. Cleanup is bounded, never a settlement precondition.
			// Keep #471's single deferred join and immediate abort.
			if batchW != nil {
				if err := batchW.Flush(); err != nil {
					return nil, err
				}
			}
			// A chat stream that shows no usage is settled last of all without a
			// ticket, so that time has its [DONE] too, which here is still to come.
			timeAnswer()
			deliveredOutput = true
			settledBeforeTerminal = true
			settlementContext = context.WithoutCancel(ctx)
			invocation.abort(io.EOF)
			select {
			case <-providerDone:
			case <-ctx.Done():
				// Delivery owns settlement even when the client disconnects.
			case <-time.After(5 * time.Second):
				fmt.Fprintln(os.Stderr, "enclave.async_settle event=cleanup_timeout")
			}
			settleCtx, cancel := context.WithTimeout(settlementContext, stageDConfig.settleBeforeTerminal)
			defer cancel()
			var settlement *trustedrouter.SettleResult
			var usage trustedrouter.Usage
			if settleStageD != nil {
				var err error
				settlement, err = settleStageD()
				usage = terminalBillingUsage
				if err != nil {
					return nil, err
				}
			} else {
				var err error
				settlement, usage, err = settleStream(settleCtx, final)
				// Recovery is already queued on error. Still report an explicit
				// cost status instead of silently omitting billing metadata.
				settlement = reportedSettlement(settlement, authorization, usage, err)
			}
			metadata := map[string]any{}
			if routeType == "responses" || chatIncludeUsage(req) {
				fields := map[string]any{}
				if routeType == "responses" {
					annotateStreamUsageCost(fields, settlement)
				} else {
					annotateChatTerminalUsage(adapter.StreamTerminal{UsageFields: fields}, settlement, usage)
				}
				metadata["usage"] = fields
			}
			if settlement != nil && settlement.TrustedRouterSettlement != nil {
				metadata["trusted_router_settlement"] = settlement.TrustedRouterSettlement
			}
			if len(metadata) == 0 {
				return nil, nil
			}
			if routeType == "responses" {
				metadata["type"] = "trusted_router.settlement"
			} else {
				metadata["id"], metadata["object"], metadata["model"], metadata["choices"], metadata["created"] = requestID, "chat.completion.chunk", responseModel, []any{}, metadataCreated
			}
			return metadata, nil
		}
	}

	if routeType == "responses" && polyphemusReceiptFromContext(ctx) != nil {
		if stageDControl == nil {
			stageDControl = &adapter.StreamControl{BeforeTerminal: func(terminal adapter.StreamTerminal) error {
				settledBeforeTerminal = true
				settleCtx, cancel := context.WithTimeout(ctx, stageDConfig.settleBeforeTerminal)
				defer cancel()
				settlement, usage, settleErr := settleStream(settleCtx, terminal.Result)
				annotateUsageCost(terminal.UsageFields, reportedSettlement(settlement, authorization, usage, settleErr))
				annotateEstimatedTokenUsage(terminal.UsageFields, usage)
				annotatePolyphemusUsage(ctx, terminal.UsageFields)
				return terminal.Emit()
			}}
		} else {
			withPolyphemusUsage(ctx, stageDControl)
		}
		stageDControl.ToolCallID = polyphemusToolCallStamp(ctx)
	}
	if routeType == "chat.completions" {
		stageDControl = withChatRoutingMetadata(stageDControl, authorization, selectedRoute, invokeOptions)
	}
	stageDControl = withInferenceLocation(stageDControl, authorization, selectedRoute)
	stageDControl = adapter.WithReasoningVisibility(stageDControl, req.ExcludeReasoning)
	exposeResponsesUsage := stageDControl != nil
	// No liveness comment may follow the terminal event, including [DONE].
	if stageDControl == nil {
		stageDControl = &adapter.StreamControl{}
	}
	// The provider's word for the ordinary tier tells which provider served.
	stageDControl.HideUpstreamIdentity = hidesUpstreamIdentity(authorization)
	beforeTerminal := stageDControl.BeforeTerminal
	stageDControl.BeforeTerminal = func(terminal adapter.StreamTerminal) error {
		stopKeepalive()
		// The answer is billed soon, and a client that left while the model
		// thought in silence has got nothing of it.
		if gone := answerWatchFrom(ctx).err(); gone != nil {
			return gone
		}
		if tookLong(ctx) {
			if err := keepaliveW.ping(); err != nil {
				return err
			}
		}
		if routeType != "chat.completions" || chatIncludeUsage(req) {
			annotateTerminalCache(terminal, authorization, cacheRequestFor(ctx, anthropicReq), routeType)
		}
		if beforeTerminal != nil {
			return beforeTerminal(terminal)
		}
		return terminal.Emit()
	}
	if routeType == "responses" {
		if exposeResponsesUsage {
			stageDControl.ExposeResponsesUsage = true
		}
		result, err = adapter.TransformResponsesStreamControlled(pr, streamW, requestID, responseModel, trustedrouter.EstimateInputTokens(req), responseTextConfig(req), req.Response, finishHook, stageDControl)
	} else {
		result, err = adapter.TransformStreamCaptureControlled(pr, streamW, requestID, responseModel, chatIncludeUsage(req), routerMetadata, finishHook, stageDControl)
	}
	if stageDController != nil {
		_ = pr.Close()
		stageDController.stopCadence()
	}
	stopKeepalive()
	if batchW != nil {
		if closeErr := batchW.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		if deliveredOutput {
			return
		}
		// A failed write to the client (it stopped reading past the write
		// deadline, or the connection broke) also aborts the provider stream, so
		// the provider attempt logs a closed pipe. Name the side that failed.
		failedSide, failedClass := "provider", errorClass(err)
		clientErr := statsW.ClientWriteErr()
		if clientErr == nil {
			clientErr = keepaliveW.ClientWriteErr()
		}
		if clientErr != nil {
			failedSide, failedClass = "client", errorClass(clientErr)
		}
		fmt.Fprintf(os.Stderr, "enclave.transform_stream_failed request_log_id=%q model=%q side=%s err=%v bytes_to_client=%d\n", requestLogID, req.Model, failedSide, failedClass, statsW.BytesWritten())
		if trGateway != nil && trGateway.Enabled() && !settledBeforeTerminal {
			terminalSettlement = refundSelectedStream(streamRefundCause(err, clientErr))
		}
		if !trGateway.AsyncSettlementNegotiated(authorization) {
			terminalSettlement = nil
		}
		if writeErr := writeStreamingProviderErrorAs(statsW, routeType, requestID, responseModel, err, streamErrorVisibility(authorization), terminalSettlement); writeErr == nil {
			// An explicit terminal SSE failure is a complete HTTP message,
			// not a truncated successful stream. Preserve chunk framing only
			// when the error and terminal event were both delivered.
			_ = chunkW.Complete()
		}
		return
	}
	if stageDController == nil && !settledBeforeTerminal {
		_, _, _ = settleStream(ctx, result)
	}
	if err := chunkW.Complete(); err == nil && paidPeanut != nil {
		trGateway.ConfirmPeanutRepeat(ctx, chargeAuth, paidPeanut)
	}
}

// dropToolResultImages takes the pictures out of the tool results of a request
// that has pictures nowhere else, and reports whether it did. A picture that the
// user sent is the question itself, so a request with one is left as it is.
func dropToolResultImages(req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest) bool {
	chat, native := slices.Clone(req.Messages), slices.Clone(body.Messages)
	dropped := false
	for i := range chat {
		var found bool
		chat[i].Content, found = types.WithoutToolResultImages(chat[i].Role, chat[i].Content)
		dropped = dropped || found
	}
	if !dropped || len(types.RequestInputModalities(&types.OpenAIChatRequest{Messages: chat, NativeContent: true})) > 0 {
		return false
	}
	for i := range native {
		native[i].Content, _ = types.WithoutToolResultImages(native[i].Role, native[i].Content)
	}
	req.Messages, body.Messages = chat, native
	return true
}

// mayBeWithoutImages reports whether a request that the router refused so can be
// asked for once more without its pictures: the router has no route of the model
// that takes them, and holds nothing. A sealed item can have been here before. Its
// key then has the hold of a request without them, and the router, which may look
// for the key before it looks for routes, says that this is another request. The
// item's nonce gives it that hold back, and nobody else.
func mayBeWithoutImages(err error, sealed bool) bool {
	var refused *trustedrouter.ControlPlaneError
	if !errors.As(err, &refused) {
		return false
	}
	return refused.StatusCode == http.StatusBadRequest && refused.Type == "model_not_supported" ||
		sealed && refused.StatusCode == http.StatusConflict && refused.Type == "conflict"
}

func serveMessages(
	ctx context.Context,
	conn io.Writer,
	br llm.Client,
	body []byte,
	trGateway *trustedrouter.Client,
	byokSecrets *byokcache.Cache,
	bearer string,
	idempotencyKey string,
	requestLogID string,
	attribution requestAttributionHeaders,
) {
	var native adapter.AnthropicNativeRequest
	if err := json.Unmarshal(body, &native); err != nil {
		if message, ok := tagValidationMessage(err); ok {
			writeAnthropicError(conn, 400, message)
			return
		}
		writeAnthropicError(conn, 400, "invalid JSON")
		return
	}
	// Batch answers are single JSON values. Check the decoded flag too,
	// since the native decoder accepts case variants of field names.
	_, _, sealed := trustedrouter.SealedItem(ctx)
	if sealed && native.Stream {
		writeSealedRouteUnavailable(conn)
		return
	}
	rampartApplied := bool(native.Deidentify)
	if rampartApplied && trustedrouter.HasAuctionGrant(ctx) {
		writeAnthropicError(conn, 400, "No verified private path for this operation.")
		return
	}
	if rampartApplied {
		var privacyErr error
		body, br, privacyErr = prepareDeidentified(ctx, true, body, "messages", br)
		if privacyErr != nil {
			writeDeidentifyError(conn, "messages", privacyErr)
			return
		}
		native = adapter.AnthropicNativeRequest{}
		if json.Unmarshal(body, &native) != nil {
			writeDeidentifyError(conn, "messages", nil)
			return
		}
	}
	// Normalize once before the shim, authorization, estimates, and settlement
	// consume native messages, so every path sees the same bridged history.
	messages, err := adapter.RewriteSystemMessages(native.Messages)
	if err != nil {
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			writeAnthropicError(conn, aerr.Status, aerr.Message)
			return
		}
		writeAnthropicError(conn, 400, "invalid messages request")
		return
	}
	native.Messages = messages
	native.Model = types.CanonicalRouterModelID(native.Model)
	req := adapter.MessagesToChatShim(&native)
	if req == nil {
		// The shim returns nil only for messages the rewrite above refuses.
		// Answer rather than dereference if the two ever disagree.
		writeAnthropicError(conn, 400, "invalid messages request")
		return
	}
	req.RampartApplied = rampartApplied
	req.IdempotencyKey = idempotencyKey
	applyAttributionHeaders(req, attribution)
	req.Provider = trustedrouter.SealedItemRouting(ctx, req.Provider)
	ctx = trustedrouter.WithRequestPrivacy(ctx, req.Model, req.Models, req.Provider)
	if trustedrouter.ConfidentialOnly(ctx) && (trGateway == nil || !trGateway.Enabled()) {
		writeAnthropicError(conn, 503, "Private route authorization unavailable.")
		return
	}
	if err := validateOrObserveRequestMetadata(req, requestLogID); err != nil {
		writeAnthropicError(conn, 400, err.Error())
		return
	}
	// Orchestration primitives currently emit OpenAI/Responses envelopes. Do
	// not forward their public aliases to the control-plane route selector: it
	// must fail closed rather than silently reducing an orchestration request to
	// one model, and the resulting intentional 501 used to look like an internal
	// billing outage. Reject at the public endpoint before authorization so no
	// hold is created and the caller receives the native Messages error shape.
	if isOrchestrationModel(req.Model) || isGenericAdvisorPrimitive(req.Model) {
		if sealed {
			fmt.Fprintf(os.Stderr,
				"enclave.messages_orchestration_unsupported request_log_id=%q sealed=true\n",
				requestLogID,
			)
		} else {
			fmt.Fprintf(os.Stderr,
				"enclave.messages_orchestration_unsupported request_log_id=%q model=%q\n",
				requestLogID,
				req.Model,
			)
		}
		writeAnthropicError(conn, 501, "TrustedRouter orchestration models are not supported by the Anthropic Messages API; use /v1/chat/completions or /v1/responses")
		return
	}
	if err := adapter.RejectUnsupportedN(req); err != nil {
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			writeAnthropicError(conn, aerr.Status, aerr.Message)
			return
		}
		writeAnthropicError(conn, 400, "invalid request")
		return
	}
	anthropicReq, err := adapter.MessagesToAnthropic(&native)
	if err != nil {
		var aerr *adapter.AdapterError
		if asAdapterErr(err, &aerr) {
			writeAnthropicError(conn, aerr.Status, aerr.Message)
			return
		}
		writeAnthropicError(conn, 400, "invalid messages request")
		return
	}
	if err := reserveClaudeSearch(req, adapter.ClaudeSearches(anthropicReq.Tools)); err != nil {
		writeAnthropicError(conn, err.Status, err.Message)
		return
	}
	if retiredModelRequest(req) {
		writeAnthropicError(conn, 410, retiredModelMessage)
		return
	}

	requestStarted := time.Now()
	ctx, endWatch := limitAnswer(ctx, conn, native.Stream)
	defer endWatch()
	trEnabled := trGateway != nil && trGateway.Enabled()
	var authorization *trustedrouter.Authorization
	var invokeOptions []llm.InvokeOptions
	// An exit that neither settled nor refunded the hold is refunded on the way out.
	defer func() {
		refundUnclosedHold(ctx, trGateway, authorization, "messages", requestStarted, req.Metadata)
	}()
	if trEnabled {
		routeMemoryKey := providerRouteMemoryKey(ctx, bearer, "messages", req)
		routeDemand := providerRouteDemandFor(req)
		if providerCircuitFastFail(ctx, conn, routeMemoryKey, routeDemand, "messages", req.Model, requestLogID) {
			return
		}
		authorization, err = trGateway.AuthorizeWithRoute(ctx, bearer, req, "messages")
		if mayBeWithoutImages(err, sealed) && dropToolResultImages(req, anthropicReq) {
			// An agent that has once read a picture sends it with every later turn,
			// so go on without it.
			routeMemoryKey, routeDemand = providerRouteMemoryKey(ctx, bearer, "messages", req), providerRouteDemandFor(req)
			if providerCircuitFastFail(ctx, conn, routeMemoryKey, routeDemand, "messages", req.Model, requestLogID) {
				return
			}
			authorization, err = trGateway.AuthorizeWithRoute(ctx, bearer, req, "messages")
		}
		if err != nil {
			writeAnthropicGatewayAuthorizationError(conn, err)
			return
		}
		invokeOptions, err = invokeOptionsForAuthorization(ctx, byokSecrets, authorization)
		if err != nil {
			refundHold(ctx, trGateway, authorization, 502, "byok_secret_error", time.Since(requestStarted).Seconds(), req.Metadata)
			writeAnthropicError(conn, 502, "BYOK provider key unavailable")
			return
		}
		providerCircuits.RememberRoutes(routeMemoryKey, routeDemand, invokeOptions, providerCircuitTenant(authorization))
		if len(invokeOptions) > 0 && invokeOptions[0].Model != "" {
			req.Model = invokeOptions[0].Model
		} else {
			req.Model = authorization.Model
		}
	}

	messageID := newMessageID()
	if !native.Stream {
		invocation := startProviderInvocation(ctx, br, req, anthropicReq, invokeOptions, trEnabled, authorization, requestLogID)
		defer invocation.join()
		defer invocation.abort(io.ErrClosedPipe)
		pr, selectedRoute := invocation.reader, invocation.selectedRoute
		collect := adapter.CollectAnthropicText
		if req.AdditionalCostReservationMicrodollars > 0 {
			collect = adapter.CollectAnthropicMessage
		}
		result, err := collect(pr)
		_ = pr.Close()
		if gone := refundIfGone(ctx, trGateway, authorization, requestStarted, req.Metadata); gone != nil {
			writeUpstreamError(conn, "messages", gone, authorization)
			return
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "enclave.messages_collect_failed model=%q err=%v\n", req.Model, errorClass(err))
			status, _ := upstreamErrorResponse(err)
			if trEnabled {
				refundHold(ctx, trGateway, authorization, status, failureReason(err), time.Since(requestStarted).Seconds(), req.Metadata)
			}
			writeUpstreamError(conn, "messages", err, authorization)
			return
		}
		inputTokens, outputTokens, usageEstimated := tokensForSettlement(
			result,
			trustedrouter.EstimateInputTokens(req),
			trustedrouter.EstimateOutputTokens(result.Text),
			selectedRoute.Model(req.Model, authorization),
			req, authorization, selectedRoute.Endpoint("", authorization),
		)
		selectedModel := selectedRoute.Model(req.Model, authorization)
		selectedEndpoint := selectedRoute.Endpoint("", authorization)
		if selectedModel != "" {
			req.Model = selectedModel
		}
		responseModel := publicResponseModel(native.Model, req.Model, authorization)
		var envelope bytes.Buffer
		if err := adapter.WriteMessagesResponse(&envelope, messageID, responseModel, result, inputTokens, outputTokens); err != nil {
			// Nothing is delivered and nothing has been settled: close the hold.
			refundHold(ctx, trGateway, authorization, 500, "response_encoding_error", time.Since(requestStarted).Seconds(), req.Metadata)
			writeAnthropicError(conn, 500, "messages encoding error")
			return
		}
		usage := trustedrouter.Usage{
			RequestID:        messageID,
			InputTokens:      inputTokens,
			OutputTokens:     outputTokens,
			ElapsedSeconds:   maxDurationSeconds(time.Since(requestStarted), 0.001),
			UsageEstimated:   usageEstimated,
			FinishReason:     result.FinishReason,
			Streamed:         false,
			RouteType:        "messages",
			SelectedModel:    selectedModel,
			SelectedEndpoint: selectedEndpoint,
			RouteFallbacks:   selectedRoute.RoutedAround(),
			RouteFailures:    selectedRoute.Failures(),
			Metadata:         req.Metadata,
		}
		applyUsageAttribution(&usage, req)
		applyCacheUsage(&usage, result)
		applyClaudeSearch(&usage, req, result)
		settlement, err := settleForUsageResponse(ctx, trGateway, authorization, byokSecrets, usage, req, native.Messages, result.Text, requestLogID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "enclave.messages_settle_failed model=%q err=%v\n", req.Model, settleFailureText(ctx, authorization, err))
			writeAnthropicError(conn, 502, "settlement failed")
			return
		}
		settlement = namingTheRoute(settlement, authorization, selectedRoute)
		responseBody, err := annotateMessagesUsage(envelope.Bytes(), settlement, authorization, result.Usage, cacheRequestFor(ctx, anthropicReq), usage)
		if err != nil {
			writeAnthropicError(conn, 500, "messages encoding error")
			return
		}
		writeJSONResponse(conn, 200, responseBody)
		return
	}

	invocation := providerInvocationFromContext(ctx)
	if invocation == nil {
		invocation = startProviderInvocation(ctx, br, req, anthropicReq, invokeOptions, trEnabled, authorization, requestLogID)
	}
	defer invocation.join()
	defer invocation.abort(io.ErrClosedPipe)
	pr, selectedRoute := invocation.reader, invocation.selectedRoute
	providerDone := invocation.done
	// Wait for upstream acceptance or a terminal pre-open failure.
	select {
	case <-selectedRoute.Ready():
	case <-providerDone:
	}
	if streamModel := selectedRoute.Model(req.Model, authorization); streamModel != "" {
		req.Model = streamModel
	}
	responseModel := publicResponseModel(native.Model, req.Model, authorization)
	providerErr, headErr := selectedRoute.WriteStreamHead(conn)
	if providerErr != nil {
		_ = pr.Close()
		status, _ := upstreamErrorResponse(providerErr)
		if trEnabled {
			refundHold(ctx, trGateway, authorization, status, failureReason(providerErr), time.Since(requestStarted).Seconds(), req.Metadata)
		}
		writeUpstreamError(conn, "messages", providerErr, authorization)
		return
	}
	if headErr != nil {
		// The client went away before the stream head was written. No output
		// was delivered, so the hold is refunded, as the chat stream does.
		_ = pr.Close()
		refundHold(ctx, trGateway, authorization, 499, "client_write_failed", time.Since(requestStarted).Seconds(), req.Metadata)
		return
	}
	chunkW := newChunkedWriter(conn)
	defer closeStream(chunkW)
	statsW := newStreamStatsWriter(chunkW)

	settleStream := func(settleCtx context.Context, result adapter.StreamResult) (*trustedrouter.SettleResult, trustedrouter.Usage) {
		inputTokens, outputTokens, usageEstimated := tokensForSettlement(
			result,
			trustedrouter.EstimateInputTokens(req),
			trustedrouter.EstimateOutputTokens(result.Text),
			selectedRoute.Model(req.Model, authorization),
			req, authorization, selectedRoute.Endpoint("", authorization),
		)
		usage := trustedrouter.Usage{
			RequestID:         messageID,
			InputTokens:       inputTokens,
			OutputTokens:      outputTokens,
			ElapsedSeconds:    maxDurationSeconds(time.Since(requestStarted), 0.001),
			FirstTokenSeconds: statsW.FirstWriteSeconds(requestStarted),
			UsageEstimated:    usageEstimated,
			FinishReason:      result.FinishReason,
			Streamed:          true,
			RouteType:         "messages",
			SelectedModel:     selectedRoute.Model(req.Model, authorization),
			SelectedEndpoint:  selectedRoute.Endpoint("", authorization),
			RouteFallbacks:    selectedRoute.RoutedAround(),
			RouteFailures:     selectedRoute.Failures(),
			Metadata:          req.Metadata,
		}
		applyUsageAttribution(&usage, req)
		applyCacheUsage(&usage, result)
		applyClaudeSearch(&usage, req, result)
		settlement, err := settleAndBroadcast(settleCtx, trGateway, authorization, byokSecrets, usage, req, native.Messages, result.Text)
		if err != nil {
			fmt.Fprintf(os.Stderr, "enclave.messages_stream_settle_failed request_log_id=%q request_id=%q model=%q err=%v\n", requestLogID, messageID, req.Model, settleFailureText(ctx, authorization, err))
			settlementRetries.Enqueue(settlementRetryJob{
				cause:     err,
				trGateway: trGateway, authorization: authorization, usage: usage,
				reportedCost: costForRetry(reportedSettlement(settlement, authorization, usage, err)),
				requestLogID: requestLogID, clientContext: trustedrouter.ClientContextFromContext(ctx),
			})
		}
		return reportedSettlement(settlement, authorization, usage, err), usage
	}
	settledBeforeTerminal := false
	var beforeTerminal func(adapter.StreamTerminal) error
	if trEnabled {
		beforeTerminal = func(terminal adapter.StreamTerminal) error {
			// Claude's own web search is charged even if the client has left.
			// So is an answer whose end the client has read.
			if req.AdditionalCostReservationMicrodollars == 0 && !terminal.Ended {
				if gone := answerWatchFrom(ctx).err(); gone != nil {
					return gone
				}
				if tookLong(ctx) {
					if err := statsW.ping(); err != nil {
						return err
					}
				}
			}
			annotateTerminalCache(terminal, authorization, cacheRequestFor(ctx, anthropicReq), "messages")
			settledBeforeTerminal = true
			settleCtx, cancel := context.WithTimeout(ctx, stageDConfigFromEnv().settleBeforeTerminal)
			defer cancel()
			settlement, usage := settleStream(settleCtx, terminal.Result)
			annotateUsageCost(terminal.UsageFields, settlement)
			annotateEstimatedTokenUsage(terminal.UsageFields, usage)
			return terminal.Emit()
		}
	}
	// Private-proxy and custom-model routes hide what serves them, as their
	// chat, Responses and JSON Messages replies already do: a native
	// message_start carries the gateway's message ID and public model name.
	relayW, clientErr := io.Writer(statsW), statsW.ClientWriteErr
	if req.AdditionalCostReservationMicrodollars > 0 {
		relayW = &finishingWriter{client: statsW, abort: chunkW.Abort, now: time.Now}
		clientErr = func() error { return nil } // only the provider can fail this relay
	}
	result, err := adapter.RelayAnthropicStreamWithOptions(pr, relayW, messageID, responseModel, adapter.AnthropicRelayOptions{
		BeforeTerminal:       beforeTerminal,
		HideUpstreamIdentity: hidesUpstreamIdentity(authorization),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "enclave.messages_relay_failed model=%q err=%v\n", req.Model, errorClass(err))
		if trEnabled && !settledBeforeTerminal {
			status, reason := streamRefundCause(err, clientErr())
			refundHold(ctx, trGateway, authorization, status, reason, time.Since(requestStarted).Seconds(), req.Metadata)
		}
		if writeErr := writeStreamingProviderErrorAs(statsW, "messages", messageID, responseModel, err, streamErrorVisibility(authorization), nil); writeErr == nil {
			_ = chunkW.Complete()
		}
		return
	}
	if !settledBeforeTerminal {
		settleStream(ctx, result)
	}
	_ = chunkW.Complete()
}

// chatIncludeUsage reports whether the client asked for the OpenAI
// stream_options.include_usage final chunk on a chat-completions stream.
func chatIncludeUsage(req *types.OpenAIChatRequest) bool {
	return req != nil && req.StreamOptions != nil && req.StreamOptions.IncludeUsage
}

func resolvedProviderForRequest(req *types.OpenAIChatRequest, options []llm.InvokeOptions, authorization *trustedrouter.Authorization) string {
	if len(options) > 0 && options[0].Provider != "" {
		return options[0].Provider
	}
	if authorization != nil && authorization.Provider != "" {
		return authorization.Provider
	}
	return ""
}

func resolvedModelForRequest(req *types.OpenAIChatRequest, options []llm.InvokeOptions, authorization *trustedrouter.Authorization) string {
	if len(options) > 0 && options[0].Model != "" {
		return options[0].Model
	}
	if req != nil && req.Model != "" {
		return req.Model
	}
	if authorization != nil {
		return authorization.Model
	}
	return ""
}

// realOrEstimatedTokens prefers the provider-reported usage captured from
// the stream (adapter.StreamResult.Usage) and falls back to the chars/4
// estimates the gateway has always used. Returns (input, output,
// usageEstimated-for-settlement). Output is the signal: providers always
// report both sides together, but if input is somehow missing we estimate
// it and still flag the settlement as estimated.
// applyCacheUsage copies provider-reported usage details into settlement. Most
// fields are visibility metadata; PriceTierInputTokens is a private billing
// basis that the control plane admits only for a pinned provider contract.
func applyCacheUsage(usage *trustedrouter.Usage, result adapter.StreamResult) {
	if types.OpenAIUltrafastEndpoint(usage.SelectedEndpoint) {
		// This route's own price is the Ultrafast price, whatever tier the
		// caller named. Only another tier that OpenAI reports, below, tells the
		// control plane that the request was served and is priced at that one.
		usage.ServiceTier = ""
	}
	if result.Usage == nil {
		return
	}
	usage.ReasoningTokens = result.Usage.ReasoningTokens
	usage.PriceTierInputTokens = result.Usage.PriceTierInputTokens
	usage.CacheReadInputTokens = result.Usage.CacheReadInputTokens
	usage.CacheCreationInputTokens = result.Usage.CacheCreationInputTokens
	// The one-hour count is a subset of the cache writes. This is the only
	// place it is bounded, so settlement never prices more one-hour tokens
	// than were written.
	usage.CacheCreation1hInputTokens = max(min(result.Usage.CacheCreation1hInputTokens, result.Usage.CacheCreationInputTokens), 0)
	usage.InputExcludesCache = result.Usage.InputExcludesCache
	if tier, ok := canonicalServiceTier(result.Usage.ServiceTier); ok {
		usage.ServiceTier = tier
	}
}

// canonicalServiceTier maps a provider's reported tier onto the vocabulary
// settlement accepts, reporting whether it recognized the value at all.
//
// Providers disagree on the name of the ordinary tier: Anthropic reports
// "standard", OpenAI reports "default". They price the same.
//
// An UNRECOGNIZED tier is dropped rather than forwarded. Settlement runs after
// the upstream call has been made and paid for, so forwarding a word the
// control plane rejects costs TrustedRouter the provider spend AND fails the
// caller's request — which is exactly what "standard" did to every Anthropic
// request. Dropping it leaves the already-validated requested tier in place.
//
// Cheaper tiers (Anthropic "batch", OpenAI "flex"/"scale") are deliberately
// NOT mapped to "default": settling one of those at the default rate would
// overcharge the customer.
func canonicalServiceTier(reported string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(reported)) {
	case "standard", "default":
		return "default", true
	case "priority":
		return "priority", true
	default:
		return "", false
	}
}

func requestedServiceTierForSettlement(req *types.OpenAIChatRequest) string {
	if req == nil {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(req.ServiceTier)) {
	case "priority":
		// OpenAI documents the actual tier in every response when requested.
		// If an upstream omits it, retain the requested priority tier rather
		// than silently undercharging an operator-funded request.
		return "priority"
	case "auto":
		// Auto may be downgraded. Missing provider metadata is settled at the
		// customer-favorable standard rate; a reported actual tier overrides it.
		return "default"
	case "default":
		return "default"
	default:
		return ""
	}
}

func realOrEstimatedTokens(result adapter.StreamResult, estimatedInput, estimatedOutput int, selectedModels ...string) (int, int, bool) {
	if len(selectedModels) == 1 && llm.InputOnlyModel(selectedModels[0]) && result.Usage != nil && result.Usage.InputTokens > 0 && result.Usage.OutputTokens == 0 {
		return result.Usage.InputTokens, 0, false
	}
	if result.Usage == nil || result.Usage.OutputTokens <= 0 {
		return estimatedInput, estimatedOutput, true
	}
	input, reported := reportedInputTokens(result.Usage, estimatedInput)
	return input, result.Usage.OutputTokens, !reported
}

// reportedInputTokens is the provider's input count, or the estimate and false
// if the provider gave none.
func reportedInputTokens(usage *adapter.StreamUsage, estimate int) (int, bool) {
	// input_tokens == 0 is a REAL count only for an Anthropic full prompt-cache
	// hit: the convention is exclusive-of-cache (InputExcludesCache) AND the
	// prompt is actually accounted under cache_read/creation. In that case the
	// zero must be kept — substituting the chars/4 estimate would settle billing
	// on an inflated uncached count and double-count prompt_tokens once the
	// OpenAI usage folds cache back in. Otherwise a zero is a MISSING count and
	// must fall back to the estimate: non-Anthropic providers report a
	// cache-inclusive prompt (a zero there is missing), and even an Anthropic
	// stream with no cache tokens leaves the prompt unaccounted.
	hasCacheTokens := usage.CacheReadInputTokens > 0 || usage.CacheCreationInputTokens > 0
	if usage.InputTokens <= 0 && !(usage.InputExcludesCache && hasCacheTokens) {
		return estimate, false
	}
	return usage.InputTokens, true
}

func maybeStartAttestSidecar() {
	const sidecarPath = "/attest-sidecar"
	if os.Getenv("QUILL_DISABLE_ATTEST_SIDECAR") == "1" {
		fmt.Fprintln(os.Stderr, "attest_sidecar.skipped reason=disabled_env")
		return
	}
	info, err := os.Stat(sidecarPath)
	if err != nil {
		// Not packaged — log and continue serving other providers. Every
		// Tinfoil route will refuse before provider invocation.
		fmt.Fprintf(os.Stderr, "attest_sidecar.skipped reason=binary_missing path=%q err=%q\n", sidecarPath, err.Error())
		return
	}
	if info.Mode()&0o111 == 0 {
		fmt.Fprintf(os.Stderr, "attest_sidecar.skipped reason=binary_not_executable path=%q mode=%v\n", sidecarPath, info.Mode())
		return
	}
	cmd := exec.Command(sidecarPath)
	// Inherit stdout/stderr so the sidecar's logs land where the main
	// enclave's logs already go (Cloud Logging via container stdout).
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "attest_sidecar.start_failed err=%q\n", err.Error())
		return
	}
	// Pin the unix-dialer to ONLY accept connections whose peer PID is
	// this freshly-spawned child. Defends against an attacker who races
	// us to bind @tinfoil-attest (abstract sockets have no filesystem
	// permission bits, so this PID check is the lightest authentication
	// signal we can layer on). See SetExpectedSidecarPID + peerPID in
	// internal/llm.
	llm.SetExpectedSidecarPID(cmd.Process.Pid)
	fmt.Fprintf(os.Stderr, "attest_sidecar.started pid=%d path=%q\n", cmd.Process.Pid, sidecarPath)
	// Reap the child if it ever exits so it doesn't become a zombie. We
	// don't restart it here; the per-request sidecar status check makes
	// Tinfoil fail closed immediately, while other providers keep serving.
	go func() {
		if err := cmd.Wait(); err != nil {
			fmt.Fprintf(os.Stderr, "attest_sidecar.exited err=%q pid=%d\n", err.Error(), cmd.Process.Pid)
		} else {
			fmt.Fprintf(os.Stderr, "attest_sidecar.exited ok pid=%d\n", cmd.Process.Pid)
		}
	}()
}

// writeSealedRouteUnavailable answers a sealed item whose request asks for a
// closed route (sealedRouteClosed).
func writeSealedRouteUnavailable(conn io.Writer) {
	writeOpenAIError(conn, http.StatusBadRequest, "This route is not available for sealed batch items.", "invalid_request_error", "sealed_route_unavailable", "")
}

// sealedBodyDecision makes a sealed item's decisions that come before its
// parse may ask the control plane whether the key is lenient
// (parseWithLenience), from its body alone. The body is parsed as a lenient
// key's body is: a parameter that lenient mode drops is dropped, and the
// later checks run as they run there (lenientParseWithLater). When it parses,
// closed says whether it asks for a closed route (sealedParsedRouteClosed).
// When it does not parse even so, the request is refused here with the
// lenient parse's error (refusal), and nothing asks about the key; its route
// is then read from the body's route members alone (sealedRouteProbe), with
// content standing in for the rest, so that a closed route is answered as
// closed whatever else the body holds. The handler's own check still runs on
// the request it goes on with.
func sealedBodyDecision[T any](
	body []byte,
	parse func([]byte) (T, error),
	later func(T, []byte) error,
	chat func(T) *types.OpenAIChatRequest,
	content map[string]json.RawMessage,
) (closed bool, refusal error) {
	parsed, _, _, err := adapter.LenientParse(body, true, lenientParseWithLater(parse, later))
	if err == nil {
		return sealedParsedRouteClosed(chat(parsed)), nil
	}
	if probe, ok := sealedRouteProbe(body, content); ok {
		if probed, _, _, probeErr := adapter.LenientParse(probe, true, parse); probeErr == nil && sealedParsedRouteClosed(chat(probed)) {
			return true, nil
		}
	}
	return false, err
}

// sealedParsedRouteClosed asks sealedRouteClosed about a request parsed for
// the check alone, with its model names normalized as the handler normalizes
// them before its own check. What is normalized here is not kept.
func sealedParsedRouteClosed(req *types.OpenAIChatRequest) bool {
	if req == nil {
		return false
	}
	req.NormalizeRouterModelAliases()
	_ = req.NormalizeFallbackRouting()
	return sealedRouteClosed(req)
}

// sealedRouteMembers are the members of a request body that name its route
// (sealedRouteClosed, through the parse): the model, its fallbacks and the
// provider preferences, which name the model, and the tools and plugins,
// which ask for orchestration or web search. The other members that the
// routes' readers read (the depth, the tool choice, the web search options,
// the tool call limit, the inclusions) only shape a route these name, and
// never name one, so they are left out: one of them that does not read
// cannot hide the route.
var sealedRouteMembers = []string{"model", "models", "allow_fallbacks", "provider", "tools", "plugins"}

// The content that stands in a route probe for the rest of a body: the
// least that each endpoint's parse accepts.
var (
	sealedChatProbeContent      = map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":"."}]`)}
	sealedResponsesProbeContent = map[string]json.RawMessage{"input": json.RawMessage(`"."`)}
)

// sealedRouteProbe is a body made of body's route members (sealedRouteMembers)
// and content: the route a body asks for, whatever its other members hold.
// ok is false for a body that is not a JSON object.
func sealedRouteProbe(body []byte, content map[string]json.RawMessage) ([]byte, bool) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil || raw == nil {
		return nil, false
	}
	probe := make(map[string]json.RawMessage, len(sealedRouteMembers)+len(content))
	for _, name := range sealedRouteMembers {
		if value, ok := raw[name]; ok {
			probe[name] = value
		}
	}
	for name, value := range content {
		probe[name] = value
	}
	encoded, err := json.Marshal(probe)
	return encoded, err == nil
}

// laterChatParseChecks are the chat endpoint's later checks in the form a
// lenient parse runs them (laterChatChecks).
func laterChatParseChecks(req *types.OpenAIChatRequest, _ []byte) error {
	return laterChatChecks(req)
}

// sealedRouteClosed says whether a sealed item's request asks for a route
// that is closed to sealed items in the first launch: streaming, fan-out
// (advisor, subagent, fusion, the advisor primitive), serial selection, whose
// request fingerprint is a keyed digest whose key is in the source, and web
// search, which shows the item's query to a search provider as well as to the
// model provider. Each authorizes under a route of its own, which the
// client refuses for a marked request in any case; this answers first, before
// any provider or the control plane is called. It asks the routes' own config
// readers, on a copy, so the refusal follows them.
func sealedRouteClosed(req *types.OpenAIChatRequest) bool {
	if req == nil {
		return false
	}
	if req.Stream {
		return true
	}
	if req.Model == polyphemusModel || isGenericAdvisorPrimitive(req.Model) {
		return true
	}
	if req.Response != nil && req.Response.WebSearch != nil {
		return true
	}
	probe := *req
	if cfg, requested, err := advisorConfigForRequest(&probe); err != nil || (requested && (cfg.Enabled || isAdvisorOrchestrationModel(req.Model))) {
		return true
	}
	probe = *req
	if cfg, requested, err := subagentConfigForRequest(&probe); err != nil || (requested && (cfg.Enabled || isSubagentModel(req.Model))) {
		return true
	}
	probe = *req
	if cfg, requested, err := fusionConfigForRequest(&probe); err != nil || (requested && (cfg.Enabled || isFusionModel(req.Model))) {
		return true
	}
	return false
}

// dns01Provider selects the DNS-01 challenge publisher.
//
// Cloud DNS when a project and managed zone are configured, Cloudflare (nil,
// the DNS01Config default) otherwise. trustedrouter.com is served by Cloud DNS,
// so the Cloudflare-only renewer could never touch the zone that actually
// matters — it looked configured and could not have worked.
func dns01Provider() enclavetls.DNS01Provider {
	project := strings.TrimSpace(os.Getenv("QUILL_ACME_DNS_GCP_PROJECT"))
	zone := strings.TrimSpace(os.Getenv("QUILL_ACME_DNS_MANAGED_ZONE"))
	if project == "" || zone == "" {
		return nil
	}
	return enclavetls.NewCloudDNSProvider(project, zone, enclavetls.NewDNS01HTTPClient())
}
