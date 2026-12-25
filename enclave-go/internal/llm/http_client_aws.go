//go:build cloud_aws

// defaultHTTPClient — vsock-tunneled variant for AWS-side Nitro
// Enclaves.
//
// Nitro Enclaves have NO network interface. Outbound HTTPS to LLM
// providers (api.anthropic.com etc.) and to GCP cross-cloud APIs
// (oauth2 + spanner + bigtable) must travel via vsock to the parent
// EC2 host, where AWS's `vsock-proxy` daemon (shipped with
// aws-nitro-enclaves-cli) does the real DNS+TCP egress and pumps
// bytes back.
//
// Architecture:
//
//	enclave HTTP client
//	  └── vsockhttp.Transport.DialContext(host, port)
//	        └── vsock.Dial(parent CID 3, vsock_port_for_host)
//	              └── parent's vsock-proxy listening on that port
//	                    └── TCP dial to host:443 with TLS passthrough
//
// TLS is end-to-end between the enclave and the upstream API — the
// parent's vsock-proxy never sees plaintext. The trust property is
// preserved at the prompt-content level.
//
// The Tunnel list MUST stay in lockstep with:
//   - parent's /etc/nitro_enclaves/vsock-proxy.yaml allowlist
//   - tools/deploy-aws-nitro.sh user-data that writes that yaml
//
// Unlisted hostnames fail closed with vsockhttp.UnconfiguredHostError;
// adding a new provider is a 2-line edit here + a 1-line edit on the
// parent yaml.

package llm

import (
	"net/http"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/vsockhttp"
)

// awsProviderTunnels maps every upstream hostname the multi-provider
// enclave dials to a parent vsock-proxy port.
//
// Port assignments are deterministic (8003-8099 reserved for upstream
// tunnels) so the parent can build its yaml from this list at deploy
// time without an out-of-band lookup. We don't reuse port 8001 (that's
// the enclave's own vsock listener) or 9100 (parent's bootstrap RPC).
//
// CID is always 3 — the well-known parent CID for Nitro Enclaves.
var awsProviderTunnels = []vsockhttp.Tunnel{
	{Host: "api.context.dev", CID: 3, Port: 8138},
	{Host: "api.nimbleway.com", CID: 3, Port: 8144},
	{Host: "api.hixtube.com", CID: 3, Port: 8117},
	// LLM provider direct-API endpoints (mirrors the byok.go
	// directBaseURL switch + tinfoil_attest.go fixed host).
	{Host: "api.anthropic.com", CID: 3, Port: 8003},
	{Host: "api.openai.com", CID: 3, Port: 8004},
	{Host: "api.cerebras.ai", CID: 3, Port: 8005},
	{Host: "api.deepseek.com", CID: 3, Port: 8006},
	{Host: "api.mistral.ai", CID: 3, Port: 8007},
	{Host: "api.moonshot.ai", CID: 3, Port: 8008}, // kimi
	{Host: "generativelanguage.googleapis.com", CID: 3, Port: 8009},
	{Host: "api.z.ai", CID: 3, Port: 8010},
	{Host: "api.together.xyz", CID: 3, Port: 8011},
	{Host: "api.fireworks.ai", CID: 3, Port: 8012},
	{Host: "api.x.ai", CID: 3, Port: 8013}, // grok
	{Host: "api.novita.ai", CID: 3, Port: 8014},
	{Host: "api.redpill.ai", CID: 3, Port: 8015}, // phala
	{Host: "api.siliconflow.com", CID: 3, Port: 8016},
	{Host: "inference.tinfoil.sh", CID: 3, Port: 8017},
	{Host: "api.venice.ai", CID: 3, Port: 8018},
	// 2026-05-11 batch (3 new providers; all OpenAI-compatible).
	{Host: "api.parasail.io", CID: 3, Port: 8019},
	{Host: "lightning.ai", CID: 3, Port: 8020},
	{Host: "api.gmi-serving.com", CID: 3, Port: 8021},
	{Host: "api.deepinfra.com", CID: 3, Port: 8022},
	{Host: "api.tokenfactory.nebius.com", CID: 3, Port: 8023},
	{Host: "api.minimax.io", CID: 3, Port: 8024},
	{Host: "api.friendli.ai", CID: 3, Port: 8025},
	{Host: "inference.baseten.co", CID: 3, Port: 8026},
	{Host: "tinker.thinkingmachines.dev", CID: 3, Port: 8039},
	{Host: "pass.wafer.ai", CID: 3, Port: 8027},
	{Host: "api.inference.crusoecloud.com", CID: 3, Port: 8028},
	{Host: "inference.makora.com", CID: 3, Port: 8029},
	{Host: "openrouter.ai", CID: 3, Port: 8041}, // Explicit aggregator-only routes
	{Host: "api.meta.ai", CID: 3, Port: 8107},
	{Host: "ws-el6e4bpnggpx7g88.eu-central-1.maas.aliyuncs.com", CID: 3, Port: 8047},
	{Host: "trustedrouter-foundry-eastus2.openai.azure.com", CID: 3, Port: 8053},
	{Host: "trustedrouter-foundry-eastus2.services.ai.azure.com", CID: 3, Port: 8054},
	{Host: "api.nextbit256.com", CID: 3, Port: 8055},
	{Host: "eu.api.nextbit256.com", CID: 3, Port: 8114},
	{Host: "api.aionlabs.ai", CID: 3, Port: 8056},
	{Host: "api.sambanova.ai", CID: 3, Port: 8057},
	{Host: "api.inceptionlabs.ai", CID: 3, Port: 8058},
	{Host: "api.akashml.com", CID: 3, Port: 8059},
	{Host: "api.arcee.ai", CID: 3, Port: 8060},
	{Host: "api.upstage.ai", CID: 3, Port: 8061},
	{Host: "api.reka.ai", CID: 3, Port: 8062},
	{Host: "api.sailresearch.com", CID: 3, Port: 8063},
	{Host: "mancer.tech", CID: 3, Port: 8064},
	{Host: "abliterate.ai", CID: 3, Port: 8105},
	{Host: "api.intelligence.io.solutions", CID: 3, Port: 8065},
	{Host: "api.scaleway.ai", CID: 3, Port: 8066},
	{Host: "api.featherless.ai", CID: 3, Port: 8067},
	{Host: "api.jina.ai", CID: 3, Port: 8068},
	{Host: "api.sakana.ai", CID: 3, Port: 8070},
	{Host: "integrate.api.nvidia.com", CID: 3, Port: 8071},
	{Host: "api.inference.wandb.ai", CID: 3, Port: 8072},
	{Host: "inference.api.nscale.com", CID: 3, Port: 8073},
	{Host: "api.regolo.ai", CID: 3, Port: 8087},
	{Host: "api.lyceum.technology", CID: 3, Port: 8103},
	{Host: "bedrock-mantle.us-east-1.api.aws", CID: 3, Port: 8116},
	{Host: "bedrock-runtime.us-east-1.amazonaws.com", CID: 3, Port: 8132},
	{Host: "bedrock.us-east-1.amazonaws.com", CID: 3, Port: 8133},
	{Host: "bedrock.us-east-2.amazonaws.com", CID: 3, Port: 8134},
	{Host: "bedrock.us-west-2.amazonaws.com", CID: 3, Port: 8135},
	{Host: "llm.eu.greenference.com", CID: 3, Port: 8108},
	{Host: "inference.muna.ai", CID: 3, Port: 8130},
	{Host: "inference.negbeta.com", CID: 3, Port: 8137},
	{Host: "api.lyber.ai", CID: 3, Port: 8143},
	{Host: "api.abliteration.ai", CID: 3, Port: 8131},
	{Host: "inference.coralbricks.ai", CID: 3, Port: 8115},
	{Host: "ctf.armet.ai", CID: 3, Port: 8113},
	{Host: "api.elevenlabs.io", CID: 3, Port: 8109},
	{Host: "api.fish.audio", CID: 3, Port: 8145},
	{Host: "models.relace.ai", CID: 3, Port: 8147},
	// The other providers in byok.go's directBaseURL switch
	// (TestAWSLegacyProviderHostsHaveTunnels checks that none is missing).
	{Host: "api.xiaomimimo.com", CID: 3, Port: 8118},
	{Host: "api.telnyx.com", CID: 3, Port: 8119},
	{Host: "inference.do-ai.run", CID: 3, Port: 8120},
	{Host: "api.inceptron.io", CID: 3, Port: 8121},
	{Host: "api.morphllm.com", CID: 3, Port: 8122},
	{Host: "api.atlascloud.ai", CID: 3, Port: 8123},
	{Host: "vanchin.streamlake.ai", CID: 3, Port: 8124},
	{Host: "inference.pearlresearch.ai", CID: 3, Port: 8125},
	{Host: "api.engy.ai", CID: 3, Port: 8126},
	{Host: "api.stepfun.ai", CID: 3, Port: 8127},
	{Host: "api.voyageai.com", CID: 3, Port: 8128},
	{Host: "router-api.0g.ai", CID: 3, Port: 8129},
	{Host: "eastus2.tts.speech.microsoft.com", CID: 3, Port: 8110},
	{Host: "api.inference.boundless.network", CID: 3, Port: 8111},
	{Host: "zro.moonmath.ai", CID: 3, Port: 8112},
	{Host: "api.system1models.ai", CID: 3, Port: 8104},
	{Host: "api.confidential.ai", CID: 3, Port: 8085},
	{Host: "api.scaledown.xyz", CID: 3, Port: 8086},
	{Host: "api.scaledown.ai", CID: 3, Port: 8142},
	{Host: "api.perplexity.ai", CID: 3, Port: 8074},
	{Host: "api.krea.ai", CID: 3, Port: 8075},
	{Host: "api.vultrinference.com", CID: 3, Port: 8076},
	{Host: "api.darkbloom.dev", CID: 3, Port: 8077},
	{Host: "qianfan.baidubce.com", CID: 3, Port: 8078},
	{Host: "design-api.sourceful.com", CID: 3, Port: 8079},
	{Host: "router.huggingface.co", CID: 3, Port: 8082},
	{Host: "ai-gateway.vercel.sh", CID: 3, Port: 8088},
	{Host: "api.typesafe.ai", CID: 3, Port: 8089},
	{Host: "wharf.neurometric.ai", CID: 3, Port: 8090},
	{Host: "api.telluvian.ai", CID: 3, Port: 8099},
	{Host: "fal.run", CID: 3, Port: 8080},
	{Host: "ark.ap-southeast.bytepluses.com", CID: 3, Port: 8081},
	{Host: "ark-acg-ap-southeast-1.tos-ap-southeast-1.volces.com", CID: 3, Port: 8106},
	{Host: "tokenhub-intl.tencentcloudmaas.com", CID: 3, Port: 8083},
	{Host: "queue.fal.run", CID: 3, Port: 8084},
	// Chutes discovery and encrypted inference relay. Prompt bytes remain
	// encrypted end-to-end between this enclave and the attested GPU worker.
	{Host: "llm.chutes.ai", CID: 3, Port: 8049},
	{Host: "api.chutes.ai", CID: 3, Port: 8050},

	// GCP cross-cloud APIs. The AWS-side enclave authenticates with
	// the cross-cloud SA key (received in BootstrapData) and reads
	// the credit ledger from Spanner + writes generation logs to
	// Bigtable. oauth2.googleapis.com mints access tokens from the
	// SA's RS256-signed JWT.
	{Host: "oauth2.googleapis.com", CID: 3, Port: 8030},
	{Host: "spanner.googleapis.com", CID: 3, Port: 8031},
	{Host: "bigtable.googleapis.com", CID: 3, Port: 8032},
	{Host: "bigtableadmin.googleapis.com", CID: 3, Port: 8033},
	// storage.googleapis.com (port 8034) is added in enclavetls's own
	// tunnel list (gcscache_http_aws.go); not used by the LLM clients
	// so we deliberately leave it off here.
	// cloudkms.googleapis.com (port 8035) is reached only by BYOK
	// envelope-unwrap; byokcache builds its own client. Listed here
	// for documentation of the parent's expected vsock-proxy port
	// map but unused in this file.
}

// defaultHTTPClient returns an http.Client that dials each upstream
// over vsock per the awsProviderTunnels map. Hosts not in the map
// fail with UnconfiguredHostError — the explicit allowlist is part of
// the trust story (the enclave can only reach hosts the parent's
// yaml has authorized).
func defaultHTTPClient() *http.Client {
	return lockProviderHTTPClient(vsockhttp.NewClient(awsProviderTunnels))
}

var providerTLSDial = vsockhttp.TunnelDialer(awsProviderTunnels)

// AWSProviderTunnels exposes the tunnel list so deploy tooling can
// generate the parent's vsock-proxy.yaml from the same source of
// truth. Returns a copy so callers can't mutate the package-level
// constant.
func AWSProviderTunnels() []vsockhttp.Tunnel {
	out := make([]vsockhttp.Tunnel, len(awsProviderTunnels))
	copy(out, awsProviderTunnels)
	return out
}
