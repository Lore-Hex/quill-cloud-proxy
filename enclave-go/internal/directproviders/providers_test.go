package directproviders

import (
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestSpecsAreValidAndImmutable(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
	all := All()
	if len(all) != 55 {
		t.Fatalf("provider specs = %d, want 55", len(all))
	}
	original := all[0]
	all[0].Provider = "mutated"
	got, ok := Lookup(original.Provider)
	if !ok || got != original {
		t.Fatalf("All exposed mutable package state: got %#v, ok=%v", got, ok)
	}
}

func TestHixtubeUsesSeparatePilotOriginAndSecret(t *testing.T) {
	spec, ok := Lookup("hixtube")
	if !ok || spec.BaseURL != "https://api.hixtube.com/v1" || spec.ChatPath() != "/chat/completions" {
		t.Fatal("Hixtube must use its separate provider origin")
	}
	if spec.SecretEnv != "QUILL_HIXTUBE_SECRET" || spec.SecretName != "trustedrouter-hixtube-api-key" || spec.MediaOnly {
		t.Fatal("Hixtube secret contract changed")
	}
}

func TestAbliterateUsesItsOwnAPIAndSecret(t *testing.T) {
	spec, ok := Lookup("abliterate")
	if !ok || spec.BaseURL != "https://abliterate.ai/api/v1" || spec.ChatPath() != "/chat/completions" {
		t.Fatalf("Abliterate API contract = %#v", spec)
	}
	if spec.SecretEnv != "QUILL_ABLITERATE_SECRET" || spec.SecretName != "trustedrouter-abliterate-api-key" || spec.MediaOnly {
		t.Fatalf("Abliterate secret contract = %#v", spec)
	}
	if other, ok := Lookup("abliteration"); !ok || other.BaseURL == spec.BaseURL || other.SecretName == spec.SecretName {
		t.Fatal("unrelated provider must not alias Abliterate")
	}
}

func TestAbliterationUsesItsOwnAPIAndSecret(t *testing.T) {
	spec, ok := Lookup("abliteration")
	if !ok || spec.BaseURL != "https://api.abliteration.ai/v1" || spec.ChatPath() != "/chat/completions" {
		t.Fatalf("Abliteration API contract = %#v", spec)
	}
	if spec.SecretEnv != "QUILL_ABLITERATION_SECRET" || spec.SecretName != "trustedrouter-abliteration-api-key" || spec.MediaOnly {
		t.Fatalf("Abliteration secret contract = %#v", spec)
	}
}

func TestHuggingFaceUsesPinnedRouterAndDedicatedSecret(t *testing.T) {
	spec, ok := Lookup("huggingface")
	if !ok {
		t.Fatal("huggingface provider is not registered")
	}
	if spec.BaseURL != "https://router.huggingface.co/v1" {
		t.Fatalf("huggingface base URL = %q", spec.BaseURL)
	}
	if spec.SecretEnv != "QUILL_HUGGING_FACE_SECRET" || spec.SecretName != "trustedrouter-huggingface-api-key" {
		t.Fatalf("huggingface secret coordinates = %q, %q", spec.SecretEnv, spec.SecretName)
	}
}

func TestLookupRequiresCanonicalSlug(t *testing.T) {
	for _, provider := range []string{"AION-LABS", "aion_labs", " aion-labs "} {
		if _, ok := Lookup(provider); ok {
			t.Errorf("Lookup(%q) accepted a non-canonical alias", provider)
		}
	}
	if spec, ok := Lookup("aion-labs"); !ok || spec.BaseURL != "https://api.aionlabs.ai/v1" {
		t.Fatalf("Lookup(aion-labs) = %#v, %v", spec, ok)
	}
}

func TestSpecializedProviderContracts(t *testing.T) {
	perplexity, ok := Lookup("perplexity")
	if !ok || perplexity.ChatPath() != "/sonar" || perplexity.MediaOnly {
		t.Fatalf("Perplexity spec = %#v, ok=%v", perplexity, ok)
	}
	krea, ok := Lookup("krea")
	if !ok || !krea.MediaOnly || krea.ChatCompletionsPath != "" {
		t.Fatalf("Krea spec = %#v, ok=%v", krea, ok)
	}
	fal, ok := Lookup("fal")
	if !ok || !fal.MediaOnly || fal.ChatCompletionsPath != "" {
		t.Fatalf("FAL spec = %#v, ok=%v", fal, ok)
	}
	riverflow, ok := Lookup("riverflow")
	if !ok || !riverflow.MediaOnly || riverflow.ChatCompletionsPath != "" {
		t.Fatalf("Riverflow spec = %#v, ok=%v", riverflow, ok)
	}
}

func TestCloudConfigurationsCoverEverySpec(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		value, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(value)
	}

	awsParent := read("../../../parent/src/quill_parent/bootstrap_server.py")
	awsSync := read("../../../tools/sync-secrets-to-aws.sh")
	gcpMIG := read("../../../tools/deploy-gcp-mig.sh")
	gcpBootstrap := read("../../../tools/deploy-gcp-bootstrap.sh")
	azureDeploy := read("../../../tools/deploy-azure-aci.sh")
	azureSealer := read("../../../tools/azure-seal-bundle.py")
	dockerPolicy := read("../../Dockerfile.enclave.gcp.multi")
	awsClient := read("../llm/http_client_aws.go")
	awsClient += read("../privatemode/network_aws.go")
	awsClient += read("../maple/network_aws.go")
	awsClient += read("../maple/tunnel.go")
	awsDeploy := read("../../../tools/deploy-aws-nitro.sh")

	parentBlock := regexp.MustCompile(`(?s)_DIRECT_PROVIDER_KEYS:.*?= \((.*?)\)\n\n`).FindStringSubmatch(awsParent)
	if len(parentBlock) != 2 {
		t.Fatal("AWS parent direct-provider table was not found")
	}
	parentRows := regexp.MustCompile(`\("([a-z0-9-]+)", "([a-z0-9-]+)"\)`).FindAllStringSubmatch(parentBlock[1], -1)
	parent := make(map[string]string, len(parentRows))
	for _, row := range parentRows {
		parent[row[1]] = row[2]
	}
	if len(parent) != len(specs) {
		t.Fatalf("AWS parent direct providers = %d, want %d", len(parent), len(specs))
	}

	// GCP-only additions are absent from the shared registry below. The
	// serving profile rejects even one unmeasured secret resource name.
	for _, spec := range GCP() {
		if _, shared := Lookup(spec.Provider); shared {
			continue
		}
		pin := spec.SecretName
		if spec.Provider == "inference-net" {
			pin = `""` // Deliberately disabled in the measured image.
		} else if !strings.Contains(gcpMIG, "\nconfigure_optional_provider_secret "+spec.SecretEnv+" "+pin+"\n") {
			t.Errorf("GCP deploy missing binding for %s", spec.Provider)
		}
		if !strings.Contains(dockerPolicy, "\nENV "+spec.SecretEnv+"="+pin+"\n") {
			t.Errorf("GCP measured image missing binding for %s", spec.Provider)
		}
	}

	for _, spec := range specs {
		if parent[spec.Provider] != spec.SecretName {
			t.Errorf("AWS parent %s secret = %q, want %q", spec.Provider, parent[spec.Provider], spec.SecretName)
		}
		for path, source := range map[string]string{
			"AWS secret sync": awsSync,
			"GCP MIG":         gcpMIG,
			"GCP bootstrap":   gcpBootstrap,
			"Azure deploy":    azureDeploy,
			"Azure sealer":    azureSealer,
		} {
			usesSealedEnvCoordinate := path == "Azure deploy" || path == "Azure sealer"
			if !strings.Contains(source, spec.SecretName) && !usesSealedEnvCoordinate {
				t.Errorf("%s is missing %s", path, spec.SecretName)
			}
			if usesSealedEnvCoordinate && !strings.Contains(source, spec.SecretEnv) {
				t.Errorf("%s is missing %s", path, spec.SecretEnv)
			}
		}
		if !strings.Contains(dockerPolicy, spec.SecretEnv) {
			t.Errorf("GCP image policy is missing %s", spec.SecretEnv)
		}
		parsed, err := url.Parse(spec.BaseURL)
		if err != nil {
			t.Fatalf("parse %s base URL: %v", spec.Provider, err)
		}
		for path, source := range map[string]string{
			"AWS enclave client": awsClient,
			"AWS parent deploy":  awsDeploy,
		} {
			if !strings.Contains(source, parsed.Hostname()) {
				t.Errorf("%s is missing %s", path, parsed.Hostname())
			}
		}
	}
}

func TestVercelAIGatewayCarriesTheHostedDecisionModel(t *testing.T) {
	spec, ok := Lookup("vercel-ai-gateway")
	if !ok {
		t.Fatal("vercel-ai-gateway provider is not registered")
	}
	// InvokeDecide posts {BaseURL}/evaluate, so the base must end at /v1.
	if spec.BaseURL != "https://ai-gateway.vercel.sh/v1" {
		t.Fatalf("vercel-ai-gateway base URL = %q", spec.BaseURL)
	}
	if spec.SecretEnv != "QUILL_VERCEL_AI_GATEWAY_SECRET" || spec.SecretName != "trustedrouter-vercel-ai-gateway-api-key" {
		t.Fatalf("vercel-ai-gateway secret coordinates = %q, %q", spec.SecretEnv, spec.SecretName)
	}
}

func TestTypeSafeIsTheVendorHostForTheDecisionModel(t *testing.T) {
	spec, ok := Lookup("typesafe")
	if !ok {
		t.Fatal("typesafe provider is not registered")
	}
	// InvokeDecide posts {BaseURL}/systemone, so the base must end at /v1.
	if spec.BaseURL != "https://api.typesafe.ai/v1" {
		t.Fatalf("typesafe base URL = %q", spec.BaseURL)
	}
	if spec.SecretEnv != "QUILL_TYPESAFE_SECRET" || spec.SecretName != "trustedrouter-typesafe-api-key" {
		t.Fatalf("typesafe secret coordinates = %q, %q", spec.SecretEnv, spec.SecretName)
	}
	if spec.MediaOnly {
		t.Fatal("typesafe must get a direct client, or the decide route has nothing to call")
	}
}
