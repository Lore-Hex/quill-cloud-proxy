package cstoken

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The provisioning script holds the condition the workload identity provider
// enforces before the cloud key service releases the batch key. The verifier
// is meant to enforce the same conditions, so this test fails when either
// side changes without the other.
const provisioningScript = "../../../../tools/provision-gcp-batch-resources.sh"

func TestProductionPolicyIsWhatTheWorkloadIdentityProviderEnforces(t *testing.T) {
	want := Policy{
		Issuer:         "https://confidentialcomputing.googleapis.com",
		ProjectNumber:  "44325983244",
		ServiceAccount: "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com",
	}
	if got := ProductionPolicy(); got != want {
		t.Fatalf("ProductionPolicy() = %+v, want %+v", got, want)
	}
	if confidentialSpaceName != "CONFIDENTIAL_SPACE" || debugDisabled != "disabled-since-boot" || stableImage != "STABLE" {
		t.Fatalf("platform literals are %q, %q, %q", confidentialSpaceName, debugDisabled, stableImage)
	}

	raw, err := os.ReadFile(provisioningScript)
	if err != nil {
		t.Fatalf("read the provisioning script: %v", err)
	}
	script := string(raw)
	for _, tc := range []struct {
		what string
		line string
	}{
		{"the project", `PROJECT_ID="${PROJECT_ID:-quill-cloud-proxy}"`},
		{"the project number", `PROJECT_NUMBER="${PROJECT_NUMBER:-44325983244}"`},
		{"the workload service account", `WORKLOAD_SA="${WORKLOAD_SA:-quill-workload@${PROJECT_ID}.iam.gserviceaccount.com}"`},
		// The provider is configured with a trailing slash. The iss claim of
		// a token has none, and that is the form the verifier compares with.
		{"the issuer", `--issuer-uri="https://confidentialcomputing.googleapis.com/"`},
		{"the condition", `ATTRIBUTE_CONDITION="assertion.swname == 'CONFIDENTIAL_SPACE' && assertion.dbgstat == 'disabled-since-boot' && 'STABLE' in assertion.submods.confidential_space.support_attributes && assertion.submods.gce.project_number == '${PROJECT_NUMBER}' && '${WORKLOAD_SA}' in assertion.google_service_accounts"`},
		{"the subject mapping", `ATTRIBUTE_MAPPING='google.subject="gcpcs::"+assertion.submods.container.image_digest+"::"+assertion.submods.gce.project_number+"::"+assertion.submods.gce.instance_id,attribute.image_digest=assertion.submods.container.image_digest'`},
	} {
		if !strings.Contains(script, tc.line) {
			t.Errorf("the provisioning script no longer has %s as this package enforces it:\n%s\nUpdate the verifier's rules together with the provider's.", tc.what, tc.line)
		}
	}
	if strings.HasSuffix(want.Issuer, "/") {
		t.Fatal("the policy's issuer has a trailing slash; the iss claim has none")
	}
}

func TestTheRuleConstantsAreTheDesignedOnes(t *testing.T) {
	// Each of these is a number the design gives. A test that only used the
	// constants would follow them wherever they went.
	for _, tc := range []struct {
		what      string
		got, want int64
	}{
		{"token size limit", maxTokenBytes, 64 << 10},
		{"smallest key", minKeyBits, 2048},
		{"largest key", maxKeyBits, 8192},
		{"clock allowance for iat and nbf", int64(maxClockAhead), int64(60 * time.Second)},
		{"oldest iat", int64(maxTokenAge), int64(2 * time.Hour)},
		{"answer size limit", maxKeyAnswerBytes, 256 << 10},
		{"request time limit", int64(keyRequestLimit), int64(10 * time.Second)},
		{"key set lifetime", int64(keyCacheLifetime), int64(time.Hour)},
		{"pause between fetches", int64(keyRefetchPause), int64(time.Minute)},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.what, tc.got, tc.want)
		}
	}
	if productionIssuer+openIDConfigurationPath != "https://confidentialcomputing.googleapis.com/.well-known/openid-configuration" {
		t.Errorf("the configuration is fetched from %q", productionIssuer+openIDConfigurationPath)
	}
	if googleAPIHost != "googleapis.com" {
		t.Errorf("keys are fetched from hosts under %q", googleAPIHost)
	}
	wantHardware := map[string]bool{"GCP_AMD_SEV": true, "GCP_AMD_SEV_ES": true, "GCP_INTEL_TDX": true, "INTEL_TDX": true}
	if len(confidentialHardware) != len(wantHardware) {
		t.Errorf("confidential hardware models = %v, want %v", confidentialHardware, wantHardware)
	}
	for model := range wantHardware {
		if !confidentialHardware[model] {
			t.Errorf("hardware model %s is not accepted", model)
		}
	}
}

func TestThePackageTakesNothingFromItsSurroundings(t *testing.T) {
	// The verifier decides who may be given a key. Its source may use the
	// standard library and nothing else, may not reach for the environment,
	// the file system or the command line, and is the same in every build.
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(source), "//go:build") || strings.Contains(string(source), "// +build") {
			t.Errorf("%s has a build constraint", name)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, source, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range parsed.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			first, _, _ := strings.Cut(path, "/")
			if strings.Contains(first, ".") {
				t.Errorf("%s imports %s, which is not the standard library", name, path)
			}
			switch path {
			case "os", "os/exec", "os/signal", "os/user", "flag", "syscall", "plugin", "unsafe", "log", "log/slog", "runtime/debug":
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
	if checked < 5 {
		t.Fatalf("only %d source files were checked", checked)
	}
}
