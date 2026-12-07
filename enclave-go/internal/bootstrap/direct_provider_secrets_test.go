package bootstrap

import (
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestDirectProviderSecretSpecsAreDistinctAndAssignByProvider(t *testing.T) {
	if err := directproviders.Validate(); err != nil {
		t.Fatal(err)
	}
	var data types.BootstrapData
	for _, spec := range directproviders.All() {
		assignDirectProviderAPIKey(&data, spec.Provider, " key-"+spec.Provider+" ")
	}
	if len(data.ProviderAPIKeys) != len(directproviders.All()) {
		t.Fatalf("provider keys = %d, want %d", len(data.ProviderAPIKeys), len(directproviders.All()))
	}
	for _, spec := range directproviders.All() {
		if got, want := data.ProviderAPIKeys[spec.Provider], "key-"+spec.Provider; got != want {
			t.Errorf("%s key = %q, want %q", spec.Provider, got, want)
		}
	}
}

func TestResolveDirectProviderSecretNames(t *testing.T) {
	for _, spec := range directproviders.GCP() {
		t.Setenv(spec.SecretEnv, "")
	}
	t.Setenv("QUILL_NEXTBIT_SECRET", " trustedrouter-nextbit-api-key ")
	t.Setenv("QUILL_TENCENT_SECRET", " trustedrouter-tencent-tokenhub-api-key ")
	t.Setenv("QUILL_JUICE_SECRET", "trustedrouter-juice-api-key")
	t.Setenv("QUILL_PERCEPTRON_INC_SECRET", "trustedrouter-perceptron-inc-api-key")
	names, err := resolveDirectProviderSecretNames("bootstrap/test")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 4 || names["nextbit"] != "trustedrouter-nextbit-api-key" || names["tencent"] != "trustedrouter-tencent-tokenhub-api-key" || names["juice"] != "trustedrouter-juice-api-key" || names["perceptron-inc"] != "trustedrouter-perceptron-inc-api-key" {
		t.Fatalf("resolved names = %#v", names)
	}
}

func TestResolveDirectProviderSecretNamesRejectsWhitespace(t *testing.T) {
	for _, spec := range directproviders.GCP() {
		t.Setenv(spec.SecretEnv, "")
	}
	for _, env := range []string{"QUILL_NEXTBIT_SECRET", "QUILL_TENCENT_SECRET"} {
		t.Run(env, func(t *testing.T) {
			t.Setenv(env, " \t ")
			if _, err := resolveDirectProviderSecretNames("bootstrap/test"); err == nil {
				t.Fatal("whitespace-only secret name was accepted")
			}
		})
	}
}
