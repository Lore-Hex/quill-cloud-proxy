//go:build cloud_azure

// Narrowed with secrets.go: GCP keeps its own loader, so these tests would
// otherwise compile under cloud_gcp against symbols that do not exist there.

package bootstrap

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// This file carries the SAME build tag as the code it covers (secrets.go), so
// the shared secret-name -> BootstrapData mapping is exercised under cloud_gcp
// as well as cloud_azure.
//
// That matters more than it looks. secrets.go has one implementation and two
// callers, and until this file existed only the Azure caller had any tests
// (bootstrap_azure_test.go is //go:build cloud_azure, so `go test -tags
// cloud_gcp ./internal/bootstrap/` reported "no test files"). The whitespace
// regression these tests pin reached the shared file and changed the LIVE GCP
// path, and nothing under cloud_gcp could have caught it.
//
// The two clouds no longer share a secret STORE — Azure reads its own copies
// from Key Vault — so this file is now the only thing holding the one mapping
// they do share. If it goes red, the clouds have drifted.

// clearSecretEnv unsets every variable the binding table reads, plus the three
// scalar ones, so a developer's ambient shell cannot decide the outcome.
func clearSecretEnv(t *testing.T) {
	t.Helper()
	for _, binding := range secretBindings {
		for _, env := range binding.envs {
			t.Setenv(env, "")
		}
	}
	for _, env := range []string{
		"QUILL_GCP_PROJECT_ID", "QUILL_DEVICE_KEYS_SECRET",
		"QUILL_GCP_REGION", "TR_CONTROL_PLANE_BASE_URL",
	} {
		t.Setenv(env, "")
	}
}

func validSecretEnv(t *testing.T) {
	t.Helper()
	clearSecretEnv(t)
	t.Setenv("QUILL_GCP_PROJECT_ID", "quill-cloud-proxy")
	t.Setenv("QUILL_DEVICE_KEYS_SECRET", "tr-device-keys")
	t.Setenv("QUILL_OPENROUTER_SECRET", "tr-openrouter-key")
}

// A secret NAME that is present but blank is a broken deploy. Skipping it boots
// a gateway whose key for that provider is "" and which 401s every request to
// it at runtime; the pre-refactor GCP code fetched a secret literally named
// "   " and died 404 at boot. Failing here is louder than both — it happens
// before any network I/O and names the variable.
func TestResolveSecretConfigRejectsWhitespaceOnlyValues(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"QUILL_GCP_PROJECT_ID", "QUILL_GCP_PROJECT_ID"},
		{"QUILL_DEVICE_KEYS_SECRET", "QUILL_DEVICE_KEYS_SECRET"},
		{"QUILL_ANTHROPIC_SECRET", "QUILL_ANTHROPIC_SECRET"},
		{"QUILL_TRUSTEDROUTER_INTERNAL_SECRET", "QUILL_TRUSTEDROUTER_INTERNAL_SECRET"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			validSecretEnv(t)
			t.Setenv(tc.env, " \t\n ")

			_, err := resolveSecretConfig("bootstrap/gcp")
			if err == nil {
				t.Fatalf("%s set to whitespace booted cleanly", tc.env)
			}
			for _, want := range []string{"bootstrap/gcp", tc.want, "whitespace only"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not name %q\n  got: %v", want, err)
				}
			}
		})
	}
}

// An empty value still means "not configured": that is how a container spec
// says "off", and the pre- and post-refactor code agree on it.
func TestResolveSecretConfigTreatsEmptyAsUnset(t *testing.T) {
	validSecretEnv(t)

	cfg, err := resolveSecretConfig("bootstrap/gcp")
	if err != nil {
		t.Fatalf("resolveSecretConfig: %v", err)
	}
	for i, binding := range secretBindings {
		want := ""
		if binding.envs[0] == "QUILL_OPENROUTER_SECRET" {
			want = "tr-openrouter-key"
		}
		if cfg.names[i] != want {
			t.Errorf("%s -> %q, want %q", binding.label, cfg.names[i], want)
		}
	}
}

// The advisor bindings accept a pre-rename spelling; an empty first variable
// must still fall through to it.
func TestResolveSecretConfigFallsThroughToLegacyEnvNames(t *testing.T) {
	validSecretEnv(t)
	t.Setenv("QUILL_SOCRATES_ADVISOR_PROMPT_SECRET", "tr-advisor-prompt")
	t.Setenv("QUILL_SOCRATES_WORKER_PROMPT_SECRET", "tr-advisor-worker-prompt")

	cfg, err := resolveSecretConfig("bootstrap/gcp")
	if err != nil {
		t.Fatalf("resolveSecretConfig: %v", err)
	}
	got := map[string]string{}
	for i, binding := range secretBindings {
		got[binding.label] = cfg.names[i]
	}
	if got["advisor prompt"] != "tr-advisor-prompt" {
		t.Errorf("advisor prompt = %q", got["advisor prompt"])
	}
	if got["advisor worker prompt"] != "tr-advisor-worker-prompt" {
		t.Errorf("advisor worker prompt = %q", got["advisor worker prompt"])
	}
}

// The newer spelling wins when both are set.
func TestResolveSecretConfigPrefersTheCurrentEnvName(t *testing.T) {
	validSecretEnv(t)
	t.Setenv("QUILL_ADVISOR_PROMPT_SECRET", "current")
	t.Setenv("QUILL_SOCRATES_ADVISOR_PROMPT_SECRET", "legacy")

	cfg, err := resolveSecretConfig("bootstrap/gcp")
	if err != nil {
		t.Fatalf("resolveSecretConfig: %v", err)
	}
	for i, binding := range secretBindings {
		if binding.label == "advisor prompt" && cfg.names[i] != "current" {
			t.Errorf("advisor prompt = %q, want the current spelling to win", cfg.names[i])
		}
	}
}

// A deploy with prompt overrides and a control-plane token but no provider key
// has no LLM backend at all. It must fail at boot rather than serve a gateway
// that 500s every request.
func TestResolveSecretConfigRequiresAProviderSecret(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv("QUILL_GCP_PROJECT_ID", "quill-cloud-proxy")
	t.Setenv("QUILL_DEVICE_KEYS_SECRET", "tr-device-keys")
	t.Setenv("QUILL_SYNTH_PANEL_PROMPT_SECRET", "tr-synth-panel")
	t.Setenv("QUILL_TRUSTEDROUTER_INTERNAL_SECRET", "tr-internal")

	if _, err := resolveSecretConfig("bootstrap/gcp"); err == nil ||
		!strings.Contains(err.Error(), "at least one provider secret") {
		t.Fatalf("want the provider guard to fire, got %v", err)
	}
}

// Every binding must write to its OWN field. A copy-paste in a 39-row table is
// how one provider's API key ends up being sent to another provider's endpoint,
// and nothing else in the suite would notice: the fetch would succeed and the
// wrong key would only fail much later, at the upstream.
func TestSecretBindingsAssignDistinctFields(t *testing.T) {
	seen := map[string]string{} // field name -> binding label
	for _, binding := range secretBindings {
		marker := "MARKER-" + binding.label
		var data types.BootstrapData
		binding.assign(&data, marker)

		value := reflect.ValueOf(data)
		var hit []string
		for i := 0; i < value.NumField(); i++ {
			field := value.Field(i)
			fieldName := value.Type().Field(i).Name
			switch field.Kind() {
			case reflect.String:
				if field.String() == marker {
					hit = append(hit, fieldName)
				}
			case reflect.Map:
				for _, key := range field.MapKeys() {
					entry := field.MapIndex(key)
					if entry.Kind() == reflect.String && entry.String() == marker {
						hit = append(hit, fieldName+"["+key.String()+"]")
					}
				}
			case reflect.Slice:
				if field.Type().Elem().Kind() == reflect.Uint8 && string(field.Bytes()) == marker {
					hit = append(hit, fieldName)
				}
			}
		}
		if len(hit) != 1 {
			t.Errorf("%q writes %d fields (%v), want exactly 1", binding.label, len(hit), hit)
			continue
		}
		if other, dup := seen[hit[0]]; dup {
			t.Errorf("%q and %q both write BootstrapData.%s", other, binding.label, hit[0])
		}
		seen[hit[0]] = binding.label
	}
}

// Structural pins on the table itself, so a bad edit is caught here rather than
// three weeks later on one cloud only.
//
// The counts are deliberately exact rather than a lower bound: a >= check would
// not notice a provider being deleted, which is the failure this guards. When
// adding a provider, update BOTH numbers here AND
// tools/azure-seal-bundle.py — TestProviderSecretParityAcrossClouds and
// TestSealerBindingTableMatchesSecretBindings enforce the other two corners of
// that triangle.
func TestSecretBindingsTableIsWellFormed(t *testing.T) {
	if len(secretBindings) != 127 {
		t.Errorf("secretBindings has %d entries, want 127", len(secretBindings))
	}
	providers := 0
	envs := map[string]string{}
	for _, binding := range secretBindings {
		if binding.provider {
			providers++
		}
		if binding.label == "" || binding.assign == nil || len(binding.envs) == 0 {
			t.Errorf("malformed binding %+v", binding.envs)
		}
		for _, env := range binding.envs {
			if other, dup := envs[env]; dup {
				t.Errorf("%s is read by both %q and %q", env, other, binding.label)
			}
			envs[env] = binding.label
		}
	}
	if providers != 115 {
		t.Errorf("%d provider bindings, want 115 — the 'at least one provider' guard counts these", providers)
	}
	if envs["QUILL_NIMBLEWAY_SECRET"] != "nimbleway key" {
		t.Error("Nimbleway secret binding is missing or mislabeled")
	}
	if envs["QUILL_DATABRICKS_UNITY_SECRET"] != "databricks unity token" {
		t.Error("Databricks Unity secret binding is missing or mislabeled")
	}
	if envs["QUILL_BEDROCK_SECRET"] != "Bedrock key" {
		t.Error("Bedrock secret binding is missing or mislabeled")
	}
	if envs["QUILL_NEGBETA_SECRET"] != "Negbeta key" {
		t.Error("Negbeta secret binding is missing or mislabeled")
	}
	if envs["QUILL_LYBER_SECRET"] != "Lyber key" {
		t.Error("Lyber secret binding is missing or mislabeled")
	}
	if err := directproviders.Validate(); err != nil {
		t.Errorf("direct provider secret specs: %v", err)
	}
}

func TestStandbyKeysAloneCannotEnableBootstrap(t *testing.T) {
	validSecretEnv(t)
	t.Setenv("QUILL_OPENROUTER_SECRET", "")
	t.Setenv("QUILL_MINIMAX_STANDBY_SECRET", "minimax-spare")
	t.Setenv("QUILL_FAL_STANDBY_SECRET", "fal-spare")
	if _, err := resolveSecretConfig("bootstrap/azure"); err == nil || !strings.Contains(err.Error(), "at least one provider") {
		t.Fatalf("expected provider guard to reject standby-only configuration, got %v", err)
	}
}

// A secret that EXISTS but whose VALUE is empty must not boot.
//
// resolveSecretConfig already refuses a blank secret NAME, but that guard stops
// at the env var: it says nothing about what the store hands back, so the hole
// it was written to close stayed open one level down. A present-but-empty
// payload produced a gateway with AnthropicAPIKey == "" that 401s every
// Anthropic request at runtime, hours from its cause — the exact failure the
// name-level guard exists to prevent.
//
// This lives in the SHARED test file, with the shared assembly, because both
// clouds have the hole and neither adapter is the right place to fix it. Azure
// is the likelier one: its bundle is a mechanical dump, so one provider whose
// export returns empty yields `"name": ""`, where Secret Manager makes an empty
// payload awkward to create by hand.
func TestAssembleBootstrapDataRejectsAPresentButEmptySecret(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"whitespace only", "   \t\n "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validSecretEnv(t)
			t.Setenv("QUILL_ANTHROPIC_SECRET", "tr-anthropic-key")

			cfg, err := resolveSecretConfig("bootstrap/test")
			if err != nil {
				t.Fatalf("resolveSecretConfig: %v", err)
			}
			resolve := func(_ context.Context, name string) ([]byte, error) {
				if name == "tr-anthropic-key" {
					return []byte(tc.value), nil
				}
				if name == "tr-device-keys" {
					return []byte(`[{"key_hash":"c0ffee","owner":"joseph","device_id":"dev-1"}]`), nil
				}
				return []byte("sk-value"), nil
			}

			data, err := assembleBootstrapData(context.Background(), cfg, "bootstrap/test", resolve)
			if err == nil {
				t.Fatalf("an empty secret value booted cleanly: AnthropicAPIKey=%q", data.AnthropicAPIKey)
			}
			for _, want := range []string{"bootstrap/test", "anthropic key", "tr-anthropic-key", "empty value"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error does not name %q\n  got: %v", want, err)
				}
			}
			// The VALUE is empty, so there is nothing to leak here — but the
			// error must still not quote it back as a value, only as a length.
			if strings.Contains(err.Error(), "sk-value") {
				t.Errorf("error echoed another secret's value: %v", err)
			}
		})
	}
}

// The companion property: a normal value still assembles. Without this, the
// guard above could be satisfied by rejecting everything.
func TestAssembleBootstrapDataAcceptsNormalValues(t *testing.T) {
	validSecretEnv(t)
	t.Setenv("QUILL_ANTHROPIC_SECRET", "tr-anthropic-key")

	cfg, err := resolveSecretConfig("bootstrap/test")
	if err != nil {
		t.Fatalf("resolveSecretConfig: %v", err)
	}
	data, err := assembleBootstrapData(context.Background(), cfg, "bootstrap/test",
		func(_ context.Context, name string) ([]byte, error) {
			if name == "tr-device-keys" {
				return []byte(`[{"key_hash":"c0ffee","owner":"joseph","device_id":"dev-1"}]`), nil
			}
			// Trailing newline: the case the TrimSpace exists for.
			return []byte("sk-" + name + "\n"), nil
		})
	if err != nil {
		t.Fatalf("assembleBootstrapData: %v", err)
	}
	if data.AnthropicAPIKey != "sk-tr-anthropic-key" {
		t.Errorf("AnthropicAPIKey = %q", data.AnthropicAPIKey)
	}
	if data.OpenRouterAPIKey != "sk-tr-openrouter-key" {
		t.Errorf("OpenRouterAPIKey = %q", data.OpenRouterAPIKey)
	}
}

func TestFirstSetEnvErrorNamesTheOffendingVariable(t *testing.T) {
	clearSecretEnv(t)
	t.Setenv("QUILL_ADVISOR_PROMPT_SECRET", "  ")
	t.Setenv("QUILL_SOCRATES_ADVISOR_PROMPT_SECRET", "legacy")

	// The blank value must NOT fall through to the legacy spelling: silently
	// using a different secret than the one the operator named is worse than
	// refusing to boot.
	value, err := firstSetEnv([]string{"QUILL_ADVISOR_PROMPT_SECRET", "QUILL_SOCRATES_ADVISOR_PROMPT_SECRET"})
	if err == nil {
		t.Fatalf("want an error, got value %q", value)
	}
	if !strings.Contains(err.Error(), "QUILL_ADVISOR_PROMPT_SECRET") {
		t.Errorf("error does not name the variable: %v", err)
	}
}

func TestTencentAzureSecretAssembly(t *testing.T) {
	for _, value := range []string{" test-key\n", "", " \t"} {
		t.Run(fmt.Sprintf("length-%d", len(value)), func(t *testing.T) {
			validSecretEnv(t)
			t.Setenv("QUILL_TENCENT_SECRET", "trustedrouter-tencent-tokenhub-api-key")
			cfg, err := resolveSecretConfig("bootstrap/azure")
			if err != nil {
				t.Fatal(err)
			}
			data, err := assembleBootstrapData(t.Context(), cfg, "bootstrap/azure", func(_ context.Context, name string) ([]byte, error) {
				switch name {
				case "tr-device-keys":
					return []byte(`[]`), nil
				case "trustedrouter-tencent-tokenhub-api-key":
					return []byte(value), nil
				default:
					return []byte("other-test-key"), nil
				}
			})
			if strings.TrimSpace(value) == "" {
				if err == nil || !strings.Contains(err.Error(), "Tencent TokenHub key") {
					t.Fatalf("blank Tencent bundle entry must fail: %v", err)
				}
			} else if err != nil || data.ProviderAPIKeys["tencent"] != "test-key" {
				t.Fatalf("Tencent bundle entry was not loaded: %v", err)
			}
		})
	}
}
