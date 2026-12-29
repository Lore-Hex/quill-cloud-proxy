package directproviders

const JuiceBaseURL = "https://api.tryjuice.ai/v1"

// GCP extends the shared, AWS-vsock-audited registry with native GCP routes.
// These credentials must not reach the Nitro parent or the Azure sealed bundle.
func GCP() []Spec {
	return append(All(),
		Spec{Provider: "heabsy", BaseURL: "https://api.heabsy.com/v1", SecretEnv: "QUILL_HEABSY_SECRET", SecretName: "trustedrouter-heabsy-api-key", SecretLabel: "Heabsy chat key"},
		Spec{Provider: "refuseless", BaseURL: "https://api.refuseless.com/v1", SecretEnv: "QUILL_REFUSELESS_SECRET", SecretName: "trustedrouter-refuseless-api-key", SecretLabel: "Refuseless chat key"},
		Spec{Provider: "openuncensored", BaseURL: "https://api.openuncensored.com/v1", SecretEnv: "QUILL_OPENUNCENSORED_SECRET", SecretName: "trustedrouter-openuncensored-api-key", SecretLabel: "OpenUncensored chat key"},
		Spec{Provider: "lebrel", BaseURL: "https://attested.lebrel.ai/v1", SecretEnv: "QUILL_LEBREL_SECRET", SecretName: "trustedrouter-lebrel-api-key", SecretLabel: "Lebrel Open chat key"},
		Spec{Provider: "river", BaseURL: "https://api.river.ai/v1", SecretEnv: "QUILL_RIVER_SECRET", SecretName: "trustedrouter-river-api-key", SecretLabel: "River AI key"},
		Spec{Provider: "subquadratic", BaseURL: "https://api.subq.ai/v1", SecretEnv: "QUILL_SUBQUADRATIC_SECRET", SecretName: "trustedrouter-subquadratic-api-key", SecretLabel: "Subquadratic key"},
		Spec{Provider: "general-reasoning", BaseURL: "https://api.gr.inc/v1", SecretEnv: "QUILL_GENERAL_REASONING_SECRET", SecretName: "trustedrouter-general-reasoning-api-key", SecretLabel: "General Reasoning key"},
		Spec{Provider: "onton", BaseURL: "https://2csff3s6ypgymlqa.ontology.onton.com/v1", SecretEnv: "QUILL_ONTON_SECRET", SecretName: "trustedrouter-onton-api-key", SecretLabel: "Onton key"},
		Spec{Provider: "hetzner", BaseURL: "https://inference.hetzner.com/v1", SecretEnv: "QUILL_HETZNER_SECRET", SecretName: "trustedrouter-hetzner-api-key", SecretLabel: "Hetzner inference key"},
		Spec{Provider: "lithosai", BaseURL: "https://api.lithosai.cloud/v1", SecretEnv: "QUILL_LITHOS_SECRET", SecretName: "trustedrouter-lithosai-api-key", SecretLabel: "LithosAI inference key"},
		Spec{Provider: "juice", BaseURL: JuiceBaseURL, MediaOnly: true, SecretEnv: "QUILL_JUICE_SECRET", SecretName: "trustedrouter-juice-api-key", SecretLabel: "Juice design key"},
		Spec{Provider: "perceptron-inc", BaseURL: "https://api.perceptron.inc/v1", SecretEnv: "QUILL_PERCEPTRON_INC_SECRET", SecretName: "trustedrouter-perceptron-inc-api-key", SecretLabel: "Perceptron Inc key"},
		Spec{Provider: "particle", BaseURL: "https://api.particle.ai/v1", SecretEnv: "QUILL_PARTICLE_SECRET", SecretName: "trustedrouter-particle-api-key", SecretLabel: "Particle chat key"},
		Spec{Provider: "primalabs", BaseURL: "https://api.primalabs.ai/v1", SecretEnv: "QUILL_PRIMALABS_SECRET", SecretName: "trustedrouter-primalabs-api-key", SecretLabel: "PrimaLabs chat key"},
		Spec{Provider: "liquid", BaseURL: "https://api.liquid.ai/openai/v1", SecretEnv: "QUILL_LIQUID_SECRET", SecretName: "trustedrouter-liquid-api-key", SecretLabel: "Liquid AI chat key"},
		Spec{Provider: "inference-net", BaseURL: "https://api.inference.net/v1", SecretEnv: "QUILL_INFERENCE_NET_SECRET", SecretName: "trustedrouter-inference-net-api-key", SecretLabel: "Inference.net chat key"},
		Spec{Provider: "doubleword", BaseURL: "https://api.doubleword.ai/v1", SecretEnv: "QUILL_DOUBLEWORD_SECRET", SecretName: "trustedrouter-doubleword-api-key", SecretLabel: "Doubleword organization realtime key"},
	)
}
