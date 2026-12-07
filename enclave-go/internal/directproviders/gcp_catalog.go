package directproviders

const JuiceBaseURL = "https://api.tryjuice.ai/v1"

// GCP extends the shared, AWS-vsock-audited registry with native GCP routes.
// These credentials must not reach the Nitro parent or the Azure sealed bundle.
func GCP() []Spec {
	return append(All(),
		Spec{Provider: "juice", BaseURL: JuiceBaseURL, MediaOnly: true, SecretEnv: "QUILL_JUICE_SECRET", SecretName: "trustedrouter-juice-api-key", SecretLabel: "Juice design key"},
		Spec{Provider: "perceptron-inc", BaseURL: "https://api.perceptron.inc/v1", SecretEnv: "QUILL_PERCEPTRON_INC_SECRET", SecretName: "trustedrouter-perceptron-inc-api-key", SecretLabel: "Perceptron Inc key"},
	)
}
