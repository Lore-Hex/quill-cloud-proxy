//go:build cloud_gcp && llm_multi

package main

import (
	"errors"
	"os"
)

// Only the production GCP multi image sets the marker; it is not overridable.
// One-shot certificate tasks have their own exact hostname allowlist and never serve.
func configureMeasuredServingProfile() error {
	if os.Getenv("QUILL_GCP_MEASURED_SERVING_PROFILE") == "" {
		return nil
	}
	region := os.Getenv("QUILL_GCP_REGION")
	switch region {
	case "us-central1", "us-east4", "us-west1", "europe-west4":
	default:
		return errors.New("invalid measured serving region")
	}
	if os.Getenv("QUILL_USAGE_HEARTBEAT") != "on" {
		return errors.New("serving requires usage heartbeat")
	}
	if _, set := os.LookupEnv("QUILL_API_HOST"); set {
		return errors.New("serving host override denied")
	}
	if err := os.Setenv("QUILL_ACME_EMAIL", "acme-"+region+"@trustedrouter.com"); err != nil {
		return err
	}
	return os.Setenv("QUILL_API_HOST", "api.quillrouter.com,api-"+region+".quillrouter.com,api.trustedrouter.com,api.allyrouter.com,api.uptimerouter.com,api.nytokenexchange.com")
}
