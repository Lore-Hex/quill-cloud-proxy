//go:build cloud_gcp && llm_multi

package main

import (
	"os"
	"strings"
	"testing"
)

func TestMeasuredServingProfile(t *testing.T) {
	t.Setenv("QUILL_GCP_MEASURED_SERVING_PROFILE", "v1")
	t.Setenv("QUILL_USAGE_HEARTBEAT", "on")
	t.Setenv("QUILL_GCP_REGION", "us-central1")
	t.Setenv("QUILL_API_HOST", "")
	t.Setenv("QUILL_ACME_EMAIL", "")
	for _, region := range []string{"us-central1", "europe-west4", "us-west1", "us-east4"} {
		t.Setenv("QUILL_GCP_REGION", region)
		if err := os.Unsetenv("QUILL_API_HOST"); err != nil {
			t.Fatal(err)
		}
		if err := configureMeasuredServingProfile(); err != nil {
			t.Fatal(err)
		}
		if got := os.Getenv("QUILL_API_HOST"); !strings.Contains(got, "api-"+region+".quillrouter.com,") || strings.Count(got, ",") != 5 {
			t.Fatal(got)
		}
		if got := os.Getenv("QUILL_ACME_EMAIL"); got != "acme-"+region+"@trustedrouter.com" {
			t.Fatal(got)
		}
	}
	for _, tc := range []struct{ region, heartbeat, host string }{
		{"not-a-serving-region", "on", ""}, {"us-east4", "off", ""}, {"us-east4", "", ""},
		{"us-east4", "on", "example.org"},
	} {
		t.Setenv("QUILL_GCP_REGION", tc.region)
		t.Setenv("QUILL_USAGE_HEARTBEAT", tc.heartbeat)
		t.Setenv("QUILL_API_HOST", tc.host)
		if tc.host == "" {
			if err := os.Unsetenv("QUILL_API_HOST"); err != nil {
				t.Fatal(err)
			}
		}
		if configureMeasuredServingProfile() == nil {
			t.Fatalf("unexpected admission: %+v", tc)
		}
	}
}
