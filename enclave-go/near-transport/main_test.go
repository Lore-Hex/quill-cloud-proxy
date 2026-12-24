package main

import (
	"context"
	near "github.com/nearai/inference-sdk/go"
	"io"
	"net/http"
	"strings"
	"testing"
)

const chunk = `data: {"model":"z-ai/glm-5.3-flash","id":"test","choices":[{"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}` + "\n\n"
const done = "data: [DONE]\n\n"
const salt = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const request = `{"model":"z-ai/glm-5.3-flash","stream":true,"cache_salt":"` + salt + `"}`

type fakeSession struct {
	calls    int
	response string
	proof    near.VerifiedCompletionResult
}

func (f *fakeSession) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls++
	if r.Method != "POST" || r.URL.String() != endpoint || r.GetBody != nil {
		return nil, refused
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(f.response))}, nil
}
func (f *fakeSession) VerifyResponse(_ context.Context, id string) (near.VerifiedCompletionResult, error) {
	if id != "test" {
		return near.VerifiedCompletionResult{}, refused
	}
	return f.proof, nil
}
func TestSignedStream(t *testing.T) {
	for _, tc := range []struct {
		name, body, response, kind, compose string
		sends                               int
		pass                                bool
	}{
		{"good", request, chunk + done, "provider_tee", worker, 1, true},
		{"missing namespace", strings.Replace(request, "cache_salt", "other", 1), chunk + done, "provider_tee", worker, 0, false},
		{"short namespace", strings.Replace(request, salt, "ab", 1), chunk + done, "provider_tee", worker, 0, false},
		{"invalid namespace", strings.Replace(request, salt, strings.Repeat("x", 64), 1), chunk + done, "provider_tee", worker, 0, false},
		{"gateway-only", request, chunk + done, "gateway", worker, 1, false},
		{"receipt from another deployment", request, chunk + done, "provider_tee", gateway, 1, false},
		{"wrong model", strings.Replace(request, model, "other", 1), chunk + done, "provider_tee", worker, 0, false},
		{"missing usage", request, strings.Replace(chunk, "usage", "omitted", 1) + done, "provider_tee", worker, 1, false},
		{"usage mismatch", request, strings.Replace(chunk, "tokens\":3", "tokens\":7", 1) + done, "provider_tee", worker, 1, false},
		{"response model", request, strings.Replace(chunk, model, "other", 1) + done, "provider_tee", worker, 1, false},
		{"truncated", request, chunk, "provider_tee", worker, 1, false},
		{"extra", request, chunk + done + chunk, "provider_tee", worker, 1, false},
		{"error", request, "data: {\"error\":{}}\n\n" + chunk + done, "provider_tee", worker, 1, false},
		{"wrong ID", request, strings.Replace(chunk, "test", "other", 1) + done, "provider_tee", worker, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a near.VerifiedAttestation
			a.Deployment.RuntimeMeasurements.ComposeHash = tc.compose
			s := &fakeSession{response: tc.response, proof: near.VerifiedCompletionResult{ID: "test", SignatureKind: tc.kind, Attestations: []near.VerifiedAttestation{a}}}
			data, err := invoke(t.Context(), s, []byte(tc.body))
			if s.calls != tc.sends || (err == nil) != tc.pass || (!tc.pass && len(data) > 0) || (tc.pass && string(data) != chunk+done) {
				t.Fatalf("calls=%d err=%v bytes=%d", s.calls, err, len(data))
			}
		})
	}
}

// The receipt must be for this answer and name one worker of the dedicated host.
func TestReceiptNamesOneDedicatedWorker(t *testing.T) {
	var dedicated near.VerifiedAttestation
	dedicated.Deployment.RuntimeMeasurements.ComposeHash = worker
	for name, tc := range map[string]struct {
		id      string
		workers []near.VerifiedAttestation
		pass    bool
	}{
		"one worker":     {"test", []near.VerifiedAttestation{dedicated}, true},
		"no worker":      {"test", nil, false},
		"two workers":    {"test", []near.VerifiedAttestation{dedicated, dedicated}, false},
		"another answer": {"other", []near.VerifiedAttestation{dedicated}, false},
	} {
		s := &fakeSession{response: chunk + done, proof: near.VerifiedCompletionResult{ID: tc.id, SignatureKind: "provider_tee", Attestations: tc.workers}}
		if data, err := invoke(t.Context(), s, []byte(request)); (err == nil) != tc.pass || (len(data) > 0) != tc.pass {
			t.Errorf("%s: err=%v, %d bytes", name, err, len(data))
		}
	}
}

func TestGatewayReleasePin(t *testing.T) {
	verify := options("synthetic", nil, reviewDay).GatewayVerification.DeploymentVerifier
	var deployment near.MeasuredDeployment
	deployment.RuntimeMeasurements.ComposeHash = "a01a501d51f8f4873c6498fe1bf895d545af7146d4dbff3c4d8ef10b4920b790"
	if verify(t.Context(), deployment) != nil {
		t.Fatal("reviewed Cloud API deployment refused")
	}
	deployment.RuntimeMeasurements.ComposeHash = "38f2b5bb0a6d02b3639073dd833913122dc43fc30afcb874c23ad60db7c895c1"
	if verify(t.Context(), deployment) == nil {
		t.Fatal("superseded Cloud API deployment accepted")
	}
}

func TestPolicyCannotDowngrade(t *testing.T) {
	o := options("synthetic", nil, reviewDay)
	if !o.E2EE || o.E2EEVersion != near.E2EEVersion4 || o.ModelKeyMode != "ephemeral" || o.DisableTLSBinding || o.MaxRetries != 0 || !o.ModelVerification.Policy.RequireGPUEvidence || o.GoldenMeasurements == nil {
		t.Fatal("insecure transport")
	}
	for _, v := range []near.VerificationOptions{o.ModelVerification, o.GatewayVerification} {
		if len(v.Policy.AcceptedTCBStatuses) != 1 || v.Policy.AcceptedTCBStatuses[0] != "UpToDate" {
			t.Fatal("TCB policy")
		}
	}
	var d near.MeasuredDeployment
	if o.GatewayVerification.DeploymentVerifier(t.Context(), d) == nil || dedicated(reviewDay)(t.Context(), model, d) == nil {
		t.Fatal("unknown deployment accepted")
	}
	d.RuntimeMeasurements.ComposeHash = worker
	d.RuntimeMeasurements.InstanceID = instance
	d.ComposeManager = &near.VerifiedComposeManagerAttestation{TCBStatus: "UpToDate"}
	if dedicated(reviewDay)(t.Context(), model, d) == nil {
		t.Fatal("unreviewed history")
	}
	if _, err := o.GoldenMeasurements.Verify(t.Context(), near.VerifiedAttestation{}, nil); err == nil {
		t.Fatal("gateway with no workers")
	}
}
