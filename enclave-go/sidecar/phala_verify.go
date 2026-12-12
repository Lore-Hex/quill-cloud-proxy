package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	tdxverify "github.com/google/go-tdx-guest/verify"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

// Phala's gateway (api.redpill.ai) forwards only to upstreams it verifies and
// lists each verification as a session. TrustedRouter verifies the gateway on
// the connection that will carry the prompt, then admits the sessions of
// Phala's own GPU machines, which the request is pinned to.
// Protocol: https://github.com/Dstack-TEE/private-ai-gateway/blob/main/spec/aci.md
const (
	phalaVerificationPolicy = "phala-gateway-tdx-direct-sessions-v1"
	phalaProofTTL           = 2 * time.Minute
	phalaMaxEvidenceBytes   = 2 << 20
	phalaDirectVerifierID   = "private-ai-verifier/phala-direct/v1"
	// Phala's Fast Ethereum KMS, owned by a 2-of-3 Safe. Listed at
	// https://cloud.phala.com/reference-values.
	phalaFastEthereumKMSRoot = "3059301306072a8648ce3d020106082a8648ce3d03010703420004ea1c6e8bc884ba04d64ca8ffe6ceb7d9e23d8e85fb261f31e31dd60bde7a28181ce327c6989d3263a2ca9abbe81dfa218dd7027df22eab479176396b0f4c637e"
)

type phalaVerificationRequest struct {
	Domain         string          `json:"domain"`
	Model          string          `json:"model"`
	Nonce          string          `json:"nonce"`
	TLSFingerprint string          `json:"tls_fingerprint"`
	Attestation    json.RawMessage `json:"attestation"`
	Sessions       json.RawMessage `json:"sessions"`
}

type phalaVerificationResponse struct {
	VerifiedAt time.Time `json:"verified_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Policy     string    `json:"policy"`
	SessionIDs []string  `json:"session_ids"`
}

type phalaGatewayReport struct {
	WorkloadKeysetDigest string `json:"workload_keyset_digest"`
	Attestation          struct {
		WorkloadKeyset json.RawMessage `json:"workload_keyset"`
		ReportData     string          `json:"report_data"`
		Evidence       struct {
			Quote    string `json:"quote"`
			EventLog string `json:"event_log"`
		} `json:"evidence"`
	} `json:"attestation"`
}

type phalaClaim struct {
	Status string `json:"status"`
	Source string `json:"source"`
}

type phalaVerifier struct {
	domains          map[string]bool
	releaseTagPrefix string
	kmsRoot          string
	now              func() time.Time
	verifyQuote      func(string) (*tdxpb.TDQuoteBody, error)
	// sigstore returns the public-good client the custody list check keeps
	// current through TUF.
	sigstore      func() *sigstore.Client
	fetchBundles  func(context.Context, string) ([]json.RawMessage, error)
	verifyRelease func(*sigstore.Client, []byte, string, string) (*phalaGatewayRelease, error)

	// Verified releases by compose hash, reused for defaultReverifyInterval
	// as the Tinfoil check does, to spare Sigstore and GitHub round trips.
	mu    sync.Mutex
	cache map[string]phalaCachedReleases
}

type phalaCachedReleases struct {
	releases []*phalaGatewayRelease
	verified time.Time
}

func newPhalaVerifier(publicSigstore func() *sigstore.Client) *phalaVerifier {
	httpc := &http.Client{Timeout: 20 * time.Second}
	return &phalaVerifier{
		domains:          map[string]bool{"api.redpill.ai": true},
		releaseTagPrefix: phalaStableTagPrefix,
		kmsRoot:          phalaFastEthereumKMSRoot,
		now:              time.Now,
		verifyQuote: func(encoded string) (*tdxpb.TDQuoteBody, error) {
			quote, err := hex.DecodeString(encoded)
			if err != nil || len(quote) == 0 {
				return nil, errors.New("invalid Intel TDX quote encoding")
			}
			return verifyTDXQuote(quote, func(raw []byte) error {
				return tdxverify.RawTdxQuote(raw, newTDXVerificationOptions())
			})
		},
		sigstore: publicSigstore,
		fetchBundles: func(ctx context.Context, composeHash string) ([]json.RawMessage, error) {
			return fetchPhalaReleaseBundles(ctx, httpc, composeHash)
		},
		verifyRelease: verifyPhalaRelease,
		cache:         make(map[string]phalaCachedReleases),
	}
}

func (v *phalaVerifier) verify(ctx context.Context, request *phalaVerificationRequest) (*phalaVerificationResponse, error) {
	if !v.domains[request.Domain] {
		return nil, errors.New("Phala gateway domain is not pinned in this TrustedRouter release")
	}
	if err := v.verifyGateway(ctx, request); err != nil {
		return nil, err
	}
	sessions, err := v.admitSessions(request.Sessions)
	if err != nil {
		return nil, err
	}
	verifiedAt := v.now().UTC()
	return &phalaVerificationResponse{
		VerifiedAt: verifiedAt,
		ExpiresAt:  verifiedAt.Add(phalaProofTTL),
		Policy:     phalaVerificationPolicy,
		SessionIDs: sessions,
	}, nil
}

// verifyGateway checks the attestation report: the quote binds the keyset and
// the nonce, the keyset lists the live TLS key, and the measured workload is a
// signed Stable release with keys from the Fast Ethereum KMS.
func (v *phalaVerifier) verifyGateway(ctx context.Context, request *phalaVerificationRequest) error {
	var report phalaGatewayReport
	if err := json.Unmarshal(request.Attestation, &report); err != nil {
		return fmt.Errorf("decode Phala attestation report: %w", err)
	}
	keyset, err := canonicalJSON(report.Attestation.WorkloadKeyset)
	if err != nil {
		return fmt.Errorf("canonicalize Phala workload keyset: %w", err)
	}
	keysetDigest := sha256.Sum256(keyset)
	digestText := "sha256:" + hex.EncodeToString(keysetDigest[:])
	statement := `{"keyset_digest":"` + digestText + `","nonce":"` + request.Nonce + `","purpose":"aci.report_data.v1"}`
	reportData := sha256.Sum256([]byte(statement))
	if report.WorkloadKeysetDigest != digestText || report.Attestation.ReportData != hex.EncodeToString(reportData[:]) {
		return errors.New("Phala report does not bind the workload keyset and nonce")
	}
	var keys struct {
		NotAfter      int64 `json:"not_after"`
		TLSPublicKeys []struct {
			SPKISHA256 string `json:"spki_sha256"`
			Domain     string `json:"domain"`
		} `json:"tls_public_keys"`
	}
	if err := json.Unmarshal(report.Attestation.WorkloadKeyset, &keys); err != nil {
		return fmt.Errorf("decode Phala workload keyset: %w", err)
	}
	if !time.Unix(keys.NotAfter, 0).After(v.now()) {
		return errors.New("Phala workload keyset has expired")
	}
	listed := false
	for _, key := range keys.TLSPublicKeys {
		listed = listed || (key.Domain == request.Domain && key.SPKISHA256 == request.TLSFingerprint)
	}
	if !listed {
		return errors.New("Phala workload keyset does not list the live TLS key for this domain")
	}

	body, err := v.verifyQuote(report.Attestation.Evidence.Quote)
	if err != nil {
		return fmt.Errorf("Phala gateway quote: %w", err)
	}
	if !bytes.Equal(body.GetReportData(), append(reportData[:], make([]byte, 32)...)) {
		return errors.New("Phala gateway quote does not bind the report")
	}
	var events []nearAIRuntimeEvent
	if err := json.Unmarshal([]byte(report.Attestation.Evidence.EventLog), &events); err != nil {
		return fmt.Errorf("decode Phala gateway event log: %w", err)
	}
	rtmr3, launch, err := replayPhalaGatewayRuntimeEvents(events)
	if err != nil {
		return err
	}
	if len(body.GetRtmrs()) != 4 || !bytes.Equal(body.GetRtmrs()[3], rtmr3) || !matchesDstackMRConfigV3(body.GetMrConfigId(), launch) {
		return errors.New("Phala gateway quote does not bind its launch events")
	}
	if launch.keyProviderID != v.kmsRoot {
		return errors.New("Phala gateway keys come from a KMS outside the accepted policy")
	}
	releases, err := v.releases(ctx, launch.composeHash)
	if err != nil {
		return err
	}
	// A compose hash can belong to several signed releases, for example under
	// another app ID or OS. One must match this launch.
	err = errors.New("Phala gateway app differs from its signed releases")
	for _, release := range releases {
		if release.App.AppID == launch.appID {
			if err = verifyDstackBoot("Phala gateway", body, &release.OS, rtmr3); err == nil {
				return nil
			}
		}
	}
	return err
}

func (v *phalaVerifier) releases(ctx context.Context, composeHash string) ([]*phalaGatewayRelease, error) {
	v.mu.Lock()
	cached, ok := v.cache[composeHash]
	v.mu.Unlock()
	if ok && v.now().Sub(cached.verified) < defaultReverifyInterval {
		return cached.releases, nil
	}
	bundles, err := v.fetchBundles(ctx, composeHash)
	if err != nil {
		return nil, err
	}
	var releases []*phalaGatewayRelease
	err = errors.New("no signed Phala gateway release for this compose hash")
	for _, bundle := range bundles {
		release, verifyErr := v.verifyRelease(v.sigstore(), bundle, composeHash, v.releaseTagPrefix)
		if verifyErr != nil {
			err = verifyErr
			continue
		}
		releases = append(releases, release)
	}
	if len(releases) == 0 {
		return nil, err
	}
	v.mu.Lock()
	v.cache[composeHash] = phalaCachedReleases{releases: releases, verified: v.now()}
	v.mu.Unlock()
	return releases, nil
}

// phalaLaunch is what the replayed RTMR3 log records about the launch.
type phalaLaunch struct {
	appID, composeHash, instanceID, gpuPolicyHash string
	keyProvider, keyProviderID                    string
	initScriptHashes                              []string
}

// replayPhalaGatewayRuntimeEvents replays RTMR3 and reads the launch events
// it binds. The gateway records no events after system-ready.
func replayPhalaGatewayRuntimeEvents(events []nearAIRuntimeEvent) ([]byte, *phalaLaunch, error) {
	register := make([]byte, 48)
	launch := &phalaLaunch{initScriptHashes: []string{}}
	ready := false
	for _, event := range events {
		if event.IMR != 3 {
			continue // Boot registers are checked against the release's measurements.
		}
		payload, err := hex.DecodeString(event.EventPayload)
		if ready || err != nil || event.EventType != 0x08000001 {
			return nil, nil, errors.New("Phala gateway runtime event sequence is invalid")
		}
		switch event.Event {
		case "app-id":
			launch.appID = event.EventPayload
		case "compose-hash":
			launch.composeHash = event.EventPayload
		case "instance-id":
			launch.instanceID = event.EventPayload
		case "gpu-policy-hash":
			launch.gpuPolicyHash = event.EventPayload
		case "init-script-hash":
			launch.initScriptHashes = append(launch.initScriptHashes, event.EventPayload)
		case "key-provider":
			var provider struct{ Name, ID string }
			if err := json.Unmarshal(payload, &provider); err != nil {
				return nil, nil, errors.New("Phala gateway key provider is invalid")
			}
			launch.keyProvider, launch.keyProviderID = provider.Name, strings.ToLower(provider.ID)
		case "system-ready":
			ready = true
		}
		register = extendDstackRTMR3(register, event.EventType, event.Event, payload)
	}
	if !ready || launch.composeHash == "" || launch.keyProvider != "kms" {
		return nil, nil, errors.New("Phala gateway launch events are incomplete")
	}
	return register, launch, nil
}

// matchesDstackMRConfigV3 reports whether MRCONFIGID is dstack 0.6's version 3:
// SHA256("dstack-mr-config-v3:\x00" || JCS(launch document)). The document may
// omit its optional fields, and the guest refuses to boot if a value it names
// differs from what it measured, so each subset of the measured values is
// tried. Source: Dstack-TEE/dstack, MrConfig version 3.
func matchesDstackMRConfigV3(actual []byte, launch *phalaLaunch) bool {
	if len(actual) != 48 || actual[0] != 3 || !bytes.Equal(actual[33:], make([]byte, 15)) {
		return false
	}
	optional := map[string]any{"init_script_hashes": launch.initScriptHashes, "key_provider_id": launch.keyProviderID}
	if launch.appID != "" {
		optional["app_id"] = launch.appID
	}
	if launch.gpuPolicyHash != "" {
		optional["gpu_policy_hash"] = launch.gpuPolicyHash
	}
	names := make([]string, 0, len(optional))
	for name := range optional {
		names = append(names, name)
	}
	for mask := 0; mask < 1<<len(names); mask++ {
		document := map[string]any{"version": 3, "compose_hash": launch.composeHash, "key_provider": launch.keyProvider}
		if launch.instanceID != "" {
			document["instance_id"] = launch.instanceID
		}
		for index, name := range names {
			if mask&(1<<index) != 0 {
				document[name] = optional[name]
			}
		}
		encoded, err := json.Marshal(document) // Sorted keys, compact: JCS for this document.
		if err != nil {
			return false
		}
		digest := sha256.Sum256(append([]byte("dstack-mr-config-v3:\x00"), encoded...))
		if bytes.Equal(digest[:], actual[1:33]) {
			return true
		}
	}
	return false
}

// admitSessions returns the listed sessions of Phala's own machines whose
// claims meet the policy. The list came over the verified gateway connection.
func (v *phalaVerifier) admitSessions(raw json.RawMessage) ([]string, error) {
	var list struct {
		Sessions []struct {
			SessionID  string `json:"session_id"`
			VerifierID string `json:"verifier_id"`
			Claims     struct {
				TEEAttested              phalaClaim `json:"tee_attested"`
				TCBUpToDate              phalaClaim `json:"tcb_up_to_date"`
				OSKnownGood              phalaClaim `json:"os_known_good"`
				NoUnattestedAccelerators phalaClaim `json:"no_unattested_accelerators"`
				Extra                    struct {
					KMSRoot string `json:"kms_root_ca_public_key"`
				} `json:"extra"`
			} `json:"claims"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode Phala session list: %w", err)
	}
	var admitted []string
	for _, session := range list.Sessions {
		claims := session.Claims
		if session.VerifierID == phalaDirectVerifierID &&
			claims.TEEAttested == (phalaClaim{Status: "asserted", Source: "hardware_proven"}) &&
			claims.TCBUpToDate.Status == "asserted" && claims.OSKnownGood.Status == "asserted" &&
			claims.NoUnattestedAccelerators.Status == "asserted" && claims.Extra.KMSRoot == v.kmsRoot {
			admitted = append(admitted, session.SessionID)
		}
	}
	if len(admitted) == 0 {
		return nil, errors.New("no Phala machine session for this model meets the policy")
	}
	return admitted, nil
}
