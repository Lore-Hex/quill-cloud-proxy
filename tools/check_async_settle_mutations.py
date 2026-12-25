#!/usr/bin/env python3
"""PR E and F2c regression mutations on a disposable copy; no git writes."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--shadow-v2-only", action="store_true")
parser.add_argument("--live-path-only", action="store_true")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
work = Path(tempfile.mkdtemp(prefix="pr-e-mutations-", dir=os.environ.get("TMPDIR", "/tmp")))
module = work / "enclave-go"
shutil.copytree(root / "enclave-go", module)
env = dict(os.environ, GOTOOLCHAIN="go1.24.13", GOFLAGS="-mod=mod",
           GOCACHE=os.environ.get("GOCACHE", "/tmp/pr-e-go-build"))
source = "internal/trustedrouter/async_settlement.go"
client = "internal/trustedrouter/client.go"
shadow = "internal/trustedrouter/async_settle_shadow.go"
mutations = [
    ("shadow-on-binds-async", source, "if c.asyncShadow || !c.asyncNegotiate", "if !c.asyncNegotiate", "TestShadowLiteralPins"),
    ("envelope-on-mode-header", client, "req.Header.Set(shadowSettlementHeader, header)", "req.Header.Set(asyncSettlementHeader, header)", "TestShadowHeaderOnlyRetriesRefund"),
    ("trimmed-candidates", shadow, 'delete(body, "billing_snapshot")', 'var snapshot map[string]any; _ = json.Unmarshal(body["billing_snapshot"].(json.RawMessage), &snapshot); snapshot["candidates"] = snapshot["candidates"].([]any)[:1]; body["billing_snapshot"] = snapshot', "TestShadowTransportSizes/43"),
    ("legacy-body-changed", client, '"actual_input_tokens":  usage.InputTokens,', '"actual_input_tokens":  usage.InputTokens + 1,', "TestAsyncOffFrozenMainTranscripts"),
    ("header-differs-across-retries", shadow, "retries.frozen[identity]; ok", "retries.frozen[identity]; ok && false", "TestShadowHeaderOnlyRetriesRefund|TestShadowTransportSizes"),
    ("sanitized-tier-used", "cmd/enclave/main.go", "providerTier = result.Usage.ServiceTier", "providerTier = usage.ServiceTier", "TestShadowProviderStreamPaths"),
    ("refund-charge-nonzero", shadow, "terminal.ChargeMicro = 0", "terminal.ChargeMicro = result.ChargeMicro", "TestShadowFailuresAndRefund"),
    ("failure-variant-recomputes-mode", shadow,
     "encodeShadow(body, shadow.full)", "encodeShadow(body, shadowFullFits(body, len(shadow.raw)))",
     "TestReviewFailureKeepsMode|TestShadowCanonicalSnapshotBoundaries"),
    ("retry-header-keyed-by-authorization-only", shadow,
     "envelopeHash: sha256.Sum256(key), kind: kind", "envelopeHash: sha256.Sum256(key[:0]), kind: \"\"",
     "TestReviewHTTPRetryInterleaving|TestShadowRetryIdentityAndCapacity"),
    # Retain the four additional independent round-1 review mutations in the
    # checked-in driver (25 author rows + 4 review rows + 2 round-2 rows = 31).
    ("off-refund-header", client,
     'req.Header.Set("Content-Type", "application/json")',
     'req.Header.Set("Content-Type", "application/json"); if path == "/internal/gateway/refund" {req.Header.Set(shadowSettlementHeader,"illegal-off-header")}',
     "TestAsyncOffFrozenMainTranscripts"),
    ("sanitized-observation", "cmd/enclave/main.go",
     'usage.ShadowObservation = trustedrouter.ObserveShadowUsage(result.Usage != nil, providerTier)',
     'usage.ShadowObservation = trustedrouter.ObserveShadowUsage(result.Usage != nil, providerTier); if tier,ok:=canonicalServiceTier(providerTier);ok{usage.ShadowObservation = trustedrouter.ObserveShadowUsage(result.Usage != nil,tier)}',
     "TestShadowProviderStreamPaths"),
    ("no-retry-freeze", shadow,
     "retries.frozen[identity] = header", "_ = header",
     "TestShadowHeaderOnlyRetriesRefund|TestShadowTransportSizes"),
    ("trim-retained-hash-only", shadow,
     "requested := billingv1.DefaultEligibility()",
     'if len(raw)>shadowInlineBytes {var trimmed map[string]any;_ = json.Unmarshal(raw,&trimmed);trimmed["candidates"]=trimmed["candidates"].([]any)[:1];b,_:=json.Marshal(trimmed);snapshot,_=billingv1.ParseSnapshot(b)}; requested := billingv1.DefaultEligibility()',
     "TestReviewRetainAllCandidates"),
    ("A_drop_flag", client, "if c.asyncNegotiate && asyncCohort(routeType)",
     "if asyncCohort(routeType)", "TestAsyncAuthorizeNegotiationGuards/false/chat.completions"),
    ("B_non_cohort", client, "if c.asyncNegotiate && asyncCohort(routeType)",
     "if c.asyncNegotiate", "TestAsyncAuthorizeNegotiationGuards/true/messages"),
    ("C_ignore_eligible", source, "|| !bool(a.AsyncEligible)", "",
     "TestAsyncEligibilityAndTicketGuards/not_eligible|TestAsyncExpiryAndUsageFallback/ineligible"),
    ("D_sync_required_accepted", source,
     'asyncLog("sync_required", asyncReason(reply.Data.Reason))\n\t\treturn nil, false, "sync_required"',
     'return &SettleResult{CostMicrodollars: 2, CostMicrodollarsKnown: true}, false, ""',
     "TestAsyncAllSyncRequiredReasons"),
    ("E_changed_retry_payload", source,
     "if first && time.Unix(a.expires, 0).Sub(c.asyncNow()) >= asyncTicketMargin {\n\t\tattemptCtx := retryCtx\n\t\tfor attempt := 1; attempt <= policy.attempts; attempt++ {",
     "if first && time.Unix(a.expires, 0).Sub(c.asyncNow()) >= asyncTicketMargin {\n\t\tattemptCtx := retryCtx\n\t\tfor attempt := 1; attempt <= policy.attempts; attempt++ {\n"
     "if attempt > 1 { raw = []byte(strings.Replace(string(raw), `\"input_tokens\":1`, `\"input_tokens\":2`, 1)) }",
     "TestAsyncResponseDecisionsAndRetryIdentity/server_error"),
    ("F_catalog_reprice", source,
     "evaluation, err := billingv1.Evaluate(a.snapshot, usage.SelectedEndpoint, raw, observed)",
     # Simulate a catalog refresh replacing the signed price program. Keep the
     # final envelope validator: its refusal must also fail the positive test.
     "catalog, _ := billingv1.BuildSnapshot([]billingv1.Endpoint{{ID: usage.SelectedEndpoint, Provider: \"openai\", ModelID: \"catalog/model\", UsageType: \"Credits\", InputMicroPerMillion: 9000000, OutputMicroPerMillion: 9000000, Tiers: []billingv1.EndpointTier{}}}, observed)\n"
     "evaluation, err := billingv1.Evaluate(catalog, usage.SelectedEndpoint, raw, observed)",
     "TestAsyncBuilderAllPositiveBillingCases"),
    ("skip-signature-verification", "internal/receipt/compact_verify.go",
     '!ed25519.Verify(key, parts.SigningInput, parts.Signature)',
     '(!ed25519.Verify(key, parts.SigningInput, parts.Signature) && false)',
     "TestAsyncTicketSignatureVerification/zero_signature"),
    ("legacy-fallback-when-snapshot-sync-available", source,
     'result, hard, err := c.snapshotSyncSettlement(aroundNodesContext(retryCtx), endpoint, raw, hash, a.charge, auth)',
     'result, hard, err := (*SettleResult)(nil), true, errors.New("network")',
     "TestAsyncSnapshotSyncRecovery/finalized_fixture"),
    ("refund-on-cleanup-timeout", "cmd/enclave/main.go",
     'fmt.Fprintln(os.Stderr, "enclave.async_settle event=cleanup_timeout")',
     'deliveredOutput = false; settledBeforeTerminal = false; return nil, fmt.Errorf("provider completion timeout")',
     "TestAsyncStreamFinalFrameJoinAndPendingMetadata/(chat.completions|responses)-cleanup-timeout"),
    ("metadata-after-completed", "internal/adapter/responses.go",
     'if err := writeSettlementMetadata(w, control, result, true); err != nil {\n\t\t\treturn err\n\t\t}\n\n\t\tif err := writeResponseEventSeq(w, seq, terminalEvent.name, terminalEvent.body); err != nil {\n\t\t\treturn err\n\t\t}',
     'if err := writeResponseEventSeq(w, seq, terminalEvent.name, terminalEvent.body); err != nil {\n\t\t\treturn err\n\t\t}\n\t\tif err := writeSettlementMetadata(w, control, result, true); err != nil {\n\t\t\treturn err\n\t\t}',
     "TestAsyncStreamFinalFrameJoinAndPendingMetadata/(responses|responses-stage-d)$"),

    ("drop-ticket-lifetime", "internal/trustedrouter/async_ticket_claims.go",
     " || c.Exp-c.Iat > 300", "",
     "TestAsyncTicketClaimRules/lifetime_301"),
    ("skip-canonical-payload", "internal/trustedrouter/async_ticket_claims.go",
     "!bytes.Equal(canonical, raw)", "(!bytes.Equal(canonical, raw) && false)",
     "TestAsyncTicketClaimRules/payload_whitespace"),
    ("accept-extra-claim", "internal/trustedrouter/async_ticket_claims.go",
     "len(fields) != len(names)", "len(fields) < len(names)",
     "TestAsyncTicketClaimRules/extra_claim"),
    ("metadata-after-incomplete", "internal/adapter/responses.go",
     'if err := writeSettlementMetadata(w, control, result, true); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tif err := writeResponseEventSeq(w, &seq, "response.incomplete", map[string]any{"type": "response.incomplete", "response": response}); err != nil {\n\t\t\t\treturn err\n\t\t\t}',
     'if err := writeResponseEventSeq(w, &seq, "response.incomplete", map[string]any{"type": "response.incomplete", "response": response}); err != nil {\n\t\t\t\treturn err\n\t\t\t}\n\t\t\tif err := writeSettlementMetadata(w, control, result, true); err != nil {\n\t\t\t\treturn err\n\t\t\t}',
     "TestAsyncStageDTerminalOrder/responses"),
    ("retry-finalized-duplicate", source,
     'if resp.StatusCode == http.StatusOK && a.Status == "duplicate" {',
     'if resp.StatusCode == http.StatusOK && a.Status == "duplicate" && false {',
     "TestAsyncFinalizedDuplicate"),

    ("accept-duplicate-without-envelope", source,
     'len(final.Data.Acceptance) != 0 && final.Data.Final == nil',
     'len(final.Data.Acceptance) != 0 && final.Data.Final == nil && false',
     "TestAsyncDuplicateEnvelopeRecovery/(async-v1|sync)/(missing_envelope|null_envelope)"),
    ("skip-issuer-equality", source,
     ' || claims.Iss != c.asyncTicketKeys[kid].issuer',
     ' || (claims.Iss != c.asyncTicketKeys[kid].issuer && false)',
     "TestAsyncTicketIssuerBinding"),
    ("keyring-entry-without-issuer-accepted", source,
     'issuer, encoded, found := strings.Cut(entry, "~")',
     'issuer, encoded, found := strings.Cut(entry, "~"); if !found { issuer, encoded, found = "router-fixture", entry, true }',
     "TestAsyncKeyringMalformedEntries/without_issuer"),
]

shadow_v2 = "internal/trustedrouter/async_settle_shadow_v2.go"
v2_mutations = [
    ("v2-certificate-attached-to-async", shadow_v2, "a.shadowSettlement = &shadowAuthorization{v2: true, exclusion:", "a.async = &asyncAuthorization{ticket: proof}; a.shadowSettlement = &shadowAuthorization{v2: true, exclusion:", "TestShadowV2SendEchoAndMoney"),
    ("v2-settle-body-edited", client, '"actual_input_tokens":  usage.InputTokens,', '"actual_input_tokens":  usage.InputTokens + 1,', "TestShadowV2LegacyBodyLiteral"),
    ("v2-shadow-panic-escapes", shadow, 'result = ctx\n\t\t}', 'result = ctx; panic("mutant escaped diagnostic")\n\t\t}', "TestShadowV2FailureDoesNotEscapeSend"),
    ("v2-retry-header-changes", shadow, "retries.frozen[identity]; ok", "retries.frozen[identity]; ok && false", "TestShadowV2SendEchoAndMoney"),
    ("v2-certificate-reencoded", shadow_v2, '"certificate": e.certificate', '"certificate": base64.RawURLEncoding.EncodeToString([]byte(e.certificate))', "TestShadowV2SendEchoAndMoney"),
    ("v2-snapshot-before-certificate", shadow, 'v2, stop := retainShadowV2(a, req, route)', '_, _ = parseShadowSnapshot(a.BillingSnapshot); v2, stop := retainShadowV2(a, req, route)', "TestShadowV2RetentionOrderGateAndIsolation"),
    ("v2-without-policy", shadow_v2, 'return false, false', 'a.BillingShadowPolicy = json.RawMessage(`"shadow-v2"`)', "TestShadowV2RetentionOrderGateAndIsolation|TestShadowV2OldRouterOracle"),
    ("v2-marker-while-off", client, 'if c.asyncShadow && path == "/internal/gateway/authorize"', 'if path == "/internal/gateway/authorize"', "TestShadowV2MarkerRoutesAndLegacyErrors"),
    ("v2-certificate-synthesized", shadow_v2, 'certificate: proof,', 'certificate: proof + "A",', "TestShadowV2SendEchoAndMoney"),
    ("v2-excluded-carries-usage", shadow_v2, '"variant": "excluded",', '"variant": "excluded", "raw_usage": nil,', "TestShadowV2SendEchoAndMoney"),
    ("v2-certificate-limit-raised", shadow_v2, 'const shadowCertificateBytes = 2048', 'const shadowCertificateBytes = 2049', "TestShadowV2CertificateLimitBeforeDecode"),
]

live_mutations = [
    ("live-off-v2-decode-field", client,
     'BillingShadowPolicy                   json.RawMessage       `json:"-"`',
     'BillingShadowPolicy                   json.RawMessage       `json:"billing_shadow_policy,omitempty"`',
     "TestAsyncLiveMainAllocationClass|TestAsyncLiveFrozenMain/F2-off-huge-v2-fields"),
    ("live-off-v2-exclusion-decode-field", client,
     'BillingShadowExclusion                json.RawMessage       `json:"-"`',
     'BillingShadowExclusion                json.RawMessage       `json:"billing_shadow_exclusion,omitempty"`',
     "TestAsyncLiveMainAllocationClass|TestAsyncLiveFrozenMain/F2-off-huge-v2-fields"),
    ("live-inline-short-circuit-removed", shadow,
     "if len(a.raw) > shadowInlineBytes {\n\t\treturn false\n\t}", "",
     "TestAsyncLiveMainAllocationClass"),
    ("live-wrapper-no-policy", "internal/trustedrouter/spend_lease.go",
     "var out any = &decoded",
     'var out any = &decoded; type shadowAuthorizeWire struct { *Authorization }; if c.asyncShadow { out = &struct { Data shadowAuthorizeWire `json:"data"` }{Data: shadowAuthorizeWire{&decoded.Data}} }',
     "TestAsyncLiveFrozenMain/F4"),
]
capture = "internal/trustedrouter/async_shadow_capture.go"
duplicate_test = "TestAsyncLiveDuplicateFrozenMain"
live_mutations += [
    ("live-capture-discarded-plan-data", "internal/trustedrouter/spend_lease.go",
     "if plan == nil {\n\t\t\tctx = context.WithValue(ctx, shadowCaptureKey{}, capture)",
     "if true {\n\t\t\tctx = context.WithValue(ctx, shadowCaptureKey{}, capture)",
     duplicate_test + "/data"),
    ("live-duplicate-policy-last-wins", capture, "if s.seen&bit != 0 {",
     'if s.seen&bit != 0 && name != "billing_shadow_policy" {', duplicate_test + "/members"),
    ("live-duplicate-exclusion-first-wins", capture, "if s.seen&bit != 0 {",
     'if s.seen&bit != 0 && name == "billing_shadow_exclusion" { break }; if s.seen&bit != 0 {',
     duplicate_test + "/members/excluded/billing_shadow_exclusion"),
    ("live-duplicate-exclusion-last-wins", capture, "if s.seen&bit != 0 {",
     'if s.seen&bit != 0 && name != "billing_shadow_exclusion" {',
     duplicate_test + "/members/excluded/billing_shadow_exclusion"),
    ("live-duplicate-binding-ignored", capture, "if s.seen&bit != 0 {",
     'if s.seen&bit != 0 && name != "billing_shadow_binding" {',
     duplicate_test + "/members/compared/billing_shadow_binding"),
    ("live-policy-raw-cap-plus-one", capture, "b, 6*len(shadowPolicyV2)+2)",
     "b, 6*len(shadowPolicyV2)+3)", "TestShadowV2CaptureExactCaps/billing_shadow_policy"),
    ("live-exclusion-raw-cap-plus-one", capture, "b, 6*shadowCertificateBytes+2)",
     "b, 6*shadowCertificateBytes+3)", "TestShadowV2CaptureExactCaps/billing_shadow_exclusion"),
    ("live-escaped-duplicate-distinct", capture, "key = decodedShadowKey(key)",
     "if len(key) >= 2 { key = key[1:len(key)-1] }", duplicate_test + "/members"),
]


# Decoder identity regressions. Each row is non-equivalent and names a committed
# assertion; the seam divergence needs coordinated edits only in the scratch copy.
identity_test = "TestShadowV2IdentityDecoderDifferential"
identity_senders = "TestShadowV2IdentityDuplicateSenders"
live_mutations += [
    ("live-identity-byte-length-guard", capture,
     "return bytes.EqualFold(key, []byte(name))",
     "return len(key) == len(name) && bytes.EqualFold(key, []byte(name))", identity_test),
    ("live-identity-exact-only", capture,
     "return bytes.EqualFold(key, []byte(name))",
     "return bytes.Equal(key, []byte(name))", identity_test),
    ("live-identity-ascii-only", capture,
     "return bytes.EqualFold(key, []byte(name))",
     "for _, b := range key { if b >= 128 { return false } }; return bytes.EqualFold(key, []byte(name))", identity_test),
    ("live-recognition-folds-duplicates-exact", capture,
     "if s.seen&bit != 0 {",
     "if s.seen&bit != 0 && bytes.Equal(key, []byte(name)) {", identity_senders),
    ("live-duplicate-history-reset-per-data", capture,
     "s.depth++", "if s.depth == 1 && b == '{' { s.seen = 0 }; s.depth++",
     duplicate_test + "/merged"),
    ("live-identity-differs-between-seams", [
        (capture, "type shadowCapture struct {", "type shadowCapture struct { exactOnly bool"),
        (capture, "if shadowMemberEqual(key, name) {",
         "if shadowMemberEqual(key, name) && (!s.exactOnly || bytes.Equal(key, []byte(name))) {"),
        ("internal/trustedrouter/spend_lease.go", "_, _ = capture.Write(wire.Data)",
         "capture.exactOnly = true; _, _ = capture.Write(wire.Data)"),
     ], None, None, identity_senders),
]

for site, option, auth, test in [
    ("embeddings", "invokeOptions[0]", "authorization", "Embeddings"),
    ("decide", "candidate", "authorization", "Decide"),
    ("images", "option", "authorization", "Images"),
    ("provider_stream", "option", "authorization", "Stream"),
    ("video", "route", "auth", "Video"),
]:
    live_mutations.append(("live-recorder-authorized-" + site, "cmd/enclave/" + site + ".go",
        f"{auth}.RecordShadowInvocation({option}.EndpointID, {option}.Provider)",
        f"{auth}.RecordShadowInvocation({auth}.EndpointID, {auth}.Provider)",
        "TestShadowV2Invocation" + test))
# Speech has no candidate walk. Replacing the source with the
# authorized primary is an equivalent mutation (already the production source),
# so do not misreport a no-op as killed. Prove recording and single-route entry.
for site, auth, test in [("speech", "authorization", "Speech")]:
    live_mutations.append(("live-recorder-omitted-" + site, "cmd/enclave/" + site + ".go",
        f"{auth}.RecordShadowInvocation({auth}.EndpointID, {auth}.Provider)", "",
        "TestShadowV2Invocation" + test))

mutations = live_mutations if args.live_path_only else v2_mutations + live_mutations if args.shadow_v2_only else mutations + v2_mutations + live_mutations

def run(test, package="./internal/trustedrouter"):
    packages = package.split()
    return subprocess.run(["go", "test", "-count=1", "-timeout=60s", "-tags",
                           "cloud_gcp,llm_multi", *packages, "-run", test],
                          cwd=module, env=env, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)

baseline = run("^Test(ShadowV2|AsyncLive)" if args.shadow_v2_only or args.live_path_only else "TestAsync|TestShadow|TestReview", "./internal/trustedrouter ./internal/adapter ./cmd/enclave")
(work / "baseline.log").write_text(baseline.stdout)
if baseline.returncode:
    raise SystemExit("Disposable baseline failed: " + str(work))
print("Baseline PASS; evidence: " + str(work), flush=True)
for name, file, old, new, test in mutations:
    changes = [(file, old, new)] if isinstance(file, str) else file
    originals = {}
    primary_file = changes[0][0]
    try:
        for changed_file, before, after in changes:
            path = module / changed_file
            original = path.read_text()
            originals.setdefault(path, original)
            assert original.count(before) == 1, (name, changed_file, original.count(before))
            path.write_text(original.replace(before, after, 1))
        result = run(test, "./cmd/enclave" if primary_file.startswith("cmd/enclave/") or name in ("refund-on-cleanup-timeout", "metadata-after-completed", "sanitized-tier-used", "sanitized-observation") else "./internal/adapter" if name == "metadata-after-incomplete" else "./internal/trustedrouter")
        (work / (name + ".log")).write_text(result.stdout)
        failed = re.findall(r"--- FAIL: ([^\s]+)", result.stdout)
        if result.returncode == 0 or not failed or "[build failed]" in result.stdout:
            raise SystemExit(name + " SURVIVED or failed to compile; see " + str(work))
        print(name + " KILLED by " + ", ".join(failed[:3]), flush=True)
    finally:
        for path, original in originals.items():
            path.write_text(original)

print(f"PASS: {len(mutations)} mutations compiled and were killed by assertions", flush=True)
