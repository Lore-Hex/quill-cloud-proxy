package cstoken

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestVerifyAcceptsAProductionShapedToken(t *testing.T) {
	verifier, keys := testVerifier(t)
	got, err := verifier.Verify(t.Context(), goodToken(t), testAudience)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	issued := testNow.Add(-10 * time.Second)
	want := Claims{
		ImageDigest:   testDigest,
		Nonce:         testNonce,
		Audience:      testAudience,
		IssuedAt:      issued,
		ExpiresAt:     issued.Add(time.Hour),
		ProjectNumber: testPolicy.ProjectNumber,
		InstanceID:    testInstance,
		Zone:          testZone,
		HWModel:       "GCP_INTEL_TDX",
	}
	if got != want {
		t.Fatalf("claims = %+v, want %+v", got, want)
	}
	if lookups := keys.lookups.Load(); lookups != 1 {
		t.Fatalf("key lookups = %d, want 1", lookups)
	}
}

func TestVerifyAcceptsTheShapesTheRulesAllow(t *testing.T) {
	nonceHex := hex.EncodeToString(testNonce[:])
	for _, tc := range []struct {
		name   string
		header func(header map[string]any)
		change func(claims map[string]any)
	}{
		{name: "audience as a list of one", change: func(c map[string]any) { c["aud"] = []any{testAudience} }},
		{name: "nonce as a list of one", change: func(c map[string]any) { c["eat_nonce"] = []any{nonceHex} }},
		{name: "no nbf", change: func(c map[string]any) { delete(c, "nbf") }},
		{name: "no typ in the header", header: func(h map[string]any) { delete(h, "typ") }},
		{name: "typ of another value", header: func(h map[string]any) { h["typ"] = "at+jwt" }},
		{name: "typ in lower case", header: func(h map[string]any) { h["typ"] = "jwt" }},
		{name: "typ as a number", header: func(h map[string]any) { h["typ"] = 1 }},
		{name: "typ as null", header: func(h map[string]any) { h["typ"] = nil }},
		{name: "typ as an object", header: func(h map[string]any) { h["typ"] = map[string]any{"kind": "jwt"} }},
		{name: "claims this package does not know", change: func(c map[string]any) {
			c["tdx"] = map[string]any{"gcp_attester_tcb_status": "UpToDate"}
			submod(c, "gce")["instance_group"] = "gateway-us-central1"
		}},
		{name: "STABLE alone", change: func(c map[string]any) {
			submod(c, "confidential_space")["support_attributes"] = []any{"STABLE"}
		}},
		{name: "several service accounts", change: func(c map[string]any) {
			c["google_service_accounts"] = []any{"first@example-project.iam.gserviceaccount.com", testPolicy.ServiceAccount}
		}},
		{name: "AMD SEV", change: func(c map[string]any) { c["hwmodel"] = "GCP_AMD_SEV" }},
		{name: "AMD SEV-ES", change: func(c map[string]any) { c["hwmodel"] = "GCP_AMD_SEV_ES" }},
		{name: "no zone", change: func(c map[string]any) { delete(submod(c, "gce"), "zone") }},
		{name: "expires in one second", change: func(c map[string]any) { c["exp"] = testNow.Unix() + 1 }},
		{name: "issued exactly 60 seconds ahead", change: func(c map[string]any) {
			c["iat"] = testNow.Unix() + 60
			c["nbf"] = testNow.Unix() - 10
		}},
		{name: "not valid before exactly 60 seconds ahead", change: func(c map[string]any) { c["nbf"] = testNow.Unix() + 60 }},
		{name: "issued exactly two hours ago", change: func(c map[string]any) {
			c["iat"] = testNow.Unix() - 7200
			c["nbf"] = testNow.Unix() - 7200
		}},
		{name: "a list nested as deep as the limit", change: func(c map[string]any) { c["pad"] = nestedLists(maxJSONDepth - 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header, claims := goodHeader(), goodClaims()
			if tc.header != nil {
				tc.header(header)
			}
			if tc.change != nil {
				tc.change(claims)
			}
			verifier, _ := testVerifier(t)
			got, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), header, claims), testAudience)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got.ImageDigest != testDigest || got.Nonce != testNonce || got.Audience != testAudience {
				t.Fatalf("claims = %+v", got)
			}
		})
	}
}

// nestedLists returns a list inside a list, levels deep. As the value of a
// top-level claim its innermost list sits at that depth.
func nestedLists(levels int) any {
	var value any = []any{}
	for i := 1; i < levels; i++ {
		value = []any{value}
	}
	return value
}

func TestVerifyRefusesEachBrokenClaimRule(t *testing.T) {
	nonceHex := hex.EncodeToString(testNonce[:])
	otherNonce := strings.Repeat("1b", 32)
	otherDigest := "sha256:" + strings.Repeat("77", 32)
	now := testNow.Unix()
	set := func(name string, value any) func(map[string]any) {
		return func(c map[string]any) { c[name] = value }
	}
	drop := func(name string) func(map[string]any) {
		return func(c map[string]any) { delete(c, name) }
	}
	in := func(submodName, name string, value any) func(map[string]any) {
		return func(c map[string]any) { submod(c, submodName)[name] = value }
	}
	dropIn := func(submodName, name string) func(map[string]any) {
		return func(c map[string]any) { delete(submod(c, submodName), name) }
	}

	for _, tc := range []struct {
		name   string
		change func(claims map[string]any)
		want   string
	}{
		// iss
		{"issuer with a trailing slash", set("iss", testPolicy.Issuer+"/"), ReasonIssuer},
		{"another issuer", set("iss", "https://accounts.google.com"), ReasonIssuer},
		{"issuer in upper case", set("iss", strings.ToUpper(testPolicy.Issuer)), ReasonIssuer},
		{"issuer with a space after it", set("iss", testPolicy.Issuer+" "), ReasonIssuer},
		{"issuer as a list", set("iss", []any{testPolicy.Issuer}), ReasonIssuer},
		{"no issuer", drop("iss"), ReasonIssuer},
		{"issuer only under submods", func(c map[string]any) {
			delete(c, "iss")
			submod(c, "gce")["iss"] = testPolicy.Issuer
		}, ReasonIssuer},

		// aud
		{"the other custody audience", set("aud", "trustedrouter-sealing-key-v1"), ReasonAudience},
		{"the public route's audience", set("aud", "quill-cloud"), ReasonAudience},
		{"audience with a longer name", set("aud", testAudience+"x"), ReasonAudience},
		{"audience in upper case", set("aud", strings.ToUpper(testAudience)), ReasonAudience},
		{"two audiences, the expected one first", set("aud", []any{testAudience, "quill-cloud"}), ReasonAudience},
		{"two audiences, the expected one last", set("aud", []any{"quill-cloud", testAudience}), ReasonAudience},
		{"the expected audience twice", set("aud", []any{testAudience, testAudience}), ReasonAudience},
		{"a list of one other audience", set("aud", []any{"quill-cloud"}), ReasonAudience},
		{"an empty list of audiences", set("aud", []any{}), ReasonAudience},
		{"the audience inside two lists", set("aud", []any{[]any{testAudience}}), ReasonAudience},
		{"audience as a number", set("aud", 7), ReasonAudience},
		{"no audience", drop("aud"), ReasonAudience},

		// exp, iat, nbf
		{"expired one second ago", set("exp", now-1), ReasonExpired},
		{"expires this very second", set("exp", now), ReasonExpired},
		{"issued 61 seconds ahead", func(c map[string]any) {
			c["iat"] = now + 61
			c["nbf"] = now - 10
		}, ReasonNotYetValid},
		{"not valid before 61 seconds ahead", set("nbf", now+61), ReasonNotYetValid},
		{"issued two hours and one second ago", func(c map[string]any) {
			c["iat"] = now - 7201
			c["nbf"] = now - 7201
		}, ReasonTooOld},
		{"no exp", drop("exp"), ReasonMalformed},
		{"no iat", drop("iat"), ReasonMalformed},
		{"exp as a string", set("exp", "1796126400"), ReasonMalformed},
		{"exp with a fraction", set("exp", json.Number("1796126400.5")), ReasonMalformed},
		{"exp with an exponent", set("exp", json.Number("1.8e9")), ReasonMalformed},
		{"exp with thirteen digits", set("exp", json.Number("1796126400000")), ReasonMalformed},
		{"iat below zero", set("iat", -1), ReasonMalformed},
		{"iat as true", set("iat", true), ReasonMalformed},
		{"nbf as a string", set("nbf", "0"), ReasonMalformed},
		{"nbf as null", set("nbf", nil), ReasonMalformed},

		// eat_nonce
		{"two nonces", set("eat_nonce", []any{nonceHex, otherNonce}), ReasonNonce},
		{"the same nonce twice", set("eat_nonce", []any{nonceHex, nonceHex}), ReasonNonce},
		{"three nonces, as the public route sends", set("eat_nonce", []any{otherNonce, otherNonce, nonceHex}), ReasonNonce},
		{"an empty list of nonces", set("eat_nonce", []any{}), ReasonNonce},
		{"the nonce inside two lists", set("eat_nonce", []any{[]any{nonceHex}}), ReasonNonce},
		{"no nonce", drop("eat_nonce"), ReasonNonce},
		{"nonce in upper case", set("eat_nonce", strings.ToUpper(nonceHex)), ReasonNonce},
		{"nonce two digits short", set("eat_nonce", nonceHex[:62]), ReasonNonce},
		{"nonce one digit short", set("eat_nonce", nonceHex[:63]), ReasonNonce},
		{"nonce one digit long", set("eat_nonce", nonceHex+"0"), ReasonNonce},
		{"nonce with a letter past f", set("eat_nonce", nonceHex[:63]+"g"), ReasonNonce},
		{"nonce with a space", set("eat_nonce", nonceHex[:63]+" "), ReasonNonce},
		{"nonce as a number", set("eat_nonce", 7), ReasonNonce},
		{"nonce only under submods", func(c map[string]any) {
			delete(c, "eat_nonce")
			submod(c, "container")["eat_nonce"] = nonceHex
		}, ReasonNonce},
		{"nonce only under the name nonces", func(c map[string]any) {
			delete(c, "eat_nonce")
			c["nonces"] = []any{nonceHex}
		}, ReasonNonce},

		// swname, dbgstat, support_attributes
		{"a plain GCE image", set("swname", "GCE"), ReasonNotProduction},
		{"swname in lower case", set("swname", "confidential_space"), ReasonNotProduction},
		{"swname as a list", set("swname", []any{"CONFIDENTIAL_SPACE"}), ReasonNotProduction},
		{"no swname", drop("swname"), ReasonNotProduction},
		{"swname only under submods", func(c map[string]any) {
			delete(c, "swname")
			submod(c, "confidential_space")["swname"] = "CONFIDENTIAL_SPACE"
		}, ReasonNotProduction},
		{"debug image", set("dbgstat", "enabled"), ReasonDebug},
		{"dbgstat with another word for off", set("dbgstat", "disabled"), ReasonDebug},
		{"dbgstat in upper case", set("dbgstat", "DISABLED-SINCE-BOOT"), ReasonDebug},
		{"dbgstat as false", set("dbgstat", false), ReasonDebug},
		{"no dbgstat", drop("dbgstat"), ReasonDebug},
		{"dbgstat only under submods", func(c map[string]any) {
			delete(c, "dbgstat")
			submod(c, "confidential_space")["dbgstat"] = "disabled-since-boot"
		}, ReasonDebug},
		{"image that is only usable", in("confidential_space", "support_attributes", []any{"USABLE"}), ReasonNotProduction},
		{"experimental image", in("confidential_space", "support_attributes", []any{"EXPERIMENTAL"}), ReasonNotProduction},
		{"no support attribute", in("confidential_space", "support_attributes", []any{}), ReasonNotProduction},
		{"stable in lower case", in("confidential_space", "support_attributes", []any{"stable"}), ReasonNotProduction},
		{"STABLE as part of a longer word", in("confidential_space", "support_attributes", []any{"UNSTABLE", "STABLE_SOON"}), ReasonNotProduction},
		{"STABLE as a string, not a list", in("confidential_space", "support_attributes", "STABLE"), ReasonNotProduction},
		{"STABLE beside a number", in("confidential_space", "support_attributes", []any{"STABLE", 7}), ReasonNotProduction},
		{"no support_attributes", dropIn("confidential_space", "support_attributes"), ReasonNotProduction},
		{"support_attributes only at the top", func(c map[string]any) {
			delete(submod(c, "confidential_space"), "support_attributes")
			c["support_attributes"] = []any{"STABLE"}
		}, ReasonNotProduction},
		{"support_attributes only under another submod", func(c map[string]any) {
			delete(submod(c, "confidential_space"), "support_attributes")
			submod(c, "container")["support_attributes"] = []any{"STABLE"}
		}, ReasonNotProduction},
		{"no submods", drop("submods"), ReasonNotProduction},
		{"submods as a list", set("submods", []any{}), ReasonNotProduction},

		// hwmodel
		{"a VM without memory encryption", set("hwmodel", "GCP_SHIELDED_VM"), ReasonHardware},
		{"an unlisted hardware model", set("hwmodel", "GCP_OTHER"), ReasonHardware},
		{"Intel TDX without the GCP in front", set("hwmodel", "INTEL_TDX"), ReasonHardware},
		{"AMD SEV-SNP, which no instance of the fleet runs", set("hwmodel", "GCP_AMD_SEV_SNP"), ReasonHardware},
		{"a listed hardware model with a space", set("hwmodel", "GCP_INTEL_TDX "), ReasonHardware},
		{"hardware model in lower case", set("hwmodel", "gcp_intel_tdx"), ReasonHardware},
		{"hardware model as a list", set("hwmodel", []any{"GCP_INTEL_TDX"}), ReasonHardware},
		{"no hardware model", drop("hwmodel"), ReasonHardware},
		{"hardware model only under submods", func(c map[string]any) {
			delete(c, "hwmodel")
			submod(c, "gce")["hwmodel"] = "GCP_INTEL_TDX"
		}, ReasonHardware},

		// submods.gce.project_number
		{"another project", in("gce", "project_number", "100000000002"), ReasonProject},
		{"project number as a JSON number", in("gce", "project_number", 100000000001), ReasonProject},
		{"project number with a space", in("gce", "project_number", testPolicy.ProjectNumber+" "), ReasonProject},
		{"no project number", dropIn("gce", "project_number"), ReasonProject},
		{"project number only at the top", func(c map[string]any) {
			delete(submod(c, "gce"), "project_number")
			c["project_number"] = testPolicy.ProjectNumber
		}, ReasonProject},
		{"project id where the number belongs", func(c map[string]any) {
			gce := submod(c, "gce")
			gce["project_id"] = testPolicy.ProjectNumber
			gce["project_number"] = "example-project"
		}, ReasonProject},
		{"no gce submod", func(c map[string]any) { delete(c["submods"].(map[string]any), "gce") }, ReasonProject},

		// google_service_accounts
		{"another service account", set("google_service_accounts", []any{"other@example-project.iam.gserviceaccount.com"}), ReasonServiceAccount},
		{"service account in upper case", set("google_service_accounts", []any{strings.ToUpper(testPolicy.ServiceAccount)}), ReasonServiceAccount},
		{"service account as part of a longer name", set("google_service_accounts", []any{"x" + testPolicy.ServiceAccount, testPolicy.ServiceAccount + ".example"}), ReasonServiceAccount},
		{"service account as a string, not a list", set("google_service_accounts", testPolicy.ServiceAccount), ReasonServiceAccount},
		{"service account beside a number", set("google_service_accounts", []any{testPolicy.ServiceAccount, 7}), ReasonServiceAccount},
		{"service account inside two lists", set("google_service_accounts", []any{[]any{testPolicy.ServiceAccount}}), ReasonServiceAccount},
		{"no service accounts listed", set("google_service_accounts", []any{}), ReasonServiceAccount},
		{"no google_service_accounts", drop("google_service_accounts"), ReasonServiceAccount},
		{"service accounts only under submods", func(c map[string]any) {
			delete(c, "google_service_accounts")
			submod(c, "gce")["google_service_accounts"] = []any{testPolicy.ServiceAccount}
		}, ReasonServiceAccount},

		// submods.container.image_digest
		{"digest one digit short", in("container", "image_digest", testDigest[:len(testDigest)-1]), ReasonDigest},
		{"digest one digit long", in("container", "image_digest", testDigest+"0"), ReasonDigest},
		{"digest in upper case", in("container", "image_digest", "sha256:"+strings.Repeat("5A", 32)), ReasonDigest},
		{"digest with a letter past f", in("container", "image_digest", "sha256:"+strings.Repeat("5g", 32)), ReasonDigest},
		{"digest of another algorithm", in("container", "image_digest", "sha512:"+strings.Repeat("5a", 32)), ReasonDigest},
		{"digest with the algorithm in upper case", in("container", "image_digest", "SHA256:"+strings.Repeat("5a", 32)), ReasonDigest},
		{"digest without its algorithm", in("container", "image_digest", strings.Repeat("5a", 32)), ReasonDigest},
		{"digest with a newline after it", in("container", "image_digest", testDigest+"\n"), ReasonDigest},
		{"digest as a list", in("container", "image_digest", []any{testDigest}), ReasonDigest},
		{"no digest", dropIn("container", "image_digest"), ReasonDigest},
		{"digest only at the top", func(c map[string]any) {
			delete(submod(c, "container"), "image_digest")
			c["image_digest"] = testDigest
		}, ReasonDigest},
		{"digest only under another submod", func(c map[string]any) {
			delete(submod(c, "container"), "image_digest")
			submod(c, "gce")["image_digest"] = otherDigest
		}, ReasonDigest},
		{"no container submod", func(c map[string]any) { delete(c["submods"].(map[string]any), "container") }, ReasonDigest},

		// submods.gce.instance_id and zone
		{"no instance id", dropIn("gce", "instance_id"), ReasonMalformed},
		{"empty instance id", in("gce", "instance_id", ""), ReasonMalformed},
		{"instance id as a JSON number", in("gce", "instance_id", 4242), ReasonMalformed},
		{"zone as a number", in("gce", "zone", 3), ReasonMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := goodClaims()
			tc.change(claims)
			verifier, _ := testVerifier(t)
			got, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), goodHeader(), claims), testAudience)
			wantRefusal(t, got, err, tc.want)
		})
	}
}

func TestVerifyReadsEachClaimOnlyAtItsOwnPath(t *testing.T) {
	// A valid token that also carries every claim name again, somewhere else,
	// with a value that would break its rule or change the answer. None of
	// them may be looked at.
	claims := goodClaims()
	wrongNonce := strings.Repeat("1b", 32)
	wrongDigest := "sha256:" + strings.Repeat("77", 32)
	claims["image_digest"] = wrongDigest
	claims["nonces"] = []any{wrongNonce}
	claims["project_number"] = "100000000002"
	claims["support_attributes"] = []any{"EXPERIMENTAL"}
	claims["instance_id"] = "1"
	decoys := map[string]any{
		"iss":                     "https://accounts.google.com",
		"aud":                     "quill-cloud",
		"exp":                     1,
		"iat":                     1,
		"nbf":                     99999999999,
		"eat_nonce":               []any{wrongNonce, wrongNonce},
		"swname":                  "GCE",
		"dbgstat":                 "enabled",
		"hwmodel":                 "GCP_SHIELDED_VM",
		"google_service_accounts": []any{"other@example-project.iam.gserviceaccount.com"},
		"image_digest":            wrongDigest,
		"project_number":          "100000000002",
		"support_attributes":      []any{"EXPERIMENTAL"},
		"submods":                 map[string]any{"container": map[string]any{"image_digest": wrongDigest}},
	}
	for _, name := range []string{"confidential_space", "container", "gce"} {
		for key, value := range decoys {
			if _, real := submod(claims, name)[key]; !real {
				submod(claims, name)[key] = value
			}
		}
	}
	claims["decoys"] = []any{decoys}

	verifier, _ := testVerifier(t)
	got, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), goodHeader(), claims), testAudience)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.ImageDigest != testDigest || got.Nonce != testNonce || got.ProjectNumber != testPolicy.ProjectNumber ||
		got.InstanceID != testInstance || got.HWModel != "GCP_INTEL_TDX" || got.Zone != testZone {
		t.Fatalf("claims were read from somewhere else: %+v", got)
	}
	digest, err := SelfImageDigest(mint(t, issuerKey(t), goodHeader(), claims))
	if err != nil || digest != testDigest {
		t.Fatalf("SelfImageDigest = %q, %v; want the digest at submods.container", digest, err)
	}
	digest, zone, instance, err := SelfClaims(mint(t, issuerKey(t), goodHeader(), claims))
	if err != nil || digest != testDigest || zone != testZone || instance != testInstance {
		t.Fatalf("SelfClaims = %q, %q, %q, %v; want the claims at their own paths", digest, zone, instance, err)
	}
}

func TestVerifyRefusesAPublicRouteToken(t *testing.T) {
	// The public /attestation route mints for the audience quill-cloud and
	// puts a caller's value among several nonces. A workload-identity token
	// has the STS audience and no nonce. Neither is a custody token, even with
	// the expected binding in it.
	binding := hex.EncodeToString(testNonce[:])
	leaf, device := strings.Repeat("1b", 32), strings.Repeat("2c", 32)
	for _, tc := range []struct {
		name   string
		change func(claims map[string]any)
		want   string
	}{
		{"as the public route mints it", func(c map[string]any) {
			c["aud"] = "quill-cloud"
			c["eat_nonce"] = []any{leaf, device, binding}
		}, ReasonAudience},
		{"the public route's nonces under a custody audience", func(c map[string]any) {
			c["eat_nonce"] = []any{leaf, device, binding}
		}, ReasonNonce},
		{"the public route's audience with the binding alone", func(c map[string]any) {
			c["aud"] = "quill-cloud"
		}, ReasonAudience},
		{"as workload identity mints it", func(c map[string]any) {
			c["aud"] = "https://sts.googleapis.com"
			delete(c, "eat_nonce")
		}, ReasonAudience},
		{"a custody audience without any nonce", func(c map[string]any) {
			delete(c, "eat_nonce")
		}, ReasonNonce},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := goodClaims()
			tc.change(claims)
			verifier, _ := testVerifier(t)
			got, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), goodHeader(), claims), testAudience)
			wantRefusal(t, got, err, tc.want)
		})
	}
}

func TestVerifyChecksTheSignatureBeforeAnyClaim(t *testing.T) {
	verifier, _ := testVerifier(t)
	good := string(goodToken(t))
	parts := strings.Split(good, ".")
	otherClaims := goodClaims()
	otherClaims["sub"] = "another subject"
	otherParts := strings.Split(string(mint(t, issuerKey(t), goodHeader(), otherClaims)), ".")
	signature := signRS256(t, issuerKey(t), parts[0]+"."+parts[1])

	// The same header with a space in it: the same meaning, other bytes.
	spacedHeader := segment([]byte(`{"alg":"RS256", "kid":"` + testKeyID + `","typ":"JWT"}`))
	wrongIssuer := goodClaims()
	wrongIssuer["iss"] = "https://accounts.google.com"
	changedSignature := append([]byte(nil), signature...)
	changedSignature[len(changedSignature)/2] ^= 0x01
	changedPayload := []byte(parts[1])
	if changedPayload[10] == 'A' {
		changedPayload[10] = 'B'
	} else {
		changedPayload[10] = 'A'
	}

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"every claim right, signed by a key the issuer never published", string(mint(t, otherKey(t), goodHeader(), goodClaims()))},
		{"a payload that is not JSON, signed by another key", string(signedJSON(t, otherKey(t), marshal(t, goodHeader()), []byte("not json")))},
		{"a wrong issuer, signed by another key", string(mint(t, otherKey(t), goodHeader(), wrongIssuer))},
		{"one changed character in the payload", parts[0] + "." + string(changedPayload) + "." + parts[2]},
		{"the header respelled", spacedHeader + "." + parts[1] + "." + parts[2]},
		{"one changed bit in the signature", parts[0] + "." + parts[1] + "." + segment(changedSignature)},
		{"the signature of another token", parts[0] + "." + parts[1] + "." + otherParts[2]},
		{"the payload of another token", parts[0] + "." + otherParts[1] + "." + parts[2]},
		{"a signature one byte short", parts[0] + "." + parts[1] + "." + segment(signature[:len(signature)-1])},
		{"a signature with a zero byte in front", parts[0] + "." + parts[1] + "." + segment(append([]byte{0}, signature...))},
		{"an all-zero signature", parts[0] + "." + parts[1] + "." + segment(make([]byte, len(signature)))},
		{"no signature", parts[0] + "." + parts[1] + "."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := verifier.Verify(t.Context(), []byte(tc.token), testAudience)
			wantRefusal(t, got, err, ReasonSignature)
		})
	}
}

func TestVerifyRefusesOtherAlgorithms(t *testing.T) {
	// "none" and the HMAC algorithms are the two classic ways to pass a
	// verifier that lets the token choose how it is checked. With HS256 the
	// sender uses the issuer's PUBLIC key as the HMAC key.
	public := &issuerKey(t).PublicKey
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	pemText := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	payloadPart := segment(marshal(t, goodClaims()))
	headerPart := func(alg any) string {
		header := goodHeader()
		header["alg"] = alg
		return segment(marshal(t, header))
	}
	macWith := func(alg string, key []byte) string {
		signingInput := headerPart(alg) + "." + payloadPart
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(signingInput))
		return signingInput + "." + segment(mac.Sum(nil))
	}
	rsaSigned := func(alg any) string {
		return string(signedParts(t, issuerKey(t), headerPart(alg), payloadPart))
	}

	for _, tc := range []struct {
		name  string
		token string
		want  string
	}{
		{"none, with a valid RS256 signature", rsaSigned("none"), ReasonAlgorithm},
		{"none, unsigned", headerPart("none") + "." + payloadPart + ".", ReasonAlgorithm},
		{"None", rsaSigned("None"), ReasonAlgorithm},
		{"NONE", rsaSigned("NONE"), ReasonAlgorithm},
		{"HS256 keyed with the modulus", macWith("HS256", public.N.Bytes()), ReasonAlgorithm},
		{"HS256 keyed with the DER public key", macWith("HS256", der), ReasonAlgorithm},
		{"HS256 keyed with the PEM public key", macWith("HS256", pemText), ReasonAlgorithm},
		{"HS256 with a valid RS256 signature", rsaSigned("HS256"), ReasonAlgorithm},
		{"RS384", rsaSigned("RS384"), ReasonAlgorithm},
		{"RS512", rsaSigned("RS512"), ReasonAlgorithm},
		{"PS256", rsaSigned("PS256"), ReasonAlgorithm},
		{"ES256", rsaSigned("ES256"), ReasonAlgorithm},
		{"rs256 in lower case", rsaSigned("rs256"), ReasonAlgorithm},
		{"RS256 with a space", rsaSigned("RS256 "), ReasonAlgorithm},
		{"an empty algorithm", rsaSigned(""), ReasonAlgorithm},
		{"algorithm as a list", rsaSigned([]any{"RS256"}), ReasonAlgorithm},
		{"algorithm as a number", rsaSigned(256), ReasonAlgorithm},
		{"algorithm as null", rsaSigned(nil), ReasonAlgorithm},
		{"no algorithm", string(mint(t, issuerKey(t), map[string]any{"kid": testKeyID, "typ": "JWT"}, goodClaims())), ReasonAlgorithm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, keys := testVerifier(t)
			got, err := verifier.Verify(t.Context(), []byte(tc.token), testAudience)
			wantRefusal(t, got, err, tc.want)
			if lookups := keys.lookups.Load(); lookups != 0 {
				t.Fatalf("a key was looked up %d times for a token with another algorithm", lookups)
			}
		})
	}
}

func TestVerifyRefusesAHeaderThatBreaksItsRules(t *testing.T) {
	// Every token here is signed by the issuer's key over exactly the header
	// shown, so the header rule is the only one it breaks.
	with := func(name string, value any) []byte {
		header := goodHeader()
		header[name] = value
		return marshal(t, header)
	}
	without := func(name string) []byte {
		header := goodHeader()
		delete(header, name)
		return marshal(t, header)
	}
	payload := marshal(t, goodClaims())

	for _, tc := range []struct {
		name   string
		header []byte
	}{
		{"no kid", without("kid")},
		{"an empty kid", with("kid", "")},
		{"kid as a number", with("kid", 1)},
		{"kid as a list", with("kid", []any{testKeyID})},
		{"kid as null", with("kid", nil)},
		{"crit naming a claim", with("crit", []any{"exp"})},
		{"crit naming an extension", with("crit", []any{"b64"})},
		{"an empty crit", with("crit", []any{})},
		{"crit as a string", with("crit", "exp")},
		{"crit as null", with("crit", nil)},
		{"crit as false", with("crit", false)},
		{"alg twice", []byte(`{"alg":"RS256","alg":"RS256","kid":"` + testKeyID + `"}`)},
		{"alg twice, none first", []byte(`{"alg":"none","kid":"` + testKeyID + `","alg":"RS256"}`)},
		{"kid twice", []byte(`{"alg":"RS256","kid":"unknown","kid":"` + testKeyID + `"}`)},
		{"a member this code ignores, twice", []byte(`{"alg":"RS256","kid":"` + testKeyID + `","note":1,"note":2}`)},
		{"data after the header object", []byte(`{"alg":"RS256","kid":"` + testKeyID + `"}{}`)},
		{"header as a list", []byte(`[{"alg":"RS256","kid":"` + testKeyID + `"}]`)},
		{"header as a string", []byte(`"RS256"`)},
		{"header that is not JSON", []byte(`alg=RS256`)},
		{"an empty header", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, keys := testVerifier(t)
			// A source that would also answer for the odd key ids above, so
			// that only the header rule stands between the token and success.
			keys.keys[""] = &issuerKey(t).PublicKey
			keys.keys["unknown"] = &issuerKey(t).PublicKey
			got, err := verifier.Verify(t.Context(), signedJSON(t, issuerKey(t), tc.header, payload), testAudience)
			wantRefusal(t, got, err, ReasonMalformed)
			if lookups := keys.lookups.Load(); lookups != 0 {
				t.Fatalf("a key was looked up %d times for a refused header", lookups)
			}
		})
	}

	t.Run("a header as large as the token may be", func(t *testing.T) {
		// The size limit covers the header with the rest of the token.
		header := with("note", strings.Repeat("x", maxTokenBytes))
		verifier, keys := testVerifier(t)
		got, err := verifier.Verify(t.Context(), signedJSON(t, issuerKey(t), header, payload), testAudience)
		wantRefusal(t, got, err, ReasonMalformed)
		if lookups := keys.lookups.Load(); lookups != 0 {
			t.Fatalf("a key was looked up %d times for a token over the size limit", lookups)
		}
	})
}

func TestVerifyTakesTheKeyFromTheKeySetWhateverTheHeaderCarries(t *testing.T) {
	// A header may carry members this code does not read. They are ignored:
	// the token is accepted exactly when the issuer's key for its kid verifies
	// it. A key that travels in the header, or an address of one, is never
	// used, so a token signed with that key is refused however the header
	// presents it.
	other := otherKey(t)
	jwk := map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"use": "sig",
		"kid": testKeyID,
		"n":   segment(other.N.Bytes()),
		"e":   segment(big.NewInt(int64(other.E)).Bytes()),
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "confidentialcomputing.googleapis.com"},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &other.PublicKey, other)
	if err != nil {
		t.Fatalf("make a certificate for the other key: %v", err)
	}
	payload := marshal(t, goodClaims())

	for _, tc := range []struct {
		name  string
		extra map[string]any
	}{
		{"jwk", map[string]any{"jwk": jwk}},
		{"x5c", map[string]any{"x5c": []any{base64.StdEncoding.EncodeToString(certificate)}}},
		{"jku", map[string]any{"jku": "https://www.googleapis.com/another-key-set"}},
		{"x5u", map[string]any{"x5u": "https://www.googleapis.com/another-certificate"}},
		{"x5t", map[string]any{"x5t": "dGh1bWJwcmludA", "x5t#S256": "dGh1bWJwcmludA"}},
		{"every one of them at once", map[string]any{
			"jwk": jwk, "x5c": []any{base64.StdEncoding.EncodeToString(certificate)},
			"jku": "https://www.googleapis.com/another-key-set", "x5u": "https://www.googleapis.com/another-certificate",
		}},
		{"b64 and cty", map[string]any{"b64": true, "cty": "JWT"}},
		{"a member nobody defined", map[string]any{"note": map[string]any{"alg": "none", "kid": "unknown"}}},
		{"alg and kid again under capital letters", map[string]any{"Alg": "none", "ALG": "HS256", "Kid": "unknown", "KID": ""}},
	} {
		header := goodHeader()
		for name, value := range tc.extra {
			header[name] = value
		}
		encoded := marshal(t, header)

		t.Run(tc.name+", signed by the issuer's key: accepted", func(t *testing.T) {
			verifier, keys := testVerifier(t)
			got, err := verifier.Verify(t.Context(), signedJSON(t, issuerKey(t), encoded, payload), testAudience)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got.ImageDigest != testDigest || got.Nonce != testNonce {
				t.Fatalf("claims = %+v", got)
			}
			if lookups := keys.lookups.Load(); lookups != 1 {
				t.Fatalf("key lookups = %d, want the one for the header's kid", lookups)
			}
		})
		t.Run(tc.name+", signed by the other key: refused", func(t *testing.T) {
			verifier, keys := testVerifier(t)
			// The key source knows the other key too, under another key id:
			// it is still not the key for this token's kid.
			keys.keys["unknown"] = &other.PublicKey
			got, err := verifier.Verify(t.Context(), signedJSON(t, other, encoded, payload), testAudience)
			wantRefusal(t, got, err, ReasonSignature)
		})
	}
}

// respell returns another base64url spelling of the same bytes: the last
// character also sets a bit that stands for nothing. The part must have such
// bits, which it does unless its length is a multiple of four.
func respell(t *testing.T, part string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	if len(part)%4 == 0 || len(part)%4 == 1 {
		t.Fatalf("a part of %d characters has no spare bits", len(part))
	}
	last := strings.IndexByte(alphabet, part[len(part)-1])
	respelled := part[:len(part)-1] + string(alphabet[last+1])
	if respelled == part {
		t.Fatal("the part was not changed")
	}
	return respelled
}

// paddedJSON appends spaces to a JSON document until its base64url form has
// spare bits in its last character.
func paddedJSON(document []byte) []byte {
	for len(document)%3 == 0 {
		document = append(document, ' ')
	}
	return document
}

func TestVerifyRefusesTokensThatAreNotThreeCanonicalParts(t *testing.T) {
	key := issuerKey(t)
	good := string(goodToken(t))
	parts := strings.Split(good, ".")
	header, payload := paddedJSON(marshal(t, goodHeader())), paddedJSON(marshal(t, goodClaims()))
	headerPart, payloadPart := segment(header), segment(payload)
	insert := func(part, extra string) string { return part[:len(part)/2] + extra + part[len(part)/2:] }

	for _, tc := range []struct {
		name  string
		token string
	}{
		{"an empty token", ""},
		{"one part", parts[0]},
		{"two parts", parts[0] + "." + parts[1]},
		{"four parts", good + "." + parts[2]},
		{"an empty fourth part", good + "."},
		{"a dot inside the signature", parts[0] + "." + parts[1] + "." + insert(parts[2], ".")},
		{"a newline after the token", good + "\n"},
		{"a space before the token", " " + good},

		// Each of these is signed over the very spelling it carries, so the
		// signature is right and the spelling is the only fault.
		{"a newline inside the header", string(signedParts(t, key, insert(headerPart, "\n"), payloadPart))},
		{"a newline inside the payload", string(signedParts(t, key, headerPart, insert(payloadPart, "\n")))},
		{"a carriage return inside the payload", string(signedParts(t, key, headerPart, insert(payloadPart, "\r")))},
		{"a newline inside the signature", parts[0] + "." + parts[1] + "." + insert(parts[2], "\n")},
		{"a padded header", string(signedParts(t, key, headerPart+"=", payloadPart))},
		{"a padded payload", string(signedParts(t, key, headerPart, payloadPart+"="))},
		{"a padded signature", parts[0] + "." + parts[1] + "." + parts[2] + "=="},
		{"spare bits set in the header", string(signedParts(t, key, respell(t, headerPart), payloadPart))},
		{"spare bits set in the payload", string(signedParts(t, key, headerPart, respell(t, payloadPart)))},
		{"spare bits set in the signature", parts[0] + "." + parts[1] + "." + respell(t, parts[2])},
		{"the signature in the other base64 alphabet", standardAlphabetSignature(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, _ := testVerifier(t)
			got, err := verifier.Verify(t.Context(), []byte(tc.token), testAudience)
			wantRefusal(t, got, err, ReasonMalformed)
		})
	}
}

// standardAlphabetSignature returns a valid token whose signature part is
// written with "+" and "/" where base64url has "-" and "_". A signature looks
// random, so nearly every one has such a character; the claim that is varied
// here only covers the rare one that has none.
func standardAlphabetSignature(t *testing.T) string {
	t.Helper()
	for attempt := 0; attempt < 32; attempt++ {
		claims := goodClaims()
		claims["attempt"] = attempt
		parts := strings.Split(string(mint(t, issuerKey(t), goodHeader(), claims)), ".")
		if strings.ContainsAny(parts[2], "-_") {
			return parts[0] + "." + parts[1] + "." + strings.NewReplacer("-", "+", "_", "/").Replace(parts[2])
		}
	}
	t.Fatal("no signature had a character that differs between the two alphabets")
	return ""
}

// tokenOfLength mints an otherwise valid token of exactly this many bytes by
// padding a claim this package ignores and, for the last byte or two, by
// spaces after the header.
func tokenOfLength(t *testing.T, want int) []byte {
	t.Helper()
	key := issuerKey(t)
	signatureLength := len(segment(make([]byte, key.Size())))
	encodedLength := func(n int) int { return (n*4 + 2) / 3 }
	header := marshal(t, goodHeader())
	claims := goodClaims()
	claims["pad"] = ""
	base := len(marshal(t, claims))
	for headerSpaces := 0; headerSpaces < 3; headerSpaces++ {
		fixed := encodedLength(len(header)+headerSpaces) + 1 + 1 + signatureLength
		for pad := 0; pad < want; pad++ {
			total := fixed + encodedLength(base+pad)
			if total < want {
				continue
			}
			if total > want {
				break
			}
			claims["pad"] = strings.Repeat("x", pad)
			paddedHeader := append(append([]byte(nil), header...), strings.Repeat(" ", headerSpaces)...)
			token := signedJSON(t, key, paddedHeader, marshal(t, claims))
			if len(token) != want {
				t.Fatalf("minted %d bytes, want %d", len(token), want)
			}
			return token
		}
	}
	t.Fatalf("no token of %d bytes could be built", want)
	return nil
}

func TestVerifyEnforcesTheSizeLimitBeforeParsing(t *testing.T) {
	verifier, keys := testVerifier(t)
	atLimit := tokenOfLength(t, maxTokenBytes)
	if _, err := verifier.Verify(t.Context(), atLimit, testAudience); err != nil {
		t.Fatalf("a token of exactly the limit was refused: %v", err)
	}
	before := keys.lookups.Load()
	got, err := verifier.Verify(t.Context(), tokenOfLength(t, maxTokenBytes+1), testAudience)
	wantRefusal(t, got, err, ReasonMalformed)
	if keys.lookups.Load() != before {
		t.Fatal("a key was looked up for a token over the size limit")
	}

	if digest, err := SelfImageDigest(atLimit); err != nil || digest != testDigest {
		t.Fatalf("SelfImageDigest at the limit = %q, %v", digest, err)
	}
	digest, err := SelfImageDigest(tokenOfLength(t, maxTokenBytes+1))
	wantRefusal(t, Claims{}, err, ReasonMalformed)
	if digest != "" {
		t.Fatalf("SelfImageDigest returned %q beside its refusal", digest)
	}

	if digest, zone, instance, err := SelfClaims(atLimit); err != nil || digest != testDigest || zone != testZone || instance != testInstance {
		t.Fatalf("SelfClaims at the limit = %q, %q, %q, %v", digest, zone, instance, err)
	}
	digest, zone, instance, err := SelfClaims(tokenOfLength(t, maxTokenBytes+1))
	wantRefusal(t, Claims{}, err, ReasonMalformed)
	if digest != "" || zone != "" || instance != "" {
		t.Fatalf("SelfClaims returned %q, %q, %q beside its refusal", digest, zone, instance)
	}
}

// rawClaims returns the good payload as JSON text with extra members written
// in front of and behind the real ones, so a test can give one key twice.
func rawClaims(t *testing.T, claims map[string]any, front, back string) []byte {
	t.Helper()
	encoded := string(marshal(t, claims))
	return []byte("{" + front + encoded[1:len(encoded)-1] + back + "}")
}

func TestVerifyRefusesPayloadsThatAreNotOneStrictObject(t *testing.T) {
	nonceHex := hex.EncodeToString(testNonce[:])
	otherNonce := strings.Repeat("1b", 32)
	good := goodClaims()
	goodJSON := string(marshal(t, good))

	// For the nested cases the doubled key sits inside submods.
	nested := func(submodName, member string) []byte {
		claims := goodClaims()
		inner := string(marshal(t, submod(claims, submodName)))
		doubled := "{" + member + "," + inner[1:]
		whole := string(marshal(t, claims))
		if strings.Count(whole, inner) != 1 {
			t.Fatalf("submod %s is not written exactly once", submodName)
		}
		return []byte(strings.Replace(whole, inner, doubled, 1))
	}

	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"audience twice, the wrong one first", rawClaims(t, good, `"aud":"quill-cloud",`, "")},
		{"audience twice, the wrong one last", rawClaims(t, good, "", `,"aud":"quill-cloud"`)},
		{"audience twice, both right", rawClaims(t, good, `"aud":"`+testAudience+`",`, "")},
		{"two nonces as one key given twice", rawClaims(t, good, `"eat_nonce":"`+otherNonce+`",`, "")},
		{"the same nonce under one key given twice", rawClaims(t, good, "", `,"eat_nonce":"`+nonceHex+`"`)},
		{"the same key twice with one spelled by an escape, escaped first", rawClaims(t, good, `"\u0061ud":"quill-cloud",`, "")},
		{"the same key twice with one spelled by an escape, escaped last", rawClaims(t, good, "", `,"\u0061ud":"quill-cloud"`)},
		{"debug status twice", rawClaims(t, good, `"dbgstat":"enabled",`, "")},
		{"an unknown claim twice", rawClaims(t, good, `"note":1,`, `,"note":2`)},
		{"project number twice inside gce", nested("gce", `"project_number":"100000000002"`)},
		{"image digest twice inside container", nested("container", `"image_digest":"sha256:`+strings.Repeat("77", 32)+`"`)},
		{"support attributes twice", nested("confidential_space", `"support_attributes":["EXPERIMENTAL"]`)},
		{"a second object after the payload", []byte(goodJSON + "{}")},
		{"the payload twice", []byte(goodJSON + goodJSON)},
		{"a number after the payload", []byte(goodJSON + " 1")},
		{"a comma after the payload", []byte(goodJSON + ",")},
		{"a word after the payload", []byte(goodJSON + "x")},
		{"a brace too many", []byte(goodJSON + "}")},
		{"a brace too few", []byte(goodJSON[:len(goodJSON)-1])},
		{"the payload inside a list", []byte("[" + goodJSON + "]")},
		{"the payload as a JSON string", marshal(t, goodJSON)},
		{"null", []byte("null")},
		{"a number", []byte("7")},
		{"an empty payload", nil},
		{"a list nested past the limit", rawClaims(t, good, `"pad":`+strings.Repeat("[", maxJSONDepth)+strings.Repeat("]", maxJSONDepth)+`,`, "")},
		{"an object nested past the limit", rawClaims(t, good, `"pad":`+strings.Repeat(`{"a":`, maxJSONDepth)+"1"+strings.Repeat("}", maxJSONDepth)+`,`, "")},
		{"bytes that are not UTF-8 in a value", rawClaims(t, good, "\"note\":\"\xff\xfe\",", "")},
		{"bytes that are not UTF-8 in a key", rawClaims(t, good, "\"\xff\":1,", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier, _ := testVerifier(t)
			got, err := verifier.Verify(t.Context(), signedJSON(t, issuerKey(t), marshal(t, goodHeader()), tc.payload), testAudience)
			wantRefusal(t, got, err, ReasonMalformed)
		})
	}

	t.Run("spaces around the payload are not data", func(t *testing.T) {
		verifier, _ := testVerifier(t)
		payload := []byte(" \n" + goodJSON + "\n\t ")
		if _, err := verifier.Verify(t.Context(), signedJSON(t, issuerKey(t), marshal(t, goodHeader()), payload), testAudience); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})
}

// keyAnswer is a KeySource that gives one fixed answer.
type keyAnswer struct {
	key *rsa.PublicKey
	err error
}

func (k keyAnswer) Key(context.Context, string) (*rsa.PublicKey, error) { return k.key, k.err }

func TestVerifyRefusesKeysItCannotUse(t *testing.T) {
	small := testKey(t, "1024 bits", 1024)
	nearly := testKey(t, "2047 bits", 2047)
	huge := new(big.Int).Lsh(big.NewInt(1), maxKeyBits)
	huge.Add(huge, big.NewInt(1)) // 8193 bits, odd
	largest := new(big.Int).Lsh(big.NewInt(1), maxKeyBits)
	largest.Sub(largest, big.NewInt(1)) // 8192 bits, odd
	sourceDown := errors.New("test key source: down")

	for _, tc := range []struct {
		name   string
		source KeySource
		token  []byte
		want   string
	}{
		{"a key id the source does not know", &fixedKeys{keys: map[string]*rsa.PublicKey{}}, goodToken(t), ReasonKeyUnavailable},
		{"a source that fails", keyAnswer{err: sourceDown}, goodToken(t), ReasonKeyUnavailable},
		{"a source that answers with nothing", keyAnswer{}, goodToken(t), ReasonKeyUnavailable},
		{"a 1024-bit key, signature valid", keyAnswer{key: &small.PublicKey}, mint(t, small, goodHeader(), goodClaims()), ReasonKeySize},
		{"a 2047-bit key, signature valid", keyAnswer{key: &nearly.PublicKey}, mint(t, nearly, goodHeader(), goodClaims()), ReasonKeySize},
		{"an 8193-bit modulus", keyAnswer{key: &rsa.PublicKey{N: huge, E: 65537}}, goodToken(t), ReasonKeySize},
		{"a key without a modulus", keyAnswer{key: &rsa.PublicKey{E: 65537}}, goodToken(t), ReasonKeySize},
		// Not a size refusal: the largest allowed modulus gets as far as the
		// signature check, which this made-up modulus cannot pass.
		{"an 8192-bit modulus", keyAnswer{key: &rsa.PublicKey{N: largest, E: 65537}}, goodToken(t), ReasonSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier := &Verifier{Keys: tc.source, Policy: testPolicy, Now: func() time.Time { return testNow }}
			got, err := verifier.Verify(t.Context(), tc.token, testAudience)
			wantRefusal(t, got, err, tc.want)
		})
	}

	t.Run("the source's own error can be found in the refusal", func(t *testing.T) {
		verifier := &Verifier{Keys: keyAnswer{err: sourceDown}, Policy: testPolicy}
		_, err := verifier.Verify(t.Context(), goodToken(t), testAudience)
		if !errors.Is(err, sourceDown) {
			t.Fatalf("refusal %v does not wrap the key source's error", err)
		}
		verifier.Keys = keyAnswer{err: context.Canceled}
		if _, err := verifier.Verify(t.Context(), goodToken(t), testAudience); !errors.Is(err, context.Canceled) {
			t.Fatalf("refusal %v does not wrap the context error", err)
		}
	})
}

func TestVerifyRefusesWithoutACompleteVerifier(t *testing.T) {
	token := goodToken(t)
	clock := func() time.Time { return testNow }

	var none *Verifier
	got, err := none.Verify(t.Context(), token, testAudience)
	wantRefusal(t, got, err, ReasonKeyUnavailable)
	got, err = (&Verifier{Policy: testPolicy, Now: clock}).Verify(t.Context(), token, testAudience)
	wantRefusal(t, got, err, ReasonKeyUnavailable)

	// A policy with an empty field must not match a token whose claim is
	// empty too. Each token below is signed and otherwise valid for the
	// policy it is checked against.
	for _, tc := range []struct {
		name   string
		policy Policy
		change func(claims map[string]any)
	}{
		{"no issuer", Policy{ProjectNumber: testPolicy.ProjectNumber, ServiceAccount: testPolicy.ServiceAccount},
			func(c map[string]any) { c["iss"] = "" }},
		{"no project number", Policy{Issuer: testPolicy.Issuer, ServiceAccount: testPolicy.ServiceAccount},
			func(c map[string]any) { submod(c, "gce")["project_number"] = "" }},
		{"no service account", Policy{Issuer: testPolicy.Issuer, ProjectNumber: testPolicy.ProjectNumber},
			func(c map[string]any) { c["google_service_accounts"] = []any{""} }},
		{"nothing at all", Policy{}, func(c map[string]any) {
			c["iss"] = ""
			submod(c, "gce")["project_number"] = ""
			c["google_service_accounts"] = []any{""}
		}},
		// An absent claim reads as empty, so it must not match either.
		{"no issuer, and none in the token", Policy{ProjectNumber: testPolicy.ProjectNumber, ServiceAccount: testPolicy.ServiceAccount},
			func(c map[string]any) { delete(c, "iss") }},
		{"no issuer, and a number in the token", Policy{ProjectNumber: testPolicy.ProjectNumber, ServiceAccount: testPolicy.ServiceAccount},
			func(c map[string]any) { c["iss"] = 7 }},
		{"no project number, and none in the token", Policy{Issuer: testPolicy.Issuer, ServiceAccount: testPolicy.ServiceAccount},
			func(c map[string]any) { delete(submod(c, "gce"), "project_number") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := goodClaims()
			tc.change(claims)
			verifier := &Verifier{Keys: issuerKeys(t), Policy: tc.policy, Now: clock}
			got, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), goodHeader(), claims), testAudience)
			wantRefusal(t, got, err, ReasonPolicy)
		})
	}

	// Nor may an empty expected audience match a token that has an empty
	// audience, none, or one that is no string.
	for name, audience := range map[string]any{"an empty one": "", "none": nil, "an empty list": []any{}, "two": []any{"a", "b"}} {
		t.Run("no expected audience, and the token has "+name, func(t *testing.T) {
			claims := goodClaims()
			claims["aud"] = audience
			if audience == nil {
				delete(claims, "aud")
			}
			verifier, _ := testVerifier(t)
			got, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), goodHeader(), claims), "")
			wantRefusal(t, got, err, ReasonAudience)
		})
	}
}

func TestVerifyUsesTheWallClockWhenGivenNone(t *testing.T) {
	verifier := &Verifier{Keys: issuerKeys(t), Policy: testPolicy}
	now := time.Now().Unix()
	fresh := goodClaims()
	fresh["iat"], fresh["nbf"], fresh["exp"] = now-10, now-10, now+3600
	if _, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), goodHeader(), fresh), testAudience); err != nil {
		t.Fatalf("a token issued just now was refused: %v", err)
	}
	// The fixture's own times are those of the fixed test clock, long past.
	got, err := verifier.Verify(t.Context(), goodToken(t), testAudience)
	wantRefusal(t, got, err, ReasonExpired)
}

func TestRefusalTextCarriesNothingFromTheToken(t *testing.T) {
	verifier, _ := testVerifier(t)
	const marker = "MARKER-FROM-THE-TOKEN"
	header := goodHeader()
	header["kid"] = marker
	claims := goodClaims()
	claims["iss"] = marker
	for _, token := range [][]byte{
		mint(t, issuerKey(t), header, goodClaims()),      // unknown key id
		mint(t, issuerKey(t), goodHeader(), claims),      // wrong issuer
		[]byte(marker + "." + marker + "." + marker),     // not a token
		mint(t, otherKey(t), goodHeader(), goodClaims()), // wrong signature
	} {
		_, err := verifier.Verify(t.Context(), token, testAudience)
		var refusal *Refusal
		if !errors.As(err, &refusal) {
			t.Fatalf("error %v is not a Refusal", err)
		}
		if err.Error() != "cstoken: token refused: "+refusal.Reason {
			t.Fatalf("refusal text %q is more than its reason", err)
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("refusal text %q repeats the token", err)
		}
	}
}

func TestSelfImageDigest(t *testing.T) {
	// It reads one claim and checks no signature: a token signed by a key
	// nobody published, with claims no verifier would accept, still answers.
	claims := map[string]any{"submods": map[string]any{"container": map[string]any{"image_digest": testDigest}}}
	for _, token := range [][]byte{
		goodToken(t),
		mint(t, otherKey(t), goodHeader(), goodClaims()),
		mint(t, otherKey(t), map[string]any{"alg": "none"}, claims),
		[]byte(segment([]byte("{}")) + "." + segment(marshal(t, claims)) + "."),
	} {
		digest, err := SelfImageDigest(token)
		if err != nil || digest != testDigest {
			t.Fatalf("SelfImageDigest = %q, %v; want %q", digest, err, testDigest)
		}
	}

	header := segment(marshal(t, goodHeader()))
	withDigest := func(value any) []byte {
		changed := goodClaims()
		submod(changed, "container")["image_digest"] = value
		return marshal(t, changed)
	}
	topOnly := goodClaims()
	delete(submod(topOnly, "container"), "image_digest")
	topOnly["image_digest"] = testDigest
	goodJSON := string(marshal(t, goodClaims()))

	for _, tc := range []struct {
		name  string
		token string
		want  string
	}{
		{"digest one digit short", header + "." + segment(withDigest(testDigest[:70])) + ".sig", ReasonDigest},
		{"digest in upper case", header + "." + segment(withDigest("sha256:"+strings.Repeat("5A", 32))) + ".sig", ReasonDigest},
		{"digest as a number", header + "." + segment(withDigest(7)) + ".sig", ReasonDigest},
		{"digest only at the top", header + "." + segment(marshal(t, topOnly)) + ".sig", ReasonDigest},
		{"no claims", header + "." + segment([]byte("{}")) + ".sig", ReasonDigest},
		{"digest key given twice", header + "." + segment(rawClaims(t, goodClaims(), `"submods":{},`, "")) + ".sig", ReasonMalformed},
		{"data after the payload", header + "." + segment([]byte(goodJSON+"{}")) + ".sig", ReasonMalformed},
		{"a payload that is not JSON", header + "." + segment([]byte("not json")) + ".sig", ReasonMalformed},
		{"a payload that is not base64url", header + ".{}.sig", ReasonMalformed},
		{"a newline inside the payload", header + "." + segment([]byte(goodJSON))[:20] + "\n" + segment([]byte(goodJSON))[20:] + ".sig", ReasonMalformed},
		{"two parts", header + "." + segment([]byte(goodJSON)), ReasonMalformed},
		{"an empty token", "", ReasonMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := SelfImageDigest([]byte(tc.token))
			wantRefusal(t, Claims{}, err, tc.want)
			if digest != "" {
				t.Fatalf("SelfImageDigest returned %q beside its refusal", digest)
			}
		})
	}
}

func TestSelfClaims(t *testing.T) {
	// Three claims and no signature check: a token signed by a key nobody
	// published, or not signed at all, still answers.
	for _, token := range [][]byte{
		goodToken(t),
		mint(t, otherKey(t), goodHeader(), goodClaims()),
		mint(t, otherKey(t), map[string]any{"alg": "none"}, goodClaims()),
		[]byte(segment([]byte("{}")) + "." + segment(marshal(t, goodClaims())) + "."),
	} {
		digest, zone, instance, err := SelfClaims(token)
		if err != nil || digest != testDigest || zone != testZone || instance != testInstance {
			t.Fatalf("SelfClaims = %q, %q, %q, %v; want %q, %q, %q", digest, zone, instance, err, testDigest, testZone, testInstance)
		}
	}

	header := segment(marshal(t, goodHeader()))
	change := func(change func(claims map[string]any)) string {
		claims := goodClaims()
		change(claims)
		return header + "." + segment(marshal(t, claims)) + ".sig"
	}

	// A token without a zone is still the instance's own token.
	for name, token := range map[string]string{
		"no zone":                change(func(c map[string]any) { delete(submod(c, "gce"), "zone") }),
		"a zone only at the top": change(func(c map[string]any) { delete(submod(c, "gce"), "zone"); c["zone"] = testZone }),
	} {
		digest, zone, instance, err := SelfClaims([]byte(token))
		if err != nil || digest != testDigest || zone != "" || instance != testInstance {
			t.Fatalf("%s: SelfClaims = %q, %q, %q, %v; want an empty zone and the rest", name, digest, zone, instance, err)
		}
	}

	goodJSON := string(marshal(t, goodClaims()))
	for _, tc := range []struct {
		name  string
		token string
		want  string
	}{
		// the same three rules Verify has
		{"digest one digit short", change(func(c map[string]any) { submod(c, "container")["image_digest"] = testDigest[:70] }), ReasonDigest},
		{"digest in upper case", change(func(c map[string]any) { submod(c, "container")["image_digest"] = "sha256:" + strings.Repeat("5A", 32) }), ReasonDigest},
		{"digest of another algorithm", change(func(c map[string]any) { submod(c, "container")["image_digest"] = "sha512:" + strings.Repeat("5a", 32) }), ReasonDigest},
		{"digest as a list", change(func(c map[string]any) { submod(c, "container")["image_digest"] = []any{testDigest} }), ReasonDigest},
		{"no digest", change(func(c map[string]any) { delete(submod(c, "container"), "image_digest") }), ReasonDigest},
		{"digest only at the top", change(func(c map[string]any) {
			delete(submod(c, "container"), "image_digest")
			c["image_digest"] = testDigest
		}), ReasonDigest},
		{"no submods", change(func(c map[string]any) { delete(c, "submods") }), ReasonDigest},
		{"no instance id", change(func(c map[string]any) { delete(submod(c, "gce"), "instance_id") }), ReasonMalformed},
		{"an empty instance id", change(func(c map[string]any) { submod(c, "gce")["instance_id"] = "" }), ReasonMalformed},
		{"instance id as a JSON number", change(func(c map[string]any) { submod(c, "gce")["instance_id"] = 4242 }), ReasonMalformed},
		{"instance id only at the top", change(func(c map[string]any) {
			delete(submod(c, "gce"), "instance_id")
			c["instance_id"] = testInstance
		}), ReasonMalformed},
		{"instance id only under another submod", change(func(c map[string]any) {
			delete(submod(c, "gce"), "instance_id")
			submod(c, "container")["instance_id"] = testInstance
		}), ReasonMalformed},
		{"no gce submod", change(func(c map[string]any) { delete(c["submods"].(map[string]any), "gce") }), ReasonMalformed},
		{"zone as a number", change(func(c map[string]any) { submod(c, "gce")["zone"] = 3 }), ReasonMalformed},
		{"an empty zone", change(func(c map[string]any) { submod(c, "gce")["zone"] = "" }), ReasonMalformed},
		{"zone as null", change(func(c map[string]any) { submod(c, "gce")["zone"] = nil }), ReasonMalformed},
		// the same strict parsing
		{"a claim given twice", header + "." + segment(rawClaims(t, goodClaims(), `"submods":{},`, "")) + ".sig", ReasonMalformed},
		{"data after the payload", header + "." + segment([]byte(goodJSON+"{}")) + ".sig", ReasonMalformed},
		{"a payload that is not JSON", header + "." + segment([]byte("not json")) + ".sig", ReasonMalformed},
		{"a payload that is a list", header + "." + segment([]byte("["+goodJSON+"]")) + ".sig", ReasonMalformed},
		{"a payload that is not base64url", header + ".{}.sig", ReasonMalformed},
		{"a newline inside the payload", header + "." + segment([]byte(goodJSON))[:20] + "\n" + segment([]byte(goodJSON))[20:] + ".sig", ReasonMalformed},
		{"spare bits set in the payload", header + "." + respell(t, segment(paddedJSON([]byte(goodJSON)))) + ".sig", ReasonMalformed},
		{"two parts", header + "." + segment([]byte(goodJSON)), ReasonMalformed},
		{"four parts", header + "." + segment([]byte(goodJSON)) + ".sig.more", ReasonMalformed},
		{"an empty token", "", ReasonMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest, zone, instance, err := SelfClaims([]byte(tc.token))
			wantRefusal(t, Claims{}, err, tc.want)
			if digest != "" || zone != "" || instance != "" {
				t.Fatalf("SelfClaims returned %q, %q, %q beside its refusal", digest, zone, instance)
			}
		})
	}
}
