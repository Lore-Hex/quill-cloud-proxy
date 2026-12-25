package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	tinfoilclient "github.com/tinfoilsh/tinfoil-go/verifier/client"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

// The fixtures under testdata/signed-blobs are real signed files: the custody
// list from its branch, the others from this repository's trust-page
// directory. See testdata/README.md.
const (
	// The first custody list, signed by the custody list's own workflow: its
	// SHA-256 and the integrated time of its transparency log entry.
	realListSHA256         = "7473120529e311c50d851c4b144e6ccd51bc0c8942c252d4ca667862f3fd495b"
	realListIntegratedTime = 1796821559

	// The workflow that signed the azure_rollout blob.
	azureRolloutIdentity = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/rollout-azure-gateway.yml@refs/heads/main"

	// The workflow that signed the former_signer blob: the GCP trust
	// publisher, which the check accepted before the custody list had a
	// signer of its own. It signs other files of main, whatever they hold.
	formerSignerIdentity = "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main"

	// The answer for the custody list, byte for byte. The gateway's client
	// test decodes an answer of the same shape.
	realListAnswer = `{"document_sha256":"7473120529e311c50d851c4b144e6ccd51bc0c8942c252d4ca667862f3fd495b","integrated_time":1796821559,"policy":"custody-list-gcp-v1"}` + "\n"
)

type signedBlob struct {
	document []byte
	bundle   []byte
}

func readSignedBlob(t *testing.T, name string) signedBlob {
	t.Helper()
	document, err := os.ReadFile("testdata/signed-blobs/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := os.ReadFile("testdata/signed-blobs/" + name + ".json.bundle")
	if err != nil {
		t.Fatal(err)
	}
	return signedBlob{document: document, bundle: bundle}
}

// realListBlob is a real custody list, signed by the workflow the custody
// list check accepts.
func realListBlob(t *testing.T) signedBlob { return readSignedBlob(t, "custody_list") }

// formerSignerBlob is signed by the workflow the check accepted before this
// one, in the same bundle format: a sound signature of another signer now.
func formerSignerBlob(t *testing.T) signedBlob { return readSignedBlob(t, "gcp_signed_blob") }

// azureRolloutBlob is signed by another workflow of this repository, in the
// same bundle format.
func azureRolloutBlob(t *testing.T) signedBlob { return readSignedBlob(t, "azure_rollout_signed_blob") }

// gcpLegacyBlob is signed by the former signer's workflow, with a bundle in
// the older format that is not protobuf JSON.
func gcpLegacyBlob(t *testing.T) signedBlob { return readSignedBlob(t, "gcp_legacy_bundle_blob") }

// editJSON applies one change to a JSON object and encodes it again.
func editJSON(t *testing.T, raw []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	edit(object)
	edited, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	return edited
}

func jsonObject(t *testing.T, value any) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("fixture value is %T, want a JSON object", value)
	}
	return object
}

// firstLogEntry returns the bundle's one transparency log entry.
func firstLogEntry(t *testing.T, bundle map[string]any) map[string]any {
	t.Helper()
	entries, ok := jsonObject(t, bundle["verificationMaterial"])["tlogEntries"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("fixture bundle has %d log entries, want 1", len(entries))
	}
	return jsonObject(t, entries[0])
}

func changeLastByte(t *testing.T, encoded any) string {
	t.Helper()
	text, ok := encoded.(string)
	if !ok {
		t.Fatalf("fixture value is %T, want a base64 string", encoded)
	}
	decoded, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(decoded) == 0 {
		t.Fatalf("fixture value is not base64: %v", err)
	}
	decoded[len(decoded)-1] ^= 0x01
	return base64.StdEncoding.EncodeToString(decoded)
}

// compiledRootWithout returns the compiled trusted root with one list of
// authorities or logs emptied.
func compiledRootWithout(t *testing.T, list string) []byte {
	t.Helper()
	return editJSON(t, tinfoilclient.EmbeddedTrustedRoot(), func(root map[string]any) {
		if _, present := root[list]; !present {
			t.Fatalf("compiled trusted root has no %q", list)
		}
		root[list] = []any{}
	})
}

func sigstoreClient(t *testing.T, trustedRoot []byte) *sigstore.Client {
	t.Helper()
	client, err := sigstore.NewClientFromJSON(trustedRoot)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func compiledClient(t *testing.T) *sigstore.Client {
	t.Helper()
	return sigstoreClient(t, tinfoilclient.EmbeddedTrustedRoot())
}

func TestVerifyBlobReturnsTheLogTimeOfTheSignedBlob(t *testing.T) {
	blob := realListBlob(t)
	if digest := sha256.Sum256(blob.document); hex.EncodeToString(digest[:]) != realListSHA256 {
		t.Fatalf("fixture document changed: sha256 %x", digest)
	}
	var bundle map[string]any
	if err := json.Unmarshal(blob.bundle, &bundle); err != nil {
		t.Fatal(err)
	}
	if stated := firstLogEntry(t, bundle)["integratedTime"]; stated != "1796821559" {
		t.Fatalf("fixture bundle states integrated time %v", stated)
	}

	logTimes, err := compiledClient(t).VerifyBlob(blob.document, blob.bundle, custodyListSignerIdentity, custodyListSignerIssuer)
	if err != nil {
		t.Fatalf("the signed blob must verify with the compiled trusted root and no network: %v", err)
	}
	if len(logTimes) != 1 || logTimes[0].Unix() != realListIntegratedTime {
		t.Fatalf("log times = %v, want the one integrated time %d", logTimes, realListIntegratedTime)
	}
}

func TestVerifyBlobNeedsATrustRoot(t *testing.T) {
	blob := realListBlob(t)
	logTimes, err := new(sigstore.Client).VerifyBlob(blob.document, blob.bundle, custodyListSignerIdentity, custodyListSignerIssuer)
	if err == nil || !strings.Contains(err.Error(), "trust root is not set") {
		t.Fatalf("a client without a trust root answered %v, %v", logTimes, err)
	}
}

func TestVerifyBlobComparesIdentityAndIssuerAsWholeStrings(t *testing.T) {
	blob := realListBlob(t)
	client := compiledClient(t)
	for _, test := range []struct {
		name     string
		identity string
		issuer   string
	}{
		{name: "identity without its last character", identity: custodyListSignerIdentity[:len(custodyListSignerIdentity)-1], issuer: custodyListSignerIssuer},
		{name: "identity with one more character", identity: custodyListSignerIdentity + "x", issuer: custodyListSignerIssuer},
		{name: "identity in upper case", identity: strings.ToUpper(custodyListSignerIdentity), issuer: custodyListSignerIssuer},
		{name: "identity that would match as a pattern", identity: ".*", issuer: custodyListSignerIssuer},
		{name: "identity that would match as an anchored pattern", identity: "^https://github.com/Lore-Hex/quill-cloud-proxy/.*$", issuer: custodyListSignerIssuer},
		{name: "identity of another workflow", identity: azureRolloutIdentity, issuer: custodyListSignerIssuer},
		{name: "empty identity", identity: "", issuer: custodyListSignerIssuer},
		{name: "issuer without its last character", identity: custodyListSignerIdentity, issuer: custodyListSignerIssuer[:len(custodyListSignerIssuer)-1]},
		{name: "issuer with a trailing slash", identity: custodyListSignerIdentity, issuer: custodyListSignerIssuer + "/"},
		{name: "issuer in upper case", identity: custodyListSignerIdentity, issuer: strings.ToUpper(custodyListSignerIssuer)},
		{name: "issuer that would match as a pattern", identity: custodyListSignerIdentity, issuer: ".*"},
		{name: "empty issuer", identity: custodyListSignerIdentity, issuer: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			if logTimes, err := client.VerifyBlob(blob.document, blob.bundle, test.identity, test.issuer); err == nil {
				t.Fatalf("verified under identity %q and issuer %q (log times %v)", test.identity, test.issuer, logTimes)
			}
		})
	}
}

func TestVerifyBlobRefusesABlobSignedByAnotherWorkflow(t *testing.T) {
	client := compiledClient(t)
	for name, signed := range map[string]struct {
		blob     signedBlob
		identity string
	}{
		"a rollout workflow": {azureRolloutBlob(t), azureRolloutIdentity},
		// The trust publisher signs files of main whatever they hold. It was
		// the accepted signer before the custody list had its own.
		"the trust publisher, accepted before": {formerSignerBlob(t), formerSignerIdentity},
	} {
		// The pair is sound: it verifies under the identity that signed it.
		// Only the signer is the wrong one.
		if _, err := client.VerifyBlob(signed.blob.document, signed.blob.bundle, signed.identity, custodyListSignerIssuer); err != nil {
			t.Fatalf("%s: fixture does not verify under its own signer: %v", name, err)
		}
		_, err := client.VerifyBlob(signed.blob.document, signed.blob.bundle, custodyListSignerIdentity, custodyListSignerIssuer)
		if err == nil {
			t.Fatalf("%s: a blob signed by another workflow verified under the custody list signer", name)
		}
		if !strings.Contains(err.Error(), "certificate identity") {
			t.Fatalf("%s: refused for another reason than the signer: %v", name, err)
		}
	}
	// And the other way round: the custody list does not verify under the
	// signer that was accepted before.
	list := realListBlob(t)
	if _, err := client.VerifyBlob(list.document, list.bundle, formerSignerIdentity, custodyListSignerIssuer); err == nil || !strings.Contains(err.Error(), "certificate identity") {
		t.Fatalf("the custody list under the former signer: %v", err)
	}
}

func TestVerifyBlobNeedsTheCertificateAndLogPartsOfTheTrustRoot(t *testing.T) {
	blob := realListBlob(t)
	for _, test := range []struct {
		list   string
		reason string
	}{
		{list: "ctlogs", reason: "signed certificate timestamp"},
		{list: "tlogs", reason: "log inclusion"},
		{list: "certificateAuthorities", reason: "leaf certificate"},
	} {
		t.Run("without "+test.list, func(t *testing.T) {
			client := sigstoreClient(t, compiledRootWithout(t, test.list))
			_, err := client.VerifyBlob(blob.document, blob.bundle, custodyListSignerIdentity, custodyListSignerIssuer)
			if err == nil {
				t.Fatalf("verified with a trusted root that has no %s", test.list)
			}
			if !strings.Contains(err.Error(), test.reason) {
				t.Fatalf("refused for another reason than the missing %s: %v", test.list, err)
			}
		})
	}
	// No timestamp authority takes part: the root verifies as well without.
	client := sigstoreClient(t, compiledRootWithout(t, "timestampAuthorities"))
	if _, err := client.VerifyBlob(blob.document, blob.bundle, custodyListSignerIdentity, custodyListSignerIssuer); err != nil {
		t.Fatalf("verification needed a timestamp authority: %v", err)
	}
}

func TestVerifyBlobBindsTheExactBytes(t *testing.T) {
	blob := realListBlob(t)
	client := compiledClient(t)
	changed := func(index int) []byte {
		document := bytes.Clone(blob.document)
		document[index] ^= 0x01
		return document
	}
	for _, test := range []struct {
		name     string
		document []byte
	}{
		{name: "first byte changed", document: changed(0)},
		{name: "middle byte changed", document: changed(len(blob.document) / 2)},
		{name: "last byte changed", document: changed(len(blob.document) - 1)},
		{name: "one byte added", document: append(bytes.Clone(blob.document), '\n')},
		{name: "last byte removed", document: blob.document[:len(blob.document)-1]},
		{name: "empty", document: nil},
		{name: "another signed document", document: azureRolloutBlob(t).document},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := client.VerifyBlob(test.document, blob.bundle, custodyListSignerIdentity, custodyListSignerIssuer); err == nil {
				t.Fatal("the bundle verified over bytes it does not sign")
			}
		})
	}
}

func TestVerifyBlobRefusesAChangedOrMalformedBundle(t *testing.T) {
	blob := realListBlob(t)
	other := azureRolloutBlob(t)
	legacy := gcpLegacyBlob(t)
	client := compiledClient(t)
	for _, test := range []struct {
		name     string
		document []byte
		bundle   []byte
		reason   string
	}{
		{
			name: "signature with one changed byte",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				signature := jsonObject(t, bundle["messageSignature"])
				signature["signature"] = changeLastByte(t, signature["signature"])
			}),
		},
		{
			name: "stated digest with one changed byte",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				digest := jsonObject(t, jsonObject(t, bundle["messageSignature"])["messageDigest"])
				digest["digest"] = changeLastByte(t, digest["digest"])
			}),
		},
		{
			name: "integrated time moved by one second",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				// One second after the fixture's own log time: still inside the
				// signing certificate's ten minutes, so that only the log's
				// signature over the time can refuse it.
				firstLogEntry(t, bundle)["integratedTime"] = strconv.FormatInt(realListIntegratedTime+1, 10)
			}),
			reason: "log inclusion",
		},
		{
			name: "no signed entry timestamp",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				delete(firstLogEntry(t, bundle), "inclusionPromise")
			}),
			reason: "verified log entry integrated timestamps",
		},
		{
			name: "no transparency log entry",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				jsonObject(t, bundle["verificationMaterial"])["tlogEntries"] = []any{}
			}),
			reason: "log inclusion",
		},
		{
			name: "certificate of another signed blob",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				var donor map[string]any
				if err := json.Unmarshal(other.bundle, &donor); err != nil {
					t.Fatal(err)
				}
				jsonObject(t, bundle["verificationMaterial"])["certificate"] = jsonObject(t, donor["verificationMaterial"])["certificate"]
			}),
		},
		{
			name: "attestation envelope in place of the message signature",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				statement := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"blob","digest":{"sha256":"` + realListSHA256 + `"}}],"predicateType":"https://example.com/predicate","predicate":{}}`
				signature := jsonObject(t, bundle["messageSignature"])["signature"]
				delete(bundle, "messageSignature")
				bundle["dsseEnvelope"] = map[string]any{
					"payload":     base64.StdEncoding.EncodeToString([]byte(statement)),
					"payloadType": "application/vnd.in-toto+json",
					"signatures":  []any{map[string]any{"sig": signature}},
				}
			}),
			reason: "holds a DSSE envelope, not a message signature",
		},
		{
			name: "no signature content at all",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				delete(bundle, "messageSignature")
			}),
			reason: "holds no message signature",
		},
		{name: "legacy cosign bundle, of the former signer", document: legacy.document, bundle: legacy.bundle, reason: "legacy cosign bundle"},
		{name: "first half of the bundle", bundle: blob.bundle[:len(blob.bundle)/2], reason: "parsing bundle"},
		{name: "empty bundle", bundle: nil, reason: "parsing bundle"},
		{
			name: "unknown field",
			bundle: editJSON(t, blob.bundle, func(bundle map[string]any) {
				bundle["extra"] = "value"
			}),
			reason: "parsing bundle",
		},
		{
			name:   "field that appears twice",
			bundle: []byte(strings.Replace(string(blob.bundle), `{"mediaType":`, `{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","mediaType":`, 1)),
			reason: "parsing bundle",
		},
		{name: "bytes after the bundle", bundle: append(bytes.Clone(blob.bundle), []byte(" {}")...), reason: "parsing bundle"},
	} {
		t.Run(test.name, func(t *testing.T) {
			document := test.document
			if document == nil {
				document = blob.document
			}
			if bytes.Equal(test.bundle, blob.bundle) {
				t.Fatal("the test did not change the bundle")
			}
			_, err := client.VerifyBlob(document, test.bundle, custodyListSignerIdentity, custodyListSignerIssuer)
			if err == nil {
				t.Fatal("verified")
			}
			if !strings.Contains(err.Error(), test.reason) {
				t.Fatalf("refused for another reason than %q: %v", test.reason, err)
			}
		})
	}
}

// The media type is not covered by any signature: it only tells the verifier
// which rules to read the bundle by. Each bundle here is the real signed one
// under another media type that sigstore-go itself can read, or under none.
func TestVerifyBlobAcceptsOnlyTheExactBundleMediaType(t *testing.T) {
	blob := realListBlob(t)
	client := compiledClient(t)
	var bundle map[string]any
	if err := json.Unmarshal(blob.bundle, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle["mediaType"] != "application/vnd.dev.sigstore.bundle.v0.3+json" {
		t.Fatalf("fixture bundle has media type %v", bundle["mediaType"])
	}
	for _, mediaType := range []string{
		"application/vnd.dev.sigstore.bundle+json;version=0.1",
		"application/vnd.dev.sigstore.bundle+json;version=0.2",
		"application/vnd.dev.sigstore.bundle+json;version=0.3",
		"application/vnd.dev.sigstore.bundle.v0.1+json",
		"application/vnd.dev.sigstore.bundle.v0.2+json",
		"application/vnd.dev.sigstore.bundle.v0.3.0+json",
		"application/vnd.dev.sigstore.bundle.v0.4+json",
		"APPLICATION/VND.DEV.SIGSTORE.BUNDLE.V0.3+JSON",
		"application/vnd.dev.sigstore.bundle.v0.3+json ",
		"",
	} {
		t.Run("media type "+mediaType, func(t *testing.T) {
			relabelled := editJSON(t, blob.bundle, func(bundle map[string]any) {
				bundle["mediaType"] = mediaType
			})
			_, err := client.VerifyBlob(blob.document, relabelled, custodyListSignerIdentity, custodyListSignerIssuer)
			if err == nil {
				t.Fatalf("verified a bundle with the media type %q", mediaType)
			}
			if !strings.Contains(err.Error(), "media type") || !strings.Contains(err.Error(), "is not accepted") {
				t.Fatalf("refused for another reason than the media type: %v", err)
			}
		})
	}
	t.Run("no media type", func(t *testing.T) {
		unlabelled := editJSON(t, blob.bundle, func(bundle map[string]any) {
			delete(bundle, "mediaType")
		})
		_, err := client.VerifyBlob(blob.document, unlabelled, custodyListSignerIdentity, custodyListSignerIssuer)
		if err == nil || !strings.Contains(err.Error(), `media type "" is not accepted`) {
			t.Fatalf("err = %v, want a refusal for the missing media type", err)
		}
	})
}

// A bundle can carry an RFC 3161 timestamp from a timestamp authority in the
// trusted root in place of the log's signed entry timestamp. Everything else
// here is the real signed blob: certificate, signature, and the log entry with
// its inclusion proof. Such a bundle has no integrated time that the log
// signed, and it is refused.
func TestVerifyBlobRefusesATimestampAuthorityTimeAsTheOnlyTime(t *testing.T) {
	blob := realListBlob(t)
	var parsed map[string]any
	if err := json.Unmarshal(blob.bundle, &parsed); err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(jsonObject(t, parsed["messageSignature"])["signature"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// Inside the ten minutes for which the signing certificate was valid.
	signedAt := time.Unix(realListIntegratedTime, 0).Add(time.Minute)
	response, authorityLeaf, authorityRoot := testTimestampResponse(t, signature, signedAt)

	trustedRoot := editJSON(t, tinfoilclient.EmbeddedTrustedRoot(), func(root map[string]any) {
		root["timestampAuthorities"] = []any{map[string]any{
			"subject": map[string]any{"organization": "test", "commonName": "test timestamp authority"},
			"uri":     "https://timestamp.test.invalid",
			"certChain": map[string]any{"certificates": []any{
				map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(authorityLeaf)},
				map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(authorityRoot)},
			}},
			"validFor": map[string]any{"start": signedAt.Add(-time.Hour).UTC().Format(time.RFC3339)},
		}}
	})
	withTimestamp := func(bundle map[string]any) {
		jsonObject(t, bundle["verificationMaterial"])["timestampVerificationData"] = map[string]any{
			"rfc3161Timestamps": []any{map[string]any{"signedTimestamp": base64.StdEncoding.EncodeToString(response)}},
		}
	}
	client := sigstoreClient(t, trustedRoot)

	// With both times the bundle still verifies, and the time returned is the
	// log's, not the authority's.
	both := editJSON(t, blob.bundle, withTimestamp)
	logTimes, err := client.VerifyBlob(blob.document, both, custodyListSignerIdentity, custodyListSignerIssuer)
	if err != nil {
		t.Fatalf("the added timestamp broke the bundle: %v", err)
	}
	if len(logTimes) != 1 || logTimes[0].Unix() != realListIntegratedTime {
		t.Fatalf("log times = %v, want only the integrated time %d", logTimes, realListIntegratedTime)
	}

	onlyAuthority := editJSON(t, blob.bundle, func(bundle map[string]any) {
		withTimestamp(bundle)
		delete(firstLogEntry(t, bundle), "inclusionPromise")
	})
	if logTimes, err := client.VerifyBlob(blob.document, onlyAuthority, custodyListSignerIdentity, custodyListSignerIssuer); err == nil {
		t.Fatalf("verified with a timestamp authority's time as the only time (log times %v)", logTimes)
	}
}

// testTimestampResponse makes a timestamp authority for one test and has it
// timestamp signature at the given time. It returns the RFC 3161 response and
// the authority's leaf and root certificates. The certificates are valid for
// a century from that time, because the response also records when it was
// really made, and a verifier wants that moment inside their validity too.
func testTimestampResponse(t *testing.T, signature []byte, at time.Time) (response, leafDER, rootDER []byte) {
	t.Helper()
	notBefore, notAfter := at.Add(-time.Hour), at.AddDate(100, 0, 0)
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test timestamp root"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err = x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCertificate, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 3161 wants the timestamping key usage marked critical.
	timestamping, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:    big.NewInt(2),
		Subject:         pkix.Name{CommonName: "test timestamp authority"},
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: timestamping}},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTemplate, rootCertificate, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCertificate, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	encodedRequest, err := timestamp.CreateRequest(bytes.NewReader(signature), &timestamp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	request, err := timestamp.ParseRequest(encodedRequest)
	if err != nil {
		t.Fatal(err)
	}
	stamp := timestamp.Timestamp{
		HashAlgorithm: request.HashAlgorithm,
		HashedMessage: request.HashedMessage,
		Time:          at,
		Policy:        asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2},
	}
	response, err = stamp.CreateResponseWithOpts(leafCertificate, leafKey, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return response, leafDER, rootDER
}

// custodyListHarness gives a verifier a scripted TUF fetch, a clock that only
// the test moves and timers that only the test fires. Nothing in it reaches
// the network.
type custodyListHarness struct {
	t        *testing.T
	verifier *custodyListVerifier

	mu      sync.Mutex
	now     time.Time
	fetches int
	script  []func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error)
	timers  []custodyListTimer
	logged  bytes.Buffer
}

type custodyListTimer struct {
	duration time.Duration
	fire     chan time.Time
	fired    bool
}

// newCustodyListHarness builds a verifier on the given compiled root. Each
// fetch runs the next function of the script; a fetch beyond the script fails
// the test.
func newCustodyListHarness(t *testing.T, compiledRoot []byte, script ...func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error)) *custodyListHarness {
	t.Helper()
	h := &custodyListHarness{
		t:      t,
		now:    time.Unix(1_800_000_000, 0),
		script: script,
	}
	previous := log.Writer()
	log.SetOutput(harnessLog{h})
	t.Cleanup(func() { log.SetOutput(previous) })
	h.verifier = newCustodyListVerifierFrom(compiledRoot, h.fetch)
	h.verifier.after = h.after
	h.verifier.now = h.clock
	return h
}

type harnessLog struct{ h *custodyListHarness }

func (w harnessLog) Write(line []byte) (int, error) {
	w.h.mu.Lock()
	defer w.h.mu.Unlock()
	return w.h.logged.Write(line)
}

func (h *custodyListHarness) logs() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.logged.String()
}

func (h *custodyListHarness) fetch(ctx context.Context, previous *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
	h.mu.Lock()
	h.fetches++
	if len(h.script) == 0 {
		h.mu.Unlock()
		h.t.Error("a TUF fetch was started that the test did not expect")
		return nil, nil, errors.New("unexpected fetch")
	}
	next := h.script[0]
	h.script = h.script[1:]
	h.mu.Unlock()
	return next(ctx, previous)
}

func (h *custodyListHarness) fetchCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.fetches
}

func (h *custodyListHarness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *custodyListHarness) advance(duration time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.now = h.now.Add(duration)
}

func (h *custodyListHarness) after(duration time.Duration) <-chan time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	fire := make(chan time.Time, 1)
	h.timers = append(h.timers, custodyListTimer{duration: duration, fire: fire})
	return fire
}

// timerCount tells how many timers of the given duration the verifier has
// asked for so far.
func (h *custodyListHarness) timerCount(duration time.Duration) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	count := 0
	for _, timer := range h.timers {
		if timer.duration == duration {
			count++
		}
	}
	return count
}

// awaitTimers waits until the verifier has asked for count timers of the
// given duration.
func (h *custodyListHarness) awaitTimers(duration time.Duration, count int) {
	h.t.Helper()
	h.await(func() bool { return h.timerCount(duration) >= count }, "the verifier did not start its timer of "+duration.String())
}

// awaitLog waits until the verifier has logged the given text.
func (h *custodyListHarness) awaitLog(text string) {
	h.t.Helper()
	h.await(func() bool { return strings.Contains(h.logs(), text) }, "the verifier did not log "+text)
}

func (h *custodyListHarness) await(reached func() bool, otherwise string) {
	h.t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for !reached() {
		if time.Now().After(deadline) {
			h.t.Fatal(otherwise)
		}
		time.Sleep(time.Millisecond)
	}
}

// fire ends the oldest running timer of the given duration.
func (h *custodyListHarness) fire(duration time.Duration) {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	for index := range h.timers {
		if h.timers[index].duration == duration && !h.timers[index].fired {
			h.timers[index].fired = true
			h.timers[index].fire <- h.now
			return
		}
	}
	h.t.Fatalf("no running timer of %s", duration)
}

func (h *custodyListHarness) post(body string) *httptest.ResponseRecorder {
	return h.send(httptest.NewRequest(http.MethodPost, "/verify-custody-list", strings.NewReader(body)))
}

func (h *custodyListHarness) send(request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	h.verifier.handle(recorder, request)
	return recorder
}

func (h *custodyListHarness) postBlob(blob signedBlob) *httptest.ResponseRecorder {
	return h.post(custodyListRequest(blob.document, blob.bundle))
}

func custodyListRequest(document, bundle []byte) string {
	return `{"document":"` + base64.StdEncoding.EncodeToString(document) + `","bundle":"` + base64.StdEncoding.EncodeToString(bundle) + `"}`
}

func fetchFails(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
	return nil, nil, errors.New("no network in this test")
}

func fetchReturns(client *sigstore.Client) func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
	return func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		return client, sigstore.TUFStateFromRoot([]byte("test-root")), nil
	}
}

// The limit after which a fetch that has not returned is given up.
const custodyListTestGiveUp = 2*time.Minute + 10*time.Second

// requireRefused checks the status and that the answer is no success answer
// of any kind.
func requireRefused(t *testing.T, recorder *httptest.ResponseRecorder, status int) {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("status = %d, want %d (body %q)", recorder.Code, status, recorder.Body.String())
	}
	if recorder.Code == http.StatusOK || strings.Contains(recorder.Body.String(), custodyListPolicy) ||
		strings.Contains(recorder.Body.String(), "document_sha256") {
		t.Fatalf("a refusal looks like a success answer: status %d body %q", recorder.Code, recorder.Body.String())
	}
}

func requireVerified(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	if recorder.Code != http.StatusOK || recorder.Body.String() != realListAnswer {
		t.Fatalf("status = %d body %q, want 200 and the answer for the signed blob", recorder.Code, recorder.Body.String())
	}
}

func TestCustodyListHandlerAnswersForTheSignedBlob(t *testing.T) {
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot())
	blob := realListBlob(t)
	recorder := h.postBlob(blob)
	requireVerified(t, recorder)
	if contentType := recorder.Header().Get("Content-Type"); contentType != "application/json" {
		t.Fatalf("Content-Type = %q", contentType)
	}
	var answer custodyListResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(blob.document)
	if answer.DocumentSHA256 != hex.EncodeToString(digest[:]) || answer.IntegratedTime != realListIntegratedTime || answer.Policy != "custody-list-gcp-v1" {
		t.Fatalf("answer = %+v", answer)
	}
	if h.fetchCount() != 0 {
		t.Fatal("a successful verification started a TUF fetch")
	}
}

func TestCustodyListHandlerRefusesWhatTheSignerDidNotSign(t *testing.T) {
	blob := realListBlob(t)
	other := azureRolloutBlob(t)
	legacy := gcpLegacyBlob(t)
	changedDocument := bytes.Clone(blob.document)
	changedDocument[len(changedDocument)/2] ^= 0x01
	changedSignature := editJSON(t, blob.bundle, func(bundle map[string]any) {
		signature := jsonObject(t, bundle["messageSignature"])
		signature["signature"] = changeLastByte(t, signature["signature"])
	})
	for _, test := range []struct {
		name     string
		document []byte
		bundle   []byte
	}{
		{name: "document with one changed byte", document: changedDocument, bundle: blob.bundle},
		{name: "signature with one changed byte", document: blob.document, bundle: changedSignature},
		{name: "blob signed by another workflow", document: other.document, bundle: other.bundle},
		{name: "bundle of the accepted signer with another document", document: other.document, bundle: blob.bundle},
		{name: "bundle of another workflow with the accepted document", document: blob.document, bundle: other.bundle},
		{name: "legacy cosign bundle, of the former signer", document: legacy.document, bundle: legacy.bundle},
		{name: "first half of the bundle", document: blob.document, bundle: blob.bundle[:len(blob.bundle)/2]},
		{name: "document in place of the bundle", document: blob.document, bundle: blob.document},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The failed verification starts one fetch, which fails too.
			h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), fetchFails)
			recorder := h.post(custodyListRequest(test.document, test.bundle))
			requireRefused(t, recorder, http.StatusForbidden)
			if !strings.Contains(recorder.Body.String(), "custody list signature is not verified") {
				t.Fatalf("refusal does not say why: %q", recorder.Body.String())
			}
			digest := sha256.Sum256(test.document)
			if !strings.Contains(h.logs(), "custody list verification refused document_sha256="+hex.EncodeToString(digest[:])) {
				t.Fatalf("refusal was not logged with the document hash: %q", h.logs())
			}
		})
	}
}

func TestCustodyListHandlerRefusesMalformedRequests(t *testing.T) {
	blob := realListBlob(t)
	document := base64.StdEncoding.EncodeToString(blob.document)
	bundle := base64.StdEncoding.EncodeToString(blob.bundle)
	valid := custodyListRequest(blob.document, blob.bundle)
	padded := valid + strings.Repeat(" ", custodyListMaxRequestBytes-len(valid))
	// The base64 of a field whose length is not a multiple of three ends in
	// padding. Two ways to spell it wrongly that a lenient decoder takes for
	// the same bytes: without the padding, and with one of the unused bits
	// before the padding set. Without Strict(), StdEncoding decodes the
	// second to exactly the signed bytes, so the request would verify and be
	// answered with 200. Which field has padding depends on the fixture's
	// lengths: every field that has it gets both cases, and at least one has.
	const stdBase64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	type paddingCase struct{ name, body string }
	var paddingCases []paddingCase
	for _, field := range []struct {
		name    string
		encoded string
		raw     []byte
		body    func(value string) string
	}{
		{"document", document, blob.document, func(value string) string { return `{"document":"` + value + `","bundle":"` + bundle + `"}` }},
		{"bundle", bundle, blob.bundle, func(value string) string { return `{"document":"` + document + `","bundle":"` + value + `"}` }},
	} {
		unpadded := strings.TrimRight(field.encoded, "=")
		if unpadded == field.encoded {
			continue
		}
		last := len(unpadded) - 1
		index := strings.IndexByte(stdBase64Alphabet, unpadded[last])
		if index < 0 {
			t.Fatalf("unexpected base64 character %q before the padding of the %s", unpadded[last], field.name)
		}
		altered := []byte(field.encoded)
		altered[last] = stdBase64Alphabet[index^1]
		if string(altered) == field.encoded {
			t.Fatalf("the test did not alter the padding bits of the %s", field.name)
		}
		if decoded, err := base64.StdEncoding.DecodeString(string(altered)); err != nil || !bytes.Equal(decoded, field.raw) {
			t.Fatalf("the altered %s does not decode to the valid one without Strict(): err=%v", field.name, err)
		}
		paddingCases = append(paddingCases,
			paddingCase{"base64 without padding, " + field.name, field.body(unpadded)},
			paddingCase{"base64 with nonzero padding bits, " + field.name, field.body(string(altered))},
		)
	}
	if len(paddingCases) == 0 {
		t.Fatal("neither field of the fixture has base64 padding: the padding rules are not exercised")
	}
	// Two bytes whose base64 differs between the standard and the URL
	// alphabet: "+/8=" and "-_8=".
	urlAlphabet := base64.URLEncoding.EncodeToString([]byte{0xfb, 0xff})

	// Nearly every body below is the valid request with one thing wrong, so
	// it would be answered with 200 if its rule were not enforced.
	type malformedRequest struct {
		name   string
		method string
		body   string
		status int
		reason string
	}
	tests := []malformedRequest{
		{name: "GET", method: http.MethodGet, body: valid, status: http.StatusMethodNotAllowed, reason: "method not allowed"},
		{name: "PUT", method: http.MethodPut, body: valid, status: http.StatusMethodNotAllowed, reason: "method not allowed"},
		{name: "one byte over the size limit", body: padded + " ", status: http.StatusRequestEntityTooLarge, reason: "too large"},
		{name: "unknown field", body: `{"document":"` + document + `","bundle":"` + bundle + `","extra":"x"}`, status: http.StatusBadRequest, reason: "unknown field"},
		{name: "field name in another case", body: `{"Document":"` + document + `","bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "unknown field"},
		{name: "document twice", body: `{"document":"AAAA","document":"` + document + `","bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "duplicate field"},
		{name: "bundle twice", body: `{"document":"` + document + `","bundle":"AAAA","bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "duplicate field"},
		{name: "no bundle", body: `{"document":"` + document + `"}`, status: http.StatusBadRequest, reason: "missing field"},
		{name: "no document", body: `{"bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "missing field"},
		{name: "empty object", body: `{}`, status: http.StatusBadRequest, reason: "missing field"},
		{name: "empty document", body: `{"document":"","bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "field is empty"},
		{name: "empty bundle", body: `{"document":"` + document + `","bundle":""}`, status: http.StatusBadRequest, reason: "field is empty"},
		{name: "document is a number", body: `{"document":1,"bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "not a string"},
		{name: "document is null", body: `{"document":null,"bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "not a string"},
		{name: "bundle is an object", body: `{"document":"` + document + `","bundle":{}}`, status: http.StatusBadRequest, reason: "not a string"},
		{name: "bundle is a list", body: `{"document":"` + document + `","bundle":["` + bundle + `"]}`, status: http.StatusBadRequest, reason: "not a string"},
		{name: "base64 with a line break", body: `{"document":"` + document[:8] + `\n` + document[8:] + `","bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "standard base64"},
		{name: "base64 in the URL alphabet", body: `{"document":"` + urlAlphabet + `","bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "standard base64"},
		{name: "second object after the first", body: valid + `{}`, status: http.StatusBadRequest, reason: "data after the JSON object"},
		{name: "text after the object", body: valid + `x`, status: http.StatusBadRequest, reason: "data after the JSON object"},
		{name: "list around the object", body: `[` + valid + `]`, status: http.StatusBadRequest, reason: "not a JSON object"},
		{name: "empty body", body: ``, status: http.StatusBadRequest, reason: "not a JSON object"},
		{name: "no comma between the fields", body: `{"document":"` + document + `" "bundle":"` + bundle + `"}`, status: http.StatusBadRequest, reason: "malformed JSON"},
		{name: "comma after the last field", body: `{"document":"` + document + `","bundle":"` + bundle + `",}`, status: http.StatusBadRequest, reason: "malformed JSON"},
		{name: "object not closed", body: strings.TrimSuffix(valid, "}"), status: http.StatusBadRequest, reason: "malformed JSON"},
	}
	for _, padding := range paddingCases {
		tests = append(tests, malformedRequest{name: padding.name, body: padding.body, status: http.StatusBadRequest, reason: "standard base64"})
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot())
			method := test.method
			if method == "" {
				method = http.MethodPost
			}
			recorder := h.send(httptest.NewRequest(method, "/verify-custody-list", strings.NewReader(test.body)))
			requireRefused(t, recorder, test.status)
			if !strings.Contains(recorder.Body.String(), test.reason) {
				t.Fatalf("body = %q, want the reason %q", recorder.Body.String(), test.reason)
			}
			if h.fetchCount() != 0 {
				t.Fatal("a malformed request started a TUF fetch")
			}
		})
	}

	// The limit itself is accepted: spaces after the object are not data.
	if len(padded) != custodyListMaxRequestBytes {
		t.Fatalf("padded request has %d bytes", len(padded))
	}
	requireVerified(t, newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot()).post(padded))
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, errors.New("connection lost") }
func (brokenBody) Close() error             { return nil }

func TestCustodyListHandlerRefusesABodyItCannotRead(t *testing.T) {
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot())
	request := httptest.NewRequest(http.MethodPost, "/verify-custody-list", nil)
	request.Body = brokenBody{}
	recorder := h.send(request)
	requireRefused(t, recorder, http.StatusBadRequest)
	if !strings.Contains(recorder.Body.String(), "unreadable custody list request") {
		t.Fatalf("body = %q", recorder.Body.String())
	}
}

func TestCustodyListHandlerLimitsTheDecodedSizes(t *testing.T) {
	blob := realListBlob(t)
	// Spaces after a bundle's JSON are not data, so the padded bundles are
	// still the signed one and verify when the size rule lets them through.
	paddedBundle := func(size int) []byte {
		return append(bytes.Clone(blob.bundle), bytes.Repeat([]byte(" "), size-len(blob.bundle))...)
	}
	unsigned := func(size int) []byte { return bytes.Repeat([]byte("x"), size) }

	t.Run("bundle at its limit", func(t *testing.T) {
		h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot())
		requireVerified(t, h.post(custodyListRequest(blob.document, paddedBundle(64*1024))))
	})
	t.Run("bundle one byte over its limit", func(t *testing.T) {
		h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot())
		recorder := h.post(custodyListRequest(blob.document, paddedBundle(64*1024+1)))
		requireRefused(t, recorder, http.StatusRequestEntityTooLarge)
		if !strings.Contains(recorder.Body.String(), "over its size limit") {
			t.Fatalf("body = %q", recorder.Body.String())
		}
	})
	t.Run("document at its limit", func(t *testing.T) {
		// No signed document of this size exists, so the request gets as far
		// as the signature check and is refused there: one failed
		// verification, which starts one fetch.
		h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), fetchFails)
		requireRefused(t, h.post(custodyListRequest(unsigned(16*1024), blob.bundle)), http.StatusForbidden)
		if h.fetchCount() != 1 {
			t.Fatalf("%d TUF fetches, want the 1 that follows a failed verification", h.fetchCount())
		}
	})
	t.Run("document one byte over its limit", func(t *testing.T) {
		// Refused for its size before any verification, so no fetch starts.
		h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot())
		recorder := h.post(custodyListRequest(unsigned(16*1024+1), blob.bundle))
		requireRefused(t, recorder, http.StatusRequestEntityTooLarge)
		if !strings.Contains(recorder.Body.String(), "over its size limit") {
			t.Fatalf("body = %q", recorder.Body.String())
		}
		if h.fetchCount() != 0 {
			t.Fatal("an oversized document reached the signature check")
		}
	})
	t.Run("both at their limits fit in one request", func(t *testing.T) {
		request := custodyListRequest(unsigned(16*1024), paddedBundle(64*1024))
		if len(request) > custodyListMaxRequestBytes {
			t.Fatalf("a document and a bundle at their limits make a request of %d bytes, over the request limit", len(request))
		}
		h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), fetchFails)
		requireRefused(t, h.post(request), http.StatusForbidden)
	})
}

// The request literal here is the one the gateway's client test expects to
// send for the document "a" and the bundle "b".
func TestDecodeCustodyListRequestReadsTheWireForm(t *testing.T) {
	document, bundle, err := decodeCustodyListRequest([]byte(`{"document":"YQ==","bundle":"Yg=="}`))
	if err != nil || string(document) != "a" || string(bundle) != "b" {
		t.Fatalf("decoded %q %q %v", document, bundle, err)
	}
	// The order of the two keys does not matter, and neither does JSON
	// whitespace.
	document, bundle, err = decodeCustodyListRequest([]byte(" {\n\"bundle\" : \"Yg==\" , \"document\" : \"YQ==\" }\n"))
	if err != nil || string(document) != "a" || string(bundle) != "b" {
		t.Fatalf("decoded %q %q %v", document, bundle, err)
	}
}

func TestCustodyListHandlerNeverAnswers200WithoutAVerifiedSignature(t *testing.T) {
	blob := realListBlob(t)
	t.Run("no trusted root at all", func(t *testing.T) {
		h := newCustodyListHarness(t, []byte("not a trusted root"), fetchFails)
		if h.verifier.current.Load() != nil {
			t.Fatal("an unreadable compiled root produced a client")
		}
		recorder := h.postBlob(blob)
		requireRefused(t, recorder, http.StatusForbidden)
		if !strings.Contains(recorder.Body.String(), "no Sigstore trusted root is loaded") {
			t.Fatalf("body = %q", recorder.Body.String())
		}
	})
	for _, list := range []string{"ctlogs", "tlogs", "certificateAuthorities"} {
		t.Run("trusted root without "+list, func(t *testing.T) {
			h := newCustodyListHarness(t, compiledRootWithout(t, list), fetchFails)
			requireRefused(t, h.postBlob(blob), http.StatusForbidden)
		})
	}
	t.Run("verified signature without a log time", func(t *testing.T) {
		if _, err := custodyListIntegratedTime(nil); err == nil {
			t.Fatal("an answer could be built without a verified log time")
		}
	})
}

func TestCustodyListIntegratedTimeIsTheEarliestVerifiedLogTime(t *testing.T) {
	first := time.Unix(realListIntegratedTime, 0)
	later := first.Add(time.Second)
	for _, test := range []struct {
		name     string
		logTimes []time.Time
		want     int64
	}{
		{name: "one time", logTimes: []time.Time{first}, want: first.Unix()},
		{name: "earliest first", logTimes: []time.Time{first, later}, want: first.Unix()},
		{name: "earliest last", logTimes: []time.Time{later, later.Add(time.Hour), first}, want: first.Unix()},
		{name: "no time"},
		{name: "empty list", logTimes: []time.Time{}},
		{name: "zero time", logTimes: []time.Time{{}}},
		{name: "start of the Unix era", logTimes: []time.Time{time.Unix(0, 0)}},
		{name: "a usable time and a zero time", logTimes: []time.Time{first, {}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			integrated, err := custodyListIntegratedTime(test.logTimes)
			if test.want == 0 {
				if err == nil {
					t.Fatalf("accepted %v as %v", test.logTimes, integrated)
				}
				return
			}
			if err != nil || integrated.Unix() != test.want {
				t.Fatalf("integrated time = %v, %v, want %d", integrated, err, test.want)
			}
		})
	}
}

func TestCustodyListRefusalReasonsAreOneShortPrintableLine(t *testing.T) {
	if got := custodyListOneLine("line one\nline two\r\x00\x1b[31m caf\xc3\xa9 \x7f"); got != "line one?line two???[31m caf?? ?" {
		t.Fatalf("one line = %q", got)
	}
	if got := custodyListOneLine(strings.Repeat("a", custodyListMaxReasonBytes+1)); got != strings.Repeat("a", custodyListMaxReasonBytes) {
		t.Fatalf("a long text was cut to %d bytes", len(got))
	}

	// The sender chooses the name of an unknown bundle field, and the bundle
	// parser repeats it in its error. JSON lets a name hold these bytes as
	// they are: a delete character, accented letters and a line separator.
	blob := realListBlob(t)
	name := "forged\x7f caf\u00e9 \u2028 line " + strings.Repeat("x", 4096)
	bundle := []byte(`{"` + name + `":1}`)
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), fetchFails)
	recorder := h.post(custodyListRequest(blob.document, bundle))
	requireRefused(t, recorder, http.StatusForbidden)
	reason := strings.TrimSuffix(recorder.Body.String(), "\n")
	if len(reason) != custodyListMaxReasonBytes || !strings.HasPrefix(reason, "custody list signature is not verified: parsing bundle") {
		t.Fatalf("reason has %d bytes: %q", len(reason), reason)
	}
	for _, character := range []byte(reason) {
		if character < 0x20 || character > 0x7e {
			t.Fatalf("reason holds the byte %#x", character)
		}
	}
	refusals := 0
	for _, line := range strings.Split(strings.TrimSuffix(h.logs(), "\n"), "\n") {
		if strings.Contains(line, "custody list verification refused") {
			refusals++
			if len(line) > custodyListMaxReasonBytes+256 {
				t.Fatalf("refusal log line has %d bytes", len(line))
			}
		}
	}
	if refusals != 1 {
		t.Fatalf("the refusal was logged on %d lines: %q", refusals, h.logs())
	}
}

func TestCustodyListHandlerVerifiesTwoRequestsAtOnceAndNoMore(t *testing.T) {
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot())
	blob := realListBlob(t)
	if cap(h.verifier.slots) != 2 {
		t.Fatalf("%d verifications may run at once, want 2", cap(h.verifier.slots))
	}
	h.verifier.slots <- struct{}{}
	h.verifier.slots <- struct{}{}

	// With both places taken a request waits; its caller leaving ends the
	// wait without a verification.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodPost, "/verify-custody-list", strings.NewReader(custodyListRequest(blob.document, blob.bundle))).WithContext(ctx)
	requireRefused(t, h.send(request), http.StatusRequestTimeout)

	<-h.verifier.slots
	requireVerified(t, h.postBlob(blob))
	if len(h.verifier.slots) != 1 {
		t.Fatalf("a finished request left %d places taken, want the 1 the test holds", len(h.verifier.slots))
	}
}

func TestCustodyListRefreshOnDemandAfterAFailedVerification(t *testing.T) {
	blob := realListBlob(t)
	// The compiled root of this verifier cannot verify the blob; the fetched
	// one can.
	h := newCustodyListHarness(t, compiledRootWithout(t, "ctlogs"), fetchReturns(compiledClient(t)))
	recorder := h.postBlob(blob)
	requireVerified(t, recorder)
	if h.fetchCount() != 1 {
		t.Fatalf("%d TUF fetches, want 1", h.fetchCount())
	}
	if h.timerCount(20*time.Second) != 1 || h.timerCount(custodyListTestGiveUp) != 1 {
		t.Fatalf("timers asked for: %d of 20s and %d of %s, want one of each: the request's wait and the fetch's own limit",
			h.timerCount(20*time.Second), h.timerCount(custodyListTestGiveUp), custodyListTestGiveUp)
	}
	if !strings.Contains(h.logs(), "Sigstore trusted root refreshed through TUF") {
		t.Fatalf("the refresh was not logged: %q", h.logs())
	}
	// The fetched root stays: the next request needs no fetch.
	requireVerified(t, h.postBlob(blob))
	if h.fetchCount() != 1 {
		t.Fatalf("%d TUF fetches after a second request, want 1", h.fetchCount())
	}
}

func TestCustodyListRefreshOnDemandWaitsOutThePause(t *testing.T) {
	blob := realListBlob(t)
	h := newCustodyListHarness(t, compiledRootWithout(t, "ctlogs"), fetchFails, fetchReturns(compiledClient(t)))

	requireRefused(t, h.postBlob(blob), http.StatusForbidden)
	if h.fetchCount() != 1 {
		t.Fatalf("%d TUF fetches after the first failed verification, want 1", h.fetchCount())
	}

	// Ten minutes after the start of that fetch is not yet more than ten
	// minutes ago.
	for _, step := range []time.Duration{time.Second, 5 * time.Minute, 5*time.Minute - time.Second} {
		h.advance(step)
		requireRefused(t, h.postBlob(blob), http.StatusForbidden)
		if h.fetchCount() != 1 {
			t.Fatalf("a failed verification inside the pause started fetch number %d", h.fetchCount())
		}
	}

	h.advance(time.Nanosecond)
	requireVerified(t, h.postBlob(blob))
	if h.fetchCount() != 2 {
		t.Fatalf("%d TUF fetches after the pause, want 2", h.fetchCount())
	}
}

func TestCustodyListFetchOfTheLoopCountsForThePause(t *testing.T) {
	blob := realListBlob(t)
	withoutLogs := compiledRootWithout(t, "ctlogs")
	h := newCustodyListHarness(t, withoutLogs, fetchReturns(sigstoreClient(t, withoutLogs)), fetchReturns(compiledClient(t)))

	ended := h.verifier.startRefresh(false)
	if ended == nil {
		t.Fatal("the loop's fetch did not start")
	}
	<-ended
	h.advance(10 * time.Minute)
	requireRefused(t, h.postBlob(blob), http.StatusForbidden)
	if h.fetchCount() != 1 {
		t.Fatalf("a failed verification within ten minutes of the loop's fetch started fetch number %d", h.fetchCount())
	}
	h.advance(time.Nanosecond)
	requireVerified(t, h.postBlob(blob))
}

func TestCustodyListFailedRefreshKeepsTheClient(t *testing.T) {
	blob := realListBlob(t)
	other := azureRolloutBlob(t)
	for _, test := range []struct {
		name  string
		fetch func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error)
		log   string
	}{
		{name: "fetch fails", fetch: fetchFails, log: "no network in this test"},
		{name: "fetch panics", fetch: func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			panic("broken fetch")
		}, log: "panic: broken fetch"},
		{name: "fetch returns nothing", fetch: func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			return nil, nil, nil
		}, log: "no client returned"},
		{name: "fetch returns client without state", fetch: func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
			return compiledClient(t), nil, nil
		}, log: "no state returned"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), test.fetch)
			before := h.verifier.current.Load()
			requireRefused(t, h.postBlob(other), http.StatusForbidden)
			if h.fetchCount() != 1 {
				t.Fatalf("%d TUF fetches, want 1", h.fetchCount())
			}
			if h.verifier.current.Load() != before {
				t.Fatal("a failed refresh replaced the client")
			}
			requireVerified(t, h.postBlob(blob))
			failures := strings.Count(h.logs(), "Sigstore trusted root refresh failed, keeping the current root")
			if failures != 1 || !strings.Contains(h.logs(), test.log) {
				t.Fatalf("the failed refresh was logged %d times: %q", failures, h.logs())
			}
		})
	}
}

func TestCustodyListRefreshOnDemandRetriesOnceAndDoesNotLoop(t *testing.T) {
	other := azureRolloutBlob(t)
	fresh := compiledClient(t)
	// The fetched root is as good as the compiled one, and the blob is still
	// not signed by the accepted workflow.
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), fetchReturns(fresh))
	requireRefused(t, h.postBlob(other), http.StatusForbidden)
	if h.fetchCount() != 1 {
		t.Fatalf("%d TUF fetches for one refused request, want 1", h.fetchCount())
	}
	if h.verifier.current.Load() != fresh {
		t.Fatal("the fetched root is not the current one")
	}
	if refusals := strings.Count(h.logs(), "custody list verification refused"); refusals != 1 {
		t.Fatalf("one refused request was logged %d times", refusals)
	}
}

func TestCustodyListRefreshOnDemandGivesUpAfterItsLimit(t *testing.T) {
	blob := realListBlob(t)
	good := compiledClient(t)
	release := make(chan struct{})
	started := make(chan struct{})
	slowFetch := func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		close(started)
		<-release
		return good, sigstore.TUFStateFromRoot([]byte("slow-root")), nil
	}
	h := newCustodyListHarness(t, compiledRootWithout(t, "ctlogs"), slowFetch)
	before := h.verifier.current.Load()

	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() { answered <- h.postBlob(blob) }()
	<-started
	h.awaitTimers(20*time.Second, 1)
	select {
	case recorder := <-answered:
		t.Fatalf("the request did not wait for the fetch: status %d", recorder.Code)
	case <-time.After(50 * time.Millisecond):
	}
	h.fire(20 * time.Second)
	requireRefused(t, <-answered, http.StatusForbidden)
	if !strings.Contains(h.logs(), "refresh on demand did not finish in 20s") {
		t.Fatalf("giving up was not logged: %q", h.logs())
	}

	// The pause is over, but that fetch is still in progress, inside its own
	// time limit, so no other one starts.
	h.advance(11 * time.Minute)
	requireRefused(t, h.postBlob(blob), http.StatusForbidden)
	if h.verifier.startRefresh(false) != nil {
		t.Fatal("a second fetch started while the first was still in progress")
	}
	if h.fetchCount() != 1 {
		t.Fatalf("%d TUF fetches, want 1", h.fetchCount())
	}

	// When it returns inside its limit, its root is put in place, although
	// the request that started it has long been answered.
	close(release)
	deadline := time.Now().Add(2 * time.Minute)
	for h.verifier.current.Load() == before {
		if time.Now().After(deadline) {
			t.Fatal("the root of the late fetch was not put in place")
		}
		time.Sleep(time.Millisecond)
	}
	requireVerified(t, h.postBlob(blob))
}

func TestCustodyListRequestStopsWaitingWhenItsCallerLeaves(t *testing.T) {
	blob := realListBlob(t)
	release := make(chan struct{})
	started := make(chan struct{})
	h := newCustodyListHarness(t, compiledRootWithout(t, "ctlogs"), func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		close(started)
		<-release
		return nil, nil, errors.New("released by the test")
	})
	ctx, cancel := context.WithCancel(context.Background())
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		request := httptest.NewRequest(http.MethodPost, "/verify-custody-list", strings.NewReader(custodyListRequest(blob.document, blob.bundle)))
		answered <- h.send(request.WithContext(ctx))
	}()
	<-started
	cancel()
	requireRefused(t, <-answered, http.StatusForbidden)

	close(release)
	deadline := time.Now().Add(2 * time.Minute)
	for !strings.Contains(h.logs(), "released by the test") {
		if time.Now().After(deadline) {
			t.Fatal("the fetch did not end")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCustodyListVerificationDoesNotWaitForARunningFetch(t *testing.T) {
	blob := realListBlob(t)
	release := make(chan struct{})
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		<-release
		return nil, nil, errors.New("released by the test")
	})
	ended := h.verifier.startRefresh(false)
	if ended == nil {
		t.Fatal("the fetch did not start")
	}
	// The fetch has not returned, and requests are answered all the same:
	// accepted ones and refused ones.
	requireVerified(t, h.postBlob(blob))
	requireRefused(t, h.postBlob(azureRolloutBlob(t)), http.StatusForbidden)
	requireRefused(t, h.postBlob(formerSignerBlob(t)), http.StatusForbidden)
	select {
	case <-ended:
		t.Fatal("the fetch ended before the test released it")
	default:
	}
	close(release)
	<-ended
}

// awaitDone waits for a context to be cancelled.
func awaitDone(t *testing.T, ctx context.Context, otherwise string) {
	t.Helper()
	select {
	case <-ctx.Done():
		// The fetch's own limit of two minutes ends it too, much later.
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("%s: %v", otherwise, ctx.Err())
		}
	case <-time.After(2 * time.Minute):
		t.Fatal(otherwise)
	}
}

// A fetch that never returns must not stop every later one. The first fetch
// here pays no heed to its context and returns only when the test lets it.
func TestCustodyListFetchThatNeverReturnsIsGivenUpAndALaterFetchWorks(t *testing.T) {
	blob := realListBlob(t)
	withoutLogs := compiledRootWithout(t, "ctlogs")
	good := compiledClient(t)
	late := sigstoreClient(t, withoutLogs)
	release := make(chan struct{})
	contexts := make(chan context.Context, 1)
	stuck := func(ctx context.Context, _ *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		contexts <- ctx
		<-release
		return late, sigstore.TUFStateFromRoot([]byte("late-root")), nil
	}
	h := newCustodyListHarness(t, withoutLogs, stuck, fetchReturns(good))
	compiled := h.verifier.current.Load()

	// A refused request starts the fetch and stops waiting for it after 20 s.
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() { answered <- h.postBlob(blob) }()
	stuckContext := <-contexts
	h.awaitTimers(20*time.Second, 1)
	h.fire(20 * time.Second)
	requireRefused(t, <-answered, http.StatusForbidden)

	// Until the fetch is given up it is the one in progress. The pause is
	// over, and still no other fetch starts.
	h.advance(11 * time.Minute)
	requireRefused(t, h.postBlob(blob), http.StatusForbidden)
	if h.fetchCount() != 1 {
		t.Fatalf("%d TUF fetches while the first is in progress, want 1", h.fetchCount())
	}
	if stuckContext.Err() != nil {
		t.Fatal("the fetch's context ended before the fetch was given up")
	}

	// At the limit plus the grace it is given up: one line, the root stays,
	// and the fetch's context is ended so that a fetch which listens stops.
	h.awaitTimers(custodyListTestGiveUp, 1)
	h.fire(custodyListTestGiveUp)
	h.awaitLog("refresh failed, keeping the current root: no result after 2m10s, given up")
	awaitDone(t, stuckContext, "the context of a given-up fetch was not ended")
	if h.verifier.current.Load() != compiled {
		t.Fatal("giving a fetch up changed the root")
	}

	// A later fetch can start and succeed. The next refused request starts
	// it and is answered under the root it returns.
	requireVerified(t, h.postBlob(blob))
	if h.fetchCount() != 2 || h.verifier.current.Load() != good {
		t.Fatalf("%d TUF fetches after the first was given up, want a second one whose root is in place", h.fetchCount())
	}

	// The given-up fetch returns at last, with a root that cannot verify the
	// blob. That root is dropped; the newer one stays.
	close(release)
	h.awaitLog("returned after it was given up")
	if h.verifier.current.Load() != good {
		t.Fatal("the late result of a given-up fetch replaced a newer root")
	}
	requireVerified(t, h.postBlob(blob))
	if failures := strings.Count(h.logs(), "Sigstore trusted root refresh failed, keeping the current root"); failures != 1 {
		t.Fatalf("the given-up fetch was logged as failed %d times: %q", failures, h.logs())
	}
	if h.fetchCount() != 2 {
		t.Fatalf("%d TUF fetches in all, want 2", h.fetchCount())
	}
}

func TestCustodyListLoopGoesOnAfterAGivenUpFetch(t *testing.T) {
	good := compiledClient(t)
	release := make(chan struct{})
	started := make(chan struct{})
	stuck := func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		close(started)
		<-release
		return nil, nil, errors.New("released by the test")
	}
	h := newCustodyListHarness(t, compiledRootWithout(t, "ctlogs"), stuck, fetchReturns(good))
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		h.verifier.refreshLoop(ctx)
		close(stopped)
	}()

	<-started
	h.awaitTimers(custodyListTestGiveUp, 1)
	if h.timerCount(12*time.Hour) != 0 {
		t.Fatal("the loop went on to its wait while its fetch was still in progress")
	}
	h.fire(custodyListTestGiveUp)

	// The loop waits its twelve hours and then fetches again, successfully.
	h.awaitTimers(12*time.Hour, 1)
	h.advance(12 * time.Hour)
	h.fire(12 * time.Hour)
	h.awaitTimers(12*time.Hour, 2)
	if h.fetchCount() != 2 || h.verifier.current.Load() != good {
		t.Fatalf("%d TUF fetches, want a second one whose root is in place", h.fetchCount())
	}

	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Minute):
		t.Fatal("the loop did not stop with its context")
	}
	close(release)
	h.awaitLog("returned after it was given up")
}

func TestCustodyListFetchGetsAContextThatEndsAtTheLimit(t *testing.T) {
	contexts := make(chan context.Context, 1)
	remaining := make(chan time.Duration, 1)
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), func(ctx context.Context, _ *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		deadline, limited := ctx.Deadline()
		if !limited {
			remaining <- -1
		} else {
			remaining <- time.Until(deadline)
		}
		contexts <- ctx
		return nil, nil, errors.New("no network in this test")
	})
	ended := h.verifier.startRefresh(false)
	if ended == nil {
		t.Fatal("the fetch did not start")
	}
	<-ended
	if left := <-remaining; left <= 2*time.Minute-10*time.Second || left > 2*time.Minute {
		t.Fatalf("the fetch's context had %s left, want the two minutes of the fetch limit", left)
	}
	// A fetch that has ended does not keep its context alive.
	awaitDone(t, <-contexts, "the context of an ended fetch was not released")
}

// recordingRoundTripper stands in for the network under http.DefaultClient.
// It answers no request; it only notes each one.
type recordingRoundTripper struct {
	marker any

	mu     sync.Mutex
	urls   []string
	marked []bool
}

func (r *recordingRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.urls = append(r.urls, request.URL.String())
	r.marked = append(r.marked, request.Context().Value(r.marker) != nil)
	r.mu.Unlock()
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("no network in this test")
}

// The fork's bounded stateful constructor must send every request of the TUF
// fetch with the caller's context. Without that, a deadline on the context
// would bound nothing.
func TestNewClientWithStateSendsEveryRequestWithItsContext(t *testing.T) {
	type markerKey struct{}
	transport := &recordingRoundTripper{marker: markerKey{}}
	previous := http.DefaultClient
	http.DefaultClient = &http.Client{Transport: transport}
	t.Cleanup(func() { http.DefaultClient = previous })

	ctx := context.WithValue(context.Background(), markerKey{}, "this fetch")
	client, state, err := sigstore.NewClientWithState(ctx, nil)
	if err == nil || client != nil || state != nil {
		t.Fatalf("a fetch whose requests all fail returned client=%v state=%v err=%v", client, state, err)
	}
	if !strings.Contains(err.Error(), "no network in this test") {
		t.Fatalf("err = %v, want the failure of the request", err)
	}

	// An ended context ends the fetch at its next request, with that
	// context's own error.
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if client, state, err := sigstore.NewClientWithState(ended, nil); !errors.Is(err, context.Canceled) || client != nil || state != nil {
		t.Fatalf("client=%v state=%v err=%v, want nil, nil and the context's cancellation", client, state, err)
	}

	transport.mu.Lock()
	defer transport.mu.Unlock()
	if len(transport.urls) != 2 {
		t.Fatalf("requests = %v, want one per fetch: a fetch stops at the first request that fails", transport.urls)
	}
	for index, url := range transport.urls {
		if !strings.HasPrefix(url, "https://tuf-repo-cdn.sigstore.dev/") || !strings.HasSuffix(url, ".root.json") {
			t.Fatalf("request %d went to %s, want the next root of the Sigstore TUF repository", index, url)
		}
		if !transport.marked[index] {
			t.Fatalf("request %d to %s did not carry the caller's context", index, url)
		}
	}
}

func TestCustodyListLoopFetchesOncePerTwelveHours(t *testing.T) {
	blob := realListBlob(t)
	withoutLogs := compiledRootWithout(t, "ctlogs")
	good := compiledClient(t)
	unusable := sigstoreClient(t, withoutLogs)
	// The compiled root cannot verify the blob. The loop's fetches then fail,
	// return a good root, fail again, and return a root that cannot verify.
	h := newCustodyListHarness(t, withoutLogs, fetchFails, fetchReturns(good), fetchFails, fetchReturns(unusable))
	compiled := h.verifier.current.Load()

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		h.verifier.refreshLoop(ctx)
		close(stopped)
	}()

	for round, want := range []*sigstore.Client{compiled, good, good, unusable} {
		// The loop asks for its timer of twelve hours only after its fetch
		// has ended.
		h.awaitTimers(12*time.Hour, round+1)
		if h.fetchCount() != round+1 {
			t.Fatalf("round %d: %d TUF fetches, want %d", round, h.fetchCount(), round+1)
		}
		if h.verifier.current.Load() != want {
			t.Fatalf("round %d: the current root is not the expected one", round)
		}
		if round < 3 {
			h.advance(12 * time.Hour)
			h.fire(12 * time.Hour)
		}
	}
	if failures := strings.Count(h.logs(), "Sigstore trusted root refresh failed, keeping the current root"); failures != 2 {
		t.Fatalf("two failed fetches were logged on %d lines: %q", failures, h.logs())
	}
	// The last fetch was started just now, so this failed verification
	// starts none on demand, and the root that fetch returned refuses.
	requireRefused(t, h.postBlob(blob), http.StatusForbidden)
	if h.fetchCount() != 4 {
		t.Fatalf("%d TUF fetches after four rounds and one refused request, want 4", h.fetchCount())
	}

	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Minute):
		t.Fatal("the loop did not stop with its context")
	}
	// Four fetches, each with its own limit, and four waits of twelve hours:
	// the loop asked for no other timer and no further one.
	h.mu.Lock()
	defer h.mu.Unlock()
	asked := map[time.Duration]int{}
	for _, timer := range h.timers {
		asked[timer.duration]++
	}
	if len(asked) != 2 || asked[12*time.Hour] != 4 || asked[custodyListTestGiveUp] != 4 {
		t.Fatalf("timers asked for: %v", asked)
	}
}

func TestCustodyListLoopStopsWhileItsFetchIsRunning(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	h := newCustodyListHarness(t, tinfoilclient.EmbeddedTrustedRoot(), func(context.Context, *sigstore.TUFState) (*sigstore.Client, *sigstore.TUFState, error) {
		close(started)
		<-release
		return nil, nil, errors.New("released by the test")
	})
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		h.verifier.refreshLoop(ctx)
		close(stopped)
	}()
	<-started
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Minute):
		t.Fatal("the loop did not stop while its fetch was running")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Minute)
	for !strings.Contains(h.logs(), "released by the test") {
		if time.Now().After(deadline) {
			t.Fatal("the fetch did not end")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCustodyListProductionVerifierUsesTheCompiledRootAndTUF(t *testing.T) {
	v := newCustodyListVerifier()
	if v.current.Load() == nil {
		t.Fatal("the compiled trusted root is unusable")
	}
	if v.fetch == nil || v.after == nil || v.now == nil {
		t.Fatal("the production verifier has no fetch, timer or clock")
	}
	if !v.lastAttempt.IsZero() || v.running != nil || v.tufState != nil {
		t.Fatal("constructing the verifier started a fetch or populated TUF state")
	}
	// Keep this test off the network whatever happens below.
	v.fetch = fetchFails
	blob := realListBlob(t)
	answer, err := v.verify(context.Background(), blob.document, blob.bundle)
	if err != nil || answer.DocumentSHA256 != realListSHA256 || answer.IntegratedTime != realListIntegratedTime || answer.Policy != custodyListPolicy {
		t.Fatalf("answer = %+v, %v", answer, err)
	}

	// The accessor hands out a copy: changing it does not change the root the
	// fork verifies with.
	root := tinfoilclient.EmbeddedTrustedRoot()
	for index := range root {
		root[index] = 0
	}
	if bytes.Equal(root, tinfoilclient.EmbeddedTrustedRoot()) {
		t.Fatal("the compiled trusted root can be changed through its accessor")
	}
}

func TestCustodyListCompiledValues(t *testing.T) {
	for name, pair := range map[string][2]any{
		"policy":           {custodyListPolicy, "custody-list-gcp-v1"},
		"signer identity":  {custodyListSignerIdentity, "https://github.com/Lore-Hex/quill-cloud-proxy/.github/workflows/custody-list-gcp.yml@refs/heads/main"},
		"signer issuer":    {custodyListSignerIssuer, "https://token.actions.githubusercontent.com"},
		"document limit":   {custodyListMaxDocumentBytes, 16 * 1024},
		"bundle limit":     {custodyListMaxBundleBytes, 64 * 1024},
		"request limit":    {custodyListMaxRequestBytes, 128 * 1024},
		"concurrency":      {custodyListConcurrency, 2},
		"refresh interval": {custodyListRootRefreshInterval, 12 * time.Hour},
		"on-demand pause":  {custodyListOnDemandPause, 10 * time.Minute},
		"on-demand limit":  {custodyListOnDemandLimit, 20 * time.Second},
		"fetch limit":      {custodyListRootFetchLimit, 2 * time.Minute},
		"fetch grace":      {custodyListRootFetchGrace, 10 * time.Second},
		"give-up in tests": {custodyListTestGiveUp, custodyListRootFetchLimit + custodyListRootFetchGrace},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s = %v, want %v", name, pair[0], pair[1])
		}
	}
}

func TestCustodyListIsWiredIntoTheSidecarAndReadsNoEnvironment(t *testing.T) {
	mainSource, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"\tcustodyListAttestor := newCustodyListVerifier()\n",
		"\tgo custodyListAttestor.refreshLoop(ctx)\n",
		"\tmux.HandleFunc(\"/verify-custody-list\", custodyListAttestor.handle)\n",
	} {
		if strings.Count(string(mainSource), line) != 1 {
			t.Errorf("main.go does not hold exactly one %q", strings.TrimSpace(line))
		}
	}
	source, err := os.ReadFile("custody_list.go")
	if err != nil {
		t.Fatal(err)
	}
	// The production verifier starts from the compiled root, fetches through
	// the fork's stateful TUF client with a context, and runs on the real timer
	// and clock.
	for _, line := range []string{
		"\treturn newCustodyListVerifierFrom(tinfoilclient.EmbeddedTrustedRoot(), sigstore.NewClientWithState)\n",
		"\t\tafter: time.After,\n",
		"\t\tnow:   time.Now,\n",
	} {
		if strings.Count(string(source), line) != 1 {
			t.Errorf("custody_list.go does not hold exactly one %q", strings.TrimSpace(line))
		}
	}
	for _, forbidden := range []string{`"os"`, `"flag"`, "os.Getenv", "os.LookupEnv", "os.Environ"} {
		if strings.Contains(string(source), forbidden) {
			t.Errorf("custody_list.go uses %s; the check must not depend on the environment or on flags", forbidden)
		}
	}
	// No non-test Go file in the sidecar may mention the test-only root helper
	// or the removed stateless constructor.
	goFiles, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sidecarDir, err := os.OpenRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sidecarDir.Close() }()
	checked := 0
	for _, path := range goFiles {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		checked++
		content, err := sidecarDir.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"TUFStateFromRoot", "NewClientWithContext"} {
			if strings.Contains(string(content), forbidden) {
				t.Errorf("%s contains %s", path, forbidden)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no non-test Go files were checked in the sidecar package")
	}
}

var _ io.Writer = harnessLog{}
