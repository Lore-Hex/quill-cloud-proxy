package sealedfmt

import (
	"bytes"
	"cmp"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type jobFileCase struct {
	Variant string `json:"variant"`
	Job     string `json:"job_file_json"`
	Expect  struct {
		Accepted      bool   `json:"accepted"`
		WrittenAsRead bool   `json:"written_as_read"`
		Writer        string `json:"writer_json"`
		Rule          string `json:"rule"`
		Reason        string `json:"reason"`
	} `json:"expect"`
	ResultKey *struct {
		Seed    string `json:"seed_hex"`
		Private string `json:"private_hex"`
		Public  string `json:"public_b64"`
	} `json:"result_key"`
	Answer *struct {
		Returned  string `json:"returned_json"`
		Plaintext string `json:"plaintext"`
	} `json:"answer"`
}

// SDKs own the on-disk encoding. Check the gateway artifacts in the
// decoded jobs, including those named in the reference writer's output.
type savedJob struct {
	BatchID  string `json:"batch_id"`
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
	Count    int64  `json:"count"`
	Header   string `json:"header"`
	Enc      string `json:"enc"`
	Result   struct {
		Suite    string `json:"suite"`
		Public   string `json:"public_key"`
		Seed     string `json:"private_seed"`
		External string `json:"external"`
	} `json:"result_key"`
	Epoch struct {
		ID      string `json:"id"`
		Signing string `json:"result_signing_key"`
		Seal    int64  `json:"seal_not_after"`
		Open    int64  `json:"open_not_after"`
	} `json:"epoch"`
	Evidence struct {
		Document string `json:"document"`
	} `json:"key_evidence"`
	State    string `json:"state"`
	Body     string `json:"body"`
	Receipt  string `json:"receipt"`
	Refusal  string `json:"refusal"`
	Replaces *struct {
		BatchID string `json:"batch_id"`
		Header  string `json:"header"`
		Enc     string `json:"enc"`
	} `json:"replaces"`
	CustomIDs []string `json:"custom_ids"`
}

func decodeFixture[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Each refusal breaks one rule. The file-only cases (members, version,
// forms, state and local IDs) check the fixture's stated difference here.
// The SDKs exercise their own readers and byte-for-byte writers.
func checkSavedJob(t *testing.T, raw string, e testEpoch) (savedJob, Batch, testResultKey, string) {
	t.Helper()
	var j savedJob
	var b Batch
	var k testResultKey
	doc, err := readAnswer([]byte(raw), 0)
	if err != nil {
		return j, b, k, "not_json"
	}
	required := []string{"v", "batch_id", "endpoint", "model", "count", "header", "enc", "result_key", "epoch", "key_evidence", "state"}
	for _, name := range required {
		if doc[name] == nil {
			return j, b, k, "missing_member"
		}
	}
	allowed := append(required, "custom_ids", "body", "receipt", "refusal", "replaces")
	for name := range doc {
		if !slices.Contains(allowed, name) {
			return j, b, k, "unknown_member"
		}
	}
	if string(doc["v"]) == "2" {
		return j, b, k, "newer"
	}
	if string(doc["v"]) != "1" {
		return j, b, k, "version"
	}
	j = decodeFixture[savedJob](t, []byte(raw))
	if string(doc["body"]) == "null" || (j.Result.Seed == "") == (j.Result.External == "") {
		return j, b, k, "invalid_value"
	}
	b = must[Batch](t)(BatchFromReadHeaders(j.Header, j.Enc))
	h := b.Header
	if j.BatchID != b.ID {
		return j, b, k, "batch_id"
	}
	if j.Endpoint != h.Endpoint || j.Model != h.Model || j.Count != h.Count {
		return j, b, k, "header_mismatch"
	}
	if j.Result.Suite != h.ResultSuite || !bytes.Equal(unb64(t, j.Result.Public), h.ResultKey) {
		return j, b, k, "result_key_mismatch"
	}
	if len(j.CustomIDs) > 0 && int64(len(j.CustomIDs)) != h.Count {
		return j, b, k, "custom_ids"
	}
	if j.Result.Seed != "" {
		s, ok := suiteNamed(h.ResultSuite)
		if !ok {
			t.Fatal("unknown result suite")
		}
		p := must[hpke.PrivateKey](t)(s.kem.DeriveKeyPair(unb64(t, j.Result.Seed)))
		if !bytes.Equal(p.PublicKey().Bytes(), h.ResultKey) {
			return j, b, k, "seed_mismatch"
		}
		k = testResultKey{suite: h.ResultSuite, private: p, public: h.ResultKey}
	}
	document := decodeFixture[sealingDocument](t, unb64(t, j.Evidence.Document))
	if !slices.ContainsFunc(document.Epochs, func(d documentEpoch) bool {
		return d.ID == e.id.String() && d.ID == j.Epoch.ID &&
			d.Signing.Public == j.Epoch.Signing && bytes.Equal(e.public, unb64(t, j.Epoch.Signing)) &&
			d.Seal == j.Epoch.Seal && d.Open == j.Epoch.Open &&
			e.keyIDs[h.Suite] == h.KeyID && slices.ContainsFunc(d.Keys, func(key documentKey) bool {
			return key.Suite == h.Suite && key.ID == h.KeyID && bytes.Equal(unb64(t, key.Public), e.publicKeys[h.Suite])
		})
	}) {
		return j, b, k, "epoch_mismatch"
	}
	if !slices.Contains([]string{"accepted", "sealed", "refused"}, j.State) ||
		(j.State == "accepted") != (j.Receipt != "") ||
		(j.State == "accepted") != (j.Body == "") ||
		(j.State == "refused") != (j.Refusal != "") {
		return j, b, k, "state"
	}
	if j.Receipt != "" && VerifyReceipt(e.public, unb64(t, j.Receipt), b.ID, b.HeaderHash) != nil {
		return j, b, k, "receipt"
	}
	if j.Refusal != "" {
		if _, err := CheckRefusal(unb64(t, j.Refusal), b, e.public); err != nil {
			return j, b, k, "refusal"
		}
	}
	if r := j.Replaces; r != nil {
		old := must[Batch](t)(BatchFromReadHeaders(r.Header, r.Enc))
		if old.ID != r.BatchID || old.ID == b.ID {
			return j, b, k, "replaces"
		}
	}
	return j, b, k, ""
}

func TestJobFileVectors(t *testing.T) {
	var file struct {
		Set   string        `json:"set"`
		About string        `json:"about"`
		Cases []jobFileCase `json:"cases"`
	}
	loadVector(t, "job-file.json", &file)
	if file.Set != "job file" || len(file.Cases) < 41 {
		t.Fatal("missing job cases")
	}
	e := loadEpochs(t)["epoch"]
	rules := map[string]string{
		"not_json":            "json",
		"unknown_member":      "members",
		"missing_member":      "members",
		"newer":               "version",
		"invalid_value":       "forms",
		"seed_mismatch":       "seed",
		"header_mismatch":     "header_fields",
		"result_key_mismatch": "result_key",
		"epoch_mismatch":      "epoch",
	}
	for _, c := range file.Cases {
		t.Run(c.Variant, func(t *testing.T) {
			j, b, _, reason := checkSavedJob(t, c.Job, e)
			want := c.Expect
			if reason != "" {
				rule := rules[reason]
				if rule == "" {
					rule = reason
				}
				if want.Accepted || want.Reason != "job_file_"+reason || want.Rule != rule {
					t.Fatalf("unexpected refusal at %s", rule)
				}
				return
			}
			if !want.Accepted || want.Rule != "" || want.Reason != "" || want.WrittenAsRead != (want.Writer == "") {
				t.Fatal("unexpected acceptance or writer outcome")
			}
			if want.Writer != "" {
				written, _, _, why := checkSavedJob(t, want.Writer, e)
				if why != "" || !reflect.DeepEqual(written, j) {
					t.Fatal("writer changed the job")
				}
			}
			if (c.ResultKey == nil) != (c.Answer == nil) {
				t.Fatal("unpaired result and answer")
			}
			if c.ResultKey == nil {
				return
			}
			r := c.ResultKey
			if j.Result.Seed != "" {
				mustEqual(t, "saved seed", unb64(t, j.Result.Seed), unhex(t, r.Seed))
				resultKeyOf(t, resultKeyVector{Suite: j.Result.Suite, SeedHex: r.Seed, PrivateHex: r.Private, PublicB64: r.Public})
			}
			key := privateKeyOf(t, j.Result.Suite, unhex(t, r.Private))
			mustEqual(t, "result public key", key.PublicKey().Bytes(), b.Header.ResultKey)
			a := must[Answer](t)(ParseReturnedAnswer([]byte(c.Answer.Returned)))
			if err := VerifyAnswer(e.public, a, b.ID, b.HeaderHash, b.Header.Count, a.Run); err != nil {
				t.Fatal(err)
			}
			plain := must[[]byte](t)(OpenAnswer(j.Result.Suite, key, a, b.ID, b.HeaderHash, b.Header.Count, a.Run))
			mustEqual(t, "job answer", plain, []byte(c.Answer.Plaintext))
		})
	}
}

type documentKey struct {
	ID     string `json:"key_id"`
	Suite  string `json:"suite"`
	Public string `json:"public_key"`
}

type documentEpoch struct {
	ID      string        `json:"epoch_id"`
	Created int64         `json:"created_at"`
	Seal    int64         `json:"seal_not_after"`
	Open    int64         `json:"open_not_after"`
	Keys    []documentKey `json:"keys"`
	Signing struct {
		Alg    string `json:"alg"`
		Public string `json:"public_key"`
	} `json:"result_signing_key"`
	Preferred bool `json:"preferred"`
}

type sealingDocument struct {
	Epochs []documentEpoch `json:"epochs"`
	List   struct {
		IssuedAt int64  `json:"issued_at"`
		Hash     string `json:"sha256"`
	} `json:"custody_list"`
}

func bindingOf(t *testing.T, raw []byte) string {
	t.Helper()
	input := must[[]byte](t)(newCanonical("trustedrouter-sealed-v1/sealing-key-document", len(raw)+4).bytes(raw).encoded())
	sum := sha256.Sum256(input)
	return hex.EncodeToString(sum[:])
}

func TestSealingDocumentVectors(t *testing.T) {
	var file struct {
		Set    string `json:"set"`
		About  string `json:"about"`
		Now    int64  `json:"now"`
		Policy struct {
			Audience     string   `json:"audience"`
			Kind         string   `json:"att_kind"`
			Issuer       string   `json:"issuer"`
			Project      string   `json:"project_number"`
			Account      string   `json:"service_account"`
			Models       []string `json:"hwmodels"`
			Schema       string   `json:"custody_list_schema"`
			Plane        string   `json:"custody_list_plane"`
			Signer       string   `json:"custody_signer_identity"`
			SignerIssuer string   `json:"custody_signer_issuer"`
			MediaType    string   `json:"bundle_media_type"`
			Margin       int64    `json:"seal_window_margin_seconds"`
		} `json:"policy"`
		JWKS  string `json:"jwks_json"`
		Root  string `json:"trusted_root_json"`
		Valid struct {
			Answer   string `json:"answer_json"`
			Document string `json:"document_json"`
			Binding  string `json:"binding_hex"`
			List     string `json:"custody_list_json"`
			Bundle   string `json:"custody_bundle_json"`
		} `json:"valid"`
		Cases []struct {
			Variant string `json:"variant"`
			Answer  string `json:"answer_json"`
			List    string `json:"custody_list_json"`
			Bundle  string `json:"custody_bundle_json"`
			Expect  struct {
				Accepted   bool   `json:"accepted"`
				Check      int    `json:"check"`
				Rule       string `json:"rule"`
				Reason     string `json:"reason"`
				Epoch      string `json:"epoch_id"`
				Digest     string `json:"image_digest"`
				Issued     int64  `json:"list_issued_at"`
				Integrated int64  `json:"integrated_time"`
			} `json:"expect"`
		} `json:"cases"`
	}

	loadVector(t, "sealing-document.json", &file)
	v := file.Valid
	if file.Set != "key document" || len(file.Cases) < 54 ||
		!json.Valid([]byte(file.JWKS)) || !json.Valid([]byte(file.Root)) ||
		bindingOf(t, []byte(v.Document)) != v.Binding {
		t.Fatal("incomplete document fixtures or wrong binding")
	}
	type envelope struct {
		Document string `json:"document"`
		Att      string `json:"att"`
		Kind     string `json:"att_kind"`
	}
	base := decodeFixture[envelope](t, []byte(v.Answer))
	mustEqual(t, "document", unb64(t, base.Document), []byte(v.Document))
	epochs := loadEpochs(t)
	for _, c := range file.Cases {
		t.Run(c.Variant, func(t *testing.T) {
			want := c.Expect
			if want.Accepted != (want.Check == 0) || want.Accepted != (want.Rule == "") ||
				want.Accepted != (want.Reason == "") || want.Check < 0 || want.Check > 6 {
				t.Fatal("inconsistent document verdict")
			}
			reply := []byte(cmp.Or(c.Answer, v.Answer))
			fields, err := readAnswer(reply, 0)
			if want.Check == 1 {
				switch want.Reason {
				case "invalid_envelope":
					if err == nil {
						t.Fatal("valid envelope")
					}
				case "envelope_unknown_field":
					if len(fields) <= 3 {
						t.Fatal("no extra field")
					}
				case "envelope_missing_field":
					if fields["att_kind"] != nil {
						t.Fatal("kind present")
					}
				case "invalid_att_kind":
					if fields["att_kind"] == nil || isString(fields["att_kind"], file.Policy.Kind) {
						t.Fatal("kind unchanged")
					}
				default:
					t.Fatal("unknown envelope rule")
				}
				return
			}
			answer := decodeFixture[envelope](t, reply)
			if err != nil || len(fields) != 3 || answer.Kind != file.Policy.Kind || answer.Att == "" {
				t.Fatal("invalid document envelope")
			}
			raw := unb64(t, answer.Document)
			doc := decodeFixture[sealingDocument](t, raw)
			if len(doc.Epochs) != len(epochs) {
				t.Fatal("wrong epoch count")
			}
			var preferred documentEpoch
			ordered := true
			for _, d := range doc.Epochs {
				e := epochs["epoch"]
				if d.ID != e.id.String() {
					e = epochs["other-epoch"]
				}
				if d.ID != e.id.String() || len(d.Keys) != len(e.publicKeys) || d.Signing.Alg != "Ed25519" {
					t.Fatal("unexpected document epoch")
				}
				mustEqual(t, "signing public key", unb64(t, d.Signing.Public), e.public)
				for _, k := range d.Keys {
					pub := unb64(t, k.Public)
					if k.ID != testKeyID(t, k.Suite, pub) || e.keyIDs[k.Suite] != k.ID {
						t.Fatal("wrong sealing key id")
					}
					mustEqual(t, "sealing public key", pub, e.publicKeys[k.Suite])
				}
				ordered = ordered && d.Created < d.Seal && d.Seal < d.Open
				if d.Preferred {
					preferred = d
				}
			}

			// JWT trust and claim validation belong to the SDK verifier.
			// Its check 2 cases change the attestation alone. In the later
			// cases compare the payload's nonce with our canonical binding.
			if want.Check == 2 {
				if !strings.HasPrefix(want.Rule, "token_") || answer.Att == base.Att || answer.Document != base.Document {
					t.Fatal("expected changed attestation only")
				}
				return
			}
			parts := strings.Split(answer.Att, ".")
			if len(parts) != 3 {
				t.Fatal("incomplete attestation")
			}
			var payload struct {
				Nonce   string `json:"eat_nonce"`
				Submods struct {
					Container struct {
						Digest string `json:"image_digest"`
					} `json:"container"`
				} `json:"submods"`
			}
			if err := json.Unmarshal(must[[]byte](t)(base64.RawURLEncoding.DecodeString(parts[1])), &payload); err != nil {
				t.Fatal(err)
			}
			bound := bindingOf(t, raw) == payload.Nonce
			if !bound || !ordered || want.Check == 3 {
				wrongBinding := !bound && ordered && want.Rule == "binding" && want.Reason == "document_binding_mismatch"
				wrongOrder := bound && !ordered && want.Rule == "document_form" && want.Reason == "invalid_document"
				if want.Check != 3 || !(wrongBinding || wrongOrder) {
					t.Fatal("unexpected binding or epoch order")
				}
				return
			}

			listBytes := []byte(cmp.Or(c.List, v.List))
			bundle := cmp.Or(c.Bundle, v.Bundle)
			// The SDK also verifies Sigstore and the list policy. Require
			// the indicated material to differ in those refusal fixtures.
			if want.Check == 4 {
				switch {
				case strings.HasPrefix(want.Rule, "bundle_"):
					if bundle == v.Bundle || want.Reason != "custody_list_signature_invalid" {
						t.Fatal("unchanged bundle or wrong refusal")
					}
				case strings.HasPrefix(want.Rule, "list_"):
					if string(listBytes) == v.List && bundle == v.Bundle && answer.Document == base.Document {
						t.Fatal("unchanged list evidence")
					}
				default:
					t.Fatal("unknown custody rule")
				}
				return
			}
			var list struct {
				Schema  string   `json:"schema"`
				Plane   string   `json:"plane"`
				Issued  int64    `json:"issued_at"`
				Digests []string `json:"image_digests"`
			}
			if err := json.Unmarshal(listBytes, &list); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(listBytes)
			if list.Schema != file.Policy.Schema || list.Plane != file.Policy.Plane ||
				list.Issued < doc.List.IssuedAt || list.Issued == doc.List.IssuedAt && doc.List.Hash != hex.EncodeToString(sum[:]) {
				t.Fatal("wrong document list binding")
			}
			digest := payload.Submods.Container.Digest
			if !slices.Contains(list.Digests, digest) {
				if want.Check != 5 || want.Rule != "image_digest_listed" || want.Reason != "image_digest_not_in_custody_list" {
					t.Fatal("unexpected unlisted digest")
				}
				return
			}
			if preferred.ID == "" || preferred.Seal <= file.Now+file.Policy.Margin {
				if want.Check != 6 || (preferred.ID == "") != (want.Rule == "preferred_epoch" && want.Reason == "no_preferred_epoch") ||
					(preferred.ID != "") != (want.Rule == "seal_window_margin" && want.Reason == "seal_window_margin") {
					t.Fatal("unexpected seal window")
				}
				return
			}
			var log struct {
				Material struct {
					Entries []struct {
						Time int64 `json:"integratedTime,string"`
					} `json:"tlogEntries"`
				} `json:"verificationMaterial"`
			}
			if err := json.Unmarshal([]byte(bundle), &log); err != nil {
				t.Fatal(err)
			}
			if !want.Accepted || want.Epoch != preferred.ID ||
				want.Digest != digest || want.Issued != list.Issued ||
				len(log.Material.Entries) != 1 || log.Material.Entries[0].Time != want.Integrated {
				t.Fatal("document facts differ")
			}
		})
	}
}

type toolReadSet struct {
	Args  []string `json:"args"`
	Job   string   `json:"job_file_json"`
	Cases []struct {
		Variant string `json:"variant"`
		Read    string `json:"read_response_json"`
		Saved   string `json:"saved_response_json"`
		Expect  struct {
			Exit    int     `json:"exit_code"`
			Stdout  string  `json:"stdout"`
			Answers *string `json:"answers_jsonl"`
		} `json:"expect"`
	} `json:"cases"`
}

func TestToolVectors(t *testing.T) {
	var file struct {
		Set   string `json:"set"`
		About string `json:"about"`
		Dry   []struct {
			Variant     string   `json:"variant"`
			Args        []string `json:"args"`
			Caller      string   `json:"api_key"`
			Requests    string   `json:"requests_jsonl"`
			Suite       string   `json:"suite"`
			ResultSuite string   `json:"result_suite"`
			Randomness  struct {
				Seed string `json:"result_seed_hex"`
				ID   string `json:"seal_id_hex"`
				IKM  string `json:"ikm_e_hex"`
			} `json:"randomness"`
			Expect struct {
				Exit       int      `json:"exit_code"`
				Stdout     string   `json:"stdout"`
				Job        string   `json:"job_file_json"`
				Body       string   `json:"body_file"`
				Plaintexts []string `json:"plaintexts"`
			} `json:"expect"`
		} `json:"create_dry_run"`
		Results toolReadSet `json:"results"`
		Verify  toolReadSet `json:"verify"`
	}

	loadVector(t, "tool.json", &file)
	if file.Set != "tool" || len(file.Dry) < 5 {
		t.Fatal("missing tool files")
	}
	e := loadEpochs(t)["epoch"]
	// Argument parsing, local paths and console spelling belong to the
	// SDK tools. Replay each sealed create and each returned result here.
	for _, c := range file.Dry {
		t.Run(c.Variant, func(t *testing.T) {
			w := c.Expect
			j, b, _, reason := checkSavedJob(t, w.Job, e)
			if reason != "" || w.Exit != 0 || j.State != "sealed" || len(c.Args) == 0 {
				t.Fatalf("wrong dry run: %s", reason)
			}
			owner := sha256.Sum256([]byte(c.Caller))
			create, header, opened, err := openCreate(t, []byte(w.Body), hex.EncodeToString(owner[:]), e)
			if err != nil {
				t.Fatal(err)
			}
			// Only the JSONL record terminators are removed. The space,
			// member order and UTF-8 of each record survive sealing.
			records := strings.ReplaceAll(c.Requests, "\r\n", "\n")
			if c.Suite != create.Seal.Suite || c.ResultSuite != create.Seal.ResultSuite ||
				len(opened) != len(w.Plaintexts) || strings.Join(w.Plaintexts, "\n") != strings.TrimSuffix(records, "\n") {
				t.Fatal("wrong dry run suites or requests")
			}
			mustEqual(t, "header", header, b.HeaderRaw)
			mustEqual(t, "enc", create.Seal.Enc, b.Enc)
			mustEqual(t, "seed", unhex(t, c.Randomness.Seed), unb64(t, j.Result.Seed))
			mustEqual(t, "seal id", unhex(t, c.Randomness.ID), create.Seal.SealID[:])
			enc, sender := testSender(t, c.Suite, e.publicKeys[c.Suite], header, unhex(t, c.Randomness.IKM))
			mustEqual(t, "sender enc", enc, b.Enc)
			for i, plain := range opened {
				mustEqual(t, "request", plain, []byte(w.Plaintexts[i]))
				aad := must[[]byte](t)(ItemAAD(int64(i)))
				mustEqual(t, "ciphertext", sender.seal(aad, plain), create.Requests[i])
			}
			var stdout struct {
				Dry    bool   `json:"dry_run"`
				ID     string `json:"batch_id"`
				Count  int64  `json:"count"`
				Suite  string `json:"suite"`
				Result string `json:"result_suite"`
				Body   string `json:"body_file"`
			}
			if err := json.Unmarshal([]byte(w.Stdout), &stdout); err != nil {
				t.Fatal(err)
			}
			if !stdout.Dry || stdout.ID != b.ID ||
				stdout.Count != b.Header.Count || stdout.Suite != c.Suite ||
				stdout.Result != c.ResultSuite || stdout.Body != j.Body {
				t.Fatal("dry run output differs")
			}
		})
	}
	for mode, set := range map[string]toolReadSet{"results": file.Results, "verify": file.Verify} {
		_, b, k, why := checkSavedJob(t, set.Job, e)
		if why != "" || len(set.Cases) < 4 || len(set.Args) < 2 || set.Args[1] != mode {
			t.Fatalf("incomplete %s files: %s", mode, why)
		}
		for _, c := range set.Cases {
			t.Run(mode+"/"+c.Variant, func(t *testing.T) {
				if (c.Saved != "") != (mode == "verify") || (c.Read != "") != (mode == "results") {
					t.Fatal("wrong response kind")
				}
				body := []byte(cmp.Or(c.Read, c.Saved))
				opened, err := readAndCheck(body, b, e, k)
				w := c.Expect
				if err != nil {
					var check *CheckError
					if !errors.As(err, &check) || w.Exit != 1 ||
						w.Answers != nil || w.Stdout != fmt.Sprintf(`{"verified":false,"check":%d}`+"\n", check.Check) {
						t.Fatalf("wrong refusal: %v", err)
					}
					return
				}
				summary, _, err := ReadResponseParts(body)
				if err != nil {
					t.Fatal(err)
				}
				status := must[Summary](t)(ParseSummary(summary)).Status
				extra := ""
				if mode == "results" {
					extra = fmt.Sprintf(`,"written":%d`, len(opened))
					var out strings.Builder
					for _, a := range opened {
						out.Write(a.Plaintext)
						out.WriteByte('\n')
					}
					if w.Answers == nil || *w.Answers != out.String() {
						t.Fatal("wrong answer bytes")
					}
				} else if w.Answers != nil {
					t.Fatal("unexpected answer bytes")
				}
				if w.Exit != 0 || w.Stdout != fmt.Sprintf(`{"verified":true,"batch_id":"%s","status":"%s","count":%d%s}`+"\n", b.ID, status, b.Header.Count, extra) {
					t.Fatal("wrong verified output")
				}
			})
		}
	}
}
