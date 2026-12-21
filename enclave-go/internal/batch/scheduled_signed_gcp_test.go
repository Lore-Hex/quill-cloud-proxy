//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package batch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/loadrun"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

const (
	scheduledSignedClassificationPath = "/internal/gateway/batch-classification"
	scheduledSignedManagedCreateBody  = `{"endpoint":"/v1/chat/completions","model":"trustedrouter/stand-in-chat","requests":[{"custom_id":"trload-s8-0","body":{"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=managed job=s8 item=0 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"max_tokens":22}},{"custom_id":"trload-s8-1","body":{"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=managed job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"max_tokens":22}}]}`
	scheduledSignedManagedItem1Body   = `{"max_tokens":22,"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=managed job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"model":"trustedrouter/stand-in-chat"}`
)

type scheduledSignedClassifyQuery struct {
	OwnerHash string `json:"api_key_lookup_hash"`
	BootID    string `json:"boot_id"`
	ExpiresAt int64  `json:"expires_at"`
	Nonce     string `json:"nonce"`
	Operation string `json:"operation"`
	Version   int    `json:"v"`
}

type scheduledSignedRecoveryQuery struct {
	OwnerHash     string `json:"api_key_lookup_hash"`
	BatchID       string `json:"batch_id"`
	BootID        string `json:"boot_id"`
	ExpiresAt     int64  `json:"expires_at"`
	Nonce         string `json:"nonce"`
	Operation     string `json:"operation"`
	RunGeneration uint64 `json:"run_generation"`
	Version       int    `json:"v"`
}

type scheduledSignedClassifyReply struct {
	OwnerHash  string `json:"api_key_lookup_hash"`
	BootID     string `json:"boot_id"`
	Kind       string `json:"classification"`
	ExpiresAt  int64  `json:"expires_at"`
	Generation uint64 `json:"generation,omitempty"`
	Nonce      string `json:"nonce"`
	Operation  string `json:"operation"`
	Run        string `json:"run,omitempty"`
	Version    int    `json:"v"`
	Deadline   int64  `json:"work_deadline,omitempty"`
	Workspace  string `json:"workspace_id"`
}

type scheduledSignedRecoveryReply struct {
	RecordDigest string `json:"record_digest"`
	Version      int    `json:"v"`
}

type scheduledSignedFixture struct {
	job       *heldJob
	reader    *heldProtector
	store     *recordingScheduledStore
	committed int64
	protected []byte

	identity loadrun.JobIdentity
	run      loadrun.Run
	original []byte
	pin      loadrun.JobPin

	createExpires  int64
	recoverExpires int64

	creatorBoot       loadrun.ClassificationBoot
	creatorSigner     *receipt.Signer
	replacementBoot   loadrun.ClassificationBoot
	replacementSigner *receipt.Signer
	issuer            loadrun.ClassificationIssuer
	issuerPriv        ed25519.PrivateKey
	replacement       loadrun.Classifier

	mu                 sync.Mutex
	ops                []string
	nonces             map[string]struct{}
	callbackErrs       []string
	recoverDigest      [sha256.Size]byte
	expectRecoverGen   uint64
	resumeRun          loadrun.Run
	damageRecoverProof bool
	damageResumeProof  bool
}

func newScheduledSignedFixture(t *testing.T) *scheduledSignedFixture {
	t.Helper()

	now := time.Now().UTC().Unix()
	createExpires := now + 15
	recoverExpires := now + 18
	workDeadline := now + 120
	bootValidUntil := now + 300
	issuerValidFrom := now - 60
	issuerValidUntil := now + 600

	job, _, _, keys, writer, _ := newTestScheduledFixture(t)
	job.manifest.Model = loadrun.HiddenModel
	job.manifest.Count = 2
	job.manifest.CreatedAt = now - 5
	job.manifest.DeadlineBound = workDeadline
	job.endBound = workDeadline

	creatorSigner, err := receipt.NewSignerFromSeed(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal("failed to create synthetic creator signer")
	}
	replacementSigner, err := receipt.NewSignerFromSeed(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal("failed to create synthetic replacement signer")
	}
	issuerPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	issuerPub := issuerPriv.Public().(ed25519.PublicKey)
	var pubBytes [ed25519.PublicKeySize]byte
	copy(pubBytes[:], issuerPub)
	pubDigest := sha256.Sum256(pubBytes[:])

	issuer := loadrun.ClassificationIssuer{
		Public:     pubBytes,
		KID:        base64.RawURLEncoding.EncodeToString(pubDigest[:]),
		Purpose:    loadrun.ClassificationPurpose,
		ValidFrom:  issuerValidFrom,
		ValidUntil: issuerValidUntil,
	}
	creatorBoot := loadrun.ClassificationBoot{
		BootID:     strings.Repeat("b", 32),
		ReceiptKID: creatorSigner.Kid(),
		ValidUntil: bootValidUntil,
	}
	replacementBoot := loadrun.ClassificationBoot{
		BootID:     strings.Repeat("e", 32),
		ReceiptKID: replacementSigner.Kid(),
		ValidUntil: bootValidUntil,
	}

	identity := loadrun.JobIdentity{
		OwnerHash: job.owner,
		BatchID:   job.batchID,
		Kind:      job.manifest.Kind,
		Endpoint:  job.manifest.Endpoint,
		Model:     job.manifest.Model,
		Quantity:  int(job.manifest.Count),
		Shape: loadrun.Shape{
			Phase:     "exercise",
			Job:       "s8",
			TextBytes: 96,
			MaxTokens: 22,
		},
	}
	run := loadrun.Run{
		WorkspaceID:  "example",
		OwnerHash:    job.owner,
		Name:         "sample-1",
		Generation:   1,
		WorkDeadline: workDeadline,
	}

	item0 := strings.Replace(scheduledSignedManagedItem1Body, "item=1", "item=0", 1)
	original := []byte(fmt.Sprintf(
		`{"api_key_lookup_hash":"%s","requests":[{"custom_id":"trload-s8-0","body":%s},{"custom_id":"trload-s8-1","body":%s}]}`,
		identity.OwnerHash, item0, scheduledSignedManagedItem1Body,
	))

	f := &scheduledSignedFixture{
		job:               job,
		reader:            &heldProtector{keys: keys},
		store:             newRecordingScheduledStore(),
		committed:         7,
		identity:          identity,
		run:               run,
		original:          original,
		createExpires:     createExpires,
		recoverExpires:    recoverExpires,
		creatorBoot:       creatorBoot,
		creatorSigner:     creatorSigner,
		replacementBoot:   replacementBoot,
		replacementSigner: replacementSigner,
		issuer:            issuer,
		issuerPriv:        issuerPriv,
		nonces:            make(map[string]struct{}),
		expectRecoverGen:  run.Generation,
		resumeRun:         run,
	}

	creator, err := loadrun.NewClassifier(creatorBoot, creatorSigner, issuer, f.creatorExchange)
	if err != nil {
		t.Fatal("failed to create creator classifier")
	}
	replacement, err := loadrun.NewClassifier(replacementBoot, replacementSigner, issuer, f.replacementExchange)
	if err != nil {
		t.Fatal("failed to create replacement classifier")
	}
	f.replacement = replacement

	origSnapshot := bytes.Clone(original)
	pin, frame, createdClass, err := creator.RecordJob(
		testScheduledContext(t),
		identity,
		[]byte(scheduledSignedManagedCreateBody),
		original,
		createExpires,
	)
	if err != nil {
		t.Fatal("RecordJob failed for managed public example")
	}
	defer clear(frame)

	if !bytes.Equal(original, origSnapshot) {
		t.Fatal("RecordJob mutated caller original input")
	}
	createdRun, ok := createdClass.Restricted()
	if !ok || createdRun != run || createdClass.Ordinary() {
		t.Fatal("RecordJob returned unexpected classification")
	}
	if pin.Format != loadrun.RecordedRestricted || pin.Digest != sha256.Sum256(frame) {
		t.Fatal("RecordJob returned unexpected pin")
	}

	protected, err := writer.seal(job, scheduledRecordName(job.batchID), frame)
	if err != nil {
		t.Fatal("failed to seal recorded frame")
	}
	f.pin = pin
	f.recoverDigest = pin.Digest
	f.protected = protected
	f.store.storeDirect(scheduledRecordName(job.batchID), protected, f.committed)
	return f
}

func (f *scheduledSignedFixture) recordCallbackErr(reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.callbackErrs = append(f.callbackErrs, reason)
}

func (f *scheduledSignedFixture) recordOpAndNonce(op, nonce string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, op)
	if len(nonce) != 32 || strings.Trim(nonce, "0123456789abcdef") != "" {
		f.callbackErrs = append(f.callbackErrs, op+": invalid nonce encoding")
		return false
	}
	if _, dup := f.nonces[nonce]; dup {
		f.callbackErrs = append(f.callbackErrs, op+": duplicate nonce")
		return false
	}
	f.nonces[nonce] = struct{}{}
	return true
}

func (f *scheduledSignedFixture) snapshotOps() ([]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ops := append([]string(nil), f.ops...)
	errs := append([]string(nil), f.callbackErrs...)
	return ops, errs
}

func verifySignedBoundedRequest(ctx context.Context, signer *receipt.Signer, req loadrun.ClassificationRequest) string {
	deadline, bounded := ctx.Deadline()
	if !bounded || deadline.IsZero() || ctx.Err() != nil {
		return "unbounded or canceled request context"
	}
	if req.Method != "POST" || req.Path != scheduledSignedClassificationPath {
		return "unexpected method or path"
	}
	wantAuth, err := spendlease.SignAuthorize(signer, req.Method, req.Path, []byte(req.Body))
	if err != nil || req.BootAuth == "" || req.BootAuth != wantAuth.HeaderValue() {
		return "invalid boot request signature"
	}
	return ""
}

func signScheduledClassificationReply(
	boot loadrun.ClassificationBoot,
	issuer loadrun.ClassificationIssuer,
	priv ed25519.PrivateKey,
	req loadrun.ClassificationRequest,
	body string,
) string {
	header := fmt.Sprintf(`{"alg":"EdDSA","kid":"%s","typ":"%s+jws"}`, issuer.KID, issuer.Purpose)
	reqDigest := spendlease.AuthorizeDigest(req.Method, req.Path, []byte(req.Body))
	respDigest := sha256.Sum256([]byte(body))
	claims := fmt.Sprintf(`{"boot_kid":"%s","request_sha256":"%x","response_sha256":"%x"}`,
		boot.ReceiptKID, reqDigest, respDigest)
	raw := base64.RawURLEncoding
	input := raw.EncodeToString([]byte(header)) + "." + raw.EncodeToString([]byte(claims))
	return input + "." + raw.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

func damageScheduledReplyProof(proof string) string {
	dot := strings.LastIndexByte(proof, '.')
	if dot < 0 {
		return proof
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(proof[dot+1:])
	if err != nil || len(sig) == 0 {
		return proof
	}
	sig[0] ^= 0x01
	return proof[:dot+1] + base64.RawURLEncoding.EncodeToString(sig)
}

func decodeScheduledSignedQuery(raw string, dst any) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	encoded, err := json.Marshal(dst)
	if err != nil || string(encoded) != raw {
		return loadrun.ErrDenied
	}
	return nil
}

func (f *scheduledSignedFixture) creatorExchange(ctx context.Context, req loadrun.ClassificationRequest) (loadrun.ClassificationReply, error) {
	if reason := verifySignedBoundedRequest(ctx, f.creatorSigner, req); reason != "" {
		f.recordCallbackErr("create: " + reason)
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	var q scheduledSignedClassifyQuery
	if err := decodeScheduledSignedQuery(req.Body, &q); err != nil {
		f.recordCallbackErr("create: malformed query")
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if q.Operation != "create" || q.Version != 1 || q.OwnerHash != f.identity.OwnerHash ||
		q.BootID != f.creatorBoot.BootID || q.ExpiresAt != f.createExpires {
		f.recordCallbackErr("create: mismatched query fields")
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	if !f.recordOpAndNonce("create", q.Nonce) {
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	encoded, err := json.Marshal(scheduledSignedClassifyReply{
		OwnerHash:  q.OwnerHash,
		BootID:     q.BootID,
		Kind:       "restricted",
		ExpiresAt:  q.ExpiresAt,
		Generation: f.run.Generation,
		Nonce:      q.Nonce,
		Operation:  q.Operation,
		Run:        f.run.Name,
		Version:    1,
		Deadline:   f.run.WorkDeadline,
		Workspace:  f.run.WorkspaceID,
	})
	if err != nil {
		f.recordCallbackErr("create: failed to encode reply")
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	body := string(encoded)
	proof := signScheduledClassificationReply(f.creatorBoot, f.issuer, f.issuerPriv, req, body)
	return loadrun.ClassificationReply{
		Status: 200,
		Body:   body,
		Proofs: []string{proof},
	}, nil
}

func (f *scheduledSignedFixture) replacementExchange(ctx context.Context, req loadrun.ClassificationRequest) (loadrun.ClassificationReply, error) {
	if reason := verifySignedBoundedRequest(ctx, f.replacementSigner, req); reason != "" {
		f.recordCallbackErr("replacement: " + reason)
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
	var op struct {
		Operation string `json:"operation"`
	}
	if err := json.Unmarshal([]byte(req.Body), &op); err != nil {
		f.recordCallbackErr("replacement: unreadable operation")
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}

	switch op.Operation {
	case "recover":
		var q scheduledSignedRecoveryQuery
		if err := decodeScheduledSignedQuery(req.Body, &q); err != nil {
			f.recordCallbackErr("recover: malformed query")
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		if q.Version != 1 || q.OwnerHash != f.identity.OwnerHash || q.BatchID != f.identity.BatchID ||
			q.BootID != f.replacementBoot.BootID || q.ExpiresAt != f.recoverExpires || q.RunGeneration != f.expectRecoverGen {
			f.recordCallbackErr("recover: mismatched query fields")
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		if !f.recordOpAndNonce("recover", q.Nonce) {
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		encoded, err := json.Marshal(scheduledSignedRecoveryReply{
			RecordDigest: hex.EncodeToString(f.recoverDigest[:]),
			Version:      1,
		})
		if err != nil {
			f.recordCallbackErr("recover: failed to encode reply")
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		body := string(encoded)
		proof := signScheduledClassificationReply(f.replacementBoot, f.issuer, f.issuerPriv, req, body)
		if f.damageRecoverProof {
			proof = damageScheduledReplyProof(proof)
		}
		return loadrun.ClassificationReply{
			Status: 200,
			Body:   body,
			Proofs: []string{proof},
		}, nil

	case "resume":
		var q scheduledSignedClassifyQuery
		if err := decodeScheduledSignedQuery(req.Body, &q); err != nil {
			f.recordCallbackErr("resume: malformed query")
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		if q.Version != 1 || q.OwnerHash != f.identity.OwnerHash ||
			q.BootID != f.replacementBoot.BootID || q.ExpiresAt != f.recoverExpires {
			f.recordCallbackErr("resume: mismatched query fields")
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		if !f.recordOpAndNonce("resume", q.Nonce) {
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		replyRun := f.resumeRun
		encoded, err := json.Marshal(scheduledSignedClassifyReply{
			OwnerHash:  q.OwnerHash,
			BootID:     q.BootID,
			Kind:       "restricted",
			ExpiresAt:  q.ExpiresAt,
			Generation: replyRun.Generation,
			Nonce:      q.Nonce,
			Operation:  q.Operation,
			Run:        replyRun.Name,
			Version:    1,
			Deadline:   replyRun.WorkDeadline,
			Workspace:  replyRun.WorkspaceID,
		})
		if err != nil {
			f.recordCallbackErr("resume: failed to encode reply")
			return loadrun.ClassificationReply{}, loadrun.ErrDenied
		}
		body := string(encoded)
		proof := signScheduledClassificationReply(f.replacementBoot, f.issuer, f.issuerPriv, req, body)
		if f.damageResumeProof {
			proof = damageScheduledReplyProof(proof)
		}
		return loadrun.ClassificationReply{
			Status: 200,
			Body:   body,
			Proofs: []string{proof},
		}, nil

	default:
		f.recordCallbackErr("replacement: unexpected operation")
		return loadrun.ClassificationReply{}, loadrun.ErrDenied
	}
}

func assertScheduledSignedOps(t *testing.T, f *scheduledSignedFixture, want ...string) {
	t.Helper()
	ops, callbackErrs := f.snapshotOps()
	if len(callbackErrs) != 0 {
		t.Fatalf("classification callback verification failed: %v", callbackErrs)
	}
	if len(ops) != len(want) {
		t.Fatalf("operation sequence = %v, want %v", ops, want)
	}
	for i := range want {
		if ops[i] != want[i] {
			t.Fatalf("operation sequence = %v, want %v", ops, want)
		}
	}
}

func assertScheduledSignedNoSideEffects(t *testing.T, f *scheduledSignedFixture, wantGets int) {
	t.Helper()
	puts, gets, deletes, lists := f.store.counts()
	if puts != 0 || deletes != 0 || lists != 0 || (wantGets >= 0 && gets != wantGets) {
		t.Fatalf("store counts = (puts=%d,gets=%d,deletes=%d,lists=%d), want no writes/deletes/lists (gets=%d)", puts, gets, deletes, lists, wantGets)
	}
	f.store.mu.Lock()
	stored := f.store.objects[scheduledRecordName(f.job.batchID)]
	f.store.mu.Unlock()
	if stored.Generation != f.committed || !bytes.Equal(stored.Data, f.protected) {
		t.Fatal("stored sealed record was modified")
	}
}

func assertScheduledSignedFailure(t *testing.T, f *scheduledSignedFixture, gotClass loadrun.Classification, gotPin loadrun.JobPin, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected non-nil error")
	}
	if gotClass != (loadrun.Classification{}) {
		t.Fatal("expected zero classification on error")
	}
	if gotPin != (loadrun.JobPin{}) {
		t.Fatal("expected zero pin on error")
	}
	msg := err.Error()
	forbidden := []string{
		"trload/1",
		"trload-s8-0",
		"\x00TRBI\x01",
		hex.EncodeToString(f.pin.Digest[:]),
		f.creatorBoot.ReceiptKID,
		f.replacementBoot.ReceiptKID,
		f.issuer.KID,
	}
	for _, secret := range forbidden {
		if secret != "" && strings.Contains(msg, secret) {
			t.Fatal("error exposed sensitive material")
		}
	}
}

func (f *scheduledSignedFixture) recover(t *testing.T, committed int64, job loadrun.JobIdentity, run loadrun.Run, original []byte) (loadrun.Classification, loadrun.JobPin, error) {
	t.Helper()
	return recoverScheduledRecord(testScheduledContext(t), f.store, f.reader, f.job, committed,
		f.replacement, job, run, original, f.recoverExpires, testScheduledCurrentOK)
}

func TestScheduledSignedRecovery(t *testing.T) {
	f := newScheduledSignedFixture(t)
	original := bytes.Clone(f.original)

	gotClass, gotPin, err := f.recover(t, f.committed, f.identity, f.run, original)
	if err != nil {
		t.Fatal("recoverScheduledRecord failed")
	}
	gotRun, ok := gotClass.Restricted()
	if !ok || gotRun != f.run || gotClass.Ordinary() || gotClass.WorkspaceID() != f.run.WorkspaceID {
		t.Fatal("recovered classification did not match expected run")
	}
	if gotPin != f.pin {
		t.Fatal("recovered pin did not match issued pin")
	}
	if !bytes.Equal(original, f.original) {
		t.Fatal("recoverScheduledRecord mutated caller original input")
	}
	assertScheduledSignedOps(t, f, "create", "recover", "resume")
	assertScheduledSignedNoSideEffects(t, f, 1)
}

func TestScheduledSignedRejectsChangedOriginal(t *testing.T) {
	f := newScheduledSignedFixture(t)
	changed := bytes.Clone(f.original)
	idx := bytes.Index(changed, []byte("pad=x"))
	if idx < 0 {
		t.Fatal("managed padding marker missing")
	}
	changed[idx+4] = 'y'
	before := bytes.Clone(changed)

	gotClass, gotPin, err := f.recover(t, f.committed, f.identity, f.run, changed)
	assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
	if !bytes.Equal(changed, before) {
		t.Fatal("recoverScheduledRecord mutated caller original input on failure")
	}
	_, callbackErrs := f.snapshotOps()
	if len(callbackErrs) != 0 {
		t.Fatalf("classification callback verification failed: %v", callbackErrs)
	}
	assertScheduledSignedNoSideEffects(t, f, 1)
}

func TestScheduledSignedRejectsWrongSignedDigest(t *testing.T) {
	f := newScheduledSignedFixture(t)
	f.recoverDigest[0] ^= 0xff
	original := bytes.Clone(f.original)

	gotClass, gotPin, err := f.recover(t, f.committed, f.identity, f.run, original)
	assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
	if !bytes.Equal(original, f.original) {
		t.Fatal("recoverScheduledRecord mutated caller original input on digest mismatch")
	}
	assertScheduledSignedOps(t, f, "create", "recover")
	assertScheduledSignedNoSideEffects(t, f, 1)
}

func TestScheduledSignedRejectsWrongCurrentRun(t *testing.T) {
	t.Run("mismatched supplied run", func(t *testing.T) {
		f := newScheduledSignedFixture(t)
		wrongRun := f.run
		wrongRun.Generation++
		f.expectRecoverGen = wrongRun.Generation
		original := bytes.Clone(f.original)

		gotClass, gotPin, err := f.recover(t, f.committed, f.identity, wrongRun, original)
		assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
		if !bytes.Equal(original, f.original) {
			t.Fatal("recoverScheduledRecord mutated caller original input on wrong run")
		}
		_, callbackErrs := f.snapshotOps()
		if len(callbackErrs) != 0 {
			t.Fatalf("classification callback verification failed: %v", callbackErrs)
		}
		assertScheduledSignedNoSideEffects(t, f, 1)
	})

	t.Run("mismatched resume run", func(t *testing.T) {
		f := newScheduledSignedFixture(t)
		f.resumeRun.Generation++
		original := bytes.Clone(f.original)

		gotClass, gotPin, err := f.recover(t, f.committed, f.identity, f.run, original)
		assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
		if !bytes.Equal(original, f.original) {
			t.Fatal("recoverScheduledRecord mutated caller original input on resume run mismatch")
		}
		assertScheduledSignedOps(t, f, "create", "recover", "resume")
		assertScheduledSignedNoSideEffects(t, f, 1)
	})
}

func TestScheduledSignedRejectsDamagedProof(t *testing.T) {
	t.Run("recover reply proof", func(t *testing.T) {
		f := newScheduledSignedFixture(t)
		f.damageRecoverProof = true
		original := bytes.Clone(f.original)

		gotClass, gotPin, err := f.recover(t, f.committed, f.identity, f.run, original)
		assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
		if !bytes.Equal(original, f.original) {
			t.Fatal("recoverScheduledRecord mutated caller original input on damaged recover proof")
		}
		assertScheduledSignedOps(t, f, "create", "recover")
		assertScheduledSignedNoSideEffects(t, f, 1)
	})

	t.Run("resume reply proof", func(t *testing.T) {
		f := newScheduledSignedFixture(t)
		f.damageResumeProof = true
		original := bytes.Clone(f.original)

		gotClass, gotPin, err := f.recover(t, f.committed, f.identity, f.run, original)
		assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
		if !bytes.Equal(original, f.original) {
			t.Fatal("recoverScheduledRecord mutated caller original input on damaged resume proof")
		}
		assertScheduledSignedOps(t, f, "create", "recover", "resume")
		assertScheduledSignedNoSideEffects(t, f, 1)
	})
}

func TestScheduledSignedRejectsJobIdentityOrGenerationMismatch(t *testing.T) {
	t.Run("mismatched job identity quantity", func(t *testing.T) {
		f := newScheduledSignedFixture(t)
		badIdentity := f.identity
		badIdentity.Quantity++
		original := bytes.Clone(f.original)

		gotClass, gotPin, err := f.recover(t, f.committed, badIdentity, f.run, original)
		assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
		if !bytes.Equal(original, f.original) {
			t.Fatal("recoverScheduledRecord mutated caller original input on identity mismatch")
		}
		assertScheduledSignedNoSideEffects(t, f, -1)
	})

	t.Run("mismatched committed generation", func(t *testing.T) {
		f := newScheduledSignedFixture(t)
		original := bytes.Clone(f.original)

		gotClass, gotPin, err := f.recover(t, f.committed+1, f.identity, f.run, original)
		assertScheduledSignedFailure(t, f, gotClass, gotPin, err)
		if !bytes.Equal(original, f.original) {
			t.Fatal("recoverScheduledRecord mutated caller original input on generation mismatch")
		}
		assertScheduledSignedOps(t, f, "create")
		assertScheduledSignedNoSideEffects(t, f, 1)
	})
}
