//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

type prepareFixture struct {
	x      jobExample
	c      Classifier
	permit Permission
	pin    JobPin
	frame  []byte
	digest string
	calls  int
	req    ClassificationRequest
	reply  ClassificationReply
	edit   func(string) string
	after  func(*ClassificationReply) error
}

func newPrepareFixture(t *testing.T) *prepareFixture {
	t.Helper()
	x := exampleJob(t, "managed", false)
	pin, frame := x.store(t)
	x.f.now.wall = time.Unix(20, 0).UTC()
	run := Run{WorkspaceID: "example", OwnerHash: classificationOwner, Name: "sample-1", Generation: 1, WorkDeadline: 40}
	pf := &prepareFixture{
		x:      x,
		c:      x.c,
		permit: Permission{Run: run, BootID: x.f.boot.BootID, Sequence: 1, ValidUntil: 35},
		pin:    pin,
		frame:  frame,
		digest: hex.EncodeToString(pin.Digest[:]),
	}
	nonces := []string{strings.Repeat("d", 32), strings.Repeat("f", 32)}
	nonceIndex := 0
	pf.c.state.nonce = func() string {
		n := nonces[nonceIndex%len(nonces)]
		nonceIndex++
		return n
	}
	pf.c.state.exchange = func(ctx context.Context, req ClassificationRequest) (ClassificationReply, error) {
		var data map[string]any
		if err := json.Unmarshal([]byte(req.Body), &data); err != nil {
			return ClassificationReply{}, err
		}
		if data["operation"] != prepareOperation && data["operation"] != confirmOperation {
			t.Fatalf("unexpected operation in prepare/confirm exchange: %v", data["operation"])
		}
		pf.calls++
		pf.req = req
		_, bounded := ctx.Deadline()
		if !bounded || req.Method != "POST" || req.Path != classificationPath {
			return ClassificationReply{}, ErrDenied
		}
		body := fmt.Sprintf(`{"record_digest":"%s","v":1}`, pf.digest)
		if pf.edit != nil {
			body = pf.edit(body)
		}
		pf.reply = ClassificationReply{200, body, []string{pf.x.f.proof(req, body)}}
		var err error
		if pf.after != nil {
			err = pf.after(&pf.reply)
		}
		return pf.reply, err
	}
	return pf
}

func callPrepareOp(c Classifier, op string, ctx context.Context, j JobIdentity, permit Permission, pin JobPin, frame []byte, expiresAt int64) error {
	if op == confirmOperation {
		return c.prepareManaged(ctx, confirmOperation, j, permit, pin, frame, expiresAt)
	}
	return c.prepareManaged(ctx, prepareOperation, j, permit, pin, frame, expiresAt)
}

func refusedPrepare(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, ErrDenied) || (want != nil && err != want) {
		t.Fatalf("expected terminal refusal (want %v), got %v", want, err)
	}
}

func TestPrepareAndConfirmExchange(t *testing.T) {
	for _, op := range []string{prepareOperation, confirmOperation} {
		t.Run(op, func(t *testing.T) {
			pf := newPrepareFixture(t)
			copyFrame := bytes.Clone(pf.frame)
			err := callPrepareOp(pf.c, op, checkedContext(t), pf.x.j, pf.permit, pf.pin, pf.frame, 25)
			if err != nil || pf.calls != 1 || !bytes.Equal(pf.frame, copyFrame) {
				t.Fatalf("%s failed: err=%v calls=%d", op, err, pf.calls)
			}
			wantReq := fmt.Sprintf(
				`{"api_key_lookup_hash":"%s","batch_id":"%s","boot_id":"%s","expires_at":25,"nonce":"%s","operation":"%s","record_digest":"%s","run_generation":1,"sequence":1,"v":1}`,
				pf.x.j.OwnerHash, pf.x.j.BatchID, pf.x.f.boot.BootID, strings.Repeat("d", 32), op, pf.digest,
			)
			if pf.req.Method != "POST" || pf.req.Path != classificationPath || pf.req.Body != wantReq {
				t.Fatalf("unexpected %s request: %+v", op, pf.req)
			}
			auth, err := spendlease.SignAuthorize(pf.x.f.signer, classificationMethod, classificationPath, []byte(wantReq))
			if err != nil || pf.req.BootAuth != auth.HeaderValue() {
				t.Fatalf("unexpected %s boot auth", op)
			}
			wantReply := fmt.Sprintf(`{"record_digest":"%s","v":1}`, pf.digest)
			if pf.reply.Body != wantReply {
				t.Fatalf("unexpected %s reply: %s", op, pf.reply.Body)
			}
			q := classificationQuery{pf.x.j.OwnerHash, pf.x.f.boot.BootID, 25, strings.Repeat("d", 32), "resume", 1}
			if _, parsed := q.decode(pf.reply.Body); parsed {
				t.Fatal("prepare/confirm reply parsed as classification")
			}
			if _, parsed := decodeRecoveryReply(pf.x.f.reply.Body); parsed {
				t.Fatal("classification reply parsed as prepare/confirm")
			}
		})
	}

	// Lost prepare must fail closed without retry; follow-up confirm makes a fresh signed call.
	pf := newPrepareFixture(t)
	pf.after = func(*ClassificationReply) error { return errors.New("lost prepare reply") }
	err := pf.c.prepareManaged(checkedContext(t), prepareOperation, pf.x.j, pf.permit, pf.pin, pf.frame, 25)
	refusedPrepare(t, err, ErrDenied)
	if pf.calls != 1 {
		t.Fatalf("expected single failed prepare exchange, got %d", pf.calls)
	}
	firstReq := pf.req
	pf.after = nil
	// Wire encoding only. This stub accepts a different sequence. The server
	// requires the original sequence, covered separately by the integration.
	pf.permit.Sequence = 2
	err = pf.c.prepareManaged(checkedContext(t), confirmOperation, pf.x.j, pf.permit, pf.pin, pf.frame, 25)
	if err != nil || pf.calls != 2 {
		t.Fatalf("fresh confirm after lost prepare failed: err=%v calls=%d", err, pf.calls)
	}
	if pf.req.Body == firstReq.Body || pf.req.BootAuth == firstReq.BootAuth ||
		!strings.Contains(pf.req.Body, `"nonce":"`+strings.Repeat("f", 32)+`"`) ||
		!strings.Contains(pf.req.Body, `"operation":"confirm"`) ||
		!strings.Contains(pf.req.Body, `"sequence":2`) {
		t.Fatalf("confirm did not issue a fresh signed call: %+v", pf.req)
	}

	// Verify 30s expiry, permit/boot/issuer/work_deadline boundaries, max uint64 sequence, and fresh random nonces.
	pf2 := newPrepareFixture(t)
	pf2.x.f.now.wall = time.Unix(10, 0).UTC()
	pf2.x.f.boot.ValidUntil = 40
	pf2.x.f.issuer.ValidFrom, pf2.x.f.issuer.ValidUntil = 10, 40
	pf2.permit.ValidUntil = 40
	pf2.permit.Sequence = math.MaxUint64
	fresh, err := NewClassifier(pf2.x.f.boot, pf2.x.f.signer, pf2.x.f.issuer, pf2.c.state.exchange)
	if err != nil {
		t.Fatal(err)
	}
	fresh.state.now = func() sample { return pf2.x.f.now }
	if err := fresh.prepareManaged(checkedContext(t), prepareOperation, pf2.x.j, pf2.permit, pf2.pin, pf2.frame, 40); err != nil {
		t.Fatalf("boundary prepare failed: %v", err)
	}
	var firstWire struct {
		Nonce    string `json:"nonce"`
		Sequence uint64 `json:"sequence"`
	}
	if err := json.Unmarshal([]byte(pf2.req.Body), &firstWire); err != nil ||
		!id.MatchString(firstWire.Nonce) || firstWire.Sequence != math.MaxUint64 ||
		!strings.Contains(pf2.req.Body, `"sequence":18446744073709551615`) {
		t.Fatalf("unexpected boundary prepare wire: %s", pf2.req.Body)
	}
	if err := fresh.prepareManaged(checkedContext(t), confirmOperation, pf2.x.j, pf2.permit, pf2.pin, pf2.frame, 40); err != nil {
		t.Fatalf("boundary confirm failed: %v", err)
	}
	var secondWire struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(pf2.req.Body), &secondWire); err != nil ||
		!id.MatchString(secondWire.Nonce) || secondWire.Nonce == firstWire.Nonce {
		t.Fatal("expected distinct fresh random nonces")
	}
}

func TestPrepareEarlyRefusal(t *testing.T) {
	for _, op := range []string{prepareOperation, confirmOperation} {
		t.Run(op+"-context-and-state", func(t *testing.T) {
			pf := newPrepareFixture(t)
			var nilCtx context.Context
			refusedPrepare(t, callPrepareOp(Classifier{}, op, checkedContext(t), pf.x.j, pf.permit, pf.pin, pf.frame, 25), ErrDenied)
			refusedPrepare(t, callPrepareOp(pf.c, op, nilCtx, pf.x.j, pf.permit, pf.pin, pf.frame, 25), ErrDenied)
			refusedPrepare(t, callPrepareOp(pf.c, op, t.Context(), pf.x.j, pf.permit, pf.pin, pf.frame, 25), ErrDenied)
			failing := sendcheck.With(t.Context(), func() error { return ErrDenied })
			refusedPrepare(t, callPrepareOp(pf.c, op, failing, pf.x.j, pf.permit, pf.pin, pf.frame, 25), ErrDenied)
			canceled, cancel := context.WithCancel(checkedContext(t))
			cancel()
			refusedPrepare(t, callPrepareOp(pf.c, op, canceled, pf.x.j, pf.permit, pf.pin, pf.frame, 25), ErrDenied)
			if pf.calls != 0 {
				t.Fatalf("unexpected exchange on context/state refusal: %d", pf.calls)
			}
		})

		t.Run(op+"-cross-boot-transfer", func(t *testing.T) {
			pf := newPrepareFixture(t)
			other, otherF := pf.x.replacement(t)
			calls := 0
			other.state.exchange = func(context.Context, ClassificationRequest) (ClassificationReply, error) {
				calls++
				return ClassificationReply{}, ErrDenied
			}
			permit := pf.permit
			permit.BootID = otherF.boot.BootID
			refusedPrepare(t, callPrepareOp(other, op, checkedContext(t), pf.x.j, permit, pf.pin, pf.frame, 25), ErrDenied)
			if calls != 0 {
				t.Fatalf("unexpected cross-boot exchange: %d", calls)
			}
		})
	}

	for name, tc := range map[string]struct {
		want  error
		setup func(*testing.T, *prepareFixture, *int64)
	}{
		"pool": {
			want:  ErrDenied,
			setup: func(t *testing.T, pf *prepareFixture, _ *int64) { pf.x.j = exampleJob(t, "pool", false).j },
		},
		"ordinary": {
			want:  ErrDenied,
			setup: func(t *testing.T, pf *prepareFixture, _ *int64) { pf.x.j = exampleJob(t, "managed", true).j },
		},
		"uppercase batch": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) {
				tail := strings.TrimPrefix(pf.x.j.BatchID, "batch_")
				pf.x.j.BatchID = "batch_" + strings.ToUpper(tail)
			},
		},
		"bad batch": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.BatchID = "batch_short" },
		},
		"order": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.OrderID = "pool_" + strings.Repeat("a", 32) },
		},
		"zero quantity": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Quantity = 0 },
		},
		"over quantity": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Quantity = 61 },
		},
		"endpoint": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Endpoint = "/v1/messages" },
		},
		"embeddings": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Endpoint = "/v1/embeddings" },
		},
		"model": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Model = "example/native" },
		},
		"empty model": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Model = "" },
		},
		"zero shape": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Shape = Shape{} },
		},
		"bad shape": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.x.j.Shape.MaxPrice = "1%" },
		},
		"wrong permit boot": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.BootID = strings.Repeat("e", 32) },
		},
		"zero sequence": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Sequence = 0 },
		},
		"zero permit validity": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.ValidUntil = 0 },
		},
		"permit past work deadline": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.ValidUntil = 41 },
		},
		"expiry past permit": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.ValidUntil = 24 },
		},
		"at permit expiry": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, expiry *int64) {
				pf.x.f.now.wall = time.Unix(35, 0).UTC()
				*expiry = 36
			},
		},
		"owner mismatch": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.OwnerHash = strings.Repeat("c", 64) },
		},
		"bad run name": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.Name = "-invalid" },
		},
		"bad workspace": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.WorkspaceID = "bad space" },
		},
		"zero generation": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.Generation = 0 },
		},
		"wrong run workspace": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.WorkspaceID = "other" },
		},
		"wrong run name": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.Name = "other-run" },
		},
		"wrong run generation": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.Generation = 2 },
		},
		"wrong run work deadline": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.permit.Run.WorkDeadline = 39 },
		},
		"at work deadline": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, expiry *int64) {
				pf.x.f.now.wall = time.Unix(40, 0).UTC()
				*expiry = 41
			},
		},
		"past work deadline": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) {
				pf.permit.Run.WorkDeadline = 19
				pf.permit.ValidUntil = 19
			},
		},
		"expiry past work deadline": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) {
				pf.permit.Run.WorkDeadline = 24
				pf.permit.ValidUntil = 24
			},
		},
		"max work deadline": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) {
				pf.permit.Run.WorkDeadline = classificationMaxTime + 1
			},
		},
		"at expiry": {
			want:  ErrDenied,
			setup: func(_ *testing.T, _ *prepareFixture, expiry *int64) { *expiry = 20 },
		},
		"before now": {
			want:  ErrDenied,
			setup: func(_ *testing.T, _ *prepareFixture, expiry *int64) { *expiry = 19 },
		},
		"over 30s": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, expiry *int64) {
				pf.c.state.boot.ValidUntil = 60
				pf.c.state.issuer.ValidUntil = 60
				pf.permit.Run.WorkDeadline = 60
				pf.permit.ValidUntil = 60
				*expiry = 51
			},
		},
		"boot expired": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.c.state.boot.ValidUntil = 24 },
		},
		"issuer early": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.c.state.issuer.ValidFrom = 21 },
		},
		"issuer expired": {
			want:  ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.c.state.issuer.ValidUntil = 24 },
		},
		"nil frame": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.frame = nil },
		},
		"empty frame": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.frame = []byte{} },
		},
		"zero pin format": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.pin.Format = 0 },
		},
		"legacy pin format": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.pin.Format = LegacyOrdinary },
		},
		"ordinary pin format": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.pin.Format = RecordedOrdinary },
		},
		"unknown pin format": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.pin.Format = 99 },
		},
		"zero pin digest": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.pin.Digest = [32]byte{} },
		},
		"wrong pin digest": {
			want:  ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) { pf.pin.Digest[0] ^= 1 },
		},
		"mutated frame": {
			want: ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) {
				pf.frame = bytes.Clone(pf.frame)
				pf.frame[len(pf.frame)-1] ^= 1
			},
		},
		"non-frame bytes": {
			want: ErrRecord,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) {
				pf.frame = []byte("not-a-recorded-frame")
				pf.pin.Digest = sha256.Sum256(pf.frame)
			},
		},
		"recorded ordinary frame": {
			want: ErrRecord,
			setup: func(t *testing.T, pf *prepareFixture, _ *int64) {
				ord := exampleJob(t, "managed", true)
				ordPin, ordFrame := ord.store(t)
				pf.frame = ordFrame
				pf.pin = JobPin{Format: RecordedRestricted, Digest: ordPin.Digest}
			},
		},
		"legacy ordinary input": {
			want: ErrRecord,
			setup: func(t *testing.T, pf *prepareFixture, _ *int64) {
				ord := exampleJob(t, "managed", true)
				pf.frame = ord.input
				pf.pin = JobPin{Format: RecordedRestricted, Digest: sha256.Sum256(pf.frame)}
			},
		},
		"noncanonical frame header": {
			want: ErrRecord,
			setup: func(t *testing.T, pf *prepareFixture, _ *int64) {
				start := len(recordStart) + 2
				raw := string(pf.frame[start : len(pf.frame)-len(pf.x.input)])
				header := strings.Replace(raw, "{", "{ ", 1)
				changed := fixturePrefix(t, len(header))
				changed = append(changed, header...)
				changed = append(changed, pf.x.input...)
				pf.frame = changed
				pf.pin.Digest = sha256.Sum256(pf.frame)
			},
		},
		"frame boot mismatch": {
			want: ErrDenied,
			setup: func(t *testing.T, pf *prepareFixture, _ *int64) {
				start := len(recordStart) + 2
				raw := string(pf.frame[start : len(pf.frame)-len(pf.x.input)])
				header := strings.Replace(raw, `"boot":"`+pf.x.f.boot.BootID+`"`, `"boot":"`+strings.Repeat("e", 32)+`"`, 1)
				changed := fixturePrefix(t, len(header))
				changed = append(changed, header...)
				changed = append(changed, pf.x.input...)
				pf.frame = changed
				pf.pin.Digest = sha256.Sum256(pf.frame)
			},
		},
		"bad nonce": {
			want: ErrDenied,
			setup: func(_ *testing.T, pf *prepareFixture, _ *int64) {
				pf.c.state.nonce = func() string { return "invalid" }
			},
		},
	} {
		for _, op := range []string{prepareOperation, confirmOperation} {
			t.Run(op+"/"+name, func(t *testing.T) {
				pf := newPrepareFixture(t)
				expiry := int64(25)
				tc.setup(t, pf, &expiry)
				err := callPrepareOp(pf.c, op, checkedContext(t), pf.x.j, pf.permit, pf.pin, pf.frame, expiry)
				refusedPrepare(t, err, tc.want)
				if pf.calls != 0 {
					t.Fatalf("unexpected exchange: %d", pf.calls)
				}
			})
		}
	}
}

func TestPrepareReplyAndProof(t *testing.T) {
	for name, edit := range map[string]func(*prepareFixture, string) string{
		"digest mismatch": func(pf *prepareFixture, b string) string {
			return strings.Replace(b, pf.digest, strings.Repeat("1", 64), 1)
		},
		"trailing space": func(_ *prepareFixture, b string) string { return strings.Replace(b, "}", " }", 1) },
		"leading space":  func(_ *prepareFixture, b string) string { return " " + b },
		"field order": func(pf *prepareFixture, _ string) string {
			return fmt.Sprintf(`{"v":1,"record_digest":"%s"}`, pf.digest)
		},
		"extra field":   func(_ *prepareFixture, b string) string { return strings.Replace(b, "}", `,"extra":1}`, 1) },
		"duplicate key": func(_ *prepareFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":1,"v":1`, 1) },
		"key case":      func(_ *prepareFixture, b string) string { return strings.Replace(b, `"v":1`, `"V":1`, 1) },
		"key escape": func(_ *prepareFixture, b string) string {
			return strings.Replace(b, `"record_digest"`, `"record\u005fdigest"`, 1)
		},
		"value escape": func(pf *prepareFixture, b string) string {
			escaped := fmt.Sprintf(`\u00%02x%s`, pf.digest[0], pf.digest[1:])
			return strings.Replace(b, pf.digest, escaped, 1)
		},
		"version zero":  func(_ *prepareFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":0`, 1) },
		"version two":   func(_ *prepareFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":2`, 1) },
		"float version": func(_ *prepareFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":1.0`, 1) },
		"uppercase digest": func(pf *prepareFixture, b string) string {
			return strings.Replace(b, pf.digest, strings.ToUpper(pf.digest), 1)
		},
		"short digest": func(pf *prepareFixture, b string) string { return strings.Replace(b, pf.digest, pf.digest[:63], 1) },
		"long digest":  func(pf *prepareFixture, b string) string { return strings.Replace(b, pf.digest, pf.digest+"a", 1) },
		"zero digest": func(pf *prepareFixture, b string) string {
			return strings.Replace(b, pf.digest, strings.Repeat("0", 64), 1)
		},
		"classification reply": func(pf *prepareFixture, _ string) string {
			return fmt.Sprintf(
				`{"api_key_lookup_hash":"%s","boot_id":"%s","classification":"restricted","expires_at":25,"generation":1,"nonce":"%s","operation":"resume","run":"sample-1","v":1,"work_deadline":40,"workspace_id":"example"}`,
				pf.x.j.OwnerHash, pf.x.f.boot.BootID, strings.Repeat("d", 32),
			)
		},
	} {
		for _, op := range []string{prepareOperation, confirmOperation} {
			t.Run(op+"/"+name, func(t *testing.T) {
				pf := newPrepareFixture(t)
				pf.edit = func(b string) string { return edit(pf, b) }
				err := callPrepareOp(pf.c, op, checkedContext(t), pf.x.j, pf.permit, pf.pin, pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if pf.calls != 1 {
					t.Fatalf("unexpected exchange count: %d", pf.calls)
				}
			})
		}
	}

	for name, after := range map[string]func(*prepareFixture, *ClassificationReply) error{
		"status":      func(_ *prepareFixture, r *ClassificationReply) error { r.Status = 201; return nil },
		"missing":     func(_ *prepareFixture, r *ClassificationReply) error { r.Proofs = nil; return nil },
		"empty proof": func(_ *prepareFixture, r *ClassificationReply) error { r.Proofs[0] = ""; return nil },
		"two proofs": func(_ *prepareFixture, r *ClassificationReply) error {
			r.Proofs = append(r.Proofs, r.Proofs[0])
			return nil
		},
		"padding": func(_ *prepareFixture, r *ClassificationReply) error { r.Proofs[0] += "="; return nil },
		"wrong signer": func(pf *prepareFixture, r *ClassificationReply) error {
			pf.x.f.private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
			r.Proofs[0] = pf.x.f.proof(pf.req, r.Body)
			return nil
		},
		"wrong issuer": func(pf *prepareFixture, r *ClassificationReply) error {
			pf.x.f.issuer.KID = pf.x.f.boot.ReceiptKID
			r.Proofs[0] = pf.x.f.proof(pf.req, r.Body)
			return nil
		},
		"wrong boot": func(pf *prepareFixture, r *ClassificationReply) error {
			pf.x.f.boot.ReceiptKID = pf.x.f.issuer.KID
			r.Proofs[0] = pf.x.f.proof(pf.req, r.Body)
			return nil
		},
		"wrong path": func(pf *prepareFixture, r *ClassificationReply) error {
			req := pf.req
			req.Path += "/"
			r.Proofs[0] = pf.x.f.proof(req, r.Body)
			return nil
		},
		"wrong request": func(pf *prepareFixture, r *ClassificationReply) error {
			req := pf.req
			req.Body += " "
			r.Proofs[0] = pf.x.f.proof(req, r.Body)
			return nil
		},
		"wrong body": func(_ *prepareFixture, r *ClassificationReply) error {
			r.Body = fmt.Sprintf(`{"record_digest":"%s","v":1}`, strings.Repeat("1", 64))
			return nil
		},
		"transport error": func(_ *prepareFixture, _ *ClassificationReply) error {
			return errors.New("fixture transport error")
		},
	} {
		for _, op := range []string{prepareOperation, confirmOperation} {
			t.Run(op+"/"+name, func(t *testing.T) {
				pf := newPrepareFixture(t)
				pf.after = func(r *ClassificationReply) error { return after(pf, r) }
				err := callPrepareOp(pf.c, op, checkedContext(t), pf.x.j, pf.permit, pf.pin, pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if pf.calls != 1 {
					t.Fatalf("unexpected exchange count: %d", pf.calls)
				}
			})
		}
	}

	// Cross-operation replay: a valid prepare reply must not satisfy confirm.
	pf := newPrepareFixture(t)
	if err := pf.c.prepareManaged(checkedContext(t), prepareOperation, pf.x.j, pf.permit, pf.pin, pf.frame, 25); err != nil {
		t.Fatal(err)
	}
	saved := pf.reply
	pf.after = func(r *ClassificationReply) error { *r = saved; return nil }
	refusedPrepare(t, pf.c.prepareManaged(checkedContext(t), confirmOperation, pf.x.j, pf.permit, pf.pin, pf.frame, 25), ErrDenied)
	if pf.calls != 2 {
		t.Fatalf("unexpected replay exchange count: %d", pf.calls)
	}
}

func TestPrepareTimingCancellationAndCallbackMutation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		wantCalls int
		runCase   func(*testing.T, *prepareFixture) context.Context
	}{
		{
			name:      "wall expired during exchange",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				pf.after = func(*ClassificationReply) error {
					pf.x.f.now.wall = time.Unix(25, 0).UTC()
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:      "elapsed expired during exchange",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				pf.after = func(*ClassificationReply) error {
					pf.x.f.now.wall = time.Unix(19, 0).UTC()
					pf.x.f.now.elapsed = 5 * time.Second
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:      "monotonic reversed during exchange",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				pf.after = func(*ClassificationReply) error {
					pf.x.f.now.elapsed = -1
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:      "context canceled during exchange",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				ctx, cancel := context.WithCancel(checkedContext(t))
				t.Cleanup(cancel)
				pf.after = func(*ClassificationReply) error {
					cancel()
					return nil
				}
				return ctx
			},
		},
		{
			name:      "sendcheck revoked during exchange",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				revoked := false
				pf.after = func(*ClassificationReply) error {
					revoked = true
					return nil
				}
				return sendcheck.With(t.Context(), func() error {
					if revoked {
						return ErrDenied
					}
					return nil
				})
			},
		},
		{
			name:      "frame mutated during exchange",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				pf.frame = bytes.Clone(pf.frame)
				pf.after = func(*ClassificationReply) error {
					pf.frame[0] ^= 1
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:      "frame mutated during pre-send check",
			wantCalls: 0,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				pf.frame = bytes.Clone(pf.frame)
				reads := 0
				pf.c.state.now = func() sample {
					reads++
					return pf.x.f.now
				}
				changed := false
				t.Cleanup(func() {
					if !changed {
						t.Fatal("did not reach pre-send callback")
					}
				})
				return sendcheck.With(t.Context(), func() error {
					if reads == 1 && !changed {
						changed = true
						pf.frame[len(pf.frame)-1] ^= 1
					}
					return nil
				})
			},
		},
		{
			name:      "wall expired during pre-send check",
			wantCalls: 0,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				reads := 0
				pf.c.state.now = func() sample {
					reads++
					return pf.x.f.now
				}
				waited := false
				t.Cleanup(func() {
					if !waited {
						t.Fatal("did not reach pre-send callback")
					}
				})
				return sendcheck.With(t.Context(), func() error {
					if reads == 1 {
						waited = true
						pf.x.f.now.wall = time.Unix(25, 0).UTC()
					}
					return nil
				})
			},
		},
		{
			name:      "wait expired at final sendcheck",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				reads := 0
				pf.c.state.now = func() sample {
					reads++
					return pf.x.f.now
				}
				waited := false
				t.Cleanup(func() {
					if !waited {
						t.Fatal("did not reach final sendcheck callback")
					}
				})
				return sendcheck.With(t.Context(), func() error {
					if reads >= 3 {
						waited = true
						pf.x.f.now.wall = time.Unix(25, 0).UTC()
					}
					return nil
				})
			},
		},
		{
			name:      "frame mutated at final sendcheck",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				pf.frame = bytes.Clone(pf.frame)
				reads := 0
				pf.c.state.now = func() sample {
					reads++
					return pf.x.f.now
				}
				changed := false
				t.Cleanup(func() {
					if !changed {
						t.Fatal("did not reach final sendcheck callback")
					}
				})
				return sendcheck.With(t.Context(), func() error {
					if reads >= 3 && !changed {
						changed = true
						pf.frame[len(pf.frame)-1] ^= 1
					}
					return nil
				})
			},
		},
		{
			name:      "sendcheck revoked at final check",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				reads := 0
				pf.c.state.now = func() sample {
					reads++
					return pf.x.f.now
				}
				revoked := false
				t.Cleanup(func() {
					if !revoked {
						t.Fatal("did not reach final sendcheck callback")
					}
				})
				return sendcheck.With(t.Context(), func() error {
					if reads >= 3 {
						revoked = true
						return ErrDenied
					}
					return nil
				})
			},
		},
		{
			name:      "context canceled at final sendcheck",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				reads := 0
				pf.c.state.now = func() sample {
					reads++
					return pf.x.f.now
				}
				canceled := false
				t.Cleanup(func() {
					if !canceled {
						t.Fatal("did not reach final sendcheck callback")
					}
				})
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				return sendcheck.With(ctx, func() error {
					if reads >= 3 {
						canceled = true
						cancel()
					}
					return nil
				})
			},
		},
		{
			name:      "elapsed expired on final observe",
			wantCalls: 1,
			runCase: func(t *testing.T, pf *prepareFixture) context.Context {
				reads := 0
				expired := false
				t.Cleanup(func() {
					if !expired {
						t.Fatal("did not reach final observe")
					}
				})
				pf.c.state.now = func() sample {
					reads++
					if reads >= 4 {
						expired = true
						pf.x.f.now.elapsed = 5 * time.Second
					}
					return pf.x.f.now
				}
				return checkedContext(t)
			},
		},
	} {
		for _, op := range []string{prepareOperation, confirmOperation} {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				pf := newPrepareFixture(t)
				ctx := tc.runCase(t, pf)
				err := callPrepareOp(pf.c, op, ctx, pf.x.j, pf.permit, pf.pin, pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if pf.calls != tc.wantCalls {
					t.Fatalf("unexpected exchange count: got %d, want %d", pf.calls, tc.wantCalls)
				}
			})
		}
	}

	// Verify live Boot Binding.ForSend integration and revocation via Boot.Stop.
	for _, op := range []string{prepareOperation, confirmOperation} {
		for _, stop := range []bool{false, true} {
			name := op + "-live"
			if stop {
				name = op + "-stopped"
			}
			t.Run("boot/"+name, func(t *testing.T) {
				pf := newPrepareFixture(t)
				batch := Batch{Run: pf.permit.Run, BatchID: pf.x.j.BatchID, Kind: pf.x.j.Kind, Quantity: pf.x.j.Quantity, Shape: pf.x.j.Shape}
				boot, err := newBoot(pf.x.f.boot.BootID, Source{
					Lookup: func(ownerHash, batchID string) (Admission, error) {
						if ownerHash != pf.permit.Run.OwnerHash || batchID != batch.BatchID {
							return Admission{}, ErrDenied
						}
						return Admission{TestWorkspace: true, Batch: batch}, nil
					},
					Permission: func(bootID string) (Permission, error) {
						if bootID != pf.permit.BootID {
							return Permission{}, ErrDenied
						}
						return pf.permit, nil
					},
				}, func() sample { return pf.x.f.now })
				if err != nil {
					t.Fatal(err)
				}
				binding, err := boot.Bind(batch)
				if err != nil {
					t.Fatal(err)
				}
				ctx := binding.ForSend(t.Context(), Item{Batch: batch, Index: 0})
				if stop {
					pf.after = func(*ClassificationReply) error { boot.Stop(); return nil }
				}
				err = callPrepareOp(pf.c, op, ctx, pf.x.j, pf.permit, pf.pin, pf.frame, 25)
				if !stop {
					if err != nil || pf.calls != 1 {
						t.Fatalf("expected live boot %s to succeed, got err=%v calls=%d", op, err, pf.calls)
					}
					return
				}
				refusedPrepare(t, err, ErrDenied)
				if pf.calls != 1 {
					t.Fatalf("unexpected boot exchange count: %d", pf.calls)
				}
			})
		}
	}
}

func TestAdmissionRequiresBootForWholePermit(t *testing.T) {
	for _, op := range []string{prepareOperation, confirmOperation} {
		f := newPrepareFixture(t)
		f.c.state.boot.ValidUntil = f.permit.ValidUntil - 1
		err := callPrepareOp(f.c, op, checkedContext(t), f.x.j, f.permit, f.pin, f.frame, 25)
		if !errors.Is(err, ErrDenied) || f.calls != 0 {
			t.Fatal("sent with a short caller pin")
		}
	}
}

func TestAdmissionLostReplyStaysInSequence(t *testing.T) {
	pf := newPrepareFixture(t)
	pf.after = func(*ClassificationReply) error { return errors.New("response missing") }
	if pf.c.prepareManaged(checkedContext(t), prepareOperation, pf.x.j, pf.permit, pf.pin, pf.frame, 25) == nil || pf.calls != 1 {
		t.Fatal("unconfirmed prepare")
	}
	original := pf.req
	pf.after = nil
	if pf.c.prepareManaged(checkedContext(t), confirmOperation, pf.x.j, pf.permit, pf.pin, pf.frame, 25) != nil || pf.calls != 2 {
		t.Fatal("missing fresh confirmation")
	}
	var first, second prepareQuery
	if json.Unmarshal([]byte(original.Body), &first) != nil || json.Unmarshal([]byte(pf.req.Body), &second) != nil ||
		first.Nonce == second.Nonce || first.Operation != "prepare" || second.Operation != "confirm" {
		t.Fatal("invalid confirmation")
	}
	second.Nonce, second.Operation = first.Nonce, first.Operation
	if first != second {
		t.Fatal("changed admission terms")
	}
}
