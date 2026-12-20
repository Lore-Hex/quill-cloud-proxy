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

type recoveryFixture struct {
	x            jobExample
	c            Classifier
	f            *classificationFixture
	run          Run
	pin          JobPin
	frame        []byte
	digest       string
	recoverCalls int
	resumeCalls  int
	recoverReq   ClassificationRequest
	recoverReply ClassificationReply
	editRecover  func(string) string
	afterRecover func(*ClassificationReply) error
}

func newRecoveryFixture(t *testing.T) *recoveryFixture {
	t.Helper()
	x := exampleJob(t, "managed", false)
	pin, frame := x.store(t)
	c, f := x.replacement(t)
	rf := &recoveryFixture{
		x:      x,
		c:      c,
		f:      f,
		run:    Run{WorkspaceID: "example", OwnerHash: classificationOwner, Name: "sample-1", Generation: 1, WorkDeadline: 40},
		pin:    pin,
		frame:  frame,
		digest: hex.EncodeToString(pin.Digest[:]),
	}
	nonces := []string{strings.Repeat("d", 32), strings.Repeat("f", 32)}
	nonceIndex := 0
	c.state.nonce = func() string {
		n := nonces[nonceIndex%len(nonces)]
		nonceIndex++
		return n
	}
	c.state.exchange = func(ctx context.Context, req ClassificationRequest) (ClassificationReply, error) {
		var data map[string]any
		if err := json.Unmarshal([]byte(req.Body), &data); err != nil {
			return ClassificationReply{}, err
		}
		if data["operation"] == recoveryOperation {
			rf.recoverCalls++
			rf.recoverReq = req
			_, bounded := ctx.Deadline()
			if !bounded || req.Method != "POST" || req.Path != classificationPath {
				return ClassificationReply{}, ErrDenied
			}
			body := fmt.Sprintf(`{"record_digest":"%s","v":1}`, rf.digest)
			if rf.editRecover != nil {
				body = rf.editRecover(body)
			}
			rf.recoverReply = ClassificationReply{200, body, []string{rf.f.proof(req, body)}}
			var err error
			if rf.afterRecover != nil {
				err = rf.afterRecover(&rf.recoverReply)
			}
			return rf.recoverReply, err
		}
		rf.resumeCalls++
		return rf.f.exchange(ctx, req)
	}
	return rf
}

func checkedContext(t *testing.T) context.Context {
	t.Helper()
	return sendcheck.With(t.Context(), func() error { return nil })
}

func refusedRecovery(t *testing.T, result Classification, input []byte, err error, want error) {
	t.Helper()
	_, restricted := result.Restricted()
	if !errors.Is(err, ErrDenied) || (want != nil && err != want) ||
		result != (Classification{}) || result.Ordinary() || restricted || input != nil {
		t.Fatalf("expected terminal recovery refusal (want %v), got err=%v ordinary=%v restricted=%v input=%v",
			want, err, result.Ordinary(), restricted, input != nil)
	}
}

func TestRecoveryExchange(t *testing.T) {
	rf := newRecoveryFixture(t)
	copyFrame := bytes.Clone(rf.frame)
	result, input, err := rf.c.RecoverJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
	if err != nil || rf.recoverCalls != 1 || rf.resumeCalls != 1 ||
		!bytes.Equal(rf.frame, copyFrame) || !bytes.Equal(input, rf.x.input) {
		t.Fatalf("recovery failed: err=%v recover=%d resume=%d", err, rf.recoverCalls, rf.resumeCalls)
	}
	gotRun, ok := result.Restricted()
	if !ok || result.Ordinary() || gotRun != rf.run || result.nonce != strings.Repeat("f", 32) {
		t.Fatal("wrong recovered classification")
	}
	wantReq := fmt.Sprintf(
		`{"api_key_lookup_hash":"%s","batch_id":"%s","boot_id":"%s","expires_at":25,"nonce":"%s","operation":"recover","run_generation":1,"v":1}`,
		rf.x.j.OwnerHash, rf.x.j.BatchID, rf.f.boot.BootID, strings.Repeat("d", 32),
	)
	if rf.recoverReq.Method != "POST" || rf.recoverReq.Path != classificationPath || rf.recoverReq.Body != wantReq {
		t.Fatalf("unexpected recover request: %+v", rf.recoverReq)
	}
	auth, err := spendlease.SignAuthorize(rf.f.signer, classificationMethod, classificationPath, []byte(wantReq))
	if err != nil || rf.recoverReq.BootAuth != auth.HeaderValue() {
		t.Fatal("unexpected recover boot auth")
	}
	wantReply := fmt.Sprintf(`{"record_digest":"%s","v":1}`, rf.digest)
	if rf.recoverReply.Body != wantReply {
		t.Fatalf("unexpected recover reply: %s", rf.recoverReply.Body)
	}
	// Verify recover and classification wire shapes never parse across operations.
	q := classificationQuery{rf.x.j.OwnerHash, rf.f.boot.BootID, 25, strings.Repeat("d", 32), "resume", 1}
	if _, parsed := q.decode(rf.recoverReply.Body); parsed {
		t.Fatal("recover reply parsed as classification")
	}
	if _, parsed := decodeRecoveryReply(rf.f.reply.Body); parsed {
		t.Fatal("classification reply parsed as recover")
	}

	// Verify 30s expiry, issuer/boot/work_deadline boundaries, and fresh random nonces.
	rf2 := newRecoveryFixture(t)
	rf2.f.now.wall = time.Unix(10, 0).UTC()
	rf2.f.boot.ValidUntil = 40
	rf2.f.issuer.ValidFrom, rf2.f.issuer.ValidUntil = 10, 40
	fresh, err := NewClassifier(rf2.f.boot, rf2.f.signer, rf2.f.issuer, rf2.c.state.exchange)
	if err != nil {
		t.Fatal(err)
	}
	fresh.state.now = func() sample { return rf2.f.now }
	result, input, err = fresh.RecoverJob(checkedContext(t), rf2.x.j, rf2.run, rf2.frame, 40)
	if err != nil || !bytes.Equal(input, rf2.x.input) {
		t.Fatalf("boundary recovery failed: %v", err)
	}
	gotRun, ok = result.Restricted()
	if !ok || gotRun != rf2.run {
		t.Fatal("wrong boundary run")
	}
	var recoverWire struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal([]byte(rf2.recoverReq.Body), &recoverWire); err != nil ||
		!id.MatchString(recoverWire.Nonce) || recoverWire.Nonce == result.nonce {
		t.Fatal("expected distinct fresh nonces")
	}
}

func TestRecoveryEarlyRefusal(t *testing.T) {
	rf := newRecoveryFixture(t)
	var nilCtx context.Context
	result, input, err := (Classifier{}).RecoverJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
	refusedRecovery(t, result, input, err, ErrDenied)
	result, input, err = rf.c.RecoverJob(nilCtx, rf.x.j, rf.run, rf.frame, 25)
	refusedRecovery(t, result, input, err, ErrDenied)
	result, input, err = rf.c.RecoverJob(t.Context(), rf.x.j, rf.run, rf.frame, 25)
	refusedRecovery(t, result, input, err, ErrDenied)
	failing := sendcheck.With(t.Context(), func() error { return ErrDenied })
	result, input, err = rf.c.RecoverJob(failing, rf.x.j, rf.run, rf.frame, 25)
	refusedRecovery(t, result, input, err, ErrDenied)
	canceled, cancel := context.WithCancel(checkedContext(t))
	cancel()
	result, input, err = rf.c.RecoverJob(canceled, rf.x.j, rf.run, rf.frame, 25)
	refusedRecovery(t, result, input, err, ErrDenied)
	if rf.recoverCalls != 0 || rf.resumeCalls != 0 {
		t.Fatal("unexpected exchange on context or state refusal")
	}

	for name, setup := range map[string]func(*recoveryFixture, *int64){
		"pool": func(rf *recoveryFixture, _ *int64) {
			rf.x.j = exampleJob(t, "pool", false).j
		},
		"ordinary": func(rf *recoveryFixture, _ *int64) {
			rf.x.j = exampleJob(t, "managed", true).j
		},
		"uppercase batch": func(rf *recoveryFixture, _ *int64) {
			tail := strings.TrimPrefix(rf.x.j.BatchID, "batch_")
			rf.x.j.BatchID = "batch_" + strings.ToUpper(tail)
		},
		"bad batch": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.BatchID = "batch_short"
		},
		"order": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.OrderID = "pool_" + strings.Repeat("a", 32)
		},
		"zero quantity": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Quantity = 0
		},
		"over quantity": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Quantity = 61
		},
		"endpoint": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Endpoint = "/v1/messages"
		},
		"embeddings": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Endpoint = "/v1/embeddings"
		},
		"model": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Model = "example/native"
		},
		"empty model": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Model = ""
		},
		"zero shape": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Shape = Shape{}
		},
		"bad shape": func(rf *recoveryFixture, _ *int64) {
			rf.x.j.Shape.MaxPrice = "1%"
		},
		"owner mismatch": func(rf *recoveryFixture, _ *int64) {
			rf.run.OwnerHash = strings.Repeat("c", 64)
		},
		"bad run name": func(rf *recoveryFixture, _ *int64) {
			rf.run.Name = "-invalid"
		},
		"bad workspace": func(rf *recoveryFixture, _ *int64) {
			rf.run.WorkspaceID = "bad space"
		},
		"zero generation": func(rf *recoveryFixture, _ *int64) {
			rf.run.Generation = 0
		},
		"at work deadline": func(rf *recoveryFixture, expiry *int64) {
			rf.f.now.wall = time.Unix(40, 0).UTC()
			*expiry = 41
		},
		"past work deadline": func(rf *recoveryFixture, _ *int64) {
			rf.run.WorkDeadline = 19
		},
		"expiry past work deadline": func(rf *recoveryFixture, _ *int64) {
			rf.run.WorkDeadline = 24
		},
		"max work deadline": func(rf *recoveryFixture, _ *int64) {
			rf.run.WorkDeadline = classificationMaxTime + 1
		},
		"at expiry": func(_ *recoveryFixture, expiry *int64) {
			*expiry = 20
		},
		"over 30s": func(rf *recoveryFixture, expiry *int64) {
			rf.c.state.boot.ValidUntil = 60
			rf.c.state.issuer.ValidUntil = 60
			rf.run.WorkDeadline = 60
			*expiry = 51
		},
		"boot expired": func(rf *recoveryFixture, _ *int64) {
			rf.c.state.boot.ValidUntil = 24
		},
		"issuer early": func(rf *recoveryFixture, _ *int64) {
			rf.c.state.issuer.ValidFrom = 21
		},
		"issuer expired": func(rf *recoveryFixture, _ *int64) {
			rf.c.state.issuer.ValidUntil = 24
		},
		"nil frame": func(rf *recoveryFixture, _ *int64) {
			rf.frame = nil
		},
		"empty frame": func(rf *recoveryFixture, _ *int64) {
			rf.frame = []byte{}
		},
		"bad nonce": func(rf *recoveryFixture, _ *int64) {
			rf.c.state.nonce = func() string { return "invalid" }
		},
	} {
		t.Run(name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			expiry := int64(25)
			setup(rf, &expiry)
			result, input, err := rf.c.RecoverJob(checkedContext(t), rf.x.j, rf.run, rf.frame, expiry)
			refusedRecovery(t, result, input, err, nil)
			if rf.recoverCalls != 0 || rf.resumeCalls != 0 {
				t.Fatalf("unexpected exchange: recover=%d resume=%d", rf.recoverCalls, rf.resumeCalls)
			}
		})
	}
}

func TestRecoverySignedReply(t *testing.T) {
	for name, edit := range map[string]func(*recoveryFixture, string) string{
		"trailing space": func(_ *recoveryFixture, b string) string { return strings.Replace(b, "}", " }", 1) },
		"leading space":  func(_ *recoveryFixture, b string) string { return " " + b },
		"field order": func(rf *recoveryFixture, _ string) string {
			return fmt.Sprintf(`{"v":1,"record_digest":"%s"}`, rf.digest)
		},
		"extra field":   func(_ *recoveryFixture, b string) string { return strings.Replace(b, "}", `,"extra":1}`, 1) },
		"duplicate key": func(_ *recoveryFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":1,"v":1`, 1) },
		"key case":      func(_ *recoveryFixture, b string) string { return strings.Replace(b, `"v":1`, `"V":1`, 1) },
		"key escape": func(_ *recoveryFixture, b string) string {
			return strings.Replace(b, `"record_digest"`, `"record\u005fdigest"`, 1)
		},
		"value escape": func(rf *recoveryFixture, b string) string {
			escaped := fmt.Sprintf(`\u00%02x%s`, rf.digest[0], rf.digest[1:])
			return strings.Replace(b, rf.digest, escaped, 1)
		},
		"version zero":  func(_ *recoveryFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":0`, 1) },
		"version two":   func(_ *recoveryFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":2`, 1) },
		"float version": func(_ *recoveryFixture, b string) string { return strings.Replace(b, `"v":1`, `"v":1.0`, 1) },
		"uppercase digest": func(rf *recoveryFixture, b string) string {
			return strings.Replace(b, rf.digest, strings.ToUpper(rf.digest), 1)
		},
		"short digest": func(rf *recoveryFixture, b string) string { return strings.Replace(b, rf.digest, rf.digest[:63], 1) },
		"long digest":  func(rf *recoveryFixture, b string) string { return strings.Replace(b, rf.digest, rf.digest+"a", 1) },
		"zero digest": func(rf *recoveryFixture, b string) string {
			return strings.Replace(b, rf.digest, strings.Repeat("0", 64), 1)
		},
		"classification reply": func(rf *recoveryFixture, _ string) string {
			return fmt.Sprintf(
				`{"api_key_lookup_hash":"%s","boot_id":"%s","classification":"restricted","expires_at":25,"generation":1,"nonce":"%s","operation":"resume","run":"sample-1","v":1,"work_deadline":40,"workspace_id":"example"}`,
				rf.x.j.OwnerHash, rf.f.boot.BootID, strings.Repeat("d", 32),
			)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			rf.editRecover = func(b string) string { return edit(rf, b) }
			result, input, err := rf.c.RecoverJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
			refusedRecovery(t, result, input, err, ErrDenied)
			if rf.recoverCalls != 1 || rf.resumeCalls != 0 {
				t.Fatalf("unexpected exchange count: recover=%d resume=%d", rf.recoverCalls, rf.resumeCalls)
			}
		})
	}

	for name, after := range map[string]func(*recoveryFixture, *ClassificationReply) error{
		"status":      func(_ *recoveryFixture, r *ClassificationReply) error { r.Status = 201; return nil },
		"missing":     func(_ *recoveryFixture, r *ClassificationReply) error { r.Proofs = nil; return nil },
		"empty proof": func(_ *recoveryFixture, r *ClassificationReply) error { r.Proofs[0] = ""; return nil },
		"two proofs": func(_ *recoveryFixture, r *ClassificationReply) error {
			r.Proofs = append(r.Proofs, r.Proofs[0])
			return nil
		},
		"padding": func(_ *recoveryFixture, r *ClassificationReply) error { r.Proofs[0] += "="; return nil },
		"wrong signer": func(rf *recoveryFixture, r *ClassificationReply) error {
			rf.f.private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
			r.Proofs[0] = rf.f.proof(rf.recoverReq, r.Body)
			return nil
		},
		"wrong issuer": func(rf *recoveryFixture, r *ClassificationReply) error {
			rf.f.issuer.KID = rf.f.boot.ReceiptKID
			r.Proofs[0] = rf.f.proof(rf.recoverReq, r.Body)
			return nil
		},
		"wrong boot": func(rf *recoveryFixture, r *ClassificationReply) error {
			rf.f.boot.ReceiptKID = rf.f.issuer.KID
			r.Proofs[0] = rf.f.proof(rf.recoverReq, r.Body)
			return nil
		},
		"wrong path": func(rf *recoveryFixture, r *ClassificationReply) error {
			req := rf.recoverReq
			req.Path += "/"
			r.Proofs[0] = rf.f.proof(req, r.Body)
			return nil
		},
		"wrong request": func(rf *recoveryFixture, r *ClassificationReply) error {
			req := rf.recoverReq
			req.Body += " "
			r.Proofs[0] = rf.f.proof(req, r.Body)
			return nil
		},
		"wrong body": func(rf *recoveryFixture, r *ClassificationReply) error {
			r.Body = fmt.Sprintf(`{"record_digest":"%s","v":1}`, strings.Repeat("1", 64))
			return nil
		},
		"transport error": func(_ *recoveryFixture, _ *ClassificationReply) error {
			return errors.New("fixture transport error")
		},
	} {
		t.Run(name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			rf.afterRecover = func(r *ClassificationReply) error { return after(rf, r) }
			result, input, err := rf.c.RecoverJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
			refusedRecovery(t, result, input, err, ErrDenied)
			if rf.recoverCalls != 1 || rf.resumeCalls != 0 {
				t.Fatalf("unexpected exchange count: recover=%d resume=%d", rf.recoverCalls, rf.resumeCalls)
			}
		})
	}
}

func TestRecoveryPinAndFrameMismatch(t *testing.T) {
	for _, tc := range []struct {
		name  string
		want  error
		setup func(*testing.T, *recoveryFixture)
		check func(*testing.T, *recoveryFixture)
	}{
		{
			name: "wrong pin",
			want: ErrRecord,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.digest = strings.Repeat("1", 64)
			},
		},
		{
			name: "mutated frame",
			want: ErrRecord,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.frame = bytes.Clone(rf.frame)
				rf.frame[len(rf.frame)-1] ^= 1
			},
		},
		{
			name: "frame mutated during lookup",
			want: ErrRecord,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.frame = bytes.Clone(rf.frame)
				rf.afterRecover = func(*ClassificationReply) error {
					rf.frame[0] ^= 1
					return nil
				}
			},
		},
		{
			name: "frame swapped to match during lookup",
			want: ErrRecord,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				good := bytes.Clone(rf.frame)
				rf.frame = bytes.Clone(rf.frame)
				rf.frame[0] ^= 1
				rf.afterRecover = func(*ClassificationReply) error {
					copy(rf.frame, good)
					return nil
				}
			},
		},
		{
			name: "non-frame bounded bytes",
			want: ErrRecord,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.frame = []byte("not-a-recorded-frame")
				d := sha256.Sum256(rf.frame)
				rf.digest = hex.EncodeToString(d[:])
			},
		},
		{
			name: "recorded ordinary frame",
			want: ErrRecord,
			setup: func(t *testing.T, rf *recoveryFixture) {
				ord := exampleJob(t, "managed", true)
				ordPin, ordFrame := ord.store(t)
				rf.frame = ordFrame
				rf.digest = hex.EncodeToString(ordPin.Digest[:])
			},
		},
		{
			name: "legacy ordinary input",
			want: ErrRecord,
			setup: func(t *testing.T, rf *recoveryFixture) {
				ord := exampleJob(t, "managed", true)
				rf.frame = ord.input
				d := sha256.Sum256(rf.frame)
				rf.digest = hex.EncodeToString(d[:])
			},
		},
		{
			name: "noncanonical frame header",
			want: ErrRecord,
			setup: func(t *testing.T, rf *recoveryFixture) {
				start := len(recordStart) + 2
				raw := string(rf.frame[start : len(rf.frame)-len(rf.x.input)])
				header := strings.Replace(raw, "{", "{ ", 1)
				changed := fixturePrefix(t, len(header))
				changed = append(changed, header...)
				changed = append(changed, rf.x.input...)
				rf.frame = changed
				d := sha256.Sum256(rf.frame)
				rf.digest = hex.EncodeToString(d[:])
			},
		},
		{
			name: "wrong run generation max uint64",
			want: ErrDenied,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.run.Generation = math.MaxUint64
			},
			check: func(t *testing.T, rf *recoveryFixture) {
				if !strings.Contains(rf.recoverReq.Body, `"run_generation":18446744073709551615`) {
					t.Fatalf("missing max uint64 generation in recover query: %s", rf.recoverReq.Body)
				}
			},
		},
		{
			name: "wrong run workspace",
			want: ErrDenied,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.run.WorkspaceID = "other"
			},
		},
		{
			name: "wrong run name",
			want: ErrDenied,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.run.Name = "other-run"
			},
		},
		{
			name: "wrong run work deadline",
			want: ErrDenied,
			setup: func(_ *testing.T, rf *recoveryFixture) {
				rf.run.WorkDeadline = 39
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			tc.setup(t, rf)
			result, input, err := rf.c.RecoverJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
			refusedRecovery(t, result, input, err, tc.want)
			if rf.recoverCalls != 1 || rf.resumeCalls != 0 {
				t.Fatalf("expected refusal before second exchange, got recover=%d resume=%d", rf.recoverCalls, rf.resumeCalls)
			}
			if tc.check != nil {
				tc.check(t, rf)
			}
		})
	}
}

func TestRecoverySecondExchange(t *testing.T) {
	for name, setup := range map[string]func(*recoveryFixture){
		"ordinary": func(rf *recoveryFixture) {
			rf.f.ordinary = true
		},
		"workspace": func(rf *recoveryFixture) {
			rf.f.edit = func(b string) string { return strings.Replace(rf.x.f.edit(b), `"example"`, `"other"`, 1) }
		},
		"run": func(rf *recoveryFixture) {
			rf.f.edit = nil
		},
		"generation": func(rf *recoveryFixture) {
			rf.f.edit = func(b string) string { return strings.Replace(rf.x.f.edit(b), `"generation":1`, `"generation":2`, 1) }
		},
		"deadline": func(rf *recoveryFixture) {
			rf.f.edit = func(b string) string {
				return strings.Replace(rf.x.f.edit(b), `"work_deadline":40`, `"work_deadline":41`, 1)
			}
		},
		"recover body on resume": func(rf *recoveryFixture) {
			rf.f.edit = func(string) string { return fmt.Sprintf(`{"record_digest":"%s","v":1}`, rf.digest) }
		},
		"missing proof": func(rf *recoveryFixture) {
			rf.f.after = func(r *ClassificationReply) error { r.Proofs = nil; return nil }
		},
		"transport error": func(rf *recoveryFixture) {
			rf.f.after = func(*ClassificationReply) error { return errors.New("fixture resume error") }
		},
		"frame mutated during resume": func(rf *recoveryFixture) {
			rf.frame = bytes.Clone(rf.frame)
			rf.f.after = func(*ClassificationReply) error { rf.frame[0] ^= 1; return nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			setup(rf)
			result, input, err := rf.c.RecoverJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
			refusedRecovery(t, result, input, err, ErrDenied)
			if rf.recoverCalls != 1 || rf.resumeCalls != 1 {
				t.Fatalf("expected single second exchange, got recover=%d resume=%d", rf.recoverCalls, rf.resumeCalls)
			}
		})
	}
}

func TestRecoveryClockAndRevocation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		wantRecover int
		wantResume  int
		runCase     func(*testing.T, *recoveryFixture) context.Context
	}{
		{
			name:        "wall expired after recover",
			wantRecover: 1,
			wantResume:  0,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				rf.afterRecover = func(*ClassificationReply) error {
					rf.f.now.wall = time.Unix(25, 0).UTC()
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:        "elapsed expired after recover",
			wantRecover: 1,
			wantResume:  0,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				rf.afterRecover = func(*ClassificationReply) error {
					rf.f.now.wall = time.Unix(19, 0).UTC()
					rf.f.now.elapsed = 5 * time.Second
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:        "monotonic reversed after recover",
			wantRecover: 1,
			wantResume:  0,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				rf.afterRecover = func(*ClassificationReply) error {
					rf.f.now.elapsed = -1
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:        "wall expired after resume",
			wantRecover: 1,
			wantResume:  1,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				rf.f.after = func(*ClassificationReply) error {
					rf.f.now.wall = time.Unix(25, 0).UTC()
					return nil
				}
				return checkedContext(t)
			},
		},
		{
			name:        "elapsed expired on final return",
			wantRecover: 1,
			wantResume:  1,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				calls := 0
				rf.c.state.now = func() sample {
					calls++
					if calls >= 6 {
						rf.f.now.elapsed = 5 * time.Second
					}
					return rf.f.now
				}
				return checkedContext(t)
			},
		},
		{
			name:        "context canceled during recover",
			wantRecover: 1,
			wantResume:  0,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				ctx, cancel := context.WithCancel(checkedContext(t))
				t.Cleanup(cancel)
				rf.afterRecover = func(*ClassificationReply) error {
					cancel()
					return nil
				}
				return ctx
			},
		},
		{
			name:        "context canceled during resume",
			wantRecover: 1,
			wantResume:  1,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				ctx, cancel := context.WithCancel(checkedContext(t))
				t.Cleanup(cancel)
				rf.f.after = func(*ClassificationReply) error {
					cancel()
					return nil
				}
				return ctx
			},
		},
		{
			name:        "sendcheck revoked during recover",
			wantRecover: 1,
			wantResume:  0,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				revoked := false
				rf.afterRecover = func(*ClassificationReply) error {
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
			name:        "sendcheck revoked during resume",
			wantRecover: 1,
			wantResume:  1,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				revoked := false
				rf.f.after = func(*ClassificationReply) error {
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
			name:        "sendcheck revoked on final return",
			wantRecover: 1,
			wantResume:  1,
			runCase: func(t *testing.T, rf *recoveryFixture) context.Context {
				revoked := false
				calls := 0
				rf.c.state.now = func() sample {
					calls++
					if calls >= 6 {
						revoked = true
					}
					return rf.f.now
				}
				return sendcheck.With(t.Context(), func() error {
					if revoked {
						return ErrDenied
					}
					return nil
				})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			ctx := tc.runCase(t, rf)
			result, input, err := rf.c.RecoverJob(ctx, rf.x.j, rf.run, rf.frame, 25)
			refusedRecovery(t, result, input, err, ErrDenied)
			if rf.recoverCalls != tc.wantRecover || rf.resumeCalls != tc.wantResume {
				t.Fatalf("unexpected exchange counts: got recover=%d resume=%d, want %d/%d",
					rf.recoverCalls, rf.resumeCalls, tc.wantRecover, tc.wantResume)
			}
		})
	}

	// Verify live Boot Binding.ForSend integration and revocation via Boot.Stop.
	for _, stopAt := range []string{"none", "recover", "resume"} {
		t.Run("boot-"+stopAt, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			batch := Batch{Run: rf.run, BatchID: rf.x.j.BatchID, Kind: rf.x.j.Kind, Quantity: rf.x.j.Quantity, Shape: rf.x.j.Shape}
			boot, err := newBoot(rf.f.boot.BootID, Source{
				Lookup: func(ownerHash, batchID string) (Admission, error) {
					if ownerHash != rf.run.OwnerHash || batchID != batch.BatchID {
						return Admission{}, ErrDenied
					}
					return Admission{TestWorkspace: true, Batch: batch}, nil
				},
				Permission: func(bootID string) (Permission, error) {
					return Permission{Run: rf.run, BootID: bootID, Sequence: 1, ValidUntil: 35}, nil
				},
			}, func() sample { return rf.f.now })
			if err != nil {
				t.Fatal(err)
			}
			binding, err := boot.Bind(batch)
			if err != nil {
				t.Fatal(err)
			}
			ctx := binding.ForSend(t.Context(), Item{Batch: batch, Index: 0})
			switch stopAt {
			case "recover":
				rf.afterRecover = func(*ClassificationReply) error { boot.Stop(); return nil }
			case "resume":
				rf.f.after = func(*ClassificationReply) error { boot.Stop(); return nil }
			}
			result, input, err := rf.c.RecoverJob(ctx, rf.x.j, rf.run, rf.frame, 25)
			if stopAt == "none" {
				gotRun, ok := result.Restricted()
				if err != nil || !ok || gotRun != rf.run || !bytes.Equal(input, rf.x.input) ||
					rf.recoverCalls != 1 || rf.resumeCalls != 1 {
					t.Fatalf("expected live boot recovery, got err=%v ok=%v", err, ok)
				}
				return
			}
			refusedRecovery(t, result, input, err, ErrDenied)
			wantResume := 0
			if stopAt == "resume" {
				wantResume = 1
			}
			if rf.recoverCalls != 1 || rf.resumeCalls != wantResume {
				t.Fatalf("unexpected boot exchange counts: got recover=%d resume=%d, want 1/%d",
					rf.recoverCalls, rf.resumeCalls, wantResume)
			}
		})
	}
}

func TestRecoveryWaitAtFinalPermissionCheck(t *testing.T) {
	rf := newRecoveryFixture(t)
	reads := 0
	rf.c.state.now = func() sample {
		reads++
		return rf.f.now
	}
	waited := false
	ctx := sendcheck.With(t.Context(), func() error {
		if reads >= 6 {
			waited = true
			rf.f.now.wall = time.Unix(25, 0).UTC()
		}
		return nil
	})
	result, input, err := rf.c.RecoverJob(ctx, rf.x.j, rf.run, rf.frame, 25)
	refusedRecovery(t, result, input, err, ErrDenied)
	if !waited || rf.recoverCalls != 1 || rf.resumeCalls != 1 {
		t.Fatal("did not reach the final permission check")
	}
}

func TestRecoveryFrameChangeInFinalPermissionCheck(t *testing.T) {
	rf := newRecoveryFixture(t)
	reads := 0
	rf.c.state.now = func() sample {
		reads++
		return rf.f.now
	}
	changed := false
	ctx := sendcheck.With(t.Context(), func() error {
		if reads >= 6 && !changed {
			changed = true
			rf.frame[len(rf.frame)-1] ^= 1
		}
		return nil
	})
	result, input, err := rf.c.RecoverJob(ctx, rf.x.j, rf.run, rf.frame, 25)
	refusedRecovery(t, result, input, err, ErrDenied)
	if !changed || rf.recoverCalls != 1 || rf.resumeCalls != 1 {
		t.Fatal("did not reach the final permission check")
	}
}
