//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

var (
	dispatchOwner   = strings.Repeat("a", 64)
	dispatchBootID  = strings.Repeat("b", 32)
	dispatchBatchID = "batch_" + strings.Repeat("c", 32)
)

type dispatchFixture struct {
	bootCfg ClassificationBoot
	signer  *receipt.Signer
	issuer  ClassificationIssuer
	private ed25519.PrivateKey
	now     sample
	bootNow *sample
	run     Run
	batch   Batch
	item    Item
	permit  Permission
	attempt DispatchAttempt
	calls   int
	request ClassificationRequest
	reply   ClassificationReply
	after   func(context.Context, *ClassificationReply) error
}

func dispatchIssuer(public []byte) ClassificationIssuer {
	digest := sha256.Sum256(public)
	return ClassificationIssuer{
		Public:     [32]byte(public),
		KID:        base64.RawURLEncoding.EncodeToString(digest[:]),
		Purpose:    DispatchPurpose,
		ValidFrom:  5,
		ValidUntil: 50,
	}
}

func newDispatchFixture(t *testing.T) *dispatchFixture {
	t.Helper()
	signer, err := receipt.NewSignerFromSeed(bytes.Repeat([]byte{11}, 32))
	if err != nil {
		t.Fatal(err)
	}
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, 32))
	run := Run{
		WorkspaceID:  "example",
		OwnerHash:    dispatchOwner,
		Name:         "example-run",
		Generation:   7,
		WorkDeadline: 40,
	}
	batch := Batch{
		Run:      run,
		BatchID:  dispatchBatchID,
		Kind:     "managed",
		Quantity: 4,
		Shape: Shape{
			Phase:     "p1",
			Job:       "s1",
			TextBytes: 128,
			MaxTokens: 16,
		},
	}
	item := Item{Batch: batch, Index: 2}
	permit := Permission{
		Run:        run,
		BootID:     dispatchBootID,
		Sequence:   3,
		ValidUntil: 35,
	}
	attempt := DispatchAttempt{
		Pin:           JobPin{Format: RecordedRestricted, Digest: [32]byte{1}},
		Generation:    9,
		Permit:        [32]byte{2},
		RequestSHA256: [32]byte{3},
		Permission:    permit,
		ExpiresAt:     15,
	}
	return &dispatchFixture{
		bootCfg: ClassificationBoot{
			BootID:     dispatchBootID,
			ReceiptKID: signer.Kid(),
			ValidUntil: 45,
		},
		signer:  signer,
		issuer:  dispatchIssuer(private.Public().(ed25519.PublicKey)),
		private: private,
		now:     sample{wall: time.Unix(10, 0).UTC()},
		run:     run,
		batch:   batch,
		item:    item,
		permit:  permit,
		attempt: attempt,
	}
}

func (f *dispatchFixture) bind(t *testing.T) (Boot, Binding) {
	t.Helper()
	source := Source{
		Lookup: func(ownerHash, batchID string) (Admission, error) {
			if ownerHash != f.batch.Run.OwnerHash || batchID != f.batch.BatchID {
				return Admission{}, ErrDenied
			}
			return Admission{TestWorkspace: true, Batch: f.batch}, nil
		},
		Permission: func(bootID string) (Permission, error) {
			if bootID != f.permit.BootID {
				return Permission{}, ErrDenied
			}
			return f.permit, nil
		},
	}
	clock := func() sample {
		if f.bootNow != nil {
			return *f.bootNow
		}
		return f.now
	}
	boot, err := newBoot(f.bootCfg.BootID, source, clock)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := boot.Bind(f.batch)
	if err != nil {
		t.Fatal(err)
	}
	return boot, binding
}

func (f *dispatchFixture) proof(request ClassificationRequest, body string) string {
	header := fmt.Sprintf(`{"alg":"EdDSA","kid":"%s","typ":"%s+jws"}`, f.issuer.KID, f.issuer.Purpose)
	digest := spendlease.AuthorizeDigest(request.Method, request.Path, []byte(request.Body))
	claims := fmt.Sprintf(`{"boot_kid":"%s","request_sha256":"%x","response_sha256":"%x"}`,
		f.bootCfg.ReceiptKID, digest, sha256.Sum256([]byte(body)))
	raw := base64.RawURLEncoding
	input := raw.EncodeToString([]byte(header)) + "." + raw.EncodeToString([]byte(claims))
	return input + "." + raw.EncodeToString(ed25519.Sign(f.private, []byte(input)))
}

func (f *dispatchFixture) exchange(ctx context.Context, request ClassificationRequest) (ClassificationReply, error) {
	f.calls++
	f.request = request
	_, bounded := ctx.Deadline()
	if !bounded || request.Method != "POST" || request.Path != "/internal/gateway/batch-dispatch" {
		return ClassificationReply{}, ErrDenied
	}
	f.reply = ClassificationReply{
		Status: 200,
		Body:   dispatchReplyBody,
		Proofs: []string{f.proof(request, dispatchReplyBody)},
	}
	var err error
	if f.after != nil {
		err = f.after(ctx, &f.reply)
	}
	return f.reply, err
}

func (f *dispatchFixture) dispatcher(t *testing.T) Dispatcher {
	t.Helper()
	d, err := NewDispatcher(f.bootCfg, f.signer, f.issuer, f.exchange)
	if err != nil {
		t.Fatal(err)
	}
	d.state.now = func() sample { return f.now }
	return d
}

func assertDispatchDenied(t *testing.T, err error) {
	t.Helper()
	if err != ErrDenied {
		t.Fatalf("expected ErrDenied, got %v", err)
	}
}

func TestDispatchConsumeSuccessAndWire(t *testing.T) {
	f := newDispatchFixture(t)
	_, binding := f.bind(t)
	d := f.dispatcher(t)
	fixedNonce := strings.Repeat("d", 32)
	d.state.nonce = func() string { return fixedNonce }

	if err := d.Consume(t.Context(), binding, f.item, f.attempt); err != nil {
		t.Fatalf("unexpected refusal: %v", err)
	}
	if f.calls != 1 {
		t.Fatalf("got %d exchanges, want 1", f.calls)
	}
	permitHash := sha256.Sum256(f.attempt.Permit[:])
	wantBody := fmt.Sprintf(
		`{"api_key_lookup_hash":"%s","batch_id":"%s","boot_id":"%s","claim_generation":%d,"expires_at":%d,"index":%d,"nonce":"%s","permit_sha256":"%s","record_digest":"%s","request_sha256":"%s","run_generation":%d,"sequence":%d,"v":1}`,
		dispatchOwner,
		dispatchBatchID,
		dispatchBootID,
		f.attempt.Generation,
		f.attempt.ExpiresAt,
		f.item.Index,
		fixedNonce,
		hex.EncodeToString(permitHash[:]),
		hex.EncodeToString(f.attempt.Pin.Digest[:]),
		hex.EncodeToString(f.attempt.RequestSHA256[:]),
		f.run.Generation,
		f.permit.Sequence,
	)
	if f.request.Body != wantBody || len(f.request.Body) > dispatchMaxBytes || f.request.BootAuth == "" {
		t.Fatalf("unexpected dispatch request body: %s", f.request.Body)
	}

	// Fresh random nonces produce distinct wire challenges on successive calls.
	d2 := f.dispatcher(t)
	if err := d2.Consume(t.Context(), binding, f.item, f.attempt); err != nil {
		t.Fatalf("unexpected refusal on random nonce 1: %v", err)
	}
	firstBody := f.request.Body
	if err := d2.Consume(t.Context(), binding, f.item, f.attempt); err != nil {
		t.Fatalf("unexpected refusal on random nonce 2: %v", err)
	}
	if f.request.Body == firstBody {
		t.Fatal("expected fresh nonce per call")
	}

	// Exact upper boundaries: 60 positions, index 59, max uint64 counters,
	// and expiry aligned with now+30, boot, issuer, permission, and work.
	fb := newDispatchFixture(t)
	fb.now.wall = time.Unix(10, 0).UTC()
	fb.bootCfg.ValidUntil = 40
	fb.issuer.ValidFrom, fb.issuer.ValidUntil = 10, 40
	fb.run.Generation = math.MaxUint64
	fb.run.WorkDeadline = 40
	fb.batch.Run = fb.run
	fb.batch.Quantity = 60
	fb.item = Item{Batch: fb.batch, Index: 59}
	fb.permit = Permission{Run: fb.run, BootID: dispatchBootID, Sequence: math.MaxUint64, ValidUntil: 40}
	fb.attempt.Generation = math.MaxUint64
	fb.attempt.Permission = fb.permit
	fb.attempt.ExpiresAt = 40
	_, boundaryBinding := fb.bind(t)
	if err := fb.dispatcher(t).Consume(t.Context(), boundaryBinding, fb.item, fb.attempt); err != nil {
		t.Fatalf("valid boundary refused: %v", err)
	}
}

func TestDispatchPins(t *testing.T) {
	for name, change := range map[string]func(*dispatchFixture){
		"no signer":              func(f *dispatchFixture) { f.signer = nil },
		"empty signer":           func(f *dispatchFixture) { f.signer = &receipt.Signer{}; f.bootCfg.ReceiptKID = f.signer.Kid() },
		"boot":                   func(f *dispatchFixture) { f.bootCfg.BootID = strings.Repeat("A", 32) },
		"signer":                 func(f *dispatchFixture) { f.bootCfg.ReceiptKID = "different" },
		"missing boot expiry":    func(f *dispatchFixture) { f.bootCfg.ValidUntil = 0 },
		"boot expiry":            func(f *dispatchFixture) { f.bootCfg.ValidUntil = 253402300800 },
		"missing start":          func(f *dispatchFixture) { f.issuer.ValidFrom = 0 },
		"interval":               func(f *dispatchFixture) { f.issuer.ValidUntil = f.issuer.ValidFrom },
		"end":                    func(f *dispatchFixture) { f.issuer.ValidUntil = 253402300800 },
		"empty public":           func(f *dispatchFixture) { f.issuer = dispatchIssuer(make([]byte, 32)) },
		"identity":               func(f *dispatchFixture) { f.issuer = dispatchIssuer(append([]byte{1}, make([]byte, 31)...)) },
		"classification purpose": func(f *dispatchFixture) { f.issuer.Purpose = ClassificationPurpose },
		"other purpose":          func(f *dispatchFixture) { f.issuer.Purpose = "other-purpose" },
		"digest":                 func(f *dispatchFixture) { f.issuer.KID = "different" },
		"same signer": func(f *dispatchFixture) {
			same := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
			f.issuer = dispatchIssuer(same.Public().(ed25519.PublicKey))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDispatchFixture(t)
			change(f)
			_, err := NewDispatcher(f.bootCfg, f.signer, f.issuer, f.exchange)
			assertDispatchDenied(t, err)
		})
	}
	f := newDispatchFixture(t)
	_, err := NewDispatcher(f.bootCfg, f.signer, f.issuer, nil)
	assertDispatchDenied(t, err)
}

func TestDispatchEarlyRefusal(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*testing.T, *dispatchFixture) (context.Context, Dispatcher, Binding)
	}{
		{"noncanonical nonce", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			d := f.dispatcher(t)
			d.state.nonce = func() string { return "not-hex" }
			return t.Context(), d, b
		}},
		{"zero dispatcher", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			return t.Context(), Dispatcher{}, b
		}},
		{"nil context", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			return nil, f.dispatcher(t), b
		}},
		{"cancelled context", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			return ctx, f.dispatcher(t), b
		}},
		{"sendcheck refused", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			ctx := sendcheck.With(t.Context(), func() error { return errors.New("refused") })
			return ctx, f.dispatcher(t), b
		}},
		{"legacy pin format", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.Pin.Format = LegacyOrdinary
			return t.Context(), f.dispatcher(t), b
		}},
		{"ordinary pin format", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.Pin.Format = RecordedOrdinary
			return t.Context(), f.dispatcher(t), b
		}},
		{"zero pin digest", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.Pin.Digest = [32]byte{}
			return t.Context(), f.dispatcher(t), b
		}},
		{"zero claim generation", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.Generation = 0
			return t.Context(), f.dispatcher(t), b
		}},
		{"zero permit", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.Permit = [32]byte{}
			return t.Context(), f.dispatcher(t), b
		}},
		{"zero request digest", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.RequestSHA256 = [32]byte{}
			return t.Context(), f.dispatcher(t), b
		}},
		{"wrong permission boot", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.Permission.BootID = strings.Repeat("e", 32)
			return t.Context(), f.dispatcher(t), b
		}},
		{"different binding boot", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			d := f.dispatcher(t)
			other := newDispatchFixture(t)
			other.bootCfg.BootID = strings.Repeat("e", 32)
			other.permit.BootID = other.bootCfg.BootID
			_, b := other.bind(t)
			return t.Context(), d, b
		}},
		{"stale permission sequence", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			boot, b := f.bind(t)
			f.permit.Sequence++
			if err := boot.Renew(); err != nil {
				t.Fatal(err)
			}
			return t.Context(), f.dispatcher(t), b
		}},
		{"pool batch", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.batch.Kind = "pool"
			f.batch.BatchID = "batch_pool_" + strings.Repeat("c", 32)
			f.batch.Shape.FinishSeconds = 60
			f.batch.Shape.MaxPrice = "1%"
			f.item = Item{Batch: f.batch, OrderID: "pool_" + strings.Repeat("c", 32), Index: 0}
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
		{"too many positions", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.batch.Quantity = 61
			f.item = Item{Batch: f.batch, Index: 0}
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
		{"index out of bounds", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.item.Index = f.batch.Quantity
			return t.Context(), f.dispatcher(t), b
		}},
		{"bad managed shape", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			boot, _ := f.bind(t)
			f.batch.Shape.MaxTokens = 1
			f.item.Batch = f.batch
			return t.Context(), f.dispatcher(t), Binding{boot: boot, batch: f.batch}
		}},
		{"stopped binding", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			boot, b := f.bind(t)
			boot.Stop()
			return t.Context(), f.dispatcher(t), b
		}},
		{"zero binding", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			return t.Context(), f.dispatcher(t), Binding{}
		}},
		{"expired at now", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			_, b := f.bind(t)
			f.attempt.ExpiresAt = 10
			return t.Context(), f.dispatcher(t), b
		}},
		{"window over 30s", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.bootCfg.ValidUntil = 60
			f.issuer.ValidUntil = 60
			f.run.WorkDeadline = 60
			f.batch.Run = f.run
			f.item.Batch = f.batch
			f.permit.Run = f.run
			f.permit.ValidUntil = 60
			f.attempt.Permission = f.permit
			f.attempt.ExpiresAt = 41
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
		{"before issuer start", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.issuer.ValidFrom = 11
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
		{"past boot expiry", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.bootCfg.ValidUntil = 14
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
		{"past issuer expiry", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.issuer.ValidUntil = 14
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
		{"past permission expiry", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.permit.ValidUntil = 14
			f.attempt.Permission = f.permit
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
		{"past work deadline", func(t *testing.T, f *dispatchFixture) (context.Context, Dispatcher, Binding) {
			f.run.WorkDeadline = 14
			f.batch.Run = f.run
			f.item.Batch = f.batch
			f.permit.Run = f.run
			f.permit.ValidUntil = 14
			f.attempt.Permission = f.permit
			_, b := f.bind(t)
			return t.Context(), f.dispatcher(t), b
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDispatchFixture(t)
			ctx, d, b := tc.setup(t, f)
			assertDispatchDenied(t, d.Consume(ctx, b, f.item, f.attempt))
			if f.calls != 0 {
				t.Fatalf("got %d exchanges, want 0", f.calls)
			}
		})
	}
}

func TestDispatchReplyAndProof(t *testing.T) {
	for name, edit := range map[string]func(*dispatchFixture, *ClassificationReply){
		"status":     func(_ *dispatchFixture, r *ClassificationReply) { r.Status = 201 },
		"empty body": func(_ *dispatchFixture, r *ClassificationReply) { r.Body = "" },
		"space in body": func(f *dispatchFixture, r *ClassificationReply) {
			r.Body = `{"consumed": true,"v":1}`
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"reordered body": func(f *dispatchFixture, r *ClassificationReply) {
			r.Body = `{"v":1,"consumed":true}`
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"false consumed": func(f *dispatchFixture, r *ClassificationReply) {
			r.Body = `{"consumed":false,"v":1}`
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"wrong version": func(f *dispatchFixture, r *ClassificationReply) {
			r.Body = `{"consumed":true,"v":2}`
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"extra field": func(f *dispatchFixture, r *ClassificationReply) {
			r.Body = `{"consumed":true,"extra":1,"v":1}`
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"unicode escape": func(f *dispatchFixture, r *ClassificationReply) {
			r.Body = `{"consum\u0065d":true,"v":1}`
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"missing proof": func(_ *dispatchFixture, r *ClassificationReply) { r.Proofs = nil },
		"empty proof":   func(_ *dispatchFixture, r *ClassificationReply) { r.Proofs[0] = "" },
		"two proofs":    func(_ *dispatchFixture, r *ClassificationReply) { r.Proofs = append(r.Proofs, r.Proofs[0]) },
		"comma proof":   func(_ *dispatchFixture, r *ClassificationReply) { r.Proofs[0] += "," + r.Proofs[0] },
		"padding":       func(_ *dispatchFixture, r *ClassificationReply) { r.Proofs[0] += "=" },
		"noncanonical bits": func(_ *dispatchFixture, r *ClassificationReply) {
			const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
			last := len(r.Proofs[0]) - 1
			idx := strings.IndexByte(alphabet, r.Proofs[0][last])
			r.Proofs[0] = r.Proofs[0][:last] + string(alphabet[(idx+1)%len(alphabet)])
		},
		"wrong signer": func(f *dispatchFixture, r *ClassificationReply) {
			f.private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32))
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"wrong issuer kid": func(f *dispatchFixture, r *ClassificationReply) {
			f.issuer.KID = f.bootCfg.ReceiptKID
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"classification purpose proof": func(f *dispatchFixture, r *ClassificationReply) {
			f.issuer.Purpose = ClassificationPurpose
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"wrong boot kid": func(f *dispatchFixture, r *ClassificationReply) {
			f.bootCfg.ReceiptKID = f.issuer.KID
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"wrong route": func(f *dispatchFixture, r *ClassificationReply) {
			f.request.Path = classificationPath
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"wrong request digest": func(f *dispatchFixture, r *ClassificationReply) {
			f.request.Body = strings.Replace(f.request.Body, `"v":1`, `"v":2`, 1)
			r.Proofs[0] = f.proof(f.request, r.Body)
		},
		"wrong response digest": func(f *dispatchFixture, r *ClassificationReply) {
			r.Proofs[0] = f.proof(f.request, `{"consumed":false,"v":1}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDispatchFixture(t)
			_, binding := f.bind(t)
			f.after = func(_ context.Context, r *ClassificationReply) error {
				edit(f, r)
				return nil
			}
			assertDispatchDenied(t, f.dispatcher(t).Consume(t.Context(), binding, f.item, f.attempt))
			if f.calls != 1 {
				t.Fatalf("got %d exchanges, want 1", f.calls)
			}
		})
	}

	// Replaying a valid reply from an earlier call must fail because of the fresh nonce.
	f := newDispatchFixture(t)
	_, binding := f.bind(t)
	d := f.dispatcher(t)
	if err := d.Consume(t.Context(), binding, f.item, f.attempt); err != nil {
		t.Fatal(err)
	}
	saved := f.reply
	f.after = func(_ context.Context, r *ClassificationReply) error {
		*r = saved
		return nil
	}
	assertDispatchDenied(t, d.Consume(t.Context(), binding, f.item, f.attempt))
	if f.calls != 2 {
		t.Fatalf("got %d exchanges, want 2", f.calls)
	}
}

func TestDispatchCompletionAndClock(t *testing.T) {
	for _, name := range []string{
		"exchange-error",
		"cancel",
		"sendcheck-after",
		"dispatcher-wall",
		"dispatcher-elapsed",
		"dispatcher-reverse",
		"boot-wall",
		"boot-elapsed-cap",
		"binding-stop",
		"permission-renewal-longer",
		"permission-renewal-same",
		"permission-renewal-shorter",
	} {
		t.Run(name, func(t *testing.T) {
			f := newDispatchFixture(t)
			bootClock := f.now
			if name == "boot-wall" || name == "boot-elapsed-cap" {
				f.bootNow = &bootClock
			}
			boot, binding := f.bind(t)
			if name == "boot-elapsed-cap" {
				boot.state.permitLimit = 3 * time.Second
			}
			allowSend := true
			baseCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := sendcheck.With(baseCtx, func() error {
				if !allowSend {
					return errors.New("sendcheck closed")
				}
				return nil
			})
			f.after = func(exchangeCtx context.Context, _ *ClassificationReply) error {
				switch name {
				case "exchange-error":
					return errors.New("transport detail")
				case "cancel":
					cancel()
				case "sendcheck-after":
					allowSend = false
				case "dispatcher-wall":
					f.now.wall = time.Unix(15, 0).UTC()
				case "dispatcher-elapsed":
					f.now.wall = time.Unix(9, 0).UTC()
					f.now.elapsed = 5 * time.Second
				case "dispatcher-reverse":
					f.now.elapsed = -1
				case "boot-wall":
					bootClock.wall = time.Unix(15, 0).UTC()
				case "boot-elapsed-cap":
					bootClock.wall = time.Unix(9, 0).UTC()
					bootClock.elapsed = 3 * time.Second
				case "binding-stop":
					boot.Stop()
				case "permission-renewal-longer":
					f.permit.Sequence++
					f.permit.ValidUntil = f.run.WorkDeadline
					if err := boot.Renew(); err != nil {
						t.Fatal(err)
					}
					if err := sendcheck.Check(exchangeCtx); err != ErrDenied {
						t.Fatalf("expected bounded sendcheck refusal after renewal, got %v", err)
					}
				case "permission-renewal-same":
					f.permit.Sequence++
					if err := boot.Renew(); err != nil {
						t.Fatal(err)
					}
				case "permission-renewal-shorter":
					f.permit.Sequence++
					f.permit.ValidUntil = 20
					if err := boot.Renew(); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			d := f.dispatcher(t)
			assertDispatchDenied(t, d.Consume(ctx, binding, f.item, f.attempt))
			if f.calls != 1 {
				t.Fatalf("got %d exchanges, want 1", f.calls)
			}
			if name == "dispatcher-wall" {
				// Clock flooring retained across Dispatcher copies blocks rollback.
				copyOfDispatcher := d
				f.after = nil
				f.now.wall = time.Unix(10, 0).UTC()
				assertDispatchDenied(t, copyOfDispatcher.Consume(t.Context(), binding, f.item, f.attempt))
				if f.calls != 1 {
					t.Fatal("observed expiry rolled back")
				}
			}
		})
	}
}

// Interleave two concurrent Consume calls on copies of the same Dispatcher.
// Swapping their valid replies must be terminal on both.
func TestDispatchConcurrent(t *testing.T) {
	f := newDispatchFixture(t)
	_, binding := f.bind(t)
	d := f.dispatcher(t)
	type pending struct {
		request ClassificationRequest
		reply   chan ClassificationReply
	}
	calls := make(chan pending, 2)
	d.state.exchange = func(ctx context.Context, r ClassificationRequest) (ClassificationReply, error) {
		p := pending{r, make(chan ClassificationReply, 1)}
		calls <- p
		select {
		case reply := <-p.reply:
			return reply, nil
		case <-ctx.Done():
			return ClassificationReply{}, ctx.Err()
		}
	}
	done := make(chan error, 2)
	for range 2 {
		go func(copyOfDispatcher Dispatcher) {
			done <- copyOfDispatcher.Consume(t.Context(), binding, f.item, f.attempt)
		}(d)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	receive := func() pending {
		select {
		case p := <-calls:
			return p
		case <-ctx.Done():
			t.Fatal("concurrent dispatch stalled")
		}
		return pending{}
	}
	a, b := receive(), receive()
	if a.request.Body == b.request.Body {
		t.Fatal("repeated challenge")
	}
	for _, pair := range [][2]pending{{a, b}, {b, a}} {
		reply, err := f.exchange(ctx, pair[0].request)
		if err != nil {
			t.Fatal(err)
		}
		pair[1].reply <- reply
	}
	assertDispatchDenied(t, <-done)
	assertDispatchDenied(t, <-done)
}

func TestDispatchRechecksDeadlineAfterFinalCallback(t *testing.T) {
	f := newDispatchFixture(t)
	independent := f.now
	f.bootNow = &independent
	_, binding := f.bind(t)
	replied := false
	f.after = func(context.Context, *ClassificationReply) error {
		replied = true
		return nil
	}
	ctx := sendcheck.With(t.Context(), func() error {
		if replied {
			f.now.wall = time.Unix(f.attempt.ExpiresAt, 0).UTC()
		}
		return nil
	})
	d := f.dispatcher(t)
	assertDispatchDenied(t, d.Consume(ctx, binding, f.item, f.attempt))
	if !replied {
		t.Fatal("expected a signed reply")
	}
}
