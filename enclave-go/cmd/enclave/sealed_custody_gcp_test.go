//go:build cloud_gcp

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/trustfetch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
)

type staticKeySource struct {
	kid string
	pub *rsa.PublicKey
}

func (s staticKeySource) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if kid != s.kid {
		return nil, errors.New("unknown kid")
	}
	return s.pub, nil
}

func signTestCSToken(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) []byte {
	t.Helper()
	hdrJSON, err := json.Marshal(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(signingInput + "." + base64.RawURLEncoding.EncodeToString(sig))
}

func TestSealedCustodyTokenAdapterMapsEveryFieldAndPassesErrorUnchanged(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	policy := cstoken.ProductionPolicy()
	now := time.Unix(1_760_000_000, 0).UTC()
	iat := now.Add(-5 * time.Minute)
	exp := now.Add(55 * time.Minute)
	var wantNonce [32]byte
	for i := range wantNonce {
		wantNonce[i] = byte(i + 1)
	}
	wantDigest := "sha256:" + strings.Repeat("b", 64)
	wantZone := "us-central1-b"
	wantInstance := "1234567890123456789"

	token := signTestCSToken(t, priv, "k1", map[string]any{
		"iss":                     policy.Issuer,
		"aud":                     custody.AudiencePeer,
		"iat":                     iat.Unix(),
		"exp":                     exp.Unix(),
		"eat_nonce":               hex.EncodeToString(wantNonce[:]),
		"swname":                  "CONFIDENTIAL_SPACE",
		"dbgstat":                 "disabled-since-boot",
		"hwmodel":                 "GCP_INTEL_TDX",
		"google_service_accounts": []string{policy.ServiceAccount},
		"submods": map[string]any{
			"confidential_space": map[string]any{
				"support_attributes": []string{"STABLE"},
			},
			"gce": map[string]any{
				"project_number": policy.ProjectNumber,
				"instance_id":    wantInstance,
				"zone":           wantZone,
			},
			"container": map[string]any{
				"image_digest": wantDigest,
			},
		},
	})

	verifier := &cstoken.Verifier{
		Keys:   staticKeySource{kid: "k1", pub: &priv.PublicKey},
		Policy: policy,
		Now:    func() time.Time { return now },
	}
	adapter := csTokenVerifierAdapter{verifier: verifier}

	got, err := adapter.VerifyToken(context.Background(), token, custody.AudiencePeer)
	if err != nil {
		t.Fatalf("VerifyToken: %v", err)
	}
	if got.ImageDigest != wantDigest {
		t.Errorf("ImageDigest = %q, want %q", got.ImageDigest, wantDigest)
	}
	if got.Nonce != wantNonce {
		t.Errorf("Nonce = %x, want %x", got.Nonce, wantNonce)
	}
	if !got.IssuedAt.Equal(iat) {
		t.Errorf("IssuedAt = %v, want %v", got.IssuedAt, iat)
	}
	if !got.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, exp)
	}
	if got.Zone != wantZone {
		t.Errorf("Zone = %q, want %q", got.Zone, wantZone)
	}
	if got.InstanceID != wantInstance {
		t.Errorf("InstanceID = %q, want %q", got.InstanceID, wantInstance)
	}

	// Wrong audience must return the exact *cstoken.Refusal unchanged.
	_, err = adapter.VerifyToken(context.Background(), token, custody.AudienceSealingKey)
	var refusal *cstoken.Refusal
	if !errors.As(err, &refusal) || refusal.Reason != cstoken.ReasonAudience {
		t.Fatalf("err = %v (%T), want *cstoken.Refusal with reason=%q", err, err, cstoken.ReasonAudience)
	}

	// Context cancellation propagates so manager verification deadlines take effect.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = adapter.VerifyToken(cancelCtx, token, custody.AudiencePeer)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v, want context.Canceled", err)
	}
}

func TestSealedCustodyListAdapterPassesBytesAndTimeThrough(t *testing.T) {
	wantDoc := []byte(`{"schema":"tr.custody-accepted/1","exact":true}`)
	wantBundle := []byte{0x01, 0x02, 0x03, 0xff}
	wantTime := time.Unix(1_760_000_123, 0).UTC()

	var gotDoc, gotBundle []byte
	adapter := custodyListVerifierFunc(func(_ context.Context, doc, bundle []byte) (time.Time, error) {
		gotDoc = doc
		gotBundle = bundle
		return wantTime, nil
	})
	var verifier custody.ListVerifier = adapter
	gotTime, err := verifier.VerifyCustodyList(context.Background(), wantDoc, wantBundle)
	if err != nil {
		t.Fatalf("VerifyCustodyList: %v", err)
	}
	if !bytes.Equal(gotDoc, wantDoc) || !bytes.Equal(gotBundle, wantBundle) {
		t.Fatalf("bytes altered: doc=%q bundle=%x", gotDoc, gotBundle)
	}
	if !gotTime.Equal(wantTime) {
		t.Fatalf("integrated time = %v, want %v", gotTime, wantTime)
	}

	wantErr := errors.New("sidecar refused")
	errAdapter := custodyListVerifierFunc(func(ctx context.Context, _ []byte, _ []byte) (time.Time, error) {
		if err := ctx.Err(); err != nil {
			return time.Time{}, err
		}
		return time.Time{}, wantErr
	})
	if _, err := errAdapter.VerifyCustodyList(context.Background(), wantDoc, wantBundle); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := errAdapter.VerifyCustodyList(cancelCtx, wantDoc, wantBundle); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v, want context.Canceled", err)
	}

	// Verify wiring directly to llm.VerifyCustodyListWithSidecar satisfies
	// custody.ListVerifier and fails closed when no sidecar PID is recorded.
	var sidecarVerifier custody.ListVerifier = custodyListVerifierFunc(llm.VerifyCustodyListWithSidecar)
	if _, err := sidecarVerifier.VerifyCustodyList(context.Background(), wantDoc, wantBundle); err == nil {
		t.Fatal("VerifyCustodyListWithSidecar succeeded with no sidecar PID")
	}
}

type fakeCustodyListFetcher struct {
	results  []trustfetch.Result
	failures []error
	err      error
}

func (f fakeCustodyListFetcher) FetchAll(ctx context.Context) ([]trustfetch.Result, []error, error) {
	if err := ctx.Err(); err != nil {
		return nil, []error{err}, err
	}
	return f.results, f.failures, f.err
}

func TestSealedCustodyFetchListsAdapter(t *testing.T) {
	t.Run("returns every pair and nil error even with partial host failures", func(t *testing.T) {
		fn := adaptCustodyListFetcher(fakeCustodyListFetcher{
			results: []trustfetch.Result{
				{Document: []byte("doc1"), Bundle: []byte("bun1"), Host: "host1"},
				{Document: []byte("doc2"), Bundle: []byte("bun2"), Host: "host2"},
			},
			failures: []error{errors.New("host3 failed")},
			err:      nil,
		})
		pairs, err := fn(context.Background())
		if err != nil {
			t.Fatalf("FetchLists returned err=%v, want nil", err)
		}
		if len(pairs) != 2 {
			t.Fatalf("len(pairs) = %d, want 2", len(pairs))
		}
		if !bytes.Equal(pairs[0].Document, []byte("doc1")) || !bytes.Equal(pairs[0].Bundle, []byte("bun1")) ||
			!bytes.Equal(pairs[1].Document, []byte("doc2")) || !bytes.Equal(pairs[1].Bundle, []byte("bun2")) {
			t.Fatalf("pairs = %+v", pairs)
		}
	})

	t.Run("returns error when no pair came back", func(t *testing.T) {
		wantErr := errors.New("all hosts failed")
		fn := adaptCustodyListFetcher(fakeCustodyListFetcher{
			results:  nil,
			failures: []error{wantErr},
			err:      wantErr,
		})
		pairs, err := fn(context.Background())
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
		if len(pairs) != 0 {
			t.Fatalf("pairs = %+v, want empty", pairs)
		}
	})

	t.Run("returns error when neither pairs nor error came back", func(t *testing.T) {
		fn := adaptCustodyListFetcher(fakeCustodyListFetcher{})
		if _, err := fn(context.Background()); err == nil {
			t.Fatal("expected error when no pair came back")
		}
	})

	t.Run("propagates context cancellation", func(t *testing.T) {
		fn := adaptCustodyListFetcher(fakeCustodyListFetcher{
			results: []trustfetch.Result{{Document: []byte("doc"), Bundle: []byte("bun")}},
		})
		cancelCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := fn(cancelCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled ctx err = %v, want context.Canceled", err)
		}
	})
}

func TestSealedCustodyStartRecoversFromPanicWithoutValue(t *testing.T) {
	const panicSecret = "SECRET_PANIC_VALUE_MUST_NOT_APPEAR"
	cases := []struct {
		name  string
		hooks *sealedCustodyStartHooks
	}{
		{
			name: "token source constructor panics",
			hooks: &sealedCustodyStartHooks{
				newTokenSource: func(string) (gcsdrop.TokenSource, error) {
					panic(panicSecret)
				},
			},
		},
		{
			name: "drop store constructor panics",
			hooks: &sealedCustodyStartHooks{
				newDropStore: func(string, gcsdrop.TokenSource) (manager.Store, error) {
					panic(panicSecret)
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lines []string
			logf := func(format string, args ...any) {
				lines = append(lines, fmt.Sprintf(format, args...))
			}
			mgr := startSealedCustodyWithMode(context.Background(), "dark", logf, tc.hooks)
			if mgr != nil {
				t.Fatalf("startSealedCustodyWithMode returned %v, want nil on panic", mgr)
			}
			if len(lines) != 1 || lines[0] != "custody.error op=start_panic" {
				t.Fatalf("logged %q, want one line %q", lines, "custody.error op=start_panic")
			}
			if strings.Contains(lines[0], panicSecret) {
				t.Fatalf("log line leaked panic value: %q", lines[0])
			}
		})
	}
}

func TestSealedCustodyStartBuildsDedicatedTokenSource(t *testing.T) {
	cfg, ok := productionBatchConfig()
	if !ok {
		t.Fatal("productionBatchConfig() = false on cloud_gcp build")
	}

	var seen []*byokcache.CustodyTokenSource
	for i := 0; i < 2; i++ {
		var captured gcsdrop.TokenSource
		var capturedBucket string
		ran := false
		mgr := startSealedCustodyWithMode(context.Background(), "dark", func(string, ...any) {}, &sealedCustodyStartHooks{
			newDropStore: func(bucket string, tokens gcsdrop.TokenSource) (manager.Store, error) {
				capturedBucket = bucket
				captured = tokens
				return &inMemDropStore{}, nil
			},
			runManager: func(*manager.Manager, context.Context) {
				ran = true
			},
		})
		if mgr == nil {
			t.Fatalf("call %d: startSealedCustodyWithMode returned nil", i)
		}
		if !ran {
			t.Fatalf("call %d: manager Run hook was not called", i)
		}
		if capturedBucket != cfg.Bucket {
			t.Fatalf("call %d: bucket = %q, want %q", i, capturedBucket, cfg.Bucket)
		}
		ts, ok := captured.(*byokcache.CustodyTokenSource)
		if !ok || ts == nil {
			t.Fatalf("call %d: token source = %T (%v), want non-nil *byokcache.CustodyTokenSource", i, captured, captured)
		}
		seen = append(seen, ts)
	}
	if seen[0] == seen[1] {
		t.Fatal("startSealedCustody reused the same token source instance across starts; each store must own its own")
	}
}

func TestSealedCustodyStartOnlyEnablesDarkMode(t *testing.T) {
	for _, mode := range []string{"off", "", "on", "shadow", "DARK"} {
		logged := false
		mgr := startSealedCustodyWithMode(context.Background(), mode, func(string, ...any) { logged = true }, &sealedCustodyStartHooks{
			newTokenSource: func(string) (gcsdrop.TokenSource, error) {
				t.Fatalf("mode %q must not invoke constructors", mode)
				return nil, nil
			},
		})
		if mgr != nil {
			t.Fatalf("mode %q returned %v, want nil", mode, mgr)
		}
		if logged {
			t.Fatalf("mode %q logged unexpectedly", mode)
		}
	}
}

func TestSealedCustodyStartsDrainOnlyInDark(t *testing.T) {
	oldError := sealedCustodyStartError
	defer func() { sealedCustodyStartError = oldError }()
	for _, mode := range []string{"off", "dark"} {
		started, drain := false, false
		mgr := startSealedCustodyWithMode(t.Context(), mode, func(string, ...any) {}, &sealedCustodyStartHooks{
			newTokenSource: func(string) (gcsdrop.TokenSource, error) { return nil, nil },
			newDropStore:   func(string, gcsdrop.TokenSource) (manager.Store, error) { return &inMemDropStore{}, nil },
			runManager:     func(*manager.Manager, context.Context) { started = true },
			runDrain: func(_ context.Context, apply func(bool)) {
				if !started {
					t.Fatal("drain before manager launch")
				}
				drain = true
				apply(true)
			},
		})
		if mode == "dark" && (mgr == nil || !drain) {
			t.Fatal("drain not started")
		}
		if mode == "off" && (mgr != nil || drain || started) {
			t.Fatal("off started custody")
		}
	}
}
