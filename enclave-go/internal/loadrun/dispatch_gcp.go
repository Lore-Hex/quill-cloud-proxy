//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

const (
	dispatchMethod       = "POST"
	dispatchPath         = "/internal/gateway/batch-dispatch"
	dispatchMaxBytes     = 1536
	dispatchMaxPositions = 60
	dispatchReplyBody    = `{"consumed":true,"v":1}`
	// DispatchPurpose is exclusive to response proofs for batch dispatch.
	DispatchPurpose = "tr-batch-dispatch-reply-v1"
	// DispatchProofHeader must occur exactly once on a successful response.
	DispatchProofHeader = "X-TR-Batch-Dispatch-Proof"
)

// DispatchAttempt describes one managed synthetic dispatch authorization.
// The caller must consume the local one-shot ticket and verify the exact
// approved route independently before calling Consume.
type DispatchAttempt struct {
	Pin           JobPin
	Generation    uint64
	Permit        [32]byte
	RequestSHA256 [32]byte
	Permission    Permission
	ExpiresAt     int64
}

// Dispatcher and its copies share one clock floor. Retain one per boot.
type Dispatcher struct{ state *dispatcherState }

type dispatcherState struct {
	boot     ClassificationBoot
	issuer   ClassificationIssuer
	signer   receipt.Signer
	exchange ClassificationExchange
	nonce    func() string
	now      func() sample
	mu       sync.Mutex
	last     sample
}

// NewDispatcher validates the boot custody mapping, receipt signer, dedicated
// dispatch issuer pin, and control-plane exchange.
func NewDispatcher(boot ClassificationBoot, signer *receipt.Signer, issuer ClassificationIssuer, exchange ClassificationExchange) (Dispatcher, error) {
	digest := sha256.Sum256(issuer.Public[:])
	if signer == nil || exchange == nil || !id.MatchString(boot.BootID) ||
		len(signer.JWK().X) != 43 || signer.Kid() != boot.ReceiptKID ||
		boot.ValidUntil <= 0 || boot.ValidUntil > classificationMaxTime ||
		issuer.ValidFrom <= 0 || issuer.ValidUntil <= issuer.ValidFrom || issuer.ValidUntil > classificationMaxTime ||
		issuer.Public == [32]byte{} || issuer.Public == [32]byte{1} ||
		issuer.Purpose != DispatchPurpose ||
		issuer.KID == boot.ReceiptKID ||
		issuer.KID != base64.RawURLEncoding.EncodeToString(digest[:]) {
		return Dispatcher{}, ErrDenied
	}
	origin := time.Now()
	return Dispatcher{&dispatcherState{
		boot: boot, issuer: issuer, signer: *signer, exchange: exchange,
		nonce: func() string {
			var n [16]byte
			rand.Read(n[:])
			return hex.EncodeToString(n[:])
		},
		now: func() sample {
			now := time.Now()
			return sample{now.UTC(), now.Sub(origin)}
		},
	}}, nil
}

// Follow forward wall corrections immediately. Retain monotonic progress
// through clock adjustments and refuse a reversed monotonic observation.
func (s *dispatcherState) observe() (sample, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if now.elapsed < s.last.elapsed || now.wall.Unix() < 1 {
		return sample{}, false
	}
	if floor := s.last.wall.Add(now.elapsed - s.last.elapsed); now.wall.Before(floor) {
		now.wall = floor
	}
	s.last = now
	return now, true
}

func (b Binding) dispatchBudget(end int64) (time.Duration, bool) {
	s := b.boot.state
	if s == nil {
		return 0, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live() {
		return 0, false
	}
	limit, ok := s.last.limit(end)
	if !ok {
		return 0, false
	}
	limit = min(limit, s.permitLimit, s.workLimit)
	if limit <= s.last.elapsed {
		return 0, false
	}
	return limit - s.last.elapsed, true
}

func (b Binding) samePermission(original Permission) error {
	s := b.boot.state
	if s == nil {
		return ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live() || s.permission != original {
		return ErrDenied
	}
	return nil
}

// Consume requests one atomic control-plane batch-dispatch authorization.
// Any error is terminal; never retry or send on ambiguity.
func (d Dispatcher) Consume(ctx context.Context, binding Binding, item Item, attempt DispatchAttempt) error {
	s := d.state
	if s == nil || s.nonce == nil || ctx == nil || ctx.Err() != nil || sendcheck.Check(ctx) != nil {
		return ErrDenied
	}
	if attempt.Pin.Format != RecordedRestricted || attempt.Pin.Digest == [32]byte{} ||
		attempt.Generation == 0 || attempt.Permit == [32]byte{} || attempt.RequestSHA256 == [32]byte{} ||
		attempt.Permission.BootID != s.boot.BootID || attempt.Permission.Sequence == 0 ||
		attempt.Permission.Run != item.Batch.Run ||
		item.Batch.Kind != "managed" || item.Batch.Quantity > dispatchMaxPositions ||
		item.OrderID != "" || item.Index < 0 || item.Index >= dispatchMaxPositions ||
		!item.Batch.usable() ||
		item.Batch.Run.WorkDeadline <= 0 || item.Batch.Run.WorkDeadline > classificationMaxTime ||
		attempt.Permission.ValidUntil > item.Batch.Run.WorkDeadline {
		return ErrDenied
	}
	if binding.Check(item) != nil {
		return ErrDenied
	}
	grant, err := binding.RetainGrant(item, attempt.Permission, attempt.ExpiresAt, attempt.ExpiresAt)
	if err != nil {
		return ErrDenied
	}
	bootRemaining, ok := binding.dispatchBudget(attempt.ExpiresAt)
	if !ok {
		return ErrDenied
	}
	now, ok := s.observe()
	limit, valid := now.limit(attempt.ExpiresAt)
	if !ok || !valid || attempt.ExpiresAt > now.wall.Unix()+30 ||
		now.wall.Unix() < s.issuer.ValidFrom ||
		attempt.ExpiresAt > s.boot.ValidUntil ||
		attempt.ExpiresAt > s.issuer.ValidUntil ||
		attempt.ExpiresAt > attempt.Permission.ValidUntil ||
		attempt.ExpiresAt > item.Batch.Run.WorkDeadline {
		return ErrDenied
	}
	timeout := min(limit-now.elapsed, bootRemaining)
	base, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	bounded := sendcheck.With(base, func() error {
		if sendcheck.Check(base) != nil || base.Err() != nil ||
			grant(binding, item) != nil || binding.Check(item) != nil ||
			binding.samePermission(attempt.Permission) != nil {
			return ErrDenied
		}
		return nil
	})
	nonce := s.nonce()
	permitDigest := sha256.Sum256(attempt.Permit[:])
	if !id.MatchString(nonce) || permitDigest == [32]byte{} {
		return ErrDenied
	}
	query := dispatchQuery{
		OwnerHash:       item.Batch.Run.OwnerHash,
		BatchID:         item.Batch.BatchID,
		BootID:          s.boot.BootID,
		ClaimGeneration: attempt.Generation,
		ExpiresAt:       attempt.ExpiresAt,
		Index:           item.Index,
		Nonce:           nonce,
		PermitSHA256:    hex.EncodeToString(permitDigest[:]),
		RecordDigest:    hex.EncodeToString(attempt.Pin.Digest[:]),
		RequestSHA256:   hex.EncodeToString(attempt.RequestSHA256[:]),
		RunGeneration:   item.Batch.Run.Generation,
		Sequence:        attempt.Permission.Sequence,
		Version:         1,
	}
	body, err := json.Marshal(query)
	if err != nil || len(body) > dispatchMaxBytes {
		return ErrDenied
	}
	auth, err := spendlease.SignAuthorize(&s.signer, dispatchMethod, dispatchPath, body)
	if err != nil || bounded.Err() != nil || sendcheck.Check(bounded) != nil {
		return ErrDenied
	}
	request := ClassificationRequest{dispatchMethod, dispatchPath, auth.HeaderValue(), string(body)}
	reply, err := s.exchange(bounded, request)
	if err != nil || !s.verified(body, reply) {
		return ErrDenied
	}
	// The final check can wait on a concurrent permission update. Sample
	// the dispatcher clock only after that wait has completed.
	if bounded.Err() != nil || sendcheck.Check(bounded) != nil {
		return ErrDenied
	}
	end, ok := s.observe()
	if !ok || end.elapsed >= limit || end.wall.Unix() >= attempt.ExpiresAt || bounded.Err() != nil {
		return ErrDenied
	}
	return nil
}

// Reconstruct the only acceptable compact JWS signing input from local
// bindings. No header, signer or claim is selected by the response.
func (s *dispatcherState) verified(body []byte, reply ClassificationReply) bool {
	if reply.Status != 200 || reply.Body != dispatchReplyBody || len(reply.Proofs) != 1 || len(reply.Proofs[0]) > 1024 {
		return false
	}
	return verifyBatchReply(s.boot, s.issuer, dispatchPath, body, reply)
}

// Field order matches the server's sorted compact ASCII JSON encoding.
type dispatchQuery struct {
	OwnerHash       string `json:"api_key_lookup_hash"`
	BatchID         string `json:"batch_id"`
	BootID          string `json:"boot_id"`
	ClaimGeneration uint64 `json:"claim_generation"`
	ExpiresAt       int64  `json:"expires_at"`
	Index           int    `json:"index"`
	Nonce           string `json:"nonce"`
	PermitSHA256    string `json:"permit_sha256"`
	RecordDigest    string `json:"record_digest"`
	RequestSHA256   string `json:"request_sha256"`
	RunGeneration   uint64 `json:"run_generation"`
	Sequence        uint64 `json:"sequence"`
	Version         int    `json:"v"`
}
