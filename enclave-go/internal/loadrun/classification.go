package loadrun

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

const (
	classificationMethod   = "POST"
	classificationPath     = "/internal/gateway/batch-classification"
	classificationMaxTime  = 253402300799
	classificationMaxBytes = 1536
	// ClassificationPurpose is exclusive to response proofs for this operation.
	ClassificationPurpose = "tr-batch-classification-reply-v1"
	// ClassificationProofHeader must occur exactly once on a successful response.
	ClassificationProofHeader = "X-TR-Batch-Classification-Proof"
)

// ClassificationBoot is the verified one-to-one custody mapping for this
// boot. ValidUntil is an exclusive UTC second.
type ClassificationBoot struct {
	BootID, ReceiptKID string
	ValidUntil         int64
}

// ClassificationIssuer must come from a trusted, independently validated
// deployment pin for a dedicated Ed25519 signer. Never learn it from a reply.
// KID is base64url without padding of SHA-256 of the raw public bytes.
type ClassificationIssuer struct {
	Public                [ed25519.PublicKeySize]byte
	KID, Purpose          string
	ValidFrom, ValidUntil int64
}

// ClassificationRequest carries exact bytes. Send BootAuth in a single
// spendlease.BootAuthHeader alongside independent service authentication.
type ClassificationRequest struct {
	Method, Path, BootAuth, Body string
}

// ClassificationReply carries the exact body and all ClassificationProofHeader
// values. Transfer ownership of Proofs to the classifier on return.
type ClassificationReply struct {
	Status int
	Body   string
	Proofs []string
}

// ClassificationExchange must use the authenticated control-plane origin,
// honor cancellation, forbid redirects and retries and limit reads to 1536
// body and 1024 proof bytes. Do not log these messages.
type ClassificationExchange func(context.Context, ClassificationRequest) (ClassificationReply, error)

// Classification is an identity snapshot only. Admission and continuing
// dispatch authority require separate checks. Its zero value is neither class.
type Classification struct {
	kind, nonce string
	identity    Run
}

func (c Classification) Ordinary() bool { return c.kind == "ordinary" }

func (c Classification) Restricted() (Run, bool) {
	if c.kind != "restricted" {
		return Run{}, false
	}
	return c.identity, true
}

func (c Classification) WorkspaceID() string { return c.identity.WorkspaceID }

// Classifier and its copies share one clock floor. Retain one per boot.
type Classifier struct{ state *classifierState }

type classifierState struct {
	boot     ClassificationBoot
	issuer   ClassificationIssuer
	signer   receipt.Signer
	exchange ClassificationExchange
	nonce    func() string
	now      func() sample
	mu       sync.Mutex
	last     sample
}

func NewClassifier(boot ClassificationBoot, signer *receipt.Signer, issuer ClassificationIssuer, exchange ClassificationExchange) (Classifier, error) {
	digest := sha256.Sum256(issuer.Public[:])
	if signer == nil || exchange == nil || !id.MatchString(boot.BootID) ||
		len(signer.JWK().X) != 43 || signer.Kid() != boot.ReceiptKID ||
		boot.ValidUntil <= 0 || boot.ValidUntil > classificationMaxTime ||
		issuer.ValidFrom <= 0 || issuer.ValidUntil <= issuer.ValidFrom || issuer.ValidUntil > classificationMaxTime ||
		issuer.Public == [32]byte{} || issuer.Public == [32]byte{1} ||
		issuer.Purpose != ClassificationPurpose || issuer.KID == boot.ReceiptKID ||
		issuer.KID != base64.RawURLEncoding.EncodeToString(digest[:]) {
		return Classifier{}, ErrDenied
	}
	origin := time.Now()
	return Classifier{&classifierState{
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

// Create requests one fresh identity decision. Any error is terminal.
// expiresAt is an exclusive UTC second at most 30 seconds ahead.
func (c Classifier) Create(ctx context.Context, ownerHash string, expiresAt int64) (Classification, error) {
	return c.classify(ctx, ownerHash, expiresAt, nil)
}

// Resume requires the original authenticated classification and the resolved
// owner of that job. A replacement boot must make its own fresh query.
func (c Classifier) Resume(ctx context.Context, ownerHash string, expiresAt int64, previous Classification) (Classification, error) {
	return c.classify(ctx, ownerHash, expiresAt, &previous)
}

// Follow forward wall corrections immediately. Retain monotonic progress
// through clock adjustments and refuse a reversed monotonic observation.
func (s *classifierState) observe() (sample, bool) {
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

func (c Classifier) classify(ctx context.Context, ownerHash string, expiresAt int64, previous *Classification) (Classification, error) {
	s := c.state
	if s == nil || ctx == nil || ctx.Err() != nil || !owner.MatchString(ownerHash) {
		return Classification{}, ErrDenied
	}
	now, ok := s.observe()
	limit, valid := now.limit(expiresAt)
	if !ok || !valid || expiresAt > now.wall.Unix()+30 || now.wall.Unix() < s.issuer.ValidFrom ||
		expiresAt > s.boot.ValidUntil || expiresAt > s.issuer.ValidUntil {
		return Classification{}, ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, limit-now.elapsed)
	defer cancel()
	query := classificationQuery{ownerHash, s.boot.BootID, expiresAt, s.nonce(), "create", 1}
	if previous != nil {
		if previous.identity.OwnerHash != ownerHash || previous.nonce == query.Nonce {
			return Classification{}, ErrDenied
		}
		query.Operation = "resume"
	}
	body, err := json.Marshal(query)
	if err != nil {
		return Classification{}, ErrDenied
	}
	auth, err := spendlease.SignAuthorize(&s.signer, classificationMethod, classificationPath, body)
	if err != nil || bounded.Err() != nil {
		return Classification{}, ErrDenied
	}
	request := ClassificationRequest{classificationMethod, classificationPath, auth.HeaderValue(), string(body)}
	reply, err := s.exchange(bounded, request)
	if err != nil || !s.verified(body, reply) {
		return Classification{}, ErrDenied
	}
	result, valid := query.decode(reply.Body)
	if !valid || (previous != nil && (previous.kind != result.kind || previous.identity != result.identity)) {
		return Classification{}, ErrDenied
	}
	end, ok := s.observe()
	if !ok || end.elapsed >= limit || end.wall.Unix() >= expiresAt || bounded.Err() != nil {
		return Classification{}, ErrDenied
	}
	return result, nil
}

// Reconstruct the only acceptable compact JWS signing input from local
// bindings. No header, signer or claim is selected by the response.
func (s *classifierState) verified(body []byte, reply ClassificationReply) bool {
	if reply.Status != 200 || len(reply.Body) == 0 || len(reply.Body) > classificationMaxBytes || len(reply.Proofs) != 1 || len(reply.Proofs[0]) > 1024 {
		return false
	}
	return verifyBatchReply(s.boot, s.issuer, classificationPath, body, reply)
}

// Called only after the operation has checked its dedicated issuer, exact
// status, response shape and single bounded proof.
func verifyBatchReply(boot ClassificationBoot, issuer ClassificationIssuer, path string, body []byte, reply ClassificationReply) bool {
	request := spendlease.AuthorizeDigest("POST", path, body)
	response := sha256.Sum256([]byte(reply.Body))
	header, err := json.Marshal(map[string]string{"alg": "EdDSA", "kid": issuer.KID, "typ": issuer.Purpose + "+jws"})
	if err != nil {
		return false
	}
	claims, err := json.Marshal(map[string]string{
		"boot_kid":        boot.ReceiptKID,
		"request_sha256":  hex.EncodeToString(request[:]),
		"response_sha256": hex.EncodeToString(response[:]),
	})
	if err != nil {
		return false
	}
	raw := base64.RawURLEncoding
	input := raw.EncodeToString(header) + "." + raw.EncodeToString(claims)
	encoded, ok := strings.CutPrefix(reply.Proofs[0], input+".")
	if !ok || len(encoded) != raw.EncodedLen(ed25519.SignatureSize) {
		return false
	}
	sig, err := raw.Strict().DecodeString(encoded)
	return err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(issuer.Public[:], []byte(input), sig)
}

type classificationQuery struct {
	OwnerHash string `json:"api_key_lookup_hash"`
	BootID    string `json:"boot_id"`
	ExpiresAt int64  `json:"expires_at"`
	Nonce     string `json:"nonce"`
	Operation string `json:"operation"`
	Version   int    `json:"v"`
}

// Field order matches the server's sorted ASCII encoding. Reject duplicate,
// unknown, mis-cased, absent and noncanonical values by exact re-encoding.
func (q classificationQuery) decode(body string) (Classification, bool) {
	var wire struct {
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
	if json.Unmarshal([]byte(body), &wire) != nil {
		return Classification{}, false
	}
	echo := classificationQuery{wire.OwnerHash, wire.BootID, wire.ExpiresAt, wire.Nonce, wire.Operation, wire.Version}
	canonical, err := json.Marshal(wire)
	if err != nil || string(canonical) != body || echo != q || !workspace.MatchString(wire.Workspace) {
		return Classification{}, false
	}
	run := Run{wire.Workspace, wire.OwnerHash, wire.Run, wire.Generation, wire.Deadline}
	switch wire.Kind {
	case "ordinary":
		if run.Name != "" || run.Generation != 0 || run.WorkDeadline != 0 {
			return Classification{}, false
		}
	case "restricted":
		if !run.valid() || run.WorkDeadline < q.ExpiresAt || run.WorkDeadline > classificationMaxTime {
			return Classification{}, false
		}
	default:
		return Classification{}, false
	}
	return Classification{wire.Kind, wire.Nonce, run}, true
}
