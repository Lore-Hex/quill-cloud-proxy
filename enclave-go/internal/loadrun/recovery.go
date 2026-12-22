package loadrun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

const (
	recoveryOperation   = "recover"
	recoveryMaxQuantity = 60
)

type recoveryQuery struct {
	OwnerHash     string `json:"api_key_lookup_hash"`
	BatchID       string `json:"batch_id"`
	BootID        string `json:"boot_id"`
	ExpiresAt     int64  `json:"expires_at"`
	Nonce         string `json:"nonce"`
	Operation     string `json:"operation"`
	RunGeneration uint64 `json:"run_generation"`
	Version       int    `json:"v"`
}

func decodeRecoveryReply(body string) ([32]byte, bool) {
	var wire struct {
		RecordDigest string `json:"record_digest"`
		Version      int    `json:"v"`
	}
	if json.Unmarshal([]byte(body), &wire) != nil || wire.Version != 1 || !owner.MatchString(wire.RecordDigest) {
		return [32]byte{}, false
	}
	canonical, err := json.Marshal(wire)
	if err != nil || string(canonical) != body {
		return [32]byte{}, false
	}
	raw, err := hex.DecodeString(wire.RecordDigest)
	if err != nil || len(raw) != sha256.Size {
		return [32]byte{}, false
	}
	var digest [32]byte
	copy(digest[:], raw)
	if digest == ([32]byte{}) {
		return [32]byte{}, false
	}
	return digest, true
}

func recoveryContextOK(ctx context.Context) bool {
	return ctx != nil && ctx.Err() == nil && sendcheck.Present(ctx) && sendcheck.Check(ctx) == nil && ctx.Err() == nil
}

// ValidManagedSchedule checks the shape of an original restricted managed
// assignment, including the complete create size. It does not authenticate
// the assignment, decide whether the run is live or grant any authority.
func (j JobIdentity) ValidManagedSchedule(run Run) bool {
	b := Batch{Run: run, BatchID: j.BatchID, Kind: j.Kind, Quantity: j.Quantity, Shape: j.Shape}
	return j.valid() && j.Kind == "managed" && j.OrderID == "" &&
		j.Quantity <= recoveryMaxQuantity && j.Endpoint == "/v1/chat/completions" &&
		run.OwnerHash == j.OwnerHash && run.WorkDeadline > 0 && run.WorkDeadline <= classificationMaxTime &&
		j.Model == b.model() && b.usable()
}

// MatchesManagedRecord compares an independently authenticated pin and the
// exact original managed assignment against a decrypted frame. The caller
// keeps the frame immutable and clears it afterwards. Historical agreement
// grants no current permission and returns no classification or input.
func (p JobPin) MatchesManagedRecord(j JobIdentity, run Run, frame []byte) bool {
	if p.Format != RecordedRestricted || !j.ValidManagedSchedule(run) ||
		len(frame) == 0 || len(frame) > inputLimit || sha256.Sum256(frame) != p.Digest {
		return false
	}
	prior, _, ok := p.previous(j, frame)
	return ok && prior.identity == run
}

// RecoverJob performs an authenticated read of durable admission for one
// restricted managed job, derives its RecordedRestricted pin internally,
// and confirms the supplied run through ResumeJob within the same bounded
// context. Any error is terminal and returns no plaintext.
func (c Classifier) RecoverJob(ctx context.Context, j JobIdentity, run Run, frame []byte, expiresAt int64) (Classification, []byte, error) {
	result, input, _, err := c.RecoverPinnedJob(ctx, j, run, frame, expiresAt)
	return result, input, err
}

// RecoverPinnedJob performs the same authenticated recovery and run
// confirmation as RecoverJob, also returning the independently verified
// RecordedRestricted JobPin from durable admission. The returned input slice
// aliases the caller's frame. Keep it unchanged until the last use and
// clear it afterwards. Errors are terminal and return a zero Classification, nil
// input, and zero JobPin. Success verifies admission and run state only and
// does not grant dispatch permission.
func (c Classifier) RecoverPinnedJob(ctx context.Context, j JobIdentity, run Run, frame []byte, expiresAt int64) (Classification, []byte, JobPin, error) {
	s := c.state
	if s == nil || !recoveryContextOK(ctx) {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	if !j.valid() || len(frame) == 0 || len(frame) > inputLimit {
		return Classification{}, nil, JobPin{}, ErrRecord
	}
	b := Batch{Run: run, BatchID: j.BatchID, Kind: j.Kind, Quantity: j.Quantity, Shape: j.Shape}
	if j.Kind != "managed" || j.Quantity < 1 || j.Quantity > recoveryMaxQuantity ||
		!run.valid() || run.OwnerHash != j.OwnerHash ||
		j.Endpoint != "/v1/chat/completions" || j.Model != b.model() || !b.valid() || !b.usable() {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	now, ok := s.observe()
	limit, valid := now.limit(expiresAt)
	workLimit, workValid := now.limit(run.WorkDeadline)
	if !ok || !valid || !workValid || expiresAt > now.wall.Unix()+30 || expiresAt > run.WorkDeadline ||
		now.wall.Unix() < s.issuer.ValidFrom || expiresAt > s.boot.ValidUntil || expiresAt > s.issuer.ValidUntil {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	bounded, cancel := context.WithTimeout(ctx, limit-now.elapsed)
	defer cancel()
	initialFrame := sha256.Sum256(frame)
	nonce := s.nonce()
	if !id.MatchString(nonce) {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	query := recoveryQuery{
		OwnerHash:     j.OwnerHash,
		BatchID:       j.BatchID,
		BootID:        s.boot.BootID,
		ExpiresAt:     expiresAt,
		Nonce:         nonce,
		Operation:     recoveryOperation,
		RunGeneration: run.Generation,
		Version:       1,
	}
	body, err := json.Marshal(query)
	if err != nil {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	auth, err := spendlease.SignAuthorize(&s.signer, classificationMethod, classificationPath, body)
	if err != nil || !recoveryContextOK(bounded) {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	request := ClassificationRequest{classificationMethod, classificationPath, auth.HeaderValue(), string(body)}
	reply, err := s.exchange(bounded, request)
	if !recoveryContextOK(bounded) || err != nil || !s.verified(body, reply) {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	digest, ok := decodeRecoveryReply(reply.Body)
	if !ok {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	pin := JobPin{Format: RecordedRestricted, Digest: digest}
	if pin.Digest != initialFrame || sha256.Sum256(frame) != initialFrame {
		return Classification{}, nil, JobPin{}, ErrRecord
	}
	prior, _, ok := pin.previous(j, frame)
	if !ok {
		return Classification{}, nil, JobPin{}, ErrRecord
	}
	if prior.identity != run {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	if !recoveryContextOK(bounded) {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	mid, ok := s.observe()
	if !ok || mid.elapsed >= limit || mid.elapsed >= workLimit || mid.wall.Unix() >= expiresAt ||
		mid.wall.Unix() >= run.WorkDeadline || bounded.Err() != nil {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	result, input, err := c.ResumeJob(bounded, j, pin, frame, expiresAt)
	if !recoveryContextOK(bounded) {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	if err != nil {
		return Classification{}, nil, JobPin{}, err
	}
	gotRun, ok := result.Restricted()
	if !ok || gotRun != run {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	observed, ok := s.observe()
	if !ok || observed.elapsed >= limit || observed.wall.Unix() >= expiresAt || !recoveryContextOK(bounded) {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	// Input aliases frame. Recheck the bytes after the final permission
	// callback, then account for both the wait and the digest calculation.
	if sha256.Sum256(frame) != pin.Digest {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	end, ok := s.observe()
	if !ok || end.elapsed >= limit || end.elapsed >= workLimit || end.wall.Unix() >= expiresAt ||
		end.wall.Unix() >= run.WorkDeadline || bounded.Err() != nil {
		return Classification{}, nil, JobPin{}, ErrDenied
	}
	return result, input, pin, nil
}
