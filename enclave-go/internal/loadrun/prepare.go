//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

const (
	prepareOperation = "prepare"
	confirmOperation = "confirm"
)

type prepareQuery struct {
	OwnerHash     string `json:"api_key_lookup_hash"`
	BatchID       string `json:"batch_id"`
	BootID        string `json:"boot_id"`
	ExpiresAt     int64  `json:"expires_at"`
	Nonce         string `json:"nonce"`
	Operation     string `json:"operation"`
	RecordDigest  string `json:"record_digest"`
	RunGeneration uint64 `json:"run_generation"`
	Sequence      uint64 `json:"sequence"`
	Version       int    `json:"v"`
}

func frameBootID(frame []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(frame, []byte(recordStart))
	if !ok || len(rest) < 2 {
		return "", false
	}
	n := int(binary.BigEndian.Uint16(rest))
	if !fitsRecord(n, len(rest)-2-n) {
		return "", false
	}
	var h recordHeader
	if json.Unmarshal(rest[2:2+n], &h) != nil || !id.MatchString(h.Boot) {
		return "", false
	}
	return h.Boot, true
}

func (c Classifier) prepareManaged(ctx context.Context, operation string, j JobIdentity, permit Permission, pin JobPin, frame []byte, expiresAt int64) error {
	s := c.state
	if s == nil || (operation != prepareOperation && operation != confirmOperation) || !recoveryContextOK(ctx) {
		return ErrDenied
	}
	if !j.valid() || len(frame) == 0 || len(frame) > inputLimit {
		return ErrRecord
	}
	run := permit.Run
	b := Batch{Run: run, BatchID: j.BatchID, Kind: j.Kind, Quantity: j.Quantity, Shape: j.Shape}
	if permit.BootID != s.boot.BootID || permit.Sequence == 0 || permit.ValidUntil > run.WorkDeadline ||
		permit.ValidUntil > s.boot.ValidUntil ||
		j.Kind != "managed" || j.Quantity < 1 || j.Quantity > recoveryMaxQuantity ||
		!run.valid() || run.OwnerHash != j.OwnerHash ||
		j.Endpoint != "/v1/chat/completions" || j.Model != b.model() || !b.valid() || !b.usable() {
		return ErrDenied
	}
	now, ok := s.observe()
	limit, valid := now.limit(expiresAt)
	permitLimit, permitValid := now.limit(permit.ValidUntil)
	workLimit, workValid := now.limit(run.WorkDeadline)
	if !ok || !valid || !permitValid || !workValid ||
		expiresAt > now.wall.Unix()+30 || expiresAt > permit.ValidUntil || expiresAt > run.WorkDeadline ||
		now.wall.Unix() < s.issuer.ValidFrom || expiresAt > s.boot.ValidUntil || expiresAt > s.issuer.ValidUntil {
		return ErrDenied
	}
	if pin.Format != RecordedRestricted || pin.Digest == ([32]byte{}) {
		return ErrRecord
	}
	bounded, cancel := context.WithTimeout(ctx, limit-now.elapsed)
	defer cancel()
	initialFrame := sha256.Sum256(frame)
	if pin.Digest != initialFrame {
		return ErrRecord
	}
	prior, _, ok := pin.previous(j, frame)
	if !ok {
		return ErrRecord
	}
	priorRun, ok := prior.Restricted()
	if !ok || priorRun != run {
		return ErrDenied
	}
	frameBoot, ok := frameBootID(frame)
	if !ok {
		return ErrRecord
	}
	if frameBoot != s.boot.BootID {
		return ErrDenied
	}
	if sha256.Sum256(frame) != initialFrame {
		return ErrRecord
	}
	nonce := s.nonce()
	if !id.MatchString(nonce) {
		return ErrDenied
	}
	query := prepareQuery{
		OwnerHash:     j.OwnerHash,
		BatchID:       j.BatchID,
		BootID:        s.boot.BootID,
		ExpiresAt:     expiresAt,
		Nonce:         nonce,
		Operation:     operation,
		RecordDigest:  hex.EncodeToString(initialFrame[:]),
		RunGeneration: run.Generation,
		Sequence:      permit.Sequence,
		Version:       1,
	}
	body, err := json.Marshal(query)
	if err != nil {
		return ErrDenied
	}
	auth, err := spendlease.SignAuthorize(&s.signer, classificationMethod, classificationPath, body)
	if err != nil || !recoveryContextOK(bounded) || sha256.Sum256(frame) != initialFrame {
		return ErrDenied
	}
	fresh := func(t sample) bool {
		return t.elapsed < limit && t.elapsed < permitLimit && t.elapsed < workLimit &&
			t.wall.Unix() < expiresAt && t.wall.Unix() < permit.ValidUntil &&
			t.wall.Unix() < run.WorkDeadline &&
			t.wall.Unix() < s.boot.ValidUntil && t.wall.Unix() < s.issuer.ValidUntil
	}
	pre, ok := s.observe()
	if !ok || !fresh(pre) || bounded.Err() != nil {
		return ErrDenied
	}
	request := ClassificationRequest{classificationMethod, classificationPath, auth.HeaderValue(), string(body)}
	reply, err := s.exchange(bounded, request)
	if !recoveryContextOK(bounded) || err != nil || !s.verified(body, reply) {
		return ErrDenied
	}
	digest, ok := decodeRecoveryReply(reply.Body)
	if !ok || digest != initialFrame {
		return ErrDenied
	}
	observed, ok := s.observe()
	if !ok || !fresh(observed) || !recoveryContextOK(bounded) {
		return ErrDenied
	}
	// Recheck the bytes after the final permission callback, then account
	// for both the wait and the digest calculation.
	if sha256.Sum256(frame) != initialFrame {
		return ErrDenied
	}
	end, ok := s.observe()
	if !ok || !fresh(end) || bounded.Err() != nil {
		return ErrDenied
	}
	return nil
}
