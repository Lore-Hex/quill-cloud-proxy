//go:build cloud_gcp

package main

import (
	"errors"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

func buildSealingProof(mgr *manager.Manager, nonce [32]byte) ([]byte, string) {
	body, err := mgr.PossessionAnswer(nonce)
	if err == nil {
		return body, ""
	}
	if errors.Is(err, manager.ErrPossessionStarting) {
		return nil, "starting"
	}
	if errors.Is(err, manager.ErrPossessionToken) {
		return nil, "no_peer_token"
	}
	return nil, "proof_unavailable"
}
