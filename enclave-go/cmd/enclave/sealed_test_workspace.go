package main

import (
	"crypto/sha256"
	"encoding/hex"
)

// sealedTestWorkspaceHash names the one workspace whose sealed creates are
// taken while sealedCreateMode is "test" (first launch design, "Where the
// test binding lives"). It is the hash of the workspace's id, which is a
// random UUID, so that this file does not say which workspace it is.
const sealedTestWorkspaceHash = "dda58961383728c6f22c37b259a2407def3791ca6f507191221f1a868224d297"

// isSealedTestWorkspace reports whether id, from the control plane's answer
// to a key validation, is the sealed test workspace's.
func isSealedTestWorkspace(id string) bool {
	return hashSealedTestWorkspace(id) == sealedTestWorkspaceHash
}

func hashSealedTestWorkspace(id string) string {
	sum := sha256.Sum256([]byte("trustedrouter sealed batches test workspace v1\x00" + id))
	return hex.EncodeToString(sum[:])
}
