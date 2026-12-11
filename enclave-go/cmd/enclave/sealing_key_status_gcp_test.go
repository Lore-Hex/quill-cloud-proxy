//go:build cloud_gcp

package main

import (
	"bytes"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
)

func TestSealingKeyStartupStatus(t *testing.T) {
	oldManager, oldError := sealedCustodyManager, sealedCustodyStartError
	t.Cleanup(func() { sealedCustodyManager, sealedCustodyStartError = oldManager, oldError })
	for _, step := range []string{"token_source", "drop_store", "new_manager", "start_panic", "starting"} {
		t.Run(step, func(t *testing.T) {
			hooks := &sealedCustodyStartHooks{
				newTokenSource: func(string) (gcsdrop.TokenSource, error) {
					if step == "token_source" {
						return nil, errors.New("secret token error")
					}
					if step == "start_panic" {
						panic("secret panic")
					}
					return nil, nil
				},
				newDropStore: func(string, gcsdrop.TokenSource) (manager.Store, error) {
					if step == "drop_store" {
						return nil, errors.New("secret store error")
					}
					if step == "new_manager" {
						return nil, nil
					}
					return &inMemDropStore{}, nil
				},
				runManager: func(*manager.Manager, context.Context) {},
			}
			sealedCustodyManager = startSealedCustodyWithMode(context.Background(), "dark", func(string, ...any) {}, hooks)
			var buf bytes.Buffer
			serveSealingKey(&buf)
			resp, _ := readRawHTTPResponse(t, buf.Bytes())
			wantState, wantError := "no_manager", step
			if step == "starting" {
				wantState, wantError = "starting", ""
			}
			if resp.Header.Get(sealingKeyStateHeader) != wantState || resp.Header.Get(sealingKeyErrorHeader) != wantError {
				t.Fatalf("unexpected headers: %v", resp.Header)
			}
		})
	}
}

// All startup writes are compiled names inside the constructor, which main
// calls before creating the listener. In particular, the compiled config
// failure cannot be induced through the constructor hooks.
func TestSealingKeyStartupErrorSource(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "sealed_custody_gcp.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range sealingKeyConstructorHistoryErrors(file) {
		t.Error(problem)
	}
	requireAuctionGrantReferences(t, []auctionGrantReference{
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody.go", function: "package level"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody.go", function: "serveSealingKey"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody_gcp.go", function: "startSealedCustodyWithMode"},
		{name: "sealedCustodyStartError", file: "cmd/enclave/sealed_custody_proof.go", function: "maybeServeSealingProof"},
	}, "sealedCustodyStartError")
}
