//go:build cloud_gcp

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/gcsdrop"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/manager"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/trustfetch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
)

// sealedCustodyStartHooks holds optional test-only seams for
// startSealedCustodyWithMode. Production callers pass nil.
type sealedCustodyStartHooks struct {
	newTokenSource func(provider string) (gcsdrop.TokenSource, error)
	newDropStore   func(bucket string, tokens gcsdrop.TokenSource) (manager.Store, error)
	runManager     func(m *manager.Manager, ctx context.Context)
	runDrain       func(context.Context, func(bool))
}

// startSealedCustody constructs and starts the key custody manager on GCP when
// the compiled switch sealedCustodyMode is "dark". Under any other value it
// returns nil immediately without constructing anything or starting any
// goroutine. Any construction failure or panic is logged as custody.error and
// returns nil so the gateway serves without delay.
func startSealedCustody(ctx context.Context, logf func(string, ...any)) *manager.Manager {
	return startSealedCustodyWithMode(ctx, sealedCustodyMode, logf, nil)
}

func startSealedCustodyWithMode(
	ctx context.Context,
	mode string,
	logf func(string, ...any),
	hooks *sealedCustodyStartHooks,
) (mgr *manager.Manager) {
	if mode != "dark" {
		return nil
	}
	sealedCustodyStartError = ""
	if logf == nil {
		logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}
	defer func() {
		if recover() != nil {
			sealedCustodyStartError = "start_panic"
			logf("custody.error op=start_panic")
			mgr = nil
		}
	}()
	config, ok := productionBatchConfig()
	if !ok || config.Bucket == "" || config.WIFProvider == "" {
		sealedCustodyStartError = "config"
		logf("custody.error op=config")
		return nil
	}
	var identity gcsdrop.TokenSource
	var err error
	if hooks != nil && hooks.newTokenSource != nil {
		identity, err = hooks.newTokenSource(config.WIFProvider)
	} else {
		identity, err = byokcache.NewCustodyTokenSource(config.WIFProvider, byokcache.NewVsockKMSClient())
	}
	if err != nil {
		sealedCustodyStartError = "token_source"
		logf("custody.error op=token_source")
		return nil
	}
	var store manager.Store
	if hooks != nil && hooks.newDropStore != nil {
		store, err = hooks.newDropStore(config.Bucket, identity)
	} else {
		store, err = gcsdrop.New(config.Bucket, identity, nil)
	}
	if err != nil {
		sealedCustodyStartError = "drop_store"
		logf("custody.error op=drop_store")
		return nil
	}
	verifier := &cstoken.Verifier{
		Keys:   cstoken.NewGoogleKeys(&http.Client{Timeout: 10 * time.Second}),
		Policy: cstoken.ProductionPolicy(),
		Now:    time.Now,
	}
	fetcher := trustfetch.New()
	mgr, err = manager.New(manager.Options{
		Store:      store,
		Mint:       attestation.MintBoundToken,
		SelfClaims: cstoken.SelfClaims,
		Tokens:     csTokenVerifierAdapter{verifier: verifier},
		Lists:      custodyListVerifierFunc(llm.VerifyCustodyListWithSidecar),
		FetchLists: adaptCustodyListFetcher(fetcher),
		Now:        time.Now,
		Rand:       rand.Reader,
		Logf:       logf,
	})
	if err != nil {
		sealedCustodyStartError = "new_manager"
		logf("custody.error op=new_manager")
		return nil
	}
	// The identity of this process: fixed before any batch work, and kept
	// across retries of the manager's startup and refreshes of its token.
	// When this draw fails, Run makes the identity at its first start
	// attempt, and the boot reports no shadow facts.
	if _, pinned := mgr.PinIdentity(); !pinned {
		logf("custody.error op=pin_identity")
	}
	// Enable accounting before any manager mint. Startup finishes before the
	// listener is created and its result is stored for the sealing-key route.
	attestation.EnableCustodyMints()
	if hooks != nil && hooks.runManager != nil {
		hooks.runManager(mgr, ctx)
	} else {
		go mgr.Run(ctx)
	}
	// main has made the batch service by now, if this gateway has one.
	drain := applySealingDrain(mgr, batchGateway)
	if hooks != nil {
		if hooks.runDrain != nil {
			hooks.runDrain(ctx, drain)
		}
	} else {
		startSealingDrain(ctx, drain)
	}
	return mgr
}

// csTokenVerifierAdapter adapts cstoken.Verifier to custody.TokenVerifier.
type csTokenVerifierAdapter struct {
	verifier *cstoken.Verifier
}

func (a csTokenVerifierAdapter) VerifyToken(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error) {
	claims, err := a.verifier.Verify(ctx, token, audience)
	if err != nil {
		return custody.PeerEvidence{}, err
	}
	return custody.PeerEvidence{
		ImageDigest: claims.ImageDigest,
		Nonce:       claims.Nonce,
		IssuedAt:    claims.IssuedAt,
		ExpiresAt:   claims.ExpiresAt,
		Zone:        claims.Zone,
		InstanceID:  claims.InstanceID,
	}, nil
}

// custodyListVerifierFunc adapts llm.VerifyCustodyListWithSidecar to
// custody.ListVerifier.
type custodyListVerifierFunc func(ctx context.Context, document, bundle []byte) (time.Time, error)

func (f custodyListVerifierFunc) VerifyCustodyList(ctx context.Context, document, bundle []byte) (time.Time, error) {
	return f(ctx, document, bundle)
}

type custodyListFetcher interface {
	FetchAll(ctx context.Context) ([]trustfetch.Result, []error, error)
}

func adaptCustodyListFetcher(fetcher custodyListFetcher) func(context.Context) ([]manager.ListPair, error) {
	return func(ctx context.Context) ([]manager.ListPair, error) {
		results, _, err := fetcher.FetchAll(ctx)
		if len(results) == 0 {
			if err != nil {
				return nil, err
			}
			return nil, errors.New("custody: no list pair returned")
		}
		pairs := make([]manager.ListPair, len(results))
		for i, r := range results {
			pairs[i] = manager.ListPair{
				Document: r.Document,
				Bundle:   r.Bundle,
			}
		}
		return pairs, nil
	}
}
