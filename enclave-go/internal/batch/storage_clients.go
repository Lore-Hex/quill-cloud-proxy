package batch

import (
	"context"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

var errSealedNativeForbidden = errors.New("batch: provider-native path is unavailable for sealed batches")

func storageCheckNotSealed(ctx context.Context) error {
	if op := storageFrom(ctx); op != nil && op.job != nil && op.job.sealed {
		return errSealedNativeForbidden
	}
	return nil
}

// These wrappers check immediately before calling a collaborator. The concrete
// HTTP adapters check again for every send inside a multi-request operation.

type storageOrders struct{ AuctionOrderClient }

func (g storageOrders) AuctionOrderRegister(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionOrderClient.AuctionOrderRegister(ctx, req)
}
func (g storageOrders) AuctionOrderStatus(ctx context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionOrderClient.AuctionOrderStatus(ctx, req)
}
func (g storageOrders) AuctionOrderCancel(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionOrderClient.AuctionOrderCancel(ctx, req)
}

type storageGrants struct{ AuctionGrantClient }

func (g storageGrants) AuctionOrdersReady(ctx context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionGrantClient.AuctionOrdersReady(ctx, req)
}
func (g storageGrants) AuctionGrantsClaim(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionGrantClient.AuctionGrantsClaim(ctx, req)
}
func (g storageGrants) AuctionGrantRenew(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionGrantClient.AuctionGrantRenew(ctx, req)
}
func (g storageGrants) AuctionGrantSettle(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionGrantClient.AuctionGrantSettle(ctx, req)
}
func (g storageGrants) AuctionGrantOverload(ctx context.Context, req trustedrouter.AuctionGrantOverloadRequest) (*trustedrouter.AuctionGrantOverloadResult, error) {
	if err := storageCheck(ctx); err != nil {
		return nil, err
	}
	return g.AuctionGrantClient.AuctionGrantOverload(ctx, req)
}

type storageNativeAuthorizer struct{ NativeAuthorizer }

func (g storageNativeAuthorizer) Authorize(ctx context.Context, owner, endpoint string, body []byte, key string) (NativeAuthorization, error) {
	if err := storageCheckNotSealed(ctx); err != nil {
		return NativeAuthorization{}, err
	}
	if err := storageCheck(ctx); err != nil {
		return NativeAuthorization{}, err
	}
	return g.NativeAuthorizer.Authorize(ctx, owner, endpoint, body, key)
}
func (g storageNativeAuthorizer) Settle(ctx context.Context, auth NativeAuthorization, usage NativeUsage) (Usage, error) {
	if err := storageCheckNotSealed(ctx); err != nil {
		return Usage{}, err
	}
	if err := storageCheck(ctx); err != nil {
		return Usage{}, err
	}
	return g.NativeAuthorizer.Settle(ctx, auth, usage)
}
func (g storageNativeAuthorizer) Refund(ctx context.Context, auth NativeAuthorization, status int, reason string, elapsed time.Duration) (NativeRefund, error) {
	if err := storageCheckNotSealed(ctx); err != nil {
		return NativeRefund{}, err
	}
	if err := storageCheck(ctx); err != nil {
		return NativeRefund{}, err
	}
	return g.NativeAuthorizer.Refund(ctx, auth, status, reason, elapsed)
}

type storageNativeProvider struct{ NativeProvider }

func (g storageNativeProvider) Submit(ctx context.Context, token, endpoint, model string, requests []NativeProviderRequest, private bool) (NativeProviderJob, error) {
	if err := storageCheckNotSealed(ctx); err != nil {
		return NativeProviderJob{}, err
	}
	if err := storageCheck(ctx); err != nil {
		return NativeProviderJob{}, err
	}
	return g.NativeProvider.Submit(ctx, token, endpoint, model, requests, private)
}
func (g storageNativeProvider) Recover(ctx context.Context, token string) (NativeProviderJob, error) {
	if err := storageCheck(ctx); err != nil {
		return NativeProviderJob{}, err
	}
	return g.NativeProvider.Recover(ctx, token)
}
func (g storageNativeProvider) Poll(ctx context.Context, job NativeProviderJob) (NativeProviderPoll, error) {
	if err := storageCheck(ctx); err != nil {
		return NativeProviderPoll{}, err
	}
	return g.NativeProvider.Poll(ctx, job)
}
func (g storageNativeProvider) Results(ctx context.Context, job NativeProviderJob, consume func(NativeProviderResult) error) error {
	if err := storageCheck(ctx); err != nil {
		return err
	}
	return g.NativeProvider.Results(ctx, job, consume)
}
func (g storageNativeProvider) Cancel(ctx context.Context, job NativeProviderJob) error {
	if err := storageCheck(ctx); err != nil {
		return err
	}
	return g.NativeProvider.Cancel(ctx, job)
}
func (g storageNativeProvider) Cleanup(ctx context.Context, job NativeProviderJob) error {
	if err := storageCheck(ctx); err != nil {
		return err
	}
	return g.NativeProvider.Cleanup(ctx, job)
}

type storageExecutor struct{ Executor }

func (g storageExecutor) Execute(ctx context.Context, owner, endpoint string, body []byte, key string) (int, string, []byte, error) {
	if err := storageCheck(ctx); err != nil {
		return 0, "", nil, err
	}
	// The handoff judges permission, clearance and the start margin
	// together, after the caller's check and any wait for the operation.
	if op := storageFrom(ctx); op != nil && op.job != nil && op.job.sealed {
		if err := op.checkItemStart(); err != nil {
			return 0, "", nil, err
		}
	}
	return g.Executor.Execute(ctx, owner, endpoint, body, key)
}
