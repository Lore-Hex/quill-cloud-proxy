package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// C1: All ten steps and sub-cases of executeAuctionGrantedItem outcome
// classification, driven through the grant runner so each case checks:
// stored result or absence, delivered count, grants/overload call + status,
// and whether the grant went on to the next request.
func TestAuctionWorkerC1OutcomeClassification(t *testing.T) {
	t.Parallel()

	twoItemBody := func() []byte {
		return []byte(`{
			"endpoint": "/v1/chat/completions",
			"model": "professional",
			"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot"},
			"requests": [
				{"custom_id": "item-0", "body": {"messages": [{"role": "user", "content": "first"}]}},
				{"custom_id": "item-1", "body": {"messages": [{"role": "user", "content": "second"}]}}
			]
		}`)
	}

	okItem1 := func() (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return http.StatusOK, "req-1",
			[]byte(`{"id":"c1","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":10,"completion_tokens":5}}`),
			trustedrouter.AuctionGrantOutcome{
				Authorized:       true,
				Settled:          true,
				ProviderAttempts: 1,
				ProviderAnswered: true,
				Usage:            trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
			}, nil
	}

	t.Run("step0_lease_context_ended", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, twoItemBody())
		orderID := created.Pool.OrderID

		stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := decodeAuctionJob(stored.Data)
		if err != nil {
			t.Fatal(err)
		}
		lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
		if err != nil || !ok {
			t.Fatalf("claimAuctionJob: ok=%v err=%v", ok, err)
		}
		payload, err := h.service.openAuctionInput(t.Context(), aj)
		if err != nil {
			t.Fatal(err)
		}
		states, pending, err := h.service.loadAuctionItemStatesAndPending(t.Context(), aj)
		if err != nil {
			t.Fatal(err)
		}
		grant := trustedrouter.AuctionClaimedGrant{
			GrantID: "grant_c1_step0", OrderID: orderID, Quantity: 2,
			Model: "moonshotai/kimi-k3", Provider: "chutes",
		}
		if _, err := h.service.createAuctionGrantRecord(t.Context(), aj.ID, grant); err != nil {
			t.Fatal(err)
		}

		leaseCtx, cancelLease := context.WithCancel(t.Context())
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			cancelLease()
			// Even if the outcome looks like Settled or ProviderFailed, step 0 must win.
			return http.StatusOK, "req-0", []byte(`{"id":"c0"}`), trustedrouter.AuctionGrantOutcome{
				Authorized:       true,
				Settled:          true,
				ProviderAttempts: 1,
				ProviderAnswered: true,
				ProviderFailed:   true,
				Usage:            trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
			}, nil
		}

		runErr := h.service.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, &pending, grant, nil)
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("runAuctionGrant err = %v, want context.Canceled", runErr)
		}
		if hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 0) {
			t.Fatalf("item 0 checkpoint must not be written when lease context ended")
		}
		if delivered := countDeliveredForGrant(states, "grant_c1_step0"); delivered != 0 {
			t.Fatalf("delivered = %d, want 0", delivered)
		}
		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload calls = %d, want 0", len(h.grants.overloadReqs))
		}
		if len(h.grantExec.calls) != 1 {
			t.Fatalf("exec calls = %d, want 1 (must not advance to item 1)", len(h.grantExec.calls))
		}
	})

	type c1Case struct {
		name               string
		item0Fn            func(manual *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error)
		wantItem0Stored    bool
		wantItem0IsSuccess bool
		wantItem0Timeout   bool
		wantItem0NoText    string
		wantDelivered      int
		wantInputTokens    int64
		wantOutputTokens   int64
		wantOverloadCount  int
		wantOverloadStatus int
		wantItem1Ran       bool
	}

	cases := []c1Case{
		{
			name: "step1_settled",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusOK, "req-0",
					[]byte(`{"id":"c0","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":12,"completion_tokens":7}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:       true,
						Settled:          true,
						ProviderAttempts: 1,
						ProviderAnswered: true,
						Usage:            trustedrouter.Usage{InputTokens: 12, OutputTokens: 7},
					}, nil
			},
			wantItem0Stored:    true,
			wantItem0IsSuccess: true,
			wantDelivered:      2,
			wantInputTokens:    22,
			wantOutputTokens:   12,
			wantOverloadCount:  0,
			wantItem1Ran:       true,
		},
		{
			name: "step2a_attempts_zero_invalid_request_400_with_failed_false",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadRequest, "",
					[]byte(`{"error":{"message":"orchestration tool unsupported","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:       false,
						Failed:           false, // explicitly false: step 2 must hold whatever Failed says
						ProviderAttempts: 0,
					}, nil
			},
			wantItem0Stored:   true,
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			name: "step2a_attempts_zero_invalid_request_413_with_failed_false",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusRequestEntityTooLarge, "",
					[]byte(`{"error":{"message":"too large","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Failed:           false,
						ProviderAttempts: 0,
					}, nil
			},
			wantItem0Stored:   true,
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			name: "step2b_attempts_zero_other_answer_503",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusServiceUnavailable, "",
					[]byte(`{"error":{"message":"gateway busy"}}`),
					trustedrouter.AuctionGrantOutcome{
						Failed:           true,
						ProviderAttempts: 0,
					}, nil
			},
			wantItem0Stored:   false,
			wantDelivered:     0,
			wantOverloadCount: 0,
			wantItem1Ran:      false,
		},
		{
			name: "step2b_attempts_zero_400_with_exec_error",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadRequest, "",
					[]byte(`{"error":{"message":"broken pipe"}}`),
					trustedrouter.AuctionGrantOutcome{
						Failed:           false,
						ProviderAttempts: 0,
					}, errors.New("internal pipe closed")
			},
			wantItem0Stored:   false,
			wantDelivered:     0,
			wantOverloadCount: 0,
			wantItem1Ran:      false,
		},
		{
			name: "step3a_interrupted_item_deadline_answered",
			item0Fn: func(manual *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				manual.Expire()
				return http.StatusBadGateway, "",
					[]byte(`{"partial":"secret partial body"}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:          true,
						Failed:              false,
						ProviderAttempts:    1,
						ProviderAnswered:    true,
						ProviderInterrupted: true,
					}, nil
			},
			wantItem0Stored:   true,
			wantItem0Timeout:  true,
			wantItem0NoText:   "secret partial body",
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			name: "step3b_interrupted_item_deadline_unanswered_zero_reports_504",
			item0Fn: func(manual *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				manual.Expire()
				return http.StatusGatewayTimeout, "", nil,
					trustedrouter.AuctionGrantOutcome{
						Authorized:          true,
						ProviderAttempts:    1,
						ProviderRawStatus:   0,
						ProviderAnswered:    false,
						ProviderInterrupted: true,
					}, nil
			},
			wantItem0Stored:    false,
			wantDelivered:      0,
			wantOverloadCount:  1,
			wantOverloadStatus: 504,
			wantItem1Ran:       false,
		},
		{
			name: "step3b_interrupted_item_deadline_unanswered_raw_status_529",
			item0Fn: func(manual *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				manual.Expire()
				return http.StatusBadGateway, "", nil,
					trustedrouter.AuctionGrantOutcome{
						Authorized:          true,
						ProviderAttempts:    1,
						ProviderRawStatus:   529,
						ProviderAnswered:    false,
						ProviderInterrupted: true,
					}, nil
			},
			wantItem0Stored:    false,
			wantDelivered:      0,
			wantOverloadCount:  1,
			wantOverloadStatus: 529,
			wantItem1Ran:       false,
		},
		{
			name: "step3c_interrupted_without_item_deadline",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				// Item context deadline did NOT pass (still live).
				return http.StatusBadGateway, "", nil,
					trustedrouter.AuctionGrantOutcome{
						Authorized:          true,
						Failed:              true,
						ProviderAttempts:    1,
						ProviderAnswered:    true,
						ProviderInterrupted: true,
					}, nil
			},
			wantItem0Stored:   false,
			wantDelivered:     0,
			wantOverloadCount: 0,
			wantItem1Ran:      false,
		},
		{
			name: "step4_provider_failed_invalid_request_422",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusUnprocessableEntity, "",
					[]byte(`{"error":{"message":"unprocessable input","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:        true,
						Failed:            true,
						ProviderAttempts:  1,
						ProviderRawStatus: http.StatusUnprocessableEntity,
						ProviderFailed:    true,
					}, nil
			},
			wantItem0Stored:   true,
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			// The gateway itself answers 501 before any call to a provider:
			// it does not support a parameter on this route. No later run
			// could succeed, so it is the request's final error.
			name: "step2a_attempts_zero_gateway_501_is_final",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusNotImplemented, "",
					[]byte(`{"error":{"message":"not_supported_in_alpha","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{ProviderAttempts: 0}, nil
			},
			wantItem0Stored:   true,
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			// The local authorize refused the grant itself with a 400 (its
			// model did not come back from the handler unchanged). That says
			// nothing about the request: it stays open, nothing is reported
			// and nothing further starts under the grant.
			name: "step2c_attempts_zero_grant_fault_400_stays_open",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadRequest, "",
					[]byte(`{"error":{"message":"request model does not match pool grant","type":"pool_grant_model_mismatch"}}`),
					trustedrouter.AuctionGrantOutcome{
						Failed:      true,
						ErrorStatus: http.StatusBadRequest,
						ErrorType:   "pool_grant_model_mismatch",
					}, nil
			},
			wantItem0Stored:   false,
			wantDelivered:     0,
			wantOverloadCount: 0,
			wantItem1Ran:      false,
		},
		{
			// The same status on a run the handler closed for the request's
			// own input, after the grant was taken and without a counted
			// provider call, is the request's own: final.
			name: "step2d_attempts_zero_client_input_400_recorded_is_final",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadRequest, "",
					[]byte(`{"error":{"message":"bad request","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:  true,
						Failed:      true,
						ErrorStatus: http.StatusBadRequest,
						ErrorType:   "client_error",
					}, nil
			},
			wantItem0Stored:   true,
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			// So is one that the grant's own authorization refuses for its
			// content: a picture.
			name: "step2d_attempts_zero_unauthorized_client_input_400_is_final",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadRequest, "",
					[]byte(`{"error":{"message":"a pool grant covers text alone","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Failed:      true,
						ErrorStatus: http.StatusBadRequest,
						ErrorType:   "client_error",
					}, nil
			},
			wantItem0Stored:   true,
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			// So is a run closed because the request could not be put into
			// the route's form, here with the gateway's 501.
			name: "step2e_attempts_zero_adapter_501_recorded_is_final",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusNotImplemented, "",
					[]byte(`{"error":{"message":"not_supported_in_alpha","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:  true,
						Failed:      true,
						ErrorStatus: http.StatusNotImplemented,
						ErrorType:   "adapter_error",
					}, nil
			},
			wantItem0Stored:   true,
			wantDelivered:     2,
			wantInputTokens:   10,
			wantOutputTokens:  5,
			wantOverloadCount: 0,
			wantItem1Ran:      true,
		},
		{
			// A failure of the gateway's own after the grant was taken (an
			// adapter's local failure that happens to carry a 422) says
			// nothing about the request: it stays open, nothing is reported
			// and nothing further starts under the grant.
			name: "step2f_attempts_zero_gateway_failure_422_stays_open",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusUnprocessableEntity, "",
					[]byte(`{"error":{"message":"upstream provider error","type":"provider_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:  true,
						Failed:      true,
						ErrorStatus: http.StatusUnprocessableEntity,
						ErrorType:   "provider_error",
					}, nil
			},
			wantItem0Stored:   false,
			wantDelivered:     0,
			wantOverloadCount: 0,
			wantItem1Ran:      false,
		},
		{
			// A run that took the grant and was left neither settled nor
			// failed is not a refusal of the request either.
			name: "step2g_attempts_zero_authorized_and_left_open_400_stays_open",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadRequest, "",
					[]byte(`{"error":{"message":"bad request","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{Authorized: true}, nil
			},
			wantItem0Stored:   false,
			wantDelivered:     0,
			wantOverloadCount: 0,
			wantItem1Ran:      false,
		},
		{
			// The same status from a provider is the provider's failure: the
			// request stays open and the provider is reported with it.
			name: "step5_provider_failed_status_501_is_not_final",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusNotImplemented, "",
					[]byte(`{"error":{"message":"upstream provider error","type":"provider_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:        true,
						Failed:            true,
						ProviderAttempts:  1,
						ProviderRawStatus: http.StatusNotImplemented,
						ProviderFailed:    true,
					}, nil
			},
			wantItem0Stored:    false,
			wantDelivered:      0,
			wantOverloadCount:  1,
			wantOverloadStatus: http.StatusNotImplemented,
			wantItem1Ran:       false,
		},
		{
			name: "step5_provider_failed_status_529",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadGateway, "",
					[]byte(`{"error":{"message":"overloaded"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:        true,
						Failed:            true,
						ProviderAttempts:  1,
						ProviderRawStatus: 529,
						ProviderFailed:    true,
					}, nil
			},
			wantItem0Stored:    false,
			wantDelivered:      0,
			wantOverloadCount:  1,
			wantOverloadStatus: 529,
			wantItem1Ran:       false,
		},
		{
			name: "step5_provider_failed_status_0_reports_504",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadGateway, "", nil,
					trustedrouter.AuctionGrantOutcome{
						Authorized:        true,
						Failed:            true,
						ProviderAttempts:  1,
						ProviderRawStatus: 0,
						ProviderFailed:    true,
					}, nil
			},
			wantItem0Stored:    false,
			wantDelivered:      0,
			wantOverloadCount:  1,
			wantOverloadStatus: 504,
			wantItem1Ran:       false,
		},
		{
			name: "step5_provider_failed_429_is_not_invalid_request",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusTooManyRequests, "",
					[]byte(`{"error":{"message":"rate limited"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:        true,
						Failed:            true,
						ProviderAttempts:  1,
						ProviderRawStatus: http.StatusTooManyRequests,
						ProviderFailed:    true,
					}, nil
			},
			wantItem0Stored:    false,
			wantDelivered:      0,
			wantOverloadCount:  1,
			wantOverloadStatus: http.StatusTooManyRequests,
			wantItem1Ran:       false,
		},
		{
			name: "step6_attempts_made_neither_interrupted_nor_failed_no_overload",
			item0Fn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				// Gateway cut the invocation or failed after it: Failed=true,
				// ProviderAttempts=1, ProviderInterrupted=false, ProviderFailed=false.
				return http.StatusBadGateway, "", nil,
					trustedrouter.AuctionGrantOutcome{
						Authorized:          true,
						Failed:              true,
						ProviderAttempts:    1,
						ProviderRawStatus:   0,
						ProviderAnswered:    true,
						ProviderFailed:      false,
						ProviderInterrupted: false,
					}, nil
			},
			wantItem0Stored:   false,
			wantDelivered:     0,
			wantOverloadCount: 0,
			wantItem1Ran:      false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Concurrency = 1
			})
			var currentManual *manualDeadlineContext
			h.service.auctionItemContext = func(parent context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
				currentManual = newManualDeadlineContext(parent)
				return currentManual, currentManual.Cancel
			}

			created := h.createPoolBatch(t, twoItemBody())
			orderID := created.Pool.OrderID

			h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return &trustedrouter.AuctionOrdersReadyResult{
					Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
				}, nil
			}
			var claims atomic.Int32
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{{
						GrantID: "grant_c1_" + tc.name, OrderID: orderID, Quantity: 2,
						Model: "moonshotai/kimi-k3", Provider: "chutes",
					}},
				}, nil
			}
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if strings.HasSuffix(key, ":0") {
					return tc.item0Fn(currentManual)
				}
				return okItem1()
			}

			runAuctionTickAndWait(t.Context(), h.service)

			objs := h.store.snapshotObjects()
			cp, hasItem0 := keptAuctionItemResult(t, h, created.ID, 0)
			if hasItem0 != tc.wantItem0Stored {
				t.Fatalf("item 0 kept = %t, want %t", hasItem0, tc.wantItem0Stored)
			}
			if !tc.wantItem0Stored && hasStoredAuctionItemResult(objs, created.ID, 0) {
				t.Fatalf("item 0 unexpectedly stored when it should stay open")
			}
			if tc.wantItem0Stored {
				if tc.wantItem0IsSuccess {
					if cp.Result.Response == nil || cp.Result.Error != nil {
						t.Fatalf("item 0 result = %#v, want success response", cp.Result)
					}
				} else {
					if cp.Result.Response != nil || cp.Result.Error == nil {
						t.Fatalf("item 0 result = %#v, want final error", cp.Result)
					}
				}
				if tc.wantItem0Timeout {
					wantErr := map[string]any{
						"message": "the request ran past the time limit and was stopped",
						"type":    "timeout_error",
						"code":    "pool_request_timeout",
					}
					if !reflect.DeepEqual(cp.Result.Error, wantErr) {
						t.Fatalf("item 0 error = %#v, want %#v", cp.Result.Error, wantErr)
					}
				}
				if tc.wantItem0NoText != "" {
					encoded, _ := json.Marshal(cp.Result)
					if bytes.Contains(encoded, []byte(tc.wantItem0NoText)) {
						t.Fatalf("item 0 leaked %q: %s", tc.wantItem0NoText, encoded)
					}
				}
			}

			if len(h.grants.settleReqs) != 1 {
				t.Fatalf("settle calls = %d, want 1", len(h.grants.settleReqs))
			}
			gotSettle := h.grants.settleReqs[0]
			if gotSettle.DeliveredQuantity != tc.wantDelivered ||
				gotSettle.InputTokens != tc.wantInputTokens ||
				gotSettle.OutputTokens != tc.wantOutputTokens {
				t.Fatalf("settle = %#v, want delivered=%d in=%d out=%d",
					gotSettle, tc.wantDelivered, tc.wantInputTokens, tc.wantOutputTokens)
			}

			if len(h.grants.overloadReqs) != tc.wantOverloadCount {
				t.Fatalf("overload calls = %d (%#v), want %d", len(h.grants.overloadReqs), h.grants.overloadReqs, tc.wantOverloadCount)
			}
			if tc.wantOverloadCount > 0 && h.grants.overloadReqs[0].StatusCode != tc.wantOverloadStatus {
				t.Fatalf("overload status = %d, want %d", h.grants.overloadReqs[0].StatusCode, tc.wantOverloadStatus)
			}

			wantExecs := 1
			if tc.wantItem1Ran {
				wantExecs = 2
			}
			if len(h.grantExec.calls) != wantExecs {
				t.Fatalf("ExecuteGranted calls = %d, want %d (item1Ran=%t)", len(h.grantExec.calls), wantExecs, tc.wantItem1Ran)
			}
		})
	}
}

func makeNItemPoolBody(n int) []byte {
	var reqs []string
	for i := range n {
		reqs = append(reqs, fmt.Sprintf(`{"custom_id": "r-%d", "body": {"messages": [{"role": "user", "content": "msg-%d"}]}}`, i, i))
	}
	return []byte(fmt.Sprintf(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {"max_price": "85%%", "finish_within": "4h", "on_deadline": "spot"},
		"requests": [%s]
	}`, strings.Join(reqs, ",")))
}

// C2: Grant quantity bounds how many pending items run per grant, leaving the
// rest for later grants; requests that stay open (C1 steps 2, 3, 5, 6) do not
// count against delivered_quantity.
func TestAuctionWorkerC2GrantQuantity(t *testing.T) {
	t.Parallel()

	t.Run("grant_of_2_on_5_open_runs_2_and_next_grants_run_remaining", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 2
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(5))
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}

		// Tick 1 offers one grant of quantity 2.
		var tick1Claimed atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if tick1Claimed.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c2_first", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 2 {
			t.Fatalf("after grant 1: ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 ||
			h.grants.settleReqs[0].GrantID != "grant_c2_first" ||
			h.grants.settleReqs[0].DeliveredQuantity != 2 {
			t.Fatalf("after grant 1: settle reqs = %#v, want grant_c2_first delivered=2", h.grants.settleReqs)
		}
		objs := h.store.snapshotObjects()
		for i := range 5 {
			_, kept := keptAuctionItemResult(t, h, created.ID, i)
			stored := hasStoredAuctionItemResult(objs, created.ID, i)
			wantExists := i < 2
			if kept != wantExists || stored != wantExists {
				t.Fatalf("after grant 1: item %d kept=%t stored=%t, want %t", i, kept, stored, wantExists)
			}
		}
		if _, exists := objs[auctionTerminalJobName(created.ID)]; exists {
			t.Fatalf("batch must not finish while 3 items remain open")
		}

		// Tick 2 offers a second grant of quantity 2 (items 2, 3) and a third grant
		// of quantity 2 (which should only run the single remaining item 4).
		var tick2Claimed atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			switch tick2Claimed.Add(1) {
			case 1:
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{
						{
							GrantID: "grant_c2_second", OrderID: orderID, Quantity: 2,
							Model: "moonshotai/kimi-k3", Provider: "chutes",
						},
						{
							GrantID: "grant_c2_third", OrderID: orderID, Quantity: 2,
							Model: "moonshotai/kimi-k3", Provider: "chutes",
						},
					},
				}, nil
			default:
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 5 {
			t.Fatalf("total ExecuteGranted calls = %d, want 5", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 3 {
			t.Fatalf("total settle calls = %d, want 3: %#v", len(h.grants.settleReqs), h.grants.settleReqs)
		}
		if h.grants.settleReqs[1].GrantID != "grant_c2_second" || h.grants.settleReqs[1].DeliveredQuantity != 2 {
			t.Fatalf("grant 2 settle = %#v, want grant_c2_second delivered=2", h.grants.settleReqs[1])
		}
		if h.grants.settleReqs[2].GrantID != "grant_c2_third" || h.grants.settleReqs[2].DeliveredQuantity != 1 {
			t.Fatalf("grant 3 settle = %#v, want grant_c2_third delivered=1", h.grants.settleReqs[2])
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 5 {
			t.Fatalf("GET = %#v err=%#v, want completed with 5 results", got, apiErr)
		}
	})

	t.Run("open_staying_requests_do_not_count_against_delivered_quantity", func(t *testing.T) {
		t.Parallel()

		openCases := []struct {
			name   string
			failFn func(manual *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error)
		}{
			{
				name: "step2b_gateway_503",
				failFn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					return http.StatusServiceUnavailable, "", nil, trustedrouter.AuctionGrantOutcome{
						Failed: true, ProviderAttempts: 0,
					}, nil
				},
			},
			{
				name: "step3b_interrupted_deadline_unanswered",
				failFn: func(manual *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					manual.Expire()
					return http.StatusGatewayTimeout, "", nil, trustedrouter.AuctionGrantOutcome{
						Authorized: true, ProviderAttempts: 1, ProviderAnswered: false, ProviderInterrupted: true,
					}, nil
				},
			},
			{
				name: "step3c_interrupted_no_deadline",
				failFn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{
						Authorized: true, ProviderAttempts: 1, ProviderAnswered: false, ProviderInterrupted: true,
					}, nil
				},
			},
			{
				name: "step5_provider_failed_529",
				failFn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{
						Authorized: true, Failed: true, ProviderAttempts: 1, ProviderRawStatus: 529, ProviderFailed: true,
					}, nil
				},
			},
			{
				name: "step6_gateway_stopped",
				failFn: func(_ *manualDeadlineContext) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{
						Authorized: true, Failed: true, ProviderAttempts: 1, ProviderFailed: false, ProviderInterrupted: false,
					}, nil
				},
			},
		}

		for _, tc := range openCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
					opts.Concurrency = 1
				})
				var currentManual *manualDeadlineContext
				h.service.auctionItemContext = func(parent context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
					currentManual = newManualDeadlineContext(parent)
					return currentManual, currentManual.Cancel
				}
				created := h.createPoolBatch(t, makeNItemPoolBody(3))
				orderID := created.Pool.OrderID

				h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
					return &trustedrouter.AuctionOrdersReadyResult{
						Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
					}, nil
				}

				var round atomic.Int32
				h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
					switch round.Add(1) {
					case 1:
						return &trustedrouter.AuctionGrantsClaimResult{
							Grants: []trustedrouter.AuctionClaimedGrant{{
								GrantID: "grant_open_1", OrderID: orderID, Quantity: 3,
								Model: "moonshotai/kimi-k3", Provider: "chutes",
							}},
						}, nil
					case 2:
						return &trustedrouter.AuctionGrantsClaimResult{}, nil
					case 3:
						return &trustedrouter.AuctionGrantsClaimResult{
							Grants: []trustedrouter.AuctionClaimedGrant{{
								GrantID: "grant_open_2", OrderID: orderID, Quantity: 2,
								Model: "moonshotai/kimi-k3", Provider: "chutes",
							}},
						}, nil
					default:
						return &trustedrouter.AuctionGrantsClaimResult{}, nil
					}
				}

				h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					if grant.GrantID == "grant_open_1" && strings.HasSuffix(key, ":1") {
						return tc.failFn(currentManual)
					}
					return http.StatusOK, "req-ok",
						[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":10,"completion_tokens":5}}`),
						trustedrouter.AuctionGrantOutcome{
							Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
							Usage: trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
						}, nil
				}

				// Tick 1: item 0 delivered, item 1 stays open and stops grant_open_1.
				runAuctionTickAndWait(t.Context(), h.service)

				if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
					t.Fatalf("grant_open_1 settle = %#v, want delivered=1 (open item must not count)", h.grants.settleReqs)
				}
				objs := h.store.snapshotObjects()
				if hasStoredAuctionItemResult(objs, created.ID, 1) {
					t.Fatalf("item 1 must stay open after %s", tc.name)
				}

				// Tick 2: grant_open_2 runs both remaining items (1 and 2).
				runAuctionTickAndWait(t.Context(), h.service)

				if len(h.grants.settleReqs) != 2 || h.grants.settleReqs[1].DeliveredQuantity != 2 {
					t.Fatalf("grant_open_2 settle = %#v, want delivered=2", h.grants.settleReqs)
				}
				got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
				if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 3 {
					t.Fatalf("GET = %#v err=%#v, want completed with 3 results", got, apiErr)
				}
			})
		}
	})
}

// C3: Only typed 400, 404, 409, 410, and 422 are final control-plane refusals;
// typed 429/401/403/408, 5xx, untyped 404, 503 pool_unavailable, and network
// errors are retried later (including after restart).
func TestAuctionWorkerC3FinalControlPlaneAnswers(t *testing.T) {
	t.Parallel()

	t.Run("classification_table", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			err       error
			wantFinal bool
		}{
			{"400_typed", &trustedrouter.ControlPlaneError{StatusCode: 400, Type: "invalid_request"}, true},
			{"404_typed", &trustedrouter.ControlPlaneError{StatusCode: 404, Type: "grant_not_found"}, true},
			{"409_typed", &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_already_settled"}, true},
			{"410_typed", &trustedrouter.ControlPlaneError{StatusCode: 410, Type: "grant_gone"}, true},
			{"422_typed", &trustedrouter.ControlPlaneError{StatusCode: 422, Type: "grant_not_claimed"}, true},
			{"400_untyped", &trustedrouter.ControlPlaneError{StatusCode: 400, Type: ""}, false},
			{"404_untyped", &trustedrouter.ControlPlaneError{StatusCode: 404, Type: ""}, false},
			{"409_untyped", &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "   "}, false},
			{"410_untyped", &trustedrouter.ControlPlaneError{StatusCode: 410, Type: ""}, false},
			{"422_untyped", &trustedrouter.ControlPlaneError{StatusCode: 422, Type: ""}, false},
			{"401_typed", &trustedrouter.ControlPlaneError{StatusCode: 401, Type: "unauthorized"}, false},
			{"403_typed", &trustedrouter.ControlPlaneError{StatusCode: 403, Type: "forbidden"}, false},
			{"408_typed", &trustedrouter.ControlPlaneError{StatusCode: 408, Type: "request_timeout"}, false},
			{"429_typed", &trustedrouter.ControlPlaneError{StatusCode: 429, Type: "rate_limited"}, false},
			{"500_typed", &trustedrouter.ControlPlaneError{StatusCode: 500, Type: "internal_error"}, false},
			{"502_typed", &trustedrouter.ControlPlaneError{StatusCode: 502, Type: "bad_gateway"}, false},
			{"503_pool_unavailable", &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable"}, false},
			{"503_other_typed", &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "service_unavailable"}, false},
			{"504_typed", &trustedrouter.ControlPlaneError{StatusCode: 504, Type: "gateway_timeout"}, false},
			{"network_error", errors.New("dial tcp: connection refused"), false},
			{"nil_error", nil, false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cpErr, got := isAuctionControlPlaneDefiniteRefusal(tc.err)
				if got != tc.wantFinal {
					t.Fatalf("isAuctionControlPlaneDefiniteRefusal(%v) = %t, want %t", tc.err, got, tc.wantFinal)
				}
				if got && cpErr == nil {
					t.Fatalf("expected non-nil ControlPlaneError when final=true")
				}
			})
		}
	})

	t.Run("settle_typed_429_then_200_ends_settled_with_identical_numbers_across_restart", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c3_429", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 429, Type: "rate_limited", Message: "slow down"}
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.settleReqs) != 1 {
			t.Fatalf("first pass settle calls = %d, want 1", len(h.grants.settleReqs))
		}
		firstReq := h.grants.settleReqs[0]
		if firstReq.DeliveredQuantity != 2 {
			t.Fatalf("first settle delivered = %d, want 2", firstReq.DeliveredQuantity)
		}
		if state := auctionGrantState(t, h, created.ID, "grant_c3_429"); state != auctionGrantStateClosing {
			t.Fatalf("grant state after 429 = %q, want %q", state, auctionGrantStateClosing)
		}

		// Simulate restart: build a fresh Service on the same store after RetryDelay.
		h.clock.Advance(defaultAuctionRetryDelay + time.Second)
		grants2 := &fakeAuctionGrants{
			readyFn: func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return &trustedrouter.AuctionOrdersReadyResult{
					Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
				}, nil
			},
			settleFn: func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				return &trustedrouter.AuctionGrantSettleResult{
					GrantID:              req.GrantID,
					Status:               "settled",
					ChargedMicrodollars:  4500,
					ProviderMicrodollars: 3600,
					FeeMicrodollars:      900,
				}, nil
			},
		}
		exec2 := &fakeAuctionGrantExecutor{}
		svc2, err := New(Options{
			Store:         h.store,
			Protector:     h.protector,
			Keys:          allowKeys{"sk-tr-owner": true},
			Executor:      &fakeOrdinaryExecutor{},
			WorkerID:      "pool-worker-c3-restart",
			Concurrency:   2,
			JobWorkers:    2,
			PollInterval:  time.Hour,
			LeaseDuration: 2 * time.Minute,
			Now:           h.clock.Now,
			Auction: &AuctionOptions{
				Orders:   &fakeAuctionOrders{},
				Grants:   grants2,
				Executor: exec2,
				Route:    trustedrouter.ConfidentialAuctionRoute,
			},
		})
		if err != nil {
			t.Fatalf("New svc2: %v", err)
		}
		svc2.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
		svc2.auctionRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }

		runAuctionTickAndWait(t.Context(), svc2)

		if len(exec2.calls) != 0 {
			t.Fatalf("restarted service executed %d items, want 0", len(exec2.calls))
		}
		if len(grants2.settleReqs) != 1 || grants2.settleReqs[0] != firstReq {
			t.Fatalf("second settle = %#v, want identical %#v", grants2.settleReqs, firstReq)
		}
		if state := auctionGrantState(t, h, created.ID, "grant_c3_429"); state != auctionGrantStateDone {
			t.Fatalf("grant state after 200 = %q, want %q", state, auctionGrantStateDone)
		}
		got, apiErr := getBatchForTest(t.Context(), svc2, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || got.Usage == nil || got.Usage.Cost != 0.0045 {
			t.Fatalf("GET after settle recovery = %#v err=%#v", got, apiErr)
		}
	})

	t.Run("settle_typed_409_ends_refused", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c3_409", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_already_settled", Message: "already settled"}
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.settleReqs) != 1 {
			t.Fatalf("settle calls = %d, want 1", len(h.grants.settleReqs))
		}
		if state := auctionGrantState(t, h, created.ID, "grant_c3_409"); state != auctionGrantStateDone {
			t.Fatalf("grant state = %q, want %q", state, auctionGrantStateDone)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
			t.Fatalf("GET = %#v err=%#v, want completed with 2 results", got, apiErr)
		}
	})
}

// C4: The tick must not wait for running orders, deadline jobs, or sweeps;
// work runs in a bounded per-batch goroutine pool without concurrent duplicate
// work on the same batch, a full pool does not block, scans keep their own
// interval, and cancelling the worker context waits for all running work.
func TestAuctionWorkerC4NonBlockingTickAndPool(t *testing.T) {
	t.Parallel()

	singleReqBody := func() []byte {
		return makeNItemPoolBody(1)
	}

	t.Run("second_tick_starts_second_ready_order_while_first_held", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.JobWorkers = 2
			opts.Concurrency = 1
		})
		b1 := h.createPoolBatch(t, singleReqBody())
		b2 := h.createPoolBatch(t, singleReqBody())

		b1Started := make(chan struct{})
		releaseB1 := make(chan struct{})
		b2Settled := make(chan struct{})

		var readyMu sync.Mutex
		readyOrders := []trustedrouter.AuctionReadyOrder{
			{OrderID: b1.Pool.OrderID, BatchID: b1.ID},
		}
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			readyMu.Lock()
			out := append([]trustedrouter.AuctionReadyOrder(nil), readyOrders...)
			readyMu.Unlock()
			return &trustedrouter.AuctionOrdersReadyResult{Orders: out}, nil
		}

		var claimedMu sync.Mutex
		claimed := map[string]bool{}
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			claimedMu.Lock()
			defer claimedMu.Unlock()
			if claimed[req.OrderID] {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			claimed[req.OrderID] = true
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_" + req.OrderID, OrderID: req.OrderID, Quantity: 1,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			if req.GrantID == "grant_"+b2.Pool.OrderID {
				close(b2Settled)
			}
			return &trustedrouter.AuctionGrantSettleResult{
				GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 1000,
			}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if grant.OrderID == b1.Pool.OrderID {
				close(b1Started)
				select {
				case <-releaseB1:
				case <-ctx.Done():
					return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
				}
			}
			return http.StatusOK, "req-ok",
				[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}

		// Tick 1 starts b1 and returns immediately while b1 is held mid-run.
		h.service.runAuctionTick(t.Context())
		<-b1Started

		// Tick 2 starts b2 while b1 is still held mid-run.
		readyMu.Lock()
		readyOrders = []trustedrouter.AuctionReadyOrder{
			{OrderID: b1.Pool.OrderID, BatchID: b1.ID},
			{OrderID: b2.Pool.OrderID, BatchID: b2.ID},
		}
		readyMu.Unlock()
		h.service.runAuctionTick(t.Context())

		// b2 must execute and settle completely while b1 is still held.
		<-b2Settled

		// Release b1 and wait until idle.
		close(releaseB1)
		h.service.waitAuctionWorkerIdle()

		for _, id := range []string{b1.ID, b2.ID} {
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", id)
			if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 {
				t.Fatalf("batch %s = %#v err=%#v, want completed with 1 result", id, got, apiErr)
			}
		}
	})

	t.Run("scan_processes_deadline_batch_while_ready_order_held", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, longJobLease, func(opts *Options, _ *AuctionOptions) {
			opts.JobWorkers = 2
			opts.Concurrency = 1
		})
		b1 := h.createPoolBatch(t, singleReqBody())
		// b2's deadline comes after five minutes, within the lease of the
		// grant b1's held request runs under: that request's result is still
		// kept when it is released. The control plane's answer carries the
		// deadline the order asked for.
		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "new",
				CeilingPrice:     3500,
				HoldMicrodollars: 120000,
				ExpiresAt:        h.clock.Now().Add(time.Duration(req.LifetimeSeconds) * time.Second).UTC().Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		b2 := h.createPoolBatch(t, bytes.Replace(singleReqBody(), []byte(`"finish_within": "4h"`), []byte(`"finish_within": "5m"`), 1))
		if b2.Pool == nil || b2.Pool.FinishWithin != "5m" {
			t.Fatalf("b2 pool = %#v, want finish_within 5m", b2.Pool)
		}

		b1Started := make(chan struct{})
		releaseB1 := make(chan struct{})
		b2Finished := make(chan struct{})

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: b1.Pool.OrderID, BatchID: b1.ID}},
			}, nil
		}
		var b1Claimed atomic.Int32
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if req.OrderID == b1.Pool.OrderID && b1Claimed.Add(1) == 1 {
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{{
						GrantID: "grant_c4_b1", OrderID: req.OrderID, Quantity: 1,
						Model: "moonshotai/kimi-k3", Provider: "chutes",
					}},
				}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			close(b1Started)
			select {
			case <-releaseB1:
			case <-ctx.Done():
				return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
			}
			return http.StatusOK, "req-b1",
				[]byte(`{"id":"c1","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
		}
		h.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			if req.OrderID == b2.Pool.OrderID {
				close(b2Finished)
			}
			return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
		}

		// Tick 1 at t=0 starts b1 (and records lastScan at t=0 before b2 expires).
		h.service.runAuctionTick(t.Context())
		<-b1Started

		// Advance to 30s before b2's deadline: scan runs on interval, nothing expired yet.
		h.clock.Advance(5*time.Minute - 30*time.Second)
		h.service.runAuctionTick(t.Context())

		// Advance 40s (10s past b2's deadline, but < 60s ScanInterval): scan must not run yet.
		h.clock.Advance(40 * time.Second)
		h.service.runAuctionTick(t.Context())
		if got := h.service.auctionWorker.activeCount(); got != 1 {
			t.Fatalf("active workers before ScanInterval elapsed = %d, want 1 (only b1)", got)
		}
		if len(h.orders.statusReqs) != 0 {
			t.Fatalf("scan ran before ScanInterval elapsed: statusReqs=%d", len(h.orders.statusReqs))
		}

		// Advance 20s more (60s since last scan) while b1 is still held: scan runs and finishes b2.
		h.clock.Advance(20 * time.Second)
		h.service.runAuctionTick(t.Context())

		// b2's deadline spot fallback must finish completely while b1 is still held.
		awaitForTest(t, b2Finished)
		gotB2, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", b2.ID)
		if apiErr != nil || gotB2.Status != StatusCompleted || len(gotB2.Results) != 1 {
			t.Fatalf("b2 while b1 held = %#v err=%#v, want completed", gotB2, apiErr)
		}

		// Release b1 and wait idle.
		close(releaseB1)
		h.service.waitAuctionWorkerIdle()
		gotB1, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", b1.ID)
		if apiErr != nil || gotB1.Status != StatusCompleted || len(gotB1.Results) != 1 {
			t.Fatalf("b1 after release = %#v err=%#v, want completed", gotB1, apiErr)
		}
	})

	t.Run("same_batch_listed_twice_in_one_poll_and_two_polls_runs_once_at_a_time", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.JobWorkers = 4
			opts.Concurrency = 1
		})
		b1 := h.createPoolBatch(t, singleReqBody())

		b1Started := make(chan struct{})
		releaseB1 := make(chan struct{})
		var startOnce sync.Once
		var concurrent atomic.Int32
		var maxConcurrent atomic.Int32
		var claimCalls atomic.Int32

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			// Listed twice in the same poll.
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{
					{OrderID: b1.Pool.OrderID, BatchID: b1.ID},
					{OrderID: b1.Pool.OrderID, BatchID: b1.ID},
				},
			}, nil
		}
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claimCalls.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c4_dup", OrderID: req.OrderID, Quantity: 1,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			cur := concurrent.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer concurrent.Add(-1)
			startOnce.Do(func() { close(b1Started) })
			select {
			case <-releaseB1:
			case <-ctx.Done():
				return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
			}
			return http.StatusOK, "req-dup",
				[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}

		// Poll 1: b1 listed twice -> started once.
		h.service.runAuctionTick(t.Context())
		<-b1Started

		// Poll 2 while b1 is still running: b1 listed twice again -> skipped.
		h.service.runAuctionTick(t.Context())

		if got := h.service.auctionWorker.activeCount(); got != 1 {
			t.Fatalf("active worker count = %d, want 1", got)
		}
		if got := claimCalls.Load(); got != 1 {
			t.Fatalf("claim calls while held = %d, want 1", got)
		}

		close(releaseB1)
		h.service.waitAuctionWorkerIdle()

		if got := maxConcurrent.Load(); got != 1 {
			t.Fatalf("max concurrent executions for same batch = %d, want 1", got)
		}
		if got := claimCalls.Load(); got != 1 {
			t.Fatalf("total claim calls = %d, want 1 (duplicate polls must not start a second worker)", got)
		}
		if len(h.grantExec.calls) != 1 {
			t.Fatalf("total ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
	})

	t.Run("full_pool_does_not_block_tick_and_skips_rest_until_next_poll", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.JobWorkers = 1
			opts.Concurrency = 1
		})
		b1 := h.createPoolBatch(t, singleReqBody())
		b2 := h.createPoolBatch(t, singleReqBody())
		if b1.Pool.OrderID > b2.Pool.OrderID {
			b1, b2 = b2, b1
		}

		b1Started := make(chan struct{})
		releaseB1 := make(chan struct{})

		var readyMu sync.Mutex
		readyOrders := []trustedrouter.AuctionReadyOrder{
			{OrderID: b1.Pool.OrderID, BatchID: b1.ID},
			{OrderID: b2.Pool.OrderID, BatchID: b2.ID},
		}
		h.grants.readyFn = func(ctx context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			readyMu.Lock()
			out := append([]trustedrouter.AuctionReadyOrder(nil), readyOrders...)
			readyMu.Unlock()
			return readyListForTest(out)(ctx, req)
		}
		var claimedMu sync.Mutex
		claimed := map[string]bool{}
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			claimedMu.Lock()
			defer claimedMu.Unlock()
			if claimed[req.OrderID] {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			claimed[req.OrderID] = true
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_" + req.OrderID, OrderID: req.OrderID, Quantity: 1,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if grant.OrderID == b1.Pool.OrderID {
				close(b1Started)
				select {
				case <-releaseB1:
				case <-ctx.Done():
					return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
				}
			}
			return http.StatusOK, "req-ok",
				[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}

		// Tick 1: fills the 1-slot pool with b1, skips b2 without blocking.
		h.service.runAuctionTick(t.Context())
		<-b1Started

		// Tick 2 while pool is full: must return immediately without starting b2.
		h.service.runAuctionTick(t.Context())

		claimedMu.Lock()
		b2ClaimedWhileFull := claimed[b2.Pool.OrderID]
		claimedMu.Unlock()
		if b2ClaimedWhileFull {
			t.Fatalf("b2 must not start while 1-worker pool is full")
		}
		if got := h.service.auctionWorker.activeCount(); got != 1 {
			t.Fatalf("active count = %d, want 1", got)
		}

		// Release b1 and wait until idle; pool is free again.
		close(releaseB1)
		h.service.waitAuctionWorkerIdle()

		// Tick 3: b1 is done; b2 is listed again and now runs to completion.
		readyMu.Lock()
		readyOrders = []trustedrouter.AuctionReadyOrder{
			{OrderID: b2.Pool.OrderID, BatchID: b2.ID},
		}
		readyMu.Unlock()
		runAuctionTickAndWait(t.Context(), h.service)

		gotB2, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", b2.ID)
		if apiErr != nil || gotB2.Status != StatusCompleted || len(gotB2.Results) != 1 {
			t.Fatalf("b2 after pool freed = %#v err=%#v, want completed", gotB2, apiErr)
		}
	})

	t.Run("cancelling_context_ends_loop_with_nothing_left_running", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.JobWorkers = 2
			opts.Concurrency = 1
		})
		b1 := h.createPoolBatch(t, singleReqBody())

		b1Started := make(chan struct{})
		inSleep := make(chan struct{})
		var sleepOnce sync.Once
		var runningExecs atomic.Int32

		h.service.auctionSleep = func(ctx context.Context, _ time.Duration) error {
			sleepOnce.Do(func() { close(inSleep) })
			<-ctx.Done()
			return ctx.Err()
		}
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: b1.Pool.OrderID, BatchID: b1.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c4_cancel", OrderID: b1.Pool.OrderID, Quantity: 1,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			runningExecs.Add(1)
			defer runningExecs.Add(-1)
			close(b1Started)
			<-ctx.Done()
			return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
		}

		loopCtx, cancelLoop := context.WithCancel(t.Context())
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			h.service.auctionWorkerLoop(loopCtx)
		}()

		<-b1Started
		<-inSleep
		cancelLoop()
		<-loopDone

		if got := runningExecs.Load(); got != 0 {
			t.Fatalf("running executors after loop exit = %d, want 0", got)
		}
		if got := h.service.auctionWorker.activeCount(); got != 0 {
			t.Fatalf("active worker count after loop exit = %d, want 0", got)
		}
		if len(h.grants.settleReqs) != 0 || len(h.grants.overloadReqs) != 0 {
			t.Fatalf("settle=%d overload=%d, want 0/0 after cancel", len(h.grants.settleReqs), len(h.grants.overloadReqs))
		}
	})
}

// C5: Every grant in a claim is renewed from the moment it is recorded until
// it is closed; final renew refusals (C3) stop that grant immediately (and
// waiting grants lost before their turn never invoke a provider); transient
// renew failures retry every RetryDelay and only give up 30s before the end
// of the lease last obtained.
func TestAuctionWorkerC5GrantRenewal(t *testing.T) {
	t.Parallel()

	t.Run("three_grants_in_one_claim_renew_second_and_third_while_first_runs", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(3))
		orderID := created.Pool.OrderID

		g1Started := make(chan struct{})
		releaseG1 := make(chan struct{})
		allThreeWaiting := make(chan struct{})
		triggerRenew := make(chan struct{})
		allWaitingRenewed := make(chan struct{})

		var renewMu sync.Mutex
		renewedWhileG1Held := map[string]int{}
		var waitedOnce sync.Once
		var waitCount atomic.Int32

		h.service.auctionRenewWait = func(ctx context.Context, _ time.Duration) error {
			// Wait until all 3 grant renewers have entered their first wait so
			// triggerRenew releases each of the 3 distinct renewers once.
			n := waitCount.Add(1)
			if n == 3 {
				close(allThreeWaiting)
			}
			if n <= 3 {
				select {
				case <-triggerRenew:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			<-ctx.Done()
			return ctx.Err()
		}
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant_c5_1", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
					{GrantID: "grant_c5_2", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
					{GrantID: "grant_c5_3", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}
		h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			renewMu.Lock()
			renewedWhileG1Held[req.GrantID]++
			bothWaiting := renewedWhileG1Held["grant_c5_2"] > 0 && renewedWhileG1Held["grant_c5_3"] > 0
			renewMu.Unlock()
			if bothWaiting {
				waitedOnce.Do(func() { close(allWaitingRenewed) })
			}
			return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: "2026-08-04T15:00:00Z"}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if grant.GrantID == "grant_c5_1" {
				close(g1Started)
				select {
				case <-releaseG1:
				case <-ctx.Done():
					return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
				}
			}
			return http.StatusOK, "req-ok",
				[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}

		h.service.runAuctionTick(t.Context())
		<-g1Started
		<-allThreeWaiting
		close(triggerRenew)

		// Both waiting grants (grant_c5_2 and grant_c5_3) must be renewed while
		// grant_c5_1 is still executing.
		<-allWaitingRenewed

		close(releaseG1)
		h.service.waitAuctionWorkerIdle()

		if len(h.grantExec.calls) != 3 {
			t.Fatalf("ExecuteGranted calls = %d, want 3", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 3 {
			t.Fatalf("settle calls = %d, want 3", len(h.grants.settleReqs))
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 3 {
			t.Fatalf("GET = %#v err=%#v, want completed with 3 results", got, apiErr)
		}
	})

	t.Run("waiting_grant_renew_409_is_not_run_no_provider_call", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(2))
		orderID := created.Pool.OrderID

		g1Started := make(chan struct{})
		releaseG1 := make(chan struct{})
		bothWaiting := make(chan struct{})
		triggerRenew := make(chan struct{})
		g2Lost := make(chan struct{})

		h.service.auctionOnGrantLost = func(grantID string) {
			if grantID == "grant_c5_lost_waiting" {
				close(g2Lost)
			}
		}
		var waitsSeen atomic.Int32
		h.service.auctionRenewWait = func(ctx context.Context, _ time.Duration) error {
			n := waitsSeen.Add(1)
			if n == 2 {
				close(bothWaiting)
			}
			if n <= 2 {
				select {
				case <-triggerRenew:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			<-ctx.Done()
			return ctx.Err()
		}
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant_c5_first", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
					{GrantID: "grant_c5_lost_waiting", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}
		h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			if req.GrantID == "grant_c5_lost_waiting" {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_held_by_other", Message: "held by another gateway"}
			}
			return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: "2026-08-04T15:00:00Z"}, nil
		}
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			if req.GrantID == "grant_c5_lost_waiting" {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_held_by_other", Message: "held by another gateway"}
			}
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 1000}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if grant.GrantID == "grant_c5_first" {
				close(g1Started)
				select {
				case <-releaseG1:
				case <-ctx.Done():
					return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
				}
			}
			return http.StatusOK, "req-ok",
				[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}

		h.service.runAuctionTick(t.Context())
		<-g1Started
		<-bothWaiting
		close(triggerRenew)
		<-g2Lost

		close(releaseG1)
		h.service.waitAuctionWorkerIdle()

		for _, call := range h.grantExec.calls {
			if call.grant.GrantID == "grant_c5_lost_waiting" {
				t.Fatalf("lost waiting grant invoked provider: %#v", call)
			}
		}
		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1 (only first grant)", len(h.grantExec.calls))
		}
		// Item 1 must remain open (not checkpointed).
		if hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 1) {
			t.Fatalf("item 1 must stay open after waiting grant lost")
		}
		if state := auctionGrantState(t, h, created.ID, "grant_c5_lost_waiting"); state != auctionGrantStateDone {
			t.Fatalf("lost waiting grant state = %q, want %q", state, auctionGrantStateDone)
		}
	})

	t.Run("transient_renew_failure_then_success_does_not_stop_grant", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, longJobLease, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(2))
		orderID := created.Pool.OrderID

		item0Started := make(chan struct{})
		releaseItem0 := make(chan struct{})
		recoveredHealthyWait := make(chan struct{})
		var waitMu sync.Mutex
		var waitDurations []time.Duration
		var renewCalls atomic.Int32
		var lostCalls atomic.Int32

		h.service.auctionOnGrantLost = func(string) {
			lostCalls.Add(1)
		}
		h.service.auctionRenewWait = func(ctx context.Context, d time.Duration) error {
			waitMu.Lock()
			waitDurations = append(waitDurations, d)
			n := len(waitDurations)
			waitMu.Unlock()
			switch n {
			case 1:
				// Wait for item 0 to start, then fire initial GrantRenewInterval wait.
				select {
				case <-item0Started:
					h.clock.Advance(d)
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			case 2:
				// Retry wait after transient failure (must be RetryDelay).
				h.clock.Advance(d)
				return nil
			case 3:
				// Back in healthy GrantRenewInterval wait after retry succeeded.
				close(recoveredHealthyWait)
				<-ctx.Done()
				return ctx.Err()
			default:
				<-ctx.Done()
				return ctx.Err()
			}
		}
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c5_transient_ok", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			if renewCalls.Add(1) == 1 {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 429, Type: "rate_limited", Message: "retry"}
			}
			return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: "2026-08-04T15:00:00Z"}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, key string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if strings.HasSuffix(key, ":0") {
				close(item0Started)
				select {
				case <-releaseItem0:
				case <-ctx.Done():
					return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
				}
			}
			return http.StatusOK, "req-ok",
				[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}

		h.service.runAuctionTick(t.Context())
		<-recoveredHealthyWait
		close(releaseItem0)
		h.service.waitAuctionWorkerIdle()

		if lostCalls.Load() != 0 {
			t.Fatalf("grant was unexpectedly marked lost %d times", lostCalls.Load())
		}
		waitMu.Lock()
		gotWaits := append([]time.Duration(nil), waitDurations...)
		waitMu.Unlock()
		if len(gotWaits) < 3 ||
			gotWaits[0] != defaultAuctionGrantRenewInterval ||
			gotWaits[1] != defaultAuctionRetryDelay ||
			gotWaits[2] != defaultAuctionGrantRenewInterval {
			t.Fatalf("renew waits = %v, want [%v, %v, %v]", gotWaits,
				defaultAuctionGrantRenewInterval, defaultAuctionRetryDelay, defaultAuctionGrantRenewInterval)
		}
		if len(h.grantExec.calls) != 2 {
			t.Fatalf("ExecuteGranted calls = %d, want 2 (grant must continue to item 1)", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
			t.Fatalf("settle reqs = %#v, want delivered=2", h.grants.settleReqs)
		}
	})

	t.Run("transient_renew_failures_until_lease_end_stop_grant", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, longJobLease, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		startTime := h.clock.Now()
		created := h.createPoolBatch(t, makeNItemPoolBody(2))
		orderID := created.Pool.OrderID

		item0Started := make(chan struct{})
		releaseItem0 := make(chan struct{})
		grantLost := make(chan struct{})
		var lostAt time.Time
		var waitMu sync.Mutex
		var waitDurations []time.Duration
		var renewCalls atomic.Int32

		h.service.auctionOnGrantLost = func(grantID string) {
			if grantID == "grant_c5_expire" {
				lostAt = h.clock.Now()
				close(grantLost)
			}
		}
		h.service.auctionRenewWait = func(ctx context.Context, d time.Duration) error {
			select {
			case <-item0Started:
			case <-ctx.Done():
				return ctx.Err()
			}
			waitMu.Lock()
			waitDurations = append(waitDurations, d)
			waitMu.Unlock()
			h.clock.Advance(d)
			return nil
		}
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c5_expire", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			renewCalls.Add(1)
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "database_overloaded", Message: "retry"}
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, key string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if strings.HasSuffix(key, ":0") {
				close(item0Started)
				select {
				case <-releaseItem0:
				case <-ctx.Done():
					return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
				}
			}
			return http.StatusOK, "req-ok",
				[]byte(`{"id":"c","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":5,"completion_tokens":3}}`),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 5, OutputTokens: 3},
				}, nil
		}

		h.service.runAuctionTick(t.Context())
		<-grantLost
		close(releaseItem0)
		h.service.waitAuctionWorkerIdle()

		// With GrantLeaseSeconds=600, give up must happen at start + 570s (30s before end).
		wantLostAt := startTime.Add(time.Duration(defaultAuctionGrantLeaseSeconds)*time.Second - auctionGrantLeaseGiveUpMargin)
		if !lostAt.Equal(wantLostAt) {
			t.Fatalf("grant lost at %v (offset %v), want %v (offset %v)",
				lostAt, lostAt.Sub(startTime), wantLostAt, wantLostAt.Sub(startTime))
		}
		// Should have retried multiple times every RetryDelay (200s, then 30s * 12 = 560s -> 13 calls).
		if got := renewCalls.Load(); got < 10 {
			t.Fatalf("renew calls = %d, want repeated retries until lease margin", got)
		}
		waitMu.Lock()
		gotWaits := append([]time.Duration(nil), waitDurations...)
		waitMu.Unlock()
		if len(gotWaits) < 3 || gotWaits[0] != defaultAuctionGrantRenewInterval || gotWaits[1] != defaultAuctionRetryDelay {
			t.Fatalf("renew waits = %v, want initial %v then retries of %v",
				gotWaits, defaultAuctionGrantRenewInterval, defaultAuctionRetryDelay)
		}
		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1 (item 1 must not start after lease expired)", len(h.grantExec.calls))
		}
		// The request that was still running when the grant was given up is
		// not kept: its result came after the lease could be trusted.
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want delivered=0", h.grants.settleReqs)
		}
		if hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 0) {
			t.Fatal("the result that was ready after the grant was given up was kept")
		}
	})
}

// C6: AuctionGrantOverload is called once per failed request (never retried),
// logs one warning line with batch id, grant id, and reported status (and no
// body or provider text) on non-AuctionUnavailable errors, writes nothing on
// AuctionUnavailable errors or success, and settles the grant either way.
func TestAuctionWorkerC6OverloadReport(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		overloadErr error
		panics      bool
		wantWarnLog bool
	}{
		{
			name:        "success_no_warning",
			overloadErr: nil,
			wantWarnLog: false,
		},
		{
			name: "failure_writes_one_warning_without_body_or_provider",
			overloadErr: &trustedrouter.ControlPlaneError{
				StatusCode: http.StatusInternalServerError,
				Type:       "internal_error",
				Message:    "secret control plane message",
				Body:       "secret control plane body chutes",
			},
			wantWarnLog: true,
		},
		{
			name: "quiet_failure_404_untyped_writes_nothing",
			overloadErr: &trustedrouter.ControlPlaneError{
				StatusCode: http.StatusNotFound,
				Type:       "",
				Body:       "404 page not found",
			},
			wantWarnLog: false,
		},
		{
			name: "quiet_failure_503_pool_unavailable_writes_nothing",
			overloadErr: &trustedrouter.ControlPlaneError{
				StatusCode: http.StatusServiceUnavailable,
				Type:       "pool_unavailable",
				Message:    "pool is turned off",
			},
			wantWarnLog: false,
		},
		{
			name:        "panic_writes_no_warning_of_its_own",
			panics:      true,
			wantWarnLog: false,
		},
		{
			name:        "quiet_failure_network_error_writes_nothing",
			overloadErr: errors.New("dial tcp: connection refused"),
			wantWarnLog: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Concurrency = 1
			})
			created := h.createPoolBatch(t, makeNItemPoolBody(2))
			orderID := created.Pool.OrderID
			const grantID = "grant_c6_overload"

			h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return &trustedrouter.AuctionOrdersReadyResult{
					Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
				}, nil
			}
			var claims atomic.Int32
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{{
						GrantID: grantID, OrderID: orderID, Quantity: 2,
						Model: "moonshotai/kimi-k3", Provider: "chutes",
					}},
				}, nil
			}
			h.grants.overloadFn = func(context.Context, trustedrouter.AuctionGrantOverloadRequest) (*trustedrouter.AuctionGrantOverloadResult, error) {
				if tc.panics {
					panic("a defect")
				}
				if tc.overloadErr != nil {
					return nil, tc.overloadErr
				}
				return &trustedrouter.AuctionGrantOverloadResult{OfferPaused: true}, nil
			}
			h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadGateway, "", []byte(`{"error":{"message":"secret provider text chutes"}}`), trustedrouter.AuctionGrantOutcome{
					Authorized:        true,
					Failed:            true,
					ProviderAttempts:  1,
					ProviderRawStatus: 529,
					ProviderFailed:    true,
				}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			// Overload is called once and never retried.
			if len(h.grants.overloadReqs) != 1 {
				t.Fatalf("overload calls = %d, want 1", len(h.grants.overloadReqs))
			}
			if h.grants.overloadReqs[0].StatusCode != 529 || h.grants.overloadReqs[0].GrantID != grantID {
				t.Fatalf("overload req = %#v, want grant=%s status=529", h.grants.overloadReqs[0], grantID)
			}
			// Grant settle goes ahead either way.
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].GrantID != grantID || h.grants.settleReqs[0].DeliveredQuantity != 0 {
				t.Fatalf("settle reqs = %#v, want single settle for %s with delivered=0", h.grants.settleReqs, grantID)
			}

			var warnLines []string
			for _, line := range h.logLines() {
				if strings.Contains(line, "batch.auction_overload_report_failed") {
					warnLines = append(warnLines, line)
				}
			}
			if !tc.wantWarnLog {
				if len(warnLines) != 0 {
					t.Fatalf("expected no overload warning log, got %v", warnLines)
				}
				return
			}
			if len(warnLines) != 1 {
				t.Fatalf("overload warning log lines = %d, want 1: %v", len(warnLines), h.logLines())
			}
			line := warnLines[0]
			for _, want := range []string{"level=warn", fmt.Sprintf("id=%q", created.ID), fmt.Sprintf("grant_id=%q", grantID), "status=529"} {
				if !strings.Contains(line, want) {
					t.Fatalf("warning log %q missing %q", line, want)
				}
			}
			for _, forbidden := range []string{"secret control plane", "secret provider text", "chutes", "Kimi-K3-TEE"} {
				if strings.Contains(line, forbidden) {
					t.Fatalf("warning log %q leaked %q", line, forbidden)
				}
			}
		})
	}
}

// C7: Batch usage totals for granted requests equal the capped token counts
// settled on the grant, while each item's own result keeps what the provider
// reported.
func TestAuctionWorkerC7BatchUsageTotalsCapped(t *testing.T) {
	t.Parallel()

	body := []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot"},
		"requests": [
			{"custom_id": "bounded-0", "body": {"messages": [{"role": "user", "content": "hi"}], "max_tokens": 50}}
		]
	}`)

	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, body)
	orderID := created.Pool.OrderID
	if len(h.orders.registerReqs) != 1 || len(h.orders.registerReqs[0].Requests) != 1 {
		t.Fatalf("register reqs = %#v", h.orders.registerReqs)
	}
	bound := h.orders.registerReqs[0].Requests[0]
	if bound[1] != 50 {
		t.Fatalf("registered output bound = %d, want 50", bound[1])
	}

	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{
			Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
		}, nil
	}
	var claims atomic.Int32
	h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{
			Grants: []trustedrouter.AuctionClaimedGrant{{
				GrantID: "grant_c7_cap", OrderID: orderID, Quantity: 1,
				Model: "moonshotai/kimi-k3", Provider: "chutes",
			}},
		}, nil
	}
	h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		// Provider reports far more prompt and output tokens than the registered bound.
		resp := `{"id":"c0","model":"moonshotai/kimi-k3","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":999999,"completion_tokens":250,"total_tokens":1000249}}`
		return http.StatusOK, "req-c7", []byte(resp), trustedrouter.AuctionGrantOutcome{
			Authorized:       true,
			Settled:          true,
			ProviderAttempts: 1,
			ProviderAnswered: true,
			Usage: trustedrouter.Usage{
				InputTokens:          999999,
				CacheReadInputTokens: 10,
				OutputTokens:         250,
			},
		}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)

	if len(h.grants.settleReqs) != 1 {
		t.Fatalf("settle reqs = %d, want 1", len(h.grants.settleReqs))
	}
	settled := h.grants.settleReqs[0]
	if settled.InputTokens+settled.CachedTokens != bound[0] || settled.OutputTokens != 50 {
		t.Fatalf("settled = %#v, want input+cached=%d output=50", settled, bound[0])
	}

	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 {
		t.Fatalf("GET = %#v err=%#v, want completed with 1 result", got, apiErr)
	}
	wantPrompt := int(bound[0])
	wantCompletion := 50
	if got.Usage == nil ||
		got.Usage.PromptTokens != wantPrompt ||
		got.Usage.CompletionTokens != wantCompletion ||
		got.Usage.TotalTokens != wantPrompt+wantCompletion {
		t.Fatalf("batch usage = %#v, want PromptTokens=%d CompletionTokens=%d TotalTokens=%d",
			got.Usage, wantPrompt, wantCompletion, wantPrompt+wantCompletion)
	}
	// The request's own result keeps what the provider reported.
	if got.Results[0].Response == nil {
		t.Fatalf("result[0] response is nil")
	}
	resBody, _ := got.Results[0].Response.Body.(map[string]any)
	resUsage, _ := resBody["usage"].(map[string]any)
	if intValue(resUsage, "prompt_tokens") != 999999 || intValue(resUsage, "completion_tokens") != 250 {
		t.Fatalf("result[0] body usage = %#v, want provider-reported prompt=999999 completion=250", resUsage)
	}
}

// C8: Opaque 42-character grant_<uuid> grant ids are accepted, recorded, run,
// and settled verbatim while characters outside [A-Za-z0-9_-] are refused;
// order ids are distinct across batches and stable when read back from storage.
func TestAuctionWorkerC8Identifiers(t *testing.T) {
	t.Parallel()

	t.Run("grant_uuid_42_chars_accepted_recorded_run_and_settled_and_bad_chars_refused", func(t *testing.T) {
		t.Parallel()

		const grantID = "grant_550e8400-e29b-41d4-a716-446655440000"
		if len(grantID) != 42 {
			t.Fatalf("len(%q) = %d, want 42", grantID, len(grantID))
		}
		if !validAuctionGrantID(grantID) {
			t.Fatalf("validAuctionGrantID(%q) = false, want true", grantID)
		}
		for _, bad := range []string{
			"",
			"../bad/id",
			"grant/slash",
			"grant.dot",
			"grant space",
			"grant:colon",
			"grant_null\x00byte",
			"grant_unicode_\u00e9",
			strings.Repeat("a", 129),
		} {
			if validAuctionGrantID(bad) {
				t.Fatalf("validAuctionGrantID(%q) = true, want false", bad)
			}
		}

		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, makeNItemPoolBody(1))
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant/invalid/path", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
					{GrantID: grantID, OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		// Recorded under exact grant id and done in the finished job.
		grant, err := h.service.getAuctionGrantRecord(t.Context(), created.ID, grantID)
		if err != nil {
			t.Fatalf("getAuctionGrantRecord(%q): %v", grantID, err)
		}
		if grant.GrantID != grantID || auctionGrantState(t, h, created.ID, grantID) != auctionGrantStateDone {
			t.Fatalf("grant = %#v state=%q, want id=%q done", grant, auctionGrantState(t, h, created.ID, grantID), grantID)
		}
		// Executed under exact grant id (invalid id skipped).
		if len(h.grantExec.calls) != 1 || h.grantExec.calls[0].grant.GrantID != grantID {
			t.Fatalf("ExecuteGranted calls = %#v, want single call with grant_id=%q", h.grantExec.calls, grantID)
		}
		// Settled under exact grant id.
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].GrantID != grantID || h.grants.settleReqs[0].DeliveredQuantity != 1 {
			t.Fatalf("settle reqs = %#v, want single settle with grant_id=%q delivered=1", h.grants.settleReqs, grantID)
		}
	})

	t.Run("two_batches_get_distinct_order_ids_and_order_id_persists_in_storage", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		b1 := h.createPoolBatch(t, makeNItemPoolBody(1))
		b2 := h.createPoolBatch(t, makeNItemPoolBody(1))

		if b1.ID == b2.ID {
			t.Fatalf("two batches got identical batch ids: %q", b1.ID)
		}
		if b1.Pool == nil || b2.Pool == nil {
			t.Fatalf("missing Pool block: b1=%#v b2=%#v", b1, b2)
		}
		if b1.Pool.OrderID == b2.Pool.OrderID {
			t.Fatalf("two batches got identical order ids: %q", b1.Pool.OrderID)
		}
		if b1.Pool.OrderID != auctionOrderIDForBatch(b1.ID) || b2.Pool.OrderID != auctionOrderIDForBatch(b2.ID) {
			t.Fatalf("order ids do not match auctionOrderIDForBatch: b1=%q/%q b2=%q/%q",
				b1.ID, b1.Pool.OrderID, b2.ID, b2.Pool.OrderID)
		}

		// Read back directly from stored active job object.
		stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(b1.ID))
		if err != nil {
			t.Fatalf("Get stored active job: %v", err)
		}
		aj, err := decodeAuctionJob(stored.Data)
		if err != nil {
			t.Fatalf("decodeAuctionJob: %v", err)
		}
		if aj.OrderID != b1.Pool.OrderID {
			t.Fatalf("stored order_id = %q, want %q", aj.OrderID, b1.Pool.OrderID)
		}

		// Read back through a fresh Service on the same store (simulating restart).
		freshSvc, err := New(Options{
			Store:         h.store,
			Protector:     h.protector,
			Keys:          allowKeys{"sk-tr-owner": true},
			Executor:      &fakeOrdinaryExecutor{},
			PollInterval:  time.Hour,
			LeaseDuration: 2 * time.Minute,
			Now:           h.clock.Now,
			Auction: &AuctionOptions{
				Orders:   &fakeAuctionOrders{},
				Grants:   &fakeAuctionGrants{},
				Executor: &fakeAuctionGrantExecutor{},
				Route:    trustedrouter.ConfidentialAuctionRoute,
			},
		})
		if err != nil {
			t.Fatalf("New freshSvc: %v", err)
		}
		got, apiErr := getBatchForTest(t.Context(), freshSvc, "sk-tr-owner", b1.ID)
		if apiErr != nil || got.Pool == nil || got.Pool.OrderID != b1.Pool.OrderID {
			t.Fatalf("GET on fresh Service = %#v err=%#v, want order_id=%q", got, apiErr, b1.Pool.OrderID)
		}
	})
}

// C9: Covers gaps in min_privacy coverage: Service.Create refuses bad values
// with 400 (no store/register calls), absent/explicit confidential survives a
// worker restart on a new Service, and min_privacy="open" never relaxes grant
// execution beyond the compiled confidential route list.
func TestAuctionWorkerC9MinPrivacy(t *testing.T) {
	t.Parallel()

	t.Run("bad_min_privacy_refused_at_service_create_with_400", func(t *testing.T) {
		t.Parallel()
		for _, badJSON := range []string{`"Open"`, `"any"`, `""`, `123`} {
			t.Run(badJSON, func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t)
				raw := fmt.Sprintf(`{
					"endpoint": "/v1/chat/completions",
					"model": "professional",
					"pool": {"max_price": "85%%", "finish_within": "4h", "min_privacy": %s},
					"requests": [{"custom_id": "r0", "body": {"messages": [{"role": "user", "content": "hi"}]}}]
				}`, badJSON)
				_, apiErr := h.service.Create(t.Context(), "sk-tr-owner", []byte(raw))
				if apiErr == nil || apiErr.Status != http.StatusBadRequest || apiErr.Param != "pool.min_privacy" {
					t.Fatalf("Create(%s) err = %#v, want 400 param=pool.min_privacy", badJSON, apiErr)
				}
				if len(h.store.snapshotOps()) != 0 {
					t.Fatalf("store touched on bad min_privacy: %#v", h.store.snapshotOps())
				}
				if h.orders.totalCalls() != 0 {
					t.Fatalf("orders/register called %d times on bad min_privacy", h.orders.totalCalls())
				}
			})
		}
	})

	t.Run("confidential_min_privacy_read_from_store_after_restart_for_spot_fallback", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name     string
			poolJSON string
		}{
			{"absent_defaults_confidential", `{"max_price":"85%","finish_within":"4h","on_deadline":"spot"}`},
			{"explicit_confidential", `{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t)
				raw := fmt.Sprintf(`{
					"endpoint": "/v1/chat/completions",
					"model": "professional",
					"pool": %s,
					"requests": [{"custom_id": "spot-0", "body": {"messages": [{"role": "user", "content": "after restart"}]}}]
				}`, tc.poolJSON)
				created := h.createPoolBatch(t, []byte(raw))

				// Restart worker as a brand-new Service on the same store after deadline.
				h.clock.Advance(5 * time.Hour)
				ordExec := &fakeOrdinaryExecutor{}
				orders := &fakeAuctionOrders{
					statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
						return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
					},
				}
				restarted, err := New(Options{
					Store:         h.store,
					Protector:     h.protector,
					Keys:          allowKeys{"sk-tr-owner": true},
					Executor:      ordExec,
					WorkerID:      "restarted-confidential-worker",
					Concurrency:   1,
					JobWorkers:    1,
					PollInterval:  time.Hour,
					LeaseDuration: 2 * time.Minute,
					Now:           h.clock.Now,
					Auction: &AuctionOptions{
						Orders:   orders,
						Grants:   &fakeAuctionGrants{},
						Executor: &fakeAuctionGrantExecutor{},
						Route:    trustedrouter.ConfidentialAuctionRoute,
					},
				})
				if err != nil {
					t.Fatalf("New restarted: %v", err)
				}
				restarted.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
				restarted.auctionRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }

				runAuctionTickAndWait(t.Context(), restarted)

				if len(ordExec.calls) != 1 {
					t.Fatalf("ordinary executor calls = %d, want 1", len(ordExec.calls))
				}
				var sent map[string]any
				if err := json.Unmarshal(ordExec.calls[0].body, &sent); err != nil {
					t.Fatalf("unmarshal spot body: %v", err)
				}
				wantProv := map[string]any{"min_privacy": "confidential"}
				if !reflect.DeepEqual(sent["provider"], wantProv) {
					t.Fatalf("spot provider after restart = %#v, want %#v", sent["provider"], wantProv)
				}
				got, apiErr := getBatchForTest(t.Context(), restarted, "sk-tr-owner", created.ID)
				if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 {
					t.Fatalf("GET = %#v err=%#v, want completed with 1 result", got, apiErr)
				}
			})
		}
	})

	t.Run("open_min_privacy_still_enforces_compiled_confidential_route_list_for_grants", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		raw := []byte(`{
			"endpoint": "/v1/chat/completions",
			"model": "professional",
			"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot", "min_privacy": "open"},
			"requests": [{"custom_id": "r0", "body": {"messages": [{"role": "user", "content": "hi"}]}}]
		}`)
		created := h.createPoolBatch(t, raw)
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:  "grant_c9_non_conf",
						OrderID:  orderID,
						Quantity: 1,
						Model:    "openai/gpt-4o",
						Provider: "openai",
					},
					{
						GrantID:  "grant_c9_conf",
						OrderID:  orderID,
						Quantity: 1,
						Model:    "moonshotai/kimi-k3",
						Provider: "chutes",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 || h.grantExec.calls[0].grant.GrantID != "grant_c9_conf" {
			t.Fatalf("ExecuteGranted calls = %#v, want only confidential grant_c9_conf", h.grantExec.calls)
		}
		if len(h.grants.settleReqs) != 2 {
			t.Fatalf("settle reqs = %#v, want 2", h.grants.settleReqs)
		}
		if h.grants.settleReqs[0].GrantID != "grant_c9_non_conf" || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("non-confidential grant settle = %#v, want delivered=0", h.grants.settleReqs[0])
		}
		if h.grants.settleReqs[1].GrantID != "grant_c9_conf" || h.grants.settleReqs[1].DeliveredQuantity != 1 {
			t.Fatalf("confidential grant settle = %#v, want delivered=1", h.grants.settleReqs[1])
		}
	})
}

// C10: Audit fixes for edge cases across the worker:
//  1. A ready order still listed past ExpiresAt hands off to deadline fallback
//     instead of starving processAuctionDeadline while a failing item loops.
//  2. claimAndRunAuctionGrants stops claiming new rounds once ExpiresAt passes
//     during ready-order execution.
//  3. In processAuctionDeadline, a definite refusal on grants/claim (e.g. 409
//     order_closed) allows deadline fallback to proceed instead of looping
//     forever, while transient 503 still retries later.
//  4. An HTTP 400 with body {"error": null} stores a non-nil final error so the
//     item is finished and never re-executed on later grants.
//  5. Duplicate grant ids in one grants/claim response are handled once.
func TestAuctionWorkerC10AuditFixes(t *testing.T) {
	t.Parallel()

	t.Run("ready_order_past_deadline_hands_off_to_deadline_fallback", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(1))
		orderID := created.Pool.OrderID

		// Keep listing the order in orders/ready even after its deadline.
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
		}
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{
				Authorized: true, Failed: true, ProviderAttempts: 1, ProviderRawStatus: 503, ProviderFailed: true,
			}, nil
		}

		// Run tick 1 at t=0 so lastScan is set (next scan won't fire for 60s).
		var preDeadlineClaims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if preDeadlineClaims.Add(1) == 1 {
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{{
						GrantID: "grant_c10_pre", OrderID: orderID, Quantity: 1,
						Model: "moonshotai/kimi-k3", Provider: "chutes",
					}},
				}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		runAuctionTickAndWait(t.Context(), h.service)

		// Advance clock to right before deadline and trigger a scan, then cross
		// ExpiresAt within ScanInterval so ONLY processAuctionReadyOrder runs.
		h.clock.Advance(4*time.Hour - 10*time.Second)
		runAuctionTickAndWait(t.Context(), h.service)

		h.clock.Advance(20 * time.Second) // 10s past ExpiresAt, only 20s since lastScan
		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.ordExec.calls) != 1 {
			t.Fatalf("spot fallback calls = %d, want 1", len(h.ordExec.calls))
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 {
			t.Fatalf("GET = %#v err=%#v, want completed via spot fallback", got, apiErr)
		}
	})

	t.Run("claim_loop_stops_at_deadline_in_ready_order", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(1))
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claimRounds atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			n := claimRounds.Add(1)
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: fmt.Sprintf("grant_c10_round_%d", n), OrderID: orderID, Quantity: 1,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			// Advance clock past ExpiresAt during the first failing grant.
			h.clock.Advance(5 * time.Hour)
			return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{
				Authorized: true, Failed: true, ProviderAttempts: 1, ProviderRawStatus: 503, ProviderFailed: true,
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if got := claimRounds.Load(); got != 1 {
			t.Fatalf("claim rounds = %d, want 1 (must stop claiming once deadline passes)", got)
		}
	})

	t.Run("deadline_drain_claim_definite_refusal_proceeds_to_fallback_while_503_retries", func(t *testing.T) {
		t.Parallel()

		t.Run("409_order_closed_proceeds_to_spot_fallback", func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			h.clock.Advance(5 * time.Hour)
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
			}
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "order_closed", Message: "order expired"}
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.ordExec.calls) != 1 {
				t.Fatalf("spot fallback calls = %d, want 1", len(h.ordExec.calls))
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 {
				t.Fatalf("GET = %#v err=%#v, want completed", got, apiErr)
			}
		})

		t.Run("503_transient_defers_without_premature_spot_fallback", func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			h.clock.Advance(5 * time.Hour)
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
			}
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "database_overloaded", Message: "retry"}
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.ordExec.calls) != 0 {
				t.Fatalf("spot fallback calls = %d, want 0 on transient claim 503", len(h.ordExec.calls))
			}
			if _, exists := h.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; exists {
				t.Fatalf("batch must not finish while drain claim failed transiently")
			}
		})
	})

	t.Run("null_error_field_in_400_body_still_finishes_item_once", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(1))
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_c10_null_err", OrderID: orderID, Quantity: 1,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusBadRequest, "", []byte(`{"error": null}`), trustedrouter.AuctionGrantOutcome{
				Authorized:        true,
				Failed:            true,
				ProviderAttempts:  1,
				ProviderRawStatus: http.StatusBadRequest,
				ProviderFailed:    true,
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
			t.Fatalf("settle reqs = %#v, want delivered=1", h.grants.settleReqs)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 || got.Results[0].Error == nil {
			t.Fatalf("GET = %#v err=%#v, want completed with non-nil item error", got, apiErr)
		}
	})

	t.Run("duplicate_grant_id_in_single_claim_handled_once", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(1))
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			dup := trustedrouter.AuctionClaimedGrant{
				GrantID: "grant_c10_dup", OrderID: orderID, Quantity: 1,
				Model: "moonshotai/kimi-k3", Provider: "chutes",
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{dup, dup},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
			t.Fatalf("settle reqs = %#v, want single settle with delivered=1", h.grants.settleReqs)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 {
			t.Fatalf("GET = %#v err=%#v, want completed with 1 result", got, apiErr)
		}
	})
}
