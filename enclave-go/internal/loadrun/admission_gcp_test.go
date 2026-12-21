//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

type admissionFixture struct {
	pf         *prepareFixture
	batch      Batch
	bootNow    sample
	boot       Boot
	binding    Binding
	permit     Permission
	handoffs   int
	beforeSend func(context.Context) error
	onExchange func(context.Context)
}

func newAdmissionFixture(t *testing.T) *admissionFixture {
	t.Helper()
	pf := newPrepareFixture(t)
	batch := Batch{
		Run:      pf.permit.Run,
		BatchID:  pf.x.j.BatchID,
		Kind:     pf.x.j.Kind,
		Quantity: pf.x.j.Quantity,
		Shape:    pf.x.j.Shape,
	}
	af := &admissionFixture{
		pf:      pf,
		batch:   batch,
		bootNow: pf.x.f.now,
		permit:  pf.permit,
	}
	boot, err := newBoot(pf.x.f.boot.BootID, Source{
		Lookup: func(ownerHash, batchID string) (Admission, error) {
			if ownerHash != af.batch.Run.OwnerHash || batchID != af.batch.BatchID {
				return Admission{}, ErrDenied
			}
			return Admission{TestWorkspace: true, Batch: af.batch}, nil
		},
		Permission: func(bootID string) (Permission, error) {
			if bootID != af.permit.BootID {
				return Permission{}, ErrDenied
			}
			return af.permit, nil
		},
	}, func() sample { return af.bootNow })
	if err != nil {
		t.Fatal(err)
	}
	binding, err := boot.Bind(batch)
	if err != nil {
		t.Fatal(err)
	}
	af.boot = boot
	af.binding = binding
	baseExchange := pf.c.state.exchange
	pf.c.state.exchange = func(ctx context.Context, req ClassificationRequest) (ClassificationReply, error) {
		if af.beforeSend != nil {
			if err := af.beforeSend(ctx); err != nil {
				return ClassificationReply{}, err
			}
		}
		if err := sendcheck.Check(ctx); err != nil {
			return ClassificationReply{}, err
		}
		if af.onExchange != nil {
			af.onExchange(ctx)
		}
		af.handoffs++
		return baseExchange(ctx, req)
	}
	return af
}

func callBoundAdmission(b Binding, op string, ctx context.Context, c Classifier, j JobIdentity, permit Permission, pin JobPin, frame []byte, expiresAt int64) error {
	if op == confirmOperation {
		return b.ConfirmJob(ctx, c, j, permit, pin, frame, expiresAt)
	}
	return b.PrepareJob(ctx, c, j, permit, pin, frame, expiresAt)
}

func TestBoundAdmissionValidAndNoRetry(t *testing.T) {
	for _, op := range []string{prepareOperation, confirmOperation} {
		t.Run(op+"/valid", func(t *testing.T) {
			af := newAdmissionFixture(t)
			copyFrame := bytes.Clone(af.pf.frame)
			err := callBoundAdmission(af.binding, op, checkedContext(t), af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
			if err != nil || af.handoffs != 1 || af.pf.calls != 1 || !bytes.Equal(af.pf.frame, copyFrame) {
				t.Fatalf("%s failed: err=%v handoffs=%d calls=%d", op, err, af.handoffs, af.pf.calls)
			}
			if !strings.Contains(af.pf.req.Body, `"operation":"`+op+`"`) ||
				!strings.Contains(af.pf.req.Body, `"batch_id":"`+af.pf.x.j.BatchID+`"`) ||
				!strings.Contains(af.pf.req.Body, `"boot_id":"`+af.pf.x.f.boot.BootID+`"`) ||
				!strings.Contains(af.pf.req.Body, `"sequence":1`) ||
				af.pf.reply.Status != 200 || len(af.pf.reply.Proofs) != 1 {
				t.Fatalf("unexpected %s wire exchange: req=%s reply=%+v", op, af.pf.req.Body, af.pf.reply)
			}
		})

		t.Run(op+"/no-retry", func(t *testing.T) {
			af := newAdmissionFixture(t)
			af.pf.after = func(*ClassificationReply) error { return errors.New("lost reply") }
			err := callBoundAdmission(af.binding, op, checkedContext(t), af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
			refusedPrepare(t, err, ErrDenied)
			if af.handoffs != 1 || af.pf.calls != 1 {
				t.Fatalf("expected single failed attempt, got handoffs=%d calls=%d", af.handoffs, af.pf.calls)
			}
		})

		t.Run(op+"/record-check-preserved", func(t *testing.T) {
			af := newAdmissionFixture(t)
			af.pf.pin.Digest[0] ^= 1
			err := callBoundAdmission(af.binding, op, checkedContext(t), af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
			refusedPrepare(t, err, ErrRecord)
			if af.handoffs != 0 || af.pf.calls != 0 {
				t.Fatalf("unexpected exchange on bad pin: handoffs=%d calls=%d", af.handoffs, af.pf.calls)
			}
		})
	}
}

func TestBoundAdmissionEarlyRefusal(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*testing.T, *admissionFixture) (context.Context, Binding, Classifier)
	}{
		{
			name: "absent parent check",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				return t.Context(), af.binding, af.pf.c
			},
		},
		{
			name: "nil context",
			setup: func(_ *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				return nil, af.binding, af.pf.c
			},
		},
		{
			name: "revoked parent check",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				ctx := sendcheck.With(t.Context(), func() error { return ErrDenied })
				return ctx, af.binding, af.pf.c
			},
		},
		{
			name: "canceled parent context",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				ctx, cancel := context.WithCancel(checkedContext(t))
				cancel()
				return ctx, af.binding, af.pf.c
			},
		},
		{
			name: "missing binding",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				return checkedContext(t), Binding{}, af.pf.c
			},
		},
		{
			name: "zero classifier",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				return checkedContext(t), af.binding, Classifier{}
			},
		},
		{
			name: "stopped binding",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.boot.Stop()
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "wrong owner",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.pf.x.j.OwnerHash = strings.Repeat("c", 64)
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "wrong quantity",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.pf.x.j.Quantity++
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "wrong shape",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.pf.x.j.Shape.Job = "other"
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "wrong endpoint",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.pf.x.j.Endpoint = "/v1/messages"
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "wrong model",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.pf.x.j.Model = "example/native"
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "non-empty order",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.pf.x.j.OrderID = "pool_" + strings.Repeat("a", 32)
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "pool job with pool binding",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				poolJob := exampleJob(t, "pool", false)
				poolBatch := Batch{
					Run:      af.pf.permit.Run,
					BatchID:  poolJob.j.BatchID,
					Kind:     poolJob.j.Kind,
					Quantity: poolJob.j.Quantity,
					Shape:    poolJob.j.Shape,
				}
				af.batch = poolBatch
				poolBinding, err := af.boot.Bind(poolBatch)
				if err != nil {
					t.Fatal(err)
				}
				af.pf.x.j = poolJob.j
				return checkedContext(t), poolBinding, af.pf.c
			},
		},
		{
			name: "forged invalid binding",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				invalid := af.batch
				invalid.Shape.MaxTokens = 1
				af.pf.x.j.Shape = invalid.Shape
				return checkedContext(t), Binding{boot: af.boot, batch: invalid}, af.pf.c
			},
		},
		{
			name: "same-run different job",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				otherBatch := af.batch
				otherBatch.BatchID = "batch_" + strings.Repeat("9", 32)
				if otherBatch.BatchID == af.batch.BatchID {
					otherBatch.BatchID = "batch_" + strings.Repeat("8", 32)
				}
				af.batch = otherBatch
				otherBinding, err := af.boot.Bind(otherBatch)
				if err != nil {
					t.Fatal(err)
				}
				return checkedContext(t), otherBinding, af.pf.c
			},
		},
		{
			name: "mismatched boot permit matches classifier",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				otherBootID := strings.Repeat("e", 32)
				otherPermit := af.pf.permit
				otherPermit.BootID = otherBootID
				otherBoot, err := newBoot(otherBootID, Source{
					Lookup: func(ownerHash, batchID string) (Admission, error) {
						if ownerHash != af.batch.Run.OwnerHash || batchID != af.batch.BatchID {
							return Admission{}, ErrDenied
						}
						return Admission{TestWorkspace: true, Batch: af.batch}, nil
					},
					Permission: func(bootID string) (Permission, error) {
						if bootID != otherBootID {
							return Permission{}, ErrDenied
						}
						return otherPermit, nil
					},
				}, func() sample { return af.bootNow })
				if err != nil {
					t.Fatal(err)
				}
				otherBinding, err := otherBoot.Bind(af.batch)
				if err != nil {
					t.Fatal(err)
				}
				return checkedContext(t), otherBinding, af.pf.c
			},
		},
		{
			name: "mismatched boot permit matches binding",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				otherBootID := strings.Repeat("e", 32)
				otherPermit := af.pf.permit
				otherPermit.BootID = otherBootID
				otherBoot, err := newBoot(otherBootID, Source{
					Lookup: func(ownerHash, batchID string) (Admission, error) {
						if ownerHash != af.batch.Run.OwnerHash || batchID != af.batch.BatchID {
							return Admission{}, ErrDenied
						}
						return Admission{TestWorkspace: true, Batch: af.batch}, nil
					},
					Permission: func(bootID string) (Permission, error) {
						if bootID != otherBootID {
							return Permission{}, ErrDenied
						}
						return otherPermit, nil
					},
				}, func() sample { return af.bootNow })
				if err != nil {
					t.Fatal(err)
				}
				otherBinding, err := otherBoot.Bind(af.batch)
				if err != nil {
					t.Fatal(err)
				}
				af.pf.permit = otherPermit
				return checkedContext(t), otherBinding, af.pf.c
			},
		},
		{
			name: "mismatched classifier boot",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				otherC, _ := af.pf.x.replacement(t)
				otherC.state.exchange = func(context.Context, ClassificationRequest) (ClassificationReply, error) {
					af.pf.calls++
					return ClassificationReply{}, ErrDenied
				}
				return checkedContext(t), af.binding, otherC
			},
		},
		{
			name: "stale permission renewed with later deadline",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.permit.Sequence++
				af.permit.ValidUntil = af.pf.permit.Run.WorkDeadline
				if err := af.boot.Renew(); err != nil {
					t.Fatal(err)
				}
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "stale permission renewed with same deadline",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.permit.Sequence++
				if err := af.boot.Renew(); err != nil {
					t.Fatal(err)
				}
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "stale permission renewed with shorter deadline",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.permit.Sequence++
				af.permit.ValidUntil = 30
				if err := af.boot.Renew(); err != nil {
					t.Fatal(err)
				}
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "local wall reached expiry while classifier lags",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.bootNow.wall = time.Unix(25, 0).UTC()
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "local monotonic floor reached expiry while classifier lags",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.bootNow = sample{wall: time.Unix(19, 0).UTC(), elapsed: 5 * time.Second}
				return checkedContext(t), af.binding, af.pf.c
			},
		},
		{
			name: "local monotonic clock reversed",
			setup: func(t *testing.T, af *admissionFixture) (context.Context, Binding, Classifier) {
				af.bootNow.elapsed = -1
				return checkedContext(t), af.binding, af.pf.c
			},
		},
	}

	for _, op := range []string{prepareOperation, confirmOperation} {
		for _, tc := range cases {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				af := newAdmissionFixture(t)
				ctx, b, c := tc.setup(t, af)
				err := callBoundAdmission(b, op, ctx, c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if af.handoffs != 0 || af.pf.calls != 0 {
					t.Fatalf("unexpected exchange: handoffs=%d calls=%d", af.handoffs, af.pf.calls)
				}
			})
		}
	}
}

func TestBoundAdmissionTransportSendCheck(t *testing.T) {
	cases := []string{
		"boot-wall-expired",
		"boot-monotonic-floor-expired",
		"boot-renewed-later-deadline",
		"boot-stopped",
		"parent-sendcheck-revoked",
		"parent-canceled",
	}

	for _, op := range []string{prepareOperation, confirmOperation} {
		for _, name := range cases {
			t.Run(op+"/"+name, func(t *testing.T) {
				af := newAdmissionFixture(t)
				allowParent := true
				baseCtx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx := sendcheck.With(baseCtx, func() error {
					if !allowParent {
						return ErrDenied
					}
					return nil
				})
				reached := false
				af.beforeSend = func(context.Context) error {
					reached = true
					switch name {
					case "boot-wall-expired":
						af.bootNow.wall = time.Unix(25, 0).UTC()
					case "boot-monotonic-floor-expired":
						af.bootNow = sample{wall: time.Unix(19, 0).UTC(), elapsed: 5 * time.Second}
					case "boot-renewed-later-deadline":
						af.permit.Sequence++
						af.permit.ValidUntil = af.pf.permit.Run.WorkDeadline
						if err := af.boot.Renew(); err != nil {
							t.Fatal(err)
						}
					case "boot-stopped":
						af.boot.Stop()
					case "parent-sendcheck-revoked":
						allowParent = false
					case "parent-canceled":
						cancel()
					}
					return nil
				}
				err := callBoundAdmission(af.binding, op, ctx, af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if !reached {
					t.Fatal("did not reach transport send check")
				}
				if af.handoffs != 0 || af.pf.calls != 0 {
					t.Fatalf("transport handed off after revocation: handoffs=%d calls=%d", af.handoffs, af.pf.calls)
				}
			})
		}
	}
}

func TestBoundAdmissionSignedReplyCannotSurviveRevocation(t *testing.T) {
	afterCases := []string{
		"boot-stopped",
		"boot-renewed-later-deadline",
		"boot-renewed-same-deadline",
		"boot-renewed-shorter-deadline",
		"boot-wall-expired",
		"boot-monotonic-floor-expired",
		"boot-monotonic-reversed",
		"parent-sendcheck-revoked",
		"parent-canceled",
	}

	for _, op := range []string{prepareOperation, confirmOperation} {
		for _, name := range afterCases {
			t.Run(op+"/after-reply/"+name, func(t *testing.T) {
				af := newAdmissionFixture(t)
				allowParent := true
				baseCtx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx := sendcheck.With(baseCtx, func() error {
					if !allowParent {
						return ErrDenied
					}
					return nil
				})
				af.pf.after = func(*ClassificationReply) error {
					switch name {
					case "boot-stopped":
						af.boot.Stop()
					case "boot-renewed-later-deadline":
						af.permit.Sequence++
						af.permit.ValidUntil = af.pf.permit.Run.WorkDeadline
						if err := af.boot.Renew(); err != nil {
							t.Fatal(err)
						}
					case "boot-renewed-same-deadline":
						af.permit.Sequence++
						if err := af.boot.Renew(); err != nil {
							t.Fatal(err)
						}
					case "boot-renewed-shorter-deadline":
						af.permit.Sequence++
						af.permit.ValidUntil = 30
						if err := af.boot.Renew(); err != nil {
							t.Fatal(err)
						}
					case "boot-wall-expired":
						af.bootNow.wall = time.Unix(25, 0).UTC()
					case "boot-monotonic-floor-expired":
						af.bootNow = sample{wall: time.Unix(19, 0).UTC(), elapsed: 5 * time.Second}
					case "boot-monotonic-reversed":
						af.bootNow.elapsed = -1
					case "parent-sendcheck-revoked":
						allowParent = false
					case "parent-canceled":
						cancel()
					}
					return nil
				}
				err := callBoundAdmission(af.binding, op, ctx, af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if af.handoffs != 1 || af.pf.calls != 1 || af.pf.reply.Status != 200 || len(af.pf.reply.Proofs) != 1 {
					t.Fatalf("expected signed reply to be obtained before refusal: handoffs=%d calls=%d reply=%+v",
						af.handoffs, af.pf.calls, af.pf.reply)
				}
			})
		}

		for _, name := range []string{
			"boot-stopped",
			"boot-renewed-later-deadline",
			"boot-wall-expired",
			"classifier-expired-during-final-sendcheck",
		} {
			t.Run(op+"/post-prepare/"+name, func(t *testing.T) {
				af := newAdmissionFixture(t)
				afterReply := false
				af.pf.after = func(*ClassificationReply) error {
					afterReply = true
					return nil
				}
				postReplyReads := 0
				triggered := false
				origNow := af.pf.c.state.now
				af.pf.c.state.now = func() sample {
					s := origNow()
					if afterReply {
						postReplyReads++
						if postReplyReads == 2 && !triggered && name != "classifier-expired-during-final-sendcheck" {
							triggered = true
							switch name {
							case "boot-stopped":
								af.boot.Stop()
							case "boot-renewed-later-deadline":
								af.permit.Sequence++
								af.permit.ValidUntil = af.pf.permit.Run.WorkDeadline
								if err := af.boot.Renew(); err != nil {
									t.Fatal(err)
								}
							case "boot-wall-expired":
								af.bootNow.wall = time.Unix(25, 0).UTC()
							}
						}
					}
					return s
				}
				ctx := sendcheck.With(t.Context(), func() error {
					if name == "classifier-expired-during-final-sendcheck" && postReplyReads >= 2 && !triggered {
						triggered = true
						af.pf.x.f.now.wall = time.Unix(25, 0).UTC()
					}
					return nil
				})
				err := callBoundAdmission(af.binding, op, ctx, af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if !triggered {
					t.Fatal("did not reach post-prepareManaged recheck")
				}
				if af.handoffs != 1 || af.pf.calls != 1 || af.pf.reply.Status != 200 || len(af.pf.reply.Proofs) != 1 {
					t.Fatalf("expected signed reply to be obtained before refusal: handoffs=%d calls=%d reply=%+v",
						af.handoffs, af.pf.calls, af.pf.reply)
				}
			})
		}
	}
}

func TestBoundAdmissionCancellationAndTimeoutCap(t *testing.T) {
	for _, op := range []string{prepareOperation, confirmOperation} {
		t.Run(op+"/cancellation-preserved", func(t *testing.T) {
			af := newAdmissionFixture(t)
			parentCtx, cancel := context.WithCancel(checkedContext(t))
			defer cancel()
			sawCanceled := false
			af.onExchange = func(ctx context.Context) {
				cancel()
				select {
				case <-ctx.Done():
					sawCanceled = ctx.Err() == context.Canceled
				default:
					t.Fatal("exchange context did not observe parent cancellation")
				}
			}
			err := callBoundAdmission(af.binding, op, parentCtx, af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
			refusedPrepare(t, err, ErrDenied)
			if !sawCanceled || af.handoffs != 1 || af.pf.calls != 1 {
				t.Fatalf("expected cancellation during single exchange: sawCanceled=%v handoffs=%d calls=%d",
					sawCanceled, af.handoffs, af.pf.calls)
			}
		})

		for _, tc := range []struct {
			name  string
			setup func(*testing.T, *admissionFixture) (context.Context, time.Duration, time.Time)
		}{
			{
				name: "boot wall tighter than classifier",
				setup: func(t *testing.T, af *admissionFixture) (context.Context, time.Duration, time.Time) {
					af.bootNow.wall = time.Unix(23, 0).UTC()
					return checkedContext(t), 2 * time.Second, time.Time{}
				},
			},
			{
				name: "boot monotonic floor tighter than classifier",
				setup: func(t *testing.T, af *admissionFixture) (context.Context, time.Duration, time.Time) {
					af.bootNow = sample{wall: time.Unix(19, 0).UTC(), elapsed: 3 * time.Second}
					return checkedContext(t), 2 * time.Second, time.Time{}
				},
			},
			{
				name: "boot permitLimit tighter than expiry",
				setup: func(t *testing.T, af *admissionFixture) (context.Context, time.Duration, time.Time) {
					af.boot.state.permitLimit = 2 * time.Second
					return checkedContext(t), 2 * time.Second, time.Time{}
				},
			},
			{
				name: "parent deadline tighter than boot and classifier",
				setup: func(t *testing.T, af *admissionFixture) (context.Context, time.Duration, time.Time) {
					ctx, cancel := context.WithTimeout(checkedContext(t), time.Second)
					t.Cleanup(cancel)
					deadline, ok := ctx.Deadline()
					if !ok {
						t.Fatal("missing parent deadline")
					}
					return ctx, time.Second, deadline
				},
			},
			{
				name: "classifier tighter than boot",
				setup: func(t *testing.T, af *admissionFixture) (context.Context, time.Duration, time.Time) {
					af.pf.x.f.now.wall = time.Unix(23, 0).UTC()
					return checkedContext(t), 2 * time.Second, time.Time{}
				},
			},
		} {
			t.Run(op+"/"+tc.name, func(t *testing.T) {
				af := newAdmissionFixture(t)
				ctx, wantMax, parentDeadline := tc.setup(t, af)
				checked := false
				af.onExchange = func(exchangeCtx context.Context) {
					checked = true
					deadline, ok := exchangeCtx.Deadline()
					if !ok {
						t.Fatal("missing exchange deadline")
					}
					rem := time.Until(deadline)
					if rem <= 0 || rem > wantMax {
						t.Fatalf("deadline remaining %v outside (0, %v]", rem, wantMax)
					}
					if !parentDeadline.IsZero() && deadline.After(parentDeadline) {
						t.Fatalf("exchange deadline %v exceeded parent deadline %v", deadline, parentDeadline)
					}
				}
				err := callBoundAdmission(af.binding, op, ctx, af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
				if err != nil || !checked || af.handoffs != 1 || af.pf.calls != 1 {
					t.Fatalf("timeout cap test failed: err=%v checked=%v handoffs=%d calls=%d",
						err, checked, af.handoffs, af.pf.calls)
				}
			})
		}
	}
}

func TestBoundAdmissionFinalBudgetCheckAfterClassifierObserve(t *testing.T) {
	cases := []string{
		"boot-wall-expired",
		"boot-monotonic-floor-expired",
		"boot-renewed-same-deadline",
		"boot-renewed-later-deadline",
	}

	for _, op := range []string{prepareOperation, confirmOperation} {
		for _, name := range cases {
			t.Run(op+"/"+name, func(t *testing.T) {
				af := newAdmissionFixture(t)
				afterReply := false
				af.pf.after = func(*ClassificationReply) error {
					afterReply = true
					return nil
				}
				postReplyReads := 0
				triggered := false
				origNow := af.pf.c.state.now
				af.pf.c.state.now = func() sample {
					s := origNow()
					if afterReply {
						postReplyReads++
						if postReplyReads == 3 && !triggered {
							triggered = true
							switch name {
							case "boot-wall-expired":
								af.bootNow.wall = time.Unix(25, 0).UTC()
							case "boot-monotonic-floor-expired":
								delta := time.Unix(25, 0).UTC().Sub(af.bootNow.wall)
								af.bootNow = sample{
									wall:    af.bootNow.wall.Add(-time.Second),
									elapsed: af.bootNow.elapsed + delta,
								}
							case "boot-renewed-same-deadline":
								af.permit.Sequence++
								if err := af.boot.Renew(); err != nil {
									t.Fatal(err)
								}
							case "boot-renewed-later-deadline":
								af.permit.Sequence++
								af.permit.ValidUntil = af.pf.permit.Run.WorkDeadline
								if err := af.boot.Renew(); err != nil {
									t.Fatal(err)
								}
							}
						}
					}
					return s
				}
				err := callBoundAdmission(af.binding, op, checkedContext(t), af.pf.c, af.pf.x.j, af.pf.permit, af.pf.pin, af.pf.frame, 25)
				refusedPrepare(t, err, ErrDenied)
				if !triggered || postReplyReads != 3 {
					t.Fatalf("expected hook on final classifier read (3), got triggered=%v reads=%d", triggered, postReplyReads)
				}
				if af.handoffs != 1 || af.pf.calls != 1 || af.pf.reply.Status != 200 || len(af.pf.reply.Proofs) != 1 {
					t.Fatalf("expected signed reply to be obtained before refusal: handoffs=%d calls=%d reply=%+v",
						af.handoffs, af.pf.calls, af.pf.reply)
				}
				if af.pf.x.f.now.wall.Unix() >= 25 {
					t.Fatalf("expected classifier clock to remain before expiry, got %v", af.pf.x.f.now.wall)
				}
				switch name {
				case "boot-wall-expired", "boot-monotonic-floor-expired":
					if af.binding.samePermission(af.pf.permit) != nil {
						t.Fatal("expected boot permission to remain valid while request expired")
					}
				case "boot-renewed-same-deadline", "boot-renewed-later-deadline":
					if af.binding.samePermission(af.permit) != nil {
						t.Fatal("expected renewed boot permission to remain valid")
					}
				}
			})
		}
	}
}

func TestBindingAdmissionBudget(t *testing.T) {
	t.Run("zero binding", func(t *testing.T) {
		var b Binding
		if got, ok := b.admissionBudget(Permission{}, 25); ok || got != 0 {
			t.Fatalf("expected zero binding refusal, got (%v, %v)", got, ok)
		}
	})

	t.Run("caps by expiresAt permitLimit and workLimit", func(t *testing.T) {
		af := newAdmissionFixture(t)
		wantExpiry := time.Unix(25, 0).UTC().Sub(af.bootNow.wall)
		got, ok := af.binding.admissionBudget(af.pf.permit, 25)
		if !ok || got != wantExpiry {
			t.Fatalf("expected (%v, true), got (%v, %v)", wantExpiry, got, ok)
		}

		af.boot.state.permitLimit = af.bootNow.elapsed + 2*time.Second
		got, ok = af.binding.admissionBudget(af.pf.permit, 25)
		if !ok || got != 2*time.Second {
			t.Fatalf("expected permitLimit cap (2s, true), got (%v, %v)", got, ok)
		}

		af.boot.state.workLimit = af.bootNow.elapsed + time.Second
		got, ok = af.binding.admissionBudget(af.pf.permit, 25)
		if !ok || got != time.Second {
			t.Fatalf("expected workLimit cap (1s, true), got (%v, %v)", got, ok)
		}
	})

	t.Run("refuses mismatch expiry and stopped", func(t *testing.T) {
		af := newAdmissionFixture(t)
		wrong := af.pf.permit
		wrong.Sequence++
		if got, ok := af.binding.admissionBudget(wrong, 25); ok || got != 0 {
			t.Fatalf("expected mismatched permit refusal, got (%v, %v)", got, ok)
		}

		if got, ok := af.binding.admissionBudget(af.pf.permit, af.bootNow.wall.Unix()); ok || got != 0 {
			t.Fatalf("expected expired request refusal, got (%v, %v)", got, ok)
		}

		delta := time.Unix(25, 0).UTC().Sub(af.bootNow.wall)
		af.bootNow = sample{
			wall:    af.bootNow.wall.Add(-time.Second),
			elapsed: af.bootNow.elapsed + delta,
		}
		if got, ok := af.binding.admissionBudget(af.pf.permit, 25); ok || got != 0 {
			t.Fatalf("expected monotonic floor expiry refusal, got (%v, %v)", got, ok)
		}

		af2 := newAdmissionFixture(t)
		af2.boot.Stop()
		if got, ok := af2.binding.admissionBudget(af2.pf.permit, 25); ok || got != 0 {
			t.Fatalf("expected stopped boot refusal, got (%v, %v)", got, ok)
		}
	})
}
