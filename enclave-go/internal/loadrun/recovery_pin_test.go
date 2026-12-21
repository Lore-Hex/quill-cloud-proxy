package loadrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func refusedPinnedRecovery(t *testing.T, result Classification, input []byte, pin JobPin, err error, want error) {
	t.Helper()
	refusedRecovery(t, result, input, err, want)
	if pin != (JobPin{}) {
		t.Fatal("returned a pin on refusal")
	}
}

func TestRecoverPinnedJobSuccess(t *testing.T) {
	rf := newRecoveryFixture(t)
	copyFrame := bytes.Clone(rf.frame)
	wantPin := JobPin{Format: RecordedRestricted, Digest: sha256.Sum256(rf.frame)}

	result, input, pin, err := rf.c.RecoverPinnedJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
	if err != nil {
		t.Fatalf("pinned recovery failed: %v", err)
	}
	if pin != wantPin {
		t.Fatal("unexpected recovered pin")
	}
	gotRun, ok := result.Restricted()
	if !ok || result.Ordinary() || gotRun != rf.run {
		t.Fatal("wrong recovered classification")
	}
	if !bytes.Equal(input, rf.x.input) {
		t.Fatal("unexpected recovered input")
	}
	if !bytes.Equal(rf.frame, copyFrame) {
		t.Fatal("frame was modified during recovery")
	}
	if rf.recoverCalls != 1 || rf.resumeCalls != 1 {
		t.Fatalf("expected exactly two exchanges, got recover=%d resume=%d", rf.recoverCalls, rf.resumeCalls)
	}
}

func TestRecoverPinnedJobWrongFrameDigest(t *testing.T) {
	for _, tc := range []struct {
		name       string
		want       error
		wantResume int
		setup      func(*recoveryFixture)
	}{
		{
			name:       "wrong digest reply",
			want:       ErrRecord,
			wantResume: 0,
			setup: func(rf *recoveryFixture) {
				rf.digest = strings.Repeat("1", 64)
			},
		},
		{
			name:       "mutated frame",
			want:       ErrRecord,
			wantResume: 0,
			setup: func(rf *recoveryFixture) {
				rf.frame = bytes.Clone(rf.frame)
				rf.frame[len(rf.frame)-1] ^= 1
			},
		},
		{
			name:       "frame mutated during recover",
			want:       ErrRecord,
			wantResume: 0,
			setup: func(rf *recoveryFixture) {
				rf.frame = bytes.Clone(rf.frame)
				rf.afterRecover = func(*ClassificationReply) error {
					rf.frame[0] ^= 1
					return nil
				}
			},
		},
		{
			name:       "frame mutated during resume",
			want:       ErrDenied,
			wantResume: 1,
			setup: func(rf *recoveryFixture) {
				rf.frame = bytes.Clone(rf.frame)
				rf.f.after = func(*ClassificationReply) error {
					rf.frame[0] ^= 1
					return nil
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			tc.setup(rf)
			result, input, pin, err := rf.c.RecoverPinnedJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
			refusedPinnedRecovery(t, result, input, pin, err, tc.want)
			if rf.recoverCalls != 1 || rf.resumeCalls != tc.wantResume {
				t.Fatalf("unexpected exchange counts: got recover=%d resume=%d, want 1/%d",
					rf.recoverCalls, rf.resumeCalls, tc.wantResume)
			}
		})
	}
}

func TestRecoverPinnedJobDeniedOrWrongResume(t *testing.T) {
	for name, setup := range map[string]func(*recoveryFixture){
		"ordinary": func(rf *recoveryFixture) {
			rf.f.ordinary = true
		},
		"wrong run": func(rf *recoveryFixture) {
			rf.f.edit = nil
		},
		"wrong workspace": func(rf *recoveryFixture) {
			rf.f.edit = func(b string) string {
				return strings.Replace(rf.x.f.edit(b), `"example"`, `"other"`, 1)
			}
		},
		"wrong generation": func(rf *recoveryFixture) {
			rf.f.edit = func(b string) string {
				return strings.Replace(rf.x.f.edit(b), `"generation":1`, `"generation":2`, 1)
			}
		},
		"wrong deadline": func(rf *recoveryFixture) {
			rf.f.edit = func(b string) string {
				return strings.Replace(rf.x.f.edit(b), `"work_deadline":40`, `"work_deadline":41`, 1)
			}
		},
		"missing proof": func(rf *recoveryFixture) {
			rf.f.after = func(r *ClassificationReply) error {
				r.Proofs = nil
				return nil
			}
		},
		"transport error": func(rf *recoveryFixture) {
			rf.f.after = func(*ClassificationReply) error {
				return errors.New("fixture resume error")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			setup(rf)
			result, input, pin, err := rf.c.RecoverPinnedJob(checkedContext(t), rf.x.j, rf.run, rf.frame, 25)
			refusedPinnedRecovery(t, result, input, pin, err, ErrDenied)
			if rf.recoverCalls != 1 || rf.resumeCalls != 1 {
				t.Fatalf("expected two exchanges, got recover=%d resume=%d", rf.recoverCalls, rf.resumeCalls)
			}
		})
	}
}

func TestRecoverPinnedJobLatePermissionChecks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *recoveryFixture) (context.Context, *bool)
	}{
		{
			name: "revoked during resume",
			setup: func(t *testing.T, rf *recoveryFixture) (context.Context, *bool) {
				triggered := false
				rf.f.after = func(*ClassificationReply) error {
					triggered = true
					return nil
				}
				ctx := sendcheck.With(t.Context(), func() error {
					if triggered {
						return ErrDenied
					}
					return nil
				})
				return ctx, &triggered
			},
		},
		{
			name: "revoked at final permission check",
			setup: func(t *testing.T, rf *recoveryFixture) (context.Context, *bool) {
				triggered := false
				reads := 0
				rf.c.state.now = func() sample {
					reads++
					if reads >= 6 {
						triggered = true
					}
					return rf.f.now
				}
				ctx := sendcheck.With(t.Context(), func() error {
					if triggered {
						return ErrDenied
					}
					return nil
				})
				return ctx, &triggered
			},
		},
		{
			name: "expired during final permission check",
			setup: func(t *testing.T, rf *recoveryFixture) (context.Context, *bool) {
				triggered := false
				reads := 0
				rf.c.state.now = func() sample {
					reads++
					return rf.f.now
				}
				ctx := sendcheck.With(t.Context(), func() error {
					if reads >= 6 {
						triggered = true
						rf.f.now.wall = time.Unix(25, 0).UTC()
					}
					return nil
				})
				return ctx, &triggered
			},
		},
		{
			name: "frame changed in final permission check",
			setup: func(t *testing.T, rf *recoveryFixture) (context.Context, *bool) {
				triggered := false
				reads := 0
				rf.c.state.now = func() sample {
					reads++
					return rf.f.now
				}
				rf.frame = bytes.Clone(rf.frame)
				ctx := sendcheck.With(t.Context(), func() error {
					if reads >= 6 && !triggered {
						triggered = true
						rf.frame[len(rf.frame)-1] ^= 1
					}
					return nil
				})
				return ctx, &triggered
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rf := newRecoveryFixture(t)
			ctx, triggered := tc.setup(t, rf)
			result, input, pin, err := rf.c.RecoverPinnedJob(ctx, rf.x.j, rf.run, rf.frame, 25)
			refusedPinnedRecovery(t, result, input, pin, err, ErrDenied)
			if !*triggered || rf.recoverCalls != 1 || rf.resumeCalls != 1 {
				t.Fatalf("did not hit late permission check: triggered=%v recover=%d resume=%d",
					*triggered, rf.recoverCalls, rf.resumeCalls)
			}
		})
	}
}
