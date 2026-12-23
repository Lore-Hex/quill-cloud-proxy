package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func signedRetrySummary(t *testing.T, f *sealedFixture, b sealedfmt.Batch, change func(*sealedfmt.Summary)) []byte {
	t.Helper()
	now := f.clocks.clocks().Custody().Unix()
	final := sealedfmt.Summary{
		BatchID: b.ID, HeaderHash: b.HeaderHash, Epoch: heldTestEpoch,
		Status: sealedfmt.StatusCompleted, Count: b.Header.Count, Completed: 1, Failed: 1,
		CreatedAt: now - 60, FinalizedAt: now, EndedAt: now,
		Usage: sealedfmt.Usage{PromptTokens: 8, CompletionTokens: 5, CostMicrodollars: 123, IsBYOK: true},
	}
	if change != nil {
		change(&final)
	}
	data, err := sealedfmt.MakeSummary(final, func(message []byte) ([]byte, error) {
		return f.sealed.Sign(heldTestEpoch, lastingUntil, message)
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func requireFinishedRetry(t *testing.T, f *sealedFixture, b sealedfmt.Batch, status int, body []byte, apiErr *APIError) [sealedfmt.SignatureSize]byte {
	t.Helper()
	if apiErr != nil || status != http.StatusOK {
		t.Fatalf("finished create = %d, %+v", status, apiErr)
	}
	receipt, err := sealedfmt.CheckHandedOn(body, b, f.sealed.signingPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	var got Batch
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	now := f.clocks.clocks().Custody().Unix()
	if got.ID != b.ID || got.Endpoint != b.Header.Endpoint || got.Model != b.Header.Model ||
		got.Status != StatusCompleted || got.CreatedAt != now-60 || got.FinalizedAt == nil || *got.FinalizedAt != now ||
		got.RequestCounts != (RequestCounts{Total: 2, Completed: 1, Failed: 1}) ||
		got.Usage == nil || *got.Usage != (Usage{PromptTokens: 8, CompletionTokens: 5, TotalTokens: 13, Cost: 0.000123, IsBYOK: true}) ||
		got.Results != nil || got.Error != nil || got.Pool != nil {
		t.Fatalf("wrong final batch: %+v", got)
	}
	return receipt
}

func TestSealedCreateFinishedReturnsOriginalReceipt(t *testing.T) {
	for _, state := range []string{"only summary", "beside lost marker", "before cleanup"} {
		t.Run(state, func(t *testing.T) {
			f := newSealedFixture(t)
			body, b, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			status, first, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			if apiErr != nil || status != http.StatusAccepted {
				t.Fatalf("initial create = %d, %+v", status, apiErr)
			}
			original, err := sealedfmt.CheckHandedOn(first, b, f.sealed.signingPublicKey())
			if err != nil {
				t.Fatal(err)
			}
			if state != "before cleanup" {
				f.store.mu.Lock()
				delete(f.store.objects, activeJobName(b.ID))
				delete(f.store.objects, inputObjectName(b.ID))
				delete(f.store.objects, manifestObjectName(b.ID))
				f.store.mu.Unlock()
			}
			if state == "beside lost marker" {
				putLostMarker(t, f, b.ID)
			}
			name := summaryNameOf(t, b.ID)
			putUnseen(f.store, name, signedRetrySummary(t, f, b, nil))
			// No new job could be accepted at this point.
			f.sealed.setEpoch(func(epoch *HeldEpoch) {
				epoch.SealNotAfter = f.clocks.clocks().Custody().Unix() - sealedCreateGraceSeconds
			})
			f.sealed.setWindowClosed(true)
			clearStoreActivity(f.store)
			f.clearLogs()
			_, opened, requests, signed := f.sealed.counts()
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if !answer.Held() || !isKeyUnavailable(0, answer.Unheld) {
				t.Fatal("the final status must require permission at handoff")
			}
			if got := requireFinishedRetry(t, f, b, answer.Status, answer.Body, answer.Err); got != original {
				t.Fatal("the receipt changed")
			}
			if _, o, r, s := f.sealed.counts(); o != opened || r != requests || s != signed+1 {
				t.Fatal("a repeat should sign only the receipt and open nothing")
			}
			if !slices.Equal(storeGets(f.store), []string{name}) || len(f.store.puts)+len(f.store.deletes)+len(f.store.lists) != 0 || len(f.logLines()) != 0 {
				t.Fatalf("expected a single summary read, got reads %v and writes %v", f.store.gets, f.store.puts)
			}
			f.clocks.advanceRunning(heldPermissionFor)
			if answer.Held() {
				t.Fatal("200 remained sendable after permission ended")
			}
		})
	}
}

func TestSealedCreateFinishedBeforeLostWithoutPermission(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  sealedFixtureConfig
		code string
	}{
		{"no custody", sealedFixtureConfig{noHeld: true}, "sealing_key_unavailable"},
		{"no sealed keyring", sealedFixtureConfig{noSealed: true}, "sealing_key_unavailable"},
		{"not ready", sealedFixtureConfig{notReady: true}, "sealing_key_unavailable"},
		{"unknown", sealedFixtureConfig{}, "sealing_key_unknown"},
		{"ended", sealedFixtureConfig{}, "sealing_key_unavailable"},
	} {
		for _, when := range []string{"before", "during", "absent"} {
			t.Run(tc.name+"/"+when, func(t *testing.T) {
				f := newSealedFixtureConfigured(t, tc.cfg)
				body, b, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				name, lost := summaryNameOf(t, b.ID), lostMarkerName(b.ID)
				data := signedRetrySummary(t, f, b, nil)
				putLostMarker(t, f, b.ID)
				if tc.name == "unknown" {
					f.sealed.forgetSealingKey()
				}
				if tc.name == "ended" {
					f.clocks.advanceRunning(heldPermissionFor)
				}
				want := []string{name, lost, name}
				switch when {
				case "before":
					putUnseen(f.store, name, data)
					want = []string{name}
				case "during":
					f.store.beforeGet = func(_ context.Context, n string) error {
						if n == lost {
							putUnseen(f.store, name, data)
						}
						return nil
					}
				}
				clearStoreActivity(f.store)
				_, _, _, signed := f.sealed.counts()
				status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
				switch {
				case when == "absent":
					wantAPIError(t, "lost", apiErr, http.StatusGone, "sealing_key_lost")
				case tc.code == "sealing_key_unknown":
					wantAPIError(t, "unknown", apiErr, http.StatusConflict, tc.code)
				case !isKeyUnavailable(status, apiErr):
					t.Fatalf("want key unavailable, got %d, %+v", status, apiErr)
				}
				if status != 0 || len(answer) != 0 || !slices.Equal(storeGets(f.store), want) || len(f.store.puts)+len(f.store.deletes) != 0 {
					t.Fatalf("reads %v, want %v, no body or changes", f.store.gets, want)
				}
				if _, o, r, s := f.sealed.counts(); o != 0 || r != 0 || s != signed {
					t.Fatal("opened or signed without permission")
				}
			})
		}
	}
}

func TestSealedCreateFinishedRequiresCheckedSummary(t *testing.T) {
	for _, why := range []string{"empty", "malformed", "wrong signing key", "wrong id", "wrong header", "wrong epoch", "wrong count", "wrong totals", "wrong name", "storage", "joined miss", "data with miss"} {
		t.Run(why, func(t *testing.T) {
			f := newSealedFixture(t)
			body, b, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			// A usable record and a lost marker must never substitute for
			// a summary that failed its check.
			if status, _, err := f.service.CreateSealed(t.Context(), "owner", body); err != nil || status != http.StatusAccepted {
				t.Fatalf("initial create = %d, %+v", status, err)
			}
			putLostMarker(t, f, b.ID)
			name := summaryNameOf(t, b.ID)
			data := signedRetrySummary(t, f, b, func(v *sealedfmt.Summary) {
				switch why {
				case "wrong id":
					_, other, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
					v.BatchID = other.ID
				case "wrong header":
					v.HeaderHash[0] ^= 1
				case "wrong epoch":
					v.Epoch = heldOtherEpoch
				case "wrong count":
					v.Count++
					v.Completed++
				case "wrong totals":
					v.Completed++
				}
			})
			status, code := http.StatusInternalServerError, "batch_state_invalid"
			switch why {
			case "empty":
				data = nil
			case "malformed":
				data = data[:len(data)-1]
			case "wrong signing key":
				data = signedRetrySummary(t, newSealedFixture(t), b, nil)
			case "wrong name", "storage", "joined miss", "data with miss":
				status, code = http.StatusServiceUnavailable, "batch_unavailable"
				s := &ambiguousSummaryStore{fakeTimedStore: f.store}
				switch why {
				case "wrong name":
					s.reply = StoredObject{Name: terminalJobName(b.ID), Data: data}
				case "storage":
					s.err = errStoreDown
				case "joined miss":
					s.err = errors.Join(ErrNotFound, errStoreDown)
				case "data with miss":
					s.reply, s.err = StoredObject{Data: data}, ErrNotFound
				}
				f.service.store = s
			}
			putUnseen(f.store, name, data)
			clearStoreActivity(f.store)
			_, opens, requests, signed := f.sealed.counts()
			got, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			wantAPIError(t, why, apiErr, status, code)
			if got != 0 || len(answer) != 0 || !slices.Equal(storeGets(f.store), []string{name}) || len(f.store.puts)+len(f.store.deletes) != 0 {
				t.Fatalf("went on after failure, reads %v writes %v", f.store.gets, f.store.puts)
			}
			if _, o, r, s := f.sealed.counts(); o != opens || r != requests || s != signed {
				t.Fatal("opened or signed after a failed check")
			}
		})
	}
}

func TestSealedCreateFinishedDuringLookup(t *testing.T) {
	for _, when := range []string{"lost", "active", "terminal", "manifest", "both absent", "failed recheck", "lost recheck failed", "ambiguous record", "permission ended"} {
		t.Run(when, func(t *testing.T) {
			f := newSealedFixture(t)
			body, b, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			name, lost, active, terminal := summaryNameOf(t, b.ID), lostMarkerName(b.ID), activeJobName(b.ID), terminalJobName(b.ID)
			data := signedRetrySummary(t, f, b, nil)
			during := terminal
			want := []string{name, lost, active, terminal, name}
			switch when {
			case "lost", "lost recheck failed":
				putLostMarker(t, f, b.ID)
				during, want = lost, []string{name, lost, name}
			case "active":
				putSealedJobOfCreate(t, f, b)
				during, want = active, []string{name, lost, active, name}
			case "manifest":
				putSealedJobOfCreate(t, f, b)
				forgetOpenedManifests(f)
				during = manifestObjectName(b.ID)
				want = []string{name, lost, active, during, name}
			case "terminal":
				putUnseen(f.store, terminal, []byte("{"))
			case "ambiguous record":
				want = []string{name, lost, active, terminal}
			}
			clearStoreActivity(f.store)
			rechecking := false
			f.store.beforeGet = func(ctx context.Context, n string) error {
				if n == during {
					if when == "ambiguous record" {
						return errors.Join(ErrNotFound, errStoreDown)
					}
					putUnseen(f.store, name, data)
					rechecking = true
				} else if n == name && rechecking {
					if sendcheck.Present(ctx) != (during != lost) {
						t.Fatal("wrong permission boundary on the second look")
					}
					switch when {
					case "failed recheck", "lost recheck failed":
						return errStoreDown
					case "permission ended":
						f.clocks.advanceCustody(heldPermissionFor)
					}
				}
				return nil
			}
			_, _, _, signed := f.sealed.counts()
			status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
			switch when {
			case "failed recheck", "lost recheck failed", "ambiguous record":
				wantAPIError(t, when, apiErr, http.StatusServiceUnavailable, "batch_unavailable")
			case "permission ended":
				if !isKeyUnavailable(status, apiErr) {
					t.Fatalf("answer after permission ended = %d, %+v", status, apiErr)
				}
			default:
				requireFinishedRetry(t, f, b, status, answer, apiErr)
				signed++
			}
			if _, o, r, s := f.sealed.counts(); o != 0 || r != 0 || s != signed {
				t.Fatal("unexpected opening or signature")
			}
			if !slices.Equal(storeGets(f.store), want) || len(f.store.puts)+len(f.store.deletes) != 0 {
				t.Fatalf("reads %v, writes %v, want only reads %v", f.store.gets, f.store.puts, want)
			}
		})
	}
}

func TestSealedCreateFinishedAcrossRecordWrite(t *testing.T) {
	for _, when := range []string{"input", "successful write", "lost reply", "both records gone", "invalid summary", "last look failed"} {
		t.Run(when, func(t *testing.T) {
			f := newSealedFixture(t)
			body, b, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			name, active, terminal := summaryNameOf(t, b.ID), activeJobName(b.ID), terminalJobName(b.ID)
			data := signedRetrySummary(t, f, b, nil)
			_, _, _, signed := f.sealed.counts()
			clearStoreActivity(f.store)
			f.clearLogs()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// A competing finisher writes the summary and clears active
			// after the last look, before our create-only write lands.
			f.store.beforePut = func(n string) error {
				if n == active && when == "successful write" {
					putUnseen(f.store, active, []byte("competing record"))
					putUnseen(f.store, name, data)
					f.store.mu.Lock()
					delete(f.store.objects, active)
					f.store.mu.Unlock()
				}
				return nil
			}
			written := false
			f.store.afterPut = func(n string) error {
				if n == inputObjectName(b.ID) && when == "input" {
					putUnseen(f.store, name, data)
				}
				if n != active {
					return nil
				}
				written = true
				cancel()
				switch when {
				case "lost reply":
					putUnseen(f.store, name, data)
					return errStoreDown
				case "both records gone":
					f.store.mu.Lock()
					delete(f.store.objects, active)
					f.store.mu.Unlock()
					return errStoreDown
				case "invalid summary":
					putUnseen(f.store, name, []byte("{"))
				}
				return nil
			}
			lastLook := false
			f.store.beforeGet = func(readCtx context.Context, n string) error {
				if written && n == terminal && when == "both records gone" {
					putUnseen(f.store, name, data)
				}
				if written && n == name {
					lastLook = true
					if _, bounded := readCtx.Deadline(); !bounded || readCtx.Err() != nil || !sendcheck.Present(readCtx) {
						t.Fatal("last summary read lost the bounded confirmation context")
					}
					if when == "last look failed" {
						return errStoreDown
					}
				}
				return nil
			}
			status, answer, apiErr := f.service.CreateSealed(ctx, "owner", body)
			switch when {
			case "invalid summary":
				wantAPIError(t, when, apiErr, http.StatusInternalServerError, "batch_state_invalid")
			case "last look failed":
				wantAPIError(t, when, apiErr, http.StatusServiceUnavailable, "batch_unavailable")
			default:
				requireFinishedRetry(t, f, b, status, answer, apiErr)
				signed++
			}
			if written != (when != "input") || lastLook != written || len(f.store.deletes) != 0 || len(f.service.wake) != 0 {
				t.Fatalf("record written %v, last look %v, deletes %v, wake %d", written, lastLook, f.store.deletes, len(f.service.wake))
			}
			if when == "successful write" {
				if _, ok := f.store.object(active); !ok {
					t.Fatal("expected the late active record to remain for the finisher")
				}
			}
			if _, _, _, s := f.sealed.counts(); s != signed {
				t.Fatal("unexpected number of signatures")
			}
		})
	}
}

type endingVerificationKeyring struct {
	SealedSigner
	after func()
}

func (k endingVerificationKeyring) ResultSigningPublicKey(epoch format3.EpochID, until HeldUntil) ([]byte, error) {
	key, err := k.SealedSigner.ResultSigningPublicKey(epoch, until)
	k.after()
	return key, err
}

// The epoch's public key is handed on only while the permission still
// stands once the signer has answered: a permission that ended on either
// clock while the signer answered gives no key.
func TestResultSigningPublicKeyAsksThePermissionAgain(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after func(f *sealedFixture)
		given bool
	}{
		{name: "the permission stands", after: func(*sealedFixture) {}, given: true},
		{name: "it ended on the running clock", after: func(f *sealedFixture) { f.clocks.advanceRunning(heldPermissionFor) }},
		{name: "it ended on the custody clock", after: func(f *sealedFixture) { f.clocks.advanceCustody(heldPermissionFor) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedFixture(t)
			called := false
			signs := f.service.storage.signer
			signs.signer = endingVerificationKeyring{SealedSigner: f.sealed, after: func() {
				called = true
				tc.after(f)
			}}
			key, err := signs.resultSigningPublicKey(heldTestEpoch)
			if !called {
				t.Fatal("the signer was not asked")
			}
			if tc.given {
				if err != nil || !bytes.Equal(key, f.sealed.signingPublicKey()) {
					t.Fatalf("resultSigningPublicKey = (%x, %v), want the epoch's key", key, err)
				}
				return
			}
			if key != nil || !errors.Is(err, errHeldKeyUnavailable) {
				t.Fatalf("resultSigningPublicKey = (%x, %v), want errHeldKeyUnavailable", key, err)
			}
		})
	}
}

func TestSealedCreateFinishedChecksPermissionAfterPublicKeyLookup(t *testing.T) {
	f := newSealedFixture(t)
	body, b, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	putUnseen(f.store, summaryNameOf(t, b.ID), signedRetrySummary(t, f, b, nil))
	_, _, _, signed := f.sealed.counts()
	called := false
	f.service.storage.signer.signer = endingVerificationKeyring{SealedSigner: f.sealed, after: func() {
		called = true
		f.clocks.advanceRunning(heldPermissionFor)
	}}
	clearStoreActivity(f.store)
	status, answer, apiErr := f.service.CreateSealed(t.Context(), "owner", body)
	if !called || !isKeyUnavailable(status, apiErr) || len(answer) != 0 || len(f.store.puts)+len(f.store.deletes) != 0 {
		t.Fatalf("create after permission ended = %d, %+v", status, apiErr)
	}
	if _, o, r, s := f.sealed.counts(); o != 0 || r != 0 || s != signed {
		t.Fatal("opened or signed after permission ended")
	}
}
