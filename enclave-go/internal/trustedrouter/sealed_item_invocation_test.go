package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// keyedControlPlane keeps the first authorization of a key and answers every
// later one of that key with it, with the nonce it was made with, as the
// control plane does.
type keyedControlPlane struct {
	unsaid bool     // whether it leaves out which nonce the first one had
	nonces []string // as sent, in order
	paths  []string
	asked  []map[string]any // the authorizations it was sent
}

func (cp *keyedControlPlane) client() *Client {
	return New("http://127.0.0.1:18081", "internal", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		cp.paths = append(cp.paths, strings.TrimPrefix(r.URL.Path, "/internal/gateway/"))
		answer := map[string]any{"settled": true, "disposition": "finalized", "finalization_outcome": "refunded", "cost_microdollars": 0}
		var body struct {
			ID    string `json:"authorization_id"`
			Key   string `json:"idempotency_key"`
			Nonce string `json:"invocation_nonce"`
		}
		if err := json.Unmarshal(sent, &body); err != nil {
			return nil, err
		}
		if r.URL.Path == "/internal/gateway/authorize" {
			if body.Key != admissionKey {
				return nil, errors.New("another key")
			}
			var asked map[string]any
			if err := json.Unmarshal(sent, &asked); err != nil {
				return nil, err
			}
			cp.asked = append(cp.asked, asked)
			cp.nonces = append(cp.nonces, body.Nonce)
			answer = map[string]any{"authorization_id": "auth_first", "idempotent_replay": len(cp.nonces) > 1}
			if !cp.unsaid {
				answer["invocation_nonce"] = cp.nonces[0]
			}
		} else {
			answer["authorization_id"] = body.ID
		}
		encoded, err := json.Marshal(map[string]any{"data": answer})
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(encoded))), Request: r}, nil
	})})
}

// itemOf marks a run's context with item index of the job whose manifest has
// the digest of manifest.
func itemOf(run context.Context, manifest string, index int64) context.Context {
	return WithSealedItemJob(WithSealedItem(run, admissionBatch, index), sha256.Sum256([]byte(manifest)), sealedLevelFrom)
}

// TestSealedItemsAttemptsAreOneInvocation: a later attempt of an item gives
// the nonce of the first, so the authorization that the control plane kept
// for the item's key is the item's own again. It is not for an item of
// another job that was given the same id, for a mark that names no job, or
// for a request without a mark, and the client refuses it for each of them.
// A build that marks its items without their job gives each attempt a nonce
// of its own: whichever of the two such builds has an item first, the other
// cannot go on with it.
func TestSealedItemsAttemptsAreOneInvocation(t *testing.T) {
	item := itemOf(t.Context(), "the job", 4)
	jobless := WithSealedItem(t.Context(), admissionBatch, 4)
	for name, authorize := range authorizeForItem {
		for _, tc := range []struct {
			name         string
			first, again context.Context
			unsaid       bool
			same, own    bool // the nonces; the authorization
		}{
			{name: "another run of the item", first: item, again: itemOf(t.Context(), "the job", 4), same: true, own: true},
			{name: "an item of another job", first: item, again: itemOf(t.Context(), "another job", 4)},
			{name: "an item that names no job, after one that does", first: item, again: jobless},
			{name: "an item that names its job, after one that does not", first: jobless, again: item},
			{name: "an item that never names its job", first: jobless, again: WithSealedItem(t.Context(), admissionBatch, 4)},
			{name: "a request without the mark", first: item, again: t.Context()},
			{name: "an answer that does not say whose it was", first: item, again: item, unsaid: true, same: true},
		} {
			t.Run(name+", "+tc.name, func(t *testing.T) {
				cp := &keyedControlPlane{unsaid: tc.unsaid}
				client := cp.client()
				if auth, err := authorize(tc.first, client); err != nil || auth.AuthorizationID != "auth_first" {
					t.Fatalf("the first attempt = (%+v, %v), want it authorized", auth, err)
				}
				auth, err := authorize(tc.again, client)
				if len(cp.nonces) != 2 || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(cp.nonces[0]) || (cp.nonces[0] == cp.nonces[1]) != tc.same {
					t.Fatalf("the nonces are %q, want the same: %v", cp.nonces, tc.same)
				}
				if !tc.own {
					wantRefusal(t, auth, err, http.StatusConflict, "idempotency_replay")
					return
				}
				if err != nil || auth.AuthorizationID != "auth_first" || !auth.OwnReplay() || !auth.ForSealedItem() {
					t.Fatalf("the later attempt = (%+v, %v), want the item's authorization again", auth, err)
				}
			})
		}
	}
}

// TestSealedItemsAttemptsAskForTheSame: the control plane compares the
// request that comes again under a key with the first one. It leaves some
// members out, the nonce and the id of the attempt's own request among them.
// This asks for more than it does: nothing but that id differs between two
// attempts. An item leaves out the state of a lease, which each gateway sees
// in its own way. A request without the mark sends it, as before.
func TestSealedItemsAttemptsAskForTheSame(t *testing.T) {
	signer, err := receipt.NewSignerFromSeed(bootCapabilitiesFixtureSeed)
	if err != nil {
		t.Fatal(err)
	}
	for name, authorize := range authorizeForItem {
		t.Run(name, func(t *testing.T) {
			ask := func(ctx context.Context, id string) map[string]any {
				cp := &keyedControlPlane{}
				client := cp.client()
				client.ConfigureSpendLeaseShadow(signer, nil)
				client.spendLease.state.SetRegistered(id == "2")
				if _, err := authorize(WithRequestLogID(ctx, "rlog_"+strings.Repeat(id, 32)), client); err != nil {
					t.Fatal(err)
				}
				return cp.asked[0]
			}
			first, again := ask(itemOf(t.Context(), "the job", 4), "1"), ask(itemOf(t.Context(), "the job", 4), "2")
			if first["gateway_request_id"] == again["gateway_request_id"] {
				t.Fatalf("both attempts are the request %v, want each to have its own", first["gateway_request_id"])
			}
			delete(first, "gateway_request_id")
			delete(again, "gateway_request_id")
			if !reflect.DeepEqual(first, again) || first["idempotency_key"] != admissionKey {
				t.Fatalf("the attempts asked for\n%v and\n%v, want the same", first, again)
			}
			if _, echoed := first["spend_lease_echo"]; echoed {
				t.Fatalf("an item sent the state of the lease: %v", first)
			}
			if _, echoed := ask(t.Context(), "3")["spend_lease_echo"]; !echoed {
				t.Fatal("a request without the mark did not send the state of the lease")
			}
		})
	}
}

// TestSealedItemNonce: the nonce names one item of one job.
func TestSealedItemNonce(t *testing.T) {
	seen := make(map[string]string)
	for _, manifest := range []string{"the job", "another job"} {
		for _, index := range []int64{0, 1, 256, 1<<40 + 1} {
			nonce := sealedInvocationNonce(itemOf(t.Context(), manifest, index))
			if other, taken := seen[nonce]; taken || len(nonce) != 32 {
				t.Fatalf("item %d of %s has the nonce %q, which is also that of %s", index, manifest, nonce, other)
			}
			seen[nonce] = manifest
		}
	}
	// The value is what every gateway of the fleet has to give: a build that
	// derived another one could not go on with an item of this one.
	if got, want := sealedInvocationNonce(itemOf(t.Context(), "the job", 4)), "4e43e6640a37dd7b5d085b890700d864"; got != want {
		t.Fatalf("the nonce is %q, want %q", got, want)
	}
	if nonce := sealedInvocationNonce(WithSealedItemJob(t.Context(), sha256.Sum256(nil), sealedLevelFrom)); nonce != "" {
		t.Fatalf("a request without the mark has the nonce %q", nonce)
	}
}

// TestStoppedSealedItemKeepsItsHold: an item whose run was stopped can be run
// again, and that attempt closes the hold, so none is given back for it. An
// item that failed, or that ended at its own deadline, or whose run ended at
// a deadline, gives its hold back as long as its job may send it
// (TestNoRefundOnceAJobMaySendNothing), and so does every request without the
// mark.
func TestStoppedSealedItemKeepsItsHold(t *testing.T) {
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()
	within := func(ctx context.Context) context.Context {
		item, cancelItem := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		t.Cleanup(cancelItem)
		return item
	}
	left := func(ctx context.Context) context.Context {
		request, leave := context.WithCancel(ctx)
		leave()
		return request
	}
	// An item whose deadline comes first, and whose run is stopped then.
	run, stop := context.WithCancel(t.Context())
	cut := within(itemOf(run, "the job", 4))
	stop()
	if !errors.Is(cut.Err(), context.DeadlineExceeded) || !errors.Is(run.Err(), context.Canceled) {
		t.Fatalf("the item ended with %v and its run with %v", cut.Err(), run.Err())
	}
	for _, tc := range []struct {
		name string
		ctx  context.Context
		kept bool
	}{
		{"the run was stopped", itemOf(canceled, "the job", 4), true},
		{"the run was stopped, and the mark names no job", WithSealedItem(canceled, admissionBatch, 4), true},
		{"the run was stopped, and then the item's deadline came", within(itemOf(canceled, "the job", 4)), true},
		{"the item's deadline came, and then the run was stopped", cut, true},
		{"the run was stopped, seen through a context that goes on", context.WithoutCancel(itemOf(canceled, "the job", 4)), true},
		{"the item failed", itemOf(t.Context(), "the job", 4), false},
		{"the item's deadline", within(itemOf(t.Context(), "the job", 4)), false},
		{"the end of the item's own request", left(itemOf(t.Context(), "the job", 4)), false},
		{"the end of the run's time", itemOf(expired, "the job", 4), false},
		{"a request without the mark", canceled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := &keyedControlPlane{}
			client := cp.client()
			auth, err := authorizeForItem["chat"](context.WithoutCancel(tc.ctx), client)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Refund(tc.ctx, auth, http.StatusBadGateway, "provider_error", 1, nil); err != nil {
				t.Fatalf("Refund = %v", err)
			}
			want := []string{"authorize", "refund"}
			if tc.kept {
				want = want[:1]
			}
			if !slices.Equal(cp.paths, want) {
				t.Fatalf("the control plane was sent %v, want %v", cp.paths, want)
			}
			if auth.ClaimUnclosedHold() {
				t.Fatal("the hold is still to be closed by the request's handler")
			}
		})
	}
}

// TestNoRefundOnceAJobMaySendNothing: from the job's hard end on, no refund
// leaves for its items. What is open then is the expiry sweep's.
func TestNoRefundOnceAJobMaySendNothing(t *testing.T) {
	hardEnd := errors.New("the job's hard end")
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	for _, attempts := range []int{1, 2} {
		cp := &keyedControlPlane{}
		client := cp.client()
		var item context.Context
		var auth *Authorization
		for range attempts {
			var err error
			item = itemOf(expired, "the job", 4)
			if auth, err = authorizeForItem["chat"](context.WithoutCancel(item), client); err != nil {
				t.Fatal(err)
			}
		}
		if auth.SealedItemAgain() != (attempts > 1) {
			t.Fatalf("attempt %d counts as a later one: %v", attempts, auth.SealedItemAgain())
		}
		ctx := sendcheck.With(item, func() error { return hardEnd })
		if err := client.Refund(ctx, auth, http.StatusBadGateway, "provider_error", 1, nil); !errors.Is(err, hardEnd) {
			t.Fatalf("Refund after %d attempts = %v, want the job's hard end", attempts, err)
		}
		if slices.Contains(cp.paths, "refund") || auth.ClaimUnclosedHold() {
			t.Fatalf("the control plane was sent %v, want no refund, now or on the way out", cp.paths)
		}
	}
}
