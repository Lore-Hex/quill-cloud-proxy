package trustedrouter

import (
	"context"
	"net/http"
	"reflect"
	"slices"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func assertAuctionRunUnused(t *testing.T, run *AuctionGrantRun) {
	t.Helper()
	if o := run.Outcome(); o.Authorized || o.Settled || o.Failed || o.ErrorStatus != 0 || o.ErrorType != "" ||
		o.ProviderAttempts != 0 || o.DuplicateTerminals != 0 {
		t.Fatalf("the run was touched: %#v", o)
	}
}

// A route the grant seam does not serve is refused without touching the run:
// that refusal is not the item's outcome, and the run can still be used once
// on a supported route.
func TestAuctionGrantUnsupportedRouteLeavesTheRunUnused(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)
	req := &qtypes.OpenAIChatRequest{Model: grant.Model}

	auth, err := client.AuthorizeWithRoute(ctx, "b", req, "images")
	if auth != nil {
		t.Fatalf("an unsupported route returned an authorization: %#v", auth)
	}
	assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_unsupported_route")
	assertAuctionRunUnused(t, run)

	auth, err = client.AuthorizeWithRoute(ctx, "b", req, "chat.completions")
	if err != nil || !auth.AuctionGranted() {
		t.Fatalf("the run could not be used after an unsupported route: (%#v, %v)", auth, err)
	}
	if o := run.Outcome(); !o.Authorized || o.Failed || o.Settled {
		t.Fatalf("outcome after the supported authorize = %#v", o)
	}
	cp.assertZeroCalls(t)
}

// The checks every authorization passes before the grant branch run under a
// grant too: a retired model id, as the model or among the fallbacks, is
// refused as it is for any request, and that refusal does not use the run up.
func TestAuctionGrantRetiredModelIsRefusedBeforeTheGrantBranch(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)

	for _, req := range []*qtypes.OpenAIChatRequest{
		{Model: "tr-custom-model/abc"},
		{Model: grant.Model, Models: []string{"nyte/user-1"}},
	} {
		auth, err := client.AuthorizeWithRoute(ctx, "b", req, "chat.completions")
		if auth != nil {
			t.Fatalf("a retired model returned an authorization: %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusGone, "model_not_supported")
		assertAuctionRunUnused(t, run)
	}

	auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
	if err != nil || !auth.AuctionGranted() {
		t.Fatalf("the run could not be used after the retired-model refusals: (%#v, %v)", auth, err)
	}
	cp.assertZeroCalls(t)
}

func TestAuctionGrantLocalAuthorizationCarriesTheGatewayRegion(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	client.region = "europe-west4"
	grant := validTestAuctionGrant()
	ctx, _ := grantedContext(t, grant)

	auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "messages")
	if err != nil {
		t.Fatalf("AuthorizeWithRoute: %v", err)
	}
	if auth.GatewayRegion != "europe-west4" || auth.RouteType != "messages" {
		t.Fatalf("local authorization = (region %q, route %q), want (europe-west4, messages)", auth.GatewayRegion, auth.RouteType)
	}
	cp.assertZeroCalls(t)
}

// Both transports every control-plane call goes through refuse a context that
// carries a grant, whatever called them.
func TestAuctionGrantTransportsRefuseAGrantContext(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	ctx, _ := grantedContext(t, validTestAuctionGrant())
	const path = "/internal/gateway/auction-guard-probe"

	resp, endpoint, err := client.postToControlPlaneWithBootAuth(ctx, path, []byte(`{}`), -1, "")
	if resp != nil || endpoint != -1 {
		t.Fatalf("POST under a grant = (%v, %d), want (nil, -1)", resp, endpoint)
	}
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_control_plane_forbidden")
	resp, endpoint, err = client.getFromControlPlaneWithBootAuth(ctx, path, -1, "")
	if resp != nil || endpoint != -1 {
		t.Fatalf("GET under a grant = (%v, %d), want (nil, -1)", resp, endpoint)
	}
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_control_plane_forbidden")
	cp.assertZeroCalls(t)

	// Control: the same two calls without a grant reach the server, so the
	// zero count above is the guard's doing.
	for _, call := range []func() (*http.Response, int, error){
		func() (*http.Response, int, error) {
			return client.postToControlPlaneWithBootAuth(context.Background(), path, []byte(`{}`), -1, "")
		},
		func() (*http.Response, int, error) {
			return client.getFromControlPlaneWithBootAuth(context.Background(), path, -1, "")
		},
	} {
		before := cp.total.Load()
		resp, _, _ := call()
		if resp != nil {
			_ = resp.Body.Close()
		}
		if cp.total.Load() == before {
			t.Fatal("control: a call without a grant did not reach the server")
		}
	}
}

func TestAuctionGrantIsNeverSettledThroughTheAsyncPath(t *testing.T) {
	c := New("https://trustedrouter.com", "internal-token", nil)
	c.asyncNegotiate, c.asyncShadow = true, false
	ordinary := &Authorization{async: &asyncAuthorization{}}
	if !c.AsyncSettlementNegotiated(ordinary) {
		t.Fatal("control: a negotiated ordinary authorization must report true")
	}
	granted := &Authorization{async: &asyncAuthorization{}, auctionRun: &AuctionGrantRun{}}
	if c.AsyncSettlementNegotiated(granted) {
		t.Fatal("a grant authorization reported asynchronous settlement")
	}
}

// fillAuctionTestValue sets v, and everything that can be set inside it, to
// a value that is not its zero value.
func fillAuctionTestValue(t *testing.T, v reflect.Value, name string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(7)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	case reflect.String:
		v.SetString("set")
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillAuctionTestValue(t, v.Index(0), name+"[0]")
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			fillAuctionTestValue(t, v.Index(i), name+"[]")
		}
	case reflect.Map:
		key := reflect.New(v.Type().Key()).Elem()
		fillAuctionTestValue(t, key, name+" key")
		value := reflect.New(v.Type().Elem()).Elem()
		fillAuctionTestValue(t, value, name+" value")
		filled := reflect.MakeMap(v.Type())
		filled.SetMapIndex(key, value)
		v.Set(filled)
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillAuctionTestValue(t, v.Elem(), name)
	case reflect.Interface:
		if v.NumMethod() != 0 {
			t.Fatalf("%s is an interface with methods: say here how to fill it", name)
		}
		v.Set(reflect.ValueOf(map[string]any{"value": []any{"set"}}))
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).CanSet() {
				fillAuctionTestValue(t, v.Field(i), name+"."+v.Type().Field(i).Name)
			}
		}
	default:
		t.Fatalf("%s is a %s: say here how to fill it", name, v.Kind())
	}
}

// sharedMemoryIn names every place inside v that holds memory a copy of v
// would share with v: a map, a pointer, an interface, a channel or a
// function that is not nil, and a list of anything but strings. Lists of
// strings are returned apart, for the caller to prove they are copies.
func sharedMemoryIn(v reflect.Value, name string) (shared []string, stringLists []reflect.Value) {
	switch v.Kind() {
	case reflect.Map, reflect.Pointer, reflect.Interface, reflect.Chan, reflect.Func, reflect.UnsafePointer:
		if !v.IsNil() {
			shared = append(shared, name)
		}
	case reflect.Slice:
		switch {
		case v.IsNil():
		case v.Type().Elem().Kind() == reflect.String:
			stringLists = append(stringLists, v)
		default:
			shared = append(shared, name)
		}
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			inner, lists := sharedMemoryIn(v.Index(i), name+"[]")
			shared, stringLists = append(shared, inner...), append(stringLists, lists...)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			inner, lists := sharedMemoryIn(v.Field(i), name+"."+v.Type().Field(i).Name)
			shared, stringLists = append(shared, inner...), append(stringLists, lists...)
		}
	}
	return shared, stringLists
}

// What Settle is given is recorded with every count and plain member, and
// with nothing through which anyone else could still reach the record: its
// lists are copies, and the members that could carry shared memory are left
// out. The usage handed to Settle here has every member set, whatever
// members the type has, so a member added later that carries memory fails
// this test until the record deals with it.
func TestAuctionGrantRecordedUsageSharesNoMemory(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)
	auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "responses")
	if err != nil {
		t.Fatalf("AuthorizeWithRoute: %v", err)
	}
	var usage Usage
	fillAuctionTestValue(t, reflect.ValueOf(&usage).Elem(), "Usage")
	usage.ShadowObservation = ObserveShadowUsage(true, "default")
	usage.Trace = map[string]any{"list": []map[string]any{{"value": "kept"}}}
	usage.Metadata = map[string]any{"labels": map[string][]string{"value": {"kept"}}}

	// Control: the walk sees the memory the given usage would share.
	givenShared, givenLists := sharedMemoryIn(reflect.ValueOf(usage), "Usage")
	for _, name := range []string{"Usage.ShadowObservation.retries", "Usage.Trace", "Usage.Metadata"} {
		if !slices.Contains(givenShared, name) {
			t.Fatalf("control: the walk missed %s in the given usage: %v", name, givenShared)
		}
	}
	if len(givenLists) != 2 {
		t.Fatalf("control: the given usage has %d lists of strings, want 2", len(givenLists))
	}

	if _, err := client.Settle(ctx, auth, usage); err != nil {
		t.Fatalf("Settle: %v", err)
	}
	// The caller changes what it still holds.
	for _, list := range givenLists {
		list.Index(0).SetString("changed by the caller")
	}
	usage.Trace["list"].([]map[string]any)[0]["value"] = "changed by the caller"
	usage.Metadata["labels"].(map[string][]string)["value"][0] = "changed by the caller"

	for _, snapshot := range []string{"the first snapshot", "a later snapshot"} {
		got := run.Outcome().Usage
		given, recorded := reflect.ValueOf(usage), reflect.ValueOf(got)
		for i := 0; i < given.NumField(); i++ {
			member := given.Type().Field(i).Name
			switch member {
			case "ShadowObservation", "Trace", "Metadata", "RouteFailures", "AppCategories":
				// Checked by name and by the walk below.
				continue
			}
			switch given.Field(i).Kind() {
			case reflect.Bool, reflect.Int, reflect.Float64, reflect.String:
				if !given.Field(i).Equal(recorded.Field(i)) || recorded.Field(i).IsZero() {
					t.Fatalf("%s: %s was not recorded as given: %v", snapshot, member, recorded.Field(i))
				}
			default:
				t.Fatalf("%s is a %s: say here how the record keeps it", member, given.Field(i).Kind())
			}
		}
		if got.ShadowObservation != (ShadowObservation{}) || got.Trace != nil || got.Metadata != nil {
			t.Fatalf("%s: the record kept a member it leaves out: %#v", snapshot, got)
		}
		shared, lists := sharedMemoryIn(recorded, "Usage")
		if len(shared) != 0 {
			t.Fatalf("%s: the record holds memory that can be shared: %v", snapshot, shared)
		}
		if len(lists) != 2 {
			t.Fatalf("%s: the record has %d lists of strings, want 2", snapshot, len(lists))
		}
		for _, list := range lists {
			if list.Len() != 1 || list.Index(0).String() != "set" {
				t.Fatalf("%s: a list of the record's was changed from outside: %v", snapshot, list)
			}
		}
		// The holder of this snapshot changes it; the next one must not show it.
		got.RouteFailures[0], got.AppCategories[0] = "changed by a snapshot", "changed by a snapshot"
	}
	cp.assertZeroCalls(t)
}

// The exported recorder is a no-op for anything but a grant authorization.
func TestAuctionGrantProviderAttemptRecorderIgnoresOtherAuthorizations(t *testing.T) {
	var none *Authorization
	none.RecordAuctionProviderAttempt(AuctionProviderAttempt{RawStatus: 529, Answered: true})
	(&Authorization{}).RecordAuctionProviderAttempt(AuctionProviderAttempt{RawStatus: 529, Answered: true})

	ended, end := context.WithCancel(context.Background())
	end()
	_, run, err := WithAuctionGrant(ended, validTestAuctionGrant())
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	(&Authorization{auctionRun: run}).RecordAuctionProviderAttempt(AuctionProviderAttempt{RawStatus: 503, Answered: true, Failed: true, Cancelled: true})
	if o := run.Outcome(); o.ProviderAttempts != 1 || o.ProviderRawStatus != 503 || !o.ProviderAnswered || !o.ProviderFailed || !o.ProviderInterrupted {
		t.Fatalf("the recorder did not reach the run: %#v", o)
	}
}
