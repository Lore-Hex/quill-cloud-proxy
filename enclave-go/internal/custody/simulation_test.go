package custody

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// The simulation: several instances in one process that exchange request and
// response bytes through a map, the way the bucket's drop prefix carries them.
// Nothing but bytes passes between instances.

// round is one turn of the hand-off for the running instances: each
// publishes a request, every instance reads every request and answers where
// it may, each requester reads the answers to its request, and the round's
// objects are removed. It returns how often each refusal reason occurred.
func (f *testFleet) round(t *testing.T) map[string]int {
	t.Helper()
	ctx := context.Background()
	refusals := map[string]int{}
	note := func(err error) {
		if reason := RefusalReason(err); reason != "" {
			refusals[reason]++
		} else if err != nil && !errors.Is(err, ErrNothingNew) {
			t.Fatalf("an error that is neither a refusal nor nothing new: %v", err)
		}
	}
	var running []*testInstance
	for _, instance := range f.instances {
		if !instance.stopped {
			running = append(running, instance)
		}
	}

	own := map[*testInstance]string{}
	for _, instance := range running {
		request, id, err := instance.handoff.BuildRequest(instance.token())
		if err != nil {
			note(err)
			continue
		}
		own[instance] = id.String()
		f.drop["requests/"+id.String()+".json"] = request
	}
	for _, name := range f.names("requests/") {
		request := f.drop[name]
		id := strings.TrimSuffix(strings.TrimPrefix(name, "requests/"), ".json")
		for _, instance := range running {
			response, _, err := instance.handoff.Answer(ctx, request, instance.token())
			if err != nil {
				note(err)
				continue
			}
			f.drop["responses/"+id+"/"+instance.identity.BootID().String()+".json"] = response
		}
	}
	for _, instance := range running {
		id, published := own[instance]
		if !published {
			continue
		}
		for _, name := range f.names("responses/" + id + "/") {
			_, err := instance.handoff.Accept(ctx, f.drop[name])
			note(err)
		}
	}
	for name := range f.drop {
		if !strings.Contains(name, "junk") {
			delete(f.drop, name)
		}
	}
	return refusals
}

// names lists the drop under a prefix, in order.
func (f *testFleet) names(prefix string) []string {
	var names []string
	for name := range f.drop {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// live returns the running instances.
func (f *testFleet) live() []*testInstance {
	var running []*testInstance
	for _, instance := range f.instances {
		if !instance.stopped {
			running = append(running, instance)
		}
	}
	return running
}

// stop deletes an instance: whatever it held in memory is gone.
func (i *testInstance) stop() {
	i.stopped = true
	i.identity, i.keyring, i.handoff, i.lists = nil, nil, nil, nil
}

var simZones = []string{"us-central1-a", "europe-west4-b", "asia-northeast1-c"}

func TestSimulationThreeInstances(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("v1"))
	var instances []*testInstance
	for i, zone := range simZones {
		instances = append(instances, fleet.startWith(fmt.Sprintf("v1-%d", i), testDigest("v1"), zone, document, bundle))
	}

	// Nobody holds anything: every request is answered by nobody.
	for range 3 {
		if refusals := fleet.round(t); refusals[ReasonOwnRequest] != 3 || len(refusals) != 1 {
			t.Fatalf("a round among instances that hold nothing: %v", refusals)
		}
		fleet.clock.Advance(45 * time.Second)
	}
	for _, instance := range instances {
		if !instance.keyring.NeedsEpoch() {
			t.Fatalf("%s holds an epoch nobody made", instance.name)
		}
	}
	// One of them makes the first epoch; one round later all hold it.
	epoch := instances[0].mustCreate().EpochID
	fleet.round(t)
	for _, instance := range instances {
		if !slices.Equal(instance.epochIDs(), ids(epoch)) {
			t.Fatalf("%s holds %v after one round, want the one epoch", instance.name, instance.epochIDs())
		}
		if len(instance.keyring.Sealable()) != 0 {
			t.Fatalf("%s advertises an epoch it has held for seconds", instance.name)
		}
	}
	// A further round and 30 minutes later, each knows the epoch is held in
	// every region it hears from, and advertises it.
	fleet.clock.Advance(15 * minute)
	fleet.round(t)
	fleet.clock.Advance(15 * minute)
	fleet.round(t)
	for _, instance := range instances {
		if id, ok := preferredID(instance); !ok || id != epoch {
			t.Fatalf("%s does not prefer the one epoch after it has spread", instance.name)
		}
	}
}

// A rolling replacement of every instance, release after release, keeps
// every epoch.
func TestSimulationRollingReplacement(t *testing.T) {
	fleet := newTestFleet(t)
	image := func(release int) string { return testDigest(fmt.Sprintf("release-%d", release)) }
	document, bundle := fleet.publish(image(0))
	current := make([]*testInstance, len(simZones))
	for i, zone := range simZones {
		current[i] = fleet.startWith(fmt.Sprintf("r0-%d", i), image(0), zone, document, bundle)
	}
	made := map[EpochID]EpochRecord{}
	create := func(instance *testInstance) {
		record := instance.mustCreate()
		made[record.EpochID] = record
	}
	create(current[0])
	fleet.round(t)

	const releases = 12
	for release := 1; release <= releases; release++ {
		fleet.clock.Advance(18 * hour)
		// Rotation: a holder makes the next epoch when the seal window of
		// the newest one is about to end.
		if current[release%len(current)].keyring.NeedsRotation() {
			create(current[release%len(current)])
		}
		fleet.round(t)

		// Before the rollout: the incoming image and the images of the
		// current list.
		before, beforeBundle := fleet.publish(image(release-1), image(release))
		for i, zone := range simZones {
			fresh := fleet.startWith(fmt.Sprintf("r%d-%d", release, i), image(release), zone, before, beforeBundle)
			// The new instance asks; the old ones learn the new list from
			// its request and answer.
			if refusals := fleet.round(t); refusals[ReasonDigestNotListed] != 0 {
				t.Fatalf("release %d: a listed instance was refused: %v", release, refusals)
			}
			if len(fresh.epochIDs()) == 0 {
				t.Fatalf("release %d: the new instance in %s got no epoch", release, zone)
			}
			// About ten minutes later the old instance of the region is
			// deleted.
			fleet.clock.Advance(10 * minute)
			current[i].stop()
			current[i] = fresh
		}
		// After the rollout: the incoming image alone.
		fleet.clock.Advance(minute)
		after, afterBundle := fleet.publish(image(release))
		for _, instance := range current {
			instance.mustAccept(after, afterBundle)
		}
		fleet.round(t)

		// Every epoch that has not expired is held by every instance.
		var want []EpochID
		for id, record := range made {
			if fleet.clock.Unix() < record.OpenNotAfter {
				want = append(want, id)
			}
		}
		slices.SortFunc(want, compareIDs)
		for _, instance := range current {
			instance.keyring.Sweep()
			if !slices.Equal(instance.epochIDs(), want) {
				t.Fatalf("release %d: %s holds %v, want %v", release, instance.name, instance.epochIDs(), want)
			}
		}
	}
	if len(made) < 2 {
		t.Fatalf("the simulation never rotated: %d epochs", len(made))
	}

	// Every instance has been replaced twelve times; what the first one
	// wrapped under the first epoch, the last ones could still open while
	// that epoch lived. Check it with the newest epoch, made releases ago.
	var newest EpochRecord
	for _, record := range made {
		if record.CreatedAt > newest.CreatedAt {
			newest = record
		}
	}
	wrapped, err := current[0].keyring.WrapDEK(newest.EpochID, lastingPermit, make([]byte, dekSize), []byte("job"))
	if err != nil {
		t.Fatal(err)
	}
	for _, instance := range current[1:] {
		if _, err := instance.keyring.UnwrapDEK(newest.EpochID, lastingPermit, wrapped, []byte("job")); err != nil {
			t.Fatalf("%s cannot open what another instance wrapped: %v", instance.name, err)
		}
	}
	// They agree on the epoch to seal to.
	fleet.clock.Advance(31 * minute)
	fleet.round(t)
	first, ok := preferredID(current[0])
	if !ok {
		t.Fatalf("no preferred epoch after the last release")
	}
	for _, instance := range current[1:] {
		if id, ok := preferredID(instance); !ok || id != first {
			t.Fatalf("%s prefers %s, %s prefers %s", current[0].name, first, instance.name, id)
		}
	}

	// An instance of an image two releases back starts late. The list no
	// longer names it, and it gets nothing.
	stale := fleet.start("late", image(releases-2), "us-central1-a")
	oldList := listDocument(fleet.clock.Unix()-3*86400, fleet.clock.Unix()+86400, image(releases-2), image(releases-1))
	stale.mustAccept(oldList, fleet.signer.sign(gcpWorkflow, oldList, fleet.clock.Unix()-3*86400))
	refusals := fleet.round(t)
	if refusals[ReasonDigestNotListed] != len(current) {
		t.Fatalf("an image the list no longer names: refusals %v, want %d times digest_not_listed", refusals, len(current))
	}
	if len(stale.epochIDs()) != 0 {
		t.Fatalf("an image the list no longer names received an epoch")
	}
}

// Two instances that start cold each make an epoch. Both epochs spread, and
// every instance picks the same one to seal to.
func TestSimulationTwoColdInstancesConverge(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("v1"))
	var instances []*testInstance
	for i, zone := range simZones {
		instances = append(instances, fleet.startWith(fmt.Sprintf("cold-%d", i), testDigest("v1"), zone, document, bundle))
	}
	// Two of them make an epoch in the same second, before either has heard
	// of the other's.
	first := instances[0].mustCreate().EpochID
	second := instances[1].mustCreate().EpochID
	both := ids(first, second)
	slices.SortFunc(both, compareIDs)

	fleet.round(t)
	fleet.round(t)
	for _, instance := range instances {
		if !slices.Equal(instance.epochIDs(), both) {
			t.Fatalf("%s holds %v, want both epochs", instance.name, instance.epochIDs())
		}
	}
	fleet.clock.Advance(15 * minute)
	fleet.round(t)
	fleet.clock.Advance(15 * minute)
	fleet.round(t)
	// Made in the same second: the lower id is preferred, everywhere.
	for _, instance := range instances {
		if sealable := instance.keyring.Sealable(); len(sealable) != 2 {
			t.Fatalf("%s advertises %d epochs, want both", instance.name, len(sealable))
		}
		if id, ok := preferredID(instance); !ok || id != both[0] {
			t.Fatalf("%s prefers %s, want %s", instance.name, id, both[0])
		}
	}
	// A job sealed to either epoch can be opened by every instance.
	for _, id := range both {
		wrapped, err := instances[2].keyring.WrapDEK(id, lastingPermit, make([]byte, dekSize), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, instance := range instances {
			if _, err := instance.keyring.UnwrapDEK(id, lastingPermit, wrapped, nil); err != nil {
				t.Fatalf("%s cannot open under epoch %s: %v", instance.name, id, err)
			}
		}
	}
}

// When every instance stops at once, the epochs are gone.
func TestSimulationFullStop(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("v1"))
	var instances []*testInstance
	for i, zone := range simZones {
		instances = append(instances, fleet.startWith(fmt.Sprintf("old-%d", i), testDigest("v1"), zone, document, bundle))
	}
	lost := instances[0].mustCreate()
	fleet.round(t)
	wrapped, err := instances[1].keyring.WrapDEK(lost.EpochID, lastingPermit, make([]byte, dekSize), nil)
	if err != nil {
		t.Fatal(err)
	}
	lostKeyID := instances[2].keyring.Public()[0].Keys[0].KeyID

	for _, instance := range instances {
		instance.stop()
	}
	if len(fleet.live()) != 0 {
		t.Fatalf("setup: instances are still running")
	}

	// New instances of the same image, the same list.
	var fresh []*testInstance
	for i, zone := range simZones {
		fresh = append(fresh, fleet.startWith(fmt.Sprintf("new-%d", i), testDigest("v1"), zone, document, bundle))
	}
	for range 3 {
		fleet.round(t)
		fleet.clock.Advance(2 * minute)
	}
	for _, instance := range fresh {
		if len(instance.epochIDs()) != 0 {
			t.Fatalf("%s holds an epoch although every holder stopped", instance.name)
		}
	}
	// After the wait one of them makes a new epoch. It is another epoch:
	// what was sealed to the lost one stays sealed.
	made := fresh[0].mustCreate()
	fleet.round(t)
	for _, instance := range fresh {
		if !slices.Equal(instance.epochIDs(), ids(made.EpochID)) || instance.keyring.Has(lost.EpochID) {
			t.Fatalf("%s holds %v", instance.name, instance.epochIDs())
		}
		if _, err := instance.keyring.UnwrapDEK(lost.EpochID, lastingPermit, wrapped, nil); !errors.Is(err, ErrEpochNotHeld) {
			t.Fatalf("%s opened something under the lost epoch: %v", instance.name, err)
		}
		if _, err := instance.keyring.UnwrapDEK(made.EpochID, lastingPermit, wrapped, nil); err == nil {
			t.Fatalf("%s opened under the new epoch what was wrapped under the lost one", instance.name)
		}
		if _, err := instance.keyring.NewRecipient(made.EpochID, lostKeyID, lastingPermit, nil, nil); !errors.Is(err, ErrUnknownKeyID) {
			t.Fatalf("%s knows a key of the lost epoch: %v", instance.name, err)
		}
		if _, err := instance.keyring.NewRecipient(lost.EpochID, lostKeyID, lastingPermit, nil, nil); !errors.Is(err, ErrEpochNotHeld) {
			t.Fatalf("%s opens a recipient under the lost epoch: %v", instance.name, err)
		}
	}
}

// A drop filled with oversized and ill-formed objects costs each instance a
// refusal per object, changes nothing, and valid messages still get through.
func TestSimulationJunkInTheDrop(t *testing.T) {
	fleet := newTestFleet(t)
	document, bundle := fleet.publish(testDigest("v1"))
	var instances []*testInstance
	for i, zone := range simZones {
		instances = append(instances, fleet.startWith(fmt.Sprintf("v1-%d", i), testDigest("v1"), zone, document, bundle))
	}
	epoch := instances[0].mustCreate().EpochID

	// What a party that controls storage can put there.
	real, _ := instances[1].mustRequest()
	junk := map[string][]byte{
		"requests/junk-empty.json":     {},
		"requests/junk-text.json":      []byte("not a request"),
		"requests/junk-oversized.json": bytes.Repeat([]byte("x"), maxRequestBytes+1),
		"requests/junk-padded.json":    append(bytes.Clone(real), bytes.Repeat([]byte(" "), maxRequestBytes)...),
		"requests/junk-deep.json":      []byte(strings.Repeat("[", 100000)),
		"requests/junk-truncated.json": real[:len(real)/2],
		"requests/junk-changed.json":   bytes.Replace(real, []byte(`"created_at":`), []byte(`"created_at":1`), 1),
		"requests/junk-array.json":     []byte(`[` + string(real) + `]`),
	}
	for name, object := range junk {
		fleet.drop[name] = object
	}

	refusals := fleet.round(t)
	wantTooLarge, wantMalformed := 2*len(instances), 5*len(instances)
	if refusals[ReasonTooLarge] != wantTooLarge || refusals[ReasonMalformed] != wantMalformed {
		t.Fatalf("refusals %v, want too_large %d and malformed %d", refusals, wantTooLarge, wantMalformed)
	}
	// The request with a changed created_at is well-formed; its signature
	// does not cover the change.
	if refusals[ReasonSignatureInvalid]+refusals[ReasonStale] != len(instances)-1 {
		t.Fatalf("refusals %v: the changed request should be refused by each other instance", refusals)
	}
	// The valid requests of the round went through all the same.
	for _, instance := range instances {
		if !slices.Equal(instance.epochIDs(), ids(epoch)) {
			t.Fatalf("%s holds %v: a valid message did not get through", instance.name, instance.epochIDs())
		}
	}
	// A second round with the same junk: the same refusals, and the junk
	// taught nobody anything.
	again := fleet.round(t)
	if again[ReasonTooLarge] != wantTooLarge || again[ReasonMalformed] != wantMalformed {
		t.Fatalf("second round refusals %v", again)
	}
	for _, instance := range instances {
		instance.handoff.mu.Lock()
		remembered := len(instance.handoff.answered)
		instance.handoff.mu.Unlock()
		if remembered > 2*len(instances) {
			t.Fatalf("%s remembers %d request ids after two rounds: junk was remembered", instance.name, remembered)
		}
	}
}
