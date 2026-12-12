package batch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// Each instance owns a new keyring, clocks, caches and cloud service. The
// bucket is the only shared state.
func createInstance(t *testing.T, store *fakeTimedStore, mode, worker string) *shadowFixture {
	t.Helper()
	f := newShadowInstance(t, mode, worker, store, &fakeKMS{}, nil, nil)
	t.Cleanup(func() {
		if wraps, opens := f.kms.calls(); wraps != 0 || opens != 0 {
			t.Errorf("%s: format 3 sent %d wraps and %d opens to the cloud", worker, wraps, opens)
		}
		if got := f.seen.observations(); len(got) != 0 {
			t.Errorf("%s: format 3 changed shadow counts: %v", worker, got)
		}
	})
	return f
}

func newHeldCreator(t *testing.T) *shadowFixture {
	t.Helper()
	f := createInstance(t, newFakeTimedStore(), StorageModeHeld, "creator")
	f.timed.puts, f.timed.conditions = nil, nil
	return f
}

func createBody(pool bool) []byte {
	if pool {
		return validPoolCreateBody()
	}
	return twoRequestBatch()
}

func requireNoCreate(t *testing.T, f *shadowFixture, pool bool) {
	t.Helper()
	b, e := f.service.Create(t.Context(), "sk-tr-owner", createBody(pool))
	if b != nil || e == nil || e.Code != "sealing_key_unavailable" || e.Status != 503 || e.RetryAfter != 5 {
		t.Fatalf("batch %v, error %#v", b, e)
	}
	if len(f.timed.puts) != 0 || len(f.timed.deletes) != 0 || f.orders.totalCalls() != 0 {
		t.Fatalf("create reached store or book: %v, %v, %d", f.timed.puts, f.timed.deletes, f.orders.totalCalls())
	}
}

func TestHeldCreateConfiguration(t *testing.T) {
	for _, missing := range []string{"keyring", "timed store", "running clock", "custody clock"} {
		t.Run(missing, func(t *testing.T) {
			f := createInstance(t, newFakeTimedStore(), shadowUnconfigured, "creator")
			config := HeldRuntime{Mode: "held", Keys: f.keys, Clocks: f.clocks.clocks()}
			switch missing {
			case "keyring":
				config.Keys = nil
			case "timed store":
				f.service.store = struct{ ObjectStore }{f.timed}
			case "running clock":
				config.Clocks.Running = nil
			case "custody clock":
				config.Clocks.Custody = nil
			}
			if err := f.service.ConfigureHeldStorage(config); err == nil || f.service.storage != nil {
				t.Fatal("accepted incomplete held configuration")
			}
			// A service still running after setup failed must never create
			// a job under today's protector.
			requireNoCreate(t, f, false)
			requireNoCreate(t, f, true)
		})
	}
}

func TestHeldCreateEpoch(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			window := 24 * time.Hour
			if pool {
				window = 5 * time.Hour
			}
			for _, tc := range []struct {
				name string
				want bool
			}{
				{"no epochs", false}, {"not ready", false}, {"permission ended", false},
				{"seal window ended", false}, {"short one second", false}, {"exact margin", true},
				{"alone", false}, {"other mark at thirty minutes", false}, {"other mark younger", true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f := newHeldCreator(t)
					f.keys.change(heldTestEpoch, func(e *HeldEpoch) {
						switch tc.name {
						case "no epochs":
							f.keys.setUsable(e.ID, false)
						case "not ready":
							f.service.storage.ready = func() bool { return false }
						case "permission ended":
							f.clocks.advanceRunning(heldPermissionFor)
						case "seal window ended":
							e.SealNotAfter = f.clock.Now().Unix()
						case "short one second", "exact margin":
							e.OpenNotAfter = f.clock.Now().Add(window + 7*24*time.Hour).Unix()
							if !tc.want {
								e.OpenNotAfter--
							}
						default:
							e.Advertised, e.Preferred = false, false
						}
					})
					if strings.HasPrefix(tc.name, "other mark") {
						age := 30 * time.Minute
						if tc.want {
							age -= time.Second
						}
						f.timed.plant(holderMarkName(heldTestEpoch, "other"), age)
						f.service.storage.marks.pass(t.Context(), time.Now().Add(time.Minute))
						f.timed.puts = nil
					}
					if !tc.want {
						requireNoCreate(t, f, pool)
						return
					}
					m, _ := f.manifestOf(t, f.create(t, pool).ID)
					if m.Epoch != heldTestEpoch || m.DeadlineBound != f.clock.Now().Add(window).Unix() {
						t.Fatalf("manifest deadline %d, epoch %s", m.DeadlineBound, m.Epoch)
					}
				})
			}
		})
	}
}

func TestHeldCreateEpochPreference(t *testing.T) {
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	newer := format3.EpochID{0xe3, 1}
	for _, preferredUsable := range []bool{true, false} {
		keys := newShadowKeyring(now, heldTestEpoch, newer)
		want := heldTestEpoch
		if !preferredUsable {
			keys.change(heldTestEpoch, func(e *HeldEpoch) { e.SealNotAfter = now.Unix() })
			want = newer
		}
		f := newShadowInstance(t, StorageModeHeld, "creator", newFakeTimedStore(), &fakeKMS{}, keys, nil)
		f.service.protector = noCloudProtector{t}
		m, _ := f.manifestOf(t, f.create(t, false).ID)
		if m.Epoch != want {
			t.Fatalf("epoch %s, want %s", m.Epoch, want)
		}
	}
}

func TestHeldCreateManifestText(t *testing.T) {
	for _, model := range []string{strings.Repeat("m", 1025), "bad\"model", "bad\\model", "bad\tmodel", "café"} {
		f := newHeldCreator(t)
		body := bytes.Replace(twoRequestBatch(), []byte("\"test/model\""), fmt.Appendf(nil, "%q", model), 1)
		if _, e := f.service.Create(t.Context(), "sk-tr-owner", body); e == nil || e.Status != 400 || e.Code != "bad_request" || len(f.timed.puts) != 0 {
			t.Fatalf("unrepresentable model: error %#v, writes %v", e, f.timed.puts)
		}
	}
	f := newHeldCreator(t)
	body := bytes.Replace(twoRequestBatch(), []byte("test/model"), bytes.Repeat([]byte("m"), 1024), 1)
	if _, e := f.service.Create(t.Context(), "sk-tr-owner", body); e != nil {
		t.Fatalf("model at limit: %v", e)
	}
}

func TestHeldCreateAcrossImages(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, mode := range []string{StorageModeOff, StorageModeShadow, StorageModeHeld} {
			t.Run(shadowTestKindName(pool)+"/"+mode, func(t *testing.T) {
				f := newHeldCreator(t)
				images := map[string]*shadowFixture{}
				for _, other := range []string{StorageModeOff, StorageModeShadow, StorageModeHeld, shadowUnconfigured} {
					images[other] = createInstance(t, f.timed, other, "reader-"+other)
				}
				f.timed.puts, f.timed.conditions = nil, nil
				b := f.create(t, pool)
				id := b.ID
				want := []string{shadowManifestName(id), inputName(id), activeName(id)}
				conditions := []int64{0, 0, 0}
				if pool {
					want = append(want, activeName(id))
					conditions = append(conditions, f.timed.next-1)
				}
				if !slices.Equal(f.timed.puts, want) || !slices.Equal(f.timed.conditions, conditions) {
					t.Fatalf("puts %v at %v", f.timed.puts, f.timed.conditions)
				}
				m, hash := f.manifestOf(t, id)
				env, ok := format3.ParseEnvelope(f.object(t, activeName(id)))
				if !ok || env.Manifest != hash || env.Epoch != m.Epoch || env.Schema != format3.RecordSchema {
					t.Fatal("first record does not bind the manifest")
				}
				before := len(f.timed.puts)
				idle := images[shadowUnconfigured]
				expectStorageCode(t, idle.service, id, "sk-tr-owner", "sealing_key_unavailable")
				if pool {
					idle.runPool(t, b)
					if len(idle.grants.claimReqs) != 0 {
						t.Fatal("claim without custody")
					}
				} else if err := idle.service.runAvailable(t.Context()); err != nil {
					t.Fatal(err)
				}
				if len(f.timed.puts) != before || len(f.timed.deletes) != 0 {
					t.Fatal("work without custody")
				}
				images[mode].run(t, b, pool)
				for name, g := range images {
					if name == shadowUnconfigured {
						continue
					}
					if got := g.read(t, id); got.Status != StatusCompleted || len(got.Results) != 2 {
						t.Fatalf("%s: missing answers", name)
					}
				}
				for _, name := range f.jobObjects(id) {
					if name == finishedName(id) {
						continue
					}
					if _, err := format3.ParseArtifact(f.object(t, name)); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
				}
			})
		}
	}
}

func TestHeldCreateNative(t *testing.T) {
	f := newHeldCreator(t)
	auth := &fakeNativeAuthorizer{provider: "parasail"}
	provider := &fakeNativeProvider{name: "parasail"}
	for i := range 2 {
		provider.results = append(provider.results, NativeProviderResult{Index: i, StatusCode: 200, RequestID: fmt.Sprintf("result-%d", i), Body: json.RawMessage("{\"choices\":[{\"message\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}")})
	}
	f.service.nativeAuthorizer = storageNativeAuthorizer{auth}
	f.service.nativeProviders = map[string]NativeProvider{"parasail": storageNativeProvider{provider}}
	f.service.nativeSubmitProviders = map[string]struct{}{"parasail": {}}
	b := f.create(t, false)
	if provider.submitCalls != 0 || len(f.timed.puts) != 3 || f.timed.puts[2] != activeName(b.ID) {
		t.Fatal("native submission before the record")
	}
	f.run(t, b, false)
	if provider.submitCalls != 1 || len(auth.settled) != 2 {
		t.Fatalf("native submits %d, settlements %d", provider.submitCalls, len(auth.settled))
	}
}

// Choosing the epoch comes before trying to encode the manifest.
func TestHeldCreateUnavailableBeforeManifestText(t *testing.T) {
	f := newHeldCreator(t)
	f.keys.setUsable(heldTestEpoch, false)
	body := bytes.Replace(twoRequestBatch(), []byte("test/model"), bytes.Repeat([]byte("m"), 1025), 1)
	b, e := f.service.Create(t.Context(), "sk-tr-owner", body)
	if b != nil || e == nil || e.Status != 503 || e.Code != "sealing_key_unavailable" || e.RetryAfter != 5 || len(f.timed.puts) != 0 {
		t.Fatalf("unavailable epoch and long model: batch %v, error %#v, writes %v", b, e, f.timed.puts)
	}
}
