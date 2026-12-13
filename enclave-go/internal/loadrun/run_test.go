package loadrun

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

type fixture struct {
	now       sample
	id        string
	permit    Permission
	admission Admission
	item      Item
	source    Source
}

func example(kind string) *fixture {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	f := &fixture{now: sample{wall: now}, id: strings.Repeat("e", 32)}
	run := Run{WorkspaceID: "example", OwnerHash: strings.Repeat("a", 64), Name: "sample-1", Generation: 3, WorkDeadline: now.Unix() + 60}
	f.permit = Permission{Run: run, BootID: f.id, Sequence: 2, ValidUntil: now.Unix() + 20}
	suffix := strings.Repeat("b", 32)
	batch := Batch{Run: run, BatchID: "batch_" + suffix, Kind: kind, Quantity: 2}
	batch.Shape = Shape{Phase: "exercise", Job: "s8", TextBytes: 96, MaxTokens: 22}
	if kind == "pool" {
		batch.Shape.FinishSeconds = 120
		batch.Shape.MaxPrice = "1.25%"
		batch.BatchID = "batch_pool_" + suffix
		f.item.OrderID = "pool_" + suffix
	}
	f.item.Batch = batch
	f.admission = Admission{TestWorkspace: true, Batch: batch}
	f.source = Source{
		Lookup: func(ownerHash, batchID string) (Admission, error) {
			if ownerHash != f.item.Batch.Run.OwnerHash || batchID != f.item.Batch.BatchID {
				return Admission{}, ErrDenied
			}
			return f.admission, nil
		},
		Permission: func(bootID string) (Permission, error) {
			if bootID != f.id {
				return Permission{}, ErrDenied
			}
			return f.permit, nil
		},
	}
	return f
}

func (f *fixture) open() (Boot, error) {
	return newBoot(f.id, f.source, func() sample { return f.now })
}

func (f *fixture) bind(t *testing.T) (Boot, Binding) {
	t.Helper()
	boot, err := f.open()
	if err != nil {
		t.Fatal(err)
	}
	binding, err := boot.Bind(f.item.Batch)
	if err != nil {
		t.Fatal(err)
	}
	if err := binding.Check(f.item); err != nil {
		t.Fatal(err)
	}
	return boot, binding
}

func denied(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected dispatch refusal, got %v", err)
	}
}

func TestAuthenticatedBoot(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"no permission source": func(f *fixture) { f.source.Permission = nil },
		"no lookup":            func(f *fixture) { f.source.Lookup = nil },
		"lookup unavailable": func(f *fixture) {
			f.source.Permission = func(string) (Permission, error) { return f.permit, context.Canceled }
		},
		"boot spelling":         func(f *fixture) { f.id = strings.Repeat("A", 32); f.permit.BootID = f.id },
		"different boot":        func(f *fixture) { f.permit.BootID = strings.Repeat("d", 32) },
		"workspace":             func(f *fixture) { f.permit.Run.WorkspaceID = " " },
		"long workspace":        func(f *fixture) { f.permit.Run.WorkspaceID = strings.Repeat("x", 513) },
		"owner":                 func(f *fixture) { f.permit.Run.OwnerHash = strings.Repeat("B", 64) },
		"name":                  func(f *fixture) { f.permit.Run.Name = "-other" },
		"long name":             func(f *fixture) { f.permit.Run.Name = strings.Repeat("x", 41) },
		"generation":            func(f *fixture) { f.permit.Run.Generation = 0 },
		"sequence":              func(f *fixture) { f.permit.Sequence = 0 },
		"permission after work": func(f *fixture) { f.permit.ValidUntil = f.permit.Run.WorkDeadline + 1 },
		"expired":               func(f *fixture) { f.permit.ValidUntil = f.now.wall.Unix() },
		"invalid work deadline": func(f *fixture) { f.permit.Run.WorkDeadline = 253402300800 },
	} {
		t.Run(name, func(t *testing.T) {
			f := example("managed")
			change(f)
			_, err := f.open()
			denied(t, err)
		})
	}
	f := example("managed")
	f.permit.Run.WorkspaceID = strings.Repeat("w", 512)
	f.permit.Run.Name = strings.Repeat("a", 40)
	f.permit.Run.WorkDeadline = time.Now().Add(time.Hour).Unix()
	f.permit.ValidUntil = f.permit.Run.WorkDeadline
	if _, err := NewBoot(f.id, f.source); err != nil {
		t.Fatal(err)
	}
}

func TestBatchLookup(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"ordinary": func(f *fixture) { f.admission.TestWorkspace = false },
		"lookup error": func(f *fixture) {
			f.source.Lookup = func(string, string) (Admission, error) { return f.admission, context.Canceled }
		},
		"another job":        func(f *fixture) { f.admission.Batch.BatchID = "batch_" + strings.Repeat("c", 32) },
		"another generation": func(f *fixture) { f.admission.Batch.Run.Generation++; f.item.Batch = f.admission.Batch },
		"managed as Pool": func(f *fixture) {
			f.item.Batch.Kind = "pool"
			f.item.Batch.Shape = example("pool").item.Batch.Shape
			f.admission.Batch = f.item.Batch
		},
		"missing prefix": func(f *fixture) { f.item.Batch.BatchID = strings.Repeat("c", 32); f.admission.Batch = f.item.Batch },
		"uppercase": func(f *fixture) {
			f.item.Batch.BatchID = "batch_" + strings.Repeat("A", 32)
			f.admission.Batch = f.item.Batch
		},
		"unknown lane": func(f *fixture) { f.item.Batch.Kind = "native"; f.admission.Batch = f.item.Batch },
		"empty":        func(f *fixture) { f.item.Batch.Quantity = 0; f.admission.Batch = f.item.Batch },
		"too many":     func(f *fixture) { f.item.Batch.Quantity = 50_001; f.admission.Batch = f.item.Batch },
	} {
		t.Run(name, func(t *testing.T) {
			f := example("managed")
			change(f)
			boot, err := f.open()
			if err != nil {
				t.Fatal(err)
			}
			_, err = boot.Bind(f.item.Batch)
			denied(t, err)
		})
	}
}

func TestExactItem(t *testing.T) {
	for _, kind := range []string{"managed", "pool"} {
		t.Run(kind, func(t *testing.T) {
			f := example(kind)
			f.item.Batch.Quantity = 50_000
			f.admission.Batch = f.item.Batch
			_, binding := f.bind(t)
			item := f.item
			item.Index = 49_999
			f.admission = Admission{}
			f.item.Batch = Batch{}
			if err := binding.Check(item); err != nil {
				t.Fatal(err)
			}
			for name, change := range map[string]func(*Item){
				"generation": func(i *Item) { i.Batch.Run.Generation++ },
				"workspace":  func(i *Item) { i.Batch.Run.WorkspaceID = "other" },
				"name":       func(i *Item) { i.Batch.Run.Name = "other" },
				"owner":      func(i *Item) { i.Batch.Run.OwnerHash = strings.Repeat("c", 64) },
				"deadline":   func(i *Item) { i.Batch.Run.WorkDeadline++ },
				"batch":      func(i *Item) { i.Batch.BatchID = strings.Replace(i.Batch.BatchID, "bbbb", "cccc", 1) },
				"quantity":   func(i *Item) { i.Batch.Quantity++ },
				"kind":       func(i *Item) { i.Batch.Kind = "other" },
				"order":      func(i *Item) { i.OrderID = "pool_" + strings.Repeat("c", 32) },
				"negative":   func(i *Item) { i.Index = -1 },
				"past end":   func(i *Item) { i.Index = i.Batch.Quantity },
			} {
				t.Run(name, func(t *testing.T) {
					changed := item
					change(&changed)
					denied(t, binding.Check(changed))
				})
			}
		})
	}
}

func TestRenewalRequiresAnAuthenticatedSuccessor(t *testing.T) {
	for name, change := range map[string]func(*fixture){
		"unavailable":   func(f *fixture) { f.id = "absent" },
		"boot":          func(f *fixture) { f.permit.BootID = strings.Repeat("d", 32) },
		"owner":         func(f *fixture) { f.permit.Run.OwnerHash = strings.Repeat("c", 64) },
		"run":           func(f *fixture) { f.permit.Run.Name = "changed" },
		"generation":    func(f *fixture) { f.permit.Run.Generation++ },
		"work deadline": func(f *fixture) { f.permit.Run.WorkDeadline++ },
		"older":         func(f *fixture) { f.permit.Sequence = 1 },
		"replayed":      func(f *fixture) { f.permit.Sequence = 2 },
		"expired":       func(f *fixture) { f.permit.ValidUntil = f.now.wall.Unix() },
		"past work":     func(f *fixture) { f.permit.ValidUntil = f.permit.Run.WorkDeadline + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f := example("pool")
			f.source.Permission = func(bootID string) (Permission, error) {
				if bootID != f.id {
					return f.permit, context.Canceled
				}
				return f.permit, nil
			}
			boot, binding := f.bind(t)
			f.permit.Sequence++
			f.permit.ValidUntil++
			change(f)
			denied(t, boot.Renew())
			denied(t, binding.Check(f.item))
		})
	}
}

func TestExpiryIsFinal(t *testing.T) {
	for _, kind := range []string{"managed", "pool"} {
		for _, mode := range []string{"time", "elapsed", "rollback", "stop"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				f := example(kind)
				boot, binding := f.bind(t)
				copyOfBoot := boot
				ctx := binding.ForSend(context.Background(), f.item)
				switch mode {
				case "time":
					f.now.wall = f.now.wall.Add(20 * time.Second)
				case "elapsed":
					f.now.elapsed = 20 * time.Second
				case "rollback":
					f.now.elapsed = -1
				case "stop":
					copyOfBoot.Stop()
				}
				denied(t, sendcheck.Check(ctx))
				f.now = sample{wall: f.now.wall.Add(-time.Hour)}
				f.permit.Sequence++
				f.permit.ValidUntil++
				denied(t, boot.Renew())
				denied(t, binding.Check(f.item))
				_, err := boot.Bind(f.item.Batch)
				denied(t, err)
			})
		}
	}
}

func TestRenewalCannotExtendTimeThroughClockCorrection(t *testing.T) {
	f := example("pool")
	boot, binding := f.bind(t)
	cached := binding.ForSend(context.Background(), f.item)
	f.now.elapsed = 10 * time.Second
	f.now.wall = f.now.wall.Add(15 * time.Second)
	if err := sendcheck.Check(cached); err != nil {
		t.Fatal(err)
	}
	f.now.wall = f.now.wall.Add(-time.Hour)
	f.permit.Sequence++
	f.permit.ValidUntil = f.permit.Run.WorkDeadline
	if err := boot.Renew(); err != nil {
		t.Fatal(err)
	}
	f.now.elapsed = 55*time.Second - time.Nanosecond
	if err := sendcheck.Check(cached); err != nil {
		t.Fatal(err)
	}
	f.now.elapsed++
	denied(t, sendcheck.Check(cached))
}

func TestOriginalRunLimit(t *testing.T) {
	f := example("managed")
	boot, binding := f.bind(t)
	f.now.elapsed = time.Second
	f.now.wall = f.now.wall.Add(-time.Hour)
	f.permit.Sequence++
	f.permit.ValidUntil = f.permit.Run.WorkDeadline
	if err := boot.Renew(); err != nil {
		t.Fatal(err)
	}
	if boot.state.workLimit != 60*time.Second || boot.state.permitLimit != boot.state.workLimit {
		t.Fatal("moved the original monotonic deadline")
	}
	f.now.elapsed = 60 * time.Second
	denied(t, binding.Check(f.item))
}

type counter int

func (c *counter) RoundTrip(*http.Request) (*http.Response, error) {
	*c++
	return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
}

func TestDispatchComposition(t *testing.T) {
	f := example("pool")
	boot, binding := f.bind(t)
	var checks int
	storageErr := errors.New("storage unavailable")
	parent := sendcheck.With(context.Background(), func() error {
		checks++
		if checks == 2 {
			return storageErr
		}
		if checks == 3 {
			boot.Stop()
		}
		return nil
	})
	ctx := binding.ForSend(parent, f.item)
	var sends counter
	transport := sendcheck.Transport{Base: &sends}
	attempt := func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.invalid", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := transport.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := attempt(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(attempt(), storageErr) {
		t.Fatal("lost existing permission check")
	}
	denied(t, attempt())
	denied(t, attempt())
	if sends != 1 || checks != 4 {
		t.Fatalf("got %d sends and %d checks", sends, checks)
	}
	if err := sendcheck.Check(parent); err != nil {
		t.Fatal(err)
	}
}

func TestStopWhileReadingAuthority(t *testing.T) {
	for _, mode := range []string{"renew", "bind"} {
		t.Run(mode, func(t *testing.T) {
			f := example("pool")
			var boot Boot
			if mode == "renew" {
				f.source.Permission = func(string) (Permission, error) { boot.Stop(); return f.permit, nil }
			} else {
				f.source.Lookup = func(string, string) (Admission, error) { boot.Stop(); return f.admission, nil }
			}
			var err error
			boot, err = f.open()
			if err != nil {
				t.Fatal(err)
			}
			if mode == "renew" {
				f.permit.Sequence++
				denied(t, boot.Renew())
			} else {
				_, err = boot.Bind(f.item.Batch)
				denied(t, err)
			}
		})
	}
}

func TestMissingAuthorityAndCancellation(t *testing.T) {
	f := example("managed")
	var zero Boot
	denied(t, zero.Renew())
	_, err := zero.Bind(f.item.Batch)
	denied(t, err)
	var missing Binding
	denied(t, sendcheck.Check(missing.ForSend(context.Background(), f.item)))
	_, live := f.bind(t)
	parent, cancel := context.WithCancel(context.Background())
	queued := live.ForSend(parent, f.item)
	cancel()
	if !errors.Is(sendcheck.Check(queued), context.Canceled) {
		t.Fatal("lost parent cancellation")
	}
}

func TestOutOfOrderPermission(t *testing.T) {
	for _, mode := range []string{"older", "newer", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f := example("pool")
			pending, release := make(chan struct{}), make(chan struct{})
			f.source.Permission = func(string) (Permission, error) {
				p := f.permit
				if p.Sequence == 3 {
					close(pending)
					<-release
					switch mode {
					case "unavailable":
						return Permission{}, context.Canceled
					case "newer":
						p.Sequence = 5
						p.ValidUntil = f.now.wall.Unix() + 5
					}
				}
				return p, nil
			}
			boot, binding := f.bind(t)
			f.permit.Sequence = 3
			f.permit.ValidUntil = f.permit.Run.WorkDeadline
			result := make(chan error, 1)
			go func() { result <- boot.Renew() }()
			<-pending
			f.permit.Sequence = 4
			f.permit.ValidUntil = f.now.wall.Unix() + 10
			err := boot.Renew()
			close(release)
			late := <-result
			if err != nil {
				t.Fatal(err)
			}
			cutoff := 10 * time.Second
			if mode == "newer" {
				if late != nil {
					t.Fatal(late)
				}
				cutoff = 5 * time.Second
			} else {
				denied(t, late)
			}
			if mode == "unavailable" {
				denied(t, binding.Check(f.item))
				return
			}
			f.now.elapsed = cutoff - time.Nanosecond
			if err := binding.Check(f.item); err != nil {
				t.Fatal(err)
			}
			f.now.elapsed++
			denied(t, binding.Check(f.item))
		})
	}
}

func TestWorkDeadlineBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name               string
		delta              time.Duration
		addPermit, addWork int64
		want               bool
	}{
		{"before-work-deadline", 59 * time.Second, 0, 0, true},
		{"at-work-deadline", 60 * time.Second, 0, 0, false},
		{"after-work-deadline", 61 * time.Second, 0, 0, false},
		{"extend-permission-past-work", 59 * time.Second, 1, 0, false},
		{"extend-work-deadline", 59 * time.Second, 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := example("managed")
			f.permit.ValidUntil = f.permit.Run.WorkDeadline
			boot, binding := f.bind(t)
			f.now.wall, f.now.elapsed = f.now.wall.Add(tc.delta), tc.delta
			f.permit.Sequence++
			f.permit.ValidUntil += tc.addPermit
			f.permit.Run.WorkDeadline += tc.addWork
			if tc.want {
				_, bindErr := boot.Bind(f.item.Batch)
				_, openErr := f.open()
				if bindErr != nil || openErr != nil || binding.Check(f.item) != nil || boot.Renew() != nil {
					t.Fatal("work refused before deadline")
				}
				return
			}
			denied(t, boot.Renew())
			_, err := boot.Bind(f.item.Batch)
			denied(t, err)
			denied(t, binding.Check(f.item))
			if tc.addWork == 0 {
				_, err = f.open()
				denied(t, err)
			}
		})
	}
}

func TestPermissionTTLBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delta time.Duration
		want  bool
	}{
		{"before-ttl", 19 * time.Second, true},
		{"at-ttl", 20 * time.Second, false},
		{"after-ttl", 21 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := example("pool")
			boot, binding := f.bind(t)
			f.now.wall, f.now.elapsed = f.now.wall.Add(tc.delta), tc.delta
			f.permit.Sequence++
			f.permit.ValidUntil = f.permit.Run.WorkDeadline
			if !tc.want {
				denied(t, boot.Renew())
				denied(t, binding.Check(f.item))
				return
			}
			if err := binding.Check(f.item); err != nil || boot.Renew() != nil {
				t.Fatal("permission refused before TTL")
			}
			f.now.wall, f.now.elapsed = f.now.wall.Add(40*time.Second), f.now.elapsed+40*time.Second
			if err := binding.Check(f.item); err != nil {
				t.Fatal(err)
			}
			f.now.wall, f.now.elapsed = f.now.wall.Add(time.Second), f.now.elapsed+time.Second
			denied(t, binding.Check(f.item))
		})
	}
}
