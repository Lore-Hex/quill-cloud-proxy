//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package loadrun

import (
	"strings"
	"testing"
	"time"
)

func TestRetainGrant(t *testing.T) {
	for _, name := range []string{
		"index", "order", "boot", "run", "sequence", "deadline", "lease", "large", "earlier", "past-lease", "past-permission", "expired", "between",
	} {
		t.Run(name, func(t *testing.T) {
			f := example("pool")
			boot, b := f.bind(t)
			p, item := f.permit, f.item
			lease := f.now.wall.Unix() + 8
			end := lease
			switch name {
			case "index":
				item.Index = item.Batch.Quantity
			case "order":
				item.OrderID = ""
			case "boot":
				p.BootID = strings.Repeat("1", 32)
			case "run":
				p.Run.Generation++
			case "sequence":
				p.Sequence++
			case "deadline":
				p.ValidUntil++
			case "lease":
				lease, end = 0, 0
			case "large":
				lease, end = 253402300800, p.ValidUntil
			case "earlier":
				end--
			case "past-lease":
				end++
			case "past-permission":
				lease, end = p.ValidUntil+2, p.ValidUntil+1
			case "expired":
				f.now.elapsed = 8 * time.Second
			case "between":
				// The boot expires between the item check and capture.
				boot.state.now = func() sample {
					before := f.now
					f.now.elapsed += 20 * time.Second
					return before
				}
			}
			check, err := b.RetainGrant(item, p, lease, end)
			if check != nil {
				t.Fatal("retained an invalid grant")
			}
			denied(t, err)
		})
	}
}

func TestRetainedScope(t *testing.T) {
	for _, name := range []string{"boot", "index", "stop", "regression", "shorter", "elapsed-cap"} {
		t.Run(name, func(t *testing.T) {
			f := example("pool")
			boot, b := f.bind(t)
			if name == "elapsed-cap" {
				// A preexisting tighter monotonic bound is part of the grant.
				boot.state.permitLimit = 5 * time.Second
			}
			check, err := b.RetainGrant(f.item, f.permit, f.permit.ValidUntil, f.permit.ValidUntil)
			if err != nil {
				t.Fatal(err)
			}
			item := f.item
			switch name {
			case "boot":
				_, b = f.bind(t)
			case "index":
				item.Index++
			case "stop":
				boot.Stop()
			case "regression":
				boot.state.permission.Sequence--
			case "shorter", "elapsed-cap":
				f.permit.Sequence++
				if name == "shorter" {
					f.permit.ValidUntil = f.now.wall.Unix() + 5
				}
				if err := boot.Renew(); err != nil {
					t.Fatal(err)
				}
				f.now.elapsed = 5 * time.Second
			}
			denied(t, check(b, item))
		})
	}
}

func TestRetainedEnd(t *testing.T) {
	for _, kind := range []string{"managed", "pool"} {
		for _, mode := range []string{"wall", "elapsed", "corrected", "lease"} {
			t.Run(kind+"/"+mode, func(t *testing.T) {
				f := example(kind)
				boot, b := f.bind(t)
				original := f.permit
				lease := int64(253402300799)
				if mode == "lease" {
					lease = f.now.wall.Unix() + 8
				}
				end := min(original.ValidUntil, lease)
				check, err := b.RetainGrant(f.item, original, lease, end)
				if err != nil {
					t.Fatal(err)
				}
				f.now.elapsed = time.Second
				if mode == "corrected" {
					f.now.wall = f.now.wall.Add(5 * time.Second)
				}
				f.permit.Sequence++
				f.permit.ValidUntil = f.permit.Run.WorkDeadline
				if err := boot.Renew(); err != nil {
					t.Fatal(err)
				}
				_, err = b.RetainGrant(f.item, original, lease, end)
				denied(t, err)
				next, err := b.RetainGrant(f.item, f.permit, f.permit.ValidUntil, f.permit.ValidUntil)
				if err != nil {
					t.Fatal(err)
				}
				until := time.Unix(end, 0)
				if mode == "wall" {
					f.now.wall = until.Add(-time.Nanosecond)
				} else {
					f.now.elapsed += until.Sub(boot.state.last.wall) - time.Nanosecond
					f.now.wall = f.now.wall.Add(-time.Hour)
				}
				if err := check(b, f.item); err != nil {
					t.Fatal("refused before the exclusive end")
				}
				if mode == "wall" {
					f.now.wall = until
				} else {
					f.now.elapsed++
				}
				denied(t, check(b, f.item))
				f.now.wall = f.now.wall.Add(-time.Hour)
				denied(t, check(b, f.item))
				if err := next(b, f.item); err != nil {
					t.Fatal("expired item closed a fresh authorization")
				}
			})
		}
	}
}
