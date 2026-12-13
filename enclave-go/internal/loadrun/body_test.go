package loadrun

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// Two creates from the independent harness, their stored second items and
// the only request bodies to which the stand-in can receive those items.
var examples = []struct{ kind, raw, normalized, wire string }{
	{"managed",
		`{"endpoint":"/v1/chat/completions","model":"trustedrouter/stand-in-chat","requests":[{"custom_id":"trload-s8-0","body":{"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=managed job=s8 item=0 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"max_tokens":22}},{"custom_id":"trload-s8-1","body":{"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=managed job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"max_tokens":22}}]}`,
		`{"max_tokens":22,"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=managed job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"model":"trustedrouter/stand-in-chat"}`,
		`{"max_tokens":22,"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=managed job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"model":"trustedrouter/stand-in-chat","stream":true}`,
	},
	{"pool",
		`{"endpoint":"/v1/chat/completions","model":"trustedrouter/efficient","pool":{"max_price":"1.25%","finish_within":"120s","on_deadline":"cancel","min_privacy":"open"},"requests":[{"custom_id":"trload-s8-0","body":{"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=pool job=s8 item=0 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"max_tokens":22}},{"custom_id":"trload-s8-1","body":{"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=pool job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"max_tokens":22}}]}`,
		`{"max_tokens":22,"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=pool job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"model":"trustedrouter/efficient"}`,
		`{"max_tokens":22,"messages":[{"role":"user","content":"trload/1 run=sample-1 phase=exercise kind=pool job=s8 item=1 pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"}],"model":"trustedrouter/stand-in-chat","stream":true}`,
	},
}

func shaped(kind string) *fixture {
	f := example(kind)
	f.item.Index = 1
	return f
}

func TestHarnessBodies(t *testing.T) {
	for _, v := range examples {
		t.Run(v.kind, func(t *testing.T) {
			f := shaped(v.kind)
			if f.item.Batch.createSize() != len(v.raw) || !f.item.Batch.MatchesCreate([]byte(v.raw)) {
				t.Fatal("driver fixture refused")
			}
			boot, b := f.bind(t)
			wire, err := b.Wire(f.item, "trload-s8-1", []byte(v.normalized))
			if err != nil || string(wire) != v.wire {
				t.Fatal("unexpected stand-in body")
			}
			for _, pair := range []struct{ name, a, b string }{
				{"prefix", "chat/completions", "chat/completionS"},
				{"content", "item=1", "item=2"},
				{"routing", "max_tokens", "other_field"},
				{"duplicate", `"max_tokens":22`, `"max_tokens":22,"max_tokens":22`},
			} {
				t.Run(pair.name, func(t *testing.T) {
					changed := strings.ReplaceAll(v.raw, pair.a, pair.b)
					if changed == v.raw || f.item.Batch.MatchesCreate([]byte(changed)) {
						t.Fatal("different create accepted")
					}
				})
			}
			if f.item.Batch.MatchesCreate(append([]byte(v.raw), ' ')) {
				t.Fatal("trailing data accepted")
			}
			reject := func(item Item, custom, body string) {
				t.Helper()
				got, err := b.Wire(item, custom, []byte(body))
				if got != nil || err != ErrDenied {
					t.Fatal("different item sent")
				}
			}
			t.Run("custom", func(t *testing.T) { reject(f.item, "trload-s8-0", v.normalized) })
			t.Run("stored", func(t *testing.T) { reject(f.item, "trload-s8-1", strings.Replace(v.normalized, "user", "tool", 1)) })
			t.Run("rebind", func(t *testing.T) {
				other := f.item
				other.Batch.Shape.MaxTokens++
				reject(other, "trload-s8-1", v.normalized)
			})
			t.Run("schedule", func(t *testing.T) {
				other := f.item.Batch
				other.Shape.Job = "c8"
				_, err := boot.Bind(other)
				denied(t, err)
			})
			t.Run("late", func(t *testing.T) {
				g := shaped(v.kind)
				_, binding := g.bind(t)
				calls := 0
				binding.boot.state.now = func() sample {
					calls++
					n := g.now
					if calls > 1 {
						n.elapsed += time.Minute
					}
					return n
				}
				if got, e := binding.Wire(g.item, "trload-s8-1", []byte(v.normalized)); e != ErrDenied || got != nil {
					t.Fatal("late send")
				}
			})
			boot.Stop()
			t.Run("stop", func(t *testing.T) { reject(f.item, "trload-s8-1", v.normalized) })
		})
	}
}

func TestStrictShape(t *testing.T) {
	for name, change := range map[string]func(*Batch){
		"run":      func(b *Batch) { b.Run.Name = "a b" },
		"quantity": func(b *Batch) { b.Quantity = 50_001 },
		"phase":    func(b *Batch) { b.Shape.Phase = "step 2" },
		"job":      func(b *Batch) { b.Shape.Job = "s01" },
		"large":    func(b *Batch) { b.Shape.TextBytes = 1<<20 + 1 },
		"total":    func(b *Batch) { b.Shape.TextBytes = 1 << 20; b.Quantity = 11 },
		"marker":   func(b *Batch) { b.Shape.TextBytes = len(b.marker(1)) },
		"short":    func(b *Batch) { b.Run.Name = "a"; b.Shape.Phase = "b"; b.Shape.TextBytes = 63 },
		"low":      func(b *Batch) { b.Shape.MaxTokens = 1 },
		"high":     func(b *Batch) { b.Shape.MaxTokens = 1_000_001 },
		"seconds":  func(b *Batch) { b.Shape.FinishSeconds = 60 },
		"price":    func(b *Batch) { b.Shape.MaxPrice = "1%" },
	} {
		t.Run(name, func(t *testing.T) {
			b := shaped("managed").item.Batch
			change(&b)
			if b.usable() {
				t.Fatal("invalid schedule")
			}
		})
	}
	for _, bad := range []string{"0%", "0.00%", "10000.01%", "1e1%", "01%", "1.234%"} {
		b := shaped("pool").item.Batch
		b.Shape.MaxPrice = bad
		if b.usable() {
			t.Fatal("invalid Pool price")
		}
	}
	for _, seconds := range []int{59, 2419201} {
		b := shaped("pool").item.Batch
		b.Shape.FinishSeconds = seconds
		if b.usable() {
			t.Fatal("invalid Pool duration")
		}
	}
	for _, ok := range []string{"0.01%", "0.1%", "100%", "10000%", "10000.00%"} {
		b := shaped("pool").item.Batch
		b.Shape.MaxPrice = ok
		if !b.usable() {
			t.Fatal("valid Pool price refused")
		}
	}
	b := shaped("pool").item.Batch
	for _, change := range [][2]string{{"cancel", "spot"}, {"open", "confidential"}, {"efficient", "professional"}} {
		if b.MatchesCreate(bytes.ReplaceAll([]byte(examples[1].raw), []byte(change[0]), []byte(change[1]))) {
			t.Fatal("different Pool route accepted")
		}
	}
}

func TestRecoveredSchedule(t *testing.T) {
	for _, v := range examples {
		t.Run(v.kind, func(t *testing.T) {
			for _, pair := range []struct {
				label  string
				change func(*Batch)
			}{
				{"missing", func(b *Batch) { b.Shape = Shape{} }},
				{"framing", func(b *Batch) { b.Shape.TextBytes = 1 << 20; b.Quantity = 10 }},
			} {
				t.Run(pair.label, func(t *testing.T) {
					f := shaped(v.kind)
					pair.change(&f.item.Batch)
					f.admission.Batch = f.item.Batch
					boot, e := f.open()
					if e != nil {
						t.Fatal(e)
					}
					_, e = boot.Bind(f.item.Batch)
					denied(t, e)
				})
			}
			b := shaped(v.kind).item.Batch
			b.Quantity = 50000
			want := 9738976
			if v.kind == "pool" {
				want = 9739068
			}
			if b.createSize() != want || !b.usable() {
				t.Fatal("full batch size differs from harness")
			}
		})
	}
}
